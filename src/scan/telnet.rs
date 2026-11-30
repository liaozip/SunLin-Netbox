//! Telnet 会话引擎 —— TCP 连接 + IAC 选项协商 + 字节流搬运。
//!
//! # 协商策略（保守优先）
//!
//! Telnet 是「双方都能主动提议」的协议，实现不当就会出现协商回环（两台设备
//! 互相 WILL/DONT，把链路刷满）。本客户端采取**只被动回应**的保守策略：
//!
//! * 对端 `WILL ECHO` / `WILL SGA` → 我们 `DO`（接受）；其余 `WILL` → `DONT`。
//! * 对端 `DO TTYPE` / `DO NAWS` / `DO SGA` → 我们 `WILL`；其余 `DO` → `WONT`。
//! * **从不主动发起**协商。
//!
//! 这样既拿到终端类型与窗口尺寸（路由器/交换机的 CLI 依赖它排版），
//! 又不会与老旧设备互相试探 —— 那些设备对不请自来的 `DO` 常常回应得很奇怪。
//!
//! # 回显
//!
//! `WILL ECHO` 表示**由服务端回显**：此时终端**不能**再本地回显输入，
//! 否则用户会看到每个字符重复两遍。本模块把该状态以 `Note` 事件上报，
//! 由界面层决定输入是否立刻上屏。

use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::core::addr::NetAddr;
use crate::core::scheduler::{ActiveJob, Emitter, Event, StageProgress};
use crate::core::session::{SessionEvent, SessionHandle, SessionInput, SessionKind};
use crate::core::types::Module;

// ── Telnet 命令字节（RFC 854 / 855）──
const IAC: u8 = 255;
const SE: u8 = 240;
const SB: u8 = 250;
const WILL: u8 = 251;
const WONT: u8 = 252;
const DO: u8 = 253;
const DONT: u8 = 254;

// ── 选项（RFC 857 / 1073 / 1079 / 1091 / 1572）──
const OPT_ECHO: u8 = 1;
const OPT_SGA: u8 = 3;
const OPT_TTYPE: u8 = 24;
const OPT_NAWS: u8 = 31;

/// 终端类型上报值。`XTERM-256COLOR` 是运维设备兼容性最好的选择：
/// 比 `VT100` 多出颜色能力，又不像 `XTERM-KITTY` 那样依赖私有扩展。
const TERM_TYPE: &str = "XTERM-256COLOR";

/// 读超时：既保证取消/输入及时处理，又不至于空转。
const READ_TICK: Duration = Duration::from_millis(250);

/// 建立 Telnet 会话所需的参数。
pub struct TelnetRequest {
    pub host: NetAddr,
    pub port: u16,
    pub cols: usize,
    pub rows: usize,
    pub connect_timeout_ms: u64,
}

/// 启动 Telnet 会话，返回句柄（事件由 `handle.job.drain()` 取，输入由
/// `handle.send()` 送）。
pub fn start(req: TelnetRequest) -> SessionHandle {
    let (tx, rx) = channel::<Event>();
    let (in_tx, in_rx) = channel::<SessionInput>();
    let cancel = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicUsize::new(0));
    let stage = Arc::new(Mutex::new(StageProgress {
        name: "Telnet 会话".to_string(),
        index: 0,
        count: 1,
        total: 1,
    }));

    let c2 = cancel.clone();
    let d2 = done.clone();

    let handle = thread::spawn(move || {
        let em = Emitter::new(tx, c2, d2);
        run(req, &em, in_rx);
        em.send(Event::Finished {
            cancelled: em.cancelled(),
            elapsed_ms: 0,
            error: None,
        });
    });

    SessionHandle::new(
        ActiveJob {
            module: Module::Remote,
            rx,
            cancel,
            done,
            stage,
            started: Instant::now(),
            handle: Some(handle),
        },
        SessionKind::Telnet,
        in_tx,
    )
}

fn run(req: TelnetRequest, em: &Emitter, in_rx: Receiver<SessionInput>) {
    let host_text = format!("{}:{}", req.host, req.port);
    em.send(Event::Session(SessionEvent::State(format!(
        "正在连接 {host_text}"
    ))));

    let timeout = Duration::from_millis(req.connect_timeout_ms.clamp(500, 30_000));
    let stream = match TcpStream::connect_timeout(&req.host.to_socket_addr(req.port), timeout) {
        Ok(s) => s,
        Err(e) => {
            close(em, format!("连接 {host_text} 失败：{e}"), false);
            return;
        }
    };
    let _ = stream.set_read_timeout(Some(READ_TICK));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(3_000)));
    // 交互式会话对小包延迟极敏感（每个按键一个包），务必禁用 Nagle
    let _ = stream.set_nodelay(true);

    em.send(Event::Session(SessionEvent::State(format!(
        "已连接 {host_text}（Telnet，未加密）"
    ))));
    em.send(Event::Session(SessionEvent::Note(
        "Telnet 为明文协议，口令与数据在链路上可见；生产环境建议改用 SSH".to_string(),
    )));
    em.ok("TELNET", format!("会话已建立 · {host_text}"));

    let mut stream = stream;
    let mut parser = TelnetParser::default();
    let mut cols = req.cols.max(20);
    let mut rows = req.rows.max(4);
    let mut buf = [0u8; 4096];
    let mut sent_naws = false;

    loop {
        if em.cancelled() {
            close(em, "会话已由用户断开".to_string(), true);
            return;
        }

        // ── ① 处理待发送的输入 ──
        loop {
            match in_rx.try_recv() {
                Ok(SessionInput::Data(d)) => {
                    let mut out = Vec::with_capacity(d.len() + 8);
                    escape_iac(&d, &mut out);
                    if let Err(e) = stream.write_all(&out) {
                        close(em, format!("发送失败：{e}"), false);
                        return;
                    }
                }
                Ok(SessionInput::Resize { cols: c, rows: r }) => {
                    cols = c.max(20);
                    rows = r.max(4);
                    let naws = naws_payload(cols, rows);
                    if let Err(e) = stream.write_all(&naws) {
                        close(em, format!("发送窗口尺寸失败：{e}"), false);
                        return;
                    }
                }
                Ok(SessionInput::Close) => {
                    close(em, "会话已由用户断开".to_string(), true);
                    return;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    // 界面层已丢弃句柄 → 正常收尾
                    close(em, "会话已关闭".to_string(), true);
                    return;
                }
            }
        }

        // ── ② 读取对端数据 ──
        match stream.read(&mut buf) {
            Ok(0) => {
                close(em, "对端已关闭连接".to_string(), true);
                return;
            }
            Ok(n) => {
                let (data, reply) = parser.feed(&buf[..n]);
                if !reply.is_empty() {
                    if let Err(e) = stream.write_all(&reply) {
                        close(em, format!("协商回复失败：{e}"), false);
                        return;
                    }
                }
                // 首次收到 DO NAWS 之后才允许上报尺寸；此处额外处理「协商尚未
                // 发生但用户已改过窗口」的情形：UI 的 Resize 已单独发出，故不必重复。
                if parser.naws_accepted && !sent_naws {
                    sent_naws = true;
                    let _ = stream.write_all(&naws_payload(cols, rows));
                }
                for note in parser.take_notes() {
                    em.send(Event::Session(SessionEvent::Note(note)));
                }
                if parser.server_echo_changed {
                    parser.server_echo_changed = false;
                    em.send(Event::Session(SessionEvent::Note(format!(
                        "服务端回显：{}",
                        if parser.server_echo { "启用" } else { "关闭" }
                    ))));
                }
                if !data.is_empty() {
                    em.send(Event::Session(SessionEvent::Data(data)));
                }
            }
            Err(e) => match e.kind() {
                ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted => {}
                _ => {
                    close(em, format!("读取失败：{e}"), false);
                    return;
                }
            },
        }
    }
}

fn close(em: &Emitter, reason: String, ok: bool) {
    if ok {
        em.warn("TELNET", reason.clone());
    } else {
        em.err("TELNET", reason.clone());
    }
    em.send(Event::Session(SessionEvent::State(reason.clone())));
    em.send(Event::Session(SessionEvent::Closed { reason, ok }));
}

/// 数据中的 `0xFF` 必须双写（RFC 854 §「转义」），否则会被对端当作命令前缀。
fn escape_iac(data: &[u8], out: &mut Vec<u8>) {
    for b in data {
        out.push(*b);
        if *b == IAC {
            out.push(IAC);
        }
    }
}

/// NAWS 子协商报文：`IAC SB 31 宽高4字节 IAC SE`。
///
/// 尺寸被夹到 1..=500，因此不会出现需要转义的 `0xFF` 字节。
fn naws_payload(cols: usize, rows: usize) -> Vec<u8> {
    let c = cols.clamp(1, 500) as u16;
    let r = rows.clamp(1, 300) as u16;
    vec![
        IAC,
        SB,
        OPT_NAWS,
        (c >> 8) as u8,
        (c & 0xFF) as u8,
        (r >> 8) as u8,
        (r & 0xFF) as u8,
        IAC,
        SE,
    ]
}

/// 终端类型子协商回复：`IAC SB 24 0 "XTERM-256COLOR" IAC SE`。
fn ttype_payload() -> Vec<u8> {
    let mut v = vec![IAC, SB, OPT_TTYPE, 0]; // 0 = IS
    v.extend_from_slice(TERM_TYPE.as_bytes());
    v.push(IAC);
    v.push(SE);
    v
}

// ───────────────────────────── 协商解析器 ─────────────────────────────

/// 解析器内部状态。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
enum PState {
    #[default]
    Data,
    /// 收到 `IAC`，等命令字节
    Iac,
    /// 收到 `WILL`/`WONT`/`DO`/`DONT`，等选项字节
    Verb(u8),
    /// 子协商：等选项字节
    SbOption,
    /// 子协商数据中
    SbData,
    /// 子协商数据中遇到 `IAC`
    SbIac,
}

/// Telnet 协商状态机：把原始字节流拆成「对端数据」与「需要回发的协商字节」。
///
/// 与 `core::term` 的分工：本解析器**只处理 Telnet 协议层**，产出的数据字节
/// 原样交给终端模型；终端转义（ANSI）完全不在这里解释。
#[derive(Default)]
pub struct TelnetParser {
    state: PState,
    /// 当前子协商的选项号
    sb_option: u8,
    /// 子协商已收到的数据
    sb_data: Vec<u8>,
    /// 服务端是否负责回显（`WILL ECHO` 被接受）
    pub server_echo: bool,
    /// 本批次是否改变了回显状态
    pub server_echo_changed: bool,
    /// 是否已接受 NAWS
    pub naws_accepted: bool,
    notes: Vec<String>,
}

impl TelnetParser {
    /// 喂入一批字节，返回 `(对端数据, 需回发的协商字节)`。
    pub fn feed(&mut self, input: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut data = Vec::with_capacity(input.len());
        let mut reply = Vec::new();
        for b in input {
            let b = *b;
            match self.state {
                PState::Data => {
                    if b == IAC {
                        self.state = PState::Iac;
                    } else {
                        data.push(b);
                    }
                }
                PState::Iac => match b {
                    IAC => {
                        data.push(IAC);
                        self.state = PState::Data;
                    }
                    WILL | WONT | DO | DONT => self.state = PState::Verb(b),
                    SB => {
                        self.sb_data.clear();
                        self.state = PState::SbOption;
                    }
                    // NOP / GA / DM / EC / EL / AYT 等：无载荷或无需应答，忽略
                    _ => self.state = PState::Data,
                },
                PState::Verb(verb) => {
                    self.negotiate(verb, b, &mut reply);
                    self.state = PState::Data;
                }
                PState::SbOption => {
                    self.sb_option = b;
                    self.state = PState::SbData;
                }
                PState::SbData => {
                    if b == IAC {
                        self.state = PState::SbIac;
                    } else {
                        self.sb_data.push(b);
                    }
                }
                PState::SbIac => {
                    if b == SE {
                        self.subnegotiate(&mut reply);
                        self.state = PState::Data;
                    } else if b == IAC {
                        self.sb_data.push(IAC);
                        self.state = PState::SbData;
                    } else {
                        // 非法序列：丢弃本次子协商，回到数据态（不崩、不刷屏）
                        self.notes.push("收到畸形的 Telnet 子协商序列，已忽略".to_string());
                        self.state = PState::Data;
                    }
                }
            }
        }
        (data, reply)
    }

    fn take_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
    }

    /// 选项协商：只被动回应，见模块头「协商策略」。
    fn negotiate(&mut self, verb: u8, option: u8, reply: &mut Vec<u8>) {
        match verb {
            WILL => {
                // 服务端愿意启用某选项
                let accept = matches!(option, OPT_ECHO | OPT_SGA);
                if accept {
                    reply.extend_from_slice(&[IAC, DO, option]);
                    if option == OPT_ECHO && !self.server_echo {
                        self.server_echo = true;
                        self.server_echo_changed = true;
                    }
                    if option == OPT_SGA {
                        self.notes.push("已启用抑制 Go-Ahead（SGA）".to_string());
                    }
                } else {
                    reply.extend_from_slice(&[IAC, DONT, option]);
                }
            }
            WONT => {
                if option == OPT_ECHO && self.server_echo {
                    self.server_echo = false;
                    self.server_echo_changed = true;
                }
                // 对 `WONT` 明确回 `DONT`，避免某些设备持续重试
                reply.extend_from_slice(&[IAC, DONT, option]);
            }
            DO => {
                let accept = matches!(option, OPT_TTYPE | OPT_NAWS | OPT_SGA);
                if accept {
                    reply.extend_from_slice(&[IAC, WILL, option]);
                    if option == OPT_NAWS {
                        self.naws_accepted = true;
                        self.notes.push("服务端请求窗口尺寸（NAWS），已启用".to_string());
                    }
                    if option == OPT_TTYPE {
                        self.notes.push("服务端请求终端类型，将上报 ".to_string() + TERM_TYPE);
                    }
                } else {
                    reply.extend_from_slice(&[IAC, WONT, option]);
                }
            }
            DONT => {
                reply.extend_from_slice(&[IAC, WONT, option]);
                if option == OPT_NAWS {
                    self.naws_accepted = false;
                }
            }
            _ => {}
        }
    }

    /// 子协商：只实现「服务端索取终端类型」这一条（其余忽略）。
    fn subnegotiate(&mut self, reply: &mut Vec<u8>) {
        match self.sb_option {
            OPT_TTYPE => {
                // 数据为 `1`（SEND）时上报终端类型
                if self.sb_data.first().copied() == Some(1) {
                    reply.extend_from_slice(&ttype_payload());
                }
            }
            // 其它子协商（NEW-ENVIRON / CHARSET / LINEMODE…）一律忽略：
            // 不支持的选项不回应，比以错误内容回应更安全。
            _ => {}
        }
        self.sb_data.clear();
    }
}

// ───────────────────────────── 测试 ─────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_data_passes_through() {
        let mut p = TelnetParser::default();
        let (data, reply) = p.feed(b"hello\r\n");
        assert_eq!(data, b"hello\r\n");
        assert!(reply.is_empty());
    }

    #[test]
    fn escaped_iac_becomes_single_byte() {
        let mut p = TelnetParser::default();
        // 线上 `FF FF` 表示数据里的一个 0xFF
        let (data, _) = p.feed(&[0x41, IAC, IAC, 0x42]);
        assert_eq!(data, vec![0x41, 0xFF, 0x42]);
    }

    #[test]
    fn send_escapes_iac() {
        let mut out = Vec::new();
        escape_iac(&[0x41, 0xFF, 0x42], &mut out);
        assert_eq!(out, vec![0x41, IAC, IAC, 0x42]);
    }

    #[test]
    fn responds_to_will_echo_with_do() {
        let mut p = TelnetParser::default();
        let (_, reply) = p.feed(&[IAC, WILL, OPT_ECHO]);
        assert_eq!(reply, vec![IAC, DO, OPT_ECHO]);
        assert!(p.server_echo, "服务端回显必须被记录");
        assert!(p.server_echo_changed);
    }

    #[test]
    fn rejects_unknown_will_with_dont() {
        let mut p = TelnetParser::default();
        let (_, reply) = p.feed(&[IAC, WILL, 99]);
        assert_eq!(reply, vec![IAC, DONT, 99]);
        assert!(!p.server_echo);
    }

    #[test]
    fn accepts_ttype_and_naws_requests() {
        let mut p = TelnetParser::default();
        let (_, reply) = p.feed(&[IAC, DO, OPT_TTYPE]);
        assert_eq!(reply, vec![IAC, WILL, OPT_TTYPE]);
        let (_, reply) = p.feed(&[IAC, DO, OPT_NAWS]);
        assert_eq!(reply, vec![IAC, WILL, OPT_NAWS]);
        assert!(p.naws_accepted);
    }

    #[test]
    fn rejects_unknown_do_with_wont() {
        let mut p = TelnetParser::default();
        let (_, reply) = p.feed(&[IAC, DO, 77]);
        assert_eq!(reply, vec![IAC, WONT, 77]);
        assert!(!p.naws_accepted);
    }

    #[test]
    fn ttype_subnegotiation_replies_with_terminal_name() {
        let mut p = TelnetParser::default();
        // IAC SB TTYPE 1 IAC SE   （1 = SEND）
        let (_, reply) = p.feed(&[IAC, SB, OPT_TTYPE, 1, IAC, SE]);
        let expect = ttype_payload();
        assert_eq!(reply, expect);
        let s = String::from_utf8_lossy(&reply);
        assert!(s.contains(TERM_TYPE));
    }

    #[test]
    fn unknown_subnegotiation_is_ignored() {
        let mut p = TelnetParser::default();
        let (_, reply) = p.feed(&[IAC, SB, 39, 1, 2, 3, IAC, SE]);
        assert!(reply.is_empty(), "不支持的子协商不得产生应答");
    }

    #[test]
    fn negotiation_split_across_feeds() {
        let mut p = TelnetParser::default();
        let (d1, r1) = p.feed(&[IAC]);
        assert!(d1.is_empty() && r1.is_empty());
        let (d2, r2) = p.feed(&[DO, OPT_NAWS]);
        assert!(d2.is_empty());
        assert_eq!(r2, vec![IAC, WILL, OPT_NAWS]);
    }

    #[test]
    fn data_around_commands_is_preserved() {
        let mut p = TelnetParser::default();
        let (data, reply) = p.feed(&[b'A', IAC, WILL, OPT_ECHO, b'B']);
        assert_eq!(data, b"AB");
        assert_eq!(reply, vec![IAC, DO, OPT_ECHO]);
    }

    #[test]
    fn malformed_subnegotiation_does_not_panic() {
        let mut p = TelnetParser::default();
        // IAC SB 31 然后遇到 IAC 后跟一个非 SE/IAC 的字节
        let (_, reply) = p.feed(&[IAC, SB, OPT_NAWS, 0x01, IAC, 0x05, b'Z']);
        assert!(reply.is_empty());
        let notes = p.take_notes();
        assert!(notes.iter().any(|n| n.contains("畸形")));
    }

    #[test]
    fn naws_payload_encodes_size_big_endian() {
        let v = naws_payload(80, 24);
        assert_eq!(v, vec![IAC, SB, OPT_NAWS, 0, 80, 0, 24, IAC, SE]);
        let v = naws_payload(300, 50);
        assert_eq!(v[3], 1); // 300 >> 8
        assert_eq!(v[4], 44); // 300 & 0xFF
    }

    #[test]
    fn server_echo_toggle_is_reported() {
        let mut p = TelnetParser::default();
        p.feed(&[IAC, WILL, OPT_ECHO]);
        assert!(p.server_echo && p.server_echo_changed);
        p.server_echo_changed = false;
        p.feed(&[IAC, WONT, OPT_ECHO]);
        assert!(!p.server_echo && p.server_echo_changed);
    }
}
