//! SSH 会话引擎 —— 把传输层、认证与通道串成一条可用的交互式会话。
//!
//! 与 `scan::telnet` 同构：跑在一条自管线程里，**只**通过事件通道与界面通信，
//! 因此界面永不被网络 I/O 阻塞。区别在于本引擎前面多了完整的 SSH 握手。
//!
//! # 主机密钥策略（TOFU）
//!
//! * **首次见到** → 记录指纹并在日志中明确写出（这样"首次连接被中间人替换"
//!   至少留下可核对的痕迹）；
//! * **指纹一致** → 放行；
//! * **指纹变化** → **立即中止**，并把新旧指纹一并上报。
//!
//! 第三条是刻意的"宁可连不上也不静默继续"：服务器重装、密钥轮换与中间人攻击
//! 在协议层无法区分，把判断权交给使用者，并给出可执行的下一步
//! （核对后删除 `NetBox-ssh-known-hosts.txt` 中对应行即可重新信任）。

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::core::addr::NetAddr;
use crate::core::scheduler::{ActiveJob, Emitter, Event, StageProgress};
use crate::core::session::{SessionEvent, SessionHandle, SessionInput, SessionKind};
use crate::core::types::Module;

use super::auth::{self, AuthMethod};
use super::known_hosts::{HostKeyCheck, KnownHosts};
use super::transport::Transport;
use super::wire::{Reader, Writer};
use super::{
    SshError, MSG_CHANNEL_CLOSE, MSG_CHANNEL_DATA, MSG_CHANNEL_EOF, MSG_CHANNEL_EXTENDED_DATA,
    MSG_CHANNEL_FAILURE, MSG_CHANNEL_OPEN, MSG_CHANNEL_OPEN_CONFIRMATION,
    MSG_CHANNEL_OPEN_FAILURE, MSG_CHANNEL_REQUEST, MSG_CHANNEL_SUCCESS, MSG_CHANNEL_WINDOW_ADJUST,
    MSG_DISCONNECT, MSG_GLOBAL_REQUEST, MSG_IGNORE, MSG_REQUEST_FAILURE, MSG_REQUEST_SUCCESS,
};

/// 本端声明的接收窗口（2 MiB）。窗口越大，往返补偿越少，吞吐越好；
/// 代价只是内存中的一个计数，因此取一个偏大的值。
const LOCAL_WINDOW: u32 = 2 * 1024 * 1024;
/// 剩余窗口低于此值时补发 `CHANNEL_WINDOW_ADJUST`。
const WINDOW_REFILL_THRESHOLD: u32 = 1024 * 1024;
/// 本端愿意接受的单个通道数据包上限。
const LOCAL_MAX_PACKET: u32 = 32 * 1024;

/// 建立 SSH 会话所需的参数。
pub struct SshRequest {
    pub host: NetAddr,
    pub port: u16,
    pub user: String,
    pub password: String,
    pub cols: usize,
    pub rows: usize,
    /// 上报给服务端的终端类型（影响远端程序如何排版与上色）
    pub term_type: String,
    pub connect_timeout_ms: u64,
}

/// 启动 SSH 会话。
pub fn start(req: SshRequest) -> SessionHandle {
    let (tx, rx) = channel::<Event>();
    let (in_tx, in_rx) = channel::<SessionInput>();
    let cancel = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicUsize::new(0));
    let stage = Arc::new(Mutex::new(StageProgress {
        name: "SSH 会话".to_string(),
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
        SessionKind::Ssh,
        in_tx,
    )
}

fn run(req: SshRequest, em: &Emitter, in_rx: Receiver<SessionInput>) {
    let target = format!("{}:{}", req.host, req.port);
    let state = |s: String| Event::Session(SessionEvent::State(s));
    let note = |s: String| Event::Session(SessionEvent::Note(s));

    em.send(state(format!("正在连接 {target}")));
    let timeout = Duration::from_millis(req.connect_timeout_ms.clamp(1_000, 30_000));

    // ── ① TCP + 握手 ──
    let mut t = match Transport::connect(req.host, req.port, timeout) {
        Ok(t) => t,
        Err(e) => {
            close(em, format!("连接 {target} 失败：{e}"), false);
            return;
        }
    };

    let mut known = KnownHosts::load();
    {
        let known_path = known.path().display().to_string();
        let mut refused: Option<String> = None;
        let user = req.user.clone();
        let res = t.handshake(&mut |hk_type: &str, fp: &str| {
            match known.check(&target, hk_type, fp) {
                HostKeyCheck::Match => {
                    em.send(note(format!("主机密钥已核对（{hk_type} {fp}）")));
                    Ok(true)
                }
                HostKeyCheck::Unknown => {
                    if let Err(e) = known.remember(&target, hk_type, fp) {
                        em.send(note(format!("警告：无法写入已知主机文件（{e}）")));
                    }
                    em.send(note(format!(
                        "首次连接，已记录主机密钥指纹（{hk_type} {fp}）；记录文件：{known_path}"
                    )));
                    Ok(true)
                }
                HostKeyCheck::Changed { known: old } => {
                    let msg = format!(
                        "❌ 主机密钥已变更！{target}\n  先前：{old}\n  现在：{hk_type} {fp}\n\
                         服务器重装、密钥轮换或中间人攻击都会呈现这一现象，无法自动区分。\n\
                         确认无误后，删除 {known_path} 中对应行即可重新信任。"
                    );
                    refused = Some(msg.clone());
                    em.err("SSH", msg);
                    Ok(false)
                }
            }
        });
        if let Err(e) = res {
            let why = refused.clone().unwrap_or_else(|| e.to_string());
            close(em, format!("握手失败：{why}"), false);
            return;
        }
        em.send(note(t.banner_line()));
        let _ = user;
    }
    em.send(state(format!("已连接 {target}（已加密）")));

    // ── ② 认证 ──
    em.send(state(format!("正在认证用户 {}", req.user)));
    let method = AuthMethod::Password(req.password.clone());
    match auth::authenticate(&mut t, &req.user, &method) {
        Ok(report) => {
            for b in &report.banners {
                em.send(note(format!("服务端横幅：{b}")));
            }
            em.ok(
                "SSH",
                format!(
                    "认证成功（方式 {}）· 用户 {}",
                    report.used.as_deref().unwrap_or("?"),
                    req.user
                ),
            );
        }
        Err(e) => {
            close(em, format!("认证未通过：{e}"), false);
            return;
        }
    }

    // ── ③ 打开会话通道 ──
    t.set_read_timeout(Some(Duration::from_millis(300)));
    let (local_id, remote_id, remote_window, remote_max_packet) = match open_session(&mut t) {
        Ok(v) => v,
        Err(e) => {
            close(em, format!("打开会话通道失败：{e}"), false);
            return;
        }
    };
    em.send(note(format!(
        "会话通道已建立（本地 {local_id} / 远端 {remote_id}）· 远端窗口 {remote_window} 字节 / 单包上限 {remote_max_packet}"
    )));

    // ── ④ PTY 与 shell ──
    let cols = req.cols.max(20) as u32;
    let rows = req.rows.max(4) as u32;
    if let Err(e) = request_pty(&mut t, em, remote_id, &req.term_type, cols, rows) {
        em.send(note(format!(
            "提示：PTY 申请未成功（{e}），远端可能以无终端模式运行"
        )));
    }
    if let Err(e) = request_shell(&mut t, em, remote_id) {
        close(em, format!("申请交互式 shell 失败：{e}"), false);
        return;
    }
    em.send(state(format!("会话就绪 · {target}")));

    // ── ⑤ 数据泵 ──
    pump(
        em,
        &mut t,
        in_rx,
        SessionCtx {
            local_id,
            remote_id,
            remote_window,
            remote_max_packet: remote_max_packet.max(1024),
            local_window: LOCAL_WINDOW,
            cols,
            rows,
        },
        target,
    );
}

/// 数据泵运行所需的可变状态。
struct SessionCtx {
    local_id: u32,
    remote_id: u32,
    /// 服务端允许我们发送的剩余字节数
    remote_window: u32,
    remote_max_packet: u32,
    /// 我们允许服务端发送的剩余字节数
    local_window: u32,
    cols: u32,
    rows: u32,
}

fn pump(
    em: &Emitter,
    t: &mut Transport,
    in_rx: Receiver<SessionInput>,
    mut ctx: SessionCtx,
    target: String,
) {
    let mut pending: VecDeque<Vec<u8>> = VecDeque::new();

    loop {
        if em.cancelled() {
            let _ = t.write_packet(&build_close(ctx.remote_id));
            close(em, "会话已由用户断开".to_string(), true);
            return;
        }

        // ① 处理界面输入
        loop {
            match in_rx.try_recv() {
                Ok(SessionInput::Data(d)) => {
                    for chunk in d.chunks(ctx.remote_max_packet as usize) {
                        pending.push_back(chunk.to_vec());
                    }
                }
                Ok(SessionInput::Resize { cols, rows }) => {
                    ctx.cols = cols.max(20) as u32;
                    ctx.rows = rows.max(4) as u32;
                    let pkt = build_window_change(ctx.remote_id, ctx.cols, ctx.rows);
                    if let Err(e) = t.write_packet(&pkt) {
                        close(em, format!("发送窗口尺寸失败：{e}"), false);
                        return;
                    }
                }
                Ok(SessionInput::Close) => {
                    let _ = t.write_packet(&build_close(ctx.remote_id));
                    close(em, "会话已由用户断开".to_string(), true);
                    return;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    close(em, "会话已关闭".to_string(), true);
                    return;
                }
            }
        }

        // ② 在窗口允许范围内发送积压数据
        while let Some(front) = pending.front() {
            if (front.len() as u32) > ctx.remote_window || ctx.remote_window == 0 {
                break;
            }
            let data = pending.pop_front().unwrap_or_default();
            let n = data.len() as u32;
            let pkt = build_channel_data(ctx.remote_id, &data);
            if let Err(e) = t.write_packet(&pkt) {
                close(em, format!("发送数据失败：{e}"), false);
                return;
            }
            ctx.remote_window -= n;
        }

        // ③ 读取对端报文
        match t.read_packet() {
            Ok(pkt) => {
                if let Some(ev) = handle_packet(em, t, &pkt, &mut ctx) {
                    match ev {
                        PumpFlow::Continue => {}
                        PumpFlow::Closed(reason, ok) => {
                            close(em, reason, ok);
                            return;
                        }
                    }
                }
            }
            Err(SshError::Io(m)) if m == "WouldBlock" => {}
            Err(e) => {
                close(em, format!("{target} 会话中断：{e}"), false);
                return;
            }
        }
    }
}

enum PumpFlow {
    Continue,
    Closed(String, bool),
}

/// 处理一个入站报文；返回 `Some(Closed)` 表示会话应结束。
fn handle_packet(
    em: &Emitter,
    t: &mut Transport,
    pkt: &[u8],
    ctx: &mut SessionCtx,
) -> Option<PumpFlow> {
    let msg = pkt.first().copied().unwrap_or(0);
    match msg {
        MSG_CHANNEL_DATA | MSG_CHANNEL_EXTENDED_DATA => {
            let mut r = Reader::new(pkt);
            let _ = r.byte();
            let _chan = r.u32().ok()?;
            // 扩展数据（stderr）前面多一个 uint32 类型字段
            if msg == MSG_CHANNEL_EXTENDED_DATA {
                let _ = r.u32();
            }
            let data = r.string().ok()?;
            let n = data.len() as u32;
            em.send(Event::Session(SessionEvent::Data(data.to_vec())));

            // 窗口补偿
            ctx.local_window = ctx.local_window.saturating_sub(n);
            if ctx.local_window < WINDOW_REFILL_THRESHOLD {
                let add = LOCAL_WINDOW - ctx.local_window;
                let mut w = Writer::new_msg(MSG_CHANNEL_WINDOW_ADJUST);
                w.u32(ctx.remote_id);
                w.u32(add);
                if let Err(e) = t.write_packet(w.as_slice()) {
                    return Some(PumpFlow::Closed(format!("调整接收窗口失败：{e}"), false));
                }
                ctx.local_window += add;
            }
            Some(PumpFlow::Continue)
        }
        MSG_CHANNEL_WINDOW_ADJUST => {
            let mut r = Reader::new(pkt);
            let _ = r.byte();
            let _ = r.u32().ok()?;
            let add = r.u32().unwrap_or(0);
            ctx.remote_window = ctx.remote_window.saturating_add(add);
            Some(PumpFlow::Continue)
        }
        MSG_CHANNEL_EOF => {
            em.send(Event::Session(SessionEvent::Note(
                "对端已发送 EOF（不会再输出数据）".to_string(),
            )));
            Some(PumpFlow::Continue)
        }
        MSG_CHANNEL_CLOSE => Some(PumpFlow::Closed("对端已关闭会话通道".to_string(), true)),
        MSG_CHANNEL_REQUEST => {
            // 服务端可能请求 exit-status / 信号等；一律回"不支持"以免对端等待
            let mut r = Reader::new(pkt);
            let _ = r.byte();
            let _ = r.u32();
            let req_name = r.utf8().unwrap_or_default();
            let want_reply = r.boolean().unwrap_or(false);
            if req_name == "exit-status" {
                let code = r.u32().unwrap_or(0);
                em.send(Event::Session(SessionEvent::Note(format!(
                    "远端退出码 {code}"
                ))));
            }
            if want_reply {
                let mut w = Writer::new_msg(MSG_CHANNEL_FAILURE);
                w.u32(ctx.remote_id);
                let _ = t.write_packet(w.as_slice());
            }
            Some(PumpFlow::Continue)
        }
        MSG_GLOBAL_REQUEST => {
            let mut r = Reader::new(pkt);
            let _ = r.byte();
            let _name = r.utf8().unwrap_or_default();
            let want_reply = r.boolean().unwrap_or(false);
            if want_reply {
                let w = Writer::new_msg(MSG_REQUEST_FAILURE);
                let _ = t.write_packet(w.as_slice());
            }
            Some(PumpFlow::Continue)
        }
        MSG_DISCONNECT => {
            let mut r = Reader::new(pkt);
            let _ = r.byte();
            let code = r.u32().unwrap_or(0);
            let desc = r.utf8().unwrap_or_default();
            Some(PumpFlow::Closed(
                format!("对端断开连接（代码 {code}）：{desc}"),
                false,
            ))
        }
        MSG_CHANNEL_SUCCESS | MSG_REQUEST_SUCCESS | MSG_IGNORE => Some(PumpFlow::Continue),
        MSG_CHANNEL_OPEN | MSG_CHANNEL_OPEN_CONFIRMATION | MSG_CHANNEL_OPEN_FAILURE => {
            Some(PumpFlow::Continue)
        }
        _ => Some(PumpFlow::Continue),
    }
}

// ───────────────────────────── 通道原语 ─────────────────────────────

fn open_session(t: &mut Transport) -> Result<(u32, u32, u32, u32), SshError> {
    let local_id = 0u32;
    let mut w = Writer::new_msg(MSG_CHANNEL_OPEN);
    w.utf8("session");
    w.u32(local_id);
    w.u32(LOCAL_WINDOW);
    w.u32(LOCAL_MAX_PACKET);
    t.write_packet(w.as_slice())?;

    for _ in 0..8 {
        let pkt = t.read_packet()?;
        match pkt.first().copied() {
            Some(MSG_CHANNEL_OPEN_CONFIRMATION) => {
                let mut r = Reader::new(&pkt);
                let _ = r.byte();
                let _recipient = r.u32()?;
                let remote_id = r.u32()?;
                let window = r.u32()?;
                let max_packet = r.u32()?;
                return Ok((local_id, remote_id, window, max_packet));
            }
            Some(MSG_CHANNEL_OPEN_FAILURE) => {
                let mut r = Reader::new(&pkt);
                let _ = r.byte();
                let _ = r.u32();
                let code = r.u32().unwrap_or(0);
                let desc = r.utf8().unwrap_or_default();
                return Err(SshError::Protocol(format!(
                    "服务端拒绝打开通道（代码 {code}）：{desc}"
                )));
            }
            Some(MSG_IGNORE) => continue,
            other => {
                return Err(SshError::Protocol(format!(
                    "期待 CHANNEL_OPEN_CONFIRMATION(91)，收到 {}",
                    other.unwrap_or(0)
                )))
            }
        }
    }
    Err(SshError::Protocol("打开通道阶段超过最大交互轮次".to_string()))
}

fn request_pty(
    t: &mut Transport,
    em: &Emitter,
    remote_id: u32,
    term: &str,
    cols: u32,
    rows: u32,
) -> Result<(), SshError> {
    let mut w = Writer::new_msg(MSG_CHANNEL_REQUEST);
    w.u32(remote_id);
    w.utf8("pty-req");
    w.boolean(true);
    w.utf8(term);
    w.u32(cols);
    w.u32(rows);
    w.u32(0); // 像素宽（按字符数即可）
    w.u32(0); // 像素高
    // 终端模式串：仅以 TTY_OP_END 结束（表示不修改任何特殊字符）
    w.string(&[0]);
    t.write_packet(w.as_slice())?;
    wait_channel_reply(t, em, "pty-req")
}

fn request_shell(t: &mut Transport, em: &Emitter, remote_id: u32) -> Result<(), SshError> {
    let mut w = Writer::new_msg(MSG_CHANNEL_REQUEST);
    w.u32(remote_id);
    w.utf8("shell");
    w.boolean(true);
    t.write_packet(w.as_slice())?;
    wait_channel_reply(t, em, "shell")
}

/// 等待 `CHANNEL_SUCCESS` / `CHANNEL_FAILURE`。
///
/// 期间若收到通道数据必须**照常转发**：不少设备在批准 `shell` 之前就推送
/// MOTD 或登录提示，丢弃它们会让用户以为"连上了但界面全空"。
fn wait_channel_reply(t: &mut Transport, em: &Emitter, what: &str) -> Result<(), SshError> {
    for _ in 0..16 {
        let pkt = t.read_packet()?;
        match pkt.first().copied() {
            Some(MSG_CHANNEL_SUCCESS) => return Ok(()),
            Some(MSG_CHANNEL_FAILURE) => {
                return Err(SshError::Protocol(format!("服务端拒绝 {what} 请求")))
            }
            Some(MSG_CHANNEL_DATA) | Some(MSG_CHANNEL_EXTENDED_DATA) => {
                let mut r = Reader::new(&pkt);
                let _ = r.byte();
                let _ = r.u32();
                if pkt.first().copied() == Some(MSG_CHANNEL_EXTENDED_DATA) {
                    let _ = r.u32();
                }
                if let Ok(d) = r.string() {
                    em.send(Event::Session(SessionEvent::Data(d.to_vec())));
                }
            }
            Some(MSG_IGNORE) | Some(MSG_CHANNEL_REQUEST) => continue,
            other => {
                return Err(SshError::Protocol(format!(
                    "等待 {what} 回复时收到报文 {}",
                    other.unwrap_or(0)
                )))
            }
        }
    }
    Err(SshError::Protocol(format!("等待 {what} 回复超时")))
}

fn build_channel_data(remote_id: u32, data: &[u8]) -> Vec<u8> {
    let mut w = Writer::new_msg(MSG_CHANNEL_DATA);
    w.u32(remote_id);
    w.string(data);
    w.into_vec()
}

fn build_window_change(remote_id: u32, cols: u32, rows: u32) -> Vec<u8> {
    let mut w = Writer::new_msg(MSG_CHANNEL_REQUEST);
    w.u32(remote_id);
    w.utf8("window-change");
    w.boolean(false); // 不需要回复
    w.u32(cols);
    w.u32(rows);
    w.u32(0);
    w.u32(0);
    w.into_vec()
}

fn build_close(remote_id: u32) -> Vec<u8> {
    let mut w = Writer::new_msg(MSG_CHANNEL_CLOSE);
    w.u32(remote_id);
    w.into_vec()
}

fn close(em: &Emitter, reason: String, ok: bool) {
    if ok {
        em.warn("SSH", reason.clone());
    } else {
        em.err("SSH", reason.clone());
    }
    em.send(Event::Session(SessionEvent::State(reason.clone())));
    em.send(Event::Session(SessionEvent::Closed { reason, ok }));
}

// ───────────────────────────── 测试 ─────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_data_layout() {
        let p = build_channel_data(7, b"abc");
        let mut r = Reader::new(&p);
        assert_eq!(r.byte().unwrap(), MSG_CHANNEL_DATA);
        assert_eq!(r.u32().unwrap(), 7);
        assert_eq!(r.string().unwrap(), b"abc");
        assert!(r.is_empty());
    }

    #[test]
    fn window_change_is_fire_and_forget() {
        let p = build_window_change(3, 120, 40);
        let mut r = Reader::new(&p);
        assert_eq!(r.byte().unwrap(), MSG_CHANNEL_REQUEST);
        assert_eq!(r.u32().unwrap(), 3);
        assert_eq!(r.utf8().unwrap(), "window-change");
        assert!(!r.boolean().unwrap(), "尺寸变更不应要求回复");
        assert_eq!(r.u32().unwrap(), 120);
        assert_eq!(r.u32().unwrap(), 40);
    }

    #[test]
    fn close_message_layout() {
        let p = build_close(11);
        assert_eq!(p, vec![MSG_CHANNEL_CLOSE, 0, 0, 0, 11]);
    }

    #[test]
    fn pty_request_declares_terminal_and_modes() {
        // 直接构造同构报文，核对字段顺序（与 request_pty 的实现保持一致）
        let mut w = Writer::new_msg(MSG_CHANNEL_REQUEST);
        w.u32(5);
        w.utf8("pty-req");
        w.boolean(true);
        w.utf8("xterm-256color");
        w.u32(80);
        w.u32(24);
        w.u32(0);
        w.u32(0);
        w.string(&[0]);
        let p = w.into_vec();
        let mut r = Reader::new(&p);
        assert_eq!(r.byte().unwrap(), MSG_CHANNEL_REQUEST);
        assert_eq!(r.u32().unwrap(), 5);
        assert_eq!(r.utf8().unwrap(), "pty-req");
        assert!(r.boolean().unwrap());
        assert_eq!(r.utf8().unwrap(), "xterm-256color");
        assert_eq!(r.u32().unwrap(), 80);
        assert_eq!(r.u32().unwrap(), 24);
        assert_eq!(r.u32().unwrap(), 0);
        assert_eq!(r.u32().unwrap(), 0);
        assert_eq!(r.string().unwrap(), &[0]);
        assert!(r.is_empty());
    }
}
