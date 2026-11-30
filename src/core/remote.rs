//! 远程会话状态机（Telnet 与 SSH 共用）。
//!
//! 本模块只负责**状态与终端语义**，不碰任何网络：会话线程由 `scan::telnet` /
//! `core::ssh::client` 提供，界面层负责把两者接起来。这样分的理由是——
//! 两条链路除了"把字节送进来、把字节送出去"之外，其余（回显、清屏、翻页、
//! 行编辑、历史、状态文案）完全一致，必须只有一份实现才不会各自跑偏。
//!
//! # 本地回显的判据
//!
//! Telnet 的 `WILL ECHO` 表示**由服务端回显**：此时终端必须停止本地回显，
//! 否则用户每敲一个字符都会看到两遍。SSH 则总是由 PTY 回显。因此本状态维护
//! [`RemoteState::server_echo`]，Telnet 引擎在协商时更新它。

// 本模块是远程会话的**状态机 API 面**：终端语义（回显、翻页、清屏、行编辑、
// 诊断、导出）成组提供，界面按需取用。个别方法当前未被视图调用
// （如 `notes_text` 供导出功能使用、`note` 供后续的"会话记录"面板使用），
// 属有意保留的成套接口，故在此豁免 dead_code；不放宽其它 lint。
#![allow(dead_code)]

use crate::core::session::{SessionHandle, SessionKind};
use crate::core::term::{LineEditor, Term, COLS_MAX, COLS_MIN, ROWS_MAX, ROWS_MIN};

/// 会话诊断保留条数。
const NOTE_CAP: usize = 200;

/// 一次远程会话的全部界面状态。
pub struct RemoteState {
    pub kind: SessionKind,
    /// 目标地址输入（未连接时可编辑）
    pub host: String,
    /// 端口输入（文本形态，便于编辑中途的非法值）
    pub port_text: String,
    pub user: String,
    pub password: String,
    /// 上报给服务端的终端类型
    pub term_type: String,

    pub term: Term,
    pub editor: LineEditor,
    pub handle: Option<SessionHandle>,

    /// 状态文案（连接中 / 已就绪 / 已断开…）
    pub status: String,
    /// 是否处于已就绪状态（可发送输入）
    pub ready: bool,
    /// 服务端回显（Telnet 协商结果；SSH 恒为真）
    pub server_echo: bool,
    /// 会话诊断（协商过程、算法、告警…），最新的在末尾
    pub notes: Vec<String>,
    /// 向上滚动的行数；`0` 表示贴底跟随最新输出
    pub scroll: usize,
    /// 终端网格尺寸（由视图按实际可用像素计算后写入）
    pub cols: usize,
    pub rows: usize,
    /// 底部「整行输入」框的内容。
    ///
    /// 与终端区的**直通输入**并存，而非二选一：前者适合粘贴一条长命令
    /// （可编辑、可核对、有历史），后者适合交互式敲击与全屏程序。
    /// 两者最终都走同一条 `SessionInput::Data`，不存在两套发送路径。
    pub editor_input: String,
}

impl Default for RemoteState {
    fn default() -> Self {
        RemoteState::new()
    }
}

impl RemoteState {
    pub fn new() -> Self {
        RemoteState {
            kind: SessionKind::Ssh,
            host: String::new(),
            port_text: String::from("22"),
            user: String::from("root"),
            password: String::new(),
            term_type: String::from("xterm-256color"),
            term: Term::new(100, 30),
            editor: LineEditor::default(),
            handle: None,
            status: "未连接".to_string(),
            ready: false,
            server_echo: true,
            notes: Vec::new(),
            scroll: 0,
            cols: 100,
            rows: 30,
            editor_input: String::new(),
        }
    }

    /// 当前是否有一条活动会话。
    pub fn connected(&self) -> bool {
        self.handle.is_some()
    }

    /// 切换协议时同步默认端口 —— 只在端口仍是"另一协议的默认值"时才改，
    /// 避免把用户手填的自定义端口覆盖掉。
    pub fn set_kind(&mut self, kind: SessionKind) {
        if SessionKind::default_port(self.kind) == self.port_text.trim().parse().unwrap_or(0) {
            self.port_text = kind.default_port().to_string();
        }
        self.kind = kind;
    }

    pub fn port(&self) -> u16 {
        self.port_text
            .trim()
            .parse::<u16>()
            .unwrap_or_else(|_| self.kind.default_port())
    }

    /// 目标标识（用于提示与已知主机记录）。
    pub fn target(&self) -> String {
        format!("{}:{}", self.host.trim(), self.port())
    }

    /// 追加一条诊断。
    pub fn push_note(&mut self, s: impl Into<String>) {
        self.notes.push(s.into());
        if self.notes.len() > NOTE_CAP {
            let drop_n = self.notes.len() - NOTE_CAP;
            self.notes.drain(0..drop_n);
        }
    }

    /// 会话数据到达：喂进终端模型并贴底。
    pub fn feed(&mut self, data: &[u8]) {
        self.term.feed(data);
        // 新输出到达时回到贴底状态：用户若正在翻历史，强制跳回会打断阅读，
        // 因此只有"本来就在底部"时才跟随 —— 这是终端程序的通行做法。
        // （此处 `scroll == 0` 表示此前贴底。）
        if self.scroll > 0 {
            // 保持用户的阅读位置：行数增长会让绝对位置漂移，这里按新增行数补偿
            // 由视图处理，状态层只做夹取。
            self.clamp_scroll();
        }
    }

    /// 状态变更。
    pub fn on_state(&mut self, s: &str) {
        self.status = s.to_string();
        self.push_note(s);
    }

    /// 会话结束：回收句柄、复位可交互状态。
    pub fn on_closed(&mut self, reason: &str, ok: bool) {
        self.ready = false;
        self.handle = None;
        self.status = format!(
            "{}（{reason}）",
            if ok { "已断开" } else { "连接失败" }
        );
        self.push_note(self.status.clone());
        // 断线时把未提交的输入清掉，避免下次连接误发上一轮的残留
        self.editor.clear();
    }

    /// 发送原始字节（按键）。
    pub fn send(&mut self, bytes: Vec<u8>) -> bool {
        match &self.handle {
            Some(h) => h.send(crate::core::session::SessionInput::Data(bytes)),
            None => false,
        }
    }

    /// 提交当前输入行：本地回显 + 发送。
    ///
    /// 回显策略：服务端负责回显时不本地回显（否则字符重复）；本地回显时
    /// 立刻把内容写入终端并换行，让用户看到自己敲了什么。
    pub fn submit_line(&mut self) -> bool {
        let line = self.editor.take();
        let mut out = Vec::with_capacity(line.len() + 1);
        out.extend_from_slice(line.as_bytes());
        out.push(b'\n');
        if !self.server_echo {
            let echo = format!("{line}\r\n");
            self.term.feed(echo.as_bytes());
        }
        self.scroll = 0;
        self.send(out)
    }

    /// 提交底部输入框里的整行内容。
    ///
    /// 与 [`RemoteState::submit_line`] 的分工：后者面向"逐字符键入 + 本地行编辑"，
    /// 本方法面向"粘贴一条长命令"。两者的换行都按终端惯例用 `\r`。
    pub fn submit_input(&mut self) -> bool {
        let line = std::mem::take(&mut self.editor_input);
        if line.trim().is_empty() {
            return false;
        }
        let shown: String = line.chars().take(60).collect();
        self.push_note(format!("已发送：{shown}"));
        let mut out = line.into_bytes();
        out.push(b'\r');
        self.scroll = 0;
        self.send(out)
    }

    /// 发送单个控制字符（如 Ctrl-C / Ctrl-D / Tab）。
    pub fn send_control(&mut self, b: u8) -> bool {
        if !self.server_echo {
            // 让 ^C 之类的效果在本地也可见，便于确认按键生效
            self.push_note(format!("发送控制字符 0x{b:02x}"));
        }
        self.send(vec![b])
    }

    /// 请求断开。
    pub fn request_close(&mut self) {
        if let Some(h) = &mut self.handle {
            h.close();
        }
        self.ready = false;
        self.status = "正在断开…".to_string();
    }

    /// 调整终端尺寸；返回是否发生了实际变化。
    pub fn resize(&mut self, cols: usize, rows: usize) -> bool {
        let cols = cols.clamp(COLS_MIN, COLS_MAX);
        let rows = rows.clamp(ROWS_MIN, ROWS_MAX);
        if cols == self.cols && rows == self.rows {
            return false;
        }
        self.cols = cols;
        self.rows = rows;
        self.term.resize(cols, rows);
        self.clamp_scroll();
        true
    }

    /// 把会话层的尺寸变化通知给远端（Telnet 走 NAWS，SSH 走 window-change）。
    pub fn notify_resize(&mut self) {
        if let Some(h) = &self.handle {
            h.resize(self.cols, self.rows);
        }
    }

    /// 向上/向下滚动（正数向上翻历史）。
    pub fn scroll_by(&mut self, delta: i32) {
        let max = self.term.max_scroll();
        let cur = self.scroll as i64 + i64::from(delta);
        self.scroll = cur.clamp(0, max as i64) as usize;
    }

    fn clamp_scroll(&mut self) {
        self.scroll = self.scroll.min(self.term.max_scroll());
    }

    /// 清屏（同时清掉会话诊断之外的滚动历史）。
    pub fn clear_screen(&mut self) {
        self.term.clear();
        self.scroll = 0;
    }

    /// 终端全部文本（导出用）。
    pub fn text(&self) -> String {
        self.term.text()
    }

    /// 全程诊断文本（导出用）。
    pub fn notes_text(&self) -> String {
        self.notes.join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::session::SessionKind;

    #[test]
    fn default_port_follows_kind_but_keeps_custom() {
        let mut r = RemoteState::new();
        assert_eq!(r.port_text, "22");
        r.set_kind(SessionKind::Telnet);
        assert_eq!(r.port_text, "23", "默认端口应随协议切换");
        r.port_text = "2323".to_string();
        r.set_kind(SessionKind::Ssh);
        assert_eq!(r.port_text, "2323", "自定义端口不应被覆盖");
        assert_eq!(r.port(), 2323);
    }

    #[test]
    fn invalid_port_falls_back_to_default() {
        let mut r = RemoteState::new();
        r.port_text = "abc".to_string();
        assert_eq!(r.port(), 22);
        r.port_text = "70000".to_string();
        assert_eq!(r.port(), 22, "越界端口应回落到默认值");
    }

    #[test]
    fn notes_are_capped() {
        let mut r = RemoteState::new();
        for i in 0..(NOTE_CAP + 50) {
            r.push_note(format!("第 {i} 条"));
        }
        assert_eq!(r.notes.len(), NOTE_CAP);
        assert!(r.notes.last().unwrap().contains(&format!("{}", NOTE_CAP + 49)));
    }

    #[test]
    fn resize_updates_terminal_and_clamps_scroll() {
        let mut r = RemoteState::new();
        assert!(r.resize(80, 24));
        assert_eq!(r.cols, 80);
        assert_eq!(r.term.cols(), 80);
        // 尺寸不变时返回 false（避免每帧重算）
        assert!(!r.resize(80, 24));
        // 越界尺寸被夹取
        assert!(r.resize(1, 1));
        assert!(r.cols >= COLS_MIN && r.rows >= ROWS_MIN);
    }

    #[test]
    fn scroll_is_clamped_to_available_history() {
        let mut r = RemoteState::new();
        // 无历史时向上滚动无效果
        r.scroll_by(10);
        assert_eq!(r.scroll, 0);
        // 灌入 100 行
        for i in 0..100 {
            r.term.feed(format!("line{i}\r\n").as_bytes());
        }
        r.scroll_by(30);
        assert!(r.scroll > 0 && r.scroll <= r.term.max_scroll());
        // 向下滚过头回到贴底
        r.scroll_by(-1000);
        assert_eq!(r.scroll, 0);
    }

    #[test]
    fn submit_without_session_returns_false_but_still_records_history() {
        let mut r = RemoteState::new();
        for c in "show version".chars() {
            r.editor.insert(c);
        }
        assert!(!r.submit_line(), "无会话时不应发送成功");
        assert!(r.editor.is_empty(), "提交后输入行必须清空");
        assert_eq!(r.editor.history_len(), 1, "应留下历史供上下键调用");
    }

    #[test]
    fn closed_resets_readiness_and_pending_input() {
        let mut r = RemoteState::new();
        r.ready = true;
        r.editor.insert('x');
        r.on_closed("对端关闭", true);
        assert!(!r.ready);
        assert!(!r.connected());
        assert!(r.editor.is_empty());
        assert!(r.status.contains("已断开"));
    }

    #[test]
    fn target_format() {
        let mut r = RemoteState::new();
        r.host = "10.0.0.1".to_string();
        assert_eq!(r.target(), "10.0.0.1:22");
    }
}
