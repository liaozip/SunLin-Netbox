//! 远程会话共用模型 —— Telnet 与 SSH 两条链路的事件、输入与句柄类型。
//!
//! 两条链路的协议差异极大（Telnet 明文协商；SSH 有完整的密钥交换、主机密钥
//! 验签与加密记录层），但对界面层而言**只有三个问题**：对端送来了什么字节、
//! 我该送什么字节、会话现在什么状态。本模块就是这三件事的共同语言 ——
//! 于是终端渲染、输入编辑、滚动、导出与「断开」的交互只写一份。
//!
//! 事件与输入都走 `mpsc` 通道，方向单一：会话线程只写 `Event`，界面层只写
//! `SessionInput`。这与全工程「界面永不被 I/O 阻塞」的约定一致。

use std::sync::mpsc::Sender;

use crate::core::scheduler::{ActiveJob, Event};

/// 会话类型。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SessionKind {
    Telnet,
    Ssh,
}

impl SessionKind {
    pub fn label(self) -> &'static str {
        match self {
            SessionKind::Telnet => "Telnet",
            SessionKind::Ssh => "SSH",
        }
    }

    /// 缺省端口：Telnet 23 / SSH 22。
    pub fn default_port(self) -> u16 {
        match self {
            SessionKind::Telnet => 23,
            SessionKind::Ssh => 22,
        }
    }
}

/// 会话线程 → 界面层。
#[derive(Clone, Debug)]
pub enum SessionEvent {
    /// 终端数据（**原始字节**）。
    ///
    /// 刻意不在会话层解析终端转义：协议线程只搬运字节，网格与光标语义由
    /// `core::term` 在界面侧统一处理 —— 否则 Telnet 与 SSH 会出现两套解析器，
    /// 而它们的行为必须完全一致。
    Data(Vec<u8>),
    /// 状态文本（正在连接 / 已连接 / 认证中 / 已断开…）。
    State(String),
    /// 诊断信息（协商过程、算法选择、主机密钥指纹等）。
    Note(String),
    /// 会话结束。`ok` 表示是否为正常结束（用户主动断开或对端正常关闭）。
    Closed { reason: String, ok: bool },
}

/// 界面层 → 会话线程。
#[derive(Clone, Debug)]
pub enum SessionInput {
    /// 键盘输入（已按终端模式编码的字节）。
    Data(Vec<u8>),
    /// 终端窗口尺寸变化（Telnet 走 NAWS，SSH 走 window-change 请求）。
    Resize { cols: usize, rows: usize },
    /// 主动断开。
    Close,
}

/// 会话句柄：作业句柄（取事件 + 取消）与输入通道（发输入）。
pub struct SessionHandle {
    pub job: ActiveJob,
    pub kind: SessionKind,
    /// 输入通道。`close()` 会把它置空，从而让会话线程的收端变为
    /// `Disconnected`，线程据此退出 —— 这是比丢一个布尔标志更可靠的信号：
    /// 通道断开是**结构性**事实，不可能被漏检。
    input: Option<Sender<SessionInput>>,
}

impl SessionHandle {
    pub fn new(job: ActiveJob, kind: SessionKind, input: Sender<SessionInput>) -> Self {
        SessionHandle {
            job,
            kind,
            input: Some(input),
        }
    }

    /// 发送输入。返回 `false` 表示会话线程已退出（通道失效）。
    pub fn send(&self, input: SessionInput) -> bool {
        match &self.input {
            // 标准库的 mpsc 通道是**无界**的，`Sender::send` 永不阻塞；
            // 而 std 的 `Sender` 并没有 `try_send`（那是 `SyncSender` 的 API），
            // 因此这里直接判 `is_ok()` 即可 —— 唯一会失败的情形就是接收端已关闭。
            Some(tx) => tx.send(input).is_ok(),
            None => false,
        }
    }

    pub fn resize(&self, cols: usize, rows: usize) -> bool {
        self.send(SessionInput::Resize { cols, rows })
    }

    /// 请求断开：发送 Close 并丢弃发送端。
    pub fn close(&mut self) {
        if let Some(tx) = self.input.take() {
            let _ = tx.send(SessionInput::Close);
        }
    }

    /// 非阻塞取出全部事件。
    pub fn drain(&self) -> Vec<Event> {
        self.job.drain()
    }
}
