//! 自研 SSH2 客户端（RFC 4251 / 4252 / 4253 / 4254）。
//!
//! # 为什么自研
//!
//! SSH 客户端在别处几乎总是"包装 libssh2 / OpenSSH"。本项目不能这么做：
//! 要求单执行文件、零第三方依赖，且必须交叉编译到 loongarch64 / riscv64 等
//! 信创架构 —— C 依赖（libssh2 + OpenSSL）在这条链路上是灾难。
//!
//! 而"包装系统 `ssh.exe`"的方案同样不可取：目标机未必安装 OpenSSH 客户端
//! （精简版信创系统常见），且密码交互需要 PTY 与 `SSH_ASKPASS` 配合，
//! 在 Windows 上行为不稳定。既然要用，就自己实现。
//!
//! # 算法选择（最小集，面向互操作而非炫技）
//!
//! | 环节 | 算法 | 说明 |
//! |------|------|------|
//! | 密钥交换 | `curve25519-sha256` | 现代 OpenSSH 默认启用；实现见 `crypto::x25519` |
//! | 主机密钥 | `ssh-ed25519`、`rsa-sha2-256/512` | 覆盖绝大多数服务端 |
//! | 加密 | `aes128/192/256-ctr` | 全平台可用，实现简单且无认证加密的额外坑 |
//! | 完整性 | `hmac-sha2-256`、`hmac-sha2-512`（含 `-etm`） | `-etm` 优先，更安全 |
//! | 认证 | `password`、`keyboard-interactive`、`publickey`(ed25519) | — |
//! | 压缩 | `none` | 交互式会话无需压缩 |
//!
//! # 模块划分
//!
//! * [`wire`] —— SSH 二进制数据类型的编解码（`string` / `mpint` / `name-list`…）
//! * [`known_hosts`] —— 主机密钥指纹的 TOFU 记录（首次信任、变更告警）

// 本模块同时是 **SSH 协议常量表 + 通用工具**。常量表按 RFC 完整性列出：
// 报文编号是协议的公共词汇，缺哪个都会让实现者回头查文档。当前版本只用到其中
// 一部分（如 `MSG_UNIMPLEMENTED`、`MSG_USERAUTH_PK_OK`），保留它们是刻意的
// API 面 —— 与 `core/types.rs`、`gui/theme.rs` 的豁免同理。
//
// 注意：`#![allow]` 是**内部属性**，必须写在任何 item 之前，故它紧随文档注释，
// 而不是像其它模块那样挨着 `use`。
#![allow(dead_code)]

pub mod auth;
pub mod client;
pub mod known_hosts;
pub mod rand;
pub mod transport;
pub mod wire;

use std::fmt;

/// SSH 层的统一错误类型。
///
/// 刻意保留**可读的中文原因**：这些字符串会经 `SessionEvent::Note` /
/// `Closed` 直接呈现给使用者，是排障时唯一的线索。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SshError {
    /// 套接字层错误
    Io(String),
    /// 对端报文不符合 RFC（截断、字段非法、消息号意外）
    Protocol(String),
    /// 密码学环节失败（签名不符、MAC 校验失败、密钥交换异常）
    Crypto(String),
    /// 认证被拒绝或无法进行
    Auth(String),
    /// 本实现未覆盖的算法 / 消息
    Unsupported(String),
}

impl fmt::Display for SshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SshError::Io(m) => write!(f, "网络错误：{m}"),
            SshError::Protocol(m) => write!(f, "协议错误：{m}"),
            SshError::Crypto(m) => write!(f, "密码学校验失败：{m}"),
            SshError::Auth(m) => write!(f, "认证失败：{m}"),
            SshError::Unsupported(m) => write!(f, "不支持：{m}"),
        }
    }
}

impl std::error::Error for SshError {}

impl From<std::io::Error> for SshError {
    fn from(e: std::io::Error) -> Self {
        SshError::Io(e.to_string())
    }
}

/// 协议标识：SSH 客户端版本串（RFC 4253 §4.2）。
///
/// 格式固定为 `SSH-2.0-<softwareversion>`，且**不得超过 255 字节**。
/// 对端会用它做兼容性判断，因此软件版本串里带产品名是惯例要求而非装饰。
pub const CLIENT_IDENT: &str = concat!("SSH-2.0-NetBox_", env!("CARGO_PKG_VERSION"));

/// 报文编号（RFC 4253 §12 与 RFC 4252、4254）。
pub const MSG_DISCONNECT: u8 = 1;
pub const MSG_IGNORE: u8 = 2;
pub const MSG_UNIMPLEMENTED: u8 = 3;
pub const MSG_DEBUG: u8 = 4;
pub const MSG_SERVICE_REQUEST: u8 = 5;
pub const MSG_SERVICE_ACCEPT: u8 = 6;
pub const MSG_KEXINIT: u8 = 20;
pub const MSG_NEWKEYS: u8 = 21;
pub const MSG_KEX_ECDH_INIT: u8 = 30;
pub const MSG_KEX_ECDH_REPLY: u8 = 31;
pub const MSG_USERAUTH_REQUEST: u8 = 50;
pub const MSG_USERAUTH_FAILURE: u8 = 51;
pub const MSG_USERAUTH_SUCCESS: u8 = 52;
pub const MSG_USERAUTH_BANNER: u8 = 53;
pub const MSG_USERAUTH_PK_OK: u8 = 60;
pub const MSG_GLOBAL_REQUEST: u8 = 80;
pub const MSG_REQUEST_SUCCESS: u8 = 81;
pub const MSG_REQUEST_FAILURE: u8 = 82;
pub const MSG_CHANNEL_OPEN: u8 = 90;
pub const MSG_CHANNEL_OPEN_CONFIRMATION: u8 = 91;
pub const MSG_CHANNEL_OPEN_FAILURE: u8 = 92;
pub const MSG_CHANNEL_WINDOW_ADJUST: u8 = 93;
pub const MSG_CHANNEL_DATA: u8 = 94;
pub const MSG_CHANNEL_EXTENDED_DATA: u8 = 95;
pub const MSG_CHANNEL_EOF: u8 = 96;
pub const MSG_CHANNEL_CLOSE: u8 = 97;
pub const MSG_CHANNEL_REQUEST: u8 = 98;
pub const MSG_CHANNEL_SUCCESS: u8 = 99;
pub const MSG_CHANNEL_FAILURE: u8 = 100;

/// 标准 base64 编码（RFC 4648 §4）。
///
/// 自实现而非引 crate：全文只有约 24 行，且用途单一（指纹与公钥的展示格式，
/// 与 `ssh-keygen -lf` / `ssh-keyscan` 的输出对齐，便于交叉核对）。
pub fn base64(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// 供 `known_hosts` 使用的指纹串：`SHA256:<base64(sha256(blob))>`，
/// 与 OpenSSH 的指纹展示格式一致。
pub fn fingerprint(blob: &[u8]) -> String {
    // 去掉 base64 的 `=` 填充：OpenSSH 的指纹展示（`ssh-keygen -lf`、`ssh-keyscan`
    // 的输出）都是**无填充**形式，保持一致才能直接复制比对。
    let b64 = base64(&crate::core::crypto::sha2::sha256(blob));
    format!("SHA256:{}", b64.trim_end_matches('='))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_rfc4648_vectors() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foob"), "Zm9vYg==");
        assert_eq!(base64(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn fingerprint_has_openssh_shape() {
        let f = fingerprint(b"hello");
        assert!(f.starts_with("SHA256:"));
        // SHA-256 为 32 字节 → base64 43 字符（无填充）
        assert_eq!(f.len(), "SHA256:".len() + 43);
        assert!(!f.contains('='));
    }

    #[test]
    fn client_ident_is_valid_shape() {
        assert!(CLIENT_IDENT.starts_with("SSH-2.0-"));
        assert!(CLIENT_IDENT.len() <= 255);
        assert!(!CLIENT_IDENT.contains('\r') && !CLIENT_IDENT.contains('\n'));
    }
}
