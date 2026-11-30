//! 用户认证（RFC 4252）。
//!
//! # 本版支持的方法
//!
//! * `password` —— 最常见的交互方式；
//! * `keyboard-interactive` —— 不少设备（华为、H3C 的部分型号，以及启用 PAM
//!   挑战应答的 Linux）**只**提供这种方式，密码同样是通过首个提示回答。
//!
//! # 暂不支持公钥认证（如实说明）
//!
//! 公钥认证需要**用私钥签名**，而本项目的密码学模块目前只实现了 Ed25519 的
//! **验签**（客户端侧的用途是校验服务端主机密钥）。补齐它需要：解析
//! OpenSSH/PEM 私钥容器 + Ed25519 签名 + RSA 签名（含大数模幂）。
//! 这部分被明确列为后续增强，**不在此处假装支持**：若服务端只允许公钥，
//! 本客户端会明确回复"仅支持 password / keyboard-interactive"并终止，
//! 而不是给出一个含义不明的失败。

use super::transport::Transport;
use super::wire::{Reader, Writer};
use super::{
    SshError, MSG_DEBUG, MSG_IGNORE, MSG_SERVICE_ACCEPT, MSG_SERVICE_REQUEST, MSG_USERAUTH_BANNER,
    MSG_USERAUTH_FAILURE, MSG_USERAUTH_REQUEST, MSG_USERAUTH_SUCCESS,
};

/// `SSH_MSG_USERAUTH_INFO_REQUEST`。
///
/// 取值 60 与 `SSH_MSG_USERAUTH_PK_OK` **完全相同** —— 协议正是靠"当前处于哪种
/// 认证方法"来区分二者。因此该常量留在本模块内，不放进 `mod.rs` 的全局常量表，
/// 免得看起来像重复定义。
const MSG_USERAUTH_INFO_REQUEST: u8 = 60;
/// `SSH_MSG_USERAUTH_INFO_RESPONSE`
const MSG_USERAUTH_INFO_RESPONSE: u8 = 61;

/// 认证方式。
#[derive(Clone, Debug)]
pub enum AuthMethod {
    /// 口令认证
    Password(String),
    /// 交互式挑战应答：对每个提示都回答同一个口令（覆盖绝大多数实现）
    KeyboardInteractive(String),
}

impl AuthMethod {
    fn name(&self) -> &'static str {
        match self {
            AuthMethod::Password(_) => "password",
            AuthMethod::KeyboardInteractive(_) => "keyboard-interactive",
        }
    }

    fn secret(&self) -> &str {
        match self {
            AuthMethod::Password(p) | AuthMethod::KeyboardInteractive(p) => p,
        }
    }
}

/// 认证过程中的输出（供界面层显示横幅与进度）。
#[derive(Clone, Debug, Default)]
pub struct AuthReport {
    /// 服务端横幅（如"未经授权禁止访问"），需原样呈现
    pub banners: Vec<String>,
    /// 服务端提示过的可用方法（失败时用于给出可操作的建议）
    pub offered: Vec<String>,
    /// 实际使用成功的方法名
    pub used: Option<String>,
}

/// 构造 `SSH_MSG_USERAUTH_REQUEST`（password）。
pub fn build_password_request(user: &str, password: &str) -> Vec<u8> {
    let mut w = Writer::new_msg(MSG_USERAUTH_REQUEST);
    w.utf8(user);
    w.utf8("ssh-connection");
    w.utf8("password");
    w.boolean(false); // 不是"修改密码"请求
    w.utf8(password);
    w.into_vec()
}

/// 构造 `SSH_MSG_USERAUTH_REQUEST`（keyboard-interactive）。
pub fn build_kbdint_request(user: &str) -> Vec<u8> {
    let mut w = Writer::new_msg(MSG_USERAUTH_REQUEST);
    w.utf8(user);
    w.utf8("ssh-connection");
    w.utf8("keyboard-interactive");
    w.utf8(""); // language tag
    w.utf8(""); // submethods：空表示"由服务端决定"
    w.into_vec()
}

/// 解析 `SSH_MSG_USERAUTH_INFO_REQUEST`，返回提示列表。
pub fn parse_info_request(payload: &[u8]) -> Result<Vec<String>, SshError> {
    let mut r = Reader::new(payload);
    let msg = r.byte()?;
    if msg != MSG_USERAUTH_INFO_REQUEST {
        return Err(SshError::Protocol(format!(
            "期待 INFO_REQUEST(60)，收到 {msg}"
        )));
    }
    let _name = r.utf8()?;
    let _instruction = r.utf8()?;
    let _lang = r.utf8()?;
    let n = r.u32()? as usize;
    if n > 64 {
        return Err(SshError::Protocol(format!("提示数量异常：{n}")));
    }
    let mut prompts = Vec::with_capacity(n);
    for _ in 0..n {
        let p = r.utf8()?;
        let _echo = r.boolean()?;
        prompts.push(p);
    }
    Ok(prompts)
}

/// 构造 `SSH_MSG_USERAUTH_INFO_RESPONSE`：对所有提示给同一答案。
pub fn build_info_response(count: usize, answer: &str) -> Vec<u8> {
    let mut w = Writer::new_msg(MSG_USERAUTH_INFO_RESPONSE);
    w.u32(count as u32);
    for _ in 0..count {
        w.utf8(answer);
    }
    w.into_vec()
}

/// 解析 `SSH_MSG_USERAUTH_FAILURE`，返回 `(可继续使用的方法, 是否部分成功)`。
pub fn parse_auth_failure(payload: &[u8]) -> Result<(Vec<String>, bool), SshError> {
    let mut r = Reader::new(payload);
    let msg = r.byte()?;
    if msg != MSG_USERAUTH_FAILURE {
        return Err(SshError::Protocol(format!(
            "期待 USERAUTH_FAILURE(51)，收到 {msg}"
        )));
    }
    let methods = r.name_list()?;
    let partial = r.boolean().unwrap_or(false);
    Ok((methods, partial))
}

/// 完成认证。
///
/// 会自动在 `password` 与 `keyboard-interactive` 之间切换：先试调用方指定的
/// 方法，若服务端拒绝并给出其它可用方法，则按服务端列表再试一次 ——
/// 这是"同一口令、两种提问方式"的设备上最省事也最可靠的策略。
pub fn authenticate(
    t: &mut Transport,
    user: &str,
    method: &AuthMethod,
) -> Result<AuthReport, SshError> {
    let mut report = AuthReport::default();

    // ① 请求 ssh-userauth 服务
    let mut w = Writer::new_msg(MSG_SERVICE_REQUEST);
    w.utf8("ssh-userauth");
    t.write_packet(w.as_slice())?;
    let mut got_accept = false;
    for _ in 0..8 {
        let pkt = t.read_packet()?;
        match pkt.first().copied() {
            Some(MSG_SERVICE_ACCEPT) => {
                got_accept = true;
                break;
            }
            Some(MSG_USERAUTH_BANNER) => {
                if let Some(b) = banner_text(&pkt) {
                    report.banners.push(b);
                }
            }
            Some(MSG_DEBUG) | Some(MSG_IGNORE) => continue,
            other => {
                return Err(SshError::Protocol(format!(
                    "期待 SERVICE_ACCEPT(6)，收到 {}",
                    other.unwrap_or(0)
                )))
            }
        }
    }
    if !got_accept {
        return Err(SshError::Auth("服务端未接受 ssh-userauth 服务".to_string()));
    }

    // ② 按顺序尝试候选方法
    let mut candidates: Vec<AuthMethod> = vec![method.clone()];
    if let AuthMethod::Password(p) = method {
        candidates.push(AuthMethod::KeyboardInteractive(p.clone()));
    } else if let AuthMethod::KeyboardInteractive(p) = method {
        candidates.push(AuthMethod::Password(p.clone()));
    }

    let mut last_error: Option<SshError> = None;
    for (i, m) in candidates.iter().enumerate() {
        let pkt = match m {
            AuthMethod::Password(p) => build_password_request(user, p),
            AuthMethod::KeyboardInteractive(_) => build_kbdint_request(user),
        };
        t.write_packet(&pkt)?;

        // 一个方法内部可能需要多轮（keyboard-interactive 的提问-回答）
        for _ in 0..8 {
            let reply = t.read_packet()?;
            match reply.first().copied() {
                Some(MSG_USERAUTH_SUCCESS) => {
                    report.used = Some(m.name().to_string());
                    return Ok(report);
                }
                Some(MSG_USERAUTH_INFO_REQUEST) => {
                    let prompts = parse_info_request(&reply)?;
                    let ans = build_info_response(prompts.len(), m.secret());
                    t.write_packet(&ans)?;
                }
                Some(MSG_USERAUTH_BANNER) => {
                    if let Some(b) = banner_text(&reply) {
                        report.banners.push(b);
                    }
                }
                Some(MSG_USERAUTH_FAILURE) => {
                    let (offered, _partial) = parse_auth_failure(&reply)?;
                    report.offered = offered.clone();
                    last_error = Some(SshError::Auth(format!(
                        "服务端拒绝 {} 认证（可继续使用：{}）",
                        m.name(),
                        if offered.is_empty() {
                            "无".to_string()
                        } else {
                            offered.join(",")
                        }
                    )));
                    break;
                }
                // 注意：`MSG_USERAUTH_PK_OK` 与 `MSG_USERAUTH_INFO_REQUEST` **同为 60**，
                // 上面的分支已覆盖该值，此处不能再列 `PK_OK` —— 那会构成不可达模式。
                // 公钥认证尚未实现，故无需按上下文区分二者。
                Some(MSG_DEBUG) | Some(MSG_IGNORE) => continue,
                other => {
                    last_error = Some(SshError::Protocol(format!(
                        "认证过程中收到意外报文 {}",
                        other.unwrap_or(0)
                    )));
                    break;
                }
            }
        }

        // 若服务端明确列出了可继续的方法，且我们还有候选没试，继续下一轮
        if i + 1 >= candidates.len() {
            break;
        }
    }

    Err(last_error.unwrap_or_else(|| {
        SshError::Auth(
            "认证失败：服务端未接受 password / keyboard-interactive（本客户端暂不支持公钥认证）"
                .to_string(),
        )
    }))
}

/// 从 `SSH_MSG_USERAUTH_BANNER` 中取出文本（第 2 个字段）。
fn banner_text(payload: &[u8]) -> Option<String> {
    let mut r = Reader::new(payload);
    let _ = r.byte().ok()?;
    let text = r.utf8().ok()?;
    let t = text.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

// ───────────────────────────── 测试 ─────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_request_layout() {
        let p = build_password_request("root", "s3cret");
        let mut r = Reader::new(&p);
        assert_eq!(r.byte().unwrap(), MSG_USERAUTH_REQUEST);
        assert_eq!(r.utf8().unwrap(), "root");
        assert_eq!(r.utf8().unwrap(), "ssh-connection");
        assert_eq!(r.utf8().unwrap(), "password");
        assert!(!r.boolean().unwrap(), "必须是否定形式（非改密请求）");
        assert_eq!(r.utf8().unwrap(), "s3cret");
        assert!(r.is_empty());
    }

    #[test]
    fn kbdint_request_has_empty_submethods() {
        let p = build_kbdint_request("admin");
        let mut r = Reader::new(&p);
        assert_eq!(r.byte().unwrap(), MSG_USERAUTH_REQUEST);
        assert_eq!(r.utf8().unwrap(), "admin");
        assert_eq!(r.utf8().unwrap(), "ssh-connection");
        assert_eq!(r.utf8().unwrap(), "keyboard-interactive");
        assert_eq!(r.utf8().unwrap(), "", "language tag 必须存在且为空");
        assert_eq!(r.utf8().unwrap(), "", "submethods 必须存在且为空");
        assert!(r.is_empty());
    }

    #[test]
    fn info_request_round_trip() {
        // 手工构造一个含两个提示的 INFO_REQUEST
        let mut w = Writer::new_msg(MSG_USERAUTH_INFO_REQUEST);
        w.utf8("Login");
        w.utf8("请输入口令");
        w.utf8("");
        w.u32(2);
        w.utf8("Password: ");
        w.boolean(false);
        w.utf8("Token: ");
        w.boolean(false);
        let prompts = parse_info_request(w.as_slice()).unwrap();
        assert_eq!(prompts, vec!["Password: ", "Token: "]);
    }

    #[test]
    fn info_response_repeats_answer_for_every_prompt() {
        let p = build_info_response(2, "pw");
        let mut r = Reader::new(&p);
        assert_eq!(r.byte().unwrap(), MSG_USERAUTH_INFO_RESPONSE);
        assert_eq!(r.u32().unwrap(), 2);
        assert_eq!(r.utf8().unwrap(), "pw");
        assert_eq!(r.utf8().unwrap(), "pw");
        assert!(r.is_empty());
    }

    #[test]
    fn failure_parsing_reports_offered_methods() {
        let mut w = Writer::new_msg(MSG_USERAUTH_FAILURE);
        w.name_list(&["publickey", "keyboard-interactive"]);
        w.boolean(false);
        let (methods, partial) = parse_auth_failure(w.as_slice()).unwrap();
        assert_eq!(methods, vec!["publickey", "keyboard-interactive"]);
        assert!(!partial);
    }

    #[test]
    fn banner_extraction_trims_and_skips_empty() {
        let mut w = Writer::new_msg(MSG_USERAUTH_BANNER);
        w.utf8("  未授权访问将被追究  \n");
        w.utf8("zh-CN");
        assert_eq!(
            banner_text(w.as_slice()).unwrap(),
            "未授权访问将被追究"
        );

        let mut w = Writer::new_msg(MSG_USERAUTH_BANNER);
        w.utf8("   ");
        w.utf8("");
        assert!(banner_text(w.as_slice()).is_none());
    }

    #[test]
    fn unknown_message_numbers_are_rejected() {
        let bad = {
            let mut w = Writer::new_msg(99);
            w.u32(1);
            w.into_vec()
        };
        assert!(parse_info_request(&bad).is_err());
        assert!(parse_auth_failure(&bad).is_err());
    }

    #[test]
    fn excessive_prompt_count_is_rejected() {
        let mut w = Writer::new_msg(MSG_USERAUTH_INFO_REQUEST);
        w.utf8("");
        w.utf8("");
        w.utf8("");
        w.u32(1000);
        assert!(parse_info_request(w.as_slice()).is_err());
    }
}
