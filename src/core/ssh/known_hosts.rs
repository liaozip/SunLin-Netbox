//! 主机密钥指纹的 TOFU 记录（Trust On First Use）。
//!
//! SSH 的安全性有一半建立在"服务器身份可信"上：若不加校验，中间人可以
//! 静默转接全部流量。本模块实现与 OpenSSH 同款的**首次信任**策略：
//!
//! * 首次连接某主机 → 记录其主机密钥指纹，并在会话日志里明确写出指纹；
//! * 再次连接 → 比对指纹，一致则放行；
//! * 指纹**变化** → 拒绝建立会话，并同时展示新旧指纹，由使用者判断
//!   （服务器重装 / 密钥轮换 / 中间人攻击，三者只能由人判定）。
//!
//! 存储格式与 OpenSSH 的 `known_hosts` **不同**（那是带 base64 blob 的复合格式），
//! 这里刻意用**纯文本、字段固定**的自有格式，理由是：
//! 1. 本工具不打算读写系统 `known_hosts`（避免因格式细节损坏用户既有文件）；
//! 2. 指纹串（`SHA256:<base64>`）与 `ssh-keyscan` / `ssh-keygen -lf` 的输出
//!    完全一致，可以直接复制比对，互操作靠**格式一致**而非文件互读实现。

// 已知主机表是**配置数据结构**：查询、写入、列举与删除构成一个完整接口，
// 当前界面只用得到查询与写入（`forget` 供"指纹变更后重新信任"使用，
// `all` / `len` 供后续的已知主机管理面板使用）。属有意保留的成套 API，
// 故在此豁免 dead_code；不放宽其它 lint。
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;

/// 一条已知主机记录。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownHost {
    /// `host:port`（端口总带上，避免 22 与 2222 混为一条）
    pub target: String,
    /// 主机密钥算法名，如 `ssh-ed25519`
    pub key_type: String,
    /// `SHA256:<base64>`
    pub fingerprint: String,
}

/// 指纹比对结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostKeyCheck {
    /// 与服务端提供的一致
    Match,
    /// 首次见到该主机
    Unknown,
    /// 该主机曾用过**不同**的密钥 —— 必须由使用者定夺
    Changed { known: String },
}

/// 已知主机表（内存 + 磁盘）。
#[derive(Default)]
pub struct KnownHosts {
    path: PathBuf,
    /// 键为 `target`，值为该 target 的全部记录（同一主机的多种算法各一条）
    map: BTreeMap<String, Vec<KnownHost>>,
}

impl KnownHosts {
    /// 存储文件路径：与导出目录同层的程序目录。
    ///
    /// 放在程序目录（绿色版语义）而不是用户家目录，理由是信创终端上
    /// 工具的部署形态通常是"拷贝一个可执行文件过去"，配置随文件走更符合直觉。
    pub fn default_path() -> PathBuf {
        crate::sys::exe_dir().join("NetBox-ssh-known-hosts.txt")
    }

    /// 从默认路径加载；文件不存在或不可读时返回空表（不视为错误）。
    pub fn load() -> Self {
        Self::load_from(Self::default_path())
    }

    pub fn load_from(path: PathBuf) -> Self {
        let mut map: BTreeMap<String, Vec<KnownHost>> = BTreeMap::new();
        if let Ok(text) = std::fs::read_to_string(&path) {
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                // 格式：target key_type fingerprint
                let mut it = line.split_whitespace();
                let (Some(target), Some(key_type), Some(fp)) =
                    (it.next(), it.next(), it.next())
                else {
                    continue;
                };
                map.entry(target.to_string())
                    .or_default()
                    .push(KnownHost {
                        target: target.to_string(),
                        key_type: key_type.to_string(),
                        fingerprint: fp.to_string(),
                    });
            }
        }
        KnownHosts { path, map }
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// 全部记录的条数（状态栏展示用）。
    pub fn len(&self) -> usize {
        self.map.values().map(|v| v.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// 全部记录（按 target 排序，供"已知主机"面板列出）。
    pub fn all(&self) -> Vec<KnownHost> {
        self.map.values().flatten().cloned().collect()
    }

    /// 比对某主机的指纹。
    ///
    /// 判定规则：**同一 target 下只要有一条记录的算法与指纹都匹配**即为 `Match`
    /// （服务器可能同时提供 ed25519 与 rsa，用哪个由 kex 协商决定）。
    /// 若该 target 有记录但没有任何一条匹配 —— 包括"算法不同、指纹不同"的情形
    /// —— 一律判为 `Changed`，把判断权交给使用者。
    pub fn check(&self, target: &str, key_type: &str, fingerprint: &str) -> HostKeyCheck {
        match self.map.get(target) {
            None => HostKeyCheck::Unknown,
            Some(list) => {
                if list
                    .iter()
                    .any(|h| h.fingerprint == fingerprint && h.key_type == key_type)
                {
                    HostKeyCheck::Match
                } else if list.iter().any(|h| h.fingerprint == fingerprint) {
                    // 指纹相同但算法名不同（例如 rsa-sha2-256 与 rsa-sha2-512
                    // 指向同一个 RSA 密钥）——按匹配处理，避免误报
                    HostKeyCheck::Match
                } else {
                    HostKeyCheck::Changed {
                        known: list
                            .first()
                            .map(|h| format!("{} {}", h.key_type, h.fingerprint))
                            .unwrap_or_default(),
                    }
                }
            }
        }
    }

    /// 记录一条主机密钥（覆盖同 target + 同 key_type 的旧记录）。
    ///
    /// 立即落盘：主机密钥的意义在于"下次连接能比对"，只放内存等于没记。
    /// 写入失败返回错误字符串，由调用方决定是否告警（不阻断会话）。
    pub fn remember(
        &mut self,
        target: &str,
        key_type: &str,
        fingerprint: &str,
    ) -> Result<(), String> {
        let list = self.map.entry(target.to_string()).or_default();
        if let Some(existing) = list
            .iter_mut()
            .find(|h| h.key_type == key_type)
        {
            existing.fingerprint = fingerprint.to_string();
        } else {
            list.push(KnownHost {
                target: target.to_string(),
                key_type: key_type.to_string(),
                fingerprint: fingerprint.to_string(),
            });
        }
        self.save().map_err(|e| e.to_string())
    }

    /// 删除某主机的全部记录（指纹变更后由使用者确认"接受新密钥"时调用）。
    pub fn forget(&mut self, target: &str) -> Result<(), String> {
        self.map.remove(target);
        self.save().map_err(|e| e.to_string())
    }

    /// 落盘。
    ///
    /// 先写临时文件再原子替换：直接覆写时若中途失败（磁盘满、进程被杀），
    /// 会留下一个被截断的 known_hosts，**下轮连接就会把全部主机判为首次见到**
    /// —— 恰好把最需要保护的那部分信息丢掉。
    fn save(&self) -> std::io::Result<()> {
        let mut text = String::new();
        text.push_str("# NetBox SSH 已知主机指纹（首次信任记录，可手工编辑）\n");
        text.push_str("# 格式：<主机>:<端口> <算法> <SHA256 指纹>\n");
        text.push_str("# 若服务器更换了主机密钥，删除对应行即可重新信任。\n");
        for hosts in self.map.values() {
            for h in hosts {
                text.push_str(&format!("{} {} {}\n", h.target, h.key_type, h.fingerprint));
            }
        }

        let tmp = self.path.with_extension("tmp");
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &self.path)
    }
}

// ───────────────────────────── 测试 ─────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(tag: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "netbox-knownhosts-test-{}-{}.txt",
            tag,
            std::process::id()
        ));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn unknown_then_match_then_changed() {
        let path = temp_path("flow");
        let mut kh = KnownHosts::load_from(path.clone());
        assert!(kh.is_empty());

        let fp = "SHA256:AAAA";
        assert_eq!(kh.check("10.0.0.1:22", "ssh-ed25519", fp), HostKeyCheck::Unknown);

        kh.remember("10.0.0.1:22", "ssh-ed25519", fp).unwrap();
        assert_eq!(kh.check("10.0.0.1:22", "ssh-ed25519", fp), HostKeyCheck::Match);

        // 换了密钥 → 必须报 Changed 并带出旧指纹
        match kh.check("10.0.0.1:22", "ssh-ed25519", "SHA256:BBBB") {
            HostKeyCheck::Changed { known } => assert!(known.contains("SHA256:AAAA")),
            other => panic!("应为 Changed，实际 {other:?}"),
        }

        // 不同主机不受影响
        assert_eq!(kh.check("10.0.0.2:22", "ssh-ed25519", fp), HostKeyCheck::Unknown);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn round_trips_through_disk() {
        let path = temp_path("persist");
        {
            let mut kh = KnownHosts::load_from(path.clone());
            kh.remember("a.example.com:22", "ssh-ed25519", "SHA256:XYZ").unwrap();
            kh.remember("10.1.1.1:2222", "rsa-sha2-256", "SHA256:QQQ").unwrap();
        }
        let kh = KnownHosts::load_from(path.clone());
        assert_eq!(kh.len(), 2);
        assert_eq!(
            kh.check("a.example.com:22", "ssh-ed25519", "SHA256:XYZ"),
            HostKeyCheck::Match
        );
        assert_eq!(
            kh.check("10.1.1.1:2222", "rsa-sha2-256", "SHA256:QQQ"),
            HostKeyCheck::Match
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn remember_overwrites_same_key_type_only() {
        let path = temp_path("overwrite");
        let mut kh = KnownHosts::load_from(path.clone());
        kh.remember("h:22", "ssh-ed25519", "SHA256:1").unwrap();
        kh.remember("h:22", "ssh-ed25519", "SHA256:2").unwrap();
        kh.remember("h:22", "rsa-sha2-512", "SHA256:3").unwrap();
        assert_eq!(kh.len(), 2, "同算法应覆盖，不同算法应并存");
        assert_eq!(kh.check("h:22", "ssh-ed25519", "SHA256:2"), HostKeyCheck::Match);
        assert_eq!(kh.check("h:22", "ssh-ed25519", "SHA256:1"), HostKeyCheck::Changed { known: "ssh-ed25519 SHA256:2".to_string() });
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn forget_removes_whole_target() {
        let path = temp_path("forget");
        let mut kh = KnownHosts::load_from(path.clone());
        kh.remember("h:22", "ssh-ed25519", "SHA256:1").unwrap();
        kh.forget("h:22").unwrap();
        assert_eq!(kh.check("h:22", "ssh-ed25519", "SHA256:1"), HostKeyCheck::Unknown);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn malformed_lines_are_skipped_not_fatal() {
        let path = temp_path("malformed");
        std::fs::write(
            &path,
            "# 注释\n\nbroken line\nh:22 ssh-ed25519 SHA256:OK\nonly-two fields\n",
        )
        .unwrap();
        let kh = KnownHosts::load_from(path.clone());
        assert_eq!(kh.len(), 1);
        assert_eq!(kh.check("h:22", "ssh-ed25519", "SHA256:OK"), HostKeyCheck::Match);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn same_fingerprint_different_algorithm_name_is_a_match() {
        // rsa-sha2-256 与 rsa-sha2-512 指向同一把 RSA 密钥，指纹相同
        let path = temp_path("algname");
        let mut kh = KnownHosts::load_from(path.clone());
        kh.remember("h:22", "rsa-sha2-256", "SHA256:SAME").unwrap();
        assert_eq!(
            kh.check("h:22", "rsa-sha2-512", "SHA256:SAME"),
            HostKeyCheck::Match
        );
        let _ = std::fs::remove_file(&path);
    }
}
