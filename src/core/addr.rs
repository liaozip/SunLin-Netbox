//! 统一网络地址模型 —— IPv4 / IPv6 双栈，且**携带 IPv6 作用域**。
//!
//! # 为什么不直接用 `std::net::IpAddr`
//!
//! 链路本地地址（`fe80::/10`）在 IPv6 里**必须附带作用域标识**（zone id / scope id），
//! 否则内核不知道从哪张网卡发出 —— `sendto()` 直接返回 `EINVAL`。而
//! `Ipv6Addr::from_str` **不接受** `fe80::1%9` 这种 RFC 4007 写法，`IpAddr`
//! 也没有任何字段能承载 zone id。
//!
//! 本机实测：全部 IPv6 地址都是 `fe80::…%9` / `fe80::…%21` 形态（见
//! `Get-NetIPAddress -AddressFamily IPv6`）。因此若地址模型丢掉 zone id，
//! **IPv6 侧在局域网上基本不可用** —— 这不是可选优化，是可用性前提。
//!
//! # 设计取舍
//!
//! * 只包一层 `IpAddr` + `scope: u32`，**不**自建地址解析 —— 借 `std` 的
//!   `Ipv4Addr`/`Ipv6Addr` 解析（含各种 IPv6 压缩写法），只额外处理 `%N` 与方括号。
//! * `Ord` 派生为 `(ip, scope)`：同 family 内按数值序，IPv4 排在 IPv6 之前
//!   （`IpAddr` 本身的 `Ord` 就是 `V4 < V6`）。表格排序因此天然合理。
//! * `Display` 对带作用域的 IPv6 输出 `%N`，与系统工具（`ip -6 neigh`、
//!   `Get-NetNeighbor`）的呈现一致，可原样粘回输入框。

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::str::FromStr;

/// 双栈网络地址。`scope` 仅对 IPv6 有意义（IPv4 恒为 0）。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct NetAddr {
    ip: IpAddr,
    /// IPv6 作用域标识（zone id）。`0` 表示未指定 —— 全局地址合法，
    /// 链路本地地址则需要它。
    scope: u32,
}

impl NetAddr {
    pub fn v4(ip: Ipv4Addr) -> Self {
        NetAddr {
            ip: IpAddr::V4(ip),
            scope: 0,
        }
    }

    pub fn v6(ip: Ipv6Addr) -> Self {
        NetAddr {
            ip: IpAddr::V6(ip),
            scope: 0,
        }
    }

    /// 带作用域的 IPv6 地址。
    pub fn v6_scoped(ip: Ipv6Addr, scope: u32) -> Self {
        NetAddr {
            ip: IpAddr::V6(ip),
            scope,
        }
    }

    pub fn from_ip(ip: IpAddr) -> Self {
        NetAddr { ip, scope: 0 }
    }

    pub fn ip(&self) -> IpAddr {
        self.ip
    }

    pub fn scope(&self) -> u32 {
        self.scope
    }

    pub fn is_ipv4(&self) -> bool {
        self.ip.is_ipv4()
    }

    pub fn is_ipv6(&self) -> bool {
        self.ip.is_ipv6()
    }

    pub fn as_v4(&self) -> Option<Ipv4Addr> {
        match self.ip {
            IpAddr::V4(v) => Some(v),
            IpAddr::V6(_) => None,
        }
    }

    pub fn as_v6(&self) -> Option<Ipv6Addr> {
        match self.ip {
            IpAddr::V6(v) => Some(v),
            IpAddr::V4(_) => None,
        }
    }

    pub fn is_unspecified(&self) -> bool {
        match self.ip {
            IpAddr::V4(v) => v.is_unspecified(),
            IpAddr::V6(v) => v.is_unspecified(),
        }
    }

    pub fn is_multicast(&self) -> bool {
        self.ip.is_multicast()
    }

    /// 仅 IPv4 存在广播地址；IPv6 无广播概念（用组播替代）。
    pub fn is_broadcast(&self) -> bool {
        match self.ip {
            IpAddr::V4(v) => v.is_broadcast(),
            IpAddr::V6(_) => false,
        }
    }

    /// 链路本地：IPv4 的 `169.254.0.0/16` 与 IPv6 的 `fe80::/10`。
    pub fn is_link_local(&self) -> bool {
        match self.ip {
            IpAddr::V4(v) => v.is_link_local(),
            // `is_unicast_link_local` 是 `fe80::/10` 的精确判定（1.63 起稳定）。
            IpAddr::V6(v) => v.is_unicast_link_local(),
        }
    }

    /// 是否可作为一个监测目标：排除未指定、组播与广播。
    pub fn is_probeable(&self) -> bool {
        !self.is_unspecified() && !self.is_multicast() && !self.is_broadcast()
    }

    /// 组装套接字地址；IPv6 会带上作用域（否则链路本地发不出去）。
    pub fn to_socket_addr(&self, port: u16) -> SocketAddr {
        match self.ip {
            IpAddr::V4(v) => SocketAddr::new(IpAddr::V4(v), port),
            IpAddr::V6(v) => SocketAddr::V6(SocketAddrV6::new(v, port, 0, self.scope)),
        }
    }

    /// 由套接字地址还原 —— `to_socket_addr` 的逆运算，IPv6 的 `scope_id` 会被保留。
    ///
    /// 用途：借 UDP `connect()` 反查内核选定的本地源地址时，`local_addr()`
    /// 返回的 `SocketAddrV6` 里就带着出接口的作用域，必须原样留下。
    pub fn from_socket_addr(sa: SocketAddr) -> Self {
        match sa {
            SocketAddr::V4(v) => NetAddr::v4(*v.ip()),
            SocketAddr::V6(v) => NetAddr::v6_scoped(*v.ip(), v.scope_id()),
        }
    }

    /// 可比较的数值键（同族内单调）。跨族无直接大小含义，
    /// 仅供雷达散布等**只需稳定散列**的场合使用；排序请直接用 `Ord`。
    pub fn sort_key(&self) -> u128 {
        match self.ip {
            IpAddr::V4(v) => u128::from(u32::from(v)),
            IpAddr::V6(v) => u128::from(v),
        }
    }

    /// 表格展示用：过长时压缩中段，保证不会撑破列宽。
    pub fn short(&self, max: usize) -> String {
        let s = self.to_string();
        if s.chars().count() <= max || max < 8 {
            return s;
        }
        // 头部保留 2/3、尾部保留 1/3，中间以 `…` 代偿 —— IPv6 的差异多在高位前缀
        // 与低位接口标识，中段（多为连续的 0）截掉后辨识度损失最小。
        let keep_head = max.saturating_sub(2) * 2 / 3;
        let keep_tail = max.saturating_sub(2) - keep_head;
        let chars: Vec<char> = s.chars().collect();
        let head: String = chars.iter().take(keep_head).collect();
        let tail: String = chars.iter().skip(chars.len() - keep_tail).collect();
        format!("{head}…{tail}")
    }
}

impl From<Ipv4Addr> for NetAddr {
    fn from(v: Ipv4Addr) -> Self {
        NetAddr::v4(v)
    }
}

impl From<Ipv6Addr> for NetAddr {
    fn from(v: Ipv6Addr) -> Self {
        NetAddr::v6(v)
    }
}

impl From<IpAddr> for NetAddr {
    fn from(v: IpAddr) -> Self {
        NetAddr::from_ip(v)
    }
}

impl fmt::Display for NetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.ip {
            IpAddr::V4(v) => write!(f, "{v}"),
            IpAddr::V6(v) => {
                if self.scope == 0 {
                    write!(f, "{v}")
                } else {
                    // RFC 4007：`地址%作用域`
                    write!(f, "{v}%{}", self.scope)
                }
            }
        }
    }
}

/// 解析失败原因 —— 保留原文以便在告警里回显用户输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddrParseError(pub String);

impl fmt::Display for AddrParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "无法解析为网络地址：{}", self.0)
    }
}

impl FromStr for NetAddr {
    type Err = AddrParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let raw = s.trim();
        if raw.is_empty() {
            return Err(AddrParseError(s.to_string()));
        }
        // 接受 `[2001:db8::1]` / `[2001:db8::1%3]` 括号写法（URL 风格，用户常直接粘过来）
        let inner = raw
            .strip_prefix('[')
            .and_then(|x| x.strip_suffix(']'))
            .unwrap_or(raw);

        // 先按 `%` 拆作用域，再交给 std 解析纯地址。
        // 注意：IPv4 也可能写成 `192.168.1.1%…`，但那里 `%` 无意义，按未指定处理。
        let (addr_part, scope) = match inner.split_once('%') {
            Some((a, z)) => {
                let scope = z
                    .trim()
                    .parse::<u32>()
                    .ok()
                    .ok_or_else(|| AddrParseError(s.to_string()))?;
                (a.trim(), scope)
            }
            None => (inner, 0),
        };

        if let Ok(v4) = addr_part.parse::<Ipv4Addr>() {
            // IPv4 无作用域概念，一律归零，避免 `1.2.3.4%3` 造出第二个不等实体
            return Ok(NetAddr::v4(v4));
        }
        if let Ok(v6) = addr_part.parse::<Ipv6Addr>() {
            return Ok(NetAddr::v6_scoped(v6, scope));
        }
        Err(AddrParseError(s.to_string()))
    }
}

// ───────────────────────────── 网段枚举 ─────────────────────────────

/// IPv6 网段枚举的**前缀长度下限**。
///
/// `/112` 对应 65536 个地址，已是「逐地址扫描」的合理上限；再宽就是
/// `2^64` 级别（`/64` 是局域网标准前缀），**任何逐地址枚举都不可能完成**，
/// 必须直接拒绝并给出可执行的替代建议，而不是静默截断几千个地址
/// —— 静默截断会让用户误以为「扫完了整个 /64」。
pub const V6_MIN_ENUM_PREFIX: u8 = 112;

/// 展开 IPv4 CIDR，返回 `(首地址数值, 末地址数值)`（已剔除网络号/广播地址）。
pub fn v4_cidr_bounds(net: Ipv4Addr, prefix: u8) -> Option<(u64, u64)> {
    if prefix > 32 {
        return None;
    }
    let size: u64 = 1u64 << (32 - prefix);
    let base = u64::from(u32::from(net)) & (!(size - 1) & 0xFFFF_FFFF);
    let (first, last) = if prefix <= 30 && size > 2 {
        (1u64, size - 2)
    } else {
        (0u64, size - 1)
    };
    Some((base + first, base + last))
}

/// 展开 IPv6 CIDR，返回 `(首地址, 末地址, 地址总数)`。
///
/// IPv6 沿用「剔除全零接口标识（子网路由器任播地址）」的惯例：
/// 网络号本身不作为可探测主机。其余地址全量保留 —— IPv6 没有广播地址。
pub fn v6_cidr_bounds(net: Ipv6Addr, prefix: u8) -> Option<(u128, u128, u128)> {
    if prefix > 128 {
        return None;
    }
    let host_bits = 128 - prefix as u32;
    let value = u128::from(net);
    let base = if host_bits == 128 {
        0
    } else {
        value & (!0u128 << host_bits)
    };
    let size = if host_bits == 128 {
        // /0 时 `1 << 128` 会溢出；单独处理为整个空间
        u128::MAX
    } else {
        1u128 << host_bits
    };
    let last = base.wrapping_add(size - 1);
    Some((base, last, size))
}

/// 判断文本是否「看起来像 CIDR」（供文件路径启发式区分，避免把网段当文件名）。
pub fn looks_like_cidr(s: &str) -> bool {
    match s.split_once('/') {
        Some((net, pfx)) => {
            net.parse::<NetAddr>().is_ok() && pfx.trim().parse::<u8>().is_ok()
        }
        None => false,
    }
}

// ───────────────────────────── 测试 ─────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_v4_plain() {
        let a: NetAddr = "192.168.1.10".parse().unwrap();
        assert!(a.is_ipv4());
        assert_eq!(a.to_string(), "192.168.1.10");
        assert_eq!(a.scope(), 0);
    }

    #[test]
    fn parse_v6_compressed() {
        let a: NetAddr = "2001:db8::1".parse().unwrap();
        assert!(a.is_ipv6());
        assert_eq!(a.scope(), 0);
        assert_eq!(a.to_string(), "2001:db8::1");
    }

    #[test]
    fn parse_v6_full_form_normalizes() {
        // 全展开写法应归一化为压缩形式
        let a: NetAddr = "2001:0db8:0000:0000:0000:0000:0000:0001".parse().unwrap();
        assert_eq!(a.to_string(), "2001:db8::1");
    }

    #[test]
    fn parse_v6_link_local_with_scope() {
        let a: NetAddr = "fe80::1%9".parse().unwrap();
        assert_eq!(a.scope(), 9);
        assert!(a.is_link_local());
        // 展示必须带回作用域，否则粘回输入框就丢信息
        assert_eq!(a.to_string(), "fe80::1%9");
    }

    #[test]
    fn parse_bracketed() {
        let a: NetAddr = "[fe80::1%21]".parse().unwrap();
        assert_eq!(a.scope(), 21);
        assert_eq!(a.to_string(), "fe80::1%21");
    }

    #[test]
    fn v4_scope_is_forced_zero() {
        // `1.2.3.4%3` 中的 `%3` 对 IPv4 无意义，不应造出第二个不等实体
        let a: NetAddr = "1.2.3.4%3".parse().unwrap();
        let b: NetAddr = "1.2.3.4".parse().unwrap();
        assert_eq!(a, b);
        assert_eq!(a.scope(), 0);
    }

    #[test]
    fn scope_participates_in_identity() {
        // 同一链路本地地址在不同网卡上是不同目标
        let a: NetAddr = "fe80::1%9".parse().unwrap();
        let b: NetAddr = "fe80::1%21".parse().unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn ordering_is_v4_first_then_numeric() {
        let mut v: Vec<NetAddr> = vec![
            "10.0.0.10".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
            "fe80::1%1".parse().unwrap(),
        ];
        v.sort();
        let s: Vec<String> = v.iter().map(|x| x.to_string()).collect();
        assert_eq!(s, vec!["10.0.0.2", "10.0.0.10", "2001:db8::1", "fe80::1%1"]);
    }

    #[test]
    fn socket_addr_keeps_scope() {
        let a: NetAddr = "fe80::1%7".parse().unwrap();
        match a.to_socket_addr(445) {
            SocketAddr::V6(s) => {
                assert_eq!(s.port(), 445);
                assert_eq!(s.scope_id(), 7);
            }
            SocketAddr::V4(_) => panic!("应为 IPv6 套接字地址"),
        }
    }

    #[test]
    fn socket_addr_round_trip() {
        // `to_socket_addr` 与 `from_socket_addr` 必须互为逆运算，
        // 否则「反查本地源地址」会把出接口的作用域弄丢
        for s in ["10.0.0.7", "fe80::1%7", "2001:db8::1"] {
            let a: NetAddr = s.parse().unwrap();
            assert_eq!(NetAddr::from_socket_addr(a.to_socket_addr(445)), a, "{s}");
        }
    }

    #[test]
    fn v4_cidr_excludes_network_and_broadcast() {
        let (first, last) = v4_cidr_bounds("192.168.1.0".parse().unwrap(), 24).unwrap();
        assert_eq!(first, u64::from(u32::from(Ipv4Addr::new(192, 168, 1, 1))));
        assert_eq!(last, u64::from(u32::from(Ipv4Addr::new(192, 168, 1, 254))));
    }

    #[test]
    fn v4_cidr_host_prefix_keeps_all() {
        let (first, last) = v4_cidr_bounds("10.0.0.5".parse().unwrap(), 32).unwrap();
        assert_eq!(first, last);
    }

    #[test]
    fn v6_cidr_bounds_sizes() {
        let (_, _, size) = v6_cidr_bounds("2001:db8::".parse().unwrap(), 120).unwrap();
        assert_eq!(size, 256);
        let (_, _, size) = v6_cidr_bounds("2001:db8::".parse().unwrap(), 64).unwrap();
        assert_eq!(size, 1u128 << 64);
        let (_, _, size) = v6_cidr_bounds("::".parse().unwrap(), 0).unwrap();
        assert_eq!(size, u128::MAX);
    }

    #[test]
    fn v6_cidr_base_masks_host_bits() {
        // 主机位非零的输入应被掩到网络号
        let (base, _, _) = v6_cidr_bounds("2001:db8::dead:beef".parse().unwrap(), 64).unwrap();
        let net: u128 = u128::from("2001:db8::".parse::<Ipv6Addr>().unwrap());
        assert_eq!(base, net);
    }

    #[test]
    fn looks_like_cidr_covers_both_families() {
        assert!(looks_like_cidr("10.0.0.0/8"));
        assert!(looks_like_cidr("2001:db8::/64"));
        assert!(!looks_like_cidr("2001:db8::1"));
        assert!(!looks_like_cidr("not/a/cidr"));
    }

    #[test]
    fn short_preserves_head_and_tail() {
        let a: NetAddr = "2001:db8:1234:5678:9abc:def0:1122:3344".parse().unwrap();
        let s = a.short(20);
        assert!(s.chars().count() <= 20);
        assert!(s.starts_with("2001:db8"));
        assert!(s.ends_with("3344"));
    }

    #[test]
    fn short_keeps_short_addresses_intact() {
        let a: NetAddr = "10.0.0.1".parse().unwrap();
        assert_eq!(a.short(20), "10.0.0.1");
    }

    #[test]
    fn reject_garbage() {
        assert!("999.1.1.1".parse::<NetAddr>().is_err());
        assert!("2001:zzzz::1".parse::<NetAddr>().is_err());
        assert!("".parse::<NetAddr>().is_err());
    }

    #[test]
    fn probeable_excludes_special() {
        assert!(!"0.0.0.0".parse::<NetAddr>().unwrap().is_probeable());
        assert!(!"255.255.255.255".parse::<NetAddr>().unwrap().is_probeable());
        assert!(!"224.0.0.1".parse::<NetAddr>().unwrap().is_probeable());
        assert!(!"::".parse::<NetAddr>().unwrap().is_probeable());
        assert!(!"ff02::1".parse::<NetAddr>().unwrap().is_probeable());
        assert!("2001:db8::1".parse::<NetAddr>().unwrap().is_probeable());
    }

    #[test]
    fn v6_loopback_is_probeable() {
        assert!("::1".parse::<NetAddr>().unwrap().is_probeable());
    }
}
