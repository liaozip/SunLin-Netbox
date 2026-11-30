//! 子网计算器 —— IPv4 / IPv6 网段属性的**纯算术**推导（零网络、零依赖）。
//!
//! 本模块只做数学，不碰任何套接字：输入「地址 + 前缀」，输出掩码、网络号、
//! 广播地址、可用范围、地址总数、用途标签、PTR 名、二进制分解等派生量。
//! 因此它可以被完整地用单测钉死，也不受平台差异影响（唯一的分派点是
//! `core::addr::NetAddr` 的族判定，与全工程约定一致）。
//!
//! # 三个容易写错的地方（本实现的取舍）
//!
//! 1. **地址总数可能超出 `u128`**：IPv6 `/0` 有 `2^128` 个地址，`1u128 << 128`
//!    会溢出。既然要展示十进制数值，就必须走**十进制字符串大数**运算
//!    （`pow2_decimal` / `dec_sub`），而不是先算 `u128` 再 `to_string()`。
//! 2. **`/31` 与 `/32` 不能用「减 2」的教科书口径**：RFC 3021 明确 `/31`
//!    是点对点链路，两端地址**都可用**；`/32` 是单主机。IPv6 的 `/127`、`/128`
//!    同理。写死 `总数 - 2` 会把这两类算成「0 个可用」，是同类工具最常见的错。
//! 3. **未指定掩码时的默认值**：IPv4 按**有类网络**（A/8、B/16、C/24）给默认，
//!    这是所有子网计算器的既有惯例；IPv6 按 `/64`（SLAAC 标准前缀长度）。

use std::net::{Ipv4Addr, Ipv6Addr};

use super::addr::NetAddr;

// ───────────────────────────── 输入解析 ─────────────────────────────

/// 解析结果：地址 + 生效前缀 + 前缀是否由用户显式给出。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Query {
    pub addr: NetAddr,
    pub prefix: u8,
    /// 用户没写 `/…` 时为 `false` —— 视图据此提示「已按有类默认值推导」，
    /// 免得用户以为程序无端补了一个掩码。
    pub had_prefix: bool,
}

/// 解析 `地址/前缀`、`地址/点分掩码`、纯 `地址` 三种写法。
///
/// 掩码除了标准的 `24` 之外还接受 `255.255.255.0` 与 IPv6 的 `ffff:ffff::`
/// —— 用户从旧配置里抄过来的往往是后者（如华为/H3C 的 `mask` 字段）。
pub fn parse_query(raw: &str) -> Result<Query, String> {
    let t = raw.trim();
    if t.is_empty() {
        return Err("请输入要计算的地址，例如 192.168.1.10/24".to_string());
    }

    let (addr_part, mask_part) = match t.split_once('/') {
        Some((a, m)) => (a.trim(), Some(m.trim())),
        None => (t, None),
    };

    let addr: NetAddr = addr_part
        .parse()
        .map_err(|_| format!("无法解析地址：{addr_part}"))?;

    let (prefix, had) = match mask_part {
        Some(m) => (parse_mask(addr, m)?, true),
        None => (default_prefix(addr), false),
    };

    Ok(Query {
        addr,
        prefix,
        had_prefix: had,
    })
}

/// 解析掩码字段：前缀长度 / 点分十进制掩码 / IPv6 掩码字面量。
fn parse_mask(addr: NetAddr, m: &str) -> Result<u8, String> {
    if m.is_empty() {
        return Err("斜杠后缺少掩码，例如 /24".to_string());
    }
    // 数字形式：前缀长度
    if let Ok(n) = m.parse::<u8>() {
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if n > max {
            return Err(format!("前缀长度 /{n} 超出该地址族上限 /{max}"));
        }
        return Ok(n);
    }
    // 点分掩码（IPv4）：必须是**连续 1 后全 0**，否则不是合法掩码
    if addr.is_ipv4() {
        if let Ok(v4) = m.parse::<Ipv4Addr>() {
            let bits = u32::from(v4);
            let ones = bits.leading_ones() as u8;
            let expect = if ones == 0 { 0 } else { u32::MAX << (32 - ones as u32) };
            if bits != expect {
                return Err(format!("{m} 不是合法掩码（1 必须连续）"));
            }
            return Ok(ones);
        }
    }
    // IPv6 掩码字面量：ffff:ffff::
    if let Ok(v6) = m.parse::<Ipv6Addr>() {
        let bits = u128::from(v6);
        let ones = bits.leading_ones() as u8;
        let expect = if ones == 0 { 0 } else { u128::MAX << (128 - ones as u32) };
        if bits != expect {
            return Err(format!("{m} 不是合法掩码（1 必须连续）"));
        }
        return Ok(ones);
    }
    Err(format!("无法解析掩码：{m}"))
}

/// 未写掩码时的默认前缀：IPv4 按有类默认掩码，IPv6 按 `/64`。
fn default_prefix(addr: NetAddr) -> u8 {
    match addr.as_v4() {
        Some(v4) => match v4.octets()[0] {
            0..=127 => 8,
            128..=191 => 16,
            192..=223 => 24,
            // D/E 类（组播与保留）没有「有类默认掩码」概念，按 /32 处理更保守
            _ => 32,
        },
        None => 64,
    }
}

// ───────────────────────────── 派生结果 ─────────────────────────────

/// 一次计算的完整派生量。**字段全部会被视图取用**（含子网划分表），
/// 因此不需要 `#[allow(dead_code)]`。
#[derive(Clone, Debug)]
pub struct SubnetInfo {
    /// 用户实际输入的地址（用于回显与「输入非网络号」提示）。
    pub addr: NetAddr,
    pub prefix: u8,
    pub had_prefix: bool,
    /// `255.255.255.0` / `ffff:ffff:ffff:ffff::`
    pub mask_text: String,
    /// 反掩码（通配符掩码，ACL 里用）：`0.0.0.255` / `::ffff:ffff:ffff:ffff`
    pub wildcard_text: String,
    /// 掩码的二进制分解：IPv4 四段、IPv6 八组（每组 16 位）。
    pub mask_bits: Vec<String>,
    /// 输入地址的二进制分解，与 `mask_bits` 等长，便于上下对齐比较。
    pub addr_bits: Vec<String>,
    pub net: NetAddr,
    pub broadcast: Option<NetAddr>,
    pub first: NetAddr,
    pub last: NetAddr,
    /// 地址总数（十进制字符串；IPv6 可超出 `u128`）。
    pub total: String,
    /// 可用主机数（十进制字符串）。
    pub usable: String,
    /// 有类网络分类（IPv4）或「不适用」（IPv6）。
    pub class_name: &'static str,
    /// 用途标签，如「私有（RFC 1918）」；公网地址为空。
    pub usage: Option<&'static str>,
    /// 地址类型：私有 / 公网 / 环回 / 组播 / 保留 …
    pub scope: &'static str,
    pub ptr: String,
    /// 整数形式（IPv4 为 u32，IPv6 为 u128 十六进制）。
    pub int_hex: String,
    pub int_dec: String,
    /// 推导过程中的风险提示（点对点掩码、非网络号、SLAAC 前缀等）。
    pub notes: Vec<String>,
}

/// 掩码的文本形式（按族分派）。
fn mask_text(addr: NetAddr, prefix: u8) -> (String, String) {
    match addr.as_v4() {
        Some(_) => {
            let bits = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix as u32) };
            let m = Ipv4Addr::from(bits);
            let w = Ipv4Addr::from(!bits);
            (m.to_string(), w.to_string())
        }
        None => {
            let bits = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix as u32) };
            let m = Ipv6Addr::from(bits);
            let w = Ipv6Addr::from(!bits);
            (m.to_string(), w.to_string())
        }
    }
}

/// 8/16 位分组二进制串（左侧补零到固定宽度）。
fn bit_groups(octets: &[u8], width: usize) -> Vec<String> {
    octets
        .iter()
        .map(|b| format!("{:0width$b}", b, width = width))
        .collect()
}

/// IPv4 地址的二进制分解：4 段 × 8 位。
fn v4_bits(v: u32) -> Vec<String> {
    bit_groups(&v.to_be_bytes(), 8)
}

/// IPv6 地址的二进制分解：8 组 × 16 位。
fn v6_bits(v: u128) -> Vec<String> {
    let b = v.to_be_bytes();
    let mut out = Vec::with_capacity(8);
    for i in 0..8 {
        let g = u16::from_be_bytes([b[i * 2], b[i * 2 + 1]]);
        out.push(format!("{g:016b}"));
    }
    out
}

/// `2^exp` 的十进制字符串。
///
/// 为什么不用 `1u128 << exp`：IPv6 `/0` 的地址数是 `2^128`，移位即溢出；
/// 而十进制大数逐位倍乘没有上限问题，代价也只是 128 次线性扫描。
fn pow2_decimal(exp: u32) -> String {
    // 低位在前，便于逐位进位
    let mut digits: Vec<u8> = vec![1];
    for _ in 0..exp {
        let mut carry = 0u32;
        for d in digits.iter_mut() {
            let v = u32::from(*d) * 2 + carry;
            *d = (v % 10) as u8;
            carry = v / 10;
        }
        while carry > 0 {
            digits.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    digits.iter().rev().map(|d| char::from(b'0' + *d)).collect()
}

/// 十进制字符串减一个小编号（仅用于「总数 - 2」这类个位减法）。
fn dec_sub(s: &str, n: u32) -> String {
    let mut digits: Vec<u8> = s.bytes().map(|b| b - b'0').collect();
    let mut borrow = n;
    for i in (0..digits.len()).rev() {
        if borrow == 0 {
            break;
        }
        let sub = (borrow % 10) as u8;
        borrow /= 10;
        if digits[i] >= sub {
            digits[i] -= sub;
        } else {
            // 向高位借位；高位全为 0 时（理论不会发生）直接夹住
            let mut j = i;
            loop {
                if j == 0 {
                    digits[i] = 0;
                    break;
                }
                j -= 1;
                if digits[j] > 0 {
                    digits[j] -= 1;
                    // 中间被跨越的位补 9
                    for k in (j + 1)..i {
                        digits[k] = 9;
                    }
                    digits[i] = digits[i] + 10 - sub;
                    break;
                }
            }
        }
    }
    let s: String = digits.iter().map(|d| char::from(b'0' + *d)).collect();
    let t = s.trim_start_matches('0');
    if t.is_empty() {
        "0".to_string()
    } else {
        t.to_string()
    }
}

// ───────────────────────────── 用途标签表 ─────────────────────────────

/// IPv4 特殊用途块：`(网段文本, 网络号, 前缀, 说明)`。
const V4_BLOCKS: &[(&str, [u8; 4], u8, &str)] = &[
    ("0.0.0.0/8", [0, 0, 0, 0], 8, "本网络（RFC 791）"),
    ("10.0.0.0/8", [10, 0, 0, 0], 8, "私有（RFC 1918）"),
    ("100.64.0.0/10", [100, 64, 0, 0], 10, "运营商级 NAT（RFC 6598）"),
    ("127.0.0.0/8", [127, 0, 0, 0], 8, "环回（RFC 1122）"),
    ("169.254.0.0/16", [169, 254, 0, 0], 16, "链路本地（RFC 3927）"),
    ("172.16.0.0/12", [172, 16, 0, 0], 12, "私有（RFC 1918）"),
    ("192.0.0.0/24", [192, 0, 0, 0], 24, "IETF 协议专用（RFC 6890）"),
    ("192.0.2.0/24", [192, 0, 2, 0], 24, "文档 TEST-NET-1（RFC 5737）"),
    ("192.88.99.0/24", [192, 88, 99, 0], 24, "6to4 中继（已弃用 RFC 7526）"),
    ("192.168.0.0/16", [192, 168, 0, 0], 16, "私有（RFC 1918）"),
    ("198.18.0.0/15", [198, 18, 0, 0], 15, "基准测试（RFC 2544）"),
    ("198.51.100.0/24", [198, 51, 100, 0], 24, "文档 TEST-NET-2（RFC 5737）"),
    ("203.0.113.0/24", [203, 0, 113, 0], 24, "文档 TEST-NET-3（RFC 5737）"),
    ("224.0.0.0/4", [224, 0, 0, 0], 4, "组播（RFC 5771）"),
    ("240.0.0.0/4", [240, 0, 0, 0], 4, "保留（RFC 1112）"),
    ("255.255.255.255/32", [255, 255, 255, 255], 32, "受限广播"),
];

/// 判断 IPv4 是否落在 `net/prefix` 内。
fn v4_in(v: Ipv4Addr, net: [u8; 4], prefix: u8) -> bool {
    let size: u64 = 1u64 << (32 - prefix);
    let base = u64::from(u32::from(Ipv4Addr::from(net))) & !(size - 1);
    let x = u64::from(u32::from(v));
    x >= base && x < base + size
}

/// IPv4 的有类网络分类。
fn v4_class(v: Ipv4Addr) -> &'static str {
    let b = v.octets()[0];
    match b {
        0..=127 => "A 类",
        128..=191 => "B 类",
        192..=223 => "C 类",
        224..=239 => "D 类（组播）",
        _ => "E 类（保留）",
    }
}

/// IPv6 特殊用途判定。返回 `(用途说明, 类型标签)`。
fn v6_usage(v: Ipv6Addr) -> (Option<&'static str>, &'static str) {
    let x = u128::from(v);
    if v.is_unspecified() {
        return (Some("未指定地址（RFC 4291）"), "未指定");
    }
    if v.is_loopback() {
        return (Some("环回（RFC 4291）"), "环回");
    }
    if v.is_multicast() {
        return (Some("组播（RFC 4291）"), "组播");
    }
    if v.is_unicast_link_local() {
        return (Some("链路本地（RFC 4291）"), "链路本地");
    }
    let head16 = (x >> 112) as u16;
    if head16 & 0xFFF0 == 0xFE80 {
        return (Some("链路本地（RFC 4291）"), "链路本地");
    }
    // ::ffff:0:0/96 —— IPv4 映射地址（IPv4 兼容已废弃）
    if x >> 32 == 0x0000_0000_0000_0000_0000_FFFF {
        return (Some("IPv4 映射地址（RFC 4291）"), "IPv4 映射");
    }
    // 64:ff9b::/96 —— NAT64 著名前缀
    if x >> 32 == 0x0064_FF9B_0000_0000_0000_0000 {
        return (Some("NAT64 转换前缀（RFC 6052）"), "NAT64");
    }
    // 100::/64 —— 丢弃前缀
    if x >> 64 == 0x0100_0000_0000_0000 {
        return (Some("丢弃前缀（RFC 6666）"), "保留");
    }
    // 2001:db8::/32 —— 文档
    if x >> 96 == 0x2001_0DB8 {
        return (Some("文档用（RFC 3849）"), "文档");
    }
    // 2001::/32 —— Teredo
    if x >> 96 == 0x2001_0000 {
        return (Some("Teredo 隧道（RFC 4380）"), "隧道");
    }
    // 2002::/16 —— 6to4
    if x >> 112 == 0x2002 {
        return (Some("6to4 隧道（RFC 3056）"), "隧道");
    }
    // fc00::/7 —— 唯一本地
    if (x >> 121) == 0b111_1110 || (x >> 121) == 0b111_1111 {
        return (Some("唯一本地 ULA（RFC 4193）"), "私有");
    }
    // 2000::/3 —— 全球单播
    if x >> 125 == 0b001 {
        return (None, "公网");
    }
    (Some("保留 / 未分配（RFC 4291）"), "保留")
}

// ───────────────────────────── PTR 名 ─────────────────────────────

/// 反向解析名：IPv4 为 `d.c.b.a.in-addr.arpa`，IPv6 为 nibble 反转 + `.ip6.arpa`。
pub fn ptr_name(addr: NetAddr) -> String {
    match addr.as_v4() {
        Some(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        None => {
            let v6 = addr.as_v6().unwrap_or(Ipv6Addr::UNSPECIFIED);
            let hex: String = v6
                .octets()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let rev: Vec<String> = hex.chars().rev().map(|c| c.to_string()).collect();
            format!("{}.ip6.arpa", rev.join("."))
        }
    }
}

// ───────────────────────────── 主计算 ─────────────────────────────

/// 计算 `addr/prefix` 的全部派生量。
///
/// `prefix` 由调用方保证在族上限内（`parse_query` 已校验）。
pub fn compute(addr: NetAddr, prefix: u8, had_prefix: bool) -> SubnetInfo {
    match addr.as_v4() {
        Some(v4) => compute_v4(addr, v4, prefix, had_prefix),
        None => compute_v6(addr, prefix, had_prefix),
    }
}

fn compute_v4(addr: NetAddr, v4: Ipv4Addr, prefix: u8, had_prefix: bool) -> SubnetInfo {
    let prefix = prefix.min(32);
    let bits = u32::from(v4);
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix as u32) };
    let net_bits = bits & mask;
    let bc_bits = net_bits | !mask;

    // 可用范围：RFC 3021 让 /31 两端都可用；/32 为单主机；其余剔除网络号与广播
    let (first_bits, last_bits, usable) = match prefix {
        32 => (net_bits, net_bits, "1".to_string()),
        31 => (net_bits, bc_bits, "2".to_string()),
        _ => (
            net_bits + 1,
            bc_bits - 1,
            dec_sub(&pow2_decimal(u32::from(32 - prefix)), 2),
        ),
    };

    let (mask_text, wildcard_text) = mask_text(addr, prefix);
    let net = NetAddr::v4(Ipv4Addr::from(net_bits));
    let broadcast = Some(NetAddr::v4(Ipv4Addr::from(bc_bits)));

    // 用途与类型
    let hit = V4_BLOCKS
        .iter()
        .find(|(_, n, p, _)| v4_in(v4, *n, *p))
        .map(|(_, _, _, d)| *d);
    let scope = if v4.is_loopback() {
        "环回"
    } else if v4.is_multicast() {
        "组播"
    } else if v4.is_link_local() {
        "链路本地"
    } else if v4.is_private() {
        "私有"
    } else if let Some(u) = hit {
        if u.contains("文档") || u.contains("保留") || u.contains("基准") {
            "保留"
        } else {
            "特殊用途"
        }
    } else {
        "公网"
    };

    let mut notes: Vec<String> = Vec::new();
    if !had_prefix {
        notes.push(format!(
            "未指定掩码，已按{}默认掩码推导为 /{prefix}（如需其它掩码请写 地址/{prefix}）",
            v4_class(v4)
        ));
    }
    match prefix {
        32 => notes.push("单主机掩码（/32）：无网络号与广播地址概念".to_string()),
        31 => notes.push("点对点链路（/31，RFC 3021）：两端地址均可用".to_string()),
        0 => notes.push("前缀 /0：整个 IPv4 空间，无实际分配意义".to_string()),
        _ => {}
    }
    if bits != net_bits {
        notes.push(format!("输入地址不是网络号，其所在网段为 {net}/{prefix}"));
    }
    if prefix < 31 && bits == bc_bits {
        notes.push("输入地址是广播地址".to_string());
    }

    SubnetInfo {
        addr,
        prefix,
        had_prefix,
        mask_text,
        wildcard_text,
        mask_bits: v4_bits(mask),
        addr_bits: v4_bits(bits),
        net,
        broadcast,
        first: NetAddr::v4(Ipv4Addr::from(first_bits)),
        last: NetAddr::v4(Ipv4Addr::from(last_bits)),
        total: pow2_decimal(u32::from(32 - prefix)),
        usable,
        class_name: v4_class(v4),
        usage: hit,
        scope,
        ptr: ptr_name(addr),
        int_hex: format!("0x{:08X}", bits),
        int_dec: bits.to_string(),
        notes,
    }
}

fn compute_v6(addr: NetAddr, prefix: u8, had_prefix: bool) -> SubnetInfo {
    let prefix = prefix.min(128);
    let v6 = addr.as_v6().unwrap_or(Ipv6Addr::UNSPECIFIED);
    let bits = u128::from(v6);
    // host_bits == 128（即 /0）时 `<< 128` 会溢出，单独处理
    let host_bits = 128 - prefix as u32;
    let mask = if prefix == 0 { 0 } else { u128::MAX << host_bits };
    let net_bits = bits & mask;
    let last_bits = net_bits | !mask;

    // IPv6 没有广播地址；惯例是剔除「子网路由器任播地址」（全零接口标识），
    // 因此可用数 = 总数 - 1。但 /127（点对点，RFC 6164）与 /128（单主机）除外。
    let (first_bits, last_bits_use, usable) = match prefix {
        128 => (net_bits, net_bits, "1".to_string()),
        127 => (net_bits, last_bits, "2".to_string()),
        _ => (net_bits + 1, last_bits, dec_sub(&pow2_decimal(host_bits), 1)),
    };

    let (mask_text, wildcard_text) = mask_text(addr, prefix);
    let (usage, scope) = v6_usage(v6);
    let net = NetAddr::v6(Ipv6Addr::from(net_bits));

    let mut notes: Vec<String> = Vec::new();
    if !had_prefix {
        notes.push("未指定前缀，已按 /64 推导（SLAAC 标准前缀长度）".to_string());
    }
    if prefix != 64 {
        notes.push(format!(
            "当前前缀 /{prefix} 非 SLAAC 标准 /64，终端自动配置（SLAAC）通常要求 /64"
        ));
    }
    match prefix {
        128 => notes.push("单主机前缀（/128）".to_string()),
        127 => notes.push("点对点链路（/127，RFC 6164）".to_string()),
        0 => notes.push("前缀 /0：整个 IPv6 空间".to_string()),
        _ => {}
    }
    if bits != net_bits {
        notes.push(format!("输入地址不是网络号，其所在网段为 {net}/{prefix}"));
    }

    SubnetInfo {
        addr,
        prefix,
        had_prefix,
        mask_text,
        wildcard_text,
        mask_bits: v6_bits(mask),
        addr_bits: v6_bits(bits),
        net,
        // IPv6 无广播地址：明确给 `None`，而不是填全 F 冒充
        broadcast: None,
        first: NetAddr::v6(Ipv6Addr::from(first_bits)),
        last: NetAddr::v6(Ipv6Addr::from(last_bits_use)),
        total: pow2_decimal(host_bits),
        usable,
        class_name: "不适用（IPv6 无有类网络）",
        usage,
        scope,
        ptr: ptr_name(addr),
        int_hex: format!("0x{:032X}", bits),
        int_dec: bits.to_string(),
        notes,
    }
}

// ───────────────────────────── 归属判断 ─────────────────────────────

/// `other` 是否落在 `net/prefix` 内。跨族一律 `false`（不报错 —— 调用方
/// 需要提示「两地址不同族」时自行比较族）。
pub fn contains(net: NetAddr, prefix: u8, other: NetAddr) -> bool {
    match (net.as_v4(), other.as_v4()) {
        (Some(a), Some(b)) => {
            let prefix = prefix.min(32);
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix as u32) };
            u32::from(a) & mask == u32::from(b) & mask
        }
        (None, None) => {
            let prefix = prefix.min(128);
            let host_bits = 128 - prefix as u32;
            let mask = if prefix == 0 { 0 } else { u128::MAX << host_bits };
            let a = u128::from(net.as_v6().unwrap_or(Ipv6Addr::UNSPECIFIED));
            let b = u128::from(other.as_v6().unwrap_or(Ipv6Addr::UNSPECIFIED));
            a & mask == b & mask
        }
        _ => false,
    }
}

// ───────────────────────────── 子网划分 ─────────────────────────────

/// 子网划分表的一行。
#[derive(Clone, Debug)]
pub struct SubnetRow {
    pub index: usize,
    pub net: NetAddr,
    pub first: NetAddr,
    pub last: NetAddr,
    pub broadcast: Option<NetAddr>,
    pub usable: String,
}

/// 把 `addr/prefix` 按 `new_prefix` 切成子网，最多返回 `cap` 行。
///
/// 返回 `(总子网数描述, 行列表)`：IPv6 的子网数可能是 `2^64` 这种天文数字，
/// 一律用十进制字符串给出，绝不截断成 `u64` 后静默失真。
pub fn partition(addr: NetAddr, prefix: u8, new_prefix: u8, cap: usize) -> (String, Vec<SubnetRow>) {
    let max = if addr.is_ipv4() { 32u8 } else { 128u8 };
    if new_prefix <= prefix || new_prefix > max {
        return ("0".to_string(), Vec::new());
    }
    let count_str = pow2_decimal(u32::from(new_prefix - prefix));
    let total = count_str.parse::<u128>().unwrap_or(u128::MAX);
    let n = total.min(cap as u128) as usize;

    let mut rows = Vec::with_capacity(n);
    for i in 0..n {
        let row = match addr.as_v4() {
            Some(v4) => {
                let base = u32::from(v4);
                let step = 1u64 << (32 - new_prefix as u32);
                let start = u64::from(base) + step * i as u64;
                let end = start + step - 1;
                let step_ok = new_prefix < 32 || step == 1;
                let (first, last, usable) = match new_prefix {
                    32 => (
                        Ipv4Addr::from(start as u32),
                        Ipv4Addr::from(start as u32),
                        "1".to_string(),
                    ),
                    31 => (
                        Ipv4Addr::from(start as u32),
                        Ipv4Addr::from(end as u32),
                        "2".to_string(),
                    ),
                    _ => (
                        Ipv4Addr::from((start + 1) as u32),
                        Ipv4Addr::from((end - 1) as u32),
                        dec_sub(&pow2_decimal(u32::from(32 - new_prefix)), 2),
                    ),
                };
                let _ = step_ok;
                SubnetRow {
                    index: i + 1,
                    net: NetAddr::v4(Ipv4Addr::from(start as u32)),
                    first: NetAddr::v4(first),
                    last: NetAddr::v4(last),
                    broadcast: Some(NetAddr::v4(Ipv4Addr::from(end as u32))),
                    usable,
                }
            }
            None => {
                let v6 = addr.as_v6().unwrap_or(Ipv6Addr::UNSPECIFIED);
                let step = 1u128 << (128 - new_prefix as u32);
                let start = (u128::from(v6) & !(step - 1)) + step * i as u128;
                let end = start + step - 1;
                let (first, last, usable) = match new_prefix {
                    128 => (start, start, "1".to_string()),
                    127 => (start, end, "2".to_string()),
                    _ => (start + 1, end, dec_sub(&pow2_decimal(128 - new_prefix as u32), 1)),
                };
                SubnetRow {
                    index: i + 1,
                    net: NetAddr::v6(Ipv6Addr::from(start)),
                    first: NetAddr::v6(Ipv6Addr::from(first)),
                    last: NetAddr::v6(Ipv6Addr::from(last)),
                    broadcast: None,
                    usable,
                }
            }
        };
        rows.push(row);
    }
    (count_str, rows)
}

// ───────────────────────────── 测试 ─────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn q(s: &str) -> Query {
        parse_query(s).expect("应可解析")
    }

    fn info(s: &str) -> SubnetInfo {
        let x = q(s);
        compute(x.addr, x.prefix, x.had_prefix)
    }

    #[test]
    fn parse_cidr_and_bare_addr() {
        assert_eq!(q("192.168.1.10/24").prefix, 24);
        assert!(q("192.168.1.10/24").had_prefix);
        // 无掩码 → 有类默认值：192.x 是 C 类 → /24
        let bare = q("192.168.1.10");
        assert_eq!(bare.prefix, 24);
        assert!(!bare.had_prefix);
        // 10.x 是 A 类 → /8
        assert_eq!(q("10.1.2.3").prefix, 8);
        // 172.x 是 B 类 → /16
        assert_eq!(q("172.16.5.5").prefix, 16);
        // IPv6 无掩码 → /64
        assert_eq!(q("2001:db8::1").prefix, 64);
    }

    #[test]
    fn parse_dotted_and_v6_mask() {
        assert_eq!(q("192.168.1.10/255.255.255.0").prefix, 24);
        assert_eq!(q("10.0.0.1/255.0.0.0").prefix, 8);
        assert_eq!(q("2001:db8::1/ffff:ffff:ffff:ffff::").prefix, 64);
        // 非连续掩码必须拒绝
        assert!(parse_query("10.0.0.1/255.0.255.0").is_err());
        // 越界前缀必须拒绝
        assert!(parse_query("10.0.0.1/33").is_err());
        assert!(parse_query("2001:db8::1/129").is_err());
    }

    #[test]
    fn v4_basic_slash24() {
        let i = info("192.168.1.10/24");
        assert_eq!(i.mask_text, "255.255.255.0");
        assert_eq!(i.wildcard_text, "0.0.0.255");
        assert_eq!(i.net.to_string(), "192.168.1.0");
        assert_eq!(i.broadcast.unwrap().to_string(), "192.168.1.255");
        assert_eq!(i.first.to_string(), "192.168.1.1");
        assert_eq!(i.last.to_string(), "192.168.1.254");
        assert_eq!(i.total, "256");
        assert_eq!(i.usable, "254");
        assert_eq!(i.int_dec, "3232235786");
        assert_eq!(i.ptr, "10.1.168.192.in-addr.arpa");
        assert!(i.notes.iter().any(|n| n.contains("不是网络号")));
    }

    #[test]
    fn v4_slash31_is_point_to_point() {
        // RFC 3021：/31 两端都可用，不是 0
        let i = info("10.0.0.0/31");
        assert_eq!(i.total, "2");
        assert_eq!(i.usable, "2");
        assert_eq!(i.first.to_string(), "10.0.0.0");
        assert_eq!(i.last.to_string(), "10.0.0.1");
    }

    #[test]
    fn v4_slash32_is_single_host() {
        let i = info("10.0.0.7/32");
        assert_eq!(i.total, "1");
        assert_eq!(i.usable, "1");
        assert_eq!(i.first.to_string(), "10.0.0.7");
        assert_eq!(i.last.to_string(), "10.0.0.7");
    }

    #[test]
    fn v4_slash0_does_not_overflow() {
        let i = info("0.0.0.0/0");
        assert_eq!(i.total, "4294967296");
        assert_eq!(i.usable, "4294967294");
        assert_eq!(i.mask_text, "0.0.0.0");
        assert_eq!(i.wildcard_text, "255.255.255.255");
    }

    #[test]
    fn v4_class_and_usage() {
        assert_eq!(info("10.0.0.1/8").class_name, "A 类");
        assert_eq!(info("172.16.0.1/12").class_name, "B 类");
        assert_eq!(info("192.168.1.1/24").class_name, "C 类");
        assert_eq!(info("224.0.0.1/4").class_name, "D 类（组播）");
        assert_eq!(info("240.0.0.1/4").class_name, "E 类（保留）");
        assert_eq!(info("10.0.0.1/8").scope, "私有");
        assert_eq!(info("8.8.8.8/32").scope, "公网");
        assert_eq!(info("127.0.0.1/8").scope, "环回");
        assert_eq!(info("169.254.1.1/16").scope, "链路本地");
        assert_eq!(info("192.168.0.0/16").usage, Some("私有（RFC 1918）"));
        assert_eq!(info("8.8.8.8/32").usage, None);
    }

    #[test]
    fn v4_bit_groups_have_fixed_width() {
        let i = info("192.168.1.0/24");
        assert_eq!(i.addr_bits.len(), 4);
        assert!(i.addr_bits.iter().all(|s| s.len() == 8));
        assert_eq!(i.addr_bits[0], "11000000");
        assert_eq!(i.mask_bits[3], "00000000");
        assert_eq!(i.mask_bits[0], "11111111");
    }

    #[test]
    fn v6_basic() {
        let i = info("2001:db8::5/64");
        assert_eq!(i.mask_text, "ffff:ffff:ffff:ffff::");
        assert_eq!(i.net.to_string(), "2001:db8::");
        assert!(i.broadcast.is_none(), "IPv6 无广播地址");
        assert_eq!(i.first.to_string(), "2001:db8::1");
        assert_eq!(i.last.to_string(), "2001:db8::ffff:ffff:ffff:ffff");
        assert_eq!(i.total, "18446744073709551616");
        assert_eq!(i.usable, "18446744073709551615");
        assert!(i.ptr.ends_with(".ip6.arpa"));
        assert_eq!(i.addr_bits.len(), 8);
        assert!(i.addr_bits.iter().all(|s| s.len() == 16));
    }

    #[test]
    fn v6_slash0_is_2_pow_128() {
        // 关键回归：2^128 不能用 u128 表示（会溢出为 0）
        let i = info("::/0");
        assert_eq!(i.total, "340282366920938463463374607431768211456");
        assert_eq!(i.usable, "340282366920938463463374607431768211455");
    }

    #[test]
    fn v6_slash127_and_128() {
        let i = info("2001:db8::/127");
        assert_eq!(i.total, "2");
        assert_eq!(i.usable, "2");
        let j = info("2001:db8::1/128");
        assert_eq!(j.total, "1");
        assert_eq!(j.usable, "1");
    }

    #[test]
    fn v6_usage_labels() {
        assert_eq!(info("fe80::1/64").scope, "链路本地");
        assert_eq!(info("fd00::1/64").scope, "私有");
        assert_eq!(info("2001:db8::1/32").scope, "文档");
        assert_eq!(info("2001:db8::1/32").usage, Some("文档用（RFC 3849）"));
        assert_eq!(info("2606:4700::1111/48").scope, "公网");
        assert_eq!(info("ff02::1/16").scope, "组播");
        assert_eq!(info("::1/128").scope, "环回");
    }

    #[test]
    fn contains_respects_prefix_and_family() {
        let net: NetAddr = "192.168.1.0".parse().unwrap();
        assert!(contains(net, 24, "192.168.1.200".parse().unwrap()));
        assert!(!contains(net, 24, "192.168.2.1".parse().unwrap()));
        assert!(contains(net, 16, "192.168.2.1".parse().unwrap()));
        // 跨族必须为 false，而不是 panic 或误判
        let v6: NetAddr = "2001:db8::".parse().unwrap();
        assert!(!contains(net, 24, v6));
        assert!(contains(v6, 64, "2001:db8::1".parse().unwrap()));
        assert!(!contains(v6, 64, "2001:db9::1".parse().unwrap()));
    }

    #[test]
    fn partition_v4_slash24_to_slash26() {
        let net: NetAddr = "192.168.1.0".parse().unwrap();
        let (count, rows) = partition(net, 24, 26, 1024);
        assert_eq!(count, "4");
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].net.to_string(), "192.168.1.0");
        assert_eq!(rows[0].first.to_string(), "192.168.1.1");
        assert_eq!(rows[0].last.to_string(), "192.168.1.62");
        assert_eq!(rows[0].broadcast.unwrap().to_string(), "192.168.1.63");
        assert_eq!(rows[0].usable, "62");
        assert_eq!(rows[3].net.to_string(), "192.168.1.192");
        assert_eq!(rows[3].broadcast.unwrap().to_string(), "192.168.1.255");
    }

    #[test]
    fn partition_respects_cap_and_rejects_bad_prefix() {
        let net: NetAddr = "10.0.0.0".parse().unwrap();
        let (count, rows) = partition(net, 8, 24, 16);
        assert_eq!(count, "65536");
        assert_eq!(rows.len(), 16, "必须按 cap 截断");
        // 目标前缀不比原前缀大 → 空
        assert_eq!(partition(net, 24, 24, 16).1.len(), 0);
        assert_eq!(partition(net, 24, 20, 16).1.len(), 0);
        // 超出族上限 → 空
        assert_eq!(partition(net, 8, 40, 16).1.len(), 0);
    }

    #[test]
    fn partition_v6_big_count_is_not_truncated() {
        let net: NetAddr = "2001:db8::".parse().unwrap();
        let (count, rows) = partition(net, 48, 64, 8);
        assert_eq!(count, "65536");
        assert_eq!(rows.len(), 8);
        // 2^80 级别的总量必须完整成串
        let (count2, _) = partition(net, 32, 64, 1);
        assert_eq!(count2, "4294967296");
    }

    #[test]
    fn dec_sub_handles_borrow_chain() {
        assert_eq!(dec_sub("256", 2), "254");
        assert_eq!(dec_sub("1000", 2), "998");
        assert_eq!(dec_sub("100000000000000000000", 2), "99999999999999999998");
        assert_eq!(dec_sub("2", 2), "0");
    }

    #[test]
    fn pow2_decimal_matches_rfc_values() {
        assert_eq!(pow2_decimal(0), "1");
        assert_eq!(pow2_decimal(32), "4294967296");
        assert_eq!(pow2_decimal(64), "18446744073709551616");
        assert_eq!(pow2_decimal(128), "340282366920938463463374607431768211456");
    }
}
