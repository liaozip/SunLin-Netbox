//! 目标解析引擎 —— IPv4 / IPv6 双栈。
//!
//! 支持语法（可混用，逗号 / 分号 / 空格 / 换行 / 竖线均为分隔符）：
//!
//! ```text
//! 192.168.1.10                     单 IP（IPv4）
//! 192.168.1.10,192.168.1.11        多 IP
//! 2001:db8::1                      单 IP（IPv6，支持各种压缩写法）
//! [2001:db8::1]                    方括号写法（URL 风格，可直接粘）
//! fe80::1%9                        链路本地 + 作用域（%后为接口序号）
//! fe80::1%eth0                     作用域亦可为接口名（运行时解析为序号）
//! 10.0.0.0/24                       IPv4 CIDR（/30 及以下自动剔除网络号与广播地址）
//! 2001:db8::/120                    IPv6 CIDR（**前缀不得宽于 /112**，见下）
//! 192.168.1.20-192.168.1.60         完整区间
//! 192.168.1.20-60                   末位段区间（仅 IPv4）
//! 2001:db8::1-2001:db8::20          IPv6 区间（须写完整形态）
//! 192.168.1.*                       通配（等价 1-254，**仅 IPv4**）
//! router.lan / example.com          主机名（DNS 解析，A 与 AAAA 一并收取）
//! @hosts.txt  ./list.lst            @ 前缀 或 已存在的文件路径 → 逐行读入（可嵌套）
//! # 注释                            行内 # 与 // 之后的内容被忽略
//! ```
//!
//! # 为什么 IPv6 CIDR 有前缀下限
//!
//! IPv6 的局域网标准前缀是 `/64`，即 `2^64` 个地址 —— **逐地址枚举在物理上
//! 不可能完成**（按每秒 100 万个地址算需要 58 万年）。因此对宽于
//! [`V6_MIN_ENUM_PREFIX`]（`/112`，65536 个地址）的网段**直接拒绝并说明**，
//! 而不是像 IPv4 那样静默截断到上限 —— 后者会让用户误以为「整个 /64 已扫完」，
//! 这是比报错更糟的失败模式。

use std::collections::HashSet;
use std::net::ToSocketAddrs;
use std::path::Path;

use super::addr::{self, NetAddr, V6_MIN_ENUM_PREFIX};

const MAX_FILE_DEPTH: usize = 8;

/// 单个主机名最多收取的地址数（A + AAAA 合计），防止 DNS 泛解析刷爆目标集。
const NAME_ADDR_CAP: usize = 8;

#[derive(Clone, Debug, Default)]
pub struct TargetSet {
    pub hosts: Vec<NetAddr>,
    pub names_resolved: Vec<(String, NetAddr)>,
    pub warnings: Vec<String>,
    pub files_loaded: Vec<String>,
    pub truncated: bool,
    /// 展开后遇到的总量（截断前），用于给用户提示
    pub requested: usize,
}

impl TargetSet {
    pub fn is_empty(&self) -> bool {
        self.hosts.is_empty()
    }

    pub fn len(&self) -> usize {
        self.hosts.len()
    }

    /// 目标中 IPv4 的数量。
    pub fn count_v4(&self) -> usize {
        self.hosts.iter().filter(|h| h.is_ipv4()).count()
    }

    /// 目标中 IPv6 的数量。
    pub fn count_v6(&self) -> usize {
        self.hosts.iter().filter(|h| h.is_ipv6()).count()
    }

    /// 「12 个主机」或「12 个主机（IPv4 4 · IPv6 8）」——供日志与导出复用。
    pub fn family_summary(&self) -> String {
        let n = self.hosts.len();
        let v4 = self.count_v4();
        let v6 = self.count_v6();
        if v6 == 0 || v4 == 0 {
            format!("{n} 个主机（{}）", if v6 > 0 { "IPv6" } else { "IPv4" })
        } else {
            format!("{n} 个主机（IPv4 {v4} · IPv6 {v6}）")
        }
    }
}

/// 文本 → 目标集合。`limit` 为主机数硬上限（超出即截断并告警）。
pub fn parse(expr: &str, limit: usize) -> TargetSet {
    let mut ts = TargetSet::default();
    let mut seen: HashSet<NetAddr> = HashSet::new();
    let mut files: HashSet<String> = HashSet::new();
    let limit = limit.max(1);
    parse_text(expr, limit, 0, &mut ts, &mut seen, &mut files);
    if ts.requested > ts.hosts.len() {
        ts.truncated = true;
        ts.warnings.push(format!(
            "目标数量 {} 超出上限 {}，已截断；可在设置中调高上限",
            ts.requested, limit
        ));
    }
    ts
}

fn parse_text(
    text: &str,
    limit: usize,
    depth: usize,
    ts: &mut TargetSet,
    seen: &mut HashSet<NetAddr>,
    files: &mut HashSet<String>,
) {
    if depth > MAX_FILE_DEPTH {
        ts.warnings.push("列表文件嵌套层数过深，已中止继续展开".to_string());
        return;
    }

    for raw_line in text.lines() {
        let line = strip_comment(raw_line);
        for tok in split_fields(&line) {
            if ts.hosts.len() >= limit {
                // 仍然累计 requested 以便给出准确提示
                count_only(&tok, ts);
                continue;
            }
            let before = ts.hosts.len();
            parse_token(&tok, limit, depth, ts, seen, files);
            // 该 token 展开出的总量（可能被 limit 截断）
            ts.requested += ts.hosts.len().saturating_sub(before);
        }
    }
}

/// 仅统计（已触达上限时使用），保证 `requested` 反映真实规模。
fn count_only(tok: &str, ts: &mut TargetSet) {
    if tok.contains('/') || tok.contains('-') {
        ts.requested += 1; // 粗略计入，足以提示“超出上限”
    }
}

fn parse_token(
    tok: &str,
    limit: usize,
    depth: usize,
    ts: &mut TargetSet,
    seen: &mut HashSet<NetAddr>,
    files: &mut HashSet<String>,
) {
    let tok = tok.trim();
    if tok.is_empty() {
        return;
    }

    // ── 1. @文件 或 直接给出文件路径 ──
    let explicit_file = tok.starts_with('@');
    let candidate = tok.trim_start_matches('@');
    if explicit_file || looks_like_path(candidate) {
        if Path::new(candidate).is_file() {
            let key = candidate.to_string();
            if !files.insert(key.clone()) {
                ts.warnings.push(format!("列表文件 {candidate} 重复引用，已跳过"));
                return;
            }
            match std::fs::read_to_string(candidate) {
                Ok(content) => {
                    ts.files_loaded.push(candidate.to_string());
                    parse_text(&content, limit, depth + 1, ts, seen, files);
                }
                Err(e) => ts.warnings.push(format!("列表文件 {candidate} 读取失败：{e}")),
            }
            return;
        }
        if explicit_file {
            ts.warnings.push(format!("列表文件 {candidate} 不存在或不是文件"));
            return;
        }
    }

    // ── 2. CIDR（IPv4 / IPv6 共用入口）──
    if let Some((net, pfx)) = tok.split_once('/') {
        match parse_net_addr(net.trim()) {
            Some(n) => match pfx.trim().parse::<u8>() {
                Ok(prefix) => expand_cidr(n, prefix, limit, ts, seen),
                Err(_) => ts
                    .warnings
                    .push(format!("{tok} 的前缀长度不是合法数字")),
            },
            None => ts.warnings.push(format!("{tok} 不是合法的 CIDR 网段")),
        }
        return;
    }

    // ── 3. 区间 ──
    if tok.contains('-') {
        let (start, end) = tok.split_once('-').unwrap();
        match parse_net_addr(start.trim()) {
            Some(a) => match parse_range_end(a, end.trim()) {
                Some(b) => expand_range(a, b, limit, ts, seen),
                None => {
                    // 必须把「跨族区间」与「写错了」分开报：前者的修法是换写法，
                    // 若只笼统说「无法识别」，用户会反复改语法却永远改不对。
                    let cross = parse_net_addr(end.trim())
                        .map(|b| b.is_ipv4() != a.is_ipv4())
                        .unwrap_or(false);
                    ts.warnings.push(if cross {
                        format!("{tok} 的区间两端地址族不一致（区间必须同族）—— 已忽略；请拆成两个同族区间，或改用 CIDR 分别指定")
                    } else {
                        format!("{tok} 的区间右端无法识别（支持 1.2.3.5、末位 5、或同族的完整地址）")
                    });
                }
            },
            None => ts
                .warnings
                .push(format!("{tok} 的区间左端不是合法地址")),
        }
        return;
    }

    // ── 4. 通配 192.168.1.*（IPv6 无此写法）──
    if tok.contains('*') {
        if let Some(prefix) = tok.strip_suffix(".*") {
            if let Some(base) = parse_net_addr(&format!("{}.0", prefix)) {
                if base.is_ipv4() {
                    expand_cidr(base, 24, limit, ts, seen);
                    return;
                }
            }
        }
        ts.warnings
            .push(format!("{tok} 的通配符位置不受支持（仅支持 IPv4 末位 *）"));
        return;
    }

    // ── 5. 单 IP（v4 / v6，含 `%作用域` 与方括号写法）──
    if let Some(ip) = parse_net_addr(tok) {
        push_host(ip, ts, seen);
        return;
    }

    // ── 6. 主机名 ──
    resolve_name(tok, limit, ts, seen);
}

/// 解析单个地址 token，额外接受 `%接口名` 形态的作用域。
///
/// `NetAddr::from_str` 只认**数值**作用域（`fe80::1%9`）—— 把接口名折成索引要问
/// 操作系统，属于边界职责，不该塞进纯值类型。但用户实际粘进来的往往是
/// `fe80::1%en0`（`ifconfig`、`ndp -an` 的输出就是这个形态），故在此补上这一步。
fn parse_net_addr(tok: &str) -> Option<NetAddr> {
    if let Ok(a) = tok.parse::<NetAddr>() {
        return Some(a);
    }
    let inner = tok
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .unwrap_or(tok);
    let (head, name) = inner.split_once('%')?;
    let base: NetAddr = head.trim().parse().ok()?;
    let v6 = base.as_v6()?; // 作用域只对 IPv6 有意义
    let name = name.trim();
    let idx = name
        .parse::<u32>()
        .ok()
        .or_else(|| crate::sys::iface_index(name))?;
    Some(NetAddr::v6_scoped(v6, idx))
}

fn warn_once(ts: &mut TargetSet, msg: String) {
    if !ts.warnings.contains(&msg) {
        ts.warnings.push(msg);
    }
}

/// 链路本地 IPv6 缺作用域时的**安全**补全：**仅当候选接口唯一时才填**。
///
/// 多网卡机器上「猜一个接口」会把探测发往错误的链路，而且不报错 —— 这比直接失败
/// 更糟（用户会以为目标不在线）。因此候选多于一个时原样返回，由调用方给出告警。
fn fill_link_local_scope(ip: NetAddr) -> NetAddr {
    if !ip.is_ipv6() || !ip.is_link_local() || ip.scope() != 0 {
        return ip;
    }
    let list = crate::sys::ipv6_link_local_ifaces();
    match (list.as_slice(), ip.as_v6()) {
        ([(idx, _)], Some(v6)) => NetAddr::v6_scoped(v6, *idx),
        _ => ip,
    }
}

/// 链路本地目标缺作用域、且无法唯一确定时给出的可执行告警。
fn link_local_warning(what: &str) -> String {
    let hint = crate::sys::scope_hint();
    if hint.is_empty() {
        format!("{what} 是链路本地 IPv6，但未指定作用域，且本机没有可用的 IPv6 链路 —— 无法探测")
    } else {
        format!("{what} 是链路本地 IPv6，必须指定作用域才能发包；请在地址后写 `%编号` 或 `%接口名`{hint}")
    }
}

fn push_host(ip: NetAddr, ts: &mut TargetSet, seen: &mut HashSet<NetAddr>) {
    let ip = fill_link_local_scope(ip);
    if ip.is_ipv6() && ip.is_link_local() && ip.scope() == 0 {
        warn_once(ts, link_local_warning("该目标"));
    }
    if seen.insert(ip) {
        ts.hosts.push(ip);
    }
}

fn expand_cidr(
    net: NetAddr,
    prefix: u8,
    limit: usize,
    ts: &mut TargetSet,
    seen: &mut HashSet<NetAddr>,
) {
    if net.is_ipv4() {
        let v4 = net.as_v4().expect("is_ipv4 已确认");
        let Some((first, last)) = addr::v4_cidr_bounds(v4, prefix) else {
            ts.warnings
                .push(format!("{net}/{prefix} 前缀长度非法（0-32）"));
            return;
        };
        let mut emitted = 0usize;
        let mut i = first;
        while i <= last {
            if emitted >= limit {
                ts.requested += (last - i + 1) as usize;
                break;
            }
            let ip = NetAddr::from(std::net::Ipv4Addr::from(i as u32));
            if seen.insert(ip) {
                ts.hosts.push(ip);
                emitted += 1;
            }
            i += 1;
        }
        return;
    }

    // ── IPv6 ──
    let mut net = net;
    if net.is_link_local() && net.scope() == 0 {
        let filled = fill_link_local_scope(net);
        if filled.scope() == 0 {
            // 展开一整段注定发不出去的地址没有意义，直接连提示一起拒绝
            ts.warnings
                .push(link_local_warning(&format!("{net}/{prefix}")));
            return;
        }
        ts.warnings.push(format!(
            "{net}/{prefix} 未写作用域，已按本机唯一可用的 IPv6 链路补为 {filled}/{prefix}"
        ));
        net = filled;
    }
    // 作用域必须**逐地址继承**：链路本地网段展开出的每个地址都需要它，
    // 否则生成的整批目标都会在发包时因缺 zone id 而失败。
    let scope = net.scope();

    let v6 = net.as_v6().expect("非 v4 即 v6");
    if prefix < V6_MIN_ENUM_PREFIX {
        ts.warnings.push(format!(
            "{net}/{prefix} 网段过大（含 2^{} 个地址），无法逐地址扫描；\
             请改用 /{V6_MIN_ENUM_PREFIX} 或更窄的前缀（例如 {net}/{V6_MIN_ENUM_PREFIX}），\
             或用具体地址/区间逐个指定",
            128u32 - prefix as u32
        ));
        return;
    }
    let Some((base, last, _size)) = addr::v6_cidr_bounds(v6, prefix) else {
        ts.warnings
            .push(format!("{net}/{prefix} 前缀长度非法（0-128）"));
        return;
    };

    // `/112` 上限也只有 65536 个地址，逐个展开安全；仍按 limit 收口。
    //
    // 注意 `/128`：此时 `base == last`，整段**只有一个地址**，而它就是用户显式
    // 指定的那一个。若照搬「跳过 base」的规则，它会被子网路由器任播地址的判据
    // 吃掉 —— 表现为「输入合法、零告警、目标为空」，是最难排查的一类缺陷。
    let single = base == last;
    let mut emitted = 0usize;
    let mut cur = base;
    loop {
        if emitted >= limit {
            ts.requested += (last - cur) as usize + 1;
            break;
        }
        // 跳过全零接口标识（子网路由器任播地址），与 IPv4 剔除网络号同理
        if single || cur != base {
            let ip = NetAddr::v6_scoped(std::net::Ipv6Addr::from(cur), scope);
            if seen.insert(ip) {
                ts.hosts.push(ip);
                emitted += 1;
            }
        }
        if cur == last {
            break;
        }
        cur += 1;
    }
}

fn parse_range_end(start: NetAddr, end: &str) -> Option<NetAddr> {
    // 1) 完整地址（同族）
    if let Ok(ip) = end.parse::<NetAddr>() {
        if ip.is_ipv4() == start.is_ipv4() {
            return Some(ip);
        }
        return None;
    }
    // 2) 末位段简写 —— 仅 IPv4 有意义（IPv6 的「末位段」跨越 16 位边界，易生歧义）
    if let Some(sv4) = start.as_v4() {
        if let Ok(last) = end.parse::<u8>() {
            let mut o = sv4.octets();
            o[3] = last;
            return Some(NetAddr::from(std::net::Ipv4Addr::from(o)));
        }
    }
    None
}

fn expand_range(
    a: NetAddr,
    b: NetAddr,
    limit: usize,
    ts: &mut TargetSet,
    seen: &mut HashSet<NetAddr>,
) {
    let (lo, hi, base) = match (a.as_v4(), b.as_v4()) {
        (Some(x), Some(y)) => {
            let (x, y) = (u32::from(x), u32::from(y));
            if x <= y {
                (u128::from(x), u128::from(y), 0u128)
            } else {
                (u128::from(y), u128::from(x), 0u128)
            }
        }
        _ => {
            let (x, y) = match (a.as_v6(), b.as_v6()) {
                (Some(x), Some(y)) => (u128::from(x), u128::from(y)),
                // 两端族不一致 —— 无法构成有意义区间
                _ => {
                    ts.warnings
                        .push(format!("区间 {a}-{b} 两端地址族不一致，已跳过"));
                    return;
                }
            };
            if x <= y {
                (x, y, 1u128)
            } else {
                (y, x, 1u128)
            }
        }
    };

    let mut emitted = 0usize;
    let mut cur = lo;
    loop {
        if emitted >= limit {
            ts.requested += (hi - cur) as usize + 1;
            break;
        }
        let ip = if base == 0 {
            NetAddr::from(std::net::Ipv4Addr::from(cur as u32))
        } else {
            // 区间继承左端的作用域（链路本地区间经常需要它）
            NetAddr::v6_scoped(std::net::Ipv6Addr::from(cur), a.scope())
        };
        if seen.insert(ip) {
            ts.hosts.push(ip);
            emitted += 1;
        }
        if cur == hi {
            break;
        }
        cur += 1;
    }
}

/// 主机名解析：**A 与 AAAA 一并收取**。
///
/// 双栈主机同一名字会同时返回 v4 与 v6 记录，只取 v4 会让 IPv6 目标永远
/// 无法通过主机名进入扫描 —— 这正是本模块要从「IPv4 only」走出来的核心。
fn resolve_name(name: &str, limit: usize, ts: &mut TargetSet, seen: &mut HashSet<NetAddr>) {
    match (name, 0u16).to_socket_addrs() {
        Ok(iter) => {
            let mut hit = 0usize;
            for sockaddr in iter {
                if hit >= NAME_ADDR_CAP || ts.hosts.len() >= limit {
                    break;
                }
                let na = match sockaddr.ip() {
                    std::net::IpAddr::V4(v) => NetAddr::from(v),
                    // 解析结果不带 zone id。链路本地结果在**候选接口唯一**时补齐；
                    // 多于一个则保持原样并告警 —— 猜接口会把探测发到错误链路，
                    // 而 probe 层会把它标成「缺少作用域」，比静默失败清楚得多。
                    std::net::IpAddr::V6(v) => fill_link_local_scope(NetAddr::v6(v)),
                };
                if na.is_ipv6() && na.is_link_local() && na.scope() == 0 {
                    warn_once(
                        ts,
                        link_local_warning(&format!("主机名 {name} 解析出的链路本地地址")),
                    );
                }
                hit += 1;
                if seen.insert(na) {
                    ts.hosts.push(na);
                }
                ts.names_resolved.push((name.to_string(), na));
            }
            if hit == 0 {
                ts.warnings.push(format!("主机名 {name} 未解析出任何地址"));
            }
        }
        Err(e) => ts.warnings.push(format!("主机名 {name} 解析失败：{e}")),
    }
}

fn strip_comment(line: &str) -> String {
    let mut s = line;
    if let Some(i) = s.find("//") {
        s = &s[..i];
    }
    if let Some(i) = s.find('#') {
        s = &s[..i];
    }
    if let Some(i) = s.find('；') {
        s = &s[..i];
    }
    s.to_string()
}

fn split_fields(line: &str) -> Vec<String> {
    line.split(|c: char| {
        matches!(c, ',' | ';' | ' ' | '\t' | '\r' | '|' | '、' | '，')
    })
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty())
    .collect()
}

fn looks_like_path(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.ends_with(".txt")
        || lower.ends_with(".lst")
        || lower.ends_with(".list")
        || lower.ends_with(".csv")
        || s.contains('\\')
        || s.contains('/') && !s.contains("://") && !addr::looks_like_cidr(s)
}

/// 解析端口列表，支持 `80,443`、`1-1024`、`22 80 8080`、混合写法。
pub fn parse_port_list(expr: &str) -> Vec<u16> {
    let mut out: Vec<u16> = Vec::new();
    let mut seen: HashSet<u16> = HashSet::new();
    for field in split_fields(expr) {
        if let Some((a, b)) = field.split_once('-') {
            match (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                (Ok(lo), Ok(hi)) => {
                    let (lo, hi) = if lo <= hi { (lo, hi) } else { (hi, lo) };
                    // 上限保护：一次最多展开 65535 个端口
                    for p in lo..=hi {
                        if seen.insert(p) {
                            out.push(p);
                        }
                    }
                }
                _ => continue,
            }
        } else if let Ok(p) = field.trim().parse::<u16>() {
            if p > 0 && seen.insert(p) {
                out.push(p);
            }
        }
    }
    out.retain(|p| *p > 0);
    // 归一化输出：同一组端口无论怎么写（`443,1-2,443` / `1-2,443`）都必须给出
    // 同一串结果，否则「端口策略」的展示与扫描顺序会随写法漂移。
    out.sort_unstable();
    out
}

// ───────────────────────────── 测试 ─────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn hosts(e: &str, limit: usize) -> Vec<String> {
        parse(e, limit).hosts.iter().map(|h| h.to_string()).collect()
    }

    // ── IPv4 回归：既有行为不得改变 ──

    #[test]
    fn v4_single_and_multi() {
        assert_eq!(hosts("192.168.1.10", 100), vec!["192.168.1.10"]);
        assert_eq!(
            hosts("192.168.1.10,192.168.1.11", 100),
            vec!["192.168.1.10", "192.168.1.11"]
        );
    }

    #[test]
    fn v4_cidr_24() {
        let h = hosts("10.0.0.0/30", 100);
        assert_eq!(h, vec!["10.0.0.1", "10.0.0.2"]);
    }

    #[test]
    fn v4_cidr_32_keeps_single() {
        assert_eq!(hosts("10.0.0.7/32", 100), vec!["10.0.0.7"]);
    }

    #[test]
    fn v4_range_full_and_last_octet() {
        assert_eq!(
            hosts("10.0.0.1-10.0.0.3", 100),
            vec!["10.0.0.1", "10.0.0.2", "10.0.0.3"]
        );
        assert_eq!(
            hosts("10.0.0.1-3", 100),
            vec!["10.0.0.1", "10.0.0.2", "10.0.0.3"]
        );
    }

    #[test]
    fn v4_wildcard() {
        let h = hosts("192.168.1.*", 1000);
        assert_eq!(h.len(), 254);
        assert_eq!(h[0], "192.168.1.1");
        assert_eq!(h[253], "192.168.1.254");
    }

    #[test]
    fn dedup_across_forms() {
        // 同一地址以 CIDR / 单点 / 区间三种写法出现，只应保留一份
        let h = hosts("10.0.0.1 10.0.0.0/30 10.0.0.1-10.0.0.2", 100);
        assert_eq!(h, vec!["10.0.0.1", "10.0.0.2"]);
    }

    #[test]
    fn limit_truncates_and_flags() {
        let ts = parse("10.0.0.0/24", 10);
        assert_eq!(ts.len(), 10);
        assert!(ts.truncated);
        assert!(ts.warnings.iter().any(|w| w.contains("超出上限")));
    }

    // ── IPv6 ──

    #[test]
    fn v6_single() {
        assert_eq!(hosts("2001:db8::1", 100), vec!["2001:db8::1"]);
    }

    #[test]
    fn v6_single_bracketed() {
        assert_eq!(hosts("[2001:db8::1]", 100), vec!["2001:db8::1"]);
    }

    #[test]
    fn v6_link_local_keeps_scope() {
        let h = hosts("fe80::1%9", 100);
        assert_eq!(h, vec!["fe80::1%9"]);
    }

    #[test]
    fn v6_cidr_120_enumeration() {
        let h = hosts("2001:db8::/120", 1000);
        // 跳过子网路由器任播地址（全零接口标识），故为 255 个
        assert_eq!(h.len(), 255);
        assert_eq!(h[0], "2001:db8::1");
        assert_eq!(h[254], "2001:db8::ff");
    }

    #[test]
    fn v6_cidr_128_keeps_single() {
        assert_eq!(hosts("2001:db8::5/128", 100), vec!["2001:db8::5"]);
    }

    #[test]
    fn v6_wide_cidr_is_refused_not_silently_truncated() {
        let ts = parse("2001:db8::/64", 4096);
        assert!(ts.hosts.is_empty(), "过宽网段必须拒绝而非静默截断");
        assert!(
            ts.warnings.iter().any(|w| w.contains("网段过大")),
            "必须给出明确告警，实际告警：{:?}",
            ts.warnings
        );
        // 告警里要给出可直接使用的替代写法
        assert!(ts.warnings.iter().any(|w| w.contains("/112")));
    }

    #[test]
    fn v6_cidr_112_is_allowed() {
        // /112 恰好落在「允许枚举的最宽前缀」下限上：共 65536 个地址，
        // 剔除全零接口标识（子网路由器任播地址）后为 65535 个。
        let ts = parse("2001:db8::/112", 70_000);
        assert_eq!(ts.len(), 65_535);
        assert!(!ts.truncated, "上限足够时不得标记截断");
        assert_eq!(ts.hosts[0].to_string(), "2001:db8::1");

        // 同一网段在主机上限收窄时必须**如实报告截断**，
        // 否则用户会以为整段都扫过了。
        let small = parse("2001:db8::/112", 4096);
        assert_eq!(small.len(), 4096);
        assert!(small.truncated);
        assert!(small.warnings.iter().any(|w| w.contains("超出上限")));
    }

    #[test]
    fn v6_range() {
        assert_eq!(
            hosts("2001:db8::1-2001:db8::3", 100),
            vec!["2001:db8::1", "2001:db8::2", "2001:db8::3"]
        );
    }

    #[test]
    fn v6_reversed_range_normalizes() {
        assert_eq!(
            hosts("2001:db8::3-2001:db8::1", 100),
            vec!["2001:db8::1", "2001:db8::2", "2001:db8::3"]
        );
    }

    #[test]
    fn v6_range_inherits_scope() {
        let h = hosts("fe80::1%9-fe80::3%9", 100);
        assert_eq!(h, vec!["fe80::1%9", "fe80::2%9", "fe80::3%9"]);
    }

    #[test]
    fn mixed_family_range_is_rejected() {
        let ts = parse("10.0.0.1-2001:db8::5", 100);
        assert!(ts.hosts.is_empty());
        assert!(ts.warnings.iter().any(|w| w.contains("地址族不一致")));
    }

    #[test]
    fn wildcard_rejected_for_v6() {
        let ts = parse("2001:db8::*", 100);
        assert!(ts.hosts.is_empty());
        assert!(ts.warnings.iter().any(|w| w.contains("通配符")));
    }

    #[test]
    fn mixed_families_coexist() {
        let h = hosts("10.0.0.1 2001:db8::1 fe80::1%3", 100);
        assert_eq!(h, vec!["10.0.0.1", "2001:db8::1", "fe80::1%3"]);
    }

    #[test]
    fn family_summary_counts_both() {
        let ts = parse("10.0.0.1 10.0.0.2 2001:db8::1", 100);
        assert_eq!(ts.count_v4(), 2);
        assert_eq!(ts.count_v6(), 1);
        assert!(ts.family_summary().contains("IPv4 2"));
        assert!(ts.family_summary().contains("IPv6 1"));
    }

    #[test]
    fn family_summary_single_family() {
        let ts = parse("10.0.0.1 10.0.0.2", 100);
        assert_eq!(ts.family_summary(), "2 个主机（IPv4）");
    }

    // ── 其他 ──

    #[test]
    fn comments_are_stripped() {
        assert_eq!(hosts("# 注释\n10.0.0.1 // 行内", 100), vec!["10.0.0.1"]);
    }

    #[test]
    fn port_list_parsing() {
        assert_eq!(parse_port_list("80,443"), vec![80, 443]);
        assert_eq!(parse_port_list("1-3"), vec![1, 2, 3]);
        assert_eq!(parse_port_list("22 80"), vec![22, 80]);
        assert_eq!(parse_port_list("443,1-2,443"), vec![1, 2, 443]);
    }

    #[test]
    fn ipv6_literal_not_mistaken_for_path() {
        let ts = parse("2001:db8::/120", 10);
        assert!(
            ts.files_loaded.is_empty(),
            "IPv6 CIDR 不得被当作列表文件"
        );
        assert!(!ts.hosts.is_empty());
    }

    #[test]
    fn v4_mapped_v6_parses() {
        // `::ffff:192.168.1.1` 是合法 IPv6；应作为 IPv6 目标保留
        let h = hosts("::ffff:192.168.1.1", 100);
        assert_eq!(h.len(), 1);
        let a: NetAddr = h[0].parse().unwrap();
        assert!(a.is_ipv6());
    }

    #[test]
    fn ipv6_addr_consts_sanity() {
        // 防止 `v6_cidr_bounds` 的掩码计算被后续改动破坏
        let (base, last, size) =
            addr::v6_cidr_bounds("2001:db8:1:2:3:4:5:6".parse::<Ipv6Addr>().unwrap(), 48).unwrap();
        assert_eq!(base, u128::from("2001:db8:1::".parse::<Ipv6Addr>().unwrap()));
        assert_eq!(size, 1u128 << 80);
        assert_eq!(last, base + size - 1);
        let _ = Ipv4Addr::new(1, 1, 1, 1);
    }
}
