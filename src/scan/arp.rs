//! MAC 地址发现 —— **IPv4 走 ARP，IPv6 走 NDP**（邻居发现）。
//!
//! 策略：**先用免提权的探测把系统邻居表“喂”起来，再一次性读表**。
//! 这是唯一在所有平台上都无需管理员权限、且真实有效的做法 ——
//! 内核只有在真正发包前才会解析目标 MAC/链路层地址，所以先发探测再读表是必要条件。
//!
//! | 平台 | IPv4 读表 | IPv6 读表 |
//! |------|-----------|-----------|
//! | Windows | `GetIpNetTable`（iphlpapi） | `netsh interface ipv6 show neighbors` |
//! | Linux | `/proc/net/arp`，回退 `ip neigh` | `ip -6 neigh` |
//! | macOS | `arp -an` | `ndp -an` |
//!
//! # 为什么 IPv6 侧在 Windows 上走文本而不是 `GetIpNetTable2`
//!
//! `MIB_IPNET_ROW2` 内嵌 `SOCKADDR_INET`（28 字节联合）紧跟一个**要求 8 字节对齐的
//! `NET_LUID` 联合**，手工镜像结构布局极易差 1 字节 —— 而错位的后果是**静默产出
//! 垃圾 MAC**。对一个让用户据此做资产登记的工具来说，这种「不报错的错误」比慢一点
//! 危险得多。`netsh` 的文本表格式稳定、可校验（MAC 必须是 12 位十六进制），
//! 代价仅为扫描收尾时的一次进程调用。
//!
//! # 作用域（zone id）的对齐问题
//!
//! 同一件事在三个来源里的写法并不一致：`netsh` 按接口分组、`ip -6 neigh` 完全不写、
//! `ndp -an` 写接口名。而 `NetAddr` 的**身份包含作用域**（`fe80::1%9 ≠ fe80::1%24`）。
//! 因此本模块统一做两件事：① 读表时把链路本地地址的作用域补齐；
//! ② 匹配时先精确、再退化为裸地址比对（见 [`collect`]）。

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::Duration;

use super::oui;
use crate::core::addr::NetAddr;
use crate::core::scheduler::{Emitter, Event};
use crate::core::types::*;

#[derive(Clone, Debug)]
pub struct ArpEntry {
    pub ip: NetAddr,
    pub mac: Option<String>,
    pub iface: Option<String>,
    pub kind: MacKind,
}

/// 单主机：触发内核解析邻居链路层地址。
///
/// 真正的读表在阶段末尾由 [`collect`] 统一执行。IPv4 触发 ARP、IPv6 触发 NDP，
/// 二者共用同一条探测路径 —— 因为 `ping::icmp_once` 已按地址族分派完毕。
pub fn sweep_host(ip: NetAddr, _st: &Settings, _em: &Emitter) {
    // 1) ICMP 最快；能通就说明邻居解析已经完成
    if super::ping::icmp_once(ip, Duration::from_millis(400), 16).is_some() {
        return;
    }
    // 2) ICMP 不通也要触发一次 TCP 握手：内核必须先完成地址解析才能发出 SYN，
    //    因此哪怕端口关闭（对端回 RST），邻居表也会被填上。
    let ports = [445u16, 139, 80, 443, 22, 3389];
    let _ = super::ping::tcp_alive(ip, &ports, Duration::from_millis(200));
}

/// 阶段末尾统一读表并上报属于目标集合的条目。
pub fn collect(targets: &[NetAddr], em: &Emitter) {
    let table = read_table();
    if table.is_empty() {
        em.warn(
            "邻居表",
            "系统 ARP / NDP 表为空或读取失败，请确认目标与本机处于同一二层网络",
        );
        return;
    }

    let need_v6 = targets.iter().any(|t| t.is_ipv6());
    let n4 = table.iter().filter(|e| e.ip.is_ipv4()).count();
    let n6 = table.len() - n4;
    em.info(
        "邻居表",
        format!("读取到系统邻居表：IPv4(ARP) {n4} 条 · IPv6(NDP) {n6} 条"),
    );
    // 目标要 IPv6、表里却一条 IPv6 都没有 —— 大概率是邻居解析还没发生，
    // 或者本机根本没有 IPv6 链路。明确报出来，免得用户对着空结果猜。
    if need_v6 && n6 == 0 {
        em.warn(
            "NDP",
            "目标含 IPv6，但系统中没有 IPv6 邻居记录 —— 本机可能无 IPv6 链路，或目标尚未发生邻居交换",
        );
    }

    // 目标索引。`bare` 专门处理「作用域不对称」：用户输入 `fe80::1%9`（`netsh` 就是这么
    // 打印的），而 `ip -6 neigh` 的输出里没有 `%`；反之亦然。
    let mut bare: HashMap<IpAddr, NetAddr> = HashMap::new();
    for t in targets {
        bare.entry(t.ip()).or_insert(*t);
    }

    let mut matched: HashSet<NetAddr> = HashSet::new();
    let mut hit = 0usize;

    // 第一轮：精确匹配（含作用域）。必须先跑完再进第二轮 ——
    // 若两轮混在一起，`fe80::1%9` 与 `fe80::1%24` 会被先到者抢先，
    // 可能把另一个接口的 MAC 报成用户要的那个。
    for e in &table {
        if !targets.contains(&e.ip) {
            continue;
        }
        if !matched.insert(e.ip) {
            continue;
        }
        hit += 1;
        emit(e, e.ip, em);
    }

    // 第二轮：裸地址兜底（仅补第一轮没命中的目标）
    for e in &table {
        if targets.contains(&e.ip) {
            continue;
        }
        let Some(t) = bare.get(&e.ip.ip()).copied() else {
            continue;
        };
        if !matched.insert(t) {
            continue;
        }
        hit += 1;
        emit(e, t, em);
    }

    if hit == 0 {
        em.warn(
            "邻居表",
            format!(
                "目标集合内未匹配到任何 ARP/NDP 记录（表内共 {} 条）——目标可能不在同一网段或为三层路由可达",
                table.len()
            ),
        );
    } else {
        em.ok("邻居表", format!("匹配到 {hit} 条目标链路层地址记录"));
    }
}

/// 上报一条邻居记录。`identity` 用**目标**的 `NetAddr`（而非表项），
/// 这样总览台账按地址归并时能与 Ping/端口结果对齐到同一行。
fn emit(e: &ArpEntry, identity: NetAddr, em: &Emitter) {
    em.send(Event::Mac(MacEntry {
        ip: identity,
        mac: e.mac.clone(),
        vendor: e.mac.as_deref().map(oui::describe),
        iface: e.iface.clone(),
        kind: e.kind,
        source: if identity.is_ipv4() {
            "系统 ARP 表"
        } else {
            "系统 NDP 表"
        },
    }));
}

/// 由 Windows 原始字节生成 MAC 文本；非 Windows 平台读的是文本表，
/// 走 `normalize_mac` 而非此处，故按平台门控，避免另一端被判为死代码。
#[cfg(windows)]
fn mac_string(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 6 {
        return None;
    }
    let all_zero = bytes[..6].iter().all(|b| *b == 0);
    let all_ff = bytes[..6].iter().all(|b| *b == 0xFF);
    if all_zero || all_ff {
        return None;
    }
    Some(
        bytes[..6]
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

/// 把各平台邻居表 / 命令输出里的 MAC 文本规范化为本项目统一的呈现形式。
///
/// 各来源原始形态并不一致：`/proc/net/arp` 与 `ip neigh` 用冒号分隔，
/// `arp -an` 用连字符，`netsh` 用连字符，Cisco 风格则为 `aabb.ccdd.eeff`。
/// 此处统一接受三种分隔符，并**全 0 与全 F 视为无效** ——
/// 未完成解析的占位条目正是 `00:00:00:00:00:00`，而 `(incomplete)` 之类的
/// 非十六进制文本会在校验阶段被直接拒绝。
///
/// 注意此函数在 Windows 侧也被 `netsh` 解析路径调用，**不可**加 `#[cfg(unix)]`。
fn normalize_mac(token: &str) -> Option<String> {
    let hex: String = token
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | '.'))
        .collect();
    // 长度按字节判：先过长度校验再过十六进制校验，才能保证后续按字节切片安全
    if hex.len() != 12 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes: Vec<u8> = (0..6)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok())
        .collect::<Option<Vec<u8>>>()?;
    if bytes.iter().all(|b| *b == 0) || bytes.iter().all(|b| *b == 0xFF) {
        return None;
    }
    Some(
        bytes
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

// ───────────────────────────── 读表入口 ─────────────────────────────

/// 一次性读全量邻居表（IPv4 + IPv6）。
pub fn read_table() -> Vec<ArpEntry> {
    let mut out = v4_table();
    out.extend(v6_table());
    out
}

#[cfg(windows)]
fn v4_table() -> Vec<ArpEntry> {
    windows_arp_table()
}

#[cfg(windows)]
fn v6_table() -> Vec<ArpEntry> {
    parse_netsh_neighbors()
}

#[cfg(target_os = "linux")]
fn v4_table() -> Vec<ArpEntry> {
    linux_arp_table().unwrap_or_else(|| parse_at_lladdr(&capture("ip", &["neigh"]), false))
}

#[cfg(target_os = "linux")]
fn v6_table() -> Vec<ArpEntry> {
    parse_at_lladdr(&capture("ip", &["-6", "neigh"]), true)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn v4_table() -> Vec<ArpEntry> {
    parse_at_lladdr(&capture("arp", &["-an"]), false)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn v6_table() -> Vec<ArpEntry> {
    parse_ndp(&capture("ndp", &["-an"]))
}

#[cfg(not(any(windows, unix)))]
fn v4_table() -> Vec<ArpEntry> {
    Vec::new()
}

#[cfg(not(any(windows, unix)))]
fn v6_table() -> Vec<ArpEntry> {
    Vec::new()
}

/// 命令回退通道（macOS 全走这里，Linux 的 IPv6 侧也走这里）。
#[cfg(unix)]
fn capture(cmd: &str, args: &[&str]) -> String {
    crate::sys::run_capture_timeout(cmd, args, 3000).unwrap_or_default()
}

// ───────────────────────────── Windows ─────────────────────────────

#[cfg(windows)]
fn windows_arp_table() -> Vec<ArpEntry> {
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const NO_ERROR: u32 = 0;
    const MIB_IPNET_TYPE_DYNAMIC: u32 = 3;
    const MIB_IPNET_TYPE_STATIC: u32 = 4;
    const MIB_IPNET_TYPE_INVALID: u32 = 2;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibIpnetRow {
        index: u32,
        phys_addr_len: u32,
        phys_addr: [u8; 8],
        addr: u32,
        kind: u32,
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetIpNetTable(table: *mut u8, size: *mut u32, order: i32) -> u32;
    }

    let mut size: u32 = 0;
    let first = unsafe { GetIpNetTable(std::ptr::null_mut(), &mut size, 0) };
    if first != ERROR_INSUFFICIENT_BUFFER || size == 0 {
        return Vec::new();
    }

    let mut buf = vec![0u8; size as usize];
    let rc = unsafe { GetIpNetTable(buf.as_mut_ptr(), &mut size, 0) };
    if rc != NO_ERROR {
        return Vec::new();
    }

    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MibIpnetRow>();
    let mut out = Vec::with_capacity(count);

    for i in 0..count {
        let off = 4 + i * row_size;
        if off + row_size > buf.len() {
            break;
        }
        let row = unsafe { std::ptr::read_unaligned(buf[off..].as_ptr() as *const MibIpnetRow) };

        // dwAddr 按网络字节序存放，直接读内存字节即为点分十进制
        let ip = NetAddr::v4(std::net::Ipv4Addr::from(row.addr.to_ne_bytes()));
        let len = (row.phys_addr_len as usize).min(8);
        let mac = mac_string(&row.phys_addr[..len]);
        let kind = match row.kind {
            MIB_IPNET_TYPE_DYNAMIC => MacKind::Dynamic,
            MIB_IPNET_TYPE_STATIC => MacKind::Static,
            MIB_IPNET_TYPE_INVALID => MacKind::Invalid,
            _ => MacKind::Unknown,
        };
        out.push(ArpEntry {
            ip,
            mac,
            iface: Some(format!("if{}", row.index)),
            kind,
        });
    }
    out
}

/// 解析 `netsh interface ipv6 show neighbors`。
///
/// 实测输出分块给出归属接口，例如：
///
/// ```text
/// Interface 75: astral
///
/// Internet Address                              Physical Address   Type
/// --------------------------------------------  -----------------  -----------
/// fe80::1a2b:3c4d:5e6f:7a8b                      aa-bb-cc-dd-ee-ff  Reachable
/// ```
///
/// 块头 `Interface N: 名称` 同时给了**接口序号（即作用域）与接口名**：
/// 前者用来给链路本地地址补 zone id（`netsh` 在邻居表里并不打印 `%N`），
/// 后者直接作为 `iface` 展示。
#[cfg(windows)]
fn parse_netsh_neighbors() -> Vec<ArpEntry> {
    let Some(text) = crate::sys::run_capture_timeout(
        "netsh",
        &["interface", "ipv6", "show", "neighbors"],
        4000,
    ) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    // 当前块归属的接口：(序号, 名称)
    let mut cur: Option<(u32, String)> = None;

    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(rest) = t.strip_prefix("Interface ") {
            if let Some((idx, name)) = rest.split_once(':') {
                if let Ok(i) = idx.trim().parse::<u32>() {
                    cur = Some((i, name.trim().to_string()));
                    continue;
                }
            }
        }

        let f: Vec<&str> = t.split_whitespace().collect();
        if f.len() < 3 {
            continue;
        }
        // 地址列可能自带 `%N`（部分版本会打印），剥掉后统一由块头补
        let (addr_txt, explicit) = match f[0].split_once('%') {
            Some((a, z)) => (a, z.parse::<u32>().ok()),
            None => (f[0], None),
        };
        let Ok(v6) = addr_txt.parse::<std::net::Ipv6Addr>() else {
            continue; // 表头 / 分隔线
        };
        let scope = explicit.or_else(|| cur.as_ref().map(|(i, _)| *i)).unwrap_or(0);
        let mut ip = NetAddr::v6(v6);
        if v6.is_unicast_link_local() {
            ip = NetAddr::v6_scoped(v6, scope);
        }

        let kind = match f[2].to_ascii_lowercase().as_str() {
            "permanent" => MacKind::Static,
            "incomplete" | "unreachable" => MacKind::Invalid,
            "reachable" | "stale" | "delay" | "probe" => MacKind::Dynamic,
            _ => MacKind::Unknown,
        };
        out.push(ArpEntry {
            ip,
            mac: normalize_mac(f[1]),
            iface: cur.as_ref().map(|(_, n)| n.clone()),
            kind,
        });
    }
    out
}

// ───────────────────────────── Linux ─────────────────────────────

#[cfg(target_os = "linux")]
fn linux_arp_table() -> Option<Vec<ArpEntry>> {
    let text = std::fs::read_to_string("/proc/net/arp").ok()?;
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if i == 0 {
            continue; // 表头
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 6 {
            continue;
        }
        let ip = match f[0].parse::<std::net::Ipv4Addr>() {
            Ok(v) => v,
            Err(_) => continue,
        };
        let flags = u32::from_str_radix(f[2].trim_start_matches("0x"), 16).unwrap_or(0);
        let kind = if flags & 0x2 != 0 {
            MacKind::Dynamic
        } else {
            MacKind::Invalid
        };
        out.push(ArpEntry {
            ip: NetAddr::v4(ip),
            mac: normalize_mac(f[3]),
            iface: Some(f[5].to_string()),
            kind,
        });
    }
    Some(out)
}

// ───────────────────────────── 文本表（`ip neigh` / `arp -an` / `ndp -an`） ─────────────────────────────

/// 解析 `ip neigh` / `ip -6 neigh` 与 BSD `arp -an` 共有的词法形式：
/// 地址在行首（或括号内），MAC 跟在 `at`/`lladdr` 之后，接口名跟在 `on`/`dev` 之后。
///
/// * `192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE`
/// * `? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]`
#[cfg(unix)]
fn parse_at_lladdr(text: &str, want_v6: bool) -> Vec<ArpEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 3 {
            continue;
        }
        let addr_txt = if f[0].starts_with('(') {
            match extract_between(line, '(', ')') {
                Some(s) => s,
                None => continue,
            }
        } else {
            f[0]
        };
        let Some(mut ip) = parse_neigh_addr(addr_txt) else {
            continue;
        };
        if ip.is_ipv6() != want_v6 {
            continue;
        }

        let iface = f
            .iter()
            .position(|t| *t == "dev" || *t == "on")
            .and_then(|i| f.get(i + 1))
            .map(|s| s.to_string());
        let mac = f
            .iter()
            .position(|t| *t == "lladdr" || *t == "at")
            .and_then(|i| f.get(i + 1))
            .and_then(|s| normalize_mac(s));

        // `ip -6 neigh` 不打印 `%N`，此处按接口名补回作用域，
        // 否则报出来的 MAC 挂在一个「身份不完整」的地址上，无法与目标对齐。
        if ip.is_ipv6() && ip.is_link_local() && ip.scope() == 0 {
            if let Some(n) = iface.as_deref() {
                ip = scoped_by_name(ip, n);
            }
        }

        let kind = f
            .last()
            .copied()
            .and_then(neigh_state_kind)
            .unwrap_or(if mac.is_some() {
                MacKind::Unknown
            } else {
                MacKind::Invalid
            });

        out.push(ArpEntry {
            ip,
            mac,
            iface,
            kind,
        });
    }
    out
}

/// 解析 macOS 的 `ndp -an`：
///
/// ```text
/// Neighbor                             Linklayer Address  Netif Expire    S Flags
/// fe80::1a2b:3c4d:5e6f:7a8b%en0        a:b:c:d:e:f        en0   18h       S R
/// ```
///
/// 这里的接口写的是**名字**（`en0`），而 zone id 需要**数值索引**，
/// 故经 `sys::iface_index` 转换。
#[cfg(all(unix, not(target_os = "linux")))]
fn parse_ndp(text: &str) -> Vec<ArpEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 3 {
            continue;
        }
        let (addr_txt, name_in_addr) = match f[0].split_once('%') {
            Some((a, z)) => (a, Some(z.to_string())),
            None => (f[0], None),
        };
        let Some(mut ip) = parse_neigh_addr(addr_txt) else {
            continue;
        };
        if !ip.is_ipv6() {
            continue;
        }
        let iface = name_in_addr.or_else(|| {
            // 第三列是接口名（第二列永远是链路层地址）
            if normalize_mac(f[1]).is_some() {
                Some(f[2].to_string())
            } else {
                None
            }
        });
        if ip.is_link_local() && ip.scope() == 0 {
            if let Some(n) = iface.as_deref() {
                ip = scoped_by_name(ip, n);
            }
        }
        out.push(ArpEntry {
            ip,
            mac: normalize_mac(f[1]),
            iface,
            kind: MacKind::Dynamic,
        });
    }
    out
}

/// 邻居行首地址可能是裸地址，也可能带 `%名称`；后者 `NetAddr::from_str` 不认
/// （它只收数值作用域），故先切开再解析。
#[cfg(unix)]
fn parse_neigh_addr(s: &str) -> Option<NetAddr> {
    match s.split_once('%') {
        Some((a, z)) => {
            let base = a.parse::<NetAddr>().ok()?;
            let idx = z.parse::<u32>().ok().or_else(|| crate::sys::iface_index(z))?;
            Some(NetAddr::v6_scoped(base.as_v6()?, idx))
        }
        None => s.parse::<NetAddr>().ok(),
    }
}

/// 按接口名把链路本地地址补上作用域；名字解析不出索引时原样返回，
/// 绝不「猜一个」—— 猜错会把 MAC 挂到错误接口上。
#[cfg(unix)]
fn scoped_by_name(ip: NetAddr, name: &str) -> NetAddr {
    match (ip.as_v6(), crate::sys::iface_index(name)) {
        (Some(v6), Some(idx)) => NetAddr::v6_scoped(v6, idx),
        _ => ip,
    }
}

/// 邻居状态词 → `MacKind`。认不出返回 `None`（例如 `arp -an` 的 `[ethernet]`）。
#[cfg(unix)]
fn neigh_state_kind(state: &str) -> Option<MacKind> {
    match state.to_ascii_uppercase().as_str() {
        "FAILED" | "INCOMPLETE" | "UNREACHABLE" => Some(MacKind::Invalid),
        "PERMANENT" | "NOARP" => Some(MacKind::Static),
        "REACHABLE" | "STALE" | "DELAY" | "PROBE" => Some(MacKind::Dynamic),
        _ => None,
    }
}

#[cfg(unix)]
fn extract_between(s: &str, open: char, close: char) -> Option<&str> {
    let a = s.find(open)? + open.len_utf8();
    let b = s[a..].find(close)? + a;
    Some(&s[a..b])
}
