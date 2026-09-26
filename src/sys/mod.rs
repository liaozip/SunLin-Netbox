//! 平台适配层 —— 本机信息采集、权限探测、字体定位、外部命令安全调用。
//!
//! 全部通过标准库 + 平台 API 完成，不引入任何第三方依赖；
//! 外部命令一律以 `CREATE_NO_WINDOW` 启动，避免 GUI 程序闪出黑框。

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::core::types::{APP_NAME, APP_SHORT, APP_VERSION};

// ───────────────────────────── 本机信息 ─────────────────────────────

#[derive(Clone, Debug, Default)]
pub struct LocalInfo {
    pub hostname: String,
    pub local_ip: String,
    pub gateway: String,
    pub os: String,
    pub arch: String,
    pub elevated: bool,
    pub suggested_cidr: String,
    pub user: String,
}

impl LocalInfo {
    pub fn privilege_label(&self) -> &'static str {
        if self.elevated {
            if cfg!(windows) {
                "管理员"
            } else {
                "root"
            }
        } else if cfg!(windows) {
            "普通用户"
        } else {
            "普通用户"
        }
    }

}

pub fn gather() -> LocalInfo {
    let hostname = detect_hostname();
    let local_ip = detect_local_ip();
    let gateway = detect_gateway();
    let suggested_cidr = if local_ip == "未知" {
        String::new()
    } else {
        match local_ip.parse::<std::net::Ipv4Addr>() {
            Ok(ip) => {
                let o = ip.octets();
                format!("{}.{}.{}.0/24", o[0], o[1], o[2])
            }
            Err(_) => String::new(),
        }
    };
    LocalInfo {
        hostname,
        local_ip,
        gateway,
        os: os_display_name(),
        arch: std::env::consts::ARCH.to_string(),
        elevated: is_elevated(),
        suggested_cidr,
        user: detect_user(),
    }
}

pub fn platform_name() -> &'static str {
    if cfg!(target_os = "windows") {
        "Windows"
    } else if cfg!(target_os = "macos") {
        "macOS"
    } else if cfg!(target_os = "linux") {
        "Linux"
    } else {
        "Unknown"
    }
}

// ─────────────────────── Linux 发行版识别（信创适配）───────────────────────

/// 解析 `/etc/os-release`，返回 `(PRETTY_NAME, ID)`。
///
/// 为何读这个文件而不是猜 `/etc/*-release` 专有文件名：`os-release` 是
/// systemd 项目确立的**跨发行版规范**，银河麒麟、统信 UOS、deepin 均按规范提供，
/// 而各家自有的 `kylin-release` / `uos-release` 文件命名不统一、版本间还会变。
/// 按规范读，一套代码覆盖所有国产发行版。
///
/// 文件不存在时返回 `None`（Windows / macOS 天然走到这条分支）。
pub fn os_release() -> Option<(String, String)> {
    let raw = std::fs::read_to_string("/etc/os-release")
        .or_else(|_| std::fs::read_to_string("/usr/lib/os-release"))
        .ok()?;

    let mut pretty = String::new();
    let mut name = String::new();
    let mut id = String::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim().trim_matches('"').trim_matches('\'');
        match k.trim() {
            "PRETTY_NAME" => pretty = v.to_string(),
            "NAME" => name = v.to_string(),
            "ID" => id = v.to_string(),
            _ => {}
        }
    }
    if pretty.is_empty() {
        pretty = name;
    }
    if pretty.is_empty() && id.is_empty() {
        return None;
    }
    Some((pretty, id))
}

/// 发行版标识（小写 ID，如 `kylin` / `uos` / `deepin` / `ubuntu`）。
/// 非 Linux 平台返回空串。
pub fn distro_id() -> String {
    if cfg!(target_os = "linux") {
        os_release().map(|(_, id)| id).unwrap_or_default()
    } else {
        String::new()
    }
}

/// 操作系统**展示名**。
///
/// Linux 下优先返回发行版全名（如「银河麒麟桌面操作系统 V10 (SP1)」）——
/// 原实现只显示 "Linux"，在信创验收场景里无法证明跑在哪家系统上。
/// 读不到 `os-release` 时退回 "Linux"。
pub fn os_display_name() -> String {
    if cfg!(target_os = "linux") {
        if let Some((pretty, _)) = os_release() {
            if !pretty.is_empty() {
                return pretty;
            }
        }
        "Linux".to_string()
    } else {
        platform_name().to_string()
    }
}

/// 若运行在国产操作系统上，返回其简称（用于启动日志标注）。
pub fn domestic_os_label() -> Option<&'static str> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let id = distro_id().to_lowercase();
    let pretty = os_release().map(|(p, _)| p.to_lowercase()).unwrap_or_default();
    let hit = |kw: &str| id.contains(kw) || pretty.contains(kw);
    if hit("kylin") || pretty.contains("麒麟") {
        Some("银河麒麟")
    } else if hit("uos") || hit("uniontech") || pretty.contains("统信") {
        Some("统信 UOS")
    } else if hit("deepin") || pretty.contains("深度") {
        Some("deepin")
    } else if hit("openkylin") {
        Some("开放麒麟 openKylin")
    } else {
        None
    }
}

pub fn os_version() -> String {
    if cfg!(windows) {
        let v = run_capture_timeout("cmd", &["/C", "ver"], 2000)
            .unwrap_or_default()
            .trim()
            .to_string();
        if v.is_empty() {
            "Windows".to_string()
        } else {
            v
        }
    } else {
        // Linux 下这里回传**内核**信息（如 `Linux 4.19.90-25.10.v2101.ky10.x86_64`），
        // 与 `os_display_name()` 的发行版名互补：国产系统的内核串里带 `ky10` /
        // `uel20` / `deepin` 等标识，是判断具体版本的旁证。
        let v = run_capture_timeout("uname", &["-sr"], 2000).unwrap_or_default();
        let v = v.trim();
        if v.is_empty() {
            platform_name().to_string()
        } else {
            v.to_string()
        }
    }
}

fn detect_hostname() -> String {
    for key in ["COMPUTERNAME", "HOSTNAME", "NAME"] {
        if let Ok(v) = std::env::var(key) {
            if !v.trim().is_empty() {
                return v.trim().to_string();
            }
        }
    }
    run_capture_timeout("hostname", &[], 2000)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "未知".to_string())
}

fn detect_user() -> String {
    for key in ["USERNAME", "USER", "LOGNAME"] {
        if let Ok(v) = std::env::var(key) {
            if !v.trim().is_empty() {
                return v.trim().to_string();
            }
        }
    }
    whoami().unwrap_or_else(|| "未知".to_string())
}

pub fn whoami() -> Option<String> {
    run_capture_timeout("whoami", &[], 2000)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// 通过“连一个不存在的 UDP 端点”让内核选出出口网卡地址 —— 零依赖、跨平台。
/// `UdpSocket::disconnect` 尚未进入稳定 std，因此每个候选目标都重新绑定一个
/// 临时套接字 —— 语义等价（都是“连一个不存在的 UDP 端点让内核选出出口网卡”），
/// 且不依赖任何 nightly API。
pub fn detect_local_ip() -> String {
    use std::net::UdpSocket;
    let targets = ["8.8.8.8:53", "1.1.1.1:53", "223.5.5.5:53"];
    for t in targets {
        let Ok(socket) = UdpSocket::bind("0.0.0.0:0") else {
            continue;
        };
        if socket.connect(t).is_err() {
            continue;
        }
        if let Ok(addr) = socket.local_addr() {
            if let std::net::IpAddr::V4(v4) = addr.ip() {
                if !v4.is_unspecified() && !v4.is_loopback() {
                    return v4.to_string();
                }
            }
        }
    }
    "未知".to_string()
}

/// 默认网关：按各平台命令输出的**数据位置**解析，不依赖本地化的表头文字。
fn detect_gateway() -> String {
    if cfg!(windows) {
        if let Some(out) = run_capture_timeout("route", &["print", "-4"], 3000) {
            for line in out.lines() {
                let f: Vec<&str> = line.split_whitespace().collect();
                // 默认路由行形如：0.0.0.0  0.0.0.0  192.168.1.1  192.168.1.100  25
                if f.len() >= 3 && f[0] == "0.0.0.0" && f[1] == "0.0.0.0" && is_ipv4(f[2]) {
                    if f[2] != "0.0.0.0" {
                        return f[2].to_string();
                    }
                }
            }
        }
    } else if cfg!(target_os = "linux") {
        if let Some(out) = run_capture_timeout("ip", &["route", "show", "default"], 3000) {
            // default via 192.168.1.1 dev eth0 ...
            let f: Vec<&str> = out.split_whitespace().collect();
            for i in 0..f.len() {
                if f[i] == "via" && i + 1 < f.len() && is_ipv4(f[i + 1]) {
                    return f[i + 1].to_string();
                }
            }
        }
        if let Some(out) = run_capture_timeout("route", &["-n"], 3000) {
            for line in out.lines() {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() >= 2 && f[0] == "0.0.0.0" && is_ipv4(f[1]) && f[1] != "0.0.0.0" {
                    return f[1].to_string();
                }
            }
        }
    } else if cfg!(target_os = "macos") {
        if let Some(out) = run_capture_timeout("netstat", &["-rn", "-f", "inet"], 3000) {
            for line in out.lines() {
                let f: Vec<&str> = line.split_whitespace().collect();
                // default  192.168.1.1  UGScg  en0
                if f.len() >= 2 && f[0] == "default" && is_ipv4(f[1]) {
                    return f[1].to_string();
                }
            }
        }
    }
    "未知".to_string()
}

fn is_ipv4(s: &str) -> bool {
    s.parse::<std::net::Ipv4Addr>().is_ok()
}

// ─────────────────── IPv6 接口索引 / 作用域（zone id）───────────────────

/// 接口名 → 数值索引（即 IPv6 的作用域 / zone id）。
///
/// 这个转换是 IPv6 在局域网上可用的**前提**：`fe80::/10` 的链路本地地址必须带
/// 作用域，否则内核无从决定从哪张网卡发出（`sendto()` 直接 `EINVAL`）。
/// 而各工具给出的形态并不统一 —— `netsh` 给数值（`fe80::1%75`），
/// `ifconfig` / `ndp` 给名字（`fe80::1%en0`），用户手抄的往往是后者。
///
/// 解析不出索引时返回 `None`，**绝不自选默认值** —— 多网卡机器上「猜一个接口」
/// 会把探测发往错误的链路，而且不报错，比直接失败更糟。
pub fn iface_index(name: &str) -> Option<u32> {
    let want = name.trim();
    if want.is_empty() {
        return None;
    }
    iface_index_impl(want)
}

#[cfg(unix)]
fn iface_index_impl(name: &str) -> Option<u32> {
    use std::ffi::CString;
    use std::os::raw::{c_char, c_uint};

    extern "C" {
        fn if_nametoindex(ifname: *const c_char) -> c_uint;
    }

    let c = CString::new(name).ok()?;
    let idx = unsafe { if_nametoindex(c.as_ptr()) };
    if idx == 0 {
        None
    } else {
        Some(idx)
    }
}

#[cfg(windows)]
fn iface_index_impl(name: &str) -> Option<u32> {
    windows_iface_map().get(&name.to_ascii_lowercase()).copied()
}

#[cfg(not(any(windows, unix)))]
fn iface_index_impl(_name: &str) -> Option<u32> {
    None
}

/// `netsh interface ipv6 show interfaces` → `{接口名(小写) → 索引}`，进程内缓存一次。
///
/// 实测输出（含中文系统）列结构稳定：
///
/// ```text
/// Idx     Met         MTU          State                Name
/// ---  ----------  ------------  ------------  ---------------------------
///   1          75  4294967295  connected     Loopback Pseudo-Interface 1
///  75           0        1360  connected     astral
/// ```
///
/// 注意**名称可含空格**，故从第 5 列起整段接回，不能只取一列。
#[cfg(windows)]
fn windows_iface_map() -> &'static std::collections::HashMap<String, u32> {
    use std::collections::HashMap;
    use std::sync::OnceLock;

    static MAP: OnceLock<HashMap<String, u32>> = OnceLock::new();
    MAP.get_or_init(|| {
        let mut m = HashMap::new();
        let Some(text) =
            run_capture_timeout("netsh", &["interface", "ipv6", "show", "interfaces"], 4000)
        else {
            return m;
        };
        for line in text.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 5 {
                continue;
            }
            let (Ok(idx), Ok(_mtu)) = (f[0].parse::<u32>(), f[2].parse::<u32>()) else {
                continue;
            };
            m.insert(f[4..].join(" ").to_ascii_lowercase(), idx);
        }
        m
    })
}

/// 列出**拥有链路本地地址**的接口：`(索引, 名称)`。
///
/// 用途：链路本地目标缺作用域时，把可选值直接列给用户
/// （「在地址后写 `%N`」比「缺少作用域」这种干巴巴的失败有用得多），
/// 并在**候选唯一**时安全地自动补全。
///
/// 结果进程内缓存一次：本函数会被目标解析层在**每个**链路本地地址上调用，
/// 不缓存的话 `fe80::/112` 这种展开会触发六万多次文件读取 / 进程调用。
pub fn ipv6_link_local_ifaces() -> Vec<(u32, String)> {
    use std::sync::OnceLock;
    static CACHE: OnceLock<Vec<(u32, String)>> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            let mut out = link_local_ifaces_impl();
            out.sort();
            out.dedup();
            out
        })
        .clone()
}

#[cfg(target_os = "linux")]
fn link_local_ifaces_impl() -> Vec<(u32, String)> {
    // `/proc/net/if_inet6` 无子进程开销，字段固定：
    // fe800000000000000000000000000001 02 40 20 80     eth0
    //   地址(32 位十六进制)             索引 前缀 作用域 标志 接口名
    let Ok(raw) = std::fs::read_to_string("/proc/net/if_inet6") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in raw.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 6 {
            continue;
        }
        let Some(v6) = hex32_to_v6(f[0]) else {
            continue;
        };
        if !v6.is_unicast_link_local() {
            continue;
        }
        if let Ok(idx) = u32::from_str_radix(f[1], 16) {
            out.push((idx, f[5].to_string()));
        }
    }
    out
}

/// `/proc/net/if_inet6` 的地址是 32 位十六进制、**无分隔符、不做压缩**，
/// 标准库的 `Ipv6Addr::from_str` 认不出这种写法。
#[cfg(target_os = "linux")]
fn hex32_to_v6(s: &str) -> Option<std::net::Ipv6Addr> {
    if s.len() != 32 {
        return None;
    }
    let mut oct = [0u8; 16];
    for (i, o) in oct.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(std::net::Ipv6Addr::from(oct))
}

#[cfg(windows)]
fn link_local_ifaces_impl() -> Vec<(u32, String)> {
    // `netsh interface ipv6 show addresses` 按接口分块，块头给出索引与名称：
    //   Interface 75: astral
    //   Other  Preferred  infinite  infinite fe80::e6cb:e9a:9a05:b187%75
    let Some(text) = run_capture_timeout("netsh", &["interface", "ipv6", "show", "addresses"], 4000)
    else {
        return Vec::new();
    };
    let mut out: Vec<(u32, String)> = Vec::new();
    let mut cur: Option<(u32, String)> = None;
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Interface ") {
            if let Some((idx, name)) = rest.split_once(':') {
                if let Ok(i) = idx.trim().parse::<u32>() {
                    cur = Some((i, name.trim().to_string()));
                    continue;
                }
            }
        }
        // 地址是行末最后一个词，可能带 `%N` 后缀
        let Some(addr) = t.split_whitespace().last() else {
            continue;
        };
        let head = addr.split('%').next().unwrap_or(addr);
        let Ok(v6) = head.parse::<std::net::Ipv6Addr>() else {
            continue;
        };
        if !v6.is_unicast_link_local() {
            continue;
        }
        if let Some((i, n)) = &cur {
            if !out.iter().any(|(x, _)| x == i) {
                out.push((*i, n.clone()));
            }
        }
    }
    out
}

#[cfg(all(unix, not(target_os = "linux")))]
fn link_local_ifaces_impl() -> Vec<(u32, String)> {
    // macOS：`ifconfig -a` 里 `inet6 fe80::…%en0 … scopeid 0x4`
    // —— `scopeid` 就是内核给的索引，最可靠；没有它时再按接口名反查。
    let Some(text) = run_capture_timeout("ifconfig", &["-a"], 3000) else {
        return Vec::new();
    };
    let mut out: Vec<(u32, String)> = Vec::new();
    let mut cur = String::new();
    for line in text.lines() {
        if !line.starts_with(|c: char| c.is_whitespace()) {
            if let Some((name, _)) = line.split_once(':') {
                if !name.is_empty() && !name.contains(' ') {
                    cur = name.to_string();
                }
            }
        }
        let t = line.trim();
        let Some(rest) = t.strip_prefix("inet6 ") else {
            continue;
        };
        let Some(tok) = rest.split_whitespace().next() else {
            continue;
        };
        let (head, name) = match tok.split_once('%') {
            Some((a, z)) => (a, z.to_string()),
            None => (tok, cur.clone()),
        };
        let Ok(v6) = head.parse::<std::net::Ipv6Addr>() else {
            continue;
        };
        if !v6.is_unicast_link_local() {
            continue;
        }
        let words: Vec<&str> = t.split_whitespace().collect();
        let idx = words
            .iter()
            .position(|w| *w == "scopeid")
            .and_then(|i| words.get(i + 1))
            .and_then(|h| u32::from_str_radix(h.trim_start_matches("0x"), 16).ok())
            .or_else(|| iface_index_impl(&name));
        if let Some(i) = idx {
            if !out.iter().any(|(x, _)| *x == i) {
                out.push((i, name));
            }
        }
    }
    out
}

#[cfg(not(any(windows, unix)))]
fn link_local_ifaces_impl() -> Vec<(u32, String)> {
    Vec::new()
}

/// 作用域提示串，形如 `（可选作用域：75=astral、24=WLAN）`；无候选时返回空串。
pub fn scope_hint() -> String {
    let list = ipv6_link_local_ifaces();
    if list.is_empty() {
        return String::new();
    }
    let items: Vec<String> = list.iter().map(|(i, n)| format!("{i}={n}")).collect();
    format!("（可选作用域：{}）", items.join("、"))
}

// ─────────────────── 网络能力探测（自检报告用）───────────────────

/// 探测本机是否存在通往该地址的**可用路由**；成功时返回内核选中的本地源地址。
///
/// 手段是 UDP `connect()` —— 它对 UDP **不产生任何报文**，只做两件事：查路由表、
/// 把选中的源地址绑到本地端。因此既不打扰远端，也不要求目标可达，只要有路由就成功。
/// 这是「本机有没有 IPv6 出口」最省事且跨平台一致的做法（纯 std，不调外部命令，
/// 与 `scan::ping` 取 Windows `SourceAddress` / ICMPv6 伪首部的手法同源）。
///
/// 返回 `None` 表示无路由（`ENETUNREACH`），或本机连该地址族的栈都没有。
fn route_probe(dest: &str) -> Option<std::net::SocketAddr> {
    // ⚠ 地址族**必须**解析后取，不能靠 `dest.contains(':')` 猜：
    // `"1.1.1.1:53"` 里同样含冒号（端口分隔符），按字符猜会把 IPv4 目标绑到
    // `[::]:0` 上——族不匹配，连接必然失败，于是**有默认路由的机器被误报成"无出口"**。
    // 这条错误曾真实出现在自检报告里，别改回去。
    let target: std::net::SocketAddr = dest.parse().ok()?;
    let sock = std::net::UdpSocket::bind(bind_addr_for(target)).ok()?;
    sock.connect(target).ok()?;
    let local = sock.local_addr().ok()?;
    if local.ip().is_unspecified() {
        None
    } else {
        Some(local)
    }
}

/// 由目标地址选本地绑定地址。抽成独立函数是**为了能被单测钉住** ——
/// 它曾按 `dest.contains(':')` 判族，而 IPv4 目标串里同样含冒号（端口分隔符），
/// 于是 IPv4 目标被绑到 `[::]:0` 上，族不匹配导致连接失败，
/// **把「有 IPv4 默认路由」的机器误报成「无出口」**。回归用例见文件末尾。
fn bind_addr_for(target: std::net::SocketAddr) -> &'static str {
    if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    }
}

/// 自检报告中的「网络能力」段落。
///
/// 存在的理由：IPv6 最常见的困惑是「加了 v6 目标却全部超时」，而根因往往不在程序，
/// 而在本机根本没有 `::/0` 路由。把事实先摊开，省掉一整轮猜测与误报。
fn net_report() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    out.push("── 网络能力（IPv4 / IPv6）───────────────".to_string());

    // 目标地址只用于触发路由查找，不会被访问；选公网任意地址即可，不必可达。
    // IPv6 特意用**全局**地址：若只探链路本地，则"有出口"与"只有局域网"无法区分。
    match route_probe("1.1.1.1:53") {
        Some(a) => out.push(format!("  IPv4 出口 : ✓ 有（本机源地址 {}）", a.ip())),
        None => out.push(
            "  IPv4 出口 : ✗ 无 —— 本机没有 IPv4 默认路由，IPv4 目标必然全部超时".to_string(),
        ),
    }
    match route_probe("[2606:4700:4700::1111]:53") {
        Some(a) => out.push(format!("  IPv6 出口 : ✓ 有（本机源地址 {}）", a.ip())),
        None => out.push(
            "  IPv6 出口 : ✗ 无 —— 本机没有 ::/0 路由或未启用 IPv6，全局 IPv6 目标必然全部超时"
                .to_string(),
        ),
    }

    let ll = ipv6_link_local_ifaces();
    if ll.is_empty() {
        out.push("  链路本地 : 无（本机没有 fe80::/10 地址）".to_string());
    } else {
        let items: Vec<String> = ll.iter().map(|(i, n)| format!("{i}={n}")).collect();
        out.push(format!("  链路本地 : {}", items.join("、")));
        // 举例优先选**物理网卡**：Windows 的「本地连接* N」是 Microsoft Wi-Fi Direct
        // 虚拟适配器、`VMware …` 是虚拟交换机的 — 拿它们当示例会把用户引到错误的链路，
        // 而作用域写错**不会报错**，只会把包安静地发到另一张网卡。故排除虚拟适配器名，
        // 并明确标注这只是示例、编号以上一行清单为准。
        let lower = |s: &String| s.to_ascii_lowercase();
        let pick = ll
            .iter()
            .find(|(_, n)| {
                let l = lower(n);
                !n.contains('*') && !l.contains("vmware") && !l.contains("virtual")
            })
            .unwrap_or(&ll[0]);
        out.push(format!(
            "  作用域写法 : fe80::1%{}  或  fe80::1%{}    （示例；请按目标实际所在链路选，编号见上一行）",
            pick.0, pick.1
        ));
    }

    out
}

// ───────────────────────────── 权限 ─────────────────────────────

#[cfg(windows)]
mod elev {
    use std::ffi::c_void;

    type Handle = *mut c_void;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION: u32 = 20;

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct TokenElevation {
        token_is_elevated: u32,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(process: Handle, desired_access: u32, token: *mut Handle) -> i32;
        fn GetTokenInformation(
            token: Handle,
            class: u32,
            info: *mut c_void,
            len: u32,
            ret_len: *mut u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn CloseHandle(h: Handle) -> i32;
    }

    pub fn is_elevated() -> bool {
        unsafe {
            let mut token: Handle = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut info = TokenElevation::default();
            let mut ret: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TOKEN_ELEVATION,
                &mut info as *mut _ as *mut c_void,
                std::mem::size_of::<TokenElevation>() as u32,
                &mut ret,
            );
            CloseHandle(token);
            ok != 0 && info.token_is_elevated != 0
        }
    }
}

#[cfg(all(unix, target_pointer_width = "64"))]
mod elev {
    extern "C" {
        fn geteuid() -> u32;
    }
    pub fn is_elevated() -> bool {
        unsafe { geteuid() == 0 }
    }
}

#[cfg(not(any(windows, all(unix, target_pointer_width = "64"))))]
mod elev {
    pub fn is_elevated() -> bool {
        false
    }
}

pub fn is_elevated() -> bool {
    elev::is_elevated()
}

/// 以管理员身份重新启动自身（Windows 走 UAC 提权；Unix 只能给出指引）。
pub fn restart_elevated() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("无法定位可执行文件：{e}"))?;

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use std::ffi::c_void;

        const SW_SHOWNORMAL: i32 = 1;

        #[link(name = "shell32")]
        extern "system" {
            fn ShellExecuteW(
                hwnd: *mut c_void,
                op: *const u16,
                file: *const u16,
                params: *const u16,
                dir: *const u16,
                show: i32,
            ) -> *mut c_void;
        }

        fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
            s.encode_wide().chain(std::iter::once(0)).collect()
        }

        let op = wide(std::ffi::OsStr::new("runas"));
        let file = wide(exe.as_os_str());
        let params: Vec<u16> = std::iter::once(0).collect();
        let r = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                file.as_ptr(),
                params.as_ptr(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        let code = r as isize;
        // ShellExecuteW 返回值 <= 32 表示失败
        if code > 32 {
            Ok(())
        } else if code == 5 {
            Err("提权被拒绝（UAC 已取消或策略禁止）".to_string())
        } else {
            Err(format!("提权启动失败，ShellExecute 返回码 {code}"))
        }
    }

    #[cfg(not(windows))]
    {
        Err(format!(
            "当前平台不支持自动提权，请用 sudo 重新运行：\n    sudo {}",
            exe.display()
        ))
    }
}

pub fn elevated_hint() -> &'static str {
    if cfg!(windows) {
        "深度模式需要管理员权限。点击右上角「以管理员身份重启」并通过 UAC 确认。"
    } else {
        "深度模式需要 root 权限。请退出后以 sudo 重新运行本程序。"
    }
}

// ───────────────────────────── 中文字体定位 ─────────────────────────────

/// 字体文件名中的 CJK **强**特征词（几乎只会出现在中文字体上）。
const CJK_STRONG: &[&str] = &[
    "notosanscjk",
    "notoserifcjk",
    "notosanssc",
    "notoserifsc",
    "sourcehansans",
    "sourcehanserif",
    "droidsansfallback",
    "wqy-microhei",
    "wqy-zenhei",
    "wqymicrohei",
    "wqyzenhei",
    "foundersans",
    "founderhei",
    "uming",
    "ukai",
];

/// CJK **弱**特征词（也可能出现在目录名里，如 `/usr/share/fonts/truetype/kylin/`）。
const CJK_WEAK: &[&str] = &[
    "cjk",
    "sourcehan",
    "wqy",
    "droidsans",
    "simhei",
    "simsun",
    "msyh",
    "yahei",
    "pingfang",
    "heiti",
    "songti",
    "kaiti",
    "fangsong",
    // 信创发行版 / 厂商线索
    "kylin",
    "uos",
    "uniontech",
    "deepin",
    "founder",
    "麒麟",
    "统信",
    "深度",
    "方正",
    "黑体",
    "宋体",
    "楷体",
    "仿宋",
    "思源",
    "文泉驿",
];

/// 可被 egui 解析的字体容器扩展名。
const FONT_EXTS: &[&str] = &["ttf", "ttc", "otf"];

/// 判断字体文件是否**可能**含中文字形。
///
/// 这道闸不可或缺：`fc-match` 在未安装中文字体的机器上会返回 DejaVu 这类
/// 西文兜底字体。若盲目采信，就会把西文字体当作"中文字体"插到字体族首位 ——
/// 界面英文照常显示、中文仍是方框，与不加载字体同样糟糕，却**更难排查**
/// （日志还会报"已加载中文字体"）。
///
/// 判据：文件名命中特征词 **或** 体积 ≥ 1.5 MB。中文字形动辄数万，
/// 字体文件普遍在 3 MB 以上；西文无衬线字体通常不足 1 MB。
fn is_likely_cjk(path: &str) -> bool {
    let low = path.to_lowercase();
    if CJK_STRONG.iter().any(|k| low.contains(k)) || CJK_WEAK.iter().any(|k| low.contains(k)) {
        return true;
    }
    std::fs::metadata(path).map(|m| m.len() >= 1_500_000).unwrap_or(false)
}

/// 校验字体文件的**魔数**，返回容器内字体面数量（`None` = 不是可识别的字体）。
///
/// 为什么必须在装载前校验：egui 在字体解析失败时是 **panic**，不是降级
/// （`ab_glyph::FontArc::try_from_vec(...).expect(...)`）。而第 3 路目录扫描
/// 会按扩展名收纳文件，理论上可能扫到扩展名对得上但内容不是字体的东西 ——
/// 那会让程序在启动瞬间崩溃。这里用 12 个字节把风险挡在门外，零依赖。
///
/// 顺带解决 **TTC 索引越界**：`NotoSansCJK-Regular.ttc` 内含多套字形，
/// 若给的索引超出实际面数，egui 同样会 panic；调用方据返回值夹取索引。
pub fn font_face_count(b: &[u8]) -> Option<u32> {
    if b.len() < 12 {
        return None;
    }
    if b.starts_with(b"ttcf") {
        // TTC/OTC 容器：'ttcf' + version(u32) + numFonts(u32)
        let n = u32::from_be_bytes([b[8], b[9], b[10], b[11]]);
        if n == 0 || n > 4096 {
            return None;
        }
        return Some(n);
    }
    if b.starts_with(&[0x00, 0x01, 0x00, 0x00]) || b.starts_with(b"true") || b.starts_with(b"OTTO") {
        return Some(1);
    }
    None
}

/// `fc-match` 单行输出（`%{file}|%{index}`）→ 候选。拒绝非中文字体。
fn parse_fc_line(line: &str) -> Option<(String, u32)> {
    let (file, idx) = line.split_once('|')?;
    let file = file.trim();
    if file.is_empty() || !std::path::Path::new(file).is_file() || !is_likely_cjk(file) {
        return None;
    }
    Some((file.to_string(), idx.trim().parse().unwrap_or(0)))
}

/// 第 1 路：问 fontconfig「中文该用哪个字体」。
///
/// 银河麒麟 / 统信 UOS / deepin 都是 GTK/Qt 桌面，fontconfig 属基础依赖，
/// 因此这是命中率最高的一路；且它能给出正确的 **TTC 子字体索引**，
/// 避免 `NotoSansCJK-Regular.ttc` 里 JP/SC 字形选错。
///
/// 系统没有 fontconfig（极简容器 / 服务器版）时返回空表，交由后两路兜底。
fn fontconfig_cjk() -> Vec<(String, u32)> {
    let mut out: Vec<(String, u32)> = Vec::new();
    for pat in [
        "Noto Sans CJK SC",
        "Source Han Sans SC",
        "WenQuanYi Micro Hei",
        "sans-serif:lang=zh-cn",
        "monospace:lang=zh-cn",
    ] {
        let Some(raw) =
            run_capture_timeout("fc-match", &["-f", "%{file}|%{index}", pat], 2000)
        else {
            // 连 fc-match 都启动不了 → fontconfig 不存在，整条路径放弃
            return out;
        };
        for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
            if let Some(hit) = parse_fc_line(line) {
                out.push(hit);
            }
        }
    }
    out
}

/// 第 3 路用：标准字体根目录（含用户级）。
fn font_roots() -> Vec<std::path::PathBuf> {
    let mut v: Vec<std::path::PathBuf> = vec![
        "/usr/share/fonts".into(),
        "/usr/local/share/fonts".into(),
        "/opt/fonts".into(),
    ];
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            let h = std::path::PathBuf::from(home.trim());
            v.push(h.join(".local/share/fonts"));
            v.push(h.join(".fonts"));
        }
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.trim().is_empty() {
            v.push(std::path::PathBuf::from(xdg.trim()).join("fonts"));
        }
    }
    v.retain(|p| p.is_dir());
    v
}

/// 第 3 路：扫描字体目录，按特征强度排序返回。
///
/// 深度上限 3，足以覆盖 `truetype/<厂商>/<文件>` 这类三层布局，
/// 又不会在异常深的目录树上耗时。
fn scan_cjk_fonts() -> Vec<(String, u32)> {
    let mut hits: Vec<(u8, String)> = Vec::new();

    for root in font_roots() {
        walk_fonts(&root, 0, 3, &mut hits);
        if hits.len() >= 24 {
            break;
        }
    }

    // 0 = 文件名强特征；1 = 文件名弱特征；2 = 仅目录名含发行版/厂商线索
    hits.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    hits.into_iter().map(|(_, p)| (p, 0u32)).collect()
}

fn walk_fonts(dir: &std::path::Path, depth: usize, max_depth: usize, out: &mut Vec<(u8, String)>) {
    if depth > max_depth || out.len() >= 64 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk_fonts(&path, depth + 1, max_depth, out);
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_lowercase();
        let Some(ext) = path.extension().map(|e| e.to_string_lossy().to_lowercase()) else {
            continue;
        };
        if !FONT_EXTS.contains(&ext.as_str()) {
            continue;
        }
        let full = path.to_string_lossy().to_string();
        let full_low = full.to_lowercase();
        let score = if CJK_STRONG.iter().any(|k| name.contains(k)) {
            0u8
        } else if CJK_WEAK.iter().any(|k| name.contains(k)) {
            1
        } else if CJK_WEAK.iter().any(|k| full_low.contains(k)) {
            2
        } else {
            continue;
        };
        out.push((score, full));
    }
}

/// 返回 (字体文件路径, TTC 索引) 候选列表，按优先级排列。
///
/// Linux 采用**三路发现**并逐级降级。原实现只有一张硬编码路径表，在
/// Debian / Ubuntu 上够用，但在信创环境会大面积落空 —— 银河麒麟、统信 UOS、
/// deepin 各有自己的字体包与安装目录，且版本间还会变。一旦候选全灭，
/// 界面中文立即退化为方框，这是验收时第一眼就能看到的致命问题。
///
/// 1. **fontconfig**：直接问系统（见 [`fontconfig_cjk`]）。
/// 2. **已知路径表**：覆盖各发行版最常见的安装位置。
/// 3. **目录扫描**：兜住非标准布局（见 [`scan_cjk_fonts`]）。
pub fn cjk_font_candidates() -> Vec<(String, u32)> {
    let mut list: Vec<(String, u32)> = Vec::new();

    if cfg!(windows) {
        // 优先单字体 TTF（无 TTC 索引歧义），再退到 TTC
        for (p, i) in [
            (r"C:\Windows\Fonts\Deng.ttf", 0u32),
            (r"C:\Windows\Fonts\simhei.ttf", 0),
            (r"C:\Windows\Fonts\simkai.ttf", 0),
            (r"C:\Windows\Fonts\msyh.ttc", 0),
            (r"C:\Windows\Fonts\msyhl.ttc", 0),
            (r"C:\Windows\Fonts\simsun.ttc", 0),
        ] {
            list.push((p.to_string(), i));
        }
    } else if cfg!(target_os = "macos") {
        for (p, i) in [
            ("/System/Library/Fonts/PingFang.ttc", 0u32),
            ("/System/Library/Fonts/STHeiti Light.ttc", 0),
            ("/System/Library/Fonts/Hiragino Sans GB.ttc", 0),
            ("/Library/Fonts/Arial Unicode.ttf", 0),
        ] {
            list.push((p.to_string(), i));
        }
    } else {
        // ── 第 1 路：fontconfig ──
        list.extend(fontconfig_cjk());

        // ── 第 2 路：已知路径（含信创发行版专有布局）──
        for (p, i) in [
            ("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc", 0u32),
            ("/usr/share/fonts/opentype/noto/NotoSansCJKsc-Regular.otf", 0),
            ("/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc", 0),
            ("/usr/share/fonts/opentype/noto/NotoSerifCJK-Regular.ttc", 0),
            ("/usr/share/fonts/truetype/wqy/wqy-microhei.ttc", 0),
            ("/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc", 0),
            ("/usr/share/fonts/truetype/arphic/uming.ttc", 0),
            ("/usr/share/fonts/truetype/arphic/ukai.ttc", 0),
            ("/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf", 0),
            // deepin / UOS 源自同一技术路线，常见 DroidSansFallback 与 Noto
            ("/usr/share/fonts/truetype/deepin/DroidSansFallback.ttf", 0),
            ("/usr/share/fonts/truetype/uos/DroidSansFallback.ttf", 0),
            // 银河麒麟自带的宋体
            ("/usr/share/fonts/truetype/kylin/KylinSongTi.ttf", 0),
            ("/usr/share/fonts/kylin/KylinSongTi.ttf", 0),
            // 方正字体（统信 UOS / 麒麟 常见预装）
            ("/usr/share/fonts/truetype/founder/FounderHeiTi.ttf", 0),
            ("/usr/share/fonts/founder/FounderHeiTi.ttf", 0),
        ] {
            list.push((p.to_string(), i));
        }

        // ── 第 3 路：目录扫描 ──
        list.extend(scan_cjk_fonts());
    }

    // 去重 + 仅保留真实存在的文件；上限 16 条，避免候选表无界膨胀
    let mut seen = std::collections::HashSet::new();
    list.retain(|(p, _)| std::path::Path::new(p).is_file() && seen.insert(p.clone()));
    list.truncate(16);
    list
}

// ───────────────────────────── 外部命令 ─────────────────────────────

/// 以隐藏窗口方式构造命令（Windows 下不闪控制台）。
pub fn hidden_command(prog: &str) -> Command {
    let mut c = Command::new(prog);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        c.creation_flags(CREATE_NO_WINDOW);
    }
    c.stdin(Stdio::null());
    c
}

/// 执行外部命令并捕获输出，超时强杀。返回已按 UTF-8 解码的文本。
/// Windows 下先切到 UTF-8 代码页，避免中文输出乱码。
pub fn run_capture_timeout(prog: &str, args: &[&str], timeout_ms: u64) -> Option<String> {
    let bytes = run_capture_bytes(prog, args, timeout_ms)?;
    Some(String::from_utf8_lossy(&bytes).to_string())
}

pub fn run_capture_bytes(prog: &str, args: &[&str], timeout_ms: u64) -> Option<Vec<u8>> {
    #[cfg(windows)]
    let mut cmd = {
        // cmd /C chcp 65001>nul & <prog> <args...>
        let mut line = String::from("chcp 65001>nul & ");
        line.push_str(prog);
        for a in args {
            line.push(' ');
            if a.contains(' ') || a.contains('\\') || a.contains('/') || a.contains('=') {
                line.push('"');
                line.push_str(a);
                line.push('"');
            } else {
                line.push_str(a);
            }
        }
        let mut c = hidden_command("cmd");
        c.arg("/C").arg(line);
        c
    };

    #[cfg(not(windows))]
    let mut cmd = {
        let mut c = hidden_command(prog);
        c.args(args);
        c
    };

    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().ok()?;

    let mut stdout = child.stdout.take();
    let reader = stdout.take().map(|mut s| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf);
            buf
        })
    });

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break,
        }
    }

    let bytes = reader.and_then(|h| h.join().ok()).unwrap_or_default();
    Some(bytes)
}

/// 在文件管理器中定位文件（用于导出后“打开目录”）。
pub fn reveal_in_file_manager(path: &str) -> Result<(), String> {
    let p = std::path::Path::new(path);
    let target = if p.is_file() {
        p.parent().unwrap_or(p).to_path_buf()
    } else {
        p.to_path_buf()
    };
    let target_s = target.to_string_lossy().to_string();

    #[cfg(windows)]
    {
        hidden_command("explorer").arg(&target_s).spawn().map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let opener = if cfg!(target_os = "macos") { "open" } else { "xdg-open" };
        hidden_command(opener).arg(&target_s).spawn().map_err(|e| e.to_string())?;
        Ok(())
    }
}

/// 程序自身所在目录（绿色版默认导出到此）。
pub fn exe_dir() -> std::path::PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| std::path::PathBuf::from("."))
}

pub fn app_identity() -> String {
    format!("{APP_NAME}（{APP_SHORT}）v{APP_VERSION}")
}

// ───────────────────────────── 致命错误提示 ─────────────────────────────

/// 不可恢复错误弹窗。GUI 进程没有控制台，必须走系统对话框才能让用户看到原因。
#[cfg(windows)]
pub fn fatal_dialog(title: &str, text: &str) {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    const MB_OK: u32 = 0x0000_0000;
    const MB_ICONERROR: u32 = 0x0000_0010;
    const MB_TOPMOST: u32 = 0x0004_0000;

    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(
            hwnd: *mut c_void,
            text: *const u16,
            caption: *const u16,
            u_type: u32,
        ) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    let body = wide(text);
    let caption = wide(title);
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            body.as_ptr(),
            caption.as_ptr(),
            MB_OK | MB_ICONERROR | MB_TOPMOST,
        );
    }
}

#[cfg(not(windows))]
pub fn fatal_dialog(title: &str, text: &str) {
    eprintln!("[{title}]");
    eprintln!("{text}");
}

// ─────────────────── 图形环境自检（无 GUI 也能跑）───────────────────
//
// 下面三个函数只服务 Linux：各发行版把图形库放在 `/usr/lib/<tuple>/` 下，
// 需要按架构拼目录再逐个探测。macOS / Windows 下 `graphics_report` 走的是
// 「非 Linux 平台无需此类检查」的简化分支，因此这里的路径探测逻辑在那边
// 没有任何调用者 —— 必须按 `target_os = "linux"` 门控，而不是让它们在各平台
// 都参与编译再去 `#[allow(dead_code)]` 掩盖。Windows 构建看不见这类死代码，
// 只有跨目标 check 才会暴露。

/// 当前架构对应的 Debian/Ubuntu 多架构库目录名。
///
/// 各发行版把图形库放在 `/usr/lib/<tuple>/` 下，而 tuple 随架构变化；
/// 猜错目录会误报「库不存在」，因此按编译期 `ARCH` 精确映射。
#[cfg(target_os = "linux")]
fn multiarch_tuple() -> Option<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Some("x86_64-linux-gnu"),
        "aarch64" => Some("aarch64-linux-gnu"),
        "loongarch64" => Some("loongarch64-linux-gnu"),
        "riscv64" => Some("riscv64-linux-gnu"),
        "powerpc64" => Some("powerpc64le-linux-gnu"),
        "s390x" => Some("s390x-linux-gnu"),
        _ => None,
    }
}

/// 图形库搜索目录（含多架构目录与信创常见路径）。
#[cfg(target_os = "linux")]
fn lib_dirs() -> Vec<std::path::PathBuf> {
    let mut v: Vec<std::path::PathBuf> = Vec::new();
    if let Some(t) = multiarch_tuple() {
        v.push(format!("/usr/lib/{t}").into());
        v.push(format!("/lib/{t}").into());
    }
    for p in ["/usr/lib64", "/lib64", "/usr/lib", "/lib", "/usr/local/lib"] {
        v.push(p.into());
    }
    v.retain(|p| p.is_dir());
    v
}

/// 在标准库目录中查找给定 soname，返回首个命中路径。
#[cfg(target_os = "linux")]
fn find_lib(sonames: &[&str]) -> Option<String> {
    for dir in lib_dirs() {
        for name in sonames {
            let p = dir.join(name);
            if p.is_file() {
                return Some(p.to_string_lossy().to_string());
            }
        }
    }
    None
}

/// 生成一份**无需 GUI** 的环境自检报告。
///
/// 存在的理由：本程序的失败模式是「窗口创建不出来」，此时用户拿不到任何
/// 界面信息，而真正的病因往往是缺一个运行库（麒麟 / UOS 的最小化安装常见）。
/// 有了这份报告，用户可以把它贴回来定位，而不必靠猜。
///
/// 注意措辞：库查找是**基于路径的启发式**，命中即"存在"，未命中只能说
/// "未在标准路径找到"，不等于系统一定不可用（可能装在 ld.so.conf 的自定义路径）。
pub fn graphics_report() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let line = |s: &str| s.to_string();

    out.push(line("── 基本信息 ─────────────────────────────"));
    out.push(format!("  程序版本  : {}", app_identity()));
    out.push(format!("  平台      : {} {}", os_display_name(), std::env::consts::ARCH));
    out.push(format!("  内核      : {}", os_version()));
    out.push(format!("  权限      : {}", if is_elevated() { "管理员 / root" } else { "普通用户" }));

    #[cfg(target_os = "linux")]
    {
        let id = distro_id();
        match domestic_os_label() {
            Some(l) => out.push(format!("  国产系统  : {l}（ID={}）", if id.is_empty() { "?" } else { &id })),
            None => out.push(format!("  发行版 ID : {}", if id.is_empty() { "未识别（缺 /etc/os-release）" } else { &id })),
        }

        out.push(line(""));
        out.push(line("── 桌面会话 ─────────────────────────────"));
        let session = std::env::var("XDG_SESSION_TYPE").unwrap_or_default();
        let display = std::env::var("DISPLAY").unwrap_or_default();
        let wayland = std::env::var("WAYLAND_DISPLAY").unwrap_or_default();
        out.push(format!("  XDG_SESSION_TYPE : {}", if session.is_empty() { "(未设置)" } else { &session }));
        out.push(format!("  DISPLAY          : {}", if display.is_empty() { "(未设置)" } else { &display }));
        out.push(format!("  WAYLAND_DISPLAY  : {}", if wayland.is_empty() { "(未设置)" } else { &wayland }));
        if display.is_empty() && wayland.is_empty() {
            out.push(line("  ⚠ 两者皆空 —— 当前不是图形会话（SSH / 纯终端），必然无法创建窗口。"));
        } else {
            out.push(line("  ✓ 检测到图形会话变量。"));
        }

        out.push(line(""));
        out.push(line("── 图形运行库 ───────────────────────────"));
        // (说明, 备选 soname 列表, 是否必需)
        let libs: &[(&str, &[&str], bool)] = &[
            ("OpenGL (libGL)", &["libGL.so.1"], true),
            ("EGL", &["libEGL.so.1"], false),
            ("X11 客户端", &["libX11.so.6", "libX11.so"], false),
            ("X11 扩展", &["libXext.so.6", "libXext.so"], false),
            ("Wayland 客户端", &["libwayland-client.so.0"], false),
            ("Wayland EGL", &["libwayland-egl.so.1"], false),
            ("xkbcommon", &["libxkbcommon.so.0"], false),
            ("xkbcommon-x11", &["libxkbcommon-x11.so.0"], false),
            ("GLX (X11 上的 GL)", &["libGLX.so.0"], false),
        ];
        for (label, names, required) in libs {
            match find_lib(names) {
                Some(p) => out.push(format!("  ✓ {label:<20} {p}")),
                None => out.push(format!(
                    "  {} {label:<20} 未在标准路径找到{}",
                    if *required { "✗" } else { "·" },
                    if *required { "（必需）" } else { "" }
                )),
            }
        }
        // Mesa 驱动（软件渲染兜底）
        match find_lib(&["libgallium_dri.so", "swrast_dri.so", "kms_swrast_dri.so"]) {
            Some(p) => out.push(format!("  ✓ {:<20} {p}", "Mesa DRI 驱动")),
            None => out.push(format!("  · {:<20} 未找到（无硬件加速时可用 LIBGL_ALWAYS_SOFTWARE=1 兜底）", "Mesa DRI 驱动")),
        }

        out.push(line(""));
        out.push(line("── 中文字体候选（按优先级，最多 16 条）──"));
        let fonts = cjk_font_candidates();
        if fonts.is_empty() {
            out.push(line("  ✗ 一个都没有 —— 界面中文会显示为方框。"));
            out.push(line("    建议安装：fonts-noto-cjk / fonts-wqy-microhei / 系统自带中文字体包。"));
        } else {
            for (p, i) in &fonts {
                out.push(format!("  {p}  (TTC 索引 {i})"));
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        out.push(line(""));
        out.push(line("── 图形运行库 ───────────────────────────"));
        out.push(line("  非 Linux 平台无需此类检查。"));
        out.push(line(""));
        out.push(line("── 中文字体候选 ─────────────────────────"));
        for (p, i) in cjk_font_candidates() {
            out.push(format!("  {p}  (TTC 索引 {i})"));
        }
    }

    out.push(line(""));
    out.extend(net_report());

    out.push(line(""));
    out.push(line("── 说明 ─────────────────────────────────"));
    out.push(line("  库查找为基于标准路径的启发式：命中即存在；未命中仅表示"));
    out.push(line("  不在标准目录，可能仍可通过 ld.so.conf 的自定义路径加载。"));
    out
}

#[cfg(test)]
mod tests {
    use super::bind_addr_for;

    /// `bind_addr_for` 的族判定回归用例。
    ///
    /// 这个测试的价值全在**反面用例**上：`"1.1.1.1:53"` 里也有冒号（端口分隔符），
    /// 所以「字符串含冒号 ⇒ 是 IPv6」是错的。曾经就是这么写的，后果是
    /// 有 IPv4 默认路由的机器在自检报告里被报成「本机没有 IPv4 默认路由」。
    #[test]
    fn bind_addr_follows_address_family_not_string_shape() {
        let v4: std::net::SocketAddr = "1.1.1.1:53".parse().unwrap();
        let v6: std::net::SocketAddr = "[2606:4700:4700::1111]:53".parse().unwrap();

        assert!(v4.is_ipv4() && v4.to_string().contains(':'), "前置条件：IPv4 字面量同样含冒号");
        assert_eq!(bind_addr_for(v4), "0.0.0.0:0", "IPv4 目标必须绑 IPv4 本地地址");
        assert_eq!(bind_addr_for(v6), "[::]:0", "IPv6 目标必须绑 IPv6 本地地址");
    }
}
