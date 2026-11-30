//! NetBox 核心数据模型 —— 所有模块共享的结果类型、配置与统计结构。
//!
//! 设计原则：结果类型全部可 `Clone`，UI 层只读快照，扫描层只写事件，
//! 二者通过 `core::scheduler` 的事件通道解耦。
//!
//! 本模块同时承担“数据模型 API 面”的角色：状态枚举保持完整状态空间、预设枚举配套
//! `ALL` 常量、各结果结构保留构造器与清空方法，即便个别成员当前尚未被视图或扫描层
//! 取用。这是有意维持的成套 API，而非遗留代码，故豁免 dead_code；不放宽其它 lint。

#![allow(dead_code)]

use super::addr::NetAddr;

/// 版权主体（产品全称用于窗口标题、报告页眉与「关于」面板）。
pub const COMPANY: &str = "佛山市燊霖数智科技有限公司";
/// 产品全称。
pub const APP_NAME: &str = "燊霖数智网络工具箱";
/// 产品短名 / 内部标识 —— 日志域、报告文件名、crate 名都用它。
pub const APP_SHORT: &str = "NetBox";
/// 副标题：一句话说明工具覆盖的能力边界（替代原「跨平台网络工具箱」）。
pub const APP_TAGLINE: &str = "NetBox · 网络探测 · 资产发现 · 时延监测";
/// 开源许可（本项目以 MIT 协议开源）。
pub const APP_LICENSE: &str = "MIT";
/// 版权年份区间。
pub const COPYRIGHT_SINCE: &str = "2026";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// 一行版权声明，供窗口标题、关于面板与报告页脚复用。
pub fn copyright_line() -> String {
    format!(
        "Copyright (C) {COPYRIGHT_SINCE} {COMPANY} · {APP_LICENSE} License"
    )
}

// ───────────────────────────── 功能模块 ─────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Module {
    Dashboard,
    Ping,
    /// 长 Ping（时延监测）—— 不计入一次性扫描流水线，由常驻采样引擎驱动。
    Monitor,
    Mac,
    Port,
    Share,
    Service,
    /// 子网计算器 —— **纯本地算术**，不发任何报文，因此也不进入流水线。
    Subnet,
    /// 远程会话（Telnet / SSH）—— 由各自的会话线程驱动，同样不走流水线。
    Remote,
}

impl Module {
    pub const ALL: [Module; 9] = [
        Module::Dashboard,
        Module::Ping,
        Module::Monitor,
        Module::Mac,
        Module::Port,
        Module::Share,
        Module::Service,
        Module::Subnet,
        Module::Remote,
    ];

    /// 分组标题：导航栏据此在「探测」与「工具」之间加一条分隔说明。
    ///
    /// 分组不是装饰 —— 前七项都是"对一批目标批量发包"，后两项是"针对单个
    /// 目标或纯本地计算"，操作心智完全不同，混在一起会让人误以为也要填目标表达式。
    pub fn group(self) -> &'static str {
        match self {
            Module::Subnet | Module::Remote => "工具",
            _ => "探测",
        }
    }

    /// 是否依赖「扫描目标」输入框。工具的输入语义与批量探测完全不同，
    /// 视图层据此决定是否显示目标表达式区域。
    pub fn uses_targets(self) -> bool {
        !matches!(self, Module::Subnet | Module::Remote)
    }

    pub fn title(self) -> &'static str {
        match self {
            Module::Dashboard => "总览",
            Module::Ping => "Ping 探测",
            Module::Monitor => "长 Ping 监测",
            Module::Mac => "MAC 地址发现",
            Module::Port => "端口扫描",
            Module::Share => "共享发现",
            Module::Service => "服务发现",
            Module::Subnet => "子网计算器",
            Module::Remote => "远程会话",
        }
    }

    pub fn subtitle(self) -> &'static str {
        match self {
            Module::Dashboard => "全局态势 / 本机信息 / 延迟曲线",
            Module::Ping => "ICMP 存活探测 · TCP 兜底回退 · 路由跟踪",
            Module::Monitor => "多目标连续采样 · 时延折线 · 丢包与抖动",
            Module::Mac => "ARP 表解析 · OUI 厂商识别",
            Module::Port => "TCP 全连接扫描 · 多端口预设",
            Module::Share => "NetBIOS(137) · SMB2 指纹 · 共享枚举",
            Module::Service => "协议指纹 · 版本识别 · SSDP/mDNS 广播发现",
            Module::Subnet => "掩码换算 · 网段归属 · 可用地址 · 子网划分",
            Module::Remote => "Telnet / SSH 交互式终端 · 会话内建自研协议栈",
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Module::Dashboard => "SYS",
            Module::Ping => "ICMP",
            Module::Monitor => "LAT",
            Module::Mac => "ARP",
            Module::Port => "TCP",
            Module::Share => "SMB",
            Module::Service => "SVC",
            Module::Subnet => "NET",
            Module::Remote => "TERM",
        }
    }
}

// ───────────────────────────── 日志 ─────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LogLevel {
    Info,
    Ok,
    Warn,
    Err,
}

#[derive(Clone, Debug)]
pub struct LogLine {
    pub level: LogLevel,
    pub time: String,
    pub scope: String,
    pub msg: String,
}

impl LogLine {
    pub fn new(level: LogLevel, scope: impl Into<String>, msg: impl Into<String>) -> Self {
        LogLine {
            level,
            time: crate::core::timefmt::clock_string(),
            scope: scope.into(),
            msg: msg.into(),
        }
    }
}

// ───────────────────────────── Ping ─────────────────────────────

#[derive(Clone, Debug, PartialEq)]
pub enum PingStatus {
    Alive,
    Timeout,
    Unreachable,
    Error(String),
}

impl PingStatus {
    pub fn label(&self) -> &str {
        match self {
            PingStatus::Alive => "存活",
            PingStatus::Timeout => "超时",
            PingStatus::Unreachable => "不可达",
            PingStatus::Error(m) => m.as_str(),
        }
    }

    pub fn is_alive(&self) -> bool {
        matches!(self, PingStatus::Alive)
    }
}

#[derive(Clone, Debug)]
pub struct PingResult {
    pub ip: NetAddr,
    pub hostname: Option<String>,
    pub status: PingStatus,
    pub rtt_ms: Option<f64>,
    pub ttl: Option<u8>,
    pub sent: u16,
    pub recv: u16,
    /// 实际生效的探测手段：`ICMP` / `ICMP(raw)` / `TCP` / `ping(系统)`
    pub method: &'static str,
}

impl PingResult {
    pub fn new(ip: NetAddr) -> Self {
        PingResult {
            ip,
            hostname: None,
            status: PingStatus::Timeout,
            rtt_ms: None,
            ttl: None,
            sent: 0,
            recv: 0,
            method: "-",
        }
    }

    pub fn loss_percent(&self) -> f64 {
        if self.sent == 0 {
            return 100.0;
        }
        (f64::from(self.sent - self.recv) / f64::from(self.sent) * 100.0).round()
    }
}

// ───────────────────────────── MAC / ARP ─────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MacKind {
    Dynamic,
    Static,
    Invalid,
    Unknown,
}

impl MacKind {
    pub fn label(self) -> &'static str {
        match self {
            MacKind::Dynamic => "动态",
            MacKind::Static => "静态",
            MacKind::Invalid => "失效",
            MacKind::Unknown => "未知",
        }
    }
}

#[derive(Clone, Debug)]
pub struct MacEntry {
    pub ip: NetAddr,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub iface: Option<String>,
    pub kind: MacKind,
    pub source: &'static str,
}

impl MacEntry {
    pub fn new(ip: NetAddr) -> Self {
        MacEntry {
            ip,
            mac: None,
            vendor: None,
            iface: None,
            kind: MacKind::Unknown,
            source: "-",
        }
    }
}

// ───────────────────────────── 端口 ─────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PortState {
    Open,
    Closed,
    Filtered,
    Error,
}

impl PortState {
    pub fn label(self) -> &'static str {
        match self {
            PortState::Open => "开放",
            PortState::Closed => "关闭",
            PortState::Filtered => "过滤",
            PortState::Error => "异常",
        }
    }

    pub fn is_open(self) -> bool {
        matches!(self, PortState::Open)
    }
}

#[derive(Clone, Debug)]
pub struct PortResult {
    pub ip: NetAddr,
    pub port: u16,
    pub state: PortState,
    pub latency_ms: Option<f64>,
}

// ───────────────────────────── 服务 ─────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    pub fn label(self) -> &'static str {
        match self {
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ServiceInfo {
    pub ip: NetAddr,
    pub port: u16,
    pub protocol: Protocol,
    /// 端口对应的约定服务名（来自内置签名表）
    pub name: String,
    pub product: Option<String>,
    pub version: Option<String>,
    /// 原始 banner（已裁剪为单行、限长）
    pub banner: Option<String>,
    /// 附加发现项，例如 ("加密", "TLS 1.3")
    pub detail: Vec<(String, String)>,
}

impl ServiceInfo {
    pub fn display_name(&self) -> String {
        match (&self.product, &self.version) {
            (Some(p), Some(v)) => format!("{} {}", p, v),
            (Some(p), None) => p.clone(),
            _ => self.name.clone(),
        }
    }
}

// ───────────────────────────── 共享 / NetBIOS / SMB ─────────────────────────────

#[derive(Clone, Debug, Default)]
pub struct SmbInfo {
    pub ports: Vec<u16>,
    pub dialects: Vec<String>,
    pub signing: Option<bool>,
    pub server_guid: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ShareItem {
    pub name: String,
    pub kind: String,
    pub remark: String,
}

#[derive(Clone, Debug)]
pub struct ShareInfo {
    pub ip: NetAddr,
    pub netbios: Option<String>,
    pub workgroup: Option<String>,
    pub netbios_mac: Option<String>,
    pub smb: Option<SmbInfo>,
    pub shares: Vec<ShareItem>,
    pub enum_output: Option<String>,
    pub notes: Vec<String>,
}

impl ShareInfo {
    pub fn new(ip: NetAddr) -> Self {
        ShareInfo {
            ip,
            netbios: None,
            workgroup: None,
            netbios_mac: None,
            smb: None,
            shares: Vec::new(),
            enum_output: None,
            notes: Vec::new(),
        }
    }
}

// ───────────────────────────── 聚合台账 ─────────────────────────────

/// 单主机的横向聚合视图（由各模块结果归并而来，用于总览与导出）。
#[derive(Clone, Debug)]
pub struct HostRecord {
    pub ip: NetAddr,
    pub hostname: Option<String>,
    pub alive: Option<bool>,
    pub rtt_ms: Option<f64>,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub open_ports: Vec<u16>,
    pub netbios: Option<String>,
    pub workgroup: Option<String>,
    pub services: Vec<String>,
    /// 该主机出现在哪些模块结果里
    pub seen_in: Vec<&'static str>,
}

impl HostRecord {
    pub fn new(ip: NetAddr) -> Self {
        HostRecord {
            ip,
            hostname: None,
            alive: None,
            rtt_ms: None,
            mac: None,
            vendor: None,
            open_ports: Vec::new(),
            netbios: None,
            workgroup: None,
            services: Vec::new(),
            seen_in: Vec::new(),
        }
    }
}

/// 一次会话的全部结果快照。
#[derive(Clone, Debug, Default)]
pub struct Results {
    pub ping: Vec<PingResult>,
    pub mac: Vec<MacEntry>,
    pub ports: Vec<PortResult>,
    pub shares: Vec<ShareInfo>,
    pub services: Vec<ServiceInfo>,
    pub hosts: Vec<HostRecord>,
    /// 路由跟踪的逐跳结果（Ping 模块的「路由跟踪」子视图）。
    ///
    /// 与 `ping` 并列而非并入主机台账：跟踪的是**路径**，不是主机清单，
    /// 中间路由器多数也不是被扫描的目标，混进台账会让资产统计失真。
    pub trace: Vec<crate::scan::trace::TraceHop>,
    pub logs: Vec<LogLine>,
}

impl Results {
    pub fn clear(&mut self) {
        self.ping.clear();
        self.mac.clear();
        self.ports.clear();
        self.shares.clear();
        self.services.clear();
        self.hosts.clear();
        self.trace.clear();
    }

    pub fn clear_logs(&mut self) {
        self.logs.clear();
    }

    /// 把各模块结果归并成“单主机一行”的资产台账。
    ///
    /// 归并优先级：Ping 决定存活/时延 → ARP/NDP 补 MAC/厂商 → 端口开端口 → SMB 补名称
    /// → 服务识别补指纹。仅在字段为空时写入，避免后面的模块覆盖更权威的来源。
    ///
    /// 键直接用 `NetAddr`：它自身实现 `Ord`（同族按数值序，IPv4 在 IPv6 之前），
    /// 既免去「把地址折成整数」的转换，也天然覆盖了 IPv6 的 128 位宽度
    /// —— 折成 `u32` 的旧写法对 IPv6 会直接截断。
    pub fn rebuild_hosts(&mut self) {
        use std::collections::BTreeMap;

        let mut map: BTreeMap<NetAddr, HostRecord> = BTreeMap::new();
        let touch = |map: &mut BTreeMap<NetAddr, HostRecord>, ip: NetAddr, tag: &'static str| {
            let e = map.entry(ip).or_insert_with(|| HostRecord::new(ip));
            if !e.seen_in.contains(&tag) {
                e.seen_in.push(tag);
            }
        };

        for p in &self.ping {
            touch(&mut map, p.ip, "PING");
            let e = map.get_mut(&p.ip).expect("just inserted");
            e.alive = Some(p.status.is_alive());
            e.rtt_ms = p.rtt_ms;
            if e.hostname.is_none() {
                e.hostname = p.hostname.clone();
            }
        }

        for m in &self.mac {
            touch(&mut map, m.ip, "ARP");
            let e = map.get_mut(&m.ip).expect("just inserted");
            if m.mac.is_some() {
                e.mac = m.mac.clone();
                e.vendor = m.vendor.clone();
                // ARP/NDP 表命中意味着二层可达；仅在 Ping 未给出结论时作为存活依据。
                if e.alive.is_none() {
                    e.alive = Some(true);
                }
            }
        }

        for p in &self.ports {
            touch(&mut map, p.ip, "PORT");
            if p.state.is_open() {
                let e = map.get_mut(&p.ip).expect("just inserted");
                e.open_ports.push(p.port);
            }
        }

        for s in &self.shares {
            touch(&mut map, s.ip, "SMB");
            let e = map.get_mut(&s.ip).expect("just inserted");
            if e.netbios.is_none() {
                e.netbios = s.netbios.clone();
            }
            if e.workgroup.is_none() {
                e.workgroup = s.workgroup.clone();
            }
            if e.mac.is_none() {
                if let Some(m) = &s.netbios_mac {
                    e.mac = Some(m.clone());
                    e.vendor = Some(crate::scan::oui::describe(m));
                }
            }
        }

        for s in &self.services {
            touch(&mut map, s.ip, "SVC");
            let e = map.get_mut(&s.ip).expect("just inserted");
            let d = s.display_name();
            if !e.services.contains(&d) {
                e.services.push(d);
            }
        }

        let mut out: Vec<HostRecord> = map.into_values().collect();
        for h in &mut out {
            h.open_ports.sort_unstable();
            h.open_ports.dedup();
            h.services.sort();
            h.services.dedup();
        }
        self.hosts = out;
    }
}

// ───────────────────────────── 扫描配置 ─────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PortPreset {
    Common24,
    Top100,
    Range1024,
    Range10000,
    Full,
    Custom,
}

impl PortPreset {
    pub const ALL: [PortPreset; 6] = [
        PortPreset::Common24,
        PortPreset::Top100,
        PortPreset::Range1024,
        PortPreset::Range10000,
        PortPreset::Full,
        PortPreset::Custom,
    ];

    pub fn label(self) -> &'static str {
        match self {
            PortPreset::Common24 => "常用 24 端口",
            PortPreset::Top100 => "Top 100 端口",
            PortPreset::Range1024 => "1 - 1024",
            PortPreset::Range10000 => "1 - 10000",
            PortPreset::Full => "全端口 1 - 65535",
            PortPreset::Custom => "自定义",
        }
    }

    pub fn ports(self) -> Vec<u16> {
        match self {
            PortPreset::Common24 => crate::scan::port::COMMON_24.to_vec(),
            PortPreset::Top100 => crate::scan::port::TOP_100.to_vec(),
            PortPreset::Range1024 => (1..=1024).collect(),
            PortPreset::Range10000 => (1..=10000).collect(),
            PortPreset::Full => (1..=65535).collect(),
            PortPreset::Custom => Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct PingSettings {
    pub count: u16,
    pub timeout_ms: u64,
    pub payload: usize,
    pub interval_ms: u64,
    /// ICMP 无响应时用 TCP 握手兜底判定存活
    pub tcp_fallback: bool,
    pub tcp_probe_ports: Vec<u16>,
    /// 解析主机名（反向 DNS）
    pub resolve_names: bool,
}

impl Default for PingSettings {
    fn default() -> Self {
        PingSettings {
            count: 3,
            timeout_ms: 1000,
            payload: 32,
            interval_ms: 120,
            tcp_fallback: true,
            tcp_probe_ports: vec![445, 139, 80, 443, 22, 3389, 135, 8080],
            resolve_names: true,
        }
    }
}

#[derive(Clone, Debug)]
pub struct PortSettings {
    pub preset: PortPreset,
    pub custom_ports: String,
    pub timeout_ms: u64,
    pub grab_banner: bool,
}

impl Default for PortSettings {
    fn default() -> Self {
        PortSettings {
            preset: PortPreset::Common24,
            custom_ports: String::from("21,22,23,25,53,80,110,135,139,143,443,445,1433,1521,3306,3389,5432,5900,6379,8080,8443,27017"),
            timeout_ms: 600,
            grab_banner: true,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Settings {
    pub concurrency: usize,
    pub host_limit: usize,
    pub ping: PingSettings,
    pub port: PortSettings,
    pub service_timeout_ms: u64,
    pub lan_discovery: bool,
    /// 深度模式：启用原始套接字等需要特权的探测路径
    pub deep_mode: bool,
    pub export_dir: String,
    pub export_bom: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            concurrency: 128,
            host_limit: 4096,
            ping: PingSettings::default(),
            port: PortSettings::default(),
            service_timeout_ms: 800,
            lan_discovery: false,
            deep_mode: false,
            export_dir: String::new(),
            export_bom: true,
        }
    }
}

impl Settings {
    pub fn resolved_ports(&self) -> Vec<u16> {
        let mut p = match self.port.preset {
            PortPreset::Custom => crate::core::target::parse_port_list(&self.port.custom_ports),
            other => other.ports(),
        };
        p.sort_unstable();
        p.dedup();
        let cap = self.host_limit.max(1);
        p.truncate(cap.min(65535));
        p
    }
}

// ───────────────────────────── 统计 ─────────────────────────────

#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub ping_total: usize,
    pub ping_alive: usize,
    pub mac_found: usize,
    pub ports_scanned: usize,
    pub ports_open: usize,
    pub shares_found: usize,
    pub services_found: usize,
    pub errors: usize,
}

impl Stats {
    pub fn alive_ratio(&self) -> f32 {
        if self.ping_total == 0 {
            return 0.0;
        }
        self.ping_alive as f32 / self.ping_total as f32
    }

    pub fn recompute(&mut self, r: &Results) {
        self.ping_total = r.ping.len();
        self.ping_alive = r.ping.iter().filter(|p| p.status.is_alive()).count();
        self.mac_found = r.mac.iter().filter(|m| m.mac.is_some()).count();
        self.ports_scanned = r.ports.len();
        self.ports_open = r.ports.iter().filter(|p| p.state.is_open()).count();
        self.shares_found = r.shares.iter().filter(|s| s.smb.is_some() || s.netbios.is_some()).count();
        self.services_found = r.services.len();
    }
}
