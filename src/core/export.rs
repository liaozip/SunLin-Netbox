//! TXT 报告导出引擎。
//!
//! 采用等宽可读排版：所有列按**显示宽度**对齐（CJK 记 2 列），
//! 因此用记事本 / VSCode 以等宽字体打开即可获得整齐的表格。
//! 写盘默认带 UTF-8 BOM，确保 Windows 记事本与 Excel 正确识别中文。

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use super::monitor::{MonitorState, SAMPLE_CAP};
use super::timefmt;
use super::types::*;

const LINE: &str = "================================================================================";
const THIN: &str = "--------------------------------------------------------------------------------";

// ───────────────────────────── 显示宽度 ─────────────────────────────

/// 计算字符串在等宽终端中的显示宽度（CJK 全角字符记 2 列）。
pub fn disp_width(s: &str) -> usize {
    s.chars().map(|c| if is_wide(c) { 2 } else { 1 }).sum()
}

fn is_wide(c: char) -> bool {
    matches!(c as u32,
        0x1100..=0x115F
        | 0x2E80..=0x303E
        | 0x3041..=0x33FF
        | 0x3400..=0x4DBF
        | 0x4E00..=0x9FFF
        | 0xA000..=0xA4CF
        | 0xAC00..=0xD7A3
        | 0xF900..=0xFAFF
        | 0xFE30..=0xFE6F
        | 0xFF00..=0xFF60
        | 0xFFE0..=0xFFE6
        | 0x20000..=0x3FFFD)
}

/// 左侧对齐填充；超宽则按显示宽度截断。
pub fn pad(s: &str, width: usize) -> String {
    let s = fit(s, width);
    let w = disp_width(&s);
    if w >= width {
        s
    } else {
        format!("{}{}", s, " ".repeat(width - w))
    }
}

/// 右侧对齐填充。
pub fn pad_right(s: &str, width: usize) -> String {
    let s = fit(s, width);
    let w = disp_width(&s);
    if w >= width {
        s
    } else {
        format!("{}{}", " ".repeat(width - w), s)
    }
}

fn fit(s: &str, width: usize) -> String {
    if disp_width(s) <= width {
        return s.to_string();
    }
    let mut out = String::new();
    let mut w = 0usize;
    for c in s.chars() {
        let cw = if is_wide(c) { 2 } else { 1 };
        if w + cw > width.saturating_sub(1) {
            break;
        }
        out.push(c);
        w += cw;
    }
    out.push('~');
    out
}

// ───────────────────────────── IP 列宽 ─────────────────────────────

/// IPv4 文本上限（`255.255.255.255`），同时是纯 IPv4 报告的 IP 列宽 —— 沿用历史值。
const IP_COL_MIN: usize = 16;
/// IPv6 不压缩写法最长 39 字符，加 `%作用域` 再 11 —— 46 已足够；
/// 上限只用于防御异常输入把整张表撑破。
const IP_COL_MAX: usize = 46;

/// 按**实际数据**决定「IP 地址」列的显示宽度。
///
/// 固定列宽在双栈下必然出问题：IPv4 最长 15 字符、IPv6 最长 45，
/// 写死 16 会让每个 IPv6 地址被 [`fit`] 截成 `2001:db8:85a~` ——
/// 这种截断**不报错**，只是静默丢信息，比崩溃更难发现；写死 46 又让纯 IPv4
/// 报告平白宽出一倍。故下限取 16：**纯 IPv4 报告与改动前逐字节一致**，
/// 只有数据里真的出现 IPv6 才按需放宽。
///
/// 用 `Display` 约束而非具体地址类型，让本模块与地址模型保持解耦。
fn ip_col_width<S: std::fmt::Display>(ips: impl IntoIterator<Item = S>) -> usize {
    ips.into_iter()
        .map(|ip| disp_width(&ip.to_string()))
        .max()
        .unwrap_or(IP_COL_MIN)
        .clamp(IP_COL_MIN, IP_COL_MAX)
}

// ───────────────────────────── 导出上下文 ─────────────────────────────

#[derive(Clone, Debug)]
pub struct ExportOptions {
    pub hostname: String,
    pub local_ip: String,
    pub gateway: String,
    pub os: String,
    pub privilege: String,
    pub target_expr: String,
    pub target_count: usize,
    pub target_truncated: bool,
    pub port_desc: String,
    pub concurrency: usize,
    pub elapsed_ms: u128,
    pub include_logs: bool,
}

impl Default for ExportOptions {
    fn default() -> Self {
        ExportOptions {
            hostname: "未知".into(),
            local_ip: "未知".into(),
            gateway: "未知".into(),
            os: String::new(),
            privilege: "普通用户".into(),
            target_expr: String::new(),
            target_count: 0,
            target_truncated: false,
            port_desc: String::new(),
            concurrency: 0,
            elapsed_ms: 0,
            include_logs: true,
        }
    }
}

// ───────────────────────────── 报告渲染 ─────────────────────────────

/// 远程会话报告 —— 把**终端输出**与诊断线索一并留档。
///
/// 为什么连终端内容一起导出：会话的价值往往就在远端回显里（配置片段、
/// 报错信息、登录横幅），只留一句"连接成功"没有任何留存意义。
pub fn render_session(opts: &ExportOptions, r: &crate::core::remote::RemoteState) -> String {
    let now = timefmt::local_now();
    let mut o = String::with_capacity(16 * 1024);

    let _ = writeln!(o, "{LINE}");
    let _ = writeln!(o, "  {} · {}    v{}", APP_NAME, APP_TAGLINE, APP_VERSION);
    let _ = writeln!(o, "{LINE}");
    let _ = writeln!(o, "  报告范围 : 远程会话");
    let _ = writeln!(o, "  生成时间 : {} {}", now.datetime(), now.weekday_cn());
    let _ = writeln!(o, "  运行主机 : {} ({})", opts.hostname, opts.os);
    let _ = writeln!(o, "  本机地址 : {}", opts.local_ip);
    let _ = writeln!(o, "{THIN}");
    let _ = writeln!(o, "  协议      : {}", r.kind.label());
    let _ = writeln!(o, "  目标      : {}", r.target());
    let _ = writeln!(o, "  登录用户  : {}", r.user);
    let _ = writeln!(o, "  终端类型  : {}", r.term_type);
    let _ = writeln!(o, "  网格尺寸  : {} 列 × {} 行", r.cols, r.rows);
    let _ = writeln!(o, "  会话状态  : {}", r.status);
    let _ = writeln!(o, "{LINE}");

    section(&mut o, "一", "会话诊断");
    if r.notes.is_empty() {
        let _ = writeln!(o, "  （无诊断记录）");
    } else {
        for n in &r.notes {
            let _ = writeln!(o, "  {n}");
        }
    }

    section(&mut o, "二", "终端输出");
    let text = r.text();
    if text.trim().is_empty() {
        let _ = writeln!(o, "  （无终端输出）");
    } else {
        for line in text.lines() {
            let _ = writeln!(o, "  {line}");
        }
    }

    let _ = writeln!(o, "{LINE}");
    let _ = writeln!(o, "  {}", crate::core::types::copyright_line());
    o
}

/// 子网计算报告 —— 纯本地推导结果，便于留档与核对。
pub fn render_subnet(opts: &ExportOptions, expr: &str, split_prefix: &str) -> String {
    use crate::core::subnet;

    let now = timefmt::local_now();
    let mut o = String::with_capacity(8 * 1024);

    let _ = writeln!(o, "{LINE}");
    let _ = writeln!(o, "  {} · {}    v{}", APP_NAME, APP_TAGLINE, APP_VERSION);
    let _ = writeln!(o, "{LINE}");
    let _ = writeln!(o, "  报告范围 : 子网计算器");
    let _ = writeln!(o, "  生成时间 : {} {}", now.datetime(), now.weekday_cn());
    let _ = writeln!(o, "  运行主机 : {} ({})", opts.hostname, opts.os);
    let _ = writeln!(o, "{THIN}");
    let _ = writeln!(o, "  输入      : {}", expr.trim());
    let _ = writeln!(o, "{LINE}");

    let info = match subnet::parse_query(expr) {
        Ok(q) => subnet::compute(q.addr, q.prefix, q.had_prefix),
        Err(e) => {
            section(&mut o, "一", "解析失败");
            let _ = writeln!(o, "  {e}");
            let _ = writeln!(o, "{LINE}");
            let _ = writeln!(o, "  {}", crate::core::types::copyright_line());
            return o;
        }
    };

    section(&mut o, "一", "网段属性");
    let rows: [(&str, String); 11] = [
        ("地址", info.addr.to_string()),
        ("前缀长度", format!("/{}", info.prefix)),
        ("子网掩码", info.mask_text.clone()),
        ("反掩码", info.wildcard_text.clone()),
        ("网络地址", info.net.to_string()),
        (
            "广播地址",
            info.broadcast
                .map(|b| b.to_string())
                .unwrap_or_else(|| "—（IPv6 无广播）".to_string()),
        ),
        ("首个可用", info.first.to_string()),
        ("末个可用", info.last.to_string()),
        ("地址总数", info.total.clone()),
        ("可用主机数", info.usable.clone()),
        ("地址类型", format!("{} · {}", info.scope, info.class_name)),
    ];
    for (k, v) in rows {
        let _ = writeln!(o, "  {} : {}", pad(k, 12), v);
    }
    if let Some(u) = info.usage {
        let _ = writeln!(o, "  {} : {}", pad("用途", 12), u);
    }
    let _ = writeln!(o, "  {} : {}", pad("PTR 名称", 12), info.ptr);
    let _ = writeln!(o, "  {} : {}", pad("整数(16 进制)", 12), info.int_hex);

    if !info.notes.is_empty() {
        section(&mut o, "二", "提示");
        for n in &info.notes {
            let _ = writeln!(o, "  · {n}");
        }
    }

    if let Ok(new_prefix) = split_prefix.trim().parse::<u8>() {
        if new_prefix > info.prefix {
            let (count, list) = subnet::partition(info.net, info.prefix, new_prefix, 256);
            section(&mut o, "三", &format!("子网划分（/{new_prefix}，共 {count} 个）"));
            let _ = writeln!(
                o,
                "  {:<5} {:<24} {:<24} {:<24} {:<10}",
                "序号", "网络地址", "首个可用", "末个可用", "可用数"
            );
            for r in &list {
                let _ = writeln!(
                    o,
                    "  {:<5} {:<24} {:<24} {:<24} {:<10}",
                    r.index,
                    r.net.to_string(),
                    r.first.to_string(),
                    r.last.to_string(),
                    r.usable
                );
            }
            if list.len() < count.parse::<usize>().unwrap_or(list.len()) {
                let _ = writeln!(o, "  …（报告仅列出前 {} 个）", list.len());
            }
        }
    }

    let _ = writeln!(o, "{LINE}");
    let _ = writeln!(o, "  {}", crate::core::types::copyright_line());
    o
}

/// `scope = None` 生成全量报告；`Some(module)` 生成单模块报告。
pub fn render(scope: Option<Module>, opts: &ExportOptions, r: &Results) -> String {
    let now = timefmt::local_now();
    let mut o = String::with_capacity(16 * 1024);

    let _ = writeln!(o, "{LINE}");
    let _ = writeln!(
        o,
        "  {} · {}    v{}",
        APP_NAME,
        APP_TAGLINE,
        APP_VERSION
    );
    let _ = writeln!(o, "{LINE}");
    let _ = writeln!(
        o,
        "  报告范围 : {}",
        scope.map(|m| m.title()).unwrap_or("全部结果")
    );
    let _ = writeln!(
        o,
        "  生成时间 : {} {}",
        now.datetime(),
        now.weekday_cn()
    );
    let _ = writeln!(o, "  运行主机 : {} ({})", opts.hostname, opts.os);
    let _ = writeln!(o, "  本机地址 : {}", opts.local_ip);
    let _ = writeln!(o, "  默认网关 : {}", opts.gateway);
    let _ = writeln!(o, "  运行权限 : {}", opts.privilege);
    let _ = writeln!(o, "{THIN}");

    let mut expr = opts.target_expr.replace(['\n', '\r'], " ").trim().to_string();
    if expr.len() > 220 {
        expr.truncate(220);
        expr.push_str(" ...");
    }
    let _ = writeln!(o, "  扫描目标 : {}", if expr.is_empty() { "(未指定)" } else { &expr });
    let _ = writeln!(
        o,
        "  目标规模 : {} 个主机{}",
        opts.target_count,
        if opts.target_truncated { "（已按上限截断）" } else { "" }
    );
    if !opts.port_desc.is_empty() {
        let _ = writeln!(o, "  端口策略 : {}", opts.port_desc);
    }
    let _ = writeln!(o, "  并发线程 : {}", opts.concurrency);
    let _ = writeln!(o, "  任务耗时 : {:.2} 秒", opts.elapsed_ms as f64 / 1000.0);
    let _ = writeln!(o, "{LINE}");

    let want = |m: Module| scope.is_none() || scope == Some(m);

    // ── Ping ──
    if want(Module::Ping) && !r.ping.is_empty() {
        section(&mut o, "一", "Ping 存活探测");
        ping_table(&mut o, &r.ping);
    }

    // ── MAC ──
    if want(Module::Mac) && !r.mac.is_empty() {
        section(&mut o, "二", "MAC 地址发现（ARP）");
        mac_table(&mut o, &r.mac);
    }

    // ── 端口 ──
    if want(Module::Port) && !r.ports.is_empty() {
        section(&mut o, "三", "端口扫描结果");
        port_table(&mut o, &r.ports);
    }

    // ── 共享 ──
    if want(Module::Share) && !r.shares.is_empty() {
        section(&mut o, "四", "共享发现（NetBIOS / SMB）");
        share_table(&mut o, &r.shares);
    }

    // ── 服务 ──
    if want(Module::Service) && !r.services.is_empty() {
        section(&mut o, "五", "服务发现与指纹");
        service_table(&mut o, &r.services);
    }

    // ── 资产台账 ──
    if scope.is_none() && !r.hosts.is_empty() {
        section(&mut o, "六", "主机资产台账（横向汇总）");
        host_table(&mut o, &r.hosts);
    }

    // ── 统计 ──
    let mut stats = Stats::default();
    stats.recompute(r);
    section(&mut o, "七", "统计摘要");
    let _ = writeln!(o, "  Ping 探测      : {} 个主机，存活 {} 个（{:.1}%）", stats.ping_total, stats.ping_alive, stats.alive_ratio() * 100.0);
    let _ = writeln!(o, "  MAC 解析成功   : {} 条", stats.mac_found);
    let _ = writeln!(o, "  端口扫描       : 探测 {} 次，开放 {} 个", stats.ports_scanned, stats.ports_open);
    let _ = writeln!(o, "  共享/主机发现  : {} 台", stats.shares_found);
    let _ = writeln!(o, "  服务识别       : {} 项", stats.services_found);
    let _ = writeln!(o);

    // ── 日志 ──
    if opts.include_logs && !r.logs.is_empty() {
        section(&mut o, "八", "运行日志");
        for l in r.logs.iter().take(600) {
            let tag = match l.level {
                LogLevel::Info => "INFO",
                LogLevel::Ok => " OK ",
                LogLevel::Warn => "WARN",
                LogLevel::Err => "FAIL",
            };
            let _ = writeln!(o, "  [{}] {} {:<8} {}", l.time, tag, l.scope, l.msg);
        }
        if r.logs.len() > 600 {
            let _ = writeln!(o, "  ... 日志过长，已省略 {} 条", r.logs.len() - 600);
        }
        let _ = writeln!(o);
    }

    let _ = writeln!(o, "{LINE}");
    let _ = writeln!(o, "  {}", copyright_line());
    let _ = writeln!(
        o,
        "  由 {} v{} 生成 · 报告结束",
        APP_NAME, APP_VERSION
    );
    let _ = writeln!(o, "{LINE}");
    o
}

/// 长 Ping 监测报告。数据形状与 `Results` 不同（每目标一条**时间序列**），
/// 因此单独渲染，不复用 `render`。GUI 上的折线图在此以**文本波形**呈现 ——
/// 每个采样点一个字符，`×` 表示丢包，保证纯文本报告也能看出时延形态。
pub fn render_monitor(opts: &ExportOptions, m: &MonitorState) -> String {
    let now = timefmt::local_now();
    let mut o = String::with_capacity(16 * 1024);

    let _ = writeln!(o, "{LINE}");
    let _ = writeln!(o, "  {} · {}    v{}", APP_NAME, APP_TAGLINE, APP_VERSION);
    let _ = writeln!(o, "{LINE}");
    let _ = writeln!(o, "  报告范围 : {}", Module::Monitor.title());
    let _ = writeln!(o, "  生成时间 : {} {}", now.datetime(), now.weekday_cn());
    let _ = writeln!(o, "  运行主机 : {} ({})", opts.hostname, opts.os);
    let _ = writeln!(o, "  本机地址 : {}", opts.local_ip);
    let _ = writeln!(o, "  默认网关 : {}", opts.gateway);
    let _ = writeln!(o, "  运行权限 : {}", opts.privilege);
    let _ = writeln!(o, "{THIN}");
    let _ = writeln!(o, "  监测目标 : {} 个（同时监测上限 {} 个）", m.len(), m.limit());
    let _ = writeln!(o, "  采样周期 : {} ms", m.interval_ms);
    let _ = writeln!(o, "  单次超时 : {} ms", m.timeout_ms);
    let _ = writeln!(o, "  载荷长度 : {} 字节", m.payload);
    let _ = writeln!(o, "  TCP 兜底 : {}", if m.tcp_fallback { "启用" } else { "关闭" });
    let _ = writeln!(o, "  样本窗口 : 每目标保留最近 {} 个样本", SAMPLE_CAP);
    let _ = writeln!(o, "{LINE}");

    if m.series.is_empty() {
        let _ = writeln!(o, "  （无监测目标，未产生任何采样数据）");
        let _ = writeln!(o, "{LINE}");
        let _ = writeln!(o, "  {}", copyright_line());
        let _ = writeln!(o, "  由 {} v{} 生成 · 报告结束", APP_NAME, APP_VERSION);
        let _ = writeln!(o, "{LINE}");
        return o;
    }

    // ── 一、目标统计 ──
    section(&mut o, "一", "目标统计");
    let iw = ip_col_width(m.series.iter().map(|s| &s.ip));
    let cols = [
        ("序号", 5, true),
        ("IP 地址", iw, false),
        ("展示名", 22, false),
        ("发送", 6, true),
        ("接收", 6, true),
        ("丢包率", 8, true),
        ("平均(ms)", 10, true),
        ("最小(ms)", 10, true),
        ("最大(ms)", 10, true),
        ("抖动(ms)", 10, true),
        ("最长连丢", 10, true),
        ("最近(ms)", 10, true),
        ("TTL", 5, true),
    ];
    header(&mut o, &cols);
    for (i, s) in m.series.iter().enumerate() {
        row(&mut o, &[
            ((i + 1).to_string(), 5, true),
            (s.ip.to_string(), iw, false),
            (s.label.clone(), 22, false),
            (s.sent.to_string(), 6, true),
            (s.recv.to_string(), 6, true),
            (format!("{:.1}%", s.loss_percent()), 8, true),
            (s.avg_ms().map(|v| format!("{v:.1}")).unwrap_or_else(|| "-".into()), 10, true),
            (if s.recv == 0 { "-".to_string() } else { format!("{:.1}", s.min_ms) }, 10, true),
            (if s.recv == 0 { "-".to_string() } else { format!("{:.1}", s.max_ms) }, 10, true),
            (if s.recv == 0 { "-".to_string() } else { format!("{:.1}", s.jitter_ms) }, 10, true),
            (s.max_loss_streak.to_string(), 10, true),
            (s.last_ms.map(|v| format!("{v:.1}")).unwrap_or_else(|| "丢失".into()), 10, true),
            (s.last_ttl.map(|t| t.to_string()).unwrap_or_else(|| "-".into()), 5, true),
        ]);
    }
    let _ = writeln!(o);

    // ── 二、时延波形 ──
    section(&mut o, "二", "时延波形（文本缩略图）");
    let _ = writeln!(o, "  图例：▁▂▃▄▅▆▇█ 按时延由低到高；× 表示该区间完全无响应（整段丢包）；右侧为最新样本");
    let _ = writeln!(o);
    // 统一纵轴刻度，使各目标的波形**可横向比较**。
    let scale = m
        .series
        .iter()
        .map(|s| if s.recv == 0 { 0.0 } else { s.max_ms })
        .fold(0.0f32, f32::max)
        .max(1.0);
    let wave_w = 64usize;
    for (i, s) in m.series.iter().enumerate() {
        let wave = sparkline(s.samples(), wave_w, scale);
        let _ = writeln!(o, "  [{:>2}] {:<iw$} {}", i + 1, s.ip.to_string(), wave);
    }
    if scale > 1.0 {
        let _ = writeln!(o, "  （纵轴刻度统一取 {} ms，故波形高度可在目标之间横向比较）", fmt_trim(scale));
    }
    let _ = writeln!(o);

    // ── 三、汇总 ──
    let t = m.totals();
    section(&mut o, "三", "汇总");
    let _ = writeln!(o, "  监测目标   : {} 个", t.hosts);
    let _ = writeln!(o, "  探测总次数 : {} 次", t.sent);
    let _ = writeln!(o, "  成功响应   : {} 次", t.recv);
    let _ = writeln!(o, "  总体丢包率 : {:.1}%", t.loss_percent);
    let _ = writeln!(o, "  时延均值   : {:.1} ms", t.avg_ms);
    let _ = writeln!(o, "  时延范围   : {} ~ {} ms", fmt_trim(t.min_ms), fmt_trim(t.max_ms));
    if let Some(ip) = t.worst_loss_ip {
        let worst = m.get(ip).map(|s| s.loss_percent()).unwrap_or(0.0);
        let _ = writeln!(o, "  丢包最严重 : {}（{:.1}%）", ip, worst);
    }
    let _ = writeln!(o);

    let _ = writeln!(o, "{LINE}");
    let _ = writeln!(o, "  {}", copyright_line());
    let _ = writeln!(o, "  由 {} v{} 生成 · 报告结束", APP_NAME, APP_VERSION);
    let _ = writeln!(o, "{LINE}");
    o
}

/// 数值裁剪：整数值不显示小数位，其余保留一位。
fn fmt_trim(v: f32) -> String {
    if (v - v.round()).abs() < 0.05 {
        format!("{}", v.round() as i64)
    } else {
        format!("{v:.1}")
    }
}

/// 把采样序列压成固定宽度的文本波形。
///
/// 降采样用**分桶取峰值**而非取平均：时延曲线上的尖刺（瞬时拥塞）才是
/// 运维要看的信息，取平均会把尖刺抹平。仅当整桶样本全部无响应时才打 `×`。
fn sparkline(samples: &[Option<f32>], width: usize, scale: f32) -> String {
    const LEVELS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let n = samples.len();
    if n == 0 || width == 0 {
        return "(暂无样本)".to_string();
    }
    let scale = if scale.is_finite() && scale > 0.0 { scale } else { 1.0 };
    let mut out = String::with_capacity(width);
    for i in 0..width {
        let lo = i * n / width;
        let hi = ((i + 1) * n / width).max(lo + 1).min(n);
        let mut peak = 0.0f32;
        let mut seen = false;
        for s in &samples[lo..hi] {
            if let Some(v) = s {
                seen = true;
                if *v > peak {
                    peak = *v;
                }
            }
        }
        if seen {
            let lv = ((peak / scale) * 7.0).round().clamp(0.0, 7.0) as usize;
            out.push(LEVELS[lv]);
        } else {
            out.push('×');
        }
    }
    out
}

fn section(o: &mut String, no: &str, title: &str) {
    let _ = writeln!(o, "{THIN}");
    let _ = writeln!(o, "  [{no}] {title}");
    let _ = writeln!(o, "{THIN}");
}

fn header(o: &mut String, cols: &[(&str, usize, bool)]) {
    let mut line = String::new();
    line.push_str("  ");
    for (name, w, right) in cols {
        line.push_str(&if *right { pad_right(name, *w) } else { pad(name, *w) });
        line.push(' ');
    }
    let _ = writeln!(o, "{}", line.trim_end());
    let mut sep = String::from("  ");
    for (_, w, _) in cols {
        sep.push_str(&"-".repeat(*w));
        sep.push(' ');
    }
    let _ = writeln!(o, "{}", sep.trim_end());
}

fn row(o: &mut String, cells: &[(String, usize, bool)]) {
    let mut line = String::new();
    line.push_str("  ");
    for (v, w, right) in cells {
        line.push_str(&if *right { pad_right(v, *w) } else { pad(v, *w) });
        line.push(' ');
    }
    let _ = writeln!(o, "{}", line.trim_end());
}

// ───────────────────────────── 各表 ─────────────────────────────

fn ping_table(o: &mut String, rows: &[PingResult]) {
    let iw = ip_col_width(rows.iter().map(|r| &r.ip));
    let cols = [("序号", 5, true), ("IP 地址", iw, false), ("主机名", 24, false), ("状态", 8, false), ("时延(ms)", 10, true), ("丢包", 6, true), ("TTL", 5, true), ("方式", 12, false)];
    header(o, &cols);
    for (i, p) in rows.iter().enumerate() {
        row(o, &[
            ((i + 1).to_string(), 5, true),
            (p.ip.to_string(), iw, false),
            (p.hostname.clone().unwrap_or_else(|| "-".into()), 24, false),
            (p.status.label().to_string(), 8, false),
            (p.rtt_ms.map(|v| format!("{v:.1}")).unwrap_or_else(|| "-".into()), 10, true),
            (format!("{:.0}%", p.loss_percent()), 6, true),
            (p.ttl.map(|t| t.to_string()).unwrap_or_else(|| "-".into()), 5, true),
            (p.method.to_string(), 12, false),
        ]);
    }
    let _ = writeln!(o);
}

fn mac_table(o: &mut String, rows: &[MacEntry]) {
    let iw = ip_col_width(rows.iter().map(|r| &r.ip));
    let cols = [("序号", 5, true), ("IP 地址", iw, false), ("MAC 地址", 19, false), ("厂商", 26, false), ("类型", 7, false), ("接口", 14, false), ("来源", 14, false)];
    header(o, &cols);
    for (i, m) in rows.iter().enumerate() {
        row(o, &[
            ((i + 1).to_string(), 5, true),
            (m.ip.to_string(), iw, false),
            (m.mac.clone().unwrap_or_else(|| "-".into()), 19, false),
            (m.vendor.clone().unwrap_or_else(|| "-".into()), 26, false),
            (m.kind.label().to_string(), 7, false),
            (m.iface.clone().unwrap_or_else(|| "-".into()), 14, false),
            (m.source.to_string(), 14, false),
        ]);
    }
    let _ = writeln!(o);
}

fn port_table(o: &mut String, rows: &[PortResult]) {
    let iw = ip_col_width(rows.iter().map(|r| &r.ip));
    let cols = [("序号", 5, true), ("IP 地址", iw, false), ("端口", 7, true), ("服务", 16, false), ("状态", 8, false), ("时延(ms)", 10, true)];
    header(o, &cols);
    let mut rows: Vec<&PortResult> = rows.iter().collect();
    rows.sort_by_key(|r| (r.ip, r.port));
    for (i, p) in rows.iter().enumerate() {
        row(o, &[
            ((i + 1).to_string(), 5, true),
            (p.ip.to_string(), iw, false),
            (p.port.to_string(), 7, true),
            (crate::scan::service::port_name(p.port).to_string(), 16, false),
            (p.state.label().to_string(), 8, false),
            (p.latency_ms.map(|v| format!("{v:.1}")).unwrap_or_else(|| "-".into()), 10, true),
        ]);
    }
    let _ = writeln!(o);
}

fn share_table(o: &mut String, rows: &[ShareInfo]) {
    for (i, s) in rows.iter().enumerate() {
        let _ = writeln!(o, "  [{:02}] {}", i + 1, s.ip);
        let _ = writeln!(o, "       NetBIOS 名称 : {}", s.netbios.clone().unwrap_or_else(|| "(无响应)".into()));
        let _ = writeln!(o, "       工作组 / 域  : {}", s.workgroup.clone().unwrap_or_else(|| "-".into()));
        if let Some(m) = &s.netbios_mac {
            let _ = writeln!(o, "       NetBIOS MAC  : {m}");
        }
        match &s.smb {
            Some(smb) => {
                let _ = writeln!(o, "       SMB 端口     : {}", fmt_ports(&smb.ports));
                let _ = writeln!(o, "       SMB 方言     : {}", if smb.dialects.is_empty() { "-".to_string() } else { smb.dialects.join(", ") });
                let _ = writeln!(o, "       强制签名     : {}", match smb.signing { Some(true) => "是", Some(false) => "否", None => "-" });
                if let Some(g) = &smb.server_guid {
                    let _ = writeln!(o, "       服务端 GUID  : {g}");
                }
            }
            None => {
                let _ = writeln!(o, "       SMB          : 未检测到 SMB 服务");
            }
        }
        if s.shares.is_empty() {
            let _ = writeln!(o, "       共享列表     : (未能枚举，需凭据或已禁用匿名枚举)");
        } else {
            let _ = writeln!(o, "       共享列表     : {} 项", s.shares.len());
            for sh in &s.shares {
                let _ = writeln!(o, "         - {:<16} {:<10} {}", sh.name, sh.kind, sh.remark);
            }
        }
        if let Some(raw) = &s.enum_output {
            let _ = writeln!(o, "       枚举原始输出 :");
            for l in raw.lines().take(40) {
                if !l.trim().is_empty() {
                    let _ = writeln!(o, "         | {}", l.trim_end());
                }
            }
        }
        for n in &s.notes {
            let _ = writeln!(o, "       备注         : {n}");
        }
        let _ = writeln!(o);
    }
}

fn fmt_ports(p: &[u16]) -> String {
    p.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", ")
}

fn service_table(o: &mut String, rows: &[ServiceInfo]) {
    let iw = ip_col_width(rows.iter().map(|r| &r.ip));
    let cols = [("序号", 5, true), ("IP 地址", iw, false), ("端口", 7, true), ("协议", 6, false), ("服务", 14, false), ("产品", 22, false), ("版本", 18, false)];
    header(o, &cols);
    let mut rows: Vec<&ServiceInfo> = rows.iter().collect();
    rows.sort_by_key(|r| (r.ip, r.port));
    for (i, s) in rows.iter().enumerate() {
        row(o, &[
            ((i + 1).to_string(), 5, true),
            (s.ip.to_string(), iw, false),
            (s.port.to_string(), 7, true),
            (s.protocol.label().to_string(), 6, false),
            (s.name.clone(), 14, false),
            (s.product.clone().unwrap_or_else(|| "-".into()), 22, false),
            (s.version.clone().unwrap_or_else(|| "-".into()), 18, false),
        ]);
        if let Some(b) = &s.banner {
            let _ = writeln!(o, "         banner : {}", fit(b, 150));
        }
        if !s.detail.is_empty() {
            let d: Vec<String> = s.detail.iter().map(|(k, v)| format!("{k}={v}")).collect();
            let _ = writeln!(o, "         附加   : {}", d.join("  "));
        }
    }
    let _ = writeln!(o);
}

fn host_table(o: &mut String, rows: &[HostRecord]) {
    let iw = ip_col_width(rows.iter().map(|r| &r.ip));
    let cols = [("IP 地址", iw, false), ("主机名", 20, false), ("存活", 6, false), ("时延", 8, true), ("MAC 地址", 19, false), ("厂商", 20, false), ("开放端口", 30, false), ("NetBIOS", 18, false)];
    header(o, &cols);
    let mut rows: Vec<&HostRecord> = rows.iter().collect();
    rows.sort_by_key(|r| r.ip);
    for h in rows {
        let ports = if h.open_ports.is_empty() {
            "-".to_string()
        } else {
            h.open_ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",")
        };
        row(o, &[
            (h.ip.to_string(), iw, false),
            (h.hostname.clone().unwrap_or_else(|| "-".into()), 20, false),
            (match h.alive { Some(true) => "是".into(), Some(false) => "否".into(), None => "-".into() }, 6, false),
            (h.rtt_ms.map(|v| format!("{v:.1}")).unwrap_or_else(|| "-".into()), 8, true),
            (h.mac.clone().unwrap_or_else(|| "-".into()), 19, false),
            (h.vendor.clone().unwrap_or_else(|| "-".into()), 20, false),
            (ports, 30, false),
            (h.netbios.clone().unwrap_or_else(|| "-".into()), 18, false),
        ]);
    }
    let _ = writeln!(o);
}

// ───────────────────────────── 写盘 ─────────────────────────────

pub fn default_dir(configured: &str) -> PathBuf {
    if !configured.trim().is_empty() {
        return PathBuf::from(configured.trim());
    }
    let dir = crate::sys::exe_dir().join("NetBox-Reports");
    if std::fs::create_dir_all(&dir).is_ok() {
        dir
    } else {
        std::env::temp_dir()
    }
}

pub fn default_path(configured_dir: &str, module: Option<Module>) -> PathBuf {
    let tag = match module {
        Some(m) => m.code().to_ascii_lowercase(),
        None => "all".to_string(),
    };
    default_dir(configured_dir).join(format!("netbox_{}_{}.txt", tag, timefmt::file_stamp()))
}

/// 写入报告。`bom = true` 时前置 UTF-8 BOM，保证记事本正确识别中文编码。
pub fn write_file(path: &str, text: &str, bom: bool) -> std::io::Result<usize> {
    let p = Path::new(path);
    if let Some(parent) = p.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut f = std::fs::File::create(p)?;
    if bom {
        f.write_all(&[0xEF, 0xBB, 0xBF])?;
    }
    f.write_all(text.as_bytes())?;
    f.flush()?;
    Ok(text.len())
}

/// 生成“本次会话导出摘要”的单行文本，用于 UI 反馈。
pub fn summary_line(path: &str, bytes: usize) -> String {
    format!("已导出 {path}（{} 字节）", bytes)
}

// ───────────────────────────── 单元测试 ─────────────────────────────
//
// 导出是本项目唯一的「离线可验证」输出面 —— GUI 需肉眼确认，但报告可以
// 断言。因此把长 Ping 报告的排版契约固化在这里，防止后续改表头时静默破坏。

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::addr::NetAddr;
    use crate::core::monitor::MonitorState;
    use std::net::Ipv4Addr;

    /// 报告页眉需要的最小选项集。
    fn opts_for_test() -> ExportOptions {
        ExportOptions {
            hostname: "test-host".to_string(),
            local_ip: "192.168.1.10".to_string(),
            gateway: "192.168.1.1".to_string(),
            os: "TestOS x86_64".to_string(),
            privilege: "root".to_string(),
            target_expr: String::new(),
            target_count: 0,
            target_truncated: false,
            port_desc: String::new(),
            concurrency: 8,
            elapsed_ms: 0,
            include_logs: false,
        }
    }

    /// 远程会话报告必须同时带出**终端内容**与**诊断线索** ——
    /// 只留一句"连接成功"的导出没有留存价值。
    #[test]
    fn session_report_carries_terminal_and_notes() {
        let mut r = crate::core::remote::RemoteState::new();
        r.kind = crate::core::session::SessionKind::Ssh;
        r.host = "10.0.0.1".to_string();
        r.user = "root".to_string();
        r.push_note("认证成功（方式 password）");
        r.term.feed("hello\r\nworld".as_bytes());

        let text = render_session(&opts_for_test(), &r);
        assert!(text.contains("远程会话"), "缺少报告范围");
        assert!(text.contains("10.0.0.1:22"), "缺少目标标识");
        assert!(text.contains("认证成功"), "缺少诊断线索");
        assert!(text.contains("hello") && text.contains("world"), "缺少终端输出");
        assert!(text.contains(COMPANY), "缺少版权页脚");
    }

    #[test]
    fn subnet_report_contains_key_fields_and_split() {
        let text = render_subnet(&opts_for_test(), "192.168.1.10/24", "26");
        assert!(text.contains("子网计算器"));
        assert!(text.contains("255.255.255.0"), "缺少掩码");
        assert!(text.contains("192.168.1.0"), "缺少网络号");
        assert!(text.contains("254"), "缺少可用地址数");
        // 划分到 /26 的第四个网段应当出现
        assert!(text.contains("192.168.1.192"), "缺少划分子网表");
        assert!(text.contains(COMPANY));
    }

    #[test]
    fn subnet_report_reports_parse_failure_without_panicking() {
        let text = render_subnet(&opts_for_test(), "not-an-ip", "");
        assert!(text.contains("解析失败"), "非法输入应给出明确原因");
        assert!(text.contains(COMPANY), "失败路径同样要有页脚");
    }

    #[test]
    fn session_report_handles_empty_session() {
        let r = crate::core::remote::RemoteState::new();
        let text = render_session(&opts_for_test(), &r);
        assert!(text.contains("（无诊断记录）"));
        assert!(text.contains("（无终端输出）"));
    }

    /// 测试用：IPv4 字面量 → 目标地址值。
    ///
    /// 地址模型统一为 `NetAddr` 之后，`Ipv4Addr` 不再能直接交给
    /// `MonitorState::add` / `LatencySeries::new`（无隐式转换）。
    fn n4(a: u8, b: u8, c: u8, d: u8) -> NetAddr {
        NetAddr::v4(Ipv4Addr::new(a, b, c, d))
    }

    fn gw() -> NetAddr {
        n4(192, 168, 1, 1)
    }

    /// 双栈报告的排版契约：「IP 地址」列宽必须等于**实际最长地址**的字符数，
    /// 且纯 IPv4 时严格保持在历史的 16 列。
    ///
    /// 这条契约值得单测，因为违反它的后果是「静默丢信息」：列宽不足时
    /// [`fit`] 会把 IPv6 截成 `2001:db8:85a~` 并正常返回，日志里毫无痕迹。
    #[test]
    fn ip_col_width_adapts_to_family() {
        assert_eq!(ip_col_width(std::iter::empty::<&NetAddr>()), 16, "无数据时取下限");
        let v4 = [n4(192, 168, 1, 1)];
        assert_eq!(ip_col_width(v4.iter()), 16, "纯 IPv4 报告列宽必须与改动前一致");

        let v6: [NetAddr; 1] = ["2001:db8:85a3:1234:5678:8a2e:370:7334".parse().unwrap()];
        let longest = v6[0].to_string().chars().count();
        assert!(longest > 16, "样本须长于 IPv4 上限，否则测不出差异");
        assert_eq!(ip_col_width(v6.iter()), longest, "IPv6 须按实际长度放宽");
    }

    /// 端到端：IPv6 目标的地址必须在报告里完整出现，一个字符都不能少。
    #[test]
    fn report_shows_full_ipv6_address() {
        let mut m = MonitorState::default();
        let v6: NetAddr = "2001:db8:85a3:1234:5678:8a2e:370:7334".parse().unwrap();
        m.add(v6, "V6 节点".into()).unwrap();
        let text = render_monitor(&ExportOptions::default(), &m);
        assert!(
            text.contains("2001:db8:85a3:1234:5678:8a2e:370:7334"),
            "IPv6 地址被截断，报告失去可用性"
        );
        // 表头分隔线的长度就是 IP 列宽 —— 直接断言它按最长地址放宽了。
        //
        // 反面教材：这里**不能**笼统断言「全文不得出现 `~`」。汇总行的
        // 「时延范围 : 0 ~ 0 ms」用 `~` 作区间分隔符，与 `fit()` 的截断标记
        // 恰好同形 —— 那样写会把正常输出判成缺陷（本测试第一版就是这么错的）。
        let w = ip_col_width([v6].iter());
        assert!(w > 16, "样本须长于 IPv4 上限，否则测不出效果");
        assert!(
            text.contains(&"-".repeat(w)),
            "IP 列宽未按最长地址放宽到 {w}，地址会被截断"
        );
        // 行内的地址后紧跟列分隔空格：这是「完整显示」而非「截断」的判据。
        assert!(
            text.contains("2001:db8:85a3:1234:5678:8a2e:370:7334 "),
            "表格行中的 IPv6 地址被截断"
        );
    }

    #[test]
    fn sparkline_full_loss_bucket_is_all_cross() {
        let s = vec![None, None, None, None];
        let expected: String = std::iter::repeat('\u{00D7}').take(4).collect();
        assert_eq!(sparkline(&s, 4, 100.0), expected);
    }

    #[test]
    fn sparkline_maps_peak_to_levels() {
        // 用码点断言而非字面量：方块字符在非 UTF-8 控制台下会显示为乱码，
        // 码点断言能让失败信息始终保持可读。
        let s = vec![Some(0.0), Some(100.0), Some(50.0)];
        let ch: Vec<char> = sparkline(&s, 3, 100.0).chars().collect();
        assert_eq!(ch.len(), 3);
        assert_eq!(ch[0], '\u{2581}'); // 0ms → 最低档 ▁
        assert_eq!(ch[1], '\u{2588}'); // 满量程 → 最高档 █
        // 50/100 落在 3.5 档：Rust 的 round 远离零取整 → 第 4 档 ▅
        assert_eq!(ch[2], '\u{2585}');
    }

    #[test]
    fn sparkline_downsampling_is_peak_preserving() {
        // 240 个样本压到 4 列，最后一列含一个尖刺，必须被保留而非被平均抹平。
        let mut s: Vec<Option<f32>> = vec![Some(1.0); 240];
        s[239] = Some(500.0);
        let w = sparkline(&s, 4, 500.0);
        let ch: Vec<char> = w.chars().collect();
        assert_eq!(ch.len(), 4);
        assert_eq!(ch[3], '\u{2588}');
    }

    #[test]
    fn sparkline_empty_is_placeholder() {
        assert_eq!(sparkline(&[], 8, 10.0), "(暂无样本)");
    }

    #[test]
    fn monitor_report_carries_targets_stats_and_footer() {
        let mut m = MonitorState::default();
        m.add(gw(), "网关".into()).unwrap();
        m.add(n4(8, 8, 8, 8), "公共DNS".into()).unwrap();
        {
            let a = m.get_mut(gw()).unwrap();
            a.push(Some(1.0), Some(64));
            a.push(Some(2.0), Some(64));
            a.push(Some(3.0), Some(64));
            a.push(None, None); // 第 4 轮丢包
        }
        let text = render_monitor(&ExportOptions::default(), &m);

        assert!(text.contains(Module::Monitor.title()), "缺少报告范围");
        assert!(text.contains("192.168.1.1") && text.contains("8.8.8.8"), "缺少目标地址");
        assert!(text.contains("网关") && text.contains("公共DNS"), "缺少目标展示名");
        assert!(text.contains("[一] 目标统计"), "缺少目标统计章节");
        assert!(text.contains("[二] 时延波形（文本缩略图）"), "缺少波形章节");
        assert!(text.contains("[三] 汇总"), "缺少汇总章节");
        assert!(text.contains("25.0%"), "192.168.1.1 应为 4 发 3 收 = 25.0% 丢包");
        assert!(text.contains("2.0 ms"), "均值应为 (1+2+3)/3 = 2.0 ms");
        assert!(text.contains("Copyright (C)"), "页脚缺少版权声明（MIT 归属要求）");
        assert!(text.contains("佛山市燊霖数智科技有限公司"), "页脚缺少公司名");
        assert!(text.contains("报告结束"), "页脚缺少结束标记");
    }

    #[test]
    fn monitor_report_without_targets_still_renders() {
        let m = MonitorState::default();
        let text = render_monitor(&ExportOptions::default(), &m);
        assert!(text.contains("无监测目标"));
        assert!(text.contains("Copyright (C)"));
    }

    #[test]
    fn scan_report_carries_copyright() {
        let text = render(None, &ExportOptions::default(), &Results::default());
        assert!(text.contains("Copyright (C)"));
        assert!(text.contains("MIT License"));
    }

    #[test]
    fn monitor_limit_is_clamped_and_truncates() {
        let mut m = MonitorState::default();
        m.set_limit(2);
        assert_eq!(m.limit(), 2);
        for i in 1..=5u8 {
            let _ = m.add(n4(10, 0, 0, i), format!("h{i}"));
        }
        assert_eq!(m.len(), 2, "超出上限的目标不得入列");
        assert!(m.add(n4(10, 0, 1, 1), "x".into()).is_err(), "满额应报错");

        // 上限收紧时必须立刻裁剪，否则会与「同时监测上限」的语义不符
        m.set_limit(1);
        assert_eq!(m.len(), 1);
        // 上限被钳制在硬天花板以内
        m.set_limit(usize::MAX);
        assert_eq!(m.limit(), crate::core::monitor::HOST_CEIL);
    }

    #[test]
    fn monitor_rejects_non_unicast_targets() {
        let mut m = MonitorState::default();
        assert!(m.add(NetAddr::v4(Ipv4Addr::UNSPECIFIED), "x".into()).is_err());
        assert!(m.add(NetAddr::v4(Ipv4Addr::BROADCAST), "x".into()).is_err());
        assert!(m.add(n4(224, 0, 0, 1), "x".into()).is_err());
        assert!(m.add(gw(), "x".into()).is_ok());
        // 重复加入只报重复，不占用额外额度
        assert!(m.add(gw(), "x".into()).is_err());
        assert_eq!(m.len(), 1);
    }

    #[test]
    fn series_statistics_track_loss_and_jitter() {
        let mut s = crate::core::monitor::LatencySeries::new(gw(), "gw".into());
        s.push(Some(10.0), Some(64));
        s.push(Some(20.0), Some(64));
        s.push(None, None);
        s.push(None, None);
        s.push(Some(30.0), Some(64));
        assert_eq!(s.sent, 5);
        assert_eq!(s.recv, 3);
        assert!((s.loss_percent() - 40.0).abs() < 0.01);
        assert!((s.avg_ms().unwrap() - 20.0).abs() < 0.01);
        assert_eq!(s.max_loss_streak, 2);
        assert!((s.jitter_ms - 10.0).abs() < 0.01, "抖动取与上一有效样本之差的绝对值");
        assert!(!s.last_lost());
        assert_eq!(s.samples().len(), 5);
        s.reset();
        assert_eq!(s.sent, 0);
        assert!(s.samples().is_empty());
    }

    /// 样例报告生成器 —— 不参与常规测试，按需手动运行以人工核对排版：
    /// `cargo test --release -- --ignored`
    #[test]
    #[ignore = "样例生成器，按需手动运行"]
    fn dump_sample_monitor_report() {
        let mut m = MonitorState::default();
        m.set_limit(8);
        m.add(n4(192, 168, 1, 1), "核心网关".into()).unwrap();
        m.add(n4(192, 168, 1, 254), "出口路由器".into()).unwrap();
        m.add(n4(8, 8, 8, 8), "公共 DNS".into()).unwrap();
        m.add(n4(114, 114, 114, 114), "备用 DNS".into()).unwrap();
        // 再混入一条 IPv6 目标：一次校验两件事 ——
        // ① IP 列宽是否按最长地址放宽；② 双栈同表混排是否仍然对齐。
        let v6: NetAddr = "2001:db8:85a3:1234:5678:8a2e:370:7334".parse().unwrap();
        m.add(v6, "IPv6 节点".into()).unwrap();
        m.interval_ms = 1000;

        // 四种典型形态各造一条曲线，确保排版在「平稳 / 抖动 / 丢包 / 尖刺」下都被检验
        let gw = n4(192, 168, 1, 1);
        let rt = n4(192, 168, 1, 254);
        let dns = n4(8, 8, 8, 8);
        let dns2 = n4(114, 114, 114, 114);
        for i in 0..180usize {
            let x = i as f32;
            // 网关：平稳低时延
            m.get_mut(gw).unwrap().push(Some(0.6 + (x * 0.21).sin() * 0.25), Some(64));
            // 出口路由：周期抖动 + 少量丢包
            let jitter = (x * 0.55).sin() * 4.0 + (x * 1.7).cos() * 0.8;
            let lost = i % 37 == 5 || i % 53 == 11;
            m.get_mut(rt).unwrap().push(
                if lost { None } else { Some(11.0 + jitter) },
                if lost { None } else { Some(63) },
            );
            // 公共 DNS：偶发跨网尖刺
            let spike = if i == 120 || i == 121 { 88.0 } else { 0.0 };
            m.get_mut(dns).unwrap().push(Some(24.0 + (x * 0.13).sin() * 3.0 + spike), Some(55));
            // 备用 DNS：中途整段不通（模拟链路中断后恢复）
            let down = (60..78).contains(&i);
            m.get_mut(dns2).unwrap().push(
                if down { None } else { Some(31.0 + (x * 0.41).sin() * 2.0) },
                if down { None } else { Some(54) },
            );
            // IPv6 节点：稳定但时延略高 —— 让双栈混排的波形也有一行真实数据
            m.get_mut(v6).unwrap().push(Some(42.0 + (x * 0.09).sin() * 1.5), Some(58));
        }

        let opts = ExportOptions {
            hostname: "SHENLIN-OPS-01".into(),
            local_ip: "192.168.1.100".into(),
            gateway: "192.168.1.1".into(),
            os: "Windows 11 Pro (64-bit)".into(),
            privilege: "管理员".into(),
            ..Default::default()
        };
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(".workbuddy")
            .join("tmp");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("monitor_report_sample.txt");
        let text = render_monitor(&opts, &m);
        let n = write_file(path.to_str().unwrap(), &text, true).unwrap();
        println!("样例报告已生成：{}（{n} 字节）", path.display());
    }
}
