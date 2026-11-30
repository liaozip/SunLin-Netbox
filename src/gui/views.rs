//! 视图层 —— 总览 + 五大功能视图 + 设置抽屉 + 日志面板。
//!
//! 全部图形由 `draw` 层自绘，本模块只负责「数据 → 几何」的映射与排版。
//!
//! 借用策略：除 `share_view`（需写回选中项）、`log_panel` / `settings_panel`
//! （需写回过滤与配置）之外，其余视图一律只接收 `&NetBoxApp`。这样图表回调
//! 闭包内部可以自由读取结果，而不会与调用方的可变借用冲突。

use std::collections::HashMap;
use crate::core::addr::NetAddr;

use egui::{Align2, Color32, Layout, Rect, Response, Sense, Ui, pos2, vec2};

use crate::core::monitor::{
    HOST_CEIL, INTERVAL_MAX_MS, INTERVAL_MIN_MS, TIMEOUT_MAX_MS, TIMEOUT_MIN_MS, VISIBLE_CAP,
};
use crate::core::types::*;
use crate::gui::app::NetBoxApp;
use crate::gui::draw;
use crate::gui::theme;
use crate::gui::widgets::{self, Table};

/// 厂商 / 端口柱状图循环使用的配色。
const BAR_COLORS: [Color32; 6] = [
    theme::CYAN,
    theme::GREEN,
    theme::VIOLET,
    theme::AMBER,
    theme::MAGENTA,
    theme::BLUE,
];

// ───────────────────────────── 通用排版骨架 ─────────────────────────────

struct Tile {
    label: &'static str,
    value: String,
    unit: &'static str,
    hint: String,
    ratio: f32,
    accent: Color32,
}

/// 等宽磁贴行；`cols` 为每行的列数。
fn tile_row(ui: &mut Ui, tiles: &[Tile], cols: usize) {
    if tiles.is_empty() || cols == 0 {
        return;
    }
    let gap = 10.0;
    let w = ((ui.available_width() - gap * (cols - 1) as f32) / cols as f32).max(112.0);
    for chunk in tiles.chunks(cols) {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing = vec2(gap, 0.0);
            for t in chunk {
                widgets::stat_tile(
                    ui,
                    vec2(w, 88.0),
                    t.label,
                    &t.value,
                    t.unit,
                    &t.hint,
                    t.ratio,
                    t.accent,
                );
            }
        });
        ui.add_space(8.0);
    }
}

/// 图表卡片：自带标题条与四角标记，内部交给回调自由绘制。
fn chart_card(
    ui: &mut Ui,
    title: &str,
    note: Option<&str>,
    h: f32,
    f: impl FnOnce(&egui::Painter, Rect),
) {
    let w = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(vec2(w, h), Sense::hover());
    let p = ui.painter();
    draw::round_rect(p, rect, theme::R_CARD, theme::CARD, Some((1.0, theme::LINE)));
    draw::corner_marks(p, rect.shrink(4.0), theme::alpha(theme::CYAN, 85), 7.0, 1.2);

    let head_w = (rect.width() - 20.0).max(10.0);
    let head = Rect::from_min_size(rect.min + vec2(10.0, 7.0), vec2(head_w, 17.0));
    draw::accent_tick(p, pos2(head.left(), head.center().y - 6.0), theme::CYAN);
    draw::txt_mid(p, head.left() + 9.0, head.center().y, title, 13.0, theme::TEXT);
    if let Some(n) = note {
        draw::txt_right(p, head.right(), head.center().y, n, 10.5, theme::TEXT_FAINT);
    }
    draw::hairline(
        p,
        pos2(head.left() + 9.0, head.bottom()),
        pos2(head.right(), head.bottom()),
        theme::alpha(theme::LINE, 220),
    );

    let inner = Rect::from_min_max(
        pos2(rect.left() + 10.0, head.bottom() + 9.0),
        pos2(rect.right() - 10.0, rect.bottom() - 9.0),
    );
    if inner.width() > 6.0 && inner.height() > 6.0 {
        f(p, inner);
    }
}

/// 左右两栏，左侧固定宽度，右侧自动占满剩余。
fn two_col(ui: &mut Ui, left_w: f32, h: f32, l: impl FnOnce(&mut Ui), r: impl FnOnce(&mut Ui)) {
    let gap = 10.0;
    let avail = ui.available_width();
    let lw = left_w.min((avail - gap - 200.0).max(170.0));
    let rw = (avail - lw - gap).max(170.0);
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing = vec2(gap, 0.0);
        ui.allocate_ui_with_layout(vec2(lw, h), Layout::top_down(egui::Align::Min), |ui| l(ui));
        ui.allocate_ui_with_layout(vec2(rw, h), Layout::top_down(egui::Align::Min), |ui| r(ui));
    });
}

/// 图例列表：色点 + 名称 + 右侧数值。
fn legend(p: &egui::Painter, at: egui::Pos2, items: &[(Color32, &str, String)]) {
    let mut y = at.y;
    for (c, k, v) in items {
        p.circle_filled(pos2(at.x + 3.0, y), 3.0, *c);
        draw::txt_mid(p, at.x + 11.0, y, *k, 10.0, theme::TEXT_FAINT);
        draw::txt_right(p, at.x + 152.0, y, v, 10.5, theme::TEXT_DIM);
        y += 16.0;
    }
}

fn fmt_ports(p: &[u16]) -> String {
    if p.is_empty() {
        "-".to_string()
    } else {
        p.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(",")
    }
}

fn fmt_opt_f64(v: Option<f64>, digits: usize) -> String {
    match v {
        Some(x) => format!("{x:.digits$}"),
        None => "-".to_string(),
    }
}

// ───────────────────────────── 表格筛选 / 排序工具 ─────────────────────────────

/// `Option<f64>` 升序比较：无数据（`None`）一律排到末尾，而不是被当成 0。
fn fcmp(a: Option<f64>, b: Option<f64>) -> std::cmp::Ordering {
    match (a, b) {
        (Some(x), Some(y)) => x.partial_cmp(&y).unwrap_or(std::cmp::Ordering::Equal),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    }
}

/// 同 `fcmp`，用于 `Option<f32>`。
fn fcmp32(a: Option<f32>, b: Option<f32>) -> std::cmp::Ordering {
    fcmp(a.map(f64::from), b.map(f64::from))
}

/// 可选字符串升序比较：空值排在末尾。
fn scmp(a: Option<&str>, b: Option<&str>) -> std::cmp::Ordering {
    match (a, b) {
        (Some(x), Some(y)) => x.cmp(y),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    }
}

/// 把「存活与否」折算成可排序的序数：存活 < 不可达 < 超时 < 异常。
/// 直接比较 `PingStatus` 不可行（它含 `String` 载荷、未实现 `Ord`）。
fn ping_rank(s: &PingStatus) -> u8 {
    match s {
        PingStatus::Alive => 0,
        PingStatus::Unreachable => 1,
        PingStatus::Timeout => 2,
        PingStatus::Error(_) => 3,
    }
}

/// 按筛选词过滤、再按当前排序列排序，返回应当绘制的**原始下标**序列。
///
/// 筛选词为空时跳过行文本构造，避免每帧为上千行做无谓的 `format!`；
/// 排序键由各视图经 `cmp` 给出，从而保持类型安全 —— 无需把不同字段硬塞进
/// 一个松散的「排序键」枚举里再逐行匹配。
fn order(
    n: usize,
    st: &widgets::TableState,
    hay: impl Fn(usize) -> String,
    cmp: impl Fn(usize, usize, usize) -> std::cmp::Ordering,
) -> Vec<usize> {
    let needle = st.filter.trim().to_lowercase();
    let mut v: Vec<usize> = if needle.is_empty() {
        (0..n).collect()
    } else {
        (0..n)
            .filter(|&i| hay(i).to_lowercase().contains(&needle))
            .collect()
    };
    if let Some((col, desc)) = st.sort {
        v.sort_by(|&a, &b| {
            let o = cmp(a, b, col);
            if desc {
                o.reverse()
            } else {
                o
            }
        });
    }
    v
}

// ───────────────────────────── 总览 ─────────────────────────────

pub fn dashboard(app: &mut NetBoxApp, ui: &mut Ui) {
    let s = &app.stats;
    let hosts_n = app.results.hosts.len();
    let host_den = hosts_n.max(1) as f32;
    let scan_den = s.ports_scanned.max(1) as f32;

    let tiles = vec![
        Tile {
            label: "存活主机",
            value: s.ping_alive.to_string(),
            unit: "台",
            hint: format!("共探测 {} 台", s.ping_total),
            ratio: s.alive_ratio(),
            accent: theme::GREEN,
        },
        Tile {
            label: "MAC 命中",
            value: s.mac_found.to_string(),
            unit: "条",
            hint: "ARP 表 · OUI 厂商".to_string(),
            ratio: s.mac_found as f32 / host_den,
            accent: theme::CYAN,
        },
        Tile {
            label: "开放端口",
            value: s.ports_open.to_string(),
            unit: "个",
            hint: format!("探测 {} 次", s.ports_scanned),
            ratio: s.ports_open as f32 / scan_den,
            accent: theme::AMBER,
        },
        Tile {
            label: "共享主机",
            value: s.shares_found.to_string(),
            unit: "台",
            hint: "NetBIOS / SMB".to_string(),
            ratio: s.shares_found as f32 / host_den,
            accent: theme::VIOLET,
        },
        Tile {
            label: "服务指纹",
            value: s.services_found.to_string(),
            unit: "项",
            hint: "协议与版本识别".to_string(),
            ratio: s.services_found as f32 / scan_den,
            accent: theme::MAGENTA,
        },
        Tile {
            label: "资产台账",
            value: hosts_n.to_string(),
            unit: "台",
            hint: "各模块横向汇总".to_string(),
            ratio: if hosts_n > 0 { 1.0 } else { 0.0 },
            accent: theme::BLUE,
        },
    ];
    tile_row(ui, &tiles, 6);
    ui.add_space(4.0);

    // ── 雷达 + 时延曲线 ──
    let blips = app.radar_blips();
    let hist = app.rtt_hist.clone();
    let t = app.time;
    let blip_n = blips.len();
    let hist_n = hist.len();
    let loss_n = hist.iter().filter(|v| v.is_none()).count();
    let peak = hist.iter().flatten().fold(0.0f32, |m, v| m.max(*v));

    two_col(
        ui,
        400.0,
        310.0,
        |lui| {
            chart_card(lui, "网络态势雷达", Some(&format!("光点 {blip_n}")), 310.0, |p, r| {
                let c = r.center();
                let rr = (r.width().min(r.height()) / 2.0 - 8.0).max(24.0);
                draw::radar(p, c, rr, t, &blips);

                let lx = r.left() + 2.0;
                let ly = r.bottom() - 46.0;
                legend(
                    p,
                    pos2(lx, ly),
                    &[
                        (theme::GREEN, "存活", String::new()),
                        (theme::AMBER, "不可达", String::new()),
                        (theme::RED, "超时", String::new()),
                    ],
                );
                draw::txt_left(p, lx + 2.0, ly + 50.0, "距离 = 时延归一化", 9.5, theme::TEXT_FAINT);
            });
        },
        |rui| {
            chart_card(rui, "时延曲线", Some(&format!("样本 {hist_n}")), 310.0, |p, r| {
                draw::sparkline(p, r, &hist, theme::CYAN);
                draw::txt_left(
                    p,
                    r.left() + 6.0,
                    r.bottom() - 18.0,
                    format!("峰值 {peak:.1} ms"),
                    10.0,
                    theme::TEXT_FAINT,
                );
                draw::txt_left(
                    p,
                    r.left() + 6.0,
                    r.bottom() - 6.0,
                    format!("丢包样本 {loss_n}"),
                    10.0,
                    if loss_n > 0 { theme::RED } else { theme::TEXT_FAINT },
                );
            });
        },
    );
    ui.add_space(10.0);

    // ── 端口状态分布 + MAC 厂商 TOP ──
    let (mut open, mut closed, mut filtered, mut perr) = (0.0f32, 0.0f32, 0.0f32, 0.0f32);
    for p in &app.results.ports {
        match p.state {
            PortState::Open => open += 1.0,
            PortState::Closed => closed += 1.0,
            PortState::Filtered => filtered += 1.0,
            PortState::Error => perr += 1.0,
        }
    }
    let port_den = open + closed + filtered + perr;

    let mut vmap: HashMap<String, u32> = HashMap::new();
    for m in &app.results.mac {
        if let Some(v) = &m.vendor {
            *vmap.entry(v.clone()).or_insert(0) += 1;
        }
    }
    let mut vtop: Vec<(String, u32)> = vmap.into_iter().collect();
    vtop.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    vtop.truncate(7);
    let vendor_bars: Vec<(String, f32, Color32)> = vtop
        .iter()
        .enumerate()
        .map(|(i, (n, c))| {
            let label = if n.chars().count() > 9 {
                n.chars().take(8).collect::<String>() + "…"
            } else {
                n.clone()
            };
            (label, *c as f32, BAR_COLORS[i % BAR_COLORS.len()])
        })
        .collect();
    let vendor_n = vtop.len();

    two_col(
        ui,
        400.0,
        208.0,
        |lui| {
            chart_card(lui, "端口状态分布", Some(&format!("{port_den:.0} 次探测")), 208.0, |p, r| {
                if port_den <= 0.0 {
                    draw::txt_left(p, r.left() + 8.0, r.center().y - 6.0, "尚无端口数据", 11.5, theme::TEXT_FAINT);
                    return;
                }
                let segs = [
                    (open, theme::GREEN),
                    (closed, theme::TEXT_FAINT),
                    (filtered, theme::AMBER),
                    (perr, theme::RED),
                ];
                let rr = (r.width().min(r.height()) / 2.0 - 22.0).max(18.0);
                let c = pos2(r.left() + rr + 12.0, r.center().y);
                draw::ring(p, c, rr, 11.0, &segs);
                p.text(c, Align2::CENTER_CENTER, format!("{open:.0}"), theme::mono(19.0), theme::GREEN);
                draw::txt_mid(p, c.x, c.y + 17.0, "开放", 9.5, theme::TEXT_FAINT);

                legend(
                    p,
                    pos2(c.x + rr + 26.0, r.center().y - 33.0),
                    &[
                        (theme::GREEN, "开放", format!("{open:.0}")),
                        (theme::TEXT_FAINT, "关闭", format!("{closed:.0}")),
                        (theme::AMBER, "过滤", format!("{filtered:.0}")),
                        (theme::RED, "异常", format!("{perr:.0}")),
                    ],
                );
            });
        },
        |rui| {
            chart_card(rui, "网卡厂商 TOP", Some(&format!("{vendor_n} 家")), 208.0, |p, r| {
                if vendor_bars.is_empty() {
                    draw::txt_left(p, r.left() + 8.0, r.center().y - 6.0, "尚无 ARP 厂商数据", 11.5, theme::TEXT_FAINT);
                    return;
                }
                let plot = Rect::from_min_max(pos2(r.left(), r.top()), pos2(r.right(), r.bottom() - 14.0));
                let centers = draw::bars_v(p, plot, &vendor_bars);
                for (i, (name, cnt, _)) in vendor_bars.iter().enumerate() {
                    if let Some(cx) = centers.get(i) {
                        p.text(
                            pos2(cx.x, plot.bottom() + 7.0),
                            Align2::CENTER_CENTER,
                            name,
                            theme::prop(9.0),
                            theme::TEXT_FAINT,
                        );
                        draw::txt_mid(p, cx.x - 6.0, plot.top() + 6.0, format!("{cnt:.0}"), 10.0, theme::TEXT_DIM);
                    }
                }
            });
        },
    );
    ui.add_space(12.0);

    // ── 资产台账 ──
    widgets::section(ui, "主机资产台账", Some(&format!("{} 台 · 各模块横向汇总", hosts_n)));
    ui.add_space(5.0);
    if app.results.hosts.is_empty() {
        widgets::empty_state(
            ui,
            148.0,
            "尚未归并出主机台账",
            "执行任意扫描后，Ping / ARP / 端口 / SMB / 服务的结果会在这里汇总成「一台主机一行」",
        );
        return;
    }
    // 拆字段借用：`results` 只读、`table` 可写，二者互不干扰。
    let NetBoxApp { results, table, .. } = &mut *app;
    hosts_table(ui, &results.hosts, &mut table.hosts, 200);
}

/// 「IP 地址」列基准宽的换算：`hist` 是各表原本为 IPv4 调好的基准值。
///
/// 基准宽在 `Table::widths` 中是**比例**而非像素，因此只需按最长地址的字符数
/// 等比放大即可。IPv4 上限 15 字符 → 原样返回，**既有版面一字不变**；
/// 出现 IPv6（不压缩写法 39 字符，带 `%作用域` 可达 50）时随之放宽 ——
/// 否则 `cell_text` 会把地址截成 `2001:db8:85a3…`，对资产盘点工具属致命缺陷：
/// 用户以为扫到了，实际连扫到哪台机器都看不出。
fn ip_base(hist: f32, addrs: impl Iterator<Item = NetAddr>) -> f32 {
    const V4_MAX: usize = 15;
    let longest = addrs
        .map(|a| a.to_string().chars().count())
        .max()
        .unwrap_or(V4_MAX)
        .max(V4_MAX);
    hist * longest as f32 / V4_MAX as f32
}

fn hosts_table(ui: &mut Ui, rows: &[HostRecord], ts: &mut widgets::TableState, limit: usize) {
    let t = Table::new(vec![
        ("IP 地址", ip_base(112.0, rows.iter().map(|h| h.ip)), false),
        ("主机名", 146.0, false),
        ("存活", 54.0, false),
        ("时延(ms)", 66.0, true),
        ("MAC 地址", 128.0, false),
        ("厂商", 146.0, false),
        ("开放端口", 172.0, false),
        ("NetBIOS", 104.0, false),
    ]);

    // 先筛选、再排序；宽度取一次，表头与数据行共用同一套列几何。
    let hits = order(
        rows.len(),
        ts,
        |i| {
            let h = &rows[i];
            format!(
                "{} {} {} {} {}",
                h.ip,
                h.hostname.as_deref().unwrap_or(""),
                h.mac.as_deref().unwrap_or(""),
                h.vendor.as_deref().unwrap_or(""),
                fmt_ports(&h.open_ports)
            )
        },
        |a, b, col| {
            let (x, y) = (&rows[a], &rows[b]);
            match col {
                0 => x.ip.cmp(&y.ip),
                1 => scmp(x.hostname.as_deref(), y.hostname.as_deref()),
                2 => x.alive.unwrap_or(false).cmp(&y.alive.unwrap_or(false)),
                3 => fcmp(x.rtt_ms, y.rtt_ms),
                4 => scmp(x.mac.as_deref(), y.mac.as_deref()),
                5 => scmp(x.vendor.as_deref(), y.vendor.as_deref()),
                6 => x.open_ports.len().cmp(&y.open_ports.len()),
                7 => scmp(x.netbios.as_deref(), y.netbios.as_deref()),
                _ => std::cmp::Ordering::Equal,
            }
        },
    );

    let w = ui.available_width();
    widgets::filter_bar(ui, ts, hits.len(), rows.len());
    ui.add_space(4.0);
    t.header(ui, w, "hosts", ts);

    for (k, idx) in hits.iter().take(limit).enumerate() {
        let h = &rows[*idx];
        t.row(ui, w, k, 22.0, |p, c, _| {
            Table::cell_text(p, &c[0], &h.ip.to_string(), 12.0, theme::TEXT, false, true);
            Table::cell_text(p, &c[1], h.hostname.as_deref().unwrap_or("-"), 12.0, theme::TEXT_DIM, false, false);
            Table::cell_dot(
                p,
                &c[2],
                theme::state_color(h.alive),
                match h.alive {
                    Some(true) => "是",
                    Some(false) => "否",
                    None => "-",
                },
            );
            Table::cell_text(
                p,
                &c[3],
                &fmt_opt_f64(h.rtt_ms, 1),
                12.0,
                h.rtt_ms.map(theme::rtt_color).unwrap_or(theme::TEXT_FAINT),
                true,
                true,
            );
            Table::cell_text(
                p,
                &c[4],
                h.mac.as_deref().unwrap_or("-"),
                12.0,
                if h.mac.is_some() { theme::CYAN } else { theme::TEXT_FAINT },
                false,
                true,
            );
            Table::cell_text(p, &c[5], h.vendor.as_deref().unwrap_or("-"), 11.5, theme::TEXT_DIM, false, false);
            Table::cell_text(
                p,
                &c[6],
                &fmt_ports(&h.open_ports),
                11.5,
                if h.open_ports.is_empty() { theme::TEXT_FAINT } else { theme::GREEN },
                false,
                true,
            );
            Table::cell_text(p, &c[7], h.netbios.as_deref().unwrap_or("-"), 11.5, theme::TEXT_DIM, false, false);
        });
    }
    if hits.len() > limit {
        ui.add_space(3.0);
        let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), 16.0), Sense::hover());
        draw::txt_left(
            ui.painter(),
            r.left(),
            r.top(),
            format!(
                "… 命中 {} / 共 {} 台，表格仅显示前 {limit} 台（TXT 导出为全量）",
                hits.len(),
                rows.len()
            ),
            10.0,
            theme::TEXT_FAINT,
        );
    }
}

// ───────────────────────────── Ping ─────────────────────────────

pub fn ping_view(app: &mut NetBoxApp, ui: &mut Ui) {
    // 子视图切换：存活探测 / 路由跟踪。
    //
    // 放在视图内部而非导航栏：两者共享同一个目标表达式与 ICMP 底座，
    // 属于"同一件事的两种视角"，做成顶层模块会让人以为要去填第二遍目标。
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = vec2(6.0, 6.0);
        widgets::segmented(
            ui,
            &mut app.ping_tab,
            &[
                (crate::gui::app::PingTab::Ping, "存活探测"),
                (crate::gui::app::PingTab::Trace, "路由跟踪"),
            ],
        );
    });
    ui.add_space(6.0);

    // 统计阶段只读访问，作用域收紧，方便稍后对 `table` 做可变借用。
    let (total, alive, timeout, avg, min, max, rtt_n) = {
        let rows = &app.results.ping;
        let rtts: Vec<f64> = rows.iter().filter_map(|p| p.rtt_ms).collect();
        let sum: f64 = rtts.iter().sum();
        (
            rows.len(),
            rows.iter().filter(|p| p.status.is_alive()).count(),
            rows.iter().filter(|p| matches!(p.status, PingStatus::Timeout)).count(),
            if rtts.is_empty() { 0.0 } else { sum / rtts.len() as f64 },
            rtts.iter().cloned().fold(f64::INFINITY, f64::min),
            rtts.iter().cloned().fold(0.0f64, f64::max),
            rtts.len(),
        )
    };

    let tiles = vec![
        Tile { label: "探测主机", value: total.to_string(), unit: "台", hint: "本轮 Ping 目标".to_string(), ratio: if total > 0 { 1.0 } else { 0.0 }, accent: theme::BLUE },
        Tile { label: "存活", value: alive.to_string(), unit: "台", hint: format!("占比 {:.0}%", if total == 0 { 0.0 } else { alive as f32 / total as f32 * 100.0 }), ratio: if total == 0 { 0.0 } else { alive as f32 / total as f32 }, accent: theme::GREEN },
        Tile { label: "超时", value: timeout.to_string(), unit: "台", hint: "ICMP 与 TCP 均无响应".to_string(), ratio: if total == 0 { 0.0 } else { timeout as f32 / total as f32 }, accent: theme::RED },
        Tile { label: "平均时延", value: format!("{avg:.1}"), unit: "ms", hint: format!("最小 {:.1} · 最大 {:.1}", if rtt_n == 0 { 0.0 } else { min }, max), ratio: (avg / 200.0) as f32, accent: theme::CYAN },
        Tile { label: "时延样本", value: rtt_n.to_string(), unit: "个", hint: "用于绘制曲线".to_string(), ratio: if total == 0 { 0.0 } else { rtt_n as f32 / total as f32 }, accent: theme::VIOLET },
    ];
    tile_row(ui, &tiles, 5);
    ui.add_space(4.0);

    let hist = app.rtt_hist.clone();
    chart_card(ui, "时延曲线（实时）", Some(&format!("样本 {}", hist.len())), 176.0, |p, r| {
        draw::sparkline(p, r, &hist, theme::CYAN);
    });
    ui.add_space(12.0);

    widgets::section(ui, "存活探测明细", Some(&format!("{total} 条")));
    ui.add_space(5.0);

    // 拆字段借用：`results` 只读、`table` 可写。
    let NetBoxApp { results, table, .. } = &mut *app;
    let rows = &results.ping;
    let ts = &mut table.ping;

    if rows.is_empty() {
        widgets::empty_state(ui, 140.0, "尚无 Ping 结果", "点击右上角「开始扫描」，或按 F5 直接执行");
        return;
    }

    let t = Table::new(vec![
        ("序号", 46.0, true),
        ("IP 地址", ip_base(118.0, rows.iter().map(|x| x.ip)), false),
        ("主机名", 186.0, false),
        ("状态", 74.0, false),
        ("时延(ms)", 78.0, true),
        ("丢包", 56.0, true),
        ("TTL", 48.0, true),
        ("方式", 104.0, false),
    ]);

    let hits = order(
        rows.len(),
        ts,
        |i| {
            let q = &rows[i];
            format!("{} {} {}", q.ip, q.hostname.as_deref().unwrap_or(""), q.method)
        },
        |a, b, col| {
            let (x, y) = (&rows[a], &rows[b]);
            match col {
                0 => a.cmp(&b),
                1 => x.ip.cmp(&y.ip),
                2 => scmp(x.hostname.as_deref(), y.hostname.as_deref()),
                3 => ping_rank(&x.status).cmp(&ping_rank(&y.status)),
                4 => fcmp(x.rtt_ms, y.rtt_ms),
                5 => fcmp(Some(x.loss_percent()), Some(y.loss_percent())),
                6 => x.ttl.unwrap_or(u8::MAX).cmp(&y.ttl.unwrap_or(u8::MAX)),
                7 => x.method.cmp(y.method),
                _ => std::cmp::Ordering::Equal,
            }
        },
    );

    let w = ui.available_width();
    widgets::filter_bar(ui, ts, hits.len(), rows.len());
    ui.add_space(4.0);
    t.header(ui, w, "ping", ts);

    for (k, idx) in hits.iter().enumerate() {
        let p0 = &rows[*idx];
        t.row(ui, w, k, 22.0, |p, c, _| {
            Table::cell_text(p, &c[0], &(k + 1).to_string(), 11.5, theme::TEXT_FAINT, true, true);
            Table::cell_text(p, &c[1], &p0.ip.to_string(), 12.0, theme::TEXT, false, true);
            Table::cell_text(p, &c[2], p0.hostname.as_deref().unwrap_or("-"), 12.0, theme::TEXT_DIM, false, false);
            let (label, color) = match &p0.status {
                PingStatus::Alive => ("存活", theme::GREEN),
                PingStatus::Timeout => ("超时", theme::RED),
                PingStatus::Unreachable => ("不可达", theme::AMBER),
                PingStatus::Error(_) => ("异常", theme::VIOLET),
            };
            Table::cell_dot(p, &c[3], color, label);
            Table::cell_text(
                p,
                &c[4],
                &fmt_opt_f64(p0.rtt_ms, 1),
                12.0,
                p0.rtt_ms.map(theme::rtt_color).unwrap_or(theme::TEXT_FAINT),
                true,
                true,
            );
            let loss = p0.loss_percent();
            Table::cell_text(
                p,
                &c[5],
                &format!("{loss:.0}%"),
                11.5,
                if loss >= 100.0 { theme::RED } else if loss > 0.0 { theme::AMBER } else { theme::GREEN },
                true,
                true,
            );
            Table::cell_text(
                p,
                &c[6],
                &p0.ttl.map(|t| t.to_string()).unwrap_or_else(|| "-".into()),
                11.5,
                theme::TEXT_DIM,
                true,
                true,
            );
            Table::cell_text(p, &c[7], p0.method, 11.0, theme::CYAN, false, false);
        });
    }
}

// ───────────────────────────── 长 Ping 监测 ─────────────────────────────

/// HSV → `Color32`（`h` 为色相度数，`s` / `v` 取 0..1）。
///
/// 自写而不引 `egui::ecolor::Hsva`：本项目对"零第三方依赖"的要求同样适用于
/// 配色这种纯算术，十几行、行为完全可预测，也免得依赖上游的色相单位约定。
fn hsv_to_color(h: f32, s: f32, v: f32) -> Color32 {
    let h = h.rem_euclid(360.0) / 60.0;
    let c = v * s;
    let x = c * (1.0 - (h % 2.0 - 1.0).abs());
    let (r, g, b) = match h as u32 {
        0 => (c, x, 0.0),
        1 => (x, c, 0.0),
        2 => (0.0, c, x),
        3 => (0.0, x, c),
        4 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    let m = v - c;
    let to = |f: f32| ((f + m) * 255.0).round().clamp(0.0, 255.0) as u8;
    Color32::from_rgb(to(r), to(g), to(b))
}

/// 叠加曲线配色 —— **黄金角**（137.508°）步进色相。
///
/// 取代原先的「8 色定表 + 取模」：那样在**第 9 个目标起就撞色**，12 个目标时
/// 第 1 个与第 9 个同色，图例再全也认不出哪条是哪条（这是提高上限前就已存在的缺陷）。
///
/// 选黄金角的两个理由：
/// 1. 它是低差异序列，**任意条数**下相邻序号的色相都被最大程度拉开；
/// 2. 更关键的是颜色**只依赖序号、不依赖总数** —— 增删目标不会让其余曲线集体变色，
///    而"按当前总数均分色相"的方案每加一个目标就会把全图颜色重排一遍。
///
/// 起点取 **190°（主题青）**而非 0°，一来贴合本项目的科技感主色，
/// 二来避开 0° 附近的纯红 —— 那是丢包基线与告警的语义色，不该被普通曲线占用。
fn mon_color(k: usize) -> Color32 {
    const HUE_START: f32 = 190.0;
    const HUE_STEP: f32 = 137.508;
    // 明度**双档交替**，两个作用：
    // 1. 暗色底上既要够醒目又不能刺眼，故取 0.95 / 0.78 而非一律纯亮；
    // 2. 把 24 条曲线这个目标规模下的可分性做实 —— 只用黄金角色相时，
    //    24 条的最小 RGB 距离约 20（勉强可辨），交替一档明暗后实测约 31。
    // 分档数**不是越多越好**：三档实测反而更差，因为同色相组的明暗差被摊薄了。
    let v = if k % 2 == 0 { 0.95 } else { 0.78 };
    hsv_to_color(HUE_START + k as f32 * HUE_STEP, 0.66, v)
}

/// 把 Y 轴上界抬到「好看」的刻度：既不让曲线贴着顶边，也不浪费纵向空间。
fn nice_ceiling(v: f32) -> f32 {
    let step = if v <= 10.0 {
        2.0
    } else if v <= 30.0 {
        5.0
    } else if v <= 80.0 {
        10.0
    } else if v <= 200.0 {
        25.0
    } else if v <= 500.0 {
        50.0
    } else if v <= 2000.0 {
        100.0
    } else {
        500.0
    };
    ((v / step).ceil() * step).clamp(5.0, 1_000_000.0)
}

fn fmt_clock(secs: f32) -> String {
    let s = secs.max(0.0) as u32;
    if s >= 3600 {
        format!("{}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60)
    } else {
        format!("{}:{:02}", s / 60, s % 60)
    }
}

/// 图例胶囊：左侧色点是**显隐开关**，其余区域是**聚焦开关**，右键移除。
///
/// 返回 `(响应, 色点矩形)`，由调用方按点击位置判定意图。
fn legend_chip(
    ui: &mut Ui,
    color: Color32,
    label: &str,
    value: &str,
    on: bool,
    focused: bool,
) -> (Response, Rect) {
    let font = theme::prop(11.0);
    let text_w = ui
        .painter()
        .layout_no_wrap(format!("{label}  {value}"), font, Color32::WHITE)
        .size()
        .x;
    let (rect, resp) = ui.allocate_exact_size(vec2(text_w + 34.0, 22.0), Sense::click());
    let dot = Rect::from_center_size(pos2(rect.left() + 11.0, rect.center().y), vec2(11.0, 11.0));
    let p = ui.painter();

    let border = if focused {
        color
    } else if on {
        theme::alpha(color, 150)
    } else {
        theme::alpha(theme::LINE_HI, 160)
    };
    let fill = if on {
        theme::alpha(color, if resp.hovered() { 52 } else { 26 })
    } else if resp.hovered() {
        theme::alpha(theme::CARD_HI, 230)
    } else {
        theme::alpha(theme::CARD, 200)
    };
    draw::round_rect(p, rect, 4, fill, Some((1.0, border)));

    if on {
        p.circle_filled(dot.center(), 3.6, color);
        p.circle_stroke(dot.center(), 5.6, egui::Stroke::new(1.0, theme::alpha(color, 90)));
    } else {
        p.circle_stroke(dot.center(), 4.2, egui::Stroke::new(1.0, theme::LINE_HI));
    }
    draw::txt_mid(
        p,
        rect.left() + 20.0,
        rect.center().y,
        label,
        11.0,
        if on { theme::TEXT } else { theme::TEXT_FAINT },
    );
    draw::txt_right(
        p,
        rect.right() - 9.0,
        rect.center().y,
        value,
        11.0,
        if on { color } else { theme::TEXT_FAINT },
    );
    (resp, dot)
}

/// 图例条目快照 —— 先整体拷出再渲染，避免渲染循环里与 `app` 的可变借用打架。
struct LegendItem {
    idx: usize,
    ip: NetAddr,
    label: String,
    color: Color32,
    visible: bool,
    value: String,
}

pub fn monitor_view(app: &mut NetBoxApp, ui: &mut Ui) {
    let running = app.monitoring();
    let n = app.monitor.len();
    let limit = app.monitor.limit();
    let interval = app.monitor.interval_ms;
    let timeout = app.monitor.timeout_ms;
    let totals = app.monitor.totals();
    let secs = app.monitor.elapsed(app.time);

    // ── ① 概览磁贴 ──
    let loss_color = if totals.loss_percent >= 20.0 {
        theme::RED
    } else if totals.loss_percent > 0.0 {
        theme::AMBER
    } else {
        theme::GREEN
    };
    let tiles = vec![
        Tile {
            label: "监测目标",
            value: n.to_string(),
            unit: "台",
            hint: format!("上限 {limit} · 剩余 {} 个名额", limit.saturating_sub(n)),
            ratio: if limit == 0 { 0.0 } else { n as f32 / limit as f32 },
            accent: theme::BLUE,
        },
        Tile {
            label: "平均时延",
            value: format!("{:.1}", totals.avg_ms),
            unit: "ms",
            hint: format!("最小 {:.1} · 最大 {:.1}", totals.min_ms, totals.max_ms),
            ratio: (totals.avg_ms / 200.0).clamp(0.0, 1.0),
            accent: theme::CYAN,
        },
        Tile {
            label: "丢包率",
            value: format!("{:.1}", totals.loss_percent),
            unit: "%",
            hint: match totals.worst_loss_ip {
                Some(ip) => format!("最差 {ip}"),
                None => "尚无采样".to_string(),
            },
            ratio: (totals.loss_percent / 100.0).clamp(0.0, 1.0),
            accent: loss_color,
        },
        Tile {
            label: "收发统计",
            value: totals.sent.to_string(),
            unit: "包",
            hint: format!("回包 {} · 丢 {} 包", totals.recv, totals.sent - totals.recv),
            ratio: if totals.sent == 0 {
                0.0
            } else {
                totals.recv as f32 / totals.sent as f32
            },
            accent: theme::VIOLET,
        },
        Tile {
            label: "已运行",
            value: fmt_clock(secs),
            unit: "",
            hint: if running {
                format!("采样中 · 周期 {interval}ms")
            } else {
                format!("空闲 · 周期 {interval}ms")
            },
            ratio: (secs / 600.0).clamp(0.0, 1.0),
            accent: if running { theme::GREEN } else { theme::TEXT_DIM },
        },
    ];
    tile_row(ui, &tiles, 5);
    ui.add_space(4.0);

    // ── ② 目标管理 ──
    theme::card(10).show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::section(ui, "监测目标", Some(&format!("{n} / {limit}")));
        ui.add_space(5.0);

        let btn_w = 86.0;
        let input_w = (ui.available_width() - btn_w - 8.0).max(120.0);
        let mut submit = false;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing = vec2(8.0, 0.0);
            let resp = widgets::text_input(
                ui,
                &mut app.monitor_expr,
                "192.168.1.1 / 192.168.1.0/28 / 2001:db8::1 / @list.txt",
                input_w,
                44.0,
                Some(2),
            );
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                submit = true;
            }
            let accent = if app.monitor_expr.trim().is_empty() {
                theme::TEXT_FAINT
            } else {
                theme::CYAN
            };
            if widgets::neon_button(ui, "加入监测", accent, true).clicked() {
                submit = true;
            }
        });
        if submit {
            let text = app.monitor_expr.clone();
            let (ok, _) = app.add_monitor_from_text(&text);
            if ok > 0 {
                app.monitor_expr.clear();
            }
        }

        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = vec2(6.0, 6.0);
            let has = !app.monitor.is_empty();
            if widgets::neon_button(ui, "导入扫描目标", theme::LINE_HI, true).clicked() {
                app.add_monitor_from_targets();
            }
            if widgets::neon_button(ui, "导入存活主机", theme::LINE_HI, true).clicked() {
                app.add_monitor_from_alive();
            }
            if widgets::neon_button(ui, "重置采样", theme::AMBER, has).clicked() {
                app.reset_monitor_samples();
            }
            if widgets::neon_button(ui, "清空目标", theme::RED, has).clicked() {
                app.clear_monitor();
            }
        });

        ui.add_space(5.0);
        let (hr, _) = ui.allocate_exact_size(vec2(ui.available_width(), 16.0), Sense::hover());
        let hint = if running {
            format!(
                "采样中 · 周期 {interval}ms · 超时 {timeout}ms · 每目标独立线程 · F5 停止 / Esc 停止"
            )
        } else {
            format!(
                "待启动 · 周期 {interval}ms · 超时 {timeout}ms · 上限 {limit} 个目标（可在设置中调整）· F5 启动"
            )
        };
        draw::txt_mid(ui.painter(), hr.left(), hr.center().y, hint, 10.5, theme::TEXT_FAINT);
    });
    ui.add_space(12.0);

    if app.monitor.is_empty() {
        widgets::empty_state(
            ui,
            180.0,
            "尚未加入监测目标",
            "在上方输入框填入单个 IP、多个 IP、网段或 @列表文件，然后点「加入监测」",
        );
        return;
    }

    // ── ③ 叠加趋势图 ──
    let window = app.monitor.window();
    let items: Vec<LegendItem> = app
        .monitor
        .series
        .iter()
        .enumerate()
        .map(|(i, s)| LegendItem {
            idx: i,
            ip: s.ip,
            label: s.label.clone(),
            color: mon_color(i),
            visible: s.visible,
            value: match s.last_ms {
                Some(v) => format!("{v:.1}ms"),
                None if s.sent > 0 => "丢包".to_string(),
                None => "—".to_string(),
            },
        })
        .collect();
    let focus = app.monitor_focus;
    let y_hi = nice_ceiling(
        items
            .iter()
            .filter(|it| it.visible)
            .map(|it| app.monitor.series[it.idx].max_ms)
            .fold(0.0f32, f32::max),
    );

    let note = format!("窗口 {} 点 · 每点 {}ms", window, interval);
    chart_card(ui, "时延趋势（多目标叠加）", Some(&note), 236.0, |p, r| {
        let mut series: Vec<(Color32, &[Option<f32>], f32)> = Vec::new();
        for it in items.iter().filter(|it| it.visible) {
            let s = &app.monitor.series[it.idx];
            let w = if focus == Some(s.ip) { 2.6 } else { 1.5 };
            series.push((it.color, s.samples(), w));
        }
        let span = window as f32 * interval as f32 / 1000.0;
        let left = format!("-{span:.0}s");
        draw::latency_chart(p, r, &series, y_hi, (&left, "现在"));
    });
    ui.add_space(6.0);

    // ── ④ 图例（点选聚焦 / 点色点显隐 / 右键移除） ──
    let visible_n = app.monitor.visible_count();
    let mut show_all = false;
    let mut hide_all = false;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing = vec2(6.0, 0.0);
        // 先给右侧的计数与按钮留位，剩余宽度才归说明文字 —— 否则目标一多，
        // 说明文字会把操作按钮挤出可视区。
        let reserved = 62.0 * 2.0 + 12.0 + 142.0;
        let lw = (ui.available_width() - reserved).max(110.0);
        let (lr, _) = ui.allocate_exact_size(vec2(lw, 22.0), Sense::hover());
        draw::txt_mid(
            ui.painter(),
            lr.left(),
            lr.center().y,
            "图例：点击聚焦 · 点击左侧色点显隐 · 右键移除目标",
            10.0,
            theme::TEXT_FAINT,
        );

        // 可见数触顶时改用琥珀色：提醒"还有目标在采样，但画不到图上"。
        let capped = visible_n >= VISIBLE_CAP && n > VISIBLE_CAP;
        let (cnt, col) = if capped {
            (format!("绘 {visible_n} / 共 {n}（已达绘制上限）"), theme::AMBER)
        } else {
            (format!("绘 {visible_n} / 共 {n}"), theme::TEXT_FAINT)
        };
        let (cr, _) = ui.allocate_exact_size(vec2(142.0, 22.0), Sense::hover());
        draw::txt_mid(ui.painter(), cr.center().x, cr.center().y, &cnt, 10.0, col);

        if widgets::neon_button(ui, "全部显示", theme::LINE_HI, n > 0).clicked() {
            show_all = true;
        }
        if widgets::neon_button(ui, "全部隐藏", theme::LINE_HI, visible_n > 0).clicked() {
            hide_all = true;
        }
    });
    if show_all || hide_all {
        let shown = app.monitor.set_all_visible(show_all);
        // 必须给出回执：用户点了「全部显示」而实际只画得下 VISIBLE_CAP 条，
        // 若不说清就成了"点了没反应 / 我的线不见了"，是最难自查的一类困惑。
        app.push_log(
            LogLevel::Info,
            "LAT",
            if show_all {
                format!(
                    "叠加曲线显示前 {shown} 条（绘制上限 {VISIBLE_CAP} 条；其余目标仍在采样，统计表与导出不受影响）"
                )
            } else {
                "叠加曲线已全部隐藏（采样继续，统计表与导出不受影响）".to_string()
            },
        );
    }
    ui.add_space(3.0);
    let mut toggle_visible: Option<usize> = None;
    let mut set_focus: Option<Option<NetAddr>> = None;
    let mut drop_ip: Option<NetAddr> = None;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = vec2(6.0, 6.0);
        for it in &items {
            let on = it.visible;
            let (resp, dot) = legend_chip(
                ui,
                it.color,
                &it.label,
                &it.value,
                on,
                focus == Some(it.ip),
            );
            if resp.clicked() {
                let on_dot = resp
                    .interact_pointer_pos()
                    .map(|pos| dot.expand(3.0).contains(pos))
                    .unwrap_or(false);
                if on_dot {
                    toggle_visible = Some(it.idx);
                } else if focus == Some(it.ip) {
                    set_focus = Some(None);
                } else {
                    set_focus = Some(Some(it.ip));
                }
            }
            if resp.secondary_clicked() {
                drop_ip = Some(it.ip);
            }
            let _ = resp.on_hover_text(format!(
                "{}（{}）\n左键聚焦 · 点色点显隐 · 右键移除",
                it.label, it.ip
            ));
        }
    });
    if let Some(i) = toggle_visible {
        if let Some(s) = app.monitor.series.get_mut(i) {
            s.visible = !s.visible;
        }
    }
    if let Some(f) = set_focus {
        app.monitor_focus = f;
    }
    if let Some(ip) = drop_ip {
        app.remove_monitor_target(ip);
    }
    ui.add_space(12.0);

    // ── ⑤ 选中目标的独立折线图 ──
    if let Some(ip) = app.monitor_focus {
        if let Some(s) = app.monitor.get(ip) {
            let color = mon_color(items.iter().find(|it| it.ip == ip).map_or(0, |it| it.idx));
            let title = format!("选中目标 · {}", s.label);
            let note = format!(
                "{} · 已发 {} / 已收 {} · 丢包 {:.1}%",
                s.ip,
                s.sent,
                s.recv,
                s.loss_percent()
            );
            chart_card(ui, &title, Some(&note), 200.0, |p, r| {
                let one = [(color, s.samples(), 2.2f32)];
                let hi = nice_ceiling(s.max_ms);
                let span = s.len() as f32 * interval as f32 / 1000.0;
                let left = format!("-{span:.0}s");
                draw::latency_chart(p, r, &one, hi, (&left, "现在"));
            });
            ui.add_space(8.0);

            let detail = vec![
                Tile {
                    label: "当前时延",
                    value: fmt_opt_f64(s.last_ms.map(f64::from), 1),
                    unit: "ms",
                    hint: if s.last_lost() {
                        "最近一轮丢包".to_string()
                    } else {
                        "最近一轮回包".to_string()
                    },
                    ratio: (s.last_ms.unwrap_or(0.0) / 200.0).clamp(0.0, 1.0),
                    accent: s.last_ms.map_or(theme::RED, |v| theme::rtt_color(v as f64)),
                },
                Tile {
                    label: "最小时延",
                    value: fmt_opt_f64(Some(f64::from(s.min_ms)), 1),
                    unit: "ms",
                    hint: "有效样本最小值".to_string(),
                    ratio: 1.0,
                    accent: theme::GREEN,
                },
                Tile {
                    label: "平均时延",
                    value: fmt_opt_f64(s.avg_ms().map(f64::from), 1),
                    unit: "ms",
                    hint: format!("样本 {} 个", s.recv),
                    ratio: (s.avg_ms().unwrap_or(0.0) / 200.0).clamp(0.0, 1.0),
                    accent: theme::CYAN,
                },
                Tile {
                    label: "最大时延",
                    value: fmt_opt_f64(Some(f64::from(s.max_ms)), 1),
                    unit: "ms",
                    hint: format!("历史峰值 · TTL {}", s.last_ttl.map_or("-".into(), |t| t.to_string())),
                    ratio: 1.0,
                    accent: theme::AMBER,
                },
                Tile {
                    label: "抖动",
                    value: format!("{:.1}", s.jitter_ms),
                    unit: "ms",
                    hint: format!("连续丢包 {} 轮 / 最长 {}", s.loss_streak, s.max_loss_streak),
                    ratio: (s.jitter_ms / 50.0).clamp(0.0, 1.0),
                    accent: theme::VIOLET,
                },
            ];
            tile_row(ui, &detail, 5);
            ui.add_space(12.0);
        }
    }

    // ── ⑥ 逐目标明细表 ──
    // 拆字段借用：`monitor` 只读、`table` 可写。
    let NetBoxApp { monitor, table, .. } = &mut *app;
    let rows = &monitor.series;
    let ts = &mut table.monitor;
    widgets::section(ui, "逐目标采样明细", Some(&format!("{} 个目标", rows.len())));
    ui.add_space(5.0);
    let t = Table::new(vec![
        ("序号", 34.0, true),
        ("IP 地址", ip_base(114.0, rows.iter().map(|s| s.ip)), false),
        ("目标名称", 142.0, false),
        ("状态", 58.0, false),
        ("当前(ms)", 66.0, true),
        ("最小", 58.0, true),
        ("平均", 58.0, true),
        ("最大", 58.0, true),
        ("抖动", 54.0, true),
        ("丢包", 54.0, true),
        ("发/收", 88.0, true),
    ]);

    let hits = order(
        rows.len(),
        ts,
        |i| {
            let s = &rows[i];
            format!("{} {}", s.ip, s.label)
        },
        |a, b, col| {
            let (x, y) = (&rows[a], &rows[b]);
            // 状态列：未采样 > 丢包 > 正常，便于把异常目标顶到最前。
            let rank = |s: &crate::core::monitor::LatencySeries| {
                if s.sent == 0 {
                    0u8
                } else if s.last_lost() {
                    2
                } else {
                    1
                }
            };
            match col {
                0 => a.cmp(&b),
                1 => x.ip.cmp(&y.ip),
                2 => x.label.cmp(&y.label),
                3 => rank(x).cmp(&rank(y)),
                4 => fcmp32(x.last_ms, y.last_ms),
                5 => fcmp32(Some(x.min_ms), Some(y.min_ms)),
                6 => fcmp32(x.avg_ms(), y.avg_ms()),
                7 => fcmp32(Some(x.max_ms), Some(y.max_ms)),
                8 => fcmp(Some(f64::from(x.jitter_ms)), Some(f64::from(y.jitter_ms))),
                9 => fcmp(Some(f64::from(x.loss_percent())), Some(f64::from(y.loss_percent()))),
                10 => x.sent.cmp(&y.sent),
                _ => std::cmp::Ordering::Equal,
            }
        },
    );

    let w = ui.available_width();
    widgets::filter_bar(ui, ts, hits.len(), rows.len());
    ui.add_space(4.0);
    t.header(ui, w, "monitor", ts);

    for (k, idx) in hits.iter().enumerate() {
        let s = &rows[*idx];
        t.row(ui, w, k, 22.0, |p, c, _| {
            Table::cell_text(p, &c[0], &(k + 1).to_string(), 11.5, theme::TEXT_FAINT, true, true);
            Table::cell_text(p, &c[1], &s.ip.to_string(), 12.0, theme::TEXT, false, true);
            Table::cell_text(p, &c[2], &s.label, 12.0, theme::TEXT_DIM, false, false);
            let (label, color) = if s.sent == 0 {
                ("未采样", theme::TEXT_FAINT)
            } else if s.last_lost() {
                ("丢包", theme::RED)
            } else {
                ("正常", theme::GREEN)
            };
            Table::cell_dot(p, &c[3], color, label);
            Table::cell_text(
                p,
                &c[4],
                &fmt_opt_f64(s.last_ms.map(f64::from), 1),
                12.0,
                s.last_ms.map_or(theme::RED, |v| theme::rtt_color(v as f64)),
                true,
                true,
            );
            for (col, v) in [(5usize, s.min_ms), (7, s.max_ms)] {
                Table::cell_text(
                    p,
                    &c[col],
                    &fmt_opt_f64(Some(f64::from(v)), 1),
                    11.5,
                    theme::TEXT_DIM,
                    true,
                    true,
                );
            }
            Table::cell_text(
                p,
                &c[6],
                &fmt_opt_f64(s.avg_ms().map(f64::from), 1),
                11.5,
                theme::CYAN,
                true,
                true,
            );
            Table::cell_text(
                p,
                &c[8],
                &format!("{:.1}", s.jitter_ms),
                11.5,
                theme::TEXT_DIM,
                true,
                true,
            );
            let loss = s.loss_percent();
            Table::cell_text(
                p,
                &c[9],
                &format!("{loss:.1}%"),
                11.5,
                if loss >= 50.0 {
                    theme::RED
                } else if loss > 0.0 {
                    theme::AMBER
                } else if s.sent == 0 {
                    theme::TEXT_FAINT
                } else {
                    theme::GREEN
                },
                true,
                true,
            );
            Table::cell_text(
                p,
                &c[10],
                &format!("{} / {}", s.sent, s.recv),
                11.5,
                theme::TEXT_DIM,
                true,
                true,
            );
        });
    }
}

// ───────────────────────────── MAC ─────────────────────────────

pub fn mac_view(app: &mut NetBoxApp, ui: &mut Ui) {
    let rows = &app.results.mac;
    let total = rows.len();
    let hit = rows.iter().filter(|m| m.mac.is_some()).count();
    let dynamic = rows.iter().filter(|m| m.kind == MacKind::Dynamic).count();
    let static_n = rows.iter().filter(|m| m.kind == MacKind::Static).count();

    let tiles = vec![
        Tile { label: "ARP 条目", value: total.to_string(), unit: "条", hint: "本机 ARP 表命中".to_string(), ratio: if total > 0 { 1.0 } else { 0.0 }, accent: theme::BLUE },
        Tile { label: "MAC 命中", value: hit.to_string(), unit: "条", hint: format!("解析率 {:.0}%", if total == 0 { 0.0 } else { hit as f32 / total as f32 * 100.0 }), ratio: if total == 0 { 0.0 } else { hit as f32 / total as f32 }, accent: theme::CYAN },
        Tile { label: "动态条目", value: dynamic.to_string(), unit: "条", hint: "随解析过期".to_string(), ratio: if total == 0 { 0.0 } else { dynamic as f32 / total as f32 }, accent: theme::GREEN },
        Tile { label: "静态条目", value: static_n.to_string(), unit: "条", hint: "手工/固化的绑定".to_string(), ratio: if total == 0 { 0.0 } else { static_n as f32 / total as f32 }, accent: theme::AMBER },
    ];
    tile_row(ui, &tiles, 4);
    ui.add_space(4.0);

    // ── 厂商构成环 + 类型/来源图例 ──
    let mut vmap: HashMap<String, u32> = HashMap::new();
    for m in rows {
        if let Some(v) = &m.vendor {
            *vmap.entry(v.clone()).or_insert(0) += 1;
        }
    }
    let mut vtop: Vec<(String, u32)> = vmap.into_iter().collect();
    vtop.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let segs: Vec<(f32, Color32)> = vtop
        .iter()
        .take(BAR_COLORS.len())
        .enumerate()
        .map(|(i, (_, c))| (*c as f32, BAR_COLORS[i % BAR_COLORS.len()]))
        .collect();
    let leg: Vec<(Color32, &str, String)> = vtop
        .iter()
        .take(BAR_COLORS.len())
        .enumerate()
        .map(|(i, (n, c))| (BAR_COLORS[i % BAR_COLORS.len()], n.as_str(), format!("{c} 条")))
        .collect();
    let vendor_kind = vtop.len();
    let invalid = rows.iter().filter(|m| m.kind == MacKind::Invalid).count();

    two_col(
        ui,
        400.0,
        206.0,
        |lui| {
            chart_card(lui, "厂商构成", Some(&format!("{vendor_kind} 家")), 206.0, |p, r| {
                if segs.is_empty() {
                    draw::txt_left(p, r.left() + 8.0, r.center().y - 6.0, "尚无 OUI 厂商数据", 11.5, theme::TEXT_FAINT);
                    return;
                }
                let rr = (r.width().min(r.height()) / 2.0 - 24.0).max(16.0);
                let c = pos2(r.left() + rr + 12.0, r.center().y);
                draw::ring(p, c, rr, 10.0, &segs);
                let top = r.center().y - (leg.len() as f32 * 16.0) / 2.0 + 6.0;
                legend(p, pos2(c.x + rr + 26.0, top), &leg);
            });
        },
        |rui| {
            chart_card(rui, "地址类型与来源", Some("ARP 解析路径"), 206.0, |p, r| {
                let items: [(&str, usize, Color32); 5] = [
                    ("动态", dynamic, theme::GREEN),
                    ("静态", static_n, theme::AMBER),
                    ("失效", invalid, theme::TEXT_FAINT),
                    ("命中 MAC", hit, theme::CYAN),
                    ("未命中", total - hit, theme::RED),
                ];
                let mut y = r.top() + 14.0;
                for (k, v, c) in items {
                    p.circle_filled(pos2(r.left() + 7.0, y), 3.0, c);
                    draw::txt_mid(p, r.left() + 16.0, y, k, 11.0, theme::TEXT_DIM);
                    draw::txt_mono(
                        p,
                        pos2(r.right() - 4.0, y),
                        Align2::RIGHT_CENTER,
                        v.to_string(),
                        12.0,
                        c,
                    );
                    y += 26.0;
                }
            });
        },
    );
    ui.add_space(12.0);

    widgets::section(ui, "ARP / MAC 明细", Some(&format!("{total} 条")));
    ui.add_space(5.0);

    // 拆字段借用：`results` 只读、`table` 可写。
    let NetBoxApp { results, table, .. } = &mut *app;
    let rows = &results.mac;
    let ts = &mut table.mac;

    if rows.is_empty() {
        widgets::empty_state(
            ui,
            140.0,
            "尚无 MAC 数据",
            "MAC 发现依赖系统 ARP 表：扫描时会先做一轮快速存活探测填充表项，再统一读取",
        );
        return;
    }

    let t = Table::new(vec![
        ("序号", 46.0, true),
        ("IP 地址", ip_base(118.0, rows.iter().map(|x| x.ip)), false),
        ("MAC 地址", 142.0, false),
        ("厂商", 220.0, false),
        ("类型", 58.0, false),
        ("接口", 118.0, false),
        ("来源", 108.0, false),
    ]);
    let hits = order(
        rows.len(),
        ts,
        |i| {
            let m = &rows[i];
            format!(
                "{} {} {} {}",
                m.ip,
                m.mac.as_deref().unwrap_or(""),
                m.vendor.as_deref().unwrap_or(""),
                m.iface.as_deref().unwrap_or("")
            )
        },
        |a, b, col| {
            let (x, y) = (&rows[a], &rows[b]);
            let krank = |k: MacKind| match k {
                MacKind::Dynamic => 0u8,
                MacKind::Static => 1,
                MacKind::Invalid => 2,
                MacKind::Unknown => 3,
            };
            match col {
                0 => a.cmp(&b),
                1 => x.ip.cmp(&y.ip),
                2 => scmp(x.mac.as_deref(), y.mac.as_deref()),
                3 => scmp(x.vendor.as_deref(), y.vendor.as_deref()),
                4 => krank(x.kind).cmp(&krank(y.kind)),
                5 => scmp(x.iface.as_deref(), y.iface.as_deref()),
                6 => x.source.cmp(y.source),
                _ => std::cmp::Ordering::Equal,
            }
        },
    );

    let w = ui.available_width();
    widgets::filter_bar(ui, ts, hits.len(), rows.len());
    ui.add_space(4.0);
    t.header(ui, w, "mac", ts);

    for (k, idx) in hits.iter().enumerate() {
        let m = &rows[*idx];
        t.row(ui, w, k, 22.0, |p, c, _| {
            Table::cell_text(p, &c[0], &(k + 1).to_string(), 11.5, theme::TEXT_FAINT, true, true);
            Table::cell_text(p, &c[1], &m.ip.to_string(), 12.0, theme::TEXT, false, true);
            Table::cell_text(
                p,
                &c[2],
                m.mac.as_deref().unwrap_or("-"),
                12.0,
                if m.mac.is_some() { theme::CYAN } else { theme::TEXT_FAINT },
                false,
                true,
            );
            Table::cell_text(p, &c[3], m.vendor.as_deref().unwrap_or("-"), 11.5, theme::TEXT_DIM, false, false);
            let kc = match m.kind {
                MacKind::Dynamic => theme::GREEN,
                MacKind::Static => theme::AMBER,
                MacKind::Invalid => theme::TEXT_FAINT,
                MacKind::Unknown => theme::TEXT_DIM,
            };
            Table::cell_text(p, &c[4], m.kind.label(), 11.5, kc, false, false);
            Table::cell_text(p, &c[5], m.iface.as_deref().unwrap_or("-"), 11.5, theme::TEXT_DIM, false, false);
            Table::cell_text(p, &c[6], m.source, 11.0, theme::TEXT_FAINT, false, false);
        });
    }
}

// ───────────────────────────── 端口 ─────────────────────────────

pub fn port_view(app: &mut NetBoxApp, ui: &mut Ui) {
    let rows = &app.results.ports;
    let total = rows.len();
    let open = rows.iter().filter(|p| p.state.is_open()).count();
    let closed = rows.iter().filter(|p| p.state == PortState::Closed).count();
    let filtered = rows.iter().filter(|p| p.state == PortState::Filtered).count();

    let tiles = vec![
        Tile { label: "探测次数", value: total.to_string(), unit: "次", hint: "主机 × 端口".to_string(), ratio: if total > 0 { 1.0 } else { 0.0 }, accent: theme::BLUE },
        Tile { label: "开放端口", value: open.to_string(), unit: "个", hint: format!("占 {:.1}%", if total == 0 { 0.0 } else { open as f32 / total as f32 * 100.0 }), ratio: if total == 0 { 0.0 } else { open as f32 / total as f32 }, accent: theme::GREEN },
        Tile { label: "关闭", value: closed.to_string(), unit: "个", hint: "收到 RST".to_string(), ratio: if total == 0 { 0.0 } else { closed as f32 / total as f32 }, accent: theme::TEXT_FAINT },
        Tile { label: "过滤", value: filtered.to_string(), unit: "个", hint: "无响应 · 可能被防火墙丢弃".to_string(), ratio: if total == 0 { 0.0 } else { filtered as f32 / total as f32 }, accent: theme::AMBER },
        Tile { label: "端口策略", value: app.settings.resolved_ports().len().to_string(), unit: "个", hint: app.settings.port.preset.label().to_string(), ratio: 1.0, accent: theme::VIOLET },
    ];
    tile_row(ui, &tiles, 5);
    ui.add_space(4.0);

    // ── 热度矩阵 ──
    // 行键直接用 `NetAddr` 本身（已是 `Ord + Hash + Copy`），不再折算成整数：
    // 折成 `u32` 对 IPv6 根本无法表示，即便折成 `u128` 也只是徒增一次转换。
    let mut ip_addrs: Vec<NetAddr> = rows.iter().map(|p| p.ip).collect();
    ip_addrs.sort_unstable();
    ip_addrs.dedup();
    let mut prs: Vec<u16> = rows.iter().map(|p| p.port).collect();
    prs.sort_unstable();
    prs.dedup();
    let map: HashMap<(NetAddr, u16), PortState> = rows
        .iter()
        .map(|p| ((p.ip, p.port), p.state))
        .collect();
    let nrows = ip_addrs.len().min(14);
    let ncols = prs.len().min(56);
    let ips_n = ip_addrs.len();
    let prs_n = prs.len();

    chart_card(
        ui,
        "端口热度矩阵",
        Some(&format!("{ips_n} 主机 × {prs_n} 端口")),
        226.0,
        |p, r| {
            if nrows == 0 || ncols == 0 {
                draw::txt_left(p, r.left() + 8.0, r.center().y - 6.0, "尚无端口数据", 11.5, theme::TEXT_FAINT);
                return;
            }
            let label_w = 76.0;
            let label_h = 15.0;
            let grid = Rect::from_min_max(
                pos2(r.left() + label_w, r.top()),
                pos2(r.right(), r.bottom() - label_h),
            );
            draw::heat_matrix(p, grid, ncols, nrows, |col, row| {
                match (prs.get(col).copied(), ip_addrs.get(row).copied()) {
                    (Some(port), Some(ip)) => map.get(&(ip, port)).map(|st| theme::port_state_color(*st)),
                    _ => None,
                }
            });
            for row in 0..nrows {
                let y = grid.top() + grid.height() * (row as f32 + 0.5) / nrows as f32;
                // 行标只有 76px：IPv4 沿用「末位段」缩写（长度稳定、辨识度高），
                // IPv6 改用 `short()` 压中段 —— 取末位字节对 128 位地址毫无区分度。
                let lb = match ip_addrs.get(row) {
                    Some(ip) if ip.is_ipv4() => format!("…{}", ip.sort_key() & 0xFF),
                    Some(ip) => ip.short(12),
                    None => String::new(),
                };
                draw::txt_right(p, grid.left() - 6.0, y, lb, 9.5, theme::TEXT_FAINT);
            }
            let mut ticks: Vec<usize> = vec![0, ncols / 2, ncols.saturating_sub(1)];
            ticks.sort_unstable();
            ticks.dedup();
            for idx in ticks {
                if let Some(port) = prs.get(idx) {
                    let x = grid.left() + grid.width() * (idx as f32 + 0.5) / ncols as f32;
                    draw::txt_mid(p, x - 12.0, grid.bottom() + 8.0, port.to_string(), 9.5, theme::TEXT_FAINT);
                }
            }
        },
    );

    ui.add_space(6.0);

    // ── 开放端口分布 ──
    let mut pmap: HashMap<u16, u32> = HashMap::new();
    for row in rows.iter().filter(|p| p.state.is_open()) {
        *pmap.entry(row.port).or_insert(0) += 1;
    }
    let mut ptop: Vec<(u16, u32)> = pmap.into_iter().collect();
    ptop.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    ptop.truncate(16);
    let bars: Vec<(String, f32, Color32)> = ptop
        .iter()
        .enumerate()
        .map(|(i, (port, cnt))| {
            (
                port.to_string(),
                *cnt as f32,
                BAR_COLORS[i % BAR_COLORS.len()],
            )
        })
        .collect();

    chart_card(ui, "开放端口分布", Some("按端口聚合 · TOP 16"), 156.0, |p, r| {
        if bars.is_empty() {
            draw::txt_left(p, r.left() + 8.0, r.center().y - 6.0, "尚无开放端口", 11.5, theme::TEXT_FAINT);
            return;
        }
        let plot = Rect::from_min_max(pos2(r.left(), r.top()), pos2(r.right(), r.bottom() - 14.0));
        let centers = draw::bars_v(p, plot, &bars);
        for (i, (name, cnt, _)) in bars.iter().enumerate() {
            if let Some(c) = centers.get(i) {
                p.text(
                    pos2(c.x, plot.bottom() + 7.0),
                    Align2::CENTER_CENTER,
                    name,
                    theme::prop(9.0),
                    theme::TEXT_FAINT,
                );
                draw::txt_mid(p, c.x - 6.0, c.y - 9.0, format!("{cnt:.0}"), 9.5, theme::TEXT_DIM);
            }
        }
    });
    ui.add_space(12.0);

    // ── 开放端口明细 ──
    // 拆字段借用：`results` 只读、`table` 可写。
    let NetBoxApp { results, table, .. } = &mut *app;
    let rows = &results.ports;
    let ts = &mut table.port;

    // 只对「开放」子集建索引，筛选与排序都在该子集内进行。
    let open_idx: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter(|(_, p)| p.state.is_open())
        .map(|(i, _)| i)
        .collect();

    widgets::section(ui, "开放端口明细", Some(&format!("{} 个", open_idx.len())));
    ui.add_space(5.0);
    if open_idx.is_empty() {
        widgets::empty_state(
            ui,
            132.0,
            "未发现开放端口",
            "可在设置中调整端口预设（如 Top 100 / 1-1024）后重试",
        );
        return;
    }
    let t = Table::new(vec![
        ("序号", 46.0, true),
        ("IP 地址", ip_base(118.0, rows.iter().map(|x| x.ip)), false),
        ("端口", 62.0, true),
        ("服务", 148.0, false),
        ("时延(ms)", 82.0, true),
        ("状态", 66.0, false),
    ]);

    let hits = order(
        open_idx.len(),
        ts,
        |k| {
            let p = &rows[open_idx[k]];
            format!(
                "{} {} {}",
                p.ip,
                p.port,
                crate::scan::service::port_name(p.port)
            )
        },
        |a, b, col| {
            let (x, y) = (&rows[open_idx[a]], &rows[open_idx[b]]);
            let srank = |s: PortState| match s {
                PortState::Open => 0u8,
                PortState::Closed => 1,
                PortState::Filtered => 2,
                PortState::Error => 3,
            };
            match col {
                0 => a.cmp(&b),
                1 => x.ip.cmp(&y.ip),
                2 => x.port.cmp(&y.port),
                3 => crate::scan::service::port_name(x.port)
                    .cmp(crate::scan::service::port_name(y.port)),
                4 => fcmp(x.latency_ms, y.latency_ms),
                5 => srank(x.state).cmp(&srank(y.state)),
                _ => std::cmp::Ordering::Equal,
            }
        },
    );

    let w = ui.available_width();
    widgets::filter_bar(ui, ts, hits.len(), open_idx.len());
    ui.add_space(4.0);
    t.header(ui, w, "port", ts);

    for (k, idx) in hits.iter().enumerate() {
        let p0 = &rows[open_idx[*idx]];
        t.row(ui, w, k, 22.0, |p, c, _| {
            Table::cell_text(p, &c[0], &(k + 1).to_string(), 11.5, theme::TEXT_FAINT, true, true);
            Table::cell_text(p, &c[1], &p0.ip.to_string(), 12.0, theme::TEXT, false, true);
            Table::cell_text(p, &c[2], &p0.port.to_string(), 12.0, theme::GREEN, true, true);
            Table::cell_text(p, &c[3], crate::scan::service::port_name(p0.port), 11.5, theme::TEXT_DIM, false, false);
            Table::cell_text(p, &c[4], &fmt_opt_f64(p0.latency_ms, 1), 11.5, theme::CYAN, true, true);
            Table::cell_dot(p, &c[5], theme::port_state_color(p0.state), p0.state.label());
        });
    }
}

// ───────────────────────────── 共享发现 ─────────────────────────────

pub fn share_view(app: &mut NetBoxApp, ui: &mut Ui) {
    let n = app.results.shares.len();
    if n == 0 {
        let tiles = vec![Tile {
            label: "共享主机",
            value: "0".to_string(),
            unit: "台",
            hint: "NetBIOS / SMB 均无响应".to_string(),
            ratio: 0.0,
            accent: theme::VIOLET,
        }];
        tile_row(ui, &tiles, 1);
        ui.add_space(6.0);
        widgets::empty_state(
            ui,
            150.0,
            "未发现共享主机",
            "共享发现会依次尝试 NetBIOS 名称查询(137/UDP)、SMB2 协商指纹(445/TCP) 与本地 net view 枚举",
        );
        return;
    }

    let sel = app.selected_share.unwrap_or(0).min(n - 1);
    let smb_n = app.results.shares.iter().filter(|s| s.smb.is_some()).count();
    let nb_n = app.results.shares.iter().filter(|s| s.netbios.is_some()).count();
    let shares_n: usize = app.results.shares.iter().map(|s| s.shares.len()).sum();

    let tiles = vec![
        Tile { label: "响应主机", value: n.to_string(), unit: "台", hint: "至少一项探测有响应".to_string(), ratio: 1.0, accent: theme::BLUE },
        Tile { label: "SMB 服务", value: smb_n.to_string(), unit: "台", hint: "445/139 有 SMB 指纹".to_string(), ratio: smb_n as f32 / n as f32, accent: theme::GREEN },
        Tile { label: "NetBIOS 名称", value: nb_n.to_string(), unit: "台", hint: "137/UDP 名称查询成功".to_string(), ratio: nb_n as f32 / n as f32, accent: theme::CYAN },
        Tile { label: "共享项", value: shares_n.to_string(), unit: "项", hint: "枚举到的共享目录".to_string(), ratio: if shares_n == 0 { 0.0 } else { 1.0 }, accent: theme::AMBER },
    ];
    tile_row(ui, &tiles, 4);
    ui.add_space(6.0);

    // 列表 + 详情：绘制阶段列表只读、表格状态可写；绘制结束后再写回选中项。
    // 以“块表达式直接求值”取代先赋 `None` 再回填，避免 `unused_assignments` 警告。
    let new_sel: Option<usize> = {
        // 拆字段借用：`results` 只读别名，`table.shares` 可写，二者互不干扰。
        let NetBoxApp { results, table, .. } = &mut *app;
        let r: &Results = results;
        let st = &mut table.shares;
        let height = 442.0f32;
        let avail = ui.available_width();
        let lw = 292.0f32.min((avail - 250.0).max(220.0));
        let rw = (avail - lw - 10.0).max(240.0);
        ui
            .horizontal_top(|ui| {
                ui.spacing_mut().item_spacing = vec2(10.0, 0.0);
                let clicked = ui
                    .allocate_ui_with_layout(vec2(lw, height), Layout::top_down(egui::Align::Min), |ui| {
                        let mut clicked = None;
                        egui::ScrollArea::vertical()
                            .id_salt("nb_share_list")
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                for (i, s) in r.shares.iter().enumerate() {
                                    if share_item(ui, s, i == sel) {
                                        clicked = Some(i);
                                    }
                                    ui.add_space(4.0);
                                }
                            });
                        clicked
                    })
                    .inner;
                ui.allocate_ui_with_layout(vec2(rw, height), Layout::top_down(egui::Align::Min), |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("nb_share_detail")
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            share_detail(ui, &r.shares[sel], st);
                        });
                });
                clicked
            })
            .inner
    };
    if let Some(i) = new_sel {
        app.selected_share = Some(i);
    }
}

fn share_item(ui: &mut Ui, s: &ShareInfo, active: bool) -> bool {
    let h = 46.0;
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), h), Sense::click());
    let p = ui.painter();
    let stroke = if active {
        theme::CYAN
    } else if resp.hovered() {
        theme::LINE_HI
    } else {
        theme::LINE
    };
    let fill = if active {
        theme::alpha(theme::CYAN, 24)
    } else if resp.hovered() {
        theme::alpha(theme::CYAN, 10)
    } else {
        theme::CARD
    };
    draw::round_rect(p, rect, theme::R_CARD, fill, Some((1.0, stroke)));
    if active {
        draw::accent_tick(p, pos2(rect.left() + 1.0, rect.center().y - 9.0), theme::CYAN);
    }
    draw::txt_mono(
        p,
        pos2(rect.left() + 12.0, rect.top() + 12.0),
        Align2::LEFT_CENTER,
        s.ip.to_string(),
        12.0,
        theme::TEXT,
    );
    let sub = match (&s.netbios, &s.workgroup) {
        (Some(n), Some(w)) => format!("{n} · {w}"),
        (Some(n), None) => n.clone(),
        (None, Some(w)) => format!("· {w}"),
        (None, None) => "无 NetBIOS 响应".to_string(),
    };
    draw::txt_mid(p, rect.left() + 12.0, rect.top() + 31.0, sub, 10.5, theme::TEXT_FAINT);
    let (tag, tag_c) = if s.smb.is_some() {
        ("SMB", theme::GREEN)
    } else {
        ("—", theme::TEXT_FAINT)
    };
    draw::txt_right(p, rect.right() - 12.0, rect.top() + 12.0, tag, 10.5, tag_c);
    draw::txt_right(
        p,
        rect.right() - 12.0,
        rect.top() + 31.0,
        format!("{} 项", s.shares.len()),
        10.5,
        theme::TEXT_FAINT,
    );
    resp.clicked()
}

fn share_detail(ui: &mut Ui, s: &ShareInfo, ts: &mut widgets::TableState) {
    let w = ui.available_width();
    widgets::section(ui, "主机共享详情", Some(&s.ip.to_string()));
    ui.add_space(5.0);

    let (rect, _) = ui.allocate_exact_size(vec2(w, 156.0), Sense::hover());
    let p = ui.painter();
    draw::round_rect(p, rect, theme::R_CARD, theme::CARD, Some((1.0, theme::LINE)));
    draw::corner_marks(p, rect.shrink(4.0), theme::alpha(theme::CYAN, 80), 7.0, 1.2);

    let smb_ports = s.smb.as_ref().map(|x| fmt_ports(&x.ports)).unwrap_or_else(|| "-".into());
    let smb_dialects = s
        .smb
        .as_ref()
        .map(|x| if x.dialects.is_empty() { "-".to_string() } else { x.dialects.join(", ") })
        .unwrap_or_else(|| "-".into());
    let smb_sign = s
        .smb
        .as_ref()
        .and_then(|x| x.signing)
        .map(|b| if b { "是" } else { "否" }.to_string())
        .unwrap_or_else(|| "-".into());
    let smb_guid = s
        .smb
        .as_ref()
        .and_then(|x| x.server_guid.clone())
        .unwrap_or_else(|| "-".into());

    let rows: [(&str, &str, Color32); 7] = [
        ("NetBIOS 名称", s.netbios.as_deref().unwrap_or("(无响应)"), if s.netbios.is_some() { theme::CYAN } else { theme::TEXT_FAINT }),
        ("工作组 / 域", s.workgroup.as_deref().unwrap_or("-"), theme::TEXT_DIM),
        ("NetBIOS MAC", s.netbios_mac.as_deref().unwrap_or("-"), theme::TEXT_DIM),
        ("SMB 端口", &smb_ports, theme::GREEN),
        ("SMB 方言", &smb_dialects, theme::TEXT_DIM),
        ("强制签名", &smb_sign, theme::AMBER),
        ("服务端 GUID", &smb_guid, theme::TEXT_FAINT),
    ];
    let mut y = rect.top() + 13.0;
    for (k, v, c) in rows {
        draw::txt_mid(p, rect.left() + 12.0, y, k, 11.5, theme::TEXT_FAINT);
        let font = theme::mono(11.5);
        let txt = draw::fit_text(p, v, font.clone(), rect.width() - 170.0);
        p.text(pos2(rect.right() - 12.0, y), Align2::RIGHT_CENTER, txt, font, c);
        y += 19.0;
    }

    ui.add_space(10.0);
    widgets::section(ui, "共享目录", Some(&format!("{} 项", s.shares.len())));
    ui.add_space(5.0);
    if s.shares.is_empty() {
        widgets::empty_state(
            ui,
            96.0,
            "未能枚举共享目录",
            "匿名枚举通常被目标禁用：需要域凭据，或目标已关闭空会话访问",
        );
    } else {
        let t = Table::new(vec![
            ("名称", 150.0, false),
            ("类型", 84.0, false),
            ("备注", 260.0, false),
        ]);

        let hits = order(
            s.shares.len(),
            ts,
            |i| {
                let sh = &s.shares[i];
                format!("{} {} {}", sh.name, sh.kind, sh.remark)
            },
            |a, b, col| {
                let (x, y) = (&s.shares[a], &s.shares[b]);
                match col {
                    0 => x.name.cmp(&y.name),
                    1 => x.kind.cmp(&y.kind),
                    2 => x.remark.cmp(&y.remark),
                    _ => std::cmp::Ordering::Equal,
                }
            },
        );

        let tw = ui.available_width();
        widgets::filter_bar(ui, ts, hits.len(), s.shares.len());
        ui.add_space(4.0);
        t.header(ui, tw, "shares", ts);
        for (k, idx) in hits.iter().enumerate() {
            let sh = &s.shares[*idx];
            t.row(ui, tw, k, 22.0, |p, c, _| {
                Table::cell_text(p, &c[0], &sh.name, 12.0, theme::CYAN, false, false);
                Table::cell_text(p, &c[1], &sh.kind, 11.5, theme::TEXT_DIM, false, false);
                Table::cell_text(p, &c[2], &sh.remark, 11.5, theme::TEXT_FAINT, false, false);
            });
        }
    }

    if let Some(raw) = &s.enum_output {
        ui.add_space(10.0);
        widgets::section(ui, "枚举原始输出", Some("最多 24 行"));
        ui.add_space(4.0);
        let lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).take(24).collect();
        let h = (lines.len() as f32 * 16.0 + 18.0).max(40.0);
        let (rect, _) = ui.allocate_exact_size(vec2(w, h), Sense::hover());
        let p = ui.painter();
        draw::round_rect(p, rect, theme::R_CARD, theme::SUNKEN, Some((1.0, theme::LINE)));
        let mut y = rect.top() + 10.0;
        for l in lines {
            let font = theme::mono(10.5);
            let txt = draw::fit_text(p, l, font.clone(), rect.width() - 20.0);
            p.text(pos2(rect.left() + 10.0, y), Align2::LEFT_CENTER, txt, font, theme::TEXT_DIM);
            y += 16.0;
        }
    }

    if !s.notes.is_empty() {
        ui.add_space(10.0);
        widgets::section(ui, "备注", None);
        ui.add_space(4.0);
        for note in &s.notes {
            let (rect, _) = ui.allocate_exact_size(vec2(w, 18.0), Sense::hover());
            draw::txt_mid(ui.painter(), rect.left() + 4.0, rect.center().y, note, 11.0, theme::AMBER);
        }
    }
}

// ───────────────────────────── 服务发现 ─────────────────────────────

pub fn service_view(app: &mut NetBoxApp, ui: &mut Ui) {
    let rows = &app.results.services;
    let total = rows.len();
    let with_version = rows.iter().filter(|s| s.version.is_some()).count();
    let tcp = rows.iter().filter(|s| s.protocol == Protocol::Tcp).count();
    let udp = total - tcp;
    let ports: Vec<u16> = {
        let mut v: Vec<u16> = rows.iter().map(|s| s.port).collect();
        v.sort_unstable();
        v.dedup();
        v
    };

    let tiles = vec![
        Tile { label: "服务项", value: total.to_string(), unit: "项", hint: "识别出的服务实例".to_string(), ratio: if total > 0 { 1.0 } else { 0.0 }, accent: theme::MAGENTA },
        Tile { label: "含版本号", value: with_version.to_string(), unit: "项", hint: format!("占 {:.0}%", if total == 0 { 0.0 } else { with_version as f32 / total as f32 * 100.0 }), ratio: if total == 0 { 0.0 } else { with_version as f32 / total as f32 }, accent: theme::CYAN },
        Tile { label: "TCP", value: tcp.to_string(), unit: "项", hint: "握手 + Banner 抓取".to_string(), ratio: if total == 0 { 0.0 } else { tcp as f32 / total as f32 }, accent: theme::GREEN },
        Tile { label: "UDP", value: udp.to_string(), unit: "项", hint: "NetBIOS / SSDP / mDNS".to_string(), ratio: if total == 0 { 0.0 } else { udp as f32 / total as f32 }, accent: theme::VIOLET },
        Tile { label: "涉及端口", value: ports.len().to_string(), unit: "个", hint: "去重后的端口数".to_string(), ratio: if ports.is_empty() { 0.0 } else { 1.0 }, accent: theme::BLUE },
    ];
    tile_row(ui, &tiles, 5);
    ui.add_space(4.0);

    let hist = app.rtt_hist.clone();
    chart_card(ui, "时延曲线（实时）", Some(&format!("样本 {}", hist.len())), 150.0, |p, r| {
        draw::sparkline(p, r, &hist, theme::CYAN);
    });
    ui.add_space(12.0);

    widgets::section(ui, "服务指纹明细", Some(&format!("{total} 项")));
    ui.add_space(5.0);
    if rows.is_empty() {
        widgets::empty_state(
            ui,
            140.0,
            "尚无服务指纹",
            "服务识别会针对已开放端口抓取 Banner 并匹配协议签名（HTTP / SSH / SMB / TLS / Redis / MySQL…）",
        );
        return;
    }

    // 拆字段借用：`results` 只读、`table` 可写。
    let NetBoxApp { results, table, .. } = &mut *app;
    let rows = &results.services;
    let ts = &mut table.service;

    let t = Table::new(vec![
        ("序号", 46.0, true),
        ("IP 地址", ip_base(116.0, rows.iter().map(|s| s.ip)), false),
        ("端口", 58.0, true),
        ("协议", 50.0, false),
        ("服务", 108.0, false),
        ("产品 / 版本", 176.0, false),
        ("Banner 摘要", 214.0, false),
    ]);

    let hits = order(
        rows.len(),
        ts,
        |i| {
            let s = &rows[i];
            format!(
                "{} {} {} {} {}",
                s.ip,
                s.port,
                s.name,
                s.display_name(),
                s.banner.as_deref().unwrap_or("")
            )
        },
        |a, b, col| {
            let (x, y) = (&rows[a], &rows[b]);
            let prank = |p: Protocol| if p == Protocol::Tcp { 0u8 } else { 1u8 };
            match col {
                0 => a.cmp(&b),
                1 => x.ip.cmp(&y.ip),
                2 => x.port.cmp(&y.port),
                3 => prank(x.protocol).cmp(&prank(y.protocol)),
                4 => x.name.cmp(&y.name),
                5 => x.display_name().cmp(&y.display_name()),
                6 => scmp(x.banner.as_deref(), y.banner.as_deref()),
                _ => std::cmp::Ordering::Equal,
            }
        },
    );

    let w = ui.available_width();
    widgets::filter_bar(ui, ts, hits.len(), rows.len());
    ui.add_space(4.0);
    t.header(ui, w, "service", ts);

    for (k, idx) in hits.iter().enumerate() {
        let s = &rows[*idx];
        t.row(ui, w, k, 22.0, |p, c, _| {
            Table::cell_text(p, &c[0], &(k + 1).to_string(), 11.5, theme::TEXT_FAINT, true, true);
            Table::cell_text(p, &c[1], &s.ip.to_string(), 12.0, theme::TEXT, false, true);
            Table::cell_text(p, &c[2], &s.port.to_string(), 12.0, theme::GREEN, true, true);
            Table::cell_text(
                p,
                &c[3],
                s.protocol.label(),
                11.0,
                if s.protocol == Protocol::Tcp { theme::CYAN } else { theme::VIOLET },
                false,
                false,
            );
            Table::cell_text(p, &c[4], &s.name, 11.5, theme::TEXT_DIM, false, false);
            Table::cell_text(
                p,
                &c[5],
                &s.display_name(),
                11.5,
                if s.product.is_some() { theme::TEXT } else { theme::TEXT_FAINT },
                false,
                false,
            );
            Table::cell_text(
                p,
                &c[6],
                s.banner.as_deref().unwrap_or("-"),
                10.5,
                theme::TEXT_FAINT,
                false,
                true,
            );
        });
    }
}

// ───────────────────────────── 日志面板 ─────────────────────────────

pub fn log_panel(app: &mut NetBoxApp, ui: &mut Ui) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 24.0), Sense::hover());
    {
        let p = ui.painter();
        draw::accent_tick(p, pos2(rect.left(), rect.center().y - 6.0), theme::CYAN);
        draw::txt_mid(p, rect.left() + 9.0, rect.center().y, "运行日志", 13.0, theme::TEXT);
        draw::txt_mid(
            p,
            rect.left() + 78.0,
            rect.center().y,
            format!("共 {} 条", app.results.logs.len()),
            10.5,
            theme::TEXT_FAINT,
        );
    }

    ui.add_space(4.0);
    let mut clear = false;
    let mut close = false;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing = vec2(6.0, 0.0);
        widgets::segmented(
            ui,
            &mut app.log_filter,
            &[(0usize, "全部"), (1, "信息"), (2, "成功"), (3, "警告"), (4, "错误")],
        );
        if widgets::neon_button(ui, "清空日志", theme::LINE_HI, true).clicked() {
            clear = true;
        }
        if widgets::neon_button(ui, "关闭", theme::LINE_HI, true).clicked() {
            close = true;
        }
    });
    if clear {
        app.results.clear_logs();
    }
    if close {
        app.show_logs = false;
    }

    let filter = app.log_filter;
    let h = (ui.available_height() - 4.0).max(40.0);
    egui::ScrollArea::vertical()
        .id_salt("nb_log_scroll")
        .auto_shrink([false, false])
        .max_height(h)
        .stick_to_bottom(true)
        .show(ui, |ui| {
            let lines: Vec<&LogLine> = app
                .results
                .logs
                .iter()
                .filter(|l| match filter {
                    1 => l.level == LogLevel::Info,
                    2 => l.level == LogLevel::Ok,
                    3 => l.level == LogLevel::Warn,
                    4 => l.level == LogLevel::Err,
                    _ => true,
                })
                .collect();
            if lines.is_empty() {
                let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), 20.0), Sense::hover());
                draw::txt_mid(ui.painter(), r.left() + 4.0, r.center().y, "（无匹配日志）", 11.0, theme::TEXT_FAINT);
                return;
            }
            for l in lines {
                let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), 17.0), Sense::hover());
                let p = ui.painter();
                draw::txt_mono(p, pos2(r.left(), r.center().y), Align2::LEFT_CENTER, &l.time, 10.5, theme::TEXT_FAINT);
                let (tag, color) = match l.level {
                    LogLevel::Info => ("INFO", theme::TEXT_DIM),
                    LogLevel::Ok => ("  OK", theme::GREEN),
                    LogLevel::Warn => ("WARN", theme::AMBER),
                    LogLevel::Err => ("FAIL", theme::RED),
                };
                p.text(pos2(r.left() + 62.0, r.center().y), Align2::LEFT_CENTER, tag, theme::mono(10.5), color);
                draw::txt_mid(p, r.left() + 110.0, r.center().y, &l.scope, 10.5, theme::TEXT_DIM);
                let font = theme::prop(11.5);
                let msg = draw::fit_text(p, &l.msg, font.clone(), (r.right() - r.left() - 176.0).max(40.0));
                p.text(pos2(r.left() + 172.0, r.center().y), Align2::LEFT_CENTER, msg, font, theme::level_color(l.level));
            }
        });
}

// ───────────────────────────── 设置抽屉 ─────────────────────────────

// ───────────────────────────── 路由跟踪（Ping 子视图）─────────────────────────────

/// 跳状态 → 颜色。
fn hop_color(s: crate::scan::trace::HopState) -> Color32 {
    use crate::scan::trace::HopState;
    match s {
        HopState::Destination => theme::GREEN,
        HopState::Router => theme::CYAN,
        HopState::Timeout => theme::TEXT_FAINT,
        HopState::Unreachable => theme::AMBER,
    }
}

/// 逐跳时延条形图：以最大时延为基准，横向条形 + 地址标注。
///
/// 之所以自绘而不列表格：路由跟踪的信息量集中在"**路径形状**"上 ——
/// 哪一跳突然变慢、哪一跳开始不通，条形图一眼可见，而表格要点着数。
fn trace_chart(p: &egui::Painter, rect: Rect, hops: &[crate::scan::trace::TraceHop]) {
    p.rect_filled(rect, egui::CornerRadius::same(3), theme::alpha(theme::SUNKEN, 225));
    if hops.is_empty() {
        p.text(
            rect.center(),
            Align2::CENTER_CENTER,
            "尚无跟踪数据",
            theme::prop(11.5),
            theme::TEXT_FAINT,
        );
        return;
    }

    let n = hops.len();
    let row_h = (rect.height() / n as f32).clamp(11.0, 26.0);
    let axis_w = 30.0f32;
    let label_w = 190.0f32;
    let bar_x = rect.left() + axis_w + label_w;
    let bar_w = (rect.right() - bar_x - 62.0).max(20.0);

    let hi = hops
        .iter()
        .filter_map(|h| h.rtt_ms)
        .fold(1.0f64, f64::max)
        .max(5.0);

    for (i, h) in hops.iter().enumerate() {
        let y = rect.top() + 3.0 + i as f32 * row_h;
        if y + row_h > rect.bottom() {
            break;
        }
        let cy = y + row_h / 2.0;
        let color = hop_color(h.state);

        // 跳号
        draw::txt_right(p, rect.left() + axis_w - 6.0, cy, format!("{:>2}", h.ttl), 11.0, theme::TEXT_FAINT);
        // 地址（超长时中段压缩，IPv6 尤其需要）
        let addr = match &h.addr {
            Some(a) => a.short(30),
            None => "*".to_string(),
        };
        draw::txt_mid(p, rect.left() + axis_w, cy, addr, 11.0, color);
        if let Some(name) = &h.hostname {
            draw::txt_mid(
                p,
                rect.left() + axis_w + 96.0,
                cy,
                name.chars().take(14).collect::<String>(),
                9.5,
                theme::TEXT_FAINT,
            );
        }

        // 时延条
        let track = Rect::from_min_size(pos2(bar_x, cy - 3.0), vec2(bar_w, 6.0));
        p.rect_filled(track, egui::CornerRadius::same(2), theme::alpha(theme::LINE, 160));
        match h.rtt_ms {
            Some(ms) => {
                let w = bar_w * (ms / hi) as f32;
                p.rect_filled(
                    Rect::from_min_size(track.min, vec2(w.max(1.5), 6.0)),
                    egui::CornerRadius::same(2),
                    color,
                );
                draw::txt_mid(p, bar_x + bar_w + 8.0, cy, format!("{ms:.1} ms"), 10.5, color);
            }
            None => {
                draw::txt_mid(p, bar_x + 4.0, cy, h.state.label(), 10.0, color);
                if let Some(note) = &h.note {
                    draw::txt_mid(p, bar_x + 46.0, cy, note, 9.5, theme::TEXT_FAINT);
                }
            }
        }
    }
}

pub fn trace_view(app: &mut NetBoxApp, ui: &mut Ui) {
    use crate::scan::trace as tr;
    let running = app.trace_job.is_some();

    // ── 参数区 ──
    let mut start = false;
    let mut stop = false;
    widgets::section(ui, "跟踪参数", Some("逐跳 TTL 探测 · 无响应时自动回落系统命令"));
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = vec2(6.0, 6.0);
        let (lr, _) = ui.allocate_exact_size(vec2(34.0, 26.0), Sense::hover());
        draw::txt_mid(ui.painter(), lr.left(), lr.center().y, "目标", 11.5, theme::TEXT_DIM);
    });
    let _ = widgets::text_input(
        ui,
        &mut app.trace_expr,
        "1.1.1.1  或  www.baidu.com  或  fe80::1%9",
        ui.available_width(),
        30.0,
        None,
    );
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = vec2(6.0, 6.0);
        // 最大跳数
        let (br, _) = ui.allocate_exact_size(vec2(58.0, 26.0), Sense::hover());
        draw::txt_mid(ui.painter(), br.left(), br.center().y, "最大跳数", 11.0, theme::TEXT_FAINT);
        if widgets::neon_button(ui, "-", theme::LINE_HI, true).clicked() {
            app.trace_max_hops = app.trace_max_hops.saturating_sub(5).max(1);
        }
        let (vr, _) = ui.allocate_exact_size(vec2(40.0, 26.0), Sense::hover());
        draw::txt_mid(ui.painter(), vr.left(), vr.center().y, format!("{}", app.trace_max_hops), 12.5, theme::CYAN);
        if widgets::neon_button(ui, "+", theme::LINE_HI, true).clicked() {
            app.trace_max_hops = (app.trace_max_hops + 5).min(tr::MAX_HOPS_CEIL);
        }

        let (br, _) = ui.allocate_exact_size(vec2(58.0, 26.0), Sense::hover());
        draw::txt_mid(ui.painter(), br.left(), br.center().y, "每跳超时", 11.0, theme::TEXT_FAINT);
        if widgets::neon_button(ui, "-", theme::LINE_HI, true).clicked() {
            app.trace_timeout_ms = app.trace_timeout_ms.saturating_sub(200).max(tr::TIMEOUT_MIN_MS);
        }
        let (vr, _) = ui.allocate_exact_size(vec2(62.0, 26.0), Sense::hover());
        draw::txt_mid(ui.painter(), vr.left(), vr.center().y, format!("{} ms", app.trace_timeout_ms), 12.0, theme::CYAN);
        if widgets::neon_button(ui, "+", theme::LINE_HI, true).clicked() {
            app.trace_timeout_ms = (app.trace_timeout_ms + 200).min(tr::TIMEOUT_MAX_MS);
        }

        let (br, _) = ui.allocate_exact_size(vec2(58.0, 26.0), Sense::hover());
        draw::txt_mid(ui.painter(), br.left(), br.center().y, "每跳探测", 11.0, theme::TEXT_FAINT);
        if widgets::neon_button(ui, "-", theme::LINE_HI, true).clicked() {
            app.trace_probes = app.trace_probes.saturating_sub(1).max(1);
        }
        let (vr, _) = ui.allocate_exact_size(vec2(30.0, 26.0), Sense::hover());
        draw::txt_mid(ui.painter(), vr.left(), vr.center().y, format!("{}", app.trace_probes), 12.5, theme::CYAN);
        if widgets::neon_button(ui, "+", theme::LINE_HI, true).clicked() {
            app.trace_probes = (app.trace_probes + 1).min(tr::PROBES_MAX);
        }
    });
    ui.add_space(2.0);
    widgets::toggle(ui, &mut app.trace_resolve, "反解中间跳主机名（PTR，较慢）");
    widgets::toggle(ui, &mut app.trace_force_system, "强制使用系统 tracert / traceroute");
    ui.add_space(6.0);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = vec2(6.0, 6.0);
        if running {
            if widgets::neon_button(ui, "■  中断跟踪", theme::RED, true).clicked() {
                stop = true;
            }
        } else if widgets::neon_button(ui, "▶  开始跟踪", theme::CYAN, true).clicked() {
            start = true;
        }
        let has = !app.results.trace.is_empty();
        if widgets::neon_button(ui, "清空结果", theme::LINE_HI, has).clicked() {
            app.results.trace.clear();
        }
        if widgets::neon_button(ui, "导出结果", theme::LINE_HI, has).clicked() {
            app.export(Some(Module::Ping));
        }
    });
    if start {
        app.start_trace();
    }
    if stop {
        app.cancel_trace();
    }
    ui.add_space(10.0);

    // ── 结果 ──
    let hops = app.results.trace.clone();
    let reached = hops
        .iter()
        .any(|h| h.state == crate::scan::trace::HopState::Destination);
    let note = format!(
        "{} 跳 · {}",
        hops.len(),
        if reached { "已到达目标" } else { "未到达目标" }
    );
    widgets::section(ui, "逐跳路径", Some(note.as_str()));
    ui.add_space(5.0);
    if hops.is_empty() {
        widgets::empty_state(
            ui,
            180.0,
            "尚无跟踪结果",
            "填写目标后点「开始跟踪」。逐跳探测基于 ICMP TTL；若本机内核不投递差错报文，会自动改用系统命令。",
        );
        return;
    }
    chart_card(ui, "路径与时延", Some("条形长度 = 相对时延"), 24.0 + hops.len().min(30) as f32 * 22.0, |p, r| {
        trace_chart(p, r, &hops);
    });
}

// ───────────────────────────── 子网计算器 ─────────────────────────────

pub fn subnet_view(app: &mut NetBoxApp, ui: &mut Ui) {
    // ── 输入 ──
    widgets::section(ui, "地址与前缀", Some("支持 10.0.0.0/24 · 192.168.1.10/255.255.255.0 · 2001:db8::/64"));
    ui.add_space(4.0);
    let resp = widgets::text_input(
        ui,
        &mut app.subnet_expr,
        "192.168.1.10/24",
        ui.available_width(),
        32.0,
        None,
    );
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = vec2(6.0, 6.0);
        for (label, val) in [
            ("本网段", app.local.suggested_cidr.clone()),
            ("网关/32", format!("{}/32", app.local.gateway)),
            ("回环/8", "127.0.0.0/8".to_string()),
            ("示例 v6", "2001:db8::1/64".to_string()),
        ] {
            if val.trim().is_empty() || val.contains("未知") {
                continue;
            }
            if widgets::neon_button(ui, label, theme::LINE_HI, true).clicked() {
                app.subnet_expr = val;
            }
        }
        if widgets::neon_button(ui, "清空", theme::LINE_HI, true).clicked() {
            app.subnet_expr.clear();
        }
    });
    if resp.changed() {
        app.subnet_split.clear();
    }
    ui.add_space(8.0);

    // ── 计算 ──
    let parsed = crate::core::subnet::parse_query(&app.subnet_expr);
    let info = match &parsed {
        Ok(q) => Some(crate::core::subnet::compute(q.addr, q.prefix, q.had_prefix)),
        Err(_) => None,
    };
    if let Err(e) = &parsed {
        if !app.subnet_expr.trim().is_empty() {
            let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 20.0), Sense::hover());
            draw::txt_mid(ui.painter(), rect.left(), rect.center().y, e, 11.5, theme::AMBER);
            ui.add_space(4.0);
        }
    }
    let Some(i) = info else {
        widgets::empty_state(
            ui,
            150.0,
            "等待输入地址",
            "输入「地址/前缀」即可得到掩码、网络号、可用范围、地址总数与用途标签",
        );
        return;
    };

    // ── 概览磁贴 ──
    let usable_ratio = if i.total == "0" { 0.0 } else { 0.85 };
    let tiles = vec![
        Tile {
            label: "前缀长度",
            value: format!("/{}", i.prefix),
            unit: "",
            hint: if i.had_prefix { "由输入指定" } else { "按有类默认值推导" }.to_string(),
            ratio: f32::from(i.prefix) / if i.addr.is_ipv4() { 32.0 } else { 128.0 },
            accent: theme::CYAN,
        },
        Tile {
            label: "地址总数",
            value: i.total.clone(),
            unit: "个",
            hint: format!("可用 {}", i.usable),
            ratio: usable_ratio,
            accent: theme::BLUE,
        },
        Tile {
            label: "网络地址",
            value: i.net.to_string(),
            unit: "",
            hint: "首地址（不含在网络内时为上一网段）".to_string(),
            ratio: 0.5,
            accent: theme::GREEN,
        },
        Tile {
            label: if i.broadcast.is_some() { "广播地址" } else { "末地址" },
            value: i
                .broadcast
                .map(|b| b.to_string())
                .unwrap_or_else(|| i.last.to_string()),
            unit: "",
            hint: if i.broadcast.is_some() { "IPv4 广播".to_string() } else { "IPv6 无广播".to_string() },
            ratio: 0.5,
            accent: theme::AMBER,
        },
        Tile {
            label: "地址类型",
            value: i.scope.to_string(),
            unit: "",
            hint: i.class_name.to_string(),
            ratio: if i.scope == "公网" { 1.0 } else { 0.4 },
            accent: if i.scope == "公网" { theme::MAGENTA } else { theme::VIOLET },
        },
    ];
    tile_row(ui, &tiles, 5);
    ui.add_space(6.0);

    // ── 明细表 ──
    widgets::section(ui, "网段属性", i.usage);
    ui.add_space(5.0);
    let w = ui.available_width();
    let kv = |ui: &mut Ui, k: &str, v: &str, c: Color32| widgets::kv(ui, w, k, v, c);
    kv(ui, "输入地址", &i.addr.to_string(), theme::TEXT);
    kv(ui, "子网掩码", &i.mask_text, theme::CYAN);
    kv(ui, "反掩码（通配符）", &i.wildcard_text, theme::TEXT_DIM);
    kv(ui, "首个可用", &i.first.to_string(), theme::GREEN);
    kv(ui, "末个可用", &i.last.to_string(), theme::GREEN);
    if let Some(b) = i.broadcast {
        kv(ui, "广播地址", &b.to_string(), theme::AMBER);
    }
    kv(ui, "整数形式（十进制）", &i.int_dec, theme::TEXT_FAINT);
    kv(ui, "整数形式（十六进制）", &i.int_hex, theme::TEXT_FAINT);
    kv(ui, "反向解析名（PTR）", &i.ptr, theme::TEXT_FAINT);
    ui.add_space(4.0);

    // ── 二进制分解 ──
    widgets::section(ui, "二进制分解", Some("掩码中 1 的个数即前缀长度"));
    ui.add_space(4.0);
    let (rect, _) = ui.allocate_exact_size(vec2(w, 18.0 + i.addr_bits.len() as f32 * 16.0), Sense::hover());
    let p = ui.painter();
    let groups = i.addr_bits.len();
    let col_w = (w - 76.0) / groups as f32;
    for (gi, (ab, mb)) in i.addr_bits.iter().zip(i.mask_bits.iter()).enumerate() {
        let x = rect.left() + 76.0 + gi as f32 * col_w;
        draw::txt_mid(p, x, rect.top() + 8.0, ab, 11.0, theme::TEXT);
        draw::txt_mid(p, x, rect.top() + 24.0, mb, 11.0, theme::CYAN);
    }
    draw::txt_mid(p, rect.left(), rect.top() + 8.0, "地址", 11.0, theme::TEXT_FAINT);
    draw::txt_mid(p, rect.left(), rect.top() + 24.0, "掩码", 11.0, theme::TEXT_FAINT);
    // 分隔线标注网络位/主机位边界
    let mut bits_per_group = 8usize;
    if i.addr.is_ipv6() {
        bits_per_group = 16;
    }
    let net_bits = i.prefix as usize;
    let boundary_group = net_bits / bits_per_group;
    if boundary_group < groups {
        let x = rect.left() + 76.0 + boundary_group as f32 * col_w;
        draw::hairline(p, pos2(x, rect.top() + 2.0), pos2(x, rect.top() + 34.0), theme::alpha(theme::AMBER, 200));
    }
    ui.add_space(6.0);

    // ── 提示 ──
    if !i.notes.is_empty() {
        ui.add_space(2.0);
        for n in &i.notes {
            let (r, _) = ui.allocate_exact_size(vec2(w, 16.0), Sense::hover());
            draw::txt_mid(ui.painter(), r.left() + 4.0, r.center().y, format!("· {n}"), 10.5, theme::AMBER);
        }
    }
    ui.add_space(10.0);

    // ── 归属判断 ──
    widgets::section(ui, "归属判断", Some("另一个地址是否落在本网段内"));
    ui.add_space(4.0);
    let mut peer = app
        .remote
        .host
        .clone(); // 不引入新字段：借用主机输入框位置会误导，改用固定提示
    peer.clear();
    let resp = widgets::text_input(ui, &mut app.subnet_peer, "填入另一个 IP（如 192.168.1.200）", w, 30.0, None);
    let _ = resp;
    if !app.subnet_peer.trim().is_empty() {
        match app.subnet_peer.trim().parse::<NetAddr>() {
            Ok(other) => {
                if other.is_ipv4() != i.addr.is_ipv4() {
                    kv(ui, "判定结果", "地址族不一致，无法比较", theme::AMBER);
                } else if crate::core::subnet::contains(i.net, i.prefix, other) {
                    kv(ui, "判定结果", "在同一网段内", theme::GREEN);
                } else {
                    kv(ui, "判定结果", "不在同一网段", theme::RED);
                }
            }
            Err(_) => kv(ui, "判定结果", "无法解析该地址", theme::AMBER),
        }
    }
    ui.add_space(10.0);

    // ── 子网划分 ──
    widgets::section(ui, "子网划分", Some("按更长的前缀切分"));
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = vec2(6.0, 6.0);
        let _ = widgets::text_input(ui, &mut app.subnet_split, "目标前缀（如 26）", 160.0, 30.0, None);
        if widgets::neon_button(ui, "切分", theme::CYAN, true).clicked() {
            app.subnet_split_result = app.subnet_split.trim().to_string();
        }
        if widgets::neon_button(ui, "清除", theme::LINE_HI, true).clicked() {
            app.subnet_split_result.clear();
        }
    });
    let want = app.subnet_split_result.trim().parse::<u8>();
    match want {
        Ok(new_prefix) => {
            if new_prefix > i.prefix {
                let (count, rows) = crate::core::subnet::partition(i.net, i.prefix, new_prefix, 64);
                ui.add_space(4.0);
                kv(ui, "子网数量", &count, theme::CYAN);
                ui.add_space(4.0);
                let t = Table::new(vec![
                    ("序号", 46.0, true),
                    ("网络地址", 140.0, false),
                    ("首个可用", 140.0, false),
                    ("末个可用", 140.0, false),
                    ("广播地址", 130.0, false),
                    ("可用数", 76.0, true),
                ]);
                let tw = ui.available_width();
                t.header(ui, tw, "subnet_split", &mut widgets::TableState::default());
                for (k, r) in rows.iter().enumerate() {
                    t.row(ui, tw, k, 21.0, |p, c, _| {
                        Table::cell_text(p, &c[0], &r.index.to_string(), 11.0, theme::TEXT_FAINT, true, true);
                        Table::cell_text(p, &c[1], &r.net.to_string(), 11.5, theme::TEXT, false, true);
                        Table::cell_text(p, &c[2], &r.first.to_string(), 11.5, theme::GREEN, false, true);
                        Table::cell_text(p, &c[3], &r.last.to_string(), 11.5, theme::GREEN, false, true);
                        // IPv6 没有广播地址：如实显示破折号，而不是留空让人以为是数据缺失
                        let bc = r
                            .broadcast
                            .map(|b| b.to_string())
                            .unwrap_or_else(|| "—".to_string());
                        Table::cell_text(p, &c[4], &bc, 11.5, theme::AMBER, false, true);
                        Table::cell_text(p, &c[5], &r.usable, 11.5, theme::TEXT_DIM, true, true);
                    });
                }
                if rows.len() < count.parse::<usize>().unwrap_or(rows.len()) {
                    ui.add_space(3.0);
                    let (rr, _) = ui.allocate_exact_size(vec2(tw, 16.0), Sense::hover());
                    draw::txt_left(
                        ui.painter(),
                        rr.left(),
                        rr.top(),
                        format!("… 共 {count} 个子网，此处仅显示前 {} 个", rows.len()),
                        10.0,
                        theme::TEXT_FAINT,
                    );
                }
            } else {
                ui.add_space(4.0);
                kv(ui, "提示", "目标前缀必须大于当前前缀", theme::AMBER);
            }
        }
        Err(_) => {
            if !app.subnet_split.trim().is_empty() {
                ui.add_space(4.0);
                kv(ui, "提示", "目标前缀应为数字", theme::AMBER);
            }
        }
    }
}

// ───────────────────────────── 远程会话 ─────────────────────────────

/// ANSI 256 色 → 屏幕颜色。
///
/// 0–15 为传统终端色（这里取一组在深色底上对比度合适的取值，而非标准
/// VGA 的刺眼原色）；16–231 为 6×6×6 色立方；232–255 为灰阶。
fn ansi_color(i: u8) -> Color32 {
    const BASE: [(u8, u8, u8); 16] = [
        (0x2b, 0x30, 0x38), // 0 黑（抬亮，避免与背景融为一体）
        (0xe5, 0x6b, 0x6b), // 1 红
        (0x7c, 0xd4, 0x8a), // 2 绿
        (0xe0, 0xb9, 0x5c), // 3 黄
        (0x6c, 0x9e, 0xe8), // 4 蓝
        (0xc0, 0x7c, 0xdc), // 5 紫
        (0x5c, 0xc8, 0xd0), // 6 青
        (0xd6, 0xe4, 0xf2), // 7 白
        (0x5a, 0x62, 0x70), // 8 亮黑
        (0xff, 0x8b, 0x8b), // 9 亮红
        (0x9c, 0xe8, 0xa8), // 10 亮绿
        (0xfb, 0xbf, 0x24), // 11 亮黄
        (0x8a, 0xb8, 0xff), // 12 亮蓝
        (0xd8, 0xa0, 0xf0), // 13 亮紫
        (0x7c, 0xe0, 0xe8), // 14 亮青
        (0xff, 0xff, 0xff), // 15 亮白
    ];
    match i {
        0..=15 => {
            let (r, g, b) = BASE[i as usize];
            Color32::from_rgb(r, g, b)
        }
        16..=231 => {
            let n = i - 16;
            let r = n / 36;
            let g = (n % 36) / 6;
            let b = n % 6;
            let f = |v: u8| if v == 0 { 0u8 } else { 55 + v * 40 };
            Color32::from_rgb(f(r), f(g), f(b))
        }
        _ => {
            let v = 8 + (i - 232) * 10;
            Color32::from_rgb(v, v, v)
        }
    }
}

fn term_fg(c: crate::core::term::TermColor) -> Color32 {
    use crate::core::term::TermColor;
    match c {
        TermColor::Default => theme::TEXT,
        TermColor::Indexed(i) => ansi_color(i),
        TermColor::Rgb(r, g, b) => Color32::from_rgb(r, g, b),
    }
}

fn term_bg(c: crate::core::term::TermColor) -> Color32 {
    use crate::core::term::TermColor;
    match c {
        TermColor::Default => theme::SUNKEN,
        TermColor::Indexed(i) => ansi_color(i),
        TermColor::Rgb(r, g, b) => Color32::from_rgb(r, g, b),
    }
}

/// 把 egui 按键映射成终端字节序列。
///
/// 方向键等采用 xterm 的 CSI 形式；若远端开启了"应用光标键"模式
/// （`?1h`，Telnet 协商或 shell 自己设置），则改用 SS3 形式 ——
/// 这正是 `vim` / `less` 在两种终端下方向键行为不同的原因。
fn key_to_bytes(key: egui::Key, app_cursor: bool) -> Option<&'static str> {
    use egui::Key;
    let arrow = |csi: &'static str, ss3: &'static str| if app_cursor { ss3 } else { csi };
    Some(match key {
        Key::ArrowUp => arrow("\x1b[A", "\x1bOA"),
        Key::ArrowDown => arrow("\x1b[B", "\x1bOB"),
        Key::ArrowRight => arrow("\x1b[C", "\x1bOC"),
        Key::ArrowLeft => arrow("\x1b[D", "\x1bOD"),
        Key::Home => arrow("\x1b[H", "\x1bOH"),
        Key::End => arrow("\x1b[F", "\x1bOF"),
        Key::Enter => "\r",
        Key::Tab => "\t",
        Key::Backspace => "\x7f",
        Key::Delete => "\x1b[3~",
        Key::Insert => "\x1b[2~",
        Key::PageUp => "\x1b[5~",
        Key::PageDown => "\x1b[6~",
        Key::Escape => "\x1b",
        _ => return None,
    })
}

/// Ctrl + 字母 → 控制字节（Ctrl-A = 0x01 … Ctrl-Z = 0x1a）。
fn ctrl_byte(key: egui::Key) -> Option<u8> {
    use egui::Key;
    let v = match key {
        Key::A => 1,
        Key::B => 2,
        Key::C => 3,
        Key::D => 4,
        Key::E => 5,
        Key::F => 6,
        Key::G => 7,
        Key::H => 8,
        Key::I => 9,
        Key::J => 10,
        Key::K => 11,
        Key::L => 12,
        Key::M => 13,
        Key::N => 14,
        Key::O => 15,
        Key::P => 16,
        Key::Q => 17,
        Key::R => 18,
        Key::S => 19,
        Key::T => 20,
        Key::U => 21,
        Key::V => 22,
        Key::W => 23,
        Key::X => 24,
        Key::Y => 25,
        Key::Z => 26,
        _ => return None,
    };
    Some(v)
}

/// 绘制终端网格。
///
/// 性能要点：**按行合并同色相邻格**再绘制，而不是逐格调用 `Painter::text`。
/// 一个 100×30 的屏有 3000 格，逐格绘制在滚动输出下会明显掉帧；
/// 合并后典型情况下每行只有 1–3 段。
fn paint_terminal(
    p: &egui::Painter,
    rect: Rect,
    term: &crate::core::term::Term,
    scroll: usize,
    font_size: f32,
    ch_w: f32,
    ch_h: f32,
) {
    p.rect_filled(rect, egui::CornerRadius::same(3), theme::SUNKEN);
    let font = theme::mono(font_size);
    let max_rows = ((rect.height() / ch_h).floor() as usize).max(1);

    for (ri, line) in term.window(scroll).enumerate().take(max_rows) {
        let y = rect.top() + ri as f32 * ch_h;
        // ① 背景段
        let mut ci = 0usize;
        while ci < line.len() {
            let bg = line[ci].style.bg;
            let start = ci;
            while ci < line.len() && line[ci].style.bg == bg {
                ci += 1;
            }
            if bg != crate::core::term::TermColor::Default {
                let x0 = rect.left() + start as f32 * ch_w;
                let x1 = rect.left() + ci as f32 * ch_w;
                let fill = if line[start].style.inverse {
                    term_fg(line[start].style.underline.then(|| bg).unwrap_or(bg))
                } else {
                    term_bg(bg)
                };
                p.rect_filled(
                    Rect::from_min_max(pos2(x0, y), pos2(x1.min(rect.right()), y + ch_h)),
                    egui::CornerRadius::ZERO,
                    theme::alpha(fill, 235),
                );
            }
        }
        // ② 文本段（按前景色 + 粗体分组）
        let mut ci = 0usize;
        while ci < line.len() {
            let st = line[ci].style;
            let start = ci;
            let mut text = String::new();
            while ci < line.len() && line[ci].style == st {
                if !line[ci].cont && line[ci].ch != ' ' {
                    text.push(line[ci].ch);
                } else if line[ci].cont {
                    // 宽字符的第二格：跳过（字形本身已占两格宽）
                } else {
                    text.push(' ');
                }
                ci += 1;
            }
            if text.trim().is_empty() {
                continue;
            }
            let fg = term_fg(st.fg);
            let fg = if st.inverse { term_bg(st.bg) } else { fg };
            let color = if st.dim { theme::alpha(fg, 160) } else { fg };
            let mut f = font.clone();
            if st.bold {
                f.size += 0.5;
            }
            let x0 = rect.left() + start as f32 * ch_w;
            p.text(pos2(x0, y), Align2::LEFT_TOP, &text, f, color);
            if st.underline || st.strike {
                let w = text.chars().count() as f32 * ch_w;
                let ly = if st.strike { y + ch_h * 0.55 } else { y + ch_h - 1.5 };
                draw::hairline(p, pos2(x0, ly), pos2(x0 + w, ly), color);
            }
        }
    }
    p.rect_stroke(
        rect,
        egui::CornerRadius::same(3),
        egui::Stroke::new(1.0, theme::alpha(theme::LINE_HI, 180)),
        egui::StrokeKind::Inside,
    );
}

pub fn remote_view(app: &mut NetBoxApp, ui: &mut Ui) {
    use crate::core::session::SessionKind;
    use crate::core::term::{char_width, COLS_MAX, COLS_MIN, ROWS_MAX, ROWS_MIN};

    let mut connect = false;
    let mut disconnect = false;
    let mut clear = false;

    // ── 连接参数 ──
    widgets::section(ui, "会话参数", Some("Telnet 为明文协议；SSH 使用内建自研协议栈"));
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = vec2(6.0, 6.0);
        let changed = widgets::segmented(
            ui,
            &mut app.remote.kind,
            &[(SessionKind::Ssh, "SSH"), (SessionKind::Telnet, "Telnet")],
        );
        if changed {
            let k = app.remote.kind;
            app.remote.set_kind(k);
            app.remote.push_note(format!("已切换协议：{}", k.label()));
        }
    });
    ui.add_space(4.0);
    let w = ui.available_width();
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing = vec2(6.0, 0.0);
        let host_w = (w - 130.0).max(200.0);
        let _ = widgets::text_input(ui, &mut app.remote.host, "10.0.0.1 或 交换机主机名", host_w, 30.0, None);
        let _ = widgets::text_input(ui, &mut app.remote.port_text, "22", 110.0, 30.0, None);
    });
    ui.add_space(4.0);
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing = vec2(6.0, 0.0);
        let uw = ((w - 6.0) * 0.4).max(120.0);
        let _ = widgets::text_input(ui, &mut app.remote.user, "用户名", uw, 30.0, None);
        let _ = widgets::text_input(ui, &mut app.remote.password, "口令（不落盘）", w - uw - 6.0, 30.0, None);
    });
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = vec2(6.0, 6.0);
        let connected = app.remote.connected();
        if connected {
            if widgets::neon_button(ui, "■  断开", theme::RED, true).clicked() {
                disconnect = true;
            }
        } else if widgets::neon_button(ui, "▶  连接", theme::CYAN, true).clicked() {
            connect = true;
        }
        if widgets::neon_button(ui, "清屏", theme::LINE_HI, true).clicked() {
            clear = true;
        }
        if widgets::neon_button(ui, "导出会话", theme::GREEN, !app.remote.text().trim().is_empty()).clicked() {
            app.export(Some(Module::Remote));
        }
        let (sr, _) = ui.allocate_exact_size(vec2((w - 360.0).max(120.0), 26.0), Sense::hover());
        let color = if connected {
            theme::GREEN
        } else if app.remote.status.contains("失败") {
            theme::RED
        } else {
            theme::TEXT_FAINT
        };
        draw::txt_right(
            ui.painter(),
            sr.right(),
            sr.center().y,
            app.remote.status.clone(),
            11.0,
            color,
        );
    });
    ui.add_space(6.0);

    if connect {
        app.start_remote();
    }
    if disconnect {
        app.stop_remote();
    }
    if clear {
        app.remote.clear_screen();
    }

    // ── 终端 ──
    let font_size = 12.0f32;
    let ch_h = font_size * 1.32;
    let probe_font = theme::mono(font_size);
    let ch_w = (ui
        .painter()
        .layout_no_wrap("M".to_string(), probe_font, Color32::WHITE)
        .size()
        .x)
        .max(4.0);

    // 预留底部输入行与诊断区的高度
    let reserved = 118.0f32;
    let term_h = (ui.available_height() - reserved).max(120.0);
    let cols = (((w - 8.0) / ch_w).floor() as usize).clamp(COLS_MIN, COLS_MAX);
    let rows = ((term_h / ch_h).floor() as usize).clamp(ROWS_MIN, ROWS_MAX);

    if app.remote.resize(cols, rows) {
        app.remote.notify_resize();
    }

    let (rect, resp) = ui.allocate_exact_size(vec2(w, rows as f32 * ch_h), Sense::click());
    if resp.clicked() {
        app.remote_focus = true;
    }
    let scroll = app.remote.scroll;
    paint_terminal(ui.painter(), rect, &app.remote.term, scroll, font_size, ch_w, ch_h);

    // 光标
    if let Some((cr, cc)) = app.remote.term.cursor_in_window(scroll) {
        if app.remote.term.cursor_visible && app.remote_focus {
            let x = rect.left() + cc as f32 * ch_w;
            let y = rect.top() + cr as f32 * ch_h;
            ui.painter().rect_filled(
                Rect::from_min_size(pos2(x, y), vec2(ch_w.max(6.0), ch_h)),
                egui::CornerRadius::ZERO,
                theme::alpha(theme::CYAN, 90),
            );
        }
    }
    // 滚动指示
    let maxs = app.remote.term.max_scroll();
    if maxs > 0 {
        let ratio = 1.0 - (scroll as f32 / maxs as f32).clamp(0.0, 1.0);
        let bar = Rect::from_min_max(
            pos2(rect.right() - 3.0, rect.top() + 2.0),
            pos2(rect.right() - 1.0, rect.bottom() - 2.0),
        );
        draw::bar(ui.painter(), bar, ratio, theme::alpha(theme::CYAN, 160));
    }

    // ── 键盘输入 ──
    if app.remote_focus && app.remote.ready {
        let (texts, keys, ctrls) = ui.input(|i| {
            let mut texts: Vec<String> = Vec::new();
            let mut keys: Vec<egui::Key> = Vec::new();
            let mut ctrls: Vec<egui::Key> = Vec::new();
            for ev in &i.events {
                match ev {
                    egui::Event::Text(t) => texts.push(t.clone()),
                    egui::Event::Key {
                        key,
                        pressed: true,
                        modifiers,
                        ..
                    } => {
                        if modifiers.ctrl {
                            ctrls.push(*key);
                        } else if modifiers.command && *key != egui::Key::A {
                            // Ctrl 组合键在部分平台上以 command 上报
                            ctrls.push(*key);
                        } else {
                            keys.push(*key);
                        }
                    }
                    _ => {}
                }
            }
            (texts, keys, ctrls)
        });

        let app_cursor = app.remote.term.app_cursor_keys;
        for k in keys {
            // 翻页键留给本地滚动
            match k {
                egui::Key::PageUp => {
                    app.remote.scroll_by(10);
                    continue;
                }
                egui::Key::PageDown => {
                    app.remote.scroll_by(-10);
                    continue;
                }
                _ => {}
            }
            if let Some(bytes) = key_to_bytes(k, app_cursor) {
                if k == egui::Key::Enter {
                    app.remote.scroll = 0;
                }
                app.remote.send(bytes.as_bytes().to_vec());
            }
        }
        for k in ctrls {
            if let Some(b) = ctrl_byte(k) {
                app.remote.send(vec![b]);
            }
        }
        for t in texts {
            if t.is_empty() || t.chars().all(|c| c.is_control()) {
                continue;
            }
            app.remote.scroll = 0;
            app.remote.send(t.into_bytes());
        }
        // 说明：**不**在此调用 `request_focus`。终端区靠 `remote_focus` 标志自管焦点，
        // 若强行把 egui 的焦点抢过来，底部「整行输入」框将永远拿不到光标。
    }

    ui.add_space(4.0);

    // ── 输入行与快捷键 ──
    let mut send_line = false;
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing = vec2(6.0, 0.0);
        let line_w = (ui.available_width() - 250.0).max(160.0);
        let resp = widgets::text_input(ui, &mut app.remote.editor_input, "在此输入整行命令，回车发送", line_w, 30.0, None);
        if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
            send_line = true;
        }
        if widgets::neon_button(ui, "发送", theme::CYAN, app.remote.ready).clicked() {
            send_line = true;
        }
        for (label, byte, color) in [
            ("Ctrl-C", 3u8, theme::RED),
            ("Ctrl-D", 4, theme::AMBER),
            ("Ctrl-Z", 26, theme::AMBER),
            ("Tab", 9, theme::LINE_HI),
        ] {
            if widgets::neon_button(ui, label, color, app.remote.ready).clicked() {
                app.remote.send(vec![byte]);
            }
        }
    });
    if send_line {
        app.remote.submit_input();
    }
    ui.add_space(4.0);

    // ── 诊断 ──
    let notes = app.remote.notes.len();
    if notes > 0 {
        let (r, _) = ui.allocate_exact_size(vec2(w, 46.0), Sense::hover());
        let p = ui.painter();
        p.rect_filled(r, egui::CornerRadius::same(3), theme::alpha(theme::CARD, 200));
        let show = 3usize.min(notes);
        for (i, n) in app.remote.notes.iter().rev().take(show).enumerate() {
            let one = draw::fit_text(p, n, theme::prop(10.0), w - 16.0);
            draw::txt_left(p, r.left() + 8.0, r.top() + 4.0 + i as f32 * 14.0, one, 10.0, theme::TEXT_FAINT);
        }
    }
    let _ = char_width;
}

pub fn settings_panel(app: &mut NetBoxApp, ui: &mut Ui) {
    egui::ScrollArea::vertical()
        .id_salt("nb_settings_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 26.0), Sense::hover());
            {
                let p = ui.painter();
                draw::accent_tick(p, pos2(rect.left(), rect.center().y - 8.0), theme::CYAN);
                draw::txt_mid(p, rect.left() + 9.0, rect.center().y, "设置", 14.5, theme::TEXT);
                draw::txt_right(p, rect.right(), rect.center().y, "改动即时生效", 10.0, theme::TEXT_FAINT);
            }
            ui.add_space(6.0);
            widgets::divider(ui);
            ui.add_space(4.0);

            // ── 性能与范围 ──
            widgets::section(ui, "性能与范围", None);
            ui.add_space(4.0);
            let mut conc = app.settings.concurrency as i64;
            stepper(ui, "并发线程", &mut conc, 1, 512, 8, "");
            app.settings.concurrency = conc.clamp(1, 512) as usize;

            let mut hl = app.settings.host_limit as i64;
            stepper(ui, "主机上限", &mut hl, 16, 65536, 256, "台");
            app.settings.host_limit = hl.clamp(16, 65536) as usize;

            ui.add_space(8.0);
            widgets::divider(ui);
            ui.add_space(4.0);

            // ── Ping 探测 ──
            widgets::section(ui, "Ping 探测", Some("ICMP · TCP 兜底"));
            ui.add_space(4.0);
            let mut c = app.settings.ping.count as i64;
            stepper(ui, "探测次数", &mut c, 1, 20, 1, "次");
            app.settings.ping.count = c.clamp(1, 20) as u16;

            let mut to = app.settings.ping.timeout_ms as i64;
            stepper(ui, "单次超时", &mut to, 100, 10000, 100, "ms");
            app.settings.ping.timeout_ms = to.clamp(100, 10000) as u64;

            let mut pl = app.settings.ping.payload as i64;
            stepper(ui, "载荷长度", &mut pl, 8, 1024, 8, "字节");
            app.settings.ping.payload = pl.clamp(8, 1024) as usize;

            let mut iv = app.settings.ping.interval_ms as i64;
            stepper(ui, "发包间隔", &mut iv, 20, 2000, 20, "ms");
            app.settings.ping.interval_ms = iv.clamp(20, 2000) as u64;

            ui.add_space(2.0);
            widgets::toggle(ui, &mut app.settings.ping.tcp_fallback, "ICMP 无响应时用 TCP 兜底判定存活");
            widgets::toggle(ui, &mut app.settings.ping.resolve_names, "反向解析主机名（PTR）");
            ui.add_space(4.0);

            let (lr, _) = ui.allocate_exact_size(vec2(ui.available_width(), 18.0), Sense::hover());
            draw::txt_mid(
                ui.painter(),
                lr.left(),
                lr.center().y,
                "TCP 兜底端口",
                11.0,
                theme::TEXT_FAINT,
            );
            ui.add_space(2.0);
            let resp = widgets::text_input(
                ui,
                &mut app.tcp_ports_text,
                "445,139,80,443,22",
                ui.available_width(),
                30.0,
                None,
            );
            if resp.changed() {
                let parsed = crate::core::target::parse_port_list(&app.tcp_ports_text);
                if !parsed.is_empty() {
                    app.settings.ping.tcp_probe_ports = parsed;
                }
            }

            ui.add_space(8.0);
            widgets::divider(ui);
            ui.add_space(4.0);

            // ── 长 Ping 监测 ──
            widgets::section(ui, "长 Ping 监测", Some("时延 / 丢包连续采样"));
            ui.add_space(4.0);
            let mut lim = app.monitor.limit() as i64;
            // 上限跨度由 1..=32 扩到 1..=128 后，固定步长 2 要点近 60 次才到顶。
            // 按当前量级自适应步长：从默认 24 到 128 只需 4 次点击。
            let mstep = if lim >= 64 {
                16
            } else if lim >= 24 {
                8
            } else {
                2
            };
            stepper(ui, "同时监测上限", &mut lim, 1, HOST_CEIL as i64, mstep, "个");
            app.monitor.set_limit(lim.max(1) as usize);

            let mut miv = app.monitor.interval_ms as i64;
            stepper(ui, "采样周期", &mut miv, INTERVAL_MIN_MS as i64, INTERVAL_MAX_MS as i64, 100, "ms");
            app.monitor.interval_ms = miv.clamp(INTERVAL_MIN_MS as i64, INTERVAL_MAX_MS as i64) as u64;

            let mut mto = app.monitor.timeout_ms as i64;
            stepper(ui, "单次超时", &mut mto, TIMEOUT_MIN_MS as i64, TIMEOUT_MAX_MS as i64, 100, "ms");
            app.monitor.timeout_ms = mto.clamp(TIMEOUT_MIN_MS as i64, TIMEOUT_MAX_MS as i64) as u64;

            let mut mpl = app.monitor.payload as i64;
            stepper(ui, "载荷长度", &mut mpl, 8, 1024, 8, "字节");
            app.monitor.payload = mpl.clamp(8, 1024) as usize;

            ui.add_space(2.0);
            widgets::toggle(
                ui,
                &mut app.monitor.tcp_fallback,
                "ICMP 无响应时用 TCP 兜底（会把丢包显示为高时延）",
            );
            ui.add_space(4.0);
            let (mr, _) = ui.allocate_exact_size(vec2(ui.available_width(), 38.0), Sense::hover());
            draw::txt_left(
                ui.painter(),
                mr.left(),
                mr.top() + 1.0,
                "每目标一条独立线程，单目标保留最近 240 个样本；停止操作为异步，最长 1 秒内生效。",
                10.5,
                theme::TEXT_FAINT,
            );
            // 主动说明"采得多、画得少"是有意为之：不说清就会被误读成「数据丢了」。
            draw::txt_left(
                ui.painter(),
                mr.left(),
                mr.top() + 17.0,
                format!(
                    "叠加曲线最多同时绘制 {VISIBLE_CAP} 条；超出的目标照常采样，可在图例点选显示。"
                ),
                10.5,
                theme::TEXT_FAINT,
            );

            ui.add_space(8.0);
            widgets::divider(ui);
            ui.add_space(4.0);

            // ── 端口扫描 ──
            let port_n = app.settings.resolved_ports().len();
            widgets::section(ui, "端口扫描", Some(&format!("{port_n} 个端口")));
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = vec2(6.0, 6.0);
                widgets::segmented(
                    ui,
                    &mut app.settings.port.preset,
                    &[
                        (PortPreset::Common24, "常用 24"),
                        (PortPreset::Top100, "Top 100"),
                        (PortPreset::Range1024, "1-1024"),
                        (PortPreset::Range10000, "1-10000"),
                        (PortPreset::Full, "全端口"),
                        (PortPreset::Custom, "自定义"),
                    ],
                );
            });
            ui.add_space(4.0);
            let _ = widgets::text_input(
                ui,
                &mut app.settings.port.custom_ports,
                "80,443,1-1024",
                ui.available_width(),
                46.0,
                Some(2),
            );
            let mut pto = app.settings.port.timeout_ms as i64;
            stepper(ui, "单端口超时", &mut pto, 50, 5000, 50, "ms");
            app.settings.port.timeout_ms = pto.clamp(50, 5000) as u64;
            widgets::toggle(ui, &mut app.settings.port.grab_banner, "对开放端口抓取 Banner（服务指纹）");

            ui.add_space(8.0);
            widgets::divider(ui);
            ui.add_space(4.0);

            // ── 服务发现 ──
            widgets::section(ui, "服务发现", None);
            ui.add_space(4.0);
            let mut sto = app.settings.service_timeout_ms as i64;
            stepper(ui, "服务超时", &mut sto, 100, 10000, 100, "ms");
            app.settings.service_timeout_ms = sto.clamp(100, 10000) as u64;
            widgets::toggle(ui, &mut app.settings.lan_discovery, "启用 SSDP / mDNS 广播发现");

            ui.add_space(8.0);
            widgets::divider(ui);
            ui.add_space(4.0);

            // ── 权限 ──
            widgets::section(ui, "权限与深度模式", None);
            ui.add_space(4.0);
            let (hr, _) = ui.allocate_exact_size(vec2(ui.available_width(), 32.0), Sense::hover());
            draw::txt_left(ui.painter(), hr.left(), hr.top() + 2.0, crate::sys::elevated_hint(), 10.5, theme::TEXT_FAINT);
            widgets::toggle(ui, &mut app.settings.deep_mode, "深度模式（原始套接字）");
            ui.add_space(4.0);
            if app.local.elevated {
                let (er, _) = ui.allocate_exact_size(vec2(ui.available_width(), 20.0), Sense::hover());
                draw::txt_mid(ui.painter(), er.left(), er.center().y, "已具备管理员 / root 权限", 11.0, theme::GREEN);
            } else if widgets::neon_button(ui, "以管理员身份重启", theme::AMBER, true).clicked() {
                app.elevate();
            }

            ui.add_space(8.0);
            widgets::divider(ui);
            ui.add_space(4.0);

            // ── 导出 ──
            widgets::section(ui, "结果导出", Some("TXT · UTF-8"));
            ui.add_space(4.0);
            let _ = widgets::text_input(
                ui,
                &mut app.settings.export_dir,
                "留空则导出到程序目录 / NetBox-Reports",
                ui.available_width(),
                30.0,
                None,
            );
            ui.add_space(2.0);
            widgets::toggle(ui, &mut app.settings.export_bom, "写入 UTF-8 BOM（记事本 / Excel 识别中文）");
            ui.add_space(5.0);
            let has = app.has_results();
            let mut do_all = false;
            let mut do_cur = false;
            let mut do_open = false;
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = vec2(6.0, 6.0);
                if widgets::neon_button(ui, "导出全部结果", theme::GREEN, has).clicked() {
                    do_all = true;
                }
                if widgets::neon_button(ui, "导出当前视图", theme::CYAN, has).clicked() {
                    do_cur = true;
                }
                if widgets::neon_button(ui, "打开目录", theme::LINE_HI, true).clicked() {
                    do_open = true;
                }
            });
            if do_all {
                app.export(None);
            }
            if do_cur {
                let scope = match app.module {
                    Module::Dashboard => None,
                    other => Some(other),
                };
                app.export(scope);
            }
            if do_open {
                app.reveal_export();
            }

            ui.add_space(8.0);
            widgets::divider(ui);
            ui.add_space(4.0);

            // ── 关于 ──
            widgets::section(ui, "关于", None);
            ui.add_space(4.0);
            let w = ui.available_width();
            widgets::kv(ui, w, "产品", APP_NAME, theme::CYAN);
            widgets::kv(ui, w, "版本", APP_VERSION, theme::TEXT_DIM);
            widgets::kv(ui, w, "版权单位", COMPANY, theme::TEXT_DIM);
            widgets::kv(ui, w, "版权年份", COPYRIGHT_SINCE, theme::TEXT_DIM);
            widgets::kv(ui, w, "开源许可", APP_LICENSE, theme::GREEN);
            widgets::kv(ui, w, "平台", crate::sys::platform_name(), theme::TEXT_DIM);
            widgets::kv(ui, w, "架构", std::env::consts::ARCH, theme::TEXT_DIM);
            widgets::kv(ui, w, "图形后端", "glow (OpenGL 3.1+)", theme::TEXT_DIM);
            widgets::kv(
                ui,
                w,
                "中文字体",
                app.font_note.as_deref().unwrap_or("内置回退"),
                if app.font_note.is_some() { theme::GREEN } else { theme::AMBER },
            );

            // OUI 词库规模：让使用者能直接判断「未收录」是数据边界还是输入问题
            let db = crate::scan::oui::stats();
            widgets::kv(
                ui,
                w,
                "厂商词库",
                &format!("{} 条", db.total()),
                theme::TEXT_DIM,
            );
            widgets::kv(
                ui,
                w,
                "词库构成",
                &format!("MA-L {} · MA-M {} · MA-S {}", db.ma_l, db.ma_m, db.ma_s),
                theme::TEXT_FAINT,
            );
            widgets::kv(
                ui,
                w,
                "去重厂商",
                &format!("{} 家", db.unique_names),
                theme::TEXT_FAINT,
            );
            ui.add_space(4.0);
            ui.scope(|ui| {
                let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 28.0), Sense::hover());
                draw::txt_left(
                    ui.painter(),
                    rect.left(),
                    rect.top() + 2.0,
                    "厂商数据来源：IEEE 官方 OUI 注册库（MA-L / MA-M / MA-S）",
                    10.0,
                    theme::TEXT_FAINT,
                );
                draw::txt_left(
                    ui.painter(),
                    rect.left(),
                    rect.top() + 15.0,
                    "Copyright (C) 2026 佛山市燊霖数智科技有限公司 · 以 MIT 协议开源",
                    10.0,
                    theme::TEXT_FAINT,
                );
            });
            ui.add_space(6.0);
            if widgets::neon_button(ui, "关闭设置", theme::LINE_HI, true).clicked() {
                app.show_settings = false;
            }
        });
}

// ───────────────────────────── 数值步进器 ─────────────────────────────

/// 标签 + 值显示 + 「−」「+」按钮的一行步进器。
///
/// 刻意不用 `egui::Slider` / `DragValue`：一是默认控件套不上本主题的霓虹描边，
/// 二是步进器能保证取值永远落在合法区间内（拖动类控件容易越界或跳变）。
fn stepper(ui: &mut Ui, label: &str, value: &mut i64, min: i64, max: i64, step: i64, unit: &str) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing = vec2(6.0, 0.0);
        let avail = ui.available_width();
        let lw = (avail * 0.40).clamp(84.0, 132.0);
        let (lr, _) = ui.allocate_exact_size(vec2(lw, 26.0), Sense::hover());
        draw::txt_mid(ui.painter(), lr.left(), lr.center().y, label, 11.5, theme::TEXT_DIM);

        if widgets::neon_button(ui, "−", theme::LINE_HI, *value > min).clicked() {
            *value = (*value - step).max(min);
        }

        let (vr, _) = ui.allocate_exact_size(vec2(82.0, 26.0), Sense::hover());
        {
            let p = ui.painter();
            draw::round_rect(p, vr, theme::R_CTRL, theme::SUNKEN, Some((1.0, theme::LINE_HI)));
            draw::txt_mono(
                p,
                pos2(vr.right() - 8.0, vr.center().y),
                Align2::RIGHT_CENTER,
                value.to_string(),
                12.0,
                theme::CYAN,
            );
            if !unit.is_empty() {
                draw::txt_mid(p, vr.left() + 7.0, vr.center().y, unit, 10.0, theme::TEXT_FAINT);
            }
        }

        if widgets::neon_button(ui, "+", theme::CYAN, *value < max).clicked() {
            *value = (*value + step).min(max);
        }
    });
    ui.add_space(2.0);
}

#[cfg(test)]
mod tests {
    use super::{hsv_to_color, mon_color, Color32};
    use crate::core::monitor::VISIBLE_CAP;

    /// 曲线配色在**目标规模上限**内必须两两可分。
    ///
    /// 本测试专门钉住被替换掉的旧方案：原先「8 色定表 + 取模」在第 9 个目标起就撞色，
    /// **12 个目标时最小 RGB 距离为 0**（8 个唯一色、4 对完全同色），图例再全也认不出
    /// 哪条是哪条。现方案在 24 条时最差约 31（距离平方 ≈ 985）。
    ///
    /// 阈值取 800 而非实测值 985 是留取整余量；它仍能同时挡住两种退化：
    /// 退回取模（0），以及取消明暗交替（约 400）。
    #[test]
    fn mon_colors_stay_distinguishable_up_to_visible_cap() {
        let n = VISIBLE_CAP;
        let cs: Vec<_> = (0..n).map(mon_color).collect();
        let mut seen = std::collections::HashSet::new();
        for (i, c) in cs.iter().enumerate() {
            assert!(
                seen.insert((c.r(), c.g(), c.b())),
                "第 {i} 个目标的配色与前面某条重复"
            );
        }
        for i in 0..n {
            for j in (i + 1)..n {
                let (a, b) = (cs[i], cs[j]);
                let d: i32 = (a.r() as i32 - b.r() as i32).pow(2)
                    + (a.g() as i32 - b.g() as i32).pow(2)
                    + (a.b() as i32 - b.b() as i32).pow(2);
                assert!(
                    d >= 800,
                    "第 {i} 与第 {j} 个目标配色过近（距离平方 {d}）—— 图上难以区分"
                );
            }
        }
    }

    /// 起点色相应偏青蓝（贴合主题青），且相邻序号不得同色。
    ///
    /// 「颜色不依赖总数」无需在此断言 —— 它是**签名决定的**：`mon_color` 只收序号，
    /// 拿不到总数，因此不可能像"按总数均分色相"那样每加一个目标就全图重排颜色。
    #[test]
    fn mon_color_start_is_cyan_and_neighbors_differ() {
        let c0 = mon_color(0);
        assert!(c0.b() > c0.r(), "起点应偏青蓝，实际 {c0:?}");
        assert!(c0.g() > c0.r(), "起点应偏青蓝，实际 {c0:?}");
        for i in 1..VISIBLE_CAP {
            assert_ne!(mon_color(i - 1), mon_color(i), "第 {i} 个与上一个同色");
        }
    }

    /// 灰阶是"分不清"的极端形态：任何一条曲线都不该退化成灰。
    #[test]
    fn mon_colors_are_not_gray() {
        for i in 0..VISIBLE_CAP {
            let c = mon_color(i);
            let max = c.r().max(c.g()).max(c.b());
            let min = c.r().min(c.g()).min(c.b());
            assert!(max - min > 40, "第 {i} 个目标配色过于接近灰（{c:?}）");
        }
    }

    /// HSV 换算的基本正确性：基色处应精确命中，且色相在 360° 处循环回 0°。
    #[test]
    fn hsv_to_color_hits_primaries() {
        let rgb = |r, g, b| Color32::from_rgb(r, g, b);
        assert_eq!(hsv_to_color(0.0, 1.0, 1.0), rgb(255, 0, 0));
        assert_eq!(hsv_to_color(120.0, 1.0, 1.0), rgb(0, 255, 0));
        assert_eq!(hsv_to_color(240.0, 1.0, 1.0), rgb(0, 0, 255));
        assert_eq!(hsv_to_color(360.0, 1.0, 1.0), hsv_to_color(0.0, 1.0, 1.0));
    }
}
