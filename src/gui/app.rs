//! 应用状态机 —— 持有本机信息、扫描作业句柄、结果快照与全部界面交互状态。
//!
//! 与探测层的关系被刻意压到最小：`app` 只做「解析目标 → 启动流水线 → 拉取事件
//! → 归并快照」四件事。真正的并发与网络 I/O 全部封装在 `core::scheduler` 中，
//! 因此界面线程永远不会被阻塞，也不需要任何异步运行时。

use crate::core::addr::NetAddr;
use std::time::Duration;

use eframe::egui;
use egui::{Align2, Color32, CornerRadius, Margin, Rect, Sense, Ui, pos2, vec2};

use crate::core::export::{self, ExportOptions};
use crate::core::monitor::MonitorState;
use crate::core::scheduler::{self, ActiveJob, Event, PipelineRequest, StageKind};
use crate::core::target::{self, TargetSet};
use crate::core::types::*;
use crate::gui::draw::{self, Blip};
use crate::gui::{brand, theme, views, widgets};
use crate::scan::latency::MonitorRequest;
use crate::sys::{self, LocalInfo};

/// 顶栏/底栏的瞬时提示。
pub struct Toast {
    text: String,
    color: Color32,
    until: f32,
}

/// 日志缓存上限：超过后丢弃最旧的，避免长时间运行内存无界增长。
const LOG_CAP: usize = 4000;
/// 延迟曲线保留的样本数。
const HIST_CAP: usize = 300;
/// 雷达上最多显示的光点数。
const BLIP_CAP: usize = 56;

pub struct NetBoxApp {
    // ── 环境 ──
    pub local: LocalInfo,
    pub font_note: Option<String>,
    /// 企业 LOGO 纹理（内嵌资源，启动时注册一次）。
    pub logo: egui::TextureHandle,

    // ── 配置 ──
    pub settings: Settings,
    /// Ping 的 TCP 兜底端口列表的**文本形态**。
    ///
    /// 单独存一份文本是因为 `Settings` 里存的是 `Vec<u16>`：若直接编辑向量，
    /// 用户敲到一半的逗号/连字符会被解析器吞掉，光标位置也会跳。文本态只在失焦
    /// 或内容可解析时才回写到 `settings`。
    pub tcp_ports_text: String,

    // ── 界面状态 ──
    pub module: Module,
    pub show_settings: bool,
    pub show_logs: bool,
    /// 日志过滤：0 全部 / 1 信息 / 2 成功 / 3 警告 / 4 错误
    pub log_filter: usize,
    pub time: f32,

    // ── 目标 ──
    pub target_expr: String,
    pub targets: Option<TargetSet>,
    pub targets_msg: String,

    // ── 作业与结果 ──
    pub job: Option<ActiveJob>,
    pub results: Results,
    pub stats: Stats,
    pub rtt_hist: Vec<Option<f32>>,
    pub stage_name: String,
    pub stage_index: usize,
    pub stage_count: usize,
    pub stage_total: usize,
    pub stage_done: usize,
    pub last_elapsed_ms: u128,
    pub last_cancelled: bool,
    pub finished_once: bool,

    // ── 长 Ping 监测 ──
    //
    // 与一次性扫描**互相独立**：两者可同时运行，句柄也分开存放 ——
    // 长 Ping 本就是要长期挂在后台看趋势的，不该因为跑一次扫描就被迫中断。
    /// 监测目标集合与采样参数。
    pub monitor: MonitorState,
    /// 长 Ping 的常驻作业句柄。
    pub monitor_job: Option<ActiveJob>,
    /// 监测目标输入框的原始文本（加入后即清空，便于连续粘贴）。
    pub monitor_expr: String,
    /// 叠加图中被单独选中的目标；`None` = 只显示叠加图。
    pub monitor_focus: Option<NetAddr>,

    // ── 交互反馈 ──
    pub toast: Option<Toast>,
    pub last_export_path: String,
    pub selected_share: Option<usize>,
    /// 各明细表的筛选 / 排序状态，按表格分槽存放。
    pub table: Tables,
}

/// 全部明细表的交互状态集合。
///
/// 与 `results` 分开存放是刻意的：重新扫描只刷新数据，**不会**把用户已经
/// 设定好的排序与筛选条件打回默认，避免每次扫完都要重设一遍。
#[derive(Default)]
pub struct Tables {
    pub hosts: widgets::TableState,
    pub ping: widgets::TableState,
    pub monitor: widgets::TableState,
    pub mac: widgets::TableState,
    pub port: widgets::TableState,
    pub shares: widgets::TableState,
    pub service: widgets::TableState,
}

impl NetBoxApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let font_note = theme::install_fonts(&cc.egui_ctx);
        theme::apply(&cc.egui_ctx);
        let logo = brand::install(&cc.egui_ctx);

        let local = sys::gather();
        let settings = Settings::default();
        let tcp_ports_text = settings
            .ping
            .tcp_probe_ports
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let mut app = NetBoxApp {
            local,
            font_note,
            logo,
            settings,
            tcp_ports_text,
            module: Module::Dashboard,
            show_settings: false,
            show_logs: false,
            log_filter: 0,
            time: 0.0,
            target_expr: String::new(),
            targets: None,
            targets_msg: String::new(),
            job: None,
            results: Results::default(),
            stats: Stats::default(),
            rtt_hist: Vec::new(),
            stage_name: String::new(),
            stage_index: 0,
            stage_count: 0,
            stage_total: 0,
            stage_done: 0,
            last_elapsed_ms: 0,
            last_cancelled: false,
            finished_once: false,
            monitor: MonitorState::default(),
            monitor_job: None,
            monitor_expr: String::new(),
            monitor_focus: None,
            toast: None,
            last_export_path: String::new(),
            selected_share: None,
            table: Tables::default(),
        };

        // 默认把目标预填为本机所在 /24：开箱即可点「开始扫描」
        app.target_expr = if app.local.suggested_cidr.is_empty() {
            "192.168.1.0/24".to_string()
        } else {
            app.local.suggested_cidr.clone()
        };
        app.ensure_targets();
        app.boot_log();
        app
    }

    // ───────────────────────── 状态查询 ─────────────────────────

    pub fn scanning(&self) -> bool {
        self.job.is_some()
    }

    pub fn has_results(&self) -> bool {
        !(self.results.ping.is_empty()
            && self.results.mac.is_empty()
            && self.results.ports.is_empty()
            && self.results.shares.is_empty()
            && self.results.services.is_empty())
    }

    /// 当前阶段完成比例（0..1）。
    pub fn progress(&self) -> f32 {
        if self.stage_total == 0 {
            return 0.0;
        }
        (self.stage_done as f32 / self.stage_total as f32).clamp(0.0, 1.0)
    }

    /// 端口策略的可读描述（用于设置面板与报告页眉）。
    pub fn port_desc(&self) -> String {
        let p = self.settings.resolved_ports();
        if p.is_empty() {
            return "（无）".to_string();
        }
        let head: Vec<String> = p.iter().take(12).map(|x| x.to_string()).collect();
        if p.len() > 12 {
            format!("{} … 共 {} 个", head.join(","), p.len())
        } else {
            format!("{}（共 {} 个）", head.join(","), p.len())
        }
    }

    /// 目标规模的单行摘要。
    pub fn target_summary(&self) -> String {
        if self.targets_msg.is_empty() {
            "未解析".to_string()
        } else {
            self.targets_msg.clone()
        }
    }

    // ───────────────────────── 日志 ─────────────────────────

    pub fn push_log(&mut self, level: LogLevel, scope: &str, msg: impl Into<String>) {
        self.results.logs.push(LogLine::new(level, scope, msg));
        if self.results.logs.len() > LOG_CAP {
            let drop_n = self.results.logs.len() - LOG_CAP;
            self.results.logs.drain(0..drop_n);
        }
    }

    fn boot_log(&mut self) {
        let ident = sys::app_identity();
        self.push_log(
            LogLevel::Ok,
            "BOOT",
            format!("{} 已就绪 · {} {}", ident, self.local.os, self.local.arch),
        );
        self.push_log(
            LogLevel::Info,
            "BOOT",
            format!(
                "运行主机 {} · 本机地址 {} · 网关 {} · 权限 {}",
                self.local.hostname,
                self.local.local_ip,
                self.local.gateway,
                self.local.privilege_label()
            ),
        );
        match &self.font_note {
            Some(p) => self.push_log(LogLevel::Info, "FONT", format!("已加载中文字体 {p}")),
            None => self.push_log(
                LogLevel::Warn,
                "FONT",
                "未找到可用中文字体，界面中文可能显示为方框（请安装思源黑体或文泉驿）",
            ),
        }
        // 信创环境标识：国产系统上额外标注发行版，便于真机核对适配结果。
        if let Some(label) = sys::domestic_os_label() {
            let id = sys::distro_id();
            self.push_log(
                LogLevel::Ok,
                "OS",
                format!("识别到国产操作系统：{label}（{}）", if id.is_empty() { "未知 ID" } else { id.as_str() }),
            );
        }
        if self.local.elevated {
            self.push_log(LogLevel::Ok, "PRIV", "已获得管理员/root 权限，深度模式可用");
        } else {
            self.push_log(
                LogLevel::Warn,
                "PRIV",
                "当前为普通权限：ICMP 原套接字不可用，将自动降级为系统 ping 与 TCP 兜底",
            );
        }
        self.push_log(
            LogLevel::Info,
            "USAGE",
            "目标语法：单 IP / 多 IP 逗号分隔 / 10.0.0.0/24 网段 / 192.168.1.10-60 区间 / @list.txt 列表文件",
        );
        self.push_log(
            LogLevel::Info,
            "USAGE",
            "IPv6 语法：2001:db8::1 / 2001:db8::/120（枚举下限 /112）/ fe80::1%9（链路本地须带作用域）",
        );
        self.push_log(LogLevel::Info, "USAGE", "快捷键：F5 开始扫描 · Esc 中断当前任务");
    }

    // ───────────────────────── 目标解析 ─────────────────────────

    /// 重新解析目标表达式并写回 `targets` / `targets_msg`。返回是否至少有一个主机。
    pub fn ensure_targets(&mut self) -> bool {
        let ts = target::parse(&self.target_expr, self.settings.host_limit);
        let n = ts.len();
        if n == 0 {
            self.targets_msg = if ts.warnings.is_empty() {
                "目标为空".to_string()
            } else {
                ts.warnings[0].clone()
            };
            self.targets = Some(ts);
            return false;
        }
        // 双栈下必须说清 IPv4/IPv6 的构成：同样「256 个目标」，
        // 一个 /120 的 IPv6 段与一个 /24 的 IPv4 段，运维关注点完全不同。
        self.targets_msg = if ts.truncated {
            format!("{}（已按上限截断）", ts.family_summary())
        } else {
            ts.family_summary()
        };
        self.targets = Some(ts);
        true
    }

    // ───────────────────────── 作业控制 ─────────────────────────

    /// 按模块清空**本次将被重写**的那部分结果，其余模块结果保留以便交叉汇总。
    fn clear_for_stages(&mut self, stages: &[StageKind]) {
        for s in stages {
            match s {
                StageKind::Ping => self.results.ping.clear(),
                StageKind::ArpSweep => self.results.mac.clear(),
                StageKind::PortScan => self.results.ports.clear(),
                StageKind::ServiceProbe | StageKind::LanDiscovery => self.results.services.clear(),
                StageKind::ShareScan => self.results.shares.clear(),
            }
        }
    }

    pub fn begin_scan(&mut self) {
        // 长 Ping 模块的「主按钮」语义是启动/停止监测，不是跑一次性流水线
        if self.module == Module::Monitor {
            self.toggle_monitor();
            return;
        }
        if self.scanning() {
            self.info_warn("已有任务在执行，请先中断或等待完成");
            return;
        }
        if !self.ensure_targets() {
            let msg = self.targets_msg.clone();
            self.info_err(format!("无法启动：{msg}"));
            return;
        }
        let ts = self.targets.clone().unwrap_or_default();
        let stages = scheduler::default_stages(self.module, &self.settings);

        self.clear_for_stages(&stages);
        self.rtt_hist.clear();
        self.selected_share = None;
        self.stage_name = "准备中".to_string();
        self.stage_index = 0;
        self.stage_count = stages.len();
        self.stage_total = 0;
        self.stage_done = 0;
        self.last_elapsed_ms = 0;
        self.last_cancelled = false;

        let n = ts.len();
        let req = PipelineRequest {
            module: self.module,
            targets: ts,
            settings: self.settings.clone(),
            stages,
        };
        self.job = Some(scheduler::start(req));
        self.info_ok(format!(
            "{} · 已启动 · {} 台主机 · 并发 {}",
            self.module.title(),
            n,
            self.settings.concurrency
        ));
    }

    pub fn cancel_scan(&mut self) {
        match &self.job {
            Some(j) if !j.is_cancelled() => {
                j.request_cancel();
                self.info_warn("已请求中断，等待在途探测结束…");
            }
            Some(_) => {}
            None => self.info_info("当前没有正在执行的任务"),
        }
    }

    // ───────────────────────── 长 Ping 监测 ─────────────────────────

    /// 长 Ping 监测是否在运行。
    pub fn monitoring(&self) -> bool {
        self.monitor_job.is_some()
    }

    /// 启动长 Ping 监测。**不清空既有目标**，只重置采样，便于对比重启前后。
    pub fn start_monitor(&mut self) {
        if self.monitoring() {
            self.info_warn("长 Ping 监测已在运行中");
            return;
        }
        if self.monitor.is_empty() {
            self.info_warn("请先加入至少一个监测目标");
            return;
        }
        let req = MonitorRequest {
            ips: self.monitor.series.iter().map(|s| s.ip).collect(),
            interval_ms: self.monitor.interval_ms,
            timeout_ms: self.monitor.timeout_ms,
            payload: self.monitor.payload,
            tcp_fallback: self.monitor.tcp_fallback,
            tcp_probe_ports: self.monitor.tcp_probe_ports.clone(),
        };
        let n = req.ips.len();
        let iv = self.monitor.interval_ms;
        self.monitor.reset_samples();
        self.monitor.started = Some(self.time);
        self.monitor_job = Some(crate::scan::latency::start(req));
        self.push_log(
            LogLevel::Ok,
            "LAT",
            format!("开始长 Ping 监测 · 目标 {n} 个 · 周期 {iv}ms"),
        );
    }

    /// 请求停止长 Ping 监测。句柄由 `drain_monitor` 收到收尾事件后回收。
    pub fn stop_monitor(&mut self) {
        match &self.monitor_job {
            Some(j) if !j.is_cancelled() => {
                j.request_cancel();
                self.monitor.started = None;
                self.info_warn("已请求停止长 Ping 监测…");
            }
            Some(_) => {}
            None => self.info_info("当前没有正在运行的监测"),
        }
    }

    pub fn toggle_monitor(&mut self) {
        if self.monitoring() {
            self.stop_monitor();
        } else {
            self.start_monitor();
        }
    }

    /// 把已解析的目标集合并入监测列表；返回 `(成功, 拒绝)`。
    ///
    /// 拒绝原因只播报**首个**：上限与重复是最常见的两类，逐条刷屏没有价值。
    fn absorb_monitor(&mut self, ts: &TargetSet) -> (usize, usize) {
        let mut ok = 0usize;
        let mut bad = 0usize;
        let mut first: Option<&'static str> = None;
        for ip in &ts.hosts {
            let label = ts
                .names_resolved
                .iter()
                .find(|(_, i)| i == ip)
                .map(|(n, _)| n.clone())
                .unwrap_or_else(|| ip.to_string());
            match self.monitor.add(*ip, label) {
                Ok(()) => ok += 1,
                Err(e) => {
                    bad += 1;
                    if first.is_none() {
                        first = Some(e.label());
                    }
                }
            }
        }
        let why = first.unwrap_or("");
        if bad > 0 && ok > 0 {
            self.info_warn(format!("已加入 {ok} 个目标，{bad} 个被跳过（{why}）"));
        } else if bad > 0 {
            self.info_err(format!("未能加入新目标：{bad} 个被拒绝（{why}）"));
        } else if ok > 0 {
            self.info_ok(format!("已加入 {ok} 个监测目标"));
        }
        (ok, bad)
    }

    /// 从输入框文本加入监测目标。
    pub fn add_monitor_from_text(&mut self, expr: &str) -> (usize, usize) {
        let t = expr.trim();
        if t.is_empty() {
            self.info_warn("请输入要监测的 IP、网段或 @列表文件");
            return (0, 0);
        }
        // 只按**剩余名额**展开，避免用户粘一个 /16 就生成上千个地址
        let room = self.monitor.limit().saturating_sub(self.monitor.len()).max(1);
        let ts = target::parse(t, room);
        self.absorb_monitor(&ts)
    }

    /// 把左侧「扫描目标」整体并入监测列表（受上限裁剪）。
    pub fn add_monitor_from_targets(&mut self) {
        let ts = self.targets.clone().unwrap_or_default();
        if ts.hosts.is_empty() {
            self.info_warn("左侧扫描目标为空，无法导入");
            return;
        }
        self.absorb_monitor(&ts);
    }

    /// 把本轮 Ping 探测存活的主机并入监测列表。
    pub fn add_monitor_from_alive(&mut self) {
        let alive: Vec<NetAddr> = self
            .results
            .ping
            .iter()
            .filter(|p| p.status.is_alive())
            .map(|p| p.ip)
            .collect();
        if alive.is_empty() {
            self.info_warn("当前没有存活主机记录，请先执行一次扫描");
            return;
        }
        let mut ts = TargetSet::default();
        ts.hosts = alive;
        self.absorb_monitor(&ts);
    }

    pub fn remove_monitor_target(&mut self, ip: NetAddr) {
        self.monitor.remove(ip);
        if self.monitor_focus == Some(ip) {
            self.monitor_focus = None;
        }
    }

    /// 清空采样但保留目标（对比不同时间段的抖动时很有用）。
    pub fn reset_monitor_samples(&mut self) {
        self.monitor.reset_samples();
        self.info_info("已清空采样数据（监测目标保留）");
    }

    /// 清空全部监测目标。
    pub fn clear_monitor(&mut self) {
        if self.monitoring() {
            self.info_warn("请先停止监测再清空目标");
            return;
        }
        self.monitor.clear();
        self.monitor_focus = None;
        self.info_info("已清空监测目标");
    }

    /// 非阻塞拉取长 Ping 样本并写入对应序列。
    fn drain_monitor(&mut self) {
        let (events, finished) = match &self.monitor_job {
            Some(j) => {
                let evs = j.drain();
                let fin = evs.iter().any(|e| matches!(e, Event::Finished { .. }));
                (evs, fin)
            }
            None => return,
        };

        for ev in events {
            match ev {
                // 目标可能在监测期间被移除 —— 找不到就丢弃该样本
                Event::Latency { ip, rtt_ms, ttl } => {
                    if let Some(s) = self.monitor.get_mut(ip) {
                        s.push(rtt_ms, ttl);
                    }
                }
                Event::Log(l) => self.results.logs.push(l),
                _ => {}
            }
        }
        if self.results.logs.len() > LOG_CAP {
            let drop_n = self.results.logs.len() - LOG_CAP;
            self.results.logs.drain(0..drop_n);
        }

        if finished {
            self.monitor_job = None;
            self.monitor.started = None;
        }
    }

    /// 非阻塞拉取事件并归并到结果快照。
    fn drain(&mut self) {
        // 第一段：只做不可变读取，取完全部数据后借用即结束，
        // 之后才能自由地写 self.results / self.job。
        let (events, prog, done, elapsed) = match &self.job {
            Some(j) => (j.drain(), j.progress(), j.done_count(), j.elapsed()),
            None => return,
        };

        self.stage_name = prog.name;
        self.stage_index = prog.index;
        self.stage_count = prog.count;
        self.stage_total = prog.total;
        self.stage_done = done;
        self.last_elapsed_ms = elapsed.as_millis();

        let mut finished: Option<(bool, u128, Option<String>)> = None;
        for ev in events {
            match ev {
                Event::Log(l) => {
                    self.results.logs.push(l);
                }
                Event::Ping(p) => {
                    self.rtt_hist.push(p.rtt_ms.map(|v| v as f32));
                    if self.rtt_hist.len() > HIST_CAP {
                        let drop_n = self.rtt_hist.len() - HIST_CAP;
                        self.rtt_hist.drain(0..drop_n);
                    }
                    self.results.ping.push(p);
                }
                Event::Mac(m) => self.results.mac.push(m),
                Event::Port(p) => self.results.ports.push(p),
                Event::Share(s) => self.results.shares.push(s),
                Event::Service(s) => self.results.services.push(s),
                // 长 Ping 样本走独立的 drain_monitor 通道；此处若出现说明事件串了
                // 作业，直接丢弃比污染扫描结果更安全。
                Event::Latency { .. } => {}
                Event::Stage {
                    name,
                    total,
                    index,
                    count,
                } => {
                    self.stage_name = name;
                    self.stage_total = total;
                    self.stage_index = index;
                    self.stage_count = count;
                    self.stage_done = 0;
                }
                Event::Finished {
                    cancelled,
                    elapsed_ms,
                    error,
                } => finished = Some((cancelled, elapsed_ms, error)),
            }
        }
        // 日志缓存裁剪放在批量入队之后，避免逐条裁剪带来的搬移成本
        if self.results.logs.len() > LOG_CAP {
            let drop_n = self.results.logs.len() - LOG_CAP;
            self.results.logs.drain(0..drop_n);
        }

        if let Some((cancelled, ms, error)) = finished {
            self.finish_job(cancelled, ms, error);
        }
    }

    fn finish_job(&mut self, cancelled: bool, ms: u128, error: Option<String>) {
        self.last_elapsed_ms = ms;
        self.last_cancelled = cancelled;
        self.finished_once = true;
        self.stage_name.clear();
        self.stage_done = 0;
        self.stage_total = 0;

        self.rebuild();

        // 事件已全部取空，此处释放句柄；`ActiveJob::drop` 会 join 工作线程（瞬时返回）。
        self.job = None;

        match error {
            Some(e) => self.info_err(format!("任务终止：{e}")),
            None if cancelled => self.info_warn(format!(
                "任务已中断 · 已采集 {} 条结果",
                self.result_count()
            )),
            None => self.info_ok(format!(
                "任务完成 · 耗时 {:.2}s · 存活 {} · 开放端口 {} · 服务 {} · 共享 {}",
                ms as f64 / 1000.0,
                self.stats.ping_alive,
                self.stats.ports_open,
                self.stats.services_found,
                self.stats.shares_found
            )),
        }
    }

    pub fn result_count(&self) -> usize {
        self.results.ping.len()
            + self.results.mac.len()
            + self.results.ports.len()
            + self.results.shares.len()
            + self.results.services.len()
    }

    /// 结果归并 + 统计重算。任何结果变动后都必须调用。
    pub fn rebuild(&mut self) {
        self.results.rebuild_hosts();
        self.stats.recompute(&self.results);
    }

    // ───────────────────────── 导出 ─────────────────────────

    /// `scope = None` 导出全量报告；`Some(module)` 只导出该模块。
    pub fn export(&mut self, scope: Option<Module>) {
        let is_monitor = scope == Some(Module::Monitor);
        if is_monitor {
            if self.monitor.is_empty() {
                self.info_warn("当前没有监测目标，无可导出的数据");
                return;
            }
        } else if !self.has_results() {
            self.info_warn("当前没有可导出的结果，请先执行扫描");
            return;
        }
        let opts = ExportOptions {
            hostname: self.local.hostname.clone(),
            local_ip: self.local.local_ip.clone(),
            gateway: self.local.gateway.clone(),
            os: format!("{} {} · {}", self.local.os, sys::os_version(), self.local.arch),
            privilege: self.local.privilege_label().to_string(),
            target_expr: self.target_expr.clone(),
            target_count: self.targets.as_ref().map(|t| t.len()).unwrap_or(0),
            target_truncated: self.targets.as_ref().map(|t| t.truncated).unwrap_or(false),
            port_desc: self.port_desc(),
            concurrency: self.settings.concurrency,
            elapsed_ms: self.last_elapsed_ms,
            include_logs: true,
        };
        let path = export::default_path(&self.settings.export_dir, scope)
            .to_string_lossy()
            .to_string();
        let text = if is_monitor {
            export::render_monitor(&opts, &self.monitor)
        } else {
            export::render(scope, &opts, &self.results)
        };
        match export::write_file(&path, &text, self.settings.export_bom) {
            Ok(bytes) => {
                self.last_export_path = path.clone();
                self.push_log(LogLevel::Ok, "EXPORT", export::summary_line(&path, bytes));
                self.info_ok(format!("已导出 TXT · {} 字节", bytes));
            }
            Err(e) => {
                self.push_log(LogLevel::Err, "EXPORT", format!("写入失败：{e}"));
                self.info_err(format!("导出失败：{e}"));
            }
        }
    }

    /// 导出当前视图对应的范围。
    pub fn export_current(&mut self) {
        let scope = match self.module {
            Module::Dashboard => None,
            other => Some(other),
        };
        self.export(scope);
    }

    pub fn reveal_export(&mut self) {
        if self.last_export_path.is_empty() {
            let p = export::default_dir(&self.settings.export_dir)
                .to_string_lossy()
                .to_string();
            match sys::reveal_in_file_manager(&p) {
                Ok(()) => self.info_info(format!("已打开目录 {p}")),
                Err(e) => self.info_err(format!("无法打开目录：{e}")),
            }
            return;
        }
        let p = self.last_export_path.clone();
        match sys::reveal_in_file_manager(&p) {
            Ok(()) => self.info_info("已在文件管理器中定位导出文件"),
            Err(e) => self.info_err(format!("无法打开目录：{e}")),
        }
    }

    pub fn elevate(&mut self) {
        match sys::restart_elevated() {
            Ok(()) => {
                self.push_log(LogLevel::Ok, "PRIV", "已通过 UAC 启动提权实例");
                self.info_ok("提权实例已启动，本窗口可关闭");
            }
            Err(e) => {
                self.push_log(LogLevel::Err, "PRIV", e.clone());
                self.info_err(e);
            }
        }
    }

    // ───────────────────────── 提示 ─────────────────────────

    fn toast(&mut self, text: impl Into<String>, color: Color32, secs: f32) {
        self.toast = Some(Toast {
            text: text.into(),
            color,
            until: self.time + secs,
        });
    }

    pub fn info_ok(&mut self, t: impl Into<String>) {
        self.toast(t, theme::GREEN, 5.0);
    }

    pub fn info_warn(&mut self, t: impl Into<String>) {
        self.toast(t, theme::AMBER, 6.0);
    }

    pub fn info_err(&mut self, t: impl Into<String>) {
        self.toast(t, theme::RED, 8.0);
    }

    pub fn info_info(&mut self, t: impl Into<String>) {
        self.toast(t, theme::CYAN, 4.0);
    }

    // ───────────────────────── 雷达光点 ─────────────────────────

    /// 由 Ping 结果推导雷达光点：角度由 IP 低位决定（稳定可复现），
    /// 距离由时延归一化，颜色表示存活与否。
    pub fn radar_blips(&self) -> Vec<Blip> {
        let mut out = Vec::new();
        if self.results.ping.is_empty() {
            // 没有 Ping 结果时，用有开放端口/共享的主机填充，避免雷达空转
            for h in self.results.hosts.iter().take(BLIP_CAP) {
                let key = h.ip.sort_key();
                let angle = (key % 360) as f32 * std::f32::consts::PI / 180.0;
                let dist = if h.open_ports.is_empty() { 0.9 } else { 0.35 };
                let color = theme::state_color(h.alive);
                out.push(Blip {
                    angle,
                    dist,
                    color,
                    label: Some(h.ip.to_string()),
                });
            }
            return out;
        }
        for (i, p) in self.results.ping.iter().enumerate().take(BLIP_CAP) {
            let key = p.ip.sort_key();
            let angle = (key % 360) as f32 * std::f32::consts::PI / 180.0;
            let dist = p
                .rtt_ms
                .map(|r| (r as f32 / 200.0).clamp(0.08, 1.0))
                .unwrap_or(0.92);
            let color = match p.status {
                PingStatus::Alive => theme::GREEN,
                PingStatus::Timeout => theme::RED,
                PingStatus::Unreachable => theme::AMBER,
                PingStatus::Error(_) => theme::VIOLET,
            };
            out.push(Blip {
                angle,
                dist,
                color,
                label: if i < 8 { Some(p.ip.to_string()) } else { None },
            });
        }
        out
    }

    // ───────────────────────── 顶栏 ─────────────────────────

    fn top_bar(&mut self, ui: &mut Ui) {
        let h = 60.0;
        ui.horizontal(|ui| {
            ui.set_height(h);
            ui.spacing_mut().item_spacing = vec2(8.0, 0.0);

            let left_w = 484.0f32.min(ui.available_width() * 0.52);
            let (lr, _) = ui.allocate_exact_size(vec2(left_w, h), Sense::hover());
            let p = ui.painter();
            // 企业 LOGO（内嵌纹理），直径 34px
            brand::paint(p, pos2(lr.left() + 22.0, lr.center().y), 34.0, &self.logo);
            draw::txt_left(
                p,
                lr.left() + 46.0,
                lr.top() + 11.0,
                APP_NAME,
                16.5,
                theme::CYAN,
            );
            draw::txt_left(
                p,
                lr.left() + 47.0,
                lr.top() + 33.0,
                APP_TAGLINE,
                9.5,
                theme::TEXT_FAINT,
            );

            // 本机摘要：仅在左栏宽度足够时绘制，避免窄窗口下与右侧按钮重叠
            if left_w >= 466.0 {
                let sep_x = lr.left() + 238.0;
                draw::hairline(
                    p,
                    pos2(sep_x, lr.top() + 14.0),
                    pos2(sep_x, lr.bottom() - 14.0),
                    theme::LINE,
                );
                let info_w = lr.right() - (sep_x + 14.0);
                let host = draw::fit_text(
                    p,
                    &format!("{} · {}", self.local.hostname, self.local.os),
                    theme::prop(11.5),
                    info_w,
                );
                draw::txt_left(p, sep_x + 14.0, lr.top() + 12.0, host, 11.5, theme::TEXT_DIM);
                let net = draw::fit_text(
                    p,
                    &format!(
                        "{}  网关 {}  用户 {}",
                        self.local.local_ip, self.local.gateway, self.local.user
                    ),
                    theme::mono(11.0),
                    info_w,
                );
                draw::txt_mono(
                    p,
                    pos2(sep_x + 14.0, lr.top() + 34.0),
                    Align2::LEFT_TOP,
                    net,
                    11.0,
                    theme::TEXT_FAINT,
                );
            }

            // ── 右侧动作区（right_to_left：先加的在最右）──
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing = vec2(8.0, 0.0);
                let scanning = self.scanning();
                let monitoring = self.monitoring();

                // 主按钮语义随模块切换：长 Ping 模块下它是「启停监测」，
                // 其余模块下仍是「一次性扫描」。
                if self.module == Module::Monitor {
                    if monitoring {
                        if widgets::neon_button(ui, "■  停止监测", theme::RED, true).clicked() {
                            self.stop_monitor();
                        }
                    } else {
                        let accent = if self.monitor.is_empty() {
                            theme::TEXT_FAINT
                        } else {
                            theme::CYAN
                        };
                        if widgets::neon_button(ui, "▶  开始监测", accent, true).clicked() {
                            self.start_monitor();
                        }
                    }
                } else if scanning {
                    if widgets::neon_button(ui, "■  中断", theme::RED, true).clicked() {
                        self.cancel_scan();
                    }
                } else {
                    let accent = if self.targets.as_ref().map(|t| t.is_empty()).unwrap_or(true) {
                        theme::TEXT_FAINT
                    } else {
                        theme::CYAN
                    };
                    if widgets::neon_button(ui, "▶  开始扫描", accent, true).clicked() {
                        self.begin_scan();
                    }
                }

                let can_export = if self.module == Module::Monitor {
                    !self.monitor.is_empty()
                } else {
                    self.has_results()
                };
                if widgets::neon_button(ui, "导出 TXT", theme::GREEN, can_export).clicked() {
                    self.export_current();
                }

                // 抽屉开关统一走 `neon_toggle`：打开时填充加重、描边加亮加粗并补一枚
                // 左侧色条 —— 旧版只在文字末尾缀一个圆点，在深色底上区分度明显不足。
                if widgets::neon_toggle(ui, "日志", theme::CYAN, self.show_logs).clicked() {
                    self.show_logs = !self.show_logs;
                }

                if widgets::neon_toggle(ui, "设置", theme::CYAN, self.show_settings).clicked() {
                    self.show_settings = !self.show_settings;
                }

                if !self.local.elevated
                    && widgets::neon_button(ui, "以管理员身份启动", theme::AMBER, true).clicked()
                {
                    self.elevate();
                }
            });
        });
    }

    // ───────────────────────── 底栏 ─────────────────────────

    fn status_bar(&mut self, ui: &mut Ui) {
        let h = 36.0;
        ui.horizontal(|ui| {
            ui.set_height(h);
            ui.spacing_mut().item_spacing = vec2(10.0, 0.0);
            let scanning = self.scanning();
            let monitoring = self.monitoring();
            let active = scanning || monitoring;

            // 底栏左侧复用**同一枚**企业 LOGO：像素来自顶栏与窗口图标共用的
            // `brand::paint` + `logo.rgba`，界面上下两端由此彻底统一，
            // 不再存在第二套 LOGO。
            let (gr, _) = ui.allocate_exact_size(vec2(22.0, h), Sense::hover());
            brand::paint(ui.painter(), gr.center(), 18.0, &self.logo);
            let (vr, _) = ui.allocate_exact_size(vec2(1.0, h), Sense::hover());
            draw::hairline(
                ui.painter(),
                pos2(vr.center().x, vr.top() + 9.0),
                pos2(vr.center().x, vr.bottom() - 9.0),
                theme::LINE,
            );

            // 状态灯
            let (dr, _) = ui.allocate_exact_size(vec2(16.0, h), Sense::hover());
            let p = ui.painter();
            let color = if scanning {
                theme::CYAN
            } else if monitoring {
                theme::GREEN
            } else if self.last_cancelled && self.finished_once {
                theme::AMBER
            } else {
                theme::GREEN
            };
            if active {
                let phase = (self.time * 1.6).fract();
                draw::pulse(p, dr.center(), phase, color);
            } else {
                p.circle_filled(dr.center(), 3.4, color);
                p.circle_stroke(dr.center(), 6.0, egui::Stroke::new(1.0, theme::alpha(color, 90)));
            }

            // 状态文本
            let mon_secs = self.monitor.elapsed(self.time);
            let mon_clock = format!("{}:{:02}", (mon_secs / 60.0) as u32, (mon_secs % 60.0) as u32);
            let status = if scanning {
                let total = if self.stage_count > 0 { self.stage_count } else { 1 };
                format!(
                    "扫描中 · {}/{} {}",
                    (self.stage_index + 1).min(total),
                    total,
                    if self.stage_name.is_empty() {
                        "准备"
                    } else {
                        self.stage_name.as_str()
                    }
                )
            } else if monitoring {
                format!(
                    "长 Ping 监测中 · {} 目标 · 已运行 {}",
                    self.monitor.len(),
                    mon_clock
                )
            } else if self.finished_once {
                format!("就绪 · 上次任务耗时 {:.2}s", self.last_elapsed_ms as f64 / 1000.0)
            } else {
                "就绪 · 待命".to_string()
            };
            let (sr, _) = ui.allocate_exact_size(vec2(252.0, h), Sense::hover());
            draw::txt_mid(ui.painter(), sr.left(), sr.center().y, status, 11.5, theme::TEXT_DIM);

            // 进度条
            let bar_w = (ui.available_width() - 320.0).max(120.0);
            let (br, _) = ui.allocate_exact_size(vec2(bar_w, h), Sense::hover());
            let bar_rect = Rect::from_min_max(
                pos2(br.left(), br.center().y - 3.5),
                pos2(br.right(), br.center().y + 3.5),
            );
            let ratio = if scanning { self.progress() } else { 0.0 };
            let bcolor = if scanning { theme::CYAN } else { theme::LINE_HI };
            draw::bar(ui.painter(), bar_rect, ratio, bcolor);

            let mid = format!(
                "{} / {}",
                if scanning { self.stage_done } else { 0 },
                if scanning { self.stage_total } else { 0 }
            );
            draw::txt_mid(
                ui.painter(),
                bar_rect.center().x,
                bar_rect.top() - 8.0,
                mid,
                9.5,
                theme::TEXT_FAINT,
            );

            // 右侧：目标规模 / Toast
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let toast = self
                    .toast
                    .as_ref()
                    .filter(|t| t.until > self.time)
                    .map(|t| (t.text.clone(), t.color));
                if let Some((text, color)) = toast {
                    ui.scope(|ui| {
                        let w = 520.0f32.min(ui.available_width());
                        let (tr, _) = ui.allocate_exact_size(vec2(w, h), Sense::hover());
                        draw::txt_right(ui.painter(), tr.right(), tr.center().y, text, 11.5, color);
                    });
                } else {
                    let s = format!(
                        "目标 {} · 结果 {} 条",
                        self.target_summary(),
                        self.result_count()
                    );
                    ui.scope(|ui| {
                        let (tr, _) = ui.allocate_exact_size(vec2(330.0, h), Sense::hover());
                        draw::txt_right(
                            ui.painter(),
                            tr.right(),
                            tr.center().y,
                            s,
                            11.0,
                            theme::TEXT_FAINT,
                        );
                    });
                }
            });
        });
    }

    // ───────────────────────── 左侧导航 ─────────────────────────

    fn nav(&mut self, ui: &mut Ui) {
        widgets::section(ui, "功能模块", None);
        ui.add_space(4.0);

        for m in Module::ALL {
            let active = self.module == m;
            let badge = self.nav_badge(m);
            if nav_item(ui, m, active, badge.as_deref()) {
                self.module = m;
                self.show_settings = false;
            }
            ui.add_space(3.0);
        }

        ui.add_space(6.0);
        widgets::divider(ui);
        widgets::section(ui, "扫描目标", Some("可混用 / 每行一条"));
        ui.add_space(4.0);

        let wrap = widgets::text_input(ui, &mut self.target_expr, "192.168.1.0/24 / 2001:db8::/120 / @list.txt", ui.available_width(), 84.0, Some(4));

        // 输入变化后即时重新解析，让用户马上看到规模
        if wrap.changed() {
            self.ensure_targets();
        }

        ui.add_space(5.0);
        let parsed_ok = self.targets.as_ref().map(|t| !t.is_empty()).unwrap_or(false);
        let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 18.0), Sense::hover());
        let p = ui.painter();
        let (txt, col) = if parsed_ok {
            (self.target_summary(), theme::GREEN)
        } else {
            (self.target_summary(), theme::RED)
        };
        p.circle_filled(pos2(rect.left() + 4.0, rect.center().y), 3.0, col);
        draw::txt_mid(p, rect.left() + 13.0, rect.center().y, txt, 11.0, col);

        ui.add_space(2.0);
        // 快捷填充
        let cidr = self.local.suggested_cidr.clone();
        let gw = self.local.gateway.clone();
        ui.horizontal_wrapped(|ui| {
            if !cidr.is_empty() && widgets::neon_button(ui, "本网段", theme::LINE_HI, true).clicked() {
                self.target_expr = cidr;
                self.ensure_targets();
            }
            if !gw.is_empty() && gw != "未知" && widgets::neon_button(ui, "网关", theme::LINE_HI, true).clicked() {
                self.target_expr = gw;
                self.ensure_targets();
            }
            if widgets::neon_button(ui, "清空", theme::LINE_HI, true).clicked() {
                self.target_expr.clear();
                self.ensure_targets();
            }
        });

        ui.add_space(6.0);
        widgets::divider(ui);
        widgets::section(ui, "本机信息", None);
        ui.add_space(4.0);
        let w = ui.available_width();
        widgets::kv(ui, w, "主机名", &self.local.hostname, theme::TEXT);
        widgets::kv(ui, w, "本机地址", &self.local.local_ip, theme::CYAN);
        widgets::kv(ui, w, "默认网关", &self.local.gateway, theme::TEXT_DIM);
        widgets::kv(ui, w, "操作系统", &format!("{} {}", self.local.os, self.local.arch), theme::TEXT_DIM);
        widgets::kv(
            ui,
            w,
            "运行权限",
            self.local.privilege_label(),
            if self.local.elevated {
                theme::GREEN
            } else {
                theme::AMBER
            },
        );
        widgets::kv(ui, w, "并发线程", &self.settings.concurrency.to_string(), theme::TEXT_DIM);
        widgets::kv(ui, w, "版本", APP_VERSION, theme::TEXT_FAINT);
    }

    /// 导航条目右侧的角标（结果条数）。
    fn nav_badge(&self, m: Module) -> Option<String> {
        let n = match m {
            Module::Dashboard => self.results.hosts.len(),
            Module::Ping => self.results.ping.len(),
            Module::Monitor => self.monitor.len(),
            Module::Mac => self.results.mac.iter().filter(|m| m.mac.is_some()).count(),
            Module::Port => self.results.ports.iter().filter(|p| p.state.is_open()).count(),
            Module::Share => self.results.shares.len(),
            Module::Service => self.results.services.len(),
        };
        if n == 0 {
            None
        } else {
            Some(n.to_string())
        }
    }

    // ───────────────────────── 主内容区 ─────────────────────────

    fn body(&mut self, ui: &mut Ui) {
        // 背景：网格 + 缓慢下移的扫描线（在内容之前绘制，自然位于底层）
        let full = ui.max_rect();
        {
            let p = ui.painter();
            p.rect_filled(full, CornerRadius::ZERO, theme::BG);
            draw::backdrop(p, full, self.time);
        }

        self.view_header(ui);
        ui.add_space(8.0);

        let scroll_h = ui.available_height();
        egui::ScrollArea::vertical()
            .id_salt("nb_body")
            .auto_shrink([false, false])
            .max_height(scroll_h)
            .show(ui, |ui| {
                match self.module {
                    Module::Dashboard => views::dashboard(self, ui),
                    Module::Ping => views::ping_view(self, ui),
                    Module::Monitor => views::monitor_view(self, ui),
                    Module::Mac => views::mac_view(self, ui),
                    Module::Port => views::port_view(self, ui),
                    Module::Share => views::share_view(self, ui),
                    Module::Service => views::service_view(self, ui),
                }
                ui.add_space(16.0);
            });
    }

    fn view_header(&mut self, ui: &mut Ui) {
        let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 40.0), Sense::hover());
        let p = ui.painter();
        draw::accent_tick(p, pos2(rect.left(), rect.top() + 4.0), theme::CYAN);
        draw::txt_left(p, rect.left() + 11.0, rect.top() + 1.0, self.module.title(), 17.0, theme::TEXT);
        draw::txt_left(
            p,
            rect.left() + 12.0,
            rect.top() + 23.0,
            self.module.subtitle(),
            11.0,
            theme::TEXT_FAINT,
        );
        let right = if self.scanning() {
            "扫描中…".to_string()
        } else if self.finished_once {
            format!("{:.2}s · {} 条结果", self.last_elapsed_ms as f64 / 1000.0, self.result_count())
        } else {
            format!("待命 · 目标 {}", self.target_summary())
        };
        draw::txt_right(p, rect.right(), rect.center().y, right, 11.0, theme::TEXT_DIM);
    }

    // ───────────────────────── 快捷键 ─────────────────────────

    fn hotkeys(&mut self, ui: &Ui) {
        let (f5, esc) = ui.input(|i| {
            (
                i.key_pressed(egui::Key::F5),
                i.key_pressed(egui::Key::Escape),
            )
        });
        if esc {
            if self.module == Module::Monitor && self.monitoring() {
                self.stop_monitor();
            } else if self.scanning() {
                self.cancel_scan();
            }
        }
        if f5 {
            // F5 在长 Ping 模块下启停监测，其余模块下启动一次性扫描
            if self.module == Module::Monitor {
                if !self.monitoring() {
                    self.start_monitor();
                }
            } else if !self.scanning() {
                self.begin_scan();
            }
        }
    }
}

impl eframe::App for NetBoxApp {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        self.time = ui.input(|i| i.time) as f32;
        self.drain();
        self.drain_monitor();
        self.hotkeys(ui);

        // 扫描中高频重绘（雷达/脉冲）；长 Ping 只需跟上秒级采样，用中频即可
        let repaint_ms = if self.scanning() {
            16u64
        } else if self.monitoring() {
            120
        } else {
            55
        };
        ui.ctx().request_repaint_after(Duration::from_millis(repaint_ms));

        egui::Panel::top("nb_top")
            .exact_size(60.0)
            .resizable(false)
            .show_separator_line(false)
            .frame(
                egui::Frame::NONE
                    .fill(theme::PANEL)
                    .inner_margin(Margin::symmetric(14, 0)),
            )
            .show(ui, |ui| self.top_bar(ui));

        egui::Panel::bottom("nb_status")
            .exact_size(38.0)
            .resizable(false)
            .show_separator_line(false)
            .frame(
                egui::Frame::NONE
                    .fill(theme::PANEL)
                    .inner_margin(Margin::symmetric(14, 0)),
            )
            .show(ui, |ui| self.status_bar(ui));

        if self.show_logs {
            egui::Panel::bottom("nb_logs")
                .exact_size(190.0)
                .resizable(false)
                .show_separator_line(false)
                .frame(
                    egui::Frame::NONE
                        .fill(theme::BG)
                        .inner_margin(Margin::same(10)),
                )
                .show(ui, |ui| views::log_panel(self, ui));
        }

        egui::Panel::left("nb_nav")
            .exact_size(216.0)
            .resizable(false)
            .show_separator_line(false)
            .frame(
                egui::Frame::NONE
                    .fill(theme::BG)
                    .inner_margin(Margin::symmetric(10, 10)),
            )
            .show(ui, |ui| self.nav(ui));

        if self.show_settings {
            egui::Panel::right("nb_settings")
                .exact_size(352.0)
                .resizable(false)
                .show_separator_line(false)
                .frame(
                    egui::Frame::NONE
                        .fill(theme::PANEL)
                        .inner_margin(Margin::symmetric(12, 10)),
                )
                .show(ui, |ui| views::settings_panel(self, ui));
        }

        egui::CentralPanel::default()
            .frame(
                egui::Frame::NONE
                    .fill(theme::BG)
                    .inner_margin(Margin::symmetric(12, 10)),
            )
            .show(ui, |ui| self.body(ui));
    }
}

// ───────────────────────────── 导航条目 ─────────────────────────────

/// 自绘导航条目：选中态有主色描边 + 左侧色条，右侧可带结果角标。
fn nav_item(ui: &mut Ui, m: Module, active: bool, badge: Option<&str>) -> bool {
    let h = 40.0;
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
        theme::alpha(theme::CYAN, 26)
    } else if resp.hovered() {
        theme::alpha(theme::CYAN, 12)
    } else {
        theme::CARD
    };
    draw::round_rect(p, rect, theme::R_CTRL, fill, Some((1.0, stroke)));
    if active {
        draw::accent_tick(p, pos2(rect.left() + 1.0, rect.center().y - 9.0), theme::CYAN);
    }

    // 模块代码徽章
    let badge_rect = Rect::from_min_size(
        pos2(rect.left() + 11.0, rect.center().y - 9.0),
        vec2(40.0, 18.0),
    );
    let code_color = if active { theme::CYAN } else { theme::TEXT_DIM };
    draw::round_rect(
        p,
        badge_rect,
        3,
        theme::alpha(code_color, 26),
        Some((1.0, theme::alpha(code_color, 130))),
    );
    p.text(
        badge_rect.center(),
        Align2::CENTER_CENTER,
        m.code(),
        theme::mono(9.5),
        code_color,
    );

    draw::txt_mid(
        p,
        rect.left() + 60.0,
        rect.center().y,
        m.title(),
        12.5,
        if active { theme::TEXT } else { theme::TEXT_DIM },
    );

    if let Some(b) = badge {
        draw::txt_right(p, rect.right() - 10.0, rect.center().y, b, 10.5, theme::AMBER);
    }

    if resp.hovered() {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
    } else {
        resp.clicked()
    }
}
