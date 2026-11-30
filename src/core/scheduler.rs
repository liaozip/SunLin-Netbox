//! 并发调度器 —— 阶段化流水线 + 事件通道 + 取消语义。
//!
//! 结构：单个协调线程按顺序执行各阶段；每个阶段用 scoped thread 拉起工作池，
//! 通过共享 `AtomicUsize` 索引做无锁任务分发。进度由 UI 直接读取共享原子计数
//! 得到，因此不需要额外的进度心跳事件。
//!
//! 每个工作项都被 `catch_unwind` 包裹 —— 解析不可信网络数据时，单个畸形响应
//! 绝不允许拖垮整条流水线。

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::addr::NetAddr;
use super::target::TargetSet;
use super::types::*;

// ───────────────────────────── 事件 ─────────────────────────────

pub enum Event {
    Log(LogLine),
    Ping(PingResult),
    Mac(MacEntry),
    Port(PortResult),
    Share(ShareInfo),
    Service(ServiceInfo),
    Stage { name: String, total: usize, index: usize, count: usize },
    /// 长 Ping 的单个时延样本（由 `scan::latency` 的常驻线程上报）。
    Latency {
        ip: NetAddr,
        /// 本轮往返时延；`None` 表示丢包。
        rtt_ms: Option<f32>,
        ttl: Option<u8>,
    },
    /// 路由跟踪的单跳结果（由 `scan::trace` 的作业线程上报）。
    Trace(crate::scan::trace::TraceHop),
    /// 远程会话（Telnet / SSH）的事件帧：终端数据、状态、诊断与关闭。
    Session(crate::core::session::SessionEvent),
    Finished { cancelled: bool, elapsed_ms: u128, error: Option<String> },
}

/// 可克隆的事件发射器：内含取消标志与本阶段完成计数。
#[derive(Clone)]
pub struct Emitter {
    tx: Sender<Event>,
    cancel: Arc<AtomicBool>,
    done: Arc<AtomicUsize>,
}

impl Emitter {
    /// 组装一个事件发射器。
    ///
    /// 供**自管线程**的探测族使用（例如 `scan::latency` 的长 Ping 常驻线程）：
    /// 它们不挂在流水线阶段上，但仍需要同一套「事件通道 + 取消 + 完成计数」语义。
    pub fn new(tx: Sender<Event>, cancel: Arc<AtomicBool>, done: Arc<AtomicUsize>) -> Self {
        Emitter { tx, cancel, done }
    }

    pub fn send(&self, ev: Event) {
        let _ = self.tx.send(ev);
    }

    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    /// 记录一个工作项完成（驱动 UI 进度条）。
    pub fn complete(&self) {
        self.done.fetch_add(1, Ordering::Relaxed);
    }

    pub fn log(&self, level: LogLevel, scope: &str, msg: impl Into<String>) {
        self.send(Event::Log(LogLine::new(level, scope, msg)));
    }

    pub fn info(&self, scope: &str, msg: impl Into<String>) {
        self.log(LogLevel::Info, scope, msg);
    }

    pub fn ok(&self, scope: &str, msg: impl Into<String>) {
        self.log(LogLevel::Ok, scope, msg);
    }

    pub fn warn(&self, scope: &str, msg: impl Into<String>) {
        self.log(LogLevel::Warn, scope, msg);
    }

    pub fn err(&self, scope: &str, msg: impl Into<String>) {
        self.log(LogLevel::Err, scope, msg);
    }
}

// ───────────────────────────── 阶段定义 ─────────────────────────────

/// 流水线阶段。`Dashboard` 会把这些阶段串成一次“全域扫描”。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StageKind {
    /// ICMP 存活探测
    Ping,
    /// 快速扫存活以填充系统 ARP 表，再读取 ARP 表得到 MAC
    ArpSweep,
    /// TCP 端口扫描
    PortScan,
    /// 服务指纹识别
    ServiceProbe,
    /// NetBIOS / SMB 共享发现
    ShareScan,
    /// SSDP + mDNS 广播服务发现
    LanDiscovery,
}

impl StageKind {
    pub fn label(self) -> &'static str {
        match self {
            StageKind::Ping => "ICMP 存活探测",
            StageKind::ArpSweep => "ARP 表填充与读取",
            StageKind::PortScan => "TCP 端口扫描",
            StageKind::ServiceProbe => "服务指纹识别",
            StageKind::ShareScan => "NetBIOS / SMB 共享发现",
            StageKind::LanDiscovery => "SSDP / mDNS 广播发现",
        }
    }

    /// 该阶段的工作项是否按“主机”计数（否则按 主机×端口）。
    pub fn per_port(self) -> bool {
        matches!(self, StageKind::PortScan | StageKind::ServiceProbe)
    }
}

// ───────────────────────────── 活动作业 ─────────────────────────────

pub struct ActiveJob {
    /// 发起该作业的功能模块。UI 目前未直接读取，但作为作业归属信息保留：
    /// 用于诊断“多模块并发/切换”时的进度与结果归属，后续按模块过滤进度也会用到。
    #[allow(dead_code)]
    pub module: Module,
    pub rx: Receiver<Event>,
    pub cancel: Arc<AtomicBool>,
    pub done: Arc<AtomicUsize>,
    pub stage: Arc<Mutex<StageProgress>>,
    pub started: Instant,
    pub handle: Option<JoinHandle<()>>,
}

#[derive(Clone, Debug, Default)]
pub struct StageProgress {
    pub name: String,
    pub index: usize,
    pub count: usize,
    pub total: usize,
}

impl ActiveJob {
    /// 非阻塞排空事件通道。
    pub fn drain(&self) -> Vec<Event> {
        let mut out = Vec::new();
        loop {
            match self.rx.try_recv() {
                Ok(e) => out.push(e),
                Err(_) => break,
            }
        }
        out
    }

    pub fn progress(&self) -> StageProgress {
        match self.stage.lock() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        }
    }

    pub fn done_count(&self) -> usize {
        self.done.load(Ordering::Relaxed)
    }

    pub fn request_cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    pub fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }
}

impl Drop for ActiveJob {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

// ───────────────────────────── 启动流水线 ─────────────────────────────

/// 工作池：对 `items` 的每个元素调用 `f`，并发度 `workers`。
fn run_stage<T, F>(em: &Emitter, items: &[T], workers: usize, f: F)
where
    T: Sync,
    F: Fn(&T, &Emitter) + Sync,
{
    if items.is_empty() {
        return;
    }
    let next = AtomicUsize::new(0);
    let n = workers.clamp(1, 512).min(items.len());

    thread::scope(|scope| {
        for _ in 0..n {
            let em = em.clone();
            let next = &next;
            let f = &f;
            scope.spawn(move || loop {
                if em.cancelled() {
                    break;
                }
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= items.len() {
                    break;
                }
                // 单点故障隔离：畸形响应导致的 panic 只丢弃该项
                let _ = catch_unwind(AssertUnwindSafe(|| f(&items[i], &em)));
                em.complete();
            });
        }
    });
}

pub struct PipelineRequest {
    pub module: Module,
    pub targets: TargetSet,
    pub settings: Settings,
    pub stages: Vec<StageKind>,
}

/// 依据模块选择默认阶段组合。
pub fn default_stages(module: Module, settings: &Settings) -> Vec<StageKind> {
    match module {
        Module::Dashboard => {
            let mut s = vec![StageKind::Ping, StageKind::ArpSweep];
            if settings.port.preset != PortPreset::Custom || !settings.port.custom_ports.trim().is_empty() {
                s.push(StageKind::PortScan);
            }
            s.push(StageKind::ServiceProbe);
            s.push(StageKind::ShareScan);
            if settings.lan_discovery {
                s.push(StageKind::LanDiscovery);
            }
            s
        }
        Module::Ping => vec![StageKind::Ping],
        Module::Mac => vec![StageKind::ArpSweep],
        Module::Port => {
            let mut s = vec![StageKind::PortScan];
            if settings.port.grab_banner {
                s.push(StageKind::ServiceProbe);
            }
            s
        }
        Module::Share => vec![StageKind::ShareScan],
        Module::Service => {
            let mut s = vec![StageKind::ServiceProbe];
            if settings.lan_discovery {
                s.push(StageKind::LanDiscovery);
            }
            s
        }
        // 以下三个模块由各自的引擎接管，正常路径都不会走到流水线：
        // 长 Ping 走 `scan::latency`；子网计算器是**纯本地算术**，不发任何报文；
        // 远程会话走 `scan::telnet` 与 `core::ssh::client`。
        // 统一给一个安全兜底阶段，避免空阶段集触发「目标集合为空」误判。
        Module::Monitor | Module::Subnet | Module::Remote => vec![StageKind::Ping],
    }
}

/// 启动流水线并返回活动作业句柄。
pub fn start(req: PipelineRequest) -> ActiveJob {
    let (tx, rx) = channel::<Event>();
    let cancel = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicUsize::new(0));
    let stage = Arc::new(Mutex::new(StageProgress::default()));

    let module = req.module;
    let settings = req.settings.clone();
    let targets = req.targets.hosts.clone();
    let stages = req.stages.clone();

    let c2 = cancel.clone();
    let d2 = done.clone();
    let s2 = stage.clone();
    let tx2 = tx.clone();

    let handle = thread::spawn(move || {
        let started = Instant::now();
        let em = Emitter {
            tx: tx2,
            cancel: c2.clone(),
            done: d2.clone(),
        };

        if targets.is_empty() {
            em.err("TARGET", "目标集合为空，未执行任何扫描");
            let _ = tx.send(Event::Finished {
                cancelled: false,
                elapsed_ms: started.elapsed().as_millis(),
                error: Some("目标集合为空".to_string()),
            });
            return;
        }

        let ports = settings.resolved_ports();
        let multi_port = stages.iter().any(|s| s.per_port());
        if multi_port && ports.is_empty() {
            em.err("PORT", "端口列表为空，无法执行端口/服务扫描");
            let _ = tx.send(Event::Finished {
                cancelled: false,
                elapsed_ms: started.elapsed().as_millis(),
                error: Some("端口列表为空".to_string()),
            });
            return;
        }

        em.ok(
            "SCAN",
            format!(
                "任务启动 · 模块 {} · 主机 {} · 并发 {}",
                module.title(),
                targets.len(),
                settings.concurrency
            ),
        );

        let total_stages = stages.len();
        for (idx, kind) in stages.iter().enumerate() {
            if em.cancelled() {
                break;
            }

            // 计算本阶段工作项
            let items: Vec<(NetAddr, u16)> = if kind.per_port() {
                let mut v = Vec::with_capacity(targets.len().saturating_mul(ports.len()));
                for ip in &targets {
                    for p in &ports {
                        v.push((*ip, *p));
                    }
                }
                v
            } else {
                targets.iter().map(|ip| (*ip, 0u16)).collect()
            };

            d2.store(0, Ordering::Relaxed);
            if let Ok(mut g) = s2.lock() {
                *g = StageProgress {
                    name: kind.label().to_string(),
                    index: idx,
                    count: total_stages,
                    total: items.len(),
                };
            }
            em.send(Event::Stage {
                name: kind.label().to_string(),
                total: items.len(),
                index: idx,
                count: total_stages,
            });

            run_stage(&em, &items, settings.concurrency, |item, em| {
                let (ip, port) = *item;
                match kind {
                    StageKind::Ping => super::super::scan::ping::probe_with_report(ip, &settings, em),
                    StageKind::ArpSweep => super::super::scan::arp::sweep_host(ip, &settings, em),
                    StageKind::PortScan => super::super::scan::port::scan_one(ip, port, &settings, em),
                    StageKind::ServiceProbe => {
                        super::super::scan::service::probe_one(ip, port, &settings, em)
                    }
                    StageKind::ShareScan => super::super::scan::share::scan_host(ip, &settings, em),
                    StageKind::LanDiscovery => { /* 广播阶段整段执行，见下方单独处理 */ }
                }
            });

            // ARP 表必须在整段触发**全部完成之后**统一读取：
            // 内核对目标 MAC 的解析是异步的，逐主机读表必然读到半成品数据。
            if *kind == StageKind::ArpSweep && !em.cancelled() {
                super::super::scan::arp::collect(&targets, &em);
            }

            // 广播发现不属于“逐主机”模型，单独整段执行一次
            if *kind == StageKind::LanDiscovery && !em.cancelled() {
                d2.store(0, Ordering::Relaxed);
                em.send(Event::Stage {
                    name: kind.label().to_string(),
                    total: 1,
                    index: idx,
                    count: total_stages,
                });
                super::super::scan::service::lan_discovery(&settings, &em);
                em.complete();
            }

            // 阶段结束，若被取消则不再进入下一阶段
            if em.cancelled() {
                break;
            }
        }

        let cancelled = em.cancelled();
        if cancelled {
            em.warn("SCAN", "任务已被用户中断");
        } else {
            em.ok(
                "SCAN",
                format!("任务完成 · 耗时 {:.2}s", started.elapsed().as_secs_f64()),
            );
        }
        let _ = tx.send(Event::Finished {
            cancelled,
            elapsed_ms: started.elapsed().as_millis(),
            error: None,
        });
    });

    ActiveJob {
        module,
        rx,
        cancel,
        done,
        stage,
        started: Instant::now(),
        handle: Some(handle),
    }
}
