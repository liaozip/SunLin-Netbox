//! 长 Ping 采样引擎 —— 每个监测目标独占一条常驻线程，按固定周期发 ICMP 并上报样本。
//!
//! 与 `core::scheduler` 的一次性流水线不同，本引擎是**常驻循环**，直到收到取消
//! 信号才结束。每个目标一条线程，换来两点好处：
//!
//! 1. **互不干扰** —— 某个目标超时不会拖慢其它目标的采样节奏；
//! 2. **取消及时** —— 各线程在睡眠分片与周期边界上检查取消标志，最长延迟 100ms。
//!
//! 线程之间不共享任何可变状态（`mpsc::Sender` 与 `AtomicBool` 本身即线程安全），
//! 因此不存在数据竞争面；样本一律经事件通道单向流回界面层。
//!
//! 注意主管线程**不 join** 目标线程：`ActiveJob::drop` 会 join 主管线程，
//! 若主管在等在途探测返回，「停止监测」就会卡住 UI —— 而界面永不阻塞是本项目的硬约束。

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use super::ping;
use crate::core::addr::NetAddr;
use crate::core::monitor::{INTERVAL_MAX_MS, INTERVAL_MIN_MS, TIMEOUT_MAX_MS, TIMEOUT_MIN_MS};
use crate::core::scheduler::{ActiveJob, Emitter, Event, StageProgress};
use crate::core::types::Module;

/// 取消检查粒度：把等待切成小片，保证「停止监测」及时生效。
const CANCEL_TICK: Duration = Duration::from_millis(100);

/// 长 Ping 启动参数（由界面层从 `MonitorState` 快照而来）。
pub struct MonitorRequest {
    pub ips: Vec<NetAddr>,
    pub interval_ms: u64,
    pub timeout_ms: u64,
    pub payload: usize,
    pub tcp_fallback: bool,
    pub tcp_probe_ports: Vec<u16>,
}

/// 启动长 Ping 监测，返回常驻作业句柄。
///
/// 句柄被丢弃（或显式 `request_cancel()`）时会置位取消标志，
/// 各目标线程随即在 100ms 内退出。
pub fn start(req: MonitorRequest) -> ActiveJob {
    let (tx, rx) = channel::<Event>();
    let cancel = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicUsize::new(0));
    let stage = Arc::new(Mutex::new(StageProgress {
        name: "长 Ping 监测".to_string(),
        index: 0,
        count: 1,
        total: req.ips.len(),
    }));

    let interval = Duration::from_millis(req.interval_ms.clamp(INTERVAL_MIN_MS, INTERVAL_MAX_MS));
    let timeout = Duration::from_millis(req.timeout_ms.clamp(TIMEOUT_MIN_MS, TIMEOUT_MAX_MS));
    let payload = req.payload.clamp(1, 1024);
    let tcp_fallback = req.tcp_fallback;
    let ports = req.tcp_probe_ports;
    let ips = req.ips;

    let c_sup = cancel.clone();
    let d_sup = done.clone();
    let tx_sup = tx.clone();

    let handle = thread::spawn(move || {
        let em = Emitter::new(tx_sup.clone(), c_sup.clone(), d_sup);
        if ips.is_empty() {
            em.err("LAT", "未选择任何监测目标");
            let _ = tx_sup.send(Event::Finished {
                cancelled: false,
                elapsed_ms: 0,
                error: Some("未选择任何监测目标".to_string()),
            });
            return;
        }
        em.ok(
            "LAT",
            format!(
                "长 Ping 监测启动 · {} 个目标 · 周期 {}ms · 超时 {}ms",
                ips.len(),
                interval.as_millis(),
                timeout.as_millis()
            ),
        );
        let started = Instant::now();

        // 目标线程分离式启动：主管只负责等待取消信号。
        for ip in ips {
            let em = em.clone();
            let cancel = c_sup.clone();
            let ports = ports.clone();
            thread::spawn(move || loop {
                if cancel.load(Ordering::Relaxed) {
                    return;
                }
                let t0 = Instant::now();
                let (rtt, ttl) = match ping::icmp_once(ip, timeout, payload) {
                    Some((ms, ttl)) => (Some(ms as f32), ttl),
                    None if tcp_fallback && ping::tcp_alive(ip, &ports, timeout) => {
                        (Some(t0.elapsed().as_secs_f32() * 1000.0), None)
                    }
                    None => (None, None),
                };
                em.send(Event::Latency { ip, rtt_ms: rtt, ttl });
                em.complete();

                // 周期节流：探测耗时计入周期，慢目标不会把节奏越拖越长。
                let mut left = interval.saturating_sub(t0.elapsed());
                while left > Duration::ZERO {
                    if cancel.load(Ordering::Relaxed) {
                        return;
                    }
                    let step = left.min(CANCEL_TICK);
                    thread::sleep(step);
                    left = left.saturating_sub(step);
                }
            });
        }

        while !c_sup.load(Ordering::Relaxed) {
            thread::sleep(CANCEL_TICK);
        }
        em.warn(
            "LAT",
            format!("长 Ping 监测已停止 · 运行 {:.1}s", started.elapsed().as_secs_f32()),
        );
        let _ = tx_sup.send(Event::Finished {
            cancelled: true,
            elapsed_ms: started.elapsed().as_millis(),
            error: None,
        });
    });

    ActiveJob {
        module: Module::Monitor,
        rx,
        cancel,
        done,
        stage,
        started: Instant::now(),
        handle: Some(handle),
    }
}
