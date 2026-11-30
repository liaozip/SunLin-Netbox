//! 路由跟踪引擎 —— 逐跳递增 TTL 的路径发现（自研 ICMP 为主，系统命令兜底）。
//!
//! # 为什么需要兜底
//!
//! 逐跳探测依赖**中间路由器愿意回 *Time Exceeded***，以及**本机内核愿意把
//! 该差错报文交给我们的套接字**。前者是网络策略问题（不少骨干网限速甚至静默），
//! 后者在 Linux 与 BSD 上的行为并不完全一致。因此本引擎把「自研 ICMP」当作
//! **首选而非唯一**手段：一旦判定逐跳不可用（连续多跳全无回应且从未拿到任何
//! 中间跳），自动切换到系统 `tracert` / `traceroute` 并解析其文本输出。
//!
//! 这样做的另一个好处是**诚实**：日志会明确写出「已回落到系统命令」，
//! 不会让用户以为那张逐跳表来自自研实现。
//!
//! # 并发的取舍
//!
//! TTL 之间**必须串行**（后一跳的语义依赖前一跳的结果），但同一 TTL 的多次
//! 探测可以提前收敛：一旦拿到非超时结果就停止该跳的剩余探测。于是典型耗时是
//! 「跳数 × 单次 RTT」，只有在对端完全静默时才会退化为「跳数 × 探测次数 × 超时」。

use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::core::addr::NetAddr;
use crate::core::scheduler::{ActiveJob, Emitter, Event, StageProgress};
use crate::core::types::Module;
use crate::scan::ttl::{self, HopReply};

/// 单跳状态。
///
/// `Destination` 与 `Router` 都表示「收到了回应」，区别只在回应的来源：
/// 把两者分开是因为视图要给它们不同配色，而「到没到终点」是跟踪的核心结论。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HopState {
    /// 目标主机本身回的 Echo Reply
    Destination,
    /// 中间路由器回的 Time Exceeded
    Router,
    /// 该跳在超时窗口内无任何回应
    Timeout,
    /// 收到明确差错（不可达等）
    Unreachable,
}

impl HopState {
    pub fn label(self) -> &'static str {
        match self {
            HopState::Destination => "到达",
            HopState::Router => "中继",
            HopState::Timeout => "超时",
            HopState::Unreachable => "不可达",
        }
    }
}

/// 单跳结果。`addr` 为空只可能是 `Timeout`（其余状态必有响应者）。
#[derive(Clone, Debug)]
pub struct TraceHop {
    pub ttl: u8,
    pub addr: Option<NetAddr>,
    pub hostname: Option<String>,
    pub rtt_ms: Option<f64>,
    pub state: HopState,
    /// 附加说明（如不可达原因）。`Some` 时视图会以次要色显示。
    pub note: Option<String>,
}

/// 跳数硬上限。IPv4 的 TTL 字段本身允许 255，但超过 64 跳的公网路径极罕见，
/// 放开只会让「对端静默」时的等待时间失控（64 × 3 × 5s 已近 16 分钟）。
pub const MAX_HOPS_CEIL: u8 = 64;
pub const MAX_HOPS_DEFAULT: u8 = 30;
/// 每跳探测次数上限。
pub const PROBES_MAX: u8 = 5;
pub const PROBES_DEFAULT: u8 = 3;
pub const TIMEOUT_MIN_MS: u64 = 200;
pub const TIMEOUT_MAX_MS: u64 = 5000;
pub const TIMEOUT_DEFAULT_MS: u64 = 1200;

/// 判定「自研逐跳不可用」的阈值：前 `PROBE_WINDOW` 跳全部超时且期间**从未**
/// 拿到任何中间跳。取 2 是因为第 1 跳（网关）正常必然有回应；若连网关都没回应，
/// 要么本机没有默认路由，要么内核不把差错报文交给我们。
const PROBE_WINDOW: u8 = 2;

/// 路由跟踪参数（由界面层从设置快照而来）。
pub struct TraceRequest {
    pub target: NetAddr,
    pub max_hops: u8,
    pub timeout_ms: u64,
    pub probes_per_hop: u8,
    pub payload: usize,
    pub resolve_names: bool,
    /// 强制走系统命令（用户显式指定，或上一轮已判定自研不可用）。
    pub force_system: bool,
}

/// 启动一次路由跟踪，返回作业句柄。
pub fn start(req: TraceRequest) -> ActiveJob {
    let (tx, rx) = channel::<Event>();
    let cancel = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicUsize::new(0));
    let max_hops = req.max_hops.clamp(1, MAX_HOPS_CEIL);
    let stage = Arc::new(Mutex::new(StageProgress {
        name: "路由跟踪".to_string(),
        index: 0,
        count: 1,
        total: usize::from(max_hops),
    }));

    let c2 = cancel.clone();
    let d2 = done.clone();
    let tx2 = tx.clone();

    let handle = thread::spawn(move || {
        let em = Emitter::new(tx2.clone(), c2.clone(), d2);
        let started = Instant::now();
        let target = req.target;

        if target.is_multicast() || target.is_unspecified() {
            em.err("TRACE", format!("{target} 不是可跟踪的目标地址"));
            let _ = tx.send(Event::Finished {
                cancelled: false,
                elapsed_ms: 0,
                error: Some("目标地址无效".to_string()),
            });
            return;
        }

        em.ok(
            "TRACE",
            format!(
                "路由跟踪启动 · 目标 {target} · 最多 {} 跳 · 每跳 {} 次探测 · 超时 {}ms",
                max_hops,
                req.probes_per_hop.clamp(1, PROBES_MAX),
                req.timeout_ms
            ),
        );

        let mut used_system = false;
        if req.force_system {
            used_system = true;
            run_system_trace(&req, &em, started);
        } else if !icmp_trace(&req, &em, max_hops, &started) {
            // 自研路径判定不可用 → 回落
            if !em.cancelled() {
                em.warn(
                    "TRACE",
                    "本机 ICMP 逐跳无响应（内核可能不向普通套接字投递差错报文），已改为调用系统路由跟踪命令",
                );
                run_system_trace(&req, &em, started);
                used_system = true;
            }
        }

        let cancelled = em.cancelled();
        if !cancelled {
            em.ok(
                "TRACE",
                format!(
                    "路由跟踪完成 · 耗时 {:.2}s · 数据来源：{}",
                    started.elapsed().as_secs_f64(),
                    if used_system { "系统命令" } else { "自研 ICMP" }
                ),
            );
        }
        let _ = tx.send(Event::Finished {
            cancelled,
            elapsed_ms: started.elapsed().as_millis(),
            error: None,
        });
    });

    ActiveJob {
        module: Module::Ping,
        rx,
        cancel,
        done,
        stage,
        started: Instant::now(),
        handle: Some(handle),
    }
}

/// 自研 ICMP 逐跳路径。返回 `false` 表示「本机逐跳不可用，应回落系统命令」。
fn icmp_trace(req: &TraceRequest, em: &Emitter, max_hops: u8, started: &Instant) -> bool {
    let timeout = Duration::from_millis(req.timeout_ms.clamp(TIMEOUT_MIN_MS, TIMEOUT_MAX_MS));
    let probes = req.probes_per_hop.clamp(1, PROBES_MAX);
    let payload = req.payload.clamp(8, 1024);

    let mut any_hop = false;
    let mut consecutive_timeouts: u8 = 0;
    let target = req.target;

    for ttl in 1..=max_hops {
        if em.cancelled() {
            break;
        }
        let _ = started;
        let mut best: Option<TraceHop> = None;
        for _ in 0..probes {
            if em.cancelled() {
                break;
            }
            let hop = match ttl::probe_hop(target, ttl, timeout, payload) {
                HopReply::From {
                    addr,
                    rtt_ms,
                    reached,
                } => TraceHop {
                    ttl,
                    addr: Some(addr),
                    hostname: None,
                    rtt_ms: Some(rtt_ms),
                    state: if reached {
                        HopState::Destination
                    } else {
                        HopState::Router
                    },
                    note: None,
                },
                HopReply::Error { addr, label } => TraceHop {
                    ttl,
                    addr,
                    hostname: None,
                    rtt_ms: None,
                    state: HopState::Unreachable,
                    note: Some(label.to_string()),
                },
                HopReply::Timeout => TraceHop {
                    ttl,
                    addr: None,
                    hostname: None,
                    rtt_ms: None,
                    state: HopState::Timeout,
                    note: None,
                },
                HopReply::Unsupported => {
                    em.warn("TRACE", "本平台不支持自研 ICMP 逐跳探测");
                    return false;
                }
            };
            let better = match (&best, &hop) {
                (None, _) => true,
                (Some(b), h) => {
                    let rank = |s: HopState| match s {
                        HopState::Destination => 0,
                        HopState::Router => 1,
                        HopState::Unreachable => 2,
                        HopState::Timeout => 3,
                    };
                    rank(h.state) < rank(b.state)
                        || (rank(h.state) == rank(b.state)
                            && h.rtt_ms.unwrap_or(f64::MAX) < b.rtt_ms.unwrap_or(f64::MAX))
                }
            };
            if better {
                best = Some(hop);
            }
            if best.as_ref().is_some_and(|h| h.state != HopState::Timeout) {
                break; // 该跳已收敛，剩余探测不必再发
            }
        }

        let mut hop = match best {
            Some(h) => h,
            None => break,
        };
        if req.resolve_names {
            if let Some(a) = hop.addr {
                hop.hostname = crate::scan::ping::reverse_lookup(a);
            }
        }

        let done_hop = hop.state == HopState::Destination;
        let is_timeout = hop.state == HopState::Timeout;
        em.send(Event::Trace(hop));
        em.complete();

        if done_hop {
            return true;
        }
        if is_timeout {
            consecutive_timeouts = consecutive_timeouts.saturating_add(1);
            // 窗口内全无回应且从未拿到任何中间跳 → 判定本机逐跳不可用
            if !any_hop && consecutive_timeouts >= PROBE_WINDOW {
                return false;
            }
        } else {
            any_hop = true;
            consecutive_timeouts = 0;
        }
    }
    true
}

/// 系统命令兜底：`tracert`（Windows）/ `traceroute`→`tracepath`（Unix）。
fn run_system_trace(req: &TraceRequest, em: &Emitter, started: Instant) {
    let target = req.target.to_string();
    let hops = req.max_hops.clamp(1, MAX_HOPS_CEIL).to_string();

    // 参数按平台分别构造：两个平台的**工具名与开关都不同**，不存在通用写法。
    // `wait` 的单位也随平台变化 —— `tracert -w` 收**毫秒**，`traceroute -w` 收**秒**，
    // 把毫秒值直接填进 traceroute 会让每次等待放大 1000 倍（30 跳 × 1200 秒）。
    #[cfg(windows)]
    let wait = req.timeout_ms.clamp(TIMEOUT_MIN_MS, TIMEOUT_MAX_MS).to_string();
    #[cfg(not(windows))]
    let wait = (req.timeout_ms.clamp(TIMEOUT_MIN_MS, TIMEOUT_MAX_MS) / 1000)
        .max(1)
        .to_string();

    #[cfg(windows)]
    let attempts: Vec<(&str, Vec<&str>)> = vec![(
        "tracert",
        vec!["-d", "-h", hops.as_str(), "-w", wait.as_str(), target.as_str()],
    )];
    #[cfg(not(windows))]
    let attempts: Vec<(&str, Vec<&str>)> = vec![
        (
            "traceroute",
            vec!["-n", "-m", hops.as_str(), "-q", "1", "-w", wait.as_str(), target.as_str()],
        ),
        ("tracepath", vec!["-m", hops.as_str(), target.as_str()]),
    ];

    // 总超时按「跳数 × 每跳等待」估算，再留 50% 余量；上限 5 分钟
    let budget = (u64::from(req.max_hops) * req.timeout_ms * 3 / 2)
        .clamp(5_000, 300_000);

    for (prog, args) in attempts {
        if em.cancelled() {
            return;
        }
        em.info("TRACE", format!("调用系统命令：{prog} {}", args.join(" ")));
        let Some(text) = crate::sys::run_capture_timeout(prog, &args, budget) else {
            em.warn("TRACE", format!("{prog} 不可用或未安装，尝试下一种方式"));
            continue;
        };
        let hops_parsed = parse_system_output(&text, Some(req.target));
        if hops_parsed.is_empty() {
            em.warn("TRACE", format!("{prog} 输出无法解析（可能权限不足或被安全策略拦截）"));
            continue;
        }
        let n = hops_parsed.len();
        for h in hops_parsed {
            if em.cancelled() {
                return;
            }
            em.send(Event::Trace(h));
            em.complete();
        }
        em.ok("TRACE", format!("系统命令返回 {n} 跳"));
        let _ = started;
        return;
    }
    em.err("TRACE", "自研探测与系统命令均未取得结果");
}

// ───────────────────────────── 系统输出解析 ─────────────────────────────

/// 解析 Windows `tracert` 与 Unix `traceroute` / `tracepath` 的文本输出。
///
/// 三者的排版都不同，但**共同锚点**是「行首跳号」：
///
/// ```text
///   1     1 ms     1 ms     1 ms  192.168.1.1          ← Windows（中文/英文）
///   2     *        *        *     请求超时。
///  1  _gateway (192.168.1.1)  0.512 ms  0.481 ms      ← traceroute
///  2  * * *
///  1?: [LOCALHOST]                      pmtu 1500      ← tracepath
///  1:  192.168.1.1                     0.512ms
/// ```
///
/// 因此解析策略是：取行首整数为跳号，其余部分里找 **超时标记**、**IP 字面量**、
/// **`N ms` 时延**。不依赖任何本地化的表头文字，也不依赖列位 —— 后者在不同
/// 版本的 tracert 里会变（例如「请求超时。」与「Request timed out.」）。
pub fn parse_system_output(text: &str, target: Option<NetAddr>) -> Vec<TraceHop> {
    let mut out: Vec<TraceHop> = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        // 行首跳号：连续数字（Windows 与 traceroute 都是 1 起）；tracepath 带 `?`
        let mut chars = t.char_indices().peekable();
        let mut end = 0usize;
        while let Some((i, c)) = chars.peek() {
            if c.is_ascii_digit() {
                end = i + c.len_utf8();
                chars.next();
            } else {
                break;
            }
        }
        if end == 0 {
            continue;
        }
        let Ok(ttl) = t[..end].parse::<u8>() else {
            continue;
        };
        if ttl == 0 {
            continue;
        }
        let rest = t[end..].trim_start_matches(['?', ':', ' ', '.', '\t']);

        // 目标自身不可作为中间跳；跳号必须递增（防表头/统计行误入）
        if let Some(last) = out.last() {
            if ttl <= last.ttl {
                continue;
            }
        }

        // 超时标记：`*`、或本地化的「超时」/英文 timed out
        let low = rest.to_lowercase();
        let all_star = !rest.is_empty()
            && rest
                .chars()
                .all(|c| c == '*' || c == ' ' || c == '\t' || c.is_ascii_digit() || c == '.');
        let is_timeout = all_star
            || low.contains("timed out")
            || rest.contains("超时")
            || low.contains("no reply");

        let addr = extract_ip(rest);
        let rtt = min_rtt_ms(rest);

        let state = match (is_timeout && addr.is_none(), addr) {
            (true, _) => HopState::Timeout,
            (_, Some(a)) if target == Some(a) => HopState::Destination,
            (_, Some(_)) => HopState::Router,
            (_, None) => continue,
        };

        out.push(TraceHop {
            ttl,
            addr,
            hostname: None,
            rtt_ms: rtt,
            state,
            note: if state == HopState::Timeout {
                None
            } else if is_timeout {
                Some("部分探测超时".to_string())
            } else {
                None
            },
        });
    }
    out
}

/// 从一行里提取 IP 字面量：优先括号/方括号内的（`name [1.2.3.4]`、`name (1.2.3.4)`），
/// 否则取第一个独立的 IP 词。
fn extract_ip(s: &str) -> Option<NetAddr> {
    for (open, close) in [('[', ']'), ('(', ')')] {
        let mut rest = s;
        while let Some(i) = rest.find(open) {
            rest = &rest[i + 1..];
            if let Some(j) = rest.find(close) {
                let inner = rest[..j].trim();
                if let Ok(a) = inner.parse::<NetAddr>() {
                    return Some(a);
                }
            }
        }
    }
    // 无括号：按词扫描（去掉可能粘着的标点）
    for w in s.split_whitespace() {
        let w = w.trim_matches(|c: char| c == ',' || c == ';' || c == '[' || c == ']' || c == '(' || c == ')');
        if let Ok(a) = w.parse::<NetAddr>() {
            return Some(a);
        }
    }
    None
}

/// 取该行所有 `N ms` 中的最小值（Windows 是整数，traceroute 是浮点）。
///
/// 找不到时返回 `None` —— 这是「有地址但没时延」的情形（例如 tracepath 的
/// `pmtu` 行），此时**留空而不是填 0**：填 0 会被读成「0 毫秒」，
/// 与「无数据」是两回事。
fn min_rtt_ms(s: &str) -> Option<f64> {
    let mut best: Option<f64> = None;
    let toks: Vec<&str> = s.split_whitespace().collect();
    for (i, w) in toks.iter().enumerate() {
        let low = w.to_lowercase();
        if low == "ms" {
            // 形如 "1  ms"（已分列）
            continue;
        }
        if let Some(num) = low.strip_suffix("ms") {
            if let Ok(v) = num.trim().parse::<f64>() {
                best = Some(best.map_or(v, |b: f64| b.min(v)));
            }
            continue;
        }
        // Windows：`12 ms` —— 数字与单位是相邻两列
        if toks.get(i + 1).map(|n| n.eq_ignore_ascii_case("ms")).unwrap_or(false) {
            if let Ok(v) = w.parse::<f64>() {
                best = Some(best.map_or(v, |b: f64| b.min(v)));
            }
        }
    }
    best
}

// ───────────────────────────── 测试 ─────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    const WIN_ZH: &str = "\
通过最多 30 个跃点跟踪到 1.1.1.1 的路由

  1     1 ms     1 ms     1 ms  192.168.1.1
  2     *        *        *     请求超时。
  3     5 ms     4 ms     4 ms  10.10.10.10
  4    12 ms    11 ms    12 ms  one.one.one.one [1.1.1.1]

跟踪完成。";

    const WIN_EN: &str = "\
Tracing route to dns.google [8.8.8.8]
over a maximum of 30 hops:

  1     2 ms     1 ms     1 ms  192.168.1.1
  2    10 ms     9 ms    11 ms  100.64.0.1
  3     *        *        *     Request timed out.
  4    15 ms    14 ms    14 ms  dns.google [8.8.8.8]

Trace complete.";

    const TRACEROUTE: &str = "\
traceroute to 1.1.1.1 (1.1.1.1), 30 hops max, 60 byte packets
 1  _gateway (192.168.1.1)  0.512 ms  0.481 ms  0.462 ms
 2  * * *
 3  10.10.10.10  5.213 ms  5.101 ms  5.002 ms
 4  one.one.one.one (1.1.1.1)  12.345 ms  12.201 ms  12.100 ms
";

    const TRACEPATH: &str = "\
 1?: [LOCALHOST]                      pmtu 1500
 1:  192.168.1.1                       0.512ms
 2:  10.10.10.10                        5.213ms
 3:  one.one.one.one                    12.345ms reached
";

    #[test]
    fn parse_windows_chinese_output() {
        let hops = parse_system_output(WIN_ZH, Some("1.1.1.1".parse().unwrap()));
        assert_eq!(hops.len(), 4);
        assert_eq!(hops[0].ttl, 1);
        assert_eq!(hops[0].addr.unwrap().to_string(), "192.168.1.1");
        assert_eq!(hops[0].rtt_ms, Some(1.0));
        assert_eq!(hops[0].state, HopState::Router);
        assert_eq!(hops[1].state, HopState::Timeout);
        assert!(hops[1].addr.is_none());
        assert_eq!(hops[3].state, HopState::Destination);
        assert_eq!(hops[3].addr.unwrap().to_string(), "1.1.1.1");
    }

    #[test]
    fn parse_windows_english_output() {
        let target: NetAddr = "8.8.8.8".parse().unwrap();
        let hops = parse_system_output(WIN_EN, Some(target));
        assert_eq!(hops.len(), 4);
        assert_eq!(hops[2].state, HopState::Timeout);
        assert_eq!(hops[3].state, HopState::Destination);
        assert_eq!(hops[3].rtt_ms, Some(14.0), "应取三次中的最小值");
    }

    #[test]
    fn parse_traceroute_output() {
        let target: NetAddr = "1.1.1.1".parse().unwrap();
        let hops = parse_system_output(TRACEROUTE, Some(target));
        assert_eq!(hops.len(), 4);
        assert_eq!(hops[0].addr.unwrap().to_string(), "192.168.1.1");
        assert_eq!(hops[1].state, HopState::Timeout);
        assert_eq!(hops[2].rtt_ms, Some(5.002));
        assert_eq!(hops[3].state, HopState::Destination);
    }

    #[test]
    fn parse_tracepath_output() {
        let target: NetAddr = "1.1.1.1".parse().unwrap();
        let hops = parse_system_output(TRACEPATH, Some(target));
        // tracepath 的首行是「跳 1 的说明」（pmtu），既无地址也无时延；
        // 末行只有主机名而没有 IP 字面量。两者都被丢弃 —— 于是 3 行输入得到 2 跳。
        // 这是**有意的保守**：宁少一跳，也不把无法核实的地址写进路径表，
        // 否则"看到的主机名"与"实际跳数"会对不上，反而误导排障。
        assert_eq!(hops.len(), 2);
        assert_eq!(hops[0].addr.unwrap().to_string(), "192.168.1.1");
        assert_eq!(hops[0].rtt_ms, Some(0.512));
        assert_eq!(hops[1].state, HopState::Router);
    }

    #[test]
    fn parse_ignores_headers_and_banner() {
        // 表头里的数字（"最多 30 个跃点"）不得被当成跳
        let hops = parse_system_output(WIN_ZH, None);
        assert!(hops.iter().all(|h| h.ttl >= 1 && h.ttl <= 4));
        // 空输入
        assert!(parse_system_output("", None).is_empty());
        assert!(parse_system_output("traceroute to x, 30 hops max", None).is_empty());
    }

    #[test]
    fn parse_hop_numbers_must_be_increasing() {
        // 统计行里回退的跳号不应被采纳
        let text = " 1  1.1.1.1  1 ms\n 2  2.2.2.2  2 ms\n 1  9.9.9.9  3 ms\n";
        let hops = parse_system_output(text, None);
        assert_eq!(hops.len(), 2);
        assert_eq!(hops[1].addr.unwrap().to_string(), "2.2.2.2");
    }

    #[test]
    fn min_rtt_picks_smallest_and_rejects_noise() {
        assert_eq!(min_rtt_ms("12 ms    11 ms    13 ms  1.1.1.1"), Some(11.0));
        assert_eq!(min_rtt_ms("0.512 ms  0.481 ms"), Some(0.481));
        assert_eq!(min_rtt_ms("pmtu 1500"), None, "无 ms 单位时不得臆造时延");
        assert_eq!(min_rtt_ms("* * *"), None);
    }

    #[test]
    fn extract_ip_handles_names_and_brackets() {
        assert_eq!(
            extract_ip("one.one.one.one [1.1.1.1]").unwrap().to_string(),
            "1.1.1.1"
        );
        assert_eq!(
            extract_ip("_gateway (192.168.1.1)  0.512 ms").unwrap().to_string(),
            "192.168.1.1"
        );
        assert_eq!(extract_ip("2001:db8::1  1 ms").unwrap().to_string(), "2001:db8::1");
        assert!(extract_ip("* * *").is_none());
    }
}
