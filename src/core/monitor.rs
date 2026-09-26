//! 长 Ping（时延监测）核心模型 —— 多目标的连续时延采样、统计与曲线数据供给。
//!
//! 与 `core::scheduler` 的分工：那边负责**一次性扫描**（每目标一条结果），
//! 这边负责**持续采样**（每目标一条**时间序列**）。两者数据形状不同，
//! 因此不复用 `PingResult`，而是单独维护定长样本序列 —— 否则 `Results`
//! 会随运行时间无界增长。
//!
//! 本模块**不含任何 GUI 依赖**：只提供序列与统计，「数据 → 几何」的映射
//! 全部留给 `gui::views`。

use super::addr::NetAddr;

/// 单目标的样本保留上限（1 秒周期下约 4 分钟窗口）。超出后丢弃最旧样本。
pub const SAMPLE_CAP: usize = 240;
/// 同时监测目标数的**硬上限**。用户可在 `1..=HOST_CEIL` 之间自行收紧。
///
/// 定这个数的**不是**线程数或带宽 —— 每目标一条常驻线程，128 条线程（64 位下默认
/// 2 MiB 栈、按需提交）与 128 次/秒的 ICMP 探测都远未到瓶颈；真正的约束是
/// **叠加曲线的可读性与逐帧绘制量**，后者由 `VISIBLE_CAP` 单独兜住。
pub const HOST_CEIL: usize = 128;
/// 默认同时监测目标数 —— 兼顾「图例可读」与「轮询开销可忽略」。
pub const HOST_DEFAULT: usize = 24;
/// 叠加曲线上**同时可见（因而要逐帧绘制）的曲线数上限**。
///
/// 「监测规模」与「绘图规模」是两件事：采 128 个目标是合理的（看的是统计表），
/// 但把 128 条线叠在同一张图上既分不清哪条是哪条，又要每帧重建约 12 万个三角形。
/// 因此新目标在可见数已满时**默认隐藏**，由用户按需勾选 ——
/// 这样「可见」与「绘制」始终一致，**不存在"标记为可见却不绘制"的静默丢弃**。
pub const VISIBLE_CAP: usize = 24;
/// 采样周期可调范围（毫秒）。
pub const INTERVAL_MIN_MS: u64 = 200;
pub const INTERVAL_MAX_MS: u64 = 10_000;
/// 单次探测超时可调范围（毫秒）。上界刻意压低：超时越长，丢包越迟才被确认。
pub const TIMEOUT_MIN_MS: u64 = 100;
pub const TIMEOUT_MAX_MS: u64 = 3_000;

// ───────────────────────────── 加入监测的结果 ─────────────────────────────

/// 加入监测失败的原因。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AddError {
    /// 已达同时监测上限
    Full,
    /// 该地址已在监测列表中
    Duplicate,
    /// 目标是 0.0.0.0 / 广播 / 组播等不可作为监测对象的地址
    NotUnicast,
}

impl AddError {
    pub fn label(self) -> &'static str {
        match self {
            AddError::Full => "已达同时监测上限",
            AddError::Duplicate => "该地址已在监测列表中",
            AddError::NotUnicast => "该地址不是可探测的单播地址",
        }
    }
}

// ───────────────────────────── 单个目标的采样序列 ─────────────────────────────

/// 单个目标的时延采样序列。
///
/// 样本按**时间序**存于 `Vec`（最旧在前、最新在后），因此可以直接当作
/// `&[Option<f32>]` 交给绘图层 —— 定长环形容器的两段式切片会让
/// 折线绘制分裂成两段，得不偿失。代价是每次入队一次前端搬移，
/// 但样本上限仅 240 项、周期以秒计，实测开销可忽略。
#[derive(Clone, Debug)]
pub struct LatencySeries {
    pub ip: NetAddr,
    /// 展示名：优先主机名，缺失时退化为 IP 字符串。
    pub label: String,
    /// 时间序样本；`None` 表示该轮丢包（超时且 TCP 兜底亦未通过）。
    samples: Vec<Option<f32>>,

    pub sent: u64,
    pub recv: u64,
    /// 有效样本的最小 / 最大值（`recv == 0` 时无意义，取值 0）。
    pub min_ms: f32,
    pub max_ms: f32,
    sum_ms: f64,
    /// 最近一轮的时延；`None` 表示最近一轮丢包。
    pub last_ms: Option<f32>,
    pub last_ttl: Option<u8>,
    /// 与上一有效样本的绝对差（RFC 3550 抖动算法的简化形式）。
    pub jitter_ms: f32,
    /// 当前连续丢包数 / 历史最长连续丢包数。
    pub loss_streak: u32,
    pub max_loss_streak: u32,
    /// 是否在叠加曲线中显示（由图例开关控制）。
    pub visible: bool,
}

impl LatencySeries {
    pub fn new(ip: NetAddr, label: String) -> Self {
        LatencySeries {
            ip,
            label,
            samples: Vec::with_capacity(SAMPLE_CAP),
            sent: 0,
            recv: 0,
            min_ms: 0.0,
            max_ms: 0.0,
            sum_ms: 0.0,
            last_ms: None,
            last_ttl: None,
            jitter_ms: 0.0,
            loss_streak: 0,
            max_loss_streak: 0,
            visible: true,
        }
    }

    /// 记入一个采样结果并滚动统计。这是本结构唯一的写入入口。
    pub fn push(&mut self, rtt: Option<f32>, ttl: Option<u8>) {
        self.sent += 1;
        match rtt {
            Some(v) => {
                let v = if v.is_finite() { v.max(0.0) } else { 0.0 };
                if self.recv == 0 {
                    self.min_ms = v;
                    self.max_ms = v;
                } else {
                    if v < self.min_ms {
                        self.min_ms = v;
                    }
                    if v > self.max_ms {
                        self.max_ms = v;
                    }
                }
                self.recv += 1;
                self.sum_ms += f64::from(v);
                if let Some(prev) = self.last_ms {
                    self.jitter_ms = (prev - v).abs();
                }
                self.last_ms = Some(v);
                if ttl.is_some() {
                    self.last_ttl = ttl;
                }
                self.loss_streak = 0;
                self.samples.push(Some(v));
            }
            None => {
                self.last_ms = None;
                self.loss_streak += 1;
                if self.loss_streak > self.max_loss_streak {
                    self.max_loss_streak = self.loss_streak;
                }
                self.samples.push(None);
            }
        }
        if self.samples.len() > SAMPLE_CAP {
            let drop_n = self.samples.len() - SAMPLE_CAP;
            self.samples.drain(0..drop_n);
        }
    }

    /// 时间序样本视图（最旧在前）。
    pub fn samples(&self) -> &[Option<f32>] {
        &self.samples
    }

    pub fn len(&self) -> usize {
        self.samples.len()
    }

    pub fn avg_ms(&self) -> Option<f32> {
        if self.recv == 0 {
            None
        } else {
            Some((self.sum_ms / self.recv as f64) as f32)
        }
    }

    /// 丢包率（%，保留一位小数由调用方决定）。
    pub fn loss_percent(&self) -> f32 {
        if self.sent == 0 {
            0.0
        } else {
            ((self.sent - self.recv) as f64 / self.sent as f64 * 100.0) as f32
        }
    }

    /// 最近一轮是否丢包。
    pub fn last_lost(&self) -> bool {
        self.sent > 0 && self.last_ms.is_none()
    }

    /// 保留目标但清空采样与统计 —— 「重置采样」按钮用。
    pub fn reset(&mut self) {
        self.samples.clear();
        self.sent = 0;
        self.recv = 0;
        self.min_ms = 0.0;
        self.max_ms = 0.0;
        self.sum_ms = 0.0;
        self.last_ms = None;
        self.last_ttl = None;
        self.jitter_ms = 0.0;
        self.loss_streak = 0;
        self.max_loss_streak = 0;
    }
}

// ───────────────────────────── 监测集合统计 ─────────────────────────────

/// 整个监测集合的汇总（供磁贴使用）。
#[derive(Clone, Debug, Default)]
pub struct MonitorTotals {
    pub hosts: usize,
    pub sent: u64,
    pub recv: u64,
    pub loss_percent: f32,
    pub avg_ms: f32,
    pub min_ms: f32,
    pub max_ms: f32,
    /// 丢包最严重的目标（并列时取先加入者）。
    pub worst_loss_ip: Option<NetAddr>,
}

// ───────────────────────────── 监测状态 ─────────────────────────────

/// 长 Ping 监测的完整状态：目标集合 + 采样参数。
#[derive(Clone, Debug)]
pub struct MonitorState {
    pub series: Vec<LatencySeries>,
    /// 同时监测目标数上限（1..=HOST_CEIL）。
    limit: usize,
    /// 采样周期（ms）：单个目标两轮探测之间的间隔。
    pub interval_ms: u64,
    /// 单轮探测超时（ms）。
    pub timeout_ms: u64,
    /// ICMP 载荷字节数。
    pub payload: usize,
    /// ICMP 无响应时用 TCP 握手兜底。**长 Ping 默认关闭** ——
    /// 兜底会把「丢包」变成「高时延」，而丢包本身正是时延监测要观测的信号。
    pub tcp_fallback: bool,
    pub tcp_probe_ports: Vec<u16>,
    /// 本轮的启动时刻（`egui` 时间轴秒数）。`None` 表示从未启动过。
    pub started: Option<f32>,
}

impl Default for MonitorState {
    fn default() -> Self {
        MonitorState {
            series: Vec::new(),
            limit: HOST_DEFAULT,
            interval_ms: 1000,
            timeout_ms: 1000,
            payload: 32,
            tcp_fallback: false,
            tcp_probe_ports: vec![445, 139, 80, 443, 22, 3389],
            started: None,
        }
    }
}

impl MonitorState {
    /// 该地址是否属于**可探测**的监测对象：排除未指定地址、组播与 IPv4 广播。
    /// IPv6 无广播概念，由 `NetAddr::is_probeable` 统一处理族差异。
    fn acceptable(ip: NetAddr) -> bool {
        ip.is_probeable()
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    /// 设置上限；自动钳制到 `1..=HOST_CEIL`，并**立即裁剪**超出的目标。
    pub fn set_limit(&mut self, v: usize) {
        self.limit = v.clamp(1, HOST_CEIL);
        if self.series.len() > self.limit {
            self.series.truncate(self.limit);
        }
    }

    pub fn len(&self) -> usize {
        self.series.len()
    }

    pub fn is_empty(&self) -> bool {
        self.series.is_empty()
    }

    pub fn contains(&self, ip: NetAddr) -> bool {
        self.series.iter().any(|s| s.ip == ip)
    }

    pub fn get(&self, ip: NetAddr) -> Option<&LatencySeries> {
        self.series.iter().find(|s| s.ip == ip)
    }

    pub fn get_mut(&mut self, ip: NetAddr) -> Option<&mut LatencySeries> {
        self.series.iter_mut().find(|s| s.ip == ip)
    }

    /// 当前显示在叠加曲线上（因而会被逐帧绘制）的目标数。
    pub fn visible_count(&self) -> usize {
        self.series.iter().filter(|s| s.visible).count()
    }

    /// 批量设置可见性，但**最多只让 `VISIBLE_CAP` 条可见**，返回实际置为可见的条数。
    ///
    /// 供「全部显示 / 全部隐藏」这类批量操作使用：`on = true` 时按列表顺序取前
    /// `VISIBLE_CAP` 条置为可见，其余保持隐藏 —— 否则一次「全部显示」就能把绘图量
    /// 顶到上限之上，把「看得清」直接变成「卡住」。返回值供调用方回显实际条数，
    /// 避免用户以为 128 条全画上了。
    pub fn set_all_visible(&mut self, on: bool) -> usize {
        let mut shown = 0usize;
        for s in &mut self.series {
            let v = on && shown < VISIBLE_CAP;
            s.visible = v;
            if v {
                shown += 1;
            }
        }
        shown
    }

    /// 加入一个监测目标。已有同名目标时仅更新展示名，不重复占用额度。
    pub fn add(&mut self, ip: NetAddr, label: String) -> Result<(), AddError> {
        if !Self::acceptable(ip) {
            return Err(AddError::NotUnicast);
        }
        if self.contains(ip) {
            return Err(AddError::Duplicate);
        }
        if self.series.len() >= self.limit {
            return Err(AddError::Full);
        }
        // 可见数已满时新目标**默认隐藏**，而不是"标记可见却不绘制"——
        // 后者会让图例亮着、图上却没有线，是最难自查的一类困惑。
        let visible = self.visible_count() < VISIBLE_CAP;
        let mut s = LatencySeries::new(ip, label);
        s.visible = visible;
        self.series.push(s);
        Ok(())
    }

    pub fn remove(&mut self, ip: NetAddr) {
        self.series.retain(|s| s.ip != ip);
    }

    /// 清空目标与采样。
    pub fn clear(&mut self) {
        self.series.clear();
        self.started = None;
    }

    /// 保留目标，清空全部采样与统计。
    pub fn reset_samples(&mut self) {
        for s in &mut self.series {
            s.reset();
        }
    }

    /// 已监测时长（秒）；未启动时返回 0。
    pub fn elapsed(&self, now: f32) -> f32 {
        self.started.map_or(0.0, |t0| (now - t0).max(0.0))
    }

    /// 最长序列的样本数 —— 叠加曲线的 X 轴窗口宽度。
    pub fn window(&self) -> usize {
        self.series.iter().map(|s| s.len()).max().unwrap_or(0)
    }

    pub fn totals(&self) -> MonitorTotals {
        let mut t = MonitorTotals {
            hosts: self.series.len(),
            ..Default::default()
        };
        let mut sum = 0.0f64;
        let mut n = 0u64;
        let mut min = f32::INFINITY;
        let mut max = 0.0f32;
        let mut worst = 0.0f32;
        for s in &self.series {
            t.sent += s.sent;
            t.recv += s.recv;
            if let Some(a) = s.avg_ms() {
                sum += f64::from(a) * s.recv as f64;
                n += s.recv;
            }
            if s.recv > 0 {
                min = min.min(s.min_ms);
                max = max.max(s.max_ms);
            }
            let loss = s.loss_percent();
            if s.sent > 0 && (t.worst_loss_ip.is_none() || loss > worst) {
                worst = loss;
                t.worst_loss_ip = Some(s.ip);
            }
        }
        t.loss_percent = if t.sent == 0 {
            0.0
        } else {
            ((t.sent - t.recv) as f64 / t.sent as f64 * 100.0) as f32
        };
        t.avg_ms = if n == 0 { 0.0 } else { (sum / n as f64) as f32 };
        t.min_ms = if min.is_finite() { min } else { 0.0 };
        t.max_ms = max;
        t
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::addr::NetAddr;
    use std::net::Ipv4Addr;

    fn n4(a: u8, b: u8, c: u8, d: u8) -> NetAddr {
        NetAddr::v4(Ipv4Addr::new(a, b, c, d))
    }

    /// 上限必须真的能开到 `HOST_CEIL`，而不是被别处悄悄钳回去
    /// （设置面板、`set_limit`、`add` 三处的钳制要一致）。
    #[test]
    fn limit_reaches_ceiling() {
        let mut m = MonitorState::default();
        m.set_limit(HOST_CEIL);
        assert_eq!(m.limit(), HOST_CEIL);
        for i in 0..HOST_CEIL {
            let ip = n4(10, 0, 0, (i + 1) as u8);
            assert_eq!(m.add(ip, ip.to_string()), Ok(()), "第 {i} 个目标应能加入");
        }
        assert_eq!(m.len(), HOST_CEIL);
    }

    /// 默认值须低于硬上限（否则首次打开就是满图，失去"先看少数目标"的意义），
    /// 但也不能太小 —— 曾为 12，对机柜级规模明显不够。
    #[test]
    fn default_limit_is_sane() {
        let m = MonitorState::default();
        assert_eq!(m.limit(), HOST_DEFAULT);
        assert!(HOST_DEFAULT < HOST_CEIL, "默认上限必须小于硬上限");
        assert!(HOST_DEFAULT >= 16, "默认上限不应小于 16");
        assert!(HOST_DEFAULT <= VISIBLE_CAP, "默认上限不应超过可绘制的曲线数");
    }

    /// 可见数已满时，新目标**默认隐藏** —— 绝不允许「标记为可见却不绘制」。
    #[test]
    fn new_targets_hide_once_visible_cap_reached() {
        let mut m = MonitorState::default();
        m.set_limit(HOST_CEIL);
        let total = VISIBLE_CAP + 5;
        for i in 0..total {
            let ip = n4(10, 1, 1, (i + 1) as u8);
            assert_eq!(m.add(ip, ip.to_string()), Ok(()));
        }
        assert_eq!(m.visible_count(), VISIBLE_CAP, "可见数应恰为绘制上限");
        for i in 0..VISIBLE_CAP {
            assert!(m.series[i].visible, "第 {i} 个在上限内，应默认可见");
        }
        for i in VISIBLE_CAP..total {
            assert!(!m.series[i].visible, "第 {i} 个已超上限，应默认隐藏");
        }
    }

    /// 「全部显示」也必须守住绘制上限（否则一次点击就把图卡死），
    /// 且显示的是**前列**而非任意几条。
    #[test]
    fn show_all_respects_visible_cap() {
        let mut m = MonitorState::default();
        m.set_limit(HOST_CEIL);
        let total = VISIBLE_CAP + 10;
        for i in 0..total {
            let ip = n4(10, 2, 1, (i + 1) as u8);
            m.add(ip, ip.to_string()).unwrap();
        }
        assert_eq!(m.set_all_visible(false), 0);
        assert_eq!(m.visible_count(), 0);

        assert_eq!(m.set_all_visible(true), VISIBLE_CAP, "只能显示到绘制上限");
        assert_eq!(m.visible_count(), VISIBLE_CAP);
        for i in 0..VISIBLE_CAP {
            assert!(m.series[i].visible, "前 {VISIBLE_CAP} 条应可见");
        }
        for i in VISIBLE_CAP..total {
            assert!(!m.series[i].visible, "超出上限的应保持隐藏");
        }
    }

    /// 收紧上限须**立即裁剪**，且裁剪后可见数不得反超已保留的条数。
    #[test]
    fn shrinking_limit_truncates_and_keeps_visible_invariant() {
        let mut m = MonitorState::default();
        m.set_limit(HOST_CEIL);
        for i in 0..(VISIBLE_CAP + 8) {
            let ip = n4(10, 3, 1, (i + 1) as u8);
            m.add(ip, ip.to_string()).unwrap();
        }
        m.set_limit(4);
        assert_eq!(m.len(), 4, "收紧上限须立即裁剪");
        assert!(
            m.visible_count() <= m.len(),
            "可见数不可能超过保留的目标数"
        );
    }
}
