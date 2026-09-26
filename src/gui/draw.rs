//! 自绘图形层 —— 全部图表与装饰元素都由 `Painter` 直接绘制。
//!
//! 不引入 egui_plot 等第三方图表库：一来避免与 egui 版本异源，
//! 二来科技感需要的“雷达扫描 / 脉冲点 / 热度矩阵 / 角标”本来就超出常规图表库能力。
//!
//! `draw` 是一套图形原语库：除当前视图用到的雷达、折线、热度矩阵、环图外，
//! 还预留了仪表盘等原语，属有意保留的 API 面，故在此豁免 dead_code；不放宽其它 lint。

#![allow(dead_code)]

// 注意：egui 0.36 的根命名空间**不再**导出 `PathStroke`，唯一合法路径是 `egui::epaint::PathStroke`。
use egui::epaint::PathStroke;
use egui::{
    Align2, Color32, CornerRadius, FontId, Painter, Pos2, Rect, Shape, Stroke, StrokeKind, pos2,
    vec2,
};

use super::theme::*;

// ───────────────────────────── 文本 ─────────────────────────────

/// 左对齐基准 = 给定点的左上角，便于按行布局。
pub fn txt_left(p: &Painter, x: f32, y: f32, s: impl ToString, size: f32, color: Color32) -> Rect {
    p.text(pos2(x, y), Align2::LEFT_TOP, s, prop(size), color)
}

/// 垂直居中的左对齐文本。
pub fn txt_mid(p: &Painter, x: f32, y: f32, s: impl ToString, size: f32, color: Color32) -> Rect {
    p.text(pos2(x, y), Align2::LEFT_CENTER, s, prop(size), color)
}

/// 垂直居中的右对齐文本（返回绘制矩形，便于级联排版）。
pub fn txt_right(p: &Painter, x: f32, y: f32, s: impl ToString, size: f32, color: Color32) -> Rect {
    p.text(pos2(x, y), Align2::RIGHT_CENTER, s, prop(size), color)
}

/// 等宽字体版本（IP / MAC / 端口等需要列对齐的内容）。
pub fn txt_mono(p: &Painter, pos: Pos2, anchor: Align2, s: impl ToString, size: f32, color: Color32) -> Rect {
    p.text(pos, anchor, s, mono(size), color)
}

/// 按像素宽度截断并追加省略号（表格单元格用）。
pub fn fit_text(p: &Painter, s: &str, font: FontId, max_w: f32) -> String {
    if max_w <= 8.0 {
        return String::new();
    }
    if p.layout_no_wrap(s.to_owned(), font.clone(), Color32::WHITE).size().x <= max_w {
        return s.to_owned();
    }
    let chars: Vec<char> = s.chars().collect();
    let mut n = chars.len();
    while n > 1 {
        n -= 1;
        let cand = format!("{}…", chars[..n].iter().collect::<String>());
        if p.layout_no_wrap(cand.clone(), font.clone(), Color32::WHITE).size().x <= max_w {
            return cand;
        }
    }
    "…".to_owned()
}

// ───────────────────────────── 基础图元 ─────────────────────────────

pub fn round_rect(p: &Painter, rect: Rect, radius: u8, fill: Color32, stroke: Option<(f32, Color32)>) {
    let r = CornerRadius::same(radius);
    if fill.a() > 0 {
        p.rect_filled(rect, r, fill);
    }
    if let Some((w, c)) = stroke {
        p.rect_stroke(rect, r, Stroke::new(w, c), StrokeKind::Inside);
    }
}

pub fn hairline(p: &Painter, a: Pos2, b: Pos2, color: Color32) {
    p.line_segment([a, b], Stroke::new(1.0, color));
}

/// 科技感四角标记（只画四个直角，不画整圈边框）。
pub fn corner_marks(p: &Painter, rect: Rect, color: Color32, len: f32, w: f32) {
    let s = Stroke::new(w, color);
    let (l, r, t, b) = (rect.left(), rect.right(), rect.top(), rect.bottom());
    for (corner, dx, dy) in [
        (pos2(l, t), 1.0f32, 1.0f32),
        (pos2(r, t), -1.0, 1.0),
        (pos2(l, b), 1.0, -1.0),
        (pos2(r, b), -1.0, -1.0),
    ] {
        p.line_segment([corner, pos2(corner.x + dx * len, corner.y)], s);
        p.line_segment([corner, pos2(corner.x, corner.y + dy * len)], s);
    }
}

/// 面板底纹：淡网格 + 一条缓慢下移的扫描线。
pub fn backdrop(p: &Painter, rect: Rect, t: f32) {
    let cell = 26.0;
    let g = Stroke::new(1.0, GRID);
    let mut x = rect.left();
    while x < rect.right() {
        p.line_segment([pos2(x, rect.top()), pos2(x, rect.bottom())], g);
        x += cell;
    }
    let mut y = rect.top();
    while y < rect.bottom() {
        p.line_segment([pos2(rect.left(), y), pos2(rect.right(), y)], g);
        y += cell;
    }
    // 扫描线：周期 6 秒
    let phase = (t / 6.0).fract();
    let sy = rect.top() + rect.height() * phase;
    p.rect_filled(
        Rect::from_min_max(pos2(rect.left(), sy - 12.0), pos2(rect.right(), sy + 1.0)),
        CornerRadius::ZERO,
        alpha(CYAN, 12),
    );
    p.line_segment(
        [pos2(rect.left(), sy), pos2(rect.right(), sy)],
        Stroke::new(1.0, alpha(CYAN, 46)),
    );
}

/// 左上角标题装饰：小方块 + 短横线。
pub fn accent_tick(p: &Painter, at: Pos2, color: Color32) {
    p.rect_filled(
        Rect::from_min_size(at, vec2(3.0, 12.0)),
        CornerRadius::same(1),
        color,
    );
}

// ───────────────────────────── 雷达 ─────────────────────────────

/// 雷达上的一个光点。`angle` 单位弧度，`dist` 为 0..1 的归一化距离。
pub struct Blip {
    pub angle: f32,
    pub dist: f32,
    pub color: Color32,
    pub label: Option<String>,
}

pub fn radar(p: &Painter, center: Pos2, r: f32, t: f32, blips: &[Blip]) {
    // 同心圆
    for i in 1..=4 {
        let rr = r * i as f32 / 4.0;
        p.circle_stroke(center, rr, Stroke::new(1.0, alpha(CYAN, 38)));
    }
    // 十字准线
    let ax = Stroke::new(1.0, alpha(CYAN, 30));
    p.line_segment([pos2(center.x - r, center.y), pos2(center.x + r, center.y)], ax);
    p.line_segment([pos2(center.x, center.y - r), pos2(center.x, center.y + r)], ax);

    // 扫描扇形
    let sweep = std::f32::consts::TAU / 6.0;
    let head = (t * 1.1) % std::f32::consts::TAU;
    let steps = 18;
    let mut wedge: Vec<Pos2> = Vec::with_capacity(steps + 2);
    wedge.push(center);
    for i in 0..=steps {
        let a = head - sweep * i as f32 / steps as f32;
        wedge.push(pos2(center.x + r * a.cos(), center.y + r * a.sin()));
    }
    p.add(Shape::convex_polygon(wedge, alpha(CYAN, 34), PathStroke::NONE));

    // 扫描前沿
    p.line_segment(
        [
            center,
            pos2(center.x + r * head.cos(), center.y + r * head.sin()),
        ],
        Stroke::new(1.6, alpha(CYAN, 210)),
    );

    // 目标光点
    for b in blips {
        let d = b.dist.clamp(0.0, 1.0) * r;
        let at = pos2(center.x + d * b.angle.cos(), center.y + d * b.angle.sin());
        // 只有被扫描前沿“扫过之后”才亮，制造余晖效果
        let age = (head - b.angle).rem_euclid(std::f32::consts::TAU);
        let glow = (1.0 - age / std::f32::consts::TAU).clamp(0.0, 1.0);
        p.circle_filled(at, 3.2, alpha(b.color, (60.0 + 150.0 * glow) as u8));
        p.circle_stroke(
            at,
            5.0 + 3.0 * (1.0 - glow),
            Stroke::new(1.0, alpha(b.color, (30.0 + 90.0 * glow) as u8)),
        );
        if let Some(l) = &b.label {
            if glow > 0.6 {
                p.text(
                    pos2(at.x + 7.0, at.y),
                    Align2::LEFT_CENTER,
                    l,
                    mono(9.5),
                    alpha(TEXT, (60.0 + 170.0 * glow) as u8),
                );
            }
        }
    }

    // 中心
    p.circle_filled(center, 2.4, alpha(CYAN, 230));
}

// ───────────────────────────── 折线 / 面积图 ─────────────────────────────

/// 时延曲线。`values` 中 `None` 表示丢包（在底部画一个红点）。
pub fn sparkline(p: &Painter, rect: Rect, values: &[Option<f32>], color: Color32) {
    // 底板
    p.rect_filled(rect, CornerRadius::same(3), alpha(SUNKEN, 220));
    for i in 1..4 {
        let y = rect.top() + rect.height() * i as f32 / 4.0;
        hairline(p, pos2(rect.left(), y), pos2(rect.right(), y), alpha(GRID, 200));
    }
    if values.len() < 2 {
        p.text(
            rect.center(),
            Align2::CENTER_CENTER,
            "暂无时延样本",
            prop(11.0),
            TEXT_FAINT,
        );
        return;
    }

    let n = values.len();
    let hi = values
        .iter()
        .flatten()
        .fold(1.0f32, |m, v| m.max(*v))
        .max(5.0);
    let x_of = |i: usize| rect.left() + rect.width() * (i as f32 / (n - 1) as f32);
    let y_of = |v: f32| rect.bottom() - 3.0 - (rect.height() - 10.0) * (v / hi).clamp(0.0, 1.0);

    // 面积用竖条填充：对任意形状都成立，且比凹多边形安全
    for i in 0..n {
        if let Some(v) = values[i] {
            let x = x_of(i);
            p.rect_filled(
                Rect::from_min_max(pos2(x, y_of(v)), pos2(x + 1.6, rect.bottom() - 1.0)),
                CornerRadius::ZERO,
                alpha(color, 34),
            );
        }
    }

    // 折线：仅在连续有效样本之间连线
    let mut seg: Vec<Pos2> = Vec::new();
    for i in 0..n {
        match values[i] {
            Some(v) => seg.push(pos2(x_of(i), y_of(v))),
            None => {
                if seg.len() >= 2 {
                    p.add(Shape::line(seg.clone(), Stroke::new(1.6, color)));
                }
                seg.clear();
            }
        }
    }
    if seg.len() >= 2 {
        p.add(Shape::line(seg.clone(), Stroke::new(1.6, color)));
    }

    // 丢包标记
    for i in 0..n {
        if values[i].is_none() {
            let x = x_of(i);
            p.circle_filled(pos2(x, rect.bottom() - 3.0), 2.0, alpha(RED, 220));
        }
    }

    // 顶点强调
    if let Some((i, v)) = values
        .iter()
        .enumerate()
        .filter_map(|(i, v)| v.map(|v| (i, v)))
        .max_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
    {
        p.circle_filled(pos2(x_of(i), y_of(v)), 2.4, Color32::WHITE);
    }

    txt_right(
        p,
        rect.right() - 5.0,
        rect.top() + 5.0,
        format!("峰值 {hi:.0}ms"),
        9.5,
        TEXT_FAINT,
    );
}

/// 叠加式多序列时延折线图。
///
/// * `series` —— `(配色, 时间序样本, 线宽)`；各序列按**右对齐**绘制，于是中途
///   加入的目标也能与既有目标共用同一条时间轴，最新样本始终贴着右边缘。
/// * `y_hi` —— Y 轴上界（由调用方算好，避免每帧重复求最大值）。
/// * `x_axis` —— `(左端, 右端)` 的时间标注文本。
///
/// 丢包样本在基线处画红色短竖线并把折线断开 —— 这样「掉线」不会被误读成
/// 「时延掉到 0」，也不会有跨丢包段的虚假连线。
pub fn latency_chart(
    p: &Painter,
    rect: Rect,
    series: &[(Color32, &[Option<f32>], f32)],
    y_hi: f32,
    x_axis: (&str, &str),
) {
    const AXIS_W: f32 = 44.0;
    const AXIS_H: f32 = 15.0;

    p.rect_filled(rect, CornerRadius::same(3), alpha(SUNKEN, 225));

    let plot = Rect::from_min_max(
        pos2(rect.left() + AXIS_W, rect.top() + 7.0),
        pos2(rect.right() - 8.0, rect.bottom() - AXIS_H),
    );
    if plot.width() < 20.0 || plot.height() < 16.0 {
        return;
    }

    let win = series.iter().map(|s| s.1.len()).max().unwrap_or(0);
    if win < 2 {
        p.text(
            rect.center(),
            Align2::CENTER_CENTER,
            "等待采样…",
            prop(11.0),
            TEXT_FAINT,
        );
        return;
    }

    let hi = if y_hi.is_finite() { y_hi.max(5.0) } else { 5.0 };
    let x_of = |g: usize| plot.left() + plot.width() * (g as f32 / (win - 1) as f32);
    let y_of = |v: f32| plot.bottom() - plot.height() * (v / hi).clamp(0.0, 1.0);

    // 横向网格 + Y 轴刻度（自上而下 100% → 0%）
    for i in 0..=4 {
        let f = i as f32 / 4.0;
        let y = plot.top() + plot.height() * f;
        let c = if i == 4 { alpha(LINE_HI, 220) } else { alpha(GRID, 210) };
        hairline(p, pos2(plot.left(), y), pos2(plot.right(), y), c);
        txt_right(
            p,
            plot.left() - 6.0,
            y,
            format!("{:.0}", hi * (1.0 - f)),
            9.5,
            TEXT_FAINT,
        );
    }
    // 纵向时间网格
    for i in 0..=4 {
        let x = plot.left() + plot.width() * i as f32 / 4.0;
        hairline(p, pos2(x, plot.top()), pos2(x, plot.bottom()), alpha(GRID, 150));
    }
    txt_left(p, plot.left(), rect.bottom() - AXIS_H + 2.0, x_axis.0, 9.5, TEXT_FAINT);
    txt_right(p, plot.right(), rect.bottom() - AXIS_H + 2.0, x_axis.1, 9.5, TEXT_FAINT);

    for (color, samples, width) in series {
        let n = samples.len();
        if n == 0 {
            continue;
        }
        let off = win - n;
        let mut seg: Vec<Pos2> = Vec::with_capacity(n);
        for (i, v) in samples.iter().enumerate() {
            if let Some(v) = v {
                seg.push(pos2(x_of(off + i), y_of(*v)));
            } else {
                if seg.len() >= 2 {
                    p.add(Shape::line(seg.clone(), Stroke::new(*width, *color)));
                }
                seg.clear();
                let x = x_of(off + i);
                p.line_segment(
                    [pos2(x, plot.bottom() - 5.0), pos2(x, plot.bottom())],
                    Stroke::new(1.4, alpha(RED, 200)),
                );
            }
        }
        if seg.len() >= 2 {
            p.add(Shape::line(seg, Stroke::new(*width, *color)));
        }
        // 末端样本点：一眼看出每条线「现在」在哪
        if let Some((i, v)) = samples.iter().enumerate().rev().find_map(|(i, v)| v.map(|v| (i, v))) {
            let at = pos2(x_of(off + i), y_of(v));
            p.circle_filled(at, 2.6, *color);
            p.circle_stroke(at, 5.0, Stroke::new(1.0, alpha(*color, 90)));
        }
    }
}

// ───────────────────────────── 仪表 / 环图 ─────────────────────────────

/// 半环进度仪表。
pub fn gauge(p: &Painter, rect: Rect, ratio: f32, color: Color32) {
    let r = (rect.width().min(rect.height() * 1.7) / 2.0) - 6.0;
    let c = pos2(rect.center().x, rect.bottom() - 6.0);
    let steps = 48;
    let mk = |i: usize| {
        let a = std::f32::consts::PI * (1.0 - i as f32 / steps as f32);
        pos2(c.x + r * a.cos(), c.y - r * a.sin())
    };
    let mut base: Vec<Pos2> = Vec::with_capacity(steps + 1);
    let mut hit: Vec<Pos2> = Vec::with_capacity(steps + 1);
    let k = ((ratio.clamp(0.0, 1.0)) * steps as f32).round() as usize;
    for i in 0..=steps {
        let pt = mk(i);
        base.push(pt);
        if i <= k {
            hit.push(pt);
        }
    }
    p.add(Shape::line(base, Stroke::new(5.0, alpha(LINE_HI, 200))));
    if hit.len() >= 2 {
        p.add(Shape::line(hit, Stroke::new(5.0, color)));
    }
    txt_right(
        p,
        c.x + r,
        c.y + 4.0,
        format!("{:.0}%", ratio.clamp(0.0, 1.0) * 100.0),
        13.0,
        color,
    );
}

/// 环形分段图（占比）。`segs` 为 (权重, 颜色)。
pub fn ring(p: &Painter, center: Pos2, r: f32, width: f32, segs: &[(f32, Color32)]) {
    let total: f32 = segs.iter().map(|(w, _)| *w).sum();
    if total <= 0.0 {
        p.circle_stroke(center, r, Stroke::new(width, LINE_HI));
        return;
    }
    p.circle_stroke(center, r, Stroke::new(width, alpha(LINE_HI, 120)));
    let steps = 96;
    let mut acc = 0.0f32;
    for (w, color) in segs {
        let frac = w / total;
        let steps_i = ((frac * steps as f32).round() as usize).max(1);
        let mut pts: Vec<Pos2> = Vec::with_capacity(steps_i + 1);
        for i in 0..=steps_i {
            let a = std::f32::consts::TAU * (acc + frac * i as f32 / steps_i as f32)
                - std::f32::consts::FRAC_PI_2;
            pts.push(pos2(center.x + r * a.cos(), center.y + r * a.sin()));
        }
        p.add(Shape::line(pts, Stroke::new(width, *color)));
        acc += frac;
    }
}

// ───────────────────────────── 热度矩阵 ─────────────────────────────

/// 端口热度矩阵：`cols` × `rows` 网格，`f(col,row)` 返回 `None` 表示未探测。
pub fn heat_matrix(
    p: &Painter,
    rect: Rect,
    cols: usize,
    rows: usize,
    f: impl Fn(usize, usize) -> Option<Color32>,
) {
    if cols == 0 || rows == 0 {
        return;
    }
    let gap = 1.6;
    let cw = rect.width() / cols as f32;
    let ch = rect.height() / rows as f32;
    for row in 0..rows {
        for col in 0..cols {
            let cell = Rect::from_min_size(
                pos2(rect.left() + col as f32 * cw, rect.top() + row as f32 * ch),
                vec2(cw - gap, ch - gap),
            );
            let c = f(col, row).unwrap_or(alpha(GRID, 150));
            p.rect_filled(cell, CornerRadius::same(1), c);
        }
    }
}

// ───────────────────────────── 其他 ─────────────────────────────

/// 扫描脉冲：一圈扩散的环。
pub fn pulse(p: &Painter, center: Pos2, phase: f32, color: Color32) {
    let phase = phase.clamp(0.0, 1.0);
    let r = 3.0 + 12.0 * phase;
    p.circle_stroke(
        center,
        r,
        Stroke::new(1.4, alpha(color, ((1.0 - phase) * 190.0) as u8)),
    );
    p.circle_filled(center, 2.2, alpha(color, 230));
}

/// 内嵌横向占比条（表格单元格用）。
pub fn bar(p: &Painter, rect: Rect, ratio: f32, color: Color32) {
    p.rect_filled(rect, CornerRadius::same(2), alpha(LINE, 180));
    let w = rect.width() * ratio.clamp(0.0, 1.0);
    if w > 0.5 {
        p.rect_filled(
            Rect::from_min_size(rect.min, vec2(w, rect.height())),
            CornerRadius::same(2),
            color,
        );
    }
}

/// 竖向柱状图，返回每根柱子的中心点，便于后续标注。
pub fn bars_v(p: &Painter, rect: Rect, vals: &[(String, f32, Color32)]) -> Vec<Pos2> {
    let n = vals.len();
    if n == 0 {
        return Vec::new();
    }
    let hi = vals.iter().fold(1.0f32, |m, (_, v, _)| m.max(*v));
    let gap = 6.0;
    let bw = ((rect.width() - gap * (n.saturating_sub(1)) as f32) / n as f32).max(2.0);
    let mut centers = Vec::with_capacity(n);
    for (i, (_, v, color)) in vals.iter().enumerate() {
        let x = rect.left() + i as f32 * (bw + gap);
        let h = (rect.height() - 14.0) * (v / hi).clamp(0.0, 1.0);
        let bar = Rect::from_min_max(
            pos2(x, rect.bottom() - 14.0 - h),
            pos2(x + bw, rect.bottom() - 14.0),
        );
        p.rect_filled(bar, CornerRadius::same(2), alpha(*color, 210));
        hairline(
            p,
            pos2(x, rect.bottom() - 14.0),
            pos2(x + bw, rect.bottom() - 14.0),
            LINE,
        );
        centers.push(pos2(x + bw / 2.0, rect.bottom() - 14.0 - h));
    }
    centers
}

/// 一条“电平表”样式的细长指示条，常用于卡片底部。
pub fn level_strip(p: &Painter, rect: Rect, ratio: f32, color: Color32) {
    let segs = 28usize;
    let on = (ratio.clamp(0.0, 1.0) * segs as f32).round() as usize;
    let gap = 2.0;
    let w = (rect.width() - gap * (segs - 1) as f32) / segs as f32;
    for i in 0..segs {
        let r = Rect::from_min_size(
            pos2(rect.left() + i as f32 * (w + gap), rect.top()),
            vec2(w.max(1.0), rect.height()),
        );
        let c = if i < on {
            color
        } else {
            alpha(LINE_HI, 120)
        };
        p.rect_filled(r, CornerRadius::same(1), c);
    }
}

/// 虚线（用于空状态框）。
pub fn dashed_rect(p: &Painter, rect: Rect, color: Color32) {
    let dash = 6.0;
    let gap = 4.0;
    let s = Stroke::new(1.0, color);
    // 上下边
    for y in [rect.top(), rect.bottom()] {
        let mut x = rect.left();
        while x < rect.right() - 1.0 {
            let e = (x + dash).min(rect.right());
            p.line_segment([pos2(x, y), pos2(e, y)], s);
            x = e + gap;
        }
    }
    // 左右边
    for x in [rect.left(), rect.right()] {
        let mut y = rect.top();
        while y < rect.bottom() - 1.0 {
            let e = (y + dash).min(rect.bottom());
            p.line_segment([pos2(x, y), pos2(x, e)], s);
            y = e + gap;
        }
    }
}
