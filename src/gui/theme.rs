//! 主题层 —— 配色常量、中文字体注入、全局 Visuals / 文本样式。
//!
//! 设计取向：深空底色 + 青主色 + 状态色（绿/琥珀/红）的工业指挥中心风格。
//! 所有颜色集中在此，`draw` / `views` 只引用常量，保证全局一致。
//!
//! 本模块是一套完整的设计系统：调色板（含深色系变体）、容器 Frame 构造器、字体注入
//! 与全局样式都按“成套 API”定义，个别成员当前视图尚未取用（如预留的高亮卡片与深色系
//! 状态色），属有意保留的 API 面而非遗留物，故在此豁免 dead_code；不放宽其它 lint。

#![allow(dead_code)]

use egui::{
    Color32, Context, CornerRadius, FontFamily, FontId, Frame, Margin, Stroke, TextStyle,
    Vec2, Visuals,
};

use crate::core::types::{LogLevel, PortState};

// ───────────────────────────── 底色 ─────────────────────────────

/// 窗口最底层背景（近似纯黑，带一点蓝）
pub const BG: Color32 = Color32::from_rgb(0x05, 0x08, 0x0E);
/// 面板背景
pub const PANEL: Color32 = Color32::from_rgb(0x0A, 0x10, 0x1A);
/// 卡片背景
pub const CARD: Color32 = Color32::from_rgb(0x0D, 0x14, 0x20);
/// 卡片高亮/表头背景
pub const CARD_HI: Color32 = Color32::from_rgb(0x12, 0x1C, 0x2A);
/// 输入框等“凹槽”背景
pub const SUNKEN: Color32 = Color32::from_rgb(0x06, 0x0B, 0x13);
/// 网格线（很淡）
pub const GRID: Color32 = Color32::from_rgb(0x11, 0x1A, 0x27);
/// 分隔线
pub const LINE: Color32 = Color32::from_rgb(0x1B, 0x28, 0x39);
/// 强分隔线 / 边框
pub const LINE_HI: Color32 = Color32::from_rgb(0x28, 0x3C, 0x53);

// ───────────────────────────── 文本 ─────────────────────────────

pub const TEXT: Color32 = Color32::from_rgb(0xD6, 0xE4, 0xF2);
pub const TEXT_DIM: Color32 = Color32::from_rgb(0x7B, 0x8F, 0xA7);
pub const TEXT_FAINT: Color32 = Color32::from_rgb(0x4A, 0x5B, 0x70);

// ───────────────────────────── 状态 / 强调 ─────────────────────────────

pub const CYAN: Color32 = Color32::from_rgb(0x22, 0xD3, 0xEE);
pub const CYAN_DEEP: Color32 = Color32::from_rgb(0x0C, 0x53, 0x66);
pub const GREEN: Color32 = Color32::from_rgb(0x34, 0xD3, 0x99);
pub const GREEN_DEEP: Color32 = Color32::from_rgb(0x0C, 0x4C, 0x38);
pub const AMBER: Color32 = Color32::from_rgb(0xFB, 0xBF, 0x24);
pub const AMBER_DEEP: Color32 = Color32::from_rgb(0x5A, 0x42, 0x06);
pub const RED: Color32 = Color32::from_rgb(0xF8, 0x71, 0x71);
pub const RED_DEEP: Color32 = Color32::from_rgb(0x5E, 0x1F, 0x1F);
pub const VIOLET: Color32 = Color32::from_rgb(0xA7, 0x8B, 0xFA);
pub const MAGENTA: Color32 = Color32::from_rgb(0xE8, 0x79, 0xF9);
pub const BLUE: Color32 = Color32::from_rgb(0x60, 0xA5, 0xFA);

// ───────────────────────────── 几何 ─────────────────────────────

/// 卡片圆角
pub const R_CARD: u8 = 5;
/// 控件圆角
pub const R_CTRL: u8 = 4;

// ───────────────────────────── 颜色工具 ─────────────────────────────

/// 叠加透明度（保持色相不变）。
///
/// `Color32` 内部是**预乘**存储，其 `r()/g()/b()` 已乘以 alpha，
/// 因此这里必须先还原成非预乘分量，再套新的 alpha，否则会偏色。
pub fn alpha(c: Color32, a: u8) -> Color32 {
    let [r, g, b, _] = c.to_srgba_unmultiplied();
    Color32::from_rgba_unmultiplied(r, g, b, a)
}

/// 线性插值混色，`t = 0` 取 `a`，`t = 1` 取 `b`。
pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let x = a.to_srgba_unmultiplied();
    let y = b.to_srgba_unmultiplied();
    let f = |i: usize| (f32::from(x[i]) + (f32::from(y[i]) - f32::from(x[i])) * t).round() as u8;
    Color32::from_rgb(f(0), f(1), f(2))
}

pub fn level_color(l: LogLevel) -> Color32 {
    match l {
        LogLevel::Info => TEXT_DIM,
        LogLevel::Ok => GREEN,
        LogLevel::Warn => AMBER,
        LogLevel::Err => RED,
    }
}

pub fn port_state_color(s: PortState) -> Color32 {
    match s {
        PortState::Open => GREEN,
        PortState::Closed => TEXT_FAINT,
        PortState::Filtered => AMBER,
        PortState::Error => RED,
    }
}

pub fn state_color(alive: Option<bool>) -> Color32 {
    match alive {
        Some(true) => GREEN,
        Some(false) => RED,
        None => TEXT_FAINT,
    }
}

/// 延迟 → 颜色（越低越绿，越高越红）。
pub fn rtt_color(ms: f64) -> Color32 {
    if ms <= 5.0 {
        GREEN
    } else if ms <= 30.0 {
        CYAN
    } else if ms <= 100.0 {
        AMBER
    } else {
        RED
    }
}

// ───────────────────────────── 字号 ─────────────────────────────

pub fn prop(size: f32) -> FontId {
    FontId::new(size, FontFamily::Proportional)
}

pub fn mono(size: f32) -> FontId {
    FontId::new(size, FontFamily::Monospace)
}

// ───────────────────────────── 字体注入 ─────────────────────────────

/// 运行期加载系统中文字体并置为**首选**字体。
///
/// 顺序很关键：中文字体必须排在 egui 内置字体之前，否则中文会退化成方框。
/// 若一个中文字体都找不到（极简 Linux 容器），保留内置字体并如实返回提示。
///
/// 两道**装载前**校验（缺一不可，因为 egui 对坏字体是 panic 而不是降级）：
/// 1. 魔数校验 —— 挡住扩展名像字体、内容不是字体的文件
///    （`sys::cjk_font_candidates` 第 3 路是目录扫描，有这个风险）；
/// 2. TTC 索引夹取 —— 索引越界同样会 panic。
pub fn install_fonts(ctx: &Context) -> Option<String> {
    let mut defs = egui::FontDefinitions::default();
    let mut chosen: Option<String> = None;

    for (path, index) in crate::sys::cjk_font_candidates() {
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        if bytes.len() < 1024 {
            continue;
        }
        let Some(faces) = crate::sys::font_face_count(&bytes) else {
            continue;
        };
        let mut data = egui::FontData::from_owned(bytes);
        data.index = if index < faces { index } else { 0 };
        defs.font_data
            .insert("netbox-cjk".to_owned(), std::sync::Arc::new(data));
        chosen = Some(path);
        break;
    }

    if chosen.is_some() {
        for fam in [FontFamily::Proportional, FontFamily::Monospace] {
            defs.families
                .entry(fam)
                .or_default()
                .insert(0, "netbox-cjk".to_owned());
        }
    }

    ctx.set_fonts(defs);
    chosen
}

// ───────────────────────────── 全局样式 ─────────────────────────────

pub fn apply(ctx: &Context) {
    // egui 0.36 已移除 `Context::style_mut`（旧版一次性改全局样式的入口）。
    // 现行 API 是 `all_styles_mut`（对明/暗两套样式同时生效）与 `style_mut_of(Theme, ..)`。
    // 这里显式锁定主题为 Dark，再对两套样式统一灌入霓虹深色视觉，
    // 以免界面外观随操作系统浅色/深色偏好漂移。
    ctx.set_theme(egui::ThemePreference::Dark);
    ctx.all_styles_mut(|s| {
        let mut v = Visuals::dark();
        v.dark_mode = true;
        v.panel_fill = PANEL;
        v.window_fill = CARD;
        v.faint_bg_color = CARD_HI;
        v.extreme_bg_color = SUNKEN;
        v.override_text_color = Some(TEXT);
        v.hyperlink_color = CYAN;
        v.window_corner_radius = CornerRadius::same(R_CARD);
        v.menu_corner_radius = CornerRadius::same(R_CARD);
        v.selection = egui::style::Selection {
            bg_fill: CYAN_DEEP,
            stroke: Stroke::new(1.0, CYAN),
        };

        let w = &mut v.widgets;
        w.noninteractive.bg_fill = CARD;
        w.noninteractive.weak_bg_fill = CARD;
        w.noninteractive.bg_stroke = Stroke::new(1.0, LINE);
        w.noninteractive.fg_stroke = Stroke::new(1.0, TEXT_DIM);
        w.noninteractive.corner_radius = CornerRadius::same(R_CTRL);

        w.inactive.bg_fill = CARD_HI;
        w.inactive.weak_bg_fill = CARD_HI;
        w.inactive.bg_stroke = Stroke::new(1.0, LINE_HI);
        w.inactive.fg_stroke = Stroke::new(1.0, TEXT);
        w.inactive.corner_radius = CornerRadius::same(R_CTRL);
        w.inactive.expansion = 0.0;

        w.hovered.bg_fill = Color32::from_rgb(0x16, 0x2A, 0x3C);
        w.hovered.weak_bg_fill = Color32::from_rgb(0x16, 0x2A, 0x3C);
        w.hovered.bg_stroke = Stroke::new(1.0, CYAN);
        w.hovered.fg_stroke = Stroke::new(1.0, Color32::WHITE);
        w.hovered.corner_radius = CornerRadius::same(R_CTRL);

        w.active.bg_fill = CYAN_DEEP;
        w.active.weak_bg_fill = CYAN_DEEP;
        w.active.bg_stroke = Stroke::new(1.0, CYAN);
        w.active.fg_stroke = Stroke::new(1.0, Color32::WHITE);
        w.active.corner_radius = CornerRadius::same(R_CTRL);

        w.open.bg_fill = CARD_HI;
        w.open.weak_bg_fill = CARD_HI;
        w.open.bg_stroke = Stroke::new(1.0, LINE_HI);
        w.open.fg_stroke = Stroke::new(1.0, TEXT);
        w.open.corner_radius = CornerRadius::same(R_CTRL);

        s.visuals = v;

        s.text_styles = [
            (TextStyle::Heading, prop(19.0)),
            (TextStyle::Body, prop(13.5)),
            (TextStyle::Button, prop(13.0)),
            (TextStyle::Small, prop(11.0)),
            (TextStyle::Monospace, mono(12.5)),
        ]
        .into();

        s.spacing.item_spacing = Vec2::new(8.0, 6.0);
        s.spacing.button_padding = Vec2::new(10.0, 6.0);
        s.spacing.interact_size = Vec2::new(28.0, 24.0);
        s.spacing.menu_margin = Margin::same(6);
        s.spacing.window_margin = Margin::same(0);
        s.spacing.indent = 14.0;
    });
}

// ───────────────────────────── 常用 Frame ─────────────────────────────

/// 无背景无边框的“裸”Frame。
pub fn bare() -> Frame {
    Frame::NONE
}

/// 面板容器：底色 + 内边距。
pub fn surface(fill: Color32, pad: i8) -> Frame {
    Frame::NONE.fill(fill).inner_margin(Margin::same(pad))
}

/// 卡片：底色 + 1px 边框 + 圆角 + 内边距。
pub fn card(pad: i8) -> Frame {
    Frame::NONE
        .fill(CARD)
        .stroke(Stroke::new(1.0, LINE))
        .corner_radius(CornerRadius::same(R_CARD))
        .inner_margin(Margin::same(pad))
}

/// 高亮卡片（主色描边），用于“正在执行/选中”的容器。
pub fn card_accent(pad: i8, accent: Color32) -> Frame {
    Frame::NONE
        .fill(CARD)
        .stroke(Stroke::new(1.0, alpha(accent, 140)))
        .corner_radius(CornerRadius::same(R_CARD))
        .inner_margin(Margin::same(pad))
}
