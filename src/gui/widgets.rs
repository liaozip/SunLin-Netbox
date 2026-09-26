//! 控件层 —— 自绘的可复用控件与表格骨架。
//!
//! 刻意不使用 egui 默认按钮/表格：一是默认控件无法呈现霓虹描边与角标，
//! 二是自绘能把“布局”和“视觉”一次写死，避免主题参数变动导致的串版。
//!
//! 与 `theme` 同理，本模块是一套自绘控件库：按钮、开关、标签、进度条、表格骨架
//! 均按成套变体提供，个别变体当前界面尚未取用，属有意保留的 API 面，
//! 故在此豁免 dead_code；不放宽其它 lint。

#![allow(dead_code)]

use egui::{Color32, CursorIcon, Painter, Rect, Response, Sense, Ui, pos2, vec2};

use super::draw;
use super::theme::*;

/// 表格列间距。
pub const COL_GAP: f32 = 10.0;

// ───────────────────────────── 布局小工具 ─────────────────────────────

pub fn spacer(ui: &mut Ui, h: f32) {
    ui.add_space(h);
}

/// 一条带中央菱形装饰的分隔线。
pub fn divider(ui: &mut Ui) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 9.0), Sense::hover());
    let p = ui.painter();
    let y = rect.center().y;
    draw::hairline(p, pos2(rect.left(), y), pos2(rect.right(), y), LINE);
    p.add(egui::Shape::convex_polygon(
        vec![
            pos2(rect.center().x, y - 3.0),
            pos2(rect.center().x + 3.0, y),
            pos2(rect.center().x, y + 3.0),
            pos2(rect.center().x - 3.0, y),
        ],
        alpha(CYAN, 180),
        egui::epaint::PathStroke::NONE,
    ));
}

// ───────────────────────────── 按钮 ─────────────────────────────

/// 霓虹描边按钮。`accent` 决定描边与文字色。
pub fn neon_button(ui: &mut Ui, label: &str, accent: Color32, enabled: bool) -> Response {
    let font = prop(13.0);
    let tw = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font.clone(), Color32::WHITE)
        .size()
        .x;
    let w = tw + 26.0;
    let h = 28.0;
    let (rect, resp) = ui.allocate_exact_size(vec2(w, h), Sense::click());
    let p = ui.painter();

    let a = if !enabled {
        70
    } else if resp.is_pointer_button_down_on() {
        255
    } else if resp.hovered() {
        220
    } else {
        165
    };
    let fill = if !enabled {
        alpha(CARD, 120)
    } else if resp.hovered() {
        alpha(accent, 34)
    } else {
        alpha(accent, 14)
    };
    draw::round_rect(p, rect, R_CTRL, fill, Some((1.0, alpha(accent, a))));
    draw::corner_marks(p, rect.shrink(2.0), alpha(accent, a / 2), 4.0, 1.0);
    p.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        font,
        if enabled { alpha(accent, a.max(200)) } else { TEXT_FAINT },
    );

    if enabled {
        resp.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        resp
    }
}

/// 低调的次级按钮（灰描边）。
pub fn ghost_button(ui: &mut Ui, label: &str) -> Response {
    neon_button(ui, label, LINE_HI, true)
}

/// 开关：药丸形滑轨 + 滑块。
pub fn toggle(ui: &mut Ui, on: &mut bool, label: &str) -> Response {
    let h = 20.0;
    let track_w = 34.0;
    let label_w = ui
        .painter()
        .layout_no_wrap(label.to_owned(), prop(12.0), Color32::WHITE)
        .size()
        .x;
    let (rect, resp) =
        ui.allocate_exact_size(vec2(track_w + 8.0 + label_w, h), Sense::click());
    if resp.clicked() {
        *on = !*on;
    }
    let p = ui.painter();
    let track = Rect::from_min_size(rect.min + vec2(0.0, 2.0), vec2(track_w, h - 4.0));
    let color = if *on { CYAN } else { LINE_HI };
    draw::round_rect(p, track, 8, alpha(color, if *on { 46 } else { 120 }), Some((1.0, color)));
    let knob_x = if *on {
        track.right() - 7.0
    } else {
        track.left() + 7.0
    };
    p.circle_filled(pos2(knob_x, track.center().y), 6.0, if *on { CYAN } else { TEXT_FAINT });
    draw::txt_mid(p, track.right() + 8.0, rect.center().y, label, 12.0, if *on { TEXT } else { TEXT_DIM });
    resp.on_hover_cursor(CursorIcon::PointingHand)
}

/// 分段选择（等价单选按钮组），返回是否发生了变更。
pub fn segmented<T: PartialEq + Copy>(ui: &mut Ui, cur: &mut T, items: &[(T, &str)]) -> bool {
    let mut changed = false;
    for (val, label) in items {
        let font = prop(12.0);
        let tw = ui
            .painter()
            .layout_no_wrap((*label).to_owned(), font.clone(), Color32::WHITE)
            .size()
            .x;
        let (rect, resp) = ui.allocate_exact_size(vec2(tw + 20.0, 25.0), Sense::click());
        let active = *cur == *val;
        if resp.clicked() && !active {
            *cur = *val;
            changed = true;
        }
        let p = ui.painter();
        let (fill, stroke, fg) = if active {
            (alpha(CYAN, 42), CYAN, Color32::WHITE)
        } else if resp.hovered() {
            (alpha(CYAN, 16), alpha(CYAN, 120), TEXT)
        } else {
            (Color32::TRANSPARENT, LINE_HI, TEXT_DIM)
        };
        draw::round_rect(p, rect, R_CTRL, fill, Some((1.0, stroke)));
        p.text(rect.center(), egui::Align2::CENTER_CENTER, *label, font, fg);
    }
    changed
}

// ───────────────────────────── 文本输入 ─────────────────────────────

/// 科技感单行/多行输入框，返回 `TextEdit` 的 Response。
pub fn text_input(
    ui: &mut Ui,
    text: &mut String,
    hint: &str,
    width: f32,
    height: f32,
    rows: Option<usize>,
) -> Response {
    let pad = 8.0;
    let inner = vec2((width - pad * 2.0).max(20.0), (height - 8.0).max(16.0));
    let frame = egui::Frame::NONE
        .fill(SUNKEN)
        .stroke(egui::Stroke::new(1.0, LINE_HI))
        .corner_radius(egui::CornerRadius::same(R_CTRL))
        .inner_margin(egui::Margin::symmetric(pad as i8, 4));

    let resp = frame
        .show(ui, |ui| {
            let te = match rows {
                Some(r) => egui::TextEdit::multiline(text)
                    .desired_rows(r)
                    .desired_width(f32::INFINITY),
                None => egui::TextEdit::singleline(text).desired_width(f32::INFINITY),
            };
            let r = ui.add_sized(inner, te.font(mono(12.5)));
            // 占位提示自行绘制：比 TextEdit 内置 hint 更好控制配色与位置。
            if text.is_empty() {
                let (pos, anchor) = if rows.is_some() {
                    (pos2(r.rect.left() + 2.0, r.rect.top() + 2.0), egui::Align2::LEFT_TOP)
                } else {
                    (pos2(r.rect.left() + 2.0, r.rect.center().y), egui::Align2::LEFT_CENTER)
                };
                ui.painter().text(pos, anchor, hint, mono(12.5), TEXT_FAINT);
            }
            r
        })
        .inner;
    resp
}

// ───────────────────────────── 段落 / 卡片 ─────────────────────────────

/// 段落标题：左侧竖色条 + 标题 + 右侧附注。
pub fn section(ui: &mut Ui, title: &str, note: Option<&str>) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 22.0), Sense::hover());
    let p = ui.painter();
    draw::accent_tick(p, pos2(rect.left(), rect.center().y - 6.0), CYAN);
    draw::txt_mid(p, rect.left() + 9.0, rect.center().y, title, 13.5, TEXT);
    if let Some(n) = note {
        draw::txt_right(p, rect.right(), rect.center().y, n, 11.0, TEXT_FAINT);
    }
    let y = rect.bottom() - 1.0;
    draw::hairline(
        p,
        pos2(rect.left() + 9.0, y),
        pos2(rect.right(), y),
        alpha(LINE, 220),
    );
}

/// 统计磁贴：大数字 + 单位 + 说明 + 电平条 + 右上角标。
pub fn stat_tile(
    ui: &mut Ui,
    size: egui::Vec2,
    label: &str,
    value: &str,
    unit: &str,
    hint: &str,
    ratio: f32,
    accent: Color32,
) {
    let (rect, resp) = ui.allocate_exact_size(size, Sense::hover());
    let p = ui.painter();
    let fill = if resp.hovered() { CARD_HI } else { CARD };
    draw::round_rect(p, rect, R_CARD, fill, Some((1.0, alpha(accent, 70))));
    draw::corner_marks(p, rect.shrink(4.0), alpha(accent, 120), 7.0, 1.2);

    draw::txt_mid(p, rect.left() + 12.0, rect.top() + 15.0, label, 11.0, TEXT_DIM);

    let vf = mono(25.0);
    let vrect = p.text(
        pos2(rect.left() + 12.0, rect.top() + 34.0),
        egui::Align2::LEFT_TOP,
        value,
        vf,
        accent,
    );
    if !unit.is_empty() {
        draw::txt_left(p, vrect.right() + 4.0, vrect.bottom() - 13.0, unit, 10.5, TEXT_FAINT);
    }

    draw::txt_left(p, rect.left() + 12.0, rect.bottom() - 25.0, hint, 10.0, TEXT_FAINT);

    let strip = Rect::from_min_max(
        pos2(rect.left() + 12.0, rect.bottom() - 12.0),
        pos2(rect.right() - 12.0, rect.bottom() - 7.0),
    );
    draw::level_strip(p, strip, ratio, accent);
}

/// 键值对行（用于详情面板）。
pub fn kv(ui: &mut Ui, width: f32, key: &str, value: &str, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(vec2(width, 19.0), Sense::hover());
    let p = ui.painter();
    draw::txt_mid(p, rect.left(), rect.center().y, key, 11.5, TEXT_FAINT);
    draw::txt_mono(
        p,
        pos2(rect.right(), rect.center().y),
        egui::Align2::RIGHT_CENTER,
        value,
        12.0,
        color,
    );
}

/// 小标签（胶囊）。
pub fn tag(ui: &mut Ui, text: &str, color: Color32) {
    let font = prop(10.5);
    let tw = ui
        .painter()
        .layout_no_wrap(text.to_owned(), font.clone(), Color32::WHITE)
        .size()
        .x;
    let (rect, _) = ui.allocate_exact_size(vec2(tw + 14.0, 18.0), Sense::hover());
    let p = ui.painter();
    draw::round_rect(p, rect, 9, alpha(color, 30), Some((1.0, alpha(color, 150))));
    p.text(rect.center(), egui::Align2::CENTER_CENTER, text, font, color);
}

/// 空状态占位框。
pub fn empty_state(ui: &mut Ui, height: f32, title: &str, hint: &str) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover());
    let p = ui.painter();
    draw::dashed_rect(p, rect, alpha(LINE_HI, 200));
    draw::txt_left(
        p,
        rect.center().x - 90.0,
        rect.center().y - 14.0,
        title,
        13.0,
        TEXT_DIM,
    );
    p.text(
        pos2(rect.center().x, rect.center().y + 10.0),
        egui::Align2::CENTER_CENTER,
        hint,
        prop(11.5),
        TEXT_FAINT,
    );
}

// ───────────────────────────── 表格 ─────────────────────────────

/// 列宽下限：窄窗口下也不让任何一列塌到不可读。
const MIN_COL_W: f32 = 46.0;

/// 列定义：`(标题, 基准宽, 右对齐)`。
///
/// 基准宽是「期望比例」而非固定像素 —— 绘制时按容器可用宽度整体缩放，
/// 因此表格宽度始终跟随窗口（见 [`Table::widths`]）。
pub struct Table {
    pub cols: Vec<(&'static str, f32, bool)>,
}

/// 表格交互状态：筛选词 + 排序列。
///
/// 与结果数据**分开存放**：重新扫描刷新数据后，用户的排序与筛选不会被打回默认。
#[derive(Default, Clone)]
pub struct TableState {
    pub filter: String,
    /// `(列索引, 是否降序)`
    pub sort: Option<(usize, bool)>,
}

impl TableState {
    /// 点击表头：同列再点翻转方向，换列则从升序开始。
    pub fn click_header(&mut self, col: usize) {
        self.sort = match self.sort {
            Some((c, desc)) if c == col => Some((col, !desc)),
            _ => Some((col, false)),
        };
    }

    /// 当前排序列的箭头方向（`true` = 降序）。
    pub fn arrow(&self, col: usize) -> Option<bool> {
        match self.sort {
            Some((c, desc)) if c == col => Some(desc),
            _ => None,
        }
    }
}

impl Table {
    pub fn new(cols: Vec<(&'static str, f32, bool)>) -> Self {
        Table { cols }
    }

    /// 基准总宽（含列间距）。
    pub fn width(&self) -> f32 {
        let sum: f32 = self.cols.iter().map(|(_, w, _)| *w).sum();
        sum + COL_GAP * self.cols.len().saturating_sub(1) as f32
    }

    /// 按容器可用宽度分配实际列宽。
    ///
    /// 先整体等比缩放铺满容器，再对低于 `MIN_COL_W` 的列做下限补偿 ——
    /// 缺口从最宽的一列扣回，**保证各列之和恒等于可用宽度**，
    /// 于是表格右边界始终与容器对齐：既不留白，也不溢出。
    fn widths(&self, avail: f32) -> Vec<f32> {
        let n = self.cols.len();
        if n == 0 {
            return Vec::new();
        }
        let gaps = COL_GAP * (n - 1) as f32;
        let base: Vec<f32> = self.cols.iter().map(|(_, w, _)| *w).collect();
        let base_sum = base.iter().sum::<f32>().max(1.0);
        let target = (avail - gaps).max(1.0);
        let mut ws: Vec<f32> = base.iter().map(|w| w / base_sum * target).collect();

        let lo = MIN_COL_W.min(target / n as f32);
        for i in 0..n {
            if ws[i] >= lo {
                continue;
            }
            let need = lo - ws[i];
            let donor = (0..n)
                .filter(|&j| j != i && ws[j] > lo)
                .max_by(|&a, &b| ws[a].partial_cmp(&ws[b]).unwrap_or(std::cmp::Ordering::Equal));
            if let Some(j) = donor {
                let give = need.min(ws[j] - lo);
                ws[j] -= give;
                ws[i] += give;
            }
        }
        ws
    }

    /// 计算各列的可用矩形（内部使用）。
    fn layout(&self, rect: Rect, h: f32) -> Vec<Rect> {
        let mut out = Vec::with_capacity(self.cols.len());
        let mut x = rect.left();
        for w in self.widths(rect.width()) {
            out.push(Rect::from_min_size(pos2(x, rect.top()), vec2(w, h)));
            x += w + COL_GAP;
        }
        out
    }

    /// 表头：点击列标题切换排序，当前排序列显示方向箭头。
    ///
    /// `w` 由调用方传入（而非内部取 `available_width`），使表头与数据行在
    /// 同一帧内共享同一套列几何 —— 垂直滚动条出现时不会造成表头与数据错位。
    /// `salt` 用于生成稳定且互不冲突的控件 Id（同屏可能存在多个表格）。
    pub fn header(&self, ui: &mut Ui, w: f32, salt: &str, state: &mut TableState) {
        let h = 24.0;
        let (rect, _) = ui.allocate_exact_size(vec2(w, h), Sense::hover());
        let cells = self.layout(Rect::from_min_size(rect.min, vec2(w, h)), h);
        ui.painter()
            .rect_filled(rect, egui::CornerRadius::ZERO, alpha(CARD_HI, 200));

        let mut clicked = None;
        for (i, (title, _, right)) in self.cols.iter().enumerate() {
            let c = cells[i];
            let resp = ui
                .interact(c, egui::Id::new(("nb_th", salt, i)), Sense::click())
                .on_hover_cursor(CursorIcon::PointingHand);
            let p = ui.painter();
            if resp.hovered() {
                p.rect_filled(c, egui::CornerRadius::ZERO, alpha(CYAN, 28));
            }
            let font = prop(11.0);
            let tw = p.layout_no_wrap((*title).to_owned(), font.clone(), CYAN).size().x;
            let (tx, anchor) = if *right {
                (pos2(c.right(), c.center().y), egui::Align2::RIGHT_CENTER)
            } else {
                (pos2(c.left(), c.center().y), egui::Align2::LEFT_CENTER)
            };
            p.text(tx, anchor, *title, font, CYAN);

            if let Some(desc) = state.arrow(i) {
                // 箭头贴在标题“外侧”：左对齐列在右、右对齐列在左，
                // 任何对齐方式下都不会压住标题文字。
                let ax = if *right {
                    c.right() - tw - 8.0
                } else {
                    c.left() + tw + 8.0
                };
                if ax > c.left() + 2.0 && ax < c.right() - 2.0 {
                    let cy = c.center().y;
                    let r = 3.4;
                    let tri = if desc {
                        vec![
                            pos2(ax - r, cy - r * 0.75),
                            pos2(ax + r, cy - r * 0.75),
                            pos2(ax, cy + r * 0.95),
                        ]
                    } else {
                        vec![
                            pos2(ax - r, cy + r * 0.75),
                            pos2(ax + r, cy + r * 0.75),
                            pos2(ax, cy - r * 0.95),
                        ]
                    };
                    p.add(egui::Shape::convex_polygon(tri, CYAN, egui::epaint::PathStroke::NONE));
                }
            }
            if resp.clicked() {
                clicked = Some(i);
            }
        }
        let y = rect.bottom();
        draw::hairline(
            ui.painter(),
            pos2(rect.left(), y),
            pos2(rect.right(), y),
            alpha(CYAN, 110),
        );
        if let Some(col) = clicked {
            state.click_header(col);
        }
    }

    /// 绘制一行：自动斑马纹与悬停高亮，回调里只负责往单元格画内容。
    pub fn row<R>(
        &self,
        ui: &mut Ui,
        w: f32,
        idx: usize,
        h: f32,
        f: impl FnOnce(&Painter, &[Rect], bool) -> R,
    ) -> R {
        let (rect, resp) = ui.allocate_exact_size(vec2(w, h), Sense::hover());
        let hovered = resp.hovered();
        let cells = self.layout(Rect::from_min_size(rect.min, vec2(w, h)), h);
        let p = ui.painter();
        if hovered {
            p.rect_filled(rect, egui::CornerRadius::ZERO, alpha(CYAN, 20));
        } else if idx % 2 == 1 {
            p.rect_filled(rect, egui::CornerRadius::ZERO, alpha(CARD_HI, 70));
        }
        f(p, &cells, hovered)
    }

    /// 在单元格内以指定对齐方式绘制文本，自动截断。
    pub fn cell_text(
        p: &Painter,
        cell: &Rect,
        s: &str,
        size: f32,
        color: Color32,
        right: bool,
        monospace: bool,
    ) {
        let font = if monospace { mono(size) } else { prop(size) };
        let t = draw::fit_text(p, s, font.clone(), cell.width() - 2.0);
        let pos = if right {
            pos2(cell.right(), cell.center().y)
        } else {
            pos2(cell.left(), cell.center().y)
        };
        let anchor = if right {
            egui::Align2::RIGHT_CENTER
        } else {
            egui::Align2::LEFT_CENTER
        };
        p.text(pos, anchor, t, font, color);
    }

    /// 单元格内嵌横向占比条。
    pub fn cell_bar(p: &Painter, cell: &Rect, ratio: f32, color: Color32) {
        let r = Rect::from_min_max(
            pos2(cell.left(), cell.center().y - 3.0),
            pos2(cell.right(), cell.center().y + 3.0),
        );
        draw::bar(p, r, ratio, color);
    }

    /// 单元格内的小圆点（状态指示）。
    pub fn cell_dot(p: &Painter, cell: &Rect, color: Color32, text: &str) {
        let cy = cell.center().y;
        p.circle_filled(pos2(cell.left() + 5.0, cy), 3.4, color);
        p.circle_stroke(
            pos2(cell.left() + 5.0, cy),
            5.4,
            egui::Stroke::new(1.0, alpha(color, 90)),
        );
        draw::txt_mid(p, cell.left() + 14.0, cy, text, 12.0, color);
    }
}

/// 在给定矩形内居中绘制一行文字（配合 `allocate_exact_size` 使用）。
pub fn center_text(p: &Painter, rect: Rect, s: &str, size: f32, color: Color32) {
    p.text(rect.center(), egui::Align2::CENTER_CENTER, s, prop(size), color);
}

// ───────────────────────────── 表格工具条 ─────────────────────────────

/// 表格工具条：左「筛选」输入框，右「命中 x / 共 y」与重置排序按钮。
///
/// 返回 `true` 表示筛选词或排序发生了变化。
pub fn filter_bar(ui: &mut Ui, state: &mut TableState, matched: usize, total: usize) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing = vec2(8.0, 0.0);
        let (lr, _) = ui.allocate_exact_size(vec2(32.0, 26.0), Sense::hover());
        draw::txt_mid(ui.painter(), lr.left(), lr.center().y, "筛选", 11.5, TEXT_DIM);

        let box_w = (ui.available_width() - 250.0).clamp(170.0, 300.0);
        if text_input(ui, &mut state.filter, "输入关键字过滤当前表格…", box_w, 26.0, None).changed() {
            changed = true;
        }

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let (sr, _) = ui.allocate_exact_size(vec2(150.0, 26.0), Sense::hover());
            draw::txt_right(
                ui.painter(),
                sr.right(),
                sr.center().y,
                &format!("命中 {matched} / 共 {total}"),
                11.0,
                if matched < total { CYAN } else { TEXT_FAINT },
            );
            if state.sort.is_some() && neon_button(ui, "重置排序", LINE_HI, true).clicked() {
                state.sort = None;
                changed = true;
            }
        });
    });
    changed
}

// ───────────────────────────── 可切换按钮 ─────────────────────────────

/// 带「已打开」高亮的霓虹按钮，用于设置 / 日志这类抽屉开关。
///
/// `active` 时填充加重、描边加亮加粗，并补一枚左侧色条 —— 在深色底上，
/// 仅靠标签末尾加个圆点不足以让人一眼看出抽屉是开是关。
pub fn neon_toggle(ui: &mut Ui, label: &str, accent: Color32, active: bool) -> Response {
    let font = prop(13.0);
    let tw = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font.clone(), Color32::WHITE)
        .size()
        .x;
    let w = tw + 30.0;
    let h = 28.0;
    let (rect, resp) = ui.allocate_exact_size(vec2(w, h), Sense::click());
    let p = ui.painter();

    let (fill, sa, sw, fg) = if active {
        (alpha(accent, 74), 255, 1.6, Color32::WHITE)
    } else if resp.is_pointer_button_down_on() {
        (alpha(accent, 34), 255, 1.0, alpha(accent, 255))
    } else if resp.hovered() {
        (alpha(accent, 26), 220, 1.0, alpha(accent, 235))
    } else {
        (alpha(accent, 12), 165, 1.0, alpha(accent, 205))
    };
    draw::round_rect(p, rect, R_CTRL, fill, Some((sw, alpha(accent, sa))));
    if active {
        draw::accent_tick(p, pos2(rect.left() + 3.0, rect.center().y - 7.0), accent);
    }
    draw::corner_marks(
        p,
        rect.shrink(2.0),
        alpha(accent, sa / 2),
        4.0,
        if active { 1.2 } else { 1.0 },
    );
    p.text(rect.center(), egui::Align2::CENTER_CENTER, label, font, fg);
    resp.on_hover_cursor(CursorIcon::PointingHand)
}

