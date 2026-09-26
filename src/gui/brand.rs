//! 品牌资源 —— 内置企业 LOGO 的纹理注册与绘制。
//!
//! LOGO 以**裸 RGBA**（非预乘，128×128）随可执行文件一同嵌入，由
//! `tools/make_logo.py` 从企业原始图标降采样生成。这样做的理由：
//!
//! 1. **零第三方解码依赖** —— 本项目除 `eframe`/`egui` 外不引入任何 crate，
//!    若嵌入 PNG 就必须自带解码器；
//! 2. **零运行期故障面** —— 不存在「文件损坏 / 解码失败 → 界面空白」的风险；
//! 3. **零启动开销** —— 不需解析，直接喂给 GPU 建纹理。

use egui::{Color32, ColorImage, Context, Painter, Pos2, Rect, TextureHandle, TextureOptions, pos2, vec2};

/// 内置 LOGO 的边长（像素）。生成器与本常量必须保持一致。
pub const LOGO_SIDE: usize = 128;

/// 企业 LOGO：逐行排列的 RGBA 字节流（由 `tools/make_logo.py` 生成）。
static LOGO_RGBA: &[u8] = include_bytes!("../../assets/logo.rgba");

/// 以**界面同一份** LOGO 生成窗口 / 任务栏图标数据。
///
/// 为什么必须显式设置：若只依赖 exe 资源里的 `RT_GROUP_ICON`，窗口图标便走了
/// 另一条生成链路（`logo.ico`），一旦与 `logo.rgba` 不同源，顶栏与任务栏就会
/// 出现两个不一样的 LOGO。从同一份像素喂给窗口系统，才能从根上杜绝这种分裂。
pub fn icon_data() -> egui::IconData {
    let side = LOGO_SIDE as u32;
    let rgba = if LOGO_RGBA.len() == (LOGO_SIDE * LOGO_SIDE * 4) {
        LOGO_RGBA.to_vec()
    } else {
        // 与 `install` 同样的降级策略：宁可给一张空图，也不让程序起不来。
        vec![0u8; (side * side * 4) as usize]
    };
    egui::IconData {
        rgba,
        width: side,
        height: side,
    }
}

/// 注册 LOGO 纹理。
///
/// 若嵌入数据长度异常（例如生成脚本被改动后忘记重新生成），
/// **不 panic**，而是退回一张 1×1 透明纹理，保证程序照常启动 ——
/// 界面少一个图标，远好于整个程序起不来。
pub fn install(ctx: &Context) -> TextureHandle {
    let side = LOGO_SIDE;
    let expected = side * side * 4;
    let image = if LOGO_RGBA.len() == expected {
        ColorImage::from_rgba_unmultiplied([side, side], LOGO_RGBA)
    } else {
        ColorImage::new([1, 1], vec![Color32::TRANSPARENT])
    };
    // LOGO 在顶栏被缩到 34px 显示，属缩小场景，需要线性过滤避免锯齿。
    ctx.load_texture("shenlin-logo", image, TextureOptions::LINEAR)
}

/// 在 `center` 处以 `size` 为边长绘制 LOGO（居中于给定中心点）。
pub fn paint(p: &Painter, center: Pos2, size: f32, tex: &TextureHandle) {
    let half = vec2(size * 0.5, size * 0.5);
    let rect = Rect::from_min_max(center - half, center + half);
    p.image(
        tex.id(),
        rect,
        Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)),
        Color32::WHITE,
    );
}
