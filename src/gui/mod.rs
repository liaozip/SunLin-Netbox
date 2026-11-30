//! 界面层 —— 深色霓虹主题、纯自绘图形、九项功能视图与应用状态机。
//!
//! 全部图形由 `egui::Painter` 直接绘制，不依赖任何图表库，
//! 因此不会出现第三方库与 egui 版本异源导致的编译/运行风险。

pub mod app;
pub mod brand;
pub mod draw;
pub mod shot;
pub mod theme;
pub mod views;
pub mod widgets;
