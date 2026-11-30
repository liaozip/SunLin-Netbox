//! 截图模式 —— 为文档生成**可复现**的界面截图。
//!
//! # 为什么内置而不是人肉截屏
//!
//! 1. **可复现**：同一份代码、同一台机器，任何时候都能重出一批同样的图。
//!    手工截屏做不到这一点，而 README 的图一改代码就过期。
//! 2. **免人工**：九项功能各要一张，手工"切模块 → 截屏 → 裁剪"既易漏又易错。
//! 3. **不依赖系统截屏工具**：Windows 在高 DPI 缩放下用 `CopyFromScreen`
//!    经常只截到半截或错位；而 egui 的 `ViewportCommand::Screenshot` 是
//!    **从帧缓冲原样回读**，与显示缩放无关。
//!
//! # 机制
//!
//! `ViewportCommand::Screenshot` 请求 egui 把当前帧回读成 `ColorImage`，
//! 下一帧从 `Event::Screenshot` 取出。本模块把它编码成 **32 位无压缩 BMP**
//! 落盘 —— BMP 只需要几十行、零依赖；PNG 需要一个压缩库，而本项目
//! 刻意只保留两个第三方依赖（eframe / egui）。
//! 转 PNG 与裁剪交给外部一次性处理（`tools/shot-to-png.ps1`），
//! 因此 BMP 只是中间产物，不入库。
//!
//! # 预置输入
//!
//! 截图前会填好示例目标地址等输入，让界面有信息量；但**不伪造扫描结果**——
//! 表格保持空态。理由：伪造的结果一旦被截图传播出去，容易被误读成"实测数据"，
//! 这对一个安全工具是不可接受的。

use std::path::{Path, PathBuf};

use egui::{ColorImage, ViewportCommand};

use crate::core::types::Module;
use crate::gui::app::{NetBoxApp, PingTab};

/// 切换模块后等待的帧数。
///
/// 布局与字体在该帧数内稳定（总览的动画曲线尤其需要几帧），
/// 太少会截到"半成品"版面，太多则整体耗时无谓增加。
const SETTLE_FRAMES: u32 = 6;

/// 一张待生成的截图。
struct Shot {
    module: Module,
    tab: PingTab,
    /// 输出文件名（不含扩展名），同时也是 README 里引用的名字
    name: &'static str,
}

/// 截图清单，顺序与导航一致，便于人工核对"九项功能各有一图"。
const SHOTS: &[Shot] = &[
    Shot { module: Module::Dashboard, tab: PingTab::Ping, name: "01-dashboard" },
    Shot { module: Module::Ping, tab: PingTab::Ping, name: "02-ping" },
    Shot { module: Module::Ping, tab: PingTab::Trace, name: "03-trace" },
    Shot { module: Module::Monitor, tab: PingTab::Ping, name: "04-monitor" },
    Shot { module: Module::Mac, tab: PingTab::Ping, name: "05-mac" },
    Shot { module: Module::Port, tab: PingTab::Ping, name: "06-port" },
    Shot { module: Module::Share, tab: PingTab::Ping, name: "07-share" },
    Shot { module: Module::Service, tab: PingTab::Ping, name: "08-service" },
    Shot { module: Module::Subnet, tab: PingTab::Ping, name: "09-subnet" },
    Shot { module: Module::Remote, tab: PingTab::Ping, name: "10-remote" },
];

/// 截图任务状态。
pub struct ShotPlan {
    dir: PathBuf,
    idx: usize,
    /// 剩余等待帧数
    settle: u32,
    /// 是否已发出截图请求（等待下一帧回读）
    requested: bool,
    /// 失败项（用于退出时报告）
    errors: Vec<String>,
}

impl ShotPlan {
    pub fn new(dir: PathBuf) -> Self {
        ShotPlan {
            dir,
            idx: 0,
            settle: SETTLE_FRAMES,
            requested: false,
            errors: Vec::new(),
        }
    }

    pub fn errors(&self) -> &[String] {
        &self.errors
    }
}

/// 每帧推进一次。返回 `true` 表示全部完成。
pub fn drive(app: &mut NetBoxApp, ctx: &egui::Context, plan: &mut ShotPlan) -> bool {
    if plan.idx >= SHOTS.len() {
        return true;
    }

    let shot = &SHOTS[plan.idx];
    let target_module = shot.module;
    let target_tab = shot.tab;

    // ① 刚进入该项：切模块 + 预置输入
    if !plan.requested && plan.settle == SETTLE_FRAMES {
        app.module = target_module;
        app.ping_tab = target_tab;
        app.show_settings = false;
        app.show_logs = false;
        preset_inputs(app);
        ctx.request_repaint();
    }

    // ② 等待布局稳定
    if plan.settle > 0 {
        plan.settle -= 1;
        ctx.request_repaint();
        return false;
    }

    // ③ 发出截图请求
    if !plan.requested {
        ctx.send_viewport_cmd(ViewportCommand::Screenshot(egui::UserData::default()));
        plan.requested = true;
        ctx.request_repaint();
        return false;
    }

    // ④ 回读并落盘
    if let Some(img) = take_screenshot(ctx) {
        let path = plan.dir.join(format!("{}.bmp", shot.name));
        if let Err(e) = save_bmp(&path, &img) {
            plan.errors.push(format!("{}: {e}", shot.name));
        }
        plan.idx += 1;
        plan.settle = SETTLE_FRAMES;
        plan.requested = false;
    }
    ctx.request_repaint();
    false
}

/// 从本帧事件里取回截图。
fn take_screenshot(ctx: &egui::Context) -> Option<ColorImage> {
    ctx.input(|i| {
        for ev in &i.events {
            if let egui::Event::Screenshot { image, .. } = ev {
                return Some((**image).clone());
            }
        }
        None
    })
}

/// 预置输入，让截图里的输入框有真实内容（**不**伪造扫描结果）。
fn preset_inputs(app: &mut NetBoxApp) {
    if app.target_expr.trim().is_empty() {
        app.target_expr = "192.168.1.0/24".to_string();
    }
    if app.trace_expr.trim().is_empty() {
        app.trace_expr = "1.1.1.1".to_string();
    }
    if app.monitor_expr.trim().is_empty() {
        app.monitor_expr = "192.168.1.1\n192.168.1.254\n8.8.8.8".to_string();
    }
    if app.subnet_expr.trim().is_empty() {
        app.subnet_expr = "192.168.1.10/24".to_string();
        app.subnet_split = "26".to_string();
        app.subnet_split_result = "26".to_string();
        app.subnet_peer = "192.168.1.200".to_string();
    }
    if app.remote.host.trim().is_empty() {
        app.remote.host = "10.0.0.1".to_string();
        app.remote.user = "admin".to_string();
        app.remote.push_note("示例：填写地址与口令后点「连接」");
    }
}

/// 保存为 32 位无压缩 BMP（自底向上，BGRA 顺序）。
///
/// 选 BMP 而非 PNG：BMP 只需写几个头字段，零依赖；
/// PNG 需要 DEFLATE 压缩，会引入新的第三方 crate。
fn save_bmp(path: &Path, img: &ColorImage) -> std::io::Result<()> {
    let w = img.size[0];
    let h = img.size[1];
    if w == 0 || h == 0 {
        return Err(std::io::Error::other("图像尺寸为 0"));
    }
    let row_bytes = w * 4; // 32 位像素，行宽天然 4 字节对齐，无需补位
    let pixel_bytes = row_bytes * h;
    let file_size = 14 + 40 + pixel_bytes;

    let mut out = Vec::with_capacity(file_size);
    // ── BITMAPFILEHEADER ──
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&(file_size as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // 保留
    out.extend_from_slice(&54u32.to_le_bytes()); // 像素数据偏移
    // ── BITMAPINFOHEADER ──
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(w as i32).to_le_bytes());
    out.extend_from_slice(&(h as i32).to_le_bytes()); // 正数 = 自底向上
    out.extend_from_slice(&1u16.to_le_bytes()); // 平面数
    out.extend_from_slice(&32u16.to_le_bytes()); // 位深
    out.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    out.extend_from_slice(&(pixel_bytes as u32).to_le_bytes());
    out.extend_from_slice(&2835i32.to_le_bytes()); // 96 DPI
    out.extend_from_slice(&2835i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());

    for y in (0..h).rev() {
        for x in 0..w {
            let c = img.pixels[y * w + x];
            out.push(c.b());
            out.push(c.g());
            out.push(c.r());
            out.push(0xff);
        }
    }
    std::fs::write(path, out)
}
