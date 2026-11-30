//! NetBox —— 燊霖数智网络工具箱（单执行文件 · 科技感 GUI）
//!
//! Copyright (C) 2026 佛山市燊霖数智科技有限公司 · MIT License
//!
//! 分层结构：
//! ```text
//!   core/   纯逻辑：数据模型、目标解析、并发调度、TXT 导出、时间格式化
//!   sys/    平台适配：本机信息、权限、中文字体定位、外部命令安全调用
//!   scan/   探测实现：ICMP / ARP / TCP / SMB / SSDP+mDNS / OUI
//!   gui/    界面层：主题、自绘图形、控件、五个功能视图、应用状态机
//! ```
//!
//! 全局约定：core 与 scan 不含任何 GUI 依赖；事件经 `mpsc` 通道单向流入界面层。

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod core;
mod gui;
mod scan;
mod sys;

/// 命令行入口。
///
/// 必须**先于** GUI 初始化处理参数：此前 `--help` 也会去创建窗口，
/// 在无图形环境的机器上（服务器 / 信创最小化安装）会直接抛「无法创建图形窗口」，
/// 用户连一句用法都看不到。
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if let Some(a) = args.first() {
        match a.as_str() {
            "-h" | "--help" => {
                emit(&usage());
                return;
            }
            "-V" | "--version" => {
                emit(&format!("{}\n", sys::app_identity()));
                return;
            }
            "--self-check" | "--doctor" => {
                let report = sys::graphics_report().join("\n");
                emit(&self_check_text(&report));
                return;
            }
            // 文档截图模式：依次切换各功能页、回读帧缓冲并落盘（详见 `gui::shot`）。
            // 不对外宣传，但它是 README 配图的**唯一可复现来源** ——
            // 手工截屏既无法重现同一版式，也会随代码改动悄悄过期。
            "--screenshot" => {
                let dir = args
                    .get(1)
                    .cloned()
                    .unwrap_or_else(|| "screenshots".to_string());
                let p = std::path::PathBuf::from(dir);
                if let Err(e) = std::fs::create_dir_all(&p) {
                    emit(&format!("无法创建截图目录 {}：{e}\n", p.display()));
                    return;
                }
                run_gui(Some(p));
                return;
            }
            _ => {}
        }
    }

    run_gui(None);
}

/// 输出文本：既打到标准输出，也**落盘一份**。
///
/// 为什么必须落盘：Windows 发布版以 GUI 子系统编译（`windows_subsystem = "windows"`），
/// 没有控制台，`println!` 的内容无人接收。落盘保证任何平台都能取到自检结果。
fn emit(text: &str) {
    print!("{text}");
    let path = sys::exe_dir().join("netbox-selfcheck.txt");
    let fallback = std::env::temp_dir().join("netbox-selfcheck.txt");
    let target = if std::fs::write(&path, text).is_ok() { path } else { fallback };
    println!("（同一内容已写入 {}）", target.display());
}

fn self_check_text(report: &str) -> String {
    format!(
        "燊霖数智网络工具箱 · 环境自检报告\n\
         把本报告整段反馈给厂商可快速定位启动问题。\n\n\
         {report}\n"
    )
}

fn usage() -> String {
    format!(
        "{}\n\n\
         用法：netbox [选项]\n\n\
         选项：\n\
         \x20 -h, --help        显示本帮助后退出\n\
         \x20 -V, --version     显示版本后退出\n\
         \x20 --self-check      输出环境自检报告（无需图形界面）后退出\n\
         \x20 --doctor          同 --self-check\n\n\
         不带选项时启动图形界面。\n\n\
         提示：若图形界面无法启动，请先运行 `netbox --self-check` 并把报告回传，\n\
         其中会列出图形库与中文字体的实际查找结果。\n",
        sys::app_identity()
    )
}

/// 启动图形界面。`shot` 为 `Some(dir)` 时进入文档截图模式。
fn run_gui(shot: Option<std::path::PathBuf>) {
    // 窗口标题使用产品全称，便于在任务栏 / 任务管理器中辨识厂商归属。
    let title = format!("{} · {}", core::types::APP_NAME, core::types::APP_SHORT);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(title)
            // 窗口 / 任务栏图标与界面顶栏取自**同一份**内嵌 LOGO 像素，
            // 不依赖 exe 资源里的 RT_GROUP_ICON，避免两处 LOGO 不同源。
            .with_icon(gui::brand::icon_data())
            .with_inner_size([1320.0, 840.0])
            .with_min_inner_size([1040.0, 660.0]),
        // 自绘 GUI 使用 glow（OpenGL）后端：换来的代价是零 WebView / 零运行时依赖。
        renderer: eframe::Renderer::Glow,
        centered: true,
        dithering: true,
        ..Default::default()
    };

    let result = eframe::run_native(
        core::types::APP_SHORT,
        options,
        Box::new(move |cc| {
            Ok(Box::new(gui::app::NetBoxApp::new_with_shot(cc, shot.clone()))
                as Box<dyn eframe::App>)
        }),
    );

    if let Err(e) = result {
        sys::fatal_dialog("启动失败", &startup_failure_text(&e.to_string()));
        std::process::exit(1);
    }
}

/// 启动失败提示。
///
/// 早期版本的措辞把「显卡驱动过旧」列在第一条，这在实际排障中是**误导**：
/// 本程序在 Linux 上最常见的失败原因是**图形运行库缺失**（麒麟 / UOS / deepin 的
/// 最小化安装普遍不带 Mesa 与 X11/Wayland 客户端库），与显卡驱动无关。
/// 这里改为按真实概率排序，并指向 `--self-check` 这条可落地的自检通道。
///
/// 注意：下面用 `concat!` 而非字符串续行符 `\`。续行符会**跳过行首全部空白**，
/// 想保留缩进就得写全角空格（U+3000），而 rustc 会对全角空格报
/// `whitespace symbol '\u{3000}' is not skipped` 警告。`concat!` 里每个片段
/// 都是独立的字符串字面量，缩进即内容，既保留版式又零警告。
fn startup_failure_text(err: &str) -> String {
    let mut s = String::new();
    s.push_str("无法创建图形窗口。\n\n错误详情：");
    s.push_str(err);
    s.push_str("\n\n【请先执行这一步】在终端运行：\n    ./netbox --self-check\n");
    s.push_str("自检报告会列出图形库与中文字体的实际查找结果，可直接定位缺失项。\n");

    #[cfg(target_os = "linux")]
    {
        s.push_str(concat!(
            "\n常见原因（按实际概率排序）：\n",
            "1. 缺少图形运行库 —— 最常见。最小化安装的发行版往往没装 Mesa 与窗口系统客户端库。\n",
            "　Debian / Ubuntu / 麒麟 / UOS / deepin 可执行：\n",
            "　　sudo apt install libgl1 libglx-mesa0 libegl1 libx11-6 libxext6 \\\n",
            "　　　　　　　　　　　 libxkbcommon0 libxkbcommon-x11-0 libwayland-client0 libwayland-egl1\n",
            "2. 当前不是图形会话 —— 通过 SSH 或纯文本终端运行时没有任何显示服务。\n",
            "　需在桌面会话中运行，或配置 X11 转发（且需具备 GLX）。\n",
            "3. 显卡驱动 / 硬件加速不可用 —— 虚拟机、远程桌面、老旧显卡常见。\n",
            "　可先试软件渲染兜底：LIBGL_ALWAYS_SOFTWARE=1 ./netbox\n",
            "4. 无 OpenGL 3.1+ —— 本程序要求 OpenGL 3.1（glow 后端）。\n",
            "　可用 `glxinfo | grep 'OpenGL core profile version'` 查看实际版本。\n",
        ));
    }

    #[cfg(not(target_os = "linux"))]
    {
        s.push_str(concat!(
            "\n常见原因：\n",
            "1. 显卡驱动过旧，OpenGL 版本低于 3.1（本程序需要 OpenGL 3.1+）；\n",
            "2. 远程桌面会话未开启硬件加速；\n",
            "3. 缺少 C 运行库或系统组件。\n",
        ));
    }

    s
}
