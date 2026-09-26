//! 构建脚本 —— 为 **Windows 目标**嵌入版本信息（VERSIONINFO）与图标资源。
//!
//! 为什么需要它：`cargo build` 产出的 exe 默认**既无版本信息也无图标**。
//! 这不只是观感问题 —— 缺少发布者/产品元数据的可执行文件，在杀毒软件与
//! SmartScreen 的信誉评估中都处于更不利的位置，而「文件属性 → 详细信息」里
//! 只会是一片空白，用户无从判断来源。
//!
//! 资源清单刻意保持最小：**版本信息 + 图标**。
//!
//! * 不覆盖 `RT_MANIFEST` —— rustc 已内嵌一份正确且够用的最小清单
//!   （`asInvoker` + `longPathAware`），DPI 感知由 winit 启动时经
//!   `SetProcessDpiAwarenessContext` 设置。再塞一份同 ID 清单会造成冲突，
//!   风险大于收益。
//! * 不声明 `requireAdministrator` —— 本工具按需在运行中提权重启，
//!   全程要求管理员既无必要，也会显著抬高安全软件的关注度。
//!
//! **本脚本不影响 Linux / macOS 目标**：非 Windows 目标直接返回，
//! 因此 musl 交叉编译不依赖任何 Windows 工具链。

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    // 关键：判据是**目标平台**而非宿主平台。build.rs 编译给宿主，但资源只该
    // 嵌进 Windows 产物；跨编译到 Linux / macOS 时必须原样跳过。
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));

    let ico = root.join("assets").join("logo.ico");
    let has_ico = ico.is_file();
    println!("cargo:rerun-if-changed=assets/logo.ico");
    if !has_ico {
        println!(
            "cargo:warning=未找到 {}，本次只嵌入版本信息（可运行 tools/make_logo.py 生成图标）",
            ico.display()
        );
    }

    let rc_path = out_dir.join("netbox.rc");
    if let Err(e) = std::fs::write(&rc_path, script(if has_ico { Some(&ico) } else { None })) {
        println!("cargo:warning=写入资源脚本失败，已跳过资源嵌入：{e}");
        return;
    }

    let Some(windres) = find_windres() else {
        // 降级而非中断：资源属于「锦上添花」，不该让整个构建失败。
        // 但必须**响亮地**告知，否则发布产物少了版本信息却无人察觉。
        println!("cargo:warning=未找到 windres（MinGW binutils）—— 本次产物将不含版本信息与图标");
        println!("cargo:warning=如需嵌入：安装 MinGW-w64，或用环境变量 NETBOX_WINDRES 指定 windres.exe");
        return;
    };

    let obj = out_dir.join("netbox_res.o");
    let out = Command::new(&windres)
        // 本 .rc 以 UTF-8 书写。缺了这个参数，windres 会按系统 ANSI 码页
        // （中文 Windows 为 GBK）解析，版本信息里的中文将变成乱码。
        .arg("--codepage=65001")
        .arg("-O")
        .arg("coff")
        .arg("-o")
        .arg(&obj)
        .arg(&rc_path)
        .output();

    match out {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            println!(
                "cargo:warning=windres 执行失败（{}），已跳过资源嵌入：{}",
                o.status,
                String::from_utf8_lossy(&o.stderr).trim()
            );
            return;
        }
        Err(e) => {
            println!("cargo:warning=无法执行 windres，已跳过资源嵌入：{e}");
            return;
        }
    }

    // 资源目标文件不含被引用的符号，必须作为**输入目标文件**交给链接器，
    // 而不是以 -l 形式搜索，否则会被丢弃。
    println!("cargo:rustc-link-arg={}", obj.display());
}

/// 定位 windres：先看显式环境变量，再按目标架构试交叉前缀名，最后试裸名。
///
/// 之所以要试多种名字：本机 MinGW 只提供裸 `windres`，而部分发行版
/// （如 Linux 上的 mingw-w64 包）只提供 `x86_64-w64-mingw32-windres`。
fn find_windres() -> Option<PathBuf> {
    if let Ok(p) = env::var("NETBOX_WINDRES") {
        let p = PathBuf::from(p);
        if p.is_file() {
            return Some(p);
        }
        println!("cargo:warning=NETBOX_WINDRES 指向的文件不存在：{}", p.display());
    }

    let prefixed = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86_64") => "x86_64-w64-mingw32-windres",
        Ok("x86") | Ok("i686") => "i686-w64-mingw32-windres",
        Ok("aarch64") => "aarch64-w64-mingw32-windres",
        _ => "windres",
    };

    let mut candidates = vec![prefixed];
    if prefixed != "windres" {
        candidates.push("windres");
    }
    candidates
        .into_iter()
        .find(|c| Command::new(c).arg("--version").output().is_ok_and(|o| o.status.success()))
        .map(PathBuf::from)
}

/// 生成资源脚本。数值常量一律写字面量，不 `#include <winver.h>` ——
/// windres 原生认识 `VERSIONINFO` 等关键字，省掉头文件可少一个失败面。
fn script(ico: Option<&Path>) -> String {
    // 元数据尽量取自 Cargo.toml，避免两处维护：
    //   authors → CompanyName、version → 文件/产品版本、license → 版权声明
    let company = env::var("CARGO_PKG_AUTHORS")
        .unwrap_or_default()
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    let version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".into());
    let license = env::var("CARGO_PKG_LICENSE").unwrap_or_else(|_| "MIT".into());
    let name = env::var("CARGO_PKG_NAME").unwrap_or_else(|_| "netbox".into());

    // 与 `core::types` 中的 APP_NAME / COPYRIGHT_SINCE 保持一致；
    // 构建脚本无法引用 crate 内常量，故此处并列维护。
    let product = "燊霖数智网络工具箱";
    let copyright = format!("Copyright (C) 2026 {company} · {license} License");

    let mut s = String::with_capacity(1024);
    s.push_str("// 由 build.rs 生成，请勿手工修改。\n\n");

    if let Some(p) = ico {
        // windres 对含反斜杠的路径会当作转义处理，统一转成正斜杠。
        let p = p.display().to_string().replace('\\', "/");
        s.push_str(&format!("1 ICON \"{p}\"\n\n"));
    }

    s.push_str(&format!(
        "1 VERSIONINFO\n\
         \x20 FILEVERSION {quad}\n\
         \x20 PRODUCTVERSION {quad}\n\
         \x20 FILEFLAGSMASK 0x3fL\n\
         \x20 FILEFLAGS 0x0L\n\
         \x20 FILEOS 0x40004L\n\
         \x20 FILETYPE 0x1L\n\
         \x20 FILESUBTYPE 0x0L\n\
         BEGIN\n\
         \x20 BLOCK \"StringFileInfo\"\n\
         \x20 BEGIN\n\
         \x20   BLOCK \"080404b0\"\n\
         \x20   BEGIN\n",
        quad = quad(&version)
    ));

    let pairs = [
        ("CompanyName", company.clone()),
        ("FileDescription", format!("{product}（{name}）网络探测与资产管理工具")),
        ("FileVersion", version.clone()),
        ("InternalName", name.clone()),
        ("LegalCopyright", copyright),
        ("OriginalFilename", format!("{name}.exe")),
        ("ProductName", product.to_string()),
        ("ProductVersion", version),
    ];
    for (k, v) in pairs {
        s.push_str(&format!("      VALUE \"{k}\", \"{}\"\n", escape(&v)));
    }

    // 语言 0x0804（简体中文）+ 码页 1200（Unicode），
    // 与上面的 "080404b0" 必须一致，否则文件名属性里读不出字符串。
    s.push_str(
        "   END\n\
         \x20 END\n\
         \x20 BLOCK \"VarFileInfo\"\n\
         \x20 BEGIN\n\
         \x20   VALUE \"Translation\", 0x804, 1200\n\
         \x20 END\n\
         END\n",
    );
    s
}

/// 把 `a.b.c` 补成 VERSIONINFO 需要的四段式 `a,b,c,d`。
fn quad(version: &str) -> String {
    let mut parts: Vec<u16> = version
        .split(['.', '-', '+'])
        .take(4)
        .filter_map(|p| p.trim().parse::<u16>().ok())
        .collect();
    while parts.len() < 4 {
        parts.push(0);
    }
    parts
        .iter()
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// RC 字符串只认 C 风格转义，反斜杠与引号必须转义。
fn escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}
