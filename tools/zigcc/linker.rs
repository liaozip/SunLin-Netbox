//! zig cc 链接器包装器 —— 让 rustc 能借用 zig 自带的跨架构 glibc。
//!
//! # 为什么需要它
//!
//! 在 Windows 上交叉编译 `*-unknown-linux-gnu`，需要 glibc 的启动文件
//! （`crt1.o` / `crti.o` / `crtn.o`）与 `libc.so`，而 Windows 上并不存在这些文件。
//! zig 自带**各版本 glibc 的 stub**，并把 `zig cc` 做成了 drop-in C 编译器，
//! 因此可以用它当链接器，把任意 glibc 下限编进产物。
//!
//! # 为什么不直接 `linker = "zig"`
//!
//! `zig` 需要 `cc` 子命令（`zig cc ...`），而 rustc 的 `-C linker=` 只接受
//! **单个可执行文件路径**，无法传递前置子命令。（zig 早期版本曾按 `argv[0]`
//! 判断是否进入 cc 模式，0.14 已移除；`.bat` 包装器则因 rustc 拒绝对批处理走
//! `Command::new` 而不适用。）因此写入一个真·exe：它补上 `cc -target <triple>`，
//! 再把 rustc 传来的参数**过滤后**透传。
//!
//! # 目标怎么传进来（两种通道都支持）
//!
//! 1. `-C link-arg=--nb-zig-target=<target>`（随 target 绑定，更显式，推荐）
//! 2. 环境变量 `NETBOX_ZIG_TARGET`（构建脚本逐架构设置）
//!
//! 通道 1 必须配合下面的**响应文件解析**才能生效，原因见下节。
//!
//! # 为什么必须解析响应文件（`@linker-arguments`）
//!
//! rustc 会把**绝大多数**链接参数写进一个响应文件，命令行只剩一个
//! `@C:\...\linker-arguments`（Windows 上如此；其它平台视参数长度而定，
//! 因此**不能假设某一参数一定走哪个通道**）。实测回显：
//!
//! ```text
//! [zigcc] zig cc -target x86_64-linux-gnu.2.17 @C:\...\linker-arguments
//! ```
//!
//! 于是：
//!   * 由 `-C link-arg` 注入的 `--nb-zig-target=` **只出现在响应文件里**，
//!     若只过滤 argv，它会被原样透传给 clang，链接直接失败并报
//!     `Unknown Clang option: '--nb-zig-target=...'`；
//!   * rustc 固定追加的 `-Wl,-O1` 也躺在响应文件里，LLD 会对它打
//!     `ignoring deprecated linker optimization setting '1'` 到 stderr，
//!     被 rustc 转成项目编译警告，破坏"零警告"验收。
//!
//! 因此本包装器会读出响应文件、按行过滤后再写出一个新文件交给 zig。
//! 过滤是**行级**的：未命中的行原样搬运，不做反引号/重引号处理，
//! 因此不存在破坏响应文件转义的风险。
//!
//! # glibc 下限
//!
//! 银河麒麟 V10 / 统信 UOS 20 / deepin 20 都在 glibc 2.28 一线，CentOS 7 低至
//! 2.17。**在低版本系统上构建才能在高版本运行**；反过来（在高版本上构建）会让
//! 全部国产发行版都报 `GLIBC_2.xx not found`。故 x86_64 / aarch64 一律压到 2.17。
//! riscv64 与 loongarch64 因 glibc 从 2.27 / 2.36 才上游支持对应架构，属硬约束。
//!
//! # zig 的位置
//!
//! 优先读环境变量 `NETBOX_ZIG`，否则回退到本机固定路径。

use std::fs;
use std::path::PathBuf;
use std::process::Command;

/// 未设置 `NETBOX_ZIG` 时的回退路径（本机构建环境）。
const ZIG_FALLBACK: &str = r"C:\Users\liaozip\tools\zig\zig-x86_64-windows-0.14.1\zig.exe";

/// 目标参数前缀（由 cargo rustflags 注入，或在响应文件内出现）。
const TARGET_FLAG: &str = "--nb-zig-target=";

/// 需要丢弃的链接参数（**argv 与响应文件共用同一判据**）。
///
/// * `--fix-cortex-a53-843419` 及其 `-Wl,` 前缀形态、`--fix-cortex-a53-835769`
///   —— rustc 对 `aarch64-unknown-linux-gnu` 固定追加的 Cortex-A53 / A57 勘误
///   缓解项（源出 GCC/binutils 生态）。zig 用的 LLD **不实现**它，会直接报
///   `unsupported linker arg` 中断链接。它只是硬件勘误的缓解手段，并非功能必需。
/// * `-Wl,-O1` —— rustc 固定追加的旧式优化开关；LLD 会向 stderr 打印
///   `ignoring deprecated linker optimization setting '1'`，被 rustc 转成项目
///   编译警告（`#[warn(linker_messages)]`），会污染零警告验收。
const DROPPED_ARGS: &[&str] = &[
    "--fix-cortex-a53-843419",
    "-Wl,--fix-cortex-a53-843419",
    "-Wl,--fix-cortex-a53-835769",
    "-Wl,-O1",
];

/// 该参数是否应被丢弃。
///
/// 刻意让 argv 与响应文件**共用这一份判据**：rustc 把某个参数放进哪个通道
/// 并不跨平台一致（Windows 上几乎全进响应文件），两边各维护一份黑白名单属于
/// 极易出错的不对称设计 —— 漏掉一边就会让「零警告」验收在另一个平台上突然破功。
fn should_drop(arg: &str) -> bool {
    DROPPED_ARGS.iter().any(|u| arg == *u)
}

fn main() {
    let zig = std::env::var("NETBOX_ZIG").unwrap_or_else(|_| ZIG_FALLBACK.to_string());

    let mut target: Option<String> = None;
    let mut forwarded: Vec<String> = Vec::new();

    for arg in std::env::args().skip(1) {
        // 1. 抽出并消费目标参数（不能透传给 zig cc）
        if let Some(t) = arg.strip_prefix(TARGET_FLAG) {
            target = Some(t.to_string());
            continue;
        }
        // 2. 丢弃 LLD 不支持的参数
        if should_drop(&arg) {
            continue;
        }
        // 3. 响应文件：读出内容过滤后再交给 zig（参数绝大多数都在里面）
        if let Some(path) = arg.strip_prefix('@') {
            match filter_response_file(path, &mut target) {
                Some(new_path) => forwarded.push(format!("@{}", new_path.display())),
                // 读不到 / 无需改动就原样透传，绝不因过滤失败而中断链接。
                None => forwarded.push(arg),
            }
            continue;
        }
        forwarded.push(arg);
    }

    // 4. 兜底顺序：argv/响应文件 → 环境变量 → 自身文件名 → 默认值
    //
    // 自身文件名通道（`zigcc-aarch64-linux-gnu.2.17.exe`）便于在同一目录放多个
    // 拷贝而不必改环境变量；要求名字里含 "linux"，避免误把 `zigcc.exe` 的本机
    // 名字当成目标。
    let target = target
        .or_else(|| std::env::var("NETBOX_ZIG_TARGET").ok().filter(|t| !t.trim().is_empty()))
        .or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|p| p.file_stem().map(|s| s.to_string_lossy().to_string()))
                .and_then(|stem| stem.strip_prefix("zigcc-").map(str::to_string))
                .filter(|s| s.contains("linux"))
        })
        .unwrap_or_else(|| "x86_64-linux-gnu.2.17".to_string());

    // 回显一次完整命令：交叉链接出错时 rustc 只会报 linker 路径，
    // 看不出真正传入的参数，调试时极难定位。
    if std::env::var_os("NETBOX_ZIG_VERBOSE").is_some() {
        eprintln!("[zigcc] zig cc -target {target} {}", forwarded.join(" "));
    }

    let status = Command::new(&zig)
        .arg("cc")
        .arg("-target")
        .arg(&target)
        .args(&forwarded)
        .status();

    match status {
        Ok(s) => std::process::exit(s.code().unwrap_or(1)),
        Err(e) => {
            eprintln!("[zigcc] 无法启动 zig（{zig}）：{e}");
            eprintln!("[zigcc] 请设置环境变量 NETBOX_ZIG 指向 zig 可执行文件。");
            std::process::exit(1);
        }
    }
}

/// 过滤 rustc 生成的 `@linker-arguments` 响应文件。
///
/// 命中 `--nb-zig-target=` 时顺带把目标提取到 `target`（这样 `-C link-arg`
/// 通道也能正常工作）；命中 `DROPPED_ARGS` 时直接丢弃该行。
///
/// 返回重写后的新文件路径；**若无需改动或任何一步失败，返回 `None`**，
/// 调用方应原样透传原文件 —— 过滤是尽力而为，绝不能因为它而中断链接。
fn filter_response_file(path: &str, target: &mut Option<String>) -> Option<PathBuf> {
    let content = fs::read_to_string(path).ok()?;

    let mut changed = false;
    let mut out = String::with_capacity(content.len());

    for line in content.lines() {
        // 参数可能被引号包裹（含空格时），比较时取去引号后的形态。
        let bare = line.trim().trim_matches('"');

        if let Some(t) = bare.strip_prefix(TARGET_FLAG) {
            *target = Some(t.to_string());
            changed = true;
            continue;
        }
        if should_drop(bare) {
            changed = true;
            continue;
        }

        out.push_str(line);
        out.push('\n');
    }

    if !changed {
        return None;
    }

    // 写到临时目录而非原地覆盖：cargo 的中间产物不应被我们改动，
    // 同一 linker 进程只处理一次，文件名带 PID 足以避免冲突。
    let dest = std::env::temp_dir().join(format!("netbox-zigcc-{}.args", std::process::id()));
    fs::write(&dest, out).ok()?;
    Some(dest)
}
