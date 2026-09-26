<#
.SYNOPSIS
    NetBox · Linux（glibc 动态）交叉构建脚本 —— 面向国产操作系统。

.DESCRIPTION
    在 Windows 上产出可在银河麒麟 / 统信 UOS / deepin / OpenAnolis 等发行版
    直接运行的 Linux 二进制。本脚本解决两个必须成对出现的约束：

    1) 必须**动态链接 glibc**，不能 musl 静态。
       musl 静态链接不提供动态加载器，dlopen() 是恒失败的桩；而 X11 / Wayland /
       OpenGL 在本项目依赖栈里全靠运行时 dlopen（x11-dl、wayland-sys、glutin），
       于是 winit 创建事件循环时必然失败，GUI 永远起不来。

    2) 必须**在低 glibc 版本上链接**。
       glibc 向后兼容、不向前兼容：在 glibc 2.39 的机器上构建，产物会要求 2.39，
       拿到麒麟 V10（2.28）上直接报 `version `GLIBC_2.34' not found`。
       因此借 zig 自带的各版本 glibc stub 作为链接器，把下限压到目标系统之下。

.PARAMETER Arch
    要构建的架构，可多选。默认全部：
      x64         x86_64  —— 麒麟 V10 / UOS / deepin 的 x86 版，以及**海光 C86**
                             （海光基于 AMD Zen 授权，指令集兼容 x86_64，无需单独目标）
      arm64       aarch64 —— 飞腾 / 鲲鹏
      loongarch64 loongarch64 —— 龙芯 3A5000 / 3A6000
      riscv64     riscv64gc —— 平头哥曳影 1520 等

.PARAMETER SkipVerify
    跳过产物核验（不推荐）。

.EXAMPLE
    pwsh -File tools/build-linux-gnu.ps1
    pwsh -File tools/build-linux-gnu.ps1 -Arch x64,arm64

.NOTES
    glibc 下限的来源（zig 0.14.1 的 glibc stub 覆盖范围所限，非主观选择）：
      x86_64 / aarch64  ->  2.17   （CentOS 7 即 2.17，全覆盖国产发行版）
      riscv64           ->  2.27   （glibc 首个支持 RISC-V 的版本就是 2.27）
      loongarch64       ->  2.36   （glibc 首个支持 LoongArch 的版本就是 2.36）
    后两者是**硬约束**：glibc 在更早版本里根本没有对应架构的移植，无法再往下压。
    好消息是龙芯 3A5000 出厂的 UOS / 麒麟均已是 glibc 2.36+，不受影响。
#>
[CmdletBinding()]
param(
    [ValidateSet("x64", "arm64", "loongarch64", "riscv64")]
    [string[]]$Arch = @("x64", "arm64", "loongarch64", "riscv64"),

    [switch]$SkipVerify
)

$ErrorActionPreference = "Stop"

# 外部程序（python 核验器）的中文输出经 PowerShell 管道会被按系统 ANSI 代码页
# 解码而变成乱码；这里强制 UTF-8 进出，保证核验报告可直接阅读。
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch { }
try { $OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch { }

# ── 路径 ────────────────────────────────────────────────────────────────────
$Repo     = Split-Path -Parent $PSScriptRoot
$Dist     = Join-Path $Repo "dist"
$Zigcc    = Join-Path $Repo "tools\zigcc\bin\zigcc.exe"
$Verifier = Join-Path $Repo "tools\verify_elf_glibc.py"

$Zig = $env:NETBOX_ZIG
if (-not $Zig) { $Zig = "C:\Users\liaozip\tools\zig\zig-x86_64-windows-0.14.1\zig.exe" }

$Cargo = if ($env:CARGO_HOME) { Join-Path $env:CARGO_HOME "bin\cargo.exe" } else { "cargo" }
if (-not (Test-Path $Cargo)) { $Cargo = "cargo" }

$Python = "C:\Users\liaozip\.workbuddy\binaries\python\versions\3.13.12\python.exe"
if (-not (Test-Path $Python)) { $Python = "python" }

# ── 架构表 ──────────────────────────────────────────────────────────────────
# ZigTarget 里的 ".2.17" 等即 zig 的 glibc 版本后缀，它决定产物写出的 GLIBC_x.y 需求上限。
$Map = [ordered]@{
    "x64"         = [ordered]@{ Triple = "x86_64-unknown-linux-gnu";      ZigTarget = "x86_64-linux-gnu.2.17";      Glibc = "2.17"; Out = "netbox-linux-x64-glibc" }
    "arm64"       = [ordered]@{ Triple = "aarch64-unknown-linux-gnu";     ZigTarget = "aarch64-linux-gnu.2.17";     Glibc = "2.17"; Out = "netbox-linux-arm64-glibc" }
    "loongarch64" = [ordered]@{ Triple = "loongarch64-unknown-linux-gnu"; ZigTarget = "loongarch64-linux-gnu.2.36"; Glibc = "2.36"; Out = "netbox-linux-loongarch64-glibc" }
    "riscv64"     = [ordered]@{ Triple = "riscv64gc-unknown-linux-gnu";   ZigTarget = "riscv64-linux-gnu.2.27";     Glibc = "2.27"; Out = "netbox-linux-riscv64-glibc" }
}

# ── zigcc 链接器包装器：缺失则就地编译 ──────────────────────────────────────
# 包装器是一段独立 Rust 源码（tools/zigcc/linker.rs），**编译产物不入库**：
# 它存在的原因有两个（详见该文件头部注释）——
#   ① 去掉 rustc 塞进响应文件的 `-Wl,-O1` 与 aarch64 专用开关（本机 clang 不认）；
#   ② 从响应文件里抽出 `--nb-zig-target=` 并翻译成 `--target=`。
# 换一台机器重建即可得到等价产物，因此无需在仓库里携带二进制。
$Rustc = if ($env:CARGO_HOME) { Join-Path $env:CARGO_HOME "bin\rustc.exe" } else { "rustc" }
if (-not (Test-Path $Rustc)) { $Rustc = "rustc" }

if (-not (Test-Path $Zigcc)) {
    New-Item -ItemType Directory -Path (Split-Path -Parent $Zigcc) -Force | Out-Null
    Write-Host ""
    Write-Host "链接器包装器 zigcc 不存在，正在就地编译 …" -ForegroundColor Yellow
    & $Rustc -O --edition 2021 -C panic=abort -C strip=symbols -o $Zigcc (Join-Path $Repo "tools\zigcc\linker.rs")
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $Zigcc)) {
        Write-Host "  [失败] zigcc 编译失败（rustc 退出码 $LASTEXITCODE）" -ForegroundColor Red
        exit 1
    }
    Write-Host ("  已生成 {0}  ({1:N0} B)" -f $Zigcc, (Get-Item $Zigcc).Length) -ForegroundColor Green
}

# ── 前置检查 ────────────────────────────────────────────────────────────────
$fail = @()
if (-not (Test-Path $Zig))     { $fail += "zig 未找到：$Zig`n      请安装 zig 0.14.x 并设置环境变量 NETBOX_ZIG" }
if (-not (Test-Path $Cargo))   { $fail += "cargo 未找到：$Cargo" }
if ($fail.Count) {
    Write-Host ""
    Write-Host "前置条件不满足：" -ForegroundColor Red
    $fail | ForEach-Object { Write-Host "  * $_" -ForegroundColor Yellow }
    exit 1
}

if (-not (Test-Path $Dist)) { New-Item -ItemType Directory -Path $Dist -Force | Out-Null }
$TargetRoot = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $Repo "target" }

Write-Host ""
Write-Host "NetBox · Linux glibc 动态构建" -ForegroundColor Cyan
Write-Host "  zig          : $Zig"
Write-Host "  链接器       : $Zigcc"
Write-Host "  cargo        : $Cargo"
Write-Host "  输出目录     : $Dist"
Write-Host "  架构         : $($Arch -join ', ')"
Write-Host ""

$results = @()

foreach ($a in $Arch) {
    $m      = $Map[$a]
    $triple = $m.Triple
    $upper  = $triple.ToUpper().Replace("-", "_")

    Write-Host "── [$a] $triple ─────────────────────────────" -ForegroundColor Cyan

    # 链接器与目标注入：随架构成对设置，避免跨架构环境变量污染。
    #
    # 目标用 `-C link-arg=--nb-zig-target=` 注入，而不是环境变量 NETBOX_ZIG_TARGET。
    # 二者 zigcc 都支持，但 link-arg 会随 rustflag 绑定到具体 target，语义更显式。
    # 注意：rustc 会把 link-arg 写进 `@linker-arguments` **响应文件**而非命令行，
    # zigcc 内部会解析该文件把它抽走（详见 tools/zigcc/linker.rs）。
    Set-Item -Path "Env:CARGO_TARGET_${upper}_LINKER"    -Value $Zigcc
    Set-Item -Path "Env:CARGO_TARGET_${upper}_RUSTFLAGS" -Value "-C link-arg=--nb-zig-target=$($m.ZigTarget)"
    Set-Item -Path "Env:NETBOX_ZIG" -Value $Zig

    $t0 = Get-Date
    & $Cargo build --release --target $triple
    $code = $LASTEXITCODE
    $secs = [int]((Get-Date) - $t0).TotalSeconds

    Remove-Item -Path "Env:CARGO_TARGET_${upper}_LINKER"    -ErrorAction SilentlyContinue
    Remove-Item -Path "Env:CARGO_TARGET_${upper}_RUSTFLAGS" -ErrorAction SilentlyContinue

    if ($code -ne 0) {
        Write-Host "  [失败] cargo 退出码 $code（耗时 ${secs}s）" -ForegroundColor Red
        $results += [pscustomobject]@{ Arch = $a; Ok = $false; Note = "cargo exit $code"; Size = 0 }
        continue
    }

    $built = Join-Path $TargetRoot "$triple\release\netbox"
    if (-not (Test-Path $built)) {
        Write-Host "  [失败] 未找到产物：$built" -ForegroundColor Red
        $results += [pscustomobject]@{ Arch = $a; Ok = $false; Note = "产物缺失"; Size = 0 }
        continue
    }

    $dest = Join-Path $Dist $m.Out
    Copy-Item -Path $built -Destination $dest -Force
    $size = (Get-Item $dest).Length
    Write-Host ("  产物 {0}  {1:N0} B  耗时 {2}s" -f $m.Out, $size, $secs) -ForegroundColor Green

    $results += [pscustomobject]@{ Arch = $a; Ok = $true; Note = $dest; Size = $size }
}

Write-Host ""
Write-Host "── glibc 版本核验 ────────────────────────────" -ForegroundColor Cyan

if ($SkipVerify) {
    Write-Host "  已按要求跳过。" -ForegroundColor Yellow
} else {
    foreach ($r in $results) {
        if (-not $r.Ok) { continue }
        $m = $Map[$r.Arch]
        & $Python $Verifier --max $m.Glibc $r.Note
    }
}

Write-Host ""
Write-Host "── 汇总 ──────────────────────────────────────" -ForegroundColor Cyan
foreach ($r in $results) {
    $tag = if ($r.Ok) { "OK  " } else { "FAIL" }
    $col = if ($r.Ok) { "Green" } else { "Red" }
    Write-Host ("  [{0}] {1,-12} {2}" -f $tag, $r.Arch, $r.Note) -ForegroundColor $col
}
Write-Host ""
Write-Host "提示：产物为 glibc 动态链接，目标机需具备对应架构的 glibc 与图形运行库。" -ForegroundColor DarkGray
Write-Host "      若图形界面起不来，请在目标机执行 ./netbox --self-check 回传报告。" -ForegroundColor DarkGray
Write-Host ""

if ($results | Where-Object { -not $_.Ok }) { exit 1 }
exit 0
