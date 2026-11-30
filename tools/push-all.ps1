<#
.SYNOPSIS
    NetBox 双推脚本 —— 一次把 main 推到 GitHub 与 Gitee。

.DESCRIPTION
    本项目约定：每次更新**必须双推**（GitHub 为源、Gitee 为国内镜像）。
    写成脚本而不是记两条命令，是为了避免"只推了一边"这种漏推 —— 它不会报错，
    只会让两边慢慢分叉，等发现时已经难以对齐。

    脚本行为：
      1. 检查工作区是否干净（有未提交改动则拒绝，避免推出半成品）；
      2. 依次推送 origin（GitHub）与 gitee；
      3. 任一侧失败即停止并明确报出是哪一侧 —— 不做"尽力而为"式的静默跳过。

.PARAMETER Message
    可选。仅用于在输出里标注本次推送的意图，不影响 git 行为。

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File tools/push-all.ps1

.NOTES
    前置条件：
      - GitHub：本机 git 凭据可用（已验证）。
      - Gitee ：走 HTTPS + 私人令牌，令牌已用 `git credential approve` 存入
                Windows 凭据管理器，`git push` 会自动取用，**不需要 SSH 公钥**。
                若换机器，需重新执行一次（令牌可从 ~/.workbuddy/mcp.json 读取，
                但**不要**把它写进 URL 或命令行 —— 那会留在 shell 历史与进程列表里）。
#>
param(
    [string]$Message = ""
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)

$repo = Split-Path -Parent $PSScriptRoot
Push-Location $repo
try {
    Write-Host "== NetBox 双推 ==" -ForegroundColor Cyan
    if ($Message) { Write-Host "  说明：$Message" }

    # ① 工作区必须干净
    $dirty = @(& git status --porcelain)
    if ($dirty.Count -gt 0) {
        Write-Host "✗ 工作区有未提交改动，已中止（先 commit 再双推）：" -ForegroundColor Red
        $dirty | Select-Object -First 10 | ForEach-Object { Write-Host "    $_" }
        exit 1
    }

    # ② 确认两个远端都在
    $remotes = @(& git remote)
    foreach ($r in @('origin', 'gitee')) {
        if ($remotes -notcontains $r) {
            Write-Host "✗ 缺少远端 '$r'，已中止。" -ForegroundColor Red
            Write-Host "  Gitee 可这样添加：git remote add gitee git@gitee.com:liaozip/sunlin-netbox.git"
            exit 1
        }
    }

    $branch = (& git rev-parse --abbrev-ref HEAD).Trim()
    Write-Host "  分支：$branch"

    # ③ 依次推送，任一失败即停
    $plan = @(
        @{ Name = 'GitHub'; Remote = 'origin' },
        @{ Name = 'Gitee '; Remote = 'gitee'  }
    )
    foreach ($p in $plan) {
        Write-Host ("→ 推送到 {0} ({1}) ..." -f $p.Name, $p.Remote) -NoNewline
        $sw = [Diagnostics.Stopwatch]::StartNew()
        # ⚠ 这里**不要**用 `2>&1 | Out-String` 捕获输出：git 把进度写 stderr，
        # 而本脚本 `$ErrorActionPreference = 'Stop'`，一旦捕获就会把正常进度
        # 当成 NativeCommandError 抛出，让成功的推送被误判为失败（已踩过一次）。
        # 直接让 git 自己打印，只用退出码判断即可。
        & git -c http.lowSpeedLimit=1000 -c http.lowSpeedTime=600 push $p.Remote $branch
        $code = $LASTEXITCODE
        $sw.Stop()
        if ($code -eq 0) {
            Write-Host (" 完成 ({0}ms)" -f [int]$sw.Elapsed.TotalMilliseconds) -ForegroundColor Green
        } else {
            Write-Host " 失败（退出码 $code）" -ForegroundColor Red
            Write-Host "✗ 已在 $($p.Name) 侧停止；另一侧**未推送**，两边现在不一致，请修复后重跑本脚本。" -ForegroundColor Red
            exit $code
        }
    }

    Write-Host "✓ 双推完成：GitHub 与 Gitee 已同步" -ForegroundColor Green
}
finally {
    Pop-Location
}
