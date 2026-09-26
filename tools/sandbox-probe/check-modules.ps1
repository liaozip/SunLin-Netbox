# 通道洁净度探针 —— 由 WMI（WmiPrvSE.exe）启动，用于判断该进程是否仍带沙箱注入。
#
# 判据有二：
#   1) 自身加载的非系统模块里是否出现 tsbx.dll（沙箱注入标记）
#   2) 在该进程里跑 repro.exe（内部做「带管道 spawn 子进程」）是否仍返回 231

$out = @()
$out += "PID=$PID"
$out += "=== non-standard modules ==="
$out += (Get-Process -Id $PID -ErrorAction SilentlyContinue |
    Select-Object -ExpandProperty Modules |
    Where-Object { $_.FileName -notlike "C:\Windows\*" } |
    ForEach-Object { $_.FileName })

$out += "=== child-process pipe probe ==="
$d = "F:\WorkBuddy\Netbox\tools\sandbox-probe"
if (Test-Path "$d\repro-out.txt") { Remove-Item "$d\repro-out.txt" -Force }
Push-Location $d
& "$d\repro.exe" 2>&1 | Out-Null
Pop-Location
if (Test-Path "$d\repro-out.txt") {
    $out += (Get-Content "$d\repro-out.txt" -Encoding UTF8)
} else {
    $out += "repro-out.txt MISSING"
}

$out | Set-Content -LiteralPath "F:\WorkBuddy\Netbox\.probe2.txt" -Encoding UTF8
