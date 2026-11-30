# 燊霖数智网络工具箱（NetBox）

> **单执行文件 · 零运行时依赖 · 纯自绘科技感 GUI · IPv4 / IPv6 双栈**
> 佛山市燊霖数智科技有限公司 · MIT License
> Rust 1.85+ / egui + eframe 0.36.2（glow / OpenGL 后端）

**九项网络运维能力装进一个绿色可执行文件**：存活探测、路由跟踪、时延监测、
MAC 与厂商发现、端口扫描、共享发现、服务发现、子网计算、Telnet / SSH 远程会话。
不打包 WebView、不依赖 OpenSSL、不需要安装运行库 —— 拷贝过去双击就能跑。

![总览仪表盘](docs/screenshots/01-dashboard.png)

---

## 一、九项功能视图

| 视图 | 能力 | 实现要点 | 提权 |
|---|---|---|---|
| **总览** | 全局态势：存活主机 / MAC 命中 / 开放端口 / 共享 / 服务指纹 / 资产台账 六块聚合，外加网络态势雷达、时延曲线、端口分布、厂商 TOP | 全部由 `egui::Painter` 直接绘制，零图表库依赖 | 否 |
| **Ping**（含**路由跟踪**子视图） | ICMP / **ICMPv6** 存活探测、多采样取最优 RTT、TTL、可选 PTR 反解；同一底座上提供**逐跳路由跟踪** | 原始 ICMP 套接字 + 载荷魔数校验（区分本进程回包）；ICMP 全灭时自动 **TCP 握手兜底**。v6 走 `Icmp6SendEcho2`（Windows）/ `AF_INET6 + IPPROTO_ICMPV6`（Unix，校验和含伪首部），`SourceAddress` 由 `connect()` 探测本机源地址获得 | ICMP 需管理员 / root |
| ↳ **路由跟踪** | 逐跳 TTL 探测、三态标注（中继 / 到达 / 超时）、时延条形图、中间跳 PTR 反解 | 自研 ICMP 逐跳：Windows `IcmpSendEcho` + `IP_OPTION_INFORMATION.ttl`，Unix DGRAM/RAW 套接字 + `IP_TTL` / `IPV6_UNICAST_HOPS`；**判定本机逐跳不可用时自动回落系统 `tracert` / `traceroute`**，并在日志中明示数据来源，绝不让人误以为那张表一定来自自研实现 | 同 Ping |
| **长 Ping 监测** | 单 / 多目标**连续时延采样**，时延**折线图**、丢包率、抖动、连续丢包 | 每目标一条独立守护线程，按周期采样并经 `mpsc` 单向上报；界面自绘多目标叠加折线（右侧对齐时间窗、丢包以红色基线刻度表示、跨断点不连假线） | 同 Ping（TCP 兜底可关闭提权要求） |
| **MAC 发现** | 主机 ↔ MAC ↔ 网卡厂商（OUI）映射 | 先免提权发探测把系统邻居表"喂"起来，再一次性读表：**ARP** 走 Windows `GetIpNetTable` / Linux `/proc/net/arp`（回退 `ip neigh`）/ macOS `arp -an`；**IPv6 无 ARP，改读 NDP 邻居表** —— Windows `netsh interface ipv6 show neighbors` / Linux `ip -6 neigh` / macOS `ndp -an` | 否 |
| **端口扫描** | TCP 全连接扫描，6 档预设（常用 24 / Top 100 / 1–1024 / 1–10000 / 全端口 / 自定义） | 高并发（默认 128 路）+ 短超时（默认 600 ms）；仅入库「开放 / 过滤」，关闭端口不占内存 | 否 |
| **共享发现** | NetBIOS 名称、SMB 方言与安全基线、共享目录枚举 | 三层递进：NBSTAT(UDP 137) → SMB2 NEGOTIATE(TCP 445，回退 139) → `net view` / `smbclient` | 否 |
| **服务发现** | 端口指纹识别 + 广播式服务自宣告发现 | 协议感知探针（HTTP HEAD / TLS ClientHello / Redis INFO / Memcached stats / RDP X.224 / SNMP GetRequest），未收录端口退化为 banner 抓取；SSDP(UDP 1900) + mDNS(UDP 5353，置 QU 位走单播应答) | 否 |
| **子网计算器** | 掩码 / 通配符、网络号 / 广播、可用范围、地址总数、分类与用途标签、PTR、**二进制分解**、归属判断、**子网划分表** | 纯本地算术，**不发任何报文**。IPv6 地址总数走**十进制大数字符串**（`1u128 << 128` 会溢出）；`/31` 点对点两端均可用、`/32` 单主机 —— 按 RFC 判定，不教条地用「总数 − 2」 | 否 |
| **远程会话** | Telnet / SSH 交互式终端：彩色输出、宽字符对齐、行编辑、历史、滚动回看、整屏导出 | **自研协议栈、零依赖**。Telnet：IAC 协商（只被动回应，避免与老旧设备互相试探）。SSH2：`curve25519-sha256` + `ssh-ed25519` + `aes*-ctr` + `hmac-sha2-*-etm`，密码学原语（SHA-256/512、HMAC、AES-CTR、X25519、Ed25519 验签）全部自研并以官方向量验证；主机密钥走 **TOFU**（首次记录、变更即中止） | 否 |

### 长 Ping 监测要点

- **数量限制**：同时监测目标数默认 **24**，可调范围 **1–128**（`HOST_CEIL` 为硬天花板）。收紧上限时会**立即裁剪**超出目标，绝不出现"设置 8 个却仍在跑 24 条线程"的错位。上限由设置面板的步进器调整，步长自适应（24 以上一次 +8，64 以上一次 +16），从默认值到顶只需 4 次点击。
- **采集与绘制是两件事**：同时**采样**的目标数（≤ 128）与同时**画在图上**的曲线数（`VISIBLE_CAP` = **24**）是两个独立上限。超出绘制上限的目标**照常采样**（统计表与导出不受影响），只是默认不显示曲线；图例区会给出 `绘 N / 共 N` 计数，触顶时转为琥珀色并注明"已达绘制上限"，可在图例逐条点选显示。**定 24 这条线的不是线程数或带宽，而是叠加折线的可读性与逐帧绘制量。**
- **曲线配色按序号取色**：黄金角（137.508°）步进色相 + 明度双档交替，颜色**只依赖序号、不依赖总数** —— 增删目标不会让其余曲线集体变色。原先是「8 色定表 + 取模」，第 9 个目标起就撞色（12 个目标时第 1 与第 9 条完全同色），该缺陷已随本次上限提升一并修掉。
- **样本窗口**：每目标保留最近 **240** 个样本（1 秒周期约 4 分钟），超限丢弃最旧样本 —— 内存**恒定**，不随运行时长增长。
- **参数可调**：采样周期 200–10000 ms、单次超时 100–3000 ms、载荷长度、TCP 兜底开关（**默认关闭**：兜底会把「丢包」变成「高时延」，而丢包本身正是时延监测要观测的信号）。
- **接入方式**：手工输入（支持全部目标语法）、导入左侧扫描目标、或导入本轮 Ping 存活主机。
- **导出**：监测结果可导出 TXT，内含等宽统计表 + **文本波形缩略图**（`▁▂▃▄▅▆▇█` 按时延由低到高，`×` 表示该区间整段无响应）。

---

## 二、网卡厂商（OUI）数据

内置 **IEEE 官方注册库**，无需联网即可离线解析厂商：

| 注册表 | 位宽 | 条目数 |
|---|---|---|
| MA-L | 24 位 | 40,214 |
| MA-M | 28 位 | 6,169 |
| MA-S | 36 位 | 7,197 |
| **合计** | | **53,580**（去重厂商名 30,398 个） |

- **数据来源**（IEEE 标准协会公开发布，可自行复核）：
  `https://standards-oui.ieee.org/oui/oui.csv`（MA-L）、
  `.../oui28/mam.csv`（MA-M）、`.../oui36/oui36.csv`（MA-S）
- **固定长度前缀数组 + 二分查找**，零哈希表、零启动构建开销；厂商名集中存放于去重字符串池，仅以索引引用。
- **MA-S 为 36 位**，其前缀整数超出 `u32` 表示范围，故该表键值使用 `u64` —— 这是本表唯一需要小心的地方。
- 重新生成：`python tools/gen_oui.py`（脚本内含位宽断言，可防止静默截断）。

---

## 三、目标输入语法（IPv4 / IPv6 双栈，可混用）

分隔符：`,` `;` 空格 换行 `|`；`#` 与 `//` 之后的整行内容视为注释。

**IPv4 写法**

```text
192.168.1.10                  单个 IP
192.168.1.10,192.168.1.11     多个 IP
10.0.0.0/24                   CIDR 网段（/30 及以下自动剔除网络号与广播地址）
192.168.1.20-192.168.1.60     完整区间
192.168.1.20-60               末位段区间
192.168.1.*                   通配（等价 1–254）
router.lan                   主机名（DNS 解析）
@hosts.txt                   列表文件（@ 前缀，或直接写已存在的文件路径）
./sub/list.lst                列表文件可嵌套引用（有深度上限与去重保护）
```

**IPv6 写法**

```text
2001:db8::1                   单个 IPv6
2001:db8::1,2001:db8::2       多个 IPv6（逗号 / 空格 / 换行分隔均可）
2001:db8::/120                CIDR 网段（枚举下限 /112，即 65536 个地址）
2001:db8::1-2001:db8::ff      完整区间（同族）
::1                           环回
fe80::1%9                     链路本地 + 作用域（zone id），9 = 接口索引
fe80::1%WLAN                  作用域亦可写接口名
[fe80::1%9]                   方括号写法同样接受
```

> **IPv6 的三条硬规则**（都是为了让"扫不到"变成"看得见的错误"，而不是静默少扫）：
>
> 1. **链路本地地址必须带作用域**。`fe80::/10` 离开具体链路无意义，内核 `sendto()` 会直接返回 `EINVAL`。
>    程序只会**在候选接口唯一时**自动补全（多网卡机器绝不猜 —— 猜错会把包发到错误的链路且不报错）；
>    候选多于一个时写入告警，并列出本机可选作用域，例如
>    `该目标是链路本地 IPv6，必须指定作用域才能发包；请在地址后写 %编号 或 %接口名（可选作用域：9=WLAN、21=astral）`。
> 2. **CIDR 枚举下限 `/112`**。比 `/112` 更宽的前缀（如 `2001:db8::/64` 有 2⁶⁴ 个地址）会被**直接拒绝**并提示改用
>    `2001:db8::/112` 分段，**不会静默截断**——静默截断会让人误以为整个 `/64` 已经扫过了。
> 3. **区间必须同族**。跨族区间（`10.0.0.1-2001:db8::1`）会给出"地址族不一致"的专用告警，
>    而不是笼统地报语法错。

> 主机数有硬上限（设置内可调），超出即截断并在日志中告警；`requested` 仍会统计真实规模。
> 界面上的规模提示会写明地址族构成（如 `共 512 个目标（IPv4 256 · IPv6 256）`）。

---

## 四、TXT 报告导出

- **排版**：等宽可读排版，所有列按**显示宽度**对齐（CJK 字符记 2 列），用记事本 / VSCode 以等宽字体打开即得整齐表格。
- **IP 列宽自适应**：各表「IP 地址」列宽按**实际数据**决定（下限取 IPv4 历史值 16，上限 46）。因此**纯 IPv4 报告逐字节不变**，只有数据里真出现 IPv6 时才放宽 —— 既不截断 v6 地址，也不让老用户的历史报告排版发生变化。
- **编码**：默认前置 **UTF-8 BOM**，确保 Windows 记事本与 Excel 正确识别中文。
- **路径**：`<程序所在目录>/NetBox-Reports/netbox_<模块>_<时间戳>.txt`
  （目录不可写时自动退回系统临时目录；可在设置中指定固定导出目录）
- **范围**：可一键导出**全量报告**，也可只导出当前模块；长 Ping 监测有独立报告模板。
- **版权**：报告页脚自动附带 MIT 许可要求的版权声明。
- 界面提供「导出 TXT」「导出当前模块」「打开导出目录」三个入口。

---

## 五、界面

- 左侧导航分「探测」「工具」两组，顶部操作栏 + 底部状态栏；右侧为可收起的设置抽屉，日志为可收起的底部面板。
- 全部图形（雷达扫描图、时延折线、端口热度矩阵、状态环图、厂商分布柱状、进度条、霓虹按钮）均由 `egui::Painter` **直接绘制**，未引入任何第三方图表库 —— 因此不存在图表库与 egui 版本异源的风险。
- 中文字体在运行期自动探测并注册（CJK 字体族置于首位）。
- 终端渲染按样式**分段合并**绘制（100×30 的网格不会逐格调用），宽字符占两格、UTF-8 跨包补齐、滚动回看均由自研终端模型保证。

### 截图

> 以下截图均由程序自带的 `--screenshot` 模式生成（`ViewportCommand::Screenshot` 从帧缓冲原样回读），
> 与用户实际看到的界面**完全一致**。为保证可复现，生成时**不伪造任何扫描结果** ——
> 表格保持空态，图片只用于展示版式、配色与控件形态。

**总览** — 六块状态聚合 · 网络态势雷达 · 时延曲线 · 端口分布 · 厂商 TOP

![总览](docs/screenshots/01-dashboard.png)

**Ping 存活探测** — 目标表达式、多次采样取最优 RTT、TTL 与 PTR 反解

![Ping 存活探测](docs/screenshots/02-ping.png)

**路由跟踪**（Ping 模块内的子视图）— 逐跳地址、时延条形图、中继/到达/超时三态

![路由跟踪](docs/screenshots/03-trace.png)

**长 Ping 监测** — 多目标连续采样、叠加折线、丢包与抖动统计

![长 Ping 监测](docs/screenshots/04-monitor.png)

**MAC 地址发现** — ARP / NDP 邻居表解析与 OUI 厂商识别

![MAC 地址发现](docs/screenshots/05-mac.png)

**端口扫描** — TCP 全连接、六档预设、并发与超时可调

![端口扫描](docs/screenshots/06-port.png)

**共享发现** — NetBIOS 名称、SMB 方言与安全基线、共享目录

![共享发现](docs/screenshots/07-share.png)

**服务发现** — 协议指纹、版本识别、SSDP / mDNS 广播发现

![服务发现](docs/screenshots/08-service.png)

**子网计算器** — 掩码换算、网段归属、可用范围、二进制分解、子网划分

![子网计算器](docs/screenshots/09-subnet.png)

**远程会话** — Telnet / SSH 交互式终端（内建自研协议栈）

![远程会话](docs/screenshots/10-remote.png)

### 快捷键

| 快捷键 | 作用 |
|---|---|
| `F5` | 开始扫描 / 开始监测 / 连接会话（随当前视图） |
| `Esc` | 中断当前扫描 / 停止监测 |

---

## 六、构建

### 前置

```bash
rustup update            # 需要 Rust 1.85 或更高
```

### Windows 10 / 11（mingw 目标，产出真·单文件绿色版）

```bash
rustup target add x86_64-pc-windows-gnu
cargo build --release --target x86_64-pc-windows-gnu
```

`.cargo/config.toml` 已为该目标开启 `+crt-static`，C 运行库、libgcc、winpthread 全部静态链接，**不依赖任何 DLL**。

### Linux（四架构，一条命令全出）

```powershell
# Windows 侧交叉构建（需 zig 0.14.1，设 NETBOX_ZIG 指向 zig.exe）
pwsh -File tools/build-linux-gnu.ps1                    # x64 + arm64 + loongarch64 + riscv64
pwsh -File tools/build-linux-gnu.ps1 -Arch x64,arm64    # 只出指定架构
pwsh -File tools/build-linux-gnu.ps1 -SkipVerify        # 跳过 glibc 核验（不推荐）
```

> 未安装 `pwsh`（PowerShell 7）的机器用系统自带的 Windows PowerShell 5.1 亦可：
> `powershell -ExecutionPolicy Bypass -File tools\build-linux-gnu.ps1`
> —— 脚本刻意未使用任何 PowerShell 7 专属语法（无 `??` / `?:` / `&&`），两版都能跑。

脚本会自动完成：编译链接器包装器 → 逐架构 `cargo build --release` → 拷入 `dist/` → 用
`tools/verify_elf_glibc.py` 回读 `PT_INTERP` 与全部 `GLIBC_x.y` 需求并断言不超上限。

Linux 原生构建（CI）不需要 zig，也不需要本脚本，直接：

```bash
cargo build --release
```

#### ⚠ 为什么 Linux **必须**动态链接 glibc，不能用 musl 静态

早期版本用 `x86_64-unknown-linux-musl` + `crt-static` 产出「全静态单文件」，看着很美，**实际在任何 Linux 上都起不了 GUI**：

> **musl 在静态链接时不提供动态加载器，`dlopen()` 是一个恒失败的桩。**
> （musl 作者 Rich Felker：*"This is expected to fail with 'dynamic loading not supported'. There is no dynamic loader for static linked programs."*）

而本项目的依赖栈里 **X11 / Wayland / OpenGL 全部靠运行时 `dlopen` 加载**（`x11-dl`、`wayland-sys`、`glutin` 都是 dlopen 派），于是 `winit` 在创建事件循环时直接报
`The wayland library could not be loaded`。**这是架构性死路，改任何参数都绕不过去。**

现在的做法是 `*-unknown-linux-gnu`：启动期校验 `DT_NEEDED` / `DT_VERNEED` 的 `verify_elf_static.py` 已随之废弃。

#### ⚠ 为什么必须**在低 glibc 版本上链接**

glibc 向后兼容、**不向前兼容**：在 glibc 2.39（Ubuntu 24.04）上构建，产物就会要求 2.39，拿到麒麟 V10（2.28）直接报 `version 'GLIBC_2.34' not found`。因此交叉编译时借 **zig 自带的各版本 glibc stub** 作为链接器，把下限压到目标系统之下。

`zig 0.14.1` 可用的最低版本即本项目的选择，其中两个是**硬约束**（glibc 在该版本之前根本没有对应架构的移植，无法再往下压）：

| 目标 | zig 目标三元组 | glibc 下限 | 说明 |
|---|---|---|---|
| `x86_64-unknown-linux-gnu` | `x86_64-linux-gnu.2.17` | **2.17** | CentOS 7 即 2.17，全覆盖国产发行版 |
| `aarch64-unknown-linux-gnu` | `aarch64-linux-gnu.2.17` | **2.17** | 同上 |
| `riscv64gc-unknown-linux-gnu` | `riscv64-linux-gnu.2.27` | **2.27** | glibc 首个支持 RISC-V 的版本就是 2.27 |
| `loongarch64-unknown-linux-gnu` | `loongarch64-linux-gnu.2.36` | **2.36** | glibc 首个支持 LoongArch 的版本就是 2.36 |

> 龙芯 3A5000 出厂的 UOS / 麒麟均已是 glibc 2.36+，不受最后一项影响。

#### 交叉链接是怎么做的（`tools/zigcc/`）

`zig cc -target <triple>` 本身就是一个可用的 C 编译器（自带 glibc 头文件与启动文件），但 rustc 的 `-C linker=` 只接受**单个可执行文件路径**，无法直接传 `zig cc --target=...`。于是仓库里放了一段独立的 Rust 源码 `tools/zigcc/linker.rs`，编译成 `zigcc.exe`（**构建产物不入库，脚本缺失时自动就地编译**）作为链接器外壳。

其中有两个必须处理的 rustc 行为：

1. **响应文件陷阱**：在 Windows 上 rustc 会把**大部分**链接参数写进 `@C:\...\linker-arguments` 响应文件，命令行上只剩 `@linker-arguments` 一个参数。因此 `--nb-zig-target=`（本项目的自定义开关）**只出现在该文件内部** —— 只过滤命令行是不够的，`zigcc` 必须解析响应文件把它抽出来。顺带从中剔除：
   - `-Wl,-O1`（rustc 固定注入，LLD 会向 stderr 抱怨 `ignoring deprecated linker optimization setting '1'`，被 rustc 视为项目警告）；
   - `--fix-cortex-a53-843419`（aarch64 场景下 rustc 会注入，本机 clang 不识别，报 `Unknown Clang option`）。
   - 任何解析失败都**原样透传**：参数过滤器绝不能把链接搞坏。
2. **目标解析顺序**：响应文件 / 命令行 → `NETBOX_ZIG_TARGET` 环境变量 → `zigcc-<target>.exe` 文件名 → 默认 `x86_64-linux-gnu.2.17`。

### macOS（**必须**在 macOS 上构建）

```bash
cargo build --release                                  # 当前架构
cargo build --release --target aarch64-apple-darwin    # Apple Silicon
cargo build --release --target x86_64-apple-darwin     # Intel
```

> macOS **无法**在其他平台上交叉编译：链接需要 Apple 的系统库与 SDK，而
> `xcrun --sdk macosx --show-sdk-path` 在非 Apple 系统上不存在。请使用 macOS 机器
> 或仓库内 `.github/workflows/build.yml` 提供的 CI（会在 macos runner 上产出两个架构）。

### 产物位置

默认在 `target/<target>/release/netbox(.exe)`；若设置了 `CARGO_TARGET_DIR`，则以该目录为准。`tools/build-linux-gnu.ps1` 会把 Linux 产物统一拷到 `dist/`。

本机实测体积：

| 产物 | 体积 |
|---|---|
| Windows x64 | 8.5 MB |
| Linux x64 (glibc) | 11.2 MB |
| Linux arm64 (glibc) | 9.9 MB |
| Linux loongarch64 (glibc) | 10.8 MB |
| Linux riscv64 (glibc) | 10.0 MB |

`[profile.release]` 已启用 `lto = "thin"`、`codegen-units = 1`、`strip = true`；`panic` 刻意保持 `unwind` —— 扫描不可信网络数据依赖 `catch_unwind` 做单点故障隔离。

### 测试

```bash
cargo test --release --target x86_64-pc-windows-gnu   # 或对应平台
```

覆盖导出排版契约、长 Ping 序列统计与上限裁剪、目标语法解析、IPv4/IPv6 地址模型、**叠加曲线配色可分性**（颜色数 vs 目标规模）、波形降采样等纯逻辑用例。

### 启动自检

GUI 起不来时不要靠猜，先要一份环境报告：

```bash
./netbox --self-check      # 等价于 --doctor
```

输出（同时落盘到程序同目录 `netbox-selfcheck.txt`）包含发行版识别、glibc 版本、`DISPLAY` / `WAYLAND_DISPLAY`、
**网络能力（IPv4 / IPv6 出口与链路本地作用域）**、图形库探测结果与字体检索情况。最小化安装的系统通常只缺 Mesa 与窗口系统客户端库：

```bash
sudo apt install libgl1 libglx-mesa0 libegl1 libx11-6 libxext6 libxkbcommon0 libwayland-client0
```

---

## 七、国产操作系统与 CPU 适配矩阵

| 目标平台 | CPU 架构 | Rust 目标 | glibc 下限 | 产物 | 状态 |
|---|---|---|---|---|---|
| 银河麒麟 V10（x86） | Intel / AMD | `x86_64-unknown-linux-gnu` | 2.17 | `netbox-linux-x64-glibc` | 已产出，待真机验证 |
| 统信 UOS 20（x86） | Intel / AMD | 同上 | 2.17 | 同上 | 已产出，待真机验证 |
| deepin 20/23（x86） | Intel / AMD | 同上 | 2.17 | 同上 | 已产出，待真机验证 |
| **海光 C86** | x86_64 兼容 | 同上 | 2.17 | 同上 | 已产出，待真机验证 |
| 银河麒麟 / UOS（ARM） | 飞腾 / 鲲鹏 | `aarch64-unknown-linux-gnu` | 2.17 | `netbox-linux-arm64-glibc` | 已产出，待真机验证 |
| 龙芯 3A5000 / 3A6000 | LoongArch | `loongarch64-unknown-linux-gnu` | 2.36 | `netbox-linux-loongarch64-glibc` | 已产出，待真机验证 |
| 平头哥曳影 1520 等 | RISC-V 64 | `riscv64gc-unknown-linux-gnu` | 2.27 | `netbox-linux-riscv64-glibc` | 已产出，待真机验证 |

**关于海光 C86**：海光基于 AMD Zen 微架构授权，指令集**兼容 x86_64**，因此无需新增目标，直接用 `x86_64` 产物即可。

**未覆盖的国产架构**：

| 架构 | 代表 CPU | 原因 |
|---|---|---|
| 申威 SW64 | 申威 1621 / 3232 | Rust **完全没有**此后端（`rustc --print target-list` 中不存在），无法构建 |
| MIPS64EL | 龙芯 3A3000 / 3B3000（旧款） | 属 Tier 3，rustup 无预编译 std，需自行用 `-Z build-std` 构建（需 nightly） |

**真机验收步骤**：

```bash
chmod +x ./netbox-linux-<arch>-glibc
./netbox-linux-x64-glibc --self-check      # 先看环境报告
./netbox-linux-x64-glibc                   # 再起界面
```

若报 `version 'GLIBC_2.xx' not found`，说明目标机 glibc 低于上表下限 —— 请回传 `ldd --version` 的输出。

---

## 八、目录结构

```text
src/
  main.rs            程序入口：CLI（--self-check / --help / --version）、窗口参数、启动失败兜底
  core/              纯逻辑层（不含任何 GUI 依赖）
    addr.rs            轴心地址类型 NetAddr（IPv4 / IPv6 + 作用域），全流水线唯一地址载体
    types.rs           共享数据模型：结果类型、配置、统计、版权常量
    target.rs          双栈目标解析引擎（见第三节语法）
    scheduler.rs       并发调度：阶段流水线、事件通道、进度、取消
    monitor.rs         长 Ping 模型：时延序列、统计、上限管理
    export.rs          TXT 报告渲染与写盘（扫描 / 监测两套模板，IP 列宽自适应）
    timefmt.rs         本地时间与时间戳格式化（零依赖，直调平台 API）
  sys/
    mod.rs             平台适配：本机信息、**IPv6 接口索引与作用域**、权限探测、字体定位、外部命令安全调用
  scan/              探测实现
    ping.rs / arp.rs / port.rs / service.rs / share.rs   双栈（IPv4 + IPv6）探测
    latency.rs         长 Ping 采样引擎（每目标一条守护线程）
    oui.rs             OUI 查询（三级二分查找 + 厂商名池）
    oui_data.rs        自动生成的 IEEE 注册库静态表（1.8 MB）
  gui/               界面层
    theme.rs           设计系统：配色、字体注入、全局 Visuals
    draw.rs            图形原语：雷达、时延折线、热度矩阵、环图…
    brand.rs           品牌资源：Logo 解码与尺寸规整
    widgets.rs         自绘控件：霓虹按钮、开关、标签、进度条、表格骨架
    views.rs           各功能视图 + 长 Ping 监测视图 + 日志面板 + 设置面板
    app.rs             应用状态机（唯一消费事件通道，界面永不阻塞）
vendor/              补丁化的第三方源码（原因见 Cargo.toml 的 [patch.crates-io]）
  rustix/              rustix 1.1.5   —— 去掉构建探测里的 stdin 管道
  rustix-038/          rustix 0.38.44 —— 同上
tools/
  gen_oui.py          OUI 表生成器（含位宽断言）
  make_logo.py        Logo 尺寸规整脚本
  verify_pe_icon.py   PE 图标 / 版本资源回读核验（pefile，逐帧 sha256 比对）
  verify_elf_glibc.py ELF 最高 GLIBC 需求核验（纯 Python，不依赖 readelf）
  build-linux-gnu.ps1 Linux 四架构交叉构建 + glibc 自动核验
  zigcc/
    linker.rs         zig 链接器包装器源码（bin/zigcc.exe 不入库，构建时自动编译）
  sandbox-probe/
    repro.rs          子进程管道能力探针（诊断受管控宿主上的构建失败）
build.rs             仅 Windows 生效：嵌入图标与 VERSIONINFO
.github/workflows/
  build.yml          Windows + Linux 四架构 + macOS 双架构 构建、核验与 tag 发布
```

**2026-09 新增模块**（子网计算器 / 路由跟踪 / Telnet / SSH）：

```text
src/core/crypto/     自研密码学原语（零第三方依赖，官方向量验证）
  sha2.rs            SHA-256 / SHA-512（FIPS 180-4）
  hmac.rs            HMAC-SHA256 / HMAC-SHA512 + 常数时间比较
  aes.rs             AES-128/192/256 与 CTR 流模式（FIPS-197 / NIST SP800-38A）
  x25519.rs          Curve25519 素域算术 + Montgomery 阶梯（RFC 7748）
  ed25519.rs         Ed25519 验签（RFC 8032）
src/core/ssh/        自研 SSH2 协议栈
  wire.rs            SSH 二进制类型编解码（RFC 4251）
  transport.rs       版本协商 / KEXINIT / curve25519-sha256 / 记录层（ETM）
  auth.rs            password 与 keyboard-interactive 认证
  client.rs          会话线程：握手 → 认证 → 通道 → 数据泵
  known_hosts.rs     主机密钥 TOFU 指纹记录
  rand.rs            系统熵源（/dev/urandom、Windows BCryptGenRandom）
src/core/term.rs     终端模型（VT100/ANSI 子集、宽字符、行编辑、滚动窗口）
src/core/session.rs  Telnet / SSH 共用的事件与输入类型
src/core/remote.rs   远程会话状态机
src/scan/telnet.rs   Telnet 会话引擎（IAC 选项协商）
src/scan/ttl.rs      TTL 逐跳探测原语（Windows 与 Unix 双实现）
src/scan/trace.rs    路由跟踪引擎（ICMP 优先，系统命令兜底）
src/gui/shot.rs      `--screenshot` 文档截图模式
tools/ssh-fixture-server.js  本机 SSH 夹具服务端（离线回归握手，不依赖外网）
tools/shot-to-png.js         BMP → PNG 转换（README 配图流水线）
```

**分层约定**：`core` 与 `scan` 不含任何 GUI 依赖；扫描线程只向 `mpsc` 通道单向写事件，界面层在每帧统一 `drain()` 消费，二者完全解耦。长 Ping 由独立的 `drain_monitor()` 消费，与扫描通道分离，避免两种事件形状互相污染。

**双栈约定（IPv4 / IPv6）**：地址族分派**只允许出现在两处** —— 地址模型 `core::addr`（`NetAddr` 及其 `scope` 字段）与探测层 `scan::ping`（ICMP 与 ICMPv6 的系统调用差异）。其余模块 —— 目标解析、调度、端口 / 服务 / 共享发现、邻居表（ARP/NDP）、长 Ping、导出、界面 —— **一律只使用 `NetAddr`**，不再出现 `Ipv4Addr` 分支。新增探测能力时若在别处又写了一次 `is_ipv4()` 分派，即为违反本约定；改动 `scan/`、`sys/` 后必须对**全部 7 个目标**（win-gnu、4×linux-gnu、2×apple-darwin）执行 `cargo check`，否则被 `#[cfg]` 隐藏的编译缺陷会静默遗留。

---

## 九、权限模型

- **零提权可用**：端口扫描、MAC 发现、共享发现、服务发现、SSDP/mDNS 广播发现全部免提权。
- **Ping / 长 Ping 的 ICMP** 需要原始套接字权限：Windows 需管理员，Linux/macOS 需 root 或 `CAP_NET_RAW`。
- 未提权时：Ping 自动退化为 TCP 兜底判定（结果中 `方法` 列显示 `ICMP+TCP`），**不会静默失败**。
- 设置面板「权限」区会显示当前权限等级，并提供**一键提权重启**（Windows 走 UAC，Unix 走 `sudo` 重启）。

---

## 十、已知限制

1. **IPv6 探测依赖本机 IPv6 链路**：若本机没有全局 IPv6 地址、也没有 `::/0` 路由，则全局 v6 目标的探测必然全部超时 —— 这是网络事实而非程序缺陷。`--self-check` 的「网络能力」段落会直接报告本机 IPv4 / IPv6 出口与可用的链路本地作用域编号，**先跑它再报障**。仅有链路本地地址时，目标**必须写全作用域**（`fe80::1%9`）。
2. **IPv6 CIDR 枚举下限为 `/112`**（65536 个地址）：更宽的前缀（`/64` 有 2⁶⁴ 个地址）会被**明确拒绝**并提示分段写法，不做静默截断。
3. **IPv6 的 TTL 可能为空**：Windows 的 `ICMPV6_ECHO_REPLY` 结构体本身不返回 TTL，故该列留空，而不填 0 冒充真实数据。
4. 需要 **OpenGL 3.1+**；过旧的显卡驱动、未开硬件加速的远程桌面会话可能导致启动失败 —— 此时会弹出明确的中文错误对话框（按真实概率逐条列出排查建议），而非静默退出。纯软件渲染可临时用 `LIBGL_ALWAYS_SOFTWARE=1 ./netbox` 验证。
5. **SMB 共享枚举依赖当前凭据**：SMB2/3 默认策略普遍禁用匿名枚举，枚举失败属正常现象，程序会**如实记录失败原因而不伪造结果**。
6. 广播发现（SSDP / mDNS）**仅在二层可达的同一广播域内有效**，跨网段需要目标网络自身的 mDNS 中继。
7. 跨路由的目标取不到 MAC（ARP 表里只有网关的条目），属协议固有限制。
8. 导出为**纯文本 TXT**，暂不提供 JSON / CSV 结构化输出。表格「IP 地址」列宽按实际数据自适应（IPv4 保留下限，含 IPv6 时自动放宽），不会截断 v6 地址。
9. **不支持 Windows 7**：egui/eframe 依赖的 winit 需 Windows 10 及以上。
10. **macOS 产物需在 macOS 上构建**（Apple SDK 无法跨平台获取），本仓库以 CI 覆盖。
11. **Linux 产物是 glibc 动态链接**，不是全静态：需要目标机具备对应架构的 glibc（下限见表）与图形运行库。这是 dlopen 的硬性要求，非取舍。
12. **SSH 目前只支持口令 / 键盘交互式认证，公钥认证尚未实现**。若服务器仅允许 `publickey`（现代发行版的常见默认），连接会被服务端明确拒绝并给出原因，**不会伪装成网络故障**。公钥认证（含 ssh-agent）在路线图中。
13. **SSH 加密私钥（带口令）暂无法解析**：其 KDF 是 `bcrypt_pbkdf`，核心为 Blowfish 的 1042 个固定常量；为零依赖约束所限暂不实现。请使用未加密私钥，或改用口令认证。
14. **SSH 算法集刻意保持最小**：`curve25519-sha256` / `ssh-ed25519` / `aes{128,192,256}-ctr` / `hmac-sha2-{256,512}-etm`（**仅 ETM 变体**）。对端不支持时明确报错，**绝不静默降级到较弱算法**；压缩仅 `none`。
15. **远程会话对全屏 TUI 程序支持有限**：未实现滚动区域（`CSI r`）与备用屏语义，`vim` / `htop` 之类会退化为逐行输出；登录、查看配置、执行命令不受影响。
16. **Telnet 是明文协议**：口令与数据在链路上可见，程序会在会话日志中明确提示；生产环境请改用 SSH。

---

## 十一、许可

MIT License · Copyright (C) 2026 佛山市燊霖数智科技有限公司

完整许可文本见 [`LICENSE`](LICENSE)。
