# Windows 下用 AI 抓取「跨屏互联」连接情况

本文讲的是**把 AI 当作实验编排器**在 Windows 上抓 OPPO 跨屏互联的连接现场：
AI 负责按清单执行脚本、归因、合并时间线、写结论；人负责点手机、确认异常、
授权管理员操作。协议细节见
[`oplus-connect-protocol.md`](oplus-connect-protocol.md)，本文只讲“怎么抓、抓什么、
怎么让 AI 抓得可复现”。

> 适用对象：Windows 10/11 上装官方旧版「跨屏互联」客户端（本项目验证版本
> `14.0.6.190`）的机器；手机为 ColorOS 13.1 及以上、与 PC 同网或同账号。

---

## 1. 为什么在 Windows 上抓

官方客户端的全部实现都在 Windows 侧：`pantaChannelService.exe`（OAF/panta 通道）、
`phoneCast.exe`（投屏信令）、`screenshare.exe`（键鼠共享）。它们的行为决定了
手机怎么连、连到哪个端口、发什么。Linux 侧 daemon 只能复刻协议，**不能替代
对官方实现的观测**。

AI 在这里的价值不是“猜协议”，而是：

- 把「进程/端口/网卡/路由/日志/抓包」一次性、结构化地采下来；
- 在几十分钟的现场里按固定节奏采样，不漏掉连接建立的瞬间；
- 把多个来源（pcap、netstat、客户端日志、`adb logcat`）对齐到一条时间线；
- 把结论写成可复核的报告，而不是一句“连不上”。

AI **不擅长**的部分要明确：点手机屏幕、判断弹窗语义、在没有回滚预案时改路由。
这些都留给人。

---

## 2. 环境准备

### 2.1 工具清单

| 工具 | 用途 | 备注 |
|---|---|---|
| PowerShell 7 | 跑采集脚本 | 系统自带 5.1 也能跑，7 的 JSON/编码更稳 |
| Python 3.12 | 解析 pcap/日志 | 只装标准库即可，避免污染 |
| Npcap + Wireshark | `dumpcap` 抓包 | 安装时勾选 “Install Npcap in WinPcap API-compatible Mode” |
| Sysinternals | `Procmon`、`procexp`、`handle`、`TcpView` | 定位客户端实际写的日志文件、注册表、端口 |
| adb (platform-tools) | 手机侧 `logcat`/`netstat` | 与 PC 侧同一时间轴 |
| `wpr.exe` | ETW 追踪（可选） | 排查 DNS/路由/WFP 时用 |
| WinDbg + TTD（可选） | 逆向客户端 | 仅在需要看函数参数时用 |

### 2.2 权限与时钟

- 抓包、`wpr`、服务控制都需要**管理员** PowerShell；让 AI 调用脚本时，脚本里
  用 `#Requires -RunAsAdministrator` 显式声明，缺权限直接失败而不是静默降级。
- 抓包前对齐时钟：`w32tm /resync`，再用 `adb shell date` 与 PC 时间核对。
  手机与 PC 的时钟偏差会直接毁掉时间线合并，偏差值要记进报告。

### 2.3 抓包前先确认对手

- 关闭第三方代理 TUN（本项目实测 `Sparkle` / Meta Tunnel 会让手机查不到 PC，
  见协议文档 §10.1）。**不要**在没有记录默认路由的情况下启动官方 TUN：
  它创建的 `vgate0/utun8` 可能抢占默认路由/DNS，导致整机断网。
- 先记录一份 `route print` / `Get-NetRoute`，作为回滚基线。

---

## 3. 工作区约定

让 AI 只在一个固定目录里干活，产物可复现、可打包：

```text
C:\oplus-capture\
  scripts\            # 本仓库提供的采集脚本（只读）
  captures\
    20261129-2230\
      manifest.json   # 时间、操作人、手机型号/固件、客户端版本、操作步骤
      preflight.json  # 进程/端口/网卡/路由/服务快照
      net\            # dumpcap 输出（每个接口一个文件）
      logs\           # 客户端日志 + adb logcat + netstat 快照
      timeline.csv    # tshark 导出
      report.md       # AI 产出
```

约定三条硬规则，写进给 AI 的提示词里：

1. **只写 `captures\<本次目录>`**，不碰系统目录、不改注册表、不装软件；
2. 每条命令的原始输出都落盘，报告里的每个结论必须能指回某个文件；
3. 需要管理员/需要人操作时**停下来问**，不要自己重试或绕过。

---

## 4. 四个采集脚本

下面脚本可直接存到 `scripts\`，由 AI 按需调用。注意端口取自协议文档：
控制面 `10150/10152/10155`、数据面典型 `46999`（其余 `46888/47888/47999/48888/48999`
是 harness 用过的端口）、投屏信令 `7236`、发现报文 UDP `10150/10151`。

### 4.1 `preflight.ps1` — 现场快照

```powershell
#Requires -RunAsAdministrator
param([string]$Out = "captures\preflight.json")

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path (Split-Path $Out -Parent) | Out-Null

$pattern = 'panta|phoneCast|screenshare|Oplus|OConnect|CrossDevice|OPPO'
$procs = Get-CimInstance Win32_Process |
    Where-Object { $_.Name -match $pattern } |
    Select-Object ProcessId, Name, ExecutablePath, CommandLine

$tcpEstablished = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
    Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, OwningProcess
$tcpListen = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
    Select-Object LocalAddress, LocalPort, OwningProcess
$udp = Get-NetUDPEndpoint -ErrorAction SilentlyContinue |
    Select-Object LocalAddress, LocalPort, OwningProcess
$adapters = Get-NetAdapter | Select-Object Name, InterfaceDescription, Status, ifIndex
$routes = Get-NetRoute -AddressFamily IPv4 |
    Select-Object DestinationPrefix, NextHop, InterfaceAlias, RouteMetric
$services = Get-Service |
    Where-Object { $_.Name -match 'OConnect|Oplus|CrossDevice|OPPO' } |
    Select-Object Name, Status, StartType

[pscustomobject]@{
    takenAt        = (Get-Date).ToString('o')
    hostname       = $env:COMPUTERNAME
    processes      = $procs
    tcpEstablished = $tcpEstablished
    tcpListen      = $tcpListen
    udpEndpoints   = $udp
    adapters       = $adapters
    ipv4Routes     = $routes
    services       = $services
} | ConvertTo-Json -Depth 6 | Set-Content -Encoding UTF8 $Out
Write-Host "preflight -> $Out"
```

### 4.2 `netcap.ps1` — 多接口抓包

`utun8` 重建会让 Npcap 报 `network adapter "utun8" is no longer attached` 并停止旧
capture（协议文档 §10.2），所以**每个接口单独起一个 `dumpcap`**，并且连接前后各
`dumpcap -D` 一次记录接口列表。

```powershell
#Requires -RunAsAdministrator
param(
    [string]$Dir = "captures\net",
    [string]$Filter = "tcp port 10150 or tcp port 10151 or tcp port 10152 or tcp port 10155 or tcp port 46999 or tcp port 46888 or tcp port 47888 or tcp port 47999 or tcp port 48888 or tcp port 48999 or tcp port 7236 or udp port 10150 or udp port 10151"
)
New-Item -ItemType Directory -Force -Path $Dir | Out-Null
& dumpcap -D | Out-File "$Dir\interfaces-before.txt"

# 从 -D 输出里取所有“Up”的接口号，逐个起 capture
$ifs = (& dumpcap -D) | Select-String -Pattern '^\s*(\d+)\.\s+(.+?)\s+\((.+)\)' |
    ForEach-Object { [pscustomobject]@{ Id = $_.Matches[0].Groups[1].Value; Name = $_.Matches[0].Groups[3].Value } }

foreach ($if in $ifs) {
    $safe = ($if.Name -replace '[^\w.-]', '_')
    Start-Process dumpcap -ArgumentList @(
        '-i', $if.Id,
        '-f', $Filter,
        '-w', (Join-Path $Dir "$safe.pcapng"),
        '-b', 'filesize:64', '-b', 'files:16'
    ) -WindowStyle Hidden
}
& dumpcap -D | Out-File "$Dir\interfaces-after.txt"
Write-Host "captures -> $Dir"
```

### 4.3 `logs.ps1` — 客户端日志与手机侧

官方客户端的日志目录与格式随版本变化，先用 `Procmon` 或 `handle.exe` 观察
`pantaChannelService.exe` 等进程实际写了哪些文件，再收集（**不要照抄别人的路径**）。
脚本只做“收集已定位目录 + 常见目录的候选清单 + 手机日志”：

```powershell
param(
    [string]$Dir = "captures\logs",
    [string[]]$ClientLogRoots = @(),
    [string]$Adb = "adb"
)
New-Item -ItemType Directory -Force -Path $Dir | Out-Null

if ($ClientLogRoots.Count -eq 0) {
    # 候选：把命中进程名的目录列出来，交给人/AI 判断
    $roots = @("$env:LOCALAPPDATA", "$env:APPDATA", "$env:ProgramData")
    $roots | ForEach-Object {
        Get-ChildItem -Path $_ -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match 'oplus|oppo|pc.?connect|crossdevice|synergy' } |
            Select-Object FullName
    } | Out-File "$Dir\client-log-candidates.txt"
} else {
    foreach ($root in $ClientLogRoots) {
        $safe = ($root -replace '[^\w.-]', '_')
        Copy-Item -Recurse -Force -ErrorAction SilentlyContinue $root (Join-Path $Dir $safe)
    }
}

& $Adb logcat -c
Start-Process -WindowStyle Hidden -FilePath $Adb -ArgumentList @('logcat', '-v', 'time', '-f', (Join-Path $Dir 'phone-logcat.txt'))

$stamp = Get-Date -Format 'HHmmss'
& netstat -ano | Out-File "$Dir\netstat-$stamp.txt"
& $Adb shell "netstat -tn 2>/dev/null | head -50" | Out-File "$Dir\phone-netstat-$stamp.txt"
```

> 手机侧 `logcat` 用到 `ICDF.*`、`Synergy_*`、`Panta*`、`SCP` 等 tag；建议抓包结束
> 后先 `adb logcat -d > phone-logcat.txt` 一次性取回，避免长时间占用 adb。

### 4.4 `timeline.ps1` — pcap 转时间线

Wireshark 不认这些自定义端口，先“解码为 data”，再导出字段：

```powershell
param(
    [string]$Pcap = "captures\net\phi.pcapng",
    [string]$Out  = "captures\timeline.csv"
)

$ports = 10150,10151,10152,10155,46999,46888,47888,47999,48888,48999,7236
$decode = $ports | ForEach-Object { "-d", "tcp.port==$_,data", "-d", "udp.port==$_,data" }

& tshark -r $Pcap @decode -T fields -E header=y -E separator=, -E quote=d `
    -e frame.number -e frame.time_epoch -e ip.src -e tcp.srcport `
    -e ip.dst -e tcp.dstport -e tcp.len -e tcp.flags -e data.data |
    Set-Content -Encoding UTF8 $Out
Write-Host "timeline -> $Out"
```

`data.data` 是十六进制原始载荷；后续解析（SDP 文本、SCP 帧头、EPI、OAF 头）交给
脚本或 AI 按协议文档的字段表去切。

---

## 5. 怎么让 AI 抓（提示词模板）

给 AI 的每次任务都写清四件事：**目标、可用脚本、约束、输出格式**。下面模板可直接
改时间/端口使用。

### 5.1 预检

```text
你在 Windows 上操作，工作目录 C:\oplus-capture。
任务：运行 scripts\preflight.ps1 输出到 captures\preflight.json，
然后读该 JSON，列出：
1) 与跨屏互联相关的进程（PID、路径、命令行）；
2) 监听 10150/10152/10155/46999/7236 的进程；
3) 是否存在代理 TUN 或其他第三方虚拟网卡，默认路由被谁占据；
4) 客户端服务是否在运行。
约束：只读，不发任何网络请求，不停止/启动服务。
输出：Markdown 表格 + 一段“异常项”列表，每项注明 JSON 里的字段路径。
```

### 5.2 起抓包

```text
任务：按 scripts\netcap.ps1 对当前所有 Up 接口起 dumpcap（64MB×16 环形）。
约束：不改过滤规则，不抓非本机网卡以外的东西；若 dumpcap 不在 PATH，停下来问。
输出：记录每个接口的 capture 文件名、启动时间；10 秒后检查文件大小是否增长。
```

### 5.3 复现连接（人操作，AI 采样）

```text
任务：我马上在手机上点“连接”。你在接下来 120 秒内每 5 秒运行一次
netstat -ano + scripts\preflight.ps1 的 tcpEstablished 部分，
把结果追加到 captures\logs\sampling.jsonl（每行一个 JSON）。
约束：不要操作手机，不要重启服务。
输出：首次出现“远端为手机 IP 且远端端口 10152/46999”的时间点，
以及该连接的 OwningProcess。
```

### 5.4 归因

```text
任务：读 captures\logs\sampling.jsonl 和 preflight.json，把每条 established
连接的五元组映射到 PID → 进程路径 → 命令行，判断属于
pantaChannelService.exe / phoneCast.exe / screenshare.exe 中的哪一个。
输出：五元组 → 进程 的表格；无法归属的连接单列，说明原因（如 PID 已退出）。
```

### 5.5 解析时间线

```text
任务：对 captures\net 下每个 pcap 运行 scripts\timeline.ps1，合并成一条按
frame.time_epoch 排序的时间线；标出：
1) UDP 10150 的 QUERY/ANNOUNCE（含 PDID、VIRTUAL_IP）；
2) TCP 10150/10152/10155 上的 HTTP QUERY、SCP Hello/Sync、PING/PONG；
3) 数据通道（46999 或 custom_data 通告的端口）上的 EPI offer 与首帧；
4) 7236 的连接与首帧。
约束：只读文件，不重放流量；十六进制载荷按协议文档字段表解释，无法解释的标“未知”。
输出：时间线表格（时间、方向、端口、事件、关键字段、证据文件+frame.number）。
```

### 5.6 写报告

```text
任务：按第 9 节的报告模板写 captures\report.md。每条结论必须引用证据
（文件 + 行号/frame 号）。对“未观察到”的项要明确写“未观察到”，不要推断。
```

---

## 6. 一次完整实验的清单

1. 记录基线：`Get-NetRoute`、`dumpcap -D`、`Get-Service`、客户端版本号。
2. 关代理 TUN；确认手机与 PC 在同一网段（或同账号）。
3. 起 `preflight.ps1` → 起 `netcap.ps1` → 起 `logs.ps1`（含 `adb logcat`）。
4. 手机点连接；AI 每 5 秒采样一次，直到出现 established。
5. 保持连接 60 秒（让 SDP 心跳、DBR topic sync、剪贴板 Ready 都出现），
   期间做一次剪贴板互传作为“业务面活着”的证据。
6. 断开；再抓 10 秒收尾；停 `dumpcap`，导出 `timeline.csv`。
7. 归因 + 解析 + 写报告；把 `captures\<时间戳>` 整目录归档。
8. 恢复网络（如果动过 TUN/路由）：按第 1 步的基线还原 metric/DNS/默认路由。

---

## 7. 归因要点

- **连接方向**：手机是主动拨 PC 的数据端口（典型 `46999`），PC 的 SCP 控制端口是
  `10150/10152/10155`。看到“远端端口 46999”的 established，多半就是数据通道。
- **utun 归属**：官方服务启动后会出现 `vgate0/utun8`。实际流量可能走 WLAN 而不是
  utun（协议文档 §10.2），所以**先看 `netstat` 的本地/远端地址，再决定抓哪个接口**。
- **PID 归属**：`Get-NetTCPConnection -OwningProcess` 拿到 PID 后，用
  `Get-CimInstance Win32_Process -Filter "ProcessId=<pid>"` 取命令行；官方客户端
  常有多个同名进程，命令行才区分得开。
- **时间对齐**：pcap 用 `frame.time_epoch`，Windows 事件用 `(Get-Date).ToString('o')`，
  手机 `logcat` 自带时间；合并前统一到 UTC 或同一时区，并记录时钟偏差。

---

## 8. 安全与合规

- 只抓自己的设备、自己的电脑；pcap 里可能含剪贴板内容、账号摘要、PDID、MAC，
  属于敏感数据：**本地留存、不外传、分析完删除**，报告里做脱敏（PDID 只留后 4 位）。
- 不要在未备份默认路由的情况下启动官方 TUN；它可能让整机断网（协议文档 §10.1）。
- 不要用 `adb` 直接改手机状态来“制造”连接证据；本项目的硬约束是**协议实现不靠
  ADB 替代**，抓包只用于观测。
- 给 AI 的脚本要有超时和回滚路径；涉及 `Stop-Service`、`route add` 的操作必须
  人工确认。

---

## 9. 报告模板

```markdown
# 跨屏互联连接抓取报告 <时间戳>

## 环境
- PC：<主机名> / Windows <版本> / 客户端 <版本>
- 手机：<型号> / <固件> / <连接方式：WLAN/同账号>
- 网络：<网段> / 是否有虚拟网卡 / 代理 TUN 状态

## 时间线
| 时间 | 方向 | 端口 | 事件 | 证据 |
|---|---|---|---|---|

## 关键观察
1. <结论>（证据：<文件>:<行/frame>）

## 异常与未观察到
- <项>：未观察到 / 无法解释

## 附件
- preflight.json / timeline.csv / 日志目录
```

---

## 10. 常见坑（Windows 特有）

| 现象 | 原因 | 处理 |
|---|---|---|
| dumpcap 抓不到包 | 网卡选错 / Npcap 未装 / 无管理员权限 | 先 `dumpcap -D` 确认接口号；管理员运行 |
| `utun8` 抓包中断 | 官方服务重建虚拟网卡，Npcap 报 adapter no longer attached | 重连后重新对新接口开抓（协议文档 §10.2） |
| 手机查不到 PC | 代理 TUN 抢占、PC 的 ANNOUNCE 没发出 | 关代理 TUN；确认 UDP 10150 QUERY 有 ANNOUNCE 回复 |
| 10152/46999 被占用 | 官方服务还在跑 | 先停服务/harness，再起抓包 |
| 只发 QUERY 不重拨 | 手机按 PDID 缓存了“已连接” | 用新 PDID 或换设备名（协议文档 §2.3） |
| 时间线对不上 | PC/手机时钟偏差 | `w32tm /resync`，`adb shell date` 核对 |
| pcap 全是 TCP 重传 | 抓到的是代理/虚拟网卡镜像 | 换接口，同时抓 WLAN 与 utun 对比 |

---

## 11. 与仓库的协作

- 抓到的证据目录建议放 `windows-protocol-evidence/<时间戳>/`（本仓库当前没有该
  目录，按需创建），报告引用其中的文件，不要复制大文件进 git。
- 确认的协议结论写进 [`oplus-connect-protocol.md`](oplus-connect-protocol.md)，
  并标注证据来源；未确认的写进该文第 12 节“明确未知”。
- 不要用 ADB 或抓包替代协议实现；抓包的用途是观测与对照，不是产品路径。
