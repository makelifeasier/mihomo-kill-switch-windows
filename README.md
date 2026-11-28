# Windows Mihomo 断线保护

Windows 托盘工具，通过动态 Windows Filtering Platform（WFP）规则限制直接出站。每次启动时默认关闭。点窗口 **×** 会收进托盘，保护继续运行。点 **退出** 或结束进程会让 Windows 清除本工具的临时规则。

## 开始使用

1. 从 GitHub Release 下载 Windows ZIP，完整解压到有写权限的目录。
2. 在 Mihomo 客户端启用 TUN，并选好固定上游。双击 **打开断线保护.vbs** 并批准 Windows 管理员提示。
3. 第一次使用可到 **诊断 → 校验规则**，再回 **保护 → 开启保护**。

**保护**页显示当前状态和上游摘要。**防护选项**页可以编辑配置。保护已开启时，改动要点 **应用更改** 才会进入正在运行的规则。**诊断**页可校验规则、检查联网并复制摘要。保护关闭时，**测试开关**会短暂开启保护，依次用 Cloudflare 测试开启前、开启时和恢复后的连接。保护开启时，**测试当前连接**只测试连通性。上述测试不是断线防泄漏验收。

## 客户端适配

| 环境 | 配置方式 | 验证范围 |
| --- | --- | --- |
| Windows 上的 Clash Verge Rev，标准安装或服务模式，TUN 名称为 `Meta` | 启动 Clash、开启 TUN、选定 GLOBAL 节点，双击 `打开断线保护.vbs` | 已核对本机运行中的控制器及上游解析。旧版在本机做过 WFP 故障验收 |
| Clash Verge Rev 便携版、自定义安装，或其他使用 Mihomo 的 Windows 客户端 | 通过下方本地配置指定真实核心、有效 YAML 和 TUN 名称 | 使用独立 Mihomo 核心验证了命名管道、带认证的本地 HTTP、固定节点识别和非回环地址拒绝。各客户端的网卡生命周期和断线恢复需实机验证 |
| macOS、Linux、其他代理内核，以及只开系统代理而未开 TUN 的配置 | 不支持 | — |

需要 Windows PowerShell 5.1 和管理员权限。启用保护后，每 3 秒通过系统接口只读检查 TUN，并每 9 秒（每 3 次巡检）只读查询一次本地 Mihomo 控制器以检测模式或上游节点漂移；保护关闭时停止巡检。后台 PowerShell 执行环境按需启动。持有 WFP 会话时保留同一后台线程，以正确持有并释放互斥锁。

### 其他 Mihomo 客户端或便携安装

在本目录创建 `client.local.json`。填写该客户端**正在运行的核心**、**实际加载的 YAML**和**已开启的 TUN 名称**。下面的路径仅作示例。

```json
{
  "ClashExe": "C:/Tools/Mihomo/mihomo.exe",
  "MihomoConfig": "C:/Tools/Mihomo/config.yaml",
  "TunAlias": "Meta"
}
```

仍然双击 `打开断线保护.vbs`，先点 **校验规则**。也可以从管理员 PowerShell 用 `-ClashExe`、`-MihomoConfig` 和 `-TunAlias` 指定相同参数。命令行参数优先。本地配置可选 `CageExe`，仅在确实需要保护另一条代理链时配置其受信任的核心路径。分享时只复制程序文件，排除 `client.local.json`、`settings.json`、订阅配置和日志。

Mihomo YAML 必须配置 Windows 本地命名管道 `external-controller-pipe`，或回环 HTTP `external-controller: 127.0.0.1:端口`（也支持 IPv6 回环）。HTTP 控制器必须由所填核心监听。程序从该 YAML 在内存读取 `secret` 并用于本地认证，不改订阅，也不需要在本工具配置中填密钥。不要把控制器绑定到局域网地址。

无论 Clash Verge 默认模式还是通用模式，开启上游 IP 锁定时均只支持 **GLOBAL 下可解析的纯固定 `Selector` 选择链**（含通过 `dialer-proxy` 串联的多级固定代理），遇到 `Fallback`、自动测速（`URLTest`）、负载均衡（`LoadBalance`）、`Relay` 或 `Smart` 等自动/复合策略组时均会直接拒绝启动。优先使用在有效 YAML 的 `proxies:` 列表里可读取的节点。特殊 YAML 结构、客户端私有节点存储和自定义 provider 缓存目录可能无法解析。长链或单独的 Cage 上游需要验证实际物理拨号地址。换节点或 TUN 重建后手动刷新；锁定失败时不会自动改成全放行。

### 使用边界

- 默认设置可能拦住热点认证、局域网发现和其他 VPN。换网络时先确认 TUN 和固定上游能正常工作。
- 控制器和配置文件必须来自你信任的本机客户端。多个客户端并行时使用显式配置，避免把另一套 TUN 当成目标。
- 当前版本的通用客户端已验证控制器适配，第三方客户端的完整掉线、换网和恢复，以及公网 IPv6，均未完成实机验收。每台电脑先校验规则，再按实际网络测试。动态规则依赖托盘进程存活，进程退出后保护会解除。

---

## 一、快速使用指南（用户向）

### 1. 启动与开关
1. 先启动 Clash Verge，确认 **TUN 模式已开启**，并在 `GLOBAL` 中选中你正在使用的固定（含前置链式）节点。
2. 双击 [打开断线保护.vbs](打开断线保护.vbs)，确认 Windows 管理员（UAC）授权，即弹出控制面板窗口。
3. 点击 **开启保护** 启用防护（每次手动启动默认处于关闭状态；若命令行显式附加 `-Tray -AutoEnable` 或运行 `TrayEntry.ps1 -AutoEnable`，界面加载完成后若检测到 TUN 已就绪会自动排队开启保护；窗口点击关闭或 **隐藏到托盘** 后保护仍在后台持续运行）。
4. 右下角系统托盘图标：双击可恢复控制面板，右键可快速 **开启/关闭保护**、**应用 / 刷新节点**、**探活测试** 或 **退出并撤除全部规则**。
5. 命令行备用入口：[开启断线保护.cmd](开启断线保护.cmd)（交互 CLI），[测试切换.cmd](测试切换.cmd)（调用 `-Probe`）。

### 2. 控制面板 4 个可开关模块

| 面板开关 | 默认值（最强配置） | 作用与说明 |
|---|---|---|
| **1. 锁定固定节点出口 IP** | **开启** | 通过 Clash 本地命名管道/控制器只读解析当前 `GLOBAL` 生效的直连出口（支持 `dialer-proxy` 多级链式前置节点）并锁定目标 IP。放行范围从“允许核心连全网”收紧为“**仅允许核心连接当前节点 IP**”，防止 Clash 误切 `Rule/DIRECT`、直连 DNS 回退或异常漏流。开启此项时，Clash Verge 默认模式与通用 `-MihomoConfig` 模式均强制要求控制器处于 `GLOBAL` 且不能指向 `DIRECT`（`Rule`/`Direct` 模式会给出中英文冲突报错）。**取消勾选此项**会在界面显示高风险警告：包层拦截（`PacketLayerLock`）将同步停用，无法阻止 Clash `DIRECT` 回退、既有直连套接字（conntrack）复用或底层旁路。 |
| **2. 传输与 IP 包层兜底** | **开启**（依赖开关 1） | 在 `ALE_AUTH_CONNECT` 之上叠加 `OUTBOUND_TRANSPORT` 与 `OUTBOUND_IPPACKET` 包级硬阻断，拦截 ICMP（如 `ping`）、原始套接字（Raw Socket）或绕过连接授权层的底层旁路。因包层无进程上下文，取消开关 1 时会自动禁用本项。 |
| **3. 物理网卡全阻断 IPv6** | **开启** | 在 WFP 会话内封死物理网卡上的所有非回环 IPv6 出站（含代理核心与 DHCPv6），不改动系统网卡 `ms_tcpip6` 绑定。彻底防止日后接入双栈 Wi-Fi/手机热点时出现公网 IPv6 直连泄漏。仅在你的节点本身是纯 IPv6 上游时才需取消此项。 |
| **4. 允许局域网设备直连** | **关闭** | 默认拦截一切局域网与多播流量（`mDNS`、`SSDP`、路由器直连 DNS 等）。开启后放行 RFC1918 私网（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`169.254.0.0/16`），但**仍默认屏蔽目的端口 53 的 UDP/TCP DNS**，防止经路由器泄漏域名解析。 |
| **额外白名单 IP/CIDR** | 空 | 可选填入需要额外放行的固定 IP/网段（如 `D:\Cage\resources\mihomo.exe` 使用独立上游节点时），支持 `a.b.c.d` 或 `a.b.c.d/24`，逗号/空格分隔。 |

### 3. 运行时热切换与 TUN / 控制器变化提示
- 在 Clash Verge 内手动切换了节点，或调整了控制面板的复选框后，无需先关保护：点击 **应用 / 刷新节点**。
- 程序会利用交替双 WFP 子层槽位，先提交新规则会话再卸载旧会话（失败则保留原防护不断流），实现**零撤防空窗**热切换。注意：短暂重叠期内两个槽位并存，若旧槽位未放行新节点，新节点可能有几毫秒短暂拦截/停顿，随后在旧会话释放后立刻通畅（严格保持 `fail-closed`，不靠放宽权限换取无感切换）。
- 保护运行期间面板每 3 秒做一次只读 TUN 检查，并每 9 秒（每 3 次巡检）只读查询一次本地 Mihomo 控制器：若 `Meta` 网卡掉线/重建，或启用上游锁定时控制器模式偏离 `GLOBAL`、指向 `DIRECT`、当前节点出口 IP 发生变化，顶部状态会变红并弹出托盘气泡告警（**绝不会自动撤除或放宽 WFP 规则**），提醒你切回 `GLOBAL` 或点一次 **应用 / 刷新节点**。
- 若启用「锁定固定节点出口 IP」且 Clash 当前处于 `Rule` / `Direct` 模式或 `GLOBAL` 解析为 `DIRECT`，程序会拒绝开启/应用并输出中英文说明提示先切回 `GLOBAL` 固定代理节点。

### 4. 核心可执行文件自动发现
- 未显式传入 `-ClashExe` 时，自动识别并放行 `C:\Program Files\Clash Verge\` 和 `C:\ProgramData\clash-verge-service\cores\` 下的 `verge-mihomo.exe` 及 `verge-mihomo-alpha.exe`（兼顾普通模式与 Service Mode）。
- 未显式传入 `-CageExe` 时，若 `D:\Cage\resources\mihomo.exe` 存在则自动纳入；不存在时静默跳过。

---

## 二、命令行参数参考（管理员 PowerShell）

```powershell
# 查看当前开关状态（返回 ACTIVE 或 OFF）
.\Clash-Kill-Switch.ps1 -Status

# 启动托盘控制面板（默认保持保护关闭，需手动点“开启保护”）
.\Clash-Kill-Switch.ps1 -Tray

# 启动托盘控制面板，并在界面加载后若 TUN 已就绪则自动开启保护
.\Clash-Kill-Switch.ps1 -Tray -AutoEnable
.\TrayEntry.ps1 -AutoEnable

# 仅校验当前设置对应的所有 WFP 层能否写入，随后回滚（不开启保护，运行中亦可安全调用）
.\Clash-Kill-Switch.ps1 -Validate

# 查看高于 0xF000 的 WFP 子层并排查硬放行冲突（可加 -Json）
.\Clash-Kill-Switch.ps1 -AuditSublayers

# 自动探活测试（记录开启前/保护中/关闭后的 TUN 连通性，保护期间不可用）
.\Clash-Kill-Switch.ps1 -Probe

# CLI 模式启用（无参数默认读取 settings.json，无该文件时启用最强配置）
.\Clash-Kill-Switch.ps1

# CLI 覆盖特定开关
.\Clash-Kill-Switch.ps1 -PinUpstream:$false -AllowLan:$true -ExtraAllowedIp '1.2.3.4/32'
```

---

## 三、架构与二次开发说明（供后续 AI / 开发者阅读）

本节完整描述项目内部结构、WFP 仲裁细节与不可触碰的设计红线，方便后续 AI 直接接手修改而不引入退化。

### 1. 文件职责地图

| 文件 | 职责与边界 |
|---|---|
| [KillSwitch.cs](KillSwitch.cs) | 纯 C# WFP 原生互操作层（**必须保持 C# 5 语法**，因 Windows PowerShell 5.1 `Add-Type` 使用 .NET Framework 4.x 编译器）。封装动态会话生命周期、双子层热切换、多层级筛选器下发、`CidrV4`/`CidrV6` 解析与高权重子层枚举审计。不包含任何 UI 或 Clash 业务配置逻辑。 |
| [Clash-Kill-Switch.ps1](Clash-Kill-Switch.ps1) | 编排层与 CLI 入口。管理 UAC 检查、双互斥锁、动态核心二进制发现、`settings.json` 持久化、Clash 命名管道/HTTP 与 YAML 只读解析（统一要求锁定上游时必须处于 `GLOBAL` 且禁止 `DIRECT`）、控制器漂移检测、DHCP 服务器探测以及对外统一的 `Start-Protection` / `Invoke-ProtectionProbe` / `Get-SublayerAuditSummary`。 |
| [Tray.ps1](Tray.ps1) | 纯 WinForms 控制面板与系统托盘逻辑，由 `Clash-Kill-Switch.ps1 -Tray` 点源运行（支持可选 `-AutoEnable`）。严禁在后台线程直接操作 WFP 会话或互斥锁——`WaitOne(0)` 与 `ReleaseMutex()` 必须在同一持久 Worker Runspace 线程执行；9 秒控制器只读巡检使用独立只读 Runspace 异步执行，告警时不关闭 WFP。 |
| [TrayEntry.ps1](TrayEntry.ps1) | 托盘启动包装器，支持可选 `-AutoEnable` 并捕获异常弹窗提示用户，供 [打开断线保护.vbs](打开断线保护.vbs) 调用（默认不传 `-AutoEnable`）。 |
| `settings.json` | 首次在 UI 修改开关后自动生成，仅存布尔偏好与用户手填的 `ExtraAllowedIps`。**绝对不要把动态解析出的公网代理节点 IP 写入磁盘或日志文件。** |

### 2. WFP 分层、子层权重与仲裁规则

1. **双子层槽位与权重（零空窗热切换）**：
   - 槽位 0 (`SublayerKeyA`)：`f0b8df84-27ae-4c4d-8e27-6666217ecdca`，权重 `0xF000`。
   - 槽位 1 (`SublayerKeyB`)：`f0b8df84-27ae-4c4d-8e27-6666217ecdcb`，权重 `0xF001`。
   - 为何选 `0xF000`：同目录下存在 `Native-Claude-Guard`（`65f4797f-1373-4600-96ba-ab8d4c053896`），其子层权重为 **`0xF100`**。保持本开关 `<= 0xF001` 可保证 Claude 专用阻断规则永远高于本开关的放行规则；同时高于默认 Windows 防火墙/低权重子层。
   - **校验模式隔离**：`-Validate`（`validate = true`）始终使用 `Guid.NewGuid()` 作为临时子层并在提交前调用 `FwpmTransactionAbort0`，因此在保护已经开启时执行 `-Validate` 不会触发 `FWP_E_ALREADY_EXISTS`。
   - **判断激活状态**：`ClashKillSwitch.IsActive()` 同时检查 `SublayerKeyA` 与 `SublayerKeyB` 任一是否存在。

2. **多层级防线映射**：
   - `FWPM_LAYER_ALE_AUTH_CONNECT_V4` (`c38d57d1-05a7-4c33-904f-7fbceee60e82`) & `_V6` (`4a72393b-319f-44bc-84c3-ba54dcb3b6b4`)：始终启用；唯一支持 `FWPM_CONDITION_ALE_APP_ID` 的出站层，用于约束 `verge-mihomo*.exe` / `mihomo.exe`（Proxy core）和 `svchost.exe`（DHCP `68->67` / `546->547`）。
   - `FWPM_LAYER_OUTBOUND_TRANSPORT_V4` (`09e61aea-d214-46e2-9b21-b26b0b2f28c8`) & `_V6` (`e1735bde-013f-4655-b351-a49e15762df0`)：包/传输层，支持端口与协议条件，不含 `AppId`。负责在底层锁死“只有 TUN、回环、锁定节点 IP 及 UDP `68->67` DHCP 可发送，并显式拦截 LAN TCP/UDP 53 端口 DNS”。
   - `FWPM_LAYER_OUTBOUND_IPPACKET_V4` (`1e5c9fae-8a84-4135-a331-950b54229ecd`) & `_V6` (`a3b3ab6b-3564-488c-9117-f34e82142763`)：IP 包组装后、分片前最后一道关口，**不支持 `Protocol` / 端口条件**。用于拦住 ICMP、原始 IP 包及底层驱动发包；仅放行 `Loopback`、`Meta` LUID、锁定节点 IP、`255.255.255.255/32` 广播 DHCP 以及当前物理网关/DHCP 服务器单播包（物理网关的非 67 端口流量已在 `ALE` 和 `OUTBOUND_TRANSPORT` 两层被双重拦截）。

3. **子层内部筛选器权重梯度**：
   - `Weight = 15` (`Permit`)：`Loopback` (`Flags` 位 `1`)、`Meta` TUN 接口 (`LocalInterface` LUID)、`DHCP`、已锁定的代理出口 / 核心程序。
   - `Weight = 12` (`Block`)：当 `AllowLan` 开启且 `BlockLanDns53` 为真时，阻断 `Protocol = 17/6` + `RemotePort = 53`（注：因小于 15，`Meta` TUN 与 `Loopback` 仍先放行）。
   - `Weight = 10` (`Permit`)：当 `AllowLan` 开启时，放行 RFC1918 IPv4 私网（以及未禁用物理 IPv6 时的 `fe80::/10` / `fc00::/7`）。
   - `Weight = 0` (`Block`)：兜底阻断其余一切出站。

4. **关于 `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT` (`0x00000002`)**：
   - 在 WFP 仲裁规范中，不带该标志的 `FWP_ACTION_PERMIT`（`Flags = 0`）才是**软放行（Soft Permit）**，可被其他子层阻断覆盖；带该标志的 `PERMIT` 才是**硬放行（Hard Permit）**，会强制屏蔽低权重子层的普通阻断。
   - 因此本开关所有 `Permit` 保持 `Flags = 0`（软放行）；而 `AuditHighWeightSublayers` 专门扫描高于 `SwitchSublayerWeight` 且存在 `HardPermitCount > 0`（带 `0x00000002`）的未知子层并预警。

5. **数据结构字节序注意事项**：
   - `FWP_V4_ADDR_AND_MASK`（`Type = 0x100`）中的 `Addr` 与 `Mask` 必须使用 **Host Byte Order**（主机字节序 `uint`，如 `127.0.0.1` -> `0x7F000001`）。
   - `FWP_V6_ADDR_AND_MASK`（`Type = 0x101`）中的 `Addr[16]` 必须使用 **Network Byte Order**（即 `IPAddress.GetAddressBytes()`）。

### 3. 双互斥锁协议
- `Global\ClashManualKillSwitchTray`：仅控制 GUI 托盘单例，保护开关关闭时依然持有，但不妨碍 `-Validate`、`-Status`、`-AuditSublayers`、`-Probe` 或独立 CLI 启动。
- `Global\ClashManualKillSwitch`：仅在 WFP 保护会话真实激活期间（或 `-Probe` 运行期间）持有。

### 4. 上游节点解析链条协议（只读）
- 动态枚举 `\\.\pipe\*verge-mihomo*`（必要时回退读 `clash-verge.yaml` 中的 `external-controller-pipe`）。
- 请求 `GET /proxies` 并按 **原始字节流** 解码 `Transfer-Encoding: chunked`（防止含中文节点名的多字节 UTF-8 字符按字符长度截断出错）。
- 从 `GLOBAL` 递归追踪 `Selector` 组的 `.now` 与非空 `dialer-proxy`（若链路上出现 `Fallback` / `URLTest` / `LoadBalance` / `Relay` / `Smart` 或空选择则直接拒绝），提取唯一直接触网（无 `dialer-proxy`）的叶子节点名称，再从 `clash-verge.yaml` / `config.yaml` / `proxy_providers/*.yaml`（同时支持多行块语法与单行 `{ ... }` 流式语法）提取 `server` 并解析 IP。

### 5. 二次修改时严禁破坏的约束（红线）
1. **保持纯动态 WFP 会话**：不要把本保护改造成持久化的 `netsh`、`New-NetFirewallRule` 永久规则、永久改写物理网卡路由或持久禁用 `ms_tcpip6`——一旦宿主脚本崩溃会造成断网难恢复。
2. **严禁自动修改 Clash 配置 / 订阅 / `Native-Claude-Guard`**：本工具永远对外部系统保持只读观察。
3. **禁止将明文公网节点 IP 落盘**：`settings.json` 与控制台/界面摘要只能输出脱敏计数信息。
4. **注意 `KillSwitch.cs` 保持 C# 5 兼容性**：避免使用 `$""` 字符串插值、`=>` 表达式体、模式匹配或 `?.` 语法，以免在 Windows PowerShell 5.1 默认宿主下编译失败。
5. **改完必须同时检查以下约束**：
   - 使用 `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` 验证 `KillSwitch.cs` 编译和所有 `.ps1` 解析零报错；
   - 在管理员环境下跑完 `-Validate`、`-AuditSublayers`、开关热切换、ICMP/直连拦截、TUN 与核心通路、DHCP 续租以及强杀子进程后自动撤防验证。

---

## 四、已知边界说明

- **「固定节点」锁定的是本机直拨第一跳 IP**：对于使用 `dialer-proxy` 的链式代理，Windows 物理网卡实际只直连前置中继节点，本开关也只针对该直连前置 IP 生效；链条再往后的最终出口（如落地家宽 IP）仍依赖 Clash 链路配置与实际出口查验。
- **双栈公网 IPv6 验收环境要求**：纯 IPv4 接入环境下仅能测 `fe80::` 链路本地拦截，不能替代公网 IPv6 验证。换用带真实公网 IPv6 的 Wi-Fi / 手机热点后，应先验证无保护且关 TUN 时 `curl -6` 可达，再开启保护并关 TUN 验证 `curl -6` 失败且物理口零外发包。
- **链式/域名节点动态换 IP**：若所用节点 `server` 为域名且在保护运行期间上游 CDN/DNS 换了新 IP，需在面板点一次 **应用 / 刷新节点** 重新解析锁定，或临时取消开关 1（节点变更故意保持手动确认，防止误操作点偏节点时保护自动跟着放行）。
- **Cage 独立节点场景**：若 `D:\Cage\resources\mihomo.exe` 未通过宿主机 Clash 而直连与 Clash 不同的独立服务器 IP，请在 UI 的“额外白名单 IP/CIDR”填入该上游 IP 或关闭开关 1。
- **极端高权重内核驱动/跨机边界**：若系统装有高于 `0xF000` 且下发硬放行的第三方安全驱动，或应用直接通过 NDIS 原生 L2/硬件级驱动发包，面板的“子层巡检”会提出警示；真正要求跨系统级/未知闭源驱动零泄漏的场景，仍建议配合路由器级透明代理或虚拟机网关隔离。
