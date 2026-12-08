# Windows Mihomo / Clash Kill Switch（本地安装包 v1.1.0）

这是一个使用 Windows Filtering Platform（WFP）动态规则防止代理上游断开或 TUN 消失后，本机流量经物理网卡直连泄露的 Windows 托盘工具。

> **重要提示**：本工具仅面向已经在 Windows 上使用 Mihomo / Clash TUN 的用户。传统全局动态规则随持有会话的进程退出而释放；服务托管的应用保护与持久 Rule 边界不能靠退出托盘解除。请先在对应模式中关闭保护，必要时参见下文紧急恢复。

---

## 一、适用环境与已知限制

- **优先支持环境**：`Windows 11 x64` + `Windows PowerShell 5.1` + `Clash Verge Rev`（已启用 TUN，默认适配器名 `Meta`）。
- **其他客户端**：Mihomo Party、FlClash、Clash Nyanpasu 等支持代码在脚本中保留了兼容逻辑，但**未在本轮便携候选版中逐一完成实机闭环验收**；如使用便携版客户端或非默认路径，可通过本机新建 `client.local.json`（或命令行参数 `-MihomoConfig` / `-ClashExe`）显式指定，本压缩包默认不包含该文件。
- **公网 IPv6**：当前仍标记为 **`NOT_COVERED`**（缺少目标接口公网 IPv6 可达基线的实机断流验证）。
- **公开发行前待办**：仓库目前尚未包含 `LICENSE` 文件，正式公开发行前需先确认并补充开源许可证。

---

## 二、安全首次启动（必读）

出于管理员提权信任边界考虑，**切勿直接在「下载」「桌面」「文档」等普通用户可写目录中提权运行本工具**（入口脚本会主动拒绝从普通用户可写路径加载同目录代码）。

1. **从安装向导部署至受保护目录**
   比对随包提供的 SHA-256，再运行安装器，选择普通用户不可写的受保护路径，例如：
   `C:\Program Files\Mihomo-Kill-Switch`
2. **确认 Clash Verge Rev 已启动并开启 TUN**  
   确保 `Clash Verge Rev` 正在运行且 TUN（`Meta`）已启用。
3. **以管理员身份启动托盘**  
   右键「开始」菜单 → 打开**「终端（管理员）」**或**「Windows PowerShell（管理员）」**，执行：
   ```powershell
   C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\Mihomo-Kill-Switch\TrayEntry.ps1"
   ```
   入口脚本会在加载主程序前校验：解释器路径（必须为系统受保护的 Windows PowerShell 5.1）、管理员权限、当前目录与祖先目录链（无重解析点且无非管理员写入/删除权限），以及同目录依赖文件（含存在时的 `settings.json` 与 `client.local.json`）是否存在且无重解析点与非管理员写入权限（注：此处校验路径与 ACL 权限，不逐个校验文件内容哈希）。

---

## 三、开启保护、核对实际状态与退出恢复

1. **首次启动默认状态**：托盘启动后默认不会强行接管网络，界面清晰显示当前为**保护关闭**状态。
2. **手动开启保护**：在托盘界面中点击开启保护；开启后如遇异常或切换失败，界面会明确提示当前处于开启还是关闭状态。
   - 保护开启期间，托盘会禁用「重启托盘」操作，防止意外中断 WFP 会话导致短暂撤防。
   - 开机自启为可选项，同样受运行目录安全权限校验约束。
3. **从系统侧确认实际 WFP 规则状态**：  
   在管理员 PowerShell 中运行以下命令，可直接查询动态 WFP 子层是否真实生效：
   ```powershell
   C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\Mihomo-Kill-Switch\Clash-Kill-Switch.ps1" -Status
   ```
   - 返回 `ACTIVE`：表示本工具的动态 WFP 子层当前存在（最终防直连效果仍应通过实际断流测试验证）。
   - 返回 `OFF`：当前未存在该 WFP 子层。
4. **退出与恢复**：  
   分别关闭正在使用的全局、规则模式与应用保护，确认已关闭后再退出托盘。仅传统会话型全局规则会随会话退出释放；不要把退出托盘当作所有模式均已解除。

---

## 四、界面设置

在主窗口打开「界面设置」，选择显示语言、Windows 已安装的字体和字号。字体可用键盘输入名称查找，预览随选择更新，保存后下次启动应用。已选字体被卸载时使用推荐字体。

## 五、包内文件清单（白名单）

| 文件 | 作用 |
| --- | --- |
| `TrayEntry.ps1` | 托盘安全入口（校验 PowerShell 5.1 路径、管理员权限、目录/依赖 ACL 与重解析点） |
| `Clash-Kill-Switch.ps1` | 主控脚本（检测 Mihomo 控制器与 TUN、解析上游、构造保护参数） |
| `KillSwitch.cs` | WFP 动态会话与过滤规则实现 |
| `Tray.ps1` | 托盘 UI、状态提示、规则刷新与可选自启管理 |
| `MihomoGuard.ico` | 托盘图标 |
| `README.md` | 本使用说明 |
| `AppProtection.ps1` | 应用保护托盘集成 |
| `MihomoAppGuard.exe` | 应用保护服务及本地管理命令 |
| `verge-mihomo.exe` | 配套受管核心 |
| `managed-core.sha256` | 受管核心的预期 SHA-256 |

> 注：本压缩包按白名单打包，已排除本机 `settings.json`、`client.local.json`、任何订阅/YAML/密钥、抓包与验收日志、`Native-Claude-Guard` 以及旧版安装器与旧 VBS/CMD 快捷脚本。首次运行如需自定义开关，程序会在受保护目录内使用强默认配置。

---

## 六、应用保护（默认关闭）

应用保护与全局保护相互独立，需要在托盘「应用保护」页显式开启。开启后，仅所选程序被限制为只能经由本机专用受保护代理（`127.0.0.1:<端口>`）联网；未选择的程序保持原有的国内与局域网访问。全局保护的默认值与现有配置不受影响。

- **专用代理**：需将一份独立的 Mihomo 程序复制到安装目录的 `protected\` 下，并在 `%ProgramData%\MihomoKillSwitch\protected\` 放置仅管理员可写的配置；共享的 Clash Verge 核心不会被接受。专用副本须限制为管理员和 SYSTEM 可写、可执行。WFP 只允许该进程连接到配置的首跳地址、端口和协议。受保护的代理链应避免 DIRECT 回落。全局模式仍独立生效，可能阻断专用代理。
- **托管方式**：默认由 `MihomoAppGuard` 系统服务托管，托盘退出、服务重启或升级后规则仍保留；关闭服务托管后，规则随托盘退出立即失效。
- **状态**：分别显示「规则生效」「程序身份已校验」「代理路径已校验」，以及首跳与出口校验结果。出口校验取决于配置的探测目标和预期地址。
- **系统 DNS**：默认关闭。启用「保护系统 DNS」需要使用服务托管，并在专用 Mihomo 配置中监听 `127.0.0.1:53`。启用后，所有调用 Windows DNS Client 的应用都走该解析器，包括未选应用。解析器或上游故障期间，未缓存的系统查询可能失败。
- **紧急恢复**：管理员运行 `MihomoAppGuard.exe --emergency-remove`，可重复执行。
- 既往组件测试使用断网 Windows 客机和合成接收端，涉及 ChatGPT、Claude 的签名包身份、代理断流和恢复。这些组件记录不能代替本包的整体验收。真实出口、真实账户流量及加密信令中的地址数据未测量。测试方式见 `service/README.md` 与 `tests/guest/README.md`。
