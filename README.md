# Mihomo Kill Switch v1.2.0

这是面向 Windows 的代理断流保护工具。它通过 Windows Filtering Platform（WFP）限制特定流量的直连路径。首次启动时保护处于关闭状态，应用级保护也需要单独启用。

## 安装与启动

1. 核对发布页提供的 SHA-256，再运行安装向导。建议使用默认的受保护安装目录。
2. 打开 Clash Verge Rev，确认 TUN 已正常运行。通过安装器创建的入口启动托盘，按 Windows 提示授权。
3. 在托盘选择 Global 或 Rule，再在 Clash Verge Rev 使用对应模式。查看托盘状态后再打开需要保护的应用。模式不一致时，联锁会保持阻断。
4. 如果需要保护指定应用，在「应用保护」中选择程序并配置独立的受保护代理和允许的首跳。确认程序身份、规则和代理监听均通过检查后再使用。

## Claude 专用浏览器

“Claude 域名拦截”在 Rule 模式下可选开启。共享核心会拒绝受控域名。需要从外链进入 Claude 时，可以安装专用 Firefox ESR，配置应用保护和独立代理，再按安装说明设置 Windows 的 HTTP 与 HTTPS 默认关联。由当前用户在 Windows 中确认默认关联。

专用 Firefox 下载失败时，本体仍可安装。遇到提示后，可检查网络再重试，或将 Mozilla 官方签名的 Windows x64 ESR MSI 命名为 `FirefoxESR-x64.msi`，放到安装器旁边后重新运行向导。

## 停用和卸载

先暂停受保护应用，再在托盘关闭模式保护和应用保护。服务托管的应用过滤与持久 Rule 边界会在托盘退出后继续生效。启用可选的系统 DNS 保护后，启动或代理故障期间，未缓存的 DNS 查询可能暂时失败。专用浏览器已注册为默认处理程序时，请先撤回对应关联，再卸载。普通入口不可用时，请参照随版的使用与应急恢复说明。

## 验收范围

实测环境为 Windows 11 x64、Windows PowerShell 5.1 和 Clash Verge Rev 2.5.10。证据按安装器 SHA-256 和测试夹具区分。真实公网出口、实际账号、其他浏览器和全部协议路径仍需独立验证。

安装器包含托盘、AppGuard、外链分派器、受管 Mihomo 核心及随附的第三方许可说明。Mihomo 的对应源码由发布资产提供。签名状态和版本验收范围以同一安装器哈希对应的发布记录为准。

## 安装文件

| 文件 | 用途 |
| --- | --- |
| `TrayEntry.ps1`、`Tray.ps1` | 托盘入口和模式管理 |
| `Clash-Kill-Switch.ps1`、`KillSwitch.cs` | WFP 模式保护 |
| `AppProtection.ps1`、`MihomoAppGuard.exe` | 应用级保护设置及服务 |
| `ClaudeWebLinkDispatcher.exe`、`ClaudeWebLinkDispatcher.sha256`、`Manage-Dispatcher.ps1` | Claude 外链分派及注册管理 |
| `ClaudeFirefox-policies.json`、`Install-ClaudeFirefox.ps1` | 专用 Firefox ESR 及其锁定策略 |
| `verge-mihomo.exe`、`managed-core.sha256` | 受管 Mihomo 核心及校验值 |
| `MIHOMO-LICENSE.txt`、`MIHOMO-NOTICE.md` | Mihomo 许可及对应源码说明 |
| `MihomoGuard.ico` | 应用图标 |

## 应急恢复

可以进入托盘时，优先在对应模式关闭保护，再检查网络。应用保护无法正常停用时，暂停受保护应用，在管理员 PowerShell 中进入安装目录，运行 `.MihomoAppGuard.exe --emergency-remove`，然后用 `.MihomoAppGuard.exe --status` 检查状态。该操作会移除应用保护及其负责的系统 DNS 策略，受保护应用可在网络恢复后重新启用保护。模式保护仍应通过托盘或配套恢复流程关闭。

## 许可证

项目本体按 GNU General Public License v3.0（GPL-3.0-only）授权，完整条款见随附的 LICENSE。受管 Mihomo 核心及其依赖的许可与对应源码说明见 MIHOMO-LICENSE.txt 和 MIHOMO-NOTICE.md。
