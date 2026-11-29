# Windows Mihomo / Clash Kill Switch · 源码预览

这是一个使用 Windows Filtering Platform（WFP）限制直接出站连接的 Windows 托盘工具。本仓库公开 PowerShell 和 C# 源码，供审阅规则、客户端选择和托盘生命周期。当前没有便携 ZIP 或 Setup 发布。GitHub 的 **Download ZIP** 提供当前源码快照。

## 阅读入口

| 文件 | 内容 |
| --- | --- |
| [Clash-Kill-Switch.ps1](Clash-Kill-Switch.ps1) | 读取 Mihomo 控制器状态，选择 TUN 和上游，构造保护选项。 |
| [KillSwitch.cs](KillSwitch.cs) | 创建并管理动态 WFP 会话和过滤规则。 |
| [Tray.ps1](Tray.ps1) | 托盘状态、规则刷新、登录任务与重启处理。 |
| [TrayEntry.ps1](TrayEntry.ps1) | 托盘入口与启动错误处理。 |

保护依赖持有动态 WFP 会话的进程。进程退出时，Windows 会释放该会话的规则。此版在保护开启时禁用托盘重启。最高权限登录任务会加载磁盘脚本，维护这类任务时，入口及其依赖的写入权限都是信任边界。当前目录检查不能证明整条加载路径均受保护。

## 验证范围

| 对象 | 已有证据 |
| --- | --- |
| 本次预览 | 主脚本 SHA-256 前缀为 `D05AC44B`，托盘为 `B3E00D3E`。合入后有 PowerShell 语法检查记录，尚无这组源码的整机断流复测。 |
| 抓包判定 | 独立验收脚本 `13401038` 做过内存回归。只有以太网记录、目标 WLAN 无有效记录时，结果为 `INCONCLUSIVE`。这些用例检验抓包判定逻辑。 |
| 旧版有线 IPv4 / DNS | 在一台 Windows 机器上用旧验收脚本 `1CADF0C8` 做过断流和掉 TUN 测试。该记录只适用于当时受测组合。 |
| 公网 IPv6 | **`NOT_COVERED`**。当时的 WLAN 实测未取得可达的公网 IPv6 基线。 |
| Setup | 安装、升级失败回滚和卸载闭环仍未实测。 |

历史提交中的启动快捷脚本属于旧版本。当前没有供托盘“检查更新”功能下载的预览安装包。
