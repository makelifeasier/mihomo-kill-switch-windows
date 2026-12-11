param(
    [switch]$AutoEnable
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms

try {
    # 1. Verify Windows PowerShell 5.1 system interpreter path
    $expectedPs = [System.IO.Path]::GetFullPath((Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'))
    $actualPs = [System.IO.Path]::GetFullPath([System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName)
    if ($actualPs -ine $expectedPs) {
        throw "拒绝启动：必须使用系统受保护的 Windows PowerShell 5.1 ($expectedPs) 运行，当前解释器为 $actualPs。"
    }
    $psItem = Get-Item -LiteralPath $actualPs -Force
    if (($psItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "拒绝启动：PowerShell 解释器路径包含重解析点 ($actualPs)。"
    }

    # 2. Verify Administrator privilege (never self-elevate from an untrusted directory)
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "请先将本程序目录复制到受保护位置（例如 C:\Program Files\Mihomo-Kill-Switch），再以「管理员身份」打开 Windows PowerShell 5.1 运行 TrayEntry.ps1。"
    }

    # 3. Verify entry script, directory, co-located dependencies, and ancestor chain
    $allowedSids = @(
        'S-1-5-18',
        'S-1-5-32-544',
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    )
    $leafWriteMask = [System.Security.AccessControl.FileSystemRights]::WriteData -bor
                     [System.Security.AccessControl.FileSystemRights]::AppendData -bor
                     [System.Security.AccessControl.FileSystemRights]::WriteAttributes -bor
                     [System.Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor
                     [System.Security.AccessControl.FileSystemRights]::Delete -bor
                     [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
                     [System.Security.AccessControl.FileSystemRights]::TakeOwnership -bor
                     [System.Security.AccessControl.FileSystemRights]::ChangePermissions
    $ancestorDangerMask = [System.Security.AccessControl.FileSystemRights]::Delete -bor
                          [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
                          [System.Security.AccessControl.FileSystemRights]::TakeOwnership -bor
                          [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
                          [System.Security.AccessControl.FileSystemRights]::WriteAttributes -bor
                          [System.Security.AccessControl.FileSystemRights]::WriteExtendedAttributes

    $targets = @(
        $PSScriptRoot,
        (Join-Path $PSScriptRoot 'TrayEntry.ps1'),
        (Join-Path $PSScriptRoot 'Clash-Kill-Switch.ps1'),
        (Join-Path $PSScriptRoot 'Tray.ps1'),
        (Join-Path $PSScriptRoot 'KillSwitch.cs'),
        (Join-Path $PSScriptRoot 'MihomoGuard.ico')
    )
    $settingsPath = Join-Path $PSScriptRoot 'settings.json'
    if (Test-Path -LiteralPath $settingsPath) { $targets += $settingsPath }
    $clientLocalPath = Join-Path $PSScriptRoot 'client.local.json'
    if (Test-Path -LiteralPath $clientLocalPath) { $targets += $clientLocalPath }
    # Optional Application Protection components are loaded or executed elevated when present.
    foreach ($optional in @('AppProtection.ps1', 'MihomoAppGuard.exe', 'managed-core.sha256')) {
        $optionalPath = Join-Path $PSScriptRoot $optional
        if (Test-Path -LiteralPath $optionalPath) { $targets += $optionalPath }
    }

    foreach ($t in $targets) {
        if (-not (Test-Path -LiteralPath $t)) {
            throw "缺少必要运行文件：$t"
        }
        $cur = Get-Item -LiteralPath $t -Force
        $depth = 0
        while ($null -ne $cur) {
            if (($cur.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "拒绝高权限启动：路径包含重解析点 ($($cur.FullName))。"
            }
            $acl = Get-Acl -LiteralPath $cur.FullName
            $isLeafOrParent = $depth -lt 2
            $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier])
            if (!$owner -or $allowedSids -notcontains $owner.Value) {
                throw "拒绝高权限启动：$($cur.FullName) 的所有者必须是 SYSTEM、Administrators 或 TrustedInstaller。"
            }
            $mask = if ($isLeafOrParent) { $leafWriteMask } else { $ancestorDangerMask }
            foreach ($ace in $acl.Access) {
                if ($ace.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
                if (($ace.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
                if (([int64]$ace.FileSystemRights -band [int64]$mask) -eq 0) { continue }
                $sid = try { $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { '' }
                if ($allowedSids -notcontains $sid) {
                    throw "拒绝从普通用户可写目录提权运行：$($cur.FullName) 存在非管理员写入/删除权限。请将整个文件夹复制到受保护目录（如 C:\Program Files\Mihomo-Kill-Switch）后再启动。"
                }
            }
            $depth++
            $cur = if ($cur.PSIsContainer) { $cur.Parent } else { $cur.Directory }
        }
    }

    & (Join-Path $PSScriptRoot 'Clash-Kill-Switch.ps1') -Tray -AutoEnable:$AutoEnable
} catch {
    [void][Windows.Forms.MessageBox]::Show($_.Exception.Message, 'Mihomo Kill Switch', 'OK', 'Error')
    exit 1
}
