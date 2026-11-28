Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[Windows.Forms.Application]::EnableVisualStyles()

$savedSettings = Get-KillSwitchSettings
$state = @{
    Session         = $null
    Exiting         = $false
    ActiveSettings  = $null
    TunIfIndex      = [uint32]0
    TunChanged      = $false
    LastResult      = '尚无操作记录'
    UpstreamSummary = '点击开启或校验时解析当前固定节点'
    AuditSummary    = (Get-SublayerAuditSummary).Summary
}

$appName = 'Mihomo 断线保护'
$appVersion = '1.0.0'
$clientLabel = if ($MihomoConfig) { '通用 Mihomo 配置' } else { 'Clash Verge Rev' }
$form = [Windows.Forms.Form]::new()
$form.Text = $appName
$form.ClientSize = [Drawing.Size]::new(610, 456)
$form.StartPosition = 'CenterScreen'
$form.FormBorderStyle = 'FixedDialog'
$form.MaximizeBox = $false
$form.ShowInTaskbar = $false
$form.KeyPreview = $true
$form.Font = [Drawing.Font]::new('Microsoft YaHei UI', 9)
$form.AutoScaleMode = 'Font'
$form.AccessibleName = $appName
$detailsTip = [Windows.Forms.ToolTip]::new()
$appIconPath = Join-Path $PSScriptRoot 'MihomoGuard.ico'
$appIcon = if (Test-Path -LiteralPath $appIconPath -PathType Leaf) {
    [Drawing.Icon]::new($appIconPath)
}
$form.Icon = if ($appIcon) { $appIcon } else { [Drawing.SystemIcons]::Shield }

$titleLabel = [Windows.Forms.Label]::new()
$titleLabel.Text = $appName
$titleLabel.Font = [Drawing.Font]::new($form.Font.FontFamily, 18, [Drawing.FontStyle]::Bold)
$titleLabel.SetBounds(20, 13, 405, 33)
$form.Controls.Add($titleLabel)
$clientInfoLabel = [Windows.Forms.Label]::new()
$clientInfoLabel.Text = "$clientLabel · TUN $TunAlias"
$clientInfoLabel.AutoEllipsis = $true
$clientInfoLabel.ForeColor = [Drawing.SystemColors]::GrayText
$clientInfoLabel.SetBounds(22, 47, 440, 21)
$form.Controls.Add($clientInfoLabel)
$versionLabel = [Windows.Forms.Label]::new()
$versionLabel.Text = "v$appVersion"
$versionLabel.ForeColor = [Drawing.SystemColors]::GrayText
$versionLabel.TextAlign = 'MiddleRight'
$versionLabel.SetBounds(473, 25, 116, 19)
$form.Controls.Add($versionLabel)

$tabs = [Windows.Forms.TabControl]::new()
$tabs.SetBounds(20, 78, 570, 295)
$homePage = [Windows.Forms.TabPage]::new('保护')
$optionsPage = [Windows.Forms.TabPage]::new('防护选项')
$diagnosticsPage = [Windows.Forms.TabPage]::new('诊断')
foreach ($page in @($homePage, $optionsPage, $diagnosticsPage)) {
    $page.UseVisualStyleBackColor = $true
    $tabs.TabPages.Add($page)
}
$form.Controls.Add($tabs)

$statusGroup = [Windows.Forms.GroupBox]::new()
$statusGroup.Text = '当前状态'
$statusGroup.SetBounds(14, 12, 534, 153)
$homePage.Controls.Add($statusGroup)
$statusLabel = [Windows.Forms.Label]::new()
$statusLabel.Font = [Drawing.Font]::new($form.Font.FontFamily, 14, [Drawing.FontStyle]::Bold)
$statusLabel.SetBounds(16, 24, 502, 30)
$statusGroup.Controls.Add($statusLabel)
$statusHint = [Windows.Forms.Label]::new()
$statusHint.SetBounds(17, 61, 500, 41)
$statusGroup.Controls.Add($statusHint)
$upstreamLabel = [Windows.Forms.Label]::new()
$upstreamLabel.SetBounds(17, 112, 500, 24)
$statusGroup.Controls.Add($upstreamLabel)

$toggleBtn = [Windows.Forms.Button]::new()
$toggleBtn.Font = [Drawing.Font]::new($form.Font, [Drawing.FontStyle]::Bold)
$toggleBtn.SetBounds(14, 186, 164, 40)
$homePage.Controls.Add($toggleBtn)
$applyBtn = [Windows.Forms.Button]::new()
$applyBtn.SetBounds(199, 186, 164, 40)
$homePage.Controls.Add($applyBtn)
$hideBtn = [Windows.Forms.Button]::new()
$hideBtn.Text = '收起到托盘'
$hideBtn.SetBounds(384, 186, 164, 40)
$hideBtn.Add_Click({ $form.Hide() })
$homePage.Controls.Add($hideBtn)

$optsGroup = [Windows.Forms.Panel]::new()
$optsGroup.SetBounds(14, 8, 534, 247)
$optionsPage.Controls.Add($optsGroup)
$chkPinUpstream = [Windows.Forms.CheckBox]::new()
$chkPinUpstream.Text = '限制代理只连接已识别的上游 IP'
$chkPinUpstream.Checked = [bool]$savedSettings.PinUpstreamIps
$chkPinUpstream.SetBounds(3, 8, 520, 25)
$optsGroup.Controls.Add($chkPinUpstream)
$chkPacketLayer = [Windows.Forms.CheckBox]::new()
$chkPacketLayer.Text = '启用传输层和 IP 包层拦截'
$chkPacketLayer.Checked = ([bool]$savedSettings.PacketLayerLock -and $chkPinUpstream.Checked)
$chkPacketLayer.SetBounds(3, 42, 520, 25)
$optsGroup.Controls.Add($chkPacketLayer)
$packetHint = [Windows.Forms.Label]::new()
$packetHint.ForeColor = [Drawing.SystemColors]::GrayText
$packetHint.Text = '传输层和 IP 包层拦截需要锁定上游 IP。'
$packetHint.SetBounds(23, 71, 498, 20)
$optsGroup.Controls.Add($packetHint)
$chkBlockIpv6 = [Windows.Forms.CheckBox]::new()
$chkBlockIpv6.Text = '阻止物理网卡访问公网 IPv6'
$chkBlockIpv6.Checked = [bool]$savedSettings.BlockPhysicalIpv6
$chkBlockIpv6.SetBounds(3, 98, 520, 25)
$optsGroup.Controls.Add($chkBlockIpv6)
$chkAllowLan = [Windows.Forms.CheckBox]::new()
$chkAllowLan.Text = '允许局域网直连（仍拦截 53 端口 DNS）'
$chkAllowLan.Checked = [bool]$savedSettings.AllowLan
$chkAllowLan.SetBounds(3, 132, 520, 25)
$optsGroup.Controls.Add($chkAllowLan)
$extraLabel = [Windows.Forms.Label]::new()
$extraLabel.Text = '额外放行 IP / CIDR（可选，用逗号或空格分隔）'
$extraLabel.SetBounds(3, 165, 520, 20)
$optsGroup.Controls.Add($extraLabel)
$extraBox = [Windows.Forms.TextBox]::new()
$extraBox.Text = ($savedSettings.ExtraAllowedIps -join ', ')
$extraBox.SetBounds(3, 189, 524, 25)
$extraBox.AccessibleName = '额外放行 IP 或 CIDR'
$optsGroup.Controls.Add($extraBox)
$optionsApplyBtn = [Windows.Forms.Button]::new()
$optionsApplyBtn.Text = '应用更改'
$optionsApplyBtn.SetBounds(365, 218, 162, 28)
$optsGroup.Controls.Add($optionsApplyBtn)

$auditGroup = [Windows.Forms.GroupBox]::new()
$auditGroup.Text = '规则检查'
$auditGroup.SetBounds(14, 12, 534, 111)
$diagnosticsPage.Controls.Add($auditGroup)
$auditLabel = [Windows.Forms.Label]::new()
$auditLabel.SetBounds(15, 25, 505, 54)
$auditGroup.Controls.Add($auditLabel)
foreach ($label in @($statusLabel, $statusHint, $upstreamLabel, $auditLabel)) {
    $label.AutoEllipsis = $true
}
$validateBtn = [Windows.Forms.Button]::new()
$validateBtn.Text = '校验规则'
$validateBtn.SetBounds(14, 140, 164, 36)
$diagnosticsPage.Controls.Add($validateBtn)
$probeBtn = [Windows.Forms.Button]::new()
$probeBtn.SetBounds(199, 140, 164, 36)
$diagnosticsPage.Controls.Add($probeBtn)
$auditBtn = [Windows.Forms.Button]::new()
$auditBtn.Text = '刷新规则巡检'
$auditBtn.SetBounds(384, 140, 164, 36)
$diagnosticsPage.Controls.Add($auditBtn)
$copyBtn = [Windows.Forms.Button]::new()
$copyBtn.Text = '复制诊断信息'
$copyBtn.SetBounds(14, 200, 164, 32)
$diagnosticsPage.Controls.Add($copyBtn)

$progressLabel = [Windows.Forms.Label]::new()
$progressLabel.SetBounds(20, 389, 570, 24)
$progressLabel.AutoEllipsis = $true
$progressLabel.Text = '就绪'
$form.Controls.Add($progressLabel)
$progressBar = [Windows.Forms.ProgressBar]::new()
$progressBar.SetBounds(20, 421, 570, 14)
$progressBar.AccessibleName = '操作进度'
$progressBar.Visible = $false
$form.Controls.Add($progressBar)
$detailsTip.SetToolTip($hideBtn, '收起后，已开启的保护继续运行。')
$detailsTip.SetToolTip($validateBtn, '让 Windows 校验规则并回滚验证事务。')
$detailsTip.SetToolTip($probeBtn, '请求 Cloudflare 测试页，检查当前连接。')
$detailsTip.SetToolTip($copyBtn, '复制状态摘要和最近一次操作结果到剪贴板。')
function Show-ActionStage([string]$message) {
    $progressLabel.Text = $message
    $detailsTip.SetToolTip($progressLabel, $message)
    $progressLabel.Refresh()
    $progressBar.Refresh()
}

# --- Tray icon & context menu ---
$menu = [Windows.Forms.ContextMenuStrip]::new()
$openItem = $menu.Items.Add('打开控制面板')
$toggleItem = $menu.Items.Add('开启保护')
$applyItem = $menu.Items.Add('应用 / 刷新节点')
$probeItem = $menu.Items.Add('探活测试')
[void]$menu.Items.Add([Windows.Forms.ToolStripSeparator]::new())
$exitItem = $menu.Items.Add('退出')

$trayIcon = [Windows.Forms.NotifyIcon]::new()
$trayIcon.Icon = $form.Icon
$trayIcon.ContextMenuStrip = $menu
$pendingAction = @{ Pipeline = $null; Async = $null; Kind = $null; Settings = $null }

function Get-UiSelectedSettings {
    $extra = @($extraBox.Text -split '[,;\s]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
    [ordered]@{
        PinUpstreamIps    = $chkPinUpstream.Checked
        PacketLayerLock   = ($chkPacketLayer.Checked -and $chkPinUpstream.Checked)
        BlockPhysicalIpv6 = $chkBlockIpv6.Checked
        AllowLan          = $chkAllowLan.Checked
        BlockLanDns53     = $true
        ExtraAllowedIps   = $extra
    }
}

function Test-SettingsEqual([hashtable]$A, [hashtable]$B) {
    if ($null -eq $A -or $null -eq $B) { return $false }
    if ($A.PinUpstreamIps -ne $B.PinUpstreamIps) { return $false }
    if ($A.PacketLayerLock -ne $B.PacketLayerLock) { return $false }
    if ($A.BlockPhysicalIpv6 -ne $B.BlockPhysicalIpv6) { return $false }
    if ($A.AllowLan -ne $B.AllowLan) { return $false }
    if (($A.ExtraAllowedIps -join ',') -ne ($B.ExtraAllowedIps -join ',')) { return $false }
    return $true
}

function Update-UiDependencies {
    if (!$chkPinUpstream.Checked) {
        $chkPacketLayer.Checked = $false
        $chkPacketLayer.Enabled = $false
        $extraBox.Enabled = $false
    } else {
        $chkPacketLayer.Enabled = $true
        $extraBox.Enabled = $true
    }
}

function Update-TrayState {
    Update-UiDependencies
    $uiSettings = Get-UiSelectedSettings
    $hasProtection = $null -ne $state.Session
    $busy = $null -ne $pendingAction.Pipeline
    $dirty = $hasProtection -and !(Test-SettingsEqual $state.ActiveSettings $uiSettings)
    $applyBtn.Text = if ($dirty) { '应用更改' } else { '刷新节点' }
    $applyItem.Text = $applyBtn.Text
    $toggleBtn.Enabled = !$busy
    $toggleItem.Enabled = !$busy
    $applyBtn.Enabled = $hasProtection -and !$busy
    $applyItem.Enabled = $applyBtn.Enabled
    $optionsApplyBtn.Enabled = $dirty -and !$busy
    $validateBtn.Enabled = !$busy
    $probeBtn.Enabled = !$busy
    $probeItem.Enabled = !$busy
    $auditBtn.Enabled = !$busy
    $exitItem.Enabled = !$busy
    $optsGroup.Enabled = !$busy
    if ($hasProtection -or $busy) {
        $toggleBtn.FlatStyle = 'Standard'
        $toggleBtn.UseVisualStyleBackColor = $true
        $toggleBtn.ForeColor = [Drawing.SystemColors]::ControlText
    } else {
        $toggleBtn.FlatStyle = 'Flat'
        $toggleBtn.FlatAppearance.BorderSize = 0
        $toggleBtn.UseVisualStyleBackColor = $false
        $toggleBtn.BackColor = [Drawing.SystemColors]::Highlight
        $toggleBtn.ForeColor = [Drawing.SystemColors]::HighlightText
    }

    if ($busy) {
        $statusLabel.Text = '正在处理'
        $statusHint.Text = '请等待此操作结束。你仍可以收起窗口。'
        $statusLabel.ForeColor = [Drawing.SystemColors]::ControlText
        $detailsTip.SetToolTip($statusLabel, $statusLabel.Text)
        $trayIcon.Text = "$appName · 正在处理"
        return
    }
    if ($null -ne $state.Session) {
        $active = $state.ActiveSettings
        $isStrongest = $active.PinUpstreamIps -and $active.PacketLayerLock -and $active.BlockPhysicalIpv6 -and !$active.AllowLan
        $statusLabel.Text = if ($state.TunChanged) { 'TUN 需要刷新' } else { '保护已开启' }
        $statusHint.Text = if ($state.TunChanged) {
            "检测到 TUN 断开或重建。恢复后点「$($applyBtn.Text)」重新绑定。"
        } elseif ($dirty) {
            '当前仍使用原设置。点「应用更改」使新选项生效。'
        } elseif ($isStrongest) {
            '上游 IP 锁定、传输层与包层拦截、物理网卡 IPv6 限制均已开启。'
        } else {
            '使用自定义防护选项。可以在「防护选项」查看所选配置。'
        }
        $statusLabel.ForeColor = if ($state.TunChanged) {
            [Drawing.Color]::Firebrick
        } elseif ($dirty) {
            [Drawing.Color]::DarkOrange
        } else {
            [Drawing.Color]::DarkGreen
        }
        $toggleBtn.Text = '关闭保护'
        $probeBtn.Text = '测试当前连接'
        $detailsTip.SetToolTip($probeBtn, '通过当前 TUN 请求 Cloudflare，不切换保护规则。')
        $trayIcon.Text = if ($state.TunChanged) { "$appName · TUN 需要刷新" } else { "$appName · 保护已开启" }
    } else {
        $statusLabel.Text = '保护未开启'
        $statusHint.Text = '确认 Mihomo 的 TUN 已开启，再点「开启保护」。'
        $statusLabel.ForeColor = [Drawing.SystemColors]::ControlText
        $toggleBtn.Text = '开启保护'
        $probeBtn.Text = '测试开关'
        $detailsTip.SetToolTip($probeBtn, '通过 Cloudflare 检查开关前、临时开启时和恢复后的连接。')
        $trayIcon.Text = "$appName · 保护未开启"
    }
    $toggleItem.Text = $toggleBtn.Text
    $probeItem.Text = $probeBtn.Text
    $upstreamLabel.Text = '直拨上游：' + $state.UpstreamSummary
    $auditLabel.Text = '防火墙子层：' + $state.AuditSummary
    foreach ($label in @($statusLabel, $statusHint, $upstreamLabel, $auditLabel)) {
        $detailsTip.SetToolTip($label, $label.Text)
    }
}

function Save-UiPreferences {
    try {
        Save-KillSwitchSettings (Get-UiSelectedSettings)
    } catch {
        $progressLabel.ForeColor = [Drawing.Color]::Firebrick
        Show-ActionStage "设置未保存：$($_.Exception.Message)"
    }
}

$script:SuppressUiEvents = $false
$onOptionChanged = {
    if ($script:SuppressUiEvents) { return }
    $script:SuppressUiEvents = $true
    try {
        Update-UiDependencies
        Save-UiPreferences
        Update-TrayState
    } finally {
        $script:SuppressUiEvents = $false
    }
}
$chkPinUpstream.Add_CheckedChanged($onOptionChanged)
$chkPacketLayer.Add_CheckedChanged($onOptionChanged)
$chkBlockIpv6.Add_CheckedChanged($onOptionChanged)
$chkAllowLan.Add_CheckedChanged($onOptionChanged)
$extraBox.Add_TextChanged({ if (!$script:SuppressUiEvents) { Update-TrayState } })
$extraBox.Add_Leave({
    if (!$script:SuppressUiEvents -and $null -eq $pendingAction.Pipeline) {
        Save-UiPreferences
        Update-TrayState
    }
})

$showWindow = { $form.Show(); $form.WindowState = 'Normal'; $form.Activate() }

# The worker stays alive while protection holds its thread-owned mutex.
$workerState = @{ Session = $null; Lock = $null }
$workerLifetime = @{ Runspace = $null }
$coreScriptPath = Join-Path $PSScriptRoot 'Clash-Kill-Switch.ps1'

function Get-TrayWorker {
    if ($workerLifetime.Runspace) { return $workerLifetime.Runspace }

    $tokens = $null
    $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($coreScriptPath, [ref]$tokens, [ref]$errors)
    if ($errors) { throw 'Unable to parse the protection helpers.' }

    $initialState = [Management.Automation.Runspaces.InitialSessionState]::CreateDefault2()
    foreach ($definition in $ast.EndBlock.Statements) {
        if ($definition -is [Management.Automation.Language.FunctionDefinitionAst]) {
            $extent = $definition.Body.Extent.Text
            $body = $extent.Substring(1, $extent.Length - 2)
            if ($definition.Parameters) {
                $parameters = ($definition.Parameters | ForEach-Object { $_.Extent.Text }) -join ', '
                $body = "param($parameters)`n$body"
            }
            $initialState.Commands.Add([Management.Automation.Runspaces.SessionStateFunctionEntry]::new(
                $definition.Name, $body))
        }
    }
    $initialState.Variables.Add([Management.Automation.Runspaces.SessionStateVariableEntry]::new(
        'ErrorActionPreference', 'Stop', 'Propagate background errors'))
    $initialState.Variables.Add([Management.Automation.Runspaces.SessionStateVariableEntry]::new(
        'TrayWorkerState', $workerState, 'Current protection session and mutex'))
    foreach ($name in @('TunAlias', 'ClashExe', 'CageExe', 'MihomoConfig', 'ExplicitClashExe', 'ExplicitCageExe', 'SettingsPath')) {
        $initialState.Variables.Add([Management.Automation.Runspaces.SessionStateVariableEntry]::new(
            $name, (Get-Variable -Name $name -ValueOnly), 'Protection configuration'))
    }

    $runspace = [RunspaceFactory]::CreateRunspace($initialState)
    try {
        $runspace.ThreadOptions = 'ReuseThread'
        $runspace.Open()
        $workerLifetime.Runspace = $runspace
        return $runspace
    } catch {
        $runspace.Dispose()
        throw
    }
}

function Close-IdleTrayWorker {
    if ($workerLifetime.Runspace -and !$workerState.Session -and !$workerState.Lock) {
        $workerLifetime.Runspace.Dispose()
        $workerLifetime.Runspace = $null
    }
}
$runWorkerAction = {
    param($kind, $settings)
    $result = @{ Started = $null; Audit = $null; Message = $null; Warning = $false }
    switch ($kind) {
        'Enable' {
            Save-KillSwitchSettings $settings
            $held = Enter-NamedMutex 'Global\ClashManualKillSwitch' 'The kill switch is already running.'
            try { $result.Started = Start-Protection $false $settings -1 }
            catch { Exit-NamedMutex $held; throw }
            $TrayWorkerState.Session = $result.Started.Session
            $TrayWorkerState.Lock = $held
        }
        'Disable' {
            try {
                if ($null -ne $TrayWorkerState.Session) { $TrayWorkerState.Session.Dispose() }
            } finally {
                $TrayWorkerState.Session = $null
                $held = $TrayWorkerState.Lock
                $TrayWorkerState.Lock = $null
                Exit-NamedMutex $held
            }
        }
        'Refresh' {
            Save-KillSwitchSettings $settings
            $old = $TrayWorkerState.Session
            $nextSlot = if ($old.ActiveSlot -eq 0) { 1 } else { 0 }
            # Commit the new filters before closing the old WFP session.
            $result.Started = Start-Protection $false $settings $nextSlot
            $TrayWorkerState.Session = $result.Started.Session
            $old.Dispose()
        }
        'Validate' {
            Save-KillSwitchSettings $settings
            $res = Start-Protection $true $settings -1
            $res.Session.Dispose()
            $result.Message = "校验通过：Windows 已接受规则并回滚事务。`n上游：$($res.UpstreamSummary)"
        }
        'Probe' {
            if ($null -eq $TrayWorkerState.Session) {
                $result.Message = Invoke-ProtectionProbe $settings
            } else {
                & curl.exe -q -4 --noproxy '*' --connect-timeout 2 --max-time 3 --silent --fail 'https://www.cloudflare.com/cdn-cgi/trace' | Out-Null
                $result.Warning = $LASTEXITCODE -ne 0
                $result.Message = if ($result.Warning) { "TUN HTTPS 探活失败（Exit=$LASTEXITCODE）。" } else { 'TUN HTTPS 探活正常。' }
            }
        }
    }
    if ($kind -ne 'Disable') {
        try { $result.Audit = (Get-SublayerAuditSummary).Summary }
        catch { $result.Audit = "巡检暂不可用：$($_.Exception.Message)" }
    }
    $result
}

$actionTimer = [Windows.Forms.Timer]::new()
$actionTimer.Interval = 35
$progressDismissTimer = [Windows.Forms.Timer]::new()
$progressDismissTimer.Interval = 650
$progressDismissTimer.Add_Tick({
    $progressDismissTimer.Stop()
    $progressBar.Visible = $false
})

function Queue-UiAction([string]$kind, [string]$caption) {
    if ($null -ne $pendingAction.Pipeline) { return }
    $settings = Get-UiSelectedSettings
    $pipeline = [PowerShell]::Create()
    try {
        $pipeline.Runspace = Get-TrayWorker
        [void]$pipeline.AddScript($runWorkerAction.ToString()).AddArgument($kind).AddArgument($settings)
        $async = $pipeline.BeginInvoke()
    } catch {
        $pipeline.Dispose()
        Close-IdleTrayWorker
        [void][Windows.Forms.MessageBox]::Show($_.Exception.Message, 'Clash Kill Switch', 'OK', 'Error')
        return
    }
    $progressDismissTimer.Stop()
    $pendingAction.Pipeline = $pipeline
    $pendingAction.Async = $async
    $pendingAction.Kind = $kind
    $pendingAction.Settings = $settings
    Update-TrayState
    $progressLabel.ForeColor = [Drawing.SystemColors]::ControlText
    $progressLabel.Visible = $true
    $progressBar.Style = 'Marquee'
    $progressBar.MarqueeAnimationSpeed = 30
    $progressBar.Visible = $true
    Show-ActionStage $caption
    $actionTimer.Start()
}

$actionTimer.Add_Tick({
    if (!$pendingAction.Async.IsCompleted) { return }
    $actionTimer.Stop()
    $pipeline = $pendingAction.Pipeline
    $kind = $pendingAction.Kind
    $result = $null
    $failure = $null
    try {
        $items = $pipeline.EndInvoke($pendingAction.Async)
        if ($pipeline.HadErrors) { throw [string]$pipeline.Streams.Error[0] }
        $result = $items[-1]
        if ($result.Started) {
            $state.ActiveSettings = $pendingAction.Settings
            $state.TunIfIndex = $result.Started.TunIfIndex
            $state.TunChanged = $false
            $state.UpstreamSummary = $result.Started.UpstreamSummary
        }
        if ($result.Audit) { $state.AuditSummary = $result.Audit }
    } catch {
        $failure = $_.Exception.Message
    } finally {
        $state.Session = $workerState.Session
        if ($null -eq $state.Session) {
            $state.ActiveSettings = $null
            $state.TunIfIndex = [uint32]0
            $state.TunChanged = $false
        }
        $pipeline.Dispose()
        $pendingAction.Pipeline = $null
        $pendingAction.Async = $null
        Close-IdleTrayWorker
        $tunTimer.Enabled = $null -ne $state.Session
        $progressBar.MarqueeAnimationSpeed = 0
        if ($failure) {
            $progressBar.Visible = $false
            $progressLabel.ForeColor = [Drawing.Color]::Firebrick
            $state.LastResult = "操作失败：$failure"
            Show-ActionStage $state.LastResult
        } else {
            $progressBar.Style = 'Continuous'
            $progressBar.Value = $progressBar.Maximum
            $message = switch ($kind) {
                'Enable' { '已开启保护。' }
                'Disable' { '已关闭保护。' }
                'Refresh' { '已应用设置并刷新节点。' }
                'Audit' { '已更新子层巡检。' }
                default { ($result.Message -replace '\r?\n', '  ') }
            }
            if ($result.Warning) { $progressLabel.ForeColor = [Drawing.Color]::DarkOrange }
            $state.LastResult = $message
            Show-ActionStage $state.LastResult
            $progressDismissTimer.Start()
        }
        Update-TrayState
    }
    if ($failure) {
        [void][Windows.Forms.MessageBox]::Show($failure, 'Clash Kill Switch', 'OK', 'Error')
    }
})

$toggleAction = {
    if ($null -eq $state.Session) { Queue-UiAction 'Enable' '正在检查 TUN、解析节点并安装规则…' }
    else { Queue-UiAction 'Disable' '正在撤销防护规则…' }
}
$refreshAction = {
    if ($null -ne $state.Session) { Queue-UiAction 'Refresh' '正在解析节点并更新规则…' }
}
$toggleBtn.Add_Click($toggleAction)
$toggleItem.Add_Click($toggleAction)
$applyBtn.Add_Click($refreshAction)
$applyItem.Add_Click($refreshAction)
$optionsApplyBtn.Add_Click($refreshAction)
$validateBtn.Add_Click({ Queue-UiAction 'Validate' '正在校验规则…' })
$probeBtn.Add_Click({ Queue-UiAction 'Probe' '正在检查 HTTPS 连通性…' })
$probeItem.Add_Click({ & $showWindow; $tabs.SelectedTab = $diagnosticsPage; Queue-UiAction 'Probe' '正在检查 HTTPS 连通性…' })
$auditBtn.Add_Click({ Queue-UiAction 'Audit' '正在读取防火墙子层…' })
$openItem.Add_Click($showWindow)
$trayIcon.Add_DoubleClick($showWindow)
$form.Add_KeyDown({
    param($sender, $eventArgs)
    if ($eventArgs.KeyCode -eq 'Escape') {
        $eventArgs.SuppressKeyPress = $true
        $form.Hide()
    }
})
$copyBtn.Add_Click({
    try {
        $report = @("$appName v$appVersion", $clientLabel, $statusLabel.Text, $upstreamLabel.Text, $auditLabel.Text, $state.LastResult)
        [Windows.Forms.Clipboard]::SetText(($report -join [Environment]::NewLine))
        $progressLabel.ForeColor = [Drawing.SystemColors]::ControlText
        Show-ActionStage '诊断摘要已复制。'
    } catch {
        [void][Windows.Forms.MessageBox]::Show($_.Exception.Message, $appName, 'OK', 'Warning')
    }
})
$exitItem.Add_Click({
    if ($state.Session -and [Windows.Forms.MessageBox]::Show(
            '退出后将撤销本工具的断线保护。确定退出吗？', $appName, 'YesNo', 'Warning',
            'Button2') -ne 'Yes') { return }
    $state.Exiting = $true
    $form.Close()
})
$form.Add_FormClosing({
    param($sender, $eventArgs)
    if (!$state.Exiting -and $eventArgs.CloseReason -eq 'UserClosing') {
        $eventArgs.Cancel = $true
        $form.Hide()
    }
})

# Read-only watcher: alerts user if Meta TUN disappears or changes ifIndex while protection is active.
$tunTimer = [Windows.Forms.Timer]::new()
$tunTimer.Interval = 3000
$tunTimer.Add_Tick({
    if ($null -ne $pendingAction.Pipeline -or $null -eq $state.Session -or $state.TunIfIndex -eq 0) { return }
    try {
        $cur = [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
            Where-Object Name -eq $TunAlias | Select-Object -First 1
        $ipv4 = if ($cur) { $cur.GetIPProperties().GetIPv4Properties() }
        $changedNow = ($null -eq $ipv4 -or $cur.OperationalStatus -ne 'Up' -or
            [uint32]$ipv4.Index -ne $state.TunIfIndex)
    } catch [Net.NetworkInformation.NetworkInformationException] {
        $changedNow = $true
    }
    if ($changedNow -ne $state.TunChanged) {
        $state.TunChanged = $changedNow
        Update-TrayState
        if ($changedNow -and !$form.Visible) {
            $trayIcon.ShowBalloonTip(4500, $appName, 'TUN 已断开或重建。恢复后打开面板刷新节点。', 'Warning')
        }
    }
})

try {
    Update-TrayState
    $trayIcon.Visible = $true
    [Windows.Forms.Application]::Run($form)
} finally {
    $progressDismissTimer.Stop()
    $progressDismissTimer.Dispose()
    $actionTimer.Stop()
    $actionTimer.Dispose()
    $tunTimer.Stop()
    $tunTimer.Dispose()
    $trayIcon.Visible = $false
    $trayIcon.Dispose()
    if ($appIcon) { $appIcon.Dispose() }
    $menu.Dispose()
    $detailsTip.Dispose()
    $form.Dispose()
    try {
        if ($pendingAction.Pipeline) {
            try { [void]$pendingAction.Pipeline.EndInvoke($pendingAction.Async) }
            catch { }
            finally { $pendingAction.Pipeline.Dispose() }
        }
        if ($workerLifetime.Runspace) {
            $cleanup = [PowerShell]::Create()
            $cleanup.Runspace = $workerLifetime.Runspace
            try {
                [void]$cleanup.AddScript($runWorkerAction.ToString()).AddArgument('Disable').AddArgument($null).Invoke()
                if ($cleanup.HadErrors) { throw [string]$cleanup.Streams.Error[0] }
            } finally { $cleanup.Dispose() }
        }
    } finally {
        if ($workerLifetime.Runspace) { $workerLifetime.Runspace.Dispose() }
    }
}
