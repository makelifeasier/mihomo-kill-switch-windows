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
    UpstreamSummary = '点击开启或校验时解析当前固定节点'
    AuditSummary    = (Get-SublayerAuditSummary).Summary
}

$form = [Windows.Forms.Form]::new()
$form.Text = 'Clash Kill Switch - 最强防护控制面板'
$form.ClientSize = [Drawing.Size]::new(540, 476)
$form.StartPosition = 'CenterScreen'
$form.FormBorderStyle = 'FixedDialog'
$form.MaximizeBox = $false
$form.ShowInTaskbar = $false
$form.KeyPreview = $true
$form.Font = [Drawing.Font]::new('Microsoft YaHei UI', 9)
$form.AutoScaleMode = 'Font'
$detailsTip = [Windows.Forms.ToolTip]::new()

# --- Status card ---
$statusGroup = [Windows.Forms.GroupBox]::new()
$statusGroup.Text = '当前防护状态'
$statusGroup.SetBounds(14, 10, 512, 104)
$form.Controls.Add($statusGroup)

$statusLabel = [Windows.Forms.Label]::new()
$statusLabel.Font = [Drawing.Font]::new('Microsoft YaHei UI', 10.5, [Drawing.FontStyle]::Bold)
$statusLabel.SetBounds(12, 22, 488, 24)
$statusGroup.Controls.Add($statusLabel)

$upstreamLabel = [Windows.Forms.Label]::new()
$upstreamLabel.SetBounds(12, 48, 488, 22)
$statusGroup.Controls.Add($upstreamLabel)

$auditLabel = [Windows.Forms.Label]::new()
$auditLabel.SetBounds(12, 72, 488, 22)
$statusGroup.Controls.Add($auditLabel)
foreach ($label in @($statusLabel, $upstreamLabel, $auditLabel)) {
    $label.AutoEllipsis = $true
}

# --- Feature toggles card ---
$optsGroup = [Windows.Forms.GroupBox]::new()
$optsGroup.Text = '防护选项'
$optsGroup.SetBounds(14, 122, 512, 206)
$form.Controls.Add($optsGroup)

$chkPinUpstream = [Windows.Forms.CheckBox]::new()
$chkPinUpstream.Text = '锁定代理直拨的上游 IP'
$chkPinUpstream.Checked = [bool]$savedSettings.PinUpstreamIps
$chkPinUpstream.SetBounds(12, 24, 388, 24)
$optsGroup.Controls.Add($chkPinUpstream)

$chkPacketLayer = [Windows.Forms.CheckBox]::new()
$chkPacketLayer.Text = '启用传输层和 IP 包层拦截'
$chkPacketLayer.Checked = ([bool]$savedSettings.PacketLayerLock -and $chkPinUpstream.Checked)
$chkPacketLayer.SetBounds(12, 52, 388, 24)
$optsGroup.Controls.Add($chkPacketLayer)

$packetHint = [Windows.Forms.Label]::new()
$packetHint.ForeColor = [Drawing.SystemColors]::GrayText
$packetHint.Text = '启用包层拦截前，需要先锁定上游 IP。'
$packetHint.SetBounds(12, 78, 388, 18)
$optsGroup.Controls.Add($packetHint)

$chkBlockIpv6 = [Windows.Forms.CheckBox]::new()
$chkBlockIpv6.Text = '阻止物理网卡访问公网 IPv6'
$chkBlockIpv6.Checked = [bool]$savedSettings.BlockPhysicalIpv6
$chkBlockIpv6.SetBounds(12, 100, 388, 24)
$optsGroup.Controls.Add($chkBlockIpv6)

$chkAllowLan = [Windows.Forms.CheckBox]::new()
$chkAllowLan.Text = '允许局域网直连（仍拦截 53 端口 DNS）'
$chkAllowLan.Checked = [bool]$savedSettings.AllowLan
$chkAllowLan.SetBounds(12, 128, 388, 24)
$optsGroup.Controls.Add($chkAllowLan)

$extraLabel = [Windows.Forms.Label]::new()
$extraLabel.Text = '额外白名单 IP/CIDR（可选，如 Cage 独立上游，逗号分隔）：'
$extraLabel.SetBounds(12, 158, 388, 18)
$optsGroup.Controls.Add($extraLabel)

$extraBox = [Windows.Forms.TextBox]::new()
$extraBox.Text = ($savedSettings.ExtraAllowedIps -join ', ')
$extraBox.SetBounds(14, 177, 484, 22)
$optsGroup.Controls.Add($extraBox)

# --- Action buttons ---
$toggleBtn = [Windows.Forms.Button]::new()
$toggleBtn.SetBounds(14, 338, 160, 34)
$form.Controls.Add($toggleBtn)

$applyBtn = [Windows.Forms.Button]::new()
$applyBtn.Text = '应用 / 刷新节点'
$applyBtn.SetBounds(190, 338, 160, 34)
$form.Controls.Add($applyBtn)

$hideBtn = [Windows.Forms.Button]::new()
$hideBtn.Text = '隐藏到托盘'
$hideBtn.SetBounds(366, 338, 160, 34)
$hideBtn.Add_Click({ $form.Hide() })
$form.Controls.Add($hideBtn)

$validateBtn = [Windows.Forms.Button]::new()
$validateBtn.Text = '校验规则'
$validateBtn.SetBounds(14, 382, 160, 32)
$form.Controls.Add($validateBtn)

$probeBtn = [Windows.Forms.Button]::new()
$probeBtn.Text = '探活测试'
$probeBtn.SetBounds(190, 382, 160, 32)
$form.Controls.Add($probeBtn)

$auditBtn = [Windows.Forms.Button]::new()
$auditBtn.Text = '刷新子层巡检'
$auditBtn.SetBounds(366, 382, 160, 32)
$form.Controls.Add($auditBtn)

$progressLabel = [Windows.Forms.Label]::new()
$progressLabel.SetBounds(14, 423, 512, 20)
$progressLabel.AutoEllipsis = $true
$progressLabel.Visible = $false
$form.Controls.Add($progressLabel)
$progressBar = [Windows.Forms.ProgressBar]::new()
$progressBar.SetBounds(14, 445, 512, 16)
$progressBar.AccessibleName = '操作进度'
$progressBar.Visible = $false
$form.Controls.Add($progressBar)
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
$exitItem = $menu.Items.Add('退出并撤除全部规则')

$trayIcon = [Windows.Forms.NotifyIcon]::new()
$trayIcon.Icon = [Drawing.SystemIcons]::Shield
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
    $validateBtn.Enabled = !$busy
    $probeBtn.Enabled = !$busy
    $probeItem.Enabled = !$busy
    $auditBtn.Enabled = !$busy
    $exitItem.Enabled = !$busy
    $optsGroup.Enabled = !$busy

    if ($busy) {
        $statusLabel.Text = '正在处理，请稍候…'
        $statusLabel.ForeColor = [Drawing.SystemColors]::ControlText
        $detailsTip.SetToolTip($statusLabel, $statusLabel.Text)
        $trayIcon.Text = 'Clash Kill Switch | 正在处理'
        return
    }
    if ($null -ne $state.Session) {
        $active = $state.ActiveSettings
        $isStrongest = $active.PinUpstreamIps -and $active.PacketLayerLock -and $active.BlockPhysicalIpv6 -and !$active.AllowLan
        $statusLabel.Text = if ($state.TunChanged) {
            "TUN 已变化或断开。恢复后请点「$($applyBtn.Text)」。"
        } elseif ($dirty) {
            '保护正使用原设置，点击「应用更改」使新选项生效。'
        } elseif ($isStrongest) {
            '保护状态：最强防护运行中'
        } else {
            '保护状态：已开启（自定义防护组合）'
        }
        $statusLabel.ForeColor = if ($state.TunChanged) {
            [Drawing.Color]::Firebrick
        } elseif ($dirty) {
            [Drawing.Color]::DarkOrange
        } else {
            [Drawing.Color]::DarkGreen
        }
        $toggleBtn.Text = '关闭保护'
        $probeBtn.Text = '当前状态探活'
        $trayIcon.Text = if ($state.TunChanged) { 'Clash Kill Switch | TUN 已变化，请刷新' } else { 'Clash Kill Switch | 运行中' }
    } else {
        $statusLabel.Text = '保护未开启。所选选项将在开启时使用。'
        $statusLabel.ForeColor = [Drawing.SystemColors]::ControlText
        $toggleBtn.Text = '开启保护'
        $probeBtn.Text = '探活测试'
        $trayIcon.Text = 'Clash Kill Switch | 未开启'
    }
    $toggleItem.Text = $toggleBtn.Text
    $probeItem.Text = $probeBtn.Text
    $upstreamLabel.Text = '上游出口：' + $state.UpstreamSummary
    $auditLabel.Text = '子层巡检：' + $state.AuditSummary
    foreach ($label in @($statusLabel, $upstreamLabel, $auditLabel)) {
        $detailsTip.SetToolTip($label, $label.Text)
    }
}

$script:SuppressUiEvents = $false
$onOptionChanged = {
    if ($script:SuppressUiEvents) { return }
    $script:SuppressUiEvents = $true
    try {
        Update-UiDependencies
        Save-KillSwitchSettings (Get-UiSelectedSettings)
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
        Save-KillSwitchSettings (Get-UiSelectedSettings)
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
            Show-ActionStage "操作失败：$failure"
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
            Show-ActionStage $message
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
$validateBtn.Add_Click({ Queue-UiAction 'Validate' '正在校验规则…' })
$probeBtn.Add_Click({ Queue-UiAction 'Probe' '正在检查 HTTPS 连通性…' })
$probeItem.Add_Click({ & $showWindow; Queue-UiAction 'Probe' '正在检查 HTTPS 连通性…' })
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
$exitItem.Add_Click({ $state.Exiting = $true; $form.Close() })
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
