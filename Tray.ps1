param(
    [switch]$AutoEnable
)

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
if (!('MihomoTrayDisplay' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class MihomoTrayDisplay {
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [DllImport("dwmapi.dll")]
    public static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);
}
'@
}
[void][MihomoTrayDisplay]::SetProcessDPIAware()
[Windows.Forms.Application]::EnableVisualStyles()
[Windows.Forms.Application]::SetCompatibleTextRenderingDefault($false)

$appearanceKey = 'HKCU:\Software\MihomoKillSwitch\Appearance'
$languageChoices = @('system', 'zh-CN', 'en-US')
$installedFonts = [Drawing.Text.InstalledFontCollection]::new()
try {
    $fontNames = foreach ($fontFamily in $installedFonts.Families) {
        try { $fontFamily.Name } finally { $fontFamily.Dispose() }
    }
    $fontChoices = @('system') + @($fontNames | Where-Object { $_ -and $_ -ne 'system' } | Sort-Object -Unique)
} finally {
    $installedFonts.Dispose()
}
$fontSizes = @(9, 10, 11)
$appearance = @{ Language = 'system'; Font = 'system'; Size = 10 }
try {
    $savedAppearance = (Get-ItemPropertyValue -LiteralPath $appearanceKey -Name 'Preferences' -ErrorAction Stop) | ConvertFrom-Json
    if ($savedAppearance.Language -in $languageChoices) { $appearance.Language = $savedAppearance.Language }
    $installedName = $fontChoices | Where-Object { $_ -eq $savedAppearance.Font } | Select-Object -First 1
    if ($installedName) { $appearance.Font = $installedName }
    if ($savedAppearance.Size -in $fontSizes) { $appearance.Size = [int]$savedAppearance.Size }
} catch { }
$systemIsZh = [Globalization.CultureInfo]::CurrentUICulture.Name.StartsWith('zh', [StringComparison]::OrdinalIgnoreCase)
$script:IsZh = $appearance.Language -eq 'zh-CN' -or ($appearance.Language -eq 'system' -and $systemIsZh)
function T([string]$zh, [string]$en) { if ($script:IsZh) { return $zh } else { return $en } }

function Format-TrayUpstream([string]$summary) {
    if ($script:IsZh) {
        if ($summary -match '^Locked (\d+) host\(s\) -> (\d+) IPv4 / (\d+) IPv6 \(IPs not logged\)$') {
            return "已锁定 $($Matches[1]) 个主机 → $($Matches[2]) 个 IPv4 / $($Matches[3]) 个 IPv6（不记录 IP）"
        }
        if ($summary -eq 'Unpinned (all proxy core destinations allowed)') {
            return '未锁定（允许代理核心访问任意目标）'
        }
    }
    return $summary
}

function New-AppearanceFont([string]$family, [single]$size, [bool]$useChinese, [Drawing.FontStyle]$style = 'Regular') {
    if ($family -eq 'system') { $family = if ($useChinese) { 'Microsoft YaHei UI' } else { 'Segoe UI' } }
    try {
        $typeface = [Drawing.FontFamily]::new($family)
        try {
            foreach ($candidate in @($style, [Drawing.FontStyle]::Regular, [Drawing.FontStyle]::Bold, [Drawing.FontStyle]::Italic, 'Bold, Italic')) {
                if ($typeface.IsStyleAvailable([Drawing.FontStyle]$candidate)) {
                    return [Drawing.Font]::new($family, $size, [Drawing.FontStyle]$candidate)
                }
            }
        } finally { $typeface.Dispose() }
    } catch [System.ArgumentException] { }
    return [Drawing.Font]::new([Drawing.SystemFonts]::MessageBoxFont.FontFamily.Name, $size)
}
$savedSettings = Get-KillSwitchSettings
$state = @{
    Session               = $null
    Exiting               = $false
    ActiveSettings        = $null
    TunIfIndex            = [uint32]0
    TunChanged            = $false
    UpstreamFingerprint   = ''
    ControllerDrift       = $false
    ControllerDriftReason = ''
    ControllerCheckTick   = 0
    SessionGeneration     = 0
    ModeProtection        = $null
    ModeTransitionHold    = $null
    LastResult            = (T '尚无操作记录' 'No actions yet')
    UpstreamSummary       = (T '点击开启或校验时解析当前固定节点' 'Resolved when protection is enabled or validated')
    AuditSummary          = (Get-SublayerAuditSummary -Chinese:$script:IsZh).Summary
}

$appName = T 'Mihomo 断线保护' 'Mihomo Kill Switch'
$appVersion = '1.2.0'
$clientLabel = if ($MihomoConfig) {
    T '通用 Mihomo 配置' 'Custom Mihomo Config'
} elseif (Test-Path -LiteralPath (Join-Path $env:APPDATA 'mihomo-party')) {
    if (Test-Path -LiteralPath (Join-Path $env:APPDATA 'io.github.clash-verge-rev.clash-verge-rev')) { 'Clash Verge Rev' } else { 'Mihomo Party' }
} elseif (Test-Path -LiteralPath (Join-Path $env:APPDATA 'FlClash')) {
    'FlClash'
} elseif (Test-Path -LiteralPath (Join-Path $env:APPDATA 'clash-nyanpasu')) {
    'Clash Nyanpasu'
} else {
    'Clash Verge Rev / Mihomo'
}
$winBg = [Drawing.Color]::FromArgb(243, 243, 243)
$cardBg = [Drawing.Color]::White
$cardBorder = [Drawing.Color]::FromArgb(226, 226, 226)
$btnBorder = [Drawing.Color]::FromArgb(209, 209, 209)
$btnHover = [Drawing.Color]::FromArgb(245, 245, 245)
$accentBlue = [Drawing.Color]::FromArgb(0, 103, 192)
$accentHover = [Drawing.Color]::FromArgb(0, 90, 168)
$textPrimary = [Drawing.Color]::FromArgb(26, 26, 26)
$textMuted = [Drawing.Color]::FromArgb(95, 95, 95)
$okGreen = [Drawing.Color]::FromArgb(15, 123, 15)
$warnAmber = [Drawing.Color]::FromArgb(157, 93, 0)
$errRed = [Drawing.Color]::FromArgb(196, 43, 28)
$idleSlate = [Drawing.Color]::FromArgb(138, 138, 138)

function Set-CardChrome([Windows.Forms.Panel]$panel) {
    $panel.BackColor = $cardBg
    $panel.Add_Paint({
        param($s, $e)
        $pen = [Drawing.Pen]::new($cardBorder, 1)
        try { $e.Graphics.DrawRectangle($pen, 0, 0, $s.Width - 1, $s.Height - 1) }
        finally { $pen.Dispose() }
    })
}

function Set-SecondaryButtonStyle([Windows.Forms.Button]$btn) {
    $btn.FlatStyle = 'Flat'
    $btn.UseVisualStyleBackColor = $false
    $btn.BackColor = $cardBg
    $btn.ForeColor = $textPrimary
    $btn.FlatAppearance.BorderSize = 1
    $btn.FlatAppearance.BorderColor = $btnBorder
    $btn.FlatAppearance.MouseOverBackColor = $btnHover
    $btn.FlatAppearance.MouseDownBackColor = [Drawing.Color]::FromArgb(235, 235, 235)
    $btn.Cursor = [Windows.Forms.Cursors]::Hand
}

$form = [Windows.Forms.Form]::new()
$form.Text = $appName
$form.ClientSize = [Drawing.Size]::new(620, 526)
$form.BackColor = $winBg
$form.ForeColor = $textPrimary
$form.StartPosition = 'CenterScreen'
$form.FormBorderStyle = 'FixedDialog'
$form.MaximizeBox = $false
$form.ShowInTaskbar = $false
$form.KeyPreview = $true
$uiFont = New-AppearanceFont $appearance.Font $appearance.Size $script:IsZh
$form.Font = $uiFont
$form.SuspendLayout()
$form.AutoScaleMode = 'None'
$form.AccessibleName = $appName
$secondaryFontSize = [Math]::Max(9, $appearance.Size - 1)
$detailsTip = [Windows.Forms.ToolTip]::new()
$appIconPath = Join-Path $PSScriptRoot 'MihomoGuard.ico'
$appIcon = if (Test-Path -LiteralPath $appIconPath -PathType Leaf) {
    [Drawing.Icon]::new($appIconPath)
}
$form.Icon = if ($appIcon) { $appIcon } else { [Drawing.SystemIcons]::Shield }

$form.Add_HandleCreated({
    try {
        $pref = 2 # DWMWCP_ROUND
        [void][MihomoTrayDisplay]::DwmSetWindowAttribute($form.Handle, 33, [ref]$pref, 4)
    } catch { }
})

$headerPanel = [Windows.Forms.Panel]::new()
$headerPanel.BackColor = $cardBg
$headerPanel.SetBounds(0, 0, 620, 72)
$headerPanel.Add_Paint({
    param($s, $e)
    $pen = [Drawing.Pen]::new($cardBorder, 1)
    try { $e.Graphics.DrawLine($pen, 0, $s.Height - 1, $s.Width, $s.Height - 1) }
    finally { $pen.Dispose() }
})
$form.Controls.Add($headerPanel)

function New-ShieldHeaderBitmap {
    $bmp = [Drawing.Bitmap]::new(72, 72)
    $g = [Drawing.Graphics]::FromImage($bmp)
    try {
        $g.SmoothingMode = [Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $g.Clear([Drawing.Color]::Transparent)
        $shieldPts = [Drawing.PointF[]]@(
            [Drawing.PointF]::new(36, 6),
            [Drawing.PointF]::new(62, 16),
            [Drawing.PointF]::new(60, 38),
            [Drawing.PointF]::new(36, 65),
            [Drawing.PointF]::new(12, 38),
            [Drawing.PointF]::new(10, 16)
        )
        $path = [Drawing.Drawing2D.GraphicsPath]::new()
        $path.AddPolygon($shieldPts)
        $brush = [Drawing.SolidBrush]::new($accentBlue)
        $g.FillPath($brush, $path)
        $pen = [Drawing.Pen]::new([Drawing.Color]::White, 5.5)
        $pen.StartCap = [Drawing.Drawing2D.LineCap]::Round
        $pen.EndCap = [Drawing.Drawing2D.LineCap]::Round
        $pen.LineJoin = [Drawing.Drawing2D.LineJoin]::Round
        $g.DrawLines($pen, [Drawing.PointF[]]@(
            [Drawing.PointF]::new(24, 36),
            [Drawing.PointF]::new(33, 45),
            [Drawing.PointF]::new(49, 27)
        ))
        $pen.Dispose(); $brush.Dispose(); $path.Dispose()
    } finally { $g.Dispose() }
    return $bmp
}

$headerIconBmp = New-ShieldHeaderBitmap
$headerIconBox = [Windows.Forms.PictureBox]::new()
$headerIconBox.SetBounds(20, 18, 36, 36)
$headerIconBox.SizeMode = 'Zoom'
$headerIconBox.Image = $headerIconBmp
$headerPanel.Controls.Add($headerIconBox)

$titleLabel = [Windows.Forms.Label]::new()
$titleLabel.Text = $appName
$titleLabel.ForeColor = $textPrimary
$titleLabel.Font = (New-AppearanceFont $appearance.Font 14.5 $script:IsZh 'Bold')
$titleLabel.SetBounds(66, 13, 390, 27)
$headerPanel.Controls.Add($titleLabel)

$clientInfoLabel = [Windows.Forms.Label]::new()
$clientInfoLabel.Text = "$clientLabel · TUN $TunAlias"
$clientInfoLabel.AutoEllipsis = $true
$clientInfoLabel.ForeColor = $textMuted
$clientInfoLabel.Font = (New-AppearanceFont $appearance.Font $secondaryFontSize $script:IsZh)
$clientInfoLabel.SetBounds(67, 42, 420, 19)
$headerPanel.Controls.Add($clientInfoLabel)

$versionLabel = [Windows.Forms.Label]::new()
$versionLabel.Text = "v$appVersion"
$versionLabel.ForeColor = $textMuted
$versionLabel.BackColor = [Drawing.Color]::FromArgb(240, 240, 240)
$versionLabel.Font = (New-AppearanceFont $appearance.Font $secondaryFontSize $script:IsZh)
$versionLabel.TextAlign = 'MiddleCenter'
$versionLabel.SetBounds(510, 24, 88, 22)
$headerPanel.Controls.Add($versionLabel)

$tabs = [Windows.Forms.TabControl]::new()
$tabs.SetBounds(20, 86, 580, 394)
$homePage = [Windows.Forms.TabPage]::new((T '保护' 'Protection'))
$optionsPage = [Windows.Forms.TabPage]::new((T '防护选项' 'Options'))
$diagnosticsPage = [Windows.Forms.TabPage]::new((T '诊断' 'Diagnostics'))
$appearancePage = [Windows.Forms.TabPage]::new((T '界面设置' 'Appearance'))
$appProtectionPage = [Windows.Forms.TabPage]::new((T '应用保护' 'App Protection'))
foreach ($page in @($homePage, $optionsPage, $appProtectionPage, $diagnosticsPage, $appearancePage)) {
    $page.BackColor = $winBg
    $tabs.TabPages.Add($page)
}
$form.Controls.Add($tabs)

$statusGroup = [Windows.Forms.Panel]::new()
$statusGroup.SetBounds(14, 14, 544, 218)
Set-CardChrome $statusGroup
$homePage.Controls.Add($statusGroup)

$statusAccentBar = [Windows.Forms.Panel]::new()
$statusAccentBar.SetBounds(0, 0, 5, 218)
$statusAccentBar.BackColor = $idleSlate
$statusGroup.Controls.Add($statusAccentBar)

$statusCaption = [Windows.Forms.Label]::new()
$statusCaption.Text = T '当前防护状态' 'Protection Status'
$statusCaption.ForeColor = $textMuted
$statusCaption.Font = (New-AppearanceFont $appearance.Font $secondaryFontSize $script:IsZh)
$statusCaption.SetBounds(20, 13, 200, 22)
$statusGroup.Controls.Add($statusCaption)

$statusLabel = [Windows.Forms.Label]::new()
$statusLabel.Font = (New-AppearanceFont $appearance.Font 13.5 $script:IsZh 'Bold')
$statusLabel.SetBounds(18, 35, 510, 28)
$statusGroup.Controls.Add($statusLabel)

$statusHint = [Windows.Forms.Label]::new()
$statusHint.ForeColor = $textMuted
$statusHint.SetBounds(20, 68, 508, 64)
$statusGroup.Controls.Add($statusHint)

$statusDivider = [Windows.Forms.Panel]::new()
$statusDivider.BackColor = $cardBorder
$statusDivider.SetBounds(20, 138, 506, 1)
$statusGroup.Controls.Add($statusDivider)

$upstreamLabel = [Windows.Forms.Label]::new()
$upstreamLabel.ForeColor = $textPrimary
$upstreamLabel.SetBounds(20, 148, 508, 58)
$statusGroup.Controls.Add($upstreamLabel)

$toggleBtn = [Windows.Forms.Button]::new()
$toggleBtn.Font = (New-AppearanceFont $appearance.Font $appearance.Size $script:IsZh 'Bold')
$toggleBtn.Cursor = [Windows.Forms.Cursors]::Hand
$toggleBtn.SetBounds(14, 250, 170, 40)
$homePage.Controls.Add($toggleBtn)
$applyBtn = [Windows.Forms.Button]::new()
Set-SecondaryButtonStyle $applyBtn
$applyBtn.SetBounds(201, 250, 170, 40)
$homePage.Controls.Add($applyBtn)
$hideBtn = [Windows.Forms.Button]::new()
$hideBtn.Text = T '收起到托盘' 'Hide to Tray'
Set-SecondaryButtonStyle $hideBtn
$hideBtn.SetBounds(388, 250, 170, 40)
$hideBtn.Add_Click({ $form.Hide() })
$homePage.Controls.Add($hideBtn)

$managedModeInstalled = Test-Path -LiteralPath (Join-Path $PSScriptRoot 'managed-core.sha256') -PathType Leaf
$modeBtn = [Windows.Forms.Button]::new()
Set-SecondaryButtonStyle $modeBtn
$modeBtn.SetBounds(14, 305, 170, 38)
$modeBtn.Visible = $managedModeInstalled
$homePage.Controls.Add($modeBtn)
$claudeFilterBtn = [Windows.Forms.Button]::new()
Set-SecondaryButtonStyle $claudeFilterBtn
$claudeFilterBtn.SetBounds(14, 305, 170, 38)
$claudeFilterBtn.Visible = $false
$homePage.Controls.Add($claudeFilterBtn)
$restoreGlobalBtn = [Windows.Forms.Button]::new()
$restoreGlobalBtn.Text = T '恢复全局保护' 'Restore Global Protection'
Set-SecondaryButtonStyle $restoreGlobalBtn
$restoreGlobalBtn.SetBounds(201, 305, 170, 38)
$restoreGlobalBtn.Visible = $false
$homePage.Controls.Add($restoreGlobalBtn)
$dispatcherSettings = Join-Path $PSScriptRoot 'Manage-Dispatcher.ps1'
$claudeLinksBtn = [Windows.Forms.Button]::new()
$claudeLinksBtn.Text = T 'Claude 外链设置' 'Claude Link Setup'
Set-SecondaryButtonStyle $claudeLinksBtn
$claudeLinksBtn.SetBounds(388, 305, 170, 38)
$claudeLinksBtn.Visible = $false
$homePage.Controls.Add($claudeLinksBtn)

$optsGroup = [Windows.Forms.Panel]::new()
$optsGroup.BackColor = $winBg
$optsGroup.SetBounds(12, 10, 548, 352)
$optionsPage.Controls.Add($optsGroup)

$coreOptsCard = [Windows.Forms.Panel]::new()
$coreOptsCard.SetBounds(2, 4, 542, 232)
Set-CardChrome $coreOptsCard
$optsGroup.Controls.Add($coreOptsCard)

$coreOptsTitle = [Windows.Forms.Label]::new()
$coreOptsTitle.Text = T '核心防护规则' 'Core Protection Rules'
$coreOptsTitle.Font = (New-AppearanceFont $appearance.Font 9 $script:IsZh 'Bold')
$coreOptsTitle.ForeColor = $textPrimary
$coreOptsTitle.SetBounds(14, 10, 200, 20)
$coreOptsCard.Controls.Add($coreOptsTitle)

$chkPinUpstream = [Windows.Forms.CheckBox]::new()
$chkPinUpstream.Text = T '限制代理只连接已识别的上游 IP（严格模式，要求 GLOBAL 固定节点）' 'Pin proxy to resolved upstream IPs (Strict: GLOBAL fixed node)'
$chkPinUpstream.Checked = [bool]$savedSettings.PinUpstreamIps
$chkPinUpstream.SetBounds(14, 34, 518, 22)
$detailsTip.SetToolTip($chkPinUpstream, $chkPinUpstream.Text)
$coreOptsCard.Controls.Add($chkPinUpstream)

$chkPacketLayer = [Windows.Forms.CheckBox]::new()
$chkPacketLayer.Text = T '启用传输层和 IP 包层拦截' 'Enable transport and IP packet layer blocking'
$chkPacketLayer.Checked = ([bool]$savedSettings.PacketLayerLock -and $chkPinUpstream.Checked)
$chkPacketLayer.SetBounds(14, 60, 518, 22)
$coreOptsCard.Controls.Add($chkPacketLayer)

$packetHint = [Windows.Forms.Label]::new()
$packetHint.ForeColor = $textMuted
$packetHint.Font = (New-AppearanceFont $appearance.Font $secondaryFontSize $script:IsZh)
$packetHint.Text = T '传输层和 IP 包层拦截需要锁定上游 IP。' 'Transport & IP packet blocking requires upstream IP pinning.'
$packetHint.SetBounds(34, 84, 496, 38)
$coreOptsCard.Controls.Add($packetHint)

$chkBlockIpv6 = [Windows.Forms.CheckBox]::new()
$chkBlockIpv6.Text = T '阻止物理网卡访问公网 IPv6' 'Block public IPv6 on physical adapters'
$chkBlockIpv6.Checked = [bool]$savedSettings.BlockPhysicalIpv6
$chkBlockIpv6.SetBounds(14, 126, 518, 22)
$coreOptsCard.Controls.Add($chkBlockIpv6)

$chkAllowLan = [Windows.Forms.CheckBox]::new()
$chkAllowLan.Text = T '允许局域网直连（仍拦截 53 端口 DNS）' 'Allow LAN direct traffic (still blocks DNS port 53)'
$chkAllowLan.Checked = [bool]$savedSettings.AllowLan
$chkAllowLan.SetBounds(14, 152, 518, 22)
$coreOptsCard.Controls.Add($chkAllowLan)

$extraLabel = [Windows.Forms.Label]::new()
$extraLabel.Text = T '额外放行 IP / CIDR（可选，用逗号或空格分隔）' 'Extra allowed IPs / CIDRs (optional, comma or space separated)'
$extraLabel.ForeColor = $textMuted
$extraLabel.Font = (New-AppearanceFont $appearance.Font $secondaryFontSize $script:IsZh)
$extraLabel.SetBounds(14, 178, 514, 21)
$coreOptsCard.Controls.Add($extraLabel)

$extraBox = [Windows.Forms.TextBox]::new()
$extraBox.Text = ($savedSettings.ExtraAllowedIps -join ', ')
$extraBox.BorderStyle = 'FixedSingle'
$extraBox.SetBounds(14, 199, 514, 24)
$extraBox.AccessibleName = T '额外放行 IP 或 CIDR' 'Extra allowed IPs or CIDRs'
$coreOptsCard.Controls.Add($extraBox)

$autoStartTaskName = 'ClashKillSwitch-AutoStart'
$existingAutoTask = Get-ScheduledTask -TaskName $autoStartTaskName -ErrorAction SilentlyContinue
$initAutoStart = ($null -ne $existingAutoTask)
$initAutoEnable = ($initAutoStart -and ($existingAutoTask.Actions[0].Arguments -match '(?i)-AutoEnable\b'))

$startupCard = [Windows.Forms.Panel]::new()
$startupCard.SetBounds(2, 242, 542, 74)
Set-CardChrome $startupCard
$optsGroup.Controls.Add($startupCard)

$chkAutoStart = [Windows.Forms.CheckBox]::new()
$chkAutoStart.Text = T '登录 Windows 时自动启动托盘（高权限计划任务）' 'Auto-start tray at sign-in (elevated task)'
$chkAutoStart.Checked = $initAutoStart
$chkAutoStart.SetBounds(14, 12, 518, 22)
$startupCard.Controls.Add($chkAutoStart)

$chkAutoEnableOnStart = [Windows.Forms.CheckBox]::new()
$chkAutoEnableOnStart.Text = T '启动托盘后自动开启断线保护（需先开 Clash TUN）' 'Auto-enable protection on launch (requires Clash TUN)'
$chkAutoEnableOnStart.Checked = $initAutoEnable
$chkAutoEnableOnStart.Enabled = $initAutoStart
$chkAutoEnableOnStart.SetBounds(34, 40, 498, 22)
$startupCard.Controls.Add($chkAutoEnableOnStart)

$optionsApplyBtn = [Windows.Forms.Button]::new()
$optionsApplyBtn.Text = T '应用更改' 'Apply Changes'
Set-SecondaryButtonStyle $optionsApplyBtn
$optionsApplyBtn.SetBounds(382, 322, 162, 30)
$optsGroup.Controls.Add($optionsApplyBtn)

$appearanceCard = [Windows.Forms.Panel]::new()
$appearanceCard.SetBounds(14, 14, 544, 296)
Set-CardChrome $appearanceCard
$appearancePage.Controls.Add($appearanceCard)

$appearanceLabels = @(
    (T '界面语言' 'Display language'),
    (T '界面字体' 'Interface font'),
    (T '字号' 'Font size')
)
$appearanceSelectors = @()
for ($index = 0; $index -lt $appearanceLabels.Count; $index++) {
    $y = 18 + 43 * $index
    $label = [Windows.Forms.Label]::new()
    $label.Text = $appearanceLabels[$index]
    $label.SetBounds(18, ($y + 2), 175, 26)
    $appearanceCard.Controls.Add($label)
    $selector = [Windows.Forms.ComboBox]::new()
    $selector.AccessibleName = $label.Text
    $selector.DropDownStyle = 'DropDownList'
    $selector.SetBounds(200, $y, 320, 28)
    $appearanceCard.Controls.Add($selector)
    $appearanceSelectors += $selector
}
$languageSelector, $fontSelector, $sizeSelector = $appearanceSelectors
$languageSelector.Items.AddRange([object[]]@((T '跟随系统' 'System default'), '简体中文', 'English'))
$fontSelector.Items.AddRange([object[]](@((T '自动推荐' 'Recommended')) + @($fontChoices | Select-Object -Skip 1)))
$fontSelector.AutoCompleteSource = 'ListItems'
$fontSelector.AutoCompleteMode = 'SuggestAppend'
$sizeSelector.Items.AddRange([object[]]@($fontSizes | ForEach-Object { "$_ pt" }))
$languageSelector.SelectedIndex = [array]::IndexOf($languageChoices, $appearance.Language)
$fontSelector.SelectedIndex = [array]::IndexOf($fontChoices, $appearance.Font)
$sizeSelector.SelectedIndex = [array]::IndexOf($fontSizes, $appearance.Size)

$previewLabel = [Windows.Forms.Panel]::new()
$previewLabel.SetBounds(18, 158, 502, 36)
$appearanceCard.Controls.Add($previewLabel)
$appearanceHint = [Windows.Forms.Label]::new()
$appearanceHint.SetBounds(18, 202, 503, 39)
$appearanceHint.Text = T '保存后，下次打开程序时应用。保存不会重启程序或关闭保护。' 'Applies the next time the app opens. Saving leaves this session and protection running.'
$appearanceCard.Controls.Add($appearanceHint)
$saveAppearanceBtn = [Windows.Forms.Button]::new()
$saveAppearanceBtn.Text = T '保存界面设置' 'Save appearance'
$saveAppearanceBtn.SetBounds(350, 248, 170, 32)
Set-SecondaryButtonStyle $saveAppearanceBtn
$appearanceCard.Controls.Add($saveAppearanceBtn)

function Get-SelectedAppearance {
    @{
        Language = $languageChoices[$languageSelector.SelectedIndex]
        Font = $fontChoices[$fontSelector.SelectedIndex]
        Size = $fontSizes[$sizeSelector.SelectedIndex]
    }
}

$previewState = @{ Font = $null }
$previewLabel.Add_Paint({
    param($sender, $eventArgs)
    if ($previewState.Font) {
        $flags = [Windows.Forms.TextFormatFlags]::SingleLine -bor
                 [Windows.Forms.TextFormatFlags]::VerticalCenter -bor
                 [Windows.Forms.TextFormatFlags]::EndEllipsis
        [Windows.Forms.TextRenderer]::DrawText($eventArgs.Graphics, $sender.AccessibleName,
            $previewState.Font, $sender.ClientRectangle, $textPrimary, $flags)
    }
})
$updateAppearancePreview = {
    $selected = Get-SelectedAppearance
    $previewIsZh = $selected.Language -eq 'zh-CN' -or ($selected.Language -eq 'system' -and $systemIsZh)
    $font = New-AppearanceFont $selected.Font $selected.Size $previewIsZh
    if ($previewState.Font) { $previewState.Font.Dispose() }
    $previewState.Font = $font
    $previewLabel.AccessibleName = if ($previewIsZh) { '预览：断线保护已开启 · ABC 123' } else { 'Preview: Protection enabled · ABC 123' }
    $previewLabel.Invalidate()
}
foreach ($selector in $appearanceSelectors) { $selector.Add_SelectedIndexChanged($updateAppearancePreview) }
& $updateAppearancePreview
$saveAppearanceBtn.Add_Click({
    try {
        $selected = Get-SelectedAppearance
        [void](New-Item -Path $appearanceKey -Force)
        Set-ItemProperty -LiteralPath $appearanceKey -Name 'Preferences' -Value ($selected | ConvertTo-Json -Compress)
        $appearanceHint.ForeColor = $okGreen
        $appearanceHint.Text = T '已保存，下次打开程序时应用。' 'Saved. Changes apply the next time the app opens.'
    } catch {
        $appearanceHint.ForeColor = $errRed
        $appearanceHint.Text = T '未能保存界面设置，请重试。' 'Could not save appearance settings. Please try again.'
        $detailsTip.SetToolTip($appearanceHint, $_.Exception.Message)
    }
})

$auditGroup = [Windows.Forms.Panel]::new()
$auditGroup.SetBounds(14, 14, 544, 126)
Set-CardChrome $auditGroup
$diagnosticsPage.Controls.Add($auditGroup)

$auditTitle = [Windows.Forms.Label]::new()
$auditTitle.Text = T '防火墙子层与规则检查' 'WFP Sublayer & Filter Audit'
$auditTitle.Font = (New-AppearanceFont $appearance.Font 9 $script:IsZh 'Bold')
$auditTitle.ForeColor = $textPrimary
$auditTitle.SetBounds(16, 12, 260, 20)
$auditGroup.Controls.Add($auditTitle)

$auditLabel = [Windows.Forms.Label]::new()
$auditLabel.ForeColor = $textMuted
$auditLabel.SetBounds(16, 38, 512, 74)
$auditGroup.Controls.Add($auditLabel)
foreach ($label in @($statusLabel, $statusHint, $upstreamLabel, $auditLabel)) {
    $label.AutoEllipsis = $true
}
$validateBtn = [Windows.Forms.Button]::new()
$validateBtn.Text = T '校验规则' 'Validate'
Set-SecondaryButtonStyle $validateBtn
$validateBtn.SetBounds(14, 158, 170, 38)
$diagnosticsPage.Controls.Add($validateBtn)
$probeBtn = [Windows.Forms.Button]::new()
Set-SecondaryButtonStyle $probeBtn
$probeBtn.SetBounds(201, 158, 170, 38)
$diagnosticsPage.Controls.Add($probeBtn)
$auditBtn = [Windows.Forms.Button]::new()
$auditBtn.Text = T '刷新规则巡检' 'Refresh Audit'
Set-SecondaryButtonStyle $auditBtn
$auditBtn.SetBounds(388, 158, 170, 38)
$diagnosticsPage.Controls.Add($auditBtn)
$copyBtn = [Windows.Forms.Button]::new()
$copyBtn.Text = T '复制诊断信息' 'Copy Diagnostics'
Set-SecondaryButtonStyle $copyBtn
$copyBtn.SetBounds(14, 210, 170, 34)
$diagnosticsPage.Controls.Add($copyBtn)

$checkUpdateBtn = [Windows.Forms.Button]::new()
$checkUpdateBtn.Text = T '检查更新' 'Check Updates'
Set-SecondaryButtonStyle $checkUpdateBtn
$checkUpdateBtn.SetBounds(201, 210, 170, 34)
$diagnosticsPage.Controls.Add($checkUpdateBtn)

$footerDivider = [Windows.Forms.Panel]::new()
$footerDivider.BackColor = $cardBorder
$footerDivider.SetBounds(0, 488, 620, 1)
$form.Controls.Add($footerDivider)

if (-not ('Win11ProgressRing' -as [type])) {
    Add-Type -ReferencedAssemblies 'System.Windows.Forms', 'System.Drawing' -TypeDefinition @'
using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

public sealed class Win11ProgressRing : Control
{
    private float angle = 0f;
    public Color AccentColor { get; set; }
    public Color TrackColor { get; set; }

    public Win11ProgressRing()
    {
        AccentColor = Color.FromArgb(0, 103, 192);
        TrackColor = Color.FromArgb(226, 226, 226);
        SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.UserPaint | ControlStyles.SupportsTransparentBackColor, true);
        BackColor = Color.Transparent;
    }

    public void Step(float delta)
    {
        angle = (angle + delta) % 360f;
        Invalidate();
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
        RectangleF rect = new RectangleF(2f, 2f, Width - 4f, Height - 4f);
        using (Pen track = new Pen(TrackColor, 2.2f))
        {
            e.Graphics.DrawEllipse(track, rect);
        }
        using (Pen arc = new Pen(AccentColor, 2.2f))
        {
            arc.StartCap = LineCap.Round;
            arc.EndCap = LineCap.Round;
            e.Graphics.DrawArc(arc, rect, angle, 110f);
        }
    }
}
'@ -ErrorAction SilentlyContinue
}

$progressRing = [Win11ProgressRing]::new()
$progressRing.BackColor = $winBg
$progressRing.SetBounds(20, 498, 16, 16)
$progressRing.Visible = $false
$form.Controls.Add($progressRing)

$progressPctLabel = [Windows.Forms.Label]::new()
$progressPctLabel.SetBounds(41, 496, 40, 22)
$progressPctLabel.ForeColor = $accentBlue
$progressPctLabel.Font = (New-AppearanceFont $appearance.Font $secondaryFontSize $script:IsZh 'Bold')
$progressPctLabel.TextAlign = 'MiddleLeft'
$progressPctLabel.Text = '0%'
$progressPctLabel.Visible = $false
$form.Controls.Add($progressPctLabel)
$script:ProgressPercent = 0.0

$progressLabel = [Windows.Forms.Label]::new()
$progressLabel.SetBounds(20, 496, 580, 22)
$progressLabel.ForeColor = $textMuted
$progressLabel.Font = (New-AppearanceFont $appearance.Font $secondaryFontSize $script:IsZh)
$progressLabel.TextAlign = 'MiddleLeft'
$progressLabel.AutoEllipsis = $true
$progressLabel.Text = T '就绪' 'Ready'
$form.Controls.Add($progressLabel)

function Show-ActionStage([string]$message) {
    $progressLabel.Text = $message
    $detailsTip.SetToolTip($progressLabel, $message)
    $progressLabel.Refresh()
    if ($progressRing.Visible) { $progressRing.Refresh() }
}
$detailsTip.SetToolTip($hideBtn, (T '收起后，已开启的保护继续运行。' 'Protection continues when you hide the window.'))
$detailsTip.SetToolTip($validateBtn, (T '让 Windows 校验规则并回滚验证事务。' 'Ask Windows to validate the rules and roll back the test transaction.'))
$detailsTip.SetToolTip($probeBtn, (T '请求 Cloudflare 测试页，检查当前连接。' 'Request a Cloudflare test page to check the current connection.'))
$detailsTip.SetToolTip($copyBtn, (T '复制状态摘要和最近一次操作结果到剪贴板。' 'Copy the status summary and last result to the clipboard.'))

# --- Tray icon & context menu ---
$menu = [Windows.Forms.ContextMenuStrip]::new()
$menu.ShowItemToolTips = $true
$openItem = $menu.Items.Add((T '打开控制面板' 'Open Control Panel'))
$toggleItem = $menu.Items.Add((T '开启全局保护' 'Enable Global'))
$applyItem = $menu.Items.Add((T '应用 / 刷新节点' 'Apply / Refresh'))
$probeItem = $menu.Items.Add((T '探活测试' 'Probe Connection'))
[void]$menu.Items.Add([Windows.Forms.ToolStripSeparator]::new())
$updateItem = $menu.Items.Add((T '检查更新' 'Check for Updates'))
$restartItem = $menu.Items.Add((T '重启托盘' 'Restart Tray'))
$restartItem.AutoToolTip = $false
$exitItem = $menu.Items.Add((T '退出' 'Exit'))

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
        $packetHint.ForeColor = $errRed
        $packetHint.Text = T '高风险警告：已停用包层拦截，无法阻止 Clash DIRECT 回退、既有直连(conntrack)或底层旁路。' 'High Risk: Packet-layer blocking disabled; cannot stop Clash DIRECT fallback or existing connections.'
        $detailsTip.SetToolTip($packetHint, $packetHint.Text)
    } else {
        $chkPacketLayer.Enabled = $true
        $extraBox.Enabled = $true
        $packetHint.ForeColor = $textMuted
        $packetHint.Text = T '传输层和 IP 包层拦截需要锁定上游 IP。' 'Transport & IP packet blocking requires upstream IP pinning.'
        $detailsTip.SetToolTip($packetHint, $packetHint.Text)
    }
}

function Update-TrayState {
    Update-UiDependencies
    $uiSettings = Get-UiSelectedSettings
    $hasProtection = $null -ne $state.Session
    $busy = $null -ne $pendingAction.Pipeline
    $ruleMode = $state.ModeProtection -and $state.ModeProtection.Mode -eq 'rule'
    $globalPending = $state.ModeProtection -and $state.ModeProtection.Mode -eq 'global' -and (!$hasProtection -or $state.ModeProtection.Held)
    $modeBtn.Text = T '选择规则保护' 'Select Rule Protection'
    $modeBtn.Visible = $managedModeInstalled -and !$ruleMode
    $modeBtn.Enabled = !$busy
    $claudeFilterBtn.Text = if ($ruleMode -and $state.ModeProtection.Claude) {
        T '关闭 Claude 域名拦截' 'Disable Claude Filtering'
    } else {
        T '开启 Claude 域名拦截' 'Enable Claude Filtering'
    }
    $claudeFilterBtn.Visible = $managedModeInstalled -and $ruleMode
    $claudeFilterBtn.Enabled = $ruleMode -and !$busy -and !$state.ModeProtection.Held -and $state.ModeProtection.RuleBoundary
    $restoreGlobalBtn.Visible = $managedModeInstalled -and ($ruleMode -or $globalPending)
    $restoreGlobalBtn.Enabled = !$busy
    $claudeLinksBtn.Visible = $managedModeInstalled -and $ruleMode -and (Test-Path -LiteralPath $dispatcherSettings -PathType Leaf)
    $claudeLinksBtn.Enabled = $claudeFilterBtn.Enabled -and $state.ModeProtection.Claude
    $dirty = $hasProtection -and !(Test-SettingsEqual $state.ActiveSettings $uiSettings)
    $applyBtn.Text = if ($dirty) { T '应用更改' 'Apply Changes' } else { T '刷新节点' 'Refresh Node' }
    $applyItem.Text = $applyBtn.Text
    $toggleBtn.Enabled = !$busy
    $toggleItem.Enabled = !$busy
    $applyBtn.Enabled = $hasProtection -and !$busy
    $applyItem.Enabled = $applyBtn.Enabled
    $canApplyOpts = (!$busy) -and ($dirty -or !$hasProtection)
    $optionsApplyBtn.Enabled = $canApplyOpts
    $optionsApplyBtn.Text = if ($hasProtection) { T '应用更改' 'Apply Changes' } else { T '保存设置' 'Save Settings' }
    if ($canApplyOpts -and $dirty) {
        $optionsApplyBtn.FlatStyle = 'Flat'
        $optionsApplyBtn.FlatAppearance.BorderSize = 0
        $optionsApplyBtn.UseVisualStyleBackColor = $false
        $optionsApplyBtn.BackColor = $accentBlue
        $optionsApplyBtn.ForeColor = [Drawing.Color]::White
        $optionsApplyBtn.FlatAppearance.MouseOverBackColor = $accentHover
    } elseif ($canApplyOpts) {
        Set-SecondaryButtonStyle $optionsApplyBtn
    } else {
        $optionsApplyBtn.FlatStyle = 'Flat'
        $optionsApplyBtn.UseVisualStyleBackColor = $false
        $optionsApplyBtn.BackColor = [Drawing.Color]::FromArgb(245, 245, 245)
        $optionsApplyBtn.ForeColor = [Drawing.Color]::FromArgb(160, 160, 160)
        $optionsApplyBtn.FlatAppearance.BorderSize = 1
        $optionsApplyBtn.FlatAppearance.BorderColor = $cardBorder
    }
    $validateBtn.Enabled = !$busy
    $probeBtn.Enabled = !$busy
    $probeItem.Enabled = !$busy
    $auditBtn.Enabled = !$busy
    $checkUpdateBtn.Enabled = !$busy
    $updateItem.Enabled = !$busy
    $restartItem.Enabled = !$busy -and !$hasProtection
    $restartItem.ToolTipText = if ($busy) {
        T '当前操作完成后即可重启。' 'Restart is available once the current operation finishes.'
    } elseif ($hasProtection) {
        T '请先关闭保护。重启会释放当前防护规则。' 'Turn off protection before restarting. Restarting releases the active protection rules.'
    } else {
        ''
    }
    $exitItem.Enabled = !$busy
    $optsGroup.Enabled = !$busy
    if ($hasProtection -or $busy) {
        Set-SecondaryButtonStyle $toggleBtn
    } else {
        $toggleBtn.FlatStyle = 'Flat'
        $toggleBtn.FlatAppearance.BorderSize = 0
        $toggleBtn.UseVisualStyleBackColor = $false
        $toggleBtn.BackColor = $accentBlue
        $toggleBtn.ForeColor = [Drawing.Color]::White
        $toggleBtn.FlatAppearance.MouseOverBackColor = $accentHover
        $toggleBtn.FlatAppearance.MouseDownBackColor = [Drawing.Color]::FromArgb(0, 78, 148)
    }

    if ($busy) {
        $statusLabel.Text = T '正在处理' 'Working...'
        $statusHint.Text = T '请等待此操作结束。你仍可以收起窗口。' 'Please wait for this operation to finish. You can hide this window.'
        $statusLabel.ForeColor = $textPrimary
        $statusAccentBar.BackColor = $accentBlue
        $detailsTip.SetToolTip($statusLabel, $statusLabel.Text)
        $trayIcon.Text = "$appName · $(T '正在处理' 'Working')"
        return
    }
    if ($ruleMode -or $globalPending) {
        $held = $state.ModeProtection.Held
        $statusLabel.Text = if ($held -and $ruleMode) { T '规则保护 · 已断网' 'Rule Protection: Network Blocked' }
            elseif ($held) { T '全局保护 · 已断网' 'Global Protection: Network Blocked' }
            elseif ($ruleMode) { T '规则保护已开启' 'Rule Protection Active' }
            else { T '请恢复全局防护' 'Restore Global Protection' }
        $statusHint.Text = if ($ruleMode -and $held) {
            T '请在 Clash Verge 切到规则模式并启用 TUN，确认后恢复联网。' 'Switch Clash Verge to Rule and enable TUN to restore connectivity.'
        } elseif ($ruleMode -and $state.ModeProtection.Claude) {
            T 'Clash Verge 按规则分流，Claude 域名拦截已开启。' 'Clash Verge routes by rule. Claude domain filtering is on.'
        } elseif ($ruleMode) {
            T 'Clash Verge 按规则分流，Claude 域名拦截已关闭。' 'Clash Verge routes by rule. Claude domain filtering is off.'
        }
        else { T '点「恢复全局保护」完成检查。' 'Use Restore Global Protection to complete verification.' }
        $upstreamLabel.Text = ''
        $statusLabel.ForeColor = if ($held) { $errRed } elseif ($ruleMode) { $okGreen } else { $warnAmber }
        $statusAccentBar.BackColor = $statusLabel.ForeColor
        $toggleBtn.Text = T '关闭保护' 'Disable Protection'
        $toggleItem.Text = $toggleBtn.Text
        $trayIcon.Text = "$appName · $($statusLabel.Text)"
        return
    }
    if ($null -ne $state.Session) {
        $active = $state.ActiveSettings
        $isStrongest = $active.PinUpstreamIps -and $active.PacketLayerLock -and $active.BlockPhysicalIpv6 -and !$active.AllowLan
        if ($state.TunChanged) {
            $statusLabel.Text = T 'TUN 需要刷新' 'TUN Needs Refresh'
            $statusHint.Text = T "检测到 TUN 断开或重建。恢复后点「$($applyBtn.Text)」重新绑定。" "TUN adapter changed or restarted. Click $($applyBtn.Text) to rebind."
            $statusLabel.ForeColor = $errRed
            $statusAccentBar.BackColor = $errRed
            $trayIcon.Text = "$appName · $(T 'TUN 需要刷新' 'TUN Needs Refresh')"
        } elseif ($null -ne $state.ModeTransitionHold) {
            $statusLabel.Text = T '模式冲突，网络已断开' 'Mode mismatch: network held'
            $statusHint.Text = $state.ControllerDriftReason
            $statusLabel.ForeColor = $errRed
            $statusAccentBar.BackColor = $errRed
            $trayIcon.Text = "$appName · $(T '网络已断开' 'Network held')"
        } elseif ($state.ControllerDrift) {
            $statusLabel.Text = T '节点或模式已变更' 'Controller Drift Detected'
            $statusHint.Text = $state.ControllerDriftReason
            $statusLabel.ForeColor = $errRed
            $statusAccentBar.BackColor = $errRed
            $trayIcon.Text = "$appName · $(T '节点或模式已变更' 'Drift Detected')"
        } elseif (!$active.PinUpstreamIps) {
            $statusLabel.Text = T '全局保护已开启（高风险）' 'Global Protection (High Risk)'
            $statusHint.Text = if ($dirty) {
                T '高风险：未锁定上游 IP 且包层拦截已停用；另有未应用的选项改动。' 'High risk: upstream IP pinning & packet blocking disabled; unsaved changes pending.'
            } else {
                T '高风险警告：未锁定上游 IP，包层拦截已停用，无法阻止 Clash DIRECT 回退、既有连接或底层旁路。' 'High risk: upstream IP pinning disabled; cannot prevent Clash DIRECT fallback or bypass.'
            }
            $statusLabel.ForeColor = $warnAmber
            $statusAccentBar.BackColor = $warnAmber
            $trayIcon.Text = "$appName · $(T '高风险（未锁定上游）' 'High Risk')"
        } elseif ($dirty) {
            $statusLabel.Text = T '全局保护已开启' 'Global Protection Active'
            $statusHint.Text = T '当前仍使用原设置。点「应用更改」使新选项生效。' 'Using previous settings. Click Apply Changes to update.'
            $statusLabel.ForeColor = $warnAmber
            $statusAccentBar.BackColor = $warnAmber
            $trayIcon.Text = "$appName · $(T '全局保护已开启' 'Global Protection Active')"
        } elseif ($isStrongest) {
            $statusLabel.Text = T '全局保护已开启' 'Global Protection Active'
            $statusHint.Text = T '上游 IP 锁定、传输层与包层拦截、物理网卡 IPv6 限制均已开启。' 'Upstream IP pinning, transport/packet blocking, and physical IPv6 block are active.'
            $statusLabel.ForeColor = $okGreen
            $statusAccentBar.BackColor = $okGreen
            $trayIcon.Text = "$appName · $(T '全局保护已开启' 'Global Protection Active')"
        } else {
            $statusLabel.Text = T '全局保护已开启' 'Global Protection Active'
            $statusHint.Text = T '使用自定义防护选项。可以在「防护选项」查看所选配置。' 'Custom protection options active. Review settings in Options tab.'
            $statusLabel.ForeColor = $okGreen
            $statusAccentBar.BackColor = $okGreen
            $trayIcon.Text = "$appName · $(T '全局保护已开启' 'Global Protection Active')"
        }
        $toggleBtn.Text = T '关闭保护' 'Disable Protection'
        $probeBtn.Text = T '测试当前连接' 'Probe Connection'
        $detailsTip.SetToolTip($probeBtn, (T '通过当前 TUN 请求 Cloudflare，不切换保护规则。' 'Probe Cloudflare through the active TUN without changing rules.'))
    } else {
        if (!$uiSettings.PinUpstreamIps) {
            $statusLabel.Text = T '保护未开启（高风险选项）' 'Unprotected (High-Risk Options)'
            $statusHint.Text = T '高风险警告：未勾选上游 IP 锁定，开启后包层拦截将停用，无法阻止 Clash DIRECT 回退或既有直连。' 'High risk: upstream IP pinning unchecked; packet blocking will be disabled.'
            $statusLabel.ForeColor = $warnAmber
            $statusAccentBar.BackColor = $warnAmber
        } else {
            $statusLabel.Text = T '保护未开启' 'Protection Off'
            $statusHint.Text = T '先在代理客户端选择 Global，并开启 TUN，再点「开启全局保护」。' 'Set your proxy client to Global and enable TUN, then choose Enable Global.'
            $statusLabel.ForeColor = $textPrimary
            $statusAccentBar.BackColor = $idleSlate
        }
        $toggleBtn.Text = T '开启全局保护' 'Enable Global'
        $probeBtn.Text = T '测试开关' 'Test Switch'
        $detailsTip.SetToolTip($probeBtn, (T '通过 Cloudflare 检查开关前、临时开启时和恢复后的连接。' 'Test connectivity before, during, and after enabling protection.'))
        $trayIcon.Text = "$appName · $(T '保护未开启' 'Off')"
    }
    $toggleItem.Text = $toggleBtn.Text
    $probeItem.Text = $probeBtn.Text
    $upstreamLabel.Text = (T '直拨上游：' 'Upstream: ') + $state.UpstreamSummary
    $auditLabel.Text = (T '防火墙子层：' 'WFP Audit: ') + $state.AuditSummary
    foreach ($label in @($statusLabel, $statusHint, $upstreamLabel, $auditLabel)) {
        $detailsTip.SetToolTip($label, $label.Text)
    }
}

function Save-UiPreferences {
    try {
        Save-KillSwitchSettings (Get-UiSelectedSettings)
    } catch {
        $progressLabel.ForeColor = [Drawing.Color]::Firebrick
        Show-ActionStage (T "设置未保存：$($_.Exception.Message)" "Settings could not be saved: $($_.Exception.Message)")
    }
}

$script:SuppressUiEvents = $false
$script:LastPinUpstreamChecked = $chkPinUpstream.Checked
$onOptionChanged = {
    if ($script:SuppressUiEvents) { return }
    $script:SuppressUiEvents = $true
    try {
        $pinChanged = ($chkPinUpstream.Checked -ne $script:LastPinUpstreamChecked)
        $script:LastPinUpstreamChecked = $chkPinUpstream.Checked
        Update-UiDependencies
        Save-UiPreferences
        Update-TrayState
        if ($pinChanged -and !$chkPinUpstream.Checked) {
            $progressLabel.ForeColor = [Drawing.Color]::Firebrick
            Show-ActionStage (T '高风险警告：已关闭上游 IP 锁定，包层拦截将停用，无法阻止 DIRECT 回退或既有直连！' 'High risk: disabling upstream pinning turns off packet blocking. DIRECT fallback and existing direct connections may pass.')
        } elseif ($pinChanged -and $chkPinUpstream.Checked -and $null -eq $pendingAction.Pipeline) {
            $progressLabel.ForeColor = [Drawing.SystemColors]::ControlText
            Show-ActionStage (T '已恢复上游 IP 锁定选项。' 'Upstream IP pinning reselected.')
        }
    } finally {
        $script:SuppressUiEvents = $false
    }
}
$chkPinUpstream.Add_CheckedChanged($onOptionChanged)
$chkPacketLayer.Add_CheckedChanged($onOptionChanged)
$chkBlockIpv6.Add_CheckedChanged($onOptionChanged)
$chkAllowLan.Add_CheckedChanged($onOptionChanged)

$autoTaskPending = @{ Pipeline = $null; Async = $null; WantStart = $false; WantEnable = $false; Dirty = $false }
$autoTaskTimer = [Windows.Forms.Timer]::new()
$autoTaskTimer.Interval = 40
$autoTaskTimer.Add_Tick({
    if ($null -eq $autoTaskPending.Pipeline -or !$autoTaskPending.Async.IsCompleted) { return }
    $autoTaskTimer.Stop()
    $p = $autoTaskPending.Pipeline
    $asyncHandle = $autoTaskPending.Async
    $ws = $autoTaskPending.WantStart
    $we = $autoTaskPending.WantEnable
    $autoTaskPending.Pipeline = $null
    $autoTaskPending.Async = $null
    try {
        [void]$p.EndInvoke($asyncHandle)
        if ($p.HadErrors) { throw [string]$p.Streams.Error[0] }
        $tNow = Get-ScheduledTask -TaskName $autoStartTaskName -ErrorAction SilentlyContinue
        $script:SuppressUiEvents = $true
        try {
            $chkAutoStart.Checked = ($null -ne $tNow)
            $chkAutoEnableOnStart.Enabled = ($null -ne $tNow)
            $chkAutoEnableOnStart.Checked = ($null -ne $tNow -and ($tNow.Actions[0].Arguments -match '(?i)-AutoEnable\b'))
        } finally { $script:SuppressUiEvents = $false }
        $state.LastResult = if (-not $ws) { T '已关闭开机自动启动托盘。' 'Auto-start disabled.' }
            elseif ($we) { T '已设置开机自启托盘并自动开启保护。' 'Auto-start & auto-enable configured.' }
            else { T '已设置开机自启托盘（默认不自动开启保护）。' 'Auto-start configured (manual enable).' }
        $progressLabel.ForeColor = $okGreen
        Show-ActionStage $state.LastResult
    } catch {
        [void][Windows.Forms.MessageBox]::Show((T "更新开机自启任务失败：$($_.Exception.Message)" "Failed to update auto-start task: $($_.Exception.Message)"), $appName, 'OK', 'Warning')
    } finally {
        $p.Dispose()
    }
    if ($autoTaskPending.Dirty) {
        $autoTaskPending.Dirty = $false
        & $updateAutoStartTask
    }
})

$updateAutoStartTask = {
    if ($script:SuppressUiEvents) { return }
    $wantStart = $chkAutoStart.Checked
    $wantEnable = ($wantStart -and $chkAutoEnableOnStart.Checked)
    $chkAutoEnableOnStart.Enabled = $wantStart
    if ($null -ne $autoTaskPending.Pipeline) {
        $autoTaskPending.Dirty = $true
        return
    }
    $trayEntry = Join-Path $PSScriptRoot 'TrayEntry.ps1'
    $scriptTarget = if (Test-Path -LiteralPath $trayEntry -PathType Leaf) { $trayEntry } else { Join-Path $PSScriptRoot 'Clash-Kill-Switch.ps1' }
    $trustedStartup = $true
    if ($wantStart) {
        try {
            $trustedStartup = (Test-ProtectedExecutablePath $PSScriptRoot -RequireTrustedAncestors) -and (Test-ProtectedExecutablePath $scriptTarget -RequireTrustedAncestors)
            $requiredFiles = @('Clash-Kill-Switch.ps1', 'Tray.ps1', 'KillSwitch.cs')
            $optionalFiles = @('AppProtection.ps1', 'MihomoAppGuard.exe', 'managed-core.sha256', 'settings.json', 'client.local.json')
            if ($scriptTarget -eq $trayEntry) { $requiredFiles += 'MihomoGuard.ico' }
            else { $optionalFiles += 'MihomoGuard.ico' }
            foreach ($name in $requiredFiles + $optionalFiles) {
                $dependency = Join-Path $PSScriptRoot $name
                if ($name -in $optionalFiles -and !(Test-Path -LiteralPath $dependency)) { continue }
                if (!(Test-Path -LiteralPath $dependency -PathType Leaf) -or !(Test-ProtectedExecutablePath $dependency -RequireTrustedAncestors)) {
                    $trustedStartup = $false
                    break
                }
            }
        } catch {
            $trustedStartup = $false
        }
    }
    if (!$trustedStartup) {
        $script:SuppressUiEvents = $true
        try { $chkAutoStart.Checked = $false; $chkAutoEnableOnStart.Enabled = $false } finally { $script:SuppressUiEvents = $false }
        [void][Windows.Forms.MessageBox]::Show((T '无法确认程序文件及目录受管理员保护，已取消开机自启。请通过安装器安装到 Program Files 后重试。' 'Auto-start was canceled because the app files or folder could not be verified. Install to Program Files and try again.'), $appName, 'OK', 'Warning')
        return
    }

    $sysPs = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $argStr = if ($scriptTarget -eq $trayEntry) {
        if ($wantEnable) { "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$scriptTarget`" -AutoEnable" }
        else { "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$scriptTarget`"" }
    } else {
        if ($wantEnable) { "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$scriptTarget`" -Tray -AutoEnable" }
        else { "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$scriptTarget`" -Tray" }
    }
    $userId = [Security.Principal.WindowsIdentity]::GetCurrent().Name

    $p = [PowerShell]::Create()
    [void]$p.AddScript({
        param($tName, $ws, $psExe, $aStr, $uId)
        if (-not $ws) {
            Unregister-ScheduledTask -TaskName $tName -Confirm:$false -ErrorAction SilentlyContinue
        } else {
            $act = New-ScheduledTaskAction -Execute $psExe -Argument $aStr
            $trg = New-ScheduledTaskTrigger -AtLogOn
            $pri = New-ScheduledTaskPrincipal -UserId $uId -LogonType Interactive -RunLevel Highest
            $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)
            Register-ScheduledTask -TaskName $tName -Action $act -Trigger $trg -Principal $pri -Settings $set -Force | Out-Null
        }
    }).AddArgument($autoStartTaskName).AddArgument($wantStart).AddArgument($sysPs).AddArgument($argStr).AddArgument($userId)

    $autoTaskPending.Pipeline = $p
    $autoTaskPending.WantStart = $wantStart
    $autoTaskPending.WantEnable = $wantEnable
    $autoTaskPending.Async = $p.BeginInvoke()
    $progressLabel.ForeColor = $textMuted
    Show-ActionStage (T '正在后台更新开机自启设置…' 'Updating auto-start task...')
    $autoTaskTimer.Start()
}
$chkAutoStart.Add_CheckedChanged($updateAutoStartTask)
$chkAutoEnableOnStart.Add_CheckedChanged($updateAutoStartTask)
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
$watcherLifetime = @{ Runspace = $null }
$watcherPending = @{ Pipeline = $null; Async = $null; Generation = 0 }
$coreScriptPath = Join-Path $PSScriptRoot 'Clash-Kill-Switch.ps1'
$script:CoreHelperFunctions = $null

function Get-CoreHelperFunctions {
    if ($null -ne $script:CoreHelperFunctions) { return $script:CoreHelperFunctions }

    $tokens = $null
    $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($coreScriptPath, [ref]$tokens, [ref]$errors)
    if ($errors) { throw 'Unable to parse the protection helpers.' }

    $defs = [System.Collections.Generic.List[object]]::new()
    foreach ($definition in $ast.EndBlock.Statements) {
        if ($definition -is [Management.Automation.Language.FunctionDefinitionAst]) {
            $extent = $definition.Body.Extent.Text
            $body = $extent.Substring(1, $extent.Length - 2)
            if ($definition.Parameters) {
                $parameters = ($definition.Parameters | ForEach-Object { $_.Extent.Text }) -join ', '
                $body = "param($parameters)`n$body"
            }
            $defs.Add([pscustomobject]@{ Name = $definition.Name; Body = $body })
        }
    }
    $script:CoreHelperFunctions = $defs.ToArray()
    return $script:CoreHelperFunctions
}

function New-CoreHelperRunspace([bool]$IncludeWorkerState) {
    $initialState = [Management.Automation.Runspaces.InitialSessionState]::CreateDefault2()
    foreach ($fn in (Get-CoreHelperFunctions)) {
        $initialState.Commands.Add([Management.Automation.Runspaces.SessionStateFunctionEntry]::new(
            $fn.Name, $fn.Body))
    }
    $initialState.Variables.Add([Management.Automation.Runspaces.SessionStateVariableEntry]::new(
        'ErrorActionPreference', 'Stop', 'Propagate background errors'))
    if ($IncludeWorkerState) {
        $initialState.Variables.Add([Management.Automation.Runspaces.SessionStateVariableEntry]::new(
            'TrayWorkerState', $workerState, 'Current protection session and mutex'))
    }
    foreach ($name in @('TunAlias', 'ClashExe', 'CageExe', 'MihomoConfig', 'ExplicitClashExe', 'ExplicitCageExe', 'SettingsPath', 'IsZh')) {
        $initialState.Variables.Add([Management.Automation.Runspaces.SessionStateVariableEntry]::new(
            $name, (Get-Variable -Name $name -ValueOnly), 'Protection configuration'))
    }

    foreach ($name in @('T', 'Format-TrayUpstream')) {
        $initialState.Commands.Add([Management.Automation.Runspaces.SessionStateFunctionEntry]::new(
            $name, (Get-Item "Function:$name").Definition))
    }
    $runspace = [RunspaceFactory]::CreateRunspace($initialState)
    try {
        $runspace.ThreadOptions = 'ReuseThread'
        $runspace.Open()
        return $runspace
    } catch {
        $runspace.Dispose()
        throw
    }
}

function Get-TrayWorker {
    if ($workerLifetime.Runspace) { return $workerLifetime.Runspace }
    $workerLifetime.Runspace = New-CoreHelperRunspace $true
    return $workerLifetime.Runspace
}

function Get-DriftWatcherRunspace {
    if ($watcherLifetime.Runspace) { return $watcherLifetime.Runspace }
    $watcherLifetime.Runspace = New-CoreHelperRunspace $false
    return $watcherLifetime.Runspace
}

function Close-IdleTrayWorker {
    if ($workerLifetime.Runspace -and !$workerState.Session -and !$workerState.Lock) {
        $workerLifetime.Runspace.Dispose()
        $workerLifetime.Runspace = $null
    }
}

function Close-IdleDriftWatcher {
    if ($watcherLifetime.Runspace -and $null -eq $watcherPending.Pipeline -and $null -eq $state.Session) {
        $watcherLifetime.Runspace.Dispose()
        $watcherLifetime.Runspace = $null
    }
}

$runWorkerAction = {
    param($kind, $settings, [bool]$enableClaude)
    $result = @{ Started = $null; Audit = $null; Message = $null; Warning = $false; ModeProtection = $null }
    switch ($kind) {
        'Enable' {
            $managedManifest = Join-Path (Split-Path -Parent $script:SettingsPath) 'managed-core.sha256'
            $controller = $null
            if (Test-Path -LiteralPath $managedManifest -PathType Leaf) {
                $existingMode = Invoke-ModeProtectionBroker status
                if ($existingMode.Mode -eq 'rule') {
                    $result.ModeProtection = $existingMode
                    $result.Message = T '正在使用规则保护。' 'Rule protection is selected.'
                    return $result
                }
                if ($settings.PinUpstreamIps -and $settings.PacketLayerLock) {
                    try { $controller = Get-ModeProtectionController } catch {
                        if ($existingMode.Mode -eq 'global') { throw }
                        $result.Warning = $true
                        $result.Message = T '已使用旧版全局保护。同步联锁需要受信核心。' 'Legacy Global protection is in use. The synchronous interlock requires the approved core.'
                    }
                }
            }
            Save-KillSwitchSettings $settings
            $held = Enter-NamedMutex 'Global\ClashManualKillSwitch' 'The kill switch is already running.'
            try { $result.Started = Start-Protection $false $settings -1 }
            catch { Exit-NamedMutex $held; throw }
            $TrayWorkerState.Session = $result.Started.Session
            $TrayWorkerState.Lock = $held
            if ($controller) {
                $null = Invoke-ModeProtectionBroker stage -Mode global
                $null = Invoke-MihomoPipeRequest $controller.Pipe '/configs' -Method PATCH -Body '{"mode":"global"}' -ExpectedCoreHash $controller.Hash
                $result.ModeProtection = Invoke-ModeProtectionBroker status
            }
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
        'SelectRuleProtection' {
            $controller = $null
            try { $controller = Get-ModeProtectionController }
            catch { $null = Get-InstalledModeProtectionCore }
            $null = Invoke-ModeProtectionBroker stage -Mode rule
            # The system service must own a verified packet hold before the old session is closed.
            try {
                if ($null -ne $TrayWorkerState.Session) { $TrayWorkerState.Session.Dispose() }
            } finally {
                $TrayWorkerState.Session = $null
                $mutex = $TrayWorkerState.Lock
                $TrayWorkerState.Lock = $null
                Exit-NamedMutex $mutex
            }
            if ($controller) {
                $running = (Invoke-MihomoPipeRequest $controller.Pipe '/configs' -ExpectedCoreHash $controller.Hash) | ConvertFrom-Json
                if ($running.mode -eq 'rule' -and $running.tun.enable) {
                    $null = Invoke-MihomoPipeRequest $controller.Pipe '/clashkill-interlock' -Method POST -ExpectedCoreHash $controller.Hash
                }
            }
            $result.ModeProtection = Invoke-ModeProtectionBroker status
            $result.Message = if (!$controller) {
                T '已选择规则保护，网络保持断开。请启动受信核心并在 Clash Verge 使用规则模式。' 'Rule protection selected. The network stays blocked until the approved core starts in Rule mode.'
            } elseif ($result.ModeProtection.Held) {
                T '已选择规则保护。请在 Clash Verge 切到规则模式以恢复连接。' 'Rule protection selected. Switch Clash Verge to Rule to restore the connection.'
            } else {
                T '规则保护已启用。' 'Rule protection is active.'
            }
        }
        'SelectGlobalProtection' {
            if (!$settings.PinUpstreamIps -or !$settings.PacketLayerLock) {
                throw (T '请先启用上游固定和包层锁定，再从规则保护切回全局保护。' 'Enable upstream pinning and packet layer protection before returning to Global protection.')
            }
            $controller = Get-ModeProtectionController
            $null = Invoke-ModeProtectionBroker stage -Mode global
            $null = Invoke-MihomoPipeRequest $controller.Pipe '/configs' -Method PATCH -Body '{"mode":"global"}' -ExpectedCoreHash $controller.Hash
            if ($null -eq $TrayWorkerState.Session) {
                Save-KillSwitchSettings $settings
                $mutex = Enter-NamedMutex 'Global\ClashManualKillSwitch' 'The kill switch is already running.'
                try { $result.Started = Start-Protection $false $settings -1 }
                catch { Exit-NamedMutex $mutex; throw }
                $TrayWorkerState.Session = $result.Started.Session
                $TrayWorkerState.Lock = $mutex
            }
            # A second core confirmation releases the hold only after the service reads back the Global packet filters.
            $null = Invoke-MihomoPipeRequest $controller.Pipe '/configs' -Method PATCH -Body '{"mode":"global"}' -ExpectedCoreHash $controller.Hash
            $result.ModeProtection = Invoke-ModeProtectionBroker status
            $result.Warning = [bool]$result.ModeProtection.Held
            $result.Message = if ($result.Warning) {
                T '全局网络闸仍闭合。请核对全局防护并重试。' 'The network remains blocked. Check Global protection and try again.'
            } else {
                T '全局保护已恢复。' 'Global protection is active.'
            }
        }
        'SetClaudeFiltering' {
            $controller = Get-ModeProtectionController
            $current = Invoke-ModeProtectionBroker status
            if ($current.Mode -ne 'rule' -or $current.Held -or !$current.RuleBoundary) {
                throw (T '请先恢复规则保护。' 'Restore Rule protection first.')
            }
            if ($current.Claude -ne $enableClaude) {
                $null = Invoke-ModeProtectionBroker stage -Mode rule -Claude:$enableClaude
                $null = Invoke-MihomoPipeRequest $controller.Pipe '/clashkill-interlock' -Method POST -ExpectedCoreHash $controller.Hash
                $current = Invoke-ModeProtectionBroker status
            }
            if ($current.Mode -ne 'rule' -or $current.Held -or !$current.RuleBoundary -or $current.Claude -ne $enableClaude) {
                throw (T '未能确认 Claude 域名拦截状态。' 'Could not verify Claude filtering status.')
            }
            $result.ModeProtection = $current
            $result.Message = if ($enableClaude) {
                T 'Claude 域名拦截已开启。' 'Claude filtering is enabled.'
            } else {
                T 'Claude 域名拦截已关闭。' 'Claude filtering is disabled.'
            }
        }
        'DisableManagedProtection' {
            $currentMode = Invoke-ModeProtectionBroker status
            $result.ModeProtection = Invoke-ModeProtectionBroker off
            if ($currentMode.Claude) {
                try {
                    $controller = Get-ModeProtectionController
                    $null = Invoke-MihomoPipeRequest $controller.Pipe '/clashkill-interlock' -Method POST -ExpectedCoreHash $controller.Hash
                } catch {
                    $result.Warning = $true
                    $result.Message = T '已关闭模式保护。若 Claude 拦截仍存在，请在 Clash Verge 重载当前配置。' 'Mode protection is off. Reload the current Clash Verge profile if the Claude rules are still present.'
                }
            }
            if ($null -ne $TrayWorkerState.Session) {
                try { $TrayWorkerState.Session.Dispose() }
                finally {
                    $TrayWorkerState.Session = $null
                    $mutex = $TrayWorkerState.Lock
                    $TrayWorkerState.Lock = $null
                    Exit-NamedMutex $mutex
                }
            }
            if (!$result.Message) { $result.Message = T '已关闭模式保护。' 'Mode protection is off.' }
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
            $result.Message = T "校验通过。上游：$(Format-TrayUpstream $res.UpstreamSummary)" "Validation passed. Upstream: $($res.UpstreamSummary)"
        }
        'Probe' {
            if ($null -eq $TrayWorkerState.Session) {
                $result.Message = Invoke-ProtectionProbe $settings -Chinese:$script:IsZh
            } else {
                & curl.exe -q -4 --noproxy '*' --connect-timeout 2 --max-time 3 --silent --fail 'https://www.cloudflare.com/cdn-cgi/trace' | Out-Null
                $result.Warning = $LASTEXITCODE -ne 0
                $result.Message = if ($result.Warning) {
                    T "TUN HTTPS 探活失败（退出码 $LASTEXITCODE）。" "TUN HTTPS probe failed (exit code $LASTEXITCODE)."
                } else { T 'TUN HTTPS 探活正常。' 'TUN HTTPS probe passed.' }
            }
        }
    }
    if ($kind -ne 'Disable') {
        try { $result.Audit = (Get-SublayerAuditSummary -Chinese:$script:IsZh).Summary }
        catch { $result.Audit = T "巡检暂不可用：$($_.Exception.Message)" "Audit unavailable: $($_.Exception.Message)" }
    }
    $result
}

$actionTimer = [Windows.Forms.Timer]::new()
$actionTimer.Interval = 25
$ringDismissTimer = [Windows.Forms.Timer]::new()
$ringDismissTimer.Interval = 350
$ringDismissTimer.Add_Tick({
    $ringDismissTimer.Stop()
    Set-ProgressRingActive $false
})

function Set-ProgressRingActive([bool]$active) {
    $progressRing.Visible = $active
    $progressPctLabel.Visible = $active
    if ($active) {
        $progressLabel.Left = $progressPctLabel.Right + 3
    } else {
        $progressLabel.Left = $progressRing.Left
    }
    $progressLabel.Width = $form.ClientSize.Width - $progressRing.Left - $progressLabel.Left
}

function Queue-UiAction([string]$kind, [string]$caption, [bool]$enableClaude = $false) {
    if ($null -ne $pendingAction.Pipeline) { return }
    $settings = Get-UiSelectedSettings
    $pipeline = [PowerShell]::Create()
    try {
        $pipeline.Runspace = Get-TrayWorker
        [void]$pipeline.AddScript($runWorkerAction.ToString()).AddArgument($kind).AddArgument($settings).AddArgument($enableClaude)
        $async = $pipeline.BeginInvoke()
    } catch {
        $pipeline.Dispose()
        Close-IdleTrayWorker
        [void][Windows.Forms.MessageBox]::Show($_.Exception.Message, $appName, 'OK', 'Error')
        return
    }
    $ringDismissTimer.Stop()
    $pendingAction.Pipeline = $pipeline
    $pendingAction.Async = $async
    $pendingAction.Kind = $kind
    $pendingAction.Settings = $settings
    $modeRead.Generation++
    Update-TrayState
    $progressLabel.ForeColor = $textPrimary
    $progressLabel.Visible = $true
    $script:ProgressPercent = 8.0
    $progressPctLabel.Text = '8%'
    Set-ProgressRingActive $true
    Show-ActionStage $caption
    $actionTimer.Start()
}

$actionTimer.Add_Tick({
    if ($progressRing.Visible -and !$pendingAction.Async.IsCompleted) {
        $progressRing.Step(12)
        if ($script:ProgressPercent -lt 92.0) {
            $script:ProgressPercent += [Math]::Max(0.35, (92.0 - $script:ProgressPercent) * 0.045)
            $progressPctLabel.Text = ("{0}%" -f [int][Math]::Floor($script:ProgressPercent))
        }
    }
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
            Resume-ModeTransitionNetwork
            $state.ActiveSettings = $pendingAction.Settings
            $state.TunIfIndex = $result.Started.TunIfIndex
            $state.TunChanged = $false
            $state.UpstreamSummary = Format-TrayUpstream $result.Started.UpstreamSummary
            $state.UpstreamFingerprint = [string]$result.Started.UpstreamFingerprint
            $state.ControllerDrift = $false
            $state.ControllerDriftReason = ''
            $state.ControllerCheckTick = 0
            $state.SessionGeneration++
        }
        if ($result.ModeProtection) { $state.ModeProtection = $result.ModeProtection }
        if ($result.Audit) { $state.AuditSummary = $result.Audit }
    } catch {
        $failure = $_.Exception.Message
    } finally {
        $state.Session = $workerState.Session
        if ($null -eq $state.Session) {
            try { Resume-ModeTransitionNetwork } catch { $failure = $_.Exception.Message }
            $state.ActiveSettings = $null
            $state.TunIfIndex = [uint32]0
            $state.TunChanged = $false
            $state.UpstreamFingerprint = ''
            $state.ControllerDrift = $false
            $state.ControllerDriftReason = ''
            $state.ControllerCheckTick = 0
            $state.SessionGeneration++
        }
        $pipeline.Dispose()
        $pendingAction.Pipeline = $null
        $pendingAction.Async = $null
        Close-IdleTrayWorker
        if ($null -eq $state.Session) { Close-IdleDriftWatcher }
        $tunTimer.Enabled = $null -ne $state.Session
        if ($failure) {
            Set-ProgressRingActive $false
            $progressLabel.ForeColor = $errRed
            $state.LastResult = T "操作失败：$failure" "Operation failed: $failure"
            Show-ActionStage $state.LastResult
        } else {
            $progressPctLabel.Text = '100%'
            $message = switch ($kind) {
                'Enable' {
                    if ($result.Message) { $result.Message }
                    else { T '已开启保护。' 'Protection enabled.' }
                }
                'Disable' { T '已关闭保护。' 'Protection disabled.' }
                'Refresh' { T '已应用设置并刷新节点。' 'Settings applied and node refreshed.' }
                'Audit' { T '已更新子层巡检。' 'WFP sublayer audit updated.' }
                default { ($result.Message -replace '\r?\n', '  ') }
            }
            if ($result.Warning) { $progressLabel.ForeColor = $warnAmber } else { $progressLabel.ForeColor = $textMuted }
            $state.LastResult = $message
            Show-ActionStage $state.LastResult
            $ringDismissTimer.Start()
        }
        Update-TrayState
    }
    if ($failure) {
        [void][Windows.Forms.MessageBox]::Show($failure, $appName, 'OK', 'Error')
    }
})

$toggleAction = {
    if ($state.ModeProtection -and $state.ModeProtection.Mode -in 'global','rule') {
        Queue-UiAction 'DisableManagedProtection' (T '正在关闭模式保护…' 'Turning off mode protection...')
        return
    }
    if ($null -eq $state.Session) { Queue-UiAction 'Enable' (T '正在检查 TUN、解析节点并安装规则…' 'Checking TUN, resolving node & installing WFP filters...') }
    else { Queue-UiAction 'Disable' (T '正在撤销防护规则…' 'Removing WFP protection filters...') }
}
$refreshAction = {
    if ($null -ne $state.Session) { Queue-UiAction 'Refresh' (T '正在解析节点并更新规则…' 'Resolving node & refreshing WFP filters...') }
}
$toggleBtn.Add_Click($toggleAction)
$toggleItem.Add_Click($toggleAction)
$applyBtn.Add_Click($refreshAction)
$applyItem.Add_Click($refreshAction)
$optionsApplyBtn.Add_Click({
    Save-UiPreferences
    if ($null -ne $state.Session) {
        Queue-UiAction 'Refresh' (T '正在解析节点并更新规则…' 'Resolving node & refreshing WFP filters...')
    } else {
        $progressLabel.ForeColor = $okGreen
        $state.LastResult = T '防护选项已保存（将在下次开启保护时生效）。' 'Options saved (will apply when protection is enabled).'
        Show-ActionStage $state.LastResult
        Update-TrayState
    }
})
$modeBtn.Add_Click({ Queue-UiAction 'SelectRuleProtection' (T '正在交接到规则保护…' 'Switching to Rule protection...') })
$claudeFilterBtn.Add_Click({
    Queue-UiAction 'SetClaudeFiltering' (T '正在更新 Claude 域名拦截…' 'Updating Claude filtering...') (!$state.ModeProtection.Claude)
})
$claudeLinksBtn.Add_Click({
    try {
        if (!(Test-ProtectedExecutablePath $dispatcherSettings -RequireTrustedAncestors)) {
            throw (T '无法验证外链设置文件。请重新运行安装器。' 'The link setup could not be verified. Run the installer again.')
        }
        & $dispatcherSettings -Action Configure | Out-Null
    } catch {
        [void][Windows.Forms.MessageBox]::Show($_.Exception.Message, $appName, 'OK', 'Warning')
    }
})
$restoreGlobalBtn.Add_Click({ Queue-UiAction 'SelectGlobalProtection' (T '正在恢复全局保护…' 'Restoring Global protection...') })
$validateBtn.Add_Click({ Queue-UiAction 'Validate' (T '正在校验规则…' 'Validating WFP filters...') })
$probeBtn.Add_Click({ Queue-UiAction 'Probe' (T '正在检查 HTTPS 连通性…' 'Probing HTTPS connectivity...') })
$probeItem.Add_Click({ & $showWindow; $tabs.SelectedTab = $diagnosticsPage; Queue-UiAction 'Probe' (T '正在检查 HTTPS 连通性…' 'Probing HTTPS connectivity...') })
$auditBtn.Add_Click({ Queue-UiAction 'Audit' (T '正在读取防火墙子层…' 'Auditing WFP sublayers...') })
$openItem.Add_Click($showWindow)
$trayIcon.Add_DoubleClick($showWindow)
$trayIcon.Add_MouseClick({
    param($sender, $eventArgs)
    if ($eventArgs.Button -eq [Windows.Forms.MouseButtons]::Left) { & $showWindow }
})
$form.Add_KeyDown({
    param($sender, $eventArgs)
    if ($eventArgs.KeyCode -eq 'Escape') {
        $eventArgs.SuppressKeyPress = $true
        $form.Hide()
    }
})
$copyBtn.Add_Click({
    try {
        $report = @("$appName v$appVersion", $clientLabel, $statusLabel.Text, $statusHint.Text, $upstreamLabel.Text, $auditLabel.Text, $state.LastResult)
        [Windows.Forms.Clipboard]::SetText(($report -join [Environment]::NewLine))
        $progressLabel.ForeColor = [Drawing.SystemColors]::ControlText
        Show-ActionStage (T '诊断摘要已复制。' 'Diagnostics copied.')
    } catch {
        [void][Windows.Forms.MessageBox]::Show($_.Exception.Message, $appName, 'OK', 'Warning')
    }
})
$checkUpdateAction = {
    $repoReleasesUrl = 'https://github.com/makelifeasier/mihomo-kill-switch-windows/releases'
    $apiUrl = 'https://api.github.com/repos/makelifeasier/mihomo-kill-switch-windows/releases/latest'
    $progressLabel.ForeColor = $textPrimary
    Show-ActionStage (T '正在检查更新…' 'Checking for updates...')
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $rel = Invoke-RestMethod -Uri $apiUrl -TimeoutSec 6 -Headers @{ 'User-Agent' = "Mihomo-Kill-Switch/$appVersion" } -ErrorAction Stop
        $latestTag = ($rel.tag_name -replace '^v', '').Trim()
        $curVer = [version]($appVersion -replace '-.*$', '')
        $latVer = $null
        if (-not [version]::TryParse($latestTag, [ref]$latVer)) {
            $state.LastResult = T "无法比较版本标签（$latestTag）。" "Cannot compare release tag ($latestTag)."
            $progressLabel.ForeColor = $warnAmber
            Show-ActionStage $state.LastResult
            [void][Windows.Forms.MessageBox]::Show($state.LastResult, $appName, 'OK', 'Warning')
        } elseif ($latVer -gt $curVer -or ($latVer -eq $curVer -and $appVersion.Contains('-'))) {
            $state.LastResult = T "发现新版本 v$latestTag。" "New version v$latestTag available."
            $progressLabel.ForeColor = $accentBlue
            Show-ActionStage $state.LastResult
            if ([Windows.Forms.MessageBox]::Show((T "发现新版本 v$latestTag（当前 v$appVersion）。`n是否打开 GitHub 发布页下载？" "New version v$latestTag is available (current v$appVersion).`nOpen GitHub Releases to download?"), $appName, 'YesNo', 'Information') -eq 'Yes') {
                $targetUrl = if ($rel.html_url) { $rel.html_url } else { $repoReleasesUrl }
                Start-Process $targetUrl
            }
        } else {
            $state.LastResult = T "当前已是最新版本 v$appVersion。" "You are on the latest version v$appVersion."
            $progressLabel.ForeColor = $okGreen
            Show-ActionStage $state.LastResult
            [void][Windows.Forms.MessageBox]::Show((T "当前已是最新版本 v$appVersion。" "You are on the latest version v$appVersion."), $appName, 'OK', 'Information')
        }
    } catch {
        $state.LastResult = T '无法访问发布信息（仓库可能为私有或离线）。' 'Cannot reach release info (repo may be private or offline).'
        $progressLabel.ForeColor = $warnAmber
        Show-ActionStage $state.LastResult
        if ([Windows.Forms.MessageBox]::Show((T "无法获取最新版本信息（$($_.Exception.Message)）。`n是否打开 GitHub 发布页查看？" "Could not fetch release info ($($_.Exception.Message)).`nOpen GitHub Releases page?"), $appName, 'YesNo', 'Warning') -eq 'Yes') {
            Start-Process $repoReleasesUrl
        }
    }
}
$checkUpdateBtn.Add_Click($checkUpdateAction)
$updateItem.Add_Click($checkUpdateAction)

$restartItem.Add_Click({
    if ($null -ne $state.Session) {
        [void][Windows.Forms.MessageBox]::Show((T '请先关闭保护后再重启托盘，避免无保护空窗。' 'Please disable protection before restarting the tray.'), $appName, 'OK', 'Warning')
        return
    }
    $appExitWarning = if (Get-Command Get-AppProtectionExitWarning -ErrorAction SilentlyContinue) { Get-AppProtectionExitWarning } else { $null }
    if ($appExitWarning) {
        [void][Windows.Forms.MessageBox]::Show($appExitWarning + (T ' 请先切换为服务托管再重启托盘。' ' Switch to service hosting before restarting the tray.'), $appName, 'OK', 'Warning')
        return
    }
    $sysPsR = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $trayEntry = Join-Path $PSScriptRoot 'TrayEntry.ps1'
    $scriptTarget = if (Test-Path -LiteralPath $trayEntry -PathType Leaf) { $trayEntry } else { Join-Path $PSScriptRoot 'Clash-Kill-Switch.ps1' }
    $launchCmd = if ($scriptTarget -eq $trayEntry) { "Start-Sleep -Milliseconds 800; & '$scriptTarget'" } else { "Start-Sleep -Milliseconds 800; & '$scriptTarget' -Tray" }
    try {
        Start-Process -FilePath $sysPsR -ArgumentList @('-NoProfile', '-WindowStyle', 'Hidden', '-ExecutionPolicy', 'Bypass', '-Command', $launchCmd) -WindowStyle Hidden
        $state.Exiting = $true
        $form.Close()
    } catch {
        [void][Windows.Forms.MessageBox]::Show((T "重启托盘失败：$($_.Exception.Message)" "Could not restart the tray: $($_.Exception.Message)"), $appName, 'OK', 'Error')
    }
})

$exitItem.Add_Click({
    if ($state.Session -and [Windows.Forms.MessageBox]::Show(
            (T '退出后将撤销本工具的断线保护。确定退出吗？' 'Exiting will remove kill switch protection. Are you sure?'), $appName, 'YesNo', 'Warning',
            'Button2') -ne 'Yes') { return }
    $appExitWarning = if (Get-Command Get-AppProtectionExitWarning -ErrorAction SilentlyContinue) { Get-AppProtectionExitWarning } else { $null }
    if ($appExitWarning -and [Windows.Forms.MessageBox]::Show(
            $appExitWarning + (T ' 确定退出吗？' ' Exit anyway?'), $appName, 'YesNo', 'Warning', 'Button2') -ne 'Yes') { return }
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

function Resume-ModeTransitionNetwork {
    if ($null -eq $state.ModeTransitionHold) { return }
    $state.ModeTransitionHold.Dispose()
    $state.ModeTransitionHold = $null
}

$watcherPollTimer = [Windows.Forms.Timer]::new()
$watcherPollTimer.Interval = 200
$completeDriftCheck = {
    if ($null -eq $watcherPending.Pipeline -or !$watcherPending.Async.IsCompleted) { return }
    $watcherPollTimer.Stop()
    $p = $watcherPending.Pipeline
    $async = $watcherPending.Async
    $gen = $watcherPending.Generation
    $watcherPending.Pipeline = $null
    $watcherPending.Async = $null
    $driftNow = $false
    $modeConflict = $false
    $verified = $false
    $reasonNow = ''
    try {
        $items = $p.EndInvoke($async)
        if ($p.HadErrors) {
            $driftNow = $true
            $reasonNow = T "无法读取本地 Clash 控制器状态：$($p.Streams.Error[0])" "Could not read the local Clash controller: $($p.Streams.Error[0])"
        } elseif ($items -and $items.Count -gt 0) {
            $res = $items[-1]
            $driftNow = [bool]$res.Drifted
            $modeConflict = [bool]$res.ModeConflict
            $verified = !$driftNow
            $reasonNow = [string]$res.Reason
        }
    } catch {
        $driftNow = $true
        $reasonNow = T "无法读取本地 Clash 控制器状态：$($_.Exception.Message)" "Could not read the local Clash controller: $($_.Exception.Message)"
    } finally {
        $p.Dispose()
    }
    if ($null -eq $state.Session -or $null -ne $pendingAction.Pipeline -or $gen -ne $state.SessionGeneration) {
        Close-IdleDriftWatcher
        return
    }
    try {
        if ($modeConflict -and $null -eq $state.ModeTransitionHold) {
            $state.ModeTransitionHold = [ClashKillSwitch]::HoldForModeTransition($false)
        } elseif ($verified) {
            Resume-ModeTransitionNetwork
        }
    } catch {
        $driftNow = $true
        $reasonNow = T "无法更新模式联锁：$($_.Exception.Message)" "Could not update mode interlock: $($_.Exception.Message)"
    }
    if ($null -ne $state.ModeTransitionHold -and $driftNow) {
        $reasonNow = T '全局保护与 Clash Verge 的模式不匹配，网络已断开。请将 Clash Verge 切回 Global。' 'Global Protection and Clash Verge disagree. Network is held. Return Clash Verge to Global.'
    }
    $changed = ($driftNow -ne $state.ControllerDrift) -or ($driftNow -and ($reasonNow -ne $state.ControllerDriftReason))
    if ($changed) {
        $state.ControllerDrift = $driftNow
        $state.ControllerDriftReason = if ($driftNow) { $reasonNow } else { '' }
        Update-TrayState
        if ($driftNow) {
            $trayIcon.ShowBalloonTip(4500, $appName, $state.ControllerDriftReason, 'Warning')
        }
    }
}
$watcherPollTimer.Add_Tick($completeDriftCheck)

# Read-only watcher: 3s TUN health check + throttled 9s (every 3rd tick) Mihomo controller mode/upstream drift check.
$tunTimer = [Windows.Forms.Timer]::new()
$tunTimer.Interval = 3000
$tunTimer.Add_Tick({
    & $completeDriftCheck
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
            $trayIcon.ShowBalloonTip(4500, $appName, (T 'TUN 已断开或重建。恢复后打开面板刷新节点。' 'TUN disconnected or recreated. Open panel to refresh.'), 'Warning')
        }
    }

    $state.ControllerCheckTick++
    if ($state.ControllerCheckTick % 3 -eq 0 -and $null -eq $watcherPending.Pipeline) {
        $active = $state.ActiveSettings
        $requiredTun = if ($MihomoConfig) { $TunAlias } else { '' }
        $p = [PowerShell]::Create()
        try {
            $p.Runspace = Get-DriftWatcherRunspace
            [void]$p.AddScript({
                param($pinUpstream, $fingerprint, $extraIps, $blockIpv6, $requiredTunName)
                Test-MihomoControllerDrift ([bool]$pinUpstream) ([string]$fingerprint) ([string[]]$extraIps) ([bool]$blockIpv6) ([string]$requiredTunName) $script:IsZh
            }.ToString()).AddArgument([bool]$active.PinUpstreamIps).AddArgument([string]$state.UpstreamFingerprint).AddArgument([string[]]$active.ExtraAllowedIps).AddArgument([bool]$active.BlockPhysicalIpv6).AddArgument([string]$requiredTun)
            $watcherPending.Pipeline = $p
            $watcherPending.Async = $p.BeginInvoke()
            $watcherPending.Generation = $state.SessionGeneration
            $watcherPollTimer.Start()
        } catch {
            $p.Dispose()
            $reasonNow = T "无法启动控制器漂移巡检：$($_.Exception.Message)" "Could not start the controller drift check: $($_.Exception.Message)"
            if (!$state.ControllerDrift -or $state.ControllerDriftReason -ne $reasonNow) {
                $state.ControllerDrift = $true
                $state.ControllerDriftReason = $reasonNow
                Update-TrayState
                $trayIcon.ShowBalloonTip(4500, $appName, $state.ControllerDriftReason, 'Warning')
            }
        }
    }
})

$script:AutoEnableAttempted = $false
$form.Add_Shown({
    if (!$AutoEnable -or $script:AutoEnableAttempted) { return }
    $script:AutoEnableAttempted = $true
    if ($null -ne $state.Session -or $null -ne $pendingAction.Pipeline) { return }
    if (Test-TunReady) {
        Queue-UiAction 'Enable' (T '已检测到 TUN 就绪，正在自动开启保护…' 'TUN ready, auto-enabling protection...')
    } else {
        $progressLabel.ForeColor = [Drawing.Color]::DarkOrange
        $state.LastResult = T '未自动开启：TUN 尚未就绪，请先启用 Clash TUN 后手动开启保护。' 'Not auto-enabled: Clash TUN not ready yet.'
        Show-ActionStage $state.LastResult
        $trayIcon.ShowBalloonTip(4500, $appName, $state.LastResult, 'Warning')
    }
})

$appProtectionScript = Join-Path $PSScriptRoot 'AppProtection.ps1'
if (Test-Path -LiteralPath $appProtectionScript -PathType Leaf) {
    . $appProtectionScript
    Initialize-AppProtection
} else {
    # Legacy portable layout without the application protection components: Global Protection only.
    $tabs.TabPages.Remove($appProtectionPage)
}

$modeRead = @{ Runspace = $null; Pipeline = $null; Async = $null; Generation = 0; RequestGeneration = -1 }
$modeTimer = [Windows.Forms.Timer]::new()
$modeTimer.Interval = 1200
$modeTimer.Add_Tick({
    if (!$modeRead.Pipeline) {
        if ($pendingAction.Pipeline) { return }
        if (!$modeRead.Runspace) { $modeRead.Runspace = New-CoreHelperRunspace $false }
        $pipeline = [PowerShell]::Create()
        try {
            $pipeline.Runspace = $modeRead.Runspace
            [void]$pipeline.AddScript('Invoke-ModeProtectionBroker status')
            $modeRead.RequestGeneration = $modeRead.Generation
            $modeRead.Async = $pipeline.BeginInvoke()
            $modeRead.Pipeline = $pipeline
        } catch { $pipeline.Dispose() }
        return
    }
    if (!$modeRead.Async.IsCompleted) { return }
    try {
        $items = $modeRead.Pipeline.EndInvoke($modeRead.Async)
        if ($pendingAction.Pipeline -or $modeRead.RequestGeneration -ne $modeRead.Generation -or
            $modeRead.Pipeline.HadErrors -or !$items.Count) { return }
        $previous = $state.ModeProtection
        $current = $items[-1]
        $state.ModeProtection = $current
        if (!$previous -or $previous.Mode -ne $current.Mode -or $previous.Held -ne $current.Held) {
            if ($current.Held -and (!$previous -or !$previous.Held)) {
                $message = if ($current.Mode -eq 'global') {
                    T '全局保护已断开网络。请恢复 Clash Verge 全局模式，或先在 ClashKill 选择规则保护。' 'ClashKill blocked the network. Restore Clash Verge Global mode or first select Rule protection in ClashKill.'
                } else { T '规则保护正在等待 Clash Verge 确认。' 'Rule protection is waiting for Clash Verge confirmation.' }
                $trayIcon.ShowBalloonTip(4500, $appName, $message, 'Warning')
            }
            Update-TrayState
        }
    } catch { }
    finally {
        $modeRead.Pipeline.Dispose()
        $modeRead.Pipeline = $null
        $modeRead.Async = $null
    }
})

try {
    Update-TrayState
    $trayIcon.Visible = $true
    # Bounds are authored at 96 DPI. Scale once after all controls have been attached.
    $graphics = [Drawing.Graphics]::FromHwnd([IntPtr]::Zero)
    try {
        $form.Scale([Drawing.SizeF]::new($graphics.DpiX / 96.0, $graphics.DpiY / 96.0))
    } finally {
        $graphics.Dispose()
    }
    $fontSelector.DropDownWidth = $previewLabel.Width
    $form.ResumeLayout($true)
    if ($managedModeInstalled) { $modeTimer.Start() }
    [Windows.Forms.Application]::Run($form)
} finally {
    if (Get-Command Stop-AppProtectionUi -ErrorAction SilentlyContinue) { Stop-AppProtectionUi }
    $modeTimer.Stop()
    $modeTimer.Dispose()
    if ($modeRead.Pipeline) { $modeRead.Pipeline.Dispose() }
    if ($modeRead.Runspace) { $modeRead.Runspace.Dispose() }
    $autoTaskTimer.Stop()
    $autoTaskTimer.Dispose()
    $ringDismissTimer.Stop()
    $ringDismissTimer.Dispose()
    $actionTimer.Stop()
    $actionTimer.Dispose()
    $watcherPollTimer.Stop()
    $watcherPollTimer.Dispose()
    $tunTimer.Stop()
    $tunTimer.Dispose()
    $trayIcon.Visible = $false
    $trayIcon.Dispose()
    if ($appIcon) { $appIcon.Dispose() }
    if ($headerIconBmp) { $headerIconBmp.Dispose() }
    $menu.Dispose()
    $detailsTip.Dispose()
    $form.Dispose()
    if ($previewState.Font) { $previewState.Font.Dispose() }
    $uiFont.Dispose()
    try {
        if ($watcherPending.Pipeline) {
            try { [void]$watcherPending.Pipeline.EndInvoke($watcherPending.Async) }
            catch { }
            finally { $watcherPending.Pipeline.Dispose() }
        }
        if ($pendingAction.Pipeline) {
            try { [void]$pendingAction.Pipeline.EndInvoke($pendingAction.Async) }
            catch { }
            finally { $pendingAction.Pipeline.Dispose() }
        }
        if ($workerLifetime.Runspace) {
            $cleanup = [PowerShell]::Create()
            $cleanup.Runspace = $workerLifetime.Runspace
            try {
                if ($state.ModeProtection -and $state.ModeProtection.Mode -eq 'global' -and $workerState.Session) {
                    # Keep the service-owned packet gate before releasing the tray-owned Global filters.
                    [void]$cleanup.AddScript('Invoke-ModeProtectionBroker hold').Invoke()
                    if ($cleanup.HadErrors) { throw [string]$cleanup.Streams.Error[0] }
                    $cleanup.Commands.Clear()
                }
                [void]$cleanup.AddScript($runWorkerAction.ToString()).AddArgument('Disable').AddArgument($null).Invoke()
                if ($cleanup.HadErrors) { throw [string]$cleanup.Streams.Error[0] }
            } finally { $cleanup.Dispose() }
        }
    } finally {
        try { Resume-ModeTransitionNetwork } catch { }
        if ($watcherLifetime.Runspace) { $watcherLifetime.Runspace.Dispose() }
        if ($workerLifetime.Runspace) { $workerLifetime.Runspace.Dispose() }
    }
}
