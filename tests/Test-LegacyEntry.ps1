#Requires -Version 5.1
<#
.SYNOPSIS
Verifies the legacy Global Protection entry point independently of Application Protection.

.DESCRIPTION
Extracts the settings functions from Clash-Kill-Switch.ps1 with the PowerShell AST and runs them against
temporary files, so no administrator rights, WFP session, TUN or Mihomo controller is needed.
Checks: legacy defaults, existing settings.json behavior, corrupt files, unknown keys, and the original executable and upstream address inputs to the native entry point.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$scriptPath = Join-Path $root 'Clash-Kill-Switch.ps1'
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$errors)
if ($errors.Count -gt 0) { throw "Clash-Kill-Switch.ps1 has parse errors: $($errors[0].Message)" }

$wanted = 'Get-DefaultKillSwitchSettings', 'Get-KillSwitchSettings', 'Save-KillSwitchSettings', 'Resolve-EffectiveSettings'
$defs = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $wanted -contains $n.Name }, $false)
if (@($defs).Count -ne $wanted.Count) { throw 'Expected settings functions were not found in Clash-Kill-Switch.ps1.' }

$work = Join-Path ([IO.Path]::GetTempPath()) ('legacy-entry-' + [guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $work)
$failures = New-Object System.Collections.Generic.List[string]
function Check([bool]$condition, [string]$message) { if ($condition) { "PASS $message" } else { $failures.Add($message); "FAIL $message" } }

try {
    # Mirror the script-level parameters the functions read.
    $PinUpstream = $null; $PacketFallback = $null; $BlockPhysicalIpv6 = $null; $AllowLan = $null
    $AllowLanDns53 = $false; $ExtraAllowedIp = @()
    foreach ($d in $defs) {
        . ([scriptblock]::Create($d.Extent.Text))
    }

    $script:SettingsPath = Join-Path $work 'settings.json'
    $d0 = Get-KillSwitchSettings
    Check ($d0.PinUpstreamIps -and $d0.PacketLayerLock -and $d0.BlockPhysicalIpv6 -and !$d0.AllowLan -and $d0.BlockLanDns53) 'no settings.json keeps the strongest legacy defaults'

    $legacy = '{"PinUpstreamIps":false,"PacketLayerLock":false,"BlockPhysicalIpv6":true,"AllowLan":true,"BlockLanDns53":true,"ExtraAllowedIps":["192.0.2.9"]}'
    [IO.File]::WriteAllText($script:SettingsPath, $legacy)
    $d1 = Get-KillSwitchSettings
    Check (!$d1.PinUpstreamIps -and !$d1.PacketLayerLock -and $d1.AllowLan -and ($d1.ExtraAllowedIps -join ',') -eq '192.0.2.9') 'existing rc7 settings.json is honored unchanged'
    $e1 = Resolve-EffectiveSettings
    Check (!$e1.PacketLayerLock) 'packet lock still requires pinning'

    [IO.File]::WriteAllText($script:SettingsPath, '{"PinUpstreamIps":false,"ApplicationProtection":{"Enabled":true}}')
    $d2 = Get-KillSwitchSettings
    Check (!$d2.PinUpstreamIps) 'unknown keys do not break legacy parsing'
    Save-KillSwitchSettings $d2
    $saved = Get-Content -LiteralPath $script:SettingsPath -Raw | ConvertFrom-Json
    Check ($null -eq $saved.ApplicationProtection) 'global settings file never carries application policy'

    [IO.File]::WriteAllText($script:SettingsPath, '{ corrupt')
    $d3 = Get-KillSwitchSettings
    Check ($d3.PinUpstreamIps -and $d3.PacketLayerLock) 'corrupt settings fall back to strongest defaults'

    $drift = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-MihomoControllerDrift' }, $false)
    . ([scriptblock]::Create($drift.Extent.Text))
    function Get-UpstreamResolution { $script:fixtureUpstream }

    $script:fixtureUpstream = [pscustomobject]@{ Success = $false; Mode = 'rule'; Error = 'incompatible mode' }
    $conflict = Test-MihomoControllerDrift $true 'fixed' @() $true 'Meta' $false
    Check ($conflict.Drifted -and $conflict.ModeConflict) 'strict Global identifies Rule as a mode conflict even before testing its upstream'

    $script:fixtureUpstream = [pscustomobject]@{ Success = $false; Mode = 'direct'; DirectDetected = $true }
    $conflict = Test-MihomoControllerDrift $true 'fixed' @() $true 'Meta' $false
    Check ($conflict.Drifted -and $conflict.ModeConflict) 'strict Global identifies Direct as a mode conflict'

    $script:fixtureUpstream = [pscustomobject]@{ Success = $true; Mode = 'global'; IpFingerprint = 'changed' }
    $conflict = Test-MihomoControllerDrift $true 'fixed' @() $true 'Meta' $false
    Check ($conflict.Drifted -and !$conflict.ModeConflict) 'node changes retain legacy protections and require an explicit refresh'

    $script:fixtureUpstream.IpFingerprint = 'fixed'
    $conflict = Test-MihomoControllerDrift $true 'fixed' @() $true 'Meta' $false
    Check (!$conflict.Drifted) 'verified original Global mode and fixed upstream can restore connectivity'

    $start = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Start-Protection' }, $false)
    function Get-ValidatedTunAdapter { [pscustomobject]@{ ifIndex = 17 } }
    function Get-DiscoveredProxyExecutables { 'C:\Legacy\mihomo.exe' }
    function New-KillSwitchOptionsFromSettings {
        [pscustomobject]@{ Options = [pscustomobject]@{ PinUpstreamIps = $true; UpstreamIps = @('192.0.2.9') } }
    }
    # Use a test-only adapter for the final native Start call.
    $nativeCall = $start.Find({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and
        $n.Static -and $n.Expression.TypeName.FullName -eq 'ClashKillSwitch' -and $n.Member.Value -eq 'Start' }, $true)
    $legacyStart = $start.Extent.Text.Replace($nativeCall.Extent.Text, 'Invoke-LegacyStart $executables $built.Options')
    function Invoke-LegacyStart($executables, $options) { [pscustomobject]@{ Images = @($executables); UpstreamIps = @($options.UpstreamIps) } }
    . ([scriptblock]::Create($legacyStart))
    $session = (Start-Protection $true @{}).Session
    Check (($session.Images -join ',') -eq 'C:\Legacy\mihomo.exe' -and ($session.UpstreamIps -join ',') -eq '192.0.2.9') 'the global entry point preserves its executable and address allow lists'

    & {
        $trayTokens = $null; $trayErrors = $null
        $trayAst = [Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'Tray.ps1'), [ref]$trayTokens, [ref]$trayErrors)
        if ($trayErrors) { throw $trayErrors[0].Message }
        $assignment = $trayAst.Find({
            param($node)
            $node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left.VariablePath.UserPath -eq 'runWorkerAction'
        }, $false)
        $expression = $assignment.Find({param($node) $node -is [Management.Automation.Language.ScriptBlockExpressionAst]}, $true)
        $action = [scriptblock]::Create($expression.ScriptBlock.Extent.Text.Trim().Substring(1, $expression.ScriptBlock.Extent.Text.Trim().Length - 2))
        $calls = [Collections.Generic.List[string]]::new()
        $fixture = @{ RejectStage = $false; CoreOffline = $false; InstalledCoreTrusted = $true }
        $session = [pscustomobject]@{ Calls = $calls }
        Add-Member -InputObject $session -MemberType ScriptMethod -Name Dispose -Value { $this.Calls.Add('dispose-global') }
        $TrayWorkerState = @{ Session = $session; Lock = 'fixture-mutex' }
        function Get-ModeProtectionController {
            $calls.Add('check-core')
            if ($fixture.CoreOffline) { throw 'No running controller.' }
            @{ Pipe = 'test'; Hash = 'test-hash' }
        }
        function Get-InstalledModeProtectionCore {
            $calls.Add('check-installed-core')
            if (!$fixture.InstalledCoreTrusted) { throw 'No trusted installed core.' }
            @{ Path = 'fixture-core.exe'; Hash = 'test-hash' }
        }
        function Invoke-ModeProtectionBroker($Action,$Mode) {
            $calls.Add("$Action-$Mode")
            if ($Action -eq 'stage' -and $fixture.RejectStage) { throw 'No verified packet hold.' }
            [pscustomobject]@{ Mode = 'rule'; Held = $true }
        }
        function Exit-NamedMutex($Mutex) { $calls.Add("release-$Mutex") }
        function Enter-NamedMutex { $calls.Add('acquire-global'); 'fixture-mutex' }
        function Start-Protection { $calls.Add('install-global'); [pscustomobject]@{ Session = $session } }
        function Invoke-MihomoPipeRequest($PipeName,$ApiPath,$Method,$Body,$ExpectedCoreHash) {
            if (!$Method) { $calls.Add('read-controller'); return '{"mode":"global","tun":{"enable":true}}' }
            $calls.Add("confirm-$((ConvertFrom-Json $Body).mode)")
        }
        function Get-SublayerAuditSummary { [pscustomobject]@{ Summary = '' } }
        function T($zh,$en) { $en }

        $fixture.RejectStage = $true
        try { $null = & $action 'SelectRuleProtection' @{}; throw 'Fixture failure was incorrectly accepted.' }
        catch { if ($_.Exception.Message -ne 'No verified packet hold.') { throw } }
        Check (($calls -join ',') -eq 'check-core,stage-rule' -and $TrayWorkerState.Session -eq $session) 'Failed Rule staging retains the old Global WFP session and its mutex'

        $fixture.RejectStage = $false
        $calls.Clear()
        $selected = & $action 'SelectRuleProtection' @{}
        Check (($calls -join ',') -eq 'check-core,stage-rule,dispose-global,release-fixture-mutex,read-controller,status-' -and $selected.ModeProtection.Held) 'Rule selection closes the service hold before releasing the old Global WFP session'

        $calls.Clear()
        $restored = & $action 'SelectGlobalProtection' @{ PinUpstreamIps = $true; PacketLayerLock = $true }
        Check (($calls -join ',') -eq 'check-core,stage-global,confirm-global,acquire-global,install-global,confirm-global,status-' -and $restored.Started.Session -eq $session) 'Returning to Global installs its WFP session before requesting gate release again'

        $calls.Clear()
        $fixture.CoreOffline = $true
        $fixture.InstalledCoreTrusted = $false
        try { $null = & $action 'SelectRuleProtection' @{}; throw 'Untrusted core was accepted.' }
        catch { if ($_.Exception.Message -ne 'No trusted installed core.') { throw } }
        Check (($calls -join ',') -eq 'check-core,check-installed-core' -and $TrayWorkerState.Session -eq $session) 'Absent or untrusted core cannot stage Rule or release the prior Global policy'

        $calls.Clear()
        $fixture.InstalledCoreTrusted = $true
        $pending = & $action 'SelectRuleProtection' @{}
        Check (($calls -join ',') -eq 'check-core,check-installed-core,stage-rule,dispose-global,release-fixture-mutex,status-' -and $pending.ModeProtection.Held) 'Offline approved core allows selecting Rule while retaining the service hold until startup'
    }

} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
if ($failures.Count -gt 0) { throw "Legacy entry checks failed: $($failures -join '; ')" }
'PASS legacy Global Protection entry point'
