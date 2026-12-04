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
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
if ($failures.Count -gt 0) { throw "Legacy entry checks failed: $($failures -join '; ')" }
'PASS legacy Global Protection entry point'
