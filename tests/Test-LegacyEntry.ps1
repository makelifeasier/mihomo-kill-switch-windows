#Requires -Version 5.1
<#
.SYNOPSIS
Verifies the legacy Global Protection entry point independently of Application Protection.

.DESCRIPTION
Extracts the settings functions from Clash-Kill-Switch.ps1 with the PowerShell AST and runs them against
temporary files, so no administrator rights, WFP session, TUN or Mihomo controller is needed.
Checks: legacy defaults, existing settings.json behavior, corrupt files, unknown keys, and that the
application allowance stays empty (legacy behavior) unless an enabled application policy exists.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$scriptPath = Join-Path $root 'Clash-Kill-Switch.ps1'
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$errors)
if ($errors.Count -gt 0) { throw "Clash-Kill-Switch.ps1 has parse errors: $($errors[0].Message)" }

$wanted = 'Get-DefaultKillSwitchSettings', 'Get-KillSwitchSettings', 'Save-KillSwitchSettings', 'Resolve-EffectiveSettings', 'Get-AppProtectionGlobalAllowance', 'Test-AdminOnlyPolicyFile'
$defs = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $wanted -contains $n.Name }, $false)
if (@($defs).Count -ne $wanted.Count) { throw 'Expected settings functions were not found in Clash-Kill-Switch.ps1.' }

$work = Join-Path ([IO.Path]::GetTempPath()) ('legacy-entry-' + [guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $work)
$savedProgramData = $env:ProgramData
$failures = New-Object System.Collections.Generic.List[string]
function Check([bool]$condition, [string]$message) { if ($condition) { "PASS $message" } else { $failures.Add($message); "FAIL $message" } }

try {
    # Mirror the script-level parameters the functions read.
    $PinUpstream = $null; $PacketFallback = $null; $BlockPhysicalIpv6 = $null; $AllowLan = $null
    $AllowLanDns53 = $false; $ExtraAllowedIp = @()
    $script:TestRoot = Join-Path $work 'install'
    [void](New-Item -ItemType Directory -Path (Join-Path $script:TestRoot 'protected'))
    foreach ($d in $defs) {
        $text = $d.Extent.Text -replace '\$PSScriptRoot', '$script:TestRoot'
        . ([scriptblock]::Create($text))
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

    $env:ProgramData = Join-Path $work 'ProgramData'
    Check ($null -eq (Get-AppProtectionGlobalAllowance)) 'no application policy: global allow list is exactly the legacy one'
    $policyDir = Join-Path $env:ProgramData 'MihomoKillSwitch'
    [void](New-Item -ItemType Directory -Force -Path $policyDir)
    $proxyExe = Join-Path $script:TestRoot 'protected\mihomo-protected.exe'
    [IO.File]::WriteAllBytes($proxyExe, [byte[]]@())
    $policy = @{ SchemaVersion = 1; Enabled = $false; ProtectedProxy = @{ Executable = $proxyExe; Config = 'C:\x.yaml'; Port = 17890; FirstHops = @(@{ Address = '203.0.113.10'; Port = 443; Protocol = 'tcp' }) } }
    [IO.File]::WriteAllText((Join-Path $policyDir 'app-policy.json'), ($policy | ConvertTo-Json -Depth 5))
    $policy.Enabled = $true
    [IO.File]::WriteAllText((Join-Path $policyDir 'app-policy.json'), ($policy | ConvertTo-Json -Depth 5))
    Check ($null -eq (Get-AppProtectionGlobalAllowance)) 'a user-writable policy file never widens the global allow list'
    # The temp fixture cannot be made admin-owned without elevation; stub only the ACL check from here on.
    function Test-AdminOnlyPolicyFile([string]$Path) { return $true }
    $policy.Enabled = $false
    [IO.File]::WriteAllText((Join-Path $policyDir 'app-policy.json'), ($policy | ConvertTo-Json -Depth 5))
    Check ($null -eq (Get-AppProtectionGlobalAllowance)) 'disabled application policy adds nothing'
    $policy.Enabled = $true
    [IO.File]::WriteAllText((Join-Path $policyDir 'app-policy.json'), ($policy | ConvertTo-Json -Depth 5))
    $allow = Get-AppProtectionGlobalAllowance
    Check ($allow -and $allow.Executable -eq $proxyExe -and ($allow.HopIps -join ',') -eq '203.0.113.10') 'enabled policy allows only the dedicated proxy to its first hops'
    $policy.ProtectedProxy.Executable = 'C:\Program Files\Clash Verge\verge-mihomo.exe'
    [IO.File]::WriteAllText((Join-Path $policyDir 'app-policy.json'), ($policy | ConvertTo-Json -Depth 5))
    Check ($null -eq (Get-AppProtectionGlobalAllowance)) 'a proxy outside the product protected directory is never allowed'
} finally {
    $env:ProgramData = $savedProgramData
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
if ($failures.Count -gt 0) { throw "Legacy entry checks failed: $($failures -join '; ')" }
'PASS legacy Global Protection entry point'
