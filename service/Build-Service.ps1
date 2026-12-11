#Requires -Version 5.1
<#
.SYNOPSIS
Builds MihomoAppGuard.exe (service, session host and CLI) with the .NET Framework 4.x compiler.

.DESCRIPTION
Uses only the csc.exe that ships with Windows, matching the rest of the project. Writes nothing
outside -OutputDirectory. Opens no WFP session and installs nothing.
#>
[CmdletBinding()]
param(
    [string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
if (-not $OutputDirectory) { $OutputDirectory = Join-Path (Split-Path -Parent $PSScriptRoot) 'build' }
$csc = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $csc)) { throw "Missing .NET Framework 4.x compiler: $csc" }

$sources = @(
    'AppGuard.Policy.cs', 'AppGuard.Plan.cs', 'AppGuard.Wfp.cs', 'AppGuard.Net.cs',
    'AppGuard.Verify.cs', 'AppGuard.Ipc.cs', 'AppGuard.Engine.cs', 'AppGuard.SystemDns.cs', 'AppGuard.PackageTagPolicy.cs', 'AppGuard.PackageProcessTags.cs', 'AppGuard.Service.cs'
) | ForEach-Object { Join-Path $PSScriptRoot $_ }
$sources += Join-Path (Split-Path -Parent $PSScriptRoot) 'KillSwitch.cs'

[void](New-Item -ItemType Directory -Force -Path $OutputDirectory)
$out = Join-Path $OutputDirectory 'MihomoAppGuard.exe'
$cscArgs = @(
    '/nologo', '/target:exe', '/optimize+', '/platform:anycpu', '/warn:4',
    "/out:$out",
    '/r:System.dll', '/r:System.Core.dll', '/r:System.ServiceProcess.dll', '/r:System.Web.Extensions.dll'
) + $sources
# Native stderr must not become a terminating error under Stop (PowerShell 5.1).
$ErrorActionPreference = 'Continue'
$log = & $csc @cscArgs 2>&1
$ErrorActionPreference = 'Stop'
if (-not $OutputDirectory) { $OutputDirectory = Join-Path (Split-Path -Parent $PSScriptRoot) 'build' }
if ($LASTEXITCODE -ne 0) { throw ("csc.exe failed:`n" + ($log | Out-String)) }
$warnings = @($log | Where-Object { "$_" -match 'warning CS' })
foreach ($w in $warnings) { Write-Warning "$w" }
$hash = (Get-FileHash -LiteralPath $out -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Output "SERVICE_EXE=$out"
Write-Output "SERVICE_SHA256=$hash"
