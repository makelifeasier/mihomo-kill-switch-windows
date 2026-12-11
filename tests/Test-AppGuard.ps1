#Requires -Version 5.1
<#
.SYNOPSIS
Compiles and runs the offline MihomoAppGuard tests. Opens no WFP session and installs nothing.
Named pipes and sockets are loopback-only test fixtures that the tests create and close themselves.
#>
[CmdletBinding()]
param([string]$OutputDirectory)

$ErrorActionPreference = 'Stop'
if (-not $OutputDirectory) { $OutputDirectory = Join-Path (Split-Path -Parent $PSScriptRoot) 'build' }
$root = Split-Path -Parent $PSScriptRoot
$csc = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
[void](New-Item -ItemType Directory -Force -Path $OutputDirectory)
$exe = Join-Path $OutputDirectory 'AppGuardTests.exe'
$sources = @(Get-ChildItem -LiteralPath (Join-Path $root 'service') -Filter '*.cs' | ForEach-Object FullName) +
           @(Join-Path $PSScriptRoot 'AppGuardTests.cs') + @(Join-Path $root 'KillSwitch.cs')
$cscArgs = @('/nologo', '/target:exe', '/platform:anycpu', '/warn:4', "/out:$exe", '/main:MihomoAppGuard.Tests.TestProgram',
    '/r:System.dll', '/r:System.Core.dll', '/r:System.ServiceProcess.dll', '/r:System.Web.Extensions.dll') + $sources
$ErrorActionPreference = 'Continue'   # native stderr is data, not a terminating error
$log = & $csc @cscArgs 2>&1
$ErrorActionPreference = 'Stop'
if (-not $OutputDirectory) { $OutputDirectory = Join-Path (Split-Path -Parent $PSScriptRoot) 'build' }
if ($LASTEXITCODE -ne 0) { throw ("Test compilation failed:`n" + ($log | Out-String)) }
foreach ($w in @($log | Where-Object { "$_" -match 'warning CS' })) { Write-Warning "$w" }
$ErrorActionPreference = 'Continue'
& $exe
$ErrorActionPreference = 'Stop'
if (-not $OutputDirectory) { $OutputDirectory = Join-Path (Split-Path -Parent $PSScriptRoot) 'build' }
if ($LASTEXITCODE -ne 0) { throw "AppGuard tests failed (exit $LASTEXITCODE)." }
