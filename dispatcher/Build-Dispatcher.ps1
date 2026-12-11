#Requires -Version 5.1
[CmdletBinding()]
param([Parameter(Mandatory)][string]$OutputDirectory)

$ErrorActionPreference = 'Stop'
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$output = New-Item -ItemType Directory -Path $OutputDirectory -Force
$source = Join-Path $PSScriptRoot 'ClaudeWebLinkDispatcher.cs'
$domains = Join-Path $PSScriptRoot 'guarded-domains.txt'
$firefoxPolicies = Join-Path $PSScriptRoot 'ClaudeFirefox-policies.json'
$binary = Join-Path $output.FullName 'ClaudeWebLinkDispatcher.exe'

& $csc /nologo /target:winexe /optimize+ /platform:anycpu '/r:System.Windows.Forms.dll' '/r:System.Web.Extensions.dll' "/out:$binary" "/resource:$domains,GuardedDomains" "/resource:$firefoxPolicies,FirefoxPolicies" $source
if ($LASTEXITCODE) { throw 'Claude web link dispatcher build failed.' }
$hash = (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant()
Set-Content -LiteralPath (Join-Path $output.FullName 'ClaudeWebLinkDispatcher.sha256') -Value "$hash  ClaudeWebLinkDispatcher.exe" -Encoding ASCII
$hash
