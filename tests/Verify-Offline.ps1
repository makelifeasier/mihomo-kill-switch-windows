#Requires -Version 5.1
<#
.SYNOPSIS
One-shot offline verification for the Application Protection branch. Safe on a host:
no WFP changes, no service installation, no TUN or network changes. Everything is written under -OutputDirectory.

.STEPS
  1. Parse every PowerShell script with the PowerShell parser.
  2. Compile KillSwitch.cs alone (legacy Global Protection library).
  3. Run the experimental prototype's offline checks.
  4. Build MihomoAppGuard.exe.
  5. Compile and run the offline AppGuard tests.
  6. Verify the legacy global entry point independently.
  7. Compile the guest probe and echo peer (compile only).
  8. Build and test the Claude web link dispatcher.
  9. Build a payload zip from the release whitelist and build the installer from it.
#>
[CmdletBinding()]
param([string]$OutputDirectory, [string]$ManagedCoreDirectory)

$ErrorActionPreference = 'Stop'
if (-not $OutputDirectory) { $OutputDirectory = Join-Path (Split-Path -Parent $PSScriptRoot) 'build' }
$root = Split-Path -Parent $PSScriptRoot
$csc = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$ps = Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'
[void](New-Item -ItemType Directory -Force -Path $OutputDirectory)
$results = New-Object System.Collections.Generic.List[object]

function Step([string]$name, [scriptblock]$body) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        $out = & $body 2>&1 | Out-String
        $results.Add([pscustomobject]@{ Step = $name; Result = 'PASS'; Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1); Detail = '' })
        Write-Host "PASS $name"
        if ($out.Trim()) { Write-Host $out.TrimEnd() }
    } catch {
        $results.Add([pscustomobject]@{ Step = $name; Result = 'FAIL'; Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1); Detail = $_.Exception.Message })
        Write-Host "FAIL $name`n$($_.Exception.Message)" -ForegroundColor Red
    }
}

function Invoke-Child([string]$script, [string[]]$arguments) {
    $all = @('-NoProfile', '-File', $script) + $arguments
    $ErrorActionPreference = 'Continue'   # native stderr is data; the exit code decides
    $out = & $ps @all 2>&1
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
if (-not $OutputDirectory) { $OutputDirectory = Join-Path (Split-Path -Parent $PSScriptRoot) 'build' }
    if ($code -ne 0) {
        throw "$([IO.Path]::GetFileName($script)) exited with ${code}:`n$($out | Out-String)"
    }
    $out | Out-String | Write-Output
}

Step 'Parse PowerShell scripts' {
    $bad = @()
    foreach ($f in Get-ChildItem -LiteralPath $root -Recurse -Filter '*.ps1' | Where-Object { $_.FullName -notlike "$OutputDirectory*" }) {
        $t = $null; $e = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$t, [ref]$e)
        if ($e.Count -gt 0) { $bad += "$($f.FullName): $($e[0].Message) (line $($e[0].Extent.StartLineNumber))" }
        else { "parsed $($f.FullName.Substring($root.Length + 1))" }
    }
    if ($bad) { throw ($bad -join "`n") }
}

Step 'Compile KillSwitch.cs (Global Protection)' {
    $lib = Join-Path $OutputDirectory 'GlobalBaseline.dll'
    $ErrorActionPreference = 'Continue'
    $log = & $csc /nologo /target:library "/out:$lib" (Join-Path $root 'KillSwitch.cs') 2>&1
    if ($LASTEXITCODE -ne 0) { throw ($log | Out-String) }
    $log | Out-String
}

Step 'Experimental prototype offline checks' { Invoke-Child (Join-Path $root 'experimental\Test-ApplicationPolicy.ps1') @() }

Step 'Build MihomoAppGuard.exe' { Invoke-Child (Join-Path $root 'service\Build-Service.ps1') @('-OutputDirectory', $OutputDirectory) }

Step 'AppGuard offline tests' { Invoke-Child (Join-Path $PSScriptRoot 'Test-AppGuard.ps1') @('-OutputDirectory', $OutputDirectory) }

Step 'Legacy Global Protection entry point' { Invoke-Child (Join-Path $PSScriptRoot 'Test-LegacyEntry.ps1') @() }

Step 'Compile guest tooling (no execution)' {
    foreach ($src in @('GuestProbe.cs', 'EchoPeer.cs')) {
        $path = Join-Path $PSScriptRoot "guest\$src"
        if (!(Test-Path -LiteralPath $path)) { throw "Missing $path" }
        $out = Join-Path $OutputDirectory ([IO.Path]::ChangeExtension($src, '.exe'))
        $ErrorActionPreference = 'Continue'
        $log = & $csc /nologo /target:exe "/out:$out" /r:System.dll /r:System.Core.dll $path 2>&1
        if ($LASTEXITCODE -ne 0) { throw ($log | Out-String) }
        "built $out"
    }
}

Step 'Build and test Claude web link dispatcher' {
    $scripts = Join-Path $root 'dispatcher'
    $dispatcherOut = Join-Path $OutputDirectory 'dispatcher'
    Invoke-Child (Join-Path $scripts 'Build-Dispatcher.ps1') @('-OutputDirectory', $dispatcherOut)
    Invoke-Child (Join-Path $scripts 'Test-Dispatcher.ps1') @('-Directory', $dispatcherOut)
    Invoke-Child (Join-Path $scripts 'Test-Launch.ps1') @('-Directory', $dispatcherOut)
}
Step 'Build installer from whitelist payload' {
    $exe = Join-Path $OutputDirectory 'MihomoAppGuard.exe'
    if (!(Test-Path -LiteralPath $exe)) { throw 'MihomoAppGuard.exe was not built.' }
    $stage = Join-Path $OutputDirectory 'payload'
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
    [void](New-Item -ItemType Directory -Path $stage)
    foreach ($name in @('TrayEntry.ps1', 'Clash-Kill-Switch.ps1', 'Tray.ps1', 'AppProtection.ps1', 'KillSwitch.cs', 'MihomoGuard.ico', 'README.md', 'LICENSE')) {
        $path = Join-Path $root $name
        if ($name.EndsWith('.ps1', [StringComparison]::OrdinalIgnoreCase)) {
            $bytes = [IO.File]::ReadAllBytes($path)
            $hasBom = $bytes.Length -ge 3 -and $bytes[0] -eq 0xef -and $bytes[1] -eq 0xbb -and $bytes[2] -eq 0xbf
            if (!$hasBom -and [Text.Encoding]::UTF8.GetString($bytes) -match '[^\u0000-\u007f]') {
                throw "$name contains non-ASCII text and needs a UTF-8 BOM for Windows PowerShell 5.1."
            }
        }
        Copy-Item -LiteralPath $path -Destination $stage
    }
    Copy-Item -LiteralPath $exe -Destination $stage
    $dispatcherOut = Join-Path $OutputDirectory 'dispatcher'
    foreach ($name in 'ClaudeWebLinkDispatcher.exe', 'ClaudeWebLinkDispatcher.sha256') {
        Copy-Item -LiteralPath (Join-Path $dispatcherOut $name) -Destination $stage
    }
    foreach ($name in 'Manage-Dispatcher.ps1', 'Install-ClaudeFirefox.ps1', 'ClaudeFirefox-policies.json') {
        Copy-Item -LiteralPath (Join-Path (Join-Path $root 'dispatcher') $name) -Destination $stage
    }
    $dispatcher = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes((Join-Path $stage 'ClaudeWebLinkDispatcher.exe')))
    $resource = $dispatcher.GetManifestResourceStream('FirefoxPolicies')
    if (!$resource) { throw 'The staged dispatcher is missing its Firefox policies.' }
    try {
        $embedded = (Get-FileHash -InputStream $resource -Algorithm SHA256).Hash
        $staged = (Get-FileHash -LiteralPath (Join-Path $stage 'ClaudeFirefox-policies.json') -Algorithm SHA256).Hash
        if ($embedded -ne $staged) { throw 'The staged Firefox policies differ from the dispatcher resource.' }
    } finally { $resource.Dispose() }
    if ($ManagedCoreDirectory) {
        $core = Join-Path $ManagedCoreDirectory 'verge-mihomo.exe'
        $manifest = Join-Path $ManagedCoreDirectory 'managed-core.sha256'
        $expected = (Get-Content -LiteralPath $manifest -Raw).Trim()
        if ($expected -notmatch '^[a-fA-F0-9]{64}$' -or (Get-FileHash -LiteralPath $core -Algorithm SHA256).Hash -ine $expected) {
            throw 'The approved Mihomo binary does not match its managed manifest.'
        }
        Copy-Item -LiteralPath $core,$manifest -Destination $stage
        foreach ($name in 'MIHOMO-LICENSE.txt', 'MIHOMO-NOTICE.md') {
            Copy-Item -LiteralPath (Join-Path (Join-Path $root 'core') $name) -Destination $stage
        }
    }
    $zip = Join-Path $OutputDirectory 'payload-check.zip'
    if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory($stage, $zip)
    Invoke-Child (Join-Path $root 'installer\Build-Installer.ps1') @('-PayloadZip', $zip, '-OutputExe', (Join-Path $OutputDirectory 'setup-check.exe'))
}

Write-Host ''
$results | Format-Table -AutoSize | Out-String | Write-Host
$results | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $OutputDirectory 'verify-offline.json') -Encoding UTF8
if (@($results | Where-Object Result -ne 'PASS').Count -gt 0) { exit 1 }
'ALL OFFLINE CHECKS PASSED'
