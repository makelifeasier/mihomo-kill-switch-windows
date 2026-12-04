#Requires -Version 5.1
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$csc = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$work = Join-Path ([IO.Path]::GetTempPath()) ('mihomo-policy-test-' + [guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $work)
try {
    $library = Join-Path $work 'ApplicationPolicy.dll'
    & $csc /nologo /target:library "/out:$library" (Join-Path $root 'KillSwitch.cs') (Join-Path $PSScriptRoot 'ApplicationPolicy.cs')
    if ($LASTEXITCODE -ne 0) { throw 'Compilation failed.' }
    [void][Reflection.Assembly]::Load([IO.File]::ReadAllBytes($library))

    function Assert-Rejected([string[]]$Paths, [int]$Port) {
        try { $null = [ClashKillSwitch]::ValidateApplicationPolicy($Paths, $Port) }
        catch {
            if ($_.Exception.InnerException -is [ArgumentException]) { return }
            throw
        }
        throw 'Expected policy to be rejected.'
    }

    $first = Join-Path $work 'Protected.exe'
    $second = Join-Path $work 'Control.exe'
    $text = Join-Path $work 'Control.txt'
    foreach ($file in @($first, $second, $text)) { [IO.File]::WriteAllBytes($file, [byte[]]@()) }

    foreach ($port in @(1024, 65535)) {
        $paths = [ClashKillSwitch]::ValidateApplicationPolicy(@($first, $second), $port)
        if ($paths.Count -ne 2 -or $paths[0] -cne $first -or $paths[1] -cne $second) {
            throw 'Expected paths in input order.'
        }
    }
    Assert-Rejected @() 7890
    Assert-Rejected @($first) 1023
    Assert-Rejected @($first) 65536
    Assert-Rejected @($first, $first.ToUpperInvariant()) 7890
    Assert-Rejected @($first, (Join-Path $work '.\Protected.exe')) 7890
    Assert-Rejected @('Protected.exe') 7890
    Assert-Rejected @('\\server\share\Protected.exe') 7890
    Assert-Rejected @("$($first):stream") 7890
    Assert-Rejected @((Join-Path $work 'Missing.exe')) 7890
    Assert-Rejected @($text) 7890
    Assert-Rejected (@($first) * 17) 7890

    $method = [ClashKillSwitch].GetMethod('ApplicationFilterKey', [Reflection.BindingFlags]'NonPublic, Static')
    $keys = @(
        foreach ($slot in 0..15) {
            foreach ($rule in 0..2) { $method.Invoke($null, @($slot, $rule)).ToString() }
        }
    )
    if (($keys | Sort-Object -Unique).Count -ne 48) { throw 'Cleanup keys must be unique.' }
    'PASS: compilation, policy input checks, 48 deterministic cleanup keys. WFP was not opened.'
} finally {
    Remove-Item -LiteralPath (Join-Path $work 'Protected.exe'),(Join-Path $work 'Control.exe'),(Join-Path $work 'Control.txt') -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $library -ErrorAction SilentlyContinue
    # Windows PowerShell keeps the test DLL mapped until the child process exits.
    if (-not (Get-ChildItem -LiteralPath $work -Force)) { Remove-Item -LiteralPath $work }
}
