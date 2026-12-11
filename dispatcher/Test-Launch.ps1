param([string]$Directory = $PSScriptRoot)
$ErrorActionPreference = 'Stop'
$fixture = Join-Path $Directory ('Launch test ' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $fixture | Out-Null
$guard = Join-Path $fixture 'Guard stub.ps1'
$edgeSource = Join-Path $fixture 'Edge stub.cs'
$edge = Join-Path $fixture 'Edge stub.exe'
$powerShell = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
try {
    'param([string]$App, [string]$Url)', 'Write-Output $App, $Url' |
        Set-Content -LiteralPath $guard -Encoding UTF8
    'using System; internal static class CaptureArgs { private static void Main(string[] args) { foreach (string arg in args) Console.WriteLine(arg); } }' |
        Set-Content -LiteralPath $edgeSource -Encoding UTF8
    $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    & $csc /nologo "/out:$edge" $edgeSource
    if ($LASTEXITCODE -ne 0) { throw 'Could not compile browser fixture.' }

    $assembly = [Reflection.Assembly]::LoadFile((Join-Path $Directory 'ClaudeWebLinkDispatcher.exe'))
    $type = $assembly.GetType('ClaudeWebLinkDispatcher', $true)
    $flags = [Reflection.BindingFlags]'Static, NonPublic'
    $resolve = $type.GetMethod('Resolve', $flags)
    $create = $type.GetMethod('CreateStartInfo', $flags)
    $protectedUrl = 'https://claude.ai/oauth?state=a%2Fb%2Bc%3D&next=%2Fsettings#test'
    $ordinaryUrl = 'https://example.invalid/path?a=1&b=2#test'

    function Invoke-LaunchFixture([string]$Url, [string]$GuardPath) {
        $destination = $resolve.Invoke($null, @($Url))
        $start = $create.Invoke($null, @($destination.PSObject.BaseObject, $GuardPath.ToString(), $powerShell.ToString(), $edge.ToString()))
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $process = [Diagnostics.Process]::Start($start)
        try {
            $out = $process.StandardOutput.ReadToEndAsync()
            $err = $process.StandardError.ReadToEndAsync()
            if (!$process.WaitForExit(8000)) { $process.Kill(); throw 'Launch fixture timed out.' }
            if ($process.ExitCode -ne 0) { throw ('Launch fixture failed: ' + $err.Result) }
            return ($out.Result -split '\r?\n' | Where-Object { $_ })
        }
        finally { $process.Dispose() }
    }

    $protectedArgs = @(Invoke-LaunchFixture $protectedUrl $guard)
    $missing = Join-Path $fixture 'absent.ps1'
    $ordinaryArgs = @(Invoke-LaunchFixture $ordinaryUrl $missing)
    $fallbackBlocked = $false
    try {
        [void](Invoke-LaunchFixture $protectedUrl $missing)
    }
    catch {
        if ($_.Exception.InnerException -isnot [IO.FileNotFoundException]) { throw }
        $fallbackBlocked = $true
    }
    $result = [pscustomobject]@{
        ProtectedPowerShellPathWithSpaces = $protectedArgs.Count -eq 2 -and $protectedArgs[0] -ceq 'Browser' -and $protectedArgs[1] -ceq $protectedUrl
        EdgeReceivesOneUnchangedUrlArgument = $ordinaryArgs.Count -eq 2 -and $ordinaryArgs[0] -ceq '--single-argument' -and $ordinaryArgs[1] -ceq $ordinaryUrl
        MissingGuardStopsWithoutFallback = $fallbackBlocked
        Scope = 'Windows child processes with synthetic PowerShell and browser receivers'
    }
    $result | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $Directory 'launch-verification.json') -Encoding UTF8
    if (!$result.ProtectedPowerShellPathWithSpaces -or !$result.EdgeReceivesOneUnchangedUrlArgument -or !$fallbackBlocked) {
        throw 'Launch argument check failed.'
    }
    $result
}
finally {
    foreach ($file in @($guard, $edgeSource, $edge)) {
        if (Test-Path -LiteralPath $file -PathType Leaf) { Remove-Item -LiteralPath $file }
    }
    Remove-Item -LiteralPath $fixture
}
