#Requires -Version 5.1
[CmdletBinding()]
param([string]$PayloadZip, [string]$OutputExe)

$ErrorActionPreference = 'Stop'

$instDir = $PSScriptRoot
$cksDir = Split-Path -Parent $instDir
$outputsDir = Split-Path -Parent $cksDir
$zipPath = if ($PayloadZip) { (Resolve-Path -LiteralPath $PayloadZip).Path } else { Join-Path $outputsDir 'Mihomo-Kill-Switch-1.1.0-Windows.zip' }
$outExe = if ($OutputExe) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputExe) } else { Join-Path $outputsDir 'Mihomo-Kill-Switch-v1.1.0-win-x64-Setup.exe' }
$outSha = "$outExe.sha256"
$icoPath = Join-Path $cksDir 'MihomoGuard.ico'
$manifestPath = Join-Path $instDir 'app.manifest'
$csPath = Join-Path $instDir 'Installer.cs'

if (-not (Test-Path -LiteralPath $zipPath -PathType Leaf)) {
    throw "Missing payload zip: $zipPath"
}

$csc = Get-ChildItem "$env:windir\Microsoft.NET\Framework64\v4*" -Filter 'csc.exe' -Recurse -ErrorAction SilentlyContinue |
    Select-Object -First 1 -ExpandProperty FullName
if (-not $csc) { throw 'Could not find .NET Framework 4.x csc.exe.' }

$resZip = Join-Path $env:TEMP ("payload-{0}.zip" -f [guid]::NewGuid().ToString('N').Substring(0,8))
$resIco = Join-Path $env:TEMP ("icon-{0}.ico" -f [guid]::NewGuid().ToString('N').Substring(0,8))
try {
    Copy-Item -LiteralPath $zipPath -Destination $resZip -Force
    Copy-Item -LiteralPath $icoPath -Destination $resIco -Force

    $cscArgs = @(
        '/nologo',
        '/target:winexe',
        '/optimize+',
        '/platform:anycpu',
        "/out:$outExe",
        "/win32manifest:$manifestPath",
        "/win32icon:$icoPath",
        "/resource:$resZip,payload.zip",
        "/resource:$resIco,MihomoGuard.ico",
        '/r:System.dll',
        '/r:System.ServiceProcess.dll',
        '/r:System.Web.Extensions.dll',
        '/r:System.Drawing.dll',
        '/r:System.Windows.Forms.dll',
        '/r:System.IO.Compression.dll',
        '/r:System.IO.Compression.FileSystem.dll',
        $csPath
    )
    $out = & $csc @cscArgs 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw ("csc.exe failed:`n" + ($out | Out-String))
    }

    $hash = (Get-FileHash -LiteralPath $outExe -Algorithm SHA256).Hash.ToLowerInvariant()
    Set-Content -LiteralPath $outSha -Value "$hash  $([IO.Path]::GetFileName($outExe))" -Encoding ASCII
    $bytes = (Get-Item -LiteralPath $outExe).Length
    Write-Output ("SETUP_EXE=$outExe")
    Write-Output ("SETUP_BYTES=$bytes")
    Write-Output ("SETUP_SHA256=$hash")
} finally {
    Remove-Item -LiteralPath $resZip, $resIco -Force -ErrorAction SilentlyContinue
}
