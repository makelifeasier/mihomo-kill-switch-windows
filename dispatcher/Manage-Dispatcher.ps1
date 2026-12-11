[CmdletBinding(SupportsShouldProcess)]
param([ValidateSet('Status', 'Register', 'Configure', 'Remove')][string]$Action = 'Status')

$ErrorActionPreference = 'Stop'
$appName = 'Mihomo Kill Switch Web Links'
$progId = 'MihomoKillSwitch.WebLinkDispatcher.Url'
$appRoot = 'Software\MihomoKillSwitch\WebLinkDispatcher'
$capabilities = "$appRoot\Capabilities"
$registered = 'Software\RegisteredApplications'
$classRoot = "Software\Classes\$progId"
$binary = Join-Path $PSScriptRoot 'ClaudeWebLinkDispatcher.exe'
$openCommand = '"{0}" "%1"' -f $binary
$settingsUri = 'ms-settings:defaultapps?registeredAppUser=' + [uri]::EscapeDataString($appName)
$root = [Microsoft.Win32.Registry]::CurrentUser
$profile = [Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile)
$receipt = Join-Path $profile 'AppData\Local\MihomoKillSwitch\WebLinks.registered'

function Read-Value([string]$Path, [string]$Name) {
    $key = $root.OpenSubKey($Path)
    if ($key) {
        try { $key.GetValue($Name) }
        finally { $key.Dispose() }
    }
}

function Write-Value([string]$Path, [string]$Name, [string]$Value) {
    $key = $root.CreateSubKey($Path)
    try { $key.SetValue($Name, $Value, [Microsoft.Win32.RegistryValueKind]::String) }
    finally { $key.Dispose() }
}

function Read-ProtocolChoice([string]$Protocol) {
    $path = "Software\Microsoft\Windows\Shell\Associations\UrlAssociations\$Protocol"
    $latest = Read-Value "$path\UserChoiceLatest\ProgId" 'ProgId'
    if ($latest) { return $latest }
    return Read-Value "$path\UserChoice" 'ProgId'
}

function Get-RegistrationStatus {
    [pscustomobject]@{
        Http = Read-ProtocolChoice 'http'
        Https = Read-ProtocolChoice 'https'
        Listed = (Read-Value $registered $appName) -eq $capabilities
        ExpectedCommand = (Read-Value "$classRoot\shell\open\command" '') -eq $openCommand
        Settings = $settingsUri
    }
}

if ($Action -eq 'Status') {
    Get-RegistrationStatus
    return
}

$previousRegistration = Read-Value $registered $appName
$previousCommand = Read-Value "$classRoot\shell\open\command" ''
if (($previousRegistration -and $previousRegistration -ne $capabilities) -or
    ($previousCommand -and $previousCommand -ne $openCommand)) {
    throw 'Another registration already uses the dispatcher identifiers.'
}

if ($Action -in 'Register', 'Configure') {
    $expected = (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'ClaudeWebLinkDispatcher.sha256')).Split(' ')[0]
    if (!(Test-Path -LiteralPath $binary -PathType Leaf) -or
        (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash -ne $expected) {
        throw 'The dispatcher file is missing or its SHA-256 does not match.'
    }
    if ($PSCmdlet.ShouldProcess("HKCU: $appName", 'Register HTTP and HTTPS as selectable handlers')) {
        [void](New-Item -ItemType Directory -Path (Split-Path -Parent $receipt) -Force)
        Set-Content -LiteralPath $receipt -Value $progId -Encoding ASCII
        Write-Value $classRoot '' $appName
        Write-Value $classRoot 'URL Protocol' ''
        Write-Value "$classRoot\DefaultIcon" '' ('"{0}",0' -f $binary)
        Write-Value "$classRoot\shell\open\command" '' $openCommand
        Write-Value $capabilities 'ApplicationName' $appName
        Write-Value $capabilities 'ApplicationDescription' 'Opens Claude links through the existing protected Firefox and other sites in Edge.'
        Write-Value "$capabilities\URLAssociations" 'http' $progId
        Write-Value "$capabilities\URLAssociations" 'https' $progId
        Write-Value $registered $appName $capabilities
    }
}
else {
    $state = Get-RegistrationStatus
    if ($state.Http -eq $progId -or $state.Https -eq $progId) {
        throw 'In Windows Default Apps, restore Edge for HTTP and HTTPS before removing the handler.'
    }
    if ($PSCmdlet.ShouldProcess("HKCU: $appName", 'Remove the dispatcher registration')) {
        $apps = $root.OpenSubKey($registered, $true)
        if ($apps) {
            try { $apps.DeleteValue($appName, $false) }
            finally { $apps.Dispose() }
        }
        $root.DeleteSubKeyTree($classRoot, $false)
        $root.DeleteSubKeyTree($appRoot, $false)
        if (Test-Path -LiteralPath $receipt -PathType Leaf) { Remove-Item -LiteralPath $receipt -Force }
    }
}
Get-RegistrationStatus

if ($Action -eq 'Configure' -and !$WhatIfPreference) {
    Start-Process $settingsUri
}