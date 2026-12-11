#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory, ParameterSetName = 'Offline')][string]$FirefoxMsi,
    [Parameter(Mandatory, ParameterSetName = 'Download')][switch]$Download,
    [Parameter(Mandatory, ParameterSetName = 'Uninstall')][switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$guard = Join-Path $root 'MihomoAppGuard.exe'
$sourcePolicy = Join-Path $root 'ClaudeFirefox-policies.json'
$protected = Join-Path $root 'protected'
$browserDir = Join-Path $protected 'ClaudeFirefox'
$browser = Join-Path $browserDir 'firefox.exe'
$policyDir = Join-Path $browserDir 'distribution'
$policy = Join-Path $policyDir 'policies.json'
$trustedSids = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
$writeMask = [Security.AccessControl.FileSystemRights]'WriteData,AppendData,WriteAttributes,WriteExtendedAttributes,Delete,DeleteSubdirectoriesAndFiles,TakeOwnership,ChangePermissions'
$ancestorMask = [Security.AccessControl.FileSystemRights]'Delete,DeleteSubdirectoriesAndFiles,TakeOwnership,ChangePermissions,WriteAttributes,WriteExtendedAttributes'

function Assert-TrustedPath([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    $depth = 0
    while ($null -ne $item) {
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Untrusted reparse point: $($item.FullName)" }
        $acl = Get-Acl -LiteralPath $item.FullName
        $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier])
        if (!$owner -or $owner.Value -notin $trustedSids) { throw "Untrusted owner: $($item.FullName)" }
        $mask = if ($depth -lt 2) { $writeMask } else { $ancestorMask }
        foreach ($ace in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($ace.AccessControlType -eq 'Allow' -and ($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0 -and
                ($ace.FileSystemRights -band $mask) -ne 0 -and $ace.IdentityReference.Value -notin $trustedSids) {
                throw "Ordinary users can modify $($item.FullName)"
            }
        }
        $depth++
        $item = if ($item.PSIsContainer) { $item.Parent } else { $item.Directory }
    }
}

function Assert-MozillaSignature([string]$Path) {
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'Valid' -or
        $signature.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) -cne 'Mozilla Corporation') {
        throw "Expected a valid Mozilla Corporation signature: $Path"
    }
}

Assert-TrustedPath $guard
Assert-TrustedPath $sourcePolicy
if ($Uninstall -and !(Test-Path -LiteralPath $browserDir)) { return }
if ($PSCmdlet.ParameterSetName -eq 'Offline' -and [IO.Path]::GetExtension($FirefoxMsi) -ine '.msi') {
    throw 'Select the official Firefox ESR Windows x64 MSI.'
}
if (Test-Path -LiteralPath $protected) { Assert-TrustedPath $protected }
else {
    [void](New-Item -ItemType Directory -Path $protected)
    Assert-TrustedPath $protected
}
if (Test-Path -LiteralPath $browserDir) {
    Assert-TrustedPath $browserDir
    $active = Get-CimInstance Win32_Process -Filter "Name='firefox.exe'" | Where-Object { $_.ExecutablePath -ieq $browser }
    if ($active) { throw 'Close the dedicated Firefox before installing, updating, or removing it.' }
}

if ($Uninstall) {
    $helper = Join-Path $browserDir 'uninstall\helper.exe'
    if (Test-Path -LiteralPath $helper -PathType Leaf) {
        Assert-TrustedPath $helper
        Assert-MozillaSignature $helper
        $process = Start-Process -FilePath $helper -ArgumentList '/S' -PassThru -Wait
        try { if ($process.ExitCode -ne 0) { throw "Mozilla uninstaller returned $($process.ExitCode)." } }
        finally { $process.Dispose() }
    }
    if (Test-Path -LiteralPath $browser) { throw 'The dedicated Firefox is still installed.' }
    if (Test-Path -LiteralPath $policy -PathType Leaf) {
        Assert-TrustedPath $policy
        if ((Get-FileHash -LiteralPath $policy).Hash -eq (Get-FileHash -LiteralPath $sourcePolicy).Hash) {
            Remove-Item -LiteralPath $policy
        }
    }
    foreach ($dir in $policyDir, $browserDir) {
        if ((Test-Path -LiteralPath $dir -PathType Container) -and !(Get-ChildItem -LiteralPath $dir -Force)) {
            Remove-Item -LiteralPath $dir
        }
    }
    return
}

$stage = Join-Path $protected ('mozilla-' + [guid]::NewGuid().ToString('N') + '.msi')
try {
    if ($Download) {
        $uri = 'https://download.mozilla.org/?product=firefox-esr-msi-latest-ssl&os=win64&lang=en-US'
        $curl = Join-Path ([Environment]::SystemDirectory) 'curl.exe'
        & $curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 450 --output $stage $uri
        if ($LASTEXITCODE) { throw 'Could not download the official Mozilla MSI.' }
    } else {
        Copy-Item -LiteralPath $FirefoxMsi -Destination $stage
    }
    Assert-TrustedPath $stage
    Assert-MozillaSignature $stage
    $arguments = '/i "{0}" /quiet /norestart INSTALL_DIRECTORY_PATH="{1}" PREVENT_REBOOT_REQUIRED=true DESKTOP_SHORTCUT=false START_MENU_SHORTCUT=false TASKBAR_SHORTCUT=false REMOVE_DISTRIBUTION_DIR=false' -f $stage, $browserDir
    $process = Start-Process -FilePath (Join-Path ([Environment]::SystemDirectory) 'msiexec.exe') -ArgumentList $arguments -PassThru -Wait
    try { if ($process.ExitCode -ne 0) { throw "Mozilla installer returned $($process.ExitCode)." } }
    finally { $process.Dispose() }

    Assert-TrustedPath $browser
    Assert-MozillaSignature $browser
    if (Test-Path -LiteralPath $policyDir) { Assert-TrustedPath $policyDir }
    else { [void](New-Item -ItemType Directory -Path $policyDir) }
    if (Test-Path -LiteralPath $policy) { Assert-TrustedPath $policy }
    Copy-Item -LiteralPath $sourcePolicy -Destination $policy -Force
    # The relay parent may be administrator-only. Give local users only read/execute access to Firefox itself.
    $icacls = Join-Path ([Environment]::SystemDirectory) 'icacls.exe'
    & $icacls $browserDir /grant:r '*S-1-5-32-545:(OI)(CI)(RX)' | Out-Null
    if ($LASTEXITCODE) { throw 'Could not grant local users read/execute access to the dedicated Firefox.' }
    Assert-TrustedPath $browser
    Assert-TrustedPath $policy
    Write-Output $browser
} finally {
    if (Test-Path -LiteralPath $stage -PathType Leaf) { Remove-Item -LiteralPath $stage -Force }
}
