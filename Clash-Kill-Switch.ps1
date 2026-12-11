[CmdletBinding()]
param(
    [string]$TunAlias = 'Meta',
    [string]$ClashExe = "$env:ProgramFiles\Clash Verge\verge-mihomo.exe",
    [string]$CageExe = 'D:\Cage\resources\mihomo.exe',
    [string]$MihomoConfig,
    [switch]$Validate,
    [switch]$Status,
    [switch]$Tray,
    [switch]$AutoEnable,
    [switch]$Probe,
    [switch]$AuditSublayers,
    [switch]$AppStatus,
    [switch]$AppEmergencyRemove,
    [Nullable[bool]]$PinUpstream = $null,
    [Nullable[bool]]$PacketFallback = $null,
    [Nullable[bool]]$BlockPhysicalIpv6 = $null,
    [Nullable[bool]]$AllowLan = $null,
    [switch]$AllowLanDns53,
    [string[]]$ExtraAllowedIp = @(),
    [switch]$Json
)

$ErrorActionPreference = 'Stop'
$localClientFile = Join-Path $PSScriptRoot 'client.local.json'
if (Test-Path -LiteralPath $localClientFile -PathType Leaf) {
    $localClient = Get-Content -LiteralPath $localClientFile -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($key in @('MihomoConfig', 'TunAlias', 'ClashExe', 'CageExe')) {
        $entry = $localClient.PSObject.Properties[$key]
        if ($entry -and !$PSBoundParameters.ContainsKey($key)) {
            if ($entry.Value -isnot [string]) { throw "client.local.json: $key must be a string." }
            Set-Variable -Name $key -Value $entry.Value
            $PSBoundParameters[$key] = $entry.Value
        }
    }
}
$script:ExplicitClashExe = $PSBoundParameters.ContainsKey('ClashExe')
$script:ExplicitCageExe = $PSBoundParameters.ContainsKey('CageExe')
if ($MihomoConfig) {
    if (!$script:ExplicitClashExe -or [string]::IsNullOrWhiteSpace($ClashExe)) {
        throw 'MihomoConfig requires ClashExe pointing to the running Mihomo core.'
    }
    $configFile = Get-Item -LiteralPath $MihomoConfig
    if ($configFile.PSIsContainer) { throw 'MihomoConfig must point to the active YAML file.' }
    $MihomoConfig = $configFile.FullName
}
$script:SettingsPath = Join-Path $PSScriptRoot 'settings.json'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script in an administrator PowerShell.'
}

Add-Type -Path (Join-Path $PSScriptRoot 'KillSwitch.cs')

if ($Status) {
    if ([ClashKillSwitch]::IsActive()) { 'ACTIVE' } else { 'OFF' }
    return
}

if ($AuditSublayers) {
    $items = [ClashKillSwitch]::AuditHighWeightSublayers([ClashKillSwitch]::SwitchSublayerWeight)
    if ($Json) { $items | ConvertTo-Json -Depth 4 } else { $items | Format-Table Name, Weight, IsKnownGuard, HardPermitCount, SoftPermitCount, BlockCount -AutoSize }
    return
}

# Application Protection is served by MihomoAppGuard.exe, the only writer of application rules.
# -Status above stays the legacy Global Protection check; these switches report or recover application mode.
$script:AppGuardExe = Join-Path $PSScriptRoot 'MihomoAppGuard.exe'
if ($AppStatus -or $AppEmergencyRemove) {
    if (!(Test-Path -LiteralPath $script:AppGuardExe -PathType Leaf)) { throw 'MihomoAppGuard.exe is not installed next to this script.' }
    $verb = if ($AppEmergencyRemove) { '--emergency-remove' } else { '--status' }
    & $script:AppGuardExe $verb
    exit $LASTEXITCODE
}

function Enter-NamedMutex([string]$Name, [string]$BusyMessage) {
    $namedMutex = [Threading.Mutex]::new($false, $Name)
    $owned = $false
    try {
        try { $owned = $namedMutex.WaitOne(0) }
        catch [Threading.AbandonedMutexException] { $owned = $true }
        if (!$owned) { throw $BusyMessage }
        return $namedMutex
    } catch {
        $namedMutex.Dispose()
        throw
    }
}

function Exit-NamedMutex([Threading.Mutex]$NamedMutex) {
    if ($null -eq $NamedMutex) { return }
    try { $NamedMutex.ReleaseMutex() } finally { $NamedMutex.Dispose() }
}

function Get-DefaultKillSwitchSettings {
    [ordered]@{
        PinUpstreamIps    = $true
        PacketLayerLock   = $true
        BlockPhysicalIpv6 = $true
        AllowLan          = $false
        BlockLanDns53     = $true
        ExtraAllowedIps   = @()
    }
}

function Get-KillSwitchSettings {
    $defaults = Get-DefaultKillSwitchSettings
    if (![string]::IsNullOrWhiteSpace($script:SettingsPath) -and (Test-Path -LiteralPath $script:SettingsPath)) {
        try {
            $raw = Get-Content -LiteralPath $script:SettingsPath -Raw -Encoding UTF8
            if (![string]::IsNullOrWhiteSpace($raw)) {
                $parsed = $raw | ConvertFrom-Json
                foreach ($key in @('PinUpstreamIps', 'PacketLayerLock', 'BlockPhysicalIpv6', 'AllowLan', 'BlockLanDns53')) {
                    if ($parsed.$key -is [bool]) { $defaults[$key] = $parsed.$key }
                }
                if ($null -ne $parsed.ExtraAllowedIps) {
                    $defaults.ExtraAllowedIps = @($parsed.ExtraAllowedIps | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
                }
            }
        } catch {
            # Ignore corrupt user preferences and fall back cleanly to strongest defaults.
        }
    }
    return $defaults
}

function Save-KillSwitchSettings([hashtable]$Settings) {
    if ([string]::IsNullOrWhiteSpace($script:SettingsPath)) { return }
    # Never persist dynamically resolved public proxy IPs here; only booleans and explicit user entries.
    $payload = [ordered]@{
        PinUpstreamIps    = [bool]$Settings.PinUpstreamIps
        PacketLayerLock   = ([bool]$Settings.PacketLayerLock -and [bool]$Settings.PinUpstreamIps)
        BlockPhysicalIpv6 = [bool]$Settings.BlockPhysicalIpv6
        AllowLan          = [bool]$Settings.AllowLan
        BlockLanDns53     = [bool]$Settings.BlockLanDns53
        ExtraAllowedIps   = @($Settings.ExtraAllowedIps | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | Select-Object -Unique)
    }
    $json = $payload | ConvertTo-Json -Depth 3
    $path = $script:SettingsPath
    if ([IO.File]::Exists($path) -and [IO.File]::ReadAllText($path).Trim() -ceq $json.Trim()) { return }
    $tempPath = Join-Path (Split-Path -Parent $path) ('.settings-' + [guid]::NewGuid().ToString('N') + '.tmp')
    try {
        [IO.File]::WriteAllText($tempPath, $json, [Text.UTF8Encoding]::new($false))
        if (![IO.File]::Exists($path)) {
            try { [IO.File]::Move($tempPath, $path); return }
            catch [IO.IOException] { if (![IO.File]::Exists($path)) { throw } }
        }
        [IO.File]::Replace($tempPath, $path, [NullString]::Value)
    } finally {
        [IO.File]::Delete($tempPath)
    }
}

function Resolve-EffectiveSettings {
    $s = Get-KillSwitchSettings
    if ($null -ne $PinUpstream) { $s.PinUpstreamIps = [bool]$PinUpstream }
    if ($null -ne $PacketFallback) { $s.PacketLayerLock = [bool]$PacketFallback }
    if ($null -ne $BlockPhysicalIpv6) { $s.BlockPhysicalIpv6 = [bool]$BlockPhysicalIpv6 }
    if ($null -ne $AllowLan) { $s.AllowLan = [bool]$AllowLan }
    if ($AllowLanDns53) { $s.BlockLanDns53 = $false }
    if ($ExtraAllowedIp -and $ExtraAllowedIp.Count -gt 0) {
        $s.ExtraAllowedIps = @(@($s.ExtraAllowedIps) + @($ExtraAllowedIp) | Where-Object { ![string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
    }
    if (!$s.PinUpstreamIps) { $s.PacketLayerLock = $false }
    return $s
}

function Test-ProtectedExecutablePath([string]$Path, [switch]$RequireTrustedAncestors) {
    if ([string]::IsNullOrWhiteSpace($Path) -or !(Test-Path -LiteralPath $Path)) { return $false }
    $allowedSids = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $leafWriteMask = [System.Security.AccessControl.FileSystemRights]::WriteData -bor
                     [System.Security.AccessControl.FileSystemRights]::AppendData -bor
                     [System.Security.AccessControl.FileSystemRights]::WriteAttributes -bor
                     [System.Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor
                     [System.Security.AccessControl.FileSystemRights]::Delete -bor
                     [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
                     [System.Security.AccessControl.FileSystemRights]::TakeOwnership -bor
                     [System.Security.AccessControl.FileSystemRights]::ChangePermissions
    $ancestorDangerMask = [System.Security.AccessControl.FileSystemRights]::Delete -bor
                          [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
                          [System.Security.AccessControl.FileSystemRights]::TakeOwnership -bor
                          [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
                          [System.Security.AccessControl.FileSystemRights]::WriteAttributes -bor
                          [System.Security.AccessControl.FileSystemRights]::WriteExtendedAttributes
    $cur = Get-Item -LiteralPath $Path -Force
    $depth = 0
    while ($null -ne $cur) {
        if (($cur.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
        $acl = Get-Acl -LiteralPath $cur.FullName
        $isLeafOrParent = $depth -lt 2
        if ($isLeafOrParent -or $RequireTrustedAncestors) {
            $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier])
            if (!$owner -or $allowedSids -notcontains $owner.Value) { return $false }
        }
        $mask = if ($isLeafOrParent) { $leafWriteMask } else { $ancestorDangerMask }
        foreach ($ace in $acl.Access) {
            if ($ace.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
            if (($ace.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
            if (([int64]$ace.FileSystemRights -band [int64]$mask) -eq 0) { continue }
            try {
                $sid = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
                if ($allowedSids -notcontains $sid) { return $false }
            } catch { return $false }
        }
        $depth++
        $cur = if ($cur.PSIsContainer) { $cur.Parent } else { $cur.Directory }
    }
    return $true
}

function Get-ClashAppDataDir {
    $clientDefs = @(
        @{ Name = 'Verge'; Dir = (Join-Path $env:APPDATA 'io.github.clash-verge-rev.clash-verge-rev'); PipePat = 'verge-mihomo'; Cfg = 'clash-verge.yaml' },
        @{ Name = 'VergeLegacy'; Dir = (Join-Path $env:APPDATA 'clash-verge'); PipePat = 'verge-mihomo'; Cfg = 'clash-verge.yaml' },
        @{ Name = 'MihomoParty'; Dir = (Join-Path $env:APPDATA 'mihomo-party'); PipePat = 'mihomo-party'; Cfg = 'config.yaml' },
        @{ Name = 'FlClash'; Dir = (Join-Path $env:APPDATA 'FlClash'); PipePat = 'flclash'; Cfg = 'config.yaml' },
        @{ Name = 'Nyanpasu'; Dir = (Join-Path $env:APPDATA 'clash-nyanpasu'); PipePat = 'clash-nyanpasu|nyanpasu'; Cfg = 'config.yaml' }
    )
    $present = @($clientDefs | Where-Object { Test-Path -LiteralPath $_.Dir })
    if ($present.Count -eq 0) { return $null }
    if ($present.Count -eq 1) { return $present[0].Dir }
    $pipes = @([System.IO.Directory]::GetFiles('\\.\pipe\') | ForEach-Object { $_ -replace '^\\\\\.\\pipe\\', '' })
    $active = @($present | Where-Object { $pat = $_.PipePat; @($pipes | Where-Object { $_ -match $pat }).Count -gt 0 })
    if ($active.Count -eq 1) { return $active[0].Dir }
    if ($active.Count -gt 1) { throw 'Multiple active Mihomo clients detected. Specify -MihomoConfig and -ClashExe explicitly.' }
    return $present[0].Dir
}

function Resolve-MihomoPipeName {
    $appDir = Get-ClashAppDataDir
    $pipeFilter = if ($appDir -match 'mihomo-party') { 'mihomo-party|mihomo' }
        elseif ($appDir -match 'FlClash') { 'flclash|mihomo' }
        elseif ($appDir -match 'clash-nyanpasu') { 'clash-nyanpasu|nyanpasu|mihomo' }
        else { 'verge-mihomo' }
    $pipes = @([System.IO.Directory]::GetFiles('\\.\pipe\') |
        ForEach-Object { $_ -replace '^\\\\\.\\pipe\\', '' } |
        Where-Object { $_ -match "(?i)$pipeFilter" })
    if ($appDir) {
        foreach ($cfgName in @('clash-verge.yaml', 'config.yaml', 'mihomo.yaml')) {
            $yamlPath = Join-Path $appDir $cfgName
            if (Test-Path -LiteralPath $yamlPath) {
                foreach ($line in (Get-Content -LiteralPath $yamlPath -TotalCount 40 -Encoding UTF8 -ErrorAction SilentlyContinue)) {
                    if ($line -match '^\s*external-controller-pipe:\s*[''"]?(?:\\\\\.\\pipe\\)?([^\s''"]+)[''"]?\s*$') {
                        $configured = $Matches[1]
                        if ($pipes.Count -eq 0 -or ($pipes -contains $configured)) { return $configured }
                    }
                }
            }
        }
    }
    $production = @($pipes | Where-Object { $_ -like 'verge-mihomo-production-*' })
    if ($production.Count -eq 1) { return $production[0] }
    if ($pipes.Count -eq 1) { return $pipes[0] }
    if ($pipes.Count -gt 1) { throw 'Multiple Mihomo controllers found. Specify the active MihomoConfig and ClashExe.' }
    return $null
}

function Get-MihomoClientContext {
    if (!$MihomoConfig) {
        $directory = Get-ClashAppDataDir
        if (!$directory) { throw 'Verge configuration not found. Set MihomoConfig and ClashExe for portable installs or other clients.' }
        return @{
            Directory = $directory
            Config = Join-Path $directory 'clash-verge.yaml'
            Pipe = Resolve-MihomoPipeName
        }
    }

    $client = @{ Directory = Split-Path -Parent $MihomoConfig; Config = $MihomoConfig }
    $values = @{}
    foreach ($line in (Get-Content -LiteralPath $MihomoConfig -Encoding UTF8)) {
        if ($line -match '^(external-controller(?:-pipe)?|secret):\s*(.*)$') {
            $values[$Matches[1]] = Unquote-YamlScalar $Matches[2]
        }
    }
    if ($values.'external-controller-pipe') {
        $pipeName = $values.'external-controller-pipe' -replace '^\\\\\.\\pipe\\', ''
        if ($pipeName -notmatch '^[A-Za-z0-9_.-]+$') { throw 'Invalid local Mihomo named pipe.' }
        $client.Pipe = $pipeName
        return $client
    }

    $address = $values.'external-controller'
    if ($address -notmatch '^(127\.0\.0\.1|\[::1\]):(\d{1,5})$' -or [int]$Matches[2] -lt 1 -or [int]$Matches[2] -gt 65535) {
        throw 'Configure a local Mihomo controller at 127.0.0.1:PORT or [::1]:PORT, or specify a local named pipe.'
    }
    $ip = $Matches[1].Trim('[', ']')
    $port = [int]$Matches[2]
    $corePath = (Get-Item -LiteralPath $ClashExe).FullName
    $listeners = @(Get-NetTCPConnection -LocalAddress $ip -LocalPort $port -State Listen -ErrorAction SilentlyContinue)
    $owners = @($listeners | Select-Object -ExpandProperty OwningProcess -Unique)
    if ($owners.Count -ne 1 -or (Get-Process -Id $owners[0] -ErrorAction SilentlyContinue).Path -ine $corePath) {
        throw 'The local controller is not owned by the configured Mihomo executable.'
    }
    $client.Http = "http://$address"
    $client.Secret = $values.secret
    return $client
}

function Find-BytePattern([byte[]]$Buffer, [int]$Start, [byte[]]$Pattern) {
    $limit = $Buffer.Length - $Pattern.Length
    for ($i = $Start; $i -le $limit; $i++) {
        $match = $true
        for ($j = 0; $j -lt $Pattern.Length; $j++) {
            if ($Buffer[$i + $j] -ne $Pattern[$j]) { $match = $false; break }
        }
        if ($match) { return $i }
    }
    return -1
}

function ConvertFrom-HttpResponseBytes([byte[]]$Bytes, [int]$ExpectedStatus = 200, [switch]$RequireResponse) {
    if ($null -eq $Bytes -or $Bytes.Length -eq 0) {
        if ($RequireResponse) { throw 'The approved Mihomo controller returned no HTTP response.' }
        return ''
    }
    $crlf2 = [byte[]]@(13, 10, 13, 10)
    $crlf = [byte[]]@(13, 10)
    $sepIdx = Find-BytePattern $Bytes 0 $crlf2
    if ($sepIdx -lt 0) {
        if ($RequireResponse) { throw 'The approved Mihomo controller returned incomplete HTTP headers.' }
        return ''
    }
    $headerText = [System.Text.Encoding]::ASCII.GetString($Bytes, 0, $sepIdx)
    if ($headerText -notmatch ("^HTTP/1\.[01] {0}\b" -f $ExpectedStatus)) { throw "Mihomo controller did not return HTTP $ExpectedStatus." }
    $bodyStart = $sepIdx + 4
    if ($headerText -notmatch '(?im)^Transfer-Encoding:\s*chunked\b') {
        return [System.Text.Encoding]::UTF8.GetString($Bytes, $bodyStart, $Bytes.Length - $bodyStart)
    }
    $outMs = [System.IO.MemoryStream]::new()
    try {
        $pos = $bodyStart
        while ($pos -lt $Bytes.Length) {
            $lineEnd = Find-BytePattern $Bytes $pos $crlf
            if ($lineEnd -lt 0) { break }
            $hexLen = ([System.Text.Encoding]::ASCII.GetString($Bytes, $pos, $lineEnd - $pos).Split(';')[0]).Trim()
            if ([string]::IsNullOrEmpty($hexLen)) { break }
            $chunkLen = [Convert]::ToInt32($hexLen, 16)
            $pos = $lineEnd + 2
            if ($chunkLen -le 0) { break }
            $available = [Math]::Min($chunkLen, $Bytes.Length - $pos)
            if ($available -gt 0) { $outMs.Write($Bytes, $pos, $available) }
            $pos += $chunkLen + 2
        }
        return [System.Text.Encoding]::UTF8.GetString($outMs.ToArray())
    } finally {
        $outMs.Dispose()
    }
}

function Invoke-MihomoPipeRequest(
    [string]$PipeName,
    [string]$ApiPath,
    [ValidateSet('GET', 'PATCH', 'PUT', 'POST')][string]$Method = 'GET',
    [string]$Body = '',
    [string]$ExpectedCoreHash = ''
) {
    $pipe = [System.IO.Pipes.NamedPipeClientStream]::new('.', $PipeName,
        [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::Asynchronous)
    $ms = [System.IO.MemoryStream]::new()
    try {
        $pipe.Connect(2500)
        if ($ExpectedCoreHash) {
            $serverProcessId = [ClashKillSwitch]::NamedPipeServerProcessId($pipe)
            $coreImage = (Get-Process -Id $serverProcessId).Path
            if (!$coreImage -or !(Test-ProtectedExecutablePath $coreImage) -or
                (Get-FileHash -LiteralPath $coreImage -Algorithm SHA256).Hash -ine $ExpectedCoreHash) {
                throw 'The live control pipe is not served by the installed, approved Mihomo core.'
            }
        }
        if ($ApiPath -notin '/configs', '/proxies', '/rules', '/clashkill-interlock') {
            throw 'Unexpected local Mihomo controller resource.'
        }
        $eol = [string][char]13 + [char]10
        $bodyBytes = [Text.Encoding]::UTF8.GetBytes($Body)
        $headers = if ($bodyBytes.Length) { 'Content-Type: application/json{0}Content-Length: {1}{0}' -f $eol,$bodyBytes.Length } else { '' }
        $head = '{0} {1} HTTP/1.0{2}Host: localhost{2}Connection: close{2}{3}{2}' -f $Method,$ApiPath,$eol,$headers
        $req = [byte[]]([Text.Encoding]::ASCII.GetBytes($head) + $bodyBytes)
        $write = $pipe.WriteAsync($req, 0, $req.Length)
        if (!$write.Wait(2500)) { throw 'Mihomo controller write timed out.' }
        $buf = New-Object byte[] 8192
        $deadline = [Diagnostics.Stopwatch]::StartNew()
        $readTimeout = if ($Method -eq 'GET') { 3000 } else { 22000 }
        $status = if ($Method -eq 'GET') { 200 } else { 204 }
        while ($true) {
            $read = $pipe.ReadAsync($buf, 0, $buf.Length)
            if (!$read.Wait([Math]::Max(0, $readTimeout - [int]$deadline.ElapsedMilliseconds))) {
                throw 'Mihomo controller response timed out.'
            }
            $n = $read.Result
            if ($n -le 0) { break }
            $ms.Write($buf, 0, $n)
            if ($ms.Length -gt 8MB) { throw 'Mihomo controller response is too large.' }
        }
        return (ConvertFrom-HttpResponseBytes $ms.ToArray() $status -RequireResponse:([bool]$ExpectedCoreHash))
    } finally {
        $pipe.Dispose()
        $ms.Dispose()
    }
}

function Invoke-MihomoPipeGet([string]$PipeName, [string]$ApiPath) {
    Invoke-MihomoPipeRequest $PipeName $ApiPath
}

function Get-InstalledModeProtectionCore {
    $root = Split-Path -Parent $script:SettingsPath
    $manifest = Get-Item -LiteralPath (Join-Path $root 'managed-core.sha256') -Force -ErrorAction SilentlyContinue
    if (!$manifest -or $manifest.PSIsContainer -or !(Test-ProtectedExecutablePath $manifest.FullName)) {
        throw 'Rule protection requires the approved Mihomo core and its manifest from the ClashKill installer.'
    }
    $hash = [IO.File]::ReadAllText($manifest.FullName).Trim()
    if ($hash -notmatch '^[0-9a-f]{64}$') { throw 'Invalid installed Mihomo core manifest.' }
    $path = Join-Path $root 'verge-mihomo.exe'
    if (!(Test-ProtectedExecutablePath $path) -or (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ine $hash) {
        throw 'The installed managed Mihomo core failed local verification.'
    }
    return @{ Path = $path; Hash = $hash }
}

function Get-ModeProtectionController {
    $installed = Get-InstalledModeProtectionCore
    $hash = $installed.Hash
    $client = Get-MihomoClientContext
    if (!$client.Pipe) { throw 'Rule protection requires an approved Mihomo local named pipe.' }
    $capability = (Invoke-MihomoPipeRequest $client.Pipe '/clashkill-interlock' -ExpectedCoreHash $hash) | ConvertFrom-Json
    if ($capability.version -ne 1) { throw 'The running Mihomo core does not support the required mode interlock.' }
    return @{ Pipe = $client.Pipe; Hash = $hash }
}

function Invoke-ModeProtectionBroker(
    [ValidateSet('status','stage','off','hold')][string]$Action,
    [ValidateSet('global','rule')][string]$Mode,
    [switch]$Claude
) {
    $root = Split-Path -Parent $script:SettingsPath
    $exe = Get-Item -LiteralPath (Join-Path $root 'MihomoAppGuard.exe') -Force -ErrorAction SilentlyContinue
    if (!$exe -or $exe.PSIsContainer -or !(Test-ProtectedExecutablePath $exe.FullName)) {
        throw 'The ClashKill mode protection service is unavailable.'
    }
    $argsForBroker = @("--mode-interlock-$Action")
    if ($Action -eq 'stage') {
        if (!$Mode -or ($Claude -and $Mode -ne 'rule')) { throw 'Invalid requested protection mode.' }
        $argsForBroker += $Mode
        if ($Claude) { $argsForBroker += '--claude' }
    }
    $output = @(& $exe.FullName @argsForBroker)
    $exit = $LASTEXITCODE
    if ($exit -ne 0) { throw "The ClashKill mode protection service rejected the request ($exit)." }
    $reply = ($output -join [Environment]::NewLine) | ConvertFrom-Json
    if ($reply.Ok -ne $true -or (($Action -in 'stage','hold') -and $reply.Held -ne $true) -or
        ($Action -eq 'off' -and ($reply.Held -ne $false -or $reply.Mode -ne 'off'))) {
        throw 'The ClashKill service did not verify the requested network state.'
    }
    return $reply
}

function Invoke-LocalMihomoGet([hashtable]$Client, [string]$ApiPath) {
    if ($Client.Pipe) { return Invoke-MihomoPipeGet $Client.Pipe $ApiPath }
    if (!$Client.Http) { throw 'No local Mihomo controller found.' }
    $request = [Net.HttpWebRequest]::Create("$($Client.Http)$ApiPath")
    $request.Proxy = $null
    $request.AllowAutoRedirect = $false
    $request.Timeout = 2500
    $request.ReadWriteTimeout = 2500
    if ($Client.Secret) { $request.Headers['Authorization'] = "Bearer $($Client.Secret)" }
    $response = $request.GetResponse()
    try {
        if ([int]$response.StatusCode -ne 200) { throw 'Mihomo controller did not return HTTP 200.' }
        $stream = $response.GetResponseStream()
        $reader = [IO.StreamReader]::new($stream)
        try {
            $buffer = New-Object char[] 8192
            $body = [Text.StringBuilder]::new()
            $clock = [Diagnostics.Stopwatch]::StartNew()
            while (($count = $reader.Read($buffer, 0, $buffer.Length)) -gt 0) {
                [void]$body.Append($buffer, 0, $count)
                if ($body.Length -gt 8MB -or $clock.ElapsedMilliseconds -gt 4000) {
                    throw 'Mihomo controller response exceeds the size or time limit.'
                }
            }
            return $body.ToString()
        } finally { $reader.Dispose() }
    } finally { $response.Dispose() }
}

function Unquote-YamlScalar([string]$Raw) {
    if ([string]::IsNullOrWhiteSpace($Raw)) { return '' }
    $s = $Raw.Trim()
    if ($s.StartsWith("'") -and $s.Length -ge 2) {
        $end = $s.IndexOf("'", 1)
        if ($end -ge 1) { return $s.Substring(1, $end - 1).Trim() }
    } elseif ($s.StartsWith('"') -and $s.Length -ge 2) {
        $end = $s.IndexOf('"', 1)
        if ($end -ge 1) { return $s.Substring(1, $end - 1).Trim() }
    }
    $hashIdx = $s.IndexOf(' #')
    if ($hashIdx -gt 0) { $s = $s.Substring(0, $hashIdx).Trim() }
    return $s
}

function Get-YamlProxyServers([string[]]$YamlPaths, [string[]]$TargetNodeNames) {
    $targetSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($n in $TargetNodeNames) { if (![string]::IsNullOrWhiteSpace($n)) { [void]$targetSet.Add($n) } }
    $servers = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    if ($targetSet.Count -eq 0) { return @() }

    foreach ($path in $YamlPaths) {
        if ([string]::IsNullOrWhiteSpace($path) -or !(Test-Path -LiteralPath $path)) { continue }
        $lines = Get-Content -LiteralPath $path -Encoding UTF8 -ErrorAction SilentlyContinue
        if (!$lines) { continue }
        $inProxiesSection = $false
        $itemDashIndent = -1
        $curName = ''
        $curServer = ''

        $flushItem = {
            if (![string]::IsNullOrWhiteSpace($curName) -and $targetSet.Contains($curName) -and ![string]::IsNullOrWhiteSpace($curServer)) {
                [void]$servers.Add($curServer)
            }
        }

        foreach ($line in $lines) {
            if ($line -match '^([a-zA-Z0-9_-]+):\s*(?:#.*)?$') {
                & $flushItem
                $curName = ''; $curServer = ''; $itemDashIndent = -1
                $inProxiesSection = ($Matches[1] -eq 'proxies')
                continue
            }
            if (!$inProxiesSection) { continue }
            if ([string]::IsNullOrWhiteSpace($line) -or $line -match '^\s*#') { continue }

            # Measure leading spaces for list-item boundary tracking.
            if ($line -match '^(\s*)-\s+(.*)$') {
                $indent = $Matches[1].Length
                $rest = $Matches[2]
                if ($itemDashIndent -lt 0 -or $indent -eq $itemDashIndent) {
                    $itemDashIndent = $indent
                    & $flushItem
                    $curName = ''; $curServer = ''
                    if ($rest -match '^\{(.+)\}\s*(?:#.*)?$') {
                        $flow = $Matches[1]
                        if ($flow -match '(?:^|,)\s*name:\s*[''"]?([^,''"}]+?)[''"]?(?:\s*,|\s*$)') { $curName = $Matches[1].Trim() }
                        if ($flow -match '(?:^|,)\s*server:\s*[''"]?([^,''"}]+?)[''"]?(?:\s*,|\s*$)') { $curServer = $Matches[1].Trim() }
                        & $flushItem
                        $curName = ''; $curServer = ''
                    } elseif ($rest -match '^name:\s*(.+)$') {
                        $curName = Unquote-YamlScalar $Matches[1]
                    } elseif ($rest -match '^server:\s*(.+)$') {
                        $curServer = Unquote-YamlScalar $Matches[1]
                    }
                }
                continue
            }

            if ($itemDashIndent -ge 0 -and $line -match '^(\s*)(name|server):\s*(.+)$') {
                $keyIndent = $Matches[1].Length
                # Accept direct properties of the proxy mapping (skip deeper nested blocks).
                if ($keyIndent -le ($itemDashIndent + 4)) {
                    if ($Matches[2] -eq 'name') { $curName = Unquote-YamlScalar $Matches[3] }
                    elseif ($Matches[2] -eq 'server') { $curServer = Unquote-YamlScalar $Matches[3] }
                }
            }
        }
        & $flushItem
    }
    return @($servers)
}

function Get-UpstreamIpFingerprint([string[]]$Ips) {
    $normalized = @($Ips | Where-Object { ![string]::IsNullOrWhiteSpace($_) } |
        ForEach-Object { $_.Trim().ToLowerInvariant() } |
        Sort-Object -Unique)
    $joined = $normalized -join "`n"
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($joined)
        $hash = $sha.ComputeHash($bytes)
        return ([BitConverter]::ToString($hash)).Replace('-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Get-UpstreamResolution([string[]]$ExtraIps, [bool]$ExcludeIpv6, [string]$RequiredTun) {
    $result = [ordered]@{
        Success         = $false
        LeafNodes       = @()
        Hosts           = @()
        Ips             = @()
        MaskedSummary   = 'Unresolved'
        Error           = ''
        DirectDetected  = $false
        Mode            = ''
        IpFingerprint   = ''
    }

    $client = Get-MihomoClientContext
    $appDir = $client.Directory
    $leafNames = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)

    if ($client.Pipe -or $client.Http) {
        try {
            $cfgRaw = Invoke-LocalMihomoGet $client '/configs'
            if ([string]::IsNullOrWhiteSpace($cfgRaw)) {
                $result.Error = '控制器未返回当前运行模式（mode），锁定上游 IP 要求处于 GLOBAL 模式。(The controller did not report its current mode; GLOBAL mode is required when upstream IP pinning is enabled.)'
                $result.MaskedSummary = "Unavailable ($($result.Error))"
                return $result
            }

            $cfgJson = $cfgRaw | ConvertFrom-Json
            if ($RequiredTun) { Assert-MihomoTun $cfgJson $RequiredTun }
            $mode = if ($null -ne $cfgJson.mode) { "$($cfgJson.mode)".Trim().ToLowerInvariant() } else { '' }
            $result.Mode = $mode

            if ($mode -eq 'direct') {
                $result.DirectDetected = $true
                $result.Error = 'Mihomo 当前处于 DIRECT 模式，与锁定上游 IP（PinUpstreamIps）冲突：Rule/Direct 模式允许直连或按规则分流，无法被 GLOBAL 固定节点 IP 锁定覆盖。请先切回 GLOBAL 模式并选择固定代理节点。(Mihomo is in DIRECT mode, which conflicts with upstream IP pinning because Rule/Direct routing bypasses fixed proxy pinning; switch to GLOBAL mode with a fixed proxy first.)'
                $result.MaskedSummary = "Unavailable ($($result.Error))"
                return $result
            }
            if ($mode -ne 'global') {
                $modeLabel = if ([string]::IsNullOrEmpty($mode)) { '<empty>' } else { $mode }
                $result.Error = "Mihomo 当前处于 '$modeLabel' 模式而非 GLOBAL，与锁定上游 IP（PinUpstreamIps）冲突：Rule/Direct 模式会按规则或直连出站，不遵循 GLOBAL 固定节点解析且直连会被 WFP 拦截。请先切回 GLOBAL 模式并选择固定代理节点。(Current Mihomo mode '$modeLabel' is not 'global'; Rule/Direct mode conflicts with upstream IP pinning because rule/direct outbound bypasses fixed GLOBAL node resolution and direct connections will be blocked.)"
                $result.MaskedSummary = "Unavailable ($($result.Error))"
                return $result
            }

            $raw = Invoke-LocalMihomoGet $client '/proxies'
            $json = $raw | ConvertFrom-Json
            $proxyMap = @{}
            foreach ($prop in $json.proxies.PSObject.Properties) {
                $proxyMap[$prop.Name] = $prop.Value
            }

            $groupTypes = @('Selector', 'URLTest', 'Fallback', 'LoadBalance', 'Relay', 'Smart')
            $ignoredLeaves = @('DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE')
            $visited = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            $queue = [System.Collections.Generic.Queue[string]]::new()
            $queue.Enqueue('GLOBAL')

            while ($queue.Count -gt 0) {
                $name = $queue.Dequeue()
                if ([string]::IsNullOrWhiteSpace($name) -or !$visited.Add($name)) { continue }
                if ($ignoredLeaves -contains $name.ToUpperInvariant()) {
                    $result.DirectDetected = $true
                    continue
                }
                $node = $proxyMap[$name]
                if ($null -eq $node) {
                    throw "所选节点或策略组 '$name' 在控制器响应中缺失，无法确认固定上游链。(Selected proxy or group '$name' was missing from the controller response.)"
                }

                if (![string]::IsNullOrWhiteSpace($node.'dialer-proxy')) {
                    $queue.Enqueue($node.'dialer-proxy')
                }

                if ($groupTypes -contains $node.type) {
                    if ($node.type -ne 'Selector' -or [string]::IsNullOrWhiteSpace($node.now)) {
                        $groupTypeLabel = if ($node.type) { "$($node.type)".Trim() } else { '<unknown>' }
                        throw "上游策略组 '$name' 类型为 '$groupTypeLabel'（或未选定固定节点），开启上游 IP 锁定时仅支持纯固定 Selector 选择链，不支持 Fallback / URLTest / LoadBalance / Relay / Smart 等自动或复合组。(Group '$name' has type '$groupTypeLabel' or empty selection; upstream IP pinning requires a fixed Selector chain and rejects Fallback/URLTest/LoadBalance/Relay/Smart groups.)"
                    }
                    $queue.Enqueue($node.now)
                    continue
                }

                # Only direct-dialing nodes (no dialer-proxy) touch the physical NIC directly.
                if ([string]::IsNullOrWhiteSpace($node.'dialer-proxy')) {
                    [void]$leafNames.Add($name)
                }
            }
        } catch {
            $result.Error = "Controller query failed: $($_.Exception.Message)"
        }
    } else {
        $result.Error = 'Local Mihomo controller not found.'
    }
    if ($result.Error) {
        $result.MaskedSummary = "Unavailable ($($result.Error))"
        return $result
    }
    if ($result.DirectDetected) {
        $result.Error = '当前 GLOBAL 选择或代理链解析到 DIRECT/旁路，与锁定上游 IP（PinUpstreamIps）冲突：锁定模式下物理网卡仅放行固定代理上游 IP，Rule/Direct 直连会被拦截。请在 GLOBAL 中选择固定代理节点。(Active GLOBAL selection resolves to DIRECT/bypass, which conflicts with upstream IP pinning because direct outbound is blocked by WFP.)'
        $result.MaskedSummary = "Unavailable ($($result.Error))"
        return $result
    }
    if ($leafNames.Count -ne 1) {
        $result.Error = "当前 GLOBAL 未解析出唯一的固定直连上游节点（实际数量：$($leafNames.Count)），请确认 GLOBAL 为纯固定 Selector 链。(The active selection under GLOBAL must resolve to exactly one fixed proxy upstream; resolved count: $($leafNames.Count).)"
        $result.MaskedSummary = "Unavailable ($($result.Error))"
        return $result
    }

    $yamlFiles = [System.Collections.Generic.List[string]]::new()
    if ($appDir) {
        $mainFiles = if ($MihomoConfig) { @($client.Config) } else { @($client.Config, (Join-Path $appDir 'config.yaml')) }
        foreach ($p in $mainFiles) {
            if (Test-Path -LiteralPath $p) { $yamlFiles.Add($p) }
        }
        $providersDir = Join-Path $appDir 'proxy_providers'
        if (Test-Path -LiteralPath $providersDir) {
            Get-ChildItem -LiteralPath $providersDir -Recurse -File -ErrorAction SilentlyContinue |
                Where-Object { $_.Extension -in @('.yaml', '.yml') } |
                ForEach-Object { $yamlFiles.Add($_.FullName) }
        }
    }

    $hosts = Get-YamlProxyServers $yamlFiles.ToArray() @($leafNames)
    $ipSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

    foreach ($h in $hosts) {
        $parsedIp = $null
        if ([Net.IPAddress]::TryParse($h, [ref]$parsedIp)) {
            [void]$ipSet.Add($parsedIp.IPAddressToString)
        } else {
            try {
                [Net.Dns]::GetHostAddresses($h) | ForEach-Object { [void]$ipSet.Add($_.IPAddressToString) }
            } catch {}
        }
    }
    foreach ($extra in @($ExtraIps)) {
        if (![string]::IsNullOrWhiteSpace($extra)) { [void]$ipSet.Add($extra.Trim()) }
    }

    $filteredIps = @($ipSet | Where-Object {
        if (!$ExcludeIpv6) { return $true }
        $base = ($_ -split '/')[0]
        $addr = $null
        if ([Net.IPAddress]::TryParse($base, [ref]$addr)) {
            return ($addr.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork)
        }
        return $true
    })

    $result.LeafNodes = @($leafNames)
    $result.Hosts = @($hosts)
    $result.Ips = @($filteredIps)
    $v4Count = @($filteredIps | Where-Object { $_ -notmatch ':' }).Count
    $v6Count = @($filteredIps | Where-Object { $_ -match ':' }).Count

    if ($filteredIps.Count -gt 0) {
        $result.Success = $true
        $result.IpFingerprint = Get-UpstreamIpFingerprint $filteredIps
        $result.MaskedSummary = "Locked $($hosts.Count) host(s) -> $v4Count IPv4 / $v6Count IPv6 (IPs not logged)"
    } else {
        if ([string]::IsNullOrEmpty($result.Error)) {
            $result.Error = if ($result.DirectDetected -and $leafNames.Count -eq 0) {
                'Active GLOBAL outbound resolves to DIRECT/pass instead of a proxy node.'
            } else {
                'No proxy upstream server IPs could be resolved from Clash config.'
            }
        }
        $result.MaskedSummary = "Unavailable ($($result.Error))"
    }
    return $result
}

function Test-MihomoControllerDrift([bool]$PinUpstreamIps, [string]$ExpectedIpFingerprint, [string[]]$ExtraIps, [bool]$ExcludeIpv6, [string]$RequiredTun, [bool]$UseChinese = $true) {
    function DriftText([string]$chinese, [string]$english) {
        if ($UseChinese) { $chinese } else { $english }
    }
    if ($PinUpstreamIps) {
        $res = Get-UpstreamResolution $ExtraIps $ExcludeIpv6 $RequiredTun
        if (!$res.Success) {
            $reason = if ($res.DirectDetected -or $res.Mode -eq 'direct') {
                (DriftText 'Clash 已切换至 DIRECT/直连模式，当前仍由 WFP 锁定阻断直连。请切回 GLOBAL 固定代理节点。' 'Clash is in DIRECT mode. WFP still blocks direct connections. Switch back to a fixed GLOBAL node.')
            } elseif ($res.Mode -and $res.Mode -ne 'global') {
                (DriftText "Clash 模式已变为 $($res.Mode)（非 GLOBAL），与锁定规则冲突。请切回 GLOBAL 或调整选项后应用。" "Clash switched to $($res.Mode), which conflicts with upstream pinning. Switch back to GLOBAL or apply updated settings.")
            } elseif ($res.Error -match 'Fallback|URLTest|LoadBalance|Relay|Smart|Selector') {
                (DriftText 'Clash 上游策略链包含自动/复合组（Fallback/URLTest/LoadBalance/Relay/Smart）或非单一固定节点，请切回纯固定 Selector 链。' 'The upstream chain uses an automatic or composite group, or has no single fixed node. Use a fixed Selector chain.')
            } else {
                (DriftText 'Clash 控制器或上游节点解析异常（核心可能重启或配置变更），请检查后点「应用 / 刷新节点」。' 'Could not resolve the Clash controller or upstream. Check the core, then click Apply or Refresh Node.')
            }
            return [pscustomobject]@{ Drifted = $true; Reason = $reason; ModeConflict = [bool]($res.Mode -and $res.Mode -ne 'global') }
        }
        if ($ExpectedIpFingerprint -and $res.IpFingerprint -ne $ExpectedIpFingerprint) {
            return [pscustomobject]@{
                Drifted = $true
                Reason  = (DriftText '当前固定节点出口 IP 已变化（可能已切换节点或域名解析变更），请点「应用 / 刷新节点」更新放行规则。' 'The fixed upstream IP changed. Click Apply or Refresh Node to update the allow rules.')
            }
        }
        return [pscustomobject]@{ Drifted = $false; Reason = '' }
    }

    try {
        $client = Get-MihomoClientContext
        if (!$client.Pipe -and !$client.Http) {
            return [pscustomobject]@{ Drifted = $true; Reason = (DriftText '未检测到本地 Clash 控制器（核心可能已退出或重启）。' 'Local Clash controller not found. The core may have stopped or restarted.') }
        }
        $cfgRaw = Invoke-LocalMihomoGet $client '/configs'
        if ([string]::IsNullOrWhiteSpace($cfgRaw)) {
            return [pscustomobject]@{ Drifted = $true; Reason = (DriftText 'Clash 控制器未返回当前配置状态。' 'The Clash controller returned no configuration status.') }
        }
        $cfgJson = $cfgRaw | ConvertFrom-Json
        if ($RequiredTun) { Assert-MihomoTun $cfgJson $RequiredTun }
        $mode = if ($null -ne $cfgJson.mode) { "$($cfgJson.mode)".Trim().ToLowerInvariant() } else { '' }
        if ($mode -eq 'direct') {
            return [pscustomobject]@{ Drifted = $true; Reason = (DriftText 'Clash 已切换至 DIRECT 直连模式，直连流量可能不受代理节点约束。' 'Clash switched to DIRECT mode. Direct traffic may bypass the proxy node.') }
        }
        return [pscustomobject]@{ Drifted = $false; Reason = '' }
    } catch {
        return [pscustomobject]@{ Drifted = $true; Reason = (DriftText '无法读取本地 Clash 控制器状态，请检查代理核心是否运行。' 'Could not read the local Clash controller. Check that the proxy core is running.') }
    }
}

function Assert-MihomoTun($Config, [string]$ExpectedAdapter) {
    if (!$Config.tun.enable -or $Config.tun.device -ine $ExpectedAdapter) {
        throw "The active Mihomo controller does not report an enabled TUN named '$ExpectedAdapter'."
    }
}

function Get-PhysicalDhcpServerIps([uint32]$TunIfIndex) {
    $ips = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($cfg in (Get-NetIPConfiguration -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceIndex -ne $TunIfIndex })) {
        if ($cfg.IPv4DefaultGateway -and $cfg.IPv4DefaultGateway.NextHop) {
            $gw = $cfg.IPv4DefaultGateway.NextHop
            if ($gw -ne '0.0.0.0') { [void]$ips.Add($gw) }
        }
    }
    foreach ($nic in (Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = True' -ErrorAction SilentlyContinue)) {
        if ($nic.InterfaceIndex -eq $TunIfIndex) { continue }
        if ($nic.DHCPServer) { [void]$ips.Add($nic.DHCPServer) }
    }
    return @($ips)
}

function Get-DiscoveredProxyExecutables {
    $targets = [System.Collections.Generic.List[string]]::new()
    if ($script:ExplicitClashExe) {
        if (![string]::IsNullOrWhiteSpace($ClashExe)) { $targets.Add($ClashExe) }
    } else {
        $programFilesDir = if (![string]::IsNullOrWhiteSpace($ClashExe)) {
            Split-Path -Path $ClashExe -Parent
        } else {
            Join-Path $env:ProgramFiles 'Clash Verge'
        }
        $serviceDir = Join-Path $env:ProgramData 'clash-verge-service\cores'
        $detectedAppDir = Get-ClashAppDataDir
        $candidateList = if ($detectedAppDir -match 'mihomo-party') {
            @(
                (Join-Path $env:LOCALAPPDATA 'Programs\mihomo-party\resources\sidecar\mihomo.exe'),
                (Join-Path $env:LOCALAPPDATA 'Programs\mihomo-party\resources\sidecar\mihomo-alpha.exe'),
                (Join-Path $env:ProgramFiles 'Mihomo Party\resources\sidecar\mihomo.exe')
            )
        } else {
            @(
                $ClashExe,
                (Join-Path $programFilesDir 'verge-mihomo-alpha.exe'),
                (Join-Path $serviceDir 'verge-mihomo.exe'),
                (Join-Path $serviceDir 'verge-mihomo-alpha.exe')
            )
        }
        foreach ($candidate in $candidateList) {
            if (![string]::IsNullOrWhiteSpace($candidate) -and (Test-Path -LiteralPath $candidate)) {
                $targets.Add($candidate)
            }
        }
    }
    if ($script:ExplicitCageExe) {
        if (![string]::IsNullOrWhiteSpace($CageExe)) { $targets.Add($CageExe) }
    } elseif (!$MihomoConfig -and ![string]::IsNullOrWhiteSpace($CageExe) -and (Test-Path -LiteralPath $CageExe)) {
        $targets.Add($CageExe)
    }

    $executables = @($targets | ForEach-Object {
        $item = Get-Item -LiteralPath $_
        if ($item.PSIsContainer -or $item.Name -notmatch '^(?:verge-mihomo(?:-alpha)?|mihomo(?:-windows-[\w.-]+)?|clash-meta)\.exe$') {
            throw "Unexpected proxy executable: $_"
        }
        $item.FullName
    } | Select-Object -Unique)
    if (!$executables) { throw 'At least one proxy executable must be specified.' }
    return $executables
}

function Get-ValidatedTunAdapter {
    $adapter = Get-NetAdapter -Name $TunAlias -ErrorAction Stop
    if ($adapter.Status -ne 'Up' -or $adapter.InterfaceDescription -notmatch '^(Meta|Mihomo|Clash|Wintun)') {
        throw 'Start Clash TUN first and verify the TUN adapter name.'
    }
    if (!(Get-NetRoute -InterfaceIndex $adapter.ifIndex -ErrorAction Stop |
            Where-Object {
                ($_.AddressFamily -eq 'IPv4' -and $_.DestinationPrefix -in @('0.0.0.0/0', '0.0.0.0/1')) -or
                ($_.AddressFamily -eq 'IPv6' -and $_.DestinationPrefix -in @('::/0', '::/1'))
            })) {
        throw 'The selected TUN does not have a default or split default route.'
    }
    return $adapter
}

function Test-TunReady {
    try {
        [void](Get-ValidatedTunAdapter)
        return $true
    } catch {
        return $false
    }
}

function New-KillSwitchOptionsFromSettings([hashtable]$Settings, [uint32]$TunIfIndex) {
    $opts = [KillSwitchOptions]::new()
    $opts.PinUpstreamIps = [bool]$Settings.PinUpstreamIps
    $opts.PacketLayerLock = ([bool]$Settings.PacketLayerLock -and [bool]$Settings.PinUpstreamIps)
    $opts.BlockPhysicalIpv6 = [bool]$Settings.BlockPhysicalIpv6
    $opts.AllowLan = [bool]$Settings.AllowLan
    $opts.BlockLanDns53 = [bool]$Settings.BlockLanDns53

    $upstreamSummary = 'Unpinned (all proxy core destinations allowed)'
    $upstreamFingerprint = ''
    if ($opts.PinUpstreamIps) {
        $requiredTun = $TunAlias
        $res = Get-UpstreamResolution $Settings.ExtraAllowedIps $opts.BlockPhysicalIpv6 $requiredTun
        if (!$res.Success) {
            throw "Cannot pin upstream node IPs: $($res.Error)"
        }
        $opts.UpstreamIps = [string[]]$res.Ips
        $upstreamSummary = $res.MaskedSummary
        $upstreamFingerprint = $res.IpFingerprint
    } elseif ($MihomoConfig) {
        $client = Get-MihomoClientContext
        $running = (Invoke-LocalMihomoGet $client '/configs') | ConvertFrom-Json
        Assert-MihomoTun $running $TunAlias
        if ($running.mode -eq 'direct') { throw 'Mihomo is currently in DIRECT mode.' }
    }
    $opts.DhcpServerIps = [string[]](Get-PhysicalDhcpServerIps $TunIfIndex)

    return [pscustomobject]@{
        Options             = $opts
        UpstreamSummary     = $upstreamSummary
        UpstreamFingerprint = $upstreamFingerprint
    }
}

function Get-SublayerAuditSummary([switch]$Chinese) {
    try {
        $items = @([ClashKillSwitch]::AuditHighWeightSublayers([ClashKillSwitch]::SwitchSublayerWeight))
        $conflicts = @($items | Where-Object { !$_.IsKnownGuard -and $_.HardPermitCount -gt 0 })
        $knownGuards = @($items | Where-Object { $_.IsKnownGuard })
        [pscustomobject]@{
            Ok             = ($conflicts.Count -eq 0)
            HighCount      = $items.Count
            ConflictCount  = $conflicts.Count
            KnownGuardSeen = ($knownGuards.Count -gt 0)
            Summary        = if ($conflicts.Count -eq 0) {
                if ($Chinese) {
                    if ($knownGuards.Count -gt 0) { '通过（存在更高优先级的已知防护，无冲突的强制放行规则）' }
                    else { '通过（无更高优先级的强制放行规则）' }
                } elseif ($knownGuards.Count -gt 0) { 'Clean (Claude Guard 0xF100 above; 0 conflicting hard permits)' }
                else { 'Clean (0 higher hard permits)' }
            } else {
                $names = ($conflicts | ForEach-Object { "$($_.Name)(0x$($_.Weight.ToString('X4')))" }) -join ', '
                if ($Chinese) { "警告：发现 $($conflicts.Count) 个优先级更高且含强制放行规则的子层：$names" }
                else { "Warning: $($conflicts.Count) higher hard-permit sublayer(s): $names" }
            }
        }
    } catch {
        [pscustomobject]@{ Ok = $false; HighCount = 0; ConflictCount = 0; KnownGuardSeen = $false; Summary = if ($Chinese) { "巡检失败：$($_.Exception.Message)" } else { "Audit failed: $($_.Exception.Message)" } }
    }
}

function Start-Protection([bool]$Validation, [hashtable]$Settings = $null, [int]$PreferredSlot = -1) {
    if ($null -eq $Settings) { $Settings = Resolve-EffectiveSettings }
    $adapter = Get-ValidatedTunAdapter
    $executables = Get-DiscoveredProxyExecutables
    $built = New-KillSwitchOptionsFromSettings $Settings ([uint32]$adapter.ifIndex)
    $session = [ClashKillSwitch]::Start(
        [uint32]$adapter.ifIndex,
        [string[]]$executables,
        (Join-Path $env:SystemRoot 'System32\svchost.exe'),
        $Validation,
        $built.Options,
        $PreferredSlot
    )
    return [pscustomobject]@{
        Session             = $session
        UpstreamSummary     = $built.UpstreamSummary
        UpstreamFingerprint = $built.UpstreamFingerprint
        Effective           = $Settings
        TunIfIndex          = [uint32]$adapter.ifIndex
    }
}

function Invoke-ProtectionProbe([hashtable]$Settings = $null, [switch]$Chinese) {
    $lock = Enter-NamedMutex 'Global\ClashManualKillSwitch' 'The kill switch is already running.'
    try {
        $trace = 'https://www.cloudflare.com/cdn-cgi/trace'
        function Test-TunHttps {
            & curl.exe -q -4 --noproxy '*' --connect-timeout 2 --max-time 3 --silent --fail $trace | Out-Null
            return $LASTEXITCODE
        }
        $baseline = Test-TunHttps
        if ($baseline -ne 0) {
            if ($Chinese) { throw "基线连接测试失败（退出码 $baseline），保护未开启。" }
            throw "Baseline failed ($baseline). Protection was not activated."
        }
        $started = Start-Protection $false $Settings -1
        try {
            $enabled = Test-TunHttps
        } finally { $started.Session.Dispose() }
        $restored = Test-TunHttps
        if ($Chinese) { "退出码：基线 $baseline，开启保护 $enabled，恢复后 $restored" }
        else { "Baseline=$baseline Enabled=$enabled Restored=$restored | $($started.UpstreamSummary)" }
    } finally {
        Exit-NamedMutex $lock
    }
}

if ($Validate) {
    $effective = Resolve-EffectiveSettings
    $started = Start-Protection $true $effective -1
    $started.Session.Dispose()
    $audit = Get-SublayerAuditSummary
    Write-Host "VALIDATED: Windows accepted all configured WFP layers and rolled back. Upstream: $($started.UpstreamSummary). Audit: $($audit.Summary)"
    return
}

if ($Tray) {
    $trayMutex = Enter-NamedMutex 'Global\ClashManualKillSwitchTray' 'The kill switch tray is already running.'
    try {
        . (Join-Path $PSScriptRoot 'Tray.ps1') -AutoEnable:$AutoEnable
    } finally {
        Exit-NamedMutex $trayMutex
    }
    return
}

if ($Probe) {
    Invoke-ProtectionProbe (Resolve-EffectiveSettings)
    return
}

$activeMutex = Enter-NamedMutex 'Global\ClashManualKillSwitch' 'The kill switch is already running.'
try {
    $effective = Resolve-EffectiveSettings
    $started = Start-Protection $false $effective -1
    $audit = Get-SublayerAuditSummary
    try {
        Write-Host "ACTIVE: TUN $TunAlias (if=$($started.TunIfIndex)) | $($started.UpstreamSummary)"
        Write-Host "Audit: $($audit.Summary)"
        Write-Host 'Keep this window open. Press Enter or close the window to disable.'
        [void](Read-Host)
    } finally {
        $started.Session.Dispose()
        Write-Host 'OFF: The temporary WFP session has ended.'
    }
} finally {
    Exit-NamedMutex $activeMutex
}
