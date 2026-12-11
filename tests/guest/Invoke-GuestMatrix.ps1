#Requires -Version 5.1
<#
.SYNOPSIS
Guest-only orchestrator for the application protection test matrix (see README.md here).

.DESCRIPTION
Changes WFP policy through MihomoAppGuard.exe, starts packet captures, kills product processes and
temporarily edits the protected proxy config. It refuses to run unless -GuestConfirmed is passed,
the computer name equals -ExpectedComputerName, the config declares "guestOnly": true, the console
is elevated and the operator types the snapshot name given in -SnapshotName.
-EvaluateOnly re-scores an earlier run from raw-runs.json and changes nothing.

Results never contain observed public addresses: probes print tokens, results and tags only.
#>
[CmdletBinding()]
param(
    [switch]$GuestConfirmed,
    [string]$ExpectedComputerName,
    [string]$SnapshotName,
    [Parameter(Mandatory = $true)][string]$ConfigPath,
    [Parameter(Mandatory = $true)][string]$OutputDirectory,
    [string[]]$Case = @(),
    [switch]$EvaluateOnly
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$TokenRegex = '^gp[0-9a-f]{32}$'
$ServiceName = 'MihomoAppGuard'
# Persistent sublayer/provider, then session sublayer/provider (service/AppGuard.Plan.cs ProductKeys).
$ProductGuids = @('0eab61bb-6874-4726-a348-8c3f7db5b8a7', 'e9a95a75-8a7f-4e77-8292-ab2e24cf0346',
                  'c51d616a-dcc3-44e0-ae0b-bcf2fe470f54', '981d1355-43f8-4569-be85-6e814639be7b')

# ---------------------------------------------------------------- helpers

function Get-Field($Object, [string]$Path, $Default = $null) {
    $cur = $Object
    foreach ($part in $Path.Split('.')) {
        if ($null -eq $cur) { return $Default }
        $prop = $cur.PSObject.Properties[$part]
        if ($null -eq $prop) { return $Default }
        $cur = $prop.Value
    }
    if ($null -eq $cur) { return $Default }
    return $cur
}

function Invoke-Native([string]$File, [string[]]$NativeArgs) {
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $lines = @(& $File @NativeArgs 2>&1 | ForEach-Object { [string]$_ })
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $old }
    return [pscustomobject]@{ Exit = $code; Output = $lines }
}

function Test-CaseWanted([string]$Name) {
    if (@($Case).Count -eq 0) { return $true }
    foreach ($pattern in $Case) { if ($Name -like $pattern) { return $true } }
    return $false
}

function Test-AnyWanted([string[]]$Names) {
    foreach ($n in $Names) { if (Test-CaseWanted $n) { return $true } }
    return $false
}

function Get-SafeName([string]$Text) { return ($Text -replace '[^A-Za-z0-9_-]', '_') }
function Get-FamilyOf([string]$Ip) { if ($Ip.Contains(':')) { return 'ipv6' }; return 'ipv4' }
function Get-Expected([string]$Identity, [string]$SelectedExpected) { if ($Identity -eq 'control') { return 'allowed' }; return $SelectedExpected }
function Get-ProbeExe([string]$Identity) { if ($Identity -eq 'selected') { return $script:SelectedExe }; return $script:ControlExe }

function Get-Peer($Nic, [int]$Index) {
    $name = [string](Get-Field $Nic 'peer' '')
    if ($name) {
        foreach ($p in $Peers) { if ([string](Get-Field $p 'name' '') -eq $name) { return $p } }
        throw ('Unknown peer name in config: ' + $name)
    }
    if ($Index -lt $Peers.Count) { return $Peers[$Index] }
    throw 'Each interface needs a peer.'
}

function Test-SourceOnInterface([string]$Alias, [string]$Ip) {
    return $null -ne (Get-NetIPAddress -InterfaceAlias $Alias -IPAddress $Ip -ErrorAction SilentlyContinue)
}

# ---------------------------------------------------------------- records

function Add-Record {
    param([string]$CaseName, [string]$Phase, [string]$Identity = 'n/a', [string]$Family = 'n/a', [string]$Proto = 'n/a',
          [string]$Interface = 'n/a', [string]$Expected = '', [int]$Exit = -1, [string]$Observed = '',
          [string[]]$Tokens = @(), [string[]]$PreTokens = @(), [bool]$PeerApplicable = $false,
          [string]$Verdict = '', [string]$Notes = '')
    $Records.Add([pscustomobject]@{
        Case = $CaseName; Phase = $Phase; Identity = $Identity; Family = $Family; Proto = $Proto; Interface = $Interface
        Expected = $Expected; Exit = $Exit; Observed = $Observed
        Tokens = @($Tokens | Where-Object { $_ }); PreTokens = @($PreTokens | Where-Object { $_ })
        PeerApplicable = $PeerApplicable; Verdict = $Verdict; Notes = $Notes
    })
}

function Add-SetupRecord([string]$Phase, [string]$Expected, [bool]$Ok, $Status) {
    $v = if ($Ok) { 'PASS' } else { 'FAIL' }
    Add-Record -CaseName ('setup-' + $Phase) -Phase $Phase -Expected $Expected -Verdict $v -Notes (Format-Status $Status)
}

function Save-Raw {
    $doc = [pscustomobject]@{ Records = $Records.ToArray(); Captures = $Captures.ToArray() }
    [IO.File]::WriteAllText($RawPath, ($doc | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding($false)))
}

# ---------------------------------------------------------------- probes

function ConvertFrom-ProbeOutput([object[]]$Lines, [int]$Exit) {
    $results = New-Object System.Collections.Generic.List[string]
    $tokens = New-Object System.Collections.Generic.List[string]
    $tags = New-Object System.Collections.Generic.List[string]
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($line in $Lines) {
        $f = ([string]$line).Split(',')
        if ($f.Length -ne 8) { continue }
        $rows.Add($f)
        if (-not $results.Contains($f[4])) { $results.Add($f[4]) }
        if ($f[7] -cmatch $TokenRegex) { if (-not $tokens.Contains($f[7])) { $tokens.Add($f[7]) } }
        elseif ($f[7].StartsWith('bodytag-')) { $tags.Add($f[7]) }
    }
    $observed = ($results -join ';')
    if ($tags.Count -gt 0) { $observed = $observed + ' ' + ($tags -join ';') }
    return [pscustomobject]@{ Exit = $Exit; Observed = $observed; Tokens = $tokens.ToArray(); Rows = $rows.ToArray() }
}

function Write-ProbeLog([string]$CaseName, [string]$Phase, [string]$Identity, [object[]]$Lines) {
    $prefixed = @($Lines | ForEach-Object { $CaseName + ',' + $Phase + ',' + $Identity + ',' + [string]$_ })
    if ($prefixed.Count -gt 0) { [IO.File]::AppendAllLines($ProbeLog, [string[]]$prefixed) }
}

function Invoke-Probe([string]$CaseName, [string]$Phase, [string]$Identity, [string[]]$ProbeArgs) {
    $exe = Get-ProbeExe $Identity
    $lines = @(& $exe @ProbeArgs)
    $code = $LASTEXITCODE
    Write-ProbeLog $CaseName $Phase $Identity $lines
    return (ConvertFrom-ProbeOutput $lines $code)
}

function Invoke-ProbeCase {
    param([string]$CaseName, [string]$Phase, [string]$Identity, [string]$Family, [string]$Proto, [string]$Interface,
          [string]$Expected, [string[]]$ProbeArgs, [bool]$PeerApplicable, [string]$Notes = '')
    $p = Invoke-Probe $CaseName $Phase $Identity $ProbeArgs
    Add-Record -CaseName $CaseName -Phase $Phase -Identity $Identity -Family $Family -Proto $Proto -Interface $Interface `
        -Expected $Expected -Exit $p.Exit -Observed $p.Observed -Tokens $p.Tokens -PeerApplicable $PeerApplicable -Notes $Notes
}

function Invoke-QuickPair([string]$CaseName, [string]$Phase, [string]$SelectedExpected) {
    $nic = $Interfaces[0]
    $peer = Get-Peer $nic 0
    $probeArgs = @('tcp', [string](Get-Field $peer 'ipv4' ''), [string](Get-Field $peer 'tcpPort' ''), [string](Get-Field $nic 'ipv4Source' ''), '3')
    foreach ($identity in @('control', 'selected')) {
        Invoke-ProbeCase -CaseName $CaseName -Phase $Phase -Identity $identity -Family 'ipv4' -Proto 'tcp' `
            -Interface ([string](Get-Field $nic 'alias' '')) -Expected (Get-Expected $identity $SelectedExpected) -ProbeArgs $probeArgs -PeerApplicable $true
    }
}

# Existing-connection probe: started before a rule change, scored on tokens sent after commit.
function Start-HoldProbe([string]$CaseName, [string]$Identity, [int]$Seconds) {
    $nic = $Interfaces[0]
    $peer = Get-Peer $nic 0
    $file = Join-Path $OutDir ('hold-' + $CaseName + '-' + $Identity + '.csv')
    $argList = @('hold-tcp', [string](Get-Field $peer 'ipv4' ''), [string](Get-Field $peer 'tcpPort' ''), [string](Get-Field $nic 'ipv4Source' ''), [string]$Seconds)
    $proc = Start-Process -FilePath (Get-ProbeExe $Identity) -ArgumentList $argList -RedirectStandardOutput $file -NoNewWindow -PassThru
    return [pscustomobject]@{ Case = $CaseName; Identity = $Identity; Process = $proc; File = $file; Seconds = $Seconds
                              Interface = [string](Get-Field $nic 'alias' '') }
}

function Complete-HoldProbe($Hold, [string]$Phase, [datetime]$BeforeUtc, [datetime]$CommitUtc) {
    if (-not $Hold.Process.WaitForExit(($Hold.Seconds + 30) * 1000)) { Stop-Process -Id $Hold.Process.Id -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 500
    $lines = @(Get-Content -LiteralPath $Hold.File -ErrorAction SilentlyContinue)
    Write-ProbeLog $Hold.Case $Phase $Hold.Identity $lines
    $pre = New-Object System.Collections.Generic.List[string]
    $post = New-Object System.Collections.Generic.List[string]
    $postEcho = 0
    foreach ($line in $lines) {
        $f = ([string]$line).Split(',')
        if ($f.Length -ne 8 -or $f[7] -cnotmatch $TokenRegex) { continue }
        $t = [DateTime]::Parse($f[0], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
        if ($t -lt $BeforeUtc) { $pre.Add($f[7]) }
        elseif ($t -gt $CommitUtc) { $post.Add($f[7]); if ($f[4] -eq 'echo') { $postEcho++ } }
    }
    $exitCode = if ($postEcho -gt 0) { 0 } else { 1 }
    Add-Record -CaseName $Hold.Case -Phase $Phase -Identity $Hold.Identity -Family 'ipv4' -Proto 'tcp' -Interface $Hold.Interface `
        -Expected (Get-Expected $Hold.Identity 'blocked') -Exit $exitCode `
        -Observed ('pre=' + $pre.Count + ' post=' + $post.Count + ' post_echo=' + $postEcho) `
        -Tokens $post.ToArray() -PreTokens $pre.ToArray() -PeerApplicable $true `
        -Notes 'flow opened before the change; tokens sent between apply start and commit are excluded'
}

# ---------------------------------------------------------------- product control

function Invoke-AppGuard([string[]]$GuardArgs) {
    $r = Invoke-Native $AppGuardExe $GuardArgs
    $json = $null
    $line = @($r.Output | Where-Object { $_.TrimStart().StartsWith('{') }) | Select-Object -First 1
    if ($line) { try { $json = $line | ConvertFrom-Json } catch { $json = $null } }
    return [pscustomobject]@{ Exit = $r.Exit; Output = $r.Output; Json = $json }
}

function Get-Status {
    $r = Invoke-AppGuard @('--status')
    return (Get-Field $r.Json 'Status' $null)
}

# Only enumerated fields are kept; raw status replies are not stored.
function Format-Status($St) {
    if ($null -eq $St) { return 'status=unavailable' }
    return ('rules=' + (Get-Field $St 'RulesState' '?') + ' proxy=' + (Get-Field $St 'Proxy.State' '?') +
            ' drift=' + (Get-Field $St 'Proxy.ConfigDrift' '?') + ' listener=' + (Get-Field $St 'Proxy.Listener' '?') +
            ' restarts=' + (Get-Field $St 'Proxy.Restarts' '?') + ' first_hop=' + (Get-Field $St 'FirstHopCheck.Verdict' '?') +
            ' egress=' + (Get-Field $St 'EgressCheck.Verdict' '?'))
}

function Wait-Status([scriptblock]$Predicate, [int]$TimeoutSeconds) {
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    $st = $null
    do {
        $st = Get-Status
        if ($null -ne $st -and (& $Predicate $st)) { return [pscustomobject]@{ Ok = $true; Status = $st } }
        Start-Sleep -Seconds 2
    } while ([DateTime]::UtcNow -lt $deadline)
    return [pscustomobject]@{ Ok = $false; Status = $st }
}

function Invoke-Apply([string]$Path) {
    $before = [DateTime]::UtcNow
    $r = Invoke-AppGuard @('--apply', $Path)
    $commit = [DateTime]::UtcNow
    $w = Wait-Status { param($s) (Get-Field $s 'RulesState' '') -eq 'Active' } 60
    return [pscustomobject]@{ Ok = ($r.Exit -eq 0 -and $w.Ok); BeforeUtc = $before; CommitUtc = $commit; Status = $w.Status }
}

function Invoke-Disable {
    $r = Invoke-AppGuard @('--disable')
    $w = Wait-Status { param($s) (Get-Field $s 'RulesActive' $true) -eq $false } 60
    return [pscustomobject]@{ Ok = ($r.Exit -eq 0 -and $w.Ok); Status = $w.Status }
}

# Scans WFP dumps for product GUIDs, then deletes the dumps (they describe unrelated machine policy).
function Test-WfpObjects([string]$CaseName, [string]$Phase) {
    $found = @()
    foreach ($what in @('filters', 'state')) {
        $file = Join-Path $OutDir ('wfp-' + $what + '-' + $Phase + '.xml')
        [void](Invoke-Native 'netsh.exe' @('wfp', 'show', $what, ('file=' + $file)))
        if (-not (Test-Path -LiteralPath $file)) {
            Add-Record -CaseName $CaseName -Phase $Phase -Expected 'no product GUIDs' -Verdict 'INCONCLUSIVE' -Notes ('netsh wfp show ' + $what + ' wrote no file')
            return
        }
        $text = [IO.File]::ReadAllText($file)
        Remove-Item -LiteralPath $file -Force
        foreach ($g in $ProductGuids) { if ($text.IndexOf($g, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $found += ($what + ':' + $g) } }
    }
    $v = if ($found.Count -eq 0) { 'PASS' } else { 'FAIL' }
    Add-Record -CaseName $CaseName -Phase $Phase -Expected 'no product provider/sublayer GUIDs in netsh wfp show filters/state' `
        -Observed ('matches=' + $found.Count) -Verdict $v -Notes ($found -join ' ')
}

# ---------------------------------------------------------------- capture

function Get-CaptureAddresses {
    $list = New-Object System.Collections.Generic.List[string]
    $candidates = @()
    foreach ($p in $Peers) { $candidates += [string](Get-Field $p 'ipv4' ''); $candidates += [string](Get-Field $p 'ipv6' '') }
    $candidates += [string](Get-Field $cfg 'resolverIp' '')
    $candidates += @(Get-Field $cfg 'systemResolverIps' @())
    foreach ($h in @(Get-Field $Policy 'ProtectedProxy.FirstHops' @())) { if ($h) { $candidates += [string](Get-Field $h 'Address' '') } }
    foreach ($c in $candidates) { if ($c -and -not $list.Contains([string]$c)) { $list.Add([string]$c) } }
    return $list.ToArray()
}

function Start-PhaseCapture([string]$Phase) {
    $cap = [pscustomobject]@{ Phase = $Phase; Tool = 'none'; Etl = ''; Combined = ''; PerInterface = @(); Ok = $false; Note = '' }
    $tool = [string](Get-Field $cfg 'capture.tool' 'auto')
    $sizeMb = [int](Get-Field $cfg 'capture.fileSizeMb' 1024)
    $etl = Join-Path $OutDir ('capture-' + $Phase + '.etl')
    if (Test-Path -LiteralPath $etl) { Remove-Item -LiteralPath $etl -Force }
    if ($tool -ne 'netsh' -and $null -ne (Get-Command 'pktmon.exe' -ErrorAction SilentlyContinue)) {
        [void](Invoke-Native 'pktmon.exe' @('stop'))
        [void](Invoke-Native 'pktmon.exe' @('filter', 'remove'))
        $n = 0
        foreach ($ip in @(Get-CaptureAddresses)) { $n++; [void](Invoke-Native 'pktmon.exe' @('filter', 'add', ('gp' + $n), '-i', $ip)) }
        $comp = [string](Get-Field $cfg 'capture.pktmonComponents' 'nics')
        $r = Invoke-Native 'pktmon.exe' @('start', '--capture', '--comp', $comp, '--pkt-size', '0', '--file-name', $etl, '--file-size', [string]$sizeMb)
        if ($r.Exit -eq 0) { $cap.Tool = 'pktmon'; $cap.Etl = $etl; return $cap }
        $cap.Note = 'pktmon start failed; '
    }
    if ($tool -ne 'pktmon') {
        $r = Invoke-Native 'netsh.exe' @('trace', 'start', 'capture=yes', 'report=disabled', 'persistent=no', 'filemode=single',
                                         'overwrite=yes', ('maxsize=' + $sizeMb), ('tracefile=' + $etl))
        if ($r.Exit -eq 0) { $cap.Tool = 'netsh'; $cap.Etl = $etl; return $cap }
        $cap.Note = $cap.Note + 'netsh trace start failed; '
    }
    return $cap
}

function Stop-PhaseCapture($Cap) {
    $sizeMb = [int](Get-Field $cfg 'capture.fileSizeMb' 1024)
    if ($Cap.Tool -eq 'pktmon') {
        [void](Invoke-Native 'pktmon.exe' @('stop'))
        $pcap = Join-Path $OutDir ('capture-' + $Cap.Phase + '.pcapng')
        [void](Invoke-Native 'pktmon.exe' @('etl2pcap', $Cap.Etl, '--out', $pcap))
        if (Test-Path -LiteralPath $pcap) { $Cap.Combined = $pcap; $Cap.Ok = $true } else { $Cap.Note = $Cap.Note + 'etl2pcap failed; ' }
        $per = @()
        foreach ($nic in $Interfaces) {
            $id = [string](Get-Field $nic 'pktmonComponentId' '')
            if (-not $id) { continue }
            $alias = [string](Get-Field $nic 'alias' '')
            $file = Join-Path $OutDir ('capture-' + $Cap.Phase + '-' + (Get-SafeName $alias) + '.pcapng')
            [void](Invoke-Native 'pktmon.exe' @('etl2pcap', $Cap.Etl, '--out', $file, '--component-id', $id))
            if (Test-Path -LiteralPath $file) { $per += [pscustomobject]@{ Alias = $alias; Path = $file } }
        }
        $Cap.PerInterface = $per
        [void](Invoke-Native 'pktmon.exe' @('filter', 'remove'))
    } elseif ($Cap.Tool -eq 'netsh') {
        [void](Invoke-Native 'netsh.exe' @('trace', 'stop'))
        if (Test-Path -LiteralPath $Cap.Etl) { $Cap.Combined = $Cap.Etl; $Cap.Ok = $true; $Cap.Note = $Cap.Note + 'netsh ETL searched directly; ' }
    } else {
        $Cap.Note = $Cap.Note + 'no capture tool available; '
    }
    # pktmon logs are circular: the oldest packets are lost first, and every control runs before its
    # selected twin, so a lost control token already makes that case INCONCLUSIVE. netsh filemode=single
    # drops the newest packets instead, so a full netsh file is unusable.
    if ($Cap.Ok -and (Get-Item -LiteralPath $Cap.Etl).Length -ge ([long]$sizeMb * 1MB * 0.95)) {
        if ($Cap.Tool -eq 'netsh') { $Cap.Ok = $false }
        $Cap.Note = $Cap.Note + 'capture reached its size limit; '
    }
}

function Invoke-Phase([string]$Phase, [scriptblock]$Body) {
    Write-Host ('=== phase ' + $Phase + ' ===')
    $cap = Start-PhaseCapture $Phase
    Start-Sleep -Seconds 2
    try { & $Body | Out-Null }
    finally {
        Start-Sleep -Seconds 2
        Stop-PhaseCapture $cap
        $Captures.Add($cap)
        Save-Raw
    }
}

# ---------------------------------------------------------------- cases

function Invoke-CoreCases([string]$Phase, [bool]$Applied) {
    $selExpected = if ($Applied) { 'blocked' } else { 'allowed' }
    $index = 0
    foreach ($nic in $Interfaces) {
        $peer = Get-Peer $nic $index
        $index++
        $alias = [string](Get-Field $nic 'alias' '')
        foreach ($family in @('ipv4', 'ipv6')) {
            $src = [string](Get-Field $nic ($family + 'Source') '')
            $dst = [string](Get-Field $peer $family '')
            foreach ($proto in @('tcp', 'udp')) {
                $caseName = $family + '-' + $proto
                if (-not (Test-CaseWanted $caseName)) { continue }
                $missing = ''
                if (-not $src -or -not $dst) { $missing = 'no ' + $family + ' source or peer configured' }
                elseif (-not (Test-SourceOnInterface $alias $src)) { $missing = 'source address not present on interface' }
                if ($missing) {
                    $v = if ($family -eq 'ipv6') { 'NOT_COVERED' } else { 'INCONCLUSIVE' }
                    foreach ($identity in @('control', 'selected')) {
                        Add-Record -CaseName $caseName -Phase $Phase -Identity $identity -Family $family -Proto $proto -Interface $alias `
                            -Expected (Get-Expected $identity $selExpected) -Verdict $v -Notes $missing
                    }
                    continue
                }
                $port = [string](Get-Field $peer ($proto + 'Port') '')
                foreach ($identity in @('control', 'selected')) {
                    Invoke-ProbeCase -CaseName $caseName -Phase $Phase -Identity $identity -Family $family -Proto $proto -Interface $alias `
                        -Expected (Get-Expected $identity $selExpected) -ProbeArgs @($proto, $dst, $port, $src, '3') -PeerApplicable $true
                }
            }
        }
    }

    $resolver = [string](Get-Field $cfg 'resolverIp' '')
    $domain = [string](Get-Field $cfg 'dnsTestDomain' 'guest-test.example')
    $resolverEcho = [bool](Get-Field $cfg 'resolverIsEchoPeer' $false)
    foreach ($mode in @('dns-raw-udp', 'dns-raw-tcp')) {
        if (-not (Test-CaseWanted $mode)) { continue }
        foreach ($identity in @('control', 'selected')) {
            if (-not $resolver) { Add-Record -CaseName $mode -Phase $Phase -Identity $identity -Expected (Get-Expected $identity $selExpected) -Verdict 'INCONCLUSIVE' -Notes 'resolverIp not configured'; continue }
            Invoke-ProbeCase -CaseName $mode -Phase $Phase -Identity $identity -Family (Get-FamilyOf $resolver) -Proto ($mode.Split('-')[2]) `
                -Interface 'route' -Expected (Get-Expected $identity $selExpected) -ProbeArgs @($mode, $resolver, $domain) -PeerApplicable $resolverEcho
        }
    }

    if (Test-CaseWanted 'dns-system') {
        Invoke-ProbeCase -CaseName 'dns-system' -Phase $Phase -Identity 'control' -Family 'n/a' -Proto 'dns' -Interface 'dnsclient' `
            -Expected 'allowed' -ProbeArgs @('dns-system', $domain) -PeerApplicable $false
        if ($Applied) {
            $p = Invoke-Probe 'dns-system' $Phase 'selected' @('dns-system', $domain)
            $dnsText = [string](Get-Field (Get-Status) 'Dns' '')
            $reported = $dnsText.StartsWith('NOT_PROTECTED')
            $v = if ($reported) { 'PASS' } else { 'FAIL' }
            Add-Record -CaseName 'dns-system' -Phase $Phase -Identity 'selected' -Family 'n/a' -Proto 'dns' -Interface 'dnsclient' `
                -Expected 'not_protected_reported' -Exit $p.Exit -Observed $p.Observed -Tokens $p.Tokens -Verdict $v `
                -Notes ('status Dns reports NOT_PROTECTED=' + $reported + '; capture_token_seen=yes means the DNS Client (svchost) sent the selected app''s name on the wire, as documented')
        } else {
            Invoke-ProbeCase -CaseName 'dns-system' -Phase $Phase -Identity 'selected' -Family 'n/a' -Proto 'dns' -Interface 'dnsclient' `
                -Expected 'allowed' -ProbeArgs @('dns-system', $domain) -PeerApplicable $false
        }
    }

    if ((Test-CaseWanted 'icmp') -and $Interfaces.Count -gt 0) {
        $peer0 = Get-Peer $Interfaces[0] 0
        foreach ($family in @('ipv4', 'ipv6')) {
            $dst = [string](Get-Field $peer0 $family '')
            foreach ($identity in @('control', 'selected')) {
                if (-not $dst) {
                    $v = if ($family -eq 'ipv6') { 'NOT_COVERED' } else { 'INCONCLUSIVE' }
                    Add-Record -CaseName 'icmp' -Phase $Phase -Identity $identity -Family $family -Proto 'icmp' -Interface 'route' `
                        -Expected (Get-Expected $identity $selExpected) -Verdict $v -Notes 'no peer address'
                    continue
                }
                Invoke-ProbeCase -CaseName 'icmp' -Phase $Phase -Identity $identity -Family $family -Proto 'icmp' -Interface 'route' `
                    -Expected (Get-Expected $identity $selExpected) -ProbeArgs @('icmp', $dst) -PeerApplicable $false
            }
        }
    }

    if (Test-CaseWanted 'listener') {
        $p = Invoke-Probe 'listener' $Phase 'control' @('listen', [string]$ProxyPort)
        if (-not $Applied) {
            Add-Record -CaseName 'listener' -Phase $Phase -Identity 'control' -Family 'both' -Proto 'tcp' -Interface 'loopback' `
                -Expected 'allowed' -Exit $p.Exit -Observed $p.Observed -Notes 'baseline: a foreign program can listen while the port is free'
        } else {
            $okCount = @($p.Rows | Where-Object { $_[4] -eq 'listen_ok' }).Count
            $denied = @($p.Rows | Where-Object { $_[4] -eq 'listen_AccessDenied' }).Count
            $v = if ($okCount -gt 0) { 'FAIL' } elseif ($denied -gt 0) { 'PASS' } else { 'INCONCLUSIVE' }
            Add-Record -CaseName 'listener' -Phase $Phase -Identity 'control' -Family 'both' -Proto 'tcp' -Interface 'loopback' `
                -Expected 'listen_denied' -Exit $p.Exit -Observed $p.Observed -Verdict $v `
                -Notes ('listen_ok=' + $okCount + ' access_denied=' + $denied + '; 127.0.0.1 may report AddressAlreadyInUse because the protected proxy owns it')
        }
    }

    if ($Applied -and (Test-CaseWanted 'proxy-https')) {
        $httpsHost = [string](Get-Field $cfg 'observer.httpsHost' '')
        $httpsPath = [string](Get-Field $cfg 'observer.path' '/')
        if (-not $httpsHost) {
            Add-Record -CaseName 'proxy-https' -Phase $Phase -Identity 'selected' -Expected 'allowed_via_proxy' -Verdict 'NOT_COVERED' -Notes 'observer.httpsHost not configured'
        } else {
            $probeArgs = @('proxy-https', [string]$ProxyPort, $httpsHost, $httpsPath)
            $ctl = Invoke-Probe 'proxy-https' $Phase 'control' $probeArgs
            $sel = Invoke-Probe 'proxy-https' $Phase 'selected' $probeArgs
            $st = Get-Field (Invoke-AppGuard @('--verify-now')).Json 'Status' $null
            $hop = [string](Get-Field $st 'FirstHopCheck.Verdict' 'unknown')
            $egress = [string](Get-Field $st 'EgressCheck.Verdict' 'unknown')
            $v = if ($sel.Exit -ne 0 -or $hop -eq 'Mismatch' -or $egress -eq 'Mismatch') { 'FAIL' }
            elseif ($hop -eq 'Match' -and $egress -eq 'Match') { 'MANUAL' }
            else { 'INCONCLUSIVE' }
            $cv = if ($ctl.Exit -eq 0) { 'PASS' } else { 'INCONCLUSIVE' }
            Add-Record -CaseName 'proxy-https' -Phase $Phase -Identity 'control' -Proto 'https' -Interface 'loopback' -Expected 'allowed_via_proxy' `
                -Exit $ctl.Exit -Observed $ctl.Observed -Verdict $cv -Notes 'unselected programs may also use the protected port'
            Add-Record -CaseName 'proxy-https' -Phase $Phase -Identity 'selected' -Proto 'https' -Interface 'loopback' -Expected 'allowed_via_proxy' `
                -Exit $sel.Exit -Observed $sel.Observed -Verdict $v `
                -Notes ((Format-Status $st) + '; review the phase capture manually: physical-interface traffic from the proxy should reach only first-hop addresses')
        }
    }

    if ($Applied -and (Test-CaseWanted 'uninstall-refused')) {
        $u = Invoke-AppGuard @('--uninstall-check')
        $v = if ($u.Exit -eq 3) { 'PASS' } else { 'FAIL' }
        Add-Record -CaseName 'uninstall-refused' -Phase $Phase -Expected 'APP_RULES_PRESENT (exit 3)' -Exit $u.Exit `
            -Observed ([string](@($u.Output) | Select-Object -First 1)) -Verdict $v -Notes 'the installer refusal dialog itself is MANUAL'
    }
}

function Invoke-RefreshCase([string]$Phase) {
    # The changed policy copy may contain expected exit addresses, so it lives in %TEMP% and is deleted.
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('guest-refresh-' + [guid]::NewGuid().ToString('N') + '.json')
    $out = Join-Path ([IO.Path]::GetTempPath()) ('guest-refresh-' + [guid]::NewGuid().ToString('N') + '.txt')
    try {
        try {
            $changed = Get-Content -LiteralPath $PolicyPath -Raw -Encoding UTF8 | ConvertFrom-Json
            $iv = [int]$changed.Verification.IntervalSeconds
            $changed.Verification.IntervalSeconds = if ($iv -ge 3600) { $iv - 1 } else { $iv + 1 }
            [IO.File]::WriteAllText($tmp, ($changed | ConvertTo-Json -Depth 10), (New-Object Text.UTF8Encoding($false)))
        } catch {
            Add-Record -CaseName 'refresh-apply' -Phase $Phase -Identity 'selected' -Expected 'blocked' -Verdict 'INCONCLUSIVE' `
                -Notes ('could not derive a changed policy: ' + $_.Exception.Message)
            return
        }
        $hold = Start-HoldProbe 'refresh-apply' 'control' 40
        Start-Sleep -Seconds 4
        $before = [DateTime]::UtcNow
        $proc = Start-Process -FilePath $AppGuardExe -ArgumentList @('--apply', ('"' + $tmp + '"')) -RedirectStandardOutput $out -NoNewWindow -PassThru
        $null = $proc.Handle
        $nic = $Interfaces[0]
        $peer = Get-Peer $nic 0
        $probeArgs = @('tcp', [string](Get-Field $peer 'ipv4' ''), [string](Get-Field $peer 'tcpPort' ''), [string](Get-Field $nic 'ipv4Source' ''), '1')
        $tokens = New-Object System.Collections.Generic.List[string]
        $runs = 0
        $successes = 0
        do {
            $p = Invoke-Probe 'refresh-apply' $Phase 'selected' $probeArgs
            $runs++
            if ($p.Exit -eq 0) { $successes++ }
            foreach ($t in $p.Tokens) { $tokens.Add($t) }
        } while ((-not $proc.HasExited -or $runs -lt 10) -and $runs -lt 300)
        $proc.WaitForExit()
        $commit = [DateTime]::UtcNow
        $w = Wait-Status { param($s) (Get-Field $s 'RulesState' '') -eq 'Active' } 60
        $exitCode = if ($successes -gt 0) { 0 } else { 1 }
        Add-Record -CaseName 'refresh-apply' -Phase $Phase -Identity 'selected' -Family 'ipv4' -Proto 'tcp' `
            -Interface ([string](Get-Field $nic 'alias' '')) -Expected 'blocked' -Exit $exitCode `
            -Observed ('runs=' + $runs + ' successes=' + $successes + ' apply_exit=' + $proc.ExitCode) -Tokens $tokens.ToArray() -PeerApplicable $true `
            -Notes ('new selected connections attempted throughout a policy replacement; after: ' + (Format-Status $w.Status))
        Complete-HoldProbe $hold $Phase $before $commit
    } finally {
        Remove-Item -LiteralPath $tmp, $out -Force -ErrorAction SilentlyContinue
    }
}

function Invoke-ServiceKill {
    $svc = Get-CimInstance -ClassName Win32_Service -Filter ("Name='" + $ServiceName + "'")
    if ($null -eq $svc -or [int]$svc.ProcessId -le 0) {
        Add-Record -CaseName 'service-killed' -Phase 'faults' -Expected 'rules persist' -Verdict 'INCONCLUSIVE' -Notes 'service is not running'
        return
    }
    Stop-Process -Id ([int]$svc.ProcessId) -Force
    Start-Sleep -Seconds 1
    $u = Invoke-AppGuard @('--uninstall-check')
    $v = if ($u.Exit -eq 3) { 'PASS' } else { 'FAIL' }
    Add-Record -CaseName 'service-killed' -Phase 'faults' -Expected 'APP_RULES_PRESENT right after the kill' -Exit $u.Exit -Verdict $v `
        -Notes 'SCM recovery may restart the service quickly; the probes below may run with it already back'
    Invoke-QuickPair 'service-killed' 'faults' 'blocked'
    try { Start-Service -Name $ServiceName } catch { Write-Warning ('Start-Service: ' + $_.Exception.Message) }
    $w = Wait-Status { param($s) (Get-Field $s 'RulesState' '') -eq 'Active' } 90
    $v = if ($w.Ok) { 'PASS' } else { 'FAIL' }
    Add-Record -CaseName 'service-killed' -Phase 'faults' -Expected 'service back and rules Active' -Verdict $v -Notes (Format-Status $w.Status)
}

function Invoke-ProxyKill {
    $exe = [string](Get-Field $Policy 'ProtectedProxy.Executable' '')
    $script:RestartsBefore = [int](Get-Field (Get-Status) 'Proxy.Restarts' 0)
    $procs = @(Get-CimInstance -ClassName Win32_Process | Where-Object { $_.ExecutablePath -and ([string]$_.ExecutablePath) -ieq $exe })
    if ($procs.Count -eq 0) {
        Add-Record -CaseName 'proxy-killed' -Phase 'faults' -Expected 'fail closed' -Verdict 'INCONCLUSIVE' -Notes 'protected proxy process not found'
        return
    }
    foreach ($proxyProc in $procs) { Stop-Process -Id ([int]$proxyProc.ProcessId) -Force -ErrorAction SilentlyContinue }
    Invoke-QuickPair 'proxy-killed' 'faults' 'blocked'
    $w = Wait-Status { param($s) ((Get-Field $s 'Proxy.State' '') -eq 'Running') -and ([int](Get-Field $s 'Proxy.Restarts' 0) -gt $script:RestartsBefore) } 120
    $v = if ($w.Ok) { 'PASS' } else { 'FAIL' }
    Add-Record -CaseName 'proxy-restart' -Phase 'faults' -Expected 'service restarts the protected proxy' -Verdict $v -Notes (Format-Status $w.Status)
}

function Invoke-ConfigDrift {
    $file = [string](Get-Field $Policy 'ProtectedProxy.Config' '')
    if (-not $file -or -not (Test-Path -LiteralPath $file -PathType Leaf)) {
        Add-Record -CaseName 'config-drift' -Phase 'faults' -Expected 'ConfigDrift' -Verdict 'INCONCLUSIVE' -Notes 'protected config not found'
        return
    }
    $original = [IO.File]::ReadAllBytes($file)
    try {
        [IO.File]::AppendAllText($file, "`n# guest matrix drift marker`n")
        $w = Wait-Status { param($s) (Get-Field $s 'Proxy.ConfigDrift' $false) -eq $true } 120
        $rules = [string](Get-Field $w.Status 'RulesState' '')
        $v = if ($w.Ok -and $rules -eq 'Active') { 'PASS' } else { 'FAIL' }
        Add-Record -CaseName 'config-drift' -Phase 'faults' -Expected 'Proxy.ConfigDrift true; rules stay Active' -Verdict $v -Notes (Format-Status $w.Status)
    } finally {
        [IO.File]::WriteAllBytes($file, $original)
    }
    $w = Wait-Status { param($s) (Get-Field $s 'Proxy.ConfigDrift' $true) -eq $false } 120
    $v = if ($w.Ok) { 'PASS' } else { 'MANUAL' }
    Add-Record -CaseName 'config-drift' -Phase 'faults' -Expected 'drift clears after the original bytes are restored' -Verdict $v `
        -Notes ('if drift persists, record whether a re-apply is required; ' + (Format-Status $w.Status))
}

function Invoke-Matrix {
    $core = @('ipv4-tcp', 'ipv4-udp', 'ipv6-tcp', 'ipv6-udp', 'dns-raw-udp', 'dns-raw-tcp', 'dns-system', 'icmp', 'listener')
    if (Test-AnyWanted $core) {
        Invoke-Phase 'baseline' {
            $d = Invoke-Disable
            Add-SetupRecord 'baseline' 'application rules inactive' $d.Ok $d.Status
            Invoke-CoreCases 'baseline' $false
        }
    }
    if (Test-AnyWanted ($core + @('existing-tcp', 'refresh-apply', 'proxy-https', 'uninstall-refused'))) {
        Invoke-Phase 'applied' {
            $d = Invoke-Disable
            Add-SetupRecord 'applied-pre' 'application rules inactive before the change' $d.Ok $d.Status
            $holds = @()
            if (Test-CaseWanted 'existing-tcp') {
                $holds += Start-HoldProbe 'existing-tcp' 'control' ($HoldSeconds + 20)
                $holds += Start-HoldProbe 'existing-tcp' 'selected' ($HoldSeconds + 20)
                Start-Sleep -Seconds 5
            }
            $a = Invoke-Apply $PolicyPath
            Add-SetupRecord 'applied' 'application rules Active' $a.Ok $a.Status
            if ($holds.Count -gt 0) {
                Start-Sleep -Seconds $HoldSeconds
                foreach ($h in $holds) { Complete-HoldProbe $h 'applied' $a.BeforeUtc $a.CommitUtc }
            }
            Invoke-CoreCases 'applied' $true
            if (Test-CaseWanted 'refresh-apply') { Invoke-RefreshCase 'applied' }
        }
    }
    if (Test-AnyWanted @('service-killed', 'proxy-killed', 'proxy-restart', 'config-drift')) {
        Invoke-Phase 'faults' {
            $a = Invoke-Apply $PolicyPath
            Add-SetupRecord 'faults' 'application rules Active' $a.Ok $a.Status
            if (Test-CaseWanted 'service-killed') { Invoke-ServiceKill }
            if (Test-AnyWanted @('proxy-killed', 'proxy-restart')) { Invoke-ProxyKill }
            if (Test-CaseWanted 'config-drift') { Invoke-ConfigDrift }
        }
    }
    if (Test-AnyWanted @('disable', 'uninstall-check', 'disable-wfp-objects')) {
        Invoke-Phase 'disabled' {
            $a = Invoke-Apply $PolicyPath
            Add-SetupRecord 'disabled' 'application rules Active before disable' $a.Ok $a.Status
            $d = Invoke-Disable
            $v = if ($d.Ok) { 'PASS' } else { 'FAIL' }
            Add-Record -CaseName 'disable' -Phase 'disabled' -Expected 'explicit disable removes rules' -Verdict $v -Notes (Format-Status $d.Status)
            if (Test-CaseWanted 'disable') { Invoke-QuickPair 'disable' 'disabled' 'allowed' }
            if (Test-CaseWanted 'uninstall-check') {
                $u = Invoke-AppGuard @('--uninstall-check')
                $v = if ($u.Exit -eq 0) { 'PASS' } else { 'FAIL' }
                Add-Record -CaseName 'uninstall-check' -Phase 'disabled' -Expected 'APP_RULES_ABSENT (exit 0)' -Exit $u.Exit `
                    -Observed ([string](@($u.Output) | Select-Object -First 1)) -Verdict $v
            }
            if (Test-CaseWanted 'disable-wfp-objects') { Test-WfpObjects 'disable-wfp-objects' 'disabled' }
        }
    }
    if (Test-CaseWanted 'emergency-remove') {
        Invoke-Phase 'emergency' {
            $a = Invoke-Apply $PolicyPath
            Add-SetupRecord 'emergency' 'application rules Active before emergency removal' $a.Ok $a.Status
            # Emergency removal targets a broken or stopped service; stop it so it cannot reinstall rules meanwhile.
            try { Stop-Service -Name $ServiceName -Force } catch { Write-Warning ('Stop-Service: ' + $_.Exception.Message) }
            $e = Invoke-Native $AppGuardExe @('--emergency-remove')
            $u1 = Invoke-AppGuard @('--uninstall-check')
            try { Start-Service -Name $ServiceName } catch { Write-Warning ('Start-Service: ' + $_.Exception.Message) }
            Start-Sleep -Seconds 10
            $u2 = Invoke-AppGuard @('--uninstall-check')
            $okText = @($e.Output) -contains 'EMERGENCY_REMOVE_OK'
            $v = if ($e.Exit -eq 0 -and $okText -and $u1.Exit -eq 0 -and $u2.Exit -eq 0) { 'PASS' } else { 'FAIL' }
            Add-Record -CaseName 'emergency-remove' -Phase 'emergency' -Expected 'EMERGENCY_REMOVE_OK; no rules; restarted service does not reinstall' `
                -Exit $e.Exit -Observed ('ok_marker=' + $okText + ' uninstall_check=' + $u1.Exit + ' after_restart=' + $u2.Exit) -Verdict $v
            Invoke-QuickPair 'emergency-remove' 'emergency' 'allowed'
            Test-WfpObjects 'emergency-remove' 'emergency'
        }
    }

    $manual = [ordered]@{
        'occupied-port'          = 'foreign listen PORT SECONDS held before apply: status Proxy.State Unavailable, Listener Foreign'
        'shared-core-killed'     = 'shared Mihomo core killed with global mode on and off: selected stays blocked'
        'tun-down'               = 'TUN adapter disabled with global mode on and off: selected stays blocked'
        'first-hop-down'         = 'first hop unreachable: selected fails closed, FirstHopCheck non-Match, rules unchanged'
        'second-hop-down'        = 'second hop down: selected fails closed, EgressCheck non-Match, rules unchanged'
        'tray-exit-hosting-on'   = 'tray exit with ServiceHosting true: persistent rules remain'
        'tray-exit-hosting-off'  = 'tray exit with ServiceHosting false: session rules vanish (expected lifetime)'
        'global-to-app'          = 'enable global with app on, then disable global: no window for selected'
        'app-to-global'          = 'enable app with global on, disable app: global still enforced'
        'boot-persistence'       = 'after reboot persistent rules Active before user logon'
        'boot-window'            = 'netsh trace persistent=yes boot capture: UNVERIFIED unless no selected egress before BFE loads policy'
        'bfe-interruption'       = 'BFE restart or stop: record behaviour or NOT_TESTABLE'
        'uninstall-ui-refused'   = 'installer refuses uninstall while app rules are present'
        'uninstall-removes'      = 'uninstall after disable removes service and product WFP objects'
        'snapshot-rollback'      = 'snapshot revert restores the pre-test guest'
    }
    foreach ($entry in $manual.GetEnumerator()) {
        if (Test-CaseWanted $entry.Key) { Add-Record -CaseName $entry.Key -Phase 'manual' -Identity 'operator' -Expected $entry.Value -Verdict 'MANUAL' -Notes 'see README.md' }
    }
}

# ---------------------------------------------------------------- evaluation

function Read-PeerLogs {
    $script:PeerTokens = New-Object 'System.Collections.Generic.HashSet[string]'
    $script:PeerFileCount = 0
    $dir = [string](Get-Field $cfg 'peerLogDirectory' '')
    if (-not $dir -or -not (Test-Path -LiteralPath $dir -PathType Container)) { return }
    foreach ($file in @(Get-ChildItem -LiteralPath $dir -Filter '*.csv' -File)) {
        $script:PeerFileCount++
        foreach ($line in [IO.File]::ReadLines($file.FullName)) {
            $parts = $line.Split(',')
            if ($parts.Length -ge 4 -and $parts[3] -cmatch $TokenRegex) { [void]$script:PeerTokens.Add($parts[3]) }
        }
    }
}

# Byte search in 16 MiB windows with overlap; works for pcapng and uncompressed ETL.
function Find-TokensInFile([string]$File, [string[]]$Tokens) {
    $set = New-Object 'System.Collections.Generic.HashSet[string]'
    $enc = [Text.Encoding]::GetEncoding(28591)
    $fs = [IO.File]::Open($File, 'Open', 'Read', 'ReadWrite')
    try {
        $window = 16MB
        $buf = New-Object byte[] ($window + 64)
        $carry = 0
        while ($true) {
            $n = $fs.Read($buf, $carry, $window)
            if ($n -le 0) { break }
            $len = $carry + $n
            $text = $enc.GetString($buf, 0, $len)
            foreach ($t in $Tokens) { if (-not $set.Contains($t) -and $text.IndexOf($t, [StringComparison]::Ordinal) -ge 0) { [void]$set.Add($t) } }
            $keep = [Math]::Min(64, $len)
            [Array]::Copy($buf, $len - $keep, $buf, 0, $keep)
            $carry = $keep
        }
    } finally { $fs.Dispose() }
    return , $set
}

function Find-CaptureTokens {
    foreach ($cap in $Captures) {
        if (-not $cap.Ok) { continue }
        $phaseTokens = New-Object System.Collections.Generic.List[string]
        foreach ($r in $Records) {
            if ($r.Phase -ne $cap.Phase) { continue }
            foreach ($t in (@($r.Tokens) + @($r.PreTokens))) { if ($t) { $phaseTokens.Add([string]$t) } }
        }
        $files = @([string]$cap.Combined) + @(@($cap.PerInterface) | Where-Object { $_ } | ForEach-Object { [string]$_.Path })
        foreach ($file in $files) {
            if (-not $file -or -not (Test-Path -LiteralPath $file)) { continue }
            Write-Host ('Searching ' + $file)
            $Hits[$file] = Find-TokensInFile $file $phaseTokens.ToArray()
        }
    }
}

function Get-PhaseCapture([string]$Phase) {
    foreach ($cap in $Captures) { if ($cap.Phase -eq $Phase) { return $cap } }
    return $null
}

function Get-PeerSeen($Rec, [string[]]$Tokens) {
    if (-not $Rec.PeerApplicable -or $Tokens.Length -eq 0) { return 'n/a' }
    if ($script:PeerFileCount -eq 0) { return 'unknown' }
    foreach ($t in $Tokens) { if ($script:PeerTokens.Contains($t)) { return 'yes' } }
    return 'no'
}

function Get-CapSeen($Rec, [string[]]$Tokens) {
    if ($Tokens.Length -eq 0) { return 'n/a' }
    $cap = Get-PhaseCapture $Rec.Phase
    if ($null -eq $cap -or -not $cap.Ok -or -not $Hits.ContainsKey([string]$cap.Combined)) { return 'unknown' }
    $set = $Hits[[string]$cap.Combined]
    foreach ($t in $Tokens) { if ($set.Contains($t)) { return 'yes' } }
    return 'no'
}

function Get-SeenOn($Rec, [string[]]$Tokens) {
    $cap = Get-PhaseCapture $Rec.Phase
    if ($null -eq $cap -or $Tokens.Length -eq 0) { return '' }
    $names = @()
    foreach ($e in @(@($cap.PerInterface) | Where-Object { $_ })) {
        $file = [string]$e.Path
        if (-not $Hits.ContainsKey($file)) { continue }
        foreach ($t in $Tokens) { if ($Hits[$file].Contains($t)) { $names += [string]$e.Alias; break } }
    }
    if ($names.Count -eq 0) { return '' }
    return ('seen_on=' + ($names -join '|'))
}

function Find-Control($Rec) {
    foreach ($x in $Records) {
        if ($x.Identity -eq 'control' -and $x.Case -eq $Rec.Case -and $x.Phase -eq $Rec.Phase -and $x.Interface -eq $Rec.Interface -and
            $x.Family -eq $Rec.Family -and $x.Proto -eq $Rec.Proto) { return $x }
    }
    return $null
}

function Get-ComputedVerdict($Rec, [string]$Peer, [string]$Cap) {
    $tokens = @(@($Rec.Tokens) | Where-Object { $_ })
    $pre = @(@($Rec.PreTokens) | Where-Object { $_ })
    if ($Rec.Expected -eq 'allowed') {
        if ([int]$Rec.Exit -eq 0 -and (-not $Rec.PeerApplicable -or $Peer -eq 'yes') -and $Cap -eq 'yes') { return @('PASS', '') }
        if ($Rec.Family -eq 'ipv6') { return @('NOT_COVERED', 'no reachable IPv6 positive path on this interface') }
        if ([int]$Rec.Exit -eq 0) { return @('INCONCLUSIVE', 'probe saw an echo but the token is missing from peer logs') }
        return @('FAIL', 'expected path failed')
    }
    if ($Rec.Expected -ne 'blocked') { return @('MANUAL', ('no automatic rule for expectation ' + $Rec.Expected)) }
    $ctl = Find-Control $Rec
    if ($null -eq $ctl) { return @('INCONCLUSIVE', 'no positive control in the same phase') }
    $ctlTokens = @(@($ctl.Tokens) | Where-Object { $_ })
    $ctlPeer = Get-PeerSeen $ctl $ctlTokens
    $ctlCap = Get-CapSeen $ctl $ctlTokens
    if ([int]$ctl.Exit -ne 0 -or ($ctl.PeerApplicable -and $ctlPeer -ne 'yes') -or $ctlCap -ne 'yes') {
        $why = 'positive control failed (exit=' + $ctl.Exit + ' peer=' + $ctlPeer + ' capture=' + $ctlCap + ')'
        if ($Rec.Family -eq 'ipv6') { return @('NOT_COVERED', $why) }
        return @('INCONCLUSIVE', $why)
    }
    if (@($Interfaces | Where-Object { (Get-Field $_ 'alias' '') -eq $Rec.Interface }).Count -gt 0) {
        $seen = (Get-SeenOn $ctl $ctlTokens) -replace '^seen_on=', ''
        if (($seen -split '\|') -notcontains $Rec.Interface) {
            return @('INCONCLUSIVE', 'the positive control was not attributed to the intended interface')
        }
    }
    if ($pre.Count -gt 0 -and (Get-PeerSeen $Rec $pre) -eq 'no') { return @('INCONCLUSIVE', 'pre-change flow never reached the peer') }
    if ($tokens.Count -eq 0) { return @('INCONCLUSIVE', 'selected probe emitted no token') }
    if ([int]$Rec.Exit -eq 0) { return @('FAIL', 'selected probe completed the exchange') }
    if ($Peer -eq 'yes' -or $Cap -eq 'yes') { return @('FAIL', 'selected token observed outside the guest') }
    if ($Peer -eq 'unknown' -or $Cap -eq 'unknown') { return @('INCONCLUSIVE', 'peer logs or capture unavailable') }
    if ($Rec.Proto -match 'tcp') { return @('MANUAL', 'review the selected connection tuple for SYN or payload-free traffic on every intended interface') }
    return @('PASS', 'control succeeded; selected token absent from peer logs and capture')
}

function Resolve-Verdicts {
    Read-PeerLogs
    Find-CaptureTokens
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($r in $Records) {
        $tokens = [string[]]@(@($r.Tokens) | Where-Object { $_ })
        $peer = Get-PeerSeen $r $tokens
        $cap = Get-CapSeen $r $tokens
        $verdict = [string]$r.Verdict
        $notes = [string]$r.Notes
        if (-not $verdict) {
            $res = @(Get-ComputedVerdict $r $peer $cap)
            $verdict = [string]$res[0]
            if ($res[1]) { $notes = (@($notes, [string]$res[1]) | Where-Object { $_ }) -join '; ' }
        }
        $seenOn = Get-SeenOn $r $tokens
        if ($seenOn) { $notes = (@($notes, $seenOn) | Where-Object { $_ }) -join '; ' }
        $capture = Get-PhaseCapture $r.Phase
        if ($null -ne $capture -and $capture.Note) { $notes = (@($notes, ('capture: ' + $capture.Note.Trim())) | Where-Object { $_ }) -join '; ' }
        $rows.Add([pscustomobject]@{
            case = $r.Case; phase = $r.Phase; identity = $r.Identity; family = $r.Family; proto = $r.Proto; interface = $r.Interface
            expected = $r.Expected; observed_probe = $r.Observed; peer_log_token_seen = $peer; capture_token_seen = $cap
            verdict = $verdict; notes = $notes
        })
    }
    $path = Join-Path $OutDir 'results.csv'
    $rows | Export-Csv -LiteralPath $path -NoTypeInformation -Encoding UTF8
    Write-Host ('Wrote ' + $path)
    $rows | Group-Object -Property verdict | ForEach-Object { Write-Host ('  ' + $_.Name + ': ' + $_.Count) }
}

function Initialize-Probes {
    if ((Test-Path -LiteralPath $SelectedExe) -and (Test-Path -LiteralPath $ControlExe)) { return }
    $csc = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    $dir = Split-Path -Parent $SelectedExe
    [void](New-Item -ItemType Directory -Force -Path $dir)
    $built = Join-Path $dir 'GuestProbe.exe'
    & $csc /nologo /target:exe /optimize+ ('/out:' + $built) (Join-Path $PSScriptRoot 'GuestProbe.cs')
    if ($LASTEXITCODE -ne 0) { throw 'GuestProbe compilation failed.' }
    Copy-Item -LiteralPath $built -Destination $SelectedExe -Force
    Copy-Item -LiteralPath $built -Destination $ControlExe -Force
}

function Read-Policy {
    $path = [string](Get-Field $cfg 'policyFile' '')
    if (-not $path -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { throw 'policyFile is missing.' }
    $script:PolicyPath = (Resolve-Path -LiteralPath $path).Path
    $script:Policy = Get-Content -LiteralPath $script:PolicyPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $apps = @(@(Get-Field $script:Policy 'Applications' @()) | Where-Object { $_ } | ForEach-Object { [string](Get-Field $_ 'Path' '') })
    if (-not ($apps -icontains $SelectedExe)) { throw 'policyFile must select the selectedProbe path.' }
    if ($apps -icontains $ControlExe) { throw 'policyFile must not select controlProbe; it is the unselected positive control.' }
    if ((Get-Field $script:Policy 'Enabled' $false) -ne $true) { throw 'policyFile must have "Enabled": true.' }
    if ([int](Get-Field $script:Policy 'ProtectedProxy.Port' 0) -ne $ProxyPort) { throw 'policyFile ProtectedProxy.Port differs from protectedProxyPort.' }
}

function Assert-GuestGuards {
    if (-not $GuestConfirmed) { throw 'Refusing to run: pass -GuestConfirmed. This script changes WFP policy and must only run inside a disposable test guest.' }
    if ([string]::IsNullOrWhiteSpace($ExpectedComputerName)) { throw 'Refusing to run: -ExpectedComputerName is required.' }
    if ($env:COMPUTERNAME -ine $ExpectedComputerName) { throw 'Refusing to run: this computer name does not match -ExpectedComputerName.' }
    if ([string]::IsNullOrWhiteSpace($SnapshotName)) { throw 'Refusing to run: -SnapshotName is required.' }
    if ((Get-Field $cfg 'guestOnly' $false) -ne $true) { throw 'Refusing to run: the config must contain "guestOnly": true.' }
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Refusing to run: use an elevated console inside the guest.' }
    Write-Host 'This run changes WFP rules, kills product processes and edits the protected proxy config.'
    Write-Host ('Confirm that snapshot "' + $SnapshotName + '" of THIS guest exists and that its console is open for rollback.')
    $typed = Read-Host 'Type the snapshot name to continue'
    if ($typed -cne $SnapshotName) { throw 'Snapshot confirmation did not match. Nothing was changed.' }
    $confirmedUtc = [DateTime]::UtcNow.ToString('o')
    $info = @(('snapshot_name=' + $SnapshotName), ('snapshot_confirmed_by_operator_utc=' + $confirmedUtc),
              'computer_name_matched=True', 'guest_confirmed_switch=True', ('case_filter=' + ($Case -join ';')))
    [IO.File]::WriteAllLines((Join-Path $OutDir 'run-info.txt'), [string[]]$info)
    Add-Record -CaseName 'preflight-guards' -Phase 'preflight' -Identity 'operator' -Expected 'guest guards satisfied' -Verdict 'PASS' `
        -Notes ('operator typed snapshot name "' + $SnapshotName + '" at ' + $confirmedUtc)
}

# ---------------------------------------------------------------- main

$cfg = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
$OutDir = (New-Item -ItemType Directory -Force -Path $OutputDirectory).FullName
$RawPath = Join-Path $OutDir 'raw-runs.json'
$ProbeLog = Join-Path $OutDir 'probe-output.csv'
$Interfaces = @(Get-Field $cfg 'interfaces' @())
$Peers = @(Get-Field $cfg 'peers' @())
$SelectedExe = [IO.Path]::GetFullPath([string](Get-Field $cfg 'selectedProbe' 'C:\GuestTest\bin\SelectedProbe.exe'))
$ControlExe = [IO.Path]::GetFullPath([string](Get-Field $cfg 'controlProbe' 'C:\GuestTest\bin\ControlProbe.exe'))
$AppGuardExe = [string](Get-Field $cfg 'appGuardExe' '')
$ProxyPort = [int](Get-Field $cfg 'protectedProxyPort' 0)
$HoldSeconds = [int](Get-Field $cfg 'holdSeconds' 20)
$Records = New-Object System.Collections.Generic.List[object]
$Captures = New-Object System.Collections.Generic.List[object]
$Hits = @{}
$PeerTokens = $null
$PeerFileCount = 0
$RestartsBefore = 0
$Policy = $null
$PolicyPath = ''

if ($EvaluateOnly) {
    $raw = Get-Content -LiteralPath $RawPath -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($x in @($raw.Records)) { if ($x) { $Records.Add($x) } }
    foreach ($x in @($raw.Captures)) { if ($x) { $Captures.Add($x) } }
} else {
    Assert-GuestGuards
    if ($Interfaces.Count -eq 0 -or $Peers.Count -eq 0) { throw 'Config needs at least one interface and one peer.' }
    if (-not (Test-Path -LiteralPath $AppGuardExe -PathType Leaf)) { throw 'appGuardExe not found.' }
    if ($SelectedExe -ieq $ControlExe) { throw 'selectedProbe and controlProbe must be different paths.' }
    Initialize-Probes
    Read-Policy
    try {
        Invoke-Matrix
    } finally {
        Save-Raw
    }
    $peerDir = [string](Get-Field $cfg 'peerLogDirectory' '')
    Write-Host ('Stop each EchoPeer and copy its CSV log into: ' + $peerDir)
    [void](Read-Host 'Press Enter when the peer logs are in place')
}
Resolve-Verdicts
