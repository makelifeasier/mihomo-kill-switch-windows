param([string]$Directory = $PSScriptRoot)
$ErrorActionPreference = 'Stop'
$assembly = [Reflection.Assembly]::LoadFile((Join-Path $Directory 'ClaudeWebLinkDispatcher.exe'))
$type = $assembly.GetType('ClaudeWebLinkDispatcher', $true)
$resolve = $type.GetMethod('Resolve', [Reflection.BindingFlags]'Static, NonPublic')
$cases = [Collections.Generic.List[object]]::new()
function Add-Case([string]$Name, [string]$Address, [string]$Browser, [string]$ExpectedUrl = '') {
    $cases.Add([pscustomobject]@{ Name = $Name; Address = $Address; Browser = $Browser; ExpectedUrl = $ExpectedUrl })
}
$domains = @(Get-Content -LiteralPath (Join-Path $PSScriptRoot 'guarded-domains.txt'))
foreach ($domain in $domains) {
    Add-Case "$domain exact" "https://$domain/test" GuardedFirefox
    Add-Case "$domain child" "https://test.$domain/test" GuardedFirefox
}
Add-Case 'TLS upgrade with query and fragment' 'http://claude.ai/path-a?source=test#tab' GuardedFirefox 'https://claude.ai/path-a?source=test#tab'
Add-Case 'case and root dot' 'https://CLAUDE.AI./about' GuardedFirefox 'https://claude.ai/about'
Add-Case 'Unicode DNS dot' ('https://claude' + [char]0x3002 + 'ai/') GuardedFirefox 'https://claude.ai/'
Add-Case 'encoded callback parameters' 'https://claude.ai/oauth?state=a%2Fb%2Bc%3D&next=%2Fsettings' GuardedFirefox 'https://claude.ai/oauth?state=a%2Fb%2Bc%3D&next=%2Fsettings'
Add-Case 'ordinary HTTPS remains exact' 'https://example.com/Help?x=1#topic' Edge 'https://example.com/Help?x=1#topic'
Add-Case 'ordinary HTTP remains exact' 'http://example.com/Help?x=1#topic' Edge 'http://example.com/Help?x=1#topic'
Add-Case 'other AI' 'https://chatgpt.com/' Edge
Add-Case 'similar hostname' 'https://notclaude.ai/' Edge
Add-Case 'attached external hostname' 'https://claude.ai.example.com/' Edge
Add-Case 'URL only in query' 'https://example.com/?after=https://claude.ai/' Edge
Add-Case 'credential URL' 'https://user@claude.ai/' Rejected
Add-Case 'different protocol' 'claude://callback' Rejected
Add-Case 'non-default HTTP port' 'http://claude.ai:8080/' Rejected
Add-Case 'literal backslash' 'https://claude.ai/\folder' Rejected
Add-Case 'literal quote' 'https://claude.ai/"hello' Rejected
Add-Case 'literal newline' ('https://claude.ai/' + [char]10 + 'hello') Rejected

$results = foreach ($case in $cases) {
    $actualUrl = ''
    try {
        $destination = $resolve.Invoke($null, @($case.Address))
        $browser = $destination.Browser.ToString()
        $actualUrl = $destination.Url
    }
    catch {
        if ($_.Exception.InnerException -isnot [ArgumentException]) { throw }
        $browser = 'Rejected'
    }
    [pscustomobject]@{
        Test = $case.Name
        Target = $browser
        Passed = $browser -ceq $case.Browser -and (!$case.ExpectedUrl -or $case.ExpectedUrl -ceq $actualUrl)
    }
}
$failed = @($results | Where-Object { !$_.Passed })
[pscustomobject]@{
    Tests = $results.Count
    Failed = $failed.Count
    Scope = 'URL classification only; no browser process or system association changed'
    Results = @($results)
} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $Directory 'verification.json') -Encoding UTF8
if ($failed.Count) {
    $failed | Format-Table
    exit 1
}
Write-Output ("{0}/{0} offline cases passed." -f $results.Count)

$serviceSource = Get-Content -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) 'service\AppGuard.Service.cs') -Raw
$brokerSet = [regex]::Match($serviceSource, 'ClaudeHosts\s*=\s*\{([^}]+)\}').Groups[1].Value
$brokerDomains = @([regex]::Matches($brokerSet, '"([^"]+)"') | ForEach-Object { $_.Groups[1].Value })
if (!$brokerDomains.Count -or (Compare-Object $domains $brokerDomains)) {
    throw 'The dispatcher and the mode broker use different Claude domain lists.'
}
$readyRule = $type.GetMethod('IsReadyRuleState', [Reflection.BindingFlags]'Static, NonPublic')
$valid = @{ Ok = $true; Mode = 'rule'; Held = $false; RuleBoundary = $true; Claude = $true }
if (!$readyRule.Invoke($null, @([string](ConvertTo-Json -InputObject $valid -Compress)))) {
    throw 'The dispatcher blocked a verified active Rule policy.'
}
$negative = @(
    @{ Held = $true }, @{ RuleBoundary = $false }, @{ Claude = $false },
    @{ Mode = 'global' }, @{ Mode = 'direct' }, @{ Mode = 'off' }, @{ Ok = $false },
    @{ Held = 'false' }
)
foreach ($change in $negative) {
    $invalid = $valid.Clone()
    foreach ($name in $change.Keys) { $invalid[$name] = $change[$name] }
    if ($readyRule.Invoke($null, @([string](ConvertTo-Json -InputObject $invalid -Compress)))) {
        throw "The dispatcher accepted an unsafe mode response: $($change.Keys -join ',')."
    }
}
$missing = $valid.Clone()
$missing.Remove('RuleBoundary')
foreach ($json in '', '{malformed', (ConvertTo-Json -InputObject $missing -Compress)) {
    if ($readyRule.Invoke($null, @([string]$json))) { throw 'An incomplete or malformed mode response was accepted.' }
}
Write-Output 'Verified Rule / Claude, 11 rejection cases, and matching dispatcher and broker domain lists.'
$firefoxReady = $type.GetMethod('IsReadyFirefoxState', [Reflection.BindingFlags]'Static, NonPublic')
$browserPath = 'C:\Program Files\Mihomo-Kill-Switch\protected\ClaudeFirefox\firefox.exe'
$reply = @{
    Ok = $true
    Status = @{
        PolicyEnabled = $true
        RulesActive = $true
        ProxyListenerVerified = $true
        Proxy = @{ Port = 17890 }
        Identities = @(@{ Path = $browserPath; Kind = 'Application'; Verified = $true })
    }
}
function Test-FirefoxReady {
    $json = [string](ConvertTo-Json -InputObject $reply -Depth 6 -Compress)
    $firefoxReady.Invoke($null, @($json, $browserPath))
}
if (!(Test-FirefoxReady)) { throw 'A protected, ready dedicated Firefox was rejected.' }
foreach ($name in 'PolicyEnabled', 'RulesActive', 'ProxyListenerVerified') {
    $reply.Status[$name] = $false
    if (Test-FirefoxReady) { throw "Dedicated Firefox started despite $name being false." }
    $reply.Status[$name] = $true
}
$reply.Status.Proxy.Port = 7897
if (Test-FirefoxReady) { throw 'An alternate proxy port was accepted.' }
$reply.Status.Proxy.Port = 17890
$identity = $reply.Status.Identities[0]
$identity.Kind = 'ProtectedProxy'
if (Test-FirefoxReady) { throw 'The proxy identity was accepted as a protected application.' }
$identity.Kind = 'Application'
$identity.Path = 'C:\Program Files\Mozilla Firefox\firefox.exe'
if (Test-FirefoxReady) { throw 'A different Firefox installation was accepted.' }
$identity.Path = $browserPath
$identity.Verified = $false
if (Test-FirefoxReady) { throw 'An unverified Firefox identity was accepted.' }
Write-Output 'Verified the dedicated Firefox identity, rules, and configured proxy.'