#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$MihomoSource,
    [Parameter(Mandatory)][string]$GoExe,
    [Parameter(Mandatory)][string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
$commit = '3f27ef39f8c96bbfbc8b0b9bb10f5c9ef60149d8'
$schema = 'v1.19.33-clashkill'
$go = (Get-Item -LiteralPath $GoExe -ErrorAction Stop).FullName
$upstream = (Get-Item -LiteralPath $MihomoSource -ErrorAction Stop).FullName
$root = (New-Item -ItemType Directory -Path $OutputDirectory -Force).FullName
$patch = Join-Path $PSScriptRoot 'Mihomo-v1.19.33-interlock.patch'

$currentCommit = & git -C $upstream rev-parse HEAD
if ($LASTEXITCODE -or $currentCommit -cne $commit) { throw "Mihomo source must be checked out at $commit." }
$version = & $go version
if ($LASTEXITCODE -or $version -notmatch '^go version go1\.26\.10 windows/amd64$') {
    throw 'Use the verified Go 1.26.10 Windows x64 toolchain.'
}

$work = Join-Path $root ('managed-core-stage-' + [guid]::NewGuid().ToString('N'))
$archive = Join-Path $work 'upstream.tar'
$stage = Join-Path $work 'source'
[void](New-Item -ItemType Directory -Path $stage)
& git -C $upstream -c core.autocrlf=false archive --format=tar "--output=$archive" $commit
if ($LASTEXITCODE) { throw 'Could not export the pinned Mihomo sources.' }
& tar.exe -xf $archive -C $stage
if ($LASTEXITCODE) { throw 'Could not unpack the pinned Mihomo sources.' }
# The Windows git archive may materialize CRLF. Normalize only the files
# touched by the patch before requiring context to match exactly.
foreach ($relative in 'hub\hub.go','hub\route\configs.go','hub\route\rules.go','hub\route\server.go','tunnel\tunnel.go') {
    $name = Join-Path $stage $relative
    $source = [IO.File]::ReadAllText($name).Replace([string][char]13 + [char]10, [string][char]10)
    [IO.File]::WriteAllText($name, $source, [Text.UTF8Encoding]::new($false))
}

Push-Location -LiteralPath $stage
try {
    & git -c core.autocrlf=false apply --check -- $patch
    if ($LASTEXITCODE) { throw 'The Mihomo patch does not match the pinned source.' }
    & git -c core.autocrlf=false apply -- $patch
    if ($LASTEXITCODE) { throw 'Could not apply the Mihomo patch.' }

    $env:GOPATH = Join-Path $root 'go-work'
    $env:GOCACHE = Join-Path $root 'go-cache'
    $env:GOMODCACHE = Join-Path $root 'go-module-cache'
    $env:GOTOOLCHAIN = 'local'
    $env:GOENV = 'off'
    $env:CGO_ENABLED = '0'
    $env:TEMP = Join-Path $work 'temp'
    $env:TMP = $env:TEMP
    [void](New-Item -ItemType Directory -Path $env:TEMP)
    & $go test -mod=readonly -tags with_gvisor ./hub/route -run '^TestClashKill' -count=1
    if ($LASTEXITCODE) { throw 'The mode interlock tests failed.' }
    $binary = Join-Path $stage 'verge-mihomo.exe'
    & $go build -mod=readonly -tags with_gvisor -trimpath -ldflags "-X github.com/metacubex/mihomo/constant.Version=$schema" -o $binary .
    if ($LASTEXITCODE) { throw 'The managed Mihomo x64 build failed.' }

    $final = Join-Path $root 'verge-mihomo.exe'
    Copy-Item -LiteralPath $binary -Destination $final -Force
    $coreHash = (Get-FileHash -LiteralPath $final -Algorithm SHA256).Hash.ToLowerInvariant()
    $manifest = Join-Path $root 'managed-core.sha256'
    [IO.File]::WriteAllText($manifest, $coreHash + [Environment]::NewLine, [Text.Encoding]::ASCII)
    [pscustomobject]@{
        Core = $final
        Version = $schema
        UpstreamCommit = $commit
        PatchSha256 = (Get-FileHash -LiteralPath $patch -Algorithm SHA256).Hash.ToLowerInvariant()
        CoreSha256 = $coreHash
        Manifest = $manifest
    }
} finally {
    Pop-Location
}
