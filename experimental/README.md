# Application protection experiment

> Superseded by the service implementation in `service/` (see `service/README.md`). The prototype filter key
> range and sublayer `cb19999a-…5800` are still removed by `MihomoAppGuard.exe --emergency-remove`. The block
> filters here originally combined PERSISTENT with flag 0x2 (BOOTTIME), which WFP rejects; that is fixed.

This directory contains a guest-only WFP prototype. The release tray and installer do not expose it. It must not be used to protect real accounts or credentials. The filters are persistent and changing them requires an elevated session in a disposable Windows guest with a snapshot and working console.

## Rule and trust boundaries

The prototype resolves each configured executable through `FwpmGetAppIdFromFileName0`. It applies IPv4 and IPv6 outbound ALE connect blocks only to those identities. The single exception is IPv4 TCP to an explicitly chosen port on 127.0.0.1 with the WFP loopback flag. The application must support an explicit proxy. The port exception authorizes the address and port, so listener replacement, a Mihomo configuration that selects DIRECT, and sockets opened by a different process are open issues. Never use a general mixed port with direct fallback for this test.

A package SID condition is available at the connect layers, but must be tested against sockets from the package and its actual network helpers before enabling package selection. An image path can match a Win32 helper when that helper is explicitly selected. Package updates may replace paths. Browser tabs and profiles sharing a browser network process cannot be distinguished by an image path. DNS delegated to the Windows DNS Client and connections delegated to other brokers require separate attribution and enforcement. The prototype has no physical LAN or domestic-direct exception for selected apps. Unselected identities match none of these filters.

See [WFP filtering conditions](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer) and [ALE reauthorization](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-re-authorization). Policy replacement and removal use a transaction with reserved keys. Transaction commit alone is insufficient evidence that no previously authorized packets escaped. Persistent filters participate once BFE loads policy. Coverage before BFE readiness and during BFE disruption is pending. See [WFP operation](https://learn.microsoft.com/en-us/windows/win32/fwp/basic-operation).

## Run in an authorized guest

From the source root compile the two binaries. Run the offline test in an ordinary PowerShell process. It opens no WFP session.

~~~powershell
powershell.exe -NoProfile -File .\experimental\Test-ApplicationPolicy.ps1
$csc = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
& $csc /nologo /target:library /out:ApplicationPolicy.dll KillSwitch.cs experimental\ApplicationPolicy.cs
& $csc /nologo /target:exe /out:ProtectedProbe.exe experimental\ApplicationProbe.cs
Copy-Item .\ProtectedProbe.exe .\ControlProbe.exe
~~~

In the elevated guest console, with the guest global mode disabled, first validate a transaction with rollback. Commit separately for capture tests. Closing the shell does not remove committed filters. Clean up explicitly even if the selected binaries were moved. Revert the snapshot if policy cleanup or networking fails.

~~~powershell
Add-Type -LiteralPath (Resolve-Path .\ApplicationPolicy.dll).Path
$selected = @((Resolve-Path .\ProtectedProbe.exe).Path)
[ClashKillSwitch]::ReplaceExperimentalApplicationPolicy($selected, 17890, $true)
[ClashKillSwitch]::ReplaceExperimentalApplicationPolicy($selected, 17890, $false)

# Explicit disable or emergency cleanup
[ClashKillSwitch]::RemoveExperimentalApplicationPolicy()
~~~

Establish TCP and UDP echo peers beyond each physical interface. Run both executable copies with arguments `tcp|udp TARGET_IP PORT SOURCE_IP ATTEMPTS`. For a pre-existing TCP or UDP flow start a repeated probe before committing, then correlate peer logs and per-interface packet traces using the payload token and timestamp. For a new flow start a second process after commit. Run positive controls before applying and during each fault. Include source-bound runs on each reachable interface and an unselected LAN control. Keep socket failures and endpoint captures independently. Missing IPv6 baseline on the target interface is NOT_COVERED. A timeout is insufficient on its own. For DNS, a UDP echo peer on port 53 checks raw socket egress only. Separately test fresh unique names through the selected application and Windows resolver, and observe the resolver and physical interface. Also test TCP/53, encrypted DNS, and local proxy port replacement.

## Integration gates

1. **Trusted proxy.** Isolate a dedicated protected inbound in RULE mode, bind it to IPv4 loopback, pin it to a proxy chain without DIRECT or fallback, and verify listener ownership. A separately controlled proxy process with its own restricted egress is needed if the shared Mihomo instance can also route unselected traffic DIRECT or change policy independently. Test listener occupation before startup and replacement after failure. See [Mihomo listeners](https://wiki.metacubex.one/en/config/inbound/listeners/) and [dialer-proxy](https://wiki.metacubex.one/en/config/proxies/dialer-proxy/).
2. **Service and startup.** Designate one SCM service as writer and keep its binaries and machine policy admin-writable only. Limit status reads and require local administrator authorization for policy mutations. Use transactional updates and retain last committed blocks during stop and recovery. Require explicit disable before uninstall removes owned policy. Test boot capture, process termination, refresh failure, BFE disruption, and global/application handover. Persistent storage alone does not establish early-boot enforcement.
3. **Route evidence.** Compare observed proxy-process socket peer against expected first-hop addresses. Independently compare an HTTPS observer response reached by a protected client through the dedicated inbound against expected exit addresses. Correlate with WFP and physical capture. A timeout, error, or drift leaves policy active and route state unverified. A matching IP does not establish residential status or prove chain attribution by itself. Exercise either hop failing and stale/changed configuration. The experiment implements no route observer.
4. **Product and coverage.** Keep legacy global defaults, require explicit application-mode opt-in, default service hosting on after opt-in, and give separate status for rule activation and path verification. Gate packaging on tested ChatGPT/Claude network identities and the live coverage matrix. Domestic or LAN exception paths require a separate opt-in and isolation evidence. The current experiment makes no DNS, IPv6, established-flow, or fault-continuity claim.
