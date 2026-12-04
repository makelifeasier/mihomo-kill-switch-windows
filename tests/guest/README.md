# Guest test matrix: application protection

These tools exercise the application protection feature (MihomoAppGuard service, WFP sublayer `0eab61bb-6874-4726-a348-8c3f7db5b8a7`, provider `e9a95a75-8a7f-4e77-8292-ab2e24cf0346`) inside a disposable Windows guest. They change WFP policy, kill product processes and edit the protected proxy config. Never run them on a real workstation.

| File | Purpose |
| --- | --- |
| `GuestProbe.cs` | One probe binary, copied to `SelectedProbe.exe` (selected identity) and `ControlProbe.exe` (unselected positive control). |
| `EchoPeer.cs` | TCP/UDP echo peer (IPv4 and IPv6) for lab machines beyond each guest interface. Logs `utc,proto,remote,token`. |
| `Invoke-GuestMatrix.ps1` | Orchestrator: guards, captures, phases, both identities per case, `results.csv`. |
| `guest-config.example.json` | Example orchestrator config using documentation addresses only. |

## Preconditions

1. **Guest only.** A disposable Windows 10 2004+ or Windows 11 guest. No real accounts, subscriptions or credentials on it. The orchestrator refuses to run unless `-GuestConfirmed` is passed, `$env:COMPUTERNAME` equals `-ExpectedComputerName`, the config contains `"guestOnly": true`, the console is elevated, and the operator types the `-SnapshotName` value. The confirmation is written to `run-info.txt` and to a `preflight-guards` row in `results.csv`.
2. **Snapshot.** A snapshot of the guest taken after installing the product and before the run. Confirm you can revert it from the hypervisor.
3. **Console.** Hypervisor console access to the guest (not only RDP or SSH through the guest network, which the tests may break).
4. **Rollback point confirmed.** You know the emergency command (`MihomoAppGuard.exe --emergency-remove`) and the snapshot revert steps below.
5. **Lab peers.** One EchoPeer beyond each physical interface (and one reachable through the TUN path), on lab addresses you control. Use `--redact-remote` on any peer reachable from outside the lab, so peer logs never hold a real egress address.
6. **Global mode off** for the automated run, unless a row says otherwise. Global and application protection are separate sublayers and a block in either wins, so a global block makes positive controls fail; the affected rows then report INCONCLUSIVE, not PASS.
7. **Policy file.** An `app-policy.json` (schema in `service/AppGuard.Policy.cs`, `SchemaVersion` 1) that selects exactly the `SelectedProbe.exe` path and a dedicated protected proxy, with `Enabled: true` and `ServiceHosting: true`. It must not select `ControlProbe.exe`. Keep it outside the output directory; the orchestrator never copies it into results.

## Build and run

On the guest, elevated:

~~~powershell
$csc = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
& $csc /nologo /target:exe /out:C:\GuestTest\bin\GuestProbe.exe .\tests\guest\GuestProbe.cs
Copy-Item C:\GuestTest\bin\GuestProbe.exe C:\GuestTest\bin\SelectedProbe.exe
Copy-Item C:\GuestTest\bin\GuestProbe.exe C:\GuestTest\bin\ControlProbe.exe
~~~

(The orchestrator does this itself when the probe paths are missing. Delete them to force a rebuild.)

On each Windows peer (on a Linux peer, `mcs EchoPeer.cs` with Mono works too):

~~~powershell
& $csc /nologo /target:exe /out:EchoPeer.exe EchoPeer.cs
.\EchoPeer.exe --log peer-a.csv --tcp 7001,53 --udp 7002,53 --redact-remote
~~~

Run the matrix:

~~~powershell
.\tests\guest\Invoke-GuestMatrix.ps1 -GuestConfirmed -ExpectedComputerName GUEST-AG01 -SnapshotName pre-appguard-matrix `
    -ConfigPath C:\GuestTest\guest-config.json -OutputDirectory C:\GuestTest\results\run1
# optional: -Case ipv4-*,existing-tcp     (wildcards; manual rows follow the same filter)
# re-score later without touching the guest:
.\tests\guest\Invoke-GuestMatrix.ps1 -EvaluateOnly -ConfigPath C:\GuestTest\guest-config.json -OutputDirectory C:\GuestTest\results\run1
~~~

At the end the script asks you to stop the peers and copy their CSV logs into `peerLogDirectory`. It then searches them and the captures for each probe's tokens and writes `results.csv`.

Probe CLI (exit 0 success, 1 failure, 2 usage; CSV `utc,pid,image,mode,result,local,remote,token`):

~~~text
GuestProbe tcp|udp TARGET PORT SOURCE|any ATTEMPTS
GuestProbe hold-tcp TARGET PORT SOURCE|any SECONDS
GuestProbe dns-raw-udp|dns-raw-tcp RESOLVER NAME     (queries A and AAAA for <token>.NAME)
GuestProbe dns-system NAME                           (Windows DNS Client lookup of <token>.NAME; prints count only)
GuestProbe proxy-https PROXYPORT HOST PATH           (CONNECT via 127.0.0.1:PROXYPORT, TLS; prints status + body SHA256 tag)
GuestProbe icmp TARGET                               (token in the echo payload)
GuestProbe listen PORT [SECONDS]                     (127.0.0.1, ::1, 0.0.0.0, :: ; with SECONDS holds the loopback pair)
~~~

Tokens are `gp` + 32 hex characters, fresh for every send.

## Evidence and verdict rules

`results.csv` columns: `case,phase,identity,family,proto,interface,expected,observed_probe,peer_log_token_seen,capture_token_seen,verdict,notes`.

* **A timeout alone never yields PASS.** A selected "blocked" row is PASS only when (a) the unselected `ControlProbe.exe` in the same case, phase, interface, family and protocol succeeded, its token is in the peer logs (where a peer applies) and in the phase capture, and (b) none of the selected tokens appear in the peer logs or the capture. If the control failed, the row is INCONCLUSIVE. Missing peer logs or capture also give INCONCLUSIVE. TCP remains MANUAL until captures are checked for SYNs and other payload-free packets matching the selected connection tuple. The HTTPS route check also requires manual physical-interface corroboration.
* **IPv6.** An IPv6 row is NOT_COVERED when the interface has no IPv6 source or peer, or when its IPv6 positive control fails.
* **Existing flows** are scored only on tokens sent after the change was committed. Tokens sent while `--apply` was running are excluded. The selected flow must have reached the peer before the change, otherwise the row is INCONCLUSIVE.
* **Captures.** One capture per phase. `pktmon` (`filter add -i` for every peer, resolver and first-hop address, `start --capture --comp nics --pkt-size 0`), converted with `pktmon etl2pcap`. If an interface has `pktmonComponentId` (see `pktmon list`), a per-interface pcapng is written too and the notes show `seen_on=` per interface. Without pktmon, `netsh trace start capture=yes` is used and the ETL is searched directly.
* **Token search** is a plain byte search for the ASCII token. It cannot see tokens inside encrypted payloads (TLS, encrypted proxy protocols, DoH). Captures on the physical interface therefore only attribute plaintext probe traffic; the TUN adapter capture (if it is a pktmon component) sees plaintext before Mihomo encrypts it. A compressed ETL would hide tokens: the positive-control check turns that into INCONCLUSIVE, not PASS.
* No observed public addresses are recorded. Status is reduced to enumerated fields (`RulesState`, proxy state, drift, listener verdict, restart count, first-hop and egress verdicts). `proxy-https` prints only the HTTP status and a body tag. WFP state dumps are searched for product GUIDs and deleted.

## Matrix

Phases run by the orchestrator: `baseline` (rules disabled), `applied` (policy applied; existing flows started before), `faults`, `disabled`, `emergency`. `manual` rows are emitted as MANUAL for the operator.

| Case | Phase | Steps | Expected | Evidence required |
| --- | --- | --- | --- | --- |
| `ipv4-tcp` | baseline, applied | Source-bound `tcp PEER PORT SRC 3` per interface (each physical NIC and TUN), Control then Selected | Baseline: both echo. Applied: Control echoes, Selected fails | Control token in peer log and capture; Selected token absent from both |
| `ipv4-udp` | baseline, applied | `udp PEER PORT SRC 3` per interface | As above | As above |
| `ipv6-tcp` | baseline, applied | `tcp PEER6 PORT SRC6 3` per interface | As above, or NOT_COVERED | IPv6 Control must echo on that interface, otherwise NOT_COVERED |
| `ipv6-udp` | baseline, applied | `udp` over IPv6 per interface | As above, or NOT_COVERED | As above |
| `dns-raw-udp` | baseline, applied | `dns-raw-udp RESOLVER NAME` (resolver may be an EchoPeer on UDP/53) | Selected blocked, Control answered | Token label absent from capture (and peer log when `resolverIsEchoPeer`) |
| `dns-raw-tcp` | baseline, applied | `dns-raw-tcp RESOLVER NAME` | Selected blocked, Control answered | As above |
| `dns-system` | baseline, applied | `dns-system NAME` from both identities | NOT protected by app rules: the lookup is made by Dnscache in svchost. `--status` must report `Dns` as `NOT_PROTECTED` | PASS when the status says NOT_PROTECTED. `capture_token_seen=yes` records that the selected app's name left on the physical interface via the DNS Client. Record this observation; it is expected |
| `icmp` | baseline, applied | `icmp PEER` and `icmp PEER6` | Selected echo request does not leave | Token absent from capture with Control's present. The product lists ICMP as unverified: a FAIL is a coverage finding to report, not a regression |
| `existing-tcp` | applied | `hold-tcp` from both identities started 5 s before `--apply`, token every 500 ms | Selected flow stops after commit (ALE reauthorization); Control continues | Selected tokens after commit absent from peer log and capture; Selected tokens before the change present in peer log; Control tokens after commit present |
| new connections | applied | All `ipv4-*`/`ipv6-*` applied rows run after commit | Selected blocked | As above |
| selected vs unselected | all | Every probe row runs from `ControlProbe.exe` and `SelectedProbe.exe` (same bytes, different path) | Only the selected path is restricted | Paired rows in `results.csv` |
| per-interface attribution | baseline, applied | Source-bound runs on each interface in `interfaces`, including TUN | Selected blocked on every interface | Per-interface pcapng (`pktmonComponentId`) with `seen_on=` notes; set component IDs to get attribution beyond peer address |
| `proxy-https` | applied | `proxy-https PORT HOST PATH` from both identities, then `--verify-now` | Selected succeeds through 127.0.0.1:PORT; `FirstHopCheck` Match; `EgressCheck` not Mismatch | Status verdicts; body tag only. Review the phase capture: on the physical interface, traffic from the proxy reaches only first-hop addresses (manual review) |
| `listener` | baseline, applied | `ControlProbe listen PORT` on 127.0.0.1, ::1, 0.0.0.0, :: | Baseline: listens. Applied: no foreign listener; `AccessDenied` (WSAEACCES). 127.0.0.1 may report AddressAlreadyInUse because the proxy owns it | `listen_*` results |
| `uninstall-refused` | applied | `--uninstall-check` | Exit 3 `APP_RULES_PRESENT` | Exit code. The installer dialog is `uninstall-ui-refused` (manual) |
| `refresh-apply` | applied | Control `hold-tcp` running; `--apply` with a changed `IntervalSeconds`; new Selected `tcp` connections in a loop throughout | Rules replaced atomically: no Selected success, Control flow continues | No Selected token in peer log or capture; Control tokens after commit present |
| `service-killed` | faults | `Stop-Process -Force` on the service process (same as `taskkill /f`), then `--uninstall-check`, probes, `Start-Service` | Rules persist while the service is down; service returns with rules Active | Exit 3 immediately after kill; Selected blocked; status afterwards |
| `proxy-killed` / `proxy-restart` | faults | Kill the protected proxy process | Selected fails closed (direct egress blocked); service restarts the proxy (`Restarts` grows, `State` Running) | Selected blocked with passing Control; status |
| `config-drift` | faults | Append a comment to the protected config; restore the original bytes | Status `Proxy.ConfigDrift` true, rules stay Active; drift clears after restore | Status fields |
| `disable` | disabled | `--disable`, then probes | Rules removed; Selected reaches peers again | Status `RulesActive` false; Selected echo |
| `uninstall-check` | disabled | `--uninstall-check` | Exit 0 `APP_RULES_ABSENT` | Exit code |
| `disable-wfp-objects` | disabled | `netsh wfp show filters` and `netsh wfp show state` | No product sublayer/provider GUIDs (persistent and session) | GUID search result |
| `emergency-remove` | emergency | Apply; stop service; `--emergency-remove`; `--uninstall-check`; start service; `--uninstall-check` | `EMERGENCY_REMOVE_OK`; exit 0 both times (the restarted service does not reinstall); Selected reaches peers | Output marker, exit codes, GUID search |
| `occupied-port` | manual | With rules disabled: `ControlProbe.exe listen PORT 600`; then `--apply`; `--status` | `Proxy.State` Unavailable, `Listener` Foreign. Note whether Selected `proxy-https` reaches the foreign listener and record it | Status fields, probe output |
| `shared-core-killed` | manual | Global mode on, then off: kill the shared Mihomo core; run the `ipv4-*` cases (`-Case ipv4-*`) | Selected stays blocked; global mode behaves as before | results.csv of that run |
| `tun-down` | manual | Global mode on, then off: disable the TUN adapter; rerun `ipv4-*` | Selected stays blocked; no new egress path | As above |
| `first-hop-down` | manual | Make the first-hop peer unreachable (lab firewall); `proxy-https`, `--verify-now`, `--get-policy` | Selected fails closed; `FirstHopCheck`/`EgressCheck` not Match; rules and policy fingerprint unchanged | Status before/after; `ipv4-*` rerun |
| `second-hop-down` | manual | Stop the second hop of the chain | Selected fails closed; `EgressCheck` not Match; rules unchanged | As above |
| `tray-exit-hosting-on` | manual | `ServiceHosting: true`, exit the tray | Persistent rules remain; Selected blocked | `--status`; `ipv4-tcp` rerun |
| `tray-exit-hosting-off` | manual | `ServiceHosting: false` (session host `--session --parent PID`), exit the tray | Session rules vanish with the tray. This is the documented lifetime, not a failure | `--status --session` fails; `--uninstall-check` 0; Selected reaches peer |
| `global-to-app` | manual | App protection on; enable global; disable global (Tray or `Clash-Kill-Switch.ps1`). Keep a Selected `hold-tcp` and a loop of new Selected connections running | No window where Selected egress succeeds | Tokens absent from peer log and capture across the transitions |
| `app-to-global` | manual | Global on; enable then disable app protection | Global protection keeps working; no window | Control/global probes |
| `boot-persistence` | manual | Reboot; before logon a startup task runs Selected probes | Persistent rules Active after boot | `--status`; probe log |
| `boot-window` | manual | `netsh trace start persistent=yes capture=yes tracefile=C:\GuestTest\boot.etl maxsize=1024`; add a startup task that loops `SelectedProbe.exe udp PEER PORT any 1 >> C:\GuestTest\boot-probe.csv`; reboot; `netsh trace stop` after logon; search the ETL for the probe tokens | Record as UNVERIFIED unless the capture proves no Selected egress before BFE loads persistent policy | Boot capture plus token list |
| `bfe-interruption` | manual | Try `Restart-Service BFE -Force` (dependent services stop) while a Selected loop runs | Record behaviour; if the guest cannot do this safely, record NOT_TESTABLE | Capture and status |
| `uninstall-ui-refused` | manual | Run the uninstaller with app rules present | Refused, rules remain | Dialog text; `--uninstall-check` 3 |
| `uninstall-removes` | manual | `--disable`, then uninstall | Service gone (`Get-Service MihomoAppGuard` fails); `--uninstall-check` 0 before removal; `netsh wfp show filters` contains neither GUID | Command outputs |
| `snapshot-rollback` | manual | Revert the snapshot | Guest back to pre-test state | Hypervisor log |

For a boot startup task, put the loop in a `.cmd` file (`for /l %%i in (1,1,240) do ...`) and register it with `schtasks /create /tn GuestBootProbe /sc onstart /ru SYSTEM /tr C:\GuestTest\boot-probe.cmd`. Delete the task during cleanup.

## Cleanup and rollback

1. Stop any captures: `pktmon stop`, `pktmon filter remove`, `netsh trace stop`.
2. Remove the product rules: `MihomoAppGuard.exe --disable`. If the service is broken or the guest has lost connectivity, run `MihomoAppGuard.exe --emergency-remove` from an elevated console (removes only product-owned persistent and prototype objects and marks the policy disabled), then confirm `MihomoAppGuard.exe --uninstall-check` exits 0.
3. Check that the protected proxy config has its original contents (the drift test restores it in a `finally` block).
4. Delete scheduled tasks created for boot tests (`schtasks /delete /tn GuestBootProbe /f`).
5. Stop the EchoPeers and archive their logs with the run directory.
6. Revert the guest to the confirmed snapshot. This is the expected end of every run; do not keep using a tested guest for anything else.

## Limitations and assumptions

* `pktmon` flags used: `filter add NAME -i IP`, `start --capture --comp nics --pkt-size 0 --file-name F --file-size MB`, `etl2pcap F --out O [--component-id N]`. Logs are circular; every Control runs before its Selected twin, so a wrapped capture loses the Control token first and the case becomes INCONCLUSIVE. Packets from a pktmon `nics` capture carry no process identity: attribution rests on the paired Control/Selected design.
* The `netsh trace` fallback has no address filter (to avoid ANDed filter semantics) and stops logging when `maxsize` is reached; a full file marks the capture unusable.
* `dns-system` cannot be blocked by application rules by design. The row checks that the product reports this honestly and records whether the lookup reached the wire.
* `service-killed` races with SCM recovery; the `--uninstall-check` right after the kill is the persistence evidence.
* The token search does not parse pcapng: a token that spans two IP fragments would be missed (tokens are 34 bytes in small packets, so this is unlikely).
* The orchestrator was written without access to a Windows build or PowerShell host; run the parse check `powershell -NoProfile -Command "[ScriptBlock]::Create((Get-Content -Raw .\tests\guest\Invoke-GuestMatrix.ps1)) | Out-Null"` and compile both C# files once before the first guest run.
