# Application Protection (MihomoAppGuard)

Application Protection restricts **selected programs** so that they can reach the network only through a
dedicated, pinned protected proxy. It is an explicit opt-in next to the existing **Global Protection**
(`Clash-Kill-Switch.ps1`/`Tray.ps1`), which keeps its defaults and behavior. Unselected programs keep
ordinary internet, domestic and LAN access.

Status: guest testing pending. Everything here is built and checked offline only. See
`tests/guest/README.md` for the live matrix; nothing in this document is a live result.

## Components

| Path | Role |
| --- | --- |
| `service/AppGuard.Policy.cs` | Machine policy schema (v1), strict JSON, validation, schema 0 (prototype) migration |
| `service/AppGuard.Plan.cs` | Pure rule plan, product keys, invariants, arbitration simulator |
| `service/AppGuard.Wfp.cs` | WFP executor: provider, sublayer, transactions, ownership-scoped cleanup, layer/field self-check |
| `service/AppGuard.Net.cs` | Owner-PID socket tables; listener ownership, first-hop and selected-socket classifiers |
| `service/AppGuard.Verify.cs` | Protected proxy supervisor, config lint, file trust, egress observer, drift tracker |
| `service/AppGuard.Ipc.cs` | Named pipe protocol, ACL, authorization, client with server-image check |
| `service/AppGuard.Engine.cs` | Single writer: apply/disable/reconcile/self-heal, status |
| `service/AppGuard.Service.cs` | `MihomoAppGuard.exe`: service, session host, CLI |
| `AppProtection.ps1` | Tray page (dot-sourced by `Tray.ps1`) |

## Rule ownership

* One writer. The `MihomoAppGuard` service (LocalSystem) owns persistent application rules. When service
  hosting is turned off, a tray-bound session host (`MihomoAppGuard.exe --session --parent <trayPid>`) owns
  dynamic rules instead. The tray and CLI only send requests.
* Product objects: persistent provider `e9a95a75-8a7f-4e77-8292-ab2e24cf0346` and sublayer
  `0eab61bb-6874-4726-a348-8c3f7db5b8a7` (weight `0xF002`); session provider `981d1355-…` and sublayer
  `c51d616a-…`. Filter keys are deterministic in namespace `a69cea08-…` (byte 12: 1 persistent, 2 session;
  byte 13: identity kind; bytes 14–15: slot and rule).
* Cleanup removes only objects that are in a product sublayer, reference a product provider, or carry a
  product key (`WfpRuleExecutor.Classify`). Global Protection slots (`f0b8df84-…ca/cb`) and
  Native-Claude-Guard (`65f4797f-…`) are never touched.
* The provider deliberately names no service: BFE can load a provider's filters disabled at boot when its
  named service is not auto-start. Filters that BFE reports as disabled are counted as missing and re-added.
* Machine state lives in `%ProgramData%\MihomoKillSwitch`, which the service locks at start (owner
  Administrators, protected DACL for SYSTEM and Administrators only, including `pending\` and `protected\`).
  A policy file that is not admin-only is not loaded, the tray refuses to stage changes into an unlocked folder,
  and Global Protection ignores an untrusted policy file.
* The dedicated proxy runs in a kill-on-close job, so it never outlives its host (stop, crash, or a session host
  killed by the tray).
* Replacement is one WFP transaction: ensure provider/sublayer, delete owned filters, add the new plan,
  commit. Any failure aborts; the previous rules stay. If saving the policy fails after commit, the previous
  plan is re-applied. If that also fails, status reports `Inconsistent`.
* Global and application modes operate independently. Global Protection retains its original allow list
  and can block the dedicated proxy while both modes are enabled. Application policy does not add global
  exceptions.
* Service-to-session handover requires the complete requested session plan and matching application IDs.
  Each filter carries a policy fingerprint and rule-format marker to detect a stale plan with the same keys.

## Rules for one selected identity

| Layer | Action | Conditions |
| --- | --- | --- |
| ALE connect v4 | permit (w15) | app ID, loopback flag, `127.0.0.1`, TCP, protected port |
| ALE connect v4 / v6 | block (w1) | app ID |
| ALE recv-accept v4 / v6 | permit (w15) | app ID, loopback flag |
| ALE recv-accept v4 / v6 | block (w1) | app ID |

Protected proxy image: connect permits to each configured first hop (address, port, protocol), everything
else blocked; inbound only from loopback. **Listener ownership:** `ALE_AUTH_LISTEN` v4/v6 permit for the proxy
image on the protected port, block for every other image on that port. The TCP receive/accept layer also
blocks new flows to foreign listeners that bound the port before install. Existing flows require guest tests.

Selected programs default to **no** direct domestic or LAN exceptions. No exception mechanism is implemented.

## Listener trust boundary

A loopback address and port authorize a socket but do not identify the listener. The protected path is
therefore a **dedicated Mihomo copy** under `<install>\protected\`, started by the host with an
admin-only config, and:

1. WFP limits egress to configured first-hop address, port and protocol tuples. Configure the chain without
   DIRECT fallback. Tuple matching cannot distinguish a direct request to an allowed tuple from a chain hop;
2. WFP reserves the protected port at listen and receive/accept. Restrict the dedicated executable to
   admin/SYSTEM write and execute rights before opt-in. The default Program Files executable ACL is
   insufficient if it allows standard users to start the dedicated copy;
3. the host checks the listener owner PID → image at start and in status, refuses to start when the port is
   occupied or another instance of the image runs outside the host, and restarts it with backoff on exit;
4. the egress checker confirms the accepted TCP tuple belongs to the supervised PID before sending CONNECT;
5. config drift (hash change since start) is reported; the running process keeps its start-time config.

A shared Mihomo instance (for example Clash Verge's core) is never accepted as the protected proxy.

## Identities

* Exact normalized Win32 path of the image that opens the socket (`FwpmGetAppIdFromFileName0`). Paths must be
  absolute drive-letter paths on fixed drives; UNC, device, stream, relative, 8.3 and non-canonical forms are
  rejected. Duplicates are rejected by path and by resolved app ID (hard links, aliases).
* Helpers (for example `msedgewebview2.exe`) need an explicit Helper role and acknowledgement: every program
  that delegates to them is restricted, and requests they do not carry are not covered. `svchost.exe`,
  shells and desktop hosts are refused.
* Select the current ChatGPT package (`OpenAI.Codex_2p2nqsd0c76g0`) or Claude package
  (`Claude_pzs8sxrjxfjjc`) from **Add app**. In schema 1 JSON, use an application entry with
  `PackageFamily` as its identity, in place of `Path`. AppGuard uses the package SID for
  sockets classified under that SID and an AppId tag policy keyed to the package family for
  full-trust package processes. The tag covers native processes across updates within the
  same family. Once the tag policy is installed, AppGuard restarts any registered supported
  packaged helper service that needs the tag and checks the live package identities. Helpers
  outside the selected package family require their own selection. The live socket audit
  measures Win32 paths only.
  For a fresh protected desktop launch, close the existing app and run from a normal
  desktop PowerShell window. The command checks the selected package rule and the supervised
  proxy listener before requesting activation with a per-launch HTTP proxy.

  ```powershell
  .\MihomoAppGuard.exe --launch-protected-package OpenAI.Codex_2p2nqsd0c76g0
  .\MihomoAppGuard.exe --launch-protected-package Claude_pzs8sxrjxfjjc
  ```

  Add `--session` if session hosting is active. The WFP rules block direct application TCP
  and UDP. `NativeIceAddressPrivacy = APP_CONTROLLED` scopes this guarantee to sockets.
  ICE candidate addresses and SDP are controlled by the client and can be sent inside
  allowed encrypted connections. In a guest test, the current ChatGPT renderer generated
  literal local IPv4 and IPv6 candidates with the WFP rules active. Chromium command-line
  switches did not suppress those candidates. Claude's packaged build did not expose a
  remote diagnostic endpoint. Candidate privacy requires support from the client or its runtime.
* Browsers: selecting `chrome.exe`/`msedge.exe` covers every profile and tab of that installation, because
  their network service runs in the same image. A single profile cannot be selected.
* A missing executable keeps its rules (they match the path if the file returns); status reports it. If startup
  cannot re-validate the stored policy, the service retains installed restrictions, reports `Inconsistent`,
  and keeps the protected proxy stopped until a valid policy is applied.

## Status

`RulesActive`, `IdentityVerified` and `ProxyListenerVerified` describe local state. `ProxyPathVerified`
requires a trusted listener and matching last checks for the current proxy process and policy. First-hop
and egress checks are also reported separately, with verdicts `Match`, `Mismatch`, `MissingExpectation`, `NoActiveUpstream`,
`NotObservable`, `ProxyUnavailable`, `ProxyRefused`, `Timeout`, `TlsFailure`, `HttpError`, `Malformed`,
and `DRIFT`/`RECOVERED` events. An exit-IP match is an address match only; it does not establish route
attribution or address type. Observed addresses are never logged; a per-run keyed tag is shown instead.
Verification never changes rules. Windows DNS Client is reported `NOT_PROTECTED` by default.

## Opt-in system DNS protection

The `ProtectSystemDns` policy field and the system DNS checkbox default to off. The option
requires service hosting and affects Windows DNS Client queries from all apps. It installs an owned
Windows NRPT root rule for `127.0.0.1`. The persistent WFP fence lets the DNS Client service use
the dedicated IPv4 loopback resolver on port 53 and denies its other outbound traffic. The rules
reserve the DNS bind and receive paths, including TCP and UDP. Explicit disable removes the owned
NRPT route and then the WFP rules. Emergency cleanup does the same even when the app service is
unavailable. Existing NRPT policies are preserved. A competing root policy fails activation, and
more-specific policies may make those namespaces unavailable with the DNS fence on.

The dedicated Mihomo config must include `dns.enable: true` and `dns.listen: 127.0.0.1:53`
in its `dns` section. Configure its upstream to use the intended chain. For example,
`'https://resolver.example/dns-query#second'` names a DoH endpoint and an existing second-hop
policy called `second`. Configure bootstrap resolution and use literal proxy endpoint
addresses where possible. The core's WFP rules still restrict all actual egress to approved first hops.
`SystemDnsRouteVerified` and `DnsListenerVerified` report the applied local policy and listener,
while the separate first-hop and egress checks describe the protected proxy path.

If the dedicated resolver or its upstream fails, uncached Windows system lookups can fail.
Unselected applications retain their own direct socket access. Their lookups also use the
dedicated resolver when they call Windows DNS Client. LAN names need an upstream that knows
the relevant zones. An unselected app's independent DNS stack is outside this option.

## Lifetime

| Event | Service hosting on | Service hosting off |
| --- | --- | --- |
| Tray exits | rules stay | rules end |
| Service stop, crash, upgrade | rules stay; selected apps fail closed until the proxy returns | n/a |
| Reboot | persistent rules reload with BFE; window before BFE is unverified | rules end |
| Explicit disable | rules removed | rules removed |
| Uninstall | refused while rules exist | refused while rules exist |

## Commands

```powershell
$g = 'C:\Program Files\Mihomo-Kill-Switch\MihomoAppGuard.exe'
& $g --status                 # any local user; no addresses in output
& $g --apply C:\path\policy.json   # elevated administrator
& $g --verify-now             # elevated
& $g --disable                # elevated; explicit user disable
& $g --emergency-remove       # elevated; works without the service; safe to repeat
& $g --uninstall-check        # exit 0 when no application rules remain
```

Add `--session` to talk to the tray-bound session host.

## Not covered (reported as such)

DNS through the Windows DNS Client when the separate option is off; delegated requests by unselected
process identities; browser ICE candidate address disclosure; ICMP/raw sockets
(unverified); boot window before BFE loads persistent filters and BFE interruption (unverified); flows
authorized before a commit depend on ALE reauthorization (guest matrix). The dedicated proxy runs as a child
of the LocalSystem service; running it under a less privileged account is a follow-up.

## Cleanup and rollback

1. Tray → App Protection → Disable, or `MihomoAppGuard.exe --disable`.
2. If the service is broken: `MihomoAppGuard.exe --emergency-remove` (repeatable). It stops the service
   (otherwise its self-heal would reinstall the rules), marks the policy disabled, and deletes product filters, the product sublayer and provider, and leftover prototype filters.
   Session-hosted rules end when their tray exits.
3. Check: `MihomoAppGuard.exe --uninstall-check` exits 0; `netsh wfp show filters` lists no product key.
4. Uninstall removes the service only if its registered command is the exact installed service binary, plus
   `app-policy.json`, `pending\` and `protected-run\` under `%ProgramData%\MihomoKillSwitch`. The user's
   protected proxy config is kept.
5. In a guest, revert to the snapshot if anything above fails.
