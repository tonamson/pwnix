# Pwnix — Mandatory Tor-Only Internet Target Egress Audit

- Date: 2026-12-24
- Baseline audited: `main@481cfb5` (U6 Task 1 merged; U6 Task 2 in progress)
- Policy: `docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`
- Scope: read-only code audit of every existing outbound Internet target/victim egress path against the operator-mandatory Tor-only fail-closed rule.

## Verdict

- **No Tor implementation exists yet in production code:** `internal/tor`, `internal/anon`, `pwnix-tor`, and `tor_unavailable` are not implemented; only plans/specs and one fake transport test in `internal/impactproof/m11_contract_test.go` exist.
- **No existing Internet-target path enforces Tor-only fail-closed egress.** Existing paths are direct (`net.Dialer`/`net.DefaultResolver`/`http.DefaultTransport`) or use `rtguard`/`rtnet` whose upstream dialers/resolvers are direct.
- Existing scope/SSRF/rate/credential controls are **not** Tor enforcement and must not be claimed as policy compliance.
- **Required immediate safety behavior until Tor is wired:** every public/Internet-target request must fail closed with structured `tor_unavailable` before DNS/socket creation; no direct/real-IP retry/fallback. Only explicitly operator-approved private/internal local lab segments are exempt.

## Critical / High gaps

| # | Path | Evidence (file:line) | Current behavior | Required change / owner |
|---|---|---|---|---|
| 1 | `rtguard` HTTP/CONNECT shared egress proxy | `internal/rtguard/server.go:81-85,378-399,1204,1374-1420,1450-1466`; `cmd/pwnixguard/main.go:47-70` | Direct default resolver/dialer; no Tor endpoint; production constructs no Tor config | Inject Tor-only dialer/resolver; refuse direct/forward without Tor (`tor_unavailable`); sentinel tests direct dialer/resolver never called (M11 Task 4/13 + U6 cert) |
| 2 | `rtnet` L3 gateway / DNS | `internal/rtnet/nftables.go:303-353,387-390`; `dnsserver.go:70-79,563`; `cmd/pwnixnet/main.go:313`; `toolexec/executor.go:1131-1157`; gateway manifests (`nmap_scan`, `naabu_scan`, `winrm_powershell`, etc.) | Direct masquerade forward + system DNS; gateway bypasses rtguard; no IPv6/Tor drop | Deny gateway/raw Internet targets; fail closed `tor_unavailable` until Tor-routed jump/private plane exists; only operator-classified private lab segments exempt (M11 Task 4/13, U6) |
| 3 | Sandbox Manager / toolexec network modes / containers | `toolexec/executor.go:1082-1158`; `sandbox/manager.go:1082-1152,1157-1184,860-869,905-930,1273-1308,1496-1504`; `sandbox/cloudrunner.go:374-407`; proxy manifests | Proxy/research/cloud via rtguard direct; no Tor enforcement; proxy containers get no loopback-only DNS (DNS leak possible) | Require Tor endpoint/profile before container creation; fail closed `tor_unavailable`; `ToolRunSpec.DNS=["127.0.0.1"]`; deny Internet gateway; private lab only explicit policy (M11 Task 3/4/13) |
| 4 | Generic sessions arbitrary Docker networks | `engine/session_job.go:320-372,537-617`; `runtime/dind.go:94-166,652-683`; `api/v2_sessions.go:94-120,227-238`; `runtime/runtime.go:90-119` | Session metadata networks not allowlisted; can use `host`/`bridge`/`rt-egress` or raw `SegmentID`; no DNS override | Apply mandatory egress policy to all sessions; allowlist only explicitly classified private-lab networks, otherwise Tor profile/network/DNS fail closed; add `WorkloadSpec.DNS`, reject arbitrary network names/gateway/L3 (M11 Task 7/13, U1/U3/PH) |
| 5 | In-process intel / web_search / web_fetch / CVE / curator / watcher | `internal/intel/http.go:380-393,429-476`; `webresearch.go:564-670,785-860`; `sources.go:12-23`; `inteltools/executor.go:214-265`; `cmd/pwnixw/main.go:458-466`; `api/intel.go:43-50` | Direct default resolver/dialer; `Proxy=nil`; public provider APIs | Mandatory Tor-aware transport/resolver; fail closed `tor_unavailable` before DNS/socket; sentinel tests for web_search/web_fetch/probes/CVE/curator jobs (M11 Task 4/13 + PH) |
| 6 | OAST clients (U5 + research adapter) | `internal/oast/service.go:95-99,244-335,740-745,841-846,1034-1080,1098`; `research/oast.go:1815-1864,1942-2025`; API private instance `api/server.go:207`, `api/oast.go:17-21` | Direct dialer/resolver; public HTTPS allowed | Tor transport/resolver mandatory; onion/approved endpoint policy; fail closed `tor_unavailable`/policy-not-configured before DNS/dial; single shared service (M11 Task 5/6/13) |
| 7 | Telegram notifications | `notify/telegram.go:45-59,352-397,505-515`; `notify/notifier.go:105-116`; `notify/service.go:769-813`; commands wiring | Direct default transport clone; no Tor | Tor-aware HTTP client/fail closed `tor_unavailable`; partner/anonymous local-notification suppress policy (M11 Task 7/13 + U8) |
| 8 | Repo GitCloner | `cmd/pwnixw/main.go:1510-1565`; `research/ingest.go:920-960,998-1054` | Host `git` exec inherits env; no mandatory Tor | Fail closed `tor_unavailable` for public/Internet host until Tor sandbox clone wired (Tor-only guard + loopback DNS); sentinel test (M11 Task 4/13 + PH) |
| 9 | GuardedDifferentialClient | `research/guardclient.go:632-669,764-792,831-910,914-941,1242-1308`; `cmd/pwnixw/main.go:1637-1740` | Preflight system DNS; proxy through direct rtguard/gateway | Tor-aware rtguard client + Tor resolver; reject gateway unless Tor-routed jump; fail closed `tor_unavailable`; sentinel tests (M11 Task 4/13 + U5) |
| 10 | Cryptoproof EVM/Solana/Bitcoin RPC | `cryptoproof/rpc.go:265-290,321-339`; `cmd/pwnixw/main.go:2006-2032`; `cmd/pwnixd/main.go:650-676`; adapters | Default direct HTTP transport; public HTTPS allowed | Wire Tor-only RPCFactory/HTTPClient; fail closed before client creation without Tor; sentinel/kill-switch tests (M11 Task 8/13 + V5) |
| 11 | LLM provider APIs / API probes | `providers/http.go:15-29,67-68`; adapters; `gateway/gateway.go:144-156`; `cmd/pwnixw/main.go:441`; `api/providers.go:336-363,799-820`; `cmd/pwnixval/main.go:38-39,117-139` | Direct default transport/dialer; no Tor | Tor-aware transport/fail closed `tor_unavailable` per policy disposition; remove direct probe path until Tor wired (M11/PH) |
| 12 | PoC replay `in_scope_target` | `poc/sandbox_executor.go:129-185`; `sandbox/poc.go:160-230` | rtguard proxy direct upstream; no Tor | Tor-only guard; fail closed `tor_unavailable` before container; loopback DNS; sentinel (M11 Task 4/13 + U4) |
| 13 | `cmd/pwnix-fetch` | `cmd/pwnix-fetch/main.go:43-56` | ProxyFromEnvironment; **direct fallback if proxy env absent** | Require mandatory proxy/Tor config; refuse direct (`tor_unavailable`); sentinel with proxy unset (M11 Task 4 + U6) |
| 14 | API-side intel/provider probes | `api/intel.go:43-50,924-928`; `cmd/pwnixd/main.go:387-388` | Direct in rtd | Disable or route Tor-only/fail closed `tor_unavailable` until Tor wired (M11/PH) |

## Medium / Low and classification notes

- **Pivot routes (`services/pivot.go:178-220,240-260,140-180`)**: pushes rtnet allow rules; ensure segments are exclusively operator-marked private lab; deny public/Internet CIDRs or route only through Tor jump; fail closed before policy push.
- **Research sandbox/lab runner/internal networks (`research/sandbox.go:581-611`, `sandbox/labrunner.go:42-110`, `sandbox/netguard.go:414-560`, `sandbox/l2.go:24-90`, `sandbox/mitmruntime.go:173-205`, `iaplab`, `labfixtures`, `owasplab`, cryptoproof lab)**: currently isolated/private; require explicit operator policy classification proving private scope and runtime check never resolves to public Internet; do not reuse exemption for public targets.
- **Cloud broker/provider (`cloud/provider.go:49-89`, `cloud/cleanup.go:65-90`, `toolexec/executor_m7.go:630-660`, `cloudtools/catalog.go:20-40`)**: current fake provider loopback-only; real provider/cloud/OSINT endpoints must be Tor-only, fail closed `tor_unavailable` when absent.
- **Impact planner/verify/chain/LLM (`impactplanner/planner.go:278-297`, `cmd/pwnixd/main.go:360-375`, `impactmax/benchmark.go:875-894`)**: no external network in verify/chain; future wired LLM/cloud probes must use Tor-only transport or private-lab validation; tighten `PWNIX_LAB_CLOUD_ENDPOINT` private/Tor.
- **Desktop/browser (`desktoptools/cdp.go:89-100,224-380`, `native.go:180-186`)**: loopback-only; future browser runtime must enforce Tor proxy/WebRTC off/loopback DNS (M11 Task 5).
- **Control-plane/build (`dind/client.go:69-120,320-345`, `sandbox/manager.go:772-855`, `rlenv/lab_reset_compose.go:229-246`, `cmd/pwnixval`)**: not target egress; keep outside target policy but document separation and prevent host-network/Internet-target routing bypass.

## Existing controls that are NOT Tor compliance

- `rtguard` scope/auth/private-IP/rate/redirect fail-closed; `rtnet` policy/CIDR/DNS validation; `intel` SSRF/private/redirect/caps; OAST URL/SSRF validation; sandbox internal/offline networks; lab fixture loopback/RFC1918 restrictions; cloud no-dial sentinels.
- All these constrain scope/fail-closed behavior but upstream resolution/dial remains direct or unguarded; none enforces Tor or `tor_unavailable`.

## Recommended sequencing (no task-count inflation)

1. **Immediate safety:** add single `tor_unavailable` fail-closed path in `rtguard`, `rtnet`, and every in-process client before DNS/socket when target resolves to public/Internet; keep explicit private lab segments only by operator policy.
2. **M11 Task 2/3/4/13 primary:** `internal/tor` + `pwnix-tor` + Tor-aware `rtguard` dialer/resolver; wire `cmd/pwnixguard`/`pwnixw`/`pwnixd`; deny gateway/direct Internet; sentinel/kill-switch/IPv6/DNS-via-Tor tests.
3. **M11 Task 4/7/13:** apply policy to all tools/sessions/sandboxes; loopback-only DNS; network allowlist; Telegram/OAST/VM clients Tor-only.
4. **M11 Task 5/6/8/13 + PH:** OAST/research clients, cryptoproof RPC, intel/web/CVE/curator, GitCloner, providers/API probes; fail closed until Tor wired; real-IP redaction/leak tests.
5. **U6 Task 8/12 + Production Hardening certification:** include Tor direct-dial sentinel, `tor_unavailable` kill-switch, DNS/IPv6/real-IP redaction gates in security/certification matrices and acceptance reports.

Overall effort: **XL** (final M11 Tor infrastructure + broad client rewiring + certification tests), with immediate fail-closed safety changes prioritized.
