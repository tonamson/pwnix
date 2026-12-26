# Pwnix M8 Recon Pack

The recon pack adds passive and active web-recon tooling behind the same
digest-pinned, scope-checked, approval-gated sandbox contract used by the rest
of Pwnix. Every Internet-target request is subject to the mandatory Tor-only
egress policy (see `docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`):
public/Internet resolution forces the shared Tor proxy chain and fails closed
`tor_unavailable` when Tor is unhealthy — never a direct/real-IP fallback. Only
explicitly private/internal lab segments are exempt.

See also: [CVE research](cve-research.md), [tool packs](tool-packs.md),
[digest pinning](digest-pinning.md), [operator runbook](operator-runbook.md),
[tool-library approval matrix](../research/tool-library-approval-matrix.md),
[red-team tool inventory](../research/redteam-tool-inventory.md).

## 1. Tool matrix

| Tool | Pack | Class | Risk | Approval class | Network mode | Image | License | Parser |
|------|------|-------|------|----------------|--------------|-------|---------|--------|
| `subfinder` | web-mvp | passive | low | recon | research | pwnix-tools-web:local | MIT | JSONL hosts |
| `dnsx` | web-mvp | passive | low | recon | gateway | pwnix-tools-web:local | MIT | JSONL records |
| `httpx` | web-mvp | active | medium | web_scan | proxy | pwnix-tools-web:local | MIT | JSONL probes |
| `katana` | web-mvp | active | medium | web_scan | proxy | pwnix-tools-web:local | MIT | JSONL crawl |
| `gau` | web-mvp | passive | low | recon | research | pwnix-tools-web:local | MIT | line URLs |
| `ffuf` | web-mvp | active | high | web_scan | proxy | pwnix-tools-web:local | MIT | ffuf JSON |
| `nuclei` | web-mvp | active | high | web_scan | proxy | pwnix-tools-web:local | MIT | JSONL findings |
| `sqlmap` | web-mvp | active | high | exploit | proxy | pwnix-tools-web-gpl:local | GPL-2.0 | detection JSON |
| `dns_axfr` | recon-ext | active | high | scan | gateway | pwnix-tools-web:local | MPL-2.0 | zone records |
| `pcap_analyze` | recon-ext | passive | medium | scan | offline | pwnix-tools-pcap:local | GPL-2.0-or-later | tshark JSON |
| `osint_lookup` (internal) | recon-ext | passive | low/medium | recon | research | — (control-plane) | per provider ToS | OSINT records |

### Verified licenses / notes

- `subfinder`, `dnsx`, `httpx`, `katana`, `gau`, `ffuf`, `nuclei`: **MIT** —
  projectdiscovery / lc / ffuf; internal build only, not redistributed.
- `sqlmap`: `sqlmapproject/sqlmap GPL-2.0; internal-only, not redistributed;
  detection-only fixed flags` — ships in the separate `pwnix-tools-web-gpl:local`
  image so GPL code is never linked into the MIT image.
- `dns_axfr`: `bind-tools dig MPL-2.0; internal build only, not redistributed`.
- `pcap_analyze`: `wireshark/tshark GPL-2.0-or-later; internal-only, not
  redistributed; offline read-only analysis only`.
- curated nuclei templates: **MIT**; pinned bundle (archive SHA256
  `a589b1e440feedc24f824f4ad92ea1063253dfa379920d06d90689f2fbdf5a9f`), no auto-update.

### Documented skip — `cve_bin_scan`

`cve_bin_scan` has **no manifest** and is intentionally not bundled (M2b skip,
mirrored from [cve-research.md](cve-research.md)): `cve_bin_scan`
(ossf/cve-bin-tool, GPL-3.0, PyPI 3.4) is not bundled or manifested because its
installation pulls a large unpinned transitive Python dependency tree (aiohttp,
plotly, gsutil, xmlschema, …) and requires a downloaded CVE database, so it
cannot be built reproducibly from a digest-pinned base + pinned checksums. Use
`tech_to_cve` / `cve_search` / `cve_enrich` or `trivy_scan` / `osv_scanner`
instead. It is removed from the Planner prompt and tool inventory.

## 2. Pinned images and lazy build

| Image | Dockerfile | Verified (M8 Task 2, 2026-12-25, host Docker build + smoke) |
|-------|-----------|--------------------------------------------------------------|
| `pwnix-tools-web:local` | `docker/recon-web.Dockerfile` | subfinder 2.17.0, dnsx 1.3.1, httpx 1.13.1, katana 1.9.0, gau 2.2.4, ffuf 2.3.0, nuclei 3.11.1, dig 9.20.30, 6084 curated nuclei templates, `checksums.sha256` |
| `pwnix-tools-web-gpl:local` | `docker/recon-web-gpl.Dockerfile` | sqlmap 1.10 (`--version`), python3 3.12.16 |
| `pwnix-tools-pcap:local` | `docker/recon-pcap.Dockerfile` | tshark 4.4.7 (pinned Alpine 3.22 `tshark=4.4.7-r0`) |

Images build lazily: set `PWNIX_TOOLS_BUILD_LIVE=1` and the sandbox
`EnsureToolImage` builds from the digest-pinned Dockerfile on first use; U6
`scripts/verify-image-pins.sh` validates the pin manifest
(`internal/hardening/pins.go`). **Skip policy:** a manifest is retained only
when its image is build/pin-verified; otherwise the manifest is omitted and a
capability-skip record plus a capability test document the gap. All three recon
images built and smoke-verified, so no image is currently skipped.

## 3. Argv, flags, schemas, parsers

- Every tool uses a **fixed argv builder** with an allowlisted flag set and a
  strict input schema (`additionalProperties:false`). Output is parsed by a
  registered parser and scope-filtered before it reaches the model.
- **`sqlmap` forbidden flags** (asserted never emitted): `--os-*`, `--file-*`,
  `--dump`, `--sql-*`, `--tamper`, `--eval`, `--priv-esc`. Detection-only: the
  builder emits a fixed safe argv and rejects any attempt to inject these.
- Staged inputs/data: content-discovery wordlists `dir-small` / `dir-medium`
  staged read-only under `/work/data/`; `ffuf`/`nuclei` targets staged at
  `/work/input/targets.txt`; `pcap_analyze` reads `/work/input/capture.pcap`
  read-only. Outputs collected from `/work/out/` and parsed under the tool key.
- Rate/concurrency clamps and bounded request budgets apply to all active tools.

### Curated nuclei templates

Templates ship as a pinned archive (SHA256 above) with a **group allowlist**
(`cves`, `exposures`, `takeover`); runtime always sets `-duc -ni
-no-interactsh` (no auto-update, no interactsh/OOB), forbidden protocols and
out-of-band interaction are rejected. The `takeover` group is used for subdomain
takeover detection against in-scope hosts only.

## 4. Gateway tools (`dnsx`, `dns_axfr`) and segments

`dnsx` and `dns_axfr` require the L3 gateway: `l3_gateway_enabled=true`, an
explicit in-scope port 53 rule, and domain (+ nameserver for AXFR) targets in
scope. Post-U6 gateway segments are prepared through `GatewayController`
(`EnsureL3Segment` / `EnsureL3Network` / `PrepareGateway` / `PushSegmentPolicy`)
plus the M8 additive `PrepareGatewayTargets` for multi-target `dnsx`. A
multi-domain `dnsx` push for one segment preserves other segments and
engagements. Fail-closed reasons: `gateway_segment_required` (missing/ambiguous
segment) and `multi_target_gateway_unsupported`. TCP/UDP port 53 only; no
`NET_RAW`. The approval hash changes with segment, ports, targets and L3 caps.

`pcap_analyze` is **offline / read-only**: no proxy, no live capture, internal
network only; it analyzes a provided capture artifact and never captures packets.

## 5. OSINT providers

Five passive OSINT provider kinds extend the existing intel framework
(`intel_providers` / `intel_cache` / `intel_quota`) — **no migration**:
`crtsh`, `urlscan`, `shodan`, `censys`, `securitytrails`.

- **Auth / key formats:** `crtsh` none; `urlscan` optional `api-key`; `shodan`
  query key (redacted, never logged); `censys` combined key `api_id:api_secret`
  (verified base `https://search.censys.io`, path `/api/v2/hosts/search`, sent as
  `Authorization: Basic base64(api_id:api_secret)`); `securitytrails` `APIKEY`
  header. Keys are **encrypted at rest** and decrypted only in control-plane
  `rtw` lookups / `rtd` operator probe — never in the sandbox, logs or artifacts.
- **Provider `BaseURL` override** is honored in both `OSINTLookup` and
  `ProbeProvider`; host allowlist = provider host.
- **Cache / quota:** results carry `Cached` and `Stale` flags (first call
  `Cached=false`, repeat `Cached=true` with no upstream hit, stale-on-error
  `Cached=true, Stale=true`); quota via the shared intel quota path.
- **Scope + passive-token policy** is enforced on **both** the legacy
  `policy.Evaluate` and post-U6 `policy.EvaluateToolV2` paths, in both
  `risk_based` and strict modes: a lookup is denied unless the exact
  `osint:<provider>` token is listed in `PassiveSourcesEnabled` (missing token
  denies even in strict mode). Approval matrix: `crtsh`/`urlscan` low, auto only
  with the exact passive token; `shodan`/`censys`/`securitytrails` medium,
  **require approval even in lab**. Pack-allowlist denial wins. Changing
  provider/domain/limit invalidates the approval hash.
- OSINT outputs are **untrusted** JSON (bounded, redacted, ≤64 KiB). The
  `osint_lookup` internal tool (roles `recon`, `analyst`) emits audit events
  `osint_lookup_requested` / `osint_lookup_completed` / `osint_lookup_failed`
  with payload `{provider, domain, status, cached, stale}` — never keys or raw
  results; audit append failure fails closed; no sandbox call.
- **UI:** the five kinds appear in `/settings/cve-research` with EN/VI labels,
  default base-URL hints, and the Censys `api_id:api_secret` key hint
  (write-only key, masked `****`).

## 6. Planner / worker tool-spec synchronization

The Planner prompt's available-tool list and node validation are driven from the
**callable catalog + shared internal-tool registry**, not a hardcoded list:

- `engine.toolInventoryForPlanner()` builds `[]agents.PlannerToolAvailability`
  from `toolSpecsForRole(role)` across **every** `agents.WorkerRoles()` role:
  `recon`, `analyst`, `exploit`, `verifier`, `lab_replay`, `rea_analyst`, and the
  U5 roles `code_analyst`, `vuln_researcher`, `exploit_dev`, `poc_verifier`.
- The inventory is the union of catalog manifests (incl. this recon pack) and
  registered internal tools: M6 `payload_lookup`/`interactsh_poll`, M7
  `lab_service_*`, U5 research tools (`source_*`), U8 registered tools, and M8
  `osint_lookup`. Supervisor-only `run_playbook` is **excluded** from the worker
  inventory (and listed by `/api/v1/tools`).
- Internal tools are registered idempotently in **both** contexts via
  `engine.EnsureInternalToolsRegistered()` — the `rtw` engine (`engine.New`) and
  the `rtd` API deps (`cmd/pwnixd buildAPIDeps`) — alongside package `init()`,
  with no duplicate registrations.
- `agents.ValidatePlanTools(plan, tools)` rejects a `tool_intent` name not in the
  inventory, and a tool not permitted for the node's `agent_role`, before any DAG
  mutation. Empty intent is allowed; duplicates are idempotent; an empty
  inventory fails closed on any non-empty intent.
- U2 playbook `allowed_tools_json` node-scoped filtering, U5 `ResearchTools`
  dispatch, and the U2/U8 planner prompt (chain-building) guidance are all
  preserved. `cve_bin_scan` is absent from the prompt and inventory. M8 extends
  the policy pack/class validation additively (`web-mvp`, `recon-ext`, passive
  tokens) with the legacy path unchanged.

## 7. Harness runbooks

- **Race:** `scripts/race-tests.sh` runs `go test -race -count=1` in the
  profile-gated `gotool-race` compose service (CGO_ENABLED=1, pinned
  `docker/gotool-race.Dockerfile`); default focused concurrency-prone package
  set, `--full` for `./...`, `--run REGEX` to scope. Contract:
  `internal/recon/harness_race_test.go` (`TestRaceProfileContracts`).
- **CI:** `.github/workflows/ci.yml` runs only `bash scripts/ci-docker.sh`
  (Docker-only: Go build/gofmt/vet/test, race suite, web `npm ci`/test/build with
  config restore, security scan, rebuild). No host Go/Node toolchain.
- **Eval:** `scripts/recon-pack-eval.sh` (deterministic fixture by default; live
  bounded eval under `PWNIX_LAB_WEB=1` against private lab targets only) — wired
  by M8 Task 12.
- **Lab smoke:** `PWNIX_M8_LAB_SMOKE=1 ./scripts/m8-lab-smoke.sh` runs a guarded,
  Docker-only smoke against the private lab (Juice Shop at `172.31.240.10:3000`);
  unset env prints an explicit SKIP and exits 0 — wired by M8 Task 9. No external
  hosts, bounded requests.
- Acceptance report: `docs/superpowers/reports/2026-12-25-pwnix-m8-recon-acceptance.md`
  (M8 Task 14). Truthful skips only — a skipped/unsupported check is reported as
  SKIP, never as PASS.

## 8. Non-goals / limitations

Explicitly out of scope for the M8 recon pack (deferred): Kubernetes / K8s recon,
Entra / identity recon, mobile recon, embeddings-based ranking, vision models,
live packet capture, and raw SYN / raw-socket scanning (no `NET_RAW`).

Limitations: gateway tools (`dnsx`, `dns_axfr`) need explicit in-scope port-53
rules and an enabled L3 gateway; passive OSINT provider availability and ToS vary
and cost is **not tracked** (`cost_usd:null`); there is **no live lab** in the
default test suite (fakes/fixtures only); live eval/smoke are guarded and record
truthful skip/blocked reasons when the environment cannot support dind / L3 /
images / lab-web.

## 9. Troubleshooting

- **Missing image / pin failure:** run `scripts/verify-image-pins.sh`; set
  `PWNIX_TOOLS_BUILD_LIVE=1` to build lazily; confirm the pinned Dockerfile
  digest in `internal/hardening/pins.go`.
- **Template curation failure:** verify the nuclei allowlist archive SHA256; the
  runtime rejects forbidden protocols / OOB and never auto-updates.
- **Provider key / disabled row:** OSINT requires an enabled provider row of the
  kind; missing/disabled → `ErrSourceDisabled`; missing required key → sanitized
  error before any request.
- **Gateway disabled / missing ports:** enable the L3 gateway and add an explicit
  port-53 scope rule; `gateway_segment_required` / `multi_target_gateway_unsupported`
  indicate a missing/ambiguous or unsupported multi-target segment.
- **Scope deny:** the target domain/URL must satisfy the engagement scope matcher
  (exclude wins) before approval and before any container runs.
- **Approval hash / expiry:** changing args, domain, provider, image, ports,
  segment or L3 caps invalidates the approval; request → approve → consume →
  replay is rejected.
- **Offline pcap missing image:** `pcap_analyze` needs `pwnix-tools-pcap:local`;
  it is offline/read-only and never captures live traffic.
- **Race / CI failures:** re-run `scripts/race-tests.sh` focused; fix races with
  tests (never downgrade); CI failures propagate from `scripts/ci-docker.sh`.

## Related guides

- [Attack coverage and M9 assigned-target validation](attack-coverage.md)
