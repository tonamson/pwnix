# Pwnix M8 Recon MVP Pack & Harness Closeout — Acceptance Report

Date (UTC): 2026-12-25
Scope: M8 Tasks 1–14 (baseline task counts 14/14). Combined scope with A1–A8 + H1–H10 unchanged by this milestone.

## Environment

- Host: macOS Darwin 25.6.0 arm64 (product version 26.6.2).
- Docker Engine 29.10.1 (client and server), Docker-only test/build execution serialized with `.superpowers/sdd/supervisor/docker_lock.sh`.
- Go toolchain: `go version go1.26.12 linux/arm64` inside the digest-pinned `rt-research-gotool:latest` container with persistent caches `rt-research-go-mod:/go/pkg/mod` and `rt-research-go-build:/root/.cache/go-build`, `CGO_ENABLED=0`, `--network none`.
- Web toolchain: Node v24.24.0 / npm 11.21.3 inside `node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f`.
- Git base: `origin/main` `92dd011` (after W4/W5 + M8 T9/T12 merges). M8 merge range on `main`: T1 `b24c64f`, T2 `b7a5eb0`, T3 `192c6cb`, T4 `10078ae`, T6 `4ca31bd`, T7 `4290888`, T11 (Claude), T5 `86a480c`, T8 `6d588ad`, T13 `8b7ccee`, T10 `862133c`, T9 `db43096` / merge `9fd52ec`, T12 `bfeaa79` / merge `83ff568`. T14 acceptance report and `internal/recon/closeout_test.go` are committed in the T14 commit that adds this report (branch `task/m8-t14`).
- Tor-only Internet target egress policy: all M8 tests use fakes/fixtures/private lab scope only; no real Internet target traffic or real IP was used. Guarded live lab smoke/eval were not run (truthful skips below).

## Commands & Results

| Command | Result | Evidence |
|---|---|---|
| `bash -n scripts/*.sh && go build ./... && go vet ./... && test -z "$(gofmt -l .)" && go test ./internal/... ./cmd/... -count=1 -timeout 30m` in `rt-research-gotool:latest` (Docker lock, `--network none`, shared caches) | PASS, exit 0 | 2026-12-25T10:28:04Z → 10:32:45Z (281s); 103 `ok` packages + 4 `[no test files]`; 0 FAIL |
| `./scripts/verify-image-pins.sh` with `PWNIX_GOTOOL_IMAGE=rt-research-gotool:latest`, `PWNIX_GOTOOL_MOD_VOLUME=rt-research-go-mod`, `PWNIX_GOTOOL_BUILD_VOLUME=rt-research-go-build` | PASS | `ok pwnix/internal/hardening 10.999s`; all repository image pins, embedded Dockerfile sync, compose/script references and canonical image manifest entries verified |
| `./scripts/race-tests.sh` via `DOCKER_LOCK` wrapper (default focused 13-package `gotool-race` set) | PASS, exit 0 | 2026-12-25T10:52:36Z → 11:11:00Z (1104s); `RESULT: PASS (packages=13, tests=1086, exit=0)`; 1086 passed, 0 failed, 20 truthful skips, 0 DATA RACE |
| Web: `node --test` suite + static export build in pinned Node container with fresh temporary `node_modules` volume | PASS, exit 0 | `npm ci --no-audit --no-fund && npm test && npm run build`: 379 tests, 376 pass, 0 fail, 3 skipped; static export succeeded; `web/tsconfig.json`/`web/next-env.d.ts` restored and generated output removed; temporary volume deleted |
| `./scripts/recon-pack-eval.sh` | PASS deterministic; live SKIP | `ok pwnix/internal/research 0.623s`; `[recon-pack-eval] SKIP: PWNIX_LAB_WEB not set; live lab-web recon eval skipped (deterministic passed)` |
| `./scripts/m8-lab-smoke.sh` (guarded env unset) | PASS static checks; live SKIP, exit 0 | `[m8-lab-smoke] PASS: compose config valid (default + dind + lab profiles)`; `[m8-lab-smoke] SKIP: PWNIX_M8_LAB_SMOKE not set; live M8 lab smoke skipped (static checks ran)` |
| `./scripts/ci-docker.sh` | NOT run end-to-end (recorded blocker, not claimed pass) | Full script performs per-project image builds (gotool/gotool-race/rtw/rtd), full Go suite, race suite, web `npm ci`/test/build, security scan and rtd rebuild. Equivalent components were executed individually above (Go full suite, race focused suite, web test+build with fresh npm ci), `bash -n scripts/*.sh` passed, and CI contract tests (`internal/ops/ci_contract_test.go`) passed inside the full Go suite. The end-to-end wrapper was not run to avoid rebuilding project-scoped images and repeat a 18-minute race run in this environment. |
| `./scripts/run-certification.sh --quick` | Optional, NOT run (truthful skip) | Optional per plan; U6 certification unchanged; M8 image pins are covered by `verify-image-pins.sh` and hardening pin tests. |
| `git status --short` before commit | Clean | No `.commandcode/`, `.superpowers/`, generated `web/out`/`web/.next`/`tsconfig.tsbuildinfo`, or secrets staged |

Truthful skips and adaptations recorded:
- Race skipped tests (20) are all environment-gated: 4 `cryptoproof/lab` (`PWNIX_CRYPTO_LAB` unset), 1 `internal/recon` `TestM8LabSmoke` (`PWNIX_M8_LAB_SMOKE` unset), 15 `internal/sandbox` live dind/image/OAST/REA/cloud/POC/APT integration checks (`PWNIX_TOOLS_BUILD_LIVE`, `PWNIX_DIND_IMAGE_BUILD`, `PWNIX_DIND_INTEGRATION`, `PWNIX_LAB_POC_LIVE`, `PWNIX_V4_LIVE`, `PWNIX_M7_LAB_SMOKE`, `PWNIX_ARGV_GATE_DOCKER` unset).
- Race scope: default focused package set (`queue`, `approval`, `cryptoproof/...`, `verify`, `recon`, `scope`, `rtnet`, `intel`, `sandbox`); the migration-heavy store/api/engine/toolexec giants remain behind `--full`/explicit package args (documented T10 fast-default redesign) and were not run under `-race` in T14.
- Web shared `rt-research-web-node-modules` and `pwnix_web-node-modules` volumes were stale (missing `@xyflow/react` and `tailwind-merge`); the verification used a fresh temporary node_modules volume with `npm ci` and removed it afterwards. No web source code was changed by M8 T14.
- Playwright browser smoke was not run (`PWNIX_WEB_BROWSER_SMOKE` unset); the M8 T8 browser spec is env-gated and truthfully skips when unset. No M8 web UI change was introduced in T14.
- Guarded live lab checks were not run: `PWNIX_M8_LAB_SMOKE=1 ./scripts/m8-lab-smoke.sh` was not enabled (no running dind + Juice Shop lab stack in this environment) and `PWNIX_LAB_WEB=1` live lab-web evaluation was not enabled (no configured private lab-web target list). Both wrapper scripts emitted explicit SKIP messages and exit 0 after static/deterministic checks.

## Image Pins & Skips

Verified pins (resolved and host-build/smoke verified in M8 Task 2; canonical entries in `internal/hardening/pins.go`; re-verified by `./scripts/verify-image-pins.sh` in T14):

| Image | Contents | License notes |
|---|---|---|
| `pwnix-tools-web:local` | subfinder 2.17.0, dnsx 1.3.1, httpx 1.13.1, katana 1.9.0, gau 2.2.4, ffuf 2.3.0, nuclei 3.11.1, bind-tools 9.20.30-r0 (dig), unzip 6.0-r15, python3 3.12.16-r0, curated nuclei-templates v10.5.4 (commit `e7a2f7f0…`, archive SHA-256 `a589b1e4…`, 6084 clean templates) | subfinder/dnsx/httpx/katana/gau/ffuf/nuclei MIT; bind-tools dig MPL-2.0; nuclei templates MIT |
| `pwnix-tools-web-gpl:local` | sqlmap 1.10 | sqlmapproject/sqlmap GPL-2.0, internal-only, not redistributed; detection-only fixed flags |
| `pwnix-tools-pcap:local` | tshark 4.4.7-r0 (Alpine package `tshark`) | wireshark/tshark GPL-2.0-or-later, internal-only, not redistributed; offline read-only analysis |

- All three images use the digest-pinned `alpine:3.22` base and lazy build registration (`internal/sandbox/reconweb.go`); no `latest` tags or unpinned downloads.
- `TestReconImageBuildLive` is a truthful SKIP in the default suite (`PWNIX_TOOLS_BUILD_LIVE` unset); Task 2 recorded host Docker builds and smokes verified for all three images (sqlmap 1.10, tshark 4.4.7, 6084 curated templates with checksums manifest).
- Documented skip: `cve_bin_scan` has no manifest and no image; reason recorded in `internal/recon/capabilities.go` and `docs/guides/recon-pack.md` (GPL-3.0 `cve-bin-tool`, unpinned transitive Python dependency tree and downloaded CVE database; use `tech_to_cve`/`cve_search`/`cve_enrich` or `trivy_scan`/`osv_scanner`).
- No pcap image skip: `pwnix-tools-pcap:local` and the `pcap_analyze` manifest are present and covered by pin tests.

## Recon Pack Tool/Skip Summary

- 10 strict M8 manifests: `subfinder`, `dnsx`, `httpx`, `katana`, `gau` (pack `web-mvp`), `ffuf`, `nuclei`, `sqlmap` (pack `web-mvp`), `dns_axfr`, `pcap_analyze` (pack `recon-ext`), plus internal tool `osint_lookup`. Every manifest is strict-schema (`additionalProperties:false`), carries `license`/`license_note`/`approval_class`/`action_classes`/`sandbox_limits`/`attack_technique_ids`, role allowlists and fixed-argv builders; forbidden sqlmap flags (`--os-*`, `--file-*`, `--dump*`, `--sql-*`, `--tamper`, `--eval`, `--priv-esc`, `--forms`, `--crawl`, enumeration flags) are rejected and never emitted (T9 forbidden-flag matrix passes).
- Scope/rate/approval policy: legacy `policy.Evaluate` and v2 `policy.EvaluateToolV2` paths enforce passive tokens (`subfinder`/`gau`/`dnsx`/`osint:<provider>`) exactly, medium/high approval, strict mode step-up for all, pack allowlist denial precedence, and `RequiresApproval` for intrusive tools. `policy_m8_test.go` and T9 engine/toolexec security tests pass.
- Gateway `dnsx`/`dns_axfr`: per-segment L3 policy via post-U6 `GatewayController.PrepareGateway`/`PrepareGatewayTargets` + `PushSegmentPolicy`/`AuditSince`; multi-target `dnsx` pushes one combined segment policy preserving other segments and engagements; missing/ambiguous segment fails closed `gateway_segment_required`; multi-target against a single-target-only controller fails closed `multi_target_gateway_unsupported`; resolved metadata/loopback/link-local/unspecified addresses are denied before containers; explicit port-53 scope rules are required (T9 e2e uses real rtnet AdminClient/AdminHandler with two engagements and per-segment push isolation).
- T9 integration/security e2e: all 10 recon tools and `osint_lookup` exercised through the real engine worker + `toolexec.Executor` with fake sandbox/rtguard; fake-LLM run pauses for approval, resumes, completes; planner inventory is dynamically generated; scope denials occur before approval/container; offline `pcap_analyze` has no proxy and uses the offline network; research tools use the isolated research network/allowlist; proxy tools use the engagement proxy; sqlmap runtime proxy token is redacted in stored/proposed argv and substituted only at runtime; approval invalidation on changed args/scope/image digest and denied approvals are verified; no proxy/admin secret appears in events, approvals, artifacts or API responses.
- API security T9: `/api/v1/tools` requires auth and lists the 10 M8 manifests, `osint_lookup`, `payload_lookup`, `interactsh_poll`, `run_playbook`, `source_search` and `lab_service_*` with non-empty `pack`/`class`/`risk`/`network_mode`/`approval_class` metadata; OSINT provider keys are encrypted, masked and never returned; responses contain no raw HTML; errors are structured and sanitized.
- Bounded defect fixes delivered with T9/T14: embedded planner skill no longer advertises stale `cve_bin_scan` (T5 takeover, IAP context tar refreshed deterministically); manifest `allowed_roles` is enforced at worker dispatch for planner/reporter/supervisor and wrong worker roles; `/api/v1/tools` exposes conservative static metadata for argument-dependent internal specs (`lab_service_*`) without changing ToolMatrix availability.

## OSINT

- Five provider kinds added through the existing encrypted intel framework with no migration: `crtsh`, `urlscan`, `shodan`, `censys` (`api_id:api_secret`), `securitytrails`; provider rows reuse `intel_providers`/`intel_cache`/`intel_quota` and encrypted API keys (`secrets.Sealer`).
- `Service.OSINTLookup` honors provider `BaseURL` override in lookup and probe, dedupes/sorts/bounds records, sanitizes errors without key echo, requires enabled provider rows and keys for shodan/censys/securitytrails, ignores CVE `enabled_sources_json`, and reports `Cached`/`Stale` flags from cache helpers.
- `osint_lookup` internal tool is registered in the shared registry (roles recon/analyst, gated, conservative PolicyMeta), uses shared approvals/canonical hash, scope + passive token enforcement on legacy and v2 paths, audit events `osint_lookup_requested`/`completed`/`failed` with `provider`/`domain`/`status`/`cached`/`stale` and `RunID`/`NodeID`; T9 verifies cached=true and stale=true audit payloads and that the sandbox is never touched.
- Settings UI (M8 T8, Claude) exposes the five kinds EN/VI with Censys key hint; browser spec is env-gated and was not run (truthful SKIP on `PWNIX_WEB_BROWSER_SMOKE` unset). API provider CRUD/test tests pass with key redaction and encrypted storage (T14 full Go suite).

## Planner Sync

- `toolInventoryForPlanner()` derives the planner inventory from `toolSpecsForRole(role)` across all 10 post-U6 worker roles (`recon`, `analyst`, `exploit`, `verifier`, `lab_replay`, `rea_analyst`, `code_analyst`, `vuln_researcher`, `exploit_dev`, `poc_verifier`) plus registered internal tools; `PlannerRequest.AvailableTools` renders the role-grouped "Available tools" prompt section and `agents.ValidatePlanTools` rejects unknown tools and wrong-role intents before DAG mutation.
- `EnsureInternalToolsRegistered()` is idempotent and invoked by the `rtw` engine (`engine.New`) and `rtd` API deps (`cmd/pwnixd buildAPIDeps`) alongside package init; `/api/v1/tools` lists the registry internal tools with complete metadata.
- `cve_bin_scan` is absent from the planner prompt and inventory (embedded planner skill corrected in T9; `TestM8ReconEngineE2EPlannerInventoryAndApprovalResume` asserts absence). The prompt preserves U8 gadget/exploit chain guidance, Supervisor context, U2 playbook filtering, U5 research-tool dispatch and U5 role tools; `TestToolInventoryForPlanner` and `TestM8ReconEngineRoleAllowlistRejectsWrongRoles` pass.
- M7 `lab_service_*` specs expose conservative static metadata (`Pack: phase3`, `Class: phase3`) for `/api/v1/tools` listing while ToolMatrix keeps them unavailable until invocation arguments resolve.

## Race Results

- Command: `DOCKER_LOCK=.../docker_lock.sh ./scripts/race-tests.sh` (profile-gated `gotool-race`, `go test -race -count=1 -json`, default focused package set; Docker lock serialized).
- Result: PASS, exit 0, `packages=13 tests=1086`, 1086 passed, 0 failed, 20 skipped, 0 `DATA RACE` found. Duration 2026-12-25T10:52:36Z → 11:11:00Z (1104s).
- Per-package: `queue` 7 pass; `approval` 9; `cryptoproof` 36; `cryptoproof/bitcoin` 7; `cryptoproof/evm` 16; `cryptoproof/lab` 18 pass + 4 skip; `cryptoproof/solana` 7; `verify` 25; `recon` 21 pass + 1 skip (`TestM8LabSmoke`); `scope` 111; `rtnet` 138; `intel` 277; `sandbox` 394 pass + 15 skip.
- Skips are truthful environment gates listed under Commands & Results (crypto lab, M8 guarded lab smoke, live dind/image/OAST/REA/cloud/POC/APT checks). `--full` (`./...`) was not run under `-race`; the migration-heavy store/api/engine/toolexec packages remain covered by `--full` or explicit package args per the documented T10 fast-default scope.

## CI Script Result

- `.github/workflows/ci.yml` and `scripts/ci-docker.sh` exist from M8 T11 (Claude) and their contract tests (`TestCIWorkflowContract`, `TestCIScriptContract`) pass in the full Go suite; `bash -n scripts/*.sh` passed in T14.
- `./scripts/ci-docker.sh` was NOT run end-to-end in T14. Recorded blocker/limitation: it performs per-project image builds (gotool/gotool-race/rtw/rtd), the full Go suite, the race suite, web `npm ci`/test/build, security scan and an rtd rebuild; its component gates were run individually above (Go full suite 103 ok, focused race 1086 tests, web `npm ci` + 379 tests + static export build) and the wrapper was not repeated to avoid rebuilding project-scoped images and re-running the 18-minute race suite. This is recorded as not run, not as a pass.

## Evaluation Metrics

| Field | Deterministic fixture `web-mvp-min` | Gated live lab-web |
|---|---|---|
| status | passed | skipped |
| skip_reason | empty | `PWNIX_LAB_WEB_not_enabled` (script: `PWNIX_LAB_WEB not set`; guarded live test truthful SKIP) |
| fixture | `web-mvp-min` | `lab-web` |
| gated | false | true |
| targets_evaluated | 1 | 0 |
| endpoints detected | 3 | 0 |
| info detected | 3 | 0 |
| tech detected | 3 | 0 |
| verified findings | 2 | 0 |
| false positives | 0 | 0 |
| approval checks passed | true | false |
| scope checks passed | true | false |
| rate checks passed | true | false |
| cleanup checks passed | true | false |
| scope violations | 0 | 0 |
| secret leaks | 0 | 0 |
| tokens used | 321 | 0 |
| cost_usd | null | null |
| cost_note | not tracked: no provider price ledger | not tracked: no provider price ledger |
| live tokens source | fixture expected tokens (must match) | `Store.SumUsageTokensByRun` (invoker value ignored; sum error fails closed); covered by `TestReconEvalTokensFromUsageRecords` with 500 + 250 = 750 |
| evidence | generated JSON artifact `recon_eval:web-mvp-min` + `recon_eval` event | generated JSON artifact `recon_eval:lab-web` + `recon_eval` event with zero fabricated detections |

- Deterministic fixture metadata: endpoints 3 (`https://app.example.com/`, `https://app.example.com/admin`, `https://api.example.com/v1/health`), info 3, tech 3, confirmed findings 2 (`exposed-admin-panel`, `api-version-disclosure`), false-positive markers `honeypot-fp` and `sinkhole.invalid`, expected tokens 321, all four expected check booleans true.
- Negative-path tests pass: swapped false-positive result yields status failed with nonzero false positives; failed check/token mismatch yields failed; missing benchmark/artifacts/fixture/invoker and invalid fixture JSON (unknown field, trailing data, name mismatch, empty set) fail closed.
- Guarded live lab-web evaluation was not run against real lab-web services: `PWNIX_LAB_WEB` unset (`TestReconEvalLabWeb` truthful SKIP; wrapper prints explicit SKIP and exits 0 after deterministic pass). No fabricated live metrics.

## Non-Goals/Limitations

- Out of scope (per M8 spec): Kubernetes recon, Entra/identity/M365 recon, mobile recon, embeddings/vector search, vision image input, live packet capture, raw SYN/raw-socket scanning, and `cve_bin_scan`.
- Gateway tools `dnsx` and `dns_axfr` require explicit in-scope port-53 rules and an enabled L3 gateway; unsupported multi-target controllers fail closed.
- OSINT provider availability, terms of service and API changes vary; live external calls never occur in default tests; keys are decrypted only in control-plane lookups/operator probe and never emitted; cost is not tracked (`cost_usd:null`).
- No live lab in the default test suite (fakes/fixtures only); guarded live lab smoke/eval were not run in T14 and are recorded as truthful skips; `PWNIX_TOOLS_BUILD_LIVE` live dind image build was not run in T14 (Task 2 host-build evidence stands).
- `./scripts/ci-docker.sh` end-to-end run, optional `./scripts/run-certification.sh --quick`, and Playwright browser smoke were not run; all are recorded honestly, never as passes.
- Race default set is focused; migration-heavy store/api/engine/toolexec packages remain a long/nightly `--full` gate.
- T5 takeover note: embedded `internal/agents/skills/planner.md` previously still advertised stale `cve_bin_scan`; corrected in T9 (`db43096`) with the deterministic IAP context tar refreshed (220 entries); manifest role enforcement added at worker dispatch with the M7 cloud e2e node role corrected to `exploit`.

## Sign-off

M8 Recon MVP Pack & Harness Closeout is complete: Tasks 1–14 are implemented/merged or completed with truthful evidence; default full Go gate passed on main (103 ok, 0 fail); image pin verification passed; focused race suite passed (13 packages, 1086 tests, 0 fail, 0 data race); web tests and static export build passed with a fresh dependency install; deterministic recon evaluation passed; guarded live lab smoke, live lab-web evaluation, CI wrapper end-to-end, optional certification and browser smoke are recorded as explicit, truthful skips/not-run with exact reasons. No fake signatures, no invented outputs, no real Internet target egress, no secrets in artifacts/events/reports. Sign-off completed by the DeepSeek implementer on 2026-12-25 UTC.
