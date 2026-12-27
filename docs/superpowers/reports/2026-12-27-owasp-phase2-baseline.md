# OWASP Top 10 Lab Phase 2 — Post-M11 Contract Baseline (2026-12-27)

## Planning HEAD
- Execution baseline: `main` at `0f138d8` (M12 15/15 complete; M11/M9/V3/U4/U5/U7/V5 and production-hardening already present).
- Lab profile: `lab-owasp10` (separate local validation lab; no M9/M10/M11 target mode changes).

## Lab assets
| App | Service | Pinned digest | Internal | Localhost |
|---|---|---|---|---|
| Juice Shop | `lab` | `bkimminich/juice-shop@sha256:4ad6595d7d2163136f8e54aaf6a38dea37aa1d470f46cd4da1160e659f6ccccd` | `http://172.31.240.10:3000` | `http://127.0.0.1:3000` |
| WebGoat | `lab-webgoat` | `webgoat/webgoat@sha256:95c23e70502d0e0e11a826a73889e2ca93f965171202c17c0c59353ba67be86a` | `http://172.31.240.11:8080` | `http://127.0.0.1:3101/WebGoat/` |
| WrongSecrets | `lab-wrongsecrets` | `jeroenwillemsen/wrongsecrets@sha256:5ab30e8d472d7d12ba06bee7a94ea641248b9070373abca2c552391d8e1aaa94` | `http://172.31.240.12:8080` | `http://127.0.0.1:3102/` |

Lab map canonical: `internal/owasplab/labmap.json`; docs copy: `docs/guides/owasp-top10-lab.map.json` (byte-identical required). Map validation and CLI `cmd/pwnixlabmap` are existing.

## Map status deltas
- M8 recon manifests present in `internal/toolcatalog/manifests/`: `httpx`, `katana`, `ffuf`, `nuclei`, `sqlmap`.
- Phase 2 reconciliation moved every occurrence of those tools from each category `planned_tools` to `existing_tools` with source `internal/toolcatalog/manifests/<name>.json`.
- Remaining `planned_tools` entries (if any) have no matching manifest and retain plan-source references. No new categories/apps/chains were added.

## Tool catalog
- Manifest catalog count: 58 files under `internal/toolcatalog/manifests/`.
- Existing M8 tools reconciled: `httpx`, `katana`, `ffuf`, `nuclei`, `sqlmap`.
- Other existing baseline tools in the map include `http_fetch`, `poc_runner`, `payload_lookup`, `nuclei`/scanners, internal knowledge/intel tools and M9/M10/M11 tool registrations.
- Runtime catalog contract: authenticated `GET /api/v1/tools` returns the merged manifest/internal ToolMatrix metadata (operator-only entries hidden from agent exposure).

## Harness routes
- Existing harness: dind/rtd/rtw compose stack, `scripts/owasp-lab.sh` (`up|down|status|urls|smoke`), `scripts/lab-smoke.sh`/`scripts/m6-lab-smoke.sh` helper smokes.
- Sandbox/egress routes: rtguard proxy, rtnet L3 gateway, isolated sandbox containers on rt-egress; M11 Tor-only policy applies to Internet paths; lab static targets are local/private lab scope.
- Lab verification script (`scripts/owasp-lab-verify.sh`) and acceptance runner (`cmd/rtaccept`) are Phase 2 additions, not part of baseline.

## U4 report/PoC
- Existing report routes: `GET /api/v1/engagements/{id}/report`, `GET /api/v1/engagements/{id}/report/export`, `GET /api/v1/runs/{id}/report`, `/model`, `/rebuild`, `/export`, `POST /api/v1/reports`, `GET /api/v1/reports`, `/reports/{id}`, `/reports/{id}/export`.
- Existing PoC routes: `POST /api/v1/pocs/{id}/package`, `GET /api/v1/pocs/{id}/package`, `POST /api/v1/pocs/{id}/replays`, `GET /api/v1/poc-runs`, `GET /api/v1/pocs`.
- Profiles: `bug_bounty`, `client_redteam`, `apt_attack`, `technical_writeup` via `domain.ReportProfile`; EN/VI; JSON/MD/HTML/ZIP export and `attack-navigator.json` layer builder in `internal/report`.

## V3 campaign gates
- Existing routes: `/api/v1/campaigns` CRUD, briefs/plans/scope-proposal confirmations, `/report-waiver`, `/coverage`, `/iterations`, `/triggers`, `/events`, campaign lab/evidence/impact routes.
- Existing services: `internal/campaign` coverage/convergence audit/report gate/notifier; `internal/agents` supervisor tools (`request_report`, campaign brief/plan/scope proposals) and role skills/planner/worker wiring.
- Report gate/convergence enforcement is served by V3 implementation; Phase 2 runner does not bypass it.

## U7 capture/export
- Existing capture primitives: `trace_capture_mode` engagement setting (`off|metadata|full`), gateway trajectory capture, encrypted `RTENC1` blob store (`PWNIX_DATA_DIR/blobs/objects/<sha256>`), `SanitizeForCapture`, `internal/knowledge` FTS5 service, `cmd/pwnixexport` (`rtexport`) dataset export with manifests and `dataset_exports`; existing U7 config/API wiring in `internal/trajectory`, `internal/api`.
- Capture verification contract: full mode requires live provider/LLM call rows and encrypted blob records; reasoning missing from provider is reported as `reasoning_unavailable`, never fabricated. Fake LLM runs are `non_acceptance`.

## ATEC contract
- Existing `internal/evidence` service/custody/exemption contracts: `SecretClassOperator` (always redacted), `SecretClassTargetEvidence`/authorized target evidence (required evidence, raw values preserved via scoped `FlagExemptor`/evidence access), `SecretClassLabSeed` (masked unless promoted). Evidence is encrypted with provenance/hash/custody/audit/retention; report ZIP evidence bundle binds hashes; operator secrets must never appear.
- M11 `FlagExemptor` and partner raw-evidence custody paths are present and reused; no blanket target-secret scrub is used.

## Gap register
- Phase 2 scripts/runners (`scripts/owasp-lab-verify.sh`, `cmd/rtaccept`, `scripts/owasp-lab-acceptance.sh`, `scripts/owasp-lab-screenshots.sh`) are not present at baseline and are implemented in Tasks 2–8.
- Internal `labmap_query` tool adapter/registration is not present at baseline (Task 6).
- Live lab stack/provider/screenshots are environment-gated and not executed in this baseline audit; exact skips/blocks will be recorded in the acceptance report.

## Deviations
- Execution baseline includes M12 L4/L5 additions (`0f138d8`) beyond the original planning HEAD; Phase 2 reuses existing routes/contracts above and adds no M9/M10/M11 target modes.
- Map `planned_tools` reconciliation is additive status bookkeeping; no lab service, category, chain or target behavior changed.
