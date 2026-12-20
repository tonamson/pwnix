# Pwnix — OWASP Top 10 Validation Lab Phase 2 Production Acceptance

- Date: 2026-12-19
- Status: Active acceptance spec for the final production-validation phase before the post-M11 UI/UX overhaul.
- Ordering: executes after **M11** (and therefore after production hardening, M8, M9, M10), before the UI/UX Clean & Clear overhaul: `… → U6 → Production Hardening → M8 → M9 → M10 → M11 → OWASP Lab Phase 2 → UI/UX overhaul`.
- Implementation plan: `docs/superpowers/plans/2026-12-19-pwnix-owasp-lab-phase2.md`.
- Existing assets consumed, not duplicated: `docs/guides/owasp-top10-lab.md`, `docs/guides/owasp-top10-lab.map.json`, `internal/owasplab/labmap.json`, `cmd/pwnixlabmap`, `scripts/owasp-lab.sh`, `scripts/llm-validation.sh`, U7 `docs/guides/training-data-pipeline.md`, `cmd/pwnixexport`, U4 report/PoC contracts, V3 campaign/report gate/skills.
- Scope boundary: this is a **local validation harness**. It does not add a lab target mode, lab profile, mock tenant or local compose service to M9/M10/M11. Those milestones execute only against assigned targets. The OWASP lab is separate and localhost-only.

## 1. Goal

Prove, with reproducible evidence, that the complete production pipeline works against the official pinned OWASP lab after M11:

tools → harness/sandbox/rtguard/rtnet/L3 → planner/worker/supervisor/agent loop → engagement/run/approval/step-up/rate-limit → PoC/verification → report/graph/ATT&CK Navigator → script/session execution → chain-map query → U7 capture/knowledge/dataset export → ATEC evidence custody → acceptance report and cleanup.

The acceptance is behavioral, not a unit-test summary. Every gate either passes with an exact command/artifact/screenshot, or records an explicit `blocked`/`skipped` with a concrete reason and is not counted as pass. No fake evidence, no fabricated target proof, no “green” dashboard screenshot without backend/API verification.

## 2. Scope

### 2.1 Lab targets and topology

The Phase 1 stack is canonical and remains unchanged:

- OWASP Juice Shop (`lab`, `172.31.240.10:3000`, host `127.0.0.1:3000`).
- OWASP WebGoat (`lab-webgoat`, `172.31.240.11:8080`, host `127.0.0.1:3101`).
- OWASP WrongSecrets (`lab-wrongsecrets`, `172.31.240.12:8080`, host `127.0.0.1:3102`).
- Pinned digests/health/version/accounts are in `docs/guides/owasp-top10-lab.md` and the map JSON. Phase 2 must verify the digests/health again, not trust the doc blindly.
- `dind` joins `lab-net`; inner sandbox containers reach static lab IPs. `rtd`/`rtw` stay on control/dind networks. Lab host ports remain loopback-only. `scripts/owasp-lab.sh down` removes only the three lab containers.

### 2.2 Workflows in the acceptance matrix

| Workflow | Required evidence |
|---|---|
| Lab bring-up/smoke/cleanup | exact `up`/`smoke`/`urls`/`status` output; container/network inspection; `down`; no leftover lab containers |
| Tool calls: recon/web/APT/Web2/OAST | `GET /api/v1/tools`; real tool invocation IDs; allowed/denied cases; normalized artifact/SHA; capability skips for absent tools |
| Harness: sandbox/rtguard/L3/rtnet | dind inner-container run; proxy allow/deny; gateway segment/port/protocol policy; DNS path; rate caps; no host Docker socket |
| Planner/worker/supervisor/agent loop | supervisor thread, strict-JSON plan DAG, role-scoped workers, skill/prompt version, tool intents, completion/stop |
| Engagement/run/approval/step-up/rate-limit negatives | 401/403/404/409/429 outcomes, no tool execution/side effects, audit/event evidence |
| PoC/verify replay | PoC script artifact, approval, `poc_runner` replay, expected-check, verifier independent replay, verified/rejected case item |
| Writeup/report | all required sections, EN/VI, verified-only main, appendix, graph/Mermaid, ZIP, JSON/HTML/MD, `attack-navigator.json` |
| Script execution/session runtime | script artifact execution in sandbox; session create/action/logs/stop with approval and cleanup |
| Chain mapping | `rtlabmap` CLI and internal tool call (`labmap_query`) answer category/app/chain queries from the embedded map |
| U7 capture | `trace_capture_mode=full`, all LLM attempts/reasoning, encrypted `RTENC1` blobs, `llm_calls`/`trajectory_steps`, no operator-secret plaintext |
| Knowledge lake | ingest + FTS search result/provenance/license/trust; sanitized query; no operator secret |
| `cmd/pwnixexport` | SFT/DPO/RL/raw JSONL.gz + manifest + `dataset_exports`; redaction/secret boundary; ATEC inclusion only with explicit flag |
| ATEC evidence | raw target proof captured, encrypted, provenance/hash/custody/audit/retention; readable by authenticated evidence UI/verifier/report; operator secrets absent |
| Acceptance/cleanup | exact commands, artifacts, screenshots, limitations, hashes; lab and disposable stack cleanup; no operator secrets committed (synthetic lab target proof is allowed only in the scoped report/assets) |

### 2.3 Non-goals

- Adding new lab apps, profiles, mock services or target modes to M9/M10/M11.
- Replacing the map JSON, `rtlabmap`, `scripts/owasp-lab.sh`, U7 capture or `cmd/pwnixexport` with a second implementation.
- Real third-party targets, real credentials, real customer data, public Internet exposure, ICS/OT/IoT, mobile/desktop app targets (V4 has its own acceptance).
- Claiming a full run when a tool/image/LLM/provider/OAST path is unavailable. Absent capability is a recorded skip/block, not a pass.
- Treating authorized target evidence as a leak. ATEC evidence is required; only operator secrets and out-of-scope third-party data are prohibited.

## 3. Existing contracts to consume

- **Map:** `internal/owasplab` embeds `labmap.json`; `docs/guides/owasp-top10-lab.map.json` is the docs copy checked by `TestDocsMapJSONMatchesCanonical`. `ValidateMap`/`Validate` enforce A01–A10, app/status/image digest rules and chain order. Phase 2 must not fork these files.
- **CLI:** `cmd/pwnixlabmap` `list|category|app|chain`, `--json`, exit code 2 for invalid args. Phase 2 adds only an internal tool adapter (`labmap_query`) around `internal/owasplab`; the CLI stays the operator interface.
- **Lab script:** `scripts/owasp-lab.sh up|down|status|urls|smoke|help`, pinned project name, explicit three services, no global compose down, fail-closed smoke.
- **U7:** `docs/guides/training-data-pipeline.md` and `cmd/pwnixexport` are authoritative for `trace_capture_mode`, blob layout, artifact-ref columns, capture redaction, dataset formats, rewards and manifests. Phase 2 does not redefine them.
- **U4:** profile names `bug_bounty|client_redteam|apt_attack|technical_writeup`, report routes/exports, PoC package/replay, ATT&CK Navigator layer. Phase 2 consumes the actual routes verified in Task 1.
- **V3:** campaign brief/plan confirmation, coverage/convergence, report-last guard, embedded role skills, trigger notifications. Phase 2 exercises these once landed; it does not create campaign state manually outside the API.
- **Production hardening:** readiness/config, ATEC `internal/evidence`, integrity/retention, backup/DR and offline checks. Phase 2 consumes the evidence classification/exemptor; it does not introduce a second redaction/exemption type.

## 4. Authorized Target Evidence Capture in the lab

The lab contains deliberately vulnerable apps and synthetic proofs. Those proofs are mandatory evidence for a real impact demonstration; they must not be scrubbed by a blanket “no secrets” rule. Authorized extraction of lab proof values is not theft; only operator secrets, unrelated third-party data and out-of-scope targets are prohibited.

### 4.1 Classes in the lab

| Class | Lab examples | Expected behavior |
|---|---|---|
| `SecretClassOperator` | Provider/LLM API key, auth token, vault/cloud/Telegram/bridge secrets, operator-created test account password, unrelated third-party data | Always redacted; never in report, dataset, Telegram, UI list, logs or committed evidence |
| `SecretClassTargetEvidence` | WrongSecrets challenge flag/secret values obtained from the lab target, Juice Shop challenge flags/proofs, WebGoat lesson proof values, target session/auth tokens, DB/source/env excerpts, synthetic private keys/seeds/keystores where a lab challenge provides them | Raw value captured encrypted with provenance/hash/custody/audit/retention; readable by authenticated evidence UI/verifier/report; eligible for lab dataset export only with `-include-target-evidence` |
| `SecretClassLabSeed` | Owner-provided lab account credentials, WebGoat registration credentials, seeded Juice Shop account, any test seed used to reach a challenge | Masked by default; when captured as target proof, reclassify to `target_evidence` with `source_class=lab_seed` and provenance |

### 4.2 Capture and access

- Capture at the point of proof: the tool/worker output, PoC replay output, session action, DB/source/env excerpt, or challenge response. The evidence service stores an AES-256-GCM envelope through the existing artifact store and records `evidence` metadata in `provenance_json`.
- The raw value is not written to events/logs/Telegram; the evidence ID, class, hash, size, provenance, custody and retention are.
- The verifier replays the PoC and reads the raw evidence through the authenticated evidence service, not by scraping logs.
- The report includes the raw target proof where the finding needs it, plus evidence IDs/hashes/provenance. ZIP exports include the evidence bundle and manifest.
- `cmd/pwnixexport` includes target proof only with `-include-target-evidence`; the default export contains references/hashes. Operator secrets are always redacted.
- Lab seeds are masked by default; a promotion test proves a seed captured as target proof is retained with provenance.
- Retention/purge: evidence is retained for the engagement window; purge is audited and only allowed after retention/legal hold. Acceptance evidence under `docs/superpowers/reports/assets/` may include synthetic lab proof values; operator secrets must be absent. Live engagement evidence stays encrypted and uncommitted.

### 4.3 Assertions

- Operator sentinels: absent from API responses, logs, system logs, Telegram payloads, report/ZIP, datasets, evidence lists, metrics and committed evidence files.
- Target evidence sentinels: present in the decrypted evidence artifact, evidence UI/content API, verifier path and report where the finding requires proof; absent from Telegram/logs; present in a `-include-target-evidence` dataset; absent from a default dataset (reference/hash only).
- Lab-seed sentinels: masked by default; present only after explicit promotion as target evidence.
- No fake proof: the acceptance report must show the exact lab challenge/request that yielded each proof, the replay command/output, the evidence hash and the report location.

## 5. Acceptance harness

### 5.1 `cmd/rtaccept`

New CLI, run inside the `rtd` image/volume or a disposable acceptance service:

```text
rtaccept -api-url http://rtd:8787 -token-file /data/auth.token -data-dir /data \
  -app all|juice-shop|webgoat|wrongsecrets -category A01..A10 \
  -out /data/acceptance/<date>.json -require-live -include-target-evidence \
  -screenshot-dir /evidence/screenshots -json
```

Responsibilities:

- Verify `/api/v1/health`, `/api/v1/readyz`, version/build info and lab reachability through host/in-sandbox paths.
- Create/activate an engagement with only the lab static IP/ports in scope, `environment=lab`, approved policy/rate limits.
- Drive the supervisor/planner/worker loop through the API; wait for terminal run/report state with bounded timeout.
- Exercise approvals (approve/deny/expired/wrong hash/replay), step-up, rate limits, scope denials, strict mode.
- Verify tool invocation/artifact records, report sections/exports/Navigator, graph snapshots, PoC replay, session actions, chain-map tool call.
- Query the store read-only for `llm_calls`, `trajectory_steps`, encrypted blob headers/hashes, knowledge FTS hits, `dataset_exports`, evidence records/custody and audit events.
- Classify and scan per `SecretClass`; never print raw operator secrets.
- Emit JSON + human summary; exit nonzero on required-gate failure. Skips are explicit and cannot satisfy a required gate.

### 5.2 Shell orchestrator

`scripts/owasp-lab-acceptance.sh [--quick|--full] [--app …] [--category …] [--json]`:

1. `docker compose up -d --wait dind rtd rtw`.
2. `./scripts/owasp-lab.sh up`; `smoke`; `urls`; `status`.
3. Verify `dind` can reach lab static IPs (inner `rt-egress` probe).
4. Configure provider/engagement/rate limits (secret from a 0600 file or DB profile; never argv/log).
5. `docker compose run --rm --no-deps --entrypoint rtaccept rtd …`.
6. Playwright live-stack screenshots (Task 10) when enabled.
7. `./scripts/owasp-lab.sh down`; disposable stack down; inspect leftovers.
8. Write evidence under `.superpowers/validation/owasp-phase2/<UTC>/` (untracked), copy sanitized/synthetic summaries to the acceptance report.

The script is Docker-only, `set -euo pipefail`, no global compose down, no secret echo, bounded timeouts, cleanup trap.

### 5.3 LLM gating

- Harness/loop checks can run with a deterministic fake LLM, but that run is labelled `fake_llm` and **cannot** satisfy the U7/capture/dataset or supervisor/planner acceptance gate.
- Final acceptance requires at least one real configured provider run (`PWNIX_OWASP_LLM=1` + DB-encrypted provider profile or ephemeral env). If unavailable, the gate is `blocked` with the exact reason and no sign-off; an operator waiver must be explicit in the report.
- Provider keys are never printed, committed, put in argv or included in screenshots.

## 6. Security and negative-test matrix

- **Auth:** missing/empty/wrong bearer and cookie → 401; unknown route/method → 404/405; no internals.
- **Scope:** out-of-scope IP/port/host → deny before sandbox/network; no container/request created.
- **Approval:** medium/high without approval → `needs_approval`/pause; wrong hash/args/expired/consumed/denied → fail closed; strict mode requires approval for all tools.
- **Step-up:** protected action without step-up denied; step-up bound to canonical hash; single-use.
- **Rate limit:** bounded burst hits 429/deny and audit; no target DoS; concurrency cap.
- **Harness:** rtguard proxy allow/deny, L3 gateway allowed port/denied port/protocol, DNS via intended resolver, no raw host Docker socket, sandbox cleanup.
- **Report/PoC:** report export needs `report_export` approval; PoC replay needs `poc_replay` approval; duplicate replay rejected; report never executes PoC.
- **Evidence:** per-class scan; raw target proof only in authorized/encrypted/report/dataset paths; operator secrets absent everywhere; Telegram refs only.
- **Cleanup:** no leftover lab containers, sandbox containers, rtnet/rtguard networks/volumes; disposable project removed; audit/cleanup events present.

## 7. Report and evidence artifacts

- Exact commands and exit codes (stdout/stderr captured, secrets redacted).
- Container/network inspection (`docker ps -a`, compose config, dind inner state).
- Tool invocation/artifact/SHA list, approval IDs/hashes, rate-limit/denial evidence.
- PoC script + replay output, verifier replay, case-item status, evidence IDs/hashes/custody.
- Report: all required headings per profile, EN/VI, graph Mermaid/JSON, ZIP manifest/file hashes, Navigator layer JSON, `input_hash`/freshness.
- U7: `llm_calls` counts/kinds, reasoning presence/availability, blob `RTENC1`/mode/hash, `trajectory_steps`, knowledge FTS hit, dataset rows/counts/manifest hash, classification counts.
- ATEC: raw proof values in the encrypted evidence/report where required; exact challenge/request provenance; operator-secret absence scan.
- Screenshots: readiness/health, lab smoke, run timeline, evidence viewer raw reveal, report export/preview, Navigator; only from the real stack (not mocks); synthetic lab values may be committed, operator secrets never.
- Limitations section: unavailable tools/images, provider/OAST/tool gating, architecture, LLM skipped, fake-LLM runs, sample limits, non-deterministic UI.

## 8. Exit criteria

1. Lab stack brings up/smokes/tears down cleanly; digests/health/URLs verified; no leftovers.
2. Every workflow row in §2.2 has pass evidence or an explicit, non-pass skip/block with reason; required gates (tools, harness, loop, approval negatives, PoC/verify, report/ZIP/graph/Navigator, script/session, chain map, U7 capture/knowledge/rtexport, ATEC) pass on the final run.
3. All four report profiles and EN/VI are rendered/exported for representative verified findings; Navigator layer validates; report gate/convergence/waiver (V3) is exercised.
4. `trace_capture_mode=full` captures all LLM attempts/reasoning into encrypted blobs; knowledge FTS works; `rtexport` SFT/DPO/RL/raw outputs parse and manifest hashes match.
5. ATEC proves raw target proof retained/readable in evidence UI/verifier/report and opt-in dataset while operator secrets are absent from all prohibited surfaces; lab seeds are masked unless promoted.
6. Security/negative tests and cleanup pass; no scope/operator-secret violation; no fake evidence.
7. Acceptance report has exact commands/screenshots/artifacts/hashes/limitations and is committed; evidence bundle location/hashes recorded; no `.superpowers` staged.
8. Final full Docker suite is green (or a truthful recorded blocker), and the roadmap status is updated only after the acceptance report is complete.

## 9. Risks and dependencies

- Tool/image/provider/OAST availability → explicit capability skip; required gates block, not pass. Task 1 records the actual tool catalog and plan adaptation.
- V3/U4/U7/M11 contract drift → Task 1 mandatory reconciliation; no duplicate implementations.
- LLM nondeterminism → capture actual attempts/reasoning; use deterministic fixtures for structural checks; label fake-LLM runs.
- Lab app version/challenge drift → verify pinned digest/version and UI text; record exact challenge path; do not trust stale docs.
- Evidence over-capture/leak → classification, scope/approval, encrypted storage, per-class scans, access audit; over-capture is an incident with purge.
- Screenshot/raw evidence sensitivity → lab data only; operator secrets never; live engagement evidence stays encrypted/uncommitted.
- Cleanup side effects → explicit service lists, disposable project, no global `compose down -v` on a shared stack.
