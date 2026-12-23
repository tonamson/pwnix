# Pwnix Autonomous Impact Maximization — Task A8 API/UI/Observability/Docs Acceptance

**Date:** 2026-12-23 (UTC)
**Task:** A8 — API/UI/observability/docs/acceptance + U6/PH handoff
**Branch:** `task/a8-impact-api-ui` (base `main@a416f91` with A1–A7, H1/H2/H4/H5/H6/H7/H8, U8 9/9, U5 13/13, P2; H3 rebase runs separately and was not touched)
**Scope:** Authorized engagement/lab harness only. No migration, duplicate approval route/table, ARTEX code/deps, or roadmap count inflation. Cross-engagement/cross-ownership access is denied generically; candidate impact is never counted as verified.

## Delivered

- **API** `internal/api/impact.go`, `internal/api/impact_security_test.go`, wiring in `internal/api/server.go`, `internal/operatorsurface/operator_only.go`, `cmd/pwnixd/main.go` and fail-closed rtd-side adapter in `internal/engine/impact_planner.go`.
  - `GET /api/v1/engagements/{id}/impact-goals` — operator-confirmed goals/gaps via A2 `ComputeImpactScore`/`GoalGaps` + planner confirmed-goal validation; verified/candidate components split; masked refs/IDs only; no fake goals.
  - `POST /api/v1/engagements/{id}/impact-campaigns` — strict JSON, confirmed-goal subset, bounded budget, policy `EvaluateV2` (`impact_campaign`, risk medium), shared U1 `phase` step-up approval, canonical hash binding engagement/run/node/goals/normalized budget/approval kind, single-use consume, replay/expired/tamper/cross-engagement rejected; synchronous bounded A4 planner execution with per-campaign `WithConfig`.
  - `GET /api/v1/impact-campaigns/{id}`, `GET .../iterations` (bounded deterministic cursor pagination, refs/hashes only), `GET .../scorecard` (A7 fields + thresholds + live_skips), `POST .../stop` (kill switch, sanitized/redacted reason, cleanup pending/failed 409, idempotent retry, audit sanitized, denied requests have no side effect).
  - Both new mutations declared in H5 operator-only matrix (`start_impact_campaign`, `stop_impact_campaign`) with aliases; exhaustive route audit test passes.
  - Audit events `impact_campaign_approval_requested`, `impact_campaign_started`, `impact_campaign_stopped` appended to the existing hash-chained events table with redacted payloads.
- **Planner/scorecard read-models** `internal/impactplanner/readmodel.go` (`ConfirmedGoals`, `CampaignState`, `WithConfig`, `NormalizePlannerConfig`, status mapping), `internal/impactplanner/ledger.go` (node ID tracking), `internal/impactmax/campaign_scorecard.go` (`BuildCampaignScorecard`), `internal/impactmax/handoff.go` + `handoff_test.go`.
- **Web UI** `web/app/[locale]/impact/page.tsx`, `web/components/ImpactCampaignClient.tsx`, `web/components/ImpactScorecard.tsx`, `web/lib/impactUi.mjs`/`.d.mts`, `web/lib/apiPaths.mjs`/`.d.mts`, `web/lib/api.ts`, `web/lib/types.ts`, `web/components/Sidebar.tsx`, `web/messages/{en,vi}.json`; tests `web/tests/impact.test.mjs`, `web/tests/browser/impact.spec.mjs`.
  - Operator engagement/run selection, confirmed-goal subset selection with explicit confirmation, bounded budget fields, step-up approval retry via shared StepUpNotice, progress/budget, approval-wait/stalled/budget/cleanup alerts, candidate vs verified separation, A7 scorecard cards/thresholds/live skips, iteration refs/hashes table with load-more, stop confirmation with cleanup status, loading/empty/error/401 states, EN/VI parity, static-export query params `?campaign=&engagement=` only (no secrets/raw evidence in URLs), no raw HTML/console/direct localStorage/raw evidence calls.
- **Docs/observability** `docs/guides/autonomous-impact-planner.md`, `docs/runbooks/impact-campaign.md`, this acceptance report; durable-ref/event/metric handoff registry and documentation tests.

## Verification (actual results)

Environment: all Go/web/Playwright commands ran under the shared Docker lock (`/Volumes/Code/Opensource/rt-research/.superpowers/sdd/supervisor/docker_lock.sh`). `docker compose --profile dev run --rm gotool ...` failed before tests in this environment because Docker address pools were exhausted (`failed to create network ... all predefined address pools have been fully subnetted`), the same environment limitation recorded by A7; every Go gate below therefore used the permitted locked fallback `docker run --network none --rm -v <worktree>:/src -v /Users/tonamson/go/pkg/mod:/go/pkg/mod ... rt-research-gotool:latest`. No host Go/Node was used for the final gates.

### Go gates (locked Docker fallback)

- Targeted: `go test ./internal/api ./internal/impactplanner ./internal/impactmax -run "TestImpact|TestAutonomous" -count=1` -> PASS:
  - `ok pwnix/internal/api 1.575s`
  - `ok pwnix/internal/impactplanner 0.559s`
  - `ok pwnix/internal/impactmax 0.630s`
- Build/vet/gofmt: `go build ./... && go vet ./... && test -z "$(gofmt -l .)"` -> PASS (no output).
- Packages: `go test ./internal/api ./internal/impactplanner ./internal/impactmax ./internal/operatorsurface ./internal/store ./internal/verify ./cmd/pwnixd -count=1` -> PASS:
  - `ok pwnix/internal/api 113.588s` (includes exhaustive operator-only route audit)
  - `ok pwnix/internal/impactplanner 40.421s`
  - `ok pwnix/internal/impactmax 8.276s`
  - `ok pwnix/internal/store 63.607s`
  - `ok pwnix/internal/verify 6.140s`
  - `ok pwnix/cmd/pwnixd 6.528s`
  - `? pwnix/internal/operatorsurface [no test files]`
- Full Go gate: `go build ./... && go vet ./... && test -z "$(gofmt -l .)" && go test -p 1 ./... -count=1 -timeout 30m` -> PASS, exit 0: **94 `ok` packages + 5 `[no test files]` packages** (`pwnix/cmd/pwnix-argv-runner`, `pwnix/docker/crypto-lab-target`, `pwnix/docker/lab-xenforo`, `pwnix/internal/kbtools`, `pwnix/internal/operatorsurface`), **0 failures**; build/vet/gofmt clean.

### Web gates (locked Docker `node:24-alpine` + Linux node_modules volume)

`web/node_modules` was absent in this worktree. Because the temporary host dependency tree contains darwin-only Next SWC binaries, web build/test used the existing Linux arm64 `rt-research-wt-u5-t13_web-node-modules` Docker volume mounted read-only at `/src/web/node_modules`; nothing in the main worktree was modified. Generated files were removed afterwards and `web/tsconfig.json`/`web/next-env.d.ts` restored.

- `npm test` (prebuild) -> PASS: 359 tests, 356 pass, 0 fail, 3 skipped (built-export checks before build).
- `./node_modules/.bin/tsc --noEmit -p .` -> PASS, exit 0 (no errors; the previously tolerated `e2e/v2-pages.ts:466` also did not appear).
- `npm run build` -> PASS, exit 0; static export generated `out/en/impact.html` and `out/vi/impact.html` (EN/VI).
- `npm test` (post-build) -> PASS: 359 tests, 359 pass, 0 fail, 0 skipped.

### Playwright (locked Docker pinned browser image)

`./node_modules/.bin/playwright test tests/browser/impact.spec.mjs` inside `mcr.microsoft.com/playwright:v1.66.1-noble@sha256:6e51ecafc37cbc4a35e851b5610767561f89e7f0de7d2e91032b74a24f854199` with `PLAYWRIGHT_BROWSERS_PATH=/ms-playwright`, `--network none`, static `web/out` served by the spec -> PASS: **2 passed (EN goal selection + step-up retry + scorecard/iterations refs + stop/cleanup; VI locale + 401 state), 0 failed**.

### Cleanup/context checks

- Cleanup: removed `web/out`, `web/.next`, `web/tsconfig.tsbuildinfo`, `web/test-results`, temporary node_modules mount and restored `web/tsconfig.json`/`web/next-env.d.ts`.
- Embedded IAP context tar (`internal/sandbox/iapbuild/context.tar.gz`) was not changed; no context-tar refresh or IAP rerun was required. No migration added (latest applied `00030_v2_notifications_chains.sql`; next free `00031`).
- `git diff --check` and final clean status are recorded in the final commit report.

## Honest skips / limitations

- rtd-side production action executor fails closed for real sandbox/tool actions because rtd does not own the worker tool runtime; bounded iterations record failure/stall and cleanup rather than fabricating success. Real tool execution remains behind the existing engine worker protocol.
- No live dind/LocalStack/QEMU/crypto lab run is claimed by A8. A7 live acceptance tests record exact skip reasons honestly.
- U6/Production Hardening packages are not present on main yet; this handoff is a documented certification contract with tests, not fake U6 tables/services.
- No roadmap/count/plan-status inflation; supervisor updates task counts after review/merge.

## U6/Production Hardening handoff checklist

The addendum adds zero tables and zero migrations (latest applied migration remains `00030_v2_notifications_chains.sql`; next free `00031`). The machine-readable contract is `internal/impactmax/handoff.go` and `internal/impactmax/handoff_test.go` asserts this report, `docs/guides/autonomous-impact-planner.md` and `docs/runbooks/impact-campaign.md` document every durable ref, event kind and metric below. No fake U6 tables were created.

### Durable references

| Ref kind | Canonical owner | Persistence | U6 registry key | Backup/restore | Description |
|---|---|---|---|---|---|
| `graph_node_source_ref` | internal/chaingraph.ImpactNode.RefID | derived_read_model_no_table | `chaingraph:impact_node.source_ref` | yes | Same-engagement source entity ref (finding/chain/evidence/asset/impact goal) on each impact graph node; rebuilt from canonical rows after restore. |
| `graph_node_evidence_refs` | internal/chaingraph.ImpactNode.EvidenceRefs | derived_read_model_no_table | `chaingraph:impact_node.evidence_refs` | yes | Sealed evidence capture/target-evidence IDs backing a node; raw bytes remain only in the scoped evidence store. |
| `graph_node_metadata_json` | internal/chaingraph.ImpactNode.MetadataJSON | derived_read_model_no_table | `chaingraph:impact_node.metadata_json` | no | Bounded redacted node metadata (IDs/status only, no raw evidence or secrets). |
| `graph_edge_source_refs` | internal/chaingraph.ImpactEdge.FromNodeID/ToNodeID/Kind | derived_read_model_no_table | `chaingraph:impact_edge.source_refs` | yes | Deterministic edge endpoint node IDs and closed edge kind derived from canonical same-engagement records. |
| `graph_edge_evidence_refs` | internal/chaingraph.ImpactEdge.EvidenceRefs | derived_read_model_no_table | `chaingraph:impact_edge.evidence_refs` | yes | Sealed evidence IDs backing an edge; evidence rows/artifacts are preserved by retention/backup. |
| `graph_edge_metadata_json` | internal/chaingraph.ImpactEdge.MetadataJSON | derived_read_model_no_table | `chaingraph:impact_edge.metadata_json` | no | Bounded redacted edge metadata (no raw evidence or secrets). |
| `iteration_ledger_event` | internal/impactplanner.EventKindImpactPlannerIteration (events table) | events.payload_json | `events:impact_planner_iteration` | yes | Durable append-only A4 ledger event (iteration/pause/stop/llm_call/llm_reject) identified by actor_id=campaign_id; never pruned by retention. |
| `iteration_ledger_evidence_refs` | internal/impactplanner.ledgerRecord.EvidenceRefs | events.payload_json | `events:impact_planner_iteration.evidence_refs` | yes | Validated in-engagement evidence IDs recorded per iteration; IDs only, never raw bytes or secrets. |
| `iteration_checkpoint` | internal/impactplanner.saveCheckpoint (checkpoints table, phase=impact_planner) | checkpoints.state_json | `checkpoints:impact_planner` | yes | Durable restart checkpoint carrying campaign ID, goal set, state/plan/result hashes, budget_after, stop reason and cleanup attestation ref. |
| `plan_hash` | internal/impactplanner.Plan.Hash / ledgerRecord.PlanHash | events.payload_json+checkpoints.state_json | `events:impact_planner_iteration.plan_hash` | yes | Canonical SHA-256 plan digest (rt-impact-plan-v1) bound into the iteration ledger; no plan text/raw evidence required for restore. |
| `result_hash` | internal/impactplanner.Iteration.ResultHash | events.payload_json+checkpoints.state_json | `events:impact_planner_iteration.result_hash` | yes | Canonical action result hash recorded per iteration; artifact/evidence bytes live in their canonical scoped stores. |
| `state_hash` | internal/chaingraph.CanonicalStateHash / ledgerRecord.StateHashBefore/After | events.payload_json | `events:impact_planner_iteration.state_hash` | yes | Canonical verified-progress state hash; recomputed deterministically after restore from canonical records. |
| `action_key` | internal/impactplanner.ledgerRecord.ActionKey | events.payload_json | `events:impact_planner_iteration.action_key` | yes | Canonical dedupe key (action, args, target, state hash, policy/approval context); supports restart-safe anti-loop guards. |
| `cleanup_attestation_ref` | engine.ImpactPlannerCleanupRunner -> ledgerRecord.CleanupAttestationRef / cleanup_attestation event | events.payload_json+checkpoints.state_json+events(cleanup_attestation) | `events:impact_planner_iteration.cleanup_attestation_ref` | yes | Cleanup attestation hash/ref required before terminal completion; pending/failed cleanup refuses completion. |
| `claim_evidence_ref` | internal/impactverify.Claim EvidenceRef/ToolResultRef/ArtifactSHA256 + internal/evidence | evaluation_only_referenced_existing_rows | `evidence:impactverify_claim_refs` | yes | Evaluation-only claim bindings reference existing sealed evidence captures/target evidence/artifact hashes; evidence rows and artifacts must be preserved. |
| `verification_record_ref` | findings.verification_record_json / finding_chains.verification_record_json + verification_artifact_id | existing_tables | `verify:finding_chain_verification_record` | yes | Existing verify.Service / verify.ChainService verification records, evidence IDs and approval refs consumed by A2/A6; never re-verified or duplicated by the addendum. |
| `approval_ref` | internal/approval.Service (approvals table) campaign-start phase approval and planner action approvals | approvals.proposed_action_json/invocation_hash/consumed_ref | `approvals:impact_campaign_and_action_refs` | yes | Shared U1 approval rows: campaign start uses approval_kind=phase bound to engagement/run/node/goals/budget with consumed_ref impact_campaign:<run_id>; action approvals use impact_action:<iteration_id>. |
| `impact_proof_ref` | internal/impactproof CryptoProofRun/Transfer/TxEvidence + domain.ImpactProof (V4/V5 existing tables) | existing_tables | `impactproof:verified_proof_refs` | yes | Existing V4/V5 verified impact proof records/evidence refs consumed by A2 scoring; never re-verified by the addendum. |
| `scorecard_ref` | internal/impactmax.Scorecard / BuildCampaignScorecard | derived_read_model_no_table | `impactmax:scorecard_derived_refs` | yes | A7 scorecard is derived from the durable ledger/score/chain/graph/cleanup state; no separate table exists and it is rebuilt after restore. |
| `audit_event_ref` | internal/api impact campaign audit events (events table) | events.payload_json | `events:impact_campaign_audit` | yes | Redacted operator audit events impact_campaign_approval_requested/impact_campaign_started/impact_campaign_stopped; never pruned and included in event hash-chain verification. |

### Event kinds

| Event kind | Canonical owner | Reused | Description |
|---|---|---|---|
| `impact_planner_iteration` | internal/impactplanner | no | A4 durable iteration/pause/stop/LLM ledger event kind. |
| `impact_campaign_approval_requested` | internal/api | no | A8 redacted audit event when a step-up approval is requested for campaign start. |
| `impact_campaign_started` | internal/api | no | A8 redacted audit event after an approved/authorized campaign start. |
| `impact_campaign_stopped` | internal/api | no | A8 redacted audit event after operator stop/kill or idempotent stop retry. |
| `approval_decided` | internal/api + internal/approval | yes | Existing U1 approval decision audit event reused by campaign-start approvals. |
| `cleanup_attestation` | internal/engine cleanup orchestrator | yes | Existing cleanup attestation event referenced by the planner cleanup attestation ref. |
| `cleanup_action` | internal/engine cleanup orchestrator | yes | Existing cleanup action event emitted while draining cleanup rows. |
| `cleanup_failed` | internal/engine cleanup orchestrator | yes | Existing failed cleanup event; keeps completion refused until resolved. |
| `finding_chain_created` | internal/verify.ChainService | yes | Existing U8 candidate chain event consumed by A6 candidate chain analysis. |
| `finding_chain_verified` | internal/verify.ChainService | yes | Existing U8 verified chain event consumed by A2/A6 verified chain progress. |
| `finding_chain_rejected` | internal/verify.ChainService | yes | Existing U8 rejected chain event; rejected chains never count verified. |
| `finding_chain_deduped` | internal/verify.ChainService | yes | Existing U8 dedupe event for same-engagement candidate chains. |

### Metrics and SLOs

| Metric | Type | SLO | Description |
|---|---|---|---|
| `impact_planner_iterations_total` | counter | 100% of durable iteration records accounted for; no secret/raw evidence labels | Planner iterations executed per campaign/engagement from impact_planner_iteration ledger records. |
| `impact_planner_actions_total` | counter | 100% of executed planner actions accounted for | Planner actions executed (ledger iteration records with action_id). |
| `impact_planner_no_progress_stalls_total` | counter | candidate-only additions never reset no-progress | Campaigns stopped with campaign_stalled after MaxNoProgress verified-state non-progress. |
| `impact_planner_cycle_prunes_total` | counter | cycles prune repeated state branches deterministically | Cycle/oscillation action-key prunes recorded by anti-loop guards. |
| `impact_planner_budget_exhausted_total` | counter | aggregate budget exhaustion pauses with no further side effects | Campaigns stopped with campaign_budget_exhausted. |
| `impact_fake_claim_rejects_total` | counter | 0 fake claims/tx/receipts/balances verified | Rejected A5 fake-claim evaluations (benchmark/live acceptance) plus rejected advisory planner proposals/claims recorded as llm_reject. |
| `impact_verified_impact` | gauge | candidate impact never counted as verified (candidate_impact_separate == true) | Verified-only A2 impact score value; candidate impact is reported separately by impact_candidate_impact. |
| `impact_candidate_impact` | gauge | never folded into verified impact | Candidate-only A2 impact score value. |
| `impact_verified_chains_total` | gauge | verified chains require all members verified + end-to-end replay + approval consumed | Count of verified U8 finding chains from A6 ChainProgress. |
| `impact_cleanup_attestation_ratio` | gauge | 1.0 complete cleanup attestation for terminal campaigns; pending/failed refuses completion | Ratio of terminal campaigns with a complete cleanup attestation to terminal campaigns. |
| `impact_operator_secret_leaks_total` | counter | 0 operator-class secret occurrences in graph/ledger/prompts/events/UI/responses | Sentinel/CI scan count of operator-secret leaks across addendum surfaces. |
| `impact_candidate_counted_as_verified_total` | counter | 0 candidate components counted as verified | Regression counter asserted by A2/A7 scorecard separation checks. |

### Backup/restore/DR, ATEC and certification tasks

- Backup/restore/DR mapping: include all durable refs marked Backup/restore = yes; the restore drill must prove budget/iteration state and verified refs survive by deterministically rebuilding the A7 scorecard after restore, preserving the event hash chain and never pruning `impact_planner_iteration`/impact audit events.
- ATEC/security scan: raw target evidence is stored only in the existing encrypted evidence store and read through the existing scoped evidence reader/audit; graph/ledger/prompts/events/API/UI carry only evidence IDs/hashes/masked metadata; operator secrets must be absent and U6/PH scans must fail on any sentinel leak.
- U6 certification task list: U6 Task 2 backup/restore/drill, Task 3 retention reference registry/schema audit, Task 4 metrics/SLOs, Task 5-6 soak/security scans and Production Hardening observability/DR/certification tasks consume the tables above; keep the guide, runbook and this report linked from U6/PH certification docs.
