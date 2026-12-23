# Pwnix Harness Tool-Call Coverage and Control — H1–H10 Acceptance Report

- **Date:** 2026-12-23
- **Task:** H10 — Full gates, independent review, docs and acceptance (Tool-Call Coverage and Control addendum)
- **Worktree / branch:** `/Volumes/Code/Opensource/rt-research-wt-h10` on `task/h10-acceptance`
- **Base:** `main@3565062` (`docs(impact): mark H9 tool guidance metrics accepted and update counts`)
- **Status:** **IMPLEMENTED ON BRANCH — pending independent review/merge.** This implementer report does not claim reviewer `APPROVED`, merge or updated final counts.
- **Scope:** docs, operator guide, runbook, acceptance evidence and a concise H10 plan note. No runtime code, test, migration, embedded context, web/UI, compose/image or ARTEX change.
- **Counts (unchanged pending review/merge):** H1–H9 merged on `main` (9/10 H done); H10 implemented on this branch pending review; A1–A7 merged on `main` (7/8 A done); A8 runs separately/unmerged and is not claimed. Combined tracked scope remains documented as 317 tasks (299 baseline + 8 A + 10 H) / 204 done / 113 remaining until supervisor review/merge updates counts.

## 1. Task status and evidence commits

| Task | Status | Evidence / merged `main` commit | Summary |
|---|---|---|---|
| H1 ToolMatrix + filtered catalog | DONE & reviewer APPROVED, merged `main` | `3e03eec` (branch `task/h1-toolmatrix` commit `681c07b`) | Concrete immutable `ToolMatrix`/`ToolSource` adapters (manifest, gated_bash, internal, supervisor, assistant, U3/U4/U5/U8/V4/V5), policy/role/availability/image-probe filtering, worker `list_available_tools` strict schema/roles/untrusted bounded output, additive `/api/v1/tools` metadata, no duplicate global tool |
| H2 U3 action tools | DONE & reviewer rounds complete + supervisor verified, merged `main` | `711295e` (commits `592be69`+`7f793e2`+`35f9d11`) | Seven governed U3 tools (`service_profiles_list`, `session_create`, unified `session_action`, `session_get`, `session_actions_list`, `cloud_resources_list`, `cleanup_attestation_get`) via `services.Manager`/session jobs (not HTTP), H6 gate + `service_action` approval bridge single-consume/caps/rollback, artifact refs/hash binding, `BuildCleanupAttestation`, strict nested schemas |
| H3 Additional U5 research tools | DONE & reviewer APPROVED (2 rounds), merged `main` | `a1bacfc` (commits `89467dd`+`b1e9ebe`) | 11 additional governed research tools extending U5-owned `researchtools`; `source_*` registry/role matrix unchanged; `research_verify_submit` real `poc_replay` approval/replay via `poc.Service`; verify policy (`research_repro` >=2 `lab_replica`, `in_scope` never research); caps pre-reserve/rollback; OAST masking; nil deps fail closed |
| H4 U8 chain integration | DONE & reviewer APPROVED, merged `main` | `8de69d4` (branch commit `2388eca`) | Read-only `chain_list`/`chain_get` (10 roles, strict schemas, same-engagement, bounded/redacted untrusted); no duplicate `chain_propose`/`chain_verify`/`chain_reject`/`chain_analysis_run` tools; existing `AgentReport.chains`, shared approval single-consume and `chain_analysis` experiment bounds verified; operator verification unchanged |
| H5 U4/V4/V5 audit + operator-only matrix | DONE & reviewer APPROVED (2 rounds), merged `main` | `463b4e4` (commits `fb14be3`+`f069ff2`) | Exhaustive declarative operator-only matrix and route audit; U4 safe read tools `report_status`/`poc_package_status`; V5 six-tool parity preserved (`crypto_sweep_execute` agent-callable, `operator_only=false`, `planner_selectable=false`, requires approval, critical, exploit); planner/LLM/normal+approved denials before side effects. Current H10 focused rerun logs `API route audit: total=324 reads=165 nonGET=159 operatorOnly=156 allowlisted=3` (3 allowlisted: auth login/logout + `POST /api/v1/reports`) |
| H6 Internal-tool gate + approval bridge + result protocol | DONE & reviewer rounds complete + supervisor verified, merged `main` | `3788360` (commits `df62b15`+`80e5832`+`5a07c66`) | InternalToolGate registry metadata audit/full pipeline (scope/target, policy/EvaluateV2/research actions, rate, caps, network/L3, credential refs, audit hook every decision); ApprovalBridge four kinds server-held grant/single-consume/no second approval; 64 KiB bounded untrusted envelope/artifact finalizer/nonce/error codes/retry/duplicate guard/loop accounting; exact vault redaction across surfaces |
| H7 Tool-result provenance + evidence binding | DONE & reviewer APPROVED (2 rounds), merged `main` | `ee4e68d` (commits `97aadae`+`0a93add`) | Structured `ToolResultProvenance` JSON artifact (`RunID/NodeID/ToolName/InvocationID/CanonicalArgsHash/ExitCode/SHA256`), legacy manifest `tool:<name>`/`tool:<name>:out:<file>` strings byte-identical, fail-closed tamper/missing hash, terminal ToolInvocation match, sealed target-evidence ATEC link via existing evidence service (operator-class/foreign/raw/purged rejected), no migration/ARTEX |
| H8 Gated-bash compiled rule pack | DONE & reviewer APPROVED, merged `main` | `2fd8c27` (branch commit `7ea99c8`) | Compiled Go-code built-ins only (curl GET/HEAD strict + openssl x509/s_client strict), name-only `PWNIX_ARGVGATE_ENABLED_RULES` startup validation fail-closed, `cmd/pwnixw` wiring, docs; no config validators/commands/catch-all |
| H9 Role tool-choice guidance + coverage + metrics | DONE & reviewer APPROVED (2 rounds), merged `main` | `631f660` (commits `188d3ad`+`cc45767`) | Compact deterministic per-role guidance from ToolMatrix (worker/supervisor/assistant; planner bounded summary only, no dispatch), coverage parity tests registries↔matrix, no drift/duplicates/operator-only/secrets; bounded `tool_metric` events + `ToolMetrics`/`AggregateToolMetrics`/`ToolMetricSink`; redacted labels using effective vault redactor; no duplicate A7 scorecard |
| H10 Gates, review, docs/acceptance | IMPLEMENTED ON BRANCH — pending independent review/merge | Branch `task/h10-acceptance` docs/gates commit: `14683e977afe91332501478f5435e131b172c19e` (guide, runbook, H10 plan note); this acceptance report is added in the final branch report commit (tip; see branch log); no future merge hash invented | Added `docs/guides/harness-tool-calls.md`, `docs/runbooks/harness-tool-calls.md`, this report and H10 plan note; full/targeted/focused Docker gates, context tar/IAP verification and honest skips recorded below |

## 2. Deliverables in H10

Added:

- `docs/guides/harness-tool-calls.md` — complete H1–H10 system architecture and contracts: ToolMatrix/sources/filtering, operator-only matrix and route audit, U3/U5/U8 tools and roles, gate pipeline, approval bridge, result protocol, provenance/evidence ATEC binding, compiled gated-bash rule pack, role guidance/coverage/metrics mapping for A7/U6, invariants and limitations.
- `docs/runbooks/harness-tool-calls.md` — operator operations, approval pause/resume, unavailable/skip handling, incident/kill/cleanup, gated-bash rule-pack configuration, metrics/verification, troubleshooting.
- `docs/superpowers/reports/2026-12-23-pwnix-harness-toolcall-acceptance.md` — this report.

Modified:

- `docs/superpowers/plans/2026-12-22-pwnix-harness-toolcall-coverage.md` — concise H10 implementation/evidence note only; counts and status counts are intentionally left unchanged (H1–H9 9/10; combined 204/113) until independent review and merge.

No runtime source, tests, migrations (latest `00030`, next free `00031`), embedded IAP context tar, web/UI, compose/Docker images, ARTEX code/dependencies or roadmap/ledger count lines were changed.

## 3. Review of existing H1–H9 security/integration coverage (checklist)

The H10 review confirmed the required checklist areas already have concrete, passing tests from the merged H1–H9 work; no additional runtime test was necessary for this docs-only task.

| Checklist area | Existing tests / evidence | Verification |
|---|---|---|
| Operator-only matrix / route audit | `internal/engine`: `TestOperatorOnlyMatrixDeclarationsAndNoAgentToolSurface`, `TestOperatorOnlyWorkerAttemptDeniedBeforeSideEffects`, `TestToolCoverageMatrixCoversAllAgentToolSourcesAndMetadata`; `internal/api`: `TestOperatorOnlyAPIRoutesDeclaredAndUnexposedToAgentTools`, `TestOperatorOnlyAuditHelperRejectsUnclassifiedMutation` | Targeted/full/focused Go gates pass; focused audit logs `API route audit: total=324 reads=165 nonGET=159 operatorOnly=156 allowlisted=3`; denials before side effects |
| Gate metadata audit + pipeline | `internal/engine`: `TestInternalToolGateAuditRegistryMetadata`, `TestInternalToolGateOutOfScopeDeniedBeforeSideEffect`, `TestInternalToolGateCredentialStagingRefOnly`, `TestInternalToolGatePolicyV2RateCapsAuditHook`, `TestInternalToolGateAuditHookInvokedForEveryDecisionPath`, `TestInternalToolGateReadonlyLocalRejectsRawSecretsAndModelApprovalArgs`, `TestInternalToolGateScopeRefAndAnalysisExtractors`, `TestInternalToolGateRejectsModelApprovalArgsExceptV5Contract` | Targeted/full pass; all internal specs declare gate mode/target/network/cap; readonly_local closed audit list; scope/policy/rate/caps/credential/audit fail closed |
| Approval bridge four kinds + single consume | `internal/engine`: `TestApprovalBridgeKindsRequestApproveResumeConsumeReplay`, `TestApprovalBridgeValidatorRejectsTamperExpiredWrongRunNodeKindWithoutBurn`, `TestApprovalBridgeWorkerPauseResumeServiceActionGrant`; U3 `TestU3ActionToolsSessionCreateApprovalFlowAndJob`, `TestU3ActionToolsSessionActionServiceFlowAndStopIdempotent`, expired/cross-engagement, generic file refs, cap/consume rollback tests | Targeted/full pass; `tool_invocation`/`service_action`/`research_action`/`poc_replay`; server-held grants; replay/expired/tamper/wrong run-node-kind rejected without burn; no second approval |
| Structured untrusted result protocol + loop guard | `internal/engine`: `TestToolProtocolResultEnvelopeMappingAndBackwardsCompatibility`, `TestToolProtocolOutputBoundTruncationArtifactAndSecretRedaction`, `TestToolProtocolDuplicateGuardRetryBudgetChangedStateAndApprovalResume`, `TestWorkerLoopSequentialApprovalResumeAndMaxIterationsKill`, `TestToolProtocolPromptInjectionDelimitersAndSecretWorkflowRedaction`, `TestToolProtocolExactVaultSecretRedactionAcrossArgsPreviewEventsDBOutputArtifact`, `TestToolProtocolFailureCancellationManifestBoundsAndNilArtifacts`, `TestApprovalDeniedExpiredResumeMessagesCarryDeniedEnvelope` | Targeted/full pass; 64 KiB cap + artifact refs, nonce delimiters, retryable classification, duplicate guard only on unchanged state and not blocking resume, sequential multi-call/approval/kill accounting |
| Tool-result provenance + legacy strings + ATEC evidence | `internal/engine`: `TestToolResultProvenanceRoundTripVerifyAndFailClosed`, `TestToolResultProvenanceEngineHooksInternalAndManifest`, `TestToolResultProvenanceNoRawSecretInArtifactsDBEvents`, `TestToolResultProvenanceEvidenceLinkATECSealedFailClosed` | Targeted/full pass; legacy `tool:<name>` and `tool:<name>:out:<file>` byte-identical; provenance artifact round-trip/tamper/missing hash fails closed; sealed `target_evidence` ATEC only, operator-class/purged/foreign rejected |
| U3 governed tools | `internal/engine`: `TestU3ActionToolsSpecsMetadataAndNoDuplicates`, strict schemas/no approval args, session create/action approval flows, expired/cross-engagement, role/scope/approval denials, caps/nil deps, read tools redaction/cleanup refs, cross-segment route, generic upload hash/tamper, direct consume/cap rollback, real cloud broker/coexistence tests | Targeted/full pass; shared group registry/U3 adapter; manager/session jobs; caps/rollback; redaction; artifact ownership |
| U5/H3 research tools + U5 source roles | `internal/researchtools`: additional specs/exec tests including nil deps, role/scope denials, capped/untrusted output, masking, source build/caps, crash triage, experiment/hypothesis/differential, fuzz, OAST, verify submit real replay/research gate, candidate report; `internal/engine` adapter/nil/role/approval tests | Targeted/full pass; source_* roles unchanged; `poc_replay` single-consume; research gate/2-lab_replica rules; no partial side effects |
| U8 chain read tools | `internal/engine`: `TestChainReadToolsNoDuplicateProposalOrAnalysisTools`, `TestChainReadToolsMetadataGateAndMatrix`, `TestChainReadToolsStrictSchemaRolesSameEngagementAndNoLeak`, `TestChainReadToolsRedactedBoundedUntrustedEnvelopeAndNoRawEvidence`, `TestChainReadToolsCandidateNeverEscalatesWithoutSharedApproval`, `TestChainReadToolsListLimitAndBoundedOutput` | Targeted/full pass; no duplicate proposal/analysis tools; same-engagement; bounded/redacted; no raw evidence/secret; no escalation |
| H8 rule pack/config/wiring | `internal/argvgate`: `TestRulePackCompiledBuiltinsClosedAllowlist`, default/selection/config rejection/disabled-entry/gate tests; `internal/config`: `TestConfigArgvGateEnabledRulesDefaultsAndSelection`, rejects invalid values; `cmd/pwnixw`: `TestConfigureArgvGateExecutorUsesCompiledRulePackConfig` | Targeted/full pass; compiled curl/openssl only; strict name-only config; cannot extend commands/validators; fail closed |
| H9 guidance coverage parity + metrics redaction | `internal/agents`: `TestToolGuidanceRulesPerRoleDeterministicBoundedNoOperatorOnlyOrSecrets`, truncation, planner summary, prompt injection, no hidden/secret names; `internal/engine`: `TestToolCoverageRegistriesMirrorToolMatrixAndGuidance`, `TestToolCoverageMatrixMetaErrApprovalClassConservative`, guidance wiring tests, `TestToolMetricsSuccessErrorApprovalLoopEvidenceTruncatedCounts`, `TestToolMetricsSecretToolNameNeverLeaksSnapshotEventsSinkAggregation`, `TestToolMetricsSinkForwardingAndAggregateHardening`, `TestToolMetricsNoDuplicateA7ScorecardAndDurableAggregation` | Targeted/full pass; registries↔matrix parity; no operator-only/secret leakage; bounded metrics/sink/aggregation; A7 scorecard not duplicated |
| A7/U6 mapping | Tool metrics API/event/sink documented in guide/runbook; A7 `impactmax` scorecard remains ledger-derived; A3 `impactplanner` parity tests (`TestActionRegistryRealExistingRegistryParity`, provider V4/V5 parity) pass in full gate | Full Go gate passes; no duplicate scorecard/store introduced |
| Context tar / IAP / migrations | `internal/sandbox/iapbuild/context.tar.gz` verified 216 entries (including `internal/agents/tool_guidance.go`), sorted unique, mode 0644, uid/gid 0, mtime 0, byte-equal to worktree; IAP tests pass; no migration edits; latest `00030` | Read-only tar audit (Python) reports 216 entries/216 unique/sorted True/bad_mode=0/bad_ids=0/bad_mtime=0/mismatch_count=0; `TestIAPDockerfileSyncPinsAndLabels`/`TestIAPLazyBuildContextBuildable`/`TestIAPImageLazy` PASS in focused run; `git diff --check` clean; migrations unchanged |

## 4. Docker-only gates (actual commands and results)

All Docker commands were serialized one at a time through the shared lock
`/Volumes/Code/Opensource/rt-research/.superpowers/sdd/supervisor/docker_lock.sh`.

### 4.1 Compose attempt and fallback

First attempted the required profile command:

```sh
/Volumes/Code/Opensource/rt-research/.superpowers/sdd/supervisor/docker_lock.sh \
  docker compose --profile dev run --rm gotool sh -c '...'
```

Docker failed before running Go with:

```text
Network rt-research-wt-h10_lab-v4-xenforo failed to create network rt-research-wt-h10_lab-v4-xenforo: Error response from daemon: all predefined address pools have been fully subnetted
```

Per operator instructions, all Go gates used the locked `docker run --network none`
fallback with the existing `rt-research-gotool:latest` image, repo mounted at
`/src`, module cache mounted read-only, `CGO_ENABLED=0`, `GOFLAGS=-mod=readonly`,
`GOPROXY=off`:

```sh
/Volumes/Code/Opensource/rt-research/.superpowers/sdd/supervisor/docker_lock.sh \
  docker run --network none --rm \
  -v /Volumes/Code/Opensource/rt-research-wt-h10:/src \
  -v /Users/tonamson/go/pkg/mod:/go/pkg/mod \
  -w /src -e CGO_ENABLED=0 -e GOFLAGS=-mod=readonly -e GOPROXY=off \
  rt-research-gotool:latest sh -c '...'
```

### 4.2 Targeted tests

Command (locked, fallback image; exit 0):

```sh
/Volumes/Code/Opensource/rt-research/.superpowers/sdd/supervisor/docker_lock.sh \
  docker run --network none --rm \
  -v /Volumes/Code/Opensource/rt-research-wt-h10:/src \
  -v /Users/tonamson/go/pkg/mod:/go/pkg/mod \
  -w /src -e CGO_ENABLED=0 -e GOFLAGS=-mod=readonly -e GOPROXY=off \
  rt-research-gotool:latest sh -c 'set -e; echo H10_TARGETED; \
    go test ./internal/engine ./internal/agents ./internal/researchtools ./internal/argvgate \
      -run "TestToolMatrix|TestToolCatalog|TestInternalToolGate|TestApprovalBridge|TestToolProtocol|TestToolResult|TestWorkerLoop|TestU3ActionTools|TestChainRead|TestAdditionalResearch|TestRulePack|TestActionRegistry|TestToolCoverage|TestToolGuidance|TestToolMetrics" \
      -count=1'
```

Actual output:

```text
H10_TARGETED
ok  	pwnix/internal/engine	50.047s
ok  	pwnix/internal/agents	0.123s
ok  	pwnix/internal/researchtools	12.328s
ok  	pwnix/internal/argvgate	0.296s
```

All four packages passed; no failures or skips were reported by the targeted run.
Targeted-only coverage does not include `internal/api` operator-only route audit,
`internal/config`/`cmd/pwnixw` rule-pack wiring, `internal/sandbox` IAP tests or
`internal/impactplanner` A3 parity; those are covered by the full gate and the
focused follow-up below.

### 4.3 Full Go gate (build, vet, gofmt, full tests)

Command (locked fallback image, exit 0, run once, no flake rerun):

```sh
/Volumes/Code/Opensource/rt-research/.superpowers/sdd/supervisor/docker_lock.sh \
  docker run --network none --rm \
  -v /Volumes/Code/Opensource/rt-research-wt-h10:/src \
  -v /Users/tonamson/go/pkg/mod:/go/pkg/mod \
  -w /src -e CGO_ENABLED=0 -e GOFLAGS=-mod=readonly -e GOPROXY=off \
  rt-research-gotool:latest sh -c 'set -e; echo H10_BUILD_VET_GOFMT; \
    go build ./...; go vet ./...; test -z "$(gofmt -l .)"; echo H10_FULL_START; \
    go test -p 1 ./... -count=1 -timeout 30m; echo H10_FULL_OK'
```

Actual results (captured in full log):

- `H10_BUILD_VET_GOFMT`: `go build ./...`, `go vet ./...` and
  `test -z "$(gofmt -l .)"` produced no errors and proceeded to the test run
  (`H10_FULL_START` emitted).
- `H10_FULL_START` -> `H10_FULL_OK`: **94 `ok` packages, 6 `[no test files]`
  packages (`cmd/pwnix-argv-runner`, `docker/crypto-lab-target`,
  `docker/lab-xenforo`, `internal/kbtools`, `internal/operatorsurface`,
  `internal/toolctx`), 0 failures, total 100 packages, exit `H10_FULL_RC=0`.**
- Selected package results include `pwnix/internal/engine 151.292s`,
  `pwnix/internal/api 84.861s`, `pwnix/internal/impactplanner 24.725s`,
  `pwnix/internal/researchtools 6.604s`, `pwnix/internal/agents 0.439s`,
  `pwnix/internal/config 0.086s`, `pwnix/cmd/pwnixw 3.767s`,
  `pwnix/internal/sandbox 19.165s`, `pwnix/internal/toolexec 92.265s`,
  `pwnix/internal/store 55.358s`.
- Non-verbose `go test` does not print per-test SKIP markers; environment/live
  gated tests retain their designed honest skips inside passing packages. No
  package failed and no flake rerun was needed.

Focused checklist tests (locked fallback image, exit 0):

```sh
/Volumes/Code/Opensource/rt-research/.superpowers/sdd/supervisor/docker_lock.sh \
  docker run --network none --rm \
  -v /Volumes/Code/Opensource/rt-research-wt-h10:/src \
  -v /Users/tonamson/go/pkg/mod:/go/pkg/mod \
  -w /src -e CGO_ENABLED=0 -e GOFLAGS=-mod=readonly -e GOPROXY=off \
  rt-research-gotool:latest sh -c 'set -e; echo H10_FOCUSED; \
    go test ./internal/engine ./internal/api ./internal/config ./cmd/pwnixw ./internal/sandbox \
      -run "TestOperatorOnly|TestConfigArgvGate|TestConfigureArgvGate|TestIAP" -count=1 -v'
```

Actual results (all PASS, 0 FAIL/SKIP, `H10_FOCUSED_RC=0`):

- `pwnix/internal/engine`: `TestOperatorOnlyMatrixDeclarationsAndNoAgentToolSurface`,
  `TestOperatorOnlyWorkerAttemptDeniedBeforeSideEffects`
- `pwnix/internal/api`: `TestOperatorOnlyAPIRoutesDeclaredAndUnexposedToAgentTools`,
  `TestOperatorOnlyAuditHelperRejectsUnclassifiedMutation`
- `pwnix/internal/config`: `TestConfigArgvGateEnabledRulesDefaultsAndSelection`,
  `TestConfigArgvGateEnabledRulesRejectsInvalidValues`
- `pwnix/cmd/pwnixw`: `TestConfigureArgvGateExecutorUsesCompiledRulePackConfig`
- `pwnix/internal/sandbox`: `TestIAPDockerfileSyncPinsAndLabels`,
  `TestIAPLazyBuildContextBuildable`, `TestIAPImageLazy`

### 4.4 Focused race gate

**SKIPPED — exact reason: no `gotool-race` image is available in the local Docker
daemon.** Under the shared lock:

```sh
/Volumes/Code/Opensource/rt-research/.superpowers/sdd/supervisor/docker_lock.sh \
  docker images --format '{{.Repository}}:{{.Tag}}' | grep -E 'gotool-race|race' || true
```

produced no image match (`RACE_IMAGE_CHECK_DONE` only). The compose `race`
profile was not usable because compose network creation is blocked by the
address-pool exhaustion noted above, and building a race image would require an
unavailable image/network path. The focused tool loop/gate/approval concurrency
race gate was therefore **not executed**; no host `-race` run is claimed as an
official Docker gate.

### 4.5 Web/UI verification

No web/UI source, messages, types or config were changed by H1–H10
(only additive Go API metadata in H1/H5 `/api/v1/tools`, exercised by
`internal/api` tests in the full and focused gates). No `npm test`/web build
was rerun; no web pass is claimed for H10.

### 4.6 Context tar, IAP tests, git checks and clean status

- Context tar verification (Python `tarfile`, read-only): `entries 216 unique
  216 sorted True`, `has_tool_guidance True` (`internal/agents/tool_guidance.go`),
  `bad_mode [] 0`, `bad_ids [] 0`, `bad_mtime [] 0`, `mismatch_count 0 []`
  (every tar entry byte-equal to the worktree file; mode 0644, uid/gid 0,
  mtime 0). No tar refresh was needed.
- IAP tests: `TestIAPDockerfileSyncPinsAndLabels` (0.09s),
  `TestIAPLazyBuildContextBuildable` (12.37s), `TestIAPImageLazy` (0.05s) all
  PASS in the focused run above.
- Migrations: latest applied `00030_v2_notifications_chains.sql`, next free
  `00031`; no migration added or edited (`git status`/diff confirms docs only).
- `git diff --check`: clean on all docs/branch changes. `git status`: clean
  after commit (verified at branch tip; only the docs/plan/report files in the
  H10 commit(s), no generated/test temp artifacts left in the worktree).

## 5. Independent security review status

**PENDING — not self-approved.** H10 requires an independent security review of
scope/policy, approval bridge, caps, ATEC/provenance, redaction, cleanup,
operator-only matrix, loop guard, untrusted result handling and no-secret/no-ARTEX
invariants (2 rounds max; fix blockers if any). This implementer report records
the available verification evidence and does not claim reviewer `APPROVED`.
Counts must remain unchanged until review/gates/merge complete.

## 6. Residual limitations and honest skips

- **Race:** `rt-research-gotool-race` image is not present in this environment; the focused tool-loop/gate/approval race gate was not executed and is recorded as an exact skip. No host `-race` run is claimed as an official Docker gate.
- **Live labs/sandbox images:** no live dind/lab/cloud/QEMU/Windows/crypto-lab/sandbox image run was performed for H10; docs-only change makes none required. Existing availability/skip behavior remains truthful.
- **Web:** H1–H10 changed no web/UI source; H1/H5 `/api/v1/tools` additive metadata is covered by Go API tests. No npm/web test/build was rerun.
- **Compose:** compose gate blocked by Docker address-pool exhaustion; locked `docker run --network none` fallback used and reported.
- **H10 counts:** H10 remains branch-only pending review/merge; no future merge hash invented, A8 not claimed, roadmap/autonomous counts not incremented.
- **Provenance/evidence:** only sealed `target_evidence` ATEC captures are linkable; raw evidence reads remain operator-only; provenance artifacts are untrusted JSON metadata, not a replacement for custody/evidence services.
- **Rule pack:** compiled rules remain exactly `curl` and `openssl`; operator name-only selection cannot add commands or validators.

## 7. Handoff notes for A7/U6 and counts

- **A7/U6:** consume `Engine.ToolMetrics()` / `AggregateToolMetrics(events)` /
  optional `ToolMetricSink` for `tool_success`, `tool_error`,
  `tool_approval_pause`, `tool_loop_stop`, `tool_evidence_bound`,
  `tool_truncated`, `tool_artifact`. Do not add a second metrics store or
  duplicate the A7 `impactmax.Scorecard` (which remains ledger-derived); U6
  hardening can aggregate these bounded counters with its existing metrics.
- **U6/A3:** A3 `impactplanner` pending action registry already aligns with the
  H1/H5 matrix (parity tests pass); H9 coverage tests protect registry↔matrix
  alignment for all current surfaces.
- **Counts:** until supervisor review/merge, H remains 9/10 done (H10 on branch),
  A remains 7/8 (A8 separate/unmerged), combined remains 204 done / 113
  remaining (317 tracked); the H10 plan note adds evidence only and leaves count
  lines untouched for the supervisor to update after review/gates/merge.
