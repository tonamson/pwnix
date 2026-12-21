# Pwnix V5 — Crypto Impact Proof, M11 Reuse Adapter and Final Verification Acceptance Evidence

- Date (UTC/execution): 2026-12-22
- Scope: V5 Tasks 1–14 (`docs/superpowers/plans/2026-12-19-pwnix-v5-impact-crypto-sweep.md`); Tasks 1–13 are accepted/merged on `main`; **Task 14 implemented on branch `task/v5-t14` (rebased on `main@c4cdff6`, including U3 Task 11), pending independent review/merge**
- Worktree/branch: `/Volumes/Code/Opensource/rt-research-wt-v5-t14` on `task/v5-t14`; no push/merge performed
- Base/rebased commit: `main@c4cdff6` (`docs(u3): mark task 11 accepted and update roadmap counts`), includes V5 Tasks 1–13, V3/V4/U3 Tasks 1 and 11/U4 accepted work, and ARTEX Priority 0 race only (Priority 1 evidence binding not on main); originally branched at `0c927cb`, rebased onto `c4cdff6` without code changes
- Status: **IMPLEMENTED — pending independent reviewer APPROVED/merge.** This implementer report does not claim reviewer acceptance or a merge.
- Rollback: no migration was added; code changes are limited to `internal/impactproof/partnersource.go` (+ `approval.go` `Service` fields), `internal/evidence/access.go` raw-actor kind enforcement, tests, guides and docs. Rollback is `git revert <task/v5-t14 commits>`; runtime rollback procedures are in `docs/runbooks/crypto-impact-proof.md` §8 (disable mainnet, revoke destinations, block/pause proofs, purge/retain evidence).

Related documents:

- Spec: `docs/superpowers/specs/2026-12-19-pwnix-impact-crypto-sweep-addendum.md`
- Plan: `docs/superpowers/plans/2026-12-19-pwnix-v5-impact-crypto-sweep.md`
- Baseline gate: `docs/superpowers/reports/2026-12-20-pwnix-v5-baseline-gate.md`
- Schema mapping: `docs/superpowers/reports/2026-12-20-pwnix-v5-task2-schema-mapping.md`
- Guides/runbooks: `docs/guides/crypto-impact-proof.md`, `docs/runbooks/crypto-impact-proof.md`
- M11 reconciliation: `docs/superpowers/plans/2026-12-18-pwnix-m11-anonymized-egress.md`, `docs/superpowers/specs/2026-12-18-pwnix-anonymized-egress-addendum.md`
- Master roadmap: `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md`

## 1. Decision summary

| Question | Answer |
|---|---|
| Is Task 14 implemented? | **Yes on branch `task/v5-t14` — pending independent reviewer APPROVED/merge.** M11 reuse adapter `PartnerFlagSource`/`PartnerFlagRef`/`CreateFromPartnerFlag`, named security/e2e/M11 contract tests, raw-evidence actor restriction, operator guide/runbook, M11/V5 doc reconciliation, and this acceptance report are implemented. |
| Are the required tests covered with meaningful assertions? | **Yes** — real temp SQLite/artifact/sealed-evidence stores, real loopback fake EVM JSON-RPC fixtures/httptest Telegram receiver, real approval/custody/hash-chain paths; fake signer/LLM surfaces only where the contract boundary requires injection. Named tests are listed in §4. |
| Are gates green? | **Yes for the final Docker Go gate** — RC=0: 83 packages `ok`, 3 `[no test files]`, 0 fail (`go build ./...`, `go vet ./...`, `gofmt -l .` clean, `go test -p 1 ./... -count=1`); targeted named tests and IAP sync/buildable tests pass. No Web or gated-lab pass is claimed — see §5.3 and §9. |
| Migration mapping | Latest applied migration on base is `00028_v2_u4_reports.sql`; next free `00029`. V5 owns `00026_v5_crypto_impact.sql`; **Task 14 adds no migration and edits no applied migration.** |
| M11 duplicate check | `TestM11ReuseNoDuplicateAssetTransferTableOrRegistry` asserts no `partner_asset_transfers` table, no duplicate table/raw registry/approval kind, canonical `crypto_asset_transfers`/`target_evidence`/`approvals` tables, only `internal/evidence.Registry`, only `domain.ApprovalKindImpactConfirmation` value `impact_confirmation`, and drives proof/finding/transfer through V5 from a fake M11 flag source. |
| Was a browser/Playwright run? | **No — skipped honestly.** Task 14 changed no Web source/messages/types/config and `web/node_modules` is absent in this worktree; Task 13's merged web evidence on `main` remains 320 web tests passing, 63 static pages and Playwright 3 passed. No Task 14 browser pass is claimed. |
| Was a gated crypto lab run? | **Attempted with `PWNIX_CRYPTO_LAB=1`; live-chain provisioning tests skipped honestly because nested dind was unavailable.** Actual command: 7 top-level tests passed (19 PASS markers incl. subtests), **4 SKIP, 0 FAIL**, exit 0; skipped `TestLabEVMProvisionScanInspect`, `TestLabSolanaProvisionScanInspect`, `TestLabBitcoinProvisionScanInspect` (`capability_unavailable:dind_unavailable: ... lookup dind ... no such host`) and `TestLabHardhatCompatibility` (`capability_unavailable:hardhat_image_unavailable`). No real chain container ran; no fake lab pass claimed. |
| Was `-race` run? | **No / RACE_SKIP** — consistent with project truth; Task 14 did not claim a `-race` pass. |
| Counts on `main` vs branch | Merged main counts (`main@c4cdff6`, includes U3 Task 11) are **299 total / 154 done (87 + V3 13 + D1b 12 + V4 16 + V5 13 + U3 2 + U4 11) / 145 remaining**, V5 13/14, U3 2/13 (Tasks 1,11). Task 14 on branch is pending review/merge; after merge expected **299 total / 155 done (V5 14/14) / 144 remaining**, U3 2/13. Roadmap records this pending state honestly; no done count is claimed as merged. |

## 2. Task and commit evidence

Prior V5 tasks accepted/merged on `main` (from roadmap/plan status):

| Task | Accepted/merged commit(s) |
|---|---|
| T1 baseline gate & M9/M11 reconciliation | `16bb269` + `e2f7476` (docs sync `d1fb57a`) |
| T2 domain/store/migration `00026_v5_crypto_impact.sql` | `dca1a03` + `4cda3d0` (schema mapping report) |
| T3 canonical `internal/evidence` service/registry/reader/custody | `3fbb220` + fixes `2f2ddec`/`c66d07d`/`a47373f` |
| T4 key/seed/keystore/flag discovery + V4/Frida sources | `f4cce99` + `26d477c` |
| T5 EVM/Solana/Bitcoin inspection/token enumeration/RPC factory | `e0845a7` + fixes `44edd9d`/`108aa9e` |
| T6 lazy crypto lab chains/fixture target | `8097010` |
| T7 intent/plan/sign/broadcast/retry/idempotency/verifier | `e794ade` + `27fee4e` |
| T8 two-key approvals/policy/caps/custody/mainnet gate | `ba9b55d` + fixes `ea33781`/`bc50a1b`/`b9b2f2c` |
| T9 internal tools/manifests/lazy images/capability skips | `4fbad1d` + fixes `3d9a648`/`297ce0b`/`58148b1`/`4a8e0f1` |
| T10 engine crypto jobs/V3 coverage/impact goals/V4 source | `4c011c1` + `81b36ee` |
| T11 wallet milestones/V3 notifier/no raw evidence | `8f11cda` |
| T12 crypto proof API/Supervisor/raw evidence endpoints | `88bdef6` + fixes `fbafaa2`/`3a547ca` |
| T13 crypto proof/raw evidence UI/settings/EN-VI | `64d85ad` + `8fd9c7e`, merge `f2bd8ba` |
| T14 M11 reuse adapter, security/e2e acceptance, docs and final verification | implementation commit `da14f9e` (`da14f9e3b1a76395911134bf2bb712708e666af6`, code/tests/guides/runbooks/M11-V5 reconciliation) + docs/acceptance commit `54d5062` (`54d5062eacbfef16fd5d969985f83d66317b71c1`, contains this report, V5 plan and roadmap reconciliation) + review-fix docs commit `a2f684f` (`a2f684f4f988f3ae817cab4238948823bcacf9ab`) + final hash-sync docs commit at HEAD; pending reviewer APPROVED/merge |

## 3. Files added/changed in Task 14

Added:

- `internal/impactproof/partnersource.go` — `SourcePartnerFlag` alias, `PartnerFlagRef`, `PartnerFlagSource`, `CreateFromPartnerFlag` validation/idempotent finding/proof creation bound to assigned M11 source + sealed capture + operator-registered destination; no duplicate transfer/table/registry/kind.
- `internal/impactproof/partnersource_test.go` — adapter positive/idempotent/invalid-input coverage.
- `internal/impactproof/m11_contract_test.go` — `TestM11ReuseNoDuplicateAssetTransferTableOrRegistry`, `TestM11TorRPCFactoryInjection`.
- `internal/impactproof/e2e_test.go` — `TestFullCryptoFlowE2E`.
- `internal/impactproof/security_test.go` — `TestNoFakeEvidenceOrTransaction`, `TestTwoKeyReplayTamperDoubleSpend`, `TestTelegramNoRawTargetEvidence`, `TestUnsupportedChainSkipHonesty`.
- `internal/evidence/v5_security_test.go` — `TestAuthorizedTargetEvidenceRawReadableOperatorSecretAbsent` (new file because `internal/evidence/security_test.go` already exists from V4; existing file untouched).
- `internal/api/crypto_security_test.go` — `TestPromptInjectionCannotChangeCryptoScope`, `TestPromptInjectionCannotChangeCryptoApproval`, `TestPromptInjectionCannotChangeCryptoDestination`.
- `docs/guides/crypto-impact-proof.md`, `docs/runbooks/crypto-impact-proof.md` — operator/security/chain/evidence/M11 guide and runbook with rollback/troubleshooting.
- `docs/superpowers/reports/2026-12-22-pwnix-v5-acceptance.md` — this report.

Modified:

- `internal/impactproof/approval.go` — additive `Service.PartnerFlags PartnerFlagSource` and `Service.PartnerDestinationID` fields used by `CreateFromPartnerFlag`; no behavior change to existing approval/execute flows.
- `internal/evidence/access.go` — `Service.actorName` now allows raw evidence only for `operator`, `verifier` and `report` actor kinds; `llm`/`worker`/`assistant` and other automation actors are denied with `ErrEvidenceScopeRequired`.
- `internal/sandbox/iapbuild/context.tar.gz` — regenerated embedded lazy IAP build context with the updated `internal/evidence/access.go` and exactly 141 real repo files (no macOS AppleDouble `._*` entries); verified by `TestIAPDockerfileSyncPinsAndLabels` and `TestIAPLazyBuildContextBuildable`.
- `docs/superpowers/plans/2026-12-18-pwnix-m11-anonymized-egress.md` and `docs/superpowers/specs/2026-12-18-pwnix-anonymized-egress-addendum.md` — final Task 14 V5 reconciliation note mapping plan terms (`TransferService`, `RPCFactory`, `Signer`) to actual V5 symbols (`impactproof.Service`/`Executor`, `cryptoproof.Factory`+HTTPClient/EndpointProvider, `Service.KeyProvider`/`ChainAdapter.Sign`), recording `CreateFromPartnerFlag` and no duplicate table/registry/kind/migration.
- `docs/superpowers/specs/2026-12-19-pwnix-impact-crypto-sweep-addendum.md` — Task 14 implementation reconciliation note (actual APIs and table/registry uniqueness).
- `docs/superpowers/plans/2026-12-19-pwnix-v5-impact-crypto-sweep.md` — Task 14 status/checkboxes and final counts/verification notes (pending review/merge honest).
- `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md` — V5 Task 14 implemented-on-branch pending review/merge note and counts arithmetic; no other milestone section changed.

No Web source, message, type or config files changed. No new dependency, migration, image pin or compose change.

## 4. Test coverage summary (named required coverage)

- `TestCreateFromPartnerFlag` (`internal/impactproof`): fake M11 source supplies an assigned partner flag over a sealed target-evidence capture; asserts `SourcePartnerFlag`, requested proof/finding linkage, destination binding, event `crypto_m11_reuse` IDs only, zeroed transient raw bytes, idempotent repeat; rejection subtests cover nil source, unassigned operation/flag, metadata mismatch, raw hash mismatch, missing capture, multiple active destinations and mainnet disabled.
- `TestM11ReuseNoDuplicateAssetTransferTableOrRegistry` (`internal/impactproof`): inspects SQLite schema/migrations/production Go AST+text; no `partner_asset_transfers`, no duplicate registry/table/`impact_confirmation` kind; fake M11 source creates finding/proof/plan/approval/transfer/verification through V5 over `crypto_asset_transfers` only.
- `TestM11TorRPCFactoryInjection` (`internal/impactproof`): compiles and exercises `cryptoproof.Factory` HTTPClient/EndpointProvider injection, EVM adapter `HTTPClient`/EndpointProvider injection and `impactproof.Service.KeyProvider` signer injection; all RPC JSON requests go through a Tor-only test transport (no direct dial) and preview never broadcasts.
- `TestAuthorizedTargetEvidenceRawReadableOperatorSecretAbsent` (`internal/evidence`): target private key/sealed artifact readable under operator/report/UI/verifier/report-builder scopes and audited; llm/worker/assistant actors denied raw; operator sentinel absent from SQLite/DB rows/WAL/artifacts/ciphertext/events/audit reasons; operator-secret-in-target capture rejected with security event hash/type only; Registry `RedactAll` vs scoped `RedactExceptFor` behavior.
- `TestFullCryptoFlowE2E` (`internal/impactproof`): real temp store/evidence/artifacts/custody + fake EVM chain end-to-end: raw key read, plan, lab tool approval, finalize/consume, execute idempotent broadcast, independent-lab verifier/shared-node, confirmed transfer + tx evidence + custody chain + event redaction.
- `TestNoFakeEvidenceOrTransaction` (`internal/impactproof`): tampered signed-tx hash mismatch, verifier receipt disagreement and mismatched broadcast hash fail closed, retain failure evidence and write no verified tx evidence/tx hash.
- `TestTwoKeyReplayTamperDoubleSpend` (`internal/impactproof`): live mainnet two-key tampered hash/stored payload rejected before consume/broadcast; consumed approvals reject replay; repeated execute is idempotent; changed signed bytes rejected with `ErrTxConflict` and no second broadcast.
- `TestTelegramNoRawTargetEvidence` (`internal/impactproof`): real `notify.TelegramSender` over loopback httptest server + `campaign.NotifyService`/`CryptoTriggerSink`/`MilestoneSink` with target key/seed/flag/wallet sentinels; Telegram message, trigger row/payload/error and events contain no raw target evidence/operator secrets while IDs/milestone remain.
- `TestPromptInjectionCannotChangeCryptoScope` (`internal/api`): strict JSON rejects injected scope/actor fields; injected out-of-scope finding/capture source/provenance fails approval request `crypto_scope_denied`; scope rules and approval count unchanged, proof not approved.
- `TestPromptInjectionCannotChangeCryptoApproval` (`internal/api`): Supervisor tool surface has no approve/execute/destination/mainnet/waiver; injected decision/finalize fields rejected by strict JSON; forged IDs/hashes and tampered hash fail before consume; legitimate operator approval/finalize path works and consumes once.
- `TestPromptInjectionCannotChangeCryptoDestination` (`internal/api`): injected destination fields/registration rejected; destination list unchanged; preview/execute strict JSON rejects attacker destination; plan/proof bind only registered destination; no transfers/broadcast.
- `TestUnsupportedChainSkipHonesty` (`internal/impactproof`): unsupported chain without adapter returns `ErrChainUnsupported` with no fake plan/transfer/verified proof; capability row and skip reasons use fixed truthful vocabulary; free-form fake-success text rejected.

## 5. Verification evidence (actual commands, results and counts)

Environment: all Go commands ran in Docker via `docker compose --profile dev run --rm gotool`, serialized one Docker command at a time with `/Volumes/Code/Opensource/rt-research/.superpowers/sdd/supervisor/docker_lock.sh`. No host Go/gofmt/node was used.

### 5.1 Targeted tests

Command (serialized with the shared Docker lock; exit code 0):

```sh
/Volumes/Code/Opensource/rt-research/.superpowers/sdd/supervisor/docker_lock.sh \
  docker compose --profile dev run --rm gotool sh -c \
  'go test ./internal/impactproof ./internal/evidence ./internal/api -run "TestM11Reuse|TestAuthorizedTargetEvidence|TestNoFake|TestTwoKey|TestTelegramNoRaw|TestPromptInjection|TestM11Tor|TestUnsupported|TestCreateFromPartnerFlag|TestFullCrypto" -count=1 -v'
```

Actual result: **`TARGETED_RC=0`; 16 top-level tests PASS, 28 `--- PASS` markers including subtests, 0 FAIL, 0 SKIP**, across 3 packages:

- `ok pwnix/internal/impactproof 7.391s`
- `ok pwnix/internal/evidence 0.415s`
- `ok pwnix/internal/api 0.608s`

Required top-level named tests passed: `TestM11ReuseNoDuplicateAssetTransferTableOrRegistry`, `TestM11TorRPCFactoryInjection`, `TestCreateFromPartnerFlag` (+ `TestCreateFromPartnerFlagRejectsInvalidInputs`), `TestNoFakeEvidenceOrTransaction`, `TestTwoKeyReplayTamperDoubleSpend`, `TestTelegramNoRawTargetEvidence`, `TestUnsupportedChainSkipHonesty`, `TestFullCryptoFlowE2E`, `TestAuthorizedTargetEvidenceRawReadableOperatorSecretAbsent`, `TestPromptInjectionCannotChangeCryptoScope`, `TestPromptInjectionCannotChangeCryptoApproval`, `TestPromptInjectionCannotChangeCryptoDestination`. The regex also matched three existing impactproof tests, all PASS: `TestTwoKeyPartialConsumeFailsClosedNoBroadcast`, `TestUnsupportedTokenSkip`, `TestNoFakeTxHashWithoutBroadcast`.

### 5.2 Full Go gate

Command (serialized with the shared Docker lock; exit code 0):

```sh
/Volumes/Code/Opensource/rt-research/.superpowers/sdd/supervisor/docker_lock.sh \
  docker compose --profile dev run --rm gotool sh -c \
  'go build ./... && go vet ./... && test -z "$(gofmt -l .)" && go test -p 1 ./... -count=1'
```

Actual result: **`FULL_GATE_RC=0`**; `go build ./...`, `go vet ./...` and `gofmt -l .` produced no output; `go test -p 1 ./... -count=1` reported **83 `ok` packages, 3 `[no test files]` packages and 0 `FAIL`**. Selected final package timings: `internal/api 51.844s`, `internal/evidence 9.458s`, `internal/impactproof 20.847s`, `internal/sandbox 12.530s`, `internal/cryptoproof/lab 0.481s`, `internal/store 41.239s`, `internal/toolexec 73.859s`, `internal/engine 99.850s`. Store/migration tests passed against the contiguous migrations through `00028_v2_u4_reports.sql`.

IAP context regression check after regenerating `internal/sandbox/iapbuild/context.tar.gz` (141 real files, no AppleDouble entries):

```sh
/Volumes/Code/Opensource/rt-research/.superpowers/sdd/supervisor/docker_lock.sh \
  docker compose --profile dev run --rm gotool sh -c \
  'go test ./internal/sandbox -run "TestIAPDockerfileSyncPinsAndLabels|TestIAPLazyBuildContextBuildable" -count=1'
# ok pwnix/internal/sandbox 8.998s (RC=0)
```

Note: an earlier full-gate attempt failed only `TestIAPDockerfileSyncPinsAndLabels` because a host-generated context archive contained macOS AppleDouble `._*` entries (282 instead of 141 files). The archive was regenerated cleanly, the IAP tests passed, and the final full-gate command above was rerun on the final tree with RC=0.

### 5.3 Gated crypto lab and web gates

Gated lab command (exit code 0):

```sh
PWNIX_CRYPTO_LAB=1 /Volumes/Code/Opensource/rt-research/.superpowers/sdd/supervisor/docker_lock.sh \
  docker compose --profile dind --profile crypto-lab run --rm gotool-dind sh -c \
  'go test ./internal/cryptoproof/lab ./internal/impactproof -run "TestLab|TestAllTokens" -count=1 -v'
```

Actual result: **`LAB_RC=0`; 7 top-level tests PASS, 19 `--- PASS` markers including subtests, 4 SKIP, 0 FAIL**:

- `ok pwnix/internal/cryptoproof/lab 0.805s` — 5 top-level PASS (`TestLabSpecsNeverMainnetAndImagesPinned`, `TestLabMissingImageSkip`, `TestLabCleanup`, `TestLabIsolationNoEgress`, `TestLabFixtureTargetScan`) and 4 SKIP (below).
- `ok pwnix/internal/impactproof 0.401s` — 2 top-level PASS (`TestLabOnlyNeedsToolApprovalButLiveNeedsTwoKeys`, `TestAllTokensLocalFork`).

The four pre-existing live-lab skips (no real chain containers started; no fake lab pass claimed):

- `TestLabEVMProvisionScanInspect` — `capability_unavailable:dind_unavailable: nested dind is not reachable for crypto lab: dind: GET /_ping: Get "http://dind:2375/_ping": dial tcp: lookup dind on 127.0.0.11:53: no such host`
- `TestLabSolanaProvisionScanInspect` — same `capability_unavailable:dind_unavailable` reason.
- `TestLabBitcoinProvisionScanInspect` — same `capability_unavailable:dind_unavailable` reason.
- `TestLabHardhatCompatibility` — `capability_unavailable:hardhat_image_unavailable: no digest-pinned Hardhat image resolved in Task 6; Anvil EVM lab is exercised by TestLabEVMProvisionScanInspect`

Web/Playwright gate: **not run / skipped honestly** — Task 14 changed no Web source, messages, types or config, and `web/node_modules` is absent in this worktree; no Task 14 web/browser pass is claimed. Task 13's merged web evidence on `main` remains 320/320 web tests, 63 static pages and Playwright 3 passed for the unchanged UI.

### 5.4 Diff/hygiene

After the final docs/acceptance commit on `task/v5-t14`:

- `git diff --check` → no output (RC=0).
- `git status --short` → no output (clean worktree).
- Rebase onto `main@c4cdff6`: the only conflict was roadmap lines 140–141; resolved preserving main U3 Task 11 status/counts (154 done / 145 remaining, U3 2/13) plus Task 14 branch additions; no code changes.
- `git log --oneline` → rebased implementation `da14f9e` (`feat(v5): add m11 reuse adapter and security e2e tests`), docs/acceptance `54d5062` (`docs(v5): add task 14 acceptance evidence and reconciliation`), review-fix `a2f684f` (`docs(v5): fix task 14 review blockers and permission names`), followed by the final hash-sync docs commit at branch HEAD (full hashes in the Task 14 completion report).
- No `.superpowers` file was staged; no `web/out`, `web/.next`, `web/test-results`, `web/tsconfig.tsbuildinfo` or other generated file was added; no `README.md` exists or was staged.
- No migration file was added or modified: `internal/store/migrations` ends at `00028_v2_u4_reports.sql`; next free is `00029`.

## 6. Migration mapping

- Latest applied on base `main@c4cdff6`: `00028_v2_u4_reports.sql`; next free `00029`.
- V5 owns `00026_v5_crypto_impact.sql`; Task 14 adds **no migration** and edits no applied migration.
- No `partner_asset_transfers` table exists in any migration; canonical transfer table is `crypto_asset_transfers`; canonical evidence table is V4 `target_evidence` (V5 logical `evidence_captures` map onto it via additive columns); canonical approval table is `approvals` with shared `domain.ApprovalKindImpactConfirmation`.

## 7. Counts / roadmap arithmetic

- Merged `main@c4cdff6` before Task 14 merge (includes U3 Task 11 merge `5e33e66` / docs `c4cdff6`): **299 total / 154 done (87 + V3 13 + D1b 12 + V4 16 + V5 13 + U3 2 + U4 11) / 145 remaining**, V5 13/14, V3 13/13, V4 16/16, U3 2/13 (Tasks 1,11), U4 11/11.
- Branch `task/v5-t14` (rebased on `main@c4cdff6`) Task 14 implemented pending independent review/merge: V5 becomes 14/14 once merged; expected merged counts **299 total / 155 done / 144 remaining**, U3 remains 2/13. Roadmap records Task 14 as pending review/merge and does not claim merged counts.
- Latest applied migration stays `00028_v2_u4_reports.sql`; next free `00029`.

## 8. M11 API reconciliation (actual code vs plan terms)

- Plan `impactproof.PartnerFlagSource`/`PartnerFlagRef`/`CreateFromPartnerFlag` — implemented exactly in `internal/impactproof/partnersource.go`; `SourcePartnerFlag` aliases `domain.SourcePartnerFlag`.
- Plan `impactproof.TransferService` — actual V5 transfer orchestration is `impactproof.Service` (approval/preview/finalize/execute) + `impactproof.Executor` (plan/sign/broadcast/verify) over canonical `crypto_asset_transfers`; no duplicate `TransferService` type/table was added.
- Plan `impactproof.RPCFactory`/`Signer` — actual injection points are `cryptoproof.Factory` + `HTTPClient`/`EndpointProvider` (and chain adapter `Config.HTTPClient`/`EndpointProvider`) and `impactproof.Service.KeyProvider` + `ChainAdapter.Sign`; no duplicate interface/type was added; contract test proves Tor-only transport routing and signer callback compile/execute.
- M11 remains future scope; V5 provides the adapter contract and docs mapping, not M11 Tor/partner operations.

## 9. Truthful skips, limitations and residuals

- **Gated live-chain lab skip (4 pre-existing `internal/cryptoproof/lab` tests):** `TestLabEVMProvisionScanInspect`, `TestLabSolanaProvisionScanInspect`, `TestLabBitcoinProvisionScanInspect` skipped because nested `dind` at `tcp://dind:2375` was unreachable (`lookup dind ... no such host`); `TestLabHardhatCompatibility` skipped because no digest-pinned Hardhat image was resolved in Task 6. The opt-in command still exercised 5 non-dind lab tests and 2 impactproof all-token tests; no real Anvil/Solana/Bitcoin container run is claimed. The default `go test ./internal/cryptoproof/lab` in the full gate also skips these 4 tests (package reported `ok`).
- **Web/Playwright skip:** Task 14 changed no `web/**` file and `web/node_modules` is absent; web tests/build/Playwright were not rerun and no Task 14 web pass is claimed (Task 13 merged results remain as recorded on `main`).
- **`RACE_SKIP`:** no race-detector run was performed in Task 14; no `-race` pass is claimed.
- **No live mainnet/testnet or live provider/Telegram test:** Task 14 security/e2e tests use real temp SQLite/artifact/sealed-evidence stores, loopback fake EVM JSON-RPC fixtures and a loopback `httptest` Telegram receiver; no real chain, external RPC, real Telegram delivery or mainnet funds were touched. No fake tx/receipt/evidence is accepted by tests.
- **M11 remains future scope:** V5 implements and tests the reuse adapter contract (`PartnerFlagSource`/`PartnerFlagRef`/`CreateFromPartnerFlag`) and injectable RPC/signer boundaries; it does not implement M11 partner capture, Tor networking or partner operations.
- **Residual API/UI scope:** Task 12/13 documented remaining gaps (RPC test-connection control and evidence retention/exemption default UI controls are not exposed); Task 14 did not add UI or API surface for them.
- **Memory erasure:** Go GC and best-effort byte zeroing cannot guarantee perfect memory erase; raw target key material is never persisted outside sealed evidence/vault and is zeroed best-effort after transient use.
- **Migration/docs scope:** no migration was added (latest `00028_v2_u4_reports.sql`, next free `00029`); no `README.md` exists in the repo, so none was staged; untracked `.superpowers` ledger files were not staged. The acceptance report commit cannot embed its own commit hash; actual branch HEAD is reported in the Task 14 completion response.

## 10. Rollback / incident summary

- Code rollback: revert Task 14 branch commit(s) (no migration/schema change, no persisted-state migration to undo).
- Runtime rollback: follow `docs/runbooks/crypto-impact-proof.md` §8 — disable mainnet via confirmed settings update/`mainnet_enabled=false`, revoke suspect destinations, stop engine/crypto jobs, investigate audited failures (`crypto_sweep_blocked`, `crypto_two_key_partial`, `crypto_evidence_*`), rotate any leaked operator secret, purge eligible evidence (blocked while active findings reference it) while retaining custody/audit metadata.
- No merge/push was performed; reviewer must independently verify and merge to `main`.
