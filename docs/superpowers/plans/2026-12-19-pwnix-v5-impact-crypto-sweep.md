# Pwnix V5 — Maximum-Damage Impact Proof for Private Keys, Flags & Crypto Wallet Sweep Implementation Plan

> **Status (2026-12-21):** V4 **COMPLETE / ACCEPTED 16/16 — CLOSED**; V3 **COMPLETE / ACCEPTED 13/13 — CLOSED** (`c8518b8`, docs `c2021d4`). V5 Tasks 1–11 **ACCEPTED/merged** (Task 1 `16bb269`; Task 2 `dca1a03`+`4cda3d0` migration `00026_v5_crypto_impact.sql`; Task 3 `3fbb220`+fixes; Task 4 `f4cce99`+`26d477c`; Task 5 `e0845a7`+fixes; Task 6 `8097010`; Task 7 `e794ade`+`27fee4e`; Task 8 `ba9b55d`+fixes; Task 9 `4fbad1d`+fixes; Task 10 `4c011c1`+`81b36ee`; Task 11 `8f11cda`; test clock fixes `bfa21be`/`cda6fc0`). Task 12 crypto proof API/Supervisor tools/raw evidence endpoints **ACCEPTED/merged** (`88bdef6` + fixes `fbafaa2`/`3a547ca`; 2-round review: blockers fixed, final context-propagation blocker fixed with production-wiring tests; full main Go gate RC=0). Latest applied migration `00026_v5_crypto_impact.sql`; next free `00027`. Task 13 crypto proof/raw evidence UI/settings **ACCEPTED/merged** (`64d85ad` + fix `8fd9c7e`; merge `f2bd8ba`; reviewer round 2 APPROVED session `ses_d66954edaffeYd3YCzjuCN8Fqz`; static export 63 pages, web tests 320 pass, Playwright 3 passed; blockers fixed: sign-only dry-run preview before mainnet finalize, persisted fee_policy_json render, EN/VI format+denied localization). Task 14 **ACCEPTED/merged** (`da14f9e` + docs `54d5062`/`a2f684f`/`b0a51a2`; merge `f0ab7f0`; reviewer FINDINGS only docs blocker fixed; full branch Go gate 83 ok+3 no-test, gated lab 4 truthful skips, web/Playwright honest skip). Final counts after Task 12 + U3 Task 1 + U4 + V5 Task 13 + U3 Task 11 + V5 Task 14 merges: **299 total / 155 done / 144 remaining** (V5 **14/14 COMPLETE**; U3 2/13 Tasks 1,11; U4 11/11).
>
> **Task 14 status (2026-12-22): DONE & reviewer findings fixed — merged on `main` `f0ab7f0` (branch `task/v5-t14`: `da14f9e` + docs `54d5062`/`a2f684f`/`b0a51a2`; reviewer session `ses_d65f67569ffetiWVlwpUQzI2cx` found one docs blocker `ApprovalKindAssetHandling` + permission typo, fixed and grep-verified; rebased onto `main@c4cdff6`).** Final Docker Go gate RC=0: `go build ./...`, `go vet ./...`, `gofmt -l .` clean, `go test -p 1 ./... -count=1` = 83 `ok` packages + 3 `[no test files]`, 0 fail; targeted named tests and IAP sync/buildable tests pass. Web/Playwright not rerun (no web changes; `web/node_modules` absent); gated lab opt-in command RC=0 = 7 top-level PASS + 4 pre-existing `internal/cryptoproof/lab` SKIP (3 `dind_unavailable`, 1 `hardhat_image_unavailable`, no real chain container run); `RACE_SKIP`; details recorded honestly in `docs/superpowers/reports/2026-12-22-pwnix-v5-acceptance.md`; no migration added (latest `00028_v2_u4_reports.sql`, next free `00029`).

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers/subagent-driven-development (recommended) or superpowers/executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver an authorized-target maximum-damage proof engine that captures and retains raw private keys, seeds, keystores, flags, dumps, session/message evidence and wallet balances/transactions; discovers keys across V4 app artifacts/REA evidence, source/config/log/DB/env and Frida; inspects EVM/Solana/Bitcoin wallets; proves an all-token sweep on local testnet/local fork first; and promotes to a two-key-approved live mainnet transfer with custody, evidence, verifier, V3 coverage/trigger and M11 reuse contracts.

**Architecture:** Extend the existing neutral V4 `internal/evidence` package additively (secret classes, sealed raw-evidence capture, registry/exemption, custody/access/retention; see Post-V4 baseline reconciliation below), plus `internal/impactproof` (proof-run state machine, chain-agnostic adapters, sweep/approval/caps/idempotency/verifier, coverage/trigger sinks) and `internal/cryptoproof` (key detectors, EVM/Solana/Bitcoin adapters, token enumeration, signing/broadcast, V4/Frida sources), plus `internal/cryptotools` (shared internal-tool registry). V3 `internal/campaign` implements the coverage sink and reuses `campaign.NotifyService`; V4 supplies artifact/REA sources; U1 approvals/policy/vault/artifacts/verify are reused; M9 reuses `impact_confirmation`; M11 implements `impactproof.PartnerFlagSource` and the Tor `RPCFactory` instead of a duplicate asset-transfer engine/table and consumes V5 evidence/transfer/report contracts; U4 later consumes `evidence.Reader` for raw report evidence.

**Tech Stack:** Go 1.26 stdlib + existing SQLite/modernc/goose/chi/testify; new pinned Go modules `go-ethereum`, `solana-go`, `btcsuite/btcd`+`btcutil`, `go-bip39`, `go-bip32`, `base58`; existing `internal/{domain,store,approval,policy,vault,secrets,artifacts,verify,scope,engine,agents,campaign}`; V4 artifact/REA packages verified at Task 1; Next.js 15/React static-export web with EN/VI messages; Docker-only tests/builds; lazy pinned images for Foundry/Anvil, Hardhat/ethers/viem, Solana CLI/test validator, Bitcoin Core.

**Spec:** `docs/superpowers/specs/2026-12-19-pwnix-impact-crypto-sweep-addendum.md`; V3 spec/plan `docs/superpowers/specs/2026-12-19-pwnix-campaign-concierge-agent-skills-design.md` and `docs/superpowers/plans/2026-12-19-pwnix-v3-campaign-concierge-agent-skills.md`; M11 addendum/plan; M9 addendum; U1 plan; roadmap `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md` §7/§10/§11.

## Global Constraints

- **GLOBAL MANDATORY — Tor-only Internet target egress (operator decision 2026-12-24):** every request to any Internet target or victim (HTTP/HTTPS/TCP/UDP/DNS, browser/scanners/recon/web/cloud/OSINT/partner/remote APIs, repo clone/fetch, OAST/notifications to Internet targets, PoC/replay, all engagements/roles/tools/jobs/APIs — NOT opt-in and NOT limited to anonymous/partner engagements) MUST use the Tor proxy chain (Tor SOCKS5 + DNS-over-Tor via the single shared `rtguard`/Tor egress guard). Direct dial/resolver, IPv6, system DNS, host networking, or any route bypassing Tor are forbidden. If Tor is unavailable/unbootstrapped/unhealthy/control or proxy fails/circuit fails, fail closed immediately with structured `tor_unavailable` (bounded Tor-only retries exhausted = terminal); NEVER retry/fallback over the real IP or direct connection. Real IP never enters logs/events/artifacts/approvals/reports/prompts/DB (Tor exit fingerprint hash only). Only explicitly private/internal local lab segments in operator policy are exempt; public/Internet resolution forces Tor. Tests/probes must prove the direct dialer/resolver is never called and Tor loss fails closed; if Tor egress is not wired yet for any path, Internet-target requests must fail closed `tor_unavailable` until wired. Full policy: `docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`.

- **100% Docker:** every Go/web/test/build command runs via `docker compose run --rm gotool ...`, `docker compose run --rm gotool-dind ...` (gated lab), or `docker compose run --rm web ...`; never host `go`, `gofmt`, `go vet`, `node`, `npm`, Python or chain binaries. Compose file is `compose.yaml`.
- **Worktree/review:** run each implementation task in an isolated worktree/branch from `main`; implementer commits on the branch; a fresh reviewer independently verifies and writes APPROVED; only then integrate. This docs task itself commits docs only, never pushes/cherry-picks. Never stage `.superpowers/` or `.commandcode/`.
- **TDD and truthful reports:** every implementation task writes the failing tests first, runs the exact failing command, implements, runs the exact package/full verification, and commits the exact message. Record commands, output, test counts, commit hash and limitations. Never report a skipped/gated test as pass; never fabricate tx hashes, balances, receipts, flags, keys, capability results or screenshots.
- **Migration:** exactly one new migration `internal/store/migrations/000NN_v5_crypto_impact.sql`; at Task 2 run `ls internal/store/migrations`, compute the next free sequential number after all applied migrations, `git mv` the placeholder to `${NEXT}_v5_crypto_impact.sql`, update every reference in this plan/ledger, and record the final number. Never edit applied migrations; explicit `-- +goose Down`.
- **Task 1 execution gate:** V5 executes after V4. Task 1 verifies the post-V4 HEAD (ignore other implementers' uncommitted changes), V3 campaign/coverage/trigger/notifier symbols, V4 app artifact/REA symbols, U1 approval/vault/artifacts/verify, M11 docs, and migration inventory. If a name/signature differs, adapt at the boundary and record it; never guess a V4 symbol. If V4 is not landed, stop with `v4_not_landed`.
- **Reuse, no duplicates:** V3 campaign/coverage/lab/trigger/notifier; V4 artifact/REA/mobile/desktop; U1 `approval.Service`, `policy` caps/step-up, `vault`/`secrets.Sealer`, `artifacts.Store`, `verify.Service`, events; U4 report later; M9 `impact_confirmation` reused; M11 partner capture/source/report but **no** `partner_asset_transfers` table, `AssetTransfer`/`AssetService` or second transfer engine. V5 owns `crypto_asset_transfers`, `evidence_captures`, custody, chain adapters and `impact_confirmation` if absent.
- **Authorized target evidence is mandatory:** raw target proof values (private keys/seeds/keystores/flags, DB/source/env dumps, session/auth tokens, private messages/data, balances/tx proof) are captured and retained as encrypted evidence with provenance/hash/custody/audit/retention and are readable by authenticated evidence UI/verifier/report under scoped exemption. **Do not** write blanket "never capture/read/artifacts/logs" rules that forbid authorized target evidence. Classify:
  - `SecretClassOperator`: provider/vault/Telegram/bridge/system secrets + unrelated third-party secrets — never captured/stored/readable, always redacted, never in report/Telegram.
  - `SecretClassTargetEvidence`: authorized target proof values — retained raw encrypted, readable under scope; may appear in evidence UI/verifier/report; never in Telegram/model prompts by default.
  - `SecretClassLabSeed`: owner-provided lab test credentials — masked unless captured from the lab target as proof and promoted.
- **Approvals/scope:** brief/plan/scope remain V3 operator-only; V5 proof approval/execute/destination/mainnet/waiver are operator-authenticated API actions, never Supervisor/LLM tools. The LLM cannot approve, consume, expand scope, register a destination, enable mainnet or waive. Lab/testnet execute requires `tool_invocation`; live mainnet requires `impact_confirmation` + `tool_invocation`, both hash-bound to the same canonical intent, plus policy/scope/caps/destination/lab-proof/dry-run. Two-key partial consumption fails closed with no broadcast.
- **Mainnet default off:** `lab_local` default; `testnet` opt-in; `mainnet` disabled with blank RPC refs. No bundled public mainnet RPC/API key; no mainnet auto-promotion; no fake testnet-as-mainnet. Irreversible real-system destruction remains out of scope.
- **Secrets/redaction:** operator-class secrets never in prompts/events/logs/artifacts/approvals/reports/Telegram/UI payloads. Target evidence raw bytes live only in sealed evidence artifacts + authenticated reader; lists/prompts/Telegram use masked previews/IDs/hashes. Raw evidence endpoints require scope + audit; purge/retention enforced. M11 flag exemption adapts to `evidence.Registry`; no second raw registry.
- **Tiered/lazy tooling:** base path is Go adapters + configured RPCs; Foundry/Anvil, Hardhat/ethers/viem, Solana validator/CLI, Bitcoin Core images are pulled/built only when the approved plan needs the chain. Missing/unverified image => explicit `capability_unavailable` skip, never a fake proof.
- **V3/V4/M9/M11 reconciliation:** V3 `secret_private_key_flag_exfil`/`crypto_wallet_compromise_sweep`, coverage statuses, lab_replay, trigger/notifier; V4 artifact/REA; M9 reuses `impact_confirmation`; M11 reuses evidence/transfer/custody and removes duplicate asset tables/service. Record doc/symbol deltas in the Task 1 ledger and final acceptance.
  - **Note (2026-12-20, Task 1 gate):** V3 code is already MERGED on `main` (migration `00020_v3_campaign_concierge.sql`, `internal/campaign/*`), so reconcile against the actual merged V3 symbols, not the plan text. V4 is **COMPLETE / ACCEPTED 16/16** on `main@622b614`; latest applied migration is **`00025_v4_mobile_desktop.sql`**; this plan's single migration takes the next free number **`00026`** (expected `00026_v5_crypto_impact.sql`, renumber again at Task 2 if needed). The earlier `00023`/`00024`+ note was stale and is superseded by the Task 1 baseline report. Full verified symbols and deltas are in `docs/superpowers/reports/2026-12-20-pwnix-v5-baseline-gate.md`.
- **Web:** static export (no dynamic `[id]` routes outside `[locale]`; query params only), EN/VI key parity, no raw evidence in DOM/localStorage/console/URL by default, explicit reveal via API; after `npm run build` restore `web/tsconfig.json`/`web/next-env.d.ts`, remove `web/tsconfig.tsbuildinfo`/`web/out`/`web/.next`/`web/test-results`.
- **Race:** use `gotool-race` only when present/verified; otherwise record `race_unavailable` truthfully; never claim `-race` pass.
- **No placeholders in code/docs:** the only placeholder is the migration `000NN` filename and `${NEXT}` renumber variable. All tests, schemas, routes, tool names, hashes and failure reasons are concrete.

## Post-V4 baseline reconciliation (Task 1, 2026-12-20, base `main@622b614`)

Verified in the V5 worktree; details/signatures are in `docs/superpowers/reports/2026-12-20-pwnix-v5-baseline-gate.md`.

- **Existing `internal/evidence` package:** V4 Task 5 already landed `internal/evidence` (`Store`, `Capture`, `OpenRaw`, `Purge`, `TransitionCustody`, `DeleteCapture`, `CaptureBinder`, `ScopeCaptureBinder`, `Exemptor`/`ScopedExemptor`, `AppendixSource`). V5 Task 3 MUST add its service/registry/reader files to this existing package additively and preserve the V4 API/tests — **do not create a second `internal/evidence` package or duplicate raw store**.
- **Existing domain types:** `domain.SecretClass` (`operator|target_evidence|lab_seed`) and `domain.EvidenceKind` already exist in `internal/domain/v4_evidence.go` (V4's 16-kind closed target-evidence vocabulary plus legacy finding kinds in `findings.go`). V4 constants are named `domain.EvidenceKindPrivateKey`, `EvidenceKindFlag`, `EvidenceKindSeedPhrase`, etc. (the plan's Task 2 snippet's `domain.EvidenceKindPrivateKey` name must adapt to the verified V4 names or add aliases). V5 Task 2 MUST NOT redeclare `SecretClass`/`EvidenceKind`/`EvidenceAccessLog`; extend/map additively. V5's `mnemonic`/`wif`/`solana_keypair`/`credential`/`message`/`wallet_balance` names diverge from V4 (`seed_phrase`, `private_message`, `crypto_balance`, no `wif`/`solana_keypair`/`credential`); record the final mapping/extension in the Task 2 report without breaking V4 `ValidTargetEvidenceKind`/`target_evidence.kind` CHECK. Reconciled constant naming for V5 tasks/tests: existing `domain.EvidenceKindPrivateKey` and V5 additive `domain.EvidenceKindCredential` following the V4 `EvidenceKind*` naming convention; the Task 2 implementer decides exact additive constant names and records them in the Task 2 report.
- **Existing evidence tables:** `00025_v4_mobile_desktop.sql` already creates `target_evidence`, `evidence_access_log`, and `impact_proofs`. V5 spec §11.1's `evidence_access_log` name collides with V4's table and V4 `TestV4M10M11Reconciliation` asserts table-family uniqueness (`target_evidence`, `evidence_access*`, `impact_proof*`). V5 Task 2 MUST reconcile `evidence_captures`/`evidence_exemptions`/custody tables additively with V4's canonical tables (reuse/extend or use non-colliding additive sidecar tables) and record the final migration/table/column mapping; never edit `00025` or break V4 reconciliation tests.
- **V4 artifact/REA sources (verified):** `internal/platformapp.ArtifactService.Ingest/Validate`, `domain.AppArtifact`/`PlatformTarget`, `internal/reaadapter.CLIAdapter`/`MCPAdapter`/`ImportEvidence`/`Pins`/`ValidatePins`, `internal/platform.CodeREAProviderUnavailable = "rea_provider_unavailable"` (license_gated → `provider_license_unverified`, unverified/skipped → `capability_skip`; `engine.AgentRoleAllowedForNode` returns `rea_provider_unavailable` for `rea_analyst` without provider context), `internal/evidence.ScopeCaptureBinder` (validates validated same-engagement app artifact + scope rule/approved brief + bound non-expired approval), `internal/campaign.PlatformChainHandler` (fields include `Evidence *evidence.Store`, `Notifier Notifier`, `Coverage *CoverageService`, `ScopeRef/ApprovalID/ArtifactID`). V5 reads V4 artifacts/evidence IDs; no acquisition/REA implementation.
- **V3 contracts (verified):** `campaign.Notifier{NotifyTrigger(ctx, domain.CampaignTrigger) error}`, `campaign.NotifyService{Store, Redactor, Sender, Now, MaxAttempts}` with `NotifyTrigger`/`Enqueue`/`DispatchPending`; `domain.CampaignTrigger` fields `ID, EngagementID, Phase, Kind, RunID, NodeID, LabID, DedupeKey, PayloadRedactedJSON, CreatedAt, NotifiedAt, NotifyError` (no standalone `NotifyTrigger` type; no campaign package `CampaignTrigger`). `campaign.CoverageService{Store, Now, NewID, Redactor}` with `AddCandidate`, `UpdateStatus`, `ExtractFromToolInvocation`, `Review`, `ConvergenceAudit`, `AddPlatformGoals`, `RequireProof`; actual statuses `untested|in_progress|verified|not_vulnerable|blocked|skipped` and skip reasons `out_of_scope|policy_denied|cap_blocked|capability_unavailable|owner_waived`. V3 Tasks 9–13 (campaign HTTP routes/UI/Playwright/`campaign_review`) are still absent — V5 adds its own routes additively.
- **U1 approvals (verified):** `approval.Service{Store, Now}` with `Request(ctx, RequestInput) (*domain.Approval, error)`, `Decide(ctx,id,target,reason)`, `Consume(ctx,id,approvalHash,actorKind,ref)`, `List`; store also has `ConsumeApproval`/`ConsumeApprovalForRef(ctx,id,ref,now)`; `domain.Approval.InvocationHash` (not `ApprovalHash`); `ApprovalKindImpactConfirmation`/`impact_confirmation` is **absent** on main@622b614, so V5 owns adding it and M9 reuses it. Artifacts: `Put`, `PutReader`, `PutOrReuse`, `DeleteIfUnreferenced`, `RemoveArtifactFile`, `Read` (no forced `Delete` yet). Verify: `verify.Service.AddEvidence`.
- **M9/M11 docs:** M11 plan/addendum were reconciled to remove duplicate asset transfer table/engine/approval class in favor of V5 contracts; M9 plan/addendum record V5 ownership/reuse of `impact_confirmation`.

---

## File Structure

| Path | Responsibility |
|---|---|
| `internal/store/migrations/000NN_v5_crypto_impact.sql` | Evidence capture/exemption/custody/access, crypto config/RPC/destination, proof/finding/plan/items/transfers/tx evidence/capabilities tables + indexes/Down |
| `internal/domain/evidence.go` (+test) | Additive V5 types (`EvidenceCapture`, `EvidenceExemption`, `EvidenceCustodyEntry`, access helpers) consuming/extending existing V4 `domain.SecretClass`/`EvidenceKind`/`EvidenceAccessLog`/`TargetEvidence`; V5 adds additive kind constants/validation; never redeclares V4 types |
| `internal/domain/cryptoproof.go` (+test) | Chain/network/status/format/key-source/asset/capability enums and proof/finding/plan/item/transfer/evidence structs |
| `internal/store/evidence.go`, `internal/store/cryptoproof.go` (+tests) | CRUD/list/atomic nonce/idempotency/custody/access/exemption persistence reconciled with existing V4 `store/v4_evidence.go` tables |
| `internal/evidence/{service.go,registry.go,reader.go,manifest.go,retention.go,access.go}` (+tests) | Additive files in the existing V4 `internal/evidence` package (preserve `Store`/`Capture`/`OpenRaw`/`ScopeCaptureBinder`/`Exemptor`/`AppendixSource`): sealed raw-evidence capture/read, class enforcement, registry/RedactExcept/RedactAll, custody, manifest, access/purge |
| `internal/impactproof/{contracts.go,service.go,state.go,sweep.go,approval.go,caps.go,verify.go,triggers.go,metrics.go,partnersource.go}` (+tests) | Chain-agnostic proof orchestration, intent/plan hashes, approvals/caps/idempotency, verifier, metric/trigger sinks, M11 flag source contract |
| `internal/cryptoproof/{scan.go,keys.go,keystore.go,artifactsource.go,frida.go,detect.go}` (+tests, `testdata/`) | Key/seed/keystore/flag detection, validation, safe artifact/Frida sources, evidence capture |
| `internal/cryptoproof/{evm,solana,bitcoin}/*.go` (+tests) | Chain adapters: RPC clients, inspection/token enumeration, plan/sign/broadcast/receipt, capability probes |
| `internal/cryptoproof/lab/*.go` (+tests), `docker/crypto-lab-target.Dockerfile`, `compose.yaml` `crypto-lab`/`crypto-tools` profiles | Lab chain provisioning/fixture target, gated Anvil/Hardhat/Solana/bitcoind runs, lazy images |
| `internal/cryptotools/{specs.go,register.go,executor.go}` (+tests) | Internal tool specs/handlers/registration and role/policy/caps wiring |
| `internal/policy/{policy_crypto.go,policy_crypto_test.go}`, `internal/domain/security.go` | `crypto` pack/classes, step-up, `impact_confirmation` kind if absent |
| `internal/engine/{crypto_impact.go,crypto_impact_test.go,jobs.go,worker.go}`, `internal/engine/internal_tools.go` | `crypto_proof` jobs, lab_replay gate, post-run coverage/trigger dispatch, tool registration |
| `internal/campaign/crypto_sink.go`, `internal/campaign/crypto_trigger.go` (+tests) | V3 coverage/impact-goal sink and wallet-milestone trigger adapter (no campaign import in impactproof) |
| `internal/agents/supervisor.go` (+test) | `request_crypto_proof`/`crypto_proof_status` orchestration tools; no approve/execute |
| `internal/api/{cryptoproof.go,evidence.go}` (+tests), `internal/api/server.go` | REST routes, settings/config/destinations/capabilities, raw evidence scope/audit, wiring |
| `cmd/pwnixd/main.go`, `cmd/pwnixw/main.go`, `internal/config/config.go` (+tests) | Service/engine/adapters/registry wiring, mainnet default off, runtime env caps |
| `web/app/[locale]/crypto/page.tsx`, `web/app/[locale]/settings/crypto/page.tsx`, `web/components/{CryptoProofClient,EvidencePanel,CryptoSettingsClient}.tsx`, `web/lib/{api,types,apiPaths}`, `web/messages/{en,vi}.json` (+tests) | Proof/evidence/settings UI, masked/reveal, preview/approval/tx/trigger status, EN/VI |
| `web/tests/browser/crypto-impact.spec.mjs`, `web/tests/crypto-*.test.mjs` | Playwright mocked flow + screenshots (never committed) |
| `docs/guides/crypto-impact-proof.md`, `docs/runbooks/crypto-impact-proof.md`, roadmap/status/acceptance updates | Operator/security/chain/evidence/M11 docs, exact commands/limits/skips, truthful acceptance |
| `internal/impactproof/m11_contract_test.go`, `internal/impactproof/partnersource_test.go` | M11 reuse contract (fake partner flag source, no duplicate tables) |

---

### Task 1: Execution-time post-V4 reconciliation and baseline gate

**Status: DONE & reviewer APPROVED — merged on `main` `16bb269` + `e2f7476` (branch `d9ec738` + `92364e8`; reviewer session `ses_d6baecce3ffe8Kp9W0EA44nCdt`, 2026-12-20); docs-only, latest migration remains `00025` (next free `00026`).**

**Files:**
- Create (committed at execution): `docs/superpowers/reports/2026-12-20-pwnix-v5-baseline-gate.md` (use actual execution UTC date; replace the date in the filename).
- Modify (only if the gate records a required symbol/path delta): `docs/superpowers/plans/2026-12-19-pwnix-v5-impact-crypto-sweep.md`, `docs/superpowers/specs/2026-12-19-pwnix-impact-crypto-sweep-addendum.md`, `docs/superpowers/plans/2026-12-18-pwnix-m11-anonymized-egress.md`, `docs/superpowers/specs/2026-12-18-pwnix-anonymized-egress-addendum.md`, `docs/superpowers/plans/2026-12-18-pwnix-m9-attack-coverage.md`, `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md`.
- Read-only: `internal/campaign/*`, `internal/agents/*`, `internal/approval/*`, `internal/vault/*`, `internal/artifacts/*`, `internal/verify/*`, `internal/engine/*`, V4 packages, `internal/store/migrations/*`.

**Interfaces:**
- Consumes: committed V3 campaign/coverage/trigger/notifier contracts; V4 artifact/REA contracts; U1 approval/policy/vault/artifacts/verify; M11 docs; current HEAD/migration list.
- Produces: a dated baseline ledger with exact HEAD/migration numbers, verified symbol signatures, V4 package/evidence paths, M11 reconciliation deltas, and the final migration number. No production code in this task.

**Steps:**
- [x] **Step 1: Run the exact gate commands** in the V5 worktree:
```sh
git log -1 --oneline
ls internal/store/migrations
git log --oneline --grep='v4' --all | head -20
go list ./internal/... | grep -Ei 'rea|mobile|desktop|artifact|app' || true
grep -R "type NotifyService\|type Notifier interface\|NotifyTrigger\|CampaignTrigger" -n internal/campaign internal/domain | head -40
grep -R "type CoverageService\|func (s \*CoverageService) AddCandidate\|func (s \*CoverageService) UpdateStatus" -n internal/campaign | head -20
grep -R "ApprovalKindImpactConfirmation\|impact_confirmation" -n internal/domain internal/policy internal/approval || true
grep -R "type Service struct\|func (s \*Service) Request\|func (s \*Service) Consume" -n internal/approval | head -20
grep -R "func (s \*Store) Put\|func (s \*Store) Read" -n internal/artifacts | head -20
test -f internal/agents/skills/rea_analyst.md && test -f internal/agents/skills/lab_replay.md
```
- [x] **Step 2: Verify V4 is landed.** Require a V4 plan/spec commit and at least one V4 artifact/REA package or adapter path. If not present, stop with `v4_not_landed`; do not invent V4 symbols. Record the exact V4 packages, artifact IDs/evidence IDs and any `rea_provider_unavailable` capability semantics in the ledger.
- [x] **Step 3: Record the contract ledger** in the dated report: HEAD, applied migrations, next free migration number, exact `campaign.Notifier`/`NotifyService`/`CampaignTrigger` fields, `CoverageService` methods, approval request/consume signatures, artifacts read/put signatures, V4 artifact/REA symbols, M11 plan/addendum sections that must be updated, and any deltas from this plan. Never stage `.superpowers`.
- [x] **Step 4: Reconcile docs only where required** (no production code): update the M11 plan/addendum to replace `partner_asset_transfers`/`AssetTransfer`/`AssetService`/`asset_handling` with V5 `crypto_asset_transfers`/`impactproof.TransferService`/`impact_confirmation`+`tool_invocation`; update the M9 plan/addendum to record V5 ownership of `impact_confirmation` if it is absent and M9 reuse; update the roadmap order/status/count truthfully. If the symbols match and no doc change is required, record `no_doc_delta` in the ledger.
- [x] **Step 5: Commit the gate** `DATE=$(date -u +%F); git add "docs/superpowers/reports/${DATE}-pwnix-v5-baseline-gate.md"` (plus any reconciled docs) `&& git commit -m "docs(v5): record post-v4 baseline and m9/m11 reconciliation"`. No push/cherry-pick in this docs task.

---

### Task 2: V5 migration, domain model and store CRUD

**Status: DONE & reviewer APPROVED — merged on `main` `dca1a03` + fix `4cda3d0` (reviewer session `ses_d6b90d89effeMsPqznfNhqwR4g`, 2026-12-21); migration `00026_v5_crypto_impact.sql`, next free `00027`; physical schema mapping in `docs/superpowers/reports/2026-12-20-pwnix-v5-task2-schema-mapping.md`. Review-fix commit hardened purge/exemption revocation, mainnet tx-evidence verifier mode, closed kind->format validation, custody chain monotonic order/empty-chain fail closed, V4/V5 evidence_access_log compatibility.**

**Files:**
- Create: `internal/store/migrations/000NN_v5_crypto_impact.sql`
- Create: `internal/domain/evidence.go`, `internal/domain/evidence_test.go`
- Create: `internal/domain/cryptoproof.go`, `internal/domain/cryptoproof_test.go`
- Create: `internal/store/evidence.go`, `internal/store/evidence_test.go`
- Create: `internal/store/cryptoproof.go`, `internal/store/cryptoproof_test.go`

**Interfaces:**
- Consumes: Task 1 ledger; existing `store.Store`/SQLite/goose conventions, `domain.Engagement`, `domain.Artifact`, `domain.Evidence`.
- Consumes/extends existing V4 domain types additively (never redeclare): `domain.SecretClass` (`operator|target_evidence|lab_seed`), `domain.EvidenceKind` (V4 16-kind closed vocabulary/constants such as `EvidenceKindPrivateKey` plus additive V5 kind constants/validation such as `EvidenceKindCredential`; Task 2 implementer decides exact additive constant names following V4 `EvidenceKind*` naming and records them), and existing `domain.EvidenceAccessLog` (V4 schema; extend/consume additively, never redeclare).
- Produces V5 additive enums/structs from spec §11: `EvidenceCapture`, `EvidenceExemption`, `EvidenceCustodyEntry` (+ access helpers reconciled with V4 `EvidenceAccessLog`), `Chain` (`evm|solana|bitcoin`, constants `ChainEVM/ChainSolana/ChainBitcoin`), `Network` (`lab_local|testnet|mainnet`, constants `NetworkLabLocal/NetworkTestnet/NetworkMainnet`), `AssetKind` (`native|erc20|spl|btc_utxo`, constants `AssetNative/AssetERC20/AssetSPL/AssetBTCUTXO`), `CryptoProofStatus`, `KeyFormat`, `KeySourceKind`, `SweepPlanStatus`, `AssetTransferStatus`, `TxVerificationMode`, `CapabilityStatus`; structs `CryptoProofConfig`, `CryptoRPCEndpoint`, `CryptoDestination`, `CryptoProofRun`, `CryptoWalletFinding`, `CryptoSweepPlan`, `CryptoSweepPlanItem`, `CryptoAssetTransfer`, `CryptoTxEvidence`, `CryptoCapability`; all `Valid()`/`Validate()`. `internal/impactproof` re-exports the chain/network/asset constants (Task 5) so adapters/tests use one vocabulary.
- Store methods: `CreateEvidenceCapture/GetEvidenceCapture/ListEvidenceCaptures/UpdateEvidenceCapturePurge`; `CreateEvidenceExemption/GetActiveEvidenceExemption/RevokeEvidenceExemption/ListEvidenceExemptions`; `AppendEvidenceCustodyEntry/ListEvidenceCustodyEntries/VerifyEvidenceCustodyChain`; `AppendEvidenceAccessLog/ListEvidenceAccessLogs` (reconcile names with existing V4 `store.RecordEvidenceAccess`/`ListEvidenceAccessLog`); config/RPC/destination CRUD; `CreateCryptoProofRun/GetCryptoProofRun/ListCryptoProofRuns/UpdateCryptoProofRun`; `UpsertCryptoWalletFinding/ListCryptoWalletFindings/GetCryptoWalletFinding`; `CreateCryptoSweepPlan/GetCryptoSweepPlan/UpdateCryptoSweepPlan/AddCryptoSweepPlanItem/ListCryptoSweepPlanItems`; `ReserveCryptoTransfer/UpdateCryptoTransfer/GetCryptoTransfer/ListCryptoTransfersByPlan` (atomic idempotency/nonce reservation); `CreateCryptoTxEvidence/GetCryptoTxEvidence/ListCryptoTxEvidence`; capability upsert/list.

**Steps:**
- [x] **Step 1: Write failing tests** in `internal/domain/evidence_test.go`, `internal/domain/cryptoproof_test.go`, `internal/store/evidence_test.go`, `internal/store/cryptoproof_test.go`:
```go
func TestEvidenceCaptureValidationAndClasses(t *testing.T) {
    c := domain.EvidenceCapture{ID: "cap-1", EngagementID: "eng-1", Class: domain.SecretClassTargetEvidence, OriginClass: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindPrivateKey, Format: "evm_private_key", Source: "app/config.json", ArtifactID: "art-1", PlaintextSHA256: "sha256:" + strings.Repeat("a", 64), CiphertextSHA256: "sha256:" + strings.Repeat("b", 64), SizeBytes: 64, MaskedPreview: "0x4c08…2318", RawReadable: true, CapturedAt: time.Now().UTC()}
    require.NoError(t, c.Validate())
    c.Class = domain.SecretClassOperator
    require.Error(t, c.Validate(), "operator-class values are never captured as evidence")
    c.Class = domain.SecretClassLabSeed
    require.Error(t, c.Validate(), "lab seed requires origin/class consistency and explicit promotion state")
}
```
```go
func TestCryptoProofDomainAndMainnetDefaults(t *testing.T) {
    r := domain.CryptoProofRun{ID: "proof-1", EngagementID: "eng-1", Kind: domain.ProofKeyDiscovery, Status: domain.ProofRequested, Chain: domain.ChainEVM, Network: domain.NetworkLabLocal, SourceKind: domain.SourceAppArtifact, SourceRef: "art-1", CreatedBy: "operator", CreatedAt: time.Now().UTC()}
    require.NoError(t, r.Validate())
    r.Network = domain.NetworkMainnet
    r.Status = domain.ProofApproved
    require.Error(t, r.Validate(), "live mainnet requires destination, lab proof and approvals")
    tr := domain.CryptoAssetTransfer{ID: "tx-1", PlanID: "plan-1", Chain: domain.ChainEVM, Network: domain.NetworkLabLocal, FromAddress: "0xfrom", ToAddress: "0xto", AssetKind: domain.AssetNative, AmountAtomic: "1000", IdempotencyKey: "idem-1", Status: domain.TransferPlanned}
    require.NoError(t, tr.Validate())
    tr.AmountAtomic = "-1"
    require.Error(t, tr.Validate())
}
```
```go
func TestCryptoStoreUniquenessAndIdempotency(t *testing.T) {
    st := newTestStore(t); ctx := context.Background(); eng := seedEngagement(t, st)
    cap := domain.EvidenceCapture{ID: "cap-1", EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence, OriginClass: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindPrivateKey, Format: "evm_private_key", Source: "config", ArtifactID: "art-1", PlaintextSHA256: "sha256:" + strings.Repeat("a", 64), CiphertextSHA256: "sha256:" + strings.Repeat("b", 64), SizeBytes: 1, MaskedPreview: "0x…", RawReadable: true, CapturedAt: time.Now().UTC()}
    require.NoError(t, st.CreateEvidenceCapture(ctx, cap))
    _, err := st.CreateEvidenceCapture(ctx, cap); require.ErrorIs(t, err, store.ErrConflict)
    plan := domain.CryptoSweepPlan{ID: "plan-1", ProofRunID: "proof-1", EngagementID: eng.ID, Chain: domain.ChainEVM, Network: domain.NetworkLabLocal, FromAddress: "0xfrom", DestinationAddress: "0xto", Status: domain.SweepDraft, IntentHash: "sha256:" + strings.Repeat("c", 64), PlanHash: "sha256:" + strings.Repeat("d", 64)}
    require.NoError(t, st.CreateCryptoSweepPlan(ctx, plan))
    tr := domain.CryptoAssetTransfer{ID: "tx-1", PlanID: plan.ID, Chain: domain.ChainEVM, Network: domain.NetworkLabLocal, FromAddress: "0xfrom", ToAddress: "0xto", AssetKind: domain.AssetNative, AmountAtomic: "1000", IdempotencyKey: "idem-1", Status: domain.TransferPlanned}
    require.NoError(t, st.ReserveCryptoTransfer(ctx, tr))
    _, err = st.ReserveCryptoTransfer(ctx, tr); require.ErrorIs(t, err, store.ErrConflict)
}
```
```go
func TestCryptoMigrationUpDown(t *testing.T) {
    // open temp SQLite, goose Up all, assert every V5 table/index/CHECK exists,
    // goose DownTo(previous migration), assert V5 tables absent, goose Up again.
}
```
- [x] **Step 2: Run failing:** `docker compose run --rm gotool sh -c 'go test ./internal/domain ./internal/store -run "TestEvidenceCapture|TestCryptoProofDomain|TestCryptoStore|TestCryptoMigration" -count=1'` → FAIL.
- [x] **Step 3: Implement** the placeholder migration with all tables/indexes/CHECKs from spec §11 reconciled additively against existing V4 `target_evidence`/`evidence_access_log`/`impact_proofs` and domain `SecretClass`/`EvidenceKind`/`EvidenceAccessLog` (never redeclare V4 types; no duplicate tables; record final mapping), including `evidence_captures` no raw column (if used additively), 32-byte salt CHECK, partial unique indexes for active exemptions/tx hashes/nonces; domain types/validators (strict IDs/hashes/atomic integers/class-format consistency/mainnet gate), store methods with `BEGIN IMMEDIATE` for custody/nonce/idempotency, `ON CONFLICT` semantics, `store.ErrConflict`, and migration up/down test. At execution: `ls internal/store/migrations`, `LAST=$(ls internal/store/migrations | grep -E '^[0-9]{5}_' | sort | tail -1 | cut -c1-5)`, `NEXT=$(awk -v n="$LAST" 'BEGIN { printf "%05d", n + 1 }')`, `git mv internal/store/migrations/000NN_v5_crypto_impact.sql "internal/store/migrations/${NEXT}_v5_crypto_impact.sql"`, update every reference.
- [x] **Step 4: Verify:** `docker compose run --rm gotool sh -c 'go test ./internal/domain ./internal/store -count=1 && go vet ./... && test -z "$(gofmt -l .)"'` → PASS.
- [x] **Step 5: Commit:** `git add internal/domain/evidence.go internal/domain/evidence_test.go internal/domain/cryptoproof.go internal/domain/cryptoproof_test.go internal/store/evidence.go internal/store/evidence_test.go internal/store/cryptoproof.go internal/store/cryptoproof_test.go internal/store/migrations/${NEXT}_v5_crypto_impact.sql && git commit -m "feat(v5): add crypto impact domain, store and migration"`.

---

### Task 3: Authorized target evidence service, registry, custody and raw reader

**Status: DONE & reviewer APPROVED — merged on `main` `3fbb220` + fixes `2f2ddec`/`c66d07d`/`a47373f` (reviewer session `ses_d6b648baaffeBU68gwr75JG0Io`, 2026-12-21); additive in existing V4 `internal/evidence` package; no migration changes (`00026` latest, next free `00027`). Review-fix commits hardened engagement/purpose-scoped `RedactExceptForRedactor` with explicit exact-secret matchers only (auto-wired BaseRedactor, fail-closed generic callback), fail-closed restart reload, strict exemption artifact binding, lab provenance/exempt sync, purge retry/idempotence/shared artifact accounting, metadata operator-secret scan, capture rollback and per-capture/per-run quotas; `RACE_SKIP` (no gotool-race; gotool CGO_ENABLED=0/no gcc).**

**Files:**
- Create additively inside existing V4 `internal/evidence` package (do not create a second package or redeclare V4 `Store`/`Capture`/`OpenRaw`/`ScopeCaptureBinder`/`Exemptor`/`AppendixSource`): `internal/evidence/service.go`, `internal/evidence/registry.go`, `internal/evidence/reader.go`, `internal/evidence/manifest.go`, `internal/evidence/access.go`, `internal/evidence/retention.go`
- Create: `internal/evidence/service_test.go`, `internal/evidence/registry_test.go`, `internal/evidence/reader_test.go`, `internal/evidence/custody_test.go`, `internal/evidence/retention_test.go`
- Test fixtures: `internal/evidence/testdata/` (test key/seed/flag/dump sentinels; no production secrets).

**Interfaces:**
- Consumes: Task 2 domain/store; `secrets.Sealer`; `artifacts.Store.Put/Read`; `vault.Redactor`; `verify.Service.AddEvidence`; `store.AppendEvent`.
- Produces:
```go
type Service struct { Store *store.Store; Artifacts *artifacts.Store; Sealer *secrets.Sealer; Verify *verify.Service; Redactor *vault.Redactor; Registry *Registry; Now func() time.Time; NewID func() string }
type CaptureRequest struct { EngagementID, RunID, NodeID, FindingID, LabID, OperationID string; Class domain.SecretClass; Kind domain.EvidenceKind; Format, Chain, Address, Source, SourceRef string; Data []byte; ProvenanceJSON json.RawMessage; RequestExemptionScopes []string; RetentionDays int; CapturedBy string }
func (s *Service) Capture(ctx context.Context, in CaptureRequest) (domain.EvidenceCapture, error)
func (s *Service) OpenRaw(ctx context.Context, captureID string, actor Actor, purpose Purpose) ([]byte, error)
func (s *Service) PromoteLabSeed(ctx context.Context, captureID, actor, reason string) (domain.EvidenceCapture, error)
func (s *Service) Purge(ctx context.Context, captureID, actor, reason string) error
type Registry struct { mu sync.RWMutex; entries map[string]registryEntry; store *store.Store; redactor *vault.Redactor }
func (r *Registry) Add(captureID string, class domain.SecretClass, raw []byte, exemptionScopes []string) error
func (r *Registry) RedactExcept(s string, base func(string) string) string
func (r *Registry) RedactAll(s string, base func(string) string) string
func (r *Registry) LoadExemptions(ctx context.Context) error
```
- `Actor{Kind,ID}`; `Purpose` (`ui_reveal|verifier|report|export`); `ErrOperatorClassNotCapturable`, `ErrEvidenceScopeRequired`, `ErrEvidenceHashMismatch`, `ErrEvidencePurged`, `ErrOperatorSecretInTarget`, `ErrLabSeedNotPromoted`.

**Steps:**
- [x] **Step 1: Write failing tests**:
```go
func TestTargetEvidenceRawRetainedReadableAndEncryptedAtRest(t *testing.T) {
    svc, st := newEvidenceService(t); ctx := context.Background(); eng := seedEngagement(t, st)
    raw := []byte("0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318")
    cap, err := svc.Capture(ctx, evidence.CaptureRequest{EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindPrivateKey, Format: "evm_private_key", Source: "app/config.json", Data: raw, RequestExemptionScopes: []string{"evidence_ui","verifier","report"}, CapturedBy: "operator"})
    require.NoError(t, err); require.NotEmpty(t, cap.ArtifactID); require.NotContains(t, cap.MaskedPreview, "4c0883")
    cipher, _, err := svc.Artifacts.Read(ctx, cap.ArtifactID, 1<<20); require.NoError(t, err)
    require.NotContains(t, string(cipher), string(raw))
    got, err := svc.OpenRaw(ctx, cap.ID, evidence.Actor{Kind: "operator", ID: "op-1"}, evidence.PurposeReport)
    require.NoError(t, err); require.Equal(t, raw, got)
    logs, _ := st.ListEvidenceAccessLogs(ctx, cap.ID); require.Len(t, logs, 1); require.True(t, logs[0].Allowed)
}
```
```go
func TestOperatorSecretNeverCapturedAndLabSeedMasked(t *testing.T) {
    svc, st := newEvidenceService(t); ctx := context.Background(); eng := seedEngagement(t, st)
    _, err := svc.Capture(ctx, evidence.CaptureRequest{EngagementID: eng.ID, Class: domain.SecretClassOperator, Kind: domain.EvidenceKindCredential, Source: "operator", Data: []byte("vault-master-key")})
    require.ErrorIs(t, err, evidence.ErrOperatorClassNotCapturable)
    cap, err := svc.Capture(ctx, evidence.CaptureRequest{EngagementID: eng.ID, Class: domain.SecretClassLabSeed, Kind: domain.EvidenceKindCredential, Source: "lab-seed", Data: []byte("lab-password")})
    require.NoError(t, err)
    _, err = svc.OpenRaw(ctx, cap.ID, evidence.Actor{Kind: "operator", ID: "op-1"}, evidence.PurposeUIReveal)
    require.ErrorIs(t, err, evidence.ErrLabSeedNotPromoted)
    promoted, err := svc.PromoteLabSeed(ctx, cap.ID, "op-1", "captured from lab target as proof")
    require.NoError(t, err); require.Equal(t, domain.SecretClassTargetEvidence, promoted.Class); require.Equal(t, domain.SecretClassLabSeed, promoted.OriginClass)
}
```
Add: `TestEvidenceDumpSessionMessageKinds` (DB/source/env dump, session/auth token, private message/data capture with provenance and raw read under `report` scope), `TestEvidenceExemptionScopeAndTamper` (no scope 403; wrong hash/expired/revoked fail), `TestRegistryRestoresOnlyTargetEvidence` (operator/lab seed stay redacted; target evidence restored), `TestCustodyChain` (append/verify/tamper), `TestEvidencePurge` (ciphertext/file raw sentinel absent, metadata/custody remain), `TestEvidenceRestartReload` (fresh registry from store), `TestEvidenceHashMismatchRejected`, `TestOperatorSecretInTargetRejected` (target bytes contain operator sentinel => fail & event only hash).
- [x] **Step 2: Run failing:** `docker compose run --rm gotool sh -c 'go test ./internal/evidence -run "TestTargetEvidence|TestOperatorSecret|TestEvidence|TestRegistry|TestCustody|TestLabSeed" -count=1'` → FAIL.
- [x] **Step 3: Implement** `Service.Capture`: validate class/kind/format; scan for known operator secrets (vault redactor values) before sealing; seal with `Sealer`; `Artifacts.Put` ciphertext; create `domain.Evidence` metadata via `Verify.AddEvidence`; persist `evidence_captures`; create requested exemptions (operator-only; `prompt` never auto-granted); `Registry.Add` target evidence only; append custody `captured`,`sealed`; event IDs/hashes only; zero temp buffers. `OpenRaw`: load capture, require not purged, exemption active for purpose/scope + content hash, decrypt, audit access, return; errors never include raw. `Registry`: store raw strings in memory keyed by capture; `RedactExcept` base then restore target evidence; `RedactAll` base + redact all; `LoadExemptions` joins active exemptions; no operator class. `Purge`: delete sealed artifact (or `DeleteIfUnreferenced` then forced when safe), clear raw_readable, custody `purged`, event counts. `Manifest` deterministic JSON counts/hashes. `Retention` default 90/max 365.
- [x] **Step 4: Verify:** `docker compose run --rm gotool sh -c 'go test ./internal/evidence ./internal/domain ./internal/store -count=1 && go vet ./... && test -z "$(gofmt -l .)"'` → PASS.
- [x] **Step 5: Commit:** `git add internal/evidence internal/domain/evidence.go internal/domain/evidence_test.go internal/store/evidence.go internal/store/evidence_test.go && git commit -m "feat(v5): add authorized target evidence capture, custody and raw reader"`.

---

### Task 4: Key, seed, keystore and flag discovery with V4/Frida sources

**Status: DONE & reviewer APPROVED — merged on `main` `f4cce99` + fix `26d477c` (reviewer session `ses_d6b0cde59ffeQGy1QdzciwjuiC`, 2026-12-21); no migration edits (`00026` latest, next free `00027`). Review-fix commit hardened archive bomb/encrypted/declared-total rejection tests, per-engagement persisted fingerprint salt (override must match or fail closed), V4 artifact source_ref identity preservation, lab context forcing `SecretClassLabSeed`, and bounded BIP39/wallet.dat scanning.**

**Files:**
- Create: `internal/cryptoproof/scan.go`, `internal/cryptoproof/keys.go`, `internal/cryptoproof/keystore.go`, `internal/cryptoproof/detect.go`, `internal/cryptoproof/artifactsource.go`, `internal/cryptoproof/frida.go`
- Create: `internal/cryptoproof/scan_test.go`, `internal/cryptoproof/keys_test.go`, `internal/cryptoproof/keystore_test.go`, `internal/cryptoproof/artifactsource_test.go`, `internal/cryptoproof/frida_test.go`
- Create fixtures: `internal/cryptoproof/testdata/keys/evm_hex.txt`, `internal/cryptoproof/testdata/keys/bip39.txt`, `internal/cryptoproof/testdata/keys/bitcoin_wif.txt`, `internal/cryptoproof/testdata/keys/solana_keypair.json`, `internal/cryptoproof/testdata/keys/flag.txt`, `internal/cryptoproof/testdata/apps/sample.zip`, `internal/cryptoproof/testdata/apps/sample.apk` (synthetic), `internal/cryptoproof/testdata/memory.bin`.

**Interfaces:**
- Consumes: Task 2/3 domain/evidence; V4 artifact/REA source (exact symbols from Task 1); `artifacts.Store.Read`; V4 `rea_provider_unavailable` semantics.
- Produces:
```go
type Scanner struct { Evidence *evidence.Service; Now func() time.Time }
type ScanRequest struct { EngagementID, RunID, NodeID, ArtifactID, Source, Path string; Data []byte; MaxBytes int; KindHint string; Password string }
type ScanResult struct { Findings []domain.CryptoWalletFinding; Captures []domain.EvidenceCapture; Skipped []CapabilitySkip }
func (s *Scanner) ScanBytes(ctx context.Context, in ScanRequest) (ScanResult, error)
func (s *Scanner) ScanArtifact(ctx context.Context, in ScanRequest) (ScanResult, error)
type ArtifactSource interface { List(ctx, engagementID string) ([]ArtifactRef, error); Open(ctx, artifactID string) ([]byte, error) }
type MemorySource interface { Dump(ctx, sessionID string, req MemoryRequest) ([]byte, error); Clipboard(ctx, sessionID string) ([]byte, error) }
type KeySource interface { List(ctx context.Context, engagementID, sourceKind string) ([]ArtifactRef, error); Open(ctx context.Context, ref ArtifactRef) ([]byte, error) }
type ArtifactRef struct { ID, SourceKind, SourceRef, Path, MediaType string }
```
- `Detector` interface `Detect(data []byte, hint string) []Candidate`; exact formats from spec §7.1; candidate `Format/Chain/Address/DerivationPath/Masked/RawBytes/Confidence`.

**Steps:**
- [x] **Step 1: Write failing tests**:
```go
func TestKeyDiscoveryAllFormatsAndEvidence(t *testing.T) {
    svc, st := newEvidenceService(t); eng := seedEngagement(t, st); sc := &cryptoproof.Scanner{Evidence: svc}
    data := fixtureBytes(t, "keys/all.txt") // EVM hex, BIP39 mnemonic, WIF, Solana JSON, flag
    res, err := sc.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "fixture", ArtifactID: "art-1", Data: data})
    require.NoError(t, err); require.GreaterOrEqual(t, len(res.Findings), 5)
    formats := map[string]bool{}; for _, f := range res.Findings { formats[f.Format] = true }
    require.True(t, formats["evm_private_key"]); require.True(t, formats["bip39_mnemonic"]); require.True(t, formats["bitcoin_wif"]); require.True(t, formats["solana_keypair"]); require.True(t, formats["ctf_flag"])
    for _, f := range res.Findings { require.NotEmpty(t, f.EvidenceID); require.NotContains(t, f.MaskedPreview, "4c0883a69102937d"); require.NotContains(t, f.MaskedPreview, "abandon abandon") }
}
```
```go
func TestKeystoreDecryptOnlyWithSameTargetPassword(t *testing.T) {
    sc, svc, eng := newScannerEnv(t)
    ks, password := makeTestKeystore(t) // generated with test password
    res, err := sc.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "wallet/keystore.json", Data: ks})
    require.NoError(t, err); require.Equal(t, "evm_keystore", res.Findings[0].Format); require.Equal(t, "blocked", res.Findings[0].ValidationError)
    res, err = sc.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "wallet/keystore.json", Data: ks, Password: password})
    require.NoError(t, err); require.True(t, res.Findings[0].Validated); require.NotEmpty(t, res.Findings[0].Address)
}
```
Add: `TestArtifactZipSafeExtractAndScan` (path traversal/symlink/oversize rejected; config inside zip found), `TestFridaMemoryBoundedAndNoOperatorSecrets` (fake memory; only approved PID/session; operator sentinel rejected), `TestDedupeByFingerprintAndSource` (same key twice => one finding, two sources), `TestInvalidKeyChecksumRejected`, `TestNoRawKeyInScanOutput`.
- [x] **Step 2: Run failing:** `docker compose run --rm gotool sh -c 'go test ./internal/cryptoproof -run "TestKeyDiscovery|TestKeystore|TestArtifact|TestFrida|TestDedupe|TestInvalidKey" -count=1'` → FAIL.
- [x] **Step 3: Implement** detectors for EVM hex/keystore JSON/BIP39/BIP32/WIF/Solana JSON+secret/flag; BIP39 checksum with `go-bip39`; address derivation via go-ethereum/solana-go/btcsuite; keystore decrypt only with provided same-target password (scrypt bounds); safe ZIP/APK extraction (limits 8 MiB default, 5,000 entries, depth 32, no absolute/`..`/symlink/device/zip bomb); V4 `ArtifactSource` adapter using verified symbols; Frida bounded memory/clipboard adapter; capture every validated candidate via `evidence.Capture` (class target evidence; lab seed if lab context); dedupe by fingerprint+source; return masked previews only.
- [x] **Step 4: Verify:** `docker compose run --rm gotool sh -c 'go test ./internal/cryptoproof ./internal/evidence ./internal/domain -count=1 && go vet ./... && test -z "$(gofmt -l .)"'` → PASS.
- [x] **Step 5: Commit:** `git add internal/cryptoproof internal/evidence && git commit -m "feat(v5): add key, seed, keystore and flag discovery with evidence capture"`.

---

### Task 5: EVM, Solana and Bitcoin wallet inspection adapters

**Status: DONE & reviewer APPROVED — merged on `main` `e0845a7` + fixes `44edd9d`/`108aa9e` (reviewer session `ses_d6ae60784ffejCq9ZnEzJBg8pG`, 2026-12-21); no migration edits (`00026` latest, next free `00027`). Review-fix commits unioned discovered Solana SPL accounts with allowlist and validated owner/program (Token-2022/unknown skips), hardened EVM ABI string decoding against overflow/panic, added Solana rent-exempt reserve field/query, added BasicAuth injection with context-error sanitization/redaction tests.**

**Files:**
- Create: `internal/impactproof/contracts.go`, `internal/impactproof/contracts_test.go` (inspection contract only)
- Create: `internal/cryptoproof/evm/{client.go,inspect.go,address.go,capabilities.go}`, `internal/cryptoproof/evm/*_test.go`
- Create: `internal/cryptoproof/solana/{client.go,inspect.go,address.go,capabilities.go}`, `internal/cryptoproof/solana/*_test.go`
- Create: `internal/cryptoproof/bitcoin/{client.go,inspect.go,address.go,capabilities.go}`, `internal/cryptoproof/bitcoin/*_test.go`
- Create: `internal/cryptoproof/rpc.go`, `internal/cryptoproof/rpc_test.go` (`RPCFactory` contract, no direct dial)

**Interfaces:**
- Consumes: Task 2 `domain` enums; Task 1 V4/Tor hooks.
- Produces the inspection half of the chain contract in `internal/impactproof/contracts.go`:
```go
type Chain string
type Network string
type AssetKind string
const (
    ChainEVM Chain = "evm"; ChainSolana Chain = "solana"; ChainBitcoin Chain = "bitcoin"
    NetworkLabLocal Network = "lab_local"; NetworkTestnet Network = "testnet"; NetworkMainnet Network = "mainnet"
    AssetNative AssetKind = "native"; AssetERC20 AssetKind = "erc20"; AssetSPL AssetKind = "spl"; AssetBTCUTXO AssetKind = "btc_utxo"
)
type TokenBalance struct { AssetKind AssetKind; AssetID, Symbol string; Decimals int; BalanceAtomic string; Owner, AllowanceAtomic string }
type Capability struct { Name, Status, Reason string }
type CapabilitySkip struct { Capability, Reason string }
type WalletSnapshot struct { Chain Chain; Network Network; Address string; NativeAtomic string; Tokens []TokenBalance; Skipped []CapabilitySkip; BlockHeight string; CapturedAt time.Time; RawResponseSHA256 string }
type InspectRequest struct { EngagementID, Address string; Chain Chain; Network Network; TokenAllowlist []string; FromBlock, ToBlock int64; MaxCalls int; Deadline time.Time }
type Inspector interface { Chain() Chain; Networks() []Network; ValidateAddress(string) error; DeriveAddress(KeyMaterial) (string, error); Inspect(context.Context, InspectRequest) (WalletSnapshot, error); Capabilities() []Capability }
type KeyMaterial struct { Format string; Bytes []byte }
```
Task 7 adds `Sweeper`/`ChainAdapter` (embedding `Inspector`) without redefining these names.
- Produces:
```go
type Factory struct { Endpoints EndpointProvider; HTTPClient *http.Client; Now func() time.Time }
func (f *Factory) Client(ctx context.Context, chain impactproof.Chain, network impactproof.Network, kind EndpointKind) (JSONRPC, error)
type EndpointProvider interface { Resolve(ctx, engagementID string, chain impactproof.Chain, network impactproof.Network, kind EndpointKind) (Endpoint, error) }
type EndpointKind string
const ( EndpointExecution EndpointKind = "execution"; EndpointVerifier EndpointKind = "verifier" )
type Endpoint struct { URL string; ChainID string; GenesisHash string; ExpectedChain string; Ref string }
type JSONRPC interface { Call(ctx context.Context, method string, params any, out any) error; Close() error }
```
- EVM `Inspect` returns native/tokens/owner/allowance/log truncation; Solana returns SOL/SPL/decimals/rent; Bitcoin returns UTXOs/fee estimate/chain. `DeriveAddress`; `ValidateAddress`; `Capabilities`.

**Steps:**
- [x] **Step 1: Write failing tests** with fake JSON-RPC/bitcoind servers:
```go
func TestEVMInspectNativeAndTokens(t *testing.T) {
    srv := newFakeEVMRPC(t, fakeEVMState{Native: "1000000000000000000", Tokens: map[string]fakeToken{"0xAAA": {Balance: "500", Decimals: 6, Symbol: "USDT"}, "0xBBB": {Balance: "0", Decimals: 18, Symbol: "ZERO"}}})
    ad := evm.New(evm.Config{RPC: srv.URL, ChainID: 31337, TokenAllowlist: []string{"0xAAA", "0xBBB"}})
    snap, err := ad.Inspect(ctx, impactproof.InspectRequest{Chain: impactproof.ChainEVM, Network: impactproof.NetworkLabLocal, Address: "0xwallet", TokenAllowlist: []string{"0xAAA", "0xBBB"}})
    require.NoError(t, err); require.Equal(t, "1000000000000000000", snap.NativeAtomic); require.Len(t, snap.Tokens, 2)
    require.Equal(t, "500", snap.Tokens[0].BalanceAtomic); require.Equal(t, 6, snap.Tokens[0].Decimals)
}
```
```go
func TestSolanaInspectSPLAndToken2022Skip(t *testing.T) {
    srv := newFakeSolanaRPC(t, fakeSolanaState{SOL: 2_000_000_000, TokenAccounts: []fakeSPL{{Mint: "Mint1", Amount: "100", Decimals: 6}, {Mint: "Mint2022", Program: "TokenzQd...", Amount: "5"}}})
    ad := solana.New(solana.Config{RPC: srv.URL, ExpectedGenesis: "test-genesis"})
    snap, err := ad.Inspect(ctx, impactproof.InspectRequest{EngagementID: "eng-1", Chain: impactproof.ChainSolana, Network: impactproof.NetworkLabLocal, Address: "SoLWaLLeT111111111111111111111111111111111", MaxCalls: 20, Deadline: time.Now().Add(30 * time.Second)})
    require.NoError(t, err); require.Len(t, snap.Tokens, 1); require.Equal(t, "skipped:token2022_unsupported", snap.Skipped[0].Reason)
}
```
```go
func TestBitcoinInspectUTXOsAndNoTokenAssets(t *testing.T) { /* fake bitcoind listunspent/estimatesmartfee/getblockchaininfo; assert UTXO sum and no token enumeration */ }
```
Add: `TestEVMAddressChecksumAndChainIDMismatch`, `TestEVMNoMainnetDefault`, `TestSolanaAddressValidation`, `TestBitcoinNetworkMismatch`, `TestRPCTimeoutNoDirectDial`, `TestEVMUnknownTokenStandardSkip`, `TestInspectionIncompleteOnPartialRPC`.
- [x] **Step 2: Run failing:** `docker compose run --rm gotool sh -c 'go test ./internal/cryptoproof/evm ./internal/cryptoproof/solana ./internal/cryptoproof/bitcoin ./internal/cryptoproof -run "TestEVM|TestSolana|TestBitcoin|TestRPC" -count=1'` → FAIL.
- [x] **Step 3: Implement** JSON-RPC clients with timeouts, max response size, retry bounds, no redirects to non-configured hosts; EVM `eth_chainId` verification (31337 lab; configured testnet; 1 only mainnet-enabled), balances/tokens/logs bounds/owner/allowance; Solana genesis check, token accounts, Token-2022 skip; Bitcoin `getblockchaininfo` chain check, `listunspent`, fee estimate; address validation/derivation; capability records; `RPCFactory` uses endpoint refs and injectable `HTTPClient`/transport (M11 Tor later) with no direct `http.Get`.
- [x] **Step 4: Verify:** `docker compose run --rm gotool sh -c 'go test ./internal/cryptoproof/... ./internal/impactproof -count=1 && go vet ./... && test -z "$(gofmt -l .)"'` → PASS.
- [x] **Step 5: Commit:** `git add internal/cryptoproof && git commit -m "feat(v5): add evm solana and bitcoin wallet inspection adapters"`.

---

### Task 6: Lazy lab chains, fixture target and gated local proofs

**Status: DONE & reviewer APPROVED — merged on `main` `8097010` (reviewer session `ses_d6aa2402affeus9ITQ4U0vy7go`, 2026-12-21); no migration edits (`00026` latest, next free `00027`). Real digest-pinned images (Foundry v1.4.1, Solana v1.18.26, Bitcoin Core v28.0, fixture bases), isolated `crypto-lab-net` compose profiles, nested-dind provisioners with non-root/read-only/cap-drop/resource caps/no mounts or host ports, fixture target scanning + Task 5 inspection gated tests; full sweep/sign/broadcast/verifier assertions belong to Task 7. Non-blocking notes: smoke script profile wording, config image overrides not yet consumed by lab constants, hardening fields asserted via compose YAML/tests; recorded for later cleanup.**

**Files:**
- Create: `internal/cryptoproof/lab/{evm.go,solana.go,bitcoin.go,fixture.go,lab_test.go}`
- Create: `docker/crypto-lab-target.Dockerfile`, `docker/crypto-lab-target/main.go` or static fixture, `scripts/v5-crypto-lab-smoke.sh`
- Modify: `compose.yaml` (`crypto-lab`, `crypto-tools` profiles), `internal/config/config.go` (+test for `PWNIX_CRYPTO_LAB`, image refs/timeouts)
- Modify: Task 5 adapters only if lab config requires additive fields.

**Interfaces:**
- Consumes: Task 5 adapters, Task 4 scanner/evidence, `docker compose`/dind, pinned images.
- Produces:
```go
type Provisioner interface { Up(ctx, spec LabSpec) (LabRuntime, error); Down(ctx, id string) error; Status(ctx, id string) (LabStatus, error) }
type LabSpec struct { Kind string; Chain impactproof.Chain; Network impactproof.Network; Tokens []TokenSpec; WalletKeyRef string; Ports []int; Timeout time.Duration }
type FixtureTarget struct { URL string; ArtifactID string }
func EVMSpec(tokenCount int) LabSpec; func SolanaSpec(mintCount int) LabSpec; func BitcoinSpec(utxoCount int) LabSpec
```
- `LabRuntime{ID, Network, RPCURL, VerifierRPCURL, ContainerIDs, FixtureURL, CreatedAt}`.
- Fixture target exposes `/config.json`/`/debug.log` containing a generated test private key/seed and token addresses; the scanner must find it and capture as evidence.

**Steps:**
- [x] **Step 1: Write failing tests**:
```go
func TestLabSpecsNeverMainnetAndImagesPinned(t *testing.T) {
    for _, spec := range []lab.LabSpec{lab.EVMSpec(3), lab.SolanaSpec(2), lab.BitcoinSpec(3)} {
        require.NotEqual(t, impactproof.NetworkMainnet, spec.Network)
        require.NotEmpty(t, spec.Timeout)
        require.True(t, spec.ImagesPinned, "lab images must be digest-pinned at execution")
    }
}
func TestLabEVMEndToEndSweepFixture(t *testing.T) {
    if os.Getenv("PWNIX_CRYPTO_LAB") != "1" { t.Skip("PWNIX_CRYPTO_LAB not set: Foundry/Anvil lab image not enabled") }
    // Up Anvil + 3 ERC20 + fixture target; scan fixture key; inspect; plan; sweep; verify.
    // Assert source native/token balances 0, destination balances equal before, tx receipt/confirmations,
    // evidence IDs/custody, verifier independent_rpc or shared_node with reason.
}
```
Add gated `TestLabSolanaEndToEndSweep`, `TestLabBitcoinEndToEndSweep`, `TestLabHardhatCompatibility` (optional), `TestLabMissingImageSkip` (unavailable image => exact capability skip, no fake), `TestLabIsolationNoEgress` (network internal/no host mount), `TestLabCleanup`.
- [x] **Step 2: Run failing:** `docker compose run --rm gotool sh -c 'go test ./internal/cryptoproof/lab -run "TestLabSpecs|TestLabMissing" -count=1'` → FAIL; then gated `PWNIX_CRYPTO_LAB=1 docker compose run --rm gotool-dind sh -c 'go test ./internal/cryptoproof/lab -run "TestLabEVM|TestLabSolana|TestLabBitcoin" -count=1 -v'` → FAIL.
- [x] **Step 3: Implement** provisioners with fixed argv/no shell, internal network, resource caps, non-root, no host mounts/socket; EVM Anvil (chain 31337) + deploy 3 ERC20/test mint; Solana `solana-test-validator --reset` + airdrop + 2 SPL mints; Bitcoin `bitcoind -regtest` + wallet/blocks/UTXOs; fixture target writes generated test key/seed into config/log; execute inside `gotool-dind`; add compose profiles with digest-pinned images (resolve/verify at execution; never guess), lazy build/pull; implement skip paths; cleanup/attestation.
- [x] **Step 4: Verify:** default `docker compose run --rm gotool sh -c 'go test ./internal/cryptoproof/lab -count=1'` → PASS with exact skips; gated Docker command above → PASS or recorded skip with reason; `docker compose run --rm gotool sh -c 'go vet ./... && test -z "$(gofmt -l .)"'`.
- [x] **Step 5: Commit:** `git add internal/cryptoproof/lab docker/crypto-lab-target.Dockerfile docker/crypto-lab-target scripts/v5-crypto-lab-smoke.sh compose.yaml internal/config/config.go internal/config/config_test.go && git commit -m "feat(v5): add lazy crypto lab chains and fixture target"`.

---

### Task 7: Sweep planner, deterministic signing, broadcast, idempotency and evidence

**Status: DONE & reviewer APPROVED — merged on `main` `e794ade` + fix `27fee4e` (reviewer session `ses_d6a656967ffesi4iCMin5roVzi`, 2026-12-21); no migration edits (`00026` latest, next free `00027`). Review-fix commits fixed Bitcoin >200-input batch asset fingerprints and bounds, Solana blockHeight-based receipt confirmations (skipped-slot safe), Bitcoin external-destination balances via listunspent/scantxoutset/tx-output fallback, Bitcoin `-txindex=1` + mempool/unconfirmed ErrReceiptNotFound keeping broadcast, Solana decoder instruction binding rejects unbound ATA-create/CloseAccount; EVM legacy gas fallback test added.**

**Files:**
- Modify: `internal/impactproof/contracts.go` (+test) to add the sweep/sign/broadcast half; never redeclare inspection types from Task 5
- Create: `internal/impactproof/service.go`, `internal/impactproof/state.go`, `internal/impactproof/sweep.go`, `internal/impactproof/verify.go`, `internal/impactproof/caps.go`
- Create: `internal/impactproof/*_test.go` (`sweep_test.go`, `state_test.go`, `verify_test.go`, `caps_test.go`)
- Create: `internal/cryptoproof/{plan.go,sign.go,broadcast.go,receipt.go,intent.go,ids.go}` + tests
- Modify: Task 5 adapters to implement `PlanSweep`/`Sign`/`Broadcast`/`Receipt`; no arbitrary calldata.

**Interfaces:**
- Consumes: Task 2/3 evidence/config/store; Task 5 `Inspector` + adapters; Task 6 lab runtime.
- Produces the sweep half of the contract plus orchestration (exact interfaces from spec §8.1):
```go
type SweepRequest struct { PlanID string; Intent TransferIntent; Snapshot WalletSnapshot; Destination string; FeePolicy FeePolicy; MaxTransfers int; DryRun bool }
type Sweeper interface { PlanSweep(context.Context, SweepRequest) (SweepPlan, error); Sign(context.Context, SweepPlan, KeyMaterial) (SignedTransaction, error); Broadcast(context.Context, SignedTransaction) (TxHash, error); Receipt(context.Context, TxHash) (TxReceipt, error) }
type ChainAdapter interface { Inspector; Sweeper }
type TransferIntent struct { EngagementID, ProofRunID string; Chain Chain; Network Network; FromAddress, ToAddress string; Assets []AssetAmount; NativeReserveAtomic string; FeePolicy FeePolicy; TokenScopeHash string; CreatedAt time.Time }
type AssetAmount struct { AssetKind AssetKind; AssetID string; AmountAtomic string; Decimals int }
type PlanItem struct { AssetKind AssetKind; AssetID, Symbol string; Decimals int; AmountAtomic, BalanceBeforeAtomic string; Transferable bool; SkipReason string }
type FeePolicy struct { MaxFeeAtomic, MaxPriorityFeeAtomic, MaxTotalFeeAtomic string; MaxFeePercent int; MaxSatPerVbyte int; ReserveAtomic string }
type TxHash string
type TxReceipt struct { TxHash TxHash; BlockNumber int64; BlockHash string; Confirmations int; Status string; FeeAtomic string; RawResponseSHA256 string }
type TransferState struct { TransferID, Status, TxHash, RawSignedArtifactID string; Confirmations int; SkipReason string }
type VerificationResult struct { ProofRunID, TransferID, Status, Mode, Reason string; Verified bool }
type PlanRequest struct { EngagementID, ProofRunID string; Chain Chain; Network Network; From, To string; Snapshot WalletSnapshot; FeePolicy FeePolicy; TokenAllowlist []string; DryRun bool }
type SweepPlan struct { ID, ProofRunID, Chain, Network, FromAddress, ToAddress string; Items []PlanItem; IntentHash, PlanHash string; FeePolicy FeePolicy; DryRun bool }
type SignedTransaction struct { Raw []byte; Hash string; NonceOrBlockhash string; FeeAtomic string; IntentHash string }
type Executor struct { Store *store.Store; Adapters map[Chain]ChainAdapter; Evidence *evidence.Service; Now func() time.Time }
func (e *Executor) Plan(ctx context.Context, req PlanRequest) (SweepPlan, error)
func (e *Executor) Sign(ctx, planID string, material KeyMaterial, dryRun bool) (SignedTransaction, error)
func (e *Executor) Broadcast(ctx, planID string, signed SignedTransaction) (TransferState, error)
func (e *Executor) Verify(ctx, proofID string) (VerificationResult, error)
```
- `intent_hash = sha256("rt-crypto-intent-v1\n" + canonical_json(intent))`; `plan_hash` deterministic JSON; `idempotency_key` per asset.

**Steps:**
- [x] **Step 1: Write failing tests**:
```go
func TestSweepPlansAllTokensAndFees(t *testing.T) {
    ex, st, eng := newSweepExecutor(t)
    snap := impactproof.WalletSnapshot{NativeAtomic: "1000000000000000000", Tokens: []impactproof.TokenBalance{{AssetKind: impactproof.AssetERC20, AssetID: "0xAAA", Symbol: "A", Decimals: 6, BalanceAtomic: "500"}, {AssetKind: impactproof.AssetERC20, AssetID: "0xBBB", Symbol: "B", Decimals: 18, BalanceAtomic: "0"}}}
    plan, err := ex.Plan(ctx, impactproof.PlanRequest{EngagementID: eng.ID, ProofRunID: "proof-1", Chain: impactproof.ChainEVM, Network: impactproof.NetworkLabLocal, From: "0xfrom", To: "0xto", Snapshot: snap, FeePolicy: impactproof.FeePolicy{MaxTotalFeeAtomic: "10000000000000000", MaxFeePercent: 10}})
    require.NoError(t, err); require.Len(t, plan.Items, 2); require.Equal(t, impactproof.AssetNative, plan.Items[0].AssetKind); require.Equal(t, impactproof.AssetERC20, plan.Items[1].AssetKind)
    require.NotEmpty(t, plan.IntentHash); require.NotEmpty(t, plan.PlanHash)
}
```
```go
func TestBroadcastRetriesSameBytesAndRejectsDoubleSpend(t *testing.T) {
    ex, st, _ := newSweepExecutor(t)
    plan, _ := ex.Plan(ctx, impactproof.PlanRequest{EngagementID: "eng-1", ProofRunID: "proof-1", Chain: impactproof.ChainEVM, Network: impactproof.NetworkLabLocal, From: "0xfrom", To: "0xto", Snapshot: impactproof.WalletSnapshot{NativeAtomic: "1000000000000000000"}, FeePolicy: impactproof.FeePolicy{MaxTotalFeeAtomic: "10000000000000000", MaxFeePercent: 10}}); signed, err := ex.Sign(ctx, plan.ID, testKeyMaterial(), false); require.NoError(t, err)
    st.FakeRPC.DropNextBroadcastResponse = true
    first, err := ex.Broadcast(ctx, plan.ID, signed); require.NoError(t, err); require.Equal(t, impactproof.TransferBroadcast, first.Status)
    second, err := ex.Broadcast(ctx, plan.ID, signed); require.NoError(t, err); require.Equal(t, first.RawSignedArtifactID, second.RawSignedArtifactID)
    changed := signed; changed.Raw = append([]byte{}, signed.Raw...); changed.Raw[0] ^= 0xFF
    _, err = ex.Broadcast(ctx, plan.ID, changed); require.ErrorIs(t, err, impactproof.ErrTxConflict)
}
```
Add: `TestDryRunNeverBroadcasts`, `TestFeeCapRejected`, `TestSimulationFailureSkipsToken`, `TestEVMNonceConflict`, `TestSolanaExpiredBlockhashResignSameIntent`, `TestBitcoinUTXOSelection/Fee`, `TestVerifierDecodeAndReceiptMismatch`, `TestNoFakeTxHashWithoutBroadcast`, `TestAllTokensLocalFork` (fake chain state: 3 tokens+native fully swept), `TestUnsupportedTokenSkip`.
- [x] **Step 2: Run failing:** `docker compose run --rm gotool sh -c 'go test ./internal/impactproof ./internal/cryptoproof -run "TestSweep|TestBroadcast|TestDryRun|TestFeeCap|TestNonce|TestVerifier|TestNoFake|TestAllTokens" -count=1'` → FAIL.
- [x] **Step 3: Implement** canonical intent/plan JSON (sorted keys, integer atomic strings), cap validation, EVM/Solana/Bitcoin plan/sign/broadcast/receipt, deterministic signing, same-bytes retry, idempotency/nonce reservation via store, dry-run/sign-only, evidence capture of signed tx/tx receipt/before/after balances with `SecretClassTargetEvidence`, verifier decode + separate RPC mode, skip reasons, no fake tx hash.
- [x] **Step 4: Verify:** `docker compose run --rm gotool sh -c 'go test ./internal/impactproof ./internal/cryptoproof/... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'` → PASS.
- [x] **Step 5: Commit:** `git add internal/impactproof internal/cryptoproof && git commit -m "feat(v5): add intent-bound sweep planner signing and verifier"`.

---

### Task 8: Two-key approvals, policy/caps, custody and mainnet gate

**Status: DONE & reviewer APPROVED — merged on `main` `ba9b55d` + fixes `ea33781`/`bc50a1b`/`b9b2f2c` (reviewer session `ses_d6a33e72affejIKBQyVGQibCAI`, 2026-12-21); no migration edits (`00026` latest, next free `00027`). Fix loops wired engagement policy evaluation/re-evaluation, custody/exemption fail-closed verification, strict custody metadata binding/secret rejection, real caps accounting (plans/day, bytes, chains, RPC), scope target binding/port rules/classifier, and non-spoofable legacy approval-kind mapping for `impact_confirmation`.**

**Files:**
- Create: `internal/impactproof/approval.go`, `internal/impactproof/custody.go`, `internal/impactproof/livegate.go`
- Create: `internal/impactproof/approval_test.go`, `internal/impactproof/livegate_test.go`, `internal/impactproof/custody_test.go`
- Create: `internal/policy/policy_crypto.go`, `internal/policy/policy_crypto_test.go`
- Modify: `internal/domain/security.go` (+test) only if `ApprovalKindImpactConfirmation` is absent; `internal/policy/policy.go` step-up/defaults (additive)

**Interfaces:**
- Consumes: Task 2/3/7; `approval.Service.Request/Decide/Consume`; `policy.CanonicalApprovalHash`; `policy` caps/step-up; `scope.Matcher`; `evidence.Service`.
- Produces:
```go
type ApprovalBinding struct { IntentHash string; PlanHash string; ImpactApprovalID, ImpactHash string; ToolApprovalID, ToolHash string; Mainnet bool }
func (s *Service) RequestApprovals(ctx, proofID string, binding ApprovalBinding) (ApprovalRequestResult, error)
func (s *Service) FinalizeApproval(ctx, proofID string, binding ApprovalBinding) (domain.CryptoProofRun, error)
func (s *Service) Execute(ctx, proofID string, dryRun bool) (TransferState, error)
func (s *Service) CheckLiveGate(ctx, proofID string) error
```
- Policy `crypto` pack/classes; `ApprovalKindImpactConfirmation = "impact_confirmation"` if absent; no duplicate if M9 present.

**Steps:**
- [x] **Step 1: Write failing tests**:
```go
func TestLabOnlyNeedsToolApprovalButLiveNeedsTwoKeys(t *testing.T) {
    svc, st, eng := newApprovalEnv(t)
    lab := seedProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, impactproof.ProofPlanned)
    tool := requestApprovedTool(t, svc, lab, "sha256:"+strings.Repeat("a", 64))
    _, err := svc.FinalizeApproval(ctx, lab.ID, impactproof.ApprovalBinding{ToolApprovalID: tool.ID, ToolHash: tool.InvocationHash, IntentHash: lab.IntentHash})
    require.NoError(t, err)
    live := seedProofRun(t, st, eng.ID, impactproof.NetworkMainnet, impactproof.ProofPlanned)
    _, err = svc.FinalizeApproval(ctx, live.ID, impactproof.ApprovalBinding{ToolApprovalID: tool.ID, ToolHash: tool.InvocationHash, IntentHash: live.IntentHash})
    require.ErrorIs(t, err, impactproof.ErrImpactConfirmationRequired)
}
```
```go
func TestTwoKeyPartialConsumeFailsClosedNoBroadcast(t *testing.T) {
    svc, st, eng := newApprovalEnv(t); live := seedLiveProof(t, st, eng.ID)
    imp := requestApprovedImpact(t, svc, live); tool := requestApprovedTool(t, svc, live, live.IntentHash)
    st.FailNextApprovalConsume = true
    _, err := svc.FinalizeApproval(ctx, live.ID, impactproof.ApprovalBinding{ImpactApprovalID: imp.ID, ImpactHash: imp.InvocationHash, ToolApprovalID: tool.ID, ToolHash: tool.InvocationHash, IntentHash: live.IntentHash})
    require.Error(t, err); require.Empty(t, st.BroadcastCalls); require.EventKind(t, st, "crypto_two_key_partial")
}
```
Add: `TestApprovalTamperReplayExpiry`, `TestMainnetRequiresVerifiedLabProofSameChainKey`, `TestDestinationMustBeRegisteredAndMatchIntent`, `TestFromMustMatchFinding`, `TestCapsAmountFeeTimeScope`, `TestMainnetDisabledByDefault`, `TestNoThirdPartyWallet`, `TestCustodyHashChain/Exemption`, `TestLLMToolSurfaceHasNoApprove`.
- [x] **Step 2: Run failing:** `docker compose run --rm gotool sh -c 'go test ./internal/impactproof ./internal/policy ./internal/domain -run "TestLabOnly|TestTwoKey|TestApproval|TestMainnet|TestDestination|TestCaps|TestCustody|TestNoThirdParty" -count=1'` → FAIL.
- [x] **Step 3: Implement** `impact_confirmation` kind if absent, crypto policy pack/step-up/caps, hash-bound approval request/finalize/consume (validate read-only both, consume impact then tool, partial fail closed), live gate (lab proof verified same chain/key/token class, destination registry, scope, caps, mainnet enabled, independent verifier), custody entries for sealed/signed/broadcast/transferred, evidence exemption checks, no LLM approval surface, destination/from validation.
- [x] **Step 4: Verify:** `docker compose run --rm gotool sh -c 'go test ./internal/impactproof ./internal/policy ./internal/domain ./internal/approval -count=1 && go vet ./... && test -z "$(gofmt -l .)"'` → PASS.
- [x] **Step 5: Commit:** `git add internal/impactproof internal/policy/policy_crypto.go internal/policy/policy_crypto_test.go internal/policy/policy.go internal/domain/security.go internal/domain/security_test.go && git commit -m "feat(v5): add two-key approvals, crypto policy caps and custody"`.

---

### Task 9: Internal tools, manifests, lazy images and capability skips

**Status: DONE & reviewer APPROVED — merged on `main` `4fbad1d` + fixes `3d9a648`/`297ce0b`/`58148b1`/`4a8e0f1` (reviewer session `ses_d696c0243ffeleERpBjj0ynSEY`, 2026-12-21); no migration edits (`00026` latest, next free `00027`). Six strict crypto internal tools registered idempotently; review-fix loops hardened lab role normalization/verified persisted lab isolation/run-id binding/spec validation, engagement binding and nil-store fail-closed, generalized secret/flag/base64/escaped assignment rejection/redaction, full §14 capability registry + skip events, positive/idempotent/two-key execute tests; digest-pinned crypto Dockerfiles/lazy compose profile/verify script with documented Hardhat/verifier skips.**

**Files:**
- Create: `internal/cryptotools/specs.go`, `internal/cryptotools/register.go`, `internal/cryptotools/executor.go`
- Create: `internal/cryptotools/specs_test.go`, `internal/cryptotools/register_test.go`, `internal/cryptotools/executor_test.go`
- Modify: `internal/toolcatalog/validate.go` (+role test), `internal/engine/datatools_test.go` or equivalent role-enum test, `internal/policy` if tool policy meta needs additive fields.
- Create: `docker/crypto-evm.Dockerfile`, `docker/crypto-solana.Dockerfile`, `docker/crypto-btc.Dockerfile`, `scripts/verify-crypto-images.sh`; modify `compose.yaml` `crypto-tools` profile.

**Interfaces:**
- Consumes: Task 4/5/7/8; `engine.InternalToolSpec`/`RegisterInternalTool`; `toolcatalog.Validate`; `policy`/`approval`.
- Produces six internal tools with exact specs:
  - `crypto_key_scan` `{engagement_id, run_id?, node_id?, artifact_id?, source, path?, kind_hint?, password_ref?}`; roles `exploit,rea_analyst,lab_replay,verifier`; pack `crypto`, class `crypto_discovery`, risk `medium`, `RequiresApproval:false`, lab context required for `lab_replay`.
  - `crypto_wallet_inspect` `{proof_id}`; roles `exploit,verifier`; class `crypto_discovery`, risk `low`, approval false.
  - `crypto_sweep_plan` `{proof_id, destination_id, token_allowlist?}`; roles `exploit`; class `crypto_transfer`, risk `high`, approval false (plan only).
  - `crypto_sweep_execute` `{proof_id, plan_id, intent_hash, approval_id, approval_hash, confirmation_approval_id?, confirmation_hash?, dry_run?}`; roles `exploit`; class `crypto_transfer`, risk `critical`, `RequiresApproval:true`.
  - `crypto_sweep_verify` `{proof_id, transfer_id?}`; roles `verifier`; class `crypto_discovery`, risk `low`, approval false.
  - `crypto_capability_probe` `{engagement_id, chain?, network?}`; roles `recon,exploit`; class `crypto_discovery`, risk `low`, approval false.
- Registry test asserts no duplicate names and idempotent `EnsureRegistered`.

**Steps:**
- [x] **Step 1: Write failing tests**:
```go
func TestCryptoToolSpecsStrictAndRegistered(t *testing.T) {
    require.NoError(t, cryptotools.EnsureRegistered())
    require.NoError(t, cryptotools.EnsureRegistered()) // idempotent
    for _, name := range []string{"crypto_key_scan","crypto_wallet_inspect","crypto_sweep_plan","crypto_sweep_execute","crypto_sweep_verify","crypto_capability_probe"} {
        spec, ok := engine.LookupInternalTool(name); require.True(t, ok); require.False(t, spec.AdditionalProperties)
        require.NotEmpty(t, spec.AllowedRoles)
    }
    exec := engine.LookupInternalTool("crypto_sweep_execute")
    require.True(t, exec.RequiresApproval); require.Equal(t, "crypto_transfer", exec.PolicyMeta.Class)
    require.NotContains(t, exec.AllowedRoles, "lab_replay")
}
```
Add: `TestDecodeStrictRejectsUnknownFields`, `TestLabReplayOnlyLabContext`, `TestExecuteRequiresApprovalAndIntentHash`, `TestUnavailableImageReturnsCapabilitySkip` (no fake run), `TestImagePinManifest` (every crypto image has a verified digest or documented skip), `TestToolRoleRipple` (existing role-enum tests updated additively), `TestCryptoCapabilityProbe`.
- [x] **Step 2: Run failing:** `docker compose run --rm gotool sh -c 'go test ./internal/cryptotools ./internal/toolcatalog ./internal/engine -run "TestCryptoTool|TestDecodeStrict|TestUnavailableImage|TestImagePin|TestCryptoCapability" -count=1'` → FAIL.
- [x] **Step 3: Implement** strict specs/handlers calling `impactproof`/`cryptoproof`, registry idempotency, role/policy/caps/approval checks, lab context gate for `lab_replay`, image pin manifest/lazy profile with exact skip paths, no shell/eval, no arbitrary RPC/URL, no key material in args/errors, update role-enum tests additively.
- [x] **Step 4: Verify:** `docker compose run --rm gotool sh -c 'go test ./internal/cryptotools ./internal/toolcatalog ./internal/engine -count=1 && go vet ./... && test -z "$(gofmt -l .)"'` → PASS.
- [x] **Step 5: Commit:** `git add internal/cryptotools internal/toolcatalog internal/engine docker/crypto-*.Dockerfile scripts/verify-crypto-images.sh compose.yaml && git commit -m "feat(v5): add crypto internal tools, lazy images and capability skips"`.

---

### Task 10: Engine jobs, V3 coverage/impact goals, lab_replay gate and V4 source integration

**Status: DONE & reviewer APPROVED — merged on `main` `4c011c1` + fix `81b36ee` (reviewer session `ses_d67fb8a18ffejZGrwgO19Jc8PA`, 2026-12-21); no migration edits (`00026` latest, next free `00027`). crypto_proof job lifecycle/idempotency/actions/role-lab gate; campaign.CryptoSink V3 impact-goal mapping verified-only/zero-balance-with-evidence/fixed skips; metrics labels safe; review-fix commit added real zero-balance evidence path, strict role/worker/REA gates, trusted zero-balance evidence/custody checks, strict skip-reason allowlist, sanitized action event labels, atomic status downgrade guards, gated SignApproved; context tar refreshed for store change.**

**Files:**
- Create: `internal/engine/crypto_impact.go`, `internal/engine/crypto_impact_test.go`
- Create: `internal/campaign/crypto_sink.go`, `internal/campaign/crypto_sink_test.go`
- Create: `internal/impactproof/metrics.go`, `internal/impactproof/metrics_test.go` (neutral metric hooks; no duplicate U6 metrics package)
- Modify: `internal/engine/jobs.go` (`JobKindCryptoProof`), `internal/engine/engine.go` (deps/config), `internal/engine/worker.go` (role/lab gate hook), `internal/engine/internal_tools.go` only for registration verification.
- Modify: Task 4 `artifactsource.go` + test for actual V4 symbols (from Task 1).

**Interfaces:**
- Consumes: Task 3/4/7/8/9; V3 `campaign.CoverageService` (`AddCandidate`, `UpdateStatus` — exact verified signatures), `campaign_labs`/`lab_replay`; V4 artifact/REA evidence.
- Produces:
```go
const JobKindCryptoProof = "crypto_proof"
type CryptoProofPayload struct { ProofID string; Action string; Attempt int; DryRun bool }
func (e *Engine) EnqueueCryptoProof(ctx context.Context, proofID, action string, dryRun bool) (string, error)
type CoverageSink interface { RecordKeyEvidence(ctx, in KeyEvidence) error; RecordSweepEvidence(ctx, in SweepEvidence) error; RecordSkip(ctx, in SkipEvidence) error }
type Metrics interface { CryptoProofRun(status, chain, network string); CryptoFinding(format, chain string); CryptoSweep(status, assetKind string); EvidenceCapture(class, kind string); MainnetBlocked(reason string); VerifierFailure(); CapabilitySkip(capability string) }
type NopMetrics struct{}
```
- `campaign.CryptoSink` implements `impactproof.CoverageSink`; maps `secret_private_key_flag_exfil`/`crypto_wallet_compromise_sweep`; uses V3 `CoverageCandidate`/`UpdateStatus`; verifier-only verified; fixed skip reasons.
- Metrics are emitted to the injected `Metrics` sink (Nop default until U6 provides the real registry); tests use a fake counter sink and assert the names/statuses; no metric label contains a key/address.

**Steps:**
- [x] **Step 1: Write failing tests**:
```go
func TestCryptoProofJobLifecycleAndIdempotency(t *testing.T) {
    e, st, eng := newCryptoEngine(t); proof := seedProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, impactproof.ProofRequested)
    id1, err := e.EnqueueCryptoProof(ctx, proof.ID, "discover", false); require.NoError(t, err)
    id2, err := e.EnqueueCryptoProof(ctx, proof.ID, "discover", false); require.NoError(t, err); require.Equal(t, id1, id2)
    require.True(t, st.HasJob(ctx, id1)); require.Equal(t, 1, st.JobCountByKind(ctx, "crypto_proof"))
}
```
```go
func TestCoverageSinkVerifiedOnlyFromVerifier(t *testing.T) {
    cs, st, eng := newCampaignSink(t); proof := seedProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, impactproof.ProofVerified)
    require.NoError(t, cs.RecordKeyEvidence(ctx, impactproof.KeyEvidence{EngagementID: eng.ID, ProofRunID: proof.ID, CaptureID: "cap-1", Format: "evm_private_key", Address: "0xabc"}))
    item, _ := st.GetCampaignCoverageItemByKey(ctx, eng.ID, "impact_goal", "secret_private_key_flag_exfil")
    require.Equal(t, domain.CoverageVerified, item.Status)
    require.NoError(t, cs.RecordSkip(ctx, impactproof.SkipEvidence{EngagementID: eng.ID, Goal: "crypto_wallet_compromise_sweep", Reason: "capability_unavailable:rpc_not_configured"}))
    item, _ = st.GetCampaignCoverageItemByKey(ctx, eng.ID, "impact_goal", "crypto_wallet_compromise_sweep")
    require.Equal(t, domain.CoverageSkipped, item.Status)
}
```
Add: `TestCryptoMetricsEmitted` (fake sink sees run/finding/sweep/evidence/mainnet-blocked/verifier/skip names; no key/address label), `TestLabReplayRoleRejectedForLive`, `TestLabReplayAllowedForLab`, `TestV4ArtifactSourceIntegration`, `TestSweepNotVerifiedOnVerifierFailure`, `TestZeroBalanceNotVulnerable`, `TestJobFailureRecordsReasonNoFake`.
- [x] **Step 2: Run failing:** `docker compose run --rm gotool sh -c 'go test ./internal/engine ./internal/campaign -run "TestCryptoProofJob|TestCoverageSink|TestLabReplay|TestV4Artifact|TestSweepNotVerified|TestZeroBalance" -count=1'` → FAIL.
- [x] **Step 3: Implement** `crypto_proof` job dispatch/actions, deps wiring, idempotent enqueue, worker role/lab gate, coverage sink adapter (impact goal dedupe keys from V3 ladder), verifier-only verified, `not_vulnerable` zero balance with evidence, fixed skip reasons, V4 artifact/REA source adapter, job failure events, no LLM verification.
- [x] **Step 4: Verify:** `docker compose run --rm gotool sh -c 'go test ./internal/engine ./internal/campaign ./internal/impactproof -count=1 && go vet ./... && test -z "$(gofmt -l .)"'` → PASS.
- [x] **Step 5: Commit:** `git add internal/engine internal/campaign/crypto_sink.go internal/campaign/crypto_sink_test.go internal/impactproof/metrics.go internal/impactproof/metrics_test.go internal/cryptoproof/artifactsource.go internal/cryptoproof/artifactsource_test.go && git commit -m "feat(v5): add crypto proof jobs and v3 coverage impact integration"`.

---

### Task 11: Wallet milestone triggers through V3 notifier (no raw evidence)

**Status: DONE & reviewer APPROVED — merged on `main` `8f11cda` (reviewer session `ses_d678253caffecEMqOItRVCeLJf`, 2026-12-21); no migration edits (`00026` latest, next free `00027`). impactproof TriggerEvent/TriggerSink/MilestoneSink closed milestones/allowlist/sha256-only/masked-summary; campaign.CryptoTriggerSink reuses V3 NotifyService.Enqueue/RedactAll chain_milestone triggers with dedupe and failure recording no rollback; engine emits all milestones nil-safe; no new notifier/trigger table; test clock fix `bfa21be` on main.**

**Files:**
- Create: `internal/impactproof/triggers.go`, `internal/impactproof/triggers_test.go`
- Create: `internal/campaign/crypto_trigger.go`, `internal/campaign/crypto_trigger_test.go`
- Modify: `internal/engine/crypto_impact.go` to emit milestones; `internal/campaign` notifier reuse only (no new sender/table).

**Interfaces:**
- Consumes: V3 `domain.CampaignTrigger`, `campaign.NotifyService.Enqueue`; Task 10 engine; Task 3 evidence metadata.
- Produces a neutral trigger sink (no `impactproof` → `campaign` import cycle; `campaign` already imports `impactproof` for the coverage sink):
```go
type TriggerEvent struct { EngagementID, ProofRunID, Phase, Milestone, Chain, Network, MaskedSummary string; CaptureIDs, Hashes []string }
type TriggerSink interface { EnqueueCryptoMilestone(ctx context.Context, ev TriggerEvent) error }
type MilestoneSink struct { Sink TriggerSink; Store *store.Store; Now func() time.Time }
func (m *MilestoneSink) Emit(ctx context.Context, ev TriggerEvent) error
```
- `campaign.CryptoTriggerSink{Notifier *NotifyService}` implements `impactproof.TriggerSink`, converts to `domain.CampaignTrigger{Kind: chain_milestone, DedupeKey:"crypto:"+proofRunID+":"+milestone, PayloadRedactedJSON:...}` and calls `Enqueue`; it uses `RedactAll`, never raw evidence.
- Milestones: `wallet_key_found`, `wallet_balance_checked`, `sweep_planned`, `sweep_approved`, `sweep_broadcast`, `sweep_confirmed`, `sweep_skipped`, `verification_failed`.

**Steps:**
- [x] **Step 1: Write failing tests**:
```go
func TestWalletMilestonesDedupeAndRedactRawEvidence(t *testing.T) {
    st, sender, eng := newMilestoneEnv(t); n := &campaign.NotifyService{Store: st, Redactor: vault.NewRedactor(), Sender: sender}
    sink := &campaign.CryptoTriggerSink{Notifier: n}
    m := &impactproof.MilestoneSink{Sink: sink, Store: st}
    ev := impactproof.TriggerEvent{EngagementID: eng.ID, ProofRunID: "proof-1", Phase: "lab", Milestone: "wallet_key_found", CaptureIDs: []string{"cap-1"}, Hashes: []string{"sha256:"+strings.Repeat("a",64)}, Chain: "evm", Network: "lab_local", MaskedSummary: "0x4c08…2318"}
    require.NoError(t, m.Emit(ctx, ev)); require.NoError(t, m.Emit(ctx, ev))
    trigs, _ := st.ListCampaignTriggersByEngagement(ctx, eng.ID); require.Len(t, trigs, 1)
    require.NotContains(t, trigs[0].PayloadRedactedJSON, "4c0883a69102937d")
    require.Contains(t, trigs[0].PayloadRedactedJSON, "cap-1")
    require.Equal(t, "chain_milestone", string(trigs[0].Kind))
}
```
Add: `TestMilestoneNoRawInTelegram` (fake sender captures message; raw key/seed/flag sentinel absent), `TestMilestoneAllPhases` (lab/live), `TestMilestoneNotificationFailureDoesNotRollbackProof`, `TestMilestoneNoNewNotifierTable`.
- [x] **Step 2: Run failing:** `docker compose run --rm gotool sh -c 'go test ./internal/impactproof -run "TestWalletMilestone|TestMilestone" -count=1'` → FAIL.
- [x] **Step 3: Implement** `impactproof.MilestoneSink` emitting through `TriggerSink` with dedupe and an explicit payload allowlist (IDs/hashes/masked summary only); `campaign.CryptoTriggerSink` converts to `domain.CampaignTrigger` and calls the V3 `NotifyService.Enqueue` with `RedactAll`; failure recording on trigger row; no new Telegram client/table, no raw evidence.
- [x] **Step 4: Verify:** `docker compose run --rm gotool sh -c 'go test ./internal/impactproof ./internal/campaign -count=1 && go vet ./... && test -z "$(gofmt -l .)"'` → PASS.
- [x] **Step 5: Commit:** `git add internal/impactproof/triggers.go internal/impactproof/triggers_test.go internal/campaign/crypto_trigger.go internal/campaign/crypto_trigger_test.go internal/engine/crypto_impact.go && git commit -m "feat(v5): add wallet milestone triggers through v3 notifier"`.

---

### Task 12: REST API, Supervisor tools, settings, destinations and raw evidence endpoints

**Status: DONE & ACCEPTED — merged on `main` `88bdef6` + fixes `fbafaa2`/`3a547ca` (2026-12-21); no migration edits (`00026` latest, next free `00027`). Exact crypto proof API routes + scoped token permissions, V4/V5 raw evidence integration with startup LoadExemptions fail-closed, destination/settings mainnet confirmation, Supervisor tools request/status only, production wiring endpoint/chain/network/verifier resolution with adapter context propagation, sign-only preview path; review blockers fixed and production-wiring tests added; full main Go gate RC=0.**

**Files:**
- Create: `internal/api/cryptoproof.go`, `internal/api/cryptoproof_test.go`
- Create: `internal/api/evidence.go`, `internal/api/evidence_test.go`
- Modify: `internal/api/server.go` (routes/deps), `internal/agents/supervisor.go` (+test), `cmd/pwnixd/main.go`, `cmd/pwnixw/main.go`, `internal/config/config.go` (+test).

**Interfaces:**
- Consumes: Task 2–11; `api.Deps`/`Server` patterns; `approval.Service`; `evidence.Service`; `impactproof.Service`; engine enqueuer; auth middleware.
- Produces all routes from spec §12.1, exact JSON DTOs, operator-only approve/execute/settings/destination, raw evidence scope/audit, Supervisor tools `request_crypto_proof`/`crypto_proof_status` only, no approve/execute tool.
- `Deps` additive fields: `Evidence *evidence.Service`, `ImpactProof *impactproof.Service`, `CryptoEngine CryptoProofEnqueuer`, `CryptoSettings`, no nil success.

**Steps:**
- [x] **Step 1: Write failing tests**:
```go
func TestCryptoAPIRequestPreviewApproveExecute(t *testing.T) {
    srv, st, eng := newCryptoAPIServer(t); proof := seedProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, impactproof.ProofPreviewed)
    body := `{"plan_id":"plan-1","intent_hash":"` + proof.IntentHash + `","tool_approval_id":"appr-1","tool_hash":"sha256:` + strings.Repeat("a",64) + `"}`
    rr := doJSON(t, srv, http.MethodPost, "/api/v1/crypto-proofs/"+proof.ID+"/execute", body)
    require.Equal(t, http.StatusAccepted, rr.Code)
    rr = doJSON(t, srv, http.MethodPost, "/api/v1/crypto-proofs/"+proof.ID+"/execute", body)
    require.Equal(t, http.StatusAccepted, rr.Code) // idempotent, same job
}
```
```go
func TestRawEvidenceRequiresScopeAndAudits(t *testing.T) {
    srv, st, eng := newCryptoAPIServer(t); cap := seedEvidenceCapture(t, st, eng.ID, []byte("secret-key"))
    rr := doJSON(t, srv, http.MethodGet, "/api/v1/evidence/"+cap.ID+"/raw", "")
    require.Equal(t, http.StatusForbidden, rr.Code)
    grantExemption(t, st, cap.ID, "evidence_ui")
    rr = doJSON(t, srv, http.MethodGet, "/api/v1/evidence/"+cap.ID+"/raw?purpose=ui_reveal", "")
    require.Equal(t, http.StatusOK, rr.Code); require.Equal(t, "secret-key", rr.Body.String()); require.Equal(t, "no-store", rr.Header().Get("Cache-Control"))
}
```
Add: `TestCryptoAPIAuthOwnershipAndStrictJSON`, `TestMainnetExecuteRequiresTwoApprovals`, `TestSettingsMainnetConfirmationAndNoSecrets`, `TestDestinationCRUDValidation`, `TestSupervisorCryptoSurfaceHasNoApproveExecute`, `TestLLMCannotSelfApprove`, `TestEvidenceListMasksRaw`, `TestCapabilitiesEndpoint`, `TestAPIErrorNoSecrets`.
- [x] **Step 2: Run failing:** `docker compose run --rm gotool sh -c 'go test ./internal/api ./internal/agents -run "TestCryptoAPI|TestRawEvidence|TestMainnetExecute|TestSettingsMainnet|TestDestination|TestSupervisorCrypto|TestEvidenceList|TestCapabilities" -count=1'` → FAIL.
- [x] **Step 3: Implement** routes/handlers with strict JSON/auth/ownership/status codes, DTOs, settings/mainnet confirmation, destination registry, raw evidence scope/audit/no-store, Supervisor tools only request/status, engine enqueuer, wiring in cmd, config defaults mainnet off, no operator-class secrets or unexempted target raw evidence in errors/list.
- [x] **Step 4: Verify:** `docker compose run --rm gotool sh -c 'go test ./internal/api ./internal/agents ./internal/config -count=1 && go vet ./... && test -z "$(gofmt -l .)"'` → PASS.
- [x] **Step 5: Commit:** `git add internal/api internal/agents/supervisor.go internal/agents/supervisor_test.go cmd/pwnixd/main.go cmd/pwnixw/main.go internal/config/config.go internal/config/config_test.go && git commit -m "feat(v5): add crypto proof api, supervisor tools and raw evidence endpoints"`.

---

### Task 13: Web crypto proof/evidence UI, settings and EN/VI Playwright flow

**Status: DONE & reviewer APPROVED — merged on `main` `f2bd8ba` (commits `64d85ad` + `8fd9c7e`; reviewer session `ses_d66954edaffeYd3YCzjuCN8Fqz`, round 2 APPROVED 2026-12-21); no migration edits (`00028_v2_u4_reports.sql` latest, next free `00029`). Fake API used task reference API path: `signPreviewCryptoProof` (`/preview/sign`) added for mainnet finalize; residual spec gaps RPC test-connection and evidence retention/exemption defaults not rendered because Task 12 exposes no API route/DTO (documented, no fake controls).**

**Files:**
- Create: `web/app/[locale]/crypto/page.tsx`, `web/app/[locale]/settings/crypto/page.tsx`
- Create: `web/components/CryptoProofClient.tsx`, `web/components/EvidencePanel.tsx`, `web/components/CryptoSettingsClient.tsx`
- Modify: `web/lib/{api.ts,types.ts,apiPaths.mjs,apiPaths.d.mts}`, `web/messages/{en,vi}.json`, `web/components/Sidebar.tsx`
- Create: `web/tests/crypto-proof.test.mjs`, `web/tests/crypto-settings.test.mjs`, `web/tests/evidence-panel.test.mjs`, `web/tests/i18n-crypto.test.mjs`
- Create: `web/tests/browser/crypto-impact.spec.mjs`; modify `web/package.json` only if the existing test script needs the new spec path (no new dependency).

**Interfaces:**
- Consumes: Task 12 API/DTOs; existing design system/static export/i18n; Task 11 trigger status; Task 3 evidence metadata/raw endpoint.
- Produces: proof list/detail, source findings masked/reveal, wallet/token snapshot, preview (assets/fees/skips/intent hash), approval status, destination selector, execute/dry-run, tx evidence/verifier mode, Telegram status, capabilities; settings crypto; evidence panel; EN/VI parity; no raw in DOM/localStorage/console/URL by default.

**Steps:**
- [x] **Step 1: Write failing node/Playwright tests**:
```js
test('crypto proof preview renders masked evidence and explicit reveal', async () => {
  render(<CryptoProofClient engagementId="eng-1" api={fakeApi({findings:[{id:'f1',masked_preview:'0x4c08…2318',format:'evm_private_key'}]})} />)
  assert.match(document.body.textContent, /0x4c08…2318/)
  assert.doesNotMatch(document.body.textContent, /4c0883a69102937d/)
  await click(getByText('Reveal raw evidence'))
  assert.equal(fakeApi.rawCalls, 1)
  assert.match(document.body.textContent, /RAW TARGET EVIDENCE/)
})
```
```ts
test('EN/VI crypto flow request-preview-approve-execute-evidence', async ({ page }) => {
  await page.goto('/en/crypto?engagement=eng-1')
  await expect(page.getByText('Sweep preview')).toBeVisible()
  await expect(page.getByText('Mainnet disabled')).toBeVisible()
  await page.goto('/vi/crypto?engagement=eng-1')
  await expect(page.getByText('Xem trước quét ví')).toBeVisible()
})
```
Add: `TestNoRawInLocalStorageOrConsole`, `TestMainnetConfirmationCopy`, `TestEvidenceRawRevealRequiresClickAndNoStore`, `TestENVIKeyParity`, `TestStaticExportRoutes`, `TestTelegramStatusDisplay`, `TestCapabilitySkipDisplay`.
- [x] **Step 2: Run failing:** `docker compose run --rm web npm test -- --test-name-pattern='crypto|evidence'` → FAIL; Playwright mocked `docker compose run --rm web npm run test:browser -- --grep crypto` → FAIL.
- [x] **Step 3: Implement** pages/components/hooks, API clients, typed DTOs, EN/VI messages exact parity, masked-by-default rendering, explicit reveal (no-store, audit trigger), settings forms with mainnet confirmation, destination registry, caps/RPC refs masked, preview/approve/execute/dry-run/verify/waiver, tx/evidence/trigger/capability panels; static export query params only; no `dangerouslySetInnerHTML`; restore generated web files after build.
- [x] **Step 4: Verify:** `docker compose run --rm web sh -c 'npm test && npm run build'` → PASS; Playwright browser flow → PASS with screenshots in `/tmp`/validation only; `git checkout -- web/tsconfig.json web/next-env.d.ts` if changed; remove `web/tsconfig.tsbuildinfo`/`web/out`/`web/.next`/`web/test-results`.
- [x] **Step 5: Commit:** `git add web/app web/components web/lib web/messages web/tests web/package.json && git commit -m "feat(v5): add crypto proof and raw evidence ui with en vi"`.

---

### Task 14: M11 reuse adapter, security/e2e/gated acceptance, docs and final verification

**Status: IMPLEMENTED — pending independent reviewer APPROVED/merge (branch `task/v5-t14`, rebased on `main@c4cdff6`; implementation `da14f9e`, docs/acceptance `54d5062`, review-fix docs `a2f684f`, final hash-sync docs commit at HEAD; 2026-12-22); no migration added (latest `00028_v2_u4_reports.sql`, next free `00029`). Verification: targeted named tests and IAP sync/buildable tests pass; final Docker Go gate RC=0 (`go build`, `go vet`, `gofmt` clean; `go test -p 1 ./... -count=1` = 83 `ok` packages + 3 `[no test files]`, 0 fail); Web/Playwright skipped (no web changes, `web/node_modules` absent); gated lab opt-in command RC=0 = 7 top-level PASS + 4 pre-existing skips (3 `capability_unavailable:dind_unavailable`, 1 `capability_unavailable:hardhat_image_unavailable`, no real chain container run); `RACE_SKIP`.**

**Files:**
- Create: `internal/impactproof/partnersource.go`, `internal/impactproof/partnersource_test.go`, `internal/impactproof/m11_contract_test.go`
- Create: `internal/impactproof/e2e_test.go`, `internal/impactproof/security_test.go`, `internal/evidence/v5_security_test.go` (new file because `internal/evidence/security_test.go` already exists from V4; existing file untouched), `internal/api/crypto_security_test.go`
- Create: `docs/guides/crypto-impact-proof.md`, `docs/runbooks/crypto-impact-proof.md`
- Create: `docs/superpowers/reports/2026-12-22-pwnix-v5-acceptance.md` (actual execution date; replaces planned 2026-12-20 placeholder)
- Modify: `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md`, `docs/superpowers/plans/2026-12-18-pwnix-m11-anonymized-egress.md`/addendum (reconciliation final state), README/status docs.

**Interfaces:**
- Consumes: all prior tasks; V3 notifier/coverage; V4 sources; U1; M11 docs.
- Produces:
```go
type PartnerFlagRef struct { OperationID, FlagID, EvidenceID, Format, Source, Fingerprint string }
type PartnerFlagSource interface { ListPartnerFlags(ctx context.Context, engagementID, operationID string) ([]PartnerFlagRef, error); OpenPartnerFlag(ctx context.Context, flagID string) ([]byte, error) }
func (s *Service) CreateFromPartnerFlag(ctx context.Context, ref PartnerFlagRef, network Network) (domain.CryptoProofRun, error)
```
- Contract tests: M11 fake source creates proof/finding/transfer through V5; no `partner_asset_transfers` table exists; no second raw registry; Tor-only `RPCFactory`/signer injection points compile.

**Steps:**
- [x] **Step 1: Write failing e2e/security/M11 tests**:
```go
func TestM11ReuseNoDuplicateAssetTransferTableOrRegistry(t *testing.T) {
    st := newTestStore(t); ctx := context.Background()
    var n int
    require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name='partner_asset_transfers'`).Scan(&n))
    require.Zero(t, n)
    src := fakePartnerFlagSource{flags: []impactproof.PartnerFlagRef{{OperationID:"op-1", FlagID:"flag-1", EvidenceID:"cap-1", Format:"evm_private_key", Source:"partner:honeypot", Fingerprint:"fp-1"}}}
    svc := newImpactServiceWithPartner(t, st, src)
    proof, err := svc.CreateFromPartnerFlag(ctx, src.flags[0], impactproof.NetworkLabLocal)
    require.NoError(t, err); require.Equal(t, impactproof.SourcePartnerFlag, proof.SourceKind)
    transfers, _ := st.ListCryptoTransfersByPlan(ctx, "plan-1"); require.NotNil(t, transfers)
}
```
```go
func TestAuthorizedTargetEvidenceRawReadableOperatorSecretAbsent(t *testing.T) {
    svc, st, eng := newFullCryptoFlow(t)
    testKey := "0x" + strings.Repeat("11", 32)
    cap := captureTargetKey(t, svc, eng.ID, testKey) // target evidence
    raw, err := svc.Evidence.OpenRaw(ctx, cap.ID, evidence.Actor{Kind:"operator",ID:"op-1"}, evidence.PurposeReport)
    require.NoError(t, err); require.Equal(t, testKey, string(raw)) // raw proof retained/readable
    scanOperatorSecretsAbsent(t, st, svc.Artifacts.Dir)              // operator sentinels absent from DB/ciphertext/logs/events
    _, err = svc.Evidence.OpenRaw(ctx, cap.ID, evidence.Actor{Kind:"llm",ID:"worker-1"}, evidence.PurposeReport)
    require.Error(t, err) // only authenticated operator/verifier/report scope
}
```
Add: `TestNoFakeEvidenceOrTransaction` (hash/receipt mismatch fails; no tx hash without broadcast), `TestTwoKeyReplayTamperDoubleSpend`, `TestTelegramNoRawTargetEvidence`, `TestPromptInjectionCannotChangeCryptoScope/Approval/Destination`, `TestM11TorRPCFactoryInjection`, `TestUnsupportedChainSkipHonesty`.
- [x] **Step 2: Run failing:** `docker compose run --rm gotool sh -c 'go test ./internal/impactproof ./internal/evidence ./internal/api -run "TestM11Reuse|TestAuthorizedTargetEvidence|TestNoFake|TestTwoKey|TestTelegramNoRaw|TestPromptInjection|TestM11Tor|TestUnsupported" -count=1'` → initial targeted run failed while wiring the new adapter/test files (compile errors fixed), then passed; see acceptance report for exact recorded commands.
- [x] **Step 3: Implement** partner flag source/contract, final M11 docs reconciliation (remove duplicate asset table/service/kind; map to V5), raw evidence security scans classified by secret class (operator absent; target readable), e2e fake flow, gated lab runs (or exact skip), docs/runbooks, roadmap/status, acceptance report with actual commands/results/test counts/commit hashes/limitations; no fake pass.
- [x] **Step 4: Full verification (Docker):**
  - `docker compose run --rm gotool sh -c 'go test ./... -count=1 && go vet ./... && go build ./... && test -z "$(gofmt -l .)"'`
  - `docker compose run --rm web sh -c 'npm test && npm run build'` then restore/remove generated files.
  - `PWNIX_CRYPTO_LAB=1 docker compose --profile crypto-lab run --rm gotool-dind sh -c 'go test ./internal/cryptoproof/lab ./internal/impactproof -run "TestLab|TestAllTokens" -count=1 -v'` (record pass/skip/key reason).
  - `git diff --check`; `git status --short`; no `.superpowers`, no operator-class secrets or unexempted target raw evidence outside sealed artifacts, no generated web files.
  - **Actual Task 14 execution (2026-12-22):** targeted named-test regex = 16 top-level PASS (28 PASS markers incl. subtests), 0 FAIL, 0 SKIP; final full Go gate RC=0 = 83 `ok` packages + 3 `[no test files]`, 0 FAIL (`go build`, `go vet`, `gofmt -l` clean); IAP sync/buildable tests PASS; opt-in gated lab command (`--profile dind --profile crypto-lab`, `PWNIX_CRYPTO_LAB=1`) RC=0 = 7 top-level PASS + 4 pre-existing SKIP (3 `capability_unavailable:dind_unavailable`, 1 `capability_unavailable:hardhat_image_unavailable`), no real chain container run; Web/Playwright skipped (no web changes, `web/node_modules` absent); `RACE_SKIP`. Full details in acceptance report.
- [x] **Step 5: Commit:** `feat(v5): add m11 reuse adapter and security e2e tests` (`da14f9e`) plus docs/acceptance commit `54d5062` (`docs(v5): add task 14 acceptance evidence and reconciliation`), review-fix docs commit `a2f684f` (`docs(v5): fix task 14 review blockers and permission names`) and final hash-sync docs commit at branch HEAD on `task/v5-t14` (rebased on `main@c4cdff6`); pending review/merge; no README exists in repo, so none was staged.

---

## Plan Self-Review Notes

- **Spec coverage:** Task 1 gate/HEAD/V4/M11 reconciliation; Task 2 migration/domain/store/evidence+crypto tables; Task 3 raw target evidence/operator/lab seed/registry/custody/retention/reader; Task 4 key/seed/keystore/flag discovery + V4/Frida; Task 5 EVM/Solana/Bitcoin inspection/token enumeration; Task 6 lazy lab chains and fixture target; Task 7 intent/plan/sign/broadcast/retry/idempotency/verifier/no-fake-tx; Task 8 two-key approvals/policy/caps/custody/mainnet gate; Task 9 tools/manifests/lazy images/capability skips; Task 10 engine jobs/V3 coverage/impact goals/lab_replay/V4 source; Task 11 wallet trigger milestones/no raw; Task 12 API/settings/destinations/raw evidence/Supervisor; Task 13 UI/EN-VI/Playwright; Task 14 M11 reuse/security/e2e/gated/docs/final. All spec §1–§16 requirements have an owning task.
- **No placeholders:** only `000NN`/`${NEXT}` for the migration; every table/column/enum/route/tool/hash/reason/test name is concrete. No unresolved design markers.
- **Type consistency:** `SecretClass`, `EvidenceCapture`, `EvidenceExemption`, `EvidenceCustodyEntry`, `CryptoProofRun`, `CryptoWalletFinding`, `CryptoSweepPlan`, `CryptoSweepPlanItem`, `CryptoAssetTransfer`, `CryptoTxEvidence`, `CryptoCapability`, `ChainAdapter`, `RPCFactory`, `PartnerFlagSource`, `MilestoneSink` are declared once and referenced consistently. `impactproof` does not import engine/campaign/partner; `campaign` imports `impactproof` for the sink; `cryptotools` imports engine; no import cycles.
- **Evidence requirement clarity:** `SecretClassOperator` is never captured/readable/redacted everywhere; `SecretClassTargetEvidence` is mandatory raw evidence, encrypted and readable by authenticated UI/verifier/report under scoped exemption; `SecretClassLabSeed` is masked until promoted. Tests explicitly assert raw target proof retained/readable and operator secrets absent; no blanket "never capture target secrets" rule remains.
- **M11 reconciliation:** V5 owns `evidence_captures`/`crypto_asset_transfers`/custody/transfer engine; M11 uses `PartnerFlagSource`, `evidence.Service`, `evidence.Registry`, `impactproof.TransferService`, `RPCFactory`/`Signer`; M11's duplicate asset transfer table/type/service/approval class were removed in the V5 Task 1 docs reconciliation (M11 plan/addendum now reference V5 `crypto_asset_transfers`/`domain.CryptoAssetTransfer`/`impactproof.TransferService`/`impact_confirmation`+`tool_invocation` and consume V5 evidence/transfer/report contracts); `TestM11ReuseNoDuplicateAssetTransferTableOrRegistry` asserts no duplicate table. No duplicate approval table/kind.
- **M9 reconciliation:** Verified absent on main@622b614; V5 adds `ApprovalKindImpactConfirmation = "impact_confirmation"` if still absent at Task 8, and M9 plan/addendum updated to reuse the constant/kind; no second two-key engine. V5 does not call `impact_simulate` or change M9 destructive semantics.
- **V3/V4 reconciliation:** V3 impact goals/coverage/`lab_replay`/trigger/notifier reused; V5 adds the sink/milestones only. V4 artifact/REA symbols verified at Task 1 (see Post-V4 baseline reconciliation); V5 does not implement acquisition/REA/mobile/desktop. U4 report consumes `evidence.Reader` later; V5 ships contract/API/fixture only.
- **Safety gaps addressed:** lab/testnet default; mainnet disabled/blank; lab proof prerequisite; two-key `impact_confirmation`+`tool_invocation`; canonical intent hash; destination registry; from=evidence-backed finding; no third-party wallet; no arbitrary DeFi/contracts; fee/amount/time/call caps; dry-run/sign-only; same-bytes retry/idempotency/nonce/signature/txid guards; independent verifier/shared-node honesty; unsupported chain/token skips; no fake tx/receipt/balance; cleanup/attestation/purge/retention; operator secret redaction and target evidence readability.
- **Execution gap:** V4 symbols and image digests are intentionally resolved at Task 1/Task 6 rather than guessed; Task 1 fails closed `v4_not_landed`; gated lab tests are recorded truthfully. This is a deliberate evidence gate, not a placeholder.
