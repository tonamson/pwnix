# Pwnix V5 Task 1 — Post-V4 Baseline Gate and Contract Ledger

- Date (UTC): 2026-12-20
- Worktree/branch: `/Volumes/Code/Opensource/rt-research-wt-v5-t1` on `task/v5-t1`
- Base HEAD: `main@622b614` (`docs(v4): finalize task 16 accepted 16/16 and sync roadmap`)
- Scope: V5 Task 1 only — docs-only baseline gate and reconciliation. No production Go/SQL/web/YAML code was changed.
- Verdict: **V4 landed; baseline gate PASS; Task 1 ACCEPTED — independent reviewer APPROVED (session `ses_d6baecce3ffe8Kp9W0EA44nCdt`, 2026-12-20); merged on `main` `16bb269` + `e2f7476` (branch `d9ec738` + `92364e8`).** This report records the verified post-V4 contracts and reconciles the M9/M11/V5/roadmap docs. V5 Task 1 checkboxes are marked `[x]`.

## 1. Gate results (Step 1) and V4 landed check (Step 2)

All commands ran in the V5 worktree from the repository root. The shell/grep checks ran directly; the `go list` gate command ran via Docker Compose (`gotool` is under the `dev` profile; `.` mounts this worktree to `/src`). No production test/build command was required or run in this docs-only task; Docker was used only for the read-only `go list` gate and not to claim a Go test pass.

Exact gate commands and actual outputs:

```sh
git log -1 --oneline
# 622b614 docs(v4): finalize task 16 accepted 16/16 and sync roadmap

ls internal/store/migrations
# 00001_init.sql .. 00025_v4_mobile_desktop.sql (25 contiguous files; full list in §2)

git log --oneline --grep='v4' --all | head -20
# 622b614 docs(v4): finalize task 16 accepted 16/16 and sync roadmap
# 2807b34 docs(v4): finalize task 16 accepted 16/16 and sync roadmap
# 56f41ea docs(v4): correct evidence purge retention and compose documentation
# 31f355c test(v4): add platform e2e evidence security and acceptance docs
# bc66b91 docs(v4): correct evidence purge retention and compose documentation
# 775eb3e test(v4): add platform e2e evidence security and acceptance docs
# 0f3592d docs(v4): mark tasks 13-15 done and update roadmap counts
# 325840e fix(v4): align status tones and REA command allowlist
# 04f2df7 fix(v4): localize statuses wire REA analyses and evidence focus
# 945866a feat(v4): add platform settings evidence and IAP UI
# a79b1e7 fix(v4): align status tones and REA command allowlist
# 14ada76 fix(v4): localize statuses wire REA analyses and evidence focus
# 1cbdfb2 feat(v4): add platform settings evidence and IAP UI
# d91a1b2 fix(v4): harden scoped permissions and platform API probes
# 6257b92 feat(v4): expose platform evidence and lab APIs
# 694ad7c fix(v4): harden scoped permissions and platform API probes
# 4496c94 feat(v4): expose platform evidence and lab APIs
# c5e92be fix(v4): harden platform lab cleanup and live promotion gates
# d179c61 feat(v4): add platform lab chain and verified trigger promotion
# 656dcdd fix(v4): harden platform lab cleanup and live promotion gates

docker compose --profile dev run --rm gotool sh -c 'go list ./internal/... | grep -Ei "rea|mobile|desktop|artifact|app" || true'
# Container rt-research-wt-v5-t1-gotool-run-aa9c6a951548 Creating
# Container rt-research-wt-v5-t1-gotool-run-aa9c6a951548 Created
# pwnix/internal/approval
# pwnix/internal/approvalhash
# pwnix/internal/artifacts
# pwnix/internal/desktoptools
# pwnix/internal/mobiletools
# pwnix/internal/platformapp
# pwnix/internal/reaadapter

grep -R "type NotifyService\|type Notifier interface\|NotifyTrigger\|CampaignTrigger" -n internal/campaign internal/domain | head -40
# Actual non-test symbol lines from this grep (test-file occurrences are omitted from this excerpt):
# internal/campaign/platform_lab.go:2396,2405,2410,2415,2418,2425 (trigger emit/notify)
# internal/campaign/notify.go:64 type Notifier interface
# internal/campaign/notify.go:76 type NotifyService struct
# internal/campaign/notify.go:112 func (s *NotifyService) NotifyTrigger
# internal/domain/campaign.go:579 type CampaignTrigger struct

grep -R "type CoverageService\|func (s \*CoverageService) AddCandidate\|func (s \*CoverageService) UpdateStatus" -n internal/campaign | head -20
# internal/campaign/coverage.go:79:type CoverageService struct {
# internal/campaign/coverage.go:520:func (s *CoverageService) AddCandidate(ctx context.Context, in CoverageCandidate) (domain.CampaignCoverageItem, error) {
# internal/campaign/coverage.go:738:func (s *CoverageService) UpdateStatus(ctx context.Context, engagementID, itemID string, status domain.CoverageStatus, skipReason, reason, source string, evidenceRefs, findingIDs []string) error {

grep -R "ApprovalKindImpactConfirmation\|impact_confirmation" -n internal/domain internal/policy internal/approval || true
# <no output> — both symbols absent on main@622b614

grep -R "type Service struct\|func (s \*Service) Request\|func (s \*Service) Consume" -n internal/approval | head -20
# internal/approval/service.go:61:type Service struct {
# internal/approval/service.go:94:func (s *Service) Request(ctx context.Context, input RequestInput) (*domain.Approval, error) {
# internal/approval/service.go:205:func (s *Service) Consume(ctx context.Context, id, approvalHash, actorKind, ref string) (*domain.Approval, error) {

grep -R "func (s \*Store) Put\|func (s \*Store) Read" -n internal/artifacts | head -20
# internal/artifacts/store.go:64:func (s *Store) Put(ctx context.Context, runID, provenance, trust, mediaType string, data []byte) (*domain.Artifact, error) {
# internal/artifacts/store.go:134:func (s *Store) PutReader(ctx context.Context, runID, provenance, trust, mediaType string, r io.Reader, maxBytes int64) (*domain.Artifact, error) {
# internal/artifacts/store.go:241:func (s *Store) PutOrReuse(ctx context.Context, runID, provenance, trust, mediaType string, data []byte) (*domain.Artifact, error) {
# internal/artifacts/store.go:322:func (s *Store) Read(ctx context.Context, id string, maxBytes int64) ([]byte, *domain.Artifact, error) {

test -f internal/agents/skills/rea_analyst.md && test -f internal/agents/skills/lab_replay.md
# PASS (exit 0)
```

**V4 landed:** YES. A V4 plan/spec commit exists (`docs/superpowers/plans/2026-12-19-pwnix-v4-mobile-desktop-game-iap-rea.md`, `docs/superpowers/specs/2026-12-19-pwnix-mobile-desktop-game-iap-addendum.md` is referenced by the V4 plan/roadmap; acceptance report `docs/superpowers/reports/2026-12-19-pwnix-v4-acceptance.md` and baseline report `2026-12-19-pwnix-v4-baseline-contract.md` are committed) and V4 artifact/REA/evidence/platform packages and adapters are present on `main@622b614`. V4 is **COMPLETE / ACCEPTED 16/16 / CLOSED** per roadmap §7b and the acceptance report. Therefore the `v4_not_landed` stop condition does not apply.

## 2. Migration inventory and next free number

Applied migrations (`ls internal/store/migrations`, 25 contiguous files checked by `store.validateMigrationSequence` at `internal/store/store.go:51`):

`00001_init.sql`, `00002_m2.sql`, `00003_m3.sql`, `00004_m3_run_lease.sql`, `00005_m2b_intel.sql`, `00006_m4_kb.sql`, `00007_m6_l3.sql`, `00008_m7_cloud_phase3.sql`, `00009_v2_topology.sql`, `00010_v2_vault.sql`, `00011_v2_trajectory_knowledge.sql`, `00012_v2_sessions.sql`, `00013_v2_policy_approvals.sql`, `00014_v2_findings.sql`, `00015_v2_attack_cleanup.sql`, `00016_v2_resource_locks.sql`, `00017_v2_playbooks.sql`, `00018_cve_knowledge_distiller.sql`, `00019_global_assistant.sql`, `00020_v3_campaign_concierge.sql`, `00021_cve_auto_verify.sql`, `00022_trajectory_chat_sources.sql`, `00023_chat_feedback.sql`, `00024_engagement_test_type.sql`, `00025_v4_mobile_desktop.sql`.

- Latest applied migration: **`00025_v4_mobile_desktop.sql`** (V4 Task 2, `aa3a5c5` + fix `641bf7c`).
- Next free sequential number: **`00026`**.
- Expected final V5 migration name at execution: **`00026_v5_crypto_impact.sql`** (the `000NN` placeholder is renumbered at Task 2 after re-running `ls internal/store/migrations`; if another migration lands first, recompute and record the final number).
- **Stale plan note corrected:** the V5 plan's earlier note saying "latest applied migration on `main` is `00023`; next `00024`+" is stale. Actual `main@622b614`: latest `00025`, next `00026`. V5 Task 1 updates the note.
- The V5 spec expected table `evidence_access_log` conflicts with the V4-created `evidence_access_log` (see §6 delta). V5 Task 2 must reconcile additively and record the final table mapping (do not duplicate V4 tables; V4 `TestV4M10M11Reconciliation` asserts table-family uniqueness for `target_evidence`, `evidence_access*`, and `impact_proof*`).

## 3. V3 campaign / coverage / trigger contracts (verified symbols)

### 3.1 Notifier / triggers

`internal/campaign/notify.go`:

```go
const (
    EventCampaignTriggerNotified   = "campaign_trigger_notified"
    EventCampaignTriggerNotifyFailed = "campaign_trigger_notify_failed"
)

type Notifier interface {
    NotifyTrigger(ctx context.Context, trig domain.CampaignTrigger) error
}

type Sender interface {
    Send(ctx context.Context, text string) error
}

type NotifyService struct {
    Store       *store.Store
    Redactor    *vault.Redactor
    Sender      Sender
    Now         func() time.Time
    MaxAttempts int
    // unexported mutex
}
func (s *NotifyService) NotifyTrigger(ctx context.Context, trig domain.CampaignTrigger) error
func (s *NotifyService) Enqueue(ctx context.Context, trig domain.CampaignTrigger) (string, error)
func (s *NotifyService) DispatchPending(ctx context.Context, limit int) (int, error)
func PersistableTriggerKind(kind domain.TriggerKind) (domain.TriggerKind, bool)

func RenderTriggerMessage(trig domain.CampaignTrigger, engagementName string) string // exported in notify.go
```

- There is **no** standalone `NotifyTrigger` type: `NotifyTrigger` is the method on `campaign.Notifier`/`*NotifyService`. There is no `CampaignTrigger` type in `internal/campaign`: the concrete type is `domain.CampaignTrigger` (`internal/domain/campaign.go:579`).
- `domain.CampaignTrigger` fields: `ID string`, `EngagementID string`, `Phase TriggerPhase`, `Kind TriggerKind`, `RunID string`, `NodeID string`, `LabID string`, `DedupeKey string`, `PayloadRedactedJSON string`, `CreatedAt time.Time`, `NotifiedAt time.Time`, `NotifyError string`; `Validate()` is defined.
- `domain.TriggerPhase`: `TriggerPhaseLab = "lab"`, `TriggerPhaseLive = "live"`.
- `domain.TriggerKind`: V3 `TriggerVictimTrigger = "victim_trigger"`, `TriggerChainMilestone = "chain_milestone"`, `TriggerLabInteraction = "lab_interaction"`; V4 additive values `TriggerPlatformLabCreated`, `TriggerPlatformLabStarted`, `TriggerPlatformLabReplayPassed`, `TriggerPlatformLabReplayFailed`, `TriggerPlatformLabCleanup`, `TriggerImpactGoalVerified`, `TriggerLivePromotionGranted`, `TriggerLivePromotionDenied`. `PersistableTriggerKind` maps the V4 kinds onto `domain.TriggerChainMilestone` while preserving `event_kind` in the redacted payload.
- `NotifyService` implements `Notifier` (`var _ Notifier = (*NotifyService)(nil)`). `internal/campaign/platform_lab.go:2348` `emitPlatformTrigger` uses `Store.GetCampaignTriggerByDedupe` + `Notifier.NotifyTrigger`/`Enqueue`, no second notification client. `internal/notify` is the Telegram sender implementation.
- V5 implication: `internal/campaign/crypto_trigger.go` should emit `domain.CampaignTrigger{Phase: lab|live, Kind: domain.TriggerChainMilestone, DedupeKey: ..., PayloadRedactedJSON: masked-only}` through `campaign.Notifier`/`NotifyService.Enqueue`; do not add a notifier/trigger package. Additive V5 trigger kind is not required if using `TriggerChainMilestone` with milestone payload; if a new `TriggerKind` is added, update `Valid()`/`PersistableTriggerKind` carefully.

### 3.2 CoverageService

`internal/campaign/coverage.go`:

```go
type CoverageService struct {
    Store    *store.Store
    Now      func() time.Time
    NewID    func() string
    Redactor *vault.Redactor
}
func NewCoverageService(st *store.Store, redactor *vault.Redactor) *CoverageService
func (s *CoverageService) AddCandidate(ctx context.Context, in CoverageCandidate) (domain.CampaignCoverageItem, error)
func (s *CoverageService) UpdateStatus(ctx context.Context, engagementID, itemID string, status domain.CoverageStatus, skipReason, reason, source string, evidenceRefs, findingIDs []string) error
func (s *CoverageService) ExtractFromToolInvocation(ctx context.Context, engagementID, runID, nodeID string, inv domain.ToolInvocation, normalized any) ([]domain.CampaignCoverageItem, error) // internal/campaign/extract.go:535
func (s *CoverageService) Review(ctx context.Context, engagementID string) (CampaignReview, error) // internal/campaign/review.go:168
func (s *CoverageService) ConvergenceAudit(ctx context.Context, engagementID string) (ConvergenceAudit, error) // internal/campaign/convergence.go:294
// V4 additive (internal/campaign/impact_v4.go):
func (s *CoverageService) AddPlatformGoals(ctx context.Context, engagementID string, goals []ImpactGoalV4) error
func (s *CoverageService) RequireProof(ctx context.Context, engagementID, goal string) error
```

Exported V3 impact-ladder constants include `ImpactSecretPrivateKeyFlagExfil = "secret_private_key_flag_exfil"` and `ImpactCryptoWalletCompromiseSweep = "crypto_wallet_compromise_sweep"`. `CoverageCandidate` fields: `EngagementID`, `RunID`, `NodeID`, `Kind domain.CoverageKind`, `DedupeKey`, `Title`, `Source`, `Status domain.CoverageStatus`, `EvidenceRefs []string`, `FindingIDs []string`, `Metadata map[string]any`, `MetadataJSON string`. `domain.CoverageStatus` values are `untested|in_progress|verified|not_vulnerable|blocked|skipped`; `domain.CoverageSkipReason` values are `out_of_scope|policy_denied|cap_blocked|capability_unavailable|owner_waived`. `UpdateStatus` enforces the trust boundary (only trusted verifier/engine sources may set verified/not_vulnerable; `UpdateStatus` is the V5 sink entry point). V5 should call `AddCandidate` for crypto goals/candidates and `UpdateStatus` after verifier evidence only, using actual V3 statuses/skip reasons.

## 4. Approval / policy / vault / verify contracts

### 4.1 `internal/approval`

```go
type RequestInput struct {
    ID, EngagementID string
    ApprovalKind domain.ApprovalKind
    RunID, NodeID, ToolInvocationID, SessionID, SessionActionID string
    PlanNodeIDsJSON, BlastRadiusJSON, CleanupPlanJSON, Description, Risk string
    ProposedActionJSON, InvocationHash string
    RequestedAt, ExpiresAt time.Time
}
type Service struct { Store *store.Store; Now func() time.Time }
func (s *Service) Request(ctx context.Context, input RequestInput) (*domain.Approval, error)
func (s *Service) Decide(ctx context.Context, id string, target domain.ApprovalStatus, reason string) (*domain.Approval, error)
func (s *Service) Consume(ctx context.Context, id, approvalHash, actorKind, ref string) (*domain.Approval, error)
func (s *Service) List(ctx context.Context, status domain.ApprovalStatus, engagementID string) ([]domain.Approval, error)
func DefaultExpiry(kind domain.ApprovalKind) time.Duration // 60m batch/phase; 15m all others
```

`internal/store/approvals.go` exposes:

```go
func (s *Store) RequestApproval(ctx context.Context, a domain.Approval) error
func (s *Store) GetApproval(ctx context.Context, id string) (*domain.Approval, error)
func (s *Store) ExpireApprovals(ctx context.Context, now time.Time) error
func (s *Store) DecideApproval(ctx context.Context, id string, status domain.ApprovalStatus, reason string, decidedAt time.Time) error
func (s *Store) ConsumeApproval(ctx context.Context, id, approvalHash, actorKind, ref string, now time.Time) (*domain.Approval, error)
func (s *Store) ConsumeApprovalForRef(ctx context.Context, id, ref string, now time.Time) (*domain.Approval, error)
```

`ConsumeApproval` validates in a `BEGIN IMMEDIATE` transaction: approved, not expired, unconsumed (`consumed_at` empty), constant-time `InvocationHash` match; sets `consumed_at`/`consumed_ref`; replay = `ErrApprovalConsumed`, hash mismatch = `ErrApprovalHashMismatch`, expired = `ErrApprovalExpired`, pending/denied/missing = `ErrApprovalInvalid`. `ConsumeApprovalForRef` validates approved/unexpired/unconsumed and sets `consumed_at`/`consumed_ref` without a hash argument (used by V4 campaign lab/iap paths). **Both exist**; V5 two-key approval consumption should use `approval.Service.Consume` (hash-bound) or the exact store methods, with read-only pre-validation and fixed order.

`domain.Approval` fields: `ID, EngagementID, ApprovalKind, RunID, NodeID, ToolInvocationID, SessionID, SessionActionID, PlanNodeIDsJSON, BlastRadiusJSON, CleanupPlanJSON, Description, Risk, ProposedActionJSON, InvocationHash, Status, Reason, RequestedAt, ExpiresAt, DecidedAt, ConsumedAt, ConsumedRef`. Hash field is `InvocationHash` (not `ApprovalHash`). `domain.ApprovalKind` on `main@622b614` = `tool_invocation|session_action|batch|phase|cloud_action|service_action|poc_replay|research_action|report_export`; `ApprovalKindImpactConfirmation` / `"impact_confirmation"` is **absent** in `internal/domain`, `internal/policy`, and `internal/approval`. V5 Task 8 owns adding `domain.ApprovalKindImpactConfirmation = "impact_confirmation"` and its `Valid()` case; M9 reuses it (docs reconciled in §8).

`internal/policy` approval classes currently include V4 classes `rea_static|mobile_dynamic|frida_instrument|mitm_capture|desktop_dynamic|iap_replay|live_promotion|evidence_purge` plus base/V2 classes; V5 must add `crypto` pack/classes (`crypto_discovery`, `crypto_transfer`) and `DefaultStepUpClasses()` currently returns `c2_listener, credential_dump, persistence, destructive, cloud_write, l2_poisoning, pivot_tunnel` (`internal/domain/engagement.go:226`).

`internal/vault.Redactor` methods verified: `NewRedactor()`, `AddSecret`, `AddSecretBytes`, `Clone`, `HasExactSecret`, `CloneMergedExact`, `RedactString`, `RedactBytes`, `MaskSecret`, `ContainsExactSecret`, `ExactSecretSpans`. `internal/verify.Service` has `Store *store.Store; Now func() time.Time; MinLabReplays int` and `AddEvidence(ctx, domain.Evidence) (domain.Evidence, error)` (`internal/verify/service.go:140`), plus finding/POC/override methods.

## 5. Artifacts store contracts

`internal/artifacts/store.go`:

```go
type Store struct {
    Records *store.Store
    Dir     string
    Now     func() time.Time
}
func (s *Store) Put(ctx context.Context, runID, provenance, trust, mediaType string, data []byte) (*domain.Artifact, error) // line 64
func (s *Store) PutReader(ctx context.Context, runID, provenance, trust, mediaType string, r io.Reader, maxBytes int64) (*domain.Artifact, error) // line 134
func (s *Store) PutOrReuse(ctx context.Context, runID, provenance, trust, mediaType string, data []byte) (*domain.Artifact, error) // line 241
func (s *Store) DeleteIfUnreferenced(ctx context.Context, id string) (bool, error) // line 260
func (s *Store) RemoveArtifactFile(rec domain.Artifact) error // line 301
func (s *Store) Read(ctx context.Context, id string, maxBytes int64) ([]byte, *domain.Artifact, error) // line 322
```

- No forced `Delete(ctx,id)` exists on main@622b614 (M11 Task 8 plans additive forced `Delete` + store `DeleteArtifact`). V5 evidence purge should use `DeleteIfUnreferenced` and/or add the forced purge method explicitly in Task 3 if required (record exact behavior; never claim a nonexistent method).
- `Put`/`PutReader` write content-addressed files under `Dir` (0700 dir, 0600 files) and persist `domain.Artifact` metadata; `Read` enforces confinement and returns `(data, record, error)`.

## 6. V4 artifact / REA / evidence / platform symbols and deltas

### 6.1 V4 packages (verified on main@622b614)

- `internal/platform`: `capabilities.go` — `CapabilityName` constants (`rea_provider`, `android_device`, `android_emulator`, `frida_instrument`, `ui_automation`, `desktop_lab`, `lab_replay`, `mitm_proxy`, `ios_device`, `iap_fixture`), `CapabilityStatus` (`available|unavailable|license_gated|unverified|skipped`), `Capability`, `CapabilitySource`, `RequireCapability`, `CapabilityUnavailableError`; `errors.go` — 39 canonical error codes including `CodeREAProviderUnavailable = "rea_provider_unavailable"`, `CodeCapabilitySkip = "capability_skip"`, `CodeProviderLicenseUnverified = "provider_license_unverified"`, `CodeTargetEvidence*`, `CodeOperatorSecretDetected = "operator_secret_detected"`, `CodeEvidenceProofRequired = "evidence_proof_required"`, `CodePromptInjectionBlocked`, `CodeLivePromotionDenied`, etc.; `Error`, `NewError`, `Errorf`, `Wrap`, `Code`, `IsCode`.
- `internal/platformapp`: `ArtifactService{Store *store.Store; Artifacts *artifacts.Store; MaxBytes int64}` with `Ingest(ctx, engagementID, filename, targetKind string, data io.Reader, authorizationNote string) (domain.AppArtifact, error)` and `Validate(ctx,id string) error`; `TargetService{Store *store.Store}` with `Create`/`List`; `ProfileRegistry.Get(name) (LabProfile,bool)` and 8 lazy lab profile constants (`lab-android-emulator`, `lab-android-device`, `lab-ios-static`, `lab-electron`, `lab-windows-qemu`, `lab-linux-native`, `lab-game-iap`, `lab-xenforo`).
- `internal/reaadapter`: `Adapter` interface (`Doctor`, `Analyze`, `Capabilities`, `Argv`), `Executor`, `CLIAdapter`/`NewCLI`/`NewCLIAdapter`/`NewCLIWithPins`/`CLIAdapter.Doctor`/`Analyze`/`Capabilities`, `MCPAdapter`/`NewMCP`/`NewMCPAdapter`/`MCPAdapter.Doctor`/`Analyze`/`Capabilities`, `Request`, `RawProof`, `Fact`, `Result{Version, EvidenceJSON, Facts, Limitations, Redactions, EvidenceIDs []string, RawProofs []RawProof}`, `ProviderStatus`, `DoctorReport`, `ImportEvidence(raw []byte, opts ImportOptions) (ImportResult, error)` (prompt injection blocked, raw-proof side channel), `WrapEvidenceForModel`, `Pins`/`REAPins`/`ValidatePins` with exact pins: `PinnedREAVersion = "7.1.0"`, `PinnedNodeVersion = "24.22.1"`, `PinnedImageRef = "pwnix-tools-rea:local"`, `PinnedNPMIntegrity = "sha512-hUVnKHWF5V2E6S8qFzNsCb80Zy4agVynuv1+4ZzHV0Wt8vVZx2M3OESjrOKORLi5fPYysCnWhAoz4mh+obBkFg=="`, base image `node:24.22.1-bookworm-slim@sha256:be8204d4bd327363357f532187b752ff62759c31bedf98e9e18fc08c9cbd605c`, `PinnedImageDigest = "sha256:a975bd2ff84e04de6d1f18a714bf6d2b0d6530cebc9ec7eadf78afa4b7a2da02"`, `ArtifactMountPath = "/work/input"`, evidence bounds (`MaxEvidenceBytes=8MiB`, facts 5000, depth 64, keys 256, string 4096, limitations 1024, IDs 1024, raw proofs 256 / 1 MiB / 8 MiB).
- **`internal/evidence` already exists (V4 Task 5) — critical delta:** package comment says "authorized target evidence capture, encrypted blob storage, custody transitions, scoped raw-evidence exemption and report appendices for V4". Exported symbols:
  - `Store{Records *store.Store; Sealer *secrets.Sealer; Dir string; MaxItemBytes int64; MaxCampaignBytes int64; Now func() time.Time; OperatorSecrets *vault.Redactor; Base *vault.Redactor; Binder CaptureBinder; Exempt Exemptor}`.
  - `Capture{EngagementID, RunID, NodeID, FindingID, ArtifactID, CaptureSource, ScopeRef, ApprovalID string; Class domain.SecretClass; Kind domain.EvidenceKind; Encoding string; Raw []byte}`.
  - `(s *Store) Capture(ctx, c Capture) (domain.TargetEvidence, error)`; `(s *Store) OpenRaw(ctx, id, actor string) (io.ReadCloser, domain.TargetEvidence, error)`; `(s *Store) Purge(ctx, id, actor string) error`; `(s *Store) TransitionCustody(ctx, id, actor string, status domain.CustodyStatus) error`; `(s *Store) DeleteCapture(ctx, id string) error`; `(s *Store) Ready/operatorRedactors` unexported.
  - `CaptureBinder interface{ ValidateCaptureBinding(ctx context.Context, c Capture) error }`; `ScopeCaptureBinder{Store *store.Store; Now func() time.Time}`, `NewScopeCaptureBinder(st)`; validates engagement, validated same-engagement app artifact, optional run, scope rule/approved campaign brief, approved unexpired approval bound to capture source (`rea_static|mitm_capture|platform_evidence_capture|lab-xenforo|iap_fixture`) with artifact/scope/class/tool/lab-profile matching. Production wiring: `cmd/pwnixd/main.go:181` and `cmd/pwnixw/rea_wiring.go:135` (`Binder: evidence.NewScopeCaptureBinder(st)`); test helper `internal/api/v4_test_helpers_test.go:216`. Direct constructors/usages also exist at `internal/engine/rea_job.go:864`, `internal/engine/rea_tools.go:364`, `internal/toolexec/executor.go:798`, `internal/toolexec/iap.go:454`, `internal/campaign/platform_lab.go:1398`, `internal/iaplab/fixture.go:607,1136`. `internal/iaplab/replay.go` only accepts an `evidence.CaptureBinder` interface value (`Replay.EvidenceBinder` field at line 37; `captureProofEvidence(... binder evidence.CaptureBinder)` at line 445), not a concrete `ScopeCaptureBinder`. `internal/api/evidence.go` never references `ScopeCaptureBinder`/`Binder`; it lists/reads/verifies through `EvidenceStore.OpenRaw` (lines 151, 258) and `EvidenceStore.TransitionCustody` (line 270).
  - `Exemptor interface{ AddScoped(engagementID, evidenceID string, raw []byte) error; Remove(evidenceID string); RedactExcept(engagementID, text string) string; Has(engagementID, evidenceID string) bool }`; `ScopedExemptor`, `NewExemptor(bases ...*vault.Redactor) *ScopedExemptor`, `NewScopedExemptor`.
  - `AppendixSource{Reader *Store; Exempt Exemptor; Base *vault.Redactor}` with `Build(ctx, engagementID, ids []string) (string, error)`.
  - V4 evidence domain (`internal/domain/v4_evidence.go`): `SecretClass` (`operator|target_evidence|lab_seed`), `EvidenceKind` with **closed V4 16-kind vocabulary** `private_key|seed_phrase|keystore|flag|db_dump|source_dump|env_dump|session_token|auth_token|private_message|user_data|crypto_balance|tx_proof|receipt|ledger_state|other` (constants named `EvidenceKindPrivateKey`, `EvidenceKindSeedPhrase`, `EvidenceKindKeystore`, `EvidenceKindFlag`, `EvidenceKindDBDump`, `EvidenceKindSourceDump`, `EvidenceKindEnvDump`, `EvidenceKindSessionToken`, `EvidenceKindAuthToken`, `EvidenceKindPrivateMessage`, `EvidenceKindUserData`, `EvidenceKindCryptoBalance`, `EvidenceKindTxProof`, `EvidenceKindReceipt`, `EvidenceKindLedgerState`, `EvidenceKindOther`; plus legacy finding `EvidenceKind` values in `internal/domain/findings.go`: `http_request|http_response|tool_invocation|artifact|transcript|screenshot|crash|poc_run|log`), `ValidTargetEvidenceKind()`, `CustodyStatus` (`captured|verified|report_included|retained|purged`) linear transitions, `TargetEvidence` struct, `EvidenceAccessLog` (`internal/domain/v4_platform.go:1305`), `EvidenceAccessAction`. V4 adds `target_evidence`, `evidence_access_log`, `impact_proofs` in `00025_v4_mobile_desktop.sql`.
  - V4 store methods (`internal/store/v4_evidence.go`): `CreateTargetEvidence`, `CreateTargetEvidenceWithAccess`, `GetTargetEvidence`, `ListTargetEvidence`, `UpdateEvidenceCustody`, `UpdateEvidenceCustodyWithAudit`, `PurgeTargetEvidenceWithAudit`, `RecordEvidenceAccess`, `ListEvidenceAccessLog`.
  - **V5 Task 2/3 delta:** V5 cannot create a second `internal/evidence` package or redeclare `domain.SecretClass`/`EvidenceKind`; it must add files to existing `internal/evidence` and extend the existing domain vocabulary additively. V5 spec's `evidence_kind` list (`mnemonic`, `wif`, `solana_keypair`, `credential`, `message`, `wallet_balance`, etc.) differs from V4's closed list (`seed_phrase` instead of `mnemonic`; `private_message` vs `message`; `crypto_balance` vs `wallet_balance`; no `wif`/`solana_keypair`/`credential`). V5 spec's `evidence_access_log` table name collides with V4's existing `evidence_access_log` (different `capture_id` schema) and V4 `TestV4M10M11Reconciliation` asserts only one table containing `target_evidence`, `evidence_access`, and `impact_proof`. V5 Task 2 must extend/reuse V4 `target_evidence`/`evidence_access_log`/`impact_proofs` and existing package/domain types additively, map new formats/kinds to V4-compatible kind values or extend validation/CHECK carefully without breaking V4 tests, and record the exact final table/column/kind mapping in the Task 2 report. Reconciled constant naming for V5 tasks/tests: existing `domain.EvidenceKindPrivateKey` and V5 additive `domain.EvidenceKindCredential` following the V4 `EvidenceKind*` naming convention; the Task 2 implementer decides the exact additive constant names and records them in the Task 2 report. V5 plan/spec have been updated with this baseline note.
  - V4 retention limitation recorded in acceptance report: `Store.Capture` hardcodes fixed 90-day retention (`defaultRetentionDays=90`, `maxRetentionDays=365` currently unreferenced/no reaper), `Purge` is custody-gated + actor-validated only (no approval parameter/API route), purge writes only an `evidence_access_log` row (no events `target_evidence_purged` emitter); `Capture` exact operator-secret detection is unavailable when both `OperatorSecrets` and `Base` are nil (production wiring configures the shared redactor). V5 Task 3 must enforce its own retention/exemption/custody semantics additively without breaking these V4 guarantees.
- `internal/iaplab`: `Fixture{... EvidenceBinder evidence.CaptureBinder; ...}` with package functions `NewFixture`/`NewFixtureWithOptions`/`NewRemoteFixture`/`NewRemoteFixtureWithOptions`, `ProvisionEvidenceBinding`, `OpenPersistentEvidenceStore`, `RegisterFixture`/`LookupFixture`/`UnregisterFixture`; types `Options`, `EvidenceBinding`; `Fixture` methods `SignReceipt`/`Reset`/`Ledger`/`Catalog`/`Entitlements`/`EvidenceStore`/`Records`/`URL`/`Handler`/`Environment`; `Replay` struct has only one exported method, `(*Replay).Execute(ctx) (Proof, error)` (`replay.go:293`; `fetchState`/`captureProofEvidence` are unexported). Package-level functions: `ExecuteHTTPReplay` (`replay.go:493`), `RequireIAPReplayApproval` (`replay.go:80`), `RequireIAPFixtureCapability` (`replay.go:94`), `RemoteCatalog` (`replay.go:606`), `DefaultSeedSQL` (`ledger.go:609`), `VerifySeedSQL` (`ledger.go:663`).
- `internal/labfixtures`: `XenForo` fixture with package function `OpenXenForoServer` (`xenforo.go:813`; no `NewXenForo*` exists) returning `*XenForoServer` (`Close`/`DB`/`Reset`/`Handler` methods), `XenForo` methods `Seed`, `Reset`, `Healthz`, `Login`, `LoginWithSession`, `Register`, `Session`, `PostAsUser`, `PostAsUserInThread`, `PostWithSession`, `ReportPost`, `AdminBotVisit`, `State`, `AdminActionPersisted`, `UserRole`, `FetchPage`, `FetchPageWithToken`, `PageSource`, `RealAdminBotVisit`, plus `DefaultXenForoAccounts`, `PredictableSessionToken`, `XenForoManifest`, `DefaultSeedPath`, `LoadSeedSQL`, `RealAdminBotVisit`, `CapabilitySkipError`.
- `internal/mitm`: `Capture`, `HTTPRecord`, `GRPCall`, package functions `ParseHAR`, `SanitizeForReport(capture, base, exempt evidence.Exemptor)`, `SanitizeCaptureForStorage`, `BoundWSFrames`, `MITMInvocationHash`, `ComputeMITMApprovalHash`, `RequireApproval` (`proxy.go:579`), `RequireApprovalForSession` (`proxy.go:586`), `ValidateApproval` (`proxy.go:592`), `NewMemoryCAStore`; `EvidenceHandoff{...}.CaptureTargetProofs(ctx, *Capture) ([]string,error)` is a method; types `Session`, `CA`, `CAStore`/`MemoryCAStore`, `ApprovalLookup`, `ApprovalConsumer` (`ConsumeApproval(ctx,id,approvalHash,actorKind,ref string,now time.Time) (*domain.Approval,error)`); `*Proxy` exported methods `CheckURL`/`CheckHost`/`CheckSNI`/`Start`/`Stop`/`HasSession`/`FilterCapture`. `RequireApproval`, `RequireApprovalForSession`, `ValidateApproval` are package-level functions, not methods on `*Proxy`.
- `internal/desktoptools`, `internal/mobiletools` (V4 manifests/actions), `internal/v4contract` (`Baseline`, `CurrentBaseline`, `CheckV3(ctx,*store.Store) error`, `Pins`, `ValidatePins`, codes `v3_contract_missing|rea_version_unverified|rea_node_unsupported`; `LatestAppliedMigration="00024_engagement_test_type.sql"`, `NextV4Migration="00025_v4_mobile_desktop.sql"`). The unfiltered `go list ./internal/...` also contains the V4-related packages `internal/platform`, `internal/evidence`, `internal/iaplab`, `internal/labfixtures`, `internal/mitm`, `internal/v4contract`, `internal/mobiletools`, `internal/desktoptools` (the exact gate grep only matched the subset shown in §1).
- V4 domain/store/API/campaign: `internal/domain/v4_platform.go` (`AppArtifact` with `ID, EngagementID, ArtifactID, Kind, TargetKind, Filename, SHA256, SizeBytes, PackageID, BundleID, Version, Trust, Status, MetadataJSON, CreatedAt, UpdatedAt`; `PlatformTarget` with `ID, EngagementID, TargetKind, Name, Platform, Endpoint, PackageID, ArtifactID, DeviceID, AuthorizationNote, AuthorizedBy, Status, MetadataJSON, CreatedAt, UpdatedAt`; `REAProvider`, `REAAnalysis`, `MobileDevice`, `MobileAppAuthorization`, `Capability`, `ToolProfile`, `MITMSession`, `IAPFixture/SKU/Order/Receipt/LedgerEntry`, `EvidenceAccessLog`); `internal/domain/v4_impact.go` (`ImpactGoalV4` nine goals, `ImpactProof`, `ImpactProofStatus draft|verified|rejected`, `ImpactDimension*`); `internal/store/v4_platform.go` CRUD (`CreateAppArtifact`, `CreateValidatedAppArtifact`, `GetAppArtifact`, `GetAppArtifactBySHA256`, `ListAppArtifacts`, `UpdateAppArtifactStatus`, `CreatePlatformTarget`, `GetPlatformTarget`, `ListPlatformTargets`, `DeletePlatformTarget`, capability/tool-profile/MITM/IAP/impact-proof store methods); `internal/campaign/impact_v4.go` (`AddPlatformGoals`, `RequireProof`, `ImpactGoalV4` conversion helpers); `internal/campaign/platform_lab.go` (`PlatformChainHandler{Store, Evidence *evidence.Store, EvidenceStore *evidence.Store, Notifier Notifier, Redactor *vault.Redactor, Runner PlatformStepRunner, Cleaner PlatformLabCleaner, Coverage *CoverageService, Now, NewID, EngagementID, ScopeRef, ApprovalID, ArtifactID, CapabilitySource}` with `Start/GetPlatformChain/Replay/Prepare/Promote/Stop`, `PlatformLabSpec`, `ValidPlatformLabKind`, `emitPlatformTrigger`); `internal/api/{evidence,platform_labs,platform_settings,rea_analyses}.go` routes; `internal/e2e/v4_e2e_test.go`, `internal/evidence/security_test.go`.
- **Artifact/evidence IDs:** production IDs are runtime-generated UUID/text strings; no fixed fixture ID is committed. Canonical identifier columns/fields: `app_artifacts.id` (`domain.AppArtifact.ID`), `AppArtifact.ArtifactID` → `artifacts.id`, `target_evidence.id` (`domain.TargetEvidence.ID`), `target_evidence.artifact_id` (bound app artifact ID in V4 `ScopeCaptureBinder` / evidence captures), `rea_analyses.id`, `rea_analyses.evidence_artifact_id`, `rea_analyses.evidence_ids_json`, `impact_proofs.id`, `impact_proofs.evidence_ids_json`, `artifacts.id`/`Path`/`SHA256`, and V4 `EvidenceHandoff`/`EvidenceBinding` structures. V5 `CryptoWalletFinding.EvidenceID`/`EvidenceCapture` must link to V4 target evidence/capture IDs once reconciled (do not invent IDs).

### 6.2 `rea_provider_unavailable` semantics

- `platform.CodeREAProviderUnavailable = "rea_provider_unavailable"` is the canonical REA capability/error code.
- `platform.CapabilityErrorCode(platform.CapREAProvider)` returns `rea_provider_unavailable`; `platform.CapabilityUnavailableError` returns `provider_license_unverified` for `license_gated` capability status and `capability_skip` for `unverified|skipped`; missing/unregistered capability returns the per-capability code (`rea_provider_unavailable` for `rea_provider`); probe failure returns `capability_probe_failed`.
- `reaadapter` returns `platform.NewError(platform.CodeREAProviderUnavailable, ...)` when executor is unavailable, CLI/MCP command fails, MCP tool reports `isError:true`, or doctor report lacks provider; `ValidatePins` errors are `rea_version_unverified` / `rea_node_unsupported` / `rea_integrity_mismatch`.
- `engine.AgentRoleAllowedForNode` (`internal/engine/specialist_roles.go`) returns structured `RolePolicyError{Code: RolePolicyCodeREAProviderUnavailable = "rea_provider_unavailable"}` for `agents.RoleREAAnalyst` when no configured REA provider/artifact context; `WorkerRoleContext{HasLabContext, HasREAProvider}`, `WorkerRoleContextProvider`. `internal/engine/rea_job.go`/`rea_tools.go` also fail with `rea_provider_unavailable` when provider/adapter missing/not verified. V5 must treat this as unavailable capability/skip (record `capability_unavailable`/skip reason), never synthesize REA evidence; V4 `reaadapter.ImportEvidence`/raw proof side-channel is the artifact/REA source contract.

### 6.3 V4 evidence/platform binders (confirmed)

- `evidence.CaptureBinder` / `evidence.ScopeCaptureBinder` (above) is the production binder; production wiring injects `evidence.NewScopeCaptureBinder(st)` into `evidence.Store.Binder` at `cmd/pwnixd/main.go:181` and `cmd/pwnixw/rea_wiring.go:135` (test helper `internal/api/v4_test_helpers_test.go:216`), and integrations accept/use the `evidence.CaptureBinder` interface (`internal/iaplab/replay.go:37,445`; `internal/mitm.EvidenceHandoff` captures through `evidence.Store.Capture` without a binder field). Direct `ScopeCaptureBinder` constructors appear at `internal/engine/rea_job.go:864`, `internal/engine/rea_tools.go:364`, `internal/toolexec/executor.go:798`, `internal/toolexec/iap.go:454`, `internal/campaign/platform_lab.go:1398`, `internal/iaplab/fixture.go:607,1136`; `internal/api/evidence.go` has no binder reference (only `OpenRaw`/`TransitionCustody`).
- `PlatformChainHandler` owns V4 platform lab chain start/replay/live promotion on top of V3 campaign lab store + trigger notifier; it uses `evidence.Store` for target evidence capture and `CoverageService` for proof-gated goals; `CampaignLab` specs carry `PlatformLabSpec` JSON, `PlatformChain` runtime state, `ImpactProof` rows via `recordVerifiedImpactProof`. It never creates a second campaign/coverage/trigger store.
- `platform.RequireCapability(ctx, source, name)` is the fail-closed capability gate; `store.Capability(ctx, name) (platform.Capability, bool, error)` implements `platform.CapabilitySource` (`internal/store/v4_platform.go:997`).

## 7. M11 docs requiring reconciliation (identified sections)

Plan `docs/superpowers/plans/2026-12-18-pwnix-m11-anonymized-egress.md` and addendum `docs/superpowers/specs/2026-12-18-pwnix-anonymized-egress-addendum.md` contained duplicate asset-transfer contracts now owned by V5. Sections/lines at base `622b614`:

- Plan Global Constraints "Asset handling" (line 25); policy table (line 92); U1 planned dependency approval kinds (line 113); M11-new artifacts/partner wiring (lines 125, 65, 67); File Structure table; Task 1 domain/policy/store/migration SQL (`partner_operations` kind enum `asset_handling`, `partner_asset_transfers` table + index + drop, policy constants `ApprovalClassAssetHandling`, `ToolAssetHandle`, store transfer methods); Task 8 interfaces/implementation/tests (`AssetService`, `AssetRequest`, `AssetResult`, `AssetApprovalPayload`/`AssetApprovalHash`, `ChainRPC`/`AssetSigner`, `TorChainRPC`/`PinnedCLISigner` described as M11 asset engine, `partner_asset_handle`, `asset_handling` approval/tool/kind, `partner_asset_transfers` skip row); Task 13 wiring `Services.Assets`, `Deps.ChainRPC`/`AssetSigner`, `HandleAsset` adapter method/tool; Context/safety/risks/exit criteria.
- Addendum §2.5 asset handling (line 84); §2.6 wallet/private-key asset handling (lines 95–100); §3.5 data model (`partner_asset_transfers` line 239, partner_operations kind/approval kinds/classes line 260); §3.7 asset contract interface block + approval flow (lines 262–287); §5 safety (line 380); §8 exit criteria references; residue mentions of `TorChainRPC`/`PinnedCLISigner`/`AssetService` etc.

Reconciliation executed in this Task 1 (docs-only):
- Replaced all M11 references to `partner_asset_transfers`, `AssetTransfer` (M11 standalone type), `AssetService`, `AssetTransferStatus`, M11 transfer aliases, `partner_asset_handle`/`HandleAsset`, `AssetApprovalPayload`/`AssetApprovalHash`/`AssetRequest`/`AssetResult`, `asset_handling` approval/class/operation kind with V5-owned contracts: `crypto_asset_transfers`, `domain.CryptoAssetTransfer`, `domain.AssetTransferStatus`, `impactproof.TransferService`, `impact_confirmation` + `tool_invocation` approvals (live mainnet two-key; lab/testnet `tool_invocation`), and V5 `RPCFactory`/`Signer` Tor-only adapters (keeping the M11 `PinnedCLISigner`/`SandboxRunner` pinned offline signer behavior as the V5 signer adapter). M11 plan/addendum now contain zero standalone old asset table/type/service/approval-class tokens; V5 test name `TestM11ReuseNoDuplicateAssetTransferTableOrRegistry` is retained as the V5 Task 14 contract test identifier.
- Recorded explicitly that M11 consumes V5 evidence (`evidence.Service`/`evidence.Registry`; `partner_flags` keeps partner format/source/fingerprint/`evidence_capture_id` metadata, no duplicate raw store/registry), V5 transfer/custody (`crypto_asset_transfers`/`impactproof.TransferService`), and V5 report/evidence reader + U4 report contracts; M11 keeps partner capture/operations/source/severity/whitebox/report/egress scope and adds no duplicate asset table/engine/tool.
- Recorded exact replacements in M11 plan/addendum and updated M11 `PartnerServices`/`partnertools` service inventory to drop the duplicate asset transfer handle tool/service; V5 `cryptotools` owns the crypto transfer tools.

## 8. M9 `impact_confirmation` ownership reconciliation

- Verified `main@622b614`: no `ApprovalKindImpactConfirmation` constant and no `impact_confirmation` string in `internal/domain`, `internal/policy`, or `internal/approval`. M9 has not landed (roadmap order: V5 before M9).
- Therefore, per V5 spec §10.1, **V5 owns** adding `domain.ApprovalKindImpactConfirmation domain.ApprovalKind = "impact_confirmation"` (V5 Task 8, only if still absent at Task 8) and its `Valid()` support; V5 uses it only for live mainnet together with `tool_invocation`.
- M9 plan/addendum were reconciled to say M9 reuses the V5-owned `domain.ApprovalKindImpactConfirmation`/`impact_confirmation` constant and kind, does not re-add it, and preserves its own destructive-impact allowlist/preconditions/restore semantics. No duplicate approval kind/table.

## 9. Roadmap status/count reconciliation

- Roadmap §7b V4 remains **COMPLETE / ACCEPTED 16/16 / CLOSED** (reviewer APPROVED session `ses_d6bd58d84ffePdASeYE2CDEoHl`, 2026-12-20); latest migration `00025_v4_mobile_desktop.sql`, next free `00026`.
- Base counts at `main@622b614` (unchanged): **299 total / 123 done (87 + V3 8 + D1b 12 + V4 16) / 176 remaining**.
- V5 §7c updated from NOT STARTED to: Task 1 baseline gate **ACCEPTED and merged on `main`** (`16bb269` + `e2f7476`; docs-only; reviewer APPROVED session `ses_d6baecce3ffe8Kp9W0EA44nCdt`, 2026-12-20); Task 1 checkboxes marked `[x]`; no production V5 code/migration added. Final counts after Task 1 merge: **299 total / 124 done / 175 remaining** (V5 1/14). Other milestone sections were not altered.
- V5 plan status note added and stale `00023`/`00024+` note corrected to `00025`/`00026`; V5 spec addendum gets the Post-V4 baseline reconciliation note (§6.1 above). V5 Task 1 boxes are checked `[x]` after reviewer APPROVED.

## 10. Verification, artifacts and truthful limitations

- `git diff --check` run after edits (see final commit step): no whitespace errors.
- `git status --short` before commit: only intended docs/report files; `.superpowers/` and `.commandcode/` never staged (not present/ignored).
- No production code, Go tests, web tests, Docker compose build, race tests, chain binaries or live chain/provider/device/browser operations were run or claimed in this docs-only task. The `go list` gate command ran solely in Docker `gotool` (`docker compose --profile dev run --rm gotool ...`, recorded in §1); no test pass is claimed from it. `gotool-race` is absent in `compose.yaml` (`RACE_SKIP: gotool-race service absent` remains the project-wide truthful note from V4 acceptance).
- **V3 gaps remain:** V3 Tasks 9–13 (campaign API routes, campaign web UI, Playwright spec, campaign review/convergence transition job `campaign_review`, docs/acceptance) are absent on `main@622b614`; V5 cannot consume campaign HTTP routes and must add its own spec routes additively (Task 12), using existing `CoverageService`/`NotifyService` backend contracts verified above. This is recorded as a truthful limitation, not invented.
- **V4 evidence limitations remain:** V4 `evidence.Store` fixed 90-day retention/no expiry reaper, purge lacks approval parameter/API route, exact operator-secret detection needs `OperatorSecrets`/`Base` configured, and live REA/mobile/desktop/MITM/IAP/XenForo gated checks were partially skipped in V4 acceptance (see `docs/superpowers/reports/2026-12-19-pwnix-v4-acceptance.md`). V5 Task 3 must add its required retention/exemption/custody semantics additively and truthfully document any remaining limits.
- V4 `TestV4M10M11Reconciliation` on `main@622b614` asserts V4 canonical tables and table-family uniqueness; V5 must not break it. Baseline ledger records this as a binding delta for Task 2.
