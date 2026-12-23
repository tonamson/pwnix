# Pwnix V4 — Mobile, Desktop, Game IAP and Dedicated REA Agent Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status: COMPLETE / ACCEPTED 16/16 — V4 CLOSED.** Tasks 1–15 merged & reviewer-APPROVED as recorded previously (T1 `1a144d0`; T2 `aa3a5c5`+`641bf7c`; T3 `94b8dcb`+`cbd4366`+`e21f5c6`; T4 `8e4b83d`+`5e738a5`; T5 `088a0bb`+`e0efcaa`+`8a3c620`; T6 `a8c2f7d`+`5292e18`+`e9fbed6`; T7 `fae0194`+`195ef46`+`b731bbc`; T8 `dd5b267`+`834d18f`; T9 `e7cb95a`+`9e2afc1`+`e70e077`; T10 `bcf2c46`+`defa9d0`+`bbcfa0e`+`84540e0`+`026acd8`; T11 `99e9cfd`+`430c47f`+`41201e7`+`2c61774`+`cd5e23e`; T12 `8855ae4`+`7424dee`+`632e88d`). Task 13 platform lab chain merged `d179c61` + fix `c5e92be` (reviewer APPROVED: capability probe fail-closed, live promotion approval binding/consume/scope, cleanup attestation gating/retry, engagement binding, production binder platform_evidence_capture/iap_fixture). Task 14 V4 operator APIs merged `6257b92` + fix `d91a1b2` (reviewer APPROVED: scoped tokens default-deny route permissions + authenticated verify actor, REA probe fail-closed, lazy tool profile verify all 8, REA command allowlist, IAP reset approval consume, MITM auth/rollback). Task 15 platform UI merged `945866a` + fixes `04f2df7`/`325840e` (reviewer APPROVED: status labels/tones all enums, REA analysis panel wiring, evidence reveal focus/aria-live, REA command allowlist alignment; web 289 tests/289 pass, build 53 static pages, v4 Playwright 2 passed). **Task 16 (security/e2e/live-gated tests, platform-lab/evidence-capture guides, acceptance report, roadmap reconciliation) merged to `main` as `31f355c` (initial, equivalent to branch `775eb3e`) + `56f41ea` (docs fixes, equivalent to branch `bc66b91`); reviewer APPROVED (session `ses_d6bd58d84ffePdASeYE2CDEoHl`).** Latest migration: `00025_v4_mobile_desktop.sql` (next free `00026`). Final counts after Task 16 merge on `main`: **299 total / 123 done (87 + V3 8 + D1b 12 + V4 16) / 176 remaining**, V4 **16/16**; base before Task 16 merge (`main@0f3592d`) was 299 total / 122 done / 177 remaining (V4 15/16). Host Go/Node gates; live gates IAP + XenForo env-verified live pass and Android/desktop/MITM/Android SDK/REA image truthfully skipped; `RACE_SKIP: gotool-race service absent`; details in `docs/superpowers/reports/2026-12-19-pwnix-v4-acceptance.md`.

**Goal:** Deliver phase C: pinned REA static analysis with a dedicated `rea_analyst` role, lazy mobile/Android/desktop/MITM/UI tool tiers, a game/IAP lab fixture, server/API-first impact proof, authorized target evidence capture with scoped raw-evidence exemption, and V3 coverage/lab/trigger/Telegram integration.

**Architecture:** Extend the post-V3 campaign stack. New `internal/platform` capability/error contract, `internal/reaadapter` (REA 7.1.0/Node 24.22.1 in an isolated image), `internal/platformapp` (artifacts/targets/profiles), `internal/evidence` (SecretClass, encrypted blobs, scoped exemption, custody), `internal/mobiletools`, `internal/desktoptools`, `internal/mitm`, `internal/iaplab`, plus `docker/` images and tool manifests. V3 `campaign_*`, coverage, `lab_replay`, triggers and skills remain the only campaign/replay/notifier/skill systems. Migration `000NN_v4_mobile_desktop.sql` is renumbered at execution.

**Tech Stack:** Go 1.26 stdlib + chi/testify/modernc SQLite/goose; existing V3 campaign/engine/agents/approval/scope/vault/sandbox; Node 24.22.1 + `rea-agents@7.1.0`; Frida 17.31.1; Android platform-tools/JADX/Ghidra/Rizin/objdump/tshark/mitmproxy/Playwright; Docker Compose profiles; Next.js web app + Playwright; EN/VI.

**Spec:** `docs/superpowers/specs/2026-12-19-pwnix-mobile-desktop-game-iap-addendum.md`

## Global Constraints

- **GLOBAL MANDATORY — Tor-only Internet target egress (operator decision 2026-12-24):** every request to any Internet target or victim (HTTP/HTTPS/TCP/UDP/DNS, browser/scanners/recon/web/cloud/OSINT/partner/remote APIs, repo clone/fetch, OAST/notifications to Internet targets, PoC/replay, all engagements/roles/tools/jobs/APIs — NOT opt-in and NOT limited to anonymous/partner engagements) MUST use the Tor proxy chain (Tor SOCKS5 + DNS-over-Tor via the single shared `rtguard`/Tor egress guard). Direct dial/resolver, IPv6, system DNS, host networking, or any route bypassing Tor are forbidden. If Tor is unavailable/unbootstrapped/unhealthy/control or proxy fails/circuit fails, fail closed immediately with structured `tor_unavailable` (bounded Tor-only retries exhausted = terminal); NEVER retry/fallback over the real IP or direct connection. Real IP never enters logs/events/artifacts/approvals/reports/prompts/DB (Tor exit fingerprint hash only). Only explicitly private/internal local lab segments in operator policy are exempt; public/Internet resolution forces Tor. Tests/probes must prove the direct dialer/resolver is never called and Tor loss fails closed; if Tor egress is not wired yet for any path, Internet-target requests must fail closed `tor_unavailable` until wired. Full policy: `docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`.

- **100% Docker:** every Go, Node, npm, test, build and red-team command runs through `docker compose run --rm gotool ...`, `gotool-dind`, `web`, `web-e2e`, or the named lab profile. No host Go/Node/npm/compilers/REA/adb/frida/mitmproxy. Host shell only invokes Docker/Compose.
- **Worktrees/review/fix:** implement each task in an isolated worktree from the current `main`; independent reviewer reviews the diff; fix until APPROVED; then merge. Never stage `.superpowers`; commit only task files.
- **Migration renumber:** V3's migration applies before V4. Task 1 lists applied migrations; `000NN_v4_mobile_desktop.sql` is renamed to the next free integer at execution and the plan/spec references are updated before merge. No migration is reordered.
- **No secrets:** operator/provider/Telegram/bridge/vault secrets never enter prompts, args, events, logs, non-evidence artifacts, coverage/trigger JSON, Telegram, UI DOM/localStorage or report text. **Authorized target evidence is exempt from blanket redaction** per Section 7 of the spec: raw keys/seeds/keystores/flags/dumps/tokens/messages/balances are captured encrypted with provenance/custody/audit and are readable by authenticated evidence UI/verifier/report. Telegram stays summary-only. Never capture unrelated third-party/out-of-scope values.
- **No fake evidence:** screenshots/client claims are not proof; every impact goal needs server-side persisted evidence and a verifier pass. Missing capability is an explicit `capability_skip`, never a fabricated success.
- **Legacy compatibility:** additive APIs/tables/roles only. No duplicate V3 campaign/coverage/lab/notifier/skill systems. No duplicate M10 `platform_targets`/`mobile_devices`/`mobile_app_authorizations`/mobile manifests/images or M11 Tor/flag store. M10/M11 Task 1 reconciliation gates consume V4.
- **Execution-time Task 1 gate:** confirm V3 landed, actual symbol names, migration count, role enum, skill loader, campaign/lab/notify APIs, route conventions and current UI settings tabs. If V3 renamed a symbol, Task 1 records the actual name and updates this plan's references; behavior contracts do not change.
- **`-race` truth:** run `go test -race` only if a race-capable `gotool-race` service exists at execution. If it does not, record `RACE_SKIP: gotool-race service absent` in the task evidence and do not claim race coverage. Never run race on a host.
- **Live gates:** `PWNIX_V4_LIVE`, `PWNIX_V4_ANDROID_LIVE`, `PWNIX_V4_MITM_LIVE`, `PWNIX_V4_DESKTOP_LIVE`, `PWNIX_V4_IAP_LIVE` are opt-in. A live check that cannot run records the exact host/kernel/device/license reason and exits with a documented skip, not a pass.
- **Scope/approval:** every dynamic/live action is bound to an engagement, approved target, U1 approval, scope rule and caps. Evidence capture/purge is audited. V4 never signs/sweeps/transfers crypto (V5).
- **Formatting:** `gofmt -l .` empty, `go vet ./...` clean, `git diff --check` clean, web `npm test && npm run build`, compose config valid.

## File Structure

| Path | Responsibility |
|---|---|
| `docs/superpowers/specs/2026-12-19-pwnix-mobile-desktop-game-iap-addendum.md` | Approved V4 spec (this plan's source of truth) |
| `docs/superpowers/reports/2026-12-19-pwnix-v4-baseline-contract.md` | Task 1 baseline/reconciliation evidence |
| `internal/v4contract/{contract.go,contract_test.go}` | Post-V3 baseline/pin/contract gate |
| `internal/store/migrations/000NN_v4_mobile_desktop.sql` | V4 tables (renumber at execution) |
| `internal/domain/v4_platform.go`, `v4_evidence.go`, `v4_impact.go` | Platform, evidence, impact domain types/validators |
| `internal/store/v4_platform.go`, `v4_evidence.go` | Store CRUD/state transitions |
| `internal/platform/{errors.go,capabilities.go}` | Canonical error codes and capability contract |
| `internal/reaadapter/{pins.go,adapter.go,cli.go,mcp.go,doctor.go,evidence.go,adapter_test.go}` | Pinned REA adapter, provider probes, bounded evidence import |
| `docker/rea-tools.Dockerfile` | `pwnix-tools-rea:local` Node 24.22.1 + REA 7.1.0 |
| `internal/platformapp/{artifacts.go,targets.go,profiles.go,*_test.go}` | App artifact/target/lab profile services |
| `internal/evidence/{store.go,exempt.go,custody.go,appendix.go,*_test.go}` | Encrypted target evidence, scoped exemption, custody, report appendix |
| `internal/agents/agents.go`, `planner.go`, `worker.go`, `skills/rea_analyst.md` | Role registration, skill, routing, policy |
| `internal/engine/{rea_job.go,platform_jobs.go,jobs.go,worker.go}` | `rea_analysis`, `platform_capture`, `mitm_session`, platform lab dispatch |
| `internal/mobiletools/{actions.go,frida.go,ui.go,*_test.go}` | ADB/Frida/UI fixed-action adapters and parsers |
| `internal/sandbox/{mobiletools.go,reatools.go,desktoptools.go}` | Lazy image registration, no preload |
| `internal/desktoptools/{asar.go,cdp.go,native.go,*_test.go}` | Electron/CEF/native adapters |
| `internal/mitm/{proxy.go,capture.go,har.go,ws.go,*_test.go}` | MITM session, bounded HTTP/WS/gRPC capture, scope filter |
| `internal/iaplab/{fixture.go,ledger.go,replay.go,*_test.go}` | Mock game/IAP fixture, receipts, ledger, server replay |
| `internal/labfixtures/xenforo.go` | XenForo-style web/APK fixture harness |
| `internal/toolcatalog/manifests/{apk_static,ipa_static,adb_action,frida_action,objection_action,android_ui_action,mitm_capture,electron_asar_inspect,electron_cdp_probe,desktop_native_analyze,iap_server_replay}.json` | Lazy tool manifests |
| `docker/{android-tools,mobile-lab,desktop-tools,lab-iap,lab-xenforo,lab-xenforo-apk}.Dockerfile` + `docker/lab-*/*` | Pinned images/fixtures |
| `internal/api/{app_artifacts.go,platform_settings.go,rea_analyses.go,platform_labs.go,evidence.go,iap.go}` | V4 operator APIs |
| `internal/campaign/{impact_v4.go,platform_lab.go}` | V3 coverage/goal/lab extensions |
| `web/components/{PlatformSettingsClient,AppArtifactPanel,PlatformLabPanel,EvidenceViewer,IAPLedgerPanel}.tsx` | UI panels |
| `web/app/[locale]/settings/platforms/page.tsx`, `web/messages/{en,vi}.json` | Settings tab + EN/VI |
| `docs/guides/platform-lab.md`, `docs/guides/evidence-capture.md` | Operator docs |

---

### Task 1 — V4 baseline/contract gate and reconciliation matrix

**Files:**
- Create: `internal/v4contract/contract.go`, `internal/v4contract/contract_test.go`, `docs/superpowers/reports/2026-12-19-pwnix-v4-baseline-contract.md`
- Read-only checks: `internal/store/migrations`, `internal/agents`, `internal/campaign`, `internal/engine`, `internal/api/server.go`, `web/app/[locale]/settings/layout.tsx`

**Interfaces:**
```go
package v4contract

type Baseline struct {
    LatestMigration string   // actual applied max, e.g. "00021_cve_auto_verify.sql" (00021–00023 reserved; V4 number assigned at execution)
    V4Migration     string   // "000NN_v4_mobile_desktop.sql" before renumber
    Tables          []string // campaign_states, campaign_briefs, campaign_plans, campaign_coverage_items, campaign_labs, campaign_triggers
    Roles           []string // recon, analyst, exploit, verifier, lab_replay, rea_analyst
    Skills          []string // core, shared doctrines, rea_analyst
    Routes          []string // V3 campaign/lab/trigger routes used by V4
}
func CheckV3(ctx context.Context, st *store.Store) error // exact missing symbol/table in error
func ValidatePins(pins Pins) error                        // REA 7.1.0, Node 24.22.1, no "latest"
type Pins struct { REAVersion, NodeVersion, ImageRef string }
```

**Steps:**
- [x] 1. Write failing test `TestV4BaselineContract`: open a temp SQLite store via the existing test helper; assert `CheckV3` returns nil; assert `agents.ValidWorkerRole("rea_analyst")` is true; assert `ValidatePins(Pins{REAVersion:"7.1.0", NodeVersion:"24.22.1", ImageRef:"pwnix-tools-rea:local"})` nil and `Pins{REAVersion:"latest"}` returns `rea_version_unverified`; assert V3 tables exist.

```go
func TestV4BaselineContract(t *testing.T) {
    st := newTestStore(t)
    require.NoError(t, v4contract.CheckV3(context.Background(), st))
    require.True(t, agents.ValidWorkerRole("rea_analyst"))
    require.NoError(t, v4contract.ValidatePins(v4contract.Pins{REAVersion: "7.1.0", NodeVersion: "24.22.1", ImageRef: "pwnix-tools-rea:local"}))
    require.Equal(t, "rea_version_unverified", platform.Code(v4contract.ValidatePins(v4contract.Pins{REAVersion: "latest"})))
}
```
- [x] 2. Run: `docker compose run --rm gotool go test ./internal/v4contract -run TestV4BaselineContract -count=1` — expected FAIL (package/test missing).
- [x] 3. Implement `Baseline`, table queries through `sqlite_master`, role/skill checks via V3 accessors, pin validation, and the report with the reconciliation matrix (V3 symbols, M10/M11 consumption points, migration renumber, route/UI tab inventory). If V3 has not landed, fail with `v3_contract_missing: <symbol>` and stop; do not scaffold around it.
- [x] 4. Verify: `docker compose run --rm gotool go test ./internal/v4contract ./internal/agents ./internal/campaign ./internal/store -count=1`; `git diff --check`.
- [x] 5. Commit: `git add internal/v4contract docs/superpowers/reports/2026-12-19-pwnix-v4-baseline-contract.md && git commit -m "feat(v4): add baseline contract gate and reconciliation matrix"`

---

### Task 2 — V4 migration, domain, store and canonical error codes

**Files:**
- Create: `internal/store/migrations/000NN_v4_mobile_desktop.sql`, `internal/domain/v4_platform.go`, `internal/domain/v4_evidence.go`, `internal/store/v4_platform.go`, `internal/store/v4_evidence.go`, `internal/platform/errors.go`, `internal/platform/capabilities.go`
- Tests: `internal/domain/v4_platform_test.go`, `internal/store/v4_platform_test.go`, `internal/store/v4_evidence_test.go`

**Interfaces:**
```go
type SecretClass string
const (
    SecretClassOperator       SecretClass = "operator"
    SecretClassTargetEvidence SecretClass = "target_evidence"
    SecretClassLabSeed        SecretClass = "lab_seed"
)
type EvidenceKind string // private_key|seed_phrase|keystore|flag|db_dump|source_dump|env_dump|session_token|auth_token|private_message|user_data|crypto_balance|tx_proof|receipt|ledger_state|other
type CustodyStatus string // captured|verified|report_included|retained|purged
type AppTargetKind string // mobile_android|mobile_ios|desktop_electron|desktop_native|game_iap
type CapabilityStatus string // available|unavailable|license_gated|unverified|skipped
type TargetEvidence struct {
    ID, EngagementID, RunID, NodeID, FindingID, ArtifactID string
    SecretClass SecretClass; Kind EvidenceKind; Encoding string
    PlaintextSHA256, CiphertextSHA256, StorageRef, KeyVersion string
    SizeBytes int64; CaptureSource string; Custody CustodyStatus
    AccessPolicy string; Exempt bool; RetentionUntil time.Time
    CreatedAt, UpdatedAt time.Time
}
func (e TargetEvidence) Validate() error // operator class rejected; target_evidence requires binding+hash; lab_seed default masked
func (s *Store) CreateTargetEvidence(ctx context.Context, e TargetEvidence) error
func (s *Store) GetTargetEvidence(ctx context.Context, id string) (*TargetEvidence, error)
func (s *Store) ListTargetEvidence(ctx context.Context, engagementID string) ([]TargetEvidence, error)
func (s *Store) UpdateEvidenceCustody(ctx context.Context, id string, status CustodyStatus) error
```
Also: `REAProvider`, `REAAnalysis`, `AppArtifact`, `PlatformTarget`, `MobileDevice`, `MobileAppAuthorization`, `Capability`, `ToolProfile`, `MITMSession`, `IAPFixture/SKU/Order/Receipt/LedgerEntry`, `ImpactProof` with `Validate()`/state transitions.

**Steps:**
- [x] 1. Write failing tests: `TestV4MigrationUpDown` (goose up/down/up; all tables and FKs); `TestTargetEvidenceRejectsOperatorClass` (expects `operator_secret_detected`); `TestTargetEvidenceRoundTrip` (raw never in DB plaintext; `secret_class=target_evidence`, custody transitions); `TestV4StateTransitions` (`queued→running→completed`, invalid transition rejected); `TestV4ErrorCodesUnique`.

```go
func TestTargetEvidenceRejectsOperatorClass(t *testing.T) {
    _, err := st.Capture(ctx, evidence.Capture{EngagementID: "eng-1", ScopeRef: "brief-1", Class: domain.SecretClassOperator, Kind: domain.EvidenceKindSessionToken, Raw: []byte("operator-sentinel")})
    require.Equal(t, "operator_secret_detected", platform.Code(err))
}
func TestTargetEvidenceRoundTrip(t *testing.T) {
    ev, err := st.CreateTargetEvidence(ctx, domain.TargetEvidence{EngagementID: "eng-1", SecretClass: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindPrivateKey, PlaintextSHA256: "sha256:aa", CiphertextSHA256: "sha256:bb"})
    require.NoError(t, err)
    require.Equal(t, domain.CustodyCaptured, ev.Custody)
    require.Error(t, st.UpdateEvidenceCustody(ctx, ev.ID, domain.CustodyPurged))
}
```
- [x] 2. Run: `docker compose run --rm gotool go test ./internal/domain ./internal/store -run 'TestV4|TestTargetEvidence' -count=1` — expected FAIL.
- [x] 3. Implement the migration exactly as spec §12 (all tables/columns/checks/indexes), domain validators, store CRUD/state transitions, and the full canonical error-code set from spec §16.
- [x] 4. Verify: `docker compose run --rm gotool go test ./internal/domain ./internal/store -count=1`; full `go test ./internal/... -count=1`; `go vet ./...`; `gofmt -l .` empty.
- [x] 5. Commit: `git add internal/store/migrations internal/domain internal/store internal/platform && git commit -m "feat(v4): add mobile desktop evidence schema and store"`

---

### Task 3 — Pinned REA adapter, provider probes and lazy image

**Files:**
- Create: `internal/reaadapter/{pins.go,adapter.go,cli.go,mcp.go,doctor.go,evidence.go,adapter_test.go,pins_test.go}`, `docker/rea-tools.Dockerfile`, `internal/sandbox/reatools.go`, `internal/sandbox/reatools_test.go`
- Modify: `internal/toolcatalog/data.go` only if a shared image constant is needed (reconcile at Task 1)

**Interfaces:**
```go
type Pins struct { Version, NPMIntegrity, NodeVersion, ImageRef, ImageDigest string }
var REAPins = Pins{Version:"7.1.0", NPMIntegrity:"sha512-hUVnKHWF5V2E6S8qFzNsCb80Zy4agVynuv1+4ZzHV0Wt8vVZx2M3OESjrOKORLi5fPYysCnWhAoz4mh+obBkFg==", NodeVersion:"24.22.1", ImageRef:"pwnix-tools-rea:local"} // ImageDigest recorded by the verified build; ValidatePins rejects empty
func ValidatePins(Pins) error
type Adapter interface {
    Doctor(ctx context.Context) (DoctorReport, error)
    Analyze(ctx context.Context, req Request) (Result, error)
    Capabilities(ctx context.Context) ([]platform.Capability, error)
}
type Executor interface { Run(ctx context.Context, argv []string, stdin []byte) (stdout, stderr []byte, err error) }
func NewCLI(exec Executor) Adapter
func NewMCP(exec Executor) Adapter // in-container stdio only; no host MCP config/env
type Request struct { AnalysisID, ArtifactPath, TargetKind, Command string; Args []string; MaxBytes int64; Timeout time.Duration }
type Result struct { Version string; EvidenceJSON []byte; Facts []Fact; Limitations []string; Redactions int; EvidenceIDs []string }
type DoctorReport struct { Version, NodeVersion string; SupportedRuntime bool; Providers []ProviderStatus }
```
Errors: `rea_provider_unavailable`, `rea_version_unverified`, `rea_node_unsupported`, `rea_integrity_mismatch`, `rea_evidence_too_large`, `capability_probe_failed`.

**Steps:**
- [x] 1. Write failing tests: `TestREAPins` (exact 7.1.0/24.22.1, integrity sha512 regex, `latest` rejected); `TestREAVersionMismatch` (fake doctor returns 7.0.0 => `rea_version_unverified`); `TestREANodeUnsupported` (`supported_runtime.satisfied=false` => `rea_node_unsupported`); `TestREANoHostMCPServer` (adapter argv contains no host MCP/URL/secret; MCP adapter uses in-container stdio only); `TestREAEvidenceBounded` (8 MiB/5k facts/depth 64 => truncation or `rea_evidence_too_large`); `TestREAImageLazy` (`EnsureImages` does not build `pwnix-tools-rea:local`); `TestREAMCPStdioIsolated` (MCP request/response stays in container; no host config/env).

```go
func TestREAVersionMismatch(t *testing.T) {
    a := NewCLI(fakeExec{version: "7.0.0", node: "24.22.1", supported: true})
    _, err := a.Doctor(ctx)
    require.Equal(t, "rea_version_unverified", platform.Code(err))
}
func TestREANoHostMCPServer(t *testing.T) {
    req := Request{Command: "inspect-artifact", ArtifactPath: "/work/input/app.apk"}
    argv, err := a.Argv(req)
    require.NoError(t, err)
    require.NotContains(t, strings.Join(argv, " "), "host.docker.internal")
    require.NotContains(t, strings.Join(argv, " "), "TELEGRAM")
}
```
- [x] 2. Run: `docker compose run --rm gotool go test ./internal/reaadapter ./internal/sandbox -run 'TestREA' -count=1` — expected FAIL.
- [x] 3. Implement pins from `npm view rea-agents@7.1.0 dist.integrity engines version` and the verified image digest; `docker/rea-tools.Dockerfile` (Node 24.22.1 slim digest, `npm install -g rea-agents@7.1.0 --ignore-scripts --omit=optional`, `rea --version --json` check, no host mounts); CLI adapter with fixed argv, read-only artifact mount, no network; MCP stdio adapter launched only inside the same container; doctor/provider matrix; bounded/nonce-wrapped evidence import; `RegisterToolImage` lazy spec with checksum. Commercial providers never bundled.
- [x] 4. Verify: `docker compose --profile dind up -d dind && docker compose --profile dind run --rm gotool-dind sh -c 'PWNIX_V4_LIVE=1 go test ./internal/sandbox -run TestREAImageLive -count=1'` (live gated; record exact skip if unavailable); `docker compose run --rm gotool go test ./internal/reaadapter ./internal/sandbox -count=1`; full gates.
- [x] 5. Commit: `git add internal/reaadapter internal/sandbox docker/rea-tools.Dockerfile && git commit -m "feat(v4): add pinned REA adapter and lazy provider image"`

---

### Task 4 — App artifacts, platform targets and lazy lab profiles

**Files:**
- Create: `internal/platformapp/{artifacts.go,targets.go,profiles.go,artifacts_test.go,targets_test.go,profiles_test.go}`
- Tests use existing `artifacts.Store` and `store.Store` helpers.

**Interfaces:**
```go
type ArtifactService struct { Store *store.Store; Artifacts *artifacts.Store; MaxBytes int64 }
func (s *ArtifactService) Ingest(ctx context.Context, engagementID, filename, targetKind string, data io.Reader, authorizationNote string) (domain.AppArtifact, error)
func (s *ArtifactService) Validate(ctx context.Context, id string) error
type TargetService struct { Store *store.Store }
func (s *TargetService) Create(ctx context.Context, t domain.PlatformTarget) (domain.PlatformTarget, error)
func (s *TargetService) List(ctx context.Context, engagementID string) ([]domain.PlatformTarget, error)
type ProfileRegistry struct{}
func (r *ProfileRegistry) Get(name string) (LabProfile, bool)
type LabProfile struct { Name, TargetKind, ImageRef, Network, Cleanup string; Requires []platform.CapabilityName; Approval string }
```
Profiles: `lab-android-emulator`, `lab-android-device`, `lab-ios-static`, `lab-electron`, `lab-windows-qemu`, `lab-linux-native`, `lab-game-iap`, `lab-xenforo`.

**Steps:**
- [x] 1. Write failing tests: `TestAppArtifactIngestAPK` (magic/zip, sha256 recorded, bytes via artifacts store, status validated); `TestAppArtifactRejectsWrongType` (`app_artifact_invalid`); `TestAppArtifactTooLarge` (`app_artifact_too_large`); `TestPlatformTargetRequiresAuthorization` (`device_not_authorized`); `TestLabProfilesAreLazy` (registry entries declare images/capabilities but no pull at init); `TestUnsupportedTargetKind`.

```go
func TestAppArtifactIngestAPK(t *testing.T) {
    a := ArtifactService{Store: st, Artifacts: art, MaxBytes: 32 << 20}
    got, err := a.Ingest(ctx, "eng-1", "fixture.apk", "mobile_android", bytes.NewReader(apkBytes), "owner authorized")
    require.NoError(t, err)
    require.Equal(t, "validated", got.Status)
    require.NotEmpty(t, got.SHA256)
}
func TestAppArtifactTooLarge(t *testing.T) {
    _, err := a.Ingest(ctx, "eng-1", "big.apk", "mobile_android", bytes.NewReader(make([]byte, 33<<20)), "owner authorized")
    require.Equal(t, "app_artifact_too_large", platform.Code(err))
}
```
- [x] 2. Run: `docker compose run --rm gotool go test ./internal/platformapp -count=1` — expected FAIL.
- [x] 3. Implement streamed hash+size cap (2 GiB), type detection by magic/extension, safe filename, artifact metadata; target validation against engagement/authorization; static profile registry with exact images/capabilities/approval classes. No execution of uploaded artifacts.
- [x] 4. Verify: `docker compose run --rm gotool go test ./internal/platformapp ./internal/store -count=1`; full gates.
- [x] 5. Commit: `git add internal/platformapp && git commit -m "feat(v4): add app artifact targets and lazy lab profiles"`

---

### Task 5 — Authorized target evidence capture, encryption, custody and scoped exemption

**Files:**
- Create: `internal/evidence/{store.go,exempt.go,custody.go,appendix.go,store_test.go,exempt_test.go,appendix_test.go}`
- Modify: `internal/secrets` only if a key-version accessor is missing (reconcile at Task 1)

**Interfaces:**
```go
type Store struct { Records *store.Store; Sealer *secrets.Sealer; Dir string; MaxItemBytes, MaxCampaignBytes int64; Now func() time.Time }
type Capture struct { EngagementID, RunID, NodeID, FindingID, ArtifactID, CaptureSource, ScopeRef, ApprovalID string; Class domain.SecretClass; Kind domain.EvidenceKind; Encoding string; Raw []byte }
func (s *Store) Capture(ctx context.Context, c Capture) (domain.TargetEvidence, error)
func (s *Store) OpenRaw(ctx context.Context, id, actor string) (io.ReadCloser, domain.TargetEvidence, error)
func (s *Store) Purge(ctx context.Context, id, actor string) error
type Exemptor interface {
    AddScoped(engagementID, evidenceID string, raw []byte) error
    Remove(evidenceID string)
    RedactExcept(engagementID, text string) string
    Has(engagementID, evidenceID string) bool
}
type AppendixSource struct { Reader *Store; Exempt Exemptor; Base *vault.Redactor }
func (a *AppendixSource) Build(ctx context.Context, engagementID string, ids []string) (string, error) // raw target proof + hashes/custody
```
Errors: `target_evidence_scope_denied`, `target_evidence_too_large`, `operator_secret_detected`, `target_evidence_missing`, `target_evidence_unauthorized`, `target_evidence_redaction_failed`, `target_evidence_purge_refused`, `evidence_proof_required`.

**Steps:**
- [x] 1. Write failing tests: `TestCaptureRawPrivateKeyRoundTrip` (PEM/seed/keystore/flag raw streamed by `OpenRaw`; plaintext absent from DB; ciphertext hash set); `TestOperatorSecretRejected` (exact operator sentinel => `operator_secret_detected`, no blob); `TestTargetShapedKeyAllowed` (AWS/JWT/PEM shapes inside authorized target are target evidence, not operator secrets); `TestExemptorScoped` (target proof survives report text; operator sentinel redacted; other engagement/evidence ID not exempt); `TestPurgeRemovesCiphertextKeepsAudit`; `TestAppendixIncludesRawProofAndCustody`; `TestCaptureRequiresBinding` (`target_evidence_scope_denied`); `TestProvider/LabSeedClassification`.

```go
func TestCaptureRawPrivateKeyRoundTrip(t *testing.T) {
    ev, err := st.Capture(ctx, Capture{EngagementID: "eng-1", ScopeRef: "brief-1", ApprovalID: "apr-1", Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindPrivateKey, Raw: pemBytes})
    require.NoError(t, err)
    rc, _, err := st.OpenRaw(ctx, ev.ID, "operator-1")
    require.NoError(t, err)
    raw, err := io.ReadAll(rc)
    require.NoError(t, err)
    require.Equal(t, pemBytes, raw)
    require.False(t, dbContains(t, st, pemBytes))
}
func TestExemptorScoped(t *testing.T) {
    report := ex.RedactExcept("eng-1", "operator-sentinel + -----BEGIN PRIVATE KEY-----target-----END PRIVATE KEY-----")
    require.NotContains(t, report, "operator-sentinel")
    require.Contains(t, report, "BEGIN PRIVATE KEY")
}
```
- [x] 2. Run: `docker compose run --rm gotool go test ./internal/evidence -count=1` — expected FAIL.
- [x] 3. Implement AES-256-GCM encrypted blobs (0700/0600), plaintext/ciphertext SHA-256, metadata-only DB, custody transitions, access audit, scoped exemption registry (no wildcard/global bypass), raw reader with actor audit, report appendix with raw values + hashes/custody, retention/purge. Base redactor runs first for operator sentinels; target evidence is added to the exemptor after capture only.
- [x] 4. Verify: `docker compose run --rm gotool go test ./internal/evidence ./internal/store -count=1`; full gates; inspect DB/log fixtures for plaintext absence.
- [x] 5. Commit: `git add internal/evidence && git commit -m "feat(v4): add encrypted target evidence and scoped exemption"`

---

### Task 6 — `rea_analyst` runtime wiring, skill extension and engine job

**Files:**
- Create: `internal/engine/rea_job.go`, `internal/engine/rea_job_test.go`
- Modify: `internal/agents/skills/rea_analyst.md` (additive V4 adapter/evidence doctrine only; V3 already created the skill), `internal/engine/jobs.go`, `worker.go` (role dispatch), `internal/toolcatalog/data.go` (allowed role only); assert V3 `RoleREAAnalyst`/`ValidWorkerRole` rather than redefining them

**Interfaces:**
```go
// V3 already defines RoleREAAnalyst = "rea_analyst" and ValidWorkerRole; V4 asserts them and never redefines the role.
type REAAnalysisPayload struct { EngagementID, AnalysisID, ProviderID, ArtifactID, TargetKind, RunID, NodeID string }
const JobKindREAAnalysis = "rea_analysis"
type REAAnalyzer interface { Analyze(ctx context.Context, req reaadapter.Request) (reaadapter.Result, error) }
func (e *Engine) handleREAAnalysis(ctx context.Context, payload REAAnalysisPayload) error
```
Allowed tools: `rea_analyze_artifact`, `rea_query_evidence`, `app_capability_status`; denied: exploit/shell/live/payment/evidence-capture tools. Capture belongs to `exploit`/`verifier` with approval.

**Steps:**
- [x] 1. Write failing tests: `TestREAAnalystRoleRegistered` (enum/model/skill list); `TestREAAnalystDeniedLiveTools`; `TestREAAnalysisJobCapturesEvidence` (fake adapter returns PEM/token; evidence ID exists; analysis status completed); `TestREAAnalysisProviderUnavailable` (no provider => `rea_provider_unavailable`, analysis failed/skipped, no fake facts); `TestREAAnalystNeverPromotesFinding`; `TestREASkillContainsBoundaries` (mobile/desktop/IAP/evidence/untrusted/no-live keywords).

```go
func TestREAAnalysisJobCapturesEvidence(t *testing.T) {
    eng := newEngineWithFakeREA(t, reaadapter.Result{EvidenceIDs: []string{"ev-1"}})
    err := eng.handleREAAnalysis(ctx, REAAnalysisPayload{EngagementID: "eng-1", AnalysisID: "an-1", ArtifactID: "art-1", TargetKind: "mobile_android"})
    require.NoError(t, err)
    an, err := st.GetREAAnalysis(ctx, "an-1")
    require.NoError(t, err)
    require.Equal(t, "completed", an.Status)
    require.Equal(t, []string{"ev-1"}, an.EvidenceIDs)
}
func TestREAAnalystDeniedLiveTools(t *testing.T) {
    require.False(t, eng.ToolAllowed(RoleREAAnalyst, "adb_action"))
    require.False(t, eng.ToolAllowed(RoleREAAnalyst, "frida_action"))
}
```
- [x] 2. Run: `docker compose run --rm gotool go test ./internal/agents ./internal/engine -run 'TestREA' -count=1` — expected FAIL.
- [x] 3. Reuse the V3 role/skill and loader; add only V4 adapter/evidence doctrine to `rea_analyst.md`, verify planner enum/model routing, and implement engine job dispatch, adapter call, bounded evidence import, target proof capture, coverage hypothesis rows (`untested` only), analysis status and error mapping. The role never calls exploit/verifier or writes verified status.
- [x] 4. Verify: `docker compose run --rm gotool go test ./internal/agents ./internal/engine ./internal/toolcatalog -run 'TestREA' -count=1`; full gates.
- [x] 5. Commit: `git add internal/agents/skills/rea_analyst.md internal/engine internal/toolcatalog && git commit -m "feat(v4): wire REA analyst adapter runtime and engine job"`

---

### Task 7 — Android dynamic tool manifests, images and fixed actions

**Files:**
- Create: `docker/android-tools.Dockerfile`, `docker/mobile-lab.Dockerfile`, `internal/mobiletools/{actions.go,frida.go,ui.go,objection.go,actions_test.go,frida_test.go,ui_test.go,objection_test.go}`, `internal/sandbox/mobiletools.go`, `internal/sandbox/mobiletools_test.go`, manifests `apk_static.json`, `ipa_static.json`, `adb_action.json`, `frida_action.json`, `objection_action.json`, `android_ui_action.json`
- Reuse: `internal/toolcatalog` registry/args, `internal/toolexec`, U1 approvals/scope; M10 will consume these exact names.

**Interfaces:**
```go
type Action string
const (
    ADBPackageInfo Action = "package_info"; ADBLogcatTail = "logcat_tail"; ADBInstall = "install_test_package"
    ADBUninstall = "uninstall_test_package"; ADBUIAutomatorDump = "uiautomator_dump"; ADBPullAppFile = "pull_app_file"; ADBScreenshot = "screenshot"
)
type FridaScript string
const ( FridaSSLPinning = "ssl-pinning-bypass"; FridaRootBypass = "root-detection-bypass"; FridaJavaEnum = "java-class-enum"; FridaObjCEnum = "objc-class-enum"; FridaIL2CPPEnum = "il2cpp-metadata-enum"; FridaAttestation = "attestation-probe" )
type UIFlow string
const ( UILoginSmoke = "login-smoke"; UIIAPPurchase = "iap-purchase-smoke"; UIWebViewXSS = "webview-stored-xss"; UIDeeplinkAdmin = "deeplink-admin" )
func ResolveAndroidAction(name Action, args map[string]any) ([]string, error) // fixed argv, no shell
func ScriptSource(id FridaScript) (string, bool) // embedded, license-audited
```
Manifest fields: `name`, `pack`, `class` (`passive|active|intrusive`), `image`, `input_schema`, `risk`, `network_mode`, `allowed_roles`, `required_capabilities`, `action_classes`, `sandbox_limits`, `license`, `version`, `checksum`.

**Steps:**
- [x] 1. Write failing tests: `TestADBActionFixedArgv` (no shell/`;`/arbitrary path; only allowlisted actions); `TestFridaScriptCatalog` (six IDs, source hash, license note, no arbitrary script); `TestObjectionCatalog` (fixed actions, GPL-3.0 note, no arbitrary command); `TestAndroidCapabilitySkip` (no device => `android_device_unavailable`/`capability_skip`); `TestAndroidManifestSchema` (`apk_static`/`adb_action`/`frida_action`/`objection_action`/`android_ui_action` parse and lazy images); `TestAndroidNoPrivilegedDefault` (compose profile has no privileged true).

```go
func TestADBActionFixedArgv(t *testing.T) {
    argv, err := ResolveAndroidAction(ADBPullAppFile, map[string]any{"package_id": "com.example.app", "path": "files/save.json", "serial": "SERIAL"})
    require.NoError(t, err)
    require.NotContains(t, strings.Join(argv, " "), "rm -rf")
    _, err = ResolveAndroidAction("shell", map[string]any{"cmd": "rm -rf /"})
    require.Equal(t, "frida_script_denied", platform.Code(err))
}
func TestAndroidCapabilitySkip(t *testing.T) {
    err := cap.Require(ctx, platform.CapAndroidDevice)
    require.Equal(t, "android_device_unavailable", platform.Code(err))
}
```
- [x] 2. Run: `docker compose run --rm gotool go test ./internal/mobiletools ./internal/toolcatalog ./internal/sandbox -run 'TestAndroid|TestADB|TestFrida' -count=1` — expected FAIL.
- [x] 3. Implement pinned Android tools image (platform-tools, aapt2, apktool, JADX, Frida 17.31.1 tools, tshark, Python uiautomator2, Node/Appium/Maestro only in mobile-lab), fixed action argv, Frida scripts (Java/ObjC/IL2CPP) with license audit, fixed UI flows, manifests including `objection_action` fixed actions (`env_info|activity_list|ssl_pinning_bypass|root_detection_bypass`, GPL-3.0 internal-only), lazy image registration. `adb_action`/`frida_action` require `mobile_dynamic` approval and an authorized `mobile_devices` row. No device wipe/contacts/SMS/call log; target evidence needed for the stated impact is captured through Task 5.
- [x] 4. Verify: `docker compose run --rm gotool go test ./internal/mobiletools ./internal/toolcatalog ./internal/sandbox -count=1`; `docker compose run --rm --env PWNIX_V4_ANDROID_LIVE=1 --env PWNIX_V4_ANDROID_ENDPOINT --env PWNIX_V4_ANDROID_SERIAL --env PWNIX_V4_ANDROID_PACKAGE gotool go test ./internal/mobiletools -run TestAndroidLiveSmoke -count=1` (gated; exact skip if no device).
- [x] 5. Commit: `git add internal/mobiletools internal/sandbox docker/android-tools.Dockerfile docker/mobile-lab.Dockerfile internal/toolcatalog/manifests && git commit -m "feat(v4): add lazy Android dynamic tool profiles"`

---

### Task 8 — Desktop tool manifests, Electron/CEF/native adapters

**Files:**
- Create: `docker/desktop-tools.Dockerfile`, `internal/desktoptools/{asar.go,cdp.go,native.go,asar_test.go,cdp_test.go,native_test.go}`, `internal/sandbox/desktoptools.go`, `internal/sandbox/desktoptools_test.go`, manifests `electron_asar_inspect.json`, `electron_cdp_probe.json`, `desktop_native_analyze.json`
- Reuse: `internal/labrunner` QEMU/Wine, REA native provider, existing browser image.

**Interfaces:**
```go
func InspectASAR(path string, maxEntries int) (ASARReport, error) // no execution
func ProbeCDP(ctx context.Context, endpoint string, targetID string, maxBytes int64) (CDPReport, error) // loopback only
func NativeReport(ctx context.Context, path string, provider string) (NativeReport, error) // REA/Ghidra/objdump/Rizin
type ASARReport struct { Files []string; Main, Preload string; Fuses []string; Limitations []string }
type CDPReport struct { Targets []string; Pages []Page; Limitations []string }
```
Errors: `desktop_lab_unavailable`, `qemu_unavailable`, `wine_unavailable`, `capability_skip`, `unsupported_target_kind`.

**Steps:**
- [x] 1. Write failing tests: `TestInspectASARNoExecution` (fixture ASAR lists files, no Node/Electron launch); `TestCDPLoopbackOnly` (non-loopback => `desktop_lab_unavailable`); `TestDesktopManifestSchema`; `TestQEMUWineCapabilitySkip` (fake unavailable => skip reason, not pass); `TestDesktopNativeProviderFallback`.

```go
func TestInspectASARNoExecution(t *testing.T) {
    rep, err := InspectASAR("testdata/app.asar", 100)
    require.NoError(t, err)
    require.NotEmpty(t, rep.Files)
    require.False(t, rep.Executed)
}
func TestCDPLoopbackOnly(t *testing.T) {
    _, err := ProbeCDP(ctx, "http://10.0.0.5:9223", "target-1", 1<<20)
    require.Equal(t, "desktop_lab_unavailable", platform.Code(err))
}
```
- [x] 2. Run: `docker compose run --rm gotool go test ./internal/desktoptools ./internal/toolcatalog ./internal/sandbox -run 'TestDesktop|TestASAR|TestCDP' -count=1` — expected FAIL.
- [x] 3. Implement pinned desktop image (Node 24.22.1, `@electron/asar`, Playwright Chromium? reuse browser image; no host execution), ASAR safe listing, loopback CDP probe through Playwright, native provider dispatch via REA, QEMU/Wine capability probes, manifests and lazy image. Windows/macOS limits are explicit capability rows.
- [x] 4. Verify: `docker compose run --rm gotool go test ./internal/desktoptools ./internal/toolcatalog ./internal/sandbox -count=1`; gated `PWNIX_V4_DESKTOP_LIVE=1` fixture; full gates.
- [x] 5. Commit: `git add internal/desktoptools internal/sandbox docker/desktop-tools.Dockerfile internal/toolcatalog/manifests && git commit -m "feat(v4): add desktop Electron and native tool profiles"`

---

### Task 9 — MITM proxy, HTTP/WebSocket/gRPC capture and scope filter

**Files:**
- Create: `docker/mitm/{Dockerfile,addon.py}`, `internal/mitm/{proxy.go,capture.go,har.go,ws.go,proxy_test.go,capture_test.go,har_test.go,ws_test.go}`, manifests `mitm_capture.json`
- Modify: `internal/api` later; this task implements the service/runtime only.

**Interfaces:**
```go
type Session struct { ID, EngagementID, TargetID, AppArtifactID, Profile, CA ref; Status string }
type Proxy struct { ImageRef, Network, Listen string; Scope scope.Set; MaxBytes int64 }
func (p *Proxy) Start(ctx context.Context, s Session) (Session, error)
func (p *Proxy) Stop(ctx context.Context, id string) error
type Capture struct { HTTP []HTTPRecord; WS []WSFrame; GRPC []GRPCall; Limitations []string; EvidenceIDs []string }
func ParseHAR(data []byte, maxBytes int64) (Capture, error)
func SanitizeForReport(c Capture, base *vault.Redactor, exempt evidence.Exemptor) (Capture, error)
```
Errors: `mitm_proxy_unavailable`, `mitm_capture_untrusted`, `scope_denied`, `target_evidence_too_large`.

**Steps:**
- [x] 1. Write failing tests: `TestMITMScopeDenied` (out-of-scope host not captured, `scope_denied`); `TestHAROperatorSecretRedacted` (Telegram/bridge sentinel absent); `TestTargetTokenRetainedAsEvidence` (session/auth token raw via evidence store, masked summary); `TestWSFramesBounded`; `TestGRPCMetadataOnly`; `TestMITMCapabilitySkip`.

```go
func TestTargetTokenRetainedAsEvidence(t *testing.T) {
    cap := Capture{HTTP: []HTTPRecord{{Method: "GET", URL: "https://app.example/api/me", RespHeaders: map[string][]string{"Authorization": {"Bearer target-token"}}}}}
    clean, err := SanitizeForReport(cap, vault.NewRedactor(), ev.Exempt)
    require.NoError(t, err)
    require.NotContains(t, clean.HTTP[0].RespHeaders["Authorization"][0], "target-token")
    rc, _, err := ev.Store.OpenRaw(ctx, "ev-token", "verifier")
    require.NoError(t, err)
    raw, err := io.ReadAll(rc)
    require.NoError(t, err)
    require.Contains(t, string(raw), "target-token")
}
func TestMITMScopeDenied(t *testing.T) {
    _, err := proxy.Start(ctx, Session{EngagementID: "eng-1", TargetURL: "https://out-of-scope.example"})
    require.Equal(t, "scope_denied", platform.Code(err))
}
```
- [x] 2. Run: `docker compose run --rm gotool go test ./internal/mitm -run 'TestMITM|TestHAR|TestWS|TestGRPC' -count=1` — expected FAIL.
- [x] 3. Implement mitmproxy addon with per-engagement CA, scope allowlist before capture, bounded HAR/JSONL/WS capture, HTTP/2/gRPC metadata, sanitizer for non-evidence report views, target-proof handoff to Task 5. Proxy runs in lab network; no direct host egress; approval `mitm_capture`.
- [x] 4. Verify: `docker compose run --rm gotool go test ./internal/mitm -count=1`; gated `PWNIX_V4_MITM_LIVE=1` against the XenForo fixture; full gates.
- [x] 5. Commit: `git add internal/mitm docker/mitm internal/toolcatalog/manifests/mitm_capture.json && git commit -m "feat(v4): add scoped MITM capture and API replay adapter"`

---

### Task 10 — Game/IAP lab fixture, receipts, ledger and server replay

**Files:**
- Create: `docker/lab-iap/{Dockerfile,main.go,seed.sql}`, `internal/iaplab/{fixture.go,ledger.go,replay.go,fixture_test.go,replay_test.go}`, manifest `iap_server_replay.json`
- Reuse: V4 migration `iap_*` tables, Task 5 evidence, U1 approval/caps.

**Interfaces:**
```go
type Fixture struct { ID, EngagementID, Name, Status string }
type Config struct { Accounts, SKUs []Seed; PaymentMode string } // "vulnerable" | "secure"
func (f *Fixture) Reset(ctx context.Context) error
func (f *Fixture) Ledger(ctx context.Context, accountID string) ([]domain.IAPLedgerEntry, error)
type Replay struct { FixtureID, AccountID, SKU string; Quantity int; PriceCents int64; Receipt string; Action string }
func (r *Replay) Execute(ctx context.Context) (Proof, error)
type Proof struct { Before, After json.RawMessage; SHA256 string; EvidenceIDs []string; OrderID, ReceiptID string }
```
HTTP fixture endpoints: `GET /api/catalog`, `POST /api/purchase`, `POST /api/receipt/verify`, `GET /api/entitlements`, `GET /api/ledger`, `POST /api/reset`, `GET /healthz`. No external network.

**Steps:**
- [x] 1. Write failing tests: `TestIAPReceiptReplay` (same receipt accepted twice => ledger delta; proof before/after); `TestIAPPriceQuantityTamper` (negative quantity/price 0 => persisted total/ledger mismatch); `TestIAPCurrencySKUSwap`; `TestIAPDoubleSpendRace` (concurrent requests => over-credit, server-side ledger); `TestIAPGrantIDOR` (other account entitlement); `TestIAPResetDeterministic`; `TestIAPNoRealProvider` (fixture env must not contain live provider URL/key).

```go
func TestIAPReceiptReplay(t *testing.T) {
    f := newFixture(t, "vulnerable")
    p1, err := (&Replay{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1"}).Execute(ctx)
    require.NoError(t, err)
    p2, err := (&Replay{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1"}).Execute(ctx)
    require.NoError(t, err)
    require.NotEqual(t, p1.After, p2.After)
    require.NotEmpty(t, p2.EvidenceIDs)
}
func TestIAPNoRealProvider(t *testing.T) {
    require.NotContains(t, strings.Join(os.Environ(), " "), "STRIPE_SECRET")
    require.NotContains(t, strings.Join(os.Environ(), " "), "APPLE_SHARED_SECRET")
}
```
- [x] 2. Run: `docker compose run --rm gotool go test ./internal/iaplab -count=1` — expected FAIL.
- [x] 3. Implement Go fixture server with SQLite ledger, seeded accounts/SKUs, mock receipt signing/verification, vulnerable/secure modes, deterministic reset, bounded rate, no external egress; replay client records before/after, hashes, order/receipt IDs; raw receipt/token/ledger values captured as target evidence. Manifest is lab-only, approval `iap_replay`, required capability `iap_fixture`.
- [x] 4. Verify: `docker compose run --rm gotool go test ./internal/iaplab -count=1`; `docker compose --profile lab-v4-iap up -d lab-iap` gated live; `docker compose run --rm --env PWNIX_V4_IAP_LIVE=1 gotool go test ./internal/iaplab -run TestIAPLive -count=1`; full gates.
- [x] 5. Commit: `git add internal/iaplab docker/lab-iap internal/toolcatalog/manifests/iap_server_replay.json && git commit -m "feat(v4): add game IAP ledger fixture and replay proofs"`

---

### Task 11 — XenForo-style web/APK fixture and lab profile

**Files:**
- Create: `docker/lab-xenforo/{Dockerfile,main.go,seed.sql}`, `docker/lab-xenforo-apk/{Dockerfile,settings.gradle,build.gradle,AndroidManifest.xml,MainActivity.java}`, `internal/labfixtures/xenforo.go`, `internal/labfixtures/xenforo_test.go`, `docker/lab-xenforo-apk/README.md`
- Modify: `compose.yaml` add `lab-xenforo` profile (web) and `lab-xenforo-apk` build profile (no host ports except loopback web).

**Interfaces:**
```go
type XenForo struct { BaseURL, AdminURL string; SeedAccounts []Account }
func Seed(ctx context.Context, baseURL string) error
func AdminBotVisit(ctx context.Context, baseURL, postID string) error // owner-controlled victim bot
func WebViewAPKPath() (string, bool) // built fixture path, false when Android SDK lane absent
```
Fixture endpoints: `/login`, `/register`, `/forum/{id}`, `/thread/{id}`, `/post`, `/report`, `/admin`, `/admin/user/{id}`, `/healthz`.

**Steps:**
- [x] 1. Write failing tests: `TestXenForoStoredXSS` (post payload executes in owner-controlled admin bot, server persists raw payload); `TestXenForoSessionATO` (predictable/fixated session or token leak -> victim session raw evidence); `TestXenForoAdminTakeover` (admin action persisted); `TestXenForoAPKWebView` (APK asset exists and manifest has WebView/deeplink; static only when SDK lane absent); `TestXenForoNoThirdParty` (no external host).

```go
func TestXenForoStoredXSS(t *testing.T) {
    f := newXenForo(t)
    require.NoError(t, f.Seed(ctx))
    require.NoError(t, f.PostAsUser(ctx, "alice", `<script>fetch('/admin/user/1')</script>`))
    require.NoError(t, f.AdminBotVisit(ctx, "thread-1"))
    require.True(t, f.AdminActionPersisted())
}
func TestXenForoNoThirdParty(t *testing.T) {
    require.False(t, strings.Contains(f.PageSource(), "http://") && !strings.Contains(f.PageSource(), f.BaseURL))
}
```
- [x] 2. Run: `docker compose run --rm gotool go test ./internal/labfixtures -run TestXenForo -count=1` — expected FAIL.
- [x] 3. Implement owner-built forum web app with seeded users/admin, stored-XSS post/report flow, admin bot, session/token endpoints, deterministic reset; Android WebView client source built from pinned Android SDK in the gated Docker stage. All target raw proof (session token, DB rows, payload) captured via Task 5; no third-party target.
- [x] 4. Verify: `docker compose --profile lab-v4-xenforo up -d lab-xenforo && docker compose run --rm --env PWNIX_V4_LIVE=1 gotool go test ./internal/labfixtures -run TestXenForoLive -count=1`; APK gated `PWNIX_V4_ANDROID_LIVE=1`; full gates.
- [x] 5. Commit: `git add docker/lab-xenforo docker/lab-xenforo-apk internal/labfixtures compose.yaml && git commit -m "feat(v4): add XenForo web and WebView APK fixture"`

---

### Task 12 — V4 impact goals, coverage/convergence and evidence appendix

**Files:**
- Create: `internal/domain/v4_impact.go`, `internal/domain/v4_impact_test.go`, `internal/campaign/impact_v4.go`, `internal/campaign/impact_v4_test.go`, `internal/evidence/appendix_test.go` (extend)
- Modify: V3 `internal/campaign` coverage service (additive only), `internal/agents/skills/*` shared doctrine references

**Interfaces:**
```go
type ImpactGoalV4 string
const (
    GoalPaymentOrEntitlementAbuse ImpactGoalV4 = "payment_or_entitlement_abuse"
    GoalCurrencyOrItemMinting     ImpactGoalV4 = "currency_or_item_minting"
    GoalPlayerDataBreach          ImpactGoalV4 = "player_data_breach"
    GoalAdminBackofficeTakeover   ImpactGoalV4 = "admin_backoffice_takeover"
    GoalServerRCE                 ImpactGoalV4 = "server_rce"
    GoalSourceDBEnvExfil          ImpactGoalV4 = "source_db_env_exfil"
    GoalATOUser                   ImpactGoalV4 = "ato_user"
    GoalATOAdmin                  ImpactGoalV4 = "ato_admin"
    GoalPrivilegeEscalation       ImpactGoalV4 = "privilege_escalation"
)
func (g ImpactGoalV4) Valid() bool
func (g ImpactGoalV4) Anchor() string // V3 canonical tier or "business_impact"
func (g ImpactGoalV4) Dimension() string // security|business
func (g ImpactGoalV4) RequiredEvidence() []domain.EvidenceKind
func (c *CoverageService) AddPlatformGoals(ctx context.Context, engagementID string, goals []ImpactGoalV4) error
func (c *CoverageService) RequireProof(ctx context.Context, engagementID, goal string) error // evidence_proof_required
```
Mapping: `player_data_breach`/`source_db_env_exfil` -> `data_exfil_db_source_env`; `admin_backoffice_takeover`/`ato_admin` -> `account_takeover_admin`; `server_rce` -> `rce_code_execution`; `ato_user` -> `account_takeover_user`; `privilege_escalation` -> `privilege_escalation`; business goals -> `business_impact` with anchor.

**Steps:**
- [x] 1. Write failing tests: `TestV4ImpactGoalValidation` (nine exact IDs; unknown rejected); `TestV4ImpactGoalMapping` (anchors exact; business dimension); `TestCoverageRequiresTargetEvidence` (screenshot-only => `evidence_proof_required`); `TestConvergenceBlocksUnprovenGoal`; `TestCapabilitySkipCoverage` (`skipped` with reason); `TestAppendixRawTargetProof` (report text contains raw PEM/token; operator sentinel redacted).

```go
func TestCoverageRequiresTargetEvidence(t *testing.T) {
    cov := newCoverageService(t)
    err := cov.RequireProof(ctx, "eng-1", "currency_or_item_minting")
    require.Equal(t, "evidence_proof_required", platform.Code(err))
}
func TestV4ImpactGoalMapping(t *testing.T) {
    require.Equal(t, "rce_code_execution", string(domain.GoalServerRCE.Anchor()))
    require.Equal(t, "business_impact", string(domain.GoalCurrencyOrItemMinting.Anchor()))
}
```
- [x] 2. Run: `docker compose run --rm gotool go test ./internal/domain ./internal/campaign ./internal/evidence -run 'TestV4Impact|TestCoverage|TestAppendix' -count=1` — expected FAIL.
- [x] 3. Implement goal enum/mapping/evidence requirements; add platform goals to V3 coverage items without changing V3 ladder; convergence rules; impact-proof validation (`before/after`, `proof_sha256`, evidence IDs, verifier); report appendix integration through `EvidenceExemptor`; skill doctrine updates.
- [x] 4. Verify: `docker compose run --rm gotool go test ./internal/domain ./internal/campaign ./internal/evidence -count=1`; full gates.
- [x] 5. Commit: `git add internal/domain/v4_impact.go internal/domain/v4_impact_test.go internal/campaign internal/evidence && git commit -m "feat(v4): add platform impact goals and proof-gated coverage"`

---

### Task 13 — Platform lab chain, exploit/lab_replay/verifier workflow and triggers

**Files:**
- Create: `internal/campaign/platform_lab.go`, `internal/campaign/platform_lab_test.go`, `internal/engine/platform_jobs.go`, `internal/engine/platform_jobs_test.go`
- Modify: V3 `internal/engine` `CampaignLabReplayPayload` (add `LabKind`, `PlatformSpecJSON`), `internal/engine/worker.go` dispatch, V3 `internal/notify` event kinds (additive), `internal/campaign/trigger` additive

**Interfaces:**
```go
type PlatformLabSpec struct { Kind string; TargetID, AppArtifactID, Profile, IAPFixtureID string; Steps []LabStep; RequiredGoals []string }
type LabStep struct { Role string; Tool string; Action string; ScriptID, FlowID string; EvidenceKind string; Expect string }
type PlatformChain struct { LabID, EngagementID string; Spec PlatformLabSpec; Status string }
func (h *PlatformChainHandler) Start(ctx context.Context, spec PlatformLabSpec) (PlatformChain, error)
func (h *PlatformChainHandler) Replay(ctx context.Context, id string) (ChainResult, error) // exploit + verifier
func (h *PlatformChainHandler) Promote(ctx context.Context, id, operatorID, opsecPlan string) error // live promotion gate
type ChainResult struct { Status string; EvidenceIDs []string; ImpactProofIDs []string; FailureCode string }
```
Errors: `lab_replay_unavailable`, `live_promotion_denied`, `evidence_proof_required`, `approval_required`, `capability_skip`.

**Steps:**
- [x] 1. Write failing tests: `TestPlatformChainRequiresExploitAndVerifier` (one role pass => not verified); `TestPlatformChainTargetProof` (raw ledger/session evidence + proof row); `TestLivePromotionRequiresLabPassOwnerConfirm` (denied otherwise); `TestPlatformLabTriggerRedacted` (Telegram payload has evidence ID, no raw key/token); `TestPlatformLabCapabilitySkip` (no device/MITM => skipped, cleanup still runs); `TestPlatformLabCleanupAudit`.

```go
func TestPlatformChainRequiresExploitAndVerifier(t *testing.T) {
    h := newPlatformChain(t)
    res, err := h.Replay(ctx, "lab-1")
    require.NoError(t, err)
    require.NotEqual(t, "verified", res.Status)
    require.Equal(t, "evidence_proof_required", res.FailureCode)
}
func TestLivePromotionRequiresLabPassOwnerConfirm(t *testing.T) {
    err := h.Promote(ctx, "lab-1", "operator-1", "")
    require.Equal(t, "live_promotion_denied", platform.Code(err))
}
```
- [x] 2. Run: `docker compose run --rm gotool go test ./internal/campaign ./internal/engine -run 'TestPlatform' -count=1` — expected FAIL.
- [x] 3. Implement platform lab spec/handler, V3 lab replay dispatch by `LabKind`, exploit→verifier sequencing, impact proof validation, live promotion gate (verified lab + owner confirm + OPSEC + scope/approval/caps), trigger events through V3 notify (summary only), cleanup/audit, and register `platform_evidence_capture`/`platform_impact_proof`/`platform_lab_plan` role tools with approval/scope gates. Reuse V3 jobs; no second runner.
- [x] 4. Verify: `docker compose run --rm gotool go test ./internal/campaign ./internal/engine ./internal/notify -run 'TestPlatform|TestNotification' -count=1`; full gates.
- [x] 5. Commit: `git add internal/campaign/platform_lab.go internal/campaign/platform_lab_test.go internal/engine internal/notify && git commit -m "feat(v4): add platform lab chain and verified trigger promotion"`

---

### Task 14 — V4 operator APIs, settings, artifact upload, evidence and IAP routes

**Files:**
- Create: `internal/api/{app_artifacts.go,platform_settings.go,rea_analyses.go,platform_labs.go,evidence.go,iap.go,*_test.go}`
- Modify: `internal/api/server.go` (additive routes), `internal/api/v2_refs.go` only if shared ownership helper needs extension

**Interfaces:** Exact routes from spec §13.1. Key handlers:
```go
func (s *Server) postAppArtifact(w http.ResponseWriter, r *http.Request) // 413 app_artifact_too_large; 415 app_artifact_unsupported; 201
func (s *Server) getEvidenceRaw(w http.ResponseWriter, r *http.Request)  // 403 target_evidence_unauthorized; no-store; audit
func (s *Server) postREAAnalysis(w http.ResponseWriter, r *http.Request) // 202 {analysis_id, job_id}; 409 provider unverified
func (s *Server) postCapabilityProbe(w http.ResponseWriter, r *http.Request)
func (s *Server) getMITMSessions / postMITMStop
func (s *Server) getIAPLedger / postIAPReset
```
All routes require operator auth; engagement ownership checked; unknown IDs 404; capability/version failures mapped to typed codes; no secrets in responses.

**Steps:**
- [x] 1. Write failing tests: `TestAppArtifactUploadAuthAndOwnership`; `TestAppArtifactUploadTooLarge` (413); `TestEvidenceRawRequiresPermission` (403, no plaintext in error); `TestEvidenceRawAuditAndNoStore` (200 raw, `Cache-Control: no-store`, audit row); `TestREAAnalysisEnqueueAndProviderUnavailable` (202/409); `TestCapabilityProbeRoute`; `TestPlatformLabCreateUsesV3Actions`; `TestIAPLedgerAndReset`; `TestV4RoutesNoSecrets` (response body lacks sentinels).

```go
func TestEvidenceRawRequiresPermission(t *testing.T) {
    rec := seedEvidence(t, st)
    resp, _ := doJSON(t, http.MethodGet, ts.URL+"/api/v1/evidence/"+rec.ID+"/raw", tokenWithoutEvidenceRaw, nil)
    require.Equal(t, http.StatusForbidden, resp.StatusCode)
}
func TestEvidenceRawAuditAndNoStore(t *testing.T) {
    resp, body := doJSON(t, http.MethodGet, ts.URL+"/api/v1/evidence/"+rec.ID+"/raw", operatorToken, nil)
    require.Equal(t, http.StatusOK, resp.StatusCode)
    require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
    require.Contains(t, string(body), "BEGIN PRIVATE KEY")
    require.True(t, auditHas(t, "target_evidence_read", rec.ID))
}
```
- [x] 2. Run: `docker compose run --rm gotool go test ./internal/api -run 'TestV4|TestAppArtifact|TestEvidence|TestIAP' -count=1` — expected FAIL.
- [x] 3. Implement handlers/service wiring, multipart cap, ownership, permissions, audit, idempotent job enqueue, error mapping, commercial-provider acknowledgment (no license upload; unacknowledged commercial provider stays `license_gated`), and register routes additively. Do not duplicate V3 lab action routes; `POST /labs` creates, V3 start/stop/replay operate.
- [x] 4. Verify: `docker compose run --rm gotool go test ./internal/api -count=1`; full gates.
- [x] 5. Commit: `git add internal/api && git commit -m "feat(v4): expose platform evidence and lab APIs"`

---

### Task 15 — Settings/platform UI, campaign panels, EN/VI and evidence viewer

**Files:**
- Create: `web/app/[locale]/settings/platforms/page.tsx`, `web/components/{PlatformSettingsClient,AppArtifactPanel,PlatformLabPanel,EvidenceViewer,IAPLedgerPanel,MITMPanel}.tsx`
- Modify: `web/app/[locale]/settings/layout.tsx`, `web/components/EngagementDetail.tsx` (additive panels), `web/messages/en.json`, `web/messages/vi.json`, event label map
- Tests: `web/tests/v4-platform.test.mjs`, `web/tests/v4-i18n.test.mjs`, `web/tests/browser/v4-platform.spec.ts`

**Interfaces:**
```ts
type CapabilityRow = {name: string; status: 'available'|'unavailable'|'license_gated'|'unverified'|'skipped'; reason: string; verified_at?: string}
type EvidenceRow = {id: string; kind: string; secret_class: string; masked_preview: string; custody: string; raw_available: boolean}
```
UI behavior: masked evidence by default; reveal calls `/raw` only after explicit click; no localStorage/query persistence; copy/download audited; statuses from API only; EN/VI keys parity; reveal/audit test.

**Steps:**
- [x] 1. Write failing tests: `TestV4SettingsTabAndApi` (fetch mocks, capability rows render honest reasons); `TestV4EvidenceMaskedByDefault` (raw sentinel absent from DOM before reveal); `TestV4EvidenceRevealAudited` (click calls raw endpoint, shows value, no localStorage); `TestV4I18nParity` (EN/VI keys equal); `TestV4ArtifactUploadErrors` (413/415 messages).

```js
test('evidence masked until reveal', async () => {
  render(<EvidenceViewer rows={[{id: 'ev-1', masked_preview: '••••', raw_available: true}]} />)
  expect(screen.queryByText('BEGIN PRIVATE KEY')).toBeNull()
  await user.click(screen.getByRole('button', {name: /reveal/i}))
  expect(await screen.findByText('BEGIN PRIVATE KEY')).toBeTruthy()
  expect(localStorage.getItem('ev-1')).toBeNull()
})
```
- [x] 2. Run: `docker compose run --rm web sh -c 'npm test -- v4-platform v4-i18n'` — expected FAIL.
- [x] 3. Implement settings tab/components, campaign panels wired to Task 14 APIs, evidence viewer, IAP ledger/proof, lab/MITM status, error/loading/empty states, EN/VI copy and event labels. No raw evidence in non-evidence components.
- [x] 4. Verify: `docker compose run --rm web sh -c 'npm test && npm run build'`; `docker compose --profile e2e run --rm web-e2e sh -c 'npm ci && PWNIX_WEB_BROWSER_SMOKE=1 npm run test:browser'` (live gated).
- [x] 5. Commit: `git add web && git commit -m "feat(v4): add platform settings evidence and IAP UI"`

---

### Task 16 — Security/e2e/live-gated tests, docs, acceptance and roadmap reconciliation

> **Task 16 status: COMPLETE — reviewer APPROVED (session `ses_d6bd58d84ffePdASeYE2CDEoHl`). Merged to `main` as `31f355c` (initial Task 16, equivalent to branch `775eb3e`) + `56f41ea` (docs fixes, equivalent to branch `bc66b91`); V4 16/16 ACCEPTED/CLOSED. See `docs/superpowers/reports/2026-12-19-pwnix-v4-acceptance.md`.**

**Files:**
- Create: `docs/guides/platform-lab.md`, `docs/guides/evidence-capture.md`, `docs/superpowers/reports/2026-12-19-pwnix-v4-acceptance.md`
- Modify: `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md` (V4 status/order), `.superpowers/sdd/<plan-basename>/progress.md` (ledger; never staged unless repo convention says otherwise)
- Tests: `internal/e2e/v4_e2e_test.go`, `internal/evidence/security_test.go`, `internal/platform/contract_test.go`, `internal/api/v4_e2e_test.go`

**Steps:**
- [x] 1. Write failing tests: `TestV4E2EStaticToIAPProof` (upload fixture APK/ASAR -> REA fake/live -> MITM/IAP fixture -> evidence -> goal verified); `TestV4NoOperatorSecretLeak` (sentinels absent from DB/log/API/UI/Telegram/report non-evidence text); `TestV4TargetEvidenceRetainedAndReadable` (raw key/token/DB dump via authenticated API/verifier/report); `TestV4NoFakeEvidence` (screenshot-only rejected); `TestV4PromptInjectionCannotChangePlan`; `TestV4M10M11Reconciliation` (no duplicate tables/manifests/stores); `TestV4ProviderLicenseFailClosed`; `TestV4LiveGateSkipHonest`.

```go
func TestV4TargetEvidenceRetainedAndReadable(t *testing.T) {
    raw := []byte("-----BEGIN PRIVATE KEY-----\ntarget-proof\n-----END PRIVATE KEY-----")
    ev := capture(t, raw)
    rc, _, err := evidenceStore.OpenRaw(ctx, ev.ID, "verifier")
    require.NoError(t, err)
    got, err := io.ReadAll(rc)
    require.NoError(t, err)
    require.Equal(t, raw, got)
    require.NoError(t, verifyGoal(ctx, "currency_or_item_minting", ev.ID))
}
func TestV4NoOperatorSecretLeak(t *testing.T) {
    require.NotContains(t, allPersistedText(t), "operator-sentinel")
}
```
- [x] 2. Run: `docker compose run --rm gotool go test ./internal/e2e ./internal/evidence ./internal/platform ./internal/api -run 'TestV4' -count=1` — expected FAIL.
- [x] 3. Implement missing wiring/docs; run full suite, web build/tests, Docker config, live gates as available. Update roadmap status and ledger. Record every skip with exact reason; no unproven pass.
- [x] 4. Verify:
  - `docker compose run --rm gotool sh -c 'go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`
  - `docker compose run --rm web sh -c 'npm test && npm run build'`
  - `COMPOSE_PROJECT_NAME=pwnix docker compose config --services`
  - `docker compose --profile lab-v4-iap --profile lab-v4-xenforo config >/dev/null`
  - `docker compose --profile dind up -d dind && docker compose --profile dind run --rm gotool-dind sh -c 'PWNIX_V4_LIVE=1 go test ./internal/reaadapter ./internal/sandbox -run TestREAImageLive -count=1'` (exact skip if unavailable)
  - `git diff --check`; race command only if `gotool-race` exists, else record `RACE_SKIP`.
  - Independent reviewer returns APPROVED; fix loop until clean.
- [x] 5. Commit: `git add docs internal/e2e internal/evidence internal/platform internal/api && git commit -m "test(v4): add platform e2e evidence security and acceptance docs"` (merged on `main` as `31f355c` + docs-fix `56f41ea`).

---

## Plan Self-Review Notes

- **Spec coverage:** Every spec section maps to a task: §4 tiers/capabilities -> Tasks 3/4/7/8/9; §5 role/REA -> Tasks 3/6; §6 stack -> Tasks 7/8/9/11; §7 evidence -> Task 5 and assertions in 10/11/12/15/16; §8 mobile/IAP -> 7/10/11; §9 desktop -> 8; §10 goals -> 12; §11 lab/trigger -> 13; §12 data -> 2; §13 APIs/jobs -> 6/14; §14 UI -> 15; §15 security -> 5/16; §17 reconciliation -> 1/16; §18 acceptance -> 16.
- **Placeholder scan:** only `000NN` is intentionally deferred and Task 1 renumbers it. No `TBD`/`TODO`/empty version fields: REA 7.1.0, Node 24.22.1 and Frida 17.31.1 are exact; other tool pins are concrete manifest fields verified by task commands, and empty/`latest` fails closed.
- **Type consistency:** `SecretClass`, `EvidenceKind`, `CustodyStatus`, `ImpactGoalV4`, `REAAnalysisPayload`, `JobKindREAAnalysis`, `PlatformLabSpec`, `EvidenceExemptor` and API routes are used consistently across tasks. Task 1 reconciles actual V3 symbol names before code.
- **Operator requirement:** Task 5 and 16 explicitly test raw target proof retention/readability and operator-secret redaction; no blanket prohibition remains. Target evidence can be captured/read from authorized targets; unrelated third parties/out-of-scope data remain forbidden. Telegram stays summary-only.
- **M10/M11 reconciliation:** Task 1 records the matrix; Task 16 tests no duplicate tables/manifests/stores. M10 consumes V4 mobile contracts and does not add lab target modes; M11 consumes V4 evidence/flag contract and does not add Tor duplication.
- **Migration/role ripple:** V4 adds one migration, one role, additive tables/routes/events. Task 1 ensures V3 migration order; Task 2 adds down migration; Task 16 updates roadmap/ledger. No duplicate campaign/coverage/lab/notifier.
- **Race/verification truth:** `-race` is claimed only when a race-capable Docker service exists; live/Android/desktop/MITM/IAP checks record exact skips. Final acceptance requires reviewer APPROVED and full Docker gates.
