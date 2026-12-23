# Pwnix V2 U4 - Universal Report / PoC Engine Implementation Plan

**Status: COMPLETE / ACCEPTED 11/11 — U4 CLOSED (2026-12-21).** All 11 tasks implemented on `feat/u4-report-engine`, independent reviewer APPROVED after fix loops (redaction sanitizer architectural fail-closed independent detector + fuzz corpus, legacy M5 PoC adaptation, ZIP/HTML/PII/ValidatePackage/caps/timeout/API/wiring fixes), merged to `main` via merge commit `942ec1a` after rebase onto main@a3ab86f and migration renumber `00027_v2_u4_reports.sql` → `00028_v2_u4_reports.sql` (main latest `00028_v2_u4_reports.sql`; next free `00029`). Full main Go gate RC=0. Final counts after U4 merge: **299 total / 152 done (87 + V3 13 + D1b 12 + V4 16 + V5 12 + U3 1 + U4 11) / 147 remaining**. Residuals truthful: live dind/lab/HTTP PoC tests env-gated not run; VM/QEMU replay unsupported; in_scope_target HTTP/curl only; Playwright run used local cached Chromium workaround, live stack browser not run.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Extend the M5 grounded report engine into one canonical finding/evidence/PoC model that deterministically renders four report profiles (bug bounty, client red team, APT/ATT&CK, technical writeup) in EN/VI, packages verified PoCs into reproducible/hash-bound packages replayed only through an approved sandbox, and exports validated ZIP/Markdown/JSON/standalone HTML plus an ATT&CK Navigator layer.

**Architecture:** Keep the M5 `internal/report` model/builder/validator/ZIP exporter and its existing APIs/tests intact. Add a U4 canonical `report.Document` adapter that merges U1 canonical findings/evidence/pocs/poc_runs/attack_steps/cleanup_actions with legacy M5 case-item facts, deterministic profile section compilers + localization, structured blocks rendered to Markdown and XSS-safe standalone HTML, a cross-profile grounding validator, a single concrete `poc.Service` for package build/preview/store/replay, and profile-aware exports (`report.html`, `attack-navigator.json`, `poc/<finding-id>/...`). Report rendering/export runs deterministically in `rtd`/`rtw` with DB/artifacts only and never executes tool/PoC code. `rtd` never calls an LLM: deterministic report building/export only, with `Narrator == nil`. LLM narrative generation runs only in `rtw` via `engine.ReporterNarrator` with max 2 repair attempts and explicit deterministic fallback plus a `report_narrative_dropped` event. Only an approved `poc_replay` job in `rtw` invokes the sandbox executor. All approvals (`poc_replay`, `report_export`) reuse U1's shared `internal/approval` service, shared `approvals` table/API, and shared canonical approval hash; U4 adds no approval table or approval route.

**Tech Stack:** Go 1.26 stdlib (`archive/zip`, `html/template`, `crypto/sha256`, SQLite modernc), existing store/artifacts/vault/verify/runtime/sandbox/toolcatalog/engine/approval/policy/API packages, Next.js/React static export UI with EN/VI messages, Docker-only tests.

**Spec:** `docs/superpowers/specs/2026-12-17-pwnix-v2-apt-research-upgrade-design.md` §3.5, §3.9, §7, §8, §9, §10 (U4), §12; extends M5 plan `docs/superpowers/plans/2026-12-17-pwnix-m5-reports-stats-logs-hardening.md` and U1 plan `docs/superpowers/plans/2026-12-17-pwnix-v2-u1-apt-foundation.md`.

## Global Constraints

- **GLOBAL MANDATORY — Tor-only Internet target egress (operator decision 2026-12-24):** every request to any Internet target or victim (HTTP/HTTPS/TCP/UDP/DNS, browser/scanners/recon/web/cloud/OSINT/partner/remote APIs, repo clone/fetch, OAST/notifications to Internet targets, PoC/replay, all engagements/roles/tools/jobs/APIs — NOT opt-in and NOT limited to anonymous/partner engagements) MUST use the Tor proxy chain (Tor SOCKS5 + DNS-over-Tor via the single shared `rtguard`/Tor egress guard). Direct dial/resolver, IPv6, system DNS, host networking, or any route bypassing Tor are forbidden. If Tor is unavailable/unbootstrapped/unhealthy/control or proxy fails/circuit fails, fail closed immediately with structured `tor_unavailable` (bounded Tor-only retries exhausted = terminal); NEVER retry/fallback over the real IP or direct connection. Real IP never enters logs/events/artifacts/approvals/reports/prompts/DB (Tor exit fingerprint hash only). Only explicitly private/internal local lab segments in operator policy are exempt; public/Internet resolution forces Tor. Tests/probes must prove the direct dialer/resolver is never called and Tor loss fails closed; if Tor egress is not wired yet for any path, Internet-target requests must fail closed `tor_unavailable` until wired. Full policy: `docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`.

- **100% Docker:** every build/test command runs via `docker compose run --rm gotool ...` or `docker compose run --rm web ...`; never host `go`, `node`, `npm`. Compose file is `compose.yaml`.
- **Depends on U1–U3 and U7 being executed (roadmap order M6 → M7 → U1 → U7 → U2 → U3 → U4 → U5 → U8 → U6):** U1 provides `internal/domain/findings.go` (`Finding.Status`, `Finding.VerificationPolicy` values `standard|research_repro`, `Evidence`, `POC`, `POCRun`), `internal/store/findings.go` (`CountMatchingLabReplicaPasses`) + `store/attack.go`/`store/cleanup.go`, `internal/verify.Service` (`MinLabReplays` default 1, `RequiredLabReplays(f)`, `RecordPOCRun`, research_repro requiring ≥2 matching `lab_replica` passes; U5 Task 11 owns `MarkVerifiedFromResearch`), `vault.Redactor` (`NewRedactor`, `Clone`, `AddSecret`, `AddSecretBytes`, `RedactString`, `RedactBytes`, `MaskSecret`), `internal/approval.Service` + `policy.CanonicalApprovalHash` + `store.RequestApproval`/`ConsumeApproval` (`ErrApprovalConsumed`, `ErrApprovalExpired`, `ErrApprovalInvalid`, `ErrApprovalHashMismatch`, `domain.ApprovalKindPOCReplay`, `domain.ApprovalKindReportExport`), `runtime.RuntimeProvider`, policy/approval v2 and node type `report_render`. Do not re-declare U1 types/files or add approval/report tables beyond the one U4 migration. Consume exported U1 interfaces; adapt only the adapter layer if an internal helper name changed during U1 execution.
- **Migration numbering (global renumber rule, decisions §1):** applied migrations today are `00001`–`00006_m4_kb.sql`; never edit them. M6, M7, U1, U7, U2, U3 execute before U4 and are renumbered together with U5/U8/U6. Use placeholder filename `000NN_v2_u4_reports.sql` in every list and step; at execution time run `ls internal/store/migrations`, assign the next free sequential prefix after ALL applied migrations, renumber all unexecuted phase migrations together if needed, and record the final mapping in the SDD ledger and master roadmap progress notes. U4 owns exactly one migration: `000NN_v2_u4_reports.sql` with exact `-- +goose Up` and `-- +goose Down` SQL below.
- Go 1.26, module `pwnix`, `CGO_ENABLED=0`; SQLite WAL; goose `-- +goose Up/Down`; UTC layout `2006-01-02T15:04:05.000000000Z`; UUID string IDs; deterministic ordering/timestamps; bounded memory/sizes.
- **Grounding:** deterministic sections are authoritative; every action/evidence/citation/ATT&CK technique/cleanup record references a stored ID (canonical finding/evidence/poc/poc_run, case item, artifact, invocation, event seq, attack step, cleanup action, KB/CVE source). Never fabricate actions, commands, URLs, CVEs, CVSS vectors/scores, timestamps or findings. Severity only from stored canonical finding; CVSS only when stored/derived from a stored vector. Verified findings only in main sections; unverified/candidate/rejected only in appendix with reason. Persistence section must say `not performed` when unevidenced.
- **Verification gate (decisions §5):** U1 `verify.Service.MinLabReplays` defaults to 1; research-origin findings (`VerificationPolicy == "research_repro"`) require ≥2 matching `lab_replica` passes regardless of `MinLabReplays`; `in_scope_target` passes never count; U4 cleanup-run/replay flow uses the normal `verify.Service` policy; U5 Task 11 owns the `internal/verify/service.go` research extension (`MarkVerifiedFromResearch` + tests 0/1/2). U4 never modifies `internal/verify/service.go`; it reuses `verify.Service.RequiredLabReplays` and `verify.Service.RecordPOCRun`, and its `BuildDocument` gate applies the same policy from stored `poc_runs`; U4 tests both standard (`MinLabReplays` 1 and 2) and research_repro policies with 0/1/2 passes.
- **Approvals (decisions §4):** all PoC replay approvals use U1 `approval.Service` with `approval_kind='poc_replay'`; request via shared `POST /api/v1/approvals`, operator decides via existing `/api/v1/approvals/{id}/approve|deny`, replay submission atomically consumes via `approval.Service.Consume`/`store.ConsumeApproval`. Profile report exports use U1 `approval_kind='report_export'` with the same shared service/API. Approval payloads are canonical JSON hashed by `policy.CanonicalApprovalHash(kind, payload)` (domain separator `rt-approval-v1\x00`, never concatenated fields). U4 adds no approval tables, columns, or route paths.
- **Untrusted content:** target/tool/source/KB/case/PoC text is untrusted data; wrap with per-run nonce delimiters in prompts, never in system prompts, truncate/sanitize, escape/neutralize in Markdown/HTML/ZIP; raw HTML/script is forbidden in rendered HTML/Markdown; standalone HTML is built from structured `Block` values through `html/template` with contextual escaping, no raw HTML injection, no scripts/external assets, link scheme allowlist `http|https`.
- **Secrets/DB-only:** provider/intel keys, auth tokens, credentials/loot plaintext, cookies/Authorization headers never appear in artifacts, events, prompts, report model/Markdown/HTML/JSON/ZIP, logs or audit. `report.Deps`, `poc.Service`, and every validator carry `*vault.Redactor` (U1 `vault.BuildRedactor` loads active vault secrets + patterns into memory only; never logged); redaction runs before storing/exporting/persisting every generated text/package/event; only `credential_ref`/placeholders in PoC packages; validator secret scans apply `redactor.RedactString` and reject any change. Never return raw secrets in API responses.
- **No code execution during report/export:** report building, preview, validation, rendering and export never execute PoC/script/artifact content. PoC replay only through an operator-approved single-use approval hash bound to the packaged PoC manifest and a clean-state sandbox (`poc.Service` + `SandboxExecutor` + `sandbox.Manager.RunPOC`); never host `exec`, never `sh -c` in control-plane code. Untrusted packages are never auto-run. `rtd` has nil `Executor` and nil `Narrator`; only the `rtw` `poc_replay` job executes in dind/rtguard.
- **Compatibility:** keep M5 legacy `GET /api/v1/reports` (no params) response contract, `/runs/{id}/report*`, `/engagements/{id}/report*` and `ExportRunZIP`/`ExportEngagementZIP` outputs/tests green. New profile behavior is additive; legacy M5 9-section reports continue to work.
- **Quality/tests:** every task has Step 1 failing tests, Step 2 explicit Docker failing-test command, Step 3 implementation, Step 4 Docker focused + full suite/vet/gofmt verification, Step 5 commit; web tasks run `npm test` + `npm run build`, then restore `web/tsconfig.json`/`web/next-env.d.ts` and remove `web/tsconfig.tsbuildinfo`; UI tasks include Playwright/browser verification per existing UI conventions; no unresolved prose placeholders or open design choices.
- **Git:** commit per task, never push; never stage `.commandcode/` or `.superpowers/`.

## File Structure

| File | Responsibility |
|---|---|
| `internal/domain/report.go` | `ReportProfile`, `ReportLanguage`, `ReportRun`, `ReportExport`, `POCPackage`, enums/defaults/validators |
| `internal/store/migrations/000NN_v2_u4_reports.sql` | `report_runs`, `report_exports`, `poc_packages` tables + indexes; explicit `-- +goose Down` drops |
| `internal/store/report_runs.go` | CRUD/list for report runs/exports/poc packages + additive finding/evidence/poc list helpers |
| `internal/report/canonical.go` | Canonical `Document`, `DocumentFinding`, `AttackStep`, `AttackMatrix`, `CleanupRecord`, `Indicator`, mapper from U1 + M5 facts, `ComputeInputHash`, verification-policy gate |
| `internal/report/profile_sections.go` | 4 deterministic profile section compilers + EN/VI localization strings + structured `Block` emission |
| `internal/report/render_profile.go` | Profile Markdown renderer from sections/blocks + narrative injection slot + section metadata |
| `internal/report/validate_profile.go` | Cross-profile grounding validator (IDs/citations/actions/severity/impact/verification gating/redactor secret scan) + narrative repair helper |
| `internal/report/html.go` | Standalone XSS-safe printable HTML renderer from structured `Block`s (no raw HTML, link allowlist, CSP) |
| `internal/report/navigator.go` | Deterministic ATT&CK Navigator layer JSON |
| `internal/report/export_profile.go` | Profile ZIP exporter extending M5 caps/safe paths/determinism + manifest v2 + `ExportApprovalPayload`/`ExportApprovalHash` |
| `internal/report/service.go` | Concrete `report.Service` (`NewService`, `RenderProfileReport`, `PreviewProfileReport`, `CheckFresh`, `EnsureFresh`, `RequestExportApproval`, `ExportReport`) |
| `internal/report/arch_test.go` | Arch test: `internal/report` never imports gateway/providers/agents; rtd wiring has nil Narrator |
| `internal/poc/package.go`, `readme.go`, `manifest.go`, `redact.go`, `check.go` | PoC package builder/validator/preview, README/metadata, secret/PII sanitization, `ExpectedCheck` + `SecurityCheck` evaluator |
| `internal/poc/service.go`, `approval.go`, `replay.go`, `scope.go` | Single concrete `poc.Service` (package build/preview/store/replay), canonical approval request/prepare/consume flow, expected-check replay/evidence/verification, target scope validation |
| `internal/poc/sandbox_executor.go` | Production `poc.Executor` adapter over `sandbox.Manager.RunPOC` (offline lab replica / rtguard in-scope HTTP target, interpreter probe, cleanup) |
| `internal/sandbox/poc.go` | Hardened ephemeral PoC runner (`RunPOC`, `POCInterpreterAvailable`, `SandboxImageRef`, tar uid/gid/mode 0555/0444 `/work/poc`) |
| `internal/engine/report_render.go`, `report_narrator.go`, `poc_replay_job.go` | `report_render` node handler, `ReporterNarrator` adapter for `rtw`, `poc_replay` job in `rtw`; approvals/audit |
| `internal/agents/supervisor.go`, `internal/agents/reporter.go` | `request_report{run_id, profile, language}` schema/interface; profile-aware tool-less Reporter prompt |
| `internal/api/reports_profiles.go`, `poc.go`, `approvals.go` | Profile report render/list/get/preview/export + PoC package/replay APIs; extend shared `POST /api/v1/approvals` handler for `poc_replay`/`report_export` kinds |
| `internal/vault/redactor.go` | Add `BuildRedactor(ctx, st, sealer)` to load active vault secrets + patterns for report/PoC service wiring |
| `web/components/ReportsClient.tsx`, `ReportProfilePanel.tsx`, `POCPackagePanel.tsx`, `SupervisorChat.tsx`, `web/lib/{api.ts,types.ts,apiPaths.mjs,apiPaths.d.mts}`, `web/messages/{en,vi}.json` | Profile/language preview/export UI, PoC package preview/replay approval UI, Supervisor report summary card/link, EN/VI parity |
| `internal/report/u4_e2e_test.go`, `internal/poc/e2e_test.go`, `internal/api/report_poc_security_test.go`, `web/tests/reports-profile.test.mjs`, `web/e2e/reports-poc.spec.ts`, `docs/guides/universal-report-poc-engine.md` | Golden reports, replay/security e2e tests, Node + Playwright/browser verification, operator docs |

---

### Task 1: Report profile domain, `000NN_v2_u4_reports.sql` schema + store

**Files:**
- Create: `internal/domain/report.go`, `internal/store/migrations/000NN_v2_u4_reports.sql`, `internal/store/report_runs.go`
- Test: `internal/store/v2_report_runs_test.go`, `internal/domain/report_test.go`

**Interfaces:**
- `domain.ReportProfile` (`bug_bounty|client_redteam|apt_attack|technical_writeup`) + `Valid()`, constants `ReportProfileBugBounty`, `ReportProfileClientRedteam`, `ReportProfileAPTAttack`, `ReportProfileTechnicalWriteup`; `domain.ReportLanguage` (`en|vi`) + `Valid()`, constants `ReportLanguageEN`, `ReportLanguageVI`; `DefaultReportProfile = bug_bounty`, `DefaultReportLanguage = en`.
- `domain.ReportRun{ID, EngagementID, RunID, Profile, Language, InputHash string; Status ReportRunStatus; ArtifactID string; CreatedAt, UpdatedAt time.Time}`; statuses `pending|rendered|failed` (`ReportRunStatusPending`, `ReportRunStatusRendered`, `ReportRunStatusFailed`).
- `domain.ReportExport{ID, ReportRunID, Format string; ArtifactID, SHA256 string; SizeBytes int64; CreatedAt time.Time}`; formats `zip|md|json|html` + `Valid()`.
- `domain.POCPackage{ID, FindingID, POCID, PackageArtifactID, ManifestSHA256, Entrypoint, Language, Status string; CreatedAt, UpdatedAt time.Time}`; statuses `draft|packaged|verified|invalid` + `Valid()`.
- Store: `CreateReportRun/GetReportRun/ListReportRunsByEngagement/ListReportRunsByRun/ListReportRunsByScope/UpdateReportRunStatus`, `CreateReportExport/ListReportExportsByReportRun/GetLatestReportExport`, `CreatePOCPackage/GetPOCPackage/GetLatestPOCPackageByPOC/ListPOCPackagesByFinding/UpdatePOCPackageStatus`, plus additive `ListEvidenceByEngagement`, `ListPOCRunByPOC`, `ListPOCRunByFinding` only if U1 exposes narrower queries. `ListReportRunsByScope(ctx, EngagementID, RunID, Profile, Language, limit, offset)` deterministic newest-first `(created_at DESC, id DESC)` for API list.
- Migration exact `-- +goose Up`:
```sql
-- +goose Up
CREATE TABLE report_runs (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  profile TEXT NOT NULL,
  language TEXT NOT NULL,
  input_hash TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  artifact_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_report_runs_engagement_created ON report_runs(engagement_id, created_at);
CREATE INDEX idx_report_runs_run ON report_runs(run_id);
CREATE TABLE report_exports (
  id TEXT PRIMARY KEY,
  report_run_id TEXT NOT NULL REFERENCES report_runs(id) ON DELETE CASCADE,
  format TEXT NOT NULL,
  artifact_id TEXT NOT NULL DEFAULT '',
  sha256 TEXT NOT NULL DEFAULT '',
  size_bytes INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX idx_report_exports_report_run_created ON report_exports(report_run_id, created_at);
CREATE TABLE poc_packages (
  id TEXT PRIMARY KEY,
  finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  poc_id TEXT NOT NULL REFERENCES pocs(id) ON DELETE CASCADE,
  package_artifact_id TEXT NOT NULL DEFAULT '',
  manifest_sha256 TEXT NOT NULL DEFAULT '',
  entrypoint TEXT NOT NULL DEFAULT '',
  language TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'draft',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_poc_packages_finding_created ON poc_packages(finding_id, created_at);
```
and exact `-- +goose Down`:
```sql
-- +goose Down
DROP INDEX IF EXISTS idx_poc_packages_finding_created;
DROP TABLE IF EXISTS poc_packages;
DROP INDEX IF EXISTS idx_report_exports_report_run_created;
DROP TABLE IF EXISTS report_exports;
DROP INDEX IF EXISTS idx_report_runs_run;
DROP INDEX IF EXISTS idx_report_runs_engagement_created;
DROP TABLE IF EXISTS report_runs;
```

- [x] **Step 1: Write failing tests** (`internal/domain/report_test.go`, `internal/store/v2_report_runs_test.go`)
```go
func TestReportEnumsAndDefaults(t *testing.T) {
    require.True(t, domain.ReportProfileBugBounty.Valid())
    require.False(t, domain.ReportProfile("pdf").Valid())
    require.True(t, domain.ReportLanguageEN.Valid())
    require.False(t, domain.ReportLanguage("fr").Valid())
}
func TestReportRunExportPackageRoundTrip(t *testing.T) {
    st := newTestStore(t); engID := seedV2Engagement(t, st)
    rr := domain.ReportRun{ID: "rr-1", EngagementID: engID, RunID: "run-1", Profile: domain.ReportProfileBugBounty, Language: domain.ReportLanguageEN, InputHash: "abc", Status: domain.ReportRunStatusPending}
    require.NoError(t, st.CreateReportRun(ctx, rr))
    require.NoError(t, st.UpdateReportRunStatus(ctx, rr.ID, domain.ReportRunStatusRendered, "art-1"))
    got, err := st.GetReportRun(ctx, rr.ID); require.NoError(t, err); require.Equal(t, "art-1", got.ArtifactID)
    ex := domain.ReportExport{ID: "ex-1", ReportRunID: rr.ID, Format: "zip", ArtifactID: "art-z", SHA256: strings.Repeat("a", 64), SizeBytes: 12}
    require.NoError(t, st.CreateReportExport(ctx, ex))
    exs, err := st.ListReportExportsByReportRun(ctx, rr.ID); require.NoError(t, err); require.Len(t, exs, 1)
    require.ErrorIs(t, st.UpdateReportRunStatus(ctx, "missing", domain.ReportRunStatusFailed, ""), store.ErrNotFound)
    /* invalid profile/language/format/status rejected; package round trip draft -> packaged -> verified; list by finding ordered; engagement delete cascade removes runs/exports/packages via cascade chain */
}
func TestU4MigrationUpDown(t *testing.T) {
    /* store.Open applies Up: goose max version matches 000NN_v2_u4_reports.sql; tables report_runs/report_exports/poc_packages + 3 indexes exist.
       Execute the migration's -- +goose Down on a temp copy: tables/indexes dropped, prior M1-M5 tables/data remain; re-open applies Up cleanly. */
}
```
- [x] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/domain ./internal/store -run 'TestReportEnums|TestReportRunExport|TestPOCPackage|TestU4MigrationUpDown' -count=1` → FAIL (types/methods/migration missing).
- [x] **Step 3: Implement**
  - Renumber rule: run `ls internal/store/migrations`; determine next free prefix after all applied migrations and renumber all unexecuted migrations together if required; create `internal/store/migrations/000NN_v2_u4_reports.sql` with the exact Up/Down SQL above (never edit applied `00001`–`00006_m4_kb.sql`).
  - `internal/store/report_runs.go`: use `formatTime`/`parseTime`; validate enums in domain and store; map missing rows to `ErrNotFound`; SQLite `PRAGMA foreign_keys=ON` handled by store; `GetLatestPOCPackageByPOC` orders `(created_at DESC, id DESC)`; return empty lists not nil; bounded list queries.
  - `domain/report.go`: enums/validators/default helpers only; no transport/UI strings.
- [x] **Step 4: Run Docker verification:** `docker compose run --rm gotool go test ./internal/domain ./internal/store -count=1 && docker compose run --rm gotool go test ./... -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .` (gofmt output must be empty).
- [x] **Step 5: Commit** `git add internal/domain/report.go internal/domain/report_test.go internal/store/report_runs.go internal/store/v2_report_runs_test.go internal/store/migrations/000NN_v2_u4_reports.sql && git commit -m "feat(v2-u4): add report profile schema and report run store"`

---

### Task 2: Canonical report document + grounded adapter (U1 findings/evidence/PoCs + M5 case items) + Redactor/verification policy

**Files:**
- Create: `internal/report/canonical.go`, `internal/report/canonical_test.go`
- Modify: `internal/report/build.go` only to export/reuse pure helpers (sanitization/truncation/ledger loading) and extend `Deps`; no M5 output behavior change.

**Interfaces:**
- `report.Deps` gains `Verify *verify.Service` and `Redactor *vault.Redactor`:
```go
type Deps struct {
    Store     *store.Store
    Artifacts *artifacts.Store
    Verify    *verify.Service
    Redactor  *vault.Redactor
    Now       func() time.Time
}
```
Existing M5 `BuildRunReport`/`ExportRunZIP`/`ExportEngagementZIP` keep legacy behavior/tests (nil Verify/Redactor tolerated there; `BuildDocument`, `ExportProfileZIP`, `ValidateDocument`, `ValidateProfileRendered`, `report.Service` require non-nil Verify/Redactor and return `report.ErrRedactorRequired`/`ErrVerifyRequired` fail-closed).
- `const DocumentVersion = 2`.
- `type Document struct { Version int; GeneratedAt time.Time; Profile domain.ReportProfile; EngagementID, RunID string; Environment, EngagementProfile string; InputHash string; Scope ScopeSection; Findings []DocumentFinding; Actions []ActionRecord; AttackSteps []AttackStep; AttackMatrix AttackMatrix; PersistenceTimeline []ActionRecord; PersistenceNotPerformed bool; Cleanup []CleanupRecord; Indicators []Indicator; Graph GraphSection; Appendix AppendixSection; Provenance ProvenanceInfo; Warnings []string }`.
- `type DocumentFinding struct { ID string \`json:"id"\`; Canonical bool; SourceID string; SourceKind string ("finding"|"case_item"); Title, Severity, CVSSVector string; CVSSScore *float64; Category string; CWEIDs, CVEIDs, ATTACKTechniques, AffectedAssets []string; Summary, Impact, Remediation, Detection, RootCause, Reasoning string; VerificationStatus, Confidence, ProvenanceAgent, ProvenanceNode string; Evidence []EvidenceRef; POC *POCRef; ReproductionSteps []string; Verification *VerificationRecord; AppendixReason string }`.
- `type VerificationRecord struct { Status string; POCID string; POCRunID string; VerificationHash string; Mode string; Result string; EvidenceID string; VerifiedAt *time.Time; OperatorOverride bool; Reason string; VerificationPolicy string; RequiredReplays int; PassingLabReplays int }`.
- `type AttackStep struct { ID, RunID string; Timestamp time.Time; Tactic, TechniqueID, TechniqueName, Platform, Target, Outcome, EvidenceRef string }`.
- `type AttackMatrix struct { Tactics []string; Techniques []TechniqueCoverage }`; `TechniqueCoverage{TechniqueID, TechniqueName string; Tactics []string; Steps int; Outcome string; EvidenceIDs []string}`.
- `type CleanupRecord struct { ID, Kind, TargetRef, Status, ResultArtifactID string; AttestationJSON string; CreatedAt, UpdatedAt time.Time }` (sanitized, no command secrets).
- `type Indicator struct { Type, Value, SourceEvidenceID, Confidence string }` (only grounded values from evidence metadata/attack steps; bounded; redacted).
- `type BuildDocumentOptions struct { EngagementID, RunID string; Profile domain.ReportProfile; IncludeUnverified bool }`.
- `func BuildDocument(ctx context.Context, deps Deps, opts BuildDocumentOptions) (*Document, *Ledger, error)` — requires non-nil `deps.Store`, `deps.Verify`, `deps.Redactor`; `func (d *Document) ComputeInputHash() (string, error)` (canonical JSON excluding `GeneratedAt`/`InputHash`/`Warnings`).
- Mapping rules (deterministic, documented in code comments):
  - Canonical `findings` for engagement/run are authoritative; canonical `evidence` linked by `finding_id` (and engagement-level evidence by ID when referenced) maps to `EvidenceRef`; canonical `pocs` + matching `poc_runs` map to `POCRef`/`VerificationRecord`; legacy M5 case-item findings are adapted with `Canonical=false` and deduped only when they reference the same canonical finding ID/source artifact; no double counting.
  - **Verification gate (both policies):** canonical finding appears in main sections only when `finding.Status == verified` AND latest matching `pocs` row has `status == verified` AND `pocs.verification_hash` matches recomputed `sha256(pocID + scriptArtifactID + expectedCheckJSON)` (identical to U1 formula; cross-package test asserts equality with `verify.Service.RecordPOCRun` result) AND `passingLabReplays >= requiredReplays` where `requiredReplays = deps.Verify.RequiredLabReplays(finding)` (standard: `max(1, MinLabReplays)`; research_repro: `max(2, ...)`), and `passingLabReplays` counts only `poc_runs` with `result==pass && mode==lab_replica` matching the same `poc_id` and canonical replay identity; `in_scope_target` runs never count. If a finding is stored verified but passes are insufficient under current policy, it goes to appendix with `AppendixReason="insufficient_lab_replays"`; other appendix reasons are `unverified`, `candidate`, `rejected`, `poc_not_replayed`. Legacy case-item verified follows M5 rule (`caseVerified`).
  - Actions/exploits from stored `tool_invocations` and events (reuse M5 builder logic); AttackSteps from U1 `attack_steps` (deduped, ordered timestamp/ID) plus findings' `attack_technique_ids_json`; cleanup from U1 `cleanup_actions`; persistence from `persistence_items`/attack steps/event markers, else `PersistenceNotPerformed=true`; indicators only from stored evidence metadata or fields (never invented extraction from prose).
  - Scope/policy from stored engagement + scope rules; graph via M5 graph loader; citations via M5 KB/CVE citation builder (http/https only, stored metadata).
  - Severity validation: allowed set only; CVSS only if a stored finding/evidence metadata JSON contains a valid `cvss_vector` (CVSS v3.1 metric syntax check) with optional `cvss_score` in 0..10; otherwise omitted (no computed/fabricated scores).
  - Every untrusted text field passes `sanitizeInline`/`sanitizeMultiline` and length caps from M5; then `deps.Redactor.RedactString` before it enters `Document`; deterministic sort order by timestamp then ID; if the redactor would still change any serialized document field during final scan, return `ErrRedactionLeak` fail-closed.

- [x] **Step 1: Write failing tests** (`internal/report/canonical_test.go`, real SQLite store + artifacts + seeded U1 rows, redactor with exact secret `vb = vault.NewRedactor(); vb.AddSecret("Sup3rSecret!")`)
```go
func TestBuildDocumentMergesCanonicalAndLegacyWithGate(t *testing.T) {
    /* seed engagement/run + U1 finding verified with lab_replica pass + matching verification_hash and script artifact;
       another canonical finding with only in_scope_target pass; one legacy M5 verified case item; one rejected canonical.
       BuildDocument bug_bounty -> verified main has canonical+legacy once (no dup), appendix has unverified/rejected with reasons,
       verification record grounded, evidence/poc refs exist, actions only from stored invocations/events, input_hash stable across calls. */
}
func TestBuildDocumentVerificationPoliciesZeroOneTwoPasses(t *testing.T) {
    /* standard finding with MinLabReplays=1: 0 pass -> appendix (no main), 1 in_scope_target -> appendix, 1 lab_replica pass -> main;
       standard finding with MinLabReplays=2: 1 lab_replica pass -> appendix insufficient_lab_replays, 2 matching lab_replica passes -> main;
       research_repro finding with MinLabReplays=1: 0/1 lab_replica pass -> appendix insufficient_lab_replays; 2 matching lab_replica passes -> main;
       mismatched verification hash or non-matching expected check never counts. */
}
func TestBuildDocumentNoFabricatedPersistenceAndCVSS(t *testing.T) {
    /* no persistence rows -> PersistenceNotPerformed true;
       finding metadata with cvss_vector "CVSS:3.1/AV:N/..." + score stored -> populated;
       finding without vector -> CVSSScore nil/CVSSVector ""; invalid vector ignored + warning. */
}
func TestBuildDocumentRedactsVaultExactSecretAndInputHash(t *testing.T) {
    /* finding title/evidence/actions contain exact "Sup3rSecret!" + bearer/cookie/email/phone ->
       every Document string field and serialized JSON has no exact secret/cookie bearer value and no secret patterns; placeholder present;
       serialize doc, validate RedactString on JSON unchanged; changing stored status/evidence/attack step changes InputHash;
       GeneratedAt change alone keeps InputHash; missing Redactor or Verify -> ErrRedactorRequired/ErrVerifyRequired. */
}
```
- [x] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/report -run 'TestBuildDocument' -count=1` → FAIL.
- [x] **Step 3: Implement** `canonical.go`: use `store` helpers, `verify.Service` (`RequiredLabReplays`, `RecordPOCRun` for cross-package hash equality test), `vault.Redactor`; reuse M5 `sanitizeInline`/`sanitizeMultiline`/ledger helpers; no new method on `internal/verify`; keep all M5 tests green; bounded caps on every list and string; cross-package test seeds U1 `RecordPOCRun` and asserts `report` recomputed verification hash equals stored `pocs.verification_hash`; arch note: `report` package imports no gateway/providers/agents.
- [x] **Step 4: Run Docker verification:** `docker compose run --rm gotool go test ./internal/report -count=1 && docker compose run --rm gotool go test ./... -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [x] **Step 5: Commit** `git add internal/report/canonical.go internal/report/canonical_test.go internal/report/build.go && git commit -m "feat(v2-u4): add canonical grounded report document adapter with verification policies and redaction"`

---

### Task 3: Four report profiles — deterministic sections, structured blocks + EN/VI localization

**Files:**
- Create: `internal/report/profile_sections.go`, `internal/report/render_profile.go`, `internal/report/profile_render_test.go`

**Interfaces:**
- Structured blocks used by both Markdown and HTML:
```go
type BlockKind string
const (
    BlockHeading BlockKind = "heading"
    BlockParagraph BlockKind = "paragraph"
    BlockList BlockKind = "list"
    BlockCode BlockKind = "code"
    BlockTable BlockKind = "table"
    BlockLink BlockKind = "link"
)
type Block struct {
    Kind BlockKind
    Level int
    Text string
    Items []string
    Rows [][]string
    Href string
    LinkText string
}
type ProfileSection struct { ID string; Heading string; Markdown string; Blocks []Block; GroundedIDs []string }
type RenderedReport struct {
    Profile domain.ReportProfile
    Language string
    Markdown string
    Sections []ProfileSection
    HeadingOrder []string
    Blocks []Block
    Narrative string
    NarrativeDropped bool
    RepairAttempts int
    Summary string
}
```
- `func ProfileHeadings(profile domain.ReportProfile, lang string) []string` — exact hardcoded EN/VI headings per profile:
  - `bug_bounty`: `Title`, `Severity & CVSS`, `Affected Asset`, `Summary`, `Steps to Reproduce`, `PoC Script`, `Impact`, `Evidence`, `Remediation`, `References`.
  - `client_redteam`: `Executive Summary`, `Scope & Authorization`, `Methodology`, `Recon & Attack Surface`, `Findings`, `Exploitation Results`, `Persistence & Evasion Timeline`, `Impact, Remediation & Detection`, `Attack Graph Snapshot`, `Appendix`.
  - `apt_attack`: `ATT&CK Matrix Coverage`, `Attack Timeline`, `Persistence & Evasion`, `Cleanup & Rollback Attestation`, `Detection Opportunities`, `Indicators`, `Environment & Scope`, `Appendix`.
  - `technical_writeup`: `Root Cause`, `Exploitation Reasoning`, `PoC Walkthrough`, `Fix & Remediation`, `Verification & Reproducibility`, `References`.
  - Vietnamese equivalents hardcoded in the same table (no UI i18n dependency); headings include localized suffix note where required (`not performed` phrase must still appear verbatim inside persistence/apt sections, matching M5 validation convention).
- `func RenderProfile(doc *Document, lang string) (RenderedReport, error)`; `func RenderProfileMarkdown(doc *Document, lang string) (string, error)`. `Markdown` is generated deterministically from the same `Blocks` (heading levels `##`, numbered lists, fenced code escaped without closing-fence injection, pipe tables escaped, links only grounded `http|https` citations with link text); `Sections` preserves heading order and `GroundedIDs`.
- Deterministic content rules:
  - only `doc.Findings` with verified status in main; appendix renders unverified/candidate/rejected with `AppendixReason`; no raw untrusted HTML; all list items numbered for reproducible steps; bug bounty includes one-command PoC reference (`poc/<finding-id>/...`, never inline secret) and curl/HTTP excerpt only from a stored verified `.http`/curl artifact with secrets redacted by placeholder; CVSS line only when grounded (else `CVSS not recorded`); technical writeup uses short plain-language paragraphs, glossary note for acronyms present in doc; APT renders matrix coverage from `AttackMatrix`, timeline rows from stored steps, cleanup status/attestation from `Cleanup`, environment explicitly `lab|production` from stored engagement, indicators only grounded; client red team includes methodology from stored tool invocations/attack steps (else `not recorded`), recon/graph/actions from `Document`.
  - All prose escapes/neutralizes Markdown metacharacters and raw HTML; untrusted URLs are not auto-linked unless grounded citation; length caps reused.
- [x] **Step 1: Write failing tests** (`internal/report/profile_render_test.go`)
```go
func TestProfileHeadingsENVIParity(t *testing.T) {
    /* for all 4 profiles: EN and VI renderings contain exactly ProfileHeadings in order; every heading unique;
       no UI locale input needed; EN headings differ from VI headings (translated); client_redteam includes Methodology; all headings have matching Blocks. */
}
func TestRenderProfilesOnlyVerifiedMainAndDeterministic(t *testing.T) {
    /* fixture with verified/unverified canonical + legacy findings, actions, attack steps, cleanup, PoC:
       bug_bounty has numbered steps, severity, impact, evidence, references, poc path for verified only;
       client_redteam includes methodology/scope/findings/exploitation/persistence/impact/graph/appendix;
       apt_attack lists technique IDs/timeline/cleanup attestation/environment lab;
       technical_writeup has root cause/reasoning/walkthrough/fix; unverified ID absent from main;
       render twice with same doc -> byte identical Markdown and deep-equal Blocks; empty engagement -> valid profiles with "not performed" where applicable. */
}
func TestRenderProfileNeutralizesUntrustedMarkdownAndBlocks(t *testing.T) {
    /* finding title/evidence excerpt with "<script>", "[x](javascript:...)", "```" fences, fake headings, secret ->
       output has no raw HTML/script/javascript link/heading injection, redaction placeholder present, bounded;
       Blocks contain only allowlisted BlockKind values and escaped text values, links only grounded http/https. */
}
```
- [x] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/report -run 'TestProfileHeadings|TestRenderProfiles|TestRenderProfileNeutralizes' -count=1` → FAIL.
- [x] **Step 3: Implement** `profile_sections.go`/`render_profile.go`: section compilers consume only `Document` fields; no map iteration; reuse M5 `sanitizeInline`/`sanitizeMultiline`; emit `Blocks` and Markdown from the same values; add `ProfileHeadings` table; narrative hook slot `BlockParagraph` inserted only after validation (Task 4/8); Markdown renderer escapes code fences and links; `RenderedReport.Summary` deterministic short summary.
- [x] **Step 4: Run Docker verification:** `docker compose run --rm gotool go test ./internal/report -run 'TestProfile|TestRenderProfile' -count=1 && docker compose run --rm gotool go test ./... -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [x] **Step 5: Commit** `git add internal/report/profile_sections.go internal/report/render_profile.go internal/report/profile_render_test.go && git commit -m "feat(v2-u4): add deterministic report profiles with structured blocks and EN/VI localization"`

---

### Task 4: Cross-profile grounding validator, severity/impact rules, verification gating + narrative repair/fallback

**Files:**
- Create: `internal/report/validate_profile.go`, `internal/report/validate_profile_test.go`
- Modify: `internal/report/validate.go` (additive ledger helpers only), `internal/agents/reporter.go`, `internal/agents/agents_test.go` (profile-aware narrative prompt; no tools; nonce-wrapped digests/validation errors).

**Interfaces:**
- `func ValidateDocument(doc *Document, ledger *Ledger, redactor *vault.Redactor) []error`; `func ValidateProfileRendered(rr RenderedReport, doc *Document, ledger *Ledger, redactor *vault.Redactor) []error`. Require non-nil redactor (return error `ErrRedactorRequired`); secret scanner checks `redactor.RedactString(text) != text` for Markdown/Blocks/narrative plus secret/PII patterns; never echoes raw secret text in errors.
- Rules (fail-closed, collect all errors deterministically):
  - Profile/language allowed; rendered headings exactly `ProfileHeadings` in order, no extra/duplicate top-level headings; Markdown size cap; every `Block` kind allowlisted with valid fields; no raw HTML tags/script/style/event handlers/`javascript:`/`data:` links; link `Href` only grounded `http|https`.
  - Every finding/evidence/action/attack step/cleanup/indicator/PoC/citation reference exists in ledger and matches stored metadata; no unknown UUID/artifact/invocation/event/citation/technique; URLs only grounded http/https; CVE format `CVE-\d{4}-\d{4,}` and grounded; ATT&CK id format `T\d{4}` or `T\d{4}\.\d{3}` and present in stored `attack_steps`/finding technique IDs; CWE format `CWE-\d+` and grounded.
  - Verification gating: verified-only main; unverified/candidate/rejected only appendix with non-empty reason; PoC package/replay section only for verified finding with passing `lab_replica` run(s) meeting policy required replays and matching verification hash; `PersistenceNotPerformed` requires exact `not performed` phrase in persistence/APT section; APT environment matches stored engagement environment; cleanup records match stored `cleanup_actions` statuses (no marking failed/pending as done); bug bounty required fields non-empty for verified findings (title, severity, affected asset, summary, >=1 reproduction step, impact, remediation, evidence, references may be empty only when no stored citations).
  - Severity/impact rules: allowed severity set and match stored canonical severity; high/critical verified findings require non-empty grounded impact + remediation; CVSS present only with stored valid vector; narrative cannot introduce new severity/CVSS/IDs/URLs/actions.
  - Secret/PII safety: no vault-exact secret (redactor output unchanged), no secret regex patterns, no `Authorization`/`Cookie` header values, no untrusted raw HTML.
- Narrative policy (authoritative, no silent drops): `type NarrativeRequest struct { EngagementID, RunID string; Profile domain.ReportProfile; Language string; Digest string; ValidationErrors []string; Attempt int }`; `type NarrativeResult struct { Narrative string; Summary string }`; `type NarrativeFunc func(ctx context.Context, req NarrativeRequest) (NarrativeResult, error)`.
  - `func RenderWithRepair(ctx context.Context, doc *Document, lang string, narrate NarrativeFunc, maxRepairs int) (RenderedReport, NarrativeStatus, error)` where `type NarrativeStatus struct { Requested bool; Included bool; Dropped bool; Attempts int; Reason string }` and `maxRepairs` is capped at 2 (default 2).
  - Deterministic document/profile validation failure is never repaired: return `ErrReportValidationFailed`, do not publish/persist any artifact.
  - When narrative is requested (`RequireNarrative=true`): call `narrate`; validate narrative with `ValidateNarrative` + render into the profile's narrative slot + `ValidateProfileRendered`; on validation failure retry up to `maxRepairs=2` (total attempts ≤3) passing sanitized validation error codes/text (no secrets/content) in `NarrativeRequest.ValidationErrors`; if the final attempt is still invalid or narrator returns an error, discard the narrative, render validated deterministic report, set `NarrativeStatus{Dropped:true, Attempts:n, Reason:"grounding_validation_failed"|"narrator_error"}`, add deterministic warning `narrative dropped: ...; deterministic fallback`, and return `NarrativeStatus` so caller appends event `report_narrative_dropped` (explicit deterministic fallback, never silent, never publish invalid narrative). When `RequireNarrative=false` or `narrate == nil`, deterministic-only with `NarrativeStatus{Requested:false}`; if `RequireNarrative=true && narrate == nil`, return `ErrNarratorUnavailable` before any persistence.
- `agents.ReporterRequest` adds `Profile domain.ReportProfile`, `SectionDigest string`, `ValidationErrors []string`; reporter prompt includes profile section outline, plain-text constraints (no headings/HTML/URLs/UUIDs/CVEs), nonce-wrapped digest and validation errors; Reporter stays tool-less; `Language` en/vi; `Reporter` prompt never placed in system prompt.
- [x] **Step 1: Write failing tests** (`internal/report/validate_profile_test.go`, plus `internal/agents/agents_test.go` additions)
```go
func TestValidateProfileRejectsGroundingTampers(t *testing.T) {
    /* build valid doc + rendered all profiles; table of mutations each must fail:
       unknown evidence ID, fabricated citation URL, fabricated event seq, finding status downgraded/upgraded,
       unverified finding moved to main, severity inflated, CVSS added without stored vector, technique not grounded,
       cleanup marked done when stored failed, APT env mismatch, missing "not performed", secret pattern in evidence,
       vault exact secret via redactor, raw <script>/javascript: link, duplicate/reordered heading, unknown BlockKind,
       BlockLink with data:/javascript: href. */
}
func TestNarrativeRepairMaxTwoThenDeterministicFallback(t *testing.T) {
    /* fake narrator returns ungrounded narrative twice; third returns valid grounded narrative -> success Included=true Attempts=3 Dropped=false;
       always bad or narrator error -> success Dropped=true Reason set, deterministic Markdown unchanged by narrative text, Attempts<=3;
       RequireNarrative=true with nil narrator -> ErrNarratorUnavailable; deterministic validation error not repairable and no artifact. */
}
```
- [x] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/report ./internal/agents -run 'TestValidateProfile|TestNarrativeRepair|TestReporterProfilePrompt' -count=1` → FAIL.
- [x] **Step 3: Implement** validator reusing `Ledger` sets + canonical ID sets returned by `BuildDocument`; validate against redactor; sanitize validation error messages (codes/paths/IDs only, no raw content/secrets); implement `RenderWithRepair` and narrative prompt fields; agent tests assert profile outline present, validation errors wrapped in nonce, no tools, secret redaction.
- [x] **Step 4: Run Docker verification:** `docker compose run --rm gotool go test ./internal/report ./internal/agents -run 'TestValidateProfile|TestNarrative|TestReporter' -count=1 && docker compose run --rm gotool go test ./... -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [x] **Step 5: Commit** `git add internal/report/validate_profile.go internal/report/validate_profile_test.go internal/report/validate.go internal/agents/reporter.go internal/agents/agents_test.go && git commit -m "feat(v2-u4): add grounding validator, narrative repair/fallback and profile Reporter prompt"`

---

### Task 5: `internal/poc` package builder, expected-check/SecurityCheck, redaction/preview, manifests/hashes

**Files:**
- Create: `internal/poc/package.go`, `internal/poc/readme.go`, `internal/poc/manifest.go`, `internal/poc/redact.go`, `internal/poc/check.go`, tests `package_test.go`, `readme_test.go`, `redact_test.go`, `check_test.go`

**Interfaces:**
- `type ExpectedCheck struct { Kind string \`json:"kind"\`; Value string \`json:"value"\`; StatusCode int \`json:"status_code,omitempty"\`; JSONPath string \`json:"json_path,omitempty"\`; Description string \`json:"description"\` }` — exactly one kind per package: `marker` (Value non-empty ≤200, exact case-sensitive substring of stdout+stderr, no regex), `status` (Value decimal exit code `0`..`255`), `http_status` (StatusCode 100..599, `Value` empty), `json_path` (JSONPath simple dotted path `$.a.b` ≤8 segments alphanumeric/underscore keys, Value expected string representation of string/number/bool). Matches U1 `pocs.expected_check_json`; no combined kind. `func ValidateExpectedCheck(ec ExpectedCheck) error`.
- Concrete combined `SecurityCheck` evaluator (single expected check PLUS safety invariants, all explicit inputs, balanced AND semantics, no OR loopholes):
```go
type SecurityCheckInput struct {
    ExpectedCheck ExpectedCheck
    Stdout, Stderr []byte
    ExitCode int
    HTTPStatus int
    ContainerCleaned bool
    CleanStateVerified bool
    ScopeVerified bool
    MaxOutputBytes int64
}
type SecurityCheckResult struct {
    Passed bool
    ExpectedMatched bool
    StatusMatched bool
    JSONPathMatched bool
    HTTPStatusMatched bool
    SafetyPassed bool
    Reasons []string
}
func SecurityCheck(ctx context.Context, in SecurityCheckInput) (SecurityCheckResult, error)
```
Behavior: reject nil/cancelled ctx, invalid ExpectedCheck, output >256 KiB each (`MaxOutputBytes` default 256 KiB), negative exit code; evaluate exact kind: `marker` substring in bounded raw stdout+stderr; `status` compare exit code to parsed decimal `Value`; `http_status` compare `HTTPStatus` (sandbox-reported; 0 fails) to `StatusCode`; `json_path` decode bounded stdout JSON with `UseNumber`, walk dotted path, compare string/number/bool string value to `Value`, reject arrays/missing/extra path; `SafetyPassed = ContainerCleaned && CleanStateVerified && ScopeVerified`; `Passed = ExpectedMatched && SafetyPassed`; `Reasons` uses fixed codes only (`expected_mismatch`, `json_path_missing`, `cleanup_not_verified`, `clean_state_not_verified`, `scope_not_verified`, `invalid_input`, `output_too_large`) never output content/secrets; returns error on invalid input/cancel; tests all 4 kinds pass/fail, each safety flag false fails even when expected matches, missing JSON path, invalid type/path, oversized/cancelled ctx.
- `type PackageFile struct { Path string; Role string ("entrypoint"|"readme"|"metadata"|"requirements"|"fixture"|"config"); MediaType string; Data []byte; SHA256 string; Size int64; Redacted bool }`.
- `type Package struct { SchemaVersion int; FindingID, POCID, Title, Language, Entrypoint, Interpreter string; Files []PackageFile; Manifest Manifest; ManifestSHA256 string; VerificationHash string; Status string; Warnings []string }`.
- `type Manifest struct { SchemaVersion int; FindingID, POCID, Title string; Language, Entrypoint, Interpreter string; ExpectedCheck ExpectedCheck; VerificationHash string; RequiredTools []string; NetworkMode string; Cleanup string; LicenseNote string; Files []ManifestFile; SHA256 string \`json:"sha256"\`; Size int64 \`json:"size"\`; CreatedAt time.Time \`json:"created_at"\` }` — `CreatedAt` is deterministic: derived from stored `pocs.created_at` (U1 POC row; zero time rejected), never wall clock; two builds with same stored rows/time produce byte-identical manifest. `ManifestFile{Path, Role, MediaType, SHA256 string; Size int64; Redacted bool}`.
- Supported languages exact: `python` → entrypoint `poc.py`, interpreter `python3`; `bash` → `poc.sh`, `bash`; `http` → `poc.http` curl config, `curl`; any other (`other`) returns `ErrUnsupportedLanguage` (documented limitation; no fake execution). `NetworkMode` values `offline|in_scope_target`; manifest records `RequiredTools`, `Cleanup`, `LicenseNote`, placeholders `<TARGET>`/`<TOKEN>` only, no secrets.
- `type BuildInput struct { EngagementID, RunID, FindingID, POCID string; ExistingReadme []byte; ConfigPlaceholders []string; RedactPII bool }`.
- `type BuildDeps struct { Store *store.Store; Artifacts *artifacts.Store; Redactor *vault.Redactor; Now func() time.Time }` (require non-nil Redactor; return `ErrRedactorRequired` without it).
- `func BuildPackage(ctx context.Context, deps BuildDeps, in BuildInput) (*Package, error)`:
  - Requires finding status `verified` (canonical gate; unverified/candidate/rejected returns `ErrFindingNotVerified`), stored `pocs` row with script artifact + valid expected check + supported language + matching entrypoint/interpreter; script artifact bytes read via `artifacts.Store.Read` with bounds; never executes content; file caps (per-file 256 KiB entrypoint/README, total 1 MiB) and safe names; reject NUL/binary in text scripts.
  - Deterministic README template (1-paragraph explanation, Prerequisites, one-line Run command with placeholders `<TARGET>`/`<TOKEN>`, Expected output/marker, Safety & Cleanup, License note); include `requirements.txt` only if declared by PoC metadata (validated package names `[A-Za-z0-9._-]+`); config placeholder template (no secrets); `metadata.json` manifest.
  - **Redaction/sanitization:** `func Sanitize(data []byte, redactor *vault.Redactor, opts SanitizeOptions) (SanitizeResult, error)` requires non-nil redactor; applies `redactor.RedactBytes` + regex removers for `Authorization: Bearer ...`, `Cookie:`, `Set-Cookie:`, `password=`, API keys (`sk-`, `AKIA`, `ghp_`, `eyJ` JWTs), private key blocks (`-----BEGIN ... PRIVATE KEY-----`), optional PII emails/phones replaced with placeholders (`<REDACTED_SECRET>`, `<TARGET>`, `<USER_EMAIL>`, `[REDACTED]`); counts redactions; rewrites secret in entrypoint to placeholder and records warning; missing required placeholder returns validation warning/error. `type SanitizeOptions struct { RedactPII bool; Placeholders map[string]string }`; `SanitizeResult{Data []byte; RedactionCount int; Warnings []string}`.
  - `func Preview(pkg *Package) PreviewView`; `type PreviewView struct { FindingID, POCID, PackageID, Status, Language, Entrypoint, Interpreter string; ManifestSHA256, VerificationHash, LicenseNote string; Files []PreviewFile; RedactionCount int; Warnings []string }`; `PreviewFile{Path, Role, MediaType, SHA256 string; Size int64; Redacted, Truncated bool; Excerpt string}` returns metadata + redacted file excerpts (≤4 KiB/file, total ≤32 KiB), never full raw script/secrets.
  - `func ValidatePackage(pkg *Package, ledger *ValidateLedger, redactor *vault.Redactor) []error`: path/size/charset, no `..`/absolute/NUL, single entrypoint matching language, expected check valid, verification hash present and matches U1 formula, manifest hashes match bytes, `redactor.RedactString(content) == content` for every file (no exact vault secret), secret/PII patterns absent, README has run command/expected marker/safety, verification gating.
  - `func PlanPackageArtifact(pkg *Package) ([]byte, error)` returns canonical `Manifest` JSON bytes (`metadata.json`) deterministically sorted; `ManifestSHA256 = sha256(metadata.json)`; `StorePackage` in Task 6 stores each redacted package file + bundle artifact and `poc_packages` row.
- [x] **Step 1: Write failing tests**
```go
func TestBuildPackageForVerifiedFindingRedactsSecrets(t *testing.T) {
    /* redactor with exact "Sup3rSecret!"; seed verified finding + poc with script artifact containing Authorization Bearer sk-..., Cookie, exact vault secret, email, password; expected check marker;
       BuildPackage -> files README.md/poc.py/metadata.json/requirements only when declared; no exact secret/email/bearer/cookie in any file or preview;
       placeholders present; manifest hashes match file bytes; verification_hash matches U1 formula; manifest CreatedAt == poc.CreatedAt and two builds byte-identical;
       preview truncated + redaction markers; unverified finding -> ErrFindingNotVerified; invalid expected check -> error; nil redactor -> ErrRedactorRequired; language other -> ErrUnsupportedLanguage. */
}
func TestPackagePathSafetyAndCaps(t *testing.T) {
    /* oversized script rejected; binary/NUL rejected; weird finding id sanitized; manifest deterministic across two builds with fixed timestamps. */
}
func TestSecurityCheckKindsAndSafetyInvariants(t *testing.T) {
    /* marker/status/http_status/json_path pass/fail; json path nested, missing, wrong type; each safety flag false -> Passed=false even when expected matched;
       invalid ExpectedCheck/oversized/cancelled ctx -> error; Reasons fixed codes no secret content. */
}
```
- [x] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/poc -count=1` → FAIL.
- [x] **Step 3: Implement** package/readme/manifest/redact/check using `store`, `artifacts`, U1 hash formula (same cross-package equality test), `vault.Redactor`, `domain.Finding/POC`; all errors sanitized sentinels; no network/sandbox/execution calls.
- [x] **Step 4: Run Docker verification:** `docker compose run --rm gotool go test ./internal/poc -count=1 && docker compose run --rm gotool go test ./... -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [x] **Step 5: Commit** `git add internal/poc && git commit -m "feat(v2-u4): add sanitized reproducible PoC package builder and SecurityCheck evaluator"`

---

### Task 6: Concrete `poc.Service` — shared approval flow (`poc_replay`), clean-state replay, production sandbox executor

**Files:**
- Create: `internal/poc/service.go`, `internal/poc/approval.go`, `internal/poc/replay.go`, `internal/poc/scope.go`, `internal/poc/sandbox_executor.go`, `internal/sandbox/poc.go`
- Modify: `internal/sandbox/manager.go` (add `SandboxImageRef() string` getter only; no duplicate sandbox paths)
- Test: `internal/poc/service_test.go`, `internal/poc/approval_test.go`, `internal/poc/replay_test.go`, `internal/poc/sandbox_executor_test.go`, `internal/sandbox/poc_test.go`, `internal/sandbox/poc_integration_test.go`

**Interfaces:**
- Single concrete service (no separate replay service type; U5/U2 callers use `*poc.Service`):
```go
type Service struct {
    Store *store.Store
    Artifacts *artifacts.Store
    Verify *verify.Service
    Redactor *vault.Redactor
    Approvals *approval.Service
    Executor Executor
    Scope ScopeValidator
    Now func() time.Time
    DefaultTimeout time.Duration
    SandboxImageRef string
}
type ServiceDeps struct { Store *store.Store; Artifacts *artifacts.Store; Verify *verify.Service; Redactor *vault.Redactor; Approvals *approval.Service; Executor Executor; Scope ScopeValidator; Now func() time.Time; DefaultTimeout time.Duration; SandboxImageRef string }
func NewService(deps ServiceDeps) (*Service, error)
func (s *Service) BuildPackage(ctx context.Context, in BuildInput) (*Package, error)
func (s *Service) StorePackage(ctx context.Context, pkg *Package) (*domain.POCPackage, error)
func (s *Service) BuildStorePackage(ctx context.Context, in BuildInput) (*Package, domain.POCPackage, PreviewView, error)
func (s *Service) PreviewPackage(ctx context.Context, pocID string) (PreviewView, error)
func (s *Service) RequestReplayApproval(ctx context.Context, req ReplayApprovalRequest) (*domain.Approval, error)
func (s *Service) PrepareReplay(ctx context.Context, req ReplayRequest) (ReplayPlan, error)
func (s *Service) ConsumeReplayApproval(ctx context.Context, plan ReplayPlan, replayRequestID string) (domain.Approval, error)
func (s *Service) Replay(ctx context.Context, req ReplayRequest) (domain.POCRun, error)
```
`NewService` requires non-nil Store/Artifacts/Verify/Redactor/Approvals (errors `ErrStoreRequired`, `ErrArtifactsRequired`, `ErrVerifyRequired`, `ErrRedactorRequired`, `ErrApprovalsRequired`), defaults `DefaultTimeout=120s`, `Now=time.Now`, `SandboxImageRef="pwnix-sandbox-web:local"`; Executor/Scope are allowed nil at construction for rtd package/preview use and every execution path that needs them fails closed (`ErrExecutorUnavailable`, `ErrScopeUnavailable`).
- Storage: `StorePackage(ctx, pkg)` validates package (`ValidatePackage` with redactor/ledger), puts each redacted package file artifact via `artifacts.Store.Put` (trust `derived`, media types), builds deterministic `PackageBundle{SchemaVersion:1, Manifest Manifest, ManifestSHA256 string, Files []PackageBundleFile{Path, Role, MediaType, ArtifactID, SHA256, Size}}`, puts bundle artifact, creates `poc_packages` row (`status:"packaged"`, `package_artifact_id`, `manifest_sha256`, `entrypoint`, `language`) via `store.CreatePOCPackage`; no execution. `PreviewPackage` loads latest `poc_packages` row by POC ID + manifest/bundle artifacts, returns redacted bounded `PreviewView`; `ErrPackageNotFound` if absent.
- Canonical approval payloads (canonical JSON via `policy.CanonicalApprovalHash`, no concatenation):
```go
type ReplayApprovalPayload struct {
    Kind string `json:"kind"` // "poc_replay"
    EngagementID, RunID, FindingID, POCID, PackageID, PackageArtifactID string
    ManifestSHA256, Entrypoint, Interpreter string
    Args []string
    Mode, TargetRef string
    TimeoutSeconds int
    SandboxImageRef string
}
func ReplayApprovalHash(p ReplayApprovalPayload) (string, error) // policy.CanonicalApprovalHash(string(domain.ApprovalKindPOCReplay), p)
type ReplayApprovalRequest struct {
    EngagementID, RunID, NodeID, FindingID, POCID, PackageID string
    Mode domain.POCRunMode
    Interpreter string
    Args []string
    TargetRef string
    Timeout time.Duration
}
type ReplayRequest struct {
    EngagementID, RunID, NodeID, FindingID, POCID, PackageID string
    Mode domain.POCRunMode
    Interpreter string
    Args []string
    TargetRef string
    Timeout time.Duration
    ApprovalID, ApprovalHash, ReplayRequestID string
}
type ReplayPlan struct {
    Request ReplayRequest
    Payload ReplayApprovalPayload
    ApprovalHash string
    Approval domain.Approval
    Finding domain.Finding
    POC domain.POC
    Package domain.POCPackage
    PackageFiles map[string][]byte // relative safe paths -> redacted bytes
    ExpectedCheck ExpectedCheck
    Manifest Manifest
}
```
- Shared approval flow exact:
  - `RequestReplayApproval`: load finding/poc/latest (or requested) package; validate finding/poc/poc package + expected check + manifest hash + mode/interpreter/args/target/timeout; reject args containing NUL/newlines, >10 args, >512 chars each, or secret patterns/redactor hits (`ErrArgsContainSecret`); for `in_scope_target` validate target scope now (`s.Scope.Validate`); build payload with `SandboxImageRef = s.sandboxImageRef()` (configured `poc.Service` field `SandboxImageRef string`, default `"pwnix-sandbox-web:local"` set from sandbox manager by wiring; included in payload), compute `hash := ReplayApprovalHash(payload)`, call U1 `s.Approvals.Request(ctx, approval.RequestInput{ApprovalKind: domain.ApprovalKindPOCReplay, RunID: req.RunID, NodeID: req.NodeID, Description: "PoC replay: " + sanitized finding title ≤120, Risk: "high", ProposedActionJSON: canonicalJSON(payload), InvocationHash: hash, ExpiresAt: s.now().Add(15 * time.Minute)})`; returns pending approval with canonical `approval_id`/`approval_hash`; no secrets in description/payload (target_ref is validated URL; args secret-free).
  - `PrepareReplay`: load finding/poc/package/files; validate package hash/size/entrypoint/expected check; recompute payload + expected hash; `strings.TrimSpace(req.ApprovalID)` and `req.ApprovalHash` required (`ErrApprovalRequired`); compare `req.ApprovalHash` with expected using `subtle.ConstantTimeCompare` (`ErrApprovalHashMismatch`); load approval via `s.Store.GetApproval`; require `ApprovalKind == poc_replay`, `Status == approved` (`ErrApprovalInvalid` for missing/pending/denied), not expired (`ErrApprovalExpired`), and `InvocationHash` matches expected; validate mode (`lab_replica|in_scope_target`), interpreter/language match, timeout clamp 1..120s, and scope: `lab_replica` requires `TargetRef == ""` and sets `ScopeVerified=true` (offline, no target); `in_scope_target` requires `Mode==in_scope_target`, interpreter `curl` with language `http` only, non-empty absolute `http/https` `TargetRef` validated by `s.Scope.Validate(ctx, engagementID, targetRef)` (nil Scope -> `ErrScopeUnavailable`; rejection -> `ErrScopeDenied`); store `ReplayPlan`.
  - `ConsumeReplayApproval(plan, replayRequestID)`: require non-empty replayRequestID; `ConsumeRef = "poc_replay:" + replayRequestID`; call `s.Approvals.Consume(ctx, plan.Approval.ID, plan.ApprovalHash, "poc_replay", ConsumeRef)`; map `store.ErrApprovalConsumed/Expired/Invalid/HashMismatch` to `poc.ErrApprovalConsumed/Expired/Invalid/HashMismatch`; returns consumed approval with `ConsumedAt`/`ConsumedRef` set atomically in one U1 DB transaction; no side effects beyond consume.
  - `Replay`: require `req.ReplayRequestID` non-empty; call `PrepareReplay`; load approval; when `ConsumedAt` is zero call `ConsumeReplayApproval(plan, req.ReplayRequestID)`; otherwise require `ConsumedRef == "poc_replay:"+req.ReplayRequestID` and expected hash match (otherwise `ErrApprovalConsumed`); require `Executor` non-nil; call `s.Executor.RunPOC(ctx, SandboxRequest{EngagementID, RunID, NodeID, FindingID, POCID, PackageArtifactID, ManifestSHA256, Entrypoint, Interpreter, Args, NetworkMode: mode, Env: map[string]string{"PWNIX_POC_MODE": string(mode), "PWNIX_POC_TARGET": req.TargetRef}, Timeout, TargetRef, Files: plan.PackageFiles})`. On executor error: record failed run via `Verify.RecordPOCRun(result=error)` for the consumed approval attempt, append sanitized `poc_replay_failed` event with reason code only, and return the error (no fake success). On result: run `SecurityCheck(ctx, SecurityCheckInput{ExpectedCheck, Stdout, Stderr, ExitCode, HTTPStatus: result.ResponseStatus, ContainerCleaned: result.ContainerCleaned, CleanStateVerified: result.CleanStateVerified, ScopeVerified: scopeVerified, MaxOutputBytes: 256*1024})`; result status `pass` only when `check.Passed && result.ContainerCleaned && result.CleanStateVerified`; `fail` when expected mismatch with safety OK; `error` when safety/cleanup/scope/executor/timeout error; redact stdout/stderr via `s.Redactor.RedactBytes` + truncate ≤256 KiB each; store redacted stdout/stderr artifacts (untrusted text/plain) and combined transcript artifact (derived JSON) with sha256; create canonical `evidence` kind `poc_run` (artifact_id=transcript artifact, sha256, trust derived, provenance_json `{package_id, package_artifact_id, manifest_sha256, approval_id, approval_hash, replay_request_id, mode, interpreter, expected_check_kind, result}`); call `s.Verify.RecordPOCRun(ctx, domain.POCRun{POCID, FindingID, RunID, Mode, Result, EvidenceID, StartedAt, EndedAt})` (normal U1 policy: MinLabReplays default 1; research_repro 2; in_scope_target never verifies); update `poc_packages` status pass→`verified`, fail/error→`invalid`; append event `poc_replayed` `{finding_id, poc_id, poc_run_id, result, mode, approval_id, package_id, expected_check_kind}` (no stdout/secrets) and `poc_replay_failed` for executor/approval-denied errors.
- Production executor adapter:
```go
type Executor interface { RunPOC(ctx context.Context, req SandboxRequest) (SandboxResult, error) }
type SandboxRequest struct {
    EngagementID, RunID, NodeID, FindingID, POCID, PackageArtifactID, ManifestSHA256, Entrypoint, Interpreter string
    Args []string
    NetworkMode string // "offline" (lab_replica) | "in_scope_target"
    Env map[string]string
    Timeout time.Duration
    TargetRef string
    Files map[string][]byte // safe relative paths under /work/poc
}
type SandboxResult struct {
    ContainerID string
    ExitCode int
    Stdout, Stderr []byte
    ResponseStatus int
    DurationMS int64
    Truncated bool
    ContainerCleaned bool
    CleanStateVerified bool
    SnapshotReset bool
}
type SandboxRunner interface {
    ImageID(ctx context.Context, imageRef string) (string, error)
    EnsureOfflineNetwork(ctx context.Context, engagementID string) (sandbox.NetworkInfo, error)
    EnsureEngagementNetwork(ctx context.Context, engagementID, proxySecret string) (sandbox.NetworkInfo, error)
    POCInterpreterAvailable(ctx context.Context, image, interpreter string) (bool, error)
    RunPOC(ctx context.Context, spec sandbox.POCRunSpec) (sandbox.POCRunResult, error)
}
type SandboxExecutor struct { Sandbox SandboxRunner; Image string; ProxySecret func(engagementID string) string }
```
`SandboxExecutor.RunPOC`: require non-nil Sandbox, non-empty Image, valid mode; check `POCInterpreterAvailable(ctx, Image, req.Interpreter)` first; false → `ErrInterpreterUnavailable` with zero containers created (document supported interpreters in pinned sandbox image `python3|bash|curl`; missing interpreter returns explicit error/skip, never fake success); `offline` → `EnsureOfflineNetwork(engagementID)`, `sandbox.POCRunSpec{Offline:true, NetworkName:network.Name}`; `in_scope_target` → require non-empty `ProxySecret(engagementID)`, `EnsureEngagementNetwork(engagementID, secret)`, `Offline:false, ProxyURL:network.ProxyURL, NetworkName:network.Name` (all egress behind rtguard scope/rate guard; no direct host network); rtnet L3 gateway enforcement remains in force for non-HTTP network paths, and U4 rejects raw-socket/L3 in_scope_target PoCs with `ErrUnsupportedTargetMode` so no PoC bypasses rtnet/rtguard; build `Cmd`: `python3` → `["python3","/work/poc/<entrypoint>", args...]`, `bash` → `["bash","/work/poc/<entrypoint>", args...]`, `curl` → `["curl","-sS","-o","-","-w","%{http_code}","--max-time",<seconds>,"--config","/work/poc/<entrypoint>"]` with exact `{{PWNIX_POC_TARGET}}` placeholder substituted in `poc.http` bytes from `req.TargetRef` (in_scope_target requires it; offline requires empty); `Files` mapped to `/work/poc/<relative>`, reject traversal/absolute/NUL; env only `PWNIX_POC_MODE`, `PWNIX_POC_TARGET` (sandbox filters sensitive keys); call `Sandbox.RunPOC`; map result to `SandboxResult` (for curl parse last 3-digit status line into `ResponseStatus` and strip from stdout; missing parse -> 0); `ContainerCleaned`/`CleanStateVerified` come from sandbox result.
- `internal/sandbox/poc.go`:
```go
type POCRunSpec struct {
    EngagementID, RunID, NodeID, ContainerName, Image string
    NetworkName, ProxyURL string
    Offline bool
    Cmd []string
    Env map[string]string
    Files map[string][]byte // keys validated under /work/poc/
    Timeout time.Duration
    MaxOutputBytes int64
}
type POCRunResult struct { ContainerID string; ExitCode int; Stdout, Stderr []byte; Truncated bool; Duration time.Duration; ContainerCleaned bool; CleanStateVerified bool; SnapshotReset bool }
func (m *Manager) SandboxImageRef() string
func (m *Manager) POCInterpreterAvailable(ctx context.Context, image, interpreter string) (bool, error)
func (m *Manager) RunPOC(ctx context.Context, spec POCRunSpec) (POCRunResult, error)
```
`RunPOC` hardens container like `RunTool`: `ReadOnlyRootfs:true`, tmpfs `/tmp` `rw,noexec,nosuid,size=64m`, anonymous `/work` volume, `User:"65532:65532"`, `CapDrop:["ALL"]`, `SecurityOpt:["no-new-privileges"]`, memory/pid/cpu bounds, labels `rt.poc=1`, `rt.engagement`, `rt.run`, `rt.node`; no host bind mounts; requires `Offline` with empty `ProxyURL` or non-empty `ProxyURL`; builds PoC tar in `poc.go` (not shared `singleFileTar`): directory `poc/` mode 0555 uid/gid 65532, files under `poc/` mode 0444 uid/gid 65532, deterministic modtime; uploads to `/work` before start; `/work/poc` is permission-enforced read-only (dir 0555 + files 0444 + read-only rootfs + non-root; no host bind/read-only volume needed); starts, waits timeout, kills on timeout, logs bounded, always force-removes container and verifies removal via inspect/remove; `ContainerCleaned=true` only after successful force-remove; `CleanStateVerified=true` only for freshly created unique container with fresh anonymous volume and successful removal (`SnapshotReset=true` for fresh ephemeral container; QEMU/VM not used; callers requiring VM fail closed `ErrUnsupportedRuntime`); errors sanitized no env/secret/proxy URL. `POCInterpreterAvailable` creates a minimal probe container on offline network with direct `Cmd:[]string{interpreter,"--version"}` (no shell), timeout 10s, removes it; exit 0/valid version -> available; executable missing/nonzero create/start error -> false with `nil` error only for missing executable signal, transport errors returned; no host exec.
- `ScopeValidator` in `internal/poc/scope.go`: `type ScopeValidator interface { Validate(ctx context.Context, engagementID, targetRef string) error }`; `type StoreScopeValidator struct { Store *store.Store; Now func() time.Time }`; `Validate` loads engagement (must be active + within `ValidFrom/ValidTo`), loads scope rules via store, `scope.Compile`, requires `targetRef` absolute `http://`/`https://` URL, `matcher.CheckURL(targetRef)` must be `Allowed && !Excluded && !PortDenied`; errors `ErrScopeDenied`/`ErrEngagementUnauthorized`; empty rules fail closed; no network/DNS resolution here (rtguard enforces at runtime).
- Tests:
  - Approval flow (`approval_test.go`): request via `poc.Service.RequestReplayApproval` (real store + U1 approval service) creates pending approval kind `poc_replay` with canonical hash; approve via `s.Approvals.Decide`; `PrepareReplay` verifies hash/expiry; `ConsumeReplayApproval` consumes once; second `ConsumeReplayApproval`/`Replay` with same approval rejected `ErrApprovalConsumed`; wrong hash `ErrApprovalHashMismatch`; tampered args/mode/target/manifest hash mismatch; expired approval `ErrApprovalExpired`; denied/pending `ErrApprovalInvalid`; concurrent goroutines double-consume race exactly one succeeds; `Replay` with pre-consumed matching request ID succeeds and different request ID rejected; approval hash equality with `policy.CanonicalApprovalHash("poc_replay", payload)` and field-order independent.
  - Replay (`replay_test.go`): nil executor denied zero calls; fake executor marker/status/http_status/json_path outputs pass/fail; cleanup false/clean state false -> result `error`; stdout secret redacted in stored artifacts/evidence/events; in_scope_target alone never verifies; pass lab_replica with default `MinLabReplays=1` calls Verify.RecordPOCRun/evidence; research_repro finding requires 2 passes (test both policies 0/1/2); out-of-scope target in PrepareReplay denied before executor; interpreter unavailable from executor fake returns `ErrInterpreterUnavailable` zero container.
  - Sandbox executor (`sandbox_executor_test.go`): fake SandboxRunner asserts offline vs engagement network calls, require proxy secret for in_scope_target, interpreter probe before RunPOC, direct argv (no sh -c), placeholder substitution/curl status parse, env no secrets, cleanup flags; nil sandbox error.
  - Sandbox (`poc_test.go`): fake dind records create/upload/start/wait/logs/remove request; assert read-only rootfs/tmpfs noexec/CapDrop ALL/no-new-privileges/user 65532/no host bind/network labels, tar dir 0555 files 0444 uid/gid 65532, force remove on success/timeout/error, ContainerCleaned false on remove failure, interpreter probe false path, tar traversal rejected; guarded real-dind/lab smoke in `poc_integration_test.go`: `TestLivePOCRun` skips with clear log unless `PWNIX_DIND_INTEGRATION=1`, and `TestLivePOCRunLabHTTP` skips with clear log unless `PWNIX_LAB_POC_LIVE=1` (runs only against an explicit operator-supplied `PWNIX_LAB_POC_TARGET` URL, never auto-starts or fakes success; run in a gotool container attached to dind-net with env set; skip logs state exact env vars).
- [x] **Step 1: Write failing tests** (as above).
- [x] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/poc ./internal/sandbox -run 'TestApproval|TestReplay|TestSandboxExecutor|TestPOCRun|TestSecurity' -count=1` → FAIL.
- [x] **Step 3: Implement** `service.go`, `approval.go`, `replay.go`, `scope.go`, `sandbox_executor.go`, `sandbox/poc.go`, `manager.go` getter; no duplicate approval table/routes; no `sh -c` in control-plane code; all errors sanitized sentinels; no raw secret ever stored/logged; production wiring of these services is Task 8 (`cmd/pwnixw` provides Executor/Scope; rtd provides nil Executor); add docs comments for interpreter availability and skip semantics.
- [x] **Step 4: Run Docker verification:** `docker compose run --rm gotool go test ./internal/poc ./internal/sandbox -count=1 && docker compose run --rm gotool go test ./... -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [x] **Step 5: Commit** `git add internal/poc internal/sandbox/poc.go internal/sandbox/poc_test.go internal/sandbox/poc_integration_test.go internal/sandbox/manager.go && git commit -m "feat(v2-u4): add poc.Service, shared approval flow, replay and hardened sandbox executor"`

---

### Task 7: Profile exports — extended ZIP, XSS-safe standalone HTML, JSON/MD, ATT&CK Navigator layer

**Files:**
- Create: `internal/report/html.go`, `internal/report/navigator.go`, `internal/report/export_profile.go`, tests `html_test.go`, `navigator_test.go`, `export_profile_test.go`

**Interfaces:**
- `type ProfileExportOptions struct { EngagementID, RunID string; Profile domain.ReportProfile; Language string; IncludeEvidence bool; RedactPII bool; Now func() time.Time }`.
- `func ExportProfileZIP(ctx context.Context, deps Deps, opts ProfileExportOptions) ([]byte, ExportManifest, error)` (`deps.Redactor` and `deps.Verify` required fail closed); `func RenderHTML(doc *Document, rr RenderedReport) ([]byte, error)`; `func BuildAttackNavigatorLayer(doc *Document) ([]byte, error)`; `func RenderDocumentJSON(doc *Document) ([]byte, error)`; `func ExportApprovalHash(p ExportApprovalPayload) (string, error)` where:
```go
type ExportApprovalPayload struct {
    Kind string `json:"kind"` // "report_export"
    ReportRunID, EngagementID, RunID, Profile, Language, InputHash, Format string
    IncludeEvidence, RedactPII bool
}
type ExportApprovalRequest struct {
    ReportRunID, Format, Language string
    IncludeEvidence, RedactPII bool
}
```
`ExportApprovalHash` = `policy.CanonicalApprovalHash(string(domain.ApprovalKindReportExport), p)`; canonical JSON, no concatenation.
- `ExportManifest` extends M5 schema: `SchemaVersion int` (2 for profile), `Kind` (`profile_report` plus legacy values), `EngagementID, RunID, Profile, Language, InputHash string`, `GeneratedAt`, `Files`, `Skipped`; legacy M5 `ExportRunZIP`/`ExportEngagementZIP` remain schema_version 1 output-compatible with existing tests.
- ZIP uses M5 `packageExport`/caps/safe filename helpers (reuse `MaxExportArtifactBytes=2MiB`, `MaxExportTotalEvidenceBytes=32MiB`, `MaxExportZIPBytes=64MiB`; add `MaxExportPackageFiles=500`, `MaxExportProfileZIPFiles=1000`):
  - `report.md` (selected profile + language), `report.html` (standalone sanitized printable from structured blocks), `report.json` (canonical Document JSON), `graph.json`, `graph.mmd`, `attack-navigator.json`, `poc/<finding-id>/<entrypoint|README.md|metadata.json|requirements.txt|config...>` (verified findings only; built/validated via Task 5 rules from stored PoC/evidence/package; safe sanitized finding-id folder, no exec bits, script mode 0644), `evidence/` (sanitized/capped selected evidence artifacts by ID/SHA dedupe), `manifest.json` (schema_version 2 fields above; files with path/sha256/size/kind/trust/provenance, skipped).
- **HTML safe structured-block renderer:** `RenderHTML(doc *Document, rr RenderedReport)` executes `html/template` over `rr.Blocks` only (never raw Markdown, never `template.HTML`): each `BlockHeading` -> escaped `<h2..h4>`, `BlockParagraph` -> escaped `<p>` preserving line breaks `<br>`, `BlockList` -> escaped `<ol>`/`<ul>` items, `BlockCode` -> escaped `<pre><code>`, `BlockTable` -> escaped table cells, `BlockLink` -> `<a href="...">` only when `safeHTTPURL(block.Href)` returns allowed `http|https` and `block.LinkText` escaped, with `rel="noopener noreferrer nofollow"`; unknown `BlockKind` or disallowed link scheme returns error (fail closed); inline CSS only; `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">`; no `<script>`, no external fonts/images/styles; printable CSS (`@media print`); cap 8 MiB; all text attributes escaped by html/template; no raw HTML injection possible.
- **ATT&CK Navigator:** deterministic JSON layer (`version:"4.5"`, `name`, `versions:{attack:"16",navigator:"4.9"}`, `domain:"enterprise-attack"`, `description`, `techniques`, `gradient`, `sorting:0`, `hideDisabled:true`, `selectTechniques:true`); techniques from `doc.AttackMatrix`/`AttackSteps` only, IDs validated as `^T\d{4}$` or `^T\d{4}\.\d{3}$`, sorted by ID; score deterministic from outcome/evidence (`1..100`: step with verified evidence/outcome success 100, partial/other evidenced 50, inferred-not-grounded never included; state table documented), `color` fixed palette by tactic/severity, `comment` sanitized ≤200 chars (IDs/technique/target/outcome only, no secrets), `metadata` with grounded step/evidence IDs; non-enterprise platform filtered or noted; dedupe technique IDs merging comments.
- **Redaction (using `deps.Redactor`, required non-nil):** generated Markdown/HTML/JSON/navigator/manifest text passes `vault.Redactor` + secret patterns + `Authorization`/`Cookie` header scrubbing; PII (emails/phones) scrubbed when `RedactPII=true` (default true via Service/API) in appendix evidence/snippets/titles; scope fields keep structured engagement metadata; evidence artifact bytes pass `Redactor.RedactBytes` before inclusion; validation re-run with redactor after redaction ensuring IDs still grounded; redaction never alters stored IDs; if any generated output still changes under `Redactor.RedactString` return `ErrRedactionLeak`.
- **Safe names/caps:** zip paths normalized, `filepath.Base`-like sanitize `[A-Za-z0-9._-]`, collapse `..`, unique suffix on collision, sorted entries, fixed timestamps from `doc.GeneratedAt` (or deterministic `opts.Now`), verify manifest hashes match bytes exactly, cap total size; oversized artifacts skipped + recorded in manifest `skipped`; no duplicate entries; no execution.
- [x] **Step 1: Write failing tests** (`internal/report/export_profile_test.go`, `html_test.go`, `navigator_test.go`)
```go
func TestProfileZIPContentsAndManifest(t *testing.T) {
    /* verified + unverified findings, attack steps, cleanup, citations, artifact evidence with secret strings:
       ExportProfileZIP bug_bounty + apt_attack en/vi (deps Redactor seeded) -> zip contains report.md/html/json, graph.json/mmd, attack-navigator.json,
       poc/<finding-id>/poc.py+README.md+metadata.json (verified only), evidence/, manifest.json schema 2 with matching hashes/sizes;
       sorted deterministic; artifact caps/traversal names skipped/sanitized; legacy ExportRunZIP/ExportEngagementZIP unchanged (schema 1 required files). */
}
func TestStandaloneHTMLXSSSafe(t *testing.T) {
    /* untrusted title/evidence with <script>, <img onerror>, </style>, javascript: link, " onmouseover=, data: href;
       blocks with forged javascript:/data: link and unknown BlockKind -> RenderHTML returns error;
       valid output contains no script/handler/javascript:/data:, escaped text present, CSP meta present, no external http asset,
       grounded citation link allowed with rel noopener noreferrer nofollow, printable CSS present. */
}
func TestNavigatorLayerGroundedAndDeterministic(t *testing.T) {
    /* attack steps T1059.001/T1021.002 + finding technique -> valid layer json, sorted techniques/unique, score/color deterministic,
       comment sanitized/no secrets, invalid technique rejected from builder input or returns error; no untrusted claim of technique. */
}
func TestExportProfileNoSecretOrPIILeak(t *testing.T) {
    /* vault exact secret via Redactor "Sup3rSecret!", Authorization bearer, cookie, email, phone in evidence/poc text ->
       absent from every zip file/manifest/html/json/navigator and stored export artifacts; [REDACTED]/placeholder present;
       nil Redactor -> ErrRedactorRequired. */
}
```
- [x] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/report -run 'TestProfileZIP|TestStandaloneHTML|TestNavigator|TestExportProfileNoSecret' -count=1` → FAIL.
- [x] **Step 3: Implement** html/navigator/export_profile using structured blocks and M5 export helpers; keep M5 tests green; no template.HTML; errors sanitized sentinels.
- [x] **Step 4: Run Docker verification:** `docker compose run --rm gotool go test ./internal/report -run 'TestProfileZIP|TestStandaloneHTML|TestNavigator|TestExportProfileNoSecret' -count=1 && docker compose run --rm gotool go test ./... -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [x] **Step 5: Commit** `git add internal/report/html.go internal/report/navigator.go internal/report/export_profile.go internal/report/html_test.go internal/report/navigator_test.go internal/report/export_profile_test.go && git commit -m "feat(v2-u4): add profile ZIP, structured-block XSS-safe HTML and ATT&CK Navigator exports"`

---

### Task 8: Report service + Supervisor `request_report` + rtw narrator/rtd deterministic wiring + `report_render` node and `poc_replay` job

**Files:**
- Create: `internal/report/service.go`, `internal/report/service_test.go`, `internal/report/arch_test.go`, `internal/engine/report_render.go`, `internal/engine/report_render_test.go`, `internal/engine/report_narrator.go`, `internal/engine/report_narrator_test.go`, `internal/engine/poc_replay_job.go`, `internal/engine/poc_replay_job_test.go`
- Modify: `internal/vault/redactor.go`, `internal/vault/redactor_test.go` (add `BuildRedactor(ctx context.Context, st *store.Store, sealer *secrets.Sealer) (*Redactor, error)` loading active credential/loot secrets into a new redactor in memory; never logs; tests exact secret redaction), `internal/agents/supervisor.go`, `internal/agents/agents_test.go`, `internal/engine/engine.go`, `internal/engine/jobs.go`, `internal/engine/engine_test.go`, `internal/engine/engine_fixes_test.go`, `internal/config/config.go`, `internal/config/config_test.go`, `cmd/pwnixd/main.go`, `cmd/pwnixd/main_test.go`, `cmd/pwnixw/main.go`, `cmd/pwnixw/main_test.go`

**Interfaces:**
- `report.Service` concrete (single service for report operations):
```go
type Service struct {
    Store *store.Store
    Artifacts *artifacts.Store
    Verify *verify.Service
    Redactor *vault.Redactor
    Approvals *approval.Service
    Now func() time.Time
    Narrator NarrativeFunc // nil in rtd; wired ReporterNarrator in rtw
    MaxTimeout time.Duration
}
type ServiceDeps struct { Store *store.Store; Artifacts *artifacts.Store; Verify *verify.Service; Redactor *vault.Redactor; Approvals *approval.Service; Now func() time.Time; Narrator NarrativeFunc; MaxTimeout time.Duration }
func NewService(deps ServiceDeps) (*Service, error) // requires Store/Artifacts/Verify/Redactor/Approvals non-nil; MaxTimeout default 30s
type RenderRequest struct { EngagementID, RunID string; Profile domain.ReportProfile; Language string; RequireNarrative bool; Persist bool }
type PreviewView struct { ReportRunID, Profile, Language string; Markdown string; Headings []string; Blocks []Block; VerifiedFindings, UnverifiedFindings int; Summary, InputHash, NarrativeStatus string }
type RenderResult struct { ReportRun *domain.ReportRun; Document *Document; Rendered RenderedReport; Preview PreviewView; Summary string; NarrativeStatus string; NarrativeDropped bool; RepairAttempts int; InputHash string; ArtifactIDs []string }
type ExportRequest struct { ReportRunID, Format, Language string; IncludeEvidence, RedactPII bool; ApprovalID, ApprovalHash string }
type ExportResult struct { ReportRun domain.ReportRun; Export domain.ReportExport; Data []byte; Manifest ExportManifest }
func (s *Service) RenderProfileReport(ctx context.Context, req RenderRequest) (RenderResult, error)
func (s *Service) PreviewProfileReport(ctx context.Context, req RenderRequest) (RenderResult, error)
func (s *Service) CheckFresh(ctx context.Context, reportRunID string) (bool, error)
func (s *Service) EnsureFresh(ctx context.Context, reportRunID string) (RenderResult, error)
func (s *Service) RequestExportApproval(ctx context.Context, req ExportApprovalRequest) (*domain.Approval, error)
func (s *Service) ExportReport(ctx context.Context, req ExportRequest) (ExportResult, error)
```
  - `RenderProfileReport`: BuildDocument → ValidateDocument(al redactor) → RenderProfile/Blocks → ValidateProfileRendered; narrative when `RequireNarrative`: `Narrator == nil` → `ErrNarratorUnavailable`; else `RenderWithRepair` max 2 repairs; if dropped add warning and after persistence append event `report_narrative_dropped` `{report_run_id, profile, language, attempts, reason}` (no content); deterministic structural validation failure → `ErrReportValidationFailed` no persistence/artifact. When `Persist=true`: create `report_runs` row status rendered with `input_hash`, store canonical Document JSON artifact (`report_document` media `application/json`, trust derived, redacted) as `report_run.artifact_id`, update status rendered/artifact_id; append event `report_rendered` `{report_run_id, engagement_id, run_id, profile, language, input_hash, verified_findings, unverified_findings, narrative_status}` (no content/secrets); `PreviewProfileReport` same validation without persistence; `RenderResult.Preview` bounded markdown ≤64 KiB + headings/blocks; `NarrativeStatus` is `deterministic_only|included|dropped`.
  - `CheckFresh`: load report run, BuildDocument using stored profile/language, compare `InputHash`; no execution; `EnsureFresh`: when fresh, load the stored document artifact and return a rendered result without writing; when stale, re-render via `RenderProfileReport` with the stored profile/language and `Persist=true` idempotently (same input hash), no tool/PoC execution; errors fail closed.
  - `RequestExportApproval`: load report run, validate format `zip|md|json|html` + language (empty defaults to stored run language), build `ExportApprovalPayload` with stored `InputHash`, compute hash, call `s.Approvals.Request(ctx, approval.RequestInput{ApprovalKind: domain.ApprovalKindReportExport, RunID: run.RunID, Description: "Report export: " + run.ID + " " + format, Risk:"medium", ProposedActionJSON: canonicalJSON(payload), InvocationHash: hash, ExpiresAt: now+15m})`.
  - `ExportReport`: require ApprovalID/ApprovalHash; load report run; validate format/lang; build `ExportApprovalPayload` from stored run+request; compare `req.ApprovalHash` constant-time with `ExportApprovalHash(payload)` (`ErrApprovalHashMismatch`); build fresh Document/profile + validation with redactor; if fresh `InputHash != stored InputHash` return `ErrReportStale` (re-render/approval required); render requested format: `zip` via `ExportProfileZIP`, `md` via `RenderProfileMarkdown` redacted, `json` via `RenderDocumentJSON` redacted, `html` via `RenderHTML` redacted; revalidate redactor; then atomically consume approval via `s.Approvals.Consume(ctx, req.ApprovalID, req.ApprovalHash, "operator", "report_export:"+run.ID+":"+format+":"+language)` mapping U1 sentinels; on consume error no export row/artifact; store export artifact via `artifacts.Store.Put` trust derived media type by format, create `report_exports` row (`format`, artifact_id, sha256, size_bytes), append event `report_exported` `{report_run_id, export_id, format, language, size_bytes, skipped_count}` no content; return data.
- Supervisor tool + engine:
  - `internal/agents/supervisor.go`: `request_report` schema: required `run_id`; optional `profile` enum `bug_bounty|client_redteam|apt_attack|technical_writeup` default `bug_bounty`; optional `language` enum `en|vi` default `en`; prompt instructions updated to `request_report{run_id, profile, language}`; `SupervisorTools.RequestReport(ctx context.Context, runID, profile, language string) (ReportSummary, error)`; `type ReportSummary struct { ReportRunID, RunID, Profile, Language, Summary, Link, Status string }`; tool result JSON `{status:"rendered", report_run_id, run_id, profile, language, summary, link}` where `link = "/reports?engagement_id=<id>&report_run_id=<id>"`; invalid profile/language returns tool error; existing tests/fakes updated mechanically for new signature and default profile/language.
  - `internal/engine/jobs.go` `supervisorTools.RequestReport`: authorize run, resolve defaults, require `t.engine.Reports != nil` else clear error, call `RenderProfileReport{EngagementID: run.EngagementID, RunID: run.ID, Profile, Language, RequireNarrative: true, Persist: true}` (rtw has Narrator; if rtd engine somehow executes it, service returns `ErrNarratorUnavailable` fail closed), append event `report_requested` `{run_id, report_run_id, profile, language}`; return `ReportSummary` with `Status:"rendered"`, `Summary`, `Link`. Update `ReportJobPayload` (legacy M5 job unchanged) no new job kind needed for supervisor path; add `JobKindPOCReplay = "poc_replay"` and payload:
```go
const JobKindPOCReplay = "poc_replay"
type POCReplayPayload struct {
    EngagementID, RunID, NodeID, FindingID, POCID, PackageID string
    Mode, Interpreter string
    Args []string
    TargetRef string
    TimeoutSeconds int
    ApprovalID, ApprovalHash, ReplayRequestID string
}
func (e *Engine) EnqueuePOCReplay(ctx context.Context, p POCReplayPayload) (string, error)
func (e *Engine) ExecutePOCReplay(ctx context.Context, p POCReplayPayload) error
```
`Engine` Config/fields add `Reports *report.Service`, `POCs *poc.Service`; `New` copies them; `HandleJob` dispatch `poc_replay` decodes payload validates required IDs/approval fields/replay_request_id, calls `ExecutePOCReplay`; `ExecutePOCReplay` requires `POCs` + Executor configured else error; calls `POCs.Replay(ctx, poc.ReplayRequest{...})` with same approval/replay ID; appends no content; cleanup is enforced by the sandbox runner; idempotency: single-use approval `consumed_ref` + `replay_request_id` prevents duplicate execution, and a second job with the same approval/request ID fails closed with `ErrApprovalConsumed`; tests cover duplicate job rejection.
  - `internal/engine/report_render.go`: `type ReportRenderHandler struct { Reports *report.Service; Store *store.Store; Now func() time.Time }` implements U1 `NodeHandler` (`Handle(ctx context.Context, run *domain.Run, node *domain.Node) error`); parses node input `{engagement_id, run_id, profile, language, require_narrative}` (defaults profile bug_bounty/language en, require_narrative false; validate profile/language; engagement_id/run_id must match run); calls `Reports.RenderProfileReport` with Persist true; writes node output JSON `{report_run_id, profile, language, input_hash, summary, verified_findings, unverified_findings, narrative_status}` and updates node done/failed with sanitized error; failures leave no partial report; registered in rtw Config.NodeHandlers[domain.NodeTypeReportRender] (rtd engine does not execute nodes; unit tests register the handler on a test engine).
  - `internal/engine/report_narrator.go`: `type ReporterNarrator struct { Agents *agents.Set; Router Router; Store *store.Store; Now func() time.Time }` implements `report.NarrativeFunc`: route `agents.RoleReporter` for run (`Router.Route`), build `agents.ReporterRequest{Call: ..., RunID, Goal, EngagementSummary, StructuredDigest: req.Digest, Profile: req.Profile, SectionDigest: req.Digest, ValidationErrors: req.ValidationErrors, Language: req.Language, Nonce: random nonce}` (delegate to `Agents.Report`; tool-less); no sandbox tools; errors sanitized. Only wired in rtw.
- Wiring/config:
  - `internal/vault/redactor.go`: `BuildRedactor(ctx, st, sealer)` iterates stored active credentials/loot, decrypts via sealer into memory, `AddSecret` bytes, returns redactor; fails closed on store/sealer errors; never logs values; tests exact secret absent from RedactString/RedactBytes.
  - `internal/config/config.go`: add `ReportTimeout time.Duration` (`PWNIX_REPORT_TIMEOUT`, default 30s) and `POCReplayTimeout time.Duration` (`PWNIX_POC_REPLAY_TIMEOUT`, default 120s); validate >0; tests env/defaults.
  - `cmd/pwnixd/main.go`: reuse U1 wired `vault.Service`, `verify.Service`, `approval.Service`; build `redactor, err := vault.BuildRedactor(ctx, st, sealer)`; build `reportSvc, err := report.NewService(report.ServiceDeps{Store: st, Artifacts: artStore, Verify: verifySvc, Redactor: redactor, Approvals: approvalSvc, Now: time.Now, Narrator: nil, MaxTimeout: cfg.ReportTimeout})` (rtd has no Narrator, no LLM/gateway for reports); build `pocSvc, err := poc.NewService(poc.ServiceDeps{Store: st, Artifacts: artStore, Verify: verifySvc, Redactor: redactor, Approvals: approvalSvc, Executor: nil, Scope: &poc.StoreScopeValidator{Store: st, Now: time.Now}, Now: time.Now, DefaultTimeout: cfg.POCReplayTimeout, SandboxImageRef: "pwnix-sandbox-web:local"})`; pass `Reports: reportSvc, POC: pocSvc` into `api.Deps`; engine in rtd has queue only (replay jobs run in rtw; `EnqueuePOCReplay` available); rtd never constructs `agents.Set`/gateway for reports (`buildAPIDeps` test asserts `deps.Reports.Narrator == nil`, `deps.POC.Executor == nil`).
  - `cmd/pwnixw/main.go`: build `approvalSvc`, `verifySvc` (MinLabReplays from U1 config/default 1), `redactor` via `vault.BuildRedactor`; build `reportSvc` with `Narrator: &engine.ReporterNarrator{Agents: agentSet, Router: router, Store: st}`; build `pocSvc` with `Executor: &poc.SandboxExecutor{Sandbox: manager, Image: manager.SandboxImageRef(), ProxySecret: proxySecrets.get}`, `Scope: &poc.StoreScopeValidator{Store: st, Now: time.Now}`; pass `Reports: reportSvc, POCs: pocSvc` into `engine.Config`; register `domain.NodeTypeReportRender` handler `&engine.ReportRenderHandler{Reports: reportSvc, Store: st}` in `NodeHandlers`; ensure `poc_replay` job dispatch runs in rtw; `report.Service` never gets Executor.
  - `internal/report/arch_test.go`: parse imports of `internal/report/*.go` (except tests) and assert no imports of `internal/gateway`, `internal/providers`, `internal/agents`; `cmd/pwnixd/main_test.go` asserts `buildAPIDeps(...).Reports.Narrator == nil` and `.POC.Executor == nil`; `cmd/pwnixw/main_test.go` asserts report narrator adapter type wired / report service not given sandbox executor.
- [x] **Step 1: Write failing tests**
```go
func TestReportServiceRenderProfilePersistsValidatedArtifacts(t *testing.T) {
    /* real store/artifacts/verify/approval + seeded verified finding/poc/evidence/attack step; fixed Now; redactor exact secret:
       RenderProfileReport client_redteam en Persist=true -> report_runs rendered with input_hash/artifact_id; artifacts stored redacted;
       event report_rendered no content; re-render same input same hash; CheckFresh true then change finding -> false; EnsureFresh rerenders no executor;
       tamper validation failure -> no report_runs row/artifact, sanitized error; Preview does not persist;
       rtd-style Service Narrator nil: RequireNarrative true -> ErrNarratorUnavailable, RequireNarrative false -> deterministic_only;
       rtw-style narrator: valid narrative included; bad narrative 2 repairs then dropped -> deterministic report persisted + event report_narrative_dropped, no ungrounded text. */
}
func TestReportExportApprovalSingleUse(t *testing.T) {
    /* RequestExportApproval via approval.Service -> pending report_export approval canonical hash; approve via Decide;
       ExportReport each format consumes once -> artifact/export row/event; second export same approval -> ErrApprovalConsumed;
       hash mismatch/wrong format/lang/expired/denied -> denied without artifact; redactor exact secret absent; legacy M5 exports unchanged. */
}
func TestSupervisorRequestReportProfileLanguageSummary(t *testing.T) {
    /* supervisor tool args run_id+profile+language -> engine Jobs RequestReport renders report and returns summary/card link fields;
       default profile bug_bounty/language en; invalid profile/language tool error; nil Reports -> clear error; event report_requested no content;
       agents fake updated signature and strict schema tests. */
}
func TestReportRenderNodeAndPOCReplayJob(t *testing.T) {
    /* engine node report_render completes and output has report_run_id/profile/language/narrative_status; unknown profile fails node;
       poc_replay job with fake executor + real approval flow consumes approval and records poc_run/evidence/event/finding verified;
       reused/invalid approval hash -> job fails/denied without executor call; report render/export deps have no executor invoked (counter zero);
       concurrent duplicate poc_replay submissions only one executes. */
}
func TestRtdNeverCallsLLMForReports(t *testing.T) {
    /* arch test report package imports no gateway/providers/agents; rtd buildAPIDeps report service Narrator nil and poc executor nil. */
}
```
- [x] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/report ./internal/engine ./internal/agents ./internal/vault ./internal/config -run 'TestReportService|TestReportExportApproval|TestSupervisorRequestReport|TestReportRenderNode|TestRtdNever|TestBuildRedactor' -count=1` → FAIL.
- [x] **Step 3: Implement** service, narrator, supervisor changes, node handler, replay job, wiring/config/redactor helper; update existing engine/agents tests/fakes mechanically for `RequestReport` signature; keep all M3/M5 tests green; no gateway call from rtd for reports.
- [x] **Step 4: Run Docker verification:** `docker compose run --rm gotool go test ./internal/report ./internal/engine ./internal/agents ./internal/vault ./internal/config -count=1 && docker compose run --rm gotool go test ./... -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [x] **Step 5: Commit** `git add internal/report/service.go internal/report/service_test.go internal/report/arch_test.go internal/engine/report_render.go internal/engine/report_render_test.go internal/engine/report_narrator.go internal/engine/report_narrator_test.go internal/engine/poc_replay_job.go internal/engine/poc_replay_job_test.go internal/engine/engine.go internal/engine/jobs.go internal/engine/engine_test.go internal/engine/engine_fixes_test.go internal/agents/supervisor.go internal/agents/agents_test.go internal/vault/redactor.go internal/vault/redactor_test.go internal/config/config.go internal/config/config_test.go cmd/pwnixd/main.go cmd/pwnixd/main_test.go cmd/pwnixw/main.go cmd/pwnixw/main_test.go && git commit -m "feat(v2-u4): wire report service, Supervisor report requests, rtw narrator and approved PoC replay jobs"`

---

### Task 9: Reports/PoC APIs — profiles, preview, exports with `report_export` approval, package/replay with `poc_replay` approval, legacy compatibility

**Files:**
- Create: `internal/api/reports_profiles.go`, `internal/api/poc.go`, tests `internal/api/reports_profiles_test.go`, `internal/api/poc_test.go`
- Modify: `internal/api/approvals.go`, `internal/api/approvals_test.go`, `internal/api/server.go`, `internal/api/server_test.go`, existing API test fakes/tests only for additive `Deps`/`RunController` fields and legacy compatibility assertions.

**Interfaces:**
- `api.Deps` adds `Reports *report.Service`, `POC *poc.Service`; nil service → `503 service_unavailable` with clear message; rtd wires `Reports` (Narrator nil) + `POC` (Executor nil); replay execution only via engine queue (`RunController` extended with `EnqueuePOCReplay(ctx context.Context, p poc.POCReplayPayload) (string, error)` implemented on `*Engine`; update API test fakes mechanically). `internal/api/approvals.go` extends existing U1 `POST /api/v1/approvals` handler (no new route path/table): `approvalResponseFrom` includes `approval_id`, `approval_hash`, `approval_kind`, `required_classes`, `consumed_at`, `consumed_ref` plus legacy `id`, `invocation_hash`, `status`, `reason`, `requested_at`, `expires_at`, `decided_at`. For `approval_kind=="poc_replay"` parse `{run_id (optional), finding_id (optional), poc_id, package_id (optional), mode, interpreter, args, target_ref (optional), timeout_s (optional)}` → call `deps.POC.RequestReplayApproval` → return 201 with pending approval (`approval_id`, `approval_hash`, `approval_kind:"poc_replay"`, `status:"pending"`, `expires_at`, `required_classes:["poc_replay"]`); for `approval_kind=="report_export"` parse `{report_run_id, format, language (optional), include_evidence (optional), redact_pii (optional)}` → call `deps.Reports.RequestExportApproval` → 201 same shape (`required_classes:["report_export"]`); other kinds return 400 `unsupported_approval_kind` (owned by U1/other phases); no secrets in response/events; invalid body/unknown target 400/404/409 as specified; 401 auth enforced by existing middleware.
- Routes (all operator Bearer auth, strict JSON bodies `DisallowUnknownFields`, sanitized errors, audit mutation events IDs/counts only):
  - `POST /api/v1/reports` body `{engagement_id, run_id, profile, language, require_narrative}` (`run_id` empty allowed for engagement rollup, `require_narrative` optional default false) → calls `Reports.RenderProfileReport(Persist:true, RequireNarrative:body)`; in rtd `Reports.Narrator==nil`: `require_narrative:true` → `409 narrative_unavailable_in_rtd`; valid → 201 `{report_run, preview:{profile, language, markdown, headings, blocks, verified_findings, unverified_findings, summary, input_hash, narrative_status}, summary}`; invalid profile/language/body/unknown engagement/run → 400/404; audit `report_rendered`.
  - `GET /api/v1/reports/{id}` → `{report_run, preview, exports, input_fresh, narrative_status}` loading persisted canonical doc artifact (no rebuild/execution/LLM); 404 unknown; `input_fresh` via `Reports.CheckFresh`.
  - `GET /api/v1/reports/{id}/export?format=zip|md|json|html&lang=&include_evidence=&redact_pii=` requires headers `X-RT-Approval-Id`, `X-RT-Approval-Hash`; calls `Reports.ExportReport(ExportRequest{ReportRunID, Format, Language, IncludeEvidence, RedactPII, ApprovalID, ApprovalHash})` (consumes `report_export` approval atomically); missing approval → `403 approval_required`; hash mismatch/stale → `409 approval_hash_mismatch`/`409 report_stale`; consumed/expired/denied → `409 approval_consumed`/`409 approval_expired`/`403 approval_denied`; invalid format/lang 400; success returns bytes with `Content-Type` per format (`application/zip`, `text/markdown; charset=utf-8`, `application/json`, `text/html; charset=utf-8`), `Content-Disposition` safe filename `report-<profile>-<id>-<lang>.<ext>`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`; audit `report_exported` no content.
  - Extend existing `GET /api/v1/reports` additively: no-param callers keep exact legacy M5 response shape/keys/tests; `source=profile` plus optional `engagement_id`, `run_id`, `profile`, `language`, `limit`, `offset` returns `{data: reportRuns, total, limit, offset}` via `ListReportRunsByScope`; default limit 20 max 100; invalid filter 400; legacy tests explicitly assert unchanged shape.
  - PoC: `POST /api/v1/pocs/{id}/package` body `{redact_pii}` optional default true → resolve POC/finding; unverified finding → 409 `finding_not_verified`; unknown POC → 404; build/validate/store via `POC.BuildStorePackage` (no execution); returns 201 sanitized `{preview, manifest_metadata:{manifest_sha256, entrypoint, language, verification_hash, created_at, files:[path,sha256,size,role]}, package}`; `GET /api/v1/pocs/{id}/package` latest preview (`POC.PreviewPackage`, redacted excerpts only, 404 if none); `POST /api/v1/pocs/{id}/replays` body `{finding_id (optional), mode, interpreter, args, approval_id, approval_hash, target_ref (optional), timeout_s (optional)}` → validate request/package/approval via `POC.PrepareReplay` (missing approval → 403 `approval_required`; invalid mode/interpreter/args → 400; unknown POC/package → 404; out-of-scope target → 403 `scope_denied`; hash mismatch → 409 `approval_hash_mismatch`; approval consumed/expired/denied → 409/409/403); allocate `replay_request_id = uuid.NewString()`; call `POC.ConsumeReplayApproval(plan, replay_request_id)` atomically; enqueue `Engine.EnqueuePOCReplay(POCReplayPayload{... ApprovalID, ApprovalHash, ReplayRequestID: replay_request_id})`; return 202 `{job_id, replay_request_id, poc_run_pending:true}`; second request with same approval gets 409 `approval_consumed` without enqueue; concurrent duplicate submissions produce exactly one 202/one 409; if enqueue fails after consume return sanitized 503 (approval remains consumed fail-closed; operator re-requests approval); audit events `poc_package_built`, `poc_replay_queued` IDs only; `GET /api/v1/poc-runs?finding_id=&poc_id=` list runs via store (auth, bounded, ordered newest-first; invalid missing filter 400); `GET /api/v1/pocs?finding_id=` list pocs (auth, bounded; 400 missing filter).
  - Ensure previews/exports never return raw secrets/PII; audit events no content; `poc_replay_queued` payload includes IDs/mode/hash only (args are secret-free validated and omitted from events).
- [x] **Step 1: Write failing tests**
```go
func TestProfileReportAPIValidationPreviewExportApproval(t *testing.T) {
    /* 401 no auth on all routes; POST invalid profile/lang/body/unknown field -> 400; unknown engagement/run -> 404;
       valid POST -> 201 report_run id + headings/blocks + narrative_status deterministic_only + summary; require_narrative true -> 409 narrative_unavailable_in_rtd;
       GET preview + input_fresh; POST /api/v1/approvals kind=report_export -> 201 approval_id/hash; approve via existing decide route;
       GET export without approval -> 403 approval_required; wrong hash -> 409 approval_hash_mismatch; expired/denied/consumed cases;
       approved export each format -> headers/content-disposition/nosniff/no-store, redacted content; reuse same approval -> 409 approval_consumed;
       audit events no content/secrets; M5 GET /api/v1/reports no params legacy shape unchanged; source=profile list filter/pagination. */
}
func TestPOCPackageAndReplayAPIGating(t *testing.T) {
    /* unverified finding -> 409; verified -> package preview redacted (secret/email absent), manifest metadata hashes, no execution (marker untouched);
       replay without approval -> 403 approval_required; wrong hash -> 409; report/export approval kind rejected for replay; valid approved approval via POST /api/v1/approvals kind=poc_replay -> 201 approval_id/hash; approve;
       replay POST valid -> 202 job payload contains approval/replay_request_id/package IDs only (no script content), approval consumed; same approval replay again -> 409 approval_consumed;
       concurrent duplicate replay requests -> exactly one 202; out-of-scope in_scope_target -> 403 scope_denied; poc-runs/pocs list auth/filter/404/400. */
}
func TestApprovalsAPIExtendsPOCReplayAndReportExport(t *testing.T) {
    /* POST /api/v1/approvals poc_replay/report_export returns canonical approval_hash equal policy.CanonicalApprovalHash; approve route works; GET list includes new fields;
       expired/tamper/denied/consumed errors sanitized; unsupported kind 400; no new approval tables/routes. */
}
```
- [x] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/api -run 'TestProfileReportAPI|TestPOCPackageAndReplayAPI|TestApprovalsAPIExtends' -count=1` → FAIL.
- [x] **Step 3: Implement** handlers/routes with existing JSON helpers/auth middleware/audit pattern; extend existing `internal/api/approvals.go` handler; add `RunController.EnqueuePOCReplay`; update server route registration; ensure rtd path has no Executor/Narrator calls; tests with real store/artifacts/report/poc/approval services and fake enqueuer; no secrets/content in responses/events.
- [x] **Step 4: Run Docker verification:** `docker compose run --rm gotool go test ./internal/api -count=1 && docker compose run --rm gotool go test ./... -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [x] **Step 5: Commit** `git add internal/api/reports_profiles.go internal/api/poc.go internal/api/reports_profiles_test.go internal/api/poc_test.go internal/api/approvals.go internal/api/server.go internal/api/server_test.go internal/api/approvals_test.go && git commit -m "feat(v2-u4): add profile report, export approval and PoC package/replay APIs"` (include only API test files actually changed).

---

### Task 10: Reports UI — profile/language preview/export with approvals, PoC package preview/replay request, Supervisor report card, EN/VI + browser verification

**Files:**
- Modify: `web/components/ReportsClient.tsx`, `web/components/SupervisorChat.tsx`, `web/lib/{api.ts,types.ts,apiPaths.mjs,apiPaths.d.mts}`, `web/messages/{en,vi}.json`, `web/tests/i18n.test.mjs` (key parity count update)
- Create: `web/components/ReportProfilePanel.tsx`, `web/components/POCPackagePanel.tsx`, tests `web/tests/reports-profile.test.mjs`, `web/e2e/reports-poc.spec.ts`
- Keep existing M5 report list/verify/export controls working.

**Interfaces/Requirements:**
- Typed API additions: `POST /reports`, `GET /reports/{id}`, `GET /reports/{id}/export` with `X-RT-Approval-Id`/`X-RT-Approval-Hash` headers + query params, `POST /approvals` request helpers for `poc_replay`/`report_export`, `POST /pocs/{id}/package`, `GET /pocs/{id}/package`, `POST /pocs/{id}/replays`, `GET /poc-runs`, `GET /pocs`, profile report list via `GET /reports` with `source=profile` query params; `apiPaths` URL-encodes all IDs and query params; download helper fetches with auth + approval headers and returns blob/filename (never uses `dangerouslySetInnerHTML`, no raw HTML).
- UI:
  - Reports page: add profile report section with selections for engagement/run (run optional engagement rollup), profile (4 labels EN/VI), report language EN/VI independent of UI locale; **Preview** renders Markdown via `SafeMarkdown` (existing sanitized component) and headings/blocks text safely; shows `input_fresh` stale badge + re-render button (re-submits POST /reports same profile/language); **Export** buttons ZIP/Markdown/HTML/JSON: clicking requests `report_export` approval via POST /approvals, shows approval pending id/hash + link to `/approvals`, after operator approval retry triggers download with approval headers; localized confirmations/errors; list profile report runs with profile/language/created/status and click selects via query params (`report_run_id`).
  - PoC package panel for verified finding (from report preview/run detail): preview metadata/redacted README/entrypoint excerpt/redaction count/warnings; "Request replay" flow explicitly requires operator approval: button requests `poc_replay` approval via POST /approvals (`mode`, `interpreter`, `args`, `target_ref`), shows approval id/hash and link to Approvals; after approval user submits replay with `approval_id`/`approval_hash`/`replay_request_id`; never executes browser-side; displays latest poc-runs result/mode/evidence link (no raw stdout, redacted artifact only); loading/empty/error/token states.
  - Supervisor report card: `SupervisorChat.tsx` `SupervisorCard` handles tool result / card type `report` fields `report_run_id, profile, language, summary, status` and renders report label/summary + `Link` to `/reports?engagement_id=<id>&report_run_id=<id>` (`openReport` translation key EN/VI), plus existing run/approval links.
  - All visible strings EN/VI with parity (`web/messages/{en,vi}.json` same keys); no dynamic `[id]` routes; navigation uses query parameters for static export.
- **Static export constraints:** no dynamic routes (`web/app/**/[id]` not added); static export uses `/reports` with query params (`engagement_id`, `run_id`, `report_run_id`, `profile`, `language`); `npm run build` must pass; after build restore `web/tsconfig.json`, `web/next-env.d.ts`, remove `web/tsconfig.tsbuildinfo`.
- [x] **Step 1: Write failing tests** (`web/tests/reports-profile.test.mjs`): apiPaths encoding for new routes/headers/query; profile/language/report payload builders; approval request payload builders for `poc_replay`/`report_export`; replay requires approval fields and rejects missing approval id/hash; no `dangerouslySetInnerHTML` in new/modified components; no dynamic `[id]` report route; EN/VI message key parity (`en`/`vi` deep keys equal, new keys present in both); Supervisor card link builder; report language independent of UI locale; static export query params; redaction/secret strings not rendered raw; test command `docker compose run --rm web sh -c 'npm test'` → FAIL.
- [x] **Step 2: Run failing:** `docker compose run --rm web sh -c 'npm test'` → FAIL (new test expectations missing).
- [x] **Step 3: Implement** components/lib/messages/tests; run `docker compose run --rm web sh -c 'npm test'`; run `docker compose run --rm web sh -c 'npm run build'`; after build restore `git checkout -- web/tsconfig.json web/next-env.d.ts && rm -f web/tsconfig.tsbuildinfo`; verify static export contains `/reports` and no dynamic report route.
- [x] **Step 4: Browser/Playwright verification (Docker + existing browser tool convention):** build rtd image with static export (`docker compose build rtd`), start stack (`docker compose up -d dind rtw rtd`), inject operator token into browser without printing/logging it and clear it after verification; run Playwright/browser verification using the existing browser-tool convention from UI redesign Task 10 and record the same flow in `web/e2e/reports-poc.spec.ts` for the Playwright runner: `/reports` loads with 0 console errors; create profile preview EN and VI (headings/profile labels translated, language independent), stale/re-render badge flow, request export approval + approve via `/approvals` + download each format via UI fetch blob, open PoC package preview (redacted excerpts, no raw secrets), request replay approval + submit replay + pending/result display, Supervisor `request_report` card/link navigates to `/reports?engagement_id=...&report_run_id=...`; toggle UI EN/VI and verify parity; capture screenshots under untracked `.superpowers/sdd/...` (never commit); HTTP assertions fallback: `curl -fsS http://127.0.0.1:8787/reports | head -c 200`, `curl -fsS http://127.0.0.1:8787/api/v1/health`; record results in task report; re-run `docker compose run --rm web sh -c 'npm test'` after cleanup.
- [x] **Step 5: Commit** `git add web/components/ReportsClient.tsx web/components/ReportProfilePanel.tsx web/components/POCPackagePanel.tsx web/components/SupervisorChat.tsx web/lib/api.ts web/lib/types.ts web/lib/apiPaths.mjs web/lib/apiPaths.d.mts web/messages/en.json web/messages/vi.json web/tests/reports-profile.test.mjs web/tests/i18n.test.mjs web/e2e/reports-poc.spec.ts && git commit -m "feat(v2-u4): add profile report, export approval, PoC replay UI and Supervisor report card"`

---

### Task 11: U4 E2E/security/golden tests, docs, full verification

**Files:**
- Create: `internal/report/u4_e2e_test.go`, `internal/poc/e2e_test.go`, `internal/api/report_poc_security_test.go`, `docs/guides/universal-report-poc-engine.md`
- Modify: `docs/guides/reporting-stats-logs.md` (short pointer/related docs), `internal/report/validate_test.go` only if fixtures need additive fields.

**Interfaces/Tests:**
- **Golden reports:** fixed-clock fixture covering canonical + legacy findings/evidence/PoCs/attack steps/cleanup/citations for all 4 profiles × EN/VI; assert required sections/order/grounding/gating/blocks; golden snapshots or structural golden assertions; determinism byte-for-byte Markdown/JSON/HTML/Navigator; rollup profile document works with `run_id=""`; legacy M5 9-section reports/export tests still green.
- **PoC replay across profiles:** one verified finding with PoC replayed via fake sandbox (`lab_replica` pass) → package built/validated → exported ZIP includes package for each profile; unverified finding package build denied/appendix only; rerun replay with approval hash; tampered package/verification hash rejected; both verification policies 0/1/2 passes (standard MinLabReplays=1, standard MinLabReplays=2, research_repro ≥2) tested through `verify.Service` + `report.BuildDocument` gate; U5 Task 11 owns `internal/verify/service.go` extension/tests.
- **Security/regression:** grounding tamper rejection (fabricated IDs/actions/citations/CVSS/severity/verification policy gating), standalone HTML XSS (script/img/style/url/unknown block vectors), no vault-exact secret/PII in Markdown/HTML/JSON/ZIP/manifest/events/logs/artifacts/previews (redactor exact secret from `vault.BuildRedactor` test), report render/export never invokes Executor (instrument fake executor call counter = 0; marker file never created), replay only via approved sandbox (missing/expired/tampered/mismatch/consumed approval → denied before executor), request→approve→consume→replay rejected, double-consume race, approval kind mismatch (`report_export` vs `poc_replay`), Supervisor `request_report` profile/language validation + card link, rtd no LLM/gateway call for reports (arch/wiring test), narrative deterministic-only vs rtw repair/fallback event (both paths), prompt injection untrusted evidence cannot add headings/severity/IDs, path traversal/zip caps/size limits, legacy M5 APIs/tests still green.
- **Docs `docs/guides/universal-report-poc-engine.md`:** canonical model + mapping from U1 findings/case items, 4 profiles/sections EN/VI table, grounding/severity/impact/gating rules incl `MinLabReplays`/research_repro policy, structured-block XSS-safe HTML + CSP, PoC package format/README/metadata/expected-check kinds/`SecurityCheck` combined safety semantics/redaction, `poc.Service` API methods, replay approval workflow (`POST /api/v1/approvals` kind `poc_replay`, canonical `policy.CanonicalApprovalHash`, operator decide, single-use `approval.Service.Consume`/`ConsumeApproval`, replay job, errors), report export approval workflow (`report_export`), sandbox executor wiring (`SandboxExecutor`/`sandbox.Manager.RunPOC`, offline lab_replica vs rtguard in_scope_target HTTP/curl-only policy, interpreter availability/skip, ML/VM unsupported fail-closed, no host exec), Supervisor `request_report{run_id, profile, language}` + summary card, rtd deterministic-only vs rtw narrative repair/fallback event, exports ZIP/HTML/JSON/MD/Navigator layer schema, retention/caps/safe names, API routes old/new compatibility, UI workflow/static export query params, security invariants, tests/troubleshooting; update `docs/guides/reporting-stats-logs.md` pointer.
- **Verify Docker:**
  - `docker compose run --rm gotool sh -c 'go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && go build ./...'`
  - `docker compose run --rm web sh -c 'npm test'`
  - `docker compose run --rm web sh -c 'npm run build'` then restore `web/tsconfig.json`/`web/next-env.d.ts`, remove `web/tsconfig.tsbuildinfo`
- [x] **Step 1: Write failing e2e/security tests + docs** (`internal/report/u4_e2e_test.go`, `internal/poc/e2e_test.go`, `internal/api/report_poc_security_test.go`, `docs/guides/universal-report-poc-engine.md`, pointer in `docs/guides/reporting-stats-logs.md`).
- [x] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/report ./internal/poc ./internal/api -run 'TestU4|TestPOCE2E|TestReportPOCSecurity' -count=1` → FAIL.
- [x] **Step 3: Implement/fix tests + complete docs** per Interfaces/Tests and Docs above; ensure all security/golden/approval/verification-policy/narrative/redaction/XSS/no-LLM-in-rtd tests pass.
- [x] **Step 4: Run Docker verification:**
  - `docker compose run --rm gotool sh -c 'go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && go build ./...'`
  - `docker compose run --rm web sh -c 'npm test'`
  - `docker compose run --rm web sh -c 'npm run build'`; then restore `web/tsconfig.json`/`web/next-env.d.ts` and remove `web/tsconfig.tsbuildinfo`.
- [x] **Step 5: Commit** `git add internal/report internal/poc internal/api docs/guides/universal-report-poc-engine.md docs/guides/reporting-stats-logs.md && git commit -m "feat(v2-u4): add universal report/PoC e2e security tests and docs"`

---

## Exit Criteria (U4)

- Golden report tests pass for all 4 profiles EN/VI; deterministic sections/blocks and localized headings; M5 legacy reports/APIs unchanged and green; rollup works with empty `run_id`.
- Grounding validator rejects fabricated IDs/actions/citations/CVSS/severity changes, unverified main findings, ungated PoC references, redactor-exact secret leaks, and raw HTML/unsafe links; narrative repair max 2 then explicit deterministic fallback + `report_narrative_dropped` event; rtd never calls LLM/gateway for reports; rtw narrative path tested.
- Verification gate enforces U1 `MinLabReplays` (default 1) and research_repro ≥2 `lab_replica` passes in both `verify.Service` usage and `BuildDocument`; tests cover 0/1/2 passes.
- Verified findings have reproducible PoC packages (`poc/<finding-id>/` script + README + metadata + requirements/expected check when declared) with deterministic `CreatedAt`, hashes, redaction/PII removal, preview, `SecurityCheck` combined expected+safety evaluation; replay only via operator-approved single-use `poc_replay` approval (request via shared `POST /api/v1/approvals`, canonical domain-separated hash, atomic U1 `approval.Service.Consume`) in clean-state hardened sandbox (`SandboxExecutor` + `sandbox.Manager.RunPOC`, offline lab_replica / rtguard HTTP in_scope_target, interpreter probe fail-closed); captures/compares evidence, gated by U1 verification; no host/tool execution during render/export; double-consume race/expired/tamper/replay rejected tests pass.
- Exports: ZIP/MD/JSON/HTML (standalone structured-block CSP-safe, printable, XSS-safe) + ATT&CK Navigator layer; deterministic manifest schema v2 with SHA-256; safe filenames/caps/retention; `report_export` approval flow single-use; zero vault-exact secret/PII leaks in reports/exports/events/artifacts.
- Report service/API/UI: `report.Service` exact methods, `ExportReport` exact signature, `report.Deps.Redactor` threaded through rtd/rtw/API/tests, `poc.Service` single concrete type with package/build/preview/store/replay + approval flow; Supervisor `request_report{run_id, profile, language}` + summary card/link (web UI + API); profile/language preview/export + PoC package preview/replay request UI with EN/VI parity, static export query params, Node tests + Playwright/browser verification; audit events sanitized.
- Docs `docs/guides/universal-report-poc-engine.md` complete and Docker full Go/web tests/build green; commits per task on main, never pushed.

## Risks / Assumptions / Dependencies

- **Dependencies:** U1 (findings/evidence/pocs/poc_runs/verify `MinLabReplays`/`RequiredLabReplays`/shared approvals + canonical hash/attack_steps/cleanup_actions/vault redactor/runtime/scheduler node types) and U2/U3 only for richer finding/timeline/cleanup data; U7 already applied before U4 (does not block U4); M2b/M4/M5 for KB/CVE citations and legacy report model/export; U8 optionally later consumes profile reports for chain display; U4 leaves a `Chains` extension point without depending on U8 tables.
- **Migration renumber:** U4 uses placeholder `000NN_v2_u4_reports.sql`; at execution inspect `ls internal/store/migrations` after M6/M7/U1/U7/U2/U3 applied and renumber all unexecuted migrations together if needed; record mapping in SDD ledger/master roadmap; never edit applied `00001`–`00006_m4_kb.sql`. If U1 schema names differ slightly at execution, adjust the adapter/store helpers, not public M5 outputs.
- **Assumptions:** U1 `verify.Service.RecordPOCRun` remains the single verification writer; U4 calls it rather than directly mutating finding status; U5 Task 11 extends `internal/verify/service.go` with `MarkVerifiedFromResearch` + tests 0/1/2; U4 does not modify verify service. `sandbox.Manager.RunPOC` uses the existing `pwnix-sandbox-web:local` sandbox image with `python3`, `bash`, `curl`; missing interpreter returns explicit `ErrInterpreterUnavailable` with no container execution (never fake success, never host fallback); VM/QEMU PoC replay is rejected fail-closed in U4 (`ErrUnsupportedRuntime`) and documented. `approval.RequestInput` fields map to U1 Task 7 shared service (`ApprovalKind`, `RunID`, `NodeID`, `Description`, `Risk`, `ProposedActionJSON`, `InvocationHash`, `ExpiresAt`); if U1 names an explicit field differently, adapt only the request mapping in `internal/poc/approval.go`/`internal/report/service.go` without changing payload/hash semantics.
- **Risks:** canonical vs legacy finding double counting (dedupe rules + tests); grounding validator over/under-strictness with localized headings (single table + parity tests); HTML sanitization bypass (structured blocks + `html/template` + no `template.HTML` + link allowlist + explicit XSS tests + CSP); PII redaction altering useful evidence (placeholders + documented scope fields); replay approval binding race (single-use transactional consume; double-consume race tests); U1 interface drift (isolate adapter); interpreter/image availability (explicit error/skip logs + docs).

## Plan Self-Review Notes

- Coverage spec §7: grounding deterministic sections + citations (Tasks 2–4), 4 profiles EN/VI (Task 3), PoC package structure/security-check/hash/replay via hardened sandbox + shared approval (Tasks 5–6, 8, 9), exports ZIP/HTML/MD/JSON/Navigator/manifest (Task 7), preview UI/API/render without rerun (Tasks 8–10), redaction/untrusted/license notes (Tasks 2, 4–9, 11), Supervisor request_report + card (Tasks 8, 10).
- Coverage §3.9 `report_runs`/`report_exports` + input_hash (Tasks 1/2/8), `poc_runs` evidence capture (Task 6), approval kinds `poc_replay`/`report_export` via U1 shared flow (Tasks 6, 8, 9), verification policies 0/1/2 passes standard + research_repro (Tasks 2, 6, 11).
- Coverage §8/§10/§12: fail-closed errors/no publish invalid report, tamper/secret/PII/XSS/no-exec tests, docs, Docker verification, rtd no LLM, narrative repair/fallback event, static export + browser verification.
- Task count: 11 tasks; every task has failing-test-first Docker command, Docker verification, commit `feat(v2-u4): ...`; no push, no `.commandcode/`/`.superpowers/` staged.
