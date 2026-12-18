# RT Research V2 U4 - Universal Report / PoC Engine Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Extend the M5 grounded report engine into one canonical finding/evidence/PoC model that deterministically renders four report profiles (bug bounty, client red team, APT/ATT&CK, technical writeup) in EN/VI, packages verified PoCs into reproducible/hash-bound packages replayed only through an approved sandbox, and exports validated ZIP/Markdown/JSON/standalone HTML plus an ATT&CK Navigator layer.

**Architecture:** Keep the M5 `internal/report` model/builder/validator/ZIP exporter and its existing APIs/tests intact. Add a U4 canonical `report.Document` adapter that merges U1 canonical findings/evidence/pocs/poc_runs/attack_steps/cleanup_actions with legacy M5 case-item facts, deterministic profile section compilers + localization, a cross-profile grounding validator, `internal/poc` package/replay services, and profile-aware exports (`report.html`, `attack-navigator.json`, `poc/<finding-id>/...`). Report rendering/export runs in `rtd`/`rtw` with DB/artifacts only (never executes tool/PoC code); only an approved `poc_replay` job in `rtw` may invoke the sandbox executor.

**Tech Stack:** Go 1.26 stdlib (`archive/zip`, `html/template`, `crypto/sha256`, SQLite modernc), existing store/artifacts/vault/verify/runtime/toolcatalog/engine/API packages, Next.js/React static export UI with EN/VI messages, Docker-only tests.

**Spec:** `docs/superpowers/specs/2026-12-17-rt-research-v2-apt-research-upgrade-design.md` §3.5, §3.9, §7, §8, §9, §10 (U4), §12; extends M5 plan `docs/superpowers/plans/2026-12-17-rt-research-m5-reports-stats-logs-hardening.md` and U1 plan `docs/superpowers/plans/2026-12-17-rt-research-v2-u1-apt-foundation.md`.

## Global Constraints

- **100% Docker:** every build/test command runs via `docker compose run --rm gotool ...` or `docker compose run --rm web ...`; never host `go`, `node`, `npm`. Compose file is `compose.yaml`.
- **Depends on U1–U3 being executed:** U1 provides `internal/domain/findings.go` (`Finding`, `Evidence`, `POC`, `POCRun`), `internal/store/findings.go` + `store/attack.go`/`store/cleanup.go`, `internal/verify.Service` (verification hash + `RecordPOCRun`), `vault.Redactor`, `runtime.RuntimeProvider`, policy/approval v2 and node type `report_render`. Do not re-declare those types/files; consume their exported interfaces. If an interface was renamed during U1 execution, adapt the adapter layer only (keep M5 package boundaries).
- **Migration numbering:** current repo has `00001`–`00006_m4_kb.sql`. U1–U3 plans are not executed yet and will take the next numbers (U1 planned 00005–00011 must be renumbered at execution). Do **not** hardcode a colliding number: inspect `internal/store/migrations` at execution and name this plan's single migration `00NN_v2_u4_reports.sql` where `NN` is the next free prefix after all applied U1–U3 migrations. Never edit applied migrations. One migration only.
- Go 1.26, module `rtresearch`, `CGO_ENABLED=0`; SQLite WAL; goose `-- +goose Up/Down`; UTC layout `2006-01-02T15:04:05.000000000Z`; UUID string IDs; deterministic ordering/timestamps; bounded memory/sizes.
- **Grounding:** deterministic sections are authoritative; every action/evidence/citation/ATT&CK technique/cleanup record must reference a stored ID (canonical finding/evidence/poc/poc_run, case item, artifact, invocation, event seq, attack step, cleanup action, KB/CVE source). Never fabricate actions, commands, URLs, CVEs, CVSS vectors/scores, timestamps or findings. Severity only from stored canonical finding; CVSS only when stored/derived from a stored vector. Verified findings only in main sections; unverified/candidate/rejected only in appendix with reason. Persistence section must say `not performed` when unevidenced.
- **Untrusted content:** target/tool/source/KB/case/PoC text is untrusted data; wrap with per-run nonce delimiters in prompts, never in system prompts, truncate/sanitize, escape/neutralize in Markdown/HTML/ZIP; raw HTML/script is forbidden in rendered HTML/Markdown (standalone HTML is `html/template`-escaped, no scripts/external assets).
- **Secrets/DB-only:** provider/intel keys, auth tokens, credentials/loot plaintext, cookies/Authorization headers never appear in artifacts, events, prompts, report model/Markdown/HTML/JSON/ZIP, logs or audit. Redaction (`vault.Redactor` + secret/PII patterns) runs before storing/exporting every generated text/package; only `creds_ref`/placeholders in PoC packages. Never return raw secrets in API responses.
- **No code execution during report/export:** report building, preview, validation, rendering and export never execute PoC/script/artifact content. PoC replay only through an operator-approved single-use approval hash bound to the packaged PoC manifest and a clean-state sandbox (`poc_runner`/runtime ephemeral container/QEMU reset); never host `exec`, never `sh -c` in control-plane code. Untrusted packages are never auto-run.
- **Compatibility:** keep M5 legacy `GET /api/v1/reports` response contract, `/runs/{id}/report*`, `/engagements/{id}/report*` and `ExportRunZIP`/`ExportEngagementZIP` outputs/tests green. New profile behavior is additive; legacy M5 9-section reports continue to work.
- **Tests/verification:** every task starts with failing tests, then implement, then Docker focused tests/full suite/vet/gofmt; web changes: `npm test` + `npm run build`, restore `web/tsconfig.json`/`web/next-env.d.ts`, remove `web/tsconfig.tsbuildinfo`.
- **Git:** commit per task, never push; never stage `.commandcode/` or `.superpowers/`.

## File Structure

| File | Responsibility |
|---|---|
| `internal/domain/report.go` | `ReportProfile`, `ReportLanguage`, `ReportRun`, `ReportExport`, `POCPackage`, enums/defaults |
| `internal/store/migrations/00NN_v2_u4_reports.sql` | `report_runs`, `report_exports`, `poc_packages` tables + indexes |
| `internal/store/report_runs.go` | CRUD/list for report runs/exports/poc packages + additive finding/evidence/poc list helpers |
| `internal/report/canonical.go` | Canonical `Document`, `DocumentFinding`, `AttackStep`, `AttackMatrix`, `CleanupRecord`, `Indicator`, mapper from U1 + M5 facts, `InputHash` |
| `internal/report/profile_sections.go` | 4 deterministic profile section compilers + EN/VI localization strings |
| `internal/report/render_profile.go` | Profile Markdown renderer + section metadata + narrative repair helper |
| `internal/report/validate_profile.go` | Cross-profile grounding validator (IDs/citations/actions/severity/impact/verification gating) |
| `internal/report/html.go` | Standalone sanitized printable HTML renderer (no scripts/external assets) |
| `internal/report/navigator.go` | Deterministic ATT&CK Navigator layer JSON |
| `internal/report/export_profile.go` | Profile ZIP exporter extending M5 caps/safe paths/determinism + manifest v2 |
| `internal/report/service.go` | Orchestrator used by API/engine (`Render`, `Preview`, `Export`, `BuildDocument`) |
| `internal/poc/package.go`, `readme.go`, `manifest.go`, `redact.go`, `replay.go` | PoC package builder/validator/preview, secret/PII sanitization, approval-bound clean-state replay + expected-check evaluator |
| `internal/poc/service.go` | Package/replay orchestrator (`Store`, `Artifacts`, `Verify`, `ApprovalVerifier`, `Executor`, `Redactor`) |
| `internal/engine/report_render.go`, `poc_replay_job.go` | `report_render` node handler and `poc_replay` job in `rtw`; approvals/audit |
| `internal/api/reports_profiles.go`, `poc.go` | Profile report render/list/get/preview/export + PoC package/replay APIs |
| `web/components/ReportsClient.tsx` (+ subcomponents), `web/lib/{api.ts,types.ts,apiPaths.mjs,apiPaths.d.mts}`, `web/messages/{en,vi}.json` | Profile/language preview/export UI + PoC package preview/replay UI, EN/VI parity |
| `internal/report/u4_e2e_test.go`, `internal/poc/e2e_test.go`, `docs/guides/universal-report-poc-engine.md` | Golden reports, replay/security e2e tests, operator docs |

---

### Task 1: Report profile domain, report_runs/report_exports/poc_packages schema + store

**Files:**
- Create: `internal/domain/report.go`, `internal/store/migrations/00NN_v2_u4_reports.sql`, `internal/store/report_runs.go`
- Test: `internal/store/v2_report_runs_test.go`, `internal/domain/report_test.go`

**Interfaces:**
- `domain.ReportProfile` (`bug_bounty|client_redteam|apt_attack|technical_writeup`) + `Valid()`, `domain.ReportLanguage` (`en|vi`) + `Valid()`, `DefaultReportProfile = bug_bounty`, `DefaultReportLanguage = en`.
- `domain.ReportRun{ID, EngagementID, RunID, Profile, Language, InputHash string; Status ReportRunStatus; ArtifactID string; CreatedAt, UpdatedAt time.Time}`; statuses `pending|rendered|failed`.
- `domain.ReportExport{ID, ReportRunID, Format string; ArtifactID, SHA256 string; SizeBytes int64; CreatedAt time.Time}`; formats `zip|md|json|html`.
- `domain.POCPackage{ID, FindingID, POCID, PackageArtifactID, ManifestSHA256, Entrypoint, Language, Status string; CreatedAt, UpdatedAt time.Time}`; package statuses `draft|packaged|verified|invalid`.
- Store: `CreateReportRun/GetReportRun/ListReportRunsByEngagement/ListReportRunsByRun/UpdateReportRunStatus`, `CreateReportExport/ListReportExportsByReportRun/GetLatestReportExport`, `CreatePOCPackage/GetPOCPackage/ListPOCPackagesByFinding/UpdatePOCPackageStatus`, plus additive `ListEvidenceByEngagement`, `ListPOCRunByPOC`/`ListPOCRunByFinding` if U1 only exposes a narrower query.

- [ ] **Step 1: Write failing tests** (`internal/domain/report_test.go`, `internal/store/v2_report_runs_test.go`)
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
    /* invalid profile/format rejected; package round trip; engagement delete cascade */
}
func TestPOCPackageRoundTripAndValidation(t *testing.T) {
    /* seed finding+poc via store; package status draft -> packaged; invalid status rejected; list by finding ordered */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/domain ./internal/store -run 'TestReportEnums|TestReportRunExport|TestPOCPackage' -count=1` → FAIL.
- [ ] **Step 3: Implement**
  - Migration (next free `00NN`): `report_runs(id TEXT PK, engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE, run_id TEXT NOT NULL DEFAULT '', profile TEXT NOT NULL, language TEXT NOT NULL, input_hash TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', artifact_id TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)` + indexes `(engagement_id, created_at)`, `(run_id)`; `report_exports(id TEXT PK, report_run_id TEXT NOT NULL REFERENCES report_runs(id) ON DELETE CASCADE, format TEXT NOT NULL, artifact_id TEXT NOT NULL DEFAULT '', sha256 TEXT NOT NULL DEFAULT '', size_bytes INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL)` + index; `poc_packages(id TEXT PK, finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE, poc_id TEXT NOT NULL REFERENCES pocs(id) ON DELETE CASCADE, package_artifact_id TEXT NOT NULL DEFAULT '', manifest_sha256 TEXT NOT NULL DEFAULT '', entrypoint TEXT NOT NULL DEFAULT '', language TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'draft', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)` + index `(finding_id, created_at)`; `-- +goose Down` drops in reverse order. Use `formatTime`/`parseTime`; validate enums; map missing to `ErrNotFound`; ensure `GetReportRun` with `run_id` empty works for engagement rollups (nullable logic via empty string).
  - `domain/report.go` constants/validators/default helpers only; no transport/UI strings.
- [ ] **Step 4: Run focused then full suite + `go vet ./...` + `gofmt -l .` (must be empty).**
- [ ] **Step 5: Commit** `git add internal/domain/report.go internal/domain/report_test.go internal/store/report_runs.go internal/store/v2_report_runs_test.go internal/store/migrations/00NN_v2_u4_reports.sql && git commit -m "feat(v2-u4): add report profile schema and report run store"`

---

### Task 2: Canonical report document + grounded adapter (U1 findings/evidence/PoCs + M5 case items)

**Files:**
- Create: `internal/report/canonical.go`, `internal/report/canonical_test.go`
- Modify: `internal/report/build.go` only to export/reuse pure helpers (sanitization/truncation/ledger loading) without changing M5 behavior.

**Interfaces:**
- `const DocumentVersion = 2`.
- `type Document struct { Version int; GeneratedAt time.Time; Profile domain.ReportProfile; EngagementID, RunID string; Environment, EngagementProfile string; InputHash string; Scope ScopeSection; Findings []DocumentFinding; Actions []ActionRecord; AttackSteps []AttackStep; AttackMatrix AttackMatrix; PersistenceTimeline []ActionRecord; PersistenceNotPerformed bool; Cleanup []CleanupRecord; Indicators []Indicator; Graph GraphSection; Appendix AppendixSection; Provenance ProvenanceInfo; Warnings []string }`.
- `type DocumentFinding struct { ID string \`json:"id"\`; Canonical bool; SourceID string; SourceKind string ("finding"|"case_item"); Title, Severity, CVSSVector string; CVSSScore *float64; Category string; CWEIDs, CVEIDs, ATTACKTechniques, AffectedAssets []string; Summary, Impact, Remediation, Detection, RootCause, Reasoning string; VerificationStatus, Confidence, ProvenanceAgent, ProvenanceNode string; Evidence []EvidenceRef; POC *POCRef; ReproductionSteps []string; Verification *VerificationRecord; AppendixReason string }`.
- `type VerificationRecord struct { Status string; POCID string; POCRunID string; VerificationHash string; Mode string; Result string; EvidenceID string; VerifiedAt *time.Time; OperatorOverride bool; Reason string }`.
- `type AttackStep struct { ID, RunID string; Timestamp time.Time; Tactic, TechniqueID, TechniqueName, Platform, Target, Outcome, EvidenceRef string }`.
- `type AttackMatrix struct { Tactics []string; Techniques []TechniqueCoverage }`; `TechniqueCoverage{TechniqueID, TechniqueName string; Tactics []string; Steps int; Outcome string; EvidenceIDs []string}`.
- `type CleanupRecord struct { ID, Kind, TargetRef, Status, ResultArtifactID string; AttestationJSON string; CreatedAt, UpdatedAt time.Time }` (sanitized, no command secrets).
- `type Indicator struct { Type, Value, SourceEvidenceID, Confidence string }` (only grounded values from evidence metadata/attack steps; bounded; redacted).
- `type BuildDocumentOptions struct { EngagementID, RunID string; Profile domain.ReportProfile; IncludeUnverified bool }`.
- `func BuildDocument(ctx context.Context, deps Deps, opts BuildDocumentOptions) (*Document, *Ledger, error)`; `func (d *Document) ComputeInputHash() (string, error)` (canonical JSON excluding `GeneratedAt`/`InputHash`/`Warnings`).
- Mapping rules (deterministic, documented in code comments):
  - Canonical `findings` for engagement/run are authoritative; canonical `evidence` linked by `finding_id` (and engagement-level evidence by ID when referenced) maps to `EvidenceRef`; canonical `pocs` + latest `poc_runs` map to `POCRef`/`VerificationRecord`; legacy M5 case-item findings are adapted with `Canonical=false` and deduped only when they reference the same canonical finding ID/source artifact; no double counting.
  - Verification gate: canonical finding main only if `status==verified` AND latest `poc_runs` has `result==pass && mode==lab_replica` AND `pocs.status==verified` AND `pocs.verification_hash` matches recomputed `sha256(pocID + script artifact ID + expected_check_json)` (same formula as U1 verify); legacy case-item verified follows M5 rule (`caseVerified`). Everything else goes to appendix with `AppendixReason` (`unverified`, `candidate`, `rejected`, `poc_not_replayed`).
  - Actions/exploits from stored `tool_invocations` and events (reuse M5 builder logic); AttackSteps from U1 `attack_steps` (deduped, ordered timestamp/ID) plus findings' `attack_technique_ids_json`; cleanup from U1 `cleanup_actions`; persistence from `persistence_items`/attack steps/event markers, else `PersistenceNotPerformed=true`; indicators only from stored evidence metadata or fields (never invented extraction from prose).
  - Scope/policy from stored engagement + scope rules; graph via M5 graph loader; citations via M5 KB/CVE citation builder (http/https only, stored metadata).
  - Severity validation: allowed set only; CVSS only if a stored finding/evidence metadata JSON contains a valid `cvss_vector` (CVSS v3.1 metric syntax check) with optional `cvss_score` in 0..10; otherwise omitted (no computed/fabricated scores).
  - Every untrusted text field passes `sanitizeInline`/`sanitizeMultiline` and length caps from M5; deterministic sort order by timestamp then ID.

- [ ] **Step 1: Write failing tests** (`internal/report/canonical_test.go`, real SQLite store + artifacts + seeded U1 rows)
```go
func TestBuildDocumentMergesCanonicalAndLegacyWithGate(t *testing.T) {
    /* seed engagement/run + U1 finding verified with lab_replica pass + matching verification_hash and script artifact;
       another canonical finding with only in_scope_target pass; one legacy M5 verified case item; one rejected canonical.
       BuildDocument bug_bounty -> verified main has canonical+legacy once (no dup), appendix has unverified/rejected with reasons,
       verification record grounded, evidence/poc refs exist, actions only from stored invocations/events, input_hash stable across calls. */
}
func TestBuildDocumentNoFabricatedPersistenceAndCVSS(t *testing.T) {
    /* no persistence rows -> PersistenceNotPerformed true;
       finding metadata with cvss_vector "CVSS:3.1/AV:N/..." + score stored -> populated;
       finding without vector -> CVSSScore nil/CVSSVector ""; invalid vector ignored + warning. */
}
func TestBuildDocumentInputHashChangesWithStoredData(t *testing.T) {
    /* change finding status/evidence/attack step -> hash changes; GeneratedAt change alone -> same hash. */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/report -run 'TestBuildDocument' -count=1` → FAIL.
- [ ] **Step 3: Implement** `canonical.go` using existing `store`, `verify` hash helper (export a shared `verify.ComputePOCVerificationHash(poc, expectedCheckJSON)` or re-implement identically in `report` with a cross-package test asserting equality), `BuildLedger`/`BuildEngagementLedger` extended with Document IDs if needed; keep all M5 tests green. Add tests for empty engagement (valid empty document), caps/bounds, redaction of secret strings in titles/excerpts.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/report/canonical.go internal/report/canonical_test.go internal/report/build.go && git commit -m "feat(v2-u4): add canonical grounded report document adapter"`

---

### Task 3: Four report profiles — deterministic sections + EN/VI localization

**Files:**
- Create: `internal/report/profile_sections.go`, `internal/report/render_profile.go`, `internal/report/profile_render_test.go`

**Interfaces:**
- `type ProfileSection struct { ID string; Heading string; Markdown string; GroundedIDs []string }`.
- `type RenderedReport struct { Profile domain.ReportProfile; Language string; Markdown string; Sections []ProfileSection; HeadingOrder []string }`.
- `func ProfileHeadings(profile domain.ReportProfile, lang string) []string` — exact hardcoded EN/VI headings per profile:
  - `bug_bounty`: `Title`, `Severity & CVSS`, `Affected Asset`, `Summary`, `Steps to Reproduce`, `PoC Script`, `Impact`, `Evidence`, `Remediation`, `References`.
  - `client_redteam`: M5 9-section set (Executive Summary, Scope & Authorization, Recon & Attack Surface, Findings, Exploitation Results, Persistence & Evasion Timeline, Impact Remediation & Detection, Attack Graph Snapshot, Appendix) with exact M5-consistent headings (`Impact, Remediation & Detection`).
  - `apt_attack`: `ATT&CK Matrix Coverage`, `Attack Timeline`, `Persistence & Evasion`, `Cleanup & Rollback Attestation`, `Detection Opportunities`, `Indicators`, `Environment & Scope`, `Appendix`.
  - `technical_writeup`: `Root Cause`, `Exploitation Reasoning`, `PoC Walkthrough`, `Fix & Remediation`, `Verification & Reproducibility`, `References`.
  - Vietnamese equivalents hardcoded in the same table (no UI i18n dependency); headings include localized suffix note where required (`not performed` phrase must still appear verbatim inside persistence/apt sections, matching M5 validation convention).
- `func RenderProfile(doc *Document, lang string) (RenderedReport, error)`; `func RenderProfileMarkdown(doc *Document, lang string) (string, error)`.
- Deterministic content rules:
  - only `doc.Findings` with verified status in main; appendix renders unverified/candidate/rejected with `AppendixReason`; no raw untrusted HTML; all list items numbered for reproducible steps; bug bounty includes one-command PoC reference (`poc/<finding-id>/...`, never inline secret) and curl/HTTP excerpt only from a stored verified `.http`/curl artifact with secrets redacted by placeholder; CVSS line only when grounded (else `CVSS not recorded`); technical writeup uses short plain-language paragraphs, glossary note for acronyms present in doc; APT renders matrix coverage from `AttackMatrix`, timeline rows from stored steps, cleanup status/attestation from `Cleanup`, environment explicitly `lab|production`, indicators only grounded; client red team includes recon/graph/actions from `Document`.
  - All prose escapes/neutralizes Markdown metacharacters and raw HTML; untrusted URLs are not auto-linked unless grounded citation; length caps reused.
- [ ] **Step 1: Write failing tests** (`internal/report/profile_render_test.go`)
```go
func TestProfileHeadingsENVIParity(t *testing.T) {
    /* for all 4 profiles: EN and VI renderings contain exactly ProfileHeadings in order; every heading unique;
       no UI locale input needed; EN headings differ from VI headings (translated). */
}
func TestRenderProfilesOnlyVerifiedMainAndDeterministic(t *testing.T) {
    /* fixture with verified/unverified canonical + legacy findings, actions, attack steps, cleanup, PoC:
       bug_bounty has numbered steps, severity, impact, evidence, references, poc path for verified only;
       client_redteam includes scope/findings/exploitation/persistence/impact/graph/appendix;
       apt_attack lists technique IDs/timeline/cleanup attestation/environment lab;
       technical_writeup has root cause/reasoning/walkthrough/fix; unverified ID absent from main;
       render twice with same doc -> byte identical; empty engagement -> valid profiles with "not performed" where applicable. */
}
func TestRenderProfileNeutralizesUntrustedMarkdown(t *testing.T) {
    /* finding title/evidence excerpt with "<script>", "[x](javascript:...)", "```" fences, fake headings, secret ->
       output has no raw HTML/script/javascript link/heading injection, redaction placeholder present, bounded. */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/report -run 'TestProfileHeadings|TestRenderProfiles|TestRenderProfileNeutralizes' -count=1` → FAIL.
- [ ] **Step 3: Implement** section compilers that consume only `Document` fields; no map iteration; reuse M5 `sanitizeInline`/`sanitizeMultiline`; add `SectionHeadings` table; narrative hook slot in blockquote/plain section only after validation (Task 4).
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/report/profile_sections.go internal/report/render_profile.go internal/report/profile_render_test.go && git commit -m "feat(v2-u4): add deterministic report profiles with EN/VI localization"`

---

### Task 4: Cross-profile grounding validator, severity/impact rules, verification gating + narrative repair

**Files:**
- Create: `internal/report/validate_profile.go`, `internal/report/validate_profile_test.go`
- Modify: `internal/report/validate.go` (additive ledger helpers only), `internal/agents/reporter.go` (+ tests) for profile-aware narrative prompt (no tools; nonce-wrapped digests).

**Interfaces:**
- `func ValidateDocument(doc *Document, ledger *Ledger) []error`; `func ValidateProfileRendered(rr RenderedReport, doc *Document, ledger *Ledger) []error`.
- Rules (fail-closed, collect all errors deterministically):
  - Profile/language allowed; rendered headings exactly `ProfileHeadings` in order, no extra/duplicate top-level headings; Markdown size cap.
  - Every finding/evidence/action/attack step/cleanup/indicator/PoC/citation reference exists in ledger and matches stored metadata; no unknown UUID/artifact/invocation/event/citation/technique; URLs only grounded http/https; CVE format `CVE-\d{4}-\d{4,}` and grounded; ATT&CK id format `T\d{4}(\.\d{3})?` and present in stored `attack_steps`/finding technique IDs; CWE format `CWE-\d+` and grounded.
  - Verification gating: verified-only main; unverified/candidate/rejected only appendix with non-empty reason; PoC package/replay section only for verified finding with passing lab_replica run + matching verification hash; `PersistenceNotPerformed` requires exact `not performed` phrase in persistence/APT section; APT environment matches stored engagement environment; cleanup records match stored `cleanup_actions` statuses (no marking failed/pending as done); bug bounty required fields non-empty for verified findings (title, severity, affected asset, summary, >=1 reproduction step, impact, remediation, evidence, references may be empty only when no stored citations).
  - Severity/impact rules: allowed severity set and match stored canonical severity; high/critical verified findings require non-empty grounded impact + remediation; CVSS present only with stored valid vector; narrative cannot introduce new severity/CVSS/IDs/URLs.
  - Untrusted safety: no raw HTML tags/script/style/event handlers/`javascript:`/`data:` links; no markup fences that break section structure; no secret patterns (scanner rejects any `[REDACTED]`-eligible secret or vault exact secret leak).
- `func RenderWithRepair(ctx context.Context, doc *Document, lang string, narrate func(ctx context.Context, req NarrativeRequest) (string, error), maxRepairs int) (RenderedReport, error)` — deterministic sections always rendered; optional narrative attempted; on validation failure retries narrative up to 2 repair attempts with validation errors (sanitized, no secrets) then drops narrative and keeps deterministic report? Spec §8: "report citation validation fail → repair tối đa 2 lần rồi trả lỗi render (không publish report sai)". Enforce: deterministic structure validation failure never repaired (return error, never publish); narrative grounding failure: 2 repair attempts then return sentinel error `ErrNarrativeUngrounded` if narrative was required, or discard with warning/event when optional (mirror M5 behavior; choose required=false for profiles where narrative optional, `RequireNarrative` in options for tests). Provide `RepairAttempts` returned in result/event.
- `agents.ReporterRequest` adds `Profile domain.ReportProfile` and `SectionDigest`; reporter prompt includes profile section outline, plain-text constraints (no headings/HTML/URLs/UUIDs/CVEs), nonce wrap; Reporter stays tool-less.

- [ ] **Step 1: Write failing tests** (`internal/report/validate_profile_test.go`)
```go
func TestValidateProfileRejectsGroundingTampers(t *testing.T) {
    /* build valid doc + rendered all profiles; table of mutations each must fail:
       unknown evidence ID, fabricated citation URL, fabricated event seq, finding status downgraded/upgraded,
       unverified finding moved to main, severity inflated, CVSS added without stored vector, technique not grounded,
       cleanup marked done when stored failed, APT env mismatch, missing "not performed", secret pattern in evidence,
       raw <script>/javascript: link, duplicate/reordered heading. */
}
func TestNarrativeRepairMaxTwoThenFailClosed(t *testing.T) {
    /* fake narrator returns ungrounded narrative twice; third returns grounded -> success with attempts=3;
       always bad with RequireNarrative -> ErrNarrativeUngrounded and no report artifact; deterministic validation error not repairable. */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/report ./internal/agents -run 'TestValidateProfile|TestNarrativeRepair' -count=1` → FAIL.
- [ ] **Step 3: Implement** validator reusing `Ledger` sets + new canonical ID sets (extend `BuildDocument` to return ledger including canonical finding/evidence/poc/attack step/cleanup IDs; if needed add `DocumentLedger` interface); sanitize validation error messages (no raw secrets/content, only paths/codes/IDs); agent prompt tests verify nonce wrapping/no tools.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/report/validate_profile.go internal/report/validate_profile_test.go internal/report/validate.go internal/agents/reporter.go internal/agents/agents_test.go && git commit -m "feat(v2-u4): add cross-profile grounding validator and narrative repair"`

---

### Task 5: `internal/poc` package builder, README/metadata, redaction/preview, manifests/hashes

**Files:**
- Create: `internal/poc/package.go`, `internal/poc/readme.go`, `internal/poc/manifest.go`, `internal/poc/redact.go`, tests `package_test.go`, `readme_test.go`, `redact_test.go`

**Interfaces:**
- `type ExpectedCheck struct { Kind string \`json:"kind"\`; Value string \`json:"value"\`; StatusCode int \`json:"status_code,omitempty"\`; JSONPath string \`json:"json_path,omitempty"\`; Description string \`json:"description"\` }` — kinds `marker|status|json_path|http_status`; strict validation (`marker` non-empty ≤200; `json_path` simple dotted path `$.a.b`; `http_status` 100..599; only one kind per package; `SecurityCheck` also supports combined? keep single expected check matching U1 `expected_check_json`).
- `type PackageFile struct { Path string; Role string ("entrypoint"|"readme"|"metadata"|"requirements"|"fixture"|"config"); MediaType string; Data []byte; SHA256 string; Size int64; Redacted bool }`.
- `type Package struct { SchemaVersion int; FindingID, POCID, Title, Language, Entrypoint, Interpreter string; Files []PackageFile; Manifest Manifest; ManifestSHA256 string; VerificationHash string; Status string; Warnings []string }`.
- `type Manifest struct { SchemaVersion int; FindingID, POCID string; Title string; Language, Entrypoint, Interpreter string; ExpectedCheck ExpectedCheck; VerificationHash string; RequiredTools []string; NetworkMode string; Cleanup string; LicenseNote string; Files []ManifestFile; CreatedAt? (deterministic: derived from POC/case timestamp, not wall clock) }`.
- `type BuildInput struct { EngagementID, RunID, FindingID, POCID string; ExistingReadme []byte; ConfigPlaceholders []string; RedactPII bool }`.
- `func BuildPackage(ctx context.Context, deps Deps, in BuildInput) (*Package, error)`:
  - Requires finding status verified (via canonical validation rule) and existing `pocs` row with script artifact, expected check, language in `python|bash|http|other`; entrypoint `poc.py`/`poc.sh`/`poc.http`/`poc.curl.sh`; interpreter `python3|bash|curl|http`; README deterministic template (1-paragraph explanation, Prerequisites, one-line Run command with placeholders `<TARGET>`/`<TOKEN>`, Expected output/marker, Safety & Cleanup, License note); include `requirements.txt` only if declared by PoC metadata (validated package names); config placeholder template (no secrets); `metadata.json` manifest.
  - Assemble from stored artifact bytes read via `artifacts.Store.Read` with bounds; never executes content; file caps (per-file 256 KiB entrypoint/README, total 1 MiB) and safe names; reject NUL/binary in text scripts unless `other` allowed as text only.
  - **Redaction/sanitization:** `poc.Sanitize` applies `vault.Redactor.RedactBytes` + regex/pattern removers for `Authorization: Bearer ...`, `Cookie:`, `Set-Cookie:`, `password=`, API keys (`sk-`, `AKIA`, `ghp_`, `eyJ` JWTs), private key blocks (`-----BEGIN ... PRIVATE KEY-----`), and optional PII (email addresses, phone numbers) replacing with explicit placeholders (`<REDACTED_SECRET>`, `<TARGET>`, `<USER_EMAIL>`) or `[REDACTED]`; counts redactions; if a secret appears in entrypoint, rewrite to placeholder and record warning; missing required placeholder → validation warning/error. `Preview(pkg) PreviewView` returns metadata + sanitized file excerpts (≤4 KiB/file, total ≤32 KiB) and redaction markers, never full raw script/secrets.
  - `ValidatePackage(pkg *Package, ledger) []error`: path/size/charset, no `..`/absolute/NUL, single entrypoint matching language, expected check valid, verification hash present and matches U1 formula, manifest hashes match bytes, no secret patterns remain (scanner double-checks), README has run command/expected marker/safety, verification gating.
  - `PlanPackageArtifact(pkg) ([]byte, error)` produces deterministic canonical package bundle (JSON manifest + base64? No: use deterministic tar/zip bytes or store each file as artifact and manifest references artifact IDs — choose: store each file as artifacts via store and package manifest JSON `PackageArtifact` referencing artifact IDs + sha256; `poc_packages.package_artifact_id` stores manifest artifact). Define `StorePackage(ctx, deps, pkg) (*domain.POCPackage, error)` using `artifacts.Store.Put` (trust `derived`, media types) + `poc_packages` row.

- [ ] **Step 1: Write failing tests**
```go
func TestBuildPackageForVerifiedFindingRedactsSecrets(t *testing.T) {
    /* seed verified finding + poc with script artifact containing Authorization Bearer sk-..., Cookie, email, password; expected check marker;
       BuildPackage -> files README.md/poc.py/metadata.json/requirements? only when declared; no secret/email in any file;
       placeholders present; manifest hashes match file bytes; verification_hash matches U1 formula; entrypoint path poc-<id> safe;
       preview truncated + redacted marker counts; unverified finding -> error; invalid expected check -> error. */
}
func TestPackagePathSafetyAndCaps(t *testing.T) {
    /* oversized script rejected; binary/NUL rejected; weird finding id sanitized; manifest deterministic across two builds with fixed timestamps. */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/poc -count=1` → FAIL.
- [ ] **Step 3: Implement** package builder using `store`, `artifacts`, `verify` hash helper, `vault.Redactor`, `domain.Finding/POC`; add `artifacts.Store` bound reads; no network/sandbox calls; all errors sanitized sentinels.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/poc && git commit -m "feat(v2-u4): add sanitized reproducible PoC package builder"`

---

### Task 6: Approval-bound clean-state PoC replay, expected-check comparison, evidence capture

**Files:**
- Create: `internal/poc/service.go`, `internal/poc/replay.go`, tests `replay_test.go`, `service_test.go`

**Interfaces:**
- `type SandboxRequest struct { EngagementID, RunID, NodeID, FindingID, POCID, PackageArtifactID, ManifestSHA256, Entrypoint, Interpreter string; Args []string; NetworkMode string; Env map[string]string; Timeout time.Duration; CleanState bool; LabReplica bool; TargetRef string; ApprovalID, ApprovalHash string }`.
- `type SandboxResult struct { ExitCode int; Stdout, Stderr []byte; StdoutArtifactID, StderrArtifactID string; ResponseStatus int; DurationMS int64; Truncated bool; ContainerCleaned bool; SnapshotReset bool }`.
- `type Executor interface { RunPOC(ctx context.Context, req SandboxRequest) (SandboxResult, error) }` — production implementation wraps the approved `poc_runner`/runtime hardened ephemeral container (network off in lab_replica; in-scope target runs through `rtguard`/`rtnet` with approval + scope; QEMU reset snapshot when `LabReplica` requires VM). Nil executor fails closed.
- `type ApprovalVerifier interface { ValidateForPOC(ctx context.Context, approvalID, approvalHash string) error }` — wraps existing approvals store/policy: approval must be approved, not expired (15m), single-use hash matching `poc.ApprovalHash(pkg, mode, args)` = sha256(manifest_sha256 + entrypoint + interpreter + sorted args + mode + finding/poc IDs); consume/record on use atomically via store; mismatch/expiry/used/out-of-scope → `ErrApprovalInvalid`/`ErrApprovalHashMismatch`.
- `type ReplayService struct { Store *store.Store; Artifacts *artifacts.Store; Verify *verify.Service; Executor Executor; Approvals ApprovalVerifier; Redactor *vault.Redactor; Now func() time.Time; DefaultTimeout time.Duration }`.
  - `func (s *ReplayService) Replay(ctx context.Context, req ReplayRequest) (domain.POCRun, error)`; `ReplayRequest{POCID, FindingID, RunID, NodeID, Mode domain.POCRunMode (lab_replica|in_scope_target), Interpreter string; Args []string; ApprovalID, ApprovalHash, PackageID string; TargetRef string; Timeout time.Duration}`.
  - Flow: load pocs/finding/package; verify approval hash and consume; execute via `Executor` only (never direct exec); enforce `Mode==lab_replica` uses `CleanState=true`, `LabReplica=true`, network off except target-specific approval for in_scope_target; capture stdout/stderr ≤256 KiB each as untrusted artifacts (redacted via `Redactor` before storing AND before evidence excerpt); evaluate expected check:
    - `marker`: substring present in redacted/raw stdout+stderr (case-sensitive exact marker; no regex blowups);
    - `status`: process exit code match (e.g. expected `0`);
    - `http_status`: sandbox-reported HTTP status equals expected;
    - `json_path`: parse bounded JSON stdout (≤256 KiB) and extract simple dotted path, compare string/number/bool to expected value.
  - Record `evidence` kind `poc_run` (artifact_id=combined run transcript or stdout artifact, sha256, provenance_json with package/manifest/approval ids, trust `derived`) then call `Verify.RecordPOCRun` (pass only if expected check matched AND `ContainerCleaned`/scope checks ok; error path result `error` leaves finding unverified); update package status `verified`/`invalid` accordingly; append event `poc_replayed` with IDs/result only (no stdout/secrets); return run.
  - Fail-closed checks: missing executor/approval verifier → error no execution; container cleanup false → result `error`; command args cap (≤10, each ≤512 chars, no NUL/newlines); interpreter whitelist; network mode whitelist; timeout clamp 1..120s.

- [ ] **Step 1: Write failing tests** (`internal/poc/replay_test.go`)
```go
func TestReplayDeniesWithoutMatchingApprovalOrExecutor(t *testing.T) {
    /* nil executor -> error no run; hash mismatch/wrong approval/expired -> ErrApprovalHashMismatch/ErrApprovalInvalid and fake executor call count 0;
       reused approval -> denied (single use). */
}
func TestReplayExpectedChecksAndVerificationGate(t *testing.T) {
    /* fake executor with marker/status/http_status/json_path outputs:
       pass lab_replica with matching marker -> poc_runs pass, evidence poc_run exists with sha256, finding verified via verify.Service, event no stdout;
       marker missing -> fail, finding stays candidate; cleanup false -> error; stdout secret redacted in artifact; in_scope_target pass alone does not verify. */
}
```
- [ ] **Step 2: Run failing** → FAIL.
- [ ] **Step 3: Implement** `replay.go`, `service.go`, `ApprovalHash`; production `poc.Executor` adapter (in `internal/engine/poc_replay_job.go` Task 8 or here as separate `sandbox_executor.go`) using U1 runtime/dind ephemeral container with read-only rootfs, tmpfs, CapDrop ALL, no-new-privileges, user non-root, network none for lab_replica/scope-guarded proxy otherwise, mounts package script only at `/work/poc` read-only, captures output with bounds, force-removes container and verifies cleanup; no secrets in container create/env except allowed placeholders; test adapter with fake dind (no host shell).
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/poc && git commit -m "feat(v2-u4): add approval-bound clean-state PoC replay and evidence capture"`

---

### Task 7: Profile exports — extended ZIP, sanitized standalone HTML, JSON/MD, ATT&CK Navigator layer

**Files:**
- Create: `internal/report/html.go`, `internal/report/navigator.go`, `internal/report/export_profile.go`, tests `html_test.go`, `navigator_test.go`, `export_profile_test.go`

**Interfaces:**
- `type ProfileExportOptions struct { EngagementID, RunID string; Profile domain.ReportProfile; Language string; IncludeEvidence bool; RedactPII bool; Now func() time.Time }`.
- `func ExportProfileZIP(ctx context.Context, deps Deps, opts ProfileExportOptions) ([]byte, ExportManifest, error)`; `func RenderHTML(doc *Document, rr RenderedReport) ([]byte, error)`; `func BuildAttackNavigatorLayer(doc *Document) ([]byte, error)`; `func RenderDocumentJSON(doc *Document) ([]byte, error)`.
- ZIP uses M5 `packageExport`/caps/safe filename helpers (reuse `MaxExportArtifactBytes=2MiB`, `MaxExportTotalEvidenceBytes=32MiB`, `MaxExportZIPBytes=64MiB`; add `MaxExportPackageFiles=500`, `MaxExportProfileZIPFiles=1000`):
  - `report.md` (selected profile + language), `report.html` (standalone sanitized printable), `report.json` (canonical Document JSON), `graph.json`, `graph.mmd`, `attack-navigator.json`, `poc/<finding-id>/<entrypoint|README.md|metadata.json|requirements.txt|config...>` (verified findings only; from Task 5 package builder; safe sanitized finding-id folder, no exec bits, script mode 0644), `evidence/` (sanitized/capped selected evidence artifacts by ID/SHA dedupe), `manifest.json` (schema_version 2: kind `profile_report`, engagement/run IDs, profile, language, input_hash, generated_at, files with path/sha256/size/kind/trust/provenance, skipped).
  - Legacy `ExportRunZIP`/`ExportEngagementZIP` remain output-compatible (still schema_version 1 required files); new exporter reuses internal helpers without changing old public behavior/tests.
- **HTML:** `html/template` with all values autoescaped; render structured sections (headings, paragraphs, lists, code blocks, tables) from RenderedReport/Document — never inject raw Markdown untrusted HTML; inline CSS only, `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">`, no `<script>`, no external fonts/images/styles/links except grounded citation `href` with `http`/`https`, `rel="noopener noreferrer nofollow"`; printable CSS (`@media print`); cap size 8 MiB.
- **ATT&CK Navigator:** deterministic JSON layer (`version: "4.5"`, `name`, `versions: {attack: "16", navigator: "4.9"}`, `domain: "enterprise-attack"`, `description`, `techniques`, `gradient`, `sorting: 0`, `hideDisabled: true`, `selectTechniques: true`); techniques from `doc.AttackMatrix`/`AttackSteps` only, IDs validated `^T\d{4}(\.\d{3})?$`, sorted by ID; score deterministic from outcome/evidence (`1..100` mapping: step with verified evidence/outcome success 100, partial/other evidenced 50, inferred-not-grounded never included; state table documented), `color` fixed palette by tactic/severity, `comment` sanitized ≤200 chars (IDs/technique/target/outcome only, no secrets), `metadata` with grounded step/evidence IDs; non-enterprise platform filtered or noted; dedupe technique IDs merging comments.
- **Redaction:** generated Markdown/HTML/JSON/navigator/manifest text passes `vault.Redactor` + secret patterns + `Authorization`/`Cookie` header scrubbing; optional PII (emails/phones) scrubbed by default (`RedactPII=true`) except stored scope contact fields? To avoid changing scope facts, scrub emails/phones in appendix evidence/snippets and titles; scope fields keep structured engagement metadata (operator-provided, not untrusted). Re-run validation after redaction to ensure IDs still grounded; redaction never alters IDs.
- **Safe names/caps:** all zip paths normalized, `filepath.Base`-like sanitize `[A-Za-z0-9._-]`, collapse `..`, unique suffix on collision, sorted entries, fixed timestamps from `doc.GeneratedAt` (or deterministic `Now`), verify manifest hashes match bytes exactly, cap total size; oversized artifacts skipped + recorded in manifest `skipped`; no duplicate entries.

- [ ] **Step 1: Write failing tests** (`internal/report/export_profile_test.go`, `html_test.go`, `navigator_test.go`)
```go
func TestProfileZIPContentsAndManifest(t *testing.T) {
    /* verified + unverified findings, attack steps, cleanup, citations, artifact evidence with secret strings:
       ExportProfileZIP bug_bounty + apt_attack en/vi -> zip contains report.md/html/json, graph.json/mmd, attack-navigator.json,
       poc/<finding-id>/poc.py+README.md+metadata.json (verified only), evidence/, manifest.json schema 2 with matching hashes/sizes;
       sorted deterministic; artifact caps/traversal names skipped/sanitized; legacy ExportRunZIP unchanged (compare required files schema 1). */
}
func TestStandaloneHTMLXSSSafe(t *testing.T) {
    /* untrusted title/evidence with <script>, <img onerror>, </style>, javascript: link, " onmouseover= -> output contains no script/handler/javascript:,
       CSP meta present, no external http asset, grounded citation link allowed with rel, printable CSS present. */
}
func TestNavigatorLayerGroundedAndDeterministic(t *testing.T) {
    /* attack steps T1059.001/T1021.002 + finding technique -> valid layer json, sorted techniques/unique, score/color deterministic,
       comment sanitized/no secrets, invalid technique rejected from builder input or returns error; no untrusted claim of technique. */
}
func TestExportProfileNoSecretOrPIILeak(t *testing.T) {
    /* vault exact secret, Authorization bearer, cookie, email, phone in evidence/poc text -> absent from every zip file/manifest; [REDACTED] present. */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/report -run 'TestProfileZIP|TestStandaloneHTML|TestNavigator|TestExportProfileNoSecret' -count=1` → FAIL.
- [ ] **Step 3: Implement** html/navigator/export_profile reusing M5 export helpers; keep old tests green; check all errors are sanitized sentinels (no content).
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/report/html.go internal/report/navigator.go internal/report/export_profile.go internal/report/html_test.go internal/report/navigator_test.go internal/report/export_profile_test.go && git commit -m "feat(v2-u4): add profile ZIP, sanitized HTML and ATT&CK Navigator exports"`

---

### Task 8: Report service + engine `report_render` node and `poc_replay` job (rtw-only sandbox)

**Files:**
- Create: `internal/report/service.go`, `internal/engine/report_render.go`, `internal/engine/poc_replay_job.go`, tests `internal/report/service_test.go`, `internal/engine/report_render_test.go`, `internal/engine/poc_replay_job_test.go`
- Modify: `internal/engine/engine.go`, `internal/engine/jobs.go`, `internal/engine/scheduler.go` (wire node type `report_render` to handler if U1 default handler missing; preserve legacy M5 report node), `cmd/rtw/main.go`, `cmd/rtd/main.go` (service deps), `internal/config/config.go` (`RT_REPORT_TIMEOUT` default 30s; `RT_POC_REPLAY_TIMEOUT` default 120s).

**Interfaces:**
- `report.Service{Store *store.Store; Artifacts *artifacts.Store; Redactor *vault.Redactor; Now func() time.Time; Narrator NarrativeFunc; MaxTimeout time.Duration}`:
  - `RenderProfileReport(ctx, RenderRequest{EngagementID, RunID, Profile, Language, RequireNarrative, Persist bool}) (*RenderResult, error)`: BuildDocument → ValidateDocument → RenderProfile → ValidateProfileRendered (with optional narrative repair max 2) → optionally persist report artifact(s) as `derived` artifacts (markdown + HTML + JSON + navigator + zip? store markdown/html/json/navigator; zip on demand) and `report_runs` row + `report_exports`? Persist artifacts IDs in report_run.artifact_id (primary markdown artifact or bundle artifact); wrap all generated text through redactor + re-validate; append event `report_rendered` with IDs/profile/lang/input_hash/counts only.
  - `PreviewProfileReport(...)` returns RenderedReport + Document + redacted preview without persisting (no PoC content execution).
  - `ExportReport(ctx, ReportRunID or RenderRequest, format, lang)` builds fresh/validated export via Task 7; records `report_exports` row + artifact, appends `report_exported` event (IDs/format/size/skipped count no content).
  - `EnsureFresh` compares stored `input_hash` to recomputed hash; re-render without rerunning tools if inputs changed (UI can offer re-render); idempotent.
- Engine:
  - Node handler for `domain.NodeTypeReportRender` reads node input `{engagement_id, run_id, profile, language, require_narrative?}`; calls report.Service.RenderProfileReport with persist; validates; writes node output JSON `{report_run_id, artifact_ids, profile, language, input_hash, verified_findings,...}`; failures fail node cleanly with sanitized error (no partial report).
  - `const JobKindPOCReplay = "poc_replay"`; payload `{engagement_id, finding_id, poc_id, poc_run_id? package_id, mode, interpreter, args, approval_id, approval_hash, target_ref?, timeout_s}`; `Engine.ExecutePOCReplay` executes in `rtw` via `poc.ReplayService` with production `Executor` wired to runtime/dind/QEMU; `Engine.EnqueuePOCReplay` (called by API after approval validation or directly; API returns 202 job id); always cleanup workload; events `poc_replayed`/`poc_replay_failed`; idempotency by request id? Single-use approval prevents duplicate.
  - Reporter has no sandbox tools; existing planner/worker role tool allowlists unchanged; report render never calls Tools/Runtime.
- [ ] **Step 1: Write failing tests**
```go
func TestReportServiceRenderProfilePersistsValidatedArtifacts(t *testing.T) {
    /* real store/artifacts + seeded verified finding/poc/evidence/attack step; fixed Now:
       RenderProfileReport client_redteam en persist -> report_runs rendered with input_hash/artifact_id;
       artifacts stored (markdown/html/json/navigator) redacted; event report_rendered has no content; re-render same input same hash;
       tamper doc (via injected hooks?) validation failure -> no report_runs row/artifact, sanitized error.
       Preview does not persist. */
}
func TestReportRenderNodeAndPOCReplayJob(t *testing.T) {
    /* engine node report_render completes and output has report_run_id; unknown profile fails node;
       poc_replay job with fake executor + fake approval verifier records poc_run/evidence/event and finding verified;
       invalid approval hash -> job fails/denied without executor call; report render/export deps have no executor invoked (counter zero). */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/report ./internal/engine -run 'TestReportServiceRender|TestReportRenderNode|TestPOCReplayJob' -count=1` → FAIL.
- [ ] **Step 3: Implement** service + handlers/job wiring; `cmd/rtd` gets `report.Service` without Executor; `cmd/rtw` wires `poc.ReplayService` + `report.Service`; config envs validated; update existing engine/api fakes mechanically only if job kinds require; keep all M3/M5 tests green.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/report/service.go internal/report/service_test.go internal/engine/report_render.go internal/engine/report_render_test.go internal/engine/poc_replay_job.go internal/engine/poc_replay_job_test.go internal/engine/engine.go internal/engine/jobs.go internal/engine/scheduler.go internal/config/config.go cmd/rtd/main.go cmd/rtw/main.go && git commit -m "feat(v2-u4): wire profile report rendering and approved PoC replay jobs"`

---

### Task 9: Reports/PoC APIs (profiles, preview, exports, package/replay endpoints) with audit + compatibility

**Files:**
- Create: `internal/api/reports_profiles.go`, `internal/api/poc.go`, tests `internal/api/reports_profiles_test.go`, `internal/api/poc_test.go`
- Modify: `internal/api/server.go`, `internal/api/server_test.go`/existing report tests only if deps fakes need additive fields.

**Interfaces:**
- `api.Deps` adds optional `Reports *report.Service`, `POC *poc.Service`, `POCReplayEnqueuer` (engine method `EnqueuePOCReplay`); nil service → `503 service_unavailable` with clear message; rtd wires report.Service + poc.Store/package preview, replay only via enqueuer (no Executor in rtd).
- Routes (all auth operator Bearer, strict JSON bodies, sanitized errors, 401/400/404/409/503 as applicable, audit mutation events with IDs/counts only):
  - `POST /api/v1/reports` body `{engagement_id, run_id?, profile, language, require_narrative?}` → build/render/persist; 201 `{report_run, preview:{profile, language, markdown, headings, verified_findings,...}}` (bounded markdown preview or full; no secrets). Invalid profile/language/body/unknown engagement/run → 400/404. Audit `report_rendered`.
  - `GET /api/v1/reports/{id}` → report_run + rendered preview + artifacts/export metadata + `input_fresh: bool`; `GET /api/v1/reports/{id}/export?format=zip|md|json|html&lang=` → download with proper `Content-Type` (`application/zip`, `text/markdown; charset=utf-8`, `application/json`, `text/html; charset=utf-8`), `Content-Disposition` safe filename `report-<profile>-<id>-<lang>.<ext>`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`; invalid format/lang 400; audit `report_exported`.
  - Extend existing `GET /api/v1/reports` additively: keep existing legacy response keys/data unchanged for no-param callers (M5 tests); support `source=profile` + `engagement_id/profile/limit/offset` returning profile report runs and/or additive `report_runs` key; verify M5 contract tests explicitly.
  - `GET /api/v1/engagements/{id}/report/profile?profile=&lang=` optional convenience? Not required if POST supports engagement rollup (`run_id` empty). Keep API surface minimal: POST supports rollup.
  - PoC: `POST /api/v1/pocs/{id}/package` body `{redact_pii?}` → build/validate/store package (requires verified finding; 409 if not verified; 404 unknown; never executes script) returns sanitized preview + manifest metadata; `GET /api/v1/pocs/{id}/package` latest preview (redacted excerpt only); `POST /api/v1/pocs/{id}/replays` body `{mode, interpreter, args, approval_id, approval_hash, target_ref?, timeout_s?}` → validates finding/poc/package + approval verifier hash; enqueues `poc_replay` job (`202 {job_id, poc_run_pending:true}`); invalid/missing/mismatched approval → `403 approval_required`/`409 approval_hash_mismatch` without enqueue; mode `in_scope_target` out-of-scope target → `403 scope_denied`; `GET /api/v1/poc-runs?finding_id=&poc_id=` list runs via store (auth; bounded); `GET /api/v1/pocs?finding_id=` list pocs perhaps additive if needed.
  - Ensure PoC package build/replay never returns raw secret: preview excerpts redacted; events `poc_package_built`, `poc_replay_queued`.
- [ ] **Step 1: Write failing tests**
```go
func TestProfileReportAPIValidationPreviewExport(t *testing.T) {
    /* 401 no auth; POST invalid profile/lang/body -> 400; unknown -> 404; valid -> 201 with report_run id + headings; GET preview; export each format headers/content-disposition/nosniff;
       audit events no content/secrets; M5 GET /api/v1/reports (no params) legacy shape unchanged; source=profile list filter/pagination. */
}
func TestPOCPackageAndReplayAPIGating(t *testing.T) {
    /* unverified finding -> 409; verified -> package preview redacted (secret/email absent), no execution (marker untouched);
       replay without approval -> 403; wrong hash -> 409; valid approved fake enqueuer -> 202 and job payload contains hash/package IDs (no script content);
       out-of-scope in_scope_target -> 403 scope_denied; poc-runs list auth/filter. */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/api -run 'TestProfileReportAPI|TestPOCPackageAndReplayAPI' -count=1` → FAIL.
- [ ] **Step 3: Implement** handlers/routes with existing JSON helpers/auth middleware/audit pattern; update `server.go` route registration; ensure no Executor call from rtd path; tests with real store/artifacts/service fakes.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/api/reports_profiles.go internal/api/poc.go internal/api/reports_profiles_test.go internal/api/poc_test.go internal/api/server.go internal/api/server_test.go && git commit -m "feat(v2-u4): add profile report and PoC package/replay APIs"`

---

### Task 10: Reports UI — profile/language preview, exports, PoC package preview & replay request

**Files:**
- Modify: `web/components/ReportsClient.tsx`, `web/lib/{api.ts,types.ts,apiPaths.mjs,apiPaths.d.mts}`, `web/messages/{en,vi}.json`
- Create: `web/components/ReportProfilePanel.tsx`, `web/components/POCPackagePanel.tsx`, tests `web/tests/reports-profile.test.mjs`
- Keep existing M5 report list/verify/export controls working.

**Interfaces/Requirements:**
- Typed API additions: create profile report (`POST /reports`), get profile report (`GET /reports/{id}`), export profile report (`GET /reports/{id}/export?format=&lang=`), package/replay/list poc-runs; encode params; download helper with auth token; no raw content HTML.
- UI: on Reports page add profile report section: selections for engagement/run (or engagement rollup), profile (4 labels), report language EN/VI independent of UI locale; Preview renders sections via safe markdown (`SafeMarkdown`, no raw HTML), shows `input_fresh`/stale badge + re-render button, export buttons Zip/Markdown/HTML/JSON with blob download and localized confirmation; list profile report runs with profile/language/created; PoC package panel for verified finding: preview metadata/redacted README/entrypoint excerpt/redaction count/warnings; "Request replay" flow clearly requires operator approval: shows approval requirement text, links/links-to approvals, submits `approval_id`+`approval_hash`/mode/interpreter/args, never executes browser-side; displays latest poc-runs result/mode/evidence link (no raw stdout; only redacted artifact link); loading/empty/error/token states; all visible strings EN/VI with parity.
- [ ] **Step 1: Implement messages/typed API/components; write web tests** (apiPaths encoding, profile/language payload builders, redaction/no raw HTML constraints, replay requires approval fields, EN/VI message parity keys, no `dangerouslySetInnerHTML`).
- [ ] **Step 2: Run Docker:** `docker compose run --rm web sh -c 'npm test'`; `docker compose run --rm web sh -c 'npm run build'`; restore `web/tsconfig.json`, `web/next-env.d.ts`, remove `web/tsconfig.tsbuildinfo`; Go tests unaffected.
- [ ] **Step 3: Commit** `git add web/components/ReportsClient.tsx web/components/ReportProfilePanel.tsx web/components/POCPackagePanel.tsx web/lib/api.ts web/lib/types.ts web/lib/apiPaths.mjs web/lib/apiPaths.d.mts web/messages/en.json web/messages/vi.json web/tests/reports-profile.test.mjs && git commit -m "feat(v2-u4): add profile report and PoC package UI"`

---

### Task 11: U4 E2E/security/golden tests, docs, full verification

**Files:**
- Create: `internal/report/u4_e2e_test.go`, `internal/poc/e2e_test.go`, `internal/api/report_poc_security_test.go`, `docs/guides/universal-report-poc-engine.md`
- Modify: `docs/guides/reporting-stats-logs.md` (short pointer/related docs), `internal/report/validate_test.go` only if fixtures need additive fields.

**Interfaces/Tests:**
- **Golden reports:** fixed-clock fixture covering canonical + legacy findings/evidence/PoCs/attack steps/cleanup/citations for all 4 profiles × EN/VI; assert required sections/order/grounding/gating; golden snapshots or structural golden assertions; determinism byte-for-byte; rollup profile document works with `run_id=""`.
- **PoC replay across profiles:** one verified finding with PoC replayed via fake sandbox (`lab_replica` pass) → package built/validated → exported ZIP includes package for each profile; unverified finding package build denied/appendix only; rerun replay with approval hash; tampered package/verification hash rejected.
- **Security/regression:** grounding tamper rejection (fabricated IDs/actions/citations/CVSS/severity), standalone HTML XSS (script/img/style/url vectors), no secret/PII in HTML/JSON/ZIP/manifest/events/logs, report render/export never invokes Executor (instrument fake executor call counter = 0; marker file never created), replay only via approved sandbox (hash mismatch/expired/missing → denied before executor), M5 legacy report/export APIs and tests still green, prompt injection untrusted evidence cannot add headings/severity/IDs, path traversal/zip caps/size limits.
- **Docs `docs/guides/universal-report-poc-engine.md`:** canonical model + mapping from U1 findings/case items, 4 profiles/sections EN/VI table, grounding/severity/impact/gating rules, PoC package layout/README/metadata/expected-check/redaction, replay approval/hash/clean-state/sandbox semantics/documented executor wiring, exports ZIP/HTML/JSON/MD/Navigator layer schema, retention/caps/safe names, API routes (old/new compatibility), UI workflow, security invariants, tests/troubleshooting.
- **Verify Docker:**
  - `docker compose run --rm gotool sh -c 'go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && go build ./...'`
  - `docker compose run --rm web sh -c 'npm test'`
  - `docker compose run --rm web sh -c 'npm run build'` (restore tsconfig/next-env, remove tsbuildinfo)
- [ ] **Step 1: Write e2e/security tests + docs; Step 2: run Docker verification + fix; Step 3: commit** `git add internal/report internal/poc internal/api docs/guides/universal-report-poc-engine.md docs/guides/reporting-stats-logs.md && git commit -m "feat(v2-u4): add universal report/PoC e2e security tests and docs"`

---

## Exit Criteria (U4)

- Golden report tests pass for all 4 profiles EN/VI; deterministic sections and localized headings; M5 legacy reports/APIs unchanged and green.
- Grounding validator rejects fabricated IDs/actions/citations/CVSS/severity changes, unverified main findings, ungated PoC references; narrative repair max 2 then fail-closed.
- Verified findings have reproducible PoC packages (`poc/<finding-id>/` script + README + metadata + requirements/expected check when declared) with hashes, redaction/PII removal, preview; replay only via approved single-use hash in clean-state sandbox, captures/compares evidence, gated by U1 verification; no host/tool execution during render/export.
- Exports: ZIP/MD/JSON/HTML (standalone CSP-safe, printable) + ATT&CK Navigator layer; deterministic manifest schema v2 with SHA-256; safe filenames/caps/retention; zero secret/PII leaks; XSS-safe.
- Profile/PoC APIs + UI (preview profile/language/export, PoC package preview/replay request) with EN/VI parity; audit events sanitized; full Docker Go/web tests/build green.
- Docs `docs/guides/universal-report-poc-engine.md` complete.

## Risks / Assumptions / Dependencies

- **Dependencies:** U1 (findings/evidence/pocs/poc_runs/verify hash/approvals/attack_steps/cleanup_actions/vault redactor/runtime/scheduler node types) and U2/U3 only for richer finding/timeline/cleanup data; M2b/M4/M5 for KB/CVE citations and legacy report model/export. U8 optionally later consumes profile reports for chain display; U4 leaves a `Chains` extension point without depending on U8 tables.
- **Migration renumber:** U4 uses the next free migration number after U1–U3 are actually applied; never edit 00001–00006. If U1 schema names differ slightly at execution, adjust the adapter/store helpers, not public M5 outputs.
- **Assumptions:** U1 `verify.Service.RecordPOCRun` remains the single verification writer; U4 calls it rather than directly mutating finding status. Existing `poc_runner` sandbox image (`rt-sandbox-web:local`) may not include all interpreters/HTTP client semantics; production executor adapter is configured/documented and tests use fakes; if a required interpreter is unavailable in the pinned sandbox image, package validation reports explicit unavailability rather than falling back to host execution.
- **Risks:** canonical vs legacy finding double counting (dedupe rules + tests); grounding validator over/under-strictness with localized headings (single table + parity tests); HTML sanitization bypass (html/template + no raw markdown HTML + explicit XSS tests + CSP); PII redaction altering useful evidence (placeholders + documented scope fields); replay approval binding race (single-use consume transactional); U1 interface drift (isolate adapter).

## Plan Self-Review Notes

- Coverage spec §7: grounding deterministic sections + citations (Tasks 2–4), 4 profiles EN/VI (Task 3), PoC package structure/verify/hash/replay via poc_runner+approval (Tasks 5–6, 8), exports ZIP/HTML/MD/JSON/Navigator/manifest (Task 7), preview UI/API/render without rerun (Tasks 8–10), redaction/untrusted/license notes (Tasks 5,7,11).
- Coverage §3.9 `report_runs`/`report_exports` + input_hash (Task 1/2/8), `poc_runs` evidence capture (Task 6).
- Coverage §8/§10/§12: fail-closed errors/no publish invalid report, tamper/secret/PII/XSS/no-exec tests, docs, Docker verification.
- Task count: 11 tasks; every task has failing-test-first, Docker verification, commit `feat(v2-u4): ...`; no push, no `.commandcode/`/`.superpowers/` staged.
