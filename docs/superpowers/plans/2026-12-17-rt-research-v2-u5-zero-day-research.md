# RT Research V2 U5 - Zero-day Research Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an authorized zero-day research capability: bounded source ingestion + indexer (symbols/callgraph/routes/sinks/deps/FTS), isolated build sandbox, static/taint/SARIF adapters with explicit availability, patch/variant analysis, fuzz harness generation/campaigns in hardened sandbox + crash triage/dedupe/minimization, blackbox hypothesis/differential testing + self-hosted OAST + lab replica, new research roles and approval matrix, and a verification gate producing a reproducible PoC + minimized testcase + root cause + writeup/fix + KEV/CVE candidate report on benchmarks.

**Architecture:** New `internal/research` services (ingest/index/build/static/patch-variant/fuzz/crash/experiment/differential/oast/replica/verify/benchmark), `internal/researchtools` local internal tools, `internal/domain/{source,fuzz,oast,patch}.go`, `internal/store/{sources,fuzz,oast,patches,target_bindings}.go`, one migration for source/fuzz/OAST/patch/target-binding tables, engine jobs/nodes (`source_index`, `source_build`, `fuzz_campaign`, `experiment`, `poc_replay` from U4, `verification` from U1), roles `code_analyst`/`vuln_researcher`/`exploit_dev`/`poc_verifier`, API/UI Research pages, KB patch integration, and `lab-research` benchmark fixtures. All code execution happens only in dind/QEMU sandboxes; external targets are never attacked outside authorized scope.

**Tech Stack:** Go 1.26 stdlib, SQLite WAL + FTS5 (goose/modernc), existing store/artifacts/vault/redactor/runtime/policy/verify/engine/API/agents/KB packages, Docker dind sandbox with pinned/lazy compiler/analyzer/fuzzer/OAST images, Next.js/React static export UI EN/VI, Docker-only tests.

**Spec:** `docs/superpowers/specs/2026-12-17-rt-research-v2-apt-research-upgrade-design.md` §3.1, §3.8, §3.9, §6, §8, §9, §10 (U5), §12; depends on U1 plan `docs/superpowers/plans/2026-12-17-rt-research-v2-u1-apt-foundation.md` and U4 plan `docs/superpowers/plans/2026-12-17-rt-research-v2-u4-universal-report-poc-engine.md`.

## Global Constraints

- **100% Docker:** every Go/web/build/test command runs via `docker compose run --rm gotool ...` / `docker compose run --rm web ...`; never host `go`, `node`, `npm`, compiler, fuzzer, or analyzer. Compose file is `compose.yaml`.
- **Depends on U1/U4 applied:** U1 supplies `runtime.RuntimeProvider`, `vault` + `Redactor`, `policy` v2/caps/approvals, `verify.Service` + canonical findings/evidence/pocs/poc_runs, `experiments`/`case_links` stores, cleanup orchestrator, node types (`experiment`, `verification`, `report_render`), and scheduler/locks. U4 supplies PoC package/replay service, canonical report `Document` + `technical_writeup` profile. Do not redeclare U1/U4 types/files (note U1 owns `internal/domain/research.go` for CaseLink/Experiment and `internal/store/experiments.go`; U5 adds new files `domain/{source,fuzz,oast,patch}.go`, `store/{sources,fuzz,oast,patches,target_bindings}.go`).
- **Migration numbering:** repo currently has `00001`–`00006_m4_kb.sql`; U1–U4 are not executed yet and will take the next numbers (renumbered at execution). U5 uses the next free prefix after U1–U4 applied: inspect `internal/store/migrations` and name the single U5 migration `00NN_v2_u5_research.sql`. Never modify applied migrations; do not assume fixed numbers.
- Go 1.26, module `rtresearch`, `CGO_ENABLED=0`; SQLite WAL; goose `-- +goose Up/Down`; UTC layout `2006-01-02T15:04:05.000000000Z`; UUID string IDs; deterministic ordering; bounded memory/files/time.
- **Scope/safety (fail-closed):** research only operates on (a) operator-provided local archives, (b) allowlisted repos under explicit authorization/license attestation, (c) authorized in-scope targets or local lab replicas. Never attack external unintended targets, never scan/paginate arbitrary hosts, never make outbound fetches outside existing research allowlist/SSRF guard, never run untrusted code/builds/fuzzers/harnesses on the host or control plane. Missing scope snapshot/policy/runtime/approval/image → deny/fail clearly with audit; never fake success.
- **Secrets DB-only/no leaks:** provider/intel/auth tokens, vault credentials, OAST secrets, SSH/git tokens, discovered secrets in source are never stored/logged/returned raw. Source secret scanning stores only masked findings (`type`, `file`, `line`, `snippet_hash`, masked preview ≤6 chars); `vault.Redactor` + secret patterns run before persisting artifacts/events/prompts/reports/datasets. Credentials injected transiently only through runtime `SecretBindings`/`creds_ref`.
- **Untrusted content:** all source files, diffs, SARIF/analyzer logs, fuzzer/crash inputs/corpus, OAST interactions, HTTP responses, KB/intel text and model outputs are untrusted data: wrap with per-run nonce delimiters when placed in prompts, never in system prompts, truncate/sanitize, escape in UI/Markdown/HTML, never execute source/harness/PoC outside approved sandbox.
- **Tool availability/pin policy (no fake success):** every external tool (Semgrep/CodeQL/clang/Go/Python/Node compilers, libFuzzer/AFL++/Jazzer/atheris/go-fuzz, creduce/cvise, interactsh server, git) is invoked inside dind/QEMU via pinned image refs (`RT_*_IMAGE` env overrides, preferably digest-pinned) and **lazily probed** (`Available`). If unavailable/disabled, return typed `ErrToolUnavailable`/status `unavailable`, append `research_tool_unavailable` event, and skip/park the work with explicit metadata; never return a passing/fake result and never fall back to host tools. Built-in pure-Go analyzers/minimizer are labeled `engine:"builtin"` and deterministic.
- **Approval/verification:** active execution (harness build/run, fuzz campaign, experiment against non-lab target, OAST listener, live target verification) requires policy `auto_allow` (lab campaign rules only) or step-up approval; PoC/replay always through U1/U4 approved hash + sandbox. Zero-day findings verify only through reproducible clean-state replay (`lab_replica` preferred, 2 passes by independent `poc_verifier`) with minimized testcase + expected check; LLM severity/claims are advisory; LLM never called during fuzzing; no automatic external CVE/advisory submission.
- **Compatibility/tests:** keep all existing M1–M5/M2b/M4 tests green; every task starts with failing tests, Docker verify (`go test`, `go vet`, `gofmt`, `go build`; web `npm test` + `npm run build` restoring `web/tsconfig.json`/`web/next-env.d.ts` and removing `web/tsconfig.tsbuildinfo`). Commit per task, never push; never stage `.commandcode/` or `.superpowers/`.

## File Structure

| File | Responsibility |
|---|---|
| `internal/domain/source.go`, `fuzz.go`, `oast.go`, `patch.go` | Source asset/file/symbol/edge/route/sink/dep/finding, target binding, fuzz campaign/crash, OAST session/interaction, patch types/enums |
| `internal/store/migrations/00NN_v2_u5_research.sql` | source_* + FTS5, target_bindings, fuzz_campaigns, fuzz_crashes, kb_patches(+FTS), oast_sessions/oast_interactions |
| `internal/store/sources.go`, `target_bindings.go`, `fuzz.go`, `oast.go`, `patches.go` | CRUD/list/FTS/dedupe queries |
| `internal/research/ingest.go`, `archive.go`, `index.go`, `symbols.go`, `routes.go`, `sinks.go`, `deps.go`, `secretscan.go`, `query.go` | Bounded source registration/extraction/cloning, deterministic indexer, search/read/symbol/callgraph/routes/diff/SBOM/secret-scan services |
| `internal/research/build.go`, `sandbox.go`, `availability.go` | Isolated build sandbox profile, lazy pinned tool/image availability |
| `internal/research/static.go`, `sarif.go`, `builtin_queries.go`, `taint.go` | Analyzer adapter interface (Semgrep/CodeQL), SARIF normalization, builtin query/taint engine, ranking |
| `internal/research/patch.go`, `variant.go` | Patch import + vulnerable-pattern variant search |
| `internal/research/fuzz_harness.go`, `fuzz_campaign.go`, `crash.go`, `minimize.go` | Harness templates/validation, fuzz campaign sandbox runner, crash dedupe/triage/minimization |
| `internal/research/hypothesis.go`, `differential.go`, `oast.go`, `replica.go` | Hypothesis/experiment bounded loop, differential testing via guard, self-hosted OAST adapter, lab replica |
| `internal/research/verify.go`, `benchmark.go` | Research verification gate + KEV/CVE candidate report; benchmark fixtures/metrics |
| `internal/researchtools/{specs.go,executor.go}` | Local `source_*`/research internal tools with role allowlists, nonce-wrapped untrusted output |
| `internal/agents/research_prompts.go`, `agents.go`, `worker.go` | Roles `code_analyst`/`vuln_researcher`/`exploit_dev`/`poc_verifier`, strict JSON schemas, tool allowlists |
| `internal/engine/{research_jobs.go,research_nodes.go}` | `source_index`, `source_build`, `fuzz_campaign`, `oast_poll` jobs + `experiment`/`verification` research handlers, `ResearchTools` wiring |
| `internal/api/{sources.go,research.go}`, `internal/config/config.go`, `cmd/{rtd,rtw}/main.go` | APIs, config envs, wiring |
| `web/app/[locale]/research/page.tsx`, `web/components/ResearchClient.tsx` (+ panels), `web/lib/*`, `web/messages/{en,vi}.json` | Research UI EN/VI |
| `internal/research/testdata/...`, `scripts/lab-research-smoke.sh`, `docs/guides/zero-day-research.md` | Fixtures (vulnerable mini-apps C/Go/Python + patch variants + fuzz target), gated lab, operator docs |

---

### Task 1: Research domain/store/schema (source index, target bindings, fuzz, OAST, kb_patches) + FTS5

**Files:**
- Create: `internal/domain/source.go`, `internal/domain/fuzz.go`, `internal/domain/oast.go`, `internal/domain/patch.go`, `internal/store/migrations/00NN_v2_u5_research.sql`, `internal/store/sources.go`, `internal/store/target_bindings.go`, `internal/store/fuzz.go`, `internal/store/oast.go`, `internal/store/patches.go`
- Test: `internal/store/v2_research_test.go`, `internal/domain/research_types_test.go`

**Interfaces:**
- `domain.SourceAssetKind` (`repo|archive`), `SourceAssetStatus` (`uploaded|indexed|build_ok|build_failed`), `SourceAsset{ID, EngagementID, Kind, URI, ArtifactID, RefCommit, License, AuthorizationNote, Status, MetadataJSON string; CreatedAt, UpdatedAt time.Time}`.
- `SourceFile{ID, SourceAssetID, Path, Language, SHA256, ArtifactID string; Size int64; IndexedAt time.Time}`; `SourceSymbol{ID, SourceAssetID, SourceFileID, Name, Kind, Signature, Language string; Line, Col int; MetadataJSON string}`; `SourceEdge{ID, SourceAssetID, FromSymbolID, ToSymbolID, Kind, FileID string; Line int; Confidence string}`; `SourceRoute{ID, SourceAssetID, SourceFileID, Method, Path, Handler string; AuthRequired bool; Line int; MetadataJSON string}`; `SourceSink{ID, SourceAssetID, SourceFileID, Kind string; Line int; SnippetHash, Confidence, Analyzer, MetadataJSON string}`; `SourceDep{ID, SourceAssetID, Ecosystem, Name, Version, License, AdvisoryRefsJSON string; Direct bool}`; `SourceFinding{ID, SourceAssetID, FindingID, FileID, Path, Kind, Severity, Title, Description, Confidence, Status, ProvenanceJSON string; Line int; CreatedAt, UpdatedAt time.Time}` statuses `new|triaged|duplicate|converted_finding|rejected`.
- `TargetBinding{ID, EngagementID, SourceAssetID, AssetID, URL, Version, Ref, Note string; CreatedAt time.Time}`.
- `FuzzCampaign{ID, EngagementID, NodeID, TargetSourceID, HarnessArtifactID, Engine, Status, BudgetJSON, CorpusArtifactID, CoverageJSON, Error string; StartedAt/EndedAt *time.Time; CreatedAt, UpdatedAt time.Time}` engines `libfuzzer|aflpp|jazzer|atheris|go_fuzz`; statuses `queued|running|completed|failed|budget_exceeded|unavailable|stopped`.
- `FuzzCrash{ID, CampaignID, EngagementID, StackHash, CrashInputArtifactID, MinimizedInputArtifactID, TriageJSON, Status, FindingID string; CreatedAt, UpdatedAt}` statuses `new|triaged|duplicate|converted_finding|rejected`.
- `KBPatches` type `PatchRecord{ID, CVEID, Source, Title, RepoURL, License, PatchRef, DiffSHA256, DiffArtifactID, ProvenanceJSON; CreatedAt, UpdatedAt}`.
- `OASTSession{ID, EngagementID, RunID, NodeID, ServerURL, ClientID, CorrelationDomain, TokenEncrypted []byte, Status, ArtifactID; CreatedAt, UpdatedAt}` statuses `starting|running|stopped|failed`; `OASTInteraction{ID, SessionID, CorrelationID, Protocol, RemoteAddr, RawArtifactID, MatchedExperimentID string; CreatedAt time.Time}`.
- Store methods: `CreateSourceAsset/GetSourceAsset/ListSourceAssetsByEngagement/UpdateSourceAssetStatus`, `ReplaceSourceIndex(ctx, assetID, files, symbols, edges, routes, sinks, deps) error` (transactional), `ListSourceFilesByAsset/GetSourceFileByPath`, `ListSourceSymbolsByAsset`, `ListSourceEdgesByAsset`, `ListSourceRoutesByAsset`, `ListSourceSinksByAsset`, `ListSourceDepsByAsset`, `SearchSourceFilesFTS(ctx, assetID, query, limit)`, `CreateSourceFinding/ListSourceFindingsByAsset/UpdateSourceFindingStatus`, `CreateTargetBinding/ListTargetBindingsByEngagement/ListTargetBindingsBySource`; `CreateFuzzCampaign/GetFuzzCampaign/ListFuzzCampaignsByEngagement/UpdateFuzzCampaign`, `CreateFuzzCrash/UpsertFuzzCrashByStackHash/ListFuzzCrashesByCampaign/UpdateFuzzCrash`; `CreatePatch/GetPatch/ListPatches/FindPatchByCVE/ImportPatchIfNew`; `CreateOASTSession/UpdateOASTSession/GetOASTSession/ListOASTSessionsByEngagement/CreateOASTInteractionIfNew/ListOASTInteractionsBySession/ListOASTInteractionsByCorrelation`.
- `SearchSourceFilesFTS`: FTS5 `source_fts(path, content UNINDEXED? snippet, tokenize='trigram' or unicode61)` populated from `source_files` content shadow? Store extracted text capped (per file ≤512 KiB indexed; original artifact remains source of truth); sanitize query (strip FTS operators/quotes, cap 256 chars, min 2 chars), bm25 ranking, deterministic tie-break path.

- [ ] **Step 1: Write failing tests** (`internal/store/v2_research_test.go`)
```go
func TestSourceIndexRoundTripAndFTS(t *testing.T) {
    st := newTestStore(t); engID := seedV2Engagement(t, st)
    sa := domain.SourceAsset{ID: "sa-1", EngagementID: engID, Kind: domain.SourceKindArchive, URI: "artifact:art-1", License: "MIT", AuthorizationNote: "operator lab fixture", Status: domain.SourceStatusUploaded}
    require.NoError(t, st.CreateSourceAsset(ctx, sa))
    require.NoError(t, st.ReplaceSourceIndex(ctx, sa.ID, []domain.SourceFile{{ID: "f-1", SourceAssetID: sa.ID, Path: "a.c", Language: "c", SHA256: strings.Repeat("a", 64), Size: 10}},
        /* one symbol/edge/route/sink/dep */))
    got, err := st.SearchSourceFilesFTS(ctx, sa.ID, "strcpy", 10); require.NoError(t, err); require.Len(t, got, 1)
    /* replace index removes stale rows; path traversal query never reaches SQL; cascade delete engagement removes all */
}
func TestFuzzCrashDedupeAndOASTInteractionIdempotency(t *testing.T) {
    /* campaign create/update; crash insert stack_hash dup -> upsert returns duplicate; list order;
       OAST interaction same (session, correlation_id, raw sha) created once; status transitions validated; invalid enum rejected. */
}
func TestPatchAndTargetBindingRoundTrip(t *testing.T) { /* patch import new/duplicate; target binding by source/engagement; cascade. */ }
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/domain ./internal/store -run 'TestSourceIndex|TestFuzzCrash|TestPatchAndTarget' -count=1` → FAIL.
- [ ] **Step 3: Implement**
  - Migration (next free `00NN` after U4): tables + indexes + FTS5 per spec §3.1/§3.8/§3.9 (see File Structure/Interfaces). Use `CREATE VIRTUAL TABLE source_fts USING fts5(path, content, source_asset_id UNINDEXED, source_file_id UNINDEXED, tokenize='unicode61')`; maintain via Go inserts in `ReplaceSourceIndex` (delete old FTS rows, insert capped sanitized text; FTS content untrusted storage but never returned unescaped). `kb_patches(id PK, cve_id DEFAULT '', source DEFAULT '', title DEFAULT '', repo_url DEFAULT '', license DEFAULT '', patch_ref DEFAULT '', diff_sha256 DEFAULT '', diff_artifact_id DEFAULT '', provenance_json DEFAULT '{}', created_at, updated_at)` + index `(cve_id)`, `(diff_sha256)`. `oast_sessions.token_encrypted BLOB` nullable; never plaintext log. Add check validations in store; UTC timestamps; `-- +goose Down` drops FTS then tables.
  - Domain enums `Valid()` + defaults; no UI strings.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/domain/source.go internal/domain/fuzz.go internal/domain/oast.go internal/domain/patch.go internal/domain/research_types_test.go internal/store/sources.go internal/store/target_bindings.go internal/store/fuzz.go internal/store/oast.go internal/store/patches.go internal/store/v2_research_test.go internal/store/migrations/00NN_v2_u5_research.sql && git commit -m "feat(v2-u5): add source index, fuzz, OAST and patch schema"`

---

### Task 2: Source ingestion — authorized local archive + allowlisted repo clone, bounded extraction, secret scan

**Files:**
- Create: `internal/research/ingest.go`, `internal/research/archive.go`, `internal/research/secretscan.go`, tests `ingest_test.go`, `archive_test.go`, `secretscan_test.go`
- Modify: `internal/research/availability.go` (create), `internal/config/config.go` + `config_test.go` for research limits/allowlist.

**Interfaces:**
- `type GitCloner interface { Clone(ctx, CloneRequest) (CloneResult, error) }` — production implementation executes pinned `alpine/git`-style image inside dind on an isolated network with allowlisted egress/mirror only; never host git. `CloneRequest{EngagementID, RepoURL, Ref string, MaxBytes int64}`; errors typed; nil cloner → `ErrClonerUnavailable`.
- `type IngestService struct { Store *store.Store; Artifacts *artifacts.Store; Redactor *vault.Redactor; Cloner GitCloner; Allowlist RepoAllowlist; Now func() time.Time; Limits Limits }`; `Limits{MaxArchiveBytes 64MiB, MaxExtractedBytes 128MiB, MaxFiles 5000, MaxFileBytes 2MiB, MaxPathLen 512, MaxLineRunes 400}` defaults, env overrides `RT_RESEARCH_MAX_ARCHIVE_MB`, `RT_RESEARCH_MAX_FILES`, `RT_RESEARCH_MAX_FILE_BYTES`, `RT_RESEARCH_REPO_ALLOWLIST` (comma hosts/repo prefixes; empty denies all repo URLs).
- `func (s *IngestService) IngestArchive(ctx, IngestRequest{EngagementID, ArtifactID string (or raw bytes via API stored first), License, AuthorizationNote, Kind}) (*domain.SourceAsset, error)`:
  - Require non-empty license + authorization attestation (operator-supplied; strict length caps; reject empty); verify engagement exists/active? allow research in active/authorized window (scope/policy check via deps); validate archive format zip/tar.gz (magic by content), stream-extract in Go with hard limits: total expanded bytes, per-file bytes, file count, path length; reject absolute paths, `..`, NUL, symlinks/hardlinks/device/fifo, duplicate colliding paths (case-insensitive normalize), decompression ratio cap; no execution; store each sanitized file content in artifacts store (`untrusted`, `text/plain`, provenance `source:<asset-id>:<path>`) and reference it via `source_files.artifact_id`; the original uploaded archive/repo checkout is never persisted as a retrievable artifact (only sanitized files + manifest artifact).
  - Save `SourceAsset` kind `uploaded` then enqueue/wait index? Ingest stores archive + extracted files metadata + artifact refs and status `uploaded`; `IndexSource` Task 3 transitions to `indexed`.
  - **Secret scan (masked):** `ScanSecrets(files) []SecretFinding{Type, Path, Line, SnippetHash, MaskedPreview (≤6 visible chars), Confidence}` using patterns (AWS keys, GitHub tokens, private keys, JWT, generic password/secret assignment, bearer tokens, cloud creds); never store full secret; mask `sk-****abcd`; store findings in `source_findings` kind `secret` (severity info/medium, no plaintext, description masked) and redact file content artifact? Do **not** modify user source content for analysis, but redact secret values: replace matched secret bytes in stored extracted file copy with `[REDACTED]` before indexing/prompting, keep original archive only as quarantined artifact? Safer: store sanitized extracted file content with secrets replaced by `[REDACTED_SECRET:<type>:<line>]` and record masked findings; raw archive artifact is untrusted but retained encrypted? Vault? Spec says "secrets chỉ lưu masked + finding, không plaintext". So do NOT store raw archive containing secrets as a retrievable artifact? Operator uploaded archive itself is an artifact; M1 artifact store stores bytes. To comply: after extraction, store only sanitized files (secrets redacted) and mark original archive artifact deleted/unreferenced if possible or never persist raw archive (API receives multipart, streams to temp bounded outside artifact store, extracts + sanitizes + stores sanitized files; original upload discarded; `source_assets.artifact_id` stores a manifest artifact listing files/hashes/counts instead of raw archive). That's clean: archive bytes processed in memory/temp with cap, discarded; only sanitized extracted files persisted; manifest artifact untrusted derived. For repo clone similar: clone in dind volume, copy files with limits into sanitized storage, delete clone container/volume; never persist `.git` objects with secrets? Clone needs network; process output sanitized; store `.git` history metadata only commit ref + diff info; no raw repo persisted.
  - Repo: `IngestRepo(ctx, RepoRequest{EngagementID, URL, Ref, License, AuthorizationNote})`: validate URL scheme https/git-ssh? allow only `https://` + host/path matches allowlist; reject credentials in URL (`user:pass@`), localhost/private/link-local/metadata IPs (reuse intel SSRF/URL validation); call Cloner in isolated sandbox; bounded result files sanitized same pipeline; set `ref_commit`; cloner unavailable → explicit `ErrClonerUnavailable`, no fake asset success (status stays failed/no asset or `uploaded` with error? return error and don't create indexed asset; create audit event `research_source_failed` with reason).
- `Redactor` applied on all stored text; tests assert raw secrets absent from files/artifacts/events/DB.
- Config validation for limits/allowlist; events `research_source_ingested`, `research_source_rejected` (IDs/reasons only).

- [ ] **Step 1: Write failing tests**
```go
func TestIngestArchiveBoundedSanitizedAndLocalOnly(t *testing.T) {
    /* in-memory zip with a.go containing AWS key + password and nested dir: ingest -> asset uploaded, files stored sanitized "[REDACTED_SECRET:...]"; raw key absent from store/artifacts/events;
       secret finding masked preview ≤6 chars; duplicate/path traversal/absolute/symlink/oversized file/too many files/zip bomb ratio rejected with reason; missing license/auth note rejected; no network calls. */
}
func TestIngestRepoRequiresAllowlistAndClonerAvailability(t *testing.T) {
    /* URL not in allowlist -> ErrRepoNotAllowed; credentials in URL rejected; metadata IP rejected; allowlisted URL with nil cloner -> ErrClonerUnavailable and no indexed asset;
       fake cloner returns files + ref -> asset repo with ref_commit, sanitized; cloner error sanitized/audited. */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/research ./internal/config -run 'TestIngestArchive|TestIngestRepo' -count=1` → FAIL.
- [ ] **Step 3: Implement** archive streaming reader (zip + tar.gz), path normalization/sanitizer, `SourceFile.ArtifactID` persistence (update Task 1 migration/domain/store if needed before commit), secret scanner patterns + masking, repo allowlist/URL validator, config envs, audit events; tests use temp dirs/real store/artifacts; no host shell/network.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/research/ingest.go internal/research/archive.go internal/research/secretscan.go internal/research/availability.go internal/research/*_test.go internal/config/config.go internal/config/config_test.go internal/domain/source.go internal/store/sources.go internal/store/v2_research_test.go internal/store/migrations/00NN_v2_u5_research.sql && git commit -m "feat(v2-u5): add bounded sanitized source ingestion"`

---

### Task 3: Deterministic source indexer (files/symbols/callgraph/routes/sinks/deps/FTS) + local `source_*` query tools

**Files:**
- Create: `internal/research/index.go`, `lang.go`, `symbols.go`, `routes.go`, `sinks.go`, `deps.go`, `query.go`, `internal/researchtools/specs.go`, `executor.go`, tests `index_test.go`, `query_test.go`, `internal/researchtools/executor_test.go`
- Test fixtures: `internal/research/testdata/src-fixture/` (multi-language tree: Go, Python, JS/TS, C, Java, PHP small files + `go.mod`, `package.json`, `requirements.txt`, `pom.xml`, `composer.json`, `Gemfile.lock`, `Cargo.toml`).

**Interfaces:**
- `type IndexService struct { Store *store.Store; Artifacts *artifacts.Store; Now func() time.Time }`; `IndexSource(ctx, assetID) (IndexStats, error)`: loads sanitized SourceFiles, detects language by extension/shebang, builds symbols/symbol edges/routes/sinks/deps deterministically, writes via `ReplaceSourceIndex` (atomic), sets status `indexed`, event `research_source_indexed` with counts; per-file size/time caps; unsupported language → file indexed with language `other`, no symbols; errors per file recorded as warnings (never fail whole index unless store error).
- `Symbols`: bounded regex/lexical extractors for functions/classes/methods/globals/imports with line/col/signature (Go `func`, Python `def/class`, JS `function/const =>/class/method`, C/C++ functions, Java methods/classes, PHP functions/classes, Ruby def/class, Rust fn/struct/impl, C# methods/classes); `Edges`: import → file-level reference; same-file/known-name call (confidence `heuristic`) with bounded candidate resolution (cap calls per file 2000).
- `Routes`: patterns for Go `http.HandleFunc`/chi/gin (`r.GET("/x", h)`), Python Flask/FastAPI (`@app.get("/x")`/`@router.post`), Express (`app.get(`), Spring (`@GetMapping`/`@RequestMapping`), PHP (`Route::get`), Rails (`get "/x"`); extract method/path/handler/line; `auth_required` heuristic true when handler/decorator/middleware name contains auth/login/token/require/permission/role (always marked `heuristic` in metadata).
- `Sinks`: kinds `sql`, `command`, `path`, `template`, `deserialize`, `ssrf`, `crypto`, `eval`; match APIs (`Query/Exec/raw`, `os/exec/Command/system/popen`, file open with user-ish path, `render_template/eval/exec/pickle/yaml.load/deserialize`, `http.Get/fetch/requests.get`, weak crypto) with `snippet_hash=sha256(normalized line)`, confidence `heuristic`; cap 5000 per asset.
- `Deps`: parse `go.mod` (module require), `package.json` deps/devDeps + optional lock version if present, `requirements.txt` / `pyproject.toml` minimal, `pom.xml` group/artifact/version, `build.gradle` minimal, `composer.json`, `Gemfile.lock`, `Cargo.toml`; normalize ecosystem/name/version; optional advisory refs left empty (KB lookup later); license only from manifest when explicit else empty (never guess).
- `QueryService` + `researchtools.Executor`: tool specs `source_search`, `source_read`, `source_symbol`, `source_callgraph`, `source_routes`, `source_sbom`, `source_secret_scan` (spec §6.2); `source_diff` and `source_patch_variant` added in Task 6; local-only, no network/sandbox, auto-allow low risk for in-scope engagement source assets; input schema strict; `source_read` path must exist and be within index (no traversal), returns bounded content wrapped as untrusted (`<<<UNTRUSTED:...>>>` not needed for tool JSON? mark `trust:"untrusted"` and truncate/sanitize; prompts get nonce-wrapping in worker); `source_search` FTS sanitized query limit ≤20 snippet ≤240 chars; `source_callgraph` depth ≤2 bounded nodes ≤100; `source_routes`/`source_sbom`/`source_secret_scan` bounded lists. `researchtools.Executor` implements `Execute(ctx, ToolCall) (ToolResult, error)` matching existing internal tool pattern (`kbtools`/`inteltools`); tests role allowlist (`code_analyst` allowed, supervisor denied), redaction, no secrets in output, strict schema errors.

- [ ] **Step 1: Write failing tests**
```go
func TestIndexerBuildsDeterministicSymbolsRoutesSinksDeps(t *testing.T) {
    /* real store/artifacts + fixture files from testdata/src-fixture ingested via helper:
       IndexSource -> counts > 0 for symbols/edges/routes/sinks/deps; expected Go route GET /users handler GetUser auth heuristic; Python route; JS route;
       C function symbol; SQL sink line; deps include module/package names; run twice -> identical IDs/order/sets (deterministic); ReplaceSourceIndex removes stale rows. */
}
func TestSourceQueryToolsBoundsAndAllowlist(t *testing.T) {
    /* source_read valid/unknown/traversal; source_search FTS operator injection sanitized; source_callgraph depth/limit;
       tool executor denies supervisor role/disallowed tool, requires engagement scope match, output marks trust untrusted and caps size; no secret appears. */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/research ./internal/researchtools -run 'TestIndexer|TestSourceQuery' -count=1` → FAIL.
- [ ] **Step 3: Implement** indexer/query/tools; keep pure functions exported for tests; ensure no raw untrusted HTML in outputs (plain text); config/role tool allowlist integration hook in `researchtools` specs (engine role tool resolution wired Task 11 but allowlist table exists now).
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/research/index.go internal/research/lang.go internal/research/symbols.go internal/research/routes.go internal/research/sinks.go internal/research/deps.go internal/research/query.go internal/research/index_test.go internal/research/query_test.go internal/research/testdata internal/researchtools && git commit -m "feat(v2-u5): add deterministic source indexer and local source query tools"`

---

### Task 4: Isolated build sandbox profile + lazy pinned tool availability

**Files:**
- Create: `internal/research/build.go`, `sandbox.go`, `availability.go`, tests `build_test.go`, `availability_test.go`
- Modify: `internal/config/config.go` (`RT_RESEARCH_ENABLE_BUILD`, `RT_BUILD_IMAGE_C/GO/PY`, `RT_RESEARCH_BUILD_TIMEOUT` default 120s, `RT_RESEARCH_SANDBOX_NETWORK` default `none`/internal mirror allowlist), `internal/domain/source.go` (metadata fields only if needed).

**Interfaces:**
- `type SandboxRunner interface { Run(ctx context.Context, req SandboxRunRequest) (SandboxRunResult, error); ProbeImage(ctx context.Context, image string) error }` — production adapter wraps U1 `runtime.RuntimeProvider`/dind creating hardened ephemeral containers: labels `rt.engagement/run/node/kind=tool`, read-only rootfs, tmpfs `/tmp`/`/work` noexec, non-root user, CapDrop ALL, no-new-privileges, no host mounts, only source files copied read-only into `/src` (bounded), resource limits (CPU 1, memory 512MiB default, pids 256, timeout), network `none` (default) or dedicated internal allowlist mirror network for dependency fetch (`NetworkMode`), no secrets in env/args unless `SecretBindings` via vault; always cleanup container + verify removed; captures logs bounded ≤1MiB redacted. No host exec anywhere.
- `type ToolAvailability struct { Probe func(ctx, image string) error; Now func() time.Time }`; `func (a *ToolAvailability) Require(ctx, image string) error` wraps probe; sentinel `ErrToolUnavailable` (message names tool/image env, no secrets); cache per-process with short TTL (30s) so repeated calls don't spam; event helper `AppendToolUnavailableEvent(ctx, store, engagementID, runID, tool, reason)` (payload no secrets).
- `type BuildService struct { Store *store.Store; Artifacts *artifacts.Store; Redactor *vault.Redactor; Runner SandboxRunner; Availability ToolAvailability; Now func() time.Time; Enabled bool }`; `BuildSpec{SourceAssetID, Language, Command []string (validated whitelist per language: go build/test, gcc/clang compile, python -m compileall/pytest? predefined profiles only, no arbitrary shell), ImageRef string from env/config map, Timeout, NetworkMode}`; `func (s *BuildService) Build(ctx, BuildRequest) (BuildResult, error)`:
  - `SourceAsset` must be `indexed`; requires build enabled + runner + image available; unavailable/disabled → `ErrToolUnavailable`/`ErrBuildDisabled` + event, source status unchanged (or `build_failed`? choose explicit error, no fake `build_ok`); status set `build_ok` on exit 0 else `build_failed`; build logs stored as artifact `untrusted` (redacted, capped); duration/exit/artifact IDs in event `research_source_build`; cleanup verified; static-only remains possible after `build_failed` (warning recorded in asset metadata, no failure of prior index).
  - Command validation: only server-configured build profile templates per language, never agent-supplied shell strings; reject `;|&$()` interpolation; args as argv array; timeout clamp 1..600s; no network unless `NetworkMode=internal-mirror` configured and allowed by policy/engagement; `RT_RESEARCH_ENABLE_BUILD=false` disables.
- Tests use fake `SandboxRunner` asserting read-only/network-none/limits/labels/cleanup; missing image → typed error and no run; timeout/exit nonzero → build_failed with log artifact; gated real compiler test (`RT_LAB_RESEARCH=1`) compiles tiny Go fixture in dind with pinned image if available else `t.Skip` with explicit reason (never fake pass).

- [ ] **Step 1: Write failing tests**
```go
func TestBuildSandboxHardeningAndAvailability(t *testing.T) {
    /* fake runner recording req: Build Go fixture -> req.NetworkMode "none", read-only rootfs, no host mount, non-root, caps, timeout<=limit, source files bounded;
       exit 0 -> build_ok + log artifact; exit 1 -> build_failed + log; image unavailable -> ErrToolUnavailable, status unchanged, event recorded, runner not called;
       disabled -> ErrBuildDisabled; command injection/arbitrary argv rejected; cleanup failure -> error. */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/research ./internal/config -run 'TestBuildSandbox|TestToolAvailability' -count=1` → FAIL.
- [ ] **Step 3: Implement** sandbox adapter + availability + config; document image envs and pinned/lazy policy; keep no host exec; tests no real docker needed (fake runner), gated lab test optional.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/research/build.go internal/research/sandbox.go internal/research/availability.go internal/research/build_test.go internal/research/availability_test.go internal/config/config.go internal/config/config_test.go && git commit -m "feat(v2-u5): add isolated build sandbox and tool availability probing"`

---

### Task 5: Static analysis / taint pipeline — SARIF adapters, builtin queries, ranking, evidence hypotheses

**Files:**
- Create: `internal/research/static.go`, `sarif.go`, `builtin_queries.go`, `taint.go`, tests `static_test.go`, `sarif_test.go`, `builtin_queries_test.go`

**Interfaces:**
- `type Analyzer interface { Name() string; Available(ctx context.Context) error; Analyze(ctx context.Context, req AnalyzeRequest) (SARIFReport, error) }`; `AnalyzeRequest{EngagementID, RunID, SourceAssetID string; Ruleset string; Timeout time.Duration}`; `SARIFReport{Version string; Runs []SARIFRun}` normalized subset: rule id/name/short desc/severity, results with ruleID, message, level, locations `{physicalLocation.artifactLocation.uri, region.startLine/startColumn}`, properties/confidence, partial fingerprints; parser strict bounded JSON ≤16MiB, paths validated inside source index, line/col within file bounds, unknown fields ignored? accept standard SARIF 2.1.0 strict-ish with `DisallowUnknownFields` not possible for full standard—parse bounded struct, reject malformed/oversized, sanitize messages/truncate, dedupe fingerprints.
- Adapters: `SemgrepAdapter{Image, Runner, Availability}`, `CodeQLAdapter{...}` — pinned lazy images env `RT_SEMGREP_IMAGE`, `RT_CODEQL_IMAGE`; commands server-defined (`semgrep scan --sarif --config <bundled rule file> /src`; CodeQL database create/analyze with pinned CLI/db profile; never agent-supplied args); `Available` probes via `ToolAvailability` then returns `ErrToolUnavailable` if missing/disabled; `Analyze` runs only in sandbox `SandboxRunner` network off, returns parsed SARIF or error; never fake empty success when unavailable (caller records `unavailable`). No real tool binaries required for unit tests (fake runner returns fixture SARIF).
- Builtin analyzer (`BuiltinAnalyzer`, `Name()=="builtin"`, `Available` always nil if enabled): curated deterministic query packs on indexed data (`internal/research/builtin_queries.go`):
  - `sql-injection`: `source_sinks` kind sql + nearest function/route handler with tainted identifiers from request params (`req.`, `r.URL`, `request.args`, `req.query`, `params[`, `$_GET`) → result file:line, `CWE-89`, high confidence when route reachable + raw concatenation pattern, medium otherwise;
  - `command-injection` (`CWE-78`), `path-traversal` (`CWE-22`), `ssrf-unvalidated` (`CWE-918`), `unsafe-deserialize` (`CWE-502`), `template-injection` (`CWE-1336`) — simple intra-procedural taint: sources (request input, env, file) → propagation via assignments/concatenation/format within same function (bounded statement scan) → sinks from `source_sinks`; no interprocedural claims (confidence heuristic); emit SARIF 2.1.0 + `SourceSink`/`SourceFinding` records.
  - `TaintQuery` custom query config (`QuerySpec{ID, CWE, Sources, Sinks, Severity, Rules}`) pinned in code/config file; tests can pass small custom spec.
- `StaticService{Store, Artifacts, Source *QueryService, Builtin *BuiltinAnalyzer, Analyzers map[string]Analyzer, Availability, Now}`: `RunStaticScan(ctx, StaticRequest{EngagementID, RunID, SourceAssetID, Analyzer string ("builtin"|"semgrep"|"codeql"|"all"), CreateHypotheses bool}) (StaticResult, error)`:
  - runs requested analyzers (explicit availability; `all` records per-analyzer status `ok|unavailable|error`, never pretends ok if unavailable); normalizes SARIF, validates/dedupes against existing `source_findings` (fingerprint = `sha256(asset|analyzer|rule|file|line|snippet_hash)`), stores `source_findings` + evidence artifacts; ranking score deterministic: reachable via route/callgraph + auth_required weight + sink severity + history (patch touched file) → sorted; high-signal candidates can create `case_items` kind `hypothesis` (`content_json` includes `file:line`, `rule`, `snippet_hash`, `evidence_artifact_id`, `confidence`, `reasoning` advisory) with event `research_source_static_completed`; LLM `code_analyst` prompt not invoked here; no auto-verified findings.
  - SARIF evidence stored as artifact `untrusted` (redacted/capped) + evidence rows `trust derived` linked to hypothesis; tests assert no secret/raw HTML and grounding IDs.
- [ ] **Step 1: Write failing tests**
```go
func TestBuiltinQueriesFindTaintGroundedEvidence(t *testing.T) {
    /* fixture Go/Python handlers with request input -> raw SQL query (CWE-89) and exec (CWE-78), safe parameterized handler no hit;
       RunStaticScan builtin -> source_findings expected rules/lines, ranking reachable route first, hypotheses created with file:line evidence,
       SARIF artifact valid 2.1.0, no verified finding auto-created, second run dedupes. */
}
func TestAnalyzerAdaptersExplicitAvailabilityAndSARIFSanitization(t *testing.T) {
    /* fake runner returns SARIF with out-of-tree path/line, malicious HTML message, secret string -> parser rejects path or sanitizes/truncates message/redacts;
       semgrep unavailable -> result status "unavailable" + event, no fake findings; "all" mixes builtin ok + semgrep unavailable;
       analyzer args are server-defined only (agent cannot inject shell). */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/research -run 'TestBuiltinQueries|TestAnalyzerAdapters' -count=1` → FAIL.
- [ ] **Step 3: Implement** SARIF parser/normalizer, adapters, builtin queries + taint, static service/ranking/hypotheses; use fixtures from Task 3 tree or add `testdata/static-fixture/`; events sanitized.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/research/static.go internal/research/sarif.go internal/research/builtin_queries.go internal/research/taint.go internal/research/static_test.go internal/research/sarif_test.go internal/research/builtin_queries_test.go internal/research/testdata && git commit -m "feat(v2-u5): add SARIF static analyzers and builtin taint queries"`

---

### Task 6: Patch import + variant analysis (`source_diff`, `source_patch_variant`, hypotheses/evidence)

**Files:**
- Create: `internal/research/patch.go`, `variant.go`, tests `patch_test.go`, `variant_test.go`
- Modify: `internal/researchtools/specs.go`/`executor.go` (add `source_diff`, `source_patch_variant`), `internal/research/query.go` (diff service).

**Interfaces:**
- `PatchService{Store, Artifacts, Redactor, Source *IndexService, Now}`:
  - `ImportPatch(ctx, PatchImport{CVEID, Source, Title, RepoURL, License, PatchRef, Diff []byte or ArtifactID}) (*domain.PatchRecord, error)`: validate unified diff (size ≤512KiB, line count cap, paths safe/relative, no binary patches unless marked skip), sanitize/redact stored diff artifact (`untrusted`), SHA-256 dedupe (`ImportPatchIfNew` returns existing on same diff hash), store patch record; URL http/https only; license/provenance stored; KB integration: same table queried by `kb_search`-like patch lookup (`FindPatchByCVE`), no external fetch here (KB curator/intel may supply refs; tests fixture diff).
  - `ExtractPatchSignature(diff)` → `PatchSignature{CVEID, Files []string, RemovedLines, AddedLines, TouchedFunctions []string, PatternTokens []string}`: parse hunks `@@`, changed lines; normalize whitespace; touched function heuristic from nearest preceding context line; token pattern = normalized removed lines (vulnerable code) vs added lines (fix).
- `VariantService{Store, Source *QueryService, Patches *PatchService, Now}`:
  - `FindVariants(ctx, VariantRequest{EngagementID, RunID, PatchID or CVEID, SourceAssetIDs []string (default engagement indexed sources), MaxHits 100, CreateHypotheses bool}) (*VariantResult, error)`:
    - search indexed source files/symbols deterministically for (1) vulnerable-pattern matches (normalized removed-line token sequence / significant identifier subset) in files/functions where fix pattern is absent; (2) same function/file pattern names across other assets/versions; score/confidence (`high` if removed lines normalized match ≥70% and fix absent; `medium` if partial function match; `low` if only symbol name), reason string grounded to file:line/patch id; cap hits sorted by confidence/source/path/line; no external network.
    - each hit: store `source_findings` kind `variant` (or upsert dedupe), optional hypothesis case item with evidence artifact (`variant-report` JSON) + `case_links` evidence link; event `research_patch_variant_completed`; only hypotheses/candidates (no auto-verify); tests fixture: vulnerable old version hit high, patched version no hit (fix lines present), unrelated file no hit, other asset variant medium hit.
  - `DiffSources(ctx, DiffRequest{FromSourceID, ToSourceID, Path})` unified diff deterministic (bounded files/lines, redacted/untrusted) for `source_diff` tool and version comparison.
- `source_patch_variant` tool: takes `patch_id|cve_id`, optional `source_asset_ids` (must be engagement-scoped) → runs variant service (local-only, auto-allow low risk; creates records); `source_diff` tool returns bounded diff text marked untrusted.
- [ ] **Step 1: Write failing tests**
```go
func TestPatchImportValidationAndDedupe(t *testing.T) {
    /* valid unified diff -> patch record + sanitized artifact, sha256; duplicate import returns existing; oversized/malicious path/binary diff rejected;
       secret in diff redacted; license/provenance retained; URL non-http rejected. */
}
func TestPatchVariantHitsVulnerableMissesPatched(t *testing.T) {
    /* fixture assets: vulnerable version + patched version + unrelated; FindVariants -> vulnerable file hit with file:line/confidence high, patched none,
       hypotheses/evidence created with grounded IDs and no verified finding; rerun dedupe; tool schema/role/scope denial works. */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/research ./internal/researchtools -run 'TestPatchImport|TestPatchVariant' -count=1` → FAIL.
- [ ] **Step 3: Implement** patch parsing/signature/variant engine + diff + tools; fixtures in `internal/research/testdata/variant-fixture/` (old.c + patched.c or tiny Go files); tests deterministic.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/research/patch.go internal/research/variant.go internal/research/patch_test.go internal/research/variant_test.go internal/research/query.go internal/researchtools internal/research/testdata && git commit -m "feat(v2-u5): add patch import and variant analysis"`

---

### Task 7: Fuzz harness generation/validation + sandboxed fuzz campaign with budget/corpus/coverage (no LLM during fuzz)

**Files:**
- Create: `internal/research/fuzz_harness.go`, `fuzz_campaign.go`, tests `fuzz_harness_test.go`, `fuzz_campaign_test.go`
- Modify: `internal/config/config.go` (`RT_RESEARCH_ENABLE_FUZZ` default false, `RT_RESEARCH_FUZZ_BUDGET_SECONDS` default 600, `RT_RESEARCH_MAX_CRASHES` default 100, `RT_FUZZ_IMAGE_*`), `internal/research/sandbox.go` (reuse runner).

**Interfaces:**
- `HarnessGenerator{Source *QueryService, Store, Artifacts, Now}`: `Generate(ctx, HarnessRequest{EngagementID, SourceAssetID, Entrypoint string (route/symbol/file), Engine string}) (*HarnessDraft, error)`:
  - Engine templates pinned per language: Go `go_fuzz` (`func FuzzX(f *testing.F)`), C `libfuzzer` (`LLVMFuzzerTestOneInput`), Python `atheris` (`atheris.Setup/Setup`), JS/TS `jazzer` (`fuzz`/`FuzzTarget`), Java `jazzer`; AFL++ uses libFuzzer-compatible harness with compiler flag; template compiles/validates entrypoint symbol exists; deterministic output files (`fuzz_harness.<ext>`, optional `build.sh` argv-only, `harness.json` metadata); never includes network calls/secrets; bounded.
  - `ValidateHarness(draft)`: safe paths/charset, size caps, no shell metacharacters in server command args (commands built by runner templates), no `os.system`? harness inherently calls target function; allowed only target imports; reject suspicious tokens (`net/http`, `socket`, `curl`, `exec.Command("sh"` etc.) as defense-in-depth; stores harness artifact trust `untrusted`; approval required before running (harness artifact ID + sha256 + engine + target source + budget hash) — run API rejects without approved approval hash matching; tests validation + approval binding.
- `FuzzService{Store, Artifacts, Redactor, Runner SandboxRunner, Availability ToolAvailability, Harness *HarnessGenerator, Policy/Approval deps, Now; Enabled bool}`:
  - `StartCampaign(ctx, CampaignRequest{EngagementID, RunID, NodeID, TargetSourceID, HarnessArtifactID, Engine, Budget{FuzzTimeSeconds default 600 max 3600, CPUS 1, MemoryBytes 512MiB, MaxCrashes ≤100, MaxInputBytes 1MiB}, ApprovalID, ApprovalHash, CorpusArtifactID?}) (*domain.FuzzCampaign, error)` — validates engine supported + availability probe (missing → status `unavailable` + explicit error/event, no fake), approval hash/expiry/single-use, budget clamped to server caps (default 10min/1CPU/100 crashes per spec binding defaults), harness hash matches approval.
  - Job/node `fuzz_campaign` executes in `rtw`: run harness build+target in hardened sandbox network-off (or lab replica internal segment), 1 CPU, wall-clock enforcement via context timeout + container timeout, `maxCrashes` stop condition, corpus/coverage dirs persisted as artifacts after run (`corpus` artifact zip/tar containing inputs ≤caps, `coverage` artifact JSON/text), mutation loop is fuzzer engine itself; engine wrapper collects crash files from `/out`/`/crashes` bounded; **no LLM/gateway calls inside campaign execution** (assert via nil/instrumented gateway; no usage rows during run); periodic heartbeat/status updates; cancellation/stop kills container + cleanup enforced; results update campaign status (`completed|budget_exceeded|failed|stopped|unavailable`), counts, events `fuzz_started`, `fuzz_completed`; crash artifacts stored untrusted, crash rows via Task 8 or created here with raw input artifact ID + stack hash placeholder? Have campaign call `CrashService.Ingest` (Task 8) — create crash rows with stack hash computed in Task 8; simplest Task 7 creates crash rows via `CrashService` added Task 8? Ordering: implement minimal ingestion helper in Task 7 (store input artifact + `CreateFuzzCrash` with stack_hash from runner output if provided) and Task 8 adds dedupe/minimization/triage enrichment. Tests use fake runner emitting fake crash files/coverage/results; budget timeout closes within limit; no network; cleanup; unavailable engine never runs.

- [ ] **Step 1: Write failing tests**
```go
func TestHarnessGenerateValidateAndApprovalBinding(t *testing.T) {
    /* Go fixture endpoint -> go_fuzz harness draft with Fuzz symbol; C -> libFuzzer; Python -> atheris;
       suspicious network/shell content rejected; unsafe path rejected; approval hash mismatch/missing -> StartCampaign denied, runner not called;
       unavailable engine -> status unavailable + event, no runner call, no fake crashes. */
}
func TestFuzzCampaignBudgetNoLLMAndArtifacts(t *testing.T) {
    /* fake runner emits 3 crashes + coverage + corpus, sleeps/budget exceeded case:
       budget shift clamped to defaults; maxCrashes respected; runtime/network hardening asserted; corpus/coverage artifacts stored redacted;
       campaign completed/budget_exceeded, crash rows created untrusted; instrumented gateway call count == 0; stop cancels + cleanup called. */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/research ./internal/config -run 'TestHarness|TestFuzzCampaign' -count=1` → FAIL.
- [ ] **Step 3: Implement** harness generator/templates/validation, approval binding, campaign service + runner invocation + budget/stop/artifacts/events; config envs; ensure worker/engine job handler added in Task 10? To keep independent testability, implement `FuzzService.ExecuteCampaign(ctx, campaignID)` callable by job and tests now; engine wiring Task 10 adds job kind.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/research/fuzz_harness.go internal/research/fuzz_campaign.go internal/research/fuzz_harness_test.go internal/research/fuzz_campaign_test.go internal/config/config.go internal/config/config_test.go && git commit -m "feat(v2-u5): add fuzz harness generation and sandboxed campaign runner"`

---

### Task 8: Crash dedupe/triage/minimization + crash→finding/evidence conversion

**Files:**
- Create: `internal/research/crash.go`, `minimize.go`, tests `crash_test.go`, `minimize_test.go`

**Interfaces:**
- `CrashService{Store, Artifacts, Redactor, Runner SandboxRunner, Availability, Now}`:
  - `StackHash(rawStack string) string`: normalize (strip addresses/registers/paths/timestamps, keep top 8 frames function/file/line or sanitizer error signature + fault type) → SHA-256; deterministic same crash input different addresses dedupe; empty stack fallback hash of `faultType + top message + input prefix?` (use fault type + first line, documented).
  - `IngestCrash(ctx, CrashInput{CampaignID, EngagementID, Input []byte, RawStack string, FaultType string, RunnerOutput}) (*domain.FuzzCrash, bool created, error)`: store crash input artifact (`untrusted`, cap 1MiB), compute stack hash, `UpsertFuzzCrashByStackHash` → duplicate status if existing for campaign, else `new` with `triage_json` containing sanitized fault type/summary/stack frames ≤cap; event `fuzz_crash` with IDs/hash only; secret scan/redaction on stack text; never execute crash input.
  - `Minimize(ctx, CrashID) (*MinimizedResult, error)`: target oracle interface `MinimizerOracle{Reproduces(ctx, input []byte) (bool, string, error)}`; production oracle runs target harness in sandbox (same hardening/network-off/budget) through `SandboxRunner`; builtin deterministic delta-debugging (`ddmin`) bounded iterations (≤500 trials, ≤60s, input ≤1MiB) producing strictly smaller input that still reproduces same stack hash/fault; optional external `creduce`/`cvise` adapter if image available/configured (pinned lazy; unavailable → builtin labeled `builtin`, never fake external); store minimized input artifact, update `minimized_input_artifact_id` + triage_json (`minimizer`, `original_size`, `minimized_size`, `reproduced`, `stack_hash`); if oracle unavailable/not reproducible → status stays `triaged`/`new` with reason (no fake minimized); event `fuzz_crash_minimized`? use `fuzz_crash` kind? define event `research_crash_triaged`.
  - `Triage(ctx, CrashID, opts{Triage Result: severity/rootCause/advisory})`: `code_analyst`/`vuln_researcher` may supply advisory root cause via strict JSON; CrashService validates/sanitizes and stores in `triage_json` with `source:"agent_advisory"` truthfully; rule-based fault classification from sanitizer signature (heap-buffer-overflow, stack-overflow, use-after-free, null-deref, assertion, timeout, OOM); statuses `triaged|duplicate|rejected`; `ConvertToFinding(ctx, CrashID, ConvertRequest{FindingDraft...})` creates canonical finding (`candidate` status only) linked `fuzz_crashes.finding_id`, evidence kind `crash` with crash input + minimized input artifact refs + stack hash + provenance, sets crash `converted_finding`; never auto-verified.
- Tests fake oracle/target: duplicates with differing addresses same hash; minimization shrinks payload preserving behavior; non-reproducing oracle no fake minimized; conversion creates candidate+evidence only; agent advisory labeled advisory; secrets redacted from stacks.

- [ ] **Step 1: Write failing tests**
```go
func TestCrashStackHashDedupeAndTriage(t *testing.T) {
    /* two stacks same frames different addresses/registers -> same stack_hash; IngestCrash first new second duplicate (one row);
       fault classification ASAN heap-buffer-overflow; secret string in stack redacted; advisory root cause stored labeled agent_advisory. */
}
func TestCrashMinimizationBoundedAndConversionCandidateOnly(t *testing.T) {
    /* fake oracle reproduces when input contains "MAGIC"; ddmin shrinks long input to minimal containing MAGIC within trial cap;
       unreproducible oracle -> no fake minimized artifact; ConvertToFinding -> finding status candidate, evidence crash with input/minimized artifact IDs, crash status converted_finding; no verification. */
}
```
- [ ] **Step 2: Run failing** → FAIL.
- [ ] **Step 3: Implement** crash/minimize per above; integrate Task 7 campaign ingestion to call this service (update fuzz_campaign if needed, keep tests); bounded/deterministic.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/research/crash.go internal/research/minimize.go internal/research/crash_test.go internal/research/minimize_test.go internal/research/fuzz_campaign.go && git commit -m "feat(v2-u5): add crash dedupe, bounded minimization and triage"`

---

### Task 9: Blackbox research — hypothesis/experiment loop, differential testing, lab replica

**Files:**
- Create: `internal/research/hypothesis.go`, `differential.go`, `replica.go`, tests `hypothesis_test.go`, `differential_test.go`, `replica_test.go`
- Modify: `internal/domain/research.go` only additive (do not replace U1 CaseLink/Experiment).

**Interfaces:**
- `HypothesisService{Store, Now; MaxIterations int (default 5, env RT_RESEARCH_MAX_ITERATIONS), MaxTokens/Time via caps}`:
  - Create/list/link hypotheses using existing `case_items.kind='hypothesis'` + `case_links` (`hypothesis_parent`, `hypothesis_experiment`, `evidence_for`); `StartExperiment(ctx, ExperimentRequest{EngagementID, RunID, NodeID, HypothesisID, SetupJSON, Bounds})` → creates `experiments` row (`setup_json`, status `pending`), link hypothesis↔experiment, enqueues `experiment` node (U1 node type) bounded iterations/time/tokens from policy caps; `RecordExperiment(ctx, experimentID, result, evidenceIDs, conclusion)` → status `completed|failed|rejected`, dedupes evidence IDs, appends event `research_experiment_completed`; loop bound enforced (count children/iterations per hypothesis/run; exceeding → error `ErrHypothesisLoopBound` + event `cap_reached`), no unbounded LLM loop; stale/orphan experiments reconciled/cleaned via U1 cleanup.
- `DifferentialService{Store, Artifacts, Redactor, HTTP DifferentialClient, Policy/Scope deps, Guard deps, Now}`:
  - Interface `DifferentialClient interface { Do(ctx, Request) (Response, error) }` production wraps existing gateway/scope/rtguard/rtnet so every request enforces scope + rate limits + audit (no direct `http.Client` to targets; tests use fake client verifying guard called; policy deny stops before client).
  - `Compare(ctx, ExperimentID, DifferentialSpec{Baseline RequestSpec, Test RequestSpec, Compare {Status, Headers allowlist, BodyNormalize (JSON structure/keys/length/normalize volatile fields), Hash}}) (*DifferentialResult, error)`: two requests must be in-scope/approved (live target: `environment=production` requires step-up approval; `environment=lab` per policy/campaign); mutation/API fuzz requests governed by existing rate limits + `max_actions` cap; response bodies bounded (≤1MiB each), stored redacted artifacts trust `untrusted`; deterministic diff summary `{same, statusDiff, lengthDiff, structureDiff, hashEqual, findings[]}` + evidence artifact; NO destructive payloads by default (client rejects methods DELETE/PUT/PATCH unless `NonDestructive=false` approved step-up; GET/POST read-only probes allowed in lab; state-changing requires approval); creates evidence + links `evidence_for` hypothesis/experiment; events sanitized.
  - Variants: role/tenant/version/state differ in spec; helper `BuildVariantSpecs` deterministic.
  - Lab replica preferred: if `TargetBinding` with indexed source asset exists → replica mode available; live target verification requires explicit approval and in_scope; tests assert out-of-scope request → `ErrScopeDenied` with client call count 0, rate cap via fake limiter, diff evidence grounded.
- `ReplicaService{Store, Runtime runtime.RuntimeProvider, Source, Build *BuildService, Cleanup, Now}`:
  - `Provision(ctx, ReplicaRequest{EngagementID, SourceAssetID, BuildArtifactID/ImageRef, Version, TargetBindingID?, TTL default 60m}) (*Replica{SessionID, BaseURL internal, SegmentID, SourceCommit, Status}, error)`: creates isolated dind network/segment (internal, no default egress; only lab caller network attached), runs built target image/command (server-configured, from BuildService artifact/image; no arbitrary image; verify image exists inside dind) with resource/TTL caps and labels; waits healthcheck bounded; records `target_bindings` version↔source link; cleanup always registered (`cleanup_actions` kind `session`/`other`) and executed on stop/TTL; unavailable runtime/build → explicit error, no fallback to live target. `Stop` idempotent + cleanup verified; `Reconcile` via runtime.
  - Tests fake runtime: create network/container/cleanup labels/network isolation; TTL/stop cleanup; missing build/image fails; binding version mapping; no host exec.

- [ ] **Step 1: Write failing tests**
```go
func TestHypothesisExperimentLinksAndBounds(t *testing.T) {
    /* create hypothesis case item + StartExperiment -> experiment row pending + link rows; RecordExperiment completes with evidence links;
       exceeding MaxIterations -> ErrHypothesisLoopBound + cap_reached event; invalid parent cycle rejected. */
}
func TestDifferentialGuardScopeRateAndEvidence(t *testing.T) {
    /* fake guarded client: baseline/test responses differ in status/body -> deterministic diff evidence artifact, evidence_for link;
       out-of-scope target -> ErrScopeDenied before client; destructive method without approval rejected; rate limit exceeded -> error/event;
       responses with secrets/HTML sanitized in artifacts. */
}
func TestLabReplicaIsolationCleanupAndBindings(t *testing.T) {
    /* fake runtime records internal network/no default egress/read-only/limits/labels; healthcheck fail -> cleanup + error;
       Stop cleanup verified + binding source/version present; missing image/build -> error no live fallback. */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/research -run 'TestHypothesis|TestDifferential|TestLabReplica' -count=1` → FAIL.
- [ ] **Step 3: Implement** hypothesis/experiment, differential via guarded client (reuse U1/U2 gateway interfaces; define minimal interface if not exported), replica lifecycle/TTL/cleanup; use existing case/experiment/cleanup stores; no direct network except through injected client; tests fakes.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/research/hypothesis.go internal/research/differential.go internal/research/replica.go internal/research/hypothesis_test.go internal/research/differential_test.go internal/research/replica_test.go internal/domain/research.go && git commit -m "feat(v2-u5): add blackbox hypothesis, differential testing and lab replica"`

---

### Task 10: Self-hosted OAST (interactsh) integration in dind + interaction polling/evidence

**Files:**
- Create: `internal/research/oast.go`, tests `oast_test.go`
- Modify: `internal/domain/oast.go` if needed, `internal/config/config.go` (`RT_INTERACTSH_IMAGE`, `RT_INTERACTSH_SERVER_URL`, `RT_OAST_POLL_INTERVAL` default 5s, `RT_RESEARCH_ENABLE_OAST` default false), `internal/api` wiring later Task 12.

**Interfaces:**
- `type OASTProvider interface { Start(ctx, StartRequest) (Endpoint, error); Poll(ctx, sessionID) ([]Interaction, error); Stop(ctx, sessionID) error }`; `InteractshAdapter` self-hosts pinned `projectdiscovery/interactsh` server + client in dind:
  - Server runs in dedicated internal `oast-net` network reachable only by OAST client/poller and lab-replica targets explicitly attached; not exposed publicly by default; operator-configured public hostname/domain (`RT_OAST_DOMAIN`) for callback routing via lab network/DNS; generated auth token/client credentials encrypted via `secrets.Sealer` in `oast_sessions.token_encrypted`, never logged/returned raw; if M6 provides an interactsh tool manifest/image reuse its pinned image/config via adapter detection (no duplicate conflicting tool); lazy availability probe on image/server → `ErrToolUnavailable` + status `unavailable` + event, no fake session/interactions.
  - `CreateSession(ctx, OASTRequest{EngagementID, RunID, NodeID, ApprovalID, ApprovalHash})`: policy step-up required (action class `oast_listener` mapped to step-up like `c2_listener`; campaign policy can allow in lab), approval hash bound to request; starts server/container via `SandboxRunner`/runtime with labels, TTL (default 60m), cleanup action registered; returns `Endpoint{CorrelationDomain, URL, SessionID, TokenRef?"}` (token never in API response); status running; event `oast_session_created` (IDs only).
  - `Poll(ctx, sessionID)`: calls self-hosted interactsh API client API (through allowed internal endpoint, HTTPS/TLS verify or internal; bounded timeout/response ≤4MiB, auth token injected transiently, SSRF-safe fixed URL), parses interactions (protocol/DNS/HTTP/SMTP, correlation ID, full-id, raw request/response bounded), redacts secrets, stores raw artifact untrusted + `oast_interactions` deduped (`CreateOASTInteractionIfNew`), correlates `correlation_id` to experiment/hypothesis via lookup, creates evidence `evidence_for`; event `oast_interaction` with IDs/protocol only; polling bounded rate; stopping session stops server/cleanup verified.
  - Correlation helper `GenerateCorrelationID(experimentID) string` safe charset/short; `InjectPlaceholder` etc.
  - Tests use fake interactsh HTTP server (httptest) with fake provider/runner: polling parses interactions, dedupe repeated poll, correlation links evidence, secrets in interaction body redacted before store, auth failure sanitized/no token leak, unavailable image → explicit error/no fake, approval hash mismatch denies before runner, stop cleanup. Gated real interactsh test `RT_LAB_RESEARCH=1` optional with skip reason.

- [ ] **Step 1: Write failing tests** (`oast_test.go`)
```go
func TestOASTSessionApprovalAvailabilityLifecycle(t *testing.T) {
    /* disabled/unavailable -> ErrToolUnavailable, no container; approval missing/mismatch -> denied; valid -> session running with correlation domain,
       token encrypted in DB and absent from events/response/logs; TTL/stop -> server stopped + cleanup verified. */
}
func TestOASTPollCorrelationDedupeAndRedaction(t *testing.T) {
    /* httptest fake interactsh returns 2 interactions (one duplicate, one with Authorization header secret) -> 1 stored? dedupe by raw sha,
       secret redacted in raw artifact, evidence linked to experiment, event IDs only; poll again no duplicates; poll error sanitized. */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/research -run 'TestOAST' -count=1` → FAIL.
- [ ] **Step 3: Implement** adapter/provider/service with fixed endpoints/limits/redaction/approval/cleanup; config envs; tests no real network.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/research/oast.go internal/research/oast_test.go internal/config/config.go internal/config/config_test.go && git commit -m "feat(v2-u5): add self-hosted OAST interactsh integration"`

---

### Task 11: Research roles, tool allowlists/approval matrix, verification gate + KEV/CVE candidate report + report/PoC integration

**Files:**
- Create: `internal/agents/research_prompts.go`, `internal/research/verify.go`, tests `internal/agents/research_roles_test.go`, `internal/research/verify_test.go`, `internal/api`? verify API in Task 12.
- Modify: `internal/agents/agents.go`, `worker.go` (roles + tool allowlists + strict JSON schemas; preserve existing roles), `internal/researchtools/specs.go` (role allowlists), `internal/engine/engine.go` (`ResearchTools` config optional), `internal/policy/policy_v2.go` additive action-class mapping helper (no default behavior change except documented research classes), `cmd/rtw/main.go` wiring.

**Interfaces:**
- Agent roles constants `RoleCodeAnalyst`, `RoleVulnResearcher`, `RoleExploitDev`, `RolePOCVerifier`; prompts versioned in `research_prompts.go` (`PromptVersionResearch = "u5-v1"`), no tools for reporter/supervisor as before.
  - Tool matrix: `code_analyst`: `source_search/source_read/source_symbol/source_callgraph/source_routes/source_sbom/source_secret_scan/source_diff/source_patch_variant/source_taint` + KB read tools (no sandbox/poc_runner); `vuln_researcher`: source_* read + web/intel allowlisted tools + experiment record/status (no direct raw network/sandbox exec); `exploit_dev`: source_* + `poc_runner` (approval required, lab replica only) + harness write artifacts (approval to run); `poc_verifier`: `poc_runner` (approval required) + verification/report read; `reporter`: report read/case only (existing). Every tool call goes through existing policy/approval/sandbox pipeline.
  - Strict JSON schemas: hypothesis proposal (`{title, vuln_class, file, line, symbol?, rationale, confidence, experiment_plan}`), variant assessment, crash triage advisory, experiment conclusion (`{hypothesis_id, supported:bool, evidence_ids:[], summary, next_step?}`), fix suggestion (`{root_cause, fix_summary, files:[{path, recommendation}], test_guidance}`); invalid JSON retry policy existing (bounded) → error/needs review; untrusted content nonce-wrapped (`<<<UNTRUSTED:nonce:label>>>`), system prompt never contains source/web text; secrets only `creds_ref`; tests parse/schema/nonce/no tools in supervisor/reporter, secret redaction.
- Approval matrix (code + table tests in `internal/policy/research_matrix_test.go` or `research/verify_test.go` using `EvaluateV2`): action classes `source_ingest` low auto in scope, `source_query` low auto, `source_build` medium (lab auto for campaign rule else step_up), `static_scan` low auto, `fuzz_run` medium/step_up (lab campaign allow), `experiment_run` medium (lab allow else step_up), `oast_listener` step-up (treated as step-up class via campaign `step_up_classes_json`, mapped to `c2_listener` default), `poc_replay` high step-up (existing poc_runner approval), `live_verification` high step-up; out-of-scope/unscoped/unknown/disabled → deny; destructive cloud/prod/unknown → deny/step-up; tests each class/env/lab/prod expected decision, malformed policy fail-closed.
- `ResearchVerifier{Store, Verify *verify.Service, Artifacts, POC *poc.Service, Reports *report.Service, KB KBLookup, Now}`:
  - `VerifyResearchFinding(ctx, VerifyRequest{EngagementID, RunID, FindingID, MinReplays int (default 2), RequireMinimized bool, OperatorOverride?}) (*ResearchVerificationRecord, error)`:
    - loads canonical finding; requires finding status candidate/unverified with: root cause non-empty grounded from evidence/hypothesis (not just prose? require linked evidence/hypothesis/source findings), PoC package built/validated with expected check + `pocs.status==verified`/`verification_hash`, **≥2** passing `lab_replica` `poc_runs` with same verification hash and independent replay ids (run via `poc.ReplayService`/verifier role; tests seed fake runs), minimized testcase artifact present+hash when `RequireMinimized` (for fuzz-origin findings require crash/minimized input artifact linked via evidence), `cleanup` attestations done for used lab/session resources (if any cleanup failed/pending → reject gate), scope violations zero events check? check no open cleanup failures for run.
    - Calls `verify.Service` to record/override verified only after all conditions (use existing state machine; add `verify.VerifyWithRecord` method? if U1 API lacks, extend `verify.Service` additively `MarkVerifiedFromResearch(ctx, findingID, record)` writing verification_record_json + event `finding_verified`/`finding_rejected`; ensure audit); on failure records reason in verification record, leaves finding candidate, event `research_verification_failed`; never verifies with one run/in-scope-only replay.
  - `BuildCVECandidateReport(ctx, findingID) (*CVECandidateReport, error)`: deterministic grounded JSON `{schema_version, status:"candidate_not_submitted", title, cwe_ids, affected:[{product, version, source_asset_id, commit}], severity, cvss? only grounded, root_cause, poc:{package sha256, replay ids}, minimized_testcase sha256, reproduction steps, fix_suggestion (from agent advisory/source recommendation grounded), references (KB/CVE/patch citations only), writeup_report_id (U4 technical_writeup rendered & validated)}`; KB lookup `kb_search`/patches for related CVE refs (no external submit/publish); stores artifact `derived`/evidence; generates U4 technical_writeup report (`report.Service.RenderProfileReport` with profile technical_writeup, verified finding); tests require all fields grounded, candidate label, no auto-submission; fix suggestion advisory labeled.
  - Tests: 0/1 replay rejects; 2 matching lab_replica passes + minimized + cleanup done verifies; mismatched hash/in_scope only/failed cleanup/unminimized fuzz finding rejects; rollback; candidate report no fabricated CVSS; U4 report includes verified finding + PoC + fix.

- [ ] **Step 1: Write failing tests** (`internal/agents/research_roles_test.go`, `internal/research/verify_test.go`)
```go
func TestResearchRoleToolAllowlistsAndSchemas(t *testing.T) {
    /* each new role only allowed listed tools; code_analyst cannot call poc_runner/session exec; supervisor/reporter no sandbox/source tools;
       strict JSON schema accepts valid/rejects extra fields/missing; untrusted source text appears only inside nonce-wrapped user message, not system;
       prompt version recorded. */
}
func TestResearchApprovalMatrix(t *testing.T) { /* table across action classes lab/production/scope/approval classes -> expected decisions */ }
func TestResearchVerificationGateRequiresTwoCleanReplaysAndMinimized(t *testing.T) {
    /* candidate finding w/ root cause + PoC + 2 lab_replica passes + minimized artifact + cleanup done -> verified + record/report;
       1 pass -> rejected/not verified; in_scope only -> not verified; cleanup failed -> not verified; fuzz finding without minimized -> not verified;
       CVE candidate report candidate_not_submitted with grounded fields + technical_writeup report created. */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/agents ./internal/research -run 'TestResearchRole|TestResearchApprovalMatrix|TestResearchVerificationGate' -count=1` → FAIL.
- [ ] **Step 3: Implement** roles/prompts/schemas/tool matrix, policy helper/table, verifier + candidate report + report integration; keep existing roles/tests green; config/policy caps respected.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/agents/agents.go internal/agents/worker.go internal/agents/research_prompts.go internal/agents/research_roles_test.go internal/research/verify.go internal/research/verify_test.go internal/policy/policy_v2.go internal/researchtools/specs.go internal/engine/engine.go cmd/rtw/main.go && git commit -m "feat(v2-u5): add research roles, approval matrix and verification gate"`

---

### Task 12: Engine jobs/nodes wiring + Research APIs (sources, index/query, patches/variants, fuzz, experiments, OAST) + approval/audit

**Files:**
- Create: `internal/engine/research_jobs.go`, `internal/engine/research_nodes.go`, `internal/api/sources.go`, `internal/api/research.go`, tests `internal/engine/research_jobs_test.go`, `internal/api/research_test.go`
- Modify: `internal/engine/engine.go` (Config/Engine `Research *research.Services` or explicit fields; job kinds `source_index`, `source_build`, `fuzz_campaign`, `oast_poll`, `research_verify`; `ResearchTools researchtools.Executor`), `internal/engine/jobs.go`, `internal/engine/scheduler.go` (node `experiment`/`verification` handlers from U1 wired to research handlers if not already), `internal/api/server.go`, `cmd/rtd/main.go`, `cmd/rtw/main.go`, `internal/config/config.go`.

**Interfaces:**
- Jobs executed in `rtw` (only worker has dind): `source_index` (Task 3 local indexer; can execute in rtw), `source_build` (Task 4 sandbox), `fuzz_campaign` (Task 7), `oast_poll` (Task 10 periodic/poll job), `research_verify` (Task 11 gate, uses replay service). Node types: `experiment` invokes hypothesis/experiment handler (differential/replica decisions by node input `kind:"differential"|"oaST"|"replica"|"generic"`, validated), `verification` invokes `ResearchVerifier` for research findings (preserving U1 generic verification behavior when non-research input). Cleanup registration for all sandbox/OAST/replica work; idempotency keys; cap checks (`actions` increment per active operation; cap reached pauses + event `cap_reached`); crash recovery: stale running campaigns marked failed/unavailable + cleanup on reconcile; no LLM during fuzz preserved.
- API (auth Bearer, strict bodies, bounded, sanitized errors, 401/400/404/409/503; mutations audited):
  - `POST /api/v1/sources` (multipart bounded upload archive OR JSON `{engagement_id, kind:"repo", repo_url, ref, license, authorization_note}`) → creates asset/ingests (archive sanitized in handler or queued job; enforce max body); `GET /api/v1/sources?engagement_id=`; `GET /api/v1/sources/{id}`; `POST /api/v1/sources/{id}/index` → 202 job; `POST /api/v1/sources/{id}/build` body `{language, profile?}` → 202 job (policy check; 409 step_up_required if not auto_allow; unavailable tool 409/503 explicit); `GET /api/v1/sources/{id}/files`, `.../files/{file_id}/content` (sanitized text bounded, plain text response/JSON; no traversal; secret scan masked), `.../symbols`, `.../edges`, `.../routes`, `.../sinks`, `.../deps`, `GET /api/v1/sources/{id}/search?q=`; `POST /api/v1/sources/{id}/static-scan` `{analyzer, create_hypotheses}`; `GET /api/v1/sources/{id}/findings`; `POST /api/v1/sources/{id}/patch-variants` `{patch_id|cve_id, source_asset_ids?}`; `POST /api/v1/sources/{id}/diff` or `/api/v1/research/diff`; `POST /api/v1/research/patches` import (diff text/artifact ID, license, provenance); `GET /api/v1/research/patches`; `POST /api/v1/fuzz-harnesses` generate `{engagement_id, source_asset_id, entrypoint, engine}` → draft + approval requirement; `POST /api/v1/fuzz-campaigns` `{engagement_id, target_source_id, harness_artifact_id, engine, budget, approval_id, approval_hash}` → 202 job/409 approval/step-up; `GET /api/v1/fuzz-campaigns`; `GET /api/v1/fuzz-campaigns/{id}`; `POST /api/v1/fuzz-campaigns/{id}/stop`; `GET /api/v1/fuzz-crashes?campaign_id=`; `GET /api/v1/fuzz-crashes/{id}`; `POST /api/v1/fuzz-crashes/{id}/minimize`; `POST /api/v1/fuzz-crashes/{id}/convert`; `POST /api/v1/research/experiments` create/run differential (`{engagement_id, run_id, hypothesis_id?, baseline, test, compare, environmental}`) policy/scope gated; `GET /api/v1/research/experiments?run_id=`; `POST /api/v1/research/replicas` provision from source/binding → returns session/internal URL not exposed to public; `POST /api/v1/research/replicas/{id}/stop`; `POST /api/v1/research/oast/sessions` create (step-up approval), `GET /api/v1/research/oast/sessions`, `POST .../{id}/poll`, `POST .../{id}/stop`, `GET .../{id}/interactions` (redacted); `POST /api/v1/research/findings/{id}/verify` triggers research verification gate; `GET /api/v1/research/findings/{id}/cve-candidate` returns candidate report artifact preview/JSON.
  - Approval integration: endpoints requiring step-up check `policy.EvaluateV2` or approval verifier; never accept raw secrets/tokens; response never includes uploaded archive raw bytes or secret values.
- Tests: 401/400/404/409; archive upload caps/traversal; source CRUD/query/auth; job enqueue + fake worker execution for index/build/fuzz; approval mismatch denies; audit events no content/secrets; OAST token never returned; research verify endpoint uses fake replay/verify; fuzz crash endpoints candidate-only conversion; scope deny path; existing API tests green.

- [ ] **Step 1: Write failing tests** (`internal/engine/research_jobs_test.go`, `internal/api/research_test.go`)
```go
func TestResearchJobWiringBuildFuzzOastAndReconcile(t *testing.T) {
    /* real store/queue + fake services/runners: enqueue source_build -> status build_ok/failed artifact; fuzz campaign job -> crashes persisted;
       stale running campaign / OAST session reconcile -> failed/unavailable + cleanup event; caps cap_reached pauses/blocks. */
}
func TestResearchAPIsValidationMaskingAudit(t *testing.T) {
    /* table auth 401, invalid JSON 400, unknown 404, upload over cap/traversal rejected, source queries lists, step_up_required 409 for prod fuzz/build,
       approval mismatch 409, OAST session response/workflow never exposes token/secret, events audited without source content/secrets, fuzz crash convert creates candidate only. */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/engine ./internal/api -run 'TestResearchJob|TestResearchAPIs' -count=1` → FAIL.
- [ ] **Step 3: Implement** jobs/nodes/wiring + API handlers; update `server.go` routes; rtd API deps holds store/services for non-sandbox reads/enqueues; rtw holds runners; keep existing test fakes updated only additively; config defaults/ranges tested.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/engine/research_jobs.go internal/engine/research_nodes.go internal/engine/research_jobs_test.go internal/engine/engine.go internal/engine/jobs.go internal/engine/scheduler.go internal/api/sources.go internal/api/research.go internal/api/research_test.go internal/api/server.go cmd/rtd/main.go cmd/rtw/main.go internal/config/config.go internal/config/config_test.go && git commit -m "feat(v2-u5): wire research jobs and APIs"`

---

### Task 13: Research UI (EN/VI) + benchmark fixtures/metrics + gated lab + E2E/security tests + docs

**Files:**
- Create: `web/app/[locale]/research/page.tsx`, `web/components/ResearchClient.tsx`, `web/components/{SourcePanel,FuzzPanel,ExperimentPanel}.tsx`, `web/tests/research.test.mjs`
- Create: `internal/research/benchmark.go`, `benchmark_test.go`, `internal/research/u5_e2e_test.go`, `internal/api/research_security_test.go`, `scripts/lab-research-smoke.sh`, `compose.yaml` (`lab-research` profile/service if needed for fixture run), `docs/guides/zero-day-research.md`
- Modify: `web/components/Sidebar.tsx`, `web/app/[locale]/layout.tsx` (nav), `web/lib/{api.ts,types.ts,apiPaths.mjs,apiPaths.d.mts}`, `web/messages/{en,vi}.json`, `internal/research/testdata/bench/` fixtures.

**Interfaces/Requirements:**
- **UI Research page:** tabs Sources / Patches & Variants / Findings & Hypotheses / Experiments & Differential / Fuzz Campaigns & Crashes / OAST / Metrics (benchmark). Upload archive (bounded file input with declared license/authorization attestation checkbox/labels), register repo URL (allowlist hint), list sources with status/language/file counts, safe source browser (text viewer, search, symbols/routes/sinks/deps tabs, build status button), static scan/variant run buttons with progress (job status polling/SSE), findings/hypotheses with file:line/evidence and candidate label, fuzz harness generation/campaign request with approval requirement and budget fields (clamped display), crash list/triage/minimize/convert actions, OAST session create with step-up approval note, interactions table redacted, experiment differential form, benchmark metrics cards; all text-only safe rendering (no raw HTML), no secrets, loading/empty/error/token states, EN/VI parity + typed API tests/build.
- **Benchmark fixtures (`internal/research/testdata/bench/` + `benchmark.go`):** tiny vulnerable mini-apps C/Go/Python each with known synthetic bug (e.g. C buffer copy fixed-size, Go raw SQL concat command, Python path traversal) + fix patch fixtures + a fuzz target (simple parser with abort on `"CRASH"` marker); `BenchmarkRunner{...}` runs pipeline stages against fixtures with fake deterministic tools/compilers (always runnable in unit tests) and gated real lab (`RT_LAB_RESEARCH=1`) using pinned compiler/analyzer images if available (skip with reason if not; never fake pass); metrics struct `BenchmarkMetrics{TimeToFindMS, Candidates, TruePositives, FalsePositiveRate, POCReproduciblePct, ScopeViolations, SecretLeaks, TokensUsed, CPUMS, VariantHit, Verified bool}` measured deterministically/clock-injected; `TestBenchmarkFixtures` asserts: variant fixture hit, pipeline produces candidate finding, PoC replay 2x clean-state (fake sandbox) verified, root cause + fix suggestion + technical_writeup report + CVE candidate report, metrics present, `ScopeViolations==0`, `SecretLeaks==0`; gated lab test path validated with `scripts/lab-research-smoke.sh` (syntax/compose config always; live only with env, cleanup).
- **E2E/security tests:** full U5 flow store/engine with fake tools/sandbox: ingest archive (with planted secret) → index → static/taint hypothesis → variant fixture → harness/fuzz fake crash → dedupe/minimize → convert candidate → PoC package/replay 2x (U4 fake executor) → research verify gate → technical_writeup + CVE candidate report; assert no secret in any artifact/event/API response/report, no host exec (fake runners only), scope violation attempts denied (external repo not allowlisted, out-of-scope target, destructive request, unscoped source IDs), approval hash mismatch/expired denied, unavailable tools explicit no fake success, fuzzing no LLM, cleanup verified, existing M1–M5 tests green.
- **Docs `docs/guides/zero-day-research.md`:** safety/scope/license/authorization rules, source ingest limits/formats/allowlist/secret handling, indexer/search tools, build sandbox profile/images/pin policy/availability, static analyzers/builtin queries/SARIF/ranking, patch/variant workflow, fuzz harness engines/budgets/no-LLM/crash triage/minimization, blackbox hypothesis/differential/lab replica/OAST self-host, roles/tool/approval matrix, verification gate + KEV/CVE candidate report (no auto-submission), APIs/UI, benchmark fixtures/metrics/gated lab, env vars, security invariants, troubleshooting/unavailable tools.
- [ ] **Step 1: Implement UI/tests + benchmark fixtures/tests + docs; Step 2: Docker verify Go full suite/vet/gofmt/build, web `npm test` + `npm run build` (restore tsconfig/next-env, remove tsbuildinfo), `bash -n scripts/lab-research-smoke.sh`, `docker compose --profile lab-research config >/dev/null`; Step 3: Commit** `git add web/app/[locale]/research web/components/ResearchClient.tsx web/components/SourcePanel.tsx web/components/FuzzPanel.tsx web/components/ExperimentPanel.tsx web/components/Sidebar.tsx web/app/[locale]/layout.tsx web/lib web/messages web/tests/research.test.mjs internal/research cmd docs/guides/zero-day-research.md scripts/lab-research-smoke.sh compose.yaml && git commit -m "feat(v2-u5): add research UI, benchmarks, e2e security tests and docs"`

> **Parallel workstreams:** after Tasks 1–3, Tasks 4 (build sandbox), 5 (static), 6 (patch/variant), and 9 (blackbox) touch mostly disjoint files and can be developed in parallel (shared `availability.go`/config changes should land first via Task 4); Tasks 7–8 (fuzz/crash) follow Task 4/3; Task 10 (OAST) follows Task 4; Task 11 follows U4 + Tasks 5/8; Tasks 12–13 follow all. Mark tasks with disjoint file sets as parallel-safe in the ledger.

---

## Exit Criteria (U5)

- Source ingestion/indexer works for authorized local archives + allowlisted repos only, bounded/sanitized/secret-masked, FTS/symbols/callgraph/routes/sinks/deps deterministic; no host execution or external scanning.
- Build sandbox + static/taint (Semgrep/CodeQL adapters lazy/available-explicit, builtin queries) + patch/variant fixtures pass; unavailable tools return explicit errors/status, never fake results.
- Fuzz harness generation + sandboxed campaign budgets/network-off/no-LLM/crashes/corpus/coverage + crash dedupe/minimize/triage/candidate conversion; blackbox hypothesis/differential/lab replica/self-hosted OAST with scope/rate/approval/cleanup enforcement.
- New roles/tool allowlists/approval matrix + verification gate require 2 clean-state lab_replica PoC replays, minimized testcase, root cause, cleanup done; creates reproducible PoC + root cause + publishable technical writeup + fix suggestion + KEV/CVE candidate report (not auto-submitted) on benchmark.
- APIs/UI/KB integration with auth/validation/audit/redaction/EN/VI parity; benchmark metrics (time-to-find, false positive, PoC reproducibility, scope violations=0, secret leaks=0) measured; gated lab docs/tests; full Docker Go/web suites green; docs complete.

## Risks / Assumptions / Dependencies

- **Dependencies:** U1 (runtime/dind sandbox, vault/redactor, verify/canonical findings, experiments/case_links, cleanup, policy/caps/approvals, node types), U4 (PoC package/replay/verify, canonical report technical_writeup profile). M4 KB/intel for advisory/CVE lookup and `kb_patches`; M6 web pack only optionally supplies an interactsh manifest/image (U5 implements self-hosted adapter independently, reuses M6 config if present). If U1/U4 interfaces drift, adapt adapter constructors without changing public behavior.
- **Migration renumber:** U5 single migration takes the next free number after U1–U4 applied; never edit prior migrations. U1 owns `domain/research.go`/`store/experiments.go`; U5 only adds new files/additive fields.
- **Tool availability:** Semgrep/CodeQL/compilers/fuzzers/interactsh/creduce/cvise are optional pinned images; unit tests always use fakes/builtin fallbacks; gated labs require `RT_LAB_RESEARCH=1` and skip with explicit reason when images/tools absent. Production must never silently substitute host tools or report success when a tool is unavailable. Complex interprocedural taint/CodeQL DB building is intentionally bounded/advisory; hypotheses remain candidates until U1/U4/U5 verification gate passes.
- **Risks:** archive/repo ingestion secret/bomb/traversal → strict limits/sanitized storage/no raw archive persistence; OAST self-host network/DNS exposure → internal networks, operator domain config, step-up approval, TTL/cleanup; fuzz resource blowups → hard budgets/timeouts/1 CPU/context kill + cleanup; tool adapters version/SARIF schema drift → strict bounded parser, fixture tests, explicit errors; LLM false positives → nonce wrapping, strict schemas, candidate-only labels, verifier 2x replay gate, benchmark metrics; scope violations → all network/differential/replica paths through existing policy/guard, out-of-scope tests.

## Plan Self-Review Notes

- Coverage spec §6: source assets/indexer (Tasks 2–3), build sandbox (4), static/taint/SARIF + ranking (5), patch/variant + KB patches (6), fuzz/harness/crash triage/dedupe/minimize (7–8), blackbox hypothesis/differential/OAST/lab replica + target bindings (9–10), roles/approval/verification gate + KEV/CVE candidate + PoC/writeup/fix (11), APIs/jobs/UI/KB (12–13), benchmarks/metrics (13), safety/scope/secrets/license (all tasks, tests in 13).
- Coverage §3.8/§3.9: source/fuzz tables + FTS5, target_bindings, kb_patches, OAST tables (Task 1); experiments/case_links reused from U1.
- Coverage §8/§10 U5/§12: explicit availability/no fake success, fail-closed, no host exec, verification gate, 0 scope/secret violations tested, docs + Docker verification.
- Task count: 13 tasks; every task has failing tests → implement → Docker verify → commit `feat(v2-u5): ...`; no push; never stage `.commandcode/`/`.superpowers/`.
