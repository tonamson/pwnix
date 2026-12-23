# Pwnix V2 U5 - Zero-day Research Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an authorized zero-day research capability: bounded source ingestion + indexer (symbols/callgraph/routes/sinks/deps/FTS), isolated build sandbox, static/taint/SARIF adapters with explicit availability, patch/variant analysis with KB patch provenance/FTS/curator offline ingest, fuzz harness generation/campaigns in hardened sandbox + crash triage/dedupe/minimization, blackbox hypothesis/differential testing with a concrete guarded HTTP adapter + self-hosted OAST + lab replica, new research roles and approval matrix using U1 shared approvals, and a verification gate producing a reproducible minimized PoC + root cause + writeup/fix + KEV/CVE candidate report on benchmark lab fixtures.

**Architecture:** New `internal/research` services (`ingest`, `archive`, `index`, `build`, `static`, `patch`, `variant`, `patchpack`, `fuzz`, `crash`, `hypothesis`, `differential`, `guardclient`, `oast`, `replica`, `verify`, `benchmark`, `caps`, `approvals`, `services`), `internal/researchtools` local internal tools registered through the shared M6 Task 4 internal-tool registry (`internal/engine/internal_tools.go`), `internal/domain/{source,fuzz,oast,patch}.go`, `internal/store/{sources,fuzz,oast,patches,target_bindings}.go`, one placeholder migration `000NN_v2_u5_research.sql`, `internal/curator/patches.go` extending M4 curator for offline patch packs/refresh, engine jobs/nodes (`research_*`, `fuzz_*`, `experiment` registry, `verification` research handler, `report_render` from U4), roles `code_analyst`/`vuln_researcher`/`exploit_dev`/`poc_verifier`, API/UI Research pages, KB patch integration sharing U2 KB TTP/detection conventions, and `lab-research`/`lab-web` benchmark fixtures. All code execution happens only in dind/QEMU sandboxes; external targets are never attacked outside authorized scope. U1 shared approval workflow (`internal/approval`, `research_action` kind, canonical hash via `policy.CanonicalApprovalHash`), U1 caps (`policy.CapTracker`), U1 verification gate (`internal/verify/service.go`) and U4 report/PoC services are reused, never duplicated.

**Tech Stack:** Go 1.26 stdlib, SQLite WAL + FTS5 (goose/modernc), existing store/artifacts/vault/redactor/runtime/policy/approval/verify/engine/API/agents/KB packages, Docker dind sandbox with pinned/lazy compiler/analyzer/fuzzer/OAST images, Next.js/React static export UI EN/VI, Docker-only tests.

**Spec:** `docs/superpowers/specs/2026-12-17-pwnix-v2-apt-research-upgrade-design.md` §3.1, §3.8, §3.9, §6, §8, §9, §10 (U5), §12. **Roadmap order:** M6 → M7 → U1 → U7 → U2 → U3 → U4 → U5 → U8 → U6. Depends on M6 Task 4 shared internal-tool registry, U1 plan `docs/superpowers/plans/2026-12-17-pwnix-v2-u1-apt-foundation.md`, U2 plan `docs/superpowers/plans/2026-12-17-pwnix-v2-u2-apt-pack-playbooks.md` (shared KB schema `kb_ttps`/`kb_detection_rules`/`kb_playbooks`), and U4 plan `docs/superpowers/plans/2026-12-17-pwnix-v2-u4-universal-report-poc-engine.md`.

## Global Constraints

- **GLOBAL MANDATORY — Tor-only Internet target egress (operator decision 2026-12-24):** every request to any Internet target or victim (HTTP/HTTPS/TCP/UDP/DNS, browser/scanners/recon/web/cloud/OSINT/partner/remote APIs, repo clone/fetch, OAST/notifications to Internet targets, PoC/replay, all engagements/roles/tools/jobs/APIs — NOT opt-in and NOT limited to anonymous/partner engagements) MUST use the Tor proxy chain (Tor SOCKS5 + DNS-over-Tor via the single shared `rtguard`/Tor egress guard). Direct dial/resolver, IPv6, system DNS, host networking, or any route bypassing Tor are forbidden. If Tor is unavailable/unbootstrapped/unhealthy/control or proxy fails/circuit fails, fail closed immediately with structured `tor_unavailable` (bounded Tor-only retries exhausted = terminal); NEVER retry/fallback over the real IP or direct connection. Real IP never enters logs/events/artifacts/approvals/reports/prompts/DB (Tor exit fingerprint hash only). Only explicitly private/internal local lab segments in operator policy are exempt; public/Internet resolution forces Tor. Tests/probes must prove the direct dialer/resolver is never called and Tor loss fails closed; if Tor egress is not wired yet for any path, Internet-target requests must fail closed `tor_unavailable` until wired. Full policy: `docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`.

- **100% Docker:** every Go/web/build/test command runs via `docker compose run --rm gotool ...` / `docker compose run --rm web ...`; never host `go`, `node`, `npm`, compiler, fuzzer, or analyzer. Compose file is `compose.yaml`.
- **Depends on U1/U2/U4 applied (roadmap order M6 → M7 → U1 → U7 → U2 → U3 → U4 → U5):** U1 supplies `runtime.RuntimeProvider`, `vault` + `vault.Redactor`, `policy.EvaluateV2`/`policy.CapTracker`/`policy.CanonicalApprovalHash`, `internal/approval.Service` with single-use `Consume`, `verify.Service` with configurable `MinLabReplays` (default 1) and `VerificationPolicy`/`RequiredLabReplays`/`MarkVerifiedFromResearch` hook, canonical findings/evidence/pocs/poc_runs, `experiments`/`case_links` stores, cleanup orchestrator, node types (`experiment`, `verification`, `report_render`), and scheduler/locks. U2 supplies playbooks/KB TTP/detection schema (`kb_ttps`, `kb_detection_rules`, `kb_playbooks`) with provenance/license/trust/FTS5 and `lab-apt` profiles. U4 supplies concrete `poc.Service` (package build/preview/replay/store) and `report.Service` (`RenderProfileReport`, `ExportReport`, `technical_writeup` profile). M6 Task 4 owns `internal/engine/internal_tools.go` shared registry (`InternalToolSpec{Name, Roles, Schema, Validate, Sanitize, PolicyMeta, ApprovalHash, Execute}`) and `internal/toolcatalog/validate.go`. Do not redeclare U1/U2/U4/M6 types/files/routes/tables; U1 owns `internal/domain/research.go` base CaseLink/Experiment types (U5 modifies additively only) and `internal/store/experiments.go`; U5 adds new files `domain/{source,fuzz,oast,patch}.go`, `store/{sources,fuzz,oast,patches,target_bindings}.go`.
- **Migration numbering (authoritative decisions §1):** Applied migrations today are `00001`–`00006_m4_kb.sql`; never modify applied migrations. All unexecuted phase plans use placeholder names; U5 owns exactly one migration `000NN_v2_u5_research.sql` (also referenced as `internal/store/migrations/000NN_v2_u5_research.sql`). Roadmap execution order is M6 → M7 → U1 → U7 → U2 → U3 → U4 → U5 → U8 → U6. At execution time run `ls internal/store/migrations`, select the next free sequential numbers after ALL applied migrations, and renumber all unexecuted phase migrations together if needed so U5 executes after U4 and before U8/U6; record the final mapping in the SDD ledger and `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md` progress notes. Never hardcode fixed migration numbers in code, tests, docs, or commits.
- Go 1.26, module `pwnix`, `CGO_ENABLED=0`; SQLite WAL; goose `-- +goose Up/Down` contiguous; UTC layout `2006-01-02T15:04:05.000000000Z`; UUID string IDs; deterministic ordering; bounded memory/files/time.
- **Scope/safety (fail-closed):** research only operates on (a) operator-provided local archives, (b) allowlisted repos under explicit authorization/license attestation, (c) authorized in-scope targets through U1 scope/rtguard/rtnet plus explicit approval, (d) local lab replicas. Never attack external unintended targets, never scan/paginate arbitrary hosts, never make outbound fetches outside existing research allowlist/SSRF guard, never run untrusted code/builds/fuzzers/harnesses on the host or control plane. Missing scope snapshot/policy/runtime/approval/image → deny/fail clearly with audit; never fake success.
- **Secrets DB-only/no leaks:** provider/intel/auth tokens, vault credentials, OAST secrets, SSH/git tokens, discovered secrets in source are never stored/logged/returned raw. Source secret scanning stores only masked findings (`type`, `file`, `line`, `snippet_hash`, masked preview ≤6 chars); `vault.Redactor` + secret patterns run before persisting artifacts/events/prompts/reports/datasets. Credentials injected transiently only through runtime `SecretBindings` and unified `credential_ref` arg field (ID only, never raw secret). OAST auth tokens are sealed via `secrets.Sealer` and stored only as `oast_sessions.token_encrypted` (never plaintext in DB/logs/events/API; never returned to clients). Raw uploaded archives and raw repo checkouts are never persisted as artifacts or DB blobs; only sanitized files + manifest artifact survive.
- **Untrusted content:** all source files, diffs, SARIF/analyzer logs, fuzzer/crash inputs/corpus, OAST interactions, HTTP responses, KB/intel text and model outputs are untrusted data: wrap with per-run nonce delimiters when placed in prompts, never in system prompts, truncate/sanitize, escape in UI/Markdown/HTML (plain text React nodes, no `dangerouslySetInnerHTML`), never execute source/harness/PoC outside approved sandbox. Source/API content reads are bounded, sanitized plain text.
- **Approval/reuse (decisions §4):** use U1 shared approval workflow only: `approval.Service.Request`/`Consume` and existing `POST /api/v1/approvals`, decide routes (`POST /api/v1/approvals/{id}/approve` and `/deny`), `GET /api/v1/approvals`; never add approval tables/routes. Research non-tool actions use `approval_kind='research_action'` with `policy.CanonicalApprovalHash` binding action class + canonical payload (resource IDs/hashes/args/policy) and expiry 15m. Step-up handlers create pending approval and return 409 `step_up_required` containing server-created `approval_id`, `approval_hash`, `required_classes` with no side effect/job; retry consumes atomically (`approval.Service.Consume` -> `ConsumeApproval` single-use `consumed_at`/`consumed_ref`) and rejection/replay/expiry/tamper returns 409/400 with no side effect. Actions: `fuzz_run`, `oast_listener`, `experiment_run`, `live_verification`, plus policy-gated `source_build`/`static_scan` when step-up required. Research internal tool invocations requiring approval use existing `tool_invocation` approval through the M6 shared registry approval hash.
- **Caps (decisions §6):** enforce via `policy.CapTracker.IncrementAndCheck(ctx, engagementID, runID, metric, delta)` and `Check` at service/API/engine points with exact metrics `actions|hosts|accounts|sessions|vms|cloud_resources|time_box_minutes|max_tokens`; increment after successful validation before side effect; fail closed on counter read/update error; append `cap_reached` event `{engagement_id, run_id, node_id, metric, limit, value}` (IDs/numbers only, no content/secrets) and pause/block without side effect. Metric `0` is unlimited only for `time_box_minutes`/`max_tokens`.
- **Verification gate:** research-origin findings use `verification_policy='research_repro'` and stay `candidate`/`unverified` until ≥2 matching distinct `lab_replica` pass `poc_runs` with the same verification hash (same poc/script artifact/expected check), via U1 `verify.Service.RequiredLabReplays`/`RecordPOCRun` + U5 `MarkVerifiedFromResearch`; `in_scope_target` passes never verify a research finding; no auto-verify on the first research pass. `verify.Service.MinLabReplays` default 1 preserves standard findings. Live verification requires `live_verification` approval. PoC/replay always through U1/U4 approved hash + sandbox. LLM severity/claims are advisory; LLM never called during fuzzing; no automatic external CVE/advisory submission.
- **Tool availability/pin policy (no fake success):** every external tool (Semgrep/CodeQL/clang/Go/Python/Node compilers, libFuzzer/AFL++/Jazzer/atheris/go-fuzz, creduce/cvise, interactsh server, git) is invoked inside dind/QEMU via pinned image refs (`RT_*_IMAGE` env overrides, preferably digest-pinned) and lazily probed (`ToolAvailability.Require`). If unavailable/disabled, return typed `ErrToolUnavailable`/status `unavailable`, append `research_tool_unavailable` event, and skip/park work with explicit metadata; never return a passing/fake result and never fall back to host tools. Built-in pure-Go analyzers/minimizer are labeled `engine:"builtin"` and deterministic. Gated live tests (`PWNIX_LAB_RESEARCH=1`, `PWNIX_LAB_WEB=1`) skip with explicit reason when images/targets/Docker are absent; skipped checks are recorded honestly, never reported as passed.
- **Compatibility/tests:** keep all existing M1–M5/M2b/M4 tests green; every task starts with failing tests (Step 1/2), implements (Step 3), verifies in Docker (Step 4), commits per task on main (Step 5), never pushes, never stages `.commandcode/` or `.superpowers/`. Go verify command: `docker compose run --rm gotool sh -c 'go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && go build ./...'`; web verify: `docker compose run --rm web sh -c 'npm test && npm run build'` then restore `web/tsconfig.json`/`web/next-env.d.ts` and remove `web/tsconfig.tsbuildinfo`.

## File Structure

| File | Responsibility |
|---|---|
| `internal/domain/source.go`, `fuzz.go`, `oast.go`, `patch.go` | Source asset/file/symbol/edge/route/sink/dep/finding, target binding, fuzz campaign/crash, OAST session/interaction, `PatchRecord` types/enums; `SourceFile.Content` bounded input for FTS; `PatchRecord` provenance/license/trust |
| `internal/store/migrations/000NN_v2_u5_research.sql` | `source_assets/files/symbols/edges/routes/sinks/deps/findings` + `source_fts`, `target_bindings`, `fuzz_campaigns`, `fuzz_crashes`, `kb_patches` + `kb_patches_fts`, `oast_sessions`, `oast_interactions` (placeholder; renumber rule above) |
| `internal/store/sources.go`, `target_bindings.go`, `fuzz.go`, `oast.go`, `patches.go` | CRUD/list/FTS/dedupe queries; transactional `ReplaceSourceIndex` with capped sanitized FTS content; `kb_patches` FTS search/rebuild |
| `internal/research/limits.go`, `ingest.go`, `archive.go`, `secretscan.go`, `query.go` | Bounded limits/config types, streaming archive extraction + sanitize + discard raw archive, repo allowlist, masked secret scan/redaction, hash/secret-safe content loaders |
| `internal/research/index.go`, `symbols.go`, `routes.go`, `sinks.go`, `deps.go` | Deterministic indexer loading sanitized artifacts, writing Content into FTS via `ReplaceSourceIndex`, search/read/symbol/callgraph/routes/diff/SBOM/secret-scan services |
| `internal/research/build.go`, `sandbox.go`, `availability.go`, `caps.go`, `approvals.go` | Isolated build sandbox profile, lazy pinned tool/image availability, bounds caps wrapper (`Caps`), shared `research_action` approval workflow wrapper |
| `internal/research/static.go`, `sarif.go`, `builtin_queries.go`, `taint.go` | Analyzer adapter interface (Semgrep/CodeQL), SARIF normalization, builtin query/taint engine, ranking |
| `internal/research/patch.go`, `variant.go`, `patchpack.go`; `internal/curator/patches.go` | Patch import/signature/variant search, offline patch pack ingest, M4 curator extension for offline pack ingest/refresh events |
| `internal/research/fuzz_harness.go`, `fuzz_campaign.go`, `crash.go`, `minimize.go` | Harness templates/validation, fuzz campaign sandbox runner, crash dedupe/triage/minimization |
| `internal/research/hypothesis.go`, `differential.go`, `guardclient.go`, `replica.go`, `oast.go` | Hypothesis/experiment bounded loop, concrete guarded differential HTTP adapter (scope/rtguard/rtnet/rate limit), lab replica, self-hosted OAST adapter with documented callback routing |
| `internal/research/verify.go`, `benchmark.go`, `services.go` | Research verification gate + KEV/CVE candidate report + technical_writeup/fix; benchmark fixtures/metrics; `Services` wiring struct |
| `internal/researchtools/{specs.go,executor.go}` | `source_*`/research internal tools with exact `Executor` (`IsInternalTool`/`Execute(Request) Result`), role allowlists, strict schemas, bounded nonce-ready untrusted output |
| `internal/agents/research_prompts.go`, `agents.go`, `worker.go`, `planner.go`, `supervisor.go` | Roles `code_analyst`/`vuln_researcher`/`exploit_dev`/`poc_verifier`, strict JSON schemas, planner role validation, provider model routing, supervisor role prompt alignment |
| `internal/engine/{internal_tools.go,worker.go,jobs.go,research_jobs.go,research_nodes.go,curator_job.go,engine.go,scheduler.go}` | Register research `InternalToolSpec` in M6 shared registry; worker role tool specs/dispatch; job kinds `research_*`/`fuzz_campaign`; experiment handler registry; verification research handler; patch refresh job |
| `internal/toolcatalog/validate.go`, `internal/policy/policy_v2.go`, `internal/api/{tools.go,stats.go}`, `internal/verify/service.go` | `validRoles` extension; research action policy meta helper; tools/stats listing; `MarkVerifiedFromResearch` implementation |
| `internal/api/{sources.go,research.go}`, `internal/config/config.go`, `cmd/{rtd,rtw}/main.go` | APIs (sources, patches, fuzz, experiments, replicas, OAST, verify, CVE candidate, patch refresh), config envs, wiring |
| `compose.yaml`, `docker/lab-*.Dockerfile`, `scripts/{pwnix-lab-web.sh,lab-research-smoke.sh}` | `lab-web` profile (Juice Shop alias + WebGoat/OWASP Benchmark/DVWA) and `lab-research` profile (mini-apps/OSS CVE/fuzz targets), operator-only attach helper, gated smoke |
| `web/app/[locale]/research/page.tsx`, `web/components/{ResearchClient,SourcePanel,PatchesPanel,FuzzPanel,ExperimentPanel,OASTPanel,MetricsPanel}.tsx`, `web/lib/*`, `web/messages/{en,vi}.json`, `web/tests/research.test.mjs` | Research UI EN/VI parity, static export constraints, browser verification |
| `internal/research/testdata/...`, `docs/guides/{zero-day-research.md,research-benchmarks.md}` | Fixtures (mini-apps C/Go/Python + patch variants + fuzz target + `oss-cve/` fixture), operator workflow/lab/OAST/stub/skip/benchmark docs |

---

### Task 1: Research domain/store/schema (source index, target bindings, fuzz, OAST, kb_patches) + FTS5

**Status: DONE & reviewer findings fixed — merged on `main` `840635d` (branch `task/u5-t1`: `51b0db1`+fix `7560163`, rebased onto `4694d97`; reviewer session `ses_d65829f45ffeWsOjZpgTI1IBAF` found 1 blocker: stale context tar comment mismatch fixed; nits removed; migration `00029_v2_u5_research.sql` contiguous 00001–00029; 152-entry deterministic context tar; Terraform IAP tests pass; tests domain 195/store 308 pass, build/vet/gofmt clean). No ARTEX code/deps.**


**Files:**
- Create: `internal/domain/source.go`, `internal/domain/fuzz.go`, `internal/domain/oast.go`, `internal/domain/patch.go`, `internal/store/migrations/000NN_v2_u5_research.sql`, `internal/store/sources.go`, `internal/store/target_bindings.go`, `internal/store/fuzz.go`, `internal/store/oast.go`, `internal/store/patches.go`
- Test: `internal/store/v2_research_test.go`, `internal/domain/research_types_test.go`

**Interfaces:**
- Compilable domain types/constants (no shorthand):
```go
type SourceAssetKind string
const (
    SourceKindRepo    SourceAssetKind = "repo"
    SourceKindArchive SourceAssetKind = "archive"
)
type SourceAssetStatus string
const (
    SourceStatusUploaded    SourceAssetStatus = "uploaded"
    SourceStatusIndexed     SourceAssetStatus = "indexed"
    SourceStatusBuildOK     SourceAssetStatus = "build_ok"
    SourceStatusBuildFailed SourceAssetStatus = "build_failed"
)
// MaxSourceContentBytes caps sanitized source text indexed into FTS (512 KiB).
const MaxSourceContentBytes = 512 << 10

type SourceAsset struct {
    ID, EngagementID string
    Kind SourceAssetKind
    URI, ArtifactID, RefCommit, License, AuthorizationNote string
    Status SourceAssetStatus
    MetadataJSON string
    CreatedAt, UpdatedAt time.Time
}
type SourceFile struct {
    ID, SourceAssetID, Path, Language, SHA256, ArtifactID string
    Size int64
    IndexedAt time.Time
    // Content is sanitized extracted text (<= MaxSourceContentBytes) supplied to
    // ReplaceSourceIndex to populate source_fts. It is never stored in
    // source_files and reads leave it empty.
    Content string
}
type SourceSearchHit struct {
    SourceFileID, Path, Snippet string
    Score float64
}
type SourceSymbol struct { ID, SourceAssetID, SourceFileID, Name, Kind, Signature, Language, MetadataJSON string; Line, Col int }
type SourceEdge struct { ID, SourceAssetID, FromSymbolID, ToSymbolID, Kind, FileID, Confidence string; Line int }
type SourceRoute struct { ID, SourceAssetID, SourceFileID, Method, Path, Handler, MetadataJSON string; AuthRequired bool; Line int }
type SourceSink struct { ID, SourceAssetID, SourceFileID, Kind, SnippetHash, Confidence, Analyzer, MetadataJSON string; Line int }
type SourceDep struct { ID, SourceAssetID, Ecosystem, Name, Version, License, AdvisoryRefsJSON string; Direct bool }
type SourceFinding struct { ID, SourceAssetID, FindingID, FileID, Path, Kind, Severity, Title, Description, Confidence, Status, ProvenanceJSON string; Line int; CreatedAt, UpdatedAt time.Time }
type TargetBinding struct { ID, EngagementID, SourceAssetID, AssetID, URL, Version, Ref, Note string; CreatedAt time.Time }

type FuzzCampaign struct {
    ID, EngagementID, NodeID, TargetSourceID, HarnessArtifactID, Engine, Status, BudgetJSON, CorpusArtifactID, CoverageJSON, Error string
    StartedAt, EndedAt *time.Time
    CreatedAt, UpdatedAt time.Time
}
type FuzzCrash struct { ID, CampaignID, EngagementID, StackHash, CrashInputArtifactID, MinimizedInputArtifactID, TriageJSON, Status, FindingID string; CreatedAt, UpdatedAt time.Time }

// PatchRecord is the single kb_patches record type (no alias type).
type PatchRecord struct {
    ID, CVEID, Source, Title, RepoURL, License, LicenseNote, Trust, PatchRef, DiffSHA256, DiffArtifactID, ProvenanceJSON string
    CreatedAt, UpdatedAt time.Time
}
type PatchSearchHit struct { PatchRecord; Snippet string; Score float64 }

type OASTSession struct {
    ID, EngagementID, RunID, NodeID, ServerURL, ClientID, CorrelationDomain, Status, ArtifactID string
    TokenEncrypted []byte
    TTLSeconds int
    ExpiresAt, CreatedAt, UpdatedAt time.Time
}
type OASTInteraction struct { ID, SessionID, CorrelationID, Protocol, RemoteAddr, RawArtifactID, RawSHA256, MatchedExperimentID string; CreatedAt time.Time }
```
- Enums validated with `Valid()`: source asset kind/status; fuzz engines `libfuzzer|aflpp|jazzer|atheris|go_fuzz`; fuzz statuses `queued|running|completed|failed|budget_exceeded|unavailable|stopped`; crash/finding statuses `new|triaged|duplicate|converted_finding|rejected` for crash and `new|triaged|duplicate|converted_finding|rejected` for source finding; OAST statuses `starting|running|stopped|failed`; `PatchTrust` `untrusted|curated|verified` default `untrusted`.
- Store methods:
  - `CreateSourceAsset/GetSourceAsset/ListSourceAssetsByEngagement/UpdateSourceAssetStatus`
  - `ReplaceSourceIndex(ctx context.Context, assetID string, files []domain.SourceFile, symbols []domain.SourceSymbol, edges []domain.SourceEdge, routes []domain.SourceRoute, sinks []domain.SourceSink, deps []domain.SourceDep) error` transactional: validates files (path safe relative, SHA256 64 hex, `len(Content) <= domain.MaxSourceContentBytes`, Content sanitized: valid UTF-8, NUL/control chars replaced, line length capped 400 runes), deletes stale files/symbols/edges/routes/sinks/deps and old `source_fts` rows for `assetID`, inserts rows + FTS rows (`source_fts(path, content, source_asset_id, source_file_id)`); does not delete `source_findings`.
  - `ListSourceFilesByAsset/GetSourceFileByPath` return metadata with empty `Content`; `ListSourceSymbolsByAsset/ListSourceEdgesByAsset/ListSourceRoutesByAsset/ListSourceSinksByAsset/ListSourceDepsByAsset`; `SearchSourceFilesFTS(ctx, assetID, query string, limit int) ([]domain.SourceSearchHit, error)` sanitizes query via `sanitizeFTSQuery` (trim, max 256 runes, min 2 chars, strip FTS operators/quotes/parentheses/`*`/`^`/`:`/`-`, split max 8 tokens, quote each token, reject empty), `bm25(source_fts)` ascending, deterministic tie-break `path, source_file_id`, limit ≤50, returns plain-text sanitized snippets ≤240 chars (HTML never interpreted by store; UI renders text nodes); path-traversal query strings never reach SQL structure.
  - `CreateSourceFinding/ListSourceFindingsByAsset/UpdateSourceFindingStatus`; `CreateTargetBinding/ListTargetBindingsByEngagement/ListTargetBindingsBySource`.
  - `CreateFuzzCampaign/GetFuzzCampaign/ListFuzzCampaignsByEngagement/UpdateFuzzCampaign`; `CreateFuzzCrash/UpsertFuzzCrashByStackHash/ListFuzzCrashesByCampaign/UpdateFuzzCrash`.
  - `ImportPatchIfNew(ctx context.Context, p domain.PatchRecord) (domain.PatchRecord, bool, error)` returns existing row on duplicate `diff_sha256`; `InsertPatch` (throws on duplicate), `GetPatch`, `ListPatches`, `FindPatchByCVE`, `SearchPatchesFTS(ctx, query string, limit int) ([]domain.PatchSearchHit, error)` (same sanitizer/bounds), `RebuildPatchFTS(ctx) error`.
  - `CreateOASTSession/UpdateOASTSession/GetOASTSession/ListOASTSessionsByEngagement/CreateOASTInteractionIfNew/ListOASTInteractionsBySession/ListOASTInteractionsByCorrelation`.
- `SearchSourceFilesFTS`/`SearchPatchesFTS` share FTS5 tokenizer `unicode61 remove_diacritics 2`; `source_fts` rows maintained by Go in `ReplaceSourceIndex`; `kb_patches_fts` maintained by SQL triggers on `kb_patches`; both FTS virtual tables are untrusted content storage, returned only sanitized plain text, capped and escaped by API/UI.
- `kb_patches` schema aligns spec §3.9/§6.1 and U2 KB conventions: `id PK`, `cve_id`, `source`, `title`, `repo_url`, `license`, `license_note`, `trust CHECK(trust IN ('untrusted','curated','verified')) DEFAULT 'untrusted'`, `patch_ref`, `diff_sha256`, `diff_artifact_id`, `provenance_json DEFAULT '{}'`; indexes `(cve_id)`, non-unique `(diff_sha256)` plus `ImportPatchIfNew` dedupe lookup, `(source, trust)`, `(updated_at)`. U2 owns `kb_ttps`, `kb_detection_rules`, `kb_playbooks` in `000NN_v2_playbooks.sql` (same provenance/license/trust/FTS5 conventions; U5 never creates or alters those tables); U5 tests verify migration applies cleanly after U2 migration and `kb_patches` rows carry license/provenance/trust.

- [x] **Step 1: Write failing tests** (`internal/store/v2_research_test.go`, `internal/domain/research_types_test.go`)
```go
func TestSourceIndexRoundTripAndFTS(t *testing.T) {
    st := newTestStore(t); engID := seedV2Engagement(t, st)
    sa := domain.SourceAsset{ID: "sa-1", EngagementID: engID, Kind: domain.SourceKindArchive, URI: "archive:fixture.zip", License: "MIT", AuthorizationNote: "operator lab fixture", Status: domain.SourceStatusUploaded}
    require.NoError(t, st.CreateSourceAsset(ctx, sa))
    files := []domain.SourceFile{{ID: "f-1", SourceAssetID: sa.ID, Path: "a.c", Language: "c", SHA256: strings.Repeat("a", 64), Size: 24, Content: "int copy(void){ return strcpy(dst, src); }\n"}}
    require.NoError(t, st.ReplaceSourceIndex(ctx, sa.ID, files, []domain.SourceSymbol{{ID: "sym-1", SourceAssetID: sa.ID, SourceFileID: "f-1", Name: "strcpy", Kind: "function", Language: "c", Line: 1, Col: 20}},
        []domain.SourceEdge{{ID: "e-1", SourceAssetID: sa.ID, FromSymbolID: "sym-1", ToSymbolID: "sym-1", Kind: "call", FileID: "f-1", Line: 1, Confidence: "heuristic"}},
        []domain.SourceRoute{{ID: "r-1", SourceAssetID: sa.ID, SourceFileID: "f-1", Method: "GET", Path: "/x", Handler: "h", Line: 1}},
        []domain.SourceSink{{ID: "k-1", SourceAssetID: sa.ID, SourceFileID: "f-1", Kind: "sql", Line: 1, SnippetHash: "h", Confidence: "heuristic", Analyzer: "builtin"}},
        []domain.SourceDep{{ID: "d-1", SourceAssetID: sa.ID, Ecosystem: "c", Name: "libc"}}))
    got, err := st.SearchSourceFilesFTS(ctx, sa.ID, "strcpy", 10); require.NoError(t, err); require.Len(t, got, 1)
    require.Contains(t, got[0].Snippet, "strcpy")
    // Content is input-only: reads return metadata with empty Content.
    meta, err := st.GetSourceFileByPath(ctx, sa.ID, "a.c"); require.NoError(t, err); require.Empty(t, meta.Content)
    // Oversized content is rejected; stale rows removed on replace; FTS operator/path-traversal query sanitized.
    // Cascade delete engagement removes asset + FTS rows.
}
func TestPatchFTSProvenanceTrustAndMigrationRoundTrip(t *testing.T) {
    /* kb_patches ImportPatchIfNew with license/license_note/provenance/trust curated + diff_sha256 ->
       duplicate returns existing; SearchPatchesFTS finds cve_id/title/source; invalid trust rejected;
       FTS query operators sanitized; RebuildPatchFTS works; goose Down/Up on temp DB drops/recreates FTS triggers/tables cleanly;
       U2 kb_ttps/kb_detection_rules untouched/not created by U5 migration. */
}
func TestFuzzCrashDedupeAndOASTInteractionIdempotency(t *testing.T) {
    /* campaign create/update; crash insert stack_hash dup -> upsert returns duplicate; list order;
       OAST interaction same (session, correlation_id, raw sha) created once; status transitions validated; invalid enum rejected. */
}
func TestPatchAndTargetBindingRoundTrip(t *testing.T) { /* patch import new/duplicate/lookup by CVE; target binding by source/engagement; cascade. */ }
```
- [x] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/domain ./internal/store -run 'TestSourceIndex|TestPatchFTS|TestFuzzCrash|TestPatchAndTarget' -count=1` → FAIL.
- [x] **Step 3: Implement** migration `000NN_v2_u5_research.sql` (next free number after all migrations applied through U4; never edit applied migrations) with explicit `-- +goose Up`/`-- +goose Down` SQL:
```sql
-- +goose Up
CREATE TABLE source_assets (id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE, kind TEXT NOT NULL CHECK (kind IN ('repo','archive')), uri TEXT NOT NULL DEFAULT '', artifact_id TEXT NOT NULL DEFAULT '', ref_commit TEXT NOT NULL DEFAULT '', license TEXT NOT NULL DEFAULT '', authorization_note TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'uploaded' CHECK (status IN ('uploaded','indexed','build_ok','build_failed')), metadata_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE INDEX idx_source_assets_engagement ON source_assets(engagement_id, created_at);
CREATE TABLE source_files (id TEXT PRIMARY KEY, source_asset_id TEXT NOT NULL REFERENCES source_assets(id) ON DELETE CASCADE, path TEXT NOT NULL, language TEXT NOT NULL DEFAULT 'other', sha256 TEXT NOT NULL, size INTEGER NOT NULL DEFAULT 0, artifact_id TEXT NOT NULL DEFAULT '', indexed_at TEXT NOT NULL, UNIQUE(source_asset_id, path));
CREATE INDEX idx_source_files_asset ON source_files(source_asset_id);
CREATE VIRTUAL TABLE source_fts USING fts5(path, content, source_asset_id UNINDEXED, source_file_id UNINDEXED, tokenize = 'unicode61 remove_diacritics 2');
CREATE TABLE source_symbols (id TEXT PRIMARY KEY, source_asset_id TEXT NOT NULL REFERENCES source_assets(id) ON DELETE CASCADE, source_file_id TEXT NOT NULL REFERENCES source_files(id) ON DELETE CASCADE, name TEXT NOT NULL, kind TEXT NOT NULL, signature TEXT NOT NULL DEFAULT '', language TEXT NOT NULL DEFAULT '', line INTEGER NOT NULL DEFAULT 0, col INTEGER NOT NULL DEFAULT 0, metadata_json TEXT NOT NULL DEFAULT '{}');
CREATE INDEX idx_source_symbols_asset ON source_symbols(source_asset_id);
CREATE TABLE source_edges (id TEXT PRIMARY KEY, source_asset_id TEXT NOT NULL REFERENCES source_assets(id) ON DELETE CASCADE, from_symbol_id TEXT NOT NULL DEFAULT '', to_symbol_id TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL DEFAULT '', file_id TEXT NOT NULL DEFAULT '', line INTEGER NOT NULL DEFAULT 0, confidence TEXT NOT NULL DEFAULT 'heuristic');
CREATE INDEX idx_source_edges_asset ON source_edges(source_asset_id);
CREATE TABLE source_routes (id TEXT PRIMARY KEY, source_asset_id TEXT NOT NULL REFERENCES source_assets(id) ON DELETE CASCADE, source_file_id TEXT NOT NULL DEFAULT '', method TEXT NOT NULL DEFAULT '', path TEXT NOT NULL DEFAULT '', handler TEXT NOT NULL DEFAULT '', auth_required INTEGER NOT NULL DEFAULT 0, line INTEGER NOT NULL DEFAULT 0, metadata_json TEXT NOT NULL DEFAULT '{}');
CREATE INDEX idx_source_routes_asset ON source_routes(source_asset_id);
CREATE TABLE source_sinks (id TEXT PRIMARY KEY, source_asset_id TEXT NOT NULL REFERENCES source_assets(id) ON DELETE CASCADE, source_file_id TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL, line INTEGER NOT NULL DEFAULT 0, snippet_hash TEXT NOT NULL DEFAULT '', confidence TEXT NOT NULL DEFAULT 'heuristic', analyzer TEXT NOT NULL DEFAULT '', metadata_json TEXT NOT NULL DEFAULT '{}');
CREATE INDEX idx_source_sinks_asset ON source_sinks(source_asset_id);
CREATE TABLE source_deps (id TEXT PRIMARY KEY, source_asset_id TEXT NOT NULL REFERENCES source_assets(id) ON DELETE CASCADE, ecosystem TEXT NOT NULL DEFAULT '', name TEXT NOT NULL, version TEXT NOT NULL DEFAULT '', license TEXT NOT NULL DEFAULT '', advisory_refs_json TEXT NOT NULL DEFAULT '[]', direct INTEGER NOT NULL DEFAULT 1);
CREATE INDEX idx_source_deps_asset ON source_deps(source_asset_id);
CREATE TABLE source_findings (id TEXT PRIMARY KEY, source_asset_id TEXT NOT NULL REFERENCES source_assets(id) ON DELETE CASCADE, finding_id TEXT NOT NULL DEFAULT '', file_id TEXT NOT NULL DEFAULT '', path TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL DEFAULT 'info', title TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '', confidence TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new','triaged','duplicate','converted_finding','rejected')), provenance_json TEXT NOT NULL DEFAULT '{}', line INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE INDEX idx_source_findings_asset ON source_findings(source_asset_id);
CREATE TABLE target_bindings (id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE, source_asset_id TEXT NOT NULL DEFAULT '', asset_id TEXT NOT NULL DEFAULT '', url TEXT NOT NULL DEFAULT '', version TEXT NOT NULL DEFAULT '', ref TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);
CREATE INDEX idx_target_bindings_engagement ON target_bindings(engagement_id);
CREATE TABLE fuzz_campaigns (id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE, node_id TEXT NOT NULL DEFAULT '', target_source_id TEXT NOT NULL DEFAULT '', harness_artifact_id TEXT NOT NULL DEFAULT '', engine TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'queued', budget_json TEXT NOT NULL DEFAULT '{}', corpus_artifact_id TEXT NOT NULL DEFAULT '', coverage_json TEXT NOT NULL DEFAULT '{}', error TEXT NOT NULL DEFAULT '', started_at TEXT NOT NULL DEFAULT '', ended_at TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE INDEX idx_fuzz_campaigns_engagement ON fuzz_campaigns(engagement_id, created_at);
CREATE TABLE fuzz_crashes (id TEXT PRIMARY KEY, campaign_id TEXT NOT NULL REFERENCES fuzz_campaigns(id) ON DELETE CASCADE, engagement_id TEXT NOT NULL, stack_hash TEXT NOT NULL, crash_input_artifact_id TEXT NOT NULL DEFAULT '', minimized_input_artifact_id TEXT NOT NULL DEFAULT '', triage_json TEXT NOT NULL DEFAULT '{}', status TEXT NOT NULL DEFAULT 'new', finding_id TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL, UNIQUE(campaign_id, stack_hash));
CREATE INDEX idx_fuzz_crashes_campaign ON fuzz_crashes(campaign_id);
CREATE TABLE kb_patches (id TEXT PRIMARY KEY, cve_id TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT '', title TEXT NOT NULL DEFAULT '', repo_url TEXT NOT NULL DEFAULT '', license TEXT NOT NULL DEFAULT '', license_note TEXT NOT NULL DEFAULT '', trust TEXT NOT NULL DEFAULT 'untrusted' CHECK (trust IN ('untrusted','curated','verified')), patch_ref TEXT NOT NULL DEFAULT '', diff_sha256 TEXT NOT NULL DEFAULT '', diff_artifact_id TEXT NOT NULL DEFAULT '', provenance_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE INDEX idx_kb_patches_cve ON kb_patches(cve_id);
CREATE INDEX idx_kb_patches_diff_sha ON kb_patches(diff_sha256);
CREATE INDEX idx_kb_patches_source_trust ON kb_patches(source, trust);
CREATE VIRTUAL TABLE kb_patches_fts USING fts5(patch_id UNINDEXED, cve_id, title, source, content, tokenize = 'unicode61 remove_diacritics 2');
-- +goose StatementBegin
CREATE TRIGGER kb_patches_ai AFTER INSERT ON kb_patches BEGIN INSERT INTO kb_patches_fts(rowid, patch_id, cve_id, title, source, content) VALUES (NEW.rowid, NEW.id, NEW.cve_id, NEW.title, NEW.source, NEW.title || ' ' || NEW.source || ' ' || NEW.cve_id || ' ' || NEW.license_note || ' ' || NEW.patch_ref); END;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE TRIGGER kb_patches_au AFTER UPDATE ON kb_patches BEGIN DELETE FROM kb_patches_fts WHERE rowid = OLD.rowid; INSERT INTO kb_patches_fts(rowid, patch_id, cve_id, title, source, content) VALUES (NEW.rowid, NEW.id, NEW.cve_id, NEW.title, NEW.source, NEW.title || ' ' || NEW.source || ' ' || NEW.cve_id || ' ' || NEW.license_note || ' ' || NEW.patch_ref); END;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE TRIGGER kb_patches_ad AFTER DELETE ON kb_patches BEGIN DELETE FROM kb_patches_fts WHERE rowid = OLD.rowid; END;
-- +goose StatementEnd
CREATE TABLE oast_sessions (id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE, run_id TEXT NOT NULL DEFAULT '', node_id TEXT NOT NULL DEFAULT '', server_url TEXT NOT NULL DEFAULT '', client_id TEXT NOT NULL DEFAULT '', correlation_domain TEXT NOT NULL DEFAULT '', token_encrypted BLOB, status TEXT NOT NULL DEFAULT 'starting' CHECK (status IN ('starting','running','stopped','failed')), artifact_id TEXT NOT NULL DEFAULT '', ttl_seconds INTEGER NOT NULL DEFAULT 3600, expires_at TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE INDEX idx_oast_sessions_engagement ON oast_sessions(engagement_id, created_at);
CREATE TABLE oast_interactions (id TEXT PRIMARY KEY, session_id TEXT NOT NULL REFERENCES oast_sessions(id) ON DELETE CASCADE, correlation_id TEXT NOT NULL DEFAULT '', protocol TEXT NOT NULL DEFAULT '', remote_addr TEXT NOT NULL DEFAULT '', raw_artifact_id TEXT NOT NULL DEFAULT '', raw_sha256 TEXT NOT NULL DEFAULT '', matched_experiment_id TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, UNIQUE(session_id, correlation_id, raw_sha256));
CREATE INDEX idx_oast_interactions_session ON oast_interactions(session_id);
CREATE INDEX idx_oast_interactions_correlation ON oast_interactions(correlation_id);
-- +goose Down
DROP INDEX IF EXISTS idx_oast_interactions_correlation;
DROP INDEX IF EXISTS idx_oast_interactions_session;
DROP TABLE IF EXISTS oast_interactions;
DROP INDEX IF EXISTS idx_oast_sessions_engagement;
DROP TABLE IF EXISTS oast_sessions;
DROP TRIGGER IF EXISTS kb_patches_ad;
DROP TRIGGER IF EXISTS kb_patches_au;
DROP TRIGGER IF EXISTS kb_patches_ai;
DROP TABLE IF EXISTS kb_patches_fts;
DROP INDEX IF EXISTS idx_kb_patches_source_trust;
DROP INDEX IF EXISTS idx_kb_patches_diff_sha;
DROP INDEX IF EXISTS idx_kb_patches_cve;
DROP TABLE IF EXISTS kb_patches;
DROP INDEX IF EXISTS idx_fuzz_crashes_campaign;
DROP TABLE IF EXISTS fuzz_crashes;
DROP INDEX IF EXISTS idx_fuzz_campaigns_engagement;
DROP TABLE IF EXISTS fuzz_campaigns;
DROP INDEX IF EXISTS idx_target_bindings_engagement;
DROP TABLE IF EXISTS target_bindings;
DROP INDEX IF EXISTS idx_source_findings_asset;
DROP TABLE IF EXISTS source_findings;
DROP INDEX IF EXISTS idx_source_deps_asset;
DROP TABLE IF EXISTS source_deps;
DROP INDEX IF EXISTS idx_source_sinks_asset;
DROP TABLE IF EXISTS source_sinks;
DROP INDEX IF EXISTS idx_source_routes_asset;
DROP TABLE IF EXISTS source_routes;
DROP INDEX IF EXISTS idx_source_edges_asset;
DROP TABLE IF EXISTS source_edges;
DROP INDEX IF EXISTS idx_source_symbols_asset;
DROP TABLE IF EXISTS source_symbols;
DROP TABLE IF EXISTS source_fts;
DROP INDEX IF EXISTS idx_source_files_asset;
DROP TABLE IF EXISTS source_files;
DROP INDEX IF EXISTS idx_source_assets_engagement;
DROP TABLE IF EXISTS source_assets;
```
  - Implement store CRUD/validation/FTS sanitizer/transactional replace/migration up/down tests; UTC timestamps; invalid enum/trust/empty path rejected; cascade deletes; `source_findings` remains intact across index replacement.
- [x] **Step 4: Run failing then verify** focus + full Docker suite:
  - `docker compose run --rm gotool sh -c 'go test ./internal/domain ./internal/store -run "TestSourceIndex|TestPatchFTS|TestFuzzCrash|TestPatchAndTarget" -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && go build ./...'`
- [x] **Step 5: Commit** `git add internal/domain/source.go internal/domain/fuzz.go internal/domain/oast.go internal/domain/patch.go internal/domain/research_types_test.go internal/store/sources.go internal/store/target_bindings.go internal/store/fuzz.go internal/store/oast.go internal/store/patches.go internal/store/v2_research_test.go internal/store/migrations/000NN_v2_u5_research.sql && git commit -m "feat(v2-u5): add source index, fuzz, OAST and patch schema with FTS5"`

---

### Task 2: Source ingestion — authorized local archive + allowlisted repo clone, bounded streaming extraction, sanitize, secret scan

**Status: DONE & reviewer APPROVED (2 rounds) — merged on `main` `28b2495` (branch `task/u5-t2`: `154b45e`+fix `21396a6`; reviewer `ses_d65582a21ffe1Kmamrez6dfRxQ` found blocker: tar.gz PAX/GNU meta headers bypassed caps; fixed with bounded streaming tar parser + limitedDecompressReader enforcing incremental cumulative bytes/ratio/entry caps on all reads incl meta/EOF padding, crafted raw-tar regression tests, raw upload cleanup all failure paths, derived manifest cap, repo ancestor/collision checks, deterministic sorted extraction; research/config/sandbox tests pass, full branch Go gate 87 ok+3 no-test 0 fail; no migration/schema/context changes).**


**Files:**
- Create: `internal/research/limits.go`, `internal/research/ingest.go`, `internal/research/archive.go`, `internal/research/secretscan.go`, tests `internal/research/ingest_test.go`, `archive_test.go`, `secretscan_test.go`
- Modify: `internal/config/config.go`, `internal/config/config_test.go` for research limits/allowlist/temp dir; `internal/domain/source.go` only if typed errors/constants needed (no store schema changes; availability.go is NOT created here, Task 4 owns it).

**Interfaces:**
- Compilable limits/constants (no pseudo-Go shorthand):
```go
const (
    DefaultMaxArchiveBytes     int64 = 64 << 20
    DefaultMaxExtractedBytes   int64 = 128 << 20
    DefaultMaxFileBytes        int64 = 2 << 20
    DefaultMaxFiles                  = 5000
    DefaultMaxPathLen                = 512
    DefaultMaxLineRunes              = 400
    DefaultMaxArchiveEntries         = 10000
    DefaultMaxCompressionRatio       = 100
    MaxUploadOverheadBytes     int64 = 1 << 20
    MaxLicenseRunes                  = 256
    MaxAuthorizationNoteRunes        = 2000
)
type Limits struct {
    MaxArchiveBytes     int64
    MaxExtractedBytes   int64
    MaxFileBytes        int64
    MaxFiles            int
    MaxPathLen          int
    MaxLineRunes        int
    MaxArchiveEntries   int
    MaxCompressionRatio int
}
func DefaultLimits() Limits
type IngestArchiveRequest struct {
    EngagementID, ArchivePath, ArchiveName, License, AuthorizationNote string
}
type RepoRequest struct {
    EngagementID, URL, Ref, License, AuthorizationNote string
}
type CloneRequest struct { EngagementID, RepoURL, Ref string; MaxBytes int64 }
type CloneFile struct { Path string; Content []byte }
type CloneResult struct { RefCommit string; Files []CloneFile }
type GitCloner interface { Clone(ctx context.Context, req CloneRequest) (CloneResult, error) }
type RepoAllowlist struct { Hosts []string; PathPrefixes []string } // exact host or *.suffix + repo prefix; empty denies all repo URLs
type IngestService struct {
    Store *store.Store
    Artifacts *artifacts.Store
    Redactor *vault.Redactor
    Cloner GitCloner
    Allowlist RepoAllowlist
    Limits Limits
    UploadTmpDir string
    Now func() time.Time
}
type SecretFinding struct { Type, Path string; Line int; SnippetHash, MaskedPreview, Confidence string }
func (s *IngestService) IngestArchive(ctx context.Context, req IngestArchiveRequest) (*domain.SourceAsset, error)
func (s *IngestService) IngestRepo(ctx context.Context, req RepoRequest) (*domain.SourceAsset, error)
func ScanSecrets(content string, path string) []SecretFinding
```
- Typed sentinels/errors: `ErrEngagementNotAuthorized`, `ErrLicenseRequired`, `ErrArchiveTooLarge`, `ErrArchiveRejected` (reason code only in error/event), `ErrClonerUnavailable`, `ErrRepoNotAllowed`.
- Config env vars: `PWNIX_RESEARCH_MAX_ARCHIVE_MB` (default 64, range 1..512), `PWNIX_RESEARCH_MAX_EXTRACTED_MB` (default 128, range 1..1024), `PWNIX_RESEARCH_MAX_FILES` (default 5000, 1..20000), `PWNIX_RESEARCH_MAX_FILE_BYTES` (default 2 MiB, 64KiB..16MiB), `PWNIX_RESEARCH_MAX_PATH_LEN` (default 512), `PWNIX_RESEARCH_MAX_LINE_RUNES` (default 400), `PWNIX_RESEARCH_MAX_COMPRESSION_RATIO` (default 100), `PWNIX_RESEARCH_REPO_ALLOWLIST` (comma-separated `host/path-prefix` entries; empty denies all repo URLs), `PWNIX_RESEARCH_UPLOAD_TMP_DIR` (default `${PWNIX_DATA_DIR}/tmp/research-uploads`, mode 0700, shared on `/data` volume between rtd and rtw; stale files older than 1h cleaned by reconcile).
- **Archive storage pipeline (no raw archive artifact ever):**
  1. Require non-empty trimmed license (≤256 runes) and authorization note (≤2000 runes); load engagement, require active + `eng.Authorized(now)` (`EngagementID` must exist). `ArchivePath` must resolve inside `UploadTmpDir` after `filepath.Clean`, be a regular file (no symlink), stat size ≤ `Limits.MaxArchiveBytes`; open read-only. The HTTP multipart handler streams the upload to a random temp file `0600` inside `UploadTmpDir` with `http.MaxBytesReader` cap `MaxArchiveBytes + MaxUploadOverheadBytes`, never stores it as an artifact, and deletes it in `defer` after `IngestArchive` returns.
  2. Detect magic by content: zip (`PK\x03\x04`), tar.gz (`\x1f\x8b` + gzip+tar). Reject other formats. Extract in Go into a bounded working temp dir under `UploadTmpDir` (0700) with hard limits enforced incrementally via counting readers (never trust headers alone): total expanded bytes ≤ `MaxExtractedBytes`, per-file ≤ `MaxFileBytes`, file count ≤ `MaxFiles`, entry count ≤ `MaxArchiveEntries`, path length ≤ `MaxPathLen`, compression ratio ≤ `MaxCompressionRatio` both per-entry (zip declared `UncompressedSize64/CompressedSize64`) and cumulative (expanded bytes / archive bytes); zip encrypted flags rejected. Reject absolute paths, `..` traversal, backslash/drive-letter paths, NUL/control chars in paths, duplicate or case-insensitive colliding normalized paths, symlinks/hardlinks/devices/fifos/other non-regular entries, zip files > cap, entry compression bombs. Skip binary files (NUL byte or invalid UTF-8) into manifest `skipped_binary` list; never persist binary files. Verify actual read bytes with `io.LimitReader(cap+1)` so header lies cannot bypass caps.
  3. Sanitize each extracted text file in memory/temp: preserve existing line endings, truncate lines > `MaxLineRunes` with `…[truncated-line]`, strip dangerous control chars except `\n\t\r`, cap content at `domain.MaxSourceContentBytes` (512 KiB; larger files truncated at UTF-8 rune boundary with `\n...[truncated-content]` and manifest metadata `truncated:true`). Run `ScanSecrets` patterns: AWS access key IDs/secret keys, GitHub tokens (`ghp_`, `gho_`, `github_pat_`), private key blocks (`-----BEGIN ... PRIVATE KEY-----`), JWTs, bearer tokens, generic password/secret/API key assignments, cloud provider access keys. Store only masked findings: `SnippetHash = sha256(normalized enclosing line)`, `MaskedPreview` shows at most 6 visible chars (for example `sk-****abcd` while never exposing more than 6 secret characters); replace every matched secret value in stored content with `[REDACTED_SECRET:<type>:<line>]`; apply `vault.Redactor` pattern pass on all stored text. Raw uploaded archive bytes are never persisted to artifacts/DB and temp files are deleted in `defer` on both success and error; on error delete any artifacts already written (compensating cleanup helper) and append event `research_source_rejected` with reason code only.
  4. Persist sanitized files as artifacts (`trust:"untrusted"`, media `text/plain; charset=utf-8`, provenance `source:<asset-id>:<path>`, byte-capped) plus one manifest artifact listing `{files:[{path,sha256,size,artifact_id}], skipped_binary:[], truncated:[], counts}`. `source_assets.artifact_id` points to the manifest artifact only; set `uri:"archive:"+sanitized ArchiveName`, status `uploaded`, and create masked secret `source_findings` (`kind:"secret"`, severity `info`/`medium`, description masked, provenance type/line/snippet_hash/masked_preview; no plaintext). Event `research_source_ingested` carries asset ID/counts/bytes only. Repo clone uses the identical sanitize/secret-scan/discard pipeline on `CloneResult.Files` in a temp workspace; `.git` paths/objects and symlinks excluded; only `RefCommit` metadata kept.
- **Repo ingest:** allow only `https://` URLs (reject `http://`, `ssh://`, `git://`, userinfo `user:pass@`, query/fragment credentials, localhost/private/link-local/metadata IP hosts, and hosts/paths not matching `RepoAllowlist`); invalid → `ErrRepoNotAllowed`. `Cloner == nil` → `ErrClonerUnavailable`, no asset row created, event `research_source_failed` reason only. Production `GitCloner` executes a pinned `alpine/git`-style image inside dind on an isolated network with allowlisted egress/mirror only (never host git); clone container/volume deleted after copying bounded files back. Tests use fake cloner.
- **ScanSecrets tests scan raw DB/artifact bytes:** sentinel AWS key/JWT/password strings must not appear in artifact files, SQLite DB bytes (non-encrypted tables), events, findings, or manifest; sanitized artifact content contains `[REDACTED_SECRET:...]`; masked preview ≤6 secret chars.

- [x] **Step 1: Write failing tests**
```go
func TestIngestArchiveBoundedSanitizedAndLocalOnly(t *testing.T) {
    /* temp store+artifacts+upload tmp dir; in-memory zip with a.go containing sentinel AWS key + password and nested dir:
       write multipart-style temp file, IngestArchive -> asset status uploaded, artifact_id manifest only (no raw archive artifact);
       sanitized file artifact contains [REDACTED_SECRET:...], secret findings masked preview <=6 chars;
       scan artifact dir + DB file bytes + events for raw sentinel -> absent;
       temp upload file deleted; reject duplicate/path traversal/absolute/symlink/oversized file/too many files/compression ratio/entry cap/binary skipped;
       missing license/auth note rejected; inactive/expired engagement rejected; no network calls. */
}
func TestIngestRepoRequiresAllowlistAndClonerAvailability(t *testing.T) {
    /* URL not in allowlist -> ErrRepoNotAllowed; http/ssh/userinfo/metadata/localhost rejected; allowlisted https with nil cloner -> ErrClonerUnavailable and no asset/artifact;
       fake cloner returns files+ref -> asset repo with ref_commit, sanitized, .git/symlink excluded; cloner error sanitized/audited. */
}
func TestSecretScanMasksAndRedactsDeterministically(t *testing.T) {
    /* AWS key/GitHub token/private key/JWT/password/bearer fixtures -> findings types/line/snippet_hash; masked preview <=6 visible secret chars;
       redacted content reproducible; no raw values in findings. */
}
```
- [x] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/research ./internal/config -run 'TestIngestArchive|TestIngestRepo|TestSecretScan' -count=1` → FAIL.
- [x] **Step 3: Implement** limits/config validation, streaming zip/tar.gz extractor with all caps/traversal/symlink/ratio checks, path normalizer/sanitizer, secret scanner/masker + redactor pass, artifact/manifest persistence with compensating cleanup, repo allowlist/URL validator, cloner fake-shot tests, audit events; update Task 1 domain/store only if needed before commit; tests use temp dirs/real store/artifacts; no host shell/network.
- [x] **Step 4: Verify in Docker:** `docker compose run --rm gotool sh -c 'go test ./internal/research ./internal/config -run "TestIngestArchive|TestIngestRepo|TestSecretScan" -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && go build ./...'`
- [x] **Step 5: Commit** `git add internal/research/limits.go internal/research/ingest.go internal/research/archive.go internal/research/secretscan.go internal/research/ingest_test.go internal/research/archive_test.go internal/research/secretscan_test.go internal/config/config.go internal/config/config_test.go && git commit -m "feat(v2-u5): add bounded sanitized source ingestion and secret redaction"`

---

### Task 3: Deterministic source indexer (files/symbols/callgraph/routes/sinks/deps/FTS) + local `source_*` query tools

**Status: DONE & reviewer APPROVED — merged on `main` `bdb8d45` (branch `task/u5-t3` commit `016c62f`; reviewer `ses_d65112575ffeG7Z18ul2E28eVQ` APPROVED no blockers; deterministic indexer IDs/order/FTS/stale replace/warnings; extractors/symbols/routes/sinks/deps bounded; 7 source_* tools strict schema/role allowlist/scope/output cap/trust; 33 files, fixture multi-language; targeted research/researchtools/sandbox pass; full branch gate 88 ok+3 no-test 0 fail; no migration/context/engine changes).**


**Files:**
- Create: `internal/research/index.go`, `lang.go`, `symbols.go`, `routes.go`, `sinks.go`, `deps.go`, `query.go`, `internal/researchtools/specs.go`, `internal/researchtools/executor.go`, tests `index_test.go`, `query_test.go`, `internal/researchtools/executor_test.go`
- Test fixtures: `internal/research/testdata/src-fixture/` (multi-language tree: Go, Python, JS/TS, C, Java, PHP small files + `go.mod`, `package.json`, `requirements.txt`, `pom.xml`, `composer.json`, `Gemfile.lock`, `Cargo.toml`).

**Interfaces:**
- `type IndexService struct { Store *store.Store; Artifacts *artifacts.Store; Now func() time.Time }`; `IndexSource(ctx context.Context, assetID string) (IndexStats, error)`:
  - Loads `SourceAsset` + manifest artifact (`artifact_id` JSON); for each sanitized file artifact reads bytes bounded `domain.MaxSourceContentBytes` (reject/truncate oversize, record warning; artifact missing → per-file warning), sets `domain.SourceFile{..., ArtifactID, Content: sanitizedContent}` and writes via `ReplaceSourceIndex` in one transaction so `source_fts` receives bounded sanitized content; sets asset status `indexed`; event `research_source_indexed` with counts only. Deterministic IDs: `sha256(assetID|kind|path|line|name...)` hex truncated/canonical; same input twice yields identical IDs/order/sets; `ReplaceSourceIndex` removes stale rows. Errors per file recorded as warnings (never fail whole index unless store error).
- Language detection by extension/shebang: Go, Python, JS/TS, C/C++, Java, PHP, Ruby, Rust, C#; unknown → language `other` with no symbols.
- `Symbols`: bounded regex/lexical extractors for functions/classes/methods/globals/imports with line/col/signature (Go `func`, Python `def/class`, JS `function/const =>/class/method`, C/C++ functions, Java methods/classes, PHP functions/classes, Ruby def/class, Rust fn/struct/impl, C# methods/classes); `Edges`: import → file-level reference; same-file/known-name call (`confidence:"heuristic"`) with bounded candidate resolution (cap 2000 calls/file). `Routes`: patterns for Go `http.HandleFunc`/chi/gin, Python Flask/FastAPI decorators, Express `app.get`, Spring `@GetMapping`/`@RequestMapping`, PHP `Route::get`, Rails `get "/x"`; extract method/path/handler/line; `auth_required` heuristic true when handler/decorator/middleware name contains auth/login/token/require/permission/role and `metadata_json` always marks `heuristic:true`. `Sinks`: kinds `sql|command|path|template|deserialize|ssrf|crypto|eval`; match APIs (`Query/Exec/raw`, `os/exec/Command/system/popen`, file open with user-ish path, `render_template/eval/exec/pickle/yaml.load/deserialize`, `http.Get/fetch/requests.get`, weak crypto) with `snippet_hash=sha256(normalized line)`, `confidence:"heuristic"`, cap 5000/asset. `Deps`: parse `go.mod`, `package.json` + lock, `requirements.txt`/`pyproject.toml`, `pom.xml`, `build.gradle`, `composer.json`, `Gemfile.lock`, `Cargo.toml`; normalize ecosystem/name/version; advisory refs empty; license only when explicit manifest field else empty.
- `QueryService` + `researchtools.Executor`:
```go
package researchtools

type Request struct {
    ToolName string
    EngagementID string
    RunID string
    NodeID string
    Args json.RawMessage
}
type Result struct {
    Output string
    ArtifactIDs []string
}
type Executor interface {
    IsInternalTool(name string) bool
    Execute(ctx context.Context, req Request) (Result, error)
}
type Spec struct {
    Name, Description, Pack, Class, Risk, NetworkMode string
    ActionClass, ApprovalClass, LabProfile string
    AllowedRoles []string
    InputSchema json.RawMessage
    RequiresApproval bool
}
type Default struct {
    Store *store.Store
    Query *research.QueryService
    Patches *research.PatchService
    Variant *research.VariantService
    Redactor *vault.Redactor
    MaxOutputBytes int
    Now func() time.Time
}
```
  - Package funcs: `AllSpecs() []Spec`, `Get(name string) (Spec, bool)`, `IsTool(name string) bool`, `ValidateArgs(name string, raw json.RawMessage) (json.RawMessage, error)`, `SanitizeArgsForExecution(name string, canonical json.RawMessage, redactor *vault.Redactor) (json.RawMessage, error)`, `ToolSpecsForRole(role string) []providers.ToolSpec`.
  - Tools Task 3: `source_search`, `source_read`, `source_symbol`, `source_callgraph`, `source_routes`, `source_sbom`, `source_secret_scan`; Task 6 adds `source_diff`, `source_patch_variant`. Strict JSON schemas (`type:"object"`, `additionalProperties:false`, required fields, bounded string lengths): `source_search{asset_id,query(1..256),limit(1..20)}`, `source_read{asset_id,path}`, `source_symbol{asset_id,name}`, `source_callgraph{asset_id,symbol,depth(1..2)}`, `source_routes{asset_id}`, `source_sbom{asset_id}`, `source_secret_scan{asset_id}`.
  - `Default.Execute` verifies `req.EngagementID` matches asset's engagement (out-of-scope source asset → `ErrScopeDenied`), enforces role allowlist in engine registry/spec, returns JSON `{"trust":"untrusted","data":...}` plain strings bounded ≤64KiB (`MaxOutputBytes`); content resolves from sanitized file artifacts (path must exist in `source_files`/index, no traversal), never raw HTML (`<`/`>` escaped only by JSON encoding; UI uses text nodes), secrets already redacted; `source_search` uses sanitized FTS query snippet ≤240 chars; `source_callgraph` depth ≤2/nodes ≤100; `source_secret_scan` returns masked findings only. Role allowlist: `code_analyst`, `vuln_researcher`, `exploit_dev` allowed read/search tools; supervisor/planner/reporter/curator/poc_verifier denied; tests check denied roles and unknown tool.
- Engine registry registration happens in Task 11 (M6 shared `InternalToolSpec` in `internal/engine/internal_tools.go`); Task 3 specs are self-contained and unit-tested with fake executor wiring.

- [x] **Step 1: Write failing tests**
```go
func TestIndexerBuildsDeterministicSymbolsRoutesSinksDeps(t *testing.T) {
    /* real store/artifacts + fixture files ingested via helper (sanitized artifacts + manifest):
       IndexSource -> counts > 0 for symbols/edges/routes/sinks/deps; FTS search finds "strcpy" fixture snippet;
       expected Go route GET /users handler GetUser auth heuristic; Python route; JS route;
       C function symbol; SQL sink line; deps include module/package names; run twice -> identical IDs/order/sets;
       ReplaceSourceIndex removes stale rows; oversize artifact truncated/warned safely. */
}
func TestSourceQueryToolsBoundsAndAllowlist(t *testing.T) {
    /* source_read valid/unknown/traversal; source_search FTS operator injection sanitized; source_callgraph depth/limit;
       executor denies supervisor role/disallowed tool, requires engagement scope match, output marks trust untrusted and caps size; no secret appears. */
}
```
- [x] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/research ./internal/researchtools -run 'TestIndexer|TestSourceQuery' -count=1` → FAIL.
- [x] **Step 3: Implement** indexer/query/tools; keep pure functions exported for tests; ensure no raw untrusted HTML in outputs (plain text JSON); spec role allowlist table exists now (engine wiring Task 11 registers with M6 shared registry).
- [x] **Step 4: Verify in Docker:** `docker compose run --rm gotool sh -c 'go test ./internal/research ./internal/researchtools -run "TestIndexer|TestSourceQuery" -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && go build ./...'`
- [x] **Step 5: Commit** `git add internal/research/index.go internal/research/lang.go internal/research/symbols.go internal/research/routes.go internal/research/sinks.go internal/research/deps.go internal/research/query.go internal/research/index_test.go internal/research/query_test.go internal/research/testdata internal/researchtools && git commit -m "feat(v2-u5): add deterministic source indexer and local source query tools"`

---

### Task 4: Isolated build sandbox profile + lazy pinned tool availability + shared research caps helper

**Status: DONE & reviewer fixes complete (2 rounds) — merged on `main` `d9f683e` (branch `task/u5-t4`: `20e0933`+fixes `a0aa16a`/`b6ec8c0`; reviewer `ses_d64ed8d63ffebLjGO0M0vvS3Bt` blockers fixed: gated Go fixture go.mod, strict pinned image ref validation/digest tag, reject `..`/`@` source paths before caps, atomic status+metadata with audit-failure rollback, root-owned 0444 source staging in anonymous /src; targeted research/config/sandbox pass, full branch gate 87 ok+3 no-test; no migration/domain/store/context changes; gated live compiler skip truthful).**


**Files:**
- Create: `internal/research/build.go`, `sandbox.go`, `availability.go`, `caps.go`, tests `build_test.go`, `availability_test.go`, `caps_test.go`
- Modify: `internal/config/config.go` (`PWNIX_RESEARCH_ENABLE_BUILD` default false, `PWNIX_BUILD_IMAGE_C`, `PWNIX_BUILD_IMAGE_GO`, `PWNIX_BUILD_IMAGE_PY`, `PWNIX_RESEARCH_BUILD_TIMEOUT` default `120s`, `PWNIX_RESEARCH_SANDBOX_NETWORK` default `none`), `internal/config/config_test.go`, `internal/domain/source.go` only if metadata helpers needed.

**Interfaces:**
- Compilable sandbox types/limits:
```go
const (
    DefaultBuildTimeout = 120 * time.Second
    MaxBuildTimeout = 600 * time.Second
    DefaultBuildMemoryBytes int64 = 512 << 20
    DefaultBuildPids = 256
    MaxBuildLogBytes = 1 << 20
)
var (
    ErrToolUnavailable = errors.New("research: tool unavailable")
    ErrBuildDisabled = errors.New("research: build disabled")
)
type SandboxFile struct { Path string; Content []byte; ReadOnly bool }
type SandboxLimits struct { CPUS int; MemoryBytes int64; PidsLimit int }
type SandboxRunRequest struct {
    EngagementID, RunID, NodeID, Kind, ImageRef, NetworkMode string
    Args []string
    Env map[string]string
    SourceFiles []SandboxFile
    Timeout time.Duration
    Limits SandboxLimits
    Labels map[string]string
}
type SandboxRunResult struct { ExitCode int; Stdout, Stderr []byte; Duration time.Duration; ContainerID string }
type SandboxRunner interface {
    Run(ctx context.Context, req SandboxRunRequest) (SandboxRunResult, error)
    ProbeImage(ctx context.Context, image string) error
}
type ToolAvailability struct {
    Probe func(ctx context.Context, image string) error
    Now func() time.Time
    CacheTTL time.Duration // default 30s when <=0
    // internal mutex/cache
}
func (a *ToolAvailability) Require(ctx context.Context, image string) error
func AppendToolUnavailableEvent(ctx context.Context, st *store.Store, engagementID, runID, tool, reason string) error
```
- `SandboxRunner` production adapter wraps U1 `runtime.RuntimeProvider`/dind creating hardened ephemeral containers: labels `rt.engagement/run/node/kind=tool`, read-only rootfs, tmpfs `/tmp` mode 1777 `noexec,nosuid,nodev`, tmpfs `/work` rw `nosuid,nodev` (exec allowed only for compiled artifacts inside the sandbox), uid/gid 65532 non-root, CapDrop ALL, no-new-privileges, no host mounts, source files copied read-only into `/src` via M6 Task 5 archive helpers (uid/gid 65532, mode 0444, bounded), limits CPU 1, memory 512MiB default, pids 256, timeout clamp 1..600s, network `none` default or dedicated internal allowlist mirror network for dependency fetch (`NetworkMode:"internal-mirror"` only when configured and allowed by policy/engagement), no secrets in env/args unless `SecretBindings` via vault; always cleanup container + verify removed; captures stdout/stderr bounded ≤1MiB redacted via `vault.Redactor`. No host exec anywhere.
- `ToolAvailability.Require`: caches per-image probe results 30s; probe failure wraps `ErrToolUnavailable` naming tool/image env only (no secrets).
- Build profiles (server-configured only, never agent-supplied shell strings):
```go
type BuildProfile struct {
    Name, Language, ImageEnv string
    Argv []string // fixed argv template; source paths appended only from validated index paths
    NetworkMode string
    Timeout time.Duration
}
type BuildRequest struct { EngagementID, RunID, NodeID, SourceAssetID, Profile string; Timeout time.Duration; NetworkMode string }
type BuildResult struct { Status string; ExitCode int; LogArtifactID string; ImageRef string; Duration time.Duration }
type BuildService struct {
    Store *store.Store
    Artifacts *artifacts.Store
    Redactor *vault.Redactor
    Runner SandboxRunner
    Availability ToolAvailability
    Caps *Caps
    Profiles map[string]BuildProfile
    Enabled bool
    Now func() time.Time
}
func (s *BuildService) Build(ctx context.Context, req BuildRequest) (*BuildResult, error)
```
  - Default profiles: `go_build` (`go` `build` `./...`, image env `PWNIX_BUILD_IMAGE_GO`), `go_test` (`go` `test` `./...`), `c_compile` (`cc` `-O0` `-o` `/work/a.out` + server-validated indexed C source paths max 64), `python_compile` (`python3` `-m` `compileall` `-q` `/src`); language must match source asset index; reject arbitrary command/profile/shell metacharacters `;|&$()<>` and leading `-` in source paths.
  - `Build`: require asset status `indexed`; `Enabled` false → `ErrBuildDisabled` (status unchanged, event `research_tool_unavailable`); availability unavailable → `ErrToolUnavailable` (status unchanged, event, runner not called); caps `Caps.Consume(ctx, engagementID, runID, nodeID, "actions", 1)` before runner; success exit 0 sets `build_ok`, nonzero sets `build_failed`; logs stored artifact `untrusted` redacted capped 1MiB; event `research_source_build` IDs/status only; static analysis remains possible after `build_failed` with warning in asset metadata; cleanup failure returns error. Never fake build_ok.
- **Shared caps wrapper** (`internal/research/caps.go`):
```go
type Caps struct { Tracker *policy.CapTracker; Store *store.Store; Now func() time.Time }
var ErrCapReached = errors.New("research: cap reached")
func (c *Caps) Consume(ctx context.Context, engagementID, runID, nodeID, metric string, delta int) error
func (c *Caps) Check(ctx context.Context, engagementID, runID string, caps domain.Caps) error
func (c *Caps) Deadline(ctx context.Context, engagementID, runID string, timeBoxMinutes int) (context.Context, context.CancelFunc, error)
```
  - `Consume` validates metric in exact set `actions|hosts|accounts|sessions|vms|cloud_resources|time_box_minutes|max_tokens` and delta > 0; calls `Tracker.IncrementAndCheck(ctx, engagementID, runID, metric, delta)`; on `errors.As(err, *policy.CapExceededError)` (or `errors.Is(err, policy.ErrCapExceeded)`) append `cap_reached` event with `{engagement_id, run_id, node_id, metric, limit, value}` and return `fmt.Errorf("%w: %s", ErrCapReached, capErr.Metric)` (preserve `errors.Is` for `policy.ErrCapExceeded` via `%w` wrapping or return typed error containing both); other tracker/store errors fail closed (return error, append `cap_counter_error` event, no side effect). `Check` calls `Tracker.Check(ctx, engagementID, runID)` (fail closed). `Deadline`: if `timeBoxMinutes <= 0` return no-op cancel; read `Store.GetCapCounter(ctx, engagementID, runID, "time_box_minutes")` helper (U1 store) and compute remaining; if elapsed/remaining <=0 append `cap_reached` and return `ErrCapReached`; else `context.WithTimeout(ctx, remaining)`; callers map context deadline to `ErrCapReached` + event. Tests cover all 8 metrics, zero-unlimited for time_box/max_tokens, read/update store error fail-closed, event payload no secrets.
  - Caps service call points (implemented in later tasks): build/fuzz/static/variant/hypothesis/experiment actions; differential hosts/accounts; replica sessions/vms; OAST sessions; verify actions + live hosts; tokens/time box in hypothesis/experiment loop; cloud_resources checked in preflights.

- [x] **Step 1: Write failing tests**
```go
func TestBuildSandboxHardeningAndAvailability(t *testing.T) {
    /* fake runner recording req: Build go fixture -> hardened spec (read-only rootfs, uid 65532, caps dropped, no-new-priv, no host mounts, /tmp noexec, /work ns, labels, timeout clamped, source files read-only bounded);
       exit 0 -> build_ok + redacted log artifact; exit 1 -> build_failed + log; image unavailable -> ErrToolUnavailable, status unchanged, event recorded, runner/actions cap not consumed;
       disabled -> ErrBuildDisabled; arbitrary profile/command injection rejected; cleanup failure -> error. */
}
func TestToolAvailabilityCacheTTL(t *testing.T) { /* probe called once within TTL; after TTL re-probed; error names env not secret. */ }
func TestResearchCapsAllMetricsEventsAndFailClosed(t *testing.T) {
    /* U1 CapTracker + policy caps: consume each metric actions/hosts/accounts/sessions/vms/cloud_resources/time_box_minutes/max_tokens until limit -> ErrCapReached + cap_reached event payload IDs/limits only;
       0 unlimited for time_box_minutes/max_tokens; store/tracker error fails closed with no side effect; deadline expiry returns ErrCapReached. */
}
```
- [x] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/research ./internal/config -run 'TestBuildSandbox|TestToolAvailability|TestResearchCaps' -count=1` → FAIL.
- [x] **Step 3: Implement** sandbox adapter/availability/caps/config/profile validation; document image envs and pinned/lazy policy; keep no host exec; tests fake runner; gated real compiler test (`PWNIX_LAB_RESEARCH=1`) compiles tiny Go fixture in dind with pinned image else `t.Skip` explicit reason.
- [x] **Step 4: Verify in Docker:** `docker compose run --rm gotool sh -c 'go test ./internal/research ./internal/config -run "TestBuildSandbox|TestToolAvailability|TestResearchCaps" -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && go build ./...'`
- [x] **Step 5: Commit** `git add internal/research/build.go internal/research/sandbox.go internal/research/availability.go internal/research/caps.go internal/research/build_test.go internal/research/availability_test.go internal/research/caps_test.go internal/config/config.go internal/config/config_test.go && git commit -m "feat(v2-u5): add isolated build sandbox, tool availability and research caps"`

---

### Task 5: Static analysis / taint pipeline — SARIF adapters, builtin queries, ranking, evidence hypotheses

**Status: DONE & reviewer APPROVED — merged on `main` `f66c992` (branch `task/u5-t5` commit `d7d74ea`, rebased; reviewer `ses_d64406165ffeLRw1XGhebz1cyq` APPROVED no blockers). ParseSARIF bounded/redacted/strict; Semgrep/CodeQL adapters explicit unavailable + events; 6 builtin CWE intra-procedural taint packs + custom QuerySpec; StaticService per-analyzer status/ranking/hypotheses/evidence/caps/dedupe/no LLM/auto-verify; targeted research pass, full branch gate pass; non-blocking residuals (CodeQL 2-step shared container fails closed truthfully, SARIF decode amplification, adapter event edge, hypotheses only on new findings, cross-engagement test fixture) documented.**


**Files:**
- Create: `internal/research/static.go`, `sarif.go`, `builtin_queries.go`, `taint.go`, tests `static_test.go`, `sarif_test.go`, `builtin_queries_test.go`

**Interfaces:**
- `type Analyzer interface { Name() string; Available(ctx context.Context) error; Analyze(ctx context.Context, req AnalyzeRequest) (SARIFReport, error) }`; `AnalyzeRequest{EngagementID, RunID, SourceAssetID, Ruleset string; Timeout time.Duration}`; `SARIFReport{Version string; Runs []SARIFRun}` normalized subset: rule id/name/short desc/severity, results ruleID/message/level/locations `{artifactLocation.uri, region.startLine/startColumn}`, properties/confidence, partial fingerprints. `ParseSARIF(data []byte, maxBytes int64) (SARIFReport, error)`: cap ≤16MiB, strict bounded struct decoding (malformed JSON/oversized/negative line/col rejected; unknown standard SARIF fields ignored), paths must exist within indexed source files (out-of-tree rejected), line/col within file bounds, messages sanitized/redacted/truncated ≤4KiB, fingerprints dedupe sorted; no raw HTML.
- Adapters: `SemgrepAdapter{Image, Runner, Availability}`, `CodeQLAdapter{...}` — pinned lazy images env `PWNIX_SEMGREP_IMAGE`, `PWNIX_CODEQL_IMAGE`; commands server-defined (`semgrep scan --sarif --config <bundled rule file> /src`; CodeQL database create/analyze with pinned CLI/db profile; never agent-supplied args); `Available` probes via `ToolAvailability.Require` returning `ErrToolUnavailable` if missing/disabled (append `research_tool_unavailable` event); `Analyze` runs only in sandbox `SandboxRunner` network off, returns parsed SARIF or error; unavailable is explicit status `unavailable` never fake empty success. Unit tests use fake runner returning fixture SARIF.
- Builtin analyzer (`BuiltinAnalyzer`, `Name()=="builtin"`, `Available` nil if enabled): deterministic query packs in `internal/research/builtin_queries.go`: `sql-injection` (CWE-89), `command-injection` (CWE-78), `path-traversal` (CWE-22), `ssrf-unvalidated` (CWE-918), `unsafe-deserialize` (CWE-502), `template-injection` (CWE-1336) using indexed sinks + intra-procedural taint: sources (`req.`, `r.URL`, `request.args`, `req.query`, `params[`, `$_GET`, env, file) → propagation via assignments/concatenation/format within same function bounded statement scan → sinks from `source_sinks`; no interprocedural claims (`confidence:"heuristic"`); emit SARIF 2.1.0 + `SourceSink`/`SourceFinding` records. `TaintQuery` custom query config `QuerySpec{ID, CWE, Sources, Sinks, Severity, Rules}` pinned in code/config; tests pass small custom spec.
- `StaticService{Store, Artifacts, Redactor, Source *QueryService, Builtin *BuiltinAnalyzer, Analyzers map[string]Analyzer, Availability *ToolAvailability, Caps *Caps, Now func() time.Time}`; `RunStaticScan(ctx context.Context, req StaticRequest{EngagementID, RunID, NodeID, SourceAssetID, Analyzer string, CreateHypotheses bool}) (*StaticResult, error)`:
  - `Analyzer` allowed `builtin|semgrep|codeql|all`; invalid rejected; `Caps.Consume(...,"actions",1)` before work; requested analyzers each produce status `ok|unavailable|error`; `all` runs builtin + semgrep + codeql with per-analyzer status, never pretends ok when unavailable; normalizes SARIF, validates/dedupes against existing `source_findings` (fingerprint = `sha256(asset|analyzer|rule|file|line|snippet_hash)`), stores `source_findings` + evidence artifacts; deterministic ranking score = reachable via route/callgraph + auth_required weight + sink severity + patch-touched file history → sorted; high-signal candidates may create `case_items` kind `hypothesis` (`content_json` includes `file:line`, `rule`, `snippet_hash`, `evidence_artifact_id`, `confidence`, advisory reasoning) + event `research_source_static_completed`; LLM `code_analyst` prompt not invoked here; no auto-verified findings.
  - SARIF evidence stored artifact `untrusted` redacted/capped + evidence rows `trust:"derived"` linked to hypothesis; tests assert no secret/raw HTML and grounding IDs.
- [x] **Step 1: Write failing tests**
```go
func TestBuiltinQueriesFindTaintGroundedEvidence(t *testing.T) {
    /* fixture Go/Python handlers with request input -> raw SQL query (CWE-89) and exec (CWE-78), safe parameterized handler no hit;
       RunStaticScan builtin -> source_findings expected rules/lines, ranking reachable route first, hypotheses created with file:line evidence,
       SARIF artifact valid 2.1.0, no verified finding auto-created, second run dedupes, caps action consumed. */
}
func TestAnalyzerAdaptersExplicitAvailabilityAndSARIFSanitization(t *testing.T) {
    /* fake runner returns SARIF with out-of-tree path/line, malicious HTML message, secret string -> parser rejects path or sanitizes/truncates message/redacts;
       semgrep unavailable -> result status "unavailable" + event, no fake findings; "all" mixes builtin ok + semgrep unavailable;
       analyzer args are server-defined only (agent cannot inject shell). */
}
```
- [x] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/research -run 'TestBuiltinQueries|TestAnalyzerAdapters' -count=1` → FAIL.
- [x] **Step 3: Implement** SARIF parser/normalizer, adapters, builtin queries + taint, static service/ranking/hypotheses/caps; fixtures from Task 3 tree plus `testdata/static-fixture/`; events sanitized.
- [x] **Step 4: Verify in Docker:** `docker compose run --rm gotool sh -c 'go test ./internal/research -run "TestBuiltinQueries|TestAnalyzerAdapters" -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && go build ./...'`
- [x] **Step 5: Commit** `git add internal/research/static.go internal/research/sarif.go internal/research/builtin_queries.go internal/research/taint.go internal/research/static_test.go internal/research/sarif_test.go internal/research/builtin_queries_test.go internal/research/testdata && git commit -m "feat(v2-u5): add SARIF static analyzers and builtin taint queries"`

---

### Task 6: Patch import + variant analysis + KB patch FTS/provenance/curator offline ingest & refresh

**Status: DONE & reviewer APPROVED — merged on `main` `7d5a6db` (branch `task/u5-t6` commit `bafb218`, rebased; reviewer `ses_d64385bf7ffeQ4FxK2Ul9J8b24` APPROVED no blockers). PatchService validation/redaction/dedupe/FTS/signature; VariantService deterministic high/medium/low matching + fix suppression + capped sorted hits + candidate hypotheses/evidence/case_links/caps; source_diff/source_patch_variant tools strict schemas/roles/scope; offline patch pack strict manifest/path/symlink/cap + curator PWNIX_RESEARCH_PATCH_PACK_DIRS refresh idempotent counts-only events/FTS cross-check; targeted research/curator/researchtools/config pass; full branch gate pass; no migration/context changes; non-blocking residuals noted.**


**Files:**
- Create: `internal/research/patch.go`, `variant.go`, `patchpack.go`, `internal/curator/patches.go`, tests `internal/research/patch_test.go`, `variant_test.go`, `internal/curator/patches_test.go`
- Modify: `internal/researchtools/specs.go`, `executor.go` (add `source_diff`, `source_patch_variant`), `internal/research/query.go` (diff service if needed), `internal/store/patches.go` additive (`RebuildPatchFTS`/`UpsertPatch`), `internal/research/testdata/patch-pack/` fixture (manifest + diff files)

**Interfaces:**
- `PatchService{Store, Artifacts, Redactor, Now func() time.Time}`:
  - `PatchImport{CVEID, Source, Title, RepoURL, License, LicenseNote, PatchRef, Trust, ProvenanceJSON string; Diff []byte; DiffArtifactID string}`; `ImportPatch(ctx context.Context, imp PatchImport) (*domain.PatchRecord, error)`: require non-empty `License` + `ProvenanceJSON` (valid JSON object or non-empty string, ≤4KiB); `Trust` defaults `curated` and must be valid enum (`untrusted|curated|verified`); URL if non-empty must be `http`/`https` with normal host (no credentials/metadata IP); diff size ≤512KiB and line count ≤20000; unified diff validation: paths relative safe (no absolute/traversal/NUL/control), reject binary patches/NUL bytes, require at least one hunk (`@@`); sanitize/redact diff with `vault.Redactor` + secret pattern redaction (no raw secrets in artifact), store artifact `untrusted` `text/plain` with SHA256; `DiffSHA256 = sha256(redacted diff bytes)`; `ImportPatchIfNew` dedupe returns existing on duplicate hash; store patch record; no external fetch; `FindPatchByCVE`, `SearchPatchesFTS`.
  - `ExtractPatchSignature(diff []byte) (PatchSignature, error)`; `PatchSignature{CVEID, Files, RemovedLines, AddedLines, TouchedFunctions, PatternTokens []string}`: parse hunks `@@`/changed lines; normalize whitespace; touched function heuristic from nearest preceding context line; tokens = normalized removed lines vs added lines.
- `VariantService{Store, Source *QueryService, Patches *PatchService, Caps *Caps, Now func() time.Time}`:
  - `FindVariants(ctx context.Context, req VariantRequest{EngagementID, RunID, NodeID, PatchID, CVEID string; SourceAssetIDs []string; MaxHits int; CreateHypotheses bool}) (*VariantResult, error)`: require exactly one of `PatchID`/`CVEID` (validate), default indexed sources of engagement, cap `MaxHits` default 100 max 500; `Caps.Consume(actions,1)`; deterministic search of indexed source files/symbols for (1) vulnerable-pattern matches (normalized removed-line token sequence/significant identifier subset) where fix pattern absent, (2) same function/file pattern names across assets/versions; confidence `high` if removed normalized match ≥70% and fix absent, `medium` partial function match, `low` symbol-only; reason grounded to file:line/patch id; cap/sort confidence/source/path/line; no network; each hit stores `source_findings` kind `variant` deduped, optional hypothesis `case_items` + evidence artifact `variant-report` JSON trust `derived` + `case_links` `evidence_for`; event `research_patch_variant_completed`; only hypotheses/candidates (no auto-verify).
  - `DiffSources(ctx, DiffRequest{FromSourceID, ToSourceID, Path string})` deterministic unified diff bounded files/lines, redacted/untrusted plain text.
- Tools: `source_patch_variant` (local-only, action class `source_query` low auto-allow, roles code_analyst/vuln_researcher/exploit_dev; schema `{patch_id string, cve_id string, source_asset_ids []string(max 20)}` with custom validation requiring exactly one of patch_id/cve_id and engagement scoped source assets; runs `VariantService.FindVariants`); `source_diff` schema `{from_source_id, to_source_id, path}` returns bounded diff text marked `trust:"untrusted"`; strict schema rejects extra fields.
- **Offline patch pack + curator extension:**
  - `internal/research/patchpack.go`: `type PatchPackEntry{Path, CVEID, Source, Title, RepoURL, License, LicenseNote, PatchRef, ProvenanceJSON string}; type PatchPackManifest{Name, Version, License, Provenance string; Patches []PatchPackEntry}`; `PatchPackService{Patches *PatchService, MaxPackBytes int64, MaxPatchBytes int64, Now func() time.Time}`; `IngestPack(ctx context.Context, packDir string) (PatchPackResult, error)` reads `patch-pack.json` strict bounded JSON ≤1MiB, verifies every file path resolves inside `packDir` (no symlink/traversal), total pack ≤`MaxPackBytes` (16MiB), per-diff ≤512KiB, each entry has license/provenance (pack defaults merged only when non-empty), imports via `PatchService.ImportPatch` (dedupe counted `imported`/`existing`, failures reported per-entry; fails closed on manifest/path/cap violation); never fetches network; events `research_patch_imported` counts/IDs only.
  - `internal/curator/patches.go` extends M4 curator: `type PatchPackImporter interface { IngestPack(ctx context.Context, packDir string) (research.PatchPackResult, error) }`; `type PatchCurator struct{ Store *store.Store; Importer PatchPackImporter; PackDirs []string; Now func() time.Time }` (PackDirs from config `PWNIX_RESEARCH_PATCH_PACK_DIRS` colon-separated read-only offline dirs; empty disables); `Refresh(ctx context.Context) (PatchRefreshResult, error)`: validates each configured dir exists/readable regular dir (no traversal), calls `Importer.IngestPack` per dir, records events `research_patch_sync` `{dir, imported, existing, failed, cves}` IDs/counts only (never content/secrets), updates `kb_patches` store FTS via triggers/Rebuild if needed, cross-checks `FindPatchByCVE` for KB CVEs; idempotent; errors per-dir recorded without masking others, all errors returned aggregated with sanitized reasons; job/API wiring in Task 12 (`research_patch_refresh` job in `internal/engine/curator_job.go`, `POST /api/v1/research/patches/refresh`), offline pack ingest only from operator-configured dirs (never network fetch); tests manifest valid/dedupe/missing license/provenance/traversal/symlink/oversize/invalid diff/invalid trust, refresh idempotent, no network, secrets redacted, counts/events only.
  - U2 KB sync: `kb_ttps`/`kb_detection_rules`/`kb_playbooks` remain U2-owned; U5 `kb_patches` shares `provenance_json`/`license`/`license_note`/`trust`/FTS5 conventions; add cross-KB test in Task 13 running full migration chain and KB queries.

- [x] **Step 1: Write failing tests**
```go
func TestPatchImportValidationDedupeAndFTS(t *testing.T) {
    /* valid unified diff -> patch record + sanitized artifact, sha256, license/provenance/trust retained; duplicate import returns existing;
       oversized/malicious path/binary diff rejected; secret in diff redacted; URL non-http/credentials rejected; invalid trust rejected;
       SearchPatchesFTS finds title/cve with sanitized query. */
}
func TestPatchVariantHitsVulnerableMissesPatched(t *testing.T) {
    /* fixture assets vulnerable + patched + unrelated: FindVariants -> vulnerable file hit high confidence file:line, patched none,
       other asset variant medium hit; hypotheses/evidence created grounded and candidate-only; rerun dedupe; cap event on actions cap;
       source_patch_variant schema/role/scope denial works. */
}
func TestCuratorOfflinePatchPackRefresh(t *testing.T) {
    /* fixture pack imports new/dedupes; missing license/provenance, traversal path, symlink, oversize, invalid diff rejected;
       refresh idempotent records events counts only and no secrets; no network calls. */
}
```
- [x] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/research ./internal/curator ./internal/researchtools -run 'TestPatchImport|TestPatchVariant|TestCuratorOfflinePatch' -count=1` → FAIL.
- [x] **Step 3: Implement** patch parsing/signature/variant/diff + tools + offline pack service + curator extension; fixtures in `internal/research/testdata/variant-fixture/` (old/patched tiny Go/C files) and `internal/research/testdata/patch-pack/`; tests deterministic; no raw secret in artifacts/events.
- [x] **Step 4: Verify in Docker:** `docker compose run --rm gotool sh -c 'go test ./internal/research ./internal/curator ./internal/researchtools -run "TestPatchImport|TestPatchVariant|TestCuratorOfflinePatch" -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && go build ./...'`
- [x] **Step 5: Commit** `git add internal/research/patch.go internal/research/variant.go internal/research/patchpack.go internal/research/patch_test.go internal/research/variant_test.go internal/research/query.go internal/researchtools internal/research/testdata/patch-pack internal/research/testdata/variant-fixture internal/curator/patches.go internal/curator/patches_test.go internal/store/patches.go && git commit -m "feat(v2-u5): add patch import, variant analysis and curator patch pack refresh"`

---

### Task 7: Shared research approval workflow + fuzz harness generation/validation + sandboxed fuzz campaign (no LLM)

**Status: DONE & reviewer APPROVED (2 rounds) — merged on `main` `d089161` (branch `task/u5-t7`: `6d50ab8`+fix `3b688a0`, rebased; reviewer `ses_d63ee6bcbffeHNvMKPJgjFDDEt` blockers fixed: Java FuzzHarness.java class/static-instance entry resolution; ValidateHarness complete metadata/infer pairing; harness.json not code-scanned; notes StopCampaign atomic, StartCampaign compensation, CorpusArtifactID fail closed, approval JSON canonicalized). ResearchApprovals shared workflow, deterministic harness generator/validator, sandboxed fuzz campaigns no LLM/gateway, config fuzz envs, sandbox output collection; targeted research/config/sandbox pass; full branch gate pass; gated javac/live fuzz skips truthful; no migration/context changes.**


**Files:**
- Create: `internal/research/approvals.go`, `fuzz_harness.go`, `fuzz_campaign.go`, tests `approvals_test.go`, `fuzz_harness_test.go`, `fuzz_campaign_test.go`
- Modify: `internal/config/config.go` (`PWNIX_RESEARCH_ENABLE_FUZZ` default false, `PWNIX_RESEARCH_FUZZ_BUDGET_SECONDS` default 600 max 3600, `PWNIX_RESEARCH_MAX_CRASHES` default 100 max 100, `PWNIX_RESEARCH_MAX_FUZZ_INPUT_BYTES` default `1<<20`, `PWNIX_FUZZ_IMAGE_GO/C/PY/JS/JAVA`), `internal/research/sandbox.go` (reuse runner), `internal/domain/fuzz.go` only if additive status constants needed (keep existing statuses).

**Interfaces:**
- **Shared research approval wrapper** (`internal/research/approvals.go`) using U1 `approval.Service` + `policy.CanonicalApprovalHash` only:
```go
type ResearchActionRequest struct {
    EngagementID, RunID, NodeID, ActionClass, Risk, Description string
    Payload any // canonical JSON binding, never secrets
    BlastRadiusJSON, CleanupPlanJSON string
    ExpiresAt time.Time // default now+15m
}
type StepUpRequiredError struct { ApprovalID, ApprovalHash string; RequiredClasses []string }
func (e *StepUpRequiredError) Error() string
var ErrScopeOrPolicyDenied = errors.New("research: policy denied")
type ResearchApprovals struct {
    Store *store.Store
    Service *approval.Service // U1 shared service
    Now func() time.Time
}
func (r *ResearchApprovals) Evaluate(ctx context.Context, engagementID, actionClass, risk, targetHost string) (policy.DecisionV2, error)
func (r *ResearchApprovals) Request(ctx context.Context, req ResearchActionRequest) (*domain.Approval, error)
func (r *ResearchApprovals) RequireOrConsume(ctx context.Context, req ResearchActionRequest, approvalID, approvalHash, actorKind, ref string) (*domain.Approval, error)
```
  - `Evaluate` loads engagement (`Store.GetEngagement`) and policy (`Store.GetEngagementPolicy`), calls `policy.EvaluateResearchAction` (Task 11 helper; falls back to `policy.EvaluateV2` with action class/risk); returns deny/step_up/auto_allow.
  - `Request` computes canonical hash `policy.CanonicalApprovalHash(string(domain.ApprovalKindResearchAction), binding)` where binding struct contains `Kind`, `EngagementID`, `RunID`, `NodeID`, `ActionClass`, `Risk`, `PayloadJSON` (canonical JSON), `BlastRadiusJSON`, `CleanupPlanJSON`; calls `approval.Service.Request(ctx, approval.RequestInput{...})` with `ApprovalKind: domain.ApprovalKindResearchAction`, `InvocationHash: hash`, expiry default 15m; stores `ProposedActionJSON` sanitized (never secrets); returns pending approval.
  - `RequireOrConsume` computes expected canonical hash from the exact request payload; if both `approvalID` and `approvalHash` empty → calls `Request`, returns nil + `&StepUpRequiredError{ApprovalID, ApprovalHash, RequiredClasses: []string{req.ActionClass}}`; if only one empty or computed hash != provided hash → `store.ErrApprovalInvalid`/`store.ErrApprovalHashMismatch`; else calls `Service.Consume(ctx, approvalID, approvalHash, actorKind, ref)` (atomic single-use; rejects consumed/expired/invalid/denied/pending); returns consumed approval. API handlers map `*StepUpRequiredError` to 409 shared step-up envelope; retries consume before side effect; replay/double-consume/expired/tamper rejected.
  - Reused by fuzz campaigns (`fuzz_run`), OAST sessions (`oast_listener`), experiments/differential (`experiment_run`), live verification (`live_verification`), source build/static step-up (`source_build`/`static_scan`). Internal tool `poc_runner` approvals use U1 `tool_invocation` flow (U4), not duplicated here.
- **Fuzz harness**:
```go
type Budget struct {
    FuzzTimeSeconds int
    CPUS int
    MemoryBytes int64
    MaxCrashes int
    MaxInputBytes int64
}
const (
    DefaultFuzzBudgetSeconds = 600
    MaxFuzzBudgetSeconds = 3600
    DefaultFuzzCPUs = 1
    DefaultFuzzMemoryBytes int64 = 512 << 20
    DefaultFuzzMaxCrashes = 100
    MaxFuzzMaxCrashes = 100
    DefaultMaxInputBytes int64 = 1 << 20
)
func DefaultBudget() Budget
type HarnessRequest struct { EngagementID, SourceAssetID, Entrypoint, Engine string }
type HarnessDraft struct { SourceAssetID, Entrypoint, Engine string; Files []HarnessFile; MetadataJSON string; ArtifactID string; SHA256 string }
type HarnessFile struct { Path string; Content []byte; ReadOnly bool }
type HarnessGenerator struct { Store *store.Store; Artifacts *artifacts.Store; Source *QueryService; Redactor *vault.Redactor; Now func() time.Time }
func (g *HarnessGenerator) Generate(ctx context.Context, req HarnessRequest) (*HarnessDraft, error)
func ValidateHarness(draft *HarnessDraft) error
```
  - Engines pinned per language: Go `go_fuzz` (`func FuzzX(f *testing.F)`), C `libfuzzer` (`LLVMFuzzerTestOneInput`), Python `atheris` (`atheris.Setup`), JS/TS `jazzer`, Java `jazzer`; AFL++ uses libFuzzer-compatible harness with compiler flag; validate entrypoint symbol exists in index and language/engine pairing allowed; deterministic files (`fuzz_harness.<ext>`, optional argv-only `build.sh` JSON argv, `harness.json`); never includes network calls/secrets; bounded ≤256KiB. `ValidateHarness`: safe relative paths/charset/size caps, reject shell metacharacters/fixed forbidden tokens (`net/http`, `socket`, `curl`, `wget`, `exec.Command("sh"`, `os.system`, `subprocess`, `http://`, `https://`), reject suspicious imports; store harness artifact trust `untrusted`; run requires approved `research_action` bound to harness artifact ID + SHA256 + engine + target source + clamped budget; strict JSON schema for request.
- **Fuzz campaign**:
```go
type CrashInput struct { CampaignID, EngagementID string; Input []byte; RawStack, FaultType string; RunnerOutput []byte }
type CrashIngestor interface {
    IngestCrash(ctx context.Context, in CrashInput) (*domain.FuzzCrash, bool, error)
}
type CampaignRequest struct {
    EngagementID, RunID, NodeID, TargetSourceID, HarnessArtifactID, Engine string
    Budget Budget
    ApprovalID, ApprovalHash string
    CorpusArtifactID string
}
type FuzzService struct {
    Store *store.Store
    Artifacts *artifacts.Store
    Redactor *vault.Redactor
    Runner SandboxRunner
    Availability *ToolAvailability
    Harness *HarnessGenerator
    CrashIngest CrashIngestor
    Approvals *ResearchApprovals
    Caps *Caps
    Enabled bool
    Now func() time.Time
}
func (s *FuzzService) StartCampaign(ctx context.Context, req CampaignRequest) (*domain.FuzzCampaign, error)
func (s *FuzzService) ExecuteCampaign(ctx context.Context, campaignID string) error
func (s *FuzzService) StopCampaign(ctx context.Context, campaignID string) error
```
  - `StartCampaign`: validate engine enum supported + language pairing, availability probe (missing/disabled → explicit `ErrToolUnavailable`; if enabled but image missing during execution mark campaign `unavailable` + event `research_tool_unavailable`, no fake crashes); validate/load harness artifact + sha256; evaluate policy `fuzz_run` (`Evaluate`); if `step_up` call `RequireOrConsume(ctx, binding, approvalID, approvalHash, "operator", "fuzz_campaign:"+plannedID)` (binding includes engagement/run/target source/harness artifact id+sha/engine/clamped budget); if policy `deny` return `ErrScopeOrPolicyDenied`; `Caps.Consume(actions,1)` before creating row; clamp budget to server defaults/caps (`FuzzTimeSeconds` 1..min(cfg,3600) default 600, `CPUS` 1..4 default 1, `MemoryBytes` 64MiB..2GiB default 512MiB, `MaxCrashes` 1..100 default 100, `MaxInputBytes` ≤1MiB); create campaign row `queued`, event `fuzz_started` IDs/budget only.
  - `ExecuteCampaign`: callable by engine job and tests; loads campaign; uses `CrashIngest` interface (Task 8 `CrashService` implements it; nil → explicit error before running; no duplicate crash hashing in Task 7); runs harness build+target in hardened sandbox network off (or lab replica internal segment) with 1 CPU, wall-clock via context timeout + container timeout, polls `Store.GetFuzzCampaign` status for `stopped`/cancellation each heartbeat; enforces `maxCrashes` stop; persists corpus/coverage artifacts (inputs ≤ caps, redacted) refreshed only after run; collects crash files from `/out`/`/crashes` bounded (each ≤`MaxInputBytes`) and calls `CrashIngest.IngestCrash` (raw artifacts untrusted); **no LLM/gateway calls inside campaign execution** (assert via nil/instrumented gateway, no usage rows during run); updates campaign `completed|budget_exceeded|failed|stopped|unavailable`, counts, events `fuzz_completed`; crash input never executed outside sandbox; cleanup verified; `StopCampaign` sets status `stopped` + event `fuzz_stopped` (idempotent; worker observes and cancels); crash rows/triage enrichment in Task 8.
- [x] **Step 1: Write failing tests**
```go
func TestResearchApprovalWorkflowRequestApproveConsumeRejections(t *testing.T) {
    /* real store + U1 approval.Service + ResearchApprovals: policy step_up -> RequireOrConsume returns StepUpRequiredError with pending approval id/hash and no side effect;
       operator approves via Decide; retry consumes atomically and returns approval; replay -> ErrApprovalConsumed; wrong hash -> mismatch; expired -> ErrApprovalExpired; pending/denied -> ErrApprovalInvalid;
       double-consume goroutines -> exactly one success; denied policy -> ErrScopeOrPolicyDenied with no approval row. */
}
func TestHarnessGenerateValidateAndApprovalBinding(t *testing.T) {
    /* Go fixture endpoint -> go_fuzz harness draft with Fuzz symbol; C -> libFuzzer; Python -> atheris;
       suspicious network/shell content rejected; unsafe path rejected; missing/mismatched/replayed approval -> StartCampaign denied, runner not called/campaign not created;
       unavailable engine/image -> explicit error/status unavailable + event, no runner call, no fake crashes; malformed budget clamped. */
}
func TestFuzzCampaignBudgetNoLLMAndArtifacts(t *testing.T) {
    /* fake runner emits 3 crashes + coverage + corpus, sleeps/budget exceeded case:
       budget clamped; maxCrashes respected; runtime/network hardening asserted; corpus/coverage artifacts stored redacted;
       campaign completed/budget_exceeded, crash ingestor called with inputs untrusted; instrumented gateway call count == 0; stop cancels + cleanup called; cap event blocks start. */
}
```
- [x] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/research ./internal/config -run 'TestResearchApproval|TestHarness|TestFuzzCampaign' -count=1` → FAIL.
- [x] **Step 3: Implement** shared approval wrapper, harness generator/templates/validation, campaign service + runner invocation + budget/stop/artifacts/events/caps, config envs; keep `ExecuteCampaign` callable by engine job and tests now; engine job wiring in Task 12; Task 8 supplies `CrashIngestor`.
- [x] **Step 4: Verify in Docker:** `docker compose run --rm gotool sh -c 'go test ./internal/research ./internal/config -run "TestResearchApproval|TestHarness|TestFuzzCampaign" -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && go build ./...'`
- [x] **Step 5: Commit** `git add internal/research/approvals.go internal/research/approvals_test.go internal/research/fuzz_harness.go internal/research/fuzz_campaign.go internal/research/fuzz_harness_test.go internal/research/fuzz_campaign_test.go internal/config/config.go internal/config/config_test.go && git commit -m "feat(v2-u5): add research approvals and sandboxed fuzz campaign runner"`

---

### Task 8: Crash dedupe/triage/minimization + crash→finding/evidence conversion

**Status: DONE & reviewer APPROVED (2 rounds) — merged on `main` `0640663` (branch `task/u5-t8`: `038f069`+fix `ecfdf13`, rebased; reviewer `ses_d63715dbaffetIX9l3vWdA5s4l` blocker fixed: FaultType canonical-only secret discarded + legacy re-normalize; MetadataJSON cap before parse, NaN/Inf confidence reject, AffectedAssetIDs engagement validation, event failure compensation, single unavailable event, real deadline vs configured cap). CrashService CrashIngestor StackHash normalization/dedupe, redacted crash artifact, rule triage+agent_advisory, bounded ddmin ≤500/60s/1MiB + cap/deadline, candidate research_repro finding+crash evidence conversion; targeted research+full branch gate pass; external creduce/cvise unwired labeled builtin; no migration/context changes.**


**Files:**
- Create: `internal/research/crash.go`, `minimize.go`, tests `crash_test.go`, `minimize_test.go`
- Modify: `internal/research/fuzz_campaign.go` only if interface wiring needs compile fix (no behavior change); `internal/domain/fuzz.go` only if additive helper constants.

**Interfaces:**
- `CrashService{Store, Artifacts, Redactor, Runner SandboxRunner, Availability *ToolAvailability, Caps *Caps, Now func() time.Time}` implements `CrashIngestor`:
  - `StackHash(rawStack string) string`: normalize (strip addresses/registers/paths/timestamps, keep top 8 frames function/file/line or sanitizer error signature + fault type) → SHA-256; empty stack fallback deterministic `sha256(normalizedFaultType + "\n" + firstNonEmptyNormalizedLine)` and if both absent `sha256("faultType\nunknown")`; same crash input differing addresses/registers dedupe.
  - `IngestCrash(ctx context.Context, in CrashInput) (*domain.FuzzCrash, bool, error)`: validate campaign/engagement, cap input ≤1MiB, store crash input artifact `untrusted` redacted provenance `fuzz:<campaign>:input`, compute stack hash, sanitize/redact stack frames/triage summary ≤cap, `UpsertFuzzCrashByStackHash` -> existing returns duplicate status, new row status `new` with `TriageJSON` `{fault_type, summary, frames, source:"runner"}`; event `fuzz_crash` IDs/hash only; never execute crash input.
  - `Triage(ctx context.Context, crashID string, opts TriageOptions{Advisory TriageAdvisory}) error`: rule-based fault classification from sanitizer signature (`heap-buffer-overflow`, `stack-buffer-overflow`, `stack-overflow`, `use-after-free`, `null-deref`, `assertion`, `timeout`, `oom`); advisory root cause from `code_analyst`/`vuln_researcher` strict JSON `{root_cause, fault_class, confidence, reasoning}` validated/sanitized and stored in `TriageJSON` with `source:"agent_advisory"` truthfully; statuses `triaged|duplicate|rejected`; event `research_crash_triaged` IDs/hash only.
  - `Minimize(ctx context.Context, crashID string) (*MinimizedResult, error)`: target oracle interface `MinimizerOracle{Reproduces(ctx context.Context, input []byte) (bool, string, error)}`; production oracle runs target harness in sandbox (same hardening/network-off/budget) through `SandboxRunner`; caps `Caps.Consume(actions,1)` + deadline from `Caps.Deadline`; builtin deterministic delta-debugging (`ddmin`) bounded ≤500 trials, ≤60s, input ≤1MiB producing strictly smaller input that reproduces same `StackHash`/fault; optional external `creduce`/`cvise` adapter only if image available/configured (pinned lazy; unavailable → builtin labeled `builtin`, never fake external); store minimized input artifact (`untrusted`, redacted) and update `minimized_input_artifact_id` + `TriageJSON` (`minimizer`, `original_size`, `minimized_size`, `reproduced`, `stack_hash`); if oracle unavailable/not reproducible → no fake minimized artifact, status stays `new`/`triaged` with reason, event `research_crash_triaged`; on cap exceeded return `ErrCapReached` + event no artifact.
  - `ConvertToFinding(ctx context.Context, crashID string, req ConvertRequest{FindingDraft FindingDraft}) (*domain.Finding, error)`: creates canonical finding with status `candidate` and `VerificationPolicy:"research_repro"` (never verified), evidence kind `crash` linking crash input + minimized input artifacts + stack hash + provenance, sets crash `finding_id` and status `converted_finding`; validates engagement scope; event `finding_candidate` IDs only; no verification.
- [x] **Step 1: Write failing tests**
```go
func TestCrashStackHashDedupeTriageAndConversion(t *testing.T) {
    /* two stacks same frames different addresses/registers -> same stack_hash; empty stack fallback deterministic;
       IngestCrash first new second duplicate (one row); fault classification ASAN heap-buffer-overflow; secret string in stack redacted;
       advisory root cause stored labeled agent_advisory; ConvertToFinding creates candidate with VerificationPolicy research_repro + crash evidence, crash converted_finding, no verification. */
}
func TestCrashMinimizationBoundedAndCap(t *testing.T) {
    /* fake oracle reproduces when input contains "MAGIC"; ddmin shrinks long input to minimal containing MAGIC within trial cap;
       unreproducible oracle -> no fake minimized artifact; deadline/cap exceeded -> ErrCapReached + cap_reached event, no artifact;
       secrets in minimized input redacted. */
}
```
- [x] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/research -run 'TestCrash' -count=1` → FAIL.
- [x] **Step 3: Implement** crash/minimize/triage/conversion per above; `CrashService` satisfies `CrashIngestor`; bounded/deterministic; integration with Task 7 verified in Task 12 wiring.
- [x] **Step 4: Verify in Docker:** `docker compose run --rm gotool sh -c 'go test ./internal/research -run "TestCrash" -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && go build ./...'`
- [x] **Step 5: Commit** `git add internal/research/crash.go internal/research/minimize.go internal/research/crash_test.go internal/research/minimize_test.go && git commit -m "feat(v2-u5): add crash dedupe, bounded minimization and triage"`

---

### Task 9: Blackbox research — hypothesis/experiment loop, guarded differential client, lab replica

**Status: DONE & reviewer fixes complete (2 rounds) — merged on `main` `a467319` (branch `task/u5-t9`: `fae9b00`+fixes `5719eb0`/`067ac9d`, rebased; reviewer `ses_d63538025ffemsN2dy2GVR9TyA` blockers fixed: replica cleanup verify/retryable, stable approval hash TargetBindingID, BaseURLInternal removed/sanitized API, multi-approval differential flow, nil Limiter reject, cross-engagement client refusal, unique ContainerName/BaseURL; gateway segments per-engagement unique/allow-prune/CIDR non-overlap; notes proxy DNS/gateway merge/audit delta/approval ordering/Hypothesis bounds/BuildService profiles). Targeted+package+api+runtime+full branch gate pass; no migration/context changes.**


**Files:**
- Create: `internal/research/hypothesis.go`, `differential.go`, `guardclient.go`, `replica.go`, tests `hypothesis_test.go`, `differential_test.go`, `guardclient_test.go`, `replica_test.go`
- Modify: `internal/domain/research.go` only additive constants/helpers (do not replace U1 CaseLink/Experiment).

**Interfaces:**
- `HypothesisService{Store, Caps *Caps, Approvals *ResearchApprovals, Now func() time.Time; MaxIterations int; MaxTokensPerExperiment int}` (default MaxIterations 5, env `PWNIX_RESEARCH_MAX_ITERATIONS`; typed `ExperimentRequest{EngagementID, RunID, NodeID, HypothesisID, SetupJSON string, Environment string, ApprovalID, ApprovalHash string}`):
  - `CreateHypothesis`/`ListHypotheses` using existing `case_items.kind='hypothesis'` + `case_links` (`hypothesis_parent`, `hypothesis_experiment`, `evidence_for`); cycle rejection on parent links.
  - `StartExperiment`: validate case item hypothesis + engagement scope; evaluate policy `experiment_run`; if step_up use `Approvals.RequireOrConsume` with binding (engagement/run/hypothesis/setup hash/environment) consuming before side effect; if auto_allow continue (lab campaign rule); deny -> `ErrScopeOrPolicyDenied`; `Caps.Consume(actions,1)` before insert; `Caps.Deadline(ctx, engagementID, runID, caps.TimeBoxMinutes)` derived loop deadline (time_box cap); creates `experiments` row (`setup_json`, status `pending`), link hypothesis↔experiment, event `research_experiment_started` IDs only; enqueued/run by engine Task 12.
  - `RecordExperiment(ctx, experimentID string, result ExperimentResult, evidenceIDs []string, conclusion string)`: status `completed|failed|rejected`, dedupe evidence IDs, append `research_experiment_completed`, links `evidence_for`; enforce loop bound: count children/iterations per hypothesis/run; exceeding `MaxIterations` → `ErrHypothesisLoopBound` + `cap_reached` event `{metric:"actions", ...}` (no LLM loop); track LLM tokens if usage passed: `Caps.Consume(...,"max_tokens", tokensUsed)` after each call, exceeding `ErrCapReached` stops loop and appends event; stale/orphan experiments reconciled/cleaned via U1 cleanup Task 12.
- **Guarded differential production adapter** (`internal/research/guardclient.go`):
```go
type HTTPRequest struct {
    Method, URL string
    Headers map[string]string
    Body []byte
    CredentialRef string // resolved transiently via vault-backed CredentialResolver; never logged/persisted
    DestructiveApproved bool // true only after approved destructive step-up approval consumed
    RunID string
}
type HTTPResponse struct { Status int; Headers map[string]string; Body []byte; Truncated bool }
type DifferentialClient interface { Do(ctx context.Context, req HTTPRequest) (HTTPResponse, error) }
type CredentialResolver interface {
    ResolveAuthHeader(ctx context.Context, engagementID, credentialRef string) (headerName, headerValue string, err error)
}
type ProxyEgressProvider interface {
    EnsureEgress(ctx context.Context, engagementID string) (ProxyEndpoint, error)
}
type ProxyEndpoint struct { ProxyURL, ProxyUser, ProxyPass string; NetworkMode string; L3SegmentCIDR string }
type GuardedDifferentialClient struct {
    EngagementID string
    Matcher *scope.Matcher
    Limiter *ratelimit.Limiter
    Egress ProxyEgressProvider
    RTNet *rtnet.AdminClient          // validates/pushes L3 allow snapshot in gateway mode and reads AuditSince
    GatewayDo func(ctx context.Context, engagementID, proxyURL string, req HTTPRequest) (HTTPResponse, error) // production Task 12 L3 sandbox executor; tests fake
    Credentials CredentialResolver
    Redactor *vault.Redactor
    Store *store.Store
    HTTPClient *http.Client // transport never follows redirects; proxy configured from Egress endpoint
    MaxRequestBytes, MaxResponseBytes int64
    Timeout time.Duration
    Now func() time.Time
}
func NewGuardedDifferentialClient(cfg GuardedDifferentialClient) (*GuardedDifferentialClient, error)
func (c *GuardedDifferentialClient) Do(ctx context.Context, req HTTPRequest) (HTTPResponse, error)
```
  - Concrete behavior: validate matcher non-nil, request URL parse via `scope.ParseTarget` + `Matcher.CheckURL` allow (excluded/port denied/out-of-scope/IP literal fails → `ErrScopeDenied` before any dial); block localhost/private/link-local/metadata IP unless explicit scope rule allows; method allowlist `GET|HEAD|POST`; `PUT|PATCH|DELETE` rejected unless `DestructiveApproved` true (caller DifferentialService requires `destructive` step-up approval and consumes via `ResearchApprovals` before setting it); reject `TRACE|CONNECT`; headers ≤20, names safe token and not hop-by-hop/`Host`/`Proxy-Authorization`/`Connection`/`Transfer-Encoding`/`Content-Length`/`Cookie`, values ≤4KiB no CR/LF; body ≤1MiB; auth from `CredentialRef` resolved via `Credentials.ResolveAuthHeader` immediately before send and never stored/logged/audited; egress provider resolves proxy endpoint (`ProxyURL` + basic auth) from U1/U2 sandbox+rtguard policy push; local `ratelimit.Limiter.Acquire(ctx, host, runID)` + release enforces rate limit in addition to rtguard server-side limit (rate errors `ratelimit.LimitError` propagated + event `research_rate_limited`); in `gateway` mode call `RTNet` admin `PushPolicy`/validate snapshot with explicit IP+port allow rule derived from validated target, then `GatewayDo` through L3 sandbox path (fake in tests; production Task 12 wires U1/U2 sandbox L3 runner) and record `RTNet.AuditSince` allow/deny entries; HTTP request uses proxy transport with redirects disabled (`CheckRedirect` returns `http.ErrUseLastResponse`), response body read capped `MaxResponseBytes` (1MiB) + timeout, response headers filtered/redacted; append audit event `research_differential_request` `{engagement_id, run_id, method, host, port, status, bytes, blocked_reason}` only (no headers/body/auth); compile-time assertion `var _ DifferentialClient = (*GuardedDifferentialClient)(nil)`.
  - Tests: httptest fake proxy/target server records method/body/headers/auth; scope denial cases (excluded host, wrong port, out-of-scope IP, metadata IP) with zero server calls; destructive needs flag; header injection/oversize/redirects rejected; credential resolver secret absent from audit/store/errors; rate limiter quota error; gateway mode fake `RTNet`/`GatewayDo` allow/audit; response cap/timeout.
- `DifferentialService{Store, Artifacts, Redactor, Client DifferentialClient, Approvals *ResearchApprovals, Caps *Caps, Now func() time.Time}`:
  - `Compare(ctx context.Context, req DifferentialRequest{EngagementID, RunID, NodeID, ExperimentID string; Baseline RequestSpec; Test RequestSpec; Compare CompareSpec; Environment string; ApprovalID, ApprovalHash string; NonDestructive bool}) (*DifferentialResult, error)`; `RequestSpec{Method, URL string; Headers map[string]string; Body []byte; CredentialRef string; AccountLabel string}`; `CompareSpec{Status bool; Headers []string; BodyNormalize string ("json"|"text"|"hash"); Hash bool}`.
  - Evaluate policy `experiment_run` + destructive if any method in `PUT|PATCH|DELETE`: step-up approval via `Approvals.RequireOrConsume` binding experiment spec canonical JSON; auto_allow lab campaign allowed; deny stops before client. `Caps.Consume(actions,1)`, per unique target `hosts` (dedupe within request) and per distinct non-empty `AccountLabel` `accounts` before requests; `Caps.Check` preflight; failures fail closed + event.
  - Two requests must be in scope/approved; `environment=production` requires step-up approval unless an explicit campaign `auto_allow` rule matches the action class and risk; production live target verification always requires `live_verification` step-up approval; `experiment_run` production medium-risk defaults to step_up; enforce via `policy.EvaluateV2`/`EvaluateResearchAction` and `ResearchApprovals`. Response bodies bounded ≤1MiB each, stored redacted artifacts trust `untrusted`; deterministic diff summary `{same, statusDiff, lengthDiff, structureDiff, hashEqual, findings[]}` + evidence artifact; creates evidence + links `evidence_for` hypothesis/experiment; events sanitized; `BuildVariantSpecs` deterministic helper for role/tenant/version/state variants; tests out-of-scope request → `ErrScopeDenied` with client call count 0, rate errors, approval flow, diff evidence grounded.
- `ReplicaService{Store, Runtime runtime.RuntimeProvider, Source *QueryService, Build *BuildService, Artifacts, Redactor, Cleanup CleanupRegistrar, Approvals *ResearchApprovals, Caps *Caps, Now func() time.Time}`:
  - `ReplicaRequest{EngagementID, RunID, NodeID, SourceAssetID, BuildArtifactID, Version, TargetBindingID string; TTL time.Duration}`; `Provision(ctx, req) (*Replica, error)` with `Replica{SessionID, BaseURLInternal, SegmentID, SourceCommit, Status string; ExpiresAt time.Time}` (BaseURLInternal stored server-side only, never exposed in API responses): require approved/auto-allowed policy `experiment_run`; `Caps.Consume(actions,1)` + `sessions` (and `vms` when runtime provider is qemu/VM); derive image/command from BuildService result artifact for `SourceAssetID` (server-configured profiles; reject arbitrary image path/traversal); create isolated internal dind/QEMU network/segment via U1 `EnsureL3Segment`/`EnsureL2Segment` (internal, no default egress; only lab caller network attached), run server-configured target workload with U1 runtime `WorkloadSpec` labels/limits/TTL; wait healthcheck bounded; record `target_bindings` version↔source link; register cleanup action kind `session` (`cleanup_actions`) and verify on stop/TTL; unavailable runtime/build → explicit error, no live fallback; `Stop` idempotent + cleanup verified; `Reconcile` via runtime; tests fake runtime record network/container/cleanup labels/isolation/TTL/stop, missing build/image fails, binding version mapping, capability NET_RAW/NET_ADMIN only if policy allows lab, no host exec.

- [x] **Step 1: Write failing tests**
```go
func TestHypothesisExperimentLinksBoundsApprovalAndCaps(t *testing.T) {
    /* create hypothesis case item + StartExperiment -> approval step_up (or lab auto) + experiment row pending + link;
       RecordExperiment completes evidence links; exceeding MaxIterations -> ErrHypothesisLoopBound + cap_reached; parent cycle rejected;
       tokens cap exceeded after usage -> ErrCapReached + event; time_box deadline cancels. */
}
func TestGuardedDifferentialClientScopeAuthRateAndGateway(t *testing.T) {
    /* httptest fake proxy/target: allowed GET/POST sends body/headers; credential resolver injects auth but secret absent from events/errors;
       out-of-scope/excluded/wrong-port/metadata IP -> ErrScopeDenied, proxy call count 0; destructive PUT/DELETE rejected without flag; header injection/oversize rejected;
       rate limiter quota error; redirect not followed; response capped; gateway mode fake RTNet + GatewayDo receives policy/audit. */
}
func TestDifferentialServiceCompareEvidenceAndApproval(t *testing.T) {
    /* fake guarded client: baseline/test differ -> deterministic diff evidence artifact + evidence_for link; production step_up 409/approval consume/replay rejected;
       out-of-scope before client; destructive requires approval; hosts/accounts/actions caps increment with cap_reached event; redacted artifacts. */
}
func TestLabReplicaIsolationCleanupAndBindings(t *testing.T) {
    /* fake runtime records internal network/no default egress/read-only/limits/labels; healthcheck fail -> cleanup + error;
       Stop cleanup verified + binding source/version present; missing build/image -> error no live fallback; sessions/vms caps. */
}
```
- [x] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/research -run 'TestHypothesis|TestGuardedDifferential|TestDifferentialService|TestLabReplica' -count=1` → FAIL.
- [x] **Step 3: Implement** hypothesis/experiment, concrete guarded differential client, differential service, replica lifecycle/TTL/cleanup; use existing case/experiment/cleanup stores; no direct network except through `GuardedDifferentialClient`/injected client; tests fakes + httptest.
- [x] **Step 4: Verify in Docker:** `docker compose run --rm gotool sh -c 'go test ./internal/research -run "TestHypothesis|TestGuardedDifferential|TestDifferentialService|TestLabReplica" -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && go build ./...'`
- [x] **Step 5: Commit** `git add internal/research/hypothesis.go internal/research/differential.go internal/research/guardclient.go internal/research/replica.go internal/research/hypothesis_test.go internal/research/differential_test.go internal/research/guardclient_test.go internal/research/replica_test.go internal/domain/research.go && git commit -m "feat(v2-u5): add blackbox hypothesis, guarded differential client and lab replica"`

---

### Task 10: Self-hosted OAST (interactsh) integration in dind + callback routing policy + interaction polling/evidence

**Status: DONE & reviewer fixes complete (2 rounds) — merged on `main` `b02eac9` (branch `task/u5-t10`: `a749f70`+fixes `eab49e4`/`b75a139`, rebased `99f1615`; reviewer `ses_d62f1d6c8ffeIhxwDCUVNhNxxs` blockers fixed: interactsh v1.4.1 /register /poll RSA-OAEP/AES-256-CTR protocol + token 0400 /run/oast file, c2_listener mapping/deny precedence, ServerBaseURL prevalidation/DNS/IP policy/cleanup, poll secret-key redactor + raw/extra/tlddata redaction; docs container name exact; TTL/dedupe/RunID scope/interval/gated smoke). OASTAdapter create/poll/stop internal oast-net no host ports, approval/caps/cleanup, evidence/correlation; context tar 213 regenerated; targeted/package/IAP/build gates pass; no migration edits.**


**Files:**
- Create: `internal/research/oast.go`, tests `oast_test.go`
- Modify: `internal/domain/oast.go` only if additive helpers, `internal/config/config.go` (`PWNIX_INTERACTSH_IMAGE`, `PWNIX_OAST_DOMAIN`, `PWNIX_OAST_POLL_INTERVAL` default 5s, `PWNIX_RESEARCH_ENABLE_OAST` default false, `PWNIX_OAST_TTL` default 60m, `PWNIX_OAST_CALLBACK_MODE` enum default `operator_tunnel`), `internal/config/config_test.go`; API wiring in Task 12.

**Interfaces:**
- Config/callback routing: `PWNIX_OAST_DOMAIN` required FQDN (lowercase labels, no scheme/path/port/wildcard, ≤253 chars, reject localhost/private/link-local/metadata/`.local`/`.internal`/IP literal) validated by `ValidateOASTDomain(domain string) error`; `PWNIX_OAST_CALLBACK_MODE` only supported value `operator_tunnel`: self-hosted interactsh server runs in internal `oast-net` dind network reachable only by poller/attached lab replicas; **U5 code/compose/runtime specs never publish host ports** (assert container create spec has zero host port bindings). External callbacks require operator-owned wildcard DNS `*.<PWNIX_OAST_DOMAIN>` and an explicit operator-controlled tunnel/port-forward from operator host/ingress to the interactsh server inside dind; docs `docs/guides/zero-day-research.md` publish the exact policy + example operator command; no undeclared host port publication in compose. Lab-only local callback routing uses the same operator tunnel/port-forward with lab DNS domain; if `PWNIX_OAST_DOMAIN` missing/invalid or callback mode invalid and OAST enabled → fail closed `ErrOASTNotConfigured`/availability status `unavailable`, event `research_tool_unavailable`, no listener container. Callback registration: server registers correlation domain `https://<correlation>.<domain>` (`GenerateCorrelationID(experimentID)` safe lowercase short charset) with interactsh API during start; server/client auth token generated per session, sealed with `secrets.Sealer`, stored only in `oast_sessions.token_encrypted`, never returned/logged/events; cleanup stops container + removes network attachment + verifies removal, TTL via `TTLSeconds` default 3600 max 14400.
- `type OASTProvider interface { Start(ctx context.Context, req StartRequest) (Endpoint, error); Poll(ctx context.Context, sessionID string) ([]Interaction, error); Stop(ctx context.Context, sessionID string) error }`; typed:
```go
type StartRequest struct { EngagementID, RunID, NodeID, ApprovalID, ApprovalHash string; TTL time.Duration }
type Endpoint struct { SessionID, CorrelationDomain, URL string }
type Interaction struct { CorrelationID, Protocol, RemoteAddr string; RawRequest, RawResponse []byte; ReceivedAt time.Time }
type OASTRequest struct { EngagementID, RunID, NodeID string; ApprovalID, ApprovalHash string; TTL time.Duration }
type OASTAdapter struct {
    Store *store.Store
    Artifacts *artifacts.Store
    Redactor *vault.Redactor
    Runner SandboxRunner
    Availability *ToolAvailability
    Sealer *secrets.Sealer
    Approvals *ResearchApprovals
    Caps *Caps
    Config OASTConfig
    Now func() time.Time
}
type OASTConfig struct {
    Enabled bool
    ImageRef string
    Domain string
    CallbackMode string
    PollInterval time.Duration
    DefaultTTL time.Duration
    MaxTTL time.Duration
    ServerBaseURL string // fixed internal API URL for polling (SSRF-safe)
}
```
- `CreateSession(ctx context.Context, req OASTRequest) (*domain.OASTSession, *Endpoint, error)`: validate config/domain/availability (disabled or image missing → `ErrToolUnavailable`/`ErrOASTNotConfigured`, event, no container); evaluate policy `oast_listener` (step-up class mapped to `c2_listener` default; lab campaign auto_allow allowed by campaign rule); call `Approvals.RequireOrConsume` with binding (engagement/run/node/domain/TTL) — missing approval returns `StepUpRequiredError` no session row; approval consumed before side effect; `Caps.Consume(actions,1)` + `sessions` before container; starts pinned interactsh container via `SandboxRunner`/runtime with labels, TTL, no host ports, on internal `oast-net`, token generated/sealed/stored `TokenEncrypted`; cleanup action registered; returns `Endpoint{CorrelationDomain, URL, SessionID}` (no token/token ref in response); status `running`; event `oast_session_created` IDs only; `Poll`: calls self-hosted interactsh API over fixed `ServerBaseURL` with transient auth via `Sealer.Open` (bounded timeout, response ≤4MiB, fixed URL), parses interactions (`protocol`, correlation ID, remote addr, bounded raw request/response), redacts secrets, stores raw artifact `untrusted`, dedupes `CreateOASTInteractionIfNew`, correlates `correlation_id` to experiment/hypothesis via lookup, creates `evidence_for` evidence, event `oast_interaction` IDs/protocol only; bounded polling interval; `Stop`: stops server + cleanup verified + status `stopped`, idempotent, event `oast_session_stopped`; TTL expiry checked by engine poll job; tests with fake OAST HTTP server (`httptest`), fake provider/runner, approval flow request→approve→consume→replay rejected/expired/tamper, policy denial, domain validation/invalid domain, no host ports in runner spec, token encrypted in DB and absent from response/events/logs/artifact bytes, duplicate poll dedupe, secret redaction in interaction body, auth failure sanitized, unavailable image explicit error/no fake session, stop cleanup; guarded lab smoke `PWNIX_LAB_RESEARCH=1` with fake server or live config skip reason when Docker/image/domain/tunnel unavailable (never fake pass).

- [x] **Step 1: Write failing tests**
```go
func TestOASTSessionApprovalDomainAvailabilityLifecycle(t *testing.T) {
    /* disabled/unavailable -> ErrToolUnavailable/no container/event; invalid PWNIX_OAST_DOMAIN rejected; policy step_up -> 409 StepUpRequiredError with pending approval;
       approve + retry consumes once -> session running with correlation domain, runner spec has no host ports and internal oast-net;
       replay consumed approval rejected; expired/tampered/denied rejected; token encrypted in DB (raw token absent DB text/events/response/logs);
       TTL/stop -> server stopped + cleanup verified. */
}
func TestOASTPollCorrelationDedupeAndRedaction(t *testing.T) {
    /* httptest fake interactsh returns 2 interactions (one duplicate, one with Authorization header secret) -> dedupe by raw sha,
       secret redacted in raw artifact, evidence linked to experiment, event IDs only; poll again no duplicates; poll error sanitized/no token leak. */
}
```
- [x] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/research ./internal/config -run 'TestOAST' -count=1` → FAIL.
- [x] **Step 3: Implement** adapter/provider/service with fixed endpoints/limits/redaction/approvals/caps/cleanup/domain validation/config envs; tests no real network; gated live smoke documented.
- [x] **Step 4: Verify in Docker:** `docker compose run --rm gotool sh -c 'go test ./internal/research ./internal/config -run "TestOAST" -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && go build ./...'`
- [x] **Step 5: Commit** `git add internal/research/oast.go internal/research/oast_test.go internal/config/config.go internal/config/config_test.go internal/domain/oast.go && git commit -m "feat(v2-u5): add self-hosted OAST adapter with approval and callback routing policy"`

---

### Task 11: Research roles, shared-registry tool wiring, approval matrix, verification gate + KEV/CVE candidate report

**Status: DONE & reviewer rounds complete + supervisor verified — merged `main` `015b898` (branch `task/u5-t11`: `78019f4`+`2e4f9f4`+`db049e9`+`cab9c43`, rebased on `6976ba6`; reviewer `ses_d615ba960ffejvL60GANptbMqf` rounds 1–2 blockers fixed: canonical research policy always enforced/deny unknown/malformed, role tools added without H3 collisions, campaign plan update role validation, parser identifier secret redaction, object-key redaction fail-closed/collision-safe, CVSS grounded/determinism/multi-PoC/minimized fail-closed, reporter skill consistent; supervisor targeted verification pass). Roles/prompts `u5-v1`, shared-registry `source_*`+role tools, policy matrix, `MarkVerifiedFromResearch`/`ResearchVerifier` ≥2 lab replays, grounded CVSS/KEV/technical writeup candidate report; context tar 214 refreshed; targeted/packages/IAP/build/full gate pass; no migration edits.**


**Files:**
- Create: `internal/agents/research_prompts.go`, `internal/research/verify.go`, `internal/agents/research_roles_test.go`, `internal/research/verify_test.go`, `internal/policy/research_matrix_test.go`
- Modify: `internal/verify/service.go`, `internal/verify/service_test.go` (implement `MarkVerifiedFromResearch` replacing U1 hook stub + 0/1/2/out-of-scope tests), `internal/agents/agents.go` (roles constants + `ValidWorkerRole` + `workerRolesList`), `internal/agents/worker.go` (role prompts/strict JSON schema hooks), `internal/agents/planner.go` (allowed worker roles list + validation/prompt), `internal/agents/supervisor.go` (worker role enumeration/prompt alignment; supervisor retains orchestration-only tools and no source/sandbox tools), `internal/researchtools/specs.go` (final role allowlists), `internal/engine/internal_tools.go` (register research `InternalToolSpec` into M6 Task 4 shared registry with roles/schema/validate/sanitize/policy meta/approval hash extension), `internal/engine/worker.go` (`toolSpecsForRole` includes `researchtools.ToolSpecsForRole`; `isInternalTool` checks `ResearchTools`; dispatch family `research` to `researchtools.Executor` with `RunID`/`NodeID`; internal tool approval hash uses shared registry `ApprovalHash` including action class/lab profile), `internal/engine/engine.go` (`Config.ResearchTools researchtools.Executor`, field + wiring), `internal/engine/router.go` (role routing accepts new worker roles + test route resolution for each role), `internal/toolcatalog/validate.go` (`validRoles` adds `code_analyst`, `vuln_researcher`, `exploit_dev`, `poc_verifier`), `internal/policy/policy_v2.go` additive `ResearchActionMeta`/`ResearchActionMetaFor`/`EvaluateResearchAction` helpers (no default behavior change for existing actions), `internal/api/stats.go` (stats role list adds new roles), `cmd/pwnixw/main.go` (wire researchtools `Default` Executor + verify research hook), `internal/config/config.go` if needed.

**Interfaces:**
- Agent roles: `RoleCodeAnalyst = "code_analyst"`, `RoleVulnResearcher = "vuln_researcher"`, `RoleExploitDev = "exploit_dev"`, `RolePOCVerifier = "poc_verifier"`; `ValidWorkerRole` includes them; planner allows them in `agent_role`; `KBToolRoles`/worker role list updated; router resolves each role via run `model_routing_json` with `"default"` fallback; supervisor/reporter/planner remain without sandbox/source tools. Supervisor prompt/orchestration references new worker roles; `internal/agents/supervisor.go` keeps only spec §5.2 orchestration tools (U1/U2 own full tool set; U5 verifies all tools are orchestration-only and tests supervisor cannot call `source_*`/`poc_runner`/session exec).
- Prompts/version: `PromptVersionResearch = "u5-v1"` versioned in `internal/agents/research_prompts.go`; strict JSON outputs with types and parse/validate funcs:
```go
type HypothesisProposal struct { Title, VulnClass, File, Symbol, Rationale, Confidence, ExperimentPlan string; Line int }
type VariantAssessment struct { PatchID, SourceAssetID, Confidence, Reason string; File string; Line int }
type CrashTriageAdvisory struct { RootCause, FaultClass, Confidence, Reasoning string }
type ExperimentConclusion struct { HypothesisID, Summary, NextStep string; Supported bool; EvidenceIDs []string }
type FixSuggestion struct { RootCause, FixSummary, TestGuidance string; Files []FixFile }
type FixFile struct { Path, Recommendation string }
```
  - parse strict (`DisallowUnknownFields`, reject trailing JSON, caps list/string lengths, enum confidence), invalid JSON retry policy existing bounded → error; untrusted content wrapped `<<<UNTRUSTED:<nonce>:<label>>>` in user messages only, never system prompt; secrets only `credential_ref`; prompt version recorded in `ResearchPrompt(role)` and usage/event metadata; tests parse/schema/nonce/no supervisor tools/secret redaction.
- Tool matrix (validated in `researchtools` specs + engine shared registry + Task 11 tests): `code_analyst`: `source_search/source_read/source_symbol/source_callgraph/source_routes/source_sbom/source_secret_scan/source_diff/source_patch_variant` + KB read tools (no sandbox/poc_runner); `vuln_researcher`: source read/search + web/intel allowlisted tools + experiment record/status (no raw network/sandbox exec); `exploit_dev`: source tools + `poc_runner` (approval required, lab replica only) + harness write artifacts (approval to run); `poc_verifier`: `poc_runner` (approval required) + verification/report read; `reporter`: report read/case only; `supervisor`/`planner`/`curator`: no research/sandbox tools. Engine `toolSpecsForRole` returns only names allowed by role; denied cross-role tool calls tested at engine execute path (no sandbox/runner called).
- Approval matrix (`internal/policy/policy_v2.go` additive + table tests in `internal/policy/research_matrix_test.go` using `policy.EvaluateV2`/`policy.EvaluateResearchAction`): helper:
```go
type ResearchActionMeta struct { ActionClass, Risk, DefaultStepUpClass string }
func ResearchActionMetaFor(action string) (ResearchActionMeta, bool)
func EvaluateResearchAction(ac ActionContext) DecisionV2
```
  - Mapping: `source_ingest` risk low; `source_query` low; `source_build` medium; `static_scan` low; `source_patch_variant` low; `fuzz_run` medium; `experiment_run` medium; `oast_listener` high with `DefaultStepUpClass:"c2_listener"`; `live_verification` high with `DefaultStepUpClass:"live_verification"` (high risk maps to step_up via `EvaluateV2` fallback); `poc_replay` high; unknown action denied; destructive cloud/prod unknown deny/step_up; `EvaluateResearchAction` sets action/risk and delegates `EvaluateV2`; default step-up classes/config respected; malformed policy fail-closed deny. Matrix tests each class × environment lab/production × in-scope/out-of-scope/disabled/inactive × approval mode; expected: low auto in scope (strict -> step_up); medium lab auto_allow/prod step_up; high/step-up classes step_up; deny wins; malformed deny; `oast_listener` default step_up and campaign deny/auto_allow precedence matches U1 `EvaluateV2`; tests table-driven.
- Verification gate (`internal/verify/service.go` + `internal/research/verify.go`):
  - **`internal/verify/service.go` changes (Task 11 owns):** implement `MarkVerifiedFromResearch(ctx context.Context, findingID string, runIDs []string, reason string) error` replacing the U1 `ErrResearchHookNotConfigured` stub: load finding; require status `candidate`/`unverified` and `VerificationPolicy=="research_repro"`; load `pocs` verified/verification_hash; validate `runIDs` distinct, each `poc_runs` row belongs to finding/poc, `Mode==lab_replica`, `Result==pass`, same canonical verification hash/script artifact/expected check (use U1 `CountMatchingLabReplicaPasses` helper); reject `in_scope_target`/out-of-scope runs; require count ≥ `RequiredLabReplays(finding)` (research_repro returns ≥2, `MinLabReplays` default 1 standard behavior unchanged); if insufficient return `ErrVerificationIncomplete` without changing finding/poc; on success update poc verified/verification_hash + finding verified, store `verification_record_json` with `{verification_policy:"research_repro", run_ids, reason, verified_at}`, append `finding_verified` event (IDs only); `RecordPOCRun` for research_repro findings never auto-verifies on 1 pass (U1 policy + U5 tests); tests in `internal/verify/service_test.go`: standard MinLabReplays=1 still verifies on 1 pass; research_repro 0/1/2 passes (1 leaves candidate/unverified, 2 verifies); out-of-scope/in_scope_target only rejected; mismatched verification hash rejected; failed/error run not counted; concurrent/tamper safe.
  - **`ResearchVerifier`** (`internal/research/verify.go`):
```go
type KBLookup interface {
    FindPatchByCVE(ctx context.Context, cveID string) (*domain.PatchRecord, error)
    LookupCVE(ctx context.Context, cveID string) (*domain.CVEEntry, error) // adapter over kb.Service/store; nil allowed
}
type VerifyRequest struct {
    EngagementID, RunID, FindingID string
    Mode string // "lab_replica" | "live_target"
    RequireMinimized bool
    ApprovalID, ApprovalHash string // required when policy step_up (live_verification)
}
type ResearchVerificationRecord struct {
    FindingID, EngagementID, RunID, Policy, RootCause, FixSuggestion string
    POCID, VerificationHash, MinimizedArtifactID, MinimizedSHA256 string
    LabReplayRunIDs, CleanupAttestationIDs, Reasons []string
    Status string // "verified" | "rejected" | "failed"
    VerifiedAt time.Time
}
type POCSummary struct {
    PackageArtifactID, ScriptArtifactID, PackageSHA256, VerificationHash string
    ReplayRunIDs []string
    MinimizedPoCArtifactID, MinimizedTestcaseSHA256 string
}
type AffectedProduct struct { Product, Version, SourceAssetID, Commit string }
type CVSSGrounding struct { Score float64 `json:"score"`; Vector, Source string `json:"vector"` }
type ReportReference struct { Title, URL, Source, License string }
type CVECandidateReport struct {
    SchemaVersion string `json:"schema_version"`
    Status string `json:"status"` // "candidate_not_submitted"
    Title string `json:"title"`
    CWEIDs []string `json:"cwe_ids"`
    Affected []AffectedProduct `json:"affected"`
    Severity string `json:"severity"`
    CVSS *CVSSGrounding `json:"cvss,omitempty"`
    KEVStatus string `json:"kev_status"` // "known_exploited"|"not_in_kev"|"unknown"
    RootCause string `json:"root_cause"`
    POC POCSummary `json:"poc"`
    MinimizedTestcaseSHA256 string `json:"minimized_testcase_sha256"`
    ReproductionSteps []string `json:"reproduction_steps"`
    FixSuggestion FixSuggestion `json:"fix_suggestion"`
    References []ReportReference `json:"references"`
    WriteupReportID string `json:"writeup_report_id"`
}
type ResearchVerifier struct {
    Store *store.Store
    Verify *verify.Service
    Artifacts *artifacts.Store
    POC *poc.Service
    Reports *report.Service
    Redactor *vault.Redactor
    KB KBLookup
    Approvals *ResearchApprovals
    Caps *Caps
    Now func() time.Time
}
func (v *ResearchVerifier) VerifyResearchFinding(ctx context.Context, req VerifyRequest) (*ResearchVerificationRecord, error)
func (v *ResearchVerifier) BuildCVECandidateReport(ctx context.Context, engagementID, findingID string) (*CVECandidateReport, error)
```
  - `VerifyResearchFinding`: load finding (`verification_policy="research_repro"`), require status `candidate`/`unverified` (never auto verify); validate grounding: non-empty root cause grounded by at least one linked evidence artifact/hypothesis/source finding/crash evidence, not prose-only; require PoC package built/validated with expected check + verification hash via U4 `poc.Service` (adapt exact method names to U4 concrete service; no duplicate PoC logic); count distinct matching `lab_replica` pass `poc_runs` with same verification hash (≥2 required); `RequireMinimized` or fuzz-origin finding (linked evidence kind `crash` or crash row `finding_id`) requires minimized testcase artifact present with hash matching stored artifact; cleanup: query run `cleanup_actions` via store, reject if any pending/running/failed for referenced sessions/replica/OAST; reject if run events include scope violations (`scope_denied`/`network_flow_denied` attributable to run) or open cleanup failures; caps `Caps.Consume(actions,1)`; `Mode=="live_target"`: evaluate policy `live_verification` (always step-up default) via `Approvals.RequireOrConsume` binding finding/poc hash/target scope, consume approval before U4 replay with mode `in_scope_target`; live pass recorded as additional evidence but research finding still requires 2 lab_replica passes to verify. On all conditions call `Verify.MarkVerifiedFromResearch(ctx, findingID, matchingRunIDs, reason)`; if it fails or any check fails record `ResearchVerificationRecord{Status:"rejected"/"failed", Reasons}` artifact `derived`/event `research_verification_failed` and leave finding candidate (no partial verify; no fabricated root cause); success writes verification record artifact + event `finding_verified` via verify service; returns record. Tests 0/1 replay reject, 2 matching lab_replica + minimized + cleanup verifies, in_scope only rejected, mismatched hash/failed cleanup/unminimized fuzz/scope violation rejected, live approval request→approve→consume→replay rejected, no auto-verify first pass.
  - `BuildCVECandidateReport`: deterministic grounded JSON from stored finding/evidence/PoC/verification record + KB lookups (`FindPatchByCVE`/`SearchPatchesFTS`/`kb.Service` advisory/KEV status; references only KB/CVE/patch citations); `KEVStatus` derived from KB `cisa_kev` (`known_exploited` when KB CVE row cisa_kev true, `not_in_kev` when KB entry known false, `unknown` when no entry); `CVSS` only when grounded from KB/CWE/CVSS source (nil otherwise; never fabricate score); `FixSuggestion` from agent advisory/source recommendation grounded labeled advisory; `POC` contains package sha256, verification hash, replay ids, minimized PoC artifact id + sha256; `ReproductionSteps` deterministic grounded steps; generates U4 `technical_writeup` report via `Reports.RenderProfileReport` with profile `technical_writeup`, persists report ID in `WriteupReportID`; stores artifact `derived`/evidence; `Status:"candidate_not_submitted"`; no external submit/publish; tests require all fields grounded, candidate label, KEV/CVE candidate report, fix suggestion, technical_writeup includes verified finding + PoC + fix, no fabricated CVSS, no auto submission.

- [x] **Step 1: Write failing tests**
```go
func TestResearchRoleToolAllowlistsSchemasAndRouting(t *testing.T) {
    /* each new role only allowed listed tools in engine toolSpecsForRole + registry; code_analyst cannot call poc_runner/session exec; supervisor/reporter no sandbox/source tools;
       strict JSON schemas accept valid/reject extra fields/missing; untrusted source text appears only inside nonce-wrapped user message, not system;
       prompt version u5-v1 recorded; planner accepts new roles/rejects unknown; router resolves profile/model for each role from model_routing_json. */
}
func TestResearchApprovalMatrix(t *testing.T) { /* table across action classes lab/production/scope/approval classes -> expected decisions; malformed policy deny; oast_listener/live_verification step_up; deny wins. */ }
func TestResearchVerificationGateRequiresTwoCleanReplaysAndMinimized(t *testing.T) {
    /* verify.Service research_repro: 0/1 pass -> candidate/unverified, 2 matching lab_replica passes -> verified; in_scope_target never counts; standard MinLabReplays=1 unchanged;
       ResearchVerifier candidate finding w/ grounded root cause + PoC + 2 lab_replica passes + minimized artifact + cleanup done -> verified + record;
       unminimized fuzz finding/cleanup failed/scope violation/mismatch -> rejected, finding remains candidate; live_target requires live_verification approval consume/replay;
       CVE candidate report candidate_not_submitted with grounded fields + KEV status + fix suggestion + technical_writeup report; no fabricated CVSS. */
}
```
- [x] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/agents ./internal/research ./internal/verify ./internal/policy ./internal/engine -run 'TestResearchRole|TestResearchApprovalMatrix|TestResearchVerificationGate' -count=1` → FAIL.
- [x] **Step 3: Implement** roles/prompts/schemas/tool matrix/shared registry registration/worker dispatch/planner/router/toolcatalog validRoles/policy helper/verify hook/ResearchVerifier/candidate report/report integration; keep existing roles/tests green; config/policy caps respected; update stats role list.
- [x] **Step 4: Verify in Docker:** `docker compose run --rm gotool sh -c 'go test ./internal/agents ./internal/research ./internal/verify ./internal/policy ./internal/engine -run "TestResearchRole|TestResearchApprovalMatrix|TestResearchVerificationGate" -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && go build ./...'`
- [x] **Step 5: Commit** `git add internal/agents/agents.go internal/agents/worker.go internal/agents/planner.go internal/agents/supervisor.go internal/agents/research_prompts.go internal/agents/research_roles_test.go internal/research/verify.go internal/research/verify_test.go internal/verify/service.go internal/verify/service_test.go internal/policy/policy_v2.go internal/policy/research_matrix_test.go internal/researchtools/specs.go internal/engine/internal_tools.go internal/engine/worker.go internal/engine/engine.go internal/engine/router.go internal/toolcatalog/validate.go internal/api/stats.go cmd/pwnixw/main.go && git commit -m "feat(v2-u5): add research roles, shared tool registry wiring and verification gate"`

---

### Task 12: Engine jobs/nodes wiring + Research APIs (sources, patches, fuzz, experiments, replicas, OAST, verify) + approvals/caps/audit

**Status: DONE & reviewer rounds complete + supervisor verified — merged `main` `255638f` (branch `task/u5-t12`: `9ce85e1`+`2d79f9f`+`f15a8bf`, rebased on `5c83fbf`; reviewer `ses_d60756978ffeYv7fXUfjedFNe3` rounds 1–2 blockers fixed: multi-class destructive/production live_verification approvals atomic consume + DestructiveApproved passed, job payload IDs/setup hash only + reject raw secrets/tamper, recursive key-aware provenance redaction incl sensitive value whole marker + configured vault.Redactor request/body/base64/URL exact-secret rejection, crash run-scope caps all metrics pause run + convert caps, cross-engagement run ownership fuzz/crash, OAST preflight/reconcile/auth-note/auto-allow/patch-variants/tests; supervisor targeted pass). 15 research jobs/nodes/schedulers + full research APIs/shared approvals/caps/audit + Services/pwnixd/pwnixw wiring + H5 route declarations; context tar 215 deterministic; targeted/packages/IAP/build/full gate pass; no migration edits.**


**Files:**
- Create: `internal/engine/research_jobs.go`, `internal/engine/research_nodes.go`, `internal/api/sources.go`, `internal/api/research.go`, `internal/research/services.go` (`Services` wiring struct), tests `internal/engine/research_jobs_test.go`, `internal/api/research_test.go`
- Modify: `internal/engine/engine.go` (Config/Engine `Research *research.Services`, explicit service fields; `ApprovalWorkflow *research.ResearchApprovals`), `internal/engine/jobs.go` (job kinds/constants/payloads/dispatch/Enqueue methods), `internal/engine/scheduler.go` (shared `ExperimentRegistry` for `experiment` node kinds; `verification` node routes research findings to `ResearchVerifier` preserving U1 generic verification when non-research input; U3 atomic experiment handler coexists), `internal/engine/curator_job.go` (handle `research_kb_patch_refresh`/patch refresh ticker), `internal/api/server.go` (routes), `internal/api/tools.go` (list research tools from shared registry), `internal/api/research.go` (shared approval/caps error mapping, audit), `internal/config/config.go` + `config_test.go` (research config/env wiring, patch pack dirs, tag/gated defaults), `cmd/pwnixd/main.go` (API deps store/services/approvals/caps/verify/report/poc, enqueuers), `cmd/pwnixw/main.go` (full services, guard client egress provider, patch curator job, cleanup/reconcile hooks), `internal/domain/research.go` only if additive experiment registry constants. Files from Task 11 (`worker.go`, `internal_tools.go`, `toolcatalog/validate.go`, agents files) remain wired via Task 11 commit; this task adds engine job/node wiring and APIs.

**Interfaces:**
- Engine job kinds/constants in `internal/engine/jobs.go`:
```go
const (
    JobKindResearchSourceIngest     = "research_source_ingest"
    JobKindResearchSourceIndex      = "research_source_index"
    JobKindResearchSourceBuild      = "research_source_build"
    JobKindResearchStaticScan       = "research_static_scan"
    JobKindFuzzCampaign             = "fuzz_campaign"
    JobKindResearchExperimentRun    = "research_experiment_run"
    JobKindResearchReplicaProvision = "research_replica_provision"
    JobKindResearchReplicaStop      = "research_replica_stop"
    JobKindResearchOASTStart        = "research_oast_start"
    JobKindResearchOASTPoll         = "research_oast_poll"
    JobKindResearchOASTStop         = "research_oast_stop"
    JobKindResearchVerify           = "research_verify"
    JobKindResearchCrashMinimize    = "research_crash_minimize"
    JobKindResearchCVECandidate     = "research_cve_candidate"
    JobKindResearchPatchRefresh     = "research_kb_patch_refresh"
)
```
  - Typed payload structs for each; `HandleJob` dispatch in `jobs.go`; handlers in `research_jobs.go` call services, map `research.ErrCapReached` → `handleCapReached` (pause run via U1 engine pause helper + mark campaign/session blocked, no side effect; Caps already appended `cap_reached`), map `research.ErrToolUnavailable`/`ErrBuildDisabled`/`ErrOASTNotConfigured` → explicit failed/unavailable status + `research_tool_unavailable` event (no fake success); repo ingest runs in rtw with GitCloner; index/build/static/fuzz/experiment/replica/OAST/verify jobs execute in rtw (only worker has dind); artifacts/events sanitized; approvals consumed at API boundary before enqueue (record approval ref in payload/event) and jobs re-check binding; cleanup registered for replica/OAST; stale running campaigns/OAST sessions/replicas marked failed/unavailable + cleanup on reconcile; stale upload temp files older than 1h under `PWNIX_RESEARCH_UPLOAD_TMP_DIR` deleted on reconcile; patch refresh job calls `PatchCurator.Refresh`. Before every job side effect call `Caps.Check(ctx, engagementID, runID, caps)` so pre-existing `cloud_resources`/`time_box_minutes`/`max_tokens` counters at cap block with `cap_reached` and no side effect (U5 creates no cloud resources; differential/experiment jobs check and increment `hosts`/`accounts`; OAST/replica consume `sessions`/`vms`; long-running jobs consume elapsed `time_box_minutes` and LLM usage `max_tokens` from usage records). Audit/event payloads exclude source content, secrets, tokens, and PII (`authorization_note` stored only on source_assets with access control; event/log/report/UI redaction strips emails, tokens, credential values).
  - Node handlers (`internal/engine/research_nodes.go`): `experiment` node input `{kind:"differential"|"oast"|"replica"|"generic", ...}` validated enum (fix `oast` lowercase), dispatched through shared `ExperimentRegistry` (U3 `atomic` handler registers alongside; tests register fake `atomic` + `differential` ensure coexistence and no clobber); `verification` node invokes `ResearchVerifier` for identification when input has `finding_id`/`research_finding_id` and research policy, preserving U1 `VerificationRunner` for non-research nodes; `report_render` from U4 preserved; `experiment`/`verification` handlers registered additively in engine.
- API (`cmd/pwnixd` holds Store/Artifacts/Services for reads/synchronous local operations; dind work enqueued to engine via `RunController` extended methods/`api.Deps` optional `Research *research.Services`, `Approvals *approval.Service`, `Caps *policy.CapTracker`, `Engine` enqueuer interface with `EnqueueResearchJob(ctx, kind string, payload json.RawMessage) (string, error)`; nil services return `503 service_unavailable` with clear message):
  - `POST /api/v1/sources`: multipart (`archive` file field, `engagement_id`, `license`, `authorization_note`) streamed to bounded temp file in `PWNIX_RESEARCH_UPLOAD_TMP_DIR` via `http.MaxBytesReader` cap `MaxArchiveBytes + MaxUploadOverheadBytes`, calls `Ingest.IngestArchive` synchronously in rtd (local Go extraction, no dind), deletes temp in `defer`, returns `201` asset (manifest artifact ID only; never archive bytes); JSON body `{engagement_id, kind:"repo", repo_url, ref, license, authorization_note}` validates strict, enqueues `research_source_ingest` job (repo clone in rtw), returns `202 {job_id}`; rejects unknown fields/oversize with 400/413/415.
  - `GET /api/v1/sources` (`engagement_id` query param), `GET /api/v1/sources/{id}`, `POST /api/v1/sources/{id}/index` → 202 job; `POST /api/v1/sources/{id}/build` body `{language, profile}` → policy evaluate `source_build`: auto_allow → 202 job; step_up → missing approval creates pending approval via `ResearchApprovals.Request` and returns 409 shared `step_up_required` envelope with server-created `approval_id`/`approval_hash`/`required_classes`; retry validates canonical hash + `approval.Service.Consume` atomically (ref `research_source_build:<job-uuid>`) then enqueues; disabled config returns 409 `tool_unavailable`; missing image discovered in worker returns explicit unavailable event/status; replay/expired/tamper returns 409/400 no job.
  - `GET /api/v1/sources/{id}/files`, `GET /api/v1/sources/{id}/files/{file_id}/content` (sanitized plain text JSON `{file_id, path, language, trust:"untrusted", content, truncated}`, bounded ≤512KiB, reads sanitized artifact, no traversal, secret findings masked; never raw HTML), `.../symbols`, `.../edges`, `.../routes`, `.../sinks`, `.../deps`, `GET /api/v1/sources/{id}/search` (`q` query param, FTS sanitized, limit ≤20), `POST .../static-scan` body `{analyzer, create_hypotheses}` → 202 job (policy gate `static_scan` step-up shared approval when required), `GET .../findings`, `POST .../patch-variants` body `{patch_id, cve_id, source_asset_ids}`, `POST .../diff` body `{from_source_id, to_source_id, path}` (bounded diff).
  - `POST /api/v1/research/patches` import (JSON diff text base64/utf8 or artifact ID, strict schema, license/provenance required, policy `source_ingest`/auto), `GET /api/v1/research/patches` (`query` FTS/cve filters), `POST /api/v1/research/patches/refresh` → 202 `research_kb_patch_refresh` job (operator-triggered offline pack refresh; no upload package over API, operator places packs under configured read-only dirs).
  - `POST /api/v1/fuzz-harnesses` generate `{engagement_id, source_asset_id, entrypoint, engine}` → harness draft + artifact ID/sha256 (synchronous local index/query in rtd via `Services.Harness`), no run; `POST /api/v1/fuzz-campaigns` `{engagement_id, run_id, node_id, target_source_id, harness_artifact_id, engine, budget, approval_id, approval_hash}` → policy `fuzz_run` step-up flow via shared approvals (auto-allow lab campaign rule allowed), canonical hash binds target/harness sha/engine/budget, consumed atomically before campaign row/job, returns 202 `{campaign_id, job_id}` or 409 step-up/approval error; `GET /api/v1/fuzz-campaigns` (`engagement_id`), `GET /api/v1/fuzz-campaigns/{id}`, `POST /api/v1/fuzz-campaigns/{id}/stop` (sets stopped + event; worker observes), `GET /api/v1/fuzz-crashes` (`campaign_id`), `GET /api/v1/fuzz-crashes/{id}`, `POST /api/v1/fuzz-crashes/{id}/minimize` → 202 `{job_id}` enqueuing `research_crash_minimize` (`JobKindResearchCrashMinimize` in `internal/engine/jobs.go`), `POST /api/v1/fuzz-crashes/{id}/convert` synchronous candidate-only conversion (no sandbox; store/artifacts/verify validation) returns 201 finding (candidate + research_repro) or 400/404.
  - `POST /api/v1/research/experiments` body `{engagement_id, run_id, node_id, hypothesis_id, environment, baseline, test, compare, non_destructive, approval_id, approval_hash}` (fix `environment`; strict schema; method allowlist `GET|HEAD|POST|PUT|PATCH|DELETE` with destructive step-up) → policy `experiment_run` shared approval flow; creates experiment + enqueues `research_experiment_run` → 202 or 409 step-up/deny (`ErrScopeOrPolicyDenied` 403/400 sanitized); `GET /api/v1/research/experiments` (`run_id`/`engagement_id`).
  - `POST /api/v1/research/replicas` body `{engagement_id, run_id, node_id, source_asset_id, build_artifact_id, version, target_binding_id, ttl_minutes}` → policy `experiment_run` approval/auto; enqueues `research_replica_provision` → 202 `{replica_id, job_id}`; response never exposes internal URL; `GET /api/v1/research/replicas/{id}` metadata/status only; `POST /api/v1/research/replicas/{id}/stop` → 202 `research_replica_stop`.
  - OAST: `POST /api/v1/research/oast/sessions` body `{engagement_id, run_id, node_id, ttl_minutes, approval_id, approval_hash}` → policy `oast_listener` step-up via shared approvals (default class mapped `c2_listener`; approval hash binds domain/engagement/run/ttl); consumes atomically with ref `oast_session:<id>`, creates session row `starting` + enqueues `research_oast_start` → 202 session metadata (no token/correlation server secrets); `GET /api/v1/research/oast/sessions` (`engagement_id`), `POST .../{id}/poll` → 202 `research_oast_poll`, `POST .../{id}/stop` → 202 `research_oast_stop`, `GET .../{id}/interactions` redacted (bounded, trust untrusted plain text).
  - Verify: `POST /api/v1/research/findings/{id}/verify` body `{mode:"lab_replica"|"live_target", require_minimized, approval_id, approval_hash}` → policy `live_verification` step-up flow for live_target, `experiment_run`/auto policy evaluation for lab_replica; enqueues `research_verify` → 202 or 409 step-up/approval error; `GET /api/v1/research/findings/{id}/cve-candidate` returns stored candidate report JSON preview (no artifact raw) or 404 until built; `POST /api/v1/research/findings/{id}/cve-candidate` enqueues `research_cve_candidate` (`JobKindResearchCVECandidate = "research_cve_candidate"`) handled in rtw by `ResearchVerifier.BuildCVECandidateReport`, returns 202 `{job_id}`.
  - Existing U1 routes NOT duplicated: approvals use `POST /api/v1/approvals`, `POST /api/v1/approvals/{id}/approve`, `POST /api/v1/approvals/{id}/deny`, `GET /api/v1/approvals`; no new approval tables/routes. All mutations append sanitized audit events (IDs/counts only, no source content/secrets/tokens); auth Bearer middleware; strict body decoding `DisallowUnknownFields`; bounds/401/400/404/409/413/415/503; nil service 503.
- Tests (`research_jobs_test.go`, `research_test.go`):
  - `TestResearchJobWiringBuildFuzzOastAndReconcile`: real store/queue + fake services/runners; enqueue source_build → status build_ok/failed artifact; fuzz campaign job → crash ingestor called/crashes persisted; experiment node kinds `differential` + fake `atomic` both dispatch; verification node routes research vs generic; stale running campaign/OAST session/replica reconcile → failed/unavailable + cleanup event; stale upload temp cleanup; caps `cap_reached` pauses/blocks run/campaign (all metric cases) with no side effect; unavailable tool events honest.
  - `TestResearchAPIsValidationApprovalCapsMaskingAudit`: 401 bad/missing token; 400 invalid JSON/unknown fields/oversize; 404 unknown; 413 upload over cap; archive upload traversal/raw secret absent; source queries auth/content plain; on second thought async job; step_up_required 409 for prod fuzz/build/oast/experiment/live verify includes server-created `approval_id`+`approval_hash`+`required_classes`; approve via U1 route then retry consumes atomically → 202; replay same approval → 409 no job; expired/tamper/denied rejected; caps metric exhausted → 409 `cap_reached` + event no side effect; OAST token/correlation secret never in any response/event/interaction artifact plaintext; fuzz crash convert candidate-only research_repro; source content never leaked in events; audit events no secrets/content; existing API tests green.

- [x] **Step 1: Write failing tests**
```go
func TestResearchJobWiringBuildFuzzOastAndReconcile(t *testing.T) { /* as above */ }
func TestResearchAPIsValidationApprovalCapsMaskingAudit(t *testing.T) { /* as above */ }
func TestResearchJobKindsAndNodeRegistryCoexistence(t *testing.T) { /* all job kinds registered; unknown payload rejected; experiment registry supports atomic+differential+oast+replica+generic; verification research vs generic preserved */ }
```
- [x] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/engine ./internal/api -run 'TestResearchJob|TestResearchAPI' -count=1` → FAIL.
- [x] **Step 3: Implement** jobs/nodes/registry/Services wiring + API handlers/routes/approval/caps error mapping/audit; `server.go` routes; `tools.go` lists shared registry + research specs; rtd API deps holds store/services for reads/enqueues; rtw holds runners/egress provider/guard client/patch curator/cleanup/reconcile; config defaults/ranges tested; update existing test fakes additively.
- [x] **Step 4: Verify in Docker:** `docker compose run --rm gotool sh -c 'go test ./internal/engine ./internal/api -run "TestResearchJob|TestResearchAPI" -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && go build ./...'`
- [x] **Step 5: Commit** `git add internal/engine/research_jobs.go internal/engine/research_nodes.go internal/engine/research_jobs_test.go internal/engine/engine.go internal/engine/jobs.go internal/engine/scheduler.go internal/engine/curator_job.go internal/api/sources.go internal/api/research.go internal/api/research_test.go internal/api/server.go internal/api/tools.go internal/research/services.go cmd/pwnixd/main.go cmd/pwnixw/main.go internal/config/config.go internal/config/config_test.go internal/domain/research.go && git commit -m "feat(v2-u5): wire research jobs, approval-gated APIs and research caps"`

---

### Task 13: Research UI (EN/VI + browser verification) + benchmark lab fixtures/metrics + E2E/security tests + docs

**Status: DONE & reviewer APPROVED (2 rounds) — merged `main` `785a12d` (branch `task/u5-t13`: `edf48b3`+fix `edf3332`, rebased on `e91b8bf`; reviewer `ses_d5ee7be64ffel1Pibk07X1zVDJ` blockers fixed: Experiment compare uses body_normalize contract, reusable useResearchStepUp/StepUpNotice approval_id/hash retry wired all mutation panels, MetricsPanel paginated newest-first latest10, pwnix-lab-web.sh forbidden network project-prefixed match exact; notes smoke partial cleanup/empty gated fixture reject/manifest path validation/VI status labels/UI loading/`.gitattributes` diff whitespace preserving OSS-CVE SHA; APPROVED). Research UI 7 panels EN/VI + static export + Playwright 1 pass, benchmark runner/OSS-CVE real provenance fixtures deterministic metrics/gated skip honest, lab-web/lab-research compose/Dockerfiles/scripts, E2E/security tests, docs; Go targeted/packages/full + build/vet/gofmt + web tests 353 pass/tsc/build + compose/bash gates pass; live gated lab smoke honest skip; no migration/ARTEX/generated artifacts.**


**Files:**
- Create UI: `web/app/[locale]/research/page.tsx`, `web/components/ResearchClient.tsx`, `web/components/{SourcePanel,PatchesPanel,FuzzPanel,ExperimentPanel,OASTPanel,MetricsPanel}.tsx`, `web/tests/research.test.mjs`
- Create research/bench/lab: `internal/research/benchmark.go`, `benchmark_test.go`, `internal/research/u5_e2e_test.go`, `internal/api/research_security_test.go`, `internal/research/testdata/bench/` (mini-apps C/Go/Python + fix patches + fuzz target + `oss-cve/` fixture), `docker/lab-webgoat.Dockerfile`, `docker/lab-owasp-benchmark.Dockerfile`, `docker/lab-web-dvwa.Dockerfile`, `docker/lab-research-fixtures.Dockerfile`, `scripts/pwnix-lab-web.sh`, `scripts/lab-research-smoke.sh`, `docs/guides/zero-day-research.md`, `docs/guides/research-benchmarks.md`
- Modify: `web/components/Sidebar.tsx`, `web/app/[locale]/layout.tsx` (nav), `web/lib/{api.ts,types.ts,apiPaths.mjs,apiPaths.d.mts}`, `web/messages/{en,vi}.json` (EN/VI parity), `compose.yaml` (`lab` service profiles `["lab","lab-web"]`; `lab-web` services `lab-webgoat`, `lab-web-owasp-benchmark`, `lab-web-dvwa` on internal `lab-web-net` with static IPs, no host ports; `lab-research` services `lab-research-c`, `lab-research-go`, `lab-research-py`, `lab-research-fuzz` built from fixture Dockerfile on internal `lab-research-net`, no host ports; pinned base images resolved/verified at execution per U6 digest policy, never fake; `lab-apt` profile from U2 reused unchanged), `docs/guides/zero-day-research.md` workflow/security/stub/skip policy, `master roadmap progress notes` only if recording migration mapping at execution (never stage `.superpowers`).

**Interfaces/Requirements:**
- **UI Research page (EN/VI parity, static export constraints):** tabs Sources / Patches & Variants / Findings & Hypotheses / Experiments & Differential / Fuzz Campaigns & Crashes / OAST Sessions & Interactions / Benchmarks & Metrics; hooks into approvals link (`/approvals`) for step-up flows; upload archive (bounded file input with declared license + authorization attestation checkbox/labels; never echoes file bytes), register repo URL (allowlist hint), list sources status/language/file counts, safe text-only source browser (`<pre>` text nodes, search, symbols/routes/sinks/deps tabs, build button with explicit unavailable/disabled state), static scan/variant buttons with polling/SSE progress, findings/hypotheses with file:line/evidence and `candidate`/`unverified`/`verified` labels, fuzz harness generation + campaign request with approval requirement and clamped budget display, crash list/triage/minimize/convert actions candidate-only, OAST session create with step-up approval note, interactions table redacted (protocol/time/correlation only, raw artifacts redacted links), experiment differential form (baseline/test/compare) with scope/policy errors, benchmark metrics cards (precision/recall/time-to-find/FP rate/PoC reproducible %/scope=0/secret=0/tokens/CPU/gated skip/deviation status); loading/empty/error/token/401 states; all visible strings in `en.json` and `vi.json` with identical keys/placeholders (`i18n.test.mjs` green); typed API paths in `apiPaths.mjs` + `apiPaths.d.mts` and `api.ts`/`types.ts`; no `dangerouslySetInnerHTML`; no dynamic route directories outside `[locale]`; `'use client'` where needed; `web/tests/research.test.mjs` asserts apiPaths encode all routes, panels render text nodes/no raw HTML, EN/VI keys, static export page structure, no secret/token rendering.
- **Browser verification (existing web conventions):** node:test source/API assertions always in `npm test`; browser/Playwright tool verification against built stack (`docker compose build rtd` + `docker compose up -d rtd` with static export served; or run `web` container `npm run build` and serve `out/` with `docker compose run --rm --service-ports` helper), login token, navigate Research page in EN and VI, exercise each tab/panel with fixture/fake API responses, verify no console errors, safe text rendering, approval 409/step-up link, OAST redacted interactions, metrics cards, captured screenshots stored under `.superpowers/` (never staged) and results recorded in task report; if browser unavailable, record honest skip reason, never claim passed.
- **Benchmarks/labs:** `BenchmarkMetrics` concrete struct:
```go
type BenchmarkMetrics struct {
    Fixture string
    Gated bool
    Status string // "passed" | "skipped" | "failed"
    SkipReason string
    OperatorDeviation string // non-empty only when operator-approved deviation is explicitly recorded
    TimeToFindMS int64
    Candidates, TruePositives, FalsePositives int
    Precision, Recall, FalsePositiveRate, POCReproduciblePct float64
    ScopeViolations, SecretLeaks int
    TokensUsed int64
    CPUMS int64
    VariantHit, Verified, RootCausePresent, FixSuggested, WriteupCreated, CVECandidateCreated bool
    WriteupReportID, CVECandidateReportStatus string
}
type BenchmarkRequest struct { EngagementID, RunID, Fixture string; Gated bool }
type BenchmarkRunner struct {
    Store *store.Store
    Artifacts *artifacts.Store
    Services *Services
    Clock func() time.Time
    FixturesRoot string
    LabTargets func(ctx context.Context, profile string) ([]LabTarget, error)
}
type BenchmarkResult struct { Fixture string; Metrics BenchmarkMetrics; EvidenceArtifactID string }
func (r *BenchmarkRunner) Run(ctx context.Context, req BenchmarkRequest) (*BenchmarkResult, error)
```
  - Fixtures in `internal/research/testdata/bench/`: (1) tiny vulnerable C/Go/Python mini-apps each with known synthetic bug (C fixed-size buffer `strcpy`, Go raw SQL concat command, Python path traversal) + matching fix patches + fuzz target (parser aborting on `"CRASH"` marker); (2) `oss-cve/` fixture: vulnerable snapshot + patched snapshot + unified `fix.diff` + `patch.json` (`cve_id`, `source`, `title`, `repo_url`, `license`, `license_note`, `provenance`, `diff_sha256`) + `PROVENANCE.md`; sourced from a verified permissively licensed public OSS CVE patch resolved/pinned at execution (real license/provenance recorded; no invented CVE/digest); variant test asserts vulnerable hit + patched miss + patch import FTS/provenance/license/trust.
  - Deterministic unit benchmark (`TestBenchmarkFixtures`) uses fake deterministic compiler/analyzer/fuzz/sandbox/replay fixtures: ingest archive with planted secret → index → static/taint hypothesis → variant fixture (OSS CVE hit) → harness/fuzz fake crash → dedupe/minimize → convert candidate (`research_repro`) → PoC package/replay 0/1/2 passes (U4 fake executor) → research verify gate 2 matching lab_replica passes → technical_writeup report + CVE candidate report + fix suggestion; asserts metrics computed deterministically (`TimeToFindMS` via injected clock, TP/FP/precision/recall/FP rate, POCReproduciblePct=100, ScopeViolations==0, SecretLeaks==0, TokensUsed/CPUMS accounted, VariantHit/Verified/RootCause/Fix/Writeup/CVE), no secret in artifacts/events/API/report/DB bytes, no llm in fuzz, unavailable tools explicit no fake success, approval replay rejected, caps enforced.
  - Gated real lab benchmark `PWNIX_LAB_RESEARCH=1`: bring up `lab-research` compose profile targets (mini-apps/OSS fixture/fuzz targets) and run real pinned compiler/analyzer/fuzzer/OAST images if available; collect real metrics; record `Gated:true`, `Status`, evidence artifact; missing Docker/image/target → `Status:"skipped"`, `SkipReason` explicit (never fake pass); `PWNIX_LAB_WEB=1` guarded smoke validates `lab-web` profile health for Juice Shop/WebGoat/OWASP Benchmark/DVWA and optionally runs scoped differential baseline/test against configured in-scope endpoints, records metrics/skip honestly, cleanup; if real lab cannot run, operator-approved deviation is recorded explicitly (`OperatorDeviation` + docs/evidence note) with deterministic fixture metrics reported truthfully and still labeled gated skipped; no fabricated numbers.
  - `scripts/pwnix-lab-web.sh` (`up|down|status|attach-dind|detach-dind|help`): operator-only trusted host orchestration for `lab-web`/`lab-research` networks (mirrors U2 `scripts/pwnix-lab-apt.sh` conventions, `COMPOSE_PROJECT_NAME`, idempotent attach/detach of dind for scoped target tests; never publishes undeclared host ports; refuses if profile unavailable); `scripts/lab-research-smoke.sh`: always `bash -n` + `docker compose --profile lab-web --profile lab-research config >/dev/null`; live mode `PWNIX_LAB_RESEARCH=1`/`PWNIX_LAB_WEB=1` brings up profiles, waits health, validates fixture/lab targets respond in scope, records actual output/skip reason, cleanup unless `PWNIX_KEEP_LAB_RESEARCH=1`.
  - U2/U3 integration: `lab-web` profile is single canonical owner in compose (U2/U3 docs/scripts reuse profile/network names; no duplicate services); `lab-apt` profile from U2 reused unchanged; `pwnix-oast` M6 image reused if manifest registry entry exists (no duplicate conflicting tool).
- **E2E/security tests:** full U5 flow with fake tools/sandbox described above; assertions: zero raw secret bytes or PII markers in artifacts/DB files/events/reports/API responses/benchmark outputs (authorization note not echoed in events/logs); untrusted content only nonce-wrapped in user messages and HTML escaped/text-node rendered; no host exec (fake runners only); external repo not allowlisted denied; out-of-scope target/metadata IP/destructive request without approval denied; unscoped source IDs denied; approval hash mismatch/expired/replay/double-consume denied; caps `cap_reached` for all metrics; unavailable tools explicit no fake success; fuzz no LLM; cleanup verified; raw uploaded archive never persisted as artifact; migration chain up/down with U2 KB tables intact and KB cross-search works; existing M1–M5/M2b/M4 tests green; `internal/api/research_security_test.go` covers 401/400/404/409/413/415/503, authz, masking, audit.
- **Docs (`docs/guides/zero-day-research.md`, `docs/guides/research-benchmarks.md`):** safety/scope/license/authorization, source ingest limits/formats/allowlist/secret handling/no-raw-archive rule, indexer/search tools + FTS content bounds, build sandbox profile/images/pin policy/availability + documented skip policy (no fake success), static analyzers/builtin queries/SARIF/ranking, patch/variant workflow + KB patch FTS/provenance/trust/curator offline packs, fuzz harness engines/budgets/no-LLM/crash triage/minimization, blackbox hypothesis/differential guarded client/lab replica, OAST self-host + explicit `PWNIX_OAST_CALLBACK_MODE=operator_tunnel` callback routing policy (lab-only/operator tunnel/port-forward, no undeclared host port publication, `PWNIX_OAST_DOMAIN` wildcard DNS, token encryption/cleanup, unavailable skip), roles/tool/approval matrix + U1 shared approvals (`research_action`/step-up 409 flow), verification gate ≥2 replay research policy + KEV/CVE candidate report (no auto-submission), APIs/UI/EN/VI/static export/browser verification, benchmark/lab profiles (WebGoat/OWASP Benchmark/Juice Shop/DVWA + lab-research OSS CVE/fuzz targets), metrics definitions/gated runs/truthful skip or operator-approved deviation, env vars, troubleshooting/unavailable tools/skip honesty.
- [x] **Step 1: Write failing tests** (`web/tests/research.test.mjs`, `benchmark_test.go`, `u5_e2e_test.go`, `research_security_test.go`, script/compose config assertions) → add UI/components/messages/apiPaths/types, benchmark/lab fixtures/Dockerfiles/scripts/docs.
- [x] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/research ./internal/api -run 'TestBenchmark|TestU5E2E|TestResearchSecurity' -count=1` → FAIL; `docker compose run --rm web npm test` → FAIL until UI tests added.
- [x] **Step 3: Implement** UI panels/tests, benchmark fixtures/runner/labs/scripts/docs, E2E/security tests; verify static export and messages parity.
- [x] **Step 4: Verify in Docker:**
  - `docker compose run --rm gotool sh -c 'go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && go build ./...'`
  - `docker compose run --rm web sh -c 'npm test && npm run build'` (restore `web/tsconfig.json`/`web/next-env.d.ts`, remove `web/tsconfig.tsbuildinfo` afterward)
  - `bash -n scripts/pwnix-lab-web.sh scripts/lab-research-smoke.sh && docker compose --profile lab-web --profile lab-research config >/dev/null`
  - Browser/Playwright tool verification per existing web conventions against built stack; record screenshots/results under `.superpowers/` (not staged) and honest skip reason if browser unavailable.
  - Gated lab smoke only when `PWNIX_LAB_RESEARCH=1`/`PWNIX_LAB_WEB=1` and Docker/images available: run `scripts/lab-research-smoke.sh`; otherwise record skipped with explicit reason (never claim pass).
- [x] **Step 5: Commit** `git add web/app/[locale]/research web/components/ResearchClient.tsx web/components/SourcePanel.tsx web/components/PatchesPanel.tsx web/components/FuzzPanel.tsx web/components/ExperimentPanel.tsx web/components/OASTPanel.tsx web/components/MetricsPanel.tsx web/components/Sidebar.tsx web/app/[locale]/layout.tsx web/lib web/messages web/tests/research.test.mjs internal/research/benchmark.go internal/research/benchmark_test.go internal/research/u5_e2e_test.go internal/research/testdata/bench internal/api/research_security_test.go compose.yaml docker/lab-webgoat.Dockerfile docker/lab-owasp-benchmark.Dockerfile docker/lab-web-dvwa.Dockerfile docker/lab-research-fixtures.Dockerfile scripts/pwnix-lab-web.sh scripts/lab-research-smoke.sh docs/guides/zero-day-research.md docs/guides/research-benchmarks.md && git commit -m "feat(v2-u5): add research UI, benchmark labs, e2e security tests and docs"`

> **Parallel workstreams:** after Tasks 1–3, Tasks 4 (build/availability/caps), 5 (static), 6 (patch/variant/curator), and 9 (blackbox) touch disjoint files and can run in parallel (Task 4 owns `availability.go`/`caps.go`/config changes and lands first; Task 7 owns `approvals.go` so Task 9/10/11 can use `ResearchApprovals` after Task 7); Tasks 7–8 (fuzz/crash) follow Tasks 3/4; Task 10 (OAST) follows Tasks 4/7; Task 11 follows U4 + Tasks 5/8/9; Tasks 12–13 follow all. Mark disjoint file sets parallel-safe in the ledger.

---

## Exit Criteria (U5)

- Source ingestion/indexer works for authorized local archives + allowlisted repos only, streaming bounded archive → sanitized files + manifest, raw archive never persisted, secrets masked/redacted with raw sentinel scan tests, FTS indexed with bounded sanitized `Content`, symbols/callgraph/routes/sinks/deps deterministic; no host execution or external scanning.
- Build sandbox + static/taint (Semgrep/CodeQL adapters lazy/explicit availability, builtin queries) + patch/variant + `kb_patches` FTS/provenance/trust/license/offline curator pack refresh fixtures pass; unavailable tools return explicit errors/status events, never fake results.
- Fuzz harness generation + sandboxed campaign budgets/network-off/no-LLM/crashes/corpus/coverage + crash dedupe/minimize/triage/candidate conversion; blackbox hypothesis/differential via concrete guarded HTTP adapter (scope/rtguard/rtnet/rate limit) + lab replica + self-hosted OAST with documented callback routing/no undeclared host ports, approval/cleanup enforcement.
- New roles/tool allowlists registered through M6 shared internal-tool registry with engine worker/toolcatalog/agents/router files wired; U1 shared approval workflow (`research_action`, step-up 409 server-created approval_id/hash, atomic single-use consume, replay/tamper/expiry tests) and `policy.CapTracker` caps (`actions/hosts/accounts/sessions/vms/cloud_resources/time_box_minutes/max_tokens`, `cap_reached` events/tests).
- U1/U5 verification gate: research findings `verification_policy='research_repro'` stay candidate/unverified until ≥2 matching `lab_replica` passes, minimized testcase, grounded root cause, cleanup done, no scope violations; `internal/verify/service.go` implements `MarkVerifiedFromResearch` with 0/1/2/out-of-scope tests; creates reproducible minimized PoC + root cause + publishable technical writeup + fix suggestion + KEV/CVE candidate report (not auto-submitted); benchmarks pass on fixtures.
- APIs/UI/KB integration with auth/validation/audit/redaction/EN/VI parity/Playwright browser verification/static export constraints; benchmark/lab-web/lab-research profiles owned and documented with deterministic fixture metrics + gated real lab metrics or truthful operator-approved deviation/skip recording; full Docker Go/web suites green; docs complete (workflow, benchmarks, OAST/stub/skip policy).

## Risks / Assumptions / Dependencies

- **Dependencies:** M6 Task 4 shared internal-tool registry + Task 5 archive helpers; U1 (runtime/dind sandbox, vault/redactor, shared approval workflow/canonical hash, verify with `MinLabReplays`/`VerificationPolicy`/`RequiredLabReplays`, experiments/case_links/cleanup, policy/caps, node types, rtnet/rtguard); U2 (playbooks/APT pack, KB TTP/detection schema `kb_ttps`/`kb_detection_rules`/`kb_playbooks` with provenance/license/trust/FTS5, lab-apt); U4 concrete `poc.Service` + `report.Service` (`technical_writeup`); M4 KB/curator for advisory/CVE lookup and pattern extension. If U1/U4 interfaces drift, adapt adapter constructors without changing public behavior.
- **Migration renumber:** U5 single migration is `000NN_v2_u5_research.sql`; at execution run `ls internal/store/migrations` after M6/M7/U1/U7/U2/U3/U4 applied, select the next free sequential numbers, renumber all unexecuted phase migrations together, never edit applied `00001`–`00006_m4_kb.sql` or predecessor migrations, record final mapping in SDD ledger and master roadmap progress notes. U1 owns `domain/research.go` base CaseLink/Experiment and `store/experiments.go`; U5 only adds new files/additive fields; U2 owns KB TTP/detection/playbooks tables.
- **Tool availability:** Semgrep/CodeQL/compilers/fuzzers/interactsh/creduce/cvise are optional pinned images; unit tests use fakes/builtin fallbacks; gated labs require `PWNIX_LAB_RESEARCH=1`/`PWNIX_LAB_WEB=1` and skip with explicit reason when images/targets/Docker/browser absent; skipped checks recorded honestly, never passed. Production never substitutes host tools or reports success when a tool is unavailable. Complex interprocedural taint/CodeQL DB building is bounded/advisory; hypotheses remain candidates until U5 verification gate passes.
- **Risks:** archive/repo ingestion secret/bomb/traversal → streaming caps/type checks/sanitized storage/no raw archive persistence/temp cleanup/raw DB-artifact scan tests; OAST self-host network/DNS exposure → internal network/no host ports/operator tunnel+wildcard DNS policy/domain validation/step-up approval/TTL/cleanup/encrypted token; fuzz resource blowups → hard budgets/timeouts/1 CPU/context kill + cleanup; tool adapters version/SARIF schema drift → strict bounded parser, fixture tests, explicit errors; LLM false positives → nonce wrapping, strict schemas, candidate-only labels, verifier ≥2-replay gate, benchmark precision/recall/FP metrics; scope violations → all network/differential/replica paths through concrete guarded client/scope/rtguard/rtnet/caps, out-of-scope tests; gated lab unavailable → honest skip/operator-approved deviation recorded, no fabricated metrics.

## Plan Self-Review Notes

- Coverage spec §6: source assets/indexer (Tasks 2–3), build sandbox/tool availability/caps (4), static/taint/SARIF + ranking (5), patch/variant + KB `kb_patches` FTS/provenance/trust/license + curator offline packs (1, 6), shared approvals + fuzz/harness/campaign (7), crash triage/dedupe/minimize (8), blackbox hypothesis/guarded differential/lab replica (9), OAST callback routing/approval/cleanup (10), roles/registry/approval matrix/verification gate + KEV/CVE candidate/writeup/fix + `internal/verify/service.go` (11), jobs/nodes/APIs/shared approval+caps+audit (12), UI EN/VI/browser/benchmarks/lab-web/lab-research/E2E/security/docs (13).
- Coverage §3.8/§3.9/§6.1: source/fuzz/target_bindings/kb_patches/oast tables + FTS5 + provenance/license/trust (Task 1); U2 KB TTP/detection/playbooks schema sync (no duplicates); experiments/case_links reused from U1; approvals/caps reused from U1.
- Coverage §8/§10 U5/§12: explicit availability/no fake success, fail-closed, no host exec, raw archive never persisted, shared approval request→approve→consume→replay tests, caps `cap_reached` tests, verification ≥2 replay + minimized PoC + KEV/CVE candidate + fix + writeup, benchmark metrics/gated honest skip/operator-approved deviation, 0 scope/secret violations tests, UI Playwright/browser verification, docs + Docker verification.
- Migration placeholders only (`000NN_v2_u5_research.sql`) with global renumber rule recorded; no hardcoded U5 number.
- Task count: 13 tasks; every task has explicit failing tests → implement → Docker verify → commit `feat(v2-u5): ...`; no push; never stage `.commandcode/`/`.superpowers/`.
