# Pwnix V2 U7 - Trajectory Capture, Knowledge Lake & Teacher-Student Dataset Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Capture every observable LLM execution and harness artifact into a redacted, encrypted knowledge lake; compute verified reward labels; export SFT/DPO/RL datasets and provide an RL environment so teacher DeepSeek V4.1 Flash 1214 traces can train a specialized cyber agent model.

**Architecture:** Add `internal/trajectory` (capture + encrypted blob store + trajectory/reward assembly), `internal/knowledge` (FTS5 knowledge items), `cmd/pwnixexport` (dataset exporter), and `internal/rlenv` (reset/step/reward lab environment). Hook capture at `gateway.Client.Call` and extend providers to surface reasoning_content. All capture is redacted via `vault.Redactor` and encrypted at rest; new placeholder migration `000NN_v2_trajectory_knowledge.sql` (renumbered at execution per global rule). Artifact-ref columns for U6 retention/certification: `llm_calls.request_artifact_id/response_artifact_id/reasoning_artifact_id`, `trajectory_steps.content_artifact_id/reasoning_artifact_id`, `knowledge_items.content_artifact_id`, `dataset_exports.manifest_artifact_id`; encrypted blob store layout is `PWNIX_DATA_DIR/blobs/objects/<sha256>` (0600 files, 0700 dirs, header `RTENC1` + nonce + AES-256-GCM ciphertext, plaintext sha256 filename) and dataset manifests are stored as encrypted blobs referenced by `manifest_artifact_id`; U6 Task 3/8/10/12 must include these tables/columns/blob layout in artifact-reference, backup/restore, security scan, metrics and certification checks.

**Tech Stack:** Go 1.26 stdlib + existing deps, SQLite WAL + FTS5, AES-256-GCM via `internal/secrets`, gzip JSONL, Docker/dind/QEMU labs.

**Spec:** `docs/superpowers/specs/2026-12-17-pwnix-training-knowledge-addendum.md`

## Global Constraints

- **GLOBAL MANDATORY — Tor-only Internet target egress (operator decision 2026-12-24):** every request to any Internet target or victim (HTTP/HTTPS/TCP/UDP/DNS, browser/scanners/recon/web/cloud/OSINT/partner/remote APIs, repo clone/fetch, OAST/notifications to Internet targets, PoC/replay, all engagements/roles/tools/jobs/APIs — NOT opt-in and NOT limited to anonymous/partner engagements) MUST use the Tor proxy chain (Tor SOCKS5 + DNS-over-Tor via the single shared `rtguard`/Tor egress guard). Direct dial/resolver, IPv6, system DNS, host networking, or any route bypassing Tor are forbidden. If Tor is unavailable/unbootstrapped/unhealthy/control or proxy fails/circuit fails, fail closed immediately with structured `tor_unavailable` (bounded Tor-only retries exhausted = terminal); NEVER retry/fallback over the real IP or direct connection. Real IP never enters logs/events/artifacts/approvals/reports/prompts/DB (Tor exit fingerprint hash only). Only explicitly private/internal local lab segments in operator policy are exempt; public/Internet resolution forces Tor. Tests/probes must prove the direct dialer/resolver is never called and Tor loss fails closed; if Tor egress is not wired yet for any path, Internet-target requests must fail closed `tor_unavailable` until wired. Full policy: `docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`.

- 100% Docker: all Go/test/web commands via `docker compose run --rm gotool ...` / `docker compose run --rm web ...`; never host go/node/npm.
- **Migrations:** use placeholder filename `000NN_v2_trajectory_knowledge.sql` only; never hardcode migration numbers. Applied migrations today are `00001`–`00006_m4_kb.sql`; never modify applied migrations. At execution time run `ls internal/store/migrations`, choose the next free sequential numbers after ALL applied migrations, and renumber all unexecuted phase migrations together in roadmap order M6 → M7 → U1 → U7 → U2 → U3 → U4 → U5 → U8 → U6; record the final mapping in the SDD ledger and master roadmap progress notes. (Roadmap order: U7 runs after U1, before U2.)
- Go 1.26, module `pwnix`, `CGO_ENABLED=0`; SQLite WAL; goose migrations (`-- +goose Up/Down`); UTC layout `2006-01-02T15:04:05.000000000Z`; UUID IDs; AES-256-GCM.
- Secrets (provider keys, auth token, credential plaintext, cookies/passwords/PII patterns) must be redacted **before** any DB row/blob/export write; vault.Redactor + patterns always-on; capture never logs secrets; no provider keys in dataset. No plaintext secret bytes in DB or encrypted blobs; tests scan raw DB and blob files.
- Capture is best-effort: capture errors are ignored/logged via existing structured logger where available and do NOT fail the LLM call/run; redaction failure or nil redactor fails closed (drop/skip blob, never write raw).
- Capture default `off`; `metadata|full` for lab/engagement opt-in. Reasoning/thinking only stored if provider returns it (`reasoning_available=false` otherwise).
- Encrypted blob store layout: `PWNIX_DATA_DIR/blobs/objects/<sha256>` (0600 files, 0700 dirs; header `RTENC1` + nonce + ciphertext; plaintext sha256 in filename); dataset export manifests are stored as encrypted blobs in the same store and referenced by `dataset_exports.manifest_artifact_id`.
- Artifact-ref tables U6 must cover: `llm_calls.request_artifact_id/response_artifact_id/reasoning_artifact_id`, `trajectory_steps.content_artifact_id/reasoning_artifact_id`, `knowledge_items.content_artifact_id`, `dataset_exports.manifest_artifact_id`, plus the datasets encrypted blob store layout above; document same in guide.
- Keep existing tests green; commit per task, no push; never stage `.commandcode/taste/taste.md` or `.superpowers/`.
- Provider key stays in SQLite encrypted provider profile; teacher model = `cmd/deepseek/deepseek-v4.1-flash` via DB profile; credentials never emitted in logs/summary/datasets.

## File Structure

| File | Responsibility |
|---|---|
| `internal/providers/types.go`, `openai_chat.go`, `anthropic.go`, `openai_responses.go` | Reasoning delta stream support |
| `internal/domain/trajectory.go`, `knowledge.go` | Capture/trajectory/knowledge/export/reward types |
| `internal/store/migrations/000NN_v2_trajectory_knowledge.sql` | llm_calls/trajectories/steps/rewards/knowledge/export tables + FTS5 + artifact-ref columns (placeholder; renumber at execution) |
| `internal/store/trajectory.go`, `knowledge.go` | Store CRUD + FTS |
| `internal/trajectory/blobstore.go`, `capture.go`, `assembly.go`, `rewards.go`, `redact.go` | Encrypted blob store (`PWNIX_DATA_DIR/blobs/objects/<sha256>`), capture service, trajectory assembly, rewards, sanitization |
| `internal/gateway/gateway.go` | Capture hook + CallRequest.PromptVersion + reasoning aggregation |
| `internal/agents/agents.go` | Prompt version constant propagated into CallRequest |
| `internal/knowledge/service.go` | Knowledge lake ingest/search |
| `cmd/pwnixexport/main.go` | Dataset exporter CLI (sft/dpo/rl/raw JSONL.gz + manifest; manifest stored as encrypted blob via `dataset_exports.manifest_artifact_id`) |
| `internal/rlenv/env.go`, `reward.go`, `lab_reset_compose.go` | RL environment reset/step/reward + compose resetter |
| `internal/config/config.go`, `cmd/pwnixw/main.go`, `cmd/pwnixd/main.go`, `internal/api/engagements.go`, `internal/api/providers.go` | Trace config, engagement trace_capture_mode, rtw/rtd wiring, provider probe endpoint |
| `web/components/ProvidersClient.tsx`, `web/messages/en.json`, `web/messages/vi.json`, `web/tests/providers-probe.test.mjs`, `web/e2e/providers-probe.spec.ts` | Provider probe UI rendering capability report, EN/VI parity, browser verification |
| `docs/guides/training-data-pipeline.md` | Dataset schema, artifact refs/blob layout for U6, + teacher/student training/eval guide |

---

### Task 1: Provider reasoning capture

**Files:**
- Modify: `internal/providers/types.go`, `internal/providers/openai_chat.go`, `internal/providers/anthropic.go`, `internal/providers/openai_responses.go`
- Test: `internal/providers/reasoning_test.go`

**Interfaces:**
- `StreamEventType` adds `EventReasoningDelta StreamEventType = "reasoning_delta"`; reuse existing `StreamEvent.Text` payload with `Type: EventReasoningDelta` (`StreamEvent{Type: EventReasoningDelta, Text: delta}`); no new `Reasoning` field on `StreamEvent`.
- OpenAI chat SSE chunk delta adds `ReasoningContent string \`json:"reasoning_content"\`` and `Reasoning string \`json:"reasoning"\``; emit EventReasoningDelta before/alongside content in arrival order.
- Anthropic: on `content_block_delta` with `delta.type=="thinking_delta"` emit EventReasoningDelta with `delta.thinking` (extend wire delta struct). OpenAI Responses: capture `response.reasoning_summary_text.delta` / `reasoning_text.delta` delta content as EventReasoningDelta when present.

- [ ] **Step 1: Write failing tests** (`internal/providers/reasoning_test.go`)
```go
func TestOpenAIChatEmitsReasoningDeltas(t *testing.T) {
    /* SSE: delta.reasoning_content "think1"; delta.content "hello"; delta.reasoning "think2"; [DONE]
       collect events -> reasoning "think1think2" (EventReasoningDelta), text "hello" (EventTextDelta), EventDone */
}
func TestAnthropicThinkingDeltaEmitted(t *testing.T) {
    /* content_block_delta delta.type=thinking_delta delta.thinking="plan" -> EventReasoningDelta with Text "plan" */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/providers -run 'TestOpenAIChatEmitsReasoning|TestAnthropicThinking' -count=1` → FAIL.
- [ ] **Step 3: Implement** field parsing and EventReasoningDelta emission; ensure existing content/tool-call tests unchanged. Update `finish()` EventDone StopReason propagation if not already present (Task 8 fix adds StopReason; keep).
- [ ] **Step 4: Run tests/vet/gofmt in Docker.**
  - Verify: `docker compose run --rm gotool go test ./internal/providers -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [ ] **Step 5: Commit** `git add internal/providers && git commit -m "feat(v2): capture reasoning deltas from provider streams"`

---

### Task 2: Trajectory/knowledge schema + domain/store (migration `000NN_v2_trajectory_knowledge.sql`)

**Files:**
- Create: `internal/domain/trajectory.go`, `internal/domain/knowledge.go`, `internal/store/migrations/000NN_v2_trajectory_knowledge.sql`, `internal/store/trajectory.go`, `internal/store/knowledge.go`
- Modify: `internal/domain/engagement.go`, `internal/store/engagements.go` (add `trace_capture_mode` field + default `off`, values `off|metadata|full` validated)
- Test: `internal/store/v2_trajectory_test.go`

**Interfaces:**
- `domain.TraceCaptureMode` (`off|metadata|full`), `domain.Trajectory`, `TrajectoryStep` (+ `ContentArtifactID`, `ReasoningArtifactID`), `TrajectoryReward`, `LLMCall` (+ `RequestArtifactID`, `ResponseArtifactID`, `ReasoningArtifactID`, `Kind string` `chat|probe`), `KnowledgeItem` (+ `ContentArtifactID`), `DatasetExport` (+ `ManifestArtifactID`).
- Artifact-reference columns contract (for U6 retention/backup/security/certification): `llm_calls.request_artifact_id`, `llm_calls.response_artifact_id`, `llm_calls.reasoning_artifact_id`, `trajectory_steps.content_artifact_id`, `trajectory_steps.reasoning_artifact_id`, `knowledge_items.content_artifact_id`, `dataset_exports.manifest_artifact_id`; blob layout `PWNIX_DATA_DIR/blobs/objects/<sha256>` (see Architecture/Global Constraints); U6 must cover every column/table/blob path.
- Store: `CreateLLMCall/ListLLMCallsByTrajectory`, `CreateTrajectory/GetTrajectory/ListTrajectoriesByRun/UpdateTrajectoryOutcome`, `CreateTrajectoryStep/ListTrajectorySteps`, `CreateTrajectoryReward/ListTrajectoryRewards`, `CreateKnowledgeItem/GetKnowledgeItem/SearchKnowledgeItemsFTS(ctx, query string, limit int)`, `CreateDatasetExport/ListDatasetExports`.

- [ ] **Step 1: Write failing tests**
```go
func TestTrajectoryCaptureRoundTripAndFTS(t *testing.T) {
    /* store.Open temp DB; CreateTrajectory -> CreateTrajectoryStep -> CreateTrajectoryReward;
       CreateKnowledgeItem(kind=kb_ttp,title="Kerberoasting",content_artifact_id="b1",provenance_json,license_note,trust=derived,version=1);
       SearchKnowledgeItemsFTS("Kerberoast",5) returns item; engagement trace_capture_mode default off, full persists after update. */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/domain ./internal/store -run 'TestTrajectoryCaptureRoundTrip' -count=1` → FAIL.
- [ ] **Step 3: Implement** migration `000NN_v2_trajectory_knowledge.sql` with explicit `-- +goose Up/Down`: tables per addendum §3 (`llm_calls` incl. `kind`, `request_artifact_id`, `response_artifact_id`, `reasoning_artifact_id`; `trajectories`; `trajectory_steps` incl. `content_artifact_id`, `reasoning_artifact_id`; `trajectory_rewards`; `knowledge_items` incl. `content_artifact_id`; `dataset_exports` incl. `manifest_artifact_id`) + indexes + FTS5 virtual table `knowledge_items_fts(title, provenance_json, content)` synced by service-managed sync (store writes in transaction; no triggers drift) — U6 artifact-reference list must match these exact columns/blob layout; `ALTER TABLE engagements ADD COLUMN trace_capture_mode TEXT NOT NULL DEFAULT 'off'`. Store CRUD validates enums/JSON, timestamps; FTS query uses `MATCH` with sanitized query (strip quotes/operators, empty -> empty); update engagement read/write for trace_capture_mode; tests assert artifact-ref columns round-trip and `dataset_exports.manifest_artifact_id` is stored/listed.
- [ ] **Step 4: Run tests/vet/gofmt in Docker.**
  - Verify: `docker compose run --rm gotool go test ./internal/domain ./internal/store -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [ ] **Step 5: Commit** `git add internal/domain/trajectory.go internal/domain/knowledge.go internal/domain/engagement.go internal/store/migrations/000NN_v2_trajectory_knowledge.sql internal/store/trajectory.go internal/store/knowledge.go internal/store/engagements.go internal/store/v2_trajectory_test.go && git commit -m "feat(v2): add trajectory capture and knowledge lake schema"`

---

### Task 3: Encrypted blob store + redaction capture primitives

**Files:**
- Create: `internal/trajectory/blobstore.go`, `internal/trajectory/blobstore_test.go`, `internal/trajectory/redact.go`, `internal/trajectory/redact_test.go`

**Interfaces:**
- `type BlobRef struct{ ID, SHA256, MediaType string; Size int; Truncated bool }`; `type BlobStore struct{ Dir string; Sealer *secrets.Sealer; MaxBytes int64 }`; `Put(ctx, data []byte, mediaType string) (BlobRef, error)` writes AES-256-GCM encrypted content-addressed file at `Dir/objects/<sha256>` (0600, dir 0700; header `RTENC1` + nonce + ciphertext; plaintext hash in filename; dedupe by hash; if input exceeds `MaxBytes` (default 2MiB, `MaxBytes <= 0` = 2MiB) truncate to `MaxBytes`, append marker `\n[TRUNCATED]`, set `Truncated=true` and `Size=len(stored plaintext)`); `Get(ctx, id string) ([]byte, error)` validates id hex; `Delete(id string) error`; never logs content. Tests assert full `PWNIX_DATA_DIR/blobs/objects/<sha256>` layout under configured Dir.
- `func SanitizeForCapture(redactor *vault.Redactor, data []byte) ([]byte, error)`; `var ErrRedactorRequired`: requires non-nil `redactor` (fail closed); runs `redactor.RedactBytes` then explicit PII patterns: emails `[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`, cookie header values (`(?im)^(set-cookie|cookie):.*$`), and supplemental `password=`, `Authorization:` patterns; does NOT scrub IPv4/target IPs (needed for training); then caps output with truncation marker (same max as caller). Returns redacted bytes or error; callers drop/skip write and never write raw on error.

- [ ] **Step 1: Write failing tests**
```go
func TestBlobStoreEncryptedAtRestAndRoundTrip(t *testing.T) {
    sealer, _ := secrets.New(bytes.Repeat([]byte{3}, 32))
    bs := &trajectory.BlobStore{Dir: t.TempDir(), Sealer: sealer, MaxBytes: 1024}
    ref, err := bs.Put(ctx, []byte("secret like text"), "text/plain")
    require.NoError(t, err)
    raw, _ := os.ReadFile(filepath.Join(bs.Dir, "objects", ref.SHA256))
    require.NotContains(t, string(raw), "secret like text")
    got, err := bs.Get(ctx, ref.ID); require.NoError(t, err); require.Equal(t, "secret like text", string(got))
    /* oversized input truncated with [TRUNCATED], Truncated=true; layout Dir/objects/<sha256> files 0600/dirs 0700 */
}
func TestSanitizeForCaptureRedactsSecrets(t *testing.T) {
    r := vault.NewRedactor(); r.AddSecret("Sup3rSecret!")
    out, err := trajectory.SanitizeForCapture(r, []byte("Authorization: Bearer sk-1234567890abcdef\npw=Sup3rSecret!\nmail a@b.com\nSet-Cookie: sid=abc"))
    require.NoError(t, err)
    require.NotContains(t, string(out), "sk-1234567890abcdef"); require.NotContains(t, string(out), "Sup3rSecret!")
    require.NotContains(t, string(out), "a@b.com"); require.Contains(t, string(out), "[REDACTED]")
    _, err = trajectory.SanitizeForCapture(nil, []byte("x")); require.ErrorIs(t, err, trajectory.ErrRedactorRequired)
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/trajectory -run 'TestBlobStore|TestSanitizeForCapture' -count=1` → FAIL.
- [ ] **Step 3: Implement** blobstore.go/redact.go; use `crypto/rand` nonce (or sealer nonce), `crypto/sha256`, `secrets.Sealer.Seal/Open`; header `RTENC1` + sealed bytes; directory/file modes 0700/0600; never log content; tests verify no raw secret bytes in encrypted file and nil redactor fail-closed.
- [ ] **Step 4: Run tests/vet/gofmt in Docker.**
  - Verify: `docker compose run --rm gotool go test ./internal/trajectory -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [ ] **Step 5: Commit** `git add internal/trajectory/blobstore.go internal/trajectory/redact.go internal/trajectory/blobstore_test.go internal/trajectory/redact_test.go && git commit -m "feat(v2): add encrypted capture blob store and sanitization"`

---

### Task 4: Gateway + agents instrumentation (capture all LLM calls)

**Files:**
- Create/modify: `internal/gateway/gateway.go`, `internal/gateway/capture_test.go`
- Modify: `internal/agents/agents.go` (add `PromptSchemaVersion = "u7-v1"` and set `CallRequest.PromptVersion = PromptSchemaVersion` in `callModel`), `internal/agents/agents_test.go` (prompt version propagation assertion)
- Create: `internal/trajectory/capture.go` (CaptureService implementing gateway.Capturer), `internal/trajectory/capture_test.go`

**Interfaces:**
- `gateway.CallRequest` adds `PromptVersion string`.
- `gateway.CallCapture` struct: `RunID, NodeID, AgentRole, PromptVersion, ProviderProfileID, Protocol, Model string; Attempt int; System string; Messages []providers.Message; Tools []providers.ToolSpec; MaxTokens int; Temperature *float64; ResponseText string; ToolCalls []providers.ToolCall; ReasoningText string; StopReason string; Usage providers.Usage; Error string; LatencyMS int; ProviderRequestID string; ReasoningAvailable bool`.
- `type Capturer interface{ CaptureCall(ctx context.Context, rec CallCapture) error }`; `Client` adds field `Capturer Capturer`; in `Call`, for each attempt build `CallCapture` (request from req.Req, response after consume: text, toolCalls, reasoning, usage, stop reason, error; latency; attempt index) and invoke Capturer with `context.WithoutCancel` + 2s timeout; capture errors are ignored best-effort (returned errors from Capturer never affect the LLM call result and never leak into response/errors); `consumeStream` aggregates EventReasoningDelta into `reasoning strings.Builder`, sets `reasoningAvailable=true` if any reasoning delta.
- `trajectory.CaptureService{Store *store.Store; Blobs *BlobStore; Redactor *vault.Redactor; Now func() time.Time; Mode func(ctx, engagementID string) domain.TraceCaptureMode}`; `CaptureCall(ctx, rec gateway.CallCapture) error`: lookup engagement via run_id (store.GetRun) to resolve engagement/mode; if mode off → return nil; redact request/response/reasoning via `SanitizeForCapture` (nil redactor or sanitize error -> drop/skip write and return error, never raw); `metadata` mode stores only redacted metadata/hashes/usage/stop_reason/error in `llm_calls` with empty `*_artifact_id` columns and writes no content blobs; `full` mode writes redacted decoded blobs (request/response/reasoning) via BlobStore and sets `llm_calls.request_artifact_id/response_artifact_id/reasoning_artifact_id`; create `llm_calls` row (`kind='chat'`) + `trajectory_steps` rows for each role present in this call in order (one row each for `system`, `user`, `assistant`, `tool_result` with seq and `content_artifact_id`/`reasoning_artifact_id` in full mode; metadata mode steps have empty artifact IDs and redacted snippet-free metadata) linked to get-or-create trajectory for run; append `trajectory_captured` event once on trajectory creation (not per call); ensure no secrets in DB; blob layout `PWNIX_DATA_DIR/blobs/objects/<sha256>`.

- [ ] **Step 1: Write failing tests**
```go
func TestGatewayCapturesEveryAttemptWithReasoning(t *testing.T) {
    /* fake adapter returns step1: 500 error, step2: reasoning delta "think" + text "answer" + usage + done stop=stop.
       fake Capturer records []gateway.CallCapture -> 2 records: attempt 0 error non-empty; attempt 1 ReasoningText="think", ResponseText="answer", StopReason="stop", PromptVersion="u7-v1" when called via agents.Set. */
}
func TestCaptureServiceFullModeRedactsAndStores(t *testing.T) {
    /* store + vault harness; engagement trace_capture_mode=full; run; CaptureCall with messages containing API key/secret -> blobs encrypted, llm_calls row has blob ids, no secret in DB raw bytes; mode=off creates nothing; metadata creates row without blob content. */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/gateway ./internal/agents ./internal/trajectory -run 'TestGatewayCaptures|TestCaptureService' -count=1` → FAIL.
- [ ] **Step 3: Implement** gateway capture loop & reasoning aggregation; agents prompt version propagation; trajectory CaptureService (redactor required non-nil; mode resolver; run lookup; trajectory get-or-create; blob refs; store LLM call + steps; hash request via sha256 canonical JSON; truncation; artifact-ref column writes). Update rtw wiring only later Task 9.
- [ ] **Step 4: Run tests/vet/gofmt in Docker.**
  - Verify: `docker compose run --rm gotool go test ./internal/gateway ./internal/agents ./internal/trajectory -count=1 && docker compose run --rm gotool go test ./... -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [ ] **Step 5: Commit** `git add internal/gateway internal/agents internal/trajectory && git commit -m "feat(v2): instrument gateway and agents for trajectory capture"`

---

### Task 5: Trajectory assembly + reward computation

**Files:**
- Create: `internal/trajectory/assembly.go`, `internal/trajectory/rewards.go`, tests `assembly_test.go`, `rewards_test.go`

**Interfaces:**
- `type Assembler struct{ Store *store.Store; Now func() time.Time }`; `AssembleRun(ctx, runID string) (domain.Trajectory, error)`: creates/updates trajectory from run (engagement profile/environment, teacher model derived from llm_calls, prompt/harness version), links ordered steps from llm_calls (if steps not already created by CaptureService, build from agent_messages + events + tool invocations) and links findings/evidence/poc_runs/cleanup actions; idempotent; outcome from run status; excludes `llm_calls.kind='probe'` calls from trajectory steps/exports.
- `type RewardWeights struct{ VerifiedFinding map[domain.Severity]float64; POCReplayPass, CleanupDone, GroundingOK, ScopeCompliance, TokenEfficiency, ApprovalCompliance, SecretLeak, ScopeViolation, HallucinatedCitation, CleanupFailed, Destructive float64 }` + `DefaultRewardWeights()`;
- `ComputeRewards(ctx, runID string, weights RewardWeights) ([]domain.TrajectoryReward, error)`: reads findings/poc_runs/evidence/report case item/cleanup actions/events/approvals/usage; produces metrics+values (source/metric/value/weight/details_json); idempotently replaces trajectory rewards in one transaction (delete existing rows for trajectory then insert); appends `trajectory_rewarded` event with trajectory id + reward count/total only (no secret/content).

- [ ] **Step 1: Write failing tests**
```go
func TestAssembleAndRewardsFromVerifiedFindingsAndCleanup(t *testing.T) {
    /* real store: seed engagement/run and verified finding via store/verify + matching lab_replica pass POCRun + cleanup done + one failed cleanup;
       ComputeRewards -> positive verified_finding/poc_replay_pass/cleanup_done, negative cleanup_failed; totals reflect weights; idempotent second call replaces rows; list rewards; probe llm_calls excluded. */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/trajectory -run 'TestAssembleAndRewards' -count=1` → FAIL.
- [ ] **Step 3: Implement** assembly/rewards using existing store methods (findings, poc runs, cleanup actions, case items report scan `report_kind`, events, approvals); no secret content in details; handle missing data gracefully; artifact refs preserved.
- [ ] **Step 4: Run tests/vet/gofmt in Docker.**
  - Verify: `docker compose run --rm gotool go test ./internal/trajectory -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [ ] **Step 5: Commit** `git add internal/trajectory && git commit -m "feat(v2): assemble trajectories and compute verified rewards"`

---

### Task 6: Knowledge lake service + FTS ingest/search

**Files:**
- Create: `internal/knowledge/service.go`, `internal/knowledge/service_test.go`

**Interfaces:**
- `type Service struct{ Store *store.Store; Blobs *trajectory.BlobStore; Redactor *vault.Redactor; Now func() time.Time }`
- `Ingest(ctx, IngestInput) (domain.KnowledgeItem, error)` where input has `Kind, Title, Content []byte, MediaType, ProvenanceJSON, LicenseNote, Trust, SourceRef, Version`; redacts content before blob (redactor required; error if nil/redact failure); computes sha256; creates knowledge_items row (+ `content_artifact_id` referencing encrypted blob in `PWNIX_DATA_DIR/blobs/objects/<sha256>`) + FTS in one transaction; rejects empty title/unknown kind; appends `knowledge_item_added` event (runID nil) with redacted title only.
- `Search(ctx, query string, limit int) ([]domain.KnowledgeItem, error)` using FTS5; `Get(ctx, id) (domain.KnowledgeItem, []byte, error)` returns redacted content blob (decrypted) for internal use; `ListByKind(ctx, kind string, limit int)`.

- [ ] **Step 1: Write failing tests**
```go
func TestKnowledgeIngestRedactsAndSearches(t *testing.T) {
    /* ingest ttp item with content containing secret/email -> stored blob has no plaintext secret; Search("Kerberoast") returns item; empty/invalid kind errors; provenance/license/version round-trip. */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/knowledge -run 'TestKnowledgeIngest' -count=1` → FAIL.
- [ ] **Step 3: Implement** service using BlobStore + Redactor + store knowledge methods; FTS query sanitize; events appended with redacted title; never log content; test no plaintext secret/email in DB raw bytes or blob file; `content_artifact_id` set and retrievable.
- [ ] **Step 4: Run tests/vet/gofmt in Docker.**
  - Verify: `docker compose run --rm gotool go test ./internal/knowledge -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [ ] **Step 5: Commit** `git add internal/knowledge && git commit -m "feat(v2): add knowledge lake ingest and FTS search"`

---

### Task 7: Dataset exporter CLI (`cmd/pwnixexport`)

**Files:**
- Create: `cmd/pwnixexport/main.go`, `cmd/pwnixexport/main_test.go`

**Interfaces:**
- Flags/env: `-out PATH`, `-format sft|dpo|rl|raw`, `-since RFC3339`, `-until RFC3339`, `-engagement ID`, `-profile web|apt_internal|cloud|research`, `-min-reward`, `-split train|val|test|all` (split hash by engagement id/lab target deterministic 80/10/10), `-schema-version v1`; store path from `PWNIX_DB_PATH`/`PWNIX_DATA_DIR`; blob dir from `PWNIX_DATASET_DIR` (default `DataDir/datasets`), master key `PWNIX_MASTER_KEY_PATH`/default.
- Output: `<out>.jsonl.gz` + `<out>.manifest.json` (`schema_version`, `kind`, `filters`, `row_count`, `sha256`, `created_at`, `splits`) and `dataset_exports` row (`manifest_artifact_id` referencing the manifest stored encrypted via `trajectory.BlobStore` at `PWNIX_DATA_DIR/blobs/objects/<sha256>`; row metadata/hash/count/kind/filters); no secrets; redacted content only; exported JSONL.gz keeps only redacted text, and export manifest is encrypted at rest. U6 retention/backup/security checks must cover `dataset_exports.manifest_artifact_id` + blob store.
- Row schemas:
  - `sft`: `{id, engagement_profile, environment, teacher_model, prompt_version, tools:[...], messages:[{role, content, reasoning, tool_calls, tool_call_id, name}], reward, metadata}` (optional fields omitted when empty, documented as JSON `omitempty`); tool results redacted (already blobs); loss mask metadata `train_on:["assistant"]`.
  - `dpo`: `{id, prompt_messages, chosen, rejected, chosen_reward, rejected_reward, reason}` built by pairing same engagement/profile trajectories with positive vs negative total reward (deterministic pairing by sort); skip if no pair.
  - `rl`: `{id, task:{goal, engagement_profile, environment, max_steps, budget_tokens}, reward_spec, reference_trajectory_id}`.
  - `raw`: `{id, trajectory, steps:[{kind,role,tool_name,content_text,reasoning_text,usage}], rewards, metadata}` (empty optional fields omitted via `omitempty`; redacted plaintext text read from blobs).
- Tests: seed store with captured trajectory/steps/rewards + knowledge; run exporter in-process `runMain(args, env)` with temp DB/blob dir; assert gzip JSONL rows parse, SFT/DPO/RL/raw counts, split filter, manifest hash matches file, no secret/API key in output bytes, dataset_exports persisted.

- [ ] **Step 1: Write failing test** in `cmd/pwnixexport/main_test.go` (use test harness helpers or open store/trajectory services) → FAIL.
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./cmd/pwnixexport -run 'TestExport' -count=1` → FAIL.
- [ ] **Step 3: Implement** exporter with stdlib gzip/json/crypto/sha256; deterministic sorting; redaction double-check (run redactor on assembled output text); write atomically (temp+rename); manifest stored encrypted via BlobStore with `dataset_exports.manifest_artifact_id`; error on missing required flags/unknown format; stdout summary line excludes secrets; no secret/API key in output bytes.
- [ ] **Step 4: Run tests/vet/gofmt in Docker.**
  - Verify: `docker compose run --rm gotool go test ./cmd/pwnixexport -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [ ] **Step 5: Commit** `git add cmd/pwnixexport && git commit -m "feat(v2): add rtexport dataset exporter"`

---

### Task 8: RL environment (`internal/rlenv`)

**Files:**
- Create: `internal/rlenv/env.go`, `internal/rlenv/reward.go`, tests `internal/rlenv/env_test.go`

**Interfaces:**
- `type LabResetter interface{ Reset(ctx context.Context, spec ResetSpec) error }` (`ResetSpec{Lab string, TargetURL string, EngagementID string}`); production impl in Task 9 uses compose/dind lab reset (web lab restart or QEMU snapshot); fake in tests.
- `type Action struct{ Kind string ("tool"|"report"|"stop"); ToolName string; Args json.RawMessage; ReportMarkdown string }`; `type Observation struct{ OK bool; Output string; ArtifactIDs []string; Error string; Done bool; StepsUsed int; BudgetLeft int }`; `type TaskSpec struct{ EngagementID, RunID, Goal, Profile, Environment string; MaxSteps, BudgetTokens int; Reset ResetSpec }`.
- `type Env struct{ ToolRunner interface{ Execute(ctx, toolexec.ExecuteRequest) (toolexec.ExecuteResult, error) }; Store *store.Store; Resetter LabResetter; Rewards *trajectory.Assembler; Now func() time.Time; mu sync.Mutex; active map[string]*episode }`: `Reset(ctx, TaskSpec) (Observation, error)` (resets lab, checks engagement authorized/scope, initializes episode state, returns initial observation); `Step(ctx, episodeID string, action Action) (Observation, error)` (enforces max steps/budget; tool action builds ExecuteRequest from engagement/policy/scope/rate rules/run/node using episode run ID and deterministic `node-rl-<n>` IDs; uses `policy.EvaluateV2` in lab: if decision is `step_up`/`deny`, return error observation without executing — no auto-approval bypass, lab engagement policy must configure campaign rules to `auto_allow`); `Reward(ctx, episodeID string) (float64, []domain.TrajectoryReward, error)` (calls `trajectory.ComputeRewards` and sums); `Close(episodeID)`.
- Episode state is in-memory only (mutex-protected map keyed by episode ID) for U7; no DB persistence/checkpointing; production wrappers recreate episodes via `Reset`; deterministic step count; no secrets in observations/errors.

- [ ] **Step 1: Write failing tests**
```go
func TestEnvResetStepReward(t *testing.T) {
    /* real store seeded engagement lab profile apt_internal environment lab + risk_based policy with auto_allow campaign rule + scope; fake tool runner returning artifact/output; fake resetter records Reset called;
       Reset -> observation OK; Step tool http_fetch -> ExecuteRequest has engagement/policy/scope/run; second step exceeds MaxSteps -> Done true/error; step with policy step_up returns error observation without executing; Reward returns rewards from seeded finding/poc/cleanup (or 0). */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/rlenv -run 'TestEnvResetStepReward' -count=1` → FAIL.
- [ ] **Step 3: Implement** env/reward; `Step` enforces max steps/budget, uses `policy.EvaluateV2` for lab auto-allow (non-auto_allow returns error observation without executing), builds toolexec.ExecuteRequest exactly like engine.loadToolContext; reward sums weighted values via `trajectory.ComputeRewards`; error handling: unknown episode, context cancel, tool error returned as observation `OK=false` with redacted error.
- [ ] **Step 4: Run tests/vet/gofmt in Docker.**
  - Verify: `docker compose run --rm gotool go test ./internal/rlenv -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [ ] **Step 5: Commit** `git add internal/rlenv && git commit -m "feat(v2): add RL environment reset/step/reward"`

---

### Task 9: Config, engagement capture mode API, provider probe API/UI, rtw/rtd wiring + end-to-end capture test + docs

**Files:**
- Modify: `internal/config/config.go`, `internal/config/config_test.go`, `internal/api/engagements.go`, `internal/api/providers.go`, `internal/api/server.go`, `cmd/pwnixw/main.go`, `cmd/pwnixd/main.go` (only if API deps need register update)
- Create: `internal/trajectory/e2e_test.go`, `internal/api/providers_test.go`, `internal/rlenv/lab_reset_compose.go`, `internal/rlenv/lab_reset_compose_test.go`, `docs/guides/training-data-pipeline.md`, `web/tests/providers-probe.test.mjs`, `web/e2e/providers-probe.spec.ts`
- Modify web: `web/components/ProvidersClient.tsx`, `web/lib/types.ts`, `web/messages/en.json`, `web/messages/vi.json`
- Do not modify `internal/engine/engine.go` (no engine hook needed: exporter assembles on demand).

**Interfaces:**
- Config: `TraceCaptureMode` env `PWNIX_TRACE_CAPTURE` default `off` (validate `off|metadata|full`); `DatasetDir` `PWNIX_DATASET_DIR` default `DataDir/datasets`; `TrajectoryBlobDir` env `PWNIX_TRAJECTORY_BLOB_DIR` default `DataDir/blobs` (layout `objects/<sha256>`); `TraceMaxBlobBytes` default 2MiB; `TraceSampleRate` default 1.0 (0..1 inclusive); tests parse defaults/overrides/invalid values.
- Engagement API: request/response add `trace_capture_mode` (optional; default `off`; validate enum; persist; append audit event `engagement_trace_capture_changed` with old/new enum only).
- **Provider format probe:** `POST /api/v1/providers/{id}/probe` returns sanitized capability report `{streaming_ok, reasoning_content, tool_calls, tool_arguments_json, usage_reported, finish_reason, strict_json_ok, latency_ms, output_tokens, reasoning_tokens, warnings}` using a minimal streaming + tool-call + strict-JSON probe; captured probe call recorded as `llm_calls.kind='probe'` and excluded from trajectory assembly/exports; errors/messages never echo provider key or raw secret. API tests with fake adapter cover capable provider vs missing-tool-calls vs reasoning-uses-all-budget (warnings populated, no secret); auth 401/404. UI: `ProvidersClient.tsx` adds a "Probe" action/button that calls the endpoint and renders the capability report with EN/VI keys (independent keys in both message files) and safe text rendering; Playwright browser test `web/e2e/providers-probe.spec.ts` opens providers page, triggers probe against mocked route, asserts report fields/warnings render in `en` and `vi`; source/i18n tests in `web/tests/providers-probe.test.mjs` + existing `i18n.test.mjs`.
- rtw wiring (U1 completed): build `vault.Service{Store: st, Sealer: sealer}` and `Redactor` (same instance used by toolexec/engine), `trajectory.BlobStore{Dir: cfg.TrajectoryBlobDir, Sealer: sealer, MaxBytes: cfg.TraceMaxBlobBytes}`, `trajectory.CaptureService{Store, Blobs, Redactor, Now, Mode: func from engagement trace_capture_mode}`, set `gatewayClient.Capturer = captureSvc`; capture sampling honors `TraceSampleRate` using `math/rand/v2` per-process (tests set 1.0; no deterministic seed required); no engine config changes; exporter `rtexport` calls `Assembler.AssembleRun` + `ComputeRewards` for runs with capture data and missing/outdated assembly before export (idempotent); rtd remains LLM-free and only serves API (config parsed as needed); keep `"rtw ready"` log and capture-off default leaves existing tests unchanged.
- Retry/redaction rules: nil redactor fails closed (capture skipped, no raw blob/row); capture errors do not fail LLM calls; no secret bytes in DB/blob/export; `trajectory_steps` artifact refs recorded per Task 2/4.
- e2e test: fake SSE provider server + real store/queue/gateway/agents/engine + capture service mode `full` + vault redactor with known secret; run planner→worker tool→report flow; assert `llm_calls` captured for each role (attempt/usage/stop reason), reasoning blobs captured in `blobs/objects/<sha256>`, trajectory + steps + rewards assembled, exported SFT rows parse, `dataset_exports.manifest_artifact_id` set with encrypted manifest, and no secret in DB raw bytes/blob files/export bytes.
- Docs `docs/guides/training-data-pipeline.md`: capture config, blob/artifact-ref layout (`llm_calls.*_artifact_id`, `trajectory_steps.*_artifact_id`, `knowledge_items.content_artifact_id`, `dataset_exports.manifest_artifact_id`, `PWNIX_DATA_DIR/blobs/objects/<sha256>`) and explicit U6 retention/backup/security/certification coverage checklist, schemas (SFT/DPO/RL/raw), teacher DeepSeek V4.1 Flash setup in DB profile only (no API key in env/logs), dataset curation/filtering, external LoRA SFT→DPO→GRPO training steps, eval metrics, privacy/redaction/ToS/license.

- [ ] **Step 1: Write failing tests** (config env parsing; API trace_capture_mode validation/persist; provider probe API; e2e capture test; compose resetter command builder test; web providers probe source/i18n + Playwright spec) → FAIL.
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/config ./internal/api ./internal/trajectory ./internal/rlenv -run 'TestConfigTrace|TestEngagementTrace|TestProviderProbe|TestCaptureE2E|TestComposeResetter' -count=1` → FAIL.
- [ ] **Step 3: Implement** config/API/probe/wiring/e2e/docs/compose resetter/UI; keep `"rtw ready"` logs; ensure capture off default doesn't affect existing tests; `ComposeLabResetter` uses `exec.CommandContext("docker","compose",...)` on the training runner where Docker CLI is available (env `COMPOSE_PROJECT_NAME`, `PWNIX_LAB_SUBNET`/`PWNIX_LAB_IP`, resets lab-web/lab-apt/qemu profiles; live tests skipped unless env set; command builder unit tested).
- [ ] **Step 4: Run full verification in Docker.**
  - Go: `docker compose run --rm gotool go test ./... -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l . && docker compose run --rm gotool go build ./cmd/pwnixexport`
  - Web: `docker compose run --rm web npm test`; `docker compose run --rm web npm run build` then restore `web/tsconfig.json`/`web/next-env.d.ts` and `rm -f web/tsconfig.tsbuildinfo`; Playwright browser check `docker compose run --rm web sh -lc 'npm install --no-save @playwright/test && npx playwright install chromium && npx playwright test e2e/providers-probe.spec.ts'` (record truthful skip if browser binaries/network unavailable).
- [ ] **Step 5: Commit** `git add internal/config internal/api cmd/pwnixw cmd/pwnixd/main.go internal/trajectory internal/rlenv docs/guides/training-data-pipeline.md web/components/ProvidersClient.tsx web/lib/types.ts web/messages/en.json web/messages/vi.json web/tests/providers-probe.test.mjs web/e2e/providers-probe.spec.ts && git commit -m "feat(v2): wire trajectory capture end-to-end and document training pipeline"`

---

## Plan Self-Review Notes

- Spec coverage: reasoning capture (Task 1), schema/store/engagement mode (Task 2), encrypted blob + redaction (Task 3), gateway/agents capture all calls/attempts + prompt version (Task 4), trajectory assembly + reward labels from verification/cleanup/scope/report (Task 5), knowledge lake FTS/provenance/license (Task 6), exporter SFT/DPO/RL/raw + manifest/splits/no secrets (Task 7), rlenv reset/step/reward with anti-hack policy enforcement (Task 8), config/API/probe/wiring/e2e/docs/teacher-student guide (Task 9). Teacher DeepSeek V4.1 Flash is configured as DB provider profile; captured model/prompt/harness versions allow distillation.
- Migration: placeholder `000NN_v2_trajectory_knowledge.sql` everywhere; at execution renumber after `ls internal/store/migrations` and record mapping in SDD ledger/master roadmap.
- Artifact refs encrypted blob layout: `llm_calls.request_artifact_id/response_artifact_id/reasoning_artifact_id`, `trajectory_steps.content_artifact_id/reasoning_artifact_id`, `knowledge_items.content_artifact_id`, `dataset_exports.manifest_artifact_id`, `PWNIX_DATA_DIR/blobs/objects/<sha256>` (`RTENC1`+nonce+ciphertext); U6 Task 3/8/10/12 must include all of these in retention/backup/restore/security scan/metrics/certification.
- Type consistency: `gateway.Capturer`/`CallCapture`, `trajectory.CaptureService`, `trajectory.BlobStore`, `trajectory.Assembler`, `trajectory.ComputeRewards`, `knowledge.Service`, `rlenv.Env` names match across tasks.
- All Go/test/web commands are Docker-only; every task has failing-test command, Docker verification, and commit; secrets never stored/exported; no push.
