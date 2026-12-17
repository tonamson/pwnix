# RT Research V2 U7 - Trajectory Capture, Knowledge Lake & Teacher-Student Dataset Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Capture every observable LLM execution and harness artifact into a redacted, encrypted knowledge lake; compute verified reward labels; export SFT/DPO/RL datasets and provide an RL environment so teacher DeepSeek V4.1 Flash 1214 traces can train a specialized cyber agent model.

**Architecture:** Add `internal/trajectory` (capture + encrypted blob store + trajectory/reward assembly), `internal/knowledge` (FTS5 knowledge items), `cmd/rtexport` (dataset exporter), and `internal/rlenv` (reset/step/reward lab environment). Hook capture at `gateway.Client.Call` and extend providers to surface reasoning_content. All capture is redacted via `vault.Redactor` and encrypted at rest; new migration 00012.

**Tech Stack:** Go 1.26 stdlib + existing deps, SQLite WAL + FTS5, AES-256-GCM via `internal/secrets`, gzip JSONL, Docker/dind/QEMU labs.

**Spec:** `docs/superpowers/specs/2026-12-17-rt-research-training-knowledge-addendum.md`

## Global Constraints

- 100% Docker: all Go/test commands via `docker compose run --rm gotool ...`; never host go/node/npm.
- Go 1.26, module `rtresearch`, `CGO_ENABLED=0`; SQLite WAL; goose migrations (`00012+`); UTC layout `2006-01-02T15:04:05.000000000Z`; UUID IDs; AES-256-GCM.
- Secrets (provider keys, auth token, credential plaintext, cookies/passwords/PII patterns) must be redacted **before** any DB row/blob/export write; vault.Redactor + patterns always-on; capture never logs secrets; no provider keys in dataset.
- Capture is best-effort: capture errors log/audit but do NOT fail the LLM call/run; redaction failure fails closed (drop/skip blob, never write raw).
- Capture default `off`; `metadata|full` for lab/engagement opt-in. Reasoning/thinking only stored if provider returns it (`reasoning_available=false` otherwise).
- Do not modify migrations 00001–00012 previously applied; keep existing tests green; commit per task, no push; never stage `.commandcode/taste/taste.md` or `.superpowers/`.
- Provider key stays in SQLite encrypted provider profile; teacher model = `cmd/deepseek/deepseek-v4.1-flash` via DB profile; credentials never emitted in logs/summary/datasets.

## File Structure

| File | Responsibility |
|---|---|
| `internal/providers/types.go`, `openai_chat.go`, `anthropic.go`, `openai_responses.go` | Reasoning delta stream support |
| `internal/domain/trajectory.go`, `knowledge.go` | Capture/trajectory/knowledge/export/reward types |
| `internal/store/migrations/00012_v2_trajectory_knowledge.sql` | llm_calls/trajectories/steps/rewards/knowledge/export tables + FTS5 |
| `internal/store/trajectory.go`, `knowledge.go` | Store CRUD + FTS |
| `internal/trajectory/blobstore.go`, `capture.go`, `assembly.go`, `rewards.go` | Encrypted blob store, capture service, trajectory assembly, rewards |
| `internal/gateway/gateway.go` | Capture hook + CallRequest.PromptVersion + reasoning aggregation |
| `internal/agents/agents.go` | Prompt version constant propagated into CallRequest |
| `internal/knowledge/service.go` | Knowledge lake ingest/search |
| `cmd/rtexport/main.go` | Dataset exporter CLI (sft/dpo/rl/raw JSONL.gz + manifest) |
| `internal/rlenv/env.go`, `reward.go` | RL environment reset/step/reward |
| `internal/config/config.go`, `cmd/rtw/main.go`, `internal/api/engagements.go` | Trace config, engagement trace_capture_mode, wiring |
| `docs/guides/training-data-pipeline.md` | Dataset schema + teacher/student training/eval guide |

---

### Task 1: Provider reasoning capture

**Files:**
- Modify: `internal/providers/types.go`, `internal/providers/openai_chat.go`, `internal/providers/anthropic.go`, `internal/providers/openai_responses.go`
- Test: `internal/providers/reasoning_test.go`

**Interfaces:**
- `StreamEventType` adds `EventReasoningDelta StreamEventType = "reasoning_delta"`; `StreamEvent` adds `Reasoning string` (or use `Text` with type; use explicit `Text` field to avoid new field: `StreamEvent{Type: EventReasoningDelta, Text: delta}`).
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
- [ ] **Step 4: Run `docker compose run --rm gotool go test ./internal/providers -count=1`, vet, gofmt.**
- [ ] **Step 5: Commit** `git add internal/providers && git commit -m "feat(v2): capture reasoning deltas from provider streams"`

---

### Task 2: Trajectory/knowledge schema + domain/store (migration 00012)

**Files:**
- Create: `internal/domain/trajectory.go`, `internal/domain/knowledge.go`, `internal/store/migrations/00012_v2_trajectory_knowledge.sql`, `internal/store/trajectory.go`, `internal/store/knowledge.go`
- Modify: `internal/domain/engagement.go`, `internal/store/engagements.go` (add `trace_capture_mode` field + default `off`, values `off|metadata|full` validated)
- Test: `internal/store/v2_trajectory_test.go`

**Interfaces:**
- `domain.TraceCaptureMode` (`off|metadata|full`), `domain.Trajectory`, `TrajectoryStep`, `TrajectoryReward`, `LLMCall`, `KnowledgeItem`, `DatasetExport`.
- Store: `CreateLLMCall/ListLLMCallsByTrajectory`, `CreateTrajectory/GetTrajectory/ListTrajectoriesByRun/UpdateTrajectoryOutcome`, `CreateTrajectoryStep/ListTrajectorySteps`, `CreateTrajectoryReward/ListTrajectoryRewards`, `CreateKnowledgeItem/GetKnowledgeItem/SearchKnowledgeItemsFTS(ctx, query string, limit int)`, `CreateDatasetExport/ListDatasetExports`.

- [ ] **Step 1: Write failing tests**
```go
func TestTrajectoryCaptureRoundTripAndFTS(t *testing.T) {
    /* store.Open temp DB; CreateTrajectory -> CreateTrajectoryStep -> CreateTrajectoryReward;
       CreateKnowledgeItem(kind=kb_ttp,title="Kerberoasting",content_artifact_id="b1",provenance_json,license_note,trust=derived,version=1);
       SearchKnowledgeItemsFTS("Kerberoast",5) returns item; engagement trace_capture_mode default off, full persists after update. */
}
```
- [ ] **Step 2: Run failing** → FAIL.
- [ ] **Step 3: Implement** migration `00012_v2_trajectory_knowledge.sql`: tables per addendum §3 (`llm_calls`, `trajectories`, `trajectory_steps`, `trajectory_rewards`, `knowledge_items`, `dataset_exports`) + indexes + FTS5 virtual table `knowledge_items_fts(title, provenance_json, content)` with triggers or service-managed sync; `ALTER TABLE engagements ADD COLUMN trace_capture_mode TEXT NOT NULL DEFAULT 'off'`. Store CRUD validates enums/JSON, timestamps; FTS query uses `MATCH` with sanitized query (strip quotes/operators, empty -> empty); update engagement read/write for trace_capture_mode.
- [ ] **Step 4: Run `go test ./internal/domain ./internal/store -count=1`, vet, gofmt.**
- [ ] **Step 5: Commit** `git add internal/domain internal/store && git commit -m "feat(v2): add trajectory capture and knowledge lake schema"`

---

### Task 3: Encrypted blob store + redaction capture primitives

**Files:**
- Create: `internal/trajectory/blobstore.go`, `internal/trajectory/blobstore_test.go`, `internal/trajectory/redact.go`, `internal/trajectory/redact_test.go`

**Interfaces:**
- `type BlobRef struct{ ID, SHA256, MediaType string; Size int }`; `type BlobStore struct{ Dir string; Sealer *secrets.Sealer; MaxBytes int64 }`; `Put(ctx, data []byte, mediaType string) (BlobRef, error)` writes AES-256-GCM encrypted content-addressed file at `Dir/objects/<sha256>` (0600, dir 0700; header `RTENC1` + nonce + ciphertext; plaintext hash in filename; dedupe by hash; truncate > MaxBytes with suffix + `Truncated=true`? Keep `BlobRef.Size`; `MaxBytes` default 2MiB; truncate message marker); `Get(ctx, id string) ([]byte, error)` validates id hex; `Delete(id)`; never logs content.
- `func SanitizeForCapture(redactor *vault.Redactor, data []byte) []byte` runs redactor.RedactBytes + PII patterns (email/phone? define explicit regex list: emails, IPv4? don't scrub target IPs needed for training; scrub emails, bearer/cookie headers, `password=` etc. already in redactor; cookie `Set-Cookie:`/`Cookie:` values) and truncation; returns nil on redactor nil? fail closed: nil redactor returns error from caller? define `SanitizeForCapture` requires non-nil; callers fail closed if nil.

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
}
func TestSanitizeForCaptureRedactsSecrets(t *testing.T) {
    r := vault.NewRedactor(); r.AddSecret("Sup3rSecret!")
    out := trajectory.SanitizeForCapture(r, []byte("Authorization: Bearer sk-1234567890abcdef\npw=Sup3rSecret!\nmail a@b.com"))
    require.NotContains(t, string(out), "sk-1234567890abcdef"); require.NotContains(t, string(out), "Sup3rSecret!")
    require.NotContains(t, string(out), "a@b.com"); require.Contains(t, string(out), "[REDACTED]")
}
```
- [ ] **Step 2: Run failing** → FAIL.
- [ ] **Step 3: Implement** blobstore.go/redact.go; use `crypto/rand` nonce, `crypto/sha256`, `secrets.Sealer.Seal/Open` (sealer.Seal uses nonce inside ciphertext; header prefix + sealed bytes fine). Sanitize uses vault.Redactor.RedactBytes then explicit email + cookie patterns; cap output with marker.
- [ ] **Step 4: Run `go test ./internal/trajectory -count=1`, vet, gofmt.**
- [ ] **Step 5: Commit** `git add internal/trajectory/blobstore.go internal/trajectory/redact.go internal/trajectory/blobstore_test.go internal/trajectory/redact_test.go && git commit -m "feat(v2): add encrypted capture blob store and sanitization"`

---

### Task 4: Gateway + agents instrumentation (capture all LLM calls)

**Files:**
- Create/modify: `internal/gateway/gateway.go`, `internal/gateway/capture_test.go`
- Modify: `internal/agents/agents.go` (add `PromptSchemaVersion = "u7-v1"` and set `CallRequest.PromptVersion = PromptSchemaVersion` in `callModel`), `internal/agents/agents_test.go` maybe
- Create: `internal/trajectory/capture.go` (CaptureService implementing gateway.Capturer), `internal/trajectory/capture_test.go`

**Interfaces:**
- `gateway.CallRequest` adds `PromptVersion string`.
- `gateway.CallCapture` struct: `RunID, NodeID, AgentRole, PromptVersion, ProviderProfileID, Protocol, Model string; Attempt int; System string; Messages []providers.Message; Tools []providers.ToolSpec; MaxTokens int; Temperature *float64; ResponseText string; ToolCalls []providers.ToolCall; ReasoningText string; StopReason string; Usage providers.Usage; Error string; LatencyMS int; ProviderRequestID string; ReasoningAvailable bool`.
- `type Capturer interface{ CaptureCall(ctx context.Context, rec CallCapture) error }`; `Client` adds field `Capturer Capturer`; in `Call`, for each attempt build `CallCapture` (request from req.Req, response after consume: text, toolCalls, reasoning, usage, stop reason, error; latency; attempt index) and invoke Capturer with `context.WithoutCancel` + 2s timeout; capture errors collected? log? gateway has no logger; ignore errors (best-effort) but never affect result; `consumeStream` aggregates EventReasoningDelta into `reasoning strings.Builder`, sets `reasoningAvailable=true` if any reasoning delta.
- `trajectory.CaptureService{Store *store.Store; Blobs *BlobStore; Redactor *vault.Redactor; Now func() time.Time; Mode func(ctx, engagementID string) domain.TraceCaptureMode}`; `CaptureCall(ctx, rec gateway.CallCapture) error`: lookup engagement via run_id (store.GetRun) to resolve engagement/mode; if mode off → return nil; redact request/response/reasoning via SanitizeForCapture; write blobs (mode metadata stores hashes/sizes only + no raw content? define: `metadata`: only request_hash/usage/stop_reason/error redacted in llm_calls, no content blobs; `full`: write redacted blobs for request/response/reasoning); create `llm_calls` row + `trajectory_steps` (system/user/assistant/tool? for each call record request/response steps linked to trajectory; get-or-create trajectory for run); append `trajectory_captured` event? only on trajectory creation to avoid event spam; ensure no secrets in DB.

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
- [ ] **Step 2: Run failing** → FAIL.
- [ ] **Step 3: Implement** gateway capture loop & reasoning aggregation; agents prompt version propagation; trajectory CaptureService (redactor required non-nil; mode resolver; run lookup; trajectory get-or-create; blob refs; store LLM call + steps; hash request via sha256 canonical JSON; truncation). Update rtw wiring only later Task 8.
- [ ] **Step 4: Run `go test ./internal/gateway ./internal/agents ./internal/trajectory -count=1`, full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/gateway internal/agents internal/trajectory && git commit -m "feat(v2): instrument gateway and agents for trajectory capture"`

---

### Task 5: Trajectory assembly + reward computation

**Files:**
- Create: `internal/trajectory/assembly.go`, `internal/trajectory/rewards.go`, tests `assembly_test.go`, `rewards_test.go`

**Interfaces:**
- `type Assembler struct{ Store *store.Store; Now func() time.Time }`; `AssembleRun(ctx, runID string) (domain.Trajectory, error)`: creates/updates trajectory from run (engagement profile/environment, teacher model derived from llm_calls, prompt/harness version), links ordered steps from llm_calls (if steps not already created by CaptureService, build from agent_messages + events + tool invocations) and links findings/evidence/poc_runs/cleanup actions; idempotent; outcome from run status.
- `type RewardWeights struct{ VerifiedFinding map[domain.Severity]float64; POCReplayPass, CleanupDone, GroundingOK, ScopeCompliance, TokenEfficiency, ApprovalCompliance, SecretLeak, ScopeViolation, HallucinatedCitation, CleanupFailed, Destructive float64 }` + `DefaultRewardWeights()`;
- `ComputeRewards(ctx, runID string, weights RewardWeights) ([]domain.TrajectoryReward, error)`: reads findings/poc_runs/evidence/report case item/cleanup actions/events/approvals/usage; produces metrics+values (source/metric/value/weight/details_json); writes trajectory_rewards (delete existing for trajectory then insert? idempotent upsert via delete+insert); appends `trajectory_rewarded` event? no secret.

- [ ] **Step 1: Write failing tests**
```go
func TestAssembleAndRewardsFromVerifiedFindingsAndCleanup(t *testing.T) {
    /* real store: seed engagement/run/attacker finding? use store/verify to create finding + lab_replica pass POCRun + cleanup done + one failed cleanup;
       ComputeRewards -> positive verified_finding/poc_replay_pass/cleanup_done, negative cleanup_failed; totals reflect weights; idempotent second call replaces rows; list rewards. */
}
```
- [ ] **Step 2: Run failing** → FAIL.
- [ ] **Step 3: Implement** assembly/rewards using existing store methods (findings, poc runs, cleanup actions, case items report scan `report_kind`, events, approvals); no secret content in details; handle missing data gracefully.
- [ ] **Step 4: Run tests/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/trajectory && git commit -m "feat(v2): assemble trajectories and compute verified rewards"`

---

### Task 6: Knowledge lake service + FTS ingest/search

**Files:**
- Create: `internal/knowledge/service.go`, `internal/knowledge/service_test.go`

**Interfaces:**
- `type Service struct{ Store *store.Store; Blobs *trajectory.BlobStore; Redactor *vault.Redactor; Now func() time.Time }`
- `Ingest(ctx, IngestInput) (domain.KnowledgeItem, error)` where input has `Kind, Title, Content []byte, MediaType, ProvenanceJSON, LicenseNote, Trust, SourceRef, Version`; redacts content before blob; computes sha256; creates knowledge_items row + FTS; rejects empty title/unknown kind; appends `knowledge_item_added` event (runID nil).
- `Search(ctx, query string, limit int) ([]domain.KnowledgeItem, error)` using FTS5; `Get(ctx, id) (domain.KnowledgeItem, []byte, error)` returns redacted content blob (decrypted) for internal use; `ListByKind(ctx, kind string, limit int)`.

- [ ] **Step 1: Write failing tests**
```go
func TestKnowledgeIngestRedactsAndSearches(t *testing.T) {
    /* ingest ttp item with content containing secret/email -> stored blob has no plaintext secret; Search("Kerberoast") returns item; empty/invalid kind errors; provenance/license/version round-trip. */
}
```
- [ ] **Step 2: Run failing** → FAIL.
- [ ] **Step 3: Implement** service using BlobStore + Redactor + store knowledge methods; FTS query sanitize; events appended with redacted title; never log content.
- [ ] **Step 4: Run `go test ./internal/knowledge -count=1`, vet, gofmt.**
- [ ] **Step 5: Commit** `git add internal/knowledge && git commit -m "feat(v2): add knowledge lake ingest and FTS search"`

---

### Task 7: Dataset exporter CLI (`cmd/rtexport`)

**Files:**
- Create: `cmd/rtexport/main.go`, `cmd/rtexport/main_test.go`

**Interfaces:**
- Flags/env: `-out PATH`, `-format sft|dpo|rl|raw`, `-since RFC3339`, `-until RFC3339`, `-engagement ID`, `-profile web|apt_internal|cloud|research`, `-min-reward`, `-split train|val|test|all` (split hash by engagement id/lab target deterministic 80/10/10), `-schema-version v1`; store path from `RT_DB_PATH`/`RT_DATA_DIR`; blob dir from `RT_DATASET_DIR` (default `DataDir/datasets`), master key `RT_MASTER_KEY_PATH`/default.
- Output: `<out>.jsonl.gz` + `<out>.manifest.json` (`schema_version`, `kind`, `filters`, `row_count`, `sha256`, `created_at`, `splits`) and `dataset_exports` row (manifest stored as blob or JSON file hash; row metadata/hash/count); no secrets; redacted content only.
- Row schemas:
  - `sft`: `{id, engagement_profile, environment, teacher_model, prompt_version, tools:[...], messages:[{role, content?, reasoning?, tool_calls?, tool_call_id?, name?}], reward, metadata}`; tool results redacted (already blobs); loss mask metadata `train_on:["assistant"]`.
  - `dpo`: `{id, prompt_messages, chosen, rejected, chosen_reward, rejected_reward, reason}` built by pairing same engagement/profile trajectories with positive vs negative total reward (deterministic pairing by sort); skip if no pair.
  - `rl`: `{id, task:{goal, engagement_profile, environment, max_steps, budget_tokens}, reward_spec, reference_trajectory_id}`.
  - `raw`: `{id, trajectory, steps:[{kind,role,tool_name,content_text?,reasoning_text?,usage}], rewards, metadata}` (redacted plaintext text read from blobs).
- Tests: seed store with captured trajectory/steps/rewards + knowledge; run exporter in-process `runMain(args, env)` with temp DB/blob dir; assert gzip JSONL rows parse, SFT/DPO/RL/raw counts, split filter, manifest hash matches file, no secret/API key in output bytes, dataset_exports persisted.

- [ ] **Step 1: Write failing test** in `cmd/rtexport/main_test.go` (use test harness helpers or open store/trajectory services) → FAIL.
- [ ] **Step 2: Run failing** → FAIL.
- [ ] **Step 3: Implement** exporter with stdlib gzip/json/crypto/sha256; deterministic sorting; redaction double-check (run redactor on assembled output text); write atomically (temp+rename); error on missing required flags/unknown format; stdout summary line excludes secrets.
- [ ] **Step 4: Run `docker compose run --rm gotool go test ./cmd/rtexport -count=1`, vet, gofmt.**
- [ ] **Step 5: Commit** `git add cmd/rtexport && git commit -m "feat(v2): add rtexport dataset exporter"`

---

### Task 8: RL environment (`internal/rlenv`)

**Files:**
- Create: `internal/rlenv/env.go`, `internal/rlenv/reward.go`, tests `internal/rlenv/env_test.go`

**Interfaces:**
- `type LabResetter interface{ Reset(ctx context.Context, spec ResetSpec) error }` (`ResetSpec{Lab string, TargetURL string, EngagementID string}`); production impl in Task 9 uses compose/dind lab reset (web lab restart or QEMU snapshot); fake in tests.
- `type Action struct{ Kind string ("tool"|"report"|"stop"); ToolName string; Args json.RawMessage; ReportMarkdown string }`; `type Observation struct{ OK bool; Output string; ArtifactIDs []string; Error string; Done bool; StepsUsed int; BudgetLeft int }`; `type TaskSpec struct{ EngagementID, RunID, Goal, Profile, Environment string; MaxSteps, BudgetTokens int; Reset ResetSpec }`.
- `type Env struct{ ToolRunner interface{ Execute(ctx, toolexec.ExecuteRequest) (toolexec.ExecuteResult, error) }; Store *store.Store; Resetter LabResetter; Rewards *trajectory.Assembler; Now func() time.Time; mu sync.Mutex; active map[string]*episode }`: `Reset(ctx, TaskSpec) (Observation, error)` (resets lab, checks engagement authorized/scope, initializes episode state, returns initial observation); `Step(ctx, episodeID string, action Action) (Observation, error)` (enforces max steps/budget; tool action builds ExecuteRequest from engagement/policy/scope/rate rules/run/node (using default node/run IDs or episode run); approval-required in lab policy auto-approve? For RL, use policy EvaluateV2 in lab: if step_up, return error observation; lab engagement policy should auto_allow via campaign rules; no approval bypass); `Reward(ctx, episodeID string) (float64, []domain.TrajectoryReward, error)` (calls ComputeRewards / sums); `Close(episodeID)`.
- Scaffolding persists episode state in memory only for tests? Spec durable? For RL env, episodes can be in-memory process with reset; but quota/checkpoint? Keep simple with in-memory map; tests; production wrapper can re-create. Include mutex, deterministic step count, no secrets.

- [ ] **Step 1: Write failing tests**
```go
func TestEnvResetStepReward(t *testing.T) {
    /* real store seeded engagement lab profile apt_internal environment lab + risk_based policy + scope; fake tool runner returning artifact/output; fake resetter records Reset called;
       Reset -> observation OK; Step tool http_fetch -> ExecuteRequest has engagement/policy/scope/run; second step exceeds MaxSteps -> Done true/error; Reward returns rewards from seeded finding/poc/cleanup (or 0). */
}
```
- [ ] **Step 2: Run failing** → FAIL.
- [ ] **Step 3: Implement** env/reward; `Step` enforces max steps/budget, uses `policy.EvaluateV2` for lab auto-allow (if decision != auto_allow return observation error without executing), builds toolexec.ExecuteRequest exactly like engine.loadToolContext; reward sums weighted values (use `trajectory.ComputeRewards` or helper). Error handling: unknown episode, context cancel, tool error returned as observation `OK=false` with redacted error.
- [ ] **Step 4: Run `go test ./internal/rlenv -count=1`, vet, gofmt.**
- [ ] **Step 5: Commit** `git add internal/rlenv && git commit -m "feat(v2): add RL environment reset/step/reward"`

---

### Task 9: Config, engagement capture mode API, rtw/rtd wiring + end-to-end capture test + docs

**Files:**
- Modify: `internal/config/config.go`, `internal/config/config_test.go`, `internal/api/engagements.go`, `internal/api/server.go` (route for trace capture mode via engagement update/GET), `cmd/rtw/main.go`, `cmd/rtd/main.go` (api deps if needed), `internal/engine/engine.go`? (not needed), `internal/trajectory/assembly.go` hook? add `RecomputeRewards` endpoint maybe via API optional.
- Create: `internal/trajectory/e2e_test.go`, `docs/guides/training-data-pipeline.md`, `internal/rlenv/lab_reset.go` (production LabResetter using compose/dind? implement `CommandLabResetter{ComposeFile, Project, Lab string, TargetURL string}` running `docker compose`? rtw container may not have docker CLI for compose (only dind API). Implement LabResetter using `dind.Client` container list/restart for lab container? The lab service runs in host compose, not dind; rtw can't reach host compose. For U7 plan, define `HTTPLabResetter` interface/callback injected; production wiring in rtw can use a reset script hook via env `RT_LAB_RESET_CMD` executed? rtw container has no shell? alpine has sh; can run command; but restarting compose lab from rtw container lacks docker socket/compose. Alternative: `rlenv` used externally by training harness on host with access to compose; expose `rlenv` as library/CLI? Plan Task 8 tests fake; Task 9 can provide `cmd/rlenv-server`? Hmm keep scope: `internal/rlenv` library API callable by training scripts running with Docker access (outside rtw); Task 9 docs + config only. Don't promise production reset not implementable; define `LabResetter` implemented by `ComposeLabResetter` in `cmd/rlenv-cli`? Maybe defer to training scripts; U7 spec says `rlenv` reset with lab; we can implement `ComposeLabResetter` using `exec.Command("docker","compose",...)` on host machine where training/eval runs (not inside rtw); package `internal/rlenv/lab_reset_compose.go` uses exec with `COMPOSE_PROJECT_NAME`/env; tests skip live. Good.
- Config: `TraceCaptureMode` env `RT_TRACE_CAPTURE` default `off` validate; `DatasetDir` `RT_DATASET_DIR` default `DataDir/datasets`; `TraceMaxBlobBytes` default 2MiB; `TraceSampleRate` default 1.0 (0..1).
- Engagement API: request/response add `trace_capture_mode` (optional; default off; validate enum; update persists; audit event on change? optional).
- rtw wiring: create blobstore/sealer + redactor (existing vault.Service redactor? rtw currently creates toolexec with redactor? Task 15 of U1 will add redactor; until U1 lands, rtw can create `vault.NewRedactor()` and register secrets... For U7 plan assumes U1 completed (vault exists). Create trajectory.Service/CaptureService, set `gatewayClient.Capturer = captureSvc`; engine config no change; also expose reward recompute after run complete? Engine doesn't know capture; capture service creates llm_calls; `Assembler` can be invoked lazily by exporter? Better exporter calls `Assembler.AssembleRun`/`ComputeRewards` for runs not yet assembled; rtw can also hook run completion to assemble/reward via engine callback? Add lightweight hook in `worker.go` after HandleJob `run`/`resume` completes: call `Assembler.AssembleRun`+`ComputeRewards` best-effort if configured; wire in rtw. Need modify engine? Could avoid engine change by exporter assembling on demand; Task 9 can have `rtexport` call assembler for trajectories missing steps/rewards. Let's specify exporter ensures assembly & rewards before export; rtw just wires CaptureService. Simpler.
- e2e test: fake SSE provider server + real store/queue/gateway/agents/engine + capture service mode full + vault redactor with a known secret; run planner→worker tool→report flow (reuse engine e2e harness pattern minimal); assert llm_calls captured for each role, reasoning blobs captured, trajectory + steps + rewards assembled, exported SFT rows parse, no secret in DB/blob/export. Add `cmd/rtexport` invocation via function.
- Docs `docs/guides/training-data-pipeline.md`: capture config, schemas (SFT/DPO/RL/raw), teacher DeepSeek setup in DB, dataset curation/filtering, train student (LoRA SFT→DPO→GRPO) steps external, eval metrics, privacy/redaction/ToS/license.

- [ ] **Step 1: Write failing tests** (config env parsing; API trace_capture_mode validation/persist; e2e capture test; compose resetter command builder test) → FAIL.
- [ ] **Step 2: Run failing** → FAIL.
- [ ] **Step 3: Implement** config/API/wiring/e2e/docs/resetter; keep `"rtw ready"` logs; ensure capture off default doesn't affect existing tests.
- [ ] **Step 4: Run full `docker compose run --rm gotool go test ./... -count=1`, `go vet ./...`, `gofmt -l .`; verify `cmd/rtexport` builds.**
- [ ] **Step 5: Commit** `git add internal/config internal/api cmd/rtw internal/trajectory internal/rlenv docs/guides/training-data-pipeline.md && git commit -m "feat(v2): wire trajectory capture end-to-end and document training pipeline"`

---

## Plan Self-Review Notes

- Spec coverage: reasoning capture (Task 1), schema/store/engagement mode (Task 2), encrypted blob + redaction (Task 3), gateway/agents capture all calls/attempts + prompt version (Task 4), trajectory assembly + reward labels from verification/cleanup/scope/report (Task 5), knowledge lake FTS/provenance/license (Task 6), exporter SFT/DPO/RL/raw + manifest/splits/no secrets (Task 7), rlenv reset/step/reward with anti-hack policy enforcement (Task 8), config/API/wiring/e2e/docs/teacher-student guide (Task 9). Teacher DeepSeek V4.1 Flash is configured as DB provider profile; captured model/prompt/harness versions allow distillation.
- Type consistency: `gateway.Capturer`/`CallCapture`, `trajectory.CaptureService`, `trajectory.BlobStore`, `trajectory.Assembler`, `trajectory.ComputeRewards`, `knowledge.Service`, `rlenv.Env` names match across tasks.
- All Go/test commands Docker-only; each task commits without pushing; secrets never stored/exported.
