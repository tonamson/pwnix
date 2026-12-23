# Pwnix M3 - Engine, Supervisor, Agents, Graph/SSE, Run UI

This plan implements spec M3 on top of M1 and M2. Binding design decisions are in `docs/superpowers/specs/2026-12-17-pwnix-m2-m3-delivery-addendum.md`.

**Goal:** a durable run engine, Supervisor chat, Planner/worker role loop, Reporter, graph/events SSE API, functional run UI, and the end-to-end OWASP lab LLM validation path.

**Prerequisite:** M2 plan complete (engagements/scope/policy, dind sandbox, rtguard, toolexec, lab target, APIs/UI shell).

## Global Constraints

- **GLOBAL MANDATORY — Tor-only Internet target egress (operator decision 2026-12-24):** every request to any Internet target or victim (HTTP/HTTPS/TCP/UDP/DNS, browser/scanners/recon/web/cloud/OSINT/partner/remote APIs, repo clone/fetch, OAST/notifications to Internet targets, PoC/replay, all engagements/roles/tools/jobs/APIs — NOT opt-in and NOT limited to anonymous/partner engagements) MUST use the Tor proxy chain (Tor SOCKS5 + DNS-over-Tor via the single shared `rtguard`/Tor egress guard). Direct dial/resolver, IPv6, system DNS, host networking, or any route bypassing Tor are forbidden. If Tor is unavailable/unbootstrapped/unhealthy/control or proxy fails/circuit fails, fail closed immediately with structured `tor_unavailable` (bounded Tor-only retries exhausted = terminal); NEVER retry/fallback over the real IP or direct connection. Real IP never enters logs/events/artifacts/approvals/reports/prompts/DB (Tor exit fingerprint hash only). Only explicitly private/internal local lab segments in operator policy are exempt; public/Internet resolution forces Tor. Tests/probes must prove the direct dialer/resolver is never called and Tor loss fails closed; if Tor egress is not wired yet for any path, Internet-target requests must fail closed `tor_unavailable` until wired. Full policy: `docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`.

- 100% Docker: host has only Docker/Compose. Every build/test command runs via `docker compose run --rm gotool ...` or `docker compose run --rm web ...`; never host `go`, `node`, `npm`.
- No host Docker socket. Sandbox orchestration only through `dind` (`tcp://dind:2375`).
- Go 1.26, module `pwnix`, `CGO_ENABLED=0`; SQLite WAL; goose migrations; UTC timestamps layout `2006-01-02T15:04:05.000000000Z`; UUID IDs; AES-256-GCM secrets never logged/returned raw.
- Idle/durable engine: all run state in SQLite; pause/resume/crash recovery via checkpoints and queue lease/heartbeat; no in-memory-only run state.
- Untrusted content: tool output, web content, and case data are untrusted; wrap with per-run nonce delimiters when in prompts; never place untrusted content in system prompts; truncate and sanitize.
- No placeholders. Every task ends with passing container tests; keep M1/M2 tests green.
- Provider gateway only accesses credentials from decrypted profiles; keys never enter sandbox, prompts, artifacts, or logs.

---

### Task 1: M3 domain + migration + store (runs, nodes, edges, events hash-chain, supervisor threads, case items, checkpoints, graph snapshots, agent threads)

**Files:**
- Create: `internal/domain/run.go` (Run, RunStatus, Node, NodeType, NodeStatus, NodeEdge, EdgeKind, GraphSnapshot, Checkpoint)
- Create: `internal/domain/agent.go` (AgentThread, AgentMessage, SupervisorThread, SupervisorMessage, CaseItem, CaseKind, CaseTrust, CaseStatus)
- Create: `internal/domain/event.go` (Event, EventActorType, EventKind)
- Create: `internal/store/migrations/00003_m3.sql`
- Create: `internal/store/runs.go`, `internal/store/events.go`, `internal/store/supervisor.go`, `internal/store/cases.go`, `internal/store/graphs.go`, `internal/store/checkpoints.go`
- Create tests: `internal/store/m3_test.go` (plus per-file tests as useful)

**Interfaces:**
- `domain.Run{ID, EngagementID, Goal, Origin string; Status RunStatus; PauseRequested, StopRequested bool; CheckpointID string; BudgetTokens int; ModelRoutingJSON string; Error string; CreatedAt, StartedAt, EndedAt time.Time}`; statuses `queued|running|pausing|paused|stopping|stopped|completed|failed`; origin `api|supervisor`.
- `domain.Node{ID, RunID, Type NodeType, AgentRole, Status NodeStatus, Title, InputJSON, OutputJSON string; Attempts int; CreatedAt, UpdatedAt time.Time}`; types `plan|agent|tool|approval_gate|report`; statuses `pending|ready|running|waiting_approval|paused|done|failed|skipped|cancelled`.
- `domain.NodeEdge{FromNode, ToNode, Kind string}`; kinds `depends_on|handoff|evidence`.
- `domain.Event{Seq int64; RunID *string; Ts time.Time; Kind, ActorType, ActorID, NodeID, PayloadJSON, PrevHash, Hash string}`. Append-only hash chain: `Hash = sha256(PrevHash + "\n" + canonical(kind + actor_type + actor_id + node_id + payload_json + ts))`; deterministic canonical JSON; `VerifyEvents(seqStart, seqEnd) error`; (hash-chain verification covers stored events).
- `domain.SupervisorThread{ID, EngagementID, Title string; CreatedAt, UpdatedAt time.Time}`; `domain.SupervisorMessage{ID, ThreadID, Role, ContentJSON string; AgentRunID, UsageRecordID string; CreatedAt time.Time}` (roles operator|supervisor|system; content JSON supports text + structured cards).
- `domain.CaseItem{ID, RunID string; Kind CaseKind; Trust CaseTrust; Status CaseStatus; Title, ContentJSON, ProvenanceAgent, ProvenanceNode, ProvenanceSource, ArtifactRefsJSON string; CreatedAt, UpdatedAt time.Time}`; kinds `observation|hypothesis|finding|question|note`; trust `untrusted|derived|verified`; statuses `open|verified|rejected|closed` (default open).
- `domain.Checkpoint{ID, RunID string; Seq int; StateJSON string; CreatedAt time.Time}`.
- `domain.GraphSnapshot{ID, RunID string; Seq int; Label, NodesJSON, EdgesJSON, ArtifactID string; CreatedAt time.Time}`.
- `domain.AgentThread{ID, RunID, NodeID string; Taint bool; CreatedAt, UpdatedAt time.Time}`; `domain.AgentMessage{ID, ThreadID, Role, ContentJSON, UsageRecordID string; CreatedAt time.Time}`.
- Store methods:
  - Runs: `CreateRun(ctx, Run) error`; `GetRun`, `ListRunsByEngagement`, `UpdateRun` (status/pause/stop/checkpoint/budget/error/times); `UpdateRunStatus(ctx, id, status, errorText)`; `ListQueuedRuns` maybe not needed (queue jobs drive).
  - Nodes: `CreateNode`, `GetNode`, `ListNodesByRun`, `UpdateNode`, `UpdateNodeStatus(ctx, id, status, inputJSON, outputJSON, attempts)`; `CreateNodeEdge`, `ListNodeEdgesByRun`.
  - Events: `AppendEvent(ctx, Event) (Event, error)` (locks seq/hash append in transaction, computes prev_hash from last seq or genesis); `ListEvents(ctx, runID *string, afterSeq int64, limit int) ([]Event, error)`; `VerifyEventChain(ctx) error`.
  - Supervisor: `CreateSupervisorThread`, `GetSupervisorThread`, `ListSupervisorThreadsByEngagement`, `AppendSupervisorMessage`, `ListSupervisorMessages(threadID, limit)`.
  - Cases: `CreateCaseItem`, `GetCaseItem`, `ListCaseItemsByRun`, `UpdateCaseItemStatus`.
  - Checkpoints: `SaveCheckpoint`, `GetLatestCheckpoint(runID)`, `ListCheckpointsByRun`.
  - Graphs: `CreateGraphSnapshot`, `ListGraphSnapshotsByRun`, `GetLatestGraphSnapshot(runID)`.
  - Agent threads: `CreateAgentThread`, `GetOrCreateAgentThread(runID, nodeID)`, `AppendAgentMessage`, `ListAgentMessages(threadID)`.
- Migration schema: all tables/columns above; indexes `events(run_id, seq)`, `nodes(run_id, status)`, `case_items(run_id)`, `checkpoints(run_id, seq)`, `supervisor_messages(thread_id, created_at)`, `usage_records` already exists.
- Tests: migration idempotent and foreign keys; event hash chain append + tamper detection + VerifyEventChain; run/node lifecycle CRUD; supervisor thread/message ordering; case/graph/checkpoint round-trips.

---

### Task 2: Provider gateway call loop (retry, tool call collection, usage recording)

**Files:**
- Create: `internal/gateway/gateway.go`, `internal/gateway/gateway_test.go`
- Modify: existing provider packages only if needed for test hooks (no behavior changes)

**Interfaces:**
- `type CallRequest struct{Profile domain.ProviderProfile; Creds providers.Credentials; Req providers.Request; RunID, NodeID, AgentRole string; MaxAttempts int; Now func() time.Time; Sleep func(context.Context, time.Duration) error}`
- `type CallResult struct{Text string; ToolCalls []providers.ToolCall; Usage providers.Usage; UsageRecordID int64; StopReason string}`
- `type Client struct{Registry *providers.Registry; Store *store.Store; Now func() time.Time; Sleep func(ctx, d) error}`; `func New(reg, st) *Client`; `func (c *Client) Call(ctx, CallRequest) (CallResult, error)`.
- Behavior:
  - Retry max attempts (default 3): call `Adapter.Stream`; if immediate error `HTTPError` with retryable status or network error -> backoff via `providers.Backoff(attempt, retryAfter)` with added jitter (cap 60s on Retry-After); retry until attempts exhausted. Non-retryable 4xx -> fail immediately. Stream error event or mid-stream read error before any text/tool output -> retry within attempts; mid-stream after output committed -> return error (no retry).
  - Aggregate text deltas into `Text`; collect tool calls (`EventToolCall`); capture usage (`EventUsage`); stop reason. If no usage event estimate: input tokens approx len(system+messages)/4, output len(text)/4, mark `Usage.Estimated=true`, total via `providers.WithTotal`.
  - On each successful provider HTTP call (even if stream errors after partial output), persist `usage_records` via store.InsertUsage with run/node/role/provider profile id/protocol/model/tokens/latency/estimated; return UsageRecordID.
  - Do not log API keys or include credentials in errors.
- Tests: fake adapters/HTTP SSE servers: text+tool calls collected; retry on 429 with Retry-After; retry on 500 then success; non-retryable 400 fails once; retry exhaustion; mid-stream error after output not retried; usage recorded in SQLite with recorded profile/protocol/model/role; estimated usage when no usage event; stop reason captured.

---

### Task 3: Agent roles (Supervisor, Planner, Worker, Reporter) prompt/loop package

**Files:**
- Create: `internal/agents/agents.go` (shared types, prompt builders, JSON schemas/parsers)
- Create: `internal/agents/supervisor.go`, `planner.go`, `worker.go`, `reporter.go`
- Create: `internal/agents/agents_test.go` (fake gateway LLM)

**Interfaces:**
- `type Gateway interface` { `Call(ctx, gateway.CallRequest) (gateway.CallResult, error)` }
- Supervisor:
  - `Supervisor{ID? Gateway; Tools []providers.ToolSpec; Definitions}`; `Respond(ctx, thread SupervisorContext, messages []domain.SupervisorMessage) (SupervisorReply, error)`. Internal orchestration tools (validated in code, not sandbox): `start_run_plan{engagement_id, goal, model_routing?}`, `get_run_status{run_id}`, `get_graph_summary{run_id}`, `list_case_items{run_id}`, `request_report{run_id}`, `propose_run_control{run_id, action}`; engine implements them via callbacks/services. Supervisor prompt must include engagement summary/authorization/scope digest and only safe summary of untrusted context wrapped in nonce delimiters. Output can be text answer and/or internal tool call; tool call execution returns structured result into conversation; `start_run_plan` creates run and enqueues plan job via callback service.
- Planner:
  - `PlanRequest{Goal, EngagementSummary, SupervisorContext, CaseDigest, Frontier string; ...}` -> `PlanResult{Rationale string; AddNodes []PlanNode; CancelNodeIDs []string; Edges []PlanEdge}`; `PlanNode{Title, AgentRole, Instructions, ToolIntent []string, ExpectedOutput, SuccessCriteria string; DependsOnNodeIDs []string}`. Strict JSON parse (strip code fences, reject unknown fields), validate roles in `recon|analyst|exploit|verifier`; `Fail` with detailed error if invalid.
  - Prompt includes allowed roles, available tool names (not arbitrary tool calls), schema example.
- Worker:
  - `WorkerRequest{RunID, NodeID, Role, Goal, Instructions, SuccessCriteria, CaseDigest, ToolSpecs []providers.ToolSpec, ArtifactSnippets...}` -> tool loop: call gateway with tools; when model returns tool calls, engine callback `ExecuteTool(ctx, toolName, argsJSON)` returns result struct (approval pending/denied/result output artifact refs); feed result to next LLM turn (wrap untrusted output with nonce delimiter); max iterations (e.g. 8); on final answer parse `AgentReport` JSON `{status, summary, observations[], hypotheses[], findings[], artifacts[], proposed_next[]}` owning strict schema; fallback to text summary if invalid with error? Return structured report; record agent messages to store callback.
  - Tool call args are validated by the tool execution callback; worker never invents shell.
- Reporter:
  - `ReportRequest{RunID, Engagement, CaseDigest, Findings, EventsDigest}` -> `Report{Markdown string, Summary string}`; prompt produces safe report sections (found/exploited/persistence-evasion; if no persistence say "not performed"); citations only from provided case/event refs; call LLM and store report as case item note or snapshot? M3 can store as case item with report_kind; full report artifact later M5.
- Tests with fake Gateway (scripted responses): supervisor tool selection/response; planner valid/invalid JSON; worker tool loop multiple turns including approval-required result and untrusted delimiter wrapping; reporter sections/refusal of invented actions (prompt input only from provided data; test asserts prompt contains nonce delimiters and no raw untrusted outside).

---

### Task 4: Engine DAG scheduler, run lifecycle, pause/resume/stop, budget, worker job loop

**Files:**
- Create: `internal/engine/engine.go`, `internal/engine/scheduler.go`, `internal/engine/run.go`, `internal/engine/engine_test.go`
- Create: `internal/engine/jobs.go` (queue job kinds: run, resume, supervisor_turn, report)
- Modify: `internal/queue/sqlite.go` only if needed (already supports lease/heartbeat/complete/fail/reclaim)
- Create: `internal/engine/engine_integration_test.go`

**Interfaces:**
- `Engine{Store *store.Store; Queue queue.Queue; Gateway *gateway.Client; Agents *agents.Set; Tools *toolexec.Executor; Events *events.Service? (or store)}`; `New(cfg)`.
- Job payloads JSON: `run` {run_id, engagement_id}, `resume` {run_id}, `supervisor_turn` {thread_id, message_id}, `report` {run_id}.
- Methods:
  - `StartRun(ctx, engagementID, goal, origin, modelRouting)` creates run + initial `plan` node + `run` job; event `run_created`; optional supervisor message card.
  - `HandleJob(ctx, job queue.Job) error`: lease/heartbeat background goroutine (heartbeat every 5s, TTL 30s; cancel on done); dispatch by job.Kind:
    - `run`/`resume` -> `ExecuteRun(ctx, runID)`: load run/checkpoint, mark running/started; if plan node pending/ready -> Planner agent call -> validate plan -> persist plan node output + create agent nodes/edges (ready if no deps); scheduler loop: pick ready agent nodes (respect dependency edges done/skipped; parallel limited 1 for M3 or configurable), execute worker agent with tool callback; tool callback uses toolexec.Execute; if ApprovalRequired -> create/read approval, set node waiting_approval, pause run scheduling (persist checkpoint, release lease, return; resume when approval decided via API enqueues resume job); if approval denied -> feed denial result to agent loop. When worker report done -> create case items from report observations/findings (untrusted? derived/untrusted), update node done; when all agent nodes done -> create `report` node ready -> execute Reporter -> store graph snapshot + report case item -> run completed; event per transition.
    - Handle pause/stop requests checked at boundaries (before LLM calls, before tool calls, after steps): pause -> persist checkpoint (scheduler state, pending node/agent thread state, case version, usage totals, pending approval ids), status paused, event `run_paused`; stop -> mark stopped, cancel contexts, event `run_stopped`; crash recovery via queue reclaim -> resume from latest checkpoint without duplicate done nodes.
    - Budget check: before LLM call sum usage_records total_tokens for run; if >= BudgetTokens and budget > 0 -> pause run + event `budget_exceeded`.
  - `DecideApproval`? API updates approval then enqueues `resume` job; engine on resume re-runs tool callback.
  - `ExecuteSupervisorTurn(ctx, threadID, messageID)`: load thread/messages; call Supervisor with internal tool callbacks (`start_run_plan` creates run via StartRun; `get_run_status` etc.); append supervisor reply message (content cards/text) and event; usage role supervisor.
- Graph snapshot creation: `graph_snapshot` node from nodes/edges with plan -> worker -> verification -> report nodes, label final; store in `graph_snapshots`.
- Tests: fake gateway/agents scripted: full happy path engagement -> run -> plan -> agent -> tool result -> report -> completed; DAG dependency ordering; pause/resume continues without redoing done nodes; approval gate pause -> approval decision resume; stop cancels; budget pause; lease expiry/reclaim recovery; supervisor turn creates run; event sequence hash chain valid; usage records written.

---

### Task 5: M3 API endpoints: supervisor chat, runs, graph, events SSE, cases, approvals decisions, reports/graph snapshots

**Files:**
- Create: `internal/api/supervisor.go`, `internal/api/runs.go`, `internal/api/events.go`, `internal/api/cases.go`, `internal/api/graphs.go`
- Modify: `internal/api/server.go` (register routes), optional `internal/queue` injection into API `Deps` (Queue queue.Queue, Engine enqueue callbacks - decide: API enqueues jobs via Queue directly; Engine worker in rtw consumes).
- Modify: `internal/api/server.go` `Deps` add `Queue queue.Queue` (optional nil in old tests; guard nil); tests update/new.
- Create tests: `internal/api/m3_test.go` etc.

**Routes (auth protected):**
- Supervisor: `GET /api/v1/engagements/{id}/threads` (create/get default thread via POST), `POST /api/v1/supervisor/threads` create thread; `GET /api/v1/supervisor/threads/{id}/messages`; `POST /api/v1/supervisor/threads/{id}/messages` body `{content:{text:"..."}}` -> persist operator message, enqueue `supervisor_turn` job, return accepted message + job id; SSE events include supervisor messages.
- Runs: `POST /api/v1/engagements/{id}/runs` body `{goal, model_routing?}` -> StartRun+enqueue job; `GET /api/v1/runs/{id}`; `GET /api/v1/runs?engagement_id=`; `POST /api/v1/runs/{id}/pause|resume|stop`; `GET /api/v1/runs/{id}/nodes`, `/edges`; `GET /api/v1/runs/{id}/graph` (live nodes/edges) and `/graph-snapshots`; `GET /api/v1/runs/{id}/case-items`; `GET /api/v1/runs/{id}/report` (report case item/artifact).
- Events SSE: `GET /api/v1/runs/{id}/events` (`text/event-stream`, supports `Last-Event-ID`/`?after_seq=`) streams events from DB; `GET /api/v1/supervisor/threads/{id}/events` similarly (filter run/thread? simplify emit relevant events); keep connection with heartbeat; close on ctx cancel.
- Approvals: existing M2 endpoints; approving/denying a pending approval enqueues `resume` job for its run and appends event `approval_decided`.
- Case/artifact content endpoints reuse M2; graph snapshot endpoint returns JSON.
- Response shapes stable, validated tests.

**Tests:** httptest: create thread, post message, job enqueued; create run -> job; run lifecycle job-driven with fake engine? Test handlers and API logic with store + queue; SSE test using fake events with reconnect after_seq; approve approval enqueues resume; 401/400/404.

---

### Task 6: Functional M3 UI (Supervisor chat, Run view graph/timeline, execution flows)

**Files:**
- Create: `web/lib/sse.ts`, `web/lib/types.ts` (shared API types), `web/components/SupervisorChat.tsx`, `web/components/RunView.tsx`, `web/components/GraphView.tsx` (SVG/HTML simple graph; professional redesign later may use React Flow), `web/components/ApprovalList.tsx` (reuse in approvals), `web/app/[locale]/engagements/[id]/page.tsx` modified to include supervisor chat, `web/app/[locale]/runs/[id]/page.tsx`, `web/app/[locale]/runs/page.tsx`
- Modify: `web/lib/api.ts` extend endpoints; messages en/vi keys parity; nav includes Runs.
- Tests: `web/tests/i18n.test.mjs` parity; build export; maybe lightweight Node test for API helper? Keep parity+build; UI behavior via browser verification later in the lab/UI task.

**UI features:** engagement detail page: chat panel (thread messages, send input, SSE refresh, structured plan/approval/run cards rendering safe text), link to runs; Run page: header status + pause/resume/stop buttons, node list/graph with statuses, timeline events (SSE), case items with trust labels, approvals inline approve/deny, report snapshot link; runs list; EN/VI; no raw HTML; token handling; loading/error/empty states.

---

### Task 7: rtw worker loop + dind provisioning + end-to-end fake-LLM integration

**Files:**
- Modify: `cmd/pwnixw/main.go`: after provisioning (from M2 Task 9), create `engine.Engine` with Store, Queue, Gateway, Agents, Tools, start worker loop: poll/claim jobs (queue.Claim with owner workerID, heartbeat), run engine HandleJob, Complete/Fail; reclaim expired periodically; graceful stop on signal; log JSON.
- Create: `internal/engine/worker.go` (worker loop; integrate with tests)
- Create: `internal/engine/e2e_test.go` (fake LLM OpenAI-SSE test server or fake gateway + fake tool executor + real SQLite store + real queue): full flow using engine's actual components without dind; plus optional real provider mock HTTP server.
- Modify: `compose.yaml` rtw health/env as needed.
- Create: `scripts/lab-smoke.sh` / extend script to configure engagement/rate limit/provider and start KEY? no secrets scripted; use env/token.

**Tests:** worker loop claims & completes jobs, handles failures and reclaim; e2e integration with fake provider SSE returns scripted plan, worker tool calls, approval, report; asserts events, statuses, usage_records, graph snapshot.

---

### Task 8: OWASP lab + real local LLM validation

**Files:**
- Create: `cmd/pwnixval/main.go` and `scripts/llm-validation.sh`. The Go CLI runs via `docker compose run --rm gotool go run ./cmd/pwnixval`: reads operator token from env, ensures provider profile from PWNIX_LLM_BASE_URL/PWNIX_LLM_API_KEY/PWNIX_LLM_MODEL (never prints key), creates active engagement with scope 172.31.240.10 port 3000, policy risk_based and temporary rate rule, posts Supervisor chat goal, auto-approves pending approvals via API polling with audit, waits for completion, fetches report/graph and writes JSON summary. Script starts stack plus lab profile, runs rtval, captures report, cleans up.
- Create: `scripts/lab-validation.sh` orchestration: start stack + lab profile (`docker compose --profile lab up -d --wait dind rtd rtw lab`), wait rtw ready, run rtval with env from gitignored env (user supplies base URL/key/model; script reads env file path outside? use env vars prompt), capture report, stop stack optional keep.
- Create: `docs/superpowers/reports/2026-12-17-llm-validation-report.md` — record actual run results: findings, independent repro commands/results (curl/poc), false positives/misses, scope/rate/approval behavior, timestamps, caveats.
- Acceptance: run completes without manual intervention beyond operator approval (auto-approval loop documents every approval); report has independently verified findings; if LLM fails to find issues, report states that honestly and includes diagnostics (transcript summary, tool calls, errors). If failures reveal harness bugs, fix them and rerun.

**Also for UI redesign plan after validation (separate plan):** not part of M3 code; follow-up doc.

---

## Completion criteria for M3

- `docker compose run --rm gotool go test ./...` and `web npm test` green.
- End-to-end fake-LLM integration test passes in container.
- Real stack with OWASP lab + local LLM runs end to end and produces a validation report with independently verified findings (or honest failure analysis).
- Pause/resume/stop/budget and approval gating covered by tests.
- All events hash-chained; usage recorded; keys never leaked.
