# Global Site AI Assistant (Site-Wide Supervisor)

The global AI assistant is a floating **Ask AI** panel available on every authenticated page. It is a site-wide Supervisor: it can read data across all engagements, runs, findings, reports, the CVE knowledge base, logs and settings, and it can prepare confirmation-gated action cards. It never executes a mutation by itself.

- Backend: `internal/agents/assistant.go`, `internal/engine/assistant_*.go`, `internal/api/assistant*.go`, `internal/store/assistant*.go`
- Frontend: `web/components/GlobalAssistant.tsx`, `web/components/AssistantActionCard.tsx`
- Spec: `docs/superpowers/specs/2026-12-19-pwnix-global-site-assistant-addendum.md`
- Plan: `docs/superpowers/plans/2026-12-19-pwnix-global-site-assistant.md`

## 1. Operator experience

Open **Ask AI** from the launcher in the app shell. The panel is non-modal (`role="dialog"`), supports Escape/focus return, and keeps a pending-action badge visible while cards await a decision.

- Threads are global and independent of any engagement or run.
- Page context (route, visible entity IDs, locale) is an advisory hint only. It is never authorization, scope proof or a substitute for a tool read.
- The UI language follows the static UI locale. The operator may write Vietnamese or English; the assistant replies in the operator's language and may store Vietnamese chat text, reply text, thread titles and rejection reasons. Canonical documents, prompts, tool descriptions, generated summary labels/keys and audit events remain English; operator-supplied values inside summaries (notes, goals, reason text, scope notes and playbook parameter values) are preserved in the operator's language, trimmed and bounded but never translated.
- The browser stores only the last thread ID in `localStorage` (`rt.assistant.threadId`). Chat history and actions are server-side.
- The panel streams thread events with SSE and can reconnect using `after_seq`.
- Action cards render server-provided titles, fields, consequences, status and expiry. The browser never invents model-generated buttons or links.

## 2. Read coverage and the 50-tool catalog

The model sees exactly 50 tools: **36 read-only**, **12 proposal-only** and **2 action-read** tools. The catalog is tested by `TestAssistantReadCoverageMatrixExactToolCatalog`; keep this table and the catalog in sync.

| UI area | Tools |
|---|---|
| Dashboard and usage | `get_site_overview`, `get_usage_stats` |
| Engagements | `list_engagements`, `get_engagement`, `propose_create_engagement`, `propose_update_engagement`, `propose_activate_engagement`, `propose_archive_engagement` |
| Scope and policy | `get_engagement`, `get_policy_summary`, `propose_add_scope_rule`, `propose_delete_scope_rule`, `propose_update_policy` |
| Runs, graph and cases | `list_runs`, `get_run`, `get_run_graph`, `list_case_items`, `propose_start_run`, `propose_run_control` |
| Findings | `list_findings`, `get_finding` |
| Reports | `list_reports`, `get_report_summary`, `propose_request_report` |
| Approvals | `list_approvals` |
| Playbooks | `list_playbooks`, `propose_run_playbook` |
| ATT&CK | `list_attack_steps` |
| Tool catalog | `list_tools` |
| CVE library | `kb_search`, `kb_get`, `kb_stats` |
| Curator and CVE research | `cve_curator_status`, `list_curator_runs`, `cve_research_status` |
| Audit and system logs | `list_audit_events`, `list_system_logs` |
| Vault and loot | `list_vault_entries`, `list_loot` |
| Providers | `list_providers` |
| Lab | `list_lab_services`, `list_lab_settings` |
| Cloud | `list_cloud_settings`, `list_cloud_accounts`, `list_cloud_credentials` |
| Sessions | `list_sessions` |
| Rate limits | `list_rate_limits` |
| Cleanup | `get_engagement`, `get_run`, `propose_cleanup` |
| Assistant actions | `get_assistant_action`, `list_assistant_actions` |
| Topology | `get_topology` |

Read tools are read-only and bounded. Tool output is never inserted into the system prompt; it is nonce-wrapped as untrusted data. Per-call output is capped at 32 KiB, per-turn tool output at 64 KiB, and a turn allows at most 6 model iterations and 12 tool calls.

## 3. Proposal, confirm and reject

A mutation has three stages:

1. **Propose** — the model calls one `propose_*` tool. The engine validates the typed arguments, stores one `pending` row in `assistant_actions` and returns a bounded summary. No target, scope, policy, run, report, sandbox or provider row changes.
2. **Review** — the operator sees the card with the target, fields, consequences, status and expiry. Pending cards expire after **15 minutes**.
3. **Confirm or reject** — only the authenticated operator API can move a card to `executing`. The API re-reads the current row, recomputes the payload hash, revalidates live authorization/policy and executes through the same shared helpers and engine methods as the UI. Reject records a reason and never executes.

Safety rules enforced in code and tests:

- The model has no confirm, approve, execute or apply tool.
- The model cannot bypass an approval, activate an engagement implicitly, add scope implicitly, execute tools or touch a sandbox.
- A proposal is never claimed as done. The reply may only say the action is pending operator confirmation.
- Confirming a succeeded card is idempotent: the same durable result is returned and no second side effect occurs.
- A tampered payload, expired card, superseded card, cross-thread confirm, unknown action or non-pending card fails with a stable 409/404 code and no mutation.
- A claimed action older than 5 minutes after a crash is recovered as `failed` with `interrupted`.

### Action types

| Action type | Payload target | Effect after confirm |
|---|---|---|
| `engagement.create` | engagement | Creates a **draft**; no scope and no activation |
| `engagement.update` | engagement | Updates only the listed fields |
| `engagement.activate` | engagement | Activates after validating dates/status |
| `engagement.archive` | engagement | Archives the engagement |
| `scope.add` | scope | Adds one scope rule |
| `scope.delete` | scope | Deletes one explicit rule of that engagement |
| `policy.update` | policy | Applies a validated full policy merge |
| `run.start` | run | Starts a run with `origin=supervisor` |
| `playbook.run` | playbook | Starts a catalog playbook with validated params |
| `report.request` | report | Enqueues report generation for a run |
| `run.control` | run | Pause, resume or stop an existing run |
| `cleanup.propose` | cleanup | Records an advisory cleanup proposal; it does not execute cleanup |

Creating an engagement always produces a draft. Activation, scope and policy remain separate cards; a create card cannot add them implicitly.

## 4. Approvals, caps and cleanup

Confirmation is not an approval shortcut.

- Tool invocations still pass the normal scope, policy, approval and sandbox pipeline in the worker.
- Confirming an assistant action never creates an approval row, never approves an existing approval and never consumes a pending approval.
- Playbook dispatch caps are checked before any run/playbook rows are created. A playbook cap failure returns an action failure (`cap_reached`) and leaves no playbook run behind.
- Run start itself has no pre-create cap check: `Engine.StartRun` queues the run normally, and worker tool-action caps/approvals still apply later. A later cap failure can therefore leave a failed run with its audit trail; confirmation never bypasses the cap.
- Run start rechecks live engagement authorization at confirm time; an archived, expired or otherwise unauthorized engagement fails closed.
- Playbook start rechecks the catalog, parameters and engagement environment.
- `cleanup.propose` is advisory only. Actual cleanup remains the existing cleanup orchestrator/tool path with its own approvals and evidence.

## 5. Boundary with V3 Campaign Concierge

The global assistant is a site-wide supervisor, not V3 Campaign Concierge. It does not own campaign strategy, plan versioning, campaign schedules, approval policy design, lab-first replay or trigger notification workflows. It may read and propose the same engagement/scope/policy primitives those features use, but every mutation still goes through an operator-confirmed action card. V3 remains the campaign-centric product capability; GA remains the cross-site read/propose surface.

## 6. Privacy and secret handling

- Tool outputs, audit events and SSE payloads never include `payload_json`, model text, raw tool output, payload hashes or secret material. The action-read tools `get_assistant_action` and `list_assistant_actions` do return the bounded action summary, and that summary intentionally contains the operator-supplied values being confirmed, including notes, goals and reason text. Generated summary labels/keys remain English; operator values remain in their original language.
- Vault/loot/provider/cloud/session/approval rows are read through bounded projections. Encrypted blobs and dedicated secret fields are omitted; free text is passed through the shared redactor.
- Fake keys, bearer tokens, passwords and encrypted bytes are covered by the Task 9 secret sweep across read tools, action payloads/summaries, events, API responses and logs.
- System and audit log lines are parsed and redacted; arbitrary raw lines are returned as bounded, untrusted strings.
- Prompt injection in engagement names/notes, CVE text, reports, logs or tool output is treated as data. It cannot create a confirm tool or execute an action. A model may still propose a card in response to malicious text; the card remains pending and only the operator can confirm it.
- Training capture of assistant chat is off by default. Settings → General → "Site-wide AI assistant chat" (`assistant_trace_capture_mode`: `off|metadata|full`, still capped by `PWNIX_TRACE_CAPTURE`) stores the conversation as a `source=assistant` trajectory (one per thread, no engagement) after redaction. Because the assistant reads every campaign, enabling `full` can put cross-campaign details into training data. See [training-data-pipeline.md](training-data-pipeline.md).
- Operator chat text, assistant replies, titles and rejection reasons may be Vietnamese by policy. Canonical English storage rules still apply to every other persisted document.

## 7. API routes and limits

All routes accept the normal app authentication: either a `Bearer` token or the `rt_token` HttpOnly cookie. Mutations require the authenticated operator session.

| Method and path | Purpose | Limits/behavior |
|---|---|---|
| `GET /api/v1/assistant/threads` | List threads, newest first | `limit` default 20, max 50; cursor `before` |
| `POST /api/v1/assistant/threads` | Create a thread | Title ≤200 runes; context ≤4096 bytes, ≤20 keys |
| `GET /api/v1/assistant/threads/{id}` | Read one thread | 404 when unknown |
| `GET /api/v1/assistant/threads/{id}/messages` | List messages | `limit` default 100, max 200; cursor `before` |
| `POST /api/v1/assistant/threads/{id}/messages` | Append an operator message and enqueue `assistant_turn` | Text ≤8000 runes; 202 with `job_id`; 503 when the engine is unavailable |
| `GET /api/v1/assistant/threads/{id}/events` | SSE thread events | `after_seq` cursor; safe event payloads only |
| `GET /api/v1/assistant/threads/{id}/actions` | List action cards | `status` filter; `limit` default 20, max 50; pending/executing sort first |
| `POST /api/v1/assistant/actions/{id}/confirm` | Confirm and execute one card | Body `thread_id`, `payload_hash`; 409 terminal/stale states |
| `POST /api/v1/assistant/actions/{id}/reject` | Reject one card | Body `thread_id`, optional reason ≤300 runes |

Action summaries are capped at 64 fields / 16 KiB. Payloads are typed, canonical JSON (≤64 KiB) and are never returned by list/confirm/reject responses.

## 8. Troubleshooting

**No reply after sending a message.** The message POST returns 202 and enqueues `assistant_turn`. Check that `rtd`/the worker is running and the queue is being claimed (`rtw` logs). A 503 means the API has no engine configured. A provider/model failure appears in the job/run logs and as a failed assistant turn, not as a successful reply.

**No provider/model configured.** The router falls back to the first active provider profile and its default model. If none exists, the turn fails with a provider configuration error. Configure an active provider and default model under Settings → Providers, then resend.

**No token / 401.** The panel uses the normal app session; there is no separate assistant token input. Log in again. Do not paste secrets into chat.

**SSE disconnects.** Reconnect with the last seen `after_seq`; the server replays later events. Heartbeats keep proxies from closing an idle stream. If the stream is disabled by a proxy, use the message/action list endpoints.

**Action card expired or superseded.** `action_expired` means the 15-minute TTL passed; ask again. `action_superseded` means a newer card targets the same resource; review the newest card. `action_stale` means the stored payload changed after review; refresh and review the latest action. `action_cross_thread` means the card belongs to another conversation. `action_not_pending` means it already succeeded/failed/rejected/expired.

**Confirm failed with `cap_reached`, `engagement_not_authorized`, `playbook_*` or `invalid_argument`.** Validation failures write nothing. Playbook cap failures create no playbook/run rows. Run starts are not capped at creation; a later worker cap failure can leave a failed run with its audit trail. Fix the underlying engagement/scope/policy/cap or provide valid parameters, then create a fresh card. Confirm always revalidates against current state; it does not trust proposal-time facts.

**No action card appears.** The model only creates cards through proposal tools. If a read failed (`not_found`/`unavailable`) or authorization rejected the proposal, no card exists. Check the assistant reply and audit events.

**Secrets look redacted.** That is intentional. Encrypted vault/cloud material is never returned; free text is redacted with `[REDACTED]`.

## 9. Verification commands

Run from the repository root. Docker Compose derives the isolated worktree project name from the directory (`pwnix-wt-ga-t9`); do not reuse the main stack's `pwnix` project.

```bash
docker compose run --rm gotool sh -c \
  'go test ./internal/engine ./internal/api -run "TestAssistantSecurity|TestAssistantE2E|TestAssistantAction" -count=1'

docker compose run --rm gotool sh -c \
  'go test ./... -count=1 -p 1 && go vet ./... && go build ./... && test -z "$(gofmt -l $(find . -name "*.go" -not -path "./web/*"))"'

# Fresh web volume: install dependencies before the first gate. A missing
# tailwind-merge install manifests as a node_modules resolution failure.
docker compose run --rm web sh -c 'npm ci'
docker compose run --rm web sh -c 'npm test && npm run build'
```

After the web build, restore generated files (`web/tsconfig.json`, `web/next-env.d.ts`) and remove `web/out`, `web/.next`, `web/test-results` and `web/tsconfig.tsbuildinfo`. The expected static HTML page count is 45.

The Task 9 E2E and security tests use a fake model gateway and a temporary SQLite store. They prove the assistant job, tool loop, confirmation executor, idempotency, stale-state rejection, caps, SSE payloads and redaction. They do **not** prove live provider behavior, real model compliance, sandbox execution or browser interaction; record those as separate environment-gated checks when actually run.
