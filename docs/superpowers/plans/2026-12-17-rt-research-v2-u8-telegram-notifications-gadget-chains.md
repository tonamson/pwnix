# RT Research V2 U8 - Telegram Notifications & Gadget-Chain Composition Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Notify the operator via Telegram bot (token encrypted in SQLite, chat IDs allowlisted) whenever a vulnerability is found on an assigned target (low→critical, configurable) or a chain is discovered/upgraded; upgrade AI/engine to compose findings into verified gadget/exploit chains with evidence-backed severity escalation.

**Architecture:** Add `internal/notify` (Telegram sender + channel store + delivery queue job), `notification_channels`/`notification_deliveries` + `finding_chains`/`finding_chain_steps` tables (migration 00013), chain proposal/verification in agents + `internal/verify`/engine, and API/UI settings/chain views. Hooks enqueue `notify_finding` jobs after finding/chain state changes; sending is async, deduped, rate-limited, token-redacted, and never blocks run execution.

**Tech Stack:** Go 1.26 stdlib net/http + existing deps (chi, goose, modernc sqlite, testify), AES-256-GCM via `internal/secrets`, Next.js/React UI, Docker-only tests.

**Spec:** `docs/superpowers/specs/2026-12-17-rt-research-telegram-notifications-chaining-addendum.md`

## Global Constraints

- 100% Docker: all commands via `docker compose run --rm gotool ...` / `docker compose run --rm web ...`; never host go/node/npm.
- Telegram bot token is a secret: stored only as `bot_token_encrypted` (AES-256-GCM using `secrets.Sealer`) in SQLite; API returns masked/`set` bool only; token never in logs/errors/events/deliveries/UI/git; errors redact `bot<digits>:<token>` patterns; outbound only HTTPS to `api.telegram.org` (no redirects/other hosts).
- Notifications are async best-effort: enqueue `notify_finding` jobs; enqueue/send failures never fail findings/runs; dedupe per `(channel_id, dedupe_key)`; retries on 429/5xx using Retry-After/backoff, no retry on 400/401/403; persist attempts/last_error (redacted); message ≤4096 chars; HTML escaped or plain text.
- Severity filter: default `min_severity=low` (notify low/medium/high/critical; info optional); notify_on default `["new_finding","finding_verified","chain_created","chain_upgraded"]`; optional `engagement_filter`.
- Message content sanitized/redacted; no secrets/credentials/provider keys; untrusted text capped; include engagement/target/finding/chain/run identifiers (link if `public_base_url` configured).
- Chain severity only escalates with evidence: `verified` requires all member findings verified + end-to-end PoC replay from clean state by verifier + impact record; LLM-proposed severity is advisory, never auto-trusted; rejected/unverified chains stay appendix/candidate.
- AI prompts/playbooks: planner/analyst/exploit/verifier/reporter always consider composing findings into gadget/exploit chains; existing nonce untrusted wrapping and strict JSON/strict schema preserved.
- Migrations start at `00013_`; keep existing tests green; commit per task, no push; never stage `.commandcode/taste/taste.md` or `.superpowers/`.

## File Structure

| File | Responsibility |
|---|---|
| `internal/domain/notify.go`, `chain.go` | NotificationChannel (masked view), Delivery, FindingChain, ChainStep types/enums |
| `internal/store/migrations/00013_v2_notifications_chains.sql` | channel/delivery/chain/step tables |
| `internal/store/notify.go`, `chains.go` | CRUD, dedupe deliveries, chain steps |
| `internal/notify/service.go`, `telegram.go`, `message.go` | Channel secrets, message rendering, Telegram client, test message |
| `internal/engine/notify_job.go`, `chain.go` | `notify_finding` job handler; chain propose/verify handlers/events |
| `internal/verify/chains.go` | Chain verification state machine/severity rules |
| `internal/agents/{agents,planner,worker,verifier,reporter}.go` | Gadget-chain prompt guidance + chain proposal support |
| `internal/api/notifications.go`, `chains.go` | Settings Notifications CRUD/test/deliveries + chains endpoints |
| `cmd/rtw/main.go`, `internal/config/config.go` | Wire notifier/channel store/job; `RT_PUBLIC_BASE_URL` optional |
| `web/app/[locale]/settings/notifications/page.tsx`, `web/components/NotificationsClient.tsx`, findings/chain UI | Settings→Notifications UI + chain display; EN/VI messages |
| `internal/notify/e2e_test.go` | Fake Telegram + finding/chain flow e2e |

---

### Task 1: Domain/store/migration 00013 for notification channels, deliveries, chains

**Files:**
- Create: `internal/domain/notify.go`, `internal/domain/chain.go`, `internal/store/migrations/00013_v2_notifications_chains.sql`, `internal/store/notify.go`, `internal/store/chains.go`
- Test: `internal/store/v2_notify_chain_test.go`

**Interfaces:**
- `domain.NotificationChannel{ID, Name, Kind string; BotTokenEncrypted []byte; ChatIDsJSON string; Enabled bool; MinSeverity domain.Severity; NotifyOnJSON string; EngagementFilterJSON string; CreatedAt, UpdatedAt time.Time}`; masked view `{ID, Name, Kind, TokenSet bool, TokenMasked string, ChatIDsJSON, Enabled, MinSeverity, NotifyOnJSON, EngagementFilterJSON, UpdatedAt}`.
- `domain.NotificationDelivery{ID, ChannelID, DedupeKey, EventKind, FindingID, ChainID, RunID, ChatID, Status, Attempts int, LastError, MessageSHA256 string, SentAt, CreatedAt, UpdatedAt}`; statuses `queued|retrying|sent|failed|skipped`.
- `domain.FindingChain{ID, EngagementID, RunID, Title string; Status string; ChainSeverity domain.Severity; Summary, PrerequisitesJSON, StepsJSON, Impact, Remediation, VerificationRecordJSON, ProvenanceAgent, ProvenanceNode string; CreatedAt, UpdatedAt time.Time}`; statuses `candidate|verified|rejected`; `domain.FindingChainStep{ID, ChainID string; Seq int; FindingID, StepRole, Description, EvidenceRefJSON string}`.
- Store: channel CRUD `CreateNotificationChannel/GetNotificationChannel/ListNotificationChannels/UpdateNotificationChannel/DeleteNotificationChannel`; deliveries `CreateNotificationDelivery` (return conflict/duplicate if `(channel_id,dedupe_key)` exists — use `ErrConflict` mapped or `InsertNotificationDeliveryIfNew(ctx, d) (created bool, err error)`), `UpdateNotificationDelivery`, `ListNotificationDeliveries(channelID, limit)`, `ListNotificationDeliveriesByDedupe`; chains `CreateFindingChain/GetFindingChain/ListFindingChainsByRun/ListFindingChainsByEngagement/UpdateFindingChainStatus+Severity/AddFindingChainStep/ListFindingChainSteps`; `ListFindingsByIDs`.

- [ ] **Step 1: Write failing tests** (`internal/store/v2_notify_chain_test.go`)
```go
func TestNotificationChannelDeliveryDedupeAndChainSteps(t *testing.T) {
    /* open store temp DB; create channel with encrypted blob; round-trip List; create delivery (ch, key "f1:new_finding") -> created=true; second same -> created=false/ErrConflict;
       create engagement? finding via store.CreateFinding; create chain candidate + steps seq 1,2; Get/List chains by run; update chain verified/critical; FK cascade channel deliveries. */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/store -run TestNotificationChannelDeliveryDedupe -count=1` → FAIL.
- [ ] **Step 3: Implement** migration `00013_v2_notifications_chains.sql`: `notification_channels(id PK, name, kind TEXT NOT NULL DEFAULT 'telegram', bot_token_encrypted BLOB NOT NULL, chat_ids_json TEXT NOT NULL DEFAULT '[]', enabled INTEGER NOT NULL DEFAULT 1, min_severity TEXT NOT NULL DEFAULT 'low', notify_on_json TEXT NOT NULL DEFAULT '["new_finding","finding_verified","chain_created","chain_upgraded"]', engagement_filter_json TEXT NOT NULL DEFAULT '[]', created_at, updated_at)`; `notification_deliveries(id PK, channel_id FK notification_channels ON DELETE CASCADE, dedupe_key TEXT NOT NULL, event_kind, finding_id DEFAULT '', chain_id DEFAULT '', run_id DEFAULT '', chat_id, status, attempts INTEGER DEFAULT 0, last_error DEFAULT '', message_sha256 DEFAULT '', sent_at DEFAULT '', created_at, updated_at, UNIQUE(channel_id, dedupe_key))`; `finding_chains(id PK, engagement_id TEXT NOT NULL, run_id TEXT NOT NULL DEFAULT '', title, status TEXT DEFAULT 'candidate', chain_severity TEXT DEFAULT 'low', summary DEFAULT '', prerequisites_json DEFAULT '[]', steps_json DEFAULT '[]', impact DEFAULT '', remediation DEFAULT '', verification_record_json DEFAULT '{}', provenance_agent DEFAULT '', provenance_node DEFAULT '', created_at, updated_at)`; `finding_chain_steps(id PK, chain_id FK finding_chains ON DELETE CASCADE, seq INTEGER NOT NULL, finding_id TEXT NOT NULL, step_role DEFAULT '', description DEFAULT '', evidence_ref_json DEFAULT '[]', UNIQUE(chain_id, seq))`; indexes. Store CRUD, enum validations, `InsertNotificationDeliveryIfNew` using `INSERT OR IGNORE`/rows affected (or ON CONFLICT DO NOTHING returning bool), timestamps.
- [ ] **Step 4: Run `go test ./internal/store -count=1`, vet, gofmt.**
- [ ] **Step 5: Commit:** `git add internal/domain/notify.go internal/domain/chain.go internal/store/migrations/00013_v2_notifications_chains.sql internal/store/notify.go internal/store/chains.go internal/store/v2_notify_chain_test.go && git commit -m "feat(v2): add notification channel, delivery and finding chain store"`

---

### Task 2: Notify service — encrypted channel config, redacted message rendering, Telegram client

**Files:**
- Create: `internal/notify/message.go`, `internal/notify/telegram.go`, `internal/notify/service.go`, tests `message_test.go`, `telegram_test.go`, `service_test.go`

**Interfaces:**
- `notify.Service{Store *store.Store; Sealer *secrets.Sealer; Redactor *vault.Redactor; HTTP *http.Client; Now func() time.Time; TelegramBaseURL string (default "https://api.telegram.org")}`
  - `CreateChannel(ctx, ChannelInput) (*domain.NotificationChannel, error)` seals `BotToken` via Sealer; `UpdateChannel(ctx, id, ChannelUpdate)` (empty token keeps existing; new token re-seals); `ListMasked(ctx) ([]MaskedChannel, error)`; `DeleteChannel(ctx, id) error`; `ValidateChannel`.
  - `RenderMessage(ctx, evt NotifyEvent) (string, error)` with fields `{EventKind, EngagementName, Target, Finding *domain.Finding, Chain *domain.FindingChain, Steps []domain.FindingChainStep, MemberTitles map[string]string, RunID, BaseURL}`; plain text with sections; severity/status labels; sanitize via Redactor + truncate ≤4096 chars; no token/secret; escape if parse_mode used (use plain text by default to avoid injection/format bugs).
  - `SendTelegram(ctx, token string, chatID int64, text string) (messageID int64, retryAfter time.Duration, err error)` — POST `{base}/bot<token>/sendMessage` JSON `{chat_id, text, disable_web_page_preview:true}`; HTTP client timeout 10s; redirects disabled (checkRedirect returns http.ErrUseLastResponse); response parse `{ok, result:{message_id}, error_code, description, parameters:{retry_after}}`; classify HTTP 429/5xx retryable vs 400/401/403 permanent; sanitize errors with `RedactToken(errText)` replacing `bot\d+:[A-Za-z0-9_-]+` and literal token.
  - `SendTest(ctx, channelID string) ([]ChatTestResult, error)` sends test message to each configured chat id; returns per-chat sanitized ok/error.
  - `RedactToken(text, token string) string`.

- [ ] **Step 1: Write failing tests**
```go
func TestChannelTokenEncryptedAndMasked(t *testing.T) {
    /* real store + sealer; CreateChannel bot token "123:ABCxyz"; DB raw file bytes do not contain token; ListMasked shows TokenSet true, TokenMasked "****" no token; UpdateChannel empty token preserves encrypted value; new token replaces. */
}
func TestTelegramSendRetryAndRedaction(t *testing.T) {
    /* httptest fake server at base URL: 200 {ok:true,result:{message_id:7}} -> nil err; 429 {ok:false,parameters:{retry_after:2}} -> retryable+2s; 500 retryable; 400 non-retryable; error string never contains bot token; request path /bot123:ABCxyz/sendMessage body chat_id/text. */
}
func TestRenderMessageChainAndFindingSanitized(t *testing.T) {
    /* finding title/impact containing secret/email -> redacted, length <=4096, includes severity/engagement/target; chain message lists steps order + chain severity + member ids; no token. */
}
```
- [ ] **Step 2: Run failing** → FAIL.
- [ ] **Step 3: Implement** service/telegram/message; use `crypto/tls` default verification; context timeouts; token redaction helpers; never log token; `SendTelegram` path escapes token? Telegram tokens contain `:`; build URL `base + "/bot" + url.PathEscape(token) + "/sendMessage"` but PathEscape escapes colon -> Telegram expects literal colon? `/bot<token>/sendMessage` with token `123:ABC` colon is valid path; use url.URL Path concatenation carefully keeping colon (colon allowed in path segment); test. HTTP client redirects disabled; status handling.
- [ ] **Step 4: Run `go test ./internal/notify -count=1`, vet, gofmt.**
- [ ] **Step 5: Commit:** `git add internal/notify && git commit -m "feat(v2): add sanitized Telegram notification service"`

---

### Task 3: Notification job handler, hooks and dedupe/retry policy

**Files:**
- Create: `internal/engine/notify_job.go`, `internal/engine/notify_job_test.go`
- Modify: `internal/engine/jobs.go` (job kind `notify_finding`), `internal/engine/engine.go` (Config `Notifier *notify.Service`), `internal/verify/service.go` (optional NotifyEnqueuer hook on finding create/verify), `cmd/rdt`? (`cmd/rtd` API deps? enqueue via engine? Hooks in engine/verify used by rtw + API?), `internal/api/approvals`? no.

**Interfaces:**
- `const JobKindNotifyFinding = "notify_finding"`; `NotifyFindingPayload{FindingID, ChainID, EventKind, EngagementID, RunID, Severity, DedupeKey string}`; `Engine.EnqueueNotification(ctx, payload) (string, error)` (dedupe key computed by caller; enqueue best-effort helper `EnqueueNotificationBestEffort`).
- `Engine.ExecuteNotifyFinding(ctx, payload) error`: load finding/chain (via store) for facts; get enabled channels; for each channel matching severity (`severityRank(payload.Severity) >= severityRank(channel.MinSeverity)` and engagement filter empty or contains engagement); for each chat id: insert delivery if new (dedupe key `payload.DedupeKey + ":" + chatID`), render message via notify.Service, send via Telegram with retries inline? Prefer job handles attempt(s): loop attempt up to 3 with Retry-After/backoff (respect ctx/timeout cap), update delivery attempts/status/last_error/sent_at, append events `notification_sent`/`notification_failed`; skip if disabled/no channels; use redactor; never fail job on per-channel permanent error (record failed, continue other chats); return nil unless infra/store failure? Best-effort so loop continues; if all channels fail due network maybe return error? Spec: failures recorded; job completes; keep nil.
- Hooks: `verify.Service` gains optional `OnFindingEvent func(ctx, finding, eventKind)` callback wired in rtw to enqueue `notify_finding` with dedupe `finding:<id>:<eventKind>`; in `verify.RecordPOCRun` after verify success enqueue `finding_verified`; in `verify.CreateFinding` enqueue `new_finding` (severity from finding); chain handlers (Task 5) enqueue `chain_created`/`chain_upgraded`. Hook errors best-effort logged/ignored (store event maybe).

- [ ] **Step 1: Write failing tests** (`notify_job_test.go`)
```go
func TestNotifyFindingJobSeverityFilterAndDedupe(t *testing.T) {
    /* real store/queue + fake Telegram httptest server; channel enabled min_severity=medium chat ids [111,222]; finding low -> no sends; finding high -> 2 messages (one per chat), deliveries sent; re-run same payload/dedupe -> no duplicate sends; engagement filter mismatch -> skip. */
}
func TestNotifyFindingJobRetryThenFailedRedactsToken(t *testing.T) {
    /* fake Telegram returns 500 twice per chat -> deliveries retrying/failed, last_error redacted no token; 429 retry_after=1 handled (use small wait/clock injection); disabled channel skipped. */
}
```
- [ ] **Step 2: Run failing** → FAIL.
- [ ] **Step 3: Implement** job dispatch in `HandleJob`, payload validation, channel matching, delivery creation with dedupe, send loop with bounded retries (inject `Sleep func(ctx,d) error` in Engine or notifier; default time.Sleep via timer), events appended with redacted errors; hooks via optional callback in verify service (avoid import cycle: define callback type in verify; rtw wiring later).
- [ ] **Step 4: Run `go test ./internal/engine ./internal/verify -count=1`, full suite/vet/gofmt.**
- [ ] **Step 5: Commit:** `git add internal/engine internal/verify && git commit -m "feat(v2): add notify_finding job handler and finding hooks"`

---

### Task 4: Agent prompts & chain proposal support (AI gadget chains)

**Files:**
- Modify: `internal/agents/agents.go`, `planner.go`, `worker.go`, `reporter.go`, `supervisor.go` (prompt instructions), maybe `internal/agents/chains.go` (new prompt/parser helpers)
- Test: `internal/agents/agents_test.go` (add prompt assertions), new `internal/agents/chains_test.go`

**Interfaces:**
- Extend worker `AgentReport` strict schema (backward compatible optional field): `Chains []ChainProposal \`json:"chains,omitempty"\`` where `ChainProposal{Title string; MemberFindingTitles []string; MemberFindingIDs []string; Steps []ChainStep; Prerequisites []string; ProposedSeverity string; Impact, Summary, Remediation string}`; `ChainStep{Order int; FindingID/Title string; Action string; Evidence string}`. Strict JSON parser rejects unknown fields; validator ensures title/summary/steps non-empty, severity valid (`low|medium|high|critical`), members capped (≤10), text caps (≤2000 runes each).
- Prompt guidance (all worker roles + planner + verifier + reporter):
  - Worker system prompt: "Always consider combining findings (even low/info) into gadget/exploit chains to reach maximum demonstrated impact; propose chains in `chains` with member finding titles/ids, prerequisites, ordered steps, proposed_severity, impact; only claim chains supported by evidence; verify prerequisites before claiming."
  - Planner prompt: prefer nodes that validate chain prerequisites + end-to-end chain verification; include chain-building/verification task when multiple related findings exist.
  - Verifier prompt: require end-to-end chain replay; reported chain severity must match demonstrated impact, never theoretical summation.
  - Reporter prompt: include Gadget/Exploit Chains section: chain title/severity/status, steps, member findings, evidence, remediation; if none state "none identified".
- Tool/internal: optional `chain_propose` internal tool? Keep worker AgentReport `chains` field -> engine persists via chain service (Task 5); no sandbox.

- [ ] **Step 1: Write failing tests** (`chains_test.go` + prompt assertions)
```go
func TestWorkerPromptIncludesGadgetChainGuidanceAndProposalParse(t *testing.T) {
    /* fake gateway captures system prompt: contains chain instruction keywords; scripted AgentReport JSON with chains -> parsed ChainProposal fields; invalid severity/unknown member -> error. */
}
func TestChainProposalStrictValidation(t *testing.T) { /* empty title/steps, >10 members, unknown fields/trailing JSON rejected; max lengths enforced. */ }
func TestReporterPromptIncludesGadgetChainSection(t *testing.T) { /* prompt contains "Gadget" / "Chains" section guidance + existing persistence/not performed rules intact. */ }
```
- [ ] **Step 2: Run failing** → FAIL.
- [ ] **Step 3: Implement** prompt updates + schema/parser/validation; ensure existing tests that assert exact prompt sections still pass (update only if they assert prompt text constants; keep required headings order for reporter: add Gadget Chains subsection after Exploitation Results/before Persistence or after Findings? Ensure spec mandatory sections intact; add subheading "Exploitation Results — Gadget & Exploit Chains" mention in instructions without breaking exact heading checks in tests).
- [ ] **Step 4: Run `go test ./internal/agents -count=1`, full suite/vet/gofmt.**
- [ ] **Step 5: Commit:** `git add internal/agents && git commit -m "feat(v2): add gadget-chain guidance and chain proposals to agents"`

---

### Task 5: Chain persistence, verification & severity escalation

**Files:**
- Create: `internal/verify/chains.go`, `internal/engine/chain.go`, tests `internal/verify/chains_test.go`, `internal/engine/chain_test.go`
- Modify: `internal/engine/worker.go` (persist report.Chains after node done), `internal/engine/engine.go` (Config Notifier/callback), `internal/store/verify` maybe.

**Interfaces:**
- `verify.ChainService{Store *store.Store; Now func() time.Time; OnChainEvent func(ctx, chain, eventKind)}`:
  - `ProposeChain(ctx, runID, engagementID string, nodeID string, proposal agents.ChainProposal, memberFindingIDs []string) (*domain.FindingChain, error)`: creates `finding_chains` status `candidate`, `finding_chain_steps`, validates member findings belong to engagement/run and exist; severity suggestion clamped to max member severity? Spec says proposed severity advisory; store as `chain_severity` proposed? Better set `chain_severity` = proposed but only used for notification text after verified; require proposed >= max member? We'll store proposed severity in chain row; status candidate; event `finding_chain_created`; callback `chain_created` notification (with candidate status; message says candidate).
  - `VerifyChain(ctx, chainID string, input ChainVerificationInput{FindingIDs []string; ReplayPassed bool; Mode domain.POCRunMode; EvidenceIDs []string; DemonstratedImpact string; VerifiedBy string}) (*domain.FindingChain, error)`: all member findings must be `verified` (store check), `ReplayPassed==true`, `Mode==lab_replica` (or in_scope_target with explicit override flag allowed?), `DemonstratedImpact` non-empty; compute `chain_severity` from `input.DemonstratedSeverity` validated (must be supported by replay evidence? store verification_record with evidence IDs + demo impact + mode + severity) — cannot exceed proposed? allow max(proposed, demonstrated) but cap according to `input.DemonstratedSeverity`; if replay failed → keep candidate (or set rejected? return error `ErrChainNotVerified` and leave candidate; operator can reject separately). On success update status verified + chain_severity + verification_record_json; append events `finding_chain_verified`; callback `chain_upgraded` if chain_severity rank > max member severity rank (else `chain_verified`? notify_on includes chain_upgraded; emit chain_upgraded when escalated; maybe also when verified); tests.
  - `RejectChain(ctx, chainID, reason) error`.
- Engine `runChainNode`/worker integration: after `executeWorkerNode` succeeds with report, for each `report.Chains`, resolve member findings by IDs/titles from run's findings/case items (if member findings not yet canonical verified records, create candidate findings? V2 U1 has findings; but M3 case items are not findings table. For U8 plan assumes V2 findings exist; worker chains can reference finding IDs or case item IDs; implement mapping: lookup findings by ID or by title within run; if case item finding has no canonical finding row, create candidate finding from case item? Simpler: chain steps store finding_id; require canonical findings; engine creates candidate finding rows for case item findings if missing in U8? Hmm cross-task: U4 report uses findings; U1 has canonical findings. For chain proposal from AgentReport, worker findings were persisted as case items in M3; V2 U1/U4 might migrate. To keep U8 plan workable, define `resolveChainMembers`: match `MemberFindingIDs` against findings table, else match `MemberFindingTitles` against recent findings table by title/run; if unresolved -> reject proposal with error log/event, not fail node. Tests seed findings via store/verify.)
  - Chain verification node/tool: `poc_verifier` flow calls `verify.ChainService.VerifyChain` via engine `VerificationRunner` or engine method; tests simulate replay pass/fail; production wiring: tool/poc_runner replay end-to-end via existing verify/POC pipeline (future).
  - Enqueues notifications via hook (Task 3) `chain_created`/`chain_upgraded` with dedupe `chain:<id>:<eventKind>:<severity>`.
- [ ] **Step 1: Write failing tests**
```go
func TestChainVerifyRequiresVerifiedMembersAndReplay(t *testing.T) {
    /* seed run/findings: f1 low verified, f2 medium verified; propose chain(f1,f2) -> candidate, event created, notify called; VerifyChain replay=false -> error/still candidate; mark f2 candidate -> replay pass still fails; set f2 verified + replay pass lab_replica + demonstrated critical -> verified, chain_severity critical, event verified + notification chain_upgraded; member max was medium so escalated true; verify evidence/record JSON. */
}
func TestChainVerifyCannotExceedDemonstratedEvidence(t *testing.T) { /* demonstrated medium with members low -> chain_severity medium not critical; proposed critical doesn't override verified severity. */ }
```
- [ ] **Step 2: Run failing** → FAIL.
- [ ] **Step 3: Implement** verify/chains + engine chain persistence & worker hook + events + notifications callback; use `store.CreateFindingChain/AddFindingChainStep/UpdateFindingChainStatus` and `store.GetFinding/ListFindingsByRun`; append events via store.AppendEvent with redacted/truncated text; tests.
- [ ] **Step 4: Run `go test ./internal/verify ./internal/engine -count=1`, full suite/vet/gofmt.**
- [ ] **Step 5: Commit:** `git add internal/verify internal/engine && git commit -m "feat(v2): verify finding chains and escalate severity with evidence"`

---

### Task 6: API endpoints — notifications settings, test, deliveries, chains

**Files:**
- Create: `internal/api/notifications.go`, `internal/api/chains.go`, tests `internal/api/notifications_test.go`, `internal/api/chains_test.go`
- Modify: `internal/api/server.go` routes; `cmd/rtd/main.go` deps add `Notify *notify.Service` (and sealer already present; channel store uses store; Telegram service can be wired in rtd; rtw also for sending jobs)
- API routes:
  - `GET /api/v1/settings/notifications` → list masked channels (never token; `token_set`, `token_masked: "****"`).
  - `POST /api/v1/settings/notifications` body `{name, kind:"telegram", bot_token, chat_ids:[...], enabled, min_severity, notify_on, engagement_filter}` → 201 masked; validate token format non-empty, chat ids numeric/strings, severity enum, enabled; seal token.
  - `PUT /api/v1/settings/notifications/{id}` (bot_token optional; empty keeps existing) → 200 masked.
  - `DELETE /api/v1/settings/notifications/{id}` → 204.
  - `POST /api/v1/settings/notifications/{id}/test` → calls `notify.Service.SendTest`; returns `{results:[{chat_id, ok, error}]}` sanitized; 404/400/502 semantics.
  - `GET /api/v1/settings/notifications/{id}/deliveries?limit=` → masked delivery list (no token; last_error redacted).
  - `GET /api/v1/runs/{id}/chains` → chains + steps; `GET /api/v1/findings/{id}/chains`; `POST /api/v1/findings/{id}/chains` body chain proposal? maybe operator manual chain create; optional; implement create manual chain candidate via ChainService.
  - Audit events on channel create/update/delete/test without token.
- Tests: auth 401; token never in responses/events/DB? check masked; create/update keeps token when empty; test endpoint hits fake Telegram server via injected HTTP/Notify; deliveries list; chains list/create; validation errors 400/404.

- [ ] **Step 1: Write failing tests** using httptest server + api.Server with fake telegram notify service → FAIL.
- [ ] **Step 2: Implement** handlers/routes/deps/audit events; never log token; sanitize errors.
- [ ] **Step 3: Run `go test ./internal/api -count=1`, full suite/vet/gofmt.**
- [ ] **Step 4: Commit:** `git add internal/api cmd/rtd && git commit -m "feat(v2): add notification settings and finding chain APIs"`

---

### Task 7: UI — Settings → Notifications page + chain display in findings/report

**Files:**
- Create: `web/app/[locale]/settings/notifications/page.tsx`, `web/components/NotificationsClient.tsx`, messages en/vi keys
- Modify: `web/app/[locale]/settings/layout.tsx` (tab link), `web/lib/api.ts`/`types.ts` endpoints, findings/report components if present (RunView/ReportsClient added by UI redesign/M5; add chain rendering helpers/components `web/components/ChainList.tsx` and integrate where findings/run report displayed)
- Test: `web/tests/i18n.test.mjs` parity + build; existing web tests.

**Interfaces:**
- Notifications settings UI: channel card/list (name, enabled badge, min severity, chat ids count, token set masked "****"), create/edit modal fields: bot token password write-only (placeholder "unchanged" on edit), chat IDs (comma/newline), min severity select info/low/medium/high/critical, notify_on checkboxes, engagement filter optional, enabled toggle; test button sends test and shows per-chat results/toasts; save/delete confirm; delivery history table recent (status, event kind, finding/chain id, attempts, error sanitized).
- Chain UI: `ChainList` displays chain status/severity badge, steps ordered with member finding refs, verification record/evidence; shown in run detail/report preview when chains exist; safe text rendering; EN/VI.

- [ ] **Step 1: Implement API client types/endpoints + components/pages + messages parity.**
- [ ] **Step 2: Run `docker compose run --rm web npm test`, `npm run build` (restore tsconfig/next-env if touched).**
- [ ] **Step 3: Commit:** `git add web && git commit -m "feat(web): add Telegram notification settings and chain display"`

---

### Task 8: Wiring, docs, end-to-end tests (fake Telegram + chain flow)

**Files:**
- Modify: `cmd/rtw/main.go`, `internal/config/config.go`, `internal/config/config_test.go` (optional `RT_PUBLIC_BASE_URL`; notifier config defaults)
- Create: `internal/notify/e2e_test.go`
- Create: `docs/guides/notifications-and-gadget-chains.md` (setup Telegram bot via BotFather, chat id retrieval, Settings UI/API, security notes, severity filter, chain model/workflow, troubleshooting)

**Interfaces:**
- rtw wiring: construct `notify.Service{Store, Sealer, Redactor, HTTP: &http.Client{Timeout: 10s}, TelegramBaseURL: env or default}` (base URL injectable for tests; `RT_TELEGRAM_API_BASE` override for lab/test only maybe), set on Engine/verifier hooks: finding new/verified events enqueue notify jobs; chain events enqueue; Config `PublicBaseURL`.
- e2e test: real store/queue/gateway/engine? At least real store + notify service + fake Telegram httptest server + queue/engine `notify_finding` job: create finding low → no notification (min medium), high → message sent; verify flow updates → notification; propose chain low+medium → verify replay pass critical → notification `chain_upgraded`; assert deliveries deduped, message contents, token absent from DB delivery/logs/events, Telegram request count.
- Docs guide includes no real secrets, instructions to keep token in DB only, test button, severity filter, chain verification rules, limitations.

- [ ] **Step 1: Write failing tests (config + e2e)** → FAIL.
- [ ] **Step 2: Implement wiring/config/docs.**
- [ ] **Step 3: Run full `docker compose run --rm gotool go test ./... -count=1`, `go vet ./...`, `gofmt -l .`; web tests/build if UI touched.**
- [ ] **Step 4: Commit:** `git add internal/notify internal/config cmd/rtw docs/guides && git commit -m "feat(v2): wire notifications and chains end-to-end with docs"`

---

## Plan Self-Review Notes

- Spec coverage: channel encryption/masking/redaction (Tasks 1–2), Telegram send/retry/error classification/allowlist host/redirect disabled (Task 2), finding/chain triggers + dedupe + async queue job + severity/engagement filter (Task 3), gadget-chain AI prompts + strict chain proposal schema (Task 4), chain verification requiring member verification + end-to-end replay + evidence-backed severity + notifications on upgrade (Task 5), API settings/test/deliveries/chains (Task 6), UI Settings→Notifications + chain display + EN/VI (Task 7), rtw wiring/config/docs/e2e fake Telegram (Task 8). All security constraints (no token in logs/events/deliveries/DB plaintext/report; fail-closed; no severity inflation) mapped to tests.
- Type consistency: `notify.Service`, `domain.NotificationChannel`, `domain.FindingChain`, `verify.ChainService`, `engine.JobKindNotifyFinding`, `api` routes consistent across tasks.
- All commands Docker-only; each task commits, no push; existing tests stay green.
