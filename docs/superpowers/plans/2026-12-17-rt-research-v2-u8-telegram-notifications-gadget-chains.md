# RT Research V2 U8 - Telegram Notifications & Gadget-Chain Composition Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Notify the operator via Telegram bot (token encrypted in SQLite, chat IDs allowlisted) whenever a vulnerability is found on an assigned target (low→critical, configurable) or a chain is discovered/upgraded; upgrade AI/engine to compose findings into verified gadget/exploit chains with evidence-backed severity escalation.

**Architecture:** Add `internal/notify` (Telegram sender + channel store + delivery queue job), `notification_channels`/`notification_deliveries` + `finding_chains`/`finding_chain_steps` tables (placeholder migration `000NN_v2_notifications_chains.sql`), chain proposal/verification in agents + `internal/verify`/engine, and API/UI settings/chain views. Hooks enqueue `notify_finding` jobs after finding/chain state changes; sending is async, deduped, rate-limited, token-redacted, and never blocks run execution. **Roadmap order:** U8 executes after U4 and before U6 (M6 → M7 → U1 → U7 → U2 → U3 → U4 → U5 → U8 → U6). U6 Tasks 3/4/8/10/12 must cover U8 notification tables/token blobs/routes/artifact refs (`notification_channels.bot_token_encrypted`, `notification_deliveries`, `finding_chains.verification_artifact_id`, `finding_chain_steps.evidence_ref_json`) in retention/backup/restore/security scan/metrics/certification. Chain verification reuses U1 shared approval workflow (`poc_replay`/`research_action` kinds; no new approval table/route) and U1/U5 verification policy (`lab_replica` only; research-origin requires ≥2 matching replays).

**Tech Stack:** Go 1.26 stdlib net/http + existing deps (chi, goose, modernc sqlite, testify), AES-256-GCM via `internal/secrets`, Next.js/React UI, Docker-only tests.

**Spec:** `docs/superpowers/specs/2026-12-17-rt-research-telegram-notifications-chaining-addendum.md`

## Global Constraints

- 100% Docker: all commands via `docker compose run --rm gotool ...` / `docker compose run --rm web ...`; never host go/node/npm.
- Telegram bot token is a secret: stored only as `bot_token_encrypted` (AES-256-GCM using `secrets.Sealer`) in SQLite; API returns masked/`set` bool only; token never in logs/errors/events/deliveries/UI/git; errors redact `bot<digits>:<token>` patterns; outbound only HTTPS to `api.telegram.org` (no redirects/other hosts).
- Notifications are async best-effort: enqueue `notify_finding` jobs; enqueue/send failures never fail findings/runs; dedupe per `(channel_id, dedupe_key)`; retries on 429/5xx using Retry-After/backoff, no retry on 400/401/403; persist attempts/last_error (redacted); message ≤4096 chars; HTML escaped or plain text.
- Severity filter: default `min_severity=low` (notify low/medium/high/critical; info optional); notify_on default `["new_finding","finding_verified","chain_created","chain_upgraded"]`; optional `engagement_filter`.
- Message content sanitized/redacted; no secrets/credentials/provider keys; untrusted text capped; include engagement/target/finding/chain/run identifiers (link if `public_base_url` configured).
- Chain severity only escalates with evidence: `verified` requires all member findings verified + end-to-end PoC replay from clean state by verifier + impact record; LLM-proposed severity is advisory, never auto-trusted; rejected/unverified chains stay appendix/candidate.
- Chain verification policy: only `lab_replica` replay passes count (`in_scope_target` never verifies); standard findings require ≥1 matching lab_replica pass, research-origin chains/findings with `verification_policy='research_repro'` require ≥2 matching lab_replica passes (U1 `verify.Service.MinLabReplays`/`RequiredLabReplays`, U5 Task 11 `MarkVerifiedFromResearch`); verification step-up actions consume U1 shared approval atomically (`poc_replay` for replay-driven verification, `research_action` for research-origin chain verification) via `approval.Service`/`POST /api/v1/approvals`; never create a U8 approval table/route.
- Artifact refs for U6: `finding_chains.verification_artifact_id`, `finding_chains.verification_record_json` (replay artifact IDs/POC run IDs/approval_id/approval_hash/consumed_ref), `finding_chain_steps.evidence_ref_json`, `notification_channels.bot_token_encrypted`, `notification_deliveries` (message_sha256/last_error redacted). U8 runs after U4 and before U6 so U6 must include all of these in retention/backup/restore/security scan/metrics/certification.
- AI prompts/playbooks: planner/analyst/exploit/verifier/reporter always consider composing findings into gadget/exploit chains; existing nonce untrusted wrapping and strict JSON/strict schema preserved.
- **Migrations:** use placeholder filename `000NN_v2_notifications_chains.sql` only; never hardcode numbers. Applied migrations today are `00001`–`00006_m4_kb.sql`; never modify applied migrations. At execution time run `ls internal/store/migrations`, choose the next free sequential numbers after ALL applied migrations, and renumber all unexecuted phase migrations together in roadmap order M6 → M7 → U1 → U7 → U2 → U3 → U4 → U5 → U8 → U6; record the final mapping in the SDD ledger and master roadmap progress notes.
- Keep existing tests green; commit per task, no push; never stage `.commandcode/taste/taste.md` or `.superpowers/`.

## File Structure

| File | Responsibility |
|---|---|
| `internal/domain/notify.go`, `chain.go` | NotificationChannel (masked view), Delivery, FindingChain (+ proposed_severity, verification_artifact_id, approval_id), ChainStep types/enums |
| `internal/store/migrations/000NN_v2_notifications_chains.sql` | channel/delivery/chain/step tables (placeholder; renumber at execution) |
| `internal/store/notify.go`, `chains.go` | CRUD, dedupe deliveries, chain steps |
| `internal/notify/service.go`, `telegram.go`, `message.go` | Channel secrets, message rendering, Telegram client, test message |
| `internal/engine/notify_job.go`, `chain.go` | `notify_finding` job handler; chain propose/verify handlers/events |
| `internal/verify/chains.go` | Chain verification state machine/severity rules + U1 shared approval/verify policy integration |
| `internal/agents/{agents,planner,worker,verifier,reporter}.go` | Gadget-chain prompt guidance + chain proposal support |
| `internal/api/notifications.go`, `chains.go` | Settings Notifications CRUD/test/deliveries + chains endpoints (approval consume on verify) |
| `cmd/rtw/main.go`, `internal/config/config.go` | Wire notifier/channel store/job/chain service/approval dependency; `RT_PUBLIC_BASE_URL` optional |
| `web/app/[locale]/settings/notifications/page.tsx`, `web/components/NotificationsClient.tsx`, `web/components/ChainList.tsx`, `web/messages/en.json`, `web/messages/vi.json` | Settings→Notifications UI + chain display; EN/VI independent keys; static export query params |
| `web/tests/notifications-ui.test.mjs`, `web/tests/i18n.test.mjs`, `web/e2e/notifications.spec.ts` | UI/i18n tests + Playwright browser verification |
| `internal/notify/e2e_test.go` | Fake Telegram + finding/chain flow e2e |
| `docs/guides/notifications-and-gadget-chains.md` | Setup/security/workflow guide incl U6 coverage checklist |

---

### Task 1: Domain/store/migration `000NN_v2_notifications_chains.sql` for notification channels, deliveries, chains

**Files:**
- Create: `internal/domain/notify.go`, `internal/domain/chain.go`, `internal/store/migrations/000NN_v2_notifications_chains.sql`, `internal/store/notify.go`, `internal/store/chains.go`
- Test: `internal/store/v2_notify_chain_test.go`

**Interfaces:**
- `domain.NotificationChannel{ID, Name, Kind string; BotTokenEncrypted []byte; ChatIDsJSON string; Enabled bool; MinSeverity domain.Severity; NotifyOnJSON string; EngagementFilterJSON string; CreatedAt, UpdatedAt time.Time}`; masked view `{ID, Name, Kind, TokenSet bool, TokenMasked string, ChatIDsJSON, Enabled, MinSeverity, NotifyOnJSON, EngagementFilterJSON, UpdatedAt}`.
- `domain.NotificationDelivery{ID, ChannelID, DedupeKey, EventKind, FindingID, ChainID, RunID, ChatID, Status, Attempts int, LastError, MessageSHA256 string, SentAt, CreatedAt, UpdatedAt}`; statuses `queued|retrying|sent|failed|skipped`.
- `domain.FindingChain{ID, EngagementID, RunID, Title string; Status string; ChainSeverity domain.Severity; ProposedSeverity domain.Severity; Summary, PrerequisitesJSON, StepsJSON, Impact, Remediation, VerificationRecordJSON, VerificationArtifactID, ApprovalID, ProvenanceAgent, ProvenanceNode string; CreatedAt, UpdatedAt time.Time}`; statuses `candidate|verified|rejected`; `domain.FindingChainStep{ID, ChainID string; Seq int; FindingID, StepRole, Description, EvidenceRefJSON string}`.
- Store: channel CRUD `CreateNotificationChannel/GetNotificationChannel/ListNotificationChannels/UpdateNotificationChannel/DeleteNotificationChannel`; deliveries `CreateNotificationDelivery` (returns conflict/duplicate if `(channel_id,dedupe_key)` exists; primary dedupe method `InsertNotificationDeliveryIfNew(ctx, d) (created bool, err error)`), `UpdateNotificationDelivery`, `ListNotificationDeliveries(channelID, limit)`, `ListNotificationDeliveriesByDedupe`; chains `CreateFindingChain/GetFindingChain/ListFindingChainsByRun/ListFindingChainsByEngagement/UpdateFindingChainStatus+Severity` (`UpdateFindingChainStatus` includes verification_artifact_id/approval_id/verification_record_json updates), `AddFindingChainStep/ListFindingChainSteps`; `ListFindingsByIDs`.
- Artifact refs documented for U6: `finding_chains.verification_artifact_id`, `verification_record_json` (replay artifact IDs/POC run IDs/approval_id/approval_hash/consumed_ref), `finding_chain_steps.evidence_ref_json`, `notification_channels.bot_token_encrypted`, `notification_deliveries.message_sha256/last_error`.

- [ ] **Step 1: Write failing tests** (`internal/store/v2_notify_chain_test.go`)
```go
func TestNotificationChannelDeliveryDedupeAndChainSteps(t *testing.T) {
    /* open store temp DB; create channel with encrypted blob; round-trip List; create delivery (ch, key "f1:new_finding") -> created=true; second same -> created=false/duplicate;
       seed engagement then create finding via store.CreateFinding; create chain candidate + steps seq 1,2; Get/List chains by run; update chain verified/critical with verification_artifact_id/approval_id; FK cascade channel deliveries. */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/store -run TestNotificationChannelDeliveryDedupe -count=1` → FAIL.
- [ ] **Step 3: Implement** migration `000NN_v2_notifications_chains.sql` with explicit `-- +goose Up/Down`: `notification_channels(id PK, name, kind TEXT NOT NULL DEFAULT 'telegram', bot_token_encrypted BLOB NOT NULL, chat_ids_json TEXT NOT NULL DEFAULT '[]', enabled INTEGER NOT NULL DEFAULT 1, min_severity TEXT NOT NULL DEFAULT 'low', notify_on_json TEXT NOT NULL DEFAULT '["new_finding","finding_verified","chain_created","chain_upgraded"]', engagement_filter_json TEXT NOT NULL DEFAULT '[]', created_at, updated_at)`; `notification_deliveries(id PK, channel_id FK notification_channels ON DELETE CASCADE, dedupe_key TEXT NOT NULL, event_kind, finding_id DEFAULT '', chain_id DEFAULT '', run_id DEFAULT '', chat_id, status, attempts INTEGER DEFAULT 0, last_error DEFAULT '', message_sha256 DEFAULT '', sent_at DEFAULT '', created_at, updated_at, UNIQUE(channel_id, dedupe_key))`; `finding_chains(id PK, engagement_id TEXT NOT NULL, run_id TEXT NOT NULL DEFAULT '', title, status TEXT DEFAULT 'candidate', chain_severity TEXT DEFAULT 'low', proposed_severity TEXT DEFAULT '', summary DEFAULT '', prerequisites_json DEFAULT '[]', steps_json DEFAULT '[]', impact DEFAULT '', remediation DEFAULT '', verification_record_json DEFAULT '{}', verification_artifact_id TEXT DEFAULT '', approval_id TEXT DEFAULT '', provenance_agent DEFAULT '', provenance_node DEFAULT '', created_at, updated_at)`; `finding_chain_steps(id PK, chain_id FK finding_chains ON DELETE CASCADE, seq INTEGER NOT NULL, finding_id TEXT NOT NULL, step_role DEFAULT '', description DEFAULT '', evidence_ref_json DEFAULT '[]', UNIQUE(chain_id, seq))`; indexes. Store CRUD, enum validations, `InsertNotificationDeliveryIfNew` using `INSERT OR IGNORE` + `RowsAffected` returning created bool, timestamps. U6 coverage note: all U8 tables/token blobs/artifact-ref columns/routes listed in Global Constraints must be included in U6 Task 3/8/10/12.
- [ ] **Step 4: Run tests/vet/gofmt in Docker.**
  - Verify: `docker compose run --rm gotool go test ./internal/store -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [ ] **Step 5: Commit:** `git add internal/domain/notify.go internal/domain/chain.go internal/store/migrations/000NN_v2_notifications_chains.sql internal/store/notify.go internal/store/chains.go internal/store/v2_notify_chain_test.go && git commit -m "feat(v2): add notification channel, delivery and finding chain store"`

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
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/notify -run 'TestChannelToken|TestTelegramSend|TestRenderMessage' -count=1` → FAIL.
- [ ] **Step 3: Implement** service/telegram/message; use `crypto/tls` default verification; context timeouts; token redaction helpers; never log token; `SendTelegram` validates token format `^[0-9]+:[A-Za-z0-9_-]+$` then builds URL via `url.URL{Scheme, Host, Path: "/bot" + token + "/sendMessage"}` preserving the literal colon in the path segment (colon is valid in URL path; do not `PathEscape` the token); test request path `/bot123:ABCxyz/sendMessage`. HTTP client redirects disabled; status handling; only HTTPS `api.telegram.org` in production (base URL injectable for tests).
- [ ] **Step 4: Run tests/vet/gofmt in Docker.**
  - Verify: `docker compose run --rm gotool go test ./internal/notify -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [ ] **Step 5: Commit:** `git add internal/notify && git commit -m "feat(v2): add sanitized Telegram notification service"`

---

### Task 3: Notification job handler, hooks and dedupe/retry policy

**Files:**
- Create: `internal/engine/notify_job.go`, `internal/engine/notify_job_test.go`
- Modify: `internal/engine/jobs.go` (job kind `notify_finding`), `internal/engine/engine.go` (Config `Notifier *notify.Service`), `internal/verify/service.go` (optional `OnFindingEvent` callback on finding create/verify; coordinate with U5 Task 11 edits to the same file — U8 adds only the optional callback and invocation points). No changes to `api/approvals` or approval tables (U1 owns approvals).

**Interfaces:**
- `const JobKindNotifyFinding = "notify_finding"`; `NotifyFindingPayload{FindingID, ChainID, EventKind, EngagementID, RunID, Severity, DedupeKey string}`; `Engine.EnqueueNotification(ctx, payload) (string, error)` (dedupe key computed by caller; enqueue best-effort helper `EnqueueNotificationBestEffort` never fails the caller).
- `Engine.ExecuteNotifyFinding(ctx, payload) error`: load finding/chain (via store) for facts; get enabled channels; for each channel matching severity (`severityRank(payload.Severity) >= severityRank(channel.MinSeverity)` and engagement filter empty or contains engagement) and `NotifyOnJSON` containing `payload.EventKind`; for each chat id: insert delivery if new (dedupe key `payload.DedupeKey + ":" + chatID`), render message via notify.Service, send via Telegram with retries inline in the job (loop up to 3 attempts with Retry-After/backoff respecting ctx/timeout cap), update delivery attempts/status/last_error/sent_at, append events `notification_sent`/`notification_failed`; skip disabled channels/no channels; use redactor; never fail job on per-channel permanent error (record failed, continue other chats); all failures are recorded on deliveries/events and the job returns nil (best-effort, never fails runs/findings).
- Hooks: `verify.Service` gains optional `OnFindingEvent func(ctx context.Context, finding domain.Finding, eventKind string)` callback wired in rtw to enqueue `notify_finding` with dedupe `finding:<id>:<eventKind>`; in `verify.RecordPOCRun` after verify success enqueue `finding_verified`; in `verify.CreateFinding` enqueue `new_finding` (severity from finding); chain handlers (Task 5) enqueue `chain_created`/`chain_upgraded`; hook errors are ignored/logged best-effort and never fail verify/run paths; if callback nil (tests/U1) no-op.

- [ ] **Step 1: Write failing tests** (`notify_job_test.go`)
```go
func TestNotifyFindingJobSeverityFilterAndDedupe(t *testing.T) {
    /* real store/queue + fake Telegram httptest server; channel enabled min_severity=medium chat ids [111,222]; finding low -> no sends; finding high -> 2 messages (one per chat), deliveries sent; re-run same payload/dedupe -> no duplicate sends; engagement filter mismatch -> skip. */
}
func TestNotifyFindingJobRetryThenFailedRedactsToken(t *testing.T) {
    /* fake Telegram returns 500 twice per chat -> deliveries retrying/failed, last_error redacted no token; 429 retry_after=1 handled (use small wait/clock injection); disabled channel skipped. */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/engine ./internal/verify -run 'TestNotifyFindingJob' -count=1` → FAIL.
- [ ] **Step 3: Implement** job dispatch in `HandleJob`, payload validation, channel matching, delivery creation with dedupe, send loop with bounded retries (inject `Sleep func(ctx,d) error` in Engine or notifier; default time.Sleep via timer), events appended with redacted errors; hooks via optional callback in verify service (callback type defined in verify to avoid import cycle; rtw wiring in Task 8).
- [ ] **Step 4: Run tests/vet/gofmt in Docker.**
  - Verify: `docker compose run --rm gotool go test ./internal/engine ./internal/verify -count=1 && docker compose run --rm gotool go test ./... -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [ ] **Step 5: Commit:** `git add internal/engine internal/verify && git commit -m "feat(v2): add notify_finding job handler and finding hooks"`

---

### Task 4: Agent prompts & chain proposal support (AI gadget chains)

**Files:**
- Modify: `internal/agents/agents.go`, `planner.go`, `worker.go`, `reporter.go`, `supervisor.go` (prompt instructions)
- Create: `internal/agents/chains.go` (chain proposal prompt/parser helpers)
- Test: `internal/agents/agents_test.go` (add prompt assertions), new `internal/agents/chains_test.go`

**Interfaces:**
- Extend worker `AgentReport` strict schema (backward compatible optional field): `Chains []ChainProposal \`json:"chains,omitempty"\`` where `ChainProposal{Title string; MemberFindingTitles []string; MemberFindingIDs []string; Steps []ChainStep; Prerequisites []string; ProposedSeverity string; Impact, Summary, Remediation string}`; `ChainStep{Order int; FindingID/Title string; Action string; Evidence string}`. Strict JSON parser rejects unknown fields; validator ensures title/summary/steps non-empty, severity valid (`low|medium|high|critical`), members capped (≤10), text caps (≤2000 runes each).
- Prompt guidance (all worker roles + planner + verifier + reporter):
  - Worker system prompt: "Always consider combining findings (even low/info) into gadget/exploit chains to reach maximum demonstrated impact; propose chains in `chains` with member finding titles/ids, prerequisites, ordered steps, proposed_severity, impact; only claim chains supported by evidence; verify prerequisites before claiming."
  - Planner prompt: prefer nodes that validate chain prerequisites + end-to-end chain verification; include chain-building/verification task when multiple related findings exist.
  - Verifier prompt: require end-to-end chain replay; reported chain severity must match demonstrated impact, never theoretical summation.
  - Reporter prompt: include Gadget/Exploit Chains section: chain title/severity/status, steps, member findings, evidence, remediation; if none state "none identified".
- No new `chain_propose` internal tool (M6 Task 4 registry not extended by U8); worker `AgentReport.chains` field is persisted by engine via chain service (Task 5); no sandbox.

- [ ] **Step 1: Write failing tests** (`chains_test.go` + prompt assertions)
```go
func TestWorkerPromptIncludesGadgetChainGuidanceAndProposalParse(t *testing.T) {
    /* fake gateway captures system prompt: contains chain instruction keywords; scripted AgentReport JSON with chains -> parsed ChainProposal fields; invalid severity/unknown member -> error. */
}
func TestChainProposalStrictValidation(t *testing.T) { /* empty title/steps, >10 members, unknown fields/trailing JSON rejected; max lengths enforced. */ }
func TestReporterPromptIncludesGadgetChainSection(t *testing.T) { /* prompt contains "Gadget" / "Chains" section guidance + existing persistence/not performed rules intact. */ }
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/agents -run 'TestWorkerPromptIncludesGadget|TestChainProposalStrict|TestReporterPromptIncludesGadget' -count=1` → FAIL.
- [ ] **Step 3: Implement** prompt updates + schema/parser/validation; keep existing mandatory report headings/order intact: add subheading guidance "Exploitation Results — Gadget & Exploit Chains" immediately after Findings and before Persistence in reporter instructions (no reorder of existing mandatory headings); update exact-prompt assertions only where prompt constants changed, preserving existing persistence/not-performed rules and tests.
- [ ] **Step 4: Run tests/vet/gofmt in Docker.**
  - Verify: `docker compose run --rm gotool go test ./internal/agents -count=1 && docker compose run --rm gotool go test ./... -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [ ] **Step 5: Commit:** `git add internal/agents && git commit -m "feat(v2): add gadget-chain guidance and chain proposals to agents"`

---

### Task 5: Chain persistence, verification & severity escalation (shared approvals + U1/U5 verification policy)

**Files:**
- Create: `internal/verify/chains.go`, `internal/engine/chain.go`, tests `internal/verify/chains_test.go`, `internal/engine/chain_test.go`
- Modify: `internal/engine/worker.go` (persist report.Chains after node done), `internal/engine/engine.go` (Config Notifier/callback, shared approval dependency for chain verification).

**Interfaces:**
- `verify.ChainService{Store *store.Store; Now func() time.Time; Approvals *approval.Service; Findings *Service; OnChainEvent func(ctx context.Context, chain domain.FindingChain, eventKind string)}`:
  - `ProposeChain(ctx, runID, engagementID, nodeID string, proposal agents.ChainProposal, memberFindingIDs []string) (*domain.FindingChain, error)`: validates every member finding exists in the same engagement/run (`store.ListFindingsByIDs` + `ListFindingsByRun`), does NOT auto-create findings; unresolved member returns `ErrChainMemberNotFound` (engine logs `finding_chain_rejected` event and skips proposal, never fails node); creates `finding_chains` with status `candidate`, `proposed_severity` = proposal proposed severity (advisory), `chain_severity` = max member severity (never inflated by proposal), steps seq ordered; appends `finding_chain_created`; callback `chain_created` notification (message labels candidate); dedupe `chain:<id>:chain_created:<severity>`.
  - `VerifyChain(ctx, chainID string, input ChainVerificationInput) (*domain.FindingChain, error)` with `ChainVerificationInput{FindingIDs []string; ReplayPasses []ChainReplayPass; Mode domain.POCRunMode; EvidenceIDs, ReproductionArtifactIDs []string; DemonstratedImpact, DemonstratedSeverity, VerifiedBy, ApprovalID, ApprovalHash string}` and `ChainReplayPass{POCRunID, ArtifactID, FindingID string; Passed bool; Mode domain.POCRunMode}`. Rules (all fail closed, chain stays `candidate` on failure, returns typed error): chain exists candidate; member findings match proposal + all member findings status `verified`; every replay pass must be `Passed && Mode == domain.POCRunModeLabReplica` (`in_scope_target` passes are ignored/never verify); required pass count per member = max over members of `Findings.RequiredLabReplays(finding)` (standard ≥1, research-origin `verification_policy='research_repro'` ≥2 matching lab_replica passes per U1/U5 policy); `DemonstratedImpact` non-empty; `DemonstratedSeverity` valid low..critical; **shared approval consumption**: `ApprovalID`/`ApprovalHash` required — kind `poc_replay` (standard replay-driven verification) or `research_action` (research-origin chain verification, when any member `research_repro` or caller marks research origin); call `Approvals.Consume(ctx, ApprovalID, ApprovalHash, "verifier", "chain:"+chainID)` atomically BEFORE persisting verified status; missing/invalid/consumed/expired/hash mismatch returns error (`ErrApprovalConsumed`/`ErrApprovalExpired`/`ErrApprovalInvalid`/`ErrApprovalHashMismatch` or wrapped `ErrChainNotVerified`) and chain stays candidate. On success: status `verified`; `chain_severity` = `DemonstratedSeverity` (never greater than demonstrated evidence; proposed severity advisory only; cannot be overwritten by LLM proposal); store `verification_record_json` (member IDs, replay POC run IDs/artifact IDs, evidence IDs, mode, demonstrated impact/severity, verified_by, approval_id, approval_hash, consumed_ref) and `verification_artifact_id` (input `ReproductionArtifactIDs` bundle/record artifact) + `approval_id`; append `finding_chain_verified`; callback `chain_upgraded` when verified severity rank > max member severity rank, else `chain_verified`; dedupe `chain:<id>:<eventKind>:<severity>`.
  - `RejectChain(ctx, chainID, reason string) error`: requires non-empty reason; allowed only from `candidate` (verified chain cannot be silently downgraded; returns `ErrChainAlreadyVerified`), sets `rejected`, appends `finding_chain_rejected` event.
- Engine integration: after `executeWorkerNode` succeeds with `report.Chains`, resolve member findings by `MemberFindingIDs` in run findings, falling back to `MemberFindingTitles` match within same run/engagement; unresolved -> event `finding_chain_rejected` (no node failure); call `ProposeChain`. Chain verification: `poc_verifier`/U4 replay pipeline supplies replay pass records + approval_id/hash; when verification requested through API/engine without approval, return 409 `step_up_required` with server-created pending `poc_replay`/`research_action` approval (`approval_id`, `approval_hash`, required classes) via U1 `approval.Service`/shared API (no U8 approval table/route); retry consumes atomically via `VerifyChain`. Production wiring uses existing U4/U5 POC replay execution for end-to-end replay; tests simulate replay pass/fail and approval flows.
- Notifications enqueued via Task 3 hook with dedupe `chain:<id>:<eventKind>:<severity>`.

- [ ] **Step 1: Write failing tests**
```go
func TestChainVerifyRequiresVerifiedMembersReplayAndApproval(t *testing.T) {
    /* seed run/findings: f1 low verified, f2 medium verified; propose chain(f1,f2) -> candidate, proposed_severity stored but chain_severity = medium, event created, notify called;
       request approval (kind poc_replay) -> approve; VerifyChain replay=false -> error/still candidate; mark f2 candidate -> replay pass still fails;
       restore f2 verified + lab_replica replay pass (with artifact id) + demonstrated critical + approval_id/hash -> verified, chain_severity critical,
       verification_artifact_id/verification_record_json populated, approval consumed (consumed_ref chain:<id>), event verified + notification chain_upgraded (max member medium -> escalated);
       replay same approval_id/hash -> ErrApprovalConsumed; VerifyChain again with new approval -> error because already verified; in_scope_target pass alone never verifies; RejectChain on verified -> ErrChainAlreadyVerified. */
}
func TestChainVerifyResearchReproRequiresTwoLabReplays(t *testing.T) {
    /* member finding verification_policy='research_repro'; 1 matching lab_replica pass -> candidate; 2nd matching pass -> verified; approval kind research_action consumed atomically */
}
func TestChainVerifyCannotExceedDemonstratedEvidence(t *testing.T) { /* demonstrated medium with members low -> chain_severity medium not critical; proposed critical in proposal doesn't override verified severity. */ }
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/verify ./internal/engine -run 'TestChainVerify' -count=1` → FAIL.
- [ ] **Step 3: Implement** verify/chains + engine chain persistence & worker hook + events + notifications callback + shared approval consume + U1/U5 verification policy integration; use `store.CreateFindingChain/AddFindingChainStep/UpdateFindingChainStatus` and `store.GetFinding/ListFindingsByRun/ListFindingsByIDs`; append events via store.AppendEvent with redacted/truncated text; tests.
- [ ] **Step 4: Run tests/vet/gofmt in Docker.**
  - Verify: `docker compose run --rm gotool go test ./internal/verify ./internal/engine -count=1 && docker compose run --rm gotool go test ./... -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [ ] **Step 5: Commit:** `git add internal/verify internal/engine && git commit -m "feat(v2): verify finding chains with shared approvals and evidence-backed severity"`

---

### Task 6: API endpoints — notifications settings, test, deliveries, chains (+ shared approval consume)

**Files:**
- Create: `internal/api/notifications.go`, `internal/api/chains.go`, tests `internal/api/notifications_test.go`, `internal/api/chains_test.go`
- Modify: `internal/api/server.go` routes, `internal/api/approvals.go` only if response fields needed (U1 Task 14 already owns shared approvals; U8 must not add approval tables/routes), `cmd/rtd/main.go` deps add `Notify *notify.Service`, `Approvals *approval.Service` (already wired by U1 Task 15; verify), `Chains *verify.ChainService`; wire service in rtd (store + sealer + redactor) and expose to API.
- API routes:
  - `GET /api/v1/settings/notifications` → list masked channels (never token; `token_set`, `token_masked: "****"`).
  - `POST /api/v1/settings/notifications` body `{name, kind:"telegram", bot_token, chat_ids:[...], enabled, min_severity, notify_on, engagement_filter}` → 201 masked; validate token format non-empty, chat ids numeric/strings, severity enum, enabled; seal token.
  - `PUT /api/v1/settings/notifications/{id}` (bot_token optional; empty keeps existing) → 200 masked.
  - `DELETE /api/v1/settings/notifications/{id}` → 204.
  - `POST /api/v1/settings/notifications/{id}/test` → calls `notify.Service.SendTest`; returns `{results:[{chat_id, ok, error}]}` sanitized; 404/400/502 semantics.
  - `GET /api/v1/settings/notifications/{id}/deliveries?limit=` → masked delivery list (no token; last_error redacted).
  - `GET /api/v1/runs/{id}/chains` (+ steps) and `GET /api/v1/findings/{id}/chains`; `POST /api/v1/findings/{id}/chains` body `{title, member_finding_ids, steps, prerequisites, proposed_severity, summary, impact, remediation}` creates manual `candidate` chain via `ChainService.ProposeChain` (validated members exist in same engagement/run, returned 201); `POST /api/v1/chains/{id}/verify` body `{member_finding_ids, replay_passes:[{poc_run_id, artifact_id, finding_id, passed, mode}], mode, evidence_ids, reproduction_artifact_ids, demonstrated_impact, demonstrated_severity, verified_by, approval_id, approval_hash}` — if `approval_id`/`approval_hash` missing, returns 409 `step_up_required` with server-created pending approval via U1 shared `approval.Service` (kind `poc_replay` or `research_action` for research-origin chain; `approval_id`, `approval_hash`, required classes; no chain status change); with approval+hash consumes atomically inside `VerifyChain` and returns verified chain or typed 400/409 error (replay/double-consume/expired/tamper); `POST /api/v1/chains/{id}/reject` body `{reason}` → rejected (candidate only) or error. Shared approvals reuse U1 `approval.Service`/routes, never duplicate.
  - Audit events on channel create/update/delete/test without token; chain create/verify/reject events redacted.
- Tests: auth 401; token never in responses/events/log errors and never plaintext in DB (ciphertext only; assert raw DB bytes do not contain token); create/update keeps token when empty; test endpoint hits fake Telegram server via injected HTTP/Notify; deliveries list; chains list/create/verify/reject; approval 409→approve→retry consumes atomically→replay rejected; validation errors 400/404/409.

- [ ] **Step 1: Write failing tests** using httptest server + api.Server with fake telegram notify service + real store/approval service → FAIL.
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/api -run 'TestNotificationSettings|TestChainsAPI' -count=1` → FAIL.
- [ ] **Step 3: Implement** handlers/routes/deps/audit events/shared approval consume; never log token; sanitize errors.
- [ ] **Step 4: Run tests/vet/gofmt in Docker.**
  - Verify: `docker compose run --rm gotool go test ./internal/api -count=1 && docker compose run --rm gotool go test ./... -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [ ] **Step 5: Commit:** `git add internal/api cmd/rtd/main.go && git commit -m "feat(v2): add notification settings and finding chain APIs with shared approvals"`

---

### Task 7: UI — Settings → Notifications page + chain display in findings/report (EN/VI + browser verification)

**Files:**
- Create: `web/app/[locale]/settings/notifications/page.tsx`, `web/components/NotificationsClient.tsx`, `web/components/ChainList.tsx`, `web/tests/notifications-ui.test.mjs`, `web/e2e/notifications.spec.ts`
- Modify: `web/app/[locale]/settings/layout.tsx` (tab link), `web/lib/api.ts`, `web/lib/types.ts`, `web/messages/en.json`, `web/messages/vi.json`, `web/tests/i18n.test.mjs` (existing parity), `web/package.json`, `web/package-lock.json` (add `@playwright/test` devDependency only), `web/components/RunView.tsx`/`ReportsClient.tsx` (integrate chain rendering where findings/run report displayed)
- Test: `web/tests/notifications-ui.test.mjs` + `web/tests/i18n.test.mjs` parity + Playwright `web/e2e/notifications.spec.ts`.

**Interfaces:**
- **Static export constraints:** only static routes under `web/app/[locale]/...`; NO dynamic `[id]` route segments — selected channel/chain/finding/run IDs live in query params (`?channel=...&chain=...`), matching existing client-component patterns; no fetch at build time.
- Notifications settings UI: channel card/list (name, enabled badge, min severity, chat ids count, token set masked "****"), create/edit modal fields: bot token password write-only (placeholder "unchanged" on edit), chat IDs (comma/newline), min severity select info/low/medium/high/critical, notify_on checkboxes, engagement filter optional, enabled toggle; test button sends test and shows per-chat results/toasts; save/delete confirm; delivery history table recent (status, event kind, finding/chain id, attempts, error sanitized).
- Chain UI: `ChainList` displays chain status/severity badge (candidate/verified/rejected, proposed vs verified severity), steps ordered with member finding refs, verification record/evidence (`verification_artifact_id` links), shown in run detail/report preview when chains exist; safe text rendering; approve/verify flow surfaces 409 `step_up_required` approval_id/hash and link to U1 approvals page.
- **EN/VI:** independent keys for every new UI string in both `web/messages/en.json` and `web/messages/vi.json` (identical key sets; existing i18n parity test green).
- **Playwright/browser verification:** `web/e2e/notifications.spec.ts` runs against built/started app in Docker with mocked API routes: opens `/en/settings/notifications` and `/vi/settings/notifications`, asserts masked token `"****"` never shows a raw token, creates/tests channel, shows sanitized error; asserts chain display renders steps/status/severity and verify 409 approval prompt; no console errors.
- **Build cleanup rule:** after every `npm run build`, restore `web/tsconfig.json`/`web/next-env.d.ts` and delete `web/tsconfig.tsbuildinfo`; never commit `.next/`/`out/` changes unless tracked by repo; only commit intended source/message/test files.

- [ ] **Step 1: Write failing tests** (`web/tests/notifications-ui.test.mjs`, EN/VI parity assertion, Playwright spec) and run `docker compose run --rm web npm test` → FAIL.
- [ ] **Step 2: Implement API client types/endpoints + components/pages + messages + chain integration.**
- [ ] **Step 3: Run Docker-only web verification:**
  - `docker compose run --rm web npm test`
  - `docker compose run --rm web npm run build` then restore `web/tsconfig.json`/`web/next-env.d.ts` and `rm -f web/tsconfig.tsbuildinfo`
  - Playwright browser check `docker compose run --rm web sh -lc 'npm install --no-save @playwright/test && npx playwright install chromium && npx playwright test e2e/notifications.spec.ts'` (record truthful skip if browser binaries/network unavailable; never fake pass).
- [ ] **Step 4: Commit:** `git add web/app/[locale]/settings/notifications/page.tsx web/components/NotificationsClient.tsx web/components/ChainList.tsx web/components/RunView.tsx web/components/ReportsClient.tsx web/app/[locale]/settings/layout.tsx web/lib/api.ts web/lib/types.ts web/messages/en.json web/messages/vi.json web/tests/notifications-ui.test.mjs web/tests/i18n.test.mjs web/e2e/notifications.spec.ts web/package.json web/package-lock.json && git commit -m "feat(web): add Telegram notification settings and chain display"`

---

### Task 8: Wiring, docs, end-to-end tests (fake Telegram + chain flow with shared approvals)

**Files:**
- Modify: `cmd/rtw/main.go`, `internal/config/config.go`, `internal/config/config_test.go` (optional `RT_PUBLIC_BASE_URL`; `RT_TELEGRAM_API_BASE` test-only override; notifier config defaults)
- Create: `internal/notify/e2e_test.go`
- Create: `docs/guides/notifications-and-gadget-chains.md` (BotFather setup, chat id retrieval, Settings UI/API, security notes, severity filter, chain model/workflow incl shared approval/verification policy and U6 coverage checklist, troubleshooting)

**Interfaces:**
- rtw wiring: construct `notify.Service{Store, Sealer, Redactor, HTTP: &http.Client{Timeout: 10s}, TelegramBaseURL: env or default "https://api.telegram.org"}`, `verify.ChainService{Store, Now, Approvals: shared approval.Service, Findings: verify.Service, OnChainEvent: ...}`, set ChainService/Notifier on Engine and `verify.Service.OnFindingEvent` callback so finding new/verified and chain created/upgraded events enqueue `notify_finding` jobs with dedupe keys; Config `PublicBaseURL`; shared approval service already wired in U1 Task 15 (no U8 approval tables/routes). Never log/store token plaintext; base URL override rejected outside explicit test/lab config.
- e2e test: real store/queue + notify service + fake Telegram httptest server + engine `notify_finding` job + verify finding flow + chain proposal/verification: create finding low → no notification (min medium), high → message sent; verify flow updates → `finding_verified` notification; propose chain low+medium → request+approve shared approval → verify with matching lab_replica replay passes + demonstrated critical → verified + notification `chain_upgraded`; assert deliveries deduped, message contents redacted/capped, token absent from raw DB/deliveries/events/errors, Telegram request count, replay of consumed approval rejected.
- Docs guide includes no real secrets, keep token in DB encrypted only (no env/logs), test button, severity filter, chain verification rules (lab_replica only, ≥2 replays for research_repro, shared approvals), U6 coverage checklist for U8 tables/token blobs/routes, limitations.

- [ ] **Step 1: Write failing tests (config + e2e) and run:** `docker compose run --rm gotool go test ./internal/config ./internal/notify -run 'TestNotifyConfig|TestNotificationChainE2E' -count=1` → FAIL.
- [ ] **Step 2: Implement wiring/config/docs.**
- [ ] **Step 3: Run full verification in Docker:**
  - `docker compose run --rm gotool go test ./... -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
  - If Task 7 UI files changed in this task: `docker compose run --rm web npm test` and build cleanup rule; otherwise no web change.
- [ ] **Step 4: Commit:** `git add cmd/rtw/main.go internal/config/config.go internal/config/config_test.go internal/notify/e2e_test.go docs/guides/notifications-and-gadget-chains.md && git commit -m "feat(v2): wire notifications and chains end-to-end with docs"`

---

## Plan Self-Review Notes

- Spec coverage: channel encryption/masking/redaction (Tasks 1–2), Telegram send/retry/error classification/allowlist host/redirect disabled (Task 2), finding/chain triggers + dedupe + async queue job + severity/engagement filter (Task 3), gadget-chain AI prompts + strict chain proposal schema (Task 4), chain verification requiring member verification + end-to-end lab_replica replay (≥2 for research_repro) + shared approval consume + evidence-backed severity + notifications on upgrade (Task 5), API settings/test/deliveries/chains/verify/reject with shared approvals (Task 6), UI Settings→Notifications + chain display + EN/VI + Playwright browser check (Task 7), rtw wiring/config/docs/e2e fake Telegram (Task 8). All security constraints (no token in logs/events/deliveries/DB plaintext/report; fail-closed; no severity inflation) mapped to tests.
- Migration: placeholder `000NN_v2_notifications_chains.sql`; at execution renumber after `ls internal/store/migrations` and record mapping in SDD ledger/master roadmap; U8 runs after U4, before U6.
- U6 coverage: all U8 tables/token blobs/routes/artifact refs (`notification_channels.bot_token_encrypted`, `notification_deliveries`, `finding_chains.verification_artifact_id`, `finding_chain_steps.evidence_ref_json`) must be included in U6 Task 3/8/10/12 retention/backup/restore/security scan/metrics/certification.
- Type consistency: `notify.Service`, `domain.NotificationChannel`, `domain.FindingChain`, `verify.ChainService`, `approval.Service`/`policy.CanonicalApprovalHash`, `engine.JobKindNotifyFinding`, API routes consistent across tasks and U1/U5.
- All commands Docker-only; every task has failing-test command, Docker verification, and commit; existing tests stay green; no push.
