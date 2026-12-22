# Telegram Notifications & Gadget-Chain Composition

This guide covers Pwnix V2 U8: operator Telegram notifications for findings and
gadget/exploit chains, plus the evidence-gated chain composition and
verification workflow. All examples use placeholders; never commit a real bot
token, chat ID allowlist secret, or target secret.

## 1. BotFather setup

1. Open Telegram and start a chat with **@BotFather**.
2. Send `/newbot`, choose a display name and a username ending in `bot`.
3. Copy the token returned by BotFather into a password manager or directly
   into Pwnix Settings → Notifications. The token format is
   `<bot_id>:<secret>` (for example `123456:PLACEHOLDER_TOKEN`).
4. Do **not** put the token in an environment variable, file, git commit,
   screenshot, ticket, or shell history for the V2 U8 notifier. U8 channel
   tokens are stored only as AES-256-GCM ciphertext in SQLite
   (`notification_channels.bot_token_encrypted`) using the shared
   `secrets.Sealer` master key.
5. Treat a leaked token as compromised: revoke it with BotFather (`/revoke`)
   and enter the replacement token in Settings → Notifications (leave the
   token field empty when editing other settings to keep the existing sealed
   token unchanged).

The legacy pre-U8 `PWNIX_V3_TELEGRAM_BOT_TOKEN` / `PWNIX_V3_TELEGRAM_CHAT_ID`
environment pair remains only for the legacy campaign trigger adapter. Do not
use it for U8 notification channels; the U8 notifier has no token env input.

## 2. Finding your chat ID

Telegram chat IDs are numeric (group/supergroup IDs are negative). The
notifier only sends to numeric chat IDs explicitly stored in the channel's
allowlist; it never accepts arbitrary recipients from message payloads.

Methods to obtain an ID safely:

- Send any message to your bot, then call Telegram's
  `https://api.telegram.org/bot<TOKEN>/getUpdates` from a trusted machine and
  read `result[].message.chat.id`. Avoid pasting the URL with the real token
  into shared logs or issue trackers.
- For a group or channel, add the bot to the group/channel, send a message,
  and read the negative chat ID from `getUpdates` (for channels, an
  administrator may need to post first). For channels, the bot must be an
  administrator with post permission.
- Keep the allowlist small and intentional. A channel accepts at most 20 unique
  non-zero chat IDs.

## 3. Settings UI and API

UI: **Settings → Notifications** (`/en/settings/notifications` or
`/vi/settings/notifications`).

The token is write-only:

- Creating a channel requires `name`, `kind: "telegram"`, `bot_token` and at
  least one numeric `chat_ids` entry.
- Editing a channel with an empty `bot_token` preserves the stored ciphertext;
  a non-empty value re-seals and replaces it.
- Every read view returns only `token_set: true` and `token_masked: "****"` —
  never plaintext, never ciphertext, and no exportable token field.

API routes (same authentication/authorization as the rest of `/api/v1`):

| Method | Route | Purpose |
|---|---|---|
| `GET` | `/api/v1/settings/notifications` | List masked notification channels |
| `POST` | `/api/v1/settings/notifications` | Create a channel (seals the bot token) |
| `PUT` | `/api/v1/settings/notifications/{id}` | Update a channel; omitted/empty token keeps existing |
| `DELETE` | `/api/v1/settings/notifications/{id}` | Delete a channel and cascade deliveries |
| `POST` | `/api/v1/settings/notifications/{id}/test` | Send a sanitized test message to every configured chat ID |
| `GET` | `/api/v1/settings/notifications/{id}/deliveries?limit=` | Recent delivery history (redacted `last_error`, no token) |
| `GET` | `/api/v1/runs/{id}/chains` | Chains proposed/verified in a run (with ordered steps) |
| `GET` | `/api/v1/findings/{id}/chains` | Chains containing a finding |
| `POST` | `/api/v1/findings/{id}/chains` | Create a manual `candidate` chain through `ChainService.ProposeChain` |
| `POST` | `/api/v1/chains/{id}/verify` | Verify a candidate chain; step-up creates/reuses a shared U1 approval |
| `POST` | `/api/v1/chains/{id}/reject` | Reject a candidate chain with a required reason |

Creating/updating/deleting/testing a channel writes audit events without token
material. The test endpoint returns per-chat `{chat_id, ok, error}` with errors
redacted and capped; it is a connectivity check, not a finding notification.

Example create request (replace placeholders locally; do not paste a real token
into tickets or shell history on shared hosts):

```json
POST /api/v1/settings/notifications
{
  "name": "Operator Telegram",
  "kind": "telegram",
  "bot_token": "123456:PLACEHOLDER_TOKEN",
  "chat_ids": [100000001],
  "enabled": true,
  "min_severity": "medium",
  "notify_on": ["new_finding", "finding_verified", "chain_created", "chain_upgraded"],
  "engagement_filter": []
}
```

The response returns the masked channel (`token_set`, `token_masked: "****"`),
never the submitted token or its ciphertext.

## 4. Security model

- **Token at rest:** only `notification_channels.bot_token_encrypted`
  (AES-256-GCM via `secrets.Sealer`). `notification_deliveries` stores a
  SHA-256 of the rendered message and a redacted `last_error`; it never stores
  tokens or full message bodies.
- **Token in memory:** decrypted only inside `rtw`/`rtd` at send time. Channel
  input/update types redact `String`/`GoString`; API responses are masked;
  errors/logs/events are sanitized with `notify.RedactToken` (literal token,
  URL-escaped variants, `bot<digits>:<token>` and bare token shapes).
- **Outbound allowlist:** production sends only to
  `https://api.telegram.org` over HTTPS with TLS verification, a 10-second
  HTTP timeout, no redirect following (a redirect could leak the bot token to
  another host), and `disable_web_page_preview: true`. The client ignores any
  redirect status and fails the attempt.
- **Test-only Telegram base override:** `PWNIX_TELEGRAM_API_BASE` defaults to
  `https://api.telegram.org`. Loopback `http://localhost:<port>`,
  `http://127.0.0.1:<port>` or `https://127.0.0.1:<port>` values are accepted
  only when `PWNIX_ENV=test|lab` or `PWNIX_TEST_MODE=1|true`, and are rejected
  under `PWNIX_ENV=production` or `PWNIX_DEPLOYMENT_MODE=production`. Non-
  loopback hosts, credentials, queries, fragments, paths, non-443 ports on
  `api.telegram.org`, and non-http(s) schemes are rejected even in test mode.
  This override exists for fake-Telegram tests, not production use.
- **Message links:** `PWNIX_PUBLIC_BASE_URL` is optional. When set it must be
  an absolute `http(s)` URL with a host and no credentials, query, fragment,
  control characters or path traversal; invalid values fail config load closed.
  Links are emitted only with validated IDs (`/runs/{id}`, `/findings/{id}`,
  `/chains/{id}`) and are omitted when unset.
- **Message sanitization:** messages are plain text (no `parse_mode`/HTML
  injection surface), pass through the shared `vault.Redactor` plus
  email/secret/private-key pattern masking, cap untrusted fields, and are
  truncated on a valid UTF-8 boundary to at most 4096 bytes.
- **No U8 approval tables/routes:** chain verification reuses the shared U1
  `approval.Service` and `/api/v1/approvals` routes. U8 adds no approval table,
  route, or second approval workflow.

## 5. Filters, queueing, and delivery behavior

Channel settings:

- `enabled`: disabled channels are skipped (no delivery rows, no outbound
  requests).
- `min_severity`: defaults to `low`; supports `info|low|medium|high|critical`.
  A finding/chain event is sent only when `severity_rank >= min_severity`.
  Set `info` only if you really want informational events.
- `notify_on`: defaults to
  `["new_finding","finding_verified","chain_created","chain_upgraded"]`.
  Events not listed are skipped.
- `engagement_filter`: optional allowlist of engagement IDs. Empty means all
  engagements; when non-empty only matching engagements notify.
- `chat_ids`: bounded allowlist (max 20 unique numeric IDs). Each chat gets its
  own delivery row and dedupe key.

Lifecycle and failure semantics:

1. Finding/chain state changes enqueue a `notify_finding` queue job
   best-effort with dedupe keys `finding:<id>:<eventKind>` or
   `chain:<id>:<eventKind>:<severity>`. Enqueue failures are recorded as
   redacted `notification_failed` events and never fail findings, chains, or
   runs.
2. `rtw` executes `notify_finding` asynchronously through the shared worker
   queue (no notifier side goroutine). Delivery rows are inserted per
   `(channel_id, dedupe_key + ":" + chatID)` using the store's unique key, so
   duplicate jobs do not resend.
3. HTTP 429 (honoring `retry_after`/`Retry-After`), 5xx, and transport
   failures retry up to 3 attempts with bounded backoff. HTTP 400/401/403 and
   other permanent failures are recorded immediately as `failed` without
   retrying.
4. Deliveries persist `attempts`, `last_error` (redacted and bounded),
   `message_sha256`, and `sent_at`; `notification_sent`/`notification_failed`
   audit events are hash-chained with the rest of the event log.
5. Shutdown cancels the worker context: in-flight notification HTTP requests
   and retry waits observe cancellation, the worker loop exits gracefully, and
   uncompleted job leases remain reclaimable by another worker.

The worker loop bounds each attempt with the 10-second HTTP timeout. The
notifier is best-effort: there is no durable outbox beyond the queue lease and
no delivery ordering guarantee across channels/chats.

## 6. Gadget-chain model and workflow

Data model:

- `finding_chains`: `id`, `engagement_id`, `run_id`, `title`, `status`
  (`candidate|verified|rejected`), `chain_severity`, `proposed_severity`,
  `summary`, `prerequisites_json`, `steps_json`, `impact`, `remediation`,
  `verification_record_json`, `verification_artifact_id`, `approval_id`,
  provenance fields, timestamps.
- `finding_chain_steps`: `chain_id`, `seq`, `finding_id`, `step_role`,
  `description`, `evidence_ref_json` (unique `(chain_id, seq)`).
- A finding can appear in multiple chains. Every member finding must belong to
  the same engagement/run as the chain; steps must cover every resolved member.
- Chain creation is candidate-only: `chain_severity` starts at the maximum
  member finding severity and `proposed_severity` is stored as advisory only.
  Proposals with the same sorted member set in a run dedupe to the existing
  chain (`finding_chain_deduped` event, no new row).

Evidence-gated verification (`POST /api/v1/chains/{id}/verify` or
`verify.ChainService.VerifyChain`):

- Every member finding must be `verified`.
- Replay mode must be `lab_replica`. `in_scope_target` replay passes are never
  counted for chain verification; failed/error replays fail closed.
- Every member needs the required number of matching `lab_replica` passes:
  standard findings require at least 1; findings with
  `verification_policy=research_repro` require at least 2 matching passes per
  member (the maximum required count across members applies to the chain).
- A non-empty demonstrated impact, valid demonstrated severity
  (`low|medium|high|critical`), and a verification/reproduction artifact ID
  are required. `chain_severity` after verification is the demonstrated
  severity — never an LLM-claimed or arithmetically summed severity.
- Verification is a step-up action using the shared U1 approval workflow:
  - `poc_replay` for standard replay-driven chain verification;
  - `research_action` for research-origin chains (any member with
    `research_repro` or explicitly marked research origin).
  - When `approval_id`/`approval_hash` are missing, the API returns
    `409 step_up_required` with a server-created/reused pending shared
    approval (`approval_id`, `approval_hash`, required classes) and leaves the
    chain candidate. After the operator approves it at `/api/v1/approvals`,
    retry the verify request with the approval ID and hash.
  - The approval binding commits to chain/engagement/run, canonical member
    set, every replay-pass field, evidence/artifact IDs, demonstrated
    impact/severity, and verifier. A tampered request, wrong kind, wrong
    engagement/run, expired approval, or already-consumed approval fails
    closed before the chain changes state.
  - On success the approval is consumed atomically with
    `consumed_ref = chain:<chain_id>` and recorded in
    `verification_record_json` alongside `approval_id`, `approval_hash`,
    member IDs, replay pass IDs/artifacts, evidence IDs, mode, demonstrated
    impact/severity, verifier, and timestamp; `verification_artifact_id`
    stores the reproduction artifact reference.
- Notifications:
  - `chain_created` when a candidate is first persisted (labels it candidate;
    never labels it verified).
  - `chain_upgraded` only when verification succeeds and the demonstrated
    severity is strictly higher than the maximum member severity. A
    non-escalating verified chain emits an audit event but no
    `chain_upgraded` notification.
- Rejection requires a non-empty reason and is allowed only from `candidate`.
  Verified chains cannot be rejected or silently downgraded. Rejected chains
  are terminal.

AI/agent chain proposals (`AgentReport.chains`) go through the same
`ProposeChain` validation/dedupe and never bypass verification. Proposed
severity is advisory; only `VerifyChain` can raise `chain_severity`.

## 7. Graph-aware `chain_analysis` experiment node

The deterministic graph analysis is an experiment node kind registered on the
shared U2 `ExperimentNodeDispatcher` (`RegisterExperimentKind`), not a second
dispatcher, agent role, planner tool, scheduler, or sandbox/LLM call.

Node input (strict JSON, unknown fields rejected):

```json
{
  "kind": "chain_analysis",
  "run_id": "<run-id>",
  "engagement_id": "<engagement-id>",
  "max_depth": 3,
  "max_members": 5,
  "max_candidates": 10
}
```

- `run_id`/`engagement_id` must match the executing run/node scope. Mismatch
  fails closed before search/persistence.
- Optional bounds: `max_depth` 2–5 (default 3), `max_members` 2–10 (default 5),
  `max_candidates` 1–20 (default 10). Explicit `null`, zero, out-of-range, or
  unknown fields fail closed.
- The graph loads only same-engagement findings (and run-scoped findings when
  `run_id` is set), same-engagement `case_links(kind=evidence_for)`, and
  existing chain step evidence. Cross-engagement data aborts with
  `ErrCrossEngagement`; foreign metadata/titles/evidence never appear in
  results or events.
- Edges: `shared_asset`, `technique_precedes` (explicit ATT&CK tactic order),
  `same_cwe`, and `explicit_evidence` (shared evidence ID or case-link).
  Candidate paths must be simple, 2..`max_members` nodes, depth ≤
  `max_depth`, include at least one `shared_asset` or `explicit_evidence`
  edge, and stay within the deterministic search node/edge/expansion budget.
- Results are deterministic, deduped by member set, capped, ranked with
  verified members first. `ProposedSeverity` is always the maximum member
  severity.
- Each candidate is persisted as a `candidate` chain via
  `verify.ChainService.ProposeChain`; existing member sets are deduped on
  rerun. The handler consumes the U1 `actions` cap once per analysis (not per
  candidate); cap failure emits `cap_reached` with no new proposals.
- Events: `chain_analysis_completed` carries only
  `{candidates, proposed, skipped, duplicate}`. The handler never sets
  `verified`, never raises severity above the max member severity, never
  consumes approvals, and never calls an LLM or sandbox. Candidate chains must
  still go through `VerifyChain` with the shared approval/replay/demonstrated
  impact gate.

## 8. Configuration reference

| Variable | Default | Notes |
|---|---|---|
| `PWNIX_PUBLIC_BASE_URL` | empty | Optional validated `http(s)` base for message links; rejects credentials/query/fragment/traversal. |
| `PWNIX_TELEGRAM_API_BASE` | `https://api.telegram.org` | Safe production allowlist. Loopback `http(s)` only with `PWNIX_ENV=test|lab` or `PWNIX_TEST_MODE=1|true`; rejected in production modes. |
| `PWNIX_ENV` | empty | Set to `test` or `lab` to permit loopback Telegram API base override; `production` denies it. |
| `PWNIX_TEST_MODE` | empty/false | Explicit boolean test gate for loopback Telegram API base override; invalid values fail config load. |
| `PWNIX_DEPLOYMENT_MODE` | empty | `production` denies any loopback Telegram API base override. |

Notifier defaults: `min_severity=low`,
`notify_on=["new_finding","finding_verified","chain_created","chain_upgraded"]`,
empty engagement filter, Telegram HTTP timeout 10s, 3 delivery attempts,
message cap 4096 bytes, max 20 chat IDs per channel. Channel secrets live only
in SQLite; config loading rejects malformed/unsafe values without echoing
secret values.

## 9. U6 coverage checklist (required follow-through)

U6 Tasks 2/3/4/8/10/12 must include all U8 data, token blobs, routes, and
artifact references in retention, backup/restore, security scan, metrics, and
certification:

- [ ] `notification_channels.bot_token_encrypted` — encrypted token blob;
      backup/restore preserves ciphertext and master-key requirement; security
      scan asserts no plaintext token in DB/backups/logs/exports; retention
      policy covers channel rows; metrics alert on channel decrypt/send
      failures without values.
- [ ] `notification_deliveries` — retention/TTL, backup/restore, metrics for
      queued/retrying/sent/failed and redacted `last_error`, security scan for
      token/secret leakage in message hashes/errors/events.
- [ ] `finding_chains.verification_artifact_id` and
      `finding_chains.verification_record_json` — artifact refs and approval
      bindings included in backup/restore/retention/artifact custody checks;
      no secret leakage in verification records/events.
- [ ] `finding_chain_steps.evidence_ref_json` — artifact/evidence reference
      coverage in backup/restore/security scan and cross-engagement isolation
      checks.
- [ ] Routes: `/api/v1/settings/notifications*` (including `/test` and
      `/deliveries`), `/api/v1/runs/{id}/chains`, `/api/v1/findings/{id}/chains`,
      `/api/v1/chains/{id}/verify`, `/api/v1/chains/{id}/reject` — auth,
      redaction, audit/event coverage, and shared approval reuse verified in
      security/certification scans.
- [ ] Shared approval artifacts referenced by chain verification
      (`approval_id`, `approval_hash`, `consumed_ref`) and
      `notification_*`/`finding_chain_*` events covered by audit integrity and
      restore checks.
- [ ] Table/route list matches `internal/store/migrations/00030_v2_notifications_chains.sql`;
      no U8 approval tables/routes are added later.

## 10. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| No notifications at all | No enabled channels, or `min_severity` above event severity, or `notify_on` missing the event | Check Settings → Notifications, channel enabled/min severity/notify_on, and delivery history/events. |
| Test message succeeds but findings do not notify | Engagement filter mismatch or finding severity below `min_severity` | Adjust `engagement_filter`/`min_severity`; verify finding event severity. |
| `400/401/403` delivery failed immediately | Invalid token format/revoked token, bot blocked by user, bad chat ID, bot not in group/channel | Test with BotFather token, re-add bot, verify numeric chat ID and permissions. |
| `429` or `5xx` retries then `failed` | Telegram throttling/transient outage | Delivery records attempts/last_error (redacted); retry happens up to 3 times with backoff; fix channel and trigger a new event or use test. |
| Token not shown in UI | By design: write-only, masked `****` | Enter a new token to rotate; empty edit keeps the existing sealed token. |
| `PWNIX_TELEGRAM_API_BASE` rejected at startup | Non-loopback/invalid URL or missing test/lab mode | Use default `https://api.telegram.org`; for fake tests set loopback URL plus `PWNIX_ENV=test|lab` (or `PWNIX_TEST_MODE=1`). Never in production. |
| Chain stays `candidate` after verify | Members unverified, `in_scope_target`/failed replay, insufficient lab_replica passes (research_repro requires ≥2), missing demonstrated impact/severity, or missing approval | Check response error and approval status; complete member verification and lab_replica replays; approve shared approval and retry with `approval_id`/`approval_hash`. |
| Verify returns `409 step_up_required` | Shared approval needed/not yet approved | Approve the returned approval ID in `/api/v1/approvals`, then retry with the exact `approval_id` and `approval_hash`. |
| `approval_consumed`/`approval_hash_mismatch` | Approval was already used or verification request changed | Request a fresh approval for the exact final verification body; do not reuse consumed approvals. |
| Verification record/artifact missing | Chain still candidate or failed before commit | Successful verification requires a reproduction artifact ID or replay artifact ID and records `verification_artifact_id`/`verification_record_json`. |
| `chain_analysis` produces no chains | No shared-asset/explicit-evidence edges, existing member sets deduped, cap reached, or scope mismatch | Check event `chain_analysis_completed` counts and `cap_reached`; add/ensure same-engagement finding edges and unique member sets. |
| Cross-engagement finding missing from chain results | Expected fail-closed isolation | `chain_analysis` loads only same-engagement/run data and aborts with `ErrCrossEngagement` on scope violation. |

## 11. Limitations

- Notifications are asynchronous best-effort over the shared SQLite queue; no
  external durable outbox, no guaranteed ordering, and no delivery SLA. HTTP
  failure/error handling is bounded (`3` attempts, timeout `10s`, message cap
  `4096` bytes); there is no separate proactive per-channel token-bucket
  limiter beyond retry/backoff behavior and Telegram's own limits.
- Messages are plain text (no Markdown/HTML parse mode, media, polls, inline
  buttons, or message threads). Links appear only when `PWNIX_PUBLIC_BASE_URL`
  is configured and valid.
- Channel kind is `telegram` only; chat IDs are numeric and bounded to 20 per
  channel. There is no multi-operator recipient routing or per-user preference
  model (Pwnix is single-operator).
- Chain severity remains bounded by demonstrated evidence; an LLM or graph
  candidate can never auto-verify a chain, and graph analysis does not execute
  exploits or sandbox work. Only `lab_replica` replay passes count; research-
  origin findings/chains require at least two matching passes and a
  `research_action` approval.
- U8 does not add approval tables/routes or alter U1 approval semantics; it
  relies on the shared `approval.Service`. U6 retention/backup/restore/security
  scan/metrics/certification work must explicitly cover the U8 tables, token
  blobs, artifact refs, and routes listed in the checklist above.
