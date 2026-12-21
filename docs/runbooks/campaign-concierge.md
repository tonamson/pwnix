# Runbook — Campaign Concierge (V3)

Operator procedures for running a chat-first campaign safely. This runbook
assumes Pwnix is installed per the master roadmap/README and the operator has
the primary bearer token (or a scoped token with campaign permissions).

## 1. Start/verify services

```sh
docker compose up -d dind rtw rtd
curl -fsS http://127.0.0.1:8787/api/v1/health
```

- `rtd` serves APIs/API-only engine enqueueing + static Web UI; it never talks
  to dind directly for lab operations.
- `rtw` executes runs, campaign reviews, lab jobs and sends trigger
  notifications.
- Optional Telegram: export both `PWNIX_V3_TELEGRAM_BOT_TOKEN` and
  `PWNIX_V3_TELEGRAM_CHAT_ID` in the `rtw` environment before start (do not
  commit them; leave both unset to disable notifications). Optional lab source
  cap: `PWNIX_LAB_SOURCE_MAX_BYTES` (default 64 MiB).
- Verify the operator token is stored locally (UI bootstrap or bearer header).
  Never place provider/vault/Telegram tokens in campaign chat, notes, lab specs
  or browser localStorage (the UI token storage is the harness auth token only).

## 2. Create a campaign and brainstorm

1. Open `/en/campaigns/new` (or `POST /api/v1/campaigns` with optional
   `{ "name": "...", "notes": "..." }`). No contract/scope/policy form is
   required.
2. In the Supervisor chat, describe targets, authorized testing intent, impact
   goals, lab source/accounts and constraints. The Supervisor proposes a Brief,
   optional Scope Update and a Plan. Proposals are read-only until you confirm.
3. Review the Brief card: objective, targets, scope rules, impact goals, lab
   spec. Check that targets are exactly those you are authorized to test.
4. Type the confirmation text (for example “I confirm I am authorized to test
   these targets”) and click **Confirm brief**. This records the internal
   authorization (`authorized_by=operator`, `contract_ref=campaign:<id>`),
   applies the approved scope rules, activates the engagement and moves the
   campaign to `planned`.
   - If the API returns `409 campaign_conflict`, the brief changed or your
     target snapshot/content hash is stale; refresh and re-confirm the latest
     proposal. Do not retry blindly.
5. Review the Plan card (iteration, goal, steps, reason). Type the plan
   confirmation text and click **Confirm plan**. This enqueues the run (initial
   or follow-up) or applies a pending-only update and moves the state to
   `iterating`.

## 3. Scope updates and plan changes mid-campaign

- **Scope update proposal**: review delta + attestation in the Scope card (or
  `POST /api/v1/campaigns/{id}/scope-proposals/{proposal_id}/confirm`). Type the
  scope confirmation text and confirm. Replays return `409`.
- **Pending plan update**: propose additions or cancellation of `pending` nodes
  only. Running/completed nodes are immutable; the engine fails closed if an
  update tries to cancel them. Confirm with the plan content hash.
- **Follow-up run**: when a run finishes or the campaign is blocked/converged,
  propose and confirm a new plan. A new run is created with `parent_run_id` and
  `iteration` lineage; the old plan is superseded.
- **Never** ask the LLM to confirm/approve/waive; only authenticated API/UI
  operator actions are accepted. The Supervisor cannot invoke confirmation
  routes.

## 4. Monitor coverage and convergence

- Open the Coverage panel to filter by kind (`asset`, `endpoint`, `input`,
  `param`, `auth_state`, `hypothesis`, `recon_lead`, `chain_candidate`,
  `impact_goal`), status and run ID. Review open gaps, chain candidates and
  impact goals against the impact ladder.
- Untrusted recon/tool output only creates `untested` items. Verification must
  come from `verifier`/engine evidence. Skips require a fixed reason enum;
  blocked requires a reason.
- After terminal nodes/runs the engine enqueues `campaign_review`. Open the
  Campaign detail/Coverage panel (or `GET /api/v1/campaigns/{id}`) to inspect
  `convergence` and `waiver` state. `iterating → converged` happens only when
  the deterministic convergence audit passes with no active runs or pending
  approvals. No report is auto-generated.

## 5. Lab-first replay and live promotion

1. In the Lab panel, either enter an owner source artifact ID or upload a ZIP/tar
   source archive (`POST /api/v1/campaigns/{id}/labs/source`, stored as an
   untrusted artifact) and create the lab (`POST /api/v1/campaigns/{id}/labs`
   with `source_artifact_id`, `service_name`, `port`); never enter plaintext
   passwords in chat or lab notes. Seeded accounts reference vault
   `credential_ref`s and stay masked in the UI/API.
2. Start the lab from the Lab panel or `POST /api/v1/campaigns/{id}/labs/{lab_id}/start`.
   The engine builds/starts an isolated internal lab workload (no external
   egress).
3. Replay only when the lab is `ready`/`running`/`verified` and its plan is
   approved/running; otherwise the API returns `409 campaign_conflict`. Replay
   requires a real victim interaction callback; missing capability fails closed
   with `lab_victim_browser_unavailable`, `lab_victim_interaction_unavailable`
   or `lab_victim_interaction_missing` and never emits a fake trigger.
4. Stop the lab after replay; cleanup is recorded (`campaign_lab_cleanup`).
5. **Promote to live** is disabled until a lab is `verified` with a truthful
   reason on the control. For a verified lab, type a low-noise live OPSEC plan
   and click Promote; the UI calls
   `POST /api/v1/campaigns/{id}/labs/{lab_id}/promote`, which proposes a
   follow-up live plan (`status=proposed`) with the lab id/OPSEC plan in its
   plan/reason JSON. The plan still requires the normal operator **Confirm
   plan** gate before any live run starts. Do not bypass lab/live gates; live
   actions still require approved scope/policy/approvals and caps.

## 6. Triggers and Telegram delivery

- Trigger history shows phase (`lab`/`live`), kind, milestone, redacted payload
  and Telegram delivery status (`notified`/notify error).
- If Telegram is unset, triggers are persisted without delivery (`notified`
  false); configure both env vars on `rtw` to deliver. Delivery failures are
  retried by the bounded notifier without losing the trigger; check
  `notify_error` and logs (tokens are redacted).
- Live OAST/interactsh callbacks on campaign engagements generate deduped
  `phase=live` triggers (legacy engagements without campaign state are
  unaffected).

## 7. Report-last gate and waiver

- Requesting a final report before convergence returns a structured
  `campaign_report_blocked` error listing gaps; no report job is created.
- If caps/time/policy prevent convergence, record an explicit waiver with a
  reason of at least 10 characters (`POST /api/v1/campaigns/{id}/report-waiver`
  or the Convergence card). Waivers are audited, store the gaps/hash and mark
  the final report `incomplete=true`.
- When the campaign is `converged` (audit passed), request the report again;
  `campaign_report_authorized` records the convergence/waiver hashes and
  incomplete flag for the report path.

## 8. Evidence and secret handling

- **Target evidence** (`SecretClassTargetEvidence`) — private keys, seeds,
  keystores, flags, DB/source/env dumps, tokens, messages/data, crypto proof —
  is required proof inside authorized scope. Lists stay masked; use **Reveal
  raw** in the authenticated evidence viewer (or `/api/v1/evidence/{id}/raw`
  with raw permission). Reveal/copy/download are audited and never cached or
  stored in localStorage.
- **Operator secrets** (`SecretClassOperator`) — provider/vault/Telegram/
  bridge/system keys — must never be pasted into campaign content, lab specs,
  triggers or evidence; all responses/events/notifications redact them. If you
  suspect a leak, rotate the credential and inspect redacted audit events.
- **Lab seeds** (`SecretClassLabSeed`) stay masked (`[MASKED:lab_seed]`) unless
  independently captured as authorized target proof. Never put plaintext lab
  credentials in notes/chat; create vault credential refs instead.

## 9. Troubleshooting

| Symptom | Check / action |
|---|---|
| `401 unauthorized` | Token missing/invalid; log in via UI bootstrap or send `Authorization: Bearer <token>`. |
| `403` on evidence raw | Use primary operator token or token with raw evidence permission; raw reads are audited. |
| `409 campaign_conflict` on confirm | Brief/plan stale, hash/snapshot mismatch, replay, ownership mismatch or waiver already recorded. Refresh latest versions; confirm the latest proposal once. |
| `400` unknown field / actor field | Remove unknown fields; `actor`/`approved_by` are server-derived and rejected. |
| `503 plan executor is not configured` | `pwnixd` started without engine wiring; restart with current build (rtd wires campaign executor to its engine). |
| `campaign_plan_required` from Supervisor | Brief/plan not approved yet, or draft campaign; complete operator confirmation first. |
| `campaign_report_blocked` | Open gaps/pending approvals/active run or not converged; resolve gaps or record an audited waiver. |
| Lab replay `409` | Lab status must be ready/running/verified and its plan approved/running; start lab/confirm plan first. |
| Lab job fails closed | Inspect `campaign_lab_failed` event: `lab_runtime_unavailable`, `lab_victim_browser_unavailable`, `lab_seed_credential_unavailable`; provision runtime/browser image/valid vault credential refs. Never expect fake triggers. |
| Trigger not delivered | Both Telegram env vars must be set on `rtw`; check trigger `notify_error`; secrets are masked in errors/logs. |
| Campaign missing from list | Only engagements with `campaign_states` are campaigns; legacy engagements use existing flow. Check `engagement_id`. |
| Skills viewer empty/401 | Endpoint requires operator bearer auth; skills are compiled/read-only. |

## 10. Safe shutdown / cleanup

- Stop runs/labs via existing run controls and lab stop action; lab cleanup is
  audited. Campaign state/history is durable in SQLite; do not delete applied
  migrations or edit `internal/store/migrations/00001`–`00026`.
- Evidence raw values live in encrypted evidence storage/artifacts; handle
  retention/custody per [evidence guide](../guides/evidence-capture.md). Do not
  export raw operator secrets; reports may include authorized target proof
  within the scoped exemption.
- Back up the data directory/SQLite DB, master key and evidence artifacts per
  existing operational guidance before upgrades.
