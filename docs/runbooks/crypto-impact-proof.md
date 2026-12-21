# Runbook — Crypto Impact Proof (V5)

Operator procedures for authorized target key/flag proof and lab-first wallet
sweeps. Use this runbook with the
[crypto impact guide](../guides/crypto-impact-proof.md),
[evidence capture guide](../guides/evidence-capture.md) and
[campaign runbook](campaign-concierge.md).

> **Never** paste operator secrets (provider/vault/Telegram/Tor/harness tokens)
> into proof notes, source refs, destinations, waivers or chat. **Never** treat
> raw target evidence as safe for Telegram, model prompts or logs. Only
> authenticated operator UI/report/verifier surfaces read raw evidence under an
> explicit scoped exemption.

## 1. Start and verify services

```sh
docker compose up -d dind rtw rtd
curl -fsS http://127.0.0.1:8787/api/v1/health
```

- `rtd` serves the API and static Web UI; `rtw` runs engine jobs and sends
  trigger notifications.
- `rtd`/`rtw` call `evidence.Registry.LoadExemptions(ctx)` at startup and fail
  closed if the registry wiring is incomplete.
- Optional Telegram notifications require both
  `PWNIX_V3_TELEGRAM_BOT_TOKEN` and `PWNIX_V3_TELEGRAM_CHAT_ID` on `rtw`; never
  commit them. Trigger payloads never contain raw target evidence.
- Optional gated chain lab: export `PWNIX_CRYPTO_LAB=1` and use the
  `gotool-dind` / `crypto-lab` compose profile. Missing images are
  `capability_unavailable` skips, not fake proofs.

## 2. Prepare the engagement (owner/operator only)

1. Engagement must be active, within its authorization window, with
   `authorized_by` and `contract_ref` set and at least one valid scope rule
   (or approved campaign brief). Verify scope in the campaign/settings UI or
   API; the LLM cannot change scope.
2. Ensure an engagement policy allows the `crypto` pack/classes and
   `crypto_transfer` step-up; malformed/denied policy blocks approvals and
   execution.
3. Configure crypto settings (`GET/PUT /api/v1/settings/crypto`):
   - keep `default_network=lab_local` and `mainnet_enabled=false` for lab work;
   - configure caps (runs/day, plans/day, transfers/plan, RPC calls, time,
     capture/evidence bytes, destinations, chains, amount/fee caps) as needed;
   - enabling mainnet requires the exact confirmation phrase
     `I understand irreversible mainnet transfer` and is audited; keep RPC
     `url_ref`s as non-secret vault references (never raw URLs).
4. Configure per-engagement RPC refs (`PUT
   /api/v1/engagements/{id}/crypto-config`) for the chain/network/kind
   (`execution`/`verifier`) when using testnet/live; mainnet needs distinct
   execution and verifier RPC refs and is rejected while advanced caps are
   blank.
5. Register custody destinations (`POST
   /api/v1/engagements/{id}/crypto-destinations`) per chain. Addresses are
   validated server-side; `registered_by`/actor are server-derived. Revoked
   destinations cannot be used. The harness never chooses custody; register
   only the owner-designated address. Strict JSON rejects injected fields.
6. Capture/discover keys/flags (V4 artifact/REA scan, source/config/log/DB/env,
   lab seed promotion, or assigned M11 partner flag through
   `impactproof.CreateFromPartnerFlag`). Raw target evidence is sealed and
   registered; list views show masked previews only.

## 3. Lab-first sweep (default)

1. Create a proof request (`POST /api/v1/engagements/{id}/crypto-proofs`) with
   `kind` (`key_discovery|wallet_inspection|lab_sweep|live_sweep`), `chain`
   (`evm|solana|bitcoin`), `network=lab_local` (default), `source_kind`, the
   evidence-backed `key_finding_id` and the registered `destination_id`.
2. Preview (`POST /api/v1/crypto-proofs/{proofID}/preview`):
   - inspect balances/tokens through the configured lab adapter;
   - verify `from_address` matches the finding and `to_address` matches the
     registered destination;
   - review `assets`/`items`/`skips`/`fees`, canonical `intent_hash` and
     `plan_hash`. Unsupported/zero assets are listed with exact skip reasons.
   - Preview is read-only planning; it never signs or broadcasts.
3. Optional sign-only dry run (`POST /api/v1/crypto-proofs/{proofID}/preview/sign`):
   seals dry-run signed bytes, never broadcasts, returns no tx hash.
4. Request approvals (`POST /api/v1/crypto-proofs/{proofID}/approvals`).
   Lab/testnet creates only `tool_invocation`; live mainnet additionally
   creates `impact_confirmation`. Both are bound to the canonical intent hash.
5. Owner approves the approval(s) via the authenticated approvals API/UI
   (`POST /api/v1/approvals/{id}/approve`). The LLM/Supervisor has no approval
   or execute tool.
6. Finalize (`POST /api/v1/crypto-proofs/{proofID}/approve`) with
   `tool_approval_id`, `tool_hash`, `intent_hash` (and impact fields for
   mainnet). Re-validates preconditions and consumes single-use approvals in
   fixed order; a partial consume blocks the proof (`crypto_two_key_partial`)
   and broadcasts nothing. Replays fail closed.
7. Execute (`POST /api/v1/crypto-proofs/{proofID}/execute` with
   `plan_id`/`intent_hash`/approval fields; optional `dry_run=true`). Execution
   is idempotent: repeat calls return the same job/transfer without a second
   broadcast. Broadcast must match signed bytes/hash and is sealed as evidence.
8. Verify (`POST /api/v1/crypto-proofs/{proofID}/verify`) after broadcast. The
   verifier job checks raw tx decode/hashes/intent, receipt and after-balances
   through the verifier RPC, executor/verifier agreement, writes tx evidence
   and confirms the transfer. Unconfirmed receipts stay `broadcast`; mismatch
   or missing fields mark the proof `failed` with retained failure evidence.
   Only a verified proof feeds V3 coverage `verified`.

## 4. Live mainnet promotion (gate on, two-key)

Only after a verified lab/testnet proof exists for the same chain/key/token
class and the owner explicitly accepts irreversible impact:

1. Enable mainnet with the confirmation phrase; configure distinct vaulted
   execution and verifier RPC refs and mainnet caps; confirm mainnet is not
   using any public/default endpoint.
2. Configure/confirm the registered custody destination for the chain.
3. Create a `live_sweep`/`mainnet` proof (rejected while mainnet disabled),
   then `preview` and `preview/sign` (sign-only dry run is mandatory).
4. Request both approvals; owner decides both. `tool_invocation` alone is
   insufficient for mainnet.
5. Finalize with both distinct approval IDs/hashes plus `intent_hash`; then
   execute and verify as above. Any scope/policy/cap/destination/finding/key
   change invalidates the approvals before consume/execute.

## 5. Evidence handling, reveal and purge

- Metadata/list APIs and UI show masked previews, format, chain/address
  (masked where applicable), hashes, custody and exemption state. They never
  return raw bytes.
- **Reveal raw** requires an active matching exemption scope and explicit
  purpose; the API returns `Cache-Control: no-store`. Every allow/deny is
  audited in `evidence_access_log`; raw values are not written to
  localStorage/console/URLs or Telegram/prompts.
- Authorized operator/verifier/report actors can open raw evidence; LLM/
  worker/assistant actors are denied. If an operator secret is detected inside
  target bytes, capture fails with `operator_secret_detected`, writes no
  artifact/row, and requires credential rotation.
- Purge is explicit, blocked while an active finding references the capture,
  deletes ciphertext/storage references, revokes exemptions, keeps
  metadata/hashes/custody/audit, and appends `crypto_evidence_purged` (counts
  only). Retention defaults to 90 days via `EvidenceCapture.RetentionUntil`;
  expired evidence should be purged through the evidence flow when safe.

## 6. Triggers and coverage

- Wallet milestones are emitted as V3 `chain_milestone` triggers; Telegram
  messages contain only allowlisted IDs/hashes/masked preview. Raw target
  evidence is force-redacted by `evidence.Registry.RedactAll`; operator
  secrets are always redacted.
- Coverage goals `secret_private_key_flag_exfil` and
  `crypto_wallet_compromise_sweep` are updated by `campaign.CryptoSink`:
  `verified` only from verified proof/verifier mode; zero balance can be
  `not_vulnerable` only with valid wallet-balance evidence/custody; unsupported
  capabilities map to fixed `capability_unavailable:*`/`skipped:*` reasons.
- If Telegram delivery fails, the trigger row retains redacted
  `notify_error` and retries via `DispatchPending`; proof state is not rolled
  back or faked.

## 7. M11 partner flag handoff

- M11 implements `impactproof.PartnerFlagSource` over its assigned partner
  operation and calls `impactproof.Service.CreateFromPartnerFlag` with a
  validated `PartnerFlagRef` (`operation_id`, `flag_id`, `evidence_id`,
  `format`, `source`, `fingerprint`) and network.
- V5 requires the existing sealed `target_evidence` capture (operation/format/
  source/fingerprint/kind/chain/address must match), validates the source
  assignment/raw hash, binds the operator-registered destination
  (`PartnerDestinationID` or unique active destination for the chain), and
  creates/reuses the finding/proof idempotently. It never re-collects from the
  partner target or creates a partner asset-transfer table/registry/kind.
- M11 injects its Tor-only transport into `cryptoproof.Factory`/chain adapter
  `HTTPClient`/`EndpointProvider` and its pinned offline signer through
  `impactproof.Service.KeyProvider`; no direct dial or second signer type.
- Run `TestM11ReuseNoDuplicateAssetTransferTableOrRegistry` and
  `TestM11TorRPCFactoryInjection` as the V5-side contract gate before M11 work.

## 8. Rollback, incident and cleanup

| Situation | Action |
|---|---|
| Need to stop mainnet capability | `PUT /api/v1/settings/crypto` with `{"mainnet_enabled": false}` (allowed without confirmation; audited/syncs engagement configs). Confirm existing proofs cannot execute against disabled mainnet. |
| Suspected bad custody destination | Revoke via `DELETE /api/v1/engagements/{id}/crypto-destinations/{destID}`; existing plans targeting it fail closed. Do not register a replacement until verified. |
| Tampered/mismatched evidence or approval | Stop; do not override. Proof/approval/tx conflicts fail closed with retained evidence and audits (`crypto_sweep_failed`, `crypto_sweep_blocked`, `crypto_two_key_partial`). Investigate events/audit logs, then re-request/preview from a clean state if authorized. |
| Operator secret leaked in target input/logs | Rotate the credential immediately; verify `operator_secret_in_target` event contains only hash/type; purge/clean affected artifacts per incident process; never paste secrets into chat/report. |
| Cancel/purge sensitive proof | Stop engine jobs/containers, revoke exemptions/destinations, purge eligible captures (active findings must be resolved/closed first), keep audit/custody metadata, record incident note. |
| Stuck/partial broadcast | Check proof/transfer status and events. Do not edit DB or fabricate tx hash. Uncertain broadcast keeps `signed` with no tx hash for idempotent same-bytes retry; after expiry re-sign only same intent per policy. |
| Lab cleanup | Stop/remove lab containers/networks (`crypto-lab` profile) after proof; encrypted evidence/custody metadata remains per retention. |

## 9. Troubleshooting

| Symptom | Check / action |
|---|---|
| `401 unauthorized` / `403 forbidden` | Missing invalid bearer token or missing scoped permission (`crypto:read/write`, `evidence:read` for metadata, `evidence_raw:read`, `evidence:verify`). Raw evidence also needs active exemption scope + explicit purpose. |
| `409 crypto_mainnet_disabled` | Mainnet disabled in settings/engagement config or caps blank; use lab/testnet or explicitly enable with confirmation + valid non-blank mainnet RPC refs/caps. |
| `409 crypto_capability_unavailable` | Chain adapter/RPC ref/image unavailable; configure valid vaulted RPC ref or accept truthful skip. Check capability probe/events. |
| `409 crypto_destination_not_registered` / `_mismatch` | Destination missing/revoked/wrong engagement+chain, or proof/destination address changed after planning. Re-register/confirm correct destination and re-preview. |
| `409 crypto_from_mismatch` / `crypto_finding_required` | Proof wallet does not match validated evidence-backed finding, or finding/capture linkage is missing/invalid. Fix finding/evidence; never point at a third-party wallet. |
| `409 crypto_evidence_scope_required` / `crypto_custody_invalid` | Raw read/verifier/master scope or custody chain invalid. Check exemption scope/hash/artifact binding, custody chain, verifier RPC mode. |
| `409 crypto_approval_mismatch` / `approval_consumed` / `approval_expired` | Payload/hash/intent/kind mismatch, replay, or expiry (>15m default, max 60m). Re-request approvals after resolving cause. |
| `409 crypto_two_key_partial` | Second approval consume failed after first consume; proof blocked with no broadcast. Operator must review/resolve; do not reuse partial state. |
| `409 crypto_scope_denied` / `crypto_policy_denied` | Injected/out-of-scope source/provenance target, missing/denied engagement policy, removed crypto pack or campaign deny rule, caps exceeded. Fix authorization/policy; do not paste scope expansion into evidence. |
| `403 target_evidence_unauthorized` on raw | Missing `evidence_raw:read` token permission, missing/expired/revoked exemption, wrong purpose/scope, lab seed not promoted, purged capture, or actor kind not operator/verifier/report. |
| Proof `skipped` with `capability_unavailable:*` / `skipped:*` | Truthful capability/chain/token skip (for example unsupported chain, Token-2022, wallet.dat parser, missing image). Inspect capability probe/events; do not expect a fabricated success. |
| Telegram not delivered | Both Telegram env vars must be set on `rtw`; check redacted `notify_error`; raw evidence never renders in Telegram. |
| `RACE_SKIP` / gated lab skip | `gotool-race` or nested-dind/lazy image may be absent/unavailable; record truthful skip in acceptance/report. Never claim a skipped test passed. |

## 10. Verification and acceptance checks

```sh
# Targeted V5 packages
docker compose --profile dev run --rm gotool sh -c \
  'go test ./internal/impactproof ./internal/evidence ./internal/api ./internal/cryptoproof/... ./internal/verify -p 1 -count=1'

# Full Go gate (run one Docker command at a time; serialized by supervisor lock)
docker compose --profile dev run --rm gotool sh -c \
  'go build ./... && go vet ./... && test -z "$(gofmt -l .)" && go test -p 1 ./... -count=1'

# Optional gated lab test (truthful skip if images/dind unavailable)
PWNIX_CRYPTO_LAB=1 docker compose --profile crypto-lab run --rm gotool-dind sh -c \
  'go test ./internal/cryptoproof/lab ./internal/impactproof -run "TestLab|TestAllTokens" -count=1 -v'

git diff --check
git status --short
```

Record actual commands/results/test counts/skips/commit hashes in
`docs/superpowers/reports/2026-12-22-pwnix-v5-acceptance.md`. Latest applied
migration remains `00028_v2_u4_reports.sql`; next free `00029`; V5 Task 14
adds no migration.
