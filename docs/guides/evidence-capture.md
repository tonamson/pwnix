# Authorized Target Evidence Capture and Custody

This guide explains the V4 evidence contract implemented in `internal/evidence`
and exposed through `internal/api/evidence.go`. It is the operator reference
for capturing, retaining, reading, verifying, reporting and purging
**authorized target evidence** while protecting operator secrets.

> **Policy boundary:** V4 removes any blanket prohibition on reading, capturing
> or retaining values from an authorized target. Capturing raw target proof
> (private keys, seeds, keystores, flags, database/source/env dumps, session or
> auth tokens, private messages/user data, crypto balances, transaction proof,
> receipts, ledger state) is required to prove real business impact and is
> **not** unauthorized exfiltration when it occurs inside the approved
> engagement scope, is bound to an approved test, is stored under the controls
> below and is disclosed in the report. Unrelated third-party or out-of-scope
> data is always forbidden.

Related guides:
[platform labs](platform-lab.md), [game/IAP lab](iap-lab.md), and the
[V4 acceptance report](../superpowers/reports/2026-12-19-pwnix-v4-acceptance.md).

## 1. Secret classes

`internal/domain` defines exactly three classes (`SecretClass`):

| Class | Examples | Storage and visibility | Report / Telegram |
|---|---|---|---|
| `operator` (`SecretClassOperator`) | provider API keys, vault master/sealing keys, Telegram bot token, bridge/Tor/SOCKS credentials, harness operator token, unrelated third-party secrets, live payment-provider keys | Never captured as target evidence. Rejected with `operator_secret_detected`. Base redactor applies at every persistence boundary; vault-only when legitimately needed. | Never raw; always redacted. No report or Telegram value. |
| `target_evidence` (`SecretClassTargetEvidence`) | private keys, seed phrases, keystores, flags, DB/source/env dumps, session/auth tokens, private messages/user data, crypto balances, tx proof, receipts, ledger state | Encrypted evidence blob plus metadata with provenance, hashes, custody, audit and retention. Raw readable by the authenticated evidence UI (explicit reveal), server-side verifier and report appendix under a scoped exemption. | Raw included in the report evidence appendix with hash/custody metadata; Telegram receives only a redacted summary and evidence ID. Export preserves access control and retention. |
| `lab_seed` (`SecretClassLabSeed`) | owner-provided lab account passwords, test API keys, payment sandbox credentials, fixture seeds | Masked by default; vault/seed store. Not raw-readable through `OpenRaw` (`target_evidence_unauthorized`), `AccessPolicy=masked`, `Exempt=false`, never reportable raw. Reclassify to target evidence only when the same value is independently captured from the authorized target as proof, keeping both original seed reference and target provenance. | Masked (`[MASKED:lab_seed]`); never raw. |

Classification rules enforced by the store/binder/API:

1. **Exact operator-secret match is rejected.** If the configured
   `OperatorSecrets`/`Base` redactor contains the exact value anywhere in a
   capture, `Capture` returns `operator_secret_detected` before writing any
   blob or row. `SecretClassOperator` is rejected before binding validation.
2. **Target-shaped values inside an authorized target are target evidence.**
   AWS-key/JWT/PEM/seed-phrase shapes found in an authorized artifact or
   response are not reclassified as operator secrets by pattern alone; they are
   captured encrypted as `target_evidence` with provenance.
3. **Lab seeds need target provenance.** A lab seed only becomes target
   evidence when captured from the authorized target and bound to a
   finding/chain; the evidence keeps target provenance (artifact/scope/approval
   bindings).
4. **Out-of-scope or third-party values are rejected by scope binding**
   (`target_evidence_scope_denied`), not silently stored. Cross-account data
   from an authorized target is target evidence only when the engagement
   explicitly covers cross-account testing, minimized to the proof needed.

## 2. Capture pipeline

`evidence.Store.Capture(ctx, Capture{...})` performs:

1. **Bind.** `ScopeRef`, `ApprovalID`, `EngagementID`, and (when present)
   `FindingID`/`RunID`/`ArtifactID` are validated. The production
   `ScopeCaptureBinder` additionally checks the engagement, a validated
   `app_artifacts` row owned by that engagement, a scope rule or approved
   campaign brief, an approved unexpired `tool_invocation` approval, and an
   approval class/tool/capture-source match (`rea_static`, `mitm_capture`,
   `platform_evidence_capture`, `lab-xenforo`, `iap_fixture` stages). Missing
   or mismatched binding fails closed with `target_evidence_scope_denied`,
   `approval_required` or `scope_denied`.
2. **Classify.** Caller supplies `SecretClass` and `EvidenceKind`; the server
   re-checks class rules and rejects operator class/exact operator secrets.
   Valid target evidence kinds are `private_key`, `seed_phrase`, `keystore`,
   `flag`, `db_dump`, `source_dump`, `env_dump`, `session_token`, `auth_token`,
   `private_message`, `user_data`, `crypto_balance`, `tx_proof`, `receipt`,
   `ledger_state`, `other`. Screenshot is not a valid target-proof kind.
3. **Bound.** Default limits are 512 MiB per item and 8 GiB per campaign
   (`MaxItemBytes`/`MaxCampaignBytes`, configurable through the platform lab
   limits `max_evidence_item_bytes`/`max_evidence_campaign_bytes`). Oversized
   captures fail with `target_evidence_too_large`. Larger dumps must be
   chunked with a manifest or rejected; no partial blob is written.
4. **Hash.** SHA-256 is computed over plaintext (`plaintext_sha256`) and
   ciphertext (`ciphertext_sha256`); plaintext/ciphertext sizes and capture time
   are recorded.
5. **Encrypt.** `internal/secrets.Sealer` (AES-256-GCM) seals the raw bytes.
   Ciphertext is written atomically to `<Dir>/blobs/<evidence_id>.bin` with
   directory mode `0700` and file mode `0600`. `<Dir>` must be a real
   directory; symlinked/traversal blob paths fail closed
   (`target_evidence_unauthorized`). SQLite stores metadata, hashes,
   `storage_ref`, `key_version`, size and a masked preview only — **never**
   plaintext or ciphertext bytes. The `target_evidence` table has no plaintext
   column.
6. **Audit.** Capture creates an `evidence_access_log` row (`capture`,
   actor `evidence_capture`) and callers emit `target_evidence_captured`
   events containing IDs, kind, class, sizes, hashes and custody only — never
   plaintext.
7. **Register scoped exemption.** Report/appendix integration registers the
   exact raw value for that engagement + evidence ID in an `Exemptor` (see
   §5). Capture itself never installs a global exemption.
8. **Verify.** `POST /api/v1/evidence/{id}/verify` or a server-side verifier
   opens the raw stream, checks ciphertext/plaintext hashes, records a
   `verify` audit row and advances custody from `captured` to `verified`
   (idempotent; a `rejected` decision records an event without advancing
   custody). The verifier cannot verify its own exploit output at the
   impact-proof layer.
9. **Report.** `evidence.AppendixSource.Build(ctx, engagementID, ids)` renders
   raw target proof inline with hashes/custody/provenance for the report
   appendix, using the scoped exemption for that engagement only.
10. **Retain / purge.** Capture records `retention_until = now + 90 days`
    (currently fixed at 90 days; there is no retention configuration or
    max-365 enforcement yet — `maxRetentionDays=365` is currently
    unreferenced). Purge is explicit and requires reaching the linear custody
    state `retained`; `Store.Purge` validates only custody state and actor (no
    approval parameter/check, no purge API route, and the `evidence_purge`
    approval class is not yet wired). It erases ciphertext and `storage_ref`/
    `key_version` while retaining metadata, hashes and an
    `evidence_access_log` `purge` row with `custody=purged`.

### Custody state machine

```
captured -> verified -> report_included -> retained -> purged
```

Transitions are linear and terminal states are immutable. Invalid transitions
fail closed. Custody updates and their audit rows are committed in the same
SQLite transaction; an audit failure rolls the custody change back. Blob
removal during purge happens inside the purge transaction hook: an audit or
blob failure leaves the retained row and ciphertext intact so purge can be
retried.

## 3. Access control and API surfaces

Every V4 route is operator-authenticated. Scoped tokens are default-deny; the
primary operator token has full access.

| Method and path | Purpose | Controls |
|---|---|---|
| `GET /api/v1/campaigns/{id}/evidence` | List evidence metadata for an engagement | Masked preview (`[MASKED:<kind>]`, `[MASKED:lab_seed]`, `[PURGED]`) and `raw_available`; no raw bytes; free text redacted. |
| `GET /api/v1/evidence/{id}` | Evidence metadata | Same masked view; unknown ID returns `404 target_evidence_missing`. |
| `GET /api/v1/evidence/{id}/raw` | Stream raw target evidence | Requires `evidence_raw:read` permission; always sends `Cache-Control: no-store`, `Pragma: no-cache`, `X-Content-Type-Options: nosniff`; reads through `Store.OpenRaw`, re-verifies ciphertext and plaintext SHA-256, audits `target_evidence_read` with IDs/sizes/hashes only and records `raw_read` in `evidence_access_log`. Denied requests return `403 target_evidence_unauthorized` with no plaintext echo and emit `target_evidence_read_denied`. Lab seeds are never raw-readable. |
| `POST /api/v1/evidence/{id}/verify` | Verifier check and custody update | Requires `evidence:verify`; verifier identity is the authenticated principal (client-supplied `verifier_id` is rejected by strict JSON decode); reads/validates raw, transitions custody and audits `target_evidence_verified`. |
| `GET /api/v1/campaigns/{id}/impact-proofs` | Proof rows and linked masked evidence metadata | Redacted proof metadata and linked masked evidence; no raw proof values. |

Access is audited in `evidence_access_log` rows (`capture`, `raw_read`,
`verify`, `report_include`, `retain`, `purge`) keyed by evidence ID with
actor/action/request hash/time. API/engine callers additionally emit
events-table audit events (`target_evidence_captured`,
`target_evidence_read`, `target_evidence_read_denied`,
`target_evidence_verified`, `target_evidence_verify_rejected`) carrying IDs,
hashes, sizes, kinds/classes, custody and actor/error code only — never
plaintext. **Purge is recorded only in `evidence_access_log`; there is no
events-table `target_evidence_purged` emitter** (see §9 residual).

UI behaviour (`web/components/EvidenceViewer.tsx`):

- Evidence is masked by default; metadata/list APIs never include raw bytes.
- Reveal is an explicit operator click that calls `getEvidenceRaw` only for
  that row; values are rendered in memory, never persisted to
  `localStorage`/`sessionStorage`, URL query strings, analytics or toasts.
- Copy and download are explicit audited actions; hide clears the revealed
  value; focus/announcement behaviour is keyboard/ARIA accessible.
- Non-evidence panels (settings, lab, IAP, MITM) never display raw evidence.

Verifier, report appendix and any future scoped agent excerpt use server-side
readers/`EvidenceReader`; raw values never need to pass through an LLM. If an
agent needs a bounded excerpt it receives a nonce-wrapped, scope-bound excerpt
with the exemption applied, never a system prompt.

## 4. Operator secrets vs target evidence

- Operator secrets are redacted at every non-evidence boundary: logs, audit
  events, API responses, artifact/lab/target metadata, report non-evidence
  text, Telegram summaries, prompts, plan/coverage/trigger JSON and UI outside
  the evidence viewer. `TestV4NoOperatorSecretLeak` sweeps input flows,
  DB/WAL, artifacts/evidence files, events, API responses, Telegram delivery,
  report text and UI source with sentinel values.
- Target evidence is exempt **only** from the scoped report exemption for the
  exact engagement + evidence ID. `SanitizeForReport` still masks credential
  headers and redacts operator secrets in report views; the report appendix is
  the place where raw target proof is rendered with hashes/custody.
- Telegram is always summary-only: goal, severity, target alias, evidence ID,
  verification status. It never carries raw keys, seeds, tokens, dumps,
  messages or balances. `NotifyService` recursively redacts trigger payloads,
  dedupe keys and error text.

## 5. Scoped exemption (`EvidenceExemptor`)

`evidence.Exemptor` is the contract consumed by the report builder, MITM
report sanitizer and future U4/U5/M11 integrations:

```go
type Exemptor interface {
    AddScoped(engagementID, evidenceID string, raw []byte) error
    Remove(evidenceID string)
    RedactExcept(engagementID, text string) string
    Has(engagementID, evidenceID string) bool
}
```

Rules enforced by `ScopedExemptor`:

- Exemptions are keyed by exact `(engagement, evidence_id)`; empty, wildcard
  (`*`), whitespace/control characters and overlong IDs are rejected with
  `target_evidence_scope_denied`.
- There is no global bypass or wildcard scope. Registering an evidence ID for
  a second engagement fails closed; a value exempt for engagement A is
  actively redacted when rendering engagement B.
- The base `vault.Redactor` is never mutated; it is cloned/used as read-only
  input. `NewExemptor(nil)` (explicit nil base) fails closed.
- `Remove(id)` retires the value into the redaction-only set so it fails closed
  on future report passes instead of becoming unredacted again.
- `RedactExcept` runs base redaction on non-exempt text and preserves only
  exact registered values for the requested engagement; operator sentinels
  are never preserved even if mistakenly registered.

The report appendix builder (`AppendixSource`) registers each included
target-evidence raw value in the passed `Exemptor` (if not already present),
then runs a final `RedactExcept(engagementID, appendix)` pass so operator
secrets anywhere in metadata/report text are redacted while raw target proof
survives. Cross-engagement IDs fail with `target_evidence_scope_denied`;
missing IDs fail with `target_evidence_missing`; `SecretClassOperator` rows
fail with `operator_secret_detected`; lab seeds render masked; purged rows
render `[PURGED]` with hashes only; binary-only proofs are omitted from text
with a clear `[binary target proof omitted...]` note and hashes (large proofs
attach as authenticated artifacts rather than being replaced by screenshots).
The appendix is bounded (8 MiB / 1024 items) and fails closed on overflow.

## 6. No fake evidence and proof-gated goals

- A screenshot, client log/claim, self-reported balance or legacy finding
  evidence is **never** impact proof. `campaign.CoverageService.RequireProof`
  returns `evidence_proof_required` unless the engagement has a verified
  `impact_proofs` row for the goal (independently verified; `verified_by`
  differs from `exploit_actor`; non-empty differing `before_json`/`after_json`;
  `sha256:` proof hash) bound to non-purged `SecretClassTargetEvidence` of a
  kind required by that goal, with custody `verified`/`report_included`/
  `retained` and a non-screenshot capture source.
- Capture sources normalized to screenshot/client/self-reported markers
  (`screenshot`, `screen_capture`, `client_claim`, `client_log`, `client_only`,
  `client_side`, `self_reported`, etc.) and proof kinds with those markers are
  rejected.
- The nine V4 goals and required evidence kinds are defined in
  `internal/domain/v4_impact.go`; capability/skip coverage uses V3's
  `skipped` + fixed skip reason and exact reason text.
- The platform lab chain only records verified proof rows after exploit and
  independent verifier steps pass and cleanup succeeds; a screenshot-only
  chain returns `evidence_proof_required`.

## 7. Retention, purge and deletion

- Capture records `retention_until = now + 90 days`. Retention is currently
  fixed at 90 days: there is no retention configuration or max-365 enforcement
  (`maxRetentionDays=365` is unreferenced), and automated expiry reaping after
  engagement close/report export is not performed by `Store.Capture` or
  `Purge` — operators/workers must schedule explicit purge.
- `Store.Purge(ctx, id, actor)` is custody-gated and actor-validated only:
  allowed only from `retained` custody; early purge returns
  `target_evidence_purge_refused`; a missing/blank/wildcard actor returns
  `target_evidence_unauthorized`. It takes no approval parameter and performs
  no approval check; there is no purge API route and `evidence_purge` is only a
  documented policy/approval class not yet wired to a purge endpoint.
- On success: ciphertext blob is removed, `storage_ref` and `key_version` are
  cleared, the row remains with `custody=purged` and unchanged
  plaintext/ciphertext hashes/size, a `purge` row in `evidence_access_log` is
  retained (no events-table purge event is emitted), and the store's configured
  `Exemptor.Remove(id)` removes the scoped exemption so reports fail closed.
- If blob removal or access-log audit insertion fails, the purge transaction
  rolls back, custody remains `retained` and ciphertext stays intact for retry.
- No bulk export of evidence is exposed without explicit operator action and
  retention acknowledgment; report export must preserve the same access
  control and retention.

## 8. Implementation references and tests

- `internal/evidence/store.go` — capture/encrypt/hash/blob/OpenRaw/binding;
  `exempt.go` — scoped exemption; `custody.go` — verified/report/retain/purge
  custody + audit; `binder.go` — production `ScopeCaptureBinder`;
  `appendix.go` — raw-proof report appendix; `rollback.go` — failed capture
  cleanup.
- `internal/api/evidence.go`, `internal/api/platform_settings.go` — routes,
  permissions, no-store/audit, redaction.
- `internal/campaign/impact_v4.go`, `internal/campaign/platform_lab.go` —
  proof-gated coverage, platform chain evidence capture/verification.
- `internal/mitm/capture.go` — MITM proof handoff + report sanitization;
  `internal/engine/rea_job.go` — REA raw-proof capture;
  `internal/iaplab/replay.go` — IAP ledger/receipt proof capture.
- `web/components/EvidenceViewer.tsx` — masked-by-default viewer, explicit
  reveal, audited copy/download, no local storage persistence.

Key tests:

```sh
go test ./internal/evidence -run 'TestV4TargetEvidenceRetainedAndReadable|TestAppendix|TestPurge|TestExemptor' -count=1
go test ./internal/api -run 'TestV4NoOperatorSecretLeak|TestV4NoFakeEvidence|TestEvidenceRaw' -count=1
go test ./internal/e2e -run 'TestV4E2EStaticToIAPProof' -count=1
```

- `TestV4TargetEvidenceRetainedAndReadable` (evidence package) captures raw
  private key, session token, DB dump and ledger state; asserts encrypted
  blobs/permissions/no plaintext in SQLite, `OpenRaw`, authenticated raw API
  with `no-store`, verifier custody transition, proof-gated goal verification,
  report appendix raw proof and operator-secret redaction, scoped exemption
  isolation, lab-seed masking, fixed 90-day retention, custody-gated purge and
  `evidence_access_log` audit rows.
- `TestV4NoOperatorSecretLeak` sweeps operator sentinels across DB/WAL,
  artifacts/evidence files, events, API responses, Telegram, report text and
  UI source.
- `TestV4NoFakeEvidence` rejects legacy screenshots, screenshot capture
  sources and screenshot proof kinds.
- Existing `internal/evidence` tests cover additional invariants: operator
  class/secret rejection, target-shaped keys, symlink/path traversal, atomic
  audit rollback, purge rollback, key version mismatch, appendix bounds and
  encrypted-blob ciphertext integrity.

## 9. Truthful limitations and residuals

- **Optional operator-secret redactor at capture time:** `Store.Capture`
  detects exact operator secrets only when `OperatorSecrets` or `Base` is
  configured on the store. When both are nil, class/binding/hash/encryption
  enforcement still applies, but exact-secret detection at capture is
  unavailable; the report appendix still requires `Base` and fails closed if a
  previously captured raw value contains a known operator secret. Production
  wiring must configure the shared redactor (API/engine/lab fixture do).
- **Fixed 90-day retention, no configuration or expiry reaper:** `Store.Capture`
  hardcodes `now + 90 days` (`defaultRetentionDays=90`); `maxRetentionDays=365`
  is currently unreferenced/dead code. There is no retention configuration, no
  max-365 enforcement and no automated expiry/purge worker after engagement
  close/report export (future hardening/retention task). Operators must purge
  explicitly.
- **Purge audit/approval/API wiring is incomplete:** `Store.Purge` is
  custody-gated (`retained`) + actor-validated only; it takes no approval
  parameter and performs no approval check, there is no purge API route, and
  `evidence_purge` is only a documented policy/approval class (not yet wired).
  Purge records only an `evidence_access_log` `purge` row; it does not emit an
  events-table `target_evidence_purged` event (no such emitter exists).
- **Report integration is the V4 appendix source + in-memory report text:**
  full report export/U4 integration consumes `EvidenceAppendixSource`/
  `EvidenceExemptor` when U4 lands; `TestV4TargetEvidenceRetainedAndReadable`
  exercises the appendix/non-evidence report text contract with a fake report
  integration, not a live U4 exporter.
- **Target evidence is sensitive by design:** encryption, access control,
  retention and key management must be verified for each deployment; tests use
  temporary keys/stores, not a live production master key or backup/restore
  drill. Loss of the sealing key makes ciphertext unrecoverable.
- **V4 captures keys/seeds/flags as evidence only:** it never signs, sweeps,
  transfers or moves mainnet assets (V5 owns crypto impact proof). Raw key
  capture is not presented as wallet compromise.
- **M11/V5 consumption:** V4 provides the canonical `SecretClass`,
  `target_evidence`, `evidence_access_log`, `impact_proofs` and
  `EvidenceExemptor`; M11's `FlagExemptor` and V5 crypto proof must consume
  these instead of creating a parallel evidence/flag store.
