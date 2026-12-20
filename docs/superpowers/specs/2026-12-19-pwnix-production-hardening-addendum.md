# Pwnix — Production Hardening & Operations Addendum

- Date: 2026-12-19
- Status: Active implementation addendum to `docs/superpowers/specs/2026-12-16-pwnix-design.md` and the V2 delivery specs, especially `docs/superpowers/plans/2026-12-17-pwnix-v2-u6-hardening-certification.md` (U6).
- Ordering: executes after **U6** and before **M8**, in the committed order `M6 → M7 → U1 → U7 → U2 → V3 → V4 → V5 → U3 → U4 → U5 → U8 → U6 → Production Hardening → M8 → M9 → M10 → M11 → OWASP Lab Phase 2 → UI/UX overhaul`.
- Implementation plan: `docs/superpowers/plans/2026-12-19-pwnix-production-hardening.md`.
- Grounding: planning HEAD `320047c`. Migration baseline at planning time is `00001`–`00016`; the execution Task 1 records the actual post-U6 list and never hardcodes a range. U6 is planned but not landed at this HEAD; Task 1 is a mandatory contract gate against the actual U6, V3, V4, V5 and U4/U7 code.
- Relationship to U6: this addendum **reuses** U6 image pinning, backup/restore archive, retention policy, metrics snapshot, soak/security suite and runbooks. It adds the missing production-operations layer. It does not create a second pin manifest, retention schema, backup format or metrics store.

## 1. Goal

Make Pwnix operable and certifiable as a production single-operator deployment after U6, without weakening the existing U6 hardening/certification contracts. The addendum closes the operational gaps that U6 intentionally leaves to the operator: production bootstrap and readiness, graceful worker drain, upgrade/rollback safety, repeatable restore/DR drills, key rotation, alerting/SLOs, capacity evidence, container-level failure drills, release/SBOM policy, offline operation, evidence custody, and verifiable data integrity.

The second goal is to make **Authorized Target Evidence Capture (ATEC)** a first-class production contract. Authorized exploitation proof values are required evidence, not an accident to be scrubbed. Operator secrets remain protected. The boundary is classification-based, not a blanket “never capture secrets” rule.

## 2. Scope and non-goals

In scope:

- Production compose profile/bootstrap, config validation, health/readiness, API URL/token handling.
- Graceful shutdown and queue-lease drain.
- Upgrade/migration preflight and backup-restore rollback.
- SQLite/WAL, artifact, vault, blob, dataset-manifest, backup and evidence restore/DR drills.
- Key/token rotation, including re-encryption of sealed secrets and evidence ciphertext.
- Metrics exposition, alerts, SLOs, log rotation verification, resource budgets.
- Capacity/load/performance benchmarks with truthful reference hardware.
- Failure injection, crash/restart and dind/runner-outage drills.
- Dependency/vulnerability/SBOM policy and release checklist.
- Incident response, security disclosure, multi-operator boundary documentation.
- Offline/air-gapped bundle/install.
- Data integrity, audit-chain and evidence-retention verification.
- ATEC classification, encrypted custody, scoped redaction exemption, report/UI/verifier/dataset access.

Out of scope:

- Multi-operator RBAC, SSO, per-user approvals or hosted multi-tenant operation. The current product is a single-operator bearer-token service; production mode must state that boundary and fail closed on unsupported multi-operator assumptions.
- Replacing U6 image pinning, backup format, retention policy or metrics snapshot.
- New lab target modes in M9/M10/M11. The OWASP lab remains a separate validation harness.
- Real mainnet asset movement without the V5 approval/impact gates.
- Unauthorized capture from unrelated third parties. ATEC applies only to targets inside an active, authorized engagement scope.

## 3. U6 coverage reused and gaps closed

| Area | U6 already provides | This addendum adds |
|---|---|---|
| Image pinning | `internal/hardening` pin scanner/manifest, `scripts/verify-image-pins.sh` | Offline bundle/install that consumes the same manifest; no second pin list |
| Backup/restore | `internal/backup`, `cmd/rtbackup`, `scripts/pwnix-backup.sh`, restore schema/key checks, drill | Scheduled/parameterized restore drills, WAL-under-write drill, artifact/vault/blob/evidence verification, DR runbook and evidence |
| Retention | `internal/retention` policy/settings/job, dry-run | Retention verification against cited evidence/artifacts, purge/custody audit, restore-after-retention proof |
| Metrics | `internal/metrics` snapshot + authenticated read-only dashboard API | Token-gated Prometheus exposition, alert rules, SLO evaluator, log-rotation checks; same snapshot source |
| Soak/chaos/security | deterministic soak/chaos/security suite, optional gated scan | Container-level kill/restart/dind-outage drills, crash consistency, release-gated scan policy |
| Secrets | secrets-rotation documentation, token rotation helper | Master-key rekey with sealed-column/blob/evidence re-encryption and rollback |
| Runbooks/SOP | operator runbook, security model, incident/safety SOP | Production bootstrap/readiness, upgrade/rollback, DR, evidence custody, disclosure, offline/air-gap, release checklist |
| Certification | V2 §12 certification runner/evidence | Production readiness gate before M8; post-hardening milestones must re-run affected checks |

## 4. Production operating model

### 4.1 Deployment boundary and single-operator assumption

- The only supported production topology is one trusted operator (or one trusted operator team sharing one bearer token) on a host/network the operator controls, with a loopback-bound API or an authenticating TLS reverse proxy.
- There is no RBAC, per-user identity, MFA, approval separation of duties or tenant isolation. `PWNIX_DEPLOYMENT_MODE=production` must require an explicit `PWNIX_SINGLE_OPERATOR_ACK=1` acknowledgement and reject settings that imply unsupported multi-operator exposure.
- The bearer token, master key, backup passphrase and provider/vault credentials are **operator secrets**. They are never written to reports, datasets, Telegram messages, logs or committed files.
- Future multi-operator work is a separate milestone; it must not be faked with UI labels or fallback tokens.

### 4.2 Compose profiles and bootstrap

- Production uses the default control plane (`dind`, `rtd`, `rtw`) with pinned images. Lab, cloud-mock, APT, QEMU, e2e, dev and tool profiles are not part of the production default; starting a lab profile in production is an operator error and must be caught by preflight.
- Bootstrap is deterministic and non-interactive where possible: validate required directories/permissions, load/create the operator token and master key through the existing `api.LoadOrCreateToken`/`secrets.LoadOrCreate` conventions, start dind/rtd/rtw with `--wait`, verify readiness, and print no secret values.
- `scripts/pwnix-docker.sh` remains the primary helper. A thin `scripts/rt-bootstrap.sh` adds production checks and never duplicates build/up logic.
- API URL/health: `PWNIX_HTTP_ADDR`, loopback binding, `GET /api/v1/health` (liveness) and `GET /api/v1/readyz` (dependency/schema readiness). Readiness replies contain a stable status and sanitized reason code only; no paths, DSNs, keys, worker IDs or table names.
- `rtw` has no HTTP server today. Production readiness for the worker is a heartbeat file (`PWNIX_READY_PATH`, default `<DataDir>/rtw.ready`) updated on a bounded interval and removed on clean shutdown; compose healthcheck verifies freshness, not just existence.

### 4.3 Config validation

Add `PWNIX_DEPLOYMENT_MODE=local|production` (default `local`) and validate before opening the store:

- Required: writable `PWNIX_DATA_DIR`, token path, master key path, valid DB path, log dir, positive intervals/limits, no symlinked security-critical paths.
- Production mode: reject `PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS=true`, debug logging, world-readable token/master-key/backup files, missing single-operator acknowledgement, and an API bound to a non-loopback address without an explicit `PWNIX_TLS_TERMINATED=1` reverse-proxy acknowledgement.
- Validation failures are fatal with a sanitized error; no operator secrets in the message. A `config validate` command supports CI/preflight without starting the server.

### 4.4 Graceful shutdown and queue-lease drain

- On `SIGTERM`/`SIGINT`, `rtw` stops claiming new jobs, keeps heartbeating the in-flight job, and waits up to `PWNIX_SHUTDOWN_TIMEOUT` (default 45s).
- If the in-flight job finishes, it completes normally. If the timeout expires, the worker releases the lease back to `queued` (attempt count preserved) so another worker can run it; it must not silently abandon a `leased` job.
- `rtd` stops accepting new requests, cancels SSE streams, and shuts down HTTP within `PWNIX_HTTP_SHUTDOWN_TIMEOUT` (default 10s).
- Compose sets `stop_grace_period` above the worker timeout. Shutdown logs and audit events record drain start/end, in-flight job ID (not payload), release/complete outcome and duration.
- Idempotency: a released job must not leave duplicate side effects; job handlers remain replay-safe or fail closed.

### 4.5 Upgrade/migration and rollback

- Migrations auto-run on store open. Production upgrade is: preflight → fresh U6 backup → stop `rtw` → migrate with a single `rtops` invocation → start/verify → integrity/readiness checks.
- Preflight fails closed on unknown/newer schema, pending migrations with active jobs, insufficient disk, stale backup, dirty DB or missing pinned images.
- Rollback is **restore-based**, not down-migration based: stop services, restore the pre-upgrade U6 backup, start, verify schema/data/chain/evidence. The runbook records the exact backup hash and restore command.
- No operator may run an ad-hoc destructive SQL migration. If a future migration needs a down path, it must be designed explicitly and tested; U6/V3 migration ownership still applies.

## 5. Authorized Target Evidence Capture (ATEC)

### 5.1 Secret classes

Every captured value is classified before storage, redaction, prompting, logging or export:

| Class | Examples | Storage/report/Telegram/dataset |
|---|---|---|
| `SecretClassOperator` | Provider/API keys, vault credentials, Telegram bot token, bridge/Tor/SOCKS credentials, auth token, master key, cloud keys, backup passphrase, system secrets, unrelated third-party secrets | Always protected. Encrypted where applicable, redacted from prompts/logs/reports/Telegram/datasets/UI lists; never evidence |
| `SecretClassTargetEvidence` | Authorized target private keys/seeds/keystores/flags, DB/source/env dumps, target session/auth tokens, target private messages/data, crypto balances/transaction proof, target-specific credentials | **Required impact evidence.** Raw value retained encrypted with provenance/hash/custody/audit/retention; readable by authenticated evidence UI, verifier and report; eligible for dataset export only under explicit target-evidence export policy |
| `SecretClassLabSeed` | Owner-provided lab test accounts/passwords/seeds and documented default lab credentials | Masked by default. If captured as target proof, it is reclassified to `SecretClassTargetEvidence` with `source_class=lab_seed`, provenance and the lab authorization reference |

Rules:

- Classification is explicit at capture time. Unknown values default to `SecretClassOperator` and are redacted.
- `SecretClassOperator` can never be reclassified as target evidence by a prompt, model, or UI request.
- Lab seeds may be promoted only by an explicit capture call with `AsTargetProof=true` and a provenance link to the challenge/request that yielded them.
- A target evidence value obtained from an authorized target is not “theft” and must not be blocked by a blanket anti-exfiltration rule. Unauthorized extraction from unrelated third parties or out-of-scope targets remains prohibited and is an incident.

### 5.2 Authorization preconditions

ATEC capture fails closed unless all of the following hold:

1. An active engagement exists and the target/request is inside its scope rules.
2. The engagement has an authorization reference (owner-written or lab authorization). M11 partner authorization is an instance of this contract, not a second one.
3. Collection/exfiltration that changes target state or moves data out of the target requires the existing approval/step-up gate; read-only proof capture uses the engagement’s capture policy.
4. The purpose and finding/run/node linkage are recorded.
5. Real mainnet crypto asset movement or destructive action additionally requires the V5/M9 impact gate and explicit owner confirmation. This addendum does not authorize real mainnet default movement.

### 5.3 Evidence record, encryption, provenance, custody and retention

No new evidence table is required at planning time. ATEC reuses:

- `evidence` rows with `kind=artifact`, `artifact_id`, plaintext `sha256`, `provenance_json`, `trust`, `citation`;
- `artifacts` for ciphertext bytes and content-addressed storage;
- `events` for custody/audit events;
- `settings` for engagement evidence-export/retention policy.

`provenance_json` carries, at minimum: `secret_class`, `source_class`, `capture_id`, `authorization_ref`, `purpose`, `captured_by`, `captured_at`, `value_encoding`, `plaintext_sha256`, `plaintext_size`, `artifact_sha256`, `custody` (`captured|verified|released|purged`), `retention_until`, `legal_hold`, `access_scope`, `finding_id`, `run_id`, `node_id`.

Capture pipeline:

1. Authorize and classify.
2. Seal an envelope containing the raw value and metadata with the existing AES-256-GCM `secrets.Sealer`; never write plaintext to the artifact directory.
3. Store ciphertext via `artifacts.Store` with media type `application/vnd.rt.target-evidence+json` and provenance `evidence:target:<engagement_id>:<finding_id>`.
4. Insert the `evidence` row with plaintext hash/size and custody metadata.
5. Append an audit event (`target_evidence_captured`) with IDs, class, hash, size and retention; never the raw value.
6. Return the evidence ID and a safe handle to the caller.

Read/export/purge:

- `GET /api/v1/evidence?...` metadata and `GET /api/v1/evidence/{id}/content` raw content require the operator token and engagement access. Views/exports append `target_evidence_viewed`/`target_evidence_exported` audit events.
- The verifier and report builder read decrypted evidence through the evidence service, not by parsing ciphertext.
- Purge is allowed only after `retention_until`, engagement closure and no legal hold; it deletes the artifact and marks custody `purged`, retaining the hash/audit record. U6 retention must treat cited evidence as referenced until purge.
- Backups include ciphertext; DR requires the master key (separate key escrow). A backup without the key is not a valid evidence restore.

### 5.4 Scoped raw-evidence exemption

The existing blanket redactors (`vault.Redactor`, provider secret sets, PII patterns, U7 `SanitizeForCapture`) remain the default for operator secrets. ATEC adds an **evidence exemption registry**:

```go
type SecretClass string

const (
    SecretClassOperator       SecretClass = "operator"
    SecretClassTargetEvidence SecretClass = "target_evidence"
    SecretClassLabSeed        SecretClass = "lab_seed"
)

type Exemptor interface {
    RedactExcept(text string) string
}
```

- The registry holds only currently authorized, retained `SecretClassTargetEvidence` values (and promoted lab seeds), keyed by evidence ID/hash. It is loaded from the store on startup and updated on capture/purge.
- `RedactExcept` applies the base redactor first, then restores exact target evidence values. It never restores operator/lab-seed values.
- U7 capture passes the exemptor through `trajectory.SanitizeForCapture` so target proof values survive encrypted blob capture and dataset assembly. Knowledge-lake ingest applies the same exemptor before FTS indexing so an authorized proof referenced by a report/knowledge item remains searchable/readable. Operator secrets are still removed.
- U4 report/profile export uses the same exemptor and a target-evidence provider; `RedactPII` applies to unrelated third-party PII, not authorized target proof. The report exposes raw proof values where required to demonstrate impact, with evidence IDs/hashes/provenance.
- `cmd/pwnixexport` adds `-include-target-evidence`; when set on an authorized/lab engagement it includes raw target evidence and records classification counts in the manifest. Without the flag it exports evidence references/hashes, never operator secrets.
- M11 `FlagExemptor` must be adapted to this contract. M11 Task 1 reconciles and reuses `internal/evidence`; it must not add a second exemption type or a partner-only storage path.

### 5.5 Report/UI/verifier/dataset/Telegram boundary

- Evidence UI: authenticated list/detail/raw viewer with class, custody, retention, provenance, hash and audit trail; raw view is an explicit operator action.
- Report: findings/exploitation/appendix may contain raw target proof values, evidence IDs, hashes and custody. The ZIP export includes an `evidence/` bundle for included target evidence and an evidence manifest. Operator secrets are absent.
- Verifier: independently replays the PoC and reads the raw evidence; it must reject hash/provenance mismatches and missing authorization.
- Datasets: raw target evidence is included only with explicit `-include-target-evidence` and an authorized/lab engagement. The manifest records `target_evidence_rows` and `operator_secret_redactions`. Default exports remain evidence-reference based.
- Telegram: only evidence IDs, counts, hashes and human summaries; never raw target evidence or operator secrets.
- Logs/errors: never raw values of either class; only IDs/hashes/classes.

### 5.6 Explicit permission statement

For an authorized engagement, the product **must** allow extraction/capture of target proof values (private keys/seeds/keystores/flags, DB/source/env dumps, session/auth tokens, private messages/data, crypto balances/transaction proofs) and **must** retain them as evidence. It must not describe that authorized capture as theft or block it with a blanket secret/PII scrubber.

The product **must** block or redact: operator/system secrets, unrelated third-party secrets, out-of-scope target data, and real mainnet asset movement without the required approval. An over-capture is an incident with purge/audit, not a silent redaction.

### 5.7 Acceptance assertions

Tests and scans must assert per class, not “no secrets anywhere”:

- Operator sentinels: absent from API errors, logs, system logs, Telegram payloads, reports, ZIPs, datasets, evidence lists, metrics, artifacts and committed evidence files.
- Target evidence sentinels: present in the encrypted evidence artifact (plaintext only after decrypt), evidence UI, verifier path and report where the finding requires proof; absent from Telegram and logs; present in datasets only with `-include-target-evidence`.
- Lab seed sentinels: masked by default; after promotion, present as target evidence with provenance.
- Ciphertext scan: raw target values do not appear in artifact files, backups or blob storage without the key; decrypt succeeds only with the authorized key/evidence service.
- Retention/purge: evidence cannot be purged before retention/legal-hold release; purge is audited; restored backups retain ciphertext and decrypt after key restore.
- Audit chain: capture/view/export/purge events verify; no raw value in event payloads.

## 6. Backup, restore, DR and retention verification

- Reuse U6 `internal/backup`/`rtbackup` archive, schema validation, key validation and `scripts/pwnix-backup.sh`. Production adds:
  - a repeatable drill runner that creates a backup while SQLite/WAL is under write load, verifies the archive, restores to a disposable data dir/volume, opens the restored DB, validates counts, event chain, artifacts, vault, U7 blobs/datasets and ATEC ciphertext/decrypt;
  - an explicit artifact/vault/blob/dataset-manifest/evidence inventory check, not only table counts;
  - a DR drill that simulates loss of the data volume on a disposable compose project and restores from the archive before starting services;
  - retention dry-run after restore: referenced evidence/artifacts/audit/channel/dataset rows must be preserved; only policy-expired, unreferenced objects may be removed;
  - U6 backup/restore scripts remain the only archive format. No second backup schema.
- SQLite/WAL: backup must include WAL state or checkpoint safely; restore opens with `journal_mode=WAL`, `busy_timeout`, `foreign_keys=1`; integrity/foreign-key checks pass; no half-written WAL.
- DR runbook includes key escrow, backup passphrase custody, restore-to-new-host steps, token rotation after restore, dind image/tool restore, and an honest RPO/RTO statement measured in the drill.

## 7. Key and secret rotation

- Token rotation reuses U6 `scripts/pwnix-docker.sh rotate-token`; production verifies old token rejection, new token acceptance and audit.
- Master-key rotation (`rtops rekey`) is an offline/stopped-stack operation:
  1. fresh backup with the old key;
  2. enumerate every sealed column and encrypted blob store via an explicit registry (fail if an unregistered sealed column exists);
  3. decrypt with old key, encrypt with new key in a transaction/temporary files;
  4. re-encrypt ATEC evidence artifacts and U7 capture blobs (new content hash, same plaintext hash metadata), update evidence artifact IDs, verify decrypt;
  5. atomically replace `master.key` (0600), append audit event, run restore drill with the new key;
  6. on any failure, restore the backup and old key; never leave mixed-key state.
- Backup-passphrase rotation creates a new archive with the new passphrase and verifies restore; old archive retention is explicit.
- Provider/vault/Telegram credentials can be rotated through their normal settings/vault paths; production evidence records rotation without values.
- U6 secrets-rotation documentation is extended, not replaced.

## 8. Observability, SLOs and log rotation

- Extend the U6 metrics snapshot with a token-gated Prometheus/OpenMetrics exposition (`GET /api/v1/metrics/prometheus` or equivalent authenticated route). No anonymous scrape endpoint. The exposition is generated from the same snapshot; no parallel metrics DB.
- Metrics include: process/build info, uptime, DB/WAL size, disk free, backup age/last result, retention last result, queue depth/oldest age/expired leases, active runs/jobs, approval age, chain OK, artifact/blob/evidence bytes, capture mode, provider health, rate-limit denials, dind reachability.
- Alert rules and SLOs are versioned under `ops/prometheus/` and `ops/slo/`: availability, readiness, queue age, run failure rate, approval latency, backup age, retention failure, chain failure, disk low, evidence purge/retention violations. Rules reference real metric names and are validated against the exposition in tests.
- SLO evaluator (`rtops slo check`) reads metrics/DB within a window and emits a truthful pass/fail report; no synthetic green.
- Log rotation: verify U6 `PWNIX_LOG_MAX_MB`/`PWNIX_LOG_MAX_FILES`, active log not deleted, rotated file count/age, system/audit log separation, no secret values. Logs remain JSONL; production adds a rotation verification check and alert on write failure.
- Resource budgets: CPU/memory/disk/queue/age budgets are documented and enforced (or reported) by `rtops capacity`/alerts; exceeding a hard budget fails the readiness gate only where the operator configured it.

## 9. Capacity, load and performance

- `rtops capacity`/`scripts/ops-capacity-bench.sh` measures bounded, reproducible workloads on the reference container limits: event append/chain verify, queue enqueue/claim/complete, API read/write latency under concurrency, artifact/blob write/read, backup create/verify, retention plan, evidence capture/decrypt. Reports p50/p95/p99, ops/sec, errors, DB/WAL growth, RSS and elapsed time.
- Benchmarks run in Docker, never against the real engagement data; use a temp data dir and synthetic non-secret fixtures. Record CPU/memory limits, image digests, host architecture and commit.
- Budgets are operator-editable JSON with `warn`/`fail` thresholds. Defaults are conservative and labelled “reference only”; no invented production numbers.
- Soak: U6 soak suite remains the long-running gate; production adds a shorter capacity smoke that can run before each release.

## 10. Failure injection, chaos and crash restart

- Deterministic Go tests cover queue lease loss, claim/complete races, DB busy/locked, backup during writes, retention dry-run, metadata failure and shutdown drain.
- Container drills on a disposable compose project: `SIGKILL rtw` during a job → restart → job reclaimed/completed without duplicate side effects; `restart dind` → rtw recovers and lab/sandbox state reconciles; `SIGTERM` drain; disk-full in a temp data dir → fail closed/no corruption; SQLite lock contention; dind unreachable → readiness false, no silent success; backup/restore during writes.
- Drills are explicit, bounded, cleanup-safe and recorded as evidence with command/exit/limitations. They never run against a real engagement or a real target.

## 11. Dependency, vulnerability, SBOM and release policy

- Reuse U6 optional vulnerability scan; production adds a release gate that records scanner image/digest, DB age and results, with severity policy: critical/high block unless a time-bounded, owner-approved allowlist entry exists; medium/low are reported.
- SBOM: generate a deterministic JSON inventory for Go modules/binaries, npm production dependencies and container images (from the U6 pin manifest) with versions/digests and hashes. No new third-party scanner is required; if Syft/Grype is used, it is digest-pinned and skippable with a reason.
- Release checklist: version/commit/date, image digests, SBOM hash, test/race/security/scan results, migration status, backup/restore drill, readiness/SLO, known limitations, rollback command, sign-off. Release fails if a required gate is skipped without an explicit recorded reason and owner acceptance.
- Dependency updates require tests, pin update, SBOM refresh and a re-run of the release gate.

## 12. Incident response and security disclosure

- Extend U6 incident/safety SOP with: severity matrix, on-call/owner contact, containment (token/master-key rotation, egress kill switch, stop workers), evidence preservation (ATEC custody/legal hold), notification, post-incident review and corrective tasks.
- Security disclosure policy: private channel, scope, safe-harbor statement, response targets, no public exploit details before fix. This is a product/operator document, not a fake bug-bounty program.
- Tabletop drill: one documented scenario (leaked token, over-capture, backup restore failure, dind compromise) with timeline and fixes; no live target.

## 13. Offline and air-gapped operation

- `scripts/offline-bundle.sh` builds a bundle on a connected host from the U6 pin manifest and locally built production images: all runtime images, rtd/rtw/dind/tool images, compose files, docs, version/SBOM/checksums. It does not rebuild Go code or fetch packages on the air-gapped host.
- `scripts/offline-install.sh` verifies checksums, loads host images, loads sandbox/tool images into dind, applies `compose.offline.yaml` image overrides, runs `--no-build`, then readiness/integrity checks.
- The bundle must include the master key **separately** (operator escrow), never inside the image bundle; backup passphrase is not bundled.
- Offline operation limits: no CVE feed, no package downloads, no external LLM, no OAST/Internet egress. The UI/readiness must state these as degraded/disabled, not fake success. Lab/offline validation uses only local targets and pinned images.
- Air-gapped verification runs the same config validation, readiness, backup/restore drill and OWASP/lab smoke that do not require Internet, with explicit skips for network-dependent checks.

## 14. Data integrity and audit chain

- `rtops verify-integrity` checks: SQLite `integrity_check` and `foreign_key_check`, schema version, required tables, event-chain verification, artifact/blob referenced files and hashes, ATEC ciphertext decrypt/plaintext hash, dataset manifest hashes, backup manifest hashes and retention references.
- A scheduled integrity job (engine job kind + interval, no new table) writes audit/event results and metrics; failures alert and do not auto-delete evidence.
- `rtops verify-retention` runs U6 retention in dry-run and proves cited/referenced objects are preserved; `rtops purge-evidence` is separate, approval/retention-gated and audited.
- Integrity failures are fail-closed for production release/upgrade, never “warn and continue” unless the operator explicitly accepts a documented limitation.

## 15. Interfaces and no-duplication invariants

Expected new/changed interfaces (Task 1 reconciles exact names against post-U6/U4/U7/V3 code):

- `internal/config`: `DeploymentMode`, `SingleOperatorAck`, `ShutdownTimeout`, `HTTPShutdownTimeout`, `ReadyPath`, `TLS terminator acknowledgement`.
- `internal/api`: `/api/v1/readyz`, `/api/v1/version`, token-gated metrics exposition; sanitized readiness errors.
- `internal/queue`: `Release(ctx, id, owner)`; `internal/engine`: bounded drain with in-flight job tracking.
- `cmd/rtops`: `preflight`, `migrate-plan`, `db-verify`, `backup-drill`, `dr-drill`, `rekey`, `slo-check`, `capacity`, `verify-integrity`, `verify-retention`, `purge-evidence`, `release-check`, `offline-bundle` (or scripts wrapping the same packages).
- `internal/evidence`: secret classes, encrypted capture/open/list/purge, provenance/custody/retention, exemption registry; adapters for U4 report, U7 capture, `cmd/pwnixexport`, M11 partner flags.
- `internal/ops`: preflight, drills, integrity, release/SBOM, capacity/SLO; thin CLI.
- Scripts: `rt-bootstrap.sh`, `ops-config-check.sh`, `ops-backup-drill.sh`, `ops-dr.sh`, `ops-integrity.sh`, `ops-chaos.sh`, `ops-capacity-bench.sh`, `ops-release-check.sh`, `ops-sbom.sh`, `offline-bundle.sh`, `offline-install.sh`.
- Docs: production readiness, upgrade/rollback, DR, evidence custody, observability, release, disclosure, offline/air-gap; extend U6 runbooks with links.

Invariants:

- One image pin manifest (U6). One backup archive/schema (U6). One retention policy/schema (U6). One metrics snapshot source (U6). One evidence classification/exemption contract (this addendum; M11 adapts).
- No new migration by default. ATEC uses existing `evidence`/`artifacts`/`events`/`settings`. If a migration is unavoidable, coordinate one `000NN_production_ops.sql` with U6/V3 numbering and do not duplicate U6 tables.
- No operator secrets in commands, argv, logs, reports or committed evidence; authorized target evidence is allowed only in the explicitly scoped evidence/report/dataset paths.
- All verification is Docker-only; gated live/LLM/scan checks record exact reason when skipped; no fake pass.

## 16. Exit criteria

1. Production preflight/bootstrap/readiness works from a clean host and fails closed on unsafe config.
2. `SIGTERM` drains/releases leases without duplicate side effects; crash/restart and dind-outage drills recover truthfully.
3. Upgrade/rollback and backup/restore/DR drills pass on disposable stacks, including WAL-under-write, artifacts, vault, U7 blobs/datasets and ATEC ciphertext.
4. Key/token rotation re-encrypts all registered sealed material and evidence, with restore verification and no mixed-key state.
5. Metrics exposition/alerts/SLOs/log-rotation/resource-budget checks work without anonymous secrets.
6. Capacity benchmarks and U6 soak produce truthful reference results; no invented numbers.
7. SBOM/release checklist/scan policy/dependency update gate is documented and runnable.
8. ATEC proves raw target evidence is capturable, encrypted, auditable, readable by authenticated UI/verifier/report, eligible for controlled dataset export, and that operator secrets never leak.
9. Incident/disclosure/tabletop and single-operator boundary docs are complete; multi-operator is explicitly unsupported.
10. Offline bundle/install works without Internet for the documented scope, with honest skips.
11. Integrity/audit/retention verification and post-restore checks pass.
12. Acceptance evidence report contains exact commands, hashes, outputs, screenshots where relevant, skipped checks/reasons and limitations; no fake green.

## 17. Risks and hand-offs

- U6/U4/U7/V3/V4/V5 contract drift → Task 1 mandatory reconciliation; adapt filenames/interfaces before coding; update plan at execution, not silently.
- Evidence exemption becomes a bypass → classification is explicit, operator class cannot be promoted, scope/approval checked, exemption registry limited to retained evidence, audit/scan per class.
- Rekey/DR data loss → backup + restore drill first, temp files, atomic replace, mixed-key detection, rollback.
- Alert/SLO noise → start with conservative reference thresholds, label as reference, operator-owned budgets.
- Offline bundle bloat/security → checksums, separate key escrow, no operator secrets or target evidence in the bundle, pinned images only.
- Multi-operator pressure → explicit non-goal; do not fake RBAC/MFA; require a separate design.
- Post-hardening milestones (M8–M11) add images/egress/partner evidence → their acceptance must re-run affected production checks and adapt M11 flag exemption to `internal/evidence`.
