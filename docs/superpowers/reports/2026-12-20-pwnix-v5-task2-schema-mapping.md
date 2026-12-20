# Pwnix V5 Task 2 — Physical Schema, Evidence Mapping and Reconciliation

- Date (UTC): 2026-12-20
- Worktree/branch: `/Volumes/Code/Opensource/rt-research-wt-v5-t2` on `task/v5-t2`
- Base: V5 Task 1 accepted docs at `d1fb57a`; Task 2 implementation commit `6e7584e` (`feat(v5): add crypto impact domain, store and migration`) plus review-fix follow-up on the same branch.
- Migration: `internal/store/migrations/00026_v5_crypto_impact.sql` (latest applied migration before it: `00025_v4_mobile_desktop.sql`; next free computed from `ls internal/store/migrations` was `00026`).
- Scope: V5 Task 2 only — migration, domain model/validators and store persistence. No V5 Task 3 evidence service, chain adapters, API, UI or `internal/evidence` changes.

## 1. Migration and physical table mapping

`00026_v5_crypto_impact.sql` is additive and never edits `00001`–`00025`. It uses explicit `-- +goose Up` and `-- +goose Down`.

### 1.1 Canonical V4 tables reused (no duplicate evidence tables)

The V5 logical `evidence_captures` entity maps onto the canonical V4 `target_evidence` table. The V5 logical `evidence_access_log` maps onto the canonical V4 `evidence_access_log` table. No `evidence_captures`, second `evidence_access_log`, second `target_evidence` or second `impact_proofs` table exists. This keeps V4 `TestV4M10M11Reconciliation` table-family uniqueness intact:

- `target_evidence` is the only table containing `target_evidence`.
- `evidence_access_log` is the only table containing `evidence_access`.
- `impact_proofs` is the only table containing `impact_proof` (untouched; V4-owned).

### 1.2 `target_evidence` additive columns

Existing V4 columns (`id, engagement_id, run_id, node_id, finding_id, artifact_id, secret_class, kind, encoding, plaintext_sha256, ciphertext_sha256, size_bytes, storage_ref, key_version, capture_source, custody_status, access_policy, exempt, retention_until, created_at, updated_at`) are retained unchanged. Additive columns:

| Column | Definition / CHECK | Notes |
|---|---|---|
| `lab_id` | `TEXT NOT NULL DEFAULT ''` | V5 provenance |
| `operation_id` | `TEXT NOT NULL DEFAULT ''` | V5 provenance |
| `origin_class` | `TEXT NOT NULL DEFAULT '' CHECK(origin_class IN ('','target_evidence','lab_seed'))` | legacy default `''`; reads fall back to `secret_class`; backfill sets `origin_class = secret_class` |
| `v5_kind` | `TEXT NOT NULL DEFAULT '' CHECK(v5_kind IN ('','private_key','mnemonic','keystore','wif','solana_keypair','flag','credential','session_token','db_dump','source_dump','env_dump','message','wallet_balance','tx_proof','other'))` | canonical V5 kind; legacy default `''`; reads fall back to mapped V4 `kind`; backfill maps existing rows |
| `format` | `TEXT NOT NULL DEFAULT ''` | V5 format vocabulary (see §4) |
| `chain` | `TEXT NOT NULL DEFAULT '' CHECK(chain IN ('','evm','solana','bitcoin'))` | optional chain metadata |
| `address` | `TEXT NOT NULL DEFAULT ''` | public address only; never key material |
| `source` | `TEXT NOT NULL DEFAULT ''` | V5 source; backfill copies `capture_source` |
| `source_ref` | `TEXT NOT NULL DEFAULT ''` | source reference/path |
| `media_type` | `TEXT NOT NULL DEFAULT ''` | sealed artifact media type |
| `masked_preview` | `TEXT NOT NULL DEFAULT ''` | masked list/UI preview |
| `key_fingerprint` | `TEXT NOT NULL DEFAULT ''` | keyed dedupe fingerprint |
| `vault_ref` | `TEXT NOT NULL DEFAULT ''` | cleared on purge |
| `raw_readable` | `INTEGER NOT NULL DEFAULT 0 CHECK(raw_readable IN (0,1))` | cleared on purge; lab_seed must be false |
| `provenance_json` | `TEXT NOT NULL DEFAULT '{}'` | promotion marker lives here |
| `captured_by` | `TEXT NOT NULL DEFAULT ''` | actor metadata |
| `captured_at` | `TEXT NOT NULL DEFAULT ''` | UTC text; backfill copies `created_at` |
| `purged_at` | `TEXT NOT NULL DEFAULT ''` | UTC text; set on purge |

Added indexes (non-colliding):

- `idx_target_evidence_engagement_v5_kind` on `(engagement_id, v5_kind)`
- `idx_target_evidence_v5_artifact` on `(artifact_id)`
- `idx_target_evidence_v5_fingerprint` on `(key_fingerprint)`
- `idx_target_evidence_v5_captured_at` on `(captured_at)`

No raw bytes/plaintext/ciphertext/key columns were added. Existing V4 `target_evidence` CHECKs remain in force (operator class excluded; lab_seed requires `exempt=0 AND access_policy='masked'`).

### 1.3 `evidence_access_log` additive columns

Existing V4 columns (`id, evidence_id, actor, action, request_hash, created_at`) and closed V4 `action` CHECK are retained unchanged. Additive columns:

| Column | Definition / CHECK | Notes |
|---|---|---|
| `capture_id` | `TEXT NOT NULL DEFAULT ''` | backfilled `capture_id = evidence_id` |
| `purpose` | `TEXT NOT NULL DEFAULT '' CHECK(purpose IN ('','ui_reveal','verifier','report','export','prompt'))` | V5 purpose |
| `allowed` | `INTEGER NOT NULL DEFAULT 1 CHECK(allowed IN (0,1))` | legacy/V4 rows default true |
| `reason` | `TEXT NOT NULL DEFAULT ''` | deny/allow reason metadata |
| `v5_action` | `TEXT NOT NULL DEFAULT ''` | original V5 logical action preserved |
| `detail_json` | `TEXT NOT NULL DEFAULT '{}'` | reserved detail metadata |

Added index `idx_evidence_access_log_capture` on `(capture_id, created_at)`.

V4/V5 compatibility behavior:

- V4 `RecordEvidenceAccess`/`CreateTargetEvidenceWithAccess`/custody+purge audit inserts still write the original six columns; SQLite defaults set `capture_id=''`, `allowed=1`.
- V4 `prepareEvidenceAccess` now synchronizes `EvidenceID`/`CaptureID`: a `CaptureID`-only caller gets `evidence_id` populated before validation/insert (no FK failure); mismatched non-empty IDs fail cleanly.
- V4 `ListEvidenceAccessLog` selects the additive columns with `COALESCE(allowed,1)` and `COALESCE(NULLIF(capture_id,''), evidence_id)` so legacy rows deserialize `Allowed=true` and a useful `CaptureID`.
- V5 `AppendEvidenceAccessLog` writes all columns, maps V5 logical actions onto the closed V4 action CHECK vocabulary, preserves the original in `v5_action`, and rejects mismatched `evidence_id`/`capture_id`. V5 `ListEvidenceAccessLogs` applies the same COALESCE fallbacks.
- `domain.EvidenceAccessLog` was extended in place (not redeclared) with optional `CaptureID`, `Purpose`, `Allowed`, `Reason`, `V5Action`. `EvidenceID` or `CaptureID` is required; mismatched IDs are rejected.

### 1.4 New additive tables (12)

All timestamps are UTC RFC3339Nano-compatible text in the shared store layout; FKs use CASCADE/SET NULL as appropriate.

- `evidence_exemptions`: capture-bound exemptions with `scope CHECK('evidence_ui','verifier','report','export','prompt')`, partial unique active index `idx_evidence_exemptions_active(capture_id, scope, content_sha256) WHERE revoked_at=''`, plus `idx_evidence_exemptions_capture`.
- `evidence_custody_entries`: per-capture hash chain with action CHECK (`captured,sealed,accessed,exported,signed,broadcast,transferred,returned,retained,destroyed,purged`), `engagement_id`/`capture_id` FKs CASCADE, `artifact_sha256`, `hash_prev`, `hash`, `metadata_json`, index `idx_evidence_custody_capture_created`.
- `crypto_proof_configs`: `engagement_id PK`, `fingerprint_salt BLOB NOT NULL CHECK(length(fingerprint_salt)=32)`, `default_network` default `lab_local`, `mainnet_enabled` default 0 CHECK(0,1), allowlist/caps JSON defaults.
- `crypto_rpc_endpoints`: chain/network/kind CHECKs, `UNIQUE(engagement_id, chain, network, kind)`.
- `crypto_destinations`: chain CHECK, partial unique active index `idx_crypto_destinations_active(engagement_id, chain, address) WHERE revoked_at=''`, plus engagement/chain index.
- `crypto_proof_runs`: kind/status/chain/network/source_kind CHECKs, indexes `(engagement_id,status)`, `(engagement_id,chain,network)`, `(key_finding_id)`.
- `crypto_wallet_findings`: format/chain/source_kind CHECKs, `line >= 0`, `confidence` 0..1, `UNIQUE(engagement_id, key_fingerprint, source_ref)`, nullable `evidence_id` FK to `target_evidence` SET NULL, no raw key column.
- `crypto_sweep_plans`: `proof_run_id` FK CASCADE, status CHECK (`draft,previewed,approved,signed,broadcast,confirmed,partial,failed,skipped`), indexes on proof run and `(engagement_id,status)`.
- `crypto_sweep_plan_items`: `plan_id` FK CASCADE, asset_kind CHECK (`native,erc20,spl,btc_utxo`), `UNIQUE(plan_id, asset_kind, asset_id)`.
- `crypto_asset_transfers`: `plan_id` FK CASCADE, chain/network/asset_kind/status CHECKs, `UNIQUE(idempotency_key)`, partial unique `idx_crypto_asset_transfers_tx(chain, network, tx_hash) WHERE tx_hash <> ''`, partial unique `idx_crypto_asset_transfers_nonce(chain, network, from_address, nonce_or_blockhash) WHERE nonce_or_blockhash <> '' AND status IN ('signed','broadcast','confirmed')`, index on plan.
- `crypto_tx_evidence`: `transfer_id` FK CASCADE, verification_mode CHECK (`independent_rpc,shared_node,decode_only`), `UNIQUE(chain, network, tx_hash)`, index on transfer.
- `crypto_capabilities`: chain/network/status CHECK (`available,unavailable,skipped`), `UNIQUE(engagement_id, chain, network, capability)`, index `(engagement_id, chain)`.

### 1.5 Down behavior

`-- +goose Down` drops V5-created tables and indexes, then removes the ALTER-added columns from `evidence_access_log` and `target_evidence` using SQLite `ALTER TABLE ... DROP COLUMN` (supported by the pinned `modernc.org/sqlite` build; verified by `TestCryptoMigrationUpDown`). It does **not** drop the canonical V4 tables `target_evidence`, `evidence_access_log` or `impact_proofs`, and never removes migration `00025`. The migration test runs goose Up (26), `DownTo` 25, asserts V5 tables/indexes/columns are absent while V4 tables remain, then goose Up again and re-asserts schema/CHECKs.

## 2. Domain type reconciliation

- `SecretClass`, `EvidenceKind`, `EvidenceAccessAction`, `EvidenceAccessLog`, `TargetEvidence` and their V4 constants were not redeclared. `EvidenceAccessLog` was extended additively in `internal/domain/v4_platform.go`.
- V5 adds `EvidenceKind` values: `EvidenceKindMnemonic`, `EvidenceKindWIF`, `EvidenceKindSolanaKeypair`, `EvidenceKindCredential`, `EvidenceKindMessage`, `EvidenceKindWalletBalance`, plus `ValidCryptoEvidenceKind()` (method and package helper). V4 `ValidTargetEvidenceKind()` and its closed 16-kind vocabulary are unchanged.
- **Collision reconciliation — `domain.CryptoAssetKind`:** `domain.AssetKind` already exists in `internal/domain/topology.go` for topology assets (`host|domain|url|ip|cidr|cloud_resource|repo`). The V5 crypto asset vocabulary therefore uses `domain.CryptoAssetKind` with constants `AssetNative`, `AssetERC20`, `AssetSPL`, `AssetBTCUTXO`. Struct fields `CryptoSweepPlanItem.AssetKind` and `CryptoAssetTransfer.AssetKind` use `CryptoAssetKind`.
- **Collision reconciliation — `CapabilityStatus`:** `domain.CapabilityStatus` already exists in `internal/domain/v4_platform.go` with a superset (`available|unavailable|license_gated|unverified|skipped`). It is reused; `CryptoCapability.Validate` restricts stored crypto capability status to `available|unavailable|skipped`.
- Added `RPCEndpointKind` (`execution|verifier`) for RPC endpoint rows.
- Added enums/constants: `Chain` (`evm|solana|bitcoin`), `Network` (`lab_local|testnet|mainnet`), `CryptoProofStatus` (all 13 spec statuses), `ProofKind`, `KeyFormat` (all 10 spec §7.1 formats), `KeySourceKind`, `SweepPlanStatus`, `AssetTransferStatus`, `TxVerificationMode`.
- Structs added: `EvidenceCapture`, `EvidenceExemption`, `EvidenceCustodyEntry`, `CryptoProofConfig`, `CryptoRPCEndpoint`, `CryptoDestination`, `CryptoProofRun`, `CryptoWalletFinding`, `CryptoSweepPlan`, `CryptoSweepPlanItem`, `CryptoAssetTransfer`, `CryptoTxEvidence`, `CryptoCapability`, all with fail-closed `Validate()`.

## 3. Kind mapping

V4 `target_evidence.kind` receives the mapped V4-compatible kind; `target_evidence.v5_kind` preserves the canonical V5 kind.

| V5 canonical kind | V4 `kind` stored |
|---|---|
| `private_key` | `private_key` |
| `mnemonic` | `seed_phrase` |
| `keystore` | `keystore` |
| `wif` | `private_key` |
| `solana_keypair` | `private_key` |
| `flag` | `flag` |
| `credential` | `auth_token` |
| `session_token` | `session_token` |
| `db_dump` | `db_dump` |
| `source_dump` | `source_dump` |
| `env_dump` | `env_dump` |
| `message` | `private_message` |
| `wallet_balance` | `crypto_balance` |
| `tx_proof` | `tx_proof` |
| `other` | `other` |

Read fallback for legacy V4 rows (`v5_kind=''`): `seed_phrase→mnemonic`, `auth_token→credential`, `private_message→message`, `crypto_balance→wallet_balance`, `user_data/receipt/ledger_state→other`, others identity.

## 4. Evidence class/format and validation rules

- `Validation` rejects operator class values with `operator-class values are never captured as evidence`; rejects unknown secret classes/kinds/chains/statuses; requires IDs, `sha256:<64 lowercase hex>` plaintext/ciphertext hashes, non-negative size, UTC timestamps, valid JSON provenance, and promotion marker (`promoted_from_lab_seed` or `promoted_from:"lab_seed"`) when `origin_class=lab_seed` is promoted to class `target_evidence`.
- Lab seed captures require `class=lab_seed`, `origin_class=lab_seed`, `RawReadable=false`, `Exempt=false`, `AccessPolicy` empty/`masked`; operator/lab_seed are never raw readable.
- **Closed kind→format vocabulary:** key-material kinds require their concrete spec §7.1 format and never accept `generic_secret`:
  - `private_key`: `evm_private_key`, `bip32_xprv`
  - `mnemonic`: `bip39_mnemonic`
  - `keystore`: `evm_keystore`, `bitcoin_wallet_dat`
  - `wif`: `bitcoin_wif`
  - `solana_keypair`: `solana_keypair`
  - `flag`: `ctf_flag`, `product_flag`
  - Non-key kinds use closed format lists; e.g. `credential`: `generic_secret`/`credential`, `session_token`: `generic_secret`/`session_token`, `message`: `message`/`text`/`json`, `env_dump`: `env_dump`/`dotenv`/`generic_secret`, dumps/balance/tx_proof/other similar. Arbitrary pattern-valid strings (e.g. kind `flag` with `text`) are rejected.
- Store `CreateEvidenceCapture` does **not** default an omitted format (so key captures with omitted format fail closed). It still normalizes ID, origin_class default, custody captured, encoding raw, JSON/provenance defaults, timestamps, target/lab access policy/exempt defaults and canonical kind.

## 5. Purge, custody and access semantics

- Purge (`UpdateEvidenceCapturePurge`) runs in a `BEGIN IMMEDIATE` transaction: sets `raw_readable=0`, `purged_at`, `custody_status='purged'`, clears `storage_ref`, `key_version`, `vault_ref`, `exempt=0`, and revokes all non-revoked `evidence_exemptions` for the capture (`revoked_at=purge time`). Metadata, hashes, custody chain and access audit remain.
- `GetActiveEvidenceExemption` requires the exemption to be unrevoked/unexpired **and** the capture row to have `purged_at=''` and `custody_status<>'purged'` (fail closed even if a capture was purged outside the store helper).
- Custody hash chain formula is spec §7.2: `sha256(prev_hash + "\n" + action + "\n" + capture_id + "\n" + artifact_sha256 + "\n" + created_at_rfc3339nano)`, genesis 64 zeros. Append reads the previous entry by append order (`rowid DESC`) and rejects `CreatedAt` earlier than the previous entry (`ErrConflict`), keeping list/verify order aligned with append order. `VerifyEvidenceCustodyChain` fails closed on missing capture, empty chain, non-monotonic timestamps, `hash_prev` mismatch or hash mismatch.

## 6. Mainnet gates

- `CryptoProofRun`: `network=mainnet` at status `approved|executing|broadcast|verified` requires destination address, lab proof run ID, approver, intent hash and plan hash; `verified` additionally requires verifier status `independent_rpc`. Non-mainnet approved/executing/broadcast/verified requires intent/plan hashes; verified requires verifier status.
- `CryptoTxEvidence`: `shared_node` is accepted only for `lab_local`; `decode_only` is rejected for `mainnet`; mainnet requires `independent_rpc`.
- Config default network is `lab_local` and `mainnet_enabled=0`.

## 7. Store behavior and signatures

- Create/append/upsert/reserve/update methods return `error`; get/list return entities/slices. Missing rows -> `store.ErrNotFound`; primary/unique/partial-unique conflicts (duplicate capture, exemption active duplicate, RPC endpoint unique, active destination unique, finding fingerprint+source, plan/item unique, transfer idempotency/nonce/tx-hash, tx evidence unique) map to `store.ErrConflict`.
- `ReserveCryptoTransfer` uses `BEGIN IMMEDIATE`, derives/normalizes engagement/proof_run from the parent plan, rejects plan intent mismatch, and reserves idempotency/nonce/tx-hash atomically.
- `CreateEvidenceExemption` generates an ID when empty and returns only `error`; callers read via `ListEvidenceExemptions`/`GetActiveEvidenceExemption`. `GetActiveEvidenceExemption` and revoke/purge accept optional variadic `time.Time`. `ListCryptoCapabilities` accepts optional chain/network filters.

## 8. Limitations and notes

- Legacy defaults: after `00026`, rows inserted by the V4 store path receive `origin_class=''`, `v5_kind=''`, empty `format/source/source_ref/...`, and `captured_at=''`; V5 reads fall back to `secret_class`/`kind`/`created_at`, and migration backfills pre-existing rows. `raw_readable` defaults to 0 for V4 inserts.
- `origin_class` and `v5_kind` CHECK lists include the empty-string sentinel so legacy V4 inserts remain valid.
- SQLite `DROP COLUMN` in Down relies on the pinned modernc SQLite version; verified via the migration up/down/up test.
- V5 does not implement Task 3+ service/registry/reader or chain execution here; `internal/evidence` was not modified.
- No race run is claimed (`gotool-race` absent; project `RACE_SKIP` note applies). All Go commands run in Docker via `docker compose --profile dev run --rm gotool`.
- Embedded IAP build context `internal/sandbox/iapbuild/context.tar.gz` includes the updated non-test files under embedded domain/store roots (124 files); `TestIAPDockerfileSyncPinsAndLabels` verifies byte equality.
- V4 `TestV4MigrationUpDown` final up-all assertion was adapted from hardcoded version 25 to `embeddedLatestMigrationVersion(t)` so it truthfully reflects the latest migration (26). No applied migration file was modified.

## 9. Verification (Docker)

- `docker compose --profile dev run --rm gotool sh -c 'go test ./internal/domain ./internal/store ./internal/e2e ./internal/evidence ./internal/api ./internal/sandbox -count=1'`: all 6 packages `ok`.
- `docker compose --profile dev run --rm gotool sh -c 'go test -p 1 ./... -count=1'`: passed; see Task 2 follow-up commit report for exact package counts (74 `ok`, 2 `[no test files]`, 0 failures).
- `docker compose --profile dev run --rm gotool sh -c 'go vet ./... && go build ./... && test -z "$(gofmt -l .)"'`: `GATES_OK`.
- `git diff --check`: clean.
