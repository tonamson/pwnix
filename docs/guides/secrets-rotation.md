# Secrets Rotation

This guide inventories Pwnix secrets, where they live, how they are protected
and how to rotate or revoke them. It matches the implemented U6/U7/U8 behavior:
most internal secrets are sealed with the 32-byte `master.key` using AES-256-GCM
(`internal/secrets.Sealer`); backup archives use a separate operator
passphrase; the operator auth token is a separate bearer/cookie credential.

Related: [Operator runbook](operator-runbook.md),
[Backup, restore and retention](backup-restore-retention.md),
[Troubleshooting](troubleshooting.md), [CVE research](cve-research.md),
[Notifications and gadget chains](notifications-and-gadget-chains.md),
[Training data pipeline](training-data-pipeline.md) and
[Cloud pack](cloud-pack.md).

> Never paste real secrets, tokens, API keys or passphrases into commands,
> shell history, tickets, docs, logs, screenshots or chat. Use dummy
> placeholders in examples. Use the API/UI or stdin/file inputs described below.
> See `PWNIX_BACKUP_PASSPHRASE_FILE` and `--passphrase-stdin` for backups.

## 1. Secret inventory

| Secret | Where it lives | Protection | Rotation summary |
|---|---|---|---|
| Operator auth token | `/data/auth.token` (host data dir); cookie/bearer at runtime | Random 32 bytes hex (64 hex chars + newline), file mode `0600`; only `rtd` reads/creates it at startup (`rtw` does not read it), and `rtd` rejects tokens shorter than 32 chars and re-applies `0600`. Cookie `rt_token` is HttpOnly/SameSite=Strict on loopback HTTP. | `./scripts/pwnix-docker.sh rotate-token` (see §2). Invalidates tokens/cookies/sessions. |
| LLM provider API key + extra headers | `provider_profiles.api_key_encrypted`, `provider_profiles.extra_headers_encrypted` in SQLite | AES-256-GCM ciphertext sealed with `master.key`; write-only API/UI, responses show `api_key_set`/`api_key_masked` and header names only. | `PUT /api/v1/providers/{id}` with new non-empty `api_key`; replace extra headers (or `clear_extra_headers`). UI `/providers`. Omit/empty `api_key` preserves existing. |
| CVE intel/search provider API key + extra headers | `intel_providers.api_key_encrypted`; extra headers sealed (`extra_headers_encrypted`) inside `config_json` | AES-256-GCM sealed with `master.key`; write-only API/UI; responses expose `api_key_set`/`api_key_masked`. | `PUT /api/v1/settings/cve-research/providers/{id}` with `api_key`, or `clear_api_key:true` to remove; `clear_extra_headers:true` for headers. UI `/settings/cve-research`. Cached `intel_cache` responses remain until TTL. |
| U1 vault credentials | `credentials.secret_encrypted` (sealed secret) and redacted metadata in SQLite | AES-256-GCM sealed with `master.key`; masked lists; plaintext resolved only for an owning engagement through vault/service use. | Add replacement via `POST /api/v1/engagements/{id}/credentials`, revoke old via `POST /api/v1/credentials/{id}/revoke`; update references. Internal `vault.Service.RotateCredential` re-seals a stored credential's secret in place and bumps `updated_at` (invalidating approvals bound to the prior version); approved service/session `rotate` actions generate a new token and revoke the old one. |
| U3/M7 cloud credentials | `credentials.secret_encrypted` (vault credential kind `cloud`) + scope metadata in `cloud_account_scopes`; legacy M7 sealed credential/use tables (`cloud_credentials`, `cloud_credential_uses`) are retired after startup migration, while `cloud_accounts` holds non-secret account metadata | AES-256-GCM sealed with `master.key`; write-only API/UI, masked `secret_masked:"****"`; revoked credentials fail closed and have no un-revoke API; vault-path uses are recorded in `secret_uses`. | Create replacement via `POST /api/v1/engagements/{id}/cloud/credentials`, revoke old via `POST /api/v1/engagements/{id}/cloud/credentials/{credID}/revoke`; update engagement/run references/approvals. Deleting a cloud account revokes matching credentials and removes scopes/account metadata; it does not delete vault credential rows or `secret_uses` history. |
| U8 Telegram bot tokens | `notification_channels.bot_token_encrypted` in SQLite | AES-256-GCM sealed with `master.key`; write-only; reads return only `token_set` and `token_masked:"****"`; messages/errors/deliveries redact token patterns. | `PUT /api/v1/settings/notifications/{id}` with a non-empty `bot_token` (empty/omitted preserves); UI `/settings/notifications`; revoke old bot token with BotFather. |
| OAST API token (U5/research) | Settings key `oast.config` JSON field `token_encrypted` (base64 AES-256-GCM sealed); per-session auth tokens in `oast_sessions.token_encrypted` | Sealed with `master.key`; token write-only, responses expose only `token_set`; audit/settings never include token or ciphertext. | `PUT /api/v1/settings/oast` with new `token` (omitted/empty preserves); UI Settings → Tools (`/settings/tools`) OAST card. Per-session tokens are random and rotate per session. |
| U7 dataset/trajectory encrypted blobs | `datasets/objects/<sha256>` and `blobs/objects/<sha256>` (paths controlled by `PWNIX_DATASET_DIR` / `PWNIX_TRAJECTORY_BLOB_DIR`, defaults `/data/datasets` and `/data/blobs`) | On-disk `RTENC1` header + AES-256-GCM ciphertext with `master.key`, mode `0600`, dirs `0700`; content-addressed by plaintext SHA-256; no separate per-blob key. | Rotate by the master-key procedure (§4); per-blob rekey is not provided. Re-capture/re-ingest into a new data dir as needed. |
| Backup passphrase | Operator custody only (not stored by Pwnix) | Passphrase-derived key (PBKDF2-HMAC-SHA256 210000 iterations) encrypts `.rtbak` chunks with AES-256-GCM; wrapper streams via stdin from mode `0600`/`0400` file or interactive prompt; never stored in archive/args/env. | Create a new archive with a new passphrase, verify/drill and restore-test it, then delete old archives per retention (§5). No recovery if lost. |
| Master key | `/data/master.key` (host data dir) | 32 random bytes raw, file mode `0600`; loader fails on overly permissive permissions; derives non-reversible key-version fingerprint `kv-...`; AES-256-GCM random-nonce sealer for DB secrets and U7 blobs. | No automated bulk rekey in U6. Use the safe new-data-dir procedure (§4); never swap `master.key` alone. |
| Guard (`rtguard`) and rtnet admin tokens | Generated in `rtw` memory at startup and passed to internal containers via env (`PWNIX_GUARD_ADMIN_TOKEN`, `PWNIX_RTNET_ADMIN_TOKEN`); admin listener only on dind-private networks | Bearer-authenticated internal admin endpoints (`/admin/*`); tokens are not persisted to data files/DB/logs. | Restart `rtw` to regenerate; recreate stale internal containers if token mismatch (see [L3 gateway](l3-gateway.md)). No operator-facing token file/API. |
| Legacy Telegram env pair (pre-U8) | `PWNIX_V3_TELEGRAM_BOT_TOKEN` / `PWNIX_V3_TELEGRAM_CHAT_ID` in process environment | Only for the legacy campaign trigger adapter; config `String()`/logging redact it. Not for U8 notification channels. | Prefer U8 channels; if used, change out-of-band and restart; environment is visible to host operators. |

Internal service/session tokens (U1/U3 lab services/sessions) are generated with
`crypto/rand` and stored/sealed through the vault; rotate them through the
approved service/session `rotate` actions/APIs (for example
`POST /api/v1/sessions/{id}/rotate`): `services.Manager.rotateSessionToken`
generates a fresh random token, adds it as a new sealed vault credential
(kind `api_token`), updates session metadata, and revokes the previous token.
They are not operator-entered secrets.

## 2. Rotating the operator auth token

Use the script (it refuses unknown options; default is interactive confirm):

```bash
./scripts/pwnix-docker.sh rotate-token
# or non-interactive after you have decided:
./scripts/pwnix-docker.sh rotate-token --yes
```

Behavior: stops active running/paused/restarting `rtd` and `rtw`, removes
`/data/auth.token` as the container service user, starts `rtd` with
`up -d --wait rtd` to generate a new token, and invalidates all previous
tokens, cookies and sessions. If `rtw` was active it remains stopped; restart
with `./scripts/pwnix-docker.sh up`. Retrieve the new token only when needed:

```bash
./scripts/pwnix-docker.sh token
```

After rotation:

- Browser UI: reload the page; the UI re-bootstraps the same-origin token into
  browser `localStorage` (`rt_token`). Stale tabs using the old token receive
  `401` until reloaded.
- API scripts: update `Authorization: Bearer <new-token>` from your secret
  store; old bearer tokens fail.
- Cookie sessions: old `rt_token` cookies fail. You can also set a cookie
  explicitly via `POST /api/v1/auth/login` with
  `{"token":"<operator-token>"}` and clear it with
  `POST /api/v1/auth/logout` (authenticated).
- Never share the token; keep `127.0.0.1:8787` loopback-only. `rotate-token`
  prints no token and logs no token.

## 3. Rotating provider/intel keys, vault/cloud credentials and notification/OAST tokens

### LLM provider profiles

- UI: **Providers** (`/providers`) — edit the profile and enter the new key
  in the write-only API key field. API:
  `PUT /api/v1/providers/{id}` with the full profile fields (`name`,
  `protocol`, `base_url`, etc.) plus a non-empty `api_key`; omit or send empty
  `api_key` to keep the stored key. `clear_extra_headers:true` clears extra
  headers; otherwise provided headers merge.
- Responses expose only `api_key_set`/`api_key_masked` and header names; the
  key is sealed with `master.key` and decrypted only for outbound calls.
- Rotate at the provider first or after updating: issue the new key, update
  Pwnix, run a provider test/probe if available, then revoke the old key at the
  provider. If an in-process client state is suspected, restart `rtd`/`rtw`
  with `docker compose -p pwnix restart rtd rtw`; API updates take effect for
  subsequent calls.

### CVE intel/search providers

- UI: **Settings → CVE Research** (`/settings/cve-research`) provider list; API:
  `PUT /api/v1/settings/cve-research/providers/{id}` with `api_key` to replace
  or `clear_api_key:true` to remove. Extra headers use `extra_headers` or
  `clear_extra_headers:true`. Omitting `api_key` preserves the stored sealed
  key.
- Responses never echo the key (only `api_key_set`, `api_key_masked`). Rotation
  does not purge `intel_cache`; previously cached responses remain until their
  TTL expires, but new requests use the updated key. Use the provider `test`
  endpoint (`POST /api/v1/settings/cve-research/providers/{id}/test`) to check
  connectivity without exposing the key.

### Vault credentials (U1)

- List masked credentials:
  `GET /api/v1/engagements/{id}/credentials`; create a replacement:
  `POST /api/v1/engagements/{id}/credentials` with `secret` (write-only; plain
  response is masked); revoke the old credential:
  `POST /api/v1/credentials/{id}/revoke`.
- Revocation makes the credential fail closed for future tool/session
  resolution; revoke at the target system too if the target credential itself
  leaked.
- Approvals/actions that bind a credential reference are invalidated by
  rotation/revocation; update playbooks/runs/refs to the new credential ID and
  re-request approval where needed. Audit events record credential IDs/status
  only, never secret values.
- Session/service token rotation is separate from operator-entered vault
  credentials: the approved `rotate` action (`POST /api/v1/sessions/{id}/rotate`
  or service action routes) calls `services.Manager.rotateSessionToken`, which
  creates a new sealed vault credential and revokes the previous token.
  `vault.Service.RotateCredential` is the vault primitive that re-seals an
  existing active credential's secret in place and bumps `updated_at`; it is
  used by internal rotation paths (such as the cloud broker) and invalidates
  approvals bound to the old credential version/timestamp.

### Cloud credentials (U3/M7)

- Production path: `rtd` and `rtw` construct `cloudbroker.NewVaultBroker` and
  run `MigrateLegacyCloudCredentials` at startup. The idempotent migration
  converts active legacy M7 sealed credentials (using their legacy account
  metadata) into vault credentials (kind `cloud`) plus `cloud_account_scopes`
  rows, copies legacy use rows into `secret_uses`, and records the
  `cloud_legacy_migration` marker. After that marker, legacy
  `cloud_credentials`/`cloud_credential_uses` store writes fail closed with
  `legacy cloud credential store retired` (`ErrLegacyCloudStoreRetired`); new
  credentials are vault-backed only, while `cloud_accounts` holds non-secret
  account metadata for the vault-backed APIs.
- Create replacement: `POST /api/v1/engagements/{id}/cloud/credentials` routes
  to `Broker.addVaultCredential`, validates provider/`credential_type`/secret
  JSON, and calls `Vault.AddCredential`. The secret is AES-256-GCM sealed in
  `credentials.secret_encrypted` (kind `cloud`) with `master.key`; provider/
  account/region/project/scope/read-only metadata lives in vault credential
  metadata and `cloud_account_scopes`. Vault-path uses are recorded in
  `secret_uses` (legacy `cloud_credential_uses` rows are migrated to
  `secret_uses`). Responses and masked lists never include secret material
  (`secret_masked:"****"`); list with
  `GET /api/v1/engagements/{id}/cloud/credentials` (or the vault alias
  `GET /api/v1/engagements/{id}/cloud-credentials`).
- Revocation: `POST /api/v1/engagements/{id}/cloud/credentials/{credID}/revoke`
  marks the vault credential revoked. It fails closed in preview and
  materialization, leaves the vault credential row, scope and use history for
  audit, and has no un-revoke API.
- Operator rotation procedure: rotate/issue the new credential at the cloud
  provider or IAM, create the replacement credential via the API, revoke the
  old credential via the API, update run/playbook/approval references to the
  new credential, and verify with a scoped preview/use. There is currently no
  operator HTTP endpoint for the broker's internal
  `Rotate`/`RotateWithSecret` path; that path calls
  `Vault.RotateCredential` to re-seal the secret in place and bump metadata
  version/`updated_at` (updating the scope row and audit event), invalidating
  approvals bound to the old credential version/timestamp.
- Deleting a cloud account (`DELETE /api/v1/engagements/{id}/cloud/accounts/{accountID}`)
  in vault mode calls `deleteVaultAccount`: it revokes matching active vault
  credentials and deletes their `cloud_account_scopes` rows and vault cloud
  account metadata. It does **not** cascade-delete vault credential rows or
  `secret_uses` history; revoked credentials and use history remain for audit.
- Keep provider scopes minimal/read-only where the workflow allows; masked
  lists show metadata only.

### U8 Telegram bot tokens

- UI: **Settings → Notifications** (`/settings/notifications`); API:
  `POST /api/v1/settings/notifications` to create a channel, or
  `PUT /api/v1/settings/notifications/{id}` with a non-empty `bot_token` to
  replace the sealed token. An empty/omitted `bot_token` keeps the existing
  token. Delete the channel with `DELETE /api/v1/settings/notifications/{id}`
  if replacing entirely.
- Responses/audit events expose only masked channel fields (`token_set`,
  `token_masked:"****"`); the token is AES-256-GCM sealed in
  `notification_channels.bot_token_encrypted` with `master.key`. Editing other
  channel fields never needs the token. Never use the legacy
  `PWNIX_V3_TELEGRAM_BOT_TOKEN` env for U8 channels.
- On suspected leak: revoke the bot token with BotFather (`/revoke`), create a
  new token, update all channels that used the old token, then test with
  `POST /api/v1/settings/notifications/{id}/test`.

### OAST token

- UI: **Settings → Tools** (`/settings/tools`) OAST/Interactsh card; API:
  `PUT /api/v1/settings/oast` with `token` (non-empty replaces the sealed
  token; omitted/empty preserves). `GET /api/v1/settings/oast` returns
  `token_set` only, never the token/ciphertext. Ensure the `server_url` host
  remains in the research allowlist.
- Per-session OAST listener auth tokens are random and sealed in
  `oast_sessions.token_encrypted`; stop the old session and start a new one to
  get a fresh token. Old tokens cannot be reused after session stop/expiry.

## 4. Master key: facts, safe rotation and limitations

Facts:

- `/data/master.key` is a 32-byte raw key, created atomically with mode `0600`
  if absent. `secrets.LoadOrCreate` refuses files with group/other permissions
  and invalid key lengths.
- It seeds AES-256-GCM (`internal/secrets.Sealer`) with a random nonce per
  seal. It encrypts/authenticates:
  - provider profile API keys and extra headers;
  - intel provider API keys and extra headers;
  - vault credentials (`secret_encrypted`);
  - vault credentials (`secret_encrypted`, including kind `cloud`);
  - U8 notification channel bot tokens;
  - OAST setting token and per-session OAST tokens;
  - U7 encrypted dataset/trajectory blobs (`RTENC1` + sealed ciphertext).
- Backups include `master.key` inside the passphrase-encrypted `.rtbak`.
  Restore validation decrypts sealed DB values and U7 blob samples with the
  restored master key.
- **Automated bulk rekey is not provided in U6.** There is no tool/API to
  re-encrypt all DB ciphertext and U7 blobs under a new master key in place.
- **Never swap `master.key` alone** while existing `rt.db`/blobs remain. Doing
  so makes sealed provider/intel/vault/cloud/U8/OAST values and U7 blobs
  undecryptable; restore/validation will fail with an encryption-key mismatch.
  Deleting `master.key` alone causes `rtd`/`rtw` to create a new key while old
  ciphertext remains unreadable.

Safe master-key rotation procedure (new data directory; plan for re-entry):

1. **Stop the stack** so nothing writes to the old data:
   ```bash
   ./scripts/pwnix-docker.sh down
   ```
   (Keeps the host data directory; also stop any lab containers you started.)
2. **Back up the old data** using the old master key (contained in the
   archive) and a strong backup passphrase:
   ```bash
   ./scripts/pwnix-backup.sh create
   ./scripts/pwnix-backup.sh export <archive-name> ~/private/<archive-name>
   ```
   Verify/drill the old backup before proceeding and keep it off-host until
   the new setup is verified.
3. **Create a new data directory** (for example `./data-new`, mode `0700`,
   writable by the container UID `65532`) and start the stack against it while
   leaving the old data directory untouched:
   ```bash
   mkdir -p ./data-new && chmod 700 ./data-new
   PWNIX_HOST_DATA_DIR="$PWD/data-new" ./scripts/pwnix-docker.sh deploy
   ```
   Startup creates a new `rt.db` (with fresh migrations), new `master.key` and
   new `auth.token`. Retrieve the new token with
   `PWNIX_HOST_DATA_DIR="$PWD/data-new" ./scripts/pwnix-docker.sh token` (the
   script passes the env to compose interpolation).
4. **Re-enter secrets/config into the new stack** through the API/UI:
   - provider profiles and API keys (and any headers);
   - CVE intel/search providers and keys;
   - vault credentials and cloud accounts/credentials as needed;
   - U8 notification channels/bot tokens and OAST token;
   - re-create or re-import engagements/policy/KB data as required. There is
     no bulk data migration/re-encryption: records, artifacts and U7 blobs in
     the old directory are not re-encrypted into the new directory. Re-ingest
     knowledge sources and re-capture/re-export U7 trajectories/datasets/blobs
     as needed.
5. **Verify** the new stack: `/api/v1/health`,
   `./scripts/pwnix-docker.sh metrics` (`events.chain_ok=true`), provider
   checks, notification test, representative tool/run flows, logs.
6. **Create and drill a new backup** with the new master key and a (new)
   passphrase; test restore into a temporary location. Retire the old data
   directory/backup only after the new stack is verified and your retention
   policy allows deletion. Old backups remain decryptable only with their own
   included master key + passphrase.

If the old master key is lost or corrupted (and no matching backup exists),
sealed DB values and U7 blobs are unrecoverable; the only path is to create a
fresh data directory and re-enter keys/credentials and re-ingest/re-capture
U7 data.

## 5. Rotating the backup passphrase

The backup passphrase protects `.rtbak` archives (PBKDF2-HMAC-SHA256 + AES-256-
GCM); `master.key` is inside those archives. Pwnix does not store the
passphrase. There is no in-place re-encryption of an existing archive; rotate
by creating a new archive encrypted with the new passphrase:

1. Prepare a new passphrase file with mode `0600` (or `0400`), or plan
   interactive entry. Keep it separate from the archive and outside `/data`.
   ```bash
   umask 077
   printf '%s\n' '<new-dummy-passphrase-placeholder>' > ~/.config/pwnix/backup-new.pass
   chmod 600 ~/.config/pwnix/backup-new.pass
   # Replace the dummy placeholder with a real passphrase from a password
   # manager. Never reuse the placeholder.
   ```
2. Create a **new** archive under a new timestamp/name with the new passphrase
   while the stack is in a normal running state (backup snapshots consistently):
   ```bash
   PWNIX_BACKUP_PASSPHRASE_FILE=~/.config/pwnix/backup-new.pass \
     ./scripts/pwnix-backup.sh create
   ```
   This creates a new timestamped archive such as
   `/data/backups/rt-backup-<YYYYMMDDTHHMMSSZ>.rtbak` without overwriting the
   old archive. If you pass `--out`, keep a valid
   `rt-backup-[0-9TZ-]+.rtbak` basename under `/data/backups/`.
3. Verify, drill and restore-test with the new passphrase (drill creates,
   verifies and restores into temp dirs; also test an actual restore only if
   you accept the stop/restore procedure):
   ```bash
   PWNIX_BACKUP_PASSPHRASE_FILE=~/.config/pwnix/backup-new.pass \
     ./scripts/pwnix-backup.sh verify /data/backups/<new-archive-name> --json
   PWNIX_BACKUP_PASSPHRASE_FILE=~/.config/pwnix/backup-new.pass \
     ./scripts/pwnix-backup.sh drill --json
   ```
4. Export the new archive off-host, confirm it verifies/drills with the new
   passphrase, and delete the old archives/old passphrase per your retention
   and off-host policy (the retention policy prunes `rt-backup-*.rtbak` by age/
   count; remove superseded archives explicitly if needed). Do not delete old
   archives until at least one new archive has been verified and tested.
5. If the old passphrase may be compromised: treat all old archives as
   compromised (they contain `master.key`), rotate the master key via §4,
   create a fresh backup with the new passphrase, and retire old archives
   promptly.

## 6. Emergency rotation after a leak

Act according to what leaked:

1. **Contain first:** stop the affected stack/lab
   (`./scripts/pwnix-docker.sh down` / profile lab teardown), remove any host
   exposure, and rotate the operator auth token immediately with
   `./scripts/pwnix-docker.sh rotate-token` if the UI/API token or cookie may
   be known. If the host/dind boundary or `master.key` is compromised, assume
   all sealed secrets and U7 blobs are compromised.
2. **Preserve evidence:** before destructive cleanup, copy logs, export audit
   JSONL (`GET /api/v1/logs/audit/export`), and preserve a copy of the data
   directory for investigation; never edit the event chain or database
   directly. Keep evidence confidential.
3. **Revoke upstream credentials** (provider/LLM keys, CVE intel keys, cloud
   IAM keys/scoped credentials, vault/target credentials, Telegram bot token
   via BotFather, OAST server token) and issue replacements with least
   privilege. Update Pwnix via the API/UI rotation procedures in §3, then
   re-test connectivity (provider test/probe, notification test, OAST
   settings) without printing secrets.
4. **Rotate local secrets:** auth token via script; U8 bot tokens via
   notifications settings; OAST token via settings; vault/cloud credentials via
   revoke + add replacement. If `master.key`, the data directory, or an
   encrypted backup leaked, follow the §4 new-data-directory procedure to
   generate a new master key, re-enter credentials, re-ingest/re-capture U7
   data as needed, and create a fresh backup with a new passphrase. Do not just
   swap `master.key`.
5. **Verify and monitor:** check `/api/v1/health`, `/system` (including
   `events.chain_ok`), `./scripts/pwnix-docker.sh metrics`, logs and audit
   exports. Run backup drills with new passphrases. Investigate any unexpected
   audit events, tool/approval activity or notification failures.
6. **Record the incident** with credential IDs/provider names, timestamps,
   rotation/revocation steps and verification results only — never record the
   secret values themselves. Follow your organization's incident-response
   process and preserve the evidence/audit exports described above.

## 7. Secret handling rules and file permissions

- Prefer API/UI write-only fields or stdin/file inputs; never pass secrets as
  command-line arguments (both `rtbackup` and the wrapper reject passphrase
  args/env values and stream passphrases over stdin).
- Do not place passphrases or exported secrets under `/data`; other managed
  files in `/data` can be included in backups. Keep passphrases in a separate
  secret manager/0600 file.
- Do not put tokens in URLs/query strings, commit them, paste them in tickets
  or logs, or run `env`/`docker inspect` outputs into shared logs. U8 channel
  and OAST tokens are write-only and masked in responses/audit; provider/intel
  keys are masked; vault/cloud lists are masked.
- File permissions to maintain: `master.key` `0600`; `auth.token` `0600`;
  `/data` and subdirectories private (`0700` where created by Pwnix; restrict
  host bind access); passphrase files `0600`/`0400` regular non-symlink;
  backup archives `0600`; export copies `0600`; `security-reports/` `0700`
  with `0600` files; artifacts/blobs `0600`/`0700`. The containers run as UID
  `65532`; keep host bind data writable only by that service identity/trusted
  operator.
- Logs/events/reports/metrics/backups are scanned/redacted so provider/intel
  keys, tokens, passphrases and raw target secrets are not emitted. Still avoid
  configuring unrelated secrets in shell/env where they can leak through
  process listings or host tooling.
- `PWNIX_V3_TELEGRAM_BOT_TOKEN` is only for the legacy pre-U8 adapter and
  appears in container environment; prefer U8 `notification_channels` sealed
  tokens for notifications. Guard/rtnet admin tokens are generated in `rtw`
  and passed internally; do not set or print them manually.
