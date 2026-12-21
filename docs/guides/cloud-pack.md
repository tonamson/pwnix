# Cloud Pack Guide (Prowler, ScoutSuite, Pacu, Stratus Red Team, cloud_enum)

The M7 Cloud pack adds opt-in cloud security assessment, adversary emulation
and public cloud-storage OSINT to pwnix. It is **default-denied**: all
cloud tools require global settings, an engagement `cloud_enabled` opt-in,
per-invocation approval, and (for mutating Pacu actions/Stratus) the
`lab-cloud` profile. Cloud
credentials are write-only inputs encrypted at rest, never placed in argv/env
or container create bodies, and injected only after the container starts into a
per-run tmpfs. Normal tests never call live cloud providers.

See also:

- [Phase 3 Lab guide](phase3-lab.md) for lab profiles, services, Wine/QEMU
  seams and the shared lab/cloud reconciliation baseline.
- [APT/Internal, Web Phase 2 and Curated Data Tool Packs](tool-packs.md) for
  the M6 tool-pack conventions and evidence/approval patterns.
- [L3 Scope Gateway guide](l3-gateway.md) for the separate `rtnet` gateway
  profile (Cloud pack egress uses `rtguard` cloud principals, not `rtnet`).
- [Tool library approval matrix](../research/tool-library-approval-matrix.md)
  §3.3 for the original Cloud pack research selection.

## Shipped scope, images, and skip policy

All five planned Cloud pack tools are shipped (nothing skipped in the Cloud
pack):

| Manifest | Tool / image | Verified version | License | Status |
|---|---|---|---|---|
| `prowler_scan` | Prowler in `pwnix-cloud-tools:local` | 5.55.0 | Apache-2.0 | Shipped; lazy image |
| `scoutsuite_scan` | ScoutSuite in separate `pwnix-cloud-scoutsuite:local` | 5.14.0 | GPL-2.0-only | Shipped; optional separate internal-only image |
| `pacu_action` | Pacu in `pwnix-cloud-tools:local` | 1.7.0 | BSD-3-Clause | Shipped; reads `cloud_read`, mutating actions `lab-cloud` only |
| `stratus_run` | Stratus Red Team in `pwnix-cloud-tools:local` | 2.39.0 | Apache-2.0 | Shipped; `lab-cloud` only |
| `cloud_enum_scan` | cloud_enum in `pwnix-cloud-tools:local` | 0.9 (commit `21af4f9b0899bebb8f0b6dd4c0839eec33d2bb19`) | MIT | Shipped; credential-free OSINT |

**Skip policy (exact):** keep a manifest/image only when the pinned Dockerfile
build and tool help/version smoke are verified in dind; otherwise remove the
tool from the Dockerfile, omit its manifest/registration, document the exact
reason, and fail closed. For the Cloud pack the machine-readable skip list
`sandbox.CloudToolCapabilitySkips()` is empty because every planned tool was
pinned and built. Unknown/unregistered image refs still fail closed with "no
lazy builder registered"; no tool ever falls back to a host binary.
`pwnix-cloud-scoutsuite:local` is a separate image because ScoutSuite is
GPL-2.0-only; it is never mixed into `pwnix-cloud-tools:local` (tests assert no
ScoutSuite venv/wrapper/license in the permissive image).

Verified image state:

- `pwnix-cloud-tools:local` contains Prowler 5.55.0, Pacu 1.7.0, Stratus Red Team
  2.39.0 and cloud_enum 0.9; image labels record
  `prowler=5.55.0,pacu=1.7.0,stratus-red-team=2.39.0,cloud_enum=0.9` and
  licenses `Apache-2.0,BSD-3-Clause,MIT`. Local dind image observed at M7
  Task 12: `sha256:31db63b8d99d3b844c01f8e7d631cbc52469fda58dfd8f904bdde9cb31bc929e`
  (`2,643,788,551` bytes; built in Task 5, linux/arm64). Upstream
  license/notice files are bundled under
  `/usr/share/licenses/pwnix-cloud-tools/`; no ScoutSuite and no credentials are
  baked in.
- `pwnix-cloud-scoutsuite:local` contains ScoutSuite 5.14.0; label licenses
  `GPL-2.0-only`; local dind image observed at M7 Task 12:
  `sha256:ae0a4d851c92cd690a40ceabdc996df770a92d5265fc8dbc86677d3bfbbbd14c`
  (`1,893,277,361` bytes; built in Task 5, linux/arm64).
- **Truthful verification limitation:** Task 4 later updated the repo wrappers
  (`docker/cloud-tools/rt-*`, `docker/cloud-scoutsuite/pwnix-cloud-scoutsuite`)
  to require/translate the fixed cloud context flags and to read the
  post-start `/run/pwnix-cloud/proxy-url` file. The images currently present in
  the shared dind were built at 2026-12-18T12:40Z / 12:50Z (before that wrapper
  update); inspecting them shows the pinned versions/licenses and old wrappers
  (no `proxy-url`/`--account-ref` handling). Embedded copy sync tests pass, but
  a **post-wrapper-change live dind rebuild and live CLI compatibility smoke
  was not executed** in Task 11 or Task 12 (`PWNIX_TOOLS_BUILD_LIVE` was unset;
  heavy images were not rebuilt). Rebuild the two cloud images before relying
  on live provider/mock execution against the updated wrapper argv contract.
  No live AWS/Azure/GCP call or live wrapper execution was verified.

## Enablement model and global settings

Cloud tools are denied until **all** of these gates pass:

1. Engagement is active/authorized and `allowed_packs_tools` is empty or
   includes pack `cloud` (or the exact tool name).
2. Engagement policy `cloud_enabled=true`.
3. Tool-specific lab/OSINT gate: Pacu mutating actions (`iam_backdoor_*`,
   `lambda_backdoor_new_roles`) and all Stratus techniques require
   `network_mode: cloud_lab`, descriptor `lab-profile lab-cloud`,
   `lab_only:true`, engagement `lab_profiles` containing `lab-cloud`, global
   lab settings `allowed_lab_profiles` containing `lab-cloud`, **and**
   `cloud_settings.lab_cloud_enabled=true`. Pacu read actions resolve
   `cloud_read`/`medium` with `lab_only:false` and `network_mode: cloud` (still
   requiring per-invocation approval and a read-allowed credential scope).
   `cloud_enum` uses `network_mode: research` on the dedicated CloudOSINT guard
   principal and needs no lab setting, but still requires `cloud_enabled`.
4. Account/endpoint/credential scope resolution through the broker
   (`PreviewScope`) and the effective rate policy validation pass.
5. Per-invocation approval (all manifests set `requires_approval:true`;
   dangerous classes such as `cloud_write` and `critical` risk always require
   approval under either `strict` or `risk_based`).

Global settings API (`Settings → Cloud` in EN/VI at `/en/settings/cloud` and
`/vi/settings/cloud`, or authenticated REST):

| Method | Route | Purpose |
|---|---|---|
| `GET` | `/api/v1/settings/cloud` | Read global cloud settings (defaults shown below) |
| `PUT` | `/api/v1/settings/cloud` | Replace global cloud settings (strict payload; `rate_limit` required) |
| `GET` | `/api/v1/engagements/{id}/cloud/accounts` | List engagement cloud accounts |
| `POST` | `/api/v1/engagements/{id}/cloud/accounts` | Create cloud account |
| `DELETE` | `/api/v1/engagements/{id}/cloud/accounts/{accountID}` | Delete account (cascades credentials/use history) |
| `GET` | `/api/v1/engagements/{id}/cloud/credentials` | List write-only credentials (masked `****`) |
| `POST` | `/api/v1/engagements/{id}/cloud/credentials` | Create credential (encrypted at rest) |
| `POST` | `/api/v1/engagements/{id}/cloud/credentials/{credID}/revoke` | Revoke credential (idempotent) |
| `GET`/`PUT` | `/api/v1/engagements/{id}/policy` | Engagement opt-ins (`cloud_enabled`, `lab_profiles`, …) |

Request logging middleware records only method, path, status and duration;
credential request bodies, query strings, headers/cookies and tokens never
reach HTTP request logs. API responses are masked (`secret_masked:"****"`,
`secret_set:true`) and never include plaintext or ciphertext. The Settings →
Cloud page also shows a read-only engagement policy opt-in preview with a link
to the engagement policy editor; saving policy from Settings → Lab preserves
the V2 policy fields (`campaign_rules_json`, `caps_json`,
`step_up_classes_json`, `allowed_capabilities_json`).

### Global settings defaults and bounds

| Setting (`PUT` JSON key) | Default | Validation / meaning |
|---|---|---|
| `endpoint_allowlist` | `{}` | Object mapping provider (`aws`,`azure`,`gcp`) to host entries; max 16 KiB, max 64 hosts per provider, duplicate/control/invalid hosts rejected. Absent provider uses official defaults; explicit empty list (`{"aws":[]}`) **denies all endpoints** for that provider. |
| `lab_cloud_enabled` | `false` | Global lab-cloud switch; also required for HTTP/private endpoints, mutating Pacu actions and Stratus. |
| `allow_insecure_lab_endpoints` | `false` | Permits explicitly allowlisted `http://` and private/loopback/metadata endpoints; requires `lab_cloud_enabled=true` and deployment `PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS=true` plus engagement `lab-cloud` profile. |
| `credential_ttl_seconds` | `300` | Lease lifetime; strictly `30..3600` (whole seconds). |
| `rate_limit.requests_per_minute` | `60` | Strictly `1..600`. |
| `rate_limit.burst` | `10` | Strictly `1..100`. |
| `rate_limit.max_concurrent` | `2` | Strictly `1..16`. |

`PUT /api/v1/settings/cloud` requires a full `rate_limit` object; an omitted
`endpoint_allowlist` becomes `{}`. `allow_insecure_lab_endpoints=true` with
`lab_cloud_enabled=false` is rejected. Out-of-range TTL/rate values return 400
and are re-validated by `policy.EffectiveCloudRate` and the broker before any
approval/container; a zero stored rate policy falls back to defaults.

Default official endpoints and host allowlists (used only when the settings
allowlist does not define that provider):

| Provider | Default endpoint | Default host allowlist |
|---|---|---|
| `aws` | `https://sts.amazonaws.com` | `amazonaws.com`, `*.amazonaws.com`, `amazonaws.com.cn`, `*.amazonaws.com.cn` |
| `azure` | `https://management.azure.com` | `management.azure.com`, `login.microsoftonline.com`, `graph.microsoft.com` |
| `gcp` | `https://cloudresourcemanager.googleapis.com` | `googleapis.com`, `*.googleapis.com`, `accounts.google.com` |

## Cloud accounts, credentials, and encryption

Cloud accounts are engagement-scoped metadata:

- `provider`: `aws`, `azure`, or `gcp`.
- `account_id`: provider account identifier (AWS 12-digit account, Azure
  tenant/subscription identifier, GCP project ID); unique per engagement +
  provider + account ID.
- `display_name`, optional `regions[]` (non-empty for credential-based tools;
  requested region must be in the list, otherwise the first allowed region is
  used), optional `labels{}`, `enabled` (default true). Disabled accounts deny
  scope preview.
- Deleting an account deletes its credentials and `cloud_credential_uses`
  history via database cascade; UI/API warns before deletion.

Credentials are write-only. Supported `credential_type` values and strict
secret JSON shapes:

| Provider | `credential_type` | Required `secret` fields | Optional fields / constraints |
|---|---|---|---|
| `aws` | `access_key` | `access_key_id`, `secret_access_key` | optional `session_token`; access key must match `^[A-Z0-9]{16,128}$` |
| `aws` | `session_token` | `access_key_id`, `secret_access_key`, `session_token` | session token required |
| `aws` | `role_arn` | `role_arn` | optional `external_id`; `role_arn` must match `^arn:aws(?:-[a-z0-9-]+)?:iam::[0-9]{12}:role/...$` |
| `azure` | `client_secret` | `tenant_id`, `client_id`, `client_secret` | IDs match `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$` |
| `azure` | `federated_token` | `tenant_id`, `client_id`, and exactly one of `token` or `federated_token` | token accepted as `federated_token` alias |
| `gcp` | `service_account` | service-account JSON with `type:"service_account"`, `project_id`, `private_key` | allowlisted keys only: `type`, `project_id`, `private_key_id`, `private_key`, `client_email`, `client_id`, `auth_uri`, `token_uri`, `auth_provider_x509_cert_url`, `client_x509_cert_url`, `universe_domain`; max 32 KiB |

Credential validation is strict (`unknown fields`, wrong types, whitespace
where disallowed, oversized values rejected; errors never echo secret values
or raw JSON). The broker encrypts the canonical secret JSON with the shared
`secrets.Sealer` (AES-256-GCM with the worker master key under `PWNIX_DATA_DIR`)
and stores only ciphertext in `cloud_credentials.secret_encrypted`; the
database column has no plaintext copy and the encrypted blob is omitted from
JSON serialization. Masked listings return only credential metadata plus
`secret_set:true` and `secret_masked:"****"`. Revocation is idempotent,
preserves `revoked_at`, and revoked credentials fail closed in both
`PreviewScope` and `ResolveLease` (there is no un-revoke API in M7).

## Preview vs resolve/use, approvals, and audit

**Preview** (`Broker.PreviewScope`) validates engagement ownership, enabled
account, provider match, region allowlist, active credential metadata and
secret presence, credential type for provider, endpoint allowlist/lab-cloud
gates, and rate policy, then returns only the non-secret `ResolvedCloudContext`
(provider, provider account ID, account ref, regions/region, endpoint,
credential ID/type, `secret_set`, `lab_cloud_required`) plus the effective
`RatePolicy`. Preview **never decrypts** the credential and **never writes a
use record**. `toolexec` runs `PreviewScope` before creating a pending
approval; denial paths emit `cloud_scope_denied` / `cloud_credential_denied`
and leave zero decrypts and zero `cloud_credential_uses` rows.

**Approval** preview shows canonical validated args, fixed wrapper argv,
image ref/digest, risk/class/approval class/action key, cloud provider/account
ID/account ref/region/regions/endpoint, `credential_ref`, credential
type/version/timestamp, masked `"****"` markers, effective rate policy, proxy
hosts, and sandbox limits. No secret material appears in the approval JSON,
events, previews, or UI. The canonical approval hash (`approvalhash.Compute`)
binds engagement, run, node, tool, effective resolved policy, canonical args,
final argv, image ref/digest, network mode, provider/provider account ID/
account/region(s)/endpoint, credential ref + version/updated timestamp/type,
purpose (`cloud_tool:<tool>`), effective cloud rate policy, proxy hosts, and
action refs. Changing args, scope, credential version, image/digest, lab policy
or rate policy invalidates the approval. Approvals expire after 15 minutes
(`toolexec.ApprovalTTL`), are single-use, and reject tampered, expired, reused,
wrong-run or wrong-node attempts.

**Resolve/use** (`Broker.ResolveLease`) runs only after the single-use approval
is atomically consumed. It re-validates the full scope with active-credential
checks, decrypts with the backend sealer, builds provider credential/config
files and short-lived lease material (TTL from `credential_ttl_seconds`), and
records exactly one `cloud_credential_uses` row (`credential_id`,
`engagement_id`, `cloud_account_id`, `run_id`, `tool_invocation_id`, `purpose`,
`used_at`). The use row is written before container execution; the
`cloud_credential_used` event is emitted after the container attempt (including
failed attempts, because the lease was consumed). A lease failure keeps the
approval consumed and creates no container. `ValidateLease`/expiry and
`cloud_credential_uses` are covered by security tests. Denied/unapproved paths
never decrypt or record use.

## Approval matrix, strict schemas, and fixed argv

All cloud manifests are strict JSON Schema (`additionalProperties:false`);
tool arguments can never select account/provider/endpoint/profile/flags/image
or arbitrary argv. `credential_ref` and `cloud_account_id` are ID strings only;
raw key material is rejected and redacted. Fixed-argv builders are registered
through the M6 registry and wrappers validate/translate the fixed cloud context
prefix `--provider <p> --account-id <provider-account-id> --account-ref
<cloud_account_id> --region <r> --endpoint <e> --profile pwnix-cloud
--output=json`.

| Manifest | Class / risk / approval | Network & lab | Roles | Image / timeout / max output | Exact input surface | License |
|---|---|---|---|---|---|---|
| `prowler_scan` | `cloud` / `medium` / `cloud_read` | `cloud`; no lab-cloud | recon, analyst, exploit, verifier | `pwnix-cloud-tools:local`; 1800s; 1 MiB | required `cloud_account_id`, `credential_ref`; optional `services[]` (max 30, curated 30-service enum), `checks[]` (max 50, `^[a-z0-9_-]{1,64}$`, no leading hyphen), `severity` enum (`critical/high/medium/low/informational`), `region` (strict AWS/Azure region pattern), `timeout_s` 1..1800 | Apache-2.0 |
| `scoutsuite_scan` | `cloud` / `medium` / `cloud_read` | `cloud`; no lab-cloud | recon, analyst, exploit, verifier | separate `pwnix-cloud-scoutsuite:local`; 1800s; 1 MiB | required `cloud_account_id`, `credential_ref`; optional `region` (strict pattern), `timeout_s` 1..1800; writes reports under `/work/out` (collected-file parser) | GPL-2.0-only |
| `pacu_action` | `cloud` / `medium` default (`high` for mutating) / `cloud_read` default (`cloud_write` for mutating) | reads: `cloud`, no lab-cloud; mutating actions resolve `cloud_lab`, `lab-cloud`, `lab_only:true` | exploit | `pwnix-cloud-tools:local`; 900s; 512 KiB | required `cloud_account_id`, `credential_ref`, `action`; optional `region`, `timeout_s` 1..900; action enum below; fixed argv `--module <module> --session pwnix-cloud` after context flags | BSD-3-Clause |
| `stratus_run` | `cloud` / `high` / `cloud_write` | `cloud_lab`; `lab-cloud`; `lab_only:true` | exploit | `pwnix-cloud-tools:local`; 900s; 512 KiB | required `cloud_account_id`, `credential_ref`, `technique_id`; optional `region`, `timeout_s` 1..900; fixed `--technique <id> --detonate --cleanup`; provider of technique must match account provider | Apache-2.0 |
| `cloud_enum_scan` | `cloud_osint` / `medium` / `cloud_read` | `research`; CloudOSINT guard principal; credential-free | recon, analyst | `pwnix-cloud-tools:local`; 300s; 512 KiB | required `keyword` matching `^[a-z0-9][a-z0-9-]{1,62}$`; optional `timeout_s` 1..300; no credential/account/region fields | MIT |

Pacu action allowlist (11 actions):

- **Read-only (`cloud_read`, `medium`) — 8:** `whoami`, `list_services`,
  `enum_iam`, `enum_s3`, `enum_ec2`, `enum_lambda`, `enum_cloudtrail`,
  `privesc_scan`.
- **Mutating (`cloud_write`, `high`, always step-up approval) — 3:**
  `iam_backdoor_users_keys` (`iam__backdoor_users_keys`),
  `iam_backdoor_assume_role` (`iam__backdoor_assume_role`),
  `lambda_backdoor_new_roles` (`lambda__backdoor_new_roles`). Read actions are
  not lab-only; mutating actions resolve the `lab-cloud` profile and
  `lab_only:true` through `action_policy`, and the executor classifies write
  intent per tool/args (not from a single manifest boolean).

Stratus technique allowlist (12 techniques; all `cloud_write` high,
`lab-cloud` only, detonate + cleanup always requested):

- AWS (6): `aws.credential-access.ec2-steal-instance-credentials`,
  `aws.defense-evasion.cloudtrail-delete`,
  `aws.defense-evasion.cloudtrail-stop`,
  `aws.persistence.iam-create-admin-user`,
  `aws.persistence.iam-create-user-login-profile`,
  `aws.exfiltration.ec2-security-group-open-port-22-ingress`.
- Azure (3): `azure.persistence.create-user-account`,
  `azure.persistence.add-user-to-group`,
  `azure.defense-evasion.delete-webapp`.
- GCP (3): `gcp.persistence.create-admin-service-account`,
  `gcp.persistence.create-service-account-key`,
  `gcp.privilege-escalation.impersonate-service-accounts`.

Endpoints, credential injection and redaction:

- All cloud tool manifests use `sandbox_limits` defaults `512 MiB` memory,
  `0.5` CPU, `256` pids (schema bounds `32..2048`; executor default `256`,
  clamp above `1024` to `1024`; memory `64MiB..4GiB`, CPU `0.05..2.0`).
- Prowler/ScoutSuite/Pacu/Stratus run in `pwnix-cloud-tools:local` or the separate
  `pwnix-cloud-scoutsuite:local`, entrypoint `/usr/local/bin/pwnix-cloud-wait`, fixed
  wrapper argv, uid/gid `65532:65532`, read-only rootfs, `cap-drop ALL`,
  `no-new-privileges`, tmpfs `/run/pwnix-cloud`
  (`rw,noexec,nosuid,size=1m,mode=0700,uid=65532`) and `/tmp`
  (`rw,noexec,nosuid,size=64m`), anonymous writable `/work` volume (removed
  with the container), no published ports/host socket/bind mounts/privileged
  mode. The container joins only the internal per-engagement cloud network
  `pwnix-cloud-<engagement>` with `rtguard` attached under alias `rtguard`.
- Credentials/proxy material are uploaded **only after** `StartContainer`
  using a bounded tar archive (`PutArchiveFiles`) with header uid/gid `65532`
  and mode `0400` for credential/config files or `0444` for read-only data
  (bounded: max 16 files, 256 KiB each, 512 KiB total). After upload a `0400`
  `.ready` marker is added and the waiting entrypoint execs the wrapper. The
  proxy URL is itself injected post-start at `/run/pwnix-cloud/proxy-url` (`0400`)
  so the rtguard proxy credential never appears in container create env/argv.
  Files live only in the tmpfs and disappear with the container; lease buffers
  are zeroed after use.
- Provider credential files/env (non-secret env allowlist enforced): AWS writes
  `/run/pwnix-cloud/credentials` (`[pwnix-cloud]`) and `/run/pwnix-cloud/config`
  (`[profile pwnix-cloud]`), env `AWS_SHARED_CREDENTIALS_FILE`,
  `AWS_CONFIG_FILE`, `AWS_PROFILE=pwnix-cloud`,
  `AWS_EC2_METADATA_DISABLED=true`; Azure writes `/run/pwnix-cloud/credentials`
  and `/run/pwnix-cloud/config` JSON, env `AZURE_CONFIG_DIR=/run/pwnix-cloud`; GCP
  writes `/run/pwnix-cloud/gcp.json` and `/run/pwnix-cloud/config`, env
  `GOOGLE_APPLICATION_CREDENTIALS` and `GOOGLE_CLOUD_PROJECT`.
- Egress guard: provider tools use rtguard principal `cloud_<engagement>` with
  a single scope rule for the resolved endpoint host/IP and port; `cloud_enum`
  uses separate principal `cloud_osint_<engagement>` with the fixed 10-host
  public cloud-storage allowlist (`s3.amazonaws.com`, `*.s3.amazonaws.com`,
  `blob.core.windows.net`, `*.blob.core.windows.net`, `storage.googleapis.com`,
  `*.storage.googleapis.com`, `digitaloceanspaces.com`,
  `*.digitaloceanspaces.com`, `cloudflarestorage.com`,
  `*.cloudflarestorage.com`). The two profiles have isolated secrets and rate
  buckets; cross-profile requests are rejected (407). Cloud tool rate policy
  from global settings is pushed to the guard rate limiter and bound into the
  approval hash.
- Strict parsers registered through the M6 registries: stdout parsers
  `prowler-json`, `scoutsuite-json`, `pacu-json`, `stratus-json`,
  `cloud-enum-json`; file parsers for `/work/out` collected files
  (`prowler_scan`, `scoutsuite_scan`, `pacu_action`, `stratus_run`,
  `cloud_enum_scan`). Bounded 4 MiB input, trailing-content rejection, max 100
  findings/resources, control-character stripping, malformed/oversized output
  returns a bounded sanitized fallback; normalized output is stored as
  untrusted artifacts/events. **M7 baseline does not auto-create case items
  from cloud findings**; engine e2e tests assert untrusted artifacts/events and
  secret scans, while case items remain manual/agent-report driven.
- Redaction (`cloudbroker.Redactor` + per-run executor redactor) replaces known
  exact secret tokens and built-in patterns (complete and truncated open PEM
  private keys, `AKIA...`, Bearer tokens, `aws_secret_access_key`, assignment
  patterns for `client_secret`/`private_key`/`password`/`passwd`/`secret`/
  `token`) with `[REDACTED]`. Redaction runs before persisting tool output,
  collected files, parsed output, errors, invocation args/argv/scope, events,
  artifacts and logs. Tests scan raw SQLite DB + WAL/SHM bytes, events,
  approvals, invocations, artifacts, API logs and responses for sentinel
  secrets and assert none appear.

## lab-cloud mock / LocalStack setup and smoke helper

The repo ships a minimal, optional **lab-cloud mock** (not LocalStack) under
the opt-in `lab-cloud` compose profile:

- Service `lab-cloud` uses digest-pinned
  `alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f`,
  serves `{"service":"pwnix-lab-cloud-mock","ok":true}` via `httpd` on internal
  port `4566` (`expose: ["4566"]`, **no published host ports**), healthchecked
  with `wget`.
- It attaches only to `lab-cloud-net`, declared `internal: true`. It is never
  attached to `control` or `dind-net`, and no default service (including
  `dind`) joins `lab-cloud-net`. Default `docker compose config --services`
  lists only the default services (`dind`, `rtd`, `rtw`); `lab-cloud` appears
  only with `--profile lab-cloud`.
- **LocalStack** is not bundled. If you run a LocalStack or other mock provider
  separately, attach it only to `lab-cloud-net` (or an equivalent isolated
  network), keep it off host/control networks, and configure the double opt-in:
  explicit endpoint allowlist entry (host/IP:port or URL),
  `cloud_settings.lab_cloud_enabled=true`,
  `cloud_settings.allow_insecure_lab_endpoints=true`, deployment
  `PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS=true`, and engagement `lab_profiles`
  containing `lab-cloud`. HTTP/private endpoints are rejected unless **all**
  of those gates are set; never point lab-cloud at production cloud accounts.

`dind` is never attached to `lab-cloud-net` by default. For a live smoke the
script defines and calls the explicit helper:

```sh
attach_lab_cloud_to_dind() {
  # docker network connect --alias lab-cloud "$DIND_CONTAINER" "$LAB_CLOUD_NETWORK"
}
```

Usage:

```sh
# Default (safe): always runs bash -n + compose config checks, then SKIP (exit 0)
scripts/lab-cloud-smoke.sh

# Help text (usage, env vars, helper explanation)
scripts/lab-cloud-smoke.sh --help

# Guarded live mock reachability only (requires running dind container in the
# compose project; starts lab-cloud, attaches dind explicitly, wget from dind,
# disconnects/stops on exit unless PWNIX_KEEP_LAB_CLOUD=1). Never calls cloud APIs.
PWNIX_LAB_CLOUD_LIVE=1 scripts/lab-cloud-smoke.sh

# Guarded live mock + Go dind smokes (secret injection visibility/mode,
# hardened service lifecycle, lab-cloud reachability) via gotool-dind
PWNIX_LAB_CLOUD_LIVE=1 PWNIX_M7_LAB_SMOKE=1 scripts/lab-cloud-smoke.sh
```

Environment variables:

| Variable | Default / effect |
|---|---|
| `PWNIX_LAB_CLOUD_LIVE=1` | Enables live mock smoke; unset prints explicit SKIP and exits 0 after syntax/compose checks. When enabled, missing docker/dind/compose fails nonzero. |
| `PWNIX_M7_LAB_SMOKE=1` | With live enabled, also runs `TestM7LabCloudSmoke` and `TestM7RunnerLiveSmoke` in `gotool-dind`; unset prints SKIP for Go dind smokes. |
| `PWNIX_KEEP_LAB_CLOUD=1` | Keeps lab-cloud running/attached after smoke (trap skips detach/stop). |
| `PWNIX_LAB_CLOUD_PORT` | Port used to build `http://<mock-ip>:<port>` endpoint (default `4566`). The bundled compose mock always listens on 4566; override requires matching mock configuration. |
| `COMPOSE_PROJECT_NAME` | Compose project (script defaults to `pwnix`). |
| `PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS=1` | Deployment-level opt-in required (in addition to cloud settings and engagement profile) before HTTP/private/metadata endpoints can be allowlisted/used. Default false. |
| `PWNIX_TOOLS_BUILD_LIVE=1` | Guarded live dind image build/verification tests (`TestCloudToolsLiveBuild`, `TestM7LabImageLiveBuild`, `TestM7RunnerLiveBuildPrereqs`); unset prints `t.Skip` reason. |
| `PWNIX_M7_LAB_SMOKE=1` | Guarded real-dind smokes (`TestCloudSecretInjectionRealDind`, `TestM7LabCloudSmoke`, `TestM7RunnerLiveSmoke`); unset prints `t.Skip` reason. |
| `PWNIX_LAB_RECONCILE_SECONDS` | Phase 3 lab TTL/reconcile interval, default `60`; `0` disables periodic scheduler (startup maintenance still runs). |
| `PWNIX_LAB_WINE_IMAGE` / `PWNIX_LAB_QEMU_IMAGE` | Optional validated local image ref overrides for lab runners; see [Phase 3 Lab guide](phase3-lab.md). |

Security/troubleshooting: live enablement exports only dummy test credentials
(`AWS_ACCESS_KEY_ID=test`, `AWS_SECRET_ACCESS_KEY=test`,
`AWS_SESSION_TOKEN=test`, `AWS_DEFAULT_REGION=us-east-1`) and the mock
endpoint; the trap disconnects `dind` from `lab-cloud-net` and stops the mock
unless `PWNIX_KEEP_LAB_CLOUD=1`. `PWNIX_LAB_CLOUD_LIVE=1` requires a running `dind`
container in the selected compose project and fails clearly otherwise. The
mock only serves a static root health JSON; reaching it does not validate
provider SDK behavior inside cloud tools.

## Exact verified licenses, versions, and checksums

Base image for both cloud images:
`alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f`.

| Tool (manifest) | Upstream | Version / pin | License | Verified upstream license / source checksums | Verified status |
|---|---|---|---|---|---|
| Prowler (`prowler_scan`) | `prowler-cloud/prowler` | `5.55.0`; uv `0.13.7` musl aarch64 `2d3ec076a0c4c0e8250bb6418c44080828b544f1a3be0b6e46adf9fb6923de45`, x86_64 `287491da03f2a785c70fa75b13e1f849918c2f2b5415fe84876b8214eeb792f9` | Apache-2.0 | source tarball SHA-256 `c9a6a21e46b395b60e3b605ffd9b18bf211ad214ee01510a70a78ce941330645`; LICENSE SHA-256 `a0666bd9911fb4b653372b3721c500fdbd097ed1ca83466adb07e7ae7afb82e0`; deps locked by upstream `uv.lock` via `uv sync --locked` | Built/verified in dind arm64 Task 5 (`pwnix-prowler --version` → `Prowler 5.55.0`); wrapper post-update live rebuild skipped |
| ScoutSuite (`scoutsuite_scan`) | `nccgroup/ScoutSuite` | `5.14.0`; 133 hash-pinned deps; separate image `pwnix-cloud-scoutsuite:local` | GPL-2.0-only | wheel SHA-256 `450f06f55dccadcc447f2c926e5452f97af0f7ebd0a0961545ae40bf35a30e8a`; LICENSE SHA-256 `ead06c5e9b243275923928f60659a759507ab7ce56abebdefbcf6fcd22dba96c`; internal-only, not redistributed | Built/verified in dind arm64 Task 5 (`pwnix-cloud-scoutsuite --help`); wrapper post-update live rebuild skipped |
| Pacu (`pacu_action`) | `RhinoSecurityLabs/pacu` | `1.7.0` (tag `v1.7.0`, commit `65164930718c8c2fe7461dcaaf8de7f8d209178b`); 48 hash-pinned deps | BSD-3-Clause | wheel SHA-256 `9dd3ca62b93210137db9b26329194ee8e3abe577caa2a1717536d5eb3772a054`; LICENSE SHA-256 `00af8974d58dfdca2b81fbcd0f70f20ba1eeacd4682387010590aa0b435888a3` | Built/verified in dind arm64 Task 5 (`pwnix-pacu --version` → `Pacu 1.7.0`); wrapper post-update live rebuild skipped |
| Stratus Red Team (`stratus_run`) | `DataDog/stratus-red-team` | `2.39.0`; linux arm64 binary SHA-256 `44ecf2c4e406c7dbe0e760de1731807cc71acc12a26bfa670bf2596a884faac5`, x86_64 `c353f5d5618a9e833945e1ad6b6bb30f499776c3d5264db2bb9867bc18fabb51` | Apache-2.0 | LICENSE SHA-256 `c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4`; NOTICE SHA-256 `455ab77504bd1c56f58821302e27456f78b039d0e0d3d4562312bca3889351df` | Built/verified in dind arm64 Task 5 (`stratus version` exit 0, `--help` passed; upstream v2.39.0 prints an empty version string due GoReleaser `main.BuildVersion`/`cmd.BuildVersion` mismatch — version proven by pinned tarball SHA-256 and image label); wrapper post-update live rebuild skipped |
| cloud_enum (`cloud_enum_scan`) | `initstring/cloud_enum` | `0.9` commit `21af4f9b0899bebb8f0b6dd4c0839eec33d2bb19`; 7 hash-pinned deps | MIT | source tarball SHA-256 `24b6706145b306a55cc6a3112bf784ee7034605e66e6078e45a0ee514d03cb77`; LICENSE SHA-256 `ce07201090d440496a837a6e5a22a1eb59a83ec7463be8f87a7c19273e395d15` | Built/verified in dind arm64 Task 5 (`pwnix-cloud-enum --help`); wrapper post-update live rebuild skipped |

**Skipped tools:** none. All four tools in `pwnix-cloud-tools:local` and the
optional separate ScoutSuite image were pinned, built and smoke-verified in
dind on linux/arm64. x86_64 pins/checksums are present for uv, Stratus and the
hash-locked Python requirement lists, but no x86_64 image build was run in
this environment. Unknown image refs fail closed.

GPL/internal-only notes: ScoutSuite is **GPL-2.0-only** and lives only in the
separate optional `pwnix-cloud-scoutsuite:local` image, marked internal-only/not
redistributed; never merge it into `pwnix-cloud-tools:local`. The permissive
image (`pwnix-cloud-tools:local`) is also labeled internal-only in build notes.
Stratus Red Team is Apache-2.0 with its upstream NOTICE bundled.

## Tests and no-live-cloud rule

- Default Go tests (`go test ./...`) are 100% offline: fake dind HTTP fixtures,
  in-process `httptest` endpoints, fake cloud broker/guard, fixture parser
  files, and a no-dial transport that asserts zero outbound HTTP calls. No real
  AWS/Azure/GCP credentials, endpoints, provider API calls or live provider
  network access are used. `internal/engine/m7_e2e_test.go` exercises account +
  credential → `PreviewScope` (no decrypt/use) → approval preview/consume →
  `ResolveLease`/use row → post-start archive injection → wrapper argv → strict
  parser → untrusted artifacts/events with raw DB/WAL/SHM/artifact/event/log
  secret scans; `internal/cloudbroker/m7_security_test.go`,
  `internal/toolexec/m7_security_test.go`,
  `internal/sandbox/m7_hardening_test.go`, `internal/rtguard/m7_security_test.go`
  and `internal/api/m7_security_test.go` cover scope bypass, approval
  tamper/expiry/reuse/step-up, container hardening and injection ordering,
  guard profile isolation, API authz/log redaction and license metadata.
- Live checks are env-gated and print explicit `t.Skip("reason: ...")` when
  unset; a skipped check is never reported as a pass:
  - `PWNIX_TOOLS_BUILD_LIVE=1`: `go test ./internal/sandbox -run TestCloudToolsLiveBuild -count=1 -v`
    (requires `gotool-dind` / reachable dind; rebuilds and smokes both cloud
    images).
  - `PWNIX_M7_LAB_SMOKE=1`: `TestCloudSecretInjectionRealDind` (post-start secret
    file visibility/mode 0400, container/volume cleanup) and
    `TestM7LabCloudSmoke` (lab-cloud mock reachability inside dind, wired via
    `scripts/lab-cloud-smoke.sh`).
  - `PWNIX_LAB_CLOUD_LIVE=1` / `PWNIX_KEEP_LAB_CLOUD=1`: live lab-cloud mock smoke
    in `scripts/lab-cloud-smoke.sh`.
- Credential scopes: `ScopePreview` carries `read_only` and `allowed_actions`;
  read-only scopes deny `Write:true` at `PreviewScope`, `ResolveLease` and
  `Materialize` before any decrypt/use/approval. Mutating cloud tool intents
  (`pacu_action` mutating actions, `stratus_run`) fail closed for read-only
  credentials before sandbox execution.
- Resource cleanup provider: `HTTPProviderClient` is a loopback-only fake
  provider used by tests; production cloud provider cleanup has no
  authenticated AWS/Azure/GCP API implementation and fails closed unless an
  explicit authenticated `ProviderClient` is wired. `ListTaggedOrphan` is
  metadata-only (no decrypt/secret_uses) and works with read-only scopes.
- M7 Task 12 did not execute live cloud/provider builds or smokes: they were
  skipped with `PWNIX_TOOLS_BUILD_LIVE`/`PWNIX_M7_LAB_SMOKE`/`PWNIX_LAB_CLOUD_LIVE`
  unset (exact skip output is recorded in the Task 12 report and verification
  block below). Task 5 historically passed the live arm64 dind build and
  hardened smoke for both cloud images before the Task 4 wrapper update. No
  live cloud provider call was made at any point.

## Troubleshooting

| Symptom / error | Likely cause | Fix |
|---|---|---|
| `cloud credential unavailable` / `cloud_credential_denied` / 404 on credential | Credential revoked, wrong engagement, disabled account, provider/type mismatch, empty secret, or missing `credential_ref` (stored credentials have no expiry; only the resolved lease has a TTL). Responses never reveal which secret detail is wrong. | Check masked credential list `status`/`credential_type`/`cloud_account_id`, account `enabled` and `provider`, engagement `cloud_enabled`, and re-create/revoke credentials as needed. Inspect audit events `cloud_credential_denied` (reason codes only). |
| `cloud endpoint denied` / `cloud_endpoint_denied` | Endpoint host not in provider allowlist, explicit empty provider allowlist, invalid scheme/path/userinfo, non-public/HTTP endpoint without all lab-cloud opt-ins, or numeric host alias (`127.1`, `0x7f.1`, `0177.0.0.1`). | Add exact host/wildcard to `endpoint_allowlist`; use HTTPS public endpoint unless intentionally in isolated lab-cloud with `PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS=1` + global flags + explicit allowlist + engagement `lab-cloud`. Remember saved empty list denies all; omit provider key to use defaults. |
| `cloud_image_unavailable` / `ensure cloud tool image` / `no lazy builder registered` | Image absent and not registered, dind unavailable, or image skipped/unknown. | Use only `pwnix-cloud-tools:local` / `pwnix-cloud-scoutsuite:local`; ensure dind is reachable from rtw; run guarded live build/smoke to rebuild. For the post-Task-4 wrapper mismatch, rebuild both cloud images before live execution. |
| `lab_cloud_profile_required` / `lab_cloud_disabled` / `lab_profile_not_enabled_globally` | Pacu mutating action or Stratus called without full double opt-in; HTTP endpoint missing deployment flag; global lab settings missing `lab-cloud`. | Set global `lab_settings.allowed_lab_profiles` to include `lab-cloud` via Settings → Lab (confirm), set `cloud_settings.lab_cloud_enabled=true`, engagement policy `cloud_enabled=true` and `lab_profiles` includes `lab-cloud`; for app-access set the full opt-in set at Settings → Cloud. |
| `rate_limit` validation error, 429 from guard, or approval invalid after editing settings | `cloud_rate_limit_json` bounds: rpm 1..600, burst 1..100, max_concurrent 1..16; changing effective rate policy is bound into the approval hash so existing pending approvals become invalid. | Save valid values, restart/retry invocation to get a fresh approval preview; rate policy is also enforced per engagement/principal by rtguard (`cloud_` vs `cloud_osint_` buckets are isolated). |
| `cloud_scope_denied` / endpoint `http://` rejected | Request used an unallowlisted/private/metadata endpoint, wrong provider/account/region, or engagement policy lacks `cloud_enabled`/tool allowlist. | Check `allowed_packs_tools`, engagement cloud opt-in, account region list, explicit endpoint allowlist, and events (`reason` field). Tool args cannot override account/provider/endpoint. |
| `scripts/lab-cloud-smoke.sh` fails with `PWNIX_LAB_CLOUD_LIVE=1` | Docker/compose unavailable, no running dind container in the project, or dind cannot reach `http://<mock-ip>:4566/`. | Start the stack/dind first, ensure `COMPOSE_PROJECT_NAME` matches, verify `lab-cloud-net` internal network and attach helper; rerun without `PWNIX_LAB_CLOUD_LIVE=1` for syntax/compose-only checks. |
| `lab-cloud` mock responds on host? | Expected: it intentionally publishes no ports and joins only internal `lab-cloud-net`; access is only from containers explicitly attached (dind via helper, cloud tool containers via rtguard). | Do not publish ports; use the explicit helper/script. |

## Verification record

Historical Task 5 live dind build (linux/arm64; `gotool-dind`,
`COMPOSE_PROJECT_NAME=pwnix`, `PWNIX_TOOLS_BUILD_LIVE=1`):

```
--- PASS: TestCloudToolsLiveBuild (294.99s)
    --- PASS: TestCloudToolsLiveBuild/scoutsuite (285.57s)
```

Task 12 final Docker-only verification (from worktree, shared cached
`pwnix` project volumes; no stack services were restarted):

```
COMPOSE_PROJECT_NAME=pwnix docker compose run --rm gotool sh -c \
  'go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && go build ./...'
```

Exit 0: every package `ok` (`internal/kbtools [no test files]`),
`go vet ./...`, `go build ./...`, and `test -z "$(gofmt -l .)"` pass. The
tightened docs-contract checks in `internal/api/m7_security_test.go` assert
both guides exist, each verified tool/license pair appears on the same
line/table row, skipped tools and exact skip-reason phrases are present, and
required env/helper strings are documented (no conditional skip).

```
COMPOSE_PROJECT_NAME=pwnix docker compose run --rm web sh -c 'npm test && npm run build'
```

Exit 0: Node tests `126/126` pass (`fail 0`, `skipped 0`); Next.js 15.5.31
static export succeeded with 38 pages including EN/VI
`/settings/cloud` and `/settings/lab`; `web/tsconfig.json` and
`web/next-env.d.ts` restored, `web/tsconfig.tsbuildinfo`/`web/out`/`web/.next`
removed.

```
docker compose --profile lab-cloud config >/dev/null                  # exit 0
bash -n scripts/lab-cloud-smoke.sh                                     # exit 0
PWNIX_LAB_CLOUD_LIVE= scripts/lab-cloud-smoke.sh                          # exit 0
```

Default script output:

```
[lab-cloud-smoke] PASS: compose config valid (--profile lab-cloud)
[lab-cloud-smoke] SKIP: PWNIX_LAB_CLOUD_LIVE not set; live lab-cloud smoke skipped (syntax/compose checks ran)
```

Guarded live envs `PWNIX_TOOLS_BUILD_LIVE=1`, `PWNIX_M7_LAB_SMOKE=1`,
`PWNIX_LAB_CLOUD_LIVE=1` were **not executed** in Task 12; the unset Go tests
printed explicit skips (exact text in the
[Phase 3 Lab guide](phase3-lab.md#verification-record)):

```
reason: PWNIX_M7_LAB_SMOKE not set; real dind cloud secret injection smoke skipped
reason: PWNIX_TOOLS_BUILD_LIVE not set; live dind build of pwnix-cloud-tools:local and pwnix-cloud-scoutsuite:local skipped
reason: PWNIX_M7_LAB_SMOKE not set; live lab-cloud dind smoke skipped
```

No live cloud/provider call, no live lab-cloud mock smoke, and no live image
rebuild was performed. Optional `docker compose build rtd rtw` was not run
(docs/test-only change; runtime images unchanged). Read-only dind inspection
verified the five canonical images present; the cloud images' old wrappers
are noted in "Shipped scope, images, and skip policy" above. Browser evidence
from Tasks 10/11 is static-export + mocked-API Playwright screenshots under
the SDD `browser/` directory (EN/VI Cloud/Lab flows, 0 console errors; no live
browser tool attached). Worktree build artifacts/config changes were restored;
one-off `--rm` containers exited; the shared stack was not disturbed.
