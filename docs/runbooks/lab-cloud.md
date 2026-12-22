# Lab-Cloud Runbook (Pinned LocalStack + Vault-Backed Broker)

This runbook covers the optional isolated `lab-cloud` profile introduced for
V2 U3. It is **lab-only**, publishes no host ports, attaches only to the
internal `lab-cloud-net` bridge, and never uses production cloud accounts.

## Components

- `lab-cloud` (M7 mock): digest-pinned `alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f`
  serving a static health JSON on port 4566.
- `lab-cloud-localstack` (V2 U3): digest-pinned
  `localstack/localstack:4.0.3@sha256:17c2f79ca4e1f804eb912291a19713d4134806325ef0d21d4c1053161dfa72d0`
  with S3/IAM/STS/EC2/CloudTrail services enabled, region `us-east-1`
  (`PWNIX_LAB_CLOUD_REGION`), internal port 4566 only. Runs as non-root
  uid/gid `1000:1000` (image `localstack` user), `cap_drop: ALL`,
  `security_opt: no-new-privileges:true`, with memory/CPU/PID limits.
- `lab-cloud-net`: `internal: true`, subnet
  `PWNIX_LAB_CLOUD_SUBNET` (default `172.34.10.0/24`).

## Scripts

```sh
# Start LocalStack (stays on internal lab-cloud-net, no host ports)
scripts/pwnix-lab-cloud.sh up

# Show status and assert no published ports
scripts/pwnix-lab-cloud.sh status

# Full gated smoke: mock reachability + LocalStack seeding (S3 bucket
# pwnix-lab-smoke, IAM user pwnix-lab-smoke via awslocal) + Go vault
# materialization smoke (PWNIX_M7_LAB_SMOKE defaults to 1 for this subcommand;
# real provider cleanup APIs are unsupported and fail closed)
scripts/pwnix-lab-cloud.sh smoke

# Stop and detach any optional dind attach
scripts/pwnix-lab-cloud.sh down

# Explicit lab-only dind attach helper (off by default)
PWNIX_LAB_CLOUD_ATTACH_DIND=1 scripts/pwnix-lab-cloud.sh up
```

`scripts/lab-cloud-smoke.sh` always runs syntax and compose config checks.
Live execution is double-gated:

- `PWNIX_LAB_CLOUD_LIVE=1` enables the live mock reachability smoke.
- `PWNIX_LAB_CLOUD_LOCALSTACK=1` additionally starts and seeds LocalStack and
  runs `TestCloudLabLiveSmoke` (LocalStack health + vault-backed broker
  materialization against the allowlisted lab endpoint) when
  `PWNIX_M7_LAB_SMOKE=1`. `scripts/pwnix-lab-cloud.sh smoke` sets
  `PWNIX_M7_LAB_SMOKE=1` by default.
- `PWNIX_KEEP_LAB_CLOUD=1` keeps containers attached/running; otherwise the
  trap detaches dind and stops lab-cloud services.

When live flags are unset the script prints explicit `SKIP` reasons and exits 0.
When enabled and Docker/dind/compose are unavailable it fails clearly.

## Required Cloud Gates for Lab Endpoints

The broker accepts an HTTP/private/mock endpoint (`cloud_endpoint` topology
attribute) only when **all** gates are set:

1. Engagement `environment=lab`.
2. `cloud_settings.lab_cloud_enabled=true` and
   `cloud_settings.allow_insecure_lab_endpoints=true`.
3. Deployment `PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS=true`.
4. Explicit `endpoint_allowlist` entry for the endpoint host/IP:port.
5. Engagement policy `lab_profiles` includes `lab-cloud`.
6. Topology `cloud_resource` asset declares `provider`, `account_id`,
   `regions`, and `cloud_endpoint` for the engagement.

Credentials are stored only in U1 vault (`credentials.kind=cloud`) with
`cloud_account_scopes`; no plaintext appears in argv/env/events/logs/artifacts.
Materialization records `secret_uses` and `cloud_credential_used` audit events.
Read-only scopes fail closed for write preview/lease/materialize and mutating
cloud tools (`stratus_run`, mutating `pacu_action` actions); read-write scopes
require `cloud_write` shared approval bound to engagement/run/node and the
effective lab policy. Mandatory cleanup actions require a read-write scope and
delete only resources tagged `rt-engagement=<engagement>` (or recorded created
for the engagement), verifying absence and returning
`{provider,account,checked,deleted,failed,verified_at}`. Cleanup uses an
explicit `ProviderClient`: production has no authenticated AWS/Azure/GCP
cleanup API and fails closed, while `HTTPProviderClient` is a loopback-only
fake-provider client for tests. `ListTaggedOrphan` is metadata-only and does
not decrypt credentials or record `secret_uses`.

## Cleanup and Attestation

`CleanupExecutor` implements `CleanupKindCloudResource` and is registered in the
U1 cleanup orchestrator. It retries once via the orchestrator (2 attempts),
marks the action failed and emits `cleanup_failed` on persistent failure,
updates `cloud_resources.status=deleted`, and creates a result artifact with
the redacted attestation JSON. The format is shared for future OAST resource
cleanup but no host ports or OAST callback exposure are added by U3.

## Skips / Limitations

- LocalStack live smoke is skipped unless
  `PWNIX_LAB_CLOUD_LIVE=1 PWNIX_LAB_CLOUD_LOCALSTACK=1` (`PWNIX_M7_LAB_SMOKE=1`
  for the Go test, defaulted by `scripts/pwnix-lab-cloud.sh smoke`); normal
  tests use httptest fake providers and never dial live cloud/provider
  networks.
- The Go live test validates LocalStack health and broker materialization
  only; tagged cleanup attestation is covered by unit tests with an injected
  fake provider. No real provider cleanup API is claimed.
- No host Docker socket or host path is mounted by lab-cloud services; do not
  add host port publications.

## Operator teardown, kill-switch, rotation and escalation (no secrets)

All commands below use metadata/credential IDs only; never paste cloud keys
into shell history, tickets, logs or chat. Export the API token through your
normal secret-handling mechanism (for example an env var read from a secret
store), not inline in the command line:

```sh
export PWNIX_TOKEN=...            # operator-provided rtd API bearer token
API=http://127.0.0.1:8787
```

### Teardown / kill-switch

```sh
# Emergency stop of only the lab-cloud compose services (never a global compose down)
scripts/pwnix-lab-cloud.sh kill-switch

# Normal teardown (also detaches dind if this script attached it)
scripts/pwnix-lab-cloud.sh down

# Verify no lab-cloud containers/ports remain and no host bind mounts exist
docker compose --profile lab-cloud ps -a || true
docker ps --format '{{.Names}} {{.Ports}}' | grep -E 'lab-cloud|localstack' || true
```

The kill-switch stops/removes only `lab-cloud-localstack` (or
`PWNIX_LAB_CLOUD_SERVICE`) and disconnects dind from `lab-cloud-net` if it was
attached; the VM volume/state is not used (LocalStack runs `PERSISTENCE=0`).
If an operator manually attached a container, remove the attachment:
`docker network disconnect "${COMPOSE_PROJECT_NAME:-pwnix}_lab-cloud-net" <container>`.
No host ports are published and no host paths/socket are mounted by these
services; `scripts/lab-cloud-smoke.sh` asserts both on live runs.

### Credential revocation and rotation

```sh
ENG=eng-lab

# 1) List masked cloud credentials (credential_ref IDs only; secret_masked=****)
curl -fsS -H "Authorization: Bearer $PWNIX_TOKEN" \
  "$API/api/v1/engagements/$ENG/cloud/credentials"

# 2) Revoke a compromised/old credential immediately (vault status revoked)
curl -fsS -X POST -H "Authorization: Bearer $PWNIX_TOKEN" \
  "$API/api/v1/engagements/$ENG/cloud/credentials/<credential_ref>/revoke"

# 3) Rotate: create a replacement credential through the vault-backed API
#    using your secret manager to build the JSON body without echoing secrets,
#    then update engagement/operator references to the new credential_ref.
#    (Any old credential_ref fails closed immediately after revoke.)
```

Broker-level rotation (`Broker.Rotate`/`RotateWithSecret`) bumps the credential
version/updated_at and invalidates approvals bound to the old version; it is
exercised by the security tests. Revoking a credential makes all subsequent
broker preview/materialize/cleanup calls fail closed
(`ErrCloudScopeDenied`/credential unavailable) before decrypt or use.

### Credential compromise response

1. **Contain:** revoke the affected `credential_ref` using the route above (or
   `POST /api/v1/credentials/{id}/revoke` for the U1 vault record). If the lab
   is suspect, run `scripts/pwnix-lab-cloud.sh kill-switch` to stop LocalStack
   and detach dind.
2. **Rotate at the provider/IdP:** the operator rotates the real
   key/secret/token or disables the temporary lab principal out-of-band. Do
   not reuse lab dummy credentials outside the isolated lab.
3. **Audit evidence:** inspect `GET /api/v1/logs/events` (kinds
   `cloud_credential_used`, `server_authenticated` etc.) and the SQLite
   `secret_uses` table filtered by `credential_id` to see when the ref was
   resolved. Secrets are not stored in events/attestations, only redacted
   metadata.
4. **Reprovision:** create a new credential_ref, update any engagement
   topology/scope metadata if the provider account/region changed, and rerun
   the gated smoke only after confirming the replacement is read-only or
   scoped as intended.
5. **Report:** record credential_ref ID, engagement ID, timestamps, revoked
   status and affected runs — never the raw secret.

### Cleanup failure escalation

Cloud cleanup deletes only resources tagged `rt-engagement=<engagement>` (or
recorded created/orphaned for the engagement), verifies absence and returns a
redacted attestation artifact. If an action fails, `cleanup_failed` is emitted
with `escalation:true` and the run attestation shows `all_done:false`.

```sh
RUN=run-1
curl -fsS -H "Authorization: Bearer $PWNIX_TOKEN" \
  "$API/api/v1/runs/$RUN/cleanup"
curl -fsS -H "Authorization: Bearer $PWNIX_TOKEN" \
  "$API/api/v1/runs/$RUN/cleanup-actions"

# Kill-switch/idempotent re-run: trigger run stop/cleanup again only after
# understanding the failure; never fake-verify a failed action.
curl -fsS -X POST -H "Authorization: Bearer $PWNIX_TOKEN" \
  "$API/api/v1/runs/$RUN/stop"
```

Escalation checklist: capture `cleanup_actions.id`, `kind`, `target_ref`,
`status`, redacted attestation error and run ID; check for untagged/untracked
or other-engagement resource refusal (fail-closed by design); verify no tagged
provider resources remain out-of-band (LocalStack console/API is loopback
only on `lab-cloud-net`); production has no authenticated cloud cleanup client
and fails closed — never claim provider deletion succeeded without evidence.
