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
