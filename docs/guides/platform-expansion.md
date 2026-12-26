# Pwnix M10 — Platform Expansion Guide

## Assigned target model
M10 has no lab target mode and no deployed lab infrastructure; every execution targets an explicitly assigned target.

Only target mode `assigned_sandbox` exists. The four workstreams are mobile (assigned device + provided app artifact), identity (assigned tenant target), kubernetes (assigned cluster target) and endpoint (assigned Linux host; macOS static artifact only). Every target is an operator-assigned platform target row with explicit authorization note, allowlists/fingerprints and a vault credential reference; no secret is stored in args, logs or reports.

## Measurement
Coverage is measured per platform with honest statuses executable/mapped/skipped/excluded/unmapped from the pinned ATT&CK snapshot denominator; mapped never counts as covered and skipped never becomes executable.

## Images and skips
- `pwnix-tools-identity:local`, `pwnix-tools-k8s:local`, `pwnix-tools-endpoint:local`, plus reused V4 mobile images and `pwnix-intel-tools:local`.
- Documented skips are recorded in `internal/attcoverage` and listed in the platform guides (no manifest exists for a skipped tool).

## Permanent non-goals
ICS/OT (ATT&CK for ICS) and IoT are permanently out of scope: no tooling, lab, profile, manifest or ATT&CK mapping is planned or implemented.

## Safety rules
Approval and step-up gates, scope allowlists, rate caps/backoff, redaction, bounded secret transport through `/work/secret-out` and CredentialSink, cleanup and attestation apply to every workstream.

## Verification
```sh
docker compose run --rm gotool sh -c 'go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && go build ./...'
docker compose run --rm web sh -c 'npm test && npm run build'
```
