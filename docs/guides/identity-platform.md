# Pwnix M10 — Identity Platform Guide

## Assigned target
M10 has no lab target mode and no deployed lab infrastructure; every execution targets an explicitly assigned target.

Identity targets use only `assigned_sandbox` mode with fields: provider_kind (entra|okta|google), tenant_id, endpoint (HTTPS inside allowed_hosts), allowed_hosts, credential_ref (vault credential owned by the engagement), assigned_by and authorization_note. Tenant mismatch, host outside allowlist, userinfo/query/fragment or missing assignment fails closed before approval.

## Credentials, approvals and cleanup
Credentials are resolved from the U1 vault and staged as restricted files; tokens are written only to `/work/secret-out/token` and sealed via CredentialSink. Mutations require approval and run idempotent cleanup with attestation. Read-only actions are the default.

## Skips
`roadtools_dump`, `azurehound_collect`, `aadinternals_action`, `graphrunner_action` are documented skips (not pinned/licensed).

## Permanent non-goals
ICS/OT (ATT&CK for ICS) and IoT are permanently out of scope: no tooling, lab, profile, manifest or ATT&CK mapping is planned or implemented.
