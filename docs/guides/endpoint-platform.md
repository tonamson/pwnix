# Pwnix M10 — Endpoint Platform Guide

## Assigned target
M10 has no lab target mode and no deployed lab infrastructure; every execution targets an explicitly assigned target.

Linux endpoint targets use only `assigned_sandbox` mode with fields: endpoint (host:port or ssh://host:port), allowed_hosts, host_key_fingerprint (pinned SHA-256 host key), credential_ref (vault SSH key), assigned_by and authorization_note. Pinned known_hosts is staged read-only; SSH uses batch mode and fixed argv. macOS is static Mach-O/plist artifact analysis only.

## Credentials, approvals and cleanup
SSH key is staged at `/work/creds/id_ed25519` (0400). Fixed commands only (system_info/users/suid/capabilities/cron/services/network/linpeas/lsof/pspy); pspy deletes `/tmp/pspy64` in finally with attestation. No arbitrary remote command, no host command execution.

## Skips
`macos_dynamic` is a documented skip (static analysis only; the operator host is never a target).

## Permanent non-goals
ICS/OT (ATT&CK for ICS) and IoT are permanently out of scope: no tooling, lab, profile, manifest or ATT&CK mapping is planned or implemented.
