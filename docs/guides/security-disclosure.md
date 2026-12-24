# Security Disclosure Policy

Pwnix is offensive-security tooling operated by a single operator. We take
vulnerabilities in Pwnix itself seriously and welcome private, good-faith
reports. This is a **coordinated disclosure policy**, not a paid bug-bounty
program — we do not offer monetary rewards.

## Private reporting channel

Report privately. **Do not open a public issue, PR, or discussion for a
suspected vulnerability**, and do not disclose it publicly before a fix is
available.

- Email the maintainer's security contact listed in the repository metadata
  (`SECURITY.md` / repository owner), with subject prefix `[pwnix-security]`.
- Encrypt sensitive details with the maintainer's public key when provided.
- If you have no contact address, use GitHub's **private vulnerability
  reporting** on the repository (Security → Report a vulnerability).

Include: affected version/commit, a minimal reproduction, impact, and any logs
or PoC — but **never include operator secrets** (master key, auth token,
passphrases, `.env` contents) in a report.

## Scope

**In scope** — the Pwnix software itself:

- The `rtd` daemon and `rtw` worker, their HTTP API, auth and session handling.
- The `pwnixops` operator CLI and the ops scripts in `scripts/`.
- Sandbox/isolation boundaries, secret handling, backup/restore and key
  rotation, evidence custody and integrity.
- The single-operator deployment model and offline/air-gapped install flow.

**Out of scope:**

- The deliberately vulnerable lab targets (`lab`, `lab-webgoat`,
  `lab-wrongsecrets`, OWASP targets, etc.) — they are vulnerable by design.
- Findings that require already having the operator master key, root on the
  host, or physical access.
- Results of running Pwnix against third-party or unauthorized targets. Pwnix
  is for authorized security testing only; misuse is the operator's
  responsibility, not a vulnerability in Pwnix.
- Volumetric/DoS testing against shared infrastructure.

## Safe harbor

We will not pursue or support legal action against researchers who, in good
faith:

- Report privately through the channel above and give us reasonable time to
  fix before any public disclosure.
- Only test against their own installation; do not access, modify, or exfiltrate
  other people's data.
- Avoid privacy violations, service degradation, and destruction of data.

Activity consistent with this policy is considered authorized. If in doubt
about whether a test is in scope, ask first.

## Response targets

Best-effort targets for a single-maintainer project (not contractual SLAs):

| Stage | Target |
|-------|--------|
| Acknowledge receipt | within 3 business days |
| Initial assessment / triage | within 10 business days |
| Fix or mitigation for high/critical | as soon as practical; we coordinate a timeline with the reporter |
| Public disclosure | coordinated with the reporter after a fix ships |

We will keep you updated on progress and credit you in the release notes unless
you prefer to remain anonymous.

## Related

- [Deployment boundaries](deployment-boundaries.md) — single-operator model.
- [Incident safety SOP](incident-safety-sop.md) — operational incident handling.
- [Offline / air-gapped operation](offline-airgap.md).
