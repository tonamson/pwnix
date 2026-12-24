# Deployment Boundaries

Pwnix is designed for, tested for, and supported **only** as a
**single-operator** deployment: one trusted operator running the stack on
infrastructure they control. This document states that boundary explicitly so
there is no ambiguity about what the production mode does and does not provide.

## The single-operator model

There is exactly one trust principal: the operator. The operator holds the
master key, the auth token, and host/root access to the machine running the
stack. Everything the API exposes is available to whoever holds the token —
there is no notion of distinct users with distinct rights.

Concretely, Pwnix **does not** implement:

- **RBAC / authorization tiers** — no roles, no per-endpoint permissions. The
  operator token is all-or-nothing.
- **Multi-factor authentication (MFA)** — the token is a single bearer secret.
- **Tenant isolation** — there is one data directory, one database, one set of
  evidence/artifacts. There is no separation between "accounts" or "orgs".
- **User management / audit-by-identity** — audit logs record what happened,
  not which of several users did it, because there is only one operator.

These are **not missing features to be worked around** — they are outside the
supported model. Do not build shared/multi-tenant services on top of Pwnix.

## Multi-operator is unsupported

Running Pwnix as a shared service for multiple operators is **explicitly
unsupported**. If several people share one token:

- They share full control, including key rotation and evidence deletion.
- Audit trails cannot attribute actions to individuals.
- There is no blast-radius containment between them.

If you need multiple operators, run **separate, isolated Pwnix installations**,
one per operator, each with its own host, data directory, and keys.

## Production mode acknowledgement

Production mode requires the operator to **acknowledge** the single-operator
boundary and to have terminated TLS in front of the stack. Set:

```bash
PWNIX_DEPLOYMENT_MODE=production
PWNIX_SINGLE_OPERATOR_ACK=1
```

`PWNIX_SINGLE_OPERATOR_ACK=1` is a required, explicit acknowledgement that you
understand and accept the single-operator model above. The daemon refuses to
start in production mode without it (verified by
`scripts/ops-config-check.sh`). TLS termination is signalled separately with
`PWNIX_TLS_TERMINATED=1`; the API binds loopback-only and expects a trusted
reverse proxy to terminate TLS.

## Network boundary

- Host port bindings are loopback-only (`127.0.0.1`), by design. Expose the
  stack to a network only through a reverse proxy you control.
- The deliberately vulnerable lab targets must **never** be exposed to an
  untrusted network or the public internet; tear them down after validation.

## Related

- [Security disclosure policy](security-disclosure.md)
- [Security model](security-model.md)
- [Operator runbook](operator-runbook.md)
- [Offline / air-gapped operation](offline-airgap.md)
