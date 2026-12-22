# Zero-day research guide

This guide covers the V2 U5 zero-day research capability. Execution always
stays inside dind/QEMU sandboxes; untrusted source, analyzer, fuzzer, crash and
OAST interaction content is sanitized, bounded, redacted and treated as
untrusted data. Missing tools/images/config fail closed with explicit
`research_tool_unavailable` events and never fake success.

## Self-hosted OAST (interactsh) and callback routing policy

The OAST adapter runs a self-hosted interactsh listener only inside dind on the
dedicated internal `oast-net` network (bridge, `Internal: true`, no masquerade
or gateway). Only the poller and explicitly attached lab replicas can reach it.

### Configuration

| Environment variable | Default | Validation |
|---|---|---|
| `PWNIX_RESEARCH_ENABLE_OAST` | `false` | boolean; must be true to create sessions |
| `PWNIX_INTERACTSH_IMAGE` | empty (unavailable) | pinned image ref (explicit tag or `@sha256:<64 lowercase hex>`, never `:latest`); lazily probed via `ToolAvailability.Require` |
| `PWNIX_OAST_DOMAIN` | empty (unavailable) | operator-owned lowercase FQDN `ValidateOASTDomain`: labels 1..63, total <=253, no scheme/path/port/wildcard/IP literal, no `localhost`, private/link-local/metadata hosts or `.local`/`.internal` suffixes |
| `PWNIX_OAST_CALLBACK_MODE` | `operator_tunnel` | only supported value is `operator_tunnel` |
| `PWNIX_OAST_POLL_INTERVAL` | `5s` | positive duration, `1s..5m` (bounded polling cadence) |
| `PWNIX_OAST_TTL` | `60m` | positive duration, `1s..4h`; per-session TTL defaults to 3600s and is clamped to max 14400s |

If OAST is enabled but the domain, callback mode, image or sandbox runner is
missing/invalid, session creation fails closed with `ErrOASTNotConfigured` /
`ErrToolUnavailable`, appends a `research_tool_unavailable` event, and starts no
listener container. The adapter also requires the shared `oast_listener`
policy/step-up approval (`research_action` kind, default high risk/step-up,
lab campaign `auto_allow` rules allowed), consumes the `actions` + `sessions`
caps before container creation, seals the per-session auth token with
`secrets.Sealer` and stores it only in `oast_sessions.token_encrypted` (never
returned/logged/evented/artifacted).

### Callback routing: explicit operator tunnel only

- **U5 code, compose and runtime specs never publish host ports** for the
  interactsh listener. Container specs carry zero `PortBindings`/`ExposedPorts`.
- External callbacks require **operator-owned wildcard DNS**
  `*.<PWNIX_OAST_DOMAIN>` (for example `*.oast.example.com`) pointing at the
  operator ingress/tunnel endpoint, plus an **explicit operator-controlled
  tunnel/port-forward** from that ingress to the internal interactsh listener
  container on `oast-net`.
- Do not add a `ports:` mapping to compose, do not bind a host port in the
  container spec, and do not expose the listener on a public interface.
- Lab-only local callbacks use the same operator tunnel/port-forward policy with
  a lab DNS domain (for example `PWNIX_OAST_DOMAIN=oast.lab.test`).

Example operator-side command (run explicitly by the operator; not part of
compose, no host port is published by U5):

```sh
# Operator ingress -> dind internal listener container (container name is
# pwnix-oast-<session-id>, listening on oast-net:8080).
# *.<PWNIX_OAST_DOMAIN> wildcard DNS must resolve to this ingress first.
ssh -N -R 0.0.0.0:9443:pwnix-oast-<session-id>:8080 operator@oast-ingress.example.com
```

Set `PWNIX_OAST_CALLBACK_MODE=operator_tunnel` (or leave the default) and
ensure the wildcard DNS record `*.<PWNIX_OAST_DOMAIN>` exists before starting a
session. Callback registration at start records
`https://<correlation>.<PWNIX_OAST_DOMAIN>` with the interactsh API using the
transient session token.

### Polling, redaction and cleanup

- Polling calls the fixed operator-configured internal API URL
  (`OASTConfig.ServerBaseURL`, no per-request host/query injection) with a
  bounded timeout and a 4 MiB response cap; redirects are not followed.
- The sealed session token is opened transiently via `secrets.Sealer` only for
  the request auth header/redaction. Auth failures return sanitized errors with
  no token/body leak.
- Raw request/response fields are bounded (64 KiB each), redacted (including
  `Authorization`/`Cookie`, bearer tokens and registered secrets), stored as
  `untrusted` artifacts, deduped by `(session_id, correlation_id, raw_sha256)`
  via `CreateOASTInteractionIfNew`, and correlated to an experiment/hypothesis
  with an `evidence_for` case link and an IDs/protocol-only `oast_interaction`
  event.
- `Stop` stops and verifies removal of the listener container, completes the
  registered cleanup action with a verified attestation, marks the session
  `stopped`, and is idempotent with an IDs-only `oast_session_stopped` event.
  TTL expiry is reconciled by the engine poll job.
- Gated live smoke (`PWNIX_LAB_RESEARCH=1`) skips with an explicit reason when
  Docker, the pinned image, domain or operator tunnel endpoint is unavailable;
  skips are recorded honestly and never reported as passed.
