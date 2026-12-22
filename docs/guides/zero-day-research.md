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
| `PWNIX_OAST_POLL_INTERVAL` | `5s` | positive duration, `1s..5m` (bounded poll-job cadence retained on `OASTConfig.PollInterval`; `Poll` itself performs one bounded request and never sleeps/loops) |
| `PWNIX_OAST_TTL` | `60m` | positive duration, `1s..4h`; per-session TTL defaults to 3600s and is clamped to max 14400s |

If OAST is enabled but the domain, callback mode, image or sandbox runner is
missing/invalid, session creation fails closed with `ErrOASTNotConfigured` /
`ErrToolUnavailable`, appends a `research_tool_unavailable` event, and starts no
listener container. The built-in provider also requires a fixed
`OASTConfig.ServerBaseURL`, validated **before** availability/approval/caps or
container creation: scheme `http` (explicit internal/lab hosts only) or `https`
(public hosts), no userinfo/path/query/fragment/traversal, no metadata/
link-local/unspecified/reserved addresses, and private IP literals are rejected
(loopback literals `127.0.0.1`/`::1`, `localhost`, single-label and local/lab
suffix hosts are explicit internal forms). DNS resolution is pinned and
re-checked before dialing (public hostnames resolving to private/loopback/
metadata addresses are rejected; explicit internal forms may resolve to
private/loopback addresses but never metadata/link-local addresses). The
adapter evaluates both the `oast_listener`
action class and the mapped `c2_listener` approval class fail-closed (any
`c2_listener` deny wins and explicit `c2_listener` step-up rules require
approval; required approval classes include `c2_listener`), supports the
documented lab `oast_listener` campaign `auto_allow` rule, consumes the
`actions` + `sessions` caps before container creation, seals the per-session
auth token with `secrets.Sealer` and stores it only in
`oast_sessions.token_encrypted` (never returned/logged/evented/artifacted).
The listener container runs pinned interactsh-server v1.4.1 with the session
token in a 0400 config file staged into an anonymous `/run/oast` volume (never
in argv, env, labels, events, artifacts or API responses) and the config volume
is removed with the container.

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
# Container names are pwnix-oast-<first 16 hex chars of
# sha256("pwnix-oast-container:v1:" + session_id)>, listening on oast-net:8080.
# Resolve the exact name from the dind label filter (or compute the hash):
#   docker exec dind docker ps --filter "label=research.kind=oast_listener" --format '{{.Names}}'
SESSION_ID=<oast-session-id>
OCTX=$(printf 'pwnix-oast-container:v1:%s' "$SESSION_ID" | sha256sum | cut -c1-16)
CONTAINER="pwnix-oast-${OCTX}"
# *.<PWNIX_OAST_DOMAIN> wildcard DNS must resolve to this ingress first.
ssh -N -R 0.0.0.0:9443:${CONTAINER}:8080 operator@oast-ingress.example.com
```

Set `PWNIX_OAST_CALLBACK_MODE=operator_tunnel` (or leave the default) and
ensure the wildcard DNS record `*.<PWNIX_OAST_DOMAIN>` exists before starting a
session. Callback registration follows the pinned interactsh-server v1.4.1
protocol: `POST /register` with `{public-key, secret-key, correlation-id}` and
raw `Authorization: <token>` (RSA-2048 PKIX public key, strict
`message:"registration successful"` response), callback host
`<correlation><nonce>.<PWNIX_OAST_DOMAIN>`, and `GET /poll?id=<correlation>&secret=<secret-key>`
with RSA-OAEP/AES-256-CTR decrypted `data` interactions. Registration failures
stop/clean up the container and never leave a running session; the token and
poll secret are never emitted in logs/errors/events/artifacts.

### Polling, redaction and cleanup

- Polling calls the fixed operator-configured internal API URL
  (`OASTConfig.ServerBaseURL`, no per-request host/query injection) with a
  bounded timeout and a 4 MiB response cap; redirects are not followed and DNS
  results are validated/pinned to prevent SSRF/rebinding. Polls use the
  v1.4.1 `id`+`secret` query plus transient `Authorization` token and decrypt
  RSA-OAEP/AES-256-CTR interaction entries bounded to 100 per poll.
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
