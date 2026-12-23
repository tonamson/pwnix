# Zero-day research guide

This guide covers the V2 U5 zero-day research capability. Execution always
stays inside dind/QEMU sandboxes; untrusted source, analyzer, fuzzer, crash and
OAST interaction content is sanitized, bounded, redacted and treated as
untrusted data. Missing tools/images/config fail closed with explicit
`research_tool_unavailable` events and never fake success.

## Safety, scope, authorization and license

- **Authorized inputs only.** Research operates on (a) operator-uploaded local
  archives, (b) allowlisted repositories with an explicit authorization note and
  declared license, (c) authorized in-scope targets through U1 scope, rtguard,
  rtnet plus shared approval, and (d) local lab replicas.
- **Fail-closed scope.** Repository URLs must match
  `PWNIX_RESEARCH_REPO_ALLOWLIST`; an empty allowlist denies every repo URL.
  Unscoped source IDs, cross-engagement runs/assets, metadata/link-local/private
  targets and destructive methods without explicit approval fail closed.
- **License/provenance.** Archives, repositories and patch imports require a
  declared license. Patch records require provenance; fixtures record the real
  upstream repository, commit, license and diff SHA-256 (never invented).
- **No host execution.** Source builds, static adapters, harnesses, fuzz
  campaigns and PoC replays execute only through the hardened dind/QEMU sandbox
  runner. The control plane never falls back to host tools and never reports
  success when a tool/image is unavailable.
- **No automatic CVE/advisory submission.** Verification produces grounded
  artifacts and a `candidate_not_submitted` KEV/CVE candidate report only.

## Roles, tools and shared approvals

Research roles `code_analyst`, `vuln_researcher`, `exploit_dev` and
`poc_verifier` are registered through the shared M6 internal-tool registry.
Tool specs enforce strict JSON schemas, allowlists, bounded output and
untrusted-result envelopes (`trust:"untrusted"`). Research internal tools do not
execute code; external tools run only via pinned sandbox images.

| Action class | Typical flow | Policy/approval requirement |
|---|---|---|
| `source_ingest` / `source_query` | upload archive, register repo, index/search/read | allowlist + license/authorization; low-risk auto-allow policy |
| `source_build` / `static_scan` | build sandbox, builtin/Semgrep/CodeQL scan | lab auto-allow; production step-up via shared approval when required; missing tool → `tool_unavailable` |
| `source_patch_variant` | patch import/variant search | license + provenance; strict policy may step up |
| `fuzz_run` | harness generation + fuzz campaign | lab auto-allow; production default step-up; budget clamped; no LLM |
| `experiment_run` / `destructive` | differential experiment / lab replica | movement methods require approval; destructive methods always step up |
| `live_verification` / `c2_listener` (`oast_listener`) | live target verify / OAST listener | high-risk step-up always; `c2_listener` deny wins |
| `poc_replay` | U4 PoC replay in clean-state lab replica | U1 shared `poc_replay` approval, single-use consumed |

All research non-tool approvals reuse U1 `approval.Service` with
`approval_kind='research_action'` and `policy.CanonicalApprovalHash` binding the
action class, engagement/run/node, resource IDs/hashes and policy metadata.
Step-up handlers create a pending approval and return HTTP `409` with
`error:"step_up_required"`, server-created `approval_id`/`approval_hash` and
`required_classes` (plus `required_approvals` for multi-class actions) before
any side effect/job. Approve/deny through the existing
`/api/v1/approvals` routes, then retry with the credentials; consume is atomic
and single-use. Replay, tampering, expiry or denial fail closed with no job.
The UI links every step-up notice to `/approvals`.

Caps are enforced via `policy.CapTracker.IncrementAndCheck` for
`actions|hosts|accounts|sessions|vms|cloud_resources|time_box_minutes|max_tokens`.
Exhaustion returns `409 cap_reached` and appends a `cap_reached` event
(IDs/metric/limit/value only) before any side effect.

## Source ingestion, limits and secret handling

- **Formats:** ZIP or tar.gz/tgz archives (bounded streaming extraction) and
  allowlisted HTTPS repositories (`PWNIX_RESEARCH_REPO_ALLOWLIST`, normalized
  host or `host/path-prefix` entries; empty denies all).
- **Limits** (server configured, defaults): archive 64 MiB
  (`PWNIX_RESEARCH_MAX_ARCHIVE_MB`), extracted total 128 MiB
  (`PWNIX_RESEARCH_MAX_EXTRACTED_MB`), files 5000
  (`PWNIX_RESEARCH_MAX_FILES`), one file 2 MiB
  (`PWNIX_RESEARCH_MAX_FILE_BYTES`), path 512 bytes
  (`PWNIX_RESEARCH_MAX_PATH_LEN`), line 400 runes
  (`PWNIX_RESEARCH_MAX_LINE_RUNES`), compression ratio 100
  (`PWNIX_RESEARCH_MAX_COMPRESSION_RATIO`). Traversal, absolute paths, NUL/control
  characters, symlinks, special files and binary files are rejected/skipped.
- **No raw archive persistence.** Upload temp files and extraction workspaces
  live under `PWNIX_RESEARCH_UPLOAD_TMP_DIR` (default
  `${PWNIX_DATA_DIR}/tmp/research-uploads`, mode 0700) and are deleted after
  ingest. Only sanitized per-file artifacts plus a manifest artifact survive;
  the raw archive is never stored in artifacts or the database.
- **Secrets/PII redaction.** Secret patterns (cloud keys, tokens, JWTs, private
  keys, passwords, bearer headers) are detected and masked before storage;
  findings keep only type/path/line/snippet hash/masked preview (≤6 chars). Raw
  source secrets and authorization notes never appear in events, logs, reports
  or API responses. The authorization note is stored only in the source row and
  never echoed by the API.
- **API:** `POST /api/v1/sources` (multipart `archive` + `engagement_id`,
  `license`, `authorization_note`, or JSON repo registration),
  `GET /api/v1/sources?engagement_id=`, `POST /api/v1/sources/{id}/index`,
  build, static scan, files/content, search, symbols/edges/routes/sinks/deps,
  findings, patch variants, diff and patch routes. Strict JSON decoding rejects
  unknown fields; bounded bodies return 413; unsupported content types 415.

## Deterministic indexer, FTS and source tools

`IndexService` loads sanitized artifacts bounded by
`domain.MaxSourceContentBytes` (512 KiB), detects language, and extracts
symbols, import/call edges, heuristic routes, candidate sinks (SQL, command,
path, template, deserialize, SSRF, crypto, eval), dependencies and file hashes.
It writes the complete index atomically with `ReplaceSourceIndex`, including
bounded sanitized `Content` for SQLite FTS5 (`source_fts`), and appends a
counts-only `research_source_indexed` event. Indexing never executes content
or scans hosts.

## Isolated build sandbox and tool availability

- Build profiles are server-defined only: `go_build`, `go_test`, `c_compile`,
  `python_compile`; no caller-supplied argv. Pinned images come from
  `PWNIX_BUILD_IMAGE_GO`, `PWNIX_BUILD_IMAGE_C`, `PWNIX_BUILD_IMAGE_PY`
  (explicit tag or `@sha256:<64 hex>`, never `:latest`).
- `PWNIX_RESEARCH_ENABLE_BUILD` (default false) gates builds. Builds run in
  dind/QEMU with non-root UID/GID 65532, read-only rootfs, `CapDrop: ALL`,
  `no-new-privileges`, bounded CPU/memory/PIDs/time and network `none` (or a
  verified internal mirror); logs are redacted and bounded.
- Lazy availability probes cache per pinned image. Missing/disabled images
  return `ErrToolUnavailable`, append `research_tool_unavailable` and leave
  source status unchanged; they never fake `build_ok` or static findings.
- Replicas use pinned images via `PWNIX_REPLICA_IMAGE_GO/C/PY` and internal
  per-engagement networks; internal URLs are never returned to API clients.

## Static/taint analysis, SARIF and ranking

`builtin` is a deterministic pure-Go intra-procedural taint engine over the
indexed files/sinks; it is labeled `engine:"builtin"` and never executes
source. Semgrep and CodeQL adapters run only in the pinned dind image via
`PWNIX_SEMGREP_IMAGE` / `PWNIX_CODEQL_IMAGE`; unavailable adapters return
explicit `unavailable` status/results and events, never fake results. SARIF
2.1.0 is normalized/validated, deduped and persisted as untrusted evidence;
findings are ranked deterministically with reachability/confidence/severity and
candidate hypotheses are derived with grounded `file:line` evidence. Static
results are advisory candidates until the verification gate passes.

## Patch/variant analysis and KB provenance

Patch import (`POST /api/v1/research/patches`) accepts unified diffs as text,
base64 or an existing artifact ID; requires license and provenance; validates
bounded diff size/line count/paths and redacts secrets. Results are stored in
`kb_patches` with `trust` (`untrusted|curated|verified`), license note,
provenance JSON, `diff_sha256`, diff artifact and FTS5 index. Variant search
(`POST /api/v1/sources/{id}/patch-variants`) resolves a patch by ID or CVE and
scans indexed engagement sources for removed/added line patterns and touched
functions; hits are candidate-only source findings/hypotheses with
`candidate:true`, `verification:"unverified"`. Multi-line real diffs are handled
by ignoring punctuation-only added lines and re-indented copies of removed
lines when determining whether a function already contains the fix, and removed
line overlap uses symmetric token coverage (`least(pattern coverage, target
coverage)`). Offline patch packs are placed
by the operator under `PWNIX_RESEARCH_PATCH_PACK_DIRS` (absolute colon-separated
directories, no traversal/symlinks); refresh enqueues
`research_kb_patch_refresh`, reads only local pack files, never fetches remote
content, and reports imported/existing/failed counts.

## Fuzzing, crash triage and minimization

- Harness generation (`POST /api/v1/fuzz-harnesses`) deterministically writes a
  bounded harness bundle artifact from an indexed entrypoint and engine
  (`go_fuzz`, `libfuzzer`, `aflpp`, `jazzer`, `atheris`); no code runs during
  generation.
- Campaigns (`POST /api/v1/fuzz-campaigns`) require engagement/run/target/harness
  binding, clamp budget (`fuzz_time_seconds` 1..3600, `cpus` 1..4, memory
  64MiB..2GiB, `max_crashes` 1..100, `max_input_bytes` ≤1MiB), evaluate
  `fuzz_run` policy/shared approval, consume caps, and execute only in dind with
  pinned `PWNIX_FUZZ_IMAGE_GO/C/PY/JS/JAVA`. Network is disabled by default and
  **no LLM is called at any point**. Missing engines/images return
  `tool_unavailable`/`unavailable` status with an event.
- Runs collect bounded output/corpus/coverage/crash files; crashes are deduped
  by normalized stack hash, triaged with deterministic fault classes plus
  optional validated advisory text (always labeled advisory), and minimized
  with bounded ddmin against a sandboxed oracle or injected deterministic test
  oracle. Crash conversion (`POST /api/v1/fuzz-crashes/{id}/convert`) creates a
  candidate-only `research_repro` finding; it never marks the finding verified.

## Blackbox differential, guarded client and lab replicas

Differential experiments (`POST /api/v1/research/experiments`) validate
baseline/test/compare specs, enforce engagement/run scope through the concrete
`GuardedDifferentialClient` (scope matcher, rtguard/rtnet egress, request/response
caps, header/body validation, destructive-method gate and rate limiter) and
require approvals for `experiment_run`/`destructive`/`live_verification` as
configured. Metadata/link-local/private targets outside scope, non-allowlisted
methods and destructive requests without approval fail closed before any dial.
Replicas (`POST /api/v1/research/replicas`) preflight scope/policy/caps and
enqueue provisioning on isolated internal networks; responses expose metadata
only (never internal URLs/container IDs).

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

OAST API/UI: `POST/GET /api/v1/research/oast/sessions`,
`POST .../{id}/poll`, `POST .../{id}/stop`, `GET .../{id}/interactions`
(redacted protocol/time/correlation/remote/hash views only; session tokens,
server URLs, client IDs and correlation domains are never returned). The
Research UI OAST panel shows a step-up note, redacted interaction columns and
raw artifact references only, never raw interaction content or token fields.

## Verification gate, writeup and KEV/CVE candidate

Research-origin findings use `verification_policy='research_repro'` and remain
`candidate`/`unverified` until the verification gate verifies them. The gate
requires grounded root-cause evidence, a hash-valid packaged minimized PoC,
at least **two distinct matching `lab_replica` passing replays** with the same
canonical verification hash (`poc_id + script_artifact_id + expected_check_json`),
zero scope violations and verified cleanup; `in_scope_target`/live passes are
additional evidence only and never replace the two lab replica passes. On
success it atomically marks the finding/PoC verified through
`verify.Service.MarkVerifiedFromResearch`, stores a verification record, then
`BuildCVECandidateReport` renders a persisted `technical_writeup` report and a
deterministic `candidate_not_submitted` KEV/CVE candidate report (grounded CVE/
KEV/CVSS lookups only, advisory fix suggestion, no external submission).
`POST /api/v1/research/findings/{id}/verify` takes `mode` (`lab_replica` or
`live_target`); live target verification requires a fresh `live_verification`
step-up approval and approved `poc_replay`.

## APIs, UI and static/browser verification

- Research APIs are mounted under `/api/v1/sources`, `/api/v1/research/patches`,
  `/api/v1/fuzz-harnesses`, `/api/v1/fuzz-campaigns`, `/api/v1/fuzz-crashes`,
  `/api/v1/research/{experiments,replicas,oast/sessions,findings}` plus shared
  `/api/v1/approvals` and the existing `/api/v1/logs/events` stream
  (`research_benchmark` events drive benchmark metric cards). Unconfigured
  services fail closed with `503 service_unavailable`; mutation routes append
  sanitized audit events (IDs/IDs/hashes/counts only, never source content or
  secrets).
- UI: static-export page `/[locale]/research` uses client-side query params for
  engagement/run selection (no dynamic route directories or build-time fetches).
  Tabs cover Sources, Patches & Variants, Findings & Hypotheses, Experiments &
  Differential, Fuzz Campaigns & Crashes, OAST Sessions & Interactions and
  Benchmarks & Metrics. All untrusted source/crash/interaction content is
  rendered as plain React text nodes (`<pre>` for source) with no
  `dangerouslySetInnerHTML`; EN/VI message keys/placeholders are identical.
  Step-up `409` responses render approval IDs/hashes/classes, approval ID/hash
  input fields (non-secret identifiers, never persisted) and a retry action that
  sends exact `approval_id`/`approval_hash` payload fields, cleared on
  success/cancel; cap/tool-unavailable/loading/empty/token states are explicit.
  Differential compare options send `body_normalize` (`hash|json|text`) matching
  `CompareSpec` with no unknown fields. Benchmark metrics paginate ascending
  event pages with `after_seq`, sort newest-first and retain the latest 10.
- Verification commands (Docker only): `web/tests/research.test.mjs` runs in
  `npm test`; static export requires `npm run build`; Playwright spec
  `web/tests/browser/research.spec.mjs` skips honestly when `web/out` is absent
  and verifies pages against mocked API routes when built.

## Environment variables (research)

| Variable | Purpose |
|---|---|
| `PWNIX_RESEARCH_MAX_ARCHIVE_MB`, `..._MAX_EXTRACTED_MB`, `..._MAX_FILES`, `..._MAX_FILE_BYTES`, `..._MAX_PATH_LEN`, `..._MAX_LINE_RUNES`, `..._MAX_COMPRESSION_RATIO` | ingest/extraction bounds |
| `PWNIX_RESEARCH_REPO_ALLOWLIST` | comma-separated allowlist (`host`/`host/path`); empty denies all repos |
| `PWNIX_RESEARCH_UPLOAD_TMP_DIR` | private 0700 upload/extract dir shared by daemons |
| `PWNIX_RESEARCH_ENABLE_BUILD`, `PWNIX_RESEARCH_BUILD_TIMEOUT`, `PWNIX_RESEARCH_SANDBOX_NETWORK` | build sandbox gate/timeout/network (`none`/`internal-mirror`) |
| `PWNIX_BUILD_IMAGE_GO/C/PY`, `PWNIX_FUZZ_IMAGE_GO/C/PY/JS/JAVA`, `PWNIX_REPLICA_IMAGE_GO/C/PY` | pinned lazy compiler/fuzzer/replica images (explicit tag or `@sha256`) |
| `PWNIX_SEMGREP_IMAGE`, `PWNIX_CODEQL_IMAGE` | optional pinned analyzer images |
| `PWNIX_RESEARCH_PATCH_PACK_DIRS` | colon-separated absolute offline patch pack dirs |
| `PWNIX_RESEARCH_ENABLE_FUZZ`, `PWNIX_RESEARCH_FUZZ_BUDGET_SECONDS`, `PWNIX_RESEARCH_MAX_CRASHES`, `PWNIX_RESEARCH_MAX_FUZZ_INPUT_BYTES` | fuzz gate/bounds |
| `PWNIX_RESEARCH_MAX_ITERATIONS` | bounded hypothesis/experiment loop |
| `PWNIX_OAST_SERVER_URL` | fixed internal self-hosted OAST server base URL validated fail-closed |
| OAST variables above | self-hosted OAST policy |

## Troubleshooting and limitations

- **`409 tool_unavailable` / `research_tool_unavailable`:** verify the pinned
  image env var is set, the image exists, and Docker/dind is reachable. No
  fallback to host binaries is attempted.
- **`409 step_up_required`:** approve the pending `research_action` on
  `/approvals`, then retry with the same `approval_id`/`approval_hash`; replay
  is rejected once consumed.
- **`409 cap_reached`:** inspect the returned metric/limit/value and adjust the
  engagement policy caps or wait for the window; blocked actions have no side
  effect.
- **`403 scope_denied` / `policy_denied`:** verify engagement validity/scope
  rules, repository allowlist and campaign policy; cross-engagement IDs are
  denied.
- **Static/taint is heuristic** (builtin intra-procedural; external adapters
  availability-dependent); candidates require verification before reporting.
- **Fuzzing/blackbox research is bounded** by budgets, TTLs, sandbox image
  availability and approval gates; no host execution or external target probing
  occurs outside explicit authorized lab workflows. See
  `docs/guides/research-benchmarks.md` for benchmark fixtures, metrics and
  gated lab procedures.
