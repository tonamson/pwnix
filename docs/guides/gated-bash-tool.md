# Gated Bash Tool (`gated_bash`)

`gated_bash` is an optional, **disabled-by-default** tool that accepts a short,
auditable shell-like command string, parses it with a strict closed grammar,
validates every segment against the closed command allowlist and the existing
Pwnix safety gates (scope, policy, approval, rate limits, caps, network/L3,
credentials, output limits), and executes the approved canonical plan **without
invoking a shell**.

The existing manifest-pinned tools remain the primary safety boundary.
`gated_bash` is for cases where an operator explicitly needs a short command
line that does not map to a single manifest. It never accepts arbitrary
interpreters, shell builtins, expansions, or unvalidated flags; any syntax or
rule it cannot prove safe is denied before any approval or container starts.

## Enablement (default-deny)

There is **no new API route, UI control, or global feature flag** in v1.
`gated_bash` is enabled per engagement only by adding the exact tool name
`gated_bash` to the engagement policy's existing `allowed_packs_tools` list
(the same field used to allow packs/tools today):

```json
{
  "allowed_packs_tools": ["gated_bash"]
}
```

- An empty allowlist, or a list that contains only the pack name `web-mvp`,
  does **not** enable `gated_bash`. `argvgate.Gate` requires the exact
  `gated_bash` entry, and worker model tool exposure filters `gated_bash` out
  unless the engagement policy explicitly lists it. `/api/v1/tools` annotates
  the manifest with `requires_policy_allow: true`, and assistant `list_tools`
  reports it as `enabled: false, requires_policy_allow: true` until enabled.
- The supervisor/assistant orchestration tool lists do not include sandbox
  tools; the distiller probe-tool list omits disabled `gated_bash`.
- When enabled, every invocation still requires explicit operator approval
  (manifest `risk: high`, `requires_approval: true`; rules also require
  approval). Approval binds the full canonical plan (AST, argv, env,
  redirects, targets, scope checks, rule hashes, image, network/L3 metadata,
  timeout) and the invocation hash; mutation after approval, expiry, and
  replay fail closed with `ErrApprovalInvalid`.
- Scope, engagement authorization window, risk/approval policy (including V2
  campaign rules across every target), caps, rate-limit snapshot, and L3
  gateway policy are applied by the existing executor paths exactly as for
  manifest tools. There is no bypass path.

## Compiled rule pack and operator rule-name selection

`argvgate` rules are **compiled Go code only**. Each built-in rule has a
stable name (`curl`, `openssl`) mapped to a Go constructor that supplies its
validator, target extractor, strict flag allowlist, path bounds, network mode,
risk/approval class, and redirect policy. Configuration can never provide
validators, argv, command strings, catch-all rules, placeholder rules, or a
regex rule DSL.

- Default (empty/unset): the compiled default allowlist is exactly `curl`
  (strict read-only GET/HEAD) + `openssl` (strict `x509`/`s_client` subset),
  unchanged from v1.
- Optional operator selection: set `PWNIX_ARGVGATE_ENABLED_RULES` to a strict
  comma-separated list of compiled built-in rule names, for example
  `PWNIX_ARGVGATE_ENABLED_RULES=curl` to restrict this process to the compiled
  curl rule, or `PWNIX_ARGVGATE_ENABLED_RULES=curl,openssl` (same as default).
  Explicit names replace the default selection; names must match a compiled,
  enabled built-in rule exactly.
- Invalid configuration fails startup closed: unknown or disabled rule names,
  duplicates, empty entries (for example `curl,,openssl` or trailing commas),
  whitespace-only values, malformed/validator-like tokens, command strings,
  paths, wildcards, or catch-all tokens are rejected by config load and again
  by registry construction. Rejected values are not echoed in errors.
- Rule selection cannot add commands or widen any rule's flags/paths/network
  policy, and it is **not** a global enablement toggle: `gated_bash` must
  still be listed in the engagement policy's `allowed_packs_tools`, and every
  invocation still requires explicit approval with the same scope/policy/caps
  gates.
- Adding any new command requires explicit operator approval recorded in the
  P2 plan/operator approval gate and ledger, with an individually specified
  exact flag allowlist/path bounds, compiled Go validator/target extractor,
  and bypass tests. No placeholder or unapproved commands are present; the
  compiled pack currently contains only `curl` and `openssl`.

## Initial allowlist

Only the following commands/rules are registered. There is no catch-all rule
and no pipeline pair in v1.

### `curl` (read-only GET/HEAD, proxy network mode)

- Allowed flags: `-s`/`--silent`, `-S`/`--show-error`, `-I`/`--head`,
  `-H`/`--header Name: value` (max 16 safe headers), `--max-time`,
  `--connect-timeout`, `--url`. Exactly one HTTP(S) URL (positional or
  `--url`). Max 32 argv elements.
- GET by default; `-I`/`--head` for HEAD. No `-X`, no `--data`, no `-o`, no
  `-K`/`--config`, no `@file` references, no `file://` or non-HTTP(S) schemes,
  no userinfo in URLs, no localhost/private/dangerous IP literals.
- Dangerous/override headers are denied (Host, TE, Content-Length,
  Transfer-Encoding, Connection, Forwarded, X-Forwarded-*, X-Original-*,
  X-Rewrite-*, X-Override-*, X-HTTP-Method-Override, Authorization, Cookie,
  token/secret/auth/session/password/key fragments, etc.).
- Target URL must pass the existing URL validation and scope matcher; runs in
  proxy network mode through the existing engagement egress guard.
- Output redirects are allowed only to `/work/out/<safe-leaf>` or
  `/dev/null`; collected files are registered through the existing artifact
  collection path.

### `openssl` (`x509` and `s_client` subset)

- `openssl x509`: `-noout`, `-text`, `-subject`, `-issuer`, `-serial`,
  `-dates`, `-fingerprint`, `-hash`, `-modulus`, `-pubkey`, `-in
  /work/input/<safe-name>` (required; must exactly match a staged input
  artifact, see below), and `-checkend <digits>`. No `-engine`, `-provider`,
  `-CAfile`, `-pass`, `/work/data` or arbitrary paths, or write options.
  Offline network mode. Commands referencing `/work/input` without a matching
  staged input artifact are denied fail-closed.
- `openssl s_client`: `-brief`, `-showcerts`, `-verify_return_error`,
  `-tls1_2`, `-tls1_3`, `-connect host:port` (required, target must pass
  scope), `-servername <hostname>`. No `-engine`, `-provider`, `-pass`,
  arbitrary paths, or script/exec flags. Gateway network mode; requires
  engagement policy `l3_gateway_enabled: true` and the manifest's gateway
  protocol `tcp`. Gateway mode supports one target host (ports resolved from
  the validated target).
- Max 32 argv elements.

### Input contract

Strict schema, `additionalProperties: false`:

```json
{
  "command": "openssl x509 -in /work/input/cert.pem -noout -subject",
  "timeout_s": 10,
  "input_artifact_id": "art_cert_123",
  "input_name": "cert.pem"
}
```

- `command`: required string, 1..2048 bytes (parser `MaxCommandBytes`).
- `timeout_s`: optional integer 1..120; defaults to the manifest
  `timeout_max_s` (120s) when omitted.
- `input_artifact_id` + `input_name`: optional paired fields for a run-owned
  input artifact. Both must be supplied together. `input_artifact_id` matches
  `^[A-Za-z0-9_-]{1,128}$`; `input_name` is a safe single basename matching
  `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` (no `/`, `\`, `..`, control characters,
  or leading dot). The artifact must belong to the current run and that run to
  the current engagement, must be a non-empty regular artifact ≤ 1 MiB, and its
  stored hash/size must match the bytes. The executor stages it read-only
  (`0444`, uid/gid `65532`) at `/work/input/<input_name>`; the command must
  reference exactly that path (for `openssl x509 -in`) and the artifact cannot
  be declared unused. The canonical plan and approval hash bind the artifact
  ID, staged name, SHA-256, and size; artifact bytes never appear in the plan,
  approval payload, invocation, events, or logs.
- Unknown arguments or unpaired/mismatched input fields are rejected before
  parsing/staging.

## Examples

Allowed (assuming `example.com` is in scope and the engagement policy lists
`gated_bash`; each still requires approval):

```text
curl -s https://example.com/path
curl -s -S -I --max-time 10 https://example.com/
curl -s https://example.com/api -H 'Accept: application/json' > /work/out/api.json
openssl x509 -in /work/input/cert.pem -noout -subject -issuer   # with matching input_artifact_id/input_name
openssl s_client -connect 10.20.30.40:8080 -brief -servername example.com
LC_ALL=C curl -s https://example.com/
```

`openssl x509` example request:

```json
{
  "command": "openssl x509 -in /work/input/cert.pem -noout -subject",
  "timeout_s": 10,
  "input_artifact_id": "art_cert_123",
  "input_name": "cert.pem"
}
```

Rejected fail-closed (before approval/container):

```text
curl https://example.com; id              # unknown command after ;
curl https://example.com | sh             # pipeline pair not allowed
curl $(id) / `id` / $IFS / ${IFS}         # expansions/substitution denied
curl https://example.com > /etc/passwd    # redirect outside /work/out
curl -o /etc/passwd https://example.com   # flag denied
curl -K /work/input/cfg https://example.com
curl file:///etc/passwd                   # scheme denied
curl -H 'X-HTTP-Method-Override: POST' https://example.com
openssl x509 -engine dynamic -in /work/input/cert.pem
openssl s_client -connect 10.20.30.40:8080 -pass pass:secret
LD_PRELOAD=/tmp/x.so curl https://example.com
bash -c 'curl https://example.com'
env -S curl https://example.com
python3 -c 'import os'
sudo id
nc -e /bin/sh 127.0.0.1 4444
curl -s https://example.com; openssl s_client -connect 10.20.30.40:8080 -brief  # mixed proxy+gateway rejected
openssl x509 -in /work/input/cert.pem -noout   # rejected unless input_artifact_id/input_name staged and matched
```

## Execution path and plan binding

1. `toolcatalog` validates the strict manifest and args; generic
   `Manifest.BuildArgs` refuses `gated_bash` so no code path can build runner
   argv without `argvgate.Gate`.
2. `argvgate.Gate` parses the command (strict lexer/parser, no expansions,
   no shell keywords/builtins, bounded segments/argv/length), validates each
   segment against the closed registry, extracts and scope-checks targets,
   applies shared `ClassifyCommand`, risk/approval classes, engagement policy
   and V2 campaign rules across every target, network/L3 mode, redirects, and
   environment allowlist. Secret-bearing arguments and unknown credential
   placeholders are rejected without echoing values. It produces deterministic
   canonical plan JSON and SHA-256.
3. The executor resolves and validates any optional gated_bash input artifact
   (run/engagement ownership, ≤ 1 MiB, hash/size) before Gate, passes the
   binding into `argvgate.Gate`, and after approval stages the plan read-only
   at `/work/plan.json` plus the artifact read-only at `/work/input/<name>`
   (mode `0444`, uid/gid `65532`). Safe redirect targets are registered as
   optional collect files; manifest tools keep mandatory fail-closed
   collection. It runs:
   `/usr/local/bin/pwnix-argv-runner /work/plan.json sha256:<plan-hash>`
   inside the hardened `pwnix-sandbox-web:local` container (non-root 65532,
   read-only rootfs, `cap-drop ALL`, `no-new-privileges`, no host mounts,
   `/work` volume, `/tmp` tmpfs, existing network/proxy/gateway setup). The
   sandbox container timeout adds a 2s margin over the plan timeout so the
   runner can enforce and report its deterministic timeout first.
4. Existing approval request/resume, single-use approval replay protection,
   caps increment, rate-limit snapshot, L3 gateway push/audit, artifact
   capture, redaction, and evidence paths apply unchanged.

## Runner (`pwnix-argv-runner`)

The runner is a small Go binary built into `pwnix-sandbox-web:local` from the
existing sandbox asset pipeline (`/opt/pwnix-assets/pwnix-argv-runner`; the
image also installs the `openssl` CLI). The sandbox image build context includes
`Dockerfile`, `pwnix-fetch`, and `pwnix-argv-runner`; hardening flags are
unchanged.

Before executing anything, the runner:

- requires exactly `argv[1] == /work/plan.json` and
  `argv[2] == sha256:<64 lowercase hex>`;
- opens the plan file without following symlinks (Linux `O_NOFOLLOW`),
  verifies it is a bounded regular file (max 256 KiB), and verifies the exact
  SHA-256 before any child starts;
- strictly decodes the plan JSON (schema version 1, tool `gated_bash`, no
  unknown fields, no duplicate keys, no trailing data) and re-validates the
  structure defense-in-depth: segments/ops/kind consistency, runner
  defense-in-depth command allowlist (`curl`/`openssl`), shell/interpreter/
  dangerous deny list, absolute executable paths directly under the fixed
  executable dirs, exact argv/env/redirect metadata match, env only
  `LC_ALL=C`/`LANG=C`, safe redirects, network/risk/approval/output-parser
  fields, gateway metadata, mixed proxy+gateway rejection and effective-mode
  consistency, optional input artifact binding (`artifact_id`/safe `name`/
  `sha256`/`size` ≤ 1 MiB) with `/work/input/<name>` path-reference matching,
  scope checks all allowed, and no credential-requiring segments.

Execution:

- Simple, Pipeline (`|`), and Sequence (`;`, `&&`, `||`) plans are executed
  directly with `os/exec` (no shell). Pipelines connect stdout→stdin with
  `os.Pipe`; sequence short-circuit semantics are implemented directly.
- Executables are resolved against the fixed absolute PATH
  `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`, must be
  regular executable files, and must resolve to the same file as the plan's
  declared executable (shadowing/mismatch rejected). Relative and `..`
  executable paths are rejected.
- Child working directory is `/work`; stdin is `/dev/null`.
- Child environment is built fresh: `PATH` (fixed), `LC_ALL=C`, `LANG=C`,
  plus validated `LC_ALL=C`/`LANG=C` from the plan, plus sandbox-injected proxy
  variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, lowercase equivalents,
  `NO_PROXY`/`no_proxy`) only for segments whose validated network mode is
  `proxy`, and only when those values validate as HTTP(S)/SOCKS proxy URLs or
  printable `NO_PROXY`. If a plan contains a `proxy` segment, at least one
  valid proxy URL variable is required; missing/invalid proxy environment
  fails closed before any child starts. Runner environment variables such as
  `LD_PRELOAD`, `BASH_ENV`, `ENV`, `HOME`, `IFS`, `SHELLOPTS`, `PS4`, or `PATH`
  overrides are never forwarded.
- Literal arguments containing spaces or shell metacharacters (`;`, `|`,
  `$()`, backticks, quotes, `%0a`) are passed directly to the child and are
  never shell-interpreted.
- Output redirects (`>`, `>>`) are allowed only to `/work/out/<safe-leaf>`
  (single leaf name matching `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`, no `..`,
  no slashes) or `/dev/null`. `/work/out` is opened as a non-symlink directory
  (`O_DIRECTORY|O_NOFOLLOW` on Linux), the leaf is opened with `O_NOFOLLOW`
  (and `O_NONBLOCK` to avoid FIFO hangs) and verified regular, mode is forced
  to `0600`, and fsync/close errors fail the run. Plan/input/credential paths
  can never be redirect targets. Redirect targets are registered as optional
  collect files for `gated_bash`: if a sequence short-circuits before creating
  the file, the absent optional file is skipped instead of failing the run;
  if created, it is collected normally. Manifest-pinned tools keep mandatory
  fail-closed collection.
- Total runner output (stdout, stderr, and redirected output in v1) is bounded
  by the runner cap (default 262144 bytes; the sandbox also enforces the
  manifest `max_output_bytes`). Exceeding the cap kills the process group and
  exits 125 deterministically.
- Each child runs in its own process group (`Setpgid`); plan timeout or
  context cancellation kills the process group (`SIGKILL`) so grandchildren
  cannot survive. No background processes are started.
- Exit codes: `0` success; child exit status propagated for simple commands
  and the last pipeline/sequence command (signal `128+signal`); `1` runner
  I/O/redirect/execution setup failure; `2` usage/plan verification/plan
  validation failure; `124` timeout; `125` output cap; `126` executable not
  allowed/not executable; `127` executable not found; `130` canceled. Runner
  errors are fixed generic strings and never include plan contents, argv,
  paths from the plan, or secrets.

## Threat model

- **Shell injection / command substitution / expansion / metacharacters:**
  the parser has no expansion or shell grammar; the runner never invokes a
  shell and uses direct `execve` argv. Bypass corpus tests cover `;`, `&&`,
  `||`, `|`, `$()`, backticks, `$IFS`/`${IFS}`, NUL, `%0a`, CR/LF, tabs,
  Unicode whitespace/zero-width/bidi, quote escapes, flag smuggling,
  interpreters, `env -S`, `find -exec`, `xargs`, `sudo`, `nc -e`, curl config/
  output/file schemes/override headers, openssl engine/provider/CAfile/pass,
  env injection, unsafe redirects, huge commands, and deep quotes.
- **Plan tampering / approval bypass:** the plan file is read-only, hash
  verified, re-validated by the runner, and bound into the approval hash and
  invocation hash. Any argv/redirect/env/target/timeout/scope/image/network
  change produces a different plan hash; post-approval mutation, expiry, and
  replay fail closed before the sandbox.
- **Symlink/TOCTOU on plan and redirects:** Linux opens use `O_NOFOLLOW` /
  `openat` on the parent directory and leaf, verify regular files via fstat,
  and fail closed on fsync/close errors. Symlink swaps are rejected.
- **Privilege/escape:** container remains non-root 65532 with read-only rootfs,
  all capabilities dropped, `no-new-privileges`, no host mounts, bounded
  pids/memory/CPU, `/tmp` tmpfs, and no-new-privileges. No credentials or
  secret injection is supported for `gated_bash` in v1.
- **Secrets:** secret-bearing arguments (auth headers, tokens, URL userinfo,
  private keys, cloud keys, password assignments) are rejected fail-closed;
  canonical plans are non-secret; approval payloads, invocations, events, and
  outputs pass through existing redaction. Proxy URLs are validated and never
  emitted by the runner.
- **Network/scope:** targets are extracted and scope-checked per segment
  before approval/container; curl is proxy-only; x509 is offline; s_client is
  gateway-only with L3 policy enabled and explicit target ports; manifest
  network mode can never widen rule privilege. Mixed proxy+gateway sequences
  are rejected by Gate, canonical plan validation, and the runner (a proxy
  segment would otherwise run on the gateway network without the validated
  egress proxy environment); single-mode sequences remain allowed.

## Deviations, limits, and residuals

- v1 has **no pipeline pairs** registered (pipeline syntax parses but Gate
  denies unless a future rule pair is explicitly registered); no background
  jobs, subshells, expansions, heredocs, input redirects, or arbitrary stdin.
- v1 has **no credential support**: credential-requiring rules and placeholders
  are rejected fail-closed; only the initial curl/openssl rules are available.
- The runner output cap (262144 bytes) is a fixed defense-in-depth limit and is
  not carried as a plan field; it includes stdout, stderr, and redirected
  output. Sandbox log capture independently enforces the manifest
  `max_output_bytes`.
- Timeout is whole-plan (`timeout_s`, 1..120s), not per-segment; a timeout
  kills all process groups in the plan. The executor adds a 2s sandbox
  container timeout margin so the runner's deterministic timeout status/logs
  win before the sandbox hard kill backstop.
- Mixed proxy+gateway sequences are rejected before approval/container; use
  separate invocations per network mode.
- `openssl s_client` gateway mode supports a single target host and requires
  the engagement policy L3 gateway switch plus explicit scope for the host:port.
- `openssl x509` requires an optional run-owned input artifact staged read-only
  at `/work/input/<input_name>` (≤ 1 MiB) with `-in` matching that exact path;
  there is no ambient `/work/data` or implicit `/work/input` staging.
- Short-circuited gated_bash redirect targets use optional collection: absent
  files are skipped only for gated_bash; mandatory manifest collect files still
  fail closed when missing.
- Landlock/process sandboxing inside the runner is out of scope (separate
  Priority 3 proposal); the container hardening flags remain the boundary.
- Live Docker integration test
  `TestGatedBashSandboxImageDockerIntegration` is env-gated by
  `PWNIX_ARGV_GATE_DOCKER=1` (plus `PWNIX_DIND_HOST` and `PWNIX_ASSETS_DIR`);
  without dind/assets it skips with the exact reason and never fakes a pass.
  Runner unit tests and sandbox image build-context tests run in the normal
  Docker `gotool` gate.
- Upgrading an existing dind deployment with a previously built
  `pwnix-sandbox-web:local` image requires removing/rebuilding that cached
  image once so it picks up `pwnix-argv-runner` and the `openssl` CLI;
  `EnsureImages` intentionally skips image builds when the tag is already
  present (unchanged from the existing sandbox image lifecycle).
- No database migration is required for this feature.
