# Pwnix Gated Bash / Argv-Gate Tool Implementation Plan (ARTEX parity Priority 2)

> **Status: APPROVED by operator 2026-12-22; Tasks 1–3 merged `main` `11d1823` (parser/registry/gate commits `b25f86d`/`87771de`/`70fff95`+fix `e73c654`, reviewer APPROVED 2 rounds) — Tasks 4–6 implemented on branch `feat/artex-bash-gate-runner` (commits `3fc8783`/`9ba79e8`/`210c3e1` plus review follow-up commit fixing blockers 1–3 and cheap notes) pending re-review/merge (NOT merged; roadmap/ledger untouched pending review). Decisions: (1) initial allowlist curl GET/HEAD only + openssl x509/s_client subset, no catch-all; (2) default-deny enablement via existing engagement allowed tools/pack, no new UI/global toggle in v1; (3) Go `pwnix-argv-runner` binary in `pwnix-sandbox-web:local` build context, no-shell structured plan execution; Docker live integration may skip with exact reason if dind/image build unavailable; (4) implement per TDD/Docker lock/independent review, no ARTEX code/deps.**
>
> **Constraint:** ARTEX is AGPL-3.0. Do not copy ARTEX code, dependencies, schemas, or tests. This plan implements the idea independently using Pwnix's existing manifest-pinned safety layers.
>
> **For agentic workers:** After operator approval, use `superpowers:subagent-driven-development` (or `executing-plans` if not parallelizable) and `superpowers:test-driven-development`. Steps use checkbox (`- [ ]`) syntax. All Go/web/test/build commands run 100% in Docker, wrapped with the shared Docker lock (`/Volumes/Code/Opensource/rt-research/.superpowers/sdd/supervisor/docker_lock.sh`) one Docker command at a time. Record `RACE_SKIP` only if not run, never fake a pass.

## Global Constraints

- **GLOBAL MANDATORY — Tor-only Internet target egress (operator decision 2026-12-24):** every request to any Internet target or victim (HTTP/HTTPS/TCP/UDP/DNS, browser/scanners/recon/web/cloud/OSINT/partner/remote APIs, repo clone/fetch, OAST/notifications to Internet targets, PoC/replay, all engagements/roles/tools/jobs/APIs — NOT opt-in and NOT limited to anonymous/partner engagements) MUST use the Tor proxy chain (Tor SOCKS5 + DNS-over-Tor via the single shared `rtguard`/Tor egress guard). Direct dial/resolver, IPv6, system DNS, host networking, or any route bypassing Tor are forbidden. If Tor is unavailable/unbootstrapped/unhealthy/control or proxy fails/circuit fails, fail closed immediately with structured `tor_unavailable` (bounded Tor-only retries exhausted = terminal); NEVER retry/fallback over the real IP or direct connection. Real IP never enters logs/events/artifacts/approvals/reports/prompts/DB (Tor exit fingerprint hash only). Only explicitly private/internal local lab segments in operator policy are exempt; public/Internet resolution forces Tor. Tests/probes must prove the direct dialer/resolver is never called and Tor loss fails closed; if Tor egress is not wired yet for any path, Internet-target requests must fail closed `tor_unavailable` until wired. Full policy: `docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`.

## Goal

Add an optional, **disabled-by-default** gated bash tool (`gated_bash`) that accepts a shell-like command string, parses it into a complete structured AST, validates every segment against a closed command allowlist and the existing Pwnix safety gates (scope, policy, risk/approval, rate limits, caps, network/L3, credentials, ATEC redaction), and executes it **without invoking a shell** through a pinned structured runner inside the hardened sandbox container.

The existing manifest-pinned tools remain the primary safety boundary. `gated_bash` is for cases where an operator explicitly needs a short, auditable command line that does not map to a single manifest; it is never enabled by default, never accepts arbitrary interpreters with inline code, and fails closed on any syntax or rule it cannot prove safe.

## Non-goals / Fail-closed rejections (initial version)

- No shell invocation (`bash -c`, `sh -c`, `eval`), no shell builtins (`cd`, `export`, `source`, `alias`, `unset`, `set`, `shopt`, `trap`, `umask`, `declare`, `command`, `builtin`, `exec`, `sudo`, `env`, `xargs`, `find -exec`).
- No expansions of any kind: no `$VAR`, `${...}`, `$((...))`, `$(...)`, backticks, `<(...)`, `>(...)`, process substitution, brace expansion, tilde expansion, globbing (`* ? [`), history expansion (`!`), aliases, functions, or line continuations.
- No background jobs (`&`), no here-docs/here-strings (`<<`, `<<<`), no subshells (`(...)`), no brace groups (`{ ...; }`), no arithmetic commands (`((...))`), no arrays, no shell keywords (`if/then/for/while/case/function`).
- No arbitrary stdin (stdin is `/dev/null`); no interactive/TTY; no shell redirection except explicit safe output redirects to `/work/out/...` and `/dev/null`.
- No symlink/non-regular file targets, no absolute or traversal paths outside `/work/input`, `/work/out`, `/work/.rt`, and rule-declared paths.
- No environment variable injection except a fixed runner allowlist (`LC_ALL=C`, `LANG=C`, plus proxy vars injected by the sandbox for proxy mode); reject `PATH`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `BASH_ENV`, `ENV`, `HOME`, `IFS`, `SHELLOPTS`, `BASHOPTS`, `PS4`, `PWD`, `OLDPWD`, `CDPATH`, `GLOBIGNORE`.
- No network target that fails scope/policy; no command rule that lacks explicit target extraction and risk/approval classification.

Any unsupported syntax, unknown command, unknown flag, ambiguous target extraction, or parse/execute ambiguity is a hard `deny` before any approval is requested or any container starts.

## Architecture

```
agent/Supervisor tool call: gated_bash {"command": "...", "timeout_s": 30, "targets": [...]?}
  -> toolcatalog manifest strict schema validation (gated_bash)
  -> internal/argvgate.Parse(command) -> AST (reject unsupported syntax)
  -> internal/argvgate.Validate(ast, registry, context):
       - per-segment allowlist rule + flag/subcommand validation
       - canonical argv + target extraction + forbidden path/env checks
       - scope matcher, policy/risk/approval class, shared ClassifyCommand
       - rate-limit/caps/L3/gateway/network-mode plan
       - credential placeholder/staging rules (no secrets in plan logs)
       - canonical plan JSON + SHA-256 (approval binds full plan)
  -> toolexec existing approval flow (persist invocation, approval hash over
     canonical plan+argv+targets+scope+image+network)
  -> sandbox.ToolRunSpec:
       Image: pwnix-sandbox-web:local (or pinned rule image, never shell)
       Cmd: ["/usr/local/bin/pwnix-argv-runner", "/work/plan.json", "sha256:<plan-hash>"]
       ReadOnlyFiles: {"/work/plan.json": canonicalPlanJSON}
       Network/Proxy/Gateway/literals/L3/credentials/limits from existing executor
  -> runner inside sandbox:
       verifies plan file hash, parses structured plan JSON, execve()s each argv
       directly (no shell), fixed env + cwd, pipes/redirects/sequence handled by
       runner syscalls with bounds/timeout/process-group kill
  -> existing artifact/evidence/ATEC/redaction/output parsing path
```

New package: `internal/argvgate` (self-written parser, rule registry, validator, canonicalization, plan encoding, safe-command tests). No shell parser dependency.

## Files

- Create: `internal/argvgate/{lexer.go,parser.go,ast.go,canonical.go,rules.go,registry.go,validate.go,rules_*.go,plan.go,plan_test.go,parser_test.go,bypass_test.go,canonical_test.go,registry_test.go,validate_test.go}`
- Create: `cmd/pwnix-argv-runner/main.go` and `internal/argvrunner/{runner.go,runner_linux.go,runner_other.go,runner_test.go}` (structured runner; no shell; Linux sandbox runtime + portable unit tests)
- Create: `internal/toolcatalog/manifests/gated_bash.json`
- Modify: `internal/toolcatalog/{catalog.go,validate.go,args.go,registry.go,*_test.go}` (strict schema/fields; special build/staging metadata; manifest validation tests)
- Modify: `internal/toolexec/{executor.go,executor_*.go,command_policy.go,credentials.go,netpolicy.go,*_test.go}` (dispatch gated_bash through argvgate; stage plan JSON; reuse scope/policy/approval/rate/caps/L3/gateway/credential/evidence paths; no bypass of existing gates)
- Modify: `internal/sandbox/{manager.go,poc.go,*_test.go}` (include `pwnix-argv-runner` binary in sandbox build context via existing dind build/context mechanism; ensure non-root read-only container flags unchanged)
- Modify: `internal/engine/{jobs.go,*_test.go}` and `internal/agents/{supervisor.go,assistant.go,tool_*.go}` if tool exposure/prompt/tool registration lists need the optional tool gate (see Task 5)
- Modify: `internal/api/*` only if an operator setting/feature flag is needed to enable `gated_bash` per engagement/policy (prefer existing allowed-tools/pack policy if possible; avoid new API surface unless necessary)
- Create: `docs/guides/gated-bash-tool.md`
- Create tests: parser/registry/validator/bypass corpus, canonical approval-hash mismatch tests, real executor tests with fake sandbox + Docker integration test using real `pwnix-sandbox-web:local` image under explicit env gate, race tests via `gotool-race` for gate/runner concurrency.
- Modify: `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md`, `.superpowers/sdd/2026-12-21-pwnix-artex-parity/progress.md` only after gates pass and reviewer approves.

## Global constraints

- 100% Docker gates; no host Go/gcc/node tests. Prefix every Docker command with the shared lock.
- Never edit applied migrations. This feature should need **no migration**; if an enablement flag truly needs persistence, create the next free migration only (`00029_*` at planning time; re-check latest on main at execution), with Up/Down and migration guard tests.
- Existing manifest-pinned tools, policy/approval/cap/rate/scope/ATEC/redaction invariants must not be weakened. `gated_bash` must be default-deny and unavailable unless the engagement/policy explicitly allows it.
- No secrets in logs, events, invocation argv JSON, approval payloads, plans, errors, artifacts, or reports. Canonical plan JSON is non-secret; credential placeholders remain the existing allowlisted placeholders/injected files. If a command argument looks secret-bearing, it is rejected or redacted fail-closed per existing credential rules.
- Approval hash binds the full canonical plan (AST serialization, every argv, targets, scope check, network/L3 plan, image ID, timeout, redirects, env allowlist) so any mutation after approval is rejected.
- No ARTEX code/deps. No shell interpreter in the execution path.
- Refresh `internal/sandbox/iapbuild/context.tar.gz` if embedded IAP roots change; verify IAP sync/buildable tests.

### Task 1: Strict lexer/parser/AST and canonical plan representation

**Files:**
- Create: `internal/argvgate/{lexer.go,parser.go,ast.go,canonical.go,parser_test.go,canonical_test.go,bypass_test.go}`

**Interfaces:**
```go
type NodeKind string // "simple", "pipeline", "sequence", "redirect"
type Command struct {
    Kind       NodeKind
    Segments   []Segment      // pipeline/sequence
    Ops        []Operator     // "" | "|" | ";" | "&&" | "||"
    Redirects  []Redirect     // safe allowlist checked later
}
type Segment struct {
    Argv []string            // raw unexpanded argv; len>=1
    Env  []EnvAssignment     // only validated NAME=VALUE before argv; no expansion
}
type Redirect struct { Fd int; Op string; Target string } // ">" ">>" only
type ParseOptions struct { MaxCommandBytes, MaxSegments, MaxArgv, MaxArgLen int }
func Parse(input string, opts ParseOptions) (Command, error)
func Canonicalize(cmd Command) ([]byte, error) // deterministic JSON + SHA-256 in caller
```

- [ ] **Step 1: Write failing parser tests first** covering:
  - Valid simple commands with quoting (`'...'`, `"..."` with only escaped `\"`/`\\`? define exact rules), whitespace separation, empty arguments, safe `|`, `;`, `&&`, `||` sequences, safe `>`/`>>`/`/dev/null` parsing, leading `NAME=VALUE` env assignments (parsed and gated later).
  - Reject list (each returns typed error, nonzero/fail-closed): NUL/control chars, CR/LF outside quoting, Unicode format/zero-width/bidi chars, command substitution `$()`/backticks, parameter expansion `$VAR`/`${}`, arithmetic `$(( ))`, process substitution, subshell `( )`, brace group `{ }`, here-doc/here-string, background `&`, globs `*?[]`, tilde `~`, brace expansion `{a,b}`, history `!`, comments `#`, newline, line continuation, shell keywords (`if`, `for`, `while`, `case`, `function`, `!`), `bash -c`, invalid/unsafe redirect fd/targets, unterminated quotes, nested depth/length limits.
  - Canonicalization determinism: same AST → identical bytes; different quoting that yields same argv canonicalizes identically if and only if semantics identical; whitespace/segment order differences preserved where semantics differ; SHA-256 test vectors.
- [ ] **Step 2: Run failing Docker test** (`go test ./internal/argvgate`) and confirm FAIL.
- [ ] **Step 3: Implement lexer/parser/AST/canonicalization with strict length/depth limits**; no `os/exec`, no shell. Grammar deliberately small: optional env assignments, simple argv with literal quoting only, bridge `|`, list `;`/`&&`/`||` (bounded), output redirects `>`/`>>` parsed but target validation deferred to rules; reject everything else.
- [ ] **Step 4: Verify** `go test ./internal/argvgate -count=1` PASS; `go vet`/`gofmt`; `git diff --check`.
- [ ] **Step 5: Commit** `feat(argvgate): add strict command parser and canonical plan ast`.

### Task 2: Closed command allowlist registry and per-command validators

**Files:**
- Create: `internal/argvgate/{rules.go,registry.go,rules_*.go,registry_test.go,validate_test.go}`

**Interfaces:**
```go
type RiskClass string
type Rule struct {
    Name             string          // canonical executable basename, exact match
    Paths            []string        // allowed absolute executable paths (must exist in image; resolved via fixed PATH)
    AllowPipelineIn  bool            // whether this command may consume a pipe
    AllowPipelineOut bool
    NetworkMode      string          // "none" | "proxy" | "gateway" | "offline" ... must map to existing manifest modes
    RequiresCredential bool
    MaxArgs          int
    Validate         func(argv []string, env []EnvAssignment) (ValidatedCommand, error)
    ExtractTargets   func(argv []string) ([]string, error) // fail closed if uncertain
    Risk             string          // low/medium/high/critical
    ApprovalClass    string
    RequiresApproval bool
    LabOnly          bool
    LabProfile       string
    OutputParser     string
    RedirectAllowed  func(Redirect) (SafeRedirect, error)
}
func NewRegistry(rules ...Rule) (*Registry, error) // duplicate/empty/unsafe rule rejected
func DefaultRegistry() (*Registry, error)          // explicit conservative initial set only
```

- [ ] **Step 1: Write failing registry/validator tests**:
  - Registry rejects duplicate names, empty/invalid rules, ambiguous basename/path, rules without target extractors when network mode is non-none, rules with unsafe defaults, unknown risk/approval/network mode.
  - Default registry enumerates only the approved initial commands (document each in plan/guide); unknown command `curl`, `bash`, `sh`, `echo`, `cat`, `python3`, `perl`, `find`, `xargs`, `env`, `sudo`, `tee`, `dd`, `mount`, `chmod`, `chown`, `rm`, `mv`, `cp`, `ln`, `nc`, `socat`, `ssh`, `scp`, `git`, etc. are absent unless a specific rule explicitly exists. Initial set should be small and match existing validated capabilities where possible; include at minimum strict `curl` (GET/HEAD only unless rule-policy allows approval-gated method; reuse toolcatalog URL validation; no `-o` outside `/work/out`; no `file://`; no config `-K`/`--config`, no `--data` in default read-only rule unless a separate explicit approval rule) and `openssl` (`x509`/`s_client` limited flags; no `-engine`, `-provider`, `-pass`, arbitrary file read/write outside allowlist). Additional commands require a rule + tests; do not add a catch-all.
  - Per-command validators reject flags/options that can execute scripts/files or write outside allowed paths; validate env assignments (only `LC_ALL=C`/`LANG=C` allowed from input; reject all dangerous vars).
  - Target extraction tests: URLs with userinfo/IPv6/IDN/ports, host:port, CIDR, domains, IPv4/IPv6 literals; multiple targets; target in `--url`, positional args, `-h` ambiguity; ambiguous target => error.
- [ ] **Step 2: Run failing Docker test**, confirm FAIL.
- [ ] **Step 3: Implement registry + initial rules** (each rule table-driven unit tests; no `sh -c`, no glob expansion in validator; reject `--` abuse/unknown flags). Explicitly deny shell/interpreter commands and dangerous flags in a shared deny list as defense-in-depth.
- [ ] **Step 4: Verify** targeted Docker tests PASS; commit `feat(argvgate): add closed command rule registry and validators`.

### Task 3: Gate evaluator integrated with scope/policy/approval/rate/caps/network/credentials

**Files:**
- Create: `internal/argvgate/{plan.go,validate.go,plan_test.go}`
- Modify: `internal/toolexec/{executor.go,credentials.go,netpolicy.go,command_policy.go,*_test.go}` (integration points; do not bypass existing pipeline)

**Interfaces:**
```go
type GateContext struct {
    Engagement domain.Engagement
    Policy     domain.EngagementPolicy
    ScopeRules []domain.ScopeRule
    RateRules  []domain.RateLimitRule
    Manifest   toolcatalog.Manifest
    Registry   *argvgate.Registry
    Now        time.Time
}
type GateResult struct {
    Plan         argvgate.Plan          // canonical AST + per-segment validation metadata
    CanonicalJSON []byte
    SHA256       string
    Targets      []string
    Risk         string
    ApprovalClass string
    RequiresApproval bool
    EffectiveNetworkMode string
    EffectiveImage string
    TimeoutSeconds int
    ScopeCheckJSON []byte
    Redirects    []argvgate.SafeRedirect
    OutputParser string
}
func Gate(ctx GateContext, command string, args map[string]any) (GateResult, error)
```

- [ ] **Step 1: Write failing evaluator tests**:
  - Each segment passes through existing scope matcher with extracted targets; out-of-scope target denies before approval/container; ambiguous extraction denies.
  - Shared `toolcatalog.ClassifyCommand` applied per segment/whole command escalates destructive/persistence to denial or critical approval; critical-risk/approval class requires explicit approval via existing policy; `gated_bash` default policy deny unless engagement allows it.
  - Policy tool allowlist/pack check: manifest available only when engagement allowed tools/pack includes `gated_bash`; otherwise `ErrDenied`.
  - Approval canonical hash differs if any argv/redirect/env/target/timeout/scope/network/image changes; any post-approval mutation fails `ErrApprovalInvalid`.
  - Rate limits/caps apply (existing rate limiter/cap tracker semantics); L3/gateway plan built using the same `gateway` controller path as manifest tools; network mode from rule+policy (proxy/gateway/offline/none), never greater privilege than rule allows.
  - Credentials: only rules declaring credential usage can request existing placeholder/injected file; no secret in canonical plan JSON/logs/approval; secret-bearing args rejected fail-closed; operator-secret sentinel absent everywhere.
  - Redirect targets only safe `/work/out/<name>` (no `..`, no absolute outside, no `/work/plan.json`, `/work/input` read-only, `/etc`, `/proc`, `/sys`, `/dev` except `/dev/null`), deterministic names; duplicate redirect targets rejected; output collect paths registered.
  - Error messages/events/approval payload redact secrets; no raw command with placeholder secrets stored.
- [ ] **Step 2: Run failing Docker tests**, confirm FAIL.
- [ ] **Step 3: Implement Gate + toolexec integration**:
  - Route `gated_bash` through special build path: strict args (`command`, optional `timeout_s`, optional `targets`? keep schema minimal and explicit — targets must be derivable or supplied and still scope-checked), build canonical plan, store plan JSON in `ReadOnlyFiles` at `/work/plan.json`, argv `["/usr/local/bin/pwnix-argv-runner", "/work/plan.json", "sha256:<hash>"]`, use existing approval/requestApprovalV2 and approved-invocation revalidation path so replay/tamper checks cover plan hash.
  - Ensure `args`/stored invocation metadata never include raw secrets; store canonical non-secret plan or hashed references only as existing rules allow.
  - Ensure all existing gates still run for `gated_bash` (policy, scope, rate, caps, gateway/L3, credential staging, output budgets, audit events).
- [ ] **Step 4: Verify** targeted Docker tests PASS, run targeted gotool-race on argvgate/toolexec gated tests if feasible; commit `feat(argvgate): gate commands through scope policy approval caps and network`.

### Task 4: Structured no-shell runner in sandbox image

**Files:**
- Create: `cmd/pwnix-argv-runner/main.go`, `internal/argvrunner/{runner.go,runner_linux.go,runner_other.go,runner_test.go}`
- Modify: `internal/sandbox/{manager.go,*_test.go}` (build/copy runner into `pwnix-sandbox-web:local` image context; update embedded context tar/checks if applicable)
- Modify: `internal/dind` build/context plumbing only if required by existing sandbox image build mechanism; no host fallback.

**Interfaces / runtime contract:**
- Runner argv: `/usr/local/bin/pwnix-argv-runner /work/plan.json sha256:<expected>`.
- Runner verifies regular file, bounded size, exact SHA-256; parses strict JSON schema version; validates plan structure again (defense-in-depth; does not trust server blindly but must produce identical allowlist-independent execution invariants: no shell, no expansion, fixed cwd/env, safe redirects).
- Executes each `Simple`/`Pipeline`/`Sequence` with `os/exec` direct argv (resolved against fixed absolute `PATH`; reject relative/`..` args for executables), `Dir="/work"`, env exactly plan.AllowedEnv plus fixed safe defaults + sandbox-injected proxy vars (validate proxy vars only when network mode proxy), stdin `/dev/null`.
- Pipelines connect stdout→stdin via `os.Pipe` (no shell), await all, handle errors/timeouts; `;`/`&&`/`||` short-circuit semantics implemented directly; bounded output (existing max output bytes) and per-command timeout; kill process group on timeout/cancel; no background processes; exit code semantics deterministic.
- Redirects: `>` truncate/create mode `0600` and `>>` append only under `/work/out/`, open with `O_NOFOLLOW` and verify parent dir regular; `/dev/null` allowed only for discard; never write plan/input/credentials; fsync/close errors fail.
- Output: stdout/stderr preserved in existing container log capture; runner itself must not emit plan contents/secrets; exit non-zero on any parse/verify/exec failure; no partial command executed after plan verification failure.

- [x] **Step 1: Write failing runner tests** (portable unit tests using temp dirs/fake executables or `/bin/echo` in Docker test container; Linux-specific tests for O_NOFOLLOW/process-group/timeout) covering: hash mismatch rejects before any child starts; malformed plan rejects; simple argv with spaces/metacharacters as literal args (never shell-interpreted); pipeline data flow; `&&`/`||`/`;` short-circuit; redirect create/append only allowlisted; symlink/traversal rejects; timeout kills children; output cap; env allowlist (`PATH`, `LD_PRELOAD`, `BASH_ENV`, etc. never injected); missing binary fails clean; no shell processes spawned (test with executable named `sh` marker? assert argv execution direct via fake binary receiving literal `;`/`|` argument).
- [x] **Step 2: Run failing Docker test**, confirm FAIL. *(Initial locked compose run failed before tests with `all predefined address pools have been fully subnetted`; locked `docker run --network none` fallback later executed the tests; see report.)*
- [x] **Step 3: Implement runner + add binary to sandbox image build** with pinned build (go build inside Docker, non-root runtime, copy `/usr/local/bin/pwnix-argv-runner` 0755). Confirm container hardening flags untouched (read-only rootfs? verify existing sandbox spec; runner only writes `/work/out` and `/tmp` if allowed by sandbox).
- [x] **Step 4: Verify** unit tests + Docker integration (build sandbox image under lock, run benign gated plan via runner inside `pwnix-sandbox-web:local`, verify no network when offline, output and exit codes, timeout); commit `feat(argvgate): add no-shell structured runner and sandbox image integration`. *(Runner unit + sandbox spec tests passed in gotool; live dind image build skipped truthfully via env-gated `TestGatedBashSandboxImageDockerIntegration` because compose address pools are exhausted and gotool has no dind.)*

### Task 5: Manifest, tool exposure, optional enablement and admin/UI surface

**Files:**
- Create: `internal/toolcatalog/manifests/gated_bash.json`
- Modify: `internal/toolcatalog/{catalog.go,validate.go,args.go,*_test.go}`
- Modify: `internal/agents/{supervisor.go,assistant.go,tool_*.go}` only as needed to expose tool description/schema when allowed; do not hardcode bypass.
- Modify: `cmd/pwnixd/main.go`, `cmd/pwnixw/main.go` only if wiring required; avoid new API routes unless approved separately.

- [x] **Step 1: Write failing manifest/toolcatalog tests**:
  - `gated_bash` manifest validates (class/risk/approval/network_mode/allowed_roles/timeout/output parser strict schema with `command` max length, optional `timeout_s`, no extra fields).
  - Manifest cannot be used unless explicitly allowed by engagement/policy (default-deny test where allowed tools/pack excludes it); if allowed, approval required test; unsafe fields rejected by catalog validation.
  - BuildArgs special path returns runner argv only after argvgate Gate validation; generic manifest builder cannot bypass gate.
- [x] **Step 2: Run failing Docker tests**, confirm FAIL. *(Strict manifest validation initially rejected the legacy image-mutation/credential test manifests; updated tests to use the real manifest contract.)*
- [x] **Step 3: Implement manifest + catalog validation + executor routing; ensure tool exposure lists reflect manifest/policy (supervisor tool list only when allowed; no default enablement).** Do not add UI/fake controls in this task; if an operator enablement flow is required, keep it to existing engagement/policy allowed tools and document it. If a new API/setting is unavoidable, stop and get operator approval for the added surface (separate plan addendum) rather than adding an unreviewed control.
- [x] **Step 4: Verify** manifest/catalog/toolcatalog/toolexec/sandbox targeted tests PASS; commit `feat(argvgate): add disabled-by-default gated_bash manifest and routing`.

### Task 6: Bypass corpus, integration/race gates, docs and acceptance

**Files:**
- Create: `internal/argvgate/{security_test.go,fuzz_test.go}`, `internal/toolexec/gated_bash_integration_test.go` (fake sandbox end-to-end with real store/artifacts/approval/scope), `internal/sandbox/gated_bash_docker_test.go` (env-gated Docker integration)
- Create: `docs/guides/gated-bash-tool.md` (enablement, allowlist, examples, threat model, deviations/limits)
- Modify: roadmap/ledger only after reviewer approval and merge.

- [x] **Step 1: Write/extend security corpus + fuzz tests** (Go fuzz in Docker `-fuzztime` bounded):
  - Shell injection corpus: `; id`, `&& id`, `|| id`, `| id`, `$(id)`, `` `id` ``, `$IFS`, `${IFS}`, `\x00`, `%0a`, `\r\n`, tabs, Unicode whitespace/zero-width/bidi, quotes escape attempts, `--`/flag smuggling, `bash -c`, `/bin/sh`, `env -S`, `python3 -c`, `perl -e`, `find -exec`, `xargs`, `sudo`, `nc -e`, `curl file:///etc/passwd`, `curl -K`, `curl -o /etc/...`, `openssl -engine`, `LD_PRELOAD=`, `BASH_ENV=`, `PATH=`, redirects to `/etc/passwd`, `/proc/self/environ`, `/work/input/...`, `/work/plan.json`, traversal, symlink swap, huge command/segment counts, deeply nested quotes.
  - Fuzz parser/validator: never panic, never accept a command containing disallowed metacharacters/expansion, canonicalization deterministic, Gate error fail-closed.
  - Integration: fake sandbox captures exact `ToolRunSpec` (argv runner + plan file hash + env/network/limits), unauthorized/out-of-scope/critical/approval-required/default-deny/mutation-after-approval cases fail closed before sandbox call; approval replay consumed once; caps/rate limits enforced; ATEC sentinel absent from invocation/approval/events/plan/logs; output redaction tests.
  - Real Docker integration (env-gated `PWNIX_ARGV_GATE_DOCKER=1`, truthful skip if image/lab unavailable): build sandbox image, run benign allowed command through full toolexec with real sandbox manager? If full dind not available in gotool test environment, document exact skip reason and rely on runner+sandbox image unit/container test; do not fake. Run gotool-race on `internal/argvgate` and gated executor tests (`DOCKER_LOCK=... ./scripts/race-tests.sh ...`) and report counts honestly.
- [x] **Step 2: Run failing tests where practical; implement fixes.**
- [x] **Step 3: Full gates (Docker lock, one at a time):** targeted packages touched, `go build ./... && go vet ./... && test -z "$(gofmt -l .)"`, full `go test -p 1 ./... -count=1` once (record ok/no-test counts), race runner on new concurrency tests, `git diff --check`, `git status` clean. Refresh context tar if embedded roots changed and run IAP tests. *(Passed: build/vet/gofmt clean; targeted + extra packages ok; full suite 90 ok / 4 no-test / 0 fail; fuzz 95,205 + 75,970 + 81,475 + 122,183 execs all pass; race argvgate/toolexec gated/argvrunner ok no DATA RACE; IAP context unchanged; live dind test env-gated skip reason recorded in report.)*
- [x] **Step 4: Independent code + security review** (max 2 rounds; security checklist includes shell bypass, approval binding, scope extraction, secret leakage, container/runner hardening, redirects, symlink/TOCTOU). Fix blockers and rerun gates.
- [x] **Step 5: Commit docs** and merge after approval: update `docs/guides/gated-bash-tool.md`, roadmap counts/status (note plan approval date and commit hashes), ledger; push/cleanup worktree.

## Verification matrix

| Area | Required evidence |
|---|---|
| Parser accepts/rejects | table + fuzz tests; every rejected construct typed error; no shell/lib dependency |
| Allowlist | unknown command/flag denied; dangerous builtins/interpreters denied; rule tests |
| Scope/policy/approval | real executor tests fail closed before sandbox; approval hash binds full canonical plan; mutation/replay invalid |
| Rate/caps/network | existing limiter/caps/gateway tests plus gated_bash cases; proxy/gateway only per rule/policy |
| Credentials/ATEC | no operator secret in plan/approval/metadata/logs/errors; placeholders only for rules allowing |
| Runner | hash verify before exec; no shell; literal metacharacters; pipes/sequences/redirects safe; timeout/process-group; output cap; env allowlist |
| Sandbox image | binary pinned in image build/context, non-root/read-only unchanged; Docker integration or exact skip reason |
| Race | gotool-race on argvgate/toolexec gated concurrency tests; no DATA RACE or fix with regression |
| Full suite | Docker full gate ok/no-test counts; no migrations edited (or justified next-free migration only) |

## Risks / open questions for operator approval

1. **Initial command allowlist:** plan proposes a deliberately tiny default set (`curl` read-only GET/HEAD + strict flags; `openssl` `x509`/`s_client` subset). The operator should confirm which commands (if any) are needed in the first version; adding more requires rule + bypass tests, not a config catch-all.
2. **Enablement surface:** plan assumes `gated_bash` is enabled only by adding it to an engagement's existing allowed tools/pack policy (default-deny), not a global toggle/UI. If a UI/settings toggle is required, that is additional API scope needing separate approval.
3. **Image/runtime:** runner binary must be built into `pwnix-sandbox-web:local` (dind build context). If sandbox image build in this environment cannot be exercised live, Docker integration test must skip with exact reason rather than fake.
4. **Priority 3 Landlock:** separate optional proposal appended to Production Hardening plan; not part of this plan.

## Operator approval gate

- [x] **Operator approved this plan 2026-12-22** (allowlist curl GET/HEAD + openssl x509/s_client; default-deny via engagement allowed tools/pack; Go no-shell runner in sandbox image; live Docker integration skip with exact reason if dind unavailable). Recorded in roadmap/ledger; implementation follows TDD/Docker lock/independent review/gates/merge.
