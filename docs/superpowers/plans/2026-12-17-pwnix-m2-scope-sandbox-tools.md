# Pwnix M2 - Scope, Policy, Sandbox (dind), rtguard, Rate Limits, Core Web Tools

This plan implements the M2 core required for safe, scope-guarded, rate-limited tool execution, plus the OWASP lab wiring. Binding design decisions are in `docs/superpowers/specs/2026-12-17-pwnix-m2-m3-delivery-addendum.md`.

**Goal:** engagement/scope/policy persistence and API, scope matcher, risk policy, rate limiter, tool catalog + argument builders, dind Docker Engine client + sandbox manager, central rtguard proxy, tool execution orchestrator with approvals/artifacts, functional M2 UI pages, lab target wiring, and the rtw provisioning startup.

**Non-goals (later plans):** CVE intel service, KB/curator, remaining Web MVP CLI tool images, Supervisor/engine/agents (M3), report generation, UI redesign.

## Global Constraints

- **GLOBAL MANDATORY — Tor-only Internet target egress (operator decision 2026-12-24):** every request to any Internet target or victim (HTTP/HTTPS/TCP/UDP/DNS, browser/scanners/recon/web/cloud/OSINT/partner/remote APIs, repo clone/fetch, OAST/notifications to Internet targets, PoC/replay, all engagements/roles/tools/jobs/APIs — NOT opt-in and NOT limited to anonymous/partner engagements) MUST use the Tor proxy chain (Tor SOCKS5 + DNS-over-Tor via the single shared `rtguard`/Tor egress guard). Direct dial/resolver, IPv6, system DNS, host networking, or any route bypassing Tor are forbidden. If Tor is unavailable/unbootstrapped/unhealthy/control or proxy fails/circuit fails, fail closed immediately with structured `tor_unavailable` (bounded Tor-only retries exhausted = terminal); NEVER retry/fallback over the real IP or direct connection. Real IP never enters logs/events/artifacts/approvals/reports/prompts/DB (Tor exit fingerprint hash only). Only explicitly private/internal local lab segments in operator policy are exempt; public/Internet resolution forces Tor. Tests/probes must prove the direct dialer/resolver is never called and Tor loss fails closed; if Tor egress is not wired yet for any path, Internet-target requests must fail closed `tor_unavailable` until wired. Full policy: `docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`.

- 100% Docker: host has only Docker/Compose. Build/test commands are `docker compose run --rm gotool ...` and `docker compose run --rm web ...`; never run host `go`, `node`, or `npm`.
- No host Docker socket. Sandbox orchestration talks only to `dind` (`DOCKER_HOST=tcp://dind:2375`).
- Go 1.26, module `pwnix`, `CGO_ENABLED=0`; SQLite WAL via `modernc.org/sqlite`; goose migrations; UTC timestamps layout `2006-01-02T15:04:05.000000000Z`; UUID string IDs; AES-256-GCM secrets never logged or returned raw.
- Protocols exactly `anthropic_messages`, `openai_responses`, `openai_chat`.
- Operator auth: local token in `auth.token` (0600), accepted as Bearer header or `rt_token` HttpOnly cookie.
- No placeholders. Every task ends with passing container tests and keeps all existing M1 tests green.
- Untrusted tool output is stored as an `untrusted` artifact; only sanitized/truncated snippets reach callers/LLMs.
- Unit tests use real SQLite temp stores and httptest/fake Docker Marshalling-free boundaries; do not mock the logic under test.

---

### Task 1: M2 Domain + migration + store (engagements, scope, policies, approvals, invocations, artifacts, rate limits)

**Files:**
- Create: `internal/domain/engagement.go` (Engagement, EngagementStatus, ScopeRule, ScopeRuleType, EngagementPolicy, ApprovalMode)
- Create: `internal/domain/security.go` (Approval, ApprovalStatus, RateLimitSettings, RateLimitRule)
- Create: `internal/domain/invocation.go` (ToolInvocation, ToolInvocationStatus, Artifact, ArtifactTrust)
- Create: `internal/store/migrations/00002_m2.sql`
- Create: `internal/store/engagements.go`, `internal/store/approvals.go`, `internal/store/invocations.go`, `internal/store/artifacts.go`, `internal/store/rate_limits.go`
- Create tests: `internal/store/m2_test.go` (or per-file tests)

**Interfaces:**
- `domain.Engagement{ID, Name, Client, ContractRef, AuthorizedBy, Notes string; ValidFrom, ValidTo time.Time; Status EngagementStatus; CreatedAt, UpdatedAt time.Time}`; `Status` values `draft|active|archived`; `func (e Engagement) Authorized(now time.Time) bool` (active + inside validity window; zero dates mean unbounded).
- `domain.ScopeRule{ID, EngagementID string; Type ScopeRuleType; Value, Ports, Note string; CreatedAt time.Time}`; types `domain|wildcard|url|ip|cidr|port|exclude`; `ScopeRuleType.Valid() bool`.
- `domain.EngagementPolicy{EngagementID string; ApprovalMode ApprovalMode; PassiveSourcesEnabled, AllowedPacksTools []string; MaxRatePerMin int; AutoWebResearch, CVEWatchEnabled bool; DefaultBudgetTokens int; UpdatedAt time.Time}`; approval modes `risk_based|strict`.
- `domain.RateLimitSettings{DefaultRequestsPerMinute, DefaultBurst, DefaultMaxConcurrent, DefaultDNSQueriesPerMinute, DefaultMaxRequestsPerRunPerDomain int; UpdatedAt time.Time; UpdatedBy string}`; migration seeds singleton row id=1 with 5/2/1/5/0.
- `domain.RateLimitRule{ID, Pattern string; RequestsPerMinute, Burst, MaxConcurrent, DNSQueriesPerMinute, MaxRequestsPerRunPerDomain int; Enabled bool; Note string; UpdatedAt time.Time}`.
- `domain.Approval{ID, RunID, NodeID, ToolInvocationID, Description, Risk, ProposedActionJSON, InvocationHash string; Status ApprovalStatus; Reason string; RequestedAt, ExpiresAt, DecidedAt time.Time}`; statuses `pending|approved|denied|expired`.
- `domain.ToolInvocation{ID, RunID, NodeID, ToolName, ArgsJSON, NormalizedArgvJSON string; Status ToolInvocationStatus; ContainerID string; ExitCode int; StdoutArtifactID, StderrArtifactID string; DurationMS int; ScopeCheckJSON, Risk, ApprovalID, RateLimitSnapshotJSON string; CreatedAt, UpdatedAt time.Time}`; statuses `queued|needs_approval|approved|denied|running|done|failed|interrupted`.
- `domain.Artifact{ID, RunID, Path, MediaType string; Size int64; SHA256, Provenance, Trust string; CreatedAt time.Time}`; trust values `trusted|untrusted|generated`.
- Store methods: CRUD for engagements; scope rules `AddScopeRule(ctx, rule)`, `ListScopeRules(ctx, engagementID)`, `DeleteScopeRule(ctx, id)`; policies `UpsertEngagementPolicy(ctx, p)`, `GetEngagementPolicy(ctx, engagementID)`; approvals `CreateApproval`, `GetApproval`, `ListApprovalsByStatus(status)`, `ListApprovalsByRun(runID)`, `DecideApproval(ctx, id, status, reason, decidedAt)` (pending only); tool invocations `CreateToolInvocation`, `UpdateToolInvocation`, `GetToolInvocation`, `ListToolInvocationsByRun`; artifacts `CreateArtifact`, `GetArtifact`, `ListArtifactsByRun`; rate limits `GetRateLimitSettings`, `UpsertRateLimitSettings`, `CreateRateLimitRule`, `ListRateLimitRules`, `UpdateRateLimitRule`, `DeleteRateLimitRule`.
- Sentinel errors: existing `store.ErrNotFound`; add `store.ErrConflict` for duplicate/illegal transitions.
- Migration schema: tables `engagements`, `scope_rules`, `engagement_policies`, `approvals`, `tool_invocations`, `artifacts`, `rate_limit_settings`, `rate_limit_rules` with columns matching the domain structs, `TEXT` timestamps, foreign keys with `ON DELETE CASCADE` to engagements, indexes on child engagement_id, approval status/run_id, tool_invocations run_id.

**Tests:**
- Migration idempotent; all tables exist; foreign key violation rejected (`PRAGMA foreign_keys`).
- CRUD and JSON field round-trips; UTC formatting; `Authorized` boundaries; approval pending->approved/denied and second decision conflict; rate limit defaults seeded; rule CRUD.

---

### Task 2: Scope matcher and risk policy engine

**Files:** `internal/scope/scope.go`, `internal/scope/scope_test.go`, `internal/policy/policy.go`, `internal/policy/policy_test.go`

**Interfaces:**
- `scope.ParseTarget(rawURL string) (Target, error)` returns normalized `Target{Scheme, Host, IP, Path string; Port int; Raw string}` (http/https only; default ports 80/443; lowercased host, trailing dot stripped).
- `scope.Compile(rules []domain.ScopeRule) (*Matcher, error)` validates rules (CIDR, wildcard shape, port range) and returns fail-closed matcher.
- `(*Matcher).CheckURL(rawURL string) MatchResult`, `(*Matcher).CheckHost(host string, port int) MatchResult` with `MatchResult{Allowed bool; MatchedRuleID, Reason string}`.
- Matching rules: if any `exclude` rule matches, deny. Otherwise require an allow rule: `domain` matches exact host and subdomains (`example.com` matches `a.example.com`); `wildcard` `*.example.com` matches subdomains only; `url` matches scheme+host+port and path prefix at segment boundary (empty path = any path); `ip` exact IP; `cidr` contains IP; `port` value matches a target port. Host/domain/wildcard/url/ip/cidr rules may constrain ports via their `Ports` field (comma-separated ints, empty = any); a `port` rule allows only that port globally. Empty rules = deny.
- `policy.ToolMeta{Name, Risk, Pack string; RequiresApproval bool; Class ToolClass; NetworkMode string}`; classes `internal|passive|active|web_research|intel|kb`.
- `policy.Evaluate(engagement domain.Engagement, p domain.EngagementPolicy, tool ToolMeta, now time.Time) Decision`; `Decision{Kind DecisionKind; Reason string}`, kinds `allow|require_approval|deny`.
- Policy rules: deny if engagement not active/authorized; deny if `AllowedPacksTools` is non-empty and tool not listed; `strict` always requires approval; under `risk_based`: high/medium require approval, low internal/kb allow, low passive allow when `PassiveSourcesEnabled` non-empty else deny, `web_research` allow when `AutoWebResearch` else require approval, unknown risk deny. `RequiresApproval` always forces approval except denial.
- Tests: table-driven matching for allow/deny/exclude/ports/CIDR/wildcard/url boundaries; policy matrix for strict/risk-based approval/passive/allowlist/auto web research.

---

### Task 3: Shared token-bucket rate limiter and rule matching

**Files:** `internal/ratelimit/limiter.go`, `internal/ratelimit/limiter_test.go`

**Interfaces:**
- `Rule{Pattern string; RequestsPerMinute, Burst, MaxConcurrent, DNSQueriesPerMinute, MaxRequestsPerRunPerDomain int; Enabled bool}` and `Settings{DefaultRequestsPerMinute, DefaultBurst, DefaultMaxConcurrent, DefaultDNSQueriesPerMinute, DefaultMaxRequestsPerRunPerDomain int}`.
- `New(settings Settings, rules []Rule, now func() time.Time) *Limiter`; `(*Limiter).Update(settings, rules)` swaps snapshot atomically.
- `(*Limiter).EffectiveRule(host string) (key string, rpm, burst, maxConc int)`: precedence exact host > longest domain suffix > wildcard > default; bucket key `rule:<pattern>` or `default`; host lowercased.
- `type LimitError struct{Reason string; RetryAfter time.Duration}` with `Error() string`.
- `Acquire(ctx, host, runID) (release func(), err error)`: token bucket refills at rpm/60 per sec with burst cap; waits up to 30s for token and concurrency slot (context-aware); returns `*LimitError` (`rate_limited` or `quota_exceeded`) on timeout/quota; tracks per-run-per-domain quota; release returns concurrency slot.
- `AcquireDNS(ctx, host, runID) error` uses DNS bucket (`DNSQueriesPerMinute` fallback to rpm) with same precedence and wait limit.
- `ResetRun(runID string)` removes run counters.

**Tests:** fake clock/waiter with short waits; precedence; shared bucket across run IDs; per-run quota; concurrency semaphore; refill/burst; Update; context cancellation.

---

### Task 4: Tool catalog, argument builders, rt-fetch wrapper

**Files:**
- Create: `internal/toolcatalog/catalog.go`, `internal/toolcatalog/validate.go`, `internal/toolcatalog/args.go`, `internal/toolcatalog/catalog_test.go`
- Create: `internal/toolcatalog/manifests/http_fetch.json`, `internal/toolcatalog/manifests/poc_runner.json` (embed via `//go:embed manifests/*.json`)
- Create: `cmd/pwnix-fetch/main.go`, `cmd/pwnix-fetch/main_test.go`
- Modify `go.mod`/`go.sum` via tidy for `github.com/santhosh-tekuri/jsonschema/v5` (strict JSON Schema validation).

**Interfaces:**
- `toolcatalog.Manifest{Name, Description, Pack, Image, Binary string; ArgvPrefix []string; InputSchema json.RawMessage; Risk, NetworkMode string; AllowedRoles []string; OutputParser string; TimeoutMaxS, MaxOutputBytes int; RequiresApproval bool; Version, Checksum string}`.
- `Load() ([]Manifest, error)` returns validated embedded manifests; `Get(name) (Manifest, bool)`; `List() []Manifest` copy.
- `Validate(m Manifest) error` (required fields; risk low/medium/high; network_mode none/proxy/gateway/research/local; positive limits; schema compiles; allowed roles non-empty; name unique).
- `(m Manifest) BuildArgs(args json.RawMessage) ([]string, error)` validates strict JSON Schema (unknown fields/limits rejected) and returns fixed argv prefix + tool-specific flags.
- Manifests:
  - `http_fetch` (`Pack: web-mvp`, risk medium, network proxy, approval true, timeout 30s, max output 262144, roles `recon|analyst|exploit|verifier`): schema `{method?: GET|HEAD, url: http(s) URL, max_bytes?: 1..2097152 (default 1048576)}`; argv prefix `/usr/local/bin/rt-fetch`, flags `-X <method> -url <url> -max-bytes <n>`.
  - `poc_runner` (`Pack: web-mvp`, risk high, network proxy, approval true, timeout 120s, max output 262144, roles `exploit|verifier`): schema `{script_artifact_id: string, interpreter: python3|bash, args?: []string max 10, timeout_s?: 1..120}`; argv `[<interpreter>, "/work/poc", args...]` (sandbox injects script file at `/work/poc`).
- `cmd/pwnix-fetch`: flags `-X GET|HEAD`, `-url`, `-max-bytes`; `http.Client` honoring `HTTP_PROXY/HTTPS_PROXY/ALL_PROXY` via `http.ProxyFromEnvironment`, 20s timeout; caps response read; prints JSON `{"status":200,"content_type":"...","body":"...","truncated":false}`; invalid flag/network error -> exit 1; HTTP status >=400 still prints JSON and exits 0. Tests with httptest (GET/HEAD, truncation, proxy env honored).

**Tests:** catalog loads two manifests; validation rejects invalid manifest; BuildArgs rejects unknown fields/bad URL scheme/out-of-range values, emits exact argv.

---

### Task 5: Docker Engine client (dind) and sandbox manager

**Files:**
- Create: `internal/dind/client.go`, `internal/dind/client_test.go`
- Create: `internal/sandbox/manager.go`, `internal/sandbox/manager_test.go`
- Modify: `internal/config/config.go` (`DockerHost` from `PWNIX_DOCKER_HOST` default `tcp://dind:2375`; `AssetsDir` from `PWNIX_ASSETS_DIR` default `/opt/pwnix-assets`)
- Modify: `docker/pwnixw.Dockerfile` (build stage builds `cmd/pwnixw`, `cmd/pwnixguard`, `cmd/pwnix-fetch`; runtime image copies binaries to `/usr/local/bin/pwnixw` and assets to `/opt/pwnix-assets/pwnixguard`, `/opt/pwnix-assets/pwnix-fetch`; keeps `ca-certificates`, non-root 65532, `/data` ownership)

**Interfaces (dind):**
- `New(baseURL string, hc *http.Client) (*Client, error)`; `NewFromEnv() (*Client, error)` (tcp:// only).
- Methods: `Ping(ctx) error`; `ImageInspect(ctx, ref) (bool, error)`; `PullImage(ctx, ref) error`; `BuildImage(ctx, tar io.Reader, tag string) error`; `NetworkCreate(ctx, name string, internal bool, subnet string, labels map[string]string) (string, error)`; `NetworkRemove(ctx, name) error`; `NetworkConnect(ctx, network, container string, aliases []string) error`; `ContainerCreate(ctx, name string, spec ContainerSpec) (string, error)`; `ContainerStart(ctx, id) error`; `ContainerWait(ctx, id) (int, error)`; `ContainerLogs(ctx, id) (stdout, stderr []byte, err error)` (demux 8-byte multiplexed Docker stream headers); `ContainerKill(ctx, id) error`; `ContainerRemove(ctx, id string, force bool) error`; `ContainerPutArchive(ctx, id, path string, tar []byte) error`.
- `ContainerSpec` fields: Image, Cmd, Env []string, User, WorkingDir, Entrypoint, ReadOnlyRootfs bool, Tmpfs map[string]string, Memory int64, PidsLimit *int64, NanoCPUs int64, CapDrop []string, SecurityOpt []string, NetworkMode string, PortBindings map[string][]PortBinding, AutoRemove bool, ExposedPorts map[string]struct{}; no host binds.
- Tests: httptest server asserting HTTP method/path/query/JSON bodies; streaming build/pull error lines surfaced; log demux; wait exit code; cleanup errors.

**Interfaces (sandbox):**
- `Manager{Engine *dind.Client; AssetsDir, GuardImage, SandboxImage, GuardName string; GuardAdminPort int; Now func() time.Time}`; `NewManager(engine, assetsDir) *Manager` defaults GuardImage `rtguard:local`, SandboxImage `pwnix-sandbox-web:local`, GuardName `rtguard`, GuardAdminPort 18080.
- `EnsureImages(ctx) error`: if missing, pull `alpine:3.22`, build `rtguard:local` from in-memory context (Dockerfile COPY `rtguard` binary, entrypoint, non-root user) and `pwnix-sandbox-web:local` (Dockerfile: alpine 3.22, apk add ca-certificates curl python3 bash, adduser uid 65532, COPY rt-fetch to `/usr/local/bin/rt-fetch`, create `/work` owned by 65532, USER 65532). Skip when ImageInspect reports present.
- `EnsureGuard(ctx, adminToken) (GuardEndpoint{AdminURL string}, error)`: ensure inner `rt-egress` network; remove stale guard if present; create guard container on `rt-egress` with admin port `18080/tcp` published to `0.0.0.0:18080` (dind-net side), env `PWNIX_GUARD_ADMIN_TOKEN`, hardening flags, start, wait admin `/admin/health` ready within 15s.
- `EnsureEngagementNetwork(ctx, engagementID, proxySecret) (NetworkInfo{Name, ProxyURL string}, error)`: create/reuse internal inner network `rt-eng-<shortid>`; connect guard container with alias `rtguard`; return proxy URL `http://<engagementID>:<proxySecret>@rtguard:8080`.
- `RunTool(ctx, spec ToolRunSpec) (ToolRunResult, error)`: spec has EngagementID, RunID, ContainerName, Image, Cmd []string, Env map[string]string, NetworkName, ProxyURL string, Timeout time.Duration, Files map[string][]byte (paths like `/work/poc`). Creates ephemeral container with hardening (CapDrop ALL, SecurityOpt no-new-privileges, ReadOnlyRootfs true, Tmpfs `/tmp`, Memory 512 MiB, PidsLimit 256, NanoCPUs 500m, User `65532:65532`, NetworkMode internal network, no binds), adds proxy env vars (`HTTP_PROXY/HTTPS_PROXY/ALL_PROXY` and lowercase), uploads files via PutArchive tar, starts, waits with timeout (kill on timeout), reads logs, always removes container force. Result: ExitCode, Stdout, Stderr []byte, Duration.
- Tests with fake engine: verify hardening flags, env, files tar, timeout kill/remove, cleanup on error, image build tar context presence.

---

### Task 6: rtguard service (HTTP proxy + CONNECT + admin API) + Dockerfile

**Files:**
- Create: `internal/rtguard/server.go`, `internal/rtguard/server_test.go`
- Create: `cmd/pwnixguard/main.go`
- Create: `docker/pwnixguard.Dockerfile` (documented outer build: golang build stage + alpine runtime with binary, ca-certificates, non-root 65532)

**Interfaces (`internal/rtguard`):**
- Snapshot types: `PolicySnapshot{Version int64; Engagements map[string]EngagementGuard}`; `EngagementGuard{Rules []Rule; ProxySecret string; RateSettings ratelimit.Settings; RateRules []ratelimit.Rule}`; `Rule` mirrors domain scope rule type/type/value/ports (`type domain|wildcard|url|ip|cidr|port|exclude`). Conversion helper from domain lives in caller/server.
- `AuditEntry{Seq int64; TsUTC, EngagementID, Host, Method, Action, Reason, Rule string; Port, Status int; WaitMS int64}`.
- `Server` built with `Config{AdminToken string; Resolver interface{ LookupIP(ctx, host) ([]net.IP, error) }; Now func() time.Time; Dialer func(ctx, network, addr) (net.Conn, error)}` (defaults net.DefaultResolver / net.Dialer); `ProxyHandler() http.Handler`, `AdminHandler() http.Handler`.
- Admin:
  - `POST /admin/policy` (Bearer adminToken required): validate snapshot, atomically replace, return `{"version": n}`.
  - `GET /admin/health`: `{"status":"ok"}` (require admin token).
  - `GET /admin/audit?since=<seq>`: return entries after seq and next_seq; bounded ring buffer (e.g. 1000 entries).
- Proxy:
  - Authenticate engagement via Proxy-Authorization Basic (username=engagementID, password=proxy secret) or URL userinfo; missing/unknown/wrong -> 407/403 + audit (fail-closed). Missing snapshot -> deny.
  - Target from absolute request URL (HTTP) or CONNECT host:port; default ports 80/443.
 Scope evaluation: host/domain/wildcard/url/ip/cidr/port allow rules + exclude wins; resolve hostname via Resolver (no IP literal resolution); require a resolved IP allowed by explicit IP/CIDR or host rule AND block private/loopback/link-local/metadata unless explicit IP/CIDR allow rule matches; pick validated IP; exclude wins; fail closed.
  - Rate limiting: call Limiter.Acquire(ctx, host, engagementID) (DNS acquire when resolving hostname); on `*ratelimit.LimitError` write 429 + `Retry-After` seconds + audit action `rate_limited`/`quota_exceeded`; otherwise release after response completes.
  - Forwarding: HTTP uses a custom transport dialing the validated IP; preserve method/path/body/headers except hop-by-hop/Proxy-Authorization; copy status/headers/body; CONNECT validates + rate limits then dials validated IP and tunnels bytes bidirectionally with 200 response. Do not follow redirects.
  - Audit allow/deny/429 with seq incrementing; thread-safe.
- `cmd/pwnixguard/main.go`: env `PWNIX_GUARD_ADMIN_TOKEN` (required), `PWNIX_GUARD_PROXY_ADDR` (default `:8080`), `PWNIX_GUARD_ADMIN_ADDR` (default `:18080`); JSON logging via internal/logging; graceful shutdown.
- Dockerfile matches runtime (alpine, non-root, ca-certificates, binary).

**Tests:** httptest upstream with scope allowing `127.0.0.1` and port; allow succeeds through proxy; out-of-scope/excluded/port denied + audit; private IP allowed only with explicit IP rule; fail-closed missing snapshot/bad creds; 429 with Retry-After; admin auth/policy swap/audit paging; CONNECT allow/deny smoke; resolver errors deny.

---

### Task 7: Tool execution orchestrator (scope/policy/approval/sandbox/artifacts)

**Files:**
- Create: `internal/artifacts/store.go`, `internal/artifacts/store_test.go`
- Create: `internal/toolexec/executor.go`, `internal/toolexec/executor_test.go`

**Interfaces:**
- `artifacts.Store{Records *store.Store; Dir string}`; `Put(ctx, runID, provenance, trust, mediaType string, data []byte) (*domain.Artifact, error)` writes `Dir/<sha256>` atomically, records metadata; `Read(ctx, id string, maxBytes int64) ([]byte, *domain.Artifact, error)`; `SanitizeSnippet(data []byte, maxChars int) string` strips control chars, caps length, returns text.
- `toolexec.Executor` dependencies: `Store *store.Store`, `Artifacts *artifacts.Store`, `Sandbox SandboxRunner` interface (`EnsureEngagementNetwork`, `RunTool`), `Guard GuardPusher` interface (`PushPolicy(ctx, snapshot) error`), `Now func() time.Time`, `ProxySecret func(engagementID string) string`. Add an adapter from `sandbox.Manager` + admin HTTP client to these interfaces.
- `ExecuteRequest{Engagement domain.Engagement; Policy domain.EngagementPolicy; ScopeRules []domain.ScopeRule; RateRules []domain.RateLimitRule; RateSettings domain.RateLimitSettings; RunID, NodeID, ToolName string; Args json.RawMessage; ApprovalID string}`.
- `ExecuteResult{Invocation domain.ToolInvocation; Output string; Artifacts []domain.Artifact}`.
- Errors: `*ApprovalRequiredError{ApprovalID string; Approval domain.Approval}`; sentinel `ErrDenied`, `ErrScopeDenied`, `ErrApprovalInvalid`.
- Flow:
  1. Load manifest; BuildArgs; compile scope; scope-check explicit target URLs (http_fetch URL); policy.Evaluate.
  2. Compute `invocation_hash = sha256(toolName + canonical args JSON + sorted scope rules JSON + manifest.Image + manifest.Checksum)`.
  3. Approval handling: if required and no Approved ID -> create pending approval (expires now+15m) + tool_invocation needs_approval; return ApprovalRequiredError. With ApprovalID: verify approval exists, status approved, hash matches, not expired, not already consumed by another running/done/failed invocation; else ErrApprovalInvalid; mark approved.
  4. `poc_runner`: load script artifact bytes from artifact store (error if missing/not artifact). `http_fetch`: no files.
  5. Push policy snapshot to Guard (scope rules, rate settings/rules, proxy secret, version bump); ensure engagement network; create tool invocation status running; call Sandbox.RunTool with manifest image/cmd/env(proxy URL via network info)/files/timeout; measure duration; store stdout/stderr artifacts (untrusted), update invocation status done/failed with container ID, exit code, artifacts, duration; parse output:
     - `http_fetch`: parse JSON from rt-fetch; store body as untrusted artifact; output = sanitized snippet with status/content_type/sha/truncated.
     - `poc_runner`: output = sanitized stdout + stderr snippet + exit code.
  6. Return result.
- Tests (real SQLite + fake sandbox/guard + artifact temp dir): approval required -> approve -> hash/expiry/consumption checks; scope denial; policy denial; sandbox error/exit failure; artifact write/read + path traversal safety; http_fetch JSON parsing/snippet; poc files uploaded; guard snapshot push.

---

### Task 8: M2 API endpoints + functional UI pages

**Files:**
- Create: `internal/api/engagements.go`, `internal/api/rate_limits.go`, `internal/api/approvals.go`, `internal/api/tools.go`, `internal/api/artifacts.go`
- Create tests: `internal/api/engagements_test.go`, `internal/api/rate_limits_test.go`, `internal/api/approvals_test.go`, `internal/api/tools_test.go`
- Modify: `internal/api/server.go` (register routes; keep existing routes)
- Web: `web/lib/api.ts`, `web/lib/token.ts` (shared token hydration), `web/components/AppNav.tsx`; pages `web/app/[locale]/engagements/page.tsx`, `web/app/[locale]/engagements/[id]/page.tsx`, `web/app/[locale]/settings/rate-limits/page.tsx`, `web/app/[locale]/approvals/page.tsx`; modify `web/components/ProvidersClient.tsx` to use AppNav/API helper; update `web/messages/en.json`, `web/messages/vi.json` (same keys).

**API routes (authenticated unless noted):**
- `GET/POST /api/v1/engagements`; `GET/PUT/DELETE /api/v1/engagements/{id}`; `POST /api/v1/engagements/{id}/activate`, `/archive`.
- `GET/POST /api/v1/engagements/{id}/scope-rules`; `DELETE /api/v1/engagements/{id}/scope-rules/{ruleID}`.
- `GET/PUT /api/v1/engagements/{id}/policy`.
- `GET/PUT /api/v1/settings/rate-limits`; `GET/POST /api/v1/settings/rate-limits/rules`; `PUT/DELETE /api/v1/settings/rate-limits/rules/{id}` (validate positive values).
- `GET /api/v1/approvals?status=pending`; `POST /api/v1/approvals/{id}/approve|deny` with `{"reason":"..."}`.
- `GET /api/v1/tools`: manifest list (name, description, pack, risk, network_mode, input_schema, requires_approval, allowed_roles, timeout_max_s).
- `GET /api/v1/artifacts/{id}` metadata; `GET /api/v1/artifacts/{id}/content`: text/plain, attachment disposition, `X-Content-Type-Options: nosniff`, CSP sandbox; no HTML.
- Validation helpers reuse existing `decodeJSON`/`writeError`; 400 validation, 404 not found, 409 conflict.

**UI functional pages (before redesign):** shared nav (Providers, Engagements, Approvals, Settings/Rate Limits) and token input persisted in localStorage; engagements list/create + detail (scope rules add/delete, policy form, activate/archive); rate limits settings + rules CRUD; approvals list + approve/deny; EN/VI keys parity; no raw HTML; API error display.

**Tests:** httptest CRUD/auth/validation tests for each route; `docker compose run --rm web npm test` and `npm run build` export; verify new routes exist in `web/out`.

---

### Task 9: Lab compose + rtw provisioning wiring + real smoke

**Files:**
- Modify: `compose.yaml`: add `lab` service (profile `lab`, OWASP Juice Shop pinned image, `networks: lab-net` with static IP `172.31.240.10`, ports `127.0.0.1:3000:3000`); add `lab-net` with ipam subnet `172.31.240.0/24`; add `lab-net` to `dind` service networks; add `rtw` env `PWNIX_DOCKER_HOST=tcp://dind:2375`, `PWNIX_ASSETS_DIR=/opt/pwnix-assets` (already DOCKER_HOST exists).
- Create: `scripts/pwnix-lab.sh` (or extend `scripts/pwnix-docker.sh`) for `lab-up`, `lab-down`, `lab-status`; create `scripts/lab-smoke.sh`.
- Modify: `cmd/pwnixw/main.go`: on startup create dind client, `sandbox.NewManager`, ensure images, ensure guard (admin token generated from crypto/rand, pass to guard container + write to local memory), log ready; keep signal wait; exit non-zero on provisioning error.
- Create: `internal/sandbox/guardclient.go` with `AdminClient{BaseURL, Token}` methods `Health(ctx)`, `PushPolicy(ctx, snapshot)`, `AuditSince(ctx, seq)`; tests with httptest.
- Create integration verification script/commands: start `docker compose up -d --wait dind rtw`, assert rtw logs ready and `docker compose exec dind docker ps` shows guard container; start lab (`--profile lab`) and assert `curl 127.0.0.1:3000` reachable; verify guard admin reachable at http://dind:18080 from rtw For real end-to-end tool call to lab, leave to M3 worker loop; but M2 acceptance requires at least manager provisioning tested live.

**Tests:** unit tests for AdminClient; live verification documented in report with command output (images built in dind, guard running, lab healthy). Keep `docker compose down` cleanup after.

---

## Completion criteria for M2

- `docker compose run --rm gotool go test ./...` green; `docker compose run --rm web npm test` green + static build.
- Real stack provisioning: `dind` images built, `rtguard` container running, lab healthy via profile.
- No host Docker socket/host toolchain; no plaintext secrets in logs/artifacts; docs updated where interfaces changed.
