# Pwnix — OWASP Top 10 Lab Phase 2 Acceptance Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Run and prove the complete production matrix on the official pinned OWASP lab after M11: lab lifecycle, tools/harness, planner/worker/supervisor, negative auth/scope/approval/rate-limit tests, PoC/verification, reports/exports/graph/Navigator, script/session runtime, chain-map query, U7 full capture, knowledge FTS, `rtexport` datasets, ATEC evidence custody, security scans, screenshots, acceptance report and cleanup.

**Architecture:** Reuse the Phase 1 lab (`docs/guides/owasp-top10-lab.md`, map JSON, `internal/owasplab`, `cmd/pwnixlabmap`, `scripts/owasp-lab.sh`), U4 report/PoC, U7 capture/knowledge/`cmd/pwnixexport`, V3 campaign gates and the production-hardening `internal/evidence` contract. Add only a read-only acceptance runner (`cmd/rtaccept`), an internal `labmap_query` tool adapter, a shell orchestrator and Playwright live-stack screenshots. No new lab target modes/profiles/mocks in M9/M10/M11; no duplicate map, capture, export or redaction implementation.

**Tech Stack:** Go 1.26, chi API, SQLite/WAL, Docker Compose (dind/rtd/rtw + `lab-owasp10`), Next.js UI, Playwright 1.66.1, Bash.

## Global Constraints

- **GLOBAL MANDATORY — Tor-only Internet target egress (operator decision 2026-12-24):** every request to any Internet target or victim (HTTP/HTTPS/TCP/UDP/DNS, browser/scanners/recon/web/cloud/OSINT/partner/remote APIs, repo clone/fetch, OAST/notifications to Internet targets, PoC/replay, all engagements/roles/tools/jobs/APIs — NOT opt-in and NOT limited to anonymous/partner engagements) MUST use the Tor proxy chain (Tor SOCKS5 + DNS-over-Tor via the single shared `rtguard`/Tor egress guard). Direct dial/resolver, IPv6, system DNS, host networking, or any route bypassing Tor are forbidden. If Tor is unavailable/unbootstrapped/unhealthy/control or proxy fails/circuit fails, fail closed immediately with structured `tor_unavailable` (bounded Tor-only retries exhausted = terminal); NEVER retry/fallback over the real IP or direct connection. Real IP never enters logs/events/artifacts/approvals/reports/prompts/DB (Tor exit fingerprint hash only). Only explicitly private/internal local lab segments in operator policy are exempt; public/Internet resolution forces Tor. Tests/probes must prove the direct dialer/resolver is never called and Tor loss fails closed; if Tor egress is not wired yet for any path, Internet-target requests must fail closed `tor_unavailable` until wired. Full policy: `docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`.

- Read the Phase 2 spec `docs/superpowers/specs/2026-12-19-pwnix-owasp-lab-phase2-acceptance.md`, `docs/guides/owasp-top10-lab.md`, `docs/guides/training-data-pipeline.md`, the U4/U7 plans and the production-hardening ATEC contract before coding.
- Task 1 is a mandatory post-M11 contract gate. M11 is not landed at planning HEAD `320047c`; verify actual routes/commands/flags/APIs at execution and adapt this plan. Do not guess U4 report routes, U7 capture fields, `rtexport` flags, V3 campaign gates or M11 evidence flags.
- Docs-only at this stage? No: this plan is implemented later; every task must run Docker verification and commit. Do not change M9/M10/M11 target modes. Lab is localhost-only; never expose ports; tear down.
- Docker-only for Go/web/scripts/integration. No host `go test`, `npm`, `go build`.
- Never print/pass operator secrets or raw target evidence in argv/logs. Provider keys come from a 0600 file or DB-encrypted provider profile; target proof values go through the ATEC evidence service. Screenshots must not contain operator secrets; synthetic lab target proof may appear in the evidence/report views.
- ATEC: authorized target proof values (lab challenge flags/secrets, synthetic keys/seeds/keystores, DB/source/env excerpts, session/auth tokens, private messages) are **required evidence**. Capture/retain encrypted with provenance/hash/custody/audit/retention; include raw values in the evidence UI/verifier/report and opt-in dataset. Operator secrets (`SecretClassOperator`) are always redacted; lab seeds (`SecretClassLabSeed`) are masked unless promoted as target proof. Do not add blanket “no secrets” assertions.
- Fake-LLM runs may exercise structure but cannot satisfy U7/capture/dataset or supervisor/planner acceptance. Final acceptance requires at least one real provider run or an explicit operator waiver recorded as a limitation.
- No push; no cherry-pick. Do not stage `.superpowers/`, `.commandcode/`, generated web output or secrets (synthetic lab proof values are allowed only in the committed report/assets).
- Gated live/real checks record exact reasons when unavailable; no fake pass.

## File Structure

- `internal/owasplab/` — canonical map + docs copy, matrix/requirements, `labmap_query` adapter, acceptance contract tests.
- `cmd/rtaccept/` — API/store acceptance runner: health/readiness/lab, tools/harness, engagement/run/approval negatives, PoC/report, session/script/map, capture/knowledge/export, ATEC boundary, JSON/summary.
- `internal/toolcatalog` or the actual post-M8 internal-tool registry — register `labmap_query`; no new tool execution path.
- `scripts/owasp-lab-acceptance.sh` — lifecycle/orchestration, provider setup, `rtaccept`, `rtexport`, screenshots, cleanup.
- `scripts/owasp-lab-verify.sh` — pinned digest/health/isolation/cleanup checks (Task 2).
- `web/tests/browser/owasp-phase2.spec.ts` — live-stack screenshots/UI checks.
- `docs/superpowers/reports/${REPORT_DATE}-owasp-phase2-baseline.md` and `...-owasp-phase2.md` — execution evidence.
- `docs/guides/owasp-top10-lab.md`, `docs/guides/owasp-top10-lab.map.json`, `internal/owasplab/labmap.json` — status/wording updates, no forks.

---

### Task 1: Post-M11 contract gate, map/guide reconciliation and baseline

**Files:**
- Create: `internal/owasplab/phase2_contract_test.go`, `docs/superpowers/reports/${REPORT_DATE}-owasp-phase2-baseline.md`.
- Modify: `internal/owasplab/labmap.json`, `docs/guides/owasp-top10-lab.map.json` (must remain byte-identical copies), `docs/guides/owasp-top10-lab.md`; `internal/owasplab/owasplab_test.go` only if a new validation assertion is needed.
- Record actual contracts: `GET /api/v1/tools`, U4 report/PoC/export routes, V3 campaign/report gate/trigger/skills, U7 `trace_capture_mode`/blob/`rtexport`, production-hardening `internal/evidence` APIs, M11 partner/flag exemption.

**Interfaces:**
- Baseline report sections: `Planning HEAD`, `Lab assets`, `Map status deltas`, `Tool catalog`, `Harness routes`, `U4 report/PoC`, `V3 campaign gates`, `U7 capture/export`, `ATEC contract`, `Gap register`, `Deviations`.
- `phase2_contract_test.go` asserts the report exists and covers those sections; map/docs copy equality; `owasplab.Validate()`; no `planned` status for a tool proven present in the actual catalog/registry; guide contains ATEC class language and no blanket “scrub target secrets” statement.
- `cmd/pwnixlabmap` CLI remains unchanged except bug fixes; internal tool adapter is Task 6.

**Steps:**
- [ ] **Step 1: Write the failing contract test**

```go
package owasplab

import (
    "os"
    "strings"
    "testing"
)

func TestPhase2BaselineAndMap(t *testing.T) {
    path := os.Getenv("PWNIX_OWASP_BASELINE")
    if path == "" { t.Fatal("PWNIX_OWASP_BASELINE is required") }
    b, err := os.ReadFile(path)
    if err != nil { t.Fatal(err) }
    for _, section := range []string{"Lab assets", "Map status deltas", "Tool catalog", "U4 report/PoC", "V3 campaign gates", "U7 capture/export", "ATEC contract", "Gap register", "Deviations"} {
        if !strings.Contains(string(b), section) { t.Errorf("baseline missing %q", section) }
    }
    if err := Validate(); err != nil { t.Fatal(err) }
}
```

- [ ] **Step 2: Run it and confirm failure**

```bash
docker compose run --rm gotool sh -c 'PWNIX_OWASP_BASELINE=docs/superpowers/reports/$(date -u +%F)-owasp-phase2-baseline.md go test ./internal/owasplab -run TestPhase2BaselineAndMap -count=1'
```

- [ ] **Step 3: Inspect actual post-M11 contracts**

```bash
docker compose run --rm gotool go test ./internal/owasplab ./cmd/pwnixlabmap -count=1
docker compose run --rm gotool go run ./cmd/pwnixlabmap --list --json | head
rg -n 'Route\("/api/v1|Get\("/api/v1|Post\("/api/v1' internal/api/server.go internal/api/*.go
rg -n 'trace_capture_mode|TraceCapture|dataset_exports|knowledge' internal/api internal/trajectory internal/knowledge cmd/pwnixexport
rg -n 'campaign|report_gate|convergence|request_report|trigger' internal/api internal/domain | head -80
rg -n 'FlagExemptor|SecretClass|target_evidence|Exempt' internal docs/superpowers/plans | head -80
docker compose config --services
```

- [ ] **Step 4: Update map/guide statuses and ATEC wording**

- Mark tools existing only when the actual catalog/manifest proves them; keep `planned` with a source plan otherwise.
- Update guide “redaction” language to classify operator secrets vs target evidence/lab seeds; add lab proof examples (WrongSecrets flag, Juice Shop challenge proof, WebGoat lesson proof).
- Keep canonical `internal/owasplab/labmap.json` and docs copy byte-identical; run the equality test.
- Do not add new map apps/categories/chains. No duplicate matrix.

- [ ] **Step 5: Write the baseline report, re-run tests, commit**

```bash
docker compose run --rm gotool sh -c 'PWNIX_OWASP_BASELINE=docs/superpowers/reports/$(date -u +%F)-owasp-phase2-baseline.md go test ./internal/owasplab ./cmd/pwnixlabmap -count=1'
git add internal/owasplab docs/guides/owasp-top10-lab.map.json docs/guides/owasp-top10-lab.md "docs/superpowers/reports/$(date -u +%F)-owasp-phase2-baseline.md"
git commit -m "docs(owasp): reconcile phase 2 contracts and map statuses"
```

---

### Task 2: Lab bring-up, digest/health verification, isolation and cleanup

**Files:**
- Create: `scripts/owasp-lab-verify.sh`, `internal/owasplab/lab_script_contract_test.go`; extend `docs/guides/owasp-top10-lab.md` with Phase 2 acceptance commands/limitations.
- Modify: `scripts/owasp-lab.sh` only for verified bug fixes (not behavior/scope changes); no new services.

**Interfaces:**
- `scripts/owasp-lab-verify.sh [--json]`:
  - `docker compose --profile lab-owasp10 config` and service/image/digest checks against the map;
  - `./scripts/owasp-lab.sh up`, `smoke`, `urls`, `status`;
  - container health/running/port bindings (`127.0.0.1` only), network membership (`lab-net`, not `control`/`dind-net`);
  - dind-to-lab reachability for `172.31.240.10:3000`, `.11:8080`, `.12:8080` via a bounded inner test; skip with reason if dind unavailable;
  - cleanup `down`; assert no lab containers left; no global compose down.
- Script strict mode, bounded timeouts, JSON summary, no operator secrets or raw target evidence in argv/logs.

**Steps:**
- [ ] **Step 1: Failing script contract test**

```go
func TestOWASPLabVerifyContract(t *testing.T) {
    b, err := os.ReadFile("../../scripts/owasp-lab-verify.sh")
    if err != nil { t.Fatal(err) }
    s := string(b)
    for _, want := range []string{"set -euo pipefail", "COMPOSE_PROJECT_NAME", "lab-owasp10", "owasp-lab.sh up", "smoke", "down"} {
        if !strings.Contains(s, want) { t.Errorf("missing %q", want) }
    }
    if strings.Contains(s, "docker compose down -v") || strings.Contains(s, "set -x") { t.Fatal("unsafe global cleanup/trace") }
}
```

- [ ] **Step 2: Run failing test**

```bash
docker compose run --rm gotool go test ./internal/owasplab -run TestOWASPLabVerifyContract -count=1
```

- [ ] **Step 3: Implement verify script and run the lab lifecycle**

```bash
./scripts/owasp-lab-verify.sh --json
./scripts/owasp-lab.sh up
./scripts/owasp-lab.sh status
./scripts/owasp-lab.sh urls
./scripts/owasp-lab.sh smoke
docker inspect --format '{{.Config.Image}}' "$(docker compose --profile lab-owasp10 ps -q lab)"
docker compose --profile lab-owasp10 ps -a
./scripts/owasp-lab.sh down
docker compose --profile lab-owasp10 ps -a
```

Record exact output; if a host port is occupied, use documented overrides consistently (subnet + all static IPs together). If digests/images cannot pull, record blocked with reason; do not substitute unpinned images.

- [ ] **Step 4: Commit**

```bash
git add scripts/owasp-lab-verify.sh internal/owasplab/lab_script_contract_test.go docs/guides/owasp-top10-lab.md
git commit -m "test(owasp): add phase 2 lab preflight and isolation checks"
```

---

### Task 3: `cmd/rtaccept` foundation — API client, health/readiness, tool catalog and harness checks

**Files:**
- Create: `cmd/rtaccept/main.go`, `client.go`, `runner.go`, `checks.go`, `main_test.go`, `runner_test.go`; `internal/owasplab/acceptance_matrix.go`, `acceptance_matrix_test.go`; `internal/ops/scripts_contract_test.go` additions.
- Modify: `docker/pwnixd.Dockerfile` to build/copy `rtaccept` (and later `rtexport` in Task 7) into the runtime image, so it can read `/data` as the `rt` user.

**Interfaces:**
```go
type Client struct { BaseURL, Token string; HTTP *http.Client }
func NewClient(baseURL, tokenFile string) (*Client, error)
func (c *Client) Do(ctx context.Context, method, path string, body any, out any) error

type Check struct {
    Name, Status string // pass|fail|skip|blocked
    Detail string
    Artifacts []string
    Hashes []string
}
type Runner struct {
    Client *Client
    DataDir string
    Store *store.Store       // optional, read-only/in-process checks
    Evidence *evidence.Service
    Now func() time.Time
    OutDir string
}
func (r *Runner) CheckHealth(ctx context.Context) Check
func (r *Runner) CheckToolCatalog(ctx context.Context, app string) Check
func (r *Runner) CheckHarness(ctx context.Context) Check
func (r *Runner) CheckLabLifecycle(ctx context.Context) Check
```
- Flags: `-api-url`, `-token-file`, `-data-dir`, `-out`, `-app`, `-category`, `-require-live`, `-include-target-evidence`, `-screenshot-dir`, `-json`, `-timeout`, `-phase` (health|harness|tools|agent|report|runtime|capture|all).
- JSON summary: environment, commit/version, checks, skip/block reasons, artifacts/hashes; no operator secrets or raw target evidence.
- `CheckToolCatalog`: `GET /api/v1/tools`, assert expected names/status for the app; exact expected list sourced from `internal/owasplab`/task matrix, not duplicated strings where possible. Missing tool = `skip` with reason, required tool = `fail`.
- `CheckHarness`: verify no host Docker socket, dind reachable, rtguard/L3/rtnet settings, sandbox cleanup hooks; run `scripts/m6-lab-smoke.sh`/`lab-smoke.sh` if applicable; skip with reason if dind unavailable.
- `CheckHealth`: `/api/v1/health`, `/api/v1/readyz`, `/api/v1/version`; readiness failure is fail, not skip.

**Steps:**
- [ ] **Step 1: Failing tests**

```go
func TestToolCatalogMissingRequiredToolFails(t *testing.T) {
    srv := fakeAPI(t, map[string]any{"tools": []Tool{{Name: "http_fetch", Status: "available"}}})
    r := &Runner{Client: newTestClient(t, srv.URL)}
    c := r.CheckToolCatalog(context.Background(), "juice-shop")
    if c.Status != "fail" { t.Fatalf("status=%s detail=%s", c.Status, c.Detail) }
}

func TestHealthReadinessFailureIsNotSkip(t *testing.T) {
    srv := fakeAPIStatus(t, "/api/v1/readyz", 503, `{"status":"unavailable","reason":"db_unavailable"}`)
    c := (&Runner{Client: newTestClient(t, srv.URL)}).CheckHealth(context.Background())
    if c.Status != "fail" { t.Fatalf("status=%s", c.Status) }
}
```

- [ ] **Step 2: Run failing tests**

```bash
docker compose run --rm gotool go test ./cmd/rtaccept ./internal/owasplab -run 'TestToolCatalog|TestHealth|TestAcceptanceMatrix' -count=1
```

- [ ] **Step 3: Implement runner/client/matrix and Docker build**

- Use the existing bearer middleware; token read from file 0600, never logged.
- Redact error bodies before storing; cap response sizes.
- Matrix defines required vs optional checks per workflow; required check cannot be satisfied by `skip`.
- Add `rtaccept` build to `docker/pwnixd.Dockerfile`; verify `docker compose run --rm --no-deps --entrypoint rtaccept rtd -h`.

- [ ] **Step 4: Verify**

```bash
docker compose run --rm gotool go test ./cmd/rtaccept ./internal/owasplab -count=1
docker compose build rtd
docker compose run --rm --no-deps --entrypoint rtaccept rtd -h
./scripts/owasp-lab-verify.sh --json
```

- [ ] **Step 5: Commit**

```bash
git add cmd/rtaccept internal/owasplab docker/pwnixd.Dockerfile
git commit -m "feat(owasp): add acceptance runner foundation and harness checks"
```

---

### Task 4: Engagement/run/supervisor/planner/worker/tool-call matrix and negative tests

**Files:**
- Create: `cmd/rtaccept/agent.go`, `approvals.go`, `negative.go`, tests; `internal/owasplab/matrix.go` additions.
- Modify: `cmd/rtaccept/runner.go`, `main.go`.

**Interfaces:**
```go
func (r *Runner) RunEngagement(ctx context.Context, app string, category string) (EngagementEvidence, error)
func (r *Runner) CheckNegatives(ctx context.Context, eng EngagementEvidence) []Check
```
Flow:
1. Create engagement `environment=lab`, profile `web`, scope only lab static IP/ports, allow lab endpoints, `trace_capture_mode=full` (Task 7 verifies), policy/rate limits.
2. Configure provider via existing API only if `PWNIX_OWASP_PROVIDER_ID` absent; key from file, never log.
3. Create supervisor thread/campaign (V3), confirm brief/plan if required, start run via supervisor tools; verify no direct tool execution from supervisor.
4. Poll plan/run/nodes; assert strict JSON DAG, role-scoped worker nodes, skills version, tool calls go through policy/scope/approval/L3/rtguard/rtnet.
5. Approve required actions through API; exercise deny/expire/wrong-hash/replay/step-up/rate-limit/scope negatives; assert no side effects.
6. Wait terminal state; collect run/node/tool/artifact/event IDs; assert at least one recon, one web and one OAST/Web2/APT path as available; record capability skips.

Negative cases:
- missing/wrong token → 401; unknown engagement/run/finding → 404; out-of-scope target → 403/409 before sandbox; missing approval → paused/needs_approval; wrong canonical hash/args/expired/consumed/denied approval → fail closed; rate limit burst → 429/deny + audit; strict mode all tools approval; no secret in errors.

**Steps:**
- [ ] **Step 1: Failing tests**

```go
func TestOutOfScopeTargetNeverCreatesInvocation(t *testing.T) {
    r, srv := newFakeAcceptance(t)
    checks := r.CheckNegatives(context.Background(), EngagementEvidence{EngagementID: "eng-1", ScopeHosts: []string{"172.31.240.10"}})
    if !hasCheck(checks, "scope_denied", "pass") { t.Fatalf("checks=%+v", checks) }
    if srv.InvocationCount("out-of-scope") != 0 { t.Fatal("out-of-scope invocation was created") }
}

func TestWrongApprovalHashDoesNotExecute(t *testing.T) { /* expect fail-closed + no invocation */ }
```

- [ ] **Step 2: Run failing tests**

```bash
docker compose run --rm gotool go test ./cmd/rtaccept -run 'TestOutOfScope|TestWrongApproval|TestNegative|TestEngagement' -count=1
```

- [ ] **Step 3: Implement engagement/agent flow and negative checks**

Reuse existing API endpoints; do not insert DB rows directly except read-only assertions. Use polling with bounded timeout and backoff. If V3 campaign/report gate is absent at execution, fail the gate (it should be landed) rather than bypassing it. Do not auto-approve destructive actions outside lab; lab approvals are explicit and recorded.

- [ ] **Step 4: Verify (real stack + fake LLM)**

```bash
docker compose up -d --wait dind rtd rtw
./scripts/owasp-lab.sh up
docker compose run --rm --no-deps --entrypoint rtaccept rtd -api-url http://rtd:8787 -token-file /data/auth.token -data-dir /data -app juice-shop -phase agent -json
./scripts/owasp-lab.sh down
```

Record whether the run used fake or real LLM; fake is `non_acceptance`.

- [ ] **Step 5: Commit**

```bash
git add cmd/rtaccept internal/owasplab
git commit -m "feat(owasp): exercise agent loop and negative security cases"
```

---

### Task 5: PoC package/replay/verification and full report/export/graph/Navigator checks

**Files:**
- Create: `cmd/rtaccept/report.go`, `poc.go`, tests; `internal/owasplab/report_matrix.go`.
- Modify: `cmd/rtaccept/main.go`, `runner.go`.

**Interfaces:**
```go
func (r *Runner) CheckPoC(ctx context.Context, eng EngagementEvidence) Check
func (r *Runner) CheckReport(ctx context.Context, eng EngagementEvidence) Check
```
- PoC: create a minimal script artifact via a finding/tool path; request `poc_runner` approval; run in a fresh sandbox; capture stdout/exit/artifact; verify expected check; run verifier independent replay; assert `verified` only when replay matches; negative/false-positive case rejected; duplicate replay rejected beyond policy.
- Report: for each of `bug_bounty|client_redteam|apt_attack|technical_writeup` and EN/VI, request/export via U4 API; assert all required sections/headings, verified-only main, evidence citations, graph/Mermaid/JSON, ZIP manifest/file hashes, JSON/HTML/MD, `attack-navigator.json` valid technique IDs (`T####[.###]`), `input_hash`/freshness. V3: report gate blocks before convergence; `request_report`/waiver path audited; trigger notification emitted for report/verified chain (fake sender + gated real).
- ATEC: report includes raw target proof where required; evidence IDs/hashes/provenance; operator secret sentinel absent; ZIP evidence bundle matches evidence hashes.

**Steps:**
- [ ] **Step 1: Failing tests**

```go
func TestReportMissingSectionFails(t *testing.T) {
    rr := fakeRenderedReport(t, "bug_bounty", "en", missingSection("Exploitation"))
    c := checkRenderedReport(rr, "bug_bounty", "en")
    if c.Status != "fail" { t.Fatalf("status=%s", c.Status) }
}

func TestNavigatorRejectsInvalidTechnique(t *testing.T) {
    layer := []byte(`{"techniques":[{"techniqueID":"NOT-A-TECHNIQUE"}]}`)
    if err := validateNavigator(layer); err == nil { t.Fatal("expected error") }
}
```

- [ ] **Step 2: Run failing tests**

```bash
docker compose run --rm gotool go test ./cmd/rtaccept -run 'TestReport|TestPoC|TestNavigator' -count=1
```

- [ ] **Step 3: Implement PoC/report checks and run on lab**

Use actual U4 routes/response types (Task 1). Do not parse UI HTML for correctness; parse JSON/ZIP/manifests. Verify ZIP hashes and no path traversal. `poc_runner` must execute only via approval and sandbox; no host execution.

```bash
./scripts/owasp-lab.sh up
docker compose run --rm --no-deps --entrypoint rtaccept rtd -api-url http://rtd:8787 -token-file /data/auth.token -data-dir /data -app juice-shop -phase report -include-target-evidence -json
./scripts/owasp-lab.sh down
```

- [ ] **Step 4: Commit**

```bash
git add cmd/rtaccept internal/owasplab
git commit -m "feat(owasp): validate poc replay and report exports"
```

---

### Task 6: Script execution/session runtime and `labmap_query` tool call

**Files:**
- Create: `cmd/rtaccept/runtime.go`, `map_tool.go`, tests; `internal/owasplab/tool.go` (read-only query adapter), `tool_test.go`.
- Modify: actual internal-tool registry (post-M8/M9; Task 1 records path), `cmd/rtaccept/main.go`.

**Interfaces:**
```go
// internal/owasplab
type Query struct { Mode, Value string; JSON bool }
func QueryMap(q Query) (any, error) // list|category|app|chain only
func ToolSpec() map[string]any       // read-only, no network/files

// runtime checks
func (r *Runner) CheckSessionRuntime(ctx context.Context, eng EngagementEvidence) Check
func (r *Runner) CheckScriptExecution(ctx context.Context, eng EngagementEvidence) Check
func (r *Runner) CheckChainMapTool(ctx context.Context, eng EngagementEvidence) Check
```
- `labmap_query` registered as an internal tool (read-only, no network) with args `{query, value, json}`; role tool specs include it for planner/worker; output bounded; invalid query returns a stable error; no operator secrets or target evidence. The CLI `rtlabmap` remains the operator path.
- Session runtime: create session against a lab target, run a benign command (`id`/`whoami`/`curl` proof) through approval, stream logs, stop/cleanup; assert sandbox isolation and no host.
- Script execution: run a PoC/helper script artifact via the sandbox runtime; assert output/exit/artifact, approval, cleanup.
- Chain map: use the internal tool via a run (fake LLM tool intent or a direct internal tool invocation path if it exists) and assert `list/category/app/chain` answers match `rtlabmap --json` for A01–A10 and all three apps/chains.

**Steps:**
- [ ] **Step 1: Failing tests**

```go
func TestLabmapToolRejectsUnknownCategory(t *testing.T) {
    if _, err := QueryMap(Query{Mode: "category", Value: "A11"}); err == nil { t.Fatal("expected error") }
}

func TestLabmapToolMatchesCLIJSON(t *testing.T) {
    got, err := QueryMap(Query{Mode: "chain", Value: "end_to_end_web_validation"})
    if err != nil { t.Fatal(err) }
    // compare canonical structure/IDs with embedded map, not a copied fixture.
}
```

- [ ] **Step 2: Run failing tests**

```bash
docker compose run --rm gotool go test ./internal/owasplab ./cmd/rtaccept -run 'TestLabmap|TestSessionRuntime|TestScriptExecution' -count=1
```

- [ ] **Step 3: Implement adapter/registration/runtime checks**

Do not duplicate the map or add a target mode. `labmap_query` must not perform network calls or read arbitrary files. Register in the shared tool registry and ensure planner/worker tool specs/tests reflect it (post-M8 sync tests).

- [ ] **Step 4: Verify**

```bash
docker compose run --rm gotool go test ./internal/owasplab ./cmd/rtaccept ./cmd/pwnixlabmap -count=1
docker compose run --rm gotool go run ./cmd/pwnixlabmap category A03 --json
./scripts/owasp-lab.sh up
docker compose run --rm --no-deps --entrypoint rtaccept rtd -api-url http://rtd:8787 -token-file /data/auth.token -data-dir /data -app webgoat -phase runtime -json
./scripts/owasp-lab.sh down
```

- [ ] **Step 5: Commit**

```bash
git add internal/owasplab cmd/rtaccept internal
git commit -m "feat(owasp): validate session runtime and chain map tool"
```

---

### Task 7: ATEC/U7 full capture, encrypted blobs, knowledge FTS and `rtexport` datasets

**Files:**
- Create: `cmd/rtaccept/capture.go`, `export.go`, tests; `internal/owasplab/capture_matrix.go`.
- Modify: `cmd/rtaccept/main.go`, `docker/pwnixd.Dockerfile` (include `rtexport`), acceptance script (Task 8).
- Consume: production-hardening `internal/evidence`/exemptor; U7 `internal/trajectory`, `internal/knowledge`, `cmd/pwnixexport`; do not duplicate.

**Interfaces:**
```go
func (r *Runner) CheckCapture(ctx context.Context, eng EngagementEvidence) Check
func (r *Runner) CheckKnowledge(ctx context.Context, eng EngagementEvidence) Check
func (r *Runner) CheckDatasets(ctx context.Context, eng EngagementEvidence) Check
```
- Capture: engagement `trace_capture_mode=full`; run with real provider; assert `llm_calls` rows for every attempt, `trajectory_steps`, reasoning present when provider returns it (otherwise `reasoning_unavailable` is a truthful limitation, not fake), encrypted `RTENC1` blobs (magic/mode/hash), no operator secret plaintext in DB/blobs/logs, target evidence values preserved via exemptor after decrypt.
- ATEC: locate target proof (e.g. WrongSecrets flag) in decrypted evidence/report; assert classification/custody/provenance/hash/audit; evidence UI/API path; retention; default dataset excludes raw proof, `-include-target-evidence` includes it; operator sentinel absent everywhere.
- Knowledge: ingest report/evidence summary through `knowledge.Service` with exemptor; `Search` FTS returns item; provenance/license/trust intact; raw target proof readable in content where required; operator secret absent; SQL/FTS injection query sanitized.
- Datasets: run `rtexport` for `sft|dpo|rl|raw` (`-format`, `-out`, `-include-target-evidence` for one lab run; one default run to prove boundary); parse JSONL.gz row schemas; verify manifest `schema_version/kind/row_count/sha256/splits`; `dataset_exports` row/artifact ID; split determinism; filters; no operator secrets; target proof classification counts.
- Exact commands:
```bash
docker compose run --rm --no-deps --entrypoint rtexport rtd \
  -format sft -out /data/datasets/acceptance/sft -engagement "$ENG" -split all \
  -include-target-evidence
```
Repeat `dpo|rl|raw`; then default (no flag) for boundary. Export happens after run completion; read files via `rtaccept`/`exec`.

**Steps:**
- [ ] **Step 1: Failing tests**

```go
func TestCaptureRequiresFullModeAndEncryptedBlobs(t *testing.T) {
    fx := newCaptureFixture(t, TraceCaptureMetadata)
    c := (&Runner{/* ... */}).CheckCapture(context.Background(), fx.Engagement)
    if c.Status == "pass" { t.Fatal("metadata-mode run must not satisfy full capture") }
}

func TestExportTargetEvidenceBoundary(t *testing.T) {
    // seeded target sentinel must be present with include flag, absent without;
    // operator sentinel absent in both.
}
```

- [ ] **Step 2: Run failing tests**

```bash
docker compose run --rm gotool go test ./cmd/rtaccept ./internal/knowledge ./internal/trajectory ./cmd/pwnixexport -run 'TestCapture|TestKnowledge|TestExportTargetEvidence' -count=1
```

- [ ] **Step 3: Implement capture/knowledge/export checks**

Use the actual U7 tables/columns/BlobStore APIs. Do not copy blob logic. If the provider does not return reasoning, record `reasoning_unavailable` with provider/model and do not fabricate. If a dataset format is structurally empty, fail the required gate (empty manifests must be explicit/truthful, not “pass”).

- [ ] **Step 4: Run on lab with real LLM (gated)**

```bash
PWNIX_OWASP_LLM=1 PWNIX_OWASP_PROVIDER_FILE="$PWD/.superpowers/owasp-provider.json" \
  ./scripts/owasp-lab.sh up
# start stack/provider per script; then:
docker compose run --rm --no-deps --entrypoint rtaccept rtd -api-url http://rtd:8787 -token-file /data/auth.token -data-dir /data -app wrongsecrets -phase capture -require-live -include-target-evidence -json
./scripts/owasp-lab.sh down
```

If no provider, record `llm_unavailable` and block; a fake-LLM run records `non_acceptance`.

- [ ] **Step 5: Commit**

```bash
git add cmd/rtaccept internal/owasplab docker/pwnixd.Dockerfile
git commit -m "feat(owasp): validate capture knowledge and dataset exports"
```

---

### Task 8: Full acceptance orchestrator, A01–A10 matrix and security scans

**Files:**
- Create: `scripts/owasp-lab-acceptance.sh`, `internal/owasplab/acceptance_matrix_test.go`; extend `cmd/rtaccept/runner.go` with `-phase all`.
- Modify: `docs/guides/owasp-top10-lab.md` Phase 2 section.

**Interfaces:**
- `scripts/owasp-lab-acceptance.sh [--quick|--full] [--app all|juice-shop|webgoat|wrongsecrets] [--category A01..A10] [--require-live] [--include-target-evidence] [--screenshots] [--json]`.
- Sequence: preflight/verify → stack up → provider setup (DB profile or key file 0600, never argv) → engagement/run via `rtaccept` → approvals/negatives → PoC/report → runtime/map → capture/knowledge/export → security/cleanup checks → screenshots (Task 10) → lab down/stack down → evidence dir.
- A01–A10: `--quick` one mapped challenge per category where available; `--full` all mapped challenges; each category row records `pass|skip|blocked` with app/challenge/evidence. Missing app/category is `skip` with reason; a required category with no evidence fails full acceptance.
- Security scans per class: operator sentinels absent everywhere; target evidence present in required encrypted/report/dataset/UI paths; lab seeds masked unless promoted; no raw secrets in logs/telegram; no out-of-scope invocation; no leftover containers.
- Script contract: strict mode, pinned `COMPOSE_PROJECT_NAME`, no global `down -v`, no `set -x`, cleanup trap, passphrase/key file mode checks.

**Steps:**
- [ ] **Step 1: Failing matrix/script tests**

```go
func TestAcceptanceMatrixCoversRequiredWorkflows(t *testing.T) {
    m := AcceptanceMatrix()
    for _, id := range []string{"lab", "tools", "harness", "agent", "negatives", "poc", "report", "runtime", "chain_map", "capture", "knowledge", "datasets", "atec", "cleanup"} {
        if !m.Has(id) { t.Errorf("missing workflow %q", id) }
    }
}

func TestAcceptanceScriptNoGlobalDown(t *testing.T) {
    b, _ := os.ReadFile("../../scripts/owasp-lab-acceptance.sh")
    if strings.Contains(string(b), "compose down -v") || strings.Contains(string(b), "set -x") { t.Fatal("unsafe") }
}
```

- [ ] **Step 2: Run failing tests**

```bash
docker compose run --rm gotool go test ./internal/owasplab ./cmd/rtaccept -run 'TestAcceptanceMatrix|TestAcceptanceScript' -count=1
```

- [ ] **Step 3: Implement orchestrator and run quick/full**

```bash
docker compose run --rm gotool go test ./internal/owasplab ./cmd/rtaccept -count=1
./scripts/owasp-lab-acceptance.sh --help
./scripts/owasp-lab-acceptance.sh --quick --app all --require-live --json
./scripts/owasp-lab-acceptance.sh --full --app all --category A03 --require-live --include-target-evidence --json
```

Record actual passes/skips. Do not mark full acceptance green if any required workflow is skipped. Cleanup must run even on failure (trap) and be verified.

- [ ] **Step 4: Commit**

```bash
git add scripts/owasp-lab-acceptance.sh internal/owasplab cmd/rtaccept docs/guides/owasp-top10-lab.md
git commit -m "feat(owasp): add phase 2 acceptance orchestrator and matrix"
```

---

### Task 9: Execute A01–A10 on all three lab apps and collect evidence

**Files:**
- Create: `docs/superpowers/reports/assets/owasp-phase2-${REPORT_DATE}/` (sanitized/synthetic evidence only) when screenshots/artifacts are committed; evidence JSON under `.superpowers/validation/owasp-phase2/<UTC>/` (untracked).
- Modify: `docs/superpowers/reports/${REPORT_DATE}-owasp-phase2.md` (Task 11) with matrix results; no source changes unless a real bug is found (fix with test, commit `fix(owasp): ...`).

**Interfaces:**
- Evidence per row: category, app, challenge/lesson, URL, request/tool invocation IDs, approval IDs, artifacts/SHA, finding/evidence IDs, report section, ATEC value (synthetic), capture/dataset row, screenshot path, result, limitation.
- Matrix:
  - Juice Shop: representative A01/A03/A07/A08/A09/A10 challenges (actual mapping from map).
  - WebGoat: representative A01/A03/A05/A08/A10 lessons.
  - WrongSecrets: A02/A05/A07/A09 secret challenges with raw flags/proofs.
  - Any category without a mapped lab challenge: `skip` with map reason; full acceptance requires at least one proof per category across the three apps.

**Steps:**
- [ ] **Step 1: Run the full matrix**

```bash
./scripts/owasp-lab-acceptance.sh --full --app all --require-live --include-target-evidence --screenshots --json
```

Capture stdout/stderr (redacted), exit code, evidence path. If a challenge is nondeterministic/UI-only, record exact step and fall back to an equivalent mapped challenge; do not invent a finding.

- [ ] **Step 2: Verify each category has evidence**

```bash
jq -r '.categories[] | [.id,.status,.apps,.evidence] | @tsv' .superpowers/validation/owasp-phase2/<UTC>/summary.json
jq -e '[.categories[] | select(.status=="pass")] | length == 10' .superpowers/validation/owasp-phase2/<UTC>/summary.json
```

If not all 10 pass, report the exact skip/block; full acceptance is not green.

- [ ] **Step 3: Re-run failures after fixes**

Fix only real bugs/tests; commit `fix(owasp): ...`; re-run the affected app/category and then the full matrix once. Do not weaken required checks to get green.

- [ ] **Step 4: Commit evidence and any fixes**

```bash
git add docs/superpowers/reports/assets/owasp-phase2-* docs/superpowers/reports/*owasp-phase2* cmd internal scripts web
git commit -m "test(owasp): execute phase 2 matrix across lab apps"
```

---

### Task 10: Live-stack Playwright screenshots and UI evidence

**Files:**
- Create: `web/tests/browser/owasp-phase2.spec.ts`; extend `web/playwright.config.ts` only if needed; `scripts/owasp-lab-screenshots.sh`; evidence dir.
- Modify: `compose.yaml` only if a dedicated acceptance browser service is necessary; prefer `docker compose --profile e2e run` with volume arguments.

**Interfaces:**
- Env: `PWNIX_OWASP_ACCEPTANCE=1`, `PWNIX_API_URL=http://rtd:8787`, `PWNIX_TOKEN_FILE=/data/auth.token`, `PWNIX_EVIDENCE_DIR=/evidence`, `PWNIX_LOCALE=en|vi`.
- Auth: read token file, set `localStorage.rt_token` via `addInitScript`; never log it.
- Capture real pages: readiness/system, run timeline, approvals, evidence viewer (raw target proof reveal), report preview/export, Navigator, EN and VI; assert backend data via API responses, not mocked.
- Screenshots only from the real stack; no mocked routes. Synthetic lab proof values may appear; operator secrets must not.

**Steps:**
- [ ] **Step 1: Failing Playwright spec (gated skip without env)**

```ts
test('OWASP phase 2 live evidence and report screenshots', async ({page}) => {
  test.skip(process.env.PWNIX_OWASP_ACCEPTANCE !== '1', 'live acceptance stack not enabled');
  // set token from file; goto run/report/evidence; expect real data; screenshot.
});
```

- [ ] **Step 2: Run Docker browser against the live stack**

```bash
docker compose up -d --wait dind rtd rtw
./scripts/owasp-lab.sh up
PWNIX_OWASP_ACCEPTANCE=1 docker compose --profile e2e run --rm \
  -v pwnix-data:/data:ro -v "$PWD/.superpowers/validation/owasp-phase2/screenshots:/evidence" \
  -e PWNIX_OWASP_ACCEPTANCE=1 -e PWNIX_API_URL=http://rtd:8787 -e PWNIX_TOKEN_FILE=/data/auth.token -e PWNIX_EVIDENCE_DIR=/evidence \
  web-e2e
./scripts/owasp-lab.sh down
```

- [ ] **Step 3: Verify screenshots are real and secret-safe**

Inspect PNGs; assert no provider key/token; evidence raw reveal is a lab synthetic value; record dimensions/hash/path in evidence JSON. If browser cannot reach rtd or storage state is missing, fail the screenshot gate (do not use mocks).

- [ ] **Step 4: Commit spec/script and selected synthetic screenshots**

```bash
git add web/tests/browser/owasp-phase2.spec.ts web/playwright.config.ts scripts/owasp-lab-screenshots.sh docs/superpowers/reports/assets/owasp-phase2-*
git commit -m "test(owasp): capture live phase 2 UI evidence"
```

---

### Task 11: Acceptance report with exact commands, artifacts, screenshots and limitations

**Files:**
- Create: `docs/superpowers/reports/${REPORT_DATE}-owasp-phase2.md`.
- Modify: `docs/guides/owasp-top10-lab.md` status/links; no source changes.
- Include: environment/commit; lab digests/health; tool catalog; matrix per A01–A10/app; negative tests; PoC/replay; report profiles/EN/VI/ZIP/JSON/HTML/MD/Navigator; session/script; chain map CLI/tool; U7 capture (real/fake), blob hashes, knowledge FTS, dataset formats/manifests; ATEC raw proof/operator boundary; screenshots; cleanup; exact commands/exit codes; skipped/blocked reasons; limitations; sign-off.

**Steps:**
- [ ] **Step 1: Compute date and write report from actual evidence**

```bash
REPORT_DATE=$(date -u +%F)
jq . .superpowers/validation/owasp-phase2/<UTC>/summary.json
# write docs/superpowers/reports/${REPORT_DATE}-owasp-phase2.md
```

Do not copy expected values from the plan; use actual output. If a required gate is skipped/failed, state it and do not claim Phase 2 complete.

- [ ] **Step 2: Verify report claims against commands/artifacts**

Re-run the exact commands cited for any uncertain claim. Check hashes/screenshot paths exist. Confirm operator-secret scan and target-evidence presence assertions. Confirm no `.superpowers` staged.

- [ ] **Step 3: Commit**

```bash
git add "docs/superpowers/reports/$(date -u +%F)-owasp-phase2.md" docs/guides/owasp-top10-lab.md
git commit -m "docs(owasp): add phase 2 acceptance evidence report"
```

---

### Task 12: Cleanup, final Docker suite, roadmap status and self-review

**Files:**
- Modify: `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md` status only after gates pass; local ledger untracked.
- No source changes unless a final verification bug is found (fix + test + commit).

**Steps:**
- [ ] **Step 1: Cleanup and verify no leftovers**

```bash
./scripts/owasp-lab.sh down
docker compose --profile lab-owasp10 ps -a
docker ps -a --format '{{.Names}}' | rg 'pwnix.*(lab|webgoat|wrongsecrets)' || true
docker network ls | rg 'lab-owasp10|lab-net' || true
docker compose down --remove-orphans
```

Do not delete shared volumes/images unless they belong to the disposable acceptance project; record what remains and why.

- [ ] **Step 2: Final Docker verification**

```bash
docker compose run --rm gotool go test -count=1 ./...
docker compose run --rm gotool go test -race -count=1 ./internal/owasplab ./cmd/rtaccept ./cmd/pwnixlabmap
docker compose run --rm web npm test
docker compose run --rm web npm run build
git checkout -- web/tsconfig.json web/next-env.d.ts 2>/dev/null || true
rm -f web/tsconfig.tsbuildinfo
git diff --check
git status --short
```

- [ ] **Step 3: Scan evidence and diff**

- Operator sentinels absent from committed report/assets; target proof only synthetic lab values; no provider/token/master key in diff.
- No `.superpowers`/`.commandcode` staged; no generated web files; no unrelated changes.
- Verify report hashes/screenshot paths and cleanup evidence.

- [ ] **Step 4: Update roadmap/ledger and self-review**

Mark OWASP Phase 2 done only if all required gates passed and the report is committed. Record skips/limitations and residual risks. Self-review: no duplicate map/capture/export; lab-only; no M9/M10/M11 target mode; Docker-only; truthful exit criteria; ATEC boundary proven.

- [ ] **Step 5: Commit**

```bash
git add docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md
git commit -m "docs(owasp): mark phase 2 acceptance complete"
```

---

## Parallelizable Workstreams

- Task 2 (lab preflight) and Task 3 (`rtaccept` foundation) can start together after Task 1.
- Task 4/5/6 can parallelize after Task 3, but share the same acceptance engagement fixtures; coordinate.
- Task 7 depends on production-hardening ATEC + U7; run before Task 8 full.
- Task 8/9 depend on Tasks 2–7; Task 10 can run after a successful report/run; Task 11/12 depend on everything.

## Risks / Dependencies

- M11/U4/U7/V3 contract drift → Task 1 gate; adapt exact routes/flags; no duplicate implementations.
- LLM/provider/OAST/tool/image availability → explicit skip/block; required gates do not pass; fake-LLM labelled.
- Lab version/challenge/UI drift → verify pinned digest/version and exact selector; fall back only to equivalent mapped challenge with evidence.
- Evidence leak/over-capture → classification, scope/approval, encrypted storage, access audit, per-class scans; over-capture is an incident.
- Screenshot sensitivity → synthetic lab only; operator secrets never; live engagement evidence uncommitted.
- Cleanup side effects → explicit service lists, disposable project, no global `down -v`, trap.

## Self-Review Notes

- Task count: 12 (within 10–14), each with files/interfaces/tests/exact Docker commands/commit.
- No new lab target modes/profiles/mocks in M9/M10/M11; lab is separate and localhost-only.
- Map/`rtlabmap`/`scripts/owasp-lab.sh`/U7/`rtexport`/U4/V3 contracts reused, not duplicated.
- ATEC explicitly captures authorized target proof raw while operator secrets stay protected; report/dataset/UI/verifier assertions are per class, not blanket.
- Real LLM/capture gate is honest; fake-LLM runs are non-acceptance; unavailable capabilities are recorded blocked/skip.
- Acceptance report is evidence-driven; no hardcoded report date or fake green.
