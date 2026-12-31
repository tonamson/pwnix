# Pwnix Lát 1A — Retest + Rescan endpoints Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Thêm 2 endpoint backend: Retest 1 finding (chạy lại PoC xem đã fix chưa) và Scan-lại 1 campaign (tạo run mới cùng target, thủ công).

**Architecture:** Tái dùng máy có sẵn. Retest nhái `engine.enqueueOneTrustedLabReplay`: lấy PoC của finding → build package → request replay approval → (lab: auto-approve; target thật: để pending cho operator) → resolve payload → `EnqueuePOCReplay`. Rescan tạo run mới từ tham số run gần nhất của campaign qua đường `createRun` sẵn có.

**Tech Stack:** Go, chi router, SQLite queue (`internal/queue`), `internal/engine` (POCs service, approvals), `internal/api`.

**Spec:** `docs/superpowers/specs/2026-12-31-realtime-ui-sse-design.md` (Lát 1b — Retest + Scan lại).

## Global Constraints

- SQLite đơn, WAL. Không recreate rtd+rtw cùng lúc.
- Target lab vs thật phân biệt bằng `engagement.Environment == domain.EnvironmentLab`.
- Replay vào target là hành động chủ động → **bắt buộc qua approval**. Lab tự duyệt (policy `AutoApproveHTTPFetch`); target thật để approval pending, operator duyệt qua cơ chế có sẵn.
- Mọi quyết định approval/enqueue audit qua `appendEvent`.
- Chỉ PoC `domain.POCLanguageHTTP` replay được vào live target (curl). PoC khác → trả lỗi rõ "chỉ http PoC retest được".

## Review Focus

- **Finding không có PoC** → Retest phải trả 409/422 "finding chưa có PoC để test lại", không 500. (Task 1 test.)
- **Finding không tồn tại** → 404. (Task 2 test.)
- **PoC không phải http** (script) → 422 "chỉ http PoC retest được qua live target". (Task 1 test.)
- **Target thật (không lab)** → KHÔNG auto-approve; trả approval pending id, không enqueue ngay. (Task 1 test.)
- **Rescan khi campaign chưa có run nào** → 409 "chưa có run để scan lại". (Task 3 test.)

---

### Task 1: `Engine.RetestFinding` — logic retest ở tầng engine

**Files:**
- Modify: `internal/engine/trusted_lab_verify.go` (hoặc file engine mới `internal/engine/retest.go`)
- Test: `internal/engine/retest_test.go`

**Interfaces:**
- Consumes (đã có): `Store.GetFinding(ctx, id) (*domain.Finding, error)`; `Store.ListPOCsByFinding(ctx, findingID) ([]domain.POC, error)`; `Store.GetEngagement`; `e.POCs.BuildStorePackage`, `e.POCs.RequestReplayApproval(ctx, poc.ReplayApprovalRequest)`, `e.POCs.ResolveReplayPayload`; `e.effectiveApprovals().Decide`; `e.EnqueuePOCReplay`; `e.trustedLabReplayTarget` (hoặc target từ engagement scope).
- Produces: `func (e *Engine) RetestFinding(ctx context.Context, findingID string) (RetestResult, error)` với
  ```go
  type RetestResult struct {
      ReplayRequestID string // set khi đã enqueue (lab)
      ApprovalID      string // set luôn
      Pending         bool   // true = target thật, chờ operator duyệt, chưa enqueue
  }
  ```
- Lỗi phân loại (sentinel errors để handler map status): `ErrRetestNoPOC`, `ErrRetestPOCNotHTTP`, `ErrRetestNoTarget`.

- [ ] **Step 1: Write failing tests** trong `retest_test.go`:
  - `TestRetestFindingLabAutoApprovesAndEnqueues`: engagement lab + policy AutoApproveHTTPFetch + 1 http PoC → `RetestResult.Pending==false`, `ReplayRequestID!=""`, job `poc_replay` có trong queue, approval status approved.
  - `TestRetestFindingRealTargetLeavesPending`: engagement không-lab → `Pending==true`, `ApprovalID!=""`, KHÔNG có job `poc_replay` trong queue.
  - `TestRetestFindingNoPOCReturnsErr`: finding không PoC → `errors.Is(err, ErrRetestNoPOC)`.
  - `TestRetestFindingNonHTTPPOCReturnsErr`: PoC language script → `errors.Is(err, ErrRetestPOCNotHTTP)`.

- [ ] **Step 2: Run tests, verify fail** — `go test ./internal/engine/ -run TestRetestFinding -count=1`. Expected: FAIL (RetestFinding undefined).

- [ ] **Step 3: Implement `RetestFinding`** trong file engine. Nhái `enqueueOneTrustedLabReplay`: `GetFinding`→`ListPOCsByFinding` (chọn PoC http mới nhất; rỗng→`ErrRetestNoPOC`; có PoC nhưng không http→`ErrRetestPOCNotHTTP`). `BuildStorePackage`→`RequestReplayApproval` (Mode `POCRunModeInScopeTarget`, Interpreter curl, TargetRef từ scope). Nếu engagement lab + policy AutoApproveHTTPFetch: `Decide(Approved)` → `ResolveReplayPayload` → `EnqueuePOCReplay` (ReplayRequestID mới) → Pending=false. Ngược lại Pending=true, không enqueue. Audit qua `appendEvent` kind `retest_requested`.

- [ ] **Step 4: Run tests, verify pass** — `go test ./internal/engine/ -run TestRetestFinding -count=1`. Expected: PASS.

- [ ] **Step 5: Commit** — `git add internal/engine/retest*.go internal/engine/trusted_lab_verify.go && git commit -m "feat(engine): RetestFinding reruns finding PoC replay on demand"`

---

### Task 2: `POST /api/v1/findings/{id}/retest` handler + route

**Files:**
- Modify: `internal/api/v2_findings.go` (handler cạnh `listRunFindings`); `internal/api/server.go` (route trong block `/api/v1/findings`)
- Test: `internal/api/retest_handler_test.go`

**Interfaces:**
- Consumes: `Engine.RetestFinding` (Task 1) qua `s.deps.Engine`; sentinel errors `ErrRetestNoPOC`/`ErrRetestPOCNotHTTP`/`ErrRetestNoTarget`.
- Produces: `func (s *Server) retestFinding(w http.ResponseWriter, r *http.Request)`; route `pr.Post("/{id}/retest", s.retestFinding)`.
- Response JSON: `{ "approval_id": "...", "replay_request_id": "...", "pending": false }`.

- [ ] **Step 1: Write failing handler tests** trong `retest_handler_test.go`:
  - `TestRetestHandlerLabEnqueues`: POST → 202, body `pending=false`, `replay_request_id` không rỗng.
  - `TestRetestHandlerRealTargetPending`: POST → 202, body `pending=true`.
  - `TestRetestHandlerFindingNotFound`: id lạ → 404.
  - `TestRetestHandlerNoPOC`: finding không PoC → 422, code `retest_no_poc`.
  - `TestRetestHandlerNonHTTP`: PoC script → 422, code `retest_poc_not_http`.

- [ ] **Step 2: Run tests, verify fail** — `go test ./internal/api/ -run TestRetestHandler -count=1`. Expected: FAIL (route 404 / handler undefined).

- [ ] **Step 3: Implement handler + route.** Handler: lấy `id` qua `chi.URLParam`, gọi `s.deps.Engine.RetestFinding`. Map lỗi: `GetFinding` not-found→`writeStoreErr` 404; `ErrRetestNoPOC`→422 `retest_no_poc`; `ErrRetestPOCNotHTTP`→422 `retest_poc_not_http`; `ErrRetestNoTarget`→422 `retest_no_target`. Thành công→`writeJSON(w, 202, RetestResult)`. Thêm route trong `/api/v1/findings` block (server.go ~698).

- [ ] **Step 4: Run tests, verify pass** — `go test ./internal/api/ -run TestRetestHandler -count=1`. Expected: PASS.

- [ ] **Step 5: Commit** — `git add internal/api/v2_findings.go internal/api/server.go internal/api/retest_handler_test.go && git commit -m "feat(api): POST /findings/{id}/retest"`

---

### Task 3: `POST /api/v1/campaigns/{id}/rescan` — tạo run mới thủ công

**Files:**
- Modify: `internal/api/campaign.go` (handler); `internal/api/server.go` (route trong block campaigns, cạnh `/events` ~601)
- Test: `internal/api/rescan_handler_test.go`

**Interfaces:**
- Consumes: `s.loadCampaignTarget(w, r)` (engagementID + state, đã có); `Store.ListRunsByEngagement`; đường tạo run có sẵn mà `createRun` (runs.go:104) dùng — tái dùng cùng engine method tạo run với Goal + ModelRouting của run gần nhất. Builder xác định method engine `createRun` gọi (vd `e.StartRun`/`e.CreateRun`) và dùng lại.
- Produces: `func (s *Server) rescanCampaign(w http.ResponseWriter, r *http.Request)`; route `pr.Post("/rescan", s.rescanCampaign)` trong campaign route block (đã có `loadCampaignTarget`).
- Response: `{ "run_id": "..." }` 201.

- [ ] **Step 1: Write failing tests** trong `rescan_handler_test.go`:
  - `TestRescanCreatesNewRun`: campaign có ≥1 run trước → POST rescan → 201, `run_id` mới khác run cũ, `ListRunsByEngagement` tăng 1.
  - `TestRescanNoPriorRun`: campaign chưa run → 409 code `rescan_no_prior_run`.

- [ ] **Step 2: Run tests, verify fail** — `go test ./internal/api/ -run TestRescan -count=1`. Expected: FAIL.

- [ ] **Step 3: Implement handler + route.** `loadCampaignTarget`→engagementID. `ListRunsByEngagement`; rỗng→409 `rescan_no_prior_run`. Lấy run gần nhất → tạo run mới cùng Goal + ModelRouting qua cùng engine method `createRun` dùng. `writeJSON(w, 201, {run_id})`. Qua lại phanh an toàn #1 uỷ quyền do đi cùng đường createRun (giữ nguyên check scope/authz hiện có).

- [ ] **Step 4: Run tests, verify pass** — `go test ./internal/api/ -run TestRescan -count=1`. Expected: PASS.

- [ ] **Step 5: Commit** — `git add internal/api/campaign.go internal/api/server.go internal/api/rescan_handler_test.go && git commit -m "feat(api): POST /campaigns/{id}/rescan manual re-run"`

---

### Task 4: Build + regression gate

- [ ] **Step 1:** `go build ./...` — Expected: không lỗi.
- [ ] **Step 2:** `go test ./internal/engine/ ./internal/api/ -run 'Retest|Rescan' -count=1` — Expected: PASS.
- [ ] **Step 3:** `go test ./internal/engine/ ./internal/agents/ -run 'Stall|Worker|SanitizePlan|ValidatePlan' -count=1` (regression quanh vùng đụng) — Expected: PASS.
- [ ] **Step 4: Commit** nếu có chỉnh — `git commit -am "test: Lát 1A green"`.

## Ghi chú ngoài plan này
- **#1 tự-phục-hồi (blocker B):** reaper `ReclaimExpired` đã có; gap là call in-flight đóng băng host-sleep. Tách **session systematic-debugging** riêng, không trong plan build này.
- **Approval approved → auto-enqueue cho target thật:** Task 1 để Pending; nối "operator duyệt approval → replay tự enqueue" dùng hook approval có sẵn — builder xác nhận hook, nếu chưa có thì thêm ở plan sau (không chặn lab benchmark).
