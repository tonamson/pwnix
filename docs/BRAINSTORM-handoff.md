# Pwnix — Handoff brainstorm (2026-12-31)

File để cầm chạy bằng CLI. Repo: `/Volumes/Code/Opensource/rt-research` (module `pwnix`, remote `tonamson/rt-research` = GitHub `tonamson/pwnix`). Nhánh `main`, commit thẳng main (chủ cho phép). Chạy Docker: `docker compose` (compose.yaml), container `rtd` (API+UI 127.0.0.1:8787), `rtw` (worker/engine), `dind`, các lab.

Token lab (local only): `rt_token=c906aa520e4f8c430d533d99da7fca5e85851c91e054c49bc00d6ebb650f0ef7`, header `Authorization: Bearer <token>`, base `http://127.0.0.1:8787/api/v1`.

---

## A. ĐÃ SỬA (commit trên main, session 2026-12-31)

| Commit | Việc | File chính |
|--------|------|-----------|
| `5d30728` | Auto-approve trusted-lab thêm `http_request` (trước grind pause vì http_request/graphql_probe không trong allowlist) | `internal/policy/policy.go` (`labAutoApproveTools`/`AutoApproveLabToolEligible`), `internal/engine/worker.go` (`autoApproveEligible`, `autoApproveSandboxTool`) |
| `bbda8ab` | DVWA lab: image multi-arch `ghcr.io/digininja/dvwa` + service `dvwa-db` (mariadb:11 arm64) | `compose.yaml` |
| `ceed2c7` | Planner gán sai tool cho role KHÔNG giết cả plan nữa — `SanitizePlanTools` drop intent xấu, scheduler emit `plan_tools_sanitized` | `internal/agents/planner.go`, `internal/engine/scheduler.go` (~1042) |
| `776220b`,`ac507cc` | **Bỏ trần iteration cho lab tin cậy** — lab 200/node, ceiling cross-resume 200/600/200; production giữ 22/28/40/96. Giữ van chống lặp thật (call trùng 3, output không đổi 4, lure 6) | `internal/agents/agents.go` (const `*Lab`), `internal/agents/worker.go` (`WorkerRequest.TrustedLab` + effective caps), `internal/engine/worker.go` (`workerMaxIterationsForRole(role, trustedLab)`, `workerLabNodeIterations=200`) |
| `c148340` | Report JSON hỏng: cho repair 1→3 lần trước khi fail run (trước 1 lần vẫn lặp lỗi, mất cả report+finding) | `internal/agents/worker.go` (`repairReport`, `maxReportRepairs=3` ~961) |
| `1a0ee2d` | **Watchdog `no_progress` coi verify là tiến bộ** — `since = max(CreatedAt, UpdatedAt)` (promote candidate→verified là UPDATE tại chỗ, trước bị coi "không tiến bộ" → pause giữa verify). Lab nới ngưỡng 50→400 | `internal/engine/engine.go` (`checkStallBoundary` ~1273, const `stallNoProgressToolCalls=50`/`stallNoProgressToolCallsLab=400` ~119) |
| `befa5a5`,`945abbb` | Report verified-only lấy từ bảng `findings` + gọn bảng (bỏ 2 cột Trạng thái + PoC) | `internal/report/` |

Build/test đã chạy pass: `go build ./...`; `go test ./internal/engine/ ./internal/agents/ -run 'Stall|Worker|SanitizePlan|ValidatePlan'`.

> **Lưu ý `1a0ee2d`:** đúng về code + test pass, NHƯNG **chưa chứng minh end-to-end** (máy rớt kết nối trước khi có finding verified). Cần 1 run lab chạy trọn để xác nhận candidate lên verified thật.

---

## B. BLOCKER VẬN HÀNH mới phát hiện (không phải bug code — đọc trước khi chạy)

**Host sleep/mất mạng làm WEDGE worker loop của rtw.** Khi máy ngủ giữa run:
- Run vẫn `status=running`, node vẫn `running/pending`, NHƯNG **không có event mới** (worker goroutine chết/treo).
- Lease job hết hạn mà worker KHÔNG tự re-claim (vòng lặp worker treo), rtw container vẫn `Up healthy` nên không ai restart.
- **Cách gỡ:** `docker compose up -d --no-deps --force-recreate rtw` (CHỈ rtw — KHÔNG recreate rtd+rtw cùng lúc, hỏng SQLite). Worker mới claim lại job lease-hết-hạn → run chạy tiếp.
- Kiểm run có sống không: so `max(ts)` trong `events` của run với giờ hiện tại. Cách lấy DB (WAL!): `docker compose exec -T rtd sh -c 'cd /data && cp rt.db /tmp/m.db && cp rt.db-wal /tmp/m.db-wal'` rồi `docker compose cp rtd:/tmp/m.db /tmp/m.db` + `...m.db-wal` rồi `sqlite3 /tmp/m.db`. **`cp rt.db` không thôi là THIẾU ghi mới** (WAL).

---

## C. BENCHMARK — kết quả tới giờ

Lab engagement (env=lab, auto_approve_http_fetch=1, risk_based):
- Juice Shop `bd3e7029-066f-4dce-835a-860273ae466c` — target `172.31.240.10:3000`
- WebGoat `063cfcfd-905a-4017-a9c7-7ede95027958`
- DVWA `e243d16d-c217-4bcb-8db0-7d35e78729b7`

**Juice: 7 candidate (0 verified — máy rớt lúc verify, 7 node verifier đang pending/running khi dừng):**
1. 🔴 Critical — SQLi login bypass `POST /rest/user/login` (trả JWT admin)
2. 🟠 High — SQL injection error-based `/rest/products/search`
3. 🟡 Medium — Lộ cấu hình `/rest/admin/application-configuration` (không auth)
4. ⚪ Low — Lộ version `/rest/admin/application-version`
5. ⚪ Low — Lộ dữ liệu `/api/Feedbacks` (UserId, không auth)
6. ⚪ Low — Thư mục mở `/ftp` (robots cấm nhưng vẫn list)
7. ⚪ Low — Lộ tech stack (Express ^4.22.1 + stack trace)

7 PoC đã author (bảng `pocs` join `findings.finding_id`). **Verify chưa chạy:** `poc_runs` rỗng cho các run v2, chưa có job `poc_replay` nào enqueue (enqueue lúc verifier-node DONE; node chưa done vì máy rớt). Verify = `enqueueTrustedLabPOCReplays` (`internal/engine/trusted_lab_verify.go`) → job `poc_replay` → replay curl vào `172.31.240.10:3000` → pass set `status=verified`.

**DVWA: RCE đã xác minh TAY** (`/vulnerabilities/exec/` POST `ip=127.0.0.1;id` → `uid=33(www-data)`); auto-benchmark chưa chạy xong (6 candidate, 0 verified khi dừng).

**WebGoat: chưa chạy** (xếp hàng sau Juice/DVWA, worker concurrency=2).

Chấm điểm offline (không cần API): `scripts/pwnix-bench-score.py --report <export.json> --truth benchmark/labs/{juice-shop,dvwa,webgoat}.json`. Verified-only = chỉ tính finding `status=verified` có `poc_runs.result=pass`.

---

## D. VIỆC CÒN MỞ (mô tả · file · hướng sửa · acceptance)

### (a) [GẦN XONG] Watchdog pause lúc verify
Đã sửa `1a0ee2d` (xem mục A). **Còn:** chạy 1 run lab trọn để xác nhận candidate→verified thật (end-to-end), sau khi gỡ blocker mục B.
- **Acceptance:** 1 run Juice chạy hết, ≥1 finding `status=verified` + `poc_runs.result=pass`, không có event `run_paused reason=no_progress_watchdog` giữa pha verify.

### (b) "Chi tiết nút" bấm trống (panel node không load)
Bấm node ở trang chi tiết run → panel chi tiết rỗng.
- **File:** trang `web/app/[locale]/runs/page.tsx` + component panel node (tìm `NodeDetail`/`node` trong `web/components/`). Có thể do API node-detail trả rỗng hoặc field lệch.
- **Hướng:** mở DevTools xem request node-detail (endpoint `/api/v1/runs/{id}/nodes/{nid}` hay tương tự) trả gì; so field component đọc vs API trả. Nhiều khả năng mismatch key hoặc thiếu fetch.
- **Acceptance:** bấm 1 node → panel hiện role/status/tool calls/iteration/output.

### (c) Frontend xóa engagement env=lab + env classification chập chờn
Phân loại env (lab vs prod) không ổn định; thiếu nút xóa engagement lab trên UI.
- **File:** chỗ tạo/hiển thị engagement (`web/app/[locale]/engagements/page.tsx`); env classification backend (tìm `env`/`Environment`/`lab` trong `internal/domain/engagement*.go` + `internal/api/engagements.go`).
- **Hướng:** xác định nguồn env (field DB vs suy ra từ scope loopback?) rồi làm nhất quán; thêm DELETE engagement (API + nút UI, confirm).
- **Acceptance:** engagement luôn hiện đúng env; xóa được engagement lab từ UI.

### (d) [KIẾN TRÚC LỚN] Ngân sách lượt chạy + re-plan thay vì kill + bề rộng tự sinh node
Chủ duyệt làm việc chính sau benchmark.
- **(d1) Field "Ngân sách lượt chạy"** trên màn Bắt đầu lượt chạy: operator nhập token + trần thời gian/node. Hiện `createRunRequest` chỉ có Goal + ModelRouting (`internal/api/runs.go`), UI budget chỉ ở tab Chính sách (`web/components/ScopePolicyPanel.tsx` ~673 `defaultBudgetTokens`). Cần thêm field vào create-run (API + form) → ghi vào `runs.budget_tokens` + trần/node.
- **(d2) Chạm van thì RE-PLAN, không kill:** chỗ hiện fail-hard (per-node iteration cap ở `internal/engine/worker.go workerMaxIterationsForRole`, budget ở `guardBoundary`) → thay bằng: emit event + gọi planner split/re-plan node + tiếp tục, không `node_failed`→`run_failed`. Mẫu có sẵn: `depth_replan.go` (`maybeAutoReplanForDepth`).
- **(d3) Bề rộng tự sinh node:** thấy surface mới → planner tạo node mới + queue, đào tới hết lead. Per-node cap chỉ còn là van chống-lặp-vô-nghĩa (call trùng/output không đổi), không phải "đủ vòng là chết".
- **Acceptance:** chạm van → có event re-plan + run chạy tiếp (không failed); operator set ngân sách từ màn Bắt đầu; run tự mở node mới khi gặp surface mới.

### (e) [UI] Realtime đầy đủ — chủ chốt làm bản ĐẦY ĐỦ (không phải poll)
- **(e1) SSE toàn cục:** hiện chỉ per-run (`runs/{id}/events`, `internal/api/events.go` `writeSSEEvent`/`parseAfterSeq`, route `server.go:413`). Thêm 1 luồng SSE engagement-wide hoặc global đẩy run-status + finding + node/tool/iteration.
- **(e2) Bảng worker trên Tổng quan:** liệt kê worker (= run đang chạy): đang chạy/idle/dừng · run nào · node + tool + iteration (lấy event mới nhất của run). KHÔNG cần registry worker mới — suy từ run status + event cuối.
- **(e3) Live mọi trang không F5:** Tổng quan (`web/app/[locale]/page.tsx`) + danh sách run (`web/app/[locale]/runs/page.tsx`) subscribe luồng mới qua client SSE có sẵn `web/lib/sse-core.mjs`.
- **(e4) Finding + bước verify realtime:** push `finding_created` + trạng thái verify ngay.
- **Ước lượng:** ~1 ngày. **Acceptance:** mở Tổng quan, không F5, thấy worker chạy/đứng + đang gọi tool gì + iteration, finding bung ra khi tìm được.

---

## E. VỊ TRÍ CODE QUAN TRỌNG (tra nhanh)

| Chủ đề | File:vị trí |
|--------|------------|
| Trần iteration (lab/prod) | `internal/agents/agents.go` (const `maxWorker*`, `*Lab`), `internal/engine/worker.go` `workerMaxIterationsForRole` |
| Watchdog no_progress | `internal/engine/engine.go` `checkStallBoundary` ~1273, const ~119 |
| Report repair | `internal/agents/worker.go` `repairReport` ~961 |
| Auto-approve lab | `internal/policy/policy.go` `AutoApproveLabToolEligible`; `internal/engine/worker.go` `autoApproveEligible`/`autoApproveSandboxTool` |
| Planner sanitize | `internal/agents/planner.go` `SanitizePlanTools`; `internal/engine/scheduler.go` ~1042 |
| Create run (budget field thêm vào đây) | `internal/api/runs.go` `createRunRequest` |
| Budget/rate UI | `web/components/ScopePolicyPanel.tsx` ~673 |
| Verify / PoC replay | `internal/engine/trusted_lab_verify.go` `enqueueTrustedLabPOCReplays`; `internal/engine/poc_replay_job.go` `ExecutePOCReplay` |
| SSE | `internal/api/events.go`; route `internal/api/server.go:413`; client `web/lib/sse-core.mjs` |
| DVWA setup | `compose.yaml` (dvwa + dvwa-db); DB user=dvwa pass=`p@ssw0rd` db=dvwa |

---

## F. LỆNH HAY DÙNG

```bash
# build + recreate worker (CHỈ rtw, không kèm rtd)
docker compose build rtw && docker compose up -d --no-deps --force-recreate rtw

# gỡ worker treo sau khi máy ngủ
docker compose up -d --no-deps --force-recreate rtw

# đĩa đầy (build FAIL IM LẶNG) — dọn (KHÔNG --volumes)
docker builder prune -af && docker image prune -f

# test liên quan
go test ./internal/engine/ ./internal/agents/ -run 'Stall|Worker|SanitizePlan|ValidatePlan' -count=1

# snapshot DB (WAL-aware)
docker compose exec -T rtd sh -c 'cd /data && cp rt.db /tmp/m.db && cp rt.db-wal /tmp/m.db-wal'
docker compose cp rtd:/tmp/m.db /tmp/m.db && docker compose cp rtd:/tmp/m.db-wal /tmp/m.db-wal
sqlite3 /tmp/m.db "SELECT status,count(*) FROM findings GROUP BY status;"

# chấm điểm offline
scripts/pwnix-bench-score.py --report <export.json> --truth benchmark/labs/juice-shop.json
```

**DB gotchas:** `events` dùng cột `payload_json` (không phải `payload`). `pocs` link finding qua `finding_id` (không có `run_id`). Target lab = `172.31.240.10:3000` (sandbox không với tới `127.0.0.1`). Verify chỉ tính qua PoC-replay pass (verdict prose của LLM verifier KHÔNG persist).
