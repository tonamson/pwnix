# Pwnix — Chat-first UI tối giản + live graph — Design

Date: 2026-12-31
Status: Lát 1 ĐÃ DUYỆT (2026-12-31). Tor/env-toggle thêm sau duyệt là tinh chỉnh.
Owner: tonamson
Thay cho bản "realtime mọi trang" cũ. Gốc: handoff mục (e) + yêu cầu tối giản
UI của chủ (2026-12-31).

## Intent / Why

Chủ: "đưa target → AI lập kế hoạch + điều phối agent như redteam thật → finding
có PoC + writeup dễ hiểu + verify tái hiện được + ẩn mình + dùng CVE tìm ý tưởng
tấn công cho surface". UI hiện **quá phức tạp** (nhiều trang: runs/workers/
findings/topology/impact/reports). Chủ muốn mặt chính chỉ **1 chat + 1 graph**;
backend harness làm hết, đẩy tiến độ lên chat.

**Luồng đã tồn tại (không xây mới):** `CampaignChat` → `createCampaign` →
campaign concierge (`internal/campaign` Service) sinh brief → plan (planner) →
scope proposal (chủ duyệt phạm vi) → runs; `supervisor.go` điều phối agent con
theo plan, recon→analyst→exploit→verifier→reporter. CVE attack-ideas
(`internal/attackkb`, `internal/cveauto`, `engine/attack_digest.go`) đã nối
planner. PoC (`pocs`) + verify (`poc_replay`) + writeup (`KBWriteup`) +
chain (`finding_chain`) + cleanup đều có.

Việc còn lại = **trình bày + live + 3 lát trí tuệ**, KHÔNG phải viết lại engine.

## Realtime nghĩa là gì (chủ chốt)

Chủ **KHÔNG** muốn nội dung LLM / transcript / raw tool-args. Chỉ muốn:
- **Việc chính đang làm**: 1 dòng/worker coarse ("exploit: thử SQLi @ /login").
- **Tiến độ tổng**: bao nhiêu surface đã xử lý / còn lại → biết không đứng.
- **Liveness**: tuổi event cuối ("hoạt động 3s trước") → không nghĩ bị đình trệ
  (cũng lộ blocker worker-wedge mục B ra mắt thường).
- Supervisor **tự chủ** thay chủ; chủ là người **nhận report cuối** khi mọi bề
  mặt tấn công đã xử lý xong.

Realtime = **bảng tiến độ + liveness**, KHÔNG phải timeline nội dung.

**Training data:** nội dung LLM (AgentMessage/SupervisorMessage/AssistantMessage +
events `payload_json`) **đã persist DB sẵn** → UI ẩn nhưng không xoá, giữ làm
training data cho AI redteam riêng. Export dataset gọn = lát sau, không thuộc Lát 1.

**Writeup:** luôn ngôn ngữ **dễ hiểu** (lỗi gì / ở đâu / repro) — giấu jargon,
không "cao siêu".

## Goals

- Mặt chính = 2 cột: **Chat** (nhập target + nhận report + concierge brief/plan/
  scope) + **Graph** surface→CVE→finding, cả hai **live, không F5**.
- **Progress panel** (trong/cạnh chat): coverage meter (surface xử lý/còn) +
  1 dòng/worker việc chính + liveness (tuổi event cuối). Không nội dung LLM.
- Report cuối tự hiện khi mọi surface xong.
- Ẩn mọi trang vận hành vào menu **Advanced** (vẫn truy cập được, không phải
  surface mặc định).

## Non-goals

- Không viết lại logic engine/agents/event-schema/campaign-concierge. (Lát 1b
  CÓ thêm 2 endpoint mỏng: retest + rescan; #9 auto-recovery chỉnh deadline
  worker — đó là thêm vỏ, không đổi logic lõi.)
- Không stream raw tool-args/transcript ra client (giữ server-side; chat chỉ
  "đang gọi tool X", writeup đã redact).
- Không xoá trang cũ — chỉ chuyển khỏi nav chính.
- Lát 2/3 (dưới) nằm ngoài phần code của Lát 1.

## Anti-goals (thất bại dù chạy)

- Chép logic server (listRunWorkers / campaign plan) sang JS.
- Thêm event-type SSE mới để push delta (đã có event-log + REST snapshot).
- Thêm endpoint global (ListActiveRuns / findings-list) — **bỏ**, scope giờ
  per-campaign/engagement, dùng `campaignEvents` SSE có sẵn.

## Constraints

- Auth bearer → dùng `subscribeSSE` (fetch-stream), KHÔNG `EventSource`.
- `campaignEvents` SSE đã lọc theo engagement_id + redact (`v4Redactor`).
- SSE server-side vẫn poll event-log 250ms; 1 stream **singleton refcount** cho
  cả 2 cột (tránh nhiều connection đổ `ListEvents` vào SQLite).
- Approach **B**: SSE báo hiệu → debounce-refetch REST snapshot. Bất kỳ event về
  campaign đang xem → refetch (không map event-kind).

## Approaches UI (đã cân nhắc)

- A — tái dùng trang cũ, chỉ thêm live: KHÔNG đạt "tối giản"; mặt vẫn rối.
- **B — 2 cột chat+graph làm surface chính, đẩy phần cũ vào Advanced (CHỌN):**
  đúng yêu cầu chủ, tái dùng CampaignChat + campaign concierge + graph API.
- C — viết SPA chat mới từ đầu: vứt `CampaignChat` đang chạy. Loại, phí.

## Lát 1 — Tối giản UI + live (phần code của design này)

### Backend
- Phần **live UI (Lát 1)**: chỉ dùng cái có sẵn, KHÔNG thêm endpoint —
  `campaignEvents` SSE, `getRunGraph`/`listRunEdges`/`listGraphSnapshots`,
  `listRunFindings`, `listRunChains` (finding_chain), `listCaseItems`, campaign
  brief/plan/scope/coverage views. (Nếu dựng graph thiếu cạnh surface→finding,
  cân nhắc 1 view nhỏ — xem "Để lại builder"; không làm nếu data đủ.)
- Phần **Lát 1b**: thêm 2 endpoint mỏng (retest + rescan) — xem Lát 1b. Plan:
  `docs/superpowers/plans/2026-12-31-pwnix-lat1a-retest-rescan.md`.

### Frontend
1. `web/lib/useLiveRefetch.ts` (mới): mở `subscribeSSE(campaignEventsPath)`
   **singleton theo engagementId** (module-level map + refcount); mỗi frame →
   debounce (~400ms) gọi `onSignal()`; `onOpen`/`onReconnect` cũng gọi (bắt kịp
   sau mất mạng). Unmount → giảm refcount, hết thì đóng.
2. Trang chính `web/app/[locale]/page.tsx` (hoặc `/campaigns/[id]`): layout 2 cột.
   - **Cột trái — Chat + Progress:** giữ `CampaignChat` (nhập target, brief/plan/
     scope concierge, report cuối). Thêm **Progress panel** live (subscribe
     `useLiveRefetch`):
     - **Coverage meter**: từ `CoverageService`/`campaignCoverageSummary` —
       surface đã xử lý / tổng, dạng thanh + "x/y bề mặt xong".
     - **Việc chính/worker**: 1 dòng coarse từ `listRunWorkers.last_activity`
       ("exploit: thử SQLi @ /login"). KHÔNG raw args/transcript.
     - **Liveness**: tuổi event cuối (max ts events vs now) — "hoạt động 3s
       trước" / cảnh báo nếu > ngưỡng (nghi wedge mục B).
     - Không timeline nội dung LLM.
   - **Cột phải — GraphPanel (mới):** vẽ surface→CVE→finding, live. Nguồn:
     findings (+ AffectedAssetIDs = surface), finding_chain (cạnh liên quan),
     CVEIDs (node CVE idea). **Node finding = severity (màu) + badge verify
     (đã verify / candidate)**; nhấp nháy khi đang chạy. **Bấm node → mở TAB MỚI**
     tới finding detail (Lát 1b). Tái dùng lib graph `topology`/`RunView`.
3. `Sidebar.tsx`: gom runs/sessions/impact/findings/topology/reports/providers
   vào nhóm **Advanced** (giữ href, bỏ khỏi SHORTCUTS/Core). Core còn: Chat(/),
   Engagements, Approvals, Settings.
4. `RunWorkersPanel`: bỏ `setInterval(pollMs)`; nhận `liveSignal` từ cha (hook).
   Giữ `listRunWorkers` REST. Fallback poll chậm 10s khi SSE lỗi. (Dùng trong
   Advanced + optional trong chat timeline.)
5. `RunsClient` (Advanced): subscribe `useLiveRefetch` global-per-engagement nếu
   mở trong 1 engagement; nếu không, giữ refetch thủ công. (Không ưu tiên.)

### Phanh an toàn (#6–#8b bắt buộc Lát 1 UI; #9 chạy song song dạng debug)
6. **Cổng uỷ quyền (#1):** trước khi campaign bắn vào domain thật, ô xác nhận
   "được phép test <target>" (bắt buộc tick). Lab bỏ qua. Builder gắn vào bước
   tạo campaign / duyệt scope concierge (đã có scope proposal).
7. **Nút Dừng to (#2):** luôn hiện trên mặt chính khi đang chạy → `stopRun`
   (+ Tạm dừng `pauseRun`). Có sẵn backend, chỉ surface rõ.
8. **Ràng scope + rate (#3):** lúc tạo campaign đặt đơn giản: chỉ in-scope host,
   rate limit. Tái dùng policy/scope có sẵn; builder đưa field gọn ra form.
   **Công tắc Lab ⇄ Target thật (handoff c):** `engagement.Environment`
   (`lab`/`production`) là **field cứng, set lúc tạo**, KHÔNG đoán từ loopback.
   Thêm nút rõ khi tạo campaign → set Environment → tự kéo theo: lab = không Tor
   + auto-approve; production = Tor Required + approval gated. Hết "chập chờn".
8b. **Tor ẩn danh cho target thật (#3b):** toolexec đã có anonymous-exec qua Tor
   fail-closed (`resolveAnonymityEndpoint`: tor_profile_required/tor_unavailable,
   không fallback direct; rtguard pin profile → direct bất khả; DNS-over-Tor +
   stream isolation + UA xoay + bind approval hash). Hiện gắn `isPartnerEngagement`
   / `AnonymityProfile.Required`. **Thiếu:** target thật (không-lab) mặc định
   KHÔNG bật. Builder: khi tạo campaign target thật → bật anonymity Required để
   exploit chỉ-đi-Tor (chưa provision Tor thì chặn, không rò IP). Lab bỏ qua.
9. **Tự phục hồi khi treo (blocker B) — quan trọng nhất:** reaper ĐÃ CÓ
   (`queue.SQLiteQueue.ReclaimExpired` + `engine/loop.go` `ReclaimInterval`).
   Nên gap KHÔNG phải "thêm reaper". Nghi root cause: lệnh in-flight của worker
   (HTTP/LLM) đóng băng khi host ngủ, **không có deadline** → job kẹt `leased`,
   hoặc heartbeat gia hạn lease, hoặc reclaim-sau-wake không requeue. **Đây là bug
   cần điều tra (systematic-debugging), không phải build sạch.** Phần build được:
   (a) đặt context deadline tối đa cho mọi call in-flight của worker để call đóng
   băng tự abort; (b) test chứng minh job `leased` quá TTL được `ReclaimExpired`
   requeue + worker mới chạy lại. RCA host-sleep sâu tách riêng. **KHÔNG nằm
   trong Plan 1A build** — chạy session systematic-debugging riêng, không chặn
   Lát 1 UI/1b ship.

### Graph surface→CVE→finding — hình
```
abc.com
 ├─ /rest/user/login  ─💡CVE?─▶ 🔴 SQLi login bypass   ✅ verified
 ├─ /rest/products    ─────────▶ 🟠 SQLi error-based    ⏳ verifying
 └─ /ftp              ─────────▶ ⚪ Thư mục mở            ○ candidate
```

## Để lại builder
- Debounce ms (~400), coarse mapping (event bất kỳ → refetch scope).
- Path chính xác campaignEvents (tra `apiPaths.mjs`/`campaign.mjs`).
- Lib graph tái dùng (topology vs RunView) — chọn cái đang render DAG.
- Node "CVE idea" lấy từ đâu (attack-idea ref trong finding/case-item) — nếu data
  mỏng, để cạnh trực tiếp surface→finding, thêm CVE sau.

## Acceptance Lát 1
- Gõ "scan abc.com" trong chat → tạo campaign, hiện brief/plan/scope (concierge
  có sẵn), sau duyệt scope → chạy tự chủ.
- Progress panel live, không F5: coverage meter (x/y surface), 1 dòng/worker việc
  chính (coarse, không nội dung LLM), liveness (tuổi event cuối + cảnh báo wedge).
- Graph bên phải bung surface→CVE→finding live, màu severity + badge verify.
- Report cuối hiện khi mọi surface xử lý xong.
- Nav chính chỉ còn chat + ít mục; phần vận hành nằm trong Advanced.
- `RunWorkersPanel` hết timer 1s cố định.
- Build: `go build ./...`; web `tsc`/build pass; test `sse-core` + hook mới pass.

## Lát 1b — Finding review + export + retest (gộp Lát 1, phần chủ xem sau scan)

Sau khi scan xong chủ vào project xem lỗi + xuất báo cáo + test lại.

### Export báo cáo PDF
- **Đã có:** `internal/report` (mẫu PDF findings-only) + `exportRunReport`
  (`/runs/{id}/report/export`) + `exportProfileReport`. Chỉ thêm **nút Export**
  trên màn finding/report → tải PDF bảng tóm tắt lỗi. Không code backend.

### Finding detail (bấm vào lỗi critical/high/medium)
- **Đã có gần hết:** `listRunFindings` + `ListPOCsByFinding` + `KBWriteup`.
- Panel detail hiện: tiêu đề + severity + **script PoC ngắn** (từ `pocs`) +
  **writeup dễ hiểu** (summary/impact/remediation + KBWriteup) + badge verify.
- Tái dùng/mở rộng `FindingsClient`. Không stream raw args.

### Nút Retest (AI test lại xem đã fix chưa) — việc backend mới nhỏ
- **Endpoint mới** `POST /api/v1/findings/{id}/retest`:
  - `ListPOCsByFinding(id)` → dựng `POCReplayPayload` (engagement_id, finding_id,
    poc_id, mode, timeout, replay_request_id mới) → `Engine.EnqueuePOCReplay`.
  - Replay là hành động chủ động vào target → **cần approval**: lab auto-approve;
    target thật tạo approval chờ chủ duyệt. Công thức approval_id/hash đã chốt
    trong Plan 1A (nhái `enqueueOneTrustedLabReplay`: BuildStorePackage →
    RequestReplayApproval → Decide(lab)/pending(thật) → ResolveReplayPayload).
  - Trả `replay_request_id` / job id.
- **Kết quả:** poc_run mới (`GetPOCRun`/`listPOCruns`) → UI badge **"còn lỗi"**
  (replay pass = vẫn khai thác được) / **"đã fix"** (replay fail). Live qua SSE
  (event poc_replay done) hoặc poll ngắn kết quả.
- **Acceptance 1b:** bấm Export → PDF bảng lỗi. Bấm finding → PoC + writeup. Bấm
  Retest → (duyệt nếu target thật) → chạy lại → badge còn-lỗi/đã-fix.

### Nút Scan lại (#7, thủ công)
- Nút "Scan lại" trên campaign → bấm mới tạo run mới cùng target (reuse
  `createRun`/concierge trigger). **Không lịch tự động.** Qua lại phanh an toàn
  (#1 uỷ quyền) như lần đầu.

## Lát 2 — Điều phối thích nghi (ngoài design này, làm sau)
Handoff mục (d): ngân sách lượt chạy (field màn Bắt đầu), **chạm van → re-plan
không kill** (mẫu `depth_replan.go`), tự sinh node bề rộng khi gặp surface mới.
Van per-node chỉ còn chống-lặp-vô-nghĩa. Đây là phần làm agent "redteam thật
thụ" — không bỏ cuộc giữa chừng.

### Kháng honeypot (Lát 2)
Đã chặn sẵn: trap/lure detection (`worker.go` LureSignals/finalizeTrapResult),
verify-by-replay (lỗ giả không tái hiện → rớt), van chống lặp (tarpit). **Gap =
honeypot sạch** (lỗ giả tái hiện nhất quán). Thêm: heuristic nghi honeypot (mọi
port mở / fingerprint mâu thuẫn / lỗ quá dễ hàng loạt / chữ ký Cowrie-Dionaea-TPot
/ latency bất thường) → hạ `Confidence` + cờ "⚠ nghi honeypot" trên graph node,
không auto-tin, báo operator. Scope chặt (#3) giảm lạc vào decoy.

### Chặn phá target + nhật ký (Lát 2)
- **#2 Destructive guard:** có `destructive`/`intrusive` + approval sẵn. Siết:
  exploit **chứng minh không phá** (SELECT không DROP, đọc không xoá) + cờ "hành
  động có thể gây hại" báo operator. Cho target thật.
- **#3 Nhật ký hành động:** bảng gọn per-target "đã gửi request gì tới đâu"
  (accountability/pháp lý). Events đã có DB, chỉ surface.

## Lát 3 — Proof end-to-end (ngoài design này)
1 run thật trọn: recon-version → CVE idea → exploit → verify (poc_replay pass) →
writeup trong chat. Sau khi gỡ blocker worker-wedge (handoff mục B). Xác nhận
candidate→verified thật (handoff mục a chưa chứng minh e2e).
