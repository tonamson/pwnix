# Pwnix — Brainstorm THIẾT KẾ LẠI GIAO DIỆN (theo ý tưởng của owner)

File riêng cho phần **redesign giao diện** (tách khỏi `BRAINSTORM-handoff.md` lo tính năng). Tổng hợp từ tài liệu owner đã nêu trong `docs/superpowers/` + SDD `.superpowers/sdd/2026-12-17-rt-research-ui-redesign/`. **Không bịa hướng mới** — chỗ nào docs chưa rõ đánh dấu 🟡 CẦN CHỐT.

Repo: `/Volumes/Code/Opensource/pwnix` (đổi tên từ `rt-research`). Web: `web/` (Next.js static export, EN/VI).

> **Điểm mấu chốt:** phần lớn tầm nhìn của anh **ĐÃ nằm trong code** rồi (chat-first, simple/advanced, realtime SSE) — xem §4. Ask mới của anh ("live worker trên Tổng quan") lại **đi ngược một quyết định đã chốt** trong thiết kế 31/12 (realtime chỉ per-campaign, cấm stream global). Đây là việc #1 phải quyết — §6.1.

---

## 1. TẦM NHÌN (bằng lời của anh, trích docs)

Giao diện **tối giản, chat-first, 2 cột**, giấu engine, chỉ phơi **tiến độ + bằng chứng**:

- **Rối quá, nhiều cái không hiểu.** (`specs/2026-12-25-...simple-advanced...`) "rối quá", "nhiều cái tao thực sự không hiểu nó làm gì", muốn "simple and easy to understand". Nav hiện 25 mục cấp 1 + 11 trang con Settings.
- **Mặt chính = 1 chat + 1 graph.** (`specs/2026-12-31-realtime-ui-sse-design.md`) "Chủ muốn mặt chính chỉ 1 chat + 1 graph; backend harness làm hết, đẩy tiến độ lên chat." Flow: "đưa target → AI lập kế hoạch + điều phối agent như redteam thật → finding có PoC + writeup dễ hiểu + verify tái hiện được + ẩn mình + dùng CVE tìm ý tưởng tấn công".
- **Realtime = tiến độ + liveness, KHÔNG phải transcript.** Chỉ 3 thứ: "Việc chính đang làm" (1 dòng thô/worker, vd `exploit: thử SQLi @ /login`), "Tiến độ tổng" (surface xong/còn), "Liveness" (tuổi event cuối, vd "hoạt động 3s trước") để biết không "đứng im". KHÔNG stream nội dung LLM / tool-args thô.
- **Hết F5, biết worker nào sống.** (than phiền hiện tại) phải "f5 lại website", "không biết worker nào đang chạy, worker nào đang dừng, worker nào đang xử lý việc gì", Tổng quan "tĩnh lặng", "mù mờ". Muốn **realtime socket càng tốt**.
- **Writeup dễ hiểu.** "lỗi gì / ở đâu / repro", "giấu jargon, không cao siêu".
- **Không xoá gì, chỉ xếp lại.** Luật cứng simple/advanced: mọi trang vẫn tới được + search được; trang chuyên sâu nằm dưới mục **Nâng cao**.
- **Chuyên nghiệp + dễ dùng.** (findings/approvals) "Lead with the task, hide the expert detail."

**Thẩm mỹ "Tactical Telemetry / Industrial CRT"** (nền `#0A0A0A`, 1 nhấn đỏ `#E61919`, bo góc 0, chữ mono, scanline) — do spec 19/12 đặt, **KHÔNG trích từ lời anh** → 🟡 CẦN CHỐT có giữ không (§6.4).

**Từ vựng anh dùng:** Đơn giản/Chuyên sâu, Nâng cao, Dự án, Chiến dịch, Lỗ hổng/Phát hiện, Chờ bạn duyệt, Bằng chứng, Lượt chạy, Scan lại, còn lỗi/đã fix, đứng im.

---

## 2. REDESIGN TỪNG MÀN / FLOW

| Màn / flow | Ý đồ redesign | Nguồn |
|---|---|---|
| **Trang chính** | 2 cột: trái = **Chat + panel Tiến độ**, phải = **Graph tấn công live** (surface→CVE→finding). Cả 2 live, không F5. | 31/12 realtime; lat1b |
| **Panel tiến độ** | Thanh phủ (`x/y surface xong`) + 1 dòng thô/worker + badge liveness (tuổi event cuối, cảnh báo nếu quá ngưỡng = wedge). Không text LLM. | 31/12; lat1b Task 3 |
| **Graph live** | surface→CVE→finding; node finding = màu theo severity + badge verify; nhấp nháy khi chạy; **click node → chi tiết finding ở TAB MỚI**. | 31/12; lat1b Task 4 |
| **Tạo chiến dịch (concierge)** | Chat-first: gõ "scan abc.com" → brief → plan → đề xuất scope (anh duyệt) → chạy tự động. Không form pháp lý trong flow. | 31/12; overhaul §8.2; 25/12 |
| **Findings** | Bỏ gate engagement+run cứng (tự chọn run mới nhất + "Tất cả"); 1 filter severity + search; status/verification dưới "Bộ lọc nâng cao"; confidence Cao/TB/Thấp (không `0.82`); CWE/CVE/ATT&CK là link có nhãn; chi tiết: summary/impact/remediation trước, kỹ thuật dưới disclosure. | 26/12 |
| **Chi tiết finding** | Title + severity + PoC ngắn (`pocs`) + writeup dễ hiểu + badge verify; **nút Retest** (AI chạy lại PoC → badge "còn lỗi"/"đã fix"). | lat1b |
| **Approvals** | Pending lên đầu; mô tả + rủi ro bằng lời + nút Duyệt/Từ chối to; mọi thứ kỹ thuật (L3 gateway, argv, scope, IP, rate, hash, JSON thô) dưới 1 disclosure "Chi tiết kỹ thuật"; gộp 2 code path duyệt làm 1 (ConfirmDialog+toast). | 26/12 |
| **Tổng quan / dashboard** | "Việc cần tôi?" = **hàng chờ hành động** (approval chờ, campaign/run bị chặn/pause, job fail); bảng campaign đang chạy gọn; health chỉ hiện khi xấu; **không tường metric-card phù phiếm**. | overhaul §8.1; 25/12 |
| **Report / export** | Dùng lại PDF export có sẵn (`internal/report`, `/runs/{id}/report/export`); chỉ thêm nút **Export**. | 31/12; overhaul §8.6 |
| **Scan lại** | Nút **"Scan lại"** trên campaign → run mới cùng target (thủ công, không auto-lịch), qua lại phanh ủy quyền. | 31/12 #7 |
| **Nav / Nâng cao** | Nav lõi: Chat(/), Dự án, Approvals, Settings (+Findings/Reports); runs/workers/topology/impact/providers → nhóm **Nâng cao** gập lại. | 31/12 #3; 25/12; lat1b Task 6 |
| **Phanh an toàn** | Checkbox ủy quyền ("được phép test <target>") trước khi đánh domain thật (lab bỏ qua); nút **Stop** to luôn hiện khi chạy; field scope+rate đơn giản; **switch Lab ⇄ Target-thật** = field cứng `engagement.Environment` lúc tạo (lab = không Tor + auto-approve; prod = Tor bắt buộc + gate duyệt). | 31/12 #6–8b; lat1b Task 5 |

---

## 3. NGUYÊN TẮC UX

1. **Chat-first** — mặt chính là hội thoại; harness tự chạy; anh là người nhận report cuối.
2. **Progressive disclosure / simple-first** — mặc định chỉ thiết yếu; param kỹ thuật/JSON/ID/key dưới `<details>` "Nâng cao".
3. **Mode Đơn giản/Chuyên sâu toàn cục** — lưu per-browser (localStorage, sync cross-tab), toggle luôn hiện, mặc định **Đơn giản**.
4. **Một vấn đề mỗi màn**, một hành động chính.
5. **Realtime = tín hiệu, không phải state (Approach B)** — SSE event → debounce → refetch REST snapshot; KHÔNG dựng state UI từ payload SSE; KHÔNG stream transcript; per-campaign; dùng `subscribeSSE` (không `EventSource`).
6. **Tái dùng hơn xây mới** — "Wire existing pieces, build almost nothing new."
7. **Ngôn ngữ dễ, EN/VI parity, không em/en dash** (convention repo, test ép).
8. **UI thật thà** — nút disabled phải có lý do thật; không default bịa; không "coming soon".
9. **Bằng chứng chứng minh được** — proof target đọc/copy/tải được; chỉ che secret của operator.

---

## 4. ĐÃ LÀM (đừng đề xuất lại — đã có trong code, **chưa audit e2e độc lập**)

- **Redesign tổng 17/12 (SDD, 10 task, commit `6e1edd5..6ec4a15`):** design system (Tailwind v4 token, `web/components/ui/*`), app shell/Sidebar/Topbar/ThemeToggle, API client + SSE reconnect (`web/lib/api.ts`,`sse.ts`), Dashboard, Engagements, Runs+RunView, Providers, Approvals+Reports+Stats, Logs+Settings, i18n/a11y.
- **Overhaul "Clean&Clear + Tactical Telemetry" 19/12 (tới Task 13, ledger trong `reports/2026-12-19-pwnix-ui-ux-audit.md` §8–20):** nav 7 nhóm, helper `status/uxAdvanced/evidence/errors.mjs`, Evidence Capture (`internal/evidence/classify.go`, `EvidenceValue.tsx`), token Tactical Telemetry app-wide, dọn phantom-page (bỏ `/autonomous-apt`,`/implants`). **Caveat:** review cuối BỊ CHẶN (reviewer auth fail) — chưa có APPROVED.
- **Simple/Advanced 25/12 — đã landed:** `web/lib/ui-mode.mjs`, `use-ui-mode.ts`, `ModeToggle.tsx` (mount ở `Topbar.tsx:122`), Sidebar dùng `useUiMode`.
- **Chat-first + realtime SSE (Lát 1) + retest/rescan (Lát 1b) — đã landed:** `web/lib/useLiveRefetch.ts`,`liveProgress.mjs`,`safetyGate.mjs`; `CampaignChat.tsx` mount 2-cột live (graph+progress) + `useLiveRefetch`; `api.ts:758 retestFinding`, `api.ts:764 rescanCampaign`.

→ Tầm nhìn chat-first/simple-advanced/realtime **đã có nền trong code**. Ask "redesign theo ý tao" là **đắp lên nền có sẵn**, không phải làm từ đầu.

---

## 5. CÒN MỞ / CHƯA XONG

- **Realtime trên Tổng quan/Dashboard (không chỉ CampaignChat).** Hook/panel live mới chỉ cắm trong `CampaignChat.tsx`. Than phiền hiện tại của anh đúng là về **Tổng quan** tĩnh + không thấy worker toàn cục. Thiết kế 31/12 **cố tình bỏ** cái này ("Thêm endpoint global ListActiveRuns — bỏ, scope per-campaign"). → **Mâu thuẫn thật**, xem §6.1.
- **"socket càng tốt"** — anh thích socket. Bản đang chạy là **SSE + debounce REST refetch**, không phải socket. Socket thật = hướng mới.
- **Lát 2 (điều phối thích nghi)** — field ngân sách, "chạm van → re-plan không kill", tự sinh node bề rộng, chống honeypot, guard phá hoại, bảng action-log. "làm sau".
- **Lát 3 (chạy chứng minh e2e)** — 1 run thật recon→CVE→exploit→verify→writeup, sau khi gỡ wedge. Chưa chứng minh.
- **Auto-gỡ worker-wedge (blocker B)** — context-deadline cho call worker treo + test reclaim. (Đây đúng là blocker tôi gặp lúc benchmark — máy ngủ làm treo rtw.)
- **Endpoint backend retest/rescan** — client fn đã có; **chưa verify** Go `POST /findings/{id}/retest` + `/campaigns/{id}/rescan` wired chưa.
- **Checkbox plan 31/12 đều chưa tick** + SDD 31/12 không có ledger → "landed nhưng chưa audit".

---

## 6. 🟡 CẦN ANH CHỐT (quyết trước khi làm)

1. **"Redesign theo ý tao" = dashboard live toàn cục, hay restyle hình thức, hay cả hai?** Than phiền của anh toàn về **worker live + hết F5 trên Tổng quan**; nhưng anh cũng nói "thiết kế lại giao diện theo ý tưởng của tao" + "làm đầy đủ giao diện". → **Ambiguity lõi.** Tôi đoán nghiêng về **dashboard live toàn cục** (vì đó là nỗi đau anh lặp nhiều lần). Anh xác nhận giúp.
2. **Stream global vs per-campaign.** Ask của anh cần view "worker nào sống/dừng/làm gì" **xuyên nhiều campaign**; thiết kế đang chạy **cấm endpoint global**. Phải quyết: thêm 1 luồng/endpoint global (ListActiveRuns + SSE global) — đây là thay đổi kiến trúc so với bản 31/12.
3. **SSE vs WebSocket thật.** Anh nói "socket càng tốt". Stack hiện SSE-only (bearer auth → `subscribeSSE`). Giữ SSE (đủ realtime, ít code) hay làm WebSocket thật?
4. **Giữ thẩm mỹ Tactical Telemetry (CRT đen/đỏ/mono/bo-góc-0)?** Nó do spec đặt, không phải lời anh, mà đã áp app-wide. "Redesign theo ý tao" có nghĩa thay luôn cái look này không?
5. **Mặc định Đơn giản hay Chuyên sâu?** Docs khuyên Đơn giản. Xác nhận.

---

## 7. ĐỀ XUẤT LÁT CẮT (nếu anh chốt = dashboard live toàn cục)

Thứ tự lazy, tái dùng tối đa:
1. **Backend:** endpoint global `GET /api/v1/runs/active` (list run đang chạy + node/tool/iteration/event-cuối) + SSE global `GET /api/v1/stream` đẩy run-status/finding. Tái dùng event bus của `runEvents` (`internal/api/events.go`).
2. **Tổng quan:** component **Bảng worker** (mỗi run đang chạy = 1 worker: chạy/idle/dừng · run nào · node+tool+iteration · liveness). Subscribe qua `subscribeSSE`/`useLiveRefetch` có sẵn.
3. **Live mọi trang:** cắm `useLiveRefetch` vào `web/app/[locale]/page.tsx` + `runs/page.tsx` (list), không F5.
4. **Finding/verify realtime:** push `finding_created` + badge verify ngay.
- **Acceptance:** mở Tổng quan, không F5 thấy worker chạy/đứng + đang gọi tool gì + iteration + finding bung khi tìm được; nếu worker treo (wedge) → badge liveness đỏ.
- **Build/test:** `go test ./internal/api/ -run 'Event|Stream'`; `cd web && npm run build` + Playwright `web/tests/browser/`.

---

### Index tài liệu nguồn
- `docs/superpowers/specs/2026-12-31-realtime-ui-sse-design.md` — bản nêu tầm nhìn đầy đủ nhất (Lát 1/1b/2/3)
- `docs/superpowers/plans/2026-12-31-pwnix-lat1b-chat-first-ui.md` — plan chat-first (chưa tick)
- `docs/superpowers/specs/2026-12-25-pwnix-simple-advanced-ui-mode-design.md` — mode Đơn giản/Chuyên sâu
- `docs/superpowers/plans/2026-12-17-pwnix-ui-redesign.md` — plan redesign gốc
- `docs/superpowers/plans|specs/2026-12-19-...overhaul...` — Clean&Clear + Tactical Telemetry + evidence
- `docs/superpowers/specs/2026-12-26-pwnix-findings-approvals-redesign-design.md` — findings/approvals
- `docs/superpowers/reports/2026-12-19-pwnix-ui-ux-audit.md` — audit + ledger §8–20
- `.superpowers/sdd/2026-12-17-rt-research-ui-redesign/` — SDD redesign đã xong
- Code: `web/components/{CampaignChat,LiveProgressPanel,ModeToggle}.tsx`; `web/lib/{useLiveRefetch.ts,liveProgress.mjs,ui-mode.mjs,api.ts}`
