# RT Research — Telegram Notifications & Gadget-Chain Composition Addendum

Ngày: 2026-12-17
Trạng thái: Active binding addendum cho V2 spec (`2026-12-17-rt-research-v2-apt-research-upgrade-design.md`).
Mục tiêu: thông báo realtime cho operator qua Telegram bot (token + chat id cấu hình trong DB, mã hoá) mỗi khi phát hiện vulnerability trên target được giao (mọi mức từ low → critical, cấu hình được), và nâng cấp năng lực AI/engine để **kết hợp các lỗi nhỏ thành gadget/exploit chain** lên mức severity cao nhất có bằng chứng kiểm chứng.

## 1. Quyết định chốt

| Chủ đề | Quyết định |
|---|---|
| Kênh thông báo | Telegram Bot API `https://api.telegram.org/bot<token>/sendMessage` (HTTPS, strict TLS, timeout, retry 429/5xx theo Retry-After + backoff, max message 4096 chars, plain text/HTML escape an toàn) |
| Cấu hình | Lưu **trong SQLite, mã hoá AES-256-GCM** (dùng `secrets.Sealer` như provider key/intel key): `bot_token_encrypted`, `chat_ids` (danh sách id chỉ định), `enabled`, `min_severity` (mặc định `low`), `notify_on` (new_finding, finding_verified, chain_created, chain_upgraded), `engagement_filter` optional. Không lưu token trong env/file/log/commit; UI chỉ hiển thị masked (`****`) và cho nhập/ghi đè token (write-only) + nút Test gửi message thử tới chat id. |
| Trigger thông báo | Khi finding mới được tạo (severity từ `min_severity` trở lên, gồm low/medium/high/critical; info optional), khi finding được verified/rejected (cập nhật), khi chain mới được tạo hoặc nâng cấp severity/impact. Dedupe theo `(channel_id, dedupe_key)` để không spam; gửi async qua queue job `notify_finding` (không chặn run/tool call); ghi `notification_deliveries` + event audit. |
| Nội dung message | Ngắn gọn, dễ hiểu: engagement/target, finding title + severity badge + status, 1-2 dòng impact/evidence tóm tắt đã sanitize, danh sách member findings nếu là chain, link/tương đối tới run/finding (nếu có), timestamp UTC. Không bao giờ chứa token/secret/credential/provider key; sanitize/redact nội dung untrusted trước khi gửi; cắt độ dài an toàn. |
| AI gadget chain | Planner/Analyst/Exploit/Verifier/Reporter prompts + playbooks phải **luôn cân nhắc kết hợp findings** (low/info + misconfig/leak/business logic...) thành exploit/gadget chain có impact cao nhất (vd. open redirect + XSS → account takeover; SSRF + metadata + creds; IDOR + broken auth; CSRF + XSS; info leak + password reset; AD misconfig chain). Chain có schema riêng, citation member findings, mô tả từng bước + điều kiện tiên quyết. |
| Chain model | `finding_chains`: id, engagement_id, run_id, title, status (`candidate|verified|rejected`), chain_severity (impact thực tế sau verify, không cộng cơ học), summary, prerequisites, steps_json, impact, remediation, verification_record_json, provenance; `finding_chain_steps`: chain_id, seq, finding_id, role/step description, evidence_ref. Một finding có thể thuộc nhiều chain. |
| Chain verification | Chain chỉ `verified` khi: tất cả member findings ở trạng thái `verified` (hoặc có evidence tương đương), có PoC/experiment replay **end-to-end** từ clean state bởi `poc_verifier` (không chỉ ghép lý thuyết), và verifier ghi nhận impact đạt tới `chain_severity`. Không cho phép "nâng khống" severity: nếu chain chưa replay được → `candidate/unverified`, đưa vào appendix; severity đề xuất từ LLM chỉ là đề xuất, bị giới hạn bởi bằng chứng. |
| Notification cho chain | Khi chain được verified hoặc nâng cấp severity (so với member cao nhất): gửi thông báo `chain_upgraded` với severity mới + tóm tắt steps + member findings; nếu chain `candidate` mới tạo thì thông báo `chain_created` (không gắn nhãn verified). |
| UI/API | Settings → Notifications: token write-only, chat IDs, min severity, toggles, enabled, Test button (gửi message thử, hiển thị kết quả lỗi đã sanitize), delivery history gần đây. Findings/Report hiển thị chain: badge chain severity, các bước member findings, bằng chứng; EN/VI parity. API: `GET/PUT /api/v1/settings/notifications`, `POST /api/v1/settings/notifications/test`, `GET /api/v1/settings/notifications/deliveries`, `GET /api/v1/runs/{id}/chains`, `GET/POST /api/v1/findings/{id}/chains`. |
| Bảo mật/outbound | Notifier chạy ở control plane (`rtw`/`rtd`), không qua sandbox/target; chỉ HTTPS tới host allowlist `api.telegram.org` (không cho SSRF/redirect sang host khác); timeout 10s; log/error redact token (`bot<token>` → `bot[REDACTED]`); rate limit gửi (vd. tối đa 20 msg/phút/channel, 429 backoff); chỉ chat_id trong allowlist đã cấu hình. |
| Thứ tự | Bổ sung thành **U8** của V2 (sau U4 report engine, vì phụ thuộc canonical findings/verify/report); notification sender + settings có thể làm sớm sau U1 nếu muốn test với Telegram thật. |

## 2. Data model (migration bổ sung)

- `notification_channels`: id, name, kind (`telegram`), bot_token_encrypted BLOB, chat_ids_json TEXT, enabled INTEGER, min_severity TEXT (`info|low|medium|high|critical`, default `low`), notify_on_json TEXT (`["new_finding","finding_verified","chain_created","chain_upgraded"]`), engagement_filter_json TEXT DEFAULT `[]` (rỗng = tất cả engagement), created_at, updated_at.
- `notification_deliveries`: id, channel_id FK ON DELETE CASCADE, dedupe_key TEXT, event_kind TEXT, finding_id TEXT DEFAULT '', chain_id TEXT DEFAULT '', run_id TEXT DEFAULT '', chat_id TEXT, status (`queued|sent|failed|retrying|skipped`), attempts INTEGER, last_error TEXT DEFAULT '' (redacted), message_sha256 TEXT, sent_at DEFAULT '', created_at, updated_at; UNIQUE(channel_id, dedupe_key) for dedupe (or index on dedupe key + status query).
- `finding_chains`: id, engagement_id, run_id, title, status, chain_severity, summary, prerequisites_json, steps_json, impact, remediation, verification_record_json, provenance_agent, provenance_node, created_at, updated_at.
- `finding_chain_steps`: id, chain_id FK finding_chains ON DELETE CASCADE, seq INTEGER, finding_id FK findings ON DELETE RESTRICT, step_role TEXT, description TEXT, evidence_ref_json DEFAULT '[]'.
- `settings` (bảng có sẵn) hoặc bảng channel đủ dùng; event kinds mới: `notification_channel_updated`, `notification_sent`, `notification_failed`, `finding_chain_created`, `finding_chain_verified`, `finding_chain_upgraded`.
- Migration numbering tiếp theo sau 00012 (U7) — U8 plan dùng `00013_v2_notifications_chains.sql`.

## 3. Agent prompts & playbooks (gadget chain)

- **Analyst/Exploit/Planner prompts:** thêm hướng dẫn bắt buộc: sau khi có danh sách findings/case hiện tại, luôn đánh giá khả năng **chain/gadget** giữa các findings (kể cả low/info) để đạt impact cao hơn; nêu rõ điều kiện tiên quyết, từng bước, evidence cần verify; không bịa khả năng nếu thiếu điều kiện; ưu tiên chain có impact lớn nhất trước khi kết luận.
- **Reporter prompt:** thêm mục Gadget/Exploit Chains (nếu có): chain severity, sơ đồ bước, member findings, bằng chứng, remediation; nếu không có chain nói rõ.
- **Chain proposal output:** có thể dùng case item/structured JSON trong `AgentReport` mở rộng hoặc tool nội bộ `chain_propose {title, member_finding_ids/case_ids, steps, prerequisites, proposed_severity, impact}`; engine tạo `finding_chains` candidate + event + enqueue notification `chain_created`; validator kiểm tra member evidence tồn tại, không trỏ tới finding ngoài engagement/run, cắt ngắn text.
- **Verification:** chain candidate → node `verification` (hoặc `poc_verifier` flow) chạy replay end-to-end trong lab/target được phép; nếu pass → chain verified + chain_severity do impact đã chứng minh, enqueue `chain_upgraded` notification; nếu fail → giữ candidate/unverified (hoặc rejected nếu operator/verifier kết luận), không thông báo như verified.

## 4. Notification flow & error handling

1. Finding/chain state change xảy ra trong transaction/store (ví dụ `verify.Service`, engine chain handler): sau khi commit, enqueue job `notify_finding` payload `{finding_id|chain_id, event_kind, engagement_id, run_id, dedupe_key, severity}` (dedupe key e.g. `finding:<id>:<event_kind>:<status>`/`chain:<id>:<event_kind>:<severity>`). Best-effort enqueue: lỗi enqueue ghi event `notification_failed` nhưng không làm fail flow chính.
2. `rtw` worker `ExecuteNotifyJob`: load enabled channels matching min_severity≤severity + engagement_filter; redact message; for each chat_id insert delivery row (`queued`) with dedupe uniqueness; call Telegram `sendMessage` with limited concurrency/rate; on success `sent` + `notification_sent` event; on 429/5xx retry theo Retry-After/backoff tối đa N lần (persist `attempts/last_error`), vượt N → `failed` + event.
3. Lỗi cấu hình (thiếu token, chat id rỗng, disabled) → skipped/log; token decrypt failure → fail closed, không gửi; không bao giờ log token thô (redact `bot\d+:[A-Za-z0-9_-]+` và token literal).
4. Test endpoint: gửi message thử tới các chat id cấu hình (không ghi vào findings), trả kết quả từng chat id đã sanitize; rate limit/test button cooldown.
5. Message template: plain text + optional HTML parse mode with full escaping; độ dài ≤4096 ký tự; cắt/ chia nhỏ an toàn; link tương đối/absolute nếu cấu hình `public_base_url` (optional settings; nếu không có thì ghi run id/finding id).

## 5. Testing & acceptance

- Store tests: channel token encrypted at rest (DB bytes không chứa plaintext), masked read view, chat ids JSON, delivery dedupe, chain/steps round-trip + FK, event chain valid.
- Notifier tests với httptest fake Telegram API: send message đúng path/body/chat_id; 429 Retry-After retry; 5xx retry/backoff; 400 fail no retry; token redaction in logs/errors; message length cap; HTML escape; allowlist host/redirect refusal; test endpoint.
- Hook/e2e tests: tạo finding low/medium/high/critical → job → fake Telegram receives message (đúng severity/min filter, dedupe once); finding verified update notification; chain candidate + verified chain upgraded notification; unrelated engagement filter; disabled channel skip; secret never appears in message/DB delivery/logs.
- Chain service tests: chain verification chỉ pass khi member verified + end-to-end PoC replay pass; chain severity không vượt quá impact evidence; reject nếu thiếu member/evidence; notifications triggered đúng event; operator override audited.
- Prompt tests: assert chain guidance hiện diện trong planner/analyst/exploit/verifier/reporter prompts; untrusted wrapping không thay đổi; structured output parse strict.
- API/UI tests: notifications settings CRUD/test (401/400/masked token), chains endpoints, web messages EN/VI parity + build.
- Acceptance: operator cấu hình Telegram bot trong UI (token lưu DB mã hoá), bấm Test nhận tin nhắn; chạy engagement lab tìm thấy finding low/medium/high/critical → nhận thông báo tương ứng; AI đề xuất + verify chain (vd. low + medium → high/critical) → có finding_chain verified, report hiển thị chain, nhận thông báo `chain_upgraded`; không rò token/secret.
