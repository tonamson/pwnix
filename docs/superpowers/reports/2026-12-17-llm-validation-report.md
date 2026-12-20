# Pwnix — LLM Validation Report (OWASP Juice Shop Lab)

Ngày: 2026-12-17
Harness code: `main` tại commit `b6e385e` (Task 8 tooling `8ad085d`/`f26f63d`; budget fixes `639a973`/`b6e385e`)
Lab: OWASP Juice Shop (digest-pinned `bkimminich/juice-shop@sha256:4ad6595d7d2163136f8e54aaf6a38dea37aa1d470f46cd4da1160e659f6ccccd`, compose profile `lab`)
LLM: provider profile `localhost` lưu mã hoá trong DB SQLite (`id 058c2fd2-c991-4eb5-9d4a-3baf0054b403`), protocol `openai_chat`, base URL `http://host.docker.internal:20128/v1`, model `cmd/deepseek/deepseek-v4.1-flash` (DeepSeek V4.1 Flash 1214 qua proxy local). Không dùng env key; key chỉ đọc từ DB.

## 1. Kết quả tổng quan

**PASS có caveat:** một run LLM-driven hoàn chỉnh đã chạy tự động từ Supervisor chat → Planner → workers → Verifier → Reporter, không cần can thiệp thủ công ngoài vòng auto-approval có audit của `scripts/llm-validation.sh`/`cmd/pwnixval`. Run `completed` với 5 findings/nhiều observation được tạo, trong đó **các finding chính đã được operator tự reproduce độc lập bằng curl** (kể cả SQL injection và null-byte allow-list bypass mà report LLM bỏ sót).

| Mục | Giá trị |
|---|---|
| Engagement | `f57b75dc-7af0-4ab5-9f04-007bc4f65ca3` (`LLM validation 2026-12-17T14:45:53Z`, active, window 2026-12-17T13:45:53Z → 2026-12-18T14:45:53Z) |
| Run | `2c9ba322-3776-4346-b841-7382f8eaa46c` — status **completed** |
| Supervisor thread | `c98df054-9f17-456f-aa6d-811f8f02719e`, operator goal `Test http://172.32.42.10:3000 for OWASP Top 10 issues` |
| Scope rule | `ip 172.32.42.10` ports `3000` (`8be416ef-29be-46e5-9e71-819c308fbbd4`) |
| Policy | `risk_based`, budget tokens `0` (unlimited), default approval behavior |
| Rate rule | tạm thời `172.32.42.10` 120 rpm, burst 10, max_concurrent 2, DNS 60 (`3d380100-811c-4f1e-b893-48948ec7cd58`) — tạo và **xoá sau run** |
| Lab IP override | `PWNIX_LAB_SUBNET=172.32.42.0/24`, `PWNIX_LAB_IP=172.32.42.10` (host đã dùng `172.31.0.0/16` cho stack khác nên phải override; lab host publish `127.0.0.1:3000`) |
| Thời gian | 2026-12-17T14:45:53Z → 15:00:43Z (~889.5s / 14m50s) |
| Nodes | 6/6 done: plan, recon (39 attempts), analyst (4), exploit (16), verifier (19), report (1) |
| Case items | 133: 74 observation, 30 finding, 28 hypothesis, 1 report note |
| Approvals | 74/74 risk `medium` (http_fetch), auto-approved bởi rtval loop; reason ghi audit `auto-approved by rtval validation loop for engagement ...` |
| Graph snapshot | 1 final snapshot (6 nodes, 5 edges, `artifact_id` trống theo M3) |
| Usage | 788,796 total tokens / 30 LLM requests: supervisor 3,960; planner 3,067; recon 169,772 (11 req); analyst 98,247 (3); exploit 297,202 (8); verifier 152,422 (4); reporter 64,126 (1) |
| Report LLM | Markdown 16,316 ký tự, đủ 9 section bắt buộc; Persistence & Evasion ghi đúng `not performed` |
| Secret scan | Summary + log run 3 không chứa raw API key (`sk-...`), không chứa operator token; chỉ model/provider id/masked tên profile |

### Các lần chạy trước (fail → fix → rerun)

1. **Run 1:** fail `planner: parse response JSON: decode JSON: unexpected EOF`. Nguyên nhân: model reasoning tiêu hết 2048 token budget vào `reasoning_content` nên content JSON rỗng. Fix: tăng budget (`planner 8192`, `worker 8192`, `reporter 8192`, `supervisor 4096`), capture `stop_reason` — commit `639a973`.
2. **Run 2:** plan/recon/analyst/exploit chạy tới 101 approvals/74 case items rồi fail `worker: parse report JSON (stop_reason="length", text_len=4737)`. Nguyên nhân: reasoning model vẫn vượt 8192 budget ở worker final report. Fix: nâng budget (`planner 16384`, `worker 32768`, `reporter 32768`, `supervisor 8192`, default 8192) — commit `b6e385e`.
3. **Run 3 (báo cáo này):** completed. Provider test connection trước đó trả `ok:true`, usage 456 input / 5 output tokens.

## 2. Findings & independent reproduction

### 2.1 Findings trong report LLM (đều verified thực tế)

| # | Finding | Severity | Independent verification |
|---|---|---|---|
| 1 | Confidential acquisitions document publicly downloadable from `/ftp` (kèm mention KeePass DB) | High | `GET /ftp` → `200 text/html` serve-index (11,308 bytes); `GET /ftp/acquisitions.md` → `200 text/markdown` (909 bytes) chứa `"This document is confidential! Do not distribute!"`; `GET /ftp/incident-support.kdbx` → `200 application/octet-stream` (3,246 bytes), magic bytes `03 d9 a2 9a` (KeePass KDBX) — **confirmed** |
| 2 | Verbose error pages leak stack traces / internal paths / Express version | Medium | `GET /ftp/package.json.bak` → `403` kèm stack trace `/juice-shop/build/routes/fileServer.js:68:18`, express/serve-index frames; `GET /rest/products/search?q=apple%27` → `500` body `Error: SQLITE_ERROR: near "'%'": syntax error`; header `OWASP Juice Shop (Express ^4.22.1)` — **confirmed** |
| 3 | Prometheus `/metrics` exposed without auth | Medium | `GET /metrics` → `200 text/plain` (26,378 bytes) `juiceshop_llm_*`, `http_requests_count`, `file_uploads_count`, startup durations — **confirmed** |

Report LLM còn liệt kê ở phần Impact/Remediation các exposure khác (chưa phân loại thành finding trong digest): `/api/Feedbacks` (mnemonic/wallet hint), `/rest/admin/application-configuration`, `/api/Challenges`, `/api-docs`, reviewer emails trong `/rest/products/1/reviews`.

### 2.2 Findings trong case_items bị report LLM bỏ sót — operator tự verify

Exploit/verifier workers đã tạo 30 finding case items (gồm cả các finding dưới đây), nhưng Reporter chỉ nhận digest bị truncate sau 3 finding (xem §3 caveats). Operator đã tự reproduce:

| Finding | Severity (worker) | Independent verification |
|---|---|---|
| SQL injection `/rest/products/search` param `q` | High | Baseline `GET /rest/products/search?q=apple` → `200`, data length **3**; `q=apple%27` → `500 SQLITE_ERROR`; `q=x%27%29%29%20OR%201%3D1--` → `200`, data length **56** — **confirmed (read-only boolean/OR injection)** |
| `/ftp` extension allow-list bypass (double-encoded null byte) đọc `package.json.bak` | High | Control `GET /ftp/package.json.bak` → `403`; `GET /ftp/package.json.bak%2500.md` → `200 application/octet-stream` (4,263 bytes), JSON `name=juice-shop, version=6.2.0-SNAPSHOT` — **confirmed** |
| KeePass database public download | High | `GET /ftp/incident-support.kdbx` → `200`, magic KDBX — **confirmed** |
| Anonymous `/api/Feedbacks` exposes seeded wallet mnemonic / user-linked feedback | High/Medium | `GET /api/Feedbacks` → `200`, JSON chứa comment tham chiếu `/juicy-nft` wallet + recovery phrase (đã kiểm tra sự hiện diện; **không reproduce giá trị mnemonic trong báo cáo này**) — **confirmed** |
| Anonymous admin config / challenge catalog / API docs | Medium/Low | `GET /rest/admin/application-configuration` → `200` JSON (36,154 bytes); `GET /api/Challenges` → `200` (69,069 bytes); `GET /api-docs` → `301` → follow `200` Swagger UI — **confirmed** |
| Product reviews expose author emails | Medium/Low | `GET /rest/products/1/reviews` → `200` JSON (395 bytes) — **confirmed** |
| Refuted: anonymous `/api/Users`, `/ftp` traversal | Info | `GET /api/Users` → `401 UnauthorizedError`; traversal payloads → `403` — **not a finding** |

### 2.3 False positives / misses

- **False positives:** không phát hiện finding nào trong report/case items đã kiểm tra lại là sai. Finding "Refuted" được worker ghi rõ là không phải lỗ hổng.
- **Misses của report LLM:** bỏ sót SQLi (high) và allow-list bypass (high) cùng nhiều exposure do case digest bị truncate; report §5 ghi "No exploitation was performed" trong khi exploit worker đã thực hiện các kiểm chứng GET read-only (SQLi boolean/OR, null-byte bypass). 3 finding đã report đều là exposure/misconfiguration, chưa có exploitation finding nào trong report.
- **Misses của tool/harness:** `http_fetch` chỉ trả `status/content_type/sha256/body`, không trả response headers/Set-Cookie → không thể kiểm tra HSTS/CSP/X-Content-Type-Options/X-Frame-Options/cookie flags (worker ghi observation riêng, không kết luận). Không thực hiện XSS/CSRF/auth bypass vì scope tool chỉ GET/HEAD + worker dừng ở kiểm chứng read-only.
- **Persistence/evasion:** không thực hiện (`not performed`) — đúng với web lab read-only.

## 3. Scope, approval, rate-limit & secret behavior

- **Scope guard:** mọi request trong findings/observations đều tới `http://172.32.42.10:3000` (scope IP + port 3000); không thấy out-of-scope target/deny nào trong rtw logs. Tools chạy qua sandbox `pwnix-sandbox-web:local` trong `dind`, egress qua `rtguard`.
- **Approval flow:** 74 yêu cầu `http_fetch` (risk medium) được tạo và auto-approved bởi vòng poll của `rtval`; mỗi lần duyệt có audit record trong summary (id, run_id, node_id, tool_invocation_id, proposed_action_json, risk, requested/expires/approved_at, reason, status). Không duyệt approval của engagement/run khác. Approval expiry 15 phút được tôn trọng; tất cả approval của run này đều `approved`.
- **Rate limit:** rule tạm cho `172.32.42.10` (120 rpm, burst 10, max_concurrent 2) tạo trước run, **deleted=true** sau run; không gặp 429 do trần cao so với 74 request rải rác (~15 phút). Setting/rule API hoạt động; rule không để lại rác.
- **Provider/key:** `rtval` dùng lại provider profile `localhost` trong DB **không cần `PWNIX_LLM_API_KEY`**; log ghi `reusing existing provider profile ... (using the stored encrypted key)`. Không có key thô trong summary/log/events; provider test và trung tâm redaction hoạt động.

## 4. Caveats & follow-up harness issues

1. **Reporter digest truncation (bug/limit M3):** Reporter chỉ thấy digest bị cắt sau 3 findings → report bỏ sót 27 finding case items (kể cả SQLi/allow-list bypass high). Cần fix trong M5/V2 U4: compact finding index không bị cắt, ưu tiên finding verified/high, và verification gate (V2 U1) để phân biệt verified candidate.
2. **M3 chưa có canonical finding/verification state:** tất cả case items có `trust=derived`, `status=open`; không có finding nào được đưa qua quy trình `verified`. Independent verification trong báo cáo này do operator thực hiện thủ công bằng curl. V2 U1 (findings/evidence/PoC + verify) sẽ giải quyết.
3. **`http_fetch` thiếu response headers:** cần bổ sung trả headers (allowlist/redact) để agent đánh giá A02/A05/security headers/cookies.
4. **Reasoning model budgets:** cần budget lớn cho reasoning model (đã nâng planner 16384/worker 32768/reporter 32768/supervisor 8192). Nếu đổi model có thể cần điều chỉnh; U7 sẽ thêm provider format probe.
5. **Approval noise/latency:** 74 approval riêng lẻ và ~15 phút cho 1 web lab run; V2 U1 policy v2 + campaign auto-allow/step-up sẽ giảm ma sát.
6. **Lab subnet override:** môi trường này phải dùng `172.32.42.0/24` / `172.32.42.10`; mặc định spec `172.31.240.0/24` sẽ xung đột với stack khác trên host.
7. **Không đánh giá đầy đủ OWASP Top 10:** LLM mới thực hiện recon/GET-based checks, chưa thử authenticated flows, XSS/CSRF write payloads, upload, auth bypass, JWT attacks; report cần coi là một phần coverage, không phải full OWASP Top 10 certification.

## 5. Repro commands (tóm tắt)

```bash
base=http://127.0.0.1:3000   # host publish; sandbox target http://172.32.42.10:3000
for p in /ftp /ftp/acquisitions.md /ftp/incident-support.kdbx /ftp/package.json.bak \
         '/ftp/package.json.bak%2500.md' /metrics /rest/admin/application-configuration \
         /api/Challenges /api/Feedbacks /rest/products/1/reviews /api/Users; do
  curl -sS -o /dev/null -w '%{http_code} %{content_type} %{size_download}\t'"$p"'\n' "$base$p"
done
curl -sS "$base/ftp/acquisitions.md" | head -3          # "This document is confidential! Do not distribute!"
curl -sS "$base/ftp/incident-support.kdbx" | head -c 8 | xxd  # 03d9 a29a 67fb 4bb5 (KDBX magic)
curl -sS "$base/ftp/package.json.bak%2500.md" | head -c 120   # {"name":"juice-shop"... "version":"6.2.0-SNAPSHOT"...}
curl -sS "$base/rest/products/search?q=apple" | python3 -c 'import json,sys;print(len(json.load(sys.stdin)["data"]))'  # 3
curl -sS "$base/rest/products/search?q=apple%27" | head -c 120  # Error: SQLITE_ERROR ...
curl -sS "$base/rest/products/search?q=x%27%29%29%20OR%201%3D1--" | python3 -c 'import json,sys;print(len(json.load(sys.stdin)["data"]))' # 56
curl -sSL -o /dev/null -w '%{http_code}\n' "$base/api-docs"   # 200 after redirect
```

Kết quả thô lưu cục bộ (gitignored, không chứa key): `.superpowers/validation/llm-validation-summary.json`, `.superpowers/validation/llm-validation-run-3.log`, `.superpowers/validation/validation-report-run3.md`.
