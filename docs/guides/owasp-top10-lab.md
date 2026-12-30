# OWASP Top 10 Validation Lab + AI-Queryable Chain Map

Hướng dẫn vận hành **validation lab** OWASP Top 10 2021 (compose profile
`lab-owasp10`) để kiểm chứng các luồng production của Pwnix và thu thập
dữ liệu huấn luyện model riêng tư (private training capture).

> **Phạm vi / Scope:** Đây là **validation lab only**, hoàn toàn tách biệt với
> các chế độ assigned-target của M9/M10/M11. Chỉ dùng target local đã được ủy
> quyền (localhost/`lab-net`), bind `127.0.0.1`, **không bao giờ expose ra
> Internet**, không dùng secret thật, và **tear down sau khi test**. Các app
> trong lab cố ý có lỗ hổng (intentionally vulnerable).

The map JSON cho AI/tool query nằm tại
[`docs/guides/owasp-top10-lab.map.json`](owasp-top10-lab.map.json) (bản copy
giống hệt canonical `internal/owasplab/labmap.json`, được embed bằng
`go:embed`); CLI query là `cmd/pwnixlabmap`. Xem thêm
[Reporting, Stats and Logs](reporting-stats-logs.md) và
[CVE Research](cve-research.md).

---

## 1. Mục đích & phạm vi (Purpose and scope)

| Mục | Nội dung |
|---|---|
| Mục đích | Cung cấp bộ target OWASP Top 10 2021 **prebuilt, pinned, local** để validate toàn bộ workflow production: tool calls, sandbox/harness, planner/worker/supervisor, PoC, verify, writeup/report, script execution, graph, OAST/web testing và LLM capture cho private training. |
| Không phải | Không phải M9/M10/M11 assigned-target mode, không phải lab cho ICS/OT/IoT/mobile/cloud thật, không phải target bên ngoài. Không thay thế U5 research lab hay M8 recon eval. |
| Target apps | `lab` (OWASP Juice Shop), `lab-webgoat` (OWASP WebGoat), `lab-wrongsecrets` (OWASP WrongSecrets) — đều là official OWASP projects, pin digest chính xác. |
| Mạng / ports | `lab-net` static IPs `172.31.240.10/11/12`; host ports chỉ bind `127.0.0.1:3000/3101/3102` (override được). `dind` vẫn attach `lab-net` để container sandbox bên trong (`rt-egress`) truy cập được static lab IP. |
| An toàn | Không real secrets/credentials; mọi secret trong lab là synthetic. Provider API key chỉ lưu encrypted trong DB provider profile (hoặc ephemeral env cho `scripts/llm-validation.sh`), không commit/print/log. Không sửa hay expose host Docker socket. Không `docker compose down` toàn cục khi còn stack khác chạy. |
| Dọn dẹp | `./scripts/owasp-lab.sh down` chỉ stop/remove 3 container lab; kiểm tra `docker ps -a`; xóa image test đã pull nếu cần giải phóng disk (xem §8). |

**Service thay đổi trong `compose.yaml`:**

- `lab` (Juice Shop) đổi `profiles: ["lab", "lab-owasp10"]`; `--profile lab`
  giữ nguyên hành vi cũ (chỉ thêm Juice Shop).
- `lab-webgoat`, `lab-wrongsecrets` chỉ thuộc profile `lab-owasp10`.
- Default `docker compose config --services` vẫn chỉ có `rtd`, `dind`, `rtw`
  (profile isolated).

**Image documented but NOT enabled (chưa thêm vào compose):**

- `owasp/benchmark` — hiện chỉ hỗ trợ amd64, entrypoint `bash`; không có
  arm64 multiarch như 3 app trên. Nếu cần cho workload khác, phải verify
  architecture/digest/healthcheck trước khi thêm (không thêm service chưa
  verify).
- `owasp/railsgoat` — amd64-only; cùng quy tắc verify trước khi dùng.

---

## 2. Kiến trúc (Architecture)

```mermaid
flowchart TB
  subgraph LAB["compose --profile lab-owasp10 (lab-net 172.31.240.0/24)"]
    JS["lab — OWASP Juice Shop v20.5.0<br/>172.31.240.10:3000<br/>127.0.0.1:3000"]
    WG["lab-webgoat — OWASP WebGoat<br/>(.webgoat-2026.5) 172.31.240.11:8080<br/>127.0.0.1:3101"]
    WS["lab-wrongsecrets — OWASP WrongSecrets<br/>172.31.240.12:8080<br/>127.0.0.1:3102"]
  end

  subgraph HARNESS["dind / harness (EXISTING)"]
    DIND["dind (docker:29-dind)<br/>lab-net + dind-net"]
    GUARD["rtguard proxy<br/>(scope/rate/allowlist)"]
    L3["rtnet L3 gateway<br/>(gateway tools: nmap/naabu; planned dnsx/dns_axfr)"]
    SBX["ephemeral sandbox containers<br/>pwnix-sandbox-web / rt-tools-*<br/>on rt-egress"]
  end

  subgraph CTRL["Control plane (EXISTING)"]
    RTD["rtd :8787 (API + web UI)<br/>auth token /data/auth.token"]
    RTW["rtw engine/workers<br/>+ rtguard/rtnet sidecars"]
  end

  subgraph AGENTS["Agents & validation workflow"]
    SUP["Supervisor (internal orchestration tools only)<br/>start_run_plan / request_report ..."]
    PLN["Planner (strict JSON DAG, tool_intent only)"]
    WRK["Workers: recon / analyst / exploit / verifier"]
    POC["PoC: poc_runner (EXISTING)<br/>U4 PoC package/replay (PLANNED)"]
    VER["Verify: case item status + replay<br/>report gating (EXISTING; U4 gate PLANNED)"]
    RPT["Grounded report 9 sections EN/VI + ZIP<br/>(EXISTING; U4 profiles/HTML/Navigator PLANNED)"]
    GRAPH["Run graph/snapshots + Mermaid<br/>(EXISTING; M9 ATT&CK coverage PLANNED)"]
  end

  subgraph TRAIN["U7 LLM capture for private training"]
    CAP["U7 gateway capture all attempts/reasoning<br/>T1/T4 EXISTING; trace_capture_mode API + rtw wiring T9 PLANNED"]
    BLOB["PWNIX_DATA_DIR/blobs/objects/&lt;sha256&gt;<br/>RTENC1 AES-GCM 0600/0700 (T3 EXISTING)"]
    KL["Knowledge lake FTS5<br/>schema/store T2 EXISTING; service T6 PLANNED"]
    EXP["cmd/pwnixexport SFT/DPO/RL/raw + manifests<br/>PLANNED T7; rlenv T8 PLANNED"]
  end

  RTW -->|"in-scope lab probes (host 127.0.0.1 ports / guarded sandbox)"| JS & WG & WS
  WRK -->|"lab tool intents via RTW/rtguard/L3"| JS & WG & WS
  SBX -->|"static lab IPs on lab-net from rt-egress"| JS & WG & WS
  RTW --> DIND
  RTW --> GUARD
  RTW --> L3
  GUARD --> SBX
  L3 --> SBX
  RTD --- RTW
  SUP --> PLN --> WRK --> POC --> VER --> RPT --> GRAPH
  WRK --> GUARD
  WRK --> L3
  WRK --> POC
  RTW --> CAP --> BLOB
  CAP --> KL --> EXP
  EXP -.->|"teacher traces -> student training/eval"| WRK
```

**Luồng chính:**

1. `scripts/owasp-lab.sh up` chỉ khởi động 3 lab target trên `lab-net` và chờ
   healthcheck; `dind/rtd/rtw` do stack chính quản lý (không bị script đụng
   tới). Khi chạy full stack, `dind` (đã attach `lab-net`) cho container
   sandbox bên trong (`rt-egress`) truy cập static IP lab — cùng pattern với
   `scripts/lab-smoke.sh`.
2. `rtd` phục vụ API + web UI tại `http://127.0.0.1:8787`; `rtw` chạy
   engine/queue/worker, điều phối tool qua `rtguard` proxy hoặc `rtnet` L3
   gateway tới `dind`.
3. Supervisor → Planner → Worker → Tool → PoC → Verify → Report → Graph là
   chuỗi validate hiện có (M1–M7 + V2 đang land dần).
4. Khi bật `trace_capture_mode=full` cho engagement, U7 capture ghi mọi LLM
   call (kể cả reasoning), tool steps và artifact refs vào blob mã hóa; các
   phần knowledge lake service / `cmd/pwnixexport` / `rlenv` là **PLANNED** (xem
   §6).

---

## 3. Service, endpoint & healthcheck

Tất cả host port bind `127.0.0.1` only. Digest đã verify pull + chạy thực tế
ngày 2026-12-18 (linux/arm64 trên máy test; các image đều là multiarch
arm64/amd64 trừ khi ghi chú).

| App | Official OWASP project / license | Pinned image digest | lab-net endpoint | Localhost URL | Healthcheck | Default account / ghi chú |
|---|---|---|---|---|---|---|
| `juice-shop` (service `lab`) | OWASP Juice Shop (Flagship); MIT (image label + upstream LICENSE verified) | `bkimminich/juice-shop@sha256:4ad6595d7d2163136f8e54aaf6a38dea37aa1d470f46cd4da1160e659f6ccccd` | `http://172.31.240.10:3000` | `http://127.0.0.1:3000` (override `PWNIX_LAB_HOST_PORT`) | `GET /` → HTTP 200, body chứa `OWASP Juice Shop`; node fetch 5s/30 retries/start 15s | Không có default admin xác nhận; tự register account local trong UI hoặc dùng seeded account theo challenge. Version verify `20.5.0` (`GET /rest/admin/application-version`), `/api/Challenges` trả 118 challenge. |
| `lab-webgoat` | OWASP WebGoat; GPL-2.0-or-later (upstream `LICENSE.txt` SPDX verified) | `webgoat/webgoat@sha256:95c23e70502d0e0e11a826a73889e2ca93f965171202c17c0c59353ba67be86a` | `http://172.31.240.11:8080` (login `/WebGoat/login`) | `http://127.0.0.1:3101/WebGoat/login` (override `PWNIX_OWASP_WEBGOAT_HOST_PORT`) | `GET /WebGoat/actuator/health` → HTTP 200 + `"status":"UP"`; **bash `/dev/tcp`** vì image không có curl/wget; 5s/60 retries/start 40s | Không có default account (đã thử `webgoat/webgoat`, `admin/admin`, `guest/guest` đều bị reject). Register tại `/WebGoat/registration`; username/password **6–10 ký tự**, tick agree. HSQL in-memory reset khi container tạo lại. `/` trả 404, `/WebGoat/login` 200. Data dir `.webgoat-2026.5`. |
| `lab-wrongsecrets` | OWASP WrongSecrets; AGPL-3.0 (upstream LICENSE verified; copyleft — internal lab use only) | `jeroenwillemsen/wrongsecrets@sha256:5ab30e8d472d7d12ba06bee7a94ea641248b9070373abca2c552391d8e1aaa94` | `http://172.31.240.12:8080` | `http://127.0.0.1:3102` (override `PWNIX_OWASP_WRONGSECRETS_HOST_PORT`) | `GET /` → HTTP 200 + `OWASP WrongSecrets` (busybox `wget`); 5s/60 retries/start 25s | Không cần login. Default Cmd chạy profile `without-vault`; `/api/challenges` trả 78 entry ngày 2026-12-18 (63 active link, 15 disabled do thiếu Vault/extra infra). Image không khai báo `ExposedPorts` metadata nên compose map `8080` tường minh. `/actuator/info` báo git commit `b51290f` (2026-05-03). |

**Ví dụ kiểm tra:**

```bash
curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:3000/
curl -sS http://127.0.0.1:3101/WebGoat/actuator/health
curl -sS http://127.0.0.1:3102/ | grep -o '<title>[^<]*</title>'
```

**Override IP/subnet (quy tắc bắt buộc):** nếu subnet `172.31.240.0/24` đã bị
Docker stack khác chiếm, phải set `PWNIX_LAB_SUBNET` **cùng lúc với tất cả IP**
trong cùng subnet:

```bash
export PWNIX_LAB_SUBNET=172.31.241.0/24
export PWNIX_LAB_IP=172.31.241.10
export PWNIX_OWASP_WEBGOAT_IP=172.31.241.11
export PWNIX_OWASP_WRONGSECRETS_IP=172.31.241.12
```

Nếu host port mặc định (3000/3101/3102) đã bận, override
`PWNIX_LAB_HOST_PORT`, `PWNIX_OWASP_WEBGOAT_HOST_PORT`,
`PWNIX_OWASP_WRONGSECRETS_HOST_PORT`. Healthcheck và script `owasp-lab.sh` đọc
cùng các biến này.

---

## 4. Ma trận OWASP Top 10 2021 (A01–A10)

Ghi chú trạng thái tool tại baseline `1458ace` (2026-12-18):

- **EXISTING sandbox manifests (20):** `bloodhound_collect`,
  `certipy_action`, `cloud_enum_scan`, `gitleaks_scan`, `http_fetch`,
  `impacket_action`, `kerbrute_enum`, `naabu_scan`, `nikto_scan`,
  `nmap_scan`, `osv_scanner`, `pacu_action`, `poc_runner`, `prowler_scan`,
  `scoutsuite_scan`, `stratus_run`, `trivy_scan`, `trufflehog_scan`,
  `vulnx_query`, `vulnx_scan`.
- **EXISTING internal tools:** `payload_lookup`, `interactsh_poll`,
  `tech_to_cve`, `cve_search`, `cve_fresh`, `cve_enrich`, `advisory_search`,
  `web_search`, `web_fetch`, `kb_search`, `kb_get`, `kb_poc_get`,
  `kb_tech_lookup`, `kb_recent`, `kb_related`.
- **M8 recon pack (existing after Phase 2 reconciliation)** (`docs/superpowers/plans/2026-12-18-pwnix-m8-recon-readiness.md`):
  `subfinder`, `dnsx`, `httpx`, `katana`, `gau`, `ffuf`, `nuclei`, `sqlmap`,
  `dns_axfr`, `pcap_analyze` (capability-gated), internal `osint_lookup`.
  Chưa có trong `/api/v1/tools` tại baseline — **không claim là existing**.
- `web_fetch`/`web_search` là internal research tools chỉ cho allowlist HTTPS
  bên ngoài (NVD/CVE/etc), **không dùng để fetch target local**; với lab
  target trong scope phải dùng `http_fetch` (proxy) hoặc `poc_runner`.
- `nmap_scan`/`naabu_scan` đi qua **L3 gateway** (`l3_gateway_enabled=true` +
  scope port tường minh + approval); `nikto_scan`/`http_fetch`/`poc_runner`
  đi qua **rtguard proxy**; `http_fetch` chỉ GET/HEAD.
- Nguồn chi tiết challenge/tool/workflow/evidence cho từng category: xem
  `rtlabmap category A0x` hoặc JSON map.

| Category | Lab challenges / paths (verify UI theo version) | Tools: EXISTING vs PLANNED | Workflow tóm tắt | Expected evidence / artifact | Report section; ATT&CK (generic, verify) |
|---|---|---|---|---|---|
| **A01 Broken Access Control** | **Juice Shop** v20.5.0 `Broken Access Control`: Admin Section, View Basket, Forged Review, Five-Star Feedback, Manipulate Basket, Product Tampering, CSRF (`/#/score-board`). **WebGoat** `category.a1`: `IDOR.lesson`, `MissingFunctionAC.lesson`, `SpoofCookie.lesson`, `HijackSession.lesson` (`/WebGoat/attack#lesson/...`). | **Existing:** `http_fetch`, `poc_runner`, `payload_lookup`. **M8 existing (reconciled Phase 2):** `httpx`, `katana`, `ffuf`, `nuclei`. | Scope IP+port; recon `http_fetch`/`nikto_scan`; test object ID/role via `poc_runner`; verifier replay; mark case item verified; rebuild report/graph. | HTTP response artifact (SHA-256), tool invocation + approval ID, PoC script + replay output, verified case item, graph snapshot. | `Findings; Exploitation Results; Impact, Remediation & Detection; Appendix`; T1190, T1078. |
| **A02 Cryptographic Failures** | **Juice Shop** Cryptographic Issues: Weird Crypto, Forged Coupon, Password Hash Leak (`/#/score-board`). **WebGoat** `category.a2`: `Cryptography.lesson`, `PasswordStorage.lesson`, `TimingAttacks.lesson`. **WrongSecrets** active: Challenge 18 Bad hashing, 34 Generating Random Keys, 39/40 Insecure Encryption Key, 41 Password Shucking, 49 Weak MD5 Key, 63 Hardcoded Encryption Key. | **Existing:** `http_fetch`, `poc_runner`, `gitleaks_scan`, `trufflehog_scan`. **M8 existing (reconciled Phase 2):** `httpx` (TLS probe), `nuclei` (curated exposure/misconfig only). | Observe crypto/hash clues; reproduce transform offline in `poc_runner` on synthetic data; scan source archive only if in scope; verify. | `http_fetch` artifact, PoC script/output, offline secret scan output, verified finding; lưu ý official ATEC classes apply: operator secrets (`SecretClassOperator`) are redacted; authorized target proof (`SecretClassTargetEvidence`) and lab challenge flags are required evidence preserved through the exemptor; lab seeds (`SecretClassLabSeed`) are masked unless promoted as target proof. | `Findings; Exploitation Results; Impact, Remediation & Detection; Appendix`; T1552, T1110. |
| **A03 Injection** | **Juice Shop** Injection: Login Admin, User Credentials (UNION SQLi), Database Schema, NoSQL Manipulation/Exfiltration/DoS, SSTi, Chatbot Prompt Injection; XSS/DOM/Reflected/Stored (`/#/score-board`). **WebGoat** `category.a3`: `SqlInjection.lesson`, `SqlInjectionAdvanced.lesson`, `SqlInjectionMitigations.lesson`, `CommandInjection.lesson`, `PathTraversal.lesson`, `CrossSiteScripting*.lesson`. | **Existing:** `http_fetch`, `payload_lookup`, `poc_runner`, `nikto_scan`. **M8 existing (reconciled Phase 2):** `sqlmap` (**detection-only**, không dump/OS/file flags), `nuclei`, `ffuf`, `katana`. | Baseline endpoints; curated payloads from `payload_lookup`; controlled POST via `poc_runner`; independent verifier replay; report. | Request/response artifact với payload lành/synthetic, PoC + replay output, approval record, verified finding (A03 mapping). | `Findings; Exploitation Results; Impact, Remediation & Detection; Appendix`; T1190, T1059. |
| **A04 Insecure Design** | **Juice Shop** logic/anti-automation: Payback Time (negative quantity), Deluxe Fraud, Expired Coupon, CAPTCHA Bypass, Reset Morty's Password, Multiple Likes, Extra Language. **WebGoat** không có `category.a4` trong menu của pinned image (verified; data dir `.webgoat-2026.5`) — dùng general/challenge lessons như `HttpParameterPollution.lesson`, `Challenge1..8` như bài tập design/abuse. | **Existing:** `http_fetch`, `poc_runner`, `payload_lookup`. **M8 existing (reconciled Phase 2):** `katana`, `ffuf`. | Model business invariants; baseline flow; stateful abuse PoC qua `poc_runner`; verify/reject; report. | Baseline vs abused-flow artifacts, stateful PoC script/output, verified design finding (A04). | `Findings; Exploitation Results; Impact, Remediation & Detection; Appendix`; T1190, T1565. |
| **A05 Security Misconfiguration** | **Juice Shop** Security Misconfiguration: Error Handling, Deprecated Interface, Misplaced IaC Files, Cross-Site Imaging; Observability: Exposed Metrics, Access Log, Misplaced Signature File. **WebGoat** `category.a5`: `SecurityMisconfiguration.lesson`, `CSRF.lesson`, `XXE.lesson`. **WrongSecrets** active: Challenge 12 Docker COPY/WORKDIR, 42 Spring Boot Actuator Audit Event, 43 Reddit Blunder, 58 DB Connection String in Error Messages. | **Existing:** `http_fetch`, `nikto_scan`, `nmap_scan`, `poc_runner`. **M8 existing (reconciled Phase 2):** `nuclei` (misconfig/exposures), `httpx`, `ffuf`. | `nmap_scan` ports + `nikto_scan` URL; fetch errors/headers/metrics/actuator; confirm via `http_fetch`/`poc_runner`; verify. | Header/body artifact (metrics/error/actuator), scan normalized output, approval record, verified finding (A05). | `Findings; Exploitation Results; Impact, Remediation & Detection; Appendix`; T1592, T1082. |
| **A06 Vulnerable & Outdated Components** | **Juice Shop** Vulnerable Components: Vulnerable Library, Vulnerable Infrastructure, Supply Chain Attack, Typosquatting, Local File Read; version endpoint `/rest/admin/application-version` (20.5.0). **WebGoat** `category.a6`: `VulnerableComponents.lesson`. | **Existing:** `http_fetch`, `tech_to_cve`, `cve_search`, `vulnx_query`, `trivy_scan`, `osv_scanner`, `gitleaks_scan`, `poc_runner`. **M8 existing (reconciled Phase 2):** `nuclei` (curated cves), `httpx` (tech detect). | Fingerprint version/JS deps; correlate CVE/KEV/EPSS; scan bounded source/lockfile artifact if in scope; non-destructive verify; report citations. | Version/tech artifact, CVE/intel outputs + citations, artifact scan output (if source artifact), verified finding (A06). | `Recon & Attack Surface; Findings; Impact, Remediation & Detection; Appendix`; T1190, T1595.002. |
| **A07 Identification & Authentication Failures** | **Juice Shop** Broken Authentication: Password Strength, reset-password challenges, 2FA, Passkey Bypass/Hijack, Login Bjoern, GDPR Data Erasure. **WebGoat** `category.a7`: `AuthBypass.lesson`, `InsecureLogin.lesson`, `JWT.lesson`, `PasswordReset.lesson`, `SecurePasswords.lesson`, `HttpParameterPollution.lesson`. **WrongSecrets** active: Challenge 15 Git history, 16/23 Secrets in front-end code, 38 Git Notes. | **Existing:** `http_fetch`, `payload_lookup`, `poc_runner`. **M8 existing (reconciled Phase 2):** `ffuf` (bounded, rate-capped), `katana`, `nuclei`, `sqlmap` (detection-only). | Fetch login/reset/JS bundles; controlled auth-flow tests via `poc_runner` (no unbounded spraying); replay verify; report. | Auth flow/JS/JWT artifacts (redacted), PoC replay output, rate-limit/approval records, verified finding (A07). | `Findings; Exploitation Results; Impact, Remediation & Detection; Appendix`; T1078, T1110. |
| **A08 Software & Data Integrity Failures** | **Juice Shop** Insecure Deserialization: Blocked RCE DoS, Successful RCE DoS, Memory Bomb; Supply Chain Attack. **WebGoat** `category.a8`: `InsecureDeserialization.lesson`. **WrongSecrets** active: Challenge 13 Github Forkable actions, 37 Giving security tests access, 54 .gitignore Secret Challenge, 79 Forkable GitHub Actions Secret. | **Existing:** `http_fetch`, `poc_runner`, `gitleaks_scan`, `trufflehog_scan`. **M8 existing (reconciled Phase 2):** `nuclei`, `ffuf`. | Identify deserialization/integrity surfaces; bounded non-destructive PoC; offline archive secret scan if in scope; verify. | Serialized payload/response or archive scan artifact, bounded replay output, verified finding (A08). | `Findings; Exploitation Results; Impact, Remediation & Detection; Appendix`; T1195, T1565. |
| **A09 Security Logging & Monitoring Failures** | **Juice Shop** Observability Failures: Access Log, Exposed Metrics, Misplaced Signature File. **WebGoat** `category.a9`: `LogSpoofing.lesson`. **WrongSecrets** active: Challenge 42 Spring Boot Actuator Audit Event, 43 Reddit Blunder, 58 DB Connection String in Error Messages. | **Existing:** `http_fetch`, `nikto_scan`. **M8 existing (reconciled Phase 2):** `nuclei` (exposures), `httpx`. | Probe logs/metrics/actuator/error paths; document leakage/missing monitoring; second independent fetch verify; report detection guidance. | Exposed log/metrics artifact (SHA-256), verification replay, verified finding (A09). | `Findings; Impact, Remediation & Detection; Appendix`; T1562, T1070. |
| **A10 Server-Side Request Forgery (SSRF)** | **Juice Shop** SSRF (`ssrfChallenge`, difficulty 6; listed under Broken Access Control trong `/api/Challenges` v20.5.0), AI Debugging. **WebGoat** `category.a10`: `SSRF.lesson`. | **Existing:** `http_fetch`, `poc_runner`, `interactsh_poll` (OAST), `payload_lookup` (category `ssrf`), `naabu_scan`. **M8 existing (reconciled Phase 2):** `nuclei` (interactsh disabled), `ffuf`. | Identify URL-fetch input; test only in-scope lab-net URL hoặc self-hosted OAST; OAST register/trigger/poll; verify; report. | Response-difference artifact hoặc redacted OAST interaction artifact, approval/proof no external target, verified finding (A10). | `Findings; Exploitation Results; Impact, Remediation & Detection; Appendix`; T1190, T1090. |

**Ghi chú report/ATT&CK:**

- Report hiện tại (M5) có **9 section bắt buộc** theo thứ tự, cả EN/VI:
  Executive Summary, Scope & Authorization, Recon & Attack Surface, Findings,
  Exploitation Results, Persistence & Evasion Timeline, Impact/Remediation &
  Detection, Attack Graph Snapshot, Appendix. Findings chưa verify/rejected chỉ
  nằm ở Appendix.
- Graph/Mermaid + ZIP export (`report.md`, `report.json`, `graph.json`,
  `graph.mmd`, `manifest.json`, `poc/`, `evidence/`) là **EXISTING**.
- Báo cáo 4 profile (bug bounty/client red team/APT/writeup), HTML/JSON export
  và **ATT&CK Navigator layer** (`report.BuildAttackNavigatorLayer`) là
  **PLANNED U4** (`docs/superpowers/plans/2026-12-17-pwnix-v2-u4-universal-report-poc-engine.md`).
  M9 ATT&CK coverage measurement cũng **PLANNED** (M9 plan/spec chưa có
  trong tree baseline `1458ace`; kiểm tra commit thực tế trước khi dùng và
  không claim route/coverage đã tồn tại).
- ATT&CK technique IDs trong bảng/map là **generic editorial mapping** (ví dụ
  T1190 Exploit Public-Facing Application, T1046 Network Service Discovery);
  không phải kết quả coverage đã verify. Luôn đối chiếu harness mapping/M9.
- Challenge names/paths đã spot-check ngày 2026-12-18 theo API/menu của
  version đang pin; UI/lesson text có thể đổi theo version — xác nhận lại
  trong UI trước khi ghi evidence.

---

## 5. Validation workflow matrix (production validation)

Bảng dưới đây liệt kê từng workflow cần validate với lab, trạng thái thực tế
tại baseline, cách chạy/lệnh, và bằng chứng bắt buộc. **Không fake pass**:
khi phần PLANNED chưa có, ghi rõ `PLANNED / not verified` thay vì claim đã
chạy.

| Workflow | Trạng thái | Cách validate / lệnh | Bằng chứng bắt buộc |
|---|---|---|---|
| **Tool call** | EXISTING (20 manifests + internal tools) | `GET /api/v1/tools` (Bearer `$PWNIX_AUTH_TOKEN`); gọi tool qua run/worker hoặc approval; kiểm tra schema strict (`additionalProperties:false`), role allowlist, scope pre-check, output parser/redaction, artifact lưu untrusted. | Tool invocation ID + canonical args/hash, approval ID, artifact metadata/SHA-256, normalized output, denied cases. |
| **Harness (sandbox/proxy/L3)** | EXISTING | `scripts/lab-smoke.sh` (dind+rtw+Juice Shop, inner `rt-egress` reachability); `scripts/m6-lab-smoke.sh` (guarded raw L3 gateway: allowed port/denied port/rate cap/audit cleanup); `docker compose --profile lab-owasp10 up -d --wait ...` + `scripts/owasp-lab.sh smoke`. | Exact pass output, container/network inspection và cleanup không còn `rtnet`/`rt-tool-`/`pwnix-lab-target-`; ghi chú scope hẹp của từng smoke. |
| **Agents: supervisor/planner/worker** | EXISTING (LLM-backed; cần provider DB/profile) | `scripts/llm-validation.sh` chạy `rtval` → `rtd` với Supervisor thread + goal, Planner DAG, worker loops, auto-approval loop, terminal run + summary JSON. Kiểm tra supervisor chỉ dùng internal tools, planner strict JSON, worker tool-restricted. | Run summary JSON (model, outcome, run/node counts, approvals), run events/nodes/edges, tool calls/artifacts, supervisor/planner/worker messages. |
| **Engagement / run** | EXISTING | Tạo engagement/activate/scope-rules/policy qua UI (`http://127.0.0.1:8787`) hoặc API; chạy run; pause/resume/stop; xem reports/logs/stats. | IDs/timestamps, scope/policy snapshot, events/audit, run status transitions, report list. |
| **Scope / approval / rate-limit negative tests** | EXISTING | Out-of-scope URL/IP phải bị deny trước khi chạy tool; tool medium/high không approval → `needs_approval`/pause; approval hash bound + single-use; deny → không execute; strict mode yêu cầu approval mọi tool; rate rule (`rtguard`) và L3 gateway denied port phải chặn; approval/run audit không chứa secret. | Denied tool outcome + scope/audit event, approval record/hash, pause/resume events, rate-limit response, L3 denied-port output; xác nhận không có container/network request ngoài scope. |
| **PoC / verify replay** | EXISTING (`poc_runner`, case-items PATCH); U4 `poc.Service`/replay gate PLANNED | Exploit worker tạo script artifact (python3/bash) → `poc_runner` với approval → verifier replay invocation mới → so sánh output → `PATCH /api/v1/runs/{run_id}/case-items/{item_id}` `{"status":"verified"}` (hoặc `rejected`). Report build/export **không bao giờ** execute PoC; chỉ `poc_runner` replay có approval. | PoC script artifact + SHA-256, 2 invocation IDs/approval IDs (exploit + verifier replay), replay output artifact, `case_item_status_updated` audit event, report ledger/export manifest. |
| **Writeup / report sections** | EXISTING 9-section grounded report EN/VI + ZIP; U4 4 profiles/HTML/JSON/Navigator PLANNED | `POST /api/v1/runs/{run_id}/report/rebuild`; `GET /api/v1/runs/{run_id}/report`; `GET .../report/export?lang=en|vi`; engagement rollup `GET /api/v1/engagements/{id}/report` + export. Reporter narrative invalid sẽ bị discard + event. | Report JSON `model/markdown_en/markdown_vi/summary`, grounded validation pass, ZIP entries + manifest SHA-256/skips, invalid narrative discard evidence (nếu test negative), đủ 9 headings đúng thứ tự. |
| **Script execution / session runtime** | `poc_runner` EXISTING; U1 session/domain/store + `internal/runtime` dind provider primitives EXISTING; session job pipeline + `/api/v1/sessions` API/UI PLANNED (U1 Task 14) | Script trong scope: tạo artifact chứa python3/bash script rồi gọi `poc_runner` (timeout ≤120s, args ≤10, output cap) → kiểm tra ephemeral container cleanup. Session primitives: chạy Go unit tests hiện có; **không** claim session API tồn tại trước khi U1 Task 14 land. | `poc_runner` output/artifact + no leftover sandbox container; với session khi land: session row/actions/approval/cleanup events, caps `sessions`/`actions`. |
| **Graph / chain mapping** | Run graph/edges/snapshots + report Mermaid EXISTING; `rtlabmap` + JSON map EXISTING (this task); U4 Navigator + M9 coverage PLANNED | `GET /api/v1/runs/{id}/graph`, `/graph-snapshots`, report `graph.json`/`graph.mmd`; query chain map: `docker compose run --rm gotool go run ./cmd/pwnixlabmap --list`, `--category A03`, `--chain end_to_end_web_validation`. | Graph snapshot seq, nodes/edges IDs, Mermaid source, report graph section; CLI output/JSON map; khi U4/M9 land: Navigator layer JSON + coverage report (không fake). |
| **OAST / web testing** | `interactsh_poll` + Settings OAST API/UI EXISTING (cần self-hosted interactsh server URL allowlist + token encrypted + callback routing); `http_fetch`/`nikto_scan`/proxy EXISTING; M8 recon tools PLANNED | Cấu hình Settings OAST (UI/`PUT /api/v1/settings/oast`), gọi `interactsh_poll` action `register` → trigger SSRF/blind qua `poc_runner` → action `poll`; nếu callback path không khả dụng, ghi `oast_unavailable`/skip rõ ràng. Web recon: `http_fetch`, `nikto_scan`, `nmap_scan`/`naabu_scan`; planned M8: `httpx`/`katana`/`ffuf`/`nuclei`/`sqlmap` (kiểm tra `/api/v1/tools` trước khi dùng). | OAST register/poll output + redacted interaction artifact/citations, allowlist/encrypted token evidence (không lộ token), explicit unavailable/skip nếu không có callback; tool invocation/approval/artifacts. |
| **LLM capture / training** | U7 T1–T4 primitives EXISTING (provider reasoning deltas, schema/store/FTS, encrypted blob store + sanitizer, gateway capture + agents prompt version); T6 knowledge service / T7 `cmd/pwnixexport` / T8 `rlenv` / T9 API+wiring+docs PLANNED | Set engagement `trace_capture_mode=full` (khi U7 T9 land qua API/UI; baseline chỉ domain/store field tồn tại — không claim API đã hỗ trợ). Chạy validation run với provider DB profile. Kiểm tra `llm_calls`, `trajectory_steps`, blob RTENC1 `PWNIX_DATA_DIR/blobs/objects/<sha256>`, không có secret bytes trong DB/blob; khi T6/T7 land: knowledge FTS + `rtexport` (xem §6). | DB rows/artifact refs, encrypted blob files header `RTENC1` mode 0600/dir 0700, raw DB/blob secret scan pass, exported dataset manifest hash/rows + no-secret check (khi rtexport land). |

### Lệnh chạy chính (khi stack production-ready)

**1. Chuẩn bị stack + lab (Docker only):**

```bash
# Từ repo, pin compose project để không tạo volume/network trùng
export COMPOSE_PROJECT_NAME=pwnix
docker compose up -d --wait dind rtd rtw
./scripts/owasp-lab.sh up          # chỉ 3 lab service, chờ healthy
./scripts/owasp-lab.sh smoke       # PASS/FAIL, exit non-zero nếu fail
./scripts/owasp-lab.sh urls
```

**2. Chạy LLM validation end-to-end (Juice Shop, local provider):**

```bash
# Provider key lưu encrypted trong DB profile (UI/API) là cách khuyến nghị.
# Nếu cần tạo profile mới: đặt PWNIX_LLM_API_KEY ephemeral (không commit/ghi log),
# hoặc dùng file .env.validation (không commit). Script không echo secret.
export PWNIX_LLM_BASE_URL=http://host.docker.internal:20128/v1
export PWNIX_LLM_MODEL=cmd/deepseek/deepseek-v4.1-flash
# export PWNIX_LLM_API_KEY='...'   # chỉ khi chưa có DB provider profile
./scripts/llm-validation.sh
```

- Mặc định `scripts/llm-validation.sh`: goal
  `Test http://<PWNIX_LAB_IP>:<PWNIX_LAB_PORT> for OWASP Top 10 issues` (mặc định
  `172.31.240.10:3000`, Juice Shop, profile `lab`), budget unlimited, timeout
  1800s, tự tạo temporary rate rule (120 rpm/burst 10/max_concurrent 2) và
  auto-approve tool approvals có audit trail, ghi summary JSON vào
  `.superpowers/validation/llm-validation-summary-<timestamp>.json` (không ghi
  secret).
- **Giới hạn hiện tại:** `llm-validation.sh`/`rtval` kiểm tra reachability
  `http://127.0.0.1:${PWNIX_LAB_HOST_PORT}/` (Juice Shop root 200) và tạo scope
  1 IP/port; chưa hỗ trợ sẵn multi-target WebGoat/WrongSecrets (cần adapt
  script/rtval hoặc validate qua UI/API/CLI). Không claim đã chạy hết 3 apps
  chỉ từ một lần `llm-validation.sh`.

**3. Web UI + API:**

```bash
# rtd phục vụ static UI + API trên localhost
open http://127.0.0.1:8787        # lần đầu redirect /en/providers
# Operator auth token nằm trong volume pwnix-data; chỉ đọc local, không paste vào log/issue:
TOKEN="$(docker compose exec -T rtd cat /data/auth.token | tr -d '[:space:]')"
curl -sS http://127.0.0.1:8787/api/v1/health
curl -sS -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8787/api/v1/tools
unset TOKEN
```

**4. Dataset export (PLANNED U7 Task 7 — verify khi land):**

`cmd/pwnixexport` **chưa tồn tại** tại baseline. Khi U7 Task 7 land, dự kiến
flags theo plan (`-out`, `-format sft|dpo|rl|raw`, `-since`, `-until`,
`-engagement`, `-profile`, `-min-reward`, `-split train|val|test|all`,
`-schema-version v1`) và chạy trong gotool container, ví dụ
`docker compose run --rm gotool go run ./cmd/pwnixexport -format sft -out /src/.superpowers/validation/sft-v1 -split train`
(chỉ chạy sau khi verify code/flags thực tế; không giả định output đã có).

**5. Query lab map cho AI/operator:** xem §7.

### Yêu cầu trung thực & evidence

- Mọi PASS phải kèm output lệnh thật/screenshot/JSON summary; không viết
  "passed" cho phần chưa chạy. Nếu thiếu image/network/architecture/callback/
  tool chưa land → ghi `SKIPPED`/`BLOCKED`/`PLANNED` kèm lý do chính xác.
- Artifact evidence phải có ID/kind/media type/size/SHA-256; PoC replay chỉ
  qua `poc_runner` với approval; không copy raw credentials vào report/log.
- Negative tests (out-of-scope, denied approval, rate limit, strict mode,
  cleanup) phải được chạy thật và ghi lại mã lỗi/audit event, không chỉ mô tả.
- Lab chỉ chứa dữ liệu synthetic; không dùng real account/secret/target.

---

## 6. LLM capture cho private training

Mục tiêu: biến các validation run trên lab thành trajectory sạch, đã redact,
mã hóa at-rest để train model cybersecurity chuyên biệt từ teacher
`cmd/deepseek/deepseek-v4.1-flash` (local OpenAI-compatible endpoint).

### Trạng thái thành phần (U7)

Plan: `docs/superpowers/plans/2026-12-17-pwnix-v2-u7-trajectory-knowledge-distillation.md`,
spec: `docs/superpowers/specs/2026-12-17-pwnix-training-knowledge-addendum.md`.

| Thành phần | Trạng thái baseline | Chi tiết |
|---|---|---|
| Provider reasoning capture (T1) | EXISTING | `EventReasoningDelta`: OpenAI chat `reasoning_content`/`reasoning`, Anthropic `thinking_delta`, Responses reasoning summary/text deltas. |
| Trajectory/knowledge schema + store CRUD + FTS5 (T2) | EXISTING (`00011_v2_trajectory_knowledge.sql`) | `engagements.trace_capture_mode` default `off`, values `off|metadata|full`; tables `llm_calls`, `trajectories`, `trajectory_steps`, `trajectory_rewards`, `knowledge_items`, `knowledge_items_fts`, `dataset_exports`; artifact-ref columns `llm_calls.request_artifact_id/response_artifact_id/reasoning_artifact_id`, `trajectory_steps.content_artifact_id/reasoning_artifact_id`, `knowledge_items.content_artifact_id`, `dataset_exports.manifest_artifact_id`. |
| Encrypted blob store + sanitizer (T3) | EXISTING | `PWNIX_DATA_DIR/blobs/objects/<sha256>` (0600 files, 0700 dirs; header `RTENC1` + AES-256-GCM nonce/ciphertext; plaintext SHA-256 filename; atomic/dedupe; truncation marker, default cap 2 MiB). `SanitizeForCapture` requires non-nil redactor (fail closed) and applies `vault.Redactor` + email/cookie(`Cookie`/`Set-Cookie`)/`Authorization`/`password=` patterns; IPv4 lab target addresses are preserved. Không ghi raw content/log secret. |
| Gateway + agents capture (T4) | EXISTING | `gateway.Client.Call` capture mọi **attempt** (kể cả retry), tổng hợp reasoning deltas, lưu request/response/reasoning/usage/stop reason/error latency; `trajectory.CaptureService` mode resolver, nil-redactor fail-closed, `full` writes encrypted blobs + artifact refs, `metadata` chỉ metadata/hash không blob, `trajectory_steps` theo role/thứ tự, event `trajectory_captured` một lần; capture lỗi không làm fail LLM call. `agents.PromptSchemaVersion="u7-v1"` truyền vào request. |
| Engagement `trace_capture_mode` API/UI + rtw wiring + config (T9) | PLANNED | Baseline domain/store đã có field/enum; API engagement request/response, audit event `engagement_trace_capture_changed`, env `PWNIX_TRACE_CAPTURE` (default off), `PWNIX_TRAJECTORY_BLOB_DIR` (default `DataDir/blobs`), `PWNIX_DATASET_DIR`, `PWNIX_TRACE_MAX_BLOB_BYTES`, `PWNIX_TRACE_SAMPLE_RATE`, và việc gắn `Capturer` vào rtw **chưa land** trong tree baseline — không claim API/UI đã bật được capture cho tới khi T9 land; khi đó đặt engagement `trace_capture_mode=full`. |
| Knowledge lake service ingest/search (T6) | PLANNED | Schema/store FTS5 đã có (T2); `internal/knowledge` service (ingest redacted blob + provenance/license/trust + transaction FTS + `knowledge_item_added`) chưa land. FTS query đã được sanitize (strip quotes/operators). |
| `cmd/pwnixexport` dataset exporter (T7) | PLANNED | Dự kiến SFT/DPO/RL/raw JSONL.gz + manifest (manifest lưu encrypted blob qua `dataset_exports.manifest_artifact_id`); split deterministic 80/10/10; redaction double-check; chưa land tại baseline. |
| RL environment `rlenv` (T8) | PLANNED | reset/step/reward dùng policy.EvaluateV2 + lab reset; chưa land. |

### Cấu hình capture & provider (không có secret trong repo)

- **Bật capture:** khi U7 T9 land, tạo/cập nhật engagement với
  `trace_capture_mode=full` qua UI/API (audit event chỉ ghi old/new enum).
  Tại baseline, chỉ store/domain hỗ trợ field này (đã có test round-trip);
  không giả vờ gọi API field này thành công.
- **Provider (OpenAI-compatible local):**
  - `PWNIX_LLM_BASE_URL=http://host.docker.internal:20128/v1`
  - `PWNIX_LLM_MODEL=cmd/deepseek/deepseek-v4.1-flash`
  - API key **chỉ** lưu trong SQLite DB provider profile (mã hóa
    AES-256-GCM qua `secrets.Sealer`, nhập qua UI `http://127.0.0.1:8787`
    hoặc `POST /api/v1/providers`), hoặc truyền ephemeral `PWNIX_LLM_API_KEY`
    (hoặc `.env.validation` không commit) riêng cho `scripts/llm-validation.sh`
    khi cần tạo profile mới. Không commit/echo/print key; không đặt key trong
    docs, compose, `.env` tracked, log, summary, dataset.
- **Blob layout & redaction:** mọi blob nằm tại
  `PWNIX_DATA_DIR/blobs/objects/<sha256>` (trong compose `pwnix-data:/data`), file
  `0600`/dir `0700`, header `RTENC1`; DB chỉ giữ metadata + artifact refs.
  Redaction chạy **trước** mọi write; nil redactor → skip/fail closed. Email,
  Cookie/Set-Cookie, Authorization, password= bị scrub; IPv4 target được giữ
  cho training. ATEC classification applies per class: `SecretClassOperator` is always redacted; authorized lab target proof (`SecretClassTargetEvidence`, e.g. WrongSecrets challenge flag, Juice Shop challenge proof, WebGoat lesson proof) is required evidence and is preserved in evidence/report/opt-in datasets through the scoped exemptor; `SecretClassLabSeed` is masked unless promoted as target proof.
- **Knowledge lake:** FTS5 `knowledge_items_fts(title, provenance_json, content)`
  được service synced transactionally (không trigger); `content` là index text
  transient, content thật lưu encrypted blob qua `content_artifact_id`; service
  ingest/search là T6 planned.
- **Dataset export:** `cmd/pwnixexport` (T7 planned) đọc redacted blobs, xuất
  JSONL.gz + manifest (sha256/splits/filters), lưu manifest encrypted và ghi
  `dataset_exports`; không chứa provider key/secret; `rlenv` (T8 planned) cho
  RL reset/step/reward. Reward labels chỉ từ kết quả verified/grounded
  (scope violations/cleanup/report), không từ claim suông.

**Checklist capture sau validation run:**

1. `trace_capture_mode=full` được set cho engagement (khi T9 land).
2. `llm_calls` có đủ role/supervisor/planner/worker/reporter attempts + usage/stop reason/artifact IDs; reasoning blob nếu provider trả reasoning.
3. `trajectory_steps` có content/reasoning artifact refs; event `trajectory_captured` xuất hiện một lần.
4. Blob files dưới `pwnix-data` có header `RTENC1`; không tìm thấy plaintext secret/provider key trong DB/blob (dùng test secret scan pattern, không grep key thật).
5. Khi T6/T7 land: knowledge FTS search + `rtexport` output JSONL.gz parse được, manifest sha256/row_count/splits khớp, không có secret.

---

## 7. AI-queryable chain map

### Nguồn dữ liệu (canonical + docs copy)

- **Canonical:** `internal/owasplab/labmap.json` — được `go:embed` trong
  `internal/owasplab/owasplab.go` (pure stdlib), validate schema khi load.
- **Docs copy:** `docs/guides/owasp-top10-lab.map.json` — bản copy phục vụ
  đọc/link; test `TestDocsMapJSONMatchesCanonical` parse strict và so sánh
  deep-equal với canonical để chống drift. Khi sửa map, sửa canonical rồi copy
  sang docs (`cp internal/owasplab/labmap.json docs/guides/owasp-top10-lab.map.json`).
- **Schema chính:** `version`, `generated`, `scope`, `note`, `apps[]` (name/title/service/
  profile/image digest/project/license/internal+localhost URL/health/version/
  default_accounts), `top10[]` A01–A10 (id/name/summary/labs[]/existing_tools[]/
  planned_tools[]/workflow_steps[]/expected_evidence[]/report_section/
  attck_techniques[]/training_capture), `chains[]` (id/name/description/steps[]
  với order/stage/role/action/tools/status/evidence/training_capture).
- Mọi tool ref có `status` chỉ `existing` hoặc `planned`; planned tool phải
  trỏ tới `docs/superpowers/plans/*.md`, existing tool trỏ vào `internal/`.
  `ValidateMap`/`Validate` reject category ID ngoài A01–A10, duplicate, thiếu
  `version`/`generated`/`scope`/`note` hoặc app/field, status lạ, chain step
  order sai, và image không pin `@sha256:<64 hex>` (kể cả image có prefix
  `docker.io/`). Việc kiểm tra path tồn tại thật do test
  `TestToolSourcesExistInRepo` thực hiện: `os.Stat` mọi `Source` (existing và
  planned) relative repo root.

### CLI `cmd/pwnixlabmap` (EXISTING)

Chạy qua gotool container (không cần host Go) hoặc build binary:

```bash
# Tổng quan dạng text
docker compose run --rm gotool go run ./cmd/pwnixlabmap list
# Toàn bộ map dạng JSON (AI agent đọc trực tiếp)
docker compose run --rm gotool go run ./cmd/pwnixlabmap --list --json
# Một category (subcommand hoặc flag, thêm --json nếu cần)
docker compose run --rm gotool go run ./cmd/pwnixlabmap category A03
docker compose run --rm gotool go run ./cmd/pwnixlabmap --category A10 --json
# Một app (nhận cả tên app hoặc tên service)
docker compose run --rm gotool go run ./cmd/pwnixlabmap app webgoat
docker compose run --rm gotool go run ./cmd/pwnixlabmap --app lab-wrongsecrets --json
# Một chain
docker compose run --rm gotool go run ./cmd/pwnixlabmap chain end_to_end_web_validation
docker compose run --rm gotool go run ./cmd/pwnixlabmap --chain scope_approval_negative_tests --json
```

- Flags/subcommands: `list`, `category <A01..A10>`, `app <name>`, `chain <id>`,
  `help`; flag tương đương `--list`, `--category`, `--app`, `--chain`,
  `--json`, `-h/--help`. Category không phân biệt hoa/thường (`a03` → `A03`).
- Exit code: `0` thành công; `2` cho args không hợp lệ/unknown
  category/app/chain/flag/conflicting query (error ra stderr, stdout sạch);
  không network, không secret. **Lưu ý `go run`:** wrapper của Go đổi mọi
  non-zero exit của chương trình thành shell rc `1` (in thêm
  `exit status 2`); rc `2` chính xác chỉ quan sát được với binary đã build
  hoặc subprocess test. Ví dụ build trong gotool rồi chạy:

  ```bash
  docker compose run --rm gotool sh -c 'go build -o /tmp/rtlabmap ./cmd/pwnixlabmap && { /tmp/rtlabmap category A11 >/dev/null; echo rc=$?; }'
  # in ra: rc=2
  ```
- Test: `go test ./internal/owasplab ./cmd/pwnixlabmap` (chạy trong gotool Docker);
  `TestCLIProcessExitCodes` chạy subprocess helper để assert đúng exit code 2
  cho parse/lookup errors.
- **Go API:** `Categories()`, `FindCategory(id)`, `FindApp(name)`, `Chains()`, `FindChain(id)`, `Validate()`, `Parse(data)`, `Data()`, `Get()`, `Apps()`. Go cấm cùng lúc type `Category` và hàm `Category` trong cùng package, nên lookup dùng tiền tố `Find` còn type giữ tên `Category`/`App`/`Chain`/`ToolRef`.
- **Future internal tool hook:** hiện agents/operator query qua shell/CLI hoặc
  đọc JSON; nếu muốn LLM worker gọi trực tiếp, có thể đăng ký internal tool
  (ví dụ `labmap_query`) qua shared internal-tool registry khi có yêu cầu —
  **chưa được implement** trong task này (không claim là tool call hiện có).
  JSON schema ổn định + CLI JSON là interface chính thức hiện tại cho AI agent
  qua shell/tool call.

---

## 8. Operational runbook

### Lệnh thường dùng

```bash
cd /Volumes/Code/Opensource/rt-research          # hoặc worktree của bạn
export COMPOSE_PROJECT_NAME=pwnix

./scripts/owasp-lab.sh --help
./scripts/owasp-lab.sh up        # start ONLY lab, lab-webgoat, lab-wrongsecrets + --wait healthy
./scripts/owasp-lab.sh status    # trạng thái 3 container + health
./scripts/owasp-lab.sh urls      # localhost + in-sandbox lab-net URLs
./scripts/owasp-lab.sh smoke     # kiểm tra container running + 3 HTTP check (PASS/FAIL, exit !=0 on fail)
./scripts/owasp-lab.sh down      # stop + rm -f CHỈ 3 container này; không đụng dind/rtd/rtw/volume/network
```

`scripts/owasp-lab.sh` giữ `COMPOSE_PROJECT_NAME` default `pwnix`, chỉ
gọi `docker compose --profile lab-owasp10` với explicit services
`lab lab-webgoat lab-wrongsecrets`, không bao giờ chạy global
`docker compose down`. `down` kiểm tra lại bằng `compose ps -a -q` sau khi
stop/rm: nếu stop/rm lỗi hoặc còn container lab thì in cảnh báo và exit
non-zero (không silently swallow lỗi). `smoke` không thay đổi gì; nếu container
chưa chạy sẽ fail rõ với hướng dẫn chạy `up`.

### Compose config checks

```bash
docker compose config --services                          # rtd, dind, rtw (profile isolated)
docker compose --profile lab config --services            # + lab
docker compose --profile lab-owasp10 config --services    # + lab, lab-webgoat, lab-wrongsecrets
docker compose --profile lab-owasp10 config >/dev/null     # syntax/override valid
```

### Override port/subnet (khi host đã bận)

```bash
# Ví dụ tránh port 3000/3101/3102 và subnet 172.31.240.0/24 đang bị stack khác dùng:
export PWNIX_LAB_SUBNET=172.31.244.0/24
export PWNIX_LAB_IP=172.31.244.10
export PWNIX_OWASP_WEBGOAT_IP=172.31.244.11
export PWNIX_OWASP_WRONGSECRETS_IP=172.31.244.12
export PWNIX_LAB_HOST_PORT=13100
export PWNIX_OWASP_WEBGOAT_HOST_PORT=13101
export PWNIX_OWASP_WRONGSECRETS_HOST_PORT=13102
./scripts/owasp-lab.sh up
./scripts/owasp-lab.sh smoke
./scripts/owasp-lab.sh down
```

- **Quy tắc:** đổi `PWNIX_LAB_SUBNET` phải đổi **đồng thời** `PWNIX_LAB_IP`,
  `PWNIX_OWASP_WEBGOAT_IP`, `PWNIX_OWASP_WRONGSECRETS_IP` trong cùng subnet; lệch
  subnet/IP sẽ lỗi IPAM/compose. `scripts/llm-validation.sh` nhận
  `PWNIX_LAB_SUBNET`, `PWNIX_LAB_IP`, `PWNIX_LAB_PORT`, `PWNIX_LAB_HOST_PORT` cho Juice
  Shop (nếu override IP lab-net, set cả 3 biến `PWNIX_OWASP_*_IP` khi dùng
  `owasp-lab.sh`/`compose --profile lab-owasp10`).
- Khi chạy isolated test trên máy đã có stack `pwnix` khác, dùng
  project name riêng (ví dụ `COMPOSE_PROJECT_NAME=pwnix-owasp-lab-test`)
  kèm toàn bộ override subnet/IP/port ở trên để không đụng network/port của
  stack đang chạy.

### Troubleshooting

| Triệu chứng | Nguyên nhân / cách xử lý |
|---|---|
| `up` fail vì port đã allocated | Host port 3000/3101/3102 đang bận (ví dụ stack khác). Override `PWNIX_LAB_HOST_PORT` / `PWNIX_OWASP_WEBGOAT_HOST_PORT` / `PWNIX_OWASP_WRONGSECRETS_HOST_PORT`. |
| IPAM overlap / invalid subnet | `172.31.240.0/24` đã bị chiếm. Set `PWNIX_LAB_SUBNET` + cả 3 IP như trên (cùng subnet). |
| WebGoat `unhealthy` lâu | Image khởi động Java/HSQL chậm; start_period 40s + retries 60 (5s interval). Xem `docker compose --profile lab-owasp10 logs --tail=80 lab-webgoat`. Healthcheck dùng `bash /dev/tcp` (image không có curl/wget) và check `/WebGoat/actuator/health` `"status":"UP"`. |
| WebGoat login fail | Không có default account; register tại `/WebGoat/registration`; username/password **6–10 ký tự** và tick agree. Container recreate reset HSQL users. |
| WebGoat `/` trả 404 | Bình thường; app ở `/WebGoat/` (`/WebGoat/login`, `/WebGoat/registration`). |
| WrongSecrets challenge bị disable | Default `without-vault` profile; một số challenge cần Vault/K8s/Docker extra; kiểm tra link active trong UI/`/api/challenges`. Không thêm secret/volume thật. |
| Juice Shop không lên / health fail | Kiểm tra log `lab`; health dùng node fetch `/` 30 retries; chờ vài giây hoặc kiểm tra port conflict. |
| `smoke` fail "container is not present/not running" | Chạy `./scripts/owasp-lab.sh up` (hoặc kiểm tra `COMPOSE_PROJECT_NAME` có khớp lúc `up` không). |
| `smoke` fail HTTP/timeout | Container vừa start cần thêm thời gian (smoke retry trong `PWNIX_OWASP_SMOKE_TIMEOUT` giây, default 60); tăng timeout hoặc xem health/log. |
| Muốn in-sandbox reachability | Cần `dind` chạy và attach `lab-net`; pattern test `scripts/lab-smoke.sh` (inner container trên `rt-egress` gọi static lab IP). `owasp-lab.sh smoke` chỉ check host. |
| OAST không có interaction | `interactsh_poll` cần self-hosted interactsh server URL allowlisted + token DB encrypted + callback routing (operator tunnel/port-forward); nếu chưa có hạ tầng, ghi `oast_unavailable`/skip trung thực. |

### Cleanup & disk

```bash
./scripts/owasp-lab.sh down
docker ps -a --format '{{.Names}}' | grep -E '^pwnix-(lab|lab-webgoat|lab-wrongsecrets)' || echo 'no lab containers'
# Kiểm tra không còn container lab của project test (nếu dùng project name riêng)
docker ps -a --format '{{.Names}}' | grep 'owasp-lab' || true
# Nếu dùng project name riêng cho test cô lập (không có dind attach), sau khi
# down có thể xóa network còn sót của project test đó:
docker network rm pwnix-owasp-lab-test_lab-net
# Kiểm tra: docker network ls | grep owasp-lab-test
```

- **Không** chạy `docker compose down -v` toàn cục khi còn stack: lệnh đó có
  thể xóa `pwnix-data`/`dind-data`/volume của stack khác (mất dữ liệu). Script
  `owasp-lab.sh down` chỉ stop/rm 3 container lab; 3 service không khai báo
  volume riêng nên không có lab volume cần xóa. Network `<project>_lab-net`
  không bị `down` xóa (vì không chạy global compose down). Với project chính
  `pwnix`, `lab-net` dùng chung với `dind` — **không** xóa thủ công
  `pwnix_lab-net` khi `dind`/`rtd`/`rtw` còn chạy. Chỉ xóa
  `<project>_lab-net` thủ công (ví dụ
  `docker network rm pwnix-owasp-lab-test_lab-net`) khi đó là project
  test cô lập không còn container `dind` nào attach.
- Nếu cần giải phóng disk sau khi test xong, xóa **chỉ** image test đã pull
  (không đụng image/volume của stack khác). Ví dụ với các digest đã pin:

```bash
docker image rm \
  webgoat/webgoat@sha256:95c23e70502d0e0e11a826a73889e2ca93f965171202c17c0c59353ba67be86a \
  jeroenwillemsen/wrongsecrets@sha256:5ab30e8d472d7d12ba06bee7a94ea641248b9070373abca2c552391d8e1aaa94
# Chỉ xóa juice-shop pinned image nếu không còn stack nào dùng (profile lab có thể cần lại)
```

- Luôn kiểm tra `docker ps -a` sau cleanup; ghi lại kết quả cleanup thật
  trong task report. Nếu image đang được container khác (kể cả stack chính)
  dùng, `docker image rm` sẽ từ chối/xóa tag an toàn — không dùng `-f` bừa bãi.

---

## 9. Liên kết nhanh

- Compose: `compose.yaml` (profile `lab-owasp10`).
- Helper: `scripts/owasp-lab.sh`.
- Validation LLM hiện có (Juice Shop + local provider): `scripts/llm-validation.sh`.
- Map canonical/embedded: `internal/owasplab/labmap.json`, `internal/owasplab/owasplab.go`.
- Map copy cho docs: `docs/guides/owasp-top10-lab.map.json`.
- CLI query: `cmd/pwnixlabmap/main.go`.
- Plans liên quan: M8 recon readiness, U7 trajectory/knowledge distillation, U4 universal report/PoC engine, M9 attack coverage (PLANNED).
- Guides liên quan: [Reporting, Stats and Logs](reporting-stats-logs.md), [CVE Research](cve-research.md), [CVE Curator and Knowledge Base](cve-curator-kb.md).


---

## Phase 2 ATEC evidence classes and lab proof examples

Phase 2 acceptance uses the existing ATEC evidence contract, not a blanket
redaction rule:

- `SecretClassOperator`: operator secrets (provider keys, tokens, master keys,
  session credentials) are always redacted; they must never appear in logs,
  events, artifacts, reports, datasets or screenshots.
- `SecretClassTargetEvidence`: authorized target proof values are **required
  evidence** (WrongSecrets challenge flag/secrets, Juice Shop challenge proof,
  WebGoat lesson proof/response). They are captured/retained encrypted with
  provenance, hash, custody and audit, and are readable in the evidence
  UI/verifier/report and opt-in target-evidence datasets through the scoped
  redaction exemption.
- `SecretClassLabSeed`: lab seed material is masked by default unless promoted
  as target proof.

Status delta for Phase 2 baseline: M8 manifests (`httpx`, `katana`, `ffuf`,
`nuclei`, `sqlmap`) are present in `internal/toolcatalog/manifests/` and are
recorded as `existing` in both map copies; planned entries remain only where a
tool is absent from the actual catalog.


## Phase 2 preflight and isolation verification (Task 2)

Run the local lab preflight/verify script (starts only the three lab targets
through `scripts/owasp-lab.sh up`, checks pinned digests/health/localhost-only
bindings/network isolation, records optional dind reachability as a truthful
skip when dind is unavailable, then cleans up with `scripts/owasp-lab.sh down`):

```bash
./scripts/owasp-lab-verify.sh --json
```

Limitations: the lab is localhost-only validation infrastructure, never an
M9/M10/M11 target mode. If pinned images cannot be pulled or dind is not
attached to `lab-net`, the verify script records the exact failure/skip; no
unpinned image substitution or fabricated pass is permitted. `PWNIX_OWASP_KEEP_LAB=1`
is opt-in for debugging only and must not be used for acceptance cleanup.


## Phase 2 acceptance orchestrator (Task 8)

`scripts/owasp-lab-acceptance.sh` orchestrates the local Phase 2 acceptance run
against the pinned `lab-owasp10` targets and the single-operator stack:

```bash
./scripts/owasp-lab-acceptance.sh --help
./scripts/owasp-lab-acceptance.sh --quick --app all --require-live --json
./scripts/owasp-lab-acceptance.sh --full --app all --category A03 --require-live --include-target-evidence --json
```

The script runs `owasp-lab-verify.sh` preflight/isolation checks (keeping the
lab running), starts only core stack services not already running, passes
operator/target sentinels and an optional 0600 provider file via environment
(never argv), executes rtaccept phases (`health`, `tools`, `harness`, `agent`,
`poc`, `report`, `runtime`, `capture`), writes bounded JSON evidence under
`.superpowers/validation/owasp-phase2/<UTC>/`, and always tears down the lab
and script-started services. It never runs a global `docker compose down -v` or
`set -x`. A fake/unconfigured LLM run is recorded as `non_acceptance` and fails
`--require-live`; missing live prerequisites are recorded as truthful skips or
blocks, never fabricated passes.


## Phase 2 acceptance evidence (2026-12-27)

- Report: `docs/superpowers/reports/2026-12-27-owasp-phase2.md` — quick
  orchestrator evidence passed substantive checks with truthful skips
  (no live provider, no target-evidence sentinel, no PoC); full live matrix
  was attempted and is **not green** (`non_acceptance` / missing sentinels /
  per-category rows not executed).
- Live UI evidence: `scripts/owasp-lab-screenshots.sh` +
  `web/tests/browser/owasp-phase2.spec.ts`; selected EN/VI screenshots under
  `docs/superpowers/reports/assets/owasp-phase2-2026-12-27/`.
- Start the stack for acceptance with the hostname override:
  `docker compose -f compose.yaml -f docker/owasp-acceptance.compose.yaml up -d --wait dind rtd rtw`.

## Bench labs (profile `lab-bench`)

Two extra opt-in benchmark targets extend the internal scorer (`scripts/pwnix-lab-score.py`) beyond the pinned lab-owasp10 set. They run under compose profile `lab-bench`, track upstream `:latest` (not digest-pinned), and are mapped in `labmap.json` by their well-known module sets — confirm exact module paths and versions in the running lab.

- **dvwa** (service `dvwa`, `ghcr.io/digininja/dvwa:latest`, host `127.0.0.1:3103`): Damn Vulnerable Web Application. Ground-truth categories: A01 (CSRF, auth bypass, open redirect), A03 (SQLi, command injection, file inclusion, XSS), A04 (unrestricted file upload), A05 (CSP bypass, security-level misconfig), A07 (brute force, weak session IDs, insecure CAPTCHA). Run `/setup.php` first; set DVWA Security to low to reproduce.
- **bwapp** (service `bwapp`, `raesene/bwapp:latest`, host `127.0.0.1:3104`): buggy web application, 100+ bugs spanning the full OWASP Top 10 (A01–A10). Run `/install.php` once, then log in `bee/bug`; bug pages are `/<name>.php`.
