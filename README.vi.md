<div align="center">

<img src="web/public/brand/icon-512.png" alt="Pwnix" width="96" height="96" />

# Pwnix

**Harness AI red-team** cho bug-bounty, kiểm thử xâm nhập &amp; mô phỏng APT **được cấp phép**.

<sub>Bạn chat với một Supervisor agent — nó lập kế hoạch, chạy tool trong sandbox, kiểm chứng finding bằng bằng chứng thật, và viết báo cáo.</sub>

<br/>

![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)
![Next.js](https://img.shields.io/badge/UI-Next.js%20%C2%B7%20EN%2FVI-000000?logo=nextdotjs&logoColor=white)
![Runtime](https://img.shields.io/badge/runtime-100%25%20Docker-2496ED?logo=docker&logoColor=white)
![Posture](https://img.shields.io/badge/posture-fail--closed-d73a49)

<br/>

[English](README.md) · [Tiếng Việt](README.vi.md)

</div>

> [!WARNING]
> **Chỉ kiểm thử hệ thống bạn sở hữu hoặc được cấp phép bằng văn bản.** Pwnix là harness tự động hóa tấn công cho engagement bug-bounty / pentest có hợp đồng. Dùng sai lên hệ thống ngoài phạm vi là bị cấm và có thể phạm pháp.

<br/>

## Là gì

Pwnix là **harness tự host, một operator, điều khiển các AI agent đi qua một engagement bảo mật** — recon, tra CVE, khai thác, kiểm chứng, tác động (impact), và báo cáo — với mọi hành động bị ràng buộc phạm vi được cấp phép, qua cổng phê duyệt, và chạy trong sandbox Docker-in-Docker cô lập. Operator không cài tool lên host: **tất cả build và chạy trong container.**

Dành cho người săn và chứng minh lỗ hổng:

- **Bug-bounty hunter &amp; pentester** — biến "kiểm tra `https://app.example.com`" thành một run có kế hoạch, có bằng chứng, kèm writeup sẵn-để-nộp + PoC tái lập được (EN/VI), map MITRE ATT&CK.
- **Red team &amp; mô phỏng APT** — chiến dịch nhiều bước (recon → chiếm quyền → pivot → impact) kèm ghi chú cleanup/rollback và detection dựa trên hành động thực tế.
- **Nhà nghiên cứu lỗ hổng** — pipeline nghiên cứu zero-day (ingest mã nguồn, build sandbox, phân tích tĩnh, fuzzing, differential, OAST tự host) và knowledge base CVE offline.

<br/>

## Hoạt động thế nào

```
  Operator ──chat──▶  Supervisor  ──▶  Planner  ──▶  Worker agents          ──▶  Reporter
            │         (validate       (dựng DAG      recon · analyst ·            (finding đã
            │          scope + auth,   từng bước)    exploit · verifier            kiểm chứng →
            │          tạo run)                      tool call theo role)          writeup + PoC
            │                                                                       + graph sạch)
            │                              mỗi tool call ▼
            │               schema → scope matcher → risk policy → approval gate
            │                        → container sandbox ephemeral (dind)
            │                        → egress qua rtguard (scope + rate limit theo domain)
            │                        → parse output untrusted → bằng chứng / graph
            ▼
   graph run tương tác (pan/zoom/minimap) · timeline SSE · pause / resume / kill switch · thống kê token/chi phí
```

1. **Chat.** Operator nhắn **Supervisor**; nó validate engagement đang hoạt động, target trong scope, authorization còn hiệu lực — nếu không thì từ chối. Hợp lệ → tạo run.
2. **Plan.** **Planner** biến mục tiêu thành DAG từng bước (role, tool intent, tiêu chí thành công, phụ thuộc), hiển thị trực tiếp trong chat và graph.
3. **Execute.** **Worker agent** (`recon`, `analyst`, `exploit`, `verifier`) chạy tool call. Mỗi call qua schema → scope matcher → risk policy → approval (nếu cần) → **container ephemeral trong dind**, chỉ egress qua **rtguard** (scope + rate limit). Output coi là untrusted và parse thành bằng chứng, case item, graph.
4. **Verify.** Finding là **candidate cho tới khi verifier tái lập** và gắn bằng chứng niêm phong + PoC tái lập được. LLM không bao giờ tự chứng nhận finding.
5. **Report.** **Reporter** tổng hợp đã tìm thấy / khai thác / duy trì được gì, kèm graph trình bày sạch, operator export.

> **Chống ảo giác theo thiết kế:** candidate ≠ verified; mọi finding gắn hash bằng chứng/artifact; cross-check tất định loại bỏ sai target/URL/dòng/exit/hash; thiếu năng lực thì báo skip trung thực, không giả.

<br/>

## Năng lực

| Mảng | Làm gì |
|------|--------|
| **Điều phối agent** | Supervisor chat → Planner DAG → worker theo role → Reporter, qua provider gateway (Anthropic Messages · OpenAI Responses/Codex · OpenAI Chat); graph run tương tác (pan/zoom/minimap), pause/resume, crash recovery, kill switch, thống kê token &amp; chi phí theo model/agent/run |
| **Recon &amp; CVE intel** | Fingerprint công nghệ → tra CVE (`tech_to_cve`, `cve_search`, `cve_fresh`, `cve_enrich`, advisory search), web research có kiểm soát, scanner CLI (`vulnx`, `cve-bin-tool`, `trivy`, `osv-scanner`) |
| **Knowledge base CVE** | Agent **Curator** nền ingest CVE mới có writeup/PoC vào KB SQLite FTS5 local; agent tra offline trước (`kb_search`, `kb_get`, `kb_tech_lookup`, `kb_recent`, `kb_related`, `kb_poc_get`) |
| **Khai thác &amp; lab** | APT pack &amp; playbook · C2 / emulation / pivot / cloud · Phase 3 (Windows-native) · lab OWASP Top 10 · platform lab (mobile / desktop / game / IAP / XenForo) — target chạy chỉ loopback |
| **Impact tự động** | Chiến dịch impact có biên tới mục tiêu operator chốt, với **ngân sách toàn chiến dịch**, tiến độ chỉ tăng khi có bằng chứng verified, chặn stall/loop, fail-closed `campaign_budget_exhausted` / kill-switch |
| **Crypto impact proof** | Lab impact-proof on-chain (Bitcoin / EVM / Solana) với bản ghi proof verified, gắn bằng chứng |
| **Nghiên cứu zero-day** | Ingest mã nguồn, build sandbox, phân tích tĩnh, fuzzing, differential, OAST tự host, benchmark tái lập |
| **Báo cáo &amp; bằng chứng** | Engine report / PoC tổng quát, evidence capture với hash niêm phong, timeline audit hash-chain, map MITRE ATT&CK, ghi chú cleanup &amp; detection |
| **Dữ liệu huấn luyện** | Trajectory capture → knowledge lake → export dataset (luôn-bật kèm sàn redaction an toàn) |
| **Thông báo** | Thông báo Telegram và dựng gadget-chain |

<br/>

## Mô hình an toàn

Mọi hành động tấn công bị ràng buộc bởi các kiểm soát **fail closed** — không bao giờ nới lỏng:

- **Phân quyền &amp; scope** — engagement phải đang hoạt động và trong cửa sổ cấp phép; scope matcher fail-closed (exclude luôn thắng) gác mọi target; request ngoài scope bị từ chối trước khi chạy.
- **Cổng phê duyệt** — mặc định risk-based (passive auto, medium/high luôn duyệt) hoặc strict; approval dùng-một-lần, ràng buộc bởi hash domain-separated trên đúng hành động đã validate (argv, image digest, egress), nên request đã duyệt không thể bị sửa trước khi thực thi.
- **Sandbox** — tool chạy dạng argv trong container dind ephemeral: `CapDrop:[ALL]`, `no-new-privileges`, non-root, rootfs chỉ đọc, **không bind mount, không privileged, không bao giờ mount host docker.sock.**
- **Egress guard** — `rtguard` là đường ra duy nhất của sandbox: check scope, chống DNS-rebinding/SSRF, **rate limit theo domain** dùng chung (chống ban/chống phát hiện), ghi audit.
- **Secret** — niêm phong AES-256-GCM, cô lập credential theo engagement, sàn redaction trên logs/artifacts/reports (PEM/key/token). Không bao giờ commit credential/key/data dir/backup/bằng chứng thật.
- **Mặc định untrusted** — output target/tool/model, nội dung tải về, upload đều untrusted; không chạy code không tin cậy trên host.

Xem [security model](docs/guides/security-model.md) và [incident response SOP](docs/guides/incident-safety-sop.md).

<br/>

## Trạng thái dự án

Pwnix giao theo roadmap có theo dõi (`docs/superpowers/`). **Đã ship và chứng nhận** tới mốc hardening V2:

- ✅ Nền tảng &amp; engine (M1–M7), bộ APT/research **V2 U1–U8**, campaign concierge **V3**, platform lab **V4**, crypto impact **V5**, phủ tool-call harness **H1–H10**, autonomous impact maximization **A1–A8**, hardening &amp; certification **U6**.
- 🚧 Đang làm / kế hoạch: Production Hardening, recon-readiness (M8), attack-coverage (M9), platform expansion (M10), anonymized egress (M11), OWASP Phase 2, UI/UX overhaul.

> [!CAUTION]
> **Tor-only egress Internet bắt buộc là chính sách nhưng chưa được wire** ([audit](docs/superpowers/reports/2026-12-24-pwnix-tor-egress-audit.md)). Cho tới khi cổng Tor **M11** hoàn thành và re-certify, lưu lượng tới target Internet **fail closed** và Pwnix chỉ được sign-off cho **lab/fixture riêng cô lập** — đừng định tuyến lưu lượng target hay nạn nhân thật qua nó. [Chính sách](docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md).

<br/>

## Kiến trúc

| Thành phần | Vai trò |
|------------|---------|
| **rtd** · `cmd/pwnixd` | Control plane — HTTP API + SSE + web UI nhúng tại `127.0.0.1:8787`; engagement, scope, approval, artifacts, bằng chứng. Không LLM, không Docker, không docker.sock. |
| **rtw** · `cmd/pwnixw` | Worker — claim job, chạy agent DAG, gọi provider gateway, điều khiển container sandbox, chạy CVE intel &amp; Curator. |
| **rtguard** | Guard scope/egress **bên trong dind** — đường ra duy nhất của sandbox: check scope, chống rebinding/SSRF, rate limit theo domain, audit. |
| **dind** | Daemon Docker-in-Docker — nơi duy nhất image sandbox/tool và container tool chạy; cô lập khỏi host. |

SQLite (WAL, pure-Go) trên named volume là state dùng chung; web UI là static export nhúng vào `rtd`. Toolchain Go và web chạy trong container — **không cần cài Go/Node/tool trên host.**

<br/>

## Bắt đầu nhanh

> **Cần** Docker Engine kèm Compose v2 và daemon chạy được dịch vụ `dind` privileged.

```bash
./scripts/pwnix-docker.sh deploy   # build + khởi động dind + rtd + rtw, chờ healthy
```

Rồi mở **http://127.0.0.1:8787/vi** (chỉ loopback; có cả `/en`) — xong. UI tự bootstrap token operator trên loopback; không cần bước nhập token thủ công. Tạo engagement, mở Supervisor chat của nó, bảo nó kiểm tra một target trong scope.

> **Client API** (tùy chọn): in token bằng `./scripts/pwnix-docker.sh token` rồi gửi `Authorization: Bearer <token>`, hoặc dùng cookie `rt_token` từ `POST /api/v1/auth/login`.

> [!IMPORTANT]
> Không bao giờ phơi `127.0.0.1:8787` ra mạng không tin cậy. Endpoint bootstrap chỉ trả token toàn quyền cho **caller loopback**, và daemon từ chối `Host` header không nằm trong allowlist (chống DNS-rebinding).

### Cấu hình

| Biến | Mặc định | Mục đích |
|------|----------|----------|
| `PWNIX_HTTP_ADDR` | `127.0.0.1:8787` | Địa chỉ bind API/UI |
| `PWNIX_ALLOWED_HOSTS` | — | Hostname `Host` chấp nhận thêm (reverse-proxy / remote); loopback luôn được phép |
| `PWNIX_HOST_DATA_DIR` | `./data` | Đường dẫn host mount vào `/data` (`rt.db`, `master.key`, `auth.token`, artifacts, reports, backups…) |

Giữ thư mục dữ liệu riêng tư (`0700` thư mục, `0600` secret) và backup bằng `scripts/pwnix-backup.sh` trước khi nâng cấp.

### Kiểm thử

```bash
./scripts/pwnix-docker.sh test                                # test Go + web trong container
./scripts/owasp-lab.sh up                                     # lab OWASP Top 10 tùy chọn (loopback)
./scripts/run-certification.sh --quick --out /tmp/pwnix-cert  # cổng certification
./scripts/verify-image-pins.sh                                # xác minh pin image @sha256
```

<br/>

## Tài liệu

<details>
<summary><b>Vận hành &amp; hardening</b></summary><br/>

- [Operator runbook](docs/guides/operator-runbook.md) · [Backup, restore &amp; retention](docs/guides/backup-restore-retention.md) · [Digest pinning &amp; reproducible builds](docs/guides/digest-pinning.md) · [Secrets rotation](docs/guides/secrets-rotation.md)
- [Security model &amp; threat model](docs/guides/security-model.md) · [Incident response &amp; safety SOP](docs/guides/incident-safety-sop.md) · [Security test matrix](docs/guides/security-test-matrix.md) · [Certification checklist](docs/guides/certification.md) · [Troubleshooting](docs/guides/troubleshooting.md)

</details>

<details>
<summary><b>Recon, CVE &amp; nghiên cứu</b></summary><br/>

- [CVE research](docs/guides/cve-research.md) · [CVE curator &amp; KB](docs/guides/cve-curator-kb.md) · [CVE knowledge distiller](docs/guides/cve-knowledge-distiller.md) · [CVE auto-verification](docs/guides/cve-auto-verification.md)
- [Zero-day research](docs/guides/zero-day-research.md) · [Research benchmarks](docs/guides/research-benchmarks.md) · [Tool packs](docs/guides/tool-packs.md) · [Gated Bash tool](docs/guides/gated-bash-tool.md) · [Harness tool calls](docs/guides/harness-tool-calls.md)

</details>

<details>
<summary><b>Khai thác, lab &amp; impact</b></summary><br/>

- [V2 APT pack &amp; playbooks](docs/guides/v2-apt-pack-playbooks.md) · [C2/emulation/pivot/cloud](docs/guides/v2-c2-emulation-pivot-cloud.md) · [Cloud pack](docs/guides/cloud-pack.md) · [Phase 3 lab](docs/guides/phase3-lab.md) · [OWASP Top 10 lab](docs/guides/owasp-top10-lab.md) · [Platform lab](docs/guides/platform-lab.md) · [IAP lab](docs/guides/iap-lab.md) · [L3 gateway](docs/guides/l3-gateway.md)
- [Autonomous impact planner](docs/guides/autonomous-impact-planner.md) · [Crypto impact proof](docs/guides/crypto-impact-proof.md) · [Campaign concierge](docs/guides/campaign-concierge.md)

</details>

<details>
<summary><b>Báo cáo, dữ liệu &amp; runbook</b></summary><br/>

- [Universal report / PoC engine](docs/guides/universal-report-poc-engine.md) · [Evidence capture](docs/guides/evidence-capture.md) · [Reporting, stats &amp; logs](docs/guides/reporting-stats-logs.md) · [Global AI assistant](docs/guides/global-ai-assistant.md)
- [Training data pipeline](docs/guides/training-data-pipeline.md) · [Notifications &amp; gadget chains](docs/guides/notifications-and-gadget-chains.md)
- Runbook: [APT lab](docs/runbooks/apt-lab.md) · [Windows lab](docs/runbooks/windows-lab.md) · [Lab cloud](docs/runbooks/lab-cloud.md) · [Impact campaign](docs/runbooks/impact-campaign.md) · [Crypto impact proof](docs/runbooks/crypto-impact-proof.md)
- Thiết kế &amp; roadmap: [design spec](docs/superpowers/specs/2026-12-16-pwnix-design.md) · [master roadmap](docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md)

</details>

<br/>

## Giấy phép

Pwnix là **source-available** theo [PolyForm Noncommercial License 1.0.0](LICENSE). Bạn được dùng, nghiên cứu, chỉnh sửa và chia sẻ cho mục đích **phi thương mại** — dùng cá nhân, nghiên cứu, giáo dục, thử nghiệm và kiểm thử. **Mọi hình thức sử dụng thương mại / kinh doanh** — bao gồm sao chép, bán lại, phân phối lại, hay host Pwnix (hoặc sản phẩm phái sinh) cho mục đích thương mại — **phải có sự cho phép bằng văn bản của chủ sở hữu bản quyền** (GitHub: `soutechnology`). Liên hệ chủ sở hữu bản quyền để thỏa thuận giấy phép thương mại.

Ngoài ra, chỉ dùng cho kiểm thử bảo mật &amp; nghiên cứu **được cấp phép**, tuân thủ pháp luật hiện hành và điều khoản engagement. Công cụ, image và fixture đi kèm mang license riêng (GPL/AGPL/NPSL/BSD/MIT/Apache-2.0) — xem Dockerfile liên quan và [tool packs](docs/guides/tool-packs.md) trước khi phân phối lại. Cung cấp **không bảo hành**; operator chịu trách nhiệm về scope, cấp phép, giữ secret, backup và cleanup.
