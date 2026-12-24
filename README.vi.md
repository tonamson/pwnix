<div align="center">

<img src="web/public/brand/icon-512.png" alt="Pwnix" width="96" height="96" />

# Pwnix

Harness red-team &amp; bug-bounty tự host, cho kiểm thử bảo mật **được cấp phép**.

<sub>chính sách phạm vi · cổng phê duyệt · thực thi sandbox · bằng chứng &amp; báo cáo · nghiên cứu APT / zero-day</sub>

<br/>

![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose%20v2-2496ED?logo=docker&logoColor=white)
![Bind](https://img.shields.io/badge/bind-loopback--only-2ea44f)
![Posture](https://img.shields.io/badge/posture-fail--closed-d73a49)

<br/>

[English](README.md) · **Tiếng Việt**

</div>

> [!WARNING]
> **Chỉ kiểm thử hệ thống bạn sở hữu hoặc được cấp phép bằng văn bản.** Pwnix tạo và chạy công cụ tấn công; dùng sai lên hệ thống ngoài phạm vi là bị cấm và có thể phạm pháp.

<br/>

## Tổng quan

Người vận hành được cấp phép dùng Pwnix để lập kế hoạch, thực thi và ghi lại kiểm thử bảo mật lên mục tiêu trong phạm vi và các lab cố ý dễ tổn thương. Mọi hành động tấn công đều bị ràng buộc bởi **engagement đang hoạt động, chính sách phạm vi, và cổng phê duyệt**, và chạy trong container **Docker-in-Docker sandbox** — không bao giờ trên host.

Các khả năng tùy chọn (image, lab trực tiếp, provider ngoài, QEMU/KVM, quét lỗ hổng) được báo cáo rõ ràng và **fail closed** thay vì giả vờ thành công.

<br/>

## Tính năng

| Mảng | Cung cấp |
|------|----------|
| **Phân quyền** | Cửa sổ engagement · scope matcher fail-closed · cổng phê duyệt dùng-một-lần, ràng buộc domain |
| **Sandbox** | Thực thi dạng argv trong dind · cap-drop ALL · no-new-privileges · non-root · rootfs chỉ đọc · không bind mount |
| **Bộ nghiên cứu** | Lab &amp; playbook APT · C2/emulation/pivot/cloud · engine report/PoC tổng quát · nghiên cứu zero-day (ingest, build sandbox, phân tích tĩnh, fuzzing, OAST, benchmark) |
| **Pack mở rộng** | Campaign concierge &amp; impact planner · lab mobile/desktop/game/IAP &amp; XenForo · lab crypto impact-proof |
| **Vận hành &amp; hardening** | Image pin theo digest · build tái lập · backup/restore mã hóa · retention &amp; dọn dẹp an toàn · metrics &amp; System UI · quét soak/chaos/security |

<br/>

## Kiến trúc

| Thành phần | Vai trò |
|------------|---------|
| **rtd** · `cmd/pwnixd` | Control plane — HTTP API + web UI tại `127.0.0.1:8787`, phân quyền/scope/phê duyệt/chính sách, artifacts, bằng chứng, vault |
| **rtw** · `cmd/pwnixw` | Worker — sở hữu việc thực thi job, điều phối công cụ sandbox |
| **dind** | Runtime Docker-in-Docker đã hardening, cô lập mọi công cụ và mục tiêu lab khỏi host |

Toolchain Go và web chạy trong container — không cần cài Go/Node trên host.

<br/>

## Bắt đầu nhanh

> **Cần** Docker Engine kèm Compose v2 và daemon chạy được dịch vụ `dind` privileged.

```bash
./scripts/pwnix-docker.sh deploy   # build + khởi động dind + rtd + rtw, chờ healthy
```

Rồi mở **http://127.0.0.1:8787/vi** (chỉ loopback) — xong. UI tự bootstrap token operator trên loopback; không cần bước nhập token thủ công.

> **Client API** (tùy chọn): in token bằng `./scripts/pwnix-docker.sh token` rồi gửi `Authorization: Bearer <token>`, hoặc dùng cookie `rt_token` từ `POST /api/v1/auth/login`.

> [!IMPORTANT]
> Không bao giờ phơi `127.0.0.1:8787` ra mạng không tin cậy. Endpoint bootstrap chỉ trả token toàn quyền cho **caller loopback**, và daemon từ chối `Host` header không nằm trong allowlist (chống DNS-rebinding).

<br/>

## Cấu hình

| Biến | Mặc định | Mục đích |
|------|----------|----------|
| `PWNIX_HTTP_ADDR` | `127.0.0.1:8787` | Địa chỉ bind API/UI |
| `PWNIX_ALLOWED_HOSTS` | — | Hostname `Host` chấp nhận thêm (reverse-proxy / remote); loopback luôn được phép |
| `PWNIX_HOST_DATA_DIR` | `./data` | Đường dẫn host mount vào `/data` (`rt.db`, `master.key`, `auth.token`, artifacts, reports, backups…) |

Giữ thư mục dữ liệu riêng tư (`0700` cho thư mục, `0600` cho secret) và backup trước khi nâng cấp.

<br/>

## Bảo mật &amp; cấp phép

- **Chỉ mục tiêu được cấp phép** — engagement đang hoạt động, trong phạm vi và cửa sổ cấp phép.
- **Lab bind loopback** và cố ý dễ tổn thương; đừng phơi ra ngoài, dọn sau khi dùng.
- **Mọi dữ liệu ngoài đều không tin cậy** — output mục tiêu/công cụ/model, nội dung tải về, upload. Không chạy code không tin cậy trên host.
- **Không commit secret** — credential, key, data dir, backup, bằng chứng.

Xem [security model](docs/guides/security-model.md) và [incident response SOP](docs/guides/incident-safety-sop.md).

> [!CAUTION]
> **Tor-only egress là chính sách nhưng chưa được wire** ([audit](docs/superpowers/reports/2026-12-24-pwnix-tor-egress-audit.md)). Cho tới khi cổng Tor M11 hoàn thành, **đừng** định tuyến lưu lượng tới mục tiêu Internet/nạn nhân qua Pwnix — chỉ dùng lab riêng cô lập. [Spec chính sách](docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md).

<br/>

## Kiểm thử

```bash
./scripts/pwnix-docker.sh test                              # test Go + web trong container
./scripts/owasp-lab.sh up                                   # lab OWASP Top 10 tùy chọn (loopback)
./scripts/run-certification.sh --quick --out /tmp/pwnix-cert  # cổng certification
./scripts/verify-image-pins.sh                              # xác minh pin image @sha256
```

Pin image là nguồn chuẩn ở `internal/hardening/pins.go`. Check live-lab có cổng cần `PWNIX_CERT_LIVE_LAB=1`; mục không khả dụng ghi skip trung thực.

<br/>

## Tài liệu

<details>
<summary><b>Vận hành &amp; hardening</b></summary><br/>

- [Operator runbook](docs/guides/operator-runbook.md)
- [Backup, restore &amp; retention](docs/guides/backup-restore-retention.md)
- [Digest pinning &amp; reproducible builds](docs/guides/digest-pinning.md)
- [Secrets rotation](docs/guides/secrets-rotation.md)
- [Security model &amp; threat model](docs/guides/security-model.md)
- [Incident response &amp; safety SOP](docs/guides/incident-safety-sop.md)
- [Security test matrix](docs/guides/security-test-matrix.md)
- [Certification checklist](docs/guides/certification.md)
- [Troubleshooting](docs/guides/troubleshooting.md)

</details>

<details>
<summary><b>Tính năng &amp; subsystem</b></summary><br/>

- [Reporting, stats &amp; logs](docs/guides/reporting-stats-logs.md) · [Universal report/PoC engine](docs/guides/universal-report-poc-engine.md) · [Evidence capture](docs/guides/evidence-capture.md)
- CVE: [research](docs/guides/cve-research.md) · [curator &amp; KB](docs/guides/cve-curator-kb.md) · [knowledge distiller](docs/guides/cve-knowledge-distiller.md) · [auto-verification](docs/guides/cve-auto-verification.md)
- [Zero-day research](docs/guides/zero-day-research.md) · [Benchmarks](docs/guides/research-benchmarks.md) · [Autonomous impact planner](docs/guides/autonomous-impact-planner.md)
- [Campaign concierge](docs/guides/campaign-concierge.md) · [Global AI assistant](docs/guides/global-ai-assistant.md)
- [Harness tool calls](docs/guides/harness-tool-calls.md) · [Tool packs](docs/guides/tool-packs.md) · [Gated Bash tool](docs/guides/gated-bash-tool.md)

</details>

<details>
<summary><b>Lab &amp; runbook</b></summary><br/>

- Guide: [APT pack &amp; playbooks](docs/guides/v2-apt-pack-playbooks.md) · [C2/emulation/pivot/cloud](docs/guides/v2-c2-emulation-pivot-cloud.md) · [Cloud pack](docs/guides/cloud-pack.md) · [Phase 3](docs/guides/phase3-lab.md) · [OWASP Top 10](docs/guides/owasp-top10-lab.md) · [Platform lab](docs/guides/platform-lab.md) · [IAP lab](docs/guides/iap-lab.md) · [L3 gateway](docs/guides/l3-gateway.md) · [Crypto impact proof](docs/guides/crypto-impact-proof.md)
- Runbook: [APT lab](docs/runbooks/apt-lab.md) · [Windows lab](docs/runbooks/windows-lab.md) · [Lab cloud](docs/runbooks/lab-cloud.md) · [Impact campaign](docs/runbooks/impact-campaign.md)

</details>

<br/>

## Giấy phép

Repo không có file license cấp dự án. Chỉ dùng cho kiểm thử bảo mật **được cấp phép**, tuân thủ pháp luật hiện hành và điều khoản của engagement. Công cụ và image đi kèm mang license riêng — xem Dockerfile liên quan và [tool packs](docs/guides/tool-packs.md) trước khi phân phối lại. Cung cấp **không bảo hành**; người vận hành chịu trách nhiệm về phạm vi, cấp phép, giữ secret, backup và dọn dẹp.
