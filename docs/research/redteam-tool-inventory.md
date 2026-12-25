# Danh mục tool pentest/red-team cho AI agent (mục đích & cách gọi)

Khảo sát: 2026-12-16 (số sao qua GitHub API). Tất cả tool chạy trong Docker sandbox, egress qua scope-guard, approval theo mức rủi ro. Tool call do wrapper Go sinh argv cố định (không nhận arbitrary flags).

> M8 recon pack (subfinder/dnsx/httpx/katana/gau/ffuf/nuclei/sqlmap/dns_axfr/pcap_analyze/osint_lookup) implementation status: xem [recon pack guide](../guides/recon-pack.md).

## 1. Web Bug Bounty — Pack MVP (10)

| Tool | Repo / ★ / License | Mục đích làm gì | Agent dùng thế nào |
|---|---|---|---|
| Subfinder | projectdiscovery/subfinder · 14,999★ · MIT | Liệt kê **subdomain thụ động** từ nguồn công khai (CT logs, search engines, API keyless) | `subfinder_enum({domain, recursive?, timeout_s?})` → JSONL host/source; Low, auto khi đã bật passive source |
| dnsx | projectdiscovery/dnsx · 2,943★ · MIT | Resolve bản ghi DNS (A/AAAA/CNAME/MX/TXT/NS) nhanh cho danh sách domain | `dnsx_resolve({domains, record_types?})`; Low; resolver cố định qua scope-guard |
| httpx | projectdiscovery/httpx · 10,752★ · MIT | Probe HTTP hàng loạt: status, title, tech stack, TLS, redirect, server | `httpx_probe({targets≤50, status?, title?, tech_detect?, tls?})` → JSONL; Medium, cần duyệt |
| katana | projectdiscovery/katana · 17,998★ · MIT | Crawl/spider site: link, form, endpoint trong JS (mode standard, không headless) | `katana_crawl({urls≤10, depth 1..3, max_urls≤200})`; Medium, cần duyệt |
| gau | projectdiscovery/gau · 5,218★ · MIT | Lấy **URL lịch sử công khai** từ Wayback Machine, Common Crawl, OTX | `gau_urls({domain, limit≤5000})`; Low, cần bật passive source |
| ffuf | ffuf/ffuf · 17,229★ · MIT | Fuzz đường dẫn/tham số/vhost để tìm endpoint, file ẩn bằng wordlist curated | `ffuf_fuzz({url_template có FUZZ, wordlist_id, method, match_codes?, rate?})`; High, cần duyệt |
| nuclei | projectdiscovery/nuclei (+templates) · 33,827★ / 13,574★ · MIT | Quét lỗ hổng đã biết theo template YAML cộng đồng (CVE, misconfig, exposure) | `nuclei_scan({targets≤25, template_group_ids curated, severities?, rate?})`; High, cần duyệt; tắt protocol code/file/headless/javascript |
| sqlmap | sqlmapproject/sqlmap · 39,258★ · GPL (xem COPYING) | Phát hiện/khai thác **SQL injection** (mặc định chỉ detection, không dump data) | `sqlmap_scan({url, method?, data?, level 1..2, risk 1, technique BEUST})`; High, cần duyệt; cấm `--os-shell`, `--file-read/write`, `--dump-all` |
| http_fetch (wrapper nội bộ) | – | GET/HEAD một URL in-scope để xem nội dung, có cap bytes | `http_fetch({method GET/HEAD, url, max_bytes≤2MB})`; Medium, cần duyệt; body lưu artifact untrusted |
| poc_runner (wrapper nội bộ) | – | Chạy PoC script do agent viết để verifier tái hiện trong container ephemeral | `poc_runner({script_artifact_id, interpreter python3/bash, args≤10, timeout≤120})`; High, cần duyệt |

## 2. Web — Phase 2 / bổ sung

| Tool | Repo / ★ / License | Mục đích làm gì | Ghi chú tích hợp |
|---|---|---|---|
| naabu | projectdiscovery/naabu · 6,453★ · MIT | Port scanner TCP connect/SYN nhanh, đầu vào host/domain | Cần L3 gateway cho SYN; `naabu_scan`; High |
| dalfox | hahwul/dalfox · 5,472★ · MIT | Quét XSS (reflected/stored/DOM) tự động | `dalfox_scan`; High; rate cap |
| interactsh | projectdiscovery/interactsh · 4,702★ · MIT | Server/client thu interaction OOB (phát hiện blind SSRF/XSS/RCE) | `interactsh_poll`; cần self-host server riêng; High |
| gobuster | OJ/gobuster · 14,418★ · Apache-2.0 | Brute-force directory/file, DNS subdomain, vhost | Trùng ffuf; thêm sau nếu cần |
| feroxbuster | epi052/feroxbuster · 8,228★ · MIT | Content discovery đệ quy viết bằng Rust | Trùng ffuf; optional |
| gowitness | sensepost/gowitness · 4,594★ · GPL-3.0 | Chụp screenshot web bằng Chrome headless để evidence | Cần browser image riêng; rủi ro CVE headless; High |
| WhatWeb | urbanadventurer/WhatWeb · 7,083★ · GPL-2.0 | Fingerprint công nghệ web (CMS, framework, server) | Trùng httpx tech detect; optional |
| nikto | sullo/nikto · 10,923★ · Other | Quét web server misconfig/CVE cũ (noisy) | Legacy, optional |
| amass | owasp-amass/amass · 15,644★ · Other | Attack surface mapping/subdomain enumeration sâu (passive + active) | Nặng; optional, High nếu active |
| proxify | projectdiscovery/proxify · 3,094★ · MIT | Proxy capture/replay HTTP request để làm evidence | Optional |
| gitleaks | gitleaks/gitleaks · 31,858★ · MIT | Quét secret/bí mật bị commit trong repo/file | Chỉ khi scope có source repo; Medium |
| trufflehog | trufflesecurity/trufflehog · 30,087★ · AGPL-3.0 | Tìm và verify credential bị lộ (repo, file, CI) | Cần đọc AGPL; optional khi scope có repo |

## 3. Dữ liệu / knowledge (không phải tool call)

| Nguồn | Repo / ★ / License | Mục đích |
|---|---|---|
| SecLists | danielmiessler/SecLists · 75,360★ · MIT | Kho wordlist/payload cho fuzzing (dir, DNS, param, password). Dùng subset đã pin commit trong image |
| PayloadsAllTheThings | swisskyrepo/PayloadsAllTheThings · 83,569★ · MIT | Tài liệu tham chiếu payload/bypass cho Analyst/Writer; đọc offline, không thực thi |
| nuclei-templates | projectdiscovery/nuclei-templates · 13,574★ · MIT | Template YAML cho nuclei; chỉ bundle đã pin + duyệt, không auto-update |
| Atomic Red Team | redcanaryco/atomic-red-team · 13,012★ · MIT | Test YAML theo MITRE ATT&CK để đối chiếu/mô phỏng TTP (phase 3) |

## 4. APT / Internal Red Team — Pack phase 2 (7)

| Tool | Repo / ★ / License | Mục đích làm gì | Agent dùng thế nào |
|---|---|---|---|
| nmap | nmap/nmap · 14,290★ · Nmap Public Source License | Network mapper: port, service/version, OS, NSE script | `nmap_scan({targets, ports?, service_detect?, scripts_ids curated})`; High; cần L3 gateway |
| NetExec (nxc) | Pennyw0rth/NetExec · 6,128★ · BSD-2-Clause | Thao tác giao thức mạng/AD: SMB, WinRM, LDAP, MSSQL, SSH (enum, auth check, exec) | `netexec_action({protocol, targets, action enum, creds_ref?})`; High |
| Impacket | fortra/impacket · 16,389★ · Other | Bộ class Python cho giao thức mạng: secretsdump, psexec/wmiexec, kerberoast, SMB client… | `impacket_action({action enum, target, creds_ref?, args})`; High; secret output lưu vault |
| BloodHound + BloodHound.py | SpecterOps/BloodHound · 3,679★ · Apache-2.0; dirkjanm/BloodHound.py · 2,483★ · MIT | Thu thập AD attack graph, tìm đường leo thang đặc quyền (Domain Admin) | `bloodhound_collect({domain, dc?, creds_ref?})`; High; bản Linux dùng BloodHound.py, SharpHound Windows phase 3 |
| Certipy | ly4k/Certipy · 3,768★ · MIT | Enumerate/abuse Active Directory Certificate Services (ADCS, ESC paths) | `certipy_action({action enum, target, creds_ref?})`; High |
| Kerbrute | ropnop/kerbrute · 3,515★ · Apache-2.0 | Kerberos user enumeration, pre-auth brute/password spray | `kerbrute_enum({domain, wordlist_id, action userenum/passwordspray, rate cap})`; High |
| evil-winrm | Hackplayers/evil-winrm · 5,633★ · LGPL-3.0 | Kết nối WinRM để thực thi lệnh/upload tải file trên host Windows | `evil_winrm_exec({target, creds_ref, command})`; High; từng lệnh qua approval |

## 5. Cloud pack — tuỳ scope (5)

| Tool | Repo / ★ / License | Mục đích làm gì | Ghi chú |
|---|---|---|---|
| Prowler | prowler-cloud/prowler · 15,463★ · Apache-2.0 | Đánh giá bảo mật/compliance cloud (AWS/Azure/GCP): hàng trăm check | `prowler_scan({provider, profile_ref, checks?})`; creds qua broker |
| ScoutSuite | nccgroup/ScoutSuite · 7,910★ · GPL-2.0 | Audit bảo mật multi-cloud, xuất báo cáo HTML/JSON | `scoutsuite_scan`; creds qua broker |
| Pacu | RhinoSecurityLabs/pacu · 5,427★ · BSD-3-Clause | Framework khai thác AWS (enum, privilege escalation, persistence) | `pacu_action`; High |
| Stratus Red Team | DataDog/stratus-red-team · 2,478★ · Apache-2.0 | Mô phỏng kỹ thuật tấn công cloud theo ATT&CK để test detection | `stratus_run({technique_id, provider})`; High |
| cloud_enum | initstring/cloud_enum · 2,181★ · MIT | OSINT tài nguyên cloud public (S3 bucket, Azure blob, GCP storage) | `cloud_enum_scan({keyword})`; Low/Medium |

## 6. Phase 3 — C2 / emulation / pivoting / Windows-native

| Tool | Repo / ★ / License | Mục đích làm gì | Điều kiện |
|---|---|---|---|
| Metasploit Framework | rapid7/metasploit-framework · 39,834★ · Other | Framework khai thác lỗ hổng, payload, post-exploitation | Lab cô lập, approval đặc biệt |
| Sliver | BishopFox/sliver · 12,555★ · GPL-3.0 | Framework adversary emulation / C2 (implant, beacon) | Service riêng, engagement riêng |
| MITRE Caldera | apache/caldera · 7,636★ · Apache-2.0 | Nền tảng tự động hoá adversary emulation theo ATT&CK | Platform + lab agent |
| Atomic Red Team | redcanaryco/atomic-red-team · 13,012★ · MIT | Bộ test nhỏ theo MITRE ATT&CK để kiểm tra detection | Knowledge + chạy trên lab host |
| Rubeus | GhostPack/Rubeus · 5,266★ · BSD-3-Clause | Công cụ C# tấn công Kerberos (asktgt, kerberoast, S4U, pass-the-ticket…) | Windows binary → cần Windows runner/Wine |
| Mimikatz | gentilkiwi/mimikatz · 22,045★ · Other | Trích xuất credential/secrets từ Windows (LSASS, DPAPI, Kerberos ticket) | Windows runner only, approval cao nhất |
| Responder | lgandx/Responder · 6,707★ · GPL-3.0 | Poison LLMNR/NBT-NS/MDNS + rogue auth server để bắt NTLM hash | Cần L2/isolated network (macvlan) |
| chisel | jpillora/chisel · 16,898★ · MIT | Tunnel TCP/UDP qua HTTP(S), pivoting vào mạng nội bộ | Cần topology + approval |
| ligolo-ng | nicocha30/ligolo-ng · 5,281★ · GPL-3.0 | Pivoting dạng VPN/TUN, định tuyến qua host đã compromise | Cần cấp quyền network đặc biệt |
| hashcat | hashcat/hashcat · 27,534★ · Xem LICENSE repo | Bẻ khoá offline (GPU/CPU) các loại hash | Cần GPU/host riêng |
| Mythic | its-a-feature/Mythic · 4,991★ · BSD-3-Clause | Nền tảng C2 đa nền tảng cho red team | Optional platform |
| Empire | BC-SECURITY/Empire · 5,383★ · BSD-3-Clause | Framework post-exploitation/adversary emulation | Optional platform |

## 7. Tool **không** đưa vào catalog mặc định

| Tool | ★ / License | Lý do |
|---|---|---|
| masscan | 26,226★ · AGPL-3.0 | Raw socket cực ồn/nguy hiểm, AGPL |
| RustScan | 20,955★ · GPL-3.0 | Trùng nmap/naabu, đòi raw socket |
| Arjun | 6,475★ · AGPL-3.0 | AGPL + chậm cập nhật (2025-02) |
| waybackurls | 4,629★ · không có license file | Không rõ pháp lý; thay bằng gau |
| reconFTW | 8,472★ · MIT | Orchestrator trùng vai trò harness |
| Osmedeus | 6,700★ · MIT | Orchestrator trùng vai trò |
| reNgine | 9,000★ · GPL-3.0 | Framework recon nặng, trùng vai trò |
| Hydra | 12,678★ · AGPL-3.0 | Repo archived |
| Havoc | 8,516★ · GPL-3.0 | Repo archived |
| kiterunner | 3,329★ · AGPL-3.0 | AGPL + trùng content discovery |
| dirsearch | 15,177★ · không rõ license (404) | License không rõ + trùng ffuf |
| XSStrike | 15,319★ · GPL-3.0 | Chậm cập nhật (2025-04); dùng dalfox |
| commix | 5,936★ · GPL | Command injection exploitation; optional phase 3 |
| WPScan | 9,900★ · WPScan Public Source License | License không chuẩn; chỉ thêm nếu scope WordPress |
| mitm6 | 1,942★ · GPL-2.0 | Chậm cập nhật (2024); AD poisoning phase 3 nếu cần |

## 8. CVE Intelligence & Research pack (bổ sung theo yêu cầu)

AI agent cần tra được **cả CVE cũ lẫn CVE mới/updated** khi recon công nghệ hệ thống, và có thể research thông tin CVE trên mạng.

### 8.1 Wrapper intel (Go intel service của harness, không chạy binary lạ)

| Tool call | Nguồn dữ liệu | Mục đích làm gì | Duyệt |
|---|---|---|---|
| `tech_to_cve` | NVD API 2.0 (CPE), CVE List cache | Từ tech/version recon được (httpx/WhatWeb/nmap) → map CPE/product + version range → danh sách CVE khớp kèm CVSS, EPSS, KEV, độ mới | Low, auto khi bật CVE pack |
| `cve_search` | NVD API 2.0, CVE.org, OSV.dev | Tìm CVE theo keyword/product/CPE/severity | Low |
| `cve_fresh` | NVD (pubStartDate/lastModStartDate), CVE List, CISA KEV | Tìm **CVE mới/updated** trong N ngày (1..30, default 7), lọc product/keyword/severity/KEV, tự match tech đã quan sát | Low |
| `cve_enrich` | NVD, FIRST EPSS, CISA KEV, PoC-in-GitHub, trickest/cve, Exploit-DB, GitHub Advisory, optional Vulners | Làm giàu một CVE: mô tả, CVSS, EPSS, KEV, affected CPE, PoC/exploit references | Low |
| `advisory_search` | OSV.dev, GitHub Advisory Database | Tra advisory cho thư viện/dependency/ecosystem phát hiện được | Low |
| `web_search` | Search provider cấu hình (Brave/Tavily/Serper/SearXNG) | Research web: CVE mới, vendor advisory, writeup; query sanitized (không gửi hostname/target/secret) | Medium, approval; auto nếu bật `auto_web_research` |
| `web_fetch` | Research allowlist (NVD, cve.org, cisa.gov, first.org, osv.dev, github.com, vendor advisory, security blogs) | Đọc nội dung trang cụ thể, extract text, lưu artifact untrusted | Medium |

### 8.2 CLI tool trong sandbox (image pin, research egress allowlist/offline)

| Tool | Repo / ★ / License | Mục đích làm gì | Ghi chú |
|---|---|---|---|
| vulnx (cựu cvemap) | projectdiscovery/vulnx · 2,778★ · MIT | CLI tra CVE: search/filter, id, analyze, scan package/SBOM; dữ liệu từ SecurityContext API, **không cần API key** | `vulnx_query`, `vulnx_scan`; sandbox + research allowlist; Medium |
| cve-bin-tool | ossf/cve-bin-tool · 1,828★ · GPL-3.0 | Quét binary/component (openssl, libpng, libxml2…) tìm CVE theo version; hỗ trợ SBOM/component list | `cve_bin_scan`; Medium |
| Trivy | aquasecurity/trivy · 40,353★ · Apache-2.0 | Quét vuln/misconfig/secret/SBOM cho container image, filesystem, repo | `trivy_scan`; Medium; chỉ khi scope có artifact tương ứng |
| OSV-Scanner | google/osv-scanner · 11,795★ · Apache-2.0 | Quét dependency/lockfile (npm/pip/go/maven…) theo dữ liệu OSV.dev | `osv_scanner`; Medium |
| Syft + Grype | anchore/syft · 10,071★ · Apache-2.0; anchore/grype · 13,474★ · Apache-2.0 | Syft tạo SBOM; Grype quét CVE từ SBOM/container/filesystem | Optional, thay thế/bổ sung Trivy |
| cve-search | cve-search/cve-search · 2,678★ · AGPL-3.0 | Search engine CVE local tự host (MongoDB/Redis) | Optional nếu cần offline hoàn toàn |
| vulners (NSE) | vulnersCom/nmap-vulners · 3,535★ · Other | NSE script biến service scan thành CVE/CVSS/exploit qua Vulners API | Phase 2 cùng nmap; cần API key (secret broker) |
| vulscan (NSE) | scipag/vulscan · 3,803★ · GPL-3.0 | NSE script đối chiếu service/version với CSV CVE offline | Phase 2 cùng nmap |

### 8.3 Nguồn dữ liệu / feed (không phải tool call)

| Nguồn | Repo / ★ / License | Mục đích |
|---|---|---|
| NVD API 2.0 | nvd.nist.gov (NIST) | API chính thức CVE/CVSS/CPE; 5 req/30s không key, 50 req/30s có key |
| CISA KEV | cisa.gov known exploited vulnerabilities catalog | Danh sách CVE đang bị khai thác thực tế |
| FIRST EPSS | api.first.org/data/v1/epss | Điểm dự đoán xác suất bị khai thác |
| CVE List V5 | CVEProject/cvelistV5 · 3,416★ · theo terms của CVE Program | Cache CVE JSON5 chính thức |
| GitHub Advisory Database | github/advisory-database · 2,597★ · CC-BY-4.0 | Advisory mã nguồn mở/ecosystem |
| OSV.dev | osv.dev | Dữ liệu lỗ hổng open-source ecosystem |
| PoC-in-GitHub | nomi-sec/PoC-in-GitHub · 8,280★ · CC0-1.0 | Tham chiếu PoC có sẵn cho CVE |
| trickest/cve | trickest/cve · 8,304★ · MIT | Tổng hợp CVE + PoC |
| Exploit-DB | exploit-db.com (repo GitHub cũ archived) | Tìm exploit công khai theo CVE/product |

### 8.4 CVE Curator agent & Knowledge Base
- Built-in agent nền `curator` (không thuộc run DAG) chạy theo lịch + manual: lấy CVE mới công bố từ NVD/CVE List/KEV/OSV/GHSA, tìm writeup/PoC (PoC-in-GitHub, trickest/cve, Exploit-DB, allowlist blog/vendor advisory, web_search sanitized), fetch nội dung (untrusted), LLM tóm tắt trích xuất JSON schema, dedupe và lưu SQLite FTS5: metadata CVE + writeup summary + PoC code (chỉ text, không thực thi) + provenance/license.
- Tool cho agent săn bug tra cứu dataset (local, Low auto): `kb_search`, `kb_get`, `kb_tech_lookup`, `kb_recent`, `kb_related`, `kb_poc_get`; KB-first trước khi fallback `cve_fresh`/`web_search`.
