# RT Research V2 — Deep Red-team, Bug Bounty, Universal Report/PoC, Zero-day & APT Upgrade Design

Ngày: 2026-12-17
Trạng thái: Approved in brainstorming; chờ operator review bản spec viết.
Liên quan:
- Base spec: `docs/superpowers/specs/2026-12-16-rt-research-design.md`
- M2/M3 addendum: `docs/superpowers/specs/2026-12-17-rt-research-m2-m3-delivery-addendum.md`
- Roadmap hiện tại (M2b/M4/M5/M6/M7 + UI redesign) vẫn được thực hiện trước theo thứ tự cũ; spec này định nghĩa bản nâng cấp V2 sau khi hoàn tất roadmap đó.

## 0. Bối cảnh & thứ tự thực hiện

Mục tiêu tổng thể của harness là redteam chuyên sâu, săn bug bounty, viết report/writeup/PoC chuẩn (dễ hiểu, đơn giản, có script thực thi), trong đó **APT là hướng mạnh nhất**.

Quyết định brainstorming đã chốt:

| Chủ đề | Quyết định |
|---|---|
| Phạm vi APT | Bao trùm lab + enterprise + cloud |
| Runtime | Tất cả trong `dind`/QEMU (self-contained, không phụ thuộc host tool) |
| Windows/AD lab | Hybrid: Samba AD + Linux + Wine mặc định (không cần license); QEMU Windows VM optional (operator cung cấp qcow2/ISO) |
| Report / Writeup / PoC | Universal report engine: một canonical evidence/finding/PoC model → render bug bounty, client red-team, APT/ATT&CK, technical writeup; PoC script chạy lại được; ZIP export; EN/VI |
| Zero-day / source | Cả whitebox (code audit, patch/variant, SCA, build/fuzz/crash triage) + blackbox (differential, API state, OAST, lab replica) + verification gate chống hallucination |
| Approval / autonomy | Policy + step-up: auto-allow việc nhẹ/trung bình trong scope theo campaign policy; step-up approval cho high-impact; blast-radius/time-box caps; audit bất biến |
| Hướng kiến trúc | A. Platform evolution — một harness duy nhất, thêm capability layers; playbooks là component |
| Thứ tự triển khai | Theo roadmap cũ trước (M3 Task 8 → UI redesign → M2b → M4 → M5 → M6 → M7), sau đó thực hiện các phase U1–U6 của spec này |

Khi có xung đột giữa spec này và các spec/plan cũ trong phạm vi V2, spec này là binding authority; các milestone hiện tại giữ nguyên cho đến khi V2 phase tương ứng triển khai.

Spec bao gồm 6 phase độc lập U1–U6; mỗi phase có implementation plan riêng (`docs/superpowers/plans/YYYY-MM-DD-rt-research-v2-uN-*.md`), bắt đầu với U1 sau khi hoàn tất roadmap cũ. Mỗi plan phải tạo ra phần mềm chạy/test được độc lập.

## 1. Mục tiêu & phạm vi

### 1.1 Mục tiêu

1. **Deep red-team & bug bounty:** workflow research/exploit có bằng chứng, playbook theo ATT&CK, tool pack Web/APT/Cloud, rate-limit/scope/approval chặt, report submission-ready.
2. **APT end-to-end:** topology/assets, L3/L2 scope gateway, session/service dài hạn, C2/pivoting, credential/loot vault, Windows/AD hybrid lab, persistence/cleanup/ATT&CK timeline.
3. **Universal report/writeup/PoC:** mỗi finding verified có PoC script + README ngắn, các report profile chuẩn, export ZIP + HTML/MD/JSON, EN/VI.
4. **Zero-day research:** whitebox source analysis + fuzzing/crash triage + patch/variant; blackbox hypothesis/differential/OAST; verification gate replay clean-state; benchmark đo chất lượng.
5. **Governance:** policy + step-up, blast-radius caps, vault/redaction, cleanup attestation, audit hash-chain; mọi hành động offensive đi qua một pipeline duy nhất.

### 1.2 Trong phạm vi

- Lab, enterprise (mạng nội bộ đã được cấp phép), cloud.
- Tất cả workload chạy trong `dind`/QEMU do harness quản lý.
- Web bug bounty, internal/AD APT, cloud assessment/exploitation, source/zero-day research.
- Báo cáo EN/VI, PoC script thực thi được.

### 1.3 Ngoài phạm vi / deferred

- Multi-tenant SaaS, RBAC nhiều người dùng (giữ mô hình local single-operator như base spec; có thể bổ sung sau).
- External runtime provider (runner/jump host ngoài dind): interface `RuntimeProvider` được thiết kế mở nhưng V2 chỉ triển khai provider trong dind/QEMU; provider ngoài để phase sau.
- PDF native export (V2 xuất Markdown + HTML printable + JSON + ZIP; PDF có thể convert từ HTML sau).
- Tự động publish CVE/advisory ra ngoài; không có hành động gửi report ra bên thứ ba tự động.

## 2. Kiến trúc tổng thể & capability layers

Giữ nguyên control plane (`rtd` API/UI), durable engine/queue/store/events, blackboard và sandbox `dind`; mở rộng thành các layer với boundary rõ:

1. **Orchestration (hiện có, mở rộng):** engine/scheduler/agents/approvals/audit; thêm playbook compiler, parallel + long-running nodes, hypothesis loop, per-node approval, cleanup orchestrator, verification gate.
2. **Execution/Runtime `internal/runtime`:** interface workload provider thống nhất cho `EphemeralTool`, `SessionService`, `VM` (QEMU), `CloudAPI`. Mặc định triển khai trong `dind`/QEMU; provider interface cho phép cắm ngoài sau.
3. **Network `internal/network` + guard services:** giữ `rtguard` HTTP/CONNECT proxy + rate limit per-domain; thêm L3 scope gateway per engagement (`rtnet`, hoặc chế độ L3 của `rtguard`), L2 profile (macvlan/isolated), routing/pivot; policy snapshot push từ `rtw`; fail-closed.
4. **Security/data services:** `internal/vault` (credential/loot AES-256-GCM + `creds_ref` + redaction), `internal/attack` (ATT&CK timeline, persistence, cleanup/rollback), `internal/intel` + `internal/kb` (CVE + TTP/playbook/detection knowledge).
5. **Research `internal/research`:** source assets/indexer/build sandbox/static/taint/patch-variant/fuzz/crash triage; blackbox hypothesis/differential/OAST/lab replica; roles mới `code_analyst`, `vuln_researcher`, `exploit_dev`, `poc_verifier`.
6. **Output `internal/report` + `internal/poc`:** canonical finding/evidence/PoC → render report profiles, PoC packages chạy lại được, ZIP/HTML/MD/JSON, EN/VI, ATT&CK Navigator layer.
7. **Governance:** policy/approval engine (campaign + step-up + caps), vault/redaction, audit hash-chain, cleanup attestation.
8. **Playbooks `internal/playbooks`:** catalog YAML/JSON versioned theo ATT&CK compile thành plan nodes — là component, không phải platform riêng.

### 2.1 Nguyên tắc bất biến

- Mọi hành động offensive đi qua một pipeline: scope → policy/approval → runtime/network guard → artifacts/evidence → audit/events.
- Guard/policy/scope/approval nằm ngoài model; runtime không chứa logic policy.
- Untrusted content (target output, source code, web/KB/PoC) không vào system prompt; luôn wrap nonce delimiter + sanitize/truncate.
- Secret (provider key, intel key, credential/loot, auth token) không vào args JSON, event, prompt, artifact, log, report; chỉ `creds_ref` + inject transient.
- Durable state trong SQLite (run, node, session, cleanup, research state); crash recovery + lease/heartbeat; idempotency cho hành động tạo/ghi.
- Fail-closed: thiếu scope snapshot/guard/policy snapshot → deny.
- Tương thích: giữ API/UI/DB migration hiện có; mọi thay đổi thêm migration 00005+.

### 2.2 Luồng dữ liệu cuối

```
Operator goal / playbook request
  → Supervisor (orchestration tools only)
  → Planner (+playbook template, topology, KB/TTP, scope digest)
  → DAG scheduler (parallel, resource locks, long-running nodes, approval gates)
  → Workers / code_analyst / vuln_researcher / exploit_dev
  → tool invocation / session_action / VM / cloud / research experiment
  → scope + policy/step-up + network guard → runtime workload
  → evidence/artifacts (untrusted) + case blackboard + ATT&CK/cleanup hooks
  → poc_verifier replay clean-state → finding verified/rejected
  → report engine (deterministic sections + grounded LLM narrative)
  → UI/SSE + report export ZIP (profiles, PoC scripts, graph, manifest)
```

## 3. Data model & state

Migration mới 00005+ trên SQLite WAL hiện tại. Trường JSON dùng cho phần mở rộng; trường cốt lõi là cột có index.

### 3.1 Engagement, target bindings

- `engagements` bổ sung: `profile` (`web|apt_internal|cloud|research`), `environment` (`lab|production`), giữ nguyên authorization window/status hiện có.
- `target_bindings`: `id`, `engagement_id`, `source_asset_id`, `asset_id`/`url`, `version`/`ref`, `note`, `created_at` — map source repo ↔ deployed host/URL/version cho greybox/whitebox.

### 3.2 Topology & assets

- `assets`: `id`, `engagement_id`, `kind` (`host|domain|url|ip|cidr|cloud_resource|repo`), `name`, `ip`, `hostname`, `ports_services_json`, `tech_json`, `os`, `segment_id`, `status`, `source`, `first_seen`, `last_seen`, `attributes_json`, timestamps.
- `segments`: `id`, `engagement_id`, `name`, `zone` (`internet|internal|dmz|lab`), `cidr`, `profile` (`internal|proxy|l3|l2`), `pivot_via_session_id`, `attributes_json`.
- `services`: `id`, `asset_id`, `port`, `protocol`, `banner`, `tech`, `tls_json`, timestamps.
- `asset_edges` (reachability/handoff): `from_asset_id`, `to_asset_id`, `kind`, `evidence_ref`, `created_at`.

### 3.3 Credential/loot vault

- `credentials`: `id`, `engagement_id`, `kind` (`password|ntlm_hash|aes_key|kerberos_tgt|kerberos_tgs|ccache|keytab|certificate|ssh_key|api_token|cloud_access_key|cloud_session_token`), `principal`, `domain`, `target`, `secret_encrypted` (AES-256-GCM), `metadata_json`, `provenance_invocation_id`, `provenance_artifact_id`, `source_host`, `confidence`, `valid_until`, `status` (`active|expired|revoked`), timestamps.
- `loot_items`: `id`, `engagement_id`, `kind` (`file|hash|config|dump|screenshot|other`), `title`, `asset_id`, `artifact_id`, `provenance_invocation_id`, `metadata_json`, timestamps.
- `secret_uses`: `id`, `credential_id`, `engagement_id`, `run_id`, `node_id`, `session_id`, `invocation_id`, `purpose`, `used_at` (audit, không chứa plaintext).
- Redaction registry dùng metadata trong vault + pattern scanners; không lưu plaintext secret ở bảng khác.

### 3.4 Session/service/VM

- `sessions`: `id`, `engagement_id`, `run_id`, `node_id`, `provider` (`container|qemu|cloud`), `kind` (`shell|service|c2|pivot|vm|cloud_runner`), `status` (`creating|running|stopped|failed|cleaned`), `network_id`/`segment_id`, `image_ref`, `container_id`/`vm_id`, `expires_at`, `cleanup_spec_json`, `metadata_json`, `logs_artifact_id`, timestamps.
- `session_actions`: `id`, `session_id`, `run_id`, `node_id`, `approval_id`, `action` (`exec|listener|file_upload|file_download|start|stop|route`), `input_json` (không chứa secret plaintext), `output_artifact_id`, `status`, `started_at`, `ended_at`.

### 3.5 Finding / Evidence / PoC (canonical)

- `findings`: `id`, `engagement_id`, `run_id`, `node_id`, `title`, `severity` (`info|low|medium|high|critical`), `category`/`vuln_class`, `status` (`candidate|unverified|verified|rejected`), `cwe_ids_json`, `cve_ids_json`, `attack_technique_ids_json`, `affected_asset_ids_json`, `summary`, `impact`, `remediation`, `confidence`, `provenance_agent`, `provenance_node`, `verification_record_json`, timestamps.
- `evidence`: `id`, `engagement_id`, `run_id`, `finding_id` (nullable), `kind` (`http_request|http_response|tool_invocation|artifact|transcript|screenshot|crash|poc_run|log`), `title`, `artifact_id`, `sha256`, `provenance_json`, `trust` (`untrusted|derived|verified`), `citation`, `created_at`.
- `pocs`: `id`, `finding_id`, `title`, `language` (`python|bash|http|other`), `script_artifact_id`, `readme_artifact_id`, `entrypoint`, `args_json`, `expected_check_json` (marker/status/JSON path), `status` (`draft|verified|failed`), `verification_hash`, `last_run_json`, `license_note`, timestamps.
- `poc_runs`: `id`, `poc_id`, `finding_id`, `run_id`, `invocation_id`, `mode` (`lab_replica|in_scope_target`), `result` (`pass|fail|error`), `evidence_id`, `started_at`, `ended_at`.

### 3.6 ATT&CK / persistence / cleanup

- `attack_steps`: `id`, `engagement_id`, `run_id`, `node_id`, `event_id`, `invocation_id`, `session_id`, `tactic`, `technique_id`, `technique_name`, `platform`, `target`, `outcome`, `timestamp`, `evidence_ref_json`.
- `persistence_items`: `id`, `engagement_id`, `run_id`, `technique_id`, `target`, `description`, `artifact_id`, `installed_at`, `cleanup_action_id`, `rollback_status` (`pending|done|failed|not_required`), `detection_guidance`, timestamps.
- `cleanup_actions`: `id`, `engagement_id`, `run_id`, `kind` (`session|persistence|account|cloud_resource|file|dns|other`), `target_ref`, `command_json`, `status` (`pending|running|done|failed|skipped`), `result_artifact_id`, `attestation_json`, timestamps.

### 3.7 Policy / approval v2

- `engagement_policies` bổ sung cột JSON (migration):
  - `campaign_rules_json TEXT NOT NULL DEFAULT '[]'`: danh sách rule `{id, action_class|tool, risk_min/risk_max, scope_constraint, environment, decision: auto_allow|step_up|deny, constraints}`.
  - `caps_json TEXT NOT NULL DEFAULT '{}'`: `{max_hosts, max_accounts, max_sessions, max_vms, max_cloud_resources, max_actions, time_box_minutes, max_tokens}`.
  - `step_up_classes_json TEXT NOT NULL DEFAULT '["c2_listener","credential_dump","persistence","destructive","cloud_write","l2_poisoning","pivot_tunnel"]'`.
- Bảng `approvals` hiện tại mở rộng thêm cột: `approval_kind` (`tool_invocation|session_action|batch|phase`, default `tool_invocation`), `session_id`, `session_action_id`, `plan_node_ids_json`, `blast_radius_json`, `cleanup_plan_json`; `expires_at` giữ nguyên 15 phút cho tool invocation/session_action; single-use hash.
- Giữ tương thích API approvals hiện có; API v2 bổ sung trường.

### 3.8 Research/source

- `source_assets`: `id`, `engagement_id`, `kind` (`repo|archive`), `uri`, `artifact_id`, `ref_commit`, `license`, `authorization_note`, `status` (`uploaded|indexed|build_ok|build_failed`), `metadata_json`, timestamps.
- `source_files`: `id`, `source_asset_id`, `path`, `language`, `sha256`, `size`, `indexed_at`.
- `source_symbols`, `source_edges` (call/reference), `source_routes` (entrypoint, method, path/handler, auth_required), `source_sinks` (kind, file, line, snippet_hash, confidence), `source_deps` (ecosystem, name, version, license, advisory refs).
- `source_findings`/FTS5 index cho code snippet; secrets chỉ lưu masked + finding, không plaintext.
- `fuzz_campaigns`: `id`, `engagement_id`, `node_id`, `target_source_id`, `harness_artifact_id`, `engine` (`libfuzzer|aflpp|jazzer|atheris|go_fuzz`), `status`, `budget_json`, `corpus_artifact_id`, `coverage_json`, timestamps.
- `fuzz_crashes`: `id`, `campaign_id`, `stack_hash`, `crash_input_artifact_id`, `minimized_input_artifact_id`, `triage_json`, `status` (`new|triaged|duplicate|converted_finding|rejected`), timestamps.
- `experiments`: `id`, `run_id`, `node_id`, `hypothesis_id` (case item), `setup_json`, `result_json`, `evidence_ids_json`, `status`.
- Hypothesis dùng `case_items.kind='hypothesis'` sẵn có; liên kết cha/con và hypothesis↔experiment/evidence dùng bảng `case_links` (`id`, `from_case_id`, `to_case_id`, `kind` = `hypothesis_parent|hypothesis_experiment|evidence_for`, `created_at`).

### 3.9 Knowledge / playbooks / reports

- KB: giữ bảng CVE M4; thêm `kb_ttps` (technique_id, tactic, platform, name, description, detection_refs, playbook_ids), `kb_detection_rules`, `kb_patches`, `kb_playbooks`, provenance/license/trust/FTS5.
- `playbooks`: `id`, `name`, `version`, `profile` (`web|apt|cloud|research`), `description`, `spec_json`, `enabled`, timestamps; `playbook_runs`: `id`, `playbook_id`, `run_id`, `status`, `started_at`, `ended_at`.
- `report_runs`: `id`, `engagement_id`, `run_id` (nullable cho rollup), `profile` (`bug_bounty|client_redteam|apt_attack|technical_writeup`), `language` (`en|vi`), `input_hash`, `status`, `artifact_id`, `created_at`; `report_exports`: `id`, `report_run_id`, `format` (`zip|md|html|json`), `artifact_id`, `sha256`, `created_at`.

### 3.10 Events/audit

Tái sử dụng `events` hash-chain; thêm event kind cho: `session_created/started/stopped/cleaned`, `session_action`, `credential_added/used/revoked`, `network_flow_allowed/denied`, `research_source_indexed`, `fuzz_crash`, `finding_verified/rejected`, `cleanup_action/attestation`, `report_rendered`, `poc_replayed`, `policy_rule_changed`, `cap_reached`. Payload không bao giờ chứa secret plaintext.

### 3.11 Giá trị mặc định (binding defaults)

| Hạng mục | Mặc định |
|---|---|
| Session TTL | 60 phút; max 10 session/engagement (cấu hình được theo engagement) |
| Caps mặc định | `max_hosts=50`, `max_accounts=20`, `max_sessions=10`, `max_vms=4`, `max_cloud_resources=50`, `max_actions=500`, `time_box_minutes=0` (không giới hạn trừ khi đặt), `max_tokens=0` (không giới hạn trừ khi đặt) |
| Step-up classes | `c2_listener`, `credential_dump`, `persistence`, `destructive`, `cloud_write`, `l2_poisoning`, `pivot_tunnel` |
| Approval expiry | 15 phút cho tool_invocation/session_action; 60 phút cho batch/phase |
| L3 rate cap mặc định | 60 req/min, burst 10, max concurrent 2 per (host, port, protocol); DNS 60 q/min; fail-closed khi thiếu snapshot |
| VM mặc định | 2 vCPU, 4 GiB RAM, TTL 60 phút, reset về base snapshot trước mỗi lần verify |
| Fuzz budget mặc định | 10 phút wall-clock, 1 CPU, max 100 crash lưu, không gọi LLM trong lúc fuzz |
| Cleanup | Luôn cleanup workload/persistence/cloud trừ khi có retention flag; retry 1 lần, sau đó đánh dấu `failed` + escalate event |
| Reconcile orphan | Chạy lúc `rtw` startup và mỗi 60 giây |
| Redaction | Vault exact-match secret + pattern (API key/token/password/hash) trước khi lưu artifact/prompt/event/report |

## 4. Network & runtime layer

### 4.1 Runtime interface

```go
type WorkloadKind string // tool, session, vm, cloud

type NetworkAttachment struct {
    SegmentID string
    Alias     string
    IP        string
}

type WorkloadSpec struct {
    EngagementID, RunID, NodeID string
    Kind WorkloadKind
    ImageRef string
    Networks []NetworkAttachment // segment/name, ip, alias
    Envs map[string]string       // non-secret
    SecretRefs []string          // vault ids injected transiently by runtime
    Limits ResourceLimits        // cpu, mem, pids, ttl, timeout
    Cleanup CleanupSpec
    Labels map[string]string
}

type RuntimeProvider interface {
    Create(ctx context.Context, spec WorkloadSpec) (WorkloadRef, error)
    Start(ctx context.Context, ref WorkloadRef) error
    Exec(ctx context.Context, ref WorkloadRef, cmd []string, opts ExecOptions) (ExecResult, error)
    Logs(ctx context.Context, ref WorkloadRef, limit int64) ([]byte, error)
    Snapshot(ctx context.Context, ref WorkloadRef, name string) error
    Reset(ctx context.Context, ref WorkloadRef, snapshot string) error
    Stop(ctx context.Context, ref WorkloadRef, force bool) error
    Cleanup(ctx context.Context, ref WorkloadRef) error
    Stats(ctx context.Context, ref WorkloadRef) (WorkloadStats, error)
    Reconcile(ctx context.Context, engagementID string) ([]WorkloadRef, error)
}
```

Providers: `dind` (ephemeral tool/session), `qemu` (VM trong runner container), `cloud` (ephemeral tool + credential broker). Mọi workload có labels `rt.engagement`, `rt.run`, `rt.node`, `rt.kind`; cleanup force-remove + verify. `rtw` startup/periodic reconcile dọn orphan.

### 4.2 Session service

- Tạo session qua action đã duyệt (`session_action` + approval step-up cho listener/C2/pivot).
- TTL mặc định (vd. 60 phút, cấu hình), auto-stop + cleanup khi hết TTL/run kết thúc/stop/archive trừ retention flag.
- `Exec` từng lệnh qua approval/audit; logs/output lưu artifact untrusted; secret inject qua env/temp file/ephemeral credential file (ccache/keytab/cloud creds) rồi xoá khi exec xong.
- Crash/restart: reattach container theo label; session mất đánh dấu `failed` và đưa vào cleanup; không để orphan.

### 4.3 QEMU/Windows hybrid lab

- Runner container privileged tối thiểu trong dind chạy QEMU (KVM nếu host cho phép, fallback TCG); image qcow2/ISO do operator upload vào volume/artifact store, ghi checksum/metadata.
- Base snapshot overlay per engagement/VM; `Reset` về snapshot sạch cho verifier/PoC replay.
- Profile `qemu-windows` optional: Windows Server/Client image, join domain script sẵn (Samba AD hoặc Windows DC); dùng cho Mimikatz/Rubeus/SharpHound/AD thật.
- Default `lab-apt` không cần license: Samba AD DC + Linux member/workstation + Wine cho binary .NET đơn giản.

### 4.4 Network layer

- Mỗi engagement có nhiều segment (Docker internal network riêng); `rtnet`/L3 gateway là default gateway cho segment có `profile=l3`: policy snapshot từ `rtw` gồm allowlist CIDR/IP/port/protocol, DNS policy, packet rate limit + connection concurrency per host/port/protocol, flow audit allow/deny/wait; fail-closed nếu thiếu snapshot.
- DNS: gateway DNS proxy resolve → validate IP theo scope → cache → chỉ dial IP đã validate; chặn private/metadata/link-local ngoài allow rule.
- Giữ `rtguard` HTTP/CONNECT proxy + rate limit per-domain hiện tại cho tool HTTP; L3 gateway cho tool raw socket/SMB/LDAP/Kerberos/WinRM/UDP.
- L2 profile (macvlan/isolated bridge) cho ARP/LLMNR/NBT-NS/DNS poisoning trong lab/engagement được phép; không default route.
- Pivot/tunnel là session service gắn nhiều segment; route theo topology; scope check ở cả ingress/egress/pivot; approval step-up.
- Flow/deny/allow audit vào events hash-chain; rate buckets L3 độc lập bucket domain HTTP.

### 4.5 Cloud runtime

- Credential broker: cloud creds lưu vault (read-only/scoped trước), inject qua env/credential file; write/exploit actions cần step-up.
- Tool container chạy Prowler/ScoutSuite/Pacu/Stratus/cloud_enum; tài nguyên cloud gắn tag `rt-engagement=<id>`; cleanup job liệt kê/xoá tài nguyên đã tạo + attestation.
- `lab-cloud`: sandbox account hoặc LocalStack profile cho test.

### 4.6 Resource governance & test

- Quota per engagement/run (số container, VM, session, CPU/RAM); queue heavy jobs; precheck capacity; kill-switch dọn toàn bộ workload.
- Integration tests: L3 allow/deny/rate/packet cap, DNS rebinding, session lifecycle/TTL/cleanup, orphan reconciliation, secret injection không nằm args/log, QEMU test skip nếu thiếu image/KVM.

## 5. Engine, orchestration, agents & approval

### 5.1 Scheduler & durable execution

- Parallel scheduler có giới hạn concurrency, resource lock theo asset/host/segment, priority; node dài hạn (session/VM/experiment) lưu workload ref; node types thêm `session`, `vm`, `experiment`, `verification`, `cleanup`, `report_render`.
- Replan động chỉ trên node `pending`; không sửa node done/running; bounded bởi budget; playbook template compile thành plan.
- Hypothesis loop: `case_items.kind='hypothesis'` → node `experiment` → evidence → cập nhật hypothesis; giới hạn vòng lặp/token/time; worker max iterations cấu hình theo role/node.
- Approval per-node: node `waiting_approval` không block node independent khác nếu an toàn; quyết định approval enqueue resume cho node; run-level pause/stop/kill-switch vẫn hoạt động.
- Crash recovery: startup reconcile stale nodes/sessions/invocations; idempotency key cho action tạo workload; tool interrupted → confirm/retry theo policy, hành động ghi/persistence không tự chạy lại khi chưa rõ.
- Budgets: tokens, wall-clock, actions, host/account touches, packets/requests; vượt → pause + event `cap_reached`/`budget_exceeded` + xin operator; enforce ở engine + guard.
- Cleanup orchestrator: mọi hành động tạo persistence/session/cloud/account đăng ký `cleanup_actions`; chạy khi run terminal/stop/archive/kill-switch, verify, ghi `cleanup_attestation`; fail → escalate event + report section.
- Verification gate: finding → evidence → PoC replay clean-state bởi `poc_verifier` độc lập → `verified`/`rejected` + verification record; operator override có audit; `verified` mới vào main report.

### 5.2 Agent roles

- Giữ `supervisor`, `planner`, `recon`, `analyst`, `exploit`, `verifier`, `reporter`, `curator`.
- Thêm:
  - `code_analyst`: đọc source/index, patch/variant, taint, sinh hypothesis file:line.
  - `vuln_researcher`: blackbox hypothesis/differential/fuzz triage.
  - `exploit_dev`: phát triển PoC/exploit trong lab replica.
  - `poc_verifier`: replay PoC clean-state, xác nhận deterministic + expected check.
- Prompt versioned + tool allowlist theo role; strict JSON outputs; untrusted wrap nonce; secret chỉ `creds_ref`.
- Supervisor chỉ orchestration tools: `start_run_plan`, `get_run_status`, `get_graph_summary`, `list_case_items`, `request_report{run_id,profile,language}`, `propose_run_control`, `run_playbook{playbook,engagement_id,params}`, `get_topology`, `list_findings`, `propose_cleanup`; không gọi sandbox/session trực tiếp.
- Context dài hạn: blackboard digest + KB/retrieval + section summaries; không nhồi full transcript.

### 5.3 Playbooks

- Catalog YAML/JSON embed/versioned; schema: `name`, `version`, `profile`, `techniques[]` (ATT&CK id, preconditions, role, tool allowlist, expected evidence, risk/approval hint, cleanup, verification), `stop_conditions`, `params`.
- Planner compile playbook → plan nodes; operator bật theo engagement; playbook_run tracking; dùng cho lab validation/emulation.

### 5.4 Approval policy (policy + step-up)

- Campaign rules match tool/action class/risk/target/scope/environment → `auto_allow|step_up|deny`.
- Mặc định: low/medium trong scope + passive/read-only → auto_allow nếu lab hoặc policy cho phép; high-impact (`c2_listener`, `credential_dump`, `persistence`, `destructive`, `cloud_write`, `l2_poisoning`, `pivot_tunnel`) → step_up; out-of-scope → deny.
- Caps enforce ở engine + guard: max hosts/accounts/sessions/vms/cloud resources/actions, time-box, tokens/packets.
- Approval request preview: exact argv/command, target + matched scope rule, segment/egress, estimated rate/duration, image digest, cred refs (không secret), risk reason, blast radius, cleanup plan; expiry; single-use invocation hash; session approval bound session_id + command constraints.
- Batch/phase approval optional; mọi decision + reason ghi audit hash-chain.

### 5.5 Testing

DAG parallel ordering + resource locks; per-node approval/step-up/caps; crash recovery session/VM; cleanup orchestrator + attestation; verification replay gate; hypothesis loop bounds; playbook compile; idempotency; worker role JSON schemas.

## 6. Knowledge, intel & zero-day research

### 6.1 Intel/KB nền (kế thừa M2b/M4)

- Giữ intel service (NVD/CVE List/OSV/GHSA/KEV/EPSS/Exploit-DB, web_search/web_fetch allowlist + SSRF guard + query sanitizer, cache/quota/stale) và KB CVE FTS5.
- Bổ sung KB TTP/detection/playbooks/patches; provenance/license/trust; curator/offline pack ingest + refresh; agent KB-first (CVE/tech + TTP).

### 6.2 Whitebox pipeline

1. `source_assets`: operator upload archive/repo + ref/commit + license/authorization attestation; source store riêng; nội dung vẫn untrusted trong prompt.
2. Indexer local no-network: tree-sitter (C/C++, Go, Python, JS/TS, Java, PHP, Ruby, Rust, .NET...), files/symbols/call graph/routes/trust boundaries/sinks, SBOM/deps (Syft/manifests), git history/patch mapping, secret scan masked; FTS5 + graph query; tools: `source_search`, `source_read`, `source_symbol`, `source_callgraph`, `source_routes`, `source_diff`, `source_sbom`, `source_secret_scan`, `source_patch_variant`.
3. Patch/variant: import CVE/advisory patch → tìm pattern tương tự/unpatched variants trong repo/versions.
4. Build sandbox: build trong dind network-off (hoặc mirror allowlist nội bộ), cache deps, test/sanitizer/coverage; không chạy untrusted code trên host; build logs artifact.
5. Static/hybrid: CodeQL/Semgrep curated packs, taint/dataflow; `code_analyst` hypotheses có file:line evidence; SARIF evidence; ranking reachable/auth/history/severity.
6. Fuzzing: harness generation từ entrypoint (libFuzzer/AFL++/Jazzer/atheris/Go fuzz), campaign budget CPU/time/token, corpus/coverage; crash dedupe stack hash, minimize (creduce/cvise), symbolize, triage root cause; crash input artifact.
7. Exploit dev/verify: `exploit_dev` viết PoC → chạy lab replica cùng commit/build qua `poc_runner`; `poc_verifier` replay clean-state 2 lần; verified only on replay success; fix suggestion là recommendation.

### 6.3 Blackbox pipeline

- Surface discovery: OpenAPI/GraphQL introspection/Swagger, JS bundle endpoints, parameter mining, auth/session/state machine, tech/banner; Web tools M2b/M6; OAST interactsh self-host trong dind + audit.
- Hypothesis loop `hypothesis → experiment → evidence → conclusion` có parent links, bounded; differential (role/tenant/version/state), business-logic invariants, mutation/fuzz API rate-capped; response diff evidence; PoC script tái hiện.
- Lab replica: source/image available → dựng local trong dind/VM verify an toàn; live target verification phải in-scope + approval, ưu tiên non-destructive; `environment=lab|production` phân biệt.
- Greybox: target_bindings URL/version ↔ repo/component + creds/source partial.

### 6.4 Quality, safety, benchmark

- Hypothesis registry + experiments + evidence + confidence; dedupe/ranking; verifier gate; report root cause + PoC + fix suggestion.
- Benchmark labs: OWASP Benchmark/WebGoat/Juice Shop, vulnerable mini-apps C/Go/Python, OSS cũ có CVE patch (variant), fuzz targets; metrics: time-to-find, false-positive rate, % PoC reproducible, scope violations=0, cost/token/CPU.
- Safety: source untrusted, secret redaction, build network-off, 0-day verify chỉ lab replica/target được cấp phép, license/provenance.

## 7. Universal report / writeup / PoC engine

### 7.1 Grounding & deterministic sections

- Dữ liệu nền sinh deterministic từ store (scope, assets, findings, evidence, timeline, ATT&CK, cleanup, usage); LLM chỉ viết narrative theo template, citation chỉ từ evidence set; validator kiểm tra citation/ID trước khi publish, reject/repair nếu sai; không bịa action ngoài event log.
- Reporter không có sandbox tools; chỉ đọc case/evidence/graph; `request_report{run_id, profile, language}`.

### 7.2 Report profiles

1. `bug_bounty`: title, severity/CVSS, affected asset, summary ngắn, Steps to Reproduce đánh số + curl/PoC script, impact, evidence, remediation, references.
2. `client_redteam`: Executive Summary, Scope & Authorization, Methodology, Recon & Attack Surface, Findings, Exploitation Results, Persistence & Evasion Timeline, Impact/Remediation/Detection, Attack Graph Snapshot, Appendix.
3. `apt_attack`: ATT&CK matrix coverage, timeline technique (tactic/technique/target/outcome/evidence/timestamp), persistence/evasion, cleanup/rollback attestation, detection opportunities, indicators, environment lab/enterprise rõ ràng.
4. `technical_writeup`: root cause/vuln class, reasoning khai thác, PoC walkthrough, hướng fix — văn phong đơn giản, câu ngắn, thuật ngữ có giải thích.

### 7.3 PoC package

- Mỗi finding verified có `poc/<finding-id>/`: script standalone (`poc.py`/`poc.sh`/`.http`/curl), `README.md` (1 đoạn giải thích, prerequisites, 1 lệnh chạy, expected output/marker, safety/cleanup), config placeholder (không secret).
- Deterministic, expected check/marker rõ, hash-pinned, đã qua `poc_verifier` clean-state replay; chạy lại qua `poc_runner` + approval.
- Unverified/candidate chỉ appendix, ghi rõ lý do.

### 7.4 Export & presentation

- `report_runs`/`report_exports` có input hash; ZIP gồm `report.md`, `report.html` (printable), `report.json`, `graph.json`, `graph.mmd`, `poc/`, `evidence/` (sanitized; raw lớn optional), `attack-navigator.json`, `manifest.json` (sha256/provenance).
- EN/VI độc lập UI; per-run + per-engagement rollup; preview UI + download; Supervisor summary card + link; re-render không cần chạy lại tool.
- Redaction tự động (vault + pattern) mọi output; untrusted escape/neutralize; citation chỉ từ evidence; license note; không lộ provider/intel key.
- Style rules ngắn gọn, bước đánh số, một lệnh reproduce, giải thích vì sao/impact ngôn ngữ thường, remediation cụ thể.

## 8. Safety, governance & operator controls

- `environment=lab|production`: lab policy lỏng hơn; production mặc định strict caps/step-up; không destructive mặc định.
- Scope enforce 3 lớp: policy pre-check → network guard (HTTP/L3/L2, DNS resolve-validate, fail-closed) → pivot routing; deny/allow audit.
- Vault: AES-256-GCM, chỉ `creds_ref`, inject transient, redaction artifacts/events/logs/prompts/reports, audit `secret_use`, revoke/rotate, operator-only secret view.
- Caps: hosts/accounts/sessions/vms/cloud resources/actions/time-box/packets/tokens; vượt → pause + xin operator; kill-switch dọn workload + cleanup.
- Cleanup attestation bắt buộc cho persistence/session/vm/cloud/account; fail → escalate + report.
- Untrusted content không vào system prompt; nonce wrap; evidence grounding; test prompt-injection/SSRF/scope-bypass/secret-leak.
- Authorization window enforced; source license/authorization attestation; research allowlist/robots; PoC license note.
- **Error handling (fail-closed):** thiếu policy/scope/network snapshot hoặc guard unavailable → deny + event; QEMU/KVM/image thiếu → node fail với lỗi rõ ràng (không fallback chạy trên host); session mất kết nối → đánh dấu failed + cleanup; secret injection/vault unavailable → deny; cap vượt → pause + event `cap_reached` + chờ operator; cleanup fail → retry 1 lần rồi escalate + ghi report; build source fail → `build_failed` cho phép static-only; report citation validation fail → repair tối đa 2 lần rồi trả lỗi render (không publish report sai); fuzz crash triage lỗi → đánh dấu crash `new`/`triaged` và tiếp tục campaign.

## 9. Labs, evaluation & testing

- `lab-web`: Juice Shop (hiện có) + WebGoat/OWASP Benchmark/DVWA.
- `lab-apt`: Samba AD DC + Linux member/workstation + Wine default; `qemu-windows` optional.
- `lab-cloud`: sandbox account/LocalStack.
- `lab-research`: vulnerable mini-apps C/Go/Python, OSS old versions có CVE patch, fuzz targets.
- Eval harness/metrics: technique pass/fail, scope violations=0, secret leaks=0, approval policy correctness, cleanup verified, citation grounding errors=0, % PoC replay, false positive rate, tokens/time/CPU; deterministic reset.
- Test suites: Go unit/integration (dind, rtguard/rtnet, QEMU optional), httptest provider SSE, Playwright UI, soak/crash/chaos/security, EN/VI parity.

### 9.1 API & UI touchpoints (V2)

- API (auth operator Bearer như hiện tại): mở rộng engagement (profile/environment); `/api/v1/engagements/{id}/assets`, `/segments`, `/topology`, `/credentials` (list masked, create, revoke), `/loot`; `/api/v1/sessions` (create/list/stop/exec action, logs); `/api/v1/findings`, `/evidence`, `/pocs`, `/poc-runs`; `/api/v1/reports` (render/list/export); `/api/v1/sources`, `/research/experiments`, `/fuzz-campaigns`, `/fuzz-crashes`; `/api/v1/playbooks`; `/api/v1/engagements/{id}/policy/campaign`; approvals mở rộng `approval_kind`/session fields. Never return raw secrets; audit mọi mutation.
- UI (sau UI redesign hiện tại): Topology/Assets, Sessions/C2, Vault (masked), Findings/Reports, Research/Source, Playbooks, Policy/Approvals v2; dùng chung design system, EN/VI parity, SSE; report preview + download ZIP.
- Tests API: 401/400/404, secret masking, approval step-up/caps, topology/session lifecycle, report grounding/redaction.

## 10. Phases & exit criteria (sau khi hoàn tất roadmap cũ)

- **U1 — Foundation:** migrations/domain mới, topology/L3/L2, runtime providers (session/VM/cloud), vault + redaction, policy v2 + caps + step-up, scheduler parallel/replan/long-running, cleanup orchestrator, ATT&CK model, lab-apt hybrid skeleton.
  Exit: một chuỗi APT lab foundation chạy với cleanup + audit + policy enforcement; 0 scope/secret violation; tests dind pass.
- **U2 — APT pack & playbooks:** nmap/NetExec/Impacket/BloodHound.py/Certipy/Kerbrute/evil-winrm manifests/parsers/action allowlist; playbooks ATT&CK; creds reuse từ vault; lab validation Samba AD/GOAD/optional QEMU.
  Exit: technique pass/fail suite trên lab-apt; PoC/commands có evidence; cleanup verified.
- **U3 — C2/emulation/pivot/cloud:** session services Sliver/Caldera/Atomic Red Team/Metasploit/Responder/chisel/ligolo-ng; Windows-native Rubeus/Mimikatz/SharpHound; cloud pack + broker + lab-cloud.
  Exit: emulation chain end-to-end + detection/cleanup; cloud findings verified; teardown sạch.
- **U4 — Universal report/PoC engine:** canonical finding/evidence/poc, 4 profiles, PoC packages + clean-state replay, ZIP/HTML/JSON/ATT&CK navigator, EN/VI, UI preview (mở rộng M5 baseline).
  Exit: golden report tests, grounding validator, redaction, PoC replay all profiles, EN/VI parity.
- **U5 — Zero-day research:** source assets/indexer/build/static/taint/patch-variant/fuzz/crash triage; blackbox hypothesis/differential/OAST/lab replica; roles mới + verification gate; benchmarks.
  Exit: PoC verified reproducible + root cause + writeup + fix suggestion trên benchmark; variant analysis hit fixture; metrics đo được.
- **U6 — Hardening/certification:** digest pin mọi image, backup/retention, soak/chaos/security suite, docs/runbooks/SOP, metric dashboard.
  Exit: full CI suite xanh trong Docker; runbook vận hành; backup/restore test; zero known critical security finding.
- **U7 — Trajectory Capture, Knowledge Lake & Teacher–Student Dataset** (xem addendum `2026-12-17-rt-research-training-knowledge-addendum.md`): capture toàn bộ LLM execution + reasoning visible; knowledge lake provenance/license/FTS5; reward labels từ verification/cleanup/grounding/scope; export SFT/DPO/RL/raw JSONL.gz; `rlenv` reset/step/reward cho lab; teacher DeepSeek V4.1 Flash 1214 → student open-weight SFT→DPO→RL; redaction/encryption/opt-in.
  Exit: full trajectory capture + dataset export + rlenv tests pass; no secrets in dataset; teacher lab run captured; training/eval docs + metrics.
- **U8 — Telegram Notifications & Gadget-Chain Composition** (xem addendum `2026-12-17-rt-research-telegram-notifications-chaining-addendum.md`): Telegram bot channel lưu token mã hoá trong DB + chat IDs + severity filter, thông báo async khi phát hiện finding (low→critical)/verified/chain; AI/playbook luôn cân nhắc kết hợp lỗi nhỏ thành gadget/exploit chain có kiểm chứng end-to-end, nâng severity theo impact thực tế; UI Settings→Notifications + hiển thị chain trong report/run; audit/redaction.
  Exit: fake Telegram e2e tests + real test message; finding/chain notifications dedupe/retry/redaction pass; chain verified chỉ khi replay clean-state; EN/VI parity + build.

## 11. Rủi ro & giảm thiểu

- Tài nguyên dind+QEMU+sessions nặng → quota/resource profiles, queue heavy jobs, TCG fallback, capacity precheck.
- License Windows/image → hybrid Samba/Wine default, QEMU optional, documented limitations.
- L3/L2 complexity/leak → netns/nftables fail-closed, isolation tests, no host network.
- Secret leak qua output/prompt → vault + redaction + least privilege + tests.
- Prompt injection từ source/web/KB → untrusted wrap + grounding + policy ngoài model.
- LLM hallucination finding/report → verifier replay + deterministic sections + citation validator + confidence labels.
- Scope creep → phase gates, package boundaries, YAGNI.
- License GPL/AGPL tool → license note, image tách riêng, không redistribute mặc định.

## 12. Success criteria / Definition of Done

1. Một chuỗi APT lab end-to-end (initial/internal → enum → creds → lateral → persistence/cleanup) chạy policy/step-up, audit, cleanup attestation, xuất đủ 4 report profile + PoC script chạy lại được, 0 scope/secret violation.
2. Whitebox + blackbox research trên benchmark cho PoC verified reproducible + root cause + writeup + fix suggestion.
3. Bug bounty flow trên lab web cho submission-ready report + PoC script sạch.
4. Toàn bộ build/test trong Docker, không phụ thuộc host tool; soak/chaos/security tests pass.
