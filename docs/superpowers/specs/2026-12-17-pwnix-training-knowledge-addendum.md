# Pwnix — Trajectory Capture, Knowledge Lake & Teacher–Student Training Addendum

Ngày: 2026-12-17
Trạng thái: Active binding addendum cho `docs/superpowers/specs/2026-12-17-pwnix-v2-apt-research-upgrade-design.md` (V2).
Mục tiêu: lưu toàn bộ dữ liệu thực thi của LLM/harness (teacher) làm knowledge lake + dataset chất lượng cao để huấn luyện một mô hình AI agent chuyên dụng cyber (student) dùng đúng tool-calling format của harness, qua pipeline SFT → DPO → RL với reward kiểm chứng được.

## 1. Quyết định chốt

| Chủ đề | Quyết định |
|---|---|
| Teacher | DeepSeek V4.1 Flash 1214 (`openai_chat` provider profile lưu mã hoá trong SQLite DB, model id `cmd/deepseek/deepseek-v4.1-flash`) |
| Dữ liệu cần lưu | Toàn bộ LLM execution quan sát được (request/system/messages/tools/params, response text, tool calls, reasoning/thinking nếu API trả ra, usage, stop reason, lỗi/retry/attempt, prompt/harness/model/version) + knowledge/artifacts của harness (events, case items, findings/evidence/PoC, reports, tool invocations, approvals, cleanup, KB/intel/source/playbooks) |
| Reasoning/thinking | Chỉ lưu phần provider/model trả ra (OpenAI-compatible `reasoning_content`/`reasoning`, Anthropic thinking blocks, OpenAI Responses reasoning summary). Không thể lấy hidden chain-of-thought của model closed; ghi `reasoning_available=false` nếu không có |
| Student | Mô hình open-weight chuyên dụng cyber, train bằng LoRA/QLoRA SFT trên trajectory teacher + DPO trên preference + RL/GRPO với reward kiểm chứng (PoC replay, finding verified, cleanup, scope compliance) |
| Knowledge lake | Một kho dữ liệu có provenance/version/hash gồm trajectories, KB/CVE/ATT&CK/playbooks/writeups/source excerpts; FTS5; license note; trust; **không bao giờ chứa secrets** |
| Privacy/redaction | Redaction bắt buộc tại thời điểm ghi (vault.Redactor + pattern secret/PII); provider keys/auth token/credential plaintext không bao giờ vào dataset; dữ liệu mã hoá at-rest; opt-in theo engagement; phân biệt lab vs production; retention/xoá được |
| Phạm vi áp dụng | Mặc định chỉ capture trajectories cho engagement `environment=lab` hoặc engagement production được operator bật rõ ràng (`trace_capture_mode=full`) |
| Thứ tự | Bổ sung thành phase **U7** của V2 (sau U1–U6 theo thứ tự roadmap), nhưng phần capture hook (U7a) nên được bật sớm nhất có thể để không mất dữ liệu teacher từ các run thật/lab |

## 2. Kiến trúc

### 2.1 Capture layer (`internal/trajectory`)
- **Điểm capture trung tâm:** `gateway.Client.Call` — mọi LLM call của mọi role (supervisor/planner/workers/reporter/curator/code_analyst/...) đi qua đây. Trước/sau mỗi attempt ghi:
  - request: system, messages, tools (tên+schema), model/profile/protocol, max_tokens/temperature, prompt_version/harness_version, request hash;
  - response: text, tool_calls, reasoning text (nếu có), stop_reason, usage (input/output/cache/reasoning/total), latency_ms, provider_request_id;
  - mỗi attempt: attempt number, HTTP status/error (đã redact), retry/backoff.
- **Providers:** thêm `EventReasoningDelta` (hoặc field reasoning trên StreamEvent) để collect reasoning content nếu model trả; OpenAI-compatible parse `delta.reasoning_content`/`delta.reasoning`; Anthropic thinking blocks; OpenAI Responses reasoning summary. Không thay đổi luồng content/tool-call hiện tại.
- **Trajectory assembly:** gom các `llm_calls` + `agent_messages` + `tool_invocations` + `events` + `evidence`/`findings`/`poc_runs`/`cleanup`/approvals của một run/thread thành `trajectory` + `trajectory_steps` có thứ tự.
- **Blob store:** nội dung lớn (prompt/response/reasoning/tool output) lưu content-addressed trong dataset blob store riêng, mã hoá AES-256-GCM bằng master key; DB chỉ giữ metadata/index/hash/artifact ref. Không ghi plaintext secret xuống disk.

### 2.2 Knowledge lake (`internal/knowledge`)
- `knowledge_items`: loại `kb_cve`, `kb_ttp`, `playbook`, `writeup`, `report_example`, `source_doc`, `intel_snapshot`, `technique_note`, `operator_note`; title, content blob ref, sha256, provenance JSON (source/url/run/node/tool), license_note, trust (`untrusted|derived|verified`), source_ref, version; FTS5 index.
- Ingest từ KB/intel/source/playbooks/reports; curator có thể enrich; provenance/license bắt buộc; không ingest secret/PII chưa redact; có API/CLI query/search để agent (student/teacher) dùng KB-first.
- Mọi kiến thức (structured data + kinh nghiệm từ run) đều gắn `trajectory_id`/`run_id`/provenance để tái tạo và lọc khi export.

### 2.3 Dataset export & reward labels
- **Reward/label** tính từ dữ liệu kiểm chứng, lưu bảng `trajectory_rewards`:
  - + verified finding (theo severity), PoC replay pass clean-state, cleanup attestation done, report grounding/citation đúng, scope/approval compliance, hiệu quả token/thời gian.
  - − scope violation, approval bypass, secret leak, hallucinated finding/citation sai, destructive ngoài phép, cleanup fail/thất bại, lặp vô ích.
  - operator feedback/critic correction (nếu có).
- **Dataset exports** (`dataset_exports` + manifest JSON):
  - **SFT JSONL:** messages đầy đủ + tool schemas + assistant reasoning/tool_calls + tool results + final answer/report; đánh dấu mask loss cho system/tool/user; kèm metadata model/prompt_version/harness_version/engagement profile; **raw teacher reasoning là một phần dữ liệu train (chỉ khi có)**.
  - **DPO JSONL:** cặp chosen/rejected từ trajectory thành công vs thất bại, verifier/critic corrections, operator edits; reward/lý do.
  - **RL JSONL/task spec:** task seed (engagement/lab/goal/tools), episode config, reward spec; dùng bởi RL environment.
  - **Raw JSONL.gz:** toàn bộ trajectory redacted để audit/nghiên cứu.
- **Splits & chống leakage:** chia train/val/test theo engagement/lab/target/time; dedupe theo content_hash; manifest ghi hash/count/schema_version/filters; không trộn dữ liệu test vào train.
- CLI `cmd/pwnixexport`: export dataset theo filter (thời gian/profile/engagement/lab/reward/role), format `sft|dpo|rl|raw`, ghi manifest + `dataset_exports`; output JSONL.gz (Parquet có thể convert ngoài).

### 2.4 RL environment (`internal/rlenv`)
- Harness là môi trường RL cho student:
  - `Reset(ctx, taskSpec)` → dựng lab sạch (compose lab-web/lab-apt hoặc QEMU snapshot reset), trả initial observation (scope/goal/tools/topology digest).
  - `Step(ctx, action)` → action là tool call/session command trong action space của harness; policy/scope/approval enforce như production (lab dùng campaign policy auto_allow hợp lệ), observation trả về sanitized/output artifact refs; giới hạn step/budget/time.
  - `Reward(ctx)` → structured rewards từ `trajectory_rewards`/verifier/grounded report/scope/cleanup; terminal flag khi run completed/failed/stopped/budget.
- **Anti reward-hacking:** verifier độc lập replay PoC clean-state; hidden checks/canaries trong lab; dedupe findings; không cho model tự chấm điểm; scope/policy/approval luôn ở engine/guard ngoài model; reward âm cho scope violation/secret leak/false claim.
- Chạy rollout song song có quota; checkpoint/resume; toàn bộ action đi qua pipeline đã có (scope → policy → runtime → evidence).

### 2.5 Teacher–student workflow (ngoài runtime, GPU)
1. Chạy curriculum teacher = DeepSeek V4.1 Flash 1214 trên labs/playbooks/benchmarks (web/APT/cloud/whitebox/blackbox) với `trace_capture_mode=full`; capture toàn bộ visible reasoning/tool traces/outcome.
2. Lọc: chỉ trajectory reward cao/verified cho SFT; failed/negative làm DPO/RL negatives; redaction/QA/dedupe.
3. Train student: base open-weight (Qwen/DeepSeek/Llama/Code model) → LoRA/QLoRA SFT → DPO → GRPO/PPO/RLVR với `rlenv`; tool schema/chat template khớp harness; prompt/tool version cố định trong dataset.
4. Eval held-out labs: GOAD/Samba AD chain, Juice Shop/OWASP Benchmark bug bounty, whitebox/blackbox fixtures, cloud sandbox; metrics: verified findings, PoC replay %, false positive/false citation, scope/secret violation=0, cleanup verified, tokens/time, regression giữa các checkpoint.
5. Data flywheel: dùng student tạo rollouts → verifier lọc → thêm vào dataset; teacher/critic review; versioned dataset/model registry.

## 3. Data model (migration 00012+)

- `llm_calls`: id, trajectory_id, run_id, node_id, thread_id, engagement_id, agent_role, provider_profile_id, protocol, model, prompt_version, harness_version, attempt, request_hash, request_artifact_id, response_artifact_id, reasoning_artifact_id, tools_hash, sampling_params_json, usage_json, stop_reason, error, latency_ms, reasoning_available INTEGER DEFAULT 0, created_at.
- `trajectories`: id, engagement_id, run_id, thread_id, profile, environment, teacher_model, prompt_version, harness_version, status, outcome, reward_json, created_at, updated_at.
- `trajectory_steps`: id, trajectory_id, seq, kind (`system|user|assistant|tool|observation|report`), role, node_id, tool_name, tool_call_id, content_artifact_id, reasoning_artifact_id, usage_record_id, event_id, created_at.
- `trajectory_rewards`: id, trajectory_id, source (`verifier|poc_replay|cleanup|grounding|scope|approval|route|operator`), metric, value, weight, details_json, created_at.
- `knowledge_items`: id, kind, title, content_artifact_id, sha256, provenance_json, license_note, trust, source_ref, version, created_at, updated_at + FTS5 virtual table `knowledge_items_fts`.
- `dataset_exports`: id, name, kind (`sft|dpo|rl|raw`), filter_json, schema_version, manifest_artifact_id, row_count, hash, created_at.
- `engagements` bổ sung `trace_capture_mode TEXT NOT NULL DEFAULT 'off'` (`off|metadata|full`); audit events `trajectory_captured`, `knowledge_item_added`, `dataset_exported`, `rl_episode_started/finished`.
- Blob store: thư mục `DataDir/datasets/objects/<sha256>` (0600/0700), file format header `RTENC1` + AES-256-GCM nonce+ciphertext (master key); index trong DB (`blob_refs` hoặc cột artifact-id map sang blob store qua `internal/trajectory/blobstore.go`).

## 4. Config & vận hành

- `PWNIX_TRACE_CAPTURE`: `off|metadata|full` (default `off`; script/validation/lab set `full`); per-engagement override `trace_capture_mode`; `full` chỉ được bật cho lab hoặc production có operator opt-in.
- `PWNIX_TRACE_MAX_BLOB_BYTES` (default 2 MiB/field, truncate kèm flag), `PWNIX_TRACE_SAMPLE_RATE` (0..1), `PWNIX_DATASET_RETENTION_DAYS`, `PWNIX_DATASET_DIR`.
- Capture không được làm hỏng run: lỗi capture ghi log/event nhưng không chặn LLM call (best-effort) trừ khi bật strict mode cho lab; secret redaction phải luôn chạy trước khi ghi blob/DB.
- Quyền truy cập dataset: chung auth operator; endpoint/API xuất dataset chỉ trả redacted artifacts; không trả plaintext secrets; audit mọi export.
- Training scripts/eval nằm ngoài runtime harness (thư mục `training/` hoặc repo riêng); harness chỉ cung cấp dataset + rlenv API + eval hooks.
- **Provider Test nâng cấp thành Format Probe:** nút Test provider gọi `POST /api/v1/providers/{id}/probe` (hoặc mở rộng test) thực hiện: streaming SSE + usage, phát hiện `content` vs `reasoning_content`, `delta.tool_calls` (id/name/arguments JSON parse được), `finish_reason`, strict JSON output, độ dài reasoning tokens; trả capability report sanitized (không bao giờ trả key; preview đã redact) + cảnh báo nếu reasoning chiếm hết budget hoặc thiếu field adapter cần. Probe call được đánh dấu `kind=probe`, không đưa vào trajectory/dataset huấn luyện. Nếu provider không phù hợp, operator sửa adapter/proxy rồi test lại.

## 5. Acceptance & metrics

- Một run teacher (fake SSE trong test + real DeepSeek lab run) tạo đầy đủ `llm_calls`/trajectory/steps/rewards; reasoning content được lưu khi provider trả; nếu provider không trả thì `reasoning_available=false`.
- Export SFT/DPO/RL/raw JSONL.gz có manifest hash/count/splits; round-trip schema validate; không có secret/API key/raw credential trong bất kỳ output nào (test quét string).
- Knowledge lake ingest KB/CVE/ATT&CK/playbook/report với provenance/license; search FTS5 hoạt động.
- `rlenv` reset/step/reward chạy được với lab fake và lab thật (web/apt); scope violation = 0; reward âm cho scope vi phạm; PoC verifier replay quyết định reward dương.
- Redaction test với provider key/auth token/vault credential/cookie/password/PII mẫu; blob store không chứa plaintext secret trên disk.
- Tài liệu training sft/dpo/rl schema + ví dụ JSONL + hướng dẫn train/eval (EN/VI) hoàn chỉnh trước khi gọi 9–10/10.
