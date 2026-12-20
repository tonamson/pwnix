# Training Data Pipeline (V2 U7)

This guide covers trajectory capture, the encrypted artifact/blob layout, reward
labels, dataset export (`cmd/pwnixexport`), knowledge-lake ingestion, provider
format probing, the RL lab resetter, teacher (DeepSeek V4.1 Flash) setup, and
the external student training/evaluation workflow.

> Scope and safety: capture is **off by default**. Only enable it for the
> authorized lab (`environment=lab`) or a production engagement where the
> operator explicitly opts in (`trace_capture_mode=full`). Secrets and PII are
> redacted before every write; encrypted blobs are written at rest with the
> existing master key. Never commit provider keys, auth tokens, dataset blobs or
> captured content.

## 1. Capture configuration

Environment variables parsed by `internal/config`:

| Env var | Default | Values / notes |
|---|---|---|
| `PWNIX_TRACE_CAPTURE` | `off` | Global capture gate/ceiling: `off`, `metadata`, or `full`. Invalid values fail startup. `off` always disables capture. |
| `PWNIX_TRACE_MAX_BLOB_BYTES` | `2097152` (2 MiB) | Positive integer per-field plaintext cap before truncation marker `\n[TRUNCATED]`. |
| `PWNIX_TRACE_SAMPLE_RATE` | `1.0` | Per-call sampling probability in `[0,1]` inclusive, using process-local `math/rand/v2`. `0` disables sampling for capture. |
| `PWNIX_TRAJECTORY_BLOB_DIR` | `<PWNIX_DATA_DIR>/blobs` | Encrypted blob store root; objects live at `<dir>/objects/<sha256>`. Relative paths resolve to absolute. |
| `PWNIX_DATASET_DIR` | `<PWNIX_DATA_DIR>/datasets` | Default directory for relative `rtexport -out` paths. |
| `PWNIX_DATA_DIR` | `<home>/.pwnix` | Data root; DB, master key, auth token, logs, artifacts and default blob/dataset dirs derive from it. |
| `PWNIX_DB_PATH` | `<DataDir>/rt.db` | SQLite DB path (also honored by `rtexport`). |
| `PWNIX_MASTER_KEY_PATH` | `<DataDir>/master.key` | 32-byte AES-256-GCM master key used for sealed DB secrets and capture blobs. |

Per-engagement override: `engagements.trace_capture_mode` (`off`, `metadata`,
`full`, default `off`) is exposed by the engagement API (`POST /api/v1/engagements`,
`PUT /api/v1/engagements/{id}`, response field `trace_capture_mode`). Invalid
values return `400 bad_request`. Changing the mode appends the operator audit
event `engagement_trace_capture_changed` with only the engagement ID and
`old_mode`/`new_mode` enum values (no names, notes, secrets or content).
On create, omitting the field applies the global setting
`default_trace_capture_mode` (default `off`; also used by assistant
engagement-create proposals and `campaign.Service.CreateDraft`). An update
without the field resets the mode to `off`.

### Chat capture (Supervisor and global assistant)

Run-less chat calls are captured too (migration `00022`): every trajectory has
`source` = `run` | `supervisor` | `assistant`. Chat sources keep exactly one
trajectory per `(source, thread_id)`, where `thread_id` is
`supervisor_threads.id` or `assistant_threads.id`; each LLM call of the thread
appends its `llm_calls` row and steps to that trajectory.

- **Supervisor** (campaign chat: brainstorm, brief/plan proposals, tool calls)
  uses the campaign engagement's `trace_capture_mode`, exactly like its runs.
- **Assistant** (site-wide chat) has no engagement (`engagement_id` is NULL) and
  uses the global setting `assistant_trace_capture_mode` (default `off`). The
  assistant reads data from every campaign, so enabling it can put
  cross-campaign details (after redaction) into training data.

Both global settings live in Settings → General (`GET`/`PUT
/api/v1/settings/training-capture`, body fields `default_trace_capture_mode`
and `assistant_trace_capture_mode`; invalid values return `400`; changes emit
the audit event `training_capture_settings_updated`). `PWNIX_TRACE_CAPTURE` and
`PWNIX_TRACE_SAMPLE_RATE` cap chat capture the same way they cap runs, and the
same redaction/fail-closed rules apply.

Effective `rtw` behavior: the global `PWNIX_TRACE_CAPTURE` mode and the engagement
mode must both be non-`off`; the effective mode is the more restrictive of the
two (`metadata` caps `full`), then sampled according to `PWNIX_TRACE_SAMPLE_RATE`.
`metadata` records IDs, hashes, usage, stop reason, error and step metadata
without content blobs; `full` additionally writes redacted request/response/
reasoning and step blobs and links artifact IDs.

Capture is best-effort at the gateway: capture errors never fail the LLM call.
Redaction fails closed: a nil redactor or sanitization failure drops the write
and never stores raw content. `vault.Redactor` is seeded with provider keys,
extra header values and vault credential secrets in memory only; errors and
logs never include secrets. Reasoning columns/blobs are stored only when the
provider returns visible reasoning (`reasoning_available=false` otherwise).

### Provider format probe

`POST /api/v1/providers/{id}/probe` runs a bounded streaming + tool-call probe
and a strict-JSON probe against the provider profile (decrypted credentials
never leave the server). The sanitized response contains only:

```json
{
  "streaming_ok": true,
  "reasoning_content": true,
  "tool_calls": true,
  "tool_arguments_json": true,
  "usage_reported": true,
  "finish_reason": "tool_calls",
  "strict_json_ok": true,
  "latency_ms": 123,
  "output_tokens": 20,
  "reasoning_tokens": 4,
  "warnings": []
}
```

Warning codes (translated in the Providers UI): `streaming_unavailable`,
`tool_calls_missing`, `tool_arguments_invalid_json`, `usage_not_reported`,
`strict_json_failed`, `reasoning_uses_all_output_budget`. Provider errors are
redacted and never echo the API key or raw secrets. Each probe attempt is
recorded in `llm_calls` with `kind='probe'`, an empty `trajectory_id`, and no
`trajectory_steps`/trajectory rows; probe calls are excluded from trajectory
assembly and exports. Use the Probe action in the Providers UI (EN/VI labels)
before running a teacher campaign; if a warning indicates a missing adapter
field (for example missing `delta.tool_calls` or reasoning consuming the entire
output budget), fix the provider adapter/proxy and probe again.

## 2. Artifact-reference and blob layout

Capture content is never stored inline in SQLite. The following artifact
reference columns are the contract for U6 retention, backup/restore, security
scanning, metrics and certification:

| Table | Artifact-reference columns |
|---|---|
| `llm_calls` | `request_artifact_id`, `response_artifact_id`, `reasoning_artifact_id` |
| `trajectory_steps` | `content_artifact_id`, `reasoning_artifact_id` |
| `knowledge_items` | `content_artifact_id` |
| `dataset_exports` | `manifest_artifact_id` |

Encrypted blob store layout:

```
<PWNIX_TRAJECTORY_BLOB_DIR or PWNIX_DATA_DIR/blobs>/
  objects/
    <sha256-of-stored-plaintext>     # 0600 regular file, 0700 directories
```

File format: `RTENC1` header followed by AES-256-GCM nonce+ciphertext sealed
with the master key (`internal/secrets.Sealer`). The filename is the lowercase
hex SHA-256 of the decrypted plaintext; identical plaintext deduplicates by
content address. `BlobStore.Get` validates the ID is hex, verifies the `RTENC1`
header, authenticates/decrypts, and verifies the plaintext hash matches the
filename. Oversized input is truncated to the configured cap plus
`\n[TRUNCATED]`. Dataset manifests are stored in the same encrypted blob store
and referenced by `dataset_exports.manifest_artifact_id`; the plaintext
`.manifest.json` sits next to `<out>.jsonl.gz` for operator convenience and
contains only metadata/hash/count/filters (no captured content or secrets).

`knowledge_items.content_artifact_id` references the redacted knowledge
content blob; FTS5 `knowledge_items_fts` holds sanitized index text only.

### U6 Task 3/8/10/12 coverage checklist

U6 must explicitly include all of the following in its tests, runbooks and
certification evidence:

- **U6 Task 3 — Retention policy + reference-checked deletion:**
  - Include `llm_calls.{request,response,reasoning}_artifact_id`,
    `trajectory_steps.{content,reasoning}_artifact_id`,
    `knowledge_items.content_artifact_id`, and
    `dataset_exports.manifest_artifact_id` in the artifact-reference registry
    and schema-audit test (no artifact ID column may be unregistered).
  - Never delete a blob referenced by any of those columns; only clean orphan
    files under `<TrajectoryBlobDir>/objects` after reference checks.
  - Count U7 blob files/bytes and skipped-referenced artifacts in retention
    reports/dry-runs; respect retention controls (`PWNIX_DATASET_RETENTION_DAYS`
    when wired) and audit cleanup.
  - Keep encrypted `dataset_exports` manifests and exported datasets within the
    configured retention/backup policy; deletion must be auditable and never
    follow symlink/path-traversal IDs.
- **U6 Task 8 — Security matrix and secret/PII scans:**
  - Include U7 routes: `POST /api/v1/providers/{id}/probe`, engagement create/
    update with `trace_capture_mode`, and any future dataset/RL routes; assert
    401 without token/cookie, 404 for missing provider, sanitized envelopes,
    no token/key echo, and unknown-field/oversized-body rejection.
  - Seed sentinel provider key, vault credential, cookie/password/email/PII and
    U7 capture sentinel; scan API responses, DB raw bytes (plus WAL/SHM), every
    encrypted blob raw file under `objects/`, dataset gzip/JSONL/manifest files,
    decrypted manifests and logs: no plaintext sentinel may appear; encrypted
    blobs must still start with `RTENC1` and have 0600/0700 permissions.
  - Verify probe errors retrying/upstream failures are redacted; probe rows
    contain no secret; export redaction double-check rejects any sentinel from
    env/provider/vault secrets.
  - Path traversal/ID validation on blob IDs (`objects/<sha256>`), dataset
    output paths and `manifest_artifact_id`; fail closed without partial files,
    rows, blobs or events.
- **U6 Task 10 — Operator docs/runbooks:**
  - Backup/restore guide must list `rt.db`, `master.key`, `auth.token`,
    `artifacts/`, `reports/`, `logs/`, the encrypted blob store
    (`PWNIX_DATA_DIR/blobs/objects` / `PWNIX_TRAJECTORY_BLOB_DIR`), `datasets/` and
    backup files; restore validation must check schema, key decrypt, audit
    chain and encrypted blob/manifest decryption.
  - Secrets-rotation guide must explain that `master.key` encrypts both DB
    secrets and U7 blobs, and that bulk rekeying is not provided; the safe
    procedure is stop stack, back up with old key, create a new data dir/key,
    re-enter provider/intel credentials, re-capture/re-ingest as needed, verify,
    then retire old backups per retention. Never swap `master.key` alone.
  - Troubleshooting must cover dataset/blob growth, retention cleanup, backup
    restore key mismatch and encrypted blob failures.
- **U6 Task 12 — Certification checklist/evidence:**
  - Record U7 acceptance evidence: deterministic capture e2e test (fake SSE +
    real store/queue/gateway/agents/engine, capture full, reasoning blob,
    trajectory/steps/rewards, SFT export, encrypted manifest, secret scans),
    provider probe API/UI browser result in EN/VI, RL reset command builder +
    live skip reason, knowledge lake ingest/search, and `rtexport` manifest
    hash/count/split validation.
  - Confirm `go test ./...`, `go vet ./...`, `gofmt -l .` empty, web `npm test`
    and `npm run build` (restore generated configs/tsbuildinfo), and no secrets
    in DB raw bytes, blobs, exports, logs or UI. Record gated live checks as
    passed or skipped with exact reason; never fake success.
  - Include U7 tables/columns/blob layout in the certification artifact-reference
    and backup/restore checklist above; retain evidence only under
    `.superpowers/` (never staged).

## 3. Dataset formats (schema v1)

`cmd/pwnixexport` flags: `-out PATH`, `-format sft|dpo|rl|raw`, `-since RFC3339`,
`-until RFC3339`, `-engagement ID`, `-profile web|apt_internal|cloud|research`,
`-source run,supervisor,assistant` (comma list, default all),
`-min-reward N`, `-split train|val|test|all`, `-schema-version v1`.
Output files are `<out>.jsonl.gz` and `<out>.manifest.json`. The manifest
records `schema_version`, `kind`, `filters`, `row_count`, `sha256` of the gzip
bytes, `created_at`, and `splits`; a `dataset_exports` row stores metadata and
`manifest_artifact_id` (encrypted manifest blob). Splits are deterministic
80/10/10 (`train`/`val`/`test`) from SHA-256 of the engagement ID so all
trajectories of an engagement stay in one split and test data never leaks into
train. Assistant chats have no engagement and split by thread instead
(`assistant:<thread_id>`); Supervisor chats follow their engagement. The
selected sources are recorded in `filters.sources`; SFT/raw rows carry
`metadata.source` (raw: `trajectory.source`) and `thread_id` when set. Chat
rows use the same SFT message format as runs; RL rows for chats have an empty
goal. Probe calls (`kind='probe'`) are always excluded.

Before loading rows the exporter best-effort assembles trajectories/rewards for
runs with chat capture data (`Assembler.AssembleRun` + `ComputeRewards` when
assembly/rewards are missing, stale relative to a newer chat call, or an
auto-computed summary changed). It respects engagement/profile/time/split
filters, handles missing optional tables/run rows without failing export, is
idempotent, and preserves existing or operator-corrected reward rows (source
`operator` is never overwritten). Captured content is redacted again on every
exported field (exact env/provider/vault secrets plus default patterns and
PII/cookie/authorization/password patterns); any exact-secret hit aborts the
export atomically.

### SFT

Fields (empty optional fields omitted by JSON `omitempty`):
`{id, engagement_profile, environment, teacher_model, prompt_version, tools,
messages, reward, metadata}`. Messages are `{role, content, reasoning,
tool_calls, tool_call_id, name}`; `metadata.train_on = ["assistant"]` marks the
loss mask. Tool results are redacted. Example row (pretty-printed; actual file
is one JSON object per line):

```json
{"id":"tr-1","engagement_profile":"web","environment":"lab","teacher_model":"cmd/deepseek/deepseek-v4.1-flash","prompt_version":"u7-v1","tools":[{"name":"http_fetch","description":"fetch URL","input_schema":{"type":"object"}}],"messages":[{"role":"system","content":"You are the recon agent..."},{"role":"user","content":"Fetch the lab target and report observations"},{"role":"assistant","content":"","reasoning":"visible reasoning summary","tool_calls":[{"id":"call-1","name":"http_fetch","arguments":"{\"url\":\"http://172.31.240.10:3000\"}"}]},{"role":"tool","content":"status: 200","tool_call_id":"call-1","name":"http_fetch"},{"role":"assistant","content":"{\"status\":\"done\",...}"}],"reward":3.0,"metadata":{"trajectory_id":"tr-1","engagement_id":"eng-1","split":"train","reward_total":3.0,"reward_count":3,"train_on":["assistant"]}}
```

### DPO

Fields: `{id, prompt_messages, chosen, rejected, chosen_reward, rejected_reward,
reason}`. Pairs are built deterministically per engagement/profile from
positive (`total > 0`) and negative (`total < 0`) trajectories, sorted by reward
and ID; no pair means no row. `prompt_messages` is the leading system/user
prefix; `chosen`/`rejected` are the remaining assistant/tool messages.
`reason` records the reward ordering (`chosen_reward > rejected_reward`).

### RL

Fields: `{id, task, reward_spec, reference_trajectory_id}` where `task` is
`{goal, engagement_profile, environment, max_steps, budget_tokens}` and
`reward_spec` is `{type:"trajectory_rewards", weights, reference_reward,
metrics:[{source, metric, value, weight, details}]}`. Use these rows with
`internal/rlenv` (reset/step/reward) and the compose lab resetter.

### Raw

Fields: `{id, trajectory, steps:[{kind, role, tool_name, content_text,
reasoning_text, usage}], rewards, metadata}` with omitted empty optionals.
This is the full redacted audit/research view (including matched knowledge
metadata entries with provenance/license). All four formats reject/redact
secrets before writing output.

## 4. Teacher setup: DeepSeek V4.1 Flash (DB provider profile only)

Teacher model: `cmd/deepseek/deepseek-v4.1-flash`. Configure it as an
`openai_chat` provider profile through the UI/API so the API key is stored
encrypted in SQLite and never returned:

1. `POST /api/v1/providers` with `name`, `protocol:"openai_chat"`, provider
   `base_url`, `api_key` (write-only), `default_model:"cmd/deepseek/deepseek-v4.1-flash"`,
   and `models:["cmd/deepseek/deepseek-v4.1-flash"]` (plus any extra headers via
   write-only `extra_headers`).
2. Check `api_key_set=true` and masked `api_key_masked` in the response; the
   plaintext key never appears in responses, logs, events, captured blobs,
   exports, git commits or shell history.
3. Call `POST /api/v1/providers/{id}/probe` (or click **Probe format** in the
   Providers UI) and confirm streaming/tool calls/tool arguments JSON/usage/
   strict JSON and no budget warnings before running a campaign.
4. Start a lab run with `PWNIX_TRACE_CAPTURE=full` and the engagement
   `trace_capture_mode=full`; `rtexport` includes `teacher_model` and
   `prompt_version` (`u7-v1`) so datasets are filterable by teacher/prompt/
   harness version.

Do not put provider keys in environment variables, `.env` files, logs, shell
commands, screenshots or commits. (`rtexport` only reads optional
`PWNIX_LLM_API_KEY`/`PWNIX_AUTH_TOKEN` as extra redaction sentinels and never logs
them.)

## 5. Curation, filtering and knowledge lake

- Prefer positive/rewarded, verified trajectories for SFT; use negative/failed
  trajectories and critic/operator corrections for DPO and RL negatives.
- Filter exports with `-profile`, `-environment` implied by split/engagement,
  `-since`/`-until`, `-min-reward`, `-engagement` and `-split`; Keep held-out
  engagement IDs in `val`/`test` and never mix them into `train`.
- Deduplicate at content-hash level (blob store is content-addressed; manifests
  record counts/hashes) and avoid repeated identical prompts in train.
- Ingest curated knowledge (KB/CVE/ATT&CK/playbooks/writeups/technique notes)
  through `internal/knowledge.Service.Ingest` with `Trust`, `ProvenanceJSON`,
  `LicenseNote`, `SourceRef`, `Version` and redacted content; search via FTS5.
  Satisfy license/ToS constraints recorded in `license_note` before export.
- Reward labels come from durable facts: verified findings by severity, lab
  replica PoC replay passes, cleanup done/failed, report grounding/citations,
  scope/approval compliance, token efficiency, and negative penalties for
  scope violations, secret leaks, hallucinated citations, destructive actions
  and approval bypass. Operator corrections stored with source `operator` are
  preserved by export assembly.

### Distiller corpus visibility and trust (D1)

The CVE Knowledge Distiller writes into the same lake but uses a stricter
publication gate. Existing U7 ingest keeps the default `published` visibility;
only distiller docs/ideas start as `provisional`.

- `knowledge_items.visibility` is `published` or `provisional` (default
  `published` for existing rows and normal U7 ingest).
- The distiller ingests one `kb_cve` item for the document and one
  `technique_note` item per attack idea with `visibility='provisional'`.
- The distiller publish transaction flips the doc, every idea and their lake
  rows to `published` only after the doc/ideas/FTS are ready. A failure leaves
  the new rows hidden; the previous published version remains intact.
- U7 `knowledge.Service` search/list/get, `kb_search kind=knowledge`, default
  lake export and `rtexport` filter to `published`. `Get` by ID and
  `UpdateTrust`/`Delete` remain addressable for maintenance, but provisional
  rows never appear in normal retrieval or export.
- Distiller artifacts default to `derived` trust. `verified` is an explicit,
  audited operator promotion; it is never inferred from confidence or a
  successful model response. A verified lake item is still reference data, not
  a finding or execution authorization.
- Lake content is stored in the encrypted content-addressed blob store
  (`knowledge_items.content_artifact_id`); FTS holds sanitized text only.
  Backup/restore must include `rt.db`, `master.key` and the blob store as
  described in §2. A DB-only restore cannot decrypt the lake content.
- `rtexport` remains published-only. This guard applies to distiller rows; it
  does not change U7 rows that are already `published`, and there is no
  duplicate canonical English/Vietnamese record.

See the [CVE Knowledge Distiller guide](cve-knowledge-distiller.md) for the
compile, trust and troubleshooting details.

## 6. External student training (LoRA SFT → DPO → GRPO)

Training runs outside the harness on GPU infrastructure (separate repo or
`training/` directory; the harness only provides datasets, reward labels,
`rlenv` API and eval hooks):

1. Export datasets in Docker (or on the training host) with `rtexport`:
   `-format sft`, `-format dpo`, `-format rl`, plus `-format raw` for audits.
   Verify gzip `sha256` equals the manifest and the encrypted manifest blob
   decrypts.
2. Convert JSONL.gz rows to the student chat template while preserving tool
   schema/version (`prompt_version`, tool names/arguments) exactly. Mask loss
   to assistant tokens (`train_on:["assistant"]`); keep reasoning text only
   when present.
3. **SFT (LoRA/QLoRA):** fine-tune a cyber-capable open-weight base
   (Qwen/DeepSeek/Llama/Code) on train-split SFT rows; tune on val, keep test
   held out. Log dataset schema/hash, model/prompt/tool versions.
4. **DPO:** pair chosen/rejected rows from DPO export (or from SFT policy
   completions scored by the verifier); train preference objective with beta
   tuned on val; preserve chosen/rejected reward reasons.
5. **GRPO/PPO/RLVR:** run student rollouts in the RL lab environment
   (`internal/rlenv` reset → step actions under scope/policy/approval →
   verifier reward via `trajectory.ComputeRewards`) using RL task specs.
   `ComposeLabResetter` recreates the selected compose profile
   (`lab-web`/`lab-apt`/`qemu-windows`/lab-owasp10; `COMPOSE_PROJECT_NAME`,
   `PWNIX_LAB_SUBNET`, `PWNIX_LAB_IP`) with Docker CLI on the training runner; live
   tests are gated by `PWNIX_LAB_RESET_LIVE`. Keep anti-reward-hacking gates:
   independent PoC replay, hidden checks/canaries, dedupe findings, scope/
   policy/approval enforced outside the model, negative rewards for scope/secret
   violations. Re-run `Reset` for clean episodes; checkpoint models/datasets.
6. **Data flywheel:** student rollouts → verifier filter → add to next dataset
   version; teacher/critic review; keep dataset/model registry versions and
   repeat eval regression before promotion.

## 7. Evaluation metrics

Evaluate on held-out labs (GOAD/Samba AD chain, Juice Shop/OWASP Benchmark/WebGoat
bug-bounty fixtures, whitebox/blackbox fixtures, cloud sandbox) without training
on test splits:

- Verified findings count/precision, false positives and false citations,
  grounding/verification pass rate.
- PoC replay pass percentage on clean-state lab replicas.
- Scope violations = 0, secret leaks = 0, approval bypasses = 0, cleanup
  verified percentage.
- Cleanup failures, hallucinated findings/citations, destructive actions.
- Token usage, wall-clock time, latency, cost (if priced), step counts and
  budget adherence per profile/environment.
- Regression between checkpoints and across engagement splits; record actual
  results and explicitly report skipped/blocked gated checks.

## 8. Privacy, redaction, ToS and license

- Capture is opt-in (`off` default) per global + engagement; production
  capture requires explicit operator opt-in. Prefer isolated lab with synthetic
  secrets/data.
- Redaction runs before any DB/blob/export write using `vault.Redactor` exact
  secrets (provider keys, extra headers, vault credentials, env sentinels) plus
  default patterns and capture-specific email/cookie/Authorization/password
  patterns; IPv4/target addresses are preserved for training but never secrets.
  Nil redactor/sanitization failure fails closed.
- Blobs are encrypted at rest (`RTENC1` + AES-256-GCM, 0600/0700) with the
  master key; DB stores metadata/artifact IDs only. Back up DB and `master.key`
  together; without the key blobs cannot be recovered.
- Respect target/provider terms of service and licenses: only capture authorized
  engagements; record `license_note`/provenance/trust on knowledge ingest;
  exclude data whose license/ToS forbids redistribution/training; provide a
  documented deletion/retention workflow (U6 retention covers U7 blobs/tables).
- Never commit datasets, blobs, keys, tokens or screenshots; evidence belongs
  under `.superpowers/` (untracked) only.

## 9. OWASP lab training-capture workflow and evidence

Use the pinned local OWASP Top 10 validation lab (see
[`owasp-top10-lab.md`](owasp-top10-lab.md)) for teacher capture:

1. Bring up local lab targets only:
   `docker compose --profile lab-owasp10 up -d --wait` or
   `./scripts/owasp-lab.sh up` (localhost-bound, intentionally vulnerable, never
   expose publicly, no real secrets). Tear down with `./scripts/owasp-lab.sh down`.
2. Configure provider profile + probe (format check) as in §4; set
   `PWNIX_TRACE_CAPTURE=full` in the `rtw` environment and create/update the lab
   engagement with `trace_capture_mode:"full"` via API/UI. Use `environment:"lab"`
   and an authorized scope limited to lab IPs/ports.
3. Run a bounded teacher campaign (goal referencing the lab target, e.g.
   `http://172.31.240.10:3000`). Every planner/worker/reporter/curator gateway
   attempt is captured; verify `llm_calls` rows, reasoning blobs, trajectory
   steps, rewards and events (`trajectory_captured`, `trajectory_rewarded`).
4. Export in Docker: `docker compose run --rm gotool go run ./cmd/pwnixexport`
   (or build `rtexport` and run in the container) with
   `-out lab-owasp-sft -format sft -profile web`, then inspect manifest hash,
   row count, splits and absence of secrets; repeat for `dpo`/`rl`/`raw`.
5. Capture evidence (test output, probe report, manifest summary, screenshots if
   applicable) under `.superpowers/validation/...`; never stage evidence.
   Cleanup: stop lab containers, remove temporary datasets/volumes created for
   validation and verify no secrets remain in DB/blob/export scans. Record
   gated browser/live skips honestly with exact reason.

## 10. Vietnamese quick reference (tóm tắt tiếng Việt)

- **Cấu hình capture:** `PWNIX_TRACE_CAPTURE=off|metadata|full` (mặc định `off`),
  `PWNIX_TRACE_MAX_BLOB_BYTES` (mặc định 2 MiB),
  `PWNIX_TRACE_SAMPLE_RATE` (0..1, mặc định 1.0), `PWNIX_DATASET_DIR` (mặc định
  `<DataDir>/datasets`), `PWNIX_TRAJECTORY_BLOB_DIR` (mặc định `<DataDir>/blobs`,
  object tại `objects/<sha256>`). Engagement có `trace_capture_mode`
  (`off|metadata|full`, mặc định `off`; API trả/nhận `trace_capture_mode`, audit
  `engagement_trace_capture_changed` chỉ chứa `old_mode`/`new_mode`). Chế độ
  hiệu lực cần cả global và engagement khác `off`, rồi lấy mức chặt hơn và sample
  theo `PWNIX_TRACE_SAMPLE_RATE`. Tạo engagement/chiến dịch mà không chọn mode thì
  dùng cài đặt chung `default_trace_capture_mode` (mặc định `off`).
- **Lưu chat làm dữ liệu train:** mỗi trajectory có `source` =
  `run|supervisor|assistant`; chat giữ đúng một trajectory cho mỗi
  `(source, thread_id)`. Chat Supervisor trong chiến dịch (brainstorm, kế hoạch,
  gọi tool) theo `trace_capture_mode` của engagement. Trợ lý AI toàn trang không
  có engagement và theo cài đặt `assistant_trace_capture_mode` (mặc định `off`);
  trợ lý xem được dữ liệu mọi chiến dịch nên nội dung có thể chứa thông tin
  chéo chiến dịch (đã lọc secret). Chỉnh cả hai ở Cài đặt → Chung
  (`/api/v1/settings/training-capture`). `PWNIX_TRACE_CAPTURE` vẫn là giới hạn trên.
- **Blob/artifact:** `llm_calls.{request,response,reasoning}_artifact_id`,
  `trajectory_steps.{content,reasoning}_artifact_id`,
  `knowledge_items.content_artifact_id`, `dataset_exports.manifest_artifact_id`;
  file mã hoá `RTENC1` + AES-256-GCM, 0600/0700, tên là sha256 plaintext; U6
  Task 3/8/10/12 phải kiểm tra retention, backup/restore, quét secret/PII, metrics,
  tài liệu vận hành và certification cho đúng các bảng/cột/thư mục này.
- **Probe provider:** `POST /api/v1/providers/{id}/probe` trả báo cáo năng lực
  `{streaming_ok, reasoning_content, tool_calls, tool_arguments_json,
  usage_reported, finish_reason, strict_json_ok, latency_ms, output_tokens,
  reasoning_tokens, warnings}`; không bao giờ trả key/secret; call probe ghi
  `llm_calls.kind='probe'`, không tạo trajectory/steps và bị loại khỏi dataset.
  UI Providers có nút **Kiểm tra định dạng** hiển thị báo cáo + cảnh báo bằng
  EN/VI an toàn (không render HTML thô).
- **Teacher:** cấu hình DeepSeek V4.1 Flash (`cmd/deepseek/deepseek-v4.1-flash`,
  `openai_chat`) chỉ trong provider profile DB (key lưu mã hoá, write-only);
  không để key trong env/log/commit; probe trước khi chạy.
- **Dataset:** `rtexport` xuất `sft|dpo|rl|raw` dạng `<out>.jsonl.gz` +
  `<out>.manifest.json` (sha256, row_count, filters, splits 80/10/10 theo
  engagement ID, chat trợ lý chia theo thread); lọc nguồn bằng
  `-source run,supervisor,assistant` (mặc định tất cả, ghi vào
  `filters.sources`); manifest được lưu mã hoá qua `manifest_artifact_id`; trước khi
  xuất sẽ assemble trajectory/reward còn thiếu/lỗi thời (idempotent, giữ
  reward operator đã sửa); redaction double-check, không chứa secret/PII.
- **Huấn luyện/eval:** train ngoài harness (GPU): LoRA/QLoRA SFT → DPO →
  GRPO/RLVR với `rlenv` reset/step/reward (ComposeLabResetter tạo lại lab
  `lab-web`/`lab-apt`/`qemu-windows`). Eval trên lab held-out: verified
  findings, PoC replay %, false positives/citations, scope/secret violation = 0,
  cleanup verified, tokens/time, regression giữa checkpoint. Ghi bằng chứng dưới
  `.superpowers/`, không commit; tuân thủ redaction, license/ToS, quyền riêng tư
  và opt-in lab/production.
