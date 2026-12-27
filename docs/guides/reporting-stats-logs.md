# Reporting, Stats and Logs guide

This guide covers the M5 operator and API surface for grounded run/engagement
reports, verification gating, PoC/evidence ZIP export, token statistics,
append-only audit export/verification, and rotating system logs.

Related guides: [CVE Research](cve-research.md),
[CVE Curator and Knowledge Base](cve-curator-kb.md) and
[Universal Report / PoC Engine (V2 U4)](universal-report-poc-engine.md) — the
canonical four-profile report/PoC engine, shared `report_export`/`poc_replay`
approvals, sanitized reproducible PoC packages and sandbox replay layered on
this M5 baseline. For operations, see the
[Operator runbook](operator-runbook.md),
[Backup, restore and retention](backup-restore-retention.md) for backup/drill/
retention policy and scheduling, and
[Troubleshooting](troubleshooting.md) for auth/log/chain-verification failures.

## Grounded reports

### Model and grounding inputs

A report is built deterministically from stored run data, never from free-form
model output alone. `internal/report.BuildRunReport` loads:

- the run, engagement, scope rules and engagement policy snapshot;
- run nodes/edges and the latest graph snapshot (falling back to stored graph
  records when no snapshot exists);
- case items (findings, observations, hypotheses, notes) with strict provenance
  and verification status;
- tool invocations and artifacts (metadata only for report building; artifact
  bytes are read only during ZIP export with bounds);
- the append-only event log for the run (bounded pagination);
- stored CVE Knowledge Base entries/sources referenced by CVE IDs found in
  stored case content.

Every finding, evidence reference, action, graph node, PoC reference and
citation in the report model references stored IDs/timestamps
(case item, artifact, tool invocation, event seq, KB source). The builder never
fabricates actions, commands, URLs, CVEs or timestamps and never copies raw tool
arguments into the report.

### Mandatory report structure (9 sections)

Both English and Vietnamese reports contain the exact nine sections below, in
this order. Headings are hard-coded by `report.SectionHeadings(lang)` and
validated before storage/export.

| # | English (`en`) | Vietnamese (`vi`) |
|---|---|---|
| 1 | Executive Summary | Tóm tắt điều hành |
| 2 | Scope & Authorization | Phạm vi & Ủy quyền |
| 3 | Recon & Attack Surface | Trinh sát & Bề mặt tấn công |
| 4 | Findings | Phát hiện |
| 5 | Exploitation Results | Kết quả khai thác |
| 6 | Persistence & Evasion Timeline | Dòng thời gian Duy trì & Ẩn tránh |
| 7 | Impact, Remediation & Detection | Tác động, Khắc phục & Phát hiện |
| 8 | Attack Graph Snapshot | Ảnh chụp Đồ thị Tấn công |
| 9 | Appendix | Phụ lục |

Report language is independent of UI language. Each generated report stores
both `markdown_en` and `markdown_vi`; exports accept `?lang=en|vi` (default
`en`). Invalid language values return `400 bad_request`.

### Verification gating and case verification

Finding case items move through operator/verifier statuses:

- `verified` (or case trust `verified`): included in main **Findings** and
  **Impact, Remediation & Detection**.
- `open` / `closed` / any other non-verified, non-rejected status: included
  only in the Appendix as **Unverified Findings**.
- `rejected`: included only in the Appendix as **Rejected Findings**.

Unverified and rejected finding IDs never appear outside the Appendix; main
findings are the only findings rendered in main sections. Impact/remediation
only covers verified findings.

Operators change verification status with:

```
PATCH /api/v1/runs/{run_id}/case-items/{item_id}
Content-Type: application/json

{"status":"verified"}   // open | verified | rejected | closed
```

Responses return the updated case item. The `status` body is strict (unknown
fields, missing/blank/uppercase/unknown status, trailing JSON or empty body
return `400 bad_request`). Unknown run/item or an item belonging to another run
returns `404 not_found`. Each update appends a sanitized
`case_item_status_updated` audit event containing only IDs and
from/to statuses (no titles/content). After changing statuses, rebuild the
stored report with `POST /api/v1/runs/{run_id}/report/rebuild`.

### Persistence & Evasion timeline (`not performed`)

Persistence/evasion records are created only from explicit, meaningful markers
in stored run events or non-report case items:

- payload/content keys named `persistence` or `evasion` (a non-empty
  description/value is meaningful; an explicit false/empty value vetoes a
  kind-based match), or
- an event kind containing `persistence` or `evasion`.

ATT&CK technique tags, cleanup notes or detection guidance alone never create a
record; they enrich an already-recognized marker. When no evidenced record
exists, the model sets `persistence_not_performed=true` and the report renders
the exact phrase `not performed` in both EN and VI (with a localized
explanatory note) in the persistence section and executive summary. Report
lifecycle events (`report_created`, `report_rebuilt`,
`report_narrative_discarded`) are excluded from persistence inference.

### Recon and CVE candidates

Non-finding observations/hypotheses populate Recon items. CVE IDs found in
stored case content are labeled as CVE candidates (`confidence: candidate`,
`verified: false`) with citation references grounded in stored KB entries or a
CVE-only citation; they are never marked verified from a CPE/text match alone.
Stored KB sources/pocs supply citation URL, `fetched_at`, SHA-256,
`license_note` and `trust`. Only `http`/`https` URLs are accepted as citations.

### Grounded validator and ledger

`report.BuildLedger` collects the run's grounded ID sets (case items, artifacts,
invocations, event seqs, graph nodes/edges, PoCs, citations, scope/policy and
graph snapshot sequence). `report.ValidateModel` and
`report.ValidateMarkdown` (and rollup equivalents) fail closed when:

- any mandatory heading is missing or out of order, or Markdown is malformed;
- an unverified/rejected finding ID appears before the Appendix, or a verified
  finding is missing from main Findings;
- persistence is `not_performed` but the phrase `not performed` is missing from
  the section;
- any referenced UUID/case/artifact/invocation/event/PoC/citation ID, URL, CVE
  or graph node/edge is not grounded in the ledger or does not match stored
  metadata;
- scope/policy does not match stored engagement metadata/policy;
- bounds are exceeded (large lists/text/markdown are truncated or rejected;
  max Markdown size 4 MiB).

The engine report node validates before storing the report; validation failures
fail the report node/run cleanly with a sanitized error and no partial report
case item. The rebuild/export APIs return sanitized `500 internal_error`
responses if stored run data cannot be validly grounded.

### Reporter narrative rules and discard behavior

The Reporter agent produces only an optional plain-text narrative summary for
the Executive Summary; deterministic sections are authoritative. Prompts wrap
structured/case/event digests in per-run nonce `<<<UNTRUSTED:...>>>` delimiters
and offer no tools or secrets. The narrative must be plain text with no
Markdown headings/lists/links/images/tables/quotes/fenced code, no HTML, no
bare URLs, no UUIDs/artifact/case/invocation IDs/event seqs, and no bare CVE
identifiers; length is capped at 4000 runes.

If the narrative fails `report.ValidateNarrative` or model validation, the
engine discards it, keeps the deterministic report, adds the warning
`reporter narrative discarded: failed grounding validation`, appends the event
`report_narrative_discarded` (`reason: grounding_validation_failed`,
`report_case_item_id`), and records `narrative_discarded: true` on the
`report_created` event. Untrusted content from case items/evidence appears only
as escaped/sanitized data in deterministic sections; prompt-injection text
cannot add headings, change scope/policy or steer report rules.

`POST /api/v1/runs/{run_id}/report/rebuild` deterministically rebuilds the
report from current stored data (no LLM/network call), preserves the report
case item ID, and unconditionally drops any previous Reporter narrative because
it may contradict changed verification facts. When a narrative existed, the
rebuilt model gets warning `reporter narrative dropped on rebuild` and the
`report_rebuilt` event records `narrative_dropped: true`.

### Attack graph snapshot

The report graph section is a clean presentation graph from stored nodes/edges
and the latest snapshot sequence: deduped nodes sorted by type order
(`plan`, `agent`, `tool`, `approval_gate`, `report`, other) and ID, edges whose
endpoints exist, sorted deterministically. Mermaid is rendered as
`flowchart TD` with sanitized/escaped labels (quotes/brackets/pipes/HTML
neutralized) and length caps. `graph.json` mirrors the graph struct including
`snapshot_seq`, `nodes`, `edges` and `mermaid`; `graph.mmd` is the same Mermaid
source.

### Evidence, PoC references, citations and replay

- Appendix artifacts are metadata references (ID, kind, media type, size,
  SHA-256, trust, provenance, created time); artifact file content is never
  embedded in report Markdown/JSON.
- PoC references come from explicit PoC artifact references
  (`poc_artifact_id`, `poc_artifact_ids`, `poc`, `proof_artifact_id`,
  `exploit_artifact_id`, etc.) and `poc_runner` invocations. Every `POCRef`
  carries `replay_requirement`:
  `poc_runner approval required; report generation never executes PoC content`.
- Report generation and export **never execute** PoC or artifact content. PoC
  replay is only allowed through the sandboxed `poc_runner` tool with operator
  approval and its bound invocation hash.
- Citations include stored KB source/PoC metadata: `url` (http/https only),
  `cve_id`, `fetched_at`, `sha256`, `license_note`, `trust`.
- Stored content from target/web/KB/case items is treated as untrusted data:
  Markdown prose is escaped, raw HTML is escaped/forbidden, bare URLs are
  neutralized, and generated links are grounded only in stored references.

### Report content schema and legacy compatibility

The report case item (`kind: note`, title `Report`, reporter provenance) stores
`content_json`:

```json
{
  "report_kind": "report",
  "schema_version": 1,
  "language": "en",
  "markdown": "<EN markdown alias>",
  "markdown_en": "<EN markdown>",
  "markdown_vi": "<VI markdown>",
  "summary": "1 verified, 1 unverified, 1 rejected findings; 2 actions; persistence: not performed",
  "verified_findings": 1,
  "unverified_findings": 1,
  "rejected_findings": 1,
  "persistence": "not_performed",
  "graph_mmd": "flowchart TD\n...",
  "model": { "version": 1, "run_id": "...", "...": "..." }
}
```

Existing fields (`report_kind`, `markdown`, `summary`) remain populated for
backward compatibility. Legacy report items that only contain
`markdown`/`summary` still render in `GET /runs/{id}/report` and report listing,
while `GET /runs/{id}/report/model` returns `404 not_found` when no grounded
model exists. `summary` is deterministically derived from grounded counts and
persistence status only.

### Engagement rollup

`GET /api/v1/engagements/{id}/report` builds a deterministic engagement rollup
across all engagement runs (bounded at 500 runs):

- verified, unverified and rejected findings are aggregated separately;
  same-bucket findings that share CVE/title/asset/artifact evidence are deduped
  with contributor run IDs (`related_run_ids`);
- exploit actions and persistence timelines are unioned with `run_id`
  provenance; `persistence_not_performed` is true only when no run recorded
  persistence;
- scope/policy comes from the engagement; citations/PoCs/artifacts are deduped;
  graph nodes/edges are merged with unique IDs; run summary table is included;
- an engagement with no runs is valid (empty lists, `not performed`).

Rollup Markdown uses the same 9 headings and gating/grounding validation rules.
`GET /api/v1/engagements/{id}/report/export?lang=en|vi` packages the rollup with
`kind: engagement_report` and `engagement_id` (no `run_id`) in the manifest.

## Report APIs

All routes require authentication (`401 unauthorized` when missing/invalid).
Errors use JSON `{"error":{"code":"...","message":"..."}}`; internal errors are
sanitized to `internal_error` / `internal server error` without DB details or
raw content.

| Method | Route | Purpose |
|---|---|---|
| `GET` | `/api/v1/runs/{id}/report` | Latest report case item for the run (`{"report": ...}`); `404` if none/missing run. |
| `GET` | `/api/v1/runs/{id}/report/model` | Grounded model JSON (`run_id`, `case_item_id`, `model`); `404` if no report/model. |
| `POST` | `/api/v1/runs/{id}/report/rebuild` | Deterministically rebuild stored report from current run data; drops stale narrative; `404` if no report/run. |
| `GET` | `/api/v1/runs/{id}/report/export?lang=en\|vi` | Download run report ZIP (`application/zip`); `400` invalid lang; `404` no report/run. |
| `GET` | `/api/v1/reports` | List runs with reports (`engagement_id`, `limit` 1..100 default 20, `offset` 0..1000000). |
| `GET` | `/api/v1/engagements/{id}/report` | Engagement rollup `{engagement_id, generated_at, model, markdown_en, markdown_vi}`. |
| `GET` | `/api/v1/engagements/{id}/report/export?lang=en\|vi` | Download engagement rollup ZIP; `400` invalid lang; `404` unknown engagement. |
| `PATCH` | `/api/v1/runs/{id}/case-items/{item_id}` | Set finding/case verification status (`open\|verified\|rejected\|closed`). |
| `GET` | `/api/v1/runs/{id}/case-items/{item_id}` | Read a single case item in the run. |

Report listing entries include: `run_id`, `engagement_id`,
`engagement_name`, `run_status`, `run_goal`, `report_case_item_id`, `title`,
`summary` (sanitized, bounded 300), `verified_findings`,
`unverified_findings`, `rejected_findings`, `persistence`
(`present|not_performed|""`), `languages` (`en`/`vi` availability based on
stored markdown), `created_at`, `updated_at`. Results are ordered by
`updated_at` desc then `run_id` asc; unknown `engagement_id` is `404`, invalid
pagination is `400`.

Export audit events are appended with IDs/counts only (no report content or
secrets): `report_exported` (run id, lang, file_count, size_bytes,
skipped_count) and `engagement_report_exported` (engagement id, same counters).
Report lifecycle events include `report_created`, `report_narrative_discarded`,
`report_rebuilt`, and `case_item_status_updated`.

### ZIP export contents, manifest and caps

Every run or engagement export ZIP contains:

- `report.md` — selected language Markdown;
- `report.json` — report model (`Model`) or rollup (`EngagementRollup`) JSON;
- `graph.json` — clean graph JSON (`snapshot_seq`, `nodes`, `edges`, `mermaid`);
- `graph.mmd` — Mermaid `flowchart TD` source;
- `manifest.json` — export manifest;
- `poc/` — referenced PoC artifact bytes;
- `evidence/` — referenced evidence artifact bytes.

`manifest.json` schema version `1`:

```json
{
  "schema_version": 1,
  "generated_at": "...",
  "kind": "run_report | engagement_report",
  "run_id": "optional for run_report",
  "engagement_id": "...",
  "language": "en | vi",
  "files": [{"path":"report.md","sha256":"...","size":123,"kind":"report","trust":"generated","provenance":"report_builder"}],
  "skipped": [{"artifact_id":"...","reason":"too_large"}]
}
```

Manifest `files` never lists `manifest.json` itself; each listed path, SHA-256
and size matches the exact bytes in the ZIP. ZIP entries are sorted and use
deterministic timestamps/modes for the fixed clock; directories `poc/` and
`evidence/` are always present even when empty. Artifact files are stored
non-executable (mode `0644`, no exec bits).

Caps and behavior:

- per-artifact cap **2 MiB** (`MaxExportArtifactBytes`);
- cumulative PoC + evidence cap **32 MiB** (`MaxExportTotalEvidenceBytes`);
- final ZIP cap **64 MiB** (`MaxExportZIPBytes`; failure returns a sanitized
  internal error);
- artifacts are deduped by ID then by SHA-256; the first occurrence in
  deterministic order is packaged, later duplicates are listed in `skipped`;
- stored metadata size/SHA-256 are verified against actual bounded bytes;
  metadata/content mismatches are skipped with `integrity_mismatch`;
- fixed skip reasons: `missing`, `unreadable`, `too_large`,
  `total_cap_reached`, `duplicate`, `integrity_mismatch`; skipped artifacts are
  never added to the ZIP;
- artifact bytes are read through `artifacts.Store` bounded reads (confined to
  the artifact directory, symlink-safe); never executed or interpreted.

Filenames are confined/sanitized: ZIP artifact names use `poc-<id>-<provenance>`
or `evidence-<id>-<provenance>` with only `[A-Za-z0-9_-]` (max 96 chars), no
`..`, slashes, NUL or hidden traversal; collisions get deterministic `-2`, `-3`
suffixes. Download filenames sanitize the run/engagement ID to the same strict
alphabet (`report-<id>.zip`, `engagement-report-<id>.zip`) so header injection
is impossible.

Export responses set:

- `Content-Type: application/zip`
- `Content-Disposition: attachment; filename="report-<id>.zip"` (or
  `engagement-report-<id>.zip`)
- `X-Content-Type-Options: nosniff`
- `Cache-Control: no-store`
- `Content-Length`

ZIP export uses a bounded 30s context; environment/provider/API keys, tokens
and raw invocation arguments never appear in report Markdown/JSON, manifest,
ZIP bytes/entries or export audit events.

## Token statistics

All stats routes require authentication; internal failures return sanitized
`500 internal_error` without SQL/table details or secrets.

### `GET /api/v1/stats/usage`

Legacy behavior (no `group_by` query parameter) returns exactly:

```json
{"data":[{"model":"...","provider_profile_id":"...","agent_role":"...","input_tokens":0,"output_tokens":0,"total_tokens":0,"requests":0}]}
```

Rows are grouped by `(model, provider_profile_id, agent_role)` and ordered by
`total_tokens` desc then `model`, `provider_profile_id`, `agent_role` asc.
`provider_request_id` is never selected/returned.

Enhanced behavior with `group_by` accepts exactly one of:

| `group_by` | Bucket key field | Notes |
|---|---|---|
| `model` | `model` | Sum per model. |
| `provider` | `provider_profile_id` | Sum per provider profile. |
| `agent_role` | `agent_role` | Includes every observed role, including `supervisor`, `planner`, `recon`, `analyst`, `exploit`, `verifier`, `reporter`, `curator`. |
| `run` | `run_id` | Empty/null run IDs group as an omitted key. |
| `day` | `day` | UTC calendar day `YYYY-MM-DD` (`created_at` stored in UTC layout). |

Response shape:

```json
{
  "group_by": "model",
  "data": [{"model":"...","input_tokens":0,"output_tokens":0,"cache_read_tokens":0,"cache_write_tokens":0,"reasoning_tokens":0,"total_tokens":0,"requests":0,"estimated_requests":0,"latency_ms":0,"avg_latency_ms":0}],
  "totals": {"input_tokens":0,"output_tokens":0,"cache_read_tokens":0,"cache_write_tokens":0,"reasoning_tokens":0,"total_tokens":0,"requests":0,"estimated_requests":0,"latency_ms":0,"avg_latency_ms":0},
  "limit": 100,
  "offset": 0
}
```

- Bucket key fields for other dimensions are omitted (`omitempty`).
- `avg_latency_ms` is integer `latency_ms / requests` (0 when no requests).
- Buckets are ordered deterministically by `total_tokens` desc then group key
  asc.
- `totals` reflects the full filtered set, independent of `limit`/`offset`.

Filters (apply to legacy and breakdown):

| Param | Meaning |
|---|---|
| `model` | Exact model match. |
| `agent_role` | Exact role match. |
| `provider_profile_id` | Exact provider profile ID match. |
| `run_id` | Optional run filter; 1..128 printable ASCII (no spaces/control chars). |
| `since`, `until` | RFC3339 timestamps, converted to UTC; inclusive `>=`/`<=`; `since` must be <= `until`. |

Pagination (`group_by` mode):

- `limit` integer: default 100; `0` falls back to 100; values above 500 are
  capped to 500; negative/non-integer returns `400`.
- `offset` non-negative integer; negative/non-integer returns `400`.
- Unknown/mixed-case `group_by` (including SQL-injection strings), invalid
  dates, reversed ranges or invalid `run_id` return `400 bad_request` with
  fixed messages (never SQL/driver details).

Empty results return `"data":[]` (not `null`).

### `GET /api/v1/stats/overview`

Returns a compact dashboard overview:

```json
{
  "generated_at": "...",
  "usage": {
    "totals": {"input_tokens":0,"output_tokens":0,"cache_read_tokens":0,"cache_write_tokens":0,"reasoning_tokens":0,"total_tokens":0,"requests":0,"estimated_requests":0,"latency_ms":0,"avg_latency_ms":0},
    "by_role": [{"agent_role":"supervisor","total_tokens":0,"requests":0,"...":"..."}]
  },
  "kb": {"total":0,"ready":0,"pending":0,"needs_review":0,"stale":0,"kev":0,"has_poc":0,"has_writeup":0,"products":0,"sources":0,"writeups":0,"pocs":0,"last_updated":"...","last_checked_at":"..."},
  "runs": {"total":0,"by_status":{"completed":0}}
}
```

- `usage.totals` sums all usage records; `usage.by_role` always includes the
  eight canonical roles in order (`supervisor`, `planner`, `recon`, `analyst`,
  `exploit`, `verifier`, `reporter`, `curator`), filling zero metrics for roles
  without usage (non-built-in roles are appended sorted).
- `kb` mirrors KB dataset stats (counts by status, KEV/PoC/writeup flags,
  product/source/writeup/PoC counts, last update/check timestamps if any).
- `runs` counts all runs by status and total.
- Responses never include provider request IDs, API keys, tokens, raw KB hashes
  or dataset internals.

## Logs, audit and system logs

### Audit events: `GET /api/v1/logs/events`

Returns `{"data":[event...], "verify":{"ok":true}}` in ascending `seq` order.
Optional filters:

- `run_id` — exact run ID.
- `kind` — exact event kind.
- `actor_type` — e.g. `system`, `tool`, `operator`, `agent`.
- `actor_id` — exact actor ID.
- `since`, `until` — RFC3339/RFC3339Nano timestamps (UTC, inclusive).
- `after_seq` — non-negative integer; returns seq > `after_seq`.
- `limit` — integer 1..500, default 100.

Invalid query values return `400 bad_request`. Every response verifies the full
append-only hash chain (`events` rows linked by `prev_hash`/`hash`). If the
chain is broken, the endpoint still returns `200` with the events and
`verify.ok=false` plus a fixed sanitized error (`event chain verification
failed`), never raw hash/SQL details.

### Audit export: `GET /api/v1/logs/audit/export`

Streams matching audit events as newline-delimited JSON (one event object per
line, ascending `seq`, each line ending with `\n`). Same filters as
`/logs/events`, except `limit` is 1..10000 with default 10000.

Headers:

- `Content-Type: application/x-ndjson`
- `Content-Disposition: attachment; filename="audit-events.jsonl"`
- `X-Content-Type-Options: nosniff`
- `Cache-Control: no-store`
- `X-Audit-Verify-Ok: true|false`
- `X-Audit-Truncated: true|false` (true when more matching events exist beyond
  the returned limit)
- `X-Audit-Exported: <count>`

Each exported event includes its hash-chain fields (`seq`, `prev_hash`, `hash`).
The export itself appends an `audit_log_exported` operator event **after** the
query result is computed, with sanitized payload:
`{"filters":{...},"count":N,"truncated":bool,"verify_ok":bool}` — it does not
include event payloads or secrets, and is not part of the same export response.
Failed exports (invalid query or store error) do not append the audit event.
If the chain was already tampered, export still returns `200` with
`X-Audit-Verify-Ok: false` and `verify_ok: false` in the audit payload.

### System JSONL logs and rotation

`rtd` writes `rtd.jsonl` and `rtw` writes `rtw.jsonl` using `log/slog` JSON
handlers composed with `io.MultiWriter(os.Stdout, RotatingWriter)`:

| Environment variable | Default | Validation | Meaning |
|---|---|---|---|
| `PWNIX_LOG_DIR` | `<PWNIX_DATA_DIR>/logs` (default data dir `~/.pwnix`, container `/data/logs`) | trimmed; relative resolved absolute | Directory for rotating system logs. |
| `PWNIX_LOG_MAX_MB` | `10` | integer 1..1000 | Max active log file size in MiB before rotation. |
| `PWNIX_LOG_MAX_FILES` | `5` | integer 1..50 | Total files kept including active (`rtd.jsonl`, `rtd.jsonl.1`..`rtd.jsonl.(N-1)`). |

Rotation semantics (`internal/logging.RotatingWriter`):

- directory created `0700`, files `0600`; existing active file is appended;
- when a non-empty write would exceed max bytes, active rotates to `.1`,
  older backups shift, oldest is pruned; `MaxFiles<=1` keeps only active;
- a single write larger than the max is written once to a fresh/empty active
  file without looping;
- rotation errors are best-effort and fall back to appending; concurrent writes
  are mutex-protected; logger startup failure falls back to stdout with a
  warning;
- log lines never intentionally contain provider/intel keys, tokens, prompts or
  raw untrusted content; structured fields use sanitized metadata.

### System logs API

`GET /api/v1/logs/system` returns available allowlisted files and a bounded tail
of the selected file:

- query `file` optional; must match `^(rtd|rtw)\.jsonl(\.[1-9][0-9]*)?$`;
  default selection prefers `rtd.jsonl`, then `rtw.jsonl`, else first file;
- query `limit` default 100, integer 1..500;
- query `level` optional exact case-insensitive match of `debug`, `info`,
  `warn`, `error`; JSON lines with matching `level` are kept; non-JSON lines are
  wrapped/skipped when a level filter is active;
- response:
  `{"files":["rtd.jsonl","rtd.jsonl.1"],"file":"rtd.jsonl","entries":[...],"truncated":false}`;
- `entries` are parsed JSON objects in file order; invalid/oversized lines are
  returned as `{"raw":"..."}` with control characters stripped and bounded to
  4 KiB; tail read is bounded to the last 256 KiB and line parsing to 32 KiB
  per line; `truncated=true` when the byte tail cap or `limit` dropped earlier
  entries.

`GET /api/v1/logs/system/export?file=<name>` downloads one allowlisted regular
log file:

- `file` required and allowlisted; missing file `404 not_found`;
- export size cap **16 MiB** (`413 too_large` when exceeded);
- headers: `Content-Type: application/x-ndjson`,
  `Content-Disposition: attachment; filename="<file>"`,
  `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`,
  `Content-Length`;
- appends sanitized `system_logs_exported` operator audit event with
  `{"file":"...","size_bytes":N}` only on success (no content/secrets).

Path safety and errors:

- filenames with `/`, `\`, NUL, `..`, absolute paths, non-allowlisted names,
  `.0`, multi-digit malformed suffixes or invalid patterns return
  `400 bad_request`;
- symlinks and non-regular files are rejected (`400 bad_request`) and excluded
  from `files`; resolved paths must remain inside resolved `LogDir`;
- missing allowlisted file -> `404 not_found`; unconfigured/empty `LogDir` ->
  list returns empty arrays (`200`) and export returns `503 unavailable`
  (`unavailable`); invalid `limit`/`level`/`file` -> `400 bad_request`; store
  read failure -> sanitized `500 internal_error`.

All audit/system log/stat endpoints require authentication and never emit
provider/intel keys, auth tokens or raw untrusted content.

## UI workflows

The web UI (`/en|vi/reports`, `/stats`, `/logs`) mirrors the APIs:

- **Reports** — lists reports from `GET /api/v1/reports`, selects a run, toggles
  EN/VI Markdown (`markdown_en`/`markdown_vi` fallback `markdown`) using safe
  text rendering (no raw HTML), shows verified/unverified/rejected counts,
  persistence `not performed` badge, graph Mermaid/JSON preview, finding list
  with Verify/Reject/Reopen actions (`PATCH` case item + rebuild/refresh), and
  download buttons for run ZIP and engagement rollup preview/export. Loading,
  empty, error and invalid-token states are handled with EN/VI messages.
- **Stats** — filter by time/model/role/provider/run, select group-by
  model/provider/role/run/day, view bucket tables/charts with token metrics and
  totals, dataset overview cards (KB statuses/PoC/writeup, runs), and role
  breakdown including supervisor/planner/reporter/curator.
- **Logs** — tabs for Audit events and System logs; audit filters (run, after
  seq, kind, actor type, since/until, limit), hash-chain verify badge, JSONL
  export; system log tail viewer with file/level/limit and export; text-only
  safe rendering, no raw HTML, clear empty/error/loading states.

## Troubleshooting

- **Report 404 on a completed run**: the report node persists a `note` case item
  only after successful validation; check run events for `report_failed`/failed
  report node and logs. `POST /report/rebuild` requires an existing report case
  item.
- **Finding still in Appendix after verification**: verification status changes
  do not edit the stored report automatically; call
  `POST /api/v1/runs/{id}/report/rebuild` and confirm the finding case item
  status is `verified`.
- **Narrative missing / warning present**: the Reporter narrative was rejected
  by grounding validation (`report_narrative_discarded` event) or dropped on
  rebuild (`reporter narrative dropped on rebuild`); deterministic sections are
  complete and authoritative.
- **Report export fails**: check run/report exists (`404`), language is
  `en|vi` (`400`), and stored case data passes grounding validation (`500
  failed to build/validate/export report`). Oversized artifacts are skipped and
  listed in `manifest.json.skipped`; artifacts over caps are never included.
- **ZIP missing artifacts**: inspect `manifest.json` `skipped` reasons
  (`missing`, `unreadable`, `too_large`, `total_cap_reached`, `duplicate`,
  `integrity_mismatch`). `too_large` is >2 MiB per artifact; cumulative
  PoC/evidence cap is 32 MiB; ZIP cap is 64 MiB.
- **Empty stats or wrong day bucket**: check filters (`since`/`until` RFC3339,
  UTC conversion) and that `usage_records` have expected `created_at`/roles;
  day buckets are UTC calendar days. Legacy response is `{"data":[...]}`; use
  `group_by` for breakdown/totals. Invalid `group_by`/bounds return `400`.
- **Audit export says verify false**: an event hash/prev_hash was modified or
  rows were removed/inserted out of chain order. The API/export do not repair
  the chain; investigate the store and restore from backup. Export still
  writes an `audit_log_exported` event with `verify_ok: false`, keeping the
  broken chain evident.
- **System log viewer empty or 503**: confirm `PWNIX_LOG_DIR` exists/writable by
  `rtd`/`rtw` and contains allowlisted `rtd.jsonl`/`rtw.jsonl` files; export
  requires configured `LogDir` and a specific allowlisted file name. A
  `413 too_large` means the file exceeds 16 MiB.
- **System logs not rotating**: check `PWNIX_LOG_MAX_MB` (1..1000, default 10) and
  `PWNIX_LOG_MAX_FILES` (1..50, default 5); total files include the active file.
  Invalid env values fail startup with a clear config error.
- **401 on API/UI**: all M5 routes require the local auth token (`Authorization:
  Bearer <token>` or session cookie from `/api/v1/auth/login`).

## Security invariants

- Every report/export/case/stats/log/system/audit route is auth-protected and
  returns sanitized errors; internal SQL/driver errors, stored content and
  secrets are never echoed.
- Secrets (provider/intel keys, auth tokens, raw invocation arguments, env fake
  keys) never enter report content, ZIP archive/manifest, stats responses,
  events/audit exports, system logs or KB/overview outputs.
- Grounding validation is fail-closed: fabricated IDs, URLs, CVEs, citations,
  graph nodes or missing/reordered headings fail validation; unverified/rejected
  findings cannot appear outside the Appendix.
- Prompt injection in case items, evidence, tool output or Reporter responses is
  treated as untrusted data; input is nonce-wrapped/escaped and injected
  headings/instructions/fabricated identifiers cannot alter scope, policy,
  headings or grounded sections. Unsafe Reporter narratives are discarded with
  warnings/events.
- PoC/artifact content is never executed during report generation or export;
  replay requires `poc_runner` with operator approval bound to the invocation
  hash. Approval hash/scope snapshot/expiry/status mismatches reject without
  invoking sandbox; out-of-scope requests fail scope checks; policy denies
  disallowed packs and expired authorization.
- Export paths are confined and sanitized (no traversal/absolute/symlink),
  artifact bytes are read bounded inside the artifact directory, and size caps
  bound memory/ZIP/tail behavior.
- Audit events remain append-only and hash-chained; verification detects
  tampering and reports a sanitized error; exports are audited after query.
- System log reads are restricted to allowlisted regular files inside `LogDir`
  with symlink/traversal rejection, bounded tails, raw-line sanitization and
  export size cap.
- UI renders report/log content as text (safe Markdown/no raw HTML) and never
  auto-fetches citations.

## Tests and verification

M5 coverage lives in:

- `internal/report/{build,render,validate,export,rollup}_test.go` — grounded
  model, validator/ledger, EN/VI rendering, graph/Mermaid, rollup dedupe,
  ZIP export caps/skips/traversal/security/determinism.
- `internal/engine/report_node_test.go` and
  `internal/api/{reports_test.go,reports_export_test.go}` — engine report node,
  verification rebuild/gating, API routes, auth, headers, audit events.
- `internal/api/{stats_test.go,logs_test.go,system_logs_test.go}` — stats
  legacy/breakdown/overview, audit filters/export/tamper, system logs
  tail/export/rotation/path safety.
- `internal/logging/rotate_test.go` and `internal/config/config_test.go` —
  rotating JSONL writer, env parsing/validation.
- `internal/api/report_stats_logs_e2e_test.go` — full real engine + SQLite +
  artifacts + fake SSE LLM + httptest API flow: worker findings → API PATCH
  verification → rebuild → EN/VI 9 headings/gating → citation/PoC grounding →
  prompt-injection evidence/narrative discard → engagement rollup dedupe → run
  and engagement ZIP manifest/hashes/caps/no-secrets/PoC-never-executed; plus
  seeded all-role usage stats, audit JSONL export/verification, rotating system
  logs tail/export, chain tamper detection.
- `internal/api/report_stats_logs_security_test.go` — auth 401 for every new M5
  route, sanitized DB/report/rebuild errors, query bounds/group_by injection,
  case status 400, system log traversal/absolute/symlink/413, tampered chain
  header/API false, scope/policy denial regression, and approval invocation-hash
  tamper rejection with zero sandbox calls.
- Container hardening assertions remain covered by
  `internal/sandbox/manager_test.go` (cap-drop `ALL`, `no-new-privileges`,
  read-only rootfs, non-root user, no host mounts/socket, network isolation) and
  `internal/toolexec/executor_test.go` (scope snapshot/hash, approval status,
  expiry, double-claim).

Run in Docker only:

```bash
docker compose run --rm gotool sh -c 'go test ./internal/report ./internal/engine ./internal/api ./internal/logging ./internal/store -count=1'
docker compose run --rm gotool sh -c 'go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && go build ./...'
docker compose run --rm web sh -c 'npm test && npm run build'
```

## Migration note

M5 adds **no new database migration**: report/model persistence uses existing
`case_items`, `events`, `artifacts`, `tool_invocations`, `graph_snapshots`,
`usage_records`, KB tables and scope/policy tables. The latest migration is
`00006_m4_kb.sql`; if a later migration or the V2 series is introduced before
it executes, renumber goose prefixes consistently so ordering stays monotonic.

## Related guides

- [Attack coverage and M9 assigned-target validation](attack-coverage.md)

## Web console notes (Tactical Telemetry overhaul)

- **Stats** now shows one filter bar, one unit-labelled token chart (`Total tokens`), a totals band and one breakdown table with a totals row; estimated values are explicitly flagged. Check the breakdown table for per-group requests/tokens/latency and use the group-by selector to switch dimensions.
- **Logs** keeps Audit events and System logs tabs. Audit chain verification failures render a red failure state with the error (never an all-clear), unknown verification is preserved as unknown in JSON export, and *Export JSONL* downloads the current applied filter scope. Payload details expand in-place per row.
- **Reports** show Final/Interim status derived from run status and expose evidence in the report surface; target proof is readable on authorized detail/report surfaces while operator secrets never render. Use the report language selector independently from the UI locale.
- Raw JSON/technical parameters remain available under closed Advanced disclosures; the default view is the end-user summary. See [UI operations](ui-operations.md) for evidence reveal/copy/download, redacted sharing copies, error recovery and runbook steps.
