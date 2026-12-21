# Universal Report / PoC Engine (V2 U4)

This guide documents the U4 universal report/PoC engine layered on top of the
M5 report baseline (`internal/report`): canonical finding/evidence/PoC model,
four deterministic report profiles in EN/VI, grounded validation and narrative
repair/fallback, sanitized reproducible PoC packages, shared single-use
approvals, hardened sandbox replay, profile exports (ZIP/HTML/JSON/Markdown/
ATT&CK Navigator) and the Reports/PoC API + UI.

Related guides: [Reporting, Stats & Logs](reporting-stats-logs.md),
[Evidence Capture](evidence-capture.md), [V2 APT Pack & Playbooks](v2-apt-pack-playbooks.md).

## 1. Canonical document model and grounding

`internal/report.BuildDocument` builds `report.Document` (version 2) from stored
rows only:

- U1 canonical `findings` for the engagement/run, linked `evidence`, `pocs`,
  `poc_runs`, `attack_steps`, `persistence_items` and `cleanup_actions`;
- legacy M5 case-item findings/actions/persistence/citations through the
  existing `BuildRunReport`/`BuildEngagementRollup` helpers (adapted with
  `Canonical=false`, deduped by canonical finding ID or shared artifacts);
- engagement/scope/policy metadata and the M5 graph snapshot;
- KB/CVE citations grounded in stored metadata only (`http`/`https` only).

Document strings are sanitized (control characters removed, raw HTML/unsafe
URIs neutralized), redacted with the shared `vault.Redactor` plus the U4
secret/Authorization/API-key/password patterns, PII-scrubbed by default
(emails/phones become plain-text `[USER_EMAIL]`/`[PHONE]`; `IncludePII: true`
explicitly opts out for direct callers), bounded and deterministically ordered.
`BuildDocument` fails closed unless Store, Verify and Redactor are non-nil; a
final serialized-document scan returns `ErrRedactionLeak` if any vault secret,
pattern, header or (by default) PII still changes the output.

**Verification gate:** a canonical finding enters main sections only when
`findings.status = verified`, the latest PoC is `verified` with matching
`verification_hash = sha256(poc_id + script_artifact_id + expected_check_json)`,
and matching `lab_replica` passing `poc_runs` meet
`verify.Service.RequiredLabReplays(finding)`:

- standard policy: `max(1, MinLabReplays)` (default 1);
- `research_repro` policy: at least 2 matching `lab_replica` passes even when
  `MinLabReplays=1`;
- `in_scope_target` passes never count; mismatched hashes/expected checks never
  count.

Unverified/candidate/rejected/insufficient findings go to the appendix with a
reason (`unverified`, `candidate`, `rejected`, `poc_not_replayed`,
`insufficient_lab_replays`). Persistence is marked `not performed` unless a
stored persistence item, event marker or attack step evidences it. CVSS
vector/score is emitted only from valid stored metadata (`CVSS:3.1/...`, score
0..10); otherwise omitted and rendered as `CVSS not recorded`. `InputHash` is
the SHA-256 of canonical JSON excluding `generated_at`, `input_hash`, `warnings`.

## 2. Report profiles and localization

`ProfileHeadings(profile, lang)` defines exact deterministic EN/VI headings:

| Profile | EN headings |
|---|---|
| `bug_bounty` | Title; Severity & CVSS; Affected Asset; Summary; Steps to Reproduce; PoC Script; Impact; Evidence; Remediation; References |
| `client_redteam` | Executive Summary; Scope & Authorization; Methodology; Recon & Attack Surface; Findings; Exploitation Results; Persistence & Evasion Timeline; Impact, Remediation & Detection; Attack Graph Snapshot; Appendix |
| `apt_attack` | ATT&CK Matrix Coverage; Attack Timeline; Persistence & Evasion; Cleanup & Rollback Attestation; Detection Opportunities; Indicators; Environment & Scope; Appendix |
| `technical_writeup` | Root Cause; Exploitation Reasoning; PoC Walkthrough; Fix & Remediation; Verification & Reproducibility; References |

VI headings are hardcoded in the same table (independent of UI locale). Both
Markdown and standalone HTML derive from the same structured `Block` values
(`heading|paragraph|list|code|table|link`). Untrusted titles/evidence are
neutralized against raw HTML, Markdown heading/list/fence/link injection; links
are only grounded `http|https` citations. Persistence sections in
`client_redteam`/`apt_attack` always include the exact `not performed` phrase
when unevidenced. APT environment (`lab|production`) matches the stored
engagement.

## 3. Grounding validator, severity/impact and narrative repair

`ValidateDocument(doc, ledger, redactor)` and `ValidateProfileRendered(rr, doc,
ledger, redactor)` collect deterministic errors and reject:

- unknown evidence/PoC/action/attack-step/cleanup/indicator IDs, fabricated
  event sequences or citation URLs, grounded-field tampering (status, severity,
  CVSS, techniques, cleanup status);
- unverified findings in main sections, missing appendix reasons, unbounded
  sizes, missing required bug-bounty fields for verified findings, high/critical
  findings without impact+remediation;
- raw HTML/script/unsafe URI schemes, unknown block kinds, unsafe/ungrounded
  links, duplicate/reordered top-level headings, Markdown/blocks mismatch;
- vault-exact secrets (`redactor.RedactString` changes output), secret patterns
  (bearer/API keys/JWT/private keys/cookie/auth headers, redacted placeholders
  allowed) and missing `not performed`/APT environment mismatches.

`RenderWithRepair(ctx, doc, lang, narrate, maxRepairs)` caps repairs at 2
(total attempts ≤3). Deterministic document/profile validation failures return
`ErrReportValidationFailed` and are never repaired or persisted. Narrative text
must be plain text (no HTML/Markdown/URLs/UUIDs/CVE/ATT&CK/CWE/CVSS/secrets,
severity words only when grounded). On success the narrative is inserted after
the first heading; on persistent validation failure or narrator error it is
discarded, the validated deterministic report is returned with
`NarrativeStatus.Dropped=true` + a deterministic warning, and the caller records
`report_narrative_dropped` (reason `grounding_validation_failed|narrator_error`).

`agents.ReporterRequest` adds `Profile`, `SectionDigest` and
`ValidationErrors`; the Reporter remains tool-less, includes the profile
outline, and nonce-wraps all digest/validation-error content (never in the
system prompt).

## 4. PoC packages, expected checks and SecurityCheck

`internal/poc` supports `python` (`poc.py`/`python3`), `bash` (`poc.sh`/`bash`)
and `http` (`poc.http`/`curl`); any other language returns
`ErrUnsupportedLanguage`.

- `ExpectedCheck` (one kind per package): `marker` (exact case-sensitive
  substring ≤200), `status` (decimal exit code 0..255), `http_status` (100..599)
  or `json_path` (`$.a.b`, ≤8 alphanumeric/underscore segments compared to a
  string/number/bool string value). `ValidateExpectedCheck` rejects invalid
  combinations.
- `SecurityCheck(ctx, in)` evaluates the single expected check AND balanced
  safety invariants: `ContainerCleaned && CleanStateVerified && ScopeVerified`.
  Output is bounded (default/max 256 KiB each), fixed reason codes only
  (`expected_mismatch`, `json_path_missing`, `cleanup_not_verified`,
  `clean_state_not_verified`, `scope_not_verified`, `invalid_input`,
  `output_too_large`), never output content.
- `BuildPackage` requires a verified finding, stored PoC script artifact
  (bounded ≤256 KiB, text-only), valid expected check and matching
  language/entrypoint. It builds a deterministic README (prerequisites,
  one-command run with `<TARGET>`/`<TOKEN>` placeholders, expected result,
  Safety & Cleanup, license note), sanitized entrypoint, optional
  `requirements.txt` only when declared and validated
  (`[A-Za-z0-9._-]+`), optional config placeholder template, and canonical
  `metadata.json` manifest. Manifest `CreatedAt` comes from `pocs.created_at`,
  never wall clock; `ManifestSHA256 = sha256(metadata.json)`; file SHA-256/size
  match bytes; two builds are byte-identical.
- `Sanitize(data, redactor, opts)` applies vault exact-secret redaction plus
  pattern scrubbing for all Authorization schemes (Bearer/Basic/Digest/token/
  etc.), Proxy-Authorization, Cookie/Set-Cookie, password/API-key assignments,
  provider tokens (`sk-`/`AKIA`/GitHub/Slack/JWT), private-key blocks and
  optional PII placeholders. Placeholders are plain text (`[REDACTED_SECRET]`,
  `[USER_EMAIL]`, `[PHONE]`) so they can never become raw tags in HTML; the
  sanitizer is idempotent for final leak scans and never mutates input.
  Structured JSON documents are sanitized recursively: arrays/objects and
  nested/escaped JSON strings are walked (accepting all JSON whitespace and
  bounded multi-layer escapes); credential/header keys (case-insensitive,
  trimmed, with Unicode format/zero-width characters stripped) such as
  `password`/`passwd`/`secret`/`client_secret`/`api_key`/`token`/`session`/
  `cookie`/`authorization`/`private_key`/`mnemonic`/`seed`/`wif`/`xprv`/
  `authorization_code`/`certificate`/`ssh_key` have scalar, array and nested
  values replaced by `[REDACTED_SECRET]` while preserving valid JSON and key
  formatting; a value is skipped only when it is already exactly a
  `[REDACTED_SECRET]`/`[REDACTED]` placeholder (never based on key shape
  alone), including attacker-composed keys that mimic sanitized key/value
  pairs. JSON keys also pass through header/PII/redactor rules. Safe metadata
  keys allowlisted from credential redaction are `token_scope_hash`,
  `key_fingerprint`, `public_key`, `key_id`, `token_type` and
  `password_policy`; benign lookalikes such as `secretary`, `credential_id`,
  `secret_name` and `oauth` are not redacted. Non-JSON header/credential
  fallback folds SP/HTAB continuation lines, handles single/double-quoted
  multiline values and unclosed quotes fail-closed, scrubs unquoted multiline
  continuations, accepts newline separators, arrays, quoted/unquoted values
  and arbitrary backslash escapes, and applies structural patterns before the
  vault default assignment patterns so a key is never removed before its
  continuation span is scrubbed. Sanitization is followed by an **independent
  over-approximate residual detector** (`DetectResidualCredentialLeak` /
  `ScanCredentialResidual`) that shares no matching/scanner code with the
  sanitizer: it normalizes Unicode format/C0/C1 controls, U+FFFD and invalid
  UTF-8, tokenizes camelCase/separator/compact credential components
  anywhere, recursively decodes JSON/backslash/HTML-unescape layers, flags
  placeholder suffixes and credential-looking JSON keys/values, and checks
  vault exact secrets, token patterns and optional PII. False positives are
  accepted deliberately; explicit safe metadata allowlist keys and
  placeholder-only values stay clean. `Sanitize` runs the detector on every
  scrub/layer output, retries bounded passes, and if suspicious residual
  content remains returns `ErrResidualSecret` with fail-closed `[REDACTED]`
  data (never raw input). Validators (`hasPOCSecretPattern`,
  `hasSecretPattern`, `hasPIIPattern`, `validateExportEntry`,
  `ValidatePackage`, `ValidateDocument`) and report/PoC/HTML/ZIP export paths
  invoke the independent detector on raw and final artifact/entry content
  (including JSON decode/unescape/HTML boundaries) and refuse to write on a
  detector hit, not merely on sanitizer edits. Plain-text structural
  scrubbing is line/trigger-prefiltered and avoids duplicate full-document
  scans; sanitizer and detector calls are bounded by
  `MaxSanitizeInputBytes` (16 MiB), a 10-second cooperative sanitizer
  deadline (`ErrSanitizeInputTooLarge`/`ErrSanitizeDeadlineExceeded`), a
  maximum JSON/escape nesting depth (64) and a view/work budget (bounded
  views, depth and byte work), failing closed rather than stalling or
  silently succeeding on budget exhaustion. The report sanitizer preserves
  fail-closed `[REDACTED]` data on sanitizer errors and never reintroduces raw
  input.
- **Threat model / residual risk:** the invariant is fail-closed handling of
  credential-like text that the system can parse as UTF-8 text, JSON,
  escaped/backslash layers, HTML entities/tags, headers, assignments, quoted
  or continuation values, or structured JSON keys/values. Control/C1/U+FFFD
  obfuscation, invalid UTF-8 bytes, split keywords/noise/wrappers, composed
  keys and placeholder suffixes are normalized before detection; parser
  failures, depth/budget/size/deadline exhaustion and detector hits always
  fail closed. Non-goals / residual risk: arbitrary binary/media streams,
  compressed/encrypted/steganographic or otherwise unparseable payloads,
  secrets not registered in the vault and not matching token/PII patterns,
  and semantic secrets expressed only in natural-language prose without a
  credential-like structure cannot be proven absent by text scanning; such
  opaque content must be rejected, capped, excluded or handled by separate
  byte-level policy rather than assumed clean. A detector hit is a hard
  refusal to export, not a warning.
- `Preview(pkg)` returns bounded redacted metadata/excerpts (≤4 KiB/file,
  ≤32 KiB total), redaction count and warnings.
- `ValidatePackage(pkg, ledger, redactor)` checks path safety (relative clean
  `[A-Za-z0-9._/-]`, no `..`/absolute/NUL), roles, single entrypoint, caps,
  hashes/manifest identity, mandatory README content/sections, strict
  manifest/`expected_check_json`/stored expected-check equality, U1
  verification-hash formula, verification gating and absence of
  secrets/PII patterns.

## 5. poc.Service, shared approvals and replay

`poc.NewService` requires Store/Artifacts/Verify/Redactor/Approvals; Executor
and Scope may be nil at construction (package/preview still work; execution
paths fail closed with `ErrExecutorUnavailable`/`ErrScopeUnavailable`).
Defaults: `DefaultTimeout=120s`, `SandboxImageRef=pwnix-sandbox-web:local`.

Methods: `BuildPackage`, `StorePackage`, `BuildStorePackage`, `PreviewPackage`,
`RequestReplayApproval`, `PrepareReplay`, `ConsumeReplayApproval`, `Replay`.
`StorePackage` validates the package, stores each redacted file artifact plus a
deterministic `PackageBundle` artifact and inserts a `poc_packages` row
(`status=packaged`). `PreviewPackage` loads the latest stored bundle.

Replay approvals reuse U1's shared `internal/approval` service and approvals
table/API — **no U4 approval table or route is added**:

1. `POST /api/v1/approvals` with `approval_kind:"poc_replay"` (findings/PoC/
   package/mode/interpreter/args/target_ref/timeout_s) calls
   `poc.Service.RequestReplayApproval`. The canonical payload
   `ReplayApprovalPayload` is hashed with
   `policy.CanonicalApprovalHash("poc_replay", payload)` (domain separator
   `rt-approval-v1\x00`) and stored as `invocation_hash`; approval is pending
   with risk `high` and 15-minute expiry. Args are bounded (≤10 args, ≤512
   chars, no NUL/newlines, secret-free via redactor/patterns). `in_scope_target`
   requires HTTP/curl and validates scope via `StoreScopeValidator` now;
   `lab_replica` requires empty target_ref.
2. Operator decides via existing `POST /api/v1/approvals/{id}/approve|deny`.
3. `poc.Service.PrepareReplay` reloads finding/PoC/latest (or requested)
   package, revalidates package/manifest/expected check, recomputes payload hash
   and compares constant-time; loads approval and requires kind `poc_replay`,
   status `approved`, unexpired, matching hash and scope.
4. API `POST /api/v1/pocs/{id}/replays` allocates `replay_request_id`, calls
   `ConsumeReplayApproval` atomically in one U1 ``BEGIN IMMEDIATE``
   transaction (`consumed_ref="poc_replay:<replay_request_id>"`), then enqueues
   `poc_replay` job via the engine `RunController.EnqueuePOCReplay` (rtw owns
   execution). Second/concurrent submissions with the same approval get
   `ErrApprovalConsumed` (409) without enqueueing; enqueue failure returns 503
   and leaves approval consumed (fail-closed).
5. `poc.Service.Replay` consumes (or accepts pre-consumed matching request ID),
   requires Executor, invokes `Executor.RunPOC`, evaluates `SecurityCheck`
   (`pass` only when expected matched + safety flags true; `fail` on expected
   mismatch with safety OK; `error` on cleanup/clean-state/scope/executor/
   timeout errors), redacts+truncates stdout/stderr (≤256 KiB each), stores
   redacted stdout/stderr/transcript artifacts, creates canonical `poc_run`
   evidence, calls `verify.Service.RecordPOCRun` (normal U1 policy), updates
   package status (`pass→verified`, else `invalid`), appends `poc_replayed`
   (IDs/result/mode only) and `poc_replay_failed` events.

**Sandbox executor:** `poc.SandboxExecutor` implements `poc.Executor` over
`SandboxRunner` (production `*sandbox.Manager`):

- checks `POCInterpreterAvailable(image, interpreter)` before creating any
  execution container; unavailable → `ErrInterpreterUnavailable` (never fake
  success; no host fallback);
- `offline` (`lab_replica`) uses `EnsureOfflineNetwork` + direct argv
  `python3|bash /work/poc/<entrypoint> [args...]`; `in_scope_target` only
  accepts interpreter `curl` with `http` packages (raw-socket/L3 target PoCs are
  rejected `ErrUnsupportedTargetMode`), requires the engagement proxy secret,
  uses `EnsureEngagementNetwork` (all egress through rtguard scope/rate guard),
  substitutes exact `{{PWNIX_POC_TARGET}}` in `poc.http`, runs direct argv
  `curl -sS -o - -w %{http_code} --max-time <n> --config /work/poc/<entrypoint>`
  and parses the trailing status code; env is restricted to
  `PWNIX_POC_MODE`/`PWNIX_POC_TARGET`; no `sh -c`.
- **sandbox.Manager.RunPOC** creates an ephemeral hardened container:
  `ReadOnlyRootfs`, tmpfs `/tmp` `rw,noexec,nosuid,size=64m`, anonymous `/work`
  volume, user `65532:65532`, `CapDrop:["ALL"]`,
  `SecurityOpt:["no-new-privileges"]`, memory/pid/CPU bounds, labels
  `rt.poc=1`/engagement/run/node, no host bind mounts. The PoC tar places
  `/work/poc` dir entries mode `0555` and files `0444` owned by `65532:65532`
  with deterministic timestamps; traversal/absolute/NUL paths fail closed.
  Timeout/context kills the container; removal is always force-with-volumes and
  verified by inspect. `ContainerCleaned` is true only after successful removal;
  `CleanStateVerified` requires the fresh ephemeral container/volume and
  successful verified removal. QEMU/VM replay is not supported in U4
  (`ErrUnsupportedRuntime`/documented limitation); only pinned sandbox
  interpreters `python3|bash|curl` are probed.

## 6. Report service, rtw narrator, engine node/job and config

`report.Service` (NewService requires Store/Artifacts/Verify/Redactor/Approvals;
`MaxTimeout` default 30s; `Narrator` nil in rtd, `ReporterNarrator` in rtw):

- `RenderProfileReport` builds/validates canonical Document, renders profile,
  runs narrative with repair when `RequireNarrative=true` (nil narrator →
  `ErrNarratorUnavailable`), validates rendered output, and when `Persist=true`
  stores redacted canonical document JSON artifact + `report_runs` row
  (`status=rendered`, `input_hash`, `artifact_id`), appends `report_rendered`
  (counts/IDs only) and, if dropped, `report_narrative_dropped`.
  `PreviewProfileReport` performs the same validation without persistence.
- `CheckFresh` recomputes input hash from the store (no execution). `EnsureFresh`
  returns the stored artifact when fresh or re-renders `Persist=true` when
  stale. `GetProfileReport` loads the persisted document without writing.
- `RequestExportApproval` creates a shared `report_export` approval bound to
  `ExportApprovalPayload` (`policy.CanonicalApprovalHash("report_export", p)`);
  payload includes report run/engagement/run/profile/language/input_hash/format/
  include_evidence/redact_pii. `ExportReport` requires approval ID+hash,
  validates format/language, compares hash constant-time, builds a fresh
  Document and rejects stale input (`ErrReportStale`) before consuming, renders
  the requested format (zip via `ExportProfileZIP`, md/html/json via profile
  renderers + redaction/PII scrub + revalidation), atomically consumes approval
  (`report_export:<run>:<format>:<lang>`), stores the export artifact and
  `report_exports` row, appends `report_exported` (no content), and returns
  bytes/manifest. All approval errors map to fail-closed sentinels.

`internal/engine`:

- `Engine.Config/Engine` gain `Reports *report.Service`, `POCs *poc.Service`.
- `ReportRenderHandler` handles `domain.NodeReportRender`: input
  `{engagement_id,run_id,profile,language,require_narrative}` (defaults
  bug_bounty/en), validates engagement/run match/profile/language, renders
  persisted report, and returns node output
  `{report_run_id,profile,language,input_hash,summary,verified_findings,unverified_findings,narrative_status}`;
  failures leave no partial report. Registered in rtw
  `NodeHandlers[domain.NodeReportRender]`; rtd never executes nodes.
- `ReporterNarrator` implements `report.NarrativeFunc` via tool-less
  `agents.Set.Report` with per-call nonce-wrapped digest/validation errors and
  sanitized errors; wired only in rtw.
- `Engine.EnqueuePOCReplay`/`ExecutePOCReplay` and `JobKindPOCReplay="poc_replay"`
  validate payload IDs/mode/approval fields/replay_request_id; rtw executes via
  `poc.Service.Replay` requiring POCs + Executor; duplicate replay request IDs
  or reused approvals fail closed (`ErrApprovalConsumed`).
- `SupervisorTools.RequestReport(ctx, run_id, profile, language)` renders via
  `report.Service` on legacy engagements, appends `report_requested`, and
  returns a `ReportSummary` card/link
  `/reports?engagement_id=<id>&report_run_id=<id>`; invalid profile/language or
  nil Reports fail closed. The Supervisor `request_report` tool schema accepts
  optional profile (4 profiles, default bug_bounty) and language (en|vi default
  en).

**Config / wiring:** `PWNIX_REPORT_TIMEOUT` (default 30s) and
`PWNIX_POC_REPLAY_TIMEOUT` (default 120s) must be positive. rtd builds
`vault.BuildRedactor(ctx, st, sealer)`, deterministic `report.Service`
(`Narrator=nil`), `poc.Service` (`Executor=nil`, `StoreScopeValidator`) and
passes them into `api.Deps`; rtd never constructs an LLM/gateway path for
reports. rtw builds the same redactor (loading active vault credential/loot
secrets in memory only), `report.Service` with `ReporterNarrator`, `poc.Service`
with `SandboxExecutor{Sandbox: manager, Image: manager.SandboxImageRef(),
ProxySecret: proxySecrets.get}` + scope validator, registers
`ReportRenderHandler`, and dispatches `poc_replay` jobs. `vault.BuildRedactor`
fails closed on store/sealer/decrypt errors and never logs values.

## 7. Exports

`ExportProfileZIP(ctx, deps, opts)` requires Store/Verify/Redactor; produces a
deterministic ZIP (fixed timestamps from `doc.GeneratedAt`) with:

- `report.md` (selected profile + language), `report.html` (standalone
  XSS-safe printable HTML from structured `Block`s through `html/template`,
  contextual escaping, no scripts/external assets, CSP
  `default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'`,
  inline CSS + `@media print`, `http|https` link allowlist +
  `rel="noopener noreferrer nofollow"`, unknown block/unsafe link fails closed,
  8 MiB cap), `report.json` (canonical Document JSON), `graph.json`,
  `graph.mmd`, `attack-navigator.json` (deterministic Navigator 4.5 layer:
  `versions.attack=16`, `versions.navigator=4.9`, enterprise-attack, techniques
  from stored AttackMatrix/AttackSteps only, validated `T####`/`T####.###` IDs,
  sorted/deduped, scores 100 success-evidenced / 50 other evidenced, fixed
  colors, sanitized ≤200-char comments, grounded metadata IDs),
  `poc/<finding-id>/<entrypoint|README.md|metadata.json|requirements.txt|config...>`
  for verified findings only (built/validated via U4 PoC rules, mode 0644,
  never inline secrets), optional `evidence/` (sanitized/capped, deduped by
  ID/SHA, ≤2 MiB/artifact and ≤32 MiB total), and `manifest.json` schema 2
  (`kind=profile_report`, profile/language/input_hash, files with
  path/sha256/size/kind/trust/provenance, skipped reasons). PII is scrubbed
  by default (direct callers opt out with `IncludePII: true`), every generated
  file is re-scanned for vault secrets, Authorization/Cookie/API-key patterns,
  PII and standalone HTML safety (`ErrRedactionLeak` fail-closed), PoC folders
  with colliding sanitized finding IDs receive deterministic `-2`/`-3` suffixes
  instead of erroring, and file caps `MaxExportPackageFiles=500` /
  `MaxExportProfileZIPFiles=1000` fail closed with `errExportTooLarge`. Legacy `ExportRunZIP`/
  `ExportEngagementZIP` remain schema 1 and output-compatible. Single-format
  exports (md/json/html/zip) run through `report.Service.ExportReport` with the
  same redaction/validation and `report_export` approval.

## 8. API and UI

Authenticated operator routes (existing auth middleware; nil services → 503
`service_unavailable`):

- `POST /api/v1/reports` `{engagement_id, run_id?, profile, language,
  require_narrative?}` → 201 `{report_run, preview{profile,language,markdown,
  headings,blocks,verified_findings,unverified_findings,summary,input_hash,
  narrative_status}, summary}`; rtd `require_narrative:true` → 409
  `narrative_unavailable_in_rtd`; invalid profile/lang/body → 400; missing
  engagement/run → 404.
- `GET /api/v1/reports/{id}` → `{report_run, preview, exports, input_fresh,
  narrative_status}` from stored artifact (no rebuild/LLM).
- `GET /api/v1/reports/{id}/export?format=zip|md|json|html&lang=&include_evidence=&redact_pii=`
  with headers `X-RT-Approval-Id`/`X-RT-Approval-Hash`; 403
  `approval_required`/`approval_denied`, 409 `approval_hash_mismatch`/
  `approval_consumed`/`approval_expired`/`report_stale`, success bytes with
  per-format Content-Type, safe `Content-Disposition`
  `report-<profile>-<id>-<lang>.<ext>`, `X-Content-Type-Options: nosniff`,
  `Cache-Control: no-store`.
- `GET /api/v1/reports` remains the exact legacy M5 shape with no params; add
  `source=profile&engagement_id=&run_id=&profile=&language=&limit=&offset=`
  for bounded profile report runs (limit default 20 max 100, newest-first).
- `POST /api/v1/approvals` extends the shared handler for
  `approval_kind:"poc_replay"` and `approval_kind:"report_export"` (response
  includes `approval_id`, `approval_hash`, `approval_kind`,
  `required_classes`, `consumed_at`, `consumed_ref` + legacy fields); unknown
  kind → 400 `unsupported_approval_kind`. No new approval table/route.
- `POST /api/v1/pocs/{id}/package` `{redact_pii? true}` → 201 `{preview,
  manifest_metadata{manifest_sha256,entrypoint,language,verification_hash,
  created_at,files[]}, package}`; unverified finding → 409
  `finding_not_verified`; unknown → 404; no execution.
- `GET /api/v1/pocs/{id}/package` latest redacted preview (404 if none).
- `POST /api/v1/pocs/{id}/replays` `{finding_id?, mode, interpreter, args,
  approval_id, approval_hash, target_ref?, timeout_s?}` → 202 `{job_id,
  replay_request_id, poc_run_pending:true}`; approval missing 403
  `approval_required`, wrong hash 409, consumed 409 without enqueue,
  out-of-scope 403 `scope_denied`, invalid mode/interpreter/args 400, unknown
  package 404; concurrent duplicates yield exactly one 202/one 409; enqueue
  failure 503 (approval stays consumed).
- `GET /api/v1/poc-runs?finding_id=&poc_id=` and `GET /api/v1/pocs?finding_id=`
  bounded, auth, 400 missing filter; audit events `poc_package_built`/
  `poc_replay_queued` carry IDs/mode/hash only (no args/script/content/
  secrets).

**UI (static export, query-param routes only):** `/reports` adds
`ReportProfilePanel` (engagement + optional run, four profile labels,
independent EN/VI report language, Preview via `SafeMarkdown` + safe structured
blocks renderer, fresh/stale badge + re-render, ZIP/Markdown/HTML/JSON export
buttons requesting `report_export` approvals and retrying download with
approval headers after operator approval, profile run list selecting via
`engagement_id`/`run_id`/`report_run_id`/`profile`/`language` query params) and
`POCPackagePanel` (PoC/finding IDs, build/preview redacted metadata + excerpts +
warnings/redaction count, explicit replay approval request + link to
`/approvals`, approved replay submission, pending/result and latest poc-runs
result/mode/evidence link, never raw stdout). `SupervisorChat` renders a
Supervisor report card with profile/language/status/summary and an Open report
link to `/reports?engagement_id=<id>&report_run_id=<id>`. All strings are
bilingual with EN/VI key parity; no `dangerouslySetInnerHTML`, no dynamic
`[id]` report route.

## 9. Migration, retention and caps

U4 owns one goose migration: `internal/store/migrations/00028_v2_u4_reports.sql`
(after main's `00027_v2_cloud.sql`; originally authored as branch-local 00027
and renumbered on rebase), creating `report_runs`,
`report_exports`, `poc_packages` + three indexes; `-- +goose Down` drops them in
reverse order. No applied migration was edited; the IAP embedded build context
was refreshed for the additive store file. Caps: report builder/validator list
bounds (`MaxFindingsPerBucket=50`, `MaxMarkdownBytes=4MiB`, etc.), standalone
HTML 8 MiB, preview Markdown 64 KiB, PoC file 256 KiB/action and 1 MiB total,
preview excerpt 4 KiB/file + 32 KiB total, export artifact 2 MiB/evidence total
32 MiB/ZIP 64 MiB, profile files ≤20 package files; ZIP paths sanitized to
`[A-Za-z0-9_-]`/safe relative paths, unique collision suffix, sorted entries,
fixed timestamps. Stored artifacts/content use English canonical text;
Vietnamese is rendered on demand.

## 10. Security invariants, tests and troubleshooting

Invariants: deterministic sections are authoritative; no fabricated
IDs/actions/citations/CVSS/severity; verified-only main sections; narrative is
never published if ungrounded; redaction floor (vault exact secrets + patterns)
is applied before storing/exporting every generated text/package/event and
re-checked fail-closed; target evidence stays readable under authorized scope
while operator secrets are redacted; approvals are shared canonical single-use
domain-separated hashes; replay executes only through an approved
`poc_replay` job in rtw's hardened sandbox in dind; report/export/package paths
never execute PoC content or call an LLM in rtd.

Tests live in `internal/domain/report_test.go`,
`internal/store/{v2_report_runs_test.go}`, `internal/report/{canonical_test.go,
profile_render_test.go,validate_profile_test.go,html_test.go,navigator_test.go,
export_profile_test.go,service_test.go,arch_test.go,legacy_poc_test.go,
u4_e2e_test.go}`,
`internal/poc/{package_test.go,redact_test.go,residual_detector_fuzz_test.go,
service_test.go,sandbox_executor_test.go,scope_test.go,e2e_test.go}`,
`internal/engine/{report_render_test.go,poc_replay_job_test.go,
report_narrator_test.go}`, `internal/sandbox/{poc_test.go,
poc_integration_test.go}`, `internal/vault/{build_redactor_test.go}`,
`internal/api/{reports_profiles_test.go,report_poc_security_test.go}`,
`internal/config/report_timeout_test.go`, `web/tests/reports-profile.test.mjs`,
`web/tests/browser/reports-poc.spec.ts`.

Browser check command (included in `npm run test:browser`):
`PWNIX_WEB_BROWSER_SMOKE=1 docker compose --profile e2e run --rm web-e2e
sh -c 'npm ci && npm run test:browser'`, or locally `npm run build &&
npx playwright test tests/browser/reports-poc.spec.ts` (the spec skips with an
explicit reason when the static export has not been built).

Troubleshooting:

- `narrative_unavailable_in_rtd` — rtd is deterministic-only; use rtw or omit
  `require_narrative`.
- `approval_required` — request via shared `POST /api/v1/approvals` and approve
  via `/api/v1/approvals/{id}/approve`; export requires
  `X-RT-Approval-Id`/`X-RT-Approval-Hash` headers.
- `report_stale` — source findings/evidence changed after the report run's
  `input_hash`; re-render via `POST /api/v1/reports` and request a new approval.
- `finding_not_verified` — package build is only allowed for verified findings
  (see verification gate/`MinLabReplays`/research_repro above).
- `interpreter_unavailable` — pinned sandbox image `pwnix-sandbox-web:local`
  must provide `python3|bash|curl`; missing interpreter fails without creating
  an execution container (no host fallback; VM/QEMU replay unsupported in U4).
- `scope_denied` — `in_scope_target` only allows HTTP/curl absolute `http(s)` URLs
  matching active engagement scope rules (`StoreScopeValidator`); rtguard
  enforces egress at runtime.
- `redaction_leak` — a registered vault secret/pattern still changes generated
  output; regenerate after revoking/rotating secret or check redactor wiring.
