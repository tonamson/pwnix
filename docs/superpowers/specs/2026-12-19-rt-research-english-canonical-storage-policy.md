# RT Research — English Canonical Storage & On-Demand Vietnamese Translation Policy

- Date: 2026-12-19
- Status: Active cross-cutting addendum for all milestones after M5 and for V3/V4/V5/U3–U8/M8–M11/Production Hardening/OWASP Phase 2/UI-UX overlap.
- Ordering: applies from the next write onward in every milestone; supersedes any earlier interpretation that persists duplicate Vietnamese versions of canonical content.

## 1. Rule

All **canonical persisted content is English**. Do not persist Vietnamese translations/duplicates of canonical records to save tokens and avoid two sources of truth. When the operator explicitly asks the Supervisor (or a report/export UI action) for a Vietnamese summary, report, writeup, or document, the system retrieves the canonical English data/evidence from the store and renders/translates the requested Vietnamese output on demand.

## 2. Canonical English surfaces

The following persisted fields/objects are written in English by agents/curator/reporter/engine/API:
- Campaign Briefs/Plans/reasons, coverage item titles/descriptions/reasons, lab specs/fidelity notes, trigger summaries, convergence/waiver text.
- Findings titles/descriptions, evidence prose, PoC docs, writeup summaries, report documents/profiles/exports, Supervisor progress summaries, agent reports/plans/instructions.
- CVE Knowledge Base entries, CVE summaries, product/writeup/PoC normalized text, detection/TTP/playbook catalog metadata (raw fetched sources remain verbatim untrusted artifacts where required).
- Trajectory/training dataset text and agent prompts/role skills (English prompts always; outputs canonical English).
- Docs/runbooks/guides and API error messages use English canonical text; UI may map codes to localized strings.

## 3. Exceptions (do not translate/rewrite)

- Operator chat messages and any operator-supplied notes remain verbatim as entered.
- Raw target evidence, source archives, web/writeup/PoC artifacts, tool output, quotes, code, commands, CVE IDs, identifiers, hashes and proper nouns stay verbatim; only explanatory prose around them is English canonical; translation must preserve evidence values exactly (never translate a key/flag/secret).
- Static UI locale message catalogs (`web/messages/en.json`, `web/messages/vi.json`) remain EN/VI for interface localization and are not stored user content.
- Existing historical rows are not bulk-rewritten; new/updated canonical writes follow this policy.

## 4. On-demand Vietnamese and Supervisor behavior

- Supervisor chat replies to the operator follow the operator's language (a Vietnamese question may receive a Vietnamese answer) without creating a duplicate stored canonical document.
- When the operator asks "tóm tắt/viết report/writeup/tài liệu bằng tiếng Việt", Supervisor retrieves canonical English records/evidence/report document via internal tools/readers and performs on-demand translation/summarization in the reply or a derived export.
- If a derived Vietnamese artifact/report export is saved, it is explicitly marked `derived=true`, `language=vi`, references the canonical English source ids/hashes, and is never the source of truth or overwritten back into canonical English fields. Default generated reports/writeups persist English unless the operator requests a derived VI export.
- Report renderer supports `language=en` canonical and `language=vi` derived from the canonical English Document; no parallel Vietnamese canonical store/table/duplicate LLM extraction is created.
- Agents/curator/reporter always produce canonical English structured output regardless of operator chat language; only Supervisor's operator-facing prose may be localized on demand.
- Search/KB FTS indexes canonical English fields; a Vietnamese query may be handled by Supervisor translating/expanding the query to English before retrieval, then answering in the requested language.

## 5. Token/implementation discipline

- No bilingual storage columns/tables or automatic dual-language generations in curator/planner/reporter/findings/coverage/lab/trigger paths.
- Prompts explicitly require English canonical outputs; translation happens only in the on-demand Supervisor/report-render path.
- EN/VI UI parity tests remain valid for static interface strings; canonical storage tests must assert English-only writes and no duplicate Vietnamese canonical rows on normal runs.
- Tests: normal agent/curator/report paths persist English; VI Supervisor request retrieves English source and returns VI derived output without mutating canonical fields; raw evidence values remain verbatim; derived export metadata (`derived=true`, `language=vi`, source hash/id) enforced; UI locale tests stay green.
- Docs/runbooks explain how to request Vietnamese summaries/reports/writeups from Supervisor and how derived artifacts are marked.

## 6. Applies to

V3 Campaign Concierge/role skills/report gate, V4 mobile/desktop/REA, V5 crypto impact proof, U3/U4/U5/U8, M8–M11, Production Hardening, OWASP Phase 2, and UI/UX Clean & Clear Overhaul (UI labels localized; stored content English). Existing plan tasks should follow this policy when executed; this addendum travels with the roadmap.
