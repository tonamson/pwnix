# RT Research — Post-M11 UI/UX Clean & Clear Overhaul + Authorized Target Evidence Capture

- Date: 2026-12-19
- Status: Approved design for implementation planning; supersedes the UI-only interpretation of "no raw secrets rendered" in `docs/superpowers/plans/2026-12-17-rt-research-ui-redesign.md` for `SecretClassTargetEvidence` only (operator/system secrets remain masked).
- Authority: master roadmap §14 `docs/superpowers/plans/2026-12-17-rt-research-master-delivery-roadmap.md` (final milestone after M11 acceptance + OWASP Top 10 lab phase 2 pass).
- Implementation plan: `docs/superpowers/plans/2026-12-19-rt-research-ui-ux-overhaul.md`.
- Grounding HEAD for planning: `320047c` (main). The page/file inventory is a planning snapshot; execution Task 1 re-verifies the final post-M11 HEAD and records any route/contract delta before a single page is changed.
- Read for scope: roadmap §7/§10/§11/§13/§14; existing UI redesign plan; V2 U1/U4/U5/U6/U8 plans; V3 campaign concierge spec/plan; M8 recon readiness addendum/plan; M9 attack coverage addendum/plan; M10 platform expansion addendum/plan; M11 anonymized egress addendum/plan (including `FlagExemptor`, `ExemptionRegistry`, raw capture and custody); current `web/app/[locale]`, `web/components`, `web/lib`, `web/messages`, `web/tests`, `internal/api`, `internal/store`, `internal/report`, `internal/artifacts`, `internal/toolcatalog`.

## 1. Executive summary

The product has accumulated many real capabilities across M1–M11 and V2/V3/V4/V5. The UI has not kept the same truth standard: some screens show controls that do nothing, defaults the server never returned, duplicated status vocabularies, navigation duplicates, or blank screens for capabilities that were planned but never wired. At the same time, a previous blanket "never render secrets" reading makes legitimate authorized-target proof (private keys, seeds, flags, database/source/env dumps, session tokens, private messages, crypto balances/transaction proof) unreadable in evidence and report views, which contradicts the red-team requirement that impact be demonstrable.

This overhaul does two things at once:

1. **Clean & Clear:** every page is audited against the actual backend/domain/store/engine/tool-manifest/harness contract; fake controls, dead ends, misleading labels, fabricated defaults, duplicate/conflicting statuses and mock data are removed or wired; each screen is rebuilt around one primary operator problem with clear hierarchy, plain language, EN/VI parity, responsive and accessible behavior.
2. **Authorized Target Evidence Capture:** a first-class evidence access model separates `SecretClassOperator`, `SecretClassTargetEvidence` and `SecretClassLabSeed`. Authorized target proof is visible, copyable and downloadable to an authenticated operator in detail and report views with provenance, hash, custody (where recorded), audit and access control. Operator/system/unrelated third-party secrets remain always masked. Lists may mask target evidence by default but must offer an explicit reveal; detail and report views must expose the evidence required to prove impact.

No backend feature, route, domain rule, engine behavior, tool manifest, security boundary or existing test may be deleted to make the UI look simpler. Changes are additive or truthful corrections, and every user-visible bug gets a regression test.

## 2. Goals and success metrics

| Goal | Success metric |
|---|---|
| Truthful UI | 100% of controls mapped in the inventory have a real handler → API → domain/store/engine/manifest contract, or are removed with a requirement reference; zero fake controls/dead ends in the final audit. |
| One problem per screen | Every page has one stated operator question, one primary action, and at most two secondary actions in its header; unrelated content moves to a tab, section link or detail page. |
| Clear language | Zero untranslated enum values; zero internal jargon in primary labels; glossary-approved EN/VI terms on all pages; EN/VI key parity and full-sentence copy. |
| Authorized proof is usable | Every target-evidence surface supports read/reveal (lists), read/copy/download (detail), and report inclusion/export; tests prove private key/seed/flag/DB dump/session/crypto proof fixtures are readable while operator-secret sentinels never appear in DOM, network payloads, console or storage. |
| Accessibility | Zero axe critical/serious findings on audited routes when axe is available; otherwise the scripted keyboard/contrast/accessible-name checks pass and the axe skip is documented; WCAG 2.2 AA contrast; focus visible; reduced-motion respected; 200% zoom usable. |
| Responsive | All audited routes usable at 390×844, 768×1024 and 1440×900; no horizontal page scroll; tables have a deliberate mobile presentation. |
| No regression | `docker compose run --rm web npm test`, `npm run build`, `docker compose run --rm gotool go test ./... -count=1`, `go vet`, `gofmt` green; all existing tests preserved; no API removal. |
| Evidence quality | Before/after Playwright screenshots in EN/VI dark/light; per-page findings grounded in code/API references; truthful skip reasons for any check that could not run. |

Non-goals: new product capabilities not already specified; replacing the design system with a new framework; adding a second approval/scope/vault/evidence store; changing backend security semantics for operator secrets; making the UI a report generator; marketing pages; ICS/OT/IoT (permanent non-goals of the harness).

## 3. Invariants that cannot be traded away

1. **100% Docker** for every Go/Node/test/build command. Host Go/Node/npm is never used.
2. **Static export** stays (`output: 'export'`); no dynamic `[id]` route segments; selection via query params; no fetch at build time.
3. **No raw HTML** from untrusted content: `dangerouslySetInnerHTML` remains forbidden; markdown is rendered by `SafeMarkdown`; evidence values render as text nodes inside `<pre>`/`<code>`.
4. **Operator secrets stay secret:** provider keys, vault credentials, Telegram token/chat IDs, Tor bridge/control/SOCKS secrets, auth tokens and unrelated third-party secrets are always masked, never rendered, never logged, never put in prompts, reports or browser storage.
5. **Authorized target evidence stays provable:** target proof values are not blanket-masked in evidence detail or report views; they are access-controlled, audited and displayed with provenance/hash. This invariant is equal in force to invariant 4 and is defined in §4.
6. **Preserve APIs and behavior:** existing routes, DTO fields, domain/store methods, engine jobs, tool manifests and tests remain unless an additive change is explicitly scheduled with a compatibility test. No route is deleted because a screen was merged.
7. **Fail closed, never fake:** if a backend capability is absent, the control is removed or shows an explicit "not configured" state with the reason; never a disabled button pretending a feature exists, never sample data presented as real.
8. **EN/VI parity** is a functional requirement, not a translation afterthought; each locale gets independent, complete copy.
9. **Commit discipline:** one commit per task in the implementation worktree; never push/cherry-pick; never stage `.superpowers/` or `.commandcode/`.

## 4. Authorized Target Evidence Capture (normative)

### 4.1 Why this section exists

The harness is a red-team system. A finding that cannot show the captured proof is not a finding: "RCE" without the command output, "database access" without the dumped rows, "private key exposure" without the key material, "account takeover" without the victim session, or "crypto impact" without balance/transaction proof is unverifiable. A UI rule that masks all secrets equally destroys the product's evidence value and pushes operators to bypass the UI.

At the same time, the UI must not leak the operator's own infrastructure secrets or unrelated third-party data. Therefore evidence is classified, and masking is scoped by class and surface. This section defines the classification, display policy, API contract, audit and tests. It is the UI counterpart of M11's `FlagExemptor`/`ExemptionRegistry` stored-text exemption and does not weaken backend redaction of operator secrets.

### 4.2 Secret classes

| Class | Definition | Examples | Storage/redaction | UI policy |
|---|---|---|---|---|
| `SecretClassOperator` | Secrets that protect the harness, the operator, or parties unrelated to the authorized engagement; never target proof. | Provider/API keys, `vault` credentials for operator infrastructure, Telegram bot token/chat IDs, Tor bridge/control/SOCKS passwords, bearer/auth tokens, system TLS/SSH keys, secrets of unrelated third parties that were not captured from the authorized target. | Encrypted/sealed at rest; base redactor at write/log/report/LLM boundaries; never returned by evidence endpoints. | Always masked; no reveal, no copy, no download, no report inclusion. A leaked sentinel is a P0 security bug. |
| `SecretClassTargetEvidence` | Raw values captured from an authorized engagement target that prove impact or support verification, and that the engagement is authorized to retain (including third-party records exposed by that target). | Private keys, BIP39 seeds, keystores/`wallet.dat`, CTF flags, DB/source/env dump rows, session/auth tokens belonging to the target, private messages/data from the target, crypto balances/transaction/signature proof, screenshots/command output proving execution. | May be stored raw only in the scoped evidence path (M11 raw capture/`EvidenceVault` or artifact with target-evidence provenance); backend `FlagExemptor` preserves registered raw values while redacting operator secrets; encryption at rest and retention rules apply. | Readable by authenticated operator/verifier/report path; list default masked with explicit reveal; detail/report exposed; copy/download allowed; provenance/hash/custody/audit shown. |
| `SecretClassLabSeed` | Owner-provided lab/test credentials and seeded accounts used to run a lab replay; not proof by themselves. | Lab admin/user passwords, test API tokens, seeded cookies, lab source credentials. | Vault-sealed; write-only; masked in all normal views. | Masked by default with "Lab seed" label; reveal disabled with explanation. If a value is captured *from the lab target as proof* (e.g., dumped from the lab DB or replayed key), the captured artifact is a new `TargetEvidence` item with its own provenance and becomes readable. |

Classification is based on capture provenance and an explicit `secret_class=` provenance tag, never on value shape alone:

- Provenance prefixes/records for `poc:`, `collection:`, `partner:flag:`, `partner:asset:`, `research:evidence:`, `finding:evidence:`, `report:evidence:` and tool output retained as engagement evidence classify as `TargetEvidence` unless the record is explicitly tagged operator/lab.
- Records tagged `secret_class=operator` or provenance `settings:`, `provider:`, `notify:`, `tor:`, `vault:operator` classify as `Operator` and must not be readable through evidence surfaces.
- Records tagged `secret_class=lab_seed`, or vault credentials marked as lab seeds, classify as `LabSeed` until captured as a target artifact.
- Classification is provenance-scoped. An artifact whose provenance is not an explicit operator/lab tag and which passed the write-boundary redactor is `TargetEvidence`; this includes run-less artifacts, which are additionally marked `unclassified` in the UI and audit because they lack an engagement link. Only explicit `secret_class=operator` / operator provenance or lab-seed provenance is denied/restricted. This preserves the existing artifact contract (write-boundary redaction already removed known operator secrets) and avoids hiding legitimate proof behind a guessed class. The UI never guesses from the value shape.
- DTO-level evidence fields (finding proof/evidence JSON, partner flag value, report impact proof, V4/V5 proof fields) are `TargetEvidence` when the owning milestone spec documents them as proof. They use the same display/audit policy even if no artifact row exists; missing artifact linkage is a P1 audit item, not a reason to hide the proof.

### 4.3 Display policy by surface

| Surface | `TargetEvidence` | `Operator` | `LabSeed` |
|---|---|---|---|
| List/table (vault loot, findings, partner flags, artifacts) | Masked by default: hash prefix, size, encoding, "Authorized proof" badge, explicit **Reveal** per row (reveals inline, no navigation). | Never listed as readable evidence; if metadata references it, show "Restricted" with no value. | Masked; badge "Lab seed"; reveal disabled with explanation. |
| Detail panel/drawer | Exposed by default in a dedicated **Evidence** block (no second mask); `Conceal` toggle for shoulder-surfing; copy/download buttons. | Not rendered; "Restricted — operator secret" label only if the record is visible for audit. | Masked; "Lab seed — not target proof"; link to lab context. |
| Report preview/report markdown | Exposed; required proof appears in impact/evidence appendix; no masking pass in UI. | Redacted by server before report creation; UI must not show a redaction marker that implies missing target proof. | Only if captured as target evidence; otherwise excluded with a reason. |
| Report/ZIP/JSON export | Contains target evidence exactly as the server exports it; download allowed. | Never included. | Not included unless captured as target evidence. |
| Artifact download | Allowed for target evidence; filename includes sanitized artifact id and extension; `text/plain` + attachment + CSP sandbox as today. | Endpoint must not serve; 403/404. | Not downloadable from evidence surface; lab tooling uses its own approved path. |
| LLM prompt/trajectory/log/event | Only redacted/minimized summaries; raw target evidence never enters prompts, events or logs. | Never. | Never. |

Rules that resolve earlier ambiguity:

1. **No blanket masking.** A component, helper, test or copy line that hides all artifact/loot/finding values is a defect. Masking is a function of `SecretClass` and surface, implemented once in `web/lib/evidence.mjs` and one `EvidenceValue` component.
2. **Lists mask, detail exposes.** This is deliberate: lists are scannable and shoulder-surfable; detail is the operator's deliberate verification context. Report views count as detail.
3. **Reveal is deliberate, not a dead end.** A list reveal click fetches the artifact value, displays it inline with provenance/hash and logs access; it does not navigate away or open a modal that can only be closed.
4. **Copy/download are first-class.** Each exposed value has Copy and Download actions with clear labels; copy writes only to the clipboard on explicit click, never automatically; download uses the authenticated artifact endpoint and never stores the value in localStorage.
5. **Conceal is available, not default.** A `Conceal` control hides values again after verification; it is not a gate that prevents reading. Detail/report default state is exposed.
6. **Provenance is mandatory.** Every evidence view shows artifact id, SHA-256, size, media type, encoding (`utf8|base64|hex` when known), provenance string, capture time, engagement id, run/node/session id where applicable, and custody state/timeline when the backend records one. If no custody record exists, show "No custody record" rather than a fabricated timeline.
7. **Access is authenticated.** All evidence endpoints require the operator bearer token (existing auth middleware). The current single-operator model has one authenticated principal; verifier/report jobs use server-side service paths, not browser credentials. The UI never places evidence in URLs, localStorage, sessionStorage, cookies or service-worker caches; reveal state is in memory and resets on navigation. A global "conceal all" preference may be stored as a boolean only.
8. **Audit is server-side.** Reveal and download are audited by the content handler (`?purpose=reveal|download`) before bytes are served, so an audit failure returns 503 and no value. Copy is audited by `POST /access` before the clipboard write. Every event is `artifact_accessed` (`action=reveal|copy|download`, `surface=evidence|report|run`, artifact id/hash, engagement/run, actor, no value). The UI never writes a frontend-only "audit"; download is not a separate unaudited path.
9. **Report proof is not optional.** Report validation (U4/M11) continues to require evidence for verified findings; the UI must not offer a "redact proof" default. A separate explicit **redacted sharing copy** action may be offered for external audiences, labeled as incomplete, never the default export.
10. **Scope.** Evidence belongs to an engagement/run; the UI never displays evidence from another engagement in the current context. The API response includes the owning engagement id (derived from run when needed) for cross-check; the single-operator model is preserved.

### 4.4 UI information architecture for evidence

- **Evidence list (Vault → Loot, Findings → Evidence, Partner → Flags/Assets, Reports → Evidence appendix):** compact rows: title, class badge, hash prefix, size/encoding, provenance, captured time, status, `Reveal`/`Open`. No full value in the list DOM until reveal.
- **Evidence detail:** a two-column definition list (metadata) plus a full-width monospace value block; actions Copy, Download, Conceal; custody timeline when available; links to source run/node/invocation/report; "Open report evidence" link.
- **Report evidence:** an "Impact proof" section near the finding/impact claim, plus a complete evidence appendix; values are visible; an index of artifact hashes; export bar includes ZIP/Markdown/HTML/JSON as already supported by U4. Report language is independent of UI locale.
- **Vault:** credentials are `Operator`/`LabSeed` and remain masked/write-only; loot is `TargetEvidence` and follows the readable policy. The page must visually separate "Credentials (never displayed)" from "Captured evidence (authorized proof)".
- **Partner/M11:** raw flags, private keys/seeds, wallet data, source dumps, balances/transaction proofs follow the readable policy; bridge/control/SOCKS/provider/partner-auth secrets remain `Operator`. Custody/safekeeping transfer states are shown but do not hide the proof value.
- **V4/V5:** mobile/desktop/REA recovered secrets and crypto proof surfaces use the same component and tests; no milestone-specific masking helper.

### 4.5 API and component contract (additive, no break)

Existing endpoints remain. Additive changes:

- `GET /api/v1/artifacts/{id}` response gains `secret_class` (`operator|target_evidence|lab_seed`) and `engagement_id` (derived; empty when the artifact is not run-scoped, which the UI labels "Unclassified evidence" while still using the API class). Existing fields unchanged.
- `POST /api/v1/artifacts/{id}/access` body `{"action":"copy","surface":"evidence|report|run"}`, strict JSON, bearer auth, 2 KiB body cap; returns `204`; appends the `artifact_accessed` copy event. Unknown action/surface → `400`; missing artifact → `404`; audit write failure → `503` (fail closed). No value is returned.
- `GET /api/v1/artifacts/{id}/content?purpose=reveal|download` (default `download`) appends `artifact_accessed` with the matching action **before** serving bytes; audit failure → `503`, no bytes. Invalid purpose → `400`. Response bytes/headers remain `text/plain`, attachment, `nosniff`, CSP sandbox. Classification `operator` or `lab_seed` → `403 forbidden` (not `404`, so the operator knows why).
- No vault credential reveal endpoint is added. Lab seeds and operator credentials stay write-only. Loot without an `artifact_id` shows "Evidence artifact not linked" with a run/finding link and an audit finding to fix the capture path; it is never reconstructed from the encrypted vault secret in the browser.

Frontend contract:

```ts
export type SecretClass = 'operator' | 'target_evidence' | 'lab_seed';
export type EvidenceSurface = 'list' | 'detail' | 'report';
export type EvidencePolicy = {
  renderable: boolean;
  maskedByDefault: boolean;
  reveal: boolean;
  copy: boolean;
  download: boolean;
  badgeKey: string;
};
export function displayPolicy(secretClass: SecretClass, surface: EvidenceSurface): EvidencePolicy;
export function maskEvidence(value: string): string; // fixed-width bullets + length, no value prefix
export function accessEventPayload(artifactId: string, action: 'copy', surface: 'evidence'|'report'|'run'): object;
export function contentPath(artifactId: string, purpose: 'reveal'|'download'): string;
```

`EvidenceValue` props: `{artifactId, secretClass, value?, encoding?, provenance, sha256, size, capturedAt, custody?, surface, onReveal?}`. `displayPolicy` describes capabilities, not current visibility: `maskedByDefault` gates the initial render, while `reveal/copy/download` say which actions are available (copy/download apply after reveal in list mode). It must render:
- list: masked indicator + Reveal; after reveal, value + Copy/Download/Conceal;
- detail/report: value by default + Copy/Download/Conceal; operator: restricted text only; lab seed: masked + explanation.

### 4.6 Backend classification and audit implementation notes

- New leaf package `internal/evidence` with `SecretClass`, constants, `ClassifyArtifact(domain.Artifact) SecretClass`, `ClassifyProvenance(provenance string, runID string) SecretClass`, `ValidAccessAction`, `ValidAccessSurface`; no imports of engine/report/partner to avoid cycles. Classification precedence: explicit `secret_class=` provenance tag → lab-seed/operator provenance → target-evidence provenance → all remaining artifacts are `TargetEvidence` (run-less ones get the `unclassified` UI/audit marker). No schema migration and no new artifact column are introduced.
- `internal/api/artifacts.go` adds the response fields and access handler; audit uses existing hash-chained `store.AppendEvent` with kind `artifact_accessed`, actor `operator`, node empty, payload JSON of ids/hash/action/surface (no value). It must not break existing chain verification tests. `TestArtifactMetadataAndPlainTextContent` updates only its expected key set for the two additive fields; content/headers/behavior stay identical, and run-less test artifacts remain readable.
- `internal/report` and M11 `FlagExemptor` stay authoritative for report text; the UI does not redact report content again. The UI test asserts target-evidence sentinel survives report render and operator sentinel does not.
- If an artifact has no `engagement_id`, the evidence UI shows "Unclassified evidence — no engagement link" and the audit records a P1 capture-metadata issue, but the value remains readable under the target-evidence policy. Explicit operator provenance is still denied.

### 4.7 Evidence acceptance tests (mandatory)

| Test | Type | Assertion |
|---|---|---|
| `TestArtifactSecretClass` | Go | Operator/lab/target/unknown provenance map to the expected class; run-less unknown is target evidence with the unclassified marker, not operator. |
| `TestArtifactAccessAudit` | Go | `POST /access` copy appends one event; GET content `purpose=reveal|download` appends the matching event before bytes; 401/400/404/503 paths; existing chain verifies. |
| `TestArtifactContentOperatorDenied` | Go | Operator- and lab-class content returns 403 and is not written; target content (including run-less test artifacts) serves as before. |
| `evidence-policy.test.mjs` | Node | `displayPolicy` matrix: target list masks/reveals; target detail renders/copies/downloads; operator never renders; lab seed masks with explanation. |
| `evidence-no-blanket-mask.test.mjs` | Node | Repository scan finds no component/helper that masks all artifact/loot values; only `evidence.mjs` implements masking. |
| `evidence-access.spec.mjs` (Playwright, EN/VI) | Browser | Target private-key/seed/flag/DB-dump/session/crypto-proof sentinels are readable in detail and report, copy exact value, download triggers, provenance/hash visible; operator sentinel absent from DOM/network/console/localStorage; lab seed masked until captured; access audit route called before reveal. |
| Report tests | Go | U4/M11 report render/export retains target proof and redacts operator secrets with `FlagExemptor`; no UI re-redaction. |

Screenshots must include: evidence list masked, evidence detail revealed with provenance, report proof section, operator secret restricted state, lab seed masked state, EN and VI.

## 5. Design direction

### 5.1 Product character

**Design read:** a dense red-team harness console for a technical single operator, using a **Tactical Telemetry / Industrial CRT Terminal** language (industrial-brutalist-ui) with taste-skill anti-slop discipline: it must feel engineered, machine-like, unique and unmistakably a security harness, not a generic SaaS dashboard. "Clean & Clear" still wins: fewer boxes/words/colors, one primary action, every number traceable to an API; the harness aesthetic is structural, never decorative clutter.

Dials: `DESIGN_VARIANCE: 7`, `MOTION_INTENSITY: 4` (functional/state feedback only), `VISUAL_DENSITY: 8` (cockpit/terminal density with calm negative-space bands around macro headers). No AI-default purple/blue glow, no soft glassmorphism, no rounded marketing cards, no generic centered hero or equal-card walls.

**Execution order (mandatory):** two sequential phases across the entire app, not per-screen one-offs:
1. **Phase A — End-user UX optimization first.** Audit and simplify every page (all 7 navigation groups + all settings tabs + V4/V5 pages) while keeping the existing visual tokens/primitives. Optimize for the end user: default screens show only the essential controls for the primary task; technical parameters live under a closed `Advanced` disclosure; sane server defaults and one-click presets; plain-language labels/help; no raw JSON, keys, tokens or untranslated enums in the default view. Preserve every backend capability through `Advanced` (no feature removal). CVE Curator/Library simple UX is the pilot pattern already landed; all other pages must follow it. Phase A passes EN/VI parity + web tests/build before Phase B starts.
2. **Phase B — Full app-wide Tactical Telemetry redesign.** Apply the design-taste + industrial-brutalist harness system below to the whole app: tokens, shell/navigation, shared primitives, and every page. Unify the scoped CVE harness CSS into the global tokens/primitives and remove per-screen overrides. No page may remain on the old blue-slate rounded look. Phase B is never a partial/CVE-only redesign.

**End-user parameter discipline (mandatory in Phase A):**
- Default view exposes only controls needed to start/complete the primary task (typically at most 3 required inputs); secondary/technical fields (source lists, provider keys, model routing, budgets, intervals/backfill/recheck, caps/limits, scope/policy tuning, retention, allowlists, raw JSON, internal IDs) are inside a closed `Advanced` disclosure.
- Empty/blank optional settings mean built-in defaults where supported (e.g., empty CVE sources = all built-in trusted sources); presets/defaults are visible and one-click, never user-invented client defaults.
- Never show raw JSON/keys/tokens/enums in the default view; show plain-language status and a short note explaining what is automatic. Advanced views remain complete and scoped to the screen.
- Hiding must be progressive disclosure, not removal: every existing API/filter/field remains reachable under `Advanced` with tests for both default and advanced states.

### 5.2 Tokens, typography, color, spacing

Use the Tailwind v4 CSS-variable system + `web/components/ui` primitives; overhaul tokens/primitives to the tactical harness system rather than keeping the old blue-slate rounded look.

| Token area | Decision |
|---|---|
| Substrate | **Canonical dark Tactical Telemetry**: `--bg #0A0A0A` (or `#121212`, never pure `#000`), `--surface #111214`/`#141414`, `--surface-2 #1A1A1A`, `--border #2A2A2A`, `--text #EAEAEA`, `--muted #9A9A9A`. If the existing light theme toggle is retained, it uses a separate **Swiss Industrial Print** substrate (`#F4F4F0` paper, `#111` ink, same hazard red) and never mixes tokens within a session; default/dark is the product identity. |
| Accent | **One** hazard red `--primary #E61919` / hover `#FF2A2A` for primary action, focus/active, critical status and structural alert rules. Optional terminal green `#4AF626` is reserved for a single semantic readout class (e.g., live/verified status indicator) only; no rainbow status colors. No AI purple/blue glow. |
| Typography | Micro/data/telemetry: monospace (`JetBrains Mono`/`IBM Plex Mono` if self-hosted under `web/public/fonts` with license, else `ui-monospace`/`SFMono-Regular`/`Menlo` fallback) at 10–14px, uppercase tracking 0.05–0.1em for labels/metadata/IDs/coordinates. Macro headings: heavy neo-grotesk uppercase (`Archivo Black`/`Roboto Flex Heavy` if self-hosted else system heavy stack), tight tracking `-0.03em` to `-0.06em`, compressed leading `0.9–1.0`, fluid `clamp()` scale. Body prose uses readable sans/mono-console 13–14px with `1.4–1.55` line-height; no all-caps long prose; no serif except an optional rare editorial accent (not Fraunces/Instrument Serif); no default Inter body. |
| Number/ID | Tabular numerals for tables/stats; hashes/IDs/commands/evidence in monospace with copy affordance, truncated in lists, full in detail. ASCII framing markers such as `[ SECTION ]`, `>>>`, `::`, crosshair `+` and unit codes are allowed as structure (semantic, not decorative spam). |
| Status mapping | success/live = terminal green only where one readout is justified, otherwise #EAEAEA/red accents; info = #EAEAEA/border; warning = amber `#D97706`/hazard red; danger = hazard red `#FF2A2A`; neutral = muted #9A9A9A; status always includes text and a square code tag, never color-only. |
| Surface | Flat, visible compartmentalization: 1px/2px solid borders, deterministic CSS Grid with `gap:1px` contrasting parent/child backgrounds for razor-thin dividers; **border-radius: 0** on cards/buttons/inputs/badges (except circular icon-only reset if unavoidable); **no gradients, no soft shadows, no glass/blur, no card shadows**; no nested cards; flat offset/inset 1px highlight allowed only for focus. |
| Texture | Subtle CRT scanline repeating-linear-gradient and low-opacity SVG grain/noise may be applied globally or to terminal panels (static, not animated); must be disabled under `prefers-reduced-motion`/reduced transparency and must preserve WCAG contrast; no rainbow/neon glow. |
| Spacing | 4px base; dense telemetry bands 8–12px; page sections 24–32px; macro header zones may use large negative space (clamp); table rows 28–36px (dense, with 40px touch mode on mobile); page gutter 16px mobile / 24–32px desktop. |
| Width | App max 1440px; readable prose max 72ch; forms max 640px; tables full content width; optional metadata rail 280px; data grids may scroll horizontally on mobile with sticky identity column. |
| Motion | 80–140ms ease-out for disclosure/modal/pressed states only; tactile `translate-y-px`/`scale-[0.99]` on active; no entrance animations on data, no infinite marquees; SSE updates update text/status without layout animation; `prefers-reduced-motion` disables scanline motion/all non-essential motion. |
| Icons | 16/20px stroke icons from the allowed existing/one icon library (Phosphor/Tabler/Radix preferred; no hand-rolled SVG paths), always paired with text in nav/actions; no emoji; no icon-only destructive actions. |
| Copy | No em-dashes (`—`/`–`) anywhere in visible UI copy; grammar-clean technical English/Vietnamese; ASCII markers/brackets are structural, not filler; no fake version/coordinates/random string decoration unless real data. |

Contrast: every foreground/background token pair used for text must pass WCAG 2.2 AA (4.5:1 normal, 3:1 large) in both themes (dark canonical + optional Swiss print light). A Node test computes the ratios for token pairs and fails the build on regression, and asserts the banned tokens (`border-radius>0` on harness surfaces, gradients/shadows) are absent from shared primitives.

### 5.3 Layout and hierarchy

- **Page header:** breadcrumb (detail pages only), `h1`, one-sentence purpose, status badge, one primary action, overflow menu for destructive/secondary actions, meta row (last updated, owner, scope) only when real.
- **Body:** one column by default; at most one optional rail. Sections are separated by spacing and headings, not by stacked cards.
- **Detail pages:** sticky identity header; tabs for orthogonal concerns; default tab answers "what is happening / what needs me now", not "all metadata".
- **Empty/loading/error:** skeleton mirrors final layout; empty state names the next action; error state gives retry and sanitized cause; disabled controls state the exact missing precondition.
- **Progressive disclosure:** summary first; every non-essential parameter (see §5.1.1) under a closed `Advanced` disclosure; raw JSON under `View raw`; never hide required confirmation or evidence proof behind extra clicks in detail/report views. Default views must be usable end-user-first without understanding internal parameter names.

### 5.4 Anti-patterns explicitly banned

Gradient hero cards; metric-card walls with no decision value; multiple primary buttons; cards inside cards; duplicated tables for the same entity; icon-only toolbars; full JSON dumps as primary content; fake sparkline/trend data; status color without label; "Coming soon" tabs; disabled buttons without a reason; default values invented by the client; blanket secret masking; masking target evidence in report views; AI purple/blue glow; rounded pill cards/buttons; soft glassmorphism/blur; decorative emoji; generic centered marketing hero or equal three-card feature rows; Inter body default; em-dashes in visible copy; fake coordinates/version strings/random telemetry decoration that is not real data.

## 6. Information architecture and navigation

### 6.1 Top-level navigation (7 groups, maximum 5 items each)

| Group | Items (route) | Rationale |
|---|---|---|
| Overview | Dashboard (`/`) | "What needs me now?" |
| Campaigns | Campaigns (`/campaigns`), Engagements (`/engagements`) | Chat-first campaigns; engagements remain the authorization record for legacy/programmatic flows. |
| Operations | Runs (`/runs`), Approvals (`/approvals`), Sessions (`/sessions`), Cloud (`/cloud`), Partner (`/partner`) | Execution and control surfaces. Partner appears only when M11 is present; no dead entry otherwise. |
| Evidence | Findings (`/findings`), Reports (`/reports`), Vault (`/vault`), Research (`/research`) | Proof, reports, captured data, zero-day research. |
| Target | Topology (`/topology`), Playbooks (`/playbooks`), Attack Coverage (`/attack-coverage`) | Target model and technique coverage. |
| Knowledge | CVE Library (`/cve-library`), Curator (`/curator`) | CVE knowledge and curation. |
| Settings | Settings (`/settings/general`) | All configuration, one entry. |

Rules:
- Remove the duplicate sidebar entries for Lab and Cloud under Settings; both become tabs inside Settings. The Settings parent is the only sidebar entry for configuration.
- V4/V5 routes join the closest group (mobile/desktop/REA evidence under Evidence; crypto impact proof under Evidence/Partner; app inventory under Target). Task 1 records the exact group mapping.
- `aria-current="page"` on the active item; active group expanded; mobile drawer uses the same model with accordion groups.
- No badge counts unless the count is live from an API and the destination is filtered to exactly that set; otherwise no badge.

### 6.2 Settings sub-navigation (grouped, not a 12-tab strip)

| Section | Tabs |
|---|---|
| Connection | General (`/settings/general`), Rate Limits (`/settings/rate-limits`), Notifications (`/settings/notifications`) |
| Capabilities | Tools (`/settings/tools`), Cloud (`/settings/cloud`), Lab (`/settings/lab`), CVE & OSINT (`/settings/cve-research`), Platforms (`/settings/platforms`), Agent Skills (`/settings/agent-skills`) |
| Security | Anonymity (`/settings/anonymity`), Retention (`/settings/retention`) |

Each tab is a full page with a consistent header and section nav; the settings shell is a left sub-nav on desktop and a select/accordion on mobile.

### 6.3 Status vocabulary and conflict resolution

| Domain | Canonical display | Rules |
|---|---|---|
| Campaign | Campaign state (`draft → planned → iterating → converged → reporting → completed`, plus `paused/blocked/stopped`) | Primary status for campaign pages. Engagement status is shown as secondary "Authorization: active/archived" only in metadata. Never show two competing primary badges. |
| Engagement | `draft`, `active`, `archived` | For legacy/programmatic engagements without a campaign row, this is the primary badge. |
| Run | `queued`, `running`, `pausing`, `paused`, `stopping`, `stopped`, `completed`, `failed` | Exact API enum; no invented "in progress" synonyms. |
| Approval | `pending`, `approved`, `denied`, `expired` | Consumed is not a status; when `consumed_at`/`consumed_ref` is present, show an "Already used" marker beside the approved status. Never invent a fifth enum. |
| Coverage | `untested`, `in_progress`, `verified`, `not_vulnerable`, `blocked`, `skipped` | `skipped` always shows a reason enum; `blocked` shows the reason text. |
| Evidence | `operator`, `target_evidence`, `lab_seed` | Class badges; not severity badges. `operator` displays as "Restricted". |
| Finding severity | `critical`, `high`, `medium`, `low`, `info` | Severity is a finding property, not a run status. |

A single `web/lib/status.mjs` owns label keys, tones and order for all domains; pages do not hand-code status arrays.

## 7. Page inventory and audit scope

This is the complete planning inventory. Execution Task 1 regenerates it from the actual post-M11 HEAD, adds any route landed by V4/V5, and blocks if a route/nav entry/message namespace is missing from the ledger. "Contract source" names the API/DTO and the domain/store/engine/manifest owner to verify; line numbers are intentionally omitted.

### 7.1 Core and V2/V3 pages

| # | Route/surface | Primary problem | Contract source | Audit focus |
|---|---|---|---|---|
| 1 | `/` Dashboard | What needs my attention now? | `GET /health`, `GET /engagements`, `GET /runs?engagement_id=`, `GET /approvals`, `GET /stats/usage`, `GET /stats/overview`; `Health`, `Engagement`, `Run`, `Approval`, `UsageStats`, `StatsOverview`; `internal/api`, `web/lib/api.ts` | Vanity metrics, N+1 run aggregation, stale counts, duplicate quick actions, approval count not matching inbox. |
| 2 | `/engagements` | Which authorization windows are active and what is blocked? | `/engagements` CRUD/activate/archive; `Engagement`; `internal/store/engagement.go`; `internal/domain/engagement.go` | Fabricated dates (`0001-01-01`), contract/authorization jargon, delete/archive consequences, list/detail duplication. |
| 3 | Engagements detail (query `?id=`) | What is authorized, what runs exist, and what needs approval? | scope rules, policy, threads, runs, report; `ScopeRule`, `Policy`, `Run`, `ReportResponse`; `internal/scope`, `internal/policy`, `internal/engine` | Tabs that duplicate Runs/Approvals, status conflicts with Campaign, scope save feedback, supervisor chat cards. |
| 4 | `/campaigns` | Shape, approve and steer the campaign. | V3 campaign API (`/campaigns`, briefs/plans/scope proposals/coverage/iterations/labs/triggers); `CampaignState/Brief/Plan/CoverageItem/Lab/Trigger`; `internal/campaign`, `internal/store/campaign.go`, engine campaign jobs | Confirm buttons without hashes/context, LLM self-approval appearance, coverage/lab/trigger panels overloaded on one screen, fake "promote to live". |
| 5 | `/campaigns/new` | Start a campaign from a conversation, not a legal form. | `POST /campaigns`; Supervisor thread; draft state; V3 §4.1 | Legacy engagement form fields leaking in (contract_ref/authorized_by), target metadata validation, no-run-until-confirm messaging. |
| 6 | `/runs` + RunView (query `?engagement_id=&id=`) | What happened in this run and what needs a decision? | `/runs`, nodes/edges/graph/snapshots/case-items/report/events/findings; `Run`, `Node`, `Edge`, `GraphSnapshot`, `CaseItem`, `ReportResponse`, `EventRecord`; `internal/engine` | Duplicate approval decisions, graph legend/inspector, timeline filters, report preview, token panel, stop/pause state, SSE reconnect. |
| 7 | `/approvals` | Which approval blocks execution and why? | `/approvals` list/create/approve/deny; `Approval`; `internal/approval`, `internal/policy` | Pending/approved/denied/expired semantics + consumed marker, risk/expiry, exact argv/scope/rate/image digest, reason validation, duplicate inline decisions in RunView. |
| 8 | `/findings` | What is proven, unproven or chained? | `/runs/{id}/findings`, `/findings` create/evidence, chains (U8); `Finding`, evidence, `FindingChain`; `internal/store/findings.go`, `internal/verify`, `internal/attack` | Verification state, severity vs confidence, evidence readability, chain graph, cross-engagement isolation. |
| 9 | `/vault` | Which credentials are sealed and which captured values prove impact? | credentials CRUD/revoke, loot CRUD; `Credential`, `LootItem`; `internal/vault` | Credentials vs loot separation, operator/lab seed masking, target-evidence reveal/copy/download, ciphertext never rendered. |
| 10 | `/policy` | What will the harness allow, deny or require approval for? | policy + campaign policy; `Policy`; `internal/policy`, `internal/domain/security.go` | Defaults vs explicit overrides, cap units, step-up classes, effective values, unsupported fields. |
| 11 | `/topology` | What assets/segments exist and how are they connected? | topology, assets, segments, credentials; `Asset`, `Segment`; `internal/store`, `internal/domain` | Graph gestures, add forms, empty state, duplicate credential references, mobile pan/zoom. |
| 12 | `/reports` | Which report is final, verified and exportable? | `/reports`, run/engagement report, model/rebuild/export, report profiles/PoC (U4); `ReportResponse`, `ReportRun`, `ReportProfile`; `internal/report` | Selector overload, interim vs final, report language vs UI locale, stale input, export approval, evidence proof, redacted sharing copy. |

### 7.2 Settings pages

| # | Route/surface | Primary problem | Contract source | Audit focus |
|---|---|---|---|---|
| 13 | `/settings/general` | Is the API reachable and is the operator token set? | `GET /health`, local token store; no write API | Fake settings fields, token echo, API base misleading, locale/theme controls. |
| 14 | `/settings/rate-limits` | What limits apply globally, per rule and effectively? | `/settings/rate-limits`, rules CRUD, `/effective-l3`; `RateLimitSettings`, `RateLimitRule`; `internal/ratelimit` | Client-invented fallbacks (`?? 100/200/60`), `0` semantics, units, L3 fields not applicable, rule delete confirm. |
| 15 | `/settings/tools` | What tools exist, what do they risk, and what callback config is separate? | `GET /tools`, manifests, OAST settings; `Tool`, `OastSettings`; `internal/toolcatalog`, `internal/api/tools.go` | OAST form embedded among tool cards, risk/role labels, action classes, no execute-from-catalog control. |
| 16 | `/settings/cloud` | Which cloud accounts/credentials are configured and enabled? | `/settings/cloud`, accounts/credentials; `CloudSettings`, `CloudAccount`, `CloudCredential`; M7 | Lab-only fields shown in assigned-target era, secret masking, revoke confirm, duplicate account rows. |
| 17 | `/settings/lab` | Which lab profiles/services are enabled? | `/settings/lab`, services/actions; `LabSettings`, `LabService`; M7/U3 | Lab-only surfaces mislabeled as general capability, start/stop consequences, absent services. |
| 18 | `/settings/cve-research` | Which intel/OSINT sources, keys, cache, quota and curator policy apply? | intel settings/providers/test, curator settings; `IntelSettings`, `IntelProvider`, `CuratorSettings`; M2b/M4/M8 | Provider key write-only, OSINT kinds, test connection, source toggles, quota units, curator settings duplicated with `/curator`. **One-click recommended preset** (`Enable recommended CVE research`: curator enabled=true, built-in default sources via empty `enabled_sources`, interval 360m, backfill 30d, max_items=100, budget=200000; optional keys shown as "optional — improves PoC/rate limits"), plain-language explanation "no checkboxes = all built-in default sources", advanced fields under disclosure, no manual source/key requirement to start. |
| 19 | `/settings/anonymity` | What egress anonymity is configured and what are its honest limits? | `/settings/anonymity`, test, rotate; `TorSettings`; M11 | Bridge/control password write-only, no fake "real IP hidden" claim, test result scope, kill-switch state. |
| 20 | `/settings/platforms` | Which assigned platforms/targets are configured? | M10 platform APIs; `PlatformTarget`, `TargetMode`; M10 | No target-mode selector beyond `assigned_sandbox`, masked credential refs, kubeconfig bootstrap, allowlist validation, mobile revoke. |
| 21 | `/settings/retention` | What is retained, purged and signed off? | U6 retention API; retention policy/run; `internal/retention` | Destructive purge confirmation, preview counts, last run, evidence retention vs proof needs. |
| 22 | `/settings/notifications` | Which notification channel is configured and what will be sent? | U8 notify settings/test; `NotifySettings`; `internal/notify` | Telegram token/chat id masked, severity filter, redaction preview, delivery test truthfulness. |
| 23 | `/settings/agent-skills` | What is the embedded role skill/version and what boundaries does it enforce? | V3 `GET /agents/skills`; skill metadata/content; `internal/agents/skills.go` | Read-only, hash/version, no edit controls, no raw prompt secrets, `rea_analyst`/`lab_replay` boundaries. |

### 7.3 Later-milestone and V4/V5 pages

| # | Route/surface | Primary problem | Contract source | Audit focus |
|---|---|---|---|---|
| 24 | `/playbooks` | Which playbooks match the current target and what will they do? | U2 playbooks API/catalog; playbook manifests; `internal/playbooks` | Fake run buttons, target/role applicability, required approvals, version/license. |
| 25 | `/sessions` | Which runtime sessions are alive and what can be done? | U3 sessions API; `Session`, actions/logs; `internal/store/sessions.go`, `internal/engine/session_job.go` | Stop/action confirmation, status, secret refs masked, stale sessions. |
| 26 | `/cloud` | Which cloud operations ran and what evidence exists? | U3 cloud APIs; cloud accounts/operations; M7/U3 | Account/credential references, lab vs assigned target, no fabricated provider data. |
| 27 | `/research` | What zero-day research artifacts and benchmarks exist? | U5 research API; `ResearchArtifact`, benchmark runs; `internal/research` | Upload safety, artifact readability/classification, benchmark truthfulness, no execution claims without sandbox proof. |
| 28 | `/system` | Is the system healthy, pinned and within retention? | U6 system/hardening APIs; logs, pins, retention; `internal/system`, `internal/hardening` | Fake health, pin/skip truth, destructive maintenance, duplicate logs. |
| 29 | `/attack-coverage` | Which ATT&CK techniques are covered, mapped, skipped or excluded? | M9/M10 coverage API; `Technique`, `CoverageReport`, `NavigatorLayer`; `internal/attcoverage` | `mapped` not counted as covered, skip reasons, platform filters, version gate, layer export. |
| 30 | `/partner` | What partner operation is authorized, what was captured, and what is the proof? | M11 partner APIs; partner engagement/targets/operations/flags/assets/custody/reports; `internal/partner` | Target evidence readable, operator/Tor secrets masked, custody, dry-run/broadcast status, honest blue-team scorecard, no fake anonymity claim. |
| 31 | V4 mobile/desktop/game IAP/REA pages (routes fixed by V4 plan) | What app/device/artifact was analyzed and what impact was proven? | V4 APIs/domain/store/tools; REA provider capability; M10 platform targets | Capability skips are honest; recovered endpoints/secrets are target evidence; game IAP receipt/product proof readable; no fake "installed" or "executed" state. |
| 32 | V5 crypto impact proof pages (routes fixed by V5 plan) | What crypto impact was proven and what is the transfer/safekeeping state? | V5 APIs/domain/store; impact goals, wallet assets, chain evidence | Balances/transaction/signature proof readable; private keys/seeds readable per §4; no broadcast without approval; unsupported chain skip. |
| 33 | Login/TokenGate/theme/locale entry (`TokenGate`, `ThemeToggle`, `LocaleSync`) | Can the operator authenticate and work in their language/theme? | local token store, theme store, next-intl; `web/lib/token.ts`, `theme.ts`, `i18n` | Token never echoed/logged; missing-token path; locale/theme persistence; no fake account/password form. |

### 7.4 Shared surfaces audited with every page

- App shell/sidebar/topbar/mobile drawer/token banner.
- Toasts, modals, confirm dialogs, drawers, skeletons, empty/error states.
- Tables/filters/pagination/selection.
- Graph/evidence/diff viewers.
- Forms, validation, help text, inline errors, disabled reasons.
- Status badges and enum labels.
- SafeMarkdown output, links, citations.
- Evidence classification/reveal/copy/download.
- Theme light/dark, locale switch, responsive breakpoints, keyboard/focus.

## 8. Page-level UX contracts

### 8.1 Dashboard

One question: "What needs me now?" The default view is an **Action queue**: pending approvals with risk/expiry, blocked/paused campaigns and runs, failed jobs, and campaigns awaiting confirmation. Below it, a compact **Active campaigns** table. Health/token status is a small banner only when degraded/missing. Remove vanity totals that do not change a decision; usage/cost lives in Stats. Each row links to the filtered destination. No "quick action" that duplicates a page header action.

### 8.2 Campaigns and Engagements

Campaigns are chat-first. `/campaigns` has a campaign list/selector and, for the selected campaign, a single focus area with tabs: **Concierge** (chat + brief/plan/scope cards), **Coverage** (gaps/impact goals/chain candidates), **Labs** (source, seeded accounts, replay status), **Triggers** (lab/live, delivery), **Plans** (version history). The default tab is Concierge; the right rail shows a compact "next required decision" card. Confirm actions show the proposal hash, target snapshot hash, scope delta and consequences; the button is the only primary action on the screen. No LLM-originated control can approve.

Engagements remain the authorization/scope record. The list shows authorization window, scope count, status and campaign link. Detail tabs: **Overview**, **Scope & Policy**, **Supervisor**, **Runs**, **Evidence**. V3 campaign engagements link to Campaigns instead of duplicating plan cards. Legacy engagement creation keeps `contract_ref`/`authorized_by` only in an "Authorization reference" advanced section with plain-language help; campaign creation never shows these fields.

### 8.3 Runs and RunView

`/runs` is a master-detail: a compact run list (engagement, status, goal, started, duration) and a detail pane. RunView default **Overview** answers: status, goal, current node, blockers, pending approvals, token/budget, last error, next action. Tabs: **Graph**, **Activity**, **Findings**, **Approvals**, **Report**. Graph has a legend, keyboard-focusable nodes, a node inspector with input/output/attempts/timestamps, and a "fit" control; no drag-only interaction. Activity is a virtualized event list with kind filter and SSE reconnect indicator. Approvals tab is a **summary with a link to `/approvals?engagement_id=<engagementId>`**, not a second decision UI. Report tab shows preview, stale badge and export; evidence values follow §4. Pause/resume/stop are status-gated with a reason when disabled; stop requires a consequence confirmation.

### 8.4 Approvals

Default pending tab, sorted by risk then expiry. List columns: action/tool, engagement/run, risk, scope match, requested, expires, status. Detail drawer: exact argv (escaped), scope rule, egress/network mode, effective rate/estimated duration, image digest, approval hash, proposal JSON, requested-by/at, expiry countdown. Decision bar: approve/deny, reason required for deny and optional for approve, confirm dialog for high-risk/step-up, success updates the row and the badge count. Expired approvals and approved-but-consumed approvals are read-only with the reason/consumed marker. No decision controls in list rows without a detail check.

### 8.5 Settings

One form per page, one save bar, one primary Save. Fields are grouped: required/commonly used first, advanced under disclosure. Every field shows its source (server value), units, help text and effect. Secret fields are write-only: status ("Set on <date>", masked), Replace, Clear (confirm); never echo. Effective values (e.g., rate limits, OAST mode, anonymity) are shown next to overrides. Successful save shows a toast and refreshes the effective value; server 400/409 errors map to fields or a page-level explanation. Destructive actions (revoke, purge, rotate, clear) require a confirm with consequences and, where applicable, typed confirmation. Configure-and-forget capabilities such as CVE Curator expose a **Recommended preset** action that runs the safe default setup in one click/operator API call; empty source selection is explained in plain language as “use all built-in default sources (recommended)”, with optional keys clearly marked optional and advanced knobs collapsed.

OAST moves out of the tool catalog into a clearly labeled **Callback (OAST)** section within Tools (or its own tab if the audit finds the page too dense); the tool cards describe manifests only and never imply execution.

### 8.6 Reports, Stats, Logs, Providers, CVE Library, Curator

- **Reports:** selector collapsed into a header control; default shows the latest final report for the selected engagement/run; tabs/sections for Summary, Findings, Evidence, Graph, Export. Interim reports are marked `interim` and cannot be mistaken for final. Report language is independent of UI locale; profile selection explains the audience. Export requests `report_export` approval, shows pending/hash, then downloads; PoC replay requests `poc_replay` approval. Evidence values follow §4; a redacted external copy is explicit and labeled incomplete.
- **Stats:** one filter bar (date range, engagement, model/role), one chart with a clear metric and unit, one breakdown table with totals, one budget panel when budgets exist. No duplicate "overview" cards that restate the table. Estimated usage is flagged `estimated`.
- **Logs:** audit chain first (verify badge, seq, kind, actor, time, hash), system logs second tab; filters map to query params; detail drawer shows payload and hash-chain neighbors; export JSONL client-side. No fabricated "all clear" when verification fails.
- **Providers:** connection profiles table (name, protocol, base URL, default model, key status, last test), detail form, test/probe with spinner/result, masked key only. Model routing by role is edited where the API supports it; unsupported roles are not shown.
- **CVE Library:** search/filter bar, result table, entry detail with summary/affected/PoC/writeup/provenance/license/status; PoC code read-only in a text block; no execution control. Curator status/settings live in Curator; CVE Research keeps only the canonical editable settings, Curator shows a read-only summary with a link to avoid duplicate conflicting forms.

### 8.7 Partner, Attack Coverage, later-milestone pages

- **Partner:** operation list/status, target/authorization summary, captures (evidence per §4), safekeeping transfer (dry-run/broadcast gates), blue-team scorecard, technical/developer reports. Anonymity claims are bounded by the backend's honest limits; no "invisible" language. Tor/bridge/control/SOCKS/provider/partner-auth secrets are restricted.
- **Attack Coverage:** matrix/table by tactic/platform with counts and status; `mapped` is visually distinct from `executable` and never counted as covered; skip/excluded reasons are visible; Navigator layer export is a real API export, not a client fabrication.
- **Mobile/desktop/REA (V4):** app/device inventory, authorization, artifact analysis, recovered endpoints/secrets, evidence, capability skips; all recovered target values use the evidence component; no "installed/executed" claim without backend proof.
- **Crypto impact (V5):** impact goal status, wallet/asset evidence, balance/transaction/signature proof, transfer/safekeeping state; private keys/seeds/flags readable per §4; broadcast requires approval and shows dry-run first.

## 9. States, forms, validation, help and errors

### 9.1 State matrix (mandatory per data surface)

| State | Requirement |
|---|---|
| Loading | Skeleton matching the final layout; `aria-busy`; no layout jump; no fake rows. |
| Empty | Explain why empty and the next action; distinguish "no data" from "no filter matches" and "not configured". |
| Error | Sanitized message, retry, request id/correlation when available; 401 opens token dialog; 403 explains permission; 404 explains missing; 409 explains conflict/step-up; 429 shows retry-after; 5xx retry. |
| Disabled | Visible reason (inline text or tooltip with accessible name); never a disabled primary action with no explanation. |
| Step-up/approval | Explain what will happen, scope/target, risk, hash, expiry; require explicit confirmation; show pending state and result. |
| Success | Toast/inline confirmation with the changed value; no celebratory animation. |
| Stale | Badge + refresh action; never silently present stale data as current. |
| Partial | Show which sections failed and which loaded; do not replace the whole page with an error. |

### 9.2 Forms

- Visible label for every field (never a label-less input), required marker, help text, unit, example hint, error text linked by `aria-describedby`.
- Validate on blur and submit; preserve values on error; focus the first invalid field; server errors map to fields when possible.
- Never invent a default. If the API returns `0`, show `0` with its real meaning; if the API omits a value, show "Not set" and the effective default in help.
- Dirty-state indicator; leaving with unsaved changes warns; save is disabled only when clean or invalid, with a reason.
- Secret fields are write-only and never prefilled; provide Set/Replace/Clear states.
- Evidence fields are read-only; no form control can rewrite captured proof.

### 9.3 Error presentation helper

A shared `errorPresentation(error, locale)` maps `ApiError` to `{titleKey, bodyKey, detail, retryable, action}`. Pages do not concatenate raw server strings into headings. Raw details go in a collapsible "Technical details" block after sanitization, never including secrets.

## 10. Tables, filters, pagination, graph and evidence viewers

- **Tables:** semantic `<table>` with caption, `scope="col"`, sortable only when sorting is real for the full result set; no fake sort arrows. Row actions in a menu with text labels. Sticky header; horizontal scroll with a visible affordance; mobile switches to a definition-list card or a deliberate scroll container, never hides critical columns.
- **Filters:** map one-to-one to API query params; a client-only filter is labeled ("filter loaded results") and cannot pretend to search the server. Filter state is in the URL query (static-export safe), preserved across locale switch. Clear-all control; result count reflects the current filter.
- **Pagination:** server `limit/offset` where available; otherwise "Load more" with a real cursor or no pagination at all. No page numbers over a client-loaded array.
- **Graph:** deterministic layout; legend; node type/status text; edges directed; keyboard focus and arrow navigation; Enter opens inspector; zoom/fit buttons; reduced-motion disables animated layout; no external graph library added in this overhaul (reuse existing SVG/CSS patterns).
- **Evidence viewer:** per §4; monospace, wrapped, copy/download, hash/provenance, encoding badge, custody when present. Never render evidence as HTML.
- **Diff viewer (report/model changes):** side-by-side or unified text diff with line numbers, no HTML injection; only when the backend exposes both versions.

## 11. Accessibility (WCAG 2.2 AA)

- Landmarks (`header/nav/main/footer`), one `h1` per page, ordered headings, skip-to-content.
- Keyboard: all interactive elements reachable; visible focus; focus not obscured by sticky headers; modals trap focus, Escape closes, focus returns to the trigger; menus/drawers restore focus.
- Forms: labels, `aria-invalid`, `aria-describedby`, error summary with links; no reliance on color.
- Tables: caption, headers, `aria-sort` only when real.
- Live regions: SSE/toast updates use polite `aria-live`; avoid announcing every event; errors use `role="alert"` sparingly.
- Contrast: token pairs pass 4.5:1/3:1 in both themes; focus ring 3:1 against adjacent colors.
- Target size: 24×24 CSS px minimum, 44×44 for primary mobile actions.
- Reduced motion: `prefers-reduced-motion` disables transitions/animations; no auto-playing motion.
- Zoom/reflow: 200% zoom and 320px width without loss of content/function.
- Evidence: reveal/copy/download are keyboard accessible; concealed state announces "hidden"; operator-secret restricted state is not read as a value.
- Testing: axe (critical/serious = 0), keyboard script, contrast test, screen-reader smoke for primary flows; record browser/version and truthful skips.

## 12. EN/VI, terminology and content design

### 12.1 Localization rules

- EN and VI messages are independent, complete sentences; no concatenation of fragments; ICU placeholders must match (existing i18n test extended).
- Locale switch preserves path, query, hash and unsaved form state where safe; warns on dirty forms.
- Dates/numbers/relative times via `Intl` with the active locale; UTC vs local labeled; no hardcoded `en-US`.
- Status/enum labels come from `web/lib/status.mjs`; no raw enum in UI. Unknown enum values render as "Unknown (<value>)" and are logged in the audit ledger for follow-up.
- Vietnamese copy is reviewed for diacritics, line length and technical clarity; layout tested with the longer locale.
- Report language is independent of UI locale; the report viewer labels which language is displayed.
- No jargon in primary labels: "run" not "DAG execution", "scope" explained as "authorized targets", "step-up" as "extra confirmation", "coverage" as "what was tested".

### 12.2 Glossary (approved display terms)

| Internal | EN display | VI display | Notes |
|---|---|---|---|
| engagement | Engagement | Phiên đánh giá | Use "Authorization" when referring to the record/window. |
| campaign | Campaign | Chiến dịch | Primary term for V3 chat-first work. |
| run | Run | Lượt chạy | Not "job" in the UI. |
| plan | Plan | Kế hoạch | Versioned proposal. |
| approval | Approval | Phê duyệt | Step-up = "Xác nhận tăng cường". |
| scope rule | Authorized target | Mục tiêu được phép | Show the rule value/ports. |
| policy | Policy | Chính sách | Explain effect, not internals. |
| finding | Finding | Phát hiện | Severity separate from verification. |
| evidence | Evidence | Bằng chứng | Class badge: Authorized proof / Restricted / Lab seed. |
| vault credential | Credential | Thông tin xác thực | Never "secret" in primary label. |
| loot | Captured evidence | Bằng chứng thu thập | Target evidence class. |
| coverage | Coverage | Độ phủ | `mapped` ≠ covered. |
| impact goal | Impact goal | Mục tiêu tác động | Use the ladder labels from V3. |
| lab replay | Lab replay | Tái hiện trong lab | Not "simulation" when it is a replay. |
| trigger | Trigger | Kích hoạt | Lab/live phase. |
| curator | Curator | Bộ sưu tập CVE | Not a person. |
| attack coverage | ATT&CK coverage | Độ phủ ATT&CK | Platform-specific. |
| partner operation | Partner operation | Chiến dịch đối tác | Assigned target only. |
| anonymity | Anonymity | Ẩn danh | Do not claim invisibility. |
| secret class | Evidence class | Phân loại bằng chứng | Operator / Authorized proof / Lab seed. |

## 13. Audit method, classification and deliverables

### 13.1 Method (execution Task 1)

1. Freeze the post-M11 HEAD; list worktrees and confirm clean state; record commit, migration list, tool manifest count, route count.
2. Generate the route registry from `web/app/[locale]/**/page.tsx`, the settings tabs/nav model, and `web/messages/{en,vi}.json` namespaces. Include every route landed by V3/V4/V5/M8/M9/M10/M11; a route absent from the ledger blocks the audit.
3. For each page, extract every interactive control (button, link, form field, filter, tab, menu, toggle, graph action) and map it through `web/lib/api.ts` → `apiPaths` → `internal/api/server.go` handler → domain DTO → store/engine/manifest → existing test. Record `BACKED`, `BACKED-READONLY`, `MISLEADING`, `FAKE`, `DEAD-END`, `DUPLICATE`, `MISSING-STATE`, `EVIDENCE-MASKED`, or `PLANNED-NOT-LANDED`. For Tools and any page that advertises tool capability, compare the UI against `engine.ListInternalTools` and the manifest registry (`internal/toolcatalog`), not against hand-written UI copy; a manifest field that the API does not expose cannot be invented in the browser.
4. Inspect the actual implementation for client-invented defaults, hardcoded arrays that omit new statuses, `disabled` without reason, `href="#"`, TODO/mock/sample data, catch-all fallbacks, and blanket masking helpers.
5. Capture baseline Playwright screenshots at 1440×900 and 390×844, EN/VI, dark/light, for every route (mocked API fixtures derived from recorded contracts; live backend where available). Record whether each shot is contract-fixture or live; never claim backend correctness from a mock.
6. Run the live/read-only contract check against `rtd` for pages that only need reads (health, settings GET, tools, reports list) with the operator token; record exact command/result or truthful skip.
7. Prioritize findings and write the audit report + ledger. Fix in batches; update the ledger row with test/commit/screenshot after each fix.
8. Explicitly verify the evidence path: capture controls exist, target proof is reachable in detail/report, reveal/copy/download work, operator secrets do not render, lab seeds are masked, and audit events are written. Removing a capture/reveal control as "unsafe" is a P0 audit failure, not a cleanup.

### 13.2 Finding format (one row per control/page issue)

`ID | Page | Control/label | Current behavior | Contract evidence (file:line at audit time / route / test) | Verdict | Severity (P0–P3) | User impact | Fix | Regression test | Status | Commit`

P0: security, evidence unreadable, fake approval/scope/status, destructive action without confirmation. P1: fake control/dead end/misleading default/duplicate status. P2: hierarchy/clutter/label clarity/EN-VI. P3: polish.

### 13.3 Fake-control removal policy

- A control is removed only after mapping it to the requirement that introduced it. If the requirement still exists, wire it or replace it with a truthful read-only state; do not delete the capability.
- If the backend lacks the capability and no landed plan owns it, remove the UI and record the reason; re-add when the backend lands.
- Removing a control never removes an API, DTO field, domain rule or test. Orphan backend endpoints remain unless a separate security decision removes them.
- Every removal has a regression test asserting the fake control is absent and the real path/link exists.

### 13.4 Known candidate list to confirm or clear in Task 1

This list is deliberately framed as candidates; Task 1 proves or clears each with code/API evidence.

| Candidate | Why it may be fake/misleading | Expected outcome |
|---|---|---|
| OAST form inside the tool catalog | OAST is a callback integration, not a tool manifest; the page mixes "what exists" with "configure a callback". | Move to a labeled Callback section; keep tool cards manifest-only. |
| Rate-limit fallbacks (`?? 100/200/60/10/2`) | Displays numbers the server may not have returned, hiding real `0`/unset semantics. | Show server value or "Not set"; explain `0`; no invented defaults. |
| Duplicate Settings → Lab/Cloud sidebar entries + tabs | Two navigation paths to the same page; active state conflicts. | One Settings entry; tabs only. |
| Approval decisions in both RunView and Approvals | Two decision surfaces can disagree after refresh. | One decision surface; RunView links to filtered inbox. |
| Curator settings in `/curator` and `/settings/cve-research` | Two editable forms for one policy. | One canonical editor; the other read-only summary + link. |
| Engagement form `contract_ref`/`authorized_by` in campaign flow | Legal/contract jargon contradicts chat-first V3. | Campaign flow hides them; legacy flow labels as internal authorization reference. |
| Blanket masking of loot/finding/partner evidence | Hides required target proof. | Secret-class policy §4. |
| Hardcoded status/filter arrays | Omit new campaign/coverage/approval statuses. | Central `status.mjs` derived from DTO enums; tests. |
| Disabled primary buttons without explanation | Looks like a broken feature. | Reason text or remove. |
| "Coming soon"/planned tabs | Claims capability that does not exist. | Remove until backend lands. |
| Dashboard run aggregation by N+1 calls | Counts can be stale/partial and the page hides errors. | Use the real list/aggregate contract; show partial/error honestly. |
| Report selector + preview + export + PoC replay all at once | Four problems on one screen. | Header selector; sections/tabs; one primary action. |

### 13.5 Deliverables

- `docs/superpowers/reports/2026-12-19-rt-research-ui-ux-audit.md` (final audit report; baseline draft created in Task 1, updated through Task 13) with:
  - method/HEAD/environment, route inventory and counts;
  - per-page findings table and removal list;
  - evidence capture verification (target proof readable, operator secret absent, lab seed masked);
  - EN/VI/a11y/responsive results;
  - screenshot index with before/after paths and hashes;
  - truthful skipped checks with reasons.
- `docs/superpowers/reports/2026-12-19-rt-research-ui-ux-overhaul-acceptance.md` final acceptance report with exact commands, test counts, commits, screenshots, limitations.
- `docs/guides/ui-operations.md` operator runbook (navigation, evidence reveal/copy/download, report proof, redacted sharing copy, troubleshooting).
- Updates to `docs/guides/reporting-stats-logs.md` (evidence/report proof/redaction boundary) and any page-specific guide touched by the audit.
- Untracked working evidence in `.superpowers/sdd/2026-12-19-rt-research-ui-ux-overhaul/` (ledger, full screenshot set, raw command output); never staged.

## 14. Test and verification strategy

| Layer | What | Tooling |
|---|---|---|
| Pure helpers | Status mapping, evidence policy, error mapping, API paths, message parity, defaults | `node --test web/tests/*.test.mjs` |
| Component/source guards | No blanket masking, no raw HTML, no dynamic `[id]`, no fake controls, no hardcoded status arrays | Node source assertions over components/lib |
| Go API/contract | Artifact classification/access audit, report proof/redaction, new additive endpoints, no existing route break | `docker compose run --rm gotool go test ...` |
| Browser behavior | Page flows, evidence reveal/copy/download, approval/step-up, filters, responsive, EN/VI | Playwright specs under `web/tests/browser/` (and `web/e2e/` if the landed harness uses it), static export served locally, API mocked from recorded fixtures; live mode when available |
| Accessibility | axe critical/serious, keyboard script, focus/contrast/reduced motion | `@axe-core/playwright` if installable; otherwise scripted DOM/keyboard checks with truthful skip |
| Visual | Before/after screenshots, 1440/390, EN/VI, dark/light | Playwright screenshots into `.superpowers`; curated copies into `docs/superpowers/reports/assets/2026-12-19-ui-overhaul/` |
| Full gates | Go all, web test/build, static export restore/cleanup | Docker only, exact commands in the plan |

Rules:
- Every P0/P1 bug gets a failing test first (or a failing browser assertion), then the fix; the ledger records both outputs.
- Mock fixtures are derived from real API responses; a `provenance` field in the fixture notes the recording source. Mock-only evidence is labeled; live-backed claims require a live command output.
- If a browser binary/axe package cannot be installed offline, record the exact failure and run the scripted fallback; never claim a skipped check passed.
- No test is deleted to make a page simpler; tests for removed fake controls are replaced by assertions that the fake path is gone and the real path works.
- The final gate re-runs the Task 1 inventory and blocks on any unaudited route/control.

## 15. Rollout, dependencies and execution-time reconciliation

- UI overhaul executes last: after M11 acceptance and OWASP lab phase 2, per roadmap §14. It does not start earlier and does not modify roadmap order.
- The implementation plan is grounded at `320047c` but all page/route/API names are provisional until Task 1 verifies the final post-M11 HEAD. Task 1 records the exact routes, DTOs, API handlers, store/engine symbols, tool manifest counts, browser harness path/runner and migration count; any drift is adapted at the boundary while preserving the contract and the audit intent.
- V3/V4/V5/M8/M9/M10/M11 pages land before this overhaul. The overhaul consumes their routes/APIs as-is; it may change only UI components/pages/messages/tests and the additive evidence access endpoint/classification. It must not edit their plans, domain rules or engine behavior. If an upstream page has a backend bug, record it and coordinate a fix in the owning milestone rather than masking it in the UI.
- Shared-file sequencing inside the overhaul: Task 2 owns shell/nav/settings shell; Task 3 owns `web/components/ui` primitives and shared helpers; Task 4 owns evidence policy/API; page batches import, never fork. Messages are namespaced per page to reduce merge conflicts; `web/lib/status.mjs` and `web/lib/evidence.mjs` are single-owner files.
- Review: implementer subagent → task reviewer checks spec coverage, diff quality, tests/evidence, no fake success → fix loop until APPROVED → commit. Final independent reviewer audits the whole overhaul and the evidence policy. No push/cherry-pick in the execution worktree.

## 16. Acceptance criteria

1. Route/page inventory is complete (includes every post-M11 route and V4/V5 routes), and every page/control row in the audit ledger has a verdict and evidence.
2. Zero fake controls, dead ends, misleading defaults, duplicate/conflicting statuses, mock data presented as real, or "coming soon" surfaces on audited pages.
3. Every page has one primary problem, one primary action and a clear hierarchy; no page has a metric-card wall, nested cards or duplicate entity tables.
4. Evidence policy §4 is implemented and tested: target proof readable/revealable/copyable/downloadable in detail and report; operator secrets absent; lab seeds masked; audit events emitted; no blanket masking helper remains.
5. EN/VI parity, glossary terms, localized dates/numbers and no untranslated enum values.
6. Accessibility: axe critical/serious zero when axe is available; otherwise the documented scripted keyboard/contrast/accessible-name checks pass; keyboard primary flows, contrast/reduced-motion/reflow checks pass.
7. Responsive at 390/768/1440; no horizontal page scroll; tables/graphs usable.
8. Existing APIs/tests unchanged; additive artifact classification/access endpoint has Go tests; full Docker gates green.
9. Before/after Playwright screenshots EN/VI and the audit/acceptance reports exist; every skipped check has a truthful reason.
10. Independent reviewer APPROVED; no `.superpowers/` or `.commandcode/` staged; commits are per task.

## 17. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Late milestone pages differ from the planning snapshot. | Task 1 reconciliation gate; adapt at boundary; no UI work before the ledger is complete. |
| Evidence readable UI leaks operator secrets. | Classification + write-boundary redaction + sentinel tests + audit; conservative default; never render operator class. |
| "One problem per screen" removes needed capability. | Removal policy maps every control to a requirement; preserve APIs; tabs/links for secondary concerns. |
| EN/VI copy drifts or is machine-literal. | Independent messages, glossary, parity test, VI layout test, reviewer with Vietnamese fluency. |
| Browser/axe unavailable offline. | Scripted fallback + truthful skip; plan records exact command/result. |
| Visual polish becomes subjective churn. | Token/type/spacing rules, anti-pattern ban list, screenshot review against the spec, not taste. |
| Additive API changes break old tests/clients. | Additive fields only; strict JSON tests; existing response fields unchanged; old artifact tests remain. |
| Audit report becomes a checklist without evidence. | Ledger row requires code/API reference + test + screenshot + commit; final gate re-runs inventory. |

## 18. Traceability to roadmap §14

| Roadmap requirement | Spec section |
|---|---|
| Audit every page against API/domain/store/engine/tool manifests/harness | §7, §13 |
| Remove fake controls/fields/mocks/placeholders/dead ends/duplicate or conflicting statuses/misleading labels/fake data/defaults hiding behavior | §6.3, §8, §13.3–13.4 |
| Rebuild UX/UI clean, clear, focused, one problem per screen, less jargon/clutter | §5, §6, §8, §12 |
| EN/VI parity | §12 |
| Preserve APIs/functions/tests | §3.6, §13.3, §14 |
| Authorized target proof must remain readable (operator addition, 2026-12-19) | §4, §8.6–8.7, §14 |
| Audit report/screenshots/prioritized issues/removal list | §13 |
| Regression test per bug, Playwright EN/VI, build/static export, no raw HTML, secret handling | §4, §9, §14 |
| Docs/runbook updates, independent review, Docker gates, evidence | §13.5, §14, §15 |
| Final after M11 + OWASP phase 2 | §15 |
