# Operator Workflow UX Fixes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Take an operator from "Create project & chat" to a running scan without leaving the workflow page or hitting a dead-end 409, and render the Supervisor's Markdown (tables included) correctly and concisely.

**Architecture:** Four independent changes. (1) Extend the dependency-free `SafeMarkdown` parser with GFM tables. (2) Gate the workflow confirm buttons by their real backend preconditions (scope → brief → plan order) and make the conflict error name the missing step. (3) On engagement activation, replace the unrunnable `scope=[]` / `max_rate_per_min=0` defaults with a scope rule from the brief target and a non-zero rate. (4) Tighten the Supervisor skill prompt for concision and correct UI guidance.

**Tech Stack:** Next.js/React/TypeScript frontend (`web/`), Go backend (`internal/`), Node test runner (`node --test`) for web, `go test` for backend.

**Spec:** `docs/superpowers/specs/2027-01-02-operator-workflow-ux-fixes-design.md`

## Global Constraints

- `SafeMarkdown` never emits raw HTML: unknown/partial syntax stays literal text the React layer escapes. Table support must keep this — extend the AST + renderer, never introduce an HTML-rendering Markdown dependency. (spec: Constraints)
- Operator confirmation gates are security boundaries: nothing here auto-confirms scope, brief or plan. Activation may set *defaults* (scope from the brief's own target, a non-zero rate) but the brief and plan still require explicit operator Approve. (spec: Non-goals, Anti-goals)
- Confirm endpoints enforce hash gating and state-machine preconditions; the UI respects them, it does not loosen them. (spec: Constraints)
- Web unit tests run with `node --test tests/*.test.mjs` from `web/`; table tests extend the existing `web/tests/safe-markdown.test.mjs`.
- Supervisor prompt lives in `internal/agents/skills/supervisor.md`, compiled into the binary; changing it is a source edit + rebuild, not runtime config. (spec: Constraints)

## Review Focus

- **Malformed / ragged table** (header present, delimiter row missing, or rows with a different cell count than the header): must degrade to a paragraph or fill/truncate cells — never crash or spin. Covered by Task 1 tests.
- **Escaped pipe `\|` inside a cell**: must stay a literal `|` in that cell, not split it. Covered by Task 1 tests.
- **Plan Approve clicked before brief is approved** (the exact 409 reproduced in the test): the button is disabled with a reason, and if a stale click still reaches the API the surfaced error names the missing step. Covered by Task 2 tests.
- **Activation of an engagement whose brief names no parseable target**: activation must still succeed and must not invent a scope rule from an empty/invalid target; rate default still applies. Covered by Task 3 tests.
- **Second activation / already-active engagement**: re-activating must not duplicate the scope rule or stack rate changes (idempotent). Covered by Task 3 tests.

---

## Task 1: GFM table support in SafeMarkdown

**Files:**
- Modify: `web/lib/safeMarkdown.mjs` (add a `table` block to `parseMarkdown`, ~after the ORDERED list branch near line 311)
- Modify: `web/components/SafeMarkdown.tsx` (add a `table` case to `renderBlock`, and the `MarkdownBlock` union import already comes from the `.mjs`)
- Test: `web/tests/safe-markdown.test.mjs` (extend)

**Interfaces:**
- Consumes: existing `parseInline(source, allowLinks=true)` for cell content.
- Produces: a new block shape `{type: 'table', header: MarkdownInline[][], align: ('left'|'center'|'right'|null)[], rows: MarkdownInline[][][]}` — `header` is one row of cells, each cell an inline-node array; `rows` is an array of such rows. `renderBlock`'s `table` case consumes exactly this.

- [ ] **Step 1: Write the failing tests** in `web/tests/safe-markdown.test.mjs`

```js
// a well-formed GFM table parses to a table block
test('parseMarkdown: GFM table', () => {
  const [block] = parseMarkdown('| A | B |\n|---|---|\n| 1 | 2 |');
  assert.equal(block.type, 'table');
  assert.equal(block.header.length, 2);
  assert.equal(block.rows.length, 1);
  assert.equal(block.rows[0].length, 2);
});
// alignment row is parsed
test('parseMarkdown: table alignment', () => {
  const [block] = parseMarkdown('| A | B | C |\n|:--|:-:|--:|\n| 1 | 2 | 3 |');
  assert.deepEqual(block.align, ['left', 'center', 'right']);
});
// escaped pipe stays literal in the cell
test('parseMarkdown: escaped pipe in cell', () => {
  const [block] = parseMarkdown('| A | B |\n|---|---|\n| a \\| b | c |');
  // cell text recomposed from inline nodes contains a literal pipe
  const text = block.rows[0][0].map((n) => n.value ?? '').join('');
  assert.ok(text.includes('|'));
});
// a header line with NO delimiter row is a paragraph, not a table
test('parseMarkdown: pipes without delimiter are a paragraph', () => {
  const [block] = parseMarkdown('| A | B |\njust text');
  assert.equal(block.type, 'paragraph');
});
// ragged body row does not crash; cells clamp to header width
test('parseMarkdown: ragged row tolerated', () => {
  const [block] = parseMarkdown('| A | B |\n|---|---|\n| 1 |');
  assert.equal(block.type, 'table');
  assert.equal(block.rows[0].length, 2); // padded to header width
});
```

- [ ] **Step 2: Run the tests to verify they fail**

Run (from `web/`): `node --test tests/safe-markdown.test.mjs`
Expected: FAIL — table blocks come back as `paragraph`.

- [ ] **Step 3: Implement table parsing** in `web/lib/safeMarkdown.mjs`

Add a table branch in `parseMarkdown` before the paragraph fallback: a line is a table head when it contains an unescaped `|` **and** the next line matches a delimiter `^\s*\|?\s*:?-{1,}:?\s*(\|\s*:?-{1,}:?\s*)*\|?\s*$`. Add a `splitRow(line)` helper that splits on unescaped `|` (treat `\|` as a literal), trims cells, drops the leading/trailing empty cell from border pipes. Derive `align` from the `:` positions in the delimiter row. Consume subsequent lines that still contain a `|` as body rows; pad or truncate each to the header cell count. Emit `{type:'table', header, align, rows}` with each cell run through `parseInline`. If the delimiter line is absent, fall through to the existing paragraph logic unchanged.

- [ ] **Step 4: Implement the renderer** — add a `table` case to `renderBlock` in `web/components/SafeMarkdown.tsx`

Render a `<table>` with `<thead>`/`<tbody>`, cells via `renderInline(cell)`, `text-align` from `block.align[colIndex]`, using the existing card token classes (`border border-border`, `bg-surface-2` for the header, `text-sm`) consistent with the `code` block styling already in the file.

- [ ] **Step 5: Run the tests to verify they pass**

Run (from `web/`): `node --test tests/safe-markdown.test.mjs`
Expected: PASS (all, including the pre-existing cases).

- [ ] **Step 6: Commit**

```bash
git add web/lib/safeMarkdown.mjs web/components/SafeMarkdown.tsx web/tests/safe-markdown.test.mjs
git commit -m "feat(ui): render GFM tables in Supervisor markdown"
```

---

## Task 2: Gate workflow confirm buttons by dependency order + name the missing step

**Files:**
- Modify: `web/components/CampaignChat.tsx` — plan confirm block (around line 1080–1108), brief confirm block (around 994–1018), `conflictAwareError` (line 406), and a new derived gate value near `latestBrief` (line 500) / `latestPlan`.
- Test: `web/tests/` — add `web/tests/campaign-confirm-gating.test.mjs` (pure-function test of the gate/reason helper; extract the gate logic into a small exported pure function so it is unit-testable without React).

**Interfaces:**
- Consumes: `detail.state` (campaign state string), `latestBrief.status`, `latestPlan.status`, engagement status (already in `detail`).
- Produces: exported pure helper `planConfirmGate(input: {engagementActive: boolean; briefApproved: boolean; campaignState: string}) => {enabled: boolean; reasonKey: string | null}` in a new `web/lib/campaignGate.mjs`, imported by `CampaignChat.tsx`. `reasonKey` is an i18n key (e.g. `needsActiveEngagement`, `needsApprovedBrief`, `needsPlannedState`) or null when enabled.

- [ ] **Step 1: Write the failing test** `web/tests/campaign-confirm-gating.test.mjs`

```js
import {planConfirmGate} from '../lib/campaignGate.mjs';
test('plan disabled until brief approved', () => {
  const g = planConfirmGate({engagementActive: true, briefApproved: false, campaignState: 'draft'});
  assert.equal(g.enabled, false);
  assert.equal(g.reasonKey, 'needsApprovedBrief');
});
test('plan disabled until engagement active', () => {
  const g = planConfirmGate({engagementActive: false, briefApproved: false, campaignState: 'draft'});
  assert.equal(g.reasonKey, 'needsActiveEngagement');
});
test('plan enabled when brief approved and state planned', () => {
  const g = planConfirmGate({engagementActive: true, briefApproved: true, campaignState: 'planned'});
  assert.equal(g.enabled, true);
  assert.equal(g.reasonKey, null);
});
```

- [ ] **Step 2: Run to verify it fails**

Run (from `web/`): `node --test tests/campaign-confirm-gating.test.mjs`
Expected: FAIL — module not found.

- [ ] **Step 3: Implement `planConfirmGate`** in `web/lib/campaignGate.mjs`

Precedence: not active → `needsActiveEngagement`; active but brief not approved → `needsApprovedBrief`; brief approved but `campaignState` not in the set that allows an initial-plan confirm (`planned`) → `needsPlannedState`; else enabled. Mirror the backend order in `internal/store/campaign_confirm.go` `ConfirmCampaignPlan` (active+authorized → brief approved → state `planned`).

- [ ] **Step 4: Wire it into `CampaignChat.tsx`**

Compute the gate where `latestPlan` is in scope; set the plan Approve `disabled={!gate.enabled || !token || actionBusy !== ''}` and, when disabled for a gate reason, render a one-line `text-muted` hint `t(gate.reasonKey)` next to the button. Add the three i18n keys to the campaign message catalog (both `en` and `vi`). Strengthen `conflictAwareError` so a `campaign_conflict` whose message mentions `brief` / `planned` maps to the same actionable sentence rather than a generic conflict string.

- [ ] **Step 5: Run the tests to verify they pass**

Run (from `web/`): `node --test tests/campaign-confirm-gating.test.mjs`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add web/lib/campaignGate.mjs web/components/CampaignChat.tsx web/tests/campaign-confirm-gating.test.mjs web/messages/*.json
git commit -m "fix(ui): gate plan confirm on approved brief + planned state, name the missing step"
```

---

## Task 3: Activation sets runnable defaults (scope from brief target + non-zero rate)

**Files:**
- Modify: `internal/api/engagements.go` — `activateEngagementRecord` (line 507–524).
- Test: `internal/api/engagements_test.go` — extend `TestEngagementActivateArchive` (line 238) or add `TestActivateSetsRunnableDefaults`.

**Interfaces:**
- Consumes: `s.deps.Store.GetEngagement`, the engagement's brief/notes target, existing scope-rule create path (`scopeRuleRequest` shape at line 551; find the store method it calls, e.g. `CreateScopeRule`), and the engagement policy field carrying `max_rate_per_min`.
- Produces: no signature change to `activateEngagementRecord`; after it flips status to `EngagementActive` it also (a) ensures one scope rule derived from the brief's target URL exists and (b) sets `max_rate_per_min` to a non-zero default when it is currently 0. Idempotent on re-activation.

- [ ] **Step 1: Write the failing test** in `internal/api/engagements_test.go`

```go
func TestActivateSetsRunnableDefaults(t *testing.T) {
    // create a draft engagement whose brief/notes target is http://127.0.0.1:3000
    // activate it
    // assert: status Active, a scope rule covering 127.0.0.1:3000 exists,
    //         max_rate_per_min > 0
    // activate again -> still exactly one matching scope rule, rate unchanged
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `go test ./internal/api/ -run TestActivateSetsRunnableDefaults -v`
Expected: FAIL — no scope rule / rate still 0.

- [ ] **Step 3: Implement the defaults** in `activateEngagementRecord`

After the `UpdateEngagement` call: parse the engagement's target (the brief target or notes URL); if it parses to a valid host, ensure a scope rule for it exists (query existing rules first, create only if absent — idempotent). If the policy `max_rate_per_min` is 0, set a conservative non-zero default (name the constant, e.g. `defaultLoopbackRatePerMin`). Do not touch scope or rate when the target is missing/invalid (scope) — rate default still applies. Respect the existing "campaign_state only for draft engagements on first message" invariant: do not create campaign state here; state still advances through the confirm flow.

- [ ] **Step 4: Run the test to verify it passes**

Run: `go test ./internal/api/ -run TestActivateSetsRunnableDefaults -v`
Expected: PASS.

- [ ] **Step 5: Run the surrounding suite for regressions**

Run: `go test ./internal/api/ -run 'Activate|Engagement' -v`
Expected: PASS (existing `TestEngagementActivateArchive` still green).

- [ ] **Step 6: Commit**

```bash
git add internal/api/engagements.go internal/api/engagements_test.go
git commit -m "fix(api): activation records scope from brief target and a non-zero rate default"
```

---

## Task 4: Supervisor prompt — concision + UI-accurate guidance

**Files:**
- Modify: `internal/agents/skills/supervisor.md`.
- Test: `go test ./internal/agents/ -run Skill` (the embedded-skill loader validates the file parses and counts; assert the new guidance strings are present if a content assertion exists, else rely on the loader test + a manual re-run).

**Interfaces:** none (prompt text).

- [ ] **Step 1: Check the guard test** the skill table loads against

Run: `go test ./internal/agents/ -run 'Skill|Compose' -v`
Expected: PASS before the edit (baseline).

- [ ] **Step 2: Edit `supervisor.md`** (line 57 area and the draft-campaign workflow section near line 38–48)

Add an explicit brevity rule scaled to state: when the engagement is draft or a tool matrix is unavailable, reply in a few sentences — the one or two operator actions needed and nothing more; reserve plans, impact ladders and tables for an active engagement the operator asked to plan. Correct the operator guidance to name the real UI: activation is on the **Projects** page (per-row **Activate**); scope/brief/plan are confirmed with the **Approve** button on the workflow card (not "API confirmation", not the Approvals page). Keep the English Canonical Storage Policy line intact.

- [ ] **Step 3: Run the guard test to verify it still passes**

Run: `go test ./internal/agents/ -run 'Skill|Compose' -v`
Expected: PASS (file still parses, count unchanged).

- [ ] **Step 4: Manual verification** (record outcome, do not claim without it)

Rebuild, repeat the operator test brief against a draft engagement; confirm the first reply is a few sentences naming Projects→Activate and the workflow Approve button, with no full plan/table dump. Note the result in the commit body.

- [ ] **Step 5: Commit**

```bash
git add internal/agents/skills/supervisor.md
git commit -m "fix(agents): supervisor replies concisely and points at the real UI controls"
```

---

## Notes / corrections from reading the live code

- **Spec item B8 (plan JSON "dumped raw") is dropped.** `CampaignChat.tsx` line 1063/1069 already renders `pretty(latestPlan.plan)` (`JSON.stringify(_, null, 2)`) inside a `<pre whitespace-pre-wrap>`. The "one-line blob" in the operator test was the accessibility snapshot flattening whitespace, not a rendering bug. No task needed.
- **Spec item A6 ("409 swallowed, no feedback") is narrower than first reported.** `handleConfirmPlan` already sets `actionError` (rendered at line 927) and toasts on success. The real defect is that the plan Approve is *enabled out of order*, producing the 409 at all, and the conflict text is generic. Task 2 covers both; there was no truly silent failure.
- **Perf (spec D13) needs no code task** — confirmed `next-dev` cold-compile (2–3s first route, 91ms warm; APFS-local disk, 11 cores, warm page load 852ms). Production build is the remedy, not an app change.

## Self-review

- **Spec coverage:** A1/A3 → Task 3 (scope+rate defaults); A2 → confirmed not a real mismatch (state advances via confirm flow, Task 2 aligns UI to it); A4 → decided out of scope (Approvals page unchanged), Task 4 fixes guidance; A5/A6 → Task 2 (ordering gate + actionable error); B7 → Task 1; B8 → dropped (already correct); C9/C10 → Task 4; D → no code. All covered or explicitly dropped with reason.
- **Proportion:** four tasks, one spec; plan carries signatures + test assertions, not program bodies.
