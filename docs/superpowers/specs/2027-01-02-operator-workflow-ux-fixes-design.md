# Operator Workflow UX Fixes — Design

Date: 2027-01-02
Status: Approved 2027-01-02 — implement all 6 slices
Author: tonamson
Source: live operator test — Pwnix console `http://localhost:3100` driving OWASP Juice Shop lab `http://127.0.0.1:3000`

## Intent and why

A first-time operator typed a clear brief with a target URL, clicked **Create
project & chat**, and could not reach a running scan through the UI. The
Supervisor blocked, the operator had to leave the workflow page to activate,
activation did not fully land, and the one control that should finish the job
(**Approve** plan) failed silently with HTTP 409. Separately, every Markdown
table the Supervisor emits renders as raw `| a | b |` text, and the Supervisor
replies are long and misdirect the operator. The happy path from "describe a
target" to "recon running" is broken. This fixes the whole chain.

## Scope (what the live test found)

Reproduced on engagement `3bb11cd1-0101-40f7-9f1e-87aa21a12bd3`, git `55f445d`.

### A. Workflow dead-ends (BLOCKER)

1. **One-shot create yields an unrunnable draft with no in-page controls.**
   `Create project & chat` makes a draft engagement with `scope = []`,
   `max_rate_per_min = 0`. Supervisor immediately blocks. The workflow page
   (Simple and Advanced) has no control to activate, set scope, or set rate.
   The operator must discover `/en/engagements` to Activate.
2. **Activation does not land in campaign state.** Projects-page **Activate**
   flips engagement → `Active`, but the Supervisor still sees
   `campaign_state = draft` ("activation hasn't landed in the campaign state"),
   and `start_run_plan` fails `campaign_plan_required {reason: draft_campaign}`.
3. **Scope never populated.** Target stays `Not set` after Activate; the
   Supervisor's proposed scope delta needs a separate confirmation the operator
   is not guided to.
4. **Approvals page is empty while proposals are pending.** Scope / brief /
   plan are `proposed, requires_operator_confirmation`, but
   `/en/approvals` shows `Pending (0)`. The proposals only surface as per-card
   Approve buttons on the workflow page — nowhere the Supervisor or the
   Approvals page points to.
5. **Plan Approve → HTTP 409, recon never starts.** `POST
   /api/v1/campaigns/{id}/plans/{plan}/confirm` returns 409; plan stays
   `Proposed`. Root cause (confirmed in `internal/store/campaign_confirm.go`
   `ConfirmCampaignPlan`): confirm requires (a) an **approved brief** that is
   the latest (lines 999–1014) and (b) campaign state `planned` for an initial
   plan (lines 1022–1023). The operator approved the *plan* but never the
   *brief*, and activation never moved `campaign_state`. The UI offers a plan
   Approve button with no ordering dependency on the brief.
6. **409 is swallowed.** No toast, no inline error; status stays `Proposed`.
   The operator gets zero feedback and no next step.

### B. Rendering bugs

7. **Markdown tables are not rendered.** `web/components/SafeMarkdown.tsx` uses
   `parseMarkdown` from `web/lib/safeMarkdown.mjs`, which supports heading /
   paragraph / code / list / inline only — **no `table` block**. Every GFM
   table the Supervisor emits renders as a raw pipe paragraph. Seen in both
   Supervisor replies.
8. **Plan JSON dumped raw.** The Project Plan card shows `Plan details` and
   `Reason` as one-line raw JSON strings — unreadable.

### C. LLM quality — "lang man" (rambling)

9. **Verbosity not scaled to state.** First reply was ~600+ words, 5 headings,
   a table and long lists — for a draft engagement that cannot run. With an
   explicit "keep it short", the second reply was still multi-heading.
10. **Supervisor misdirects the operator.** It tells them to perform "API
    confirmation" and implies activation is elsewhere, but activation is on the
    Projects page and confirmation is a per-card Approve button on the workflow
    page. Guidance does not match the product.

### D. Minor

11. Second Supervisor turn took ~50s with no streamed partial beyond
    "Supervisor is responding…".
12. No JS console errors on normal navigation (only the 409 network error).
13. **"UI very slow switching tabs" is the Next.js dev server, not a product
    bug.** The console is served by `next-dev`; first visit to each route
    cold-compiles on demand: measured `/en/reports` 3201 ms, `/en/settings`
    2409 ms, `/en/findings` 2248 ms, then 91 ms on the second visit (~25x).
    Not in scope for a code fix — mitigate by running a production build
    (`next build && next start`) or pre-warming routes. No store/API change.

## Goals

- From **Create project & chat**, an operator reaches "recon running" without
  leaving the workflow page and without reading tool internals.
- Activation, scope, brief and plan confirmation happen in the guided order,
  each with clear state and clear errors.
- Supervisor Markdown (tables included) renders correctly.
- Supervisor replies are concise and their instructions match the actual UI.

## Non-goals

- No change to the security model: operator confirmation with canonical hashes
  stays; nothing auto-confirms scope, brief or plan.
- No new worker/pentest capability; this is the orchestration UX only.
- Not redesigning the Juice Shop target or the attack plan itself.

## Anti-goals (would make this a failure even if it ships)

- Auto-activating or auto-confirming to "make the 409 go away" — that removes
  the operator gate. The fix is to guide and surface, not to bypass.
- A longer Supervisor prompt that explains the workarounds instead of the UI
  being fixed so no workaround is needed.

## Constraints

- Supervisor prompt/skills are compiled into the binary
  (`v3-campaign-concierge`, read-only at runtime) — verbosity/guidance fixes are
  source + rebuild, not runtime config.
- Confirm endpoints enforce hash gating and state-machine preconditions; the UI
  must respect them, not loosen them.
- `SafeMarkdown` is deliberately a small safe subset (no raw HTML). A table fix
  must stay within that safe-subset design — extend the parser, do not swap in
  an HTML-rendering Markdown lib.

## Approaches considered

**1. Frontend-only: guide + surface (chosen for A4–A6, B, and the guidance half
of C).** Teach the workflow page to drive the existing endpoints in order
(activate → confirm scope → confirm brief → confirm plan), disable each Approve
until its precondition is met with a one-line reason, and surface every confirm
error as a toast + inline message. Add table support to `SafeMarkdown`. No API
changes. *Trade-off:* does not fix the state-mismatch root cause (A2) — if
activation genuinely fails to initialize `campaign_state`, the FE can only
report it, not repair it.

**2. Backend: fix activation → campaign_state and the confirm preconditions
(needed for A1–A3).** Ensure activating an engagement (or first Supervisor turn)
initializes `campaign_state` to a runnable baseline and records the scope the
brief already names, so the Supervisor's tool matrix is callable and the
`planned` precondition is reachable. *Trade-off:* touches the campaign state
machine and its invariants (see memory: B9 "campaign_states only for draft
engagements on first message") — higher risk, needs tests at the store layer.

**3. Rewrite the one-shot flow into an explicit stepper.** Replace "Create
project & chat" with a visible wizard (Target & scope → Activate → Brief →
Plan → Run). *Trade-off:* biggest change, best first-run clarity, but it
reshapes the main screen and is more than this bug set needs. Rejected for now;
approaches 1+2 reach the same outcome with a smaller diff. Revisit if first-run
confusion persists after 1+2.

**Decision:** do **1 + 2 together** — FE guidance/surfacing and the minimal BE
state fix — because the test shows both a UI gap (no controls, silent errors,
no table rendering) and a real state-machine gap (activation not landing,
scope not recorded). Prompt trim (C9) rides along as a small source change.
This is a **project** (multi-area: FE + Go store/API + prompt), not a small
change.

## The plan (decided slices, each independently shippable)

### Slice 1 — SafeMarkdown table support (FE, smallest, highest visible win)
- Extend `web/lib/safeMarkdown.mjs` `parseMarkdown` with a GFM `table` block
  (header row, `---|---` delimiter, body rows; escaped `\|`; ragged rows
  tolerated).
- Add a `table` case to `renderBlock` in `SafeMarkdown.tsx` rendering a styled
  `<table>` within the existing safe-subset (no raw HTML).
- Test: `web/lib/safeMarkdown.test.*` — a table fixture parses to a `table`
  block and renders header + cells; a malformed table degrades to a paragraph,
  not a crash.

### Slice 2 — Readable plan card (FE)
- In the Project Plan card, pretty-print `Plan details` / `Reason` (parsed JSON
  → indented, or a small node list) instead of the one-line raw string.

### Slice 3 — Surface confirm failures (FE)
- Every Approve / confirm action (scope, brief, plan) shows a toast + inline
  error on non-2xx, with the server `code`/`message` (e.g. the 409
  `campaign_conflict` reason). No more silent `Proposed`.

### Slice 4 — Guided ordering on the workflow page (FE)
- Render the confirm steps in dependency order and disable each Approve until
  its precondition holds, each with a one-line "why disabled" (needs active
  engagement / needs approved scope / needs approved brief).
- Add an **Activate** affordance on the workflow page so the operator never has
  to hunt `/en/engagements`.
- **Decided:** confirmation stays on the **workflow cards** (the existing
  per-card Approve buttons). The Approvals page stays scoped to worker
  tool-action approvals and is NOT extended to list scope/brief/plan proposals.
  Slice 6 fixes the Supervisor guidance to point at the workflow cards.

### Slice 5 — Activation lands in campaign state + auto-fills scope & rate (BE)
- On engagement activation (or first Supervisor turn on an active engagement),
  initialize `campaign_state` to the runnable baseline so Supervisor tools are
  callable, respecting the existing "only for draft engagements on first
  message" invariant.
- **Decided:** auto-record the target URL the brief names as the engagement
  scope (so Target is not `Not set` and the `planned` precondition is reachable)
  and set a sane non-zero `max_rate_per_min` default for the loopback lab. The
  operator still explicitly confirms the brief and plan — only the unrunnable
  `scope=[]` / `rate=0` defaults are removed, not the confirmation gates.
- Tests at `internal/store` / `internal/api` for: activate → state initialized;
  confirm brief → state `planned`; confirm initial plan → run enqueued (the 409
  path from the test now succeeds once brief is approved and state is `planned`).

### Slice 6 — Supervisor concision + correct guidance (prompt/source)
- Trim the `v3-campaign-concierge` Supervisor prompt: scale verbosity to state
  (a blocked draft gets a short "do X, then Y" — not a full plan + table), and
  make the "what you need to do" instructions name the real UI controls
  (Projects → Activate; workflow card → Approve), not "API confirmation".
- Verify against the same brief that the first reply is short and its steps
  match the product.

## Severity / order

Ship order by value-over-risk: **1 → 3 → 4 → 2 → 5 → 6**. Slices 1–4 are FE and
low-risk and already make the flow usable and legible; Slice 5 is the riskier
state-machine fix; Slice 6 is a prompt change verified by re-running the test.

## What's left to the builder

- Exact `<table>` styling tokens (match existing card surface/border classes).
- Whether Slice 4 embeds scope/rate inputs inline or links to an editor.
- Whether activation baseline state is set in the activate handler or lazily on
  first Supervisor turn (pick the one that keeps the B9 invariant intact).

## Operator decisions (resolved 2027-01-02)

1. **Scope of work:** implement all 6 slices.
2. **Confirmation location:** workflow cards only; Approvals page not extended
   (Slice 4 + Slice 6).
3. **Activation defaults:** auto-record scope from the brief's target URL and set
   a non-zero `max_rate_per_min` default; brief and plan confirmation stay
   explicit operator steps (Slice 5).
