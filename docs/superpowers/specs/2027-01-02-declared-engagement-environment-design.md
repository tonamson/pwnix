# Declared Engagement Environment (lab vs production) — Design

**Date:** 2027-01-02
**Status:** Draft — awaiting approval

## Intent / Why

A live operator test of the OWASP Juice Shop lab (`http://127.0.0.1:3000`)
produced **zero findings and sent zero packets to the target**. Root-cause
investigation of run `10bdc613` showed the orchestration is honest (every
blocked tool node reported `status:"blocked"` with no fabricated findings —
integrity is good), but **hard-blocked by policy**:

1. The engagement was created with `environment: "production"` — the silent
   default — even though the target is a localhost lab.
2. `toolRequiresAnonymity` (`internal/toolexec/executor_tor.go:90-103`)
   requires Tor egress for `proxy`/`research` tools **when
   `environment == production`**. No Tor profile was configured, so the
   executor fails closed with `tor_profile_required`
   (`internal/toolexec/executor.go:592`), denying the **entire tool surface**
   of the run.

A lab on localhost must never be forced through Tor. The operator never chose
"production" — it was the default no one declared.

### How it defaults to production today (both create paths)

- **Assistant action** `create_engagement` (`internal/agents/assistant.go:309`):
  the input schema lists `environment` with enum `["lab","production"]` but it
  is **not in `required`** (only `name` is). The LLM omitted it.
- **API validation** `validateEngagementProfileEnvironment`
  (`internal/api/engagements.go:75`): calls `env.Effective()`, which coerces
  empty → `production` (`internal/domain/topology.go:72`). No error, no prompt.
- **Manual create form** `web/components/EngagementsClient.tsx`: has **no
  environment field at all** → request omits it → production.

Tor wiring itself is correct; `environment == lab` already skips anonymity
(`toolRequiresAnonymity` returns false). The defect is that nobody is forced
to **declare** lab vs production, and the unset case silently picks the
Tor-on, fail-closed option.

## Goals

- The operator (or the assistant on their behalf) **explicitly declares**
  `lab` or `production` when an engagement is created. That declaration is
  what decides Tor vs no-Tor.
- Creating an engagement with no declared environment is **rejected**, not
  silently defaulted to production.
- When a `production` engagement targets a loopback / RFC1918 host (a likely
  lab misconfiguration), the operator is **warned** before it is created.
- A run blocked by `tor_profile_required` surfaces as an **actionable
  run-level blocker in the UI**, not a silent paused run with an empty
  findings list.

## Non-goals

- Changing the Tor policy itself, the loopback SSRF filter, or the sandbox
  network model. Those guards are correct; this change feeds them the right
  environment.
- Auto-detecting environment and creating silently — the operator declares.
  (Loopback detection only *warns* on an explicit production choice; it never
  flips the value for them.)
- Fixing sandbox reachability of `127.0.0.1:3000` (see Related, below).

## Anti-goals

- Do **not** loosen `.Effective()` globally — legacy reads of already-stored
  engagements must still normalize empty → production. The requirement applies
  to the **create request**, not to reads of old rows.

## Approaches considered

- **A. Auto-detect from target host** (loopback/RFC1918 → lab, silently).
  Rejected: an engagement's environment is a security-policy declaration
  (it turns Tor off). Inferring it from a URL hides that decision and would
  silently disable anonymity the first time a real target happened to sit
  behind a private address.
- **B. Declare explicitly, warn on smell (chosen).** Operator/assistant must
  state lab or production; the system refuses to guess. A production choice
  against a loopback target raises a warning but is still the operator's to
  confirm. This keeps the security decision visible and owned, and removes the
  silent-default trap that caused the dead-end.

Chosen: **B**.

## The how (decided)

### 1. Require a declared environment on create (backend)

- In the **create** path only, reject an empty/unset environment with
  `400 environment required: declare "lab" or "production"`. Implement as a
  create-specific check before `validateEngagementProfileEnvironment`'s
  `.Effective()` coercion — leave `.Effective()` and the update path as they
  are (legacy rows and explicit updates keep normalizing).
- In the assistant `create_engagement` action schema
  (`internal/agents/assistant.go:309`), add `"environment"` to `required`.
  The LLM must supply it, which means it must ask the operator.

### 2. Assistant guidance (supervisor/intake prompt)

- Instruct the intake assistant: before creating an engagement, establish and
  state whether this is a **lab** or a **production** target, and pass it.
  A loopback / RFC1918 / `lab`-hostname target is a lab; confirm with the
  operator rather than assuming production.

### 3. Manual create form declares environment (frontend)

- Add a required **Environment** selector (lab | production) to the create
  form in `web/components/EngagementsClient.tsx`, sent as `environment`.
  Default the control to **unselected** so the operator makes the call
  (or default to `lab`, since the manual form is the hands-on/lab path —
  decide at plan time; either way the backend now enforces a value).

### 4. Warn on production + private target (frontend + optional backend)

- When the chosen environment is `production` and the target host parses as
  loopback or RFC1918, show an inline warning ("This looks like a lab/internal
  target; production runs egress through Tor and will be blocked without a Tor
  profile. Use lab?"). The operator may proceed anyway.

### 5. Surface `tor_profile_required` as a run blocker (frontend)

- When a run is paused/blocked because every tool node failed with
  `tor_profile_required` (or another run-wide `ErrDenied` reason), render a
  run-level banner naming the reason and the fix (declare the engagement as
  lab, or attach a Tor profile) — instead of an empty paused run. Source the
  reason from the node `output_json.status == "blocked"` summaries already
  present, or a run-level aggregate if one exists.

## Related (flag, not in this spec)

Even with `environment: lab`, this specific engagement still could not reach
the lab: the target `127.0.0.1:3000` is (a) filtered by the unconditional
loopback guard in the httpx/katana/sqlmap wrappers, and (b) not the lab's
address from inside the sandbox — the Juice Shop container is reachable as
`lab:3000` on the docker `lab-net`, not on loopback. Making lab targets
reachable from the sandbox (address resolution and/or a loopback allowance
scoped to declared lab engagements) is a **separate** change and should get
its own spec. This spec removes the Tor block; reachability is the next one.

## What's left to the builder

- Exact copy for the required-environment error, the loopback warning, and the
  run-blocker banner (and their i18n keys in `en.json`/`vi.json`, parity
  enforced by `web/tests/i18n.test.mjs`; copy policy bans literal
  "engagement" in values — use "project"/"dự án").
- Whether the manual form's selector defaults to unselected or `lab`.
- Whether the loopback-vs-production warning is frontend-only or also a
  backend soft-signal on the create response.
