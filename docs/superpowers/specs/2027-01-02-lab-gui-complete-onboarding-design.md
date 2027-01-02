# Lab GUI-Complete Onboarding — Design Spec

**Date:** 2027-01-02
**Status:** proposed (awaiting approval)

## Intent / Why

An end-user who only uses the GUI must be able to run a declared-lab
pentest to completion without ever touching the backend (no API calls, no
manual asset/scope surgery). Live testing proved they currently cannot: a
lab engagement created in the GUI is blocked at the first probe by the
engine's target-verification gate, and the only way to unblock it is to add
a verified topology asset + repair scope rules via the API — which an
end-user cannot and should not do. The result is 0 findings on a lab full
of real bugs, not because the agent is weak (it honestly reports `blocked`,
never fabricates) but because the onboarding plumbing blocks every probe.

Evidence (this session, engagement `cd52f6d1`, target `http://lab:3000`):
- Recon tool call failed: `engine: tool target "172.31.240.10" is not
  verified in engagement topology` (worker.go:344/351). Scope held the
  hostname `lab`; the engine verifies the resolved IP, which scope-by-name
  doesn't cover. The gate never reads `engagement.Environment` — declaring
  lab skips Tor but does **not** relax this gate.
- After a manual verified asset + IP scope rule, a second run still blocked:
  an invalid scope rule (`172.31.240.10` as `url` type, no scheme) made
  `scope.Compile` fail the **entire** matcher closed
  (`invalid url rule: unsupported scheme`), surfaced to the user only as the
  opaque `empty scope: fail closed`. `POST /scope-rules` accepted the bad
  rule without validation.
- Supervisor replies are walls of text (hundreds of words per turn),
  against the "GUI is a readable summary" principle.

## Goals

1. A GUI-only user creates an env=lab engagement with an in-scope
   private/lab target, clicks Run, and recon probes the target for real —
   no backend steps.
2. Invalid scope rules are rejected at entry with a clear per-rule message;
   one bad rule never silently disables all scope.
3. When a run is blocked by a gate, the GUI shows one plain-language line
   and a one-click resolve — never a raw gate string.
4. Supervisor output in the GUI is a short summary; detail is secondary.

## Non-goals / Anti-goals

- **Not** relaxing the target-verification gate for lab (would weaken the
  SSRF/rebinding protection). The gate stays intact; we pre-populate the
  verified assets an operator would otherwise add by hand.
- **Not** auto-onboarding production or non-private targets — those stay
  manually verified and Tor-gated. Auto-onboard applies only to env=lab
  engagements and only to loopback/RFC1918/private in-scope hosts.
- Not changing `scope.Compile`'s fail-closed semantics (we reject bad rules
  at entry instead).

## Constraints (Global)

- End-user does every step in the GUI; zero backend/API actions required on
  the happy path. Idempotent; safe to re-run.
- GUI stays clean: summaries, not text dumps; detail behind a collapse.
- Fail-closed preserved for non-lab and for unresolved/ambiguous targets.
- Reuse the existing private-host check: `web/lib/netScope.mjs`
  `isPrivateHost` has the client rule; mirror it server-side (loopback,
  RFC1918, `::1`, link-local) for the activation hook.

## Approaches considered

- **A. Backend auto-onboard on activation (chosen).** When an env=lab
  engagement activates (brief-confirm), for each in-scope target host that
  is private/lab, create a verified topology host asset (by hostname, plus
  resolved IP when the backend can resolve it) bound to no segment. The
  egress gate then matches the target in topology with no operator action.
  Keeps the gate and fail-closed semantics intact; zero user friction.
- **B. Relax the gate for env=lab.** Rejected: weakens SSRF protection and
  spreads env-coupling into the security gate.
- **C. GUI "Verify target" button only (no auto).** Kept as the F3 resolve
  action for the blocked case and for targets auto-onboard can't classify,
  but not required on the happy path — a user shouldn't need to know what a
  "topology asset" is.

Chosen: **A** for the happy path, **C** as the blocked-state fallback.

## What gets built (4 parts)

**F1 — Auto-onboard lab target (backend).** On env=lab engagement
activation, resolve in-scope target hosts; for each private/lab host,
upsert a verified host asset (hostname; + resolved IP if available),
segment-less, idempotent. Skip non-private hosts and non-lab engagements.
The egress gate (`toolCallTargetAndSegment`, worker.go) then verifies the
target via topology match. Covered by a test: a lab engagement with target
`http://lab:3000`, after activation, has a verified asset whose hostname
matches the target, and the gate's verification passes for that host.

**F2 — Validate scope rule at entry (backend + GUI).** `createScopeRule`
compiles the candidate rule (the same path `scope.Compile` uses) before
persisting; on failure return 400 with a clear, per-rule message naming the
problem (e.g. "URL rule needs http:// or https://"). The GUI shows it
inline on the scope field. Prevents one malformed rule from poisoning the
whole matcher. Test: posting a bare-IP `url` rule is rejected with a 400
and a specific message; a valid rule still succeeds.

**F3 — Blocked run = one line + resolve (GUI).** When a run/node is blocked
by a topology/scope gate, the run view renders a single plain-language
reason ("Target not verified yet") and a one-click action that performs the
F1 onboarding (or opens scope repair) for this engagement's lab target. Raw
gate strings move behind a "details" collapse. Test: a blocked node surfaces
the summarized reason and the resolve action in the run view state.

**F4 — Supervisor concise summaries (prompt + GUI).** The supervisor prompt
(`internal/agents/supervisor.md`) leads every reply with a 1–3 line summary
and moves enumerated detail into a clearly secondary block; the GUI renders
the summary prominently with detail collapsed. Reduces rambling and matches
"the GUI is a readable summary." Test: a prompt-contract assertion that the
instructions require a short lead summary before detail.

## Left to the builder

- Exact activation hook location (brief-confirm path in campaign/engagement
  activation) and the internal asset-upsert call to reuse.
- Whether IP resolution happens at activation (backend docker DNS) or the
  hostname asset alone suffices for the gate — prefer hostname-match first,
  add resolved IP when cheap.
- The GUI components for F3 (run/blocked view) and F4 (supervisor message
  rendering) within the existing design system; keep to summaries.
