# Lab GUI-Complete Onboarding Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax.

**Goal:** A GUI-only user can run a declared-lab pentest end-to-end — create, activate, run, probe — without any backend/API step, with a clean summary UI.

**Architecture:** Backend auto-verifies the in-scope lab target as a topology asset on activation (so the engine's target-verification gate passes with no manual step); scope rules are validated at entry; the GUI shows a concise blocked reason + one-click resolve; the supervisor prompt leads with a summary.

**Tech Stack:** Go (internal/api, internal/campaign, internal/store, internal/scope, internal/domain), Next.js 15 + next-intl (web/).

**Spec:** docs/superpowers/specs/2027-01-02-lab-gui-complete-onboarding-design.md

## Global Constraints

- End-user does every step in the GUI; zero backend/API actions on the happy path. Idempotent.
- Auto-onboard applies ONLY to `env=lab` engagements. Production/other unchanged (Tor-gated, manual verify).
- The target-verification gate (`internal/engine/worker.go toolCallTargetAndSegment`) is NOT relaxed; we only pre-populate verified assets.
- `scope.Compile` keeps fail-closed semantics; bad rules are rejected at entry, not skipped.
- en.json / vi.json parity (web/tests/i18n.test.mjs). No literal "engagement" in user copy (use project/dự án).
- GUI copy is summary-first; no raw gate strings in the primary view.

## Review Focus

- A lab target that resolves to a PUBLIC IP must NOT be auto-verified (declaring lab must not silently enable direct probing of a real third party). → Task 2 test.
- Auto-onboard must be idempotent: re-activating, or an asset already present, must not duplicate or error. → Task 2 test.
- An unresolvable internal hostname (e.g. `lab` before DNS) must still onboard by hostname so hostname-targeting tools pass, and must not crash activation on resolver error. → Task 2 test.
- A malformed scope rule must not block valid rules or activation; rejection is at POST time with a clear message, and activation proceeds with the existing valid scope. → Task 1 test.
- Non-lab engagements must see no behavior change from Task 2 (no assets auto-created). → Task 2 test.

---

### Task 1: Validate scope rule at entry (F2)

**Files:**
- Modify: `internal/api/engagements.go:599` (`createScopeRule`)
- Test: `internal/api/engagements_test.go`
- Web copy (error surfacing): `web/messages/en.json`, `web/messages/vi.json` (only if a new message key is needed; prefer surfacing the API message)

**Interfaces:**
- Consumes: `scope.Compile([]domain.ScopeRule) (*scope.Matcher, error)` (internal/scope/scope.go:320).
- Produces: `createScopeRule` returns 400 `bad_request` with a per-rule message when the candidate rule does not compile.

- [ ] **Step 1: Write the failing test** `TestCreateScopeRuleRejectsUncompilableRule` — POST a `{"type":"url","value":"172.31.240.10"}` rule (bare IP, no scheme) → expect 400 and body message containing "scheme"; POST `{"type":"url","value":"http://lab:3000"}` → expect 201/200.
- [ ] **Step 2: Run it, watch it fail** (current handler persists the bad rule). Run: `go test ./internal/api/ -run TestCreateScopeRuleRejectsUncompilableRule -count=1`. Expected: FAIL (bad rule accepted).
- [ ] **Step 3: Implement** — in `createScopeRule`, after building the candidate `domain.ScopeRule` and before persisting, call `scope.Compile([]domain.ScopeRule{candidate})`; on error `writeError(w, 400, "bad_request", "scope rule invalid: "+err.Error())` and return. Keep the message specific (the err already names the cause, e.g. "invalid url rule: unsupported scheme").
- [ ] **Step 4: Run to pass.** Expected: PASS. Then `go test ./internal/api/ -count=1`.
- [ ] **Step 5: Commit** `feat(api): reject uncompilable scope rules at creation`.

### Task 2: Auto-verify lab targets on activation (F1)

**Files:**
- Create: `internal/labonboard/labonboard.go` (shared helper, imported by api + campaign)
- Create: `internal/labonboard/labonboard_test.go`
- Modify: `internal/api/engagements.go` (`activateEngagementRecord` — call helper after Status=Active update)
- Modify: `internal/campaign/service.go` (`ConfirmBrief` — call helper after it activates the engagement)
- Test: `internal/api/engagements_test.go` (integration: activate lab engagement → verified asset exists)

**Interfaces:**
- Consumes: `store.ListScopeRules`, `store.ListAssetsByEngagement`, `store.CreateAsset(ctx, domain.Asset)` (internal/store/topology.go:152), `domain.Environment` / `EnvironmentLab`, a host resolver (`net.DefaultResolver.LookupIPAddr` or an injected `LookupIP func(ctx, host) ([]net.IP, error)` for test seams).
- Produces:
  ```go
  // EnsureLabTargetsVerified upserts verified host assets for the in-scope
  // targets of an env=lab engagement so the engine target-verification gate
  // passes without manual operator action. No-op for non-lab engagements.
  // Idempotent; never errors activation (returns nil on resolver failure,
  // logging a warning), only a hard store error propagates.
  func EnsureLabTargetsVerified(ctx context.Context, st Store, lookupIP LookupIPFunc, eng domain.Engagement) error
  ```
  where `Store` is a small interface (ListScopeRules, ListAssetsByEngagement, CreateAsset) and `LookupIPFunc func(ctx, host string) ([]net.IP, error)`.

**Classification rule (the ruling):** `env=lab` is the authorization. For each in-scope target host: create a verified host asset by **hostname** (covers hostname-targeting tools). Additionally resolve it; if it resolves to a private/loopback/link-local IP (reuse the `isPrivateOrLocalIP` logic — copy the predicate into labonboard, it is 4 lines), add that IP to the asset. If it resolves ONLY to public IPs, SKIP (do not verify — a lab-declared public target is a misconfig; leave it for manual verify + it stays blocked with a GUI reason from Task 3). If resolution fails, create the hostname-only asset (internal hostname not yet resolvable). Segment-less. Idempotent: skip hosts already present as a verified asset.

- [ ] **Step 1: Write failing unit tests** in `labonboard_test.go`:
  - `TestEnsureLabTargetsVerifiedCreatesHostnameAsset`: env=lab, scope `http://lab:3000`, lookup returns `172.31.240.10` → one verified asset, hostname `lab`, ip `172.31.240.10`, status verified, no segment.
  - `TestEnsureLabSkipsPublicResolvingTarget`: env=lab, scope `http://example.com`, lookup returns a public IP → no asset created.
  - `TestEnsureLabNonLabNoop`: env=production → no asset created.
  - `TestEnsureLabIdempotent`: asset already present → no duplicate, no error.
  - `TestEnsureLabUnresolvableCreatesHostnameOnly`: lookup returns error → hostname-only asset created, function returns nil.
- [ ] **Step 2: Run, watch fail** `go test ./internal/labonboard/ -count=1`. Expected: FAIL (package/func missing).
- [ ] **Step 3: Implement** `labonboard.go`: the Store interface, LookupIPFunc, the private-IP predicate, and `EnsureLabTargetsVerified` per the classification rule. Extract target hosts from scope rules (reuse host normalization; for url rules parse host via `scope` helpers or `net/url`).
- [ ] **Step 4: Run to pass.** Expected: PASS.
- [ ] **Step 5: Wire activation hooks** — call `labonboard.EnsureLabTargetsVerified(ctx, store, net.DefaultResolver.LookupIPAddr-adapter, *e)` in `activateEngagementRecord` after `UpdateEngagement` succeeds, and in `campaign.Service.ConfirmBrief` after it activates the engagement. A resolver failure must not fail activation (log + continue).
- [ ] **Step 6: Integration test** `TestActivateLabEngagementAutoVerifiesTarget` in engagements_test.go: create env=lab engagement with scope `http://lab:3000` (inject a lookup seam returning a private IP via test deps), activate, assert a verified asset exists for `lab`. Run `go test ./internal/api/ ./internal/campaign/ ./internal/labonboard/ -count=1`.
- [ ] **Step 7: Commit** `feat(api,campaign): auto-verify lab targets on activation`.

### Task 3: Blocked run — concise reason + resolve (F3)

**Files:**
- Modify: run/blocked view component under `web/components/` (the run detail / campaign run panel that renders node status) + `web/lib/types.ts` if a blocked-reason field is surfaced.
- Possibly add: a thin API action the resolve button calls (re-run `EnsureLabTargetsVerified` for this engagement): `POST /api/v1/engagements/{id}/verify-lab-targets` in `internal/api/engagements.go` + route in `server.go` + operator-surface classification if required by `internal/operatorsurface`.
- Test: `web/tests/*.test.mjs` (source-pattern) for the summarized reason + resolve action; `internal/api/engagements_test.go` for the endpoint.

**Interfaces:**
- Consumes: node/run status where a gate block is recorded (blocked output carries the gate string); `EnsureLabTargetsVerified` (Task 2).
- Produces: GUI shows one plain-language line (mapped from the gate reason) + a "Verify lab target" button that calls the endpoint and re-runs; raw gate string behind a collapse.

- [ ] **Step 1: Failing test** — source-pattern test asserting the run/blocked component renders a summarized reason key (e.g. `runBlockedTargetUnverified`) and a resolve button, not the raw `not verified in engagement topology` string, in the primary view.
- [ ] **Step 2: Run, watch fail.** Run: `npm test --prefix web -- <file>`. Expected: FAIL.
- [ ] **Step 3: Implement** — add the endpoint (if used) with its test (RED→GREEN), add messages to en/vi.json, render summary + resolve + collapse in the component.
- [ ] **Step 4: Run to pass** (`npm test --prefix web`, i18n parity included). 
- [ ] **Step 5: Commit** `feat(ui): summarize blocked-run reason with one-click lab verify`.

### Task 4: Supervisor concise summaries (F4)

**Files:**
- Modify: `internal/agents/supervisor.md`
- Test: `internal/agents/*_test.go` (prompt-contract assertion)

**Interfaces:**
- Consumes: existing supervisor prompt-contract test pattern.
- Produces: the prompt instructs a 1–3 line lead summary before any enumerated detail.

- [ ] **Step 1: Failing test** — assert `supervisorPromptInstructions`/supervisor.md contains the summary-first directive (a stable phrase, e.g. "lead with a short summary").
- [ ] **Step 2: Run, watch fail.** Run: `go test ./internal/agents/ -run <name> -count=1`. Expected: FAIL.
- [ ] **Step 3: Implement** — add the summary-first directive to supervisor.md; keep it short.
- [ ] **Step 4: Run to pass.** Then `go test ./internal/agents/ -count=1`.
- [ ] **Step 5: Commit** `feat(agents): supervisor leads replies with a short summary`.

---

## Notes for the executor

- Tasks 1, 2, 4 are backend + fully unit-testable; Task 3 is UI + a thin endpoint. Order 1 → 2 → 3 → 4 (3 depends on 2's helper).
- Verify the brief-confirm path (`campaign.ConfirmBrief`) is the GUI activation path and that the hook fires there — the direct `activateEngagement` endpoint is secondary.
- After all tasks: rebuild `:8787` (`./build.sh --no-logs`) and confirm a GUI-created lab engagement runs recon with real probes (node output carries real lab data: `X-Recruiting` header / real product names), no manual backend step.
