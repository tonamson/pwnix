# Declared Engagement Environment — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Force an explicit `lab` / `production` declaration when an engagement is created, so a localhost lab is never silently defaulted to `production` (which forces Tor egress and blocks the whole tool surface with `tor_profile_required`).

**Architecture:** One backend guard in the shared `createEngagementRecord` (covers both the UI route and the assistant action) rejects an unset environment; the assistant action schema makes `environment` required so the LLM asks; the manual create form adds a required selector; a safety layer warns on production-against-loopback and surfaces a run-level `tor_profile_required` blocker instead of a silent paused run.

**Tech Stack:** Go (net/http, chi, testify), Next.js 15 + next-intl, TypeScript.

**Spec:** `docs/superpowers/specs/2027-01-02-declared-engagement-environment-design.md`

## Global Constraints

- Go: `gofmt`; follow existing `internal/api` patterns (`badRequestErr`, testify).
- Do **not** change `domain.Environment.Effective()` or the update path — legacy rows and explicit updates keep normalizing empty → production. The new requirement applies to the **create request only**.
- i18n: every new UI string has a key in both `web/messages/en.json` and `web/messages/vi.json`; key + placeholder parity is enforced by `web/tests/i18n.test.mjs`. Copy policy (`web/tests/i18n-content.test.mjs`) bans the literal word "engagement" in values — use "project" / "dự án".
- Tor wiring is correct and out of scope: `toolRequiresAnonymity` already returns false for `environment == lab`. Do not touch `internal/toolexec` or the SSRF loopback guard.
- Sandbox reachability of `127.0.0.1:3000` (loopback filter, `lab:3000` docker address) is a **separate** spec — not in this plan.

## Review Focus

- Legacy/stored engagement with empty environment read back after this change → must still normalize to `production`, never error (only *create* is gated). — Task 1 test.
- Assistant `propose_create_engagement` action with `environment` omitted → rejected, not silently `production`. — Task 1 + Task 2 tests.
- Whitespace-only `environment` (`" "`) on create → treated as unset and rejected. — Task 1 test.
- Invalid environment value (`"staging"`) on create → `400`, never coerced to a valid one. — Task 1 test.
- `production` engagement against a public (non-private) host → no warning, not blocked (normal path stays quiet). — Task 4 test.

---

### Task 1: Require a declared environment on create (backend)

**Files:**
- Modify: `internal/api/engagements.go` (`createEngagementRecord`, ~line 261, before the `validateEngagementProfileEnvironment` call)
- Modify: `internal/agents/assistant.go:309` (`propose_create_engagement` InputSchema — add `environment` to `required`; mention lab/production in Description)
- Test: `internal/api/engagements_test.go`, `internal/agents/assistant_test.go`

**Interfaces:**
- Consumes: `engagementRequest{ Environment domain.Environment }` (raw, pre-`Effective`); `badRequestErr(string) error`.
- Produces: create now errors when `req.Environment` is blank, via `createEngagementRecord` — both the UI route (`createEngagement`) and the assistant action (`assistant_actions.go:440`) inherit it.

- [ ] **Step 1: Write the failing test** — in `internal/api/engagements_test.go`, a test that `createEngagementRecord` (or the POST route) with `Environment: ""` returns a bad-request error whose message names the requirement, and that `Environment: "lab"` still succeeds. Add cases for `Environment: " "` (whitespace → rejected) and `Environment: "staging"` (→ rejected by existing validation). Add a test that an engagement **read** with a stored empty environment still reports `production` (guard the no-regression on `.Effective()`).

```go
func TestCreateEngagementRequiresDeclaredEnvironment(t *testing.T) {
    // srv := newTestServer(t) ... (match existing helper in this file)
    _, err := srv.createEngagementRecord(ctx, engagementRequest{Name: "x", Environment: ""})
    require.Error(t, err)
    require.Contains(t, err.Error(), "environment")
    _, err = srv.createEngagementRecord(ctx, engagementRequest{Name: "x", Environment: " "})
    require.Error(t, err)
    got, err := srv.createEngagementRecord(ctx, engagementRequest{Name: "x", Environment: domain.EnvironmentLab})
    require.NoError(t, err)
    require.Equal(t, domain.EnvironmentLab, got.Environment)
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/api/ -run TestCreateEngagementRequiresDeclaredEnvironment -count=1`
Expected: FAIL — empty environment currently succeeds as `production`.

- [ ] **Step 3: Add the guard** in `createEngagementRecord`, before `validateEngagementProfileEnvironment`:

```go
if strings.TrimSpace(string(req.Environment)) == "" {
    return nil, badRequestErr(`environment required: declare "lab" or "production"`)
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./internal/api/ -run TestCreateEngagement -count=1`
Expected: PASS. Then run the whole package: `go test ./internal/api/ -count=1` — fix any existing create-path test that omitted environment by giving it an explicit `lab`/`production` (those tests were relying on the silent default; that is the behavior change).

- [ ] **Step 5: Make `environment` required in the assistant action schema** — in `internal/agents/assistant.go:309`, change `"required":["name"]` to `"required":["name","environment"]`; extend the `Description` to say the assistant must establish whether the target is a lab or production system before proposing, and that a loopback / RFC1918 / `lab`-hostname target is a lab. In `internal/agents/assistant_test.go`, add/extend the schema test so `propose_create_engagement` **rejects** a payload missing `environment` and accepts one with it.

- [ ] **Step 6: Verify assistant schema test**

Run: `go test ./internal/agents/ -run 'Assistant|Schema|Compose|Skill' -count=1`
Expected: PASS.

- [ ] **Step 7: Commit**

```bash
git add internal/api/engagements.go internal/api/engagements_test.go internal/agents/assistant.go internal/agents/assistant_test.go
git commit -m "feat(api,agents): require declared lab/production environment on engagement create"
```

---

### Task 2: Supervisor/intake prompt declares environment

**Files:**
- Modify: `internal/agents/skills/supervisor.md` (engagement-creation / intake guidance)
- Test: `internal/agents/` guard test (`go test ./internal/agents/ -run 'Skill|Compose'`)

**Interfaces:**
- Consumes: nothing new.
- Produces: prompt guidance only; no code signature.

- [ ] **Step 1: Add guidance** to `supervisor.md`: before proposing `propose_create_engagement`, establish and state whether the target is a **lab** or a **production** system, and pass `environment` accordingly. A target on loopback (`127.0.0.1`, `localhost`), an RFC1918 private range, or a `lab`-style hostname is a lab; confirm with the operator rather than defaulting to production. Note that a production project egresses through Tor and will be blocked without a Tor profile, so mislabeling a lab as production dead-ends the run.

- [ ] **Step 2: Run the skills guard test**

Run: `go test ./internal/agents/ -run 'Skill|Compose' -count=1`
Expected: PASS (markdown compiles into the binary; no broken references).

- [ ] **Step 3: Commit**

```bash
git add internal/agents/skills/supervisor.md
git commit -m "fix(agents): Supervisor declares lab vs production before creating a project"
```

---

### Task 3: Manual create form declares environment (frontend)

**Files:**
- Modify: `web/components/EngagementsClient.tsx` (the create form around the `createEngagement` call, ~line 213-219)
- Modify: `web/messages/en.json`, `web/messages/vi.json` (reuse existing `environmentLabel` / `environmentLab` / `environmentProduction` keys if present in the relevant namespace; add them to the form's namespace if missing)
- Test: `web/tests/i18n.test.mjs` (parity — runs via `npm test`)

**Interfaces:**
- Consumes: `createEngagement(input)` from `web/lib/api.ts`; the input object it already builds.
- Produces: the create request now carries `environment: 'lab' | 'production'`.

- [ ] **Step 1:** Add a required **Environment** selector (options: lab, production) to the create form, wired to local state, included in the `createEngagement` input. Decide the default per the spec's open question — default to `lab` for the manual/hands-on path, or leave unselected and block submit until chosen. With the Task 1 backend guard, an omitted value is rejected server-side, so the form must always send one.

- [ ] **Step 2:** Add any missing i18n keys to both `en.json` and `vi.json` (VI copy natural, no literal "engagement" in values).

- [ ] **Step 3: Run i18n + unit tests**

Run: `cd web && npm test`
Expected: PASS (280+ tests; i18n parity green).

- [ ] **Step 4: Commit**

```bash
git add web/components/EngagementsClient.tsx web/messages/en.json web/messages/vi.json
git commit -m "feat(ui): declare lab/production environment in the create-project form"
```

---

### Task 4: Warn on production+private target and surface the Tor block (frontend)

**Files:**
- Modify: `web/components/EngagementsClient.tsx` and/or the create form (loopback/RFC1918 warning when environment = production)
- Modify: `web/components/CampaignChat.tsx` (run-level banner when the run is blocked by `tor_profile_required`)
- Modify: `web/messages/en.json`, `web/messages/vi.json`
- Test: a pure helper test for the private-host check (`web/tests/…`), plus `npm test` for i18n parity

**Interfaces:**
- Consumes: run nodes already fetched by `CampaignChat` (node `output_json.status === "blocked"` with a `tor_profile_required` summary), the chosen environment + target host in the create form.
- Produces: a pure `isPrivateHost(host: string): boolean` helper (loopback + RFC1918) in `web/lib/` with `.d.mts`, reused by the warning.

- [ ] **Step 1: Write the failing test** for `isPrivateHost` — a pure function in `web/lib/` (e.g. `web/lib/netScope.mjs`): `127.0.0.1`, `localhost`, `10.x`, `192.168.x`, `172.16-31.x` → true; a public host/IP → false.

```js
import { isPrivateHost } from '../lib/netScope.mjs';
test('loopback and RFC1918 are private', () => {
  assert.equal(isPrivateHost('127.0.0.1'), true);
  assert.equal(isPrivateHost('localhost'), true);
  assert.equal(isPrivateHost('192.168.1.5'), true);
  assert.equal(isPrivateHost('example.com'), false);
});
```

- [ ] **Step 2: Run to verify it fails**

Run: `cd web && node --test tests/net-scope.test.mjs`
Expected: FAIL (module not found).

- [ ] **Step 3: Implement** `isPrivateHost` (+ `.d.mts`), then wire:
  - In the create form: when `environment === 'production'` and the scope target host `isPrivateHost`, show an inline warning (operator may proceed).
  - In `CampaignChat`: when the active run has nodes blocked by `tor_profile_required`, render a run-level banner naming the reason and fix (declare the project as lab, or attach a Tor profile) instead of leaving a silent paused run.

- [ ] **Step 4: Run tests**

Run: `cd web && npm test`
Expected: PASS (new helper test + i18n parity green).

- [ ] **Step 5: Commit**

```bash
git add web/lib/netScope.mjs web/lib/netScope.d.mts web/tests/net-scope.test.mjs web/components/EngagementsClient.tsx web/components/CampaignChat.tsx web/messages/en.json web/messages/vi.json
git commit -m "feat(ui): warn on production+private target and surface tor_profile_required run blocker"
```
