# Plan: retire plan proposals bound to a superseded brief (approve button that always 409s)

## Symptom
Lab project (Juice Shop, engagement `ffdaa3d8-342d-4812-9013-e2241f44e50f`):

- Brief v1 `9c59d73b` proposed 08:30:01, Supervisor proposed plan iteration 1
  `f742870a` (08:30:08) and iteration 2 `609f3890` (08:30:17) **against brief v1**.
- Brief v2 `d2142918` proposed 08:30:21 and approved 08:32:50 by the operator.
- Campaign state `planned`, `latest_plan = 609f3890` still `proposed`,
  `approved_plan = null`.

Workflow card therefore renders the plan Approve button (gate passes: active +
brief approved + state planned). Clicking it:

```
POST /api/v1/campaigns/<id>/plans/609f3890-.../confirm
{"error":{"code":"campaign_conflict",
 "message":"conflict: campaign plan brief 9c59d73b-... is not the latest approved brief d2142918-..."}}
```

Dead end: the plan can never be confirmed, nothing retires it, and the only
recovery is to know to re-prompt the Supervisor for a fresh plan.

## Repro
1. Fresh lab project, chat Supervisor → it proposes a brief (v1) and a plan (v1-bound).
2. Supervisor refines the brief (v2). Operator approves v2.
3. State `planned`, `latest_plan` = the v1-bound plan, status `proposed`.
4. Click Approve → `409 campaign_conflict`. Repeat → same 409 forever.

## Root cause
Two independent gaps:

1. `ConfirmCampaignBrief` (`internal/store/campaign_confirm.go`, after the
   `campaign_briefs … status='superseded'` UPDATE) supersedes older briefs but
   never touches `campaign_plans`. A `proposed` plan bound to a superseded brief
   stays `proposed`, and `ConfirmCampaignPlan` requires
   `plan.BriefID == latest approved brief id` (`internal/store/campaign_confirm.go:1010`),
   so the proposal is permanently unconfirmable.
2. `planConfirmGate` (`web/lib/campaignGate.mjs`) mirrors the backend ordering
   (active → brief approved → state) but not the brief-identity precondition, so
   the Approve button is enabled for a stale plan and the operator gets a raw
   409 instead of a named missing step.

## Fix
- **Backend** — `internal/store/campaign_confirm.go::ConfirmCampaignBrief`:
  after superseding older briefs, supersede `proposed` `initial`/`followup`
  plans of the engagement whose `brief_id` is not the just-approved brief.
  `update` plans belong to a live iterating run and are left alone.
  State self-heals: `latest_plan` is no longer a confirmable stale proposal.
- **Frontend** — `web/lib/campaignGate.mjs::planConfirmGate`: new optional
  input `planBriefCurrent` (default `true`, so existing callers/tests keep
  passing). When `false`, gate returns `{enabled:false, reasonKey:'needsCurrentBriefPlan'}`.
  `web/components/CampaignChat.tsx` passes
  `planBriefCurrent = Boolean(latestBrief.id) && latestPlan.brief_id === latestBrief.id`.
  New i18n key `needsCurrentBriefPlan` in `en.json` + `vi.json`.

## Test (RED → GREEN)
- `internal/store/campaign_confirm_test.go::TestConfirmBriefSupersedesPlansBoundToOlderBrief`
  — brief v1 + plan bound to v1 + brief v2 + plan bound to v2 → confirm v2:
  v1 plan becomes `superseded`, v2 plan stays `proposed`, latest plan = v2 plan.
  RED: `expected "superseded", actual "proposed"`.
- `web/tests/campaign-confirm-gating.test.mjs` — 3 new cases:
  `planBriefCurrent:false` → `needsCurrentBriefPlan`; `true` → enabled;
  omitted → enabled.
  RED: `enabled true !== false`.

## Build
- Go: `rtw` only (`docker compose build rtw && docker compose up -d rtw`).
- Web: `rtd` only (`docker compose build rtd && docker compose up -d rtd`).

## Retest
State machine touched → clear the project and recreate:
1. Delete engagement `ffdaa3d8-342d-4812-9013-e2241f44e50f`.
2. Create a fresh Juice Shop lab engagement (`environment=lab`), chat Supervisor,
   approve brief, confirm plan → run starts; plan bound to the approved brief
   confirms 200 instead of 409.
3. Re-drive the run and re-measure APT/RCE coverage.
