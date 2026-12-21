package store

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

const (
	campaignTestHashA = "sha256:" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	campaignTestHashB = "sha256:" + "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func seedEngagement(t *testing.T, st *Store) domain.Engagement {
	t.Helper()
	now := time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)
	eng := domain.Engagement{
		ID: "eng-1", Name: "campaign-test", Status: domain.EngagementDraft,
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateEngagement(context.Background(), eng))
	return eng
}

func campaignTestBrief(engID, id string, version int) domain.CampaignBrief {
	t0 := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	return domain.CampaignBrief{
		ID: id, EngagementID: engID, Version: version, Status: domain.CampaignBriefProposed,
		BriefJSON: `{"objective":"prove impact"}`, ScopeJSON: `[]`,
		ImpactGoalsJSON:    `["account_takeover_admin"]`,
		TargetSnapshotHash: campaignTestHashB, ContentHash: campaignTestHashA,
		CreatedBy: "supervisor", CreatedAt: t0,
	}
}

func campaignTestPlan(engID, id string, iteration int, kind domain.CampaignPlanKind) domain.CampaignPlan {
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	return domain.CampaignPlan{
		ID: id, EngagementID: engID, BriefID: "brief-1", Iteration: iteration,
		Kind: kind, Status: domain.CampaignPlanProposed,
		PlanJSON: `{"nodes":[{"title":"recon"}]}`, ReasonJSON: `{}`,
		ContentHash: campaignTestHashA, CreatedAt: t0,
	}
}

func campaignTestCoverage(engID, id, dedupe, title string) domain.CampaignCoverageItem {
	t0 := time.Date(2026, 12, 20, 11, 0, 0, 0, time.UTC)
	return domain.CampaignCoverageItem{
		ID: id, EngagementID: engID, Kind: domain.CoverageEndpoint,
		DedupeKey: dedupe, Title: title, Status: domain.CoverageUntested,
		Source: "recon", CreatedAt: t0, UpdatedAt: t0,
	}
}

func TestCampaignStoreCRUDAndConstraints(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	eng := seedEngagement(t, st)
	require.NoError(t, st.CreateCampaignState(ctx, domain.CampaignState{EngagementID: eng.ID, State: domain.CampaignDraft, UpdatedAt: time.Now().UTC()}))
	err := st.CreateCampaignState(ctx, domain.CampaignState{EngagementID: eng.ID, State: domain.CampaignDraft, UpdatedAt: time.Now().UTC()})
	require.Error(t, err)
	item := domain.CampaignCoverageItem{ID: "cov-1", EngagementID: eng.ID, Kind: domain.CoverageEndpoint, DedupeKey: "GET:/login", Title: "GET /login", Status: domain.CoverageUntested, Source: "recon"}
	require.NoError(t, st.UpsertCampaignCoverageItem(ctx, item))
	item.ID = "cov-2"
	item.Title = "changed"
	require.NoError(t, st.UpsertCampaignCoverageItem(ctx, item))
	got, err := st.ListCampaignCoverageItems(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "changed", got[0].Title)
	trig := domain.CampaignTrigger{ID: "tr-1", EngagementID: eng.ID, Phase: domain.TriggerPhaseLab, Kind: domain.TriggerVictimTrigger, DedupeKey: "lab:1:admin-visit", PayloadRedactedJSON: `{"milestone":"victim_trigger"}`}
	require.NoError(t, st.CreateCampaignTrigger(ctx, trig))
	require.NoError(t, st.CreateCampaignTrigger(ctx, trig)) // dedupe idempotent
	list, err := st.ListCampaignTriggersByEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, list, 1)
}

func TestCampaignStateStoreCRUD(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	eng := seedEngagement(t, st)
	t0 := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Hour)

	require.Error(t, st.CreateCampaignState(ctx, domain.CampaignState{EngagementID: eng.ID, State: "bogus", UpdatedAt: t0}))
	require.Error(t, st.CreateCampaignState(ctx, domain.CampaignState{EngagementID: "", State: domain.CampaignDraft, UpdatedAt: t0}))

	state := domain.CampaignState{
		EngagementID: eng.ID, State: domain.CampaignDraft,
		ConvergenceJSON: "", WaiverJSON: "", UpdatedAt: t0,
	}
	require.NoError(t, st.CreateCampaignState(ctx, state))
	got, err := st.GetCampaignState(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CampaignDraft, got.State)
	require.Equal(t, "{}", got.ConvergenceJSON, "default convergence JSON normalized")
	require.Equal(t, "{}", got.WaiverJSON, "default waiver JSON normalized")
	require.True(t, t0.Equal(got.UpdatedAt))

	require.ErrorIs(t, st.CreateCampaignState(ctx, domain.CampaignState{EngagementID: eng.ID, State: domain.CampaignDraft, UpdatedAt: t1}), ErrConflict)

	_, err = st.GetCampaignState(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	state.State = domain.CampaignPlanned
	state.CurrentBriefID = "brief-1"
	state.CurrentPlanID = "plan-1"
	state.ConvergenceJSON = `{"passed":true}`
	state.WaiverJSON = `{"reason":"partial"}`
	state.UpdatedAt = t1
	require.NoError(t, st.UpdateCampaignState(ctx, state))
	got, err = st.GetCampaignState(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, state, *got)

	// Invalid JSON and unknown states fail before touching the row.
	bad := state
	bad.ConvergenceJSON = `{`
	require.Error(t, st.UpdateCampaignState(ctx, bad))
	bad = state
	bad.State = "bogus"
	require.Error(t, st.UpdateCampaignState(ctx, bad))

	missing := state
	missing.EngagementID = "missing"
	require.ErrorIs(t, st.UpdateCampaignState(ctx, missing), ErrNotFound)

	// Deleting the engagement cascades the state row.
	require.NoError(t, st.DeleteEngagement(ctx, eng.ID))
	_, err = st.GetCampaignState(ctx, eng.ID)
	require.ErrorIs(t, err, ErrNotFound)
}

func TestCampaignBriefStoreCRUD(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	eng := seedEngagement(t, st)
	t0 := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	approvedAt := t0.Add(30 * time.Minute)

	b1 := campaignTestBrief(eng.ID, "brief-1", 1)
	b2 := campaignTestBrief(eng.ID, "brief-2", 2)
	b2.CreatedAt = t0.Add(time.Minute)
	require.NoError(t, st.CreateCampaignBrief(ctx, b1))
	require.NoError(t, st.CreateCampaignBrief(ctx, b2))

	dup := campaignTestBrief(eng.ID, "brief-dup", 1)
	require.ErrorIs(t, st.CreateCampaignBrief(ctx, dup), ErrConflict, "unique engagement_id+version")
	dupID := campaignTestBrief(eng.ID, "brief-1", 3)
	require.ErrorIs(t, st.CreateCampaignBrief(ctx, dupID), ErrConflict, "duplicate primary key")
	noID := campaignTestBrief(eng.ID, "", 3)
	require.Error(t, st.CreateCampaignBrief(ctx, noID))
	noEng := campaignTestBrief("missing", "brief-x", 1)
	require.Error(t, st.CreateCampaignBrief(ctx, noEng))
	badJSON := campaignTestBrief(eng.ID, "brief-bad", 3)
	badJSON.BriefJSON = `{`
	require.Error(t, st.CreateCampaignBrief(ctx, badJSON))

	got, err := st.GetCampaignBrief(ctx, "brief-1")
	require.NoError(t, err)
	require.Equal(t, b1, *got)
	require.True(t, t0.Equal(got.CreatedAt))
	_, err = st.GetCampaignBrief(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	latest, err := st.GetLatestCampaignBrief(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, "brief-2", latest.ID)
	require.Equal(t, 2, latest.Version)
	_, err = st.GetLatestCampaignBrief(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	list, err := st.ListCampaignBriefs(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, "brief-1", list[0].ID)
	require.Equal(t, "brief-2", list[1].ID)

	_, err = st.GetLatestApprovedCampaignBrief(ctx, eng.ID)
	require.ErrorIs(t, err, ErrNotFound)

	require.Error(t, st.UpdateCampaignBriefStatus(ctx, "brief-1", "bogus", "", time.Time{}))
	require.NoError(t, st.UpdateCampaignBriefStatus(ctx, "brief-1", domain.CampaignBriefApproved, "operator", approvedAt, "I confirm authorization"))
	got, err = st.GetCampaignBrief(ctx, "brief-1")
	require.NoError(t, err)
	require.Equal(t, domain.CampaignBriefApproved, got.Status)
	require.Equal(t, "operator", got.ApprovedBy)
	require.True(t, approvedAt.Equal(got.ApprovedAt))
	require.Equal(t, "I confirm authorization", got.ConfirmationText)

	approved, err := st.GetLatestApprovedCampaignBrief(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, "brief-1", approved.ID)

	// Superseding keeps the prior approval metadata readable.
	require.NoError(t, st.UpdateCampaignBriefStatus(ctx, "brief-2", domain.CampaignBriefApproved, "operator", approvedAt.Add(time.Minute)))
	require.NoError(t, st.UpdateCampaignBriefStatus(ctx, "brief-1", domain.CampaignBriefSuperseded, "operator", approvedAt.Add(2*time.Minute)))
	approved, err = st.GetLatestApprovedCampaignBrief(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, "brief-2", approved.ID)

	require.ErrorIs(t, st.UpdateCampaignBriefStatus(ctx, "missing", domain.CampaignBriefApproved, "operator", approvedAt), ErrNotFound)

	require.NoError(t, st.DeleteEngagement(ctx, eng.ID))
	_, err = st.GetCampaignBrief(ctx, "brief-1")
	require.ErrorIs(t, err, ErrNotFound)
	_, err = st.GetCampaignBrief(ctx, "brief-2")
	require.ErrorIs(t, err, ErrNotFound)
}

func TestCampaignPlanStoreCRUD(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	eng := seedEngagement(t, st)
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	approvedAt := t0.Add(15 * time.Minute)

	p1 := campaignTestPlan(eng.ID, "plan-1", 1, domain.CampaignPlanInitial)
	p2 := campaignTestPlan(eng.ID, "plan-2", 2, domain.CampaignPlanFollowup)
	p2.CreatedAt = t0.Add(time.Minute)
	require.NoError(t, st.CreateCampaignPlan(ctx, p1))
	require.NoError(t, st.CreateCampaignPlan(ctx, p2))
	require.ErrorIs(t, st.CreateCampaignPlan(ctx, p1), ErrConflict)

	noID := campaignTestPlan(eng.ID, "", 3, domain.CampaignPlanUpdate)
	require.Error(t, st.CreateCampaignPlan(ctx, noID))
	badJSON := campaignTestPlan(eng.ID, "plan-bad", 3, domain.CampaignPlanUpdate)
	badJSON.PlanJSON = `[]`
	require.Error(t, st.CreateCampaignPlan(ctx, badJSON))

	got, err := st.GetCampaignPlan(ctx, "plan-1")
	require.NoError(t, err)
	require.Equal(t, p1, *got)
	_, err = st.GetCampaignPlan(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	latest, err := st.GetLatestCampaignPlan(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, "plan-2", latest.ID)
	require.Equal(t, 2, latest.Iteration)
	_, err = st.GetLatestCampaignPlan(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	list, err := st.ListCampaignPlansByEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, "plan-1", list[0].ID)
	require.Equal(t, "plan-2", list[1].ID)

	_, err = st.GetLatestApprovedCampaignPlan(ctx, eng.ID)
	require.ErrorIs(t, err, ErrNotFound)

	require.Error(t, st.UpdateCampaignPlanStatus(ctx, "plan-1", "bogus", "", time.Time{}))
	require.NoError(t, st.UpdateCampaignPlanStatus(ctx, "plan-1", domain.CampaignPlanApproved, "operator", approvedAt, "run-1"))
	got, err = st.GetCampaignPlan(ctx, "plan-1")
	require.NoError(t, err)
	require.Equal(t, domain.CampaignPlanApproved, got.Status)
	require.Equal(t, "run-1", got.RunID)
	require.Equal(t, "operator", got.ApprovedBy)
	require.True(t, approvedAt.Equal(got.ApprovedAt))

	approved, err := st.GetLatestApprovedCampaignPlan(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, "plan-1", approved.ID)

	require.NoError(t, st.UpdateCampaignPlanStatus(ctx, "plan-2", domain.CampaignPlanApproved, "operator", approvedAt.Add(time.Minute)))
	approved, err = st.GetLatestApprovedCampaignPlan(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, "plan-2", approved.ID)

	got.Status = domain.CampaignPlanCompleted
	got.RunID = "run-1"
	got.ReasonJSON = `{"result":"done"}`
	require.NoError(t, st.UpdateCampaignPlan(ctx, *got))
	roundTrip, err := st.GetCampaignPlan(ctx, "plan-1")
	require.NoError(t, err)
	require.Equal(t, domain.CampaignPlanCompleted, roundTrip.Status)
	require.Equal(t, `{"result":"done"}`, roundTrip.ReasonJSON)

	require.ErrorIs(t, st.UpdateCampaignPlanStatus(ctx, "missing", domain.CampaignPlanFailed, "", time.Time{}), ErrNotFound)
	missingPlan := campaignTestPlan(eng.ID, "missing", 1, domain.CampaignPlanInitial)
	require.ErrorIs(t, st.UpdateCampaignPlan(ctx, missingPlan), ErrNotFound)

	require.NoError(t, st.DeleteEngagement(ctx, eng.ID))
	_, err = st.GetCampaignPlan(ctx, "plan-1")
	require.ErrorIs(t, err, ErrNotFound)
	_, err = st.GetCampaignPlan(ctx, "plan-2")
	require.ErrorIs(t, err, ErrNotFound)
}

func TestCampaignCoverageUpsertPreservesIdentityAndEvidence(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	eng := seedEngagement(t, st)
	t0 := time.Date(2026, 12, 20, 11, 0, 0, 0, time.UTC)

	original := campaignTestCoverage(eng.ID, "cov-1", "form:login:email", "login email")
	original.Status = domain.CoverageVerified
	original.Source = "verifier"
	original.EvidenceRefsJSON = `["ev-1"]`
	original.FindingIDsJSON = `["finding-1"]`
	original.Reason = "verified by evidence"
	original.MetadataJSON = `{"field":"email"}`
	original.CreatedAt = t0
	original.UpdatedAt = t0.Add(time.Minute)
	require.NoError(t, st.UpsertCampaignCoverageItem(ctx, original))

	// Re-ingesting an untrusted candidate with a new ID/title/status must
	// keep the row identity, verified status, reason and evidence references.
	incoming := campaignTestCoverage(eng.ID, "cov-2", "form:login:email", "changed title")
	incoming.Source = "recon"
	incoming.Status = domain.CoverageUntested
	incoming.CreatedAt = t0.Add(2 * time.Minute)
	incoming.UpdatedAt = t0.Add(2 * time.Minute)
	require.NoError(t, st.UpsertCampaignCoverageItem(ctx, incoming))

	got, err := st.ListCampaignCoverageItems(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "cov-1", got[0].ID)
	require.Equal(t, "changed title", got[0].Title)
	require.Equal(t, domain.CoverageVerified, got[0].Status)
	require.Equal(t, "verified by evidence", got[0].Reason)
	require.Equal(t, `["ev-1"]`, got[0].EvidenceRefsJSON)
	require.Equal(t, `["finding-1"]`, got[0].FindingIDsJSON)
	require.Equal(t, `{"field":"email"}`, got[0].MetadataJSON)
	require.True(t, t0.Equal(got[0].CreatedAt))

	byID, err := st.GetCampaignCoverageItem(ctx, "cov-1")
	require.NoError(t, err)
	require.Equal(t, got[0], *byID)
	_, err = st.GetCampaignCoverageItem(ctx, "cov-2")
	require.ErrorIs(t, err, ErrNotFound)
	byDedupe, err := st.GetCampaignCoverageItemByDedupe(ctx, eng.ID, domain.CoverageEndpoint, "form:login:email")
	require.NoError(t, err)
	require.Equal(t, "cov-1", byDedupe.ID)
	_, err = st.GetCampaignCoverageItemByDedupe(ctx, eng.ID, domain.CoverageEndpoint, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	count, err := st.CountCampaignCoverageItems(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, 1, count)

	// A different kind or dedupe key is a separate row.
	otherKind := campaignTestCoverage(eng.ID, "cov-3", "form:login:email", "same key different kind")
	otherKind.Kind = domain.CoverageInput
	require.NoError(t, st.UpsertCampaignCoverageItem(ctx, otherKind))
	otherKey := campaignTestCoverage(eng.ID, "cov-4", "GET:/admin", "GET /admin")
	otherKey.RunID = "run-1"
	require.NoError(t, st.UpsertCampaignCoverageItem(ctx, otherKey))
	count, err = st.CountCampaignCoverageItems(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, 3, count)
	runCount, err := st.CountCampaignCoverageItemsByRun(ctx, eng.ID, "run-1")
	require.NoError(t, err)
	require.Equal(t, 1, runCount)

	// Status updates enforce the skipped/blocked reason contract.
	require.Error(t, st.UpdateCampaignCoverageItemStatus(ctx, "cov-3", "bogus", ""))
	require.Error(t, st.UpdateCampaignCoverageItemStatus(ctx, "cov-3", domain.CoverageSkipped, ""))
	require.Error(t, st.UpdateCampaignCoverageItemStatus(ctx, "cov-3", domain.CoverageSkipped, "bogus"))
	require.Error(t, st.UpdateCampaignCoverageItemStatus(ctx, "cov-3", domain.CoverageBlocked, ""))
	require.NoError(t, st.UpdateCampaignCoverageItemStatus(ctx, "cov-3", domain.CoverageBlocked, "approval pending"))
	require.NoError(t, st.UpdateCampaignCoverageItemStatus(ctx, "cov-3", domain.CoverageSkipped, string(domain.SkipPolicyDenied)))
	require.ErrorIs(t, st.UpdateCampaignCoverageItemStatus(ctx, "missing", domain.CoverageVerified, ""), ErrNotFound)
	gotByID, err := st.GetCampaignCoverageItem(ctx, "cov-3")
	require.NoError(t, err)
	require.Equal(t, domain.CoverageSkipped, gotByID.Status)
	require.Equal(t, string(domain.SkipPolicyDenied), gotByID.Reason)
	require.False(t, gotByID.UpdatedAt.IsZero())

	// Full update lets trusted services attach evidence and metadata.
	gotByID.EvidenceRefsJSON = `["ev-2"]`
	gotByID.FindingIDsJSON = `["finding-2"]`
	gotByID.Source = "verifier"
	gotByID.MetadataJSON = `{"verified":true}`
	gotByID.UpdatedAt = t0.Add(3 * time.Minute)
	require.NoError(t, st.UpdateCampaignCoverageItem(ctx, *gotByID))
	updated, err := st.GetCampaignCoverageItem(ctx, "cov-3")
	require.NoError(t, err)
	require.Equal(t, `["ev-2"]`, updated.EvidenceRefsJSON)
	require.Equal(t, `["finding-2"]`, updated.FindingIDsJSON)
	require.Equal(t, "verifier", updated.Source)
	require.Equal(t, `{"verified":true}`, updated.MetadataJSON)
	require.True(t, updated.CreatedAt.Equal(t0))

	bad := campaignTestCoverage(eng.ID, "cov-bad", "bad", "bad")
	bad.MetadataJSON = `{`
	require.Error(t, st.UpsertCampaignCoverageItem(ctx, bad))
	bad = campaignTestCoverage(eng.ID, "cov-bad", "bad", "bad")
	bad.Kind = "bogus"
	require.Error(t, st.UpsertCampaignCoverageItem(ctx, bad))
	missingEng := campaignTestCoverage("missing", "cov-bad", "bad", "bad")
	require.Error(t, st.UpsertCampaignCoverageItem(ctx, missingEng))
	missingUpdate := campaignTestCoverage(eng.ID, "missing", "bad", "bad")
	require.ErrorIs(t, st.UpdateCampaignCoverageItem(ctx, missingUpdate), ErrNotFound)

	list, err := st.ListCampaignCoverageItems(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, list, 3)
	empty, err := st.ListCampaignCoverageItems(ctx, "missing")
	require.NoError(t, err)
	require.Empty(t, empty)

	require.NoError(t, st.DeleteEngagement(ctx, eng.ID))
	empty, err = st.ListCampaignCoverageItems(ctx, eng.ID)
	require.NoError(t, err)
	require.Empty(t, empty)
}

func TestCampaignLabStoreCRUD(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	eng := seedEngagement(t, st)
	t0 := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	lab := domain.CampaignLab{
		ID: "lab-1", EngagementID: eng.ID, PlanID: "plan-1", SourceArtifactID: "art-1",
		Status: domain.LabPlanned, SpecJSON: `{"kind":"source_build","port":8080}`,
		CredentialsRefsJSON: `["cred-1"]`, RuntimeRefsJSON: `{}`,
		EvidenceRefsJSON: `[]`, CreatedAt: t0, UpdatedAt: t0,
	}
	require.NoError(t, st.CreateCampaignLab(ctx, lab))
	require.ErrorIs(t, st.CreateCampaignLab(ctx, lab), ErrConflict)
	noID := lab
	noID.ID = ""
	require.Error(t, st.CreateCampaignLab(ctx, noID))
	badJSON := lab
	badJSON.ID = "lab-bad"
	badJSON.SpecJSON = `{`
	require.Error(t, st.CreateCampaignLab(ctx, badJSON))
	badStatus := lab
	badStatus.ID = "lab-bad"
	badStatus.Status = "bogus"
	require.Error(t, st.CreateCampaignLab(ctx, badStatus))
	missingEng := lab
	missingEng.ID = "lab-bad"
	missingEng.EngagementID = "missing"
	require.Error(t, st.CreateCampaignLab(ctx, missingEng))

	got, err := st.GetCampaignLab(ctx, "lab-1")
	require.NoError(t, err)
	require.Equal(t, lab, *got)
	_, err = st.GetCampaignLab(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	second := lab
	second.ID = "lab-2"
	second.CreatedAt = t0.Add(time.Minute)
	second.UpdatedAt = t0.Add(time.Minute)
	require.NoError(t, st.CreateCampaignLab(ctx, second))
	list, err := st.ListCampaignLabsByEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, "lab-1", list[0].ID)
	require.Equal(t, "lab-2", list[1].ID)

	got.Status = domain.LabVerified
	got.RuntimeRefsJSON = `{"container_id":"c1"}`
	got.EvidenceRefsJSON = `["ev-lab"]`
	got.UpdatedAt = t0.Add(5 * time.Minute)
	require.NoError(t, st.UpdateCampaignLab(ctx, *got))
	roundTrip, err := st.GetCampaignLab(ctx, "lab-1")
	require.NoError(t, err)
	require.Equal(t, domain.LabVerified, roundTrip.Status)
	require.Equal(t, `{"container_id":"c1"}`, roundTrip.RuntimeRefsJSON)
	require.Equal(t, `["ev-lab"]`, roundTrip.EvidenceRefsJSON)
	require.True(t, t0.Add(5*time.Minute).Equal(roundTrip.UpdatedAt))

	badUpdate := *got
	badUpdate.Status = "bogus"
	require.Error(t, st.UpdateCampaignLab(ctx, badUpdate))
	missing := *got
	missing.ID = "missing"
	require.ErrorIs(t, st.UpdateCampaignLab(ctx, missing), ErrNotFound)

	require.NoError(t, st.DeleteEngagement(ctx, eng.ID))
	_, err = st.GetCampaignLab(ctx, "lab-1")
	require.ErrorIs(t, err, ErrNotFound)
	_, err = st.GetCampaignLab(ctx, "lab-2")
	require.ErrorIs(t, err, ErrNotFound)
}

func TestCampaignTriggerStoreCRUD(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	eng := seedEngagement(t, st)
	t0 := time.Date(2026, 12, 20, 13, 0, 0, 0, time.UTC)
	notifiedAt := t0.Add(2 * time.Minute)

	trig := domain.CampaignTrigger{
		ID: "tr-1", EngagementID: eng.ID, Phase: domain.TriggerPhaseLab,
		Kind: domain.TriggerVictimTrigger, RunID: "run-1", NodeID: "node-1", LabID: "lab-1",
		DedupeKey: "lab:1:admin-visit", PayloadRedactedJSON: `{"milestone":"victim_trigger"}`,
		CreatedAt: t0,
	}
	require.NoError(t, st.CreateCampaignTrigger(ctx, trig))
	// Dedupe is idempotent even when a new ID is supplied.
	dupDedupe := trig
	dupDedupe.ID = "tr-2"
	dupDedupe.PayloadRedactedJSON = `{"milestone":"changed"}`
	require.NoError(t, st.CreateCampaignTrigger(ctx, dupDedupe))
	require.ErrorIs(t, st.CreateCampaignTrigger(ctx, domain.CampaignTrigger{
		ID: "tr-1", EngagementID: eng.ID, Phase: domain.TriggerPhaseLive,
		Kind: domain.TriggerVictimTrigger, DedupeKey: "live:1:other",
	}), ErrConflict, "duplicate primary key with a different dedupe key")

	badPhase := trig
	badPhase.ID, badPhase.DedupeKey = "tr-bad", "bad:phase"
	badPhase.Phase = "bogus"
	require.Error(t, st.CreateCampaignTrigger(ctx, badPhase))
	badKind := trig
	badKind.ID, badKind.DedupeKey = "tr-bad", "bad:kind"
	badKind.Kind = "bogus"
	require.Error(t, st.CreateCampaignTrigger(ctx, badKind))
	badPayload := trig
	badPayload.ID, badPayload.DedupeKey = "tr-bad", "bad:payload"
	badPayload.PayloadRedactedJSON = `{`
	require.Error(t, st.CreateCampaignTrigger(ctx, badPayload))
	badEng := trig
	badEng.ID, badEng.DedupeKey, badEng.EngagementID = "tr-bad", "bad:eng", "missing"
	require.Error(t, st.CreateCampaignTrigger(ctx, badEng))

	got, err := st.GetCampaignTrigger(ctx, "tr-1")
	require.NoError(t, err)
	require.Equal(t, trig.ID, got.ID)
	require.Equal(t, `{"milestone":"victim_trigger"}`, got.PayloadRedactedJSON, "duplicate insert must not overwrite original")
	require.True(t, t0.Equal(got.CreatedAt))
	_, err = st.GetCampaignTrigger(ctx, "tr-2")
	require.ErrorIs(t, err, ErrNotFound)
	_, err = st.GetCampaignTrigger(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	byDedupe, err := st.GetCampaignTriggerByDedupe(ctx, eng.ID, "lab:1:admin-visit")
	require.NoError(t, err)
	require.Equal(t, "tr-1", byDedupe.ID)
	_, err = st.GetCampaignTriggerByDedupe(ctx, eng.ID, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	second := trig
	second.ID = "tr-3"
	second.DedupeKey = "live:run-1:node-1:interaction-1"
	second.Phase = domain.TriggerPhaseLive
	second.Kind = domain.TriggerChainMilestone
	second.CreatedAt = t0.Add(time.Minute)
	require.NoError(t, st.CreateCampaignTrigger(ctx, second))
	list, err := st.ListCampaignTriggersByEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, "tr-1", list[0].ID)
	require.Equal(t, "tr-3", list[1].ID)

	require.NoError(t, st.UpdateCampaignTriggerNotification(ctx, "tr-1", notifiedAt, "telegram timeout"))
	got, err = st.GetCampaignTrigger(ctx, "tr-1")
	require.NoError(t, err)
	require.True(t, notifiedAt.Equal(got.NotifiedAt))
	require.Equal(t, "telegram timeout", got.NotifyError)
	require.True(t, t0.Equal(got.CreatedAt))
	require.ErrorIs(t, st.UpdateCampaignTriggerNotification(ctx, "missing", notifiedAt, ""), ErrNotFound)

	require.NoError(t, st.DeleteEngagement(ctx, eng.ID))
	_, err = st.GetCampaignTrigger(ctx, "tr-1")
	require.ErrorIs(t, err, ErrNotFound)
	_, err = st.GetCampaignTrigger(ctx, "tr-3")
	require.ErrorIs(t, err, ErrNotFound)
}

func TestCampaignScopeProposalStoreCRUD(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	eng := seedEngagement(t, st)
	t0 := time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)
	approvedAt := t0.Add(10 * time.Minute)

	prop := domain.CampaignScopeProposal{
		ID: "scope-1", EngagementID: eng.ID, Status: domain.ScopeProposalProposed,
		DeltaJSON:       `{"add":[{"type":"url","value":"http://172.33.10.20:8080"}]}`,
		AttestationText: "I am authorized to test this target", CreatedAt: t0,
	}
	require.NoError(t, st.CreateCampaignScopeProposal(ctx, prop))
	require.ErrorIs(t, st.CreateCampaignScopeProposal(ctx, prop), ErrConflict)
	noID := prop
	noID.ID = ""
	require.Error(t, st.CreateCampaignScopeProposal(ctx, noID))
	badJSON := prop
	badJSON.ID = "scope-bad"
	badJSON.DeltaJSON = `[]`
	require.Error(t, st.CreateCampaignScopeProposal(ctx, badJSON))
	badStatus := prop
	badStatus.ID = "scope-bad"
	badStatus.Status = "bogus"
	require.Error(t, st.CreateCampaignScopeProposal(ctx, badStatus))
	missingEng := prop
	missingEng.ID = "scope-bad"
	missingEng.EngagementID = "missing"
	require.Error(t, st.CreateCampaignScopeProposal(ctx, missingEng))

	got, err := st.GetCampaignScopeProposal(ctx, "scope-1")
	require.NoError(t, err)
	require.Equal(t, prop, *got)
	_, err = st.GetCampaignScopeProposal(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	second := prop
	second.ID = "scope-2"
	second.DeltaJSON = `{"add":[],"remove_rule_ids":["rule-1"]}`
	second.CreatedAt = t0.Add(time.Minute)
	require.NoError(t, st.CreateCampaignScopeProposal(ctx, second))
	list, err := st.ListCampaignScopeProposalsByEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, "scope-1", list[0].ID)
	require.Equal(t, "scope-2", list[1].ID)
	alias, err := st.ListCampaignScopeProposals(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, list, alias)

	require.Error(t, st.UpdateCampaignScopeProposalStatus(ctx, "scope-1", "bogus", "", time.Time{}))
	require.NoError(t, st.UpdateCampaignScopeProposalStatus(ctx, "scope-1", domain.ScopeProposalApproved, "operator", approvedAt))
	got, err = st.GetCampaignScopeProposal(ctx, "scope-1")
	require.NoError(t, err)
	require.Equal(t, domain.ScopeProposalApproved, got.Status)
	require.Equal(t, "operator", got.ApprovedBy)
	require.True(t, approvedAt.Equal(got.ApprovedAt))

	got.Status = domain.ScopeProposalSuperseded
	got.AttestationText = "updated text"
	require.NoError(t, st.UpdateCampaignScopeProposal(ctx, *got))
	roundTrip, err := st.GetCampaignScopeProposal(ctx, "scope-1")
	require.NoError(t, err)
	require.Equal(t, domain.ScopeProposalSuperseded, roundTrip.Status)
	require.Equal(t, "updated text", roundTrip.AttestationText)

	require.ErrorIs(t, st.UpdateCampaignScopeProposalStatus(ctx, "missing", domain.ScopeProposalRejected, "", time.Time{}), ErrNotFound)
	missing := *got
	missing.ID = "missing"
	require.ErrorIs(t, st.UpdateCampaignScopeProposal(ctx, missing), ErrNotFound)

	require.NoError(t, st.DeleteEngagement(ctx, eng.ID))
	_, err = st.GetCampaignScopeProposal(ctx, "scope-1")
	require.ErrorIs(t, err, ErrNotFound)
	_, err = st.GetCampaignScopeProposal(ctx, "scope-2")
	require.ErrorIs(t, err, ErrNotFound)
}

func TestCampaignStoreTimestampRoundTrip(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	eng := seedEngagement(t, st)
	ict := time.FixedZone("ICT", 7*60*60)
	local := time.Date(2026, 12, 20, 20, 30, 45, 123456789, ict)
	utc := local.UTC()

	state := domain.CampaignState{EngagementID: eng.ID, State: domain.CampaignDraft, UpdatedAt: local}
	require.NoError(t, st.CreateCampaignState(ctx, state))
	got, err := st.GetCampaignState(ctx, eng.ID)
	require.NoError(t, err)
	require.True(t, utc.Equal(got.UpdatedAt))

	// Zero provided timestamps are stamped with the store clock instead of
	// persisting year-0001 values.
	item := domain.CampaignCoverageItem{
		ID: "cov-1", EngagementID: eng.ID, Kind: domain.CoverageAsset,
		DedupeKey: "asset:host", Title: "host", Status: domain.CoverageUntested, Source: "recon",
	}
	require.NoError(t, st.UpsertCampaignCoverageItem(ctx, item))
	gotItem, err := st.GetCampaignCoverageItem(ctx, "cov-1")
	require.NoError(t, err)
	require.False(t, gotItem.CreatedAt.IsZero())
	require.False(t, gotItem.UpdatedAt.IsZero())
	require.Equal(t, `[]`, gotItem.EvidenceRefsJSON)
	require.Equal(t, `[]`, gotItem.FindingIDsJSON)
	require.Equal(t, `{}`, gotItem.MetadataJSON)
}

func campaignV3Tables() []string {
	return []string{
		"campaign_states", "campaign_briefs", "campaign_plans",
		"campaign_coverage_items", "campaign_labs", "campaign_triggers",
		"campaign_scope_proposals",
	}
}

func campaignV3Indexes() []string {
	return []string{
		"idx_campaign_states_engagement_state",
		"idx_campaign_briefs_engagement_status",
		"idx_campaign_briefs_engagement_created",
		"idx_campaign_plans_engagement_status",
		"idx_campaign_plans_engagement_created",
		"idx_campaign_plans_engagement_run",
		"idx_campaign_coverage_items_engagement_kind_status",
		"idx_campaign_coverage_items_engagement_status",
		"idx_campaign_coverage_items_engagement_created",
		"idx_campaign_coverage_items_engagement_run",
		"idx_campaign_labs_engagement_status",
		"idx_campaign_labs_engagement_created",
		"idx_campaign_triggers_engagement_created",
		"idx_campaign_triggers_engagement_run",
		"idx_campaign_scope_proposals_engagement_status",
		"idx_campaign_scope_proposals_engagement_created",
	}
}

func TestCampaignMigrationUpDownUp(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 19))
	now := formatTime(time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC))
	_, err := db.ExecContext(ctx,
		`INSERT INTO engagements (id, name, status, created_at, updated_at) VALUES ('eng-mig', 'mig', 'draft', ?, ?)`,
		now, now)
	require.NoError(t, err)

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	require.Equal(t, embeddedLatestMigrationVersion(t), assistantMigrationVersion(t, db))
	for _, table := range campaignV3Tables() {
		require.True(t, tableExists(t, db, table), "missing table %s", table)
	}
	for _, index := range campaignV3Indexes() {
		require.True(t, objectExists(t, db, "index", index), "missing index %s", index)
	}

	expectedColumns := map[string][]string{
		"campaign_states": {
			"engagement_id", "state", "current_brief_id", "current_plan_id",
			"convergence_json", "waiver_json", "updated_at",
		},
		"campaign_briefs": {
			"id", "engagement_id", "version", "status", "brief_json", "scope_json",
			"impact_goals_json", "target_snapshot_hash", "confirmation_text",
			"content_hash", "created_by", "approved_by", "approved_at", "created_at",
		},
		"campaign_plans": {
			"id", "engagement_id", "brief_id", "iteration", "run_id", "kind", "status",
			"plan_json", "reason_json", "content_hash", "approved_by", "approved_at", "created_at",
		},
		"campaign_coverage_items": {
			"id", "engagement_id", "run_id", "node_id", "kind", "dedupe_key", "title",
			"status", "source", "evidence_refs_json", "finding_ids_json", "reason",
			"metadata_json", "created_at", "updated_at",
		},
		"campaign_labs": {
			"id", "engagement_id", "plan_id", "source_artifact_id", "status", "spec_json",
			"credentials_refs_json", "runtime_refs_json", "evidence_refs_json",
			"created_at", "updated_at",
		},
		"campaign_triggers": {
			"id", "engagement_id", "phase", "kind", "run_id", "node_id", "lab_id",
			"dedupe_key", "payload_redacted_json", "created_at", "notified_at", "notify_error",
		},
		"campaign_scope_proposals": {
			"id", "engagement_id", "status", "delta_json", "attestation_text",
			"created_at", "approved_at", "approved_by",
		},
	}
	for table, cols := range expectedColumns {
		got := tableColumns(t, db, table)
		require.Len(t, got, len(cols), "table %s column count", table)
		for _, col := range cols {
			require.True(t, got[col], "table %s missing %s", table, col)
		}
	}

	// CHECK constraints reject unknown enum values.
	_, err = db.ExecContext(ctx, `INSERT INTO campaign_states (engagement_id, state, updated_at) VALUES ('eng-mig','bogus',?)`, now)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO campaign_briefs (id, engagement_id, version, status, brief_json, target_snapshot_hash, content_hash, created_by, created_at)
		VALUES ('b-bad','eng-mig',1,'bogus','{}','h','h','supervisor',?)`, now)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO campaign_plans (id, engagement_id, iteration, kind, status, plan_json, content_hash, created_at)
		VALUES ('p-bad','eng-mig',1,'bogus','proposed','{}','h',?)`, now)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO campaign_plans (id, engagement_id, iteration, kind, status, plan_json, content_hash, created_at)
		VALUES ('p-bad','eng-mig',1,'initial','bogus','{}','h',?)`, now)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO campaign_coverage_items (id, engagement_id, kind, dedupe_key, title, status, source, created_at, updated_at)
		VALUES ('c-bad','eng-mig','bogus','k','t','untested','recon',?,?)`, now, now)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO campaign_coverage_items (id, engagement_id, kind, dedupe_key, title, status, source, created_at, updated_at)
		VALUES ('c-bad','eng-mig','asset','k','t','bogus','recon',?,?)`, now, now)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO campaign_labs (id, engagement_id, status, spec_json, created_at, updated_at)
		VALUES ('l-bad','eng-mig','bogus','{}',?,?)`, now, now)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO campaign_triggers (id, engagement_id, phase, kind, dedupe_key, created_at)
		VALUES ('t-bad','eng-mig','bogus','victim_trigger','k',?)`, now)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO campaign_triggers (id, engagement_id, phase, kind, dedupe_key, created_at)
		VALUES ('t-bad','eng-mig','lab','bogus','k',?)`, now)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO campaign_scope_proposals (id, engagement_id, status, delta_json, created_at)
		VALUES ('s-bad','eng-mig','bogus','{}',?)`, now)
	require.Error(t, err)

	// Foreign keys reject unknown engagements.
	_, err = db.ExecContext(ctx, `INSERT INTO campaign_states (engagement_id, state, updated_at) VALUES ('missing','draft',?)`, now)
	require.Error(t, err)

	// Valid inserts across all tables and unique constraints.
	_, err = db.ExecContext(ctx, `INSERT INTO campaign_states (engagement_id, state, updated_at) VALUES ('eng-mig','draft',?)`, now)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO campaign_states (engagement_id, state, updated_at) VALUES ('eng-mig','planned',?)`, now)
	require.Error(t, err, "primary key duplicate state rejected")

	insertBrief := func(id string, version int) error {
		_, err := db.ExecContext(ctx, `INSERT INTO campaign_briefs
			(id, engagement_id, version, status, brief_json, target_snapshot_hash, content_hash, created_by, created_at)
			VALUES (?, 'eng-mig', ?, 'proposed', '{}', 'sha256:1', 'sha256:2', 'supervisor', ?)`, id, version, now)
		return err
	}
	require.NoError(t, insertBrief("b-1", 1))
	require.Error(t, insertBrief("b-2", 1), "unique engagement_id+version")

	_, err = db.ExecContext(ctx, `INSERT INTO campaign_plans (id, engagement_id, iteration, kind, status, plan_json, content_hash, created_at)
		VALUES ('p-1','eng-mig',1,'initial','proposed','{}','sha256:1',?)`, now)
	require.NoError(t, err)

	insertCoverage := func(id, kind, dedupe string) error {
		_, err := db.ExecContext(ctx, `INSERT INTO campaign_coverage_items
			(id, engagement_id, kind, dedupe_key, title, status, source, created_at, updated_at)
			VALUES (?, 'eng-mig', ?, ?, 'title', 'untested', 'recon', ?, ?)`, id, kind, dedupe, now, now)
		return err
	}
	require.NoError(t, insertCoverage("c-1", "endpoint", "GET:/login"))
	require.Error(t, insertCoverage("c-2", "endpoint", "GET:/login"), "unique engagement_id+kind+dedupe_key")
	require.NoError(t, insertCoverage("c-3", "input", "GET:/login"))

	_, err = db.ExecContext(ctx, `INSERT INTO campaign_labs (id, engagement_id, status, spec_json, created_at, updated_at)
		VALUES ('l-1','eng-mig','planned','{}',?,?)`, now, now)
	require.NoError(t, err)

	insertTrigger := func(id, dedupe string) error {
		_, err := db.ExecContext(ctx, `INSERT INTO campaign_triggers
			(id, engagement_id, phase, kind, dedupe_key, created_at)
			VALUES (?, 'eng-mig', 'lab', 'victim_trigger', ?, ?)`, id, dedupe, now)
		return err
	}
	require.NoError(t, insertTrigger("t-1", "lab:1"))
	require.Error(t, insertTrigger("t-2", "lab:1"), "unique engagement_id+dedupe_key")

	_, err = db.ExecContext(ctx, `INSERT INTO campaign_scope_proposals (id, engagement_id, status, delta_json, created_at)
		VALUES ('s-1','eng-mig','proposed','{}',?)`, now)
	require.NoError(t, err)

	// Deleting the engagement cascades every campaign row.
	_, err = db.ExecContext(ctx, `DELETE FROM engagements WHERE id='eng-mig'`)
	require.NoError(t, err)
	for _, table := range campaignV3Tables() {
		var count int
		require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM `+table).Scan(&count))
		require.Zero(t, count, "table %s should cascade delete", table)
	}

	// Down drops only V3 tables/indexes; prior schema stays intact.
	require.NoError(t, goose.DownToContext(ctx, db, "migrations", 19))
	require.Equal(t, int64(19), assistantMigrationVersion(t, db))
	for _, table := range campaignV3Tables() {
		require.False(t, tableExists(t, db, table), "table %s should be dropped", table)
	}
	for _, index := range campaignV3Indexes() {
		require.False(t, objectExists(t, db, "index", index), "index %s should be dropped", index)
	}
	require.True(t, tableExists(t, db, "engagements"))
	require.True(t, tableExists(t, db, "assistant_threads"))
	require.True(t, tableExists(t, db, "cve_distill_docs"))

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	require.Equal(t, embeddedLatestMigrationVersion(t), assistantMigrationVersion(t, db))
	for _, table := range campaignV3Tables() {
		require.True(t, tableExists(t, db, table), "table %s should be recreated", table)
	}
	for _, index := range campaignV3Indexes() {
		require.True(t, objectExists(t, db, "index", index), "index %s should be recreated", index)
	}
}

func TestApplyCampaignReviewStatePreservesConcurrentFields(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	eng := seedEngagement(t, st)
	t0 := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	waiver := `{"reason":"operator waiver preserved during review","waived_at":"2026-12-20T12:00:00Z","waived_by":"operator","incomplete":true,"state":"iterating"}`
	require.NoError(t, st.CreateCampaignState(ctx, domain.CampaignState{
		EngagementID: eng.ID, State: domain.CampaignIterating,
		CurrentBriefID: "brief-keep", CurrentPlanID: "plan-keep",
		ConvergenceJSON: `{"passed":false}`, WaiverJSON: waiver, UpdatedAt: t0,
	}))

	// Simulate concurrent operator waiver/plan-link writes landing after a
	// review loaded its stale state. The targeted review write must preserve
	// those fields.
	_, err := st.GetCampaignState(ctx, eng.ID)
	require.NoError(t, err)
	_, err = st.DB().ExecContext(ctx,
		`UPDATE campaign_states SET waiver_json=?, current_brief_id=?, current_plan_id=? WHERE engagement_id=?`,
		waiver, "brief-concurrent", "plan-concurrent", eng.ID)
	require.NoError(t, err)

	updated, err := st.ApplyCampaignReviewState(ctx, eng.ID, `{"audit_hash":"sha256:`+strings.Repeat("a", 64)+`","passed":true,"gaps":[]}`, true, t0.Add(time.Minute))
	require.NoError(t, err)
	require.Equal(t, domain.CampaignIterating, updated.PreviousState)
	require.Equal(t, domain.CampaignConverged, updated.State)
	require.Equal(t, domain.CampaignConverged, updated.TransitionedTo)

	got, err := st.GetCampaignState(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CampaignConverged, got.State)
	require.Equal(t, waiver, got.WaiverJSON, "review must not clobber operator waiver")
	require.Equal(t, "brief-concurrent", got.CurrentBriefID, "review must not clobber concurrent brief link")
	require.Equal(t, "plan-concurrent", got.CurrentPlanID, "review must not clobber concurrent plan link")
	require.Contains(t, got.ConvergenceJSON, `"passed":true`)
	require.True(t, t0.Add(time.Minute).Equal(got.UpdatedAt))

	// A new gap reopens converged -> iterating using the current stored state.
	reopened, err := st.ApplyCampaignReviewState(ctx, eng.ID, `{"passed":false,"gaps":[{"kind":"endpoint_open"}]}`, false, t0.Add(2*time.Minute))
	require.NoError(t, err)
	require.Equal(t, domain.CampaignConverged, reopened.PreviousState)
	require.Equal(t, domain.CampaignIterating, reopened.State)
	require.Equal(t, domain.CampaignIterating, reopened.TransitionedTo)
	got, err = st.GetCampaignState(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CampaignIterating, got.State)
	require.Equal(t, waiver, got.WaiverJSON)

	// Concurrent review updates serialize without errors or clobbered fields.
	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, uerr := st.ApplyCampaignReviewState(ctx, eng.ID, `{"passed":false,"gaps":[]}`, false, t0.Add(time.Duration(i+3)*time.Minute))
			errCh <- uerr
		}(i)
	}
	wg.Wait()
	close(errCh)
	for eerr := range errCh {
		require.NoError(t, eerr)
	}
	got, err = st.GetCampaignState(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CampaignIterating, got.State)
	require.Equal(t, waiver, got.WaiverJSON)
	require.Equal(t, "brief-concurrent", got.CurrentBriefID)
	require.Equal(t, "plan-concurrent", got.CurrentPlanID)

	// Invalid snapshots and missing states fail closed.
	_, err = st.ApplyCampaignReviewState(ctx, eng.ID, `{`, false, t0)
	require.Error(t, err)
	_, err = st.ApplyCampaignReviewState(ctx, "missing-engagement", `{}`, false, t0)
	require.ErrorIs(t, err, ErrNotFound)
}
