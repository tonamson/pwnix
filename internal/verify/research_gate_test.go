package verify_test

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/verify"
)

// seedResearchPOCRun inserts a poc_runs row directly at the store layer so the
// finding stays candidate until MarkVerifiedFromResearch runs. RecordPOCRun
// never auto-verifies research_repro findings (even at 2 passes); the explicit
// research verification gate is required and tested in service_test.go.
func seedResearchPOCRun(t *testing.T, st *store.Store, poc domain.POC, mode domain.POCRunMode, result domain.POCRunResult, runID string) domain.POCRun {
	t.Helper()
	clock := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	run := domain.POCRun{
		ID: "runrow-" + runID, POCID: poc.ID, FindingID: poc.FindingID,
		RunID: runID, Mode: mode, Result: result, StartedAt: clock, EndedAt: clock,
	}
	require.NoError(t, st.CreatePOCRun(context.Background(), run))
	stored, err := st.GetPOCRun(context.Background(), run.ID)
	require.NoError(t, err)
	return *stored
}

func TestMarkVerifiedFromResearchGateZeroOneTwoPasses(t *testing.T) {
	ctx := context.Background()
	st := newVerifyStore(t)
	engID := seedVerifyEngagement(t, st, "research-gate")
	clock := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	svc := &verify.Service{Store: st, MinLabReplays: 1, Now: func() time.Time { return clock }}
	check := `{"kind":"marker","value":"PWNED"}`

	// Standard findings still verify with one lab_replica pass.
	std := makeFinding(t, svc, engID, "Standard", domain.VerificationPolicyStandard)
	stdPOC := makePOC(t, svc, std.ID, "script-std", check)
	runPass(t, svc, stdPOC, domain.POCRunModeLabReplica, domain.POCRunResultPass, "run-std")
	gotStd, err := st.GetFinding(ctx, std.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusVerified, gotStd.Status)

	res := makeFinding(t, svc, engID, "Research", domain.VerificationPolicyResearchRepro)
	resPOC := makePOC(t, svc, res.ID, "script-res", check)

	// 0 runs / empty run set rejected incomplete and leaves candidate.
	err = svc.MarkVerifiedFromResearch(ctx, res.ID, nil, "reason")
	require.ErrorIs(t, err, verify.ErrVerificationIncomplete)
	got, err := st.GetFinding(ctx, res.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, got.Status)

	// 1 lab pass: RecordPOCRun never auto-verifies research_repro on one pass.
	r1 := runPass(t, svc, resPOC, domain.POCRunModeLabReplica, domain.POCRunResultPass, "run-res-1")
	got, err = st.GetFinding(ctx, res.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, got.Status)
	err = svc.MarkVerifiedFromResearch(ctx, res.ID, []string{r1.ID}, "reason")
	require.ErrorIs(t, err, verify.ErrVerificationIncomplete)
	got, err = st.GetFinding(ctx, res.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, got.Status)
	gotPOC, err := st.GetPOC(ctx, resPOC.ID)
	require.NoError(t, err)
	require.Equal(t, domain.POCStatusDraft, gotPOC.Status)
	require.Empty(t, gotPOC.VerificationHash)

	// 2 matching lab_replica passes verify via MarkVerifiedFromResearch.
	r2 := seedResearchPOCRun(t, st, resPOC, domain.POCRunModeLabReplica, domain.POCRunResultPass, "run-res-2")
	require.NoError(t, svc.MarkVerifiedFromResearch(ctx, res.ID, []string{r1.ID, r2.ID}, "two matching lab replays"))
	got, err = st.GetFinding(ctx, res.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusVerified, got.Status)
	var rec map[string]any
	require.NoError(t, json.Unmarshal([]byte(got.VerificationRecordJSON), &rec))
	require.Equal(t, "research_repro", rec["verification_policy"])
	require.Equal(t, "two matching lab replays", rec["reason"])
	require.NotEmpty(t, rec["verified_at"])
	runIDs, ok := rec["run_ids"].([]any)
	require.True(t, ok)
	require.Len(t, runIDs, 2)
	gotPOC, err = st.GetPOC(ctx, resPOC.ID)
	require.NoError(t, err)
	require.Equal(t, domain.POCStatusVerified, gotPOC.Status)
	require.Equal(t, verify.VerificationHash(resPOC.ID, "script-res", check), gotPOC.VerificationHash)
	verifiedEvents := eventsForFindingByKind(t, st, res.ID, "finding_verified")
	require.Len(t, verifiedEvents, 1)
	payload := eventPayload(t, verifiedEvents[0])
	require.Equal(t, domain.VerificationPolicyResearchRepro, payload["verification_policy"])
	require.Equal(t, verify.VerificationHash(resPOC.ID, "script-res", check), payload["verification_hash"])
	require.NotContains(t, verifiedEvents[0].PayloadJSON, "two matching lab replays")
	require.NoError(t, st.VerifyEventChain(ctx))

	// Already verified/rejected findings reject research re-verification.
	err = svc.MarkVerifiedFromResearch(ctx, res.ID, []string{r1.ID, r2.ID}, "again")
	require.Error(t, err)
	require.Len(t, eventsForFindingByKind(t, st, res.ID, "finding_verified"), 1)

	// Standard finding is rejected by the research hook.
	err = svc.MarkVerifiedFromResearch(ctx, std.ID, []string{"r1", "r2"}, "wrong policy")
	require.Error(t, err)
}

func TestMarkVerifiedFromResearchRejectsOutOfScopeTargetHashAndFailedRuns(t *testing.T) {
	ctx := context.Background()
	st := newVerifyStore(t)
	engID := seedVerifyEngagement(t, st, "research-reject")
	otherEngID := seedVerifyEngagement(t, st, "research-other")
	clock := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	svc := &verify.Service{Store: st, MinLabReplays: 1, Now: func() time.Time { return clock }}
	check := `{"kind":"marker","value":"PWNED"}`

	res := makeFinding(t, svc, engID, "Research reject", domain.VerificationPolicyResearchRepro)
	poc := makePOC(t, svc, res.ID, "script-res", check)

	t.Run("in_scope_target only never counts", func(t *testing.T) {
		target1 := seedResearchPOCRun(t, st, poc, domain.POCRunModeInScopeTarget, domain.POCRunResultPass, "target-1")
		target2 := seedResearchPOCRun(t, st, poc, domain.POCRunModeInScopeTarget, domain.POCRunResultPass, "target-2")
		err := svc.MarkVerifiedFromResearch(ctx, res.ID, []string{target1.ID, target2.ID}, "target only")
		require.ErrorIs(t, err, verify.ErrVerificationIncomplete)
		got, err := st.GetFinding(ctx, res.ID)
		require.NoError(t, err)
		require.Equal(t, domain.FindingStatusCandidate, got.Status)
	})

	t.Run("failed and error runs never count", func(t *testing.T) {
		pass := seedResearchPOCRun(t, st, poc, domain.POCRunModeLabReplica, domain.POCRunResultPass, "lab-pass-1")
		fail := seedResearchPOCRun(t, st, poc, domain.POCRunModeLabReplica, domain.POCRunResultFail, "lab-fail")
		errRun := seedResearchPOCRun(t, st, poc, domain.POCRunModeLabReplica, domain.POCRunResultError, "lab-err")
		err := svc.MarkVerifiedFromResearch(ctx, res.ID, []string{pass.ID, fail.ID, errRun.ID}, "failed included")
		require.ErrorIs(t, err, verify.ErrVerificationIncomplete)
		got, err := st.GetFinding(ctx, res.ID)
		require.NoError(t, err)
		require.Equal(t, domain.FindingStatusCandidate, got.Status)
	})

	t.Run("duplicate run IDs rejected", func(t *testing.T) {
		pass := seedResearchPOCRun(t, st, poc, domain.POCRunModeLabReplica, domain.POCRunResultPass, "lab-dup-1")
		err := svc.MarkVerifiedFromResearch(ctx, res.ID, []string{pass.ID, pass.ID}, "dup")
		require.ErrorIs(t, err, verify.ErrVerificationIncomplete)
	})

	t.Run("out of scope run from another finding rejected", func(t *testing.T) {
		other := makeFinding(t, svc, otherEngID, "Other", domain.VerificationPolicyResearchRepro)
		otherPOC := makePOC(t, svc, other.ID, "script-other", check)
		other1 := seedResearchPOCRun(t, st, otherPOC, domain.POCRunModeLabReplica, domain.POCRunResultPass, "other-1")
		other2 := seedResearchPOCRun(t, st, otherPOC, domain.POCRunModeLabReplica, domain.POCRunResultPass, "other-2")
		err := svc.MarkVerifiedFromResearch(ctx, res.ID, []string{other1.ID, other2.ID}, "out of scope")
		require.ErrorIs(t, err, verify.ErrVerificationIncomplete)
		got, err := st.GetFinding(ctx, res.ID)
		require.NoError(t, err)
		require.Equal(t, domain.FindingStatusCandidate, got.Status)
	})

	t.Run("mismatched verification hash rejected", func(t *testing.T) {
		// A second PoC for the same finding with a different expected check has
		// a different canonical verification hash; combining runs must fail.
		otherCheck := `{"kind":"marker","value":"OTHER"}`
		poc2 := makePOC(t, svc, res.ID, "script-res-2", otherCheck)
		rA := seedResearchPOCRun(t, st, poc, domain.POCRunModeLabReplica, domain.POCRunResultPass, "hash-a")
		rB := seedResearchPOCRun(t, st, poc2, domain.POCRunModeLabReplica, domain.POCRunResultPass, "hash-b")
		err := svc.MarkVerifiedFromResearch(ctx, res.ID, []string{rA.ID, rB.ID}, "mixed hash")
		require.ErrorIs(t, err, verify.ErrVerificationIncomplete)
		got, err := st.GetFinding(ctx, res.ID)
		require.NoError(t, err)
		require.Equal(t, domain.FindingStatusCandidate, got.Status)
	})

	t.Run("tampered POC expected check after passes rejected", func(t *testing.T) {
		tamperedFinding := makeFinding(t, svc, engID, "Tamper", domain.VerificationPolicyResearchRepro)
		tamperedPOC := makePOC(t, svc, tamperedFinding.ID, "script-tamper", check)
		t1 := seedResearchPOCRun(t, st, tamperedPOC, domain.POCRunModeLabReplica, domain.POCRunResultPass, "tamper-1")
		t2 := seedResearchPOCRun(t, st, tamperedPOC, domain.POCRunModeLabReplica, domain.POCRunResultPass, "tamper-2")
		stored, err := st.GetPOC(ctx, tamperedPOC.ID)
		require.NoError(t, err)
		stored.ExpectedCheckJSON = `{"kind":"marker","value":"EVIL"}`
		stored.UpdatedAt = clock
		require.NoError(t, st.UpdatePOC(ctx, *stored))
		err = svc.MarkVerifiedFromResearch(ctx, tamperedFinding.ID, []string{t1.ID, t2.ID}, "tampered")
		require.ErrorIs(t, err, verify.ErrVerificationIncomplete)
		got, err := st.GetFinding(ctx, tamperedFinding.ID)
		require.NoError(t, err)
		require.Equal(t, domain.FindingStatusCandidate, got.Status)
	})

	t.Run("concurrent mark verifies once and appends one event", func(t *testing.T) {
		concFinding := makeFinding(t, svc, engID, "Concurrent research", domain.VerificationPolicyResearchRepro)
		concPOC := makePOC(t, svc, concFinding.ID, "script-conc", check)
		c1 := seedResearchPOCRun(t, st, concPOC, domain.POCRunModeLabReplica, domain.POCRunResultPass, "conc-1")
		c2 := seedResearchPOCRun(t, st, concPOC, domain.POCRunModeLabReplica, domain.POCRunResultPass, "conc-2")
		var wg sync.WaitGroup
		errs := make(chan error, 2)
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs <- svc.MarkVerifiedFromResearch(ctx, concFinding.ID, []string{c1.ID, c2.ID}, "concurrent")
			}()
		}
		wg.Wait()
		close(errs)
		successes := 0
		for err := range errs {
			if err == nil {
				successes++
			}
		}
		require.Equal(t, 1, successes)
		require.Len(t, eventsForFindingByKind(t, st, concFinding.ID, "finding_verified"), 1)
		require.NoError(t, st.VerifyEventChain(ctx))
	})
}

func TestMarkVerifiedFromResearchRejectsReasonWithSecretsRedacted(t *testing.T) {
	ctx := context.Background()
	st := newVerifyStore(t)
	engID := seedVerifyEngagement(t, st, "research-redact")
	clock := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	svc := &verify.Service{Store: st, MinLabReplays: 1, Now: func() time.Time { return clock }}
	f := makeFinding(t, svc, engID, "Research redact", domain.VerificationPolicyResearchRepro)
	p := makePOC(t, svc, f.ID, "script-r", `{"kind":"marker","value":"OK"}`)
	r1 := seedResearchPOCRun(t, st, p, domain.POCRunModeLabReplica, domain.POCRunResultPass, "redact-1")
	r2 := seedResearchPOCRun(t, st, p, domain.POCRunModeLabReplica, domain.POCRunResultPass, "redact-2")
	require.NoError(t, svc.MarkVerifiedFromResearch(ctx, f.ID, []string{r1.ID, r2.ID}, "token=REASONSECRET123"))
	got, err := st.GetFinding(ctx, f.ID)
	require.NoError(t, err)
	require.NotContains(t, got.VerificationRecordJSON, "REASONSECRET123")
	require.True(t, strings.Contains(got.VerificationRecordJSON, "[REDACTED]"))
	evs := eventsForFindingByKind(t, st, f.ID, "finding_verified")
	require.Len(t, evs, 1)
	require.NotContains(t, evs[0].PayloadJSON, "REASONSECRET123")
}
