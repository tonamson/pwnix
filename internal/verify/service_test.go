package verify_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/verify"
)

func newVerifyStore(t *testing.T) *store.Store {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "verify.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func seedVerifyEngagement(t *testing.T, st *store.Store, name string) string {
	t.Helper()
	now := time.Date(2026, 12, 19, 7, 0, 0, 0, time.UTC)
	id := uuid.NewString()
	require.NoError(t, st.CreateEngagement(context.Background(), domain.Engagement{
		ID: id, Name: name, Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	return id
}

func seedVerifyLabEngagement(t *testing.T, st *store.Store, name string) string {
	t.Helper()
	now := time.Date(2026, 12, 19, 7, 0, 0, 0, time.UTC)
	id := uuid.NewString()
	require.NoError(t, st.CreateEngagement(context.Background(), domain.Engagement{
		ID: id, Name: name, Status: domain.EngagementActive, Environment: domain.EnvironmentLab,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	return id
}

func makeFinding(t *testing.T, svc *verify.Service, engagementID, title string, policy domain.VerificationPolicy) domain.Finding {
	t.Helper()
	f, err := svc.CreateFinding(context.Background(), domain.Finding{
		EngagementID: engagementID, RunID: "run-1", NodeID: "node-1",
		Title: title, Severity: domain.SeverityHigh, Status: domain.FindingStatusCandidate,
		Summary: "summary Sup3rSecret!", Impact: "impact", Remediation: "fix",
		VerificationPolicy: policy,
	})
	require.NoError(t, err)
	require.NotEmpty(t, f.ID)
	return f
}

func makePOC(t *testing.T, svc *verify.Service, findingID, script, check string) domain.POC {
	t.Helper()
	return makePOCWithID(t, svc, "", findingID, script, check)
}

func makePOCWithID(t *testing.T, svc *verify.Service, id, findingID, script, check string) domain.POC {
	t.Helper()
	p, err := svc.SubmitPOC(context.Background(), domain.POC{
		ID: id, FindingID: findingID, Title: "PoC Sup3rSecret!", Language: domain.POCLanguagePython,
		ScriptArtifactID: script, Entrypoint: "poc.py", ExpectedCheckJSON: check,
	})
	require.NoError(t, err)
	return p
}

func runPass(t *testing.T, svc *verify.Service, poc domain.POC, mode domain.POCRunMode, result domain.POCRunResult, runID string) domain.POCRun {
	t.Helper()
	run, err := svc.RecordPOCRun(context.Background(), domain.POCRun{
		POCID: poc.ID, FindingID: poc.FindingID, RunID: runID, Mode: mode, Result: result,
	})
	require.NoError(t, err)
	return run
}

func allEvents(t *testing.T, st *store.Store) []domain.Event {
	t.Helper()
	evs, err := st.ListEvents(context.Background(), nil, 0, 1000)
	require.NoError(t, err)
	return evs
}

func eventPayload(t *testing.T, ev domain.Event) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &m))
	return m
}

func eventsForFindingByKind(t *testing.T, st *store.Store, findingID, kind string) []domain.Event {
	t.Helper()
	var out []domain.Event
	for _, ev := range allEvents(t, st) {
		if ev.Kind != kind {
			continue
		}
		if eventPayload(t, ev)["finding_id"] == findingID {
			out = append(out, ev)
		}
	}
	return out
}

func requireNoSecretInEvents(t *testing.T, st *store.Store, secrets ...string) {
	t.Helper()
	for _, ev := range allEvents(t, st) {
		for _, secret := range secrets {
			require.NotContains(t, ev.PayloadJSON, secret, "event %s leaked %q", ev.Kind, secret)
		}
	}
}

func TestVerificationPoliciesZeroOneTwoPasses(t *testing.T) {
	ctx := context.Background()
	st := newVerifyStore(t)
	engID := seedVerifyEngagement(t, st, "policy")
	clock := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	svc := &verify.Service{Store: st, MinLabReplays: 1, Now: func() time.Time { return clock }}
	check := `{"kind":"marker","value":"PWNED"}`

	// --- Standard finding: 0 candidate, in_scope_target never verifies, 1 lab pass verifies.
	std := makeFinding(t, svc, engID, "Standard Sup3rSecret!", domain.VerificationPolicyStandard)
	require.Equal(t, domain.FindingStatusCandidate, std.Status)
	require.Equal(t, domain.VerificationPolicyStandard, std.VerificationPolicy)
	stdPOC := makePOC(t, svc, std.ID, "script-std", check)
	require.Equal(t, domain.POCStatusDraft, stdPOC.Status)
	require.Empty(t, stdPOC.VerificationHash)

	// 0 passes -> candidate.
	got, err := st.GetFinding(ctx, std.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, got.Status)
	require.Empty(t, eventsForFindingByKind(t, st, std.ID, "finding_verified"))

	// 1 in_scope_target pass -> still candidate, still draft.
	targetRun := runPass(t, svc, stdPOC, domain.POCRunModeInScopeTarget, domain.POCRunResultPass, "run-target")
	require.NotEmpty(t, targetRun.ID)
	require.Equal(t, verify.VerificationHash(stdPOC.ID, "script-std", check), targetRun.VerificationHash)
	got, err = st.GetFinding(ctx, std.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, got.Status)
	gotPOC, err := st.GetPOC(ctx, stdPOC.ID)
	require.NoError(t, err)
	require.Equal(t, domain.POCStatusDraft, gotPOC.Status)
	require.Empty(t, gotPOC.VerificationHash)
	require.Len(t, eventsForFindingByKind(t, st, std.ID, "poc_replayed"), 1)
	require.Empty(t, eventsForFindingByKind(t, st, std.ID, "finding_verified"))

	// 1 lab_replica pass -> verified PoC and finding.
	labRun := runPass(t, svc, stdPOC, domain.POCRunModeLabReplica, domain.POCRunResultPass, "run-lab")
	require.Equal(t, verify.VerificationHash(stdPOC.ID, "script-std", check), labRun.VerificationHash)
	got, err = st.GetFinding(ctx, std.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusVerified, got.Status)
	require.Contains(t, got.VerificationRecordJSON, `"status":"verified"`)
	require.Contains(t, got.VerificationRecordJSON, labRun.VerificationHash)
	require.Contains(t, got.VerificationRecordJSON, `"required_lab_replays":1`)
	gotPOC, err = st.GetPOC(ctx, stdPOC.ID)
	require.NoError(t, err)
	require.Equal(t, domain.POCStatusVerified, gotPOC.Status)
	require.Equal(t, verify.VerificationHash(stdPOC.ID, "script-std", check), gotPOC.VerificationHash)
	require.Contains(t, gotPOC.LastRunJSON, labRun.ID)
	require.NotContains(t, gotPOC.LastRunJSON, "Sup3rSecret!")
	require.Len(t, eventsForFindingByKind(t, st, std.ID, "poc_replayed"), 2)
	verifiedEvents := eventsForFindingByKind(t, st, std.ID, "finding_verified")
	require.Len(t, verifiedEvents, 1)
	require.Equal(t, "high", eventPayload(t, verifiedEvents[0])["severity"])
	require.Equal(t, "verified", eventPayload(t, verifiedEvents[0])["status"])
	require.Equal(t, string(domain.VerificationPolicyStandard), eventPayload(t, verifiedEvents[0])["verification_policy"])
	require.Equal(t, labRun.VerificationHash, eventPayload(t, verifiedEvents[0])["verification_hash"])

	// A second passing run does not duplicate finding_verified.
	runPass(t, svc, stdPOC, domain.POCRunModeLabReplica, domain.POCRunResultPass, "run-lab-2")
	require.Len(t, eventsForFindingByKind(t, st, std.ID, "finding_verified"), 1)
	require.Len(t, eventsForFindingByKind(t, st, std.ID, "poc_replayed"), 3)
	gotPOC, err = st.GetPOC(ctx, stdPOC.ID)
	require.NoError(t, err)
	require.Equal(t, labRun.VerificationHash, gotPOC.VerificationHash)

	// --- research_repro: 0/1/2 raw lab passes stay candidate; only the
	// explicit MarkVerifiedFromResearch gate with 2 matching passes verifies.
	res := makeFinding(t, svc, engID, "Research Sup3rSecret!", domain.VerificationPolicyResearchRepro)
	resPOC := makePOC(t, svc, res.ID, "script-res", check)
	gotRes, err := st.GetFinding(ctx, res.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, gotRes.Status)
	require.Equal(t, domain.VerificationPolicyResearchRepro, gotRes.VerificationPolicy)

	r1 := runPass(t, svc, resPOC, domain.POCRunModeLabReplica, domain.POCRunResultPass, "run-res-1")
	gotRes, err = st.GetFinding(ctx, res.ID)
	require.NoError(t, err)
	require.Contains(t, []domain.FindingStatus{domain.FindingStatusCandidate, domain.FindingStatusUnverified}, gotRes.Status)
	require.Equal(t, domain.FindingStatusCandidate, gotRes.Status)
	gotResPOC, err := st.GetPOC(ctx, resPOC.ID)
	require.NoError(t, err)
	require.Equal(t, domain.POCStatusDraft, gotResPOC.Status)
	require.Empty(t, gotResPOC.VerificationHash)
	require.Len(t, eventsForFindingByKind(t, st, res.ID, "poc_replayed"), 1)
	require.Empty(t, eventsForFindingByKind(t, st, res.ID, "finding_verified"))

	r2 := runPass(t, svc, resPOC, domain.POCRunModeLabReplica, domain.POCRunResultPass, "run-res-2")
	gotRes, err = st.GetFinding(ctx, res.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, gotRes.Status, "research_repro raw passes never auto-verify")
	require.Empty(t, eventsForFindingByKind(t, st, res.ID, "finding_verified"))
	require.NoError(t, svc.MarkVerifiedFromResearch(ctx, res.ID, []string{r1.ID, r2.ID}, "two matching lab replays"))
	gotRes, err = st.GetFinding(ctx, res.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusVerified, gotRes.Status)
	require.Contains(t, gotRes.VerificationRecordJSON, `"verification_policy":"research_repro"`)
	gotResPOC, err = st.GetPOC(ctx, resPOC.ID)
	require.NoError(t, err)
	require.Equal(t, domain.POCStatusVerified, gotResPOC.Status)
	require.Equal(t, verify.VerificationHash(resPOC.ID, "script-res", check), gotResPOC.VerificationHash)
	require.Len(t, eventsForFindingByKind(t, st, res.ID, "poc_replayed"), 2)
	require.Len(t, eventsForFindingByKind(t, st, res.ID, "finding_verified"), 1)

	// One research in_scope_target pass never counts even after a lab pass.
	resTarget := makeFinding(t, svc, engID, "Research target", domain.VerificationPolicyResearchRepro)
	resTargetPOC := makePOC(t, svc, resTarget.ID, "script-res-target", check)
	runPass(t, svc, resTargetPOC, domain.POCRunModeLabReplica, domain.POCRunResultPass, "run-rt-1")
	runPass(t, svc, resTargetPOC, domain.POCRunModeInScopeTarget, domain.POCRunResultPass, "run-rt-2")
	gotRT, err := st.GetFinding(ctx, resTarget.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, gotRT.Status)
	require.Empty(t, eventsForFindingByKind(t, st, resTarget.ID, "finding_verified"))

	// --- Custom MinLabReplays=2 standard finding also requires 2 matching passes.
	svc2 := &verify.Service{Store: st, MinLabReplays: 2, Now: func() time.Time { return clock }}
	custom := makeFinding(t, svc2, engID, "Custom two passes", domain.VerificationPolicyStandard)
	customPOC := makePOC(t, svc2, custom.ID, "script-custom", check)
	runPass(t, svc2, customPOC, domain.POCRunModeLabReplica, domain.POCRunResultPass, "run-c-1")
	gotCustom, err := st.GetFinding(ctx, custom.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, gotCustom.Status)
	require.Empty(t, eventsForFindingByKind(t, st, custom.ID, "finding_verified"))
	runPass(t, svc2, customPOC, domain.POCRunModeLabReplica, domain.POCRunResultPass, "run-c-2")
	gotCustom, err = st.GetFinding(ctx, custom.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusVerified, gotCustom.Status)
	require.Len(t, eventsForFindingByKind(t, st, custom.ID, "finding_verified"), 1)

	// --- fail/error never verify; a later lab pass can still verify.
	failF := makeFinding(t, svc, engID, "Fail paths", domain.VerificationPolicyStandard)
	failPOC := makePOC(t, svc, failF.ID, "script-fail", check)
	runPass(t, svc, failPOC, domain.POCRunModeLabReplica, domain.POCRunResultFail, "run-fail")
	gotFail, err := st.GetFinding(ctx, failF.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, gotFail.Status)
	runPass(t, svc, failPOC, domain.POCRunModeLabReplica, domain.POCRunResultError, "run-error")
	gotFail, err = st.GetFinding(ctx, failF.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, gotFail.Status)
	runPass(t, svc, failPOC, domain.POCRunModeInScopeTarget, domain.POCRunResultPass, "run-fail-target")
	gotFail, err = st.GetFinding(ctx, failF.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, gotFail.Status)
	gotFailPOC, err := st.GetPOC(ctx, failPOC.ID)
	require.NoError(t, err)
	require.NotEqual(t, domain.POCStatusVerified, gotFailPOC.Status)
	require.Empty(t, gotFailPOC.VerificationHash)
	require.Empty(t, eventsForFindingByKind(t, st, failF.ID, "finding_verified"))
	require.Len(t, eventsForFindingByKind(t, st, failF.ID, "poc_replayed"), 3)
	runPass(t, svc, failPOC, domain.POCRunModeLabReplica, domain.POCRunResultPass, "run-fail-pass")
	gotFail, err = st.GetFinding(ctx, failF.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusVerified, gotFail.Status)
	require.Len(t, eventsForFindingByKind(t, st, failF.ID, "finding_verified"), 1)

	// Events form a valid hash chain and contain no finding content secrets.
	require.NoError(t, st.VerifyEventChain(ctx))
	requireNoSecretInEvents(t, st, "Sup3rSecret!")
	for _, ev := range allEvents(t, st) {
		require.NotContains(t, ev.PayloadJSON, "summary")
		require.NotContains(t, ev.PayloadJSON, "title")
	}
}

func TestVerificationMatchingIdentityScopeRejectedAndMultiplePOCs(t *testing.T) {
	ctx := context.Background()
	st := newVerifyStore(t)
	engA := seedVerifyEngagement(t, st, "A")
	engB := seedVerifyEngagement(t, st, "B")
	clock := time.Date(2026, 12, 19, 11, 0, 0, 0, time.UTC)
	svc := &verify.Service{Store: st, MinLabReplays: 2, Now: func() time.Time { return clock }}

	// Matching identity requires the same POC and the same script/expected check.
	f := makeFinding(t, svc, engA, "Identity", domain.VerificationPolicyStandard)
	pocA := makePOC(t, svc, f.ID, "script-a", `{"kind":"marker","value":"A"}`)
	pocB := makePOC(t, svc, f.ID, "script-b", `{"kind":"marker","value":"B"}`)
	runA1 := runPass(t, svc, pocA, domain.POCRunModeLabReplica, domain.POCRunResultPass, "run-id-a1")
	runB1 := runPass(t, svc, pocB, domain.POCRunModeLabReplica, domain.POCRunResultPass, "run-id-b1")
	require.NotEqual(t, runA1.VerificationHash, runB1.VerificationHash)
	got, err := st.GetFinding(ctx, f.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, got.Status, "one pass each on different POCs must not combine")
	require.Empty(t, eventsForFindingByKind(t, st, f.ID, "finding_verified"))
	gotA, err := st.GetPOC(ctx, pocA.ID)
	require.NoError(t, err)
	require.Equal(t, domain.POCStatusDraft, gotA.Status)
	gotB, err := st.GetPOC(ctx, pocB.ID)
	require.NoError(t, err)
	require.Equal(t, domain.POCStatusDraft, gotB.Status)

	// Same script but different expected check is a different replay identity.
	pocC := makePOC(t, svc, f.ID, "script-a", `{"kind":"marker","value":"C"}`)
	runPass(t, svc, pocC, domain.POCRunModeLabReplica, domain.POCRunResultPass, "run-id-c1")
	got, err = st.GetFinding(ctx, f.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, got.Status)

	// Second matching pass on pocA verifies pocA and the finding.
	runPass(t, svc, pocA, domain.POCRunModeLabReplica, domain.POCRunResultPass, "run-id-a2")
	got, err = st.GetFinding(ctx, f.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusVerified, got.Status)
	gotA, err = st.GetPOC(ctx, pocA.ID)
	require.NoError(t, err)
	require.Equal(t, domain.POCStatusVerified, gotA.Status)
	gotB, err = st.GetPOC(ctx, pocB.ID)
	require.NoError(t, err)
	require.Equal(t, domain.POCStatusDraft, gotB.Status)
	require.Len(t, eventsForFindingByKind(t, st, f.ID, "finding_verified"), 1)

	// Editing the POC expected check changes the canonical identity; old pass
	// cannot be reused to verify the new identity on the first new pass.
	svcResearch := &verify.Service{Store: st, MinLabReplays: 1, Now: func() time.Time { return clock }}
	rf := makeFinding(t, svcResearch, engA, "Research identity", domain.VerificationPolicyResearchRepro)
	rp := makePOC(t, svcResearch, rf.ID, "script-r", `{"kind":"marker","value":"R1"}`)
	r1 := runPass(t, svcResearch, rp, domain.POCRunModeLabReplica, domain.POCRunResultPass, "run-r-1")
	reloaded, err := st.GetPOC(ctx, rp.ID)
	require.NoError(t, err)
	reloaded.ExpectedCheckJSON = `{"kind":"marker","value":"R2"}`
	require.NoError(t, st.UpdatePOC(ctx, *reloaded))
	r2 := runPass(t, svcResearch, rp, domain.POCRunModeLabReplica, domain.POCRunResultPass, "run-r-2")
	require.NotEqual(t, r1.VerificationHash, r2.VerificationHash)
	gotRF, err := st.GetFinding(ctx, rf.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, gotRF.Status)
	countOld, err := st.CountMatchingLabReplicaPasses(ctx, rp.ID, "script-r", `{"kind":"marker","value":"R1"}`, engA)
	require.NoError(t, err)
	require.Equal(t, 1, countOld)
	countNew, err := st.CountMatchingLabReplicaPasses(ctx, rp.ID, "script-r", `{"kind":"marker","value":"R2"}`, engA)
	require.NoError(t, err)
	require.Equal(t, 1, countNew)
	// A second pass with the new identity + explicit U5 gate verifies; mixing
	// the stale identity run is rejected.
	r3 := runPass(t, svcResearch, rp, domain.POCRunModeLabReplica, domain.POCRunResultPass, "run-r-3")
	gotRF, err = st.GetFinding(ctx, rf.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, gotRF.Status)
	err = svcResearch.MarkVerifiedFromResearch(ctx, rf.ID, []string{r1.ID, r3.ID}, "mixed stale")
	require.ErrorIs(t, err, verify.ErrVerificationIncomplete)
	err = svcResearch.MarkVerifiedFromResearch(ctx, rf.ID, []string{r2.ID, r3.ID}, "new identity")
	require.NoError(t, err)
	gotRF, err = st.GetFinding(ctx, rf.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusVerified, gotRF.Status)
	gotRP, err := st.GetPOC(ctx, rp.ID)
	require.NoError(t, err)
	require.Equal(t, r2.VerificationHash, gotRP.VerificationHash)

	// Out-of-engagement / mismatched POC-finding runs are rejected.
	fA := makeFinding(t, svcResearch, engA, "A only", domain.VerificationPolicyStandard)
	pA := makePOC(t, svcResearch, fA.ID, "script-oa", `{"kind":"marker","value":"OA"}`)
	fB := makeFinding(t, svcResearch, engB, "B only", domain.VerificationPolicyStandard)
	pB := makePOC(t, svcResearch, fB.ID, "script-ob", `{"kind":"marker","value":"OB"}`)
	_, err = svcResearch.RecordPOCRun(ctx, domain.POCRun{POCID: pB.ID, FindingID: fA.ID, Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass})
	require.Error(t, err)
	_, err = svcResearch.RecordPOCRun(ctx, domain.POCRun{POCID: pA.ID, FindingID: fB.ID, Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass})
	require.Error(t, err)
	// Direct store run insertion also enforces matching finding.
	require.Error(t, st.CreatePOCRun(ctx, domain.POCRun{ID: "cross-run", POCID: pB.ID, FindingID: fA.ID, Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass}))
	require.NoError(t, st.CreatePOCRun(ctx, domain.POCRun{ID: "ok-b-run", POCID: pB.ID, FindingID: fB.ID, Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass}))
	nWrongEng, err := st.CountMatchingLabReplicaPasses(ctx, pB.ID, "script-ob", `{"kind":"marker","value":"OB"}`, engA)
	require.NoError(t, err)
	require.Equal(t, 0, nWrongEng)
	nRightEng, err := st.CountMatchingLabReplicaPasses(ctx, pB.ID, "script-ob", `{"kind":"marker","value":"OB"}`, engB)
	require.NoError(t, err)
	require.Equal(t, 1, nRightEng)

	// Verifying fA does not verify fB or vice versa.
	runPass(t, svcResearch, pA, domain.POCRunModeLabReplica, domain.POCRunResultPass, "run-oa-1")
	gotFA, err := st.GetFinding(ctx, fA.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusVerified, gotFA.Status)
	gotFB, err := st.GetFinding(ctx, fB.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, gotFB.Status)

	// Rejected findings are never auto-verified; no finding_verified event.
	rej := makeFinding(t, svcResearch, engA, "Rejected", domain.VerificationPolicyStandard)
	require.NoError(t, svcResearch.OverrideFinding(ctx, rej.ID, domain.FindingStatusRejected, "duplicate"))
	rejPOC := makePOC(t, svcResearch, rej.ID, "script-rej", `{"kind":"marker","value":"REJ"}`)
	runPass(t, svcResearch, rejPOC, domain.POCRunModeLabReplica, domain.POCRunResultPass, "run-rej-1")
	gotRej, err := st.GetFinding(ctx, rej.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusRejected, gotRej.Status)
	require.Empty(t, eventsForFindingByKind(t, st, rej.ID, "finding_verified"))
	require.Len(t, eventsForFindingByKind(t, st, rej.ID, "poc_replayed"), 1)

	// in_scope_target passes never verify even when MinLabReplays=2.
	targetOnly := makeFinding(t, svc, engA, "Target only", domain.VerificationPolicyStandard)
	tp := makePOC(t, svc, targetOnly.ID, "script-target", `{"kind":"marker","value":"T"}`)
	runPass(t, svc, tp, domain.POCRunModeInScopeTarget, domain.POCRunResultPass, "run-t-1")
	runPass(t, svc, tp, domain.POCRunModeInScopeTarget, domain.POCRunResultPass, "run-t-2")
	gotT, err := st.GetFinding(ctx, targetOnly.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, gotT.Status)
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestVerificationOverrideFinding(t *testing.T) {
	ctx := context.Background()
	st := newVerifyStore(t)
	engID := seedVerifyEngagement(t, st, "override")
	clock := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	svc := &verify.Service{Store: st, MinLabReplays: 1, Now: func() time.Time { return clock }}
	f := makeFinding(t, svc, engID, "Override Sup3rSecret!", domain.VerificationPolicyStandard)

	// Invalid reasons/status/not-found are rejected without side effects.
	for _, reason := range []string{"", "   ", "\n\t ", strings.Repeat("x", 1025), "bad\x01reason"} {
		require.Error(t, svc.OverrideFinding(ctx, f.ID, domain.FindingStatusVerified, reason), "reason %q", reason)
	}
	require.Error(t, svc.OverrideFinding(ctx, f.ID, "bogus", "reason"))
	require.ErrorIs(t, svc.OverrideFinding(ctx, "missing", domain.FindingStatusVerified, "reason"), store.ErrNotFound)
	got, err := st.GetFinding(ctx, f.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, got.Status)
	require.Empty(t, eventsForFindingByKind(t, st, f.ID, "finding_override"))

	// Valid override records status + redacted reason and event.
	require.NoError(t, svc.OverrideFinding(ctx, f.ID, domain.FindingStatusVerified, "operator confirmed Authorization: Bearer Sup3rSecret!"))
	got, err = st.GetFinding(ctx, f.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusVerified, got.Status)
	evs := eventsForFindingByKind(t, st, f.ID, "finding_override")
	require.Len(t, evs, 1)
	payload := eventPayload(t, evs[0])
	require.Equal(t, "candidate", payload["previous_status"])
	require.Equal(t, "verified", payload["status"])
	require.Equal(t, string(domain.VerificationPolicyStandard), payload["verification_policy"])
	require.NotContains(t, evs[0].PayloadJSON, "Sup3rSecret!")
	require.Contains(t, evs[0].PayloadJSON, "[REDACTED]")
	require.NotContains(t, evs[0].PayloadJSON, "Override Sup3rSecret!")
	require.Equal(t, domain.EventActorOperator, evs[0].ActorType)

	// Move to rejected (terminal).
	require.NoError(t, svc.OverrideFinding(ctx, f.ID, domain.FindingStatusRejected, "duplicate"))
	got, err = st.GetFinding(ctx, f.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusRejected, got.Status)
	require.Len(t, eventsForFindingByKind(t, st, f.ID, "finding_override"), 2)

	// Any override from rejected is invalid, including rejected -> rejected.
	for _, target := range []domain.FindingStatus{
		domain.FindingStatusCandidate, domain.FindingStatusUnverified,
		domain.FindingStatusVerified, domain.FindingStatusRejected,
	} {
		err := svc.OverrideFinding(ctx, f.ID, target, "try reopen")
		require.ErrorIs(t, err, store.ErrConflict, "target %s", target)
	}
	got, err = st.GetFinding(ctx, f.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusRejected, got.Status)
	require.Len(t, eventsForFindingByKind(t, st, f.ID, "finding_override"), 2)
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestVerificationServiceCRUDValidationAndHook(t *testing.T) {
	ctx := context.Background()
	st := newVerifyStore(t)
	engID := seedVerifyEngagement(t, st, "crud")
	otherEng := seedVerifyEngagement(t, st, "other")
	clock := time.Date(2026, 12, 19, 13, 0, 0, 0, time.UTC)
	svc := &verify.Service{Store: st, MinLabReplays: 0, Now: func() time.Time { return clock }} // <=0 defaults to 1

	// CreateFinding defaults and generated IDs.
	f, err := svc.CreateFinding(ctx, domain.Finding{EngagementID: engID, Title: "CRUD", Severity: domain.SeverityMedium})
	require.NoError(t, err)
	require.NotEmpty(t, f.ID)
	require.Equal(t, domain.FindingStatusCandidate, f.Status)
	require.Equal(t, domain.VerificationPolicyStandard, f.VerificationPolicy)
	require.True(t, f.CreatedAt.Equal(clock))
	require.True(t, f.UpdatedAt.Equal(clock))
	require.Equal(t, "[]", f.CWEIDsJSON)
	duplicate := f
	require.ErrorIs(t, func() error {
		_, err := svc.CreateFinding(ctx, duplicate)
		return err
	}(), store.ErrConflict)
	_, err = svc.CreateFinding(ctx, domain.Finding{EngagementID: engID, Title: "bad", Severity: "urgent"})
	require.Error(t, err)
	_, err = svc.CreateFinding(ctx, domain.Finding{EngagementID: "missing", Title: "bad", Severity: domain.SeverityLow})
	require.Error(t, err)

	// AddEvidence defaults, linking, engagement validation, errors.
	ev, err := svc.AddEvidence(ctx, domain.Evidence{FindingID: f.ID, RunID: "run-1", Kind: domain.EvidenceKindArtifact, Title: "artifact"})
	require.NoError(t, err)
	require.NotEmpty(t, ev.ID)
	require.Equal(t, engID, ev.EngagementID)
	require.Equal(t, domain.EvidenceTrustUntrusted, ev.Trust)
	require.Equal(t, "{}", ev.ProvenanceJSON)
	require.True(t, ev.CreatedAt.Equal(clock))
	evs, err := st.ListEvidenceByFinding(ctx, f.ID)
	require.NoError(t, err)
	require.Len(t, evs, 1)
	_, err = svc.AddEvidence(ctx, domain.Evidence{FindingID: "missing", EngagementID: engID, Kind: domain.EvidenceKindLog})
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = svc.AddEvidence(ctx, domain.Evidence{FindingID: f.ID, EngagementID: otherEng, Kind: domain.EvidenceKindLog})
	require.Error(t, err)
	_, err = svc.AddEvidence(ctx, domain.Evidence{FindingID: f.ID, EngagementID: engID, Kind: "video"})
	require.Error(t, err)
	unlinked, err := svc.AddEvidence(ctx, domain.Evidence{EngagementID: engID, RunID: "run-1", Kind: domain.EvidenceKindLog})
	require.NoError(t, err)
	require.Empty(t, unlinked.FindingID)

	// SubmitPOC defaults and errors.
	poc, err := svc.SubmitPOC(ctx, domain.POC{FindingID: f.ID, Title: "PoC", Language: domain.POCLanguageBash, ScriptArtifactID: "s1", ExpectedCheckJSON: `{"kind":"status","value":"0"}`})
	require.NoError(t, err)
	require.NotEmpty(t, poc.ID)
	require.Equal(t, domain.POCStatusDraft, poc.Status)
	require.Equal(t, "[]", poc.ArgsJSON)
	require.Equal(t, "{}", poc.LastRunJSON)
	require.True(t, poc.CreatedAt.Equal(clock))
	_, err = svc.SubmitPOC(ctx, domain.POC{FindingID: "missing", Title: "PoC", Language: domain.POCLanguageBash})
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = svc.SubmitPOC(ctx, domain.POC{FindingID: f.ID, Title: "PoC", Language: "ruby"})
	require.Error(t, err)

	// RecordPOCRun errors for missing/unknown records.
	_, err = svc.RecordPOCRun(ctx, domain.POCRun{POCID: poc.ID, FindingID: "missing", Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass})
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = svc.RecordPOCRun(ctx, domain.POCRun{POCID: "missing", FindingID: f.ID, Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass})
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = svc.RecordPOCRun(ctx, domain.POCRun{POCID: poc.ID, FindingID: f.ID, Mode: domain.POCRunModeLabReplica, Result: "ok"})
	require.Error(t, err)
	_, err = svc.RecordPOCRun(ctx, domain.POCRun{POCID: poc.ID, FindingID: f.ID, Mode: "live", Result: domain.POCRunResultPass})
	require.Error(t, err)

	// Nil/unconfigured service fails closed.
	var nilSvc *verify.Service
	_, err = nilSvc.CreateFinding(ctx, domain.Finding{})
	require.Error(t, err)
	_, err = nilSvc.RecordPOCRun(ctx, domain.POCRun{})
	require.Error(t, err)
	require.Error(t, nilSvc.OverrideFinding(ctx, f.ID, domain.FindingStatusVerified, "r"))
	require.Error(t, nilSvc.MarkVerifiedFromResearch(ctx, f.ID, []string{"r1", "r2"}, "reason"))
	err = svc.MarkVerifiedFromResearch(ctx, f.ID, []string{"r1", "r2"}, "reason")
	require.Error(t, err, "standard finding must not verify through research hook")

	// RequiredLabReplays policy matrix.
	standard := domain.Finding{VerificationPolicy: domain.VerificationPolicyStandard}
	standardDefault := domain.Finding{}
	research := domain.Finding{VerificationPolicy: domain.VerificationPolicyResearchRepro}
	for _, tc := range []struct {
		min      int
		standard int
		research int
	}{
		{-3, 1, 2}, {0, 1, 2}, {1, 1, 2}, {2, 2, 2}, {3, 3, 3},
	} {
		s := &verify.Service{MinLabReplays: tc.min}
		require.Equal(t, tc.standard, s.RequiredLabReplays(standard), "min=%d standard", tc.min)
		require.Equal(t, tc.standard, s.RequiredLabReplays(standardDefault), "min=%d default", tc.min)
		require.Equal(t, tc.research, s.RequiredLabReplays(research), "min=%d research", tc.min)
	}
	require.Equal(t, 1, nilSvc.RequiredLabReplays(standard))
	require.Equal(t, 2, nilSvc.RequiredLabReplays(research))
}

func TestVerificationConcurrentRunsAndIdempotency(t *testing.T) {
	ctx := context.Background()
	st := newVerifyStore(t)
	engID := seedVerifyEngagement(t, st, "concurrent")
	clock := time.Date(2026, 12, 19, 14, 0, 0, 0, time.UTC)
	svc := &verify.Service{Store: st, MinLabReplays: 2, Now: func() time.Time { return clock }}
	check := `{"kind":"marker","value":"CONC"}`
	f := makeFinding(t, svc, engID, "Concurrent", domain.VerificationPolicyStandard)
	poc := makePOC(t, svc, f.ID, "script-conc", check)

	const n = 4
	var wg sync.WaitGroup
	errs := make(chan error, n)
	runs := make(chan string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := uuid.NewString()
			run, err := svc.RecordPOCRun(ctx, domain.POCRun{
				ID: id, POCID: poc.ID, FindingID: f.ID, RunID: "run-1",
				Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass,
			})
			if err != nil {
				errs <- err
				return
			}
			runs <- run.ID
		}(i)
	}
	wg.Wait()
	close(errs)
	close(runs)
	for err := range errs {
		require.NoError(t, err)
	}
	seen := map[string]bool{}
	for id := range runs {
		require.False(t, seen[id])
		seen[id] = true
	}
	require.Len(t, seen, n)

	got, err := st.GetFinding(ctx, f.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusVerified, got.Status)
	gotPOC, err := st.GetPOC(ctx, poc.ID)
	require.NoError(t, err)
	require.Equal(t, domain.POCStatusVerified, gotPOC.Status)
	expectedHash := verify.VerificationHash(poc.ID, "script-conc", check)
	require.Equal(t, expectedHash, gotPOC.VerificationHash)
	listedRuns, err := st.ListPOCRunByFinding(ctx, f.ID)
	require.NoError(t, err)
	require.Len(t, listedRuns, n)
	for _, r := range listedRuns {
		require.Equal(t, expectedHash, r.VerificationHash)
	}
	require.Len(t, eventsForFindingByKind(t, st, f.ID, "poc_replayed"), n)
	require.Len(t, eventsForFindingByKind(t, st, f.ID, "finding_verified"), 1)
	require.NoError(t, st.VerifyEventChain(ctx))

	// Duplicate run ID is rejected without adding rows/events, sequentially
	// and concurrently.
	dupID := uuid.NewString()
	_, err = svc.RecordPOCRun(ctx, domain.POCRun{ID: dupID, POCID: poc.ID, FindingID: f.ID, Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass})
	require.NoError(t, err)
	beforeRuns, err := st.ListPOCRunByFinding(ctx, f.ID)
	require.NoError(t, err)
	beforeEvents := len(allEvents(t, st))
	_, err = svc.RecordPOCRun(ctx, domain.POCRun{ID: dupID, POCID: poc.ID, FindingID: f.ID, Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass})
	require.ErrorIs(t, err, store.ErrConflict)
	afterRuns, err := st.ListPOCRunByFinding(ctx, f.ID)
	require.NoError(t, err)
	require.Len(t, afterRuns, len(beforeRuns))
	require.Len(t, allEvents(t, st), beforeEvents)

	// Concurrent duplicate ID: exactly one success.
	dup2 := uuid.NewString()
	var wg2 sync.WaitGroup
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg2.Add(1)
		go func() {
			defer wg2.Done()
			_, err := svc.RecordPOCRun(ctx, domain.POCRun{ID: dup2, POCID: poc.ID, FindingID: f.ID, Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass})
			results <- err
		}()
	}
	wg2.Wait()
	close(results)
	succ, conflict := 0, 0
	for err := range results {
		if err == nil {
			succ++
		} else if strings.Contains(err.Error(), "conflict") {
			conflict++
		} else {
			require.NoError(t, err)
		}
	}
	require.Equal(t, 1, succ)
	require.Equal(t, 1, conflict)
	require.NoError(t, st.VerifyEventChain(ctx))
	require.Len(t, eventsForFindingByKind(t, st, f.ID, "finding_verified"), 1)
}

func TestVerificationTargetVerificationFlag(t *testing.T) {
	ctx := context.Background()
	st := newVerifyStore(t)
	engID := seedVerifyEngagement(t, st, "target")
	clock := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	check := `{"kind":"marker","value":"PWNED"}`

	// Flag OFF (default): a passing in_scope_target replay stays unverified.
	off := &verify.Service{Store: st, MinLabReplays: 1, Now: func() time.Time { return clock }}
	f1 := makeFinding(t, off, engID, "Target off Sup3rSecret!", domain.VerificationPolicyStandard)
	p1 := makePOC(t, off, f1.ID, "script-off", check)
	runPass(t, off, p1, domain.POCRunModeInScopeTarget, domain.POCRunResultPass, "run-off-target")
	got1, err := st.GetFinding(ctx, f1.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, got1.Status)
	p1got, err := st.GetPOC(ctx, p1.ID)
	require.NoError(t, err)
	require.Equal(t, domain.POCStatusDraft, p1got.Status)

	// Flag ON + lab environment: a passing in_scope_target replay verifies and
	// records the mode. Live-target auto-verify is gated to lab environments.
	labID := seedVerifyLabEngagement(t, st, "target-lab")
	on := &verify.Service{Store: st, MinLabReplays: 1, AllowTargetVerification: true, Now: func() time.Time { return clock }}
	f2 := makeFinding(t, on, labID, "Target on Sup3rSecret!", domain.VerificationPolicyStandard)
	p2 := makePOC(t, on, f2.ID, "script-on", check)
	run2 := runPass(t, on, p2, domain.POCRunModeInScopeTarget, domain.POCRunResultPass, "run-on-target")
	got2, err := st.GetFinding(ctx, f2.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusVerified, got2.Status)
	require.Contains(t, got2.VerificationRecordJSON, `"status":"verified"`)
	require.Contains(t, got2.VerificationRecordJSON, `"mode":"in_scope_target"`)
	require.Contains(t, got2.VerificationRecordJSON, run2.VerificationHash)
	require.NotContains(t, got2.VerificationRecordJSON, "Sup3rSecret!")
	p2got, err := st.GetPOC(ctx, p2.ID)
	require.NoError(t, err)
	require.Equal(t, domain.POCStatusVerified, p2got.Status)
	require.Len(t, eventsForFindingByKind(t, st, f2.ID, "finding_verified"), 1)

	// Flag ON but a REAL (production) target never auto-verifies on a live
	// in_scope_target replay: the operator must verify it manually.
	fProd := makeFinding(t, on, engID, "Target prod Sup3rSecret!", domain.VerificationPolicyStandard)
	pProd := makePOC(t, on, fProd.ID, "script-prod", check)
	runPass(t, on, pProd, domain.POCRunModeInScopeTarget, domain.POCRunResultPass, "run-on-prod")
	gotProd, err := st.GetFinding(ctx, fProd.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, gotProd.Status)

	// Flag ON but a fail result never verifies.
	f3 := makeFinding(t, on, engID, "Target fail Sup3rSecret!", domain.VerificationPolicyStandard)
	p3 := makePOC(t, on, f3.ID, "script-fail", check)
	runPass(t, on, p3, domain.POCRunModeInScopeTarget, domain.POCRunResultFail, "run-on-fail")
	got3, err := st.GetFinding(ctx, f3.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, got3.Status)

	// Flag ON but research_repro is unaffected: a single target pass never verifies.
	f4 := makeFinding(t, on, engID, "Target research Sup3rSecret!", domain.VerificationPolicyResearchRepro)
	p4 := makePOC(t, on, f4.ID, "script-res-t", check)
	runPass(t, on, p4, domain.POCRunModeInScopeTarget, domain.POCRunResultPass, "run-on-res")
	got4, err := st.GetFinding(ctx, f4.ID)
	require.NoError(t, err)
	require.NotEqual(t, domain.FindingStatusVerified, got4.Status)

	require.NoError(t, st.VerifyEventChain(ctx))
}
