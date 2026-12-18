package store

import (
	"context"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
)

// V2 U1 Task 10: attack timeline, persistence, cleanup, case links and
// experiment store tests.

func seedAttackCaseItem(t *testing.T, st *Store, id, runID string, kind domain.CaseKind, createdAt time.Time) {
	t.Helper()
	require.NoError(t, st.CreateCaseItem(context.Background(), domain.CaseItem{
		ID: id, RunID: runID, Kind: kind, Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen,
		Title: "case " + id, ContentJSON: "{}", ArtifactRefsJSON: "[]",
		CreatedAt: createdAt, UpdatedAt: createdAt,
	}))
}

func TestCleanupActionLifecycleAndAttestation(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)

	ca := domain.CleanupAction{
		ID: "clean-1", EngagementID: engID, RunID: "run-1",
		Kind: domain.CleanupKindSession, TargetRef: "session:sess-1",
		Status: domain.CleanupStatusPending,
	}
	require.NoError(t, st.CreateCleanupAction(ctx, ca))
	require.NoError(t, st.UpdateCleanupAction(ctx, ca.ID, domain.CleanupStatusRunning, "", ""))
	running, err := st.GetCleanupAction(ctx, ca.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CleanupStatusRunning, running.Status)
	require.Equal(t, "{}", running.AttestationJSON)
	require.Equal(t, "", running.ResultArtifactID)

	require.NoError(t, st.UpdateCleanupAction(ctx, ca.ID, domain.CleanupStatusDone, "art-result", `{"verified":true}`))
	got, err := st.GetCleanupAction(ctx, ca.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CleanupStatusDone, got.Status)
	require.Equal(t, "art-result", got.ResultArtifactID)
	require.Equal(t, `{"verified":true}`, got.AttestationJSON)
	require.Equal(t, domain.CleanupKindSession, got.Kind)
	require.Equal(t, "session:sess-1", got.TargetRef)
	require.False(t, got.CreatedAt.IsZero())
	require.False(t, got.UpdatedAt.IsZero())
	require.Equal(t, time.UTC, got.CreatedAt.Location())
	require.Equal(t, time.UTC, got.UpdatedAt.Location())

	// Persistence rollback transition.
	cleanupP := domain.CleanupAction{
		ID: "clean-persist", EngagementID: engID, RunID: "run-1",
		Kind: domain.CleanupKindPersistence, TargetRef: "host:dc01", Status: domain.CleanupStatusPending,
	}
	require.NoError(t, st.CreateCleanupAction(ctx, cleanupP))
	pi := domain.PersistenceItem{
		ID: "persist-1", EngagementID: engID, RunID: "run-1", TechniqueID: "T1053.005",
		Target: "dc01", Description: "scheduled task", CleanupActionID: cleanupP.ID,
	}
	require.NoError(t, st.CreatePersistenceItem(ctx, pi))
	require.NoError(t, st.UpdatePersistenceRollbackStatus(ctx, pi.ID, domain.RollbackStatusDone))
	items, err := st.ListPersistenceItemsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.Equal(t, domain.RollbackStatusDone, items[0].RollbackStatus)
	require.Equal(t, cleanupP.ID, items[0].CleanupActionID)

	// Case link + experiment round trip.
	t0 := time.Date(2020, 1, 2, 12, 0, 0, 0, time.UTC)
	seedAttackCaseItem(t, st, "hyp-1", "run-1", domain.CaseHypothesis, t0)
	seedAttackCaseItem(t, st, "hyp-child", "run-1", domain.CaseHypothesis, t0.Add(time.Second))
	link := domain.CaseLink{ID: "link-1", FromCaseID: "hyp-1", ToCaseID: "hyp-child", Kind: domain.CaseLinkHypothesisParent}
	require.NoError(t, st.CreateCaseLink(ctx, link))
	links, err := st.ListCaseLinks(ctx, "hyp-1")
	require.NoError(t, err)
	require.Len(t, links, 1)
	require.Equal(t, link.ID, links[0].ID)

	exp := domain.Experiment{
		ID: "exp-1", RunID: "run-1", NodeID: "node-1", HypothesisID: "hyp-1",
		SetupJSON: `{"kind":"differential"}`, Status: domain.ExperimentStatusPending,
	}
	require.NoError(t, st.CreateExperiment(ctx, exp))
	exp.Status = domain.ExperimentStatusRunning
	require.NoError(t, st.UpdateExperiment(ctx, exp))
	exp.Status = domain.ExperimentStatusCompleted
	exp.ResultJSON = `{"supported":true}`
	exp.EvidenceIDsJSON = `["ev-1"]`
	require.NoError(t, st.UpdateExperiment(ctx, exp))
	exps, err := st.ListExperimentsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, exps, 1)
	require.Equal(t, domain.ExperimentStatusCompleted, exps[0].Status)
	require.Equal(t, `{"supported":true}`, exps[0].ResultJSON)
	require.Equal(t, `["ev-1"]`, exps[0].EvidenceIDsJSON)
}

func TestAttackStepCreateListValidationAndCascade(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	otherEng := seedV2Engagement(t, st)
	t0 := time.Date(2020, 1, 2, 8, 0, 0, 0, time.UTC)
	offsetZone := time.FixedZone("ICT", 7*3600)

	// Full row round trip; zero evidence JSON defaults to [] and UTC timestamp.
	full := domain.AttackStep{
		ID: "as-full", EngagementID: engID, RunID: "run-1", NodeID: "node-1",
		EventID: "evt-1", InvocationID: "inv-1", SessionID: "sess-1",
		Tactic: "execution", TechniqueID: "T1059.001", TechniqueName: "PowerShell",
		Platform: "windows", Target: "dc01", Outcome: "success",
		Timestamp:       t0.In(offsetZone),
		EvidenceRefJSON: `["art-1","ev-1"]`,
	}
	require.NoError(t, st.CreateAttackStep(ctx, full))

	minimal := domain.AttackStep{
		ID: "as-min", EngagementID: engID, RunID: "run-1",
		Tactic: "discovery", TechniqueID: "T1046",
	}
	require.NoError(t, st.CreateAttackStep(ctx, minimal))
	gotMin, err := st.ListAttackStepsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, gotMin, 2)
	// Minimal got now() which is after t0? Use explicit times for ordering
	// checks below; find by ID here.
	var minRow *domain.AttackStep
	for i := range gotMin {
		if gotMin[i].ID == "as-min" {
			minRow = &gotMin[i]
		}
	}
	require.NotNil(t, minRow)
	require.Equal(t, "[]", minRow.EvidenceRefJSON)
	require.False(t, minRow.Timestamp.IsZero())
	require.Equal(t, time.UTC, minRow.Timestamp.Location())

	// Deterministic ordering by timestamp then id and run isolation.
	require.NoError(t, st.CreateAttackStep(ctx, domain.AttackStep{
		ID: "as-b", EngagementID: engID, RunID: "run-1", Tactic: "persistence",
		TechniqueID: "T1053.005", Timestamp: t0,
	}))
	require.NoError(t, st.CreateAttackStep(ctx, domain.AttackStep{
		ID: "as-a", EngagementID: engID, RunID: "run-1", Tactic: "persistence",
		TechniqueID: "T1053.005", Timestamp: t0,
	}))
	require.NoError(t, st.CreateAttackStep(ctx, domain.AttackStep{
		ID: "as-other-run", EngagementID: engID, RunID: "run-2", Tactic: "credential-access",
		TechniqueID: "T1003.006", Timestamp: t0.Add(-time.Hour),
	}))
	require.NoError(t, st.CreateAttackStep(ctx, domain.AttackStep{
		ID: "as-other-eng", EngagementID: otherEng, RunID: "run-x", Tactic: "reconnaissance",
		TechniqueID: "T1595", Timestamp: t0,
	}))

	byRun, err := st.ListAttackStepsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, byRun, 4)
	require.Equal(t, []string{"as-a", "as-b", "as-full", "as-min"}, []string{byRun[0].ID, byRun[1].ID, byRun[2].ID, byRun[3].ID})
	require.True(t, byRun[2].Timestamp.Equal(t0), "explicit offset timestamp normalizes to the same UTC instant")
	require.Equal(t, time.UTC, byRun[2].Timestamp.Location())
	require.Equal(t, `["art-1","ev-1"]`, byRun[2].EvidenceRefJSON)

	byEng, err := st.ListAttackStepsByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Len(t, byEng, 5)
	require.Equal(t, "as-other-run", byEng[0].ID)
	otherList, err := st.ListAttackStepsByEngagement(ctx, otherEng)
	require.NoError(t, err)
	require.Len(t, otherList, 1)
	missing, err := st.ListAttackStepsByRun(ctx, "missing-run")
	require.NoError(t, err)
	require.NotNil(t, missing)
	require.Empty(t, missing)

	// Duplicate primary key -> ErrConflict; unknown engagement -> FK error.
	require.ErrorIs(t, st.CreateAttackStep(ctx, full), ErrConflict)
	err = st.CreateAttackStep(ctx, domain.AttackStep{
		ID: "as-orphan", EngagementID: "missing-eng", Tactic: "execution", TechniqueID: "T1059",
	})
	require.Error(t, err)

	// Validation failures.
	for name, bad := range map[string]domain.AttackStep{
		"missing id":          {EngagementID: engID, Tactic: "execution", TechniqueID: "T1059"},
		"missing engagement":  {ID: "bad-1", Tactic: "execution", TechniqueID: "T1059"},
		"missing tactic":      {ID: "bad-2", EngagementID: engID, TechniqueID: "T1059"},
		"bad technique":       {ID: "bad-3", EngagementID: engID, Tactic: "execution", TechniqueID: "T-Rex"},
		"short technique":     {ID: "bad-4", EngagementID: engID, Tactic: "execution", TechniqueID: "T105"},
		"long technique":      {ID: "bad-5", EngagementID: engID, Tactic: "execution", TechniqueID: "T1059.01"},
		"bad evidence json":   {ID: "bad-6", EngagementID: engID, Tactic: "execution", TechniqueID: "T1059", EvidenceRefJSON: `{}`},
		"invalid evidence":    {ID: "bad-7", EngagementID: engID, Tactic: "execution", TechniqueID: "T1059", EvidenceRefJSON: `not-json`},
		"secret evidence key": {ID: "bad-8", EngagementID: engID, Tactic: "execution", TechniqueID: "T1059", EvidenceRefJSON: `[{"password":"x"}]`},
		"control in target":   {ID: "bad-9", EngagementID: engID, Tactic: "execution", TechniqueID: "T1059", Target: "x\x00y"},
		"bad session id":      {ID: "bad-10", EngagementID: engID, Tactic: "execution", TechniqueID: "T1059", SessionID: "bad\x01id"},
	} {
		require.Error(t, st.CreateAttackStep(ctx, bad), name)
	}

	// Parameterized SQL: quote/comment payload round-trips and does not drop table.
	inj := domain.AttackStep{
		ID: "as-inj", EngagementID: engID, RunID: "run-inj", Tactic: "execution",
		TechniqueID: "T1059", Target: `dc01'; DROP TABLE attack_steps;--`,
	}
	require.NoError(t, st.CreateAttackStep(ctx, inj))
	injList, err := st.ListAttackStepsByRun(ctx, "run-inj")
	require.NoError(t, err)
	require.Len(t, injList, 1)
	require.Equal(t, inj.Target, injList[0].Target)
	require.True(t, tableExists(t, st.DB(), "attack_steps"))

	// Deleting engagement cascades attack steps.
	require.NoError(t, st.DeleteEngagement(ctx, otherEng))
	otherList, err = st.ListAttackStepsByEngagement(ctx, otherEng)
	require.NoError(t, err)
	require.Empty(t, otherList)
}

func TestAttackPersistenceItemsValidationAndRollbackTransitions(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	otherEng := seedV2Engagement(t, st)
	t0 := time.Date(2020, 1, 2, 9, 0, 0, 0, time.UTC)

	ca := domain.CleanupAction{
		ID: "clean-for-persist", EngagementID: engID, RunID: "run-1",
		Kind: domain.CleanupKindPersistence, TargetRef: "host:dc01",
	}
	require.NoError(t, st.CreateCleanupAction(ctx, ca))

	item := domain.PersistenceItem{
		ID: "persist-full", EngagementID: engID, RunID: "run-1",
		TechniqueID: "T1136.001", Target: "dc01", Description: "local backdoor account",
		ArtifactID: "art-1", InstalledAt: t0, CleanupActionID: ca.ID,
		DetectionGuidance: "monitor local account creation",
		CreatedAt:         t0, UpdatedAt: t0,
	}
	require.NoError(t, st.CreatePersistenceItem(ctx, item))

	// Default status pending and empty cleanup_action_id normalized to NULL.
	minimal := domain.PersistenceItem{
		ID: "persist-min", EngagementID: engID, RunID: "run-1",
		TechniqueID: "T1547.001", Target: "dc01",
	}
	require.NoError(t, st.CreatePersistenceItem(ctx, minimal))

	byRun, err := st.ListPersistenceItemsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, byRun, 2)
	require.Equal(t, []string{"persist-full", "persist-min"}, []string{byRun[0].ID, byRun[1].ID})
	require.Equal(t, domain.RollbackStatusPending, byRun[0].RollbackStatus)
	require.Equal(t, ca.ID, byRun[0].CleanupActionID)
	require.True(t, byRun[0].InstalledAt.Equal(t0))
	require.Equal(t, domain.RollbackStatusPending, byRun[1].RollbackStatus)
	require.Equal(t, "", byRun[1].CleanupActionID)
	require.True(t, byRun[1].InstalledAt.IsZero())
	require.False(t, byRun[1].CreatedAt.IsZero())
	other, err := st.ListPersistenceItemsByRun(ctx, "run-other")
	require.NoError(t, err)
	require.NotNil(t, other)
	require.Empty(t, other)

	// Validation and FKs.
	for name, bad := range map[string]domain.PersistenceItem{
		"missing id":         {EngagementID: engID, TechniqueID: "T1059", Target: "t"},
		"missing engagement": {ID: "p-bad-1", TechniqueID: "T1059", Target: "t"},
		"missing technique":  {ID: "p-bad-2", EngagementID: engID, Target: "t"},
		"bad technique":      {ID: "p-bad-3", EngagementID: engID, TechniqueID: "T-Rex", Target: "t"},
		"missing target":     {ID: "p-bad-4", EngagementID: engID, TechniqueID: "T1059"},
		"bad rollback":       {ID: "p-bad-5", EngagementID: engID, TechniqueID: "T1059", Target: "t", RollbackStatus: "unknown"},
		"bad artifact id":    {ID: "p-bad-6", EngagementID: engID, TechniqueID: "T1059", Target: "t", ArtifactID: "bad\x01id"},
		"missing cleanup fk": {ID: "p-bad-7", EngagementID: engID, TechniqueID: "T1059", Target: "t", CleanupActionID: "missing"},
		"missing engag fk":   {ID: "p-bad-8", EngagementID: "missing", TechniqueID: "T1059", Target: "t"},
	} {
		require.Error(t, st.CreatePersistenceItem(ctx, bad), name)
	}
	require.ErrorIs(t, st.CreatePersistenceItem(ctx, item), ErrConflict)

	// Rollback transitions: pending -> failed -> pending -> done; same status
	// idempotent; terminal done cannot move.
	require.NoError(t, st.UpdatePersistenceRollbackStatus(ctx, "persist-min", domain.RollbackStatusFailed))
	require.NoError(t, st.UpdatePersistenceRollbackStatus(ctx, "persist-min", domain.RollbackStatusPending))
	require.NoError(t, st.UpdatePersistenceRollbackStatus(ctx, "persist-min", domain.RollbackStatusDone))
	require.NoError(t, st.UpdatePersistenceRollbackStatus(ctx, "persist-min", domain.RollbackStatusDone))
	require.ErrorIs(t, st.UpdatePersistenceRollbackStatus(ctx, "persist-min", domain.RollbackStatusPending), ErrConflict)
	require.ErrorIs(t, st.UpdatePersistenceRollbackStatus(ctx, "persist-min", domain.RollbackStatusFailed), ErrConflict)
	require.Error(t, st.UpdatePersistenceRollbackStatus(ctx, "persist-min", "bogus"))
	require.ErrorIs(t, st.UpdatePersistenceRollbackStatus(ctx, "missing", domain.RollbackStatusDone), ErrNotFound)

	// not_required is terminal.
	require.NoError(t, st.UpdatePersistenceRollbackStatus(ctx, "persist-full", domain.RollbackStatusNotRequired))
	require.ErrorIs(t, st.UpdatePersistenceRollbackStatus(ctx, "persist-full", domain.RollbackStatusDone), ErrConflict)

	// Deleting the cleanup action sets persistence cleanup_action_id to NULL.
	require.NoError(t, st.CreateCleanupAction(ctx, domain.CleanupAction{
		ID: "clean-unlink", EngagementID: engID, RunID: "run-unlink",
		Kind: domain.CleanupKindFile, TargetRef: "file:/tmp/x",
	}))
	require.NoError(t, st.CreatePersistenceItem(ctx, domain.PersistenceItem{
		ID: "persist-unlink", EngagementID: engID, RunID: "run-unlink",
		TechniqueID: "T1059", Target: "host", CleanupActionID: "clean-unlink",
	}))
	_, err = st.DB().ExecContext(ctx, `DELETE FROM cleanup_actions WHERE id=?`, "clean-unlink")
	require.NoError(t, err)
	unlinked, err := st.ListPersistenceItemsByRun(ctx, "run-unlink")
	require.NoError(t, err)
	require.Len(t, unlinked, 1)
	require.Equal(t, "", unlinked[0].CleanupActionID)

	// Engagement cascade removes persistence items and cleanup actions.
	require.NoError(t, st.CreateAttackStep(ctx, domain.AttackStep{
		ID: "as-other", EngagementID: otherEng, Tactic: "execution", TechniqueID: "T1059",
	}))
	require.NoError(t, st.CreateCleanupAction(ctx, domain.CleanupAction{
		ID: "clean-other", EngagementID: otherEng, RunID: "run-x",
		Kind: domain.CleanupKindSession, TargetRef: "session:x",
	}))
	require.NoError(t, st.CreatePersistenceItem(ctx, domain.PersistenceItem{
		ID: "persist-other", EngagementID: otherEng, RunID: "run-x",
		TechniqueID: "T1059", Target: "host",
	}))
	require.NoError(t, st.DeleteEngagement(ctx, otherEng))
	other, err = st.ListPersistenceItemsByRun(ctx, "run-x")
	require.NoError(t, err)
	require.Empty(t, other)
	otherActions, err := st.ListCleanupActionsByRun(ctx, "run-x")
	require.NoError(t, err)
	require.Empty(t, otherActions)
}

func TestAttackCleanupActionsValidationTransitionsAndLists(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	otherEng := seedV2Engagement(t, st)
	t0 := time.Date(2020, 1, 2, 10, 0, 0, 0, time.UTC)

	// Creation defaults + optional full data.
	ca := domain.CleanupAction{
		ID: "clean-defaults", EngagementID: engID, RunID: "run-1",
		Kind: domain.CleanupKindDNS, TargetRef: "dns:lab.test",
		CreatedAt: t0, UpdatedAt: t0,
	}
	require.NoError(t, st.CreateCleanupAction(ctx, ca))
	got, err := st.GetCleanupAction(ctx, ca.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CleanupStatusPending, got.Status)
	require.Equal(t, "{}", got.CommandJSON)
	require.Equal(t, "{}", got.AttestationJSON)
	require.True(t, got.CreatedAt.Equal(t0))
	require.True(t, got.UpdatedAt.Equal(t0))

	full := domain.CleanupAction{
		ID: "clean-full", EngagementID: engID, RunID: "run-1",
		Kind: domain.CleanupKindCloudResource, TargetRef: "aws:i-123",
		CommandJSON: `{"command":["delete","i-123"],"credential_ref":"cred-1"}`,
		Status:      domain.CleanupStatusPending,
		CreatedAt:   t0.Add(time.Minute), UpdatedAt: t0.Add(time.Minute),
	}
	require.NoError(t, st.CreateCleanupAction(ctx, full))

	// Validation cases.
	for name, bad := range map[string]domain.CleanupAction{
		"missing id":            {EngagementID: engID, Kind: domain.CleanupKindSession, TargetRef: "t"},
		"missing engagement":    {ID: "c-bad-1", Kind: domain.CleanupKindSession, TargetRef: "t"},
		"missing kind":          {ID: "c-bad-2", EngagementID: engID, TargetRef: "t"},
		"bad kind":              {ID: "c-bad-3", EngagementID: engID, Kind: "bogus", TargetRef: "t"},
		"missing target":        {ID: "c-bad-4", EngagementID: engID, Kind: domain.CleanupKindFile},
		"bad status":            {ID: "c-bad-5", EngagementID: engID, Kind: domain.CleanupKindFile, TargetRef: "t", Status: "zombie"},
		"bad command json":      {ID: "c-bad-6", EngagementID: engID, Kind: domain.CleanupKindFile, TargetRef: "t", CommandJSON: `[]`},
		"invalid command json":  {ID: "c-bad-7", EngagementID: engID, Kind: domain.CleanupKindFile, TargetRef: "t", CommandJSON: `not-json`},
		"secret command key":    {ID: "c-bad-8", EngagementID: engID, Kind: domain.CleanupKindFile, TargetRef: "t", CommandJSON: `{"password":"x"}`},
		"nested secret key":     {ID: "c-bad-9", EngagementID: engID, Kind: domain.CleanupKindFile, TargetRef: "t", CommandJSON: `{"nested":{"api_key":"x"}}`},
		"bad attestation json":  {ID: "c-bad-10", EngagementID: engID, Kind: domain.CleanupKindFile, TargetRef: "t", AttestationJSON: `"x"`},
		"bad artifact id":       {ID: "c-bad-11", EngagementID: engID, Kind: domain.CleanupKindFile, TargetRef: "t", ResultArtifactID: "bad\x01id"},
		"missing engagement fk": {ID: "c-bad-12", EngagementID: "missing", Kind: domain.CleanupKindFile, TargetRef: "t"},
	} {
		require.Error(t, st.CreateCleanupAction(ctx, bad), name)
	}
	require.ErrorIs(t, st.CreateCleanupAction(ctx, ca), ErrConflict)
	_, err = st.GetCleanupAction(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	// Invalid update cases.
	require.NoError(t, st.UpdateCleanupAction(ctx, "clean-defaults", domain.CleanupStatusRunning, "", ""))
	require.ErrorIs(t, st.UpdateCleanupAction(ctx, "clean-defaults", domain.CleanupStatusPending, "", ""), ErrConflict)
	require.Error(t, st.UpdateCleanupAction(ctx, "clean-defaults", "bogus", "", ""))
	require.Error(t, st.UpdateCleanupAction(ctx, "clean-defaults", domain.CleanupStatusDone, "bad\x01id", `{}`))
	require.Error(t, st.UpdateCleanupAction(ctx, "clean-defaults", domain.CleanupStatusDone, "", `[]`))
	require.Error(t, st.UpdateCleanupAction(ctx, "clean-defaults", domain.CleanupStatusDone, "", `{"password":"x"}`))
	require.ErrorIs(t, st.UpdateCleanupAction(ctx, "missing", domain.CleanupStatusRunning, "", ""), ErrNotFound)

	// Error-state attestation JSON round-trips.
	require.NoError(t, st.UpdateCleanupAction(ctx, "clean-defaults", domain.CleanupStatusFailed, "", `{"error":"timeout","attempt":2}`))
	got, err = st.GetCleanupAction(ctx, "clean-defaults")
	require.NoError(t, err)
	require.Equal(t, domain.CleanupStatusFailed, got.Status)
	require.Equal(t, `{"error":"timeout","attempt":2}`, got.AttestationJSON)
	require.ErrorIs(t, st.UpdateCleanupAction(ctx, "clean-defaults", domain.CleanupStatusRunning, "", ""), ErrConflict)
	require.ErrorIs(t, st.UpdateCleanupAction(ctx, "clean-defaults", domain.CleanupStatusDone, "", ""), ErrConflict)

	// pending -> done directly is rejected; pending -> skipped allowed and terminal.
	require.ErrorIs(t, st.UpdateCleanupAction(ctx, "clean-full", domain.CleanupStatusDone, "", ""), ErrConflict)
	require.NoError(t, st.UpdateCleanupAction(ctx, "clean-full", domain.CleanupStatusSkipped, "", `{"reason":"not_applicable"}`))
	require.ErrorIs(t, st.UpdateCleanupAction(ctx, "clean-full", domain.CleanupStatusRunning, "", ""), ErrConflict)

	// Lists: pending by engagement only returns pending rows for that engagement,
	// deterministic order by created_at then id.
	require.NoError(t, st.CreateCleanupAction(ctx, domain.CleanupAction{
		ID: "clean-pending-2", EngagementID: engID, RunID: "run-2",
		Kind: domain.CleanupKindAccount, TargetRef: "account:bob",
		CreatedAt: t0, UpdatedAt: t0,
	}))
	require.NoError(t, st.CreateCleanupAction(ctx, domain.CleanupAction{
		ID: "clean-pending-a", EngagementID: engID, RunID: "run-2",
		Kind: domain.CleanupKindOther, TargetRef: "other:1",
		CreatedAt: t0, UpdatedAt: t0,
	}))
	require.NoError(t, st.CreateCleanupAction(ctx, domain.CleanupAction{
		ID: "clean-other-eng", EngagementID: otherEng, RunID: "run-other",
		Kind: domain.CleanupKindSession, TargetRef: "session:other",
		CreatedAt: t0, UpdatedAt: t0,
	}))
	pending, err := st.ListPendingCleanupActionsByEngagement(ctx, engID)
	require.NoError(t, err)
	// clean-pending-2 and clean-pending-a share t0, so id ordering applies.
	require.Equal(t, []string{"clean-pending-2", "clean-pending-a"}, []string{pending[0].ID, pending[1].ID})
	for _, a := range pending {
		require.Equal(t, domain.CleanupStatusPending, a.Status)
		require.Equal(t, engID, a.EngagementID)
	}
	pendingOther, err := st.ListPendingCleanupActionsByEngagement(ctx, otherEng)
	require.NoError(t, err)
	require.Len(t, pendingOther, 1)
	require.Equal(t, "clean-other-eng", pendingOther[0].ID)

	byRun1, err := st.ListCleanupActionsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Equal(t, []string{"clean-defaults", "clean-full"}, []string{byRun1[0].ID, byRun1[1].ID})
	require.Equal(t, domain.CleanupStatusFailed, byRun1[0].Status)
	require.Equal(t, domain.CleanupStatusSkipped, byRun1[1].Status)

	// Parameterized SQL: injection-like target round-trips safely.
	inj := domain.CleanupAction{
		ID: "clean-inj", EngagementID: engID, RunID: "run-inj",
		Kind: domain.CleanupKindFile, TargetRef: `x'; DROP TABLE cleanup_actions;--`,
	}
	require.NoError(t, st.CreateCleanupAction(ctx, inj))
	injGot, err := st.GetCleanupAction(ctx, inj.ID)
	require.NoError(t, err)
	require.Equal(t, inj.TargetRef, injGot.TargetRef)
	_, err = st.GetCleanupAction(ctx, "clean-inj' OR '1'='1")
	require.ErrorIs(t, err, ErrNotFound)
	require.True(t, tableExists(t, st.DB(), "cleanup_actions"))

	// Deleting engagement cascades actions.
	require.NoError(t, st.DeleteEngagement(ctx, otherEng))
	_, err = st.GetCleanupAction(ctx, "clean-other-eng")
	require.ErrorIs(t, err, ErrNotFound)
}

func TestAttackCaseLinksAndExperiments(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	_ = engID
	t0 := time.Date(2020, 1, 2, 11, 0, 0, 0, time.UTC)

	seedAttackCaseItem(t, st, "hyp-1", "run-1", domain.CaseHypothesis, t0)
	seedAttackCaseItem(t, st, "hyp-2", "run-1", domain.CaseHypothesis, t0)
	seedAttackCaseItem(t, st, "ev-case", "run-1", domain.CaseObservation, t0)

	parent := domain.CaseLink{ID: "link-parent", FromCaseID: "hyp-1", ToCaseID: "hyp-2", Kind: domain.CaseLinkHypothesisParent, CreatedAt: t0}
	evidence := domain.CaseLink{ID: "link-evidence", FromCaseID: "ev-case", ToCaseID: "hyp-1", Kind: domain.CaseLinkEvidenceFor, CreatedAt: t0.Add(time.Minute)}
	require.NoError(t, st.CreateCaseLink(ctx, parent))
	require.NoError(t, st.CreateCaseLink(ctx, evidence))

	// Incident links in both directions, ordered by created_at then id.
	links, err := st.ListCaseLinks(ctx, "hyp-1")
	require.NoError(t, err)
	require.Len(t, links, 2)
	require.Equal(t, []string{"link-parent", "link-evidence"}, []string{links[0].ID, links[1].ID})
	links, err = st.ListCaseLinks(ctx, "hyp-2")
	require.NoError(t, err)
	require.Len(t, links, 1)
	require.Equal(t, domain.CaseLinkHypothesisParent, links[0].Kind)
	none, err := st.ListCaseLinks(ctx, "missing-case")
	require.NoError(t, err)
	require.NotNil(t, none)
	require.Empty(t, none)

	// Link validation, duplicate unique, self link, FK existence.
	for name, bad := range map[string]domain.CaseLink{
		"missing id":      {FromCaseID: "hyp-1", ToCaseID: "hyp-2", Kind: domain.CaseLinkHypothesisParent},
		"missing from":    {ID: "l-bad-1", ToCaseID: "hyp-2", Kind: domain.CaseLinkHypothesisParent},
		"missing to":      {ID: "l-bad-2", FromCaseID: "hyp-1", Kind: domain.CaseLinkHypothesisParent},
		"self link":       {ID: "l-bad-3", FromCaseID: "hyp-1", ToCaseID: "hyp-1", Kind: domain.CaseLinkHypothesisParent},
		"bad kind":        {ID: "l-bad-4", FromCaseID: "hyp-1", ToCaseID: "hyp-2", Kind: "related"},
		"missing from fk": {ID: "l-bad-5", FromCaseID: "missing", ToCaseID: "hyp-2", Kind: domain.CaseLinkHypothesisParent},
		"missing to fk":   {ID: "l-bad-6", FromCaseID: "hyp-1", ToCaseID: "missing", Kind: domain.CaseLinkHypothesisParent},
		"control in id":   {ID: "l-bad\x017", FromCaseID: "hyp-1", ToCaseID: "hyp-2", Kind: domain.CaseLinkHypothesisParent},
	} {
		require.Error(t, st.CreateCaseLink(ctx, bad), name)
	}
	dup := parent
	dup.ID = "link-parent-dup"
	require.ErrorIs(t, st.CreateCaseLink(ctx, dup), ErrConflict)

	// Experiment defaults, status transitions and full update.
	exp := domain.Experiment{
		ID: "exp-defaults", RunID: "run-1", NodeID: "node-1", HypothesisID: "hyp-1",
		CreatedAt: t0, UpdatedAt: t0,
	}
	require.NoError(t, st.CreateExperiment(ctx, exp))
	gotExp, err := st.ListExperimentsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, gotExp, 1)
	require.Equal(t, domain.ExperimentStatusPending, gotExp[0].Status)
	require.Equal(t, "{}", gotExp[0].SetupJSON)
	require.Equal(t, "{}", gotExp[0].ResultJSON)
	require.Equal(t, "[]", gotExp[0].EvidenceIDsJSON)
	require.Equal(t, "hyp-1", gotExp[0].HypothesisID)
	require.True(t, gotExp[0].CreatedAt.Equal(t0))

	full := domain.Experiment{
		ID: "exp-full", RunID: "run-1", NodeID: "node-2", HypothesisID: "hyp-2",
		SetupJSON: `{"kind":"atomic","target":"10.10.0.5"}`, ResultJSON: `{"status":"pass"}`,
		EvidenceIDsJSON: `["ev-1","ev-2"]`, Status: domain.ExperimentStatusPending,
		CreatedAt: t0.Add(time.Second), UpdatedAt: t0.Add(time.Second),
	}
	require.NoError(t, st.CreateExperiment(ctx, full))

	// Validation cases.
	for name, bad := range map[string]domain.Experiment{
		"missing id":          {RunID: "run-1"},
		"missing run":         {ID: "e-bad-1"},
		"bad node id":         {ID: "e-bad-2", RunID: "run-1", NodeID: "bad\x01id"},
		"bad status":          {ID: "e-bad-3", RunID: "run-1", Status: "done"},
		"bad setup json":      {ID: "e-bad-4", RunID: "run-1", SetupJSON: `[]`},
		"invalid result json": {ID: "e-bad-5", RunID: "run-1", ResultJSON: `not-json`},
		"secret setup key":    {ID: "e-bad-6", RunID: "run-1", SetupJSON: `{"password":"x"}`},
		"bad evidence json":   {ID: "e-bad-7", RunID: "run-1", EvidenceIDsJSON: `{}`},
		"missing hyp fk":      {ID: "e-bad-8", RunID: "run-1", HypothesisID: "missing"},
	} {
		require.Error(t, st.CreateExperiment(ctx, bad), name)
	}
	require.ErrorIs(t, st.CreateExperiment(ctx, exp), ErrConflict)

	// Update transitions: pending -> running -> completed; same status allowed;
	// terminal completed cannot go back to running.
	upd := gotExp[0]
	upd.Status = domain.ExperimentStatusRunning
	require.NoError(t, st.UpdateExperiment(ctx, upd))
	upd.Status = domain.ExperimentStatusCompleted
	upd.ResultJSON = `{"supported":true}`
	upd.EvidenceIDsJSON = `["ev-9"]`
	upd.UpdatedAt = t0.Add(2 * time.Minute)
	require.NoError(t, st.UpdateExperiment(ctx, upd))
	exps, err := st.ListExperimentsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, exps, 2)
	require.Equal(t, []string{"exp-defaults", "exp-full"}, []string{exps[0].ID, exps[1].ID})
	require.Equal(t, domain.ExperimentStatusCompleted, exps[0].Status)
	require.Equal(t, `{"supported":true}`, exps[0].ResultJSON)
	require.Equal(t, `["ev-9"]`, exps[0].EvidenceIDsJSON)
	require.True(t, exps[0].CreatedAt.Equal(t0), "update preserves created_at")
	require.True(t, exps[0].UpdatedAt.Equal(t0.Add(2*time.Minute)))
	// Clear hypothesis link and idempotent completed update.
	upd.ResultJSON = `{"supported":true,"note":"second"}`
	upd.HypothesisID = ""
	require.NoError(t, st.UpdateExperiment(ctx, upd))
	upd.Status = domain.ExperimentStatusRunning
	require.ErrorIs(t, st.UpdateExperiment(ctx, upd), ErrConflict)
	updFalse := full
	updFalse.Status = domain.ExperimentStatusFailed
	require.NoError(t, st.UpdateExperiment(ctx, updFalse))
	updFalse.Status = domain.ExperimentStatusCompleted
	require.ErrorIs(t, st.UpdateExperiment(ctx, updFalse), ErrConflict)
	// Missing row returns ErrNotFound.
	missingExp := full
	missingExp.ID = "missing"
	missingExp.Status = domain.ExperimentStatusCompleted
	require.ErrorIs(t, st.UpdateExperiment(ctx, missingExp), ErrNotFound)
}

func TestAttackExperimentUpdateErrorsAndCascade(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	_ = engID
	t0 := time.Date(2020, 1, 2, 12, 0, 0, 0, time.UTC)
	seedAttackCaseItem(t, st, "hyp-1", "run-1", domain.CaseHypothesis, t0)

	exp := domain.Experiment{
		ID: "exp-1", RunID: "run-1", NodeID: "node-1", HypothesisID: "hyp-1",
		SetupJSON: `{"kind":"replica"}`, CreatedAt: t0, UpdatedAt: t0,
	}
	require.NoError(t, st.CreateExperiment(ctx, exp))

	// Wait to get the stored row via List.
	rows, err := st.ListExperimentsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, rows, 1)
	got := rows[0]

	// Invalid update validation.
	bad := got
	bad.Status = "bogus"
	require.Error(t, st.UpdateExperiment(ctx, bad))
	bad = got
	bad.SetupJSON = `[]`
	require.Error(t, st.UpdateExperiment(ctx, bad))
	bad = got
	bad.ResultJSON = `{"token":"x"}`
	require.Error(t, st.UpdateExperiment(ctx, bad))
	bad = got
	bad.HypothesisID = "missing"
	require.Error(t, st.UpdateExperiment(ctx, bad))
	bad = got
	bad.ID = "missing"
	bad.Status = domain.ExperimentStatusCompleted
	require.ErrorIs(t, st.UpdateExperiment(ctx, bad), ErrNotFound)
	bad = got
	bad.EvidenceIDsJSON = `{}`
	require.Error(t, st.UpdateExperiment(ctx, bad))

	// Case link cascade on deleting a case item.
	l := domain.CaseLink{ID: "link-cascade", FromCaseID: "hyp-1", ToCaseID: "hyp-1", Kind: domain.CaseLinkHypothesisParent}
	require.Error(t, st.CreateCaseLink(ctx, l))
	seedAttackCaseItem(t, st, "hyp-2", "run-1", domain.CaseHypothesis, t0)
	l.ToCaseID = "hyp-2"
	require.NoError(t, st.CreateCaseLink(ctx, l))
	require.NoError(t, st.UpdateExperiment(ctx, got))
	_, err = st.DB().ExecContext(ctx, `DELETE FROM case_items WHERE id=?`, "hyp-1")
	require.NoError(t, err)
	links, err := st.ListCaseLinks(ctx, "hyp-1")
	require.NoError(t, err)
	require.Empty(t, links)
	expAfter, err := st.ListExperimentsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, expAfter, 1)
	require.Equal(t, "", expAfter[0].HypothesisID, "deleting hypothesis sets experiment hypothesis_id to NULL")

	// SQL injection-ish run filter returns empty, no table damage.
	none, err := st.ListExperimentsByRun(ctx, "run-1' OR '1'='1")
	require.NoError(t, err)
	require.Empty(t, none)
	require.True(t, tableExists(t, st.DB(), "experiments"))
	require.True(t, tableExists(t, st.DB(), "case_links"))
}

func TestAttackV2MigrationFreshUpDefaultsAndConstraints(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	for _, table := range []string{"attack_steps", "persistence_items", "cleanup_actions", "case_links", "experiments"} {
		require.True(t, tableExists(t, db, table), "missing table %s", table)
	}
	for table, cols := range map[string][]string{
		"attack_steps": {
			"id", "engagement_id", "run_id", "node_id", "event_id", "invocation_id", "session_id",
			"tactic", "technique_id", "technique_name", "platform", "target", "outcome",
			"timestamp", "evidence_ref_json",
		},
		"persistence_items": {
			"id", "engagement_id", "run_id", "technique_id", "target", "description", "artifact_id",
			"installed_at", "cleanup_action_id", "rollback_status", "detection_guidance",
			"created_at", "updated_at",
		},
		"cleanup_actions": {
			"id", "engagement_id", "run_id", "kind", "target_ref", "command_json", "status",
			"result_artifact_id", "attestation_json", "created_at", "updated_at",
		},
		"case_links": {"id", "from_case_id", "to_case_id", "kind", "created_at"},
		"experiments": {
			"id", "run_id", "node_id", "hypothesis_id", "setup_json", "result_json",
			"evidence_ids_json", "status", "created_at", "updated_at",
		},
	} {
		got := tableColumns(t, db, table)
		for _, col := range cols {
			require.True(t, got[col], "%s missing %s", table, col)
		}
	}
	// Expected indexes exist.
	for _, idx := range []string{
		"idx_attack_steps_engagement", "idx_attack_steps_run",
		"idx_cleanup_actions_engagement", "idx_cleanup_actions_run", "idx_cleanup_actions_status",
		"idx_persistence_items_run", "idx_persistence_items_cleanup_action",
		"idx_case_links_from", "idx_case_links_to", "idx_experiments_run",
	} {
		var count int
		require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?`, idx).Scan(&count))
		require.Equal(t, 1, count, "missing index %s", idx)
	}

	ts := formatTime(time.Date(2026, 12, 19, 13, 0, 0, 0, time.UTC))
	_, err := db.ExecContext(ctx, `INSERT INTO engagements (id, name, status, created_at, updated_at) VALUES ('eng-atk', 'Attack', 'active', ?, ?)`, ts, ts)
	require.NoError(t, err)

	// Raw minimal inserts receive documented defaults. In particular the U7
	// trajectory canonical-table test inserts cleanup_actions with only
	// (id, engagement_id, run_id, kind, status).
	_, err = db.ExecContext(ctx, `INSERT INTO cleanup_actions (id, engagement_id, run_id, kind, status) VALUES ('ca-raw', 'eng-atk', 'run-1', 'session', 'done')`)
	require.NoError(t, err)
	var kind, status, command, attestation, resultArtifact, createdAt, updatedAt string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT kind, status, command_json, attestation_json, result_artifact_id, created_at, updated_at FROM cleanup_actions WHERE id='ca-raw'`).
		Scan(&kind, &status, &command, &attestation, &resultArtifact, &createdAt, &updatedAt))
	require.Equal(t, []string{"session", "done", "{}", "{}", "", "", ""}, []string{kind, status, command, attestation, resultArtifact, createdAt, updatedAt})

	_, err = db.ExecContext(ctx, `INSERT INTO cleanup_actions (id, engagement_id, kind, target_ref) VALUES ('ca-default', 'eng-atk', 'file', 'file:/tmp/x')`)
	require.NoError(t, err)
	require.NoError(t, db.QueryRowContext(ctx, `SELECT status, command_json, attestation_json FROM cleanup_actions WHERE id='ca-default'`).Scan(&status, &command, &attestation))
	require.Equal(t, []string{"pending", "{}", "{}"}, []string{status, command, attestation})

	_, err = db.ExecContext(ctx, `INSERT INTO persistence_items (id, engagement_id, technique_id, target) VALUES ('pi-raw', 'eng-atk', 'T1059', 'dc01')`)
	require.NoError(t, err)
	var rollbackStatus, cleanupActionID string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT rollback_status, created_at, updated_at, COALESCE(cleanup_action_id, '') FROM persistence_items WHERE id='pi-raw'`).
		Scan(&rollbackStatus, &createdAt, &updatedAt, &cleanupActionID))
	require.Equal(t, []string{"pending", "", "", ""}, []string{rollbackStatus, createdAt, updatedAt, cleanupActionID})

	_, err = db.ExecContext(ctx, `INSERT INTO attack_steps (id, engagement_id, technique_id, tactic) VALUES ('as-raw', 'eng-atk', 'T1059', 'execution')`)
	require.NoError(t, err)
	var evidence string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT evidence_ref_json, timestamp FROM attack_steps WHERE id='as-raw'`).Scan(&evidence, &createdAt))
	require.Equal(t, []string{"[]", ""}, []string{evidence, createdAt})

	_, err = db.ExecContext(ctx, `INSERT INTO case_items (id, kind, trust, created_at, updated_at) VALUES ('case-1', 'hypothesis', 'derived', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO case_items (id, kind, trust, created_at, updated_at) VALUES ('case-2', 'hypothesis', 'derived', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO case_links (id, from_case_id, to_case_id, kind) VALUES ('cl-raw', 'case-1', 'case-2', 'hypothesis_parent')`)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO experiments (id, run_id, hypothesis_id) VALUES ('exp-raw', 'run-1', 'case-1')`)
	require.NoError(t, err)
	var setup, result, evidenceIDs, expStatus string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT setup_json, result_json, evidence_ids_json, status, created_at, updated_at FROM experiments WHERE id='exp-raw'`).
		Scan(&setup, &result, &evidenceIDs, &expStatus, &createdAt, &updatedAt))
	require.Equal(t, []string{"{}", "{}", "[]", "pending", "", ""}, []string{setup, result, evidenceIDs, expStatus, createdAt, updatedAt})

	// CHECK and FK constraints.
	badStatements := []string{
		`INSERT INTO cleanup_actions (id, engagement_id, kind, status) VALUES ('ca-bad-kind', 'eng-atk', 'bogus', 'pending')`,
		`INSERT INTO cleanup_actions (id, engagement_id, kind, status) VALUES ('ca-bad-status', 'eng-atk', 'file', 'zombie')`,
		`INSERT INTO cleanup_actions (id, engagement_id, kind) VALUES ('ca-bad-fk', 'missing-eng', 'file')`,
		`INSERT INTO persistence_items (id, engagement_id, technique_id, rollback_status) VALUES ('pi-bad-status', 'eng-atk', 'T1059', 'bogus')`,
		`INSERT INTO persistence_items (id, engagement_id, technique_id, cleanup_action_id) VALUES ('pi-bad-fk', 'eng-atk', 'T1059', 'missing-clean')`,
		`INSERT INTO persistence_items (id, engagement_id, technique_id) VALUES ('pi-bad-eng', 'missing-eng', 'T1059')`,
		`INSERT INTO attack_steps (id, engagement_id, technique_id) VALUES ('as-bad-eng', 'missing-eng', 'T1059')`,
		`INSERT INTO case_links (id, from_case_id, to_case_id, kind) VALUES ('cl-bad-kind', 'case-1', 'case-2', 'related')`,
		`INSERT INTO case_links (id, from_case_id, to_case_id, kind) VALUES ('cl-self', 'case-1', 'case-1', 'hypothesis_parent')`,
		`INSERT INTO case_links (id, from_case_id, to_case_id, kind) VALUES ('cl-bad-from', 'missing', 'case-2', 'hypothesis_parent')`,
		`INSERT INTO case_links (id, from_case_id, to_case_id, kind) VALUES ('cl-bad-to', 'case-1', 'missing', 'hypothesis_parent')`,
		`INSERT INTO case_links (id, from_case_id, to_case_id, kind) VALUES ('cl-dup', 'case-1', 'case-2', 'hypothesis_parent')`,
		`INSERT INTO experiments (id, run_id, status) VALUES ('exp-bad-status', 'run-1', 'done')`,
		`INSERT INTO experiments (id, run_id, hypothesis_id) VALUES ('exp-bad-fk', 'run-1', 'missing')`,
	}
	for _, stmt := range badStatements {
		_, err := db.ExecContext(ctx, stmt)
		require.Error(t, err, stmt)
	}

	// FK delete actions: cleanup action delete sets persistence cleanup_action_id
	// NULL; case item delete cascades links and sets experiment hypothesis_id NULL.
	_, err = db.ExecContext(ctx, `UPDATE persistence_items SET cleanup_action_id='ca-raw' WHERE id='pi-raw'`)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `DELETE FROM cleanup_actions WHERE id='ca-raw'`)
	require.NoError(t, err)
	var cleanupAfterNull bool
	require.NoError(t, db.QueryRowContext(ctx, `SELECT cleanup_action_id IS NULL FROM persistence_items WHERE id='pi-raw'`).Scan(&cleanupAfterNull))
	require.True(t, cleanupAfterNull)

	_, err = db.ExecContext(ctx, `DELETE FROM case_items WHERE id='case-1'`)
	require.NoError(t, err)
	var linkCount int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM case_links`).Scan(&linkCount))
	require.Equal(t, 0, linkCount)
	var hypAfterNull bool
	require.NoError(t, db.QueryRowContext(ctx, `SELECT hypothesis_id IS NULL FROM experiments WHERE id='exp-raw'`).Scan(&hypAfterNull))
	require.True(t, hypAfterNull)

	_, err = db.ExecContext(ctx, `DELETE FROM engagements WHERE id='eng-atk'`)
	require.NoError(t, err)
	for _, table := range []string{"attack_steps", "persistence_items", "cleanup_actions"} {
		var count int
		require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&count))
		require.Equal(t, 0, count, "%s should cascade on engagement delete", table)
	}
}

func TestAttackV2MigrationUpgradeDownAndReup(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 14))

	ts := formatTime(time.Date(2026, 12, 19, 14, 0, 0, 0, time.UTC))
	_, err := db.ExecContext(ctx, `INSERT INTO engagements (id, name, status, created_at, updated_at) VALUES ('eng-up', 'Upgrade', 'active', ?, ?)`, ts, ts)
	require.NoError(t, err)

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	for _, table := range []string{"attack_steps", "persistence_items", "cleanup_actions", "case_links", "experiments"} {
		require.True(t, tableExists(t, db, table), "missing table %s after upgrade", table)
	}
	var name string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT name FROM engagements WHERE id='eng-up'`).Scan(&name))
	require.Equal(t, "Upgrade", name)
	_, err = db.ExecContext(ctx, `INSERT INTO cleanup_actions (id, engagement_id, run_id, kind, status) VALUES ('ca-up', 'eng-up', 'run-1', 'session', 'pending')`)
	require.NoError(t, err)

	// Down reverts only the attack/cleanup migration.
	require.NoError(t, goose.DownToContext(ctx, db, "migrations", 14))
	for _, table := range []string{"attack_steps", "persistence_items", "cleanup_actions", "case_links", "experiments"} {
		require.False(t, tableExists(t, db, table), "table %s should be dropped", table)
	}
	require.True(t, tableExists(t, db, "findings"))
	require.True(t, tableExists(t, db, "case_items"))
	require.True(t, tableExists(t, db, "trajectories"))
	require.NoError(t, db.QueryRowContext(ctx, `SELECT name FROM engagements WHERE id='eng-up'`).Scan(&name))
	require.Equal(t, "Upgrade", name)

	// Re-up restores schema and defaults.
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	for _, table := range []string{"attack_steps", "persistence_items", "cleanup_actions", "case_links", "experiments"} {
		require.True(t, tableExists(t, db, table), "missing table %s after re-up", table)
	}
	var count int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM cleanup_actions`).Scan(&count))
	require.Equal(t, 0, count)
	_, err = db.ExecContext(ctx, `INSERT INTO cleanup_actions (id, engagement_id, run_id, kind, status) VALUES ('ca-reup', 'eng-up', 'run-1', 'file', 'pending')`)
	require.NoError(t, err)
}
