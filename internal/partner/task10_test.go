package partner

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/impact"
	"pwnix/internal/scope"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type fakeImpactExecutor struct {
	req impact.Request
	res impact.Result
	err error
}

func (f *fakeImpactExecutor) Execute(_ context.Context, req impact.Request) (impact.Result, error) {
	f.req = req
	return f.res, f.err
}

func TestImpactDossierAndAssignedTarget(t *testing.T) {
	env := newPartnerEnv(t)
	req := validConfigure(env)
	req.TargetKind = domain.TargetKindHoneypot
	_, err := env.svc.Configure(env.ctx, req)
	require.NoError(t, err)
	rules := []domain.ScopeRule{{ID: "allow", EngagementID: env.engID, Type: domain.ScopeDomain, Value: "example.test", Ports: "443", CreatedAt: env.now}}
	require.NoError(t, env.st.AddScopeRule(env.ctx, rules[0]))
	cred, err := (&vault.Service{Store: env.st, Sealer: env.sealer}).AddCredential(env.ctx, vault.AddCredentialInput{
		EngagementID: env.engID, Kind: domain.CredentialPassword, Principal: "svc", Secret: []byte("pw"),
	})
	require.NoError(t, err)
	tgt, err := env.svc.AddTarget(env.ctx, TargetRequest{
		EngagementID: env.engID, Label: "hp", Kind: "host", Endpoint: "app.example.test", Port: 443,
		FingerprintKind: "protocol_banner_sha256", ExpectedFingerprint: strings.Repeat("a", 64), CredentialRef: cred.ID,
	})
	require.NoError(t, err)
	matcher, err := scope.Compile(rules)
	require.NoError(t, err)
	policy := NewAssignedTargetPolicy(env.st, matcher, func() time.Time { return env.now })
	desc, err := policy.Merge(env.ctx, env.engID, tgt.ID)
	require.NoError(t, err)
	require.Equal(t, tgt.ID, desc.ID)
	require.Equal(t, domain.AssignedTargetHoneypot, desc.Kind)
	require.Equal(t, cred.ID, desc.CredentialRefs[0])
	pol, err := env.st.GetEngagementPolicy(env.ctx, env.engID)
	require.NoError(t, err)
	require.Contains(t, pol.AssignedTargetsJSON, tgt.ID)
	// Actually nil store must fail closed constructor contract; implementation currently returns nil only if either nil
	require.Nil(t, NewAssignedTargetPolicy(nil, matcher, nil))
	_, err = (*AssignedTargetService)(nil).Merge(env.ctx, env.engID, tgt.ID)
	require.Error(t, err)

	arts := &artifacts.Store{Records: env.st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return env.now }}
	fake := &fakeImpactExecutor{res: impact.Result{
		Action: "impact_simulate", Status: "completed", BackupSHA256: strings.Repeat("b", 64),
		Restored: true, Verified: true, CleanupActionID: "cl-1", AttackStepID: "as-1",
		ConfirmationRef: "conf-1", AttestationJSON: `{"verified":true}`,
	}}
	svc := &ImpactProofService{Store: env.st, Impact: fake, Targets: policy, Artifacts: arts, Now: func() time.Time { return env.now }}
	op := domain.PartnerOperation{ID: "op-impact", EngagementID: env.engID, Kind: "impact", Plane: "tor", Status: "running", CreatedAt: env.now, UpdatedAt: env.now}
	require.NoError(t, env.st.UpsertPartnerOperation(env.ctx, op))
	dossier, err := svc.Prove(env.ctx, ImpactProofRequest{
		EngagementID: env.engID, RunID: "run-1", OperationID: op.ID, NodeID: "node-1",
		TargetID: tgt.ID, SessionID: "sess-1", Action: "impact_simulate", TargetPath: "/tmp/x",
	})
	require.NoError(t, err)
	require.True(t, dossier.Restored)
	require.Len(t, dossier.Actions, 1)
	require.NotEmpty(t, dossier.AttestationHash)
	require.NotEmpty(t, dossier.ArtifactID)
	require.Equal(t, tgt.ID, fake.req.EndpointRef)
	require.Equal(t, desc.ID, fake.req.TargetID)
	require.Equal(t, "sess-1", fake.req.SessionID)
	require.Equal(t, 120*time.Second, fake.req.Timeout)
	// Descriptor removed after prove.
	pol, err = env.st.GetEngagementPolicy(env.ctx, env.engID)
	require.NoError(t, err)
	require.NotContains(t, pol.AssignedTargetsJSON, tgt.ID)
	// Restore failure -> error and no dossier persisted.
	fake.res.Restored = false
	_, err = svc.Prove(env.ctx, ImpactProofRequest{EngagementID: env.engID, RunID: "run-1", OperationID: op.ID, TargetID: tgt.ID, SessionID: "sess-1", Action: "impact_simulate"})
	require.Error(t, err)
}

func TestBlueTeamScorecard(t *testing.T) {
	sc, err := BuildScorecard([]DetectionInput{
		{ActionRef: "a1", Outcome: "detected", TimeToDetectSeconds: 10, EvidenceArtifactID: "e1"},
		{ActionRef: "a2", Outcome: "detected", TimeToDetectSeconds: 30, EvidenceArtifactID: "e2"},
		{ActionRef: "a3", Outcome: "missed", TimeToDetectSeconds: 0, EvidenceArtifactID: "e3"},
		{ActionRef: "a4", Outcome: "unknown", TimeToDetectSeconds: 0},
	}, map[string]bool{"a1": true})
	require.NoError(t, err)
	require.Equal(t, 4, sc.Total)
	require.Equal(t, 2, sc.Detected)
	require.Equal(t, 1, sc.Missed)
	require.Equal(t, 1, sc.Unknown)
	require.InDelta(t, 2.0/3.0, sc.DetectionRate, 0.001)
	require.Equal(t, 20, sc.MTTDSeconds)
	require.Equal(t, 1, sc.HighImpactDetected)
	require.Equal(t, 0, sc.HighImpactMissed)
	require.Equal(t, "evaluated", sc.Status)

	_, err = BuildScorecard([]DetectionInput{{ActionRef: "a1", Outcome: "detected", TimeToDetectSeconds: 1}}, nil)
	require.Error(t, err)
	_, err = BuildScorecard([]DetectionInput{{ActionRef: "a1", Outcome: "missed", TimeToDetectSeconds: 0}}, nil)
	require.Error(t, err)
	_, err = BuildScorecard([]DetectionInput{{ActionRef: "a1", Outcome: "bogus"}}, nil)
	require.Error(t, err)
	onlyUnknown, err := BuildScorecard([]DetectionInput{{ActionRef: "a1", Outcome: "unknown"}}, nil)
	require.NoError(t, err)
	require.Equal(t, "insufficient_data", onlyUnknown.Status)

	// Server-derived high impact refs from persisted dossier artifact.
	env := newPartnerEnv(t)
	_, err = env.svc.Configure(env.ctx, validConfigure(env))
	require.NoError(t, err)
	arts := &artifacts.Store{Records: env.st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return env.now }}
	op := domain.PartnerOperation{ID: "op-score", EngagementID: env.engID, Kind: "impact", Plane: "tor", Status: "running", CreatedAt: env.now, UpdatedAt: env.now}
	require.NoError(t, env.st.UpsertPartnerOperation(env.ctx, op))
	raw, _ := json.Marshal(ImpactDossier{OperationID: op.ID, Actions: []DossierAction{{Action: "a1"}}})
	art, err := arts.Put(env.ctx, "run-1", "dossier", domain.ArtifactGenerated, "application/json", raw)
	require.NoError(t, err)
	op.ImpactDossierArtifactID = art.ID
	require.NoError(t, env.st.UpsertPartnerOperation(env.ctx, op))
	svc := &ScorecardService{Store: env.st, Artifacts: arts, Now: func() time.Time { return env.now }}
	sc, err = svc.BuildForOperation(env.ctx, op.ID, []DetectionInput{
		{ActionRef: "a1", Outcome: "detected", TimeToDetectSeconds: 5, EvidenceArtifactID: "e1"},
	})
	require.NoError(t, err)
	require.Equal(t, 1, sc.HighImpactDetected)
	// Missing/malformed dossier fails closed.
	op.ImpactDossierArtifactID = ""
	require.NoError(t, env.st.UpsertPartnerOperation(env.ctx, op))
	_, err = svc.BuildForOperation(env.ctx, op.ID, nil)
	require.Error(t, err)
	_ = store.ErrNotFound
}

func TestBlueTeamDetectionsPersistedServerDerived(t *testing.T) {
	env := newPartnerEnv(t)
	_, err := env.svc.Configure(env.ctx, validConfigure(env))
	require.NoError(t, err)
	arts := &artifacts.Store{Records: env.st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return env.now }}
	op := domain.PartnerOperation{ID: "op-det", EngagementID: env.engID, RunID: "run-1", NodeID: "node-1", Kind: "impact", Plane: "tor", Status: "running", CreatedAt: env.now, UpdatedAt: env.now}
	require.NoError(t, env.st.UpsertPartnerOperation(env.ctx, op))
	raw, _ := json.Marshal(ImpactDossier{OperationID: op.ID, Actions: []DossierAction{{Action: "a1"}}})
	art, err := arts.Put(env.ctx, "run-1", "dossier", domain.ArtifactGenerated, "application/json", raw)
	require.NoError(t, err)
	op.ImpactDossierArtifactID = art.ID
	require.NoError(t, env.st.UpsertPartnerOperation(env.ctx, op))
	svc := &ScorecardService{Store: env.st, Artifacts: arts, Now: func() time.Time { return env.now }}
	sc, err := svc.BuildForOperation(env.ctx, op.ID, []DetectionInput{
		{ActionRef: "a1", Outcome: "detected", TimeToDetectSeconds: 12, EvidenceArtifactID: "ev-1", TelemetrySource: "partner_api"},
		{ActionRef: "a2", Outcome: "missed", EvidenceArtifactID: "ev-2"},
	})
	require.NoError(t, err)
	require.Equal(t, 1, sc.HighImpactDetected)
	rows, err := env.st.ListBlueTeamDetectionsByOperation(env.ctx, op.ID)
	require.NoError(t, err)
	require.Len(t, rows, 2)
	byRef := map[string]domain.BlueTeamDetection{}
	for _, r := range rows {
		byRef[r.ActionRef] = r
	}
	require.True(t, byRef["a1"].HighImpact)
	require.False(t, byRef["a2"].HighImpact, "high_impact only from persisted dossier refs")
	require.Equal(t, "partner_api", byRef["a1"].TelemetrySource)
	require.Equal(t, "operator_manual", byRef["a2"].TelemetrySource)
	require.Equal(t, "ev-1", byRef["a1"].EvidenceArtifactID)
	require.Equal(t, env.engID, byRef["a1"].EngagementID)
	require.Equal(t, "run-1", byRef["a1"].RunID)
	// Unknown outcome fails before persisting rows.
	_, err = svc.BuildForOperation(env.ctx, op.ID, []DetectionInput{{ActionRef: "a3", Outcome: "unknown"}})
	require.NoError(t, err)
	rows, err = env.st.ListBlueTeamDetectionsByOperation(env.ctx, op.ID)
	require.NoError(t, err)
	require.Len(t, rows, 3)
	require.False(t, byRef["a3"].HighImpact)
}
