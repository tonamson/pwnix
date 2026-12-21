package evidence

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

type internalTrafficEnv struct {
	ctx     context.Context
	now     time.Time
	st      *store.Store
	art     *artifacts.Store
	svc     *Service
	engID   string
	runID   string
	finding domain.Finding
}

func newInternalTrafficEnv(t *testing.T) *internalTrafficEnv {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x5a}, 32))
	require.NoError(t, err)
	red := vault.NewRedactor()
	red.AddSecret("INTERNAL_OPERATOR_SENTINEL_1234")
	art := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: func() time.Time { return now }}
	ver := &verify.Service{Store: st, Now: func() time.Time { return now }, MinLabReplays: 1}
	svc := &Service{Store: st, Artifacts: art, Sealer: sealer, Verify: ver, Redactor: red, Now: func() time.Time { return now }}
	engID := "eng-internal-rollback"
	runID := "run-internal-rollback"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "Internal rollback", Client: "owner", AuthorizedBy: "owner",
		Status: domain.EngagementActive, Profile: domain.EngagementProfileWeb,
		Environment: domain.EnvironmentLab,
		ValidFrom:   now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: runID, EngagementID: engID, Goal: "rollback", Origin: domain.OriginAPI,
		Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: now,
	}))
	finding := domain.Finding{
		ID: "finding-internal-rollback", EngagementID: engID, RunID: runID, NodeID: "node-1",
		Title: "Rollback finding", Severity: domain.SeverityHigh, VulnClass: "web",
		Status: domain.FindingStatusCandidate, Summary: "s", Impact: "i", Remediation: "r",
		Confidence: 0.9, ProvenanceAgent: "analyst", ProvenanceNode: "node-1",
		VerificationPolicy: domain.VerificationPolicyStandard, MetadataJSON: "{}",
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateFinding(ctx, finding))
	return &internalTrafficEnv{ctx: ctx, now: now, st: st, art: art, svc: svc, engID: engID, runID: runID, finding: finding}
}

func TestTrafficRollbackDetachedContextCleansPersistedCaptures(t *testing.T) {
	env := newInternalTrafficEnv(t)
	capture := func(role, payload string) domain.EvidenceCapture {
		t.Helper()
		prov, err := json.Marshal(map[string]any{"traffic_binding": true, "traffic_role": role})
		require.NoError(t, err)
		cap, err := env.svc.Capture(env.ctx, CaptureRequest{
			EngagementID: env.engID, RunID: env.runID, NodeID: "node-1",
			FindingID: env.finding.ID, Class: domain.SecretClassTargetEvidence,
			Kind: domain.EvidenceKindOther, Format: "text", Source: "mitm_capture",
			SourceRef: role, Data: []byte(payload), ProvenanceJSON: prov,
			RequestExemptionScopes: defaultTrafficExemptionScopes(), CapturedBy: "operator",
		})
		require.NoError(t, err)
		return cap
	}
	reqCap := capture("request", "POST /rollback HTTP/1.1\r\nAuthorization: Bearer target-rollback-token\r\n\r\n")
	respCap := capture("response", "HTTP/1.1 200 OK\r\n\r\nproof")
	artifactPaths := []string{}
	for _, cap := range []domain.EvidenceCapture{reqCap, respCap} {
		art, err := env.st.GetArtifact(env.ctx, cap.ArtifactID)
		require.NoError(t, err)
		require.FileExists(t, art.Path)
		artifactPaths = append(artifactPaths, art.Path)
		entries, err := env.st.ListEvidenceCustodyEntries(env.ctx, cap.ID)
		require.NoError(t, err)
		require.NotEmpty(t, entries)
	}

	// Canceled request context must not prevent compensation cleanup.
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	require.NoError(t, env.svc.rollbackTrafficCaptures(canceled, []domain.EvidenceCapture{reqCap, respCap}))

	captures, err := env.st.ListEvidenceCaptures(env.ctx, env.engID)
	require.NoError(t, err)
	require.Empty(t, captures)
	evRows, err := env.st.ListEvidenceByFinding(env.ctx, env.finding.ID)
	require.NoError(t, err)
	require.Empty(t, evRows)
	for _, cap := range []domain.EvidenceCapture{reqCap, respCap} {
		entries, err := env.st.ListEvidenceCustodyEntries(env.ctx, cap.ID)
		require.NoError(t, err)
		require.Empty(t, entries)
		exemptions, err := env.st.ListEvidenceExemptions(env.ctx, cap.ID)
		require.NoError(t, err)
		require.Empty(t, exemptions)
		logs, err := env.st.ListEvidenceAccessLogs(env.ctx, cap.ID)
		require.NoError(t, err)
		require.Empty(t, logs)
		_, err = env.st.GetArtifact(env.ctx, cap.ArtifactID)
		require.ErrorIs(t, err, store.ErrNotFound)
		require.False(t, env.svc.Registry.Has(cap.ID))
	}
	for _, p := range artifactPaths {
		_, statErr := os.Stat(p)
		require.True(t, os.IsNotExist(statErr), "artifact file must be removed: %s", p)
	}
}

func TestTrafficRollbackFailureReturnsSentinelAndSurfacesCause(t *testing.T) {
	env := newInternalTrafficEnv(t)
	prov := json.RawMessage(`{"traffic_binding":true,"traffic_role":"request"}`)
	cap, err := env.svc.Capture(env.ctx, CaptureRequest{
		EngagementID: env.engID, RunID: env.runID, FindingID: env.finding.ID,
		Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindOther,
		Format: "text", Source: "mitm_capture", SourceRef: "request",
		Data: []byte("rollback failure proof"), ProvenanceJSON: prov,
		RequestExemptionScopes: defaultTrafficExemptionScopes(), CapturedBy: "operator",
	})
	require.NoError(t, err)
	require.NoError(t, env.st.Close())
	rollbackErr := env.svc.rollbackTrafficCaptures(context.Background(), []domain.EvidenceCapture{cap})
	require.Error(t, rollbackErr)
	cause := errors.New("original traffic failure")
	joined := trafficRollbackError(cause, rollbackErr)
	require.ErrorIs(t, joined, ErrTrafficRollbackFailed)
	require.ErrorIs(t, joined, cause)
}

func TestTrafficRollbackPartialFailurePreservesFailedCapture(t *testing.T) {
	env := newInternalTrafficEnv(t)
	capture := func(role, payload string) domain.EvidenceCapture {
		t.Helper()
		prov, err := json.Marshal(map[string]any{"traffic_binding": true, "traffic_role": role})
		require.NoError(t, err)
		cap, err := env.svc.Capture(env.ctx, CaptureRequest{
			EngagementID: env.engID, RunID: env.runID, NodeID: "node-1",
			FindingID: env.finding.ID, Class: domain.SecretClassTargetEvidence,
			Kind: domain.EvidenceKindOther, Format: "text", Source: "mitm_capture",
			SourceRef: role, Data: []byte(payload), ProvenanceJSON: prov,
			RequestExemptionScopes: defaultTrafficExemptionScopes(), CapturedBy: "operator",
		})
		require.NoError(t, err)
		return cap
	}
	reqCap := capture("request", "POST /partial HTTP/1.1\r\n\r\nreq-proof")
	respCap := capture("response", "HTTP/1.1 200 OK\r\n\r\nresp-proof")
	reqArt, err := env.st.GetArtifact(env.ctx, reqCap.ArtifactID)
	require.NoError(t, err)
	respArt, err := env.st.GetArtifact(env.ctx, respCap.ArtifactID)
	require.NoError(t, err)

	// Fail only the request capture rollback; the response capture must still
	// be cleaned up, while the failed capture stays protected in the registry.
	_, err = env.st.DB().ExecContext(env.ctx,
		`CREATE TRIGGER fail_partial_rollback BEFORE DELETE ON target_evidence WHEN OLD.id = '`+reqCap.ID+`' BEGIN SELECT RAISE(ABORT, 'partial rollback blocked'); END`)
	require.NoError(t, err)
	rollbackErr := env.svc.rollbackTrafficCaptures(env.ctx, []domain.EvidenceCapture{reqCap, respCap})
	require.Error(t, rollbackErr)
	joined := trafficRollbackError(errors.New("bind failed"), rollbackErr)
	require.ErrorIs(t, joined, ErrTrafficRollbackFailed)

	require.True(t, env.svc.Registry.Has(reqCap.ID), "failed capture must stay registered")
	require.False(t, env.svc.Registry.Has(respCap.ID), "successful compensation must unregister capture")
	_, err = env.st.GetEvidenceCapture(env.ctx, respCap.ID)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = env.st.GetEvidenceCapture(env.ctx, reqCap.ID)
	require.NoError(t, err, "failed capture must remain persisted for remediation")
	require.FileExists(t, reqArt.Path)
	_, statErr := os.Stat(respArt.Path)
	require.True(t, os.IsNotExist(statErr), "successful compensation must remove artifact file")
}
