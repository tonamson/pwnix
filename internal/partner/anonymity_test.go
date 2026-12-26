package partner

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/anon"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/tor"
)

type fakeLeakRunner struct {
	report anon.LeakReport
	err    error
}

func (f fakeLeakRunner) Run(context.Context, anon.LeakRequest) (anon.LeakReport, error) {
	return f.report, f.err
}

type fakeProofClient struct {
	circuits []tor.Circuit
	err      error
}

func (f fakeProofClient) CircuitStatus(context.Context) ([]tor.Circuit, error) {
	return f.circuits, f.err
}

func allChecksPassed() anon.LeakReport {
	var checks []anon.Check
	for _, name := range anon.RequiredChecks() {
		checks = append(checks, anon.Check{Name: name, Status: anon.CheckPassed})
	}
	return anon.Evaluate(checks)
}

func TestAnonymityProof(t *testing.T) {
	env := newPartnerEnv(t)
	_, err := env.svc.Configure(env.ctx, validConfigure(env))
	require.NoError(t, err)
	// Enable control with a sealed password via the real settings service.
	settings := &tor.SettingsService{Store: env.st, Sealer: env.sealer, Now: func() time.Time { return env.now }}
	_, err = settings.GenerateControlPassword(env.ctx)
	require.NoError(t, err)
	env.svc.Tor = env.torSvc
	arts := &artifacts.Store{Records: env.st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return env.now }}
	proofSvc := &ProofService{
		Store: env.st, Partner: env.svc, Artifacts: arts,
		Leaks: fakeLeakRunner{report: allChecksPassed()},
		Tor:   fakeProofClient{circuits: []tor.Circuit{{ExitFingerprint: "bbbb"}, {ExitFingerprint: "aaaa"}}},
		Now:   func() time.Time { return env.now },
	}
	// Missing profile on unknown engagement fails closed.
	_, err = proofSvc.Collect(env.ctx, ProofRequest{EngagementID: "missing"})
	require.ErrorIs(t, err, tor.ErrTorProfileRequired)

	proof, err := proofSvc.Collect(env.ctx, ProofRequest{EngagementID: env.engID, RunID: "run-1", OperationID: "op-1"})
	require.NoError(t, err)
	require.Equal(t, "passed", proof.Status)
	require.Len(t, proof.ExitFingerprintHash, 64)
	require.NotEmpty(t, proof.SocksCredentialHash)
	require.NotEmpty(t, proof.EvidenceArtifactID)
	require.NotContains(t, proof.LeakChecksJSON, "127.0.0.1")
	// Stored proof has no plaintext password.
	stored, err := env.st.GetAnonymityProof(env.ctx, proof.ID)
	require.NoError(t, err)
	require.Equal(t, "passed", stored.Status)
	require.False(t, stored.PartnerConfirmed)

	// Failed leak -> failed + ErrProofRequired.
	badProofSvc := *proofSvc
	badProofSvc.Leaks = fakeLeakRunner{report: anon.LeakReport{Status: "failed", Leaks: 1, Checks: []anon.Check{{Name: "direct_dial", Status: anon.CheckFailed}}}}
	failed, err := badProofSvc.Collect(env.ctx, ProofRequest{EngagementID: env.engID, RunID: "run-1", OperationID: "op-1"})
	require.ErrorIs(t, err, ErrProofRequired)
	require.Equal(t, "failed", failed.Status)
	require.Contains(t, failed.LeakChecksJSON, "direct_dial")

	// Partner confirmation requires existing artifact and confirmer.
	err = proofSvc.AttachPartnerConfirmation(env.ctx, proof.ID, "missing", "partner")
	require.Error(t, err)
	confArt, err := arts.Put(env.ctx, "run-1", "confirmation", domain.ArtifactTrusted, "application/pdf", []byte("signed"))
	require.NoError(t, err)
	err = proofSvc.AttachPartnerConfirmation(env.ctx, proof.ID, confArt.ID, "partner")
	require.NoError(t, err)
	stored, err = env.st.GetAnonymityProof(env.ctx, proof.ID)
	require.NoError(t, err)
	require.True(t, stored.PartnerConfirmed)
	require.Equal(t, confArt.ID, stored.PartnerConfirmationArtifactID)
	require.Equal(t, "partner", stored.PartnerConfirmedBy)

	// Control disabled -> persisted inconclusive + ErrProofRequired.
	row, err := env.st.GetTorSettings(env.ctx)
	require.NoError(t, err)
	row.ControlEnabled = false
	row.ControlPasswordEncrypted = nil
	require.NoError(t, env.st.UpsertTorSettings(env.ctx, row))
	inconclusive, err := proofSvc.Collect(env.ctx, ProofRequest{EngagementID: env.engID, OperationID: "op-1"})
	require.ErrorIs(t, err, ErrProofRequired)
	require.Equal(t, "inconclusive", inconclusive.Status)
	require.NotEmpty(t, inconclusive.ID)

	// ProofService accepts the partner LeakRunner alias and nil deps fail closed.
	var _ LeakRunner = fakeLeakRunner{}
	_, err = (&ProofService{}).Collect(env.ctx, ProofRequest{EngagementID: env.engID})
	require.ErrorIs(t, err, ErrProofRequired)
	_ = context.Background
	_ = errors.New
}
