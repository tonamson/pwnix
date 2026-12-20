package evidence_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
)

func TestEvidenceRetentionPolicy(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	until, err := evidence.ComputeRetentionUntil(now, 0, false)
	require.NoError(t, err)
	require.Equal(t, now.AddDate(0, 0, evidence.DefaultRetentionDays), until)

	until, err = evidence.ComputeRetentionUntil(now, 30, false)
	require.NoError(t, err)
	require.Equal(t, now.AddDate(0, 0, 30), until)

	_, err = evidence.ComputeRetentionUntil(now, 91, false)
	require.ErrorIs(t, err, evidence.ErrRetentionOverrideNotApproved)
	until, err = evidence.ComputeRetentionUntil(now, 365, true)
	require.NoError(t, err)
	require.Equal(t, now.AddDate(0, 0, 365), until)

	_, err = evidence.ComputeRetentionUntil(now, 366, true)
	require.Error(t, err)
	_, err = evidence.ComputeRetentionUntil(now, -1, true)
	require.Error(t, err)

	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	raw := []byte(env.sentinels.Flag)
	defaultCap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindFlag, Format: "ctf_flag", Source: "target/app",
		Data: raw, CapturedBy: "operator",
	})
	require.NoError(t, err)
	require.Equal(t, env.now.AddDate(0, 0, 90), defaultCap.RetentionUntil)

	shortCap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindFlag, Format: "ctf_flag", Source: "target/app",
		Data: raw, RetentionDays: 30, CapturedBy: "operator",
	})
	require.NoError(t, err)
	require.Equal(t, env.now.AddDate(0, 0, 30), shortCap.RetentionUntil)

	_, err = env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindFlag, Format: "ctf_flag", Source: "target/app",
		Data: raw, RetentionDays: 120, CapturedBy: "operator",
	})
	require.ErrorIs(t, err, evidence.ErrRetentionOverrideNotApproved)
	_, err = env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindFlag, Format: "ctf_flag", Source: "target/app",
		Data: raw, RetentionDays: 400, CapturedBy: "operator",
	})
	require.Error(t, err)
}

func TestEvidenceManifestDeterministicNoRaw(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	rawTarget := []byte(env.sentinels.EVMPrivateKey)
	rawFlag := []byte(env.sentinels.Flag)
	cap1, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindPrivateKey, Format: "evm_private_key",
		Source: "target/config.json", Data: rawTarget,
		RequestExemptionScopes: []string{"report"}, CapturedBy: "operator",
	})
	require.NoError(t, err)
	cap2, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindFlag, Format: "ctf_flag",
		Source: "target/app", Data: rawFlag, CapturedBy: "operator",
	})
	require.NoError(t, err)
	require.NoError(t, env.svc.Purge(ctx, cap2.ID, "op-1", "manifest purge"))

	m1, err := env.svc.BuildManifest(ctx, eng.ID)
	require.NoError(t, err)
	b1, err := m1.JSON()
	require.NoError(t, err)
	m2, err := env.svc.BuildManifest(ctx, eng.ID)
	require.NoError(t, err)
	b2, err := m2.JSON()
	require.NoError(t, err)
	require.Equal(t, b1, b2)
	require.Equal(t, m1.ManifestSHA256, m2.ManifestSHA256)
	require.Equal(t, 2, m1.CaptureCount)
	require.Equal(t, 1, m1.PurgedCount)
	require.Equal(t, int64(len(rawTarget)+len(rawFlag)), m1.TotalSizeBytes)
	require.Len(t, m1.Captures, 2)
	require.Contains(t, string(b1), cap1.ID)
	require.Contains(t, string(b1), cap1.PlaintextSHA256)
	require.NotContains(t, string(b1), string(rawTarget))
	require.NotContains(t, string(b1), string(rawFlag))
	require.NotContains(t, string(b1), env.sentinels.OperatorSecret)

	var decoded map[string]any
	require.NoError(t, json.Unmarshal(b1, &decoded))
	require.Equal(t, eng.ID, decoded["engagement_id"])
}
