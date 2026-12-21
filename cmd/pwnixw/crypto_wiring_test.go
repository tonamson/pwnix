package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/config"
	"pwnix/internal/cryptoproof"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/impactproof"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

func TestRtwCryptoServiceWiringDefaultsOffAndFailClosedRPCs(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x22}, 32))
	require.NoError(t, err)
	now := time.Now
	redactor := vault.NewRedactor()
	art := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: now}
	verifySvc := &verify.Service{Store: st, Now: now}
	approvals := &approval.Service{Store: st, Now: now}
	vaultSvc := &vault.Service{Store: st, Sealer: sealer, Redactor: redactor, Now: now}

	ev, err := buildCryptoEvidenceService(ctx, st, art, sealer, verifySvc, redactor, now)
	require.NoError(t, err)
	require.NotNil(t, ev)
	require.NotNil(t, ev.Registry)
	adapters := buildCryptoAdapters(config.Config{DataDir: dir}, st, vaultSvc, now)
	require.NotNil(t, adapters[impactproof.ChainEVM])
	require.NotNil(t, adapters[impactproof.ChainSolana])
	require.NotNil(t, adapters[impactproof.ChainBitcoin])

	svc := buildCryptoImpactService(st, ev, approvals, adapters, now)
	require.NotNil(t, svc)
	require.NotNil(t, svc.Executor)
	require.NotNil(t, svc.KeyProvider)
	require.Equal(t, "operator", svc.Actor)

	_, err = cryptoStoreEndpointProvider{Store: st, Vault: vaultSvc}.Resolve(
		ctx, "eng-missing", impactproof.ChainEVM, impactproof.NetworkLabLocal, cryptoproof.EndpointExecution)
	require.ErrorIs(t, err, cryptoproof.ErrRPCNotConfigured)

	_, err = svc.KeyProvider(ctx, domain.CryptoProofRun{EngagementID: "eng-missing"}, impactproof.SweepPlan{})
	require.Error(t, err)
	require.NotContains(t, err.Error(), "0x")
}

func TestRtwCryptoEvidenceRegistryRestartReload(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	now := time.Now().UTC()
	nowFn := func() time.Time { return now }
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x27}, 32))
	require.NoError(t, err)
	art := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: nowFn}
	verifySvc := &verify.Service{Store: st, Now: nowFn}
	redactor := vault.NewRedactor()
	eng := domain.Engagement{
		ID: "eng-rtw-restart", Name: "RTW Restart", Client: "owner",
		ContractRef: "CTR-RTW", AuthorizedBy: "owner", Status: domain.EngagementActive,
		Profile: domain.EngagementProfileWeb, Environment: domain.EnvironmentLab,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateEngagement(ctx, eng))

	svc1, err := buildCryptoEvidenceService(ctx, st, art, sealer, verifySvc, redactor, nowFn)
	require.NoError(t, err)
	raw := "RTW_RESTART_RAW_TARGET_SENTINEL_8a1c"
	sum := sha256.Sum256([]byte(raw))
	_, err = svc1.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindPrivateKey, Format: string(domain.KeyFormatEVMPrivateKey),
		Chain: string(domain.ChainEVM), Address: "0x4c0883a69102937d6231471b5dbb6204fe512961",
		Source: "restart.config", SourceRef: "https://target.example/rtw-restart",
		Data: []byte(raw), KeyFingerprint: hex.EncodeToString(sum[:]),
		ProvenanceJSON: json.RawMessage(`{}`), CapturedBy: "operator",
	})
	require.NoError(t, err)

	svc2, err := buildCryptoEvidenceService(ctx, st, art, sealer, verifySvc, vault.NewRedactor(), nowFn)
	require.NoError(t, err)
	masked := svc2.Registry.RedactAll("raw="+raw, nil)
	require.NotContains(t, masked, raw)

	_, err = buildCryptoEvidenceService(ctx, st, nil, nil, verifySvc, redactor, nowFn)
	require.Error(t, err)
}
