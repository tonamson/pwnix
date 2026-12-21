package main

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/config"
	"pwnix/internal/cryptoproof"
	"pwnix/internal/domain"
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

	ev := buildCryptoEvidenceService(st, art, sealer, verifySvc, redactor, now)
	require.NotNil(t, ev)
	require.NotNil(t, ev.Registry)
	adapters := buildCryptoAdapters(config.Config{DataDir: dir}, st, vaultSvc, now)
	require.NotNil(t, adapters[impactproof.ChainEVM])
	require.NotNil(t, adapters[impactproof.ChainBitcoin])
	require.NotContains(t, adapters, impactproof.ChainSolana,
		"solana adapter is unavailable without an operator-configured genesis")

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
