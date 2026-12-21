package main

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/config"
	"pwnix/internal/cryptoproof"
	"pwnix/internal/domain"
	"pwnix/internal/impactproof"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

func TestBuildAPIDepsWiresCryptoAPIServicesAndDefaults(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg := config.Config{DataDir: dir}
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x21}, 32))
	require.NoError(t, err)

	deps := buildTestAPIDeps(t, cfg, st, sealer, "crypto-wiring-token")
	require.NotNil(t, deps.Evidence)
	require.NotNil(t, deps.ImpactProof)
	require.NotNil(t, deps.CryptoEngine)
	require.NotNil(t, deps.CryptoSettings)
	require.Same(t, st, deps.Evidence.Store)
	require.Same(t, st, deps.ImpactProof.Store)
	require.NotNil(t, deps.ImpactProof.Executor)
	require.NotNil(t, deps.ImpactProof.Executor.Adapters[impactproof.ChainEVM])
	require.NotNil(t, deps.ImpactProof.Executor.Adapters[impactproof.ChainBitcoin])
	require.NotContains(t, deps.ImpactProof.Executor.Adapters, impactproof.ChainSolana,
		"solana adapter requires an explicitly configured expected genesis")
	require.False(t, deps.CryptoSettings.MainnetEnabled, "mainnet must default off")
	require.Equal(t, domain.NetworkLabLocal, deps.CryptoSettings.DefaultNetwork)

	// No default RPC endpoints exist; endpoint resolution fails closed.
	provider := cryptoStoreEndpointProvider{Store: st, Vault: deps.Vault}
	_, err = provider.Resolve(ctx, "eng-missing", impactproof.ChainEVM, impactproof.NetworkLabLocal, cryptoproof.EndpointExecution)
	require.ErrorIs(t, err, cryptoproof.ErrRPCNotConfigured)
	endpoints, err := st.ListCryptoRPCEndpoints(ctx, "eng-missing")
	require.NoError(t, err)
	require.Empty(t, endpoints)
	_ = time.Now
}
