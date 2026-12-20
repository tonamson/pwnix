package main

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/config"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/platform"
	"pwnix/internal/reaadapter"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

func TestBuildAPIDepsWiresV4EvidenceStoreAndFailClosedREAAnalyzer(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg := config.Config{DataDir: dir}
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x73}, 32))
	require.NoError(t, err)
	deps := buildTestAPIDeps(t, cfg, st, sealer, "rtd-v4-wiring-token")
	require.NotNil(t, deps.Engine)
	eng, ok := deps.Engine.(*engine.Engine)
	require.True(t, ok, "rtd engine must be a concrete *engine.Engine")
	require.NotNil(t, eng.EvidenceStore)
	require.Same(t, st, eng.EvidenceStore.Records)
	require.Same(t, sealer, eng.EvidenceStore.Sealer)
	require.Equal(t, filepath.Join(dir, "evidence"), eng.EvidenceStore.Dir)
	require.NotNil(t, eng.EvidenceStore.Binder)
	require.NotNil(t, eng.EvidenceStore.OperatorSecrets)
	require.NotNil(t, eng.EvidenceStore.Exempt)
	require.NotNil(t, eng.REAAnalyzer)
	_, err = eng.REAAnalyzer.Analyze(ctx, reaadapter.Request{
		AnalysisID: "an-rtd", Command: "inspect-artifact", ArtifactPath: "/work/input/app.apk",
		TargetKind: string(domain.AppTargetMobileAndroid),
	})
	require.Error(t, err)
	require.Equal(t, platform.CodeREAProviderUnavailable, platform.Code(err))

	// rtd wires the fail-closed REA provider probe adapter: without a sandbox
	// executor configured, Doctor reports rea_provider_unavailable instead of
	// claiming a provider is available.
	require.NotNil(t, deps.REAAdapter)
	_, err = deps.REAAdapter.Doctor(ctx)
	require.Error(t, err)
	require.Equal(t, platform.CodeREAProviderUnavailable, platform.Code(err))
}
