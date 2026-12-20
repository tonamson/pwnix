package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/config"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/platform"
	"pwnix/internal/reaadapter"
	"pwnix/internal/sandbox"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type fakeREAToolManager struct {
	ensureImageCalls  int
	ensureNetCalls    int
	offlineEngagement string
	lastSpec          sandbox.ToolRunSpec
	stdout            []byte
	exitCode          int
}

func (f *fakeREAToolManager) EnsureREAToolsImage(context.Context) error {
	f.ensureImageCalls++
	return nil
}

func (f *fakeREAToolManager) EnsureOfflineNetwork(_ context.Context, engagementID string) (sandbox.NetworkInfo, error) {
	f.ensureNetCalls++
	f.offlineEngagement = engagementID
	return sandbox.NetworkInfo{Name: "rt-offline-test"}, nil
}

func (f *fakeREAToolManager) RunTool(_ context.Context, spec sandbox.ToolRunSpec) (sandbox.ToolRunResult, error) {
	f.lastSpec = spec
	return sandbox.ToolRunResult{ExitCode: f.exitCode, Stdout: f.stdout}, nil
}

func TestREASandboxExecutorRunsPinnedImageOfflineWithReadOnlyArtifact(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "fixture.apk")
	require.NoError(t, os.WriteFile(source, []byte("PK\x03\x04artifact-bytes"), 0o600))
	manager := &fakeREAToolManager{stdout: []byte(`{"ok":true}`)}
	exec := &reaSandboxExecutor{manager: manager}
	req := reaadapter.Request{
		AnalysisID: "an-1", ArtifactPath: "/work/input/fixture.apk", TargetKind: "mobile_android",
		Command: "inspect-android-package", EngagementID: "eng-1", ArtifactSourcePath: source,
		Timeout: 30 * time.Second,
	}
	ctx := reaadapter.WithRequest(context.Background(), req)
	stdout, _, err := exec.Run(ctx, []string{"rea", "inspect-android-package", "/work/input/fixture.apk", "--json"}, nil)
	require.NoError(t, err)
	require.Equal(t, `{"ok":true}`, string(stdout))
	require.Equal(t, 1, manager.ensureImageCalls)
	require.Equal(t, 1, manager.ensureNetCalls)
	require.Equal(t, "eng-1", manager.offlineEngagement)
	require.Equal(t, sandbox.REAToolsImageRef, manager.lastSpec.Image)
	require.True(t, manager.lastSpec.Offline)
	require.Equal(t, "rt-offline-test", manager.lastSpec.NetworkName)
	require.Equal(t, []byte("PK\x03\x04artifact-bytes"), manager.lastSpec.ReadOnlyFiles["/work/input/fixture.apk"])
	require.Empty(t, manager.lastSpec.Files)
	require.Empty(t, manager.lastSpec.Env)
}

func TestREASandboxExecutorFailsClosedWithoutManagerOrArtifact(t *testing.T) {
	exec := &reaSandboxExecutor{}
	_, _, err := exec.Run(context.Background(), []string{"rea", "--version", "--json"}, nil)
	require.Error(t, err)
	require.Equal(t, platform.CodeREAProviderUnavailable, platform.Code(err))

	manager := &fakeREAToolManager{stdout: []byte("{}")}
	exec = &reaSandboxExecutor{manager: manager}
	req := reaadapter.Request{
		ArtifactPath: "/work/input/fixture.apk", EngagementID: "eng-1",
		ArtifactSourcePath: filepath.Join(t.TempDir(), "missing.apk"),
	}
	_, _, err = exec.Run(reaadapter.WithRequest(context.Background(), req),
		[]string{"rea", "inspect-artifact", "/work/input/fixture.apk", "--json"}, nil)
	require.Error(t, err)
	require.Equal(t, platform.CodeAppArtifactInvalid, platform.Code(err))

	manager.stdout = nil
	manager.exitCode = 2
	req.ArtifactSourcePath = ""
	_, _, err = exec.Run(reaadapter.WithRequest(context.Background(), req),
		[]string{"rea", "--version", "--json"}, nil)
	require.Error(t, err)
}

func TestBuildREASandboxAnalyzerAndEvidenceStoreWiring(t *testing.T) {
	analyzer := buildREASandboxAnalyzer(nil)
	require.NotNil(t, analyzer)
	_, err := analyzer.Analyze(context.Background(), reaadapter.Request{
		AnalysisID: "an-1", Command: "inspect-artifact", ArtifactPath: "/work/input/app.apk",
		TargetKind: "mobile_android",
	})
	require.Error(t, err)
	require.Equal(t, platform.CodeREAProviderUnavailable, platform.Code(err))

	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x71}, 32))
	require.NoError(t, err)
	redactor := vault.NewRedactor()
	redactor.AddSecret("operator-secret-sentinel")
	ev := buildEvidenceStore(dir, st, sealer, redactor)
	require.NotNil(t, ev)
	require.Same(t, st, ev.Records)
	require.Same(t, sealer, ev.Sealer)
	require.Equal(t, filepath.Join(dir, "evidence"), ev.Dir)
	require.Same(t, redactor, ev.OperatorSecrets)
	require.Same(t, redactor, ev.Base)
	require.NotNil(t, ev.Binder)
	require.NotNil(t, ev.Exempt)
}

func TestNewWorkerEnginePreservesREAAndEvidenceConfig(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x72}, 32))
	require.NoError(t, err)
	redactor := vault.NewRedactor()
	ev := buildEvidenceStore(dir, st, sealer, redactor)
	analyzer := buildREASandboxAnalyzer(&fakeREAToolManager{})
	cfg := config.Config{DataDir: dir, MaxConcurrentNodes: 4, SessionTTL: time.Minute}
	eng := newWorkerEngine(cfg, engine.Config{
		Store: st, WorkerID: "rtw", REAAnalyzer: analyzer, EvidenceStore: ev,
	}, nil)
	require.NotNil(t, eng)
	require.Equal(t, analyzer, eng.REAAnalyzer)
	require.Same(t, ev, eng.EvidenceStore)
	require.NotNil(t, eng.REAAnalyzer)
	require.Same(t, st, eng.EvidenceStore.Records)
	// Engine Config default agents helper remains independent of role definitions.
	require.True(t, agents.ValidWorkerRole(agents.RoleREAAnalyst))
	require.Equal(t, domain.AppTargetMobileAndroid, domain.AppTargetKind("mobile_android"))
}
