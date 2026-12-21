package poc

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/sandbox"
)

type fakeSandboxRunner struct {
	interpAvailable bool
	interpErr       error
	probeCalls      []string
	offlineCalls    int
	engageCalls     int
	runSpecs        []sandbox.POCRunSpec
	runResult       sandbox.POCRunResult
	runErr          error
}

func (f *fakeSandboxRunner) ImageID(ctx context.Context, imageRef string) (string, error) {
	return "sha256:image", nil
}
func (f *fakeSandboxRunner) EnsureOfflineNetwork(ctx context.Context, engagementID string) (sandbox.NetworkInfo, error) {
	f.offlineCalls++
	return sandbox.NetworkInfo{Name: "rt-offline-" + engagementID}, nil
}
func (f *fakeSandboxRunner) EnsureEngagementNetwork(ctx context.Context, engagementID, proxySecret string) (sandbox.NetworkInfo, error) {
	f.engageCalls++
	if proxySecret == "" {
		return sandbox.NetworkInfo{}, errors.New("no secret")
	}
	return sandbox.NetworkInfo{Name: "rt-eng-" + engagementID, ProxyURL: "http://user:pass@rtguard:8080"}, nil
}
func (f *fakeSandboxRunner) POCInterpreterAvailable(ctx context.Context, image, interpreter string) (bool, error) {
	f.probeCalls = append(f.probeCalls, image+":"+interpreter)
	return f.interpAvailable, f.interpErr
}
func (f *fakeSandboxRunner) RunPOC(ctx context.Context, spec sandbox.POCRunSpec) (sandbox.POCRunResult, error) {
	f.runSpecs = append(f.runSpecs, spec)
	return f.runResult, f.runErr
}

func TestSandboxExecutorOfflineDirectArgvAndProbe(t *testing.T) {
	runner := &fakeSandboxRunner{interpAvailable: true, runResult: sandbox.POCRunResult{ContainerID: "cid", ExitCode: 0, Stdout: []byte("PWNED"), Duration: 50 * time.Millisecond, ContainerCleaned: true, CleanStateVerified: true, SnapshotReset: true}}
	exec := &SandboxExecutor{Sandbox: runner, Image: "pwnix-sandbox-web:local"}
	res, err := exec.RunPOC(context.Background(), SandboxRequest{
		EngagementID: "eng-1", Entrypoint: "poc.py", Interpreter: "python3",
		Args: []string{"arg1"}, NetworkMode: "offline",
		Files: map[string][]byte{"poc.py": []byte("print('PWNED')")}, Timeout: 30 * time.Second,
		Env: map[string]string{"PWNIX_POC_MODE": "lab_replica"},
	})
	require.NoError(t, err)
	require.True(t, res.ContainerCleaned)
	require.True(t, res.CleanStateVerified)
	require.Equal(t, []string{"pwnix-sandbox-web:local:python3"}, runner.probeCalls)
	require.Equal(t, 1, runner.offlineCalls)
	require.Equal(t, 0, runner.engageCalls)
	require.Len(t, runner.runSpecs, 1)
	spec := runner.runSpecs[0]
	require.True(t, spec.Offline)
	require.Equal(t, "", spec.ProxyURL)
	require.Equal(t, []string{"python3", "/work/poc/poc.py", "arg1"}, spec.Cmd)
	require.NotContains(t, spec.Env, "HTTP_PROXY")
	require.Equal(t, "lab_replica", spec.Env["PWNIX_POC_MODE"])
}

func TestSandboxExecutorInterpreterUnavailableZeroExecution(t *testing.T) {
	runner := &fakeSandboxRunner{interpAvailable: false}
	exec := &SandboxExecutor{Sandbox: runner, Image: "img"}
	_, err := exec.RunPOC(context.Background(), SandboxRequest{EngagementID: "eng-1", Entrypoint: "poc.py", Interpreter: "python3", NetworkMode: "offline", Files: map[string][]byte{"poc.py": []byte("x")}})
	require.ErrorIs(t, err, ErrInterpreterUnavailable)
	require.Empty(t, runner.runSpecs)
	require.Equal(t, 0, runner.offlineCalls)
}

func TestSandboxExecutorCurlTargetPlaceholderAndStatusParse(t *testing.T) {
	runner := &fakeSandboxRunner{interpAvailable: true, runResult: sandbox.POCRunResult{ContainerID: "cid", ExitCode: 0, Stdout: []byte("{\"ok\":true}\n200"), Duration: time.Second, ContainerCleaned: true, CleanStateVerified: true, SnapshotReset: true}}
	exec := &SandboxExecutor{Sandbox: runner, Image: "img", ProxySecret: func(string) string { return "secret" }}
	res, err := exec.RunPOC(context.Background(), SandboxRequest{
		EngagementID: "eng-1", Entrypoint: "poc.http", Interpreter: "curl",
		NetworkMode: "in_scope_target", TargetRef: "https://example.test/x",
		Files: map[string][]byte{"poc.http": []byte("url = \"{{PWNIX_POC_TARGET}}\"")}, Timeout: 15 * time.Second,
	})
	require.NoError(t, err)
	require.Equal(t, 200, res.ResponseStatus)
	require.Equal(t, []byte("{\"ok\":true}"), res.Stdout)
	require.Equal(t, 1, runner.engageCalls)
	require.Equal(t, 0, runner.offlineCalls)
	spec := runner.runSpecs[0]
	require.False(t, spec.Offline)
	require.Contains(t, spec.ProxyURL, "rtguard")
	require.Contains(t, string(spec.Files["poc.http"]), "https://example.test/x")
	require.NotContains(t, string(spec.Files["poc.http"]), "{{PWNIX_POC_TARGET}}")
	require.Equal(t, []string{"curl", "-sS", "-o", "-", "-w", "%{http_code}", "--max-time", "15", "--config", "/work/poc/poc.http"}, spec.Cmd)
	// in_scope_target rejects non-curl directly.
	_, err = exec.RunPOC(context.Background(), SandboxRequest{EngagementID: "e", Entrypoint: "poc.py", Interpreter: "python3", NetworkMode: "in_scope_target", TargetRef: "https://example.test", Files: map[string][]byte{"poc.py": []byte("x")}})
	require.ErrorIs(t, err, ErrUnsupportedTargetMode)
	// nil sandbox error.
	_, err = (&SandboxExecutor{}).RunPOC(context.Background(), SandboxRequest{})
	require.ErrorIs(t, err, ErrExecutorUnavailable)
	_ = net.IPv4len
}
