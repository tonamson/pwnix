package sandbox

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/argvgate"
	"pwnix/internal/dind"
	"pwnix/internal/domain"
	"pwnix/internal/toolcatalog"
)

// TestGatedBashSandboxImageDockerIntegration is the real-dind integration
// gate for the no-shell runner inside pwnix-sandbox-web:local. It never fakes
// success: without explicit operator env vars it skips with the exact reason;
// when enabled it builds the real sandbox image from the asset binaries and
// runs a Gate-produced canonical plan through RunTool.
func TestGatedBashSandboxImageDockerIntegration(t *testing.T) {
	if os.Getenv("PWNIX_ARGV_GATE_DOCKER") != "1" {
		t.Skip("SKIP TestGatedBashSandboxImageDockerIntegration: set PWNIX_ARGV_GATE_DOCKER=1 (with PWNIX_DIND_HOST, PWNIX_ASSETS_DIR containing pwnixguard/pwnix-fetch/pwnix-argv-runner) to run real dind sandbox image integration")
	}
	assetsDir := strings.TrimSpace(os.Getenv("PWNIX_ASSETS_DIR"))
	if assetsDir == "" {
		t.Skip("SKIP TestGatedBashSandboxImageDockerIntegration: PWNIX_ASSETS_DIR is required with pwnixguard, pwnix-fetch, pwnix-argv-runner binaries")
	}
	for _, asset := range []string{"pwnixguard", "pwnix-fetch", "pwnix-argv-runner", "pwnix-request", "pwnix-jwt", "pwnix-race"} {
		if _, err := os.Stat(filepath.Join(assetsDir, asset)); err != nil {
			t.Skipf("SKIP TestGatedBashSandboxImageDockerIntegration: asset %s missing in PWNIX_ASSETS_DIR=%s: %v", asset, assetsDir, err)
		}
	}
	host := strings.TrimSpace(os.Getenv("PWNIX_DIND_HOST"))
	if host == "" {
		host = "tcp://dind:2375"
	}
	client, err := dind.New(host, nil)
	if err != nil {
		t.Skipf("SKIP TestGatedBashSandboxImageDockerIntegration: dind client unavailable at %s: %v", host, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	if err := client.Ping(ctx); err != nil {
		t.Skipf("SKIP TestGatedBashSandboxImageDockerIntegration: dind unavailable at %s: %v", host, err)
	}

	m := NewManager(client, assetsDir)
	require.NoError(t, m.EnsureImages(ctx))
	present, err := client.ImageInspect(ctx, "pwnix-sandbox-web:local")
	require.NoError(t, err)
	require.True(t, present, "sandbox image must be built")

	netInfo, err := m.EnsureOfflineNetwork(ctx, "argv-gate-docker")
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		_ = client.NetworkRemove(cleanupCtx, netInfo.Name)
	})

	manifest, ok := toolcatalog.Get(argvgate.ToolName)
	require.True(t, ok)
	require.NoError(t, toolcatalog.Validate(manifest))
	now := time.Now().UTC()
	gateCtx := argvgate.GateContext{
		Engagement: domain.Engagement{
			ID: "eng-argv-docker", Name: "argv docker", Client: "test",
			Status:    domain.EngagementActive,
			ValidFrom: now.Add(-time.Hour),
			ValidTo:   now.Add(time.Hour),
		},
		Policy: domain.EngagementPolicy{
			EngagementID:      "eng-argv-docker",
			ApprovalMode:      domain.ApprovalModeRiskBased,
			AllowedPacksTools: []string{argvgate.ToolName},
			UpdatedAt:         now,
		},
		Manifest: manifest,
		Now:      now,
	}
	certPEM := dockerIntegrationCertPEM(t)
	gateCtx.InputArtifact = &argvgate.InputArtifact{
		ID:     "art_docker_cert",
		Name:   "cert.pem",
		SHA256: argvgate.SHA256Hex(certPEM),
		Size:   int64(len(certPEM)),
	}
	command := "openssl x509 -in /work/input/cert.pem -noout -subject > /work/out/subject.txt"
	gateRes, err := argvgate.Gate(gateCtx, command, map[string]any{
		"command":           command,
		"timeout_s":         30,
		"input_artifact_id": "art_docker_cert",
		"input_name":        "cert.pem",
	})
	require.NoError(t, err)
	require.Equal(t, argvgate.NetworkOffline, gateRes.EffectiveNetworkMode)

	result, err := m.RunTool(ctx, ToolRunSpec{
		EngagementID:  "eng-argv-docker",
		RunID:         "run-argv-docker",
		ContainerName: fmt.Sprintf("rt-argv-gate-%d", time.Now().UnixNano()),
		Image:         "pwnix-sandbox-web:local",
		NetworkName:   netInfo.Name,
		Cmd:           gateRes.RunnerArgv(),
		ReadOnlyFiles: map[string][]byte{
			argvgate.PlanPath:      gateRes.CanonicalJSON,
			"/work/input/cert.pem": certPEM,
		},
		CollectFiles:   []string{"/work/out/subject.txt"},
		Timeout:        60 * time.Second,
		MaxOutputBytes: 262144,
		Offline:        true,
	})
	require.NoError(t, err)
	require.Equal(t, 0, result.ExitCode, "stderr=%s stdout=%s", string(result.Stderr), string(result.Stdout))
	require.Empty(t, result.Stdout)
	require.NotContains(t, string(result.Stderr), string(gateRes.CanonicalJSON))
	var collected *CollectedFile
	for i := range result.CollectedFiles {
		if result.CollectedFiles[i].Path == "/work/out/subject.txt" {
			collected = &result.CollectedFiles[i]
			break
		}
	}
	require.NotNil(t, collected, "collected /work/out/subject.txt missing")
	require.Contains(t, string(collected.Data), "CN=argv-gate-test")

	// Tampered expected hash must fail before any child execution.
	tamperedArgv := []string{argvgate.RunnerPath, argvgate.PlanPath, "sha256:" + strings.Repeat("0", 64)}
	badResult, err := m.RunTool(ctx, ToolRunSpec{
		EngagementID:  "eng-argv-docker",
		RunID:         "run-argv-docker-bad",
		ContainerName: fmt.Sprintf("rt-argv-gate-bad-%d", time.Now().UnixNano()),
		Image:         "pwnix-sandbox-web:local",
		NetworkName:   netInfo.Name,
		Cmd:           tamperedArgv,
		ReadOnlyFiles: map[string][]byte{
			argvgate.PlanPath:      gateRes.CanonicalJSON,
			"/work/input/cert.pem": certPEM,
		},
		Timeout:        30 * time.Second,
		MaxOutputBytes: 262144,
		Offline:        true,
	})
	require.NoError(t, err)
	require.NotEqual(t, 0, badResult.ExitCode)
	require.Contains(t, string(badResult.Stderr), "plan verification failed")
	require.Empty(t, badResult.CollectedFiles)
}

func dockerIntegrationCertPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "argv-gate-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
