package ops

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)
	return root
}

func readExecutableScript(t *testing.T, rel string) string {
	t.Helper()
	root := repoRoot(t)
	path := filepath.Join(root, filepath.FromSlash(rel))
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.NotZero(t, info.Mode().Perm()&0o111, "%s must be executable", rel)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	script := string(data)
	require.True(t, strings.HasPrefix(script, "#!/usr/bin/env bash\n"), "%s shebang", rel)
	require.Contains(t, script, "set -euo pipefail", "%s strict mode", rel)
	require.Contains(t, script, "--help", "%s help flag", rel)
	require.Contains(t, script, "--mode", "%s mode flag", rel)
	require.Contains(t, script, "--json", "%s json flag", rel)
	if bash, err := exec.LookPath("bash"); err == nil {
		cmd := exec.Command(bash, "-n", path)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "bash -n %s: %s", rel, out)
	}
	return script
}

func TestBootstrapScriptContract(t *testing.T) {
	script := readExecutableScript(t, "scripts/pwnix-bootstrap.sh")
	for _, needle := range []string{
		"--no-build",
		"local|production",
		"COMPOSE_PROJECT_NAME",
		"docker compose -p",
		"docker compose",
		"ops-config-check.sh",
		"pwnix-docker.sh",
		"deploy",
		"up",
		"readyz",
		"token",
		"never print",
	} {
		require.Contains(t, script, needle, "pwnix-bootstrap.sh contract missing %q", needle)
	}
	for _, forbidden := range []string{
		`cat /data/auth.token`,
		`cat "$DATA_DIR/auth.token"`,
		`cat "$DATA_DIR/master.key"`,
		`cat /data/master.key`,
	} {
		require.NotContains(t, script, forbidden, "pwnix-bootstrap.sh must never print secrets (%q)", forbidden)
	}
	require.NotContains(t, strings.ToLower(script), "echo $token")
}

func TestOpsConfigCheckScriptContract(t *testing.T) {
	script := readExecutableScript(t, "scripts/ops-config-check.sh")
	for _, needle := range []string{
		"pwnixops",
		"config-check",
		"local|production",
		"PWNIX_GOTOOL_IMAGE",
		"docker run",
		"docker compose",
		"go run ./cmd/pwnixops",
	} {
		require.Contains(t, script, needle, "ops-config-check.sh contract missing %q", needle)
	}
	for _, forbidden := range []string{
		"auth.token",
		"master.key",
		"PWNIX_BACKUP_PASSPHRASE",
	} {
		require.NotContains(t, script, forbidden, "ops-config-check.sh must not reference secrets (%q)", forbidden)
	}
}

func TestComposeReadinessHealthchecksAndLoopbackPorts(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "compose.yaml"))
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, yaml.Unmarshal(raw, &doc))
	services, ok := doc["services"].(map[string]any)
	require.True(t, ok)

	rtd, ok := services["rtd"].(map[string]any)
	require.True(t, ok)
	rtdHC, ok := rtd["healthcheck"].(map[string]any)
	require.True(t, ok)
	rtdTest := stringFieldSlice(rtdHC["test"])
	require.Contains(t, strings.Join(rtdTest, " "), "/api/v1/readyz")
	require.NotContains(t, strings.Join(rtdTest, " "), "/api/v1/health")

	ports, ok := rtd["ports"].([]any)
	require.True(t, ok)
	require.NotEmpty(t, ports)
	for _, p := range ports {
		s := p.(string)
		require.True(t, strings.HasPrefix(s, "127.0.0.1:"), "rtd port must stay loopback-only: %s", s)
	}

	rtw, ok := services["rtw"].(map[string]any)
	require.True(t, ok)
	rtwHC, ok := rtw["healthcheck"].(map[string]any)
	require.True(t, ok)
	rtwTest := strings.Join(stringFieldSlice(rtwHC["test"]), " ")
	require.Contains(t, rtwTest, "rtw.ready")
	require.Contains(t, rtwTest, "find")
	require.Contains(t, rtwTest, "-mmin -2")
	require.Contains(t, rtwTest, "grep -q")

	for _, svcName := range []string{"rtd", "rtw"} {
		svc, ok := services[svcName].(map[string]any)
		require.True(t, ok, svcName)
		env, ok := svc["environment"].(map[string]any)
		require.True(t, ok, svcName)
		for _, key := range []string{
			"PWNIX_DEPLOYMENT_MODE",
			"PWNIX_SINGLE_OPERATOR_ACK",
			"PWNIX_TLS_TERMINATED",
			"PWNIX_SHUTDOWN_TIMEOUT",
			"PWNIX_HTTP_SHUTDOWN_TIMEOUT",
		} {
			require.Contains(t, env, key, "%s must pass through %s", svcName, key)
		}
	}
}

func stringFieldSlice(raw any) []string {
	switch v := raw.(type) {
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return v
	case string:
		return []string{v}
	default:
		return nil
	}
}
