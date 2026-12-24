package ops

import (
	"bytes"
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
		"PWNIX_DATA_DIR=\"$DATA_DIR\"",
		"STACK_START_ATTEMPTED",
		"PROJECT_PREEXISTED",
		"down -v --remove-orphans",
		"docker image rm",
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
		"go build -o",
		"env_args+=(-e",
		"mount_args+=(-v",
		"$HOST_DATA_DIR:$HOST_DATA_DIR:ro",
		"PWNIX_OPS_CONFIG_CHECK_RO=1",
		"PWNIX_DEPLOYMENT_MODE",
		"PWNIX_SINGLE_OPERATOR_ACK",
		"PWNIX_TLS_TERMINATED",
		"PWNIX_HTTP_ADDR",
		"PWNIX_LOG_LEVEL",
		"PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS",
		"PWNIX_DATA_DIR",
		"PWNIX_READY_PATH",
		"PWNIX_SHUTDOWN_TIMEOUT",
		"PWNIX_HTTP_SHUTDOWN_TIMEOUT",
	} {
		require.Contains(t, script, needle, "ops-config-check.sh contract missing %q", needle)
	}
	for _, forbidden := range []string{
		"auth.token",
		"master.key",
		"PWNIX_BACKUP_PASSPHRASE",
		"PWNIX_V3_TELEGRAM_BOT_TOKEN",
		"PWNIX_V3_TELEGRAM_CHAT_ID",
		"go run ./cmd/pwnixops",
	} {
		require.NotContains(t, script, forbidden, "ops-config-check.sh must not use/forward %q", forbidden)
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
	require.Contains(t, rtwTest, "PWNIX_READY_PATH:-/data/rtw.ready")
	require.Contains(t, rtwTest, "$$ready")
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

func writeFakeDocker(t *testing.T) (binDir, logPath string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "docker-args.log")
	script := `#!/usr/bin/env bash
set -euo pipefail
if [ -n "${FAKE_DOCKER_LOG:-}" ]; then
  for a in "$@"; do printf '%s\n' "$a"; done >> "$FAKE_DOCKER_LOG"
fi
argv=("$@")
envs=()
i=0
while [ "$i" -lt "${#argv[@]}" ]; do
  arg="${argv[$i]}"
  case "$arg" in
    -e)
      envs+=("${argv[$((i+1))]}")
      i=$((i+2))
      ;;
    -v|-w|--network)
      i=$((i+2))
      ;;
    --rm)
      i=$((i+1))
      ;;
    fake-gotool)
      i=$((i+1))
      break
      ;;
    *)
      i=$((i+1))
      ;;
  esac
done
cmd=("${argv[@]:$i}")
exec env -i \
  PATH="$PATH" HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" \
  GOCACHE="${GOCACHE:-/tmp/go-build}" GOPATH="${GOPATH:-/go}" GOMODCACHE="${GOMODCACHE:-/go/pkg/mod}" \
  "${envs[@]}" "${cmd[@]}"
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "docker"), []byte(script), 0o755))
	return dir, logPath
}

func opsConfigSmokeEnv(t *testing.T, binDir, logPath string, extra map[string]string) []string {
	t.Helper()
	base := os.Environ()
	env := make([]string, 0, len(base)+len(extra)+4)
	for _, kv := range base {
		if strings.HasPrefix(kv, "PWNIX_") || strings.HasPrefix(kv, "FAKE_DOCKER_LOG=") || strings.HasPrefix(kv, "PATH=") {
			continue
		}
		env = append(env, kv)
	}
	path := binDir + string(os.PathListSeparator) + os.Getenv("PATH")
	env = append(env,
		"PATH="+path,
		"FAKE_DOCKER_LOG="+logPath,
		"PWNIX_GOTOOL_IMAGE=fake-gotool",
	)
	for k, v := range extra {
		env = append(env, k+"="+v)
	}
	return env
}

func TestBootstrapFailureTearsDownNewTemporaryProject(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	root := repoRoot(t)
	binDir := t.TempDir()
	logPath := filepath.Join(binDir, "docker.log")
	fakeDocker := `#!/usr/bin/env bash
set -euo pipefail
if [ -n "${FAKE_DOCKER_LOG:-}" ]; then
  { printf 'ARGS:'; printf ' %s' "$@"; printf '\n'; } >> "$FAKE_DOCKER_LOG"
fi
cmd="${1:-}"
shift || true
case "$cmd" in
  ps|volume|image|info)
    exit 0
    ;;
  compose)
    if [ "${1:-}" = "-p" ]; then shift 2; fi
    sub="${1:-}"
    case "$sub" in
      config)
        if [ "${2:-}" = "--services" ]; then printf 'dind\nrtd\nrtw\n'; fi
        exit 0
        ;;
      run)
        printf '{"ok":true,"mode":"local","checks":[{"name":"config","ok":true}]}\n'
        exit 0
        ;;
      up)
        exit 1
        ;;
      *)
        exit 0
        ;;
    esac
    ;;
esac
exit 0
`
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "docker"), []byte(fakeDocker), 0o755))
	dataDir := t.TempDir()
	base := os.Environ()
	env := make([]string, 0, len(base)+8)
	for _, kv := range base {
		if strings.HasPrefix(kv, "PWNIX_") || strings.HasPrefix(kv, "COMPOSE_PROJECT_NAME=") ||
			strings.HasPrefix(kv, "FAKE_DOCKER_LOG=") || strings.HasPrefix(kv, "PATH=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"FAKE_DOCKER_LOG="+logPath,
		"COMPOSE_PROJECT_NAME=rt-ops-cleanup-test",
		"PWNIX_HOST_DATA_DIR="+dataDir,
	)
	cmd := exec.Command(filepath.Join(root, "scripts", "pwnix-bootstrap.sh"), "--mode", "local", "--no-build")
	cmd.Dir = root
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	require.Error(t, err, string(out))
	ee, ok := err.(*exec.ExitError)
	require.True(t, ok)
	require.Equal(t, 1, ee.ExitCode(), string(out))
	logData, err := os.ReadFile(logPath)
	require.NoError(t, err)
	logText := string(logData)
	require.Contains(t, logText, "down -v --remove-orphans")
	require.Contains(t, logText, "image rm -f rt-ops-cleanup-test-rtd:latest rt-ops-cleanup-test-rtw:latest")
}

func TestOpsConfigCheckForwardsEnvMountsDataDirAndPreservesExitCodes(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go unavailable in test environment")
	}
	root := repoRoot(t)
	script := filepath.Join(root, "scripts", "ops-config-check.sh")
	binDir, logPath := writeFakeDocker(t)

	run := func(extra map[string]string, args ...string) (int, string, string) {
		t.Helper()
		_ = os.Remove(logPath)
		cmd := exec.Command(script, args...)
		cmd.Dir = root
		cmd.Env = opsConfigSmokeEnv(t, binDir, logPath, extra)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		code := 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				t.Fatalf("run script: %v", err)
			}
		}
		return code, stdout.String(), stderr.String()
	}

	// Valid production host env: forwarded vars, host data-dir mount, secret
	// mode/key checks against the host path, exit 0, no secret value leakage.
	dataDir := t.TempDir()
	keySentinel := "MASTER-KEY-SMOKE-SENTINEL-012345"
	require.Len(t, keySentinel, 32)
	tokenSentinel := "AUTH-TOKEN-SMOKE-SENTINEL-0123456789abcdef"
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, "master.key"), []byte(keySentinel), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, "auth.token"), []byte(tokenSentinel), 0o600))
	code, stdout, stderr := run(map[string]string{
		"PWNIX_DEPLOYMENT_MODE":              "production",
		"PWNIX_SINGLE_OPERATOR_ACK":          "1",
		"PWNIX_TLS_TERMINATED":               "1",
		"PWNIX_HTTP_ADDR":                    "0.0.0.0:8787",
		"PWNIX_LOG_LEVEL":                    "info",
		"PWNIX_DATA_DIR":                     dataDir,
		"PWNIX_V3_TELEGRAM_BOT_TOKEN":        "SECRET-SMOKE-SENTINEL",
		"PWNIX_BACKUP_PASSPHRASE_FILE":       "/secret/should/not/forward",
		"PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS": "0",
	}, "--mode", "production", "--json")
	require.Equal(t, 0, code, "stdout=%s stderr=%s", stdout, stderr)
	require.Contains(t, stdout, `"ok":true`)
	require.NotContains(t, stdout, keySentinel)
	require.NotContains(t, stdout, tokenSentinel)
	require.NotContains(t, stdout, dataDir)
	logData, err := os.ReadFile(logPath)
	require.NoError(t, err)
	logText := string(logData)
	for _, want := range []string{
		"-e\nPWNIX_DEPLOYMENT_MODE=production\n",
		"-e\nPWNIX_SINGLE_OPERATOR_ACK=1\n",
		"-e\nPWNIX_TLS_TERMINATED=1\n",
		"-e\nPWNIX_HTTP_ADDR=0.0.0.0:8787\n",
		"-e\nPWNIX_LOG_LEVEL=info\n",
		"-e\nPWNIX_ALLOW_INSECURE_LAB_ENDPOINTS=0\n",
		"-e\nPWNIX_DATA_DIR=" + dataDir + "\n",
		"-e\nPWNIX_OPS_CONFIG_CHECK_RO=1\n",
		dataDir + ":" + dataDir + ":ro\n",
	} {
		require.Contains(t, logText, want, "missing forwarding/mount in docker args:\n%s", logText)
	}
	for _, forbidden := range []string{"SECRET-SMOKE-SENTINEL", "PWNIX_V3_TELEGRAM_BOT_TOKEN", "PWNIX_BACKUP_PASSPHRASE_FILE", keySentinel, tokenSentinel} {
		require.NotContains(t, logText, forbidden, "secret/forbidden value leaked in docker args:\n%s", logText)
	}

	// Child exit 2 (configuration error) must be preserved as exit 2, not 1.
	code, stdout, stderr = run(map[string]string{
		"PWNIX_DEPLOYMENT_MODE": "production",
		"PWNIX_LOG_LEVEL":       "info",
		"PWNIX_HTTP_ADDR":       "127.0.0.1:8787",
	}, "--mode", "production", "--json")
	require.Equal(t, 2, code, "stdout=%s stderr=%s", stdout, stderr)
	require.Contains(t, stdout, "PWNIX_SINGLE_OPERATOR_ACK")

	// Child exit 3 (environment/path error) must be preserved as exit 3.
	linkParent := t.TempDir()
	link := filepath.Join(linkParent, "data-link")
	require.NoError(t, os.Symlink(t.TempDir(), link))
	code, stdout, stderr = run(map[string]string{
		"PWNIX_DEPLOYMENT_MODE":     "production",
		"PWNIX_SINGLE_OPERATOR_ACK": "1",
		"PWNIX_LOG_LEVEL":           "info",
		"PWNIX_HTTP_ADDR":           "127.0.0.1:8787",
		"PWNIX_DATA_DIR":            link,
	}, "--mode", "production", "--json")
	require.Equal(t, 3, code, "stdout=%s stderr=%s", stdout, stderr)
	require.Contains(t, stdout, "data_dir")
}
