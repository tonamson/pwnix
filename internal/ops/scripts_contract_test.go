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

func TestDrillScriptsContract(t *testing.T) {
	cases := []struct {
		rel     string
		command string
		needles []string
	}{
		{"scripts/ops-backup-drill.sh", "backup-drill", []string{"--passphrase-file", "--passphrase-stdin", "< \"$PASS_FILE\"", "ro"}},
		{"scripts/ops-dr.sh", "dr-drill", []string{"--passphrase-file", "--passphrase-stdin", "--confirm", "< \"$PASS_FILE\"", "ro", "disposable"}},
	}
	for _, tc := range cases {
		root := repoRoot(t)
		path := filepath.Join(root, filepath.FromSlash(tc.rel))
		info, err := os.Stat(path)
		require.NoError(t, err)
		require.NotZero(t, info.Mode().Perm()&0o111, "%s must be executable", tc.rel)
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		script := string(data)
		require.True(t, strings.HasPrefix(script, "#!/usr/bin/env bash\n"), "%s shebang", tc.rel)
		require.Contains(t, script, "set -euo pipefail", "%s strict mode", tc.rel)
		require.Contains(t, script, "--help", "%s help flag", tc.rel)
		require.Contains(t, script, "--json", "%s json flag", tc.rel)
		require.Contains(t, script, "pwnixops", "%s builds the ops CLI", tc.rel)
		require.Contains(t, script, tc.command, "%s runs the %s subcommand", tc.rel, tc.command)
		require.Contains(t, script, "go build -o", "%s builds a temp binary to preserve exit codes", tc.rel)
		for _, needle := range tc.needles {
			require.Contains(t, script, needle, "%s contract missing %q", tc.rel, needle)
		}
		for _, forbidden := range []string{
			"PWNIX_BACKUP_PASSPHRASE",
			"--passphrase ",
			"echo \"$PASS",
			"cat \"$PASS_FILE\"",
			"go run ./cmd/pwnixops",
		} {
			require.NotContains(t, script, forbidden, "%s must never pass/print the passphrase via %q", tc.rel, forbidden)
		}
		if bash, err := exec.LookPath("bash"); err == nil {
			out, err := exec.Command(bash, "-n", path).CombinedOutput()
			require.NoError(t, err, "bash -n %s: %s", tc.rel, out)
		}
	}
}

func TestRekeyScriptContract(t *testing.T) {
	rel := "scripts/rt-rotate-keys.sh"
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
	for _, needle := range []string{
		"--help", "--json", "--master-key", "--dry-run", "--confirm",
		"--new-key-file", "pwnixops", "rekey", "go build -o",
	} {
		require.Contains(t, script, needle, "%s contract missing %q", rel, needle)
	}
	// Rotation must not print key material or run the un-compiled CLI (which
	// would mask exit codes), and must not use --mode (not a rekey flag).
	for _, forbidden := range []string{
		"go run ./cmd/pwnixops", "--mode", "cat /data/master.key", "echo \"$NEW_KEY",
	} {
		require.NotContains(t, script, forbidden, "%s must not contain %q", rel, forbidden)
	}
	if bash, err := exec.LookPath("bash"); err == nil {
		out, err := exec.Command(bash, "-n", path).CombinedOutput()
		require.NoError(t, err, "bash -n %s: %s", rel, out)
	}
}

func TestObservabilityScriptContract(t *testing.T) {
	rel := "scripts/ops-check-alerts.sh"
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
	for _, needle := range []string{
		"--help", "--json", "--check", "alerts check", "slo check", "logs verify",
		"pwnixops", "go build -o", ":ro",
	} {
		require.Contains(t, script, needle, "%s contract missing %q", rel, needle)
	}
	// Must build the CLI (not run it un-compiled, which masks exit codes) and
	// never mount the data dir writable or print secrets.
	for _, forbidden := range []string{
		"go run ./cmd/pwnixops", "-v \"$HOST_DATA_DIR:/data\"\n", "master.key",
	} {
		require.NotContains(t, script, forbidden, "%s must not contain %q", rel, forbidden)
	}
	if bash, err := exec.LookPath("bash"); err == nil {
		out, err := exec.Command(bash, "-n", path).CombinedOutput()
		require.NoError(t, err, "bash -n %s: %s", rel, out)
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
  GOCACHE="${GOCACHE:-/tmp/go-build}" GOPATH="${GOPATH:-$HOME/go}" GOMODCACHE="${GOMODCACHE:-$HOME/go/pkg/mod}" \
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

func readOpsScript(t *testing.T, rel string) string {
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
	if bash, err := exec.LookPath("bash"); err == nil {
		cmd := exec.Command(bash, "-n", path)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "bash -n %s: %s", rel, out)
	}
	return script
}

func TestUpgradeAndRollbackScriptContracts(t *testing.T) {
	upgrade := readOpsScript(t, "scripts/pwnix-upgrade.sh")
	for _, needle := range []string{
		"--backup-passphrase-file",
		"--confirm",
		"COMPOSE_PROJECT_NAME",
		`docker compose -p "$PROJECT"`,
		"run_pwnixops",
		"--entrypoint pwnixops",
		"preflight --json",
		"preflight --require-backup-fresh --json",
		"scripts/pwnix-backup.sh\" create --json",
		"PWNIX_BACKUP_PASSPHRASE_FILE=\"$PASS_FILE\"",
		"compose stop rtw",
		"compose stop rtd",
		"migrate --confirm --require-backup-fresh --json",
		"up -d --remove-orphans --wait dind rtd rtw",
		"/api/v1/readyz",
		"migrate-plan --json",
		"scripts/pwnix-rollback.sh",
		"rollback_now",
		"trap cleanup EXIT",
		"never printed",
	} {
		require.Contains(t, upgrade, needle, "pwnix-upgrade.sh contract missing %q", needle)
	}
	for _, forbidden := range []string{
		`cat "$PASS_FILE"`,
		`cat "$PASS"`,
		`--passphrase `,
		"goose down",
		"restore-old",
		`rm -rf /data`,
	} {
		require.NotContains(t, upgrade, forbidden, "pwnix-upgrade.sh must not contain %q", forbidden)
	}

	rollback := readOpsScript(t, "scripts/pwnix-rollback.sh")
	for _, needle := range []string{
		"--backup-passphrase-file",
		"--archive",
		"--confirm",
		"COMPOSE_PROJECT_NAME",
		`docker compose -p "$PROJECT"`,
		"--entrypoint pwnixops",
		"scripts/pwnix-backup.sh\" list",
		"--entrypoint sha256sum",
		"backup sha256:",
		"compose stop rtw rtd",
		"scripts/pwnix-backup.sh\" verify",
		"scripts/pwnix-backup.sh\" restore \"$ARCHIVE_CONTAINER\" --force",
		".restore-old-",
		"up -d --remove-orphans --wait dind rtd rtw",
		"/api/v1/readyz",
		"preflight --json",
		"migrate-plan --json",
		"PWNIX_BACKUP_PASSPHRASE_FILE=\"$PASS_FILE\"",
		"never deleted",
	} {
		require.Contains(t, rollback, needle, "pwnix-rollback.sh contract missing %q", needle)
	}
	for _, forbidden := range []string{
		`cat "$PASS_FILE"`,
		`cat "$PASS"`,
		`--passphrase `,
		"goose down",
		"rm -rf /data",
		"down -v",
	} {
		require.NotContains(t, rollback, forbidden, "pwnix-rollback.sh must not contain %q", forbidden)
	}
}

func writeUpgradeFakeDocker(t *testing.T) (binDir, logPath string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "fake-docker.log")
	script := `#!/usr/bin/env bash
set -euo pipefail
log_line() {
  if [ -n "${FAKE_DOCKER_LOG:-}" ]; then
    {
      printf 'PROJECT:%s ARGS:' "${COMPOSE_PROJECT_NAME:-}"
      printf ' %s' "$@"
      printf '\n'
    } >> "$FAKE_DOCKER_LOG"
    if env | grep -qiE '(^|_)(PASS|PASS_PHRASE|BACKUP_PASSPHRASE)='; then
      env | grep -iE '(^|_)(PASS|PASS_PHRASE|BACKUP_PASSPHRASE)=' | sed 's/^/ENV:/' >> "$FAKE_DOCKER_LOG" || true
    fi
  fi
}
log_line "$@"
if [ "${1:-}" = "info" ]; then
  exit 0
fi
if [ "${1:-}" != "compose" ]; then
  exit 0
fi
shift
if [ "${1:-}" = "-p" ]; then
  shift 2
fi
sub="${1:-}"
shift || true
case "$sub" in
  stop)
    exit 0
    ;;
  ps|config|down)
    exit 0
    ;;
  up)
    if [ "${FAKE_DOCKER_FAIL_UP:-0}" = "1" ]; then
      echo "fake up failure" >&2
      exit 1
    fi
    exit 0
    ;;
  exec)
    printf '{"status":"ok"}\n'
    exit 0
    ;;
  run)
    args=("$@")
    entrypoint=""
    cmd=()
    i=0
    while [ "$i" -lt "${#args[@]}" ]; do
      a="${args[$i]}"
      case "$a" in
        --entrypoint)
          entrypoint="${args[$((i+1))]}"
          i=$((i+2))
          ;;
        -e|-v|-w|--network|-p)
          i=$((i+2))
          ;;
        -T|--rm|--no-deps|--no-build)
          i=$((i+1))
          ;;
        rtd|rtw|gotool|gotool-race)
          i=$((i+1))
          cmd=("${args[@]:$i}")
          break
          ;;
        *)
          i=$((i+1))
          ;;
      esac
    done
    case "$entrypoint" in
      rtbackup)
        case "${cmd[0]:-}" in
          create)
            printf '{"schema_version":30,"files":2}\n'
            ;;
          verify)
            printf '{"ok":true}\n'
            ;;
          restore)
            printf '{"restored":true,"schema_version":30}\n'
            ;;
          *)
            printf '{"ok":true}\n'
            ;;
        esac
        exit 0
        ;;
      sh)
        # U6 backup list implementation.
        printf '         123  rt-backup-20261224T110000Z.rtbak\n'
        exit 0
        ;;
      sha256sum)
        printf '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  /data/backups/rt-backup-20261224T110000Z.rtbak\n'
        exit 0
        ;;
      pwnixops)
        case "${cmd[0]:-}" in
          preflight)
            printf '{"ok":true,"schema_version":30,"pending":0,"checks":[{"name":"config","status":"ok","detail":"configuration valid (local)"}]}\n'
            exit 0
            ;;
          migrate)
            if [ "${FAKE_DOCKER_FAIL_MIGRATE:-0}" = "1" ]; then
              printf '{"ok":false,"error":"migration_failed"}\n'
              exit 3
            fi
            printf '{"ok":true,"current_before":29,"target":30,"current_after":30,"pending_before":1,"migrated":true,"unknown":false}\n'
            exit 0
            ;;
          migrate-plan)
            printf '{"current":30,"target":30,"pending":[],"unknown":false}\n'
            exit 0
            ;;
        esac
        ;;
    esac
    exit 0
    ;;
esac
exit 0
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "docker"), []byte(script), 0o755))
	return dir, logPath
}

func upgradeScriptEnv(binDir, logPath string, extra map[string]string) []string {
	base := os.Environ()
	env := make([]string, 0, len(base)+8)
	for _, kv := range base {
		if strings.HasPrefix(kv, "PWNIX_") || strings.HasPrefix(kv, "COMPOSE_PROJECT_NAME=") ||
			strings.HasPrefix(kv, "FAKE_DOCKER_") || strings.HasPrefix(kv, "PATH=") {
			continue
		}
		env = append(env, kv)
	}
	path := binDir + string(os.PathListSeparator) + os.Getenv("PATH")
	env = append(env,
		"PATH="+path,
		"FAKE_DOCKER_LOG="+logPath,
		"COMPOSE_PROJECT_NAME=rt-ops-upgrade-test",
	)
	for k, v := range extra {
		env = append(env, k+"="+v)
	}
	return env
}

func writeUpgradePassphraseFile(t *testing.T, dir, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(dir, "upgrade.pass")
	require.NoError(t, os.WriteFile(path, []byte(content), mode))
	require.NoError(t, os.Chmod(path, mode))
	return path
}

func runOpsScript(t *testing.T, root, scriptPath string, env []string, stdin string, args ...string) (int, string, string) {
	t.Helper()
	cmd := exec.Command(scriptPath, args...)
	cmd.Dir = root
	cmd.Env = env
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	} else {
		cmd.Stdin = strings.NewReader("")
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			t.Fatalf("run %s: %v", scriptPath, err)
		}
	}
	return code, stdout.String(), stderr.String()
}

func TestUpgradeScriptFakeDockerSequenceAndPassphraseHygiene(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	root := repoRoot(t)
	binDir, logPath := writeUpgradeFakeDocker(t)
	passSentinel := "UPGRADE-PASS-SENTINEL-0123456789abcdef"
	passDir := t.TempDir()
	passFile := writeUpgradePassphraseFile(t, passDir, passSentinel+"\n", 0o600)
	env := upgradeScriptEnv(binDir, logPath, nil)
	code, stdout, stderr := runOpsScript(t, root, filepath.Join(root, "scripts", "pwnix-upgrade.sh"), env, "", "--backup-passphrase-file", passFile, "--confirm")
	require.Equal(t, 0, code, "stdout=%s\nstderr=%s", stdout, stderr)
	require.NotContains(t, stdout, passSentinel)
	require.NotContains(t, stderr, passSentinel)
	logData, err := os.ReadFile(logPath)
	require.NoError(t, err)
	logText := string(logData)
	require.NotContains(t, logText, passSentinel, "passphrase leaked to docker args/env")
	require.Contains(t, logText, "PROJECT:rt-ops-upgrade-test ARGS: compose -p rt-ops-upgrade-test")
	require.Contains(t, logText, "-p rt-ops-upgrade-test run --rm --no-deps -T --entrypoint pwnixops rtd preflight --json")

	lines := strings.Split(strings.TrimSpace(logText), "\n")
	findLine := func(needle string) int {
		for i, line := range lines {
			if strings.Contains(line, needle) {
				return i
			}
		}
		return -1
	}
	backupIdx := findLine("--entrypoint rtbackup rtd create")
	stopIdx := findLine("compose -p rt-ops-upgrade-test stop rtw")
	migrateIdx := findLine("--entrypoint pwnixops rtd migrate --confirm --require-backup-fresh --json")
	upIdx := findLine("compose -p rt-ops-upgrade-test up -d --remove-orphans --wait dind rtd rtw")
	readyIdx := findLine("compose -p rt-ops-upgrade-test exec -T rtd wget -qO- http://127.0.0.1:8787/api/v1/readyz")
	planIdx := findLine("--entrypoint pwnixops rtd migrate-plan --json")
	require.NotEqual(t, -1, backupIdx, logText)
	require.NotEqual(t, -1, stopIdx, logText)
	require.NotEqual(t, -1, migrateIdx, logText)
	require.NotEqual(t, -1, upIdx, logText)
	require.NotEqual(t, -1, readyIdx, logText)
	require.NotEqual(t, -1, planIdx, logText)
	require.Less(t, backupIdx, stopIdx, logText)
	require.Less(t, stopIdx, migrateIdx, logText)
	require.Less(t, migrateIdx, upIdx, logText)
	require.Less(t, upIdx, readyIdx, logText)
	require.Less(t, readyIdx, planIdx, logText)
	require.Contains(t, logText, "preflight --require-backup-fresh --json")
	require.Contains(t, stdout, "upgrade complete")
	require.Contains(t, stdout, "/data/backups/rt-backup-")
}

func TestUpgradeScriptFailureTriggersRollback(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	root := repoRoot(t)
	binDir, logPath := writeUpgradeFakeDocker(t)
	passSentinel := "UPGRADE-FAIL-PASS-SENTINEL-0123456789"
	passFile := writeUpgradePassphraseFile(t, t.TempDir(), passSentinel+"\n", 0o600)
	env := upgradeScriptEnv(binDir, logPath, map[string]string{"FAKE_DOCKER_FAIL_MIGRATE": "1"})
	code, stdout, stderr := runOpsScript(t, root, filepath.Join(root, "scripts", "pwnix-upgrade.sh"), env, "", "--backup-passphrase-file", passFile, "--confirm")
	require.NotEqual(t, 0, code, "stdout=%s\nstderr=%s", stdout, stderr)
	require.Contains(t, stderr, "rollback")
	logData, err := os.ReadFile(logPath)
	require.NoError(t, err)
	logText := string(logData)
	require.NotContains(t, logText, passSentinel)
	require.NotContains(t, stdout+stderr, passSentinel)
	require.Contains(t, logText, "--entrypoint sha256sum rtd /data/backups/rt-backup-")
	require.Contains(t, logText, "--entrypoint rtbackup rtd verify /data/backups/rt-backup-")
	require.Contains(t, logText, "--entrypoint rtbackup rtd restore /data/backups/rt-backup-")
	require.Contains(t, logText, "compose -p rt-ops-upgrade-test stop rtw rtd")
	require.Contains(t, logText, "compose -p rt-ops-upgrade-test up -d --remove-orphans --wait dind rtd rtw")
	require.Equal(t, 1, strings.Count(logText, "--entrypoint rtbackup rtd restore"), logText)
}

func TestUpgradeAndRollbackScriptValidationAndConfirm(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	root := repoRoot(t)
	binDir, logPath := writeUpgradeFakeDocker(t)
	passSentinel := "VALIDATION-PASS-SENTINEL-0123456789"
	passFile := writeUpgradePassphraseFile(t, t.TempDir(), passSentinel+"\n", 0o600)
	upgrade := filepath.Join(root, "scripts", "pwnix-upgrade.sh")
	rollback := filepath.Join(root, "scripts", "pwnix-rollback.sh")
	env := upgradeScriptEnv(binDir, logPath, nil)

	for _, tc := range []struct {
		name string
		args []string
		want int
	}{
		{"help", []string{"--help"}, 0},
		{"missing_args", nil, 2},
		{"unknown_arg", []string{"--unknown"}, 2},
		{"missing_pass_file", []string{"--backup-passphrase-file", filepath.Join(t.TempDir(), "missing.pass"), "--confirm"}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, _, _ := runOpsScript(t, root, upgrade, env, "", tc.args...)
			require.Equal(t, tc.want, code)
		})
	}

	wideFile := writeUpgradePassphraseFile(t, t.TempDir(), "wide-pass-sentinel-0123456789\n", 0o644)
	code, _, _ := runOpsScript(t, root, upgrade, env, "", "--backup-passphrase-file", wideFile, "--confirm")
	require.NotEqual(t, 0, code)
	require.NotEqual(t, 0, func() int {
		code, _, _ := runOpsScript(t, root, rollback, env, "", "--backup-passphrase-file", wideFile, "--confirm")
		return code
	}())

	symlink := filepath.Join(t.TempDir(), "link.pass")
	require.NoError(t, os.Symlink(passFile, symlink))
	code, _, _ = runOpsScript(t, root, upgrade, env, "", "--backup-passphrase-file", symlink, "--confirm")
	require.NotEqual(t, 0, code)

	// Confirm is required: non-interactive run aborts without docker calls.
	_ = os.Remove(logPath)
	code, _, stderr := runOpsScript(t, root, upgrade, env, "", "--backup-passphrase-file", passFile)
	require.NotEqual(t, 0, code)
	require.Contains(t, stderr, "aborted")
	_, err := os.Stat(logPath)
	require.Error(t, err, "upgrade must abort before docker when --confirm is omitted")
	code, _, stderr = runOpsScript(t, root, rollback, env, "", "--backup-passphrase-file", passFile)
	require.NotEqual(t, 0, code)
	require.Contains(t, stderr, "aborted")

	// Rollback help/usage.
	code, _, _ = runOpsScript(t, root, rollback, env, "", "--help")
	require.Equal(t, 0, code)
	code, _, _ = runOpsScript(t, root, rollback, env, "", "--backup-passphrase-file", passFile, "--archive", "/etc/passwd", "--confirm")
	require.Equal(t, 2, code)
}

func TestRollbackScriptFakeDockerVerifyRestoreAndHash(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	root := repoRoot(t)
	binDir, logPath := writeUpgradeFakeDocker(t)
	passSentinel := "ROLLBACK-PASS-SENTINEL-0123456789"
	passFile := writeUpgradePassphraseFile(t, t.TempDir(), passSentinel+"\n", 0o600)
	env := upgradeScriptEnv(binDir, logPath, nil)
	rollback := filepath.Join(root, "scripts", "pwnix-rollback.sh")

	// Explicit archive path.
	code, stdout, stderr := runOpsScript(t, root, rollback, env, "", "--backup-passphrase-file", passFile, "--archive", "/data/backups/rt-backup-20261224T110000Z.rtbak", "--confirm")
	require.Equal(t, 0, code, "stdout=%s\nstderr=%s", stdout, stderr)
	require.Contains(t, stdout, "backup sha256: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	require.Contains(t, stdout, "rt-backup-20261224T110000Z.rtbak")
	require.Contains(t, stdout, "restore complete and verified")
	require.NotContains(t, stdout+stderr, passSentinel)
	logData, err := os.ReadFile(logPath)
	require.NoError(t, err)
	logText := string(logData)
	require.NotContains(t, logText, passSentinel)
	require.Contains(t, logText, "--entrypoint sha256sum rtd /data/backups/rt-backup-20261224T110000Z.rtbak")
	require.Contains(t, logText, "compose -p rt-ops-upgrade-test stop rtw rtd")
	require.Contains(t, logText, "--entrypoint rtbackup rtd verify /data/backups/rt-backup-20261224T110000Z.rtbak")
	require.Contains(t, logText, "--entrypoint rtbackup rtd restore /data/backups/rt-backup-20261224T110000Z.rtbak --data-dir /data --force --passphrase-stdin")
	require.Contains(t, logText, "compose -p rt-ops-upgrade-test up -d --remove-orphans --wait dind rtd rtw")
	require.Contains(t, logText, "compose -p rt-ops-upgrade-test exec -T rtd wget -qO- http://127.0.0.1:8787/api/v1/readyz")
	require.Contains(t, logText, "--entrypoint pwnixops rtd preflight --json")
	require.Contains(t, logText, "--entrypoint pwnixops rtd migrate-plan --json")

	// Default archive selection uses U6 list and picks the latest archive.
	_ = os.Remove(logPath)
	code, stdout, stderr = runOpsScript(t, root, rollback, env, "", "--backup-passphrase-file", passFile, "--confirm")
	require.Equal(t, 0, code, "stdout=%s\nstderr=%s", stdout, stderr)
	logData, err = os.ReadFile(logPath)
	require.NoError(t, err)
	logText = string(logData)
	require.Contains(t, logText, "--entrypoint sh rtd -c")
	require.Contains(t, stdout, "rt-backup-20261224T110000Z.rtbak")
	require.Contains(t, stdout, "backup sha256:")
}

func TestPwnixdDockerfileBuildsAcceptanceRunner(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "docker", "pwnixd.Dockerfile"))
	require.NoError(t, err)
	s := string(raw)
	for _, needle := range []string{"./cmd/rtaccept", "/out/rtaccept", "/usr/local/bin/rtaccept", "./cmd/pwnixexport", "/out/rtexport", "/usr/local/bin/rtexport"} {
		require.Contains(t, s, needle, "pwnixd.Dockerfile must build/copy rtaccept")
	}
}
