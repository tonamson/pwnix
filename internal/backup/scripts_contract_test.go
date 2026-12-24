package backup

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func contractRepoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	require.True(t, ok, "runtime.Caller failed")
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func runContractScript(t *testing.T, script string, args ...string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(script, args...)
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return stdout.String(), stderr.String(), 0
	}
	exitErr, ok := err.(*exec.ExitError)
	require.True(t, ok, "unexpected script error: %v", err)
	return stdout.String(), stderr.String(), exitErr.ExitCode()
}

func extractShellFunction(t *testing.T, script, signature string) string {
	t.Helper()
	start := strings.Index(script, signature)
	require.GreaterOrEqual(t, start, 0, "missing shell function %s", signature)
	rest := script[start:]
	end := strings.Index(rest, "\n}\n")
	require.GreaterOrEqual(t, end, 0, "unterminated shell function %s", signature)
	return rest[:end+2]
}

func TestScriptsContract(t *testing.T) {
	root := contractRepoRoot(t)
	backupScriptPath := filepath.Join(root, "scripts", "pwnix-backup.sh")
	dockerScriptPath := filepath.Join(root, "scripts", "pwnix-docker.sh")
	backupScriptBytes, err := os.ReadFile(backupScriptPath)
	require.NoError(t, err)
	dockerScriptBytes, err := os.ReadFile(dockerScriptPath)
	require.NoError(t, err)
	backupScript := string(backupScriptBytes)
	dockerScript := string(dockerScriptBytes)

	t.Run("script_files_executable_and_strict", func(t *testing.T) {
		for _, path := range []string{backupScriptPath, dockerScriptPath} {
			info, err := os.Stat(path)
			require.NoError(t, err)
			require.NotZero(t, info.Mode().Perm()&0o111, "%s must be executable", path)
		}
		require.True(t, strings.HasPrefix(backupScript, "#!/usr/bin/env bash\n"))
		require.Contains(t, backupScript, "set -euo pipefail")
		require.True(t, strings.HasPrefix(dockerScript, "#!/usr/bin/env bash\n"))
		require.Contains(t, dockerScript, "set -euo pipefail")
		require.Contains(t, backupScript, `export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix}"`)
		require.Contains(t, dockerScript, `export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix}"`)
	})

	t.Run("backup_script_subcommands_and_help", func(t *testing.T) {
		stdout, stderr, code := runContractScript(t, backupScriptPath, "help")
		require.Equal(t, 0, code, "help stderr: %s", stderr)
		for _, cmdName := range []string{"create", "export", "list", "verify", "restore", "drill", "retention"} {
			require.Contains(t, stdout, cmdName)
			require.Contains(t, backupScript, cmdName+")")
		}
		require.Contains(t, stdout, "Passphrase")
		require.Contains(t, stdout, "stdin")
		require.Contains(t, stdout, "stopped")
		require.Contains(t, stdout, "encrypted")
		require.Contains(t, stdout, "off-host")
		require.Contains(t, backupScript, `^rt-backup-[0-9TZ-]+\.rtbak$`)
		for _, needle := range []string{"--out", "--no-logs", "--json", "--include-logs=false", "--force", "--work-dir", "--dry-run", "--apply", "--data-dir /data", "--passphrase-stdin"} {
			require.Contains(t, backupScript, needle)
		}
		_, stderr, code = runContractScript(t, backupScriptPath, "definitely-unknown")
		require.NotEqual(t, 0, code)
		require.Contains(t, stderr, "unknown command")
	})

	t.Run("backup_script_passphrase_hygiene", func(t *testing.T) {
		require.Contains(t, backupScript, "PWNIX_BACKUP_PASSPHRASE_FILE")
		require.Contains(t, backupScript, "read -r -s")
		require.Contains(t, backupScript, "--passphrase-stdin")
		require.Contains(t, backupScript, "unset PWNIX_BACKUP_PASSPHRASE_FILE")
		require.NotContains(t, backupScript, "--passphrase-file")
		require.False(t, regexp.MustCompile(`--passphrase[= ]`).MatchString(backupScript), "passphrase value must not be passed as an argument")
		require.False(t, regexp.MustCompile(`(?m)(?:^|[;&|]\s*)(?:export\s+)?PWNIX_BACKUP_PASSPHRASE(?:_FILE)?=`).MatchString(backupScript), "passphrase must not be assigned/exported as an env var")
		require.False(t, regexp.MustCompile(`(?mi)(?:^|\s)(?:-e|--env)\s+\S*(?:PASS|PASSPHRASE)`).MatchString(backupScript), "passphrase must not be passed in container env")
		require.False(t, regexp.MustCompile(`(?mi)echo[^\n]*(?:PASS_PHRASE|passphrase)`).MatchString(backupScript), "passphrase must never be echoed")
		for _, line := range strings.Split(backupScript, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			idx := strings.Index(line, "compose run")
			if idx < 0 {
				continue
			}
			suffix := line[idx:]
			require.NotContains(t, suffix, "PASS_PHRASE", "passphrase must not be in container argv: %s", line)
			require.NotContains(t, suffix, "PWNIX_BACKUP_PASSPHRASE", "passphrase file env must not be passed to container: %s", line)
			require.NotContains(t, suffix, "-e ", "no env flags on rtbackup compose invocation: %s", line)
			require.NotContains(t, suffix, "--env", "no env flags on rtbackup compose invocation: %s", line)
			if strings.Contains(line, "PASS_PHRASE") {
				require.Contains(t, line[:idx], "|", "interactive passphrase must be piped to stdin: %s", line)
			}
		}
		require.Contains(t, backupScript, "--entrypoint rtbackup rtd")
		require.Contains(t, backupScript, "--rm --no-deps -T --entrypoint rtbackup rtd")
	})

	t.Run("backup_script_archive_validation", func(t *testing.T) {
		require.Contains(t, backupScript, `^rt-backup-[0-9TZ-]+\.rtbak$`)
		require.Contains(t, backupScript, "invalid archive name")
		require.Contains(t, backupScript, `--entrypoint cat rtd "/data/backups/$name"`)
		require.Contains(t, backupScript, "umask 077")
		require.Contains(t, backupScript, "chmod 600")
		require.Contains(t, backupScript, "mktemp")
		require.Contains(t, backupScript, "trap cleanup EXIT")
		for _, invalid := range []string{
			"../x.rtbak",
			"../rt-backup-20261224T120000Z.rtbak",
			"rt-backup-20261224t120000z.rtbak",
			"rt-backup-20261224T120000Z.tar.gz",
			"rt-backup-..rtbak",
			"rt-backup-20261224T120000Z.rtbak/../../x",
			"evil.rtbak",
		} {
			_, stderr, code := runContractScript(t, backupScriptPath, "export", invalid)
			require.Equal(t, 2, code, "archive name %q must be rejected with usage exit 2; stderr=%s", invalid, stderr)
			require.Contains(t, stderr, "invalid archive name", "archive name %q", invalid)
		}
	})

	t.Run("backup_script_restore_and_error_handling", func(t *testing.T) {
		require.Contains(t, backupScript, "restore requires rtd and rtw to be stopped")
		require.Contains(t, backupScript, "docker compose stop rtd rtw")
		require.Contains(t, backupScript, "docker compose up -d --wait dind rtd rtw")
		require.Contains(t, backupScript, "args+=(--force)")
		require.NotContains(t, backupScript, "ALLOW_RUNNING")
		require.NotContains(t, backupScript, "SKIP_RUNNING")
		require.NotContains(t, backupScript, "PWNIX_BACKUP_FORCE")
		require.Contains(t, backupScript, "set -euo pipefail")
		for _, forbidden := range []string{"set +e", "set +u", "|| true", "|| :", "|| exit 0", "|| echo", "eval "} {
			require.NotContains(t, backupScript, forbidden)
		}
		require.NotContains(t, backupScript, "docker run")
		require.NotContains(t, backupScript, "curl ")
		require.NotContains(t, backupScript, "wget ")
		require.NotContains(t, backupScript, "http://")
		require.NotContains(t, backupScript, "https://")
	})

	t.Run("docker_script_help_and_new_commands", func(t *testing.T) {
		stdout, stderr, code := runContractScript(t, dockerScriptPath, "help")
		require.Equal(t, 0, code, "help stderr: %s", stderr)
		for _, needle := range []string{"build", "up", "deploy", "fresh", "down", "status", "logs", "token", "rotate-token", "metrics", "test", "backup", "restore", "clean", "help"} {
			require.Contains(t, stdout, needle)
		}
		require.Contains(t, stdout, "rotate-token [--yes]")
		require.Contains(t, dockerScript, `rotate-token) cmd_rotate_token "$@" ;;`)
		require.Contains(t, dockerScript, "metrics) cmd_metrics ;;")
		require.Contains(t, dockerScript, `"$ROOT/scripts/pwnix-backup.sh" create "$@"`)
		require.Contains(t, dockerScript, `"$ROOT/scripts/pwnix-backup.sh" restore "$@"`)
		require.Contains(t, dockerScript, "cmd_token()")
		require.Contains(t, dockerScript, "compose exec -T rtd cat /data/auth.token")
	})

	t.Run("docker_script_rotate_token_contract", func(t *testing.T) {
		body := extractShellFunction(t, dockerScript, "cmd_rotate_token() {")
		require.Contains(t, body, "--yes")
		require.Contains(t, body, "read -r")
		require.Contains(t, body, "aborted")
		require.Contains(t, body, "compose stop")
		require.Contains(t, body, "rtd")
		require.Contains(t, body, "rtw")
		require.Contains(t, body, "compose run --rm --no-deps --entrypoint rm rtd -f /data/auth.token")
		require.Contains(t, body, "compose up -d --wait rtd")
		require.NotContains(t, body, "cmd_token")
		require.NotContains(t, body, "cat /data/auth.token")
		require.NotContains(t, body, "$token", "rotate-token must not print a token variable")
		for _, forbidden := range []string{"set +e", "|| true", "|| :", "|| exit 0"} {
			require.NotContains(t, body, forbidden)
		}
	})

	t.Run("docker_script_metrics_contract", func(t *testing.T) {
		body := extractShellFunction(t, dockerScript, "cmd_metrics() {")
		require.Contains(t, body, "/api/v1/metrics/operational")
		require.Contains(t, body, "http://127.0.0.1:8787/api/v1/metrics/operational")
		require.Contains(t, body, "compose exec -T rtd cat /data/auth.token")
		require.Contains(t, body, "curl")
		require.Contains(t, body, "--config -")
		require.Contains(t, body, "Authorization: Bearer")
		require.Contains(t, body, "unset token")
		require.NotContains(t, body, "cmd_token")
		require.NotContains(t, body, "https://")
		require.False(t, regexp.MustCompile(`-H\s+["']?Authorization`).MatchString(body), "token must not be passed with curl -H")
		require.False(t, regexp.MustCompile(`--header\s+["']?Authorization`).MatchString(body), "token must not be passed with curl --header")
		for _, line := range strings.Split(body, "\n") {
			if strings.Contains(line, "curl -") {
				require.Contains(t, line, "--config -")
				require.NotContains(t, line, "$token")
				require.NotContains(t, line, "Authorization")
			}
		}
		for _, forbidden := range []string{"set +e", "|| true", "|| :", "|| exit 0"} {
			require.NotContains(t, body, forbidden)
		}
	})

	t.Run("dockerfiles_wire_rtbackup_binary", func(t *testing.T) {
		for _, rel := range []string{"docker/pwnixd.Dockerfile", "docker/pwnixw.Dockerfile"} {
			data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
			require.NoError(t, err)
			content := string(data)
			require.Contains(t, content, "/out/rtbackup ./cmd/pwnixbackup")
			require.Contains(t, content, "COPY --from=go-build /out/rtbackup /usr/local/bin/rtbackup")
			require.Contains(t, content, "USER 65532:65532")
			require.Contains(t, content, "mkdir -p /data")
			require.Contains(t, content, "chown 65532:65532 /data")
		}
	})

	t.Run("bash_syntax", func(t *testing.T) {
		out, err := exec.Command("bash", "-n", backupScriptPath, dockerScriptPath).CombinedOutput()
		require.NoError(t, err, "bash -n failed: %s", string(out))
	})
}
