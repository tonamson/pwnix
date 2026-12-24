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

func runContractScriptWithEnv(t *testing.T, script string, envOverrides map[string]string, args ...string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(script, args...)
	if len(envOverrides) > 0 {
		keys := make(map[string]bool, len(envOverrides))
		for key := range envOverrides {
			keys[key] = true
		}
		env := make([]string, 0, len(os.Environ())+len(envOverrides))
		for _, entry := range os.Environ() {
			key := entry
			if i := strings.IndexByte(entry, '='); i >= 0 {
				key = entry[:i]
			}
			if keys[key] {
				continue
			}
			env = append(env, entry)
		}
		for key, value := range envOverrides {
			env = append(env, key+"="+value)
		}
		cmd.Env = env
	}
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

func runContractScript(t *testing.T, script string, args ...string) (string, string, int) {
	t.Helper()
	return runContractScriptWithEnv(t, script, nil, args...)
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

func writeFakeDocker(t *testing.T) string {
	t.Helper()
	binDir := filepath.Join(t.TempDir(), "bin")
	require.NoError(t, os.MkdirAll(binDir, 0o755))
	fakePath := filepath.Join(binDir, "docker")
	fake := `#!/bin/sh
log="${FAKE_DOCKER_LOG:?}"
envlog="${FAKE_DOCKER_ENV_LOG:?}"
{
  printf 'ARGV:'
  for a in "$@"; do
    printf ' [%s]' "$a"
  done
  printf '\n'
} >> "$log"
if [ "${PASS_PHRASE+x}" = "x" ]; then
  printf 'LEAK PASS_PHRASE=%s\n' "$PASS_PHRASE" >> "$envlog"
fi
if [ "${PWNIX_BACKUP_PASSPHRASE_FILE+x}" = "x" ]; then
  printf 'LEAK PWNIX_BACKUP_PASSPHRASE_FILE=%s\n' "$PWNIX_BACKUP_PASSPHRASE_FILE" >> "$envlog"
fi
if [ "$1" = "info" ]; then
  exit 0
fi
if [ "$1" = "compose" ]; then
  shift
  if [ "$1" = "ps" ]; then
    state=""
    prev=""
    for a in "$@"; do
      if [ "$prev" = "--status" ]; then
        state="$a"
      fi
      prev="$a"
    done
    case "$state" in
      running) printf '%s\n' "${FAKE_DOCKER_RUNNING:-}" ;;
      paused) printf '%s\n' "${FAKE_DOCKER_PAUSED:-}" ;;
      restarting) printf '%s\n' "${FAKE_DOCKER_RESTARTING:-}" ;;
      *) printf '%s\n' "${FAKE_DOCKER_OTHER_STATUS:-}" ;;
    esac
    exit "${FAKE_DOCKER_PS_RC:-0}"
  fi
  if [ "$1" = "run" ]; then
    if [ "${FAKE_DOCKER_RUN_FAIL:-0}" = "1" ]; then
      case "$*" in
        *--json*)
          printf '%s\n' "${FAKE_DOCKER_JSON_ERROR:-}"
          ;;
        *)
          printf '%s\n' "${FAKE_DOCKER_TEXT_ERROR:-rtbackup: backup: synthetic failure}" >&2
          ;;
      esac
      exit "${FAKE_DOCKER_RUN_FAIL_RC:-2}"
    fi
    printf '%s\n' "${FAKE_DOCKER_RUN_STDOUT:-}"
    exit "${FAKE_DOCKER_RUN_RC:-0}"
  fi
fi
exit 0
`
	require.NoError(t, os.WriteFile(fakePath, []byte(fake), 0o755))
	return binDir
}

func fakeDockerEnv(t *testing.T, binDir string, extra map[string]string) (map[string]string, string, string) {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "docker.log")
	envLogPath := filepath.Join(t.TempDir(), "docker-env.log")
	env := map[string]string{
		"PATH":                     binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"FAKE_DOCKER_LOG":          logPath,
		"FAKE_DOCKER_ENV_LOG":      envLogPath,
		"FAKE_DOCKER_RUNNING":      "",
		"FAKE_DOCKER_PAUSED":       "",
		"FAKE_DOCKER_RESTARTING":   "",
		"FAKE_DOCKER_OTHER_STATUS": "",
		"FAKE_DOCKER_RUN_FAIL":     "0",
		"FAKE_DOCKER_RUN_RC":       "0",
		"FAKE_DOCKER_RUN_STDOUT":   "",
		"FAKE_DOCKER_JSON_ERROR":   "",
		"FAKE_DOCKER_TEXT_ERROR":   "",
		"FAKE_DOCKER_RUN_FAIL_RC":  "2",
	}
	for key, value := range extra {
		env[key] = value
	}
	return env, logPath, envLogPath
}

func requireNoFakeDockerEnvLeak(t *testing.T, envLogPath string) {
	t.Helper()
	data, err := os.ReadFile(envLogPath)
	if os.IsNotExist(err) {
		return
	}
	require.NoError(t, err)
	require.Empty(t, string(data), "secret env leaked to docker child:\n%s", string(data))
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
		require.Contains(t, backupScript, "unset PASS_PHRASE PASS_FILE_ENV")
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
		require.Contains(t, backupScript, "for state in running paused restarting")
		require.Contains(t, backupScript, `compose ps --status "$state" --services`)
		require.Contains(t, backupScript, "active_services")
		require.NotContains(t, backupScript, "--status running --services")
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

	t.Run("backup_script_active_state_guard_fake_docker", func(t *testing.T) {
		binDir := writeFakeDocker(t)
		passPath := filepath.Join(t.TempDir(), "pass.txt")
		require.NoError(t, os.WriteFile(passPath, []byte("fake-passphrase-123456"), 0o600))
		archive := "/data/backups/rt-backup-20261224T120000Z.rtbak"
		for _, tc := range []struct {
			name    string
			envKey  string
			state   string
			service string
		}{
			{name: "running_rtd", envKey: "FAKE_DOCKER_RUNNING", state: "running", service: "rtd"},
			{name: "paused_rtw", envKey: "FAKE_DOCKER_PAUSED", state: "paused", service: "rtw"},
			{name: "restarting_rtd", envKey: "FAKE_DOCKER_RESTARTING", state: "restarting", service: "rtd"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				env, logPath, envLogPath := fakeDockerEnv(t, binDir, map[string]string{
					"PWNIX_BACKUP_PASSPHRASE_FILE": passPath,
					tc.envKey:                      tc.service,
				})
				stdout, stderr, code := runContractScriptWithEnv(t, backupScriptPath, env, "restore", archive)
				require.Equal(t, 1, code)
				require.Empty(t, stdout)
				require.Contains(t, stderr, "restore requires rtd and rtw to be stopped")
				require.Contains(t, stderr, tc.service)
				logData, err := os.ReadFile(logPath)
				require.NoError(t, err)
				require.Contains(t, string(logData), "["+tc.state+"]")
				require.NotContains(t, string(logData), "[rtbackup]")
				requireNoFakeDockerEnvLeak(t, envLogPath)
			})
		}
		t.Run("exited_or_created_do_not_block", func(t *testing.T) {
			env, logPath, envLogPath := fakeDockerEnv(t, binDir, map[string]string{
				"PWNIX_BACKUP_PASSPHRASE_FILE": passPath,
				"FAKE_DOCKER_RUN_STDOUT":       "restore ok: files=1 bytes=1 schema=30 events=0 preserved_old=0",
			})
			stdout, stderr, code := runContractScriptWithEnv(t, backupScriptPath, env, "restore", archive)
			require.Equal(t, 0, code, "stderr: %s", stderr)
			require.Contains(t, stdout, "restore ok:")
			require.Contains(t, stdout, "docker compose up -d --wait dind rtd rtw")
			logData, err := os.ReadFile(logPath)
			require.NoError(t, err)
			for _, state := range []string{"running", "paused", "restarting"} {
				require.Contains(t, string(logData), "["+state+"]")
			}
			require.NotContains(t, string(logData), "[exited]")
			require.NotContains(t, string(logData), "[created]")
			require.Contains(t, string(logData), "[rtbackup]")
			require.Contains(t, string(logData), "[restore]")
			requireNoFakeDockerEnvLeak(t, envLogPath)
		})
	})

	t.Run("backup_script_create_json_failure_and_env_hygiene_fake_docker", func(t *testing.T) {
		binDir := writeFakeDocker(t)
		passPath := filepath.Join(t.TempDir(), "pass.txt")
		require.NoError(t, os.WriteFile(passPath, []byte("short"), 0o600))
		t.Run("json_failure_prints_sanitized_error", func(t *testing.T) {
			expected := `{"ok":false,"action":"create","error":"passphrase is too short; minimum length is 12 bytes"}`
			env, _, envLogPath := fakeDockerEnv(t, binDir, map[string]string{
				"PWNIX_BACKUP_PASSPHRASE_FILE": passPath,
				"FAKE_DOCKER_RUN_FAIL":         "1",
				"FAKE_DOCKER_RUN_FAIL_RC":      "2",
				"FAKE_DOCKER_JSON_ERROR":       expected,
				"PASS_PHRASE":                  "exported-pass-phrase-sentinel",
			})
			stdout, stderr, code := runContractScriptWithEnv(t, backupScriptPath, env, "create", "--no-logs", "--json")
			require.Equal(t, 2, code, "stderr: %s", stderr)
			require.JSONEq(t, expected, strings.TrimSpace(stdout))
			require.NotContains(t, stdout, `"archive"`)
			require.NotContains(t, stdout, "exported-pass-phrase-sentinel")
			require.NotContains(t, stderr, "exported-pass-phrase-sentinel")
			requireNoFakeDockerEnvLeak(t, envLogPath)
		})
		t.Run("non_json_failure_preserves_stderr_and_status", func(t *testing.T) {
			env, _, envLogPath := fakeDockerEnv(t, binDir, map[string]string{
				"PWNIX_BACKUP_PASSPHRASE_FILE": passPath,
				"FAKE_DOCKER_RUN_FAIL":         "1",
				"FAKE_DOCKER_RUN_FAIL_RC":      "2",
				"FAKE_DOCKER_TEXT_ERROR":       "rtbackup: backup: synthetic failure",
				"PASS_PHRASE":                  "exported-pass-phrase-sentinel",
			})
			stdout, stderr, code := runContractScriptWithEnv(t, backupScriptPath, env, "create", "--no-logs")
			require.Equal(t, 2, code)
			require.Empty(t, stdout)
			require.Contains(t, stderr, "rtbackup: backup: synthetic failure")
			require.NotContains(t, stdout, "[rt-backup] archive:")
			requireNoFakeDockerEnvLeak(t, envLogPath)
		})
		t.Run("exported_pass_phrase_not_inherited_by_docker_children", func(t *testing.T) {
			env, logPath, envLogPath := fakeDockerEnv(t, binDir, map[string]string{
				"PWNIX_BACKUP_PASSPHRASE_FILE": passPath,
				"FAKE_DOCKER_RUN_STDOUT":       "create ok: files=3 bytes=100 schema=1 db_schema=30",
				"PASS_PHRASE":                  "exported-pass-phrase-sentinel",
			})
			stdout, stderr, code := runContractScriptWithEnv(t, backupScriptPath, env, "create", "--no-logs")
			require.Equal(t, 0, code, "stderr: %s", stderr)
			require.Contains(t, stdout, "create ok:")
			require.NotContains(t, stdout, "exported-pass-phrase-sentinel")
			requireNotContainsFile(t, logPath, "exported-pass-phrase-sentinel")
			requireNoFakeDockerEnvLeak(t, envLogPath)
		})
	})

	t.Run("docker_script_help_and_new_commands", func(t *testing.T) {
		stdout, stderr, code := runContractScript(t, dockerScriptPath, "help")
		require.Equal(t, 0, code, "help stderr: %s", stderr)
		for _, needle := range []string{"build", "up", "deploy", "fresh", "down", "status", "logs", "token", "rotate-token", "metrics", "test", "backup", "restore", "clean", "help"} {
			require.Contains(t, stdout, needle)
		}
		require.Contains(t, stdout, "rotate-token [--yes]")
		require.Contains(t, dockerScript, `rotate-token) cmd_rotate_token "$@" ;;`)
		require.Contains(t, dockerScript, `metrics) cmd_metrics "$@" ;;`)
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
		require.Contains(t, body, "compose_active_services")
		require.Contains(t, body, "compose unpause")
		require.Contains(t, body, "compose stop")
		require.NotContains(t, body, "--status running --services")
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
		require.Contains(t, dockerScript, "for state in running paused restarting")
		require.Contains(t, dockerScript, `compose ps --status "$state" --services`)
	})

	t.Run("docker_script_metrics_contract", func(t *testing.T) {
		body := extractShellFunction(t, dockerScript, "cmd_metrics() {")
		require.Contains(t, body, "/api/v1/metrics/operational")
		require.Contains(t, body, "http://127.0.0.1:8787/api/v1/metrics/operational")
		require.Contains(t, body, "compose exec -T rtd cat /data/auth.token")
		require.Contains(t, body, "curl")
		require.Contains(t, body, "curl -q -fsS")
		require.Contains(t, body, "--config -")
		require.Contains(t, body, "Authorization: Bearer")
		require.Contains(t, body, "unset token")
		require.NotContains(t, body, "cmd_token")
		require.NotContains(t, body, "https://")
		require.False(t, regexp.MustCompile(`-H\s+["']?Authorization`).MatchString(body), "token must not be passed with curl -H")
		require.False(t, regexp.MustCompile(`--header\s+["']?Authorization`).MatchString(body), "token must not be passed with curl --header")
		for _, line := range strings.Split(body, "\n") {
			if strings.Contains(line, "curl -") {
				require.Contains(t, line, "curl -q ")
				require.Contains(t, line, "--config -")
				require.NotContains(t, line, "$token")
				require.NotContains(t, line, "Authorization")
			}
		}
		for _, forbidden := range []string{"set +e", "|| true", "|| :", "|| exit 0"} {
			require.NotContains(t, body, forbidden)
		}
	})

	t.Run("docker_script_active_state_guard_and_metrics_args_fake_docker", func(t *testing.T) {
		binDir := writeFakeDocker(t)
		t.Run("paused_rtd_stopped_and_rotated", func(t *testing.T) {
			env, logPath, envLogPath := fakeDockerEnv(t, binDir, map[string]string{
				"FAKE_DOCKER_PAUSED": "rtd",
			})
			stdout, stderr, code := runContractScriptWithEnv(t, dockerScriptPath, env, "rotate-token", "--yes")
			require.Equal(t, 0, code, "stderr: %s", stderr)
			require.Contains(t, stdout, "stopping rtd")
			logData, err := os.ReadFile(logPath)
			require.NoError(t, err)
			require.Contains(t, string(logData), "[paused]")
			require.Contains(t, string(logData), "[unpause] [rtd]")
			require.Contains(t, string(logData), "[stop] [rtd]")
			require.Contains(t, string(logData), "[rm]")
			require.Contains(t, string(logData), "/data/auth.token")
			require.Contains(t, string(logData), "[up]")
			require.Contains(t, string(logData), "[--wait]")
			requireNoFakeDockerEnvLeak(t, envLogPath)
		})
		t.Run("restarting_rtw_stopped_and_rotated", func(t *testing.T) {
			env, logPath, envLogPath := fakeDockerEnv(t, binDir, map[string]string{
				"FAKE_DOCKER_RESTARTING": "rtw",
			})
			stdout, stderr, code := runContractScriptWithEnv(t, dockerScriptPath, env, "rotate-token", "--yes")
			require.Equal(t, 0, code, "stderr: %s", stderr)
			require.Contains(t, stdout, "stopping rtw")
			require.Contains(t, stdout, "rtw was stopped during rotation")
			logData, err := os.ReadFile(logPath)
			require.NoError(t, err)
			require.Contains(t, string(logData), "[restarting]")
			require.Contains(t, string(logData), "[stop] [rtw]")
			require.Contains(t, string(logData), "[rm]")
			require.Contains(t, string(logData), "[up]")
			requireNoFakeDockerEnvLeak(t, envLogPath)
		})
		t.Run("exited_or_created_do_not_block_rotate", func(t *testing.T) {
			env, logPath, envLogPath := fakeDockerEnv(t, binDir, nil)
			_, stderr, code := runContractScriptWithEnv(t, dockerScriptPath, env, "rotate-token", "--yes")
			require.Equal(t, 0, code, "stderr: %s", stderr)
			logData, err := os.ReadFile(logPath)
			require.NoError(t, err)
			require.NotContains(t, string(logData), "[stop]")
			require.NotContains(t, string(logData), "[unpause]")
			require.Contains(t, string(logData), "[rm]")
			require.Contains(t, string(logData), "[up]")
			requireNoFakeDockerEnvLeak(t, envLogPath)
		})
		t.Run("metrics_rejects_unknown_args_before_docker", func(t *testing.T) {
			env, logPath, envLogPath := fakeDockerEnv(t, binDir, nil)
			stdout, stderr, code := runContractScriptWithEnv(t, dockerScriptPath, env, "metrics", "--bogus")
			require.Equal(t, 2, code)
			require.Empty(t, stdout)
			require.Contains(t, stderr, "metrics accepts no arguments")
			_, err := os.Stat(logPath)
			require.True(t, os.IsNotExist(err), "metrics arg validation must run before docker")
			requireNoFakeDockerEnvLeak(t, envLogPath)
		})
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

func requireNotContainsFile(t *testing.T, path, needle string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return
	}
	require.NoError(t, err)
	require.NotContains(t, string(data), needle)
}
