package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/backup"
	"pwnix/internal/domain"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

const cliPassphrase = "cli-test-passphrase-0123456789"

type cliFixture struct {
	Dir          string
	DataDir      string
	Passphrase   string
	ProviderKey  string
	BotToken     string
	AuthToken    string
	MasterKey    []byte
	ArtifactData []byte
	ArtifactSHA  string
	ReportData   []byte
	LogData      []byte
}

func newCLIFixture(t *testing.T) *cliFixture {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	require.NoError(t, os.MkdirAll(dataDir, 0o700))
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	fx := &cliFixture{
		Dir: dir, DataDir: dataDir, Passphrase: cliPassphrase,
		ProviderKey:  "cli-provider-key-sentinel-0123456789",
		BotToken:     "112233:CLIBotTokenSentinel-abcdefghijkl",
		AuthToken:    "cli-auth-token-sentinel-0123456789abcdef",
		MasterKey:    make([]byte, 32),
		ArtifactData: []byte("cli artifact content sentinel"),
		ReportData:   []byte("# cli report sentinel\n"),
		LogData:      []byte("{\"msg\":\"cli log sentinel\"}\n"),
	}
	for i := range fx.MasterKey {
		fx.MasterKey[i] = byte(i + 21)
	}
	sealer, err := secrets.New(fx.MasterKey)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, "master.key"), fx.MasterKey, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, "auth.token"), []byte(fx.AuthToken), 0o600))
	st, err := store.Open(ctx, filepath.Join(dataDir, "rt.db"))
	require.NoError(t, err)
	apiKey, err := sealer.Seal([]byte(fx.ProviderKey))
	require.NoError(t, err)
	require.NoError(t, st.CreateProviderProfile(ctx, domain.ProviderProfile{
		ID: "prov-cli", Name: "CLI Provider", Protocol: domain.ProtocolAnthropicMessages,
		BaseURL: "https://api.example.invalid/v1", APIKeyEncrypted: apiKey,
		AuthStyle: domain.AuthXAPIKey, DefaultModel: "model", Models: []string{"model"},
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}))
	botToken, err := sealer.Seal([]byte(fx.BotToken))
	require.NoError(t, err)
	require.NoError(t, st.CreateNotificationChannel(ctx, domain.NotificationChannel{
		ID: "chan-cli", Name: "CLI Channel", Kind: "telegram",
		BotTokenEncrypted: botToken, ChatIDsJSON: `["123"]`, Enabled: true,
		MinSeverity: domain.SeverityLow, NotifyOnJSON: domain.DefaultNotifyOnJSON,
		EngagementFilterJSON: `[]`, CreatedAt: now, UpdatedAt: now,
	}))
	_, err = st.AppendEvent(ctx, domain.Event{
		Ts: now, Kind: "cli_fixture_event", ActorType: "test", ActorID: "cli", PayloadJSON: `{"ok":true}`,
	})
	require.NoError(t, err)
	fx.ArtifactSHA = func() string {
		sum := sha256.Sum256(fx.ArtifactData)
		return hex.EncodeToString(sum[:])
	}()
	require.NoError(t, os.MkdirAll(filepath.Join(dataDir, "artifacts"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, "artifacts", fx.ArtifactSHA), fx.ArtifactData, 0o600))
	require.NoError(t, os.MkdirAll(filepath.Join(dataDir, "reports"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, "reports", "report.md"), fx.ReportData, 0o600))
	require.NoError(t, os.MkdirAll(filepath.Join(dataDir, "logs"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, "logs", "rtd.jsonl"), fx.LogData, 0o600))
	require.NoError(t, st.Close())
	return fx
}

func writePassFile(t *testing.T, dir, name, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, []byte(content), mode))
	require.NoError(t, os.Chmod(path, mode))
	return path
}

func runCLI(args []string, env map[string]string, stdin string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	getenv := func(key string) string { return env[key] }
	var in io.Reader = strings.NewReader("")
	if stdin != "" {
		in = strings.NewReader(stdin)
	}
	code := runMain(args, getenv, in, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestCLIHelp(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"help"}, {"create", "--help"}, {"verify", "--help"}, {"restore", "--help"}, {"drill", "--help"}, {"retention", "--help"}} {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			code, stdout, stderr := runCLI(args, nil, "")
			require.Equal(t, 0, code, "stderr: %s", stderr)
			combined := stdout + stderr
			require.Contains(t, combined, "Usage")
		})
	}
}

func TestCLIPassphraseFileAndStdinValidation(t *testing.T) {
	fx := newCLIFixture(t)
	goodFile := writePassFile(t, fx.Dir, "pass.txt", fx.Passphrase+"\n", 0o600)
	archive := filepath.Join(fx.Dir, "pass.rtbak")

	t.Run("passphrase_file_success", func(t *testing.T) {
		code, stdout, stderr := runCLI([]string{"--json", "create", "--data-dir", fx.DataDir, "--out", archive, "--passphrase-file", goodFile, "--kdf-iterations", "10000"}, nil, "")
		require.Equal(t, 0, code, "stderr: %s", stderr)
		require.True(t, json.Valid([]byte(stdout)), "stdout: %s", stdout)
		code, _, stderr = runCLI([]string{"verify", archive, "--passphrase-file", goodFile}, nil, "")
		require.Equal(t, 0, code, "stderr: %s", stderr)
	})

	t.Run("passphrase_stdin_success", func(t *testing.T) {
		code, _, stderr := runCLI([]string{"verify", archive, "--passphrase-stdin"}, nil, fx.Passphrase+"\n")
		require.Equal(t, 0, code, "stderr: %s", stderr)
	})

	t.Run("env_passphrase_file_success", func(t *testing.T) {
		code, _, stderr := runCLI([]string{"verify", archive}, map[string]string{"PWNIX_BACKUP_PASSPHRASE_FILE": goodFile}, "")
		require.Equal(t, 0, code, "stderr: %s", stderr)
	})

	t.Run("passphrase_file_bad_permissions", func(t *testing.T) {
		bad := writePassFile(t, fx.Dir, "bad-perm.txt", "group-readable-passphrase", 0o644)
		code, stdout, stderr := runCLI([]string{"verify", archive, "--passphrase-file", bad}, nil, "")
		require.Equal(t, 2, code)
		combined := stdout + stderr
		require.Contains(t, strings.ToLower(combined), "permission")
		require.NotContains(t, combined, "group-readable-passphrase")
	})

	t.Run("passphrase_file_symlink_rejected", func(t *testing.T) {
		link := filepath.Join(fx.Dir, "link-pass.txt")
		require.NoError(t, os.Symlink(goodFile, link))
		code, stdout, stderr := runCLI([]string{"verify", archive, "--passphrase-file", link}, nil, "")
		require.Equal(t, 2, code)
		require.NotContains(t, stdout+stderr, fx.Passphrase)
	})

	t.Run("short_passphrase_rejected", func(t *testing.T) {
		short := writePassFile(t, fx.Dir, "short.txt", "tiny-pass", 0o600)
		code, stdout, stderr := runCLI([]string{"verify", archive, "--passphrase-file", short}, nil, "")
		require.Equal(t, 2, code)
		require.NotContains(t, stdout+stderr, "tiny-pass")
	})

	t.Run("empty_and_missing_passphrase", func(t *testing.T) {
		empty := writePassFile(t, fx.Dir, "empty.txt", "\n", 0o600)
		code, _, _ := runCLI([]string{"verify", archive, "--passphrase-file", empty}, nil, "")
		require.Equal(t, 2, code)
		code, _, _ = runCLI([]string{"verify", archive, "--passphrase-file", filepath.Join(fx.Dir, "missing.txt")}, nil, "")
		require.Equal(t, 2, code)
		code, _, _ = runCLI([]string{"verify", archive}, nil, "")
		require.Equal(t, 2, code)
	})

	t.Run("passphrase_arg_value_rejected_without_echo", func(t *testing.T) {
		secret := "arg-passphrase-should-never-appear"
		code, stdout, stderr := runCLI([]string{"verify", archive, "--passphrase", secret}, nil, "")
		require.Equal(t, 2, code)
		require.NotContains(t, stdout+stderr, secret)
	})

	t.Run("mutually_exclusive_sources", func(t *testing.T) {
		code, _, _ := runCLI([]string{"verify", archive, "--passphrase-file", goodFile, "--passphrase-stdin"}, nil, fx.Passphrase)
		require.Equal(t, 2, code)
	})
}

func TestCLIJSONWorkflowAndSanitizedOutput(t *testing.T) {
	fx := newCLIFixture(t)
	passFile := writePassFile(t, fx.Dir, "pass.json.txt", fx.Passphrase, 0o600)
	archive := filepath.Join(fx.Dir, "workflow.rtbak")
	restoreDir := filepath.Join(fx.Dir, "restored")
	workDir := filepath.Join(fx.Dir, "drill-work")

	checkSanitized := func(text string) {
		t.Helper()
		for _, secret := range []string{fx.Passphrase, fx.ProviderKey, fx.BotToken, fx.AuthToken} {
			require.NotContains(t, text, secret)
		}
	}

	code, stdout, stderr := runCLI([]string{
		"--json", "create", "--data-dir", fx.DataDir, "--out", archive,
		"--passphrase-file", passFile, "--kdf-iterations", "10000",
	}, nil, "")
	require.Equal(t, 0, code, "stderr: %s", stderr)
	checkSanitized(stdout + stderr)
	var created map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &created))
	require.Equal(t, true, created["ok"])
	require.Equal(t, "create", created["action"])
	require.Greater(t, created["files"].(float64), 0.0)

	info, err := os.Stat(archive)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	code, stdout, stderr = runCLI([]string{"verify", "--json", archive, "--passphrase-file", passFile}, nil, "")
	require.Equal(t, 0, code, "stderr: %s", stderr)
	checkSanitized(stdout + stderr)
	var verified map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &verified))
	require.Equal(t, true, verified["ok"])
	require.Equal(t, "verify", verified["action"])

	code, stdout, stderr = runCLI([]string{"restore", archive, "--data-dir", restoreDir, "--passphrase-file", passFile, "--json"}, nil, "")
	require.Equal(t, 0, code, "stderr: %s", stderr)
	checkSanitized(stdout + stderr)
	var restored map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &restored))
	require.Equal(t, true, restored["ok"])
	require.Equal(t, "restore", restored["action"])
	gotReport, err := os.ReadFile(filepath.Join(restoreDir, "reports", "report.md"))
	require.NoError(t, err)
	require.Equal(t, fx.ReportData, gotReport)

	code, stdout, stderr = runCLI([]string{"drill", "--data-dir", fx.DataDir, "--work-dir", workDir, "--passphrase-file", passFile, "--json"}, nil, "")
	require.Equal(t, 0, code, "stderr: %s", stderr)
	checkSanitized(stdout + stderr)
	var drilled map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &drilled))
	require.Equal(t, true, drilled["ok"])
	require.Equal(t, "drill", drilled["action"])
	require.Equal(t, true, drilled["verified"])
	require.Equal(t, true, drilled["restored"])

	// Overwrite requires --force.
	code, _, stderr = runCLI([]string{"create", "--data-dir", fx.DataDir, "--out", archive, "--passphrase-file", passFile, "--kdf-iterations", "10000"}, nil, "")
	require.Equal(t, 1, code)
	require.NotContains(t, stderr, fx.Passphrase)
	code, _, stderr = runCLI([]string{"create", "--data-dir", fx.DataDir, "--out", archive, "--passphrase-file", passFile, "--kdf-iterations", "10000", "--force", "--json"}, nil, "")
	require.Equal(t, 0, code, "stderr: %s", stderr)

	// Restore over existing managed data requires --force.
	code, _, stderr = runCLI([]string{"restore", archive, "--data-dir", restoreDir, "--passphrase-file", passFile}, nil, "")
	require.Equal(t, 1, code)
	require.NotContains(t, stderr, fx.Passphrase)
	code, _, stderr = runCLI([]string{"restore", archive, "--data-dir", restoreDir, "--passphrase-file", passFile, "--force", "--json"}, nil, "")
	require.Equal(t, 0, code, "stderr: %s", stderr)
}

func TestCLIErrorsSanitizedAndUsageCodes(t *testing.T) {
	fx := newCLIFixture(t)
	passFile := writePassFile(t, fx.Dir, "pass.err.txt", fx.Passphrase, 0o600)
	archive := filepath.Join(fx.Dir, "errors.rtbak")
	code, _, stderr := runCLI([]string{"create", "--data-dir", fx.DataDir, "--out", archive, "--passphrase-file", passFile, "--kdf-iterations", "10000"}, nil, "")
	require.Equal(t, 0, code, "stderr: %s", stderr)

	t.Run("wrong_passphrase_operation_failure", func(t *testing.T) {
		bad := "wrong-passphrase-secret-value"
		badFile := writePassFile(t, fx.Dir, "wrong.txt", bad, 0o600)
		code, stdout, stderr := runCLI([]string{"--json", "verify", archive, "--passphrase-file", badFile}, nil, "")
		require.Equal(t, 1, code)
		require.NotContains(t, stdout+stderr, bad)
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(stdout), &payload))
		require.Equal(t, false, payload["ok"])
		require.NotContains(t, payload["error"].(string), bad)
	})

	t.Run("truncated_archive_operation_failure", func(t *testing.T) {
		data, err := os.ReadFile(archive)
		require.NoError(t, err)
		trunc := filepath.Join(fx.Dir, "trunc.rtbak")
		require.NoError(t, os.WriteFile(trunc, data[:len(data)-5], 0o600))
		code, _, stderr := runCLI([]string{"verify", trunc, "--passphrase-file", passFile}, nil, "")
		require.Equal(t, 1, code)
		require.NotContains(t, stderr, fx.Passphrase)
	})

	t.Run("usage_errors", func(t *testing.T) {
		for _, args := range [][]string{
			{},
			{"bogus"},
			{"verify"},
			{"restore", archive},
			{"create", "--data-dir", fx.DataDir, "--out", archive},
			{"drill", "--data-dir", fx.DataDir, "--passphrase-file", passFile, "--bogus"},
		} {
			code, _, _ := runCLI(args, nil, "")
			require.Equal(t, 2, code, "args %v", args)
		}
	})

	t.Run("retention_defaults_dry_run", func(t *testing.T) {
		code, stdout, stderr := runCLI([]string{"retention", "--data-dir", fx.DataDir}, nil, "")
		require.Equal(t, 0, code, "stderr: %s", stderr)
		require.Contains(t, stdout, "retention ok: dry_run=true")
		require.NotContains(t, stdout+stderr, fx.DataDir)
		require.NotContains(t, stdout+stderr, fx.Passphrase)
	})

	t.Run("unknown_top_level_args_not_echoed", func(t *testing.T) {
		secret := "top-level-secret-passphrase-value"
		for _, args := range [][]string{
			{secret},
			{"--json", secret},
			{"help", secret},
		} {
			code, stdout, stderr := runCLI(args, nil, "")
			require.Equal(t, 2, code, "args %v", args)
			require.NotContains(t, stdout+stderr, secret)
		}
	})
}

func TestCLIRetentionTempDataDirDryRunApplyAndFlags(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	dataDir := filepath.Join(base, "data")
	artDir := filepath.Join(dataDir, "artifacts")
	backDir := filepath.Join(base, "custom-backups")
	logDir := filepath.Join(base, "custom-logs")
	dataSetDir := filepath.Join(base, "custom-datasets")
	for _, d := range []string{dataDir, artDir, backDir, logDir, filepath.Join(dataSetDir, "objects")} {
		require.NoError(t, os.MkdirAll(d, 0o700))
	}
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	old := now.AddDate(0, 0, -60)
	st, err := store.Open(ctx, filepath.Join(dataDir, "rt.db"))
	require.NoError(t, err)
	data := []byte("cli-retention-old-artifact")
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	artPath := filepath.Join(artDir, sha)
	require.NoError(t, os.WriteFile(artPath, data, 0o600))
	require.NoError(t, st.CreateArtifact(ctx, domain.Artifact{
		ID: "cli-old-art", RunID: "r", Path: artPath, MediaType: "text/plain",
		Size: int64(len(data)), SHA256: sha, Provenance: "test",
		Trust: domain.ArtifactUntrusted, CreatedAt: old,
	}))
	backupPath := filepath.Join(backDir, "rt-backup-20260101T000000Z.rtbak")
	logPath := filepath.Join(logDir, "rtd.jsonl.1")
	blobName := shaHexCLI([]byte("cli-old-blob"))
	blobPath := filepath.Join(dataSetDir, "objects", blobName)
	require.NoError(t, os.WriteFile(backupPath, []byte("old-backup"), 0o600))
	require.NoError(t, os.WriteFile(logPath, []byte("old-log"), 0o600))
	require.NoError(t, os.WriteFile(blobPath, []byte("old-blob"), 0o600))
	for _, p := range []string{backupPath, logPath, blobPath} {
		require.NoError(t, os.Chtimes(p, old, old))
	}
	require.NoError(t, st.Close())

	jsonArgs := []string{
		"--json", "retention", "--data-dir", dataDir,
		"--backup-dir", backDir, "--log-dir", logDir, "--dataset-dir", dataSetDir,
	}
	code, stdout, stderr := runCLI(jsonArgs, nil, "")
	require.Equal(t, 0, code, "stderr: %s", stderr)
	var dry map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &dry))
	require.Equal(t, true, dry["ok"])
	require.Equal(t, "retention", dry["action"])
	require.Equal(t, true, dry["dry_run"])
	require.EqualValues(t, 1, dry["artifacts_rows_deleted"])
	require.EqualValues(t, 1, dry["artifact_files_deleted"])
	require.EqualValues(t, 1, dry["backups_deleted"])
	require.EqualValues(t, 1, dry["logs_deleted"])
	require.EqualValues(t, 1, dry["dataset_blob_files_deleted"])
	require.NotContains(t, stdout+stderr, base)
	require.NotContains(t, stdout+stderr, "cli-retention-old-artifact")

	for _, p := range []string{artPath, backupPath, logPath, blobPath} {
		_, err := os.Stat(p)
		require.NoError(t, err, "dry-run deleted %s", p)
	}

	code, stdout, stderr = runCLI([]string{
		"retention", "--apply", "--json", "--data-dir", dataDir,
		"--backup-dir", backDir, "--log-dir", logDir, "--dataset-dir", dataSetDir,
	}, nil, "")
	require.Equal(t, 0, code, "stderr: %s", stderr)
	var apply map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &apply))
	require.Equal(t, true, apply["ok"])
	require.Equal(t, false, apply["dry_run"])
	require.EqualValues(t, 1, apply["artifacts_rows_deleted"])
	require.NotContains(t, stdout+stderr, base)
	for _, p := range []string{artPath, backupPath, logPath, blobPath} {
		_, statErr := os.Stat(p)
		require.True(t, os.IsNotExist(statErr), "apply left %s", p)
	}

	st2, err := store.Open(ctx, filepath.Join(dataDir, "rt.db"))
	require.NoError(t, err)
	defer st2.Close()
	_, err = st2.GetArtifact(ctx, "cli-old-art")
	require.ErrorIs(t, err, store.ErrNotFound)
	require.NoError(t, st2.VerifyEventChain(ctx))
	events, err := st2.ListEventsFiltered(ctx, store.EventFilter{Kind: "retention_completed", Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.Contains(t, events[0].PayloadJSON, `"dry_run":false`)

	// Conflicting mode flags and missing data dir are usage errors.
	code, _, _ = runCLI([]string{"retention", "--data-dir", dataDir, "--dry-run", "--apply"}, nil, "")
	require.Equal(t, 2, code)
	code, _, _ = runCLI([]string{"retention"}, nil, "")
	require.Equal(t, 2, code)
}

func shaHexCLI(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestCLIInvalidKDFIterationsIsUsageError(t *testing.T) {
	fx := newCLIFixture(t)
	passFile := writePassFile(t, fx.Dir, "pass.kdf.txt", fx.Passphrase, 0o600)
	for _, iterations := range []string{"5000", "9999", "10000001", "-1"} {
		t.Run(iterations, func(t *testing.T) {
			archive := filepath.Join(fx.Dir, "bad-kdf-"+iterations+".rtbak")
			code, stdout, stderr := runCLI([]string{
				"create", "--data-dir", fx.DataDir, "--out", archive,
				"--kdf-iterations=" + iterations, "--passphrase-file", passFile, "--json",
			}, nil, "")
			require.Equal(t, 2, code)
			combined := stdout + stderr
			require.Contains(t, combined, "kdf-iterations")
			require.NotContains(t, combined, fx.Passphrase)
			_, statErr := os.Stat(archive)
			require.Error(t, statErr, "invalid KDF usage must not create an archive")
		})
	}
}

func TestCLIFileAndDirModesAndPassphraseNotStored(t *testing.T) {
	fx := newCLIFixture(t)
	passFile := writePassFile(t, fx.Dir, "pass.mode.txt", fx.Passphrase, 0o600)
	backupDir := filepath.Join(fx.Dir, "new-backup-dir")
	code, _, stderr := runCLI([]string{"create", "--data-dir", fx.DataDir, "--backup-dir", backupDir, "--passphrase-file", passFile, "--kdf-iterations", "10000"}, nil, "")
	require.Equal(t, 0, code, "stderr: %s", stderr)
	entries, err := os.ReadDir(backupDir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	archive := filepath.Join(backupDir, entries[0].Name())
	info, err := os.Stat(archive)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	dirInfo, err := os.Stat(backupDir)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), dirInfo.Mode().Perm())
	m, err := backup.Inspect(context.Background(), archive, []byte(fx.Passphrase))
	require.NoError(t, err)
	require.NotEmpty(t, m.Entries)
	raw, err := os.ReadFile(archive)
	require.NoError(t, err)
	require.NotContains(t, string(raw), fx.Passphrase)
}
