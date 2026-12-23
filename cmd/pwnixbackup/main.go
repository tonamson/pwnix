// Command rtbackup creates, verifies, restores and drills encrypted Pwnix
// backup archives. Passphrases are accepted only via a 0600/0400 regular file
// (--passphrase-file or PWNIX_BACKUP_PASSPHRASE_FILE) or --passphrase-stdin,
// never as an argument value, and are never echoed in output or errors.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"pwnix/internal/artifacts"
	"pwnix/internal/backup"
	"pwnix/internal/retention"
	"pwnix/internal/store"
)

const (
	exitOK      = 0
	exitFailure = 1
	exitUsage   = 2

	passphraseEnv     = "PWNIX_BACKUP_PASSPHRASE_FILE"
	maxPassphraseSize = 1 << 20
	currentTimeLayout = "20060102T150405Z"
)

func main() {
	os.Exit(runMain(os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr))
}

func runMain(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	if stdin == nil {
		stdin = strings.NewReader("")
	}
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	jsonMode := false
	filtered := make([]string, 0, len(args))
	for _, arg := range args {
		if arg == "--json" {
			jsonMode = true
			continue
		}
		filtered = append(filtered, arg)
	}
	args = filtered
	if len(args) == 0 {
		fmt.Fprintln(stderr, "rtbackup: a subcommand is required (see --help)")
		return exitUsage
	}
	cmd := args[0]
	rest := args[1:]
	switch cmd {
	case "-h", "--help", "help":
		if cmd == "help" && len(rest) > 0 {
			return printSubcommandHelp(rest[0], stdout, stderr)
		}
		printUsage(stdout)
		return exitOK
	case "create":
		return runCreate(rest, getenv, stdin, jsonMode, stdout, stderr)
	case "verify":
		return runVerify(rest, getenv, stdin, jsonMode, stdout, stderr)
	case "restore":
		return runRestore(rest, getenv, stdin, jsonMode, stdout, stderr)
	case "drill":
		return runDrill(rest, getenv, stdin, jsonMode, stdout, stderr)
	case "retention":
		return runRetention(rest, getenv, jsonMode, stdout, stderr)
	default:
		return emitError(jsonMode, "usage", exitUsage, "unknown subcommand or invalid usage (see --help)", nil, stdout, stderr)
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage: rtbackup [--json] <subcommand> [flags]
       rtbackup --help

Encrypted Pwnix backup/restore CLI. Passphrases are accepted only via
--passphrase-file (a regular file with mode 0600 or 0400, or
PWNIX_BACKUP_PASSPHRASE_FILE) or --passphrase-stdin. Passphrase values are
never accepted as command-line arguments and are never echoed.

Subcommands:
  create    Create an encrypted backup archive (--data-dir, --out or --backup-dir, --force, --include-logs, --kdf-iterations)
  verify    Verify an archive (<archive>, passphrase flags)
  restore   Restore an archive (<archive>, --data-dir, --force, passphrase flags)
  drill     Create, verify and restore into temporary dirs (--data-dir, --work-dir, passphrase flags)
  retention Run safe retention policy (dry-run by default; --apply to delete)
  help      Show this help (or help <subcommand>)
`)
}

func printSubcommandHelp(cmd string, stdout, stderr io.Writer) int {
	switch cmd {
	case "create":
		fs, _ := newCreateFlags()
		fs.SetOutput(stdout)
		fs.Usage()
		return exitOK
	case "verify":
		fs := newVerifyFlags()
		fs.SetOutput(stdout)
		fs.Usage()
		return exitOK
	case "restore":
		fs, _ := newRestoreFlags()
		fs.SetOutput(stdout)
		fs.Usage()
		return exitOK
	case "drill":
		fs, _ := newDrillFlags()
		fs.SetOutput(stdout)
		fs.Usage()
		return exitOK
	case "retention":
		fs, _ := newRetentionFlags()
		fs.SetOutput(stdout)
		fs.Usage()
		return exitOK
	case "help":
		printUsage(stdout)
		return exitOK
	default:
		fmt.Fprintln(stderr, "rtbackup: unknown help topic (see --help)")
		return exitUsage
	}
}

type passphraseFlags struct {
	file  string
	stdin bool
}

func addPassphraseFlags(fs *flag.FlagSet, p *passphraseFlags) {
	fs.StringVar(&p.file, "passphrase-file", "", "path to a 0600/0400 regular file containing the backup passphrase")
	fs.BoolVar(&p.stdin, "passphrase-stdin", false, "read the backup passphrase from stdin")
}

func (p passphraseFlags) resolve(getenv func(string) string, stdin io.Reader) ([]byte, error) {
	path := strings.TrimSpace(p.file)
	if path == "" && getenv != nil {
		path = strings.TrimSpace(getenv(passphraseEnv))
	}
	if p.stdin && path != "" {
		return nil, errors.New("choose exactly one passphrase source: --passphrase-file, PWNIX_BACKUP_PASSPHRASE_FILE, or --passphrase-stdin")
	}
	var raw []byte
	if p.stdin {
		data, err := io.ReadAll(io.LimitReader(stdin, maxPassphraseSize+1))
		if err != nil {
			return nil, errors.New("read passphrase from stdin failed")
		}
		if len(data) > maxPassphraseSize {
			return nil, errors.New("passphrase input is too long")
		}
		raw = data
	} else {
		if path == "" {
			return nil, errors.New("passphrase source required: --passphrase-file, PWNIX_BACKUP_PASSPHRASE_FILE, or --passphrase-stdin")
		}
		info, err := os.Lstat(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, errors.New("passphrase file does not exist")
			}
			return nil, errors.New("passphrase file is not accessible")
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, errors.New("passphrase file must be a regular file")
		}
		perm := info.Mode().Perm()
		if perm != 0o600 && perm != 0o400 {
			return nil, fmt.Errorf("passphrase file permissions must be 0600 or 0400; group/other access rejected (got %o)", perm)
		}
		if info.Size() > maxPassphraseSize {
			return nil, errors.New("passphrase file is too large")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, errors.New("read passphrase file failed")
		}
		raw = data
	}
	pass := bytes.TrimRight(raw, "\r\n")
	if len(pass) == 0 {
		return nil, errors.New("passphrase is required and must be at least 12 bytes")
	}
	if len(pass) < 12 {
		return nil, errors.New("passphrase is too short; minimum length is 12 bytes")
	}
	return append([]byte(nil), pass...), nil
}

func parseFlagsWithPositionals(fs *flag.FlagSet, args []string) ([]string, error) {
	boolFlags := map[string]bool{}
	valueFlags := map[string]bool{}
	fs.VisitAll(func(f *flag.Flag) {
		if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
			boolFlags[f.Name] = true
		} else {
			valueFlags[f.Name] = true
		}
	})
	var flagArgs, positionals []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			name := strings.TrimLeft(arg, "-")
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				name = name[:eq]
			}
			if boolFlags[name] || valueFlags[name] {
				flagArgs = append(flagArgs, arg)
				if valueFlags[name] && !strings.Contains(arg, "=") && i+1 < len(args) {
					i++
					flagArgs = append(flagArgs, args[i])
				}
				continue
			}
			flagArgs = append(flagArgs, arg)
			continue
		}
		positionals = append(positionals, arg)
	}
	if err := fs.Parse(flagArgs); err != nil {
		return nil, err
	}
	return positionals, nil
}

func handleFlagParseError(err error, jsonMode bool, action string, stdout, stderr io.Writer) (int, bool) {
	if errors.Is(err, flag.ErrHelp) {
		return exitOK, true
	}
	code := emitError(jsonMode, action, exitUsage, "invalid flag usage (see --help)", nil, stdout, stderr)
	return code, true
}

func sanitizeMessage(msg string, passphrase []byte) string {
	if len(passphrase) > 0 {
		s := string(passphrase)
		if s != "" {
			msg = strings.ReplaceAll(msg, s, "[REDACTED]")
		}
	}
	return msg
}

func emitError(jsonMode bool, action string, code int, msg string, passphrase []byte, stdout, stderr io.Writer) int {
	clean := sanitizeMessage(msg, passphrase)
	if jsonMode {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"ok": false, "action": action, "error": clean,
		})
		return code
	}
	fmt.Fprintf(stderr, "rtbackup: %s\n", clean)
	return code
}

func emitJSON(w io.Writer, payload any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(payload)
}

func resolveDataDir(flagValue string, getenv func(string) string) (string, error) {
	raw := strings.TrimSpace(flagValue)
	if raw == "" && getenv != nil {
		raw = strings.TrimSpace(getenv("PWNIX_DATA_DIR"))
	}
	if raw == "" {
		return "", errors.New("--data-dir (or PWNIX_DATA_DIR) is required")
	}
	abs, err := filepath.Abs(raw)
	if err != nil {
		return "", errors.New("resolve --data-dir failed")
	}
	return abs, nil
}

type createFlags struct {
	dataDir   string
	out       string
	backupDir string
	force     bool
	include   bool
	kdfIter   int
	pass      passphraseFlags
}

func newCreateFlags() (*flag.FlagSet, *createFlags) {
	cf := &createFlags{}
	fs := flag.NewFlagSet("create", flag.ContinueOnError)
	fs.StringVar(&cf.dataDir, "data-dir", "", "Pwnix data directory (default PWNIX_DATA_DIR)")
	fs.StringVar(&cf.out, "out", "", "exact archive output path")
	fs.StringVar(&cf.backupDir, "backup-dir", "", "directory for generated rt-backup-<UTC>.rtbak archives (default <data-dir>/backups)")
	fs.BoolVar(&cf.force, "force", false, "replace an existing archive atomically")
	fs.BoolVar(&cf.include, "include-logs", true, "include rtd/rtw JSONL logs")
	fs.IntVar(&cf.kdfIter, "kdf-iterations", 0, "PBKDF2 iteration count (default 210000, min 10000)")
	addPassphraseFlags(fs, &cf.pass)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: rtbackup create --data-dir DIR [--out FILE | --backup-dir DIR] [--force] [--include-logs=true|false] [--kdf-iterations N] [--passphrase-file FILE | --passphrase-stdin]\n\nCreates an encrypted .rtbak archive of managed data.\n\nFlags:\n")
		fs.PrintDefaults()
	}
	return fs, cf
}

func runCreate(args []string, getenv func(string) string, stdin io.Reader, jsonMode bool, stdout, stderr io.Writer) int {
	fs, cf := newCreateFlags()
	fs.SetOutput(stderr)
	pos, err := parseFlagsWithPositionals(fs, args)
	if err != nil {
		code, handled := handleFlagParseError(err, jsonMode, "create", stdout, stderr)
		if handled {
			return code
		}
	}
	if len(pos) != 0 {
		return emitError(jsonMode, "create", exitUsage, "create accepts no positional arguments", nil, stdout, stderr)
	}
	if cf.kdfIter != 0 && (cf.kdfIter < backup.MinKDFIterations || cf.kdfIter > backup.MaxKDFIterations) {
		return emitError(jsonMode, "create", exitUsage,
			fmt.Sprintf("--kdf-iterations must be between %d and %d", backup.MinKDFIterations, backup.MaxKDFIterations),
			nil, stdout, stderr)
	}
	dataDir, err := resolveDataDir(cf.dataDir, getenv)
	if err != nil {
		return emitError(jsonMode, "create", exitUsage, err.Error(), nil, stdout, stderr)
	}
	pass, err := cf.pass.resolve(getenv, stdin)
	if err != nil {
		return emitError(jsonMode, "create", exitUsage, err.Error(), nil, stdout, stderr)
	}
	target := ""
	if strings.TrimSpace(cf.out) != "" {
		abs, err := filepath.Abs(cf.out)
		if err != nil {
			return emitError(jsonMode, "create", exitUsage, "resolve --out failed", pass, stdout, stderr)
		}
		target = abs
	} else {
		dir := strings.TrimSpace(cf.backupDir)
		if dir == "" {
			dir = filepath.Join(dataDir, "backups")
		} else {
			abs, err := filepath.Abs(dir)
			if err != nil {
				return emitError(jsonMode, "create", exitUsage, "resolve --backup-dir failed", pass, stdout, stderr)
			}
			dir = abs
		}
		target = filepath.Join(dir, "rt-backup-"+time.Now().UTC().Format(currentTimeLayout)+".rtbak")
	}
	opts := backup.Options{
		DataDir: dataDir, OutPath: target, Passphrase: pass,
		KDFIterations: cf.kdfIter, IncludeLogs: cf.include,
	}
	ctx := context.Background()
	var manifest backup.Manifest
	if cf.force {
		manifest, err = createWithForce(ctx, opts)
	} else {
		manifest, err = backup.Create(ctx, opts)
	}
	if err != nil {
		code := exitFailure
		if errors.Is(err, backup.ErrInvalidPassphrase) {
			code = exitUsage
		}
		return emitError(jsonMode, "create", code, err.Error(), pass, stdout, stderr)
	}
	if jsonMode {
		payload := map[string]any{
			"ok": true, "action": "create", "files": len(manifest.Entries),
			"total_bytes": manifest.TotalBytes, "schema_version": manifest.SchemaVersion,
			"db_schema_version": manifest.DBSchemaVersion, "tool_version": manifest.ToolVersion,
			"created_at": manifest.CreatedAt,
		}
		if err := emitJSON(stdout, payload); err != nil {
			return emitError(jsonMode, "create", exitFailure, "write JSON summary failed", pass, stdout, stderr)
		}
		return exitOK
	}
	fmt.Fprintf(stdout, "create ok: files=%d bytes=%d schema=%d db_schema=%d\n",
		len(manifest.Entries), manifest.TotalBytes, manifest.SchemaVersion, manifest.DBSchemaVersion)
	return exitOK
}

func createWithForce(ctx context.Context, opts backup.Options) (backup.Manifest, error) {
	var zero backup.Manifest
	info, err := os.Lstat(opts.OutPath)
	if errors.Is(err, os.ErrNotExist) {
		return backup.Create(ctx, opts)
	}
	if err != nil {
		return zero, fmt.Errorf("inspect existing archive: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return zero, errors.New("refusing to replace existing non-regular archive path")
	}
	outPath := opts.OutPath
	parent := filepath.Dir(outPath)
	var randBytes [8]byte
	if _, err := rand.Read(randBytes[:]); err != nil {
		return zero, errors.New("generate temp archive name failed")
	}
	tempPath := filepath.Join(parent, "."+filepath.Base(outPath)+".replace-"+hex.EncodeToString(randBytes[:]))
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return zero, fmt.Errorf("create output directory: %w", err)
	}
	opts.OutPath = tempPath
	manifest, err := backup.Create(ctx, opts)
	if err != nil {
		_ = os.Remove(tempPath)
		return zero, err
	}
	if err := os.Rename(tempPath, outPath); err != nil {
		_ = os.Remove(tempPath)
		return zero, fmt.Errorf("replace archive failed: %w", err)
	}
	return manifest, nil
}

func newVerifyFlags() *flag.FlagSet {
	var p passphraseFlags
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	addPassphraseFlags(fs, &p)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: rtbackup verify <archive> [--passphrase-file FILE | --passphrase-stdin]\n\nVerifies archive integrity, manifest hashes and entry paths.\n\nFlags:\n")
		fs.PrintDefaults()
	}
	_ = p
	return fs
}

func runVerify(args []string, getenv func(string) string, stdin io.Reader, jsonMode bool, stdout, stderr io.Writer) int {
	var p passphraseFlags
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	addPassphraseFlags(fs, &p)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: rtbackup verify <archive> [--passphrase-file FILE | --passphrase-stdin]\n\nVerifies archive integrity, manifest hashes and entry paths.\n\nFlags:\n")
		fs.PrintDefaults()
	}
	pos, err := parseFlagsWithPositionals(fs, args)
	if err != nil {
		code, handled := handleFlagParseError(err, jsonMode, "verify", stdout, stderr)
		if handled {
			return code
		}
	}
	if len(pos) != 1 {
		return emitError(jsonMode, "verify", exitUsage, "verify requires exactly one archive path", nil, stdout, stderr)
	}
	pass, err := p.resolve(getenv, stdin)
	if err != nil {
		return emitError(jsonMode, "verify", exitUsage, err.Error(), nil, stdout, stderr)
	}
	manifest, err := backup.Inspect(context.Background(), pos[0], pass)
	if err != nil {
		code := exitFailure
		if errors.Is(err, backup.ErrInvalidPassphrase) {
			code = exitUsage
		}
		return emitError(jsonMode, "verify", code, err.Error(), pass, stdout, stderr)
	}
	if jsonMode {
		payload := map[string]any{
			"ok": true, "action": "verify", "files": len(manifest.Entries),
			"total_bytes": manifest.TotalBytes, "schema_version": manifest.SchemaVersion,
			"db_schema_version": manifest.DBSchemaVersion, "tool_version": manifest.ToolVersion,
			"created_at": manifest.CreatedAt,
		}
		if err := emitJSON(stdout, payload); err != nil {
			return emitError(jsonMode, "verify", exitFailure, "write JSON summary failed", pass, stdout, stderr)
		}
		return exitOK
	}
	fmt.Fprintf(stdout, "verify ok: files=%d bytes=%d schema=%d db_schema=%d\n",
		len(manifest.Entries), manifest.TotalBytes, manifest.SchemaVersion, manifest.DBSchemaVersion)
	return exitOK
}

type restoreFlags struct {
	dataDir string
	force   bool
	pass    passphraseFlags
}

func newRestoreFlags() (*flag.FlagSet, *restoreFlags) {
	rf := &restoreFlags{}
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	fs.StringVar(&rf.dataDir, "data-dir", "", "restore target data directory (default PWNIX_DATA_DIR)")
	fs.BoolVar(&rf.force, "force", false, "move existing managed entries to .restore-old-<UTC>/ before restoring")
	addPassphraseFlags(fs, &rf.pass)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: rtbackup restore <archive> --data-dir DIR [--force] [--passphrase-file FILE | --passphrase-stdin]\n\nRestores an archive into a staging directory, validates the restored database\nread-only, then swaps managed entries into place.\n\nFlags:\n")
		fs.PrintDefaults()
	}
	return fs, rf
}

func runRestore(args []string, getenv func(string) string, stdin io.Reader, jsonMode bool, stdout, stderr io.Writer) int {
	fs, rf := newRestoreFlags()
	fs.SetOutput(stderr)
	pos, err := parseFlagsWithPositionals(fs, args)
	if err != nil {
		code, handled := handleFlagParseError(err, jsonMode, "restore", stdout, stderr)
		if handled {
			return code
		}
	}
	if len(pos) != 1 {
		return emitError(jsonMode, "restore", exitUsage, "restore requires exactly one archive path", nil, stdout, stderr)
	}
	dataDir, err := resolveDataDir(rf.dataDir, getenv)
	if err != nil {
		return emitError(jsonMode, "restore", exitUsage, err.Error(), nil, stdout, stderr)
	}
	pass, err := rf.pass.resolve(getenv, stdin)
	if err != nil {
		return emitError(jsonMode, "restore", exitUsage, err.Error(), nil, stdout, stderr)
	}
	summary, err := backup.Restore(context.Background(), backup.RestoreOptions{
		ArchivePath: pos[0], DataDir: dataDir, Passphrase: pass, Force: rf.force,
	})
	if err != nil {
		code := exitFailure
		if errors.Is(err, backup.ErrInvalidPassphrase) {
			code = exitUsage
		}
		return emitError(jsonMode, "restore", code, err.Error(), pass, stdout, stderr)
	}
	if jsonMode {
		payload := struct {
			OK     bool   `json:"ok"`
			Action string `json:"action"`
			backup.RestoreSummary
		}{OK: true, Action: "restore", RestoreSummary: summary}
		if err := emitJSON(stdout, payload); err != nil {
			return emitError(jsonMode, "restore", exitFailure, "write JSON summary failed", pass, stdout, stderr)
		}
		return exitOK
	}
	fmt.Fprintf(stdout, "restore ok: files=%d bytes=%d schema=%d events=%d preserved_old=%d\n",
		summary.Files, summary.TotalBytes, summary.SchemaVersion, summary.EventCount, summary.OldEntriesPreserved)
	return exitOK
}

type drillFlags struct {
	dataDir string
	workDir string
	pass    passphraseFlags
}

func newDrillFlags() (*flag.FlagSet, *drillFlags) {
	df := &drillFlags{}
	fs := flag.NewFlagSet("drill", flag.ContinueOnError)
	fs.StringVar(&df.dataDir, "data-dir", "", "Pwnix data directory to drill from (default PWNIX_DATA_DIR)")
	fs.StringVar(&df.workDir, "work-dir", "", "parent directory for temporary drill dirs (default system temp)")
	addPassphraseFlags(fs, &df.pass)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: rtbackup drill --data-dir DIR [--work-dir DIR] [--passphrase-file FILE | --passphrase-stdin]\n\nCreates, verifies and restores a fresh backup into temporary directories,\nthen validates/decrypts restored data and removes the temp dirs.\n\nFlags:\n")
		fs.PrintDefaults()
	}
	return fs, df
}

func runDrill(args []string, getenv func(string) string, stdin io.Reader, jsonMode bool, stdout, stderr io.Writer) int {
	fs, df := newDrillFlags()
	fs.SetOutput(stderr)
	pos, err := parseFlagsWithPositionals(fs, args)
	if err != nil {
		code, handled := handleFlagParseError(err, jsonMode, "drill", stdout, stderr)
		if handled {
			return code
		}
	}
	if len(pos) != 0 {
		return emitError(jsonMode, "drill", exitUsage, "drill accepts no positional arguments", nil, stdout, stderr)
	}
	dataDir, err := resolveDataDir(df.dataDir, getenv)
	if err != nil {
		return emitError(jsonMode, "drill", exitUsage, err.Error(), nil, stdout, stderr)
	}
	pass, err := df.pass.resolve(getenv, stdin)
	if err != nil {
		return emitError(jsonMode, "drill", exitUsage, err.Error(), nil, stdout, stderr)
	}
	summary, err := backup.Drill(context.Background(), backup.DrillOptions{
		DataDir: dataDir, Passphrase: pass, WorkDir: df.workDir,
	})
	if err != nil {
		code := exitFailure
		if errors.Is(err, backup.ErrInvalidPassphrase) {
			code = exitUsage
		}
		return emitError(jsonMode, "drill", code, err.Error(), pass, stdout, stderr)
	}
	if jsonMode {
		payload := struct {
			OK     bool   `json:"ok"`
			Action string `json:"action"`
			backup.DrillSummary
		}{OK: true, Action: "drill", DrillSummary: summary}
		if err := emitJSON(stdout, payload); err != nil {
			return emitError(jsonMode, "drill", exitFailure, "write JSON summary failed", pass, stdout, stderr)
		}
		return exitOK
	}
	fmt.Fprintf(stdout, "drill ok: files=%d bytes=%d schema=%d events=%d provider_keys=%d channels=%d dataset_blobs=%d artifacts=%d reports=%d logs=%d\n",
		summary.Files, summary.TotalBytes, summary.SchemaVersion, summary.EventCount,
		summary.ProviderKeysDecrypted, summary.NotificationChannelsDecrypted, summary.DatasetBlobsDecrypted,
		summary.Artifacts, summary.Reports, summary.Logs)
	return exitOK
}

type retentionFlags struct {
	dataDir           string
	backupDir         string
	logDir            string
	datasetDir        string
	trajectoryBlobDir string
	dryRun            bool
	apply             bool
}

func newRetentionFlags() (*flag.FlagSet, *retentionFlags) {
	rf := &retentionFlags{}
	fs := flag.NewFlagSet("retention", flag.ContinueOnError)
	fs.StringVar(&rf.dataDir, "data-dir", "", "Pwnix data directory (default PWNIX_DATA_DIR)")
	fs.StringVar(&rf.backupDir, "backup-dir", "", "backup archive directory (default <data-dir>/backups)")
	fs.StringVar(&rf.logDir, "log-dir", "", "log directory (default <data-dir>/logs)")
	fs.StringVar(&rf.datasetDir, "dataset-dir", "", "dataset/blob root (default <data-dir>/datasets)")
	fs.StringVar(&rf.trajectoryBlobDir, "trajectory-blob-dir", "", "trajectory encrypted blob root (default PWNIX_TRAJECTORY_BLOB_DIR or <data-dir>/blobs)")
	fs.BoolVar(&rf.dryRun, "dry-run", false, "plan only without mutating store/files/events (default)")
	fs.BoolVar(&rf.apply, "apply", false, "apply retention cleanup and append retention_completed event")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: rtbackup retention --data-dir DIR [--dry-run | --apply] [--backup-dir DIR] [--log-dir DIR] [--dataset-dir DIR] [--trajectory-blob-dir DIR] [--json]\n\nRuns the stored U6 retention policy (defaults when absent). Dry-run is the default and makes no changes.\n\nFlags:\n")
		fs.PrintDefaults()
	}
	return fs, rf
}

func resolveFlagDir(raw, fallback string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return fallback, nil
	}
	abs, err := filepath.Abs(raw)
	if err != nil {
		return "", errors.New("resolve directory flag failed")
	}
	return abs, nil
}

func runRetention(args []string, getenv func(string) string, jsonMode bool, stdout, stderr io.Writer) int {
	fs, rf := newRetentionFlags()
	fs.SetOutput(stderr)
	pos, err := parseFlagsWithPositionals(fs, args)
	if err != nil {
		code, handled := handleFlagParseError(err, jsonMode, "retention", stdout, stderr)
		if handled {
			return code
		}
	}
	if len(pos) != 0 {
		return emitError(jsonMode, "retention", exitUsage, "retention accepts no positional arguments", nil, stdout, stderr)
	}
	if rf.dryRun && rf.apply {
		return emitError(jsonMode, "retention", exitUsage, "choose either --dry-run or --apply", nil, stdout, stderr)
	}
	dataDir, err := resolveDataDir(rf.dataDir, getenv)
	if err != nil {
		return emitError(jsonMode, "retention", exitUsage, err.Error(), nil, stdout, stderr)
	}
	dryRun := !rf.apply
	backupDir, err := resolveFlagDir(rf.backupDir, filepath.Join(dataDir, "backups"))
	if err != nil {
		return emitError(jsonMode, "retention", exitUsage, err.Error(), nil, stdout, stderr)
	}
	logDir, err := resolveFlagDir(rf.logDir, filepath.Join(dataDir, "logs"))
	if err != nil {
		return emitError(jsonMode, "retention", exitUsage, err.Error(), nil, stdout, stderr)
	}
	datasetDir, err := resolveFlagDir(rf.datasetDir, filepath.Join(dataDir, "datasets"))
	if err != nil {
		return emitError(jsonMode, "retention", exitUsage, err.Error(), nil, stdout, stderr)
	}
	trajectoryBlobDefault := filepath.Join(dataDir, "blobs")
	if envDir := strings.TrimSpace(getenv("PWNIX_TRAJECTORY_BLOB_DIR")); envDir != "" {
		absEnv, envErr := filepath.Abs(envDir)
		if envErr != nil {
			return emitError(jsonMode, "retention", exitUsage, "resolve PWNIX_TRAJECTORY_BLOB_DIR failed", nil, stdout, stderr)
		}
		trajectoryBlobDefault = absEnv
	}
	trajectoryBlobDir, err := resolveFlagDir(rf.trajectoryBlobDir, trajectoryBlobDefault)
	if err != nil {
		return emitError(jsonMode, "retention", exitUsage, err.Error(), nil, stdout, stderr)
	}
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(dataDir, "rt.db"))
	if err != nil {
		return emitError(jsonMode, "retention", exitFailure, "open store failed", nil, stdout, stderr)
	}
	defer st.Close()
	policy, err := retention.LoadPolicy(ctx, st)
	if err != nil {
		return emitError(jsonMode, "retention", exitFailure, "load retention policy failed", nil, stdout, stderr)
	}
	artStore := &artifacts.Store{Records: st, Dir: filepath.Join(dataDir, "artifacts"), Now: time.Now}
	svc := &retention.Service{
		Store: st, Artifacts: artStore,
		DataDir: dataDir, LogDir: logDir, BackupDir: backupDir, DatasetDir: datasetDir,
		TrajectoryBlobDir: trajectoryBlobDir,
		Now:               time.Now,
	}
	report, err := svc.Run(ctx, policy, dryRun)
	if err != nil {
		return emitError(jsonMode, "retention", exitFailure, "retention run failed", nil, stdout, stderr)
	}
	if jsonMode {
		payload := struct {
			OK     bool   `json:"ok"`
			Action string `json:"action"`
			retention.Report
		}{OK: true, Action: "retention", Report: report}
		if err := emitJSON(stdout, payload); err != nil {
			return emitError(jsonMode, "retention", exitFailure, "write JSON summary failed", nil, stdout, stderr)
		}
		return exitOK
	}
	fmt.Fprintf(stdout, "retention ok: dry_run=%t artifacts_rows=%d artifact_files=%d artifact_bytes=%d orphan_files=%d orphan_bytes=%d dataset_blob_files=%d dataset_blob_bytes=%d backups_deleted=%d backups_kept=%d logs_deleted=%d kb_entries=%d report_items=%d skipped_referenced=%d errors=%d\n",
		report.DryRun, report.ArtifactsRowsDeleted, report.ArtifactFilesDeleted, report.ArtifactBytesDeleted,
		report.OrphanFilesDeleted, report.OrphanBytesDeleted,
		report.DatasetBlobFilesDeleted, report.DatasetBlobBytesDeleted,
		report.BackupsDeleted, report.BackupsKept, report.LogsDeleted,
		report.KBEntriesDeleted, report.ReportItemsDeleted, report.SkippedReferenced, report.Errors)
	return exitOK
}
