package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"pwnix/internal/artifacts"
	"pwnix/internal/ops"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

// runVerifyIntegrity implements `verify-integrity`: read-only data-integrity
// verification of the live database and content-addressed stores. Exit 0 ok, 2
// usage/config, 3 integrity failure.
func runVerifyIntegrity(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-integrity", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	jsonOut := fs.Bool("json", false, "emit sanitized JSON")
	if code, ok := parseIntegrityFlags(fs, args, stdout, stderr, "verify-integrity"); !ok {
		return code
	}
	cfg, err := loadConfigForMode("")
	if err != nil {
		fmt.Fprintf(stderr, "pwnixops: %s\n", safeConfigError(err))
		return exitEnvironment
	}
	ctx := context.Background()
	st, err := store.Open(ctx, cfg.DBPath)
	if err != nil {
		fmt.Fprintln(stderr, "pwnixops: cannot open store")
		return exitEnvironment
	}
	defer st.Close()
	sealer, serr := loadSealerForOps(cfg.DataDir)
	if serr != nil {
		fmt.Fprintln(stderr, "pwnixops: cannot load master key")
		return exitEnvironment
	}
	rep, err := ops.VerifyIntegrity(ctx, ops.IntegrityOptions{
		Store:        st,
		ArtifactsDir: filepath.Join(cfg.DataDir, "artifacts"),
		DataDir:      cfg.DataDir,
		Sealer:       sealer,
		Now:          time.Now().UTC(),
	})
	if err != nil {
		fmt.Fprintln(stderr, "pwnixops: integrity verification error")
		return exitEnvironment
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(rep)
	} else {
		fmt.Fprintf(stdout, "integrity: ok=%t schema=%d/%d chain=%t artifacts=%t blobs=%t evidence=%t\n",
			rep.OK, rep.SchemaVersion, rep.ExpectedSchema, rep.ChainOK, rep.ArtifactHashesOK, rep.BlobHashesOK, rep.EvidenceDecryptOK)
	}
	if !rep.OK {
		return exitEnvironment
	}
	return exitOK
}

// runVerifyRetention implements `verify-retention`: dry-run retention plan +
// reference-safety assertion. Exit 0 ok, 2 usage/config, 3 planner error.
func runVerifyRetention(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-retention", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	jsonOut := fs.Bool("json", false, "emit sanitized JSON")
	if code, ok := parseIntegrityFlags(fs, args, stdout, stderr, "verify-retention"); !ok {
		return code
	}
	cfg, err := loadConfigForMode("")
	if err != nil {
		fmt.Fprintf(stderr, "pwnixops: %s\n", safeConfigError(err))
		return exitEnvironment
	}
	ctx := context.Background()
	st, err := store.Open(ctx, cfg.DBPath)
	if err != nil {
		fmt.Fprintln(stderr, "pwnixops: cannot open store")
		return exitEnvironment
	}
	defer st.Close()
	logDir := cfg.LogDir
	if logDir == "" {
		logDir = ops.LogDirFor(cfg.DataDir)
	}
	artStore := &artifacts.Store{Records: st, Dir: filepath.Join(cfg.DataDir, "artifacts"), Now: time.Now}
	rep, err := ops.VerifyRetention(ctx, ops.RetentionVerifyOptions{
		Store:             st,
		Artifacts:         artStore,
		DataDir:           cfg.DataDir,
		LogDir:            logDir,
		BackupDir:         filepath.Join(cfg.DataDir, "backups"),
		DatasetDir:        cfg.DatasetDir,
		TrajectoryBlobDir: cfg.TrajectoryBlobDir,
		Now:               time.Now().UTC(),
	})
	if err != nil {
		fmt.Fprintln(stderr, "pwnixops: retention verification error")
		return exitEnvironment
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(rep)
	} else {
		fmt.Fprintf(stdout, "retention: ok=%t dry_run=%t preserved_referenced=%d planner_errors=%d\n",
			rep.OK, rep.DryRun, rep.SkippedReferenced, rep.PlannerErrors)
	}
	if !rep.OK {
		return exitEnvironment
	}
	return exitOK
}

func parseIntegrityFlags(fs *flag.FlagSet, args []string, stdout, stderr io.Writer, name string) (int, bool) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage(stdout)
			return exitOK, false
		}
		fmt.Fprintf(stderr, "pwnixops: invalid %s arguments\n", name)
		return exitConfigError, false
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "pwnixops: unexpected positional arguments")
		return exitConfigError, false
	}
	return exitOK, true
}

// loadSealerForOps reads the live master key and builds a Sealer. Returns a nil
// sealer with no error if no master key is present (integrity then skips
// blob/evidence decryption and reports it).
func loadSealerForOps(dataDir string) (*secrets.Sealer, error) {
	key, err := os.ReadFile(filepath.Join(dataDir, "master.key"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	return secrets.New(key)
}
