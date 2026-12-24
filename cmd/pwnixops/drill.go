package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"pwnix/internal/ops"
)

// runBackupDrill and runDRDrill implement the `backup-drill` and `dr-drill`
// operator subcommands. The passphrase is read from a strict-permission file
// (or stdin), never from argv or the environment, and the sanitized JSON report
// carries counts and booleans only — no paths, secrets or raw evidence.

func runBackupDrill(args []string, stdout, stderr io.Writer) int {
	return runDrillCommand("backup-drill", args, stdout, stderr, false, ops.BackupDrill)
}

func runDRDrill(args []string, stdout, stderr io.Writer) int {
	return runDrillCommand("dr-drill", args, stdout, stderr, true, ops.DRDrill)
}

func runDrillCommand(name string, args []string, stdout, stderr io.Writer, requireConfirm bool,
	drill func(context.Context, ops.DrillOptions) (ops.DrillReport, error)) int {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	passFile := fs.String("passphrase-file", "", "path to a 0600/0400 file holding the archive passphrase")
	passStdin := fs.Bool("passphrase-stdin", false, "read the archive passphrase from stdin")
	workDir := fs.String("work-dir", "", "optional work directory for the drill (defaults to the system temp dir)")
	includeEvidence := fs.Bool("include-evidence", true, "verify ATEC target-evidence ciphertext decrypts")
	confirm := fs.Bool("confirm", false, "required acknowledgement for a disaster-recovery drill")
	jsonOut := fs.Bool("json", false, "emit sanitized JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage(stdout)
			return exitOK
		}
		fmt.Fprintf(stderr, "pwnixops: invalid %s arguments\n", name)
		return exitConfigError
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "pwnixops: unexpected positional arguments\n")
		return exitConfigError
	}
	if requireConfirm && !*confirm {
		fmt.Fprintf(stderr, "pwnixops: %s requires --confirm\n", name)
		return exitConfigError
	}
	if (*passFile == "") == (!*passStdin) {
		fmt.Fprintf(stderr, "pwnixops: exactly one of --passphrase-file or --passphrase-stdin is required\n")
		return exitConfigError
	}

	cfg, err := loadConfigForMode("")
	if err != nil {
		fmt.Fprintf(stderr, "pwnixops: %s\n", safeConfigError(err))
		return exitEnvironment
	}

	var passReader io.Reader
	if *passStdin {
		passReader = os.Stdin
	} else {
		f, err := openPassphraseFile(*passFile)
		if err != nil {
			fmt.Fprintf(stderr, "pwnixops: %v\n", err)
			return exitEnvironment
		}
		defer f.Close()
		passReader = f
	}

	rep, err := drill(context.Background(), ops.DrillOptions{
		DataDir: cfg.DataDir, WorkDir: *workDir, Passphrase: passReader,
		IncludeEvidence: *includeEvidence,
	})
	if err != nil {
		if *jsonOut {
			_ = json.NewEncoder(stdout).Encode(rep)
		}
		fmt.Fprintf(stderr, "pwnixops: %s failed\n", name)
		return exitEnvironment
	}
	if *jsonOut {
		if err := json.NewEncoder(stdout).Encode(rep); err != nil {
			fmt.Fprintf(stderr, "pwnixops: encode report\n")
			return exitEnvironment
		}
	} else {
		fmt.Fprintf(stdout, "%s: ok=%t restored_db=%t chain=%t artifacts=%t blobs=%t vault=%t evidence=%t retention_safe=%t archive_sha256=%s\n",
			name, rep.OK, rep.RestoredDB, rep.ChainOK, rep.ArtifactsOK, rep.BlobsOK, rep.VaultOK, rep.EvidenceOK, rep.RetentionSafe, rep.ArchiveSHA256)
		for _, l := range rep.Limitations {
			fmt.Fprintf(stdout, "%s: limitation: %s\n", name, l)
		}
	}
	if !rep.OK {
		return exitEnvironment
	}
	return exitOK
}

// openPassphraseFile opens a passphrase file after checking it is a regular
// file with no group/other permission bits, so the secret is not world- or
// group-readable. The bytes are never echoed.
func openPassphraseFile(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, errors.New("passphrase file is not accessible")
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errors.New("passphrase file must be a regular file")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("passphrase file must not be group- or world-accessible (chmod 600)")
	}
	f, err := os.Open(path) //nolint:gosec // operator-supplied passphrase file, permission-checked above
	if err != nil {
		return nil, errors.New("passphrase file could not be opened")
	}
	return f, nil
}
