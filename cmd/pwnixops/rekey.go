package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"

	"pwnix/internal/ops"
)

// runRekey implements the `rekey` subcommand: master-key rotation with full
// re-encryption of sealed DB columns, trajectory/dataset blobs and ATEC
// evidence artifacts. It refuses to re-encrypt without --confirm (use
// --dry-run to preview counts). No key material or secret value is printed;
// the JSON report carries counts and booleans only.
func runRekey(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rekey", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dryRun := fs.Bool("dry-run", false, "preview counts without re-encrypting or rotating the key")
	confirm := fs.Bool("confirm", false, "required acknowledgement to re-encrypt and rotate the master key")
	newKeyFile := fs.String("new-key-file", "", "path to the new 32-byte master key (generated if absent); required unless --dry-run")
	jsonOut := fs.Bool("json", false, "emit sanitized JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage(stdout)
			return exitOK
		}
		fmt.Fprintln(stderr, "pwnixops: invalid rekey arguments")
		return exitConfigError
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "pwnixops: unexpected positional arguments")
		return exitConfigError
	}
	if !*dryRun && !*confirm {
		fmt.Fprintln(stderr, "pwnixops: rekey requires --confirm (or --dry-run to preview)")
		return exitConfigError
	}
	if !*dryRun && *newKeyFile == "" {
		fmt.Fprintln(stderr, "pwnixops: rekey requires --new-key-file unless --dry-run")
		return exitConfigError
	}

	cfg, err := loadConfigForMode("")
	if err != nil {
		fmt.Fprintf(stderr, "pwnixops: %s\n", safeConfigError(err))
		return exitEnvironment
	}

	rep, err := ops.Rekey(context.Background(), ops.RekeyOptions{
		DataDir:    cfg.DataDir,
		OldKeyPath: filepath.Join(cfg.DataDir, "master.key"),
		NewKeyPath: *newKeyFile,
		DryRun:     *dryRun,
		Confirm:    *confirm,
	})
	if err != nil {
		if *jsonOut {
			_ = json.NewEncoder(stdout).Encode(rep)
		}
		fmt.Fprintln(stderr, "pwnixops: rekey failed")
		return exitEnvironment
	}
	if *jsonOut {
		if err := json.NewEncoder(stdout).Encode(rep); err != nil {
			fmt.Fprintln(stderr, "pwnixops: encode report")
			return exitEnvironment
		}
	} else {
		fmt.Fprintf(stdout, "rekey: ok=%t dry_run=%t sealed_columns=%d blobs=%d evidence=%d old_key_retired=%t\n",
			rep.OK, rep.DryRun, rep.SealedColumns, rep.Blobs, rep.Evidence, rep.OldKeyRetired)
	}
	if !rep.OK {
		return exitEnvironment
	}
	return exitOK
}
