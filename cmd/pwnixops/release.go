package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"pwnix/internal/hardening"
	"pwnix/internal/ops"
)

// runSBOM implements the `sbom` subcommand: it writes a deterministic software
// bill of materials (Go modules, npm production deps, pinned container images)
// with a self-describing SHA256. Image pins default to the U6 pin manifest
// (internal/hardening) and can be extended with --images. No secrets or target
// evidence are included.
func runSBOM(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sbom", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	imagesRaw := fs.String("images", "", "comma-separated extra image refs (name@sha256:... or name:tag)")
	out := fs.String("out", "", "write the SBOM JSON to this file (in addition to stdout when --json)")
	jsonOut := fs.Bool("json", false, "emit the SBOM JSON to stdout")
	if code, done := parseOpsFlags(fs, args, stdout, stderr); done {
		return code
	}

	root, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(stderr, "pwnixops: cannot determine working directory")
		return exitEnvironment
	}

	images := manifestImageRefs()
	for _, r := range strings.Split(*imagesRaw, ",") {
		if r = strings.TrimSpace(r); r != "" {
			images = append(images, r)
		}
	}

	sbom, err := ops.BuildSBOM(context.Background(), root, images)
	if err != nil {
		fmt.Fprintln(stderr, "pwnixops: failed to build SBOM")
		return exitEnvironment
	}

	data, err := json.MarshalIndent(sbom, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, "pwnixops: failed to encode SBOM")
		return exitEnvironment
	}
	if *out != "" {
		if err := os.WriteFile(*out, append(data, '\n'), 0o644); err != nil {
			fmt.Fprintln(stderr, "pwnixops: failed to write SBOM file")
			return exitEnvironment
		}
	}
	if *jsonOut {
		_, _ = stdout.Write(append(data, '\n'))
	} else {
		fmt.Fprintf(stdout, "sbom: go_modules=%d npm_deps=%d images=%d sha256=%s\n",
			len(sbom.GoModules), len(sbom.NPMDeps), len(sbom.Images), sbom.SHA256)
	}
	return exitOK
}

// runReleaseCheck implements the `release-check` subcommand: it evaluates the
// release gate and exits 0 when all non-skipped checks pass, 3 on gate failure,
// 2 on usage error. Checks it cannot honestly evaluate in-process are reported
// as skipped with a reason; they never fake a clean result.
func runReleaseCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("release-check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	version := fs.String("version", "", "release version string")
	commit := fs.String("commit", "", "release commit (short or full SHA)")
	scanReport := fs.String("scan-report", "", "path to a vulnerability scan report JSON")
	sbomPath := fs.String("sbom", "", "path to the SBOM JSON to verify")
	allowlistPath := fs.String("allowlist", "", "path to a JSON array of allowlist waivers")
	allowMissingScan := fs.Bool("allow-missing-scan", false, "accept a missing scan report (records operator acceptance)")
	jsonOut := fs.Bool("json", false, "emit sanitized JSON")
	if code, done := parseOpsFlags(fs, args, stdout, stderr); done {
		return code
	}

	allowlist, err := loadAllowlist(*allowlistPath)
	if err != nil {
		fmt.Fprintln(stderr, "pwnixops: failed to read allowlist file")
		return exitConfigError
	}

	cfg, err := loadConfigForMode("")
	if err != nil {
		fmt.Fprintf(stderr, "pwnixops: %s\n", safeConfigError(err))
		return exitEnvironment
	}

	rep, err := ops.CheckRelease(context.Background(), ops.ReleaseCheckOptions{
		Version:          *version,
		Commit:           *commit,
		DataDir:          cfg.DataDir,
		ScanReport:       *scanReport,
		SBOMPath:         *sbomPath,
		AllowMissingScan: *allowMissingScan,
		Allowlist:        allowlist,
		Now:              time.Now(),
	})
	if err != nil {
		fmt.Fprintln(stderr, "pwnixops: release-check failed")
		return exitEnvironment
	}

	if *jsonOut {
		if err := json.NewEncoder(stdout).Encode(rep); err != nil {
			fmt.Fprintln(stderr, "pwnixops: encode report")
			return exitEnvironment
		}
	} else {
		fmt.Fprintf(stdout, "release-check: ok=%t version=%q commit=%q sbom_sha256=%s\n",
			rep.OK, rep.Version, rep.Commit, rep.SBOMSHA256)
		for _, c := range rep.Checks {
			status := "ok"
			if c.Skipped {
				status = "skip"
			} else if !c.OK {
				status = "FAIL"
			}
			fmt.Fprintf(stdout, "  [%s] %s: %s\n", status, c.Name, c.Detail)
		}
	}
	if !rep.OK {
		return exitEnvironment
	}
	return exitOK
}

// manifestImageRefs returns the U6 pin manifest images as digest-pinned refs
// (name@sha256:..., falling back to name:tag when no digest is recorded).
func manifestImageRefs() []string {
	var refs []string
	for _, p := range hardening.DefaultPinManifest.Images {
		switch {
		case p.Digest != "":
			refs = append(refs, p.Name+"@"+p.Digest)
		case p.Tag != "":
			refs = append(refs, p.Name+":"+p.Tag)
		default:
			refs = append(refs, p.Name)
		}
	}
	return refs
}

func loadAllowlist(path string) ([]ops.AllowlistEntry, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var entries []ops.AllowlistEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, err
	}
	return entries, nil
}

// parseOpsFlags parses an ops subcommand flag set, treating flag.ErrHelp as a
// clean exit and rejecting unexpected positional arguments.
func parseOpsFlags(fs *flag.FlagSet, args []string, stdout, stderr io.Writer) (int, bool) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage(stdout)
			return exitOK, true
		}
		fmt.Fprintf(stderr, "pwnixops: invalid %s arguments\n", fs.Name())
		return exitConfigError, true
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "pwnixops: unexpected positional arguments")
		return exitConfigError, true
	}
	return exitOK, false
}
