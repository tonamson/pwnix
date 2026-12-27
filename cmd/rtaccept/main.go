package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"pwnix/internal/owasplab"
)

const usageText = `Usage: rtaccept [flags]

OWASP Top 10 Phase 2 acceptance runner. Reads the bearer token from a 0600
file, performs bounded API/harness/lab checks, and emits a redacted summary.

Flags:
  -api-url URL             rtd API base URL (e.g. http://rtd:8787)
  -token-file PATH         0600 file containing the operator auth token
  -data-dir PATH           data directory (for read-only/artifact checks)
  -out PATH                output directory for rtaccept-summary.json
  -app NAME                lab app filter (juice-shop|webgoat|wrongsecrets or service alias)
  -category ID             OWASP category filter A01..A10
  -phase NAME              health|tools|harness|lab|agent|report|runtime|capture|all
  -require-live            require live env; skipped required checks fail
  -include-target-evidence include authorized target evidence in opt-in exports/checks
  -screenshot-dir PATH     directory for live-stack screenshots
  -json                    emit machine-readable JSON summary
  -timeout DURATION        bounded phase timeout (default 60s)
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rtaccept", flag.ContinueOnError)
	fs.SetOutput(stderr)
	apiURL := fs.String("api-url", "", "rtd API base URL")
	tokenFile := fs.String("token-file", "", "0600 auth token file")
	dataDir := fs.String("data-dir", "", "data directory")
	outDir := fs.String("out", "", "output directory")
	app := fs.String("app", "", "lab app filter")
	category := fs.String("category", "", "OWASP category filter")
	phase := fs.String("phase", "health", "phase")
	requireLive := fs.Bool("require-live", false, "require live acceptance")
	includeTargetEvidence := fs.Bool("include-target-evidence", false, "include authorized target evidence")
	screenshotDir := fs.String("screenshot-dir", "", "screenshot directory")
	jsonOut := fs.Bool("json", false, "emit JSON summary")
	timeout := fs.Duration("timeout", 60*time.Second, "phase timeout")
	fs.Usage = func() { _, _ = io.WriteString(stderr, usageText); fs.PrintDefaults() }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *timeout <= 0 || *timeout > 90*time.Minute {
		fmt.Fprintln(stderr, "rtaccept: -timeout must be >0 and <=90m")
		return 2
	}
	phaseValue := strings.ToLower(strings.TrimSpace(*phase))
	if !validPhase(phaseValue) {
		fmt.Fprintln(stderr, "rtaccept: unsupported -phase")
		return 2
	}
	if appValue := strings.TrimSpace(*app); appValue != "" {
		if _, ok := owasplab.FindApp(appValue); !ok {
			fmt.Fprintln(stderr, "rtaccept: unknown -app")
			return 2
		}
	}
	if cat := strings.ToUpper(strings.TrimSpace(*category)); cat != "" {
		if _, ok := owasplab.FindCategory(cat); !ok {
			fmt.Fprintln(stderr, "rtaccept: unknown -category (valid A01..A10)")
			return 2
		}
	}
	client, err := NewClient(*apiURL, *tokenFile)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 2
	}
	r := &Runner{
		Client: client, DataDir: *dataDir, OutDir: *outDir,
		App: strings.TrimSpace(*app), Category: strings.ToUpper(strings.TrimSpace(*category)),
		Phase: phaseValue, RequireLive: *requireLive,
		IncludeTargetEvidence: *includeTargetEvidence, ScreenshotDir: *screenshotDir,
		Timeout: *timeout,
	}
	summary, err := r.Run(context.Background(), phaseValue)
	if err != nil {
		fmt.Fprintln(stderr, "rtaccept: run failed")
		return 1
	}
	if err := r.writeSummary(summary, *jsonOut, stdout); err != nil {
		fmt.Fprintln(stderr, "rtaccept: cannot write summary")
		return 1
	}
	if summary.Status != CheckPass {
		return 1
	}
	return 0
}
