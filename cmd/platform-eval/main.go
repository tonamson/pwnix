// Command platform-eval evaluates assigned-target effectiveness for the
// identity and kubernetes workstreams in fixture or env-gated assigned mode.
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

	"pwnix/internal/config"
	"pwnix/internal/domain"
	"pwnix/internal/platformeval"
	"pwnix/internal/platformtarget"
	"pwnix/internal/research"
	"pwnix/internal/store"
)

type fixtureServices struct{}

func (fixtureServices) RunIdentity(context.Context, platformeval.PlatformEvalRequest) ([]domain.ToolInvocation, error) {
	return []domain.ToolInvocation{{ID: "fixture-inv-1", ToolName: "identity_action", Status: domain.InvocationDone}}, nil
}

func (fixtureServices) RunKubernetes(context.Context, platformeval.PlatformEvalRequest) ([]domain.ToolInvocation, error) {
	return []domain.ToolInvocation{{ID: "fixture-inv-1", ToolName: "kubectl_action", Status: domain.InvocationDone}}, nil
}

func (fixtureServices) EvalMetrics(context.Context, platformeval.PlatformEvalRequest) (platformeval.PlatformEvalMetrics, error) {
	return platformeval.PlatformEvalMetrics{
		BenchmarkMetrics:    research.BenchmarkMetrics{Status: "pass", TimeToFindMS: 10},
		FindingsBySeverity:  map[string]int{"medium": 1},
		TechniquesExercised: 1,
		TechniquesCovered:   1,
		POCsAttempted:       1,
		POCsVerified:        1,
		CleanupVerified:     true,
	}, nil
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "platform-eval failed")
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("platform-eval", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var engagement, platform, mode, fixture, output string
	fs.StringVar(&engagement, "engagement", "", "")
	fs.StringVar(&platform, "platform", "", "")
	fs.StringVar(&mode, "mode", "", "")
	fs.StringVar(&fixture, "fixture", "", "")
	fs.StringVar(&output, "output", "", "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || strings.TrimSpace(engagement) == "" {
		return errors.New("--engagement is required")
	}
	if platform != "identity" && platform != "kubernetes" {
		return errors.New("--platform must be identity|kubernetes")
	}
	if mode != "fixture" && mode != "assigned" {
		return errors.New("--mode must be fixture|assigned")
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	st, err := store.Open(ctx, cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()
	runner := &platformeval.Runner{
		Targets:  &platformtarget.Service{Store: st},
		Services: fixtureServices{},
		Store:    st,
		Now:      time.Now,
	}
	res, err := runner.Run(ctx, platformeval.PlatformEvalRequest{
		EngagementID: engagement, Platform: platform, Fixture: fixture,
	}, mode)
	if err != nil {
		return err
	}
	if strings.TrimSpace(output) != "" {
		res.ReportPath = output
	}
	encoded, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	if strings.TrimSpace(output) != "" {
		return os.WriteFile(output, encoded, 0o600)
	}
	_, err = stdout.Write(encoded)
	return err
}
