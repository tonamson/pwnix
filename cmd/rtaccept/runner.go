package main

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"pwnix/internal/buildinfo"
	"pwnix/internal/owasplab"
)

const (
	CheckPass    = "pass"
	CheckFail    = "fail"
	CheckSkip    = "skip"
	CheckBlocked = "blocked"
)

type Check struct {
	Name      string   `json:"name"`
	Status    string   `json:"status"`
	Detail    string   `json:"detail"`
	Artifacts []string `json:"artifacts,omitempty"`
	Hashes    []string `json:"hashes,omitempty"`
}

// Summary is the bounded JSON summary emitted by rtaccept (no secrets or raw
// target evidence).
type Summary struct {
	Environment   string  `json:"environment"`
	Section       string  `json:"section,omitempty"`
	Phase         string  `json:"phase"`
	App           string  `json:"app,omitempty"`
	Category      string  `json:"category,omitempty"`
	Version       string  `json:"version"`
	Commit        string  `json:"commit"`
	NonAcceptance bool    `json:"non_acceptance,omitempty"`
	Checks        []Check `json:"checks"`
	Status        string  `json:"status"`
	GeneratedAt   string  `json:"generated_at"`
	OutDir        string  `json:"out_dir,omitempty"`
}

type Runner struct {
	Client                *Client
	DataDir               string
	OutDir                string
	App                   string
	Category              string
	Phase                 string
	RequireLive           bool
	IncludeTargetEvidence bool
	ScreenshotDir         string
	Now                   func() time.Time
	Timeout               time.Duration
	PollInterval          time.Duration
	PollTimeout           time.Duration
	engagementID          string
	runID                 string
}

func (r *Runner) now() time.Time {
	if r != nil && r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

func (r *Runner) timeout() time.Duration {
	if r != nil && r.Timeout > 0 {
		return r.Timeout
	}
	return 60 * time.Second
}

func (r *Runner) ctx(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithTimeout(ctx, r.timeout())
}

func (r *Runner) environment() string {
	if r == nil {
		return "unknown"
	}
	if r.RequireLive {
		return "live_acceptance"
	}
	return "unit_or_stack_check"
}

func fakeLLMEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("PWNIX_OWASP_LLM_FAKE"))) {
	case "1", "true", "yes":
		return true
	}
	return false
}

func (r *Runner) summary(checks []Check) Summary {
	info := buildinfo.Current()
	status := CheckPass
	for _, c := range checks {
		if c.Status == CheckFail || c.Status == CheckBlocked {
			status = CheckFail
			break
		}
		if c.Status == CheckSkip && status == CheckPass && r.RequireLive {
			status = CheckFail
		}
	}
	s := Summary{
		Environment: r.environment(), Phase: r.Phase, App: r.App, Category: r.Category,
		Version: info.Version, Commit: info.Commit, NonAcceptance: fakeLLMEnabled(),
		Checks: checks, Status: status, GeneratedAt: r.now().Format(time.RFC3339), OutDir: r.OutDir,
	}
	return s
}

func (r *Runner) Run(ctx context.Context, phase string) (Summary, error) {
	if phase == "" {
		phase = r.Phase
	}
	if phase == "" {
		phase = "health"
	}
	r.Phase = phase
	cctx, cancel := r.ctx(ctx)
	defer cancel()
	var checks []Check
	switch phase {
	case "health":
		checks = []Check{r.CheckHealth(cctx)}
	case "tools":
		checks = []Check{r.CheckToolCatalog(cctx, r.App)}
	case "harness":
		checks = []Check{r.CheckHarness(cctx)}
	case "lab":
		checks = []Check{r.CheckLabLifecycle(cctx)}
	case "agent":
		ev, err := r.RunEngagement(cctx, r.App, r.Category)
		if err != nil {
			checks = []Check{{Name: "engagement", Status: CheckFail, Detail: err.Error()}}
		} else {
			checks = append(checks, Check{Name: "engagement", Status: CheckPass, Detail: "lab engagement/scope/policy/run created"})
			checks = append(checks, r.CheckNegatives(cctx, ev)...)
		}
	case "runtime":
		ev := EngagementEvidence{EngagementID: r.outEngagementID(), RunID: r.outRunID(), App: r.App, Category: r.Category}
		checks = []Check{r.CheckSessionRuntime(cctx, ev), r.CheckScriptExecution(cctx, ev), r.CheckChainMapTool(cctx, ev)}
	case "capture":
		ev := EngagementEvidence{EngagementID: r.outEngagementID(), RunID: r.outRunID(), App: r.App, Category: r.Category}
		checks = []Check{r.CheckCapture(cctx, ev), r.CheckKnowledge(cctx, ev), r.CheckDatasets(cctx, ev)}
	case "report":
		checks = []Check{r.CheckReport(cctx, EngagementEvidence{EngagementID: r.outEngagementID(), RunID: r.outRunID()})}
	case "poc":
		checks = []Check{r.CheckPoC(cctx, EngagementEvidence{EngagementID: r.outEngagementID(), RunID: r.outRunID()})}
	case "all":
		base := []Check{
			r.CheckHealth(cctx), r.CheckToolCatalog(cctx, r.App), r.CheckHarness(cctx), r.CheckLabLifecycle(cctx),
		}
		ev, err := r.RunEngagement(cctx, r.App, r.Category)
		if err != nil {
			base = append(base, Check{Name: "engagement", Status: CheckFail, Detail: err.Error()})
		} else {
			base = append(base, Check{Name: "engagement", Status: CheckPass, Detail: "lab engagement/scope/policy/run created"})
			base = append(base, r.CheckNegatives(cctx, ev)...)
			base = append(base, r.CheckPoC(cctx, ev))
			base = append(base, r.CheckReport(cctx, ev))
			base = append(base, r.CheckCapture(cctx, ev), r.CheckKnowledge(cctx, ev), r.CheckDatasets(cctx, ev))
		}
		checks = base
	default:
		checks = []Check{{
			Name: "phase_" + phase, Status: CheckBlocked,
			Detail: "phase requires the full acceptance workflow implementation or live stack (phase=" + phase + ")",
		}}
	}
	if r.RequireLive && fakeLLMEnabled() {
		checks = append(checks, Check{Name: "acceptance_provider", Status: CheckFail, Detail: "non_acceptance: fake LLM run (PWNIX_OWASP_LLM_FAKE=1) cannot satisfy require-live acceptance"})
	}
	return r.summary(checks), nil
}

func (r *Runner) writeSummary(summary Summary, asJSON bool, out io.Writer) error {
	if out == nil {
		out = os.Stdout
	}
	if r.OutDir != "" {
		dir := filepath.Clean(r.OutDir)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		// Write a bounded summary artifact with no secrets.
		raw, err := json.MarshalIndent(summary, "", "  ")
		if err != nil {
			return err
		}
		raw = append(raw, '\n')
		if err := os.WriteFile(filepath.Join(dir, "rtaccept-summary.json"), raw, 0o600); err != nil {
			return err
		}
	}
	if asJSON {
		raw, err := json.Marshal(summary)
		if err != nil {
			return err
		}
		_, err = out.Write(append(raw, '\n'))
		return err
	}
	_, _ = out.Write([]byte("rtaccept: status=" + summary.Status + " phase=" + summary.Phase + "\n"))
	for _, c := range summary.Checks {
		_, _ = out.Write([]byte("  " + c.Name + ": " + c.Status + " - " + c.Detail + "\n"))
	}
	return nil
}

var expectedMatrix = owasplab.AcceptanceMatrixPlan()

func validPhase(phase string) bool {
	switch strings.TrimSpace(phase) {
	case "health", "harness", "tools", "lab", "agent", "report", "poc", "runtime", "capture", "all":
		return true
	}
	return false
}

func (r *Runner) outEngagementID() string {
	if r == nil {
		return ""
	}
	return r.engagementID
}

func (r *Runner) outRunID() string {
	if r == nil {
		return ""
	}
	return r.runID
}
