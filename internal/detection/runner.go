package detection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/assignedtarget"
	"pwnix/internal/domain"
	"pwnix/internal/playbooks"
	"pwnix/internal/policy"
	"pwnix/internal/report"
	"pwnix/internal/research"
	"pwnix/internal/store"
)

// AtomicRequest is one curated atomic execution request against the assigned
// target. The production adapter resolves the atomic from emulation.Catalog
// and runs it through the assigned target's WinRM/session without calling the
// lab-gated emulation.Runner.
type AtomicRequest struct {
	EngagementID string
	RunID        string
	TargetID     string
	TechniqueID  string
	Gated        bool
}

// AtomicOutcome is the bounded outcome of one atomic execution attempt.
type AtomicOutcome struct {
	Executed    bool
	SkipReason  string
	EvidenceRef string
}

// AtomicExecutor executes one curated atomic for coverage validation.
type AtomicExecutor interface {
	ExecuteTechnique(ctx context.Context, req AtomicRequest) (AtomicOutcome, error)
}

// KBSearch loads Sigma detection rules for a technique from the U2 KB.
type KBSearch interface {
	RulesForTechnique(ctx context.Context, techniqueID string) ([]Rule, error)
}

// RunRequest is one coverage validation request.
type RunRequest struct {
	EngagementID string
	RunID        string
	TargetID     string
	TechniqueIDs []string
	Sources      []string
	Gated        bool
	ApprovalID   string
	ApprovalHash string
}

// StepUpRequiredError reports that coverage validation requires an approved
// research_action approval; the pending approval was created server-side.
type StepUpRequiredError struct {
	ApprovalID   string
	ApprovalHash string
	Approval     *domain.Approval
}

func (e *StepUpRequiredError) Error() string {
	if e == nil {
		return "detection: approval required"
	}
	return fmt.Sprintf("detection: coverage validation approval required: %s", e.ApprovalID)
}

// Runner orchestrates assigned-target atomic execution, telemetry collection,
// bounded Sigma matching and coverage reporting.
type Runner struct {
	Store      *store.Store
	Artifacts  *artifacts.Store
	Targets    *assignedtarget.Resolver
	Atomics    AtomicExecutor
	Collector  *Collector
	KB         KBSearch
	ReportDeps report.Deps
	Approvals  *approval.Service
	Caps       *policy.CapTracker
	Now        func() time.Time
}

func (r *Runner) now() time.Time {
	if r != nil && r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

type coverageApprovalPayload struct {
	ApprovalClass string   `json:"approval_class"`
	EngagementID  string   `json:"engagement_id"`
	TargetID      string   `json:"target_id"`
	TechniqueIDs  []string `json:"technique_ids"`
	Sources       []string `json:"sources"`
	Gated         bool     `json:"gated"`
}

// Run executes coverage validation: resolve/pin target, require/consume
// single-use research_action approval, run curated atomics, collect bounded
// telemetry, load/matches Sigma rules, build report+Navigator artifacts and
// append a counts-only event.
func (r *Runner) Run(ctx context.Context, req RunRequest) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if r == nil || r.Store == nil || r.Artifacts == nil || r.Approvals == nil || r.Targets == nil {
		return Result{}, errors.New("detection: coverage runner is not configured")
	}
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	req.RunID = strings.TrimSpace(req.RunID)
	req.TargetID = strings.TrimSpace(req.TargetID)
	if req.EngagementID == "" || req.RunID == "" || req.TargetID == "" {
		return Result{}, errors.New("detection: engagement_id, run_id and target_id are required")
	}
	if len(req.TechniqueIDs) == 0 || len(req.TechniqueIDs) > 20 {
		return Result{}, errors.New("detection: technique_ids must contain between 1 and 20 entries")
	}
	techs := make([]string, 0, len(req.TechniqueIDs))
	seenTech := map[string]bool{}
	for _, raw := range req.TechniqueIDs {
		tech := strings.ToUpper(strings.TrimSpace(raw))
		if _, ok := playbooks.LookupTechnique(tech); !ok {
			return Result{}, fmt.Errorf("detection: unknown technique %q", raw)
		}
		if !seenTech[tech] {
			seenTech[tech] = true
			techs = append(techs, tech)
		}
	}
	if len(req.Sources) == 0 || len(req.Sources) > 7 {
		return Result{}, errors.New("detection: sources must contain between 1 and 7 entries")
	}
	sources := make([]string, 0, len(req.Sources))
	seenSrc := map[string]bool{}
	for _, raw := range req.Sources {
		src := strings.ToLower(strings.TrimSpace(raw))
		if !allowedTelemetrySources[src] {
			return Result{}, fmt.Errorf("detection: unsupported telemetry source %q", raw)
		}
		if !seenSrc[src] {
			seenSrc[src] = true
			sources = append(sources, src)
		}
	}

	resolved, err := r.Targets.Resolve(ctx, req.EngagementID, req.TargetID)
	if err != nil {
		return Result{}, err
	}
	if resolved.Target.ID == "" {
		return Result{}, assignedtarget.ErrTargetNotFound
	}

	payload := coverageApprovalPayload{
		ApprovalClass: "research", EngagementID: req.EngagementID, TargetID: req.TargetID,
		TechniqueIDs: techs, Sources: sources, Gated: req.Gated,
	}
	approvalHash, err := policy.CanonicalApprovalHash(string(domain.ApprovalKindResearchAction), payload)
	if err != nil {
		return Result{}, err
	}
	approvalID := strings.TrimSpace(req.ApprovalID)
	if approvalID == "" {
		raw, _ := json.Marshal(payload)
		created, err := r.Approvals.Request(ctx, approval.RequestInput{
			EngagementID: req.EngagementID, ApprovalKind: domain.ApprovalKindResearchAction,
			RunID: req.RunID, Description: "coverage_validate: run curated atomics and Sigma detection validation against assigned target",
			Risk: "high", ProposedActionJSON: string(raw), InvocationHash: approvalHash,
		})
		if err != nil {
			return Result{}, fmt.Errorf("detection: create approval: %w", err)
		}
		return Result{}, &StepUpRequiredError{ApprovalID: created.ID, ApprovalHash: approvalHash, Approval: created}
	}
	if supplied := strings.TrimSpace(req.ApprovalHash); supplied != "" && supplied != approvalHash {
		return Result{}, approval.ErrApprovalHashMismatch
	}
	apr, err := r.Store.GetApproval(ctx, approvalID)
	if err != nil {
		return Result{}, fmt.Errorf("%w: approval %q not found", approval.ErrApprovalInvalid, approvalID)
	}
	if apr.ApprovalKind != domain.ApprovalKindResearchAction {
		return Result{}, fmt.Errorf("%w: approval kind %q", approval.ErrApprovalInvalid, apr.ApprovalKind)
	}
	if apr.EngagementID != "" && apr.EngagementID != req.EngagementID {
		return Result{}, fmt.Errorf("%w: approval belongs to another engagement", approval.ErrApprovalInvalid)
	}
	if apr.InvocationHash != approvalHash {
		return Result{}, approval.ErrApprovalHashMismatch
	}
	if apr.Status != domain.ApprovalApproved {
		return Result{}, fmt.Errorf("%w: approval %q is %s", approval.ErrApprovalInvalid, approvalID, apr.Status)
	}
	now := r.now()
	if !now.Before(apr.ExpiresAt) {
		return Result{}, fmt.Errorf("%w: approval %q expired", approval.ErrApprovalExpired, approvalID)
	}
	consumed, err := r.Approvals.Consume(ctx, apr.ID, approvalHash, "tool", "coverage_validate:"+req.RunID)
	if err != nil {
		return Result{}, fmt.Errorf("detection: consume approval: %w", err)
	}
	if r.Caps != nil {
		if err := r.Caps.IncrementAndCheck(ctx, req.EngagementID, req.RunID, domain.CapMetricActions, 1); err != nil {
			return Result{}, fmt.Errorf("detection: caps: %w", err)
		}
	}

	// Collect telemetry once; unavailable telemetry marks all techniques
	// not_executed (never fake detection).
	var (
		batch       Batch
		collectErr  error
		telemetryOK bool
	)
	if r.Collector != nil {
		batch, collectErr = r.Collector.Collect(ctx, CollectRequest{
			EngagementID: req.EngagementID, RunID: req.RunID, TargetID: req.TargetID,
			Sources: sources, MaxBytes: DefaultTelemetryMaxBytes,
		})
		telemetryOK = collectErr == nil
	} else {
		collectErr = errors.New("telemetry collector is not configured")
	}

	executed := make([]ExecutedTechnique, 0, len(techs))
	rulesByID := map[string]Rule{}
	allRules := make([]Rule, 0)
	matches := map[string][]Match{}
	matcher := &Matcher{}
	kbRulesErr := false
	for _, techID := range techs {
		tactic := ""
		if t, ok := playbooks.LookupTechnique(techID); ok {
			tactic = t.Tactic
		}
		et := ExecutedTechnique{TechniqueID: techID, Tactic: tactic, TelemetrySources: sources}
		if !telemetryOK {
			et.Executed = false
			et.SkipReason = "telemetry_unavailable"
			if collectErr != nil {
				et.SkipReason = "telemetry_unavailable: " + truncateReason(collectErr.Error())
			}
			executed = append(executed, et)
			continue
		}
		if r.Atomics == nil {
			et.Executed = false
			et.SkipReason = "atomic_executor_unavailable"
			executed = append(executed, et)
			continue
		}
		outcome, execErr := r.Atomics.ExecuteTechnique(ctx, AtomicRequest{
			EngagementID: req.EngagementID, RunID: req.RunID, TargetID: req.TargetID,
			TechniqueID: techID, Gated: req.Gated,
		})
		if execErr != nil || !outcome.Executed {
			et.Executed = false
			if outcome.SkipReason != "" {
				et.SkipReason = outcome.SkipReason
			} else if execErr != nil {
				et.SkipReason = "atomic_unavailable: " + truncateReason(execErr.Error())
			} else {
				et.SkipReason = "not_executed"
			}
			executed = append(executed, et)
			continue
		}
		et.Executed = true
		executed = append(executed, et)

		if r.KB == nil {
			continue
		}
		rules, err := r.KB.RulesForTechnique(ctx, techID)
		if err != nil {
			kbRulesErr = true
			continue
		}
		for _, rule := range rules {
			if _, exists := rulesByID[rule.ID]; exists {
				continue
			}
			rulesByID[rule.ID] = rule
			allRules = append(allRules, rule)
			ms, merr := matcher.Match(rule, batch.Events)
			if merr != nil {
				continue // unsupported rules remain unsupported in coverage
			}
			if len(ms) > 0 {
				matches[rule.ID] = ms
			}
		}
	}
	result := Result{
		Report:  BuildCoverageReport(executed, allRules, matches),
		Metrics: Metrics{},
	}
	result.Report.GeneratedAt = now
	result.Report.EngagementID = req.EngagementID
	result.Report.RunID = req.RunID
	base := research.BenchmarkMetrics{Fixture: "m9_coverage", Gated: req.Gated, Status: "ok"}
	if collectErr != nil {
		base.Status = "skip"
		base.SkipReason = truncateReason(collectErr.Error())
	}
	if kbRulesErr {
		base.Status = "partial"
		base.SkipReason = "kb_rule_load_failed"
	}
	result.Metrics = ComputeMetrics(result.Report, allRules, matches, base)

	reportBytes, err := json.Marshal(result.Report)
	if err != nil {
		return Result{}, err
	}
	reportArt, err := r.Artifacts.Put(ctx, req.RunID, "coverage_validate:report", domain.ArtifactGenerated, "application/json", reportBytes)
	if err != nil {
		return Result{}, fmt.Errorf("detection: store coverage report: %w", err)
	}
	result.ReportArtifactID = reportArt.ID
	navigator, err := BuildCoverageNavigator(result.Report)
	if err != nil {
		return Result{}, fmt.Errorf("detection: build navigator: %w", err)
	}
	navArt, err := r.Artifacts.Put(ctx, req.RunID, "coverage_validate:navigator", domain.ArtifactGenerated, "application/json", navigator)
	if err != nil {
		return Result{}, fmt.Errorf("detection: store navigator: %w", err)
	}
	result.NavigatorArtifactID = navArt.ID

	eventPayload, _ := json.Marshal(map[string]any{
		"engagement_id": req.EngagementID, "target_id": req.TargetID,
		"techniques": result.Report.Summary.TotalTechniques,
		"detected":   result.Report.Summary.Detected, "missed": result.Report.Summary.Missed,
		"no_rule": result.Report.Summary.NoRule, "not_executed": result.Report.Summary.NotExecuted,
		"unsupported_rule":      result.Report.Summary.UnsupportedRule,
		"report_artifact_id":    result.ReportArtifactID,
		"navigator_artifact_id": result.NavigatorArtifactID,
		"approval_id":           consumed.ID,
	})
	runIDCopy := req.RunID
	if _, err := r.Store.AppendEvent(ctx, domain.Event{
		RunID: &runIDCopy, Ts: now, Kind: "coverage_validation_completed",
		ActorType: domain.EventActorTool, ActorID: "coverage_validate", PayloadJSON: string(eventPayload),
	}); err != nil {
		return Result{}, fmt.Errorf("detection: append coverage event: %w", err)
	}
	return result, nil
}

func truncateReason(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 240 {
		return s[:240]
	}
	return s
}
