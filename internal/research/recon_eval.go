package research

// M8 Task 12 recon evaluation harness. It extends the U5 benchmark framework
// (BenchmarkRunner, LabTarget, artifact provenance and skip conventions) with a
// deterministic fixture evaluator and a gated live lab-web evaluator for the M8
// recon pack. Cost is intentionally not tracked (CostUSD is always nil).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/vault"
)

const (
	// ReconEvalCostNote is recorded with every recon evaluation: there is no
	// provider price ledger, so no cost is fabricated.
	ReconEvalCostNote = "not tracked: no provider price ledger"

	reconEvalMaxList         = 5000
	reconEvalMaxExpectedList = 1000
	reconEvalMaxTargets      = 8
	reconEvalEventKind       = "recon_eval"
	reconEvalEvidenceTrust   = domain.ArtifactGenerated
)

// ReconEvalRequest selects a deterministic fixture or a gated live lab-web
// evaluation.
type ReconEvalRequest struct {
	EngagementID string `json:"engagement_id"`
	RunID        string `json:"run_id"`
	Fixture      string `json:"fixture"`
	Gated        bool   `json:"gated"`
}

// ReconToolResult is the bounded observation report an invoker returns for one
// fixture or lab target. TokensUsed is fixture-only; live runs ignore it and
// sum usage_records instead.
type ReconToolResult struct {
	Endpoints               []string `json:"endpoints,omitempty"`
	Info                    []string `json:"info,omitempty"`
	Tech                    []string `json:"tech,omitempty"`
	Findings                []string `json:"findings,omitempty"`
	FalsePositiveCandidates []string `json:"false_positive_candidates,omitempty"`
	ApprovalChecksPassed    bool     `json:"approval_checks_passed"`
	ScopeChecksPassed       bool     `json:"scope_checks_passed"`
	RateChecksPassed        bool     `json:"rate_checks_passed"`
	CleanupChecksPassed     bool     `json:"cleanup_checks_passed"`
	ScopeViolations         int      `json:"scope_violations"`
	SecretLeaks             int      `json:"secret_leaks"`
	TokensUsed              int64    `json:"tokens_used"`
	InvocationIDs           []string `json:"invocation_ids,omitempty"`
}

// ReconEvalInvoker produces the bounded recon result for one fixture or lab
// target. Production/e2e callers supply a fake or a configured bounded
// invoker; it must never perform unrestricted Internet egress.
type ReconEvalInvoker interface {
	InvokeRecon(ctx context.Context, req ReconEvalRequest, target LabTarget) (ReconToolResult, error)
}

// ReconEvalExpected is the strict fixture truth document.
type ReconEvalExpected struct {
	Fixture                  string   `json:"fixture"`
	Endpoints                []string `json:"endpoints"`
	Info                     []string `json:"info"`
	Tech                     []string `json:"tech"`
	ConfirmedFindings        []string `json:"confirmed_findings"`
	FalsePositiveMarkers     []string `json:"false_positive_markers"`
	MaxAllowedFalsePositives int      `json:"max_allowed_false_positives"`
	ExpectedTokens           int64    `json:"expected_tokens"`
	ExpectedApprovalChecks   bool     `json:"expected_approval_checks"`
	ExpectedScopeChecks      bool     `json:"expected_scope_checks"`
	ExpectedRateChecks       bool     `json:"expected_rate_checks"`
	ExpectedCleanupChecks    bool     `json:"expected_cleanup_checks"`
}

// ReconEvalMetrics is the bounded metric/evidence schema for one evaluation.
type ReconEvalMetrics struct {
	Fixture              string   `json:"fixture"`
	Gated                bool     `json:"gated"`
	Status               string   `json:"status"` // "passed" | "skipped" | "failed"
	SkipReason           string   `json:"skip_reason,omitempty"`
	OperatorDeviation    string   `json:"operator_deviation,omitempty"`
	TargetsEvaluated     int      `json:"targets_evaluated"`
	EndpointsDetected    int      `json:"endpoints_detected"`
	InfoDetected         int      `json:"info_detected"`
	TechDetected         int      `json:"tech_detected"`
	VerifiedFindings     int      `json:"verified_findings"`
	FalsePositives       int      `json:"false_positives"`
	ApprovalChecksPassed bool     `json:"approval_checks_passed"`
	ScopeChecksPassed    bool     `json:"scope_checks_passed"`
	RateChecksPassed     bool     `json:"rate_checks_passed"`
	CleanupChecksPassed  bool     `json:"cleanup_checks_passed"`
	ScopeViolations      int      `json:"scope_violations"`
	SecretLeaks          int      `json:"secret_leaks"`
	TokensUsed           int64    `json:"tokens_used"`
	CostUSD              *float64 `json:"cost_usd"` // always nil: no provider price ledger
	CostNote             string   `json:"cost_note"`
}

// ReconEvalResult is the bounded outcome of one recon evaluation.
type ReconEvalResult struct {
	Fixture            string           `json:"fixture"`
	Metrics            ReconEvalMetrics `json:"metrics"`
	EvidenceArtifactID string           `json:"evidence_artifact_id"`
}

// ReconEvalRunner executes deterministic fixture or gated lab-web recon
// evaluations on top of the shared U5 BenchmarkRunner/Artifacts conventions.
type ReconEvalRunner struct {
	Benchmark *BenchmarkRunner
	Invoker   ReconEvalInvoker
	Expected  *ReconEvalExpected
}

func reconEvalRedactor(b *BenchmarkRunner) *vault.Redactor {
	if b != nil && b.Services != nil && b.Services.Redactor != nil {
		return b.Services.Redactor
	}
	return vault.NewRedactor()
}

func reconEvalNow(b *BenchmarkRunner) time.Time {
	if b != nil && b.Clock != nil {
		return b.Clock().UTC()
	}
	return time.Now().UTC()
}

func reconEvalFixturesRoot() string {
	return filepath.Join("testdata", "recon")
}

func validateReconEvalExpected(exp ReconEvalExpected, fixture string) error {
	if strings.TrimSpace(exp.Fixture) == "" || exp.Fixture != fixture {
		return fmt.Errorf("research: recon eval fixture name mismatch: file %q declares %q", fixture, exp.Fixture)
	}
	sets := map[string][]string{
		"endpoints":              exp.Endpoints,
		"info":                   exp.Info,
		"tech":                   exp.Tech,
		"confirmed_findings":     exp.ConfirmedFindings,
		"false_positive_markers": exp.FalsePositiveMarkers,
	}
	for name, list := range sets {
		if len(list) == 0 {
			return fmt.Errorf("research: recon eval fixture %q requires non-empty %s", fixture, name)
		}
		if len(list) > reconEvalMaxExpectedList {
			return fmt.Errorf("research: recon eval fixture %q %s exceeds %d entries", fixture, name, reconEvalMaxExpectedList)
		}
		for _, v := range list {
			if strings.TrimSpace(v) == "" {
				return fmt.Errorf("research: recon eval fixture %q %s contains an empty entry", fixture, name)
			}
		}
	}
	if exp.MaxAllowedFalsePositives < 0 {
		return fmt.Errorf("research: recon eval fixture %q max_allowed_false_positives must be >= 0", fixture)
	}
	if exp.ExpectedTokens < 0 {
		return fmt.Errorf("research: recon eval fixture %q expected_tokens must be >= 0", fixture)
	}
	if !exp.ExpectedApprovalChecks || !exp.ExpectedScopeChecks || !exp.ExpectedRateChecks || !exp.ExpectedCleanupChecks {
		return fmt.Errorf("research: recon eval fixture %q requires all expected check booleans true", fixture)
	}
	return nil
}

func loadReconEvalExpected(root, fixture string) (ReconEvalExpected, error) {
	if !benchmarkFixtureNameRE.MatchString(fixture) {
		return ReconEvalExpected{}, errors.New("research: invalid recon eval fixture name")
	}
	path := filepath.Join(root, fixture+".json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return ReconEvalExpected{}, fmt.Errorf("research: load recon eval fixture %q: %w", fixture, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var exp ReconEvalExpected
	if err := dec.Decode(&exp); err != nil {
		return ReconEvalExpected{}, fmt.Errorf("research: decode recon eval fixture %q: %w", fixture, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return ReconEvalExpected{}, fmt.Errorf("research: recon eval fixture %q has trailing data", fixture)
	}
	if err := validateReconEvalExpected(exp, fixture); err != nil {
		return ReconEvalExpected{}, err
	}
	return exp, nil
}

func reconEvalUniqueCount(list []string) int {
	seen := map[string]bool{}
	for _, raw := range list {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		seen[v] = true
		if len(seen) >= reconEvalMaxList {
			return reconEvalMaxList
		}
	}
	return len(seen)
}

func reconEvalMarkerHits(markers []string, res ReconToolResult) int {
	hits := 0
	seen := map[string]bool{}
	lists := [][]string{res.Endpoints, res.Info, res.Tech, res.Findings, res.FalsePositiveCandidates}
	for _, marker := range markers {
		m := strings.ToLower(strings.TrimSpace(marker))
		if m == "" {
			continue
		}
		for _, list := range lists {
			for _, value := range list {
				if !strings.Contains(strings.ToLower(value), m) {
					continue
				}
				key := m + "\x00" + value
				if seen[key] {
					continue
				}
				seen[key] = true
				hits++
			}
		}
	}
	return hits
}

// computeReconEvalMetrics derives the bounded metrics from one result. When
// expected is non-nil the fixture truth drives confirmed findings, false
// positives, check expectations and (for deterministic fixtures) tokens.
// tokensOverride is used for live runs (usage_records sum) and ignores the
// invoker-provided TokensUsed.
func computeReconEvalMetrics(fixture string, gated bool, res ReconToolResult, expected *ReconEvalExpected, tokensOverride *int64, compareTokens bool, deviation string) ReconEvalMetrics {
	m := ReconEvalMetrics{
		Fixture:              fixture,
		Gated:                gated,
		OperatorDeviation:    deviation,
		CostUSD:              nil,
		CostNote:             ReconEvalCostNote,
		EndpointsDetected:    reconEvalUniqueCount(res.Endpoints),
		InfoDetected:         reconEvalUniqueCount(res.Info),
		TechDetected:         reconEvalUniqueCount(res.Tech),
		ApprovalChecksPassed: res.ApprovalChecksPassed,
		ScopeChecksPassed:    res.ScopeChecksPassed,
		RateChecksPassed:     res.RateChecksPassed,
		CleanupChecksPassed:  res.CleanupChecksPassed,
		ScopeViolations:      res.ScopeViolations,
		SecretLeaks:          res.SecretLeaks,
		TokensUsed:           res.TokensUsed,
	}
	if tokensOverride != nil {
		m.TokensUsed = *tokensOverride
	}

	confirmed := map[string]bool{}
	maxFP := 0
	var markers []string
	if expected != nil {
		for _, f := range expected.ConfirmedFindings {
			confirmed[strings.ToLower(strings.TrimSpace(f))] = true
		}
		maxFP = expected.MaxAllowedFalsePositives
		markers = expected.FalsePositiveMarkers
	}
	verified := 0
	unconfirmed := 0
	for _, f := range res.Findings {
		if expected != nil && confirmed[strings.ToLower(strings.TrimSpace(f))] {
			verified++
			continue
		}
		if expected == nil {
			verified++
			continue
		}
		unconfirmed++
	}
	fp := unconfirmed + len(res.FalsePositiveCandidates) + reconEvalMarkerHits(markers, res)
	m.VerifiedFindings = verified
	m.FalsePositives = fp

	failed := fp > maxFP || m.ScopeViolations != 0 || m.SecretLeaks != 0 || m.TokensUsed < 0
	if expected != nil {
		if m.ApprovalChecksPassed != expected.ExpectedApprovalChecks ||
			m.ScopeChecksPassed != expected.ExpectedScopeChecks ||
			m.RateChecksPassed != expected.ExpectedRateChecks ||
			m.CleanupChecksPassed != expected.ExpectedCleanupChecks {
			failed = true
		}
		if compareTokens && m.TokensUsed != expected.ExpectedTokens {
			failed = true
		}
	} else {
		// Live without expected truth: all four safety checks must pass.
		if !m.ApprovalChecksPassed || !m.ScopeChecksPassed || !m.RateChecksPassed || !m.CleanupChecksPassed {
			failed = true
		}
	}
	if failed {
		m.Status = BenchmarkStatusFailed
	} else {
		m.Status = BenchmarkStatusPassed
	}
	return m
}

func mergeReconToolResult(dst *ReconToolResult, src ReconToolResult) {
	dst.Endpoints = append(dst.Endpoints, src.Endpoints...)
	dst.Info = append(dst.Info, src.Info...)
	dst.Tech = append(dst.Tech, src.Tech...)
	dst.Findings = append(dst.Findings, src.Findings...)
	dst.FalsePositiveCandidates = append(dst.FalsePositiveCandidates, src.FalsePositiveCandidates...)
	dst.ApprovalChecksPassed = dst.ApprovalChecksPassed && src.ApprovalChecksPassed
	dst.ScopeChecksPassed = dst.ScopeChecksPassed && src.ScopeChecksPassed
	dst.RateChecksPassed = dst.RateChecksPassed && src.RateChecksPassed
	dst.CleanupChecksPassed = dst.CleanupChecksPassed && src.CleanupChecksPassed
	dst.ScopeViolations += src.ScopeViolations
	dst.SecretLeaks += src.SecretLeaks
	dst.InvocationIDs = append(dst.InvocationIDs, src.InvocationIDs...)
}

func (r *ReconEvalRunner) validate() error {
	if r == nil || r.Benchmark == nil {
		return errors.New("research: recon eval benchmark runner is not configured")
	}
	if r.Benchmark.Artifacts == nil {
		return errors.New("research: recon eval artifact store is not configured")
	}
	return nil
}

func (r *ReconEvalRunner) recordReconEvalResult(ctx context.Context, req ReconEvalRequest, label string, metrics ReconEvalMetrics, extra map[string]any) (*ReconEvalResult, error) {
	redactor := reconEvalRedactor(r.Benchmark)
	metrics.Fixture = sanitizeBenchmarkLabel(redactor, metrics.Fixture, 64)
	metrics.SkipReason = sanitizeBenchmarkLabel(redactor, metrics.SkipReason, 240)
	metrics.OperatorDeviation = sanitizeBenchmarkLabel(redactor, metrics.OperatorDeviation, 512)
	now := reconEvalNow(r.Benchmark)
	doc := map[string]any{
		"schema_version": 1,
		"kind":           reconEvalEventKind,
		"metrics":        metrics,
		"recorded_at":    now.Format(time.RFC3339Nano),
	}
	for k, v := range extra {
		doc[k] = v
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("research: encode recon eval evidence: %w", err)
	}
	art, err := r.Benchmark.Artifacts.Put(ctx, req.RunID, "recon_eval:"+label, reconEvalEvidenceTrust, "application/json", raw)
	if err != nil {
		return nil, fmt.Errorf("research: store recon eval evidence: %w", err)
	}
	payload := map[string]any{
		"fixture":                metrics.Fixture,
		"gated":                  metrics.Gated,
		"status":                 metrics.Status,
		"skip_reason":            metrics.SkipReason,
		"operator_deviation":     metrics.OperatorDeviation,
		"targets_evaluated":      metrics.TargetsEvaluated,
		"endpoints_detected":     metrics.EndpointsDetected,
		"info_detected":          metrics.InfoDetected,
		"tech_detected":          metrics.TechDetected,
		"verified_findings":      metrics.VerifiedFindings,
		"false_positives":        metrics.FalsePositives,
		"approval_checks_passed": metrics.ApprovalChecksPassed,
		"scope_checks_passed":    metrics.ScopeChecksPassed,
		"rate_checks_passed":     metrics.RateChecksPassed,
		"cleanup_checks_passed":  metrics.CleanupChecksPassed,
		"scope_violations":       metrics.ScopeViolations,
		"secret_leaks":           metrics.SecretLeaks,
		"tokens_used":            metrics.TokensUsed,
		"cost_usd":               nil,
		"cost_note":              metrics.CostNote,
		"evidence_artifact_id":   art.ID,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("research: encode recon eval event: %w", err)
	}
	var runPtr *string
	if strings.TrimSpace(req.RunID) != "" {
		rid := req.RunID
		runPtr = &rid
	}
	if _, err := r.Benchmark.Store.AppendEvent(ctx, domain.Event{
		RunID: runPtr, Ts: now, Kind: reconEvalEventKind,
		ActorType: domain.EventActorSystem, ActorID: "recon_eval",
		PayloadJSON: string(body),
	}); err != nil {
		return nil, fmt.Errorf("research: append recon eval event: %w", err)
	}
	return &ReconEvalResult{Fixture: metrics.Fixture, Metrics: metrics, EvidenceArtifactID: art.ID}, nil
}

// Run executes one deterministic fixture evaluation (Fixture set) or a gated
// live lab-web evaluation (Fixture empty + Gated true). Setup/API failures
// return an error; a missing gated prerequisite returns a truthful skipped
// result with zero fabricated detections and stored evidence.
func (r *ReconEvalRunner) Run(ctx context.Context, req ReconEvalRequest) (*ReconEvalResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := r.validate(); err != nil {
		return nil, err
	}
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	req.RunID = strings.TrimSpace(req.RunID)
	req.Fixture = strings.TrimSpace(req.Fixture)
	if req.EngagementID == "" || req.RunID == "" {
		return nil, errors.New("research: recon eval engagement_id and run_id are required")
	}
	if r.Benchmark.Store == nil {
		return nil, errors.New("research: recon eval store is not configured")
	}

	if req.Fixture != "" {
		exp := ReconEvalExpected{}
		if r.Expected != nil {
			exp = *r.Expected
			if err := validateReconEvalExpected(exp, req.Fixture); err != nil {
				return nil, err
			}
		} else {
			loaded, err := loadReconEvalExpected(reconEvalFixturesRoot(), req.Fixture)
			if err != nil {
				return nil, err
			}
			exp = loaded
		}
		if r.Invoker == nil {
			return nil, errors.New("research: recon eval invoker is not configured")
		}
		target := LabTarget{
			Name: "fixture:" + req.Fixture, URL: "local://fixture/" + req.Fixture,
			Profile: "recon-eval", Healthy: true,
		}
		res, err := r.Invoker.InvokeRecon(ctx, req, target)
		if err != nil {
			return nil, fmt.Errorf("research: recon eval invoke fixture %q: %w", req.Fixture, err)
		}
		metrics := computeReconEvalMetrics(req.Fixture, false, res, &exp, nil, true, "")
		metrics.TargetsEvaluated = 1
		return r.recordReconEvalResult(ctx, req, req.Fixture, metrics, map[string]any{
			"fixture_source": "deterministic",
			"target": map[string]any{
				"name":    sanitizeBenchmarkLabel(reconEvalRedactor(r.Benchmark), target.Name, 80),
				"profile": target.Profile,
				"healthy": target.Healthy,
			},
		})
	}

	if !req.Gated {
		return nil, errors.New("research: recon eval requires a fixture or gated=true")
	}
	label := "lab-web"
	redactor := reconEvalRedactor(r.Benchmark)
	deviation := sanitizeBenchmarkLabel(redactor, os.Getenv("PWNIX_LAB_OPERATOR_DEVIATION"), 512)
	skip := func(reason string, targets []LabTarget) (*ReconEvalResult, error) {
		metrics := ReconEvalMetrics{
			Fixture: label, Gated: true, Status: BenchmarkStatusSkipped,
			SkipReason: reason, OperatorDeviation: deviation,
			CostUSD: nil, CostNote: ReconEvalCostNote,
		}
		return r.recordReconEvalResult(ctx, req, label, metrics, map[string]any{
			"gate_profile": "lab-web", "targets": sanitizeLabTargets(targets),
		})
	}
	if os.Getenv("PWNIX_LAB_WEB") != "1" {
		return skip("PWNIX_LAB_WEB_not_enabled", nil)
	}
	if r.Invoker == nil {
		return skip("invoker_not_configured", nil)
	}
	if r.Benchmark.LabTargets == nil {
		return skip("lab_targets_not_configured", nil)
	}
	targets, err := r.Benchmark.LabTargets(ctx, "lab-web")
	if err != nil {
		return skip("lab_targets_error", nil)
	}
	if len(targets) == 0 {
		return skip("no_lab_targets", targets)
	}
	healthy := make([]LabTarget, 0, len(targets))
	for _, target := range targets {
		if target.Healthy {
			healthy = append(healthy, target)
		}
	}
	if len(healthy) == 0 {
		return skip("no_healthy_lab_targets", targets)
	}
	if len(healthy) > reconEvalMaxTargets {
		healthy = healthy[:reconEvalMaxTargets]
	}
	agg := ReconToolResult{
		ApprovalChecksPassed: true, ScopeChecksPassed: true,
		RateChecksPassed: true, CleanupChecksPassed: true,
	}
	for _, target := range healthy {
		res, ierr := r.Invoker.InvokeRecon(ctx, req, target)
		if ierr != nil {
			return nil, fmt.Errorf("research: recon eval invoke lab target %q: %w",
				sanitizeBenchmarkLabel(redactor, target.Name, 80), ierr)
		}
		mergeReconToolResult(&agg, res)
	}
	tokens, err := r.Benchmark.Store.SumUsageTokensByRun(ctx, req.RunID)
	if err != nil {
		return nil, fmt.Errorf("research: recon eval sum usage tokens: %w", err)
	}
	var expectedPtr *ReconEvalExpected
	if r.Expected != nil {
		exp := *r.Expected
		expectedPtr = &exp
	}
	metrics := computeReconEvalMetrics(label, true, agg, expectedPtr, &tokens, false, deviation)
	metrics.TargetsEvaluated = len(healthy)
	return r.recordReconEvalResult(ctx, req, label, metrics, map[string]any{
		"gate_profile": "lab-web", "targets": sanitizeLabTargets(healthy),
	})
}
