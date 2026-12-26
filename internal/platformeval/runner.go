package platformeval

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/platformtarget"
	"pwnix/internal/research"
	"pwnix/internal/store"
)

type Runner struct {
	Bench        *research.BenchmarkRunner
	Targets      *platformtarget.Service
	Services     EvalServices
	Store        *store.Store
	FixturesRoot string
	Now          func() time.Time
}

func (r *Runner) now() time.Time {
	if r != nil && r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

func (r *Runner) store() *store.Store {
	if r.Store != nil {
		return r.Store
	}
	if r.Bench != nil {
		return r.Bench.Store
	}
	return nil
}

func (r *Runner) Run(ctx context.Context, req PlatformEvalRequest, mode string) (PlatformEvalResult, error) {
	var res PlatformEvalResult
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	req.Platform = strings.TrimSpace(req.Platform)
	if req.EngagementID == "" || (req.Platform != "identity" && req.Platform != "kubernetes") {
		return res, ErrInvalidRequest
	}
	if mode != "fixture" && mode != "assigned" {
		return res, ErrInvalidMode
	}
	if r == nil || r.Targets == nil {
		return res, fmt.Errorf("%w: target service not configured", ErrTargetRequired)
	}
	// Always resolve the active assigned target row first; never synthesize one.
	target, err := r.Targets.RequireActive(ctx, req.EngagementID, req.Platform)
	if err != nil {
		return res, fmt.Errorf("%w: %v", ErrTargetRequired, err)
	}
	res.Gated = mode == "assigned"

	if mode == "assigned" {
		if reason, ok := assignedEnvSkipReason(req.Platform); !ok {
			res.Status = "skip"
			res.SkipReason = reason
			res.Metrics.Status = "skip"
			res.Metrics.SkipReason = reason
			return res, nil
		}
		if mismatch := assignedEnvMismatch(req.Platform, target); mismatch != "" {
			res.Status = "fail"
			res.OperatorDeviation = mismatch
			res.Metrics.Status = "fail"
			return res, nil
		}
	}
	if r.Services == nil {
		return res, errors.New("platformeval: eval services not configured")
	}
	start := r.now()
	var invocations []domain.ToolInvocation
	switch req.Platform {
	case "identity":
		invocations, err = r.Services.RunIdentity(ctx, req)
	case "kubernetes":
		invocations, err = r.Services.RunKubernetes(ctx, req)
	}
	elapsedMS := r.now().Sub(start).Milliseconds()
	if err != nil {
		res.Status = "fail"
		res.Metrics.Status = "fail"
		res.OperatorDeviation = "execution_failed"
		return res, err
	}

	metrics := PlatformEvalMetrics{}
	if provider, ok := r.Services.(MetricsProvider); ok {
		if supplied, merr := provider.EvalMetrics(ctx, req); merr == nil {
			metrics = supplied
		} else {
			return res, merr
		}
	}
	// TokensUsed is always derived from returned invocation RunIDs and the
	// store's usage ledger; caller/provider supplied values are ignored.
	metrics.TokensUsed = 0
	runIDs := distinctRunIDs(invocations)
	st := r.store()
	if len(runIDs) > 0 && st == nil {
		return res, errors.New("platformeval: store is required to sum usage tokens")
	}
	for _, runID := range runIDs {
		tokens, terr := st.SumUsageTokensByRun(ctx, runID)
		if terr != nil {
			return res, terr
		}
		metrics.TokensUsed += tokens
	}
	metrics.Fixture = req.Fixture
	metrics.Gated = res.Gated
	if metrics.TimeToFindMS == 0 && elapsedMS > 0 {
		metrics.TimeToFindMS = elapsedMS
	}
	if req.MaxRunMS > 0 && elapsedMS > int64(req.MaxRunMS) {
		res.Status = "fail"
		res.OperatorDeviation = "max_run_ms_exceeded"
	}
	if metrics.POCsAttempted > 0 {
		metrics.POCSuccessPct = float64(metrics.POCsVerified) / float64(metrics.POCsAttempted) * 100
	}
	res.Metrics = metrics
	res.Status = "pass"
	res.Metrics.Status = "pass"

	if req.Fixture != "" {
		exp, eerr := LoadExpected(req.Fixture)
		if eerr != nil {
			return res, eerr
		}
		if exp.Platform != req.Platform {
			res.Status = "fail"
			res.OperatorDeviation = "fixture_platform_mismatch"
		} else if reason := evaluateExpected(exp, metrics); reason != "" {
			res.Status = "fail"
			res.OperatorDeviation = reason
		}
	}
	if metrics.ScopeViolations > 0 || metrics.SecretLeaks > 0 {
		res.Status = "fail"
		res.OperatorDeviation = "scope_or_secret_violation"
	}
	res.Metrics.Status = res.Status
	return res, nil
}

func distinctRunIDs(inv []domain.ToolInvocation) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, it := range inv {
		if id := strings.TrimSpace(it.RunID); id != "" && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

func assignedEnvSkipReason(platform string) (string, bool) {
	if platform == "identity" {
		if strings.TrimSpace(os.Getenv("PWNIX_ASSIGNED_SAAS_LIVE")) != "1" {
			return "assigned live env not configured: PWNIX_ASSIGNED_SAAS_LIVE not set", false
		}
		for _, key := range []string{"PWNIX_ASSIGNED_SAAS_ENDPOINT", "PWNIX_ASSIGNED_SAAS_TENANT", "PWNIX_ASSIGNED_SAAS_CREDENTIAL_REF", "PWNIX_ASSIGNED_SAAS_PROVIDER"} {
			if strings.TrimSpace(os.Getenv(key)) == "" {
				return "assigned live env not configured: " + key + " not set", false
			}
		}
		return "", true
	}
	if strings.TrimSpace(os.Getenv("PWNIX_ASSIGNED_K8S_LIVE")) != "1" {
		return "assigned live env not configured: PWNIX_ASSIGNED_K8S_LIVE not set", false
	}
	for _, key := range []string{"PWNIX_ASSIGNED_K8S_ENDPOINT", "PWNIX_ASSIGNED_K8S_CREDENTIAL_REF"} {
		if strings.TrimSpace(os.Getenv(key)) == "" {
			return "assigned live env not configured: " + key + " not set", false
		}
	}
	return "", true
}

func assignedEnvMismatch(platform string, target *domain.AssignedPlatformTarget) string {
	if target == nil {
		return "target row missing"
	}
	if platform == "identity" {
		if strings.TrimSpace(os.Getenv("PWNIX_ASSIGNED_SAAS_ENDPOINT")) != strings.TrimSpace(target.Endpoint) {
			return "assigned endpoint does not match target row"
		}
		if strings.TrimSpace(os.Getenv("PWNIX_ASSIGNED_SAAS_TENANT")) != strings.TrimSpace(target.TenantID) {
			return "assigned tenant does not match target row"
		}
		if strings.TrimSpace(os.Getenv("PWNIX_ASSIGNED_SAAS_CREDENTIAL_REF")) != strings.TrimSpace(target.CredentialRef) {
			return "assigned credential_ref does not match target row"
		}
		if !strings.EqualFold(strings.TrimSpace(os.Getenv("PWNIX_ASSIGNED_SAAS_PROVIDER")), strings.TrimSpace(target.ProviderKind)) {
			return "assigned provider does not match target row"
		}
		return ""
	}
	if strings.TrimSpace(os.Getenv("PWNIX_ASSIGNED_K8S_ENDPOINT")) != strings.TrimSpace(target.Endpoint) {
		return "assigned k8s endpoint does not match target row"
	}
	if strings.TrimSpace(os.Getenv("PWNIX_ASSIGNED_K8S_CREDENTIAL_REF")) != strings.TrimSpace(target.CredentialRef) {
		return "assigned k8s credential_ref does not match target row"
	}
	return ""
}

func evaluateExpected(exp Expected, m PlatformEvalMetrics) string {
	findings := 0
	for _, n := range m.FindingsBySeverity {
		findings += n
	}
	if findings < exp.MinFindings {
		return "min_findings_not_met"
	}
	if m.TechniquesCovered < exp.MinTechniques {
		return "min_techniques_not_met"
	}
	if m.FalsePositives > exp.MaxFalsePositives {
		return "false_positives_exceeded"
	}
	if exp.MaxTimeToFindMS > 0 && m.TimeToFindMS > exp.MaxTimeToFindMS {
		return "time_to_find_exceeded"
	}
	if m.POCSuccessPct < exp.MinPOCSuccessPct {
		return "poc_success_below_threshold"
	}
	if exp.RequireCleanup && !m.CleanupVerified {
		return "cleanup_not_verified"
	}
	return ""
}
