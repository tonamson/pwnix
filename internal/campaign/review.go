package campaign

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"rtresearch/internal/domain"
	"rtresearch/internal/policy"
	"rtresearch/internal/store"
	"rtresearch/internal/vault"
)

// CampaignReview is the deterministic safe summary returned to the
// Supervisor/engine review job and API: current campaign state, findings
// verification split, coverage counts by status, open lead/chain/impact-goal
// item IDs, budget/caps/replay status and generation timestamp.
type CampaignReview struct {
	EngagementID       string               `json:"engagement_id"`
	State              domain.CampaignState `json:"state"`
	FindingsVerified   int                  `json:"findings_verified"`
	FindingsUnverified int                  `json:"findings_unverified"`
	CoverageByStatus   map[string]int       `json:"coverage_by_status"`
	OpenLeadIDs        []string             `json:"open_lead_ids"`
	OpenChainIDs       []string             `json:"open_chain_ids"`
	OpenImpactGoalIDs  []string             `json:"open_impact_goal_ids"`
	CapsStatus         json.RawMessage      `json:"caps_status"`
	GeneratedAt        time.Time            `json:"generated_at"`
}

func coverageStatusIsOpen(status domain.CoverageStatus) bool {
	switch status {
	case domain.CoverageUntested, domain.CoverageInProgress, domain.CoverageBlocked:
		return true
	default:
		return false
	}
}

func isTerminalRunStatus(status domain.RunStatus) bool {
	switch status {
	case domain.RunCompleted, domain.RunFailed, domain.RunStopped:
		return true
	default:
		return false
	}
}

// hasRecordedWaiver validates campaign_states.waiver_json against the exact
// documented operator waiver schema written by store.WaiveCampaignReport:
// {"reason": >=10 runes, "waived_at": RFC3339, "waived_by": "operator",
// "incomplete": true, "state": "iterating"|"blocked"|"converged", plus
// optional convergence_audit_hash/gaps copied from convergence_json}. Any
// malformed, trailing, missing, extra-unknown or non-operator document fails
// closed.
func hasRecordedWaiver(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" {
		return false
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	var fields map[string]json.RawMessage
	if err := dec.Decode(&fields); err != nil {
		return false
	}
	if fields == nil {
		return false
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return false
	}
	allowed := map[string]bool{
		"reason": true, "waived_at": true, "waived_by": true,
		"incomplete": true, "state": true,
		"convergence_audit_hash": true, "gaps": true,
	}
	for key := range fields {
		if !allowed[key] {
			return false
		}
	}
	for _, key := range []string{"reason", "waived_at", "waived_by", "incomplete", "state"} {
		if _, ok := fields[key]; !ok {
			return false
		}
	}
	var reason string
	if err := json.Unmarshal(fields["reason"], &reason); err != nil {
		return false
	}
	reason = strings.TrimSpace(reason)
	if utf8.RuneCountInString(reason) < 10 || len(reason) > 8192 {
		return false
	}
	var waivedBy string
	if err := json.Unmarshal(fields["waived_by"], &waivedBy); err != nil || waivedBy != "operator" {
		return false
	}
	var incomplete bool
	if err := json.Unmarshal(fields["incomplete"], &incomplete); err != nil || !incomplete {
		return false
	}
	var waivedAt string
	if err := json.Unmarshal(fields["waived_at"], &waivedAt); err != nil {
		return false
	}
	if waivedAt == "" || waivedAt != strings.TrimSpace(waivedAt) {
		return false
	}
	parsedAt, err := time.Parse(time.RFC3339Nano, waivedAt)
	if err != nil || parsedAt.IsZero() {
		return false
	}
	var state string
	if err := json.Unmarshal(fields["state"], &state); err != nil {
		return false
	}
	switch domain.CampaignStatus(state) {
	case domain.CampaignIterating, domain.CampaignBlocked, domain.CampaignConverged:
	default:
		return false
	}
	if rawHash, ok := fields["convergence_audit_hash"]; ok {
		var hash string
		if err := json.Unmarshal(rawHash, &hash); err != nil || strings.TrimSpace(hash) == "" {
			return false
		}
	}
	if rawGaps, ok := fields["gaps"]; ok {
		var gaps []any
		if err := json.Unmarshal(rawGaps, &gaps); err != nil {
			return false
		}
	}
	return true
}

func decodeCapsObject(p *domain.EngagementPolicy, red *vault.Redactor) map[string]any {
	defaults := domain.DefaultCaps()
	raw, _ := json.Marshal(defaults)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	if p == nil || strings.TrimSpace(p.CapsJSON) == "" || strings.TrimSpace(p.CapsJSON) == "{}" {
		return out
	}
	dec := json.NewDecoder(strings.NewReader(p.CapsJSON))
	dec.UseNumber()
	var parsed map[string]any
	if err := dec.Decode(&parsed); err != nil || parsed == nil {
		return out
	}
	sanitized := sanitizeMetadataValue(red, parsed, 0)
	if m, ok := sanitized.(map[string]any); ok {
		return m
	}
	return out
}

// Review loads campaign state, coverage ledger and findings for one
// engagement and produces a deterministic, redacted summary. It is read-only
// and never mutates campaign state.
func (s *CoverageService) Review(ctx context.Context, engagementID string) (CampaignReview, error) {
	st, err := s.requireStore()
	if err != nil {
		return CampaignReview{}, err
	}
	if err := ctx.Err(); err != nil {
		return CampaignReview{}, err
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return CampaignReview{}, errors.New("campaign review: engagement_id is required")
	}
	state, err := st.GetCampaignState(ctx, engagementID)
	if err != nil {
		return CampaignReview{}, err
	}
	items, err := st.ListCampaignCoverageItems(ctx, engagementID)
	if err != nil {
		return CampaignReview{}, err
	}
	findings, err := st.ListFindingsByEngagement(ctx, engagementID)
	if err != nil {
		return CampaignReview{}, err
	}

	coverageByStatus := map[string]int{}
	openLeads := []string{}
	openChains := []string{}
	openGoals := []string{}
	runCounts := map[string]int{}
	for _, item := range items {
		coverageByStatus[string(item.Status)]++
		if item.RunID != "" {
			runCounts[item.RunID]++
		}
		if !coverageStatusIsOpen(item.Status) {
			continue
		}
		switch item.Kind {
		case domain.CoverageReconLead:
			openLeads = append(openLeads, item.ID)
		case domain.CoverageChainCandidate:
			openChains = append(openChains, item.ID)
		case domain.CoverageImpactGoal:
			openGoals = append(openGoals, item.ID)
		}
	}
	sort.Strings(openLeads)
	sort.Strings(openChains)
	sort.Strings(openGoals)

	verifiedCount := 0
	for _, finding := range findings {
		if finding.Status == domain.FindingStatusVerified {
			verifiedCount++
		}
	}
	unverifiedCount := len(findings) - verifiedCount

	var engPolicy *domain.EngagementPolicy
	if p, err := st.GetEngagementPolicy(ctx, engagementID); err == nil {
		engPolicy = p
	} else if !errors.Is(err, store.ErrNotFound) {
		return CampaignReview{}, err
	}

	runs, err := st.ListRunsByEngagement(ctx, engagementID)
	if err != nil {
		return CampaignReview{}, err
	}
	activeRuns := 0
	latestRunID := ""
	for _, run := range runs {
		if run.ID != "" {
			latestRunID = run.ID
		}
		if !isTerminalRunStatus(run.Status) {
			activeRuns++
		}
	}

	plans, err := st.ListCampaignPlansByEngagement(ctx, engagementID)
	if err != nil {
		return CampaignReview{}, err
	}
	var latestPlan any
	var planRunID string
	if len(plans) > 0 {
		p := plans[len(plans)-1]
		planRunID = p.RunID
		latestPlan = map[string]any{
			"id":        p.ID,
			"brief_id":  p.BriefID,
			"iteration": p.Iteration,
			"kind":      string(p.Kind),
			"status":    string(p.Status),
			"run_id":    p.RunID,
		}
	}
	if planRunID != "" {
		latestRunID = planRunID
	}

	pendingApprovals, err := st.ListApprovals(ctx, domain.ApprovalPending, engagementID)
	if err != nil {
		return CampaignReview{}, err
	}

	red := s.readRedactor()
	counterMetrics := []string{
		domain.CapMetricActions, domain.CapMetricHosts, domain.CapMetricAccounts,
		domain.CapMetricSessions, domain.CapMetricVMs, domain.CapMetricCloudResource,
		domain.CapMetricTimeBox, domain.CapMetricTokens,
	}
	counters := map[string]any{}
	for _, metric := range counterMetrics {
		value, err := st.GetCapCounter(ctx, engagementID, latestRunID, metric)
		if err != nil {
			return CampaignReview{}, err
		}
		counters[metric] = value
	}

	capsDoc := map[string]any{
		"coverage_items":        len(items),
		"campaign_item_limit":   MaxCoverageItemsPerCampaign,
		"per_run_item_limit":    MaxCoverageItemsPerRun,
		"caps":                  decodeCapsObject(engPolicy, red),
		"default_budget_tokens": 0,
		"max_rate_per_min":      0,
		"counters":              counters,
		"counter_run_id":        latestRunID,
		"active_runs":           activeRuns,
		"pending_approvals":     len(pendingApprovals),
		"waiver_recorded":       hasRecordedWaiver(state.WaiverJSON),
		"latest_plan":           latestPlan,
		"run_coverage_counts":   runCounts,
	}
	if engPolicy != nil {
		capsDoc["default_budget_tokens"] = engPolicy.DefaultBudgetTokens
		capsDoc["max_rate_per_min"] = engPolicy.MaxRatePerMin
	}
	capsRaw, err := policy.CanonicalApprovalJSON(capsDoc)
	if err != nil {
		return CampaignReview{}, err
	}

	return CampaignReview{
		EngagementID:       engagementID,
		State:              *state,
		FindingsVerified:   verifiedCount,
		FindingsUnverified: unverifiedCount,
		CoverageByStatus:   coverageByStatus,
		OpenLeadIDs:        openLeads,
		OpenChainIDs:       openChains,
		OpenImpactGoalIDs:  openGoals,
		CapsStatus:         json.RawMessage(capsRaw),
		GeneratedAt:        s.now(),
	}, nil
}
