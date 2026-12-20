package campaign

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

// Deterministic convergence audit (V3 Task 3, spec §5.4).
//
// ConvergenceAudit is read-only with respect to campaign state and coverage
// records; it only appends the hash-chained campaign_convergence_audit event.
// Pass requires:
//   - an approved brief exists and its required coverage items are resolved
//     (verified/not_vulnerable, or skipped with a valid reason enum; impact
//     goals additionally require owner waiver for capability skips unless the
//     goal is a documented future D goal);
//   - all findings are verified or rejected with a recorded reason;
//   - no pending approvals/PoC replay approvals or in-progress lab replays;
//   - no active (non-terminal) runs.
//
// The audit inputs are canonical deterministic JSON (engagement/brief/plan
// IDs, sorted item IDs/statuses/reasons, findings/evidence refs, pending
// approvals/replays, active runs, waiver presence) hashed with
// CanonicalCampaignHash("convergence", inputs).

// ConvergenceGap describes one failed convergence criterion. Reasons are
// fixed safe descriptions that never embed titles, metadata or secrets.
type ConvergenceGap struct {
	Kind   string `json:"kind"`
	ItemID string `json:"item_id,omitempty"`
	Reason string `json:"reason"`
}

// ConvergenceAudit is the deterministic convergence verdict together with
// its gaps, canonical inputs and stable audit hash.
type ConvergenceAudit struct {
	Passed    bool             `json:"passed"`
	Gaps      []ConvergenceGap `json:"gaps"`
	AuditHash string           `json:"audit_hash"`
	Inputs    json.RawMessage  `json:"inputs"`
}

type convergenceInputItem struct {
	ID           string   `json:"id"`
	Kind         string   `json:"kind"`
	DedupeKey    string   `json:"dedupe_key"`
	Status       string   `json:"status"`
	Reason       string   `json:"reason"`
	EvidenceRefs []string `json:"evidence_refs"`
	FindingIDs   []string `json:"finding_ids"`
	Required     bool     `json:"required"`
}

type convergenceInputFinding struct {
	ID                  string   `json:"id"`
	Status              string   `json:"status"`
	EvidenceIDs         []string `json:"evidence_ids"`
	RejectionReasonHash string   `json:"rejection_reason_hash,omitempty"`
}

type convergenceInputPlatformGoal struct {
	ItemID      string   `json:"item_id"`
	Goal        string   `json:"goal"`
	Status      string   `json:"status"`
	Proven      bool     `json:"proven"`
	ProofIDs    []string `json:"proof_ids"`
	EvidenceIDs []string `json:"evidence_ids"`
}

type convergenceInput struct {
	EngagementID     string                         `json:"engagement_id"`
	BriefID          string                         `json:"brief_id"`
	PlanID           string                         `json:"plan_id"`
	RequiredItemIDs  []string                       `json:"required_item_ids"`
	Items            []convergenceInputItem         `json:"items"`
	PlatformGoals    []convergenceInputPlatformGoal `json:"platform_goals,omitempty"`
	Findings         []convergenceInputFinding      `json:"findings"`
	EvidenceRefs     []string                       `json:"evidence_refs"`
	PendingApprovals []string                       `json:"pending_approvals"`
	PendingReplays   []string                       `json:"pending_replays"`
	ActiveRuns       []string                       `json:"active_runs"`
	WaiverPresent    bool                           `json:"waiver_present"`
}

func isDImpactGoal(goal string) bool {
	return goal == ImpactSecretPrivateKeyFlagExfil || goal == ImpactCryptoWalletCompromiseSweep
}

func parseCoverageStringArray(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []string{}
	}
	var list []string
	if err := json.Unmarshal([]byte(trimmed), &list); err != nil {
		return []string{}
	}
	out := make([]string, 0, len(list))
	seen := map[string]bool{}
	for _, value := range list {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func parseBriefImpactGoals(brief *domain.CampaignBrief) (map[string]bool, []string, bool) {
	goals := map[string]bool{}
	if brief == nil {
		return goals, []string{}, false
	}
	var list []string
	if err := json.Unmarshal([]byte(brief.ImpactGoalsJSON), &list); err != nil {
		return goals, []string{}, false
	}
	invalid := []string{}
	for _, goal := range list {
		goal = strings.TrimSpace(goal)
		if ValidImpactGoal(goal) {
			goals[goal] = true
		} else if goal != "" {
			invalid = append(invalid, goal)
		}
	}
	sort.Strings(invalid)
	return goals, invalid, true
}

func parseWithdrawnSets(brief *domain.CampaignBrief) (map[string]bool, map[string]bool) {
	ids := map[string]bool{}
	keys := map[string]bool{}
	if brief == nil || strings.TrimSpace(brief.BriefJSON) == "" {
		return ids, keys
	}
	dec := json.NewDecoder(strings.NewReader(brief.BriefJSON))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return ids, keys
	}
	for _, field := range []string{"withdrawn_item_ids", "withdrawn_coverage_ids", "withdrawn_items"} {
		for _, value := range anyStringList(doc[field]) {
			value = strings.TrimSpace(value)
			if value != "" {
				ids[value] = true
			}
		}
	}
	for _, field := range []string{"withdrawn_dedupe_keys", "withdrawn_keys"} {
		for _, value := range anyStringList(doc[field]) {
			value = strings.TrimSpace(value)
			if value != "" {
				keys[value] = true
			}
		}
	}
	return ids, keys
}

func reasonFromRecordJSON(raw string, fields ...string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed[0] != '{' {
		return ""
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return ""
	}
	for _, field := range fields {
		if value, ok := obj[field].(string); ok {
			if trimmedValue := strings.TrimSpace(value); trimmedValue != "" {
				return trimmedValue
			}
		}
	}
	return ""
}

func rejectedFindingEventReasons(events []domain.Event) map[string]string {
	out := map[string]string{}
	for _, ev := range events {
		dec := json.NewDecoder(strings.NewReader(ev.PayloadJSON))
		dec.UseNumber()
		var payload map[string]any
		if err := dec.Decode(&payload); err != nil {
			continue
		}
		findingID, _ := payload["finding_id"].(string)
		status, _ := payload["status"].(string)
		reason, _ := payload["reason"].(string)
		if strings.TrimSpace(findingID) == "" || status != string(domain.FindingStatusRejected) {
			continue
		}
		if strings.TrimSpace(reason) != "" {
			out[findingID] = strings.TrimSpace(reason)
		}
	}
	return out
}

func findingRejectionReason(f domain.Finding, eventReasons map[string]string) string {
	if f.Status != domain.FindingStatusRejected {
		return ""
	}
	if reason := reasonFromRecordJSON(f.VerificationRecordJSON,
		"reason", "rejection_reason", "override_reason", "operator_reason"); reason != "" {
		return reason
	}
	if reason := reasonFromRecordJSON(f.MetadataJSON,
		"rejection_reason", "override_reason", "reason"); reason != "" {
		return reason
	}
	if reason := strings.TrimSpace(eventReasons[f.ID]); reason != "" {
		return reason
	}
	return ""
}

func sha256Hex(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func sortedUniqueStrings(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, value := range in {
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func impactGoalSkippedResolved(item domain.CampaignCoverageItem, waiverPresent bool) (bool, string) {
	switch item.Reason {
	case string(domain.SkipOwnerWaived):
		if item.Source == "owner" || waiverPresent {
			return true, ""
		}
		return false, "impact_goal_unwaived"
	case string(domain.SkipCapabilityUnavailable):
		if isDImpactGoal(item.DedupeKey) || waiverPresent {
			return true, ""
		}
		return false, "impact_goal_capability_skip_unwaived"
	default:
		if waiverPresent {
			return true, ""
		}
		return false, "impact_goal_skipped"
	}
}

func coverageOpenGapKind(kind domain.CoverageKind) string {
	switch kind {
	case domain.CoverageReconLead:
		return "recon_lead_open"
	case domain.CoverageHypothesis:
		return "hypothesis_open"
	case domain.CoverageChainCandidate:
		return "chain_candidate_open"
	case domain.CoverageImpactGoal:
		return "impact_goal_open"
	default:
		return "coverage_open"
	}
}

// ConvergenceAudit computes the deterministic convergence verdict, returns
// its canonical inputs/hash and appends a redacted campaign_convergence_audit
// event. It never mutates campaign_states, coverage items or findings; the
// caller (Task 9 engine job/report gate) owns state transitions.
func (s *CoverageService) ConvergenceAudit(ctx context.Context, engagementID string) (ConvergenceAudit, error) {
	st, err := s.requireStore()
	if err != nil {
		return ConvergenceAudit{}, err
	}
	if err := ctx.Err(); err != nil {
		return ConvergenceAudit{}, err
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return ConvergenceAudit{}, errors.New("campaign convergence: engagement_id is required")
	}
	state, err := st.GetCampaignState(ctx, engagementID)
	if err != nil {
		return ConvergenceAudit{}, err
	}
	red := s.readRedactor()
	waiverPresent := hasRecordedWaiver(state.WaiverJSON)

	gaps := []ConvergenceGap{}
	addGap := func(kind, itemID, reason string) {
		gaps = append(gaps, ConvergenceGap{Kind: kind, ItemID: itemID, Reason: reason})
	}

	approvedBrief, err := st.GetLatestApprovedCampaignBrief(ctx, engagementID)
	briefID := strings.TrimSpace(state.CurrentBriefID)
	briefApproved := true
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			return ConvergenceAudit{}, err
		}
		briefApproved = false
		approvedBrief = nil
		addGap("brief_not_approved", "", "approved brief is required for convergence")
	} else {
		briefID = approvedBrief.ID
	}
	var approvedGoals map[string]bool
	briefGoalsKnown := false
	if briefApproved {
		var invalidGoals []string
		approvedGoals, invalidGoals, briefGoalsKnown = parseBriefImpactGoals(approvedBrief)
		if !briefGoalsKnown {
			addGap("brief_invalid_impact_goals", briefID, "approved brief impact_goals_json is invalid")
		}
		for _, goal := range invalidGoals {
			addGap("brief_invalid_impact_goal", goal, "approved brief impact goal is not in the canonical ladder")
		}
	}
	withdrawnIDs, withdrawnKeys := parseWithdrawnSets(approvedBrief)

	planID := strings.TrimSpace(state.CurrentPlanID)
	if planID == "" {
		if plan, err := st.GetLatestApprovedCampaignPlan(ctx, engagementID); err == nil {
			planID = plan.ID
		} else if !errors.Is(err, store.ErrNotFound) {
			return ConvergenceAudit{}, err
		}
	}

	items, err := st.ListCampaignCoverageItems(ctx, engagementID)
	if err != nil {
		return ConvergenceAudit{}, err
	}
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })

	itemInputs := make([]convergenceInputItem, 0, len(items))
	requiredItemIDs := []string{}
	goalItems := map[string]domain.CampaignCoverageItem{}
	evidenceSet := map[string]bool{}
	var platformGoalInputs []convergenceInputPlatformGoal
	for _, item := range items {
		evidenceRefs := parseCoverageStringArray(item.EvidenceRefsJSON)
		findingIDs := parseCoverageStringArray(item.FindingIDsJSON)
		for _, ref := range evidenceRefs {
			evidenceSet[ref] = true
		}
		platformGoal, isPlatformGoal := coverageItemPlatformGoal(item)
		withdrawn := withdrawnIDs[item.ID] || withdrawnKeys[item.DedupeKey]
		if item.Kind == domain.CoverageImpactGoal {
			// V3 brief goals are required only when named by the latest approved
			// brief; V4 platform goals are required whenever their coverage item
			// exists (unless explicitly withdrawn by the brief).
			if briefGoalsKnown && !approvedGoals[item.DedupeKey] && !isPlatformGoal {
				withdrawn = true
			}
			goalItems[item.DedupeKey] = item
		}
		required := !withdrawn
		itemInputs = append(itemInputs, convergenceInputItem{
			ID: item.ID, Kind: string(item.Kind), DedupeKey: item.DedupeKey,
			Status: string(item.Status), Reason: truncateUTF8(redactText(item.Reason, red), maxCoverageReasonBytes),
			EvidenceRefs: evidenceRefs, FindingIDs: findingIDs, Required: required,
		})
		if !required {
			continue
		}
		requiredItemIDs = append(requiredItemIDs, item.ID)

		platformProven := false
		if isPlatformGoal {
			entry := convergenceInputPlatformGoal{
				ItemID: item.ID, Goal: string(platformGoal), Status: string(item.Status),
				ProofIDs: []string{}, EvidenceIDs: []string{},
			}
			if item.Status == domain.CoverageVerified {
				proven, proofIDs, evidenceIDs, err := platformGoalProofState(ctx, st, engagementID, platformGoal)
				if err != nil {
					return ConvergenceAudit{}, err
				}
				platformProven = proven
				entry.Proven = proven
				if proofIDs != nil {
					entry.ProofIDs = proofIDs
				}
				if evidenceIDs != nil {
					entry.EvidenceIDs = evidenceIDs
				}
				for _, id := range evidenceIDs {
					evidenceSet[id] = true
				}
			}
			platformGoalInputs = append(platformGoalInputs, entry)
		}

		if item.Status == domain.CoverageSkipped && !domain.CoverageSkipReason(item.Reason).Valid() {
			addGap("coverage_invalid_skip_reason", item.ID, "skipped coverage item requires a valid skip reason enum")
			continue
		}
		if item.Status == domain.CoverageBlocked && strings.TrimSpace(item.Reason) == "" {
			addGap("coverage_blocked_without_reason", item.ID, "blocked coverage item requires a non-empty reason")
			continue
		}
		if item.Status == domain.CoverageVerified || item.Status == domain.CoverageNotVulnerable {
			if isPlatformGoal {
				switch item.Status {
				case domain.CoverageVerified:
					if !platformProven {
						addGap(platformGoalUnprovenGapKind, item.ID,
							"verified platform impact goal requires verified target evidence proof (evidence_proof_required)")
					}
				case domain.CoverageNotVulnerable:
					if len(evidenceRefs) == 0 && len(findingIDs) == 0 {
						addGap(platformGoalUnprovenGapKind, item.ID,
							"not_vulnerable platform impact goal requires recorded evidence")
					}
					if strings.TrimSpace(item.Reason) == "" {
						addGap(platformGoalUnprovenGapKind, item.ID,
							"not_vulnerable platform impact goal requires a recorded reason")
					}
				}
			}
			continue
		}
		if item.Status == domain.CoverageSkipped {
			if item.Kind == domain.CoverageImpactGoal {
				if ok, gapKind := impactGoalSkippedResolved(item, waiverPresent); !ok {
					addGap(gapKind, item.ID, "approved impact goal skip is not covered by an owner waiver/capability decision")
				}
			}
			continue
		}
		if item.Kind == domain.CoverageImpactGoal {
			addGap("impact_goal_open", item.ID, "approved impact goal is unresolved (status "+string(item.Status)+")")
		} else {
			addGap(coverageOpenGapKind(item.Kind), item.ID, "coverage item is unresolved (status "+string(item.Status)+")")
		}
	}
	sort.Strings(requiredItemIDs)

	// Every approved impact goal must have a non-withdrawn coverage item.
	approvedGoalList := make([]string, 0, len(approvedGoals))
	for goal := range approvedGoals {
		approvedGoalList = append(approvedGoalList, goal)
	}
	sort.Strings(approvedGoalList)
	for _, goal := range approvedGoalList {
		item, ok := goalItems[goal]
		withdrawn := !ok || withdrawnIDs[item.ID] || withdrawnKeys[item.DedupeKey]
		if withdrawn {
			addGap("impact_goal_missing", goal, "approved impact goal has no active coverage item")
		}
	}

	// Findings: every finding in the engagement is verified or rejected with a
	// recorded reason.
	findings, err := st.ListFindingsByEngagement(ctx, engagementID)
	if err != nil {
		return ConvergenceAudit{}, err
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].ID < findings[j].ID })
	findingInputs := make([]convergenceInputFinding, 0, len(findings))
	rejectedEvents := map[string]string{}
	for _, finding := range findings {
		if finding.Status == domain.FindingStatusRejected && len(rejectedEvents) == 0 {
			evs, err := st.ListEventsFiltered(ctx, store.EventFilter{Kind: "finding_override", Limit: 10000})
			if err != nil {
				return ConvergenceAudit{}, err
			}
			rejectedEvents = rejectedFindingEventReasons(evs)
		}
		evidenceList, err := st.ListEvidenceByFinding(ctx, finding.ID)
		if err != nil {
			return ConvergenceAudit{}, err
		}
		evidenceIDs := make([]string, 0, len(evidenceList))
		for _, ev := range evidenceList {
			evidenceIDs = append(evidenceIDs, ev.ID)
			evidenceSet[ev.ID] = true
		}
		sort.Strings(evidenceIDs)
		reason := findingRejectionReason(finding, rejectedEvents)
		reasonHash := ""
		if reason != "" {
			reasonHash = sha256Hex(redactText(reason, red))
		}
		findingInputs = append(findingInputs, convergenceInputFinding{
			ID: finding.ID, Status: string(finding.Status),
			EvidenceIDs: evidenceIDs, RejectionReasonHash: reasonHash,
		})
		switch finding.Status {
		case domain.FindingStatusVerified:
		case domain.FindingStatusRejected:
			if reason == "" {
				addGap("finding_rejected_without_reason", finding.ID, "rejected finding has no recorded reason")
			}
		default:
			addGap("finding_unverified", finding.ID, "finding is not verified or rejected with reason")
		}
	}

	// Pending approvals and replay approvals/labs could still change coverage.
	approvals, err := st.ListApprovals(ctx, domain.ApprovalPending, engagementID)
	if err != nil {
		return ConvergenceAudit{}, err
	}
	pendingApprovalIDs := []string{}
	pendingReplayIDs := []string{}
	for _, approval := range approvals {
		pendingApprovalIDs = append(pendingApprovalIDs, approval.ID)
		if approval.ApprovalKind == domain.ApprovalKindPocReplay {
			pendingReplayIDs = append(pendingReplayIDs, approval.ID)
			addGap("pending_replay", approval.ID, "pending PoC replay approval")
		} else {
			addGap("pending_approval", approval.ID, "pending approval could change coverage")
		}
	}
	labs, err := st.ListCampaignLabsByEngagement(ctx, engagementID)
	if err != nil {
		return ConvergenceAudit{}, err
	}
	for _, lab := range labs {
		if lab.Status == domain.LabBuilding || lab.Status == domain.LabRunning {
			pendingReplayIDs = append(pendingReplayIDs, lab.ID)
			addGap("pending_replay", lab.ID, "lab replay is in progress")
		}
	}
	pendingApprovalIDs = sortedUniqueStrings(pendingApprovalIDs)
	pendingReplayIDs = sortedUniqueStrings(pendingReplayIDs)

	// No active runs unless prior runs completed (audit is not a mid-run pass).
	runs, err := st.ListRunsByEngagement(ctx, engagementID)
	if err != nil {
		return ConvergenceAudit{}, err
	}
	activeRunIDs := []string{}
	for _, run := range runs {
		if !isTerminalRunStatus(run.Status) {
			activeRunIDs = append(activeRunIDs, run.ID)
			addGap("active_run", run.ID, "active run must complete before convergence (status "+string(run.Status)+")")
		}
	}
	activeRunIDs = sortedUniqueStrings(activeRunIDs)

	evidenceRefs := make([]string, 0, len(evidenceSet))
	for ref := range evidenceSet {
		evidenceRefs = append(evidenceRefs, ref)
	}
	sort.Strings(evidenceRefs)

	inputs := convergenceInput{
		EngagementID:     engagementID,
		BriefID:          briefID,
		PlanID:           planID,
		RequiredItemIDs:  sortedUniqueStrings(requiredItemIDs),
		Items:            itemInputs,
		PlatformGoals:    platformGoalInputs,
		Findings:         findingInputs,
		EvidenceRefs:     evidenceRefs,
		PendingApprovals: pendingApprovalIDs,
		PendingReplays:   pendingReplayIDs,
		ActiveRuns:       activeRunIDs,
		WaiverPresent:    waiverPresent,
	}
	canonicalInputs, err := marshalConvergenceInputs(inputs)
	if err != nil {
		return ConvergenceAudit{}, err
	}
	auditHash, err := CanonicalCampaignHash("convergence", json.RawMessage(canonicalInputs))
	if err != nil {
		return ConvergenceAudit{}, err
	}

	sort.Slice(gaps, func(i, j int) bool {
		if gaps[i].Kind != gaps[j].Kind {
			return gaps[i].Kind < gaps[j].Kind
		}
		if gaps[i].ItemID != gaps[j].ItemID {
			return gaps[i].ItemID < gaps[j].ItemID
		}
		return gaps[i].Reason < gaps[j].Reason
	})
	deduped := gaps[:0]
	for _, gap := range gaps {
		if len(deduped) > 0 && deduped[len(deduped)-1] == gap {
			continue
		}
		deduped = append(deduped, gap)
	}
	gaps = deduped
	if gaps == nil {
		gaps = []ConvergenceGap{}
	}
	if itemInputs == nil {
		itemInputs = []convergenceInputItem{}
	}
	if findingInputs == nil {
		findingInputs = []convergenceInputFinding{}
	}

	passed := len(gaps) == 0
	gapKinds := []string{}
	for _, gap := range gaps {
		gapKinds = append(gapKinds, gap.Kind)
	}
	gapKinds = sortedUniqueStrings(gapKinds)
	payload := map[string]any{
		"engagement_id": engagementID,
		"brief_id":      briefID,
		"plan_id":       planID,
		"audit_hash":    auditHash,
		"passed":        passed,
		"gap_count":     len(gaps),
		"gap_kinds":     gapKinds,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return ConvergenceAudit{}, fmt.Errorf("campaign convergence event payload: %w", err)
	}
	if _, err := st.AppendEvent(ctx, domain.Event{
		Ts: s.now(), Kind: "campaign_convergence_audit",
		ActorType: domain.EventActorSystem, ActorID: "campaign",
		PayloadJSON: string(body),
	}); err != nil {
		return ConvergenceAudit{}, err
	}

	return ConvergenceAudit{
		Passed:    passed,
		Gaps:      gaps,
		AuditHash: auditHash,
		Inputs:    json.RawMessage(canonicalInputs),
	}, nil
}

func marshalConvergenceInputs(inputs convergenceInput) ([]byte, error) {
	if inputs.RequiredItemIDs == nil {
		inputs.RequiredItemIDs = []string{}
	}
	if inputs.Items == nil {
		inputs.Items = []convergenceInputItem{}
	}
	for i := range inputs.Items {
		if inputs.Items[i].EvidenceRefs == nil {
			inputs.Items[i].EvidenceRefs = []string{}
		}
		if inputs.Items[i].FindingIDs == nil {
			inputs.Items[i].FindingIDs = []string{}
		}
	}
	for i := range inputs.PlatformGoals {
		if inputs.PlatformGoals[i].ProofIDs == nil {
			inputs.PlatformGoals[i].ProofIDs = []string{}
		}
		if inputs.PlatformGoals[i].EvidenceIDs == nil {
			inputs.PlatformGoals[i].EvidenceIDs = []string{}
		}
	}
	if inputs.Findings == nil {
		inputs.Findings = []convergenceInputFinding{}
	}
	for i := range inputs.Findings {
		if inputs.Findings[i].EvidenceIDs == nil {
			inputs.Findings[i].EvidenceIDs = []string{}
		}
	}
	if inputs.EvidenceRefs == nil {
		inputs.EvidenceRefs = []string{}
	}
	if inputs.PendingApprovals == nil {
		inputs.PendingApprovals = []string{}
	}
	if inputs.PendingReplays == nil {
		inputs.PendingReplays = []string{}
	}
	if inputs.ActiveRuns == nil {
		inputs.ActiveRuns = []string{}
	}
	canonical, err := policy.CanonicalApprovalJSON(inputs)
	if err != nil {
		return nil, fmt.Errorf("campaign convergence inputs canonical JSON: %w", err)
	}
	return canonical, nil
}
