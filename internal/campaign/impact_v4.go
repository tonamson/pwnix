package campaign

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
	"pwnix/internal/store"
)

// V4 platform impact goals extend the V3 campaign coverage ledger without
// renumbering or replacing the V3 ten-tier ladder. Every V4 platform goal is
// proof-gated: coverage may only be marked verified when a verified target
// evidence row of the required kind is bound to an independently verified
// impact proof row with server-side before/after state and proof_sha256.

// ImpactGoalV4 aliases the domain type so callers in this package can use
// either campaign.ImpactGoalV4 or domain.ImpactGoalV4.
type ImpactGoalV4 = domain.ImpactGoalV4

// Canonical V4 platform impact goal constants (same values as domain).
const (
	GoalPaymentOrEntitlementAbuse = domain.GoalPaymentOrEntitlementAbuse
	GoalCurrencyOrItemMinting     = domain.GoalCurrencyOrItemMinting
	GoalPlayerDataBreach          = domain.GoalPlayerDataBreach
	GoalAdminBackofficeTakeover   = domain.GoalAdminBackofficeTakeover
	GoalServerRCE                 = domain.GoalServerRCE
	GoalSourceDBEnvExfil          = domain.GoalSourceDBEnvExfil
	GoalATOUser                   = domain.GoalATOUser
	GoalATOAdmin                  = domain.GoalATOAdmin
	GoalPrivilegeEscalation       = domain.GoalPrivilegeEscalation
)

const (
	platformGoalUnprovenGapKind = "impact_goal_unproven"
)

func platformGoalMetadata(goal domain.ImpactGoalV4) map[string]any {
	required := make([]string, 0, len(goal.RequiredEvidence()))
	for _, kind := range goal.RequiredEvidence() {
		required = append(required, string(kind))
	}
	return map[string]any{
		"platform_goal":     true,
		"impact_goal_v4":    true,
		"goal":              string(goal),
		"anchor":            goal.Anchor(),
		"dimension":         goal.Dimension(),
		"required_evidence": required,
	}
}

// AddPlatformGoals adds the given V4 platform impact goals as deduplicated,
// untested coverage items of kind impact_goal. Invalid goals reject the whole
// batch before any write. Existing items keep their status, reasons and
// evidence references; every added/refreshed item is audited through the
// existing redacted campaign_coverage_updated event chain.
func (s *CoverageService) AddPlatformGoals(ctx context.Context, engagementID string, goals []ImpactGoalV4) error {
	if _, err := s.requireStore(); err != nil {
		return err
	}
	if _, err := s.requireRedactor(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return errors.New("campaign coverage: engagement_id is required")
	}
	if len(goals) == 0 {
		return nil
	}
	seen := make(map[domain.ImpactGoalV4]bool, len(goals))
	ordered := make([]domain.ImpactGoalV4, 0, len(goals))
	for _, goal := range goals {
		if !goal.Valid() {
			return fmt.Errorf("campaign coverage: unknown platform impact goal %q", goal)
		}
		if seen[goal] {
			continue
		}
		seen[goal] = true
		ordered = append(ordered, goal)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i] < ordered[j] })
	for _, goal := range ordered {
		if _, _, err := s.addCandidate(ctx, CoverageCandidate{
			EngagementID: engagementID,
			Kind:         domain.CoverageImpactGoal,
			DedupeKey:    string(goal),
			Title:        "platform impact goal: " + string(goal),
			Source:       "engine",
			Metadata:     platformGoalMetadata(goal),
		}, "", true); err != nil {
			return err
		}
	}
	return nil
}

// RequireProof fails closed with evidence_proof_required unless the
// engagement has an independently verified impact proof for the platform goal
// bound to at least one non-purged SecretClassTargetEvidence row of a kind
// required by the goal. Screenshots, client logs/claims, self-reported values
// and legacy finding evidence never satisfy the gate.
func (s *CoverageService) RequireProof(ctx context.Context, engagementID, goal string) error {
	st, err := s.requireStore()
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return errors.New("campaign coverage: engagement_id is required")
	}
	parsed := domain.ImpactGoalV4(strings.TrimSpace(goal))
	if !parsed.Valid() {
		return platform.Errorf(platform.CodeEvidenceProofRequired, "unsupported platform impact goal %q", goal)
	}
	proven, _, _, err := platformGoalProofState(ctx, st, engagementID, parsed)
	if err != nil {
		return err
	}
	if !proven {
		return platform.Errorf(platform.CodeEvidenceProofRequired, "platform impact goal %q requires verified target evidence proof", parsed)
	}
	return nil
}

// platformGoalProofState inspects verified impact proofs and their linked
// authorized target evidence rows for engagementID. It returns the matching
// proof and target evidence IDs for deterministic audit inputs.
func platformGoalProofState(ctx context.Context, st *store.Store, engagementID string, goal domain.ImpactGoalV4) (bool, []string, []string, error) {
	if st == nil || !goal.Valid() {
		return false, nil, nil, nil
	}
	proofs, err := st.ListImpactProofs(ctx, engagementID)
	if err != nil {
		return false, nil, nil, err
	}
	required := goal.RequiredEvidence()
	if len(required) == 0 {
		return false, nil, nil, nil
	}
	proven := false
	proofSet := map[string]bool{}
	evidenceSet := map[string]bool{}
	for _, proof := range proofs {
		if proof.EngagementID != engagementID || proof.Goal != goal || proof.Status != domain.ImpactProofVerified {
			continue
		}
		// Re-validate stored proof fields fail-closed: before/after JSON,
		// proof_sha256, evidence IDs, independent verifier and non-screenshot
		// kind are all required.
		if err := proof.Validate(); err != nil {
			continue
		}
		matched := false
		for _, evidenceID := range proof.EvidenceIDs {
			ev, err := st.GetTargetEvidence(ctx, evidenceID)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					continue
				}
				return false, nil, nil, err
			}
			if !targetEvidenceProvesGoal(*ev, engagementID, required) {
				continue
			}
			matched = true
			evidenceSet[ev.ID] = true
		}
		if matched {
			proven = true
			proofSet[proof.ID] = true
		}
	}
	return proven, sortedStringSet(proofSet), sortedStringSet(evidenceSet), nil
}

func targetEvidenceProvesGoal(ev domain.TargetEvidence, engagementID string, required []domain.EvidenceKind) bool {
	if ev.EngagementID != engagementID {
		return false
	}
	if ev.SecretClass != domain.SecretClassTargetEvidence {
		return false
	}
	if ev.Custody == domain.CustodyPurged {
		return false
	}
	if err := ev.Validate(); err != nil {
		return false
	}
	if isNonProofCaptureSource(ev.CaptureSource) {
		return false
	}
	for _, kind := range required {
		if ev.Kind == kind {
			return true
		}
	}
	return false
}

func isNonProofCaptureSource(source string) bool {
	source = strings.ToLower(strings.TrimSpace(source))
	if source == "" {
		return false
	}
	for _, marker := range []string{
		"screenshot", "screen_capture", "screen-capture",
		"client_log", "client-log", "client_claim", "client-claim",
		"self_reported", "self-reported",
	} {
		if strings.Contains(source, marker) {
			return true
		}
	}
	return false
}

func sortedStringSet(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for value := range set {
		if value != "" {
			out = append(out, value)
		}
	}
	sort.Strings(out)
	return out
}

// coverageItemPlatformGoal identifies V4 platform goal coverage items. The
// privilege_escalation ID is shared with the V3 ladder, so it only counts as
// a V4 platform goal when the item was created by AddPlatformGoals and carries
// the platform marker metadata; all other V4 IDs are unambiguous.
func coverageItemPlatformGoal(item domain.CampaignCoverageItem) (domain.ImpactGoalV4, bool) {
	if item.Kind != domain.CoverageImpactGoal {
		return "", false
	}
	goal := domain.ImpactGoalV4(strings.TrimSpace(item.DedupeKey))
	if !goal.Valid() {
		return "", false
	}
	if goal == domain.GoalPrivilegeEscalation {
		if !coverageMetadataFlag(item.MetadataJSON, "platform_goal") &&
			!coverageMetadataFlag(item.MetadataJSON, "impact_goal_v4") {
			return "", false
		}
	}
	return goal, true
}

func coverageMetadataFlag(raw, key string) bool {
	obj, err := decodeMetadataObject(json.RawMessage(raw))
	if err != nil {
		return false
	}
	switch value := obj[key].(type) {
	case bool:
		return value
	case string:
		return strings.EqualFold(strings.TrimSpace(value), "true")
	default:
		return false
	}
}
