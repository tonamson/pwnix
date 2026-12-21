package campaign

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

// LabPromotionInput requests a live plan proposal from a verified V3 lab.
// The plan is only proposed; it still requires explicit operator confirmation
// through ConfirmPlan before any live run is created.
type LabPromotionInput struct {
	LabID       string
	OpsecPlan   string
	GoalSummary string
}

// ProposeLivePlanFromLab creates a follow-up campaign plan proposal that
// promotes a verified V3 lab chain to a low-noise live verification plan. It
// fails closed unless the lab belongs to the engagement, has a valid V3 lab
// spec and is verified, the engagement has an approved brief and the operator
// supplied a non-empty OPSEC plan. The live plan remains proposed until the
// normal operator ConfirmPlan gate.
func (s *Service) ProposeLivePlanFromLab(ctx context.Context, engagementID string, in LabPromotionInput) (domain.CampaignPlan, error) {
	st, err := s.requireStore()
	if err != nil {
		return domain.CampaignPlan{}, err
	}
	engagementID = strings.TrimSpace(engagementID)
	labID := strings.TrimSpace(in.LabID)
	if engagementID == "" || labID == "" {
		return domain.CampaignPlan{}, errors.New("campaign live promotion requires engagement_id and lab_id")
	}
	lab, err := st.GetCampaignLab(ctx, labID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return domain.CampaignPlan{}, fmt.Errorf("%w: campaign lab %s not found", store.ErrNotFound, labID)
		}
		return domain.CampaignPlan{}, err
	}
	if lab.EngagementID != engagementID {
		return domain.CampaignPlan{}, fmt.Errorf("%w: campaign lab %s not found", store.ErrNotFound, labID)
	}
	if _, err := ParseLabSpec(lab.SpecJSON); err != nil {
		return domain.CampaignPlan{}, fmt.Errorf("%w: verified V3 lab spec is invalid", store.ErrConflict)
	}
	if lab.Status != domain.LabVerified {
		return domain.CampaignPlan{}, fmt.Errorf("%w: live promotion requires a verified lab (got %s)", store.ErrConflict, lab.Status)
	}
	opsecPlan, err := validServiceText("live promotion OPSEC plan", s.redactText(in.OpsecPlan), 4096, true)
	if err != nil {
		return domain.CampaignPlan{}, err
	}
	goalSummary := strings.TrimSpace(in.GoalSummary)
	if goalSummary == "" {
		goalSummary = "Live verification promoted from verified lab " + lab.ID
	} else {
		goalSummary, err = validServiceText("live plan goal_summary", s.redactText(goalSummary), 8192, true)
		if err != nil {
			return domain.CampaignPlan{}, err
		}
	}
	state, err := st.GetCampaignState(ctx, engagementID)
	if err != nil {
		return domain.CampaignPlan{}, err
	}
	switch state.State {
	case domain.CampaignIterating, domain.CampaignBlocked, domain.CampaignConverged:
	default:
		return domain.CampaignPlan{}, fmt.Errorf("%w: live promotion requires an iterating, blocked or converged campaign (got %s)", store.ErrConflict, state.State)
	}
	latestBrief, err := st.GetLatestApprovedCampaignBrief(ctx, engagementID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return domain.CampaignPlan{}, fmt.Errorf("%w: live promotion requires an approved campaign brief", store.ErrConflict)
		}
		return domain.CampaignPlan{}, err
	}
	if latestBrief.EngagementID != engagementID {
		return domain.CampaignPlan{}, fmt.Errorf("%w: approved campaign brief is unavailable", store.ErrConflict)
	}
	planDoc := map[string]any{
		"objective":      "Live verification promoted from verified lab " + lab.ID,
		"steps":          []string{"live_verification", "verify", "cleanup"},
		"source_lab_id":  lab.ID,
		"live_promotion": true,
		"low_noise":      true,
		"opsec_plan":     opsecPlan,
	}
	if refs := labEvidenceRefs(lab.EvidenceRefsJSON); len(refs) > 0 {
		planDoc["lab_evidence_refs"] = refs
	}
	planJSON, err := json.Marshal(planDoc)
	if err != nil {
		return domain.CampaignPlan{}, fmt.Errorf("campaign live promotion plan_json: %w", err)
	}
	reasonDoc := map[string]any{
		"why":            "promoted from verified lab " + lab.ID,
		"source_lab_id":  lab.ID,
		"live_promotion": true,
		"low_noise":      true,
		"opsec_plan":     opsecPlan,
	}
	reasonJSON, err := json.Marshal(reasonDoc)
	if err != nil {
		return domain.CampaignPlan{}, fmt.Errorf("campaign live promotion reason_json: %w", err)
	}
	return s.ProposePlan(ctx, engagementID, PlanInput{
		Kind:        domain.CampaignPlanFollowup,
		BriefID:     latestBrief.ID,
		GoalSummary: goalSummary,
		PlanJSON:    planJSON,
		ReasonJSON:  reasonJSON,
	})
}

func labEvidenceRefs(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "[]" {
		return nil
	}
	var refs []string
	if err := json.Unmarshal([]byte(trimmed), &refs); err != nil {
		return nil
	}
	out := make([]string, 0, len(refs))
	for _, ref := range refs {
		if ref = strings.TrimSpace(ref); ref != "" {
			out = append(out, ref)
		}
	}
	return out
}
