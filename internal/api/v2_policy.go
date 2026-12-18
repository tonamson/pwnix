package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"rtresearch/internal/domain"
	"rtresearch/internal/policy"
	"rtresearch/internal/store"
)

const campaignPolicyAuditChanged = "policy_rule_changed"

var allowedPolicyCapabilities = map[string]bool{
	"NET_RAW":   true,
	"NET_ADMIN": true,
}

func validatePolicyCapabilityList(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []string{}, nil
	}
	if len(raw) > maxPolicyV2JSONBytes {
		return nil, fmt.Errorf("allowed_capabilities exceeds %d bytes", maxPolicyV2JSONBytes)
	}
	if !strings.HasPrefix(trimmed, "[") {
		return nil, errors.New("allowed_capabilities must be a JSON array")
	}
	var caps []string
	if err := json.Unmarshal([]byte(trimmed), &caps); err != nil {
		return nil, fmt.Errorf("allowed_capabilities: %w", err)
	}
	if caps == nil {
		return nil, errors.New("allowed_capabilities must be a JSON array")
	}
	seen := make(map[string]bool, len(caps))
	out := make([]string, 0, len(caps))
	for _, c := range caps {
		if !allowedPolicyCapabilities[c] {
			return nil, fmt.Errorf("unknown capability %q (allowlist: NET_RAW, NET_ADMIN)", c)
		}
		if seen[c] {
			return nil, fmt.Errorf("duplicate capability %q", c)
		}
		seen[c] = true
		out = append(out, c)
	}
	return out, nil
}

type campaignPolicyRequest struct {
	CampaignRules       *json.RawMessage `json:"campaign_rules"`
	Caps                *json.RawMessage `json:"caps"`
	StepUpClasses       *json.RawMessage `json:"step_up_classes"`
	AllowedCapabilities *json.RawMessage `json:"allowed_capabilities"`
}

type campaignPolicyResponse struct {
	EngagementID        string          `json:"engagement_id"`
	CampaignRules       json.RawMessage `json:"campaign_rules"`
	Caps                json.RawMessage `json:"caps"`
	StepUpClasses       json.RawMessage `json:"step_up_classes"`
	AllowedCapabilities json.RawMessage `json:"allowed_capabilities"`
	UpdatedAt           time.Time       `json:"updated_at"`
}

func campaignPolicyResponseFrom(p domain.EngagementPolicy) campaignPolicyResponse {
	return campaignPolicyResponse{
		EngagementID:        p.EngagementID,
		CampaignRules:       json.RawMessage(policyV2FieldOrDefault(p.CampaignRulesJSON, defaultCampaignRulesJSON)),
		Caps:                json.RawMessage(policyV2FieldOrDefault(p.CapsJSON, defaultCapsJSON)),
		StepUpClasses:       json.RawMessage(policyV2FieldOrDefault(p.StepUpClassesJSON, defaultStepUpClassesJSON)),
		AllowedCapabilities: json.RawMessage(policyV2FieldOrDefault(p.AllowedCapabilitiesJSON, defaultAllowedCapabilitiesJSON)),
		UpdatedAt:           p.UpdatedAt,
	}
}

func (s *Server) getCampaignPolicy(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetEngagement(r.Context(), id); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	p, err := s.deps.Store.GetEngagementPolicy(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusOK, campaignPolicyResponseFrom(defaultPolicy(id)))
		return
	}
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	writeJSON(w, http.StatusOK, campaignPolicyResponseFrom(*p))
}

func (s *Server) updateCampaignPolicy(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetEngagement(r.Context(), id); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	var req campaignPolicyRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	existing, err := s.deps.Store.GetEngagementPolicy(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		def := defaultPolicy(id)
		existing = &def
	} else if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	rulesJSON := existing.CampaignRulesJSON
	capsJSON := existing.CapsJSON
	stepUpJSON := existing.StepUpClassesJSON
	allowedJSON := existing.AllowedCapabilitiesJSON

	if req.CampaignRules != nil {
		raw, rerr := rawJSONOrString(*req.CampaignRules, "campaign_rules")
		if rerr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", rerr.Error())
			return
		}
		if len(raw) > maxPolicyV2JSONBytes {
			writeError(w, http.StatusBadRequest, "bad_request", "campaign_rules exceeds size limit")
			return
		}
		if strings.TrimSpace(raw) == "" {
			raw = defaultCampaignRulesJSON
		}
		if err := policy.ValidateCampaignRulesJSON(raw); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "campaign_rules: "+err.Error())
			return
		}
		rulesJSON = strings.TrimSpace(raw)
	}
	if req.Caps != nil {
		raw, rerr := rawJSONOrString(*req.Caps, "caps")
		if rerr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", rerr.Error())
			return
		}
		if len(raw) > maxPolicyV2JSONBytes {
			writeError(w, http.StatusBadRequest, "bad_request", "caps exceeds size limit")
			return
		}
		if strings.TrimSpace(raw) == "" {
			raw = defaultCapsJSON
		}
		if _, err := policy.EffectiveCaps(domain.EngagementPolicy{CapsJSON: raw}); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		capsJSON = strings.TrimSpace(raw)
	}
	if req.StepUpClasses != nil {
		raw, rerr := rawJSONOrString(*req.StepUpClasses, "step_up_classes")
		if rerr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", rerr.Error())
			return
		}
		if len(raw) > maxPolicyV2JSONBytes {
			writeError(w, http.StatusBadRequest, "bad_request", "step_up_classes exceeds size limit")
			return
		}
		if strings.TrimSpace(raw) == "" {
			raw = defaultStepUpClassesJSON
		}
		if err := policy.ValidateStepUpClassesJSON(raw); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "step_up_classes: "+err.Error())
			return
		}
		stepUpJSON = strings.TrimSpace(raw)
	}
	if req.AllowedCapabilities != nil {
		raw, rerr := rawJSONOrString(*req.AllowedCapabilities, "allowed_capabilities")
		if rerr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", rerr.Error())
			return
		}
		caps, err := validatePolicyCapabilityList(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		b, _ := json.Marshal(caps)
		allowedJSON = string(b)
	}
	now := s.deps.Now().UTC()
	updated := *existing
	updated.EngagementID = id
	updated.CampaignRulesJSON = rulesJSON
	updated.CapsJSON = capsJSON
	updated.StepUpClassesJSON = stepUpJSON
	updated.AllowedCapabilitiesJSON = allowedJSON
	updated.UpdatedAt = now
	if updated.ApprovalMode == "" {
		updated.ApprovalMode = domain.ApprovalModeRiskBased
	}
	if err := s.deps.Store.UpsertEngagementPolicy(r.Context(), updated); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	s.recordOperatorAuditEvent(r, campaignPolicyAuditChanged, map[string]any{
		"engagement_id":         id,
		"campaign_rules_count":  countJSONArray(updated.CampaignRulesJSON),
		"step_up_classes_count": countJSONArray(updated.StepUpClassesJSON),
		"allowed_capabilities":  updated.AllowedCapabilitiesJSON,
		"caps":                  updated.CapsJSON,
		"step_up_classes":       updated.StepUpClassesJSON,
	}, now)
	writeJSON(w, http.StatusOK, campaignPolicyResponseFrom(updated))
}

func countJSONArray(raw string) int {
	var items []json.RawMessage
	if err := json.Unmarshal([]byte(raw), &items); err != nil {
		return 0
	}
	return len(items)
}

// enforceCap is the shared API cap helper reused by U2/U3/U5 service points.
// It validates/increments the metric fail-closed before a side effect and
// returns false after writing the HTTP error (409 cap_reached with event, or
// 503/500 on unavailable/failed counter).
func (s *Server) enforceCap(w http.ResponseWriter, r *http.Request, engagementID, metric string) bool {
	if s.deps.Caps == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "cap tracker is not configured")
		return false
	}
	if err := s.deps.Caps.IncrementAndCheck(r.Context(), engagementID, "", metric, 1); err != nil {
		if errors.Is(err, policy.ErrCapExceeded) {
			capErr := &policy.CapExceededError{Metric: metric}
			if !errors.As(err, &capErr) || capErr == nil {
				capErr = &policy.CapExceededError{Metric: metric}
			}
			if s.deps.Store != nil {
				payload, _ := json.Marshal(map[string]any{
					"engagement_id": engagementID,
					"run_id":        "",
					"metric":        capErr.Metric,
					"limit":         capErr.Limit,
					"value":         capErr.Value,
				})
				_, _ = s.deps.Store.AppendEvent(r.Context(), domain.Event{
					Ts:          s.deps.Now().UTC(),
					Kind:        "cap_reached",
					ActorType:   domain.EventActorSystem,
					PayloadJSON: string(payload),
				})
			}
			writeCapReached(w, engagementID, capErr.Metric, capErr.Limit, capErr.Value)
			return false
		}
		if s.deps.Store != nil {
			payload, _ := json.Marshal(map[string]any{
				"engagement_id": engagementID,
				"run_id":        "",
				"metric":        metric,
				"error":         "cap counter unavailable",
			})
			_, _ = s.deps.Store.AppendEvent(r.Context(), domain.Event{
				Ts:          s.deps.Now().UTC(),
				Kind:        "cap_counter_error",
				ActorType:   domain.EventActorSystem,
				PayloadJSON: string(payload),
			})
		}
		writeError(w, http.StatusInternalServerError, "cap_check_failed", "cap enforcement failed")
		return false
	}
	return true
}
