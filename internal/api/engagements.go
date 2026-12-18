package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"rtresearch/internal/domain"
	"rtresearch/internal/l3policy"
	"rtresearch/internal/labrunner"
	"rtresearch/internal/policy"
	"rtresearch/internal/store"
)

type engagementRequest struct {
	Name             string                   `json:"name"`
	Client           string                   `json:"client"`
	ContractRef      string                   `json:"contract_ref"`
	AuthorizedBy     string                   `json:"authorized_by"`
	ValidFrom        string                   `json:"valid_from"`
	ValidTo          string                   `json:"valid_to"`
	Notes            string                   `json:"notes"`
	Profile          domain.EngagementProfile `json:"profile"`
	Environment      domain.Environment       `json:"environment"`
	TraceCaptureMode domain.TraceCaptureMode  `json:"trace_capture_mode"`
}

type engagementResponse struct {
	ID               string                   `json:"id"`
	Name             string                   `json:"name"`
	Client           string                   `json:"client"`
	ContractRef      string                   `json:"contract_ref"`
	AuthorizedBy     string                   `json:"authorized_by"`
	ValidFrom        time.Time                `json:"valid_from"`
	ValidTo          time.Time                `json:"valid_to"`
	Status           domain.EngagementStatus  `json:"status"`
	Notes            string                   `json:"notes"`
	Profile          domain.EngagementProfile `json:"profile"`
	Environment      domain.Environment       `json:"environment"`
	TraceCaptureMode domain.TraceCaptureMode  `json:"trace_capture_mode"`
	CreatedAt        time.Time                `json:"created_at"`
	UpdatedAt        time.Time                `json:"updated_at"`
}

func engagementResponseFrom(e domain.Engagement) engagementResponse {
	return engagementResponse{
		ID: e.ID, Name: e.Name, Client: e.Client, ContractRef: e.ContractRef,
		AuthorizedBy: e.AuthorizedBy, ValidFrom: e.ValidFrom, ValidTo: e.ValidTo,
		Status: e.Status, Notes: e.Notes,
		Profile: e.Profile.Effective(), Environment: e.Environment.Effective(),
		TraceCaptureMode: e.TraceCaptureMode.Effective(),
		CreatedAt:        e.CreatedAt, UpdatedAt: e.UpdatedAt,
	}
}

func validateEngagementProfileEnvironment(profile domain.EngagementProfile, env domain.Environment) (domain.EngagementProfile, domain.Environment, error) {
	p := profile.Effective()
	if !p.Valid() {
		return "", "", errors.New("profile must be web, apt_internal, cloud, or research")
	}
	e := env.Effective()
	if !e.Valid() {
		return "", "", errors.New("environment must be lab or production")
	}
	return p, e, nil
}

const engagementTraceCaptureAuditChanged = "engagement_trace_capture_changed"

func validateTraceCaptureMode(raw domain.TraceCaptureMode) (domain.TraceCaptureMode, error) {
	mode := raw.Effective()
	if !mode.Valid() {
		return "", errors.New("trace_capture_mode must be off, metadata, or full")
	}
	return mode, nil
}

// parseOptionalRFC3339 parses an optional RFC3339 timestamp; an empty string
// yields the zero time (unbounded).
func parseOptionalRFC3339(field, raw string) (time.Time, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return time.Time{}, errors.New(field + " must be RFC3339")
	}
	return t.UTC(), nil
}

// validateEngagementRequest checks required fields and date syntax, returning
// the parsed validity bounds.
func validateEngagementRequest(req engagementRequest) (time.Time, time.Time, error) {
	if strings.TrimSpace(req.Name) == "" {
		return time.Time{}, time.Time{}, errors.New("name is required")
	}
	from, err := parseOptionalRFC3339("valid_from", req.ValidFrom)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	to, err := parseOptionalRFC3339("valid_to", req.ValidTo)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	return from, to, nil
}

func (s *Server) listEngagements(w http.ResponseWriter, r *http.Request) {
	es, err := s.deps.Store.ListEngagements(r.Context())
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	out := make([]engagementResponse, 0, len(es))
	for _, e := range es {
		out = append(out, engagementResponseFrom(e))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) createEngagement(w http.ResponseWriter, r *http.Request) {
	var req engagementRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	from, to, err := validateEngagementRequest(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	mode, err := validateTraceCaptureMode(req.TraceCaptureMode)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	profile, env, err := validateEngagementProfileEnvironment(req.Profile, req.Environment)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	now := s.deps.Now().UTC()
	e := domain.Engagement{
		ID:               uuid.NewString(),
		Name:             strings.TrimSpace(req.Name),
		Client:           strings.TrimSpace(req.Client),
		ContractRef:      strings.TrimSpace(req.ContractRef),
		AuthorizedBy:     strings.TrimSpace(req.AuthorizedBy),
		Notes:            strings.TrimSpace(req.Notes),
		ValidFrom:        from,
		ValidTo:          to,
		Status:           domain.EngagementDraft,
		Profile:          profile,
		Environment:      env,
		TraceCaptureMode: mode,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	if err := s.deps.Store.CreateEngagement(r.Context(), e); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	if mode != domain.TraceCaptureOff {
		s.appendTraceCaptureAudit(r, e.ID, domain.TraceCaptureOff, mode, now)
	}
	writeJSON(w, http.StatusCreated, engagementResponseFrom(e))
}

func (s *Server) getEngagement(w http.ResponseWriter, r *http.Request) {
	e, err := s.deps.Store.GetEngagement(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	writeJSON(w, http.StatusOK, engagementResponseFrom(*e))
}

func (s *Server) updateEngagement(w http.ResponseWriter, r *http.Request) {
	existing, err := s.deps.Store.GetEngagement(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	var req engagementRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	from, to, err := validateEngagementRequest(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	mode, err := validateTraceCaptureMode(req.TraceCaptureMode)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	profile, env, err := validateEngagementProfileEnvironment(req.Profile, req.Environment)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	oldMode := existing.TraceCaptureMode.Effective()
	existing.Name = strings.TrimSpace(req.Name)
	existing.Client = strings.TrimSpace(req.Client)
	existing.ContractRef = strings.TrimSpace(req.ContractRef)
	existing.AuthorizedBy = strings.TrimSpace(req.AuthorizedBy)
	existing.Notes = strings.TrimSpace(req.Notes)
	existing.ValidFrom = from
	existing.ValidTo = to
	existing.Profile = profile
	existing.Environment = env
	existing.TraceCaptureMode = mode
	existing.UpdatedAt = s.deps.Now().UTC()
	if err := s.deps.Store.UpdateEngagement(r.Context(), *existing); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	if oldMode != mode {
		s.appendTraceCaptureAudit(r, existing.ID, oldMode, mode, existing.UpdatedAt)
	}
	writeJSON(w, http.StatusOK, engagementResponseFrom(*existing))
}

func (s *Server) appendTraceCaptureAudit(r *http.Request, engagementID string, oldMode, newMode domain.TraceCaptureMode, ts time.Time) {
	s.recordOperatorAuditEvent(r, engagementTraceCaptureAuditChanged, map[string]any{
		"engagement_id": engagementID,
		"old_mode":      string(oldMode.Effective()),
		"new_mode":      string(newMode.Effective()),
	}, ts)
}

func (s *Server) deleteEngagement(w http.ResponseWriter, r *http.Request) {
	err := s.deps.Store.DeleteEngagement(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) activateEngagement(w http.ResponseWriter, r *http.Request) {
	e, err := s.deps.Store.GetEngagement(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	if !e.Status.Valid() {
		writeError(w, http.StatusInternalServerError, "internal_error", "engagement has invalid status")
		return
	}
	if !e.ValidFrom.IsZero() && !e.ValidTo.IsZero() && !e.ValidTo.After(e.ValidFrom) {
		writeError(w, http.StatusBadRequest, "bad_request", "valid_to must be after valid_from")
		return
	}
	e.Status = domain.EngagementActive
	e.UpdatedAt = s.deps.Now().UTC()
	if err := s.deps.Store.UpdateEngagement(r.Context(), *e); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	writeJSON(w, http.StatusOK, engagementResponseFrom(*e))
}

func (s *Server) archiveEngagement(w http.ResponseWriter, r *http.Request) {
	e, err := s.deps.Store.GetEngagement(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	if !e.Status.Valid() {
		writeError(w, http.StatusInternalServerError, "internal_error", "engagement has invalid status")
		return
	}
	e.Status = domain.EngagementArchived
	e.UpdatedAt = s.deps.Now().UTC()
	if err := s.deps.Store.UpdateEngagement(r.Context(), *e); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	writeJSON(w, http.StatusOK, engagementResponseFrom(*e))
}

type scopeRuleRequest struct {
	Type  domain.ScopeRuleType `json:"type"`
	Value string               `json:"value"`
	Ports string               `json:"ports"`
	Note  string               `json:"note"`
}

type scopeRuleResponse struct {
	ID           string               `json:"id"`
	EngagementID string               `json:"engagement_id"`
	Type         domain.ScopeRuleType `json:"type"`
	Value        string               `json:"value"`
	Ports        string               `json:"ports"`
	Note         string               `json:"note"`
	CreatedAt    time.Time            `json:"created_at"`
}

func scopeRuleResponseFrom(r domain.ScopeRule) scopeRuleResponse {
	return scopeRuleResponse{
		ID: r.ID, EngagementID: r.EngagementID, Type: r.Type, Value: r.Value,
		Ports: r.Ports, Note: r.Note, CreatedAt: r.CreatedAt,
	}
}

func (s *Server) listScopeRules(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetEngagement(r.Context(), id); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	rules, err := s.deps.Store.ListScopeRules(r.Context(), id)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	out := make([]scopeRuleResponse, 0, len(rules))
	for _, rule := range rules {
		out = append(out, scopeRuleResponseFrom(rule))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) createScopeRule(w http.ResponseWriter, r *http.Request) {
	engagementID := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	var req scopeRuleRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if !req.Type.Valid() {
		writeError(w, http.StatusBadRequest, "bad_request", "type must be domain, wildcard, url, ip, cidr, port, or exclude")
		return
	}
	value := strings.TrimSpace(req.Value)
	if value == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "value is required")
		return
	}
	rule := domain.ScopeRule{
		ID:           uuid.NewString(),
		EngagementID: engagementID,
		Type:         req.Type,
		Value:        value,
		Ports:        strings.TrimSpace(req.Ports),
		Note:         strings.TrimSpace(req.Note),
		CreatedAt:    s.deps.Now().UTC(),
	}
	if err := s.deps.Store.AddScopeRule(r.Context(), rule); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	writeJSON(w, http.StatusCreated, scopeRuleResponseFrom(rule))
}

func (s *Server) deleteScopeRule(w http.ResponseWriter, r *http.Request) {
	engagementID := chi.URLParam(r, "id")
	ruleID := chi.URLParam(r, "ruleID")
	rules, err := s.deps.Store.ListScopeRules(r.Context(), engagementID)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	found := false
	for _, rule := range rules {
		if rule.ID == ruleID {
			found = true
			break
		}
	}
	if !found {
		writeError(w, http.StatusNotFound, "not_found", "scope rule not found")
		return
	}
	if err := s.deps.Store.DeleteScopeRule(r.Context(), ruleID); err != nil {
		writeStoreErr(w, err, "scope rule not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type policyRequest struct {
	ApprovalMode              domain.ApprovalMode `json:"approval_mode"`
	PassiveSourcesEnabled     []string            `json:"passive_sources_enabled"`
	AllowedPacksTools         []string            `json:"allowed_packs_tools"`
	MaxRatePerMin             int                 `json:"max_rate_per_min"`
	AutoWebResearch           bool                `json:"auto_web_research"`
	CVEWatchEnabled           bool                `json:"cve_watch_enabled"`
	DefaultBudgetTokens       int                 `json:"default_budget_tokens"`
	L3GatewayEnabled          bool                `json:"l3_gateway_enabled"`
	L3MaxPacketsPerSecond     int                 `json:"l3_max_packets_per_second"`
	L3MaxPacketBurst          int                 `json:"l3_max_packet_burst"`
	L3MaxConnectionsPerMinute int                 `json:"l3_max_connections_per_minute"`
	L3MaxConnectionBurst      int                 `json:"l3_max_connection_burst"`
	L3MaxConcurrent           int                 `json:"l3_max_concurrent"`
	L3DNSQueriesPerMinute     int                 `json:"l3_dns_queries_per_minute"`
	L3DNSBurst                int                 `json:"l3_dns_burst"`
	CloudEnabled              bool                `json:"cloud_enabled"`
	Phase3Enabled             bool                `json:"phase3_enabled"`
	LabProfiles               []string            `json:"lab_profiles"`
	// V2 campaign/step-up/caps fields are optional on input: omitted fields
	// preserve the stored value so legacy callers cannot reset V2 policy.
	CampaignRulesJSON       *string `json:"campaign_rules_json"`
	CapsJSON                *string `json:"caps_json"`
	StepUpClassesJSON       *string `json:"step_up_classes_json"`
	AllowedCapabilitiesJSON *string `json:"allowed_capabilities_json"`
}

type policyResponse struct {
	EngagementID              string              `json:"engagement_id"`
	ApprovalMode              domain.ApprovalMode `json:"approval_mode"`
	PassiveSourcesEnabled     []string            `json:"passive_sources_enabled"`
	AllowedPacksTools         []string            `json:"allowed_packs_tools"`
	MaxRatePerMin             int                 `json:"max_rate_per_min"`
	AutoWebResearch           bool                `json:"auto_web_research"`
	CVEWatchEnabled           bool                `json:"cve_watch_enabled"`
	DefaultBudgetTokens       int                 `json:"default_budget_tokens"`
	L3GatewayEnabled          bool                `json:"l3_gateway_enabled"`
	L3MaxPacketsPerSecond     int                 `json:"l3_max_packets_per_second"`
	L3MaxPacketBurst          int                 `json:"l3_max_packet_burst"`
	L3MaxConnectionsPerMinute int                 `json:"l3_max_connections_per_minute"`
	L3MaxConnectionBurst      int                 `json:"l3_max_connection_burst"`
	L3MaxConcurrent           int                 `json:"l3_max_concurrent"`
	L3DNSQueriesPerMinute     int                 `json:"l3_dns_queries_per_minute"`
	L3DNSBurst                int                 `json:"l3_dns_burst"`
	CloudEnabled              bool                `json:"cloud_enabled"`
	Phase3Enabled             bool                `json:"phase3_enabled"`
	LabProfiles               []string            `json:"lab_profiles"`
	CampaignRulesJSON         string              `json:"campaign_rules_json"`
	CapsJSON                  string              `json:"caps_json"`
	StepUpClassesJSON         string              `json:"step_up_classes_json"`
	AllowedCapabilitiesJSON   string              `json:"allowed_capabilities_json"`
	UpdatedAt                 time.Time           `json:"updated_at"`
}

const (
	engagementPolicyAuditUpdated   = "engagement_policy_updated"
	defaultCampaignRulesJSON       = "[]"
	defaultCapsJSON                = "{}"
	defaultStepUpClassesJSON       = `["c2_listener","credential_dump","persistence","destructive","cloud_write","l2_poisoning","pivot_tunnel"]`
	defaultAllowedCapabilitiesJSON = "[]"
	maxPolicyV2JSONBytes           = 64 * 1024
)

func policyV2FieldOrDefault(raw, fallback string) string {
	if strings.TrimSpace(raw) == "" {
		return fallback
	}
	return raw
}

func validateAllowedCapabilitiesPolicyJSON(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if len(raw) > maxPolicyV2JSONBytes {
		return fmt.Errorf("allowed_capabilities_json exceeds %d bytes", maxPolicyV2JSONBytes)
	}
	if !strings.HasPrefix(trimmed, "[") {
		return errors.New("allowed_capabilities_json must be a JSON array")
	}
	var caps []string
	if err := json.Unmarshal([]byte(trimmed), &caps); err != nil {
		return fmt.Errorf("allowed_capabilities_json: %w", err)
	}
	if caps == nil {
		return errors.New("allowed_capabilities_json must be a JSON array")
	}
	if err := labrunner.ValidateCapabilities(caps); err != nil {
		return fmt.Errorf("allowed_capabilities_json: %w", err)
	}
	return nil
}

func validatePolicyV2Request(req policyRequest) error {
	if req.CampaignRulesJSON != nil {
		if len(*req.CampaignRulesJSON) > maxPolicyV2JSONBytes {
			return fmt.Errorf("campaign_rules_json exceeds %d bytes", maxPolicyV2JSONBytes)
		}
		if err := policy.ValidateCampaignRulesJSON(*req.CampaignRulesJSON); err != nil {
			return fmt.Errorf("campaign_rules_json: %w", err)
		}
	}
	if req.CapsJSON != nil {
		if len(*req.CapsJSON) > maxPolicyV2JSONBytes {
			return fmt.Errorf("caps_json exceeds %d bytes", maxPolicyV2JSONBytes)
		}
		if _, err := policy.EffectiveCaps(domain.EngagementPolicy{CapsJSON: *req.CapsJSON}); err != nil {
			return err
		}
	}
	if req.StepUpClassesJSON != nil {
		if len(*req.StepUpClassesJSON) > maxPolicyV2JSONBytes {
			return fmt.Errorf("step_up_classes_json exceeds %d bytes", maxPolicyV2JSONBytes)
		}
		if err := policy.ValidateStepUpClassesJSON(*req.StepUpClassesJSON); err != nil {
			return fmt.Errorf("step_up_classes_json: %w", err)
		}
	}
	if req.AllowedCapabilitiesJSON != nil {
		if err := validateAllowedCapabilitiesPolicyJSON(*req.AllowedCapabilitiesJSON); err != nil {
			return err
		}
	}
	return nil
}

func normalizeStringList(in []string) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func policyResponseFrom(p domain.EngagementPolicy) policyResponse {
	return policyResponse{
		EngagementID:              p.EngagementID,
		ApprovalMode:              p.ApprovalMode,
		PassiveSourcesEnabled:     normalizeStringList(p.PassiveSourcesEnabled),
		AllowedPacksTools:         normalizeStringList(p.AllowedPacksTools),
		MaxRatePerMin:             p.MaxRatePerMin,
		AutoWebResearch:           p.AutoWebResearch,
		CVEWatchEnabled:           p.CVEWatchEnabled,
		DefaultBudgetTokens:       p.DefaultBudgetTokens,
		L3GatewayEnabled:          p.L3GatewayEnabled,
		L3MaxPacketsPerSecond:     p.L3MaxPacketsPerSecond,
		L3MaxPacketBurst:          p.L3MaxPacketBurst,
		L3MaxConnectionsPerMinute: p.L3MaxConnectionsPerMinute,
		L3MaxConnectionBurst:      p.L3MaxConnectionBurst,
		L3MaxConcurrent:           p.L3MaxConcurrent,
		L3DNSQueriesPerMinute:     p.L3DNSQueriesPerMinute,
		L3DNSBurst:                p.L3DNSBurst,
		CloudEnabled:              p.CloudEnabled,
		Phase3Enabled:             p.Phase3Enabled,
		LabProfiles:               normalizeStringList(p.LabProfiles),
		CampaignRulesJSON:         policyV2FieldOrDefault(p.CampaignRulesJSON, defaultCampaignRulesJSON),
		CapsJSON:                  policyV2FieldOrDefault(p.CapsJSON, defaultCapsJSON),
		StepUpClassesJSON:         policyV2FieldOrDefault(p.StepUpClassesJSON, defaultStepUpClassesJSON),
		AllowedCapabilitiesJSON:   policyV2FieldOrDefault(p.AllowedCapabilitiesJSON, defaultAllowedCapabilitiesJSON),
		UpdatedAt:                 p.UpdatedAt,
	}
}

func defaultPolicy(engagementID string) domain.EngagementPolicy {
	return domain.EngagementPolicy{
		EngagementID:            engagementID,
		ApprovalMode:            domain.ApprovalModeRiskBased,
		PassiveSourcesEnabled:   []string{},
		AllowedPacksTools:       []string{},
		LabProfiles:             []string{},
		CampaignRulesJSON:       defaultCampaignRulesJSON,
		CapsJSON:                defaultCapsJSON,
		StepUpClassesJSON:       defaultStepUpClassesJSON,
		AllowedCapabilitiesJSON: defaultAllowedCapabilitiesJSON,
	}
}

func (s *Server) getPolicy(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetEngagement(r.Context(), id); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	p, err := s.deps.Store.GetEngagementPolicy(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusOK, policyResponseFrom(defaultPolicy(id)))
		return
	}
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	writeJSON(w, http.StatusOK, policyResponseFrom(*p))
}

func (s *Server) updatePolicy(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetEngagement(r.Context(), id); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	var req policyRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if !req.ApprovalMode.Valid() {
		writeError(w, http.StatusBadRequest, "bad_request", "approval_mode must be risk_based or strict")
		return
	}
	if req.MaxRatePerMin < 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "max_rate_per_min must not be negative")
		return
	}
	if req.DefaultBudgetTokens < 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "default_budget_tokens must not be negative")
		return
	}
	labProfiles := normalizeStringList(req.LabProfiles)
	if err := domain.ValidateLabProfiles(req.LabProfiles); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if err := domain.ValidateLabProfiles(labProfiles); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if err := validatePolicyV2Request(req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	settings, err := s.deps.Store.GetRateLimitSettings(r.Context())
	if errors.Is(err, store.ErrNotFound) {
		def := defaultRateLimitSettings()
		settings = &def
	} else if err != nil {
		writeStoreErr(w, err, "rate limit settings not found")
		return
	}
	override := l3policy.RateCaps{
		PacketsPerSecond:     req.L3MaxPacketsPerSecond,
		PacketBurst:          req.L3MaxPacketBurst,
		ConnectionsPerMinute: req.L3MaxConnectionsPerMinute,
		ConnectionBurst:      req.L3MaxConnectionBurst,
		MaxConcurrent:        req.L3MaxConcurrent,
		DNSQueriesPerMinute:  req.L3DNSQueriesPerMinute,
		DNSBurst:             req.L3DNSBurst,
	}
	if err := validateL3Overrides(override, l3CapsFromSettings(*settings)); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	existingPolicy, err := s.deps.Store.GetEngagementPolicy(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		def := defaultPolicy(id)
		existingPolicy = &def
	} else if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	campaignRulesJSON := existingPolicy.CampaignRulesJSON
	if req.CampaignRulesJSON != nil {
		campaignRulesJSON = *req.CampaignRulesJSON
	}
	capsJSON := existingPolicy.CapsJSON
	if req.CapsJSON != nil {
		capsJSON = *req.CapsJSON
	}
	stepUpClassesJSON := existingPolicy.StepUpClassesJSON
	if req.StepUpClassesJSON != nil {
		stepUpClassesJSON = *req.StepUpClassesJSON
	}
	allowedCapabilitiesJSON := existingPolicy.AllowedCapabilitiesJSON
	if req.AllowedCapabilitiesJSON != nil {
		allowedCapabilitiesJSON = *req.AllowedCapabilitiesJSON
	}
	now := s.deps.Now().UTC()
	p := domain.EngagementPolicy{
		EngagementID:              id,
		ApprovalMode:              req.ApprovalMode,
		PassiveSourcesEnabled:     normalizeStringList(req.PassiveSourcesEnabled),
		AllowedPacksTools:         normalizeStringList(req.AllowedPacksTools),
		MaxRatePerMin:             req.MaxRatePerMin,
		AutoWebResearch:           req.AutoWebResearch,
		CVEWatchEnabled:           req.CVEWatchEnabled,
		DefaultBudgetTokens:       req.DefaultBudgetTokens,
		L3GatewayEnabled:          req.L3GatewayEnabled,
		L3MaxPacketsPerSecond:     req.L3MaxPacketsPerSecond,
		L3MaxPacketBurst:          req.L3MaxPacketBurst,
		L3MaxConnectionsPerMinute: req.L3MaxConnectionsPerMinute,
		L3MaxConnectionBurst:      req.L3MaxConnectionBurst,
		L3MaxConcurrent:           req.L3MaxConcurrent,
		L3DNSQueriesPerMinute:     req.L3DNSQueriesPerMinute,
		L3DNSBurst:                req.L3DNSBurst,
		CloudEnabled:              req.CloudEnabled,
		Phase3Enabled:             req.Phase3Enabled,
		LabProfiles:               labProfiles,
		CampaignRulesJSON:         campaignRulesJSON,
		CapsJSON:                  capsJSON,
		StepUpClassesJSON:         stepUpClassesJSON,
		AllowedCapabilitiesJSON:   allowedCapabilitiesJSON,
		UpdatedAt:                 now,
	}
	if err := s.deps.Store.UpsertEngagementPolicy(r.Context(), p); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	s.recordOperatorAuditEvent(r, engagementPolicyAuditUpdated, map[string]any{
		"engagement_id":                 p.EngagementID,
		"approval_mode":                 string(p.ApprovalMode),
		"max_rate_per_min":              p.MaxRatePerMin,
		"auto_web_research":             p.AutoWebResearch,
		"cve_watch_enabled":             p.CVEWatchEnabled,
		"default_budget_tokens":         p.DefaultBudgetTokens,
		"passive_sources_count":         len(p.PassiveSourcesEnabled),
		"allowed_packs_tools_count":     len(p.AllowedPacksTools),
		"l3_gateway_enabled":            p.L3GatewayEnabled,
		"l3_max_packets_per_second":     p.L3MaxPacketsPerSecond,
		"l3_max_packet_burst":           p.L3MaxPacketBurst,
		"l3_max_connections_per_minute": p.L3MaxConnectionsPerMinute,
		"l3_max_connection_burst":       p.L3MaxConnectionBurst,
		"l3_max_concurrent":             p.L3MaxConcurrent,
		"l3_dns_queries_per_minute":     p.L3DNSQueriesPerMinute,
		"l3_dns_burst":                  p.L3DNSBurst,
		"cloud_enabled":                 p.CloudEnabled,
		"phase3_enabled":                p.Phase3Enabled,
		"lab_profiles_count":            len(p.LabProfiles),
	}, now)
	writeJSON(w, http.StatusOK, policyResponseFrom(p))
}
