package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"rtresearch/internal/domain"
	"rtresearch/internal/store"
)

type engagementRequest struct {
	Name         string `json:"name"`
	Client       string `json:"client"`
	ContractRef  string `json:"contract_ref"`
	AuthorizedBy string `json:"authorized_by"`
	ValidFrom    string `json:"valid_from"`
	ValidTo      string `json:"valid_to"`
	Notes        string `json:"notes"`
}

type engagementResponse struct {
	ID           string                  `json:"id"`
	Name         string                  `json:"name"`
	Client       string                  `json:"client"`
	ContractRef  string                  `json:"contract_ref"`
	AuthorizedBy string                  `json:"authorized_by"`
	ValidFrom    time.Time               `json:"valid_from"`
	ValidTo      time.Time               `json:"valid_to"`
	Status       domain.EngagementStatus `json:"status"`
	Notes        string                  `json:"notes"`
	CreatedAt    time.Time               `json:"created_at"`
	UpdatedAt    time.Time               `json:"updated_at"`
}

func engagementResponseFrom(e domain.Engagement) engagementResponse {
	return engagementResponse{
		ID: e.ID, Name: e.Name, Client: e.Client, ContractRef: e.ContractRef,
		AuthorizedBy: e.AuthorizedBy, ValidFrom: e.ValidFrom, ValidTo: e.ValidTo,
		Status: e.Status, Notes: e.Notes, CreatedAt: e.CreatedAt, UpdatedAt: e.UpdatedAt,
	}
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
	now := s.deps.Now().UTC()
	e := domain.Engagement{
		ID:           uuid.NewString(),
		Name:         strings.TrimSpace(req.Name),
		Client:       strings.TrimSpace(req.Client),
		ContractRef:  strings.TrimSpace(req.ContractRef),
		AuthorizedBy: strings.TrimSpace(req.AuthorizedBy),
		Notes:        strings.TrimSpace(req.Notes),
		ValidFrom:    from,
		ValidTo:      to,
		Status:       domain.EngagementDraft,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := s.deps.Store.CreateEngagement(r.Context(), e); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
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
	existing.Name = strings.TrimSpace(req.Name)
	existing.Client = strings.TrimSpace(req.Client)
	existing.ContractRef = strings.TrimSpace(req.ContractRef)
	existing.AuthorizedBy = strings.TrimSpace(req.AuthorizedBy)
	existing.Notes = strings.TrimSpace(req.Notes)
	existing.ValidFrom = from
	existing.ValidTo = to
	existing.UpdatedAt = s.deps.Now().UTC()
	if err := s.deps.Store.UpdateEngagement(r.Context(), *existing); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	writeJSON(w, http.StatusOK, engagementResponseFrom(*existing))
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
	ApprovalMode          domain.ApprovalMode `json:"approval_mode"`
	PassiveSourcesEnabled []string            `json:"passive_sources_enabled"`
	AllowedPacksTools     []string            `json:"allowed_packs_tools"`
	MaxRatePerMin         int                 `json:"max_rate_per_min"`
	AutoWebResearch       bool                `json:"auto_web_research"`
	CVEWatchEnabled       bool                `json:"cve_watch_enabled"`
	DefaultBudgetTokens   int                 `json:"default_budget_tokens"`
}

type policyResponse struct {
	EngagementID          string              `json:"engagement_id"`
	ApprovalMode          domain.ApprovalMode `json:"approval_mode"`
	PassiveSourcesEnabled []string            `json:"passive_sources_enabled"`
	AllowedPacksTools     []string            `json:"allowed_packs_tools"`
	MaxRatePerMin         int                 `json:"max_rate_per_min"`
	AutoWebResearch       bool                `json:"auto_web_research"`
	CVEWatchEnabled       bool                `json:"cve_watch_enabled"`
	DefaultBudgetTokens   int                 `json:"default_budget_tokens"`
	UpdatedAt             time.Time           `json:"updated_at"`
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
		EngagementID:          p.EngagementID,
		ApprovalMode:          p.ApprovalMode,
		PassiveSourcesEnabled: normalizeStringList(p.PassiveSourcesEnabled),
		AllowedPacksTools:     normalizeStringList(p.AllowedPacksTools),
		MaxRatePerMin:         p.MaxRatePerMin,
		AutoWebResearch:       p.AutoWebResearch,
		CVEWatchEnabled:       p.CVEWatchEnabled,
		DefaultBudgetTokens:   p.DefaultBudgetTokens,
		UpdatedAt:             p.UpdatedAt,
	}
}

func defaultPolicy(engagementID string) domain.EngagementPolicy {
	return domain.EngagementPolicy{
		EngagementID:          engagementID,
		ApprovalMode:          domain.ApprovalModeRiskBased,
		PassiveSourcesEnabled: []string{},
		AllowedPacksTools:     []string{},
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
	p := domain.EngagementPolicy{
		EngagementID:          id,
		ApprovalMode:          req.ApprovalMode,
		PassiveSourcesEnabled: normalizeStringList(req.PassiveSourcesEnabled),
		AllowedPacksTools:     normalizeStringList(req.AllowedPacksTools),
		MaxRatePerMin:         req.MaxRatePerMin,
		AutoWebResearch:       req.AutoWebResearch,
		CVEWatchEnabled:       req.CVEWatchEnabled,
		DefaultBudgetTokens:   req.DefaultBudgetTokens,
		UpdatedAt:             s.deps.Now().UTC(),
	}
	if err := s.deps.Store.UpsertEngagementPolicy(r.Context(), p); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	writeJSON(w, http.StatusOK, policyResponseFrom(p))
}
