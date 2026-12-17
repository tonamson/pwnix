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

type rateLimitSettingsRequest struct {
	DefaultRequestsPerMinute          int `json:"default_requests_per_minute"`
	DefaultBurst                      int `json:"default_burst"`
	DefaultMaxConcurrent              int `json:"default_max_concurrent"`
	DefaultDNSQueriesPerMinute        int `json:"default_dns_queries_per_minute"`
	DefaultMaxRequestsPerRunPerDomain int `json:"default_max_requests_per_run_per_domain"`
}

type rateLimitSettingsResponse struct {
	DefaultRequestsPerMinute          int       `json:"default_requests_per_minute"`
	DefaultBurst                      int       `json:"default_burst"`
	DefaultMaxConcurrent              int       `json:"default_max_concurrent"`
	DefaultDNSQueriesPerMinute        int       `json:"default_dns_queries_per_minute"`
	DefaultMaxRequestsPerRunPerDomain int       `json:"default_max_requests_per_run_per_domain"`
	UpdatedAt                         time.Time `json:"updated_at"`
	UpdatedBy                         string    `json:"updated_by"`
}

func rateLimitSettingsResponseFrom(s domain.RateLimitSettings) rateLimitSettingsResponse {
	return rateLimitSettingsResponse{
		DefaultRequestsPerMinute:          s.DefaultRequestsPerMinute,
		DefaultBurst:                      s.DefaultBurst,
		DefaultMaxConcurrent:              s.DefaultMaxConcurrent,
		DefaultDNSQueriesPerMinute:        s.DefaultDNSQueriesPerMinute,
		DefaultMaxRequestsPerRunPerDomain: s.DefaultMaxRequestsPerRunPerDomain,
		UpdatedAt:                         s.UpdatedAt,
		UpdatedBy:                         s.UpdatedBy,
	}
}

func validateRateLimitSettingsRequest(req rateLimitSettingsRequest) error {
	if req.DefaultRequestsPerMinute <= 0 {
		return errors.New("default_requests_per_minute must be positive")
	}
	if req.DefaultBurst <= 0 {
		return errors.New("default_burst must be positive")
	}
	if req.DefaultMaxConcurrent <= 0 {
		return errors.New("default_max_concurrent must be positive")
	}
	if req.DefaultDNSQueriesPerMinute < 0 {
		return errors.New("default_dns_queries_per_minute must not be negative")
	}
	if req.DefaultMaxRequestsPerRunPerDomain < 0 {
		return errors.New("default_max_requests_per_run_per_domain must not be negative")
	}
	return nil
}

func (s *Server) getRateLimitSettings(w http.ResponseWriter, r *http.Request) {
	settings, err := s.deps.Store.GetRateLimitSettings(r.Context())
	if errors.Is(err, store.ErrNotFound) {
		// Migration seeds the singleton row; fall back to the documented
		// defaults if the row is somehow absent.
		settings = &domain.RateLimitSettings{
			DefaultRequestsPerMinute:          5,
			DefaultBurst:                      2,
			DefaultMaxConcurrent:              1,
			DefaultDNSQueriesPerMinute:        5,
			DefaultMaxRequestsPerRunPerDomain: 0,
			UpdatedBy:                         "system",
		}
	} else if err != nil {
		writeStoreErr(w, err, "rate limit settings not found")
		return
	}
	writeJSON(w, http.StatusOK, rateLimitSettingsResponseFrom(*settings))
}

func (s *Server) updateRateLimitSettings(w http.ResponseWriter, r *http.Request) {
	var req rateLimitSettingsRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if err := validateRateLimitSettingsRequest(req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	settings := domain.RateLimitSettings{
		DefaultRequestsPerMinute:          req.DefaultRequestsPerMinute,
		DefaultBurst:                      req.DefaultBurst,
		DefaultMaxConcurrent:              req.DefaultMaxConcurrent,
		DefaultDNSQueriesPerMinute:        req.DefaultDNSQueriesPerMinute,
		DefaultMaxRequestsPerRunPerDomain: req.DefaultMaxRequestsPerRunPerDomain,
		UpdatedAt:                         s.deps.Now().UTC(),
		UpdatedBy:                         "operator",
	}
	if err := s.deps.Store.UpsertRateLimitSettings(r.Context(), settings); err != nil {
		writeStoreErr(w, err, "rate limit settings not found")
		return
	}
	writeJSON(w, http.StatusOK, rateLimitSettingsResponseFrom(settings))
}

type rateLimitRuleRequest struct {
	Pattern                    string `json:"pattern"`
	RequestsPerMinute          int    `json:"requests_per_minute"`
	Burst                      int    `json:"burst"`
	MaxConcurrent              int    `json:"max_concurrent"`
	DNSQueriesPerMinute        int    `json:"dns_queries_per_minute"`
	MaxRequestsPerRunPerDomain int    `json:"max_requests_per_run_per_domain"`
	Enabled                    *bool  `json:"enabled"`
	Note                       string `json:"note"`
}

type rateLimitRuleResponse struct {
	ID                         string    `json:"id"`
	Pattern                    string    `json:"pattern"`
	RequestsPerMinute          int       `json:"requests_per_minute"`
	Burst                      int       `json:"burst"`
	MaxConcurrent              int       `json:"max_concurrent"`
	DNSQueriesPerMinute        int       `json:"dns_queries_per_minute"`
	MaxRequestsPerRunPerDomain int       `json:"max_requests_per_run_per_domain"`
	Enabled                    bool      `json:"enabled"`
	Note                       string    `json:"note"`
	UpdatedAt                  time.Time `json:"updated_at"`
}

func rateLimitRuleResponseFrom(r domain.RateLimitRule) rateLimitRuleResponse {
	return rateLimitRuleResponse{
		ID: r.ID, Pattern: r.Pattern, RequestsPerMinute: r.RequestsPerMinute,
		Burst: r.Burst, MaxConcurrent: r.MaxConcurrent,
		DNSQueriesPerMinute:        r.DNSQueriesPerMinute,
		MaxRequestsPerRunPerDomain: r.MaxRequestsPerRunPerDomain,
		Enabled:                    r.Enabled, Note: r.Note, UpdatedAt: r.UpdatedAt,
	}
}

// validateRateLimitRuleRequest validates a rule payload and returns the
// normalized (trimmed, lowercased) pattern.
func validateRateLimitRuleRequest(req rateLimitRuleRequest) (string, error) {
	pattern := strings.ToLower(strings.TrimSpace(req.Pattern))
	if pattern == "" {
		return "", errors.New("pattern is required")
	}
	if strings.ContainsAny(pattern, " \t\r\n") {
		return "", errors.New("pattern must not contain whitespace")
	}
	if req.RequestsPerMinute <= 0 {
		return "", errors.New("requests_per_minute must be positive")
	}
	if req.Burst <= 0 {
		return "", errors.New("burst must be positive")
	}
	if req.MaxConcurrent <= 0 {
		return "", errors.New("max_concurrent must be positive")
	}
	if req.DNSQueriesPerMinute < 0 {
		return "", errors.New("dns_queries_per_minute must not be negative")
	}
	if req.MaxRequestsPerRunPerDomain < 0 {
		return "", errors.New("max_requests_per_run_per_domain must not be negative")
	}
	return pattern, nil
}

func enabledOrDefault(enabled *bool) bool {
	if enabled == nil {
		return true
	}
	return *enabled
}

func (s *Server) listRateLimitRules(w http.ResponseWriter, r *http.Request) {
	rules, err := s.deps.Store.ListRateLimitRules(r.Context())
	if err != nil {
		writeStoreErr(w, err, "rate limit rule not found")
		return
	}
	out := make([]rateLimitRuleResponse, 0, len(rules))
	for _, rule := range rules {
		out = append(out, rateLimitRuleResponseFrom(rule))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) createRateLimitRule(w http.ResponseWriter, r *http.Request) {
	var req rateLimitRuleRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	pattern, err := validateRateLimitRuleRequest(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	rule := domain.RateLimitRule{
		ID:                         uuid.NewString(),
		Pattern:                    pattern,
		RequestsPerMinute:          req.RequestsPerMinute,
		Burst:                      req.Burst,
		MaxConcurrent:              req.MaxConcurrent,
		DNSQueriesPerMinute:        req.DNSQueriesPerMinute,
		MaxRequestsPerRunPerDomain: req.MaxRequestsPerRunPerDomain,
		Enabled:                    enabledOrDefault(req.Enabled),
		Note:                       strings.TrimSpace(req.Note),
		UpdatedAt:                  s.deps.Now().UTC(),
	}
	if err := s.deps.Store.CreateRateLimitRule(r.Context(), rule); err != nil {
		writeStoreErr(w, err, "rate limit rule not found")
		return
	}
	writeJSON(w, http.StatusCreated, rateLimitRuleResponseFrom(rule))
}

func (s *Server) updateRateLimitRule(w http.ResponseWriter, r *http.Request) {
	var req rateLimitRuleRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	pattern, err := validateRateLimitRuleRequest(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	rule := domain.RateLimitRule{
		ID:                         chi.URLParam(r, "id"),
		Pattern:                    pattern,
		RequestsPerMinute:          req.RequestsPerMinute,
		Burst:                      req.Burst,
		MaxConcurrent:              req.MaxConcurrent,
		DNSQueriesPerMinute:        req.DNSQueriesPerMinute,
		MaxRequestsPerRunPerDomain: req.MaxRequestsPerRunPerDomain,
		Enabled:                    enabledOrDefault(req.Enabled),
		Note:                       strings.TrimSpace(req.Note),
		UpdatedAt:                  s.deps.Now().UTC(),
	}
	if err := s.deps.Store.UpdateRateLimitRule(r.Context(), rule); err != nil {
		writeStoreErr(w, err, "rate limit rule not found")
		return
	}
	writeJSON(w, http.StatusOK, rateLimitRuleResponseFrom(rule))
}

func (s *Server) deleteRateLimitRule(w http.ResponseWriter, r *http.Request) {
	if err := s.deps.Store.DeleteRateLimitRule(r.Context(), chi.URLParam(r, "id")); err != nil {
		writeStoreErr(w, err, "rate limit rule not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
