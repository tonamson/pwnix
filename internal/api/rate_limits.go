package api

import (
	"context"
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
	"rtresearch/internal/store"
)

const rateLimitAuditSettingsUpdated = "rate_limit_settings_updated"

type rateLimitSettingsRequest struct {
	DefaultRequestsPerMinute          int  `json:"default_requests_per_minute"`
	DefaultBurst                      int  `json:"default_burst"`
	DefaultMaxConcurrent              int  `json:"default_max_concurrent"`
	DefaultDNSQueriesPerMinute        int  `json:"default_dns_queries_per_minute"`
	DefaultMaxRequestsPerRunPerDomain int  `json:"default_max_requests_per_run_per_domain"`
	DefaultL3PacketsPerSecond         *int `json:"default_l3_packets_per_second"`
	DefaultL3PacketBurst              *int `json:"default_l3_packet_burst"`
	DefaultL3ConnectionsPerMinute     *int `json:"default_l3_connections_per_minute"`
	DefaultL3ConnectionBurst          *int `json:"default_l3_connection_burst"`
	DefaultL3MaxConcurrent            *int `json:"default_l3_max_concurrent"`
	DefaultL3DNSQueriesPerMinute      *int `json:"default_l3_dns_queries_per_minute"`
	DefaultL3DNSBurst                 *int `json:"default_l3_dns_burst"`
}

type rateLimitSettingsResponse struct {
	DefaultRequestsPerMinute          int       `json:"default_requests_per_minute"`
	DefaultBurst                      int       `json:"default_burst"`
	DefaultMaxConcurrent              int       `json:"default_max_concurrent"`
	DefaultDNSQueriesPerMinute        int       `json:"default_dns_queries_per_minute"`
	DefaultMaxRequestsPerRunPerDomain int       `json:"default_max_requests_per_run_per_domain"`
	DefaultL3PacketsPerSecond         int       `json:"default_l3_packets_per_second"`
	DefaultL3PacketBurst              int       `json:"default_l3_packet_burst"`
	DefaultL3ConnectionsPerMinute     int       `json:"default_l3_connections_per_minute"`
	DefaultL3ConnectionBurst          int       `json:"default_l3_connection_burst"`
	DefaultL3MaxConcurrent            int       `json:"default_l3_max_concurrent"`
	DefaultL3DNSQueriesPerMinute      int       `json:"default_l3_dns_queries_per_minute"`
	DefaultL3DNSBurst                 int       `json:"default_l3_dns_burst"`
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
		DefaultL3PacketsPerSecond:         s.DefaultL3PacketsPerSecond,
		DefaultL3PacketBurst:              s.DefaultL3PacketBurst,
		DefaultL3ConnectionsPerMinute:     s.DefaultL3ConnectionsPerMinute,
		DefaultL3ConnectionBurst:          s.DefaultL3ConnectionBurst,
		DefaultL3MaxConcurrent:            s.DefaultL3MaxConcurrent,
		DefaultL3DNSQueriesPerMinute:      s.DefaultL3DNSQueriesPerMinute,
		DefaultL3DNSBurst:                 s.DefaultL3DNSBurst,
		UpdatedAt:                         s.UpdatedAt,
		UpdatedBy:                         s.UpdatedBy,
	}
}

func defaultRateLimitSettings() domain.RateLimitSettings {
	l3 := l3policy.Defaults()
	return domain.RateLimitSettings{
		DefaultRequestsPerMinute:          5,
		DefaultBurst:                      2,
		DefaultMaxConcurrent:              1,
		DefaultDNSQueriesPerMinute:        5,
		DefaultMaxRequestsPerRunPerDomain: 0,
		DefaultL3PacketsPerSecond:         l3.PacketsPerSecond,
		DefaultL3PacketBurst:              l3.PacketBurst,
		DefaultL3ConnectionsPerMinute:     l3.ConnectionsPerMinute,
		DefaultL3ConnectionBurst:          l3.ConnectionBurst,
		DefaultL3MaxConcurrent:            l3.MaxConcurrent,
		DefaultL3DNSQueriesPerMinute:      l3.DNSQueriesPerMinute,
		DefaultL3DNSBurst:                 l3.DNSBurst,
		UpdatedBy:                         "system",
	}
}

func l3CapsFromSettings(s domain.RateLimitSettings) l3policy.RateCaps {
	return l3policy.RateCaps{
		PacketsPerSecond:     s.DefaultL3PacketsPerSecond,
		PacketBurst:          s.DefaultL3PacketBurst,
		ConnectionsPerMinute: s.DefaultL3ConnectionsPerMinute,
		ConnectionBurst:      s.DefaultL3ConnectionBurst,
		MaxConcurrent:        s.DefaultL3MaxConcurrent,
		DNSQueriesPerMinute:  s.DefaultL3DNSQueriesPerMinute,
		DNSBurst:             s.DefaultL3DNSBurst,
	}
}

func l3CapsFromPolicy(p domain.EngagementPolicy) l3policy.RateCaps {
	return l3policy.RateCaps{
		PacketsPerSecond:     p.L3MaxPacketsPerSecond,
		PacketBurst:          p.L3MaxPacketBurst,
		ConnectionsPerMinute: p.L3MaxConnectionsPerMinute,
		ConnectionBurst:      p.L3MaxConnectionBurst,
		MaxConcurrent:        p.L3MaxConcurrent,
		DNSQueriesPerMinute:  p.L3DNSQueriesPerMinute,
		DNSBurst:             p.L3DNSBurst,
	}
}

func validateL3Defaults(c l3policy.RateCaps) error {
	checks := []struct {
		name  string
		value int
		max   int
	}{
		{"default_l3_packets_per_second", c.PacketsPerSecond, l3policy.MaxPacketsPerSecond},
		{"default_l3_packet_burst", c.PacketBurst, l3policy.MaxPacketBurst},
		{"default_l3_connections_per_minute", c.ConnectionsPerMinute, l3policy.MaxConnectionsPerMinute},
		{"default_l3_connection_burst", c.ConnectionBurst, l3policy.MaxConnectionBurst},
		{"default_l3_max_concurrent", c.MaxConcurrent, l3policy.MaxMaxConcurrent},
		{"default_l3_dns_queries_per_minute", c.DNSQueriesPerMinute, l3policy.MaxDNSQueriesPerMinute},
		{"default_l3_dns_burst", c.DNSBurst, l3policy.MaxDNSBurst},
	}
	for _, check := range checks {
		if check.value < 1 || check.value > check.max {
			return fmt.Errorf("%s must be between 1 and %d", check.name, check.max)
		}
	}
	return nil
}

func validateL3Overrides(override, global l3policy.RateCaps) error {
	if err := l3policy.ValidateOverrideCaps(override); err != nil {
		return err
	}
	normalizedGlobal, err := l3policy.EffectiveL3Rate(global, l3policy.RateCaps{})
	if err != nil {
		return fmt.Errorf("global L3 caps are invalid: %w", err)
	}
	checks := []struct {
		name   string
		value  int
		global int
	}{
		{"l3_max_packets_per_second", override.PacketsPerSecond, normalizedGlobal.PacketsPerSecond},
		{"l3_max_packet_burst", override.PacketBurst, normalizedGlobal.PacketBurst},
		{"l3_max_connections_per_minute", override.ConnectionsPerMinute, normalizedGlobal.ConnectionsPerMinute},
		{"l3_max_connection_burst", override.ConnectionBurst, normalizedGlobal.ConnectionBurst},
		{"l3_max_concurrent", override.MaxConcurrent, normalizedGlobal.MaxConcurrent},
		{"l3_dns_queries_per_minute", override.DNSQueriesPerMinute, normalizedGlobal.DNSQueriesPerMinute},
		{"l3_dns_burst", override.DNSBurst, normalizedGlobal.DNSBurst},
	}
	for _, check := range checks {
		if check.value > 0 && check.value > check.global {
			return fmt.Errorf("%s must not exceed the current global default %d", check.name, check.global)
		}
	}
	return nil
}

func (s *Server) recordOperatorAuditEvent(r *http.Request, kind string, payload map[string]any, ts time.Time) {
	s.recordOperatorAuditEventContext(r.Context(), kind, payload, ts)
}

// recordOperatorAuditEventContext is the context-only form used by shared
// validation helpers that also run outside an HTTP request (action executor).
func (s *Server) recordOperatorAuditEventContext(ctx context.Context, kind string, payload map[string]any, ts time.Time) {
	if s.deps.Store == nil {
		return
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	_, _ = s.deps.Store.AppendEvent(ctx, domain.Event{
		Ts:          ts,
		Kind:        kind,
		ActorType:   domain.EventActorOperator,
		PayloadJSON: string(b),
	})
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
		def := defaultRateLimitSettings()
		settings = &def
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
	current, err := s.deps.Store.GetRateLimitSettings(r.Context())
	if errors.Is(err, store.ErrNotFound) {
		def := defaultRateLimitSettings()
		current = &def
	} else if err != nil {
		writeStoreErr(w, err, "rate limit settings not found")
		return
	}
	settings := *current
	settings.DefaultRequestsPerMinute = req.DefaultRequestsPerMinute
	settings.DefaultBurst = req.DefaultBurst
	settings.DefaultMaxConcurrent = req.DefaultMaxConcurrent
	settings.DefaultDNSQueriesPerMinute = req.DefaultDNSQueriesPerMinute
	settings.DefaultMaxRequestsPerRunPerDomain = req.DefaultMaxRequestsPerRunPerDomain
	if req.DefaultL3PacketsPerSecond != nil {
		settings.DefaultL3PacketsPerSecond = *req.DefaultL3PacketsPerSecond
	}
	if req.DefaultL3PacketBurst != nil {
		settings.DefaultL3PacketBurst = *req.DefaultL3PacketBurst
	}
	if req.DefaultL3ConnectionsPerMinute != nil {
		settings.DefaultL3ConnectionsPerMinute = *req.DefaultL3ConnectionsPerMinute
	}
	if req.DefaultL3ConnectionBurst != nil {
		settings.DefaultL3ConnectionBurst = *req.DefaultL3ConnectionBurst
	}
	if req.DefaultL3MaxConcurrent != nil {
		settings.DefaultL3MaxConcurrent = *req.DefaultL3MaxConcurrent
	}
	if req.DefaultL3DNSQueriesPerMinute != nil {
		settings.DefaultL3DNSQueriesPerMinute = *req.DefaultL3DNSQueriesPerMinute
	}
	if req.DefaultL3DNSBurst != nil {
		settings.DefaultL3DNSBurst = *req.DefaultL3DNSBurst
	}
	if err := validateL3Defaults(l3CapsFromSettings(settings)); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	now := s.deps.Now().UTC()
	settings.UpdatedAt = now
	settings.UpdatedBy = "operator"
	if err := s.deps.Store.UpsertRateLimitSettings(r.Context(), settings); err != nil {
		writeStoreErr(w, err, "rate limit settings not found")
		return
	}
	s.recordOperatorAuditEvent(r, rateLimitAuditSettingsUpdated, map[string]any{
		"default_requests_per_minute":             settings.DefaultRequestsPerMinute,
		"default_burst":                           settings.DefaultBurst,
		"default_max_concurrent":                  settings.DefaultMaxConcurrent,
		"default_dns_queries_per_minute":          settings.DefaultDNSQueriesPerMinute,
		"default_max_requests_per_run_per_domain": settings.DefaultMaxRequestsPerRunPerDomain,
		"default_l3_packets_per_second":           settings.DefaultL3PacketsPerSecond,
		"default_l3_packet_burst":                 settings.DefaultL3PacketBurst,
		"default_l3_connections_per_minute":       settings.DefaultL3ConnectionsPerMinute,
		"default_l3_connection_burst":             settings.DefaultL3ConnectionBurst,
		"default_l3_max_concurrent":               settings.DefaultL3MaxConcurrent,
		"default_l3_dns_queries_per_minute":       settings.DefaultL3DNSQueriesPerMinute,
		"default_l3_dns_burst":                    settings.DefaultL3DNSBurst,
		"updated_by":                              settings.UpdatedBy,
	}, now)
	writeJSON(w, http.StatusOK, rateLimitSettingsResponseFrom(settings))
}

type l3RateCapsResponse struct {
	PacketsPerSecond     int `json:"packets_per_second"`
	PacketBurst          int `json:"packet_burst"`
	ConnectionsPerMinute int `json:"connections_per_minute"`
	ConnectionBurst      int `json:"connection_burst"`
	MaxConcurrent        int `json:"max_concurrent"`
	DNSQueriesPerMinute  int `json:"dns_queries_per_minute"`
	DNSBurst             int `json:"dns_burst"`
}

type effectiveL3RateResponse struct {
	EngagementID     string             `json:"engagement_id"`
	L3GatewayEnabled bool               `json:"l3_gateway_enabled"`
	Effective        l3RateCapsResponse `json:"effective"`
	Global           l3RateCapsResponse `json:"global"`
	Override         l3RateCapsResponse `json:"override"`
	Source           map[string]string  `json:"source"`
	Clamped          bool               `json:"clamped"`
}

func l3RateCapsResponseFrom(c l3policy.RateCaps) l3RateCapsResponse {
	return l3RateCapsResponse{
		PacketsPerSecond:     c.PacketsPerSecond,
		PacketBurst:          c.PacketBurst,
		ConnectionsPerMinute: c.ConnectionsPerMinute,
		ConnectionBurst:      c.ConnectionBurst,
		MaxConcurrent:        c.MaxConcurrent,
		DNSQueriesPerMinute:  c.DNSQueriesPerMinute,
		DNSBurst:             c.DNSBurst,
	}
}

func l3CapSource(global, override int) (string, bool) {
	switch {
	case override == 0:
		return "global", false
	case override > global:
		return "clamped", true
	default:
		return "override", false
	}
}

func (s *Server) getEffectiveL3Rate(w http.ResponseWriter, r *http.Request) {
	engagementID := strings.TrimSpace(r.URL.Query().Get("engagement_id"))
	if engagementID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "engagement_id is required")
		return
	}
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeStoreErr(w, err, "engagement not found")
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
	policy, err := s.deps.Store.GetEngagementPolicy(r.Context(), engagementID)
	if errors.Is(err, store.ErrNotFound) {
		def := defaultPolicy(engagementID)
		policy = &def
	} else if err != nil {
		writeStoreErr(w, err, "engagement policy not found")
		return
	}
	global := l3CapsFromSettings(*settings)
	override := l3CapsFromPolicy(*policy)
	effective, err := l3policy.EffectiveL3Rate(global, override)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	normalizedGlobal, err := l3policy.EffectiveL3Rate(global, l3policy.RateCaps{})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	source := map[string]string{}
	clamped := false
	recordSource := func(key string, globalValue, overrideValue int) {
		src, isClamped := l3CapSource(globalValue, overrideValue)
		source[key] = src
		if isClamped {
			clamped = true
		}
	}
	recordSource("packets_per_second", normalizedGlobal.PacketsPerSecond, override.PacketsPerSecond)
	recordSource("packet_burst", normalizedGlobal.PacketBurst, override.PacketBurst)
	recordSource("connections_per_minute", normalizedGlobal.ConnectionsPerMinute, override.ConnectionsPerMinute)
	recordSource("connection_burst", normalizedGlobal.ConnectionBurst, override.ConnectionBurst)
	recordSource("max_concurrent", normalizedGlobal.MaxConcurrent, override.MaxConcurrent)
	recordSource("dns_queries_per_minute", normalizedGlobal.DNSQueriesPerMinute, override.DNSQueriesPerMinute)
	recordSource("dns_burst", normalizedGlobal.DNSBurst, override.DNSBurst)
	writeJSON(w, http.StatusOK, effectiveL3RateResponse{
		EngagementID:     engagementID,
		L3GatewayEnabled: policy.L3GatewayEnabled,
		Effective:        l3RateCapsResponseFrom(effective),
		Global:           l3RateCapsResponseFrom(normalizedGlobal),
		Override:         l3RateCapsResponseFrom(override),
		Source:           source,
		Clamped:          clamped,
	})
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
