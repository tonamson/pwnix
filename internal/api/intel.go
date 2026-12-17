package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"rtresearch/internal/domain"
	"rtresearch/internal/engine"
	"rtresearch/internal/intel"
	"rtresearch/internal/store"
)

// IntelConnectivityTester tests a configured intel/search provider without
// leaking API keys or upstream response bodies. Production uses
// NewIntelConnectivityTester; tests inject a fake.
type IntelConnectivityTester interface {
	TestConnection(ctx context.Context, provider domain.IntelProvider, apiKey string) (IntelTestResult, error)
}

// IntelTestResult is the sanitized outcome of a provider connectivity probe.
type IntelTestResult struct {
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

type defaultIntelConnectivityTester struct {
	client *intel.Client
}

// NewIntelConnectivityTester builds the production connectivity tester using
// the safe intel HTTP client. A nil client uses secure production defaults.
func NewIntelConnectivityTester(client *intel.Client) IntelConnectivityTester {
	return &defaultIntelConnectivityTester{client: client}
}

func (t *defaultIntelConnectivityTester) TestConnection(ctx context.Context, provider domain.IntelProvider, apiKey string) (IntelTestResult, error) {
	if err := intel.ProbeProvider(ctx, t.client, provider, apiKey); err != nil {
		return IntelTestResult{}, err
	}
	return IntelTestResult{OK: true, Detail: "connection ok"}, nil
}

const (
	intelCacheTTLMaxSeconds = 86400
	intelFreshSinceMinDays  = 1
	intelFreshSinceMaxDays  = 30
	intelWatchMinHours      = 1
	intelWatchMaxHours      = 168
	intelQuotaMinPerMinute  = 1
	intelQuotaMaxPerMinute  = 600
	intelMaxAllowlistHosts  = 200
	intelProviderNameMax    = 120
	intelMaxBaseURLLength   = 2048
	intelTestDetailMaxRunes = 240
)

var (
	intelAuditSettingsUpdated = "cve_research_settings_updated"
	intelAuditProviderCreated = "cve_research_provider_created"
	intelAuditProviderUpdated = "cve_research_provider_updated"
	intelAuditProviderDeleted = "cve_research_provider_deleted"
	intelAuditProviderTested  = "cve_research_provider_tested"
	intelAuditWatchRequested  = "cve_watch_run_requested"

	intelHeaderNameRe = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")
	intelHostnameRe   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)
)

const (
	intelProviderConfigNameKey      = "name"
	intelProviderConfigHeadersKey   = "extra_header_names"
	intelProviderConfigEncryptedKey = "extra_headers_encrypted"
)

func defaultIntelSettings() domain.IntelSettings {
	return domain.IntelSettings{
		EnabledSourcesJSON:    "[]",
		CacheTTLSec:           3600,
		FreshSinceDays:        7,
		AutoWebResearch:       false,
		WatchIntervalHours:    24,
		ResearchAllowlistJSON: "[]",
		DefaultQuotaPerMinute: 30,
	}
}

type intelProviderResponse struct {
	ID               string                   `json:"id"`
	Kind             domain.IntelProviderKind `json:"kind"`
	Name             string                   `json:"name"`
	BaseURL          string                   `json:"base_url"`
	Enabled          bool                     `json:"enabled"`
	APIKeySet        bool                     `json:"api_key_set"`
	APIKeyMasked     string                   `json:"api_key_masked"`
	ExtraHeaders     map[string]string        `json:"extra_headers"`
	ExtraHeaderNames []string                 `json:"extra_header_names"`
	CreatedAt        time.Time                `json:"created_at"`
	UpdatedAt        time.Time                `json:"updated_at"`
}

type intelSettingsResponse struct {
	EnabledSources        []string                `json:"enabled_sources"`
	CacheTTLSec           int                     `json:"cache_ttl_sec"`
	FreshSinceDays        int                     `json:"fresh_since_days"`
	AutoWebResearch       bool                    `json:"auto_web_research"`
	WatchIntervalHours    int                     `json:"watch_interval_hours"`
	ResearchAllowlist     []string                `json:"research_allowlist"`
	DefaultQuotaPerMinute int                     `json:"default_quota_per_minute"`
	UpdatedAt             time.Time               `json:"updated_at"`
	Providers             []intelProviderResponse `json:"providers"`
}

type intelSettingsRequest struct {
	EnabledSources        *[]string `json:"enabled_sources"`
	CacheTTLSec           *int      `json:"cache_ttl_sec"`
	FreshSinceDays        *int      `json:"fresh_since_days"`
	AutoWebResearch       *bool     `json:"auto_web_research"`
	WatchIntervalHours    *int      `json:"watch_interval_hours"`
	ResearchAllowlist     *[]string `json:"research_allowlist"`
	DefaultQuotaPerMinute *int      `json:"default_quota_per_minute"`
}

type intelProviderCreateRequest struct {
	Kind              domain.IntelProviderKind `json:"kind"`
	Name              string                   `json:"name"`
	BaseURL           string                   `json:"base_url"`
	APIKey            string                   `json:"api_key"`
	Enabled           *bool                    `json:"enabled"`
	ExtraHeaders      map[string]string        `json:"extra_headers"`
	ClearExtraHeaders bool                     `json:"clear_extra_headers"`
	ClearAPIKey       bool                     `json:"clear_api_key"`
}

type intelProviderUpdateRequest struct {
	Kind              *domain.IntelProviderKind `json:"kind"`
	Name              *string                   `json:"name"`
	BaseURL           *string                   `json:"base_url"`
	APIKey            string                    `json:"api_key"`
	Enabled           *bool                     `json:"enabled"`
	ExtraHeaders      map[string]string         `json:"extra_headers"`
	ClearExtraHeaders bool                      `json:"clear_extra_headers"`
	ClearAPIKey       bool                      `json:"clear_api_key"`
}

// parsedIntelProviderConfig is the API-owned metadata embedded in the opaque
// intel_providers.config_json column: provider display name plus extra header
// metadata. Extra header values are AES-GCM sealed (base64) so auth headers
// are never stored or returned in plaintext.
type parsedIntelProviderConfig struct {
	raw              map[string]any
	name             string
	headerNames      []string
	headersEncrypted string
}

func parseIntelProviderConfig(rawJSON string) parsedIntelProviderConfig {
	cfg := parsedIntelProviderConfig{raw: map[string]any{}}
	if trimmed := strings.TrimSpace(rawJSON); trimmed != "" {
		var m map[string]any
		if err := json.Unmarshal([]byte(trimmed), &m); err == nil && m != nil {
			cfg.raw = m
		}
	}
	if v, ok := cfg.raw[intelProviderConfigNameKey].(string); ok {
		cfg.name = v
	}
	if v, ok := cfg.raw[intelProviderConfigEncryptedKey].(string); ok {
		cfg.headersEncrypted = v
	}
	switch v := cfg.raw[intelProviderConfigHeadersKey].(type) {
	case []any:
		seen := map[string]bool{}
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				continue
			}
			s = strings.TrimSpace(s)
			if s == "" || seen[s] {
				continue
			}
			seen[s] = true
			cfg.headerNames = append(cfg.headerNames, s)
		}
	case []string:
		seen := map[string]bool{}
		for _, item := range v {
			s := strings.TrimSpace(item)
			if s == "" || seen[s] {
				continue
			}
			seen[s] = true
			cfg.headerNames = append(cfg.headerNames, s)
		}
	}
	sort.Strings(cfg.headerNames)
	return cfg
}

func (c parsedIntelProviderConfig) encode() (string, error) {
	out := make(map[string]any, len(c.raw)+3)
	for k, v := range c.raw {
		out[k] = v
	}
	if c.name != "" {
		out[intelProviderConfigNameKey] = c.name
	} else {
		delete(out, intelProviderConfigNameKey)
	}
	if len(c.headerNames) > 0 {
		out[intelProviderConfigHeadersKey] = c.headerNames
	} else {
		delete(out, intelProviderConfigHeadersKey)
	}
	if c.headersEncrypted != "" {
		out[intelProviderConfigEncryptedKey] = c.headersEncrypted
	} else {
		delete(out, intelProviderConfigEncryptedKey)
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "", fmt.Errorf("encode intel provider config: %w", err)
	}
	return string(b), nil
}

func intelProviderResponseFrom(p domain.IntelProvider) intelProviderResponse {
	cfg := parseIntelProviderConfig(p.ConfigJSON)
	name := strings.TrimSpace(cfg.name)
	if name == "" {
		name = string(p.Kind)
	}
	names := append([]string{}, cfg.headerNames...)
	headers := make(map[string]string, len(names))
	for _, n := range names {
		headers[n] = "****"
	}
	masked := ""
	if len(p.APIKeyEncrypted) > 0 {
		masked = "****"
	}
	return intelProviderResponse{
		ID:               p.ID,
		Kind:             p.Kind,
		Name:             name,
		BaseURL:          p.BaseURL,
		Enabled:          p.Enabled,
		APIKeySet:        len(p.APIKeyEncrypted) > 0,
		APIKeyMasked:     masked,
		ExtraHeaders:     headers,
		ExtraHeaderNames: names,
		CreatedAt:        p.CreatedAt,
		UpdatedAt:        p.UpdatedAt,
	}
}

func parseEnabledSources(raw string) []string {
	v := strings.TrimSpace(raw)
	if v == "" || v == "[]" || v == "null" {
		return intel.KnownSources()
	}
	var list []string
	if err := json.Unmarshal([]byte(v), &list); err != nil || len(list) == 0 {
		return intel.KnownSources()
	}
	out := make([]string, 0, len(list))
	seen := map[string]bool{}
	for _, item := range list {
		canonical, ok := intel.CanonicalSource(item)
		if !ok || seen[canonical] {
			continue
		}
		seen[canonical] = true
		out = append(out, canonical)
	}
	if len(out) == 0 {
		return intel.KnownSources()
	}
	return out
}

func normalizeEnabledSources(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, item := range in {
		canonical, ok := intel.CanonicalSource(item)
		if !ok {
			return nil, fmt.Errorf("unknown intel source %q", strings.TrimSpace(item))
		}
		if seen[canonical] {
			continue
		}
		seen[canonical] = true
		out = append(out, canonical)
	}
	return out, nil
}

func parseResearchAllowlist(raw string) []string {
	v := strings.TrimSpace(raw)
	if v == "" || v == "[]" || v == "null" {
		return []string{}
	}
	var list []string
	if err := json.Unmarshal([]byte(v), &list); err != nil {
		return []string{}
	}
	if list == nil {
		return []string{}
	}
	return list
}

func normalizeResearchHost(raw string) (string, error) {
	entry := strings.ToLower(strings.TrimSpace(raw))
	if entry == "" {
		return "", errors.New("research allowlist entries must not be empty")
	}
	if strings.Contains(entry, "://") {
		return "", fmt.Errorf("research allowlist entry %q must be a hostname without scheme", raw)
	}
	if strings.ContainsAny(entry, "/?#@\\ \t\r\n") {
		return "", fmt.Errorf("research allowlist entry %q must be a hostname only", raw)
	}
	entry = strings.TrimPrefix(entry, "*.")
	entry = strings.TrimSuffix(entry, ".")
	if entry == "" || entry == "*" || len(entry) > 253 {
		return "", fmt.Errorf("invalid research allowlist host %q", raw)
	}
	if ip := net.ParseIP(entry); ip != nil {
		return ip.String(), nil
	}
	if strings.Contains(entry, ":") || !intelHostnameRe.MatchString(entry) {
		return "", fmt.Errorf("invalid research allowlist host %q", raw)
	}
	return entry, nil
}

func normalizeResearchAllowlist(in []string) ([]string, error) {
	if len(in) > intelMaxAllowlistHosts {
		return nil, fmt.Errorf("research allowlist may contain at most %d hosts", intelMaxAllowlistHosts)
	}
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, raw := range in {
		host, err := normalizeResearchHost(raw)
		if err != nil {
			return nil, err
		}
		if seen[host] {
			continue
		}
		seen[host] = true
		out = append(out, host)
	}
	return out, nil
}

func validateIntelSettingsRanges(st domain.IntelSettings) error {
	if st.CacheTTLSec < 0 || st.CacheTTLSec > intelCacheTTLMaxSeconds {
		return fmt.Errorf("cache_ttl_sec must be between 0 and %d", intelCacheTTLMaxSeconds)
	}
	if st.FreshSinceDays < intelFreshSinceMinDays || st.FreshSinceDays > intelFreshSinceMaxDays {
		return fmt.Errorf("fresh_since_days must be between %d and %d", intelFreshSinceMinDays, intelFreshSinceMaxDays)
	}
	if st.WatchIntervalHours < intelWatchMinHours || st.WatchIntervalHours > intelWatchMaxHours {
		return fmt.Errorf("watch_interval_hours must be between %d and %d", intelWatchMinHours, intelWatchMaxHours)
	}
	if st.DefaultQuotaPerMinute < intelQuotaMinPerMinute || st.DefaultQuotaPerMinute > intelQuotaMaxPerMinute {
		return fmt.Errorf("default_quota_per_minute must be between %d and %d", intelQuotaMinPerMinute, intelQuotaMaxPerMinute)
	}
	return nil
}

func validateIntelProviderName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if len(name) > intelProviderNameMax {
		return "", fmt.Errorf("name must be at most %d characters", intelProviderNameMax)
	}
	if strings.ContainsAny(name, "\r\n\x00") {
		return "", errors.New("name contains unsupported control characters")
	}
	return name, nil
}

func validateIntelBaseURL(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", nil
	}
	if len(v) > intelMaxBaseURLLength || strings.ContainsAny(v, "\r\n\t\x00 ") {
		return "", errors.New("base_url is invalid")
	}
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return "", errors.New("base_url must be an https URL")
	}
	if u.User != nil {
		return "", errors.New("base_url must not include userinfo")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("base_url must not include query or fragment")
	}
	return strings.TrimRight(v, "/"), nil
}

func validateIntelExtraHeaders(headers map[string]string) error {
	for key, value := range headers {
		if key == "" || len(key) > 128 || !intelHeaderNameRe.MatchString(key) {
			return errors.New("extra_headers contains an invalid header name")
		}
		if strings.EqualFold(key, "Host") {
			return errors.New("extra_headers must not override Host")
		}
		if len(value) > 4096 || strings.ContainsAny(value, "\r\n\x00") {
			return errors.New("extra_headers contains an invalid header value")
		}
	}
	return nil
}

func (s *Server) sealIntelAPIKey(apiKey string) ([]byte, error) {
	if apiKey == "" {
		return nil, nil
	}
	if s.deps.Sealer == nil {
		return nil, errors.New("sealer is not configured")
	}
	return s.deps.Sealer.Seal([]byte(apiKey))
}

func (s *Server) decryptIntelAPIKey(p domain.IntelProvider) (string, error) {
	if len(p.APIKeyEncrypted) == 0 {
		return "", nil
	}
	if s.deps.Sealer == nil {
		return "", errors.New("sealer is not configured")
	}
	plain, err := s.deps.Sealer.Open(p.APIKeyEncrypted)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(plain)), nil
}

func (s *Server) sealIntelExtraHeaders(headers map[string]string) (string, []string, error) {
	names := make([]string, 0, len(headers))
	if len(headers) == 0 {
		return "", names, nil
	}
	if s.deps.Sealer == nil {
		return "", nil, errors.New("sealer is not configured")
	}
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	raw, err := json.Marshal(headers)
	if err != nil {
		return "", nil, err
	}
	sealed, err := s.deps.Sealer.Seal(raw)
	if err != nil {
		return "", nil, err
	}
	return base64.StdEncoding.EncodeToString(sealed), names, nil
}

func (s *Server) openIntelExtraHeaders(encoded string) (map[string]string, error) {
	out := map[string]string{}
	if strings.TrimSpace(encoded) == "" {
		return out, nil
	}
	if s.deps.Sealer == nil {
		return nil, errors.New("sealer is not configured")
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, errors.New("invalid encrypted headers")
	}
	plain, err := s.deps.Sealer.Open(raw)
	if err != nil {
		return nil, err
	}
	if len(plain) > 0 {
		if err := json.Unmarshal(plain, &out); err != nil {
			return nil, errors.New("invalid encrypted headers")
		}
	}
	if out == nil {
		out = map[string]string{}
	}
	return out, nil
}

func (s *Server) intelSettingsResponseFor(ctx context.Context, st domain.IntelSettings) (intelSettingsResponse, error) {
	providers, err := s.deps.Store.ListIntelProviders(ctx)
	if err != nil {
		return intelSettingsResponse{}, err
	}
	resp := intelSettingsResponse{
		EnabledSources:        parseEnabledSources(st.EnabledSourcesJSON),
		CacheTTLSec:           st.CacheTTLSec,
		FreshSinceDays:        st.FreshSinceDays,
		AutoWebResearch:       st.AutoWebResearch,
		WatchIntervalHours:    st.WatchIntervalHours,
		ResearchAllowlist:     parseResearchAllowlist(st.ResearchAllowlistJSON),
		DefaultQuotaPerMinute: st.DefaultQuotaPerMinute,
		UpdatedAt:             st.UpdatedAt,
		Providers:             make([]intelProviderResponse, 0, len(providers)),
	}
	for _, p := range providers {
		resp.Providers = append(resp.Providers, intelProviderResponseFrom(p))
	}
	return resp, nil
}

func (s *Server) recordIntelAuditEvent(r *http.Request, kind string, payload map[string]any, ts time.Time) {
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	_, _ = s.deps.Store.AppendEvent(r.Context(), domain.Event{
		Ts:          ts,
		Kind:        kind,
		ActorType:   domain.EventActorOperator,
		PayloadJSON: string(b),
	})
}

func sanitizeIntelText(text string, known ...string) string {
	out := intel.RedactSecrets(text, known)
	out = strings.NewReplacer("\r", " ", "\n", " ", "\t", " ").Replace(out)
	out = strings.Join(strings.Fields(out), " ")
	runes := []rune(out)
	if len(runes) > intelTestDetailMaxRunes {
		out = string(runes[:intelTestDetailMaxRunes])
	}
	return strings.TrimSpace(out)
}

func (s *Server) getIntelSettings(w http.ResponseWriter, r *http.Request) {
	st, err := s.deps.Store.GetIntelSettings(r.Context())
	if errors.Is(err, store.ErrNotFound) {
		def := defaultIntelSettings()
		st = &def
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	resp, err := s.intelSettingsResponseFor(r.Context(), *st)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) updateIntelSettings(w http.ResponseWriter, r *http.Request) {
	var req intelSettingsRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	st, err := s.deps.Store.GetIntelSettings(r.Context())
	if errors.Is(err, store.ErrNotFound) {
		def := defaultIntelSettings()
		st = &def
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if req.EnabledSources != nil {
		list, nerr := normalizeEnabledSources(*req.EnabledSources)
		if nerr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", nerr.Error())
			return
		}
		b, merr := json.Marshal(list)
		if merr != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		st.EnabledSourcesJSON = string(b)
	}
	if req.CacheTTLSec != nil {
		st.CacheTTLSec = *req.CacheTTLSec
	}
	if req.FreshSinceDays != nil {
		st.FreshSinceDays = *req.FreshSinceDays
	}
	if req.AutoWebResearch != nil {
		st.AutoWebResearch = *req.AutoWebResearch
	}
	if req.WatchIntervalHours != nil {
		st.WatchIntervalHours = *req.WatchIntervalHours
	}
	if req.DefaultQuotaPerMinute != nil {
		st.DefaultQuotaPerMinute = *req.DefaultQuotaPerMinute
	}
	if req.ResearchAllowlist != nil {
		list, nerr := normalizeResearchAllowlist(*req.ResearchAllowlist)
		if nerr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", nerr.Error())
			return
		}
		b, merr := json.Marshal(list)
		if merr != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		st.ResearchAllowlistJSON = string(b)
	}
	if err := validateIntelSettingsRanges(*st); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	now := s.deps.Now().UTC()
	st.UpdatedAt = now
	if err := s.deps.Store.UpsertIntelSettings(r.Context(), *st); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.recordIntelAuditEvent(r, intelAuditSettingsUpdated, map[string]any{
		"enabled_sources":          parseEnabledSources(st.EnabledSourcesJSON),
		"cache_ttl_sec":            st.CacheTTLSec,
		"fresh_since_days":         st.FreshSinceDays,
		"auto_web_research":        st.AutoWebResearch,
		"watch_interval_hours":     st.WatchIntervalHours,
		"research_allowlist_count": len(parseResearchAllowlist(st.ResearchAllowlistJSON)),
		"default_quota_per_minute": st.DefaultQuotaPerMinute,
	}, now)
	resp, err := s.intelSettingsResponseFor(r.Context(), *st)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) listIntelProviders(w http.ResponseWriter, r *http.Request) {
	providers, err := s.deps.Store.ListIntelProviders(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	out := make([]intelProviderResponse, 0, len(providers))
	for _, p := range providers {
		out = append(out, intelProviderResponseFrom(p))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) createIntelProvider(w http.ResponseWriter, r *http.Request) {
	var req intelProviderCreateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if !req.Kind.Valid() {
		writeError(w, http.StatusBadRequest, "bad_request", "kind is not a valid intel provider kind")
		return
	}
	name, err := validateIntelProviderName(req.Name)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if name == "" {
		name = string(req.Kind)
	}
	baseURL, err := validateIntelBaseURL(req.BaseURL)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if req.Kind == domain.IntelProviderSearchSearx && baseURL == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "base_url is required for search:searxng")
		return
	}
	if err := validateIntelExtraHeaders(req.ExtraHeaders); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	encKey, err := s.sealIntelAPIKey(req.APIKey)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	encHeaders, headerNames, err := s.sealIntelExtraHeaders(req.ExtraHeaders)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	cfg := parsedIntelProviderConfig{
		raw:              map[string]any{},
		name:             name,
		headerNames:      headerNames,
		headersEncrypted: encHeaders,
	}
	configJSON, err := cfg.encode()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	now := s.deps.Now().UTC()
	p := domain.IntelProvider{
		ID:              uuid.NewString(),
		Kind:            req.Kind,
		BaseURL:         baseURL,
		APIKeyEncrypted: encKey,
		Enabled:         enabled,
		ConfigJSON:      configJSON,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := s.deps.Store.CreateIntelProvider(r.Context(), p); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "intel provider already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.recordIntelAuditEvent(r, intelAuditProviderCreated, map[string]any{
		"provider_id":        p.ID,
		"kind":               string(p.Kind),
		"enabled":            p.Enabled,
		"api_key_set":        len(p.APIKeyEncrypted) > 0,
		"extra_header_count": len(headerNames),
	}, now)
	writeJSON(w, http.StatusCreated, intelProviderResponseFrom(p))
}

func (s *Server) updateIntelProvider(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	existing, err := s.deps.Store.GetIntelProvider(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "intel provider not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	var req intelProviderUpdateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if req.APIKey != "" && req.ClearAPIKey {
		writeError(w, http.StatusBadRequest, "bad_request", "api_key and clear_api_key cannot be combined")
		return
	}
	kind := existing.Kind
	if req.Kind != nil {
		if !req.Kind.Valid() {
			writeError(w, http.StatusBadRequest, "bad_request", "kind is not a valid intel provider kind")
			return
		}
		kind = *req.Kind
	}
	meta := parseIntelProviderConfig(existing.ConfigJSON)
	name := strings.TrimSpace(meta.name)
	if req.Name != nil {
		name, err = validateIntelProviderName(*req.Name)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
	}
	if name == "" {
		name = string(kind)
	}
	baseURL := existing.BaseURL
	if req.BaseURL != nil {
		baseURL, err = validateIntelBaseURL(*req.BaseURL)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
	}
	if kind == domain.IntelProviderSearchSearx && baseURL == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "base_url is required for search:searxng")
		return
	}
	enabled := existing.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	if req.ExtraHeaders != nil {
		if err := validateIntelExtraHeaders(req.ExtraHeaders); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
	}
	meta.name = name
	if req.APIKey != "" {
		enc, serr := s.sealIntelAPIKey(req.APIKey)
		if serr != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		existing.APIKeyEncrypted = enc
	}
	clearKey := req.ClearAPIKey
	if clearKey {
		existing.APIKeyEncrypted = nil
	}
	if req.ClearExtraHeaders || req.ExtraHeaders != nil {
		merged := map[string]string{}
		if !req.ClearExtraHeaders {
			merged, err = s.openIntelExtraHeaders(meta.headersEncrypted)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
				return
			}
		}
		for key, value := range req.ExtraHeaders {
			for existingKey := range merged {
				if existingKey != key && strings.EqualFold(existingKey, key) {
					delete(merged, existingKey)
				}
			}
			merged[key] = value
		}
		enc, names, serr := s.sealIntelExtraHeaders(merged)
		if serr != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		meta.headersEncrypted = enc
		meta.headerNames = names
	}
	configJSON, err := meta.encode()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	now := s.deps.Now().UTC()
	existing.Kind = kind
	existing.BaseURL = baseURL
	existing.Enabled = enabled
	existing.ConfigJSON = configJSON
	existing.UpdatedAt = now
	if err := s.deps.Store.UpdateIntelProvider(r.Context(), *existing); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "intel provider not found")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "intel provider already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if clearKey {
		if _, err := s.deps.Store.DB().ExecContext(r.Context(),
			`UPDATE intel_providers SET api_key_encrypted=NULL, updated_at=? WHERE id=?`,
			now.Format("2006-01-02T15:04:05.000000000Z"), existing.ID); err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
	}
	s.recordIntelAuditEvent(r, intelAuditProviderUpdated, map[string]any{
		"provider_id":        existing.ID,
		"kind":               string(existing.Kind),
		"enabled":            existing.Enabled,
		"api_key_set":        len(existing.APIKeyEncrypted) > 0,
		"extra_header_count": len(meta.headerNames),
	}, now)
	writeJSON(w, http.StatusOK, intelProviderResponseFrom(*existing))
}

func (s *Server) deleteIntelProvider(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := s.deps.Store.DeleteIntelProvider(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "intel provider not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.recordIntelAuditEvent(r, intelAuditProviderDeleted, map[string]any{
		"provider_id": id,
	}, s.deps.Now().UTC())
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) testIntelProvider(w http.ResponseWriter, r *http.Request) {
	p, err := s.deps.Store.GetIntelProvider(r.Context(), chi.URLParam(r, "id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "intel provider not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	apiKey, err := s.decryptIntelAPIKey(*p)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if s.deps.IntelTester == nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "intel provider tester is not configured")
		return
	}
	res, err := s.deps.IntelTester.TestConnection(r.Context(), *p, apiKey)
	now := s.deps.Now().UTC()
	if err != nil {
		msg := sanitizeIntelText(err.Error(), apiKey)
		var he *intel.HTTPError
		if errors.As(err, &he) {
			msg = fmt.Sprintf("provider returned HTTP %d", he.StatusCode)
		}
		if msg == "" {
			msg = "connection test failed"
		}
		s.recordIntelAuditEvent(r, intelAuditProviderTested, map[string]any{
			"provider_id": p.ID,
			"kind":        string(p.Kind),
			"ok":          false,
		}, now)
		writeError(w, http.StatusBadGateway, "intel_provider_error", msg)
		return
	}
	if !res.OK {
		msg := sanitizeIntelText(res.Detail, apiKey)
		if msg == "" {
			msg = "connection test failed"
		}
		s.recordIntelAuditEvent(r, intelAuditProviderTested, map[string]any{
			"provider_id": p.ID,
			"kind":        string(p.Kind),
			"ok":          false,
		}, now)
		writeError(w, http.StatusBadGateway, "intel_provider_error", msg)
		return
	}
	detail := sanitizeIntelText(res.Detail, apiKey)
	if detail == "" {
		detail = "connection ok"
	}
	s.recordIntelAuditEvent(r, intelAuditProviderTested, map[string]any{
		"provider_id": p.ID,
		"kind":        string(p.Kind),
		"ok":          true,
	}, now)
	writeJSON(w, http.StatusOK, IntelTestResult{OK: true, Detail: detail})
}

// cveWatchEnqueuer is the optional engine capability for the manual CVE watch
// trigger. *engine.Engine satisfies it; test fakes may implement it alongside
// RunController.
type cveWatchEnqueuer interface {
	EnqueueCVEWatch(ctx context.Context, engagementID string) (string, error)
}

func (s *Server) runCVEWatch(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	eng, err := s.deps.Store.GetEngagement(r.Context(), id)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	now := s.deps.Now().UTC()
	if !eng.Authorized(now) {
		writeError(w, http.StatusConflict, "engagement_not_authorized", "engagement is not active or authorization is invalid")
		return
	}
	if s.deps.Engine == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "cve watch engine is not configured")
		return
	}
	enqueuer, ok := s.deps.Engine.(cveWatchEnqueuer)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "cve watch engine is not configured")
		return
	}
	jobID, err := enqueuer.EnqueueCVEWatch(r.Context(), id)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "not_found", "engagement not found")
		case errors.Is(err, engine.ErrEngagementNotAuthorized):
			writeError(w, http.StatusConflict, "engagement_not_authorized", "engagement is not active or authorization is invalid")
		default:
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		}
		return
	}
	s.recordIntelAuditEvent(r, intelAuditWatchRequested, map[string]any{
		"engagement_id": id,
		"job_id":        jobID,
	}, now)
	writeJSON(w, http.StatusAccepted, map[string]any{
		"job_id": jobID,
		"status": "queued",
	})
}
