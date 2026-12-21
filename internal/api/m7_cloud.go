package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"pwnix/internal/cloudbroker"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

// M7 cloud operator API: global cloud settings, engagement cloud accounts and
// write-only cloud credentials. Responses never include credential material;
// only the masked shape ("****" + secret_set) leaves the broker.

const (
	cloudAuditSettingsUpdated   = "cloud_settings_updated"
	cloudAuditAccountAdded      = "cloud_account_added"
	cloudAuditAccountDeleted    = "cloud_account_deleted"
	cloudAuditCredentialAdded   = "cloud_credential_added"
	cloudAuditCredentialRevoked = "cloud_credential_revoked"
)

var cloudAllowlistHostPattern = regexp.MustCompile(`^(\*\.)?[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::[0-9]{1,5})?$`)

// ---------------------------------------------------------------------------
// HTTP request logging middleware
// ---------------------------------------------------------------------------

// statusRecorder captures the response status for request logging while
// preserving streaming interfaces used by SSE handlers.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// RequestLoggingMiddleware logs one line per request with method, path, status
// and duration only. Request and response bodies, headers, cookies and query
// strings are never logged, so credential POST bodies cannot reach the logs.
func RequestLoggingMiddleware(logger *slog.Logger) func(http.Handler) http.Handler {
	if logger == nil {
		return func(next http.Handler) http.Handler { return next }
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			rec := &statusRecorder{ResponseWriter: w}
			next.ServeHTTP(rec, r)
			status := rec.status
			if status == 0 {
				status = http.StatusOK
			}
			logger.Info("http request",
				"method", r.Method,
				"path", r.URL.Path,
				"status", status,
				"duration_ms", time.Since(start).Milliseconds(),
			)
		})
	}
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

func (s *Server) requireCloudBroker(w http.ResponseWriter) bool {
	if s.deps.CloudBroker == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "cloud broker is not configured")
		return false
	}
	return true
}

func (s *Server) requireCloudEngagement(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetEngagement(r.Context(), id); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return "", false
	}
	return id, true
}

// writeCloudAPIErr maps broker/store errors to the JSON error envelope with
// static messages that never contain credential material or SQL internals.
func writeCloudAPIErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "cloud resource not found")
	case errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, "conflict", "cloud resource already exists")
	case errors.Is(err, store.ErrCloudProviderMismatch):
		writeError(w, http.StatusConflict, "cloud_provider_mismatch", "cloud account and credential do not match")
	case errors.Is(err, store.ErrAccountDenied):
		writeError(w, http.StatusConflict, "cloud_account_denied", "cloud account is unavailable")
	case errors.Is(err, cloudbroker.ErrCredentialUnavailable):
		writeError(w, http.StatusNotFound, "not_found", "cloud credential not found")
	case errors.Is(err, cloudbroker.ErrAccountDenied):
		writeError(w, http.StatusConflict, "cloud_account_denied", "cloud account is unavailable")
	case errors.Is(err, cloudbroker.ErrEndpointDenied):
		writeError(w, http.StatusBadRequest, "cloud_endpoint_denied", "cloud endpoint is not allowed")
	case errors.Is(err, cloudbroker.ErrScopePreviewInvalid):
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
	case errors.Is(err, cloudbroker.ErrValidation):
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

// ---------------------------------------------------------------------------
// Global cloud settings
// ---------------------------------------------------------------------------

type cloudSettingsRequest struct {
	EndpointAllowlist         json.RawMessage         `json:"endpoint_allowlist"`
	LabCloudEnabled           bool                    `json:"lab_cloud_enabled"`
	AllowInsecureLabEndpoints bool                    `json:"allow_insecure_lab_endpoints"`
	CredentialTTLSeconds      int                     `json:"credential_ttl_seconds"`
	RateLimit                 *domain.CloudRatePolicy `json:"rate_limit"`
}

type cloudSettingsResponse struct {
	EndpointAllowlist         json.RawMessage        `json:"endpoint_allowlist"`
	LabCloudEnabled           bool                   `json:"lab_cloud_enabled"`
	AllowInsecureLabEndpoints bool                   `json:"allow_insecure_lab_endpoints"`
	CredentialTTLSeconds      int                    `json:"credential_ttl_seconds"`
	RateLimit                 domain.CloudRatePolicy `json:"rate_limit"`
	UpdatedAt                 time.Time              `json:"updated_at"`
}

func cloudSettingsResponseFrom(settings domain.CloudSettings) cloudSettingsResponse {
	allowlist := settings.EndpointAllowlistJSON
	if len(strings.TrimSpace(string(allowlist))) == 0 {
		allowlist = json.RawMessage(`{}`)
	}
	return cloudSettingsResponse{
		EndpointAllowlist:         allowlist,
		LabCloudEnabled:           settings.LabCloudEnabled,
		AllowInsecureLabEndpoints: settings.AllowInsecureLabEndpoints,
		CredentialTTLSeconds:      settings.CredentialTTLSeconds,
		RateLimit:                 settings.RateLimit,
		UpdatedAt:                 settings.UpdatedAt,
	}
}

// validateCloudAllowlistEntry enforces HTTPS endpoints unless the lab-cloud
// insecure opt-in is enabled, and rejects userinfo/query/fragment/path tricks.
func validateCloudAllowlistEntry(entry string, labCloud, insecure bool) error {
	if entry == "" || strings.TrimSpace(entry) != entry {
		return errors.New("endpoint_allowlist entries must be non-empty hosts or URLs without whitespace")
	}
	if !strings.Contains(entry, "://") {
		if !cloudAllowlistHostPattern.MatchString(strings.ToLower(entry)) {
			return fmt.Errorf("endpoint_allowlist entry %q is not a valid host", entry)
		}
		return nil
	}
	u, err := url.Parse(entry)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return fmt.Errorf("endpoint_allowlist entry %q is not a valid endpoint URL", entry)
	}
	if u.Path != "" && u.Path != "/" {
		return fmt.Errorf("endpoint_allowlist entry %q must not contain a path", entry)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if !labCloud || !insecure {
			return fmt.Errorf("endpoint_allowlist entry %q uses http; lab-cloud and allow_insecure_lab_endpoints are required", entry)
		}
		return nil
	default:
		return fmt.Errorf("endpoint_allowlist entry %q must use https", entry)
	}
}

func validateCloudSettingsRequest(req cloudSettingsRequest) (domain.CloudSettings, error) {
	allowlist := req.EndpointAllowlist
	if len(strings.TrimSpace(string(allowlist))) == 0 {
		allowlist = json.RawMessage(`{}`)
	}
	if err := domain.ValidateEndpointAllowlistJSON(allowlist); err != nil {
		return domain.CloudSettings{}, err
	}
	var entries map[string][]string
	if err := json.Unmarshal(allowlist, &entries); err != nil {
		return domain.CloudSettings{}, errors.New("endpoint_allowlist must be a JSON object mapping provider to host list")
	}
	for _, hosts := range entries {
		for _, host := range hosts {
			if err := validateCloudAllowlistEntry(host, req.LabCloudEnabled, req.AllowInsecureLabEndpoints); err != nil {
				return domain.CloudSettings{}, err
			}
		}
	}
	if req.AllowInsecureLabEndpoints && !req.LabCloudEnabled {
		return domain.CloudSettings{}, errors.New("allow_insecure_lab_endpoints requires lab_cloud_enabled")
	}
	if err := domain.ValidateCredentialTTLSeconds(req.CredentialTTLSeconds); err != nil {
		return domain.CloudSettings{}, err
	}
	if req.RateLimit == nil {
		return domain.CloudSettings{}, errors.New("rate_limit is required")
	}
	if err := req.RateLimit.Validate(); err != nil {
		return domain.CloudSettings{}, err
	}
	return domain.CloudSettings{
		EndpointAllowlistJSON:     allowlist,
		LabCloudEnabled:           req.LabCloudEnabled,
		AllowInsecureLabEndpoints: req.AllowInsecureLabEndpoints,
		CredentialTTLSeconds:      req.CredentialTTLSeconds,
		RateLimit:                 *req.RateLimit,
	}, nil
}

func (s *Server) getCloudSettings(w http.ResponseWriter, r *http.Request) {
	if !s.requireCloudBroker(w) {
		return
	}
	settings, err := s.deps.Store.GetCloudSettings(r.Context())
	if err != nil {
		writeCloudAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cloudSettingsResponseFrom(*settings))
}

func (s *Server) updateCloudSettings(w http.ResponseWriter, r *http.Request) {
	if !s.requireCloudBroker(w) {
		return
	}
	var req cloudSettingsRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	settings, err := validateCloudSettingsRequest(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	now := s.deps.Now().UTC()
	settings.UpdatedAt = now
	if err := s.deps.Store.UpsertCloudSettings(r.Context(), settings); err != nil {
		// Settings were already validated above; a persistence failure is an
		// internal error whose details must not be echoed to the client.
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.recordOperatorAuditEvent(r, cloudAuditSettingsUpdated, map[string]any{
		"lab_cloud_enabled":            settings.LabCloudEnabled,
		"allow_insecure_lab_endpoints": settings.AllowInsecureLabEndpoints,
		"credential_ttl_seconds":       settings.CredentialTTLSeconds,
		"requests_per_minute":          settings.RateLimit.RequestsPerMinute,
		"burst":                        settings.RateLimit.Burst,
		"max_concurrent":               settings.RateLimit.MaxConcurrent,
		"endpoint_allowlist_providers": cloudAllowlistProviderCount(settings.EndpointAllowlistJSON),
	}, now)
	writeJSON(w, http.StatusOK, cloudSettingsResponseFrom(settings))
}

func cloudAllowlistProviderCount(raw json.RawMessage) int {
	var entries map[string][]string
	if err := json.Unmarshal(raw, &entries); err != nil {
		return 0
	}
	return len(entries)
}

// ---------------------------------------------------------------------------
// Cloud accounts
// ---------------------------------------------------------------------------

type cloudAccountRequest struct {
	Provider    domain.CloudProvider `json:"provider"`
	AccountID   string               `json:"account_id"`
	DisplayName string               `json:"display_name"`
	Regions     []string             `json:"regions"`
	Labels      map[string]string    `json:"labels"`
	Enabled     *bool                `json:"enabled"`
}

func normalizeCloudRegions(regions []string) ([]string, error) {
	out := make([]string, 0, len(regions))
	seen := make(map[string]bool, len(regions))
	for _, region := range regions {
		trimmed := strings.TrimSpace(region)
		if trimmed == "" {
			continue
		}
		if seen[trimmed] {
			return nil, fmt.Errorf("region %q is duplicated", trimmed)
		}
		seen[trimmed] = true
		out = append(out, trimmed)
	}
	return out, nil
}

func (s *Server) listCloudAccounts(w http.ResponseWriter, r *http.Request) {
	engagementID, ok := s.requireCloudEngagement(w, r)
	if !ok {
		return
	}
	if !s.requireCloudBroker(w) {
		return
	}
	accounts, err := s.deps.CloudBroker.ListAccounts(r.Context(), engagementID)
	if err != nil {
		writeCloudAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": accounts})
}

func (s *Server) createCloudAccount(w http.ResponseWriter, r *http.Request) {
	engagementID, ok := s.requireCloudEngagement(w, r)
	if !ok {
		return
	}
	if !s.requireCloudBroker(w) {
		return
	}
	var req cloudAccountRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	regions, err := normalizeCloudRegions(req.Regions)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	labels := req.Labels
	if labels == nil {
		labels = map[string]string{}
	}
	account := domain.CloudAccount{
		EngagementID: engagementID,
		Provider:     req.Provider,
		AccountID:    req.AccountID,
		DisplayName:  strings.TrimSpace(req.DisplayName),
		Regions:      regions,
		Labels:       labels,
		Enabled:      enabled,
	}
	created, err := s.deps.CloudBroker.AddAccount(r.Context(), account)
	if err != nil {
		writeCloudAPIErr(w, err)
		return
	}
	now := s.deps.Now().UTC()
	s.recordOperatorAuditEvent(r, cloudAuditAccountAdded, map[string]any{
		"engagement_id": engagementID,
		"account_id":    created.ID,
		"provider":      string(created.Provider),
		"regions_count": len(created.Regions),
	}, now)
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) deleteCloudAccount(w http.ResponseWriter, r *http.Request) {
	engagementID, ok := s.requireCloudEngagement(w, r)
	if !ok {
		return
	}
	if !s.requireCloudBroker(w) {
		return
	}
	accountID := chi.URLParam(r, "accountID")
	if err := s.deps.CloudBroker.DeleteAccount(r.Context(), engagementID, accountID); err != nil {
		writeCloudAPIErr(w, err)
		return
	}
	s.recordOperatorAuditEvent(r, cloudAuditAccountDeleted, map[string]any{
		"engagement_id": engagementID,
		"account_id":    accountID,
	}, s.deps.Now().UTC())
	w.WriteHeader(http.StatusNoContent)
}

// ---------------------------------------------------------------------------
// Cloud credentials (write-only; masked reads)
// ---------------------------------------------------------------------------

type cloudCredentialRequest struct {
	CloudAccountID string          `json:"cloud_account_id"`
	Label          string          `json:"label"`
	CredentialType string          `json:"credential_type"`
	Secret         json.RawMessage `json:"secret"`
	Metadata       json.RawMessage `json:"metadata"`
	// Optional U3 vault scope fields. M7 request bodies remain valid.
	Provider  string   `json:"provider"`
	AccountID string   `json:"account_id"`
	Regions   []string `json:"regions"`
	Projects  []string `json:"projects"`
	Scopes    []string `json:"scopes"`
	ReadOnly  *bool    `json:"read_only"`
}

func maskedCredentialResponse(cred cloudbroker.MaskedCredential) cloudbroker.MaskedCredential {
	cred.SecretSet = true
	cred.SecretMasked = cloudbroker.SecretMasked
	return cred
}

func (s *Server) listCloudCredentials(w http.ResponseWriter, r *http.Request) {
	engagementID, ok := s.requireCloudEngagement(w, r)
	if !ok {
		return
	}
	if !s.requireCloudBroker(w) {
		return
	}
	credentials, err := s.deps.CloudBroker.ListCredentialsMasked(r.Context(), engagementID)
	if err != nil {
		writeCloudAPIErr(w, err)
		return
	}
	scopes := cloudScopeViews(r.Context(), s, engagementID)
	views := make([]cloudCredentialView, 0, len(credentials))
	for _, cred := range credentials {
		views = append(views, s.cloudCredentialViewFrom(cred, scopes))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": views})
}

func (s *Server) createCloudCredential(w http.ResponseWriter, r *http.Request) {
	engagementID, ok := s.requireCloudEngagement(w, r)
	if !ok {
		return
	}
	if !s.requireCloudBroker(w) {
		return
	}
	var req cloudCredentialRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if len(strings.TrimSpace(string(req.Secret))) == 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "secret is required")
		return
	}
	metadata := req.Metadata
	if len(strings.TrimSpace(string(metadata))) == 0 {
		metadata = json.RawMessage(`{}`)
	}
	provider := domain.CloudProvider(strings.TrimSpace(req.Provider))
	cred, err := s.deps.CloudBroker.AddCredential(r.Context(), cloudbroker.AddCredentialInput{
		EngagementID:   engagementID,
		CloudAccountID: strings.TrimSpace(req.CloudAccountID),
		Label:          strings.TrimSpace(req.Label),
		CredentialType: strings.TrimSpace(req.CredentialType),
		SecretJSON:     req.Secret,
		MetadataJSON:   metadata,
		Provider:       provider,
		AccountID:      strings.TrimSpace(req.AccountID),
		Regions:        req.Regions,
		Projects:       req.Projects,
		Scopes:         req.Scopes,
		ReadOnly:       req.ReadOnly,
	})
	if err != nil {
		writeCloudAPIErr(w, err)
		return
	}
	now := s.deps.Now().UTC()
	s.recordOperatorAuditEvent(r, cloudAuditCredentialAdded, map[string]any{
		"engagement_id":    engagementID,
		"credential_id":    cred.ID,
		"cloud_account_id": cred.CloudAccountID,
		"provider":         string(cred.Provider),
		"credential_type":  cred.CredentialType,
	}, now)
	masked := maskedCredentialResponse(cloudbroker.MaskedCredential{
		ID:             cred.ID,
		EngagementID:   cred.EngagementID,
		CloudAccountID: cred.CloudAccountID,
		Provider:       cred.Provider,
		Label:          cred.Label,
		CredentialType: cred.CredentialType,
		Status:         cred.Status,
		MetadataJSON:   cred.MetadataJSON,
		CreatedAt:      cred.CreatedAt,
		UpdatedAt:      cred.UpdatedAt,
	})
	scopes := cloudScopeViews(r.Context(), s, engagementID)
	writeJSON(w, http.StatusCreated, s.cloudCredentialViewFrom(masked, scopes))
}

func (s *Server) revokeCloudCredential(w http.ResponseWriter, r *http.Request) {
	engagementID, ok := s.requireCloudEngagement(w, r)
	if !ok {
		return
	}
	if !s.requireCloudBroker(w) {
		return
	}
	credentialID := chi.URLParam(r, "credID")
	if err := s.deps.CloudBroker.RevokeCredential(r.Context(), engagementID, credentialID); err != nil {
		writeCloudAPIErr(w, err)
		return
	}
	s.recordOperatorAuditEvent(r, cloudAuditCredentialRevoked, map[string]any{
		"engagement_id": engagementID,
		"credential_id": credentialID,
	}, s.deps.Now().UTC())
	writeJSON(w, http.StatusOK, map[string]any{"id": credentialID, "status": string(domain.CloudCredentialStatusRevoked)})
}
