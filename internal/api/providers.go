package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"rtresearch/internal/domain"
	"rtresearch/internal/providers"
	"rtresearch/internal/store"
)

type providerRequest struct {
	Name              string            `json:"name"`
	Protocol          domain.Protocol   `json:"protocol"`
	BaseURL           string            `json:"base_url"`
	APIKey            string            `json:"api_key"`
	AuthStyle         domain.AuthStyle  `json:"auth_style"`
	AuthHeaderName    string            `json:"auth_header_name"`
	ExtraHeaders      map[string]string `json:"extra_headers"`
	ClearExtraHeaders bool              `json:"clear_extra_headers"`
	DefaultModel      string            `json:"default_model"`
	Models            []string          `json:"models"`
	PriceTableJSON    string            `json:"price_table_json"`
}

type providerResponse struct {
	ID               string           `json:"id"`
	Name             string           `json:"name"`
	Protocol         domain.Protocol  `json:"protocol"`
	BaseURL          string           `json:"base_url"`
	AuthStyle        domain.AuthStyle `json:"auth_style"`
	AuthHeaderName   string           `json:"auth_header_name"`
	DefaultModel     string           `json:"default_model"`
	Models           []string         `json:"models"`
	Status           string           `json:"status"`
	APIKeySet        bool             `json:"api_key_set"`
	APIKeyMasked     string           `json:"api_key_masked"`
	ExtraHeaderNames []string         `json:"extra_header_names"`
	CreatedAt        time.Time        `json:"created_at"`
	UpdatedAt        time.Time        `json:"updated_at"`
}

func validateProviderRequest(req providerRequest) error {
	if strings.TrimSpace(req.Name) == "" {
		return errors.New("name is required")
	}
	if !req.Protocol.Valid() {
		return errors.New("protocol must be anthropic_messages, openai_responses, or openai_chat")
	}
	u, err := url.Parse(strings.TrimSpace(req.BaseURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("base_url must be an http(s) URL")
	}
	if req.AuthStyle != "" && !req.AuthStyle.Valid() {
		return errors.New("auth_style must be x_api_key, bearer, or custom")
	}
	if req.AuthStyle == domain.AuthCustom && strings.TrimSpace(req.AuthHeaderName) == "" {
		return errors.New("auth_header_name is required when auth_style is custom")
	}
	return nil
}

func (s *Server) sealHeaders(h map[string]string) ([]byte, error) {
	if len(h) == 0 {
		return nil, nil
	}
	b, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	return s.deps.Sealer.Seal(b)
}

func (s *Server) decryptHeaders(p domain.ProviderProfile) (map[string]string, error) {
	headers := map[string]string{}
	if len(p.ExtraHeadersEncrypted) == 0 {
		return headers, nil
	}
	b, err := s.deps.Sealer.Open(p.ExtraHeadersEncrypted)
	if err != nil {
		return nil, err
	}
	if len(b) > 0 {
		if err := json.Unmarshal(b, &headers); err != nil {
			return nil, err
		}
	}
	if headers == nil {
		headers = map[string]string{}
	}
	return headers, nil
}

func (s *Server) decryptCreds(p domain.ProviderProfile) (providers.Credentials, error) {
	var c providers.Credentials
	if len(p.APIKeyEncrypted) > 0 {
		b, err := s.deps.Sealer.Open(p.APIKeyEncrypted)
		if err != nil {
			return c, err
		}
		c.APIKey = string(b)
	}
	headers, err := s.decryptHeaders(p)
	if err != nil {
		return c, err
	}
	if len(headers) > 0 {
		c.ExtraHeaders = headers
	}
	return c, nil
}

func maskKey(k string) string {
	if k == "" {
		return ""
	}
	r := []rune(k)
	if len(r) <= 4 {
		return "****"
	}
	return string(r[:2]) + "****" + string(r[len(r)-2:])
}

func (s *Server) providerResponse(p domain.ProviderProfile) (providerResponse, error) {
	creds, err := s.decryptCreds(p)
	if err != nil {
		return providerResponse{}, err
	}
	names := make([]string, 0, len(creds.ExtraHeaders))
	for k := range creds.ExtraHeaders {
		names = append(names, k)
	}
	slices.Sort(names)
	return providerResponse{
		ID: p.ID, Name: p.Name, Protocol: p.Protocol, BaseURL: p.BaseURL,
		AuthStyle: p.AuthStyle, AuthHeaderName: p.AuthHeaderName,
		DefaultModel: p.DefaultModel, Models: p.Models, Status: p.Status,
		APIKeySet: creds.APIKey != "", APIKeyMasked: maskKey(creds.APIKey),
		ExtraHeaderNames: names, CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt,
	}, nil
}

func defaultAuthStyle(p domain.Protocol, style domain.AuthStyle) domain.AuthStyle {
	if style != "" {
		return style
	}
	if p == domain.ProtocolAnthropicMessages {
		return domain.AuthXAPIKey
	}
	return domain.AuthBearer
}

func (s *Server) listProviders(w http.ResponseWriter, r *http.Request) {
	ps, err := s.deps.Store.ListProviderProfiles(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	out := make([]providerResponse, 0, len(ps))
	for _, p := range ps {
		resp, err := s.providerResponse(p)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
			return
		}
		out = append(out, resp)
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) createProvider(w http.ResponseWriter, r *http.Request) {
	var req providerRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if err := validateProviderRequest(req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	var encKey []byte
	if req.APIKey != "" {
		b, err := s.deps.Sealer.Seal([]byte(req.APIKey))
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
			return
		}
		encKey = b
	}
	encHeaders, err := s.sealHeaders(req.ExtraHeaders)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	now := s.deps.Now().UTC()
	p := domain.ProviderProfile{
		ID: uuid.NewString(), Name: strings.TrimSpace(req.Name), Protocol: req.Protocol,
		BaseURL: strings.TrimRight(strings.TrimSpace(req.BaseURL), "/"), APIKeyEncrypted: encKey,
		AuthStyle: defaultAuthStyle(req.Protocol, req.AuthStyle), AuthHeaderName: strings.TrimSpace(req.AuthHeaderName),
		ExtraHeadersEncrypted: encHeaders, DefaultModel: strings.TrimSpace(req.DefaultModel),
		Models: req.Models, PriceTableJSON: req.PriceTableJSON, Status: "active", CreatedAt: now, UpdatedAt: now,
	}
	if err := s.deps.Store.CreateProviderProfile(r.Context(), p); err != nil {
		writeError(w, http.StatusConflict, "conflict", err.Error())
		return
	}
	resp, err := s.providerResponse(p)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) getProvider(w http.ResponseWriter, r *http.Request) {
	p, err := s.deps.Store.GetProviderProfile(r.Context(), chi.URLParam(r, "id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "provider profile not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	resp, err := s.providerResponse(*p)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) updateProvider(w http.ResponseWriter, r *http.Request) {
	existing, err := s.deps.Store.GetProviderProfile(r.Context(), chi.URLParam(r, "id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "provider profile not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	var req providerRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if err := validateProviderRequest(req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	existing.Name = strings.TrimSpace(req.Name)
	existing.Protocol = req.Protocol
	existing.BaseURL = strings.TrimRight(strings.TrimSpace(req.BaseURL), "/")
	existing.AuthStyle = defaultAuthStyle(req.Protocol, req.AuthStyle)
	existing.AuthHeaderName = strings.TrimSpace(req.AuthHeaderName)
	if req.APIKey != "" {
		b, err := s.deps.Sealer.Seal([]byte(req.APIKey))
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
			return
		}
		existing.APIKeyEncrypted = b
	}
	if req.ClearExtraHeaders || req.ExtraHeaders != nil {
		merged := map[string]string{}
		if !req.ClearExtraHeaders {
			storedHeaders, err := s.decryptHeaders(*existing)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
				return
			}
			for key, value := range storedHeaders {
				merged[key] = value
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
		b, err := s.sealHeaders(merged)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
			return
		}
		existing.ExtraHeadersEncrypted = b
	}
	existing.DefaultModel = strings.TrimSpace(req.DefaultModel)
	existing.Models = req.Models
	if req.PriceTableJSON != "" {
		existing.PriceTableJSON = req.PriceTableJSON
	}
	existing.UpdatedAt = s.deps.Now().UTC()
	if err := s.deps.Store.UpdateProviderProfile(r.Context(), *existing); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	resp, err := s.providerResponse(*existing)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) deleteProvider(w http.ResponseWriter, r *http.Request) {
	err := s.deps.Store.DeleteProviderProfile(r.Context(), chi.URLParam(r, "id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "provider profile not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) testProvider(w http.ResponseWriter, r *http.Request) {
	p, err := s.deps.Store.GetProviderProfile(r.Context(), chi.URLParam(r, "id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "provider profile not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	creds, err := s.decryptCreds(*p)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	model := strings.TrimSpace(p.DefaultModel)
	if model == "" && len(p.Models) > 0 {
		model = p.Models[0]
	}
	if model == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "default_model or models[0] is required")
		return
	}
	if s.deps.Tester == nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "provider tester not configured")
		return
	}
	usage, err := s.deps.Tester.TestConnection(r.Context(), *p, creds, model)
	if err != nil {
		writeError(w, http.StatusBadGateway, "provider_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "usage": usage})
}
