package api

import (
	"errors"
	"net/http"

	"rtresearch/internal/oast"
)

type oastSettingsUpdateRequest struct {
	Enabled      bool   `json:"enabled"`
	ServerURL    string `json:"server_url"`
	AllowPrivate bool   `json:"allow_private"`
	Token        string `json:"token"`
}

func (s *Server) oastService() *oast.Service {
	if s.oast == nil {
		s.oast = oast.NewService(s.deps.Store, s.deps.Sealer)
	}
	return s.oast
}

func (s *Server) getOASTSettings(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	settings, err := s.oastService().GetSettings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, settings)
}

func (s *Server) updateOASTSettings(w http.ResponseWriter, r *http.Request) {
	var req oastSettingsUpdateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if s.deps.Store == nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	settings, err := s.oastService().UpdateConfig(r.Context(), oast.UpdateInput{
		Enabled:      req.Enabled,
		ServerURL:    req.ServerURL,
		AllowPrivate: req.AllowPrivate,
		Token:        req.Token,
	})
	if err != nil {
		switch {
		case errors.Is(err, oast.ErrAllowlistDenied):
			writeError(w, http.StatusBadRequest, "bad_request", "server_url host is not in the research allowlist")
		case errors.Is(err, oast.ErrValidation):
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		}
		return
	}
	now := s.deps.Now().UTC()
	// Never include the write-only token or its ciphertext in the audit log.
	s.recordOperatorAuditEvent(r, "oast_settings_updated", map[string]any{
		"enabled":       settings.Enabled,
		"server_url":    settings.ServerURL,
		"allow_private": settings.AllowPrivate,
		"token_set":     settings.TokenSet,
	}, now)
	writeJSON(w, http.StatusOK, settings)
}
