package api

import (
	"encoding/json"
	"net/http"

	"rtresearch/internal/toolcatalog"
)

type toolManifestResponse struct {
	Name             string          `json:"name"`
	Description      string          `json:"description"`
	Pack             string          `json:"pack"`
	Class            string          `json:"class"`
	Image            string          `json:"image"`
	Risk             string          `json:"risk"`
	NetworkMode      string          `json:"network_mode"`
	InputSchema      json.RawMessage `json:"input_schema"`
	RequiresApproval bool            `json:"requires_approval"`
	AllowedRoles     []string        `json:"allowed_roles"`
	TimeoutMaxS      int             `json:"timeout_max_s"`
	MaxOutputBytes   int             `json:"max_output_bytes"`
	Version          string          `json:"version"`
}

func (s *Server) listTools(w http.ResponseWriter, r *http.Request) {
	manifests, err := toolcatalog.Load()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	out := make([]toolManifestResponse, 0, len(manifests))
	for _, m := range manifests {
		roles := m.AllowedRoles
		if roles == nil {
			roles = []string{}
		}
		out = append(out, toolManifestResponse{
			Name:             m.Name,
			Description:      m.Description,
			Pack:             m.Pack,
			Class:            m.Class,
			Image:            m.Image,
			Risk:             m.Risk,
			NetworkMode:      m.NetworkMode,
			InputSchema:      m.InputSchema,
			RequiresApproval: m.RequiresApproval,
			AllowedRoles:     roles,
			TimeoutMaxS:      m.TimeoutMaxS,
			MaxOutputBytes:   m.MaxOutputBytes,
			Version:          m.Version,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}
