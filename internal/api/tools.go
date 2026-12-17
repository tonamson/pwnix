package api

import (
	"encoding/json"
	"net/http"

	"rtresearch/internal/inteltools"
	"rtresearch/internal/kbtools"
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
	Internal         bool            `json:"internal,omitempty"`
}

func (s *Server) listTools(w http.ResponseWriter, r *http.Request) {
	manifests, err := toolcatalog.Load()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	internalSpecs := inteltools.List()
	kbSpecs := kbtools.List()
	out := make([]toolManifestResponse, 0, len(manifests)+len(internalSpecs)+len(kbSpecs))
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
	for _, s := range internalSpecs {
		roles := append([]string(nil), s.AllowedRoles...)
		if roles == nil {
			roles = []string{}
		}
		out = append(out, toolManifestResponse{
			Name:             s.Name,
			Description:      s.Description,
			Pack:             s.Pack,
			Class:            s.Class,
			Image:            "",
			Risk:             s.Risk,
			NetworkMode:      s.NetworkMode,
			InputSchema:      s.InputSchema,
			RequiresApproval: s.Class == inteltools.ClassWebResearch,
			AllowedRoles:     roles,
			TimeoutMaxS:      inteltools.DefaultTimeoutMaxS,
			MaxOutputBytes:   inteltools.MaxOutputBytes,
			Version:          "1",
			Internal:         true,
		})
	}
	for _, s := range kbSpecs {
		roles := append([]string(nil), s.AllowedRoles...)
		if roles == nil {
			roles = []string{}
		}
		out = append(out, toolManifestResponse{
			Name:             s.Name,
			Description:      s.Description,
			Pack:             s.Pack,
			Class:            s.Class,
			Image:            "",
			Risk:             s.Risk,
			NetworkMode:      s.NetworkMode,
			InputSchema:      s.InputSchema,
			RequiresApproval: false,
			AllowedRoles:     roles,
			TimeoutMaxS:      kbtools.DefaultTimeoutMaxS,
			MaxOutputBytes:   kbtools.MaxOutputBytes,
			Version:          "1",
			Internal:         true,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}
