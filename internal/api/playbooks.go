package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"rtresearch/internal/domain"
	"rtresearch/internal/engine"
	"rtresearch/internal/inteltools"
	"rtresearch/internal/playbooks"
	"rtresearch/internal/policy"
	"rtresearch/internal/store"
)

const (
	playbookAuditUpdated    = "playbook_updated"
	playbookAuditRunStarted = "playbook_run_started"
)

type playbookEnabledRequest struct {
	Enabled *bool `json:"enabled"`
}

type playbookRunRequest struct {
	Playbook string            `json:"playbook"`
	Version  string            `json:"version"`
	Params   map[string]string `json:"params"`
}

func (s *Server) playbooksAvailable() bool {
	return s.deps.Playbooks != nil
}

func (s *Server) requirePlaybooks(w http.ResponseWriter) bool {
	if !s.playbooksAvailable() {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "playbook service is not configured")
		return false
	}
	return true
}

func playbookSummary(p domain.Playbook, spec playbooks.PlaybookSpec) map[string]any {
	return map[string]any{
		"id":              p.ID,
		"name":            p.Name,
		"version":         p.Version,
		"profile":         string(p.Profile),
		"description":     p.Description,
		"enabled":         p.Enabled,
		"license":         p.License,
		"license_note":    p.LicenseNote,
		"trust":           string(p.EffectiveTrust()),
		"technique_count": len(spec.Techniques),
	}
}

func (s *Server) listPlaybooks(w http.ResponseWriter, r *http.Request) {
	if !s.requirePlaybooks(w) {
		return
	}
	profile := strings.TrimSpace(r.URL.Query().Get("profile"))
	if profile != "" && !domain.PlaybookProfile(profile).Valid() {
		writeError(w, http.StatusBadRequest, "bad_request", "profile must be one of web|apt|cloud|research")
		return
	}
	var enabled *bool
	if raw := strings.TrimSpace(r.URL.Query().Get("enabled")); raw != "" {
		value, err := strconv.ParseBool(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "enabled must be a boolean")
			return
		}
		enabled = &value
	}
	items, err := s.deps.Playbooks.List(r.Context(), profile, enabled)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "playbook catalog could not be read")
		return
	}
	views := make([]map[string]any, 0, len(items))
	for _, p := range items {
		spec, err := playbooks.ParseSpec([]byte(p.SpecJSON))
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "stored playbook is invalid")
			return
		}
		views = append(views, playbookSummary(p, spec))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": views})
}

func (s *Server) getPlaybook(w http.ResponseWriter, r *http.Request) {
	if !s.requirePlaybooks(w) {
		return
	}
	p, err := s.deps.Playbooks.Get(r.Context(), chi.URLParam(r, "id"))
	if errors.Is(err, playbooks.ErrPlaybookNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "playbook not found")
		return
	}
	if err != nil {
		writeStoreErr(w, err, "playbook not found")
		return
	}
	spec, err := playbooks.ParseSpec([]byte(p.SpecJSON))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "stored playbook is invalid")
		return
	}
	runsCount, err := s.deps.Store.CountPlaybookRunsByPlaybook(r.Context(), p.ID)
	if err != nil {
		writeStoreErr(w, err, "playbook not found")
		return
	}
	view := playbookSummary(p, spec)
	view["spec"] = spec
	view["runs_count"] = runsCount
	view["created_at"] = p.CreatedAt
	view["updated_at"] = p.UpdatedAt
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) setPlaybookEnabled(w http.ResponseWriter, r *http.Request) {
	if !s.requirePlaybooks(w) {
		return
	}
	id := chi.URLParam(r, "id")
	var req playbookEnabledRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if req.Enabled == nil {
		writeError(w, http.StatusBadRequest, "bad_request", "enabled is required")
		return
	}
	if err := s.deps.Playbooks.SetEnabled(r.Context(), id, *req.Enabled); err != nil {
		if errors.Is(err, playbooks.ErrPlaybookNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "playbook not found")
			return
		}
		writeStoreErr(w, err, "playbook not found")
		return
	}
	s.recordOperatorAuditEvent(r, playbookAuditUpdated, map[string]any{
		"id":      id,
		"enabled": *req.Enabled,
	}, s.deps.Now().UTC())
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "enabled": *req.Enabled})
}

func (s *Server) startPlaybookRun(w http.ResponseWriter, r *http.Request) {
	engagementID := chi.URLParam(r, "id")
	if !s.requireEngine(w) {
		return
	}
	if !s.requirePlaybooks(w) {
		return
	}
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	var req playbookRunRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	playbookName := strings.TrimSpace(req.Playbook)
	if playbookName == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "playbook is required")
		return
	}
	version := strings.TrimSpace(req.Version)
	params := req.Params
	if params == nil {
		params = map[string]string{}
	}
	if err := playbooks.ValidateRunParams(params); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	paramsJSON, err := json.Marshal(params)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "params must be a JSON object of strings")
		return
	}
	run, playbookRun, err := s.deps.Engine.StartPlaybookRun(r.Context(), engagementID, playbookName, version, string(paramsJSON), domain.OriginAPI)
	if err != nil {
		s.writePlaybookStartErr(w, engagementID, err)
		return
	}
	s.recordOperatorAuditEvent(r, playbookAuditRunStarted, map[string]any{
		"engagement_id":    engagementID,
		"run_id":           run.ID,
		"playbook_run_id":  playbookRun.ID,
		"playbook":         playbookName,
		"playbook_version": version,
		"params":           params,
	}, s.deps.Now().UTC())
	writeJSON(w, http.StatusAccepted, map[string]any{
		"run_id":          run.ID,
		"playbook_run_id": playbookRun.ID,
		"status":          string(playbookRun.Status),
	})
}

func (s *Server) writePlaybookStartErr(w http.ResponseWriter, engagementID string, err error) {
	var capErr *policy.CapExceededError
	switch {
	case errors.Is(err, playbooks.ErrPlaybookNotFound):
		writeError(w, http.StatusNotFound, "not_found", "playbook not found")
	case errors.Is(err, playbooks.ErrInvalidRunParams):
		writeError(w, http.StatusBadRequest, "invalid_playbook_params", "playbook parameters are invalid for the selected playbook")
	case errors.Is(err, engine.ErrEngagementNotAuthorized):
		writeError(w, http.StatusConflict, "engagement_not_authorized", "engagement is not active or authorization is invalid")
	case errors.Is(err, engine.ErrPlaybookEnvironmentMismatch):
		writeError(w, http.StatusConflict, "playbook_environment_mismatch", "playbook environment does not match the engagement")
	case errors.Is(err, playbooks.ErrPlaybookDisabled):
		writeError(w, http.StatusConflict, "playbook_disabled", "playbook is disabled")
	case errors.As(err, &capErr) && capErr != nil:
		writeCapReached(w, engagementID, capErr.Metric, capErr.Limit, capErr.Value)
	case errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, "conflict", "playbook run conflicts with an existing run")
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "engagement or playbook not found")
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "playbook run could not be started")
	}
}

func (s *Server) listRunPlaybookRuns(w http.ResponseWriter, r *http.Request) {
	run, ok := s.loadRun(w, r)
	if !ok {
		return
	}
	runs, err := s.deps.Store.ListPlaybookRunsByRun(r.Context(), run.ID)
	if err != nil {
		writeStoreErr(w, err, "run not found")
		return
	}
	views := make([]map[string]any, 0, len(runs))
	for _, pr := range runs {
		view := map[string]any{
			"id":            pr.ID,
			"playbook_id":   pr.PlaybookID,
			"run_id":        pr.RunID,
			"engagement_id": pr.EngagementID,
			"status":        string(pr.Status),
			"params":        redactedJSONObject(pr.ParamsJSON),
			"error":         inteltools.RedactText(pr.Error),
			"started_at":    pr.StartedAt,
			"ended_at":      pr.EndedAt,
			"created_at":    pr.CreatedAt,
			"updated_at":    pr.UpdatedAt,
		}
		if p, err := s.deps.Store.GetPlaybook(r.Context(), pr.PlaybookID); err == nil {
			view["playbook_name"] = p.Name
			view["playbook_version"] = p.Version
			view["profile"] = string(p.Profile)
		}
		views = append(views, view)
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": views})
}

// redactedJSONObject decodes a stored JSON object and redacts secret-like
// string values. Invalid/empty columns fall back to an empty object so the
// response is always valid JSON.
func redactedJSONObject(raw string) map[string]any {
	redacted, err := redactJSONDocumentValues(strings.TrimSpace(raw))
	if err != nil {
		return map[string]any{}
	}
	var value map[string]any
	if err := json.Unmarshal([]byte(redacted), &value); err != nil {
		return map[string]any{}
	}
	return value
}
