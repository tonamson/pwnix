package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"pwnix/internal/domain"
)

// rawJSONOrFallback returns raw as a json.RawMessage when it contains valid
// JSON, otherwise fallback (which must itself be valid JSON, e.g. "{}" or
// "[]"). It keeps response encoding safe even for malformed stored data.
func rawJSONOrFallback(raw, fallback string) json.RawMessage {
	if trimmed := strings.TrimSpace(raw); trimmed != "" && json.Valid([]byte(trimmed)) {
		return json.RawMessage(trimmed)
	}
	if trimmed := strings.TrimSpace(fallback); trimmed != "" && json.Valid([]byte(trimmed)) {
		return json.RawMessage(trimmed)
	}
	return json.RawMessage("null")
}

type runResponse struct {
	ID             string           `json:"id"`
	EngagementID   string           `json:"engagement_id"`
	Goal           string           `json:"goal"`
	Origin         string           `json:"origin"`
	Status         domain.RunStatus `json:"status"`
	PauseRequested bool             `json:"pause_requested"`
	StopRequested  bool             `json:"stop_requested"`
	CheckpointID   string           `json:"checkpoint_id"`
	BudgetTokens   int              `json:"budget_tokens"`
	ModelRouting   json.RawMessage  `json:"model_routing"`
	Error          string           `json:"error"`
	CreatedAt      time.Time        `json:"created_at"`
	StartedAt      time.Time        `json:"started_at"`
	EndedAt        time.Time        `json:"ended_at"`
}

func runResponseFrom(r domain.Run) runResponse {
	return runResponse{
		ID:             r.ID,
		EngagementID:   r.EngagementID,
		Goal:           r.Goal,
		Origin:         r.Origin,
		Status:         r.Status,
		PauseRequested: r.PauseRequested,
		StopRequested:  r.StopRequested,
		CheckpointID:   r.CheckpointID,
		BudgetTokens:   r.BudgetTokens,
		ModelRouting:   rawJSONOrFallback(r.ModelRoutingJSON, "{}"),
		Error:          r.Error,
		CreatedAt:      r.CreatedAt,
		StartedAt:      r.StartedAt,
		EndedAt:        r.EndedAt,
	}
}

type createRunRequest struct {
	Goal         string          `json:"goal"`
	ModelRouting json.RawMessage `json:"model_routing"`
	// BudgetTokens optionally overrides the policy's default per-run token
	// budget; 0 (or omitted) keeps the default.
	BudgetTokens int `json:"budget_tokens"`
}

// normalizeModelRouting accepts either a JSON object or a JSON string
// containing a JSON object (both request forms are supported), returning the
// canonical JSON object text to hand to the engine. Empty, null, or blank
// values become "" so the engine applies its default "{}" routing.
func normalizeModelRouting(raw json.RawMessage) (string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return "", nil
	}
	if strings.HasPrefix(trimmed, `"`) {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return "", errors.New("model_routing must be a JSON object or a JSON string containing a JSON object")
		}
		trimmed = strings.TrimSpace(s)
		if trimmed == "" {
			return "", nil
		}
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil || obj == nil {
		return "", errors.New("model_routing must be a JSON object")
	}
	return trimmed, nil
}

// loadRun loads the run named by the {id} URL param, writing 404/500 on error.
func (s *Server) loadRun(w http.ResponseWriter, r *http.Request) (*domain.Run, bool) {
	run, err := s.deps.Store.GetRun(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeStoreErr(w, err, "run not found")
		return nil, false
	}
	return run, true
}

func (s *Server) createRun(w http.ResponseWriter, r *http.Request) {
	engagementID := chi.URLParam(r, "id")
	var req createRunRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	goal := strings.TrimSpace(req.Goal)
	if goal == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "goal is required")
		return
	}
	routing, err := normalizeModelRouting(req.ModelRouting)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if req.BudgetTokens < 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "budget_tokens must not be negative")
		return
	}
	if !s.requireEngine(w) {
		return
	}
	run, err := s.deps.Engine.StartRun(r.Context(), engagementID, goal, domain.OriginAPI, routing, req.BudgetTokens)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	if run == nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "engine returned no run")
		return
	}
	writeJSON(w, http.StatusCreated, runResponseFrom(*run))
}

func (s *Server) listRuns(w http.ResponseWriter, r *http.Request) {
	engagementID := strings.TrimSpace(r.URL.Query().Get("engagement_id"))
	if engagementID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "engagement_id query parameter is required")
		return
	}
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	runs, err := s.deps.Store.ListRunsByEngagement(r.Context(), engagementID)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	out := make([]runResponse, 0, len(runs))
	for _, run := range runs {
		out = append(out, runResponseFrom(run))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) getRun(w http.ResponseWriter, r *http.Request) {
	run, err := s.deps.Store.GetRun(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeStoreErr(w, err, "run not found")
		return
	}
	writeJSON(w, http.StatusOK, runResponseFrom(*run))
}

func (s *Server) pauseRun(w http.ResponseWriter, r *http.Request) {
	s.runControl(w, r, "pause")
}

func (s *Server) resumeRun(w http.ResponseWriter, r *http.Request) {
	s.runControl(w, r, "resume")
}

func (s *Server) stopRun(w http.ResponseWriter, r *http.Request) {
	s.runControl(w, r, "stop")
}

func (s *Server) runControl(w http.ResponseWriter, r *http.Request, action string) {
	if !s.requireEngine(w) {
		return
	}
	runID := chi.URLParam(r, "id")
	var err error
	switch action {
	case "pause":
		err = s.deps.Engine.PauseRun(r.Context(), runID)
	case "resume":
		err = s.deps.Engine.ResumeRun(r.Context(), runID)
	case "stop":
		err = s.deps.Engine.StopRun(r.Context(), runID)
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "unknown run control action")
		return
	}
	if err != nil {
		writeStoreErr(w, err, "run not found")
		return
	}
	run, err := s.deps.Store.GetRun(r.Context(), runID)
	if err != nil {
		writeStoreErr(w, err, "run not found")
		return
	}
	writeJSON(w, http.StatusOK, runResponseFrom(*run))
}
