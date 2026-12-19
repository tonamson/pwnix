package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"rtresearch/internal/domain"
	"rtresearch/internal/inteltools"
)

const (
	defaultAttackStepLimit = 100
	maxAttackStepLimit     = 200
)

func attackStepLimit(r *http.Request) (int, error) {
	raw := strings.TrimSpace(r.URL.Query().Get("limit"))
	if raw == "" {
		return defaultAttackStepLimit, nil
	}
	limit, err := strconv.Atoi(raw)
	if err != nil || limit < 1 || limit > maxAttackStepLimit {
		return 0, fmt.Errorf("limit must be an integer between 1 and %d", maxAttackStepLimit)
	}
	return limit, nil
}

func (s *Server) listRunAttackSteps(w http.ResponseWriter, r *http.Request) {
	run, ok := s.loadRun(w, r)
	if !ok {
		return
	}
	technique, limit, ok := attackStepQuery(w, r)
	if !ok {
		return
	}
	steps, err := s.deps.Store.ListAttackStepsByRunFiltered(r.Context(), run.ID, technique, limit)
	if err != nil {
		writeStoreErr(w, err, "run not found")
		return
	}
	links := map[string]string{}
	if runs, err := s.deps.Store.ListPlaybookRunsByRun(r.Context(), run.ID); err == nil && len(runs) == 1 {
		links[run.ID] = runs[0].ID
	}
	s.writeAttackSteps(w, steps, links)
}

func (s *Server) listEngagementAttackSteps(w http.ResponseWriter, r *http.Request) {
	engagementID := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	technique, limit, ok := attackStepQuery(w, r)
	if !ok {
		return
	}
	steps, err := s.deps.Store.ListAttackStepsByEngagementFiltered(r.Context(), engagementID, technique, limit)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	links := map[string]string{}
	if runs, err := s.deps.Store.ListPlaybookRunsByEngagement(r.Context(), engagementID); err == nil {
		counts := map[string]int{}
		ids := map[string]string{}
		for _, run := range runs {
			counts[run.RunID]++
			ids[run.RunID] = run.ID
		}
		for runID, count := range counts {
			if count == 1 {
				links[runID] = ids[runID]
			}
		}
	}
	s.writeAttackSteps(w, steps, links)
}

func attackStepQuery(w http.ResponseWriter, r *http.Request) (string, int, bool) {
	technique := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("technique")))
	if technique != "" && !domain.ValidAttackTechniqueID(technique) {
		writeError(w, http.StatusBadRequest, "bad_request", "technique must be a MITRE ATT&CK technique ID (T#### or T####.###)")
		return "", 0, false
	}
	limit, err := attackStepLimit(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return "", 0, false
	}
	return technique, limit, true
}

func (s *Server) writeAttackSteps(w http.ResponseWriter, steps []domain.AttackStep, playbookRunIDs map[string]string) {
	views := make([]map[string]any, 0, len(steps))
	for _, step := range steps {
		views = append(views, attackStepView(step, playbookRunIDs[step.RunID]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": views})
}

func attackStepView(step domain.AttackStep, playbookRunID string) map[string]any {
	return map[string]any{
		"id":              step.ID,
		"engagement_id":   step.EngagementID,
		"run_id":          step.RunID,
		"playbook_run_id": playbookRunID,
		"node_id":         step.NodeID,
		"event_id":        step.EventID,
		"invocation_id":   step.InvocationID,
		"session_id":      step.SessionID,
		"tactic":          inteltools.RedactText(step.Tactic),
		"technique_id":    step.TechniqueID,
		"technique_name":  inteltools.RedactText(step.TechniqueName),
		"platform":        inteltools.RedactText(step.Platform),
		"target":          inteltools.RedactText(step.Target),
		"outcome":         inteltools.RedactText(step.Outcome),
		"timestamp":       step.Timestamp,
		"evidence_refs":   evidenceRefIDs(step.EvidenceRefJSON),
	}
}

// evidenceRefIDs returns only the stored artifact/evidence reference IDs, never
// raw evidence bodies. Unknown shapes fail closed to an empty list.
func evidenceRefIDs(raw string) []string {
	var refs []string
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &refs); err != nil {
		return []string{}
	}
	out := make([]string, 0, len(refs))
	for _, ref := range refs {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			continue
		}
		out = append(out, inteltools.RedactText(ref))
	}
	return out
}

func (s *Server) listRunPersistence(w http.ResponseWriter, r *http.Request) {
	run, ok := s.loadRun(w, r)
	if !ok {
		return
	}
	items, err := s.deps.Store.ListPersistenceItemsByRun(r.Context(), run.ID)
	if err != nil {
		writeStoreErr(w, err, "run not found")
		return
	}
	views := make([]map[string]any, 0, len(items))
	for _, item := range items {
		views = append(views, map[string]any{
			"id":                 item.ID,
			"engagement_id":      item.EngagementID,
			"run_id":             item.RunID,
			"technique_id":       item.TechniqueID,
			"target":             inteltools.RedactText(item.Target),
			"description":        inteltools.RedactText(item.Description),
			"artifact_id":        item.ArtifactID,
			"installed_at":       item.InstalledAt,
			"cleanup_action_id":  item.CleanupActionID,
			"rollback_status":    string(item.RollbackStatus),
			"detection_guidance": inteltools.RedactText(item.DetectionGuidance),
			"created_at":         item.CreatedAt,
			"updated_at":         item.UpdatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": views})
}

func (s *Server) listRunCleanupActions(w http.ResponseWriter, r *http.Request) {
	run, ok := s.loadRun(w, r)
	if !ok {
		return
	}
	actions, err := s.deps.Store.ListCleanupActionsByRun(r.Context(), run.ID)
	if err != nil {
		writeStoreErr(w, err, "run not found")
		return
	}
	views := make([]map[string]any, 0, len(actions))
	for _, action := range actions {
		views = append(views, map[string]any{
			"id":                 action.ID,
			"engagement_id":      action.EngagementID,
			"run_id":             action.RunID,
			"kind":               string(action.Kind),
			"target_ref":         inteltools.RedactText(action.TargetRef),
			"command":            redactedJSONObject(action.CommandJSON),
			"status":             string(action.Status),
			"result_artifact_id": action.ResultArtifactID,
			"attestation":        redactedJSONObject(action.AttestationJSON),
			"created_at":         action.CreatedAt,
			"updated_at":         action.UpdatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": views})
}
