package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"pwnix/internal/domain"
	"pwnix/internal/inteltools"
	"pwnix/internal/playbooks"
)

const (
	defaultAttackStepLimit = 100
	maxAttackStepLimit     = 200
)

var validAttackTactics = map[string]bool{
	"reconnaissance": true, "resource-development": true, "initial-access": true,
	"execution": true, "persistence": true, "privilege-escalation": true,
	"defense-evasion": true, "credential-access": true, "discovery": true,
	"lateral-movement": true, "collection": true, "command-and-control": true,
	"exfiltration": true, "impact": true,
}

var validAttackOutcomes = map[string]bool{
	"success": true, "failure": true, "denied": true, "partial": true, "unknown": true,
}

type attackStepFilters struct {
	Technique string
	Tactic    string
	Outcome   string
	Limit     int
}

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
	filters, ok := attackStepQuery(w, r)
	if !ok {
		return
	}
	steps, err := s.deps.Store.ListAttackStepsByRunFilteredAll(r.Context(), run.ID, filters.Technique, filters.Tactic, filters.Outcome, filters.Limit)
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
	filters, ok := attackStepQuery(w, r)
	if !ok {
		return
	}
	steps, err := s.deps.Store.ListAttackStepsByEngagementFilteredAll(r.Context(), engagementID, filters.Technique, filters.Tactic, filters.Outcome, filters.Limit)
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

func attackStepQuery(w http.ResponseWriter, r *http.Request) (attackStepFilters, bool) {
	q := r.URL.Query()
	technique := strings.ToUpper(strings.TrimSpace(q.Get("technique")))
	if technique != "" && !domain.ValidAttackTechniqueID(technique) {
		writeError(w, http.StatusBadRequest, "bad_request", "technique must be a MITRE ATT&CK technique ID (T#### or T####.###)")
		return attackStepFilters{}, false
	}
	tactic := strings.ToLower(strings.TrimSpace(q.Get("tactic")))
	if tactic != "" && !validAttackTactics[tactic] {
		writeError(w, http.StatusBadRequest, "bad_request", "tactic is not a known MITRE ATT&CK tactic")
		return attackStepFilters{}, false
	}
	outcome := strings.ToLower(strings.TrimSpace(q.Get("outcome")))
	if outcome != "" && !validAttackOutcomes[outcome] {
		writeError(w, http.StatusBadRequest, "bad_request", "outcome must be success, failure, denied, partial or unknown")
		return attackStepFilters{}, false
	}
	limit, err := attackStepLimit(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return attackStepFilters{}, false
	}
	return attackStepFilters{Technique: technique, Tactic: tactic, Outcome: outcome, Limit: limit}, true
}

func (s *Server) writeAttackSteps(w http.ResponseWriter, steps []domain.AttackStep, playbookRunIDs map[string]string) {
	views := make([]map[string]any, 0, len(steps))
	for _, step := range steps {
		views = append(views, attackStepView(step, playbookRunIDs[step.RunID]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": views})
}

func attackStepView(step domain.AttackStep, playbookRunID string) map[string]any {
	tactic := inteltools.RedactText(step.Tactic)
	return map[string]any{
		"id":              step.ID,
		"engagement_id":   step.EngagementID,
		"run_id":          step.RunID,
		"playbook_run_id": playbookRunID,
		"node_id":         step.NodeID,
		"event_id":        step.EventID,
		"invocation_id":   step.InvocationID,
		"session_id":      step.SessionID,
		"tactic":          tactic,
		"technique_id":    step.TechniqueID,
		"technique_name":  inteltools.RedactText(step.TechniqueName),
		"platform":        inteltools.RedactText(step.Platform),
		"target":          inteltools.RedactText(step.Target),
		"outcome":         inteltools.RedactText(step.Outcome),
		"timestamp":       step.Timestamp,
		"evidence_refs":   evidenceRefIDs(step.EvidenceRefJSON),
		"defense_evasion": strings.EqualFold(tactic, "defense-evasion"),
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
		tactic, techniqueName := "", ""
		if tech, found := playbooks.LookupTechnique(item.TechniqueID); found {
			tactic = tech.Tactic
			techniqueName = tech.Name
		}
		rules := make([]map[string]any, 0)
		if drs, derr := s.deps.Store.ListDetectionRulesByTechnique(r.Context(), item.TechniqueID); derr == nil {
			for _, rule := range drs {
				rules = append(rules, map[string]any{
					"id":          rule.ID,
					"source":      inteltools.RedactText(rule.Source),
					"name":        inteltools.RedactText(rule.Name),
					"description": inteltools.RedactText(rule.Description),
					"trust":       string(rule.EffectiveTrust()),
				})
			}
		}
		cleanupStatus := ""
		cleanupAttestation := map[string]any{}
		if strings.TrimSpace(item.CleanupActionID) != "" {
			if action, aerr := s.deps.Store.GetCleanupAction(r.Context(), item.CleanupActionID); aerr == nil && action != nil {
				cleanupStatus = string(action.Status)
				cleanupAttestation = redactedJSONObject(action.AttestationJSON)
			}
		}
		views = append(views, map[string]any{
			"id":                    item.ID,
			"engagement_id":         item.EngagementID,
			"run_id":                item.RunID,
			"technique_id":          item.TechniqueID,
			"technique_name":        inteltools.RedactText(techniqueName),
			"tactic":                tactic,
			"evasion":               strings.EqualFold(tactic, "defense-evasion"),
			"target":                inteltools.RedactText(item.Target),
			"description":           inteltools.RedactText(item.Description),
			"artifact_id":           item.ArtifactID,
			"installed_at":          item.InstalledAt,
			"cleanup_action_id":     item.CleanupActionID,
			"cleanup_action_status": cleanupStatus,
			"cleanup_attestation":   cleanupAttestation,
			"rollback_status":       string(item.RollbackStatus),
			"detection_guidance":    inteltools.RedactText(item.DetectionGuidance),
			"detection_rules":       rules,
			"created_at":            item.CreatedAt,
			"updated_at":            item.UpdatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": views})
}

func cleanupActionView(action domain.CleanupAction) map[string]any {
	return map[string]any{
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
	}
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
		views = append(views, cleanupActionView(action))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": views})
}

// getRunCleanup returns the run's cleanup actions plus a computed cleanup
// attestation summary. Existing run stop/kill-switch paths drive the cleanup
// orchestrator; this read endpoint never triggers side effects.
func (s *Server) getRunCleanup(w http.ResponseWriter, r *http.Request) {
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
	summary := make([]map[string]any, 0, len(actions))
	counts := map[string]int{}
	allDone := true
	for _, action := range actions {
		views = append(views, cleanupActionView(action))
		status := string(action.Status)
		counts[status]++
		if action.Status != domain.CleanupStatusDone && action.Status != domain.CleanupStatusSkipped {
			allDone = false
		}
		summary = append(summary, map[string]any{
			"id":     action.ID,
			"kind":   string(action.Kind),
			"status": status,
		})
	}
	attestation := map[string]any{
		"run_id":        run.ID,
		"engagement_id": run.EngagementID,
		"all_done":      allDone,
		"total":         len(actions),
		"pending":       counts[string(domain.CleanupStatusPending)],
		"running":       counts[string(domain.CleanupStatusRunning)],
		"done":          counts[string(domain.CleanupStatusDone)],
		"failed":        counts[string(domain.CleanupStatusFailed)],
		"skipped":       counts[string(domain.CleanupStatusSkipped)],
		"actions":       summary,
		"generated_at":  s.deps.Now().UTC(),
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"run_id":        run.ID,
		"engagement_id": run.EngagementID,
		"all_done":      allDone,
		"actions":       views,
		"attestation":   attestation,
	})
}
