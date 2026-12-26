package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"pwnix/internal/attcoverage"
	"pwnix/internal/detection"
	"pwnix/internal/engine"
	"pwnix/internal/store"
	"pwnix/internal/toolcatalog"
)

// CoverageValidateEnqueuer enqueues coverage_validate jobs on the shared
// queue. *engine.Engine implements it.
type CoverageValidateEnqueuer interface {
	EnqueueCoverageValidate(ctx context.Context, payload engine.CoverageValidatePayload) (string, error)
}

func (s *Server) coverageEnqueuer() CoverageValidateEnqueuer {
	if s.deps.CoverageJobs != nil {
		return s.deps.CoverageJobs
	}
	if e, ok := s.deps.Engine.(CoverageValidateEnqueuer); ok {
		return e
	}
	return nil
}

type coverageValidateRequest struct {
	EngagementID string   `json:"engagement_id"`
	RunID        string   `json:"run_id"`
	TargetID     string   `json:"target_id"`
	TechniqueIDs []string `json:"technique_ids"`
	Sources      []string `json:"sources"`
	Gated        bool     `json:"gated"`
	ApprovalID   string   `json:"approval_id"`
	ApprovalHash string   `json:"approval_hash"`
}

func (s *Server) listAttackCoverageTechniques(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"data": attcoverage.Techniques()})
}

func (s *Server) listCoverageReports(w http.ResponseWriter, r *http.Request) {
	runID := strings.TrimSpace(r.URL.Query().Get("run_id"))
	if runID == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "run_id is required")
		return
	}
	arts, err := s.deps.Store.ListArtifactsByRun(r.Context(), runID)
	if err != nil {
		writeStoreErr(w, err, "run not found")
		return
	}
	out := make([]artifactResponse, 0)
	for _, a := range arts {
		if strings.HasPrefix(a.Provenance, "coverage_validate:report") {
			out = append(out, artifactResponseFrom(a))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) getCoverageReport(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	a, err := s.deps.Store.GetArtifact(r.Context(), id)
	if err != nil {
		writeStoreErr(w, err, "coverage report not found")
		return
	}
	if !strings.HasPrefix(a.Provenance, "coverage_validate:report") {
		writeError(w, http.StatusNotFound, "not_found", "coverage report not found")
		return
	}
	resp := map[string]any{"artifact": artifactResponseFrom(*a)}
	if s.deps.Artifacts != nil {
		if data, _, rerr := s.deps.Artifacts.Read(r.Context(), id, 1<<20); rerr == nil {
			resp["report"] = json.RawMessage(data)
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) getCoverageNavigator(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if s.deps.Artifacts == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "artifact store is not configured")
		return
	}
	a, err := s.deps.Store.GetArtifact(r.Context(), id)
	if err != nil {
		writeStoreErr(w, err, "navigator artifact not found")
		return
	}
	if !strings.HasPrefix(a.Provenance, "coverage_validate:navigator") {
		writeError(w, http.StatusNotFound, "not_found", "navigator artifact not found")
		return
	}
	data, _, err := s.deps.Artifacts.Read(r.Context(), id, 1<<20)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="attack-navigator-layer.json"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) postCoverageValidate(w http.ResponseWriter, r *http.Request) {
	var req coverageValidateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	req.RunID = strings.TrimSpace(req.RunID)
	req.TargetID = strings.TrimSpace(req.TargetID)
	if req.EngagementID == "" || req.RunID == "" || req.TargetID == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "engagement_id, run_id and target_id are required")
		return
	}
	if len(req.TechniqueIDs) == 0 || len(req.TechniqueIDs) > 20 {
		writeError(w, http.StatusBadRequest, "invalid_request", "technique_ids must contain 1..20 entries")
		return
	}
	if len(req.Sources) == 0 || len(req.Sources) > 7 {
		writeError(w, http.StatusBadRequest, "invalid_request", "sources must contain 1..7 entries")
		return
	}
	enq := s.coverageEnqueuer()
	if enq == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "coverage validation enqueuer is not configured")
		return
	}
	jobID, err := enq.EnqueueCoverageValidate(r.Context(), engine.CoverageValidatePayload{
		EngagementID: req.EngagementID, RunID: req.RunID, TargetID: req.TargetID,
		TechniqueIDs: req.TechniqueIDs, Sources: req.Sources, Gated: req.Gated,
		ApprovalID: req.ApprovalID, ApprovalHash: req.ApprovalHash,
	})
	if err != nil {
		var step *detection.StepUpRequiredError
		if errors.As(err, &step) {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error": map[string]any{
					"code": "step_up_required", "message": "coverage_validate approval required",
					"approval_id": step.ApprovalID, "approval_hash": step.ApprovalHash,
				},
			})
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_request", "could not enqueue coverage validation")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"job_id": jobID})
}

func (s *Server) listCollectionArtifactsMetadata(w http.ResponseWriter, r *http.Request) {
	runID := strings.TrimSpace(r.URL.Query().Get("run_id"))
	if runID == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "run_id is required")
		return
	}
	arts, err := s.deps.Store.ListArtifactsByRun(r.Context(), runID)
	if err != nil {
		writeStoreErr(w, err, "run not found")
		return
	}
	out := make([]map[string]any, 0)
	for _, a := range arts {
		if !strings.Contains(a.Provenance, "session_collect") && !strings.Contains(a.Provenance, "stage_data") {
			continue
		}
		out = append(out, map[string]any{
			"id": a.ID, "run_id": a.RunID, "media_type": a.MediaType,
			"size": a.Size, "sha256": a.SHA256, "provenance": a.Provenance,
			"trust": a.Trust, "created_at": a.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) listExfilStagedMetadata(w http.ResponseWriter, r *http.Request) {
	runID := strings.TrimSpace(r.URL.Query().Get("run_id"))
	if runID == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "run_id is required")
		return
	}
	arts, err := s.deps.Store.ListArtifactsByRun(r.Context(), runID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "run not found")
			return
		}
		writeStoreErr(w, err, "run not found")
		return
	}
	out := make([]map[string]any, 0)
	for _, a := range arts {
		if a.Provenance != "exfil_stage" && a.Provenance != "exfil_stage_manifest" {
			continue
		}
		out = append(out, map[string]any{
			"id": a.ID, "run_id": a.RunID, "media_type": a.MediaType,
			"size": a.Size, "sha256": a.SHA256, "provenance": a.Provenance,
			"trust": a.Trust, "created_at": a.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) platformCoverageSnapshot() (attcoverage.AttackSnapshot, error) {
	for _, p := range []string{
		"internal/attcoverage/testdata/attack_v20.json",
		"../../internal/attcoverage/testdata/attack_v20.json",
		"../../../internal/attcoverage/testdata/attack_v20.json",
	} {
		if _, err := os.Stat(p); err == nil {
			return attcoverage.LoadAttackSnapshot(p)
		}
	}
	return attcoverage.AttackSnapshot{}, fmt.Errorf("%w: attack_v20.json not generated", attcoverage.ErrAttackSnapshotMissing)
}

func (s *Server) platformCoverageReport(matrix string) (attcoverage.CoverageReport, error) {
	var plat attcoverage.Platform
	switch strings.TrimSpace(matrix) {
	case attcoverage.EnterpriseMatrix:
		plat = attcoverage.PlatformEnterprise
	case attcoverage.MobileMatrix:
		plat = attcoverage.PlatformMobile
	default:
		return attcoverage.CoverageReport{}, errBadCoverageMatrix
	}
	snap, err := s.platformCoverageSnapshot()
	if err != nil {
		return attcoverage.CoverageReport{}, err
	}
	manifests, _ := toolcatalog.Load()
	refs := []attcoverage.CoverageRef{}
	for _, m := range manifests {
		for _, id := range m.AttackTechniqueIDs {
			refs = append(refs, attcoverage.CoverageRef{
				TechniqueID: id, SourceKind: "manifest", SourceName: m.Name,
				Executable: m.RequiresApproval, Verified: true,
			})
		}
	}
	return attcoverage.BuildCoverage(attcoverage.CoverageInput{
		Matrix: plat, AttackVersion: snap.Version, GeneratedAt: time.Unix(0, 0).UTC(),
		Techniques: attcoverage.PlatformTechniques(), Refs: refs,
		Skips: attcoverage.AllDocumentedSkips(), Snapshot: snap,
	})
}

var errBadCoverageMatrix = errors.New("matrix must be enterprise|mobile")

func writePlatformCoverageError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errBadCoverageMatrix):
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
	case errors.Is(err, attcoverage.ErrAttackSnapshotMissing):
		writeError(w, http.StatusServiceUnavailable, "attack_snapshot_missing", err.Error())
	case errors.Is(err, attcoverage.ErrUnknownTechnique):
		writeError(w, http.StatusUnprocessableEntity, "unknown_technique", err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

func (s *Server) getPlatformCoverageReport(w http.ResponseWriter, r *http.Request) {
	rep, err := s.platformCoverageReport(r.URL.Query().Get("matrix"))
	if err != nil {
		writePlatformCoverageError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) getPlatformCoverageNavigator(w http.ResponseWriter, r *http.Request) {
	rep, err := s.platformCoverageReport(r.URL.Query().Get("matrix"))
	if err != nil {
		writePlatformCoverageError(w, err)
		return
	}
	layer, err := rep.NavigatorLayer()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="attack-navigator-layer.json"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(layer)
}
