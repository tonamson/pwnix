package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/exploitgen"
	"pwnix/internal/telemetrybridge"
	"pwnix/internal/vulnresearch"
)

type M12AutoCampaignEnqueuer interface {
	EnqueueAutoCampaign(ctx context.Context, payload engine.AutoCampaignJobPayload) (string, error)
}

type M12VulnResearchEnqueuer interface {
	EnqueueVulnResearch(ctx context.Context, payload engine.VulnResearchJobPayload) (string, error)
}

type M12ExploitGenEnqueuer interface {
	EnqueueExploitGen(ctx context.Context, payload engine.ExploitGenJobPayload) (string, error)
}

func (s *Server) m12CampaignJobs() (M12AutoCampaignEnqueuer, bool) {
	if s.deps.M12CampaignJobs != nil {
		return s.deps.M12CampaignJobs, true
	}
	enq, ok := s.deps.Engine.(M12AutoCampaignEnqueuer)
	return enq, ok
}

func (s *Server) m12VulnJobs() (M12VulnResearchEnqueuer, bool) {
	if s.deps.M12VulnResearchJobs != nil {
		return s.deps.M12VulnResearchJobs, true
	}
	enq, ok := s.deps.Engine.(M12VulnResearchEnqueuer)
	return enq, ok
}

func (s *Server) m12ExploitJobs() (M12ExploitGenEnqueuer, bool) {
	if s.deps.M12ExploitGenJobs != nil {
		return s.deps.M12ExploitGenJobs, true
	}
	enq, ok := s.deps.Engine.(M12ExploitGenEnqueuer)
	return enq, ok
}

func (s *Server) m12Redact(raw string) string {
	return redactJSONRaw(raw, s.v4Redactor())
}

func (s *Server) m12RequireEngagement(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if id == "" || s.deps.Store == nil {
		writeError(w, http.StatusNotFound, "not_found", "engagement not found")
		return "", false
	}
	if _, err := s.deps.Store.GetEngagement(r.Context(), id); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return "", false
	}
	return id, true
}

func (s *Server) m12ListCampaigns(w http.ResponseWriter, r *http.Request) {
	engID, ok := s.m12RequireEngagement(w, r)
	if !ok {
		return
	}
	rows, err := s.deps.Store.ListAPTCampaignsByEngagement(r.Context(), engID)
	if err != nil {
		writeStoreErr(w, err, "campaigns not found")
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, c := range rows {
		out = append(out, map[string]any{
			"id": c.ID, "engagement_id": c.EngagementID, "goal": s.m12Redact(c.Goal),
			"status": c.Status, "profile_json": s.m12Redact(c.ProfileJSON),
			"budget_json": s.m12Redact(c.BudgetJSON), "started_at": c.StartedAt, "stopped_at": c.StoppedAt,
			"created_at": c.CreatedAt, "updated_at": c.UpdatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

type m12CampaignStartRequest struct {
	CampaignID string                      `json:"campaign_id,omitempty"`
	RunID      string                      `json:"run_id"`
	Profile    domain.AutonomousAPTProfile `json:"profile"`
}

func (s *Server) m12StartCampaign(w http.ResponseWriter, r *http.Request) {
	engID, ok := s.m12RequireEngagement(w, r)
	if !ok {
		return
	}
	var req m12CampaignStartRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	req.RunID = strings.TrimSpace(req.RunID)
	req.CampaignID = strings.TrimSpace(req.CampaignID)
	if req.RunID == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "run_id is required")
		return
	}
	if err := req.Profile.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	eng, err := s.deps.Store.GetEngagement(r.Context(), engID)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	if eng.Environment == domain.EnvironmentLab {
		writeError(w, http.StatusBadRequest, "invalid_request", "autonomous APT profile cannot target a lab engagement")
		return
	}
	enq, ok := s.m12CampaignJobs()
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "autonomous campaign enqueuer is not configured")
		return
	}
	rawProfile, err := json.Marshal(req.Profile)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "profile encoding failed")
		return
	}
	now := s.m12Now()
	jobID, err := enq.EnqueueAutoCampaign(r.Context(), engine.AutoCampaignJobPayload{
		Operation: "start", CampaignID: req.CampaignID, EngagementID: engID, RunID: req.RunID,
		ProfileJSON: rawProfile, ConfirmedBy: "operator", ConfirmedAt: now.Format(time.RFC3339),
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", s.m12Redact(err.Error()))
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"job_id": jobID, "campaign_id": req.CampaignID, "engagement_id": engID,
		"status": "queued",
	})
}

func (s *Server) m12GetCampaign(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	c, err := s.deps.Store.GetAPTCampaign(r.Context(), id)
	if err != nil {
		writeStoreErr(w, err, "campaign not found")
		return
	}
	steps, err := s.deps.Store.ListAPTCampaignSteps(r.Context(), id)
	if err != nil {
		writeStoreErr(w, err, "campaign steps not found")
		return
	}
	stepViews := make([]map[string]any, 0, len(steps))
	for _, step := range steps {
		stepViews = append(stepViews, map[string]any{
			"id": step.ID, "campaign_id": step.CampaignID, "step_index": step.StepIndex,
			"kind": s.m12Redact(step.Kind), "status": step.Status,
			"input_hash": step.InputHash, "output_hash": step.OutputHash,
			"approval_id": step.ApprovalID, "started_at": step.StartedAt, "ended_at": step.EndedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"campaign": map[string]any{
			"id": c.ID, "engagement_id": c.EngagementID, "goal": s.m12Redact(c.Goal),
			"status": c.Status, "profile_json": s.m12Redact(c.ProfileJSON),
			"budget_json": s.m12Redact(c.BudgetJSON), "started_at": c.StartedAt, "stopped_at": c.StoppedAt,
			"created_at": c.CreatedAt, "updated_at": c.UpdatedAt,
		},
		"steps": stepViews,
	})
}

func (s *Server) m12CampaignControl(op string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.deps.Store == nil {
			writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
			return
		}
		id := strings.TrimSpace(chi.URLParam(r, "id"))
		if _, err := s.deps.Store.GetAPTCampaign(r.Context(), id); err != nil {
			writeStoreErr(w, err, "campaign not found")
			return
		}
		enq, ok := s.m12CampaignJobs()
		if !ok {
			writeError(w, http.StatusServiceUnavailable, "unavailable", "autonomous campaign enqueuer is not configured")
			return
		}
		payload := engine.AutoCampaignJobPayload{Operation: op, CampaignID: id}
		if op == "stop" {
			var req struct {
				Reason string `json:"reason,omitempty"`
			}
			if r.Body != nil {
				if err := decodeJSON(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
					writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
					return
				}
			}
			payload.Reason = req.Reason
		}
		jobID, err := enq.EnqueueAutoCampaign(r.Context(), payload)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", s.m12Redact(err.Error()))
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{
			"job_id": jobID, "campaign_id": id, "operation": op, "status": "queued",
		})
	}
}

func (s *Server) m12ListImplants(w http.ResponseWriter, r *http.Request) {
	engID, ok := s.m12RequireEngagement(w, r)
	if !ok {
		return
	}
	rows, err := s.deps.Store.ListAPTImplantsByEngagement(r.Context(), engID)
	if err != nil {
		writeStoreErr(w, err, "implants not found")
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, i := range rows {
		out = append(out, map[string]any{
			"id": i.ID, "engagement_id": i.EngagementID, "target_id": i.TargetID,
			"platform": i.Platform, "architecture": i.Architecture,
			"builder_image_ref": i.BuilderImage, "binary_sha256": i.BinarySHA256,
			"config_artifact_id": i.ConfigArtifact, "status": i.Status,
			"enrolled_at": i.EnrolledAt, "last_seen_at": i.LastSeenAt,
			"created_at": i.CreatedAt, "updated_at": i.UpdatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) m12ListImplantSessions(w http.ResponseWriter, r *http.Request) {
	engID, ok := s.m12RequireEngagement(w, r)
	if !ok {
		return
	}
	rows, err := s.deps.Store.ListAPTImplantSessionsByEngagement(r.Context(), engID)
	if err != nil {
		writeStoreErr(w, err, "implant sessions not found")
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, ss := range rows {
		// Session key hashes are never exposed through the API.
		out = append(out, map[string]any{
			"id": ss.ID, "implant_id": ss.ImplantID, "engagement_id": ss.EngagementID,
			"status": ss.Status, "sequence_high": ss.SequenceHigh,
			"last_seen_at": ss.LastSeenAt, "created_at": ss.CreatedAt, "updated_at": ss.UpdatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) m12ListPersistence(w http.ResponseWriter, r *http.Request) {
	engID, ok := s.m12RequireEngagement(w, r)
	if !ok {
		return
	}
	rows, err := s.deps.Store.ListAPTPersistenceRecordsByEngagement(r.Context(), engID)
	if err != nil {
		writeStoreErr(w, err, "persistence records not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": rows})
}

func (s *Server) m12ListExfilJobs(w http.ResponseWriter, r *http.Request) {
	engID, ok := s.m12RequireEngagement(w, r)
	if !ok {
		return
	}
	rows, err := s.deps.Store.ListAPTExfilJobsByEngagement(r.Context(), engID)
	if err != nil {
		writeStoreErr(w, err, "exfil jobs not found")
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, j := range rows {
		out = append(out, map[string]any{
			"id": j.ID, "engagement_id": j.EngagementID, "run_id": j.RunID,
			"target_id": j.TargetID, "implant_id": j.ImplantID, "destination_id": j.DestinationID,
			"status": j.Status, "total_bytes": j.TotalBytes, "chunk_count": j.ChunkCount,
			"manifest_sha256": j.ManifestSHA256, "encryption_key_ref": j.EncryptionKeyRef,
			"raw_data_link_gated": true, "created_at": j.CreatedAt, "updated_at": j.UpdatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) m12GetExfilJobChunks(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	job, err := s.deps.Store.GetAPTExfilJob(r.Context(), id)
	if err != nil {
		writeStoreErr(w, err, "exfil job not found")
		return
	}
	chunks, err := s.deps.Store.ListAPTExfilChunks(r.Context(), id)
	if err != nil {
		writeStoreErr(w, err, "exfil chunks not found")
		return
	}
	chunkViews := make([]map[string]any, 0, len(chunks))
	for _, ch := range chunks {
		chunkViews = append(chunkViews, map[string]any{
			"id": ch.ID, "job_id": ch.JobID, "chunk_index": ch.ChunkIndex,
			"size_bytes": ch.SizeBytes, "sha256": ch.SHA256,
			"ciphertext_sha256": ch.CiphertextSHA256, "status": ch.Status,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"job_id": job.ID, "status": job.Status, "total_bytes": job.TotalBytes,
		"chunk_count": job.ChunkCount, "manifest_sha256": job.ManifestSHA256,
		"raw_data_link_gated": true, "chunks": chunkViews,
	})
}

func (s *Server) m12DecryptExfilJob(w http.ResponseWriter, r *http.Request) {
	if s.deps.M12Exfil == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "exfil decrypt service is not configured")
		return
	}
	var req struct {
		Confirm bool `json:"confirm"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if !req.Confirm {
		writeError(w, http.StatusBadRequest, "invalid_request", "explicit operator confirmation is required")
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	res, err := s.deps.M12Exfil.DecryptOperator(r.Context(), id, "operator")
	if err != nil {
		writeError(w, http.StatusConflict, "decrypt_failed", s.m12Redact(err.Error()))
		return
	}
	files := make([]map[string]any, 0, len(res.Files))
	for _, f := range res.Files {
		files = append(files, map[string]any{
			"path": f.Path, "size_bytes": len(f.Data),
			"data_base64": base64.StdEncoding.EncodeToString(f.Data),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"job_id": res.JobID, "files": files, "operator_only": true})
}

func (s *Server) m12ListStealthActions(w http.ResponseWriter, r *http.Request) {
	engID, ok := s.m12RequireEngagement(w, r)
	if !ok {
		return
	}
	rows, err := s.deps.Store.ListAPTStealthActionsByEngagement(r.Context(), engID)
	if err != nil {
		writeStoreErr(w, err, "stealth actions not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": rows})
}

func (s *Server) m12ListVulnRuns(w http.ResponseWriter, r *http.Request) {
	engID, ok := s.m12RequireEngagement(w, r)
	if !ok {
		return
	}
	rows, err := s.deps.Store.ListAPTVulnRunsByEngagement(r.Context(), engID)
	if err != nil {
		writeStoreErr(w, err, "vulnerability runs not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": rows})
}

func (s *Server) m12ListExploitCandidates(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	runID := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := s.deps.Store.GetAPTVulnRun(r.Context(), runID); err != nil {
		writeStoreErr(w, err, "vulnerability run not found")
		return
	}
	rows, err := s.deps.Store.ListAPTExploitCandidatesByRun(r.Context(), runID)
	if err != nil {
		writeStoreErr(w, err, "exploit candidates not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": rows})
}

func (s *Server) m12StartVulnResearch(w http.ResponseWriter, r *http.Request) {
	engID, ok := s.m12RequireEngagement(w, r)
	if !ok {
		return
	}
	var req vulnresearch.Request
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if req.EngagementID == "" {
		req.EngagementID = engID
	}
	if req.EngagementID != engID {
		writeError(w, http.StatusBadRequest, "invalid_request", "engagement_id must match the route engagement")
		return
	}
	req.Normalize()
	if err := req.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	enq, ok := s.m12VulnJobs()
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "vulnerability research enqueuer is not configured")
		return
	}
	raw, err := json.Marshal(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request encoding failed")
		return
	}
	jobID, err := enq.EnqueueVulnResearch(r.Context(), engine.VulnResearchJobPayload{Operation: "start", Request: raw})
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", s.m12Redact(err.Error()))
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"job_id": jobID, "status": "queued"})
}

func (s *Server) m12StartExploitGen(w http.ResponseWriter, r *http.Request) {
	engID, ok := s.m12RequireEngagement(w, r)
	if !ok {
		return
	}
	var req exploitgen.Request
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if req.EngagementID == "" {
		req.EngagementID = engID
	}
	if req.EngagementID != engID {
		writeError(w, http.StatusBadRequest, "invalid_request", "engagement_id must match the route engagement")
		return
	}
	req.Normalize()
	if err := req.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	run, err := s.deps.Store.GetAPTVulnRun(r.Context(), req.VulnRunID)
	if err != nil {
		writeStoreErr(w, err, "vulnerability run not found")
		return
	}
	if run.EngagementID != engID {
		writeError(w, http.StatusBadRequest, "invalid_request", "vuln_run_id does not belong to engagement")
		return
	}
	enq, ok := s.m12ExploitJobs()
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "exploit generator enqueuer is not configured")
		return
	}
	raw, err := json.Marshal(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request encoding failed")
		return
	}
	jobID, err := enq.EnqueueExploitGen(r.Context(), engine.ExploitGenJobPayload{Operation: "generate_verify", Request: raw})
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", s.m12Redact(err.Error()))
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"job_id": jobID, "status": "queued"})
}

type m12TelemetrySourceRequest struct {
	ID         string `json:"id,omitempty"`
	Kind       string `json:"kind"`
	Endpoint   string `json:"endpoint,omitempty"`
	Enabled    *bool  `json:"enabled,omitempty"`
	ConfigJSON string `json:"config_json,omitempty"`
}

func (s *Server) m12ListTelemetrySources(w http.ResponseWriter, r *http.Request) {
	engID, ok := s.m12RequireEngagement(w, r)
	if !ok {
		return
	}
	rows, err := s.deps.Store.ListAPTTelemetrySourcesByEngagement(r.Context(), engID)
	if err != nil {
		writeStoreErr(w, err, "telemetry sources not found")
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, t := range rows {
		out = append(out, map[string]any{
			"id": t.ID, "engagement_id": t.EngagementID, "kind": t.Kind,
			"endpoint": s.m12Redact(t.Endpoint), "enabled": t.Enabled,
			"config_json": s.m12Redact(t.ConfigJSON), "created_at": t.CreatedAt, "updated_at": t.UpdatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) m12CreateTelemetrySource(w http.ResponseWriter, r *http.Request) {
	engID, ok := s.m12RequireEngagement(w, r)
	if !ok {
		return
	}
	var req m12TelemetrySourceRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	id := strings.TrimSpace(req.ID)
	if id == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "id is required")
		return
	}
	if len(req.ConfigJSON) > telemetrybridge.MaxConfigBytes {
		writeError(w, http.StatusBadRequest, "invalid_request", "config_json exceeds bound")
		return
	}
	now := s.m12Now()
	row := domain.APTTelemetrySource{
		ID: id, EngagementID: engID, Kind: strings.ToLower(strings.TrimSpace(req.Kind)),
		Endpoint: strings.TrimSpace(req.Endpoint), Enabled: enabled,
		ConfigJSON: strings.TrimSpace(req.ConfigJSON), CreatedAt: now, UpdatedAt: now,
	}
	if row.ConfigJSON == "" {
		row.ConfigJSON = "{}"
	}
	if s.deps.TelemetryBridge != nil {
		if _, err := s.deps.TelemetryBridge.CollectSource(r.Context(), row, 0); err != nil {
			// Read/parse failures are allowed at registration only for disabled
			// sources or file-not-yet-present? Fail closed on invalid config/kind.
			if !errors.Is(err, telemetrybridge.ErrSourceRead) && !errors.Is(err, telemetrybridge.ErrTorUnavailable) {
				writeError(w, http.StatusBadRequest, "invalid_request", s.m12Redact(err.Error()))
				return
			}
		}
	}
	if err := s.deps.Store.CreateAPTTelemetrySource(r.Context(), row); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", s.m12Redact(err.Error()))
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"id": row.ID, "engagement_id": row.EngagementID, "kind": row.Kind,
		"endpoint": s.m12Redact(row.Endpoint), "enabled": row.Enabled,
		"config_json": s.m12Redact(row.ConfigJSON), "created_at": row.CreatedAt, "updated_at": row.UpdatedAt,
	})
}

func (s *Server) m12SetTelemetryEnabled(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "sourceID"))
	if err := s.deps.Store.UpdateAPTTelemetrySourceEnabled(r.Context(), id, req.Enabled, s.m12Now()); err != nil {
		writeStoreErr(w, err, "telemetry source not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "enabled": req.Enabled})
}

func (s *Server) m12CollectTelemetry(w http.ResponseWriter, r *http.Request) {
	if s.deps.TelemetryBridge == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "telemetry bridge is not configured")
		return
	}
	engID, ok := s.m12RequireEngagement(w, r)
	if !ok {
		return
	}
	sourceID := strings.TrimSpace(chi.URLParam(r, "sourceID"))
	batch, err := s.deps.TelemetryBridge.Collect(r.Context(), engID, sourceID, 0)
	if err != nil {
		if errors.Is(err, telemetrybridge.ErrTorUnavailable) {
			writeError(w, http.StatusServiceUnavailable, "tor_unavailable", s.m12Redact(err.Error()))
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_request", s.m12Redact(err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"source_id": sourceID, "events": len(batch.Events), "bytes": batch.Bytes,
		"truncated": batch.Truncated, "sources": batch.Sources,
		"format": "m9_detection_telemetry_jsonl",
	})
}

func (s *Server) m12Now() time.Time {
	if s != nil && s.deps.Now != nil {
		return s.deps.Now().UTC()
	}
	return time.Now().UTC()
}
