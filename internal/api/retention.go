package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/retention"
	"pwnix/internal/store"
)

// RetentionEnqueuer queues coalesced retention jobs on the shared worker
// queue. *engine.Engine implements it.
type RetentionEnqueuer interface {
	EnqueueRetention(ctx context.Context, dryRun bool) (string, error)
}

type retentionSettingsResponse struct {
	ArtifactsOrphanDays int               `json:"artifacts_orphan_days"`
	BackupKeepCount     int               `json:"backup_keep_count"`
	BackupMaxAgeDays    int               `json:"backup_max_age_days"`
	LogsMaxAgeDays      int               `json:"logs_max_age_days"`
	KBPendingDays       int               `json:"kb_pending_days"`
	ReportDays          int               `json:"report_days"`
	ScheduleEnabled     bool              `json:"schedule_enabled"`
	UpdatedAt           string            `json:"updated_at"`
	UpdatedBy           string            `json:"updated_by"`
	LastRun             *retention.Report `json:"last_run"`
}

func (s *Server) loadRetentionSettingsResponse(ctx context.Context) (retentionSettingsResponse, error) {
	rec, err := s.deps.Store.GetRetentionPolicy(ctx)
	if err != nil {
		return retentionSettingsResponse{}, err
	}
	resp := retentionSettingsResponse{
		ArtifactsOrphanDays: rec.Policy.ArtifactsOrphanDays,
		BackupKeepCount:     rec.Policy.BackupKeepCount,
		BackupMaxAgeDays:    rec.Policy.BackupMaxAgeDays,
		LogsMaxAgeDays:      rec.Policy.LogsMaxAgeDays,
		KBPendingDays:       rec.Policy.KBPendingDays,
		ReportDays:          rec.Policy.ReportDays,
		ScheduleEnabled:     rec.Policy.ScheduleEnabled,
		UpdatedAt:           rec.UpdatedAt,
		UpdatedBy:           rec.UpdatedBy,
		LastRun:             nil,
	}
	raw, lastErr := s.deps.Store.GetRetentionLastRun(ctx)
	if lastErr == nil {
		resp.LastRun = retention.DecodeLastRun(raw)
	} else if !errors.Is(lastErr, store.ErrNotFound) {
		return retentionSettingsResponse{}, lastErr
	}
	return resp, nil
}

func (s *Server) getRetentionSettings(w http.ResponseWriter, r *http.Request) {
	resp, err := s.loadRetentionSettingsResponse(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) updateRetentionSettings(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid retention policy request body")
		return
	}
	policy, err := domain.DecodeRetentionPolicyJSON(raw)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	current, err := s.deps.Store.GetRetentionPolicy(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	actor := "operator"
	if p, ok := authPrincipalFromRequest(r); ok && strings.TrimSpace(p.actor) != "" {
		actor = strings.TrimSpace(p.actor)
	}
	now := s.deps.Now().UTC()
	if err := s.deps.Store.PutRetentionPolicy(r.Context(), policy, now, actor); err != nil {
		writeStoreErr(w, err, "retention settings not found")
		return
	}
	changed := current.Policy.ChangedFields(policy)
	if changed == nil {
		changed = []string{}
	}
	s.recordOperatorAuditEvent(r, retention.EventRetentionSettingsUpdated, map[string]any{
		"changed_fields": changed,
		"changed":        changed,
		"updated_by":     actor,
	}, now)
	resp, err := s.loadRetentionSettingsResponse(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) postRetentionRun(w http.ResponseWriter, r *http.Request) {
	dryRun := false
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid retention run request body")
		return
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 {
		if trimmed[0] != '{' {
			writeError(w, http.StatusBadRequest, "bad_request", "request body must be a single JSON object")
			return
		}
		var wire struct {
			DryRun json.RawMessage `json:"dry_run"`
		}
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&wire); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		var trailing any
		if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "bad_request", "request body must contain a single JSON object")
			return
		}
		if len(wire.DryRun) > 0 {
			rawBool := bytes.TrimSpace(wire.DryRun)
			if bytes.Equal(rawBool, []byte("null")) {
				writeError(w, http.StatusBadRequest, "bad_request", "dry_run must be a boolean")
				return
			}
			var parsed bool
			if err := json.Unmarshal(rawBool, &parsed); err != nil {
				writeError(w, http.StatusBadRequest, "bad_request", "dry_run must be a boolean")
				return
			}
			dryRun = parsed
		}
	}
	if s.deps.RetentionEnqueuer == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "retention enqueuer is not configured")
		return
	}
	jobID, err := s.deps.RetentionEnqueuer.EnqueueRetention(r.Context(), dryRun)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "retention enqueue failed")
		return
	}
	s.recordOperatorAuditEvent(r, retention.EventRetentionRunRequested, map[string]any{
		"job_id":  jobID,
		"dry_run": dryRun,
	}, s.deps.Now().UTC())
	writeJSON(w, http.StatusAccepted, map[string]any{
		"job_id":  jobID,
		"status":  "queued",
		"dry_run": dryRun,
	})
}
