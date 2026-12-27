package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/poc"
	"pwnix/internal/store"
)

func (s *Server) requirePOCService(w http.ResponseWriter) bool {
	if s.deps.POC == nil || s.deps.POC.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "poc service is not configured")
		return false
	}
	return true
}

func writePOCServiceErr(w http.ResponseWriter, err error, notFoundMsg string) {
	switch {
	case errors.Is(err, poc.ErrApprovalRequired):
		writeError(w, http.StatusForbidden, "approval_required", "approval is required")
	case errors.Is(err, poc.ErrApprovalHashMismatch):
		writeError(w, http.StatusConflict, "approval_hash_mismatch", "approval hash mismatch")
	case errors.Is(err, poc.ErrApprovalConsumed):
		writeError(w, http.StatusConflict, "approval_consumed", "approval already consumed")
	case errors.Is(err, poc.ErrApprovalExpired):
		writeError(w, http.StatusConflict, "approval_expired", "approval has expired")
	case errors.Is(err, poc.ErrApprovalInvalid):
		writeError(w, http.StatusForbidden, "approval_denied", "approval is invalid or not approved")
	case errors.Is(err, poc.ErrScopeDenied), errors.Is(err, poc.ErrEngagementUnauthorized):
		writeError(w, http.StatusForbidden, "scope_denied", "target is outside engagement scope")
	case errors.Is(err, poc.ErrFindingNotVerified):
		writeError(w, http.StatusConflict, "finding_not_verified", "finding is not verified")
	case errors.Is(err, poc.ErrPackageNotFound):
		writeError(w, http.StatusNotFound, "not_found", notFoundMsg)
	case errors.Is(err, poc.ErrInvalidMode):
		writeError(w, http.StatusBadRequest, "bad_request", "invalid replay mode")
	case errors.Is(err, poc.ErrInvalidInterpreter):
		writeError(w, http.StatusBadRequest, "bad_request", "interpreter does not match package language")
	case errors.Is(err, poc.ErrArgsContainSecret):
		writeError(w, http.StatusBadRequest, "bad_request", "invalid or secret-bearing arguments")
	case errors.Is(err, poc.ErrTargetRequired):
		writeError(w, http.StatusBadRequest, "bad_request", "invalid target_ref")
	case errors.Is(err, poc.ErrUnsupportedLanguage), errors.Is(err, poc.ErrInvalidPackage), errors.Is(err, poc.ErrInvalidExpectedCheck):
		writeError(w, http.StatusBadRequest, "bad_request", "invalid package or expected check")
	case errors.Is(err, poc.ErrScopeUnavailable), errors.Is(err, poc.ErrInterpreterUnavailable), errors.Is(err, poc.ErrExecutorUnavailable):
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "poc replay dependency is unavailable")
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", notFoundMsg)
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

func (s *Server) appendPOCAudit(ctx context.Context, runID, kind string, payload map[string]any) {
	if s == nil || s.deps.Store == nil {
		return
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	var rid *string
	if strings.TrimSpace(runID) != "" {
		id := runID
		rid = &id
	}
	now := time.Now().UTC()
	if s.deps.Now != nil {
		now = s.deps.Now().UTC()
	}
	_, _ = s.deps.Store.AppendEvent(ctx, domain.Event{
		RunID: rid, Ts: now, Kind: kind, ActorType: domain.EventActorOperator, PayloadJSON: string(b),
	})
}

type pocPackageRequest struct {
	RedactPII *bool `json:"redact_pii"`
}

func (s *Server) postPOCPackage(w http.ResponseWriter, r *http.Request) {
	if !s.requirePOCService(w) {
		return
	}
	pocID := strings.TrimSpace(chi.URLParam(r, "id"))
	if pocID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "poc id is required")
		return
	}
	var req pocPackageRequest
	if err := decodeJSON(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	redactPII := true
	if req.RedactPII != nil {
		redactPII = *req.RedactPII
	}
	pocRow, err := s.deps.Store.GetPOC(r.Context(), pocID)
	if err != nil {
		writeStoreErr(w, err, "poc not found")
		return
	}
	finding, err := s.deps.Store.GetFinding(r.Context(), pocRow.FindingID)
	if err != nil {
		writeStoreErr(w, err, "finding not found")
		return
	}
	// BuildStorePackage/BuildPackage enforce the finding gate: verified,
	// candidate and unverified findings may be packaged (candidate/unverified
	// packages feed approved replay verification), while rejected findings
	// fail closed with finding_not_verified.
	pkg, row, view, err := s.deps.POC.BuildStorePackage(r.Context(), poc.BuildInput{
		EngagementID: finding.EngagementID, RunID: finding.RunID,
		FindingID: finding.ID, POCID: pocRow.ID, RedactPII: redactPII,
	})
	if err != nil {
		writePOCServiceErr(w, err, "poc package unavailable")
		return
	}
	manifestFiles := make([]map[string]any, 0, len(pkg.Manifest.Files))
	for _, mf := range pkg.Manifest.Files {
		manifestFiles = append(manifestFiles, map[string]any{
			"path": mf.Path, "sha256": mf.SHA256, "size": mf.Size, "role": mf.Role,
			"media_type": mf.MediaType, "redacted": mf.Redacted,
		})
	}
	s.appendPOCAudit(r.Context(), finding.RunID, "poc_package_built", map[string]any{
		"finding_id": finding.ID, "poc_id": pocRow.ID, "package_id": row.ID,
		"manifest_sha256": row.ManifestSHA256, "language": row.Language,
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"preview": view,
		"manifest_metadata": map[string]any{
			"manifest_sha256":   pkg.ManifestSHA256,
			"entrypoint":        pkg.Entrypoint,
			"language":          pkg.Language,
			"verification_hash": pkg.VerificationHash,
			"created_at":        pkg.Manifest.CreatedAt,
			"files":             manifestFiles,
		},
		"package": row,
	})
}

func (s *Server) getPOCPackage(w http.ResponseWriter, r *http.Request) {
	if !s.requirePOCService(w) {
		return
	}
	pocID := strings.TrimSpace(chi.URLParam(r, "id"))
	if pocID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "poc id is required")
		return
	}
	view, err := s.deps.POC.PreviewPackage(r.Context(), pocID)
	if err != nil {
		if errors.Is(err, poc.ErrPackageNotFound) || errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "poc package not found")
			return
		}
		writePOCServiceErr(w, err, "poc package not found")
		return
	}
	writeJSON(w, http.StatusOK, view)
}

type pocReplayRequest struct {
	FindingID    string   `json:"finding_id"`
	RunID        string   `json:"run_id"`
	NodeID       string   `json:"node_id"`
	PackageID    string   `json:"package_id"`
	Mode         string   `json:"mode"`
	Interpreter  string   `json:"interpreter"`
	Args         []string `json:"args"`
	TargetRef    string   `json:"target_ref"`
	TimeoutS     int      `json:"timeout_s"`
	ApprovalID   string   `json:"approval_id"`
	ApprovalHash string   `json:"approval_hash"`
}

func (s *Server) postPOCReplay(w http.ResponseWriter, r *http.Request) {
	if !s.requirePOCService(w) {
		return
	}
	pocID := strings.TrimSpace(chi.URLParam(r, "id"))
	if pocID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "poc id is required")
		return
	}
	var req pocReplayRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if strings.TrimSpace(req.ApprovalID) == "" || strings.TrimSpace(req.ApprovalHash) == "" {
		writeError(w, http.StatusForbidden, "approval_required", "approval_id and approval_hash are required")
		return
	}
	pocRow, err := s.deps.Store.GetPOC(r.Context(), pocID)
	if err != nil {
		writeStoreErr(w, err, "poc not found")
		return
	}
	findingID := strings.TrimSpace(req.FindingID)
	if findingID == "" {
		findingID = pocRow.FindingID
	}
	finding, err := s.deps.Store.GetFinding(r.Context(), findingID)
	if err != nil {
		writeStoreErr(w, err, "finding not found")
		return
	}
	if pocRow.FindingID != finding.ID {
		writeError(w, http.StatusBadRequest, "bad_request", "poc does not belong to finding")
		return
	}
	runID := strings.TrimSpace(req.RunID)
	if runID == "" {
		runID = finding.RunID
	}
	timeout := time.Duration(req.TimeoutS) * time.Second
	replayReq := poc.ReplayRequest{
		EngagementID: finding.EngagementID, RunID: runID, NodeID: strings.TrimSpace(req.NodeID),
		FindingID: finding.ID, POCID: pocRow.ID, PackageID: strings.TrimSpace(req.PackageID),
		Mode: domain.POCRunMode(strings.TrimSpace(req.Mode)), Interpreter: strings.TrimSpace(req.Interpreter),
		Args: append([]string{}, req.Args...), TargetRef: strings.TrimSpace(req.TargetRef), Timeout: timeout,
		ApprovalID: strings.TrimSpace(req.ApprovalID), ApprovalHash: strings.TrimSpace(req.ApprovalHash),
	}
	plan, err := s.deps.POC.PrepareReplay(r.Context(), replayReq)
	if err != nil {
		writePOCServiceErr(w, err, "poc package or finding not found")
		return
	}
	replayRequestID := uuid.NewString()
	if _, err := s.deps.POC.ConsumeReplayApproval(r.Context(), plan, replayRequestID); err != nil {
		writePOCServiceErr(w, err, "approval not found")
		return
	}
	if s.deps.Engine == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "engine is not configured")
		return
	}
	payload := poc.POCReplayPayload{
		EngagementID: finding.EngagementID, RunID: runID, NodeID: replayReq.NodeID,
		FindingID: finding.ID, POCID: pocRow.ID, PackageID: plan.Package.ID,
		Mode: string(plan.Request.Mode), Interpreter: plan.Payload.Interpreter, Args: append([]string{}, plan.Request.Args...),
		TargetRef: plan.Payload.TargetRef, TimeoutSeconds: plan.Payload.TimeoutSeconds,
		ApprovalID: replayReq.ApprovalID, ApprovalHash: plan.ApprovalHash, ReplayRequestID: replayRequestID,
	}
	jobID, err := s.deps.Engine.EnqueuePOCReplay(r.Context(), payload)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "failed to enqueue poc replay job; approval remains consumed")
		return
	}
	s.appendPOCAudit(r.Context(), runID, "poc_replay_queued", map[string]any{
		"job_id": jobID, "replay_request_id": replayRequestID, "approval_id": replayReq.ApprovalID,
		"approval_hash": plan.ApprovalHash, "finding_id": finding.ID, "poc_id": pocRow.ID,
		"package_id": plan.Package.ID, "mode": string(plan.Request.Mode),
	})
	writeJSON(w, http.StatusAccepted, map[string]any{
		"job_id": jobID, "replay_request_id": replayRequestID, "poc_run_pending": true,
	})
}

func parsePOCListLimit(raw string) (int, error) {
	if strings.TrimSpace(raw) == "" {
		return 50, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 1 || n > 200 {
		return 0, errors.New("limit must be an integer between 1 and 200")
	}
	return n, nil
}

func (s *Server) listPOCruns(w http.ResponseWriter, r *http.Request) {
	findingID := strings.TrimSpace(r.URL.Query().Get("finding_id"))
	pocID := strings.TrimSpace(r.URL.Query().Get("poc_id"))
	if findingID == "" && pocID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "finding_id or poc_id is required")
		return
	}
	limit, err := parsePOCListLimit(r.URL.Query().Get("limit"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	var runs []domain.POCRun
	if pocID != "" {
		runs, err = s.deps.Store.ListPOCRunByPOC(r.Context(), pocID)
	} else {
		runs, err = s.deps.Store.ListPOCRunByFinding(r.Context(), findingID)
	}
	if err != nil {
		writeStoreErr(w, err, "poc runs not found")
		return
	}
	filtered := make([]domain.POCRun, 0, len(runs))
	for _, run := range runs {
		if pocID != "" && findingID != "" && run.FindingID != findingID {
			continue
		}
		filtered = append(filtered, run)
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		if !filtered[i].StartedAt.Equal(filtered[j].StartedAt) {
			return filtered[i].StartedAt.After(filtered[j].StartedAt)
		}
		return filtered[i].ID > filtered[j].ID
	})
	if len(filtered) > limit {
		filtered = filtered[:limit]
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": filtered})
}

func (s *Server) listPOCs(w http.ResponseWriter, r *http.Request) {
	findingID := strings.TrimSpace(r.URL.Query().Get("finding_id"))
	if findingID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "finding_id is required")
		return
	}
	if _, err := s.deps.Store.GetFinding(r.Context(), findingID); err != nil {
		writeStoreErr(w, err, "finding not found")
		return
	}
	limit, err := parsePOCListLimit(r.URL.Query().Get("limit"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	pocs, err := s.deps.Store.ListPOCsByFinding(r.Context(), findingID)
	if err != nil {
		writeStoreErr(w, err, "pocs not found")
		return
	}
	if len(pocs) > limit {
		pocs = pocs[:limit]
	}
	if pocs == nil {
		pocs = []domain.POC{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": pocs})
}
