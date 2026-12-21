package api

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"pwnix/internal/domain"
	"pwnix/internal/report"
	"pwnix/internal/store"
)

func (s *Server) requireReportsService(w http.ResponseWriter) bool {
	if s.deps.Reports == nil || s.deps.Reports.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "report service is not configured")
		return false
	}
	return true
}

func writeReportServiceErr(w http.ResponseWriter, err error, notFoundMsg string) {
	switch {
	case errors.Is(err, report.ErrNarratorUnavailable):
		writeError(w, http.StatusConflict, "narrative_unavailable_in_rtd", "narrative is unavailable in rtd; use deterministic report")
	case errors.Is(err, report.ErrApprovalRequired):
		writeError(w, http.StatusForbidden, "approval_required", "approval is required")
	case errors.Is(err, report.ErrApprovalHashMismatch):
		writeError(w, http.StatusConflict, "approval_hash_mismatch", "approval hash mismatch")
	case errors.Is(err, report.ErrApprovalConsumed):
		writeError(w, http.StatusConflict, "approval_consumed", "approval already consumed")
	case errors.Is(err, report.ErrApprovalExpired):
		writeError(w, http.StatusConflict, "approval_expired", "approval has expired")
	case errors.Is(err, report.ErrApprovalInvalid):
		writeError(w, http.StatusForbidden, "approval_denied", "approval is invalid or not approved")
	case errors.Is(err, report.ErrReportStale):
		writeError(w, http.StatusConflict, "report_stale", "report is stale and must be re-rendered")
	case errors.Is(err, report.ErrInvalidExportFormat):
		writeError(w, http.StatusBadRequest, "bad_request", "invalid export format")
	case errors.Is(err, report.ErrInvalidLanguage):
		writeError(w, http.StatusBadRequest, "bad_request", "language must be en or vi")
	case errors.Is(err, report.ErrRedactionLeak):
		writeError(w, http.StatusConflict, "redaction_leak", "redaction leak detected")
	case errors.Is(err, report.ErrReportValidationFailed):
		writeError(w, http.StatusConflict, "report_validation_failed", "report validation failed")
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", notFoundMsg)
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

type createProfileReportRequest struct {
	EngagementID     string `json:"engagement_id"`
	RunID            string `json:"run_id"`
	Profile          string `json:"profile"`
	Language         string `json:"language"`
	RequireNarrative bool   `json:"require_narrative"`
}

func (s *Server) createProfileReport(w http.ResponseWriter, r *http.Request) {
	if !s.requireReportsService(w) {
		return
	}
	var req createProfileReportRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	engagementID := strings.TrimSpace(req.EngagementID)
	if engagementID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "engagement_id is required")
		return
	}
	profile := domain.ReportProfile(strings.TrimSpace(req.Profile))
	if profile == "" {
		profile = domain.DefaultReportProfile
	}
	if !profile.Valid() {
		writeError(w, http.StatusBadRequest, "bad_request", "profile must be bug_bounty|client_redteam|apt_attack|technical_writeup")
		return
	}
	lang := strings.TrimSpace(req.Language)
	if lang == "" {
		lang = "en"
	}
	if lang != "en" && lang != "vi" {
		writeError(w, http.StatusBadRequest, "bad_request", "language must be en or vi")
		return
	}
	if req.RequireNarrative && s.deps.Reports.Narrator == nil {
		writeError(w, http.StatusConflict, "narrative_unavailable_in_rtd", "narrative is unavailable in rtd; use deterministic report")
		return
	}
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	runID := strings.TrimSpace(req.RunID)
	if runID != "" {
		run, err := s.deps.Store.GetRun(r.Context(), runID)
		if err != nil {
			writeStoreErr(w, err, "run not found")
			return
		}
		if run.EngagementID != engagementID {
			writeError(w, http.StatusBadRequest, "bad_request", "run does not belong to engagement")
			return
		}
	}
	res, err := s.deps.Reports.RenderProfileReport(r.Context(), report.RenderRequest{
		EngagementID: engagementID, RunID: runID, Profile: profile, Language: lang,
		RequireNarrative: req.RequireNarrative, Persist: true,
	})
	if err != nil {
		writeReportServiceErr(w, err, "report target not found")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"report_run": res.ReportRun,
		"preview":    res.Preview,
		"summary":    res.Summary,
	})
}

func (s *Server) getProfileReport(w http.ResponseWriter, r *http.Request) {
	if !s.requireReportsService(w) {
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	res, fresh, err := s.deps.Reports.GetProfileReport(r.Context(), id)
	if err != nil {
		writeReportServiceErr(w, err, "report not found")
		return
	}
	exports, err := s.deps.Store.ListReportExportsByReportRun(r.Context(), id)
	if err != nil {
		writeStoreErr(w, err, "report not found")
		return
	}
	if exports == nil {
		exports = []domain.ReportExport{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"report_run":       res.ReportRun,
		"preview":          res.Preview,
		"exports":          exports,
		"input_fresh":      fresh,
		"narrative_status": res.NarrativeStatus,
	})
}

func parseBoolQuery(raw string, def bool) (bool, error) {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if raw == "" {
		return def, nil
	}
	switch raw {
	case "1", "true", "yes":
		return true, nil
	case "0", "false", "no":
		return false, nil
	default:
		return false, errors.New("boolean query parameter must be true or false")
	}
}

func (s *Server) exportProfileReport(w http.ResponseWriter, r *http.Request) {
	if !s.requireReportsService(w) {
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "report run id is required")
		return
	}
	q := r.URL.Query()
	format := strings.ToLower(strings.TrimSpace(q.Get("format")))
	if !domain.ReportFormat(format).Valid() {
		writeError(w, http.StatusBadRequest, "bad_request", "format must be zip, md, json or html")
		return
	}
	lang := strings.TrimSpace(q.Get("lang"))
	if lang != "" && lang != "en" && lang != "vi" {
		writeError(w, http.StatusBadRequest, "bad_request", "lang must be en or vi")
		return
	}
	includeEvidence, err := parseBoolQuery(q.Get("include_evidence"), true)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	redactPII, err := parseBoolQuery(q.Get("redact_pii"), true)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	approvalID := strings.TrimSpace(r.Header.Get("X-RT-Approval-Id"))
	approvalHash := strings.TrimSpace(r.Header.Get("X-RT-Approval-Hash"))
	if approvalID == "" || approvalHash == "" {
		writeError(w, http.StatusForbidden, "approval_required", "X-RT-Approval-Id and X-RT-Approval-Hash are required")
		return
	}
	res, err := s.deps.Reports.ExportReport(r.Context(), report.ExportRequest{
		ReportRunID: id, Format: format, Language: lang, IncludeEvidence: includeEvidence,
		RedactPII: redactPII, IncludePII: !redactPII, ApprovalID: approvalID, ApprovalHash: approvalHash,
	})
	if err != nil {
		writeReportServiceErr(w, err, "report not found")
		return
	}
	contentType := "application/octet-stream"
	ext := format
	switch format {
	case "zip":
		contentType = "application/zip"
	case "md":
		contentType = "text/markdown; charset=utf-8"
	case "json":
		contentType = "application/json"
	case "html":
		contentType = "text/html; charset=utf-8"
	}
	profile := string(res.ReportRun.Profile)
	effectiveLang := lang
	if effectiveLang == "" {
		effectiveLang = string(res.ReportRun.Language)
	}
	filename := fmt.Sprintf("report-%s-%s-%s.%s", sanitizeFilenamePart(profile), sanitizeFilenamePart(res.ReportRun.ID), sanitizeFilenamePart(effectiveLang), ext)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(res.Data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(res.Data)
}

func (s *Server) listProfileReports(w http.ResponseWriter, r *http.Request) {
	if !s.requireReportsService(w) {
		return
	}
	q := r.URL.Query()
	engagementID := strings.TrimSpace(q.Get("engagement_id"))
	runID := strings.TrimSpace(q.Get("run_id"))
	profile := domain.ReportProfile(strings.TrimSpace(q.Get("profile")))
	if profile != "" && !profile.Valid() {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid profile filter")
		return
	}
	language := domain.ReportLanguage(strings.TrimSpace(q.Get("language")))
	if language != "" && !language.Valid() {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid language filter")
		return
	}
	limit := 20
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 100 {
			writeError(w, http.StatusBadRequest, "bad_request", "limit must be an integer between 1 and 100")
			return
		}
		limit = n
	}
	offset := 0
	if raw := strings.TrimSpace(q.Get("offset")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 || n > maxReportListOffset {
			writeError(w, http.StatusBadRequest, "bad_request", "offset must be an integer between 0 and 1000000")
			return
		}
		offset = n
	}
	runs, total, err := s.deps.Store.ListReportRunsByScope(r.Context(), engagementID, runID, profile, language, limit, offset)
	if err != nil {
		writeStoreErr(w, err, "reports not found")
		return
	}
	if runs == nil {
		runs = []domain.ReportRun{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data": runs, "total": total, "limit": limit, "offset": offset,
	})
}

var (
	_ = io.EOF
	_ = time.Second
)
