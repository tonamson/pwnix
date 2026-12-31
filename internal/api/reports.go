package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/go-chi/chi/v5"
	"pwnix/internal/domain"
	"pwnix/internal/report"
	"pwnix/internal/store"
)

const (
	reportRebuildNarrativeDroppedWarning = "reporter narrative dropped on rebuild"
	defaultReportListLimit               = 20
	maxReportListLimit                   = 100
	maxReportListOffset                  = 1_000_000
	reportExportTimeout                  = 30 * time.Second
	reportExportAuditTimeout             = 5 * time.Second
	maxReportFilenamePart                = 96
)

var reportFilenameSanitizer = regexp.MustCompile(`[^A-Za-z0-9_-]+`)

type runReportResponse struct {
	Report caseItemResponse `json:"report"`
}

type runReportModelResponse struct {
	RunID      string          `json:"run_id"`
	CaseItemID string          `json:"case_item_id"`
	Model      json.RawMessage `json:"model"`
}

// latestReportItem scans the run's case items in reverse chronological order
// and returns the latest report-kind case item, using the same strict
// report.IsReportCaseItem predicate as the report builder (note kind, reporter
// provenance and report_kind=report content marker).
func (s *Server) latestReportItem(r *http.Request, runID string) (*domain.CaseItem, error) {
	items, err := s.deps.Store.ListCaseItemsByRun(r.Context(), runID)
	if err != nil {
		return nil, err
	}
	for i := len(items) - 1; i >= 0; i-- {
		if report.IsReportCaseItem(items[i]) {
			found := items[i]
			return &found, nil
		}
	}
	return nil, store.ErrNotFound
}

// getRunReport returns the latest report-kind case item for the run.
func (s *Server) getRunReport(w http.ResponseWriter, r *http.Request) {
	run, ok := s.loadRun(w, r)
	if !ok {
		return
	}
	item, err := s.latestReportItem(r, run.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "report not found")
			return
		}
		writeStoreErr(w, err, "run not found")
		return
	}
	writeJSON(w, http.StatusOK, runReportResponse{Report: caseItemResponseFrom(*item)})
}

// getRunReportModel returns the grounded report model stored alongside the
// latest report case item.
func (s *Server) getRunReportModel(w http.ResponseWriter, r *http.Request) {
	run, ok := s.loadRun(w, r)
	if !ok {
		return
	}
	item, err := s.latestReportItem(r, run.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "report not found")
			return
		}
		writeStoreErr(w, err, "run not found")
		return
	}
	var content struct {
		Model json.RawMessage `json:"model"`
	}
	if err := json.Unmarshal([]byte(item.ContentJSON), &content); err != nil {
		writeError(w, http.StatusNotFound, "not_found", "report model not found")
		return
	}
	model := bytes.TrimSpace(content.Model)
	if len(model) == 0 || bytes.Equal(model, []byte("null")) || model[0] != '{' {
		writeError(w, http.StatusNotFound, "not_found", "report model not found")
		return
	}
	writeJSON(w, http.StatusOK, runReportModelResponse{
		RunID:      run.ID,
		CaseItemID: item.ID,
		Model:      json.RawMessage(model),
	})
}

// rebuildRunReport deterministically rebuilds the grounded report from stored
// run data (no LLM/network call), preserving the existing report case item ID.
// Any previous Reporter narrative is unconditionally dropped because it may
// contradict facts changed by operator verification; a deterministic warning
// and audit flag record the drop. Used after operator verification changes.
func (s *Server) rebuildRunReport(w http.ResponseWriter, r *http.Request) {
	run, ok := s.loadRun(w, r)
	if !ok {
		return
	}
	item, err := s.latestReportItem(r, run.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "report not found")
			return
		}
		writeStoreErr(w, err, "run not found")
		return
	}
	nowFn := s.deps.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()
	model, err := report.BuildRunReport(r.Context(), report.Deps{
		Store:     s.deps.Store,
		Artifacts: s.deps.Artifacts,
		Now:       nowFn,
	}, run.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to rebuild report")
		return
	}
	ledger, err := report.BuildLedger(r.Context(), s.deps.Store, run.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to rebuild report")
		return
	}
	if errs := report.ValidateModel(model, *ledger); len(errs) > 0 {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to validate rebuilt report")
		return
	}

	// A previous Reporter narrative can contradict facts changed since it was
	// generated (for example a finding newly verified/rejected), and prose
	// cannot be re-grounded structurally. Drop it unconditionally and record a
	// deterministic warning when one existed.
	narrativeDropped := false
	var oldContent struct {
		Model json.RawMessage `json:"model"`
	}
	if err := json.Unmarshal([]byte(item.ContentJSON), &oldContent); err == nil && len(oldContent.Model) > 0 {
		var oldModel report.Model
		if err := json.Unmarshal(oldContent.Model, &oldModel); err == nil && strings.TrimSpace(oldModel.Narrative) != "" {
			narrativeDropped = true
		}
	}
	model.Narrative = ""
	if narrativeDropped {
		addRebuildWarning(model, reportRebuildNarrativeDroppedWarning)
		if errs := report.ValidateModel(model, *ledger); len(errs) > 0 {
			writeError(w, http.StatusInternalServerError, "internal_error", "failed to validate rebuilt report")
			return
		}
	}

	enMD, viMD, okRender := renderReportMarkdowns(model, ledger)
	if !okRender {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to validate rebuilt report")
		return
	}

	summary := report.DeriveSummary(model)
	persistence := "not_performed"
	if !model.PersistenceNotPerformed {
		persistence = "present"
	}
	contentJSON, err := json.Marshal(map[string]any{
		"report_kind":         "report",
		"schema_version":      report.ModelVersion,
		"language":            "en",
		"markdown":            enMD,
		"markdown_en":         enMD,
		"markdown_vi":         viMD,
		"summary":             summary,
		"verified_findings":   len(model.VerifiedFindings),
		"unverified_findings": len(model.UnverifiedFindings),
		"rejected_findings":   len(model.RejectedFindings),
		"persistence":         persistence,
		"graph_mmd":           model.Graph.Mermaid,
		"model":               model,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to rebuild report")
		return
	}
	if err := s.deps.Store.UpdateCaseItemContent(r.Context(), item.ID, string(contentJSON), now); err != nil {
		writeStoreErr(w, err, "report not found")
		return
	}
	updated, err := s.deps.Store.GetCaseItem(r.Context(), item.ID)
	if err != nil {
		writeStoreErr(w, err, "report not found")
		return
	}
	s.recordReportRebuiltEvent(r, run.ID, item.ID, len(model.VerifiedFindings), len(model.UnverifiedFindings), len(model.RejectedFindings), persistence, narrativeDropped, now)
	writeJSON(w, http.StatusOK, runReportResponse{Report: caseItemResponseFrom(*updated)})
}

func addRebuildWarning(m *report.Model, msg string) {
	if m == nil || msg == "" || len(m.Warnings) >= report.MaxWarnings {
		return
	}
	for _, w := range m.Warnings {
		if w == msg {
			return
		}
	}
	m.Warnings = append(m.Warnings, msg)
}

func renderReportMarkdowns(m *report.Model, ledger *report.Ledger) (enMD, viMD string, ok bool) {
	enMD, err := report.RenderMarkdown(m, "en")
	if err != nil {
		return "", "", false
	}
	viMD, err = report.RenderMarkdown(m, "vi")
	if err != nil {
		return "", "", false
	}
	if len(report.ValidateMarkdown(enMD, m, "en")) > 0 {
		return "", "", false
	}
	if len(report.ValidateMarkdown(viMD, m, "vi")) > 0 {
		return "", "", false
	}
	if ledger != nil && len(report.ValidateModel(m, *ledger)) > 0 {
		return "", "", false
	}
	return enMD, viMD, true
}

func (s *Server) recordReportRebuiltEvent(r *http.Request, runID, itemID string, verified, unverified, rejected int, persistence string, narrativeDropped bool, ts time.Time) {
	payload, err := json.Marshal(map[string]any{
		"run_id":              runID,
		"report_case_item_id": itemID,
		"verified_findings":   verified,
		"unverified_findings": unverified,
		"rejected_findings":   rejected,
		"persistence":         persistence,
		"narrative_dropped":   narrativeDropped,
	})
	if err != nil {
		return
	}
	rid := runID
	_, _ = s.deps.Store.AppendEvent(r.Context(), domain.Event{
		RunID:       &rid,
		Ts:          ts,
		Kind:        "report_rebuilt",
		ActorType:   domain.EventActorOperator,
		PayloadJSON: string(payload),
	})
}

func (s *Server) reportDeps() report.Deps {
	nowFn := s.deps.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return report.Deps{
		Store: s.deps.Store, Artifacts: s.deps.Artifacts,
		Redactor: s.v4Redactor(), Evidence: s.deps.Evidence, Now: nowFn,
	}
}

func parseReportLangParam(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "en", nil
	}
	if v == "en" || v == "vi" {
		return v, nil
	}
	return "", errors.New("lang must be en or vi")
}

// sanitizeFilenamePart confines a download filename component to a strict
// ASCII [A-Za-z0-9_-] alphabet with a bounded length. Quotes, CR/LF, path
// separators, dots, and all other characters are collapsed to underscores so
// malicious IDs cannot inject into Content-Disposition headers or path walk.
func sanitizeFilenamePart(id string) string {
	name := reportFilenameSanitizer.ReplaceAllString(id, "_")
	name = strings.Trim(name, "_-")
	if len(name) > maxReportFilenamePart {
		name = strings.Trim(name[:maxReportFilenamePart], "_-")
	}
	if name == "" {
		return "unknown"
	}
	return name
}

func writeZipDownload(w http.ResponseWriter, filename string, data []byte) {
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// exportAuditContext returns a bounded context detached from client
// cancellation so a best-effort export audit event is not lost when the
// client disconnects or the export request context is canceled.
func exportAuditContext(parent context.Context) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	return context.WithTimeout(context.WithoutCancel(parent), reportExportAuditTimeout)
}

func (s *Server) recordReportExportEvent(ctx context.Context, kind, runID, engagementID, lang string, manifest report.ExportManifest, sizeBytes int) {
	if s.deps.Store == nil {
		return
	}
	payload := map[string]any{
		"lang":          lang,
		"file_count":    len(manifest.Files),
		"size_bytes":    sizeBytes,
		"skipped_count": len(manifest.Skipped),
	}
	var rid *string
	if runID != "" {
		payload["run_id"] = runID
		id := runID
		rid = &id
	}
	if engagementID != "" {
		payload["engagement_id"] = engagementID
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	nowFn := s.deps.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	_, _ = s.deps.Store.AppendEvent(ctx, domain.Event{
		RunID:       rid,
		Ts:          nowFn().UTC(),
		Kind:        kind,
		ActorType:   domain.EventActorOperator,
		PayloadJSON: string(b),
	})
}

// exportRunReport serves GET /api/v1/runs/{id}/report/export?lang=en|vi,
// returning a validated deterministic ZIP of the latest run report, graph,
// manifest and referenced PoC/evidence artifacts.
func (s *Server) exportRunReport(w http.ResponseWriter, r *http.Request) {
	lang, err := parseReportLangParam(r.URL.Query().Get("lang"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	run, ok := s.loadRun(w, r)
	if !ok {
		return
	}
	if _, err := s.latestReportItem(r, run.ID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "report not found")
			return
		}
		writeStoreErr(w, err, "run not found")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), reportExportTimeout)
	defer cancel()
	zipBytes, manifest, err := report.ExportRunZIP(ctx, s.reportDeps(), run.ID, lang)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to export report")
		return
	}
	auditCtx, auditCancel := exportAuditContext(r.Context())
	s.recordReportExportEvent(auditCtx, "report_exported", run.ID, "", lang, manifest, len(zipBytes))
	auditCancel()
	writeZipDownload(w, "report-"+sanitizeFilenamePart(run.ID)+".zip", zipBytes)
}

type engagementReportResponse struct {
	EngagementID string          `json:"engagement_id"`
	GeneratedAt  time.Time       `json:"generated_at"`
	Model        json.RawMessage `json:"model"`
	MarkdownEN   string          `json:"markdown_en"`
	MarkdownVI   string          `json:"markdown_vi"`
}

// getEngagementReport serves GET /api/v1/engagements/{id}/report with the
// validated engagement rollup model and markdown in English and Vietnamese.
func (s *Server) getEngagementReport(w http.ResponseWriter, r *http.Request) {
	engagementID := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), reportExportTimeout)
	defer cancel()
	rollup, err := report.BuildEngagementRollup(ctx, s.reportDeps(), engagementID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to build engagement report")
		return
	}
	ledger, err := report.BuildEngagementLedger(ctx, s.deps.Store, engagementID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to build engagement report")
		return
	}
	if len(report.ValidateRollup(rollup, *ledger)) > 0 {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to validate engagement report")
		return
	}
	enMD, err := report.RenderRollupMarkdown(rollup, "en")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to render engagement report")
		return
	}
	viMD, err := report.RenderRollupMarkdown(rollup, "vi")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to render engagement report")
		return
	}
	if len(report.ValidateRollupMarkdown(enMD, rollup, "en", *ledger)) > 0 ||
		len(report.ValidateRollupMarkdown(viMD, rollup, "vi", *ledger)) > 0 {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to validate engagement report")
		return
	}
	modelJSON, err := report.ReportJSON(rollup)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to encode engagement report")
		return
	}
	writeJSON(w, http.StatusOK, engagementReportResponse{
		EngagementID: rollup.EngagementID,
		GeneratedAt:  rollup.GeneratedAt,
		Model:        json.RawMessage(bytes.TrimSpace(modelJSON)),
		MarkdownEN:   enMD,
		MarkdownVI:   viMD,
	})
}

// getEngagementFindingsReport serves GET /api/v1/engagements/{id}/report/findings
// as a standalone, printable HTML findings catalogue (summary table + per-finding
// impact/evidence, PoC referenced not embedded). The UI "Xuất PDF" button opens
// this in a new window and prints it.
func (s *Server) getEngagementFindingsReport(w http.ResponseWriter, r *http.Request) {
	if s.deps.Reports == nil || s.deps.Reports.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "report service unavailable")
		return
	}
	engagementID := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), reportExportTimeout)
	defer cancel()
	html, err := s.deps.Reports.FindingsReportHTML(ctx, engagementID, "", r.URL.Query().Get("lang"))
	if err != nil {
		if errors.Is(err, report.ErrInvalidLanguage) {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid lang")
			return
		}
		slog.Error("findings report render failed", "engagement_id", engagementID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to render findings report")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(html)
}

// exportEngagementReport serves GET /api/v1/engagements/{id}/report/export
// with the deterministic engagement rollup ZIP export.
func (s *Server) exportEngagementReport(w http.ResponseWriter, r *http.Request) {
	lang, err := parseReportLangParam(r.URL.Query().Get("lang"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	engagementID := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), reportExportTimeout)
	defer cancel()
	zipBytes, manifest, err := report.ExportEngagementZIP(ctx, s.reportDeps(), engagementID, lang)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to export engagement report")
		return
	}
	auditCtx, auditCancel := exportAuditContext(r.Context())
	s.recordReportExportEvent(auditCtx, "engagement_report_exported", "", engagementID, lang, manifest, len(zipBytes))
	auditCancel()
	writeZipDownload(w, "engagement-report-"+sanitizeFilenamePart(engagementID)+".zip", zipBytes)
}

type reportListEntry struct {
	RunID              string    `json:"run_id"`
	EngagementID       string    `json:"engagement_id"`
	EngagementName     string    `json:"engagement_name"`
	RunStatus          string    `json:"run_status"`
	RunGoal            string    `json:"run_goal"`
	ReportCaseItemID   string    `json:"report_case_item_id"`
	Title              string    `json:"title"`
	Summary            string    `json:"summary"`
	VerifiedFindings   int       `json:"verified_findings"`
	UnverifiedFindings int       `json:"unverified_findings"`
	RejectedFindings   int       `json:"rejected_findings"`
	Persistence        string    `json:"persistence"`
	Languages          []string  `json:"languages"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

type reportsListResponse struct {
	Data   []reportListEntry `json:"data"`
	Total  int               `json:"total"`
	Limit  int               `json:"limit"`
	Offset int               `json:"offset"`
}

func parseReportListQuery(r *http.Request) (engagementID string, limit, offset int, err error) {
	q := r.URL.Query()
	engagementID = strings.TrimSpace(q.Get("engagement_id"))
	limit = defaultReportListLimit
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		n, perr := strconv.Atoi(raw)
		if perr != nil || n < 1 || n > maxReportListLimit {
			return "", 0, 0, fmt.Errorf("limit must be an integer between 1 and %d", maxReportListLimit)
		}
		limit = n
	}
	offset = 0
	if raw := strings.TrimSpace(q.Get("offset")); raw != "" {
		n, perr := strconv.Atoi(raw)
		if perr != nil || n < 0 || n > maxReportListOffset {
			return "", 0, 0, fmt.Errorf("offset must be an integer between 0 and %d", maxReportListOffset)
		}
		offset = n
	}
	return engagementID, limit, offset, nil
}

func sanitizeListText(s string, max int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	var b strings.Builder
	for _, r := range s {
		if r == '\r' || r == '\n' || r == '\t' {
			r = ' '
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if max <= 0 {
		return ""
	}
	runes := []rune(out)
	if len(runes) > max {
		if max == 1 {
			return "…"
		}
		out = string(runes[:max-1]) + "…"
	}
	return out
}

func parseReportListContent(content string) (summary string, verified, unverified, rejected int, persistence string, languages []string) {
	languages = []string{}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(content), &raw); err != nil {
		return "", 0, 0, 0, "", languages
	}
	getString := func(key string) string {
		v, ok := raw[key]
		if !ok {
			return ""
		}
		var s string
		if err := json.Unmarshal(v, &s); err != nil {
			return ""
		}
		return s
	}
	getCount := func(key string) int {
		v, ok := raw[key]
		if !ok {
			return 0
		}
		var n int
		if err := json.Unmarshal(v, &n); err == nil && n >= 0 {
			return n
		}
		var f float64
		if err := json.Unmarshal(v, &f); err == nil && f >= 0 && f == float64(int(f)) {
			return int(f)
		}
		return 0
	}
	summary = sanitizeListText(getString("summary"), 300)
	verified = getCount("verified_findings")
	unverified = getCount("unverified_findings")
	rejected = getCount("rejected_findings")
	switch p := getString("persistence"); p {
	case "present", "not_performed":
		persistence = p
	}
	if strings.TrimSpace(getString("markdown_en")) != "" || strings.TrimSpace(getString("markdown")) != "" {
		languages = append(languages, "en")
	}
	if strings.TrimSpace(getString("markdown_vi")) != "" {
		languages = append(languages, "vi")
	}
	return summary, verified, unverified, rejected, persistence, languages
}

// listReports serves GET /api/v1/reports: runs with a latest report case item,
// optionally filtered by engagement, ordered by latest report updated_at desc
// then run_id asc, with bounded pagination.
func (s *Server) listReports(w http.ResponseWriter, r *http.Request) {
	if source := strings.TrimSpace(r.URL.Query().Get("source")); source != "" {
		if source != "profile" {
			writeError(w, http.StatusBadRequest, "bad_request", "source must be profile")
			return
		}
		s.listProfileReports(w, r)
		return
	}
	engagementID, limit, offset, err := parseReportListQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	ctx := r.Context()
	engNames := map[string]string{}
	runMap := map[string]domain.Run{}
	if engagementID != "" {
		eng, err := s.deps.Store.GetEngagement(ctx, engagementID)
		if err != nil {
			writeStoreErr(w, err, "engagement not found")
			return
		}
		engNames[eng.ID] = eng.Name
		runs, err := s.deps.Store.ListRunsByEngagement(ctx, engagementID)
		if err != nil {
			writeStoreErr(w, err, "engagement not found")
			return
		}
		for _, run := range runs {
			runMap[run.ID] = run
		}
	} else {
		engs, err := s.deps.Store.ListEngagements(ctx)
		if err != nil {
			writeStoreErr(w, err, "reports not found")
			return
		}
		for _, eng := range engs {
			engNames[eng.ID] = eng.Name
			runs, err := s.deps.Store.ListRunsByEngagement(ctx, eng.ID)
			if err != nil {
				writeStoreErr(w, err, "reports not found")
				return
			}
			for _, run := range runs {
				runMap[run.ID] = run
			}
		}
	}
	items, err := s.deps.Store.ListReportCaseItems(ctx, engagementID)
	if err != nil {
		writeStoreErr(w, err, "reports not found")
		return
	}
	latest := map[string]domain.CaseItem{}
	for _, item := range items {
		if !report.IsReportCaseItem(item) {
			continue
		}
		run, ok := runMap[item.RunID]
		if !ok {
			continue
		}
		if engagementID != "" && run.EngagementID != engagementID {
			continue
		}
		cur, exists := latest[item.RunID]
		if !exists || item.CreatedAt.After(cur.CreatedAt) ||
			(item.CreatedAt.Equal(cur.CreatedAt) && item.ID > cur.ID) {
			latest[item.RunID] = item
		}
	}
	entries := make([]reportListEntry, 0, len(latest))
	for runID, item := range latest {
		run := runMap[runID]
		summary, verified, unverified, rejected, persistence, languages := parseReportListContent(item.ContentJSON)
		title := sanitizeListText(item.Title, 200)
		if title == "" {
			title = sanitizeListText(summary, 200)
		}
		entries = append(entries, reportListEntry{
			RunID:              run.ID,
			EngagementID:       run.EngagementID,
			EngagementName:     engNames[run.EngagementID],
			RunStatus:          string(run.Status),
			RunGoal:            sanitizeListText(run.Goal, 500),
			ReportCaseItemID:   item.ID,
			Title:              title,
			Summary:            summary,
			VerifiedFindings:   verified,
			UnverifiedFindings: unverified,
			RejectedFindings:   rejected,
			Persistence:        persistence,
			Languages:          languages,
			CreatedAt:          item.CreatedAt,
			UpdatedAt:          item.UpdatedAt,
		})
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if !entries[i].UpdatedAt.Equal(entries[j].UpdatedAt) {
			return entries[i].UpdatedAt.After(entries[j].UpdatedAt)
		}
		if entries[i].RunID != entries[j].RunID {
			return entries[i].RunID < entries[j].RunID
		}
		return entries[i].ReportCaseItemID < entries[j].ReportCaseItemID
	})
	total := len(entries)
	out := []reportListEntry{}
	if offset < total {
		end := offset + limit
		if end > total {
			end = total
		}
		out = append(out, entries[offset:end]...)
	}
	writeJSON(w, http.StatusOK, reportsListResponse{
		Data: out, Total: total, Limit: limit, Offset: offset,
	})
}
