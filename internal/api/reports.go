package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"rtresearch/internal/domain"
	"rtresearch/internal/report"
	"rtresearch/internal/store"
)

const reportRebuildNarrativeDroppedWarning = "reporter narrative dropped on rebuild"

type runReportResponse struct {
	Report caseItemResponse `json:"report"`
}

type runReportModelResponse struct {
	RunID      string          `json:"run_id"`
	CaseItemID string          `json:"case_item_id"`
	Model      json.RawMessage `json:"model"`
}

// latestReportItem scans the run's case items in reverse chronological order
// and returns the latest report-kind case item.
func (s *Server) latestReportItem(r *http.Request, runID string) (*domain.CaseItem, error) {
	items, err := s.deps.Store.ListCaseItemsByRun(r.Context(), runID)
	if err != nil {
		return nil, err
	}
	for i := len(items) - 1; i >= 0; i-- {
		item := items[i]
		var header struct {
			ReportKind string `json:"report_kind"`
		}
		if err := json.Unmarshal([]byte(item.ContentJSON), &header); err != nil {
			continue
		}
		if header.ReportKind == "report" {
			found := item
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
