package api

import (
	"encoding/json"
	"net/http"
	"time"

	"rtresearch/internal/domain"
)

type caseItemResponse struct {
	ID               string            `json:"id"`
	RunID            string            `json:"run_id"`
	Kind             domain.CaseKind   `json:"kind"`
	Trust            domain.CaseTrust  `json:"trust"`
	Status           domain.CaseStatus `json:"status"`
	Title            string            `json:"title"`
	ContentJSON      json.RawMessage   `json:"content_json"`
	ProvenanceAgent  string            `json:"provenance_agent"`
	ProvenanceNode   string            `json:"provenance_node"`
	ProvenanceSource string            `json:"provenance_source"`
	ArtifactRefsJSON json.RawMessage   `json:"artifact_refs_json"`
	CreatedAt        time.Time         `json:"created_at"`
	UpdatedAt        time.Time         `json:"updated_at"`
}

func caseItemResponseFrom(c domain.CaseItem) caseItemResponse {
	return caseItemResponse{
		ID:               c.ID,
		RunID:            c.RunID,
		Kind:             c.Kind,
		Trust:            c.Trust,
		Status:           c.Status,
		Title:            c.Title,
		ContentJSON:      rawJSONOrFallback(c.ContentJSON, "{}"),
		ProvenanceAgent:  c.ProvenanceAgent,
		ProvenanceNode:   c.ProvenanceNode,
		ProvenanceSource: c.ProvenanceSource,
		ArtifactRefsJSON: rawJSONOrFallback(c.ArtifactRefsJSON, "[]"),
		CreatedAt:        c.CreatedAt,
		UpdatedAt:        c.UpdatedAt,
	}
}

func (s *Server) listCaseItems(w http.ResponseWriter, r *http.Request) {
	run, ok := s.loadRun(w, r)
	if !ok {
		return
	}
	items, err := s.deps.Store.ListCaseItemsByRun(r.Context(), run.ID)
	if err != nil {
		writeStoreErr(w, err, "run not found")
		return
	}
	out := make([]caseItemResponse, 0, len(items))
	for _, item := range items {
		out = append(out, caseItemResponseFrom(item))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

type runReportResponse struct {
	Report caseItemResponse `json:"report"`
}

// getRunReport returns the latest report-kind case item for the run, scanning
// the run's case items in reverse chronological order.
func (s *Server) getRunReport(w http.ResponseWriter, r *http.Request) {
	run, ok := s.loadRun(w, r)
	if !ok {
		return
	}
	items, err := s.deps.Store.ListCaseItemsByRun(r.Context(), run.ID)
	if err != nil {
		writeStoreErr(w, err, "run not found")
		return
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
			writeJSON(w, http.StatusOK, runReportResponse{Report: caseItemResponseFrom(item)})
			return
		}
	}
	writeError(w, http.StatusNotFound, "not_found", "report not found")
}
