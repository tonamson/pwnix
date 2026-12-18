package api

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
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

func (s *Server) getCaseItem(w http.ResponseWriter, r *http.Request) {
	run, ok := s.loadRun(w, r)
	if !ok {
		return
	}
	itemID := chi.URLParam(r, "itemID")
	item, err := s.deps.Store.GetCaseItem(r.Context(), itemID)
	if err != nil {
		writeStoreErr(w, err, "case item not found")
		return
	}
	if item.RunID != run.ID {
		writeError(w, http.StatusNotFound, "not_found", "case item not found")
		return
	}
	writeJSON(w, http.StatusOK, caseItemResponseFrom(*item))
}

type updateCaseItemStatusRequest struct {
	Status string `json:"status"`
}

// updateCaseItemStatus sets an operator-controlled verification/workflow status
// on a run case item. Status updates are allowed for any case kind, but only
// finding-kind items affect report verification gating (verified main
// Findings, open/closed unverified appendix, rejected appendix).
func (s *Server) updateCaseItemStatus(w http.ResponseWriter, r *http.Request) {
	var req updateCaseItemStatusRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	status := domain.CaseStatus(req.Status)
	if !status.Valid() {
		writeError(w, http.StatusBadRequest, "bad_request", "status must be one of open, verified, rejected, closed")
		return
	}
	run, ok := s.loadRun(w, r)
	if !ok {
		return
	}
	itemID := chi.URLParam(r, "itemID")
	item, err := s.deps.Store.GetCaseItem(r.Context(), itemID)
	if err != nil {
		writeStoreErr(w, err, "case item not found")
		return
	}
	if item.RunID != run.ID {
		writeError(w, http.StatusNotFound, "not_found", "case item not found")
		return
	}
	now := s.deps.Now().UTC()
	fromStatus := item.Status
	if err := s.deps.Store.UpdateCaseItemStatus(r.Context(), item.ID, status, now); err != nil {
		writeStoreErr(w, err, "case item not found")
		return
	}
	updated, err := s.deps.Store.GetCaseItem(r.Context(), item.ID)
	if err != nil {
		writeStoreErr(w, err, "case item not found")
		return
	}
	s.recordCaseItemStatusEvent(r, run.ID, item.ID, item.ProvenanceNode, fromStatus, status, now)
	writeJSON(w, http.StatusOK, caseItemResponseFrom(*updated))
}

func (s *Server) recordCaseItemStatusEvent(r *http.Request, runID, itemID, nodeID string, from, to domain.CaseStatus, ts time.Time) {
	payload, err := json.Marshal(map[string]any{
		"run_id":      runID,
		"item_id":     itemID,
		"from_status": string(from),
		"to_status":   string(to),
	})
	if err != nil {
		return
	}
	rid := runID
	_, _ = s.deps.Store.AppendEvent(r.Context(), domain.Event{
		RunID:       &rid,
		Ts:          ts,
		Kind:        "case_item_status_updated",
		ActorType:   domain.EventActorOperator,
		NodeID:      nodeID,
		PayloadJSON: string(payload),
	})
}
