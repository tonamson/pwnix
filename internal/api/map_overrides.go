package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"pwnix/internal/chaingraph"
	"pwnix/internal/domain"
)

// mapOverrideAudit is the audit event kind emitted on create/undo of a manual
// map identity override.
const mapOverrideAudit = "map_override"

type mapMergeRequest struct {
	NodeA string `json:"node_a"`
	NodeB string `json:"node_b"`
}

type mapSplitRequest struct {
	NodeID string `json:"node_id"`
}

type mapOverrideResponse struct {
	ID           string                          `json:"id"`
	EngagementID string                          `json:"engagement_id"`
	Kind         domain.NodeIdentityOverrideKind `json:"kind"`
	NodeA        string                          `json:"node_a"`
	NodeB        string                          `json:"node_b,omitempty"`
	At           time.Time                       `json:"at"`
}

func mapOverrideResponseFrom(o domain.NodeIdentityOverride) mapOverrideResponse {
	return mapOverrideResponse{
		ID: o.ID, EngagementID: o.EngagementID, Kind: o.Kind,
		NodeA: o.NodeA, NodeB: o.NodeB, At: o.At,
	}
}

// mapOverrideNodeIDs loads the engagement and builds its current impact graph,
// returning node id -> kind so merge/split targets can be validated. Fail-closed if a required dep is nil. Errors are httpStatusError-typed
// so callers route them straight through writeStoreErr.
func (s *Server) mapOverrideNodeIDs(ctx context.Context, engagementID string) (map[string]chaingraph.NodeKind, error) {
	if s.deps.Store == nil || s.deps.Evidence == nil {
		return nil, &httpStatusError{status: http.StatusServiceUnavailable, code: "unavailable", message: "impact graph is not configured"}
	}
	if _, err := s.deps.Store.GetEngagement(ctx, engagementID); err != nil {
		return nil, err
	}
	view, err := chaingraph.BuildImpactGraph(ctx, chaingraph.GraphDeps{
		Store: s.deps.Store, Evidence: s.deps.Evidence, Now: s.deps.Now,
	}, engagementID)
	if err != nil {
		return nil, internalStatusErr("failed to build impact graph")
	}
	kinds := make(map[string]chaingraph.NodeKind, len(view.Nodes))
	for _, n := range view.Nodes {
		kinds[n.ID] = n.Kind
	}
	return kinds, nil
}

// createMapOverride validates node presence + the domain rule, persists the
// override with a server-minted id, and emits the map_override audit event.
func (s *Server) createMapOverride(ctx context.Context, engagementID string, o domain.NodeIdentityOverride) (*domain.NodeIdentityOverride, error) {
	kinds, err := s.mapOverrideNodeIDs(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	kindA, ok := kinds[o.NodeA]
	if !ok {
		return nil, badRequestErr("node_a is not a node in the engagement map")
	}
	if o.Kind == domain.NodeIdentityOverrideMerge {
		kindB, ok := kinds[o.NodeB]
		if !ok {
			return nil, badRequestErr("node_b is not a node in the engagement map")
		}
		// The survivor supplies Kind, so a cross-kind merge could drop a finding
		// from the severity rollup.
		if kindA != kindB {
			return nil, badRequestErr("node_a and node_b must be the same kind")
		}
	}
	o.ID = uuid.NewString()
	o.EngagementID = engagementID
	o.At = s.deps.Now().UTC()
	if err := o.Validate(); err != nil {
		return nil, badRequestErr(err.Error())
	}
	stored, err := s.deps.Store.CreateNodeIdentityOverride(ctx, o)
	if err != nil {
		return nil, err
	}
	s.recordOperatorAuditEventContext(ctx, mapOverrideAudit, map[string]any{
		"engagement_id": engagementID, "override_id": stored.ID,
		"kind": string(stored.Kind), "node_a": stored.NodeA, "node_b": stored.NodeB,
		"action": "create",
	}, stored.At)
	return &stored, nil
}

func (s *Server) mapMerge(w http.ResponseWriter, r *http.Request) {
	engagementID := strings.TrimSpace(chi.URLParam(r, "id"))
	var req mapMergeRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	o, err := s.createMapOverride(r.Context(), engagementID, domain.NodeIdentityOverride{
		Kind:  domain.NodeIdentityOverrideMerge,
		NodeA: strings.TrimSpace(req.NodeA),
		NodeB: strings.TrimSpace(req.NodeB),
	})
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	writeJSON(w, http.StatusCreated, mapOverrideResponseFrom(*o))
}

func (s *Server) mapSplit(w http.ResponseWriter, r *http.Request) {
	engagementID := strings.TrimSpace(chi.URLParam(r, "id"))
	var req mapSplitRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	o, err := s.createMapOverride(r.Context(), engagementID, domain.NodeIdentityOverride{
		Kind:  domain.NodeIdentityOverrideSplit,
		NodeA: strings.TrimSpace(req.NodeID),
	})
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	writeJSON(w, http.StatusCreated, mapOverrideResponseFrom(*o))
}

// deleteMapOverride undoes one override. The store deletes by id only, so this
// first verifies the override belongs to {id} (the engagement) to stop one
// engagement deleting another's override.
func (s *Server) deleteMapOverride(w http.ResponseWriter, r *http.Request) {
	engagementID := strings.TrimSpace(chi.URLParam(r, "id"))
	overrideID := strings.TrimSpace(chi.URLParam(r, "overrideID"))
	if err := s.deleteMapOverrideRecord(r.Context(), engagementID, overrideID); err != nil {
		writeStoreErr(w, err, "override not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) deleteMapOverrideRecord(ctx context.Context, engagementID, overrideID string) error {
	if _, err := s.deps.Store.GetEngagement(ctx, engagementID); err != nil {
		return err
	}
	overrides, err := s.deps.Store.ListNodeIdentityOverridesByEngagement(ctx, engagementID)
	if err != nil {
		return err
	}
	var found *domain.NodeIdentityOverride
	for i := range overrides {
		if overrides[i].ID == overrideID {
			found = &overrides[i]
			break
		}
	}
	if found == nil {
		return &httpStatusError{status: http.StatusNotFound, code: "not_found", message: "override not found"}
	}
	if err := s.deps.Store.DeleteNodeIdentityOverride(ctx, overrideID); err != nil {
		return err
	}
	s.recordOperatorAuditEventContext(ctx, mapOverrideAudit, map[string]any{
		"engagement_id": engagementID, "override_id": overrideID,
		"kind": string(found.Kind), "action": "delete",
	}, s.deps.Now().UTC())
	return nil
}
