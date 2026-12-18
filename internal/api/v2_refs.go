package api

import (
	"errors"
	"net/http"
	"strings"

	"rtresearch/internal/store"
)

// validateEngagementRunRef rejects non-empty run refs that do not exist or
// belong to another engagement. Empty refs are optional for these APIs.
func (s *Server) validateEngagementRunRef(w http.ResponseWriter, r *http.Request, engagementID, runID string) bool {
	runID = strings.TrimSpace(runID)
	if runID == "" {
		return true
	}
	run, err := s.deps.Store.GetRun(r.Context(), runID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusBadRequest, "bad_request", "run_id references an unknown run")
		} else {
			writeStoreErr(w, err, "run not found")
		}
		return false
	}
	if run.EngagementID != engagementID {
		writeError(w, http.StatusBadRequest, "bad_request", "run_id belongs to another engagement")
		return false
	}
	return true
}

// validateEngagementNodeRef rejects non-empty node refs whose parent run does
// not belong to the target engagement.
func (s *Server) validateEngagementNodeRef(w http.ResponseWriter, r *http.Request, engagementID, nodeID string) bool {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return true
	}
	node, err := s.deps.Store.GetNode(r.Context(), nodeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusBadRequest, "bad_request", "node_id references an unknown node")
		} else {
			writeStoreErr(w, err, "node not found")
		}
		return false
	}
	run, err := s.deps.Store.GetRun(r.Context(), node.RunID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusBadRequest, "bad_request", "node_id references an unknown node")
		} else {
			writeStoreErr(w, err, "run not found")
		}
		return false
	}
	if run.EngagementID != engagementID {
		writeError(w, http.StatusBadRequest, "bad_request", "node_id belongs to another engagement")
		return false
	}
	return true
}

// validateEngagementAssetRef rejects non-empty asset refs that do not exist or
// belong to another engagement.
func (s *Server) validateEngagementAssetRef(w http.ResponseWriter, r *http.Request, engagementID, assetID string) bool {
	assetID = strings.TrimSpace(assetID)
	if assetID == "" {
		return true
	}
	asset, err := s.deps.Store.GetAsset(r.Context(), assetID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusBadRequest, "bad_request", "asset_id references an unknown asset")
		} else {
			writeStoreErr(w, err, "asset not found")
		}
		return false
	}
	if asset.EngagementID != engagementID {
		writeError(w, http.StatusBadRequest, "bad_request", "asset_id belongs to another engagement")
		return false
	}
	return true
}

// validateEngagementArtifactRef rejects non-empty artifact refs whose owning
// run does not belong to the target engagement. Artifacts without a run cannot
// be attributed to an engagement and fail closed.
func (s *Server) validateEngagementArtifactRef(w http.ResponseWriter, r *http.Request, engagementID, artifactID string) bool {
	artifactID = strings.TrimSpace(artifactID)
	if artifactID == "" {
		return true
	}
	art, err := s.deps.Store.GetArtifact(r.Context(), artifactID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusBadRequest, "bad_request", "artifact_id references an unknown artifact")
		} else {
			writeStoreErr(w, err, "artifact not found")
		}
		return false
	}
	if strings.TrimSpace(art.RunID) == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "artifact_id is not associated with a run in this engagement")
		return false
	}
	run, err := s.deps.Store.GetRun(r.Context(), art.RunID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusBadRequest, "bad_request", "artifact_id references an unknown run")
		} else {
			writeStoreErr(w, err, "run not found")
		}
		return false
	}
	if run.EngagementID != engagementID {
		writeError(w, http.StatusBadRequest, "bad_request", "artifact_id belongs to another engagement")
		return false
	}
	return true
}
