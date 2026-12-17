package api

import (
	"encoding/json"
	"net/http"
	"time"

	"rtresearch/internal/domain"
)

type nodeResponse struct {
	ID         string            `json:"id"`
	RunID      string            `json:"run_id"`
	Type       domain.NodeType   `json:"type"`
	AgentRole  string            `json:"agent_role"`
	Status     domain.NodeStatus `json:"status"`
	Title      string            `json:"title"`
	InputJSON  json.RawMessage   `json:"input_json"`
	OutputJSON json.RawMessage   `json:"output_json"`
	Attempts   int               `json:"attempts"`
	CreatedAt  time.Time         `json:"created_at"`
	UpdatedAt  time.Time         `json:"updated_at"`
}

func nodeResponseFrom(n domain.Node) nodeResponse {
	return nodeResponse{
		ID:         n.ID,
		RunID:      n.RunID,
		Type:       n.Type,
		AgentRole:  n.AgentRole,
		Status:     n.Status,
		Title:      n.Title,
		InputJSON:  rawJSONOrFallback(n.InputJSON, "{}"),
		OutputJSON: rawJSONOrFallback(n.OutputJSON, "{}"),
		Attempts:   n.Attempts,
		CreatedAt:  n.CreatedAt,
		UpdatedAt:  n.UpdatedAt,
	}
}

type edgeResponse struct {
	FromNode string `json:"from_node"`
	ToNode   string `json:"to_node"`
	Kind     string `json:"kind"`
}

func edgeResponseFrom(e domain.NodeEdge) edgeResponse {
	return edgeResponse{FromNode: e.FromNode, ToNode: e.ToNode, Kind: e.Kind}
}

type runGraphResponse struct {
	Nodes []nodeResponse `json:"nodes"`
	Edges []edgeResponse `json:"edges"`
}

type graphSnapshotResponse struct {
	ID         string          `json:"id"`
	RunID      string          `json:"run_id"`
	Seq        int             `json:"seq"`
	Label      string          `json:"label"`
	Nodes      json.RawMessage `json:"nodes"`
	Edges      json.RawMessage `json:"edges"`
	ArtifactID string          `json:"artifact_id"`
	CreatedAt  time.Time       `json:"created_at"`
}

func graphSnapshotResponseFrom(g domain.GraphSnapshot) graphSnapshotResponse {
	return graphSnapshotResponse{
		ID:         g.ID,
		RunID:      g.RunID,
		Seq:        g.Seq,
		Label:      g.Label,
		Nodes:      rawJSONOrFallback(g.NodesJSON, "[]"),
		Edges:      rawJSONOrFallback(g.EdgesJSON, "[]"),
		ArtifactID: g.ArtifactID,
		CreatedAt:  g.CreatedAt,
	}
}

func (s *Server) listRunNodes(w http.ResponseWriter, r *http.Request) {
	run, ok := s.loadRun(w, r)
	if !ok {
		return
	}
	nodes, err := s.deps.Store.ListNodesByRun(r.Context(), run.ID)
	if err != nil {
		writeStoreErr(w, err, "run not found")
		return
	}
	out := make([]nodeResponse, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, nodeResponseFrom(n))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) listRunEdges(w http.ResponseWriter, r *http.Request) {
	run, ok := s.loadRun(w, r)
	if !ok {
		return
	}
	edges, err := s.deps.Store.ListNodeEdgesByRun(r.Context(), run.ID)
	if err != nil {
		writeStoreErr(w, err, "run not found")
		return
	}
	out := make([]edgeResponse, 0, len(edges))
	for _, e := range edges {
		out = append(out, edgeResponseFrom(e))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) getRunGraph(w http.ResponseWriter, r *http.Request) {
	run, ok := s.loadRun(w, r)
	if !ok {
		return
	}
	nodes, err := s.deps.Store.ListNodesByRun(r.Context(), run.ID)
	if err != nil {
		writeStoreErr(w, err, "run not found")
		return
	}
	edges, err := s.deps.Store.ListNodeEdgesByRun(r.Context(), run.ID)
	if err != nil {
		writeStoreErr(w, err, "run not found")
		return
	}
	nodeOut := make([]nodeResponse, 0, len(nodes))
	for _, n := range nodes {
		nodeOut = append(nodeOut, nodeResponseFrom(n))
	}
	edgeOut := make([]edgeResponse, 0, len(edges))
	for _, e := range edges {
		edgeOut = append(edgeOut, edgeResponseFrom(e))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": runGraphResponse{
		Nodes: nodeOut,
		Edges: edgeOut,
	}})
}

func (s *Server) listGraphSnapshots(w http.ResponseWriter, r *http.Request) {
	run, ok := s.loadRun(w, r)
	if !ok {
		return
	}
	snapshots, err := s.deps.Store.ListGraphSnapshotsByRun(r.Context(), run.ID)
	if err != nil {
		writeStoreErr(w, err, "run not found")
		return
	}
	out := make([]graphSnapshotResponse, 0, len(snapshots))
	for _, snap := range snapshots {
		out = append(out, graphSnapshotResponseFrom(snap))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}
