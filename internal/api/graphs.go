package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"pwnix/internal/chaingraph"
	"pwnix/internal/domain"
	"pwnix/internal/store"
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

// mapNode is one impact-graph node for the engagement map UI. JSON tags are
// lowercase so a TS client maps 1:1. Severity is populated by findingSeverity
// for finding nodes and is empty for other node kinds.
type mapNode struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Phase    string `json:"phase"`
	Label    string `json:"label"`
	Verified bool   `json:"verified"`
	Severity string `json:"severity"`
	// Lifecycle is the derived finding lifecycle (Task 7); empty for non-finding
	// nodes so they stay clean on the wire. Active is true for non-finding nodes
	// and for findings not fixed/absent/rejected. Badges are minimal UI flags —
	// currently only "retest_due" on a stale finding.
	Lifecycle string   `json:"lifecycle,omitempty"`
	Active    bool     `json:"active"`
	Badges    []string `json:"badges,omitempty"`
	// Honeypot (Task 6) flags a recon node on a honeypot target. Scope is the
	// per-asset scope overlay: "out"|"unknown", omitted when in-scope ("in").
	// Both additive so Lát 1/2 consumers are unaffected.
	Honeypot bool   `json:"honeypot,omitempty"`
	Scope    string `json:"scope,omitempty"`
}

type mapEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"`
}

// mapGoalReach is per-goal live-subgraph reachability keyed by goal node id.
// Reachable=false with CutBy naming the fixed/rejected finding node ids means a
// once-proven goal lost its escalation path — the UI renders it broken.
type mapGoalReach struct {
	Reachable bool     `json:"reachable"`
	CutBy     []string `json:"cut_by,omitempty"`
}

// activeSeverity counts ONLY active finding nodes (fixed/absent/rejected
// excluded). Additive to the per-node severity; Lát 1 consumers ignore it.
type activeSeverity struct {
	C int `json:"c"`
	H int `json:"h"`
	M int `json:"m"`
	L int `json:"l"`
}

type mapResponse struct {
	Nodes          []mapNode               `json:"nodes"`
	Edges          []mapEdge               `json:"edges"`
	GoalReach      map[string]mapGoalReach `json:"goal_reach,omitempty"`
	ActiveSeverity activeSeverity          `json:"active_severity"`
	// Overrides lists the engagement's active manual identity overrides so the UI
	// can show/undo them (id -> DELETE). Omitted when none exist (additive).
	Overrides []mapOverrideItem `json:"overrides,omitempty"`
}

// mapOverrideItem is the minimal override shape the UI needs to list and undo an
// override. Nothing beyond these four fields is exposed.
type mapOverrideItem struct {
	ID    string                          `json:"id"`
	Kind  domain.NodeIdentityOverrideKind `json:"kind"`
	NodeA string                          `json:"node_a"`
	NodeB string                          `json:"node_b,omitempty"`
}

// phaseForKind buckets each of the 14 impact-graph node kinds into a UI phase.
func phaseForKind(kind chaingraph.NodeKind) string {
	switch kind {
	case chaingraph.NodeKindAsset, chaingraph.NodeKindHost, chaingraph.NodeKindService,
		chaingraph.NodeKindRoute, chaingraph.NodeKindSegment:
		return "recon"
	case chaingraph.NodeKindIdentity, chaingraph.NodeKindCredential, chaingraph.NodeKindSession:
		return "agent"
	case chaingraph.NodeKindFinding:
		return "finding"
	case chaingraph.NodeKindChain:
		return "chain"
	case chaingraph.NodeKindImpactGoal:
		return "impact"
	default:
		return "other"
	}
}

// findingSeverity pulls the severity enum from a finding node's sanitized
// MetadataJSON (the builder writes "severity" there). Non-finding nodes and any
// node whose metadata lacks a usable severity yield "" — the UI mutes those.
func findingSeverity(kind chaingraph.NodeKind, metadataJSON string) string {
	if kind != chaingraph.NodeKindFinding {
		return ""
	}
	var m struct {
		Severity string `json:"severity"`
	}
	if err := json.Unmarshal([]byte(metadataJSON), &m); err != nil {
		return ""
	}
	return m.Severity
}

// activeSeverityOf counts active finding nodes by severity (critical/high/
// medium/low -> C/H/M/L). Non-finding and inactive (fixed/absent/rejected)
// nodes drop out. Pure function so later rollups can reuse it.
func activeSeverityOf(view chaingraph.GraphView) activeSeverity {
	var out activeSeverity
	for _, n := range view.Nodes {
		if n.Kind != chaingraph.NodeKindFinding || !n.Active {
			continue
		}
		switch findingSeverity(n.Kind, n.MetadataJSON) {
		case "critical":
			out.C++
		case "high":
			out.H++
		case "medium":
			out.M++
		case "low":
			out.L++
		}
	}
	return out
}

// mapBadges returns the minimal UI badge set for a node's lifecycle. Only
// retest_due (stale) is emitted this slice; nil keeps clean nodes clean.
func mapBadges(lifecycle chaingraph.Lifecycle) []string {
	if lifecycle == chaingraph.LifecycleStale {
		return []string{"retest_due"}
	}
	return nil
}

// getEngagementMap returns the engagement-scoped impact graph (raw topology +
// phase bucket) for the map UI. Read-only; fail-closed if a required dep is nil.
func (s *Server) getEngagementMap(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil || s.deps.Evidence == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "impact graph is not configured")
		return
	}
	engagementID := strings.TrimSpace(chi.URLParam(r, "id"))
	if engagementID == "" || len(engagementID) > 128 {
		writeError(w, http.StatusNotFound, "not_found", "engagement not found")
		return
	}
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "engagement not found")
			return
		}
		writeStoreErr(w, err, "engagement not found")
		return
	}
	view, err := chaingraph.BuildImpactGraph(r.Context(), chaingraph.GraphDeps{
		Store: s.deps.Store, Evidence: s.deps.Evidence, Now: s.deps.Now,
	}, engagementID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to build impact graph")
		return
	}
	// Presentation-only manual identity regroup on top of the auto-dedup'd graph.
	// Applied here (not in BuildImpactGraph) so the verified-state hash, computed
	// by callers from the un-overridden build, is provably unaffected.
	var overrides []domain.NodeIdentityOverride
	if fetched, oerr := s.deps.Store.ListNodeIdentityOverridesByEngagement(r.Context(), engagementID); oerr == nil {
		overrides = fetched
		view = chaingraph.ApplyIdentityOverrides(view, overrides)
	}
	resp := mapResponse{
		Nodes: make([]mapNode, 0, len(view.Nodes)),
		Edges: make([]mapEdge, 0, len(view.Edges)),
	}
	for _, o := range overrides {
		resp.Overrides = append(resp.Overrides, mapOverrideItem{
			ID: o.ID, Kind: o.Kind, NodeA: o.NodeA, NodeB: o.NodeB,
		})
	}
	for _, n := range view.Nodes {
		sev := findingSeverity(n.Kind, n.MetadataJSON)
		lifecycle := string(n.Lifecycle)
		resp.Nodes = append(resp.Nodes, mapNode{
			ID: n.ID, Kind: string(n.Kind), Phase: phaseForKind(n.Kind),
			Label: n.Label, Verified: n.Verified, Severity: sev,
			Lifecycle: lifecycle, Active: n.Active, Badges: mapBadges(n.Lifecycle),
			Honeypot: n.Honeypot, Scope: n.Scope,
		})
	}
	// active_severity: active finding nodes only (fixed/absent/rejected drop out).
	resp.ActiveSeverity = activeSeverityOf(view)
	for _, e := range view.Edges {
		resp.Edges = append(resp.Edges, mapEdge{From: e.FromNodeID, To: e.ToNodeID, Kind: string(e.Kind)})
	}
	if len(view.GoalReach) > 0 {
		resp.GoalReach = make(map[string]mapGoalReach, len(view.GoalReach))
		for goalID, gr := range view.GoalReach {
			resp.GoalReach[goalID] = mapGoalReach{Reachable: gr.Reachable, CutBy: gr.CutBy}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": resp})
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
