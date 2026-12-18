package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/agents"
	"rtresearch/internal/domain"
	"rtresearch/internal/store"
)

func seedReplanTestRun(t *testing.T, h *harness, runID string, rawNodes []domain.Node, edges []domain.NodeEdge) *domain.Run {
	t.Helper()
	now := *h.now
	run := domain.Run{
		ID: runID, EngagementID: testEngagementID, Goal: "replan test",
		Origin: domain.OriginAPI, Status: domain.RunQueued, ModelRoutingJSON: "{}", CreatedAt: now,
	}
	require.NoError(t, h.st.CreateRun(h.ctx, run))
	require.NoError(t, h.st.CreateNode(h.ctx, domain.Node{
		ID: runID + "-plan", RunID: runID, Type: domain.NodePlan, AgentRole: agents.RolePlanner,
		Status: domain.NodeDone, Title: "Plan", InputJSON: "{}", OutputJSON: "{}",
		CreatedAt: now, UpdatedAt: now,
	}))
	for i := range rawNodes {
		n := rawNodes[i]
		n.RunID = runID
		if n.CreatedAt.IsZero() {
			n.CreatedAt = now.Add(time.Duration(i+1) * time.Second)
		}
		if n.UpdatedAt.IsZero() {
			n.UpdatedAt = n.CreatedAt
		}
		if n.Title == "" {
			n.Title = n.ID
		}
		if n.InputJSON == "" {
			n.InputJSON = "{}"
		}
		if n.OutputJSON == "" {
			n.OutputJSON = "{}"
		}
		require.NoError(t, h.st.CreateNode(h.ctx, n))
	}
	for _, edge := range edges {
		require.NoError(t, h.st.CreateNodeEdge(h.ctx, edge))
	}
	return &run
}

type replanSnapshot struct {
	nodes  map[string]domain.Node
	edges  []domain.NodeEdge
	events int
}

func takeReplanSnapshot(t *testing.T, h *harness, runID string) replanSnapshot {
	t.Helper()
	nodes, err := h.st.ListNodesByRun(h.ctx, runID)
	require.NoError(t, err)
	byID := make(map[string]domain.Node, len(nodes))
	for _, n := range nodes {
		byID[n.ID] = n
	}
	edges, err := h.st.ListNodeEdgesByRun(h.ctx, runID)
	require.NoError(t, err)
	events, err := h.st.ListEvents(h.ctx, &runID, 0, 1000)
	require.NoError(t, err)
	return replanSnapshot{nodes: byID, edges: edges, events: len(events)}
}

func requireReplanUnchanged(t *testing.T, h *harness, runID string, before replanSnapshot) {
	t.Helper()
	after := takeReplanSnapshot(t, h, runID)
	require.Equal(t, before.nodes, after.nodes, "replan failure must not mutate nodes")
	require.Equal(t, before.edges, after.edges, "replan failure must not mutate edges")
	require.Equal(t, before.events, after.events, "replan failure must not append events")
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func replanNodeByTitle(t *testing.T, h *harness, runID, title string) domain.Node {
	t.Helper()
	nodes, err := h.st.ListNodesByRun(h.ctx, runID)
	require.NoError(t, err)
	for _, n := range nodes {
		if n.Title == title {
			return n
		}
	}
	t.Fatalf("no node with title %q in run %s", title, runID)
	return domain.Node{}
}

func replanNodeByID(t *testing.T, h *harness, runID, id string) domain.Node {
	t.Helper()
	nodes, err := h.st.ListNodesByRun(h.ctx, runID)
	require.NoError(t, err)
	for _, n := range nodes {
		if n.ID == id {
			return n
		}
	}
	t.Fatalf("no node with id %q in run %s", id, runID)
	return domain.Node{}
}

func replanEdges(t *testing.T, h *harness, runID string) []domain.NodeEdge {
	t.Helper()
	edges, err := h.st.ListNodeEdgesByRun(h.ctx, runID)
	require.NoError(t, err)
	return edges
}

func TestReplanPendingTransactionalAddsCancelsEdges(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	const runID = "run-replan-ok"
	seedReplanTestRun(t, h, runID, []domain.Node{
		{ID: "node-done", Type: domain.NodeAgent, AgentRole: agents.RoleRecon, Status: domain.NodeDone, Title: "Done node"},
		{ID: "node-pending", Type: domain.NodeAgent, AgentRole: agents.RoleRecon, Status: domain.NodePending, Title: "Pending cancel"},
		{ID: "node-pending-title", Type: domain.NodeAgent, AgentRole: agents.RoleRecon, Status: domain.NodePending, Title: "Cancel by title"},
		{ID: "node-pending-edge", Type: domain.NodeAgent, AgentRole: agents.RoleRecon, Status: domain.NodePending, Title: "Edge source"},
	}, nil)

	secret := "replan-rationale-password=" + cleanupTestSecret
	plan := agents.PlanResult{
		Rationale: secret,
		AddNodes: []agents.PlanNode{
			{
				Title: "New ready", AgentRole: agents.RoleRecon,
				Instructions: "recon " + secret, SuccessCriteria: "done",
			},
			{
				Title: "New dependent", AgentRole: agents.RoleAnalyst,
				Instructions: "analyse", ToolIntent: []string{"http_fetch"},
				ExpectedOutput: "report", SuccessCriteria: "done",
				DependsOnNodeIDs: []string{"node-done", "New ready"},
			},
		},
		CancelNodeIDs: []string{"node-pending", "Cancel by title"},
		Edges: []agents.PlanEdge{
			// Duplicate implicit depends_on edge must be deduplicated.
			{From: "New ready", To: "New dependent", Kind: domain.EdgeDependsOn},
			{From: "node-pending-edge", To: "New ready", Kind: domain.EdgeHandoff},
		},
	}
	require.NoError(t, h.eng.ReplanPending(h.ctx, runID, plan))

	ready := replanNodeByTitle(t, h, runID, "New ready")
	require.Equal(t, domain.NodeAgent, ready.Type)
	require.Equal(t, agents.RoleRecon, ready.AgentRole)
	require.Equal(t, domain.NodeReady, ready.Status)
	require.NotEmpty(t, ready.ID)
	require.Contains(t, ready.InputJSON, "recon")
	dependent := replanNodeByTitle(t, h, runID, "New dependent")
	require.Equal(t, domain.NodePending, dependent.Status)
	require.Equal(t, agents.RoleAnalyst, dependent.AgentRole)
	require.Contains(t, dependent.InputJSON, `"tool_intent":["http_fetch"]`)

	require.Equal(t, domain.NodeCancelled, replanNodeByID(t, h, runID, "node-pending").Status)
	require.Equal(t, domain.NodeCancelled, replanNodeByID(t, h, runID, "node-pending-title").Status)
	require.Equal(t, domain.NodePending, replanNodeByID(t, h, runID, "node-pending-edge").Status)
	require.Equal(t, domain.NodeDone, replanNodeByID(t, h, runID, "node-done").Status)

	edges := replanEdges(t, h, runID)
	require.Len(t, edges, 3)
	edgeSet := map[string]bool{}
	for _, edge := range edges {
		edgeSet[edge.FromNode+"|"+edge.ToNode+"|"+edge.Kind] = true
	}
	require.True(t, edgeSet["node-done|"+dependent.ID+"|"+domain.EdgeDependsOn])
	require.True(t, edgeSet[ready.ID+"|"+dependent.ID+"|"+domain.EdgeDependsOn])
	require.True(t, edgeSet["node-pending-edge|"+ready.ID+"|"+domain.EdgeHandoff])

	evs := h.events(runID)
	require.Equal(t, 1, eventCount(evs, "plan_replanned"))
	var payload map[string]any
	for _, ev := range evs {
		if ev.Kind == "plan_replanned" {
			payload = cleanupEventPayload(t, ev)
		}
		require.NotContains(t, ev.PayloadJSON, cleanupTestSecret)
	}
	require.Equal(t, float64(2), payload["added_nodes"])
	require.Equal(t, float64(2), payload["cancelled_nodes"])
	require.Equal(t, float64(3), payload["added_edges"])
	require.Equal(t, float64(3), payload["edges"])
	require.Len(t, payload["added_node_ids"], 2)
	require.Len(t, payload["cancelled_node_ids"], 2)
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestReplanRejectsCancellingNonPending(t *testing.T) {
	statuses := []domain.NodeStatus{
		domain.NodeDone, domain.NodeRunning, domain.NodeWaitingApproval, domain.NodePaused,
		domain.NodeFailed, domain.NodeCancelled, domain.NodeSkipped, domain.NodeReady,
	}
	for _, status := range statuses {
		t.Run(string(status), func(t *testing.T) {
			h := newHarness(t)
			h.seedEngagement()
			runID := "run-replan-cancel-" + string(status)
			seedReplanTestRun(t, h, runID, []domain.Node{
				{ID: "target-node", Type: domain.NodeAgent, AgentRole: agents.RoleRecon, Status: status, Title: "Target"},
				{ID: "other-pending", Type: domain.NodeAgent, AgentRole: agents.RoleRecon, Status: domain.NodePending, Title: "Other"},
			}, nil)
			before := takeReplanSnapshot(t, h, runID)
			plan := agents.PlanResult{
				AddNodes: []agents.PlanNode{{
					Title: "Should not exist", AgentRole: agents.RoleRecon, Instructions: "x", SuccessCriteria: "done",
				}},
				CancelNodeIDs: []string{"target-node"},
			}
			err := h.eng.ReplanPending(h.ctx, runID, plan)
			require.Error(t, err)
			require.ErrorIs(t, err, store.ErrConflict)
			require.Contains(t, err.Error(), "only pending nodes may be cancelled")
			require.Contains(t, err.Error(), string(status))
			requireReplanUnchanged(t, h, runID, before)
		})
	}

	t.Run("terminal run and missing run rejected", func(t *testing.T) {
		h := newHarness(t)
		h.seedEngagement()
		for _, status := range []domain.RunStatus{domain.RunCompleted, domain.RunStopped, domain.RunFailed} {
			runID := "run-replan-terminal-" + string(status)
			seedReplanTestRun(t, h, runID, []domain.Node{{
				ID: "pending-" + string(status), Type: domain.NodeAgent, AgentRole: agents.RoleRecon,
				Status: domain.NodePending, Title: "Pending",
			}}, nil)
			run, err := h.st.GetRun(h.ctx, runID)
			require.NoError(t, err)
			run.Status = status
			require.NoError(t, h.st.UpdateRun(h.ctx, *run))
			before := takeReplanSnapshot(t, h, runID)
			err = h.eng.ReplanPending(h.ctx, runID, agents.PlanResult{
				CancelNodeIDs: []string{"pending-" + string(status)},
			})
			require.ErrorIs(t, err, store.ErrConflict)
			requireReplanUnchanged(t, h, runID, before)
		}
		err := h.eng.ReplanPending(h.ctx, "run-replan-missing", agents.PlanResult{
			AddNodes: []agents.PlanNode{{Title: "x", AgentRole: agents.RoleRecon, Instructions: "x"}},
		})
		require.ErrorIs(t, err, store.ErrNotFound)
	})
}

func TestReplanEdgeTerminalRulesAndCycleRollback(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	const runID = "run-replan-edges"
	seedReplanTestRun(t, h, runID, []domain.Node{
		{ID: "node-done", Type: domain.NodeAgent, AgentRole: agents.RoleRecon, Status: domain.NodeDone, Title: "Done"},
		{ID: "node-skipped", Type: domain.NodeAgent, AgentRole: agents.RoleRecon, Status: domain.NodeSkipped, Title: "Skipped"},
		{ID: "node-failed", Type: domain.NodeAgent, AgentRole: agents.RoleRecon, Status: domain.NodeFailed, Title: "Failed"},
		{ID: "node-cancelled", Type: domain.NodeAgent, AgentRole: agents.RoleRecon, Status: domain.NodeCancelled, Title: "Cancelled"},
		{ID: "pending-a", Type: domain.NodeAgent, AgentRole: agents.RoleRecon, Status: domain.NodePending, Title: "Pending A"},
		{ID: "pending-b", Type: domain.NodeAgent, AgentRole: agents.RoleRecon, Status: domain.NodePending, Title: "Pending B"},
		{ID: "dup-title-1", Type: domain.NodeAgent, AgentRole: agents.RoleRecon, Status: domain.NodePending, Title: "Duplicate Title"},
		{ID: "dup-title-2", Type: domain.NodeAgent, AgentRole: agents.RoleRecon, Status: domain.NodePending, Title: "Duplicate Title"},
	}, []domain.NodeEdge{
		{FromNode: "pending-b", ToNode: "pending-a", Kind: domain.EdgeDependsOn},
	})

	cases := []struct {
		name    string
		plan    agents.PlanResult
		wantErr string
	}{
		{
			name: "failed prerequisite rejected",
			plan: agents.PlanResult{AddNodes: []agents.PlanNode{{
				Title: "bad-failed", AgentRole: agents.RoleRecon, Instructions: "x",
				DependsOnNodeIDs: []string{"node-failed"},
			}}},
			wantErr: "unsatisfied terminal prerequisite",
		},
		{
			name: "cancelled prerequisite rejected",
			plan: agents.PlanResult{AddNodes: []agents.PlanNode{{
				Title: "bad-cancelled", AgentRole: agents.RoleRecon, Instructions: "x",
				DependsOnNodeIDs: []string{"node-cancelled"},
			}}},
			wantErr: "unsatisfied terminal prerequisite",
		},
		{
			name: "handoff edge from done node rejected",
			plan: agents.PlanResult{
				AddNodes: []agents.PlanNode{{Title: "bad-handoff", AgentRole: agents.RoleRecon, Instructions: "x"}},
				Edges:    []agents.PlanEdge{{From: "node-done", To: "bad-handoff", Kind: domain.EdgeHandoff}},
			},
			wantErr: "may not reference terminal nodes",
		},
		{
			name: "depends_on edge targeting terminal node rejected",
			plan: agents.PlanResult{
				AddNodes: []agents.PlanNode{{Title: "bad-target", AgentRole: agents.RoleRecon, Instructions: "x"}},
				Edges:    []agents.PlanEdge{{From: "bad-target", To: "node-done", Kind: domain.EdgeDependsOn}},
			},
			wantErr: "may not target terminal node",
		},
		{
			name: "unknown edge reference rejected",
			plan: agents.PlanResult{
				AddNodes: []agents.PlanNode{{Title: "bad-ref", AgentRole: agents.RoleRecon, Instructions: "x"}},
				Edges:    []agents.PlanEdge{{From: "missing-node", To: "bad-ref", Kind: domain.EdgeDependsOn}},
			},
			wantErr: "unknown node",
		},
		{
			name: "unknown dependency rejected",
			plan: agents.PlanResult{AddNodes: []agents.PlanNode{{
				Title: "bad-dep", AgentRole: agents.RoleRecon, Instructions: "x",
				DependsOnNodeIDs: []string{"missing-dep"},
			}}},
			wantErr: "depends on unknown node",
		},
		{
			name:    "self edge rejected",
			plan:    agents.PlanResult{AddNodes: []agents.PlanNode{{Title: "self", AgentRole: agents.RoleRecon, Instructions: "x"}}, Edges: []agents.PlanEdge{{From: "self", To: "self", Kind: domain.EdgeDependsOn}}},
			wantErr: "self edge",
		},
		{
			name: "cycle across combined graph rejected",
			plan: agents.PlanResult{
				AddNodes: []agents.PlanNode{{Title: "cycle-dummy", AgentRole: agents.RoleRecon, Instructions: "x"}},
				Edges:    []agents.PlanEdge{{From: "pending-a", To: "pending-b", Kind: domain.EdgeDependsOn}},
			},
			wantErr: "cycle",
		},
		{
			name: "duplicate existing title rejected",
			plan: agents.PlanResult{AddNodes: []agents.PlanNode{{
				Title: "Done", AgentRole: agents.RoleRecon, Instructions: "x",
			}}},
			wantErr: "duplicates an existing node title",
		},
		{
			name: "duplicate existing node id as title rejected",
			plan: agents.PlanResult{AddNodes: []agents.PlanNode{{
				Title: "node-done", AgentRole: agents.RoleRecon, Instructions: "x",
			}}},
			wantErr: "duplicates an existing node id",
		},
		{
			name: "duplicate cancel reference rejected",
			plan: agents.PlanResult{
				AddNodes:      []agents.PlanNode{{Title: "dup-cancel-dummy", AgentRole: agents.RoleRecon, Instructions: "x"}},
				CancelNodeIDs: []string{"pending-a", "pending-a"},
			},
			wantErr: "duplicate cancel reference",
		},
		{
			name: "ambiguous cancel title rejected",
			plan: agents.PlanResult{
				CancelNodeIDs: []string{"Duplicate Title"},
			},
			wantErr: "ambiguous",
		},
		{
			name:    "cancel plan node rejected",
			plan:    agents.PlanResult{CancelNodeIDs: []string{runID + "-plan"}},
			wantErr: "cannot cancel plan node",
		},
		{
			name:    "cancel unknown node rejected",
			plan:    agents.PlanResult{CancelNodeIDs: []string{"missing-cancel"}},
			wantErr: "does not match any existing node",
		},
		{
			name:    "invalid plan with no nodes or cancels rejected",
			plan:    agents.PlanResult{},
			wantErr: "plan must include",
		},
		{
			name:    "invalid role rejected",
			plan:    basePlanWithRole("invalid-role-node", "bogus"),
			wantErr: "invalid agent_role",
		},
		{
			name:    "invalid edge kind rejected",
			plan:    invalidKindPlan("invalid-kind-node"),
			wantErr: "invalid kind",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := takeReplanSnapshot(t, h, runID)
			err := h.eng.ReplanPending(h.ctx, runID, tc.plan)
			require.Error(t, err)
			require.Contains(t, strings.ToLower(err.Error()), strings.ToLower(tc.wantErr))
			requireReplanUnchanged(t, h, runID, before)
		})
	}

	t.Run("satisfied skipped depends_on allowed", func(t *testing.T) {
		plan := agents.PlanResult{AddNodes: []agents.PlanNode{{
			Title: "after-skipped", AgentRole: agents.RoleAnalyst, Instructions: "x",
			DependsOnNodeIDs: []string{"node-skipped"},
		}}}
		require.NoError(t, h.eng.ReplanPending(h.ctx, runID, plan))
		node := replanNodeByTitle(t, h, runID, "after-skipped")
		require.Equal(t, domain.NodePending, node.Status)
		found := false
		for _, edge := range replanEdges(t, h, runID) {
			if edge.FromNode == "node-skipped" && edge.ToNode == node.ID && edge.Kind == domain.EdgeDependsOn {
				found = true
			}
		}
		require.True(t, found)
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})

	t.Run("duplicate edge already present is skipped idempotently", func(t *testing.T) {
		beforeEdges := replanEdges(t, h, runID)
		beforeEvents := len(h.events(runID))
		plan := agents.PlanResult{
			AddNodes: []agents.PlanNode{{Title: "dup-edge-node", AgentRole: agents.RoleRecon, Instructions: "x"}},
			Edges:    []agents.PlanEdge{{From: "pending-b", To: "pending-a", Kind: domain.EdgeDependsOn}},
		}
		require.NoError(t, h.eng.ReplanPending(h.ctx, runID, plan))
		require.Equal(t, len(beforeEdges), len(replanEdges(t, h, runID)), "existing edge must not be duplicated")
		evs := h.events(runID)
		require.Equal(t, beforeEvents+1, len(evs))
		var payload map[string]any
		for i := len(evs) - 1; i >= 0; i-- {
			if evs[i].Kind == "plan_replanned" {
				payload = cleanupEventPayload(t, evs[i])
				break
			}
		}
		require.Equal(t, float64(1), payload["added_nodes"])
		require.Equal(t, float64(0), payload["added_edges"])
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})

	t.Run("invalid plan validation does not mutate and repeated add errors without duplicate", func(t *testing.T) {
		before := takeReplanSnapshot(t, h, runID)
		plan := agents.PlanResult{AddNodes: []agents.PlanNode{
			{Title: "dup-title", AgentRole: agents.RoleRecon, Instructions: "x"},
			{Title: "dup-title", AgentRole: agents.RoleRecon, Instructions: "y"},
		}}
		err := h.eng.ReplanPending(h.ctx, runID, plan)
		require.Error(t, err)
		require.Contains(t, err.Error(), "duplicate title")
		requireReplanUnchanged(t, h, runID, before)

		okPlan := agents.PlanResult{AddNodes: []agents.PlanNode{{Title: "once-only", AgentRole: agents.RoleRecon, Instructions: "x"}}}
		require.NoError(t, h.eng.ReplanPending(h.ctx, runID, okPlan))
		afterFirst := takeReplanSnapshot(t, h, runID)
		err = h.eng.ReplanPending(h.ctx, runID, okPlan)
		require.Error(t, err)
		require.Contains(t, err.Error(), "duplicates an existing node title")
		requireReplanUnchanged(t, h, runID, afterFirst)
	})
}

func basePlanWithRole(title, role string) agents.PlanResult {
	return agents.PlanResult{AddNodes: []agents.PlanNode{{Title: title, AgentRole: role, Instructions: "x"}}}
}

func invalidKindPlan(title string) agents.PlanResult {
	return agents.PlanResult{
		AddNodes: []agents.PlanNode{{Title: title, AgentRole: agents.RoleRecon, Instructions: "x"}},
		Edges:    []agents.PlanEdge{{From: "pending-a", To: title, Kind: "bogus_edge"}},
	}
}
