package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
)

func m3SeedEngagement(t *testing.T, st *Store, id string) {
	t.Helper()
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(context.Background(), domain.Engagement{
		ID: id, Name: "Engagement " + id, Status: domain.EngagementActive,
		CreatedAt: now, UpdatedAt: now,
	}))
}

func m3SeedRun(t *testing.T, st *Store, id, engagementID string) {
	t.Helper()
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateRun(context.Background(), domain.Run{
		ID: id, EngagementID: engagementID, Goal: "goal " + id, Origin: domain.OriginAPI,
		Status: domain.RunQueued, ModelRoutingJSON: "{}",
		CreatedAt: now,
	}))
}

func m3EventHash(prev, kind, actorType, actorID, nodeID, payload, ts string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{prev, kind, actorType, actorID, nodeID, payload, ts}, "\n")))
	return hex.EncodeToString(sum[:])
}

func seedM3EventChain(t *testing.T, st *Store) []domain.Event {
	t.Helper()
	ctx := context.Background()
	ts := time.Date(2026, 12, 17, 11, 0, 0, 42, time.UTC)
	runID := "run-events"
	inputs := []domain.Event{
		{Kind: "system.boot", ActorType: domain.EventActorSystem},
		{Kind: "operator.action", ActorType: domain.EventActorOperator, ActorID: "op-1", NodeID: "node-1", PayloadJSON: `{"a":1}`, Ts: ts},
		{RunID: &runID, Kind: "run.created", ActorType: domain.EventActorSystem, PayloadJSON: `{"x":true}`, Ts: ts.Add(time.Second)},
	}
	out := make([]domain.Event, 0, len(inputs))
	for _, ev := range inputs {
		got, err := st.AppendEvent(ctx, ev)
		require.NoError(t, err)
		out = append(out, got)
	}
	return out
}

func TestM3DomainEnumValid(t *testing.T) {
	for _, s := range []domain.RunStatus{
		domain.RunQueued, domain.RunRunning, domain.RunPausing, domain.RunPaused,
		domain.RunStopping, domain.RunStopped, domain.RunCompleted, domain.RunFailed,
	} {
		require.True(t, s.Valid(), "run status %q", s)
	}
	require.False(t, domain.RunStatus("").Valid())
	require.False(t, domain.RunStatus("bogus").Valid())

	require.Equal(t, "api", domain.OriginAPI)
	require.Equal(t, "supervisor", domain.OriginSupervisor)

	for _, v := range []domain.NodeType{
		domain.NodePlan, domain.NodeAgent, domain.NodeTool, domain.NodeApprovalGate, domain.NodeReport,
	} {
		require.True(t, v.Valid(), "node type %q", v)
	}
	require.False(t, domain.NodeType("bogus").Valid())

	for _, v := range []domain.NodeStatus{
		domain.NodePending, domain.NodeReady, domain.NodeRunning, domain.NodeWaitingApproval,
		domain.NodePaused, domain.NodeDone, domain.NodeFailed, domain.NodeSkipped, domain.NodeCancelled,
	} {
		require.True(t, v.Valid(), "node status %q", v)
	}
	require.False(t, domain.NodeStatus("bogus").Valid())

	for _, v := range []domain.EdgeKind{domain.EdgeDependsOn, domain.EdgeHandoff, domain.EdgeEvidence} {
		require.True(t, v.Valid(), "edge kind %q", v)
	}
	require.False(t, domain.EdgeKind("bogus").Valid())

	for _, v := range []domain.EventActorType{
		domain.EventActorOperator, domain.EventActorSupervisor, domain.EventActorAgent,
		domain.EventActorTool, domain.EventActorSystem, domain.EventActorWorker, domain.EventActorCurator,
	} {
		require.True(t, v.Valid(), "actor type %q", v)
	}
	require.False(t, domain.EventActorType("bogus").Valid())

	for _, v := range []domain.CaseKind{
		domain.CaseObservation, domain.CaseHypothesis, domain.CaseFinding, domain.CaseQuestion, domain.CaseNote,
	} {
		require.True(t, v.Valid(), "case kind %q", v)
	}
	require.False(t, domain.CaseKind("bogus").Valid())

	for _, v := range []domain.CaseTrust{
		domain.CaseTrustUntrusted, domain.CaseTrustDerived, domain.CaseTrustVerified,
	} {
		require.True(t, v.Valid(), "case trust %q", v)
	}
	require.False(t, domain.CaseTrust("bogus").Valid())

	for _, v := range []domain.CaseStatus{
		domain.CaseStatusOpen, domain.CaseStatusVerified, domain.CaseStatusRejected, domain.CaseStatusClosed,
	} {
		require.True(t, v.Valid(), "case status %q", v)
	}
	require.False(t, domain.CaseStatus("bogus").Valid())

	require.Equal(t, "operator", domain.SupervisorRoleOperator)
	require.Equal(t, "supervisor", domain.SupervisorRoleSupervisor)
	require.Equal(t, "system", domain.SupervisorRoleSystem)
}

func TestM3MigrationTablesIndexesAndForeignKeys(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "rt.db")
	st, err := Open(ctx, path)
	require.NoError(t, err)

	for _, table := range []string{
		"runs", "nodes", "node_edges", "events", "supervisor_threads", "supervisor_messages",
		"agent_threads", "agent_messages", "case_items", "checkpoints", "graph_snapshots",
	} {
		var name string
		err := st.DB().QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name)
		require.NoError(t, err, "table %s", table)
	}
	for _, index := range []string{
		"idx_runs_engagement_created", "idx_nodes_run_status", "idx_events_run_seq",
		"idx_supervisor_threads_engagement", "idx_supervisor_messages_thread_created",
		"idx_agent_messages_thread_created", "idx_case_items_run", "idx_checkpoints_run_seq",
		"idx_graph_snapshots_run_seq",
	} {
		var name string
		err := st.DB().QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='index' AND name=?`, index).Scan(&name)
		require.NoError(t, err, "index %s", index)
	}

	var fk int
	require.NoError(t, st.DB().QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk))
	require.Equal(t, 1, fk)

	// Re-opening the same database must be idempotent.
	require.NoError(t, st.Close())
	st2, err := Open(ctx, path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st2.Close() })

	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	m3SeedEngagement(t, st2, "eng-fk")
	m3SeedRun(t, st2, "run-fk", "eng-fk")

	// Foreign key enforcement on missing parents.
	require.Error(t, st2.CreateRun(ctx, domain.Run{ID: "run-orphan", EngagementID: "missing", CreatedAt: now}))
	require.Error(t, st2.CreateNode(ctx, domain.Node{
		ID: "node-orphan", RunID: "missing-run", Type: domain.NodeAgent, Status: domain.NodePending,
		CreatedAt: now, UpdatedAt: now,
	}))
	require.Error(t, st2.SaveCheckpoint(ctx, domain.Checkpoint{ID: "cp-orphan", RunID: "missing-run", Seq: 1, StateJSON: "{}", CreatedAt: now}))
	require.Error(t, st2.CreateGraphSnapshot(ctx, domain.GraphSnapshot{ID: "gs-orphan", RunID: "missing-run", Seq: 1, Label: "planned", NodesJSON: "[]", EdgesJSON: "[]", CreatedAt: now}))
	require.Error(t, st2.CreateAgentThread(ctx, domain.AgentThread{ID: "at-orphan", RunID: "missing-run", NodeID: "n1", CreatedAt: now, UpdatedAt: now}))

	// Seed a graph of dependent rows for cascade checks.
	require.NoError(t, st2.CreateNode(ctx, domain.Node{ID: "n1", RunID: "run-fk", Type: domain.NodePlan, Status: domain.NodePending, CreatedAt: now, UpdatedAt: now}))
	require.NoError(t, st2.CreateNode(ctx, domain.Node{ID: "n2", RunID: "run-fk", Type: domain.NodeAgent, Status: domain.NodePending, CreatedAt: now, UpdatedAt: now}))
	require.NoError(t, st2.CreateNodeEdge(ctx, domain.NodeEdge{FromNode: "n1", ToNode: "n2", Kind: domain.EdgeDependsOn}))
	require.Error(t, st2.CreateNodeEdge(ctx, domain.NodeEdge{FromNode: "n1", ToNode: "missing", Kind: domain.EdgeDependsOn}))
	require.NoError(t, st2.SaveCheckpoint(ctx, domain.Checkpoint{ID: "cp-1", RunID: "run-fk", Seq: 1, StateJSON: "{}", CreatedAt: now}))
	require.NoError(t, st2.CreateGraphSnapshot(ctx, domain.GraphSnapshot{ID: "gs-1", RunID: "run-fk", Seq: 1, Label: "planned", NodesJSON: "[]", EdgesJSON: "[]", CreatedAt: now}))
	require.NoError(t, st2.CreateAgentThread(ctx, domain.AgentThread{ID: "at-1", RunID: "run-fk", NodeID: "n1", CreatedAt: now, UpdatedAt: now}))
	runID := "run-fk"
	_, err = st2.AppendEvent(ctx, domain.Event{RunID: &runID, Kind: "run.created", ActorType: domain.EventActorSystem})
	require.NoError(t, err)
	require.NoError(t, st2.CreateSupervisorThread(ctx, domain.SupervisorThread{ID: "st-1", EngagementID: "eng-fk", Title: "t", CreatedAt: now, UpdatedAt: now}))
	require.NoError(t, st2.AppendSupervisorMessage(ctx, domain.SupervisorMessage{ID: "sm-1", ThreadID: "st-1", Role: domain.SupervisorRoleOperator, ContentJSON: "{}", CreatedAt: now}))

	// Deleting a run cascades nodes/edges/checkpoints/graphs/agent threads but
	// keeps audit events.
	_, err = st2.DB().ExecContext(ctx, `DELETE FROM runs WHERE id='run-fk'`)
	require.NoError(t, err)
	for _, table := range []string{"nodes", "node_edges", "checkpoints", "graph_snapshots", "agent_threads"} {
		var count int
		require.NoError(t, st2.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&count))
		require.Equal(t, 0, count, "table %s should cascade", table)
	}
	var eventCount int
	require.NoError(t, st2.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM events`).Scan(&eventCount))
	require.Equal(t, 1, eventCount, "events must survive run deletion")

	// Deleting an engagement cascades its supervisor threads/messages.
	_, err = st2.DB().ExecContext(ctx, `DELETE FROM engagements WHERE id='eng-fk'`)
	require.NoError(t, err)
	for _, table := range []string{"supervisor_threads", "supervisor_messages"} {
		var count int
		require.NoError(t, st2.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&count))
		require.Equal(t, 0, count, "table %s should cascade", table)
	}
}

func TestRunCRUDAndStatus(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	m3SeedEngagement(t, st, "eng-1")
	m3SeedEngagement(t, st, "eng-2")

	created := time.Date(2026, 12, 17, 9, 0, 0, 123456789, time.UTC)
	run := domain.Run{
		ID: "run-1", EngagementID: "eng-1", Goal: "assess example.com", Origin: domain.OriginSupervisor,
		Status: domain.RunQueued, PauseRequested: true, StopRequested: true, CheckpointID: "cp-0",
		BudgetTokens: 50000, ModelRoutingJSON: `{"planner":"claude"}`, Error: "none",
		CreatedAt: created, StartedAt: created.Add(time.Minute), EndedAt: created.Add(2 * time.Hour),
	}
	require.NoError(t, st.CreateRun(ctx, run))
	require.ErrorIs(t, st.CreateRun(ctx, run), ErrConflict)

	got, err := st.GetRun(ctx, "run-1")
	require.NoError(t, err)
	require.Equal(t, run, *got)
	require.True(t, got.CreatedAt.Equal(created))
	require.Equal(t, time.UTC, got.CreatedAt.Location())

	_, err = st.GetRun(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	run2 := run
	run2.ID = "run-2"
	run2.CreatedAt = created.Add(-time.Hour)
	run2.StartedAt = time.Time{}
	run2.EndedAt = time.Time{}
	run2.PauseRequested = false
	run2.StopRequested = false
	require.NoError(t, st.CreateRun(ctx, run2))

	run3 := run
	run3.ID = "run-3"
	run3.EngagementID = "eng-2"
	require.NoError(t, st.CreateRun(ctx, run3))

	list, err := st.ListRunsByEngagement(ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, "run-2", list[0].ID)
	require.Equal(t, "run-1", list[1].ID)
	require.True(t, list[0].StartedAt.IsZero())
	require.False(t, list[0].PauseRequested)
	require.Equal(t, `{"planner":"claude"}`, list[0].ModelRoutingJSON)

	empty, err := st.ListRunsByEngagement(ctx, "eng-none")
	require.NoError(t, err)
	require.NotNil(t, empty)
	require.Len(t, empty, 0)

	// UpdateRun persists mutable fields but not created_at/id/engagement_id.
	run.Goal = "assess example.com v2"
	run.Origin = domain.OriginAPI
	run.Status = domain.RunRunning
	run.PauseRequested = false
	run.StopRequested = false
	run.CheckpointID = "cp-1"
	run.BudgetTokens = 123456
	run.ModelRoutingJSON = `{"worker":"gpt"}`
	run.Error = ""
	run.EndedAt = created.Add(3 * time.Hour)
	require.NoError(t, st.UpdateRun(ctx, run))
	got, err = st.GetRun(ctx, "run-1")
	require.NoError(t, err)
	require.Equal(t, run, *got)

	missing := run
	missing.ID = "missing"
	require.ErrorIs(t, st.UpdateRun(ctx, missing), ErrNotFound)

	require.NoError(t, st.UpdateRunStatus(ctx, "run-1", domain.RunFailed, "provider error"))
	got, err = st.GetRun(ctx, "run-1")
	require.NoError(t, err)
	require.Equal(t, domain.RunFailed, got.Status)
	require.Equal(t, "provider error", got.Error)
	require.Equal(t, run.EndedAt, got.EndedAt)
	require.Equal(t, run.CheckpointID, got.CheckpointID)
	require.ErrorIs(t, st.UpdateRunStatus(ctx, "missing", domain.RunFailed, "x"), ErrNotFound)
}

func TestNodeAndEdgeCRUD(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	m3SeedEngagement(t, st, "eng-1")
	m3SeedRun(t, st, "run-1", "eng-1")
	m3SeedRun(t, st, "run-2", "eng-1")

	t0 := time.Date(2026, 12, 17, 12, 0, 0, 500, time.UTC)
	n1 := domain.Node{
		ID: "node-1", RunID: "run-1", Type: domain.NodePlan, AgentRole: "planner",
		Status: domain.NodePending, Title: "Plan", InputJSON: `{"a":1}`, OutputJSON: `{"b":2}`,
		Attempts: 0, CreatedAt: t0, UpdatedAt: t0,
	}
	require.NoError(t, st.CreateNode(ctx, n1))
	require.ErrorIs(t, st.CreateNode(ctx, n1), ErrConflict)

	got, err := st.GetNode(ctx, "node-1")
	require.NoError(t, err)
	require.Equal(t, n1, *got)

	_, err = st.GetNode(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	n2 := domain.Node{
		ID: "node-2", RunID: "run-1", Type: domain.NodeAgent, AgentRole: "recon",
		Status: domain.NodeReady, Title: "Recon", InputJSON: "{}", OutputJSON: "{}",
		CreatedAt: t0.Add(time.Minute), UpdatedAt: t0.Add(time.Minute),
	}
	require.NoError(t, st.CreateNode(ctx, n2))
	n3 := domain.Node{
		ID: "node-3", RunID: "run-2", Type: domain.NodeReport, Status: domain.NodePending,
		InputJSON: "{}", OutputJSON: "{}", CreatedAt: t0, UpdatedAt: t0,
	}
	require.NoError(t, st.CreateNode(ctx, n3))
	n4 := domain.Node{
		ID: "node-4", RunID: "run-2", Type: domain.NodeTool, Status: domain.NodePending,
		InputJSON: "{}", OutputJSON: "{}", CreatedAt: t0.Add(time.Second), UpdatedAt: t0.Add(time.Second),
	}
	require.NoError(t, st.CreateNode(ctx, n4))

	nodes, err := st.ListNodesByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, nodes, 2)
	require.Equal(t, "node-1", nodes[0].ID)
	require.Equal(t, "node-2", nodes[1].ID)

	empty, err := st.ListNodesByRun(ctx, "run-none")
	require.NoError(t, err)
	require.NotNil(t, empty)
	require.Len(t, empty, 0)

	n1.Type = domain.NodeApprovalGate
	n1.AgentRole = ""
	n1.Status = domain.NodeWaitingApproval
	n1.Title = "Gate"
	n1.InputJSON = "{}"
	n1.OutputJSON = "[]"
	n1.Attempts = 3
	n1.UpdatedAt = t0.Add(2 * time.Minute)
	require.NoError(t, st.UpdateNode(ctx, n1))
	got, err = st.GetNode(ctx, "node-1")
	require.NoError(t, err)
	require.Equal(t, n1, *got)

	require.NoError(t, st.UpdateNodeStatus(ctx, "node-1", domain.NodeDone, `{"in":true}`, `{"out":true}`, 4))
	got, err = st.GetNode(ctx, "node-1")
	require.NoError(t, err)
	require.Equal(t, domain.NodeDone, got.Status)
	require.Equal(t, `{"in":true}`, got.InputJSON)
	require.Equal(t, `{"out":true}`, got.OutputJSON)
	require.Equal(t, 4, got.Attempts)
	require.Equal(t, "Gate", got.Title)
	require.Equal(t, domain.NodeApprovalGate, got.Type)

	missingNode := n1
	missingNode.ID = "missing"
	require.ErrorIs(t, st.UpdateNode(ctx, missingNode), ErrNotFound)
	require.ErrorIs(t, st.UpdateNodeStatus(ctx, "missing", domain.NodeDone, "{}", "{}", 1), ErrNotFound)

	edges := []domain.NodeEdge{
		{FromNode: "node-1", ToNode: "node-2", Kind: domain.EdgeDependsOn},
		{FromNode: "node-1", ToNode: "node-2", Kind: domain.EdgeHandoff},
		{FromNode: "node-2", ToNode: "node-1", Kind: domain.EdgeEvidence},
		{FromNode: "node-3", ToNode: "node-4", Kind: domain.EdgeDependsOn},
	}
	for _, e := range edges {
		require.NoError(t, st.CreateNodeEdge(ctx, e))
	}
	require.ErrorIs(t, st.CreateNodeEdge(ctx, edges[0]), ErrConflict)
	require.Error(t, st.CreateNodeEdge(ctx, domain.NodeEdge{FromNode: "node-1", ToNode: "missing", Kind: domain.EdgeDependsOn}))

	run1Edges, err := st.ListNodeEdgesByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Equal(t, []domain.NodeEdge{
		{FromNode: "node-1", ToNode: "node-2", Kind: domain.EdgeDependsOn},
		{FromNode: "node-1", ToNode: "node-2", Kind: domain.EdgeHandoff},
		{FromNode: "node-2", ToNode: "node-1", Kind: domain.EdgeEvidence},
	}, run1Edges)

	run2Edges, err := st.ListNodeEdgesByRun(ctx, "run-2")
	require.NoError(t, err)
	require.Equal(t, []domain.NodeEdge{{FromNode: "node-3", ToNode: "node-4", Kind: domain.EdgeDependsOn}}, run2Edges)

	emptyEdges, err := st.ListNodeEdgesByRun(ctx, "run-none")
	require.NoError(t, err)
	require.NotNil(t, emptyEdges)
	require.Len(t, emptyEdges, 0)
}

func TestEventChainAppendListAndVerify(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	e1, err := st.AppendEvent(ctx, domain.Event{Kind: "system.boot", ActorType: domain.EventActorSystem})
	require.NoError(t, err)
	require.Equal(t, int64(1), e1.Seq)
	require.Equal(t, "", e1.PrevHash)
	require.Equal(t, "{}", e1.PayloadJSON)
	require.Len(t, e1.Hash, 64)
	require.Nil(t, e1.RunID)
	require.False(t, e1.Ts.IsZero())
	require.Equal(t, time.UTC, e1.Ts.Location())
	require.Equal(t, m3EventHash("", "system.boot", "system", "", "", "{}", e1.Ts.Format(timeLayout)), e1.Hash)

	ts2 := time.Date(2026, 12, 17, 11, 0, 0, 123456789, time.UTC)
	run1 := "run-1"
	e2, err := st.AppendEvent(ctx, domain.Event{
		RunID: &run1, Kind: "run.created", ActorType: domain.EventActorSystem,
		ActorID: "op-1", NodeID: "node-1", PayloadJSON: `{"goal":"recon"}`, Ts: ts2,
	})
	require.NoError(t, err)
	require.Equal(t, int64(2), e2.Seq)
	require.Equal(t, e1.Hash, e2.PrevHash)
	require.NotNil(t, e2.RunID)
	require.Equal(t, run1, *e2.RunID)
	require.True(t, e2.Ts.Equal(ts2))
	require.Equal(t, m3EventHash(e1.Hash, "run.created", "system", "op-1", "node-1", `{"goal":"recon"}`, "2026-12-17T11:00:00.123456789Z"), e2.Hash)

	// Non-UTC timestamps are normalized to UTC before hashing/storage.
	loc := time.FixedZone("UTC+7", 7*3600)
	ts3Local := time.Date(2026, 12, 17, 18, 0, 0, 5, loc)
	e3, err := st.AppendEvent(ctx, domain.Event{Kind: "operator.note", ActorType: domain.EventActorOperator, Ts: ts3Local})
	require.NoError(t, err)
	require.Equal(t, int64(3), e3.Seq)
	require.Equal(t, e2.Hash, e3.PrevHash)
	require.True(t, e3.Ts.Equal(ts3Local))
	require.Equal(t, time.UTC, e3.Ts.Location())
	require.Equal(t, m3EventHash(e2.Hash, "operator.note", "operator", "", "", "{}", "2026-12-17T11:00:00.000000005Z"), e3.Hash)

	run2 := "run-2"
	e4, err := st.AppendEvent(ctx, domain.Event{
		RunID: &run2, Kind: "agent.message", ActorType: domain.EventActorAgent,
		ActorID: "agent-1", NodeID: "node-2", PayloadJSON: `{"text":"hi"}`,
		Ts: ts2.Add(time.Minute),
	})
	require.NoError(t, err)
	require.Equal(t, int64(4), e4.Seq)
	require.Equal(t, e3.Hash, e4.PrevHash)

	require.NoError(t, st.VerifyEventChain(ctx))

	all, err := st.ListEvents(ctx, nil, 0, 0)
	require.NoError(t, err)
	require.Len(t, all, 4)
	for i, ev := range all {
		require.Equal(t, int64(i+1), ev.Seq)
	}

	byRun1, err := st.ListEvents(ctx, &run1, 0, 0)
	require.NoError(t, err)
	require.Len(t, byRun1, 1)
	require.Equal(t, e2.Seq, byRun1[0].Seq)
	require.Equal(t, `{"goal":"recon"}`, byRun1[0].PayloadJSON)

	byRun2, err := st.ListEvents(ctx, &run2, 0, 0)
	require.NoError(t, err)
	require.Len(t, byRun2, 1)
	require.Equal(t, e4.Seq, byRun2[0].Seq)

	after, err := st.ListEvents(ctx, nil, 2, 0)
	require.NoError(t, err)
	require.Len(t, after, 2)
	require.Equal(t, int64(3), after[0].Seq)
	require.Equal(t, int64(4), after[1].Seq)

	limited, err := st.ListEvents(ctx, nil, 0, 2)
	require.NoError(t, err)
	require.Len(t, limited, 2)
	require.Equal(t, int64(1), limited[0].Seq)
	require.Equal(t, int64(2), limited[1].Seq)

	filteredAfter, err := st.ListEvents(ctx, &run2, 3, 0)
	require.NoError(t, err)
	require.Len(t, filteredAfter, 1)
	require.Equal(t, e4.Seq, filteredAfter[0].Seq)

	emptyEvents, err := st.ListEvents(ctx, &run2, 4, 0)
	require.NoError(t, err)
	require.NotNil(t, emptyEvents)
	require.Len(t, emptyEvents, 0)

	noneRun := "run-none"
	noneEvents, err := st.ListEvents(ctx, &noneRun, 0, 0)
	require.NoError(t, err)
	require.NotNil(t, noneEvents)
	require.Len(t, noneEvents, 0)
}

func TestVerifyEventChainDetectsTampering(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name   string
		tamper string
	}{
		{"payload", `UPDATE events SET payload_json='{"tampered":true}' WHERE seq=2`},
		{"hash", `UPDATE events SET hash='deadbeef' WHERE seq=2`},
		{"prev_hash", `UPDATE events SET prev_hash='deadbeef' WHERE seq=3`},
		{"ts", `UPDATE events SET ts='2020-01-01T00:00:00.000000000Z' WHERE seq=1`},
		{"deleted", `DELETE FROM events WHERE seq=2`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := newTestStore(t)
			seedM3EventChain(t, st)
			require.NoError(t, st.VerifyEventChain(ctx))
			_, err := st.DB().ExecContext(ctx, tc.tamper)
			require.NoError(t, err)
			err = st.VerifyEventChain(ctx)
			require.Error(t, err)
			require.Contains(t, err.Error(), "event chain")
		})
	}
}

func TestEventChainConcurrentAppend(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ev, err := st.AppendEvent(ctx, domain.Event{
				Kind: "test.concurrent", ActorType: domain.EventActorSystem,
				ActorID: fmt.Sprintf("w-%d", i), PayloadJSON: fmt.Sprintf(`{"i":%d}`, i),
			})
			if err != nil {
				errs <- err
				return
			}
			if ev.Seq < 1 || len(ev.Hash) != 64 {
				errs <- fmt.Errorf("unexpected event %+v", ev)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}

	events, err := st.ListEvents(ctx, nil, 0, 1000)
	require.NoError(t, err)
	require.Len(t, events, n)
	for i, ev := range events {
		require.Equal(t, int64(i+1), ev.Seq)
	}
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestSupervisorThreadsAndMessages(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	m3SeedEngagement(t, st, "eng-1")
	m3SeedEngagement(t, st, "eng-2")

	now := time.Date(2026, 12, 17, 13, 0, 0, 100, time.UTC)
	th1 := domain.SupervisorThread{ID: "st-1", EngagementID: "eng-1", Title: "Engagement chat", CreatedAt: now, UpdatedAt: now}
	require.NoError(t, st.CreateSupervisorThread(ctx, th1))
	require.ErrorIs(t, st.CreateSupervisorThread(ctx, th1), ErrConflict)

	got, err := st.GetSupervisorThread(ctx, "st-1")
	require.NoError(t, err)
	require.Equal(t, th1, *got)
	_, err = st.GetSupervisorThread(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	th2 := domain.SupervisorThread{ID: "st-2", EngagementID: "eng-1", Title: "Follow-up", CreatedAt: now.Add(time.Minute), UpdatedAt: now.Add(time.Minute)}
	th3 := domain.SupervisorThread{ID: "st-3", EngagementID: "eng-2", Title: "Other", CreatedAt: now.Add(-time.Minute), UpdatedAt: now.Add(-time.Minute)}
	require.NoError(t, st.CreateSupervisorThread(ctx, th2))
	require.NoError(t, st.CreateSupervisorThread(ctx, th3))

	list, err := st.ListSupervisorThreadsByEngagement(ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, "st-1", list[0].ID)
	require.Equal(t, "st-2", list[1].ID)

	empty, err := st.ListSupervisorThreadsByEngagement(ctx, "eng-none")
	require.NoError(t, err)
	require.NotNil(t, empty)
	require.Len(t, empty, 0)

	m1 := domain.SupervisorMessage{
		ID: "sm-1", ThreadID: "st-1", Role: domain.SupervisorRoleOperator,
		ContentJSON: `{"text":"start run"}`, AgentRunID: "run-1", UsageRecordID: "7", CreatedAt: now,
	}
	require.NoError(t, st.AppendSupervisorMessage(ctx, m1))
	require.ErrorIs(t, st.AppendSupervisorMessage(ctx, m1), ErrConflict)

	sameTs := now.Add(time.Minute)
	m3 := domain.SupervisorMessage{
		ID: "sm-b", ThreadID: "st-1", Role: domain.SupervisorRoleSupervisor,
		ContentJSON: `{"text":"ack","cards":[{"type":"run","run_id":"run-1"}]}`, AgentRunID: "run-1", CreatedAt: sameTs,
	}
	m2 := domain.SupervisorMessage{
		ID: "sm-a", ThreadID: "st-1", Role: domain.SupervisorRoleSupervisor,
		ContentJSON: `{"text":"first"}`, CreatedAt: sameTs,
	}
	require.NoError(t, st.AppendSupervisorMessage(ctx, m3))
	require.NoError(t, st.AppendSupervisorMessage(ctx, m2))
	other := domain.SupervisorMessage{ID: "sm-other", ThreadID: "st-2", Role: domain.SupervisorRoleSystem, ContentJSON: "{}", CreatedAt: now}
	require.NoError(t, st.AppendSupervisorMessage(ctx, other))

	msgs, err := st.ListSupervisorMessages(ctx, "st-1", 0)
	require.NoError(t, err)
	require.Len(t, msgs, 3)
	require.Equal(t, "sm-1", msgs[0].ID)
	require.Equal(t, "sm-a", msgs[1].ID)
	require.Equal(t, "sm-b", msgs[2].ID)
	require.Equal(t, m1, msgs[0])
	require.Equal(t, "operator", msgs[0].Role)

	limited, err := st.ListSupervisorMessages(ctx, "st-1", 2)
	require.NoError(t, err)
	require.Len(t, limited, 2)
	require.Equal(t, "sm-1", limited[0].ID)
	require.Equal(t, "sm-a", limited[1].ID)

	otherMsgs, err := st.ListSupervisorMessages(ctx, "st-2", 0)
	require.NoError(t, err)
	require.Len(t, otherMsgs, 1)
	require.Equal(t, "sm-other", otherMsgs[0].ID)

	emptyMsgs, err := st.ListSupervisorMessages(ctx, "st-3", 0)
	require.NoError(t, err)
	require.NotNil(t, emptyMsgs)
	require.Len(t, emptyMsgs, 0)

	require.Error(t, st.AppendSupervisorMessage(ctx, domain.SupervisorMessage{
		ID: "sm-bad", ThreadID: "missing", Role: domain.SupervisorRoleOperator, ContentJSON: "{}", CreatedAt: now,
	}))
}

func TestCaseItemCRUD(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	m3SeedEngagement(t, st, "eng-1")
	m3SeedRun(t, st, "run-1", "eng-1")
	m3SeedRun(t, st, "run-2", "eng-1")

	t0 := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)
	item := domain.CaseItem{
		ID: "case-1", RunID: "run-1", Kind: domain.CaseObservation, Trust: domain.CaseTrustUntrusted,
		Status: domain.CaseStatusOpen, Title: "Found header", ContentJSON: `{"text":"Server: nginx"}`,
		ProvenanceAgent: "recon", ProvenanceNode: "node-1", ProvenanceSource: "tool",
		ArtifactRefsJSON: `["art-1"]`, CreatedAt: t0, UpdatedAt: t0,
	}
	require.NoError(t, st.CreateCaseItem(ctx, item))
	require.ErrorIs(t, st.CreateCaseItem(ctx, item), ErrConflict)

	got, err := st.GetCaseItem(ctx, "case-1")
	require.NoError(t, err)
	require.Equal(t, item, *got)
	_, err = st.GetCaseItem(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	item2 := item
	item2.ID = "case-2"
	item2.Kind = domain.CaseFinding
	item2.Trust = domain.CaseTrustVerified
	item2.Status = domain.CaseStatusVerified
	item2.Title = "Confirmed finding"
	item2.CreatedAt = t0.Add(time.Minute)
	item2.UpdatedAt = t0.Add(time.Minute)
	require.NoError(t, st.CreateCaseItem(ctx, item2))

	item3 := item
	item3.ID = "case-3"
	item3.RunID = "run-2"
	require.NoError(t, st.CreateCaseItem(ctx, item3))

	list, err := st.ListCaseItemsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, "case-1", list[0].ID)
	require.Equal(t, "case-2", list[1].ID)

	empty, err := st.ListCaseItemsByRun(ctx, "run-none")
	require.NoError(t, err)
	require.NotNil(t, empty)
	require.Len(t, empty, 0)

	updatedAt := t0.Add(2 * time.Hour)
	require.NoError(t, st.UpdateCaseItemStatus(ctx, "case-1", domain.CaseStatusRejected, updatedAt))
	got, err = st.GetCaseItem(ctx, "case-1")
	require.NoError(t, err)
	require.Equal(t, domain.CaseStatusRejected, got.Status)
	require.Equal(t, updatedAt, got.UpdatedAt)
	require.Equal(t, item.Title, got.Title)
	require.Equal(t, item.ArtifactRefsJSON, got.ArtifactRefsJSON)
	require.ErrorIs(t, st.UpdateCaseItemStatus(ctx, "missing", domain.CaseStatusClosed, updatedAt), ErrNotFound)

	contentUpdatedAt := updatedAt.Add(15 * time.Minute)
	require.NoError(t, st.UpdateCaseItemContent(ctx, "case-1", `{"report_kind":"report","markdown":"rebuilt"}`, contentUpdatedAt))
	got, err = st.GetCaseItem(ctx, "case-1")
	require.NoError(t, err)
	require.Equal(t, `{"report_kind":"report","markdown":"rebuilt"}`, got.ContentJSON)
	require.Equal(t, contentUpdatedAt, got.UpdatedAt)
	require.Equal(t, domain.CaseStatusRejected, got.Status)
	require.Equal(t, item.Title, got.Title)
	require.Equal(t, item.ArtifactRefsJSON, got.ArtifactRefsJSON)
	require.ErrorIs(t, st.UpdateCaseItemContent(ctx, "missing", `{}`, contentUpdatedAt), ErrNotFound)
}

func TestCheckpointsAndGraphSnapshots(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	m3SeedEngagement(t, st, "eng-1")
	m3SeedRun(t, st, "run-1", "eng-1")
	m3SeedRun(t, st, "run-2", "eng-1")

	t0 := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
	cp1 := domain.Checkpoint{ID: "cp-1", RunID: "run-1", Seq: 1, StateJSON: `{"step":1}`, CreatedAt: t0}
	cp2 := domain.Checkpoint{ID: "cp-2", RunID: "run-1", Seq: 2, StateJSON: `{"step":2}`, CreatedAt: t0.Add(time.Minute)}
	cp3 := domain.Checkpoint{ID: "cp-3", RunID: "run-1", Seq: 2, StateJSON: `{"step":2,"merged":true}`, CreatedAt: t0.Add(2 * time.Minute)}
	cpOther := domain.Checkpoint{ID: "cp-4", RunID: "run-2", Seq: 1, StateJSON: `{"other":true}`, CreatedAt: t0}
	for _, cp := range []domain.Checkpoint{cp1, cp2, cp3, cpOther} {
		require.NoError(t, st.SaveCheckpoint(ctx, cp))
	}
	require.ErrorIs(t, st.SaveCheckpoint(ctx, cp1), ErrConflict)
	require.Error(t, st.SaveCheckpoint(ctx, domain.Checkpoint{ID: "cp-bad", RunID: "missing-run", Seq: 1, StateJSON: "{}", CreatedAt: t0}))

	cps, err := st.ListCheckpointsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Equal(t, []domain.Checkpoint{cp1, cp2, cp3}, cps)
	require.ErrorIs(t, st.SaveCheckpoint(ctx, cp2), ErrConflict)

	latest, err := st.GetLatestCheckpoint(ctx, "run-1")
	require.NoError(t, err)
	require.Equal(t, cp3, *latest)

	latestOther, err := st.GetLatestCheckpoint(ctx, "run-2")
	require.NoError(t, err)
	require.Equal(t, cpOther, *latestOther)

	_, err = st.GetLatestCheckpoint(ctx, "run-none")
	require.ErrorIs(t, err, ErrNotFound)
	emptyCps, err := st.ListCheckpointsByRun(ctx, "run-none")
	require.NoError(t, err)
	require.NotNil(t, emptyCps)
	require.Len(t, emptyCps, 0)

	gs1 := domain.GraphSnapshot{ID: "gs-1", RunID: "run-1", Seq: 1, Label: "planned", NodesJSON: `[{"id":"n1"}]`, EdgesJSON: "[]", CreatedAt: t0}
	gs2 := domain.GraphSnapshot{ID: "gs-2", RunID: "run-1", Seq: 2, Label: "milestone", NodesJSON: `[{"id":"n1"},{"id":"n2"}]`, EdgesJSON: `[{"from":"n1","to":"n2"}]`, ArtifactID: "art-1", CreatedAt: t0.Add(time.Minute)}
	gs3 := domain.GraphSnapshot{ID: "gs-3", RunID: "run-1", Seq: 3, Label: "final", NodesJSON: "[]", EdgesJSON: "[]", CreatedAt: t0.Add(2 * time.Minute)}
	gs4 := domain.GraphSnapshot{ID: "gs-4", RunID: "run-1", Seq: 3, Label: "final", NodesJSON: "[]", EdgesJSON: "[]", ArtifactID: "art-2", CreatedAt: t0.Add(3 * time.Minute)}
	for _, gs := range []domain.GraphSnapshot{gs1, gs2, gs3, gs4} {
		require.NoError(t, st.CreateGraphSnapshot(ctx, gs))
	}
	require.ErrorIs(t, st.CreateGraphSnapshot(ctx, gs1), ErrConflict)
	require.Error(t, st.CreateGraphSnapshot(ctx, domain.GraphSnapshot{ID: "gs-bad", RunID: "missing-run", Seq: 1, Label: "planned", NodesJSON: "[]", EdgesJSON: "[]", CreatedAt: t0}))

	gsList, err := st.ListGraphSnapshotsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Equal(t, []domain.GraphSnapshot{gs1, gs2, gs3, gs4}, gsList)

	gsLatest, err := st.GetLatestGraphSnapshot(ctx, "run-1")
	require.NoError(t, err)
	require.Equal(t, gs4, *gsLatest)

	_, err = st.GetLatestGraphSnapshot(ctx, "run-none")
	require.ErrorIs(t, err, ErrNotFound)
	emptyGS, err := st.ListGraphSnapshotsByRun(ctx, "run-none")
	require.NoError(t, err)
	require.NotNil(t, emptyGS)
	require.Len(t, emptyGS, 0)
}

func TestAgentThreadsAndMessages(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	m3SeedEngagement(t, st, "eng-1")
	m3SeedRun(t, st, "run-1", "eng-1")
	m3SeedRun(t, st, "run-2", "eng-1")

	t0 := time.Date(2026, 12, 17, 16, 0, 0, 0, time.UTC)
	th := domain.AgentThread{ID: "at-1", RunID: "run-1", NodeID: "node-1", Taint: true, CreatedAt: t0, UpdatedAt: t0}
	require.NoError(t, st.CreateAgentThread(ctx, th))
	require.ErrorIs(t, st.CreateAgentThread(ctx, th), ErrConflict)
	require.Error(t, st.CreateAgentThread(ctx, domain.AgentThread{ID: "at-bad", RunID: "missing-run", NodeID: "n", CreatedAt: t0, UpdatedAt: t0}))

	same, err := st.GetOrCreateAgentThread(ctx, "run-1", "node-1")
	require.NoError(t, err)
	require.Equal(t, th, *same)

	fresh, err := st.GetOrCreateAgentThread(ctx, "run-1", "node-2")
	require.NoError(t, err)
	require.NotEmpty(t, fresh.ID)
	require.NotEqual(t, th.ID, fresh.ID)
	require.Equal(t, "run-1", fresh.RunID)
	require.Equal(t, "node-2", fresh.NodeID)
	require.False(t, fresh.Taint)
	require.False(t, fresh.CreatedAt.IsZero())
	require.Equal(t, time.UTC, fresh.CreatedAt.Location())

	again, err := st.GetOrCreateAgentThread(ctx, "run-1", "node-2")
	require.NoError(t, err)
	require.Equal(t, *fresh, *again)

	run2Thread, err := st.GetOrCreateAgentThread(ctx, "run-2", "node-1")
	require.NoError(t, err)
	require.NotEqual(t, th.ID, run2Thread.ID)

	// Concurrent GetOrCreate must converge on a single thread (UNIQUE run_id,node_id).
	const n = 10
	ids := make(chan string, n)
	errs := make(chan error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := st.GetOrCreateAgentThread(ctx, "run-1", "node-concurrent")
			if err != nil {
				errs <- err
				return
			}
			ids <- got.ID
		}()
	}
	wg.Wait()
	close(errs)
	close(ids)
	seen := map[string]bool{}
	for err := range errs {
		require.NoError(t, err)
	}
	for id := range ids {
		seen[id] = true
	}
	require.Len(t, seen, 1)
	var count int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM agent_threads WHERE run_id='run-1' AND node_id='node-concurrent'`).Scan(&count))
	require.Equal(t, 1, count)

	m1 := domain.AgentMessage{ID: "am-1", ThreadID: "at-1", Role: "system", ContentJSON: `{"text":"prompt"}`, CreatedAt: t0}
	require.NoError(t, st.AppendAgentMessage(ctx, m1))
	require.ErrorIs(t, st.AppendAgentMessage(ctx, m1), ErrConflict)
	tieTs := t0.Add(time.Minute)
	mB := domain.AgentMessage{ID: "am-b", ThreadID: "at-1", Role: "assistant", ContentJSON: `{"text":"b"}`, UsageRecordID: "11", CreatedAt: tieTs}
	mA := domain.AgentMessage{ID: "am-a", ThreadID: "at-1", Role: "assistant", ContentJSON: `{"text":"a"}`, CreatedAt: tieTs}
	require.NoError(t, st.AppendAgentMessage(ctx, mB))
	require.NoError(t, st.AppendAgentMessage(ctx, mA))
	otherMsg := domain.AgentMessage{ID: "am-other", ThreadID: fresh.ID, Role: "user", ContentJSON: `{"text":"x"}`, CreatedAt: t0}
	require.NoError(t, st.AppendAgentMessage(ctx, otherMsg))

	msgs, err := st.ListAgentMessages(ctx, "at-1")
	require.NoError(t, err)
	require.Len(t, msgs, 3)
	require.Equal(t, "am-1", msgs[0].ID)
	require.Equal(t, "am-a", msgs[1].ID)
	require.Equal(t, "am-b", msgs[2].ID)
	require.Equal(t, m1, msgs[0])

	otherMsgs, err := st.ListAgentMessages(ctx, fresh.ID)
	require.NoError(t, err)
	require.Len(t, otherMsgs, 1)
	require.Equal(t, "am-other", otherMsgs[0].ID)

	emptyMsgs, err := st.ListAgentMessages(ctx, "at-none")
	require.NoError(t, err)
	require.NotNil(t, emptyMsgs)
	require.Len(t, emptyMsgs, 0)

	require.Error(t, st.AppendAgentMessage(ctx, domain.AgentMessage{ID: "am-bad", ThreadID: "missing", Role: "user", ContentJSON: "{}", CreatedAt: t0}))
}
