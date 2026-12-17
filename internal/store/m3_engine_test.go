package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
)

func TestM3RunLeaseClaimRenewReleaseAndTakeover(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	m3SeedEngagement(t, st, "eng-1")
	m3SeedRun(t, st, "run-lease", "eng-1")
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

	ok, err := st.ClaimRunLease(ctx, "run-lease", "worker-a", 30*time.Second, now)
	require.NoError(t, err)
	require.True(t, ok)
	run, err := st.GetRun(ctx, "run-lease")
	require.NoError(t, err)
	require.Equal(t, "worker-a", run.ExecutionOwner)
	require.True(t, run.ExecutionLeaseExpiresAt.Equal(now.Add(30*time.Second)))

	// Another owner cannot claim while the lease is live.
	ok, err = st.ClaimRunLease(ctx, "run-lease", "worker-b", 30*time.Second, now.Add(time.Second))
	require.NoError(t, err)
	require.False(t, ok)

	// Same owner may re-claim (idempotent).
	ok, err = st.ClaimRunLease(ctx, "run-lease", "worker-a", 30*time.Second, now.Add(2*time.Second))
	require.NoError(t, err)
	require.True(t, ok)

	// Renewal only succeeds for the current owner.
	ok, err = st.RenewRunLease(ctx, "run-lease", "worker-b", 30*time.Second, now.Add(3*time.Second))
	require.NoError(t, err)
	require.False(t, ok)
	ok, err = st.RenewRunLease(ctx, "run-lease", "worker-a", 60*time.Second, now.Add(3*time.Second))
	require.NoError(t, err)
	require.True(t, ok)
	run, err = st.GetRun(ctx, "run-lease")
	require.NoError(t, err)
	require.True(t, run.ExecutionLeaseExpiresAt.Equal(now.Add(63*time.Second)))

	// UpdateRun must not overwrite lease columns, even from a stale copy.
	stale := *run
	stale.ExecutionOwner = "stale-owner"
	stale.ExecutionLeaseExpiresAt = time.Time{}
	stale.Goal = "updated goal"
	require.NoError(t, st.UpdateRun(ctx, stale))
	run, err = st.GetRun(ctx, "run-lease")
	require.NoError(t, err)
	require.Equal(t, "worker-a", run.ExecutionOwner)
	require.True(t, run.ExecutionLeaseExpiresAt.Equal(now.Add(63*time.Second)))
	require.Equal(t, "updated goal", run.Goal)

	// Release only clears when the owner matches.
	require.NoError(t, st.ReleaseRunLease(ctx, "run-lease", "worker-b"))
	run, err = st.GetRun(ctx, "run-lease")
	require.NoError(t, err)
	require.Equal(t, "worker-a", run.ExecutionOwner)
	require.NoError(t, st.ReleaseRunLease(ctx, "run-lease", "worker-a"))
	run, err = st.GetRun(ctx, "run-lease")
	require.NoError(t, err)
	require.Empty(t, run.ExecutionOwner)
	require.True(t, run.ExecutionLeaseExpiresAt.IsZero())
	// Release is idempotent.
	require.NoError(t, st.ReleaseRunLease(ctx, "run-lease", "worker-a"))

	// Expired lease can be taken over by another owner.
	ok, err = st.ClaimRunLease(ctx, "run-lease", "worker-a", 10*time.Second, now)
	require.NoError(t, err)
	require.True(t, ok)
	ok, err = st.ClaimRunLease(ctx, "run-lease", "worker-b", 30*time.Second, now.Add(11*time.Second))
	require.NoError(t, err)
	require.True(t, ok)
	run, err = st.GetRun(ctx, "run-lease")
	require.NoError(t, err)
	require.Equal(t, "worker-b", run.ExecutionOwner)
	require.True(t, run.ExecutionLeaseExpiresAt.Equal(now.Add(41*time.Second)))

	// Missing run is reported as false, not an error.
	ok, err = st.ClaimRunLease(ctx, "missing-run", "worker-a", time.Second, now)
	require.NoError(t, err)
	require.False(t, ok)
}

func TestM3MigrationRunLeaseColumnsAndUsageIndex(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	for _, col := range []string{"execution_owner", "execution_lease_expires_at"} {
		var name string
		err := st.DB().QueryRowContext(ctx, `SELECT name FROM pragma_table_info('runs') WHERE name=?`, col).Scan(&name)
		require.NoError(t, err, "column %s", col)
	}
	var idx string
	err := st.DB().QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='index' AND name='idx_usage_run_id'`).Scan(&idx)
	require.NoError(t, err)
}

func TestM3CompleteAgentNodeAtomicity(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	m3SeedEngagement(t, st, "eng-1")
	m3SeedRun(t, st, "run-1", "eng-1")
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateNode(ctx, domain.Node{
		ID: "node-1", RunID: "run-1", Type: domain.NodeAgent, AgentRole: "recon",
		Status: domain.NodeRunning, Title: "Recon", InputJSON: "{}", OutputJSON: "{}",
		Attempts: 1, CreatedAt: now, UpdatedAt: now,
	}))

	item := func(id string) domain.CaseItem {
		return domain.CaseItem{
			ID: id, RunID: "run-1", Kind: domain.CaseObservation, Trust: domain.CaseTrustDerived,
			Status: domain.CaseStatusOpen, Title: "obs", ContentJSON: `{"text":"x"}`,
			ProvenanceAgent: "recon", ProvenanceNode: "node-1", ProvenanceSource: "agent_report",
			ArtifactRefsJSON: "[]", CreatedAt: now, UpdatedAt: now,
		}
	}

	// Failure while inserting case items (duplicate ID within the batch) rolls
	// back the node completion as well.
	err := st.CompleteAgentNode(ctx, "node-1", `{"summary":"bad"}`, []domain.CaseItem{item("dup"), item("dup")}, now.Add(time.Minute))
	require.ErrorIs(t, err, ErrConflict)
	node, err := st.GetNode(ctx, "node-1")
	require.NoError(t, err)
	require.Equal(t, domain.NodeRunning, node.Status)
	require.Equal(t, "{}", node.OutputJSON)
	require.Equal(t, 1, node.Attempts)
	items, err := st.ListCaseItemsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Empty(t, items)

	// Missing node rolls back too.
	err = st.CompleteAgentNode(ctx, "missing-node", "{}", []domain.CaseItem{item("item-missing")}, now)
	require.ErrorIs(t, err, ErrNotFound)
	items, err = st.ListCaseItemsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Empty(t, items)

	// Success atomically writes node done + all case items.
	require.NoError(t, st.CompleteAgentNode(ctx, "node-1", `{"summary":"ok"}`, []domain.CaseItem{item("item-1"), item("item-2")}, now.Add(2*time.Minute)))
	node, err = st.GetNode(ctx, "node-1")
	require.NoError(t, err)
	require.Equal(t, domain.NodeDone, node.Status)
	require.Equal(t, `{"summary":"ok"}`, node.OutputJSON)
	require.Equal(t, 1, node.Attempts)
	require.True(t, node.UpdatedAt.Equal(now.Add(2*time.Minute)))
	items, err = st.ListCaseItemsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, items, 2)
}

func TestM3MaterializePlanAtomicity(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	m3SeedEngagement(t, st, "eng-1")
	m3SeedRun(t, st, "run-1", "eng-1")
	now := time.Date(2026, 12, 17, 13, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateNode(ctx, domain.Node{
		ID: "plan-1", RunID: "run-1", Type: domain.NodePlan, AgentRole: "planner",
		Status: domain.NodeRunning, Title: "Plan", InputJSON: "{}", OutputJSON: "{}",
		Attempts: 1, CreatedAt: now, UpdatedAt: now,
	}))
	existing := domain.Node{
		ID: "old-pending", RunID: "run-1", Type: domain.NodeAgent, AgentRole: "recon",
		Status: domain.NodePending, Title: "Old", InputJSON: "{}", OutputJSON: "{}",
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateNode(ctx, existing))

	newNode := func(id, title string) domain.Node {
		return domain.Node{
			ID: id, RunID: "run-1", Type: domain.NodeAgent, AgentRole: "recon",
			Status: domain.NodeReady, Title: title, InputJSON: "{}", OutputJSON: "{}",
			CreatedAt: now, UpdatedAt: now,
		}
	}

	// Duplicate node ID in the batch rolls back plan completion and inserts.
	err := st.MaterializePlan(ctx, "plan-1", `{"bad":true}`, []domain.Node{newNode("n1", "A"), newNode("n1", "B")}, nil, now.Add(time.Minute))
	require.ErrorIs(t, err, ErrConflict)
	plan, err := st.GetNode(ctx, "plan-1")
	require.NoError(t, err)
	require.Equal(t, domain.NodeRunning, plan.Status)
	require.Equal(t, "{}", plan.OutputJSON)
	nodes, err := st.ListNodesByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, nodes, 2)

	// Invalid edge (unknown node) rolls back as well.
	err = st.MaterializePlan(ctx, "plan-1", `{"bad":true}`, []domain.Node{newNode("n2", "A")}, []domain.NodeEdge{{FromNode: "n2", ToNode: "missing", Kind: domain.EdgeDependsOn}}, now)
	require.Error(t, err)
	plan, err = st.GetNode(ctx, "plan-1")
	require.NoError(t, err)
	require.Equal(t, domain.NodeRunning, plan.Status)
	nodes, err = st.ListNodesByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, nodes, 2)

	// Success marks the plan done, inserts nodes/edges and applies updates.
	updatedOld := existing
	updatedOld.Status = domain.NodeCancelled
	updatedOld.UpdatedAt = now.Add(2 * time.Minute)
	nodesIn := []domain.Node{newNode("n3", "A"), newNode("n4", "B")}
	edgesIn := []domain.NodeEdge{{FromNode: "n3", ToNode: "n4", Kind: domain.EdgeDependsOn}}
	require.NoError(t, st.MaterializePlanWithNodeUpdates(ctx, "plan-1", `{"ok":true}`, nodesIn, edgesIn, []domain.Node{updatedOld}, now.Add(2*time.Minute)))
	plan, err = st.GetNode(ctx, "plan-1")
	require.NoError(t, err)
	require.Equal(t, domain.NodeDone, plan.Status)
	require.Equal(t, `{"ok":true}`, plan.OutputJSON)
	nodes, err = st.ListNodesByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, nodes, 4)
	old, err := st.GetNode(ctx, "old-pending")
	require.NoError(t, err)
	require.Equal(t, domain.NodeCancelled, old.Status)
	edges, err := st.ListNodeEdgesByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Contains(t, edges, domain.NodeEdge{FromNode: "n3", ToNode: "n4", Kind: domain.EdgeDependsOn})
}

func TestM3CompleteReportNodeAtomicity(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	m3SeedEngagement(t, st, "eng-1")
	m3SeedRun(t, st, "run-1", "eng-1")
	now := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateNode(ctx, domain.Node{
		ID: "report-node", RunID: "run-1", Type: domain.NodeReport, AgentRole: "reporter",
		Status: domain.NodeRunning, Title: "Report", InputJSON: "{}", OutputJSON: "{}",
		Attempts: 1, CreatedAt: now, UpdatedAt: now,
	}))
	item := domain.CaseItem{
		ID: "report-item", RunID: "run-1", Kind: domain.CaseNote, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: "Report", ContentJSON: `{"markdown":"# Report"}`,
		ProvenanceAgent: "reporter", ProvenanceNode: "report-node", ProvenanceSource: "reporter",
		ArtifactRefsJSON: "[]", CreatedAt: now, UpdatedAt: now,
	}
	snapshot := domain.GraphSnapshot{
		ID: "snap-1", RunID: "run-1", Seq: 1, Label: "final",
		NodesJSON: "[]", EdgesJSON: "[]", CreatedAt: now,
	}

	// Failure inserting snapshot (duplicate ID pre-existing) rolls back node
	// completion and the report case item.
	require.NoError(t, st.CreateGraphSnapshot(ctx, snapshot))
	err := st.CompleteReportNode(ctx, "report-node", `{"bad":true}`, item, snapshot, now.Add(time.Minute))
	require.ErrorIs(t, err, ErrConflict)
	node, err := st.GetNode(ctx, "report-node")
	require.NoError(t, err)
	require.Equal(t, domain.NodeRunning, node.Status)
	require.Equal(t, "{}", node.OutputJSON)
	items, err := st.ListCaseItemsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Empty(t, items)

	// Success atomically commits all three writes.
	snapshot2 := snapshot
	snapshot2.ID = "snap-2"
	snapshot2.Seq = 2
	require.NoError(t, st.CompleteReportNode(ctx, "report-node", `{"ok":true}`, item, snapshot2, now.Add(2*time.Minute)))
	node, err = st.GetNode(ctx, "report-node")
	require.NoError(t, err)
	require.Equal(t, domain.NodeDone, node.Status)
	require.Equal(t, `{"ok":true}`, node.OutputJSON)
	items, err = st.ListCaseItemsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, items, 1)
	snaps, err := st.ListGraphSnapshotsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, snaps, 2)
}

func TestM3InterruptRunningInvocations(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	m3SeedEngagement(t, st, "eng-1")
	m3SeedRun(t, st, "run-1", "eng-1")
	now := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
	inv := domain.ToolInvocation{
		ID: "inv-1", RunID: "run-1", NodeID: "n1", ToolName: "http_fetch",
		ArgsJSON: "{}", NormalizedArgvJSON: "[]", Status: domain.InvocationRunning,
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateToolInvocation(ctx, inv))
	done := inv
	done.ID = "inv-2"
	done.Status = domain.InvocationDone
	require.NoError(t, st.CreateToolInvocation(ctx, done))

	n, err := st.InterruptRunningInvocations(ctx, "run-1", now.Add(time.Minute))
	require.NoError(t, err)
	require.EqualValues(t, 1, n)
	got, err := st.GetToolInvocation(ctx, "inv-1")
	require.NoError(t, err)
	require.Equal(t, domain.InvocationInterrupted, got.Status)
	require.True(t, got.UpdatedAt.Equal(now.Add(time.Minute)))
	gotDone, err := st.GetToolInvocation(ctx, "inv-2")
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, gotDone.Status)
}
