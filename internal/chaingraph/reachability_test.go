package chaingraph

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

// failRetest appends one "fail" retest outcome for a finding.
func (e *impactTestEnv) failRetest(engID, findingID, id, runID string) {
	e.t.Helper()
	require.NoError(e.t, e.st.CreateFindingRetestOutcome(e.ctx, domain.FindingRetestOutcome{
		ID: id, FindingID: findingID, RunID: runID, EngagementID: engID,
		Outcome: domain.RetestOutcomeFail, At: e.now,
	}))
}

// seedAssetInSegment creates an asset that belongs to a segment.
func (e *impactTestEnv) seedAssetInSegment(engID, id, name, segID string) domain.Asset {
	e.t.Helper()
	a := domain.Asset{
		ID: id, EngagementID: engID, Kind: domain.AssetHost, Name: name, SegmentID: segID,
		Status: domain.AssetStatusObserved, CreatedAt: e.now, UpdatedAt: e.now,
	}
	require.NoError(e.t, e.st.CreateAsset(e.ctx, a))
	return a
}

// coverMissing records absentMissThreshold covered runs for a segment with no
// sighting of assetID, forcing the finding on that asset toward "absent".
func (e *impactTestEnv) coverMissing(engID, segID string) {
	e.t.Helper()
	for i := 0; i < absentMissThreshold; i++ {
		runID := "run-" + segID + "-" + string(rune('a'+i))
		require.NoError(e.t, e.st.CreateReconCoverage(e.ctx, domain.ReconCoverage{
			ID: "cov-" + runID, EngagementID: engID, RunID: runID, Scope: segID, At: e.now,
		}))
	}
}

func goalReachFor(t *testing.T, view GraphView, goal string) (GoalReach, string) {
	t.Helper()
	node, ok := findImpactNode(view, NodeKindImpactGoal, goal)
	require.True(t, ok, "goal node %s must exist", goal)
	gr, ok := view.GoalReach[node.ID]
	require.True(t, ok, "GoalReach must contain goal node %s", node.ID)
	return gr, node.ID
}

// A goal fed by a single proof-target finding is reachable while that finding is
// live+verified, and becomes unreachable with CutBy=[finding] once the finding
// is fixed.
func TestGoalReachSingleTargetFixed(t *testing.T) {
	env := newImpactTestEnv(t)
	env.seedEngagement("eng")
	f := env.seedFinding("eng", "finding-x", "Finding X", domain.FindingStatusVerified, nil)
	cap := env.captureEvidence("eng", f.ID, domain.EvidenceKindFlag, "", []byte("flag{x}"))
	env.seedImpactProof("eng", "proof-x", domain.GoalServerRCE, f.ID, []string{cap.ID}, true)

	view, err := BuildImpactGraph(env.ctx, env.deps(), "eng")
	require.NoError(t, err)

	fNode, ok := findImpactNode(view, NodeKindFinding, f.ID)
	require.True(t, ok)
	require.Equal(t, LifecycleVerified, fNode.Lifecycle)
	require.True(t, fNode.Active)

	gr, _ := goalReachFor(t, view, string(domain.GoalServerRCE))
	require.True(t, gr.Reachable)
	require.Empty(t, gr.CutBy)

	// Fix the finding: two consecutive fails.
	env.failRetest("eng", f.ID, "rt-1", "run-1")
	env.failRetest("eng", f.ID, "rt-2", "run-2")

	view2, err := BuildImpactGraph(env.ctx, env.deps(), "eng")
	require.NoError(t, err)

	fNode2, _ := findImpactNode(view2, NodeKindFinding, f.ID)
	require.Equal(t, LifecycleFixed, fNode2.Lifecycle)
	require.False(t, fNode2.Active)

	gr2, _ := goalReachFor(t, view2, string(domain.GoalServerRCE))
	require.False(t, gr2.Reachable)
	require.Equal(t, []string{fNode.ID}, gr2.CutBy)
}

// A goal with two live impacters stays reachable (no CutBy) when one is fixed.
func TestGoalReachTwoImpactersOneFixed(t *testing.T) {
	env := newImpactTestEnv(t)
	env.seedEngagement("eng")
	f1 := env.seedFinding("eng", "finding-1", "Finding 1", domain.FindingStatusVerified, nil)
	f2 := env.seedFinding("eng", "finding-2", "Finding 2", domain.FindingStatusVerified, nil)
	c1 := env.captureEvidence("eng", f1.ID, domain.EvidenceKindFlag, "", []byte("flag{1}"))
	c2 := env.captureEvidence("eng", f2.ID, domain.EvidenceKindFlag, "", []byte("flag{2}"))
	env.seedImpactProof("eng", "proof-1", domain.GoalServerRCE, f1.ID, []string{c1.ID}, true)
	env.seedImpactProof("eng", "proof-2", domain.GoalServerRCE, f2.ID, []string{c2.ID}, true)

	// Fix f1 only.
	env.failRetest("eng", f1.ID, "rt-1", "run-1")
	env.failRetest("eng", f1.ID, "rt-2", "run-2")

	view, err := BuildImpactGraph(env.ctx, env.deps(), "eng")
	require.NoError(t, err)

	f1Node, _ := findImpactNode(view, NodeKindFinding, f1.ID)
	require.Equal(t, LifecycleFixed, f1Node.Lifecycle)
	f2Node, _ := findImpactNode(view, NodeKindFinding, f2.ID)
	require.Equal(t, LifecycleVerified, f2Node.Lifecycle)

	gr, _ := goalReachFor(t, view, string(domain.GoalServerRCE))
	require.True(t, gr.Reachable)
	require.Empty(t, gr.CutBy)
}

// An absent finding stays in the reachability subgraph: a goal reached through
// it via a live verified seed is still reachable.
func TestGoalReachAbsentStaysInSubgraph(t *testing.T) {
	env := newImpactTestEnv(t)
	env.seedEngagement("eng")
	seg := env.seedSegment("eng", "seg-1", "S")
	asset := env.seedAssetInSegment("eng", "asset-x", "x", seg.ID)
	env.coverMissing("eng", seg.ID) // no sightings of asset-x -> absent

	// L is a live verified seed; A is the proof target but becomes absent.
	l := env.seedFinding("eng", "finding-live", "Live", domain.FindingStatusVerified, nil)
	a := env.seedFinding("eng", "finding-absent", "Absent", domain.FindingStatusCandidate, []string{asset.ID})
	cap := env.captureEvidence("eng", a.ID, domain.EvidenceKindFlag, "", []byte("flag{a}"))

	// Chain step1=A, step2=L => edge L --requires--> A, so seed L reaches A.
	env.seedChain("eng", "", "chain-1", "Chain", false, []domain.FindingChainStep{
		{ID: "step-1", Seq: 1, FindingID: a.ID, StepRole: "initial", EvidenceRefJSON: "[]"},
		{ID: "step-2", Seq: 2, FindingID: l.ID, StepRole: "escalate", EvidenceRefJSON: "[]"},
	})
	env.seedImpactProof("eng", "proof-a", domain.GoalServerRCE, a.ID, []string{cap.ID}, true)

	view, err := BuildImpactGraph(env.ctx, env.deps(), "eng")
	require.NoError(t, err)

	aNode, _ := findImpactNode(view, NodeKindFinding, a.ID)
	require.Equal(t, LifecycleAbsent, aNode.Lifecycle)
	require.False(t, aNode.Active)
	lNode, _ := findImpactNode(view, NodeKindFinding, l.ID)
	require.Equal(t, LifecycleVerified, lNode.Lifecycle)

	require.True(t, hasImpactEdge(view, lNode.ID, aNode.ID, EdgeKindRequires))

	gr, _ := goalReachFor(t, view, string(domain.GoalServerRCE))
	require.True(t, gr.Reachable)
	require.Empty(t, gr.CutBy)
}

// A goal whose SOLE proof-target finding is STALE stays reachable with no
// CutBy: stale is unretested, not disproven — it must not read "Path broken".
func TestGoalReachSingleTargetStaleStaysReachable(t *testing.T) {
	env := newImpactTestEnv(t)
	env.seedEngagement("eng")
	f := env.seedFinding("eng", "finding-s", "Finding S", domain.FindingStatusVerified, nil)
	cap := env.captureEvidence("eng", f.ID, domain.EvidenceKindFlag, "", []byte("flag{s}"))
	env.seedImpactProof("eng", "proof-s", domain.GoalServerRCE, f.ID, []string{cap.ID}, true)

	// Age past staleWindow so the verified finding derives to stale.
	env.now = env.now.Add(staleWindow + 24*time.Hour)

	view, err := BuildImpactGraph(env.ctx, env.deps(), "eng")
	require.NoError(t, err)

	fNode, _ := findImpactNode(view, NodeKindFinding, f.ID)
	require.Equal(t, LifecycleStale, fNode.Lifecycle)
	require.True(t, fNode.Active)

	gr, _ := goalReachFor(t, view, string(domain.GoalServerRCE))
	require.True(t, gr.Reachable)
	require.Empty(t, gr.CutBy)
}

// A goal whose SOLE proof-target finding is ABSENT (but canonically verified)
// stays reachable with no CutBy: absent is unseen, not disproven.
func TestGoalReachSingleTargetAbsentStaysReachable(t *testing.T) {
	env := newImpactTestEnv(t)
	env.seedEngagement("eng")
	seg := env.seedSegment("eng", "seg-1", "S")
	asset := env.seedAssetInSegment("eng", "asset-a", "a", seg.ID)
	env.coverMissing("eng", seg.ID) // no sightings -> absent

	f := env.seedFinding("eng", "finding-a", "Finding A", domain.FindingStatusVerified, []string{asset.ID})
	cap := env.captureEvidence("eng", f.ID, domain.EvidenceKindFlag, "", []byte("flag{a}"))
	env.seedImpactProof("eng", "proof-a2", domain.GoalServerRCE, f.ID, []string{cap.ID}, true)

	view, err := BuildImpactGraph(env.ctx, env.deps(), "eng")
	require.NoError(t, err)

	fNode, _ := findImpactNode(view, NodeKindFinding, f.ID)
	require.Equal(t, LifecycleAbsent, fNode.Lifecycle)
	require.False(t, fNode.Active)

	gr, _ := goalReachFor(t, view, string(domain.GoalServerRCE))
	require.True(t, gr.Reachable)
	require.Empty(t, gr.CutBy)
}

// A goal with no impact-proof inbound follows the existing proof logic and is
// untouched by lifecycle changes elsewhere.
func TestGoalReachNoImpactProofUntouched(t *testing.T) {
	env := newImpactTestEnv(t)
	env.seedEngagement("eng")
	env.seedCampaignGoal("eng", "brief-1", "cov-1", string(domain.GoalATOUser))

	// An unrelated finding that gets fixed must not affect this goal.
	f := env.seedFinding("eng", "finding-x", "Finding X", domain.FindingStatusVerified, nil)
	env.failRetest("eng", f.ID, "rt-1", "run-1")
	env.failRetest("eng", f.ID, "rt-2", "run-2")

	view, err := BuildImpactGraph(env.ctx, env.deps(), "eng")
	require.NoError(t, err)

	goalNode, ok := findImpactNode(view, NodeKindImpactGoal, string(domain.GoalATOUser))
	require.True(t, ok)
	gr, _ := goalReachFor(t, view, string(domain.GoalATOUser))
	require.Equal(t, goalNode.Verified, gr.Reachable)
	require.Empty(t, gr.CutBy)
}
