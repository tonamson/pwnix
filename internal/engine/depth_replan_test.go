package engine

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func seedFinding(t *testing.T, h *harness, runID, id, title string, status domain.FindingStatus) {
	t.Helper()
	require.NoError(t, h.st.CreateFinding(h.ctx, domain.Finding{
		ID: id, EngagementID: testEngagementID, RunID: runID,
		Title: title, Severity: domain.SeverityHigh, VulnClass: "sqli",
		Status: status, CWEIDsJSON: "[]", CVEIDsJSON: "[]",
		AttackTechniqueIDsJSON: "[]", AffectedAssetIDsJSON: "[]",
		Summary: "s", Confidence: 0.9,
		VerificationPolicy:     domain.VerificationPolicyStandard,
		VerificationRecordJSON: "{}", MetadataJSON: "{}",
		CreatedAt: *h.now, UpdatedAt: *h.now,
	}))
}

func TestFindingsCaseDigest(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	run, err := h.eng.StartRun(h.ctx, testEngagementID, "depth", "", "")
	require.NoError(t, err)

	// No findings: empty digest, so the first plan is unaffected.
	require.Equal(t, "", h.eng.findingsCaseDigest(h.ctx, run.ID))

	seedFinding(t, h, run.ID, "c1", "SQLi on /login", domain.FindingStatusCandidate)
	seedFinding(t, h, run.ID, "u1", "SSRF on /fetch", domain.FindingStatusUnverified)
	seedFinding(t, h, run.ID, "v1", "Already verified", domain.FindingStatusVerified)
	seedFinding(t, h, run.ID, "r1", "Rejected lead", domain.FindingStatusRejected)

	dg := h.eng.findingsCaseDigest(h.ctx, run.ID)
	require.Contains(t, dg, "SQLi on /login")
	require.Contains(t, dg, "SSRF on /fetch")
	require.NotContains(t, dg, "Already verified")
	require.NotContains(t, dg, "Rejected lead")
}

func TestMaybeAutoReplanForDepth(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	run, err := h.eng.StartRun(h.ctx, testEngagementID, "depth", "", "")
	require.NoError(t, err)

	list := func() []domain.Node {
		nodes, err := h.st.ListNodesByRun(h.ctx, run.ID)
		require.NoError(t, err)
		return nodes
	}

	// No pending findings: no replan.
	ok, err := h.eng.maybeAutoReplanForDepth(h.ctx, run, list())
	require.NoError(t, err)
	require.False(t, ok)

	seedFinding(t, h, run.ID, "c1", "SQLi on /login", domain.FindingStatusCandidate)

	// Pending finding + budget: inject up to maxDepthReplans plan nodes, then stop.
	for i := 0; i < maxDepthReplans; i++ {
		ok, err = h.eng.maybeAutoReplanForDepth(h.ctx, run, list())
		require.NoError(t, err)
		require.True(t, ok, "replan %d should inject", i+1)
	}
	ok, err = h.eng.maybeAutoReplanForDepth(h.ctx, run, list())
	require.NoError(t, err)
	require.False(t, ok, "budget spent: no further replan")

	injected := 0
	for _, n := range list() {
		if n.Type == domain.NodePlan && n.Title == depthReplanTitle {
			injected++
		}
	}
	require.Equal(t, maxDepthReplans, injected)
}

func TestDepthReplanDigestBounded(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	run, err := h.eng.StartRun(h.ctx, testEngagementID, "depth", "", "")
	require.NoError(t, err)
	for i := 0; i < maxDigestFindings+5; i++ {
		seedFinding(t, h, run.ID, "f"+string(rune('a'+i)), "finding", domain.FindingStatusCandidate)
	}
	dg := h.eng.findingsCaseDigest(h.ctx, run.ID)
	require.Contains(t, dg, "more)")
	require.LessOrEqual(t, strings.Count(dg, "status:"), maxDigestFindings)
}
