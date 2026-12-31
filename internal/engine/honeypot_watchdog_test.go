package engine

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestEndpointKey(t *testing.T) {
	require.Equal(t, "http://x.test/ftp",
		endpointKey(`{"url":"http://x.test/ftp?page=1"}`, ""))
	require.Equal(t, "https://x.test/login",
		endpointKey("", `["curl","-X","POST","https://x.test/login"]`))
	require.Equal(t, "", endpointKey(`{"note":"no url here"}`, ""))
}

func TestEndpointInFindings(t *testing.T) {
	fs := []domain.Finding{{Summary: "SQLi tại x.test/login qua tham số user"}}
	require.True(t, endpointInFindings("https://x.test/login", fs))
	require.False(t, endpointInFindings("https://x.test/admin", fs))
}

func TestHoneypotEndpointHints(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	run, err := h.eng.StartRun(h.ctx, testEngagementID, "honeypot", "", "")
	require.NoError(t, err)
	nodes, err := h.st.ListNodesByRun(h.ctx, run.ID)
	require.NoError(t, err)
	node := nodes[0].ID

	// No invocations yet: no hints (first plan unaffected).
	require.Equal(t, "", h.eng.honeypotEndpointHints(h.ctx, run.ID))

	// Hammer /trap past the threshold, probe /real a few times.
	mk := func(i int, u string) {
		require.NoError(t, h.st.CreateToolInvocation(h.ctx, domain.ToolInvocation{
			ID: u[len(u)-4:] + "-" + string(rune('a'+i%26)) + string(rune('0'+i/26)),
			RunID: run.ID, NodeID: node, ToolName: "http_fetch",
			Status: domain.InvocationDone, ArgsJSON: `{"url":"` + u + `"}`,
			NormalizedArgvJSON: "[]", ScopeCheckJSON: "{}", RateLimitSnapshotJSON: "{}",
			CreatedAt: *h.now, UpdatedAt: *h.now,
		}))
	}
	for i := 0; i < honeypotEndpointThreshold; i++ {
		mk(i, "http://x.test/trap")
	}
	for i := 0; i < 3; i++ {
		mk(i, "http://x.test/real")
	}
	hints := h.eng.honeypotEndpointHints(h.ctx, run.ID)
	require.Contains(t, hints, "x.test/trap")
	require.NotContains(t, hints, "x.test/real")

	// A finding on /trap makes it productive -> dropped from hints.
	require.NoError(t, h.st.CreateFinding(h.ctx, domain.Finding{
		ID: "f1", EngagementID: testEngagementID, RunID: run.ID,
		Title: "t", Severity: domain.SeverityHigh, VulnClass: "sqli",
		Status: domain.FindingStatusVerified, CWEIDsJSON: "[]", CVEIDsJSON: "[]",
		AttackTechniqueIDsJSON: "[]", AffectedAssetIDsJSON: "[]",
		Summary: "lỗi tại x.test/trap", Confidence: 0.9,
		VerificationPolicy: domain.VerificationPolicyStandard,
		VerificationRecordJSON: "{}", MetadataJSON: "{}", CreatedAt: *h.now, UpdatedAt: *h.now,
	}))
	require.Equal(t, "", h.eng.honeypotEndpointHints(h.ctx, run.ID))
}

// TestHoneypotSuspiciousYield: an endpoint that produces more findings than it
// took probe calls is flagged as a likely honeypot feeding fabricated findings.
func TestHoneypotSuspiciousYield(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	run, err := h.eng.StartRun(h.ctx, testEngagementID, "yield", "", "")
	require.NoError(t, err)
	nodes, err := h.st.ListNodesByRun(h.ctx, run.ID)
	require.NoError(t, err)
	node := nodes[0].ID

	// /easy: probe twice, but 4 findings land on it — impossibly cheap.
	for i := 0; i < 2; i++ {
		require.NoError(t, h.st.CreateToolInvocation(h.ctx, domain.ToolInvocation{
			ID: "easy-" + string(rune('a'+i)), RunID: run.ID, NodeID: node, ToolName: "http_fetch",
			Status: domain.InvocationDone, ArgsJSON: `{"url":"http://x.test/easy"}`,
			NormalizedArgvJSON: "[]", ScopeCheckJSON: "{}", RateLimitSnapshotJSON: "{}",
			CreatedAt: *h.now, UpdatedAt: *h.now,
		}))
	}
	for i := 0; i < 4; i++ {
		require.NoError(t, h.st.CreateFinding(h.ctx, domain.Finding{
			ID: "e" + string(rune('0'+i)), EngagementID: testEngagementID, RunID: run.ID,
			Title: "c", Severity: domain.SeverityCritical, VulnClass: "sqli",
			Status: domain.FindingStatusCandidate, CWEIDsJSON: "[]", CVEIDsJSON: "[]",
			AttackTechniqueIDsJSON: "[]", AffectedAssetIDsJSON: "[]",
			Summary: "critical tại x.test/easy #" + string(rune('0'+i)), Confidence: 0.9,
			VerificationPolicy: domain.VerificationPolicyStandard,
			VerificationRecordJSON: "{}", MetadataJSON: "{}", CreatedAt: *h.now, UpdatedAt: *h.now,
		}))
	}
	hints := h.eng.honeypotEndpointHints(h.ctx, run.ID)
	require.Contains(t, hints, "x.test/easy")
	require.Contains(t, hints, "honeypot")
}
