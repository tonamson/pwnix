package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
)

func TestBuildEngagementRollupAggregatesDedupesAndValidates(t *testing.T) {
	f := newFixture(t)
	run2 := "88888888-0000-0000-0000-000000000002"
	require.NoError(t, f.st.CreateRun(f.ctx, domain.Run{
		ID: run2, EngagementID: f.engID, Goal: "Second pass", Origin: domain.OriginSupervisor,
		Status: domain.RunCompleted, CreatedAt: f.now.Add(time.Hour), StartedAt: f.now.Add(time.Hour), EndedAt: f.now.Add(2 * time.Hour),
	}))
	require.NoError(t, f.st.CreateNode(f.ctx, domain.Node{
		ID: "node2-plan", RunID: run2, Type: domain.NodePlan, Status: domain.NodeDone,
		Title: "Plan pass 2", InputJSON: "{}", OutputJSON: "{}", CreatedAt: f.now.Add(time.Hour), UpdatedAt: f.now.Add(time.Hour),
	}))

	m1, err := BuildRunReport(f.ctx, f.deps, f.runID)
	require.NoError(t, err)
	require.Len(t, m1.VerifiedFindings, 1)
	sharedTitle := m1.VerifiedFindings[0].Title
	sharedContent := mustJSON(map[string]any{
		"title": sharedTitle, "severity": "high", "evidence": "reproduced again",
		"impact": "same admin access", "remediation": "fix auth", "confidence": "high",
		"cve_id": "CVE-2021-41773",
	})
	sharedID := "aaaaaaaa-0000-0000-0000-000000000101"
	uniqueContent := mustJSON(map[string]any{
		"title": "Unique RCE on worker", "severity": "critical", "evidence": "command output",
		"impact": "code execution", "remediation": "patch worker", "confidence": "high",
	})
	uniqueID := "aaaaaaaa-0000-0000-0000-000000000102"
	for _, it := range []domain.CaseItem{
		{
			ID: sharedID, RunID: run2, Kind: domain.CaseFinding, Trust: domain.CaseTrustDerived,
			Status: domain.CaseStatusVerified, Title: sharedTitle, ContentJSON: sharedContent,
			ProvenanceAgent: "verifier", ProvenanceNode: "node2-plan", ProvenanceSource: "agent_report",
			ArtifactRefsJSON: "[]", CreatedAt: f.now.Add(110 * time.Second), UpdatedAt: f.now,
		},
		{
			ID: uniqueID, RunID: run2, Kind: domain.CaseFinding, Trust: domain.CaseTrustDerived,
			Status: domain.CaseStatusVerified, Title: "Unique RCE on worker", ContentJSON: uniqueContent,
			ProvenanceAgent: "verifier", ProvenanceNode: "node2-plan", ProvenanceSource: "agent_report",
			ArtifactRefsJSON: "[]", CreatedAt: f.now.Add(120 * time.Second), UpdatedAt: f.now,
		},
	} {
		require.NoError(t, f.st.CreateCaseItem(f.ctx, it))
	}
	inv2 := "cccccccc-0000-0000-0000-000000000201"
	require.NoError(t, f.st.CreateToolInvocation(f.ctx, domain.ToolInvocation{
		ID: inv2, RunID: run2, NodeID: "node2-plan", ToolName: "http_fetch",
		Status: domain.InvocationDone, ExitCode: 0, DurationMS: 40,
		CreatedAt: f.now.Add(130 * time.Second), UpdatedAt: f.now.Add(131 * time.Second),
	}))
	r2 := run2
	ev2, err := f.st.AppendEvent(f.ctx, domain.Event{
		RunID: &r2, Ts: f.now.Add(140 * time.Second), Kind: "persistence.service_created",
		ActorType: domain.EventActorTool, ActorID: "exploit", NodeID: "node2-plan",
		PayloadJSON: `{"summary":"created cron job","attack_technique":"T1053.003","cleanup":"removed","detection_guidance":"monitor cron"}`,
	})
	require.NoError(t, err)

	r, err := BuildEngagementRollup(f.ctx, f.deps, f.engID)
	require.NoError(t, err)
	require.Equal(t, ModelVersion, r.Version)
	require.Equal(t, f.now, r.GeneratedAt)
	require.Equal(t, f.engID, r.EngagementID)
	require.Equal(t, "Acme External Test", r.Scope.EngagementName)
	require.Len(t, r.Runs, 2)
	require.Equal(t, f.runID, r.Runs[0].RunID)
	require.Equal(t, run2, r.Runs[1].RunID)
	require.Equal(t, 1, r.Runs[0].VerifiedFindings)
	require.Equal(t, 2, r.Runs[1].VerifiedFindings)

	// Verified findings: shared finding deduped across runs, unique retained.
	require.Len(t, r.VerifiedFindings, 2)
	var shared, unique *Finding
	for i := range r.VerifiedFindings {
		if r.VerifiedFindings[i].Title == sharedTitle {
			shared = &r.VerifiedFindings[i]
		}
		if r.VerifiedFindings[i].Title == "Unique RCE on worker" {
			unique = &r.VerifiedFindings[i]
		}
	}
	require.NotNil(t, shared)
	require.NotNil(t, unique)
	require.Equal(t, f.runID, shared.RunID)
	require.Contains(t, shared.RelatedRunIDs, run2)
	require.Equal(t, "verifier", shared.ProvenanceAgent)
	require.Equal(t, run2, unique.RunID)
	// Unverified/rejected from run1 are preserved but separate.
	require.Len(t, r.UnverifiedFindings, 1)
	require.Len(t, r.RejectedFindings, 1)
	require.Len(t, r.ImpactRemediation, 2)
	require.Len(t, r.VerifiedFindings[1].CVERefs, 0)

	// Exploits: all runs' executed invocations with RunID provenance.
	require.Len(t, r.Exploits, 4)
	sawRun2Inv := false
	for _, a := range r.Exploits {
		if a.InvocationID == inv2 {
			sawRun2Inv = true
			require.Equal(t, run2, a.RunID)
		}
	}
	require.True(t, sawRun2Inv)

	// Persistence aggregated: run2 marker only, flag false.
	require.False(t, r.PersistenceNotPerformed)
	require.Len(t, r.PersistenceTimeline, 1)
	require.Equal(t, ev2.Seq, r.PersistenceTimeline[0].EventSeq)
	require.Equal(t, run2, r.PersistenceTimeline[0].RunID)
	require.Equal(t, []string{"T1053.003"}, r.PersistenceTimeline[0].ATTACKTechniques)
	require.Equal(t, "monitor cron", r.PersistenceTimeline[0].DetectionGuidance)

	// Appendix citations deduped (shared KB source/POC once).
	citIDs := map[string]int{}
	for _, c := range r.Appendix.References {
		citIDs[c.ID]++
	}
	for id, n := range citIDs {
		require.Equal(t, 1, n, "duplicate citation %s", id)
	}
	require.Equal(t, 1, citIDs["kb:CVE-2021-41773:src-nvd"])
	// Graph includes nodes from both runs with unique IDs.
	require.GreaterOrEqual(t, len(r.Graph.Nodes), 5)
	nodeIDs := map[string]bool{}
	for _, n := range r.Graph.Nodes {
		require.False(t, nodeIDs[n.ID])
		nodeIDs[n.ID] = true
	}

	// Ledger validation + deterministic rebuild.
	l, err := BuildEngagementLedger(f.ctx, f.st, f.engID)
	require.NoError(t, err)
	require.Empty(t, ValidateRollup(r, *l))
	r2nd, err := BuildEngagementRollup(f.ctx, f.deps, f.engID)
	require.NoError(t, err)
	b1, _ := json.Marshal(r)
	b2, _ := json.Marshal(r2nd)
	require.Equal(t, string(b1), string(b2))

	// Rollup markdown renders both languages with all mandatory headings.
	for _, lang := range []string{"en", "vi"} {
		md, err := RenderRollupMarkdown(r, lang)
		require.NoError(t, err)
		require.Equal(t, SectionHeadings(lang), headingOrder(md))
		require.Contains(t, md, "Unique RCE on worker")
		require.Contains(t, md, run2)
		require.NotContains(t, md, "<script>")
		require.Contains(t, md, "T1053.003")
		require.Contains(t, strings.ToLower(md), "poc_runner")
	}
	_, err = RenderRollupMarkdown(nil, "en")
	require.Error(t, err)
	_, err = RenderRollupMarkdown(r, "fr")
	require.Error(t, err)
}

func TestBuildEngagementRollupEmptyEngagement(t *testing.T) {
	f := newFixture(t)
	engID := "77777777-0000-0000-0000-000000000002"
	require.NoError(t, f.st.CreateEngagement(f.ctx, domain.Engagement{
		ID: engID, Name: "Empty Engagement", Client: "Empty Co", ContractRef: "CTR-EMPTY",
		AuthorizedBy: "Operator", Status: domain.EngagementActive,
		ValidFrom: f.now.Add(-time.Hour), ValidTo: f.now.Add(time.Hour),
		CreatedAt: f.now, UpdatedAt: f.now,
	}))
	r, err := BuildEngagementRollup(f.ctx, f.deps, engID)
	require.NoError(t, err)
	require.Equal(t, engID, r.EngagementID)
	require.NotNil(t, r.Runs)
	require.Empty(t, r.Runs)
	require.NotNil(t, r.VerifiedFindings)
	require.Empty(t, r.VerifiedFindings)
	require.NotNil(t, r.UnverifiedFindings)
	require.NotNil(t, r.RejectedFindings)
	require.NotNil(t, r.Exploits)
	require.NotNil(t, r.PersistenceTimeline)
	require.NotNil(t, r.Appendix.Artifacts)
	require.NotNil(t, r.Appendix.PoCs)
	require.NotNil(t, r.Appendix.References)
	require.True(t, r.PersistenceNotPerformed)
	require.Contains(t, r.Graph.Mermaid, "flowchart TD")

	l, err := BuildEngagementLedger(f.ctx, f.st, engID)
	require.NoError(t, err)
	require.Empty(t, ValidateRollup(r, *l))

	for _, lang := range []string{"en", "vi"} {
		md, err := RenderRollupMarkdown(r, lang)
		require.NoError(t, err)
		require.Equal(t, SectionHeadings(lang), headingOrder(md))
		require.Contains(t, md, "not performed")
	}
	_, err = BuildEngagementRollup(f.ctx, f.deps, "missing-engagement")
	require.Error(t, err)
}
