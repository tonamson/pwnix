package report

import (
	"encoding/json"
	"fmt"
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

func TestRollupDedupeSymmetricAndDeterministic(t *testing.T) {
	mkFinding := func(runID, id, title, asset, severity string, cves []string, artifact string) Finding {
		f := Finding{
			ID: id, RunID: runID, Title: title, Severity: severity, AffectedAsset: asset,
			Summary: "finding summary " + id, VerificationStatus: "verified",
		}
		for _, cve := range cves {
			f.CVERefs = append(f.CVERefs, Citation{ID: "cve:" + cve, Kind: "cve", Title: cve, CVEID: cve, Trust: "untrusted"})
		}
		if artifact != "" {
			f.Evidence = []EvidenceRef{{Kind: "artifact", ID: artifact, ArtifactID: artifact}}
		}
		return f
	}
	model := func(runID string, findings ...Finding) *Model {
		for i := range findings {
			findings[i].RunID = runID
		}
		return &Model{RunID: runID, VerifiedFindings: findings}
	}
	all := func(get func(*Model) []Finding) func([]*Model) []Finding {
		return func(models []*Model) []Finding {
			return mergeFindings(models, "verified findings", get, nil)
		}
	}
	getVerified := func(m *Model) []Finding { return m.VerifiedFindings }

	t.Run("distinct generic-title findings remain", func(t *testing.T) {
		models := []*Model{
			model("run-1", mkFinding("run-1", "id-1", "Finding", "a.test", "low", nil, "")),
			model("run-2", mkFinding("run-2", "id-2", "", "b.test", "low", nil, "")),
			model("run-3", mkFinding("run-3", "id-3", "Finding", "a.test", "low", nil, "")),
		}
		out := all(getVerified)(models)
		require.Len(t, out, 3)
	})

	t.Run("same cve merges without artifacts", func(t *testing.T) {
		models := []*Model{
			model("run-1", mkFinding("run-1", "id-1", "First view", "a.test", "high", []string{"CVE-2021-41773"}, "")),
			model("run-2", mkFinding("run-2", "id-2", "Second view", "b.test", "high", []string{"CVE-2021-41773"}, "")),
		}
		out := all(getVerified)(models)
		require.Len(t, out, 1)
		require.Equal(t, "run-1", out[0].RunID)
		// No evidence or PoC from run-2 was copied, so run-2 must not be
		// recorded as a related contributor.
		require.Empty(t, out[0].RelatedRunIDs)
	})

	t.Run("shared artifact unrelated findings do not merge", func(t *testing.T) {
		models := []*Model{
			model("run-1", mkFinding("run-1", "id-1", "Reflected XSS", "a.test", "high", nil, "art-1")),
			model("run-2", mkFinding("run-2", "id-2", "Open S3 bucket", "b.test", "high", nil, "art-1")),
		}
		out := all(getVerified)(models)
		require.Len(t, out, 2)
	})

	t.Run("same title and same asset merges", func(t *testing.T) {
		models := []*Model{
			model("run-1", mkFinding("run-1", "id-1", "Admin  Bypass", "https://app.example.test/", "high", nil, "")),
			model("run-2", mkFinding("run-2", "id-2", "admin bypass", "https://app.example.test", "high", nil, "")),
		}
		out := all(getVerified)(models)
		require.Len(t, out, 1)
	})

	t.Run("same title different assets do not merge", func(t *testing.T) {
		models := []*Model{
			model("run-1", mkFinding("run-1", "id-1", "Admin Bypass", "a.test", "high", nil, "")),
			model("run-2", mkFinding("run-2", "id-2", "Admin Bypass", "b.test", "high", nil, "")),
		}
		out := all(getVerified)(models)
		require.Len(t, out, 2)
	})

	t.Run("artifact plus same asset merges", func(t *testing.T) {
		models := []*Model{
			model("run-1", mkFinding("run-1", "id-1", "First wording", "a.test", "high", nil, "art-1")),
			model("run-2", mkFinding("run-2", "id-2", "Other wording", "a.test", "high", nil, "art-1")),
		}
		out := all(getVerified)(models)
		require.Len(t, out, 1)
	})

	t.Run("missing severity and asset merged", func(t *testing.T) {
		models := []*Model{
			model("run-1", mkFinding("run-1", "id-1", "First view", "", "unknown", []string{"CVE-2021-41773"}, "")),
			model("run-2", mkFinding("run-2", "id-2", "Second view", "https://app.example.test/admin", "high", []string{"CVE-2021-41773"}, "")),
		}
		out := all(getVerified)(models)
		require.Len(t, out, 1)
		require.Equal(t, "high", out[0].Severity)
		require.Equal(t, "https://app.example.test/admin", out[0].AffectedAsset)
	})

	t.Run("order independent and shuffled inputs", func(t *testing.T) {
		f1 := mkFinding("run-b", "id-b1", "Shared CVE", "b.test", "high", []string{"CVE-2022-0001"}, "")
		f2 := mkFinding("run-b", "id-b2", "Distinct finding", "b.test", "low", nil, "")
		f3 := mkFinding("run-a", "id-a1", "Shared CVE other view", "a.test", "high", []string{"CVE-2022-0001"}, "")
		f4 := mkFinding("run-a", "id-a2", "Distinct finding two", "a.test", "medium", nil, "")
		m1 := &Model{RunID: "run-b", VerifiedFindings: []Finding{f1, f2}}
		m2 := &Model{RunID: "run-a", VerifiedFindings: []Finding{f3, f4}}
		out1 := mergeFindings([]*Model{m1, m2}, "verified findings", getVerified, nil)
		// Reverse model order and shuffle findings inside each model.
		shuf1 := f2
		m1s := &Model{RunID: "run-b", VerifiedFindings: []Finding{shuf1, f1}}
		m2s := &Model{RunID: "run-a", VerifiedFindings: []Finding{f4, f3}}
		out2 := mergeFindings([]*Model{m2s, m1s}, "verified findings", getVerified, nil)
		b1, err := json.Marshal(out1)
		require.NoError(t, err)
		b2, err := json.Marshal(out2)
		require.NoError(t, err)
		require.Equal(t, string(b1), string(b2))
		require.Len(t, out1, 3)
	})

	t.Run("truncation warns", func(t *testing.T) {
		findings := make([]Finding, 0, MaxFindingsPerBucket+5)
		for i := 0; i < MaxFindingsPerBucket+5; i++ {
			findings = append(findings, mkFinding("run-1", fmt.Sprintf("id-%03d", i), fmt.Sprintf("Unique title %03d", i), fmt.Sprintf("host%03d.test", i), "low", nil, ""))
		}
		m := &Model{RunID: "run-1", VerifiedFindings: findings}
		var warnings []string
		warn := func(msg string) { warnings = append(warnings, msg) }
		out := mergeFindings([]*Model{m}, "verified findings", getVerified, warn)
		require.Len(t, out, MaxFindingsPerBucket)
		require.Contains(t, strings.Join(warnings, "\n"), "verified findings truncated at 50")
	})
}

func TestValidateRollupRejectsTampering(t *testing.T) {
	f := newFixture(t)
	r, err := BuildEngagementRollup(f.ctx, f.deps, f.engID)
	require.NoError(t, err)
	l, err := BuildEngagementLedger(f.ctx, f.st, f.engID)
	require.NoError(t, err)
	require.Empty(t, ValidateRollup(r, *l))
	require.NotEmpty(t, r.VerifiedFindings)
	require.NotEmpty(t, r.Appendix.References)
	require.NotEmpty(t, r.Appendix.PoCs)
	require.NotEmpty(t, r.Graph.Nodes)
	require.NotEmpty(t, r.Graph.Edges)
	require.NotEmpty(t, r.Exploits)

	cloneRollup := func() *EngagementRollup {
		b, err := json.Marshal(r)
		require.NoError(t, err)
		var out EngagementRollup
		require.NoError(t, json.Unmarshal(b, &out))
		return &out
	}
	findRef := func(rr *EngagementRollup, id string) *Citation {
		for i := range rr.Appendix.References {
			if rr.Appendix.References[i].ID == id {
				return &rr.Appendix.References[i]
			}
		}
		return nil
	}
	tests := []struct {
		name   string
		mutate func(rr *EngagementRollup)
	}{
		{"fabricated run ref", func(rr *EngagementRollup) {
			rr.Runs = append(rr.Runs, RollupRunRef{
				RunID: "99999999-0000-0000-0000-000000000000", Goal: "fake", Status: "completed",
				GeneratedAt: r.GeneratedAt,
			})
		}},
		{"replace run id", func(rr *EngagementRollup) { rr.Runs[0].RunID = "99999999-0000-0000-0000-000000000000" }},
		{"missing stored run", func(rr *EngagementRollup) { rr.Runs = nil }},
		{"tamper run goal", func(rr *EngagementRollup) { rr.Runs[0].Goal = "rewritten goal" }},
		{"tamper run status", func(rr *EngagementRollup) { rr.Runs[0].Status = "failed" }},
		{"tamper run verified count", func(rr *EngagementRollup) { rr.Runs[0].VerifiedFindings = 0 }},
		{"tamper run unverified count", func(rr *EngagementRollup) { rr.Runs[0].UnverifiedFindings = 9 }},
		{"tamper run exploit count", func(rr *EngagementRollup) { rr.Runs[0].Exploits = 0 }},
		{"negative run count", func(rr *EngagementRollup) { rr.Runs[0].PersistenceEvents = -1 }},
		{"fabricated related run id", func(rr *EngagementRollup) {
			rr.VerifiedFindings[0].RelatedRunIDs = append(rr.VerifiedFindings[0].RelatedRunIDs, "99999999-0000-0000-0000-000000000000")
		}},
		{"fabricated finding run id", func(rr *EngagementRollup) {
			rr.VerifiedFindings[0].RunID = "99999999-0000-0000-0000-000000000000"
		}},
		{"verified findings cap", func(rr *EngagementRollup) {
			for len(rr.VerifiedFindings) <= MaxFindingsPerBucket {
				rr.VerifiedFindings = append(rr.VerifiedFindings, rr.VerifiedFindings[0])
			}
		}},
		{"exploits cap", func(rr *EngagementRollup) {
			for len(rr.Exploits) <= MaxActionRecords {
				rr.Exploits = append(rr.Exploits, rr.Exploits[0])
			}
		}},
		{"tamper graph node title", func(rr *EngagementRollup) {
			for i := range rr.Graph.Nodes {
				if rr.Graph.Nodes[i].Title != "" {
					rr.Graph.Nodes[i].Title = "Tampered title"
					return
				}
			}
		}},
		{"tamper graph node role", func(rr *EngagementRollup) {
			for i := range rr.Graph.Nodes {
				if rr.Graph.Nodes[i].AgentRole != "" {
					rr.Graph.Nodes[i].AgentRole = "tampered"
					return
				}
			}
		}},
		{"fabricated graph node", func(rr *EngagementRollup) {
			rr.Graph.Nodes = append(rr.Graph.Nodes, GraphNode{ID: "run_x_node_fake", Type: "agent", AgentRole: "recon", Status: "done", Title: "Fake"})
			rr.Graph.Mermaid = RenderGraphMMD(rr.Graph)
		}},
		{"tamper graph edge kind", func(rr *EngagementRollup) {
			rr.Graph.Edges[0].Kind = "depends_on"
			rr.Graph.Mermaid = RenderGraphMMD(rr.Graph)
		}},
		{"tamper graph mermaid directive", func(rr *EngagementRollup) {
			rr.Graph.Mermaid += "\n  click n_node_fake \"javascript:alert(1)\"\n"
		}},
		{"tamper appendix artifact size", func(rr *EngagementRollup) {
			rr.Appendix.Artifacts[0].Size++
		}},
		{"tamper appendix artifact sha256", func(rr *EngagementRollup) {
			rr.Appendix.Artifacts[0].SHA256 = strings.Repeat("0", 64)
		}},
		{"flip citation trust", func(rr *EngagementRollup) {
			findRef(rr, "kb:CVE-2021-41773:src-nvd").Trust = "verified"
		}},
		{"tamper citation sha256", func(rr *EngagementRollup) {
			findRef(rr, "kb:CVE-2021-41773:src-nvd").SHA256 = strings.Repeat("c", 64)
		}},
		{"tamper citation title", func(rr *EngagementRollup) {
			findRef(rr, "kb:CVE-2021-41773:src-nvd").Title = "Tampered title"
		}},
		{"flip poc trust", func(rr *EngagementRollup) {
			rr.Appendix.PoCs[0].Trust = "trusted"
		}},
		{"tamper poc title", func(rr *EngagementRollup) {
			rr.Appendix.PoCs[0].Title = "Tampered PoC title"
		}},
		{"tamper scope client", func(rr *EngagementRollup) { rr.Scope.Client = "Other Corp" }},
		{"tamper scope rule", func(rr *EngagementRollup) { rr.Scope.ScopeRules[0].Value = "evil.example.test" }},
		{"tamper policy", func(rr *EngagementRollup) { rr.Scope.PolicySummary.MaxRatePerMin = 999 }},
		{"too many warnings", func(rr *EngagementRollup) {
			for i := 0; i < 55; i++ {
				rr.Warnings = append(rr.Warnings, fmt.Sprintf("warning %d", i))
			}
		}},
		{"oversized warning", func(rr *EngagementRollup) { rr.Warnings = []string{strings.Repeat("w", 301)} }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rr := cloneRollup()
			tc.mutate(rr)
			require.NotEmpty(t, ValidateRollup(rr, *l), "expected rejection for %s", tc.name)
		})
	}
}

func TestValidateRollupMarkdownStructureAndGrounding(t *testing.T) {
	f := newFixture(t)
	r, err := BuildEngagementRollup(f.ctx, f.deps, f.engID)
	require.NoError(t, err)
	l, err := BuildEngagementLedger(f.ctx, f.st, f.engID)
	require.NoError(t, err)
	for _, lang := range []string{"en", "vi"} {
		md, err := RenderRollupMarkdown(r, lang)
		require.NoError(t, err)
		require.Empty(t, ValidateRollupMarkdown(md, r, lang, *l))
		require.Empty(t, ValidateRollupMarkdown(md, r, lang))
	}
	md, err := RenderRollupMarkdown(r, "en")
	require.NoError(t, err)
	require.NotEmpty(t, ValidateRollupMarkdown(md, nil, "en", *l))
	require.NotEmpty(t, ValidateRollupMarkdown("", r, "en", *l))
	require.NotEmpty(t, ValidateRollupMarkdown(md, r, "fr", *l))
	runIDCode := mdCode(r.Runs[0].RunID)
	const grounded = "https://nvd.nist.gov/vuln/detail/CVE-2021-41773"
	for _, addition := range []string{
		"\nSee [NVD](" + grounded + " \"NVD entry\").\n",
		"\nSee <" + grounded + ">.\n",
		"\nPlain comparison a < b.\n",
		"\nInert inline code: `[x](javascript:alert(1)) <script> [y]: javascript:alert(1)`\n",
	} {
		require.Empty(t, ValidateRollupMarkdown(md+addition, r, "en", *l), "addition=%q", addition)
	}

	tests := []struct {
		name   string
		mutate func(s string) string
	}{
		{"missing heading", func(s string) string { return strings.Replace(s, "## Appendix\n", "", 1) }},
		{"missing not performed", func(s string) string { return strings.ReplaceAll(s, "not performed", "none") }},
		{"unverified finding in main findings", func(s string) string {
			return strings.Replace(s, "## Findings\n", "## Findings\n\n- Case Item ID: `"+fxUnverifiedID+"`\n", 1)
		}},
		{"unknown uuid", func(s string) string { return s + "\nsee 99999999-0000-0000-0000-000000000000\n" }},
		{"ungrounded url", func(s string) string { return s + "\n[x](https://evil.example/x)\n" }},
		{"javascript link", func(s string) string { return s + "\n[x](javascript:alert(1))\n" }},
		{"angle javascript autolink", func(s string) string { return s + "\n<javascript:alert(1)>\n" }},
		{"angle surl ungrounded https", func(s string) string { return s + "\n<https://evil.example/path>\n" }},
		{"angle autolink paren wrapper", func(s string) string { return s + "\n<(https://evil.example/path)>\n" }},
		{"angle autolink star wrapper", func(s string) string { return s + "\n<*https://evil.example*>\n" }},
		{"angle autolink tilde wrapper", func(s string) string { return s + "\n<~https://evil.example~>\n" }},
		{"angle autolink star wrapper grounded url", func(s string) string {
			return s + "\n<*" + grounded + "*>\n"
		}},
		{"reference definition javascript", func(s string) string { return s + "\n[x][y]\n[y]: javascript:alert(1)\n" }},
		{"reference usage missing definition", func(s string) string { return s + "\n[x][missing]\n" }},
		{"escaped bracket reference definition", func(s string) string { return s + "\n[foo\\]]: javascript:alert(1)\n[foo\\]]\n" }},
		{"blockquote reference definition", func(s string) string { return s + "\n> [foo]: javascript:alert(1)\n" }},
		{"multiline reference definition", func(s string) string { return s + "\n[foo\nbar]: javascript:alert(1)\n" }},
		{"collapsed reference usage", func(s string) string { return s + "\n[foo][]\n" }},
		{"inline link malformed title", func(s string) string { return s + "\n[NVD](" + grounded + " \"unclosed)\n" }},
		{"raw html", func(s string) string { return s + "\n<script>alert(1)</script>\n" }},
		{"unterminated script tag", func(s string) string { return s + "\n<script src=x\n" }},
		{"multiline html comment", func(s string) string { return s + "\n<!--\nx\n-->\n" }},
		{"cross block backtick heading bypass", func(s string) string {
			return s + "\n# `x\n[x](javascript:alert(1))`\n"
		}},
		{"cross block backtick list bypass", func(s string) string {
			return s + "\n- `x\n- [x](https://evil.example/x)`\n"
		}},
		{"bare https url in prose", func(s string) string { return s + "\nVisit https://evil.example/x now.\n" }},
		{"bare www url in prose", func(s string) string { return s + "\nVisit www.evil.example now.\n" }},
		{"missing mermaid", func(s string) string { return strings.Replace(s, "```mermaid", "```text", 1) }},
		{"tampered mermaid click directive", func(s string) string {
			return strings.Replace(s, "flowchart TD", "flowchart TD\n  click n_node_fake \"javascript:alert(1)\"", 1)
		}},
		{"extra fenced code block", func(s string) string { return s + "\n```text\ninert\n```\n" }},
		{"tampered run id in table", func(s string) string {
			return strings.Replace(s, runIDCode, mdCode("fake-run-id"), 1)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			bad := tc.mutate(md)
			require.NotEmpty(t, ValidateRollupMarkdown(bad, r, "en", *l), "expected rejection for %s", tc.name)
		})
	}
}

func TestValidateRollupFindingRunOwnership(t *testing.T) {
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
	run2FindingID := "aaaaaaaa-0000-0000-0000-000000000102"
	require.NoError(t, f.st.CreateCaseItem(f.ctx, domain.CaseItem{
		ID: run2FindingID, RunID: run2, Kind: domain.CaseFinding, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusVerified, Title: "Unique RCE on worker",
		ContentJSON: mustJSON(map[string]any{
			"title": "Unique RCE on worker", "severity": "critical", "evidence": "command output",
			"impact": "code execution", "remediation": "patch worker", "confidence": "high",
		}),
		ProvenanceAgent: "verifier", ProvenanceNode: "node2-plan", ProvenanceSource: "agent_report",
		ArtifactRefsJSON: "[]", CreatedAt: f.now.Add(110 * time.Second), UpdatedAt: f.now,
	}))
	r, err := BuildEngagementRollup(f.ctx, f.deps, f.engID)
	require.NoError(t, err)
	l, err := BuildEngagementLedger(f.ctx, f.st, f.engID)
	require.NoError(t, err)
	require.Empty(t, ValidateRollup(r, *l))

	cloneRollup := func() *EngagementRollup {
		b, err := json.Marshal(r)
		require.NoError(t, err)
		var out EngagementRollup
		require.NoError(t, json.Unmarshal(b, &out))
		return &out
	}
	findFinding := func(rr *EngagementRollup, id string) *Finding {
		for i := range rr.VerifiedFindings {
			if rr.VerifiedFindings[i].ID == id {
				return &rr.VerifiedFindings[i]
			}
		}
		return nil
	}
	tests := []struct {
		name   string
		mutate func(rr *EngagementRollup)
	}{
		{"relabel run2 finding to run1", func(rr *EngagementRollup) {
			findFinding(rr, run2FindingID).RunID = f.runID
		}},
		{"relabel run1 finding to run2", func(rr *EngagementRollup) {
			findFinding(rr, fxVerifiedID).RunID = run2
		}},
		{"forged related run without contribution", func(rr *EngagementRollup) {
			fnd := findFinding(rr, run2FindingID)
			fnd.RelatedRunIDs = append(fnd.RelatedRunIDs, f.runID)
		}},
		{"cross-run artifact evidence without related run", func(rr *EngagementRollup) {
			fnd := findFinding(rr, run2FindingID)
			fnd.Evidence = append(fnd.Evidence, EvidenceRef{
				Kind: "artifact", ID: f.proofArt.ID, ArtifactID: f.proofArt.ID, Excerpt: "cross-run",
			})
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rr := cloneRollup()
			tc.mutate(rr)
			require.NotEmpty(t, ValidateRollup(rr, *l))
		})
	}
	// A merged finding may span runs when the related run contributes evidence.
	rr := cloneRollup()
	fnd := findFinding(rr, run2FindingID)
	fnd.Evidence = append(fnd.Evidence, EvidenceRef{
		Kind: "artifact", ID: f.proofArt.ID, ArtifactID: f.proofArt.ID, Excerpt: "merged evidence",
	})
	fnd.RelatedRunIDs = append(fnd.RelatedRunIDs, f.runID)
	require.Empty(t, ValidateRollup(rr, *l))
}

func TestRollupMergeEvidenceCapBuilderValidates(t *testing.T) {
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
	artIDs := make([]string, 0, MaxEvidencePerFinding)
	for i := 0; i < MaxEvidencePerFinding; i++ {
		art, err := f.art.Put(f.ctx, f.runID, fmt.Sprintf("tool:cap-%d", i), domain.ArtifactUntrusted, "text/plain", []byte(fmt.Sprintf("cap-evidence-%d", i)))
		require.NoError(t, err)
		artIDs = append(artIDs, art.ID)
	}
	content := mustJSON(map[string]any{
		"title": "Cap merge finding", "severity": "high", "evidence": "run1 capped evidence",
		"impact": "capped impact", "remediation": "capped remediation", "confidence": "high",
		"affected_asset": "cap.example.test",
		"artifact_ids":   artIDs,
	})
	run1ID := "aaaaaaaa-0000-0000-0000-000000000111"
	run2ID := "aaaaaaaa-0000-0000-0000-000000000211"
	require.NoError(t, f.st.CreateCaseItem(f.ctx, domain.CaseItem{
		ID: run1ID, RunID: f.runID, Kind: domain.CaseFinding, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusVerified, Title: "Cap merge finding", ContentJSON: content,
		ProvenanceAgent: "verifier", ProvenanceNode: "node-verify", ProvenanceSource: "agent_report",
		ArtifactRefsJSON: mustJSON(artIDs), CreatedAt: f.now.Add(200 * time.Second), UpdatedAt: f.now,
	}))
	run2Content := mustJSON(map[string]any{
		"title": "Cap merge finding", "severity": "high", "evidence": "run2 extra evidence",
		"impact": "capped impact", "remediation": "capped remediation", "confidence": "high",
		"affected_asset": "cap.example.test",
	})
	require.NoError(t, f.st.CreateCaseItem(f.ctx, domain.CaseItem{
		ID: run2ID, RunID: run2, Kind: domain.CaseFinding, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusVerified, Title: "Cap merge finding", ContentJSON: run2Content,
		ProvenanceAgent: "verifier", ProvenanceNode: "node2-plan", ProvenanceSource: "agent_report",
		ArtifactRefsJSON: "[]", CreatedAt: f.now.Add(210 * time.Second), UpdatedAt: f.now,
	}))

	r, err := BuildEngagementRollup(f.ctx, f.deps, f.engID)
	require.NoError(t, err)
	l, err := BuildEngagementLedger(f.ctx, f.st, f.engID)
	require.NoError(t, err)
	var merged *Finding
	for i := range r.VerifiedFindings {
		if r.VerifiedFindings[i].ID == run1ID {
			merged = &r.VerifiedFindings[i]
		}
	}
	require.NotNil(t, merged)
	require.NotContains(t, merged.RelatedRunIDs, run2)
	require.Empty(t, ValidateRollup(r, *l))
	for _, lang := range []string{"en", "vi"} {
		md, err := RenderRollupMarkdown(r, lang)
		require.NoError(t, err)
		require.Empty(t, ValidateRollupMarkdown(md, r, lang, *l))
	}
}

func TestRollupWarningsCapAlignsBuilderAndValidator(t *testing.T) {
	f := newFixture(t)
	for i := 0; i < 55; i++ {
		runID := fmt.Sprintf("99999999-0000-0000-0000-%012d", i+1)
		require.NoError(t, f.st.CreateRun(f.ctx, domain.Run{
			ID: runID, EngagementID: f.engID, Goal: "Warning run", Origin: domain.OriginSupervisor,
			Status: domain.RunCompleted, CreatedAt: f.now.Add(time.Duration(i+1) * time.Minute),
			StartedAt: f.now.Add(time.Duration(i+1) * time.Minute), EndedAt: f.now.Add(time.Duration(i+1) * time.Minute),
		}))
		require.NoError(t, f.st.CreateGraphSnapshot(f.ctx, domain.GraphSnapshot{
			ID: fmt.Sprintf("snap-warn-%d", i), RunID: runID, Seq: 1, Label: "bad",
			NodesJSON: "not-json", EdgesJSON: "[]", CreatedAt: f.now,
		}))
	}
	r, err := BuildEngagementRollup(f.ctx, f.deps, f.engID)
	require.NoError(t, err)
	require.Len(t, r.Warnings, MaxWarnings)
	require.Contains(t, strings.Join(r.Warnings, "\n"), "warnings truncated at 50")
	l, err := BuildEngagementLedger(f.ctx, f.st, f.engID)
	require.NoError(t, err)
	require.Empty(t, ValidateRollup(r, *l))
}

func TestRollupRunsCapAlignsBuilderAndValidator(t *testing.T) {
	f := newFixture(t)
	for i := 0; i < MaxRollupRuns; i++ {
		runID := fmt.Sprintf("99999999-0000-0000-0000-%012d", i+1)
		require.NoError(t, f.st.CreateRun(f.ctx, domain.Run{
			ID: runID, EngagementID: f.engID, Goal: "Bulk run", Origin: domain.OriginSupervisor,
			Status: domain.RunCompleted, CreatedAt: f.now.Add(time.Duration(i+1) * time.Second),
			StartedAt: f.now.Add(time.Duration(i+1) * time.Second), EndedAt: f.now.Add(time.Duration(i+1) * time.Second),
		}))
	}
	r, err := BuildEngagementRollup(f.ctx, f.deps, f.engID)
	require.NoError(t, err)
	require.Len(t, r.Runs, MaxRollupRuns)
	require.Contains(t, strings.Join(r.Warnings, "\n"), "runs truncated at 500")
	l, err := BuildEngagementLedger(f.ctx, f.st, f.engID)
	require.NoError(t, err)
	require.Greater(t, len(l.RunIDs), MaxRollupRuns)
	require.Empty(t, ValidateRollup(r, *l))
}
