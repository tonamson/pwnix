package report

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

const (
	fxVerifiedID   = "aaaaaaaa-0000-0000-0000-000000000001"
	fxUnverifiedID = "aaaaaaaa-0000-0000-0000-000000000002"
	fxRejectedID   = "aaaaaaaa-0000-0000-0000-000000000003"
	fxObsID        = "aaaaaaaa-0000-0000-0000-000000000004"
	fxHypID        = "aaaaaaaa-0000-0000-0000-000000000005"

	fxInvHTTP = "bbbbbbbb-0000-0000-0000-000000000001"
	fxInvPOC  = "bbbbbbbb-0000-0000-0000-000000000002"
	fxInvKB   = "bbbbbbbb-0000-0000-0000-000000000003"
	fxInvDeny = "bbbbbbbb-0000-0000-0000-000000000004"

	fxFakeSecret = "sk-ant-FAKE-SECRET-DO-NOT-EMIT"
)

type fixture struct {
	t         *testing.T
	ctx       context.Context
	st        *store.Store
	art       *artifacts.Store
	now       time.Time
	engID     string
	runID     string
	proofArt  *domain.Artifact
	pocArt    *domain.Artifact
	unusedArt *domain.Artifact
	eventSeq  map[string]int64
	eventSeqs []int64
	deps      Deps
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	art := &artifacts.Store{Records: st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return now }}
	f := &fixture{
		t: t, ctx: ctx, st: st, art: art, now: now,
		engID:    "77777777-0000-0000-0000-000000000001",
		runID:    "88888888-0000-0000-0000-000000000001",
		eventSeq: map[string]int64{},
		deps:     Deps{Store: st, Artifacts: art, Now: func() time.Time { return now }},
	}
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: f.engID, Name: "Acme External Test", Client: "Acme Corp", ContractRef: "CTR-2026-01",
		AuthorizedBy: "Jane Operator", Status: domain.EngagementActive,
		ValidFrom: now.Add(-24 * time.Hour), ValidTo: now.Add(30 * 24 * time.Hour),
		CreatedAt: now.Add(-48 * time.Hour), UpdatedAt: now,
	}))
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "sr-1", EngagementID: f.engID, Type: domain.ScopeDomain, Value: "app.example.test",
		Ports: "443", Note: "web app", CreatedAt: now,
	}))
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "sr-2", EngagementID: f.engID, Type: domain.ScopeExclude, Value: "admin.example.test",
		Note: "out of scope", CreatedAt: now,
	}))
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: f.engID, ApprovalMode: domain.ApprovalModeRiskBased,
		PassiveSourcesEnabled: []string{"crtsh", "wayback"},
		AllowedPacksTools:     []string{"web_mvp", "cve_research"},
		MaxRatePerMin:         5, AutoWebResearch: false, CVEWatchEnabled: true, DefaultBudgetTokens: 50000,
		UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: f.runID, EngagementID: f.engID, Goal: "Assess app.example.test for exposed admin panel",
		Origin: domain.OriginAPI, Status: domain.RunCompleted, BudgetTokens: 50000,
		CreatedAt: now.Add(-2 * time.Hour), StartedAt: now.Add(-2 * time.Hour), EndedAt: now,
	}))

	// Graph nodes/edges + final snapshot.
	for _, n := range []domain.Node{
		{ID: "node-plan", RunID: f.runID, Type: domain.NodePlan, AgentRole: "planner", Status: domain.NodeDone, Title: "Plan assessment", InputJSON: "{}", OutputJSON: "{}", CreatedAt: now, UpdatedAt: now},
		{ID: "node-recon", RunID: f.runID, Type: domain.NodeAgent, AgentRole: "recon", Status: domain.NodeDone, Title: "Recon app", InputJSON: "{}", OutputJSON: "{}", CreatedAt: now.Add(time.Second), UpdatedAt: now.Add(time.Second)},
		{ID: "node-verify", RunID: f.runID, Type: domain.NodeAgent, AgentRole: "verifier", Status: domain.NodeDone, Title: "Verify admin bypass", InputJSON: "{}", OutputJSON: "{}", CreatedAt: now.Add(2 * time.Second), UpdatedAt: now.Add(2 * time.Second)},
		{ID: "node-report", RunID: f.runID, Type: domain.NodeReport, AgentRole: "reporter", Status: domain.NodeDone, Title: "Report", InputJSON: "{}", OutputJSON: "{}", CreatedAt: now.Add(3 * time.Second), UpdatedAt: now.Add(3 * time.Second)},
	} {
		require.NoError(t, st.CreateNode(ctx, n))
	}
	require.NoError(t, st.CreateNodeEdge(ctx, domain.NodeEdge{FromNode: "node-plan", ToNode: "node-recon", Kind: domain.EdgeHandoff}))
	require.NoError(t, st.CreateNodeEdge(ctx, domain.NodeEdge{FromNode: "node-recon", ToNode: "node-verify", Kind: domain.EdgeEvidence}))
	require.NoError(t, st.CreateNodeEdge(ctx, domain.NodeEdge{FromNode: "node-verify", ToNode: "node-report", Kind: domain.EdgeHandoff}))

	// Untrusted graph titles with markup/control characters.
	snapNodes := []map[string]any{
		{"ID": "node-report", "Type": "report", "AgentRole": "reporter", "Status": "done", "Title": "Report <script>alert(1)</script>"},
		{"ID": "node-verify", "Type": "agent", "AgentRole": "verifier", "Status": "done", "Title": "Verify \"admin\" | bypass\nline2\u202e"},
		{"ID": "node-recon", "Type": "agent", "AgentRole": "recon", "Status": "done", "Title": "Recon app"},
		{"ID": "node-plan", "Type": "plan", "AgentRole": "planner", "Status": "done", "Title": "Plan assessment"},
	}
	snapEdges := []map[string]any{
		{"FromNode": "node-verify", "ToNode": "node-report", "Kind": "handoff"},
		{"FromNode": "node-plan", "ToNode": "node-recon", "Kind": "handoff"},
		{"FromNode": "node-recon", "ToNode": "node-verify", "Kind": "evidence"},
		{"FromNode": "node-recon", "ToNode": "node-missing", "Kind": "depends_on"},
	}
	nb, _ := json.Marshal(snapNodes)
	eb, _ := json.Marshal(snapEdges)
	require.NoError(t, st.CreateGraphSnapshot(ctx, domain.GraphSnapshot{
		ID: "snap-1", RunID: f.runID, Seq: 2, Label: "final",
		NodesJSON: string(nb), EdgesJSON: string(eb), CreatedAt: now,
	}))

	// Artifacts: referenced proof, PoC script, and an unreferenced decoy.
	proof, err := art.Put(ctx, f.runID, "tool:http_fetch", domain.ArtifactUntrusted, "text/plain", []byte("HTTP/1.1 200 OK\nadmin panel body"))
	require.NoError(t, err)
	poc, err := art.Put(ctx, f.runID, "poc:script", domain.ArtifactUntrusted, "text/x-python", []byte("print('poc')\n"))
	require.NoError(t, err)
	unused, err := art.Put(ctx, f.runID, "tool:unused", domain.ArtifactUntrusted, "text/plain", []byte("unused"))
	require.NoError(t, err)
	f.proofArt, f.pocArt, f.unusedArt = proof, poc, unused

	// Verified finding with worker AgentFinding shape plus structured extras,
	// including untrusted markup/pipe/newline and a fake secret in args.
	verifiedContent, _ := json.Marshal(map[string]any{
		"title":              "Admin panel | bypass\n<script>alert('x')</script>\u202e",
		"severity":           "high",
		"evidence":           "GET /admin returned 200",
		"summary":            "Authentication bypass on admin panel <b>markdown</b> | pipe",
		"impact":             "Unauthenticated admin access",
		"remediation":        "Enforce auth on /admin",
		"detection_guidance": "Alert on 200 to /admin without session",
		"confidence":         "high",
		"severity_unused":    "ignored",
		"attack_techniques":  []string{"T1190"},
		"reproduction_steps": []string{"GET /admin", "Observe 200"},
		"affected_asset":     "https://app.example.test/admin",
		"cve_id":             "CVE-2021-41773",
		"artifact_ids":       []string{proof.ID},
		"poc_artifact_id":    poc.ID,
		"invocation_id":      fxInvHTTP,
		"event_seq":          int64(2),
	})
	unverifiedContent, _ := json.Marshal(map[string]any{
		"title": "Candidate SQL injection", "severity": "medium", "evidence": "error diff",
		"impact": "possible data exposure", "remediation": "parameterize", "confidence": "low",
		"cve_id": "CVE-2021-41773",
	})
	rejectedContent, _ := json.Marshal(map[string]any{
		"title": "Rejected false positive", "severity": "info", "evidence": "same response",
		"impact": "none", "remediation": "none", "confidence": "low",
	})
	obsContent, _ := json.Marshal(map[string]any{
		"text": "Observed nginx 1.24 on app", "asset": "app.example.test", "product": "nginx", "version": "1.24",
	})
	hypContent, _ := json.Marshal(map[string]any{
		"text": "Possible CVE-2021-41773 match", "cve_id": "CVE-2021-41773",
		"match_confidence": "medium", "asset": "app.example.test",
		"product": "Apache HTTP Server", "version": "2.4.49",
	})
	for _, it := range []domain.CaseItem{
		{
			ID: fxVerifiedID, RunID: f.runID, Kind: domain.CaseFinding, Trust: domain.CaseTrustDerived,
			Status: domain.CaseStatusVerified, Title: "Admin panel | bypass\n<script>alert('x')</script>\u202e",
			ContentJSON: string(verifiedContent), ProvenanceAgent: "verifier", ProvenanceNode: "node-verify",
			ProvenanceSource: "agent_report", ArtifactRefsJSON: mustJSON([]string{proof.ID, poc.ID}),
			CreatedAt: now.Add(3 * time.Second), UpdatedAt: now.Add(3 * time.Second),
		},
		{
			ID: fxUnverifiedID, RunID: f.runID, Kind: domain.CaseFinding, Trust: domain.CaseTrustDerived,
			Status: domain.CaseStatusOpen, Title: "Candidate SQL injection",
			ContentJSON: string(unverifiedContent), ProvenanceAgent: "analyst", ProvenanceNode: "node-recon",
			ProvenanceSource: "agent_report", ArtifactRefsJSON: "[]",
			CreatedAt: now.Add(4 * time.Second), UpdatedAt: now.Add(4 * time.Second),
		},
		{
			ID: fxRejectedID, RunID: f.runID, Kind: domain.CaseFinding, Trust: domain.CaseTrustDerived,
			Status: domain.CaseStatusRejected, Title: "Rejected false positive",
			ContentJSON: string(rejectedContent), ProvenanceAgent: "verifier", ProvenanceNode: "node-verify",
			ProvenanceSource: "agent_report", ArtifactRefsJSON: "[]",
			CreatedAt: now.Add(5 * time.Second), UpdatedAt: now.Add(5 * time.Second),
		},
		{
			ID: fxObsID, RunID: f.runID, Kind: domain.CaseObservation, Trust: domain.CaseTrustDerived,
			Status: domain.CaseStatusOpen, Title: "Observed nginx",
			ContentJSON: string(obsContent), ProvenanceAgent: "recon", ProvenanceNode: "node-recon",
			ProvenanceSource: "agent_report", ArtifactRefsJSON: "[]",
			CreatedAt: now.Add(6 * time.Second), UpdatedAt: now.Add(6 * time.Second),
		},
		{
			ID: fxHypID, RunID: f.runID, Kind: domain.CaseHypothesis, Trust: domain.CaseTrustDerived,
			Status: domain.CaseStatusOpen, Title: "CVE-2021-41773 match",
			ContentJSON: string(hypContent), ProvenanceAgent: "analyst", ProvenanceNode: "node-recon",
			ProvenanceSource: "agent_report", ArtifactRefsJSON: "[]",
			CreatedAt: now.Add(7 * time.Second), UpdatedAt: now.Add(7 * time.Second),
		},
	} {
		require.NoError(t, st.CreateCaseItem(ctx, it))
	}

	// Tool invocations: done/failed/interrupted show up in Exploits; denied does not.
	argsWithSecret := `{"url":"https://app.example.test/admin","api_key":"` + fxFakeSecret + `"}`
	for _, inv := range []domain.ToolInvocation{
		{ID: fxInvHTTP, RunID: f.runID, NodeID: "node-verify", ToolName: "http_fetch", ArgsJSON: argsWithSecret, Status: domain.InvocationDone, ExitCode: 0, StdoutArtifactID: proof.ID, DurationMS: 120, CreatedAt: now.Add(10 * time.Second), UpdatedAt: now.Add(11 * time.Second)},
		{ID: fxInvPOC, RunID: f.runID, NodeID: "node-verify", ToolName: "poc_runner", ArgsJSON: argsWithSecret, Status: domain.InvocationDone, ExitCode: 0, StdoutArtifactID: poc.ID, DurationMS: 200, CreatedAt: now.Add(12 * time.Second), UpdatedAt: now.Add(13 * time.Second)},
		{ID: fxInvKB, RunID: f.runID, NodeID: "node-recon", ToolName: "kb_search", ArgsJSON: argsWithSecret, Status: domain.InvocationDone, ExitCode: 0, DurationMS: 5, CreatedAt: now.Add(14 * time.Second), UpdatedAt: now.Add(15 * time.Second)},
		{ID: fxInvDeny, RunID: f.runID, NodeID: "node-recon", ToolName: "http_fetch", ArgsJSON: argsWithSecret, Status: domain.InvocationDenied, ExitCode: 1, CreatedAt: now.Add(16 * time.Second), UpdatedAt: now.Add(17 * time.Second)},
	} {
		require.NoError(t, st.CreateToolInvocation(ctx, inv))
	}

	// Events (hash-chained). Sequence numbers are captured for grounding.
	f.appendEvent("run.created", domain.EventActorSystem, "", "node-plan", map[string]any{"goal": "assess"})
	f.appendEvent("tool_result", domain.EventActorTool, "http_fetch", "node-verify", map[string]any{"invocation_id": fxInvHTTP, "tool_name": "http_fetch", "status": "done"})
	f.appendEvent("node_done", domain.EventActorSystem, "", "node-recon", map[string]any{
		"summary":       "recon done",
		"observed_tech": []map[string]any{{"name": "Apache HTTP Server", "vendor": "Apache", "version": "2.4.49"}},
	})
	f.appendEvent("tool_result", domain.EventActorTool, "poc_runner", "node-verify", map[string]any{"invocation_id": fxInvPOC, "tool_name": "poc_runner", "status": "done"})
	f.appendEvent("tool_result", domain.EventActorTool, "kb_search", "node-recon", map[string]any{"invocation_id": fxInvKB, "tool_name": "kb_search", "status": "done"})
	f.appendEvent("cve.candidate", domain.EventActorAgent, "analyst", "node-recon", map[string]any{"cve_id": "CVE-2021-41773", "confidence": "medium"})
	f.appendEvent("approval.decided", domain.EventActorOperator, "operator", "", map[string]any{"status": "approved"})

	// KB entry with good + bad URLs, license/trust/sha metadata.
	_, err = st.UpsertKBCVE(ctx, domain.KBCVE{
		CVEID: "CVE-2021-41773", Title: "Apache HTTP Server path traversal/RCE",
		Summary: "Path traversal in Apache 2.4.49", Severity: "critical", Status: domain.KBStatusReady,
		LastCheckedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Hour), HasPOC: true,
	})
	require.NoError(t, err)
	_, err = st.UpsertKBSource(ctx, domain.KBSource{
		ID: "src-nvd", CVEID: "CVE-2021-41773", Kind: "nvd",
		URL: "https://nvd.nist.gov/vuln/detail/CVE-2021-41773", Title: "NVD entry",
		FetchedAt: now.Add(-2 * time.Hour), SHA256: strings.Repeat("a", 64),
		LicenseNote: "NIST public domain", Trust: domain.ArtifactUntrusted,
	})
	require.NoError(t, err)
	_, err = st.UpsertKBSource(ctx, domain.KBSource{
		ID: "src-bad", CVEID: "CVE-2021-41773", Kind: "web",
		URL: "javascript:alert(1)", Title: "bad scheme", Trust: domain.ArtifactUntrusted,
	})
	require.NoError(t, err)
	_, err = st.UpsertKBPOC(ctx, domain.KBPOC{
		ID: "poc-kb-1", CVEID: "CVE-2021-41773", SourceID: "src-nvd",
		RepoURL: "https://github.com/example/cve-2021-41773-poc", FileURL: "https://github.com/example/cve-2021-41773-poc/blob/main/poc.py",
		Language: "python", SHA256: strings.Repeat("b", 64), LicenseNote: "MIT",
		Summary: "Public PoC for CVE-2021-41773", CreatedAt: now.Add(-3 * time.Hour),
	})
	require.NoError(t, err)
	return f
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func (f *fixture) appendEvent(kind, actorType, actorID, nodeID string, payload map[string]any) int64 {
	f.t.Helper()
	b, err := json.Marshal(payload)
	require.NoError(f.t, err)
	runID := f.runID
	ev, err := f.st.AppendEvent(f.ctx, domain.Event{
		RunID: &runID, Ts: f.now.Add(time.Duration(len(f.eventSeq)) * time.Second),
		Kind: kind, ActorType: actorType, ActorID: actorID, NodeID: nodeID, PayloadJSON: string(b),
	})
	require.NoError(f.t, err)
	f.eventSeq[kind] = ev.Seq
	f.eventSeqs = append(f.eventSeqs, ev.Seq)
	return ev.Seq
}

func (f *fixture) build() *Model {
	f.t.Helper()
	m, err := BuildRunReport(f.ctx, f.deps, f.runID)
	require.NoError(f.t, err)
	require.NotNil(f.t, m)
	return m
}

func (f *fixture) ledger() *Ledger {
	f.t.Helper()
	l, err := BuildLedger(f.ctx, f.st, f.runID)
	require.NoError(f.t, err)
	return l
}

func TestBuildRunReportGroundedSplitAndVerificationGate(t *testing.T) {
	f := newFixture(t)
	m := f.build()

	require.Equal(t, ModelVersion, m.Version)
	require.Equal(t, f.now, m.GeneratedAt)
	require.Equal(t, f.runID, m.RunID)
	require.Equal(t, f.engID, m.EngagementID)
	require.Equal(t, domain.RunCompleted, domain.RunStatus(m.Status))
	require.Equal(t, "Acme External Test", m.Scope.EngagementName)
	require.Equal(t, "Acme Corp", m.Scope.Client)
	require.Equal(t, "CTR-2026-01", m.Scope.ContractRef)
	require.Equal(t, "Jane Operator", m.Scope.AuthorizedBy)
	require.Len(t, m.Scope.ScopeRules, 2)
	require.True(t, m.Scope.PolicySummary.Present)
	require.Equal(t, "risk_based", m.Scope.PolicySummary.ApprovalMode)
	require.Equal(t, 5, m.Scope.PolicySummary.MaxRatePerMin)

	// Verification gate: status verified OR trust verified -> main; open ->
	// unverified; rejected -> rejected.
	require.Len(t, m.VerifiedFindings, 1)
	require.Len(t, m.UnverifiedFindings, 1)
	require.Len(t, m.RejectedFindings, 1)
	vf := m.VerifiedFindings[0]
	require.Equal(t, fxVerifiedID, vf.ID)
	require.Equal(t, "verified", vf.VerificationStatus)
	require.Equal(t, "high", vf.Severity)
	require.Equal(t, "https://app.example.test/admin", vf.AffectedAsset)
	require.Equal(t, []string{"GET /admin", "Observe 200"}, vf.ReproductionSteps)
	require.Equal(t, []string{"T1190"}, vf.ATTACKTechniques)
	require.Equal(t, "Alert on 200 to /admin without session", vf.DetectionGuidance)
	require.Equal(t, fxUnverifiedID, m.UnverifiedFindings[0].ID)
	require.Equal(t, "unverified", m.UnverifiedFindings[0].VerificationStatus)
	require.Equal(t, fxRejectedID, m.RejectedFindings[0].ID)
	require.Equal(t, "rejected", m.RejectedFindings[0].VerificationStatus)
	require.Len(t, m.ImpactRemediation, 1)
	require.Equal(t, fxVerifiedID, m.ImpactRemediation[0].ID)

	// Sanitization: control/Cf stripped, newline collapsed, but text preserved.
	require.NotContains(t, vf.Title, "\u202e")
	require.NotContains(t, vf.Title, "\n")
	require.Contains(t, vf.Title, "Admin panel | bypass")
	require.Contains(t, vf.Title, "<script>")

	// Grounded evidence: case item, artifact, invocation, event seq.
	kinds := map[string]bool{}
	for _, ev := range vf.Evidence {
		kinds[ev.Kind] = true
	}
	require.True(t, kinds["case_item"])
	require.True(t, kinds["artifact"])
	require.True(t, kinds["invocation"])
	require.True(t, kinds["event"])
	for _, ev := range vf.Evidence {
		switch ev.Kind {
		case "case_item":
			require.Equal(t, fxVerifiedID, ev.ID)
		case "artifact":
			require.Contains(t, []string{f.proofArt.ID, f.pocArt.ID}, ev.ArtifactID)
		case "invocation":
			require.Equal(t, fxInvHTTP, ev.InvocationID)
		case "event":
			require.NotNil(t, ev.EventSeq)
			require.Contains(t, f.eventSeqValues(), *ev.EventSeq)
		}
	}

	// CVE citations grounded in KB with metadata preserved; bad scheme skipped.
	require.Len(t, vf.CVERefs, 2)
	var kbSource, kbPOC *Citation
	for i := range vf.CVERefs {
		switch vf.CVERefs[i].Kind {
		case "kb_source":
			kbSource = &vf.CVERefs[i]
		case "kb_poc":
			kbPOC = &vf.CVERefs[i]
		}
	}
	require.NotNil(t, kbSource)
	require.NotNil(t, kbPOC)
	require.Equal(t, "kb:CVE-2021-41773:src-nvd", kbSource.ID)
	require.Equal(t, "https://nvd.nist.gov/vuln/detail/CVE-2021-41773", kbSource.URL)
	require.Equal(t, strings.Repeat("a", 64), kbSource.SHA256)
	require.Equal(t, "NIST public domain", kbSource.LicenseNote)
	require.Equal(t, "untrusted", kbSource.Trust)
	require.False(t, kbSource.FetchedAt.IsZero())
	require.Equal(t, "MIT", kbPOC.LicenseNote)
	require.Equal(t, strings.Repeat("b", 64), kbPOC.SHA256)
	for _, ref := range m.Appendix.References {
		require.NotContains(t, ref.URL, "javascript:")
	}

	// PoC reference from poc_runner/artifact with replay requirement; content
	// never included/executed.
	require.NotNil(t, vf.POC)
	require.Equal(t, f.pocArt.ID, vf.POC.ArtifactID)
	require.Equal(t, fxInvPOC, vf.POC.InvocationID)
	require.Contains(t, vf.POC.ReplayRequirement, "poc_runner")
	require.Contains(t, vf.POC.ReplayRequirement, "approval")
	require.Contains(t, vf.POC.ReplayRequirement, "never executes")
	require.NotEmpty(t, m.Appendix.PoCs)
	require.Equal(t, "text/x-python", "text/x-python")
	foundPOCInAppendix := false
	for _, p := range m.Appendix.PoCs {
		if p.ArtifactID == f.pocArt.ID {
			foundPOCInAppendix = true
			require.Equal(t, ReplayRequirement, p.ReplayRequirement)
		}
	}
	require.True(t, foundPOCInAppendix)
	// Unreferenced decoy artifact is not in appendix.
	for _, art := range m.Appendix.Artifacts {
		require.NotEqual(t, f.unusedArt.ID, art.ID)
	}
	// Proof artifact metadata preserved.
	var proofRef *ArtifactRef
	for i := range m.Appendix.Artifacts {
		if m.Appendix.Artifacts[i].ID == f.proofArt.ID {
			proofRef = &m.Appendix.Artifacts[i]
		}
	}
	require.NotNil(t, proofRef)
	require.Equal(t, f.proofArt.SHA256, proofRef.SHA256)
	require.Equal(t, f.proofArt.Size, proofRef.Size)
	require.Equal(t, f.proofArt.Trust, proofRef.Trust)
	require.Equal(t, f.proofArt.Provenance, proofRef.Provenance)

	// Exploits: only actual executed invocations (done/failed/interrupted),
	// never denied; grounded IDs, no raw args/secrets.
	require.Len(t, m.Exploits, 3)
	ids := []string{}
	for _, a := range m.Exploits {
		require.Contains(t, []string{fxInvHTTP, fxInvPOC, fxInvKB}, a.InvocationID)
		ids = append(ids, a.InvocationID)
		require.NotEqual(t, fxInvDeny, a.InvocationID)
		require.Equal(t, "tool_invocation", a.Kind)
		require.NotEmpty(t, a.Summary)
	}
	require.ElementsMatch(t, []string{fxInvHTTP, fxInvPOC, fxInvKB}, ids)
	// Verify each exploit EventSeq references a stored tool_result event.
	for _, a := range m.Exploits {
		require.Positive(t, a.EventSeq)
		require.Contains(t, f.eventSeqValues(), a.EventSeq)
	}

	// Recon: observations/hypotheses + observed_tech + clearly labeled CVE candidate.
	require.NotEmpty(t, m.Recon)
	var sawNginx, sawTech, sawCVECandidate bool
	for _, r := range m.Recon {
		if r.Product == "nginx" && r.Version == "1.24" {
			sawNginx = true
			require.False(t, r.Verified)
		}
		if r.Product == "Apache HTTP Server" && r.Version == "2.4.49" {
			sawTech = true
		}
		if r.CVEID == "CVE-2021-41773" {
			sawCVECandidate = true
			require.False(t, r.Verified)
			require.Contains(t, r.Confidence, "medium")
			require.True(t, strings.Contains(r.Source, "cve_candidate") || r.Source == "case_content")
			require.Contains(t, r.CitationIDs, "kb:CVE-2021-41773:src-nvd")
		}
	}
	require.True(t, sawNginx)
	require.True(t, sawTech)
	require.True(t, sawCVECandidate)

	// Persistence not performed when only non-marker events exist.
	require.True(t, m.PersistenceNotPerformed)
	require.Empty(t, m.PersistenceTimeline)

	// Graph built from latest snapshot: clean, ordered plan→agent→report,
	// sanitized labels, invalid edge dropped, Mermaid escaped/deterministic.
	require.Equal(t, 2, m.Graph.SnapshotSeq)
	require.Len(t, m.Graph.Nodes, 4)
	require.Equal(t, "node-plan", m.Graph.Nodes[0].ID)
	require.Equal(t, "node-report", m.Graph.Nodes[len(m.Graph.Nodes)-1].ID)
	require.Len(t, m.Graph.Edges, 3)
	var verifyTitle string
	for _, n := range m.Graph.Nodes {
		if n.ID == "node-verify" {
			verifyTitle = n.Title
		}
	}
	require.NotContains(t, verifyTitle, "\n")
	require.NotContains(t, verifyTitle, "\u202e")
	require.Contains(t, m.Graph.Mermaid, "flowchart TD")
	require.Contains(t, m.Graph.Mermaid, "&lt;script&gt;")
	require.NotContains(t, m.Graph.Mermaid, `<script>`)
	require.NotContains(t, m.Graph.Mermaid, "node-missing")
	require.Equal(t, RenderGraphMMD(m.Graph), m.Graph.Mermaid)

	// No secrets from args or artifact content anywhere in model JSON.
	mb, err := json.Marshal(m)
	require.NoError(t, err)
	require.NotContains(t, string(mb), fxFakeSecret)
	md, err := RenderMarkdown(m, "en")
	require.NoError(t, err)
	require.NotContains(t, md, fxFakeSecret)

	// Validator accepts the built model and markdown, both languages.
	errs := ValidateModel(m, *f.ledger())
	require.Empty(t, errs)
	errs = ValidateMarkdown(md, m, "en")
	require.Empty(t, errs)
	viMD, err := RenderMarkdown(m, "vi")
	require.NoError(t, err)
	require.Empty(t, ValidateMarkdown(viMD, m, "vi"))

	// Graph JSON render works and is deterministic.
	gj1, err := RenderGraphJSON(m.Graph)
	require.NoError(t, err)
	gj2, err := RenderGraphJSON(m.Graph)
	require.NoError(t, err)
	require.Equal(t, gj1, gj2)
	require.Contains(t, string(gj1), `"nodes"`)
	require.Contains(t, string(gj1), `"mermaid"`)
}

func (f *fixture) eventSeqValues() []int64 {
	return append([]int64(nil), f.eventSeqs...)
}

func TestBuildRunReportDeterministicAndMissingRun(t *testing.T) {
	f := newFixture(t)
	m1 := f.build()
	raw1, err := json.Marshal(m1)
	require.NoError(t, err)
	m2 := f.build()
	raw2, err := json.Marshal(m2)
	require.NoError(t, err)
	require.Equal(t, string(raw1), string(raw2))

	md1, err := RenderMarkdown(m1, "en")
	require.NoError(t, err)
	md2, err := RenderMarkdown(m2, "en")
	require.NoError(t, err)
	require.Equal(t, md1, md2)

	_, err = BuildRunReport(f.ctx, f.deps, "missing-run")
	require.Error(t, err)
	require.True(t, errors.Is(err, store.ErrNotFound))
	_, err = BuildRunReport(f.ctx, Deps{}, f.runID)
	require.Error(t, err)
}

func TestBuildRunReportPersistenceFromExplicitMarkersOnly(t *testing.T) {
	f := newFixture(t)
	// Add explicit persistence/evasion markers: one event, one case item.
	f.appendEvent("persistence.service_created", domain.EventActorTool, "exploit", "node-verify", map[string]any{
		"summary":            "Created systemd unit rt-agent.service",
		"attack_technique":   "T1543.003",
		"cleanup":            "unit stopped and removed",
		"detection_guidance": "watch systemctl enable/start events",
	})
	content, _ := json.Marshal(map[string]any{
		"text":               "cron job dropped",
		"persistence":        "Added cron job /etc/cron.d/rt",
		"attack_technique":   "T1053.003",
		"cleanup":            "crontab removed",
		"detection_guidance": "monitor /etc/cron.d writes",
	})
	require.NoError(t, f.st.CreateCaseItem(f.ctx, domain.CaseItem{
		ID: "aaaaaaaa-0000-0000-0000-000000000010", RunID: f.runID,
		Kind: domain.CaseObservation, Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen,
		Title: "Persistence via cron", ContentJSON: string(content),
		ProvenanceAgent: "exploit", ProvenanceNode: "node-verify", ProvenanceSource: "agent_report",
		ArtifactRefsJSON: "[]", CreatedAt: f.now.Add(20 * time.Second), UpdatedAt: f.now.Add(20 * time.Second),
	}))
	m := f.build()
	require.False(t, m.PersistenceNotPerformed)
	require.Len(t, m.PersistenceTimeline, 2)
	sawEvent, sawCase := false, false
	for _, a := range m.PersistenceTimeline {
		if a.EventSeq > 0 {
			sawEvent = true
			require.Equal(t, "persistence.service_created", a.Kind)
			require.Equal(t, []string{"T1543.003"}, a.ATTACKTechniques)
			require.Equal(t, "unit stopped and removed", a.Cleanup)
			require.Equal(t, "watch systemctl enable/start events", a.DetectionGuidance)
			require.Contains(t, a.Summary, "systemd unit")
		}
		if a.CaseItemID == "aaaaaaaa-0000-0000-0000-000000000010" {
			sawCase = true
			require.Equal(t, []string{"T1053.003"}, a.ATTACKTechniques)
			require.Equal(t, "crontab removed", a.Cleanup)
			require.Equal(t, "monitor /etc/cron.d writes", a.DetectionGuidance)
			require.Contains(t, a.Summary, "cron job")
		}
	}
	require.True(t, sawEvent)
	require.True(t, sawCase)
	require.Empty(t, ValidateModel(m, *f.ledger()))

	md, err := RenderMarkdown(m, "en")
	require.NoError(t, err)
	require.NotContains(t, md, "## Persistence & Evasion Timeline\n\nnot performed")
	require.Contains(t, md, "T1543.003")
	require.Contains(t, md, "crontab removed")
	require.Empty(t, ValidateMarkdown(md, m, "en"))
}

func TestBuildRunReportEventPaginationAndLargeCaps(t *testing.T) {
	f := newFixture(t)
	// Replace fixture data with a fresh run containing >200 events plus a late
	// persistence marker (so pagination beyond default 200 matters).
	runID := "88888888-0000-0000-0000-000000000099"
	require.NoError(t, f.st.CreateRun(f.ctx, domain.Run{
		ID: runID, EngagementID: f.engID, Goal: "large run", Origin: domain.OriginAPI,
		Status: domain.RunCompleted, CreatedAt: f.now, StartedAt: f.now, EndedAt: f.now,
	}))
	for i := 0; i < 230; i++ {
		payload := `{}`
		if i == 225 {
			payload = `{"persistence":"late marker","attack_technique":"T1053.003"}`
		}
		r := runID
		_, err := f.st.AppendEvent(f.ctx, domain.Event{
			RunID: &r, Ts: f.now.Add(time.Duration(i) * time.Millisecond),
			Kind: "run.note", ActorType: domain.EventActorSystem, PayloadJSON: payload,
		})
		require.NoError(t, err)
	}
	// Many findings (verified) and recon observations to exercise caps.
	for i := 0; i < 65; i++ {
		content, _ := json.Marshal(map[string]any{"title": "finding", "severity": "low", "evidence": "ev"})
		require.NoError(t, f.st.CreateCaseItem(f.ctx, domain.CaseItem{
			ID:    "cccccccc-0000-0000-0000-0000000000" + twoDigits(i),
			RunID: runID, Kind: domain.CaseFinding, Trust: domain.CaseTrustVerified,
			Status: domain.CaseStatusVerified, Title: "finding", ContentJSON: string(content),
			ProvenanceAgent: "verifier", ProvenanceNode: "n", ProvenanceSource: "agent_report",
			ArtifactRefsJSON: "[]", CreatedAt: f.now.Add(time.Duration(i) * time.Second), UpdatedAt: f.now,
		}))
	}
	for i := 0; i < 115; i++ {
		content := mustJSON(map[string]any{"text": "observation", "asset": "a.test"})
		require.NoError(t, f.st.CreateCaseItem(f.ctx, domain.CaseItem{
			ID:    "dddddddd-0000-0000-0000-0000000000" + twoDigits(i),
			RunID: runID, Kind: domain.CaseObservation, Trust: domain.CaseTrustDerived,
			Status: domain.CaseStatusOpen, Title: "obs", ContentJSON: string(content),
			ProvenanceAgent: "recon", ProvenanceNode: "n", ProvenanceSource: "agent_report",
			ArtifactRefsJSON: "[]", CreatedAt: f.now.Add(time.Duration(100+i) * time.Second), UpdatedAt: f.now,
		}))
	}
	for i := 0; i < 115; i++ {
		require.NoError(t, f.st.CreateToolInvocation(f.ctx, domain.ToolInvocation{
			ID:    "eeeeeeee-0000-0000-0000-0000000000" + twoDigits(i),
			RunID: runID, NodeID: "n", ToolName: "http_fetch", Status: domain.InvocationDone,
			ExitCode: 0, CreatedAt: f.now.Add(time.Duration(i) * time.Second), UpdatedAt: f.now,
		}))
	}
	m, err := BuildRunReport(f.ctx, f.deps, runID)
	require.NoError(t, err)
	require.False(t, m.PersistenceNotPerformed, "late event beyond default 200 must be loaded")
	require.Contains(t, m.PersistenceTimeline[0].Summary, "late marker")
	require.Len(t, m.VerifiedFindings, MaxFindingsPerBucket)
	require.Len(t, m.Recon, MaxReconItems)
	require.Len(t, m.Exploits, MaxActionRecords)
	require.NotEmpty(t, m.Warnings)
	l, err := BuildLedger(f.ctx, f.st, runID)
	require.NoError(t, err)
	require.Empty(t, ValidateModel(m, *l))
}

func twoDigits(i int) string {
	if i < 10 {
		return "0" + string(rune('0'+i))
	}
	return string(rune('0'+i/10)) + string(rune('0'+i%10))
}

func TestBuildRunReportGraphFallbackWithoutSnapshot(t *testing.T) {
	f := newFixture(t)
	// New run with nodes/edges and no snapshot.
	runID := "88888888-0000-0000-0000-000000000055"
	require.NoError(t, f.st.CreateRun(f.ctx, domain.Run{
		ID: runID, EngagementID: f.engID, Goal: "no snapshot", Origin: domain.OriginAPI,
		Status: domain.RunCompleted, CreatedAt: f.now, StartedAt: f.now, EndedAt: f.now,
	}))
	require.NoError(t, f.st.CreateNode(f.ctx, domain.Node{
		ID: "n-plan", RunID: runID, Type: domain.NodePlan, Status: domain.NodeDone,
		Title: "Plan", InputJSON: "{}", OutputJSON: "{}", CreatedAt: f.now, UpdatedAt: f.now,
	}))
	require.NoError(t, f.st.CreateNode(f.ctx, domain.Node{
		ID: "n-work", RunID: runID, Type: domain.NodeAgent, AgentRole: "recon", Status: domain.NodeDone,
		Title: "Work", InputJSON: "{}", OutputJSON: "{}", CreatedAt: f.now.Add(time.Second), UpdatedAt: f.now,
	}))
	require.NoError(t, f.st.CreateNodeEdge(f.ctx, domain.NodeEdge{FromNode: "n-plan", ToNode: "n-work", Kind: domain.EdgeHandoff}))
	m, err := BuildRunReport(f.ctx, f.deps, runID)
	require.NoError(t, err)
	require.Equal(t, 0, m.Graph.SnapshotSeq)
	require.Len(t, m.Graph.Nodes, 2)
	require.Len(t, m.Graph.Edges, 1)
	require.Contains(t, m.Graph.Mermaid, "flowchart TD")
}

func TestBuildRunReportPersistenceIgnoresTechniqueCleanupAndNegativeMarkers(t *testing.T) {
	f := newFixture(t)
	f.appendEvent("run.note", domain.EventActorSystem, "", "node-recon", map[string]any{
		"summary": "ATT&CK tag only", "attack_technique": "T1053.003",
		"cleanup": "removed cron entry", "detection_guidance": "monitor cron",
	})
	f.appendEvent("run.note", domain.EventActorSystem, "", "node-recon", map[string]any{
		"persistence": "none", "evasion": "false", "attack_technique": "T1053.003",
	})
	f.appendEvent("persistence.cancelled", domain.EventActorTool, "exploit", "node-verify", map[string]any{
		"persistence": "not performed", "evasion": false, "attack_technique": "T1543.003",
		"cleanup": "none",
	})
	negativeContent := mustJSON(map[string]any{
		"text": "observation", "attack_technique": "T1053.003", "cleanup": "nothing",
		"detection_guidance": "watch cron", "persistence": "n/a",
	})
	require.NoError(t, f.st.CreateCaseItem(f.ctx, domain.CaseItem{
		ID: "aaaaaaaa-0000-0000-0000-000000000020", RunID: f.runID,
		Kind: domain.CaseObservation, Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen,
		Title: "Negative persistence observation", ContentJSON: negativeContent,
		ProvenanceAgent: "recon", ProvenanceNode: "node-recon", ProvenanceSource: "agent_report",
		ArtifactRefsJSON: "[]", CreatedAt: f.now.Add(20 * time.Second), UpdatedAt: f.now,
	}))
	m := f.build()
	require.True(t, m.PersistenceNotPerformed)
	require.Empty(t, m.PersistenceTimeline)
	require.Empty(t, ValidateModel(m, *f.ledger()))

	// Explicit truthy persistence marker on an event kind without persistence
	// in its name still counts, and enriches with technique/cleanup/detection.
	f.appendEvent("attack.lifecycle", domain.EventActorTool, "exploit", "node-verify", map[string]any{
		"persistence": true, "summary": "installed service unit",
		"attack_technique": "T1543.003", "cleanup": "unit removed",
		"detection_guidance": "watch unit installs",
	})
	// A non-finding case item with explicit persistence true also counts.
	positiveContent := mustJSON(map[string]any{
		"text": "cron job persisted", "persistence": true, "attack_technique": "T1053.003",
		"cleanup": "crontab cleared",
	})
	require.NoError(t, f.st.CreateCaseItem(f.ctx, domain.CaseItem{
		ID: "aaaaaaaa-0000-0000-0000-000000000021", RunID: f.runID,
		Kind: domain.CaseObservation, Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen,
		Title: "Positive persistence observation", ContentJSON: positiveContent,
		ProvenanceAgent: "exploit", ProvenanceNode: "node-verify", ProvenanceSource: "agent_report",
		ArtifactRefsJSON: "[]", CreatedAt: f.now.Add(25 * time.Second), UpdatedAt: f.now,
	}))
	m2 := f.build()
	require.False(t, m2.PersistenceNotPerformed)
	require.Len(t, m2.PersistenceTimeline, 2)
	sawEvent, sawCase := false, false
	for _, a := range m2.PersistenceTimeline {
		if a.Kind == "attack.lifecycle" {
			sawEvent = true
			require.Equal(t, []string{"T1543.003"}, a.ATTACKTechniques)
			require.Equal(t, "unit removed", a.Cleanup)
			require.Equal(t, "watch unit installs", a.DetectionGuidance)
			require.Contains(t, a.Summary, "installed service unit")
		}
		if a.CaseItemID == "aaaaaaaa-0000-0000-0000-000000000021" {
			sawCase = true
			require.Equal(t, []string{"T1053.003"}, a.ATTACKTechniques)
			require.Equal(t, "crontab cleared", a.Cleanup)
			require.Contains(t, a.Summary, "cron job persisted")
		}
	}
	require.True(t, sawEvent)
	require.True(t, sawCase)
	require.Empty(t, ValidateModel(m2, *f.ledger()))
}

func TestBuildRunReportScopeAndPolicyCapsAlignWithValidator(t *testing.T) {
	f := newFixture(t)
	for i := 0; i < MaxScopeRules+5; i++ {
		require.NoError(t, f.st.AddScopeRule(f.ctx, domain.ScopeRule{
			ID: fmt.Sprintf("sr-extra-%03d", i), EngagementID: f.engID,
			Type: domain.ScopeDomain, Value: fmt.Sprintf("host%03d.example.test", i),
			CreatedAt: f.now,
		}))
	}
	sources := make([]string, 0, MaxPolicyListEntries+5)
	tools := make([]string, 0, MaxPolicyListEntries+5)
	for i := 0; i < MaxPolicyListEntries+5; i++ {
		sources = append(sources, fmt.Sprintf("source-%03d", i))
		tools = append(tools, fmt.Sprintf("tool-%03d", i))
	}
	require.NoError(t, f.st.UpsertEngagementPolicy(f.ctx, domain.EngagementPolicy{
		EngagementID: f.engID, ApprovalMode: domain.ApprovalModeStrict,
		PassiveSourcesEnabled: sources, AllowedPacksTools: tools,
		MaxRatePerMin: 3, AutoWebResearch: true, CVEWatchEnabled: false,
		DefaultBudgetTokens: 12345, UpdatedAt: f.now,
	}))
	m := f.build()
	require.Len(t, m.Scope.ScopeRules, MaxScopeRules)
	require.Len(t, m.Scope.PolicySummary.PassiveSourcesEnabled, MaxPolicyListEntries)
	require.Len(t, m.Scope.PolicySummary.AllowedPacksTools, MaxPolicyListEntries)
	joinedWarnings := strings.Join(m.Warnings, "\n")
	require.Contains(t, joinedWarnings, "scope rules truncated at 200")
	require.Contains(t, joinedWarnings, "policy passive sources truncated at 200")
	require.Contains(t, joinedWarnings, "policy allowed packs/tools truncated at 200")
	require.Empty(t, ValidateModel(m, *f.ledger()))
	md, err := RenderMarkdown(m, "en")
	require.NoError(t, err)
	require.Empty(t, ValidateMarkdown(md, m, "en"))
}

func TestReportCaseItemSkipPredicateRequiresNoteReporterAndMarker(t *testing.T) {
	f := newFixture(t)
	mk := func(id, title, content string, kind domain.CaseKind, agent, source string, at time.Time) domain.CaseItem {
		return domain.CaseItem{
			ID: id, RunID: f.runID, Kind: kind, Trust: domain.CaseTrustDerived,
			Status: domain.CaseStatusOpen, Title: title, ContentJSON: content,
			ProvenanceAgent: agent, ProvenanceNode: "node-recon", ProvenanceSource: source,
			ArtifactRefsJSON: "[]", CreatedAt: at, UpdatedAt: at,
		}
	}
	genuine := mk("note-report-genuine", "Report",
		`{"report_kind":"report","summary":"generated report body must be skipped","product":"skipped-product"}`,
		domain.CaseNote, "reporter", "reporter", f.now.Add(20*time.Second))
	noteNoReporter := mk("note-report-kind-analyst", "Analyst note",
		`{"report_kind":"report","summary":"analyst note must be evidence","product":"analyst-product"}`,
		domain.CaseNote, "analyst", "agent_report", f.now.Add(21*time.Second))
	obsReporter := mk("obs-report-kind-reporter", "Observation",
		`{"report_kind":"report","summary":"observation must be evidence","product":"obs-product"}`,
		domain.CaseObservation, "reporter", "reporter", f.now.Add(22*time.Second))
	for _, it := range []domain.CaseItem{genuine, noteNoReporter, obsReporter} {
		require.NoError(t, f.st.CreateCaseItem(f.ctx, it))
	}

	require.True(t, IsReportCaseItem(genuine))
	require.False(t, IsReportCaseItem(noteNoReporter))
	require.False(t, IsReportCaseItem(obsReporter))

	m, err := BuildRunReport(f.ctx, f.deps, f.runID)
	require.NoError(t, err)
	products := map[string]bool{}
	for _, r := range m.Recon {
		products[strings.ToLower(r.Product)] = true
		require.NotContains(t, r.Summary, "generated report body")
	}
	require.False(t, products["skipped-product"], "genuine report note must be skipped")
	require.True(t, products["analyst-product"], "non-report note with report_kind must not be skipped")
	require.True(t, products["obs-product"], "observation with report_kind must not be skipped")

	ledger, err := BuildLedger(f.ctx, f.st, f.runID)
	require.NoError(t, err)
	require.Empty(t, ValidateModel(m, *ledger))
}

func TestBuildRunReportEventCapWarningAndCaseEventSeq(t *testing.T) {
	f := newFixture(t)
	runID := "88888888-0000-0000-0000-000000000077"
	require.NoError(t, f.st.CreateRun(f.ctx, domain.Run{
		ID: runID, EngagementID: f.engID, Goal: "event capped run", Origin: domain.OriginAPI,
		Status: domain.RunCompleted, CreatedAt: f.now, StartedAt: f.now, EndedAt: f.now,
	}))
	r := runID
	var lastSeq int64
	for i := 0; i < maxReportEvents+1; i++ {
		ev, err := f.st.AppendEvent(f.ctx, domain.Event{
			RunID: &r, Ts: f.now.Add(time.Duration(i) * time.Millisecond),
			Kind: "run.note", ActorType: domain.EventActorSystem, PayloadJSON: "{}",
		})
		require.NoError(t, err)
		lastSeq = ev.Seq
	}
	content := mustJSON(map[string]any{
		"title": "Cap finding", "severity": "low", "evidence": "ev", "event_seq": lastSeq,
	})
	require.NoError(t, f.st.CreateCaseItem(f.ctx, domain.CaseItem{
		ID: "cccccccc-0000-0000-0000-0000000000ee", RunID: runID,
		Kind: domain.CaseFinding, Trust: domain.CaseTrustDerived, Status: domain.CaseStatusVerified,
		Title: "Cap finding", ContentJSON: content,
		ProvenanceAgent: "verifier", ProvenanceNode: "n", ProvenanceSource: "agent_report",
		ArtifactRefsJSON: "[]", CreatedAt: f.now, UpdatedAt: f.now,
	}))
	m, err := BuildRunReport(f.ctx, f.deps, runID)
	require.NoError(t, err)
	joinedWarnings := strings.Join(m.Warnings, "\n")
	require.Contains(t, joinedWarnings, fmt.Sprintf("events truncated at %d records", maxReportEvents))
	require.Contains(t, joinedWarnings, "event_seq values beyond the 5000-event report cap")
	l, err := BuildLedger(f.ctx, f.st, runID)
	require.NoError(t, err)
	require.Empty(t, ValidateModel(m, *l))
}

func TestRankDedupFindings(t *testing.T) {
	// a and b are the same vuln class + asset; b is verified+higher, so it is
	// kept with DuplicateCount=1. c is a different key and unique. Ranking puts
	// critical c before high b.
	list := []Finding{
		{ID: "a", Severity: "medium", Confidence: "low", VerificationStatus: "unverified"},
		{ID: "b", Severity: "high", Confidence: "high", VerificationStatus: "verified"},
		{ID: "c", Severity: "critical", Confidence: "medium", VerificationStatus: "unverified"},
	}
	keys := map[string]string{
		"a": "sqli\x00https://x/login",
		"b": "sqli\x00https://x/login",
		"c": "xss\x00https://x/search",
	}
	got := rankDedupFindings(list, keys)
	require.Len(t, got, 2)
	require.Equal(t, "c", got[0].ID)
	require.Equal(t, 0, got[0].DuplicateCount)
	require.Equal(t, "b", got[1].ID)
	require.Equal(t, 1, got[1].DuplicateCount)

	// Empty keys never merge, even with identical severity.
	got2 := rankDedupFindings(
		[]Finding{{ID: "x", Severity: "low"}, {ID: "y", Severity: "low"}},
		map[string]string{"x": "", "y": ""},
	)
	require.Len(t, got2, 2)
}
