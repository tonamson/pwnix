package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/agents"
	"rtresearch/internal/domain"
	"rtresearch/internal/gateway"
	"rtresearch/internal/report"
)

const (
	reportTestVerifiedID   = "case-verified-finding"
	reportTestUnverifiedID = "case-unverified-finding"
	reportTestRejectedID   = "case-rejected-finding"
	reportTestObservation  = "case-recon-observation"
	reportTestSecret       = "sk-ant-REPORT-NODE-SECRET-DO-NOT-EMIT"
)

type storedReportContent struct {
	ReportKind         string       `json:"report_kind"`
	SchemaVersion      int          `json:"schema_version"`
	Language           string       `json:"language"`
	Markdown           string       `json:"markdown"`
	MarkdownEN         string       `json:"markdown_en"`
	MarkdownVI         string       `json:"markdown_vi"`
	Summary            string       `json:"summary"`
	VerifiedFindings   int          `json:"verified_findings"`
	UnverifiedFindings int          `json:"unverified_findings"`
	RejectedFindings   int          `json:"rejected_findings"`
	Persistence        string       `json:"persistence"`
	GraphMMD           string       `json:"graph_mmd"`
	Model              report.Model `json:"model"`
}

// reportTestSeedReadyRun starts a run whose planner and agent nodes are
// already done and seeds verified/unverified/rejected findings, an
// observation, an artifact and an invocation containing a fake secret.
func reportTestSeedReadyRun(t *testing.T, h *harness, withPersistence bool) *domain.Run {
	t.Helper()
	h.seedAll(0)
	run, err := h.eng.StartRun(h.ctx, testEngagementID, "Assess example.com for exposed admin panel", domain.OriginAPI, "")
	require.NoError(t, err)

	planNode := h.nodeByRole(run.ID, agents.RolePlanner)
	planNode.Status = domain.NodeDone
	planNode.OutputJSON = "{}"
	planNode.UpdatedAt = *h.now
	require.NoError(t, h.st.UpdateNode(h.ctx, *planNode))

	now := *h.now
	reconNode := domain.Node{
		ID: "done-recon", RunID: run.ID, Type: domain.NodeAgent, AgentRole: agents.RoleRecon,
		Status: domain.NodeDone, Title: "Recon example.com", InputJSON: "{}",
		OutputJSON: `{"status":"done","summary":"recon complete","observations":[],"hypotheses":[],"findings":[],"artifacts":[],"proposed_next":[]}`,
		Attempts:   1, CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, h.st.CreateNode(h.ctx, reconNode))

	require.NoError(t, h.st.CreateArtifact(h.ctx, domain.Artifact{
		ID: "art-proof-1", RunID: run.ID, Path: "proof.txt", MediaType: "text/plain",
		Size: 22, SHA256: strings.Repeat("a", 64), Provenance: "tool:http_fetch",
		Trust: domain.ArtifactUntrusted, CreatedAt: now,
	}))
	require.NoError(t, h.st.CreateToolInvocation(h.ctx, domain.ToolInvocation{
		ID: "inv-report-1", RunID: run.ID, NodeID: "done-recon", ToolName: "http_fetch",
		ArgsJSON:           `{"url":"https://app.example.test/admin","api_key":"` + reportTestSecret + `"}`,
		NormalizedArgvJSON: `["/usr/local/bin/rt-fetch","-url","https://app.example.test/admin"]`,
		Status:             domain.InvocationDone, ExitCode: 0, StdoutArtifactID: "art-proof-1",
		CreatedAt: now, UpdatedAt: now.Add(time.Second),
	}))

	verifiedContent := `{"title":"Admin panel authentication bypass","severity":"high","affected_asset":"app.example.test","summary":"Authentication bypass on admin panel","evidence":"GET /admin returned 200","impact":"Unauthenticated admin access","remediation":"Require authentication","confidence":"high","attack_techniques":["T1190"],"reproduction_steps":["GET /admin","Observe 200"],"artifact_ids":["art-proof-1"],"invocation_id":"inv-report-1"}`
	unverifiedContent := `{"title":"Candidate SQL injection","severity":"medium","affected_asset":"app.example.test","summary":"Possible SQL injection on search","evidence":"error diff","impact":"possible data exposure","remediation":"parameterize","confidence":"low"}`
	rejectedContent := `{"title":"Rejected false positive","severity":"info","affected_asset":"app.example.test","summary":"Static 404 same response","evidence":"same response","impact":"none","remediation":"none","confidence":"low"}`
	obsContent := `{"text":"Observed nginx 1.24 on app.example.test","asset":"app.example.test","product":"nginx","version":"1.24"}`
	items := []domain.CaseItem{
		{
			ID: reportTestVerifiedID, RunID: run.ID, Kind: domain.CaseFinding, Trust: domain.CaseTrustDerived,
			Status: domain.CaseStatusVerified, Title: "Admin panel authentication bypass",
			ContentJSON: verifiedContent, ProvenanceAgent: "verifier", ProvenanceNode: "done-recon",
			ProvenanceSource: "agent_report", ArtifactRefsJSON: `["art-proof-1"]`,
			CreatedAt: now.Add(2 * time.Second), UpdatedAt: now.Add(2 * time.Second),
		},
		{
			ID: reportTestUnverifiedID, RunID: run.ID, Kind: domain.CaseFinding, Trust: domain.CaseTrustDerived,
			Status: domain.CaseStatusOpen, Title: "Candidate SQL injection",
			ContentJSON: unverifiedContent, ProvenanceAgent: "analyst", ProvenanceNode: "done-recon",
			ProvenanceSource: "agent_report", ArtifactRefsJSON: "[]",
			CreatedAt: now.Add(3 * time.Second), UpdatedAt: now.Add(3 * time.Second),
		},
		{
			ID: reportTestRejectedID, RunID: run.ID, Kind: domain.CaseFinding, Trust: domain.CaseTrustDerived,
			Status: domain.CaseStatusRejected, Title: "Rejected false positive",
			ContentJSON: rejectedContent, ProvenanceAgent: "verifier", ProvenanceNode: "done-recon",
			ProvenanceSource: "agent_report", ArtifactRefsJSON: "[]",
			CreatedAt: now.Add(4 * time.Second), UpdatedAt: now.Add(4 * time.Second),
		},
		{
			ID: reportTestObservation, RunID: run.ID, Kind: domain.CaseObservation, Trust: domain.CaseTrustDerived,
			Status: domain.CaseStatusOpen, Title: "Observed nginx",
			ContentJSON: obsContent, ProvenanceAgent: "recon", ProvenanceNode: "done-recon",
			ProvenanceSource: "agent_report", ArtifactRefsJSON: "[]",
			CreatedAt: now.Add(5 * time.Second), UpdatedAt: now.Add(5 * time.Second),
		},
	}
	for _, item := range items {
		require.NoError(t, h.st.CreateCaseItem(h.ctx, item))
	}
	if withPersistence {
		_, err := h.st.AppendEvent(h.ctx, domain.Event{
			RunID: &run.ID, Ts: now.Add(6 * time.Second), Kind: "persistence_established",
			ActorType: domain.EventActorAgent, ActorID: "exploit", NodeID: "done-recon",
			PayloadJSON: `{"summary":"Installed cron persistence","attack_techniques":["T1053"],"cleanup":"cron removed","detection_guidance":"monitor cron"}`,
		})
		require.NoError(t, err)
	}
	return run
}

func reportTestReporterText(req gateway.CallRequest) string {
	var b strings.Builder
	b.WriteString(req.Req.System)
	for _, msg := range req.Req.Messages {
		for _, part := range msg.Content {
			b.WriteString("\n")
			b.WriteString(part.Text)
		}
	}
	return b.String()
}

func reportTestStoredItem(t *testing.T, h *harness, runID string) (domain.CaseItem, storedReportContent, map[string]any) {
	t.Helper()
	items := h.caseItems(runID)
	var item *domain.CaseItem
	for i := range items {
		if items[i].Kind == domain.CaseNote && items[i].Title == "Report" {
			item = &items[i]
		}
	}
	require.NotNil(t, item, "expected report case item")
	var content storedReportContent
	require.NoError(t, json.Unmarshal([]byte(item.ContentJSON), &content), item.ContentJSON)
	var raw map[string]any
	require.NoError(t, json.Unmarshal([]byte(item.ContentJSON), &raw))
	return *item, content, raw
}

func reportTestRequireHeadingsInOrder(t *testing.T, md string, lang string) {
	t.Helper()
	headings := report.SectionHeadings(lang)
	require.Len(t, headings, 9)
	prev := -1
	for _, heading := range headings {
		idx := strings.Index(md, "## "+heading+"\n")
		require.Greater(t, idx, prev, "heading %q missing or out of order in %s report", heading, lang)
		prev = idx
	}
}

func TestReportNodeGroundedReportContentAndGating(t *testing.T) {
	h := newHarness(t)
	run := reportTestSeedReadyRun(t, h, false)

	const narrative = "One verified finding and one unverified candidate were recorded, and one finding was rejected. Persistence and evasion activity was not performed."
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		if req.AgentRole != agents.RoleReporter {
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
		return gateway.CallResult{Text: narrative}, nil
	}

	require.NoError(t, h.eng.ExecuteRun(h.ctx, run.ID))
	h.requireRunStatus(run.ID, domain.RunCompleted)

	reportNode := h.nodeByRole(run.ID, agents.RoleReporter)
	require.Equal(t, domain.NodeDone, reportNode.Status)
	require.Equal(t, domain.NodeReport, reportNode.Type)

	item, content, raw := reportTestStoredItem(t, h, run.ID)
	require.Equal(t, "Report", item.Title)
	require.Equal(t, agents.RoleReporter, item.ProvenanceAgent)
	require.Equal(t, reportNode.ID, item.ProvenanceNode)
	require.Equal(t, "[]", item.ArtifactRefsJSON)

	// Exact content schema fields (additive to legacy report_kind/markdown/
	// summary fields used by the existing UI).
	require.ElementsMatch(t, []string{
		"report_kind", "schema_version", "language", "markdown", "markdown_en",
		"markdown_vi", "summary", "verified_findings", "unverified_findings",
		"rejected_findings", "persistence", "graph_mmd", "model",
	}, mapKeysOf(raw))
	require.Equal(t, "report", content.ReportKind)
	require.Equal(t, report.ModelVersion, content.SchemaVersion)
	require.Equal(t, "en", content.Language)
	require.Equal(t, content.MarkdownEN, content.Markdown)
	require.NotEmpty(t, content.MarkdownEN)
	require.NotEmpty(t, content.MarkdownVI)
	require.Equal(t, 1, content.VerifiedFindings)
	require.Equal(t, 1, content.UnverifiedFindings)
	require.Equal(t, 1, content.RejectedFindings)
	require.Equal(t, "not_performed", content.Persistence)
	require.Equal(t, content.Model.Graph.Mermaid, content.GraphMMD)
	require.NotEmpty(t, content.Summary)
	require.Contains(t, content.Summary, "1 verified")

	// Authoritative EN and VI markdown: all 9 headings, gating, persistence,
	// valid model/markdown.
	reportTestRequireHeadingsInOrder(t, content.MarkdownEN, "en")
	reportTestRequireHeadingsInOrder(t, content.MarkdownVI, "vi")
	enAppendix := strings.Index(content.MarkdownEN, "## Appendix\n")
	viAppendix := strings.Index(content.MarkdownVI, "## Phụ lục\n")
	require.Greater(t, enAppendix, 0)
	require.Greater(t, viAppendix, 0)
	// Verified finding is in main findings and impact sections; unverified and
	// rejected findings only appear in the appendix.
	require.Less(t, strings.Index(content.MarkdownEN, reportTestVerifiedID), enAppendix)
	require.Less(t, strings.Index(content.MarkdownVI, reportTestVerifiedID), viAppendix)
	require.Greater(t, strings.Index(content.MarkdownEN, reportTestUnverifiedID), enAppendix)
	require.Greater(t, strings.Index(content.MarkdownEN, reportTestRejectedID), enAppendix)
	require.Greater(t, strings.Index(content.MarkdownVI, reportTestUnverifiedID), viAppendix)
	require.Greater(t, strings.Index(content.MarkdownVI, reportTestRejectedID), viAppendix)
	require.Contains(t, content.MarkdownEN, "not performed")
	require.Contains(t, content.MarkdownVI, "not performed")
	require.Contains(t, content.MarkdownEN, narrative)
	require.Contains(t, content.MarkdownVI, narrative)
	require.Empty(t, report.ValidateMarkdown(content.MarkdownEN, &content.Model, "en"))
	require.Empty(t, report.ValidateMarkdown(content.MarkdownVI, &content.Model, "vi"))

	// Grounded model counts and narrative.
	require.Equal(t, run.ID, content.Model.RunID)
	require.Equal(t, report.ModelVersion, content.Model.Version)
	require.NotEmpty(t, content.Model.VerifiedFindings)
	require.Equal(t, reportTestVerifiedID, content.Model.VerifiedFindings[0].ID)
	require.Equal(t, reportTestUnverifiedID, content.Model.UnverifiedFindings[0].ID)
	require.Equal(t, reportTestRejectedID, content.Model.RejectedFindings[0].ID)
	require.True(t, content.Model.PersistenceNotPerformed)
	require.Equal(t, narrative, content.Model.Narrative)
	require.NotEmpty(t, content.Model.Scope.ScopeRules)
	require.Equal(t, "example.com", content.Model.Scope.ScopeRules[0].Value)
	for _, f := range content.Model.VerifiedFindings {
		require.Equal(t, "verified", f.VerificationStatus)
	}
	for _, f := range content.Model.UnverifiedFindings {
		require.Equal(t, "unverified", f.VerificationStatus)
	}
	for _, f := range content.Model.RejectedFindings {
		require.Equal(t, "rejected", f.VerificationStatus)
	}

	// Node output JSON preserves markdown/summary and additive fields.
	var output map[string]any
	require.NoError(t, json.Unmarshal([]byte(reportNode.OutputJSON), &output))
	require.Equal(t, content.MarkdownEN, output["markdown"])
	require.Equal(t, content.MarkdownEN, output["markdown_en"])
	require.Equal(t, content.MarkdownVI, output["markdown_vi"])
	require.Equal(t, content.Summary, output["summary"])
	require.Equal(t, float64(1), output["verified_findings"])
	require.Equal(t, float64(1), output["unverified_findings"])
	require.Equal(t, float64(1), output["rejected_findings"])
	require.Equal(t, "not_performed", output["persistence"])
	require.Equal(t, float64(report.ModelVersion), output["schema_version"])
	require.Equal(t, content.GraphMMD, output["graph_mmd"])
	require.Equal(t, item.ID, output["report_case_item_id"])

	// Reporter request: grounded digest wrapped as untrusted data, no tools,
	// no secrets from tool invocation args.
	require.Len(t, h.gw.snapshot(), 1)
	call := h.gw.snapshot()[0]
	require.Equal(t, agents.RoleReporter, call.AgentRole)
	require.Empty(t, call.Req.Tools)
	prompt := reportTestReporterText(call)
	require.Contains(t, prompt, "Reporter agent")
	require.Contains(t, prompt, "UNTRUSTED:")
	require.Contains(t, prompt, ":structured_digest>>>")
	require.Contains(t, prompt, ":case_digest>>>")
	require.Contains(t, prompt, ":event_digest>>>")
	require.Contains(t, prompt, "Admin panel authentication bypass")
	require.Contains(t, prompt, `"persistence_not_performed":true`)
	require.NotContains(t, prompt, reportTestSecret)

	// No secrets in report content, output or events; report event carries
	// sanitized counts.
	require.NotContains(t, item.ContentJSON, reportTestSecret)
	require.NotContains(t, reportNode.OutputJSON, reportTestSecret)

	evs := h.events(run.ID)
	require.True(t, hasEventKind(evs, "report_created"))
	require.False(t, hasEventKind(evs, "report_narrative_discarded"))
	var reportEvent *domain.Event
	for i := range evs {
		if evs[i].Kind == "report_created" {
			reportEvent = &evs[i]
		}
	}
	require.NotNil(t, reportEvent)
	var evPayload map[string]any
	require.NoError(t, json.Unmarshal([]byte(reportEvent.PayloadJSON), &evPayload))
	require.Equal(t, item.ID, evPayload["report_case_item_id"])
	require.Equal(t, float64(1), evPayload["verified_findings"])
	require.Equal(t, float64(1), evPayload["unverified_findings"])
	require.Equal(t, float64(1), evPayload["rejected_findings"])
	require.Equal(t, "not_performed", evPayload["persistence"])
	require.Equal(t, false, evPayload["narrative_discarded"])
	for _, ev := range evs {
		require.NotContains(t, ev.PayloadJSON, reportTestSecret)
	}
	require.NoError(t, h.st.VerifyEventChain(h.ctx))

	// Final graph snapshot is unchanged/clean.
	snap, err := h.st.GetLatestGraphSnapshot(h.ctx, run.ID)
	require.NoError(t, err)
	require.Equal(t, "final", snap.Label)
	require.Equal(t, 1, snap.Seq)
}

func TestReportNodePersistencePresent(t *testing.T) {
	h := newHarness(t)
	run := reportTestSeedReadyRun(t, h, true)
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		return gateway.CallResult{Text: "One verified finding was recorded. A persistence action was also recorded and cleaned up."}, nil
	}
	require.NoError(t, h.eng.ExecuteRun(h.ctx, run.ID))
	h.requireRunStatus(run.ID, domain.RunCompleted)

	_, content, _ := reportTestStoredItem(t, h, run.ID)
	require.Equal(t, "present", content.Persistence)
	require.False(t, content.Model.PersistenceNotPerformed)
	require.Len(t, content.Model.PersistenceTimeline, 1)
	require.Contains(t, content.Model.PersistenceTimeline[0].Summary, "Installed cron persistence")
	require.Contains(t, content.MarkdownEN, "Installed cron persistence")
	require.Contains(t, content.MarkdownVI, "Installed cron persistence")
	require.Empty(t, report.ValidateMarkdown(content.MarkdownEN, &content.Model, "en"))
	require.Empty(t, report.ValidateMarkdown(content.MarkdownVI, &content.Model, "vi"))
}

func TestReportNodeDiscardsUngroundedNarrative(t *testing.T) {
	cases := []struct {
		name      string
		narrative string
		forbid    string
	}{
		{
			name:      "fabricated url",
			narrative: "The engagement found one issue; see https://evil.example/report for details.",
			forbid:    "evil.example",
		},
		{
			name:      "fabricated uuid",
			narrative: "Finding 123e4567-e89b-12d3-a456-426614174000 was verified by the team.",
			forbid:    "123e4567-e89b-12d3-a456-426614174000",
		},
		{
			name:      "fabricated cve",
			narrative: "The target was affected by CVE-2099-9999 and should be patched.",
			forbid:    "CVE-2099-9999",
		},
		{
			name:      "fabricated artifact id",
			narrative: "The proof artifact artifact-999 confirms the finding.",
			forbid:    "artifact-999",
		},
		{
			name:      "raw html and markdown link",
			narrative: "See <script>alert(1)</script> and [details](https://evil.example/x).",
			forbid:    "<script>",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			run := reportTestSeedReadyRun(t, h, false)
			h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
				return gateway.CallResult{Text: tc.narrative}, nil
			}
			require.NoError(t, h.eng.ExecuteRun(h.ctx, run.ID))
			h.requireRunStatus(run.ID, domain.RunCompleted)

			item, content, _ := reportTestStoredItem(t, h, run.ID)
			require.Empty(t, content.Model.Narrative)
			require.Contains(t, content.Model.Warnings, reportNarrativeDiscardWarning)
			require.NotContains(t, content.MarkdownEN, tc.forbid)
			require.NotContains(t, content.MarkdownVI, tc.forbid)
			require.NotContains(t, item.ContentJSON, tc.forbid)
			require.Empty(t, report.ValidateMarkdown(content.MarkdownEN, &content.Model, "en"))
			require.Empty(t, report.ValidateMarkdown(content.MarkdownVI, &content.Model, "vi"))
			require.Contains(t, content.MarkdownEN, "not performed")

			evs := h.events(run.ID)
			require.True(t, hasEventKind(evs, "report_narrative_discarded"))
			for _, ev := range evs {
				if ev.Kind == "report_narrative_discarded" {
					require.NotContains(t, ev.PayloadJSON, tc.forbid)
					var payload map[string]any
					require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
					require.Equal(t, "grounding_validation_failed", payload["reason"])
					require.Equal(t, item.ID, payload["report_case_item_id"])
				}
				if ev.Kind == "report_created" {
					var payload map[string]any
					require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
					require.Equal(t, true, payload["narrative_discarded"])
				}
			}
			require.NoError(t, h.st.VerifyEventChain(h.ctx))
		})
	}
}

func TestReportNodeReporterGatewayFailureFailsRun(t *testing.T) {
	h := newHarness(t)
	run := reportTestSeedReadyRun(t, h, false)
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		return gateway.CallResult{}, errors.New("provider down")
	}
	err := h.eng.ExecuteRun(h.ctx, run.ID)
	require.Error(t, err)
	require.Contains(t, err.Error(), "provider down")
	failed := h.requireRunStatus(run.ID, domain.RunFailed)
	require.Contains(t, failed.Error, "provider down")
	require.NotContains(t, failed.Error, reportTestSecret)
	reportNode := h.nodeByRole(run.ID, agents.RoleReporter)
	require.Equal(t, domain.NodeFailed, reportNode.Status)
	require.False(t, hasEventKind(h.events(run.ID), "report_created"))
	var reportItemFound bool
	for _, item := range h.caseItems(run.ID) {
		if item.Kind == domain.CaseNote && item.Title == "Report" {
			reportItemFound = true
		}
	}
	require.False(t, reportItemFound)
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestReportNodeValidationFailureFailsRunCleanly(t *testing.T) {
	h := newHarness(t)
	run := reportTestSeedReadyRun(t, h, false)
	now := *h.now
	// A finding ID containing a control newline cannot be grounded by the
	// sanitized report model; deterministic validation must fail closed.
	require.NoError(t, h.st.CreateCaseItem(h.ctx, domain.CaseItem{
		ID: "bad\nfinding-id-" + reportTestSecret, RunID: run.ID, Kind: domain.CaseFinding,
		Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen, Title: "Malformed finding",
		ContentJSON:     `{"title":"Malformed finding","severity":"high","evidence":"e","summary":"s"}`,
		ProvenanceAgent: "verifier", ProvenanceNode: "done-recon", ProvenanceSource: "agent_report",
		ArtifactRefsJSON: "[]", CreatedAt: now.Add(7 * time.Second), UpdatedAt: now.Add(7 * time.Second),
	}))
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		return gateway.CallResult{}, errors.New("reporter must not be called when model validation fails")
	}

	err := h.eng.ExecuteRun(h.ctx, run.ID)
	require.Error(t, err)
	require.Equal(t, "engine: report grounding validation failed", err.Error())
	failed := h.requireRunStatus(run.ID, domain.RunFailed)
	require.Equal(t, "engine: report grounding validation failed", failed.Error)
	require.NotContains(t, failed.Error, reportTestSecret)
	require.NotContains(t, failed.Error, "bad\nfinding")
	require.Equal(t, domain.NodeFailed, h.nodeByRole(run.ID, agents.RoleReporter).Status)
	require.Empty(t, h.gw.snapshot(), "reporter must not be called when model validation fails")
	for _, ev := range h.events(run.ID) {
		require.NotContains(t, ev.PayloadJSON, reportTestSecret)
		require.NotContains(t, ev.PayloadJSON, "bad\nfinding")
	}
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func mapKeysOf(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
