package engine

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
)

func TestPrepareReportCanonicalPromotesAndDeduplicates(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	run := domain.Run{
		ID: "run-promote-1", EngagementID: testEngagementID, Goal: "promote findings",
		Origin: domain.OriginAPI, Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: *h.now,
	}
	require.NoError(t, h.st.CreateRun(h.ctx, run))
	node := domain.Node{
		ID: "node-exploit-1", RunID: run.ID, Type: domain.NodeAgent, AgentRole: agents.RoleExploit,
		Status: domain.NodeRunning, Title: "Exploit", InputJSON: "{}", OutputJSON: "{}",
		CreatedAt: *h.now, UpdatedAt: *h.now,
	}
	require.NoError(t, h.st.CreateNode(h.ctx, node))
	artStore := &artifacts.Store{Records: h.st, Dir: t.TempDir(), Now: func() time.Time { return *h.now }}
	h.eng.Artifacts = artStore
	artifact, err := artStore.Put(h.ctx, run.ID, "http_fetch", domain.ArtifactUntrusted, "application/json", []byte(`{"users":[]}`))
	require.NoError(t, err)

	report := agents.AgentReport{
		Status:  agents.ReportStatusDone,
		Summary: "found reflected xss",
		Findings: []agents.AgentFinding{{
			Title:       "Reflected XSS in search",
			Severity:    "high",
			VulnClass:   "xss",
			Evidence:    "GET /search?q=probe returned marker; artifact " + artifact.ID,
			ArtifactIDs: []string{artifact.ID},
			Impact:      "script execution",
			Remediation: "encode output",
			Confidence:  "high",
			POC: &agents.AgentFindingPOC{
				Language:   "http",
				Entrypoint: "poc.http",
				Script:     "url = \"{{PWNIX_POC_TARGET}}/rest/products/search?q=juice\"\n",
				ExpectedCheck: &agents.AgentExpectedCheck{
					Kind:        "marker",
					Value:       "juice",
					Description: "response contains a product",
				},
			},
		}},
	}
	items := []domain.CaseItem{
		{ID: "case-obs-1", RunID: run.ID, Kind: domain.CaseObservation, Title: "obs"},
		{ID: "case-find-1", RunID: run.ID, Kind: domain.CaseFinding, Title: "Reflected XSS in search"},
	}
	promo, err := h.eng.prepareReportCanonical(h.ctx, &run, &node, report, items)
	require.NoError(t, err)
	require.Len(t, promo.Findings, 1)
	require.Len(t, promo.Evidence, 1)
	require.Len(t, promo.POCs, 1)
	var meta map[string]any
	require.NoError(t, json.Unmarshal([]byte(promo.Findings[0].MetadataJSON), &meta))
	require.Equal(t, "case-find-1", meta["case_item_id"])
	require.Equal(t, "xss", promo.Findings[0].VulnClass)
	require.Equal(t, domain.FindingStatusCandidate, promo.Findings[0].Status)
	require.Equal(t, artifact.ID, promo.Evidence[0].ArtifactID)
	require.Equal(t, domain.POCLanguageHTTP, promo.POCs[0].Language)
	require.Equal(t, "poc.http", promo.POCs[0].Entrypoint)
	require.Equal(t, domain.POCStatusDraft, promo.POCs[0].Status)

	require.NoError(t, h.st.CompleteAgentNodeWithCanonical(h.ctx, node.ID, "{}", items, promo.Findings, promo.Evidence, promo.POCs, *h.now))
	findings, err := h.st.ListFindingsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, findings, 1)
	evidence, err := h.st.ListEvidenceByFinding(h.ctx, findings[0].ID)
	require.NoError(t, err)
	require.Len(t, evidence, 1)
	pocs, err := h.st.ListPOCsByFinding(h.ctx, findings[0].ID)
	require.NoError(t, err)
	require.Len(t, pocs, 1)

	// A verifier restating the finding with a qualifier must not create a
	// duplicate canonical finding; repeated PoC/evidence must not duplicate.
	node2 := domain.Node{
		ID: "node-verify-1", RunID: run.ID, Type: domain.NodeAgent, AgentRole: agents.RoleVerifier,
		Status: domain.NodeRunning, Title: "Verify", InputJSON: "{}", OutputJSON: "{}",
		CreatedAt: *h.now, UpdatedAt: *h.now,
	}
	require.NoError(t, h.st.CreateNode(h.ctx, node2))
	report2 := agents.AgentReport{
		Status: agents.ReportStatusDone, Summary: "confirmed",
		Findings: []agents.AgentFinding{{
			Title:    "Reflected XSS in search (CONFIRMED)",
			Severity: "high", Evidence: "fresh GET reproduced artifact " + artifact.ID,
			ArtifactIDs: []string{artifact.ID}, Confidence: "high",
		}},
	}
	items2 := []domain.CaseItem{{ID: "case-find-2", RunID: run.ID, Kind: domain.CaseFinding, Title: "Reflected XSS in search (CONFIRMED)"}}
	promo2, err := h.eng.prepareReportCanonical(h.ctx, &run, &node2, report2, items2)
	require.NoError(t, err)
	require.Empty(t, promo2.Findings)
	require.Empty(t, promo2.POCs)
	require.NoError(t, h.st.CompleteAgentNodeWithCanonical(h.ctx, node2.ID, "{}", items2, promo2.Findings, promo2.Evidence, promo2.POCs, *h.now))
	findings, err = h.st.ListFindingsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, findings, 1)

	// Chain proposals referencing the qualified title resolve to the canonical
	// finding and persist as a candidate instead of being rejected.
	proposal := agents.ChainProposal{
		Title:               "XSS chain",
		MemberFindingTitles: []string{"Reflected XSS in search (CONFIRMED)"},
		Steps: []agents.ChainStep{{
			Order: 1, FindingTitle: "Reflected XSS in search", Action: "load search", Evidence: "reproduced",
		}},
		Prerequisites:    []string{"search reachable"},
		ProposedSeverity: "high",
		Impact:           "script execution",
		Summary:          "xss chain",
		Remediation:      "encode output",
	}
	h.eng.persistReportChains(h.ctx, &run, &node2, []agents.ChainProposal{proposal})
	chains, err := h.st.ListFindingChainsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, chains, 1)
	require.Equal(t, domain.FindingChainStatusCandidate, chains[0].Status)
}
