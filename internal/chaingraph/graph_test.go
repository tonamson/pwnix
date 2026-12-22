package chaingraph

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/playbooks"
	"pwnix/internal/store"
)

func openGraphTestStore(t *testing.T) *store.Store {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "chaingraph.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func seedGraphEngagement(t *testing.T, st *store.Store, id string) {
	t.Helper()
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(context.Background(), domain.Engagement{
		ID: id, Name: "Engagement " + id, Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
}

func seedGraphRun(t *testing.T, st *store.Store, engagementID, runID string) {
	t.Helper()
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateRun(context.Background(), domain.Run{
		ID: runID, EngagementID: engagementID, Goal: "chain graph test",
		Origin: domain.OriginAPI, Status: domain.RunRunning,
		ModelRoutingJSON: "{}", CreatedAt: now, StartedAt: now,
	}))
}

func jsonStringList(t *testing.T, values []string) string {
	t.Helper()
	if values == nil {
		values = []string{}
	}
	raw, err := json.Marshal(values)
	require.NoError(t, err)
	return string(raw)
}

func seedGraphFinding(t *testing.T, st *store.Store, id, engagementID, runID, title string, severity domain.Severity, status domain.FindingStatus, assets, techniques, cwes, cves []string) domain.Finding {
	t.Helper()
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	f := domain.Finding{
		ID: id, EngagementID: engagementID, RunID: runID, NodeID: "node-graph",
		Title: title, Severity: severity, Status: status,
		CWEIDsJSON: jsonStringList(t, cwes), CVEIDsJSON: jsonStringList(t, cves),
		AttackTechniqueIDsJSON: jsonStringList(t, techniques),
		AffectedAssetIDsJSON:   jsonStringList(t, assets),
		Summary:                "summary", Impact: "impact", Remediation: "fix",
		VerificationPolicy:     domain.VerificationPolicyStandard,
		VerificationRecordJSON: "{}", MetadataJSON: "{}",
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateFinding(context.Background(), f))
	return f
}

func seedGraphEvidence(t *testing.T, st *store.Store, id, engagementID, runID, findingID string) {
	t.Helper()
	require.NoError(t, st.CreateEvidence(context.Background(), domain.Evidence{
		ID: id, EngagementID: engagementID, RunID: runID, FindingID: findingID,
		Kind: domain.EvidenceKindArtifact, Title: "evidence " + id,
		ArtifactID: "artifact-" + id, Trust: domain.EvidenceTrustDerived,
		ProvenanceJSON: "{}", CreatedAt: time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC),
	}))
}

func seedGraphCaseItem(t *testing.T, st *store.Store, id, runID, contentJSON string) {
	t.Helper()
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateCaseItem(context.Background(), domain.CaseItem{
		ID: id, RunID: runID, Kind: domain.CaseFinding, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: "case " + id, ContentJSON: contentJSON,
		ProvenanceAgent: "test", ProvenanceNode: "node-graph", ProvenanceSource: "test",
		ArtifactRefsJSON: "[]", CreatedAt: now, UpdatedAt: now,
	}))
}

func seedGraphCaseLink(t *testing.T, st *store.Store, id, fromCaseID, toCaseID string, kind domain.CaseLinkKind) {
	t.Helper()
	require.NoError(t, st.CreateCaseLink(context.Background(), domain.CaseLink{
		ID: id, FromCaseID: fromCaseID, ToCaseID: toCaseID, Kind: kind,
		CreatedAt: time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC),
	}))
}

func seedGraphChain(t *testing.T, st *store.Store, id, engagementID, runID string) {
	t.Helper()
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateFindingChain(context.Background(), domain.FindingChain{
		ID: id, EngagementID: engagementID, RunID: runID, Title: "Existing chain " + id,
		Status: domain.FindingChainStatusCandidate, ChainSeverity: domain.SeverityMedium,
		PrerequisitesJSON: "[]", StepsJSON: "[]", VerificationRecordJSON: "{}",
		CreatedAt: now, UpdatedAt: now,
	}))
}

func seedGraphChainStep(t *testing.T, st *store.Store, chainID, stepID, findingID string, seq int, evidenceRefJSON string) {
	t.Helper()
	require.NoError(t, st.AddFindingChainStep(context.Background(), domain.FindingChainStep{
		ID: stepID, ChainID: chainID, Seq: seq, FindingID: findingID,
		StepRole: "step", Description: "existing step", EvidenceRefJSON: evidenceRefJSON,
	}))
}

func loadGraphFixture(t *testing.T, name string) Graph {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)
	var g Graph
	require.NoError(t, json.Unmarshal(raw, &g))
	return g
}

func edgeSet(g Graph) map[string]bool {
	out := map[string]bool{}
	for _, e := range g.Edges {
		out[e.FromFindingID+"|"+e.ToFindingID+"|"+e.Kind] = true
	}
	return out
}

func TestChainGraphPrerequisiteTacticsAndEdges(t *testing.T) {
	wantOrder := []string{
		"recon", "resource_development", "initial_access", "execution", "persistence",
		"privilege_escalation", "defense_evasion", "credential_access", "discovery",
		"lateral_movement", "collection", "command_and_control", "exfiltration", "impact",
	}
	require.Equal(t, wantOrder, tacticOrder)
	for i, tactic := range wantOrder {
		rank, ok := tacticRank(tactic)
		require.True(t, ok, "tactic %s must be in table", tactic)
		require.Equal(t, i, rank)
	}
	// playbooks/attack_ids.go supplies per-ID tactics using hyphenated names;
	// every catalog tactic must map into the explicit U8 order table.
	for _, id := range playbooks.VerifiedTechniqueIDs() {
		tech, ok := playbooks.LookupTechnique(id)
		require.True(t, ok)
		_, ok = tacticRank(tech.Tactic)
		require.True(t, ok, "tactic %q for %s must be known", tech.Tactic, id)
	}

	nodes := []Node{
		{FindingID: "n1", AssetIDs: []string{"asset-a"}, CWEIDs: []string{"CWE-1"}, TechniqueIDs: []string{"T1046"}},
		{FindingID: "n2", AssetIDs: []string{"asset-a"}, CWEIDs: []string{"CWE-2"}, TechniqueIDs: []string{"T1530"}, EvidenceIDs: []string{"ev-shared"}},
		{FindingID: "n3", AssetIDs: []string{"asset-b"}, CWEIDs: []string{"CWE-1"}, TechniqueIDs: []string{"T1558.003"}, EvidenceIDs: []string{"ev-shared"}},
		{FindingID: "n4", AssetIDs: []string{"asset-c"}, CWEIDs: []string{"CWE-9"}, TechniqueIDs: []string{"T9999"}},
	}
	edges := deriveEdges(nodes, [][2]string{{"n1", "n4"}})
	got := map[string]bool{}
	for _, e := range edges {
		got[e.FromFindingID+"|"+e.ToFindingID+"|"+e.Kind] = true
	}
	require.True(t, got["n1|n2|shared_asset"], "shared asset edge")
	require.True(t, got["n1|n2|technique_precedes"], "discovery precedes collection")
	require.False(t, got["n2|n1|technique_precedes"], "technique_precedes is directed")
	require.True(t, got["n1|n3|same_cwe"], "same CWE edge")
	require.True(t, got["n2|n3|explicit_evidence"], "shared evidence ID edge")
	require.True(t, got["n1|n4|explicit_evidence"], "case-link explicit evidence edge")
	require.True(t, got["n3|n1|technique_precedes"], "credential-access precedes discovery")
	require.True(t, got["n3|n2|technique_precedes"], "credential-access precedes collection")
	require.False(t, got["n4|n1|technique_precedes"], "unknown techniques never produce tactic edges")
}

func TestChainGraphCrossEngagementIsolation(t *testing.T) {
	ctx := context.Background()
	fixture := loadGraphFixture(t, "isolation_graph.json")

	t.Run("forged node with other engagement fails closed without leakage", func(t *testing.T) {
		st := openGraphTestStore(t)
		seedGraphEngagement(t, st, "eng-iso")
		seedGraphEngagement(t, st, "eng-other")
		seedGraphRun(t, st, "eng-iso", "run-iso")
		for _, n := range fixture.Nodes {
			seedGraphFinding(t, st, n.FindingID, n.EngagementID, n.RunID, n.Title,
				domain.Severity(n.Severity), domain.FindingStatus(n.Status),
				n.AssetIDs, n.TechniqueIDs, n.CWEIDs, n.CVEIDs)
		}
		g, err := BuildGraph(ctx, st, "eng-iso", "run-iso")
		require.Error(t, err)
		require.ErrorIs(t, err, ErrCrossEngagement)
		require.NotContains(t, err.Error(), "Secret other engagement title")
		require.NotContains(t, err.Error(), "ev-other-secret")
		require.Empty(t, g.Nodes)
		require.Empty(t, g.Edges)
	})

	t.Run("engagement scope excludes other engagement and leaks nothing", func(t *testing.T) {
		st := openGraphTestStore(t)
		seedGraphEngagement(t, st, "eng-iso")
		seedGraphEngagement(t, st, "eng-other")
		seedGraphRun(t, st, "eng-iso", "run-iso")
		for _, n := range fixture.Nodes {
			seedGraphFinding(t, st, n.FindingID, n.EngagementID, n.RunID, n.Title,
				domain.Severity(n.Severity), domain.FindingStatus(n.Status),
				n.AssetIDs, n.TechniqueIDs, n.CWEIDs, n.CVEIDs)
		}
		g, err := BuildGraph(ctx, st, "eng-iso", "")
		require.NoError(t, err)
		require.Equal(t, "eng-iso", g.EngagementID)
		require.Len(t, g.Nodes, 2)
		for _, n := range g.Nodes {
			require.Equal(t, "eng-iso", n.EngagementID)
			require.NotContains(t, n.Title, "Secret other engagement")
			require.NotContains(t, n.EvidenceIDs, "ev-other-secret")
		}
		raw, merr := json.Marshal(g)
		require.NoError(t, merr)
		require.NotContains(t, string(raw), "Secret other engagement")
		require.NotContains(t, string(raw), "ev-other-secret")
	})

	t.Run("separate engagements only load requested engagement", func(t *testing.T) {
		st := openGraphTestStore(t)
		seedGraphEngagement(t, st, "eng-a")
		seedGraphEngagement(t, st, "eng-b")
		seedGraphRun(t, st, "eng-a", "run-a")
		seedGraphRun(t, st, "eng-b", "run-b")
		seedGraphFinding(t, st, "fa1", "eng-a", "run-a", "A finding", domain.SeverityLow, domain.FindingStatusVerified, []string{"asset-a"}, nil, nil, nil)
		seedGraphFinding(t, st, "fb1", "eng-b", "run-b", "B SECRET TITLE", domain.SeverityCritical, domain.FindingStatusVerified, []string{"asset-a"}, nil, nil, nil)
		seedGraphEvidence(t, st, "ev-b-secret", "eng-b", "run-b", "fb1")
		g, err := BuildGraph(ctx, st, "eng-a", "run-a")
		require.NoError(t, err)
		require.Len(t, g.Nodes, 1)
		require.Equal(t, "fa1", g.Nodes[0].FindingID)
		raw, _ := json.Marshal(g)
		require.NotContains(t, string(raw), "B SECRET TITLE")
		require.NotContains(t, string(raw), "ev-b-secret")
	})

	t.Run("forged case link to other engagement fails closed without leakage", func(t *testing.T) {
		st := openGraphTestStore(t)
		seedGraphEngagement(t, st, "eng-a")
		seedGraphEngagement(t, st, "eng-b")
		seedGraphRun(t, st, "eng-a", "run-a")
		seedGraphRun(t, st, "eng-b", "run-b")
		seedGraphFinding(t, st, "fa1", "eng-a", "run-a", "A one", domain.SeverityLow, domain.FindingStatusCandidate, []string{"asset-a"}, nil, nil, nil)
		seedGraphFinding(t, st, "fa2", "eng-a", "run-a", "A two", domain.SeverityMedium, domain.FindingStatusCandidate, []string{"asset-a"}, nil, nil, nil)
		seedGraphFinding(t, st, "fb1", "eng-b", "run-b", "B SECRET TITLE", domain.SeverityCritical, domain.FindingStatusCandidate, []string{"asset-a"}, nil, nil, nil)
		seedGraphEvidence(t, st, "ev-b-secret", "eng-b", "run-b", "fb1")
		seedGraphCaseItem(t, st, "case-a1", "run-a", `{"finding_id":"fa1"}`)
		seedGraphCaseItem(t, st, "case-a2", "run-a", `{"finding_id":"fa2"}`)
		seedGraphCaseItem(t, st, "case-b1", "run-b", `{"finding_id":"fb1"}`)
		seedGraphCaseLink(t, st, "link-valid", "case-a1", "case-a2", domain.CaseLinkEvidenceFor)
		seedGraphCaseLink(t, st, "link-forged", "case-a1", "case-b1", domain.CaseLinkEvidenceFor)

		g, err := BuildGraph(ctx, st, "eng-a", "run-a")
		require.Error(t, err)
		require.ErrorIs(t, err, ErrCrossEngagement)
		require.NotContains(t, err.Error(), "B SECRET TITLE")
		require.NotContains(t, err.Error(), "ev-b-secret")
		require.NotContains(t, err.Error(), "fb1")
		require.Empty(t, g.Nodes)
		require.Empty(t, g.Edges)
	})

	t.Run("forged finding in scoped run from other engagement fails closed", func(t *testing.T) {
		st := openGraphTestStore(t)
		seedGraphEngagement(t, st, "eng-a")
		seedGraphEngagement(t, st, "eng-b")
		seedGraphRun(t, st, "eng-a", "shared-run")
		seedGraphFinding(t, st, "fa1", "eng-a", "shared-run", "A finding", domain.SeverityLow, domain.FindingStatusCandidate, []string{"asset-a"}, nil, nil, nil)
		seedGraphFinding(t, st, "fb-forged", "eng-b", "shared-run", "B SECRET TITLE", domain.SeverityCritical, domain.FindingStatusCandidate, []string{"asset-a"}, nil, nil, nil)
		seedGraphEvidence(t, st, "ev-b-secret", "eng-b", "shared-run", "fb-forged")
		_, err := BuildGraph(ctx, st, "eng-a", "shared-run")
		require.Error(t, err)
		require.ErrorIs(t, err, ErrCrossEngagement)
		require.NotContains(t, err.Error(), "B SECRET TITLE")
		require.NotContains(t, err.Error(), "ev-b-secret")
		require.NotContains(t, err.Error(), "fb-forged")
	})

	t.Run("forged chain step evidence ref from other engagement fails closed without leakage", func(t *testing.T) {
		st := openGraphTestStore(t)
		seedGraphEngagement(t, st, "eng-a")
		seedGraphEngagement(t, st, "eng-b")
		seedGraphRun(t, st, "eng-a", "run-a")
		seedGraphRun(t, st, "eng-b", "run-b")
		seedGraphFinding(t, st, "fa1", "eng-a", "run-a", "A one", domain.SeverityLow, domain.FindingStatusCandidate, []string{"asset-a"}, nil, nil, nil)
		seedGraphFinding(t, st, "fa2", "eng-a", "run-a", "A two", domain.SeverityMedium, domain.FindingStatusCandidate, []string{"asset-a"}, nil, nil, nil)
		seedGraphFinding(t, st, "fb1", "eng-b", "run-b", "B SECRET TITLE", domain.SeverityCritical, domain.FindingStatusCandidate, []string{"asset-a"}, nil, nil, nil)
		seedGraphEvidence(t, st, "ev-b-secret", "eng-b", "run-b", "fb1")
		seedGraphChain(t, st, "chain-forged-ref", "eng-a", "run-a")
		seedGraphChainStep(t, st, "chain-forged-ref", "step-fa1", "fa1", 1, `[{"evidence_id":"ev-b-secret"}]`)
		seedGraphChainStep(t, st, "chain-forged-ref", "step-fa2", "fa2", 2, `[{"finding_id":"fa2","evidence":"free text evidence"}]`)

		g, err := BuildGraph(ctx, st, "eng-a", "run-a")
		require.Error(t, err)
		require.ErrorIs(t, err, ErrCrossEngagement)
		require.NotContains(t, err.Error(), "ev-b-secret")
		require.NotContains(t, err.Error(), "B SECRET TITLE")
		require.Empty(t, g.Nodes)
		require.Empty(t, g.Edges)
	})

	t.Run("forged chain step evidence ref from other run in same engagement fails closed", func(t *testing.T) {
		st := openGraphTestStore(t)
		seedGraphEngagement(t, st, "eng-a")
		seedGraphRun(t, st, "eng-a", "run-a")
		seedGraphRun(t, st, "eng-a", "run-other")
		seedGraphFinding(t, st, "fa1", "eng-a", "run-a", "A one", domain.SeverityLow, domain.FindingStatusCandidate, []string{"asset-a"}, nil, nil, nil)
		seedGraphFinding(t, st, "fa-other", "eng-a", "run-other", "Other run finding", domain.SeverityHigh, domain.FindingStatusCandidate, []string{"asset-a"}, nil, nil, nil)
		seedGraphEvidence(t, st, "ev-other-run", "eng-a", "run-other", "fa-other")
		seedGraphChain(t, st, "chain-run-ref", "eng-a", "run-a")
		seedGraphChainStep(t, st, "chain-run-ref", "step-fa1", "fa1", 1, `[{"evidence_id":"ev-other-run"}]`)

		g, err := BuildGraph(ctx, st, "eng-a", "run-a")
		require.Error(t, err)
		require.ErrorIs(t, err, ErrCrossEngagement)
		require.NotContains(t, err.Error(), "ev-other-run")
		require.NotContains(t, err.Error(), "Other run finding")
		require.Empty(t, g.Nodes)
	})

	t.Run("forged chain step finding from other engagement fails closed without leakage", func(t *testing.T) {
		st := openGraphTestStore(t)
		seedGraphEngagement(t, st, "eng-a")
		seedGraphEngagement(t, st, "eng-b")
		seedGraphRun(t, st, "eng-a", "run-a")
		seedGraphRun(t, st, "eng-b", "run-b")
		seedGraphFinding(t, st, "fa1", "eng-a", "run-a", "A one", domain.SeverityLow, domain.FindingStatusCandidate, []string{"asset-a"}, nil, nil, nil)
		seedGraphFinding(t, st, "fa2", "eng-a", "run-a", "A two", domain.SeverityMedium, domain.FindingStatusCandidate, []string{"asset-a"}, nil, nil, nil)
		seedGraphFinding(t, st, "fb1", "eng-b", "run-b", "B SECRET TITLE", domain.SeverityCritical, domain.FindingStatusCandidate, []string{"asset-a"}, nil, nil, nil)
		seedGraphEvidence(t, st, "ev-b-secret", "eng-b", "run-b", "fb1")
		seedGraphChain(t, st, "chain-forged-step", "eng-a", "run-a")
		seedGraphChainStep(t, st, "chain-forged-step", "step-fa1", "fa1", 1, `[]`)
		seedGraphChainStep(t, st, "chain-forged-step", "step-fb1", "fb1", 2, `[]`)

		g, err := BuildGraph(ctx, st, "eng-a", "run-a")
		require.Error(t, err)
		require.ErrorIs(t, err, ErrCrossEngagement)
		require.NotContains(t, err.Error(), "fb1")
		require.NotContains(t, err.Error(), "B SECRET TITLE")
		require.NotContains(t, err.Error(), "ev-b-secret")
		require.Empty(t, g.Nodes)
		require.Empty(t, g.Edges)
	})

	t.Run("missing chain step finding fails closed without leakage", func(t *testing.T) {
		st := openGraphTestStore(t)
		seedGraphEngagement(t, st, "eng-a")
		seedGraphRun(t, st, "eng-a", "run-a")
		seedGraphFinding(t, st, "fa1", "eng-a", "run-a", "A one", domain.SeverityLow, domain.FindingStatusCandidate, []string{"asset-a"}, nil, nil, nil)
		seedGraphFinding(t, st, "fa2", "eng-a", "run-a", "A two", domain.SeverityMedium, domain.FindingStatusCandidate, []string{"asset-a"}, nil, nil, nil)
		seedGraphChain(t, st, "chain-missing-step", "eng-a", "run-a")
		seedGraphChainStep(t, st, "chain-missing-step", "step-fa1", "fa1", 1, `[]`)
		seedGraphChainStep(t, st, "chain-missing-step", "step-missing", "missing-finding-secret", 2, `[]`)

		g, err := BuildGraph(ctx, st, "eng-a", "run-a")
		require.Error(t, err)
		require.NotContains(t, err.Error(), "missing-finding-secret")
		require.Empty(t, g.Nodes)
	})

	t.Run("non-evidence step text is ignored and only validated evidence IDs emitted", func(t *testing.T) {
		st := openGraphTestStore(t)
		seedGraphEngagement(t, st, "eng-a")
		seedGraphRun(t, st, "eng-a", "run-a")
		seedGraphFinding(t, st, "fa1", "eng-a", "run-a", "A one", domain.SeverityLow, domain.FindingStatusCandidate, []string{"asset-a"}, nil, nil, nil)
		seedGraphFinding(t, st, "fa2", "eng-a", "run-a", "A two", domain.SeverityMedium, domain.FindingStatusCandidate, []string{"asset-a"}, nil, nil, nil)
		seedGraphEvidence(t, st, "ev-valid", "eng-a", "run-a", "fa1")
		seedGraphChain(t, st, "chain-text-step", "eng-a", "run-a")
		seedGraphChainStep(t, st, "chain-text-step", "step-fa1", "fa1", 1,
			`[{"finding_id":"fa1","evidence":"free text evidence"},{"evidence_id":"unknown-evidence-id"},{"evidence_id":"ev-valid"}]`)
		seedGraphChainStep(t, st, "chain-text-step", "step-fa2", "fa2", 2, `["not-an-evidence-id"]`)

		g, err := BuildGraph(ctx, st, "eng-a", "run-a")
		require.NoError(t, err)
		require.Len(t, g.Nodes, 2)
		byID := map[string]Node{}
		for _, n := range g.Nodes {
			byID[n.FindingID] = n
		}
		require.Equal(t, []string{"ev-valid"}, byID["fa1"].EvidenceIDs)
		require.Empty(t, byID["fa2"].EvidenceIDs)
		raw, merr := json.Marshal(g)
		require.NoError(t, merr)
		require.NotContains(t, string(raw), "free text evidence")
		require.NotContains(t, string(raw), "unknown-evidence-id")
		require.NotContains(t, string(raw), "not-an-evidence-id")
	})
}

func TestChainGraphBuildGraphSameEngagement(t *testing.T) {
	ctx := context.Background()
	st := openGraphTestStore(t)
	seedGraphEngagement(t, st, "eng-1")
	seedGraphEngagement(t, st, "eng-2")
	seedGraphRun(t, st, "eng-1", "run-1")
	seedGraphRun(t, st, "eng-1", "run-2")
	seedGraphRun(t, st, "eng-2", "run-other")

	f1 := seedGraphFinding(t, st, "f1", "eng-1", "run-1", "Entry", domain.SeverityLow, domain.FindingStatusVerified,
		[]string{"asset-1"}, []string{"T1046"}, []string{"CWE-79"}, []string{"CVE-2026-0001"})
	f2 := seedGraphFinding(t, st, "f2", "eng-1", "run-1", "Pivot", domain.SeverityMedium, domain.FindingStatusCandidate,
		[]string{"asset-1"}, []string{"T1530"}, []string{"CWE-22"}, nil)
	f3 := seedGraphFinding(t, st, "f3", "eng-1", "run-1", "Impact", domain.SeverityHigh, domain.FindingStatusCandidate,
		[]string{"asset-2"}, []string{"T1558.003"}, []string{"CWE-79"}, nil)
	seedGraphFinding(t, st, "f4", "eng-1", "run-2", "Other run", domain.SeverityCritical, domain.FindingStatusCandidate,
		[]string{"asset-1"}, nil, nil, nil)
	seedGraphFinding(t, st, "f-other", "eng-2", "run-other", "Other engagement", domain.SeverityCritical, domain.FindingStatusCandidate,
		[]string{"asset-1"}, nil, nil, nil)

	seedGraphEvidence(t, st, "ev-f1", "eng-1", "run-1", f1.ID)
	seedGraphEvidence(t, st, "ev-f2", "eng-1", "run-1", f2.ID)
	seedGraphEvidence(t, st, "ev-shared", "eng-1", "run-1", f2.ID)
	seedGraphCaseItem(t, st, "case-f1", "run-1", `{"finding_id":"f1","note":"metadata only"}`)
	seedGraphCaseItem(t, st, "case-f2", "run-1", `{"finding_id":"f2"}`)
	seedGraphCaseLink(t, st, "link-f1-f2", "case-f1", "case-f2", domain.CaseLinkEvidenceFor)
	seedGraphChain(t, st, "chain-existing", "eng-1", "run-1")
	seedGraphChainStep(t, st, "chain-existing", "step-f2", f2.ID, 1, `[{"evidence_id":"ev-shared"},{"finding_id":"f2"}]`)
	seedGraphChainStep(t, st, "chain-existing", "step-f3", f3.ID, 2, `[{"evidence_id":"ev-shared"},{"finding_id":"f3"}]`)

	g, err := BuildGraph(ctx, st, "eng-1", "run-1")
	require.NoError(t, err)
	require.Equal(t, "eng-1", g.EngagementID)
	require.Equal(t, "run-1", g.RunID)
	require.Len(t, g.Nodes, 3)
	nodeByID := map[string]Node{}
	for _, n := range g.Nodes {
		nodeByID[n.FindingID] = n
		require.Equal(t, "eng-1", n.EngagementID)
		require.Equal(t, "run-1", n.RunID)
	}
	require.Equal(t, []string{"asset-1"}, nodeByID["f1"].AssetIDs)
	require.Equal(t, []string{"T1046"}, nodeByID["f1"].TechniqueIDs)
	require.Equal(t, []string{"CWE-79"}, nodeByID["f1"].CWEIDs)
	require.Equal(t, []string{"CVE-2026-0001"}, nodeByID["f1"].CVEIDs)
	require.Equal(t, []string{"ev-f1"}, nodeByID["f1"].EvidenceIDs)
	require.Contains(t, nodeByID["f2"].EvidenceIDs, "ev-f2")
	require.Contains(t, nodeByID["f2"].EvidenceIDs, "ev-shared")
	require.Contains(t, nodeByID["f3"].EvidenceIDs, "ev-shared")
	require.NotContains(t, nodeByID["f1"].EvidenceIDs, "ev-shared")

	edges := edgeSet(g)
	require.True(t, edges["f1|f2|shared_asset"])
	require.True(t, edges["f1|f2|technique_precedes"])
	require.True(t, edges["f1|f2|explicit_evidence"], "case_links evidence_for creates explicit edge")
	require.True(t, edges["f1|f3|same_cwe"])
	require.True(t, edges["f3|f1|technique_precedes"])
	require.True(t, edges["f3|f2|technique_precedes"])
	require.True(t, edges["f2|f3|explicit_evidence"], "shared evidence refs create explicit edge")

	raw, err := json.Marshal(g)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "Other engagement")
	require.NotContains(t, string(raw), "Other run")

	// Engagement scope includes both runs of eng-1 but never eng-2.
	gAll, err := BuildGraph(ctx, st, "eng-1", "")
	require.NoError(t, err)
	require.Len(t, gAll.Nodes, 4)
	for _, n := range gAll.Nodes {
		require.Equal(t, "eng-1", n.EngagementID)
		require.NotEqual(t, "f-other", n.FindingID)
	}

	// Deterministic ordering of nodes and edges.
	gAgain, err := BuildGraph(ctx, st, "eng-1", "run-1")
	require.NoError(t, err)
	require.Equal(t, g, gAgain)
	ids := make([]string, 0, len(g.Nodes))
	for _, n := range g.Nodes {
		ids = append(ids, n.FindingID)
	}
	require.True(t, sort.StringsAreSorted(ids))
	for i := 1; i < len(g.Edges); i++ {
		prev := g.Edges[i-1]
		cur := g.Edges[i]
		require.True(t, prev.FromFindingID < cur.FromFindingID ||
			(prev.FromFindingID == cur.FromFindingID && prev.ToFindingID < cur.ToFindingID) ||
			(prev.FromFindingID == cur.FromFindingID && prev.ToFindingID == cur.ToFindingID && prev.Kind <= cur.Kind))
	}
}

func TestChainGraphBuildGraphEmptyAndValidation(t *testing.T) {
	ctx := context.Background()
	st := openGraphTestStore(t)
	seedGraphEngagement(t, st, "eng-empty")
	g, err := BuildGraph(ctx, st, "eng-empty", "")
	require.NoError(t, err)
	require.Empty(t, g.Nodes)
	require.Empty(t, g.Edges)
	require.NotNil(t, g.Nodes)
	require.NotNil(t, g.Edges)

	_, err = BuildGraph(ctx, nil, "eng-empty", "")
	require.Error(t, err)
	_, err = BuildGraph(ctx, st, "", "")
	require.Error(t, err)
	var nilCtx context.Context
	_, err = BuildGraph(nilCtx, st, "eng-empty", "")
	require.Error(t, err)

	// Scoped runs must exist and belong to the requested engagement, even when
	// the graph would be empty.
	seedGraphEngagement(t, st, "eng-other")
	seedGraphRun(t, st, "eng-empty", "run-empty")
	seedGraphRun(t, st, "eng-other", "run-foreign")
	g, err = BuildGraph(ctx, st, "eng-empty", "run-empty")
	require.NoError(t, err)
	require.Empty(t, g.Nodes)
	_, err = BuildGraph(ctx, st, "eng-empty", "run-foreign")
	require.Error(t, err)
	require.ErrorIs(t, err, ErrCrossEngagement)
	_, err = BuildGraph(ctx, st, "eng-empty", "run-missing")
	require.Error(t, err)
}
