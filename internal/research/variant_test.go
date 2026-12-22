package research

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/vault"
)

func readTestFixture(t *testing.T, rel string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", filepath.FromSlash(rel)))
	require.NoError(t, err)
	return data
}

// ingestCustomAsset ingests and indexes a small repo fixture for variant and
// diff tests. It requires the shared ingestEnv helper from ingest_test.go.
func ingestCustomAsset(t *testing.T, env *ingestEnv, slug string, files ...CloneFile) *domain.SourceAsset {
	t.Helper()
	allow, err := ParseRepoAllowlist([]string{"github.com/acme"})
	require.NoError(t, err)
	env.svc.Allowlist = allow
	env.svc.Cloner = &fakeCloner{res: CloneResult{
		RefCommit: "0123456789abcdef0123456789abcdef01234567",
		Files:     files,
	}}
	asset, err := env.svc.IngestRepo(env.ctx, RepoRequest{
		EngagementID:      env.engID,
		URL:               "https://github.com/acme/" + slug,
		Ref:               "main",
		License:           "MIT",
		AuthorizationNote: "operator lab fixture",
	})
	require.NoError(t, err)
	idx := &IndexService{Store: env.st, Artifacts: env.arts, Now: func() time.Time { return env.now }}
	_, err = idx.IndexSource(env.ctx, asset.ID)
	require.NoError(t, err)
	return asset
}

type variantTestEnv struct {
	env      *ingestEnv
	patches  *PatchService
	query    *QueryService
	variants *VariantService
	caps     *Caps
	patch    *domain.PatchRecord
	runID    string
	nodeID   string
}

func newVariantTestEnvWithCaps(t *testing.T, capsJSON string) *variantTestEnv {
	t.Helper()
	env := newIngestEnv(t)
	clock := func() time.Time { return env.now }
	require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
		EngagementID: env.engID,
		ApprovalMode: domain.ApprovalModeRiskBased,
		CapsJSON:     capsJSON,
		UpdatedAt:    env.now,
	}))
	caps := &Caps{
		Tracker: &policy.CapTracker{Store: env.st, Now: clock},
		Store:   env.st,
		Now:     clock,
	}
	patches := &PatchService{Store: env.st, Artifacts: env.arts, Redactor: vault.NewRedactor(), Now: clock}
	query := &QueryService{Store: env.st, Artifacts: env.arts, Redactor: vault.NewRedactor(), Now: clock}
	variants := &VariantService{
		Store: env.st, Source: query, Patches: patches, Caps: caps, Now: clock,
	}
	patch, err := patches.ImportPatch(env.ctx, PatchImport{
		CVEID:          "CVE-2024-9001",
		Source:         "advisory-fixture",
		Title:          "Fix unsafe strcpy in copy_name",
		RepoURL:        "https://example.org/advisories/CVE-2024-9001",
		License:        "MIT",
		LicenseNote:    "fixture patch",
		PatchRef:       "commit-cve-2024-9001",
		Trust:          "curated",
		ProvenanceJSON: `{"advisory":"CVE-2024-9001","source":"fixture"}`,
		Diff:           readTestFixture(t, "variant-fixture/patch.diff"),
	})
	require.NoError(t, err)
	return &variantTestEnv{
		env: env, patches: patches, query: query, variants: variants, caps: caps,
		patch: patch, runID: "run-u5-variant", nodeID: "node-u5-variant",
	}
}

func newVariantTestEnv(t *testing.T) *variantTestEnv {
	return newVariantTestEnvWithCaps(t, `{"max_actions":100}`)
}

func TestPatchVariantHitsVulnerableMissesPatched(t *testing.T) {
	ve := newVariantTestEnv(t)
	env := ve.env
	vuln := ingestCustomAsset(t, env, "variant-vuln", CloneFile{
		Path: "c/copy.c", Content: readTestFixture(t, "variant-fixture/vulnerable/copy.c"),
	})
	patched := ingestCustomAsset(t, env, "variant-patched", CloneFile{
		Path: "c/copy.c", Content: readTestFixture(t, "variant-fixture/patched/copy.c"),
	})
	other := ingestCustomAsset(t, env, "variant-other", CloneFile{
		Path: "c/copy.c", Content: readTestFixture(t, "variant-fixture/other/copy.c"),
	})
	unrelated := ingestCustomAsset(t, env, "variant-unrelated", CloneFile{
		Path: "c/util.c", Content: readTestFixture(t, "variant-fixture/unrelated/util.c"),
	})

	req := VariantRequest{
		EngagementID: env.engID, RunID: ve.runID, NodeID: ve.nodeID,
		CVEID: "CVE-2024-9001", CreateHypotheses: true,
	}
	result, err := ve.variants.FindVariants(env.ctx, req)
	require.NoError(t, err)
	require.Equal(t, ve.patch.ID, result.PatchID)
	require.Equal(t, "CVE-2024-9001", result.CVEID)
	require.GreaterOrEqual(t, result.ScannedAssets, 4)
	require.GreaterOrEqual(t, result.ScannedFiles, 4)
	require.NotEmpty(t, result.Hits)

	hitsFor := func(assetID string) []VariantHit {
		out := []VariantHit{}
		for _, h := range result.Hits {
			if h.SourceAssetID == assetID {
				out = append(out, h)
			}
		}
		return out
	}

	vulnHits := hitsFor(vuln.ID)
	require.NotEmpty(t, vulnHits, "vulnerable asset must have a variant hit")
	var highHit *VariantHit
	for i := range vulnHits {
		if vulnHits[i].Confidence == "high" {
			highHit = &vulnHits[i]
		}
	}
	require.NotNil(t, highHit)
	require.Equal(t, "c/copy.c", highHit.FilePath)
	require.Equal(t, 4, highHit.Line)
	require.Equal(t, "copy_name", highHit.Function)
	require.Equal(t, ve.patch.ID, highHit.PatchID)
	require.Equal(t, "CVE-2024-9001", highHit.CVEID)
	require.Contains(t, highHit.Reason, "c/copy.c:4")
	require.Contains(t, highHit.Reason, "CVE-2024-9001")
	require.NotEmpty(t, highHit.SourceFindingID)
	vulnFile, err := env.st.GetSourceFileByPath(env.ctx, vuln.ID, "c/copy.c")
	require.NoError(t, err)
	require.Equal(t, vulnFile.ID, highHit.SourceFileID)

	require.Empty(t, hitsFor(patched.ID), "patched asset with fix pattern must not hit")
	require.Empty(t, hitsFor(unrelated.ID), "unrelated asset must not hit")

	otherHits := hitsFor(other.ID)
	require.NotEmpty(t, otherHits, "other asset with same function should hit")
	require.Equal(t, "medium", otherHits[0].Confidence)
	require.NotEqual(t, "high", otherHits[0].Confidence)
	require.Equal(t, "c/copy.c", otherHits[0].FilePath)
	require.NotEmpty(t, otherHits[0].Reason)

	// Deterministic ordering: confidence rank, then source, path, line.
	rank := map[string]int{"high": 3, "medium": 2, "low": 1}
	for i := 1; i < len(result.Hits); i++ {
		prev, cur := result.Hits[i-1], result.Hits[i]
		if rank[prev.Confidence] != rank[cur.Confidence] {
			require.Greater(t, rank[prev.Confidence], rank[cur.Confidence])
			continue
		}
		if prev.SourceAssetID != cur.SourceAssetID {
			require.Less(t, prev.SourceAssetID, cur.SourceAssetID)
			continue
		}
		if prev.FilePath != cur.FilePath {
			require.Less(t, prev.FilePath, cur.FilePath)
			continue
		}
		require.LessOrEqual(t, prev.Line, cur.Line)
	}

	// Each hit has a stored candidate-only source finding with dedupe.
	expectedFindings := len(result.Hits)
	totalFindings := 0
	for _, asset := range []*domain.SourceAsset{vuln, patched, other, unrelated} {
		findings := env.findingsByAsset(asset.ID)
		variantCount := 0
		for _, f := range findings {
			if f.Kind != "variant" {
				continue
			}
			variantCount++
			require.Equal(t, domain.SourceFindingStatusNew, f.Status)
			require.Equal(t, "variant", f.Kind)
			var prov map[string]any
			require.NoError(t, json.Unmarshal([]byte(f.ProvenanceJSON), &prov))
			require.Equal(t, ve.patch.ID, prov["patch_id"])
			require.Equal(t, "CVE-2024-9001", prov["cve_id"])
			require.NotEmpty(t, prov["confidence"])
			require.Equal(t, true, prov["candidate"])
			require.Equal(t, "unverified", prov["verification"])
		}
		totalFindings += variantCount
	}
	require.Equal(t, expectedFindings, totalFindings)

	// Hypotheses, derived evidence artifact, evidence row and case links.
	require.NotEmpty(t, result.Hypotheses)
	require.Equal(t, len(result.Hypotheses), len(result.Hits))
	require.NotEmpty(t, result.EvidenceArtifactID)
	reportBytes, art, err := env.arts.Read(env.ctx, result.EvidenceArtifactID, 0)
	require.NoError(t, err)
	require.NotNil(t, art)
	require.Equal(t, domain.ArtifactGenerated, art.Trust)
	require.Equal(t, "application/json", art.MediaType)
	require.Contains(t, art.Provenance, "variant-report")
	require.True(t, json.Valid(reportBytes))
	require.Contains(t, string(reportBytes), ve.patch.ID)
	require.Contains(t, string(reportBytes), "CVE-2024-9001")

	evs, err := env.st.ListEvidenceByRun(env.ctx, ve.runID)
	require.NoError(t, err)
	require.Len(t, evs, 1)
	require.Equal(t, domain.EvidenceTrustDerived, evs[0].Trust)
	require.Equal(t, domain.EvidenceKindArtifact, evs[0].Kind)
	require.Equal(t, result.EvidenceArtifactID, evs[0].ArtifactID)
	require.Equal(t, art.SHA256, evs[0].SHA256)
	require.Equal(t, env.engID, evs[0].EngagementID)

	caseItems, err := env.st.ListCaseItemsByRun(env.ctx, ve.runID)
	require.NoError(t, err)
	hypIDs := map[string]bool{}
	evidenceItemIDs := map[string]bool{}
	for _, item := range caseItems {
		switch item.Kind {
		case domain.CaseHypothesis:
			hypIDs[item.ID] = true
			require.Equal(t, domain.CaseTrustDerived, item.Trust)
			require.Equal(t, domain.CaseStatusOpen, item.Status)
			require.Equal(t, ve.nodeID, item.ProvenanceNode)
			var content map[string]any
			require.NoError(t, json.Unmarshal([]byte(item.ContentJSON), &content))
			require.Equal(t, ve.patch.ID, content["patch_id"])
			require.Equal(t, "CVE-2024-9001", content["cve_id"])
			require.NotEmpty(t, content["path"])
			require.NotZero(t, content["line"])
			require.NotEmpty(t, content["confidence"])
			require.Contains(t, item.ArtifactRefsJSON, result.EvidenceArtifactID)
		case domain.CaseObservation:
			evidenceItemIDs[item.ID] = true
			require.Equal(t, domain.CaseTrustDerived, item.Trust)
			require.Equal(t, domain.CaseStatusOpen, item.Status)
		}
	}
	require.Len(t, hypIDs, len(result.Hypotheses))
	for _, hypID := range result.Hypotheses {
		require.True(t, hypIDs[hypID], "hypothesis %s must be stored", hypID)
		links, err := env.st.ListCaseLinks(env.ctx, hypID)
		require.NoError(t, err)
		foundEvidenceLink := false
		for _, link := range links {
			if link.Kind == domain.CaseLinkEvidenceFor && link.ToCaseID == hypID && evidenceItemIDs[link.FromCaseID] {
				foundEvidenceLink = true
			}
		}
		require.True(t, foundEvidenceLink, "hypothesis %s must link evidence_for", hypID)
	}

	// Candidate-only: no verified/promoted findings are auto-created.
	verifiedFindings, err := env.st.ListFindingsByEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	require.Empty(t, verifiedFindings)

	// Rerun is idempotent for hits, source findings, hypotheses, evidence.
	findingsBefore := totalFindings
	caseItemsBefore := len(caseItems)
	result2, err := ve.variants.FindVariants(env.ctx, req)
	require.NoError(t, err)
	require.Equal(t, len(result.Hits), len(result2.Hits))
	for i := range result.Hits {
		require.Equal(t, result.Hits[i].SourceFindingID, result2.Hits[i].SourceFindingID)
		require.Equal(t, result.Hits[i].SourceAssetID, result2.Hits[i].SourceAssetID)
		require.Equal(t, result.Hits[i].Line, result2.Hits[i].Line)
	}
	require.Equal(t, result.Hypotheses, result2.Hypotheses)
	require.Equal(t, result.EvidenceArtifactID, result2.EvidenceArtifactID)
	totalAfter := 0
	for _, asset := range []*domain.SourceAsset{vuln, patched, other, unrelated} {
		for _, f := range env.findingsByAsset(asset.ID) {
			if f.Kind == "variant" {
				totalAfter++
			}
		}
	}
	require.Equal(t, findingsBefore, totalAfter)
	caseItemsAfter, err := env.st.ListCaseItemsByRun(env.ctx, ve.runID)
	require.NoError(t, err)
	require.Equal(t, caseItemsBefore, len(caseItemsAfter))
	evsAfter, err := env.st.ListEvidenceByRun(env.ctx, ve.runID)
	require.NoError(t, err)
	require.Len(t, evsAfter, 1)

	// Event payload contains counts/IDs only, no source content.
	events, err := env.st.ListEventsByKindAndActor(env.ctx, "research_patch_variant_completed", env.engID)
	require.NoError(t, err)
	require.Len(t, events, 2)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(events[1].PayloadJSON), &payload))
	require.Equal(t, ve.patch.ID, payload["patch_id"])
	require.Equal(t, "CVE-2024-9001", payload["cve_id"])
	require.NotNil(t, payload["hits"])
	require.NotContains(t, events[1].PayloadJSON, "strcpy")
	require.NotContains(t, events[1].PayloadJSON, "strncpy")
	require.NotContains(t, events[1].PayloadJSON, "copy_name")

	// Actions cap counter consumed once per analysis.
	actions, err := env.st.GetCapCounter(env.ctx, env.engID, ve.runID, domain.CapMetricActions)
	require.NoError(t, err)
	require.Equal(t, 2, actions)
}

func TestPatchVariantValidationCapsAndLowConfidence(t *testing.T) {
	ve := newVariantTestEnv(t)
	env := ve.env

	// Request validation requires exactly one patch_id/cve_id and scoped ids.
	_, err := ve.variants.FindVariants(env.ctx, VariantRequest{EngagementID: env.engID, RunID: ve.runID})
	require.ErrorIs(t, err, ErrVariantRequestInvalid)
	_, err = ve.variants.FindVariants(env.ctx, VariantRequest{
		EngagementID: env.engID, RunID: ve.runID, PatchID: ve.patch.ID, CVEID: "CVE-2024-9001",
	})
	require.ErrorIs(t, err, ErrVariantRequestInvalid)
	_, err = ve.variants.FindVariants(env.ctx, VariantRequest{
		EngagementID: env.engID, RunID: ve.runID, CVEID: "CVE-2099-0001",
	})
	require.Error(t, err)
	_, err = ve.variants.FindVariants(env.ctx, VariantRequest{
		EngagementID: env.engID, RunID: ve.runID, PatchID: ve.patch.ID,
		SourceAssetIDs: []string{"missing-asset"},
	})
	require.ErrorIs(t, err, ErrScopeDenied)
	env.createEngagement("eng-u5-other", domain.EngagementActive, env.now.Add(-time.Hour), env.now.Add(time.Hour))
	require.NoError(t, env.st.CreateSourceAsset(env.ctx, domain.SourceAsset{
		ID: "asset-u5-other-eng", EngagementID: "eng-u5-other",
		Kind: domain.SourceKindArchive, Status: domain.SourceStatusUploaded,
	}))
	_, err = ve.variants.FindVariants(env.ctx, VariantRequest{
		EngagementID: env.engID, RunID: ve.runID, PatchID: ve.patch.ID,
		SourceAssetIDs: []string{"asset-u5-other-eng"},
	})
	require.ErrorIs(t, err, ErrScopeDenied)
	actions, err := env.st.GetCapCounter(env.ctx, env.engID, ve.runID, domain.CapMetricActions)
	require.NoError(t, err)
	require.Zero(t, actions, "validation failures must not consume cap action")

	// Low symbol-only confidence: a function named after a removed pattern
	// token with no significant removed-line token overlap.
	low := ingestCustomAsset(t, env, "variant-low", CloneFile{
		Path:    "go/low.go",
		Content: []byte("package low\n\nfunc strcpy(x string) {\n}\n"),
	})
	lowRes, err := ve.variants.FindVariants(env.ctx, VariantRequest{
		EngagementID: env.engID, RunID: "run-low", PatchID: ve.patch.ID,
		SourceAssetIDs: []string{low.ID},
	})
	require.NoError(t, err)
	require.NotEmpty(t, lowRes.Hits)
	foundLow := false
	for _, hit := range lowRes.Hits {
		if hit.Confidence == "low" {
			foundLow = true
			require.Equal(t, low.ID, hit.SourceAssetID)
			require.Equal(t, "go/low.go", hit.FilePath)
			require.Equal(t, 3, hit.Line)
			require.Contains(t, hit.Reason, "go/low.go:3")
		}
	}
	require.True(t, foundLow, "symbol-only match should yield low confidence hit")

	// MaxHits truncates deterministic sorted results and marks Truncated.
	vuln := ingestCustomAsset(t, env, "variant-vuln", CloneFile{
		Path: "c/copy.c", Content: readTestFixture(t, "variant-fixture/vulnerable/copy.c"),
	})
	_ = vuln
	capped, err := ve.variants.FindVariants(env.ctx, VariantRequest{
		EngagementID: env.engID, RunID: "run-cap-hits", PatchID: ve.patch.ID, MaxHits: 1,
	})
	require.NoError(t, err)
	require.Len(t, capped.Hits, 1)
	require.True(t, capped.Truncated)
	require.Equal(t, "high", capped.Hits[0].Confidence)

	// Actions cap exhausted: second call fails closed and records cap event.
	capVe := newVariantTestEnvWithCaps(t, `{"max_actions":1}`)
	capEnv := capVe.env
	runID := "run-cap"
	_, err = capVe.variants.FindVariants(capEnv.ctx, VariantRequest{
		EngagementID: capEnv.engID, RunID: runID, NodeID: "node-cap", CVEID: "CVE-2024-9001",
	})
	require.NoError(t, err)
	afterFirst, err := capEnv.st.GetCapCounter(capEnv.ctx, capEnv.engID, runID, domain.CapMetricActions)
	require.NoError(t, err)
	require.Equal(t, 1, afterFirst)
	findingsAfterFirst := 0
	assets, err := capEnv.st.ListSourceAssetsByEngagement(capEnv.ctx, capEnv.engID)
	require.NoError(t, err)
	for _, asset := range assets {
		for _, f := range capEnv.findingsByAsset(asset.ID) {
			if f.Kind == "variant" {
				findingsAfterFirst++
			}
		}
	}
	_, err = capVe.variants.FindVariants(capEnv.ctx, VariantRequest{
		EngagementID: capEnv.engID, RunID: runID, NodeID: "node-cap", CVEID: "CVE-2024-9001",
	})
	require.Error(t, err)
	require.ErrorIs(t, err, ErrCapReached)
	require.ErrorIs(t, err, policy.ErrCapExceeded)
	afterSecond, err := capEnv.st.GetCapCounter(capEnv.ctx, capEnv.engID, runID, domain.CapMetricActions)
	require.NoError(t, err)
	require.Equal(t, 1, afterSecond)
	findingsAfterSecond := 0
	for _, asset := range assets {
		for _, f := range capEnv.findingsByAsset(asset.ID) {
			if f.Kind == "variant" {
				findingsAfterSecond++
			}
		}
	}
	require.Equal(t, findingsAfterFirst, findingsAfterSecond, "failed cap check must not create side effects")
	events, err := capEnv.st.ListEventsByKindAndActor(capEnv.ctx, "cap_reached", capEnv.engID)
	require.NoError(t, err)
	require.Len(t, events, 1)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &payload))
	require.Equal(t, "actions", payload["metric"])
	require.Equal(t, float64(1), payload["limit"])
	require.Equal(t, "node-cap", payload["node_id"])
	require.NotContains(t, events[0].PayloadJSON, "strcpy")

	// Unused import guard for strings while asserting reason formatting.
	require.True(t, strings.Contains(capped.Hits[0].Reason, ":"))
}
