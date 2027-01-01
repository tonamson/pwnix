package engine

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

func newReconTopoEngine(t *testing.T) (*Engine, *store.Store) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, fmt.Sprintf("%s/rt.db", t.TempDir()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	e := &Engine{Store: st, Now: func() time.Time { return now }}
	return e, st
}

func seedReconEngagement(t *testing.T, st *store.Store) string {
	t.Helper()
	now := time.Now().UTC()
	id := uuid.NewString()
	require.NoError(t, st.CreateEngagement(context.Background(), domain.Engagement{
		ID: id, Name: "recon-topo", Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now,
	}))
	return id
}

func reconRun(engID string) *domain.Run {
	return &domain.Run{ID: uuid.NewString(), EngagementID: engID}
}

func TestIngestReconTopologySubfinderCreatesDomainAssets(t *testing.T) {
	ctx := context.Background()
	e, st := newReconTopoEngine(t)
	engID := seedReconEngagement(t, st)

	out := `{"parser":"subfinder","hosts":[{"host":"www.example.com","source":"crtsh"},{"host":"api.example.com","source":"otx"}]}`
	e.ingestReconTopology(ctx, reconRun(engID), nil, "subfinder", out)

	assets, err := st.ListAssetsByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Len(t, assets, 2)
	byName := map[string]domain.Asset{}
	for _, a := range assets {
		byName[a.Name] = a
		require.Equal(t, domain.AssetDomain, a.Kind)
		require.Equal(t, reconAssetStatus, a.Status)
		require.Equal(t, reconAssetSourcePrefix+"subfinder", a.Source)
	}
	require.Contains(t, byName, "www.example.com")
	require.Contains(t, byName, "api.example.com")
	require.Equal(t, "www.example.com", byName["www.example.com"].Hostname)
}

func TestIngestReconTopologySubfinderDedupesOnRerun(t *testing.T) {
	ctx := context.Background()
	e, st := newReconTopoEngine(t)
	engID := seedReconEngagement(t, st)

	out := `{"parser":"subfinder","hosts":[{"host":"www.example.com","source":"crtsh"}]}`
	e.ingestReconTopology(ctx, reconRun(engID), nil, "subfinder", out)
	e.ingestReconTopology(ctx, reconRun(engID), nil, "subfinder", out)

	assets, err := st.ListAssetsByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Len(t, assets, 1, "repeat recon must not duplicate assets")
}

func TestIngestReconTopologyDNSXResolvesToIPAndEdge(t *testing.T) {
	ctx := context.Background()
	e, st := newReconTopoEngine(t)
	engID := seedReconEngagement(t, st)

	// Subdomain discovered first.
	e.ingestReconTopology(ctx, reconRun(engID), nil, "subfinder",
		`{"parser":"subfinder","hosts":[{"host":"www.example.com","source":"crtsh"}]}`)
	// dnsx resolves it to an IP.
	e.ingestReconTopology(ctx, reconRun(engID), nil, "dnsx",
		`{"parser":"dnsx","records":[{"domain":"www.example.com","type":"A","value":"93.184.216.34"}]}`)

	topo, err := st.GetTopology(ctx, engID)
	require.NoError(t, err)

	var dom, ip *domain.Asset
	for i := range topo.Assets {
		switch topo.Assets[i].Kind {
		case domain.AssetDomain:
			dom = &topo.Assets[i]
		case domain.AssetIP:
			ip = &topo.Assets[i]
		}
	}
	require.NotNil(t, dom, "domain asset present")
	require.NotNil(t, ip, "ip asset created from dnsx")
	require.Equal(t, "93.184.216.34", dom.IP, "resolved IP recorded on the domain asset")
	require.Equal(t, "93.184.216.34", ip.Name)

	require.Len(t, topo.Edges, 1)
	require.Equal(t, reconResolvesEdgeKind, topo.Edges[0].Kind)
	require.Equal(t, dom.ID, topo.Edges[0].FromAssetID)
	require.Equal(t, ip.ID, topo.Edges[0].ToAssetID)
}

func TestIngestReconTopologyDNSXDedupesEdgesOnRerun(t *testing.T) {
	ctx := context.Background()
	e, st := newReconTopoEngine(t)
	engID := seedReconEngagement(t, st)

	out := `{"parser":"dnsx","records":[{"domain":"www.example.com","type":"A","value":"93.184.216.34"}]}`
	e.ingestReconTopology(ctx, reconRun(engID), nil, "dnsx", out)
	e.ingestReconTopology(ctx, reconRun(engID), nil, "dnsx", out)

	topo, err := st.GetTopology(ctx, engID)
	require.NoError(t, err)
	require.Len(t, topo.Edges, 1, "repeat resolve must not duplicate edges")
	// One domain + one IP asset, no duplicates.
	require.Len(t, topo.Assets, 2)
}

func TestIngestReconTopologyIgnoresInvalidAndNonResolvingRecords(t *testing.T) {
	ctx := context.Background()
	e, st := newReconTopoEngine(t)
	engID := seedReconEngagement(t, st)

	// Non-A/AAAA records and a malformed IP must be skipped without creating
	// bogus assets or edges.
	e.ingestReconTopology(ctx, reconRun(engID), nil, "dnsx",
		`{"parser":"dnsx","records":[{"domain":"www.example.com","type":"CNAME","value":"edge.example.net"},{"domain":"bad.example.com","type":"A","value":"not-an-ip"}]}`)

	topo, err := st.GetTopology(ctx, engID)
	require.NoError(t, err)
	require.Empty(t, topo.Edges)
	for _, a := range topo.Assets {
		require.NotEqual(t, domain.AssetIP, a.Kind, "no IP asset from an invalid value")
	}
}

func TestIngestReconTopologyBestEffortGuards(t *testing.T) {
	ctx := context.Background()
	e, st := newReconTopoEngine(t)
	engID := seedReconEngagement(t, st)

	// Empty output, unknown tool, and malformed JSON are all no-ops.
	e.ingestReconTopology(ctx, reconRun(engID), nil, "subfinder", "")
	e.ingestReconTopology(ctx, reconRun(engID), nil, "httpx", `{"hosts":[{"host":"x.example.com"}]}`)
	e.ingestReconTopology(ctx, reconRun(engID), nil, "subfinder", `{not json`)
	e.ingestReconTopology(ctx, &domain.Run{ID: uuid.NewString()}, nil, "subfinder",
		`{"parser":"subfinder","hosts":[{"host":"x.example.com"}]}`) // empty engagement id

	assets, err := st.ListAssetsByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Empty(t, assets)
}

func TestIngestReconTopologyEmitsSightingsAndCoverage(t *testing.T) {
	ctx := context.Background()
	e, st := newReconTopoEngine(t)
	engID := seedReconEngagement(t, st)
	run := reconRun(engID)

	e.ingestReconTopology(ctx, run, nil, "subfinder",
		`{"parser":"subfinder","hosts":[{"host":"www.example.com","source":"crtsh"},{"host":"api.example.com","source":"otx"}]}`)

	assets, err := st.ListAssetsByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Len(t, assets, 2)

	sights, err := st.ListAssetSightingsByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Len(t, sights, 2, "one sighting per observed asset")
	seen := map[string]bool{}
	for _, s := range sights {
		require.Equal(t, run.ID, s.RunID)
		require.Equal(t, engID, s.EngagementID)
		seen[s.AssetID] = true
	}
	for _, a := range assets {
		require.True(t, seen[a.ID], "asset %s must have a sighting", a.Name)
	}

	// Scope contract: recon assets are unsegmented, so coverage Scope == the
	// asset's SegmentID (""). One coverage row per (run, segment scanned).
	cov, err := st.ListReconCoverageByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Len(t, cov, 1)
	require.Equal(t, run.ID, cov[0].RunID)
	require.Equal(t, "", cov[0].Scope, "Scope must equal the observed assets' SegmentID")
}

func TestIngestReconTopologySightingsIdempotentSameRun(t *testing.T) {
	ctx := context.Background()
	e, st := newReconTopoEngine(t)
	engID := seedReconEngagement(t, st)
	run := reconRun(engID)

	out := `{"parser":"subfinder","hosts":[{"host":"www.example.com","source":"crtsh"}]}`
	e.ingestReconTopology(ctx, run, nil, "subfinder", out)
	e.ingestReconTopology(ctx, run, nil, "subfinder", out) // same run, re-observe

	sights, err := st.ListAssetSightingsByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Len(t, sights, 1, "re-running same pass for same run must not double-log")
	cov, err := st.ListReconCoverageByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Len(t, cov, 1)
}

func TestIngestReconTopologySightingPerRun(t *testing.T) {
	ctx := context.Background()
	e, st := newReconTopoEngine(t)
	engID := seedReconEngagement(t, st)

	out := `{"parser":"subfinder","hosts":[{"host":"www.example.com","source":"crtsh"}]}`
	e.ingestReconTopology(ctx, reconRun(engID), nil, "subfinder", out)
	e.ingestReconTopology(ctx, reconRun(engID), nil, "subfinder", out) // different run re-observes same asset

	sights, err := st.ListAssetSightingsByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Len(t, sights, 2, "each run that observes the asset logs a sighting, even if the asset is unchanged")
	cov, err := st.ListReconCoverageByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Len(t, cov, 2, "each run that scanned the scope logs coverage")
}

func TestIsReconTopologyTool(t *testing.T) {
	require.True(t, isReconTopologyTool("subfinder"))
	require.True(t, isReconTopologyTool("dnsx"))
	require.False(t, isReconTopologyTool("httpx"))
	require.False(t, isReconTopologyTool("nuclei_scan"))
}

func TestIngestReconTopologySeedsInScopeReconLeads(t *testing.T) {
	h := newHarness(t)
	h.seedAll(10000) // scope rule: domain example.com (matches it and subdomains)
	run, node := newInternalRunNode(h, agents.RoleRecon)

	h.eng.ingestReconTopology(h.ctx, run, node, "subfinder",
		`{"parser":"subfinder","hosts":[{"host":"api.example.com","source":"crtsh"},{"host":"out.evil.test","source":"crtsh"}]}`)

	items, err := h.st.ListCampaignCoverageItems(h.ctx, testEngagementID)
	require.NoError(t, err)

	leadHosts := map[string]domain.CoverageStatus{}
	for _, it := range items {
		if it.Kind == domain.CoverageReconLead {
			leadHosts[it.DedupeKey] = it.Status
		}
	}
	require.Contains(t, leadHosts, "api.example.com", "in-scope subdomain seeds a recon lead")
	require.Equal(t, domain.CoverageUntested, leadHosts["api.example.com"])
	require.NotContains(t, leadHosts, "out.evil.test", "out-of-scope host must not seed a lead")
}

func TestIngestReconTopologyReconLeadsDedupeOnRerun(t *testing.T) {
	h := newHarness(t)
	h.seedAll(10000)
	run, node := newInternalRunNode(h, agents.RoleRecon)

	out := `{"parser":"subfinder","hosts":[{"host":"api.example.com","source":"crtsh"}]}`
	h.eng.ingestReconTopology(h.ctx, run, node, "subfinder", out)
	h.eng.ingestReconTopology(h.ctx, run, node, "subfinder", out)

	items, err := h.st.ListCampaignCoverageItems(h.ctx, testEngagementID)
	require.NoError(t, err)
	count := 0
	for _, it := range items {
		if it.Kind == domain.CoverageReconLead && it.DedupeKey == "api.example.com" {
			count++
		}
	}
	require.Equal(t, 1, count, "repeat recon must not duplicate the lead")
}
