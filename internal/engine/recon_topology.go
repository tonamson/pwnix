package engine

import (
	"context"
	"encoding/json"
	"net"
	"strings"

	"github.com/google/uuid"

	"pwnix/internal/campaign"
	"pwnix/internal/domain"
)

// Recon → topology ingest. subfinder and dnsx produce normalized JSON that this
// engine turns into engagement topology so the Network map auto-populates with
// discovered subdomains and their resolved IPs, instead of staying empty until
// an operator curates assets by hand. The write path is engine-internal (not
// the operator-only POST /engagements/{id}/assets API) and mirrors the lab-VM
// asset registration in internal/services: derived, best-effort, non-fatal.

const (
	// reconAssetSourcePrefix marks assets the engine derived from recon output,
	// so operators can tell auto-discovered assets from curated ones.
	reconAssetSourcePrefix = "recon:"
	// reconAssetStatus marks an asset first learned from passive recon.
	reconAssetStatus = "discovered"
	// reconResolvesEdgeKind links a domain asset to an IP it resolved to.
	reconResolvesEdgeKind = "resolves_to"
	// reconMaxLeadsPerIngest bounds how many in-scope recon-lead coverage
	// candidates a single tool result may seed, so a large subdomain set cannot
	// flood the coverage ledger in one hot-path call.
	reconMaxLeadsPerIngest = 200
)

// isReconTopologyTool reports whether a successfully executed tool's normalized
// output should feed the engagement topology. subfinder discovers subdomains;
// dnsx resolves hostnames to IP addresses.
func isReconTopologyTool(toolName string) bool {
	switch toolName {
	case "subfinder", "dnsx":
		return true
	}
	return false
}

type reconSubfinderHost struct {
	Host   string `json:"host"`
	Source string `json:"source"`
}

type reconSubfinderOutput struct {
	Parser string               `json:"parser"`
	Hosts  []reconSubfinderHost `json:"hosts"`
}

type reconDNSXRecord struct {
	Domain string `json:"domain"`
	Type   string `json:"type"`
	Value  string `json:"value"`
}

type reconDNSXOutput struct {
	Parser  string            `json:"parser"`
	Records []reconDNSXRecord `json:"records"`
}

// reconAssetIndex indexes an engagement's current assets by kind+name so repeat
// recon runs refresh existing assets instead of creating duplicates (the assets
// table has no unique constraint on name).
type reconAssetIndex struct {
	byKey map[string]*domain.Asset
}

func reconAssetKey(kind domain.AssetKind, name string) string {
	return string(kind) + "|" + strings.ToLower(strings.TrimSpace(name))
}

func newReconAssetIndex(assets []domain.Asset) *reconAssetIndex {
	idx := &reconAssetIndex{byKey: make(map[string]*domain.Asset, len(assets))}
	for i := range assets {
		a := assets[i]
		idx.byKey[reconAssetKey(a.Kind, a.Name)] = &a
	}
	return idx
}

func reconEdgeKey(from, to string) string { return from + "->" + to }

func newReconResolveEdgeSet(edges []domain.AssetEdge) map[string]bool {
	seen := make(map[string]bool, len(edges))
	for _, ed := range edges {
		if ed.Kind == reconResolvesEdgeKind {
			seen[reconEdgeKey(ed.FromAssetID, ed.ToAssetID)] = true
		}
	}
	return seen
}

// normalizeReconAssetName lowercases a hostname and strips a trailing dot. The
// upstream parsers already bound and validate hosts; this is a defensive second
// pass so a malformed value is skipped rather than rejected by the store.
func normalizeReconAssetName(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

// ingestReconTopology best-effort upserts subdomains discovered by subfinder and
// the IPs dnsx resolved them to into the engagement topology. It never fails the
// tool result: the topology is a derived convenience view, not an authority, so
// any error here is swallowed.
func (e *Engine) ingestReconTopology(ctx context.Context, run *domain.Run, node *domain.Node, toolName, output string) {
	if e == nil || e.Store == nil || run == nil {
		return
	}
	engagementID := strings.TrimSpace(run.EngagementID)
	output = strings.TrimSpace(output)
	if engagementID == "" || output == "" {
		return
	}

	existing, err := e.Store.ListAssetsByEngagement(ctx, engagementID)
	if err != nil {
		return
	}
	idx := newReconAssetIndex(existing)

	// Scope guard: in-scope discovered hosts also seed untested recon-lead
	// coverage candidates so a worker can pick them up as follow-up attack
	// surface. Out-of-scope discoveries stay in the topology for visibility but
	// never become actionable leads. A nil matcher (empty/invalid scope) fails
	// closed, so nothing is seeded.
	matcher := newAssetScopeMatcher(ctx, e, engagementID)
	cov := e.effectiveCoverageService()
	leadBudget := reconMaxLeadsPerIngest

	var created, updated, edges, leads int
	observed := map[string]bool{} // asset ids recon saw this pass → sightings + coverage
	seedLead := func(host string) {
		if cov == nil || leadBudget <= 0 {
			return
		}
		host = normalizeReconAssetName(host)
		if host == "" {
			return
		}
		if res := matcher.CheckHostAnyPort(host); !res.Allowed {
			return
		}
		leadBudget--
		if e.seedReconLead(ctx, cov, engagementID, run, node, host) {
			leads++
		}
	}
	switch toolName {
	case "subfinder":
		var parsed reconSubfinderOutput
		if json.Unmarshal([]byte(output), &parsed) != nil {
			return
		}
		for _, h := range parsed.Hosts {
			id, c, u := e.upsertDomainAsset(ctx, engagementID, idx, h.Host, "", reconAssetSourcePrefix+"subfinder")
			if id != "" {
				observed[id] = true
			}
			switch {
			case c:
				created++
			case u:
				updated++
			}
			seedLead(h.Host)
		}
	case "dnsx":
		var parsed reconDNSXOutput
		if json.Unmarshal([]byte(output), &parsed) != nil {
			return
		}
		existingEdges, _ := e.Store.ListAssetEdgesByEngagement(ctx, engagementID)
		edgeSeen := newReconResolveEdgeSet(existingEdges)
		for _, rec := range parsed.Records {
			switch strings.ToUpper(strings.TrimSpace(rec.Type)) {
			case "A", "AAAA":
				ip := strings.TrimSpace(rec.Value)
				if net.ParseIP(ip) == nil {
					continue
				}
				domID, c, u := e.upsertDomainAsset(ctx, engagementID, idx, rec.Domain, ip, reconAssetSourcePrefix+"dnsx")
				if domID != "" {
					observed[domID] = true
				}
				switch {
				case c:
					created++
				case u:
					updated++
				}
				ipID, c2, _ := e.upsertIPAsset(ctx, engagementID, idx, ip, reconAssetSourcePrefix+"dnsx")
				if ipID != "" {
					observed[ipID] = true
				}
				if c2 {
					created++
				}
				if domID != "" && ipID != "" && e.ensureReconResolveEdge(ctx, engagementID, edgeSeen, domID, ipID) {
					edges++
				}
				seedLead(rec.Domain)
			}
		}
	default:
		return
	}

	e.emitReconObservations(ctx, engagementID, run, idx, observed)

	if created == 0 && updated == 0 && edges == 0 && leads == 0 {
		return
	}
	nodeID := ""
	if node != nil {
		nodeID = node.ID
	}
	_ = e.appendEvent(ctx, &run.ID, nodeID, "topology_recon_ingested", domain.EventActorSystem, toolName, map[string]any{
		"engagement_id":  engagementID,
		"tool_name":      toolName,
		"assets_created": created,
		"assets_updated": updated,
		"edges_created":  edges,
		"leads_seeded":   leads,
	})
}

// reconObsNS namespaces the deterministic sighting/coverage ids below.
var reconObsNS = uuid.MustParse("5f9b6d2a-1e3c-4a7b-9c0d-6e2f1a8b4c30")

// reconObsID derives a stable id from a tag + keys so a repeated recon pass for
// the same (run, asset) or (run, scope) re-derives the same primary key and the
// append-only insert conflicts instead of double-logging.
func reconObsID(tag, a, b string) string {
	return uuid.NewSHA1(reconObsNS, []byte(tag+"\x00"+a+"\x00"+b)).String()
}

// emitReconObservations appends one AssetSighting per asset observed in the run
// and one ReconCoverage per distinct segment those assets sit in (Scope ==
// asset.SegmentID; recon-discovered assets are unsegmented, so Scope is ""). A
// later derivation reads these to mark an asset absent only across runs that
// truly scanned its scope. Best-effort and idempotent: writes use deterministic
// ids so a replayed pass conflicts on the primary key, and any error (conflict
// or otherwise) is swallowed — a log write must never fail recon.
func (e *Engine) emitReconObservations(ctx context.Context, engagementID string, run *domain.Run, idx *reconAssetIndex, observed map[string]bool) {
	runID := ""
	if run != nil {
		runID = strings.TrimSpace(run.ID)
	}
	if runID == "" || len(observed) == 0 {
		return
	}
	segByAsset := make(map[string]string, len(idx.byKey))
	for _, a := range idx.byKey {
		segByAsset[a.ID] = a.SegmentID
	}
	now := e.now()
	scopes := map[string]bool{}
	for id := range observed {
		_ = e.Store.CreateAssetSighting(ctx, domain.AssetSighting{
			ID:           reconObsID("sighting", runID, id),
			EngagementID: engagementID,
			AssetID:      id,
			RunID:        runID,
			At:           now,
		})
		scopes[segByAsset[id]] = true
	}
	for scope := range scopes {
		_ = e.Store.CreateReconCoverage(ctx, domain.ReconCoverage{
			ID:           reconObsID("coverage", runID, scope),
			EngagementID: engagementID,
			RunID:        runID,
			Scope:        scope,
			At:           now,
		})
	}
}

// seedReconLead upserts one untested recon-lead coverage candidate for an
// in-scope host so a worker can pick it up as follow-up attack surface.
// AddCandidate enforces the trust boundary (untested only, dedupe by host,
// bounded/redacted metadata); callers must have already checked scope.
func (e *Engine) seedReconLead(ctx context.Context, cov *campaign.CoverageService, engagementID string, run *domain.Run, node *domain.Node, host string) bool {
	runID := ""
	if run != nil {
		runID = run.ID
	}
	nodeID := ""
	if node != nil {
		nodeID = node.ID
	}
	_, err := cov.AddCandidate(ctx, campaign.CoverageCandidate{
		EngagementID: engagementID,
		RunID:        runID,
		NodeID:       nodeID,
		Kind:         domain.CoverageReconLead,
		DedupeKey:    host,
		Title:        host,
		Source:       "recon",
		Metadata: map[string]any{
			"origin":     "recon_topology",
			"asset_kind": string(domain.AssetDomain),
			"host":       host,
		},
	})
	return err == nil
}

// upsertDomainAsset creates or refreshes a domain asset for host. When ip is
// non-empty it is recorded on the asset. It returns the asset ID and whether it
// was created or updated.
func (e *Engine) upsertDomainAsset(ctx context.Context, engagementID string, idx *reconAssetIndex, host, ip, source string) (id string, created, updated bool) {
	host = normalizeReconAssetName(host)
	if host == "" {
		return "", false, false
	}
	return e.upsertReconAsset(ctx, engagementID, idx, domain.AssetDomain, host, host, ip, source)
}

// upsertIPAsset creates or refreshes an IP asset for ip.
func (e *Engine) upsertIPAsset(ctx context.Context, engagementID string, idx *reconAssetIndex, ip, source string) (id string, created, updated bool) {
	ip = strings.TrimSpace(ip)
	if net.ParseIP(ip) == nil {
		return "", false, false
	}
	return e.upsertReconAsset(ctx, engagementID, idx, domain.AssetIP, ip, "", ip, source)
}

func (e *Engine) upsertReconAsset(ctx context.Context, engagementID string, idx *reconAssetIndex, kind domain.AssetKind, name, hostname, ip, source string) (id string, created, updated bool) {
	now := e.now()
	key := reconAssetKey(kind, name)
	if a, ok := idx.byKey[key]; ok {
		changed := false
		if ip != "" && a.IP != ip {
			a.IP = ip
			changed = true
		}
		if a.LastSeen.Before(now) {
			a.LastSeen = now
			changed = true
		}
		if !changed {
			return a.ID, false, false
		}
		a.UpdatedAt = now
		if err := e.Store.UpdateAsset(ctx, *a); err != nil {
			return a.ID, false, false
		}
		return a.ID, false, true
	}
	a := domain.Asset{
		ID:           uuid.NewString(),
		EngagementID: engagementID,
		Kind:         kind,
		Name:         name,
		Hostname:     hostname,
		IP:           ip,
		Status:       reconAssetStatus,
		Source:       source,
		FirstSeen:    now,
		LastSeen:     now,
	}
	if err := e.Store.CreateAsset(ctx, a); err != nil {
		return "", false, false
	}
	stored := a
	idx.byKey[key] = &stored
	return a.ID, true, false
}

// ensureReconResolveEdge records a domain→IP resolves_to edge once, skipping any
// edge already present in seen.
func (e *Engine) ensureReconResolveEdge(ctx context.Context, engagementID string, seen map[string]bool, from, to string) bool {
	k := reconEdgeKey(from, to)
	if seen[k] {
		return false
	}
	edge := domain.AssetEdge{
		ID:           uuid.NewString(),
		EngagementID: engagementID,
		FromAssetID:  from,
		ToAssetID:    to,
		Kind:         reconResolvesEdgeKind,
	}
	if err := e.Store.CreateAssetEdge(ctx, edge); err != nil {
		return false
	}
	seen[k] = true
	return true
}
