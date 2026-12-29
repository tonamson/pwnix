package engine

import (
	"context"
	"encoding/json"
	"net"
	"strings"

	"github.com/google/uuid"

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

	var created, updated, edges int
	switch toolName {
	case "subfinder":
		var parsed reconSubfinderOutput
		if json.Unmarshal([]byte(output), &parsed) != nil {
			return
		}
		for _, h := range parsed.Hosts {
			_, c, u := e.upsertDomainAsset(ctx, engagementID, idx, h.Host, "", reconAssetSourcePrefix+"subfinder")
			switch {
			case c:
				created++
			case u:
				updated++
			}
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
				switch {
				case c:
					created++
				case u:
					updated++
				}
				ipID, c2, _ := e.upsertIPAsset(ctx, engagementID, idx, ip, reconAssetSourcePrefix+"dnsx")
				if c2 {
					created++
				}
				if domID != "" && ipID != "" && e.ensureReconResolveEdge(ctx, engagementID, edgeSeen, domID, ipID) {
					edges++
				}
			}
		}
	default:
		return
	}

	if created == 0 && updated == 0 && edges == 0 {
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
	})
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
