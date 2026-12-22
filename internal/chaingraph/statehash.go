package chaingraph

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
)

// Canonical impact state hash specification (v1).
//
// The preimage is a domain-separated, length-prefixed binary encoding:
//
//	"rt-impact-state-v1\x00"
//	LP("engagement_id", engagement_id)
//	LP("verified_node_count", decimal(len(verified nodes)))
//	for each verified node sorted by node ID:
//	  LP("node_id", id) LP("node_kind", kind) LP("node_ref_id", ref_id)
//	  LP("node_verified", "true")
//	  LP("node_evidence_count", decimal(len(sorted unique evidence_refs)))
//	  for each evidence ref sorted: LP("node_evidence_ref", ref)
//	LP("verified_edge_count", decimal(len(verified edges)))
//	for each verified edge sorted by edge ID:
//	  LP("edge_id", id) LP("edge_from", from_node_id) LP("edge_to", to_node_id)
//	  LP("edge_kind", kind) LP("edge_verified", "true")
//	  LP("edge_evidence_count", decimal(len(sorted unique evidence_refs)))
//	  for each evidence ref sorted: LP("edge_evidence_ref", ref)
//	LP("verified_impact_ref_count", decimal(len(sorted unique refs)))
//	for each ref sorted: LP("verified_impact_ref", ref)
//
// LP(tag, value) = uint64be(len(tag)) || tag || uint64be(len(value)) || value.
// The output is "sha256:" + hex(sha256(preimage)).
//
// Only verified (Verified=true) graph nodes and edges and VerifiedImpactRefs
// enter the preimage. Candidate-only additions/changes therefore do not change
// the verified-progress hash. Volatile fields (labels, metadata_json with
// updated_at/timestamps/random IDs, ordering, duplicate evidence refs) are
// excluded; the state hash is stable across rebuilds/restarts. All input rows
// must belong to the engagement; duplicates and unknown/malformed values fail
// closed. The empty verified graph is valid and deterministic.
const (
	StateHashSpecVersion     = "rt-impact-state-v1"
	StateHashDomainSeparator = StateHashSpecVersion + "\x00"
)

// StateHashInput is the canonical snapshot input for CanonicalStateHash.
type StateHashInput struct {
	EngagementID       string       `json:"engagement_id"`
	Nodes              []ImpactNode `json:"nodes"`
	Edges              []ImpactEdge `json:"edges"`
	VerifiedImpactRefs []string     `json:"verified_impact_refs"`
}

func writeStateHashLP(h interface{ Write([]byte) (int, error) }, tag, value string) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(len(tag)))
	_, _ = h.Write(buf[:])
	_, _ = h.Write([]byte(tag))
	binary.BigEndian.PutUint64(buf[:], uint64(len(value)))
	_, _ = h.Write(buf[:])
	_, _ = h.Write([]byte(value))
}

// CanonicalStateHash validates the graph snapshot and returns the deterministic
// "sha256:<64 hex>" canonical verified-progress state hash documented above.
func CanonicalStateHash(in StateHashInput) (string, error) {
	if !validImpactGraphID(in.EngagementID) {
		return "", fmt.Errorf("%w: engagement_id is required", ErrInvalidImpactGraph)
	}
	engagementID := in.EngagementID

	nodesByID := make(map[string]ImpactNode, len(in.Nodes))
	for _, raw := range in.Nodes {
		if raw.EngagementID != engagementID {
			return "", crossEngagementError()
		}
		n, err := normalizeImpactNode(raw, engagementID)
		if err != nil {
			return "", err
		}
		if _, dup := nodesByID[n.ID]; dup {
			return "", fmt.Errorf("%w: duplicate node id", ErrInvalidImpactGraph)
		}
		nodesByID[n.ID] = n
	}

	edgesByID := make(map[string]ImpactEdge, len(in.Edges))
	for _, raw := range in.Edges {
		if raw.EngagementID != engagementID {
			return "", crossEngagementError()
		}
		if !validImpactGraphID(raw.ID) {
			return "", fmt.Errorf("%w: edge id is invalid", ErrInvalidImpactGraph)
		}
		if !validImpactEdgeKind(raw.Kind) {
			return "", fmt.Errorf("%w: unknown edge kind", ErrUnsupportedKind)
		}
		if !validImpactGraphID(raw.FromNodeID) || !validImpactGraphID(raw.ToNodeID) ||
			raw.FromNodeID == raw.ToNodeID {
			return "", fmt.Errorf("%w: edge endpoints are invalid", ErrInvalidImpactGraph)
		}
		if _, ok := nodesByID[raw.FromNodeID]; !ok {
			return "", fmt.Errorf("%w: edge source node is missing", ErrInvalidImpactGraph)
		}
		if _, ok := nodesByID[raw.ToNodeID]; !ok {
			return "", fmt.Errorf("%w: edge target node is missing", ErrInvalidImpactGraph)
		}
		refs, err := validateAndNormalizeRefs(raw.EvidenceRefs)
		if err != nil {
			return "", err
		}
		if err := validateImpactMetadataJSON(raw.MetadataJSON); err != nil {
			return "", err
		}
		meta := raw.MetadataJSON
		if meta == "" {
			meta = "{}"
		}
		if _, dup := edgesByID[raw.ID]; dup {
			return "", fmt.Errorf("%w: duplicate edge id", ErrInvalidImpactGraph)
		}
		edgesByID[raw.ID] = ImpactEdge{
			ID: raw.ID, EngagementID: engagementID, FromNodeID: raw.FromNodeID,
			ToNodeID: raw.ToNodeID, Kind: raw.Kind, Verified: raw.Verified,
			EvidenceRefs: refs, MetadataJSON: meta,
		}
	}

	impactRefs, err := validateAndNormalizeRefs(in.VerifiedImpactRefs)
	if err != nil {
		return "", err
	}

	verifiedNodes := make([]ImpactNode, 0, len(nodesByID))
	for _, n := range nodesByID {
		if n.Verified {
			verifiedNodes = append(verifiedNodes, n)
		}
	}
	sort.Slice(verifiedNodes, func(i, j int) bool { return verifiedNodes[i].ID < verifiedNodes[j].ID })

	verifiedEdges := make([]ImpactEdge, 0, len(edgesByID))
	for _, e := range edgesByID {
		if e.Verified {
			verifiedEdges = append(verifiedEdges, e)
		}
	}
	sort.Slice(verifiedEdges, func(i, j int) bool { return verifiedEdges[i].ID < verifiedEdges[j].ID })

	h := sha256.New()
	_, _ = h.Write([]byte(StateHashDomainSeparator))
	writeStateHashLP(h, "engagement_id", engagementID)

	writeStateHashLP(h, "verified_node_count", strconv.Itoa(len(verifiedNodes)))
	for _, n := range verifiedNodes {
		writeStateHashLP(h, "node_id", n.ID)
		writeStateHashLP(h, "node_kind", string(n.Kind))
		writeStateHashLP(h, "node_ref_id", n.RefID)
		writeStateHashLP(h, "node_verified", "true")
		writeStateHashLP(h, "node_evidence_count", strconv.Itoa(len(n.EvidenceRefs)))
		for _, ref := range n.EvidenceRefs {
			writeStateHashLP(h, "node_evidence_ref", ref)
		}
	}

	writeStateHashLP(h, "verified_edge_count", strconv.Itoa(len(verifiedEdges)))
	for _, e := range verifiedEdges {
		writeStateHashLP(h, "edge_id", e.ID)
		writeStateHashLP(h, "edge_from", e.FromNodeID)
		writeStateHashLP(h, "edge_to", e.ToNodeID)
		writeStateHashLP(h, "edge_kind", string(e.Kind))
		writeStateHashLP(h, "edge_verified", "true")
		writeStateHashLP(h, "edge_evidence_count", strconv.Itoa(len(e.EvidenceRefs)))
		for _, ref := range e.EvidenceRefs {
			writeStateHashLP(h, "edge_evidence_ref", ref)
		}
	}

	writeStateHashLP(h, "verified_impact_ref_count", strconv.Itoa(len(impactRefs)))
	for _, ref := range impactRefs {
		writeStateHashLP(h, "verified_impact_ref", ref)
	}

	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}
