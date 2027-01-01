package chaingraph

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"pwnix/internal/campaign"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/scope"
	"pwnix/internal/store"
)

// NodeKind is the closed vocabulary of impact graph nodes. The impact graph is
// a derived read-model over existing V3/V4/V5/U8/U3/V2 records; these values
// are not persisted in a new table.
type NodeKind string

const (
	NodeKindAsset         NodeKind = "asset"
	NodeKindHost          NodeKind = "host"
	NodeKindIdentity      NodeKind = "identity"
	NodeKindCredential    NodeKind = "credential"
	NodeKindSession       NodeKind = "session"
	NodeKindService       NodeKind = "service"
	NodeKindRoute         NodeKind = "route"
	NodeKindSegment       NodeKind = "segment"
	NodeKindFinding       NodeKind = "finding"
	NodeKindChain         NodeKind = "chain"
	NodeKindCloudResource NodeKind = "cloud_resource"
	NodeKindCryptoAsset   NodeKind = "crypto_asset"
	NodeKindDataStore     NodeKind = "data_store"
	NodeKindImpactGoal    NodeKind = "impact_goal"

	// Short aliases for callers that prefer the EdgeSharedAsset-style naming
	// already used by the base U8 graph package.
	NodeAsset         = NodeKindAsset
	NodeHost          = NodeKindHost
	NodeIdentity      = NodeKindIdentity
	NodeCredential    = NodeKindCredential
	NodeSession       = NodeKindSession
	NodeService       = NodeKindService
	NodeRoute         = NodeKindRoute
	NodeSegment       = NodeKindSegment
	NodeFinding       = NodeKindFinding
	NodeChain         = NodeKindChain
	NodeCloudResource = NodeKindCloudResource
	NodeCryptoAsset   = NodeKindCryptoAsset
	NodeDataStore     = NodeKindDataStore
	NodeImpactGoal    = NodeKindImpactGoal
)

// EdgeKind is the closed vocabulary of impact graph edges.
type EdgeKind string

const (
	EdgeKindCanAccess     EdgeKind = "can_access"
	EdgeKindTrusts        EdgeKind = "trusts"
	EdgeKindPivotTo       EdgeKind = "pivot_to"
	EdgeKindExploitableBy EdgeKind = "exploitable_by"
	EdgeKindHasCredential EdgeKind = "has_credential"
	EdgeKindControls      EdgeKind = "controls"
	EdgeKindImpacts       EdgeKind = "impacts"
	EdgeKindMemberOf      EdgeKind = "member_of"
	EdgeKindRequires      EdgeKind = "requires"
	EdgeKindVerifies      EdgeKind = "verifies"

	EdgeCanAccess     = EdgeKindCanAccess
	EdgeTrusts        = EdgeKindTrusts
	EdgePivotTo       = EdgeKindPivotTo
	EdgeExploitableBy = EdgeKindExploitableBy
	EdgeHasCredential = EdgeKindHasCredential
	EdgeControls      = EdgeKindControls
	EdgeImpacts       = EdgeKindImpacts
	EdgeMemberOf      = EdgeKindMemberOf
	EdgeRequires      = EdgeKindRequires
	EdgeVerifies      = EdgeKindVerifies
)

// ImpactNode is one derived node in the engagement impact graph. Only IDs,
// labels, verification state, validated in-scope evidence references and
// bounded sanitized metadata are carried; raw evidence, captured content and
// operator secrets are never present.
type ImpactNode struct {
	ID           string   `json:"id"`
	EngagementID string   `json:"engagement_id"`
	Kind         NodeKind `json:"kind"`
	RefID        string   `json:"ref_id"`
	Label        string   `json:"label"`
	Verified     bool     `json:"verified"`
	EvidenceRefs []string `json:"evidence_refs"`
	MetadataJSON string   `json:"metadata_json"`
	// Lifecycle is the derived finding lifecycle (Task 6). Set only on finding
	// nodes; empty for every non-finding node.
	Lifecycle Lifecycle `json:"lifecycle,omitempty"`
	// Active reports whether the node counts as live. Derived for finding nodes
	// (false for fixed/absent/rejected); non-finding nodes default to true.
	Active bool `json:"active"`
	// Honeypot (Task 6) flags a surface/recon asset node whose host matches a
	// honeypot assigned-target endpoint (domain.AssignedTargetHoneypot). Purely
	// an additive UI overlay; it never enters the canonical verified-state hash.
	Honeypot bool `json:"honeypot,omitempty"`
	// Scope (Task 6) is the per-asset scope overlay: "out" when the engagement
	// scope matcher denies every host of the asset, "unknown" when there is no
	// matcher or no host to check, and empty ("in") when allowed. Fail-closed:
	// unknown is never treated as in-scope. Additive; out-of-scope nodes are
	// flagged, never dropped.
	Scope string `json:"scope,omitempty"`
}

// ImpactEdge is one derived node relation. Endpoints must be nodes of the
// same engagement and the kind must belong to the closed EdgeKind vocabulary.
type ImpactEdge struct {
	ID           string   `json:"id"`
	EngagementID string   `json:"engagement_id"`
	FromNodeID   string   `json:"from_node_id"`
	ToNodeID     string   `json:"to_node_id"`
	Kind         EdgeKind `json:"kind"`
	Verified     bool     `json:"verified"`
	EvidenceRefs []string `json:"evidence_refs"`
	MetadataJSON string   `json:"metadata_json"`
}

// GraphDeps are the read-only dependencies of BuildImpactGraph. Store,
// Evidence (bound to the same store and carrying a configured operator
// redactor) and Now are required; Now never affects the derived graph or
// canonical state hash. Missing dependencies fail closed.
type GraphDeps struct {
	Store    *store.Store
	Evidence *evidence.Service
	Now      func() time.Time
}

// GraphView is the deterministic same-engagement impact graph read-model.
type GraphView struct {
	EngagementID string       `json:"engagement_id"`
	Nodes        []ImpactNode `json:"nodes"`
	Edges        []ImpactEdge `json:"edges"`
	// GoalReach is per-goal live-subgraph reachability, keyed by the goal node
	// ID. A goal reads reachable only through live, proven paths.
	GoalReach map[string]GoalReach `json:"goal_reach,omitempty"`
}

// GoalReach is the live-subgraph reachability verdict for one impact_goal node.
// Reachable is true when a live verified finding seed reaches the goal over the
// live subgraph (fixed/rejected findings removed). CutBy lists the removed
// finding node id(s) that lay on the goal's now-severed paths; it is populated
// only when the goal was reachable in the full graph but is not in the live
// subgraph, and is empty when the goal is still reachable.
type GoalReach struct {
	Reachable bool     `json:"reachable"`
	CutBy     []string `json:"cut_by,omitempty"`
}

// MaxImpactMetadataBytes bounds every derived node/edge MetadataJSON payload.
const MaxImpactMetadataBytes = 4096

const (
	maxImpactIDLen    = 512
	maxImpactLabelLen = 255
)

var (
	// ErrInvalidImpactGraph is returned for malformed impact graph input or
	// derived graph invariants. Errors never embed raw evidence or secrets.
	ErrInvalidImpactGraph = errors.New("chaingraph: invalid impact graph")
	// ErrUnsupportedKind rejects unknown NodeKind/EdgeKind values fail-closed.
	ErrUnsupportedKind = errors.New("chaingraph: unsupported graph kind")
	// ErrImpactEvidenceInvalid rejects missing/unknown/forged evidence refs.
	ErrImpactEvidenceInvalid = errors.New("chaingraph: invalid impact evidence reference")
)

func validImpactNodeKind(k NodeKind) bool {
	switch k {
	case NodeKindAsset, NodeKindHost, NodeKindIdentity, NodeKindCredential,
		NodeKindSession, NodeKindService, NodeKindRoute, NodeKindSegment,
		NodeKindFinding, NodeKindChain, NodeKindCloudResource,
		NodeKindCryptoAsset, NodeKindDataStore, NodeKindImpactGoal:
		return true
	}
	return false
}

func validImpactEdgeKind(k EdgeKind) bool {
	switch k {
	case EdgeKindCanAccess, EdgeKindTrusts, EdgeKindPivotTo, EdgeKindExploitableBy,
		EdgeKindHasCredential, EdgeKindControls, EdgeKindImpacts, EdgeKindMemberOf,
		EdgeKindRequires, EdgeKindVerifies:
		return true
	}
	return false
}

func validImpactGraphID(v string) bool {
	if v == "" || len(v) > maxImpactIDLen || strings.TrimSpace(v) != v || !utf8.ValidString(v) {
		return false
	}
	for _, r := range v {
		if r <= 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func validateImpactMetadataJSON(raw string) error {
	if raw == "" {
		return nil
	}
	if len(raw) > MaxImpactMetadataBytes {
		return fmt.Errorf("%w: metadata exceeds %d bytes", ErrInvalidImpactGraph, MaxImpactMetadataBytes)
	}
	if !utf8.ValidString(raw) {
		return fmt.Errorf("%w: metadata is not valid UTF-8", ErrInvalidImpactGraph)
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		return fmt.Errorf("%w: metadata must be a JSON object", ErrInvalidImpactGraph)
	}
	if obj == nil {
		return fmt.Errorf("%w: metadata must be a JSON object", ErrInvalidImpactGraph)
	}
	return nil
}

func validateAndNormalizeRefs(refs []string) ([]string, error) {
	out := make([]string, 0, len(refs))
	seen := map[string]bool{}
	for _, ref := range refs {
		if !validImpactGraphID(ref) {
			return nil, fmt.Errorf("%w: invalid evidence reference", ErrInvalidImpactGraph)
		}
		if seen[ref] {
			continue
		}
		seen[ref] = true
		out = append(out, ref)
	}
	sort.Strings(out)
	return out, nil
}

func normalizeImpactNode(n ImpactNode, engagementID string) (ImpactNode, error) {
	if !validImpactGraphID(n.ID) {
		return ImpactNode{}, fmt.Errorf("%w: node id is invalid", ErrInvalidImpactGraph)
	}
	if n.EngagementID != engagementID {
		return ImpactNode{}, crossEngagementError()
	}
	if !validImpactNodeKind(n.Kind) {
		return ImpactNode{}, fmt.Errorf("%w: unknown node kind", ErrUnsupportedKind)
	}
	if !validImpactGraphID(n.RefID) {
		return ImpactNode{}, fmt.Errorf("%w: node ref_id is invalid", ErrInvalidImpactGraph)
	}
	refs, err := validateAndNormalizeRefs(n.EvidenceRefs)
	if err != nil {
		return ImpactNode{}, err
	}
	if err := validateImpactMetadataJSON(n.MetadataJSON); err != nil {
		return ImpactNode{}, err
	}
	n.EvidenceRefs = refs
	if n.MetadataJSON == "" {
		n.MetadataJSON = "{}"
	}
	return n, nil
}

type impactBuilder struct {
	engagementID string
	redact       func(string) string
	nodes        map[string]ImpactNode
	edges        map[string]ImpactEdge
	refByKey     map[string]string
	refOwners    map[string]string
	nodeOwners   map[string]string
}

func impactRefOwnerKey(namespace, keyRaw string) string {
	return namespace + "\x00" + keyRaw
}

func newImpactBuilder(engagementID string, deps GraphDeps) (*impactBuilder, error) {
	b := &impactBuilder{
		engagementID: engagementID,
		nodes:        map[string]ImpactNode{},
		edges:        map[string]ImpactEdge{},
		refByKey:     map[string]string{},
		refOwners:    map[string]string{},
		nodeOwners:   map[string]string{},
	}
	if deps.Evidence != nil {
		if deps.Evidence.Redactor != nil {
			b.redact = deps.Evidence.Redactor.RedactString
		} else if deps.Evidence.Registry != nil && deps.Evidence.Registry.BaseRedactor != nil {
			b.redact = deps.Evidence.Registry.BaseRedactor.RedactString
		}
	}
	if b.redact == nil {
		return nil, fmt.Errorf("%w: evidence service requires a configured operator redactor", ErrInvalidImpactGraph)
	}
	return b, nil
}

// refFor maps a raw database identifier to a redacted, safe node RefID. The
// raw key is retained only in memory for deterministic reuse; redaction never
// reaches IDs/RefIDs/labels/metadata. Different raw keys that collapse to the
// same redacted token fail closed rather than merging distinct entities.
func (b *impactBuilder) refFor(namespace, keyRaw, displayRaw string) (string, error) {
	if b == nil || b.redact == nil {
		return "", fmt.Errorf("%w: operator redactor is required", ErrInvalidImpactGraph)
	}
	key := impactRefOwnerKey(namespace, keyRaw)
	if ref, ok := b.refByKey[key]; ok {
		return ref, nil
	}
	redacted := b.sanitizeText(displayRaw, 160)
	if redacted == "" {
		redacted = "redacted"
	}
	base := safeRefPart(redacted)
	if base == "" {
		base = "redacted"
	}
	ownerKey := namespace + "\x00" + base
	if owner, exists := b.refOwners[ownerKey]; exists && owner != keyRaw {
		return "", fmt.Errorf("%w: redacted reference collision", ErrInvalidImpactGraph)
	}
	b.refByKey[key] = base
	b.refOwners[ownerKey] = keyRaw
	return base, nil
}

func (b *impactBuilder) sanitizeText(raw string, max int) string {
	if b.redact == nil {
		return ""
	}
	raw = b.redact(raw)
	raw = strings.ToValidUTF8(raw, "")
	var sb strings.Builder
	sb.Grow(len(raw))
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			sb.WriteByte(' ')
			continue
		}
		sb.WriteRune(r)
	}
	s := strings.TrimSpace(sb.String())
	if s == "" {
		return ""
	}
	return truncateUTF8Bytes(s, max)
}

func (b *impactBuilder) labelText(raw, fallback string) string {
	s := b.sanitizeText(raw, maxImpactLabelLen)
	if s == "" {
		s = b.sanitizeText(fallback, maxImpactLabelLen)
	}
	return s
}

func (b *impactBuilder) metadata(fields map[string]any) (string, error) {
	clean := make(map[string]any, len(fields))
	for k, v := range fields {
		key := b.sanitizeText(k, 64)
		if key == "" {
			continue
		}
		if s, ok := v.(string); ok {
			clean[key] = b.sanitizeText(s, 160)
		} else {
			clean[key] = v
		}
	}
	raw, err := json.Marshal(clean)
	if err != nil {
		return "", fmt.Errorf("%w: encode metadata", ErrInvalidImpactGraph)
	}
	if len(raw) > MaxImpactMetadataBytes {
		return "", fmt.Errorf("%w: metadata exceeds %d bytes", ErrInvalidImpactGraph, MaxImpactMetadataBytes)
	}
	if err := validateImpactMetadataJSON(string(raw)); err != nil {
		return "", err
	}
	return string(raw), nil
}

func (b *impactBuilder) nodeID(kind NodeKind, refID string) string {
	return string(kind) + ":" + refID
}

func (b *impactBuilder) edgeID(kind EdgeKind, fromID, toID string) string {
	return "edge:" + string(kind) + ":" + fromID + "->" + toID
}

func (b *impactBuilder) addNode(n ImpactNode) error {
	n.EngagementID = b.engagementID
	normalized, err := normalizeImpactNode(n, b.engagementID)
	if err != nil {
		return err
	}
	if _, exists := b.nodes[normalized.ID]; exists {
		return fmt.Errorf("%w: duplicate node id", ErrInvalidImpactGraph)
	}
	b.nodes[normalized.ID] = normalized
	b.nodeOwners[normalized.ID] = impactRefOwnerKey("node", string(normalized.Kind)+"\x00"+normalized.RefID)
	return nil
}

func (b *impactBuilder) ensureNode(n ImpactNode, ownerKey string) error {
	if ownerKey == "" {
		return fmt.Errorf("%w: node owner is required", ErrInvalidImpactGraph)
	}
	n.EngagementID = b.engagementID
	normalized, err := normalizeImpactNode(n, b.engagementID)
	if err != nil {
		return err
	}
	existing, ok := b.nodes[normalized.ID]
	if !ok {
		if _, ownerExists := b.nodeOwners[normalized.ID]; ownerExists {
			return fmt.Errorf("%w: redacted reference collision", ErrInvalidImpactGraph)
		}
		b.nodes[normalized.ID] = normalized
		b.nodeOwners[normalized.ID] = ownerKey
		return nil
	}
	if owner, ownerExists := b.nodeOwners[normalized.ID]; !ownerExists || owner != ownerKey {
		// Different source identities (including different namespaces whose
		// prefix-derived node IDs/RefIDs collapse after redaction) must never
		// merge silently.
		return fmt.Errorf("%w: redacted reference collision", ErrInvalidImpactGraph)
	}
	if existing.Kind != normalized.Kind || existing.RefID != normalized.RefID {
		return fmt.Errorf("%w: conflicting node identity", ErrInvalidImpactGraph)
	}
	switch {
	case existing.Verified && !normalized.Verified:
		// A candidate observation must never alter a verified node's state.
		return nil
	case !existing.Verified && normalized.Verified:
		existing.Verified = true
		existing.EvidenceRefs = normalized.EvidenceRefs
		if normalized.Label != "" {
			existing.Label = normalized.Label
		}
		if normalized.MetadataJSON != "" && normalized.MetadataJSON != "{}" {
			existing.MetadataJSON = normalized.MetadataJSON
		}
	default:
		mergedRefs := append(append([]string(nil), existing.EvidenceRefs...), normalized.EvidenceRefs...)
		refs, err := validateAndNormalizeRefs(mergedRefs)
		if err != nil {
			return err
		}
		existing.EvidenceRefs = refs
		if existing.Label == "" || existing.Label == existing.RefID {
			if normalized.Label != "" {
				existing.Label = normalized.Label
			}
		}
		if existing.MetadataJSON == "" || existing.MetadataJSON == "{}" {
			if normalized.MetadataJSON != "" && normalized.MetadataJSON != "{}" {
				existing.MetadataJSON = normalized.MetadataJSON
			}
		}
	}
	b.nodes[normalized.ID] = existing
	return nil
}

func (b *impactBuilder) addEdge(fromID, toID string, kind EdgeKind, verified bool, evidenceRefs []string, metadata string) error {
	if !validImpactEdgeKind(kind) {
		return fmt.Errorf("%w: unknown edge kind", ErrUnsupportedKind)
	}
	if !validImpactGraphID(fromID) || !validImpactGraphID(toID) || fromID == toID {
		return fmt.Errorf("%w: edge endpoints are invalid", ErrInvalidImpactGraph)
	}
	if _, ok := b.nodes[fromID]; !ok {
		return fmt.Errorf("%w: edge source node is missing", ErrInvalidImpactGraph)
	}
	if _, ok := b.nodes[toID]; !ok {
		return fmt.Errorf("%w: edge target node is missing", ErrInvalidImpactGraph)
	}
	refs, err := validateAndNormalizeRefs(evidenceRefs)
	if err != nil {
		return err
	}
	if metadata == "" {
		metadata = "{}"
	}
	if err := validateImpactMetadataJSON(metadata); err != nil {
		return err
	}
	id := b.edgeID(kind, fromID, toID)
	if existing, ok := b.edges[id]; ok {
		switch {
		case existing.Verified && !verified:
			// Candidate edges may not taint a verified edge's evidence/state.
			return nil
		case !existing.Verified && verified:
			existing.Verified = true
			existing.EvidenceRefs = refs
			if metadata != "{}" {
				existing.MetadataJSON = metadata
			}
		default:
			mergedRefs := append(append([]string(nil), existing.EvidenceRefs...), refs...)
			normalized, err := validateAndNormalizeRefs(mergedRefs)
			if err != nil {
				return err
			}
			existing.EvidenceRefs = normalized
			existing.Verified = existing.Verified || verified
			if (existing.MetadataJSON == "" || existing.MetadataJSON == "{}") && metadata != "{}" {
				existing.MetadataJSON = metadata
			}
		}
		b.edges[id] = existing
		return nil
	}
	b.edges[id] = ImpactEdge{
		ID: id, EngagementID: b.engagementID, FromNodeID: fromID, ToNodeID: toID,
		Kind: kind, Verified: verified, EvidenceRefs: refs, MetadataJSON: metadata,
	}
	return nil
}

func (b *impactBuilder) view() GraphView {
	nodes := make([]ImpactNode, 0, len(b.nodes))
	for _, n := range b.nodes {
		n.EvidenceRefs = append([]string(nil), n.EvidenceRefs...)
		nodes = append(nodes, n)
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
	edges := make([]ImpactEdge, 0, len(b.edges))
	for _, e := range b.edges {
		e.EvidenceRefs = append([]string(nil), e.EvidenceRefs...)
		edges = append(edges, e)
	}
	sort.Slice(edges, func(i, j int) bool { return edges[i].ID < edges[j].ID })
	return GraphView{EngagementID: b.engagementID, Nodes: nodes, Edges: edges}
}

type impactEvidenceResolver struct {
	ctx           context.Context
	st            *store.Store
	engagementID  string
	inScope       map[string]bool
	outside       map[string]bool
	outsideLoaded bool
}

func newImpactEvidenceResolver(ctx context.Context, st *store.Store, engagementID string) *impactEvidenceResolver {
	return &impactEvidenceResolver{
		ctx: ctx, st: st, engagementID: engagementID,
		inScope: map[string]bool{}, outside: map[string]bool{},
	}
}

func (r *impactEvidenceResolver) loadOutside() error {
	if r.outsideLoaded {
		return nil
	}
	engagements, err := r.st.ListEngagements(r.ctx)
	if err != nil {
		return fmt.Errorf("chaingraph: list engagements for evidence scope: %w", err)
	}
	for _, eng := range engagements {
		if eng.ID == r.engagementID {
			continue
		}
		evs, err := r.st.ListEvidenceByEngagement(r.ctx, eng.ID)
		if err != nil {
			return fmt.Errorf("chaingraph: list evidence for engagement scope: %w", err)
		}
		for _, ev := range evs {
			if strings.TrimSpace(ev.ID) != "" {
				r.outside[ev.ID] = true
			}
		}
		caps, err := r.st.ListEvidenceCaptures(r.ctx, eng.ID)
		if err != nil {
			return fmt.Errorf("chaingraph: list captures for engagement scope: %w", err)
		}
		for _, cap := range caps {
			if strings.TrimSpace(cap.ID) != "" {
				r.outside[cap.ID] = true
			}
		}
	}
	r.outsideLoaded = true
	return nil
}

// resolve validates refs against in-scope evidence/capture rows. Known
// out-of-scope IDs fail closed with ErrCrossEngagement (never echoing the ID).
// When strict is true unknown references fail closed; otherwise non-evidence
// text is ignored as in the base U8 graph.
func (r *impactEvidenceResolver) resolve(refs []string, strict bool) ([]string, error) {
	out := make([]string, 0, len(refs))
	seen := map[string]bool{}
	for _, ref := range refs {
		ref = strings.TrimSpace(ref)
		if !validImpactGraphID(ref) {
			if strict {
				return nil, fmt.Errorf("%w: malformed reference", ErrImpactEvidenceInvalid)
			}
			continue
		}
		if r.inScope[ref] {
			if !seen[ref] {
				seen[ref] = true
				out = append(out, ref)
			}
			continue
		}
		if err := r.loadOutside(); err != nil {
			return nil, err
		}
		if r.outside[ref] {
			return nil, crossEngagementError()
		}
		if strict {
			return nil, fmt.Errorf("%w: reference is not in scope", ErrImpactEvidenceInvalid)
		}
	}
	sort.Strings(out)
	return out, nil
}

func parseStringListJSON(raw, field string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return []string{}, nil
	}
	var values []string
	if err := json.Unmarshal([]byte(trimmed), &values); err != nil {
		return nil, fmt.Errorf("%w: invalid %s JSON", ErrInvalidImpactGraph, field)
	}
	return values, nil
}

func parseChainRecordEvidenceRefs(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" {
		return []string{}, nil
	}
	var record struct {
		EvidenceIDs []string `json:"evidence_ids"`
	}
	if err := json.Unmarshal([]byte(trimmed), &record); err != nil {
		return nil, fmt.Errorf("%w: invalid chain verification record", ErrInvalidImpactGraph)
	}
	return record.EvidenceIDs, nil
}

func checkEngagement(actual, expected string) error {
	if actual != expected {
		return crossEngagementError()
	}
	return nil
}

func mapAssetEdgeKind(raw string) (EdgeKind, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case string(EdgeKindCanAccess), "access", "connect", "connects", "network":
		return EdgeKindCanAccess, true
	case string(EdgeKindTrusts), "trust":
		return EdgeKindTrusts, true
	case string(EdgeKindPivotTo), "pivot", "route":
		return EdgeKindPivotTo, true
	case string(EdgeKindExploitableBy):
		return EdgeKindExploitableBy, true
	case string(EdgeKindHasCredential):
		return EdgeKindHasCredential, true
	case string(EdgeKindControls), "control":
		return EdgeKindControls, true
	case string(EdgeKindImpacts):
		return EdgeKindImpacts, true
	case string(EdgeKindMemberOf):
		return EdgeKindMemberOf, true
	case string(EdgeKindRequires):
		return EdgeKindRequires, true
	case string(EdgeKindVerifies):
		return EdgeKindVerifies, true
	default:
		return "", false
	}
}

func isDataStoreKind(resource domain.CloudResource) bool {
	raw := strings.ToLower(resource.Kind + " " + resource.Name)
	for _, marker := range []string{"database", "db", "rds", "storage", "bucket", "blob", "dynamodb", "sql", "redis", "mongo", "s3"} {
		if strings.Contains(raw, marker) {
			return true
		}
	}
	return false
}

func safeRefPart(raw string) string {
	raw = strings.ToValidUTF8(strings.TrimSpace(raw), "")
	if raw == "" {
		return ""
	}
	var sb strings.Builder
	sb.Grow(len(raw))
	for _, r := range raw {
		switch {
		case r > 0x20 && r != 0x7f && r != '|':
			sb.WriteRune(r)
		default:
			sb.WriteByte('_')
		}
		if sb.Len() >= 160 {
			break
		}
	}
	return sb.String()
}

// honeypotEndpointHosts collects the lowercased endpoint hosts of every
// assigned target whose kind is honeypot (domain.AssignedTargetHoneypot). A
// missing, empty, or malformed policy yields no hosts — the overlay stays off
// rather than sinking the whole read-model.
func honeypotEndpointHosts(ctx context.Context, st *store.Store, engagementID string) (map[string]bool, error) {
	hosts := map[string]bool{}
	pol, err := st.GetEngagementPolicy(ctx, engagementID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return hosts, nil
		}
		return nil, fmt.Errorf("chaingraph: load engagement policy: %w", err)
	}
	if pol == nil || strings.TrimSpace(pol.AssignedTargetsJSON) == "" {
		return hosts, nil
	}
	targets, derr := domain.DecodeAssignedTargetsJSON([]byte(pol.AssignedTargetsJSON))
	if derr != nil {
		// ponytail: a malformed operator policy blob disables the overlay; it is
		// input, not graph state, so it must not fail the derived read-model.
		return hosts, nil
	}
	for _, t := range targets {
		if t.Kind != domain.AssignedTargetHoneypot {
			continue
		}
		for _, ep := range t.Endpoints {
			if h := strings.ToLower(strings.TrimSpace(ep.Host)); h != "" {
				hosts[h] = true
			}
		}
	}
	return hosts, nil
}

// engagementScopeMatcher compiles the engagement scope rules into the same
// authority behind ErrTargetOutOfScope. No rules (or a compile error) returns a
// nil matcher, which assetScopeVerdict reads fail-closed as "unknown".
func engagementScopeMatcher(ctx context.Context, st *store.Store, engagementID string) (*scope.Matcher, error) {
	rules, err := st.ListScopeRules(ctx, engagementID)
	if err != nil {
		return nil, fmt.Errorf("chaingraph: list scope rules: %w", err)
	}
	if len(rules) == 0 {
		return nil, nil
	}
	matcher, cerr := scope.Compile(rules)
	if cerr != nil {
		// ponytail: invalid operator scope rules must not sink the map; treat as
		// no authority so assets read "unknown", never silently in-scope.
		return nil, nil
	}
	return matcher, nil
}

// assetScopeVerdict returns the map overlay scope value for an asset: "" when
// the matcher allows any of its hosts (in-scope, omitted on the wire), "out"
// when a present matcher denies every host, and "unknown" when there is no
// matcher or no host to check. Fail-closed: unknown is never reported as "in".
func assetScopeVerdict(matcher *scope.Matcher, hosts ...string) string {
	present := make([]string, 0, len(hosts))
	for _, h := range hosts {
		if h = strings.TrimSpace(h); h != "" {
			present = append(present, h)
		}
	}
	if matcher == nil || len(present) == 0 {
		return "unknown"
	}
	for _, h := range present {
		if matcher.CheckHostAnyPort(h).Allowed {
			return ""
		}
	}
	return "out"
}

func validateGraphDeps(deps GraphDeps) error {
	if deps.Store == nil {
		return fmt.Errorf("%w: store is required", ErrInvalidImpactGraph)
	}
	if deps.Evidence == nil {
		return fmt.Errorf("%w: evidence service is required", ErrInvalidImpactGraph)
	}
	if deps.Evidence.Store == nil || deps.Evidence.Store != deps.Store {
		return fmt.Errorf("%w: evidence service must be bound to the same store", ErrInvalidImpactGraph)
	}
	if deps.Evidence.Redactor == nil &&
		(deps.Evidence.Registry == nil || deps.Evidence.Registry.BaseRedactor == nil) {
		return fmt.Errorf("%w: evidence service requires a configured operator redactor", ErrInvalidImpactGraph)
	}
	if deps.Now == nil {
		return fmt.Errorf("%w: clock is required", ErrInvalidImpactGraph)
	}
	return nil
}

func (b *impactBuilder) validateCanonicalGoal(goal string) error {
	if !campaign.ValidImpactGoal(goal) && !domain.ImpactGoalV4(goal).Valid() {
		return fmt.Errorf("%w: non-canonical impact goal", ErrInvalidImpactGraph)
	}
	if b.redact == nil || b.redact(goal) != goal {
		return fmt.Errorf("%w: impact goal rejected by secret policy", ErrInvalidImpactGraph)
	}
	return nil
}

func goalWithSourcesMetadata(goal string, sources map[string]bool) (map[string]any, error) {
	list := make([]string, 0, len(sources))
	for source := range sources {
		list = append(list, source)
	}
	sort.Strings(list)
	return map[string]any{"goal": goal, "sources": list}, nil
}

// BuildImpactGraph derives the deterministic same-engagement impact graph from
// existing durable records. Every query is engagement-scoped, every returned
// row is re-checked for engagement ownership, and every referenced ID/evidence
// link is validated fail-closed. Candidate/unverified records are included in
// the read-model with Verified=false but are never marked verified and never
// contribute to the canonical verified-progress state hash.
//
// Duplicate node identities from distinct source rows fail closed. Derived
// edges with the same deterministic (kind, from, to) identity are merged
// deterministically (sorted unique evidence refs, first non-empty metadata)
// rather than duplicated; an unverified/candidate observation never alters an
// already verified node or edge. Nodes and edges are returned sorted by ID and
// evidence refs are sorted and deduplicated.
func BuildImpactGraph(ctx context.Context, deps GraphDeps, engagementID string) (GraphView, error) {
	if ctx == nil {
		return GraphView{}, fmt.Errorf("%w: context is required", ErrInvalidImpactGraph)
	}
	if err := ctx.Err(); err != nil {
		return GraphView{}, err
	}
	if err := validateGraphDeps(deps); err != nil {
		return GraphView{}, err
	}
	engagementID = strings.TrimSpace(engagementID)
	if !validImpactGraphID(engagementID) {
		return GraphView{}, fmt.Errorf("%w: engagement_id is required", ErrInvalidImpactGraph)
	}
	st := deps.Store
	b, err := newImpactBuilder(engagementID, deps)
	if err != nil {
		return GraphView{}, err
	}
	resolver := newImpactEvidenceResolver(ctx, st, engagementID)

	// Evidence scope: V5 captures through the evidence service manifest plus
	// scoped capture/domain evidence rows. Never opens raw evidence bytes.
	manifest, err := deps.Evidence.BuildManifest(ctx, engagementID)
	if err != nil {
		return GraphView{}, fmt.Errorf("chaingraph: load evidence manifest: %w", err)
	}
	manifestCaptureIDs := map[string]bool{}
	for _, mc := range manifest.Captures {
		if validImpactGraphID(mc.ID) {
			manifestCaptureIDs[mc.ID] = true
		}
	}
	captures, err := st.ListEvidenceCaptures(ctx, engagementID)
	if err != nil {
		return GraphView{}, fmt.Errorf("chaingraph: list evidence captures: %w", err)
	}
	captureIDsByFinding := map[string][]string{}
	for _, cap := range captures {
		if err := checkEngagement(cap.EngagementID, engagementID); err != nil {
			return GraphView{}, err
		}
		if !validImpactGraphID(cap.ID) || !manifestCaptureIDs[cap.ID] {
			return GraphView{}, fmt.Errorf("%w: evidence capture metadata mismatch", ErrInvalidImpactGraph)
		}
		resolver.inScope[cap.ID] = true
		if strings.TrimSpace(cap.FindingID) != "" {
			captureIDsByFinding[cap.FindingID] = append(captureIDsByFinding[cap.FindingID], cap.ID)
		}
	}
	domainEvidence, err := st.ListEvidenceByEngagement(ctx, engagementID)
	if err != nil {
		return GraphView{}, fmt.Errorf("chaingraph: list engagement evidence: %w", err)
	}
	for _, ev := range domainEvidence {
		if err := checkEngagement(ev.EngagementID, engagementID); err != nil {
			return GraphView{}, err
		}
		if validImpactGraphID(ev.ID) {
			resolver.inScope[ev.ID] = true
		}
	}
	// Evidence captures linked to findings outside this engagement are
	// rejected when the finding is resolved below; a dangling link is ignored.

	// --- Topology: segments, assets, services, asset edges ---
	segments, err := st.ListSegmentsByEngagement(ctx, engagementID)
	if err != nil {
		return GraphView{}, fmt.Errorf("chaingraph: list segments: %w", err)
	}
	sort.Slice(segments, func(i, j int) bool { return segments[i].ID < segments[j].ID })
	segmentNodeIDs := map[string]string{}
	for _, seg := range segments {
		if err := checkEngagement(seg.EngagementID, engagementID); err != nil {
			return GraphView{}, err
		}
		if !validImpactGraphID(seg.ID) {
			return GraphView{}, fmt.Errorf("%w: segment id is invalid", ErrInvalidImpactGraph)
		}
		segRef, err := b.refFor("segment", seg.ID, seg.ID)
		if err != nil {
			return GraphView{}, err
		}
		id := b.nodeID(NodeKindSegment, segRef)
		meta, err := b.metadata(map[string]any{
			"zone": string(seg.Zone), "cidr": seg.CIDR, "profile": string(seg.Profile),
		})
		if err != nil {
			return GraphView{}, err
		}
		if err := b.addNode(ImpactNode{
			ID: id, Kind: NodeKindSegment, RefID: segRef, Label: b.labelText(seg.Name, segRef),
			MetadataJSON: meta,
		}); err != nil {
			return GraphView{}, err
		}
		segmentNodeIDs[seg.ID] = id
	}

	// Overlay inputs (Task 6): honeypot endpoint hosts from assigned targets and
	// the engagement scope matcher. Both annotate asset nodes below; neither
	// affects the canonical verified-state hash. Fail-closed: a missing matcher
	// leaves every asset scope "unknown", never in-scope.
	honeypotHosts, err := honeypotEndpointHosts(ctx, st, engagementID)
	if err != nil {
		return GraphView{}, err
	}
	scopeMatcher, err := engagementScopeMatcher(ctx, st, engagementID)
	if err != nil {
		return GraphView{}, err
	}

	assets, err := st.ListAssetsByEngagement(ctx, engagementID)
	if err != nil {
		return GraphView{}, fmt.Errorf("chaingraph: list assets: %w", err)
	}
	sort.Slice(assets, func(i, j int) bool { return assets[i].ID < assets[j].ID })
	assetNodeIDs := map[string]string{}
	for _, asset := range assets {
		if err := checkEngagement(asset.EngagementID, engagementID); err != nil {
			return GraphView{}, err
		}
		if !validImpactGraphID(asset.ID) {
			return GraphView{}, fmt.Errorf("%w: asset id is invalid", ErrInvalidImpactGraph)
		}
		kind := NodeKindAsset
		if asset.Kind == domain.AssetHost || asset.Kind == domain.AssetVM {
			kind = NodeKindHost
		}
		assetRef, err := b.refFor(string(kind), asset.ID, asset.ID)
		if err != nil {
			return GraphView{}, err
		}
		id := b.nodeID(kind, assetRef)
		meta, err := b.metadata(map[string]any{
			"asset_kind": string(asset.Kind), "status": asset.Status,
		})
		if err != nil {
			return GraphView{}, err
		}
		honeypot := honeypotHosts[strings.ToLower(strings.TrimSpace(asset.Hostname))] ||
			honeypotHosts[strings.ToLower(strings.TrimSpace(asset.IP))]
		if err := b.addNode(ImpactNode{
			ID: id, Kind: kind, RefID: assetRef, Label: b.labelText(asset.Name, assetRef),
			MetadataJSON: meta,
			Honeypot:     honeypot,
			Scope:        assetScopeVerdict(scopeMatcher, asset.Hostname, asset.IP),
		}); err != nil {
			return GraphView{}, err
		}
		assetNodeIDs[asset.ID] = id
		if strings.TrimSpace(asset.SegmentID) != "" {
			if segNodeID, ok := segmentNodeIDs[asset.SegmentID]; ok {
				if err := b.addEdge(id, segNodeID, EdgeKindMemberOf, false, nil, "{}"); err != nil {
					return GraphView{}, err
				}
			} else {
				seg, gerr := st.GetSegment(ctx, asset.SegmentID)
				if gerr != nil && !errors.Is(gerr, store.ErrNotFound) {
					return GraphView{}, fmt.Errorf("chaingraph: verify asset segment scope: %w", gerr)
				}
				if gerr == nil {
					if err := checkEngagement(seg.EngagementID, engagementID); err != nil {
						return GraphView{}, err
					}
				}
			}
		}
	}

	for _, asset := range assets {
		services, err := st.ListServicesByAsset(ctx, asset.ID)
		if err != nil {
			return GraphView{}, fmt.Errorf("chaingraph: list asset services: %w", err)
		}
		sort.Slice(services, func(i, j int) bool { return services[i].ID < services[j].ID })
		for _, svc := range services {
			if !validImpactGraphID(svc.ID) {
				return GraphView{}, fmt.Errorf("%w: service id is invalid", ErrInvalidImpactGraph)
			}
			svcRef, err := b.refFor("service", svc.ID, svc.ID)
			if err != nil {
				return GraphView{}, err
			}
			id := b.nodeID(NodeKindService, svcRef)
			meta, err := b.metadata(map[string]any{
				"protocol": svc.Protocol, "port": svc.Port, "asset_id": asset.ID,
			})
			if err != nil {
				return GraphView{}, err
			}
			if err := b.addNode(ImpactNode{
				ID: id, Kind: NodeKindService, RefID: svcRef,
				Label:        b.labelText(svc.Protocol+":"+strconv.Itoa(svc.Port), svcRef),
				MetadataJSON: meta,
			}); err != nil {
				return GraphView{}, err
			}
			assetNodeID := assetNodeIDs[asset.ID]
			if err := b.addEdge(id, assetNodeID, EdgeKindMemberOf, false, nil, "{}"); err != nil {
				return GraphView{}, err
			}
			if err := b.addEdge(assetNodeID, id, EdgeKindCanAccess, false, nil, "{}"); err != nil {
				return GraphView{}, err
			}
		}
	}

	assetEdges, err := st.ListAssetEdgesByEngagement(ctx, engagementID)
	if err != nil {
		return GraphView{}, fmt.Errorf("chaingraph: list asset edges: %w", err)
	}
	sort.Slice(assetEdges, func(i, j int) bool { return assetEdges[i].ID < assetEdges[j].ID })
	for _, edge := range assetEdges {
		if err := checkEngagement(edge.EngagementID, engagementID); err != nil {
			return GraphView{}, err
		}
		fromID, okFrom := assetNodeIDs[edge.FromAssetID]
		toID, okTo := assetNodeIDs[edge.ToAssetID]
		if !okFrom || !okTo {
			for _, assetID := range []string{edge.FromAssetID, edge.ToAssetID} {
				if _, present := assetNodeIDs[assetID]; present {
					continue
				}
				a, gerr := st.GetAsset(ctx, assetID)
				if gerr != nil && !errors.Is(gerr, store.ErrNotFound) {
					return GraphView{}, fmt.Errorf("chaingraph: verify asset edge endpoint scope: %w", gerr)
				}
				if gerr == nil {
					if err := checkEngagement(a.EngagementID, engagementID); err != nil {
						return GraphView{}, err
					}
				}
			}
			continue
		}
		kind, ok := mapAssetEdgeKind(edge.Kind)
		if !ok {
			continue
		}
		var refs []string
		if strings.TrimSpace(edge.EvidenceRef) != "" {
			refs, err = resolver.resolve([]string{edge.EvidenceRef}, true)
			if err != nil {
				return GraphView{}, err
			}
		}
		if err := b.addEdge(fromID, toID, kind, false, refs, "{}"); err != nil {
			return GraphView{}, err
		}
	}

	// --- Source assets and routes (U5) ---
	sourceAssets, err := st.ListSourceAssetsByEngagement(ctx, engagementID)
	if err != nil {
		return GraphView{}, fmt.Errorf("chaingraph: list source assets: %w", err)
	}
	sort.Slice(sourceAssets, func(i, j int) bool { return sourceAssets[i].ID < sourceAssets[j].ID })
	for _, sa := range sourceAssets {
		if err := checkEngagement(sa.EngagementID, engagementID); err != nil {
			return GraphView{}, err
		}
		if !validImpactGraphID(sa.ID) {
			return GraphView{}, fmt.Errorf("%w: source asset id is invalid", ErrInvalidImpactGraph)
		}
		saRef, err := b.refFor("asset:source", sa.ID, sa.ID)
		if err != nil {
			return GraphView{}, err
		}
		nodeID := "asset:source:" + saRef
		meta, err := b.metadata(map[string]any{
			"source_kind": string(sa.Kind), "status": string(sa.Status),
		})
		if err != nil {
			return GraphView{}, err
		}
		if err := b.addNode(ImpactNode{
			ID: nodeID, Kind: NodeKindAsset, RefID: saRef,
			Label: b.labelText("source:"+string(sa.Kind), saRef), MetadataJSON: meta,
		}); err != nil {
			return GraphView{}, err
		}
		routes, err := st.ListSourceRoutesByAsset(ctx, sa.ID)
		if err != nil {
			return GraphView{}, fmt.Errorf("chaingraph: list source routes: %w", err)
		}
		sort.Slice(routes, func(i, j int) bool { return routes[i].ID < routes[j].ID })
		for _, route := range routes {
			if !validImpactGraphID(route.ID) {
				return GraphView{}, fmt.Errorf("%w: route id is invalid", ErrInvalidImpactGraph)
			}
			routeRef, err := b.refFor("route", route.ID, route.ID)
			if err != nil {
				return GraphView{}, err
			}
			routeID := b.nodeID(NodeKindRoute, routeRef)
			meta, err := b.metadata(map[string]any{
				"method": route.Method, "path": route.Path, "auth_required": route.AuthRequired,
			})
			if err != nil {
				return GraphView{}, err
			}
			if err := b.addNode(ImpactNode{
				ID: routeID, Kind: NodeKindRoute, RefID: routeRef,
				Label: b.labelText(route.Method+" "+route.Path, routeRef), MetadataJSON: meta,
			}); err != nil {
				return GraphView{}, err
			}
			if err := b.addEdge(routeID, nodeID, EdgeKindMemberOf, false, nil, "{}"); err != nil {
				return GraphView{}, err
			}
		}
	}

	// --- Credentials, identities and cloud topology ---
	credentials, err := st.ListCredentialsByEngagement(ctx, engagementID)
	if err != nil {
		return GraphView{}, fmt.Errorf("chaingraph: list credentials: %w", err)
	}
	sort.Slice(credentials, func(i, j int) bool { return credentials[i].ID < credentials[j].ID })
	credentialNodeIDs := map[string]string{}
	assetNodeByLookup := map[string]string{}
	for _, asset := range assets {
		assetNodeByLookup[asset.ID] = assetNodeIDs[asset.ID]
		if strings.TrimSpace(asset.Hostname) != "" {
			assetNodeByLookup["hostname:"+asset.Hostname] = assetNodeIDs[asset.ID]
		}
		if strings.TrimSpace(asset.IP) != "" {
			assetNodeByLookup["ip:"+asset.IP] = assetNodeIDs[asset.ID]
		}
	}
	for _, cred := range credentials {
		if err := checkEngagement(cred.EngagementID, engagementID); err != nil {
			return GraphView{}, err
		}
		if !validImpactGraphID(cred.ID) {
			return GraphView{}, fmt.Errorf("%w: credential id is invalid", ErrInvalidImpactGraph)
		}
		credRef, err := b.refFor("credential", cred.ID, cred.ID)
		if err != nil {
			return GraphView{}, err
		}
		nodeID := b.nodeID(NodeKindCredential, credRef)
		meta, err := b.metadata(map[string]any{
			"credential_kind": string(cred.Kind), "status": string(cred.Status),
		})
		if err != nil {
			return GraphView{}, err
		}
		label := string(cred.Kind)
		if strings.TrimSpace(cred.Principal) != "" {
			label = string(cred.Kind) + ":" + cred.Principal
		}
		if err := b.addNode(ImpactNode{
			ID: nodeID, Kind: NodeKindCredential, RefID: credRef,
			Label: b.labelText(label, credRef), MetadataJSON: meta,
		}); err != nil {
			return GraphView{}, err
		}
		credentialNodeIDs[cred.ID] = nodeID
		if strings.TrimSpace(cred.Principal) != "" {
			identityKey := strings.TrimSpace(cred.Domain) + "\x00" + strings.TrimSpace(cred.Principal)
			identityDisplay := strings.TrimSpace(cred.Domain) + ":" + strings.TrimSpace(cred.Principal)
			identityRef, err := b.refFor("identity:principal", identityKey, identityDisplay)
			if err != nil {
				return GraphView{}, err
			}
			identityID := b.nodeID(NodeKindIdentity, identityRef)
			identityOwner := impactRefOwnerKey("identity:principal", identityKey)
			idMeta, err := b.metadata(map[string]any{"source": "credential_principal"})
			if err != nil {
				return GraphView{}, err
			}
			if err := b.ensureNode(ImpactNode{
				ID: identityID, Kind: NodeKindIdentity, RefID: identityRef,
				Label: b.labelText(cred.Principal, identityRef), MetadataJSON: idMeta,
			}, identityOwner); err != nil {
				return GraphView{}, err
			}
			if err := b.addEdge(identityID, nodeID, EdgeKindHasCredential, false, nil, "{}"); err != nil {
				return GraphView{}, err
			}
		}
		if strings.TrimSpace(cred.SourceHost) != "" {
			if assetNodeID, ok := assetNodeByLookup[cred.SourceHost]; ok {
				if err := b.addEdge(assetNodeID, nodeID, EdgeKindHasCredential, false, nil, "{}"); err != nil {
					return GraphView{}, err
				}
			} else if assetNodeID, ok := assetNodeByLookup["hostname:"+cred.SourceHost]; ok {
				if err := b.addEdge(assetNodeID, nodeID, EdgeKindHasCredential, false, nil, "{}"); err != nil {
					return GraphView{}, err
				}
			}
		}
	}

	cloudCreds, err := st.ListCloudCredentialsByEngagement(ctx, engagementID)
	if err != nil {
		return GraphView{}, fmt.Errorf("chaingraph: list cloud credentials: %w", err)
	}
	sort.Slice(cloudCreds, func(i, j int) bool { return cloudCreds[i].ID < cloudCreds[j].ID })
	cloudCredentialNodeIDs := map[string]string{}
	for _, cred := range cloudCreds {
		if err := checkEngagement(cred.EngagementID, engagementID); err != nil {
			return GraphView{}, err
		}
		if !validImpactGraphID(cred.ID) {
			return GraphView{}, fmt.Errorf("%w: cloud credential id is invalid", ErrInvalidImpactGraph)
		}
		cloudCredRef, err := b.refFor("credential:cloud", cred.ID, cred.ID)
		if err != nil {
			return GraphView{}, err
		}
		nodeID := "credential:cloud:" + cloudCredRef
		meta, err := b.metadata(map[string]any{
			"credential_kind": cred.CredentialType, "provider": string(cred.Provider), "status": string(cred.Status),
		})
		if err != nil {
			return GraphView{}, err
		}
		if err := b.addNode(ImpactNode{
			ID: nodeID, Kind: NodeKindCredential, RefID: cloudCredRef,
			Label: b.labelText("cloud:"+string(cred.Provider)+":"+cred.CredentialType, cloudCredRef), MetadataJSON: meta,
		}); err != nil {
			return GraphView{}, err
		}
		cloudCredentialNodeIDs[cred.ID] = nodeID
	}

	cloudAccounts, err := st.ListCloudAccountsByEngagement(ctx, engagementID)
	if err != nil {
		return GraphView{}, fmt.Errorf("chaingraph: list cloud accounts: %w", err)
	}
	sort.Slice(cloudAccounts, func(i, j int) bool { return cloudAccounts[i].ID < cloudAccounts[j].ID })
	cloudIdentityIDs := map[string]string{}
	ensureCloudIdentity := func(provider, accountID string) (string, error) {
		cloudKeyRaw := provider + "\x00" + accountID
		ref, err := b.refFor("identity:cloud", cloudKeyRaw, provider+":"+accountID)
		if err != nil {
			return "", err
		}
		if id, ok := cloudIdentityIDs[ref]; ok {
			return id, nil
		}
		id := b.nodeID(NodeKindIdentity, "cloud:"+ref)
		cloudOwner := impactRefOwnerKey("identity:cloud", cloudKeyRaw)
		meta, err := b.metadata(map[string]any{"source": "cloud_account", "provider": provider, "account": accountID})
		if err != nil {
			return "", err
		}
		if err := b.ensureNode(ImpactNode{
			ID: id, Kind: NodeKindIdentity, RefID: "cloud:" + ref,
			Label: b.labelText("cloud:"+ref, ref), MetadataJSON: meta,
		}, cloudOwner); err != nil {
			return "", err
		}
		cloudIdentityIDs[ref] = id
		return id, nil
	}
	for _, acct := range cloudAccounts {
		if err := checkEngagement(acct.EngagementID, engagementID); err != nil {
			return GraphView{}, err
		}
		if _, err := ensureCloudIdentity(string(acct.Provider), acct.AccountID); err != nil {
			return GraphView{}, err
		}
	}
	scopes, err := st.ListCloudAccountScopesByEngagement(ctx, engagementID)
	if err != nil {
		return GraphView{}, fmt.Errorf("chaingraph: list cloud scopes: %w", err)
	}
	sort.Slice(scopes, func(i, j int) bool { return scopes[i].CredentialRef < scopes[j].CredentialRef })
	type cloudScopeLink struct {
		provider string
		account  string
		credNode string
	}
	scopeLinks := make([]cloudScopeLink, 0, len(scopes))
	for _, scope := range scopes {
		if err := checkEngagement(scope.EngagementID, engagementID); err != nil {
			return GraphView{}, err
		}
		identityID, err := ensureCloudIdentity(scope.Provider, scope.AccountID)
		if err != nil {
			return GraphView{}, err
		}
		credNodeID := ""
		if id, ok := credentialNodeIDs[scope.CredentialRef]; ok {
			credNodeID = id
		} else if id, ok := cloudCredentialNodeIDs[scope.CredentialRef]; ok {
			credNodeID = id
		} else if strings.TrimSpace(scope.CredentialRef) != "" {
			cred, gerr := st.GetCredential(ctx, scope.CredentialRef)
			if gerr != nil && !errors.Is(gerr, store.ErrNotFound) {
				return GraphView{}, fmt.Errorf("chaingraph: verify cloud scope credential: %w", gerr)
			}
			if gerr == nil {
				if err := checkEngagement(cred.EngagementID, engagementID); err != nil {
					return GraphView{}, err
				}
			} else {
				cc, cerr := st.GetCloudCredential(ctx, scope.CredentialRef)
				if cerr != nil && !errors.Is(cerr, store.ErrNotFound) {
					return GraphView{}, fmt.Errorf("chaingraph: verify cloud scope cloud credential: %w", cerr)
				}
				if cerr == nil {
					if err := checkEngagement(cc.EngagementID, engagementID); err != nil {
						return GraphView{}, err
					}
				}
			}
		}
		if credNodeID != "" {
			if err := b.addEdge(identityID, credNodeID, EdgeKindHasCredential, false, nil, "{}"); err != nil {
				return GraphView{}, err
			}
			scopeLinks = append(scopeLinks, cloudScopeLink{
				provider: scope.Provider, account: scope.AccountID, credNode: credNodeID,
			})
		}
	}

	cloudResources, err := st.ListCloudResourcesByEngagement(ctx, engagementID)
	if err != nil {
		return GraphView{}, fmt.Errorf("chaingraph: list cloud resources: %w", err)
	}
	sort.Slice(cloudResources, func(i, j int) bool { return cloudResources[i].ID < cloudResources[j].ID })
	for _, res := range cloudResources {
		if err := checkEngagement(res.EngagementID, engagementID); err != nil {
			return GraphView{}, err
		}
		if !validImpactGraphID(res.ID) {
			return GraphView{}, fmt.Errorf("%w: cloud resource id is invalid", ErrInvalidImpactGraph)
		}
		kind := NodeKindCloudResource
		if isDataStoreKind(res) {
			kind = NodeKindDataStore
		}
		resRef, err := b.refFor(string(kind), res.ID, res.ID)
		if err != nil {
			return GraphView{}, err
		}
		id := b.nodeID(kind, resRef)
		meta, err := b.metadata(map[string]any{
			"provider": res.Provider, "account": res.Account, "region": res.Region,
			"resource_kind": res.Kind, "status": res.Status,
		})
		if err != nil {
			return GraphView{}, err
		}
		if err := b.addNode(ImpactNode{
			ID: id, Kind: kind, RefID: resRef, Label: b.labelText(res.Name+" "+res.ResourceID, resRef),
			MetadataJSON: meta,
		}); err != nil {
			return GraphView{}, err
		}
		if strings.TrimSpace(res.Account) != "" {
			identityID, err := ensureCloudIdentity(res.Provider, res.Account)
			if err != nil {
				return GraphView{}, err
			}
			if err := b.addEdge(id, identityID, EdgeKindMemberOf, false, nil, "{}"); err != nil {
				return GraphView{}, err
			}
		}
		for _, link := range scopeLinks {
			if link.provider == res.Provider && link.account == res.Account {
				if err := b.addEdge(link.credNode, id, EdgeKindControls, false, nil, "{}"); err != nil {
					return GraphView{}, err
				}
			}
		}
	}

	// --- V4 platform targets and MITM sessions ---
	platformTargets, err := st.ListPlatformTargets(ctx, engagementID)
	if err != nil {
		return GraphView{}, fmt.Errorf("chaingraph: list platform targets: %w", err)
	}
	sort.Slice(platformTargets, func(i, j int) bool { return platformTargets[i].ID < platformTargets[j].ID })
	platformTargetNodeIDs := map[string]string{}
	for _, target := range platformTargets {
		if err := checkEngagement(target.EngagementID, engagementID); err != nil {
			return GraphView{}, err
		}
		if !validImpactGraphID(target.ID) {
			return GraphView{}, fmt.Errorf("%w: platform target id is invalid", ErrInvalidImpactGraph)
		}
		targetRef, err := b.refFor("asset:platform", target.ID, target.ID)
		if err != nil {
			return GraphView{}, err
		}
		nodeID := "asset:platform:" + targetRef
		meta, err := b.metadata(map[string]any{
			"target_kind": string(target.TargetKind), "platform": target.Platform, "status": string(target.Status),
		})
		if err != nil {
			return GraphView{}, err
		}
		if err := b.addNode(ImpactNode{
			ID: nodeID, Kind: NodeKindAsset, RefID: targetRef,
			Label: b.labelText(target.Name, targetRef), MetadataJSON: meta,
		}); err != nil {
			return GraphView{}, err
		}
		platformTargetNodeIDs[target.ID] = nodeID
	}

	mitmSessions, err := st.ListMITMSessions(ctx, engagementID)
	if err != nil {
		return GraphView{}, fmt.Errorf("chaingraph: list mitm sessions: %w", err)
	}
	sort.Slice(mitmSessions, func(i, j int) bool { return mitmSessions[i].ID < mitmSessions[j].ID })
	for _, mitm := range mitmSessions {
		if err := checkEngagement(mitm.EngagementID, engagementID); err != nil {
			return GraphView{}, err
		}
		if !validImpactGraphID(mitm.ID) {
			return GraphView{}, fmt.Errorf("%w: mitm session id is invalid", ErrInvalidImpactGraph)
		}
		mitmRef, err := b.refFor("session:mitm", mitm.ID, mitm.ID)
		if err != nil {
			return GraphView{}, err
		}
		nodeID := "session:mitm:" + mitmRef
		meta, err := b.metadata(map[string]any{
			"session_kind": "mitm", "status": string(mitm.Status), "profile": mitm.Profile,
		})
		if err != nil {
			return GraphView{}, err
		}
		if err := b.addNode(ImpactNode{
			ID: nodeID, Kind: NodeKindSession, RefID: mitmRef,
			Label: b.labelText("mitm:"+string(mitm.Status), mitmRef), MetadataJSON: meta,
		}); err != nil {
			return GraphView{}, err
		}
		if strings.TrimSpace(mitm.TargetID) != "" {
			if targetNodeID, ok := platformTargetNodeIDs[mitm.TargetID]; ok {
				if err := b.addEdge(nodeID, targetNodeID, EdgeKindCanAccess, false, nil, "{}"); err != nil {
					return GraphView{}, err
				}
			} else {
				target, gerr := st.GetPlatformTarget(ctx, mitm.TargetID)
				if gerr != nil && !errors.Is(gerr, store.ErrNotFound) {
					return GraphView{}, fmt.Errorf("chaingraph: verify mitm target scope: %w", gerr)
				}
				if gerr == nil {
					if err := checkEngagement(target.EngagementID, engagementID); err != nil {
						return GraphView{}, err
					}
				}
			}
		}
	}

	// --- Runtime sessions ---
	sessions, err := st.ListSessionsByEngagement(ctx, engagementID)
	if err != nil {
		return GraphView{}, fmt.Errorf("chaingraph: list sessions: %w", err)
	}
	sort.Slice(sessions, func(i, j int) bool { return sessions[i].ID < sessions[j].ID })
	sessionNodeIDs := map[string]string{}
	for _, sess := range sessions {
		if err := checkEngagement(sess.EngagementID, engagementID); err != nil {
			return GraphView{}, err
		}
		if !validImpactGraphID(sess.ID) {
			return GraphView{}, fmt.Errorf("%w: session id is invalid", ErrInvalidImpactGraph)
		}
		sessRef, err := b.refFor("session", sess.ID, sess.ID)
		if err != nil {
			return GraphView{}, err
		}
		nodeID := b.nodeID(NodeKindSession, sessRef)
		meta, err := b.metadata(map[string]any{
			"provider": string(sess.Provider), "session_kind": string(sess.Kind), "status": string(sess.Status),
		})
		if err != nil {
			return GraphView{}, err
		}
		if err := b.addNode(ImpactNode{
			ID: nodeID, Kind: NodeKindSession, RefID: sessRef,
			Label: b.labelText(string(sess.Kind)+":"+string(sess.Provider), sessRef), MetadataJSON: meta,
		}); err != nil {
			return GraphView{}, err
		}
		sessionNodeIDs[sess.ID] = nodeID
	}
	for _, sess := range sessions {
		nodeID := sessionNodeIDs[sess.ID]
		if strings.TrimSpace(sess.SegmentID) != "" {
			if segNodeID, ok := segmentNodeIDs[sess.SegmentID]; ok {
				if err := b.addEdge(nodeID, segNodeID, EdgeKindCanAccess, false, nil, "{}"); err != nil {
					return GraphView{}, err
				}
			} else {
				seg, gerr := st.GetSegment(ctx, sess.SegmentID)
				if gerr != nil && !errors.Is(gerr, store.ErrNotFound) {
					return GraphView{}, fmt.Errorf("chaingraph: verify session segment scope: %w", gerr)
				}
				if gerr == nil {
					if err := checkEngagement(seg.EngagementID, engagementID); err != nil {
						return GraphView{}, err
					}
				}
			}
		}
		refs, err := sess.SecretRefs()
		if err != nil {
			return GraphView{}, fmt.Errorf("%w: invalid session secret refs", ErrInvalidImpactGraph)
		}
		for _, ref := range refs {
			credNodeID := ""
			if id, ok := credentialNodeIDs[ref]; ok {
				credNodeID = id
			} else if id, ok := cloudCredentialNodeIDs[ref]; ok {
				credNodeID = id
			} else if validImpactGraphID(ref) {
				cred, gerr := st.GetCredential(ctx, ref)
				if gerr != nil && !errors.Is(gerr, store.ErrNotFound) {
					return GraphView{}, fmt.Errorf("chaingraph: verify session credential scope: %w", gerr)
				}
				if gerr == nil {
					if err := checkEngagement(cred.EngagementID, engagementID); err != nil {
						return GraphView{}, err
					}
				} else {
					cc, cerr := st.GetCloudCredential(ctx, ref)
					if cerr != nil && !errors.Is(cerr, store.ErrNotFound) {
						return GraphView{}, fmt.Errorf("chaingraph: verify session cloud credential scope: %w", cerr)
					}
					if cerr == nil {
						if err := checkEngagement(cc.EngagementID, engagementID); err != nil {
							return GraphView{}, err
						}
					}
				}
			}
			if credNodeID != "" {
				if err := b.addEdge(nodeID, credNodeID, EdgeKindHasCredential, false, nil, "{}"); err != nil {
					return GraphView{}, err
				}
			}
		}
	}
	for _, seg := range segments {
		if strings.TrimSpace(seg.PivotViaSessionID) == "" {
			continue
		}
		segNodeID := segmentNodeIDs[seg.ID]
		if sessNodeID, ok := sessionNodeIDs[seg.PivotViaSessionID]; ok {
			if err := b.addEdge(sessNodeID, segNodeID, EdgeKindPivotTo, false, nil, "{}"); err != nil {
				return GraphView{}, err
			}
		} else {
			sess, gerr := st.GetSession(ctx, seg.PivotViaSessionID)
			if gerr != nil && !errors.Is(gerr, store.ErrNotFound) {
				return GraphView{}, fmt.Errorf("chaingraph: verify segment pivot session scope: %w", gerr)
			}
			if gerr == nil {
				if err := checkEngagement(sess.EngagementID, engagementID); err != nil {
					return GraphView{}, err
				}
			}
		}
	}

	// --- Findings and their validated evidence ---
	findings, err := st.ListFindingsByEngagement(ctx, engagementID)
	if err != nil {
		return GraphView{}, fmt.Errorf("chaingraph: list findings: %w", err)
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].ID < findings[j].ID })
	findingNodeIDs := map[string]string{}
	findingVerified := map[string]bool{}
	findingEvidence := map[string][]string{}
	for _, f := range findings {
		if err := checkEngagement(f.EngagementID, engagementID); err != nil {
			return GraphView{}, err
		}
		if !validImpactGraphID(f.ID) {
			return GraphView{}, fmt.Errorf("%w: finding id is invalid", ErrInvalidImpactGraph)
		}
		findingRef, err := b.refFor("finding", f.ID, f.ID)
		if err != nil {
			return GraphView{}, err
		}
		evSet := map[string]bool{}
		evs, err := st.ListEvidenceByFinding(ctx, f.ID)
		if err != nil {
			return GraphView{}, fmt.Errorf("chaingraph: list finding evidence: %w", err)
		}
		for _, ev := range evs {
			if err := checkEngagement(ev.EngagementID, engagementID); err != nil {
				return GraphView{}, err
			}
			if validImpactGraphID(ev.ID) {
				evSet[ev.ID] = true
				resolver.inScope[ev.ID] = true
			}
		}
		for _, capID := range captureIDsByFinding[f.ID] {
			if validImpactGraphID(capID) {
				evSet[capID] = true
			}
		}
		recordRefs, rerr := parseChainRecordEvidenceRefs(f.VerificationRecordJSON)
		if rerr != nil {
			return GraphView{}, rerr
		}
		resolved, err := resolver.resolve(recordRefs, true)
		if err != nil {
			return GraphView{}, err
		}
		for _, ref := range resolved {
			evSet[ref] = true
		}
		refs := sortedSetKeys(evSet)
		findingEvidence[f.ID] = refs
		nodeID := b.nodeID(NodeKindFinding, findingRef)
		meta, err := b.metadata(map[string]any{
			"severity": string(f.Severity), "status": string(f.Status), "vuln_class": f.VulnClass,
		})
		if err != nil {
			return GraphView{}, err
		}
		// A verified finding must carry at least one validated in-scope
		// evidence reference; otherwise it cannot contribute to verified state.
		verified := f.Status == domain.FindingStatusVerified && len(refs) > 0
		if err := b.addNode(ImpactNode{
			ID: nodeID, Kind: NodeKindFinding, RefID: findingRef, Label: b.labelText(f.Title, findingRef),
			Verified: verified, EvidenceRefs: refs, MetadataJSON: meta,
		}); err != nil {
			return GraphView{}, err
		}
		findingNodeIDs[f.ID] = nodeID
		findingVerified[f.ID] = verified
	}
	// Reject captures whose FindingID points to another engagement.
	for findingID := range captureIDsByFinding {
		if _, ok := findingNodeIDs[findingID]; ok {
			continue
		}
		f, gerr := st.GetFinding(ctx, findingID)
		if gerr == nil {
			if err := checkEngagement(f.EngagementID, engagementID); err != nil {
				return GraphView{}, err
			}
		} else if !errors.Is(gerr, store.ErrNotFound) {
			return GraphView{}, fmt.Errorf("chaingraph: verify evidence capture finding scope: %w", gerr)
		}
	}
	for _, f := range findings {
		findingNodeID := findingNodeIDs[f.ID]
		assetIDs, err := parseIDArray(f.AffectedAssetIDsJSON, "affected_asset_ids_json")
		if err != nil {
			return GraphView{}, err
		}
		for _, assetID := range assetIDs {
			assetNodeID, ok := assetNodeIDs[assetID]
			if !ok {
				asset, gerr := st.GetAsset(ctx, assetID)
				if gerr != nil && !errors.Is(gerr, store.ErrNotFound) {
					return GraphView{}, fmt.Errorf("chaingraph: verify finding asset scope: %w", gerr)
				}
				if gerr == nil {
					if err := checkEngagement(asset.EngagementID, engagementID); err != nil {
						return GraphView{}, err
					}
				}
				continue
			}
			if err := b.addEdge(findingNodeID, assetNodeID, EdgeKindImpacts,
				findingVerified[f.ID], findingEvidence[f.ID], "{}"); err != nil {
				return GraphView{}, err
			}
			if err := b.addEdge(assetNodeID, findingNodeID, EdgeKindExploitableBy,
				findingVerified[f.ID], findingEvidence[f.ID], "{}"); err != nil {
				return GraphView{}, err
			}
		}
	}

	// --- Finding chains and steps ---
	chains, err := st.ListFindingChainsByEngagement(ctx, engagementID)
	if err != nil {
		return GraphView{}, fmt.Errorf("chaingraph: list finding chains: %w", err)
	}
	sort.Slice(chains, func(i, j int) bool { return chains[i].ID < chains[j].ID })
	for _, chain := range chains {
		if err := checkEngagement(chain.EngagementID, engagementID); err != nil {
			return GraphView{}, err
		}
		if !validImpactGraphID(chain.ID) {
			return GraphView{}, fmt.Errorf("%w: chain id is invalid", ErrInvalidImpactGraph)
		}
		chainRef, err := b.refFor("chain", chain.ID, chain.ID)
		if err != nil {
			return GraphView{}, err
		}
		steps, err := st.ListFindingChainSteps(ctx, chain.ID)
		if err != nil {
			return GraphView{}, fmt.Errorf("chaingraph: list finding chain steps: %w", err)
		}
		sort.Slice(steps, func(i, j int) bool {
			if steps[i].Seq != steps[j].Seq {
				return steps[i].Seq < steps[j].Seq
			}
			return steps[i].ID < steps[j].ID
		})
		chainEvidenceSet := map[string]bool{}
		type resolvedStep struct {
			step      domain.FindingChainStep
			findingID string
			refs      []string
		}
		resolvedSteps := make([]resolvedStep, 0, len(steps))
		for _, step := range steps {
			findingNodeID, ok := findingNodeIDs[step.FindingID]
			if !ok {
				f, ferr := st.GetFinding(ctx, step.FindingID)
				if errors.Is(ferr, store.ErrNotFound) {
					return GraphView{}, fmt.Errorf("%w: chain step references a missing finding", ErrInvalidImpactGraph)
				}
				if ferr != nil {
					return GraphView{}, fmt.Errorf("chaingraph: load chain step finding: %w", ferr)
				}
				if err := checkEngagement(f.EngagementID, engagementID); err != nil {
					return GraphView{}, err
				}
				return GraphView{}, fmt.Errorf("%w: chain step finding is outside the scoped graph", ErrInvalidImpactGraph)
			}
			rawRefs, rerr := parseEvidenceRefs(step.EvidenceRefJSON)
			if rerr != nil {
				return GraphView{}, fmt.Errorf("%w: parse chain step evidence", ErrInvalidImpactGraph)
			}
			// Chain-step evidence_ref_json keeps the legacy U8 contract:
			// explicit foreign refs fail closed while non-evidence/unknown
			// text is ignored; verification-record evidence_ids are strict.
			refs, err := resolver.resolve(rawRefs, false)
			if err != nil {
				return GraphView{}, err
			}
			for _, ref := range refs {
				chainEvidenceSet[ref] = true
			}
			resolvedSteps = append(resolvedSteps, resolvedStep{step: step, findingID: findingNodeID, refs: refs})
		}
		recordRefs, rerr := parseChainRecordEvidenceRefs(chain.VerificationRecordJSON)
		if rerr != nil {
			return GraphView{}, rerr
		}
		recordResolved, err := resolver.resolve(recordRefs, true)
		if err != nil {
			return GraphView{}, err
		}
		for _, ref := range recordResolved {
			chainEvidenceSet[ref] = true
		}
		chainRefs := sortedSetKeys(chainEvidenceSet)
		chainNodeID := b.nodeID(NodeKindChain, chainRef)
		meta, err := b.metadata(map[string]any{
			"status": string(chain.Status), "severity": string(chain.ChainSeverity),
			"proposed_severity": string(chain.ProposedSeverity),
		})
		if err != nil {
			return GraphView{}, err
		}
		// A verified chain must carry validated evidence refs from its steps
		// or verification record; zero-evidence chains stay candidate in the
		// verified-state graph.
		chainVerified := chain.Status == domain.FindingChainStatusVerified && len(chainRefs) > 0
		if err := b.addNode(ImpactNode{
			ID: chainNodeID, Kind: NodeKindChain, RefID: chainRef,
			Label: b.labelText(chain.Title, chainRef), Verified: chainVerified,
			EvidenceRefs: chainRefs, MetadataJSON: meta,
		}); err != nil {
			return GraphView{}, err
		}
		for i, rs := range resolvedSteps {
			memberVerified := chainVerified && findingVerified[rs.step.FindingID]
			meta, err := b.metadata(map[string]any{
				"seq": strconv.Itoa(rs.step.Seq), "step_role": rs.step.StepRole,
			})
			if err != nil {
				return GraphView{}, err
			}
			if err := b.addEdge(rs.findingID, chainNodeID, EdgeKindMemberOf,
				memberVerified, rs.refs, meta); err != nil {
				return GraphView{}, err
			}
			if i > 0 {
				prev := resolvedSteps[i-1]
				reqRefs := append(append([]string(nil), prev.refs...), rs.refs...)
				reqMeta, err := b.metadata(map[string]any{"seq": strconv.Itoa(rs.step.Seq)})
				if err != nil {
					return GraphView{}, err
				}
				reqVerified := chainVerified && findingVerified[prev.step.FindingID] && findingVerified[rs.step.FindingID]
				if err := b.addEdge(rs.findingID, prev.findingID, EdgeKindRequires,
					reqVerified, reqRefs, reqMeta); err != nil {
					return GraphView{}, err
				}
			}
		}
	}

	// --- V5 crypto proof runs, transfers and wallet findings ---
	cryptoRuns, err := st.ListCryptoProofRuns(ctx, engagementID)
	if err != nil {
		return GraphView{}, fmt.Errorf("chaingraph: list crypto proof runs: %w", err)
	}
	sort.Slice(cryptoRuns, func(i, j int) bool { return cryptoRuns[i].ID < cryptoRuns[j].ID })
	cryptoRunNodeIDs := map[string]string{}
	cryptoRunVerified := map[string]bool{}
	for _, run := range cryptoRuns {
		if err := checkEngagement(run.EngagementID, engagementID); err != nil {
			return GraphView{}, err
		}
		if !validImpactGraphID(run.ID) {
			return GraphView{}, fmt.Errorf("%w: crypto proof run id is invalid", ErrInvalidImpactGraph)
		}
		runRef, err := b.refFor("crypto_asset", run.ID, run.ID)
		if err != nil {
			return GraphView{}, err
		}
		rawRefs, err := parseStringListJSON(run.EvidenceRefsJSON, "crypto proof run evidence_refs_json")
		if err != nil {
			return GraphView{}, err
		}
		refs, err := resolver.resolve(rawRefs, true)
		if err != nil {
			return GraphView{}, err
		}
		nodeID := b.nodeID(NodeKindCryptoAsset, runRef)
		meta, err := b.metadata(map[string]any{
			"record": "crypto_proof_run", "proof_kind": string(run.Kind),
			"status": string(run.Status), "chain": string(run.Chain),
			"network": string(run.Network), "verifier_status": run.VerifierStatus,
		})
		if err != nil {
			return GraphView{}, err
		}
		runVerified := run.Status == domain.ProofVerified && len(refs) > 0
		label := string(run.Chain) + " " + string(run.Network)
		if strings.TrimSpace(run.WalletAddress) != "" {
			label += " " + run.WalletAddress
		}
		if err := b.addNode(ImpactNode{
			ID: nodeID, Kind: NodeKindCryptoAsset, RefID: runRef,
			Label: b.labelText(label, runRef), Verified: runVerified,
			EvidenceRefs: refs, MetadataJSON: meta,
		}); err != nil {
			return GraphView{}, err
		}
		cryptoRunNodeIDs[run.ID] = nodeID
		cryptoRunVerified[run.ID] = runVerified
		if strings.TrimSpace(run.KeyFindingID) != "" {
			if findingNodeID, ok := findingNodeIDs[run.KeyFindingID]; ok {
				if err := b.addEdge(findingNodeID, nodeID, EdgeKindImpacts,
					runVerified && findingVerified[run.KeyFindingID], refs, "{}"); err != nil {
					return GraphView{}, err
				}
			} else {
				f, gerr := st.GetFinding(ctx, run.KeyFindingID)
				if gerr != nil && !errors.Is(gerr, store.ErrNotFound) {
					return GraphView{}, fmt.Errorf("chaingraph: verify crypto run finding scope: %w", gerr)
				}
				if gerr == nil {
					if err := checkEngagement(f.EngagementID, engagementID); err != nil {
						return GraphView{}, err
					}
				}
			}
		}
		transfers, err := st.ListCryptoTransfersByProofRun(ctx, run.ID)
		if err != nil {
			return GraphView{}, fmt.Errorf("chaingraph: list crypto transfers: %w", err)
		}
		sort.Slice(transfers, func(i, j int) bool { return transfers[i].ID < transfers[j].ID })
		for _, transfer := range transfers {
			if err := checkEngagement(transfer.EngagementID, engagementID); err != nil {
				return GraphView{}, err
			}
			if !validImpactGraphID(transfer.ID) {
				return GraphView{}, fmt.Errorf("%w: crypto transfer id is invalid", ErrInvalidImpactGraph)
			}
			txEvidence, err := st.ListCryptoTxEvidence(ctx, transfer.ID)
			if err != nil {
				return GraphView{}, fmt.Errorf("chaingraph: list crypto tx evidence: %w", err)
			}
			sort.Slice(txEvidence, func(i, j int) bool { return txEvidence[i].ID < txEvidence[j].ID })
			transferRef, err := b.refFor("crypto_asset:transfer", transfer.ID, transfer.ID)
			if err != nil {
				return GraphView{}, err
			}
			var txRefs []string
			for _, tx := range txEvidence {
				if strings.TrimSpace(tx.EvidenceID) != "" {
					resolved, err := resolver.resolve([]string{tx.EvidenceID}, true)
					if err != nil {
						return GraphView{}, err
					}
					txRefs = append(txRefs, resolved...)
				}
			}
			txRefs, err = validateAndNormalizeRefs(txRefs)
			if err != nil {
				return GraphView{}, err
			}
			transferID := "crypto_asset:transfer:" + transferRef
			meta, err := b.metadata(map[string]any{
				"record": "crypto_transfer", "chain": string(transfer.Chain),
				"network": string(transfer.Network), "status": string(transfer.Status),
				"asset_kind": string(transfer.AssetKind),
			})
			if err != nil {
				return GraphView{}, err
			}
			label := string(transfer.AssetKind)
			if strings.TrimSpace(transfer.AssetID) != "" {
				label += ":" + transfer.AssetID
			}
			transferVerified := transfer.Status == domain.TransferConfirmed && len(txEvidence) > 0 && len(txRefs) > 0
			if err := b.addNode(ImpactNode{
				ID: transferID, Kind: NodeKindCryptoAsset, RefID: transferRef,
				Label: b.labelText(label, transferRef), Verified: transferVerified,
				EvidenceRefs: txRefs, MetadataJSON: meta,
			}); err != nil {
				return GraphView{}, err
			}
			if err := b.addEdge(transferID, nodeID, EdgeKindMemberOf,
				transferVerified && runVerified, txRefs, "{}"); err != nil {
				return GraphView{}, err
			}
		}
	}

	walletFindings, err := st.ListCryptoWalletFindings(ctx, engagementID)
	if err != nil {
		return GraphView{}, fmt.Errorf("chaingraph: list crypto wallet findings: %w", err)
	}
	sort.Slice(walletFindings, func(i, j int) bool { return walletFindings[i].ID < walletFindings[j].ID })
	for _, wf := range walletFindings {
		if err := checkEngagement(wf.EngagementID, engagementID); err != nil {
			return GraphView{}, err
		}
		if !validImpactGraphID(wf.ID) {
			return GraphView{}, fmt.Errorf("%w: crypto wallet finding id is invalid", ErrInvalidImpactGraph)
		}
		walletRef, err := b.refFor("credential:wallet", wf.ID, wf.ID)
		if err != nil {
			return GraphView{}, err
		}
		var refs []string
		if strings.TrimSpace(wf.EvidenceID) != "" {
			resolved, err := resolver.resolve([]string{wf.EvidenceID}, true)
			if err != nil {
				return GraphView{}, err
			}
			refs = resolved
		}
		nodeID := "credential:wallet:" + walletRef
		meta, err := b.metadata(map[string]any{
			"credential_kind": "crypto_wallet", "format": string(wf.Format),
			"chain": string(wf.Chain), "validated": wf.Validated,
		})
		if err != nil {
			return GraphView{}, err
		}
		walletVerified := wf.Validated && wf.PurgedAt.IsZero() && len(refs) > 0
		if err := b.addNode(ImpactNode{
			ID: nodeID, Kind: NodeKindCredential, RefID: walletRef,
			Label:        b.labelText("crypto_wallet:"+string(wf.Format), walletRef),
			Verified:     walletVerified,
			EvidenceRefs: refs, MetadataJSON: meta,
		}); err != nil {
			return GraphView{}, err
		}
		if strings.TrimSpace(wf.ProofRunID) != "" {
			if runNodeID, ok := cryptoRunNodeIDs[wf.ProofRunID]; ok {
				if err := b.addEdge(nodeID, runNodeID, EdgeKindMemberOf,
					walletVerified && cryptoRunVerified[wf.ProofRunID], refs, "{}"); err != nil {
					return GraphView{}, err
				}
			} else {
				run, gerr := st.GetCryptoProofRun(ctx, wf.ProofRunID)
				if gerr != nil && !errors.Is(gerr, store.ErrNotFound) {
					return GraphView{}, fmt.Errorf("chaingraph: verify crypto wallet proof run scope: %w", gerr)
				}
				if gerr == nil {
					if err := checkEngagement(run.EngagementID, engagementID); err != nil {
						return GraphView{}, err
					}
				}
			}
		}
	}

	// --- Operator-confirmed impact goals (V3 brief/coverage + V4 proofs) ---
	type goalState struct {
		sources  map[string]bool
		verified bool
		evidence map[string]bool
	}
	goals := map[string]*goalState{}
	ensureGoal := func(goal string) *goalState {
		gs, ok := goals[goal]
		if !ok {
			gs = &goalState{sources: map[string]bool{}, evidence: map[string]bool{}}
			goals[goal] = gs
		}
		return gs
	}
	brief, err := st.GetLatestApprovedCampaignBrief(ctx, engagementID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return GraphView{}, fmt.Errorf("chaingraph: load latest campaign brief: %w", err)
	}
	if err == nil && brief != nil {
		if err := checkEngagement(brief.EngagementID, engagementID); err != nil {
			return GraphView{}, err
		}
		rawGoals, gerr := parseStringListJSON(brief.ImpactGoalsJSON, "campaign brief impact_goals_json")
		if gerr != nil {
			return GraphView{}, gerr
		}
		for _, goal := range rawGoals {
			goal = strings.TrimSpace(goal)
			if err := b.validateCanonicalGoal(goal); err != nil {
				return GraphView{}, err
			}
			ensureGoal(goal).sources["campaign_brief"] = true
		}
	}
	coverageItems, err := st.ListCampaignCoverageItems(ctx, engagementID)
	if err != nil {
		return GraphView{}, fmt.Errorf("chaingraph: list campaign coverage items: %w", err)
	}
	sort.Slice(coverageItems, func(i, j int) bool { return coverageItems[i].ID < coverageItems[j].ID })
	for _, item := range coverageItems {
		if err := checkEngagement(item.EngagementID, engagementID); err != nil {
			return GraphView{}, err
		}
		rawRefs, rerr := parseEvidenceRefs(item.EvidenceRefsJSON)
		if rerr != nil {
			return GraphView{}, fmt.Errorf("%w: parse coverage evidence refs", ErrInvalidImpactGraph)
		}
		if _, err := resolver.resolve(rawRefs, true); err != nil {
			return GraphView{}, err
		}
		findingIDs, ferr := parseStringListJSON(item.FindingIDsJSON, "coverage finding_ids_json")
		if ferr != nil {
			return GraphView{}, ferr
		}
		for _, findingID := range findingIDs {
			findingID = strings.TrimSpace(findingID)
			if findingID == "" {
				continue
			}
			if _, ok := findingNodeIDs[findingID]; ok {
				continue
			}
			if validImpactGraphID(findingID) {
				f, gerr := st.GetFinding(ctx, findingID)
				if gerr != nil && !errors.Is(gerr, store.ErrNotFound) {
					return GraphView{}, fmt.Errorf("chaingraph: verify coverage finding scope: %w", gerr)
				}
				if gerr == nil {
					if err := checkEngagement(f.EngagementID, engagementID); err != nil {
						return GraphView{}, err
					}
				}
			}
		}
		if item.Kind != domain.CoverageImpactGoal {
			continue
		}
		goal := strings.TrimSpace(item.DedupeKey)
		if goal == "" {
			goal = strings.TrimSpace(item.Title)
		}
		if err := b.validateCanonicalGoal(goal); err != nil {
			return GraphView{}, err
		}
		ensureGoal(goal).sources["coverage_item"] = true
	}
	impactProofs, err := st.ListImpactProofs(ctx, engagementID)
	if err != nil {
		return GraphView{}, fmt.Errorf("chaingraph: list impact proofs: %w", err)
	}
	sort.Slice(impactProofs, func(i, j int) bool { return impactProofs[i].ID < impactProofs[j].ID })
	type proofLink struct {
		goal      string
		targetRef string
		verified  bool
		refs      []string
	}
	proofLinks := make([]proofLink, 0, len(impactProofs))
	for _, proof := range impactProofs {
		if err := checkEngagement(proof.EngagementID, engagementID); err != nil {
			return GraphView{}, err
		}
		goal := strings.TrimSpace(string(proof.Goal))
		if !domain.ImpactGoalV4(goal).Valid() || b.redact == nil || b.redact(goal) != goal {
			return GraphView{}, fmt.Errorf("%w: unknown impact proof goal", ErrInvalidImpactGraph)
		}
		refs, err := resolver.resolve(proof.EvidenceIDs, true)
		if err != nil {
			return GraphView{}, err
		}
		if len(refs) == 0 {
			return GraphView{}, fmt.Errorf("%w: impact proof requires validated evidence", ErrImpactEvidenceInvalid)
		}
		gs := ensureGoal(goal)
		gs.sources["impact_proof"] = true
		verified := proof.Status == domain.ImpactProofVerified
		if verified {
			gs.verified = true
			for _, ref := range refs {
				gs.evidence[ref] = true
			}
		}
		proofLinks = append(proofLinks, proofLink{
			goal: goal, targetRef: proof.TargetRef, verified: verified, refs: refs,
		})
	}
	goalNodeIDs := map[string]string{}
	goalNames := make([]string, 0, len(goals))
	for goal := range goals {
		goalNames = append(goalNames, goal)
	}
	sort.Strings(goalNames)
	for _, goal := range goalNames {
		gs := goals[goal]
		metaFields, err := goalWithSourcesMetadata(goal, gs.sources)
		if err != nil {
			return GraphView{}, err
		}
		meta, err := b.metadata(metaFields)
		if err != nil {
			return GraphView{}, err
		}
		refs := make([]string, 0, len(gs.evidence))
		if gs.verified {
			for ref := range gs.evidence {
				refs = append(refs, ref)
			}
		}
		refs, err = validateAndNormalizeRefs(refs)
		if err != nil {
			return GraphView{}, err
		}
		goalRef, err := b.refFor("impact_goal", goal, goal)
		if err != nil {
			return GraphView{}, err
		}
		nodeID := b.nodeID(NodeKindImpactGoal, goalRef)
		if err := b.addNode(ImpactNode{
			ID: nodeID, Kind: NodeKindImpactGoal, RefID: goalRef,
			Label: b.labelText(goal, goalRef), Verified: gs.verified,
			EvidenceRefs: refs, MetadataJSON: meta,
		}); err != nil {
			return GraphView{}, err
		}
		goalNodeIDs[goal] = nodeID
	}
	// Link verified/draft impact proof targets to their goal when the target
	// resolves to an in-scope node. Candidate-only draft edges stay unverified.
	allNodeIDs := make([]string, 0, len(b.nodes))
	for id := range b.nodes {
		allNodeIDs = append(allNodeIDs, id)
	}
	sort.Strings(allNodeIDs)
	findTargetNode := func(ref string) (string, error) {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			return "", nil
		}
		if _, ok := b.nodes[ref]; ok {
			return ref, nil
		}
		for _, id := range allNodeIDs {
			if b.nodes[id].RefID == ref {
				return id, nil
			}
		}
		// Fail closed if a proof target points at another engagement's finding
		// or asset; free-form target strings that match nothing are ignored.
		if f, ferr := st.GetFinding(ctx, ref); ferr == nil {
			if err := checkEngagement(f.EngagementID, engagementID); err != nil {
				return "", err
			}
		} else if !errors.Is(ferr, store.ErrNotFound) {
			return "", fmt.Errorf("chaingraph: verify proof target scope: %w", ferr)
		}
		if a, aerr := st.GetAsset(ctx, ref); aerr == nil {
			if err := checkEngagement(a.EngagementID, engagementID); err != nil {
				return "", err
			}
		} else if !errors.Is(aerr, store.ErrNotFound) {
			return "", fmt.Errorf("chaingraph: verify proof target asset scope: %w", aerr)
		}
		return "", nil
	}
	for _, link := range proofLinks {
		targetID, err := findTargetNode(link.targetRef)
		if err != nil {
			return GraphView{}, err
		}
		if targetID == "" {
			continue
		}
		goalID := goalNodeIDs[link.goal]
		if targetID == goalID {
			continue
		}
		if err := b.addEdge(targetID, goalID, EdgeKindImpacts, link.verified, link.refs, "{}"); err != nil {
			return GraphView{}, err
		}
	}

	// --- Lifecycle annotation + live-subgraph goal reachability (Task 7) ---
	// Non-finding nodes default to Active=true with an empty Lifecycle; finding
	// nodes carry the Task-6 derivation.
	for id, n := range b.nodes {
		if n.Kind != NodeKindFinding {
			n.Active = true
			b.nodes[id] = n
		}
	}
	assetSegments := make(map[string]string, len(assets))
	for _, a := range assets {
		assetSegments[a.ID] = a.SegmentID
	}
	sightings, err := st.ListAssetSightingsByEngagement(ctx, engagementID)
	if err != nil {
		return GraphView{}, fmt.Errorf("chaingraph: list asset sightings: %w", err)
	}
	coverage, err := st.ListReconCoverageByEngagement(ctx, engagementID)
	if err != nil {
		return GraphView{}, fmt.Errorf("chaingraph: list recon coverage: %w", err)
	}
	now := deps.Now()
	removed := map[string]bool{}   // fixed/rejected finding nodes (dropped from live subgraph)
	liveSeeds := make([]string, 0) // canonically-verified finding nodes that survive the cut
	for _, f := range findings {
		nodeID := findingNodeIDs[f.ID]
		outcomes, err := st.ListFindingRetestOutcomesByFinding(ctx, f.ID)
		if err != nil {
			return GraphView{}, fmt.Errorf("chaingraph: list finding retest outcomes: %w", err)
		}
		lifecycle, active := DeriveFindingLifecycle(f, outcomes, sightings, coverage, assetSegments, now)
		n := b.nodes[nodeID]
		n.Lifecycle = lifecycle
		n.Active = active
		b.nodes[nodeID] = n
		// Only fixed/rejected leave the reachability subgraph; absent stays
		// present (unseen != disproven — the finding is still real).
		if lifecycle == LifecycleFixed || lifecycle == LifecycleRejected {
			removed[nodeID] = true
		}
		// Seed reachability from any canonically-verified finding that survives
		// the cut. A verified finding that is stale or absent still seeds (its
		// goal stays reachable — unretested/unseen is not disproven); only
		// fixed/rejected (in removed) break it. Unverified/candidate never seed
		// (anti-lulling — an unproven finding must not hold a goal reachable).
		if f.Status == domain.FindingStatusVerified && !removed[nodeID] {
			liveSeeds = append(liveSeeds, nodeID)
		}
	}

	view := b.view()

	// Forward adjacency over every edge; reachability rides existing edge kinds.
	adj := make(map[string][]string, len(view.Edges))
	goalInbound := map[string]bool{}
	for _, e := range view.Edges {
		adj[e.FromNodeID] = append(adj[e.FromNodeID], e.ToNodeID)
		if e.Kind == EdgeKindImpacts {
			goalInbound[e.ToNodeID] = true
		}
	}
	sort.Strings(liveSeeds)
	removedSeeds := make([]string, 0, len(removed))
	for id := range removed {
		removedSeeds = append(removedSeeds, id)
	}
	sort.Strings(removedSeeds)
	// Live subgraph: live verified seeds, fixed/rejected nodes excluded.
	liveReached := reachableSet(liveSeeds, adj, removed)
	// Full graph: the cut findings count as seeds too, so a goal they once
	// proved still reads reachable before removal — that contrast is CutBy.
	fullSeeds := append(append([]string(nil), liveSeeds...), removedSeeds...)
	fullReached := reachableSet(fullSeeds, adj, nil)
	// Per removed finding, which nodes it can reach over the full graph.
	removedReach := make(map[string]map[string]bool, len(removedSeeds))
	for _, r := range removedSeeds {
		removedReach[r] = reachableSet([]string{r}, adj, nil)
	}

	goalReach := make(map[string]GoalReach, len(goalNodeIDs))
	goalNodeSet := make(map[string]bool, len(goalNodeIDs))
	for _, goalID := range goalNodeIDs {
		goalNodeSet[goalID] = true
	}
	for goalID := range goalNodeSet {
		// A goal with no resolved impact-proof inbound has no escalation edge;
		// its reachability follows the goal's own proven state, untouched by
		// finding lifecycle.
		if !goalInbound[goalID] {
			goalReach[goalID] = GoalReach{Reachable: b.nodes[goalID].Verified}
			continue
		}
		if liveReached[goalID] {
			goalReach[goalID] = GoalReach{Reachable: true}
			continue
		}
		gr := GoalReach{Reachable: false}
		if fullReached[goalID] {
			cut := make([]string, 0, len(removedSeeds))
			for _, r := range removedSeeds {
				if removedReach[r][goalID] {
					cut = append(cut, r)
				}
			}
			sort.Strings(cut)
			gr.CutBy = cut
		}
		goalReach[goalID] = gr
	}
	view.GoalReach = goalReach

	return view, nil
}
