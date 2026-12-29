package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/operatorsurface"
	"pwnix/internal/policy"
	"pwnix/internal/researchtools"
	"pwnix/internal/store"
	"pwnix/internal/toolcatalog"
)

// ToolSource identifies the registry/surface an entry in the ToolMatrix came
// from. The set is intentionally extensible: later H2/H3/H4 tasks register
// new tools into the existing source adapters or add a new source without
// duplicating names within an adapter.
type ToolSource string

const (
	ToolSourceManifest   ToolSource = "manifest"
	ToolSourceInternal   ToolSource = "internal"
	ToolSourceSupervisor ToolSource = "supervisor"
	ToolSourceAssistant  ToolSource = "assistant"
	ToolSourceU3         ToolSource = "u3"
	ToolSourceU4         ToolSource = "u4"
	ToolSourceU5         ToolSource = "u5"
	ToolSourceU8         ToolSource = "u8"
	ToolSourceV4         ToolSource = "v4"
	ToolSourceV5         ToolSource = "v5"
	ToolSourceGatedBash  ToolSource = "gated_bash"
)

// ToolMatrixEntry is the concrete, policy-aware inventory row shared by the
// worker catalog tool, API metadata and planner/summary helpers. It contains
// no secrets or operator-supplied values.
type ToolMatrixEntry struct {
	Name              string          `json:"name"`
	Source            string          `json:"source"`
	Description       string          `json:"description"`
	InputSchema       json.RawMessage `json:"input_schema,omitempty"`
	Roles             []string        `json:"roles"`
	Risk              string          `json:"risk"`
	ApprovalClass     string          `json:"approval_class"`
	RequiresApproval  bool            `json:"requires_approval"`
	OperatorOnly      bool            `json:"operator_only"`
	PlannerSelectable bool            `json:"planner_selectable"`
	Capabilities      []string        `json:"capabilities,omitempty"`
	CapMetric         string          `json:"cap_metric,omitempty"`
	Available         bool            `json:"available"`
	UnavailableReason string          `json:"unavailable_reason,omitempty"`
}

// ToolMatrixSource is an explicit adapter supplying entries for one tool
// surface. Entries are declarations: filtering by role and deduplication are
// applied by ToolMatrix.Build so every surface shares the same rules.
type ToolMatrixSource interface {
	Source() ToolSource
	Entries(ctx context.Context, st *store.Store, eng *domain.Engagement, pol domain.EngagementPolicy, role string, now time.Time) ([]ToolMatrixEntry, error)
}

// ToolMatrix is an immutable registry of ToolMatrixSource adapters built from
// the existing tool registries. It never mutates the underlying registries.
type ToolMatrix struct {
	sources []ToolMatrixSource
}

// NewToolMatrix builds an immutable ToolMatrix from source adapters. Nil,
// source-less and duplicate adapters fail closed.
func NewToolMatrix(sources ...ToolMatrixSource) (*ToolMatrix, error) {
	if len(sources) == 0 {
		return nil, errors.New("engine: tool matrix requires at least one source")
	}
	seen := map[ToolSource]bool{}
	copied := make([]ToolMatrixSource, 0, len(sources))
	for i, source := range sources {
		if source == nil {
			return nil, fmt.Errorf("engine: tool matrix source #%d is nil", i)
		}
		name := source.Source()
		if strings.TrimSpace(string(name)) == "" || name != ToolSource(strings.TrimSpace(string(name))) {
			return nil, fmt.Errorf("engine: tool matrix source #%d has invalid source name %q", i, name)
		}
		if seen[name] {
			return nil, fmt.Errorf("engine: duplicate tool matrix source %q", name)
		}
		seen[name] = true
		copied = append(copied, source)
	}
	return &ToolMatrix{sources: copied}, nil
}

var defaultToolMatrix = mustDefaultToolMatrix()

func mustDefaultToolMatrix() *ToolMatrix {
	matrix, err := NewToolMatrix(
		manifestSource{},
		internalSource{},
		supervisorSource{},
		assistantSource{},
		u3Source{},
		u4Source{},
		u5Source{},
		u8Source{},
		v4Source{},
		v5Source{},
		gatedBashSource{},
	)
	if err != nil {
		panic(fmt.Sprintf("engine: build default tool matrix: %v", err))
	}
	return matrix
}

// DefaultToolMatrix returns the immutable default matrix composed from the
// existing manifest/internal/supervisor/assistant and V2/V4/V5/P2 adapters.
func DefaultToolMatrix() *ToolMatrix { return defaultToolMatrix }

// BuildToolMatrix builds the deterministic default matrix for role. Passing an
// empty role returns all surface entries (keyed by source+name); a role-scoped
// call filters to role-allowed entries, applies specialist deny rules and
// deduplicates overlapping surfaces by name. A nil engagement/policy/image
// probe is safe: engagement/policy availability checks and image probes are
// skipped when nil.
func BuildToolMatrix(st *store.Store, engagement *domain.Engagement, pol domain.EngagementPolicy, role string, now time.Time, imageProbe func(context.Context, string) error) ([]ToolMatrixEntry, error) {
	return BuildToolMatrixContext(context.Background(), st, engagement, pol, role, now, imageProbe)
}

// BuildToolMatrixContext is BuildToolMatrix with a caller context used for
// image availability probes.
func BuildToolMatrixContext(ctx context.Context, st *store.Store, engagement *domain.Engagement, pol domain.EngagementPolicy, role string, now time.Time, imageProbe func(context.Context, string) error) ([]ToolMatrixEntry, error) {
	return DefaultToolMatrix().Build(ctx, st, engagement, pol, role, now, imageProbe)
}

// Build collects entries from every registered source, normalizes/filters them
// and returns a deterministically sorted deep copy.
func (m *ToolMatrix) Build(ctx context.Context, st *store.Store, eng *domain.Engagement, pol domain.EngagementPolicy, role string, now time.Time, imageProbe func(context.Context, string) error) ([]ToolMatrixEntry, error) {
	if m == nil {
		return nil, errors.New("engine: tool matrix is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if imageProbe != nil {
		ctx = context.WithValue(ctx, toolMatrixImageProbeKey{}, imageProbe)
	}
	role = strings.TrimSpace(role)
	entries := make([]ToolMatrixEntry, 0, 64)
	seen := map[string]bool{}
	for _, source := range m.sources {
		raw, err := source.Entries(ctx, st, eng, pol, role, now)
		if err != nil {
			return nil, fmt.Errorf("engine: tool matrix source %s: %w", source.Source(), err)
		}
		for i := range raw {
			entry := cloneToolMatrixEntry(raw[i])
			if entry.Source == "" {
				entry.Source = string(source.Source())
			}
			if entry.Source != string(source.Source()) {
				return nil, fmt.Errorf("engine: tool matrix source %s returned entry %q with source %q", source.Source(), entry.Name, entry.Source)
			}
			if strings.TrimSpace(entry.Name) == "" || entry.Name != strings.TrimSpace(entry.Name) {
				return nil, fmt.Errorf("engine: tool matrix source %s returned an invalid tool name %q", source.Source(), entry.Name)
			}
			if len(entry.InputSchema) > 0 && !json.Valid(entry.InputSchema) {
				return nil, fmt.Errorf("engine: tool matrix source %s tool %q has invalid input schema", source.Source(), entry.Name)
			}
			if entry.PlannerSelectable && entry.OperatorOnly {
				entry.PlannerSelectable = false
			}
			// Image probe availability for manifest entries is computed in the
			// manifest adapters (which have the image ref). Here we only ensure
			// a nil probe never fails.
			key := entry.Source + "\x00" + entry.Name
			if seen[key] {
				return nil, fmt.Errorf("engine: duplicate tool matrix entry %q in source %s", entry.Name, entry.Source)
			}
			seen[key] = true
			entries = append(entries, entry)
		}
	}

	if role != "" {
		filtered := make([]ToolMatrixEntry, 0, len(entries))
		byName := map[string]int{}
		for _, entry := range entries {
			if !toolMatrixEntryAllowsRole(entry, role) {
				continue
			}
			if role == agents.RoleREAAnalyst && reaAnalystToolDenied(entry.Name) {
				continue
			}
			if role == agents.RoleLabReplay && (entry.Source == string(ToolSourceManifest) || entry.Source == string(ToolSourceGatedBash)) {
				if manifest, ok := toolcatalog.Get(entry.Name); ok && !specialistManifestAllowed(role, manifest) {
					continue
				}
			}
			if idx, exists := byName[entry.Name]; exists {
				// Surfaces overlap for a few names (for example
				// knowledge_attack_* or run_playbook). Prefer the surface
				// specific entry (supervisor/assistant) over the internal
				// mirror for role-filtered results.
				if matrixSourcePriority(ToolSource(entry.Source)) > matrixSourcePriority(ToolSource(filtered[idx].Source)) {
					filtered[idx] = entry
				}
				continue
			}
			byName[entry.Name] = len(filtered)
			filtered = append(filtered, entry)
		}
		entries = filtered
	}

	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].Name != entries[j].Name {
			return entries[i].Name < entries[j].Name
		}
		if entries[i].Source != entries[j].Source {
			return entries[i].Source < entries[j].Source
		}
		return entries[i].Description < entries[j].Description
	})
	return entries, nil
}

func matrixSourcePriority(source ToolSource) int {
	switch source {
	case ToolSourceSupervisor:
		return 100
	case ToolSourceAssistant:
		return 90
	case ToolSourceManifest, ToolSourceGatedBash:
		return 80
	case ToolSourceV5:
		return 70
	case ToolSourceV4:
		return 65
	case ToolSourceU5:
		return 60
	case ToolSourceU3:
		return 55
	case ToolSourceU4:
		return 50
	case ToolSourceU8:
		return 45
	case ToolSourceInternal:
		return 10
	default:
		return 20
	}
}

func cloneToolMatrixEntry(entry ToolMatrixEntry) ToolMatrixEntry {
	entry.Roles = append([]string(nil), entry.Roles...)
	entry.Capabilities = append([]string(nil), entry.Capabilities...)
	if entry.InputSchema != nil {
		entry.InputSchema = append(json.RawMessage(nil), entry.InputSchema...)
	}
	return entry
}

func toolMatrixEntryAllowsRole(entry ToolMatrixEntry, role string) bool {
	for _, candidate := range entry.Roles {
		if candidate == role {
			return true
		}
	}
	return false
}

// --- shared availability helpers -----------------------------------------

func matrixPolicyAvailability(eng *domain.Engagement, pol domain.EngagementPolicy, meta policy.ToolMeta, now time.Time) (bool, string) {
	if eng == nil {
		return true, ""
	}
	decision := policy.Evaluate(*eng, pol, meta, now)
	if decision.Kind == policy.DecisionDeny {
		return false, decision.Reason
	}
	return true, ""
}

func matrixEngagementAvailability(eng *domain.Engagement, now time.Time) (bool, string) {
	if eng == nil {
		return true, ""
	}
	if !eng.Authorized(now) {
		return false, "engagement is not active or is outside its authorized validity window"
	}
	return true, ""
}

type toolMatrixImageProbeKey struct{}

func matrixImageProbeFromContext(ctx context.Context) func(context.Context, string) error {
	if ctx == nil {
		return nil
	}
	probe, _ := ctx.Value(toolMatrixImageProbeKey{}).(func(context.Context, string) error)
	return probe
}

func probeMatrixImage(ctx context.Context, probe func(context.Context, string) error, imageRef string) (bool, string) {
	imageRef = strings.TrimSpace(imageRef)
	if probe == nil || imageRef == "" {
		return true, ""
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := probe(ctx, imageRef); err != nil {
		// Never echo probe error text: it may contain environment values or
		// secrets. The image ref and a stable label are sufficient/safe.
		return false, "image unavailable: " + imageRef
	}
	return true, ""
}

func policyExplicitlyAllowsTool(pol domain.EngagementPolicy, toolName string) bool {
	for _, entry := range pol.AllowedPacksTools {
		if strings.TrimSpace(entry) == toolName {
			return true
		}
	}
	return false
}

var matrixWorkerRoles = map[string]bool{
	agents.RoleRecon:                 true,
	agents.RoleAnalyst:               true,
	agents.RoleExploit:               true,
	agents.RoleVerifier:              true,
	agents.RoleLabReplay:             true,
	agents.RoleREAAnalyst:            true,
	agents.RoleReporter:              true,
	researchtools.RoleCodeAnalyst:    true,
	researchtools.RoleVulnResearcher: true,
	researchtools.RoleExploitDev:     true,
	researchtools.RolePOCVerifier:    true,
	agents.RoleAPTOperator:           true,
	agents.RoleExploitResearcher:     true,
}

func rolesContainAnyWorkerRole(roles []string) bool {
	for _, role := range roles {
		if matrixWorkerRoles[role] {
			return true
		}
	}
	return false
}

func plannerSelectableFor(roles []string, risk, approvalClass string, operatorOnly bool, source ToolSource) bool {
	if operatorOnly {
		return false
	}
	switch source {
	case ToolSourceSupervisor, ToolSourceAssistant:
		return false
	}
	if !rolesContainAnyWorkerRole(roles) {
		return false
	}
	normalizedRisk := strings.ToLower(strings.TrimSpace(risk))
	if normalizedRisk != "low" && normalizedRisk != "medium" {
		return false
	}
	if approvalClass == "operator_confirmation" || policy.IsDangerousApprovalClass(approvalClass) {
		return false
	}
	return true
}

// --- manifest / gated_bash sources ---------------------------------------

type manifestSource struct{}

func (manifestSource) Source() ToolSource { return ToolSourceManifest }

func (manifestSource) Entries(ctx context.Context, _ *store.Store, eng *domain.Engagement, pol domain.EngagementPolicy, _ string, now time.Time) ([]ToolMatrixEntry, error) {
	manifests, err := toolcatalog.Load()
	if err != nil {
		return nil, err
	}
	out := make([]ToolMatrixEntry, 0, len(manifests))
	probe := matrixImageProbeFromContext(ctx)
	for _, manifest := range manifests {
		if manifest.Name == toolcatalog.GatedBashToolName {
			continue
		}
		out = append(out, buildManifestMatrixEntry(ctx, manifest, ToolSourceManifest, eng, pol, now, probe))
	}
	return out, nil
}

func buildManifestMatrixEntry(ctx context.Context, manifest toolcatalog.Manifest, source ToolSource, eng *domain.Engagement, pol domain.EngagementPolicy, now time.Time, probe func(context.Context, string) error) ToolMatrixEntry {
	risk := manifest.Risk
	class := manifest.Class
	networkMode := manifest.NetworkMode
	requiresApproval := manifest.RequiresApproval
	approvalClass := manifest.ApprovalClass
	labProfile := manifest.LabProfile
	labOnly := manifest.LabOnly
	if effective, err := toolcatalog.ActionPolicyForManifest(manifest, map[string]any{}); err == nil {
		risk = effective.Risk
		class = effective.Class
		networkMode = effective.NetworkMode
		requiresApproval = effective.RequiresApproval
		if effective.ApprovalClass != "" {
			approvalClass = effective.ApprovalClass
		}
		labProfile = effective.LabProfile
		labOnly = effective.LabOnly
	} else {
		// Action-based manifests require an action argument; expose their
		// manifest-level policy metadata and apply escalations that do not
		// depend on the selected action (same fallback as /api/v1/tools).
		if policy.IsDangerousApprovalClass(approvalClass) {
			if risk == "low" || risk == "medium" {
				risk = "high"
			}
			requiresApproval = true
		}
		if risk == "high" || risk == "critical" || class == string(policy.ClassAPT) {
			requiresApproval = true
		}
	}
	if approvalClass == "" {
		// Manifests without an explicit approval class still need complete
		// matrix metadata for guidance/parity checks; derive a conservative
		// class from effective risk without changing manifest policy metadata.
		if risk == "high" || risk == "critical" {
			approvalClass = "exploit"
		} else {
			approvalClass = "recon"
		}
	}
	roles := append([]string(nil), manifest.AllowedRoles...)
	entry := ToolMatrixEntry{
		Name:              manifest.Name,
		Source:            string(source),
		Description:       manifest.Description,
		InputSchema:       append(json.RawMessage(nil), manifest.InputSchema...),
		Roles:             roles,
		Risk:              risk,
		ApprovalClass:     approvalClass,
		RequiresApproval:  requiresApproval || policy.IsDangerousApprovalClass(approvalClass),
		OperatorOnly:      false,
		PlannerSelectable: plannerSelectableFor(roles, risk, approvalClass, false, source),
		Capabilities:      append([]string(nil), manifest.RequiresCapabilities...),
		CapMetric:         domain.CapMetricActions,
	}
	meta := policy.ToolMeta{
		Name:             manifest.Name,
		Pack:             manifest.Pack,
		Class:            policy.ToolClass(class),
		Risk:             risk,
		RequiresApproval: entry.RequiresApproval,
		NetworkMode:      networkMode,
		ApprovalClass:    approvalClass,
		LabProfile:       labProfile,
		LabOnly:          labOnly,
	}
	available, reason := matrixPolicyAvailability(eng, pol, meta, now)
	if source == ToolSourceGatedBash && !policyExplicitlyAllowsTool(pol, toolcatalog.GatedBashToolName) {
		available = false
		reason = "requires explicit engagement policy allowlist (allowed_packs_tools must contain gated_bash)"
	}
	if available {
		if ok, imageReason := probeMatrixImage(ctx, probe, manifest.Image); !ok {
			available = false
			reason = imageReason
		}
	}
	entry.Available = available
	entry.UnavailableReason = reason
	return entry
}

type gatedBashSource struct{}

func (gatedBashSource) Source() ToolSource { return ToolSourceGatedBash }

func (gatedBashSource) Entries(ctx context.Context, _ *store.Store, eng *domain.Engagement, pol domain.EngagementPolicy, _ string, now time.Time) ([]ToolMatrixEntry, error) {
	manifest, ok := toolcatalog.Get(toolcatalog.GatedBashToolName)
	if !ok {
		return nil, nil
	}
	return []ToolMatrixEntry{
		buildManifestMatrixEntry(ctx, manifest, ToolSourceGatedBash, eng, pol, now, matrixImageProbeFromContext(ctx)),
	}, nil
}

// --- internal / V4 / U3 / U5 / V5 sources --------------------------------

type internalSource struct{}

func (internalSource) Source() ToolSource { return ToolSourceInternal }

func (internalSource) Entries(_ context.Context, _ *store.Store, eng *domain.Engagement, pol domain.EngagementPolicy, _ string, now time.Time) ([]ToolMatrixEntry, error) {
	specs := ListInternalTools("")
	out := make([]ToolMatrixEntry, 0, len(specs))
	for _, spec := range specs {
		if isV5MatrixToolName(spec.Name) || isV4MatrixToolName(spec.Name) || isU5MatrixToolName(spec.Name) || isU3MatrixToolName(spec.Name) || isU4MatrixToolName(spec.Name) || isU8MatrixToolName(spec.Name) {
			continue
		}
		out = append(out, buildInternalMatrixEntry(spec, ToolSourceInternal, eng, pol, now))
	}
	return out, nil
}

type u3Source struct{}

func (u3Source) Source() ToolSource { return ToolSourceU3 }

func (u3Source) Entries(_ context.Context, _ *store.Store, eng *domain.Engagement, pol domain.EngagementPolicy, _ string, now time.Time) ([]ToolMatrixEntry, error) {
	var out []ToolMatrixEntry
	for _, spec := range ListInternalTools("") {
		if !isU3MatrixToolName(spec.Name) {
			continue
		}
		out = append(out, buildInternalMatrixEntry(spec, ToolSourceU3, eng, pol, now))
	}
	return out, nil
}

type u4Source struct{}

func (u4Source) Source() ToolSource { return ToolSourceU4 }

func (u4Source) Entries(_ context.Context, _ *store.Store, eng *domain.Engagement, pol domain.EngagementPolicy, _ string, now time.Time) ([]ToolMatrixEntry, error) {
	// U4 report/PoC existing surfaces reuse the manifest (poc_runner),
	// supervisor (request_report), assistant (propose_request_report) and
	// workflow node (report_render, not a tool) entries. The safe worker read
	// tools are registered internally and emitted here so the U4 source owns
	// their concrete matrix entries without duplicating the internal source.
	var out []ToolMatrixEntry
	for _, spec := range ListInternalTools("") {
		if !isU4MatrixToolName(spec.Name) {
			continue
		}
		out = append(out, buildInternalMatrixEntry(spec, ToolSourceU4, eng, pol, now))
	}
	return out, nil
}

type u5Source struct{}

func (u5Source) Source() ToolSource { return ToolSourceU5 }

func (u5Source) Entries(_ context.Context, _ *store.Store, eng *domain.Engagement, pol domain.EngagementPolicy, _ string, now time.Time) ([]ToolMatrixEntry, error) {
	specs := researchtools.AllSpecs()
	out := make([]ToolMatrixEntry, 0, len(specs))
	for _, spec := range specs {
		if registered, ok := LookupInternalTool(spec.Name); ok {
			out = append(out, buildInternalMatrixEntry(registered, ToolSourceU5, eng, pol, now))
			continue
		}
		requiresApproval := spec.RequiresApproval ||
			spec.Risk == "high" || spec.Risk == "critical" ||
			policy.IsDangerousApprovalClass(spec.ApprovalClass)
		roles := append([]string(nil), spec.AllowedRoles...)
		entry := ToolMatrixEntry{
			Name:              spec.Name,
			Source:            string(ToolSourceU5),
			Description:       spec.Description,
			InputSchema:       append(json.RawMessage(nil), spec.InputSchema...),
			Roles:             roles,
			Risk:              spec.Risk,
			ApprovalClass:     spec.ApprovalClass,
			RequiresApproval:  requiresApproval,
			OperatorOnly:      false,
			PlannerSelectable: plannerSelectableFor(roles, spec.Risk, spec.ApprovalClass, false, ToolSourceU5),
			CapMetric:         "",
			Available:         false,
			UnavailableReason: "not registered in internal tool registry (U5 Task 11 pending)",
		}
		// Resolve policy only for metadata reconciliation; an unregistered
		// source tool remains unavailable with the exact reason above.
		_, _ = matrixPolicyAvailability(eng, pol, spec.PolicyMeta(), now)
		out = append(out, entry)
	}
	return out, nil
}

type u8Source struct{}

func (u8Source) Source() ToolSource { return ToolSourceU8 }

func (u8Source) Entries(_ context.Context, _ *store.Store, eng *domain.Engagement, pol domain.EngagementPolicy, _ string, now time.Time) ([]ToolMatrixEntry, error) {
	// U8 read-only chain tools are registered in the shared internal registry
	// and emitted here so the U8 source owns their concrete matrix entries
	// without duplicating the internal source. No chain_propose/chain_analysis
	// planner/internal tool is exposed.
	var out []ToolMatrixEntry
	for _, spec := range ListInternalTools("") {
		if !isU8MatrixToolName(spec.Name) {
			continue
		}
		out = append(out, buildInternalMatrixEntry(spec, ToolSourceU8, eng, pol, now))
	}
	return out, nil
}

type v4Source struct{}

func (v4Source) Source() ToolSource { return ToolSourceV4 }

func (v4Source) Entries(_ context.Context, _ *store.Store, eng *domain.Engagement, pol domain.EngagementPolicy, _ string, now time.Time) ([]ToolMatrixEntry, error) {
	var out []ToolMatrixEntry
	for _, spec := range ListInternalTools("") {
		if !isV4MatrixToolName(spec.Name) {
			continue
		}
		out = append(out, buildInternalMatrixEntry(spec, ToolSourceV4, eng, pol, now))
	}
	return out, nil
}

type v5Source struct{}

func (v5Source) Source() ToolSource { return ToolSourceV5 }

func (v5Source) Entries(_ context.Context, _ *store.Store, eng *domain.Engagement, pol domain.EngagementPolicy, _ string, now time.Time) ([]ToolMatrixEntry, error) {
	decls := v5CryptoMatrixDeclarations()
	out := make([]ToolMatrixEntry, 0, len(decls))
	for _, decl := range decls {
		// If the runtime has registered the real V5 spec, reuse its metadata;
		// otherwise use the exact base declarations so the matrix still covers
		// the six existing crypto tools.
		if registered, ok := LookupInternalTool(decl.name); ok {
			out = append(out, buildInternalMatrixEntry(registered, ToolSourceV5, eng, pol, now))
			continue
		}
		meta := policy.ToolMeta{
			Name:             decl.name,
			Pack:             policy.PackCrypto,
			Class:            policy.ToolClass(decl.class),
			Risk:             decl.risk,
			RequiresApproval: decl.requiresApproval,
			NetworkMode:      "local",
			ApprovalClass:    decl.approvalClass,
			ActionKey:        "_default",
			ActionClasses:    map[string]string{"_default": decl.approvalClass},
		}
		requiresApproval := decl.requiresApproval ||
			decl.risk == "high" || decl.risk == "critical" ||
			policy.IsDangerousApprovalClass(decl.approvalClass)
		roles := append([]string(nil), decl.roles...)
		entry := ToolMatrixEntry{
			Name:              decl.name,
			Source:            string(ToolSourceV5),
			Description:       decl.description,
			InputSchema:       json.RawMessage(decl.schema),
			Roles:             roles,
			Risk:              decl.risk,
			ApprovalClass:     decl.approvalClass,
			RequiresApproval:  requiresApproval,
			OperatorOnly:      false,
			PlannerSelectable: plannerSelectableFor(roles, decl.risk, decl.approvalClass, false, ToolSourceV5),
			CapMetric:         domain.CapMetricActions,
		}
		entry.Available, entry.UnavailableReason = matrixPolicyAvailability(eng, pol, meta, now)
		out = append(out, entry)
	}
	return out, nil
}

func buildInternalMatrixEntry(spec InternalToolSpec, source ToolSource, eng *domain.Engagement, pol domain.EngagementPolicy, now time.Time) ToolMatrixEntry {
	roles := append([]string(nil), spec.Roles...)
	var (
		meta    policy.ToolMeta
		metaErr error
	)
	switch {
	case spec.PolicyMeta != nil:
		meta, metaErr = spec.PolicyMeta(json.RawMessage(`{}`))
	case spec.PolicyMetaContext != nil:
		meta, metaErr = spec.PolicyMetaContext(context.Background(), json.RawMessage(`{}`))
	default:
		metaErr = errors.New("policy metadata is not configured")
	}
	if meta.Name == "" {
		meta.Name = spec.Name
	}
	risk := meta.Risk
	approvalClass := meta.ApprovalClass
	requiresApproval := meta.RequiresApproval ||
		meta.Class == policy.ClassWebResearch ||
		meta.Risk == "high" || meta.Risk == "critical" ||
		meta.Class == policy.ClassAPT ||
		policy.IsDangerousApprovalClass(meta.ApprovalClass)
	if metaErr != nil {
		risk = "high"
		requiresApproval = true
	}
	if approvalClass == "" {
		// Internal specs without an explicit approval class still need
		// complete matrix metadata for guidance/parity checks; use a safe
		// conservative class derived from the final effective risk without
		// altering policy meta (meta errors force high risk/exploit class).
		if risk == "high" || risk == "critical" {
			approvalClass = "exploit"
		} else {
			approvalClass = "recon"
		}
	}
	operatorOnly := spec.OperatorOnly || internalToolMatrixOperatorOnly(spec.Name)
	capMetric := spec.CapMetric
	if capMetric == "" && rolesContainAnyWorkerRole(roles) {
		capMetric = domain.CapMetricActions
	}
	plannerSelectable := plannerSelectableFor(roles, risk, approvalClass, operatorOnly, source)
	if spec.GateMode != "" {
		// Declared specs make PlannerSelectable explicit; it can only narrow
		// (never widen) the safety heuristic above.
		plannerSelectable = spec.PlannerSelectable && plannerSelectableFor(roles, risk, approvalClass, operatorOnly, source)
	}
	entry := ToolMatrixEntry{
		Name:              spec.Name,
		Source:            string(source),
		Description:       spec.Description,
		InputSchema:       append(json.RawMessage(nil), spec.Schema...),
		Roles:             roles,
		Risk:              risk,
		ApprovalClass:     approvalClass,
		RequiresApproval:  requiresApproval,
		OperatorOnly:      operatorOnly,
		PlannerSelectable: plannerSelectable,
		CapMetric:         capMetric,
	}
	if metaErr != nil {
		entry.Available = false
		entry.UnavailableReason = "policy metadata requires invocation arguments"
		return entry
	}
	if internalToolIsControlPlaneRead(spec.Name) || spec.Name == agents.ToolRunPlaybook {
		entry.Available, entry.UnavailableReason = matrixEngagementAvailability(eng, now)
		return entry
	}
	entry.Available, entry.UnavailableReason = matrixPolicyAvailability(eng, pol, meta, now)
	return entry
}

// internalToolMatrixOperatorOnly marks declarative operator-only actions (from
// the shared operatorsurface.OperatorOnlyMatrix table) fail-closed if a future
// internal spec were ever registered under one of those names. Existing
// agent-callable internal tools are not in that table.
func internalToolMatrixOperatorOnly(name string) bool { return IsOperatorOnlyAction(name) }

func operatorOnlyAgentToolDenied(name string) bool { return IsOperatorOnlyAction(name) }

func internalToolIsControlPlaneRead(name string) bool {
	switch name {
	case ToolListAvailableTools, ToolReportStatus, ToolPOCPackageStatus,
		ToolServiceProfilesList, ToolSessionGet, ToolSessionActionsList,
		ToolCloudResourcesList, ToolCleanupAttestationGet,
		ToolChainList, ToolChainGet, ToolLabmapQuery, ToolSuggestAttackPaths,
		ToolListAssets, ToolGetAsset:
		return true
	}
	return false
}

func isU4MatrixToolName(name string) bool {
	switch name {
	case ToolReportStatus, ToolPOCPackageStatus:
		return true
	}
	return false
}

func isV4MatrixToolName(name string) bool {
	switch name {
	case reaToolAnalyzeArtifact, reaToolQueryEvidence, reaToolCapabilityStatus,
		reaToolCoverageImport, reaToolEvidenceImport,
		PlatformToolEvidenceCapture, PlatformToolImpactProof, PlatformToolLabPlan:
		return true
	}
	return false
}

func isV5MatrixToolName(name string) bool {
	switch name {
	case "crypto_key_scan", "crypto_wallet_inspect", "crypto_sweep_plan",
		"crypto_sweep_execute", "crypto_sweep_verify", "crypto_capability_probe":
		return true
	}
	return false
}

func isU5MatrixToolName(name string) bool {
	return researchtools.IsTool(name)
}

func isU8MatrixToolName(name string) bool {
	switch name {
	case ToolChainList, ToolChainGet:
		return true
	}
	return false
}

func isU3MatrixToolName(name string) bool {
	if strings.HasPrefix(name, "lab_service_") || strings.HasPrefix(name, "session_") {
		return true
	}
	switch name {
	case "service_profiles_list", "cloud_resources_list", "cleanup_attestation_get":
		return true
	}
	return false
}

// --- supervisor / assistant sources --------------------------------------

type matrixToolMetadata struct {
	risk             string
	approvalClass    string
	requiresApproval bool
	operatorOnly     bool
}

func supervisorMatrixMetadata(name string) matrixToolMetadata {
	switch name {
	case agents.ToolProposeRunControl, agents.ToolProposeCleanup,
		agents.ToolUpdateCampaignBrief, agents.ToolProposeScopeUpdate,
		agents.ToolProposeCampaignPlan, agents.ToolProposePlanUpdate,
		agents.ToolRequestCryptoProof:
		// Proposal-only surfaces remain agent-callable but require operator
		// confirmation and are never planner-selectable.
		return matrixToolMetadata{risk: "low", approvalClass: "operator_confirmation", requiresApproval: true}
	default:
		return matrixToolMetadata{risk: "low", approvalClass: "recon"}
	}
}

func supervisorCryptoSurface(name string) bool {
	return name == agents.ToolRequestCryptoProof || name == agents.ToolCryptoProofStatus
}

type supervisorSource struct{}

func (supervisorSource) Source() ToolSource { return ToolSourceSupervisor }

func (supervisorSource) Entries(_ context.Context, _ *store.Store, eng *domain.Engagement, pol domain.EngagementPolicy, _ string, now time.Time) ([]ToolMatrixEntry, error) {
	specs := agents.SupervisorToolSpecs()
	out := make([]ToolMatrixEntry, 0, len(specs))
	for _, spec := range specs {
		meta := supervisorMatrixMetadata(spec.Name)
		entry := ToolMatrixEntry{
			Name:              spec.Name,
			Source:            string(ToolSourceSupervisor),
			Description:       spec.Description,
			InputSchema:       append(json.RawMessage(nil), spec.InputSchema...),
			Roles:             []string{agents.RoleSupervisor},
			Risk:              meta.risk,
			ApprovalClass:     meta.approvalClass,
			RequiresApproval:  meta.requiresApproval,
			OperatorOnly:      meta.operatorOnly,
			PlannerSelectable: false,
		}
		available, reason := matrixEngagementAvailability(eng, now)
		if available && supervisorCryptoSurface(spec.Name) {
			available, reason = matrixPolicyAvailability(eng, pol, policy.ToolMeta{
				Name: spec.Name, Pack: policy.PackCrypto, Class: policy.ClassInternal,
				Risk: "low", RequiresApproval: false, NetworkMode: "local",
			}, now)
		}
		entry.Available = available
		entry.UnavailableReason = reason
		out = append(out, entry)
	}
	return out, nil
}

type assistantSource struct{}

func (assistantSource) Source() ToolSource { return ToolSourceAssistant }

func (assistantSource) Entries(_ context.Context, _ *store.Store, _ *domain.Engagement, _ domain.EngagementPolicy, _ string, _ time.Time) ([]ToolMatrixEntry, error) {
	specs := agents.AssistantToolSpecs()
	out := make([]ToolMatrixEntry, 0, len(specs))
	for _, spec := range specs {
		proposal := strings.HasPrefix(spec.Name, "propose_")
		meta := matrixToolMetadata{risk: "low", approvalClass: "recon"}
		if proposal {
			meta = matrixToolMetadata{risk: "low", approvalClass: "operator_confirmation", requiresApproval: true}
		}
		out = append(out, ToolMatrixEntry{
			Name:              spec.Name,
			Source:            string(ToolSourceAssistant),
			Description:       spec.Description,
			InputSchema:       append(json.RawMessage(nil), spec.InputSchema...),
			Roles:             []string{agents.RoleAssistant},
			Risk:              meta.risk,
			ApprovalClass:     meta.approvalClass,
			RequiresApproval:  meta.requiresApproval,
			OperatorOnly:      meta.operatorOnly,
			PlannerSelectable: false,
			Available:         true,
		})
	}
	return out, nil
}

// --- V5 static declarations ----------------------------------------------

type v5CryptoDeclaration struct {
	name             string
	description      string
	roles            []string
	schema           string
	class            string
	risk             string
	approvalClass    string
	requiresApproval bool
}

// v5CryptoMatrixDeclarations mirrors internal/cryptotools.Specs on this base.
// The engine package cannot import cryptotools (import cycle); when the real
// specs are registered they are preferred above, and H5 audits parity.
func v5CryptoMatrixDeclarations() []v5CryptoDeclaration {
	return []v5CryptoDeclaration{
		{
			name:          "crypto_key_scan",
			description:   "Scan an approved local artifact/source for private keys, seeds, keystores and flags with strict bounds; captures authorized target evidence and never executes content. lab_replay requires an isolated lab context.",
			roles:         []string{"exploit", "rea_analyst", "lab_replay", "verifier"},
			class:         string(policy.ClassCryptoDiscovery),
			risk:          "medium",
			approvalClass: policy.ApprovalClassCryptoDiscovery,
			schema:        `{"type":"object","additionalProperties":false,"required":["engagement_id","source"],"properties":{"engagement_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"run_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"node_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"artifact_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"source":{"type":"string","minLength":1,"maxLength":128},"path":{"type":"string","minLength":1,"maxLength":512},"kind_hint":{"type":"string","minLength":1,"maxLength":128},"password_ref":{"type":"string","minLength":1,"maxLength":256}}}`,
		},
		{
			name:          "crypto_wallet_inspect",
			description:   "Inspect a proof run's target wallet through a configured read-only chain adapter (native and token balances) and record masked wallet evidence; missing RPC returns capability_unavailable:rpc_not_configured.",
			roles:         []string{"exploit", "verifier"},
			class:         string(policy.ClassCryptoDiscovery),
			risk:          "low",
			approvalClass: policy.ApprovalClassCryptoDiscovery,
			schema:        `{"type":"object","additionalProperties":false,"required":["proof_id"],"properties":{"proof_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"}}}`,
		},
		{
			name:          "crypto_sweep_plan",
			description:   "Create an intent-bound sweep plan for a proof and operator-registered destination using the configured chain adapter and engagement caps (plan only; no signing or broadcast).",
			roles:         []string{"exploit"},
			class:         string(policy.ClassCryptoTransfer),
			risk:          "high",
			approvalClass: policy.ApprovalClassCryptoTransfer,
			schema:        `{"type":"object","additionalProperties":false,"required":["proof_id","destination_id"],"properties":{"proof_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"destination_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"token_allowlist":{"type":"array","maxItems":1024,"uniqueItems":true,"items":{"type":"string","minLength":1,"maxLength":256}}}}`,
		},
		{
			name:             "crypto_sweep_execute",
			description:      "Execute an approved sweep plan bound to the proof intent hash and single-use operator approvals; consumes the referenced approvals through impactproof and signs/broadcasts via the injected executor only (requires explicit approval; exploit only).",
			roles:            []string{"exploit"},
			class:            string(policy.ClassCryptoTransfer),
			risk:             "critical",
			approvalClass:    policy.ApprovalClassCryptoTransfer,
			requiresApproval: true,
			schema:           `{"type":"object","additionalProperties":false,"required":["proof_id","plan_id","intent_hash","approval_id","approval_hash"],"properties":{"proof_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"plan_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"intent_hash":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},"approval_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"approval_hash":{"type":"string","pattern":"^[0-9a-f]{64}$"},"confirmation_approval_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"confirmation_hash":{"type":"string","pattern":"^[0-9a-f]{64}$"},"dry_run":{"type":"boolean"}}}`,
		},
		{
			name:          "crypto_sweep_verify",
			description:   "Verify broadcast sweep transfers through the independent verifier/chain adapter and persist verifier evidence; never fabricates a verified result.",
			roles:         []string{"verifier"},
			class:         string(policy.ClassCryptoDiscovery),
			risk:          "low",
			approvalClass: policy.ApprovalClassCryptoDiscovery,
			schema:        `{"type":"object","additionalProperties":false,"required":["proof_id"],"properties":{"proof_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"transfer_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"}}}`,
		},
		{
			name:          "crypto_capability_probe",
			description:   "Probe configured crypto chain adapters, lazy image pins and provider availability for an engagement, persisting truthful capabilities and exact capability_unavailable skips.",
			roles:         []string{"recon", "exploit"},
			class:         string(policy.ClassCryptoDiscovery),
			risk:          "low",
			approvalClass: policy.ApprovalClassCryptoDiscovery,
			schema:        `{"type":"object","additionalProperties":false,"required":["engagement_id"],"properties":{"engagement_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"chain":{"type":"string","enum":["evm","solana","bitcoin"]},"network":{"type":"string","enum":["lab_local","testnet","mainnet"]}}}`,
		},
	}
}

// --- declarative operator-only matrix helpers -----------------------------

// OperatorOnlySurface aliases the shared operatorsurface type so callers can
// use one concrete operator-only matrix without introducing another ToolMatrix
// type.
type OperatorOnlySurface = operatorsurface.OperatorOnlySurface

// OperatorOnlyCategory aliases the operatorsurface category type.
type OperatorOnlyCategory = operatorsurface.OperatorOnlyCategory

const (
	OperatorOnlyCategoryApprovalDecision        = operatorsurface.OperatorOnlyCategoryApprovalDecision
	OperatorOnlyCategoryEngagementConfirmation  = operatorsurface.OperatorOnlyCategoryEngagementConfirmation
	OperatorOnlyCategoryEngagementControl       = operatorsurface.OperatorOnlyCategoryEngagementControl
	OperatorOnlyCategoryScopeControl            = operatorsurface.OperatorOnlyCategoryScopeControl
	OperatorOnlyCategoryBriefConfirmation       = operatorsurface.OperatorOnlyCategoryBriefConfirmation
	OperatorOnlyCategoryPlanConfirmation        = operatorsurface.OperatorOnlyCategoryPlanConfirmation
	OperatorOnlyCategoryDestinationRegistration = operatorsurface.OperatorOnlyCategoryDestinationRegistration
	OperatorOnlyCategoryMainnetSettings         = operatorsurface.OperatorOnlyCategoryMainnetSettings
	OperatorOnlyCategoryWaiver                  = operatorsurface.OperatorOnlyCategoryWaiver
	OperatorOnlyCategoryProviderAuthSettings    = operatorsurface.OperatorOnlyCategoryProviderAuthSettings
	OperatorOnlyCategoryRawEvidenceRead         = operatorsurface.OperatorOnlyCategoryRawEvidenceRead
	OperatorOnlyCategoryOperatorSettings        = operatorsurface.OperatorOnlyCategoryOperatorSettings
	OperatorOnlyCategoryOperatorAction          = operatorsurface.OperatorOnlyCategoryOperatorAction
	OperatorOnlyCategoryPOCExecution            = operatorsurface.OperatorOnlyCategoryPOCExecution
	OperatorOnlyCategoryReportExport            = operatorsurface.OperatorOnlyCategoryReportExport
)

// OperatorOnlyMatrix returns the declarative operator-only surface matrix
// (approval decisions, confirmations, destinations/mainnet/settings, waivers,
// provider/auth/secret settings, raw evidence reads and operator-only actions).
func OperatorOnlyMatrix() []OperatorOnlySurface { return operatorsurface.OperatorOnlyMatrix() }

// OperatorOnlyAPIRoute resolves an exact operator-only API route declaration.
func OperatorOnlyAPIRoute(method, path string) (OperatorOnlySurface, bool) {
	return operatorsurface.OperatorOnlyAPIRoute(method, path)
}

// IsOperatorOnlyAction reports whether name is a declared operator-only action
// or alias that must never be exposed as an agent tool or planner-proposable.
func IsOperatorOnlyAction(name string) bool { return operatorsurface.IsOperatorOnlyAction(name) }

// validatePlanToolIntents rejects planner plan nodes whose tool_intent names an
// operator-only action or alias. This runs inside engine plan validation
// (applyPlan/ReplanPending/compiled plans) without modifying the embedded
// agents package or widening planner authority.
func validatePlanToolIntents(plan agents.PlanResult) error {
	for i, node := range plan.AddNodes {
		for j, intent := range node.ToolIntent {
			trimmed := strings.TrimSpace(intent)
			if IsOperatorOnlyAction(trimmed) {
				return fmt.Errorf("plan add_nodes[%d] (%q): tool_intent[%d] %q is operator-only and cannot be planned", i, node.Title, j, trimmed)
			}
		}
	}
	return nil
}
