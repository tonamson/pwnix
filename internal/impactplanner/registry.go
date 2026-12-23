// Package impactplanner provides the planner-facing read-models and bounded
// execution loop for authorized impact maximization. This file implements the
// Action Registry read-model adapter layer: it never defines tools itself and
// never executes side effects. Every action is derived from an existing
// registry/surface (toolcatalog manifests, M6 internal specs via an import-safe
// provider, U3 services, U5 research, U8 chain_analysis, V4/V5 provider
// snapshots or P2 gated_bash) and operator-only declarations are excluded
// fail-closed.
package impactplanner

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"pwnix/internal/chaingraph"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/scope"
	"pwnix/internal/store"
)

// NodeKind aliases the canonical impact graph node kind vocabulary. The Action
// Registry reuses chaingraph.NodeKind and never defines a second enum.
type NodeKind = chaingraph.NodeKind

// ActionEntry is one planner-facing action read-model row. It contains only
// static tool metadata; engagement notes, secrets, schemas and description
// text are intentionally excluded.
type ActionEntry struct {
	ID                string         `json:"id"`
	Source            string         `json:"source"`
	ToolName          string         `json:"tool_name"`
	ActionClass       string         `json:"action_class"`
	Preconditions     []Precondition `json:"preconditions"`
	Effects           []Effect       `json:"effects"`
	Risk              string         `json:"risk"`
	ApprovalClass     string         `json:"approval_class"`
	RequiresApproval  bool           `json:"requires_approval"`
	LabOnly           bool           `json:"lab_only"`
	Caps              []string       `json:"caps"`
	NetworkMode       string         `json:"network_mode"`
	PlannerSelectable bool           `json:"planner_selectable"`
	OperatorOnly      bool           `json:"operator_only"`
	ApprovalKind      string         `json:"approval_kind,omitempty"`
}

// Precondition is a typed prerequisite the planner must satisfy or cite before
// executing the action.
type Precondition struct {
	Kind        string `json:"kind"`
	RefID       string `json:"ref_id"`
	Required    bool   `json:"required"`
	Description string `json:"description,omitempty"`
}

// Effect describes the candidate impact graph effect of an action. NodeKind
// reuses chaingraph.NodeKind; VerifiedOnly=true means the effect may only be
// counted from an existing verified record, never from a model proposal.
type Effect struct {
	Kind         string              `json:"kind"`
	NodeKind     chaingraph.NodeKind `json:"node_kind,omitempty"`
	TargetRef    string              `json:"target_ref,omitempty"`
	VerifiedOnly bool                `json:"verified_only"`
}

// ActionSourceAdapter supplies action entries for one existing surface. The
// source name must be unique and non-empty.
type ActionSourceAdapter interface {
	Source() string
	List(ctx context.Context, engagementID string) ([]ActionEntry, error)
}

// ActionSourcePriority is an optional interface an adapter may implement to
// opt into an explicit precedence. Higher values win. Adapters that do not
// implement it use the deterministic built-in/default priority.
type ActionSourcePriority interface {
	Priority() int
}

// RegistryDeps are the read-only dependencies of Registry. Store is required;
// Now defaults to time.Now UTC; InternalTools is the import-safe snapshot
// provider for M6 internal/V4/V5 tool specs (engine wiring supplies it to avoid
// an engine import cycle).
type RegistryDeps struct {
	Store         *store.Store
	Now           func() time.Time
	InternalTools InternalToolProvider
}

// Registry is the immutable-ish, concurrency-safe Action Registry read-model.
// Built-in adapters are registered at construction; M8-M11 extension adapters
// register through RegisterSourceAdapter.
type Registry struct {
	store         *store.Store
	now           func() time.Time
	internalTools InternalToolProvider

	mu       sync.RWMutex
	adapters []ActionSourceAdapter
}

var (
	// ErrRegistryNotConfigured rejects a nil store or nil registry.
	ErrRegistryNotConfigured = errors.New("impactplanner: registry is not configured")
	// ErrInvalidActionSource rejects nil, typed-nil, empty/malformed source adapters.
	ErrInvalidActionSource = errors.New("impactplanner: invalid action source adapter")
	// ErrDuplicateActionSource rejects re-registering an existing source name.
	ErrDuplicateActionSource = errors.New("impactplanner: duplicate action source adapter")
	// ErrDuplicateActionID rejects duplicate action IDs within one adapter.
	ErrDuplicateActionID = errors.New("impactplanner: duplicate action id")
	// ErrDuplicateToolName rejects duplicate tool names across actions/adapters.
	ErrDuplicateToolName = errors.New("impactplanner: duplicate tool name")
	// ErrProtectedAction rejects extension/provider entries that collide with
	// protected/operator-only/hidden built-in actions or forged metadata on
	// protected provider descriptors.
	ErrProtectedAction = errors.New("impactplanner: protected action is not planner-exposable")
	// ErrInvalidActionEntry rejects malformed action metadata fail-closed.
	ErrInvalidActionEntry = errors.New("impactplanner: invalid action entry")
	// ErrActionNotFound rejects unknown/unlisted action IDs.
	ErrActionNotFound = errors.New("impactplanner: action not found")
	// ErrActionOutOfScope rejects actions outside active engagement policy/scope
	// or tools that are unavailable under the existing policy surface.
	ErrActionOutOfScope = errors.New("impactplanner: action out of scope")
	// ErrActionOperatorOnly rejects operator-only actions/aliases before any
	// approval or side effect; they are also omitted from ListForEngagement.
	ErrActionOperatorOnly = errors.New("impactplanner: action is operator-only")
	// ErrActionNotPlannerSelectable rejects agent-callable actions whose
	// PlannerSelectable flag is false (critical/two-key/high-risk/proposal).
	ErrActionNotPlannerSelectable = errors.New("impactplanner: action is not planner-selectable")
)

// ShouldPrioritizeAdapter returns true when adapter a outranks adapter b for a
// duplicate action ID. Higher Priority() wins; ties break lexicographically by
// smaller Source() name. This is deterministic across adapter registration
// order.
func ShouldPrioritizeAdapter(a, b ActionSourceAdapter) bool {
	if isNilAdapter(a) || isNilAdapter(b) {
		return false
	}
	pa := adapterPriority(a)
	pb := adapterPriority(b)
	if pa != pb {
		return pa > pb
	}
	return a.Source() < b.Source()
}

// NewRegistry constructs the read-model with all built-in adapters registered
// in deterministic precedence order. The store is required for per-engagement
// engagement/policy/scope filtering.
func NewRegistry(deps RegistryDeps) (*Registry, error) {
	if deps.Store == nil {
		return nil, ErrRegistryNotConfigured
	}
	now := deps.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	r := &Registry{
		store:         deps.Store,
		now:           now,
		internalTools: deps.InternalTools,
	}
	builtins := []ActionSourceAdapter{
		manifestToolAdapter{},
		gatedBashAdapter{},
		serviceToolAdapter{provider: deps.InternalTools},
		researchToolAdapter{provider: deps.InternalTools},
		chainAnalysisAdapter{},
		providerToolAdapter{source: sourceInternal, provider: deps.InternalTools},
		providerToolAdapter{source: sourceU4, provider: deps.InternalTools},
		providerToolAdapter{source: sourceV4, provider: deps.InternalTools},
		providerToolAdapter{source: sourceV5, provider: deps.InternalTools},
	}
	for _, adapter := range builtins {
		if err := r.RegisterSourceAdapter(adapter); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// RegisterSourceAdapter adds an extension action source (M8-M11). Nil/typed-nil
// adapters and empty, malformed, or duplicate source names fail closed.
func (r *Registry) RegisterSourceAdapter(adapter ActionSourceAdapter) error {
	if r == nil {
		return ErrRegistryNotConfigured
	}
	if isNilAdapter(adapter) {
		return ErrInvalidActionSource
	}
	source := adapter.Source()
	if !validActionSourceName(source) {
		return fmt.Errorf("%w: invalid source name", ErrInvalidActionSource)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, existing := range r.adapters {
		if existing.Source() == source {
			return fmt.Errorf("%w: %s", ErrDuplicateActionSource, source)
		}
	}
	r.adapters = append(r.adapters, adapter)
	return nil
}

func isNilAdapter(adapter ActionSourceAdapter) bool {
	if adapter == nil {
		return true
	}
	value := reflect.ValueOf(adapter)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Ptr, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}

func validActionSourceName(name string) bool {
	if name == "" || strings.TrimSpace(name) != name || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if i == 0 {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
				return false
			}
			continue
		}
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_', c == '.', c == '-':
		default:
			return false
		}
	}
	return true
}

func validActionIdentifier(value string) bool {
	if value == "" || strings.TrimSpace(value) != value || len(value) > 256 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if i == 0 {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
				return false
			}
			continue
		}
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '_', c == '.', c == ':', c == '-':
		default:
			return false
		}
	}
	return true
}

func adapterPriority(adapter ActionSourceAdapter) int {
	if prioritized, ok := adapter.(ActionSourcePriority); ok {
		return prioritized.Priority()
	}
	return builtinSourcePriority(adapter.Source())
}

// builtinSourcePriority documents the deterministic cross-adapter precedence
// used when two sources emit the same action ID. Specialized direct surfaces
// outrank the generic M6 internal provider; extension adapters may implement
// ActionSourcePriority for explicit priority (otherwise default 50 applies).
func builtinSourcePriority(source string) int {
	switch source {
	case sourceManifest:
		return 100
	case sourceGatedBash:
		return 95
	case sourceV5:
		return 90
	case sourceV4:
		return 85
	case sourceU5:
		return 80
	case sourceU3:
		return 75
	case sourceU8:
		return 70
	case sourceU4:
		return 65
	case sourceInternal:
		return 10
	default:
		return 50
	}
}

// ListForEngagement returns the deterministic, sorted list of planner-eligible
// actions for the engagement. Operator-only entries, planner_selectable=false
// entries (including crypto_sweep_execute), policy/scope-denied entries and
// unavailable tools are excluded fail-closed. Callers cannot use the returned
// entries to execute anything without a separate approval/policy gate.
func (r *Registry) ListForEngagement(ctx context.Context, engagementID string) ([]ActionEntry, error) {
	if r == nil {
		return nil, ErrRegistryNotConfigured
	}
	if ctx == nil {
		ctx = context.Background()
	}
	eng, pol, now, err := r.loadEngagementContext(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	resolved, err := r.resolve(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	out := make([]ActionEntry, 0, len(resolved))
	for _, action := range resolved {
		if action.entry.OperatorOnly || !action.entry.PlannerSelectable {
			continue
		}
		available, err := action.available(eng, pol, now)
		if err != nil {
			return nil, fmt.Errorf("impactplanner: evaluate policy for action %q: %w", action.entry.ID, err)
		}
		if !available {
			continue
		}
		out = append(out, cloneActionEntry(action.entry))
	}
	sortActionEntries(out)
	return out, nil
}

// Get resolves one planner action for an engagement. It fails closed before
// any side effect for unknown/out-of-scope actions, operator-only actions and
// planner_selectable=false actions (for example V5 crypto_sweep_execute).
func (r *Registry) Get(ctx context.Context, engagementID, actionID string) (ActionEntry, error) {
	if r == nil {
		return ActionEntry{}, ErrRegistryNotConfigured
	}
	if ctx == nil {
		ctx = context.Background()
	}
	eng, pol, now, err := r.loadEngagementContext(ctx, engagementID)
	if err != nil {
		return ActionEntry{}, err
	}
	if actionID == "" || strings.TrimSpace(actionID) != actionID {
		return ActionEntry{}, ErrActionNotFound
	}
	if isOperatorOnlyNameAnyCase(actionID) {
		return ActionEntry{}, fmt.Errorf("%w: %s", ErrActionOperatorOnly, actionID)
	}
	if !validActionIdentifier(actionID) {
		return ActionEntry{}, ErrActionNotFound
	}
	resolved, err := r.resolve(ctx, engagementID)
	if err != nil {
		return ActionEntry{}, err
	}
	var found *resolvedAction
	for i := range resolved {
		if resolved[i].entry.ID == actionID {
			found = &resolved[i]
			break
		}
	}
	if found == nil {
		return ActionEntry{}, ErrActionNotFound
	}
	if found.entry.OperatorOnly ||
		isOperatorOnlyNameAnyCase(found.entry.ID) ||
		isOperatorOnlyNameAnyCase(found.entry.ToolName) {
		return ActionEntry{}, fmt.Errorf("%w: %s", ErrActionOperatorOnly, actionID)
	}
	available, err := found.available(eng, pol, now)
	if err != nil {
		return ActionEntry{}, fmt.Errorf("impactplanner: evaluate policy for action %q: %w", actionID, err)
	}
	if !available {
		return ActionEntry{}, fmt.Errorf("%w: action %s is unavailable for this engagement", ErrActionOutOfScope, actionID)
	}
	if !found.entry.PlannerSelectable {
		return ActionEntry{}, fmt.Errorf("%w: %s", ErrActionNotPlannerSelectable, actionID)
	}
	return cloneActionEntry(found.entry), nil
}

func (r *Registry) loadEngagementContext(ctx context.Context, engagementID string) (domain.Engagement, domain.EngagementPolicy, time.Time, error) {
	if r.store == nil {
		return domain.Engagement{}, domain.EngagementPolicy{}, time.Time{}, ErrRegistryNotConfigured
	}
	if engagementID == "" || strings.TrimSpace(engagementID) != engagementID {
		return domain.Engagement{}, domain.EngagementPolicy{}, time.Time{}, fmt.Errorf("%w: invalid engagement id", ErrActionOutOfScope)
	}
	eng, err := r.store.GetEngagement(ctx, engagementID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return domain.Engagement{}, domain.EngagementPolicy{}, time.Time{}, fmt.Errorf("%w: engagement not found", ErrActionOutOfScope)
		}
		return domain.Engagement{}, domain.EngagementPolicy{}, time.Time{}, fmt.Errorf("impactplanner: load engagement: %w", err)
	}
	now := r.now().UTC()
	if !eng.Authorized(now) {
		return domain.Engagement{}, domain.EngagementPolicy{}, time.Time{}, fmt.Errorf("%w: engagement is not active or is outside its authorized window", ErrActionOutOfScope)
	}
	pol, err := r.store.GetEngagementPolicy(ctx, engagementID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return domain.Engagement{}, domain.EngagementPolicy{}, time.Time{}, fmt.Errorf("%w: engagement policy is not configured", ErrActionOutOfScope)
		}
		return domain.Engagement{}, domain.EngagementPolicy{}, time.Time{}, fmt.Errorf("impactplanner: load engagement policy: %w", err)
	}
	switch pol.ApprovalMode {
	case domain.ApprovalModeRiskBased, domain.ApprovalModeStrict:
	default:
		return domain.Engagement{}, domain.EngagementPolicy{}, time.Time{}, fmt.Errorf("%w: engagement approval mode is invalid", ErrActionOutOfScope)
	}
	if err := domain.ValidateLabProfiles(pol.LabProfiles); err != nil {
		return domain.Engagement{}, domain.EngagementPolicy{}, time.Time{}, fmt.Errorf("%w: engagement lab profile policy is invalid", ErrActionOutOfScope)
	}
	rules, err := r.store.ListScopeRules(ctx, engagementID)
	if err != nil {
		return domain.Engagement{}, domain.EngagementPolicy{}, time.Time{}, fmt.Errorf("impactplanner: load scope rules: %w", err)
	}
	for _, rule := range rules {
		if rule.EngagementID != "" && rule.EngagementID != engagementID {
			return domain.Engagement{}, domain.EngagementPolicy{}, time.Time{}, fmt.Errorf("%w: cross-engagement scope rule", ErrActionOutOfScope)
		}
	}
	if _, err := scope.Compile(rules); err != nil {
		return domain.Engagement{}, domain.EngagementPolicy{}, time.Time{}, fmt.Errorf("%w: invalid engagement scope rules", ErrActionOutOfScope)
	}
	return *eng, *pol, now, nil
}

// resolvedAction carries the public row plus its policy metadata and optional
// source-specific availability check (for example gated_bash explicit allowlist
// or U3 lab-only environment rules).
type resolvedAction struct {
	entry ActionEntry
	meta  policy.ToolMeta
	check func(domain.Engagement, domain.EngagementPolicy, time.Time) (bool, string)
}

func (a resolvedAction) available(eng domain.Engagement, pol domain.EngagementPolicy, now time.Time) (bool, error) {
	if a.meta.ApprovalClass == "operator_confirmation" {
		// operator_confirmation is proposal-only metadata (never planner
		// selectable); it is not a policy valid approval class and must not make
		// the whole registry List fail. Get still rejects it below.
		return true, nil
	}
	decision := policy.Evaluate(eng, pol, a.meta, now)
	if decision.Kind == policy.DecisionDeny {
		return false, nil
	}
	if a.check != nil {
		if ok, _ := a.check(eng, pol, now); !ok {
			return false, nil
		}
	}
	return true, nil
}

// resolvedActionSource is implemented by built-in adapters so exact policy
// metadata is preserved without a second policy resolution lookup.
type resolvedActionSource interface {
	resolve(ctx context.Context, engagementID string) ([]resolvedAction, error)
}

type candidateAction struct {
	action   resolvedAction
	source   string
	priority int
	order    int
}

// resolve normalizes/filter-validates every adapter entry, rejects duplicate
// IDs inside one source, rejects duplicate ToolNames across actions/adapters,
// rejects extension/provider entries colliding with protected built-in IDs or
// ToolNames, and conservatively merges cross-source duplicates: if ANY
// candidate for an ID/ToolName is operator-only, non-selectable, high/critical,
// dangerous-approval or operator_confirmation, the merged action is forced
// non-selectable/denied. Only when all candidates are safe planner-selectable
// entries does higher priority win (ties break by lexicographically smaller
// source name). This wires the H1/H5 operator-only and planner_selectable=false
// contracts at the registry boundary so wrapping adapter surfaces cannot bypass
// them.
func (r *Registry) resolve(ctx context.Context, engagementID string) ([]resolvedAction, error) {
	r.mu.RLock()
	adapters := append([]ActionSourceAdapter(nil), r.adapters...)
	r.mu.RUnlock()

	byID := map[string][]candidateAction{}
	toolNameOwner := map[string]string{}
	for idx, adapter := range adapters {
		source := adapter.Source()
		if !validActionSourceName(source) {
			return nil, fmt.Errorf("%w: invalid source name", ErrInvalidActionSource)
		}
		builtin := isBuiltinActionAdapter(adapter)
		var raw []resolvedAction
		if resolvedSource, ok := adapter.(resolvedActionSource); ok {
			var err error
			raw, err = resolvedSource.resolve(ctx, engagementID)
			if err != nil {
				return nil, fmt.Errorf("impactplanner: action source %s: %w", source, err)
			}
		} else {
			entries, err := adapter.List(ctx, engagementID)
			if err != nil {
				return nil, fmt.Errorf("impactplanner: action source %s: %w", source, err)
			}
			raw = make([]resolvedAction, len(entries))
			for i, entry := range entries {
				raw[i] = genericResolvedAction(entry)
			}
		}
		seenLocal := map[string]bool{}
		priority := adapterPriority(adapter)
		for _, action := range raw {
			entry, err := normalizeActionEntry(source, action.entry)
			if err != nil {
				return nil, fmt.Errorf("impactplanner: action source %s: %w", source, err)
			}
			if !builtin && (isReservedBuiltinActionName(entry.ID) || isReservedBuiltinActionName(entry.ToolName)) {
				return nil, fmt.Errorf("%w: extension entry %q/%q collides with a built-in/protected action", ErrProtectedAction, entry.ID, entry.ToolName)
			}
			if seenLocal[entry.ID] {
				return nil, fmt.Errorf("%w: %s in source %s", ErrDuplicateActionID, entry.ID, source)
			}
			seenLocal[entry.ID] = true
			if ownerID, exists := toolNameOwner[entry.ToolName]; exists && ownerID != entry.ID {
				return nil, fmt.Errorf("%w: tool %q used by %q and %q", ErrDuplicateToolName, entry.ToolName, ownerID, entry.ID)
			}
			toolNameOwner[entry.ToolName] = entry.ID
			action.entry = entry
			candidate := candidateAction{action: action, source: source, priority: priority, order: idx}
			byID[entry.ID] = append(byID[entry.ID], candidate)
		}
	}

	out := make([]resolvedAction, 0, len(byID))
	for id, candidates := range byID {
		toolName := candidates[0].action.entry.ToolName
		for _, candidate := range candidates[1:] {
			if candidate.action.entry.ToolName != toolName {
				return nil, fmt.Errorf("%w: action %q has mismatched tool names %q and %q", ErrDuplicateToolName, id, toolName, candidate.action.entry.ToolName)
			}
		}
		best := candidates[0]
		anyRequiresApproval := false
		forcedNonSelectable := false
		forcedOperatorOnly := false
		for _, candidate := range candidates {
			entry := candidate.action.entry
			if entry.RequiresApproval {
				anyRequiresApproval = true
			}
			if entry.OperatorOnly {
				forcedOperatorOnly = true
				forcedNonSelectable = true
			}
			if !entry.PlannerSelectable ||
				entry.Risk == "high" || entry.Risk == "critical" ||
				policy.IsDangerousApprovalClass(entry.ApprovalClass) ||
				entry.ApprovalClass == "operator_confirmation" ||
				protectedPlannerDeniedName(entry.ID) || protectedPlannerDeniedName(entry.ToolName) {
				forcedNonSelectable = true
			}
			if candidateOutranks(candidate, best) {
				best = candidate
			}
		}
		entry := best.action.entry
		if forcedOperatorOnly {
			entry.OperatorOnly = true
		}
		if forcedNonSelectable {
			entry.PlannerSelectable = false
		}
		if anyRequiresApproval {
			entry.RequiresApproval = true
			ensureApprovalPrecondition(&entry)
			sortPreconditions(entry.Preconditions)
		}
		best.action.entry = entry
		out = append(out, best.action)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].entry.ID != out[j].entry.ID {
			return out[i].entry.ID < out[j].entry.ID
		}
		return out[i].entry.Source < out[j].entry.Source
	})
	return out, nil
}

func candidateOutranks(candidate, existing candidateAction) bool {
	if candidate.priority != existing.priority {
		return candidate.priority > existing.priority
	}
	if candidate.source != existing.source {
		return candidate.source < existing.source
	}
	return candidate.order < existing.order
}

func genericResolvedAction(entry ActionEntry) resolvedAction {
	name := entry.ToolName
	if name == "" {
		name = entry.ID
	}
	risk := strings.ToLower(strings.TrimSpace(entry.Risk))
	meta := policy.ToolMeta{
		Name:             name,
		Class:            policy.ClassInternal,
		Risk:             risk,
		RequiresApproval: entry.RequiresApproval,
		NetworkMode:      strings.TrimSpace(entry.NetworkMode),
		ApprovalClass:    strings.TrimSpace(entry.ApprovalClass),
		ActionKey:        strings.TrimSpace(entry.ActionClass),
		LabOnly:          entry.LabOnly,
	}
	if entry.LabOnly {
		// ActionEntry carries no lab profile name; fail closed with the default
		// isolated profile only if the engagement enables it.
		meta.LabProfile = string(domain.LabProfileIsolated)
	}
	return resolvedAction{entry: entry, meta: meta}
}

func normalizeActionEntry(adapterSource string, raw ActionEntry) (ActionEntry, error) {
	entry := cloneActionEntry(raw)
	if entry.Source == "" {
		entry.Source = adapterSource
	}
	if entry.Source != adapterSource {
		return ActionEntry{}, fmt.Errorf("%w: entry %q source %q does not match adapter source %q", ErrInvalidActionEntry, entry.ID, entry.Source, adapterSource)
	}
	if !validActionIdentifier(entry.ID) {
		return ActionEntry{}, fmt.Errorf("%w: invalid action id", ErrInvalidActionEntry)
	}
	if !validActionIdentifier(entry.ToolName) {
		return ActionEntry{}, fmt.Errorf("%w: action %q has invalid tool name", ErrInvalidActionEntry, entry.ID)
	}
	if isOperatorOnlyNameAnyCase(entry.ID) || isOperatorOnlyNameAnyCase(entry.ToolName) {
		return ActionEntry{}, fmt.Errorf("%w: operator-only action %q", ErrProtectedAction, entry.ID)
	}
	if isHiddenSupervisorAssistantName(entry.ID) || isHiddenSupervisorAssistantName(entry.ToolName) {
		return ActionEntry{}, fmt.Errorf("%w: hidden supervisor/assistant tool %q", ErrProtectedAction, entry.ID)
	}
	if isBlockedChainActionName(entry.ID) || isBlockedChainActionName(entry.ToolName) {
		return ActionEntry{}, fmt.Errorf("%w: forbidden chain action %q", ErrProtectedAction, entry.ID)
	}
	entry.Risk = strings.ToLower(strings.TrimSpace(entry.Risk))
	if !validActionRisk(entry.Risk) {
		return ActionEntry{}, fmt.Errorf("%w: action %q has invalid risk", ErrInvalidActionEntry, entry.ID)
	}
	entry.ActionClass = strings.TrimSpace(entry.ActionClass)
	if entry.ActionClass == "" {
		return ActionEntry{}, fmt.Errorf("%w: action %q requires an action class", ErrInvalidActionEntry, entry.ID)
	}
	entry.ApprovalClass = strings.TrimSpace(entry.ApprovalClass)
	if entry.ApprovalClass != "" && !validActionApprovalClass(entry.ApprovalClass) {
		return ActionEntry{}, fmt.Errorf("%w: action %q has invalid approval class", ErrInvalidActionEntry, entry.ID)
	}
	entry.NetworkMode = strings.TrimSpace(entry.NetworkMode)
	entry.ApprovalKind = strings.TrimSpace(entry.ApprovalKind)
	if entry.ApprovalKind == string(domain.ApprovalKindPhase) {
		return ActionEntry{}, fmt.Errorf("%w: action %q approval kind phase is reserved for campaign start", ErrInvalidActionEntry, entry.ID)
	}
	if entry.ApprovalKind != "" && !domain.ApprovalKind(entry.ApprovalKind).Valid() {
		return ActionEntry{}, fmt.Errorf("%w: action %q has invalid approval kind", ErrInvalidActionEntry, entry.ID)
	}

	if protectedPlannerDeniedName(entry.ID) || protectedPlannerDeniedName(entry.ToolName) {
		entry.PlannerSelectable = false
	}
	if entry.OperatorOnly {
		entry.PlannerSelectable = false
	}
	if entry.PlannerSelectable {
		if entry.Risk != "low" && entry.Risk != "medium" {
			entry.PlannerSelectable = false
		}
		if entry.ApprovalClass == "operator_confirmation" || policy.IsDangerousApprovalClass(entry.ApprovalClass) {
			entry.PlannerSelectable = false
		}
	}
	if entry.Risk == "high" || entry.Risk == "critical" ||
		policy.IsDangerousApprovalClass(entry.ApprovalClass) ||
		entry.ApprovalClass == "operator_confirmation" {
		entry.RequiresApproval = true
	}
	if entry.RequiresApproval && entry.ApprovalKind == "" {
		entry.ApprovalKind = string(domain.ApprovalKindToolInvocation)
	}

	entry.Caps = normalizeStringSet(entry.Caps)
	for i := range entry.Preconditions {
		entry.Preconditions[i].Kind = strings.TrimSpace(entry.Preconditions[i].Kind)
		entry.Preconditions[i].RefID = strings.TrimSpace(entry.Preconditions[i].RefID)
		entry.Preconditions[i].Description = strings.TrimSpace(entry.Preconditions[i].Description)
		if entry.Preconditions[i].Kind == "" {
			return ActionEntry{}, fmt.Errorf("%w: action %q has precondition without kind", ErrInvalidActionEntry, entry.ID)
		}
	}
	for i := range entry.Effects {
		entry.Effects[i].Kind = strings.TrimSpace(entry.Effects[i].Kind)
		entry.Effects[i].TargetRef = strings.TrimSpace(entry.Effects[i].TargetRef)
		if entry.Effects[i].Kind == "" {
			return ActionEntry{}, fmt.Errorf("%w: action %q has effect without kind", ErrInvalidActionEntry, entry.ID)
		}
	}
	ensureApprovalPrecondition(&entry)
	sortPreconditions(entry.Preconditions)
	sortEffects(entry.Effects)
	if entry.Preconditions == nil {
		entry.Preconditions = []Precondition{}
	}
	if entry.Effects == nil {
		entry.Effects = []Effect{}
	}
	if entry.Caps == nil {
		entry.Caps = []string{}
	}
	return entry, nil
}

func ensureApprovalPrecondition(entry *ActionEntry) {
	if entry == nil || !entry.RequiresApproval {
		return
	}
	if entry.ApprovalKind == "" {
		entry.ApprovalKind = string(domain.ApprovalKindToolInvocation)
	}
	for _, pre := range entry.Preconditions {
		if pre.Kind == "approval" {
			return
		}
	}
	entry.Preconditions = append(entry.Preconditions, Precondition{
		Kind: "approval", RefID: entry.ApprovalKind, Required: true,
		Description: "operator approval required before execution",
	})
}

func validActionRisk(risk string) bool {
	switch risk {
	case "low", "medium", "high", "critical":
		return true
	}
	return false
}

func validActionApprovalClass(class string) bool {
	return class == "" || class == "operator_confirmation" || policy.ValidApprovalClass(class)
}

func normalizeStringSet(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		value := strings.TrimSpace(raw)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func sortPreconditions(in []Precondition) {
	sort.Slice(in, func(i, j int) bool {
		if in[i].Kind != in[j].Kind {
			return in[i].Kind < in[j].Kind
		}
		if in[i].RefID != in[j].RefID {
			return in[i].RefID < in[j].RefID
		}
		if in[i].Required != in[j].Required {
			return !in[i].Required
		}
		return in[i].Description < in[j].Description
	})
}

func sortEffects(in []Effect) {
	sort.Slice(in, func(i, j int) bool {
		if in[i].Kind != in[j].Kind {
			return in[i].Kind < in[j].Kind
		}
		if in[i].NodeKind != in[j].NodeKind {
			return in[i].NodeKind < in[j].NodeKind
		}
		if in[i].TargetRef != in[j].TargetRef {
			return in[i].TargetRef < in[j].TargetRef
		}
		return !in[i].VerifiedOnly && in[j].VerifiedOnly
	})
}

func sortActionEntries(entries []ActionEntry) {
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].ID != entries[j].ID {
			return entries[i].ID < entries[j].ID
		}
		return entries[i].Source < entries[j].Source
	})
}

func cloneActionEntry(entry ActionEntry) ActionEntry {
	if entry.Preconditions != nil {
		preconditions := make([]Precondition, len(entry.Preconditions))
		copy(preconditions, entry.Preconditions)
		entry.Preconditions = preconditions
	}
	if entry.Effects != nil {
		effects := make([]Effect, len(entry.Effects))
		copy(effects, entry.Effects)
		entry.Effects = effects
	}
	if entry.Caps != nil {
		caps := make([]string, len(entry.Caps))
		copy(caps, entry.Caps)
		entry.Caps = caps
	}
	if entry.Preconditions == nil {
		entry.Preconditions = []Precondition{}
	}
	if entry.Effects == nil {
		entry.Effects = []Effect{}
	}
	if entry.Caps == nil {
		entry.Caps = []string{}
	}
	return entry
}
