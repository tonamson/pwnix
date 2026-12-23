package impactplanner

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"pwnix/internal/agents"
	"pwnix/internal/argvgate"
	"pwnix/internal/attackkb"
	"pwnix/internal/chaingraph"
	"pwnix/internal/datatools"
	"pwnix/internal/domain"
	"pwnix/internal/inteltools"
	"pwnix/internal/kbtools"
	"pwnix/internal/oasttools"
	"pwnix/internal/operatorsurface"
	"pwnix/internal/policy"
	"pwnix/internal/researchtools"
	"pwnix/internal/runtime"
	"pwnix/internal/services"
	"pwnix/internal/toolcatalog"
)

const (
	sourceManifest  = "manifest"
	sourceGatedBash = "gated_bash"
	sourceInternal  = "internal"
	sourceU3        = "u3"
	sourceU4        = "u4"
	sourceU5        = "u5"
	sourceU8        = "u8"
	sourceV4        = "v4"
	sourceV5        = "v5"
)

// builtinActionSource marks adapters registered by NewRegistry. Extension
// adapters cannot implement this unexported marker, so their ID/ToolName
// collisions with built-in/protected surfaces are rejected fail-closed.
type builtinActionSource interface {
	builtinActionSource()
}

func isBuiltinActionAdapter(adapter ActionSourceAdapter) bool {
	_, ok := adapter.(builtinActionSource)
	return ok
}

// canonicalActionKey folds case and separator variants onto one canonical key
// so operator-only/hidden/protected names cannot be bypassed with uppercase,
// dash/dot/colon or repeated-underscore variants.
func canonicalActionKey(name string) string {
	raw := strings.ToLower(strings.TrimSpace(name))
	var b strings.Builder
	lastUnderscore := false
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastUnderscore = false
			continue
		}
		if r == '_' || r == '-' || r == '.' || r == ':' || r == ' ' {
			if !lastUnderscore && b.Len() > 0 {
				b.WriteByte('_')
				lastUnderscore = true
			}
			continue
		}
		b.WriteRune(r)
		lastUnderscore = false
	}
	return strings.Trim(b.String(), "_")
}

var (
	operatorOnlyNamesOnce sync.Once
	operatorOnlyNamesMap  map[string]bool
)

func operatorOnlyNames() map[string]bool {
	operatorOnlyNamesOnce.Do(func() {
		operatorOnlyNamesMap = map[string]bool{}
		for _, surface := range operatorsurface.OperatorOnlyMatrix() {
			operatorOnlyNamesMap[canonicalActionKey(surface.Action)] = true
			for _, alias := range surface.Aliases {
				operatorOnlyNamesMap[canonicalActionKey(alias)] = true
			}
		}
	})
	return operatorOnlyNamesMap
}

func isOperatorOnlyNameAnyCase(name string) bool {
	key := canonicalActionKey(name)
	return key != "" && operatorOnlyNames()[key]
}

var (
	providerSuppliedWorkerInternalOnce sync.Once
	providerSuppliedWorkerInternalMap  map[string]bool
	workerAccessibleNamesOnce          sync.Once
	workerAccessibleNamesMap           map[string]bool
)

func addWorkerAccessibleName(target map[string]bool, name string, roles []string) {
	key := canonicalActionKey(name)
	if key == "" {
		return
	}
	if len(roles) == 0 || rolesContainPlannerWorkerRole(roles) {
		target[key] = true
	}
}

// providerSuppliedWorkerInternalNames are the real M6 internal worker tools
// the engine snapshot provider legitimately supplies. These names stay
// reserved against extension impersonation but must not be treated as hidden
// supervisor/assistant-only tools.
func providerSuppliedWorkerInternalNames() map[string]bool {
	providerSuppliedWorkerInternalOnce.Do(func() {
		set := map[string]bool{}
		for _, spec := range kbtools.List() {
			addWorkerAccessibleName(set, spec.Name, spec.AllowedRoles)
		}
		for _, spec := range attackkb.List() {
			addWorkerAccessibleName(set, spec.Name, spec.AllowedRoles)
		}
		for _, spec := range inteltools.List() {
			addWorkerAccessibleName(set, spec.Name, spec.AllowedRoles)
		}
		addWorkerAccessibleName(set, oasttools.ToolName, oasttools.Roles())
		addWorkerAccessibleName(set, datatools.ToolName, datatools.PayloadLookupRoles())
		providerSuppliedWorkerInternalMap = set
	})
	return providerSuppliedWorkerInternalMap
}

// workerAccessibleInternalNames also covers import-safe research, manifest and
// U3 service worker surfaces. Hidden supervisor/assistant protection subtracts
// this set so shared worker names (kb_search/kb_get/knowledge_attack_*) remain
// planner-accessible while exclusive hidden names stay rejected.
func workerAccessibleInternalNames() map[string]bool {
	workerAccessibleNamesOnce.Do(func() {
		set := map[string]bool{}
		for name := range providerSuppliedWorkerInternalNames() {
			set[name] = true
		}
		for _, spec := range researchtools.AllSpecs() {
			addWorkerAccessibleName(set, spec.Name, spec.AllowedRoles)
		}
		for _, manifest := range toolcatalog.List() {
			addWorkerAccessibleName(set, manifest.Name, manifest.AllowedRoles)
		}
		for _, profile := range services.BuiltinRegistry().List() {
			for _, action := range profile.Actions {
				set[canonicalActionKey("service:"+profile.Name+":"+action.Name)] = true
			}
		}
		workerAccessibleNamesMap = set
	})
	return workerAccessibleNamesMap
}

var (
	hiddenNamesOnce sync.Once
	hiddenNames     map[string]bool
)

func hiddenSupervisorAssistantNames() map[string]bool {
	hiddenNamesOnce.Do(func() {
		hiddenNames = map[string]bool{}
		for _, spec := range agents.SupervisorToolSpecs() {
			hiddenNames[canonicalActionKey(spec.Name)] = true
		}
		for _, spec := range agents.AssistantToolSpecs() {
			hiddenNames[canonicalActionKey(spec.Name)] = true
		}
		for name := range workerAccessibleInternalNames() {
			delete(hiddenNames, name)
		}
	})
	return hiddenNames
}

func isHiddenSupervisorAssistantName(name string) bool {
	key := canonicalActionKey(name)
	return key != "" && hiddenSupervisorAssistantNames()[key]
}

var blockedChainActionNames = map[string]bool{
	"chain_propose":      true,
	"chain_analysis_run": true,
	"chain_verify":       true,
	"chain_reject":       true,
}

func isBlockedChainActionName(name string) bool {
	return blockedChainActionNames[canonicalActionKey(name)]
}

// providerActionExpectation is the fail-closed parity contract for provider
// snapshots of V5 cryptotools and V4 platform/REA tools. The engine bridge
// (A4/A6) owns the live InternalToolSpec registry and will parity-test it against
// these expectations; forged low-risk/selectable descriptors are rejected.
type providerActionExpectation struct {
	source            string
	risk              string
	approvalClasses   []string
	requiresApproval  bool
	plannerSelectable bool
	operatorOnly      bool
}

func (e providerActionExpectation) allowsApprovalClass(class string) bool {
	for _, allowed := range e.approvalClasses {
		if class == allowed {
			return true
		}
	}
	return false
}

var (
	providerExpectationsOnce sync.Once
	providerExpectationsMap  map[string]providerActionExpectation
)

func providerExpectations() map[string]providerActionExpectation {
	providerExpectationsOnce.Do(func() {
		providerExpectationsMap = map[string]providerActionExpectation{
			// V5 six cryptotools (H1/H5/V5 contract).
			"crypto_key_scan": {
				source: sourceV5, risk: "medium",
				approvalClasses:  []string{policy.ApprovalClassCryptoDiscovery},
				requiresApproval: false, plannerSelectable: true, operatorOnly: false,
			},
			"crypto_wallet_inspect": {
				source: sourceV5, risk: "low",
				approvalClasses:  []string{policy.ApprovalClassCryptoDiscovery},
				requiresApproval: false, plannerSelectable: true, operatorOnly: false,
			},
			"crypto_sweep_plan": {
				source: sourceV5, risk: "high",
				approvalClasses:  []string{policy.ApprovalClassCryptoTransfer},
				requiresApproval: true, plannerSelectable: false, operatorOnly: false,
			},
			"crypto_sweep_execute": {
				source: sourceV5, risk: "critical",
				approvalClasses:  []string{policy.ApprovalClassCryptoTransfer},
				requiresApproval: true, plannerSelectable: false, operatorOnly: false,
			},
			"crypto_sweep_verify": {
				source: sourceV5, risk: "low",
				approvalClasses:  []string{policy.ApprovalClassCryptoDiscovery},
				requiresApproval: false, plannerSelectable: true, operatorOnly: false,
			},
			"crypto_capability_probe": {
				source: sourceV5, risk: "low",
				approvalClasses:  []string{policy.ApprovalClassCryptoDiscovery},
				requiresApproval: false, plannerSelectable: true, operatorOnly: false,
			},
			// V4 REA/platform internal tools (H1/H5 contract; dynamic platform
			// approval classes are bounded to the existing V4 class set).
			"rea_analyze_artifact": {
				source: sourceV4, risk: "medium",
				approvalClasses:  []string{"rea_static"},
				requiresApproval: true, plannerSelectable: true, operatorOnly: false,
			},
			"rea_query_evidence": {
				source: sourceV4, risk: "low",
				approvalClasses:  []string{"recon"},
				requiresApproval: false, plannerSelectable: true, operatorOnly: false,
			},
			"app_capability_status": {
				source: sourceV4, risk: "low",
				approvalClasses:  []string{"recon"},
				requiresApproval: false, plannerSelectable: true, operatorOnly: false,
			},
			"coverage_import": {
				source: sourceV4, risk: "medium",
				approvalClasses:  []string{"rea_static"},
				requiresApproval: true, plannerSelectable: true, operatorOnly: false,
			},
			"evidence_import": {
				source: sourceV4, risk: "medium",
				approvalClasses:  []string{"rea_static"},
				requiresApproval: true, plannerSelectable: true, operatorOnly: false,
			},
			"platform_evidence_capture": {
				source: sourceV4, risk: "high",
				approvalClasses:  []string{"mobile_dynamic", "mitm_capture", "iap_replay", "desktop_dynamic"},
				requiresApproval: true, plannerSelectable: false, operatorOnly: false,
			},
			"platform_impact_proof": {
				source: sourceV4, risk: "high",
				approvalClasses:  []string{"mobile_dynamic", "mitm_capture", "iap_replay", "desktop_dynamic"},
				requiresApproval: true, plannerSelectable: false, operatorOnly: false,
			},
			"platform_lab_plan": {
				source: sourceV4, risk: "high",
				approvalClasses:  []string{"mobile_dynamic", "mitm_capture", "iap_replay", "desktop_dynamic"},
				requiresApproval: true, plannerSelectable: false, operatorOnly: false,
			},
		}
	})
	return providerExpectationsMap
}

var (
	reservedNamesOnce sync.Once
	reservedNamesMap  map[string]bool
	protectedDenied   map[string]bool
)

func reservedBuiltinActionNames() map[string]bool {
	reservedNamesOnce.Do(func() {
		reservedNamesMap = map[string]bool{}
		protectedDenied = map[string]bool{"gated_bash": true}
		for name := range operatorOnlyNames() {
			reservedNamesMap[name] = true
		}
		for name := range hiddenSupervisorAssistantNames() {
			reservedNamesMap[name] = true
		}
		for name := range workerAccessibleInternalNames() {
			reservedNamesMap[name] = true
		}
		for _, manifest := range toolcatalog.List() {
			name := canonicalActionKey(manifest.Name)
			reservedNamesMap[name] = true
			if manifest.Name == toolcatalog.GatedBashToolName {
				protectedDenied[name] = true
			}
		}
		for _, spec := range researchtools.AllSpecs() {
			reservedNamesMap[canonicalActionKey(spec.Name)] = true
		}
		for _, profile := range services.BuiltinRegistry().List() {
			for _, action := range profile.Actions {
				reservedNamesMap[canonicalActionKey("service:"+profile.Name+":"+action.Name)] = true
			}
		}
		reservedNamesMap["chain_analysis"] = true
		for _, name := range []string{"chain_propose", "chain_analysis_run", "chain_verify", "chain_reject"} {
			reservedNamesMap[name] = true
			protectedDenied[name] = true
		}
		for name, expectation := range providerExpectations() {
			reservedNamesMap[name] = true
			if !expectation.plannerSelectable || expectation.operatorOnly {
				protectedDenied[name] = true
			}
		}
	})
	return reservedNamesMap
}

func isReservedBuiltinActionName(name string) bool {
	key := canonicalActionKey(name)
	return key != "" && reservedBuiltinActionNames()[key]
}

func protectedPlannerDeniedName(name string) bool {
	reservedBuiltinActionNames()
	key := canonicalActionKey(name)
	return key != "" && protectedDenied[key]
}

func validateProviderDescriptorIdentity(source, name string) error {
	if isOperatorOnlyNameAnyCase(name) {
		return fmt.Errorf("%w: provider descriptor %q is operator-only", ErrProtectedAction, name)
	}
	if isHiddenSupervisorAssistantName(name) {
		return fmt.Errorf("%w: provider descriptor %q is a hidden supervisor/assistant tool", ErrProtectedAction, name)
	}
	if isBlockedChainActionName(name) {
		return fmt.Errorf("%w: provider descriptor %q is a forbidden chain action", ErrProtectedAction, name)
	}
	key := canonicalActionKey(name)
	if expectation, ok := providerExpectations()[key]; ok {
		if name != key {
			return fmt.Errorf("%w: provider descriptor %q is a non-canonical variant of protected %q", ErrProtectedAction, name, key)
		}
		if source != expectation.source {
			return fmt.Errorf("%w: provider descriptor %q source %q does not match %q", ErrProtectedAction, name, source, expectation.source)
		}
		return nil
	}
	if source == sourceV5 || source == sourceV4 {
		return fmt.Errorf("%w: provider descriptor %q is not on the fixed %s surface", ErrProtectedAction, name, source)
	}
	if isReservedBuiltinActionName(name) {
		if source == sourceInternal && providerSuppliedWorkerInternalNames()[key] {
			return nil
		}
		return fmt.Errorf("%w: provider descriptor %q collides with a built-in/protected action", ErrProtectedAction, name)
	}
	return nil
}

func validateProviderExpectation(source string, entry ActionEntry) error {
	expectation, ok := providerExpectations()[canonicalActionKey(entry.ID)]
	if !ok {
		return nil
	}
	mismatch := func(field string) error {
		return fmt.Errorf("%w: %w: provider descriptor %q violates %s parity contract", ErrInvalidActionEntry, ErrProtectedAction, entry.ID, field)
	}
	if source != expectation.source {
		return mismatch("source")
	}
	if entry.Risk != expectation.risk {
		return mismatch("risk")
	}
	if !expectation.allowsApprovalClass(entry.ApprovalClass) {
		return mismatch("approval class")
	}
	if entry.ActionClass != entry.ApprovalClass {
		return mismatch("action class")
	}
	if entry.RequiresApproval != expectation.requiresApproval {
		return mismatch("requires_approval")
	}
	if entry.PlannerSelectable != expectation.plannerSelectable {
		return mismatch("planner_selectable")
	}
	if entry.OperatorOnly != expectation.operatorOnly {
		return mismatch("operator_only")
	}
	return nil
}

// InternalToolDescriptor is the import-safe snapshot of one M6 shared
// InternalToolSpec (or V4/V5/U3/U4 internal tool) plus its existing policy
// metadata. Engine wiring supplies descriptors through InternalToolProvider so
// this package never imports engine (A4/A6 will make engine import
// impactplanner).
type InternalToolDescriptor struct {
	Name             string
	Source           string // "", internal, u3, u4, u5, v4, v5
	Roles            []string
	Pack             string
	Class            string
	Risk             string
	ApprovalClass    string
	RequiresApproval bool
	ActionClass      string
	LabProfile       string
	LabOnly          bool
	NetworkMode      string
	Caps             []string
	ApprovalKind     string
	OperatorOnly     bool
	Preconditions    []Precondition
	Effects          []Effect
}

// InternalToolProvider supplies the existing M6 shared registry snapshot. The
// engine package implements this bridge at wiring time without creating an
// import cycle. Provider descriptors must omit operator-only, hidden
// supervisor/assistant, manifest/research/service/chain built-in names and must
// preserve the V4/V5 parity contract; violations are rejected fail-closed.
type InternalToolProvider interface {
	ListInternalTools(ctx context.Context, engagementID string) ([]InternalToolDescriptor, error)
}

// StaticInternalToolProvider is a read-only snapshot provider useful for tests
// and deterministic wiring.
type StaticInternalToolProvider struct {
	Descriptors []InternalToolDescriptor
}

// ListInternalTools returns defensive copies of the configured descriptors.
func (p StaticInternalToolProvider) ListInternalTools(context.Context, string) ([]InternalToolDescriptor, error) {
	out := make([]InternalToolDescriptor, len(p.Descriptors))
	for i, descriptor := range p.Descriptors {
		out[i] = cloneInternalToolDescriptor(descriptor)
	}
	return out, nil
}

func cloneInternalToolDescriptor(descriptor InternalToolDescriptor) InternalToolDescriptor {
	descriptor.Roles = append([]string(nil), descriptor.Roles...)
	descriptor.Caps = append([]string(nil), descriptor.Caps...)
	descriptor.Preconditions = append([]Precondition(nil), descriptor.Preconditions...)
	descriptor.Effects = append([]Effect(nil), descriptor.Effects...)
	return descriptor
}

func validProviderSourceTag(source string) bool {
	switch source {
	case "", sourceInternal, sourceU3, sourceU4, sourceU5, sourceV4, sourceV5:
		return true
	}
	return false
}

func providerSourceMatches(adapterSource, descriptorSource string) bool {
	if adapterSource == sourceInternal {
		return descriptorSource == "" || descriptorSource == sourceInternal
	}
	return descriptorSource == adapterSource
}

// --- shared planner-selectability rules ------------------------------------

var plannerWorkerRoles = map[string]bool{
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
}

func rolesContainPlannerWorkerRole(roles []string) bool {
	for _, role := range roles {
		if plannerWorkerRoles[role] {
			return true
		}
	}
	return false
}

// plannerSelectableFor mirrors the H1/H5 tool-matrix rules: operator-only,
// non-worker-role, high/critical risk, operator_confirmation and dangerous
// approval-class actions are never planner-selectable (crypto_sweep_execute is
// agent-callable but critical/two-key so PlannerSelectable=false).
func plannerSelectableFor(roles []string, risk, approvalClass string, operatorOnly bool) bool {
	if operatorOnly {
		return false
	}
	if !rolesContainPlannerWorkerRole(roles) {
		return false
	}
	return plannerSelectableByRisk(risk, approvalClass, operatorOnly)
}

func plannerSelectableByRisk(risk, approvalClass string, operatorOnly bool) bool {
	if operatorOnly {
		return false
	}
	if risk != "low" && risk != "medium" {
		return false
	}
	if approvalClass == "operator_confirmation" || policy.IsDangerousApprovalClass(approvalClass) {
		return false
	}
	return true
}

func normalizeRisk(risk string) string {
	return strings.ToLower(strings.TrimSpace(risk))
}

func nestedProviderActions(ctx context.Context, engagementID string, provider InternalToolProvider, source string, skipNames map[string]bool) ([]resolvedAction, error) {
	if provider == nil {
		return nil, nil
	}
	descriptors, err := provider.ListInternalTools(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	out := make([]resolvedAction, 0, len(descriptors))
	for _, descriptor := range descriptors {
		if !validProviderSourceTag(descriptor.Source) {
			return nil, fmt.Errorf("%w: provider descriptor %q has invalid source", ErrInvalidActionEntry, descriptor.Name)
		}
		if descriptor.Source != source {
			continue
		}
		if skipNames[descriptor.Name] {
			continue
		}
		if seen[descriptor.Name] {
			return nil, fmt.Errorf("%w: %s in provider source %s", ErrDuplicateActionID, descriptor.Name, source)
		}
		seen[descriptor.Name] = true
		action, err := resolvedFromDescriptor(source, descriptor)
		if err != nil {
			return nil, err
		}
		out = append(out, action)
	}
	return out, nil
}

func resolvedFromDescriptor(source string, descriptor InternalToolDescriptor) (resolvedAction, error) {
	if !validActionIdentifier(descriptor.Name) {
		return resolvedAction{}, fmt.Errorf("%w: provider descriptor has invalid name", ErrInvalidActionEntry)
	}
	if err := validateProviderDescriptorIdentity(source, descriptor.Name); err != nil {
		return resolvedAction{}, err
	}
	risk := normalizeRisk(descriptor.Risk)
	if !validActionRisk(risk) {
		return resolvedAction{}, fmt.Errorf("%w: provider descriptor %q has invalid risk", ErrInvalidActionEntry, descriptor.Name)
	}
	class := strings.TrimSpace(descriptor.Class)
	if class == "" {
		class = string(policy.ClassInternal)
	}
	approvalClass := strings.TrimSpace(descriptor.ApprovalClass)
	if !validActionApprovalClass(approvalClass) {
		return resolvedAction{}, fmt.Errorf("%w: provider descriptor %q has invalid approval class", ErrInvalidActionEntry, descriptor.Name)
	}
	actionClass := strings.TrimSpace(descriptor.ActionClass)
	if actionClass == "" {
		actionClass = approvalClass
	}
	if actionClass == "" {
		actionClass = class
	}
	approvalKind := strings.TrimSpace(descriptor.ApprovalKind)
	if approvalKind != "" && !domain.ApprovalKind(approvalKind).Valid() {
		return resolvedAction{}, fmt.Errorf("%w: provider descriptor %q has invalid approval kind", ErrInvalidActionEntry, descriptor.Name)
	}
	requiresApproval := descriptor.RequiresApproval ||
		risk == "high" || risk == "critical" ||
		class == string(policy.ClassWebResearch) || class == string(policy.ClassAPT) ||
		policy.IsDangerousApprovalClass(approvalClass) ||
		approvalClass == "operator_confirmation"
	labProfile := strings.TrimSpace(descriptor.LabProfile)
	labOnly := descriptor.LabOnly || labProfile != ""
	operatorOnly := descriptor.OperatorOnly || operatorsurface.IsOperatorOnlyAction(descriptor.Name)
	roles := append([]string(nil), descriptor.Roles...)
	planner := plannerSelectableFor(roles, risk, approvalClass, operatorOnly)
	caps := descriptor.Caps
	if len(caps) == 0 {
		caps = []string{domain.CapMetricActions}
	}
	if requiresApproval && approvalKind == "" {
		approvalKind = string(domain.ApprovalKindToolInvocation)
	}
	entry := ActionEntry{
		ID:                descriptor.Name,
		Source:            source,
		ToolName:          descriptor.Name,
		ActionClass:       actionClass,
		Preconditions:     append([]Precondition(nil), descriptor.Preconditions...),
		Effects:           append([]Effect(nil), descriptor.Effects...),
		Risk:              risk,
		ApprovalClass:     approvalClass,
		RequiresApproval:  requiresApproval,
		LabOnly:           labOnly,
		Caps:              append([]string(nil), caps...),
		NetworkMode:       strings.TrimSpace(descriptor.NetworkMode),
		PlannerSelectable: planner,
		OperatorOnly:      operatorOnly,
		ApprovalKind:      approvalKind,
	}
	if err := validateProviderExpectation(source, entry); err != nil {
		return resolvedAction{}, err
	}
	ensureApprovalPrecondition(&entry)
	meta := policy.ToolMeta{
		Name:             descriptor.Name,
		Pack:             strings.TrimSpace(descriptor.Pack),
		Class:            policy.ToolClass(class),
		Risk:             risk,
		RequiresApproval: requiresApproval,
		NetworkMode:      strings.TrimSpace(descriptor.NetworkMode),
		ApprovalClass:    approvalClass,
		ActionKey:        actionClass,
		LabProfile:       labProfile,
		LabOnly:          descriptor.LabOnly,
	}
	return resolvedAction{entry: entry, meta: meta}, nil
}

// --- provider-backed adapters (M6/V4/V5 and provider-tagged U3/U5/U4) ------
//
// Engine wiring supplies the M6 shared InternalToolSpec snapshot (including
// V4 REA/platform tools and V5 cryptotools) through InternalToolProvider so
// this package never imports engine. V5 impactproof approve/execute/preview/
// destination/mainnet/waiver API actions are declared operator-only in
// operatorsurface and are never emitted or planner-selectable; the six
// agent-callable crypto_* tools are preserved exactly (notably
// crypto_sweep_execute remains OperatorOnly=false, PlannerSelectable=false).

type providerToolAdapter struct {
	source   string
	provider InternalToolProvider
}

func (a providerToolAdapter) Source() string { return a.source }

func (providerToolAdapter) builtinActionSource() {}

func (a providerToolAdapter) List(ctx context.Context, engagementID string) ([]ActionEntry, error) {
	actions, err := a.resolve(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	out := make([]ActionEntry, len(actions))
	for i, action := range actions {
		out[i] = action.entry
	}
	return out, nil
}

func (a providerToolAdapter) resolve(ctx context.Context, engagementID string) ([]resolvedAction, error) {
	if a.provider == nil {
		return nil, nil
	}
	descriptors, err := a.provider.ListInternalTools(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	out := make([]resolvedAction, 0, len(descriptors))
	for _, descriptor := range descriptors {
		if !validProviderSourceTag(descriptor.Source) {
			return nil, fmt.Errorf("%w: provider descriptor %q has invalid source", ErrInvalidActionEntry, descriptor.Name)
		}
		if !providerSourceMatches(a.source, descriptor.Source) {
			continue
		}
		if seen[descriptor.Name] {
			return nil, fmt.Errorf("%w: %s in provider source %s", ErrDuplicateActionID, descriptor.Name, a.source)
		}
		seen[descriptor.Name] = true
		action, err := resolvedFromDescriptor(a.source, descriptor)
		if err != nil {
			return nil, err
		}
		out = append(out, action)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].entry.ID < out[j].entry.ID })
	return out, nil
}

// --- manifest / gated_bash adapters ----------------------------------------

type manifestToolAdapter struct{}

func (manifestToolAdapter) Source() string { return sourceManifest }

func (manifestToolAdapter) builtinActionSource() {}

func (a manifestToolAdapter) List(ctx context.Context, engagementID string) ([]ActionEntry, error) {
	actions, err := a.resolve(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	out := make([]ActionEntry, len(actions))
	for i, action := range actions {
		out[i] = action.entry
	}
	return out, nil
}

func (manifestToolAdapter) resolve(context.Context, string) ([]resolvedAction, error) {
	manifests, err := toolcatalog.Load()
	if err != nil {
		return nil, err
	}
	out := make([]resolvedAction, 0, len(manifests))
	for _, manifest := range manifests {
		if manifest.Name == toolcatalog.GatedBashToolName {
			continue
		}
		action, err := resolvedFromManifest(manifest, sourceManifest, nil)
		if err != nil {
			return nil, err
		}
		out = append(out, action)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].entry.ID < out[j].entry.ID })
	return out, nil
}

func resolvedFromManifest(manifest toolcatalog.Manifest, source string, check func(domain.Engagement, domain.EngagementPolicy, time.Time) (bool, string)) (resolvedAction, error) {
	risk := manifest.Risk
	networkMode := manifest.NetworkMode
	requiresApproval := manifest.RequiresApproval
	approvalClass := manifest.ApprovalClass
	labProfile := manifest.LabProfile
	labOnly := manifest.LabOnly
	actionClass := manifest.ApprovalClass
	if actionClass == "" {
		actionClass = manifest.Class
	}
	if effective, err := toolcatalog.ActionPolicyForManifest(manifest, map[string]any{}); err == nil {
		risk = effective.Risk
		actionClass = effective.ActionClass
		networkMode = effective.NetworkMode
		requiresApproval = effective.RequiresApproval
		if effective.ApprovalClass != "" {
			approvalClass = effective.ApprovalClass
		}
		labProfile = effective.LabProfile
		labOnly = effective.LabOnly
	} else {
		// Action-based manifests need an action argument for full policy
		// resolution; expose manifest-level metadata with the same conservative
		// escalation as the H1 ToolMatrix manifest adapter.
		if policy.IsDangerousApprovalClass(approvalClass) {
			if risk == "low" || risk == "medium" {
				risk = "high"
			}
			requiresApproval = true
		}
		if risk == "high" || risk == "critical" || manifest.Class == string(policy.ClassAPT) {
			requiresApproval = true
		}
	}
	risk = normalizeRisk(risk)
	if labProfile != "" {
		labOnly = true
	}
	if actionClass == "" {
		actionClass = manifest.Class
	}
	roles := append([]string(nil), manifest.AllowedRoles...)
	operatorOnly := operatorsurface.IsOperatorOnlyAction(manifest.Name)
	entry := ActionEntry{
		ID:                manifest.Name,
		Source:            source,
		ToolName:          manifest.Name,
		ActionClass:       strings.TrimSpace(actionClass),
		Risk:              risk,
		ApprovalClass:     strings.TrimSpace(approvalClass),
		RequiresApproval:  requiresApproval,
		LabOnly:           labOnly,
		Caps:              []string{domain.CapMetricActions},
		NetworkMode:       strings.TrimSpace(networkMode),
		PlannerSelectable: plannerSelectableFor(roles, risk, approvalClass, operatorOnly),
		OperatorOnly:      operatorOnly,
		ApprovalKind:      string(domain.ApprovalKindToolInvocation),
	}
	ensureApprovalPrecondition(&entry)
	sortPreconditions(entry.Preconditions)
	meta := policy.ToolMeta{
		Name:             manifest.Name,
		Pack:             manifest.Pack,
		Class:            policy.ToolClass(manifest.Class),
		Risk:             risk,
		RequiresApproval: requiresApproval,
		NetworkMode:      strings.TrimSpace(networkMode),
		ApprovalClass:    strings.TrimSpace(approvalClass),
		ActionKey:        strings.TrimSpace(actionClass),
		LabProfile:       strings.TrimSpace(labProfile),
		LabOnly:          labOnly,
	}
	return resolvedAction{entry: entry, meta: meta, check: check}, nil
}

type gatedBashAdapter struct{}

func (gatedBashAdapter) Source() string { return sourceGatedBash }

func (gatedBashAdapter) builtinActionSource() {}

func (a gatedBashAdapter) List(ctx context.Context, engagementID string) ([]ActionEntry, error) {
	actions, err := a.resolve(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	out := make([]ActionEntry, len(actions))
	for i, action := range actions {
		out[i] = action.entry
	}
	return out, nil
}

// gatedBashDefaultRulesExact verifies the compiled P2 default-enabled rule set
// is exactly curl + openssl. Any drift fails closed (gated_bash unavailable)
// and extension adapters cannot enable/redefine gated_bash.
func gatedBashDefaultRulesExact() bool {
	names := argvgate.DefaultEnabledRuleNames()
	if len(names) != 2 {
		return false
	}
	hasCurl, hasOpenssl := false, false
	for _, name := range names {
		switch name {
		case argvgate.RuleNameCurl:
			hasCurl = true
		case argvgate.RuleNameOpenssl:
			hasOpenssl = true
		default:
			return false
		}
	}
	return hasCurl && hasOpenssl
}

func (gatedBashAdapter) resolve(context.Context, string) ([]resolvedAction, error) {
	manifest, ok := toolcatalog.Get(toolcatalog.GatedBashToolName)
	if !ok {
		return nil, nil
	}
	// P2 is merged and argvgate is import-safe. Require the exact compiled
	// default-enabled rule set (curl+openssl), not merely a non-empty rule pack.
	if !gatedBashDefaultRulesExact() {
		return nil, nil
	}
	check := func(_ domain.Engagement, pol domain.EngagementPolicy, _ time.Time) (bool, string) {
		if !gatedBashDefaultRulesExact() {
			return false, "gated_bash default-enabled argvgate rules are not exactly curl+openssl"
		}
		for _, allowed := range pol.AllowedPacksTools {
			if strings.TrimSpace(allowed) == toolcatalog.GatedBashToolName {
				return true, ""
			}
		}
		return false, "gated_bash requires explicit engagement policy allowlist"
	}
	action, err := resolvedFromManifest(manifest, sourceGatedBash, check)
	if err != nil {
		return nil, err
	}
	return []resolvedAction{action}, nil
}

// --- U3 service actions adapter --------------------------------------------

type serviceToolAdapter struct {
	provider InternalToolProvider
}

func (serviceToolAdapter) Source() string { return sourceU3 }

func (serviceToolAdapter) builtinActionSource() {}

func (a serviceToolAdapter) List(ctx context.Context, engagementID string) ([]ActionEntry, error) {
	actions, err := a.resolve(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	out := make([]ActionEntry, len(actions))
	for i, action := range actions {
		out[i] = action.entry
	}
	return out, nil
}

func (a serviceToolAdapter) resolve(ctx context.Context, engagementID string) ([]resolvedAction, error) {
	registry := services.BuiltinRegistry()
	profiles := registry.List()
	out := make([]resolvedAction, 0, 64)
	for _, profile := range profiles {
		p := profile
		for _, spec := range p.Actions {
			actionSpec := spec
			risk := normalizeRisk(actionSpec.Risk)
			if !validActionRisk(risk) {
				risk = "high"
			}
			effectiveClass := strings.TrimSpace(actionSpec.ApprovalClass)
			if effectiveClass == "" {
				effectiveClass = strings.TrimSpace(p.StepUpClass)
			}
			readOnly := serviceActionReadOnly(p.Name, actionSpec.Name)
			policyClass := effectiveClass
			if !actionSpec.RequiresApproval && strings.TrimSpace(actionSpec.ApprovalClass) == "" && risk == "low" && readOnly {
				policyClass = ""
			}
			requiresApproval := actionSpec.RequiresApproval ||
				risk == "high" || risk == "critical" ||
				policy.IsDangerousApprovalClass(policyClass) ||
				policyClass == "operator_confirmation"
			labOnly := p.LabOnly || p.RequiresLabDefault
			id := "service:" + p.Name + ":" + actionSpec.Name
			operatorOnly := operatorsurface.IsOperatorOnlyAction(id) || operatorsurface.IsOperatorOnlyAction(actionSpec.Name)
			entry := ActionEntry{
				ID:                id,
				Source:            sourceU3,
				ToolName:          id,
				ActionClass:       "session_action",
				Risk:              risk,
				ApprovalClass:     policyClass,
				RequiresApproval:  requiresApproval,
				LabOnly:           labOnly,
				Caps:              []string{domain.CapMetricActions},
				NetworkMode:       "lab_isolated",
				PlannerSelectable: plannerSelectableByRisk(risk, policyClass, operatorOnly),
				OperatorOnly:      operatorOnly,
				ApprovalKind:      string(domain.ApprovalKindServiceAction),
			}
			ensureApprovalPrecondition(&entry)
			sortPreconditions(entry.Preconditions)
			meta := policy.ToolMeta{
				Name:             p.Name,
				Pack:             "phase3",
				Class:            policy.ClassPhase3,
				Risk:             risk,
				RequiresApproval: requiresApproval,
				NetworkMode:      "lab_isolated",
				ApprovalClass:    policyClass,
				ActionKey:        actionSpec.Name,
				LabProfile:       strings.TrimSpace(p.LabProfile),
				LabOnly:          p.LabOnly,
			}
			profileName := p.Name
			stepUp := p.StepUpClass
			profileLabOnly := p.LabOnly
			requiresLabDefault := p.RequiresLabDefault
			requiresCapabilities := append([]string(nil), p.RequiresCapabilities...)
			approvalClass := policyClass
			actionRisk := risk
			check := func(eng domain.Engagement, pol domain.EngagementPolicy, now time.Time) (bool, string) {
				if !pol.Phase3Enabled {
					return false, "phase3 is not enabled for this engagement"
				}
				env := eng.Environment.Effective()
				if profileLabOnly && env != domain.EnvironmentLab {
					return false, "service is lab-only and cannot run outside lab"
				}
				if requiresLabDefault && env != domain.EnvironmentLab {
					class := approvalClass
					if class == "" {
						class = stepUp
					}
					if ok, _ := policy.ExplicitPermitRule(eng, pol, profileName, class, actionRisk, "", "", now); !ok {
						return false, "service requires an explicit production campaign rule"
					}
				}
				if len(requiresCapabilities) > 0 {
					if err := services.ValidateCapabilities(requiresCapabilities); err != nil {
						return false, "service profile capabilities are invalid"
					}
					allowed, err := parseAllowedCapabilitiesJSON(pol.AllowedCapabilitiesJSON)
					if err != nil {
						return false, "invalid allowed capabilities policy"
					}
					if env != domain.EnvironmentLab {
						return false, "requested capabilities require environment=lab"
					}
					if err := runtime.ValidateCapabilities(env, allowed, requiresCapabilities); err != nil {
						return false, "requested capabilities are not allowed by policy"
					}
				}
				return true, ""
			}
			out = append(out, resolvedAction{entry: entry, meta: meta, check: check})
		}
	}
	providerActions, err := nestedProviderActions(ctx, engagementID, a.provider, sourceU3, nil)
	if err != nil {
		return nil, err
	}
	out = append(out, providerActions...)
	sort.Slice(out, func(i, j int) bool { return out[i].entry.ID < out[j].entry.ID })
	return out, nil
}

// serviceActionReadOnly mirrors internal/services.Manager authorization for
// read-only service actions whose low-risk path bypasses the profile step-up
// class. Only these actions are planner-selectable when policy allows them.
func parseAllowedCapabilitiesJSON(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	if !strings.HasPrefix(trimmed, "[") {
		return nil, fmt.Errorf("policy allowed_capabilities_json must be a JSON array")
	}
	var caps []string
	if err := json.Unmarshal([]byte(trimmed), &caps); err != nil {
		return nil, fmt.Errorf("policy allowed_capabilities_json: %w", err)
	}
	for _, c := range caps {
		if c != runtime.CapabilityNetRaw && c != runtime.CapabilityNetAdmin {
			return nil, fmt.Errorf("policy allowed capability %q is not allowlisted", c)
		}
	}
	return caps, nil
}

func serviceActionReadOnly(profileName, action string) bool {
	switch profileName {
	case "metasploit":
		return action == "module_search" || action == "module_info"
	case "chisel", "ligolo-ng":
		return action == "status"
	case "windows":
		return action == "status" || action == "health"
	case "sliver", "caldera":
		return action == "health"
	}
	return false
}

// --- U5 research actions adapter -------------------------------------------

type researchToolAdapter struct {
	provider InternalToolProvider
}

func (researchToolAdapter) Source() string { return sourceU5 }

func (researchToolAdapter) builtinActionSource() {}

func (a researchToolAdapter) List(ctx context.Context, engagementID string) ([]ActionEntry, error) {
	actions, err := a.resolve(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	out := make([]ActionEntry, len(actions))
	for i, action := range actions {
		out[i] = action.entry
	}
	return out, nil
}

func (a researchToolAdapter) resolve(ctx context.Context, engagementID string) ([]resolvedAction, error) {
	specs := researchtools.AllSpecs()
	directNames := map[string]bool{}
	out := make([]resolvedAction, 0, len(specs))
	for _, spec := range specs {
		risk := normalizeRisk(spec.Risk)
		if !validActionRisk(risk) {
			return nil, fmt.Errorf("%w: research tool %q has invalid risk", ErrInvalidActionEntry, spec.Name)
		}
		approvalClass := strings.TrimSpace(spec.ApprovalClass)
		requiresApproval := spec.RequiresApproval ||
			risk == "high" || risk == "critical" ||
			policy.IsDangerousApprovalClass(approvalClass) ||
			approvalClass == "operator_confirmation"
		labOnly := strings.TrimSpace(spec.LabProfile) != ""
		operatorOnly := operatorsurface.IsOperatorOnlyAction(spec.Name)
		approvalKind := string(domain.ApprovalKindToolInvocation)
		if spec.Name == researchtools.ToolResearchVerifySubmit {
			approvalKind = string(domain.ApprovalKindPocReplay)
		}
		entry := ActionEntry{
			ID:                spec.Name,
			Source:            sourceU5,
			ToolName:          spec.Name,
			ActionClass:       strings.TrimSpace(spec.ActionClass),
			Risk:              risk,
			ApprovalClass:     approvalClass,
			RequiresApproval:  requiresApproval,
			LabOnly:           labOnly,
			Caps:              []string{domain.CapMetricActions},
			NetworkMode:       strings.TrimSpace(spec.NetworkMode),
			PlannerSelectable: plannerSelectableFor(spec.AllowedRoles, risk, approvalClass, operatorOnly),
			OperatorOnly:      operatorOnly,
			ApprovalKind:      approvalKind,
		}
		ensureApprovalPrecondition(&entry)
		sortPreconditions(entry.Preconditions)
		meta := spec.PolicyMeta()
		meta.Name = spec.Name
		meta.Pack = spec.Pack
		meta.Class = policy.ToolClass(spec.Class)
		meta.Risk = risk
		meta.RequiresApproval = requiresApproval
		meta.NetworkMode = strings.TrimSpace(spec.NetworkMode)
		meta.ApprovalClass = approvalClass
		meta.ActionKey = strings.TrimSpace(spec.ActionClass)
		meta.LabProfile = strings.TrimSpace(spec.LabProfile)
		meta.LabOnly = labOnly
		directNames[spec.Name] = true
		out = append(out, resolvedAction{entry: entry, meta: meta})
	}
	providerActions, err := nestedProviderActions(ctx, engagementID, a.provider, sourceU5, directNames)
	if err != nil {
		return nil, err
	}
	out = append(out, providerActions...)
	sort.Slice(out, func(i, j int) bool { return out[i].entry.ID < out[j].entry.ID })
	return out, nil
}

// --- U8 chain_analysis experiment-kind action ------------------------------
//
// "chain_analysis" mirrors engine.ExperimentKindChainAnalysis; this package
// must not import engine (A4/A6 import direction), so the experiment-kind name
// is the single intentional string reference and has no chain_propose/planner
// tool duplication.

type chainAnalysisAdapter struct{}

func (chainAnalysisAdapter) Source() string { return sourceU8 }

func (chainAnalysisAdapter) builtinActionSource() {}

func (a chainAnalysisAdapter) List(ctx context.Context, engagementID string) ([]ActionEntry, error) {
	actions, err := a.resolve(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	out := make([]ActionEntry, len(actions))
	for i, action := range actions {
		out[i] = action.entry
	}
	return out, nil
}

func (chainAnalysisAdapter) resolve(context.Context, string) ([]resolvedAction, error) {
	entry := ActionEntry{
		ID:                "chain_analysis",
		Source:            sourceU8,
		ToolName:          "chain_analysis",
		ActionClass:       "chain_analysis",
		Preconditions:     []Precondition{},
		Effects:           []Effect{{Kind: "propose_candidate_chain", NodeKind: chaingraph.NodeKindChain, TargetRef: "", VerifiedOnly: false}},
		Risk:              "low",
		ApprovalClass:     "recon",
		RequiresApproval:  false,
		LabOnly:           false,
		Caps:              []string{domain.CapMetricActions},
		NetworkMode:       "local",
		PlannerSelectable: true,
		OperatorOnly:      false,
		ApprovalKind:      "",
	}
	meta := policy.ToolMeta{
		Name:             "chain_analysis",
		Pack:             "",
		Class:            policy.ClassInternal,
		Risk:             "low",
		RequiresApproval: false,
		NetworkMode:      "local",
		ApprovalClass:    "recon",
		ActionKey:        "chain_analysis",
	}
	return []resolvedAction{{entry: entry, meta: meta}}, nil
}
