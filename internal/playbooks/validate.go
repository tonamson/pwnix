package playbooks

import (
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"

	"pwnix/internal/agents"
	"pwnix/internal/datatools"
	"pwnix/internal/oasttools"
	"pwnix/internal/toolcatalog"
)

var (
	playbookNamePattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,127}$`)
	playbookVerPattern   = regexp.MustCompile(`^[0-9][A-Za-z0-9._-]{0,31}$`)
	paramNamePattern     = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	inputKeyPattern      = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	safeStringValue      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._:/@+,\\-]{0,255}$`)
	credentialRefPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	cloudAccountPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)
	secretAssignment     = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|client_secret)\s*[:=]\s*\S+`)
	highEntropyRun       = regexp.MustCompile(`[A-Za-z0-9+/_=-]{32,}`)
	hexRun               = regexp.MustCompile(`[0-9A-Fa-f]{32,}`)
	awsAccessKey         = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	jwtToken             = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
)

var (
	validProfiles = map[string]bool{
		"web": true, "apt": true, "cloud": true, "research": true,
	}
	validEnvironments = map[string]bool{
		"lab": true, "production": true, "any": true,
	}
	validParamTypes = map[string]bool{
		"string": true, "ip": true, "credential_ref": true,
		"cloud_account_id": true, "cloud_credential_ref": true,
	}
	validRisks = map[string]bool{
		"low": true, "medium": true, "high": true, "critical": true,
	}
	validApprovalHints = map[string]bool{
		"none": true, "step_up": true,
	}
	validCapabilities = map[string]bool{
		"l3_gateway": true, "lab_environment": true, "l2_network": true,
		"winrm": true, "qemu_windows": true, "cloud_creds": true,
	}
	validStepUpClasses = map[string]bool{
		"c2_listener": true, "credential_dump": true, "persistence": true,
		"destructive": true, "cloud_write": true, "l2_poisoning": true,
		"pivot_tunnel": true,
	}
	validCleanupKinds = map[string]bool{
		"persistence": true, "account": true, "file": true,
		"session": true, "cloud_resource": true, "dns": true, "other": true,
	}
)

// plannedToolRoles bridges U2 tool manifests that land in later tasks (Task 5
// netexec_action, Task 8 winrm_powershell). The union is only consulted when
// the embedded toolcatalog and internal tool registry do not contain the name,
// so the manifests stay authoritative once they land. evil_winrm_exec is not
// bridged: pinned evil-winrm 4.1 has no non-interactive -x/--exec and its
// manifest is intentionally omitted/fail-closed.
var plannedToolRoles = map[string][]string{
	"netexec_action":   {"recon", "analyst", "exploit"},
	"winrm_powershell": {"recon", "analyst", "exploit", "verifier"},
	// M9 internal tools bridged for standalone catalog validation; the engine
	// registers the same roles from the shared internal-tool registry.
	"session_collect":       {"exploit", "verifier"},
	"stage_data":            {"exploit", "verifier"},
	"exfil_stage":           {"exploit", "verifier"},
	"exfil_c2_send":         {"exploit"},
	"defense_impairment":    {"exploit"},
	"impact_simulate":       {"exploit", "verifier"},
	"phishing_simulate":     {"exploit"},
	"remote_access_check":   {"exploit"},
	"supply_chain_simulate": {"exploit"},
}

var (
	baseToolRolesOnce sync.Once
	baseToolRoles     map[string]map[string]bool
	baseToolRolesErr  error

	registeredToolRolesMu sync.RWMutex
	registeredToolRoles   = map[string]map[string]bool{}
)

// RegisterToolRoles adds or extends the allowed-role set for one internal tool
// name. It exists because internal/playbooks cannot import internal/engine
// (the engine imports playbooks); the engine/Task 11 must register its
// control-plane internal tools here (for example lab_service_status and
// run_playbook) before validating playbooks that allowlist them. Registrations
// union with embedded manifest roles when a name exists in both registries and
// are concurrency-safe. Empty names or empty role sets are rejected.
func RegisterToolRoles(name string, roles []string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("internal tool name is required")
	}
	if len(name) > 128 || strings.ContainsAny(name, " \t\r\n") {
		return fmt.Errorf("internal tool name %q is invalid", name)
	}
	if len(roles) == 0 {
		return fmt.Errorf("internal tool %q requires at least one role", name)
	}
	set := make(map[string]bool, len(roles))
	for _, role := range roles {
		role = strings.TrimSpace(role)
		if !agents.ValidWorkerRole(role) {
			return fmt.Errorf("internal tool %q has invalid role %q", name, role)
		}
		set[role] = true
	}
	registeredToolRolesMu.Lock()
	existing := registeredToolRoles[name]
	for role := range existing {
		set[role] = true
	}
	registeredToolRoles[name] = set
	registeredToolRolesMu.Unlock()
	return nil
}

func loadBaseToolRoles() (map[string]map[string]bool, error) {
	baseToolRolesOnce.Do(func() {
		roles := map[string]map[string]bool{}
		manifests, err := toolcatalog.Load()
		if err != nil {
			baseToolRolesErr = fmt.Errorf("load tool catalog: %w", err)
			return
		}
		for _, m := range manifests {
			set := map[string]bool{}
			for _, r := range m.AllowedRoles {
				set[r] = true
			}
			roles[m.Name] = set
		}
		for _, name := range []string{
			datatools.ToolName, oasttools.ToolName,
		} {
			if _, ok := roles[name]; !ok {
				roles[name] = map[string]bool{}
			}
		}
		for _, r := range datatools.PayloadLookupRoles() {
			roles[datatools.ToolName][r] = true
		}
		for _, r := range oasttools.Roles() {
			roles[oasttools.ToolName][r] = true
		}
		for name, planned := range plannedToolRoles {
			if _, ok := roles[name]; ok {
				continue
			}
			set := map[string]bool{}
			for _, r := range planned {
				set[r] = true
			}
			roles[name] = set
		}
		baseToolRoles = roles
	})
	return baseToolRoles, baseToolRolesErr
}

func toolRolesFor(name string) (map[string]bool, bool, error) {
	base, err := loadBaseToolRoles()
	if err != nil {
		return nil, false, err
	}
	registeredToolRolesMu.RLock()
	registered, hasRegistered := registeredToolRoles[name]
	registeredCopy := make(map[string]bool, len(registered))
	for role := range registered {
		registeredCopy[role] = true
	}
	registeredToolRolesMu.RUnlock()
	baseSet, inBase := base[name]
	if !inBase && !hasRegistered {
		return nil, false, nil
	}
	if !hasRegistered {
		return baseSet, true, nil
	}
	for role := range baseSet {
		registeredCopy[role] = true
	}
	return registeredCopy, true, nil
}

func toolAllowsRole(name, role string) (bool, error) {
	set, ok, err := toolRolesFor(name)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, fmt.Errorf("unknown tool %q in tool_allowlist", name)
	}
	if !set[role] {
		return false, fmt.Errorf("tool %q does not allow agent role %q", name, role)
	}
	return true, nil
}

// ValidateSpec validates a decoded playbook spec. Errors are bounded, name the
// offending field/key, and never echo secret-like values.
func ValidateSpec(spec PlaybookSpec) error {
	if !playbookNamePattern.MatchString(spec.Name) {
		return fmt.Errorf("playbook name %q must match %s", spec.Name, playbookNamePattern)
	}
	if !playbookVerPattern.MatchString(spec.Version) {
		return fmt.Errorf("playbook version %q must match %s", spec.Version, playbookVerPattern)
	}
	if !validProfiles[spec.Profile] {
		return fmt.Errorf("invalid playbook profile %q; allowed: web|apt|cloud|research", spec.Profile)
	}
	if strings.TrimSpace(spec.Description) == "" {
		return fmt.Errorf("playbook description is required")
	}
	if err := validateText("playbook description", spec.Description, 4096); err != nil {
		return err
	}
	if !validEnvironments[spec.Environment] {
		return fmt.Errorf("invalid playbook environment %q; allowed: lab|production|any", spec.Environment)
	}
	if len(spec.Params) > 50 {
		return fmt.Errorf("playbook params exceed 50 entries")
	}
	if len(spec.Techniques) == 0 {
		return fmt.Errorf("playbook must include at least one technique")
	}
	if len(spec.Techniques) > 50 {
		return fmt.Errorf("playbook techniques exceed 50 entries")
	}
	if len(spec.StopConditions) > 32 {
		return fmt.Errorf("playbook stop_conditions exceed 32 entries")
	}
	if len(spec.Cleanup) > 32 {
		return fmt.Errorf("playbook cleanup exceed 32 entries")
	}
	if err := validateBoundedText("playbook license", spec.License, 256); err != nil {
		return err
	}
	if err := validateBoundedText("playbook license_note", spec.LicenseNote, 1024); err != nil {
		return err
	}

	paramTypes := map[string]string{}
	techniqueIDs := map[string]bool{}
	for i, p := range spec.Params {
		if err := validateParam(i, p); err != nil {
			return err
		}
		if _, dup := paramTypes[p.Name]; dup {
			return fmt.Errorf("params[%d]: duplicate param name %q", i, p.Name)
		}
		paramTypes[p.Name] = p.Type
	}
	for i, sc := range spec.StopConditions {
		if err := requireBoundedText(fmt.Sprintf("stop_conditions[%d]", i), sc, 512); err != nil {
			return err
		}
		if _, err := validateTemplate(fmt.Sprintf("stop_conditions[%d]", i), sc, paramTypes); err != nil {
			return err
		}
	}
	for i, sc := range spec.Cleanup {
		if err := requireBoundedText(fmt.Sprintf("cleanup[%d]", i), sc, 512); err != nil {
			return err
		}
		if _, err := validateTemplate(fmt.Sprintf("cleanup[%d]", i), sc, paramTypes); err != nil {
			return err
		}
	}

	for i := range spec.Techniques {
		if techniqueIDs[spec.Techniques[i].ID] {
			return fmt.Errorf("techniques[%d]: duplicate ATT&CK technique id %q", i, spec.Techniques[i].ID)
		}
		techniqueIDs[spec.Techniques[i].ID] = true
		if err := validateTechnique(i, spec.Techniques, paramTypes); err != nil {
			return err
		}
	}
	return nil
}

func validateParam(i int, p PlaybookParam) error {
	if !paramNamePattern.MatchString(p.Name) {
		return fmt.Errorf("params[%d]: name %q must match %s", i, p.Name, paramNamePattern)
	}
	if !validParamTypes[p.Type] {
		return fmt.Errorf("params[%d] (%s): invalid type %q; allowed: string|ip|credential_ref|cloud_account_id|cloud_credential_ref", i, p.Name, p.Type)
	}
	if isCredentialParam(p) {
		if p.Pattern != "" || len(p.Enum) > 0 {
			return fmt.Errorf("params[%d] (%s): credential params cannot define pattern or enum", i, p.Name)
		}
		return nil
	}
	if isSecretKey(p.Name) {
		return fmt.Errorf("params[%d] (%s): secret/password params are not allowed; reference the vault with a credential_ref param", i, p.Name)
	}
	if p.Pattern != "" {
		if len(p.Pattern) > 256 {
			return fmt.Errorf("params[%d] (%s): pattern exceeds 256 bytes", i, p.Name)
		}
		if _, err := regexp.Compile(p.Pattern); err != nil {
			return fmt.Errorf("params[%d] (%s): invalid pattern: %v", i, p.Name, err)
		}
	}
	if len(p.Enum) > 64 {
		return fmt.Errorf("params[%d] (%s): enum exceeds 64 values", i, p.Name)
	}
	seen := map[string]bool{}
	for _, v := range p.Enum {
		if strings.TrimSpace(v) == "" || len(v) > 128 {
			return fmt.Errorf("params[%d] (%s): enum values must be non-empty and at most 128 bytes", i, p.Name)
		}
		if seen[v] {
			return fmt.Errorf("params[%d] (%s): duplicate enum value %q", i, p.Name, v)
		}
		seen[v] = true
		if p.Pattern != "" {
			re, _ := regexp.Compile(p.Pattern)
			if !re.MatchString(v) {
				return fmt.Errorf("params[%d] (%s): enum value %q does not match pattern", i, p.Name, v)
			}
		}
	}
	return nil
}

func validateTechnique(idx int, techniques []PlaybookTechnique, paramTypes map[string]string) error {
	t := techniques[idx]
	field := fmt.Sprintf("techniques[%d]", idx)
	tech, ok := LookupTechnique(t.ID)
	if !ok {
		return fmt.Errorf("%s: unknown or unverified ATT&CK technique id %q", field, t.ID)
	}
	techField := fmt.Sprintf("%s (%s)", field, t.ID)
	if strings.TrimSpace(t.Tactic) == "" || !strings.Contains(strings.ToLower(t.Tactic), tech.Tactic) {
		return fmt.Errorf("%s: tactic %q does not match verified tactic %q", techField, t.Tactic, tech.Tactic)
	}
	if err := requireBoundedText(techField+" name", t.Name, 512); err != nil {
		return err
	}
	if err := requireBoundedText(techField+" title", t.Title, 2000); err != nil {
		return err
	}
	if err := requireBoundedText(techField+" instructions", t.Instructions, 2000); err != nil {
		return err
	}
	if !agents.ValidWorkerRole(t.NodeRole) {
		return fmt.Errorf("%s: invalid node_role %q", techField, t.NodeRole)
	}
	if !validRisks[t.Risk] {
		return fmt.Errorf("%s: invalid risk %q; allowed: low|medium|high|critical", techField, t.Risk)
	}
	if !validApprovalHints[t.ApprovalHint] {
		return fmt.Errorf("%s: invalid approval_hint %q; allowed: none|step_up", techField, t.ApprovalHint)
	}
	if len(t.ToolAllowlist) == 0 {
		return fmt.Errorf("%s: tool_allowlist must not be empty", techField)
	}
	if len(t.ToolAllowlist) > 16 {
		return fmt.Errorf("%s: tool_allowlist exceeds 16 entries", techField)
	}
	seenTools := map[string]bool{}
	for _, name := range t.ToolAllowlist {
		if strings.TrimSpace(name) != name || name == "" {
			return fmt.Errorf("%s: tool_allowlist contains an empty or whitespace-padded name", techField)
		}
		if seenTools[name] {
			return fmt.Errorf("%s: duplicate tool %q in tool_allowlist", techField, name)
		}
		seenTools[name] = true
		if ok, err := toolAllowsRole(name, t.NodeRole); err != nil {
			return fmt.Errorf("%s: %v", techField, err)
		} else if !ok {
			return fmt.Errorf("%s: tool %q is not allowed", techField, name)
		}
	}
	seenCaps := map[string]bool{}
	for _, cap := range t.RequiresCapabilities {
		if !validCapabilities[cap] {
			return fmt.Errorf("%s: invalid capability %q", techField, cap)
		}
		if seenCaps[cap] {
			return fmt.Errorf("%s: duplicate capability %q", techField, cap)
		}
		seenCaps[cap] = true
	}
	seenCreds := map[string]bool{}
	for _, name := range t.RequiresCredentials {
		pt, ok := paramTypes[name]
		if !ok {
			return fmt.Errorf("%s: requires_credentials references undeclared param %q", techField, name)
		}
		if !isCredentialType(pt) {
			return fmt.Errorf("%s: requires_credentials param %q must be a credential_ref/cloud type", techField, name)
		}
		if seenCreds[name] {
			return fmt.Errorf("%s: duplicate credential param %q", techField, name)
		}
		seenCreds[name] = true
	}
	seenClasses := map[string]bool{}
	for _, class := range t.StepUpClasses {
		if !validStepUpClasses[class] {
			return fmt.Errorf("%s: invalid step_up class %q", techField, class)
		}
		if seenClasses[class] {
			return fmt.Errorf("%s: duplicate step_up class %q", techField, class)
		}
		seenClasses[class] = true
	}
	if len(t.StepUpClasses) > 0 && t.ApprovalHint != "step_up" {
		return fmt.Errorf("%s: step_up_classes requires approval_hint=step_up", techField)
	}

	for i, s := range t.Preconditions {
		f := fmt.Sprintf("%s preconditions[%d]", techField, i)
		if err := requireBoundedText(f, s, 512); err != nil {
			return err
		}
		if _, err := validateTemplate(f, s, paramTypes); err != nil {
			return err
		}
	}
	for i, s := range t.ExpectedEvidence {
		f := fmt.Sprintf("%s expected_evidence[%d]", techField, i)
		if err := requireBoundedText(f, s, 512); err != nil {
			return err
		}
		if _, err := validateTemplate(f, s, paramTypes); err != nil {
			return err
		}
	}
	for i, s := range t.Detection {
		f := fmt.Sprintf("%s detection[%d]", techField, i)
		if err := requireBoundedText(f, s, 512); err != nil {
			return err
		}
		if _, err := validateTemplate(f, s, paramTypes); err != nil {
			return err
		}
	}
	if _, err := validateTemplate(techField+" instructions", t.Instructions, paramTypes); err != nil {
		return err
	}
	if err := requireBoundedText(techField+" verification", t.Verification, 2000); err != nil {
		return err
	}
	if _, err := validateTemplate(techField+" verification", t.Verification, paramTypes); err != nil {
		return err
	}
	if err := validateInputs(techField, t.Inputs, paramTypes); err != nil {
		return err
	}

	seenDeps := map[int]bool{}
	for _, dep := range t.DependsOn {
		if dep < 0 || dep >= idx {
			return fmt.Errorf("%s: depends_on index %d must be in [0,%d)", techField, dep, idx)
		}
		if seenDeps[dep] {
			return fmt.Errorf("%s: duplicate depends_on index %d", techField, dep)
		}
		seenDeps[dep] = true
	}

	persistence := strings.EqualFold(tech.Tactic, "persistence") || seenClasses["persistence"]
	for i, c := range t.Cleanup {
		f := fmt.Sprintf("%s cleanup[%d]", techField, i)
		if !validCleanupKinds[c.Kind] {
			return fmt.Errorf("%s: invalid cleanup kind %q", f, c.Kind)
		}
		if err := requireBoundedText(f+" description", c.Description, 512); err != nil {
			return err
		}
		if _, err := validateTemplate(f+" description", c.Description, paramTypes); err != nil {
			return err
		}
	}
	if persistence && len(t.Cleanup) == 0 {
		return fmt.Errorf("%s: persistence techniques require at least one cleanup entry", techField)
	}
	return nil
}

func validateInputs(field string, inputs map[string]any, paramTypes map[string]string) error {
	if len(inputs) > 32 {
		return fmt.Errorf("%s: inputs exceed 32 keys", field)
	}
	for key, raw := range inputs {
		f := fmt.Sprintf("%s inputs[%s]", field, key)
		if !inputKeyPattern.MatchString(key) {
			return fmt.Errorf("%s: invalid input key; must match %s", f, inputKeyPattern)
		}
		if isCredentialInputKey(key) {
			s, ok := raw.(string)
			if !ok {
				return fmt.Errorf("%s: credential input must be a single {{param}} placeholder string", f)
			}
			names, err := validateTemplate(f, s, paramTypes)
			if err != nil {
				return err
			}
			if len(names) != 1 || strings.TrimSpace(s) != "{{"+names[0]+"}}" {
				return fmt.Errorf("%s: literal credential values are not allowed; use a single {{param}} placeholder", f)
			}
			if !credentialInputTypeOK(key, paramTypes[names[0]]) {
				return fmt.Errorf("%s: placeholder %q has incompatible param type", f, names[0])
			}
			continue
		}
		if isSecretKey(key) {
			return fmt.Errorf("%s: secret/password input keys are not allowed; use credential_ref", f)
		}
		if err := validateInputValue(f, raw, paramTypes, 0); err != nil {
			return err
		}
	}
	return nil
}

func validateInputValue(field string, raw any, paramTypes map[string]string, depth int) error {
	if depth > 1 {
		return fmt.Errorf("%s: nested input arrays exceed depth 1", field)
	}
	switch v := raw.(type) {
	case string:
		if _, err := validateTemplate(field, v, paramTypes); err != nil {
			return err
		}
		if looksLikeSecretValue(v) {
			return fmt.Errorf("%s: literal value looks like a secret; reference the vault with credential_ref", field)
		}
		return nil
	case bool:
		return nil
	case float64:
		if v != v || v > 1e12 || v < -1e12 {
			return fmt.Errorf("%s: numeric input out of bounds", field)
		}
		return nil
	case []any:
		if len(v) > 32 {
			return fmt.Errorf("%s: array exceeds 32 entries", field)
		}
		for i, item := range v {
			if err := validateInputValue(fmt.Sprintf("%s[%d]", field, i), item, paramTypes, depth+1); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("%s: unsupported input value type %T; use strings, numbers, booleans or scalar arrays", field, raw)
	}
}

// ValidateRunParams applies the transport-level bounds the API applies before
// creating a run: known-shape parameter names, scalar string values <=256
// bytes, no control/forbidden characters and no secret-like names or values.
// The supervisor relies on ValidateParams during PrepareRun instead. Spec
// required/type/enum checks still run in ValidateParams during PrepareRun.
func ValidateRunParams(values map[string]string) error {
	if len(values) > 64 {
		return fmt.Errorf("playbook params exceed the 64 entry limit")
	}
	for name, value := range values {
		if !paramNamePattern.MatchString(name) {
			return fmt.Errorf("playbook param name %q is invalid", name)
		}
		if isSecretKey(name) {
			return fmt.Errorf("playbook param %q looks like a secret; store it in the vault and pass a credential reference ID", name)
		}
		if len(value) > 256 {
			return fmt.Errorf("playbook param %q exceeds 256 bytes", name)
		}
		if !utf8.ValidString(value) || strings.TrimSpace(value) != value {
			return fmt.Errorf("playbook param %q has invalid whitespace", name)
		}
		for _, r := range value {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("playbook param %q contains control characters", name)
			}
		}
		if strings.ContainsAny(value, "{};|&$`<>\"'") {
			return fmt.Errorf("playbook param %q contains forbidden characters", name)
		}
		if looksLikeSecretValue(value) {
			return fmt.Errorf("playbook param %q looks like a secret; store it in the vault and pass a credential reference ID", name)
		}
	}
	return nil
}

// ValidateParams validates a caller-supplied strict params map against the spec.
func ValidateParams(spec PlaybookSpec, values map[string]string) error {
	declared := map[string]PlaybookParam{}
	for _, p := range spec.Params {
		declared[p.Name] = p
	}
	for name, value := range values {
		p, ok := declared[name]
		if !ok {
			return fmt.Errorf("unknown playbook param %q", name)
		}
		if err := validateParamValue(p, value); err != nil {
			return err
		}
	}
	for _, p := range spec.Params {
		if !p.Required {
			continue
		}
		v, ok := values[p.Name]
		if !ok || strings.TrimSpace(v) == "" {
			return fmt.Errorf("required playbook param %q is missing", p.Name)
		}
	}
	return nil
}

func validateParamValue(p PlaybookParam, value string) error {
	if value == "" {
		return fmt.Errorf("param %q must not be empty", p.Name)
	}
	if len(value) > 512 {
		return fmt.Errorf("param %q exceeds 512 bytes", p.Name)
	}
	if !utf8.ValidString(value) || strings.TrimSpace(value) != value {
		return fmt.Errorf("param %q has invalid whitespace", p.Name)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("param %q contains control characters", p.Name)
		}
	}
	if strings.ContainsAny(value, "{};|&$`<>\"'") {
		return fmt.Errorf("param %q contains forbidden characters", p.Name)
	}
	if looksLikeSecretValue(value) {
		return fmt.Errorf("param %q looks like a secret; store it in the vault and pass a credential reference ID", p.Name)
	}
	switch p.Type {
	case "string":
		if !safeStringValue.MatchString(value) {
			return fmt.Errorf("param %q contains characters outside the safe scalar set", p.Name)
		}
		if p.Pattern != "" {
			re, err := regexp.Compile(p.Pattern)
			if err != nil {
				return fmt.Errorf("param %q has an invalid pattern", p.Name)
			}
			if !re.MatchString(value) {
				return fmt.Errorf("param %q does not match its pattern", p.Name)
			}
		}
	case "ip":
		if net.ParseIP(value) == nil {
			return fmt.Errorf("param %q must be a valid IP address", p.Name)
		}
	case "credential_ref", "cloud_credential_ref":
		if !credentialRefPattern.MatchString(value) {
			return fmt.Errorf("param %q must be a valid credential reference ID", p.Name)
		}
	case "cloud_account_id":
		if !cloudAccountPattern.MatchString(value) {
			return fmt.Errorf("param %q must be a valid cloud account ID", p.Name)
		}
	default:
		return fmt.Errorf("param %q has unsupported type %q", p.Name, p.Type)
	}
	if len(p.Enum) > 0 {
		found := false
		for _, allowed := range p.Enum {
			if value == allowed {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("param %q is not one of its enum values", p.Name)
		}
	}
	return nil
}

func isCredentialParam(p PlaybookParam) bool {
	return isCredentialType(p.Type) && isCredentialInputKey(p.Name)
}

func isCredentialType(t string) bool {
	switch t {
	case "credential_ref", "cloud_account_id", "cloud_credential_ref":
		return true
	}
	return false
}

func isCredentialInputKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	if k == "cloud_account_id" {
		return true
	}
	return k == "credential_ref" || strings.HasSuffix(k, "_credential_ref")
}

func credentialInputTypeOK(key, typ string) bool {
	switch key {
	case "cloud_account_id":
		return typ == "cloud_account_id"
	case "cloud_credential_ref":
		return typ == "cloud_credential_ref" || typ == "credential_ref"
	default:
		return typ == "credential_ref" || typ == "cloud_credential_ref"
	}
}

func isSecretKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	k = strings.ReplaceAll(k, "-", "_")
	switch k {
	case "secret", "password", "passwd", "pwd", "token", "api_key", "apikey",
		"private_key", "client_secret", "access_token", "refresh_token",
		"secret_key", "aws_secret_access_key":
		return true
	}
	for _, sub := range []string{"password", "passwd", "secret", "token", "api_key", "apikey", "private_key"} {
		if strings.Contains(k, sub) {
			return true
		}
	}
	return false
}

func looksLikeSecretValue(v string) bool {
	s := strings.TrimSpace(v)
	if s == "" {
		return false
	}
	lower := strings.ToLower(s)
	if strings.Contains(lower, "-----begin ") && strings.Contains(lower, "private key") {
		return true
	}
	if secretAssignment.MatchString(s) {
		return true
	}
	if awsAccessKey.MatchString(s) || jwtToken.MatchString(s) {
		return true
	}
	if strings.HasPrefix(s, "sk-") && len(s) >= 24 {
		return true
	}
	for _, prefix := range []string{"ghp_", "gho_", "ghs_", "xoxb-", "xoxp-"} {
		if strings.HasPrefix(s, prefix) && len(s) >= 20 {
			return true
		}
	}
	if hexRun.MatchString(s) {
		return true
	}
	if run := highEntropyRun.FindString(s); run != "" {
		hasDigit, hasUpper, hasLower := false, false, false
		for _, r := range run {
			switch {
			case r >= '0' && r <= '9':
				hasDigit = true
			case r >= 'A' && r <= 'Z':
				hasUpper = true
			case r >= 'a' && r <= 'z':
				hasLower = true
			}
		}
		if hasDigit && hasUpper && hasLower {
			return true
		}
	}
	return false
}

// validateTemplate rejects unknown params, nested/empty placeholders and any
// raw or escaped brace outside a {{param}} placeholder.
func validateTemplate(field, s string, paramTypes map[string]string) ([]string, error) {
	var names []string
	for i := 0; i < len(s); {
		switch s[i] {
		case '{':
			if i+1 >= len(s) || s[i+1] != '{' {
				return nil, fmt.Errorf("%s: single '{' is not allowed; use {{param}}", field)
			}
			close := strings.Index(s[i+2:], "}}")
			if close < 0 {
				return nil, fmt.Errorf("%s: unterminated {{param}} placeholder", field)
			}
			inner := s[i+2 : i+2+close]
			if strings.ContainsAny(inner, "{}") {
				return nil, fmt.Errorf("%s: nested placeholders are not allowed", field)
			}
			if !paramNamePattern.MatchString(inner) {
				return nil, fmt.Errorf("%s: invalid placeholder name %q", field, inner)
			}
			if _, ok := paramTypes[inner]; !ok {
				return nil, fmt.Errorf("%s: placeholder {{%s}} references an undeclared param", field, inner)
			}
			names = append(names, inner)
			i += 2 + close + 2
		case '}':
			return nil, fmt.Errorf("%s: single '}' is not allowed; use {{param}}", field)
		default:
			i++
		}
	}
	return names, nil
}

func renderTemplate(field, s string, values map[string]string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(s); {
		switch s[i] {
		case '{':
			if i+1 >= len(s) || s[i+1] != '{' {
				return "", fmt.Errorf("%s: single '{' is not allowed; use {{param}}", field)
			}
			close := strings.Index(s[i+2:], "}}")
			if close < 0 {
				return "", fmt.Errorf("%s: unterminated {{param}} placeholder", field)
			}
			name := s[i+2 : i+2+close]
			v, ok := values[name]
			if !ok {
				return "", fmt.Errorf("%s: placeholder {{%s}} has no value", field, name)
			}
			b.WriteString(v)
			i += 2 + close + 2
		case '}':
			return "", fmt.Errorf("%s: single '}' is not allowed; use {{param}}", field)
		default:
			b.WriteByte(s[i])
			i++
		}
	}
	return b.String(), nil
}

func requireBoundedText(field, v string, max int) error {
	if strings.TrimSpace(v) == "" {
		return fmt.Errorf("%s is required", field)
	}
	return validateText(field, v, max)
}

func validateBoundedText(field, v string, max int) error {
	if v == "" {
		return nil
	}
	return validateText(field, v, max)
}

func validateText(field, v string, max int) error {
	if !utf8.ValidString(v) {
		return fmt.Errorf("%s is not valid UTF-8", field)
	}
	if len(v) > max {
		return fmt.Errorf("%s exceeds %d bytes", field, max)
	}
	if strings.ContainsRune(v, '\x00') {
		return fmt.Errorf("%s contains NUL", field)
	}
	for _, r := range v {
		if r < 0x20 && r != '\n' && r != '\r' && r != '\t' {
			return fmt.Errorf("%s contains control characters", field)
		}
	}
	return nil
}
