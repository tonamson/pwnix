package argvgate

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
)

// PipelinePair explicitly allowlists one producer -> consumer stdout pipe.
type PipelinePair struct {
	Producer string
	Consumer string
}

// Registry is a closed, immutable command rule registry. Pipelines are denied
// unless an explicit pair is registered and both rules opt in.
type Registry struct {
	rules     map[string]Rule
	order     []string
	pipelines map[string]map[string]bool
}

var ruleNamePattern = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)
var parserNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

var deniedRuleNames = map[string]bool{
	"bash": true, "sh": true, "dash": true, "zsh": true, "ksh": true, "csh": true,
	"tcsh": true, "fish": true, "ash": true, "busybox": true,
	"python": true, "python2": true, "python3": true, "perl": true, "ruby": true,
	"php": true, "node": true, "nodejs": true, "lua": true, "awk": true, "gawk": true,
	"mawk": true, "sed": true,
	"env": true, "xargs": true, "find": true, "sudo": true, "doas": true, "su": true,
	"tee": true, "dd": true, "mount": true, "umount": true, "chmod": true, "chown": true,
	"chgrp": true, "rm": true, "rmdir": true, "mv": true, "cp": true, "ln": true,
	"nc": true, "ncat": true, "netcat": true, "socat": true, "ssh": true, "scp": true,
	"sftp": true, "rsync": true, "git": true, "make": true,
	"eval": true, "exec": true, "source": true, "command": true, "builtin": true,
	"cd": true, "export": true, "unset": true, "set": true, "shopt": true, "trap": true,
	"umask": true, "alias": true, "declare": true, "typeset": true, "read": true,
	"printf": true, "echo": true, "cat": true, "head": true, "tail": true, "grep": true,
	"cut": true, "tr": true, "sort": true, "uniq": true, "wc": true, "tar": true,
	"gzip": true, "gunzip": true, "unzip": true, "zip": true, "kill": true, "pkill": true,
	"killall": true, "ps": true, "top": true, "systemctl": true, "service": true,
	"crontab": true, "at": true, "batch": true, "nohup": true, "screen": true, "tmux": true,
}

func validRuleNetworkMode(mode string) bool {
	switch mode {
	case NetworkNone, NetworkOffline, NetworkProxy, NetworkGateway:
		return true
	}
	return false
}

func validRiskClass(risk string) bool {
	switch RiskClass(risk) {
	case RiskLow, RiskMedium, RiskHigh, RiskCritical:
		return true
	}
	return false
}

func validateRulePaths(name string, paths []string) error {
	if len(paths) == 0 {
		return errors.New("paths is required")
	}
	seen := map[string]bool{}
	for _, p := range paths {
		if p == "" || strings.TrimSpace(p) != p || strings.ContainsAny(p, " \t\r\n\x00") {
			return errors.New("path is invalid")
		}
		if !strings.HasPrefix(p, "/") || path.Clean(p) != p || strings.Contains(p, "..") {
			return errors.New("path must be a clean absolute path")
		}
		if !(strings.HasPrefix(p, "/usr/bin/") || strings.HasPrefix(p, "/bin/") || strings.HasPrefix(p, "/usr/local/bin/")) {
			return errors.New("path must be under a fixed executable directory")
		}
		if path.Base(p) != name {
			return errors.New("path basename must match rule name")
		}
		if strings.ContainsAny(path.Base(p), "*?[]") {
			return errors.New("path must not contain wildcards")
		}
		if seen[p] {
			return errors.New("duplicate path")
		}
		seen[p] = true
	}
	return nil
}

func validateRule(rule Rule) error {
	if rule.Name == "" || !ruleNamePattern.MatchString(rule.Name) {
		return errors.New("name must be a lowercase canonical executable basename")
	}
	if deniedRuleNames[rule.Name] || shellKeywords[rule.Name] {
		return fmt.Errorf("command %q is denied by the shared deny list", rule.Name)
	}
	if err := validateRulePaths(rule.Name, rule.Paths); err != nil {
		return err
	}
	if !validRuleNetworkMode(rule.NetworkMode) {
		return fmt.Errorf("unknown network mode %q", rule.NetworkMode)
	}
	if rule.NetworkMode == NetworkProxy || rule.NetworkMode == NetworkGateway {
		if rule.ExtractTargets == nil {
			return errors.New("network mode requires an explicit target extractor")
		}
	}
	if rule.Validate == nil {
		return errors.New("validator is required")
	}
	if rule.RedirectAllowed == nil {
		return errors.New("redirect policy is required")
	}
	if rule.MaxArgs <= 0 || rule.MaxArgs > 128 {
		return errors.New("max_args must be between 1 and 128")
	}
	if !validRiskClass(rule.Risk) {
		return fmt.Errorf("unknown risk %q", rule.Risk)
	}
	if rule.ApprovalClass == "" || !policy.ValidApprovalClass(rule.ApprovalClass) {
		return fmt.Errorf("unknown approval class %q", rule.ApprovalClass)
	}
	if (rule.Risk == string(RiskHigh) || rule.Risk == string(RiskCritical) || policy.IsDangerousApprovalClass(rule.ApprovalClass)) && !rule.RequiresApproval {
		return errors.New("high/critical/dangerous rules must require approval")
	}
	if rule.Risk == string(RiskCritical) && rule.ApprovalClass == "" {
		return errors.New("critical risk requires an approval class")
	}
	if rule.OutputParser == "" || !parserNamePattern.MatchString(rule.OutputParser) {
		return fmt.Errorf("invalid output parser %q", rule.OutputParser)
	}
	if rule.LabProfile != "" && !domain.ValidLabProfile(rule.LabProfile) {
		return fmt.Errorf("unknown lab profile %q", rule.LabProfile)
	}
	if rule.LabOnly && rule.LabProfile == "" {
		return errors.New("lab_only requires lab_profile")
	}
	return nil
}

// NewRegistry validates and builds a closed registry with no pipeline pairs.
func NewRegistry(rules ...Rule) (*Registry, error) {
	return NewRegistryWithPipelines(nil, rules...)
}

// NewRegistryWithPipelines validates and builds a closed registry with an
// explicit pipeline pair allowlist. Both rules must opt in and be registered.
func NewRegistryWithPipelines(pairs []PipelinePair, rules ...Rule) (*Registry, error) {
	if len(rules) == 0 {
		return nil, errors.New("argvgate: registry requires at least one rule")
	}
	reg := &Registry{
		rules:     make(map[string]Rule, len(rules)),
		order:     make([]string, 0, len(rules)),
		pipelines: map[string]map[string]bool{},
	}
	for _, rule := range rules {
		if err := validateRule(rule); err != nil {
			name := rule.Name
			if name == "" {
				name = "<empty>"
			}
			return nil, fmt.Errorf("argvgate: invalid rule %q: %w", name, err)
		}
		if _, exists := reg.rules[rule.Name]; exists {
			return nil, fmt.Errorf("argvgate: duplicate rule %q", rule.Name)
		}
		reg.rules[rule.Name] = copyRule(rule)
		reg.order = append(reg.order, rule.Name)
	}
	sort.Strings(reg.order)
	for _, pair := range pairs {
		if pair.Producer == "" || pair.Consumer == "" {
			return nil, errors.New("argvgate: pipeline pair requires producer and consumer")
		}
		if pair.Producer == pair.Consumer {
			return nil, errors.New("argvgate: self pipeline pair is not allowed")
		}
		producer, ok := reg.rules[pair.Producer]
		if !ok {
			return nil, fmt.Errorf("argvgate: pipeline producer %q is not registered", pair.Producer)
		}
		consumer, ok := reg.rules[pair.Consumer]
		if !ok {
			return nil, fmt.Errorf("argvgate: pipeline consumer %q is not registered", pair.Consumer)
		}
		if !producer.AllowPipelineOut {
			return nil, fmt.Errorf("argvgate: pipeline producer %q does not allow pipeline output", pair.Producer)
		}
		if !consumer.AllowPipelineIn {
			return nil, fmt.Errorf("argvgate: pipeline consumer %q does not allow pipeline input", pair.Consumer)
		}
		if reg.pipelines[pair.Producer] == nil {
			reg.pipelines[pair.Producer] = map[string]bool{}
		}
		if reg.pipelines[pair.Producer][pair.Consumer] {
			return nil, fmt.Errorf("argvgate: duplicate pipeline pair %s|%s", pair.Producer, pair.Consumer)
		}
		reg.pipelines[pair.Producer][pair.Consumer] = true
	}
	return reg, nil
}

// Lookup returns a defensive copy of the named rule.
func (r *Registry) Lookup(name string) (Rule, bool) {
	if r == nil {
		return Rule{}, false
	}
	rule, ok := r.rules[name]
	if !ok {
		return Rule{}, false
	}
	return copyRule(rule), true
}

// Names returns the sorted rule names.
func (r *Registry) Names() []string {
	if r == nil {
		return nil
	}
	out := make([]string, len(r.order))
	copy(out, r.order)
	return out
}

// AllowPipeline reports whether an explicit producer -> consumer pipe pair is
// registered and allowed.
func (r *Registry) AllowPipeline(producer, consumer string) bool {
	if r == nil || r.pipelines == nil {
		return false
	}
	return r.pipelines[producer][consumer]
}

// Stable compiled built-in rule-pack names. These are exact built-in rule
// identifiers (also the canonical executable basenames), never arbitrary
// command strings. Operator configuration may only select from this compiled
// table; it can never add validators, command strings, argv data, catch-all
// rules, or a regex DSL.
const (
	RuleNameCurl    = "curl"
	RuleNameOpenssl = "openssl"
)

type builtinRuleStatus int

const (
	builtinRuleEnabled builtinRuleStatus = iota
	builtinRuleDisabled
)

// builtinRuleEntry is one compiled rule-pack entry. build must reference a Go
// constructor whose validator, target extractor, flag allowlist, path bounds,
// risk/approval class, and redirect policy are all compiled code.
type builtinRuleEntry struct {
	name           string
	status         builtinRuleStatus
	defaultEnabled bool
	build          func() Rule
}

// compiledBuiltinRulePack is the immutable Go-coded built-in rule pack. Only
// operator-approved rules may be listed here with status builtinRuleEnabled;
// adding a command requires explicit operator approval recorded in the P2
// plan/ledger and dedicated bypass tests. Do not add placeholder entries.
var compiledBuiltinRulePack = [...]builtinRuleEntry{
	{name: RuleNameCurl, status: builtinRuleEnabled, defaultEnabled: true, build: newCurlRule},
	{name: RuleNameOpenssl, status: builtinRuleEnabled, defaultEnabled: true, build: newOpensslRule},
}

func builtinRuleNamesFromPack(pack []builtinRuleEntry) []string {
	names := make([]string, 0, len(pack))
	for _, entry := range pack {
		names = append(names, entry.name)
	}
	sort.Strings(names)
	return names
}

func defaultEnabledRuleNamesFromPack(pack []builtinRuleEntry) []string {
	names := make([]string, 0, len(pack))
	for _, entry := range pack {
		if entry.status == builtinRuleEnabled && entry.defaultEnabled {
			names = append(names, entry.name)
		}
	}
	sort.Strings(names)
	return names
}

// BuiltinRuleNames returns all compiled built-in rule-pack names. The result
// is a defensive copy.
func BuiltinRuleNames() []string {
	return builtinRuleNamesFromPack(compiledBuiltinRulePack[:])
}

// DefaultEnabledRuleNames returns the compiled built-in rules enabled when no
// operator selection is configured: curl and openssl only.
func DefaultEnabledRuleNames() []string {
	return defaultEnabledRuleNamesFromPack(compiledBuiltinRulePack[:])
}

func newRegistryFromBuiltinPack(pack []builtinRuleEntry, enabled []string) (*Registry, error) {
	entriesByName := make(map[string]builtinRuleEntry, len(pack))
	for _, entry := range pack {
		if entry.name == "" || entry.build == nil {
			return nil, errors.New("argvgate: invalid compiled built-in rule entry")
		}
		if entry.status != builtinRuleEnabled && entry.status != builtinRuleDisabled {
			return nil, errors.New("argvgate: invalid compiled built-in rule status")
		}
		if _, dup := entriesByName[entry.name]; dup {
			return nil, errors.New("argvgate: duplicate compiled built-in rule entry")
		}
		entriesByName[entry.name] = entry
	}
	if len(enabled) == 0 {
		enabled = defaultEnabledRuleNamesFromPack(pack)
		if len(enabled) == 0 {
			return nil, errors.New("argvgate: no default-enabled built-in rules")
		}
	}
	seen := make(map[string]bool, len(enabled))
	rules := make([]Rule, 0, len(enabled))
	for _, name := range enabled {
		if name == "" || strings.TrimSpace(name) != name || strings.ContainsAny(name, " \t\r\n\x00") {
			return nil, errors.New("argvgate: enabled rule name is malformed")
		}
		if seen[name] {
			return nil, errors.New("argvgate: duplicate enabled rule name")
		}
		seen[name] = true
		entry, ok := entriesByName[name]
		if !ok {
			return nil, errors.New("argvgate: unknown enabled rule name")
		}
		if entry.status != builtinRuleEnabled {
			return nil, errors.New("argvgate: disabled built-in rule cannot be enabled")
		}
		rule := entry.build()
		if rule.Name != name {
			return nil, errors.New("argvgate: built-in rule constructor name mismatch")
		}
		rules = append(rules, rule)
	}
	return NewRegistry(rules...)
}

// NewRegistryFromEnabledRules builds a registry from validated compiled
// built-in rule names. Empty/nil selection uses the compiled default allowlist
// (curl + openssl). Unknown, disabled, duplicate, malformed, or command-string
// entries fail closed; configuration can never supply validators or rules.
func NewRegistryFromEnabledRules(enabled []string) (*Registry, error) {
	return newRegistryFromBuiltinPack(compiledBuiltinRulePack[:], enabled)
}

// ParseEnabledRuleNames parses a strict comma-separated operator selection of
// compiled built-in rule names. Empty input means the default allowlist; any
// empty/whitespace entry, malformed name, unknown/disabled built-in name, or
// duplicate fails closed. Rejected values are never echoed in errors.
func ParseEnabledRuleNames(raw string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}
	for _, r := range raw {
		if r == 0 || r == 0x7f || (r < 0x20 && r != '\t') {
			return nil, errors.New("built-in rule list contains invalid control characters")
		}
	}
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("built-in rule list must not be empty or whitespace")
	}
	parts := strings.Split(raw, ",")
	seen := make(map[string]bool, len(parts))
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		name := strings.TrimSpace(part)
		if name == "" {
			return nil, errors.New("built-in rule list contains an empty entry")
		}
		if !ruleNamePattern.MatchString(name) {
			return nil, errors.New("built-in rule list contains a malformed name")
		}
		if seen[name] {
			return nil, errors.New("built-in rule list contains a duplicate name")
		}
		seen[name] = true
		allowed := false
		for _, entry := range compiledBuiltinRulePack {
			if entry.name == name && entry.status == builtinRuleEnabled {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil, errors.New("built-in rule list contains an unknown or disabled rule name")
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}

// DefaultRegistry returns the approved conservative initial allowlist: strict
// curl (GET/HEAD read-only) and openssl (x509/s_client subset) only. There is
// no catch-all rule and no pipeline pair.
func DefaultRegistry() (*Registry, error) {
	return newRegistryFromBuiltinPack(compiledBuiltinRulePack[:], nil)
}
