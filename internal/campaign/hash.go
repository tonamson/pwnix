package campaign

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"rtresearch/internal/domain"
	"rtresearch/internal/policy"
	"rtresearch/internal/scope"
)

// CampaignHashDomainSeparator prefixes every canonical campaign hash preimage:
// "rt-campaign-v1\x00" + domainName + "\x00" + canonicalJSON(payload).
const CampaignHashDomainSeparator = "rt-campaign-v1\x00"

// ImpactGoalLadder returns the canonical ten-level impact ladder from the V3
// campaign design (spec §5.2) in ascending order. A fresh slice is returned.
func ImpactGoalLadder() []string {
	out := make([]string, len(impactGoalLadderValues))
	copy(out, impactGoalLadderValues)
	return out
}

var impactGoalLadderValues = []string{
	"info_exposure",
	"auth_or_session_abuse",
	"account_takeover_user",
	"account_takeover_admin",
	"privilege_escalation",
	"rce_code_execution",
	"data_exfil_db_source_env",
	"secret_private_key_flag_exfil",
	"crypto_wallet_compromise_sweep",
	"persistence_control",
}

// ValidImpactGoal reports whether goal is one of the ten canonical impact
// goals.
func ValidImpactGoal(goal string) bool {
	for _, value := range impactGoalLadderValues {
		if goal == value {
			return true
		}
	}
	return false
}

// CanonicalCampaignHash returns "sha256:"+hex(sha256(domainSeparator +
// canonicalJSON(payload))) using policy.CanonicalApprovalJSON for shared
// deterministic JSON canonicalization (sorted keys, no insignificant
// whitespace, no HTML escaping). Empty/whitespace/NUL or padded domain names
// and nil/unmarshalable payloads are rejected.
func CanonicalCampaignHash(domainName string, payload any) (string, error) {
	if domainName == "" || strings.TrimSpace(domainName) != domainName {
		return "", errors.New("canonical campaign hash: domain name is required and must not have surrounding whitespace")
	}
	if strings.ContainsRune(domainName, '\x00') {
		return "", errors.New("canonical campaign hash: domain name must not contain NUL")
	}
	if payload == nil {
		return "", errors.New("canonical campaign hash: payload is required")
	}
	canonical, err := policy.CanonicalApprovalJSON(payload)
	if err != nil {
		return "", fmt.Errorf("canonical campaign hash: canonical JSON: %w", err)
	}
	h := sha256.New()
	_, _ = h.Write([]byte(CampaignHashDomainSeparator))
	_, _ = h.Write([]byte(domainName))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(canonical)
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

type normalizedTarget struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
	Ports string `json:"ports"`
	Notes string `json:"notes"`
}

type normalizedScopeRule struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	Ports string `json:"ports"`
	Note  string `json:"note"`
}

func normalizePortsList(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	seen := map[int]bool{}
	ports := []int{}
	for _, part := range strings.Split(trimmed, ",") {
		token := strings.TrimSpace(part)
		if token == "" {
			return "", fmt.Errorf("invalid ports %q: empty entry", raw)
		}
		n, err := strconv.Atoi(token)
		if err != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("invalid port %q", token)
		}
		if !seen[n] {
			seen[n] = true
			ports = append(ports, n)
		}
	}
	sort.Ints(ports)
	parts := make([]string, len(ports))
	for i, port := range ports {
		parts[i] = strconv.Itoa(port)
	}
	return strings.Join(parts, ","), nil
}

func canonicalURLValue(raw string) (string, error) {
	t, err := scope.ParseTarget(raw)
	if err != nil {
		return "", err
	}
	hostPort := net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	return t.Scheme + "://" + hostPort + t.Path, nil
}

func validateRuleValue(typ domain.ScopeRuleType, value, ports string) (string, error) {
	switch typ {
	case domain.ScopeURL:
		canonical, err := canonicalURLValue(value)
		if err != nil {
			return "", err
		}
		if _, err := scope.Compile([]domain.ScopeRule{{ID: "rule", Type: typ, Value: canonical, Ports: ports}}); err != nil {
			return "", err
		}
		return canonical, nil
	case domain.ScopeDomain:
		canonical := strings.ToLower(strings.TrimRight(value, "."))
		if canonical == "" {
			return "", errors.New("domain value is required")
		}
		if _, err := scope.Compile([]domain.ScopeRule{{ID: "rule", Type: typ, Value: canonical, Ports: ports}}); err != nil {
			return "", err
		}
		return canonical, nil
	case domain.ScopeWildcard:
		canonical := strings.ToLower(strings.TrimSpace(value))
		if _, err := scope.Compile([]domain.ScopeRule{{ID: "rule", Type: typ, Value: canonical, Ports: ports}}); err != nil {
			return "", err
		}
		return canonical, nil
	case domain.ScopeIP:
		ip := net.ParseIP(strings.TrimSpace(value))
		if ip == nil {
			return "", fmt.Errorf("invalid IP %q", value)
		}
		canonical := ip.String()
		if _, err := scope.Compile([]domain.ScopeRule{{ID: "rule", Type: typ, Value: canonical, Ports: ports}}); err != nil {
			return "", err
		}
		return canonical, nil
	case domain.ScopeCIDR:
		_, network, err := net.ParseCIDR(strings.TrimSpace(value))
		if err != nil {
			return "", fmt.Errorf("invalid CIDR %q", value)
		}
		canonical := network.String()
		if _, err := scope.Compile([]domain.ScopeRule{{ID: "rule", Type: typ, Value: canonical, Ports: ports}}); err != nil {
			return "", err
		}
		return canonical, nil
	case domain.ScopePort:
		if ports != "" {
			return "", errors.New("port rule must not set ports")
		}
		n, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("invalid port rule value %q", value)
		}
		canonical := strconv.Itoa(n)
		if _, err := scope.Compile([]domain.ScopeRule{{ID: "rule", Type: typ, Value: canonical}}); err != nil {
			return "", err
		}
		return canonical, nil
	case domain.ScopeExclude:
		trimmed := strings.TrimSpace(value)
		if trimmed == "" {
			return "", errors.New("exclude value is required")
		}
		if _, err := scope.Compile([]domain.ScopeRule{{ID: "rule", Type: typ, Value: trimmed, Ports: ports}}); err != nil {
			return "", err
		}
		return trimmed, nil
	}
	return "", fmt.Errorf("invalid scope rule type %q", typ)
}

func validateNoteText(field, value string, maxLen int) error {
	if len(value) > maxLen {
		return fmt.Errorf("%s exceeds %d bytes", field, maxLen)
	}
	if !utf8.ValidString(value) {
		return fmt.Errorf("%s is not valid UTF-8", field)
	}
	for _, r := range value {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f {
			return fmt.Errorf("%s contains a control character", field)
		}
	}
	return nil
}

func normalizeTargetSpecs(specs []TargetSpec) ([]normalizedTarget, error) {
	byKey := map[string]normalizedTarget{}
	for i, spec := range specs {
		kind := strings.ToLower(strings.TrimSpace(spec.Kind))
		if kind == "" {
			return nil, fmt.Errorf("targets[%d]: kind is required", i)
		}
		value := strings.TrimSpace(spec.Value)
		if value == "" {
			return nil, fmt.Errorf("targets[%d]: value is required", i)
		}
		ports, err := normalizePortsList(spec.Ports)
		if err != nil {
			return nil, fmt.Errorf("targets[%d]: %w", i, err)
		}
		notes := strings.TrimSpace(spec.Notes)
		if err := validateNoteText(fmt.Sprintf("targets[%d].notes", i), notes, 2048); err != nil {
			return nil, err
		}
		var normalizedValue string
		switch kind {
		case "url":
			normalizedValue, err = canonicalURLValue(value)
			if err != nil {
				return nil, fmt.Errorf("targets[%d]: invalid url: %w", i, err)
			}
			if _, err := scope.Compile([]domain.ScopeRule{{ID: "target", Type: domain.ScopeURL, Value: normalizedValue, Ports: ports}}); err != nil {
				return nil, fmt.Errorf("targets[%d]: %w", i, err)
			}
		case "domain", "wildcard", "ip", "cidr":
			normalizedValue, err = validateRuleValue(domain.ScopeRuleType(kind), value, ports)
			if err != nil {
				return nil, fmt.Errorf("targets[%d]: %w", i, err)
			}
		default:
			return nil, fmt.Errorf("targets[%d]: unsupported kind %q", i, spec.Kind)
		}
		item := normalizedTarget{Kind: kind, Value: normalizedValue, Ports: ports, Notes: notes}
		key := item.Kind + "\x00" + item.Value + "\x00" + item.Ports + "\x00" + item.Notes
		byKey[key] = item
	}
	out := make([]normalizedTarget, 0, len(byKey))
	for _, item := range byKey {
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		if out[i].Value != out[j].Value {
			return out[i].Value < out[j].Value
		}
		if out[i].Ports != out[j].Ports {
			return out[i].Ports < out[j].Ports
		}
		return out[i].Notes < out[j].Notes
	})
	return out, nil
}

func normalizeScopeRuleSpecs(specs []ScopeRuleSpec) ([]normalizedScopeRule, error) {
	byKey := map[string]normalizedScopeRule{}
	for i, spec := range specs {
		typ := domain.ScopeRuleType(strings.ToLower(strings.TrimSpace(spec.Type)))
		if !typ.Valid() {
			return nil, fmt.Errorf("scope_rules[%d]: invalid type %q", i, spec.Type)
		}
		ports, err := normalizePortsList(spec.Ports)
		if err != nil {
			return nil, fmt.Errorf("scope_rules[%d]: %w", i, err)
		}
		value := strings.TrimSpace(spec.Value)
		if value == "" {
			return nil, fmt.Errorf("scope_rules[%d]: value is required", i)
		}
		value, err = validateRuleValue(typ, value, ports)
		if err != nil {
			return nil, fmt.Errorf("scope_rules[%d]: %w", i, err)
		}
		note := strings.TrimSpace(spec.Note)
		if err := validateNoteText(fmt.Sprintf("scope_rules[%d].note", i), note, 2048); err != nil {
			return nil, err
		}
		item := normalizedScopeRule{Type: string(typ), Value: value, Ports: ports, Note: note}
		key := item.Type + "\x00" + item.Value + "\x00" + item.Ports + "\x00" + item.Note
		byKey[key] = item
	}
	out := make([]normalizedScopeRule, 0, len(byKey))
	for _, item := range byKey {
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		if out[i].Value != out[j].Value {
			return out[i].Value < out[j].Value
		}
		if out[i].Ports != out[j].Ports {
			return out[i].Ports < out[j].Ports
		}
		return out[i].Note < out[j].Note
	})
	return out, nil
}

func deriveScopeRulesFromTargets(targets []normalizedTarget) ([]normalizedScopeRule, error) {
	if len(targets) == 0 {
		return []normalizedScopeRule{}, nil
	}
	specs := make([]ScopeRuleSpec, 0, len(targets))
	for _, target := range targets {
		specs = append(specs, ScopeRuleSpec{
			Type: target.Kind, Value: target.Value, Ports: target.Ports, Note: target.Notes,
		})
	}
	return normalizeScopeRuleSpecs(specs)
}

func sortAndDedupeTargets(targets []normalizedTarget) []normalizedTarget {
	byKey := map[string]normalizedTarget{}
	for _, target := range targets {
		key := target.Kind + "\x00" + target.Value + "\x00" + target.Ports + "\x00" + target.Notes
		byKey[key] = target
	}
	out := make([]normalizedTarget, 0, len(byKey))
	for _, target := range byKey {
		out = append(out, target)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		if out[i].Value != out[j].Value {
			return out[i].Value < out[j].Value
		}
		if out[i].Ports != out[j].Ports {
			return out[i].Ports < out[j].Ports
		}
		return out[i].Notes < out[j].Notes
	})
	return out
}

func sortAndDedupeRules(rules []normalizedScopeRule) []normalizedScopeRule {
	byKey := map[string]normalizedScopeRule{}
	for _, rule := range rules {
		key := rule.Type + "\x00" + rule.Value + "\x00" + rule.Ports + "\x00" + rule.Note
		byKey[key] = rule
	}
	out := make([]normalizedScopeRule, 0, len(byKey))
	for _, rule := range byKey {
		out = append(out, rule)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		if out[i].Value != out[j].Value {
			return out[i].Value < out[j].Value
		}
		if out[i].Ports != out[j].Ports {
			return out[i].Ports < out[j].Ports
		}
		return out[i].Note < out[j].Note
	})
	return out
}

type targetSnapshotDoc struct {
	Targets []normalizedTarget    `json:"targets"`
	Scope   []normalizedScopeRule `json:"scope"`
}

func targetSnapshotHashNormalized(targets []normalizedTarget, rules []normalizedScopeRule) (string, error) {
	doc := targetSnapshotDoc{
		Targets: sortAndDedupeTargets(targets),
		Scope:   sortAndDedupeRules(rules),
	}
	if doc.Targets == nil {
		doc.Targets = []normalizedTarget{}
	}
	if doc.Scope == nil {
		doc.Scope = []normalizedScopeRule{}
	}
	return CanonicalCampaignHash("target_snapshot", doc)
}

// TargetSnapshotHash validates/sorts/normalizes targets and scope rules and
// returns their canonical snapshot hash.
func TargetSnapshotHash(targets []TargetSpec, rules []ScopeRuleSpec) (string, error) {
	normalizedTargets, err := normalizeTargetSpecs(targets)
	if err != nil {
		return "", err
	}
	normalizedRules, err := normalizeScopeRuleSpecs(rules)
	if err != nil {
		return "", err
	}
	return targetSnapshotHashNormalized(normalizedTargets, normalizedRules)
}

func canonicalCampaignObject(field string, raw json.RawMessage, requireNonEmpty bool) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "", fmt.Errorf("%s is required", field)
	}
	if len(trimmed) > 64*1024 {
		return "", fmt.Errorf("%s exceeds 65536 bytes", field)
	}
	if trimmed[0] != '{' {
		return "", fmt.Errorf("%s must be a JSON object", field)
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return "", fmt.Errorf("%s is not valid JSON: %w", field, err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("unexpected trailing JSON content")
		}
		return "", fmt.Errorf("%s is not valid JSON: %w", field, err)
	}
	if requireNonEmpty && len(obj) == 0 {
		return "", fmt.Errorf("%s must not be empty", field)
	}
	canonical, err := policy.CanonicalApprovalJSON(json.RawMessage(trimmed))
	if err != nil {
		return "", fmt.Errorf("%s: %w", field, err)
	}
	return string(canonical), nil
}

// BriefContentHash computes the canonical content hash of a brief JSON object.
func BriefContentHash(raw json.RawMessage) (string, error) {
	canonical, err := canonicalCampaignObject("brief_json", raw, true)
	if err != nil {
		return "", err
	}
	return CanonicalCampaignHash("brief", json.RawMessage(canonical))
}

// PlanContentHash computes the canonical content hash of a plan JSON object.
func PlanContentHash(raw json.RawMessage) (string, error) {
	canonical, err := canonicalCampaignObject("plan_json", raw, true)
	if err != nil {
		return "", err
	}
	return CanonicalCampaignHash("plan", json.RawMessage(canonical))
}

type briefDocument struct {
	Name        string                `json:"name"`
	Objective   string                `json:"objective"`
	Targets     []normalizedTarget    `json:"targets"`
	Scope       []normalizedScopeRule `json:"scope"`
	ImpactGoals []string              `json:"impact_goals"`
	LabSpec     json.RawMessage       `json:"lab_spec"`
	Constraints json.RawMessage       `json:"constraints"`
}
