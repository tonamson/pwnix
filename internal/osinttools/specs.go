// Package osinttools implements the control-plane osint_lookup internal tool:
// strict schema validation with canonical JSON, policy metadata (passive-source
// token/risk/approval), engagement-scope sanitization, and the execution
// service that calls the encrypted OSINT provider framework with audit events.
package osinttools

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/policy"
	"pwnix/internal/scope"
)

// ToolName is the canonical internal tool name.
const ToolName = "osint_lookup"

// SchemaJSON is the strict input schema for osint_lookup.
const SchemaJSON = `{"type":"object","additionalProperties":false,"properties":{"provider":{"type":"string","enum":["crtsh","urlscan","shodan","censys","securitytrails"]},"domain":{"type":"string","minLength":1,"maxLength":253},"limit":{"type":"integer","minimum":1,"maximum":100,"default":25}},"required":["provider","domain"]}`

const (
	defaultLimit = 25
	minLimit     = 1
	maxLimit     = 100
)

var validProviders = map[string]bool{
	"crtsh":          true,
	"urlscan":        true,
	"shodan":         true,
	"censys":         true,
	"securitytrails": true,
}

type osintArgs struct {
	Provider string `json:"provider"`
	Domain   string `json:"domain"`
	Limit    int    `json:"limit"`
}

type osintRawArgs struct {
	Provider string `json:"provider"`
	Domain   string `json:"domain"`
	Limit    *int   `json:"limit"`
}

func decodeStrict(raw json.RawMessage) (osintArgs, error) {
	var rawArgs osintRawArgs
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rawArgs); err != nil {
		return osintArgs{}, fmt.Errorf("osint_lookup args: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return osintArgs{}, errors.New("osint_lookup args: unexpected trailing content")
	}
	limit := defaultLimit
	if rawArgs.Limit != nil {
		limit = *rawArgs.Limit
	}
	return osintArgs{Provider: rawArgs.Provider, Domain: rawArgs.Domain, Limit: limit}, nil
}

// canonicalArgsJSON returns deterministic JSON with sorted keys
// (provider/domain/limit) for hashing and approval.
func canonicalArgsJSON(provider, domainName string, limit int) (json.RawMessage, error) {
	encoded, err := json.Marshal(map[string]any{
		"provider": provider,
		"domain":   domainName,
		"limit":    limit,
	})
	if err != nil {
		return nil, fmt.Errorf("osint_lookup args: encode: %w", err)
	}
	return json.RawMessage(encoded), nil
}

// ValidateArgs strictly validates raw osint_lookup arguments against the
// schema, normalizes the domain via intel.ValidateOSINTDomain, applies the
// default limit and returns deterministic canonical JSON (sorted keys).
func ValidateArgs(raw json.RawMessage) (json.RawMessage, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("osint_lookup args: required")
	}
	args, err := decodeStrict(raw)
	if err != nil {
		return nil, err
	}
	provider := strings.TrimSpace(args.Provider)
	if !validProviders[provider] {
		return nil, errors.New("osint_lookup args: provider must be one of crtsh, urlscan, shodan, censys, securitytrails")
	}
	domainName, err := intel.ValidateOSINTDomain(args.Domain)
	if err != nil {
		return nil, fmt.Errorf("osint_lookup args: invalid domain: %w", err)
	}
	limit := args.Limit
	if limit < minLimit || limit > maxLimit {
		return nil, fmt.Errorf("osint_lookup args: limit must be between %d and %d", minLimit, maxLimit)
	}
	return canonicalArgsJSON(provider, domainName, limit)
}

// PolicyMeta returns the policy metadata for osint_lookup. It never fails for
// empty/missing/unparseable args or an unrecognized provider: those return the
// conservative default (pack recon-ext, passive, medium risk, research network,
// approval class recon, requires_approval=true, no passive source) so catalog
// listing and matrix building stay deterministic. Known providers return the
// provider-specific passive source token and risk/approval:
//   - crtsh/urlscan: low risk, requires_approval=false
//   - shodan/censys/securitytrails: medium risk, requires_approval=true
func PolicyMeta(validatedArgs json.RawMessage) (policy.ToolMeta, error) {
	meta := policy.ToolMeta{
		Name:             ToolName,
		Pack:             policy.PackReconExt,
		Class:            policy.ClassPassive,
		Risk:             "medium",
		NetworkMode:      "research",
		ApprovalClass:    "recon",
		ActionKey:        "_default",
		RequiresApproval: true,
	}
	var parsed struct {
		Provider string `json:"provider"`
	}
	if len(bytes.TrimSpace(validatedArgs)) > 0 {
		_ = json.Unmarshal(validatedArgs, &parsed)
	}
	provider := strings.ToLower(strings.TrimSpace(parsed.Provider))
	switch provider {
	case "crtsh", "urlscan":
		meta.Risk = "low"
		meta.PassiveSource = "osint:" + provider
		meta.RequiresApproval = false
	case "shodan", "censys", "securitytrails":
		meta.Risk = "medium"
		meta.PassiveSource = "osint:" + provider
		meta.RequiresApproval = true
	}
	return meta, nil
}

// Sanitize enforces engagement scope for the lookup domain: the domain must
// match the compiled engagement scope matcher (exclude rules win; empty scope
// fails closed). It re-validates the domain and returns canonical args.
func Sanitize(canonical json.RawMessage, eng domain.Engagement, scopeRules []domain.ScopeRule, redactor intel.Redactor) (json.RawMessage, error) {
	args, err := decodeStrict(canonical)
	if err != nil {
		return nil, err
	}
	if !validProviders[strings.TrimSpace(args.Provider)] {
		return nil, errors.New("osint_lookup: provider is not recognized")
	}
	domainName, err := intel.ValidateOSINTDomain(args.Domain)
	if err != nil {
		return nil, fmt.Errorf("osint_lookup: invalid domain: %w", err)
	}
	limit := args.Limit
	if limit < minLimit || limit > maxLimit {
		return nil, fmt.Errorf("osint_lookup: limit must be between %d and %d", minLimit, maxLimit)
	}
	matcher, err := scope.Compile(scopeRules)
	if err != nil {
		return nil, fmt.Errorf("osint_lookup: compile scope: %w", err)
	}
	if matcher == nil {
		return nil, errors.New("scope denied: empty scope")
	}
	match := matcher.CheckHostAnyPort(domainName)
	if !match.Allowed {
		reason := strings.TrimSpace(match.Reason)
		if reason == "" {
			reason = "domain is not allowed by scope"
		}
		return nil, fmt.Errorf("scope denied: %s", reason)
	}
	_ = eng
	_ = redactor
	return canonicalArgsJSON(strings.TrimSpace(args.Provider), domainName, limit)
}
