package owasplab

import (
	"fmt"
	"strings"
)

// Query is one read-only query against the embedded OWASP lab map.
type Query struct {
	Mode  string `json:"query"`
	Value string `json:"value,omitempty"`
	JSON  bool   `json:"json,omitempty"`
}

var validQueryModes = map[string]bool{
	"list": true, "category": true, "app": true, "chain": true,
}

// ListSummary is the bounded list-mode response for the agent-facing tool
// (the full map is available through the operator CLI rtlabmap --list --json).
type ListSummary struct {
	Version    string            `json:"version"`
	Generated  string            `json:"generated"`
	Scope      string            `json:"scope"`
	Profile    string            `json:"profile"`
	Apps       []App             `json:"apps"`
	Top10      []CategorySummary `json:"top10"`
	Chains     []ChainSummary    `json:"chains"`
	FullMapCLI string            `json:"full_map_cli"`
}

type CategorySummary struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	LabCount int    `json:"lab_count"`
}

type ChainSummary struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	StepCount int    `json:"step_count"`
}

// QueryMap answers one map query without network or filesystem access. Only
// list, category, app and chain modes are accepted; invalid values fail with
// stable errors.
func QueryMap(q Query) (any, error) {
	mode := strings.ToLower(strings.TrimSpace(q.Mode))
	if !validQueryModes[mode] {
		return nil, fmt.Errorf("owasplab: unknown query mode %q (valid: list, category, app, chain)", q.Mode)
	}
	value := strings.TrimSpace(q.Value)
	switch mode {
	case "list":
		if value != "" {
			return nil, fmt.Errorf("owasplab: list does not take a value")
		}
		m := Get()
		summary := ListSummary{
			Version: m.Version, Generated: m.Generated, Scope: m.Scope, Profile: ProfileName,
			Apps: append([]App(nil), m.Apps...), FullMapCLI: "rtlabmap --list --json",
		}
		for _, c := range m.Top10 {
			summary.Top10 = append(summary.Top10, CategorySummary{ID: c.ID, Name: c.Name, LabCount: len(c.Labs)})
		}
		for _, ch := range m.Chains {
			summary.Chains = append(summary.Chains, ChainSummary{ID: ch.ID, Name: ch.Name, StepCount: len(ch.Steps)})
		}
		return summary, nil
	case "category":
		if value == "" {
			return nil, fmt.Errorf("owasplab: category requires a non-empty value (valid: A01..A10)")
		}
		c, ok := FindCategory(value)
		if !ok {
			return nil, fmt.Errorf("owasplab: unknown category %q (valid: A01..A10)", q.Value)
		}
		return c, nil
	case "app":
		if value == "" {
			return nil, fmt.Errorf("owasplab: app requires a non-empty value (valid: juice-shop, webgoat, wrongsecrets or their lab-* service names)")
		}
		a, ok := FindApp(value)
		if !ok {
			return nil, fmt.Errorf("owasplab: unknown app %q (valid: juice-shop, webgoat, wrongsecrets or their lab-* service names)", q.Value)
		}
		return a, nil
	case "chain":
		if value == "" {
			return nil, fmt.Errorf("owasplab: chain requires a non-empty value (valid: %s)", strings.Join(chainIDs(), ", "))
		}
		ch, ok := FindChain(value)
		if !ok {
			return nil, fmt.Errorf("owasplab: unknown chain %q (valid: %s)", q.Value, strings.Join(chainIDs(), ", "))
		}
		return ch, nil
	default:
		return nil, fmt.Errorf("owasplab: unknown query mode %q", q.Mode)
	}
}

func chainIDs() []string {
	chains := Get().Chains
	ids := make([]string, 0, len(chains))
	for _, ch := range chains {
		ids = append(ids, ch.ID)
	}
	return ids
}

// ToolSpec returns the read-only structural description of the agent-facing
// labmap_query internal tool. It performs no network or file access.
func ToolSpec() map[string]any {
	return map[string]any{
		"name":        "labmap_query",
		"description": "Read-only query over the embedded OWASP Top 10 lab map. Required args: {\"query\":\"list\"}, {\"query\":\"category\",\"value\":\"A01\"}, {\"query\":\"app\",\"value\":\"juice-shop\"}, or {\"query\":\"chain\",\"value\":\"end_to_end_web_validation\"}. Always include the exact key \"query\" (not mode); no network, files, secrets or target data.",
		"read_only":   true,
		"network":     false,
		"schema": map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"required":             []any{"query"},
			"properties": map[string]any{
				"query": map[string]any{"type": "string", "enum": []any{"list", "category", "app", "chain"}},
				"value": map[string]any{"type": "string", "maxLength": 128},
				"json":  map[string]any{"type": "boolean", "description": "Accepted for CLI compatibility; the tool always returns JSON."},
			},
		},
	}
}
