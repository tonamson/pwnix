package engine

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"

	"rtresearch/internal/attackkb"
)

const (
	// attackIdeasDigestLimit bounds the planner pre-fetch to the five most
	// applicable ideas.
	attackIdeasDigestLimit = 5
	// attackIdeasDigestMaxBytes bounds the compact digest embedded in the
	// planner prompt. Search output itself is already capped at 64 KiB.
	attackIdeasDigestMaxBytes = 8 * 1024
	// attackIdeasDigestQueryMaxRunes matches the tool schema query maxLength.
	attackIdeasDigestQueryMaxRunes = 512
)

type attackIdeasDigestItem struct {
	ID            string                   `json:"id"`
	DocID         string                   `json:"doc_id,omitempty"`
	CVEIDs        []string                 `json:"cve_ids,omitempty"`
	Title         string                   `json:"title"`
	VulnClass     string                   `json:"vuln_class,omitempty"`
	CWE           []string                 `json:"cwe,omitempty"`
	Tools         []string                 `json:"tools,omitempty"`
	Confidence    float64                  `json:"confidence,omitempty"`
	Applicability string                   `json:"applicability,omitempty"`
	Hypothesis    string                   `json:"hypothesis,omitempty"`
	Probes        []attackIdeasDigestProbe `json:"probes,omitempty"`
}

type attackIdeasDigestProbe struct {
	Tool   string `json:"tool,omitempty"`
	Intent string `json:"intent,omitempty"`
}

type attackIdeasDigestPayload struct {
	Source        string                  `json:"source"`
	SchemaVersion string                  `json:"schema_version,omitempty"`
	Untrusted     bool                    `json:"untrusted"`
	Count         int                     `json:"count"`
	Items         []attackIdeasDigestItem `json:"items"`
	Truncated     bool                    `json:"truncated,omitempty"`
}

// attackIdeasDigest performs the planner's bounded knowledge_attack_search
// pre-fetch and returns a compact, untrusted digest for PlannerRequest.
// Empty/unavailable corpus and tool errors are non-fatal: planning continues
// without a digest. It never uses approvals, the sandbox or the network.
func (e *Engine) attackIdeasDigest(ctx context.Context, goal, engagementSummary string) string {
	if e == nil || e.AttackKB == nil {
		return ""
	}
	query := strings.TrimSpace(strings.Join([]string{
		strings.TrimSpace(goal),
		strings.TrimSpace(engagementSummary),
	}, "\n"))
	if query == "" {
		return ""
	}
	query = truncateRunes(query, attackIdeasDigestQueryMaxRunes)
	rawArgs, err := json.Marshal(map[string]any{
		"query": query,
		"limit": attackIdeasDigestLimit,
	})
	if err != nil {
		slog.Default().Warn("engine: encode attack ideas digest request", "error", err)
		return ""
	}
	canonical, err := attackkb.ValidateArgs(attackkb.ToolKnowledgeAttackSearch, rawArgs)
	if err != nil {
		slog.Default().Warn("engine: invalid attack ideas digest request", "error", err)
		return ""
	}
	res, err := e.AttackKB.Execute(ctx, attackkb.Request{
		ToolName: attackkb.ToolKnowledgeAttackSearch,
		Args:     canonical,
	})
	if err != nil {
		if ctx != nil && ctx.Err() != nil {
			return ""
		}
		slog.Default().Warn("engine: attack ideas digest unavailable", "error", err)
		return ""
	}
	digest, err := compactAttackIdeasDigest(res.Output)
	if err != nil {
		slog.Default().Warn("engine: attack ideas digest decode failed", "error", err)
		return ""
	}
	return digest
}

func compactAttackIdeasDigest(output string) (string, error) {
	var raw struct {
		SchemaVersion string          `json:"schema_version"`
		Items         []attackkb.Item `json:"items"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(output)), &raw); err != nil {
		return "", err
	}
	if len(raw.Items) == 0 {
		return "", nil
	}
	out := attackIdeasDigestPayload{
		Source:        "knowledge_attack_search",
		SchemaVersion: truncateRunes(raw.SchemaVersion, 64),
		Untrusted:     true,
		Items:         make([]attackIdeasDigestItem, 0, attackIdeasDigestLimit),
	}
	for _, item := range raw.Items {
		if len(out.Items) >= attackIdeasDigestLimit {
			out.Truncated = true
			break
		}
		out.Items = append(out.Items, attackIdeasDigestItem{
			ID:            truncateRunes(item.ID, 128),
			DocID:         truncateRunes(item.DocID, 128),
			CVEIDs:        clipDigestStrings(item.CVEIDs, 5, 32),
			Title:         truncateRunes(item.Title, 200),
			VulnClass:     truncateRunes(item.VulnClass, 128),
			CWE:           clipDigestStrings(item.CWE, 8, 32),
			Tools:         clipDigestStrings(item.Tools, 8, 64),
			Confidence:    item.Confidence,
			Applicability: truncateRunes(item.Applicability, 32),
			Hypothesis:    truncateRunes(item.AttackHypothesis, 400),
			Probes:        clipDigestProbes(item.SuggestedProbes),
		})
	}
	out.Count = len(out.Items)
	return marshalBoundedAttackDigest(out)
}

func clipDigestStrings(values []string, maxItems, maxRunes int) []string {
	if len(values) == 0 {
		return nil
	}
	if len(values) > maxItems {
		values = values[:maxItems]
	}
	out := make([]string, len(values))
	for i, value := range values {
		out[i] = truncateRunes(value, maxRunes)
	}
	return out
}

func clipDigestProbes(probes []attackkb.Probe) []attackIdeasDigestProbe {
	if len(probes) == 0 {
		return nil
	}
	if len(probes) > 3 {
		probes = probes[:3]
	}
	out := make([]attackIdeasDigestProbe, len(probes))
	for i, probe := range probes {
		out[i] = attackIdeasDigestProbe{
			Tool:   truncateRunes(probe.Tool, 64),
			Intent: truncateRunes(probe.Intent, 200),
		}
	}
	return out
}

func marshalBoundedAttackDigest(out attackIdeasDigestPayload) (string, error) {
	for {
		raw, err := json.Marshal(out)
		if err != nil {
			return "", err
		}
		if len(raw) <= attackIdeasDigestMaxBytes {
			return string(raw), nil
		}
		if len(out.Items) > 1 {
			out.Items = out.Items[:len(out.Items)-1]
			out.Count = len(out.Items)
			out.Truncated = true
			continue
		}
		// Even one item can exceed the bound when titles/hypotheses are huge;
		// keep the digest valid and signal truncation rather than cutting JSON.
		out.Items = []attackIdeasDigestItem{}
		out.Count = 0
		out.Truncated = true
		raw, err = json.Marshal(out)
		if err != nil {
			return "", err
		}
		if len(raw) <= attackIdeasDigestMaxBytes {
			return string(raw), nil
		}
		return "", nil
	}
}
