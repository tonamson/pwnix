package engine

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"

	"rtresearch/internal/agents"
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
	ID             string                       `json:"id"`
	DocID          string                       `json:"doc_id,omitempty"`
	CVEIDs         []string                     `json:"cve_ids,omitempty"`
	Title          string                       `json:"title"`
	VulnClass      string                       `json:"vuln_class,omitempty"`
	CWE            []string                     `json:"cwe,omitempty"`
	Tools          []string                     `json:"tools,omitempty"`
	Confidence     float64                      `json:"confidence,omitempty"`
	Applicability  string                       `json:"applicability,omitempty"`
	Trust          string                       `json:"trust,omitempty"`
	AppliesWhen    []string                     `json:"applies_when,omitempty"`
	TargetClues    []string                     `json:"target_clues,omitempty"`
	SourceSignals  []string                     `json:"source_code_signals,omitempty"`
	GrepHeuristics []string                     `json:"grep_heuristics,omitempty"`
	Hypothesis     string                       `json:"hypothesis,omitempty"`
	Probes         []attackIdeasDigestProbe     `json:"probes,omitempty"`
	Citations      []attackIdeasDigestCitation  `json:"citations,omitempty"`
	Provenance     *attackIdeasDigestProvenance `json:"provenance,omitempty"`
}

type attackIdeasDigestProbe struct {
	Tool   string `json:"tool,omitempty"`
	Intent string `json:"intent,omitempty"`
}

type attackIdeasDigestCitation struct {
	Title      string `json:"title,omitempty"`
	URL        string `json:"url,omitempty"`
	ArtifactID string `json:"artifact_id,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
}

type attackIdeasDigestProvenance struct {
	CVEID             string `json:"cve_id,omitempty"`
	DocVersion        int    `json:"doc_version,omitempty"`
	ProviderProfileID string `json:"provider_profile_id,omitempty"`
	Model             string `json:"model,omitempty"`
	PromptVersion     string `json:"prompt_version,omitempty"`
	SchemaVersion     string `json:"schema_version,omitempty"`
	SourceHash        string `json:"source_hash,omitempty"`
	ContentHash       string `json:"content_hash,omitempty"`
}

type attackIdeasDigestPayload struct {
	Source        string                  `json:"source"`
	SchemaVersion string                  `json:"schema_version,omitempty"`
	Untrusted     bool                    `json:"untrusted"`
	Count         int                     `json:"count"`
	Items         []attackIdeasDigestItem `json:"items"`
	Truncated     bool                    `json:"truncated,omitempty"`
}

// attackDigestScope threads run/engagement attribution from the scheduler into
// the planner digest so the corpus audit event is scoped like worker calls.
type attackDigestScope struct {
	RunID        string
	NodeID       string
	EngagementID string
}

// attackIdeasDigest performs the planner's bounded knowledge_attack_search
// pre-fetch and returns a compact, untrusted digest for PlannerRequest.
// Empty/unavailable corpus and tool errors are non-fatal: planning continues
// without a digest. It never uses approvals, the sandbox or the network.
func (e *Engine) attackIdeasDigest(ctx context.Context, goal, engagementSummary string, scopes ...attackDigestScope) string {
	if e == nil || e.AttackKB == nil {
		return ""
	}
	spec, ok := LookupInternalTool(attackkb.ToolKnowledgeAttackSearch)
	if !ok || !internalToolAllowsRole(spec.Roles, agents.RolePlanner) {
		slog.Default().Warn("engine: attack ideas digest tool is not visible to the planner role")
		return ""
	}
	query := strings.TrimSpace(strings.Join([]string{
		strings.TrimSpace(goal),
		strings.TrimSpace(engagementSummary),
	}, "\n"))
	if query == "" {
		return ""
	}
	var scope attackDigestScope
	if len(scopes) > 0 {
		scope = scopes[0]
	}
	digest, ok := e.searchAttackIdeasDigest(ctx, query, scope)
	if !ok || digest != "" || strings.TrimSpace(goal) == "" {
		return digest
	}
	// The corpus FTS query is AND-combined: every sanitized token must match.
	// A realistic engagement summary adds many unrelated tokens, so the
	// combined best-effort query can legitimately return nothing even though
	// the goal matches an idea. Retry once with the goal alone so planner
	// grounding does not silently disappear. Tool execution and parse errors
	// never trigger the second search: only a valid empty result does. Both
	// attempts stay bounded, read-only and non-fatal.
	goalOnly := strings.TrimSpace(goal)
	if truncateRunes(goalOnly, attackIdeasDigestQueryMaxRunes) ==
		truncateRunes(query, attackIdeasDigestQueryMaxRunes) {
		return ""
	}
	retryDigest, _ := e.searchAttackIdeasDigest(ctx, goalOnly, scope)
	return retryDigest
}

// searchAttackIdeasDigest runs one bounded attack corpus search. The bool is
// false when the request could not be validated, executed or decoded; callers
// must not retry those failures. A valid search with no matching ideas returns
// ("", true).
func (e *Engine) searchAttackIdeasDigest(ctx context.Context, query string, scope attackDigestScope) (string, bool) {
	query = truncateRunes(strings.TrimSpace(query), attackIdeasDigestQueryMaxRunes)
	if query == "" {
		return "", true
	}
	rawArgs, err := json.Marshal(map[string]any{
		"query": query,
		"limit": attackIdeasDigestLimit,
	})
	if err != nil {
		slog.Default().Warn("engine: encode attack ideas digest request", "error", err)
		return "", false
	}
	canonical, err := attackkb.ValidateArgs(attackkb.ToolKnowledgeAttackSearch, rawArgs)
	if err != nil {
		slog.Default().Warn("engine: invalid attack ideas digest request", "error", err)
		return "", false
	}
	res, err := e.AttackKB.Execute(ctx, attackkb.Request{
		ToolName:     attackkb.ToolKnowledgeAttackSearch,
		Args:         canonical,
		RunID:        scope.RunID,
		NodeID:       scope.NodeID,
		Role:         agents.RolePlanner,
		EngagementID: scope.EngagementID,
	})
	if err != nil {
		if ctx != nil && ctx.Err() != nil {
			return "", false
		}
		slog.Default().Warn("engine: attack ideas digest unavailable", "error", err)
		return "", false
	}
	digest, err := compactAttackIdeasDigest(res.Output)
	if err != nil {
		slog.Default().Warn("engine: attack ideas digest decode failed", "error", err)
		return "", false
	}
	return digest, true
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
			ID:             truncateRunes(item.ID, 128),
			DocID:          truncateRunes(item.DocID, 128),
			CVEIDs:         clipDigestStrings(item.CVEIDs, 5, 32),
			Title:          truncateRunes(item.Title, 200),
			VulnClass:      truncateRunes(item.VulnClass, 128),
			CWE:            clipDigestStrings(item.CWE, 8, 32),
			Tools:          clipDigestStrings(item.Tools, 8, 64),
			Confidence:     item.Confidence,
			Applicability:  truncateRunes(item.Applicability, 32),
			Trust:          truncateRunes(item.Trust, 32),
			AppliesWhen:    clipDigestStrings(item.AppliesWhen, 6, 300),
			TargetClues:    clipDigestStrings(item.TargetClues, 6, 300),
			SourceSignals:  clipDigestStrings(item.SourceSignals, 6, 300),
			GrepHeuristics: clipDigestStrings(item.GrepHeuristics, 6, 300),
			Hypothesis:     truncateRunes(item.AttackHypothesis, 400),
			Probes:         clipDigestProbes(item.SuggestedProbes),
			Citations:      clipDigestCitations(item.Citations),
			Provenance:     clipDigestProvenance(item.Provenance),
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

func clipDigestCitations(citations []attackkb.Citation) []attackIdeasDigestCitation {
	if len(citations) == 0 {
		return nil
	}
	if len(citations) > 5 {
		citations = citations[:5]
	}
	out := make([]attackIdeasDigestCitation, len(citations))
	for i, citation := range citations {
		out[i] = attackIdeasDigestCitation{
			Title:      truncateRunes(citation.Title, 160),
			URL:        truncateRunes(citation.URL, 400),
			ArtifactID: truncateRunes(citation.ArtifactID, 128),
			SHA256:     truncateRunes(citation.SHA256, 64),
		}
	}
	return out
}

func clipDigestProvenance(provenance attackkb.Provenance) *attackIdeasDigestProvenance {
	if provenance == (attackkb.Provenance{}) {
		return nil
	}
	return &attackIdeasDigestProvenance{
		CVEID:             truncateRunes(provenance.CVEID, 32),
		DocVersion:        provenance.DocVersion,
		ProviderProfileID: truncateRunes(provenance.ProviderProfileID, 128),
		Model:             truncateRunes(provenance.Model, 128),
		PromptVersion:     truncateRunes(provenance.PromptVersion, 64),
		SchemaVersion:     truncateRunes(provenance.SchemaVersion, 32),
		SourceHash:        truncateRunes(provenance.SourceHash, 64),
		ContentHash:       truncateRunes(provenance.ContentHash, 64),
	}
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
