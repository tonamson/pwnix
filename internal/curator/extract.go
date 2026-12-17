// Package curator implements the CVE curation pipeline: discovery, content
// fetching, strict LLM extraction validation, normalization, dedupe and
// knowledge-base publication. Curator never executes PoC code and treats all
// fetched content as untrusted data.
package curator

import "rtresearch/internal/agents"

// ValidateExtraction sanitizes and normalizes an extraction produced by the
// curator agent, enforcing the length/list caps, trimming whitespace and
// control characters, and validating that summary and affected_products are
// non-empty and confidence is finite within [0, 1].
//
// It returns the normalized copy, non-fatal truncation warnings, and any
// validation error. On error it returns a zero extraction and no warnings.
//
// Canonical validation lives in agents.ValidateCuratorExtraction so the agent
// extraction path and pipeline validation share one implementation; callers in
// the pipeline can safely call this again (it is idempotent, and a second pass
// emits no warnings).
func ValidateExtraction(ext agents.CuratorExtraction) (agents.CuratorExtraction, []string, error) {
	return agents.ValidateCuratorExtraction(ext)
}
