package engine

import (
	"context"
	"encoding/json"
	"fmt"

	"pwnix/internal/domain"
	"pwnix/internal/intel"
)

const (
	internalFamilyIntel    = "intel"
	internalFamilyKB       = "kb"
	internalFamilyAttack   = "attack"
	internalFamilyResearch = "research"
)

// lookupInternalTool resolves an internal tool through the shared registry
// (built-in intel/kb adapters plus tools registered by later phases).
func lookupInternalTool(name string) (InternalToolSpec, bool) {
	return LookupInternalTool(name)
}

func isInternalToolName(name string) bool {
	_, ok := LookupInternalTool(name)
	return ok
}

func validateInternalArgs(name string, raw json.RawMessage) (json.RawMessage, error) {
	spec, ok := LookupInternalTool(name)
	if !ok {
		return nil, fmt.Errorf("engine: unknown internal tool %q", name)
	}
	return spec.Validate(raw)
}

func sanitizeInternalArgs(name string, canonical json.RawMessage, eng domain.Engagement, scopeRules []domain.ScopeRule, redactor intel.Redactor) (json.RawMessage, error) {
	spec, ok := LookupInternalTool(name)
	if !ok {
		return nil, fmt.Errorf("engine: unknown internal tool %q", name)
	}
	return spec.Sanitize(canonical, eng, scopeRules, redactor)
}

// executeRegisteredInternalTool dispatches a validated internal tool call to
// the matching control-plane executor via the registry spec. KB/intel
// adapters receive the engine's configured executors through context; future
// tools implement Execute directly.
func (e *Engine) executeRegisteredInternalTool(ctx context.Context, spec InternalToolSpec, req InternalToolRequest) (InternalToolResult, error) {
	if spec.Execute == nil {
		return InternalToolResult{}, fmt.Errorf("engine: internal tool %q has no executor", spec.Name)
	}
	ctx = withAdditionalResearchToolExecution(ctx, req)
	return spec.Execute(withInternalToolExecutors(ctx, e), req)
}
