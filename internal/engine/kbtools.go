package engine

import (
	"context"
	"encoding/json"
	"fmt"

	"rtresearch/internal/domain"
	"rtresearch/internal/intel"
	"rtresearch/internal/inteltools"
	"rtresearch/internal/kbtools"
	"rtresearch/internal/policy"
)

const (
	internalFamilyIntel = "intel"
	internalFamilyKB    = "kb"
)

// internalToolSpec is the engine-side unified metadata view over the intel and
// KB built-in internal tool specs.
type internalToolSpec struct {
	Name         string
	Description  string
	Risk         string
	Family       string
	AllowedRoles []string
	PolicyMeta   policy.ToolMeta
}

func (s internalToolSpec) AllowsRole(role string) bool {
	for _, r := range s.AllowedRoles {
		if r == role {
			return true
		}
	}
	return false
}

func lookupInternalTool(name string) (internalToolSpec, bool) {
	if spec, ok := kbtools.Get(name); ok {
		return internalToolSpec{
			Name:         spec.Name,
			Description:  spec.Description,
			Risk:         spec.Risk,
			Family:       internalFamilyKB,
			AllowedRoles: append([]string(nil), spec.AllowedRoles...),
			PolicyMeta:   spec.PolicyMeta(),
		}, true
	}
	if spec, ok := inteltools.Get(name); ok {
		return internalToolSpec{
			Name:         spec.Name,
			Description:  spec.Description,
			Risk:         spec.Risk,
			Family:       internalFamilyIntel,
			AllowedRoles: append([]string(nil), spec.AllowedRoles...),
			PolicyMeta:   spec.PolicyMeta(),
		}, true
	}
	return internalToolSpec{}, false
}

func isInternalToolName(name string) bool {
	return inteltools.IsInternalTool(name) || kbtools.IsTool(name)
}

func validateInternalArgs(name string, raw json.RawMessage) (json.RawMessage, error) {
	if kbtools.IsTool(name) {
		return kbtools.ValidateArgs(name, raw)
	}
	return inteltools.ValidateArgs(name, raw)
}

func sanitizeInternalArgs(name string, canonical json.RawMessage, eng domain.Engagement, scopeRules []domain.ScopeRule, redactor intel.Redactor) (json.RawMessage, error) {
	if kbtools.IsTool(name) {
		return kbtools.SanitizeArgsForExecution(name, canonical, redactor)
	}
	return inteltools.SanitizeArgsForExecution(name, canonical, eng, scopeRules, redactor)
}

// executeRegisteredInternalTool dispatches a validated internal tool call to
// the matching control-plane executor. KB tools never reach the sandbox.
func (e *Engine) executeRegisteredInternalTool(ctx context.Context, spec internalToolSpec, toolName, engagementID, canonicalArgs string) (string, []string, error) {
	if spec.Family == internalFamilyKB {
		if e == nil || e.KBTools == nil {
			return "", nil, fmt.Errorf("engine: kb tool runner is not configured")
		}
		res, err := e.KBTools.Execute(ctx, kbtools.Request{
			ToolName:     toolName,
			EngagementID: engagementID,
			Args:         json.RawMessage(canonicalArgs),
		})
		if err != nil {
			return "", nil, err
		}
		return res.Output, append([]string(nil), res.ArtifactIDs...), nil
	}
	if e == nil || e.InternalTools == nil {
		return "", nil, fmt.Errorf("engine: internal tool runner is not configured")
	}
	res, err := e.InternalTools.Execute(ctx, inteltools.Request{
		ToolName:     toolName,
		EngagementID: engagementID,
		Args:         json.RawMessage(canonicalArgs),
	})
	if err != nil {
		return "", nil, err
	}
	return res.Output, append([]string(nil), res.ArtifactIDs...), nil
}
