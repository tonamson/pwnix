package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
)

// Approval consumers. "engine" preserves the existing internal tool_invocation
// single-consume behavior. "service" delegates single-use consumption to the
// underlying service/verifier (U3 manager actions, research jobs and chain
// verification) using the server-held ApprovalGrant.
const (
	ApprovalConsumerEngine  = "engine"
	ApprovalConsumerService = "service"
)

// ApprovalBinding declares how an internal tool's approval request is bound
// to the shared approval workflow. Kind is the shared approval kind
// (tool_invocation|service_action|research_action|poc_replay). BuildPayload
// returns the canonical non-secret binding JSON used as ProposedActionJSON
// and (when ComputeHash is nil) as the canonical policy approval hash payload.
type ApprovalBinding struct {
	Kind         string
	BuildPayload func(ctx context.Context, req InternalToolGateRequest, canonicalArgs json.RawMessage) (json.RawMessage, error)
	// Optional fields for callers that bind to a service-specific hash or
	// explicitly choose who consumes the single-use approval.
	ComputeHash func(ctx context.Context, req InternalToolGateRequest, canonicalArgs, payload json.RawMessage) (string, error)
	Consumer    string
}

// ApprovalGrant is the server-held approval proof passed to an internal tool
// spec via a Go struct field and context value. It is intentionally never
// decoded from model JSON arguments and has no JSON tags; callers must not
// accept approval_id/approval_hash as model-supplied arguments.
type ApprovalGrant struct {
	ApprovalID   string `json:"-"`
	ApprovalHash string `json:"-"`
	Kind         string `json:"-"`
	RunID        string `json:"-"`
	NodeID       string `json:"-"`
}

type approvalGrantContextKey struct{}

// WithApprovalGrant attaches the server-held grant to ctx for the duration of
// an approved internal tool execution.
func WithApprovalGrant(ctx context.Context, grant ApprovalGrant) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, approvalGrantContextKey{}, grant)
}

// ApprovalGrantFromContext returns the server-held approval grant attached by
// the engine during an approved internal tool execution.
func ApprovalGrantFromContext(ctx context.Context) (ApprovalGrant, bool) {
	if ctx == nil {
		return ApprovalGrant{}, false
	}
	grant, ok := ctx.Value(approvalGrantContextKey{}).(ApprovalGrant)
	if !ok {
		return ApprovalGrant{}, false
	}
	return grant, true
}

type internalToolApprovalResolution struct {
	Binding  ApprovalBinding
	Kind     domain.ApprovalKind
	Consumer string
}

func resolveInternalToolApprovalBinding(spec InternalToolSpec) (internalToolApprovalResolution, error) {
	var binding ApprovalBinding
	specKind := strings.TrimSpace(string(spec.ApprovalKind))
	if spec.ApprovalBinding != nil {
		binding = *spec.ApprovalBinding
	} else if hook, ok := additionalResearchToolApprovalBinding(spec.Name); ok {
		// H3 adapter-declared binding (for example verify_submit -> poc_replay)
		// takes precedence over the shared registry's default tool_invocation
		// kind; the adapter validates its own kind/payload/hash contract.
		binding = hook
		specKind = ""
	}
	kindStr := strings.TrimSpace(binding.Kind)
	if specKind != "" {
		if !domain.ApprovalKind(specKind).Valid() {
			return internalToolApprovalResolution{}, fmt.Errorf("invalid approval kind %q", specKind)
		}
		if kindStr != "" && kindStr != specKind {
			return internalToolApprovalResolution{}, fmt.Errorf("approval kind %q does not match binding kind %q", specKind, kindStr)
		}
		kindStr = specKind
	}
	if kindStr == "" {
		kindStr = string(domain.ApprovalKindToolInvocation)
	}
	kind := domain.ApprovalKind(kindStr)
	if !kind.Valid() {
		return internalToolApprovalResolution{}, fmt.Errorf("invalid approval kind %q", kindStr)
	}
	if binding.BuildPayload == nil {
		if spec.ApprovalPayloadBuilder != nil {
			binding.BuildPayload = spec.ApprovalPayloadBuilder
		} else if spec.BuildApprovalPayload != nil {
			binding.BuildPayload = spec.BuildApprovalPayload
		}
	}
	if kind != domain.ApprovalKindToolInvocation && binding.BuildPayload == nil {
		return internalToolApprovalResolution{}, fmt.Errorf("approval kind %q requires a payload builder", kind)
	}
	consumer := strings.TrimSpace(binding.Consumer)
	if consumer == "" {
		if kind == domain.ApprovalKindToolInvocation {
			consumer = ApprovalConsumerEngine
		} else {
			consumer = ApprovalConsumerService
		}
	}
	switch consumer {
	case ApprovalConsumerEngine, ApprovalConsumerService:
	default:
		return internalToolApprovalResolution{}, fmt.Errorf("unknown approval consumer %q", consumer)
	}
	binding.Kind = string(kind)
	binding.Consumer = consumer
	return internalToolApprovalResolution{Binding: binding, Kind: kind, Consumer: consumer}, nil
}

func mustInternalToolApprovalKind(spec InternalToolSpec) domain.ApprovalKind {
	resolution, err := resolveInternalToolApprovalBinding(spec)
	if err == nil {
		return resolution.Kind
	}
	if spec.ApprovalKind != "" && spec.ApprovalKind.Valid() {
		return spec.ApprovalKind
	}
	return domain.ApprovalKindToolInvocation
}

// ComputeApprovalPayloadHash returns the canonical approval hash for a
// binding payload using the shared policy canonical approval hash. Callers
// that need a service-specific binding hash can provide
// ApprovalBinding.ComputeHash.
func ComputeApprovalPayloadHash(kind domain.ApprovalKind, payload json.RawMessage) (string, error) {
	if !kind.Valid() {
		return "", fmt.Errorf("invalid approval kind %q", kind)
	}
	value, err := approval.DecodeInvocationJSON(payload)
	if err != nil {
		return "", fmt.Errorf("decode approval payload: %w", err)
	}
	hash, err := policy.CanonicalApprovalHash(string(kind), value)
	if err != nil {
		return "", err
	}
	return hash, nil
}

type internalToolApprovalPlan struct {
	Kind               domain.ApprovalKind
	ProposedActionJSON json.RawMessage
	Hash               string
	Consumer           string
	Binding            ApprovalBinding
}

func buildInternalToolApprovalPlan(ctx context.Context, spec InternalToolSpec, gateReq InternalToolGateRequest, canonicalArgs json.RawMessage, meta policy.ToolMeta) (internalToolApprovalPlan, error) {
	resolution, err := resolveInternalToolApprovalBinding(spec)
	if err != nil {
		return internalToolApprovalPlan{}, fmt.Errorf("approval binding for %s failed: %w", spec.Name, err)
	}
	if resolution.Binding.BuildPayload != nil {
		raw, err := resolution.Binding.BuildPayload(ctx, gateReq, canonicalArgs)
		if err != nil {
			return internalToolApprovalPlan{}, fmt.Errorf("approval payload for %s failed: %w", spec.Name, err)
		}
		if len(bytes.TrimSpace(raw)) == 0 {
			return internalToolApprovalPlan{}, fmt.Errorf("approval payload for %s is empty", spec.Name)
		}
		decoded, err := approval.DecodeInvocationJSON(raw)
		if err != nil {
			return internalToolApprovalPlan{}, fmt.Errorf("approval payload for %s is invalid JSON: %w", spec.Name, err)
		}
		canonical, err := policy.CanonicalApprovalJSON(decoded)
		if err != nil {
			return internalToolApprovalPlan{}, fmt.Errorf("approval payload for %s is invalid: %w", spec.Name, err)
		}
		var hash string
		if resolution.Binding.ComputeHash != nil {
			hash, err = resolution.Binding.ComputeHash(ctx, gateReq, canonicalArgs, canonical)
			if err != nil {
				return internalToolApprovalPlan{}, fmt.Errorf("approval hash for %s failed: %w", spec.Name, err)
			}
		} else {
			hash, err = ComputeApprovalPayloadHash(resolution.Kind, canonical)
			if err != nil {
				return internalToolApprovalPlan{}, fmt.Errorf("approval hash for %s failed: %w", spec.Name, err)
			}
		}
		if strings.TrimSpace(hash) == "" {
			return internalToolApprovalPlan{}, fmt.Errorf("approval hash for %s is empty", spec.Name)
		}
		return internalToolApprovalPlan{
			Kind:               resolution.Kind,
			ProposedActionJSON: canonical,
			Hash:               hash,
			Consumer:           resolution.Consumer,
			Binding:            resolution.Binding,
		}, nil
	}
	if resolution.Kind != domain.ApprovalKindToolInvocation {
		return internalToolApprovalPlan{}, fmt.Errorf("approval kind %q requires a payload builder", resolution.Kind)
	}
	// Default legacy tool_invocation path preserves the canonical U2 invocation
	// hash and existing approval preview format.
	hash, err := computeInternalApprovalHashContext(ctx, spec, gateReq.Engagement.ID, spec.Name, canonicalArgs, meta)
	if err != nil {
		return internalToolApprovalPlan{}, fmt.Errorf("approval hash for %s failed: %w", spec.Name, err)
	}
	preview, err := internalToolProposedActionJSON(ctx, spec, spec.Name, canonicalArgs, meta)
	if err != nil {
		return internalToolApprovalPlan{}, fmt.Errorf("approval preview for %s failed: %w", spec.Name, err)
	}
	return internalToolApprovalPlan{
		Kind:               resolution.Kind,
		ProposedActionJSON: preview,
		Hash:               hash,
		Consumer:           resolution.Consumer,
		Binding:            resolution.Binding,
	}, nil
}

func approvalGrantFor(apr *domain.Approval, kind domain.ApprovalKind, approvalHash, runID, nodeID string) *ApprovalGrant {
	if apr == nil {
		return nil
	}
	return &ApprovalGrant{
		ApprovalID:   apr.ID,
		ApprovalHash: approvalHash,
		Kind:         string(kind),
		RunID:        runID,
		NodeID:       nodeID,
	}
}
