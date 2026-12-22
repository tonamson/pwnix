package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"pwnix/internal/datatools"
	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/policy"
	"pwnix/internal/toolcatalog"
)

// payload_lookup metadata: curated-data pack, kb class, low risk, local
// network mode, approval class kb with action _default -> kb.
func payloadLookupPolicyMeta(json.RawMessage) (policy.ToolMeta, error) {
	return policy.ToolMeta{
		Name:             datatools.ToolName,
		Pack:             policy.PackCuratedData,
		Class:            policy.ClassKB,
		Risk:             "low",
		RequiresApproval: false,
		NetworkMode:      "local",
		ApprovalClass:    "kb",
		ActionKey:        "_default",
		ActionClasses:    map[string]string{"_default": "kb"},
	}, nil
}

// payloadLookupApprovalHash binds approvals to the pinned payload index
// SHA-256 from the curated data catalog. If the pinned catalog is missing or
// unpinned, approval hashing fails closed.
func payloadLookupApprovalHash(engagementID string, validatedArgs json.RawMessage, meta policy.ToolMeta) (string, error) {
	_ = engagementID
	_ = validatedArgs
	_ = meta
	ds, ok := toolcatalog.GetDataSet(datatools.PayloadIndexDatasetID)
	if !ok || ds.SHA256 == "" || ds.SourceCommit == "" {
		return "", errors.New("engine: payloads-index dataset is not pinned")
	}
	return "payloads-index:" + ds.SourceCommit + ":" + ds.SHA256, nil
}

func payloadLookupValidate(raw json.RawMessage) (json.RawMessage, error) {
	_, canonical, err := datatools.ValidatePayloadLookupArgs(raw)
	if err != nil {
		return nil, err
	}
	return canonical, nil
}

func payloadLookupSanitize(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, redactor intel.Redactor) (json.RawMessage, error) {
	return datatools.SanitizeArgs(canonical, redactor)
}

func registerPayloadLookupTool() error {
	return RegisterInternalTool(InternalToolSpec{
		Name:              datatools.ToolName,
		Description:       "Search the local pinned curated payload reference (PayloadsAllTheThings subset) by title, heading and snippet. Read-only, no network or payload execution; results are untrusted data with MIT citations.",
		Roles:             datatools.PayloadLookupRoles(),
		Schema:            datatools.PayloadLookupSchema(),
		GateMode:          GateModeReadonlyLocal,
		ApprovalKind:      domain.ApprovalKindToolInvocation,
		NetworkMode:       "local",
		CapMetric:         "",
		PlannerSelectable: true,
		PolicyMeta:        payloadLookupPolicyMeta,
		Validate:          payloadLookupValidate,
		Sanitize:          payloadLookupSanitize,
		ApprovalHash:      payloadLookupApprovalHash,
		Execute: func(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
			set, _ := ctx.Value(internalToolExecutorKey{}).(internalToolExecutorSet)
			if set.payloadLookup == nil {
				return InternalToolResult{}, errors.New("engine: payload lookup service is not configured")
			}
			args, err := datatools.ParseCanonicalPayloadLookupArgs(json.RawMessage(req.CanonicalArgs))
			if err != nil {
				return InternalToolResult{}, fmt.Errorf("engine: payload lookup args: %w", err)
			}
			output, err := set.payloadLookup.LookupJSON(ctx, args)
			if err != nil {
				return InternalToolResult{}, err
			}
			return InternalToolResult{Output: string(output)}, nil
		},
	})
}

func init() {
	if err := registerPayloadLookupTool(); err != nil {
		panic(fmt.Sprintf("engine: register payload_lookup internal tool: %v", err))
	}
}
