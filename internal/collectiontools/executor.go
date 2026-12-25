package collectiontools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"pwnix/internal/collection"
)

// Request is one session_collect tool execution.
type Request struct {
	EngagementID string
	RunID        string
	NodeID       string
	Args         json.RawMessage
}

// Result is the bounded sanitized output of one session_collect execution.
type Result struct {
	Output      string
	ArtifactIDs []string
	LootItemID  string
}

// Executor delegates session_collect to the collection service.
type Executor struct {
	Service *collection.Service
}

// Execute validates arguments and delegates to Service.CollectFile. A missing
// approval surfaces as *collection.StepUpRequiredError.
func (e *Executor) Execute(ctx context.Context, req Request) (Result, error) {
	if e == nil || e.Service == nil {
		return Result{}, errors.New("session_collect: collection service is not configured")
	}
	canonical, err := ValidateArgs(req.Args)
	if err != nil {
		return Result{}, err
	}
	args, err := DecodeArgs(canonical)
	if err != nil {
		return Result{}, err
	}
	res, err := e.Service.CollectFile(ctx, collection.CollectRequest{
		EngagementID: req.EngagementID,
		RunID:        req.RunID,
		NodeID:       req.NodeID,
		TargetID:     args.TargetID,
		EndpointRef:  args.EndpointRef,
		SessionID:    args.SessionID,
		RemotePath:   args.RemotePath,
		Purpose:      args.Purpose,
		MaxBytes:     args.MaxBytes,
		ApprovalID:   args.ApprovalID,
		ApprovalHash: args.ApprovalHash,
	})
	if err != nil {
		var stepUp *collection.StepUpRequiredError
		if errors.As(err, &stepUp) {
			return Result{}, err
		}
		return Result{}, err
	}
	payload, err := json.Marshal(map[string]any{
		"artifact_id":  res.ArtifactID,
		"loot_item_id": res.LootItemID,
		"sha256":       res.SHA256,
		"bytes":        res.Bytes,
		"redacted":     res.Redacted,
		"truncated":    res.Truncated,
	})
	if err != nil {
		return Result{}, fmt.Errorf("session_collect: encode result: %w", err)
	}
	return Result{Output: string(payload), ArtifactIDs: []string{res.ArtifactID}, LootItemID: res.LootItemID}, nil
}
