package exfittools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"pwnix/internal/artifacts"
	"pwnix/internal/exfil"
	"pwnix/internal/store"
)

// StageRequest is one exfil_stage tool execution.
type StageRequest struct {
	EngagementID string
	RunID        string
	NodeID       string
	Args         json.RawMessage
}

// StageResult is the bounded sanitized output of one exfil_stage execution.
type StageResult struct {
	Output      string
	ArtifactIDs []string
}

// StageExecutor delegates exfil_stage to internal/exfil staging.
type StageExecutor struct {
	Store     *store.Store
	Artifacts *artifacts.Store
}

// Execute validates arguments and runs the bounded local canary staging path.
func (e *StageExecutor) Execute(ctx context.Context, req StageRequest) (StageResult, error) {
	if e == nil || e.Store == nil || e.Artifacts == nil {
		return StageResult{}, errors.New("exfil_stage: staging store and artifacts are not configured")
	}
	canonical, err := ValidateStageArgs(req.Args)
	if err != nil {
		return StageResult{}, err
	}
	args, err := DecodeStageArgs(canonical)
	if err != nil {
		return StageResult{}, err
	}
	channels := make([]exfil.Channel, 0, len(args.Channels))
	for _, ch := range args.Channels {
		channels = append(channels, exfil.Channel(ch))
	}
	staged, err := exfil.Stage(ctx, e.Store, e.Artifacts, exfil.StageRequest{
		EngagementID: req.EngagementID,
		RunID:        req.RunID,
		NodeID:       req.NodeID,
		MaxBytes:     args.MaxBytes,
		Channels:     channels,
		TTL:          time.Duration(args.TTLMinutes) * time.Minute,
	})
	if err != nil {
		return StageResult{}, err
	}
	payload, err := json.Marshal(map[string]any{
		"artifact_id":          staged.ArtifactID,
		"manifest_artifact_id": staged.ManifestArtifactID,
		"marker":               staged.Marker,
		"sha256":               staged.SHA256,
		"bytes":                staged.Bytes,
		"expires_at":           staged.ExpiresAt.Format(time.RFC3339),
		"channel_plans":        staged.Plans,
		"status":               "staged",
	})
	if err != nil {
		return StageResult{}, fmt.Errorf("exfil_stage: encode result: %w", err)
	}
	return StageResult{
		Output:      string(payload),
		ArtifactIDs: []string{staged.ArtifactID, staged.ManifestArtifactID},
	}, nil
}
