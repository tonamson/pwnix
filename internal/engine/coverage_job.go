package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"pwnix/internal/detection"
)

// CoverageValidatePayload is the queue payload for coverage_validate jobs.
type CoverageValidatePayload struct {
	EngagementID string   `json:"engagement_id"`
	RunID        string   `json:"run_id"`
	TargetID     string   `json:"target_id"`
	TechniqueIDs []string `json:"technique_ids"`
	Sources      []string `json:"sources"`
	Gated        bool     `json:"gated,omitempty"`
	ApprovalID   string   `json:"approval_id,omitempty"`
	ApprovalHash string   `json:"approval_hash,omitempty"`
}

func decodeCoverageValidateJobPayload(raw []byte) (CoverageValidatePayload, error) {
	var p CoverageValidatePayload
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return CoverageValidatePayload{}, err
	}
	if strings.TrimSpace(p.EngagementID) == "" || strings.TrimSpace(p.RunID) == "" ||
		strings.TrimSpace(p.TargetID) == "" {
		return CoverageValidatePayload{}, errors.New("engagement_id, run_id and target_id are required")
	}
	if len(p.TechniqueIDs) == 0 || len(p.TechniqueIDs) > 20 {
		return CoverageValidatePayload{}, errors.New("technique_ids must contain 1..20 entries")
	}
	if len(p.Sources) == 0 || len(p.Sources) > 7 {
		return CoverageValidatePayload{}, errors.New("sources must contain 1..7 entries")
	}
	return p, nil
}

// EnqueueCoverageValidate enqueues one coverage_validate job on the shared
// queue.
func (e *Engine) EnqueueCoverageValidate(ctx context.Context, payload CoverageValidatePayload) (string, error) {
	if e == nil || e.Queue == nil {
		return "", errors.New("engine: queue is not configured")
	}
	if strings.TrimSpace(payload.EngagementID) == "" || strings.TrimSpace(payload.RunID) == "" ||
		strings.TrimSpace(payload.TargetID) == "" {
		return "", errors.New("engine: coverage_validate requires engagement_id, run_id and target_id")
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("engine: encode coverage_validate payload: %w", err)
	}
	id, err := e.Queue.Enqueue(ctx, JobKindCoverageValidate, raw, e.now())
	if err != nil {
		return "", fmt.Errorf("engine: enqueue coverage_validate job: %w", err)
	}
	return id, nil
}

// ExecuteCoverageValidate runs a coverage_validate job payload through the
// configured detection.Runner.
func (e *Engine) ExecuteCoverageValidate(ctx context.Context, payload CoverageValidatePayload) (detection.Result, error) {
	if e == nil {
		return detection.Result{}, errors.New("engine: engine is not configured")
	}
	if e.Coverage == nil {
		return detection.Result{}, errors.New("engine: coverage validation runner is not configured")
	}
	return e.Coverage.Run(ctx, detection.RunRequest{
		EngagementID: payload.EngagementID, RunID: payload.RunID, TargetID: payload.TargetID,
		TechniqueIDs: payload.TechniqueIDs, Sources: payload.Sources, Gated: payload.Gated,
		ApprovalID: payload.ApprovalID, ApprovalHash: payload.ApprovalHash,
	})
}
