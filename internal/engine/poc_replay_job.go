package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/poc"
)

const JobKindPOCReplay = "poc_replay"

type POCReplayPayload struct {
	EngagementID    string   `json:"engagement_id"`
	RunID           string   `json:"run_id"`
	NodeID          string   `json:"node_id"`
	FindingID       string   `json:"finding_id"`
	POCID           string   `json:"poc_id"`
	PackageID       string   `json:"package_id"`
	Mode            string   `json:"mode"`
	Interpreter     string   `json:"interpreter"`
	Args            []string `json:"args"`
	TargetRef       string   `json:"target_ref"`
	TimeoutSeconds  int      `json:"timeout_seconds"`
	ApprovalID      string   `json:"approval_id"`
	ApprovalHash    string   `json:"approval_hash"`
	ReplayRequestID string   `json:"replay_request_id"`
}

func validatePOCReplayPayload(p POCReplayPayload) error {
	if strings.TrimSpace(p.EngagementID) == "" || strings.TrimSpace(p.FindingID) == "" || strings.TrimSpace(p.POCID) == "" {
		return errors.New("engine: poc_replay payload missing engagement_id, finding_id or poc_id")
	}
	if !domain.POCRunMode(strings.TrimSpace(p.Mode)).Valid() {
		return errors.New("engine: poc_replay payload has invalid mode")
	}
	if strings.TrimSpace(p.ApprovalID) == "" || strings.TrimSpace(p.ApprovalHash) == "" {
		return errors.New("engine: poc_replay payload missing approval_id or approval_hash")
	}
	if strings.TrimSpace(p.ReplayRequestID) == "" {
		return errors.New("engine: poc_replay payload missing replay_request_id")
	}
	if p.TimeoutSeconds < 0 || p.TimeoutSeconds > 3600 {
		return errors.New("engine: poc_replay payload has invalid timeout_seconds")
	}
	return nil
}

func (e *Engine) EnqueuePOCReplay(ctx context.Context, p POCReplayPayload) (string, error) {
	if e == nil || e.Queue == nil {
		return "", errors.New("engine: queue is not configured")
	}
	if err := validatePOCReplayPayload(p); err != nil {
		return "", err
	}
	payload, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("engine: encode poc_replay job payload: %w", err)
	}
	id, err := e.Queue.Enqueue(ctx, JobKindPOCReplay, payload, e.now())
	if err != nil {
		return "", fmt.Errorf("engine: enqueue poc_replay job: %w", err)
	}
	return id, nil
}

func (e *Engine) ExecutePOCReplay(ctx context.Context, p POCReplayPayload) error {
	if err := validatePOCReplayPayload(p); err != nil {
		return err
	}
	if e == nil || e.POCs == nil {
		return errors.New("engine: poc service is not configured")
	}
	if e.POCs.Executor == nil {
		return poc.ErrExecutorUnavailable
	}
	timeout := time.Duration(p.TimeoutSeconds) * time.Second
	_, err := e.POCs.Replay(ctx, poc.ReplayRequest{
		EngagementID: p.EngagementID, RunID: p.RunID, NodeID: p.NodeID,
		FindingID: p.FindingID, POCID: p.POCID, PackageID: p.PackageID,
		Mode: domain.POCRunMode(p.Mode), Interpreter: p.Interpreter, Args: p.Args,
		TargetRef: p.TargetRef, Timeout: timeout,
		ApprovalID: p.ApprovalID, ApprovalHash: p.ApprovalHash,
		ReplayRequestID: p.ReplayRequestID,
	})
	return err
}

func decodePOCReplayJobPayload(raw []byte) (POCReplayPayload, error) {
	var p POCReplayPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return p, fmt.Errorf("engine: decode poc_replay job payload: %w", err)
	}
	if err := validatePOCReplayPayload(p); err != nil {
		return p, err
	}
	return p, nil
}
