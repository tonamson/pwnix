package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/emulation"
)

// AtomicExperimentHandler adapts the pinned Atomic Red Team runner to the
// shared experiment node dispatcher registered as kind "atomic".
type AtomicExperimentHandler struct {
	Runner *emulation.Runner
}

type atomicExperimentInput struct {
	Kind          string            `json:"kind"`
	SessionID     string            `json:"session_id"`
	ActionID      string            `json:"action_id,omitempty"`
	TechniqueID   string            `json:"technique_id"`
	AtomicIndex   *int              `json:"atomic_index,omitempty"`
	Inputs        map[string]string `json:"inputs,omitempty"`
	Target        string            `json:"target,omitempty"`
	Platform      string            `json:"platform,omitempty"`
	TargetProfile string            `json:"target_profile,omitempty"`
	CredentialRef string            `json:"credential_ref,omitempty"`
	ApprovalID    string            `json:"approval_id,omitempty"`
	ApprovalHash  string            `json:"approval_hash,omitempty"`
}

// ExecuteExperiment runs one atomic experiment node. Unknown fields and
// non-atomic kinds fail closed.
func (h *AtomicExperimentHandler) ExecuteExperiment(ctx context.Context, run *domain.Run, node *domain.Node, inputJSON string) error {
	if h == nil || h.Runner == nil {
		return errors.New("engine: atomic experiment runner is not configured")
	}
	if run == nil || node == nil {
		return errors.New("engine: atomic experiment requires run and node")
	}
	dec := json.NewDecoder(strings.NewReader(inputJSON))
	dec.DisallowUnknownFields()
	var in atomicExperimentInput
	if err := dec.Decode(&in); err != nil {
		return fmt.Errorf("engine: decode atomic experiment input: %w", err)
	}
	if in.Kind != "" && in.Kind != "atomic" {
		return fmt.Errorf("engine: atomic handler received kind %q", in.Kind)
	}
	idx := 0
	if in.AtomicIndex != nil {
		idx = *in.AtomicIndex
	}
	actionID := strings.TrimSpace(in.ActionID)
	if actionID == "" {
		actionID = node.ID
	}
	_, err := h.Runner.Run(ctx, emulation.RunInput{
		EngagementID:  run.EngagementID,
		RunID:         run.ID,
		NodeID:        node.ID,
		SessionID:     in.SessionID,
		ActionID:      actionID,
		TechniqueID:   in.TechniqueID,
		AtomicIndex:   idx,
		Inputs:        in.Inputs,
		Target:        in.Target,
		Platform:      in.Platform,
		TargetProfile: in.TargetProfile,
		CredentialRef: in.CredentialRef,
		ApprovalID:    in.ApprovalID,
		ApprovalHash:  in.ApprovalHash,
	})
	if err != nil {
		return err
	}
	return nil
}

// AtomicSessionExecutor executes fixed Atomic commands through the U1 session
// base op exec (runtime Exec + untrusted artifact + session action rows).
type AtomicSessionExecutor struct {
	Engine *Engine
}

// ExecAtomic implements emulation.SessionExecutor.
func (x *AtomicSessionExecutor) ExecAtomic(ctx context.Context, req emulation.SessionExecRequest) (emulation.SessionExecResult, error) {
	if x == nil || x.Engine == nil || x.Engine.Store == nil {
		return emulation.SessionExecResult{}, errors.New("engine: atomic session executor is not configured")
	}
	e := x.Engine
	if strings.TrimSpace(req.SessionID) == "" || strings.TrimSpace(req.ActionID) == "" || len(req.Argv) == 0 {
		return emulation.SessionExecResult{}, errors.New("engine: atomic session exec requires session_id, action_id and argv")
	}
	sess, err := e.Store.GetSession(ctx, req.SessionID)
	if err != nil {
		return emulation.SessionExecResult{}, err
	}
	if req.EngagementID != "" && sess.EngagementID != req.EngagementID {
		return emulation.SessionExecResult{}, errors.New("engine: atomic session does not belong to engagement")
	}
	if sess.Status != domain.SessionStatusRunning || sess.ContainerID == "" {
		return emulation.SessionExecResult{}, fmt.Errorf("engine: session %s is not running", sess.ID)
	}
	cmdJSON, err := json.Marshal(map[string]any{"cmd": req.Argv})
	if err != nil {
		return emulation.SessionExecResult{}, err
	}
	now := e.now()
	runID := strings.TrimSpace(req.RunID)
	if runID == "" {
		runID = sess.RunID
	}
	nodeID := strings.TrimSpace(req.NodeID)
	if nodeID == "" {
		nodeID = sess.NodeID
	}
	action := domain.SessionAction{
		ID: req.ActionID, SessionID: sess.ID, RunID: runID, NodeID: nodeID,
		ApprovalID: req.ApprovalID, Action: "exec", InputJSON: string(cmdJSON),
		Status: domain.SessionActionPending, CreatedAt: now,
	}
	if err := e.Store.CreateSessionAction(ctx, action); err != nil {
		return emulation.SessionExecResult{}, fmt.Errorf("engine: create atomic session action: %w", err)
	}
	op := SessionOpPayload{
		Op: SessionOpExec, SessionID: sess.ID, ActionID: req.ActionID,
		ApprovalID: req.ApprovalID, ApprovalHash: req.ApprovalHash,
	}
	execErr := e.ExecuteSessionOp(ctx, op)
	res := emulation.SessionExecResult{}
	actions, lerr := e.Store.ListSessionActionsBySession(ctx, sess.ID)
	if lerr == nil {
		for _, act := range actions {
			if act.ID != req.ActionID {
				continue
			}
			res.ArtifactID = act.OutputArtifactID
			if act.Status == domain.SessionActionDone {
				res.ExitCode = 0
			} else if act.Status == domain.SessionActionFailed {
				res.ExitCode = 1
				var code int
				if n, _ := fmt.Sscanf(strings.TrimSpace(act.Error), "exit code %d", &code); n == 1 && code != 0 {
					res.ExitCode = code
				}
			}
			// The session exec pipeline already stores the real bounded,
			// redacted stdout/stderr artifact and sets OutputArtifactID.
			// Read those bytes back so the Atomic runner can redact/store
			// them without overwriting the real artifact with an empty one.
			if strings.TrimSpace(res.ArtifactID) != "" {
				if e.Artifacts == nil || e.Artifacts.Records == nil {
					return res, errors.Join(execErr, errors.New("engine: artifact store is not configured for atomic session output"))
				}
				data, _, rerr := e.Artifacts.Read(ctx, res.ArtifactID, maxSessionExecBytes)
				if rerr != nil {
					return res, errors.Join(execErr, fmt.Errorf("engine: read atomic session output artifact: %w", rerr))
				}
				res.Stdout = data
			}
			break
		}
	}
	return res, execErr
}
