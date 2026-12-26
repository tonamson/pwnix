// Package m9wiring constructs the M9 assigned-target services on the worker
// engine from the shared store, vault, approval/cap services and assigned
// target resolver. It lives outside cmd so both pwnixw and pwnixd share one
// wiring implementation without duplicating adapters.
package m9wiring

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/assignedtarget"
	"pwnix/internal/attack"
	"pwnix/internal/collection"
	"pwnix/internal/detection"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/exfittools"
	"pwnix/internal/impact"
	"pwnix/internal/initialaccess"
	"pwnix/internal/policy"
	"pwnix/internal/stealthtools"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// Deps are the shared dependencies required to wire M9 services.
type Deps struct {
	Store     *store.Store
	Artifacts *artifacts.Store
	Redactor  *vault.Redactor
	Vault     *vault.Service
	Approvals *approval.Service
	Caps      *policy.CapTracker
	Attack    *attack.Recorder
	Now       func() time.Time
}

// Wire attaches all M9 assigned-target services to eng. Services whose live
// transport adapters are not configured remain non-nil but fail closed on
// execution until their transport is supplied.
func Wire(eng *engine.Engine, d Deps) {
	if eng == nil || d.Store == nil || d.Artifacts == nil {
		return
	}
	now := d.Now
	if now == nil {
		now = time.Now
	}
	targets := &assignedtarget.Resolver{Store: d.Store, Vault: d.Vault, Now: now}
	redactor := d.Redactor
	if redactor == nil {
		redactor = vault.NewRedactor()
	}

	sessionAdapter := &sessionAdapter{st: d.Store, arts: d.Artifacts, eng: eng, now: now}
	eng.Collection = &collection.Service{
		Store: d.Store, Artifacts: d.Artifacts, Sessions: sessionAdapter,
		Approvals: d.Approvals, Redactor: redactor, Caps: d.Caps, Targets: targets, Now: now,
	}
	eng.Stealth = &stealthtools.Service{
		Store: d.Store, Approvals: d.Approvals, Catalog: nil, Targets: targets,
		WinRM: nil, Attack: d.Attack, Caps: d.Caps, Now: now,
	}
	eng.Impact = &impact.Service{
		Store: d.Store, Sessions: sessionAdapter, Targets: targets, Approvals: d.Approvals,
		Attack: d.Attack, Caps: d.Caps, Now: now,
	}
	eng.InitialAccess = &initialaccess.Service{
		Store: d.Store, Approvals: d.Approvals, Targets: targets, Caps: d.Caps, Now: now,
	}
	eng.ExfilC2 = &exfittools.C2Service{
		Store: d.Store, Artifacts: d.Artifacts, Approvals: d.Approvals, Targets: targets,
		Attack: d.Attack, Caps: d.Caps, Sessions: &c2SessionAdapter{sessionAdapter}, Now: now,
	}
	collector := &detection.Collector{
		Store: d.Store, Artifacts: d.Artifacts, Targets: targets, Now: now,
	}
	eng.Coverage = &detection.Runner{
		Store: d.Store, Artifacts: d.Artifacts, Targets: targets, Collector: collector,
		Approvals: d.Approvals, Caps: d.Caps, Now: now,
	}
}

// sessionAdapter implements collection.SessionService, impact.SessionExec and
// the C2 upload/delete adapter through the durable U1 session_op queue.
type sessionAdapter struct {
	st   *store.Store
	arts *artifacts.Store
	eng  *engine.Engine
	now  func() time.Time
}

func (a *sessionAdapter) GetSession(ctx context.Context, id string) (*domain.Session, error) {
	return a.st.GetSession(ctx, id)
}

func (a *sessionAdapter) createActionAndEnqueue(ctx context.Context, action, sessionID, runID, nodeID, approvalID, inputJSON string, op engine.SessionOpPayload) (string, error) {
	actionID := uuid.NewString()
	now := a.now().UTC()
	if err := a.st.CreateSessionAction(ctx, domain.SessionAction{
		ID: actionID, SessionID: sessionID, RunID: runID, NodeID: nodeID,
		ApprovalID: approvalID, Action: action, InputJSON: inputJSON,
		Status: domain.SessionActionPending, CreatedAt: now,
	}); err != nil {
		return "", err
	}
	op.SessionID = sessionID
	op.ActionID = actionID
	if _, err := a.eng.EnqueueSessionOp(ctx, op); err != nil {
		return "", err
	}
	return actionID, nil
}

func (a *sessionAdapter) EnqueueSessionOp(ctx context.Context, req collection.SessionOpRequest) (string, error) {
	input, err := json.Marshal(map[string]any{"path": req.RemotePath})
	if err != nil {
		return "", err
	}
	return a.createActionAndEnqueue(ctx, "file_download", req.SessionID, req.RunID, req.NodeID,
		req.ApprovalID, string(input), engine.SessionOpPayload{
			Op: engine.SessionOpFileDownload, ApprovalID: req.ApprovalID, ApprovalHash: req.ApprovalHash,
		})
}

func (a *sessionAdapter) waitAction(ctx context.Context, sessionID, actionID string, timeout time.Duration) (domain.SessionAction, error) {
	deadline := time.Now().Add(timeout)
	for {
		actions, err := a.st.ListSessionActionsBySession(ctx, sessionID)
		if err == nil {
			for _, act := range actions {
				if act.ID != actionID {
					continue
				}
				switch act.Status {
				case domain.SessionActionDone:
					return act, nil
				case domain.SessionActionFailed, domain.SessionActionDenied:
					return act, fmt.Errorf("session action %s %s: %s", actionID, act.Status, act.Error)
				}
			}
		}
		if time.Now().After(deadline) {
			return domain.SessionAction{}, fmt.Errorf("timed out waiting for session action %s", actionID)
		}
		select {
		case <-ctx.Done():
			return domain.SessionAction{}, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// ExecImpact implements impact.SessionExec with fixed argv through a U1
// session exec action and returns the stdout artifact content.
func (a *sessionAdapter) ExecImpact(ctx context.Context, req impact.SessionExecRequest) (impact.SessionExecResult, error) {
	input, err := json.Marshal(map[string]any{"cmd": req.Argv})
	if err != nil {
		return impact.SessionExecResult{}, err
	}
	actionID, err := a.createActionAndEnqueue(ctx, "exec", req.SessionID, req.RunID, req.NodeID,
		"", string(input), engine.SessionOpPayload{Op: engine.SessionOpExec})
	if err != nil {
		return impact.SessionExecResult{}, err
	}
	act, err := a.waitAction(ctx, req.SessionID, actionID, 30*time.Second)
	if err != nil {
		return impact.SessionExecResult{ExitCode: 1, Output: err.Error()}, nil
	}
	out := ""
	if strings.TrimSpace(act.OutputArtifactID) != "" {
		if data, _, rerr := a.arts.Read(ctx, act.OutputArtifactID, 1<<20); rerr == nil {
			out = string(data)
		}
	}
	return impact.SessionExecResult{ExitCode: 0, Output: out}, nil
}

type c2SessionAdapter struct{ a *sessionAdapter }

func (c *c2SessionAdapter) GetSession(ctx context.Context, id string) (*domain.Session, error) {
	return c.a.GetSession(ctx, id)
}

func (c *c2SessionAdapter) UploadArtifact(ctx context.Context, req exfittools.C2UploadRequest) (string, error) {
	rel := strings.TrimPrefix(strings.TrimSpace(req.RemotePath), "/")
	if rel == "" || strings.Contains(rel, "..") {
		return "", errors.New("exfil_c2_send: invalid remote path")
	}
	input, err := json.Marshal(map[string]any{"path": rel, "artifact_id": req.ArtifactID})
	if err != nil {
		return "", err
	}
	actionID, err := c.a.createActionAndEnqueue(ctx, "file_upload", req.SessionID, req.RunID, req.NodeID,
		"", string(input), engine.SessionOpPayload{Op: engine.SessionOpFileUpload})
	if err != nil {
		return "", err
	}
	if _, err := c.a.waitAction(ctx, req.SessionID, actionID, 30*time.Second); err != nil {
		return "", err
	}
	return actionID, nil
}

func (c *c2SessionAdapter) DeleteRemoteFile(ctx context.Context, req exfittools.C2DeleteRequest) (string, error) {
	input, err := json.Marshal(map[string]any{"cmd": []string{"rm", "-f", req.RemotePath}})
	if err != nil {
		return "", err
	}
	actionID, err := c.a.createActionAndEnqueue(ctx, "exec", req.SessionID, req.RunID, req.NodeID,
		"", string(input), engine.SessionOpPayload{Op: engine.SessionOpExec})
	if err != nil {
		return "", err
	}
	if _, err := c.a.waitAction(ctx, req.SessionID, actionID, 30*time.Second); err != nil {
		return "", err
	}
	return actionID, nil
}
