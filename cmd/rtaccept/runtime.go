package main

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"pwnix/internal/domain"
)

type sessionRecord struct {
	ID          string `json:"id"`
	Status      string `json:"status"`
	Provider    string `json:"provider"`
	Kind        string `json:"kind"`
	ContainerID string `json:"container_id"`
	NetworkID   string `json:"network_id"`
	SegmentID   string `json:"segment_id"`
}

type sessionActionRecord struct {
	ID               string `json:"id"`
	Action           string `json:"action"`
	Status           string `json:"status"`
	OutputArtifactID string `json:"output_artifact_id"`
	Error            string `json:"error"`
}

func runtimeImage() string {
	if v := strings.TrimSpace(os.Getenv("PWNIX_ACCEPTANCE_RUNTIME_IMAGE")); v != "" {
		return v
	}
	return "alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"
}

// doStepUp performs one API request and, on a 409 step_up_required response,
// approves the server-created approval and retries once with the bound
// approval id/hash. It never approves a different action; the hash binds the
// exact request payload.
func (r *Runner) doStepUp(ctx context.Context, method, path string, body map[string]any, out any) error {
	if r == nil || r.Client == nil {
		return fmt.Errorf("rtaccept: api client is not configured")
	}
	err := r.Client.Do(ctx, method, path, body, out)
	apiErr, ok := err.(*APIError)
	if !ok || apiErr.Status != http.StatusConflict || apiErr.Code != "step_up_required" || apiErr.ApprovalID == "" || apiErr.ApprovalHash == "" {
		return err
	}
	var decided struct {
		Status string `json:"status"`
	}
	if err := r.Client.Do(ctx, http.MethodPost, "/api/v1/approvals/"+url.PathEscape(apiErr.ApprovalID)+"/approve", map[string]any{"reason": "rtaccept acceptance step-up"}, &decided); err != nil {
		return fmt.Errorf("step-up approve: %s", r.Client.sanitizeError(err.Error()))
	}
	retry := map[string]any{}
	for k, v := range body {
		retry[k] = v
	}
	retry["approval_id"] = apiErr.ApprovalID
	retry["approval_hash"] = apiErr.ApprovalHash
	return r.Client.Do(ctx, method, path, retry, out)
}

func (r *Runner) pollSessionStatus(ctx context.Context, engagementID, sessionID string) (sessionRecord, error) {
	deadline := time.Now().Add(r.pollTimeout())
	for {
		var list struct {
			Data []sessionRecord `json:"data"`
		}
		if err := r.Client.Do(ctx, http.MethodGet, "/api/v1/sessions?engagement_id="+url.QueryEscape(engagementID), nil, &list); err != nil {
			return sessionRecord{}, fmt.Errorf("list sessions: %s", r.Client.sanitizeError(err.Error()))
		}
		for _, s := range list.Data {
			if s.ID != sessionID {
				continue
			}
			if s.Status == "running" || s.Status == "cleaned" || s.Status == "failed" || s.Status == "stopped" {
				return s, nil
			}
		}
		if time.Now().After(deadline) {
			return sessionRecord{}, fmt.Errorf("session status poll timed out")
		}
		if err := sleepCtx(ctx, r.pollInterval()); err != nil {
			return sessionRecord{}, err
		}
	}
}

func (r *Runner) pollSessionAction(ctx context.Context, sessionID, actionID string) (sessionActionRecord, error) {
	deadline := time.Now().Add(r.pollTimeout())
	for {
		var list struct {
			Data []sessionActionRecord `json:"data"`
		}
		if err := r.Client.Do(ctx, http.MethodGet, "/api/v1/sessions/"+url.PathEscape(sessionID)+"/actions", nil, &list); err != nil {
			return sessionActionRecord{}, fmt.Errorf("list session actions: %s", r.Client.sanitizeError(err.Error()))
		}
		for _, a := range list.Data {
			if a.ID != actionID {
				continue
			}
			if a.Status == "done" || a.Status == "failed" || a.Status == "denied" {
				return a, nil
			}
		}
		if time.Now().After(deadline) {
			return sessionActionRecord{}, fmt.Errorf("session action poll timed out")
		}
		if err := sleepCtx(ctx, r.pollInterval()); err != nil {
			return sessionActionRecord{}, err
		}
	}
}

func (r *Runner) pollInterval() time.Duration {
	if r != nil && r.PollInterval > 0 {
		return r.PollInterval
	}
	return 200 * time.Millisecond
}

func (r *Runner) pollTimeout() time.Duration {
	if r != nil && r.PollTimeout > 0 {
		return r.PollTimeout
	}
	if r != nil && r.Timeout > 0 {
		return r.Timeout
	}
	return 30 * time.Second
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (r *Runner) createSessionWithApproval(ctx context.Context, engagementID string) (sessionRecord, error) {
	body := map[string]any{
		"engagement_id": engagementID,
		"kind":          "shell",
		"image_ref":     runtimeImage(),
		"provider":      "container",
		"metadata":      map[string]any{},
	}
	var created struct {
		Session sessionRecord `json:"session"`
		JobID   string        `json:"job_id"`
	}
	if err := r.doStepUp(ctx, http.MethodPost, "/api/v1/sessions", body, &created); err != nil {
		return sessionRecord{}, err
	}
	if strings.TrimSpace(created.Session.ID) == "" {
		return sessionRecord{}, fmt.Errorf("session create response missing session.id")
	}
	return created.Session, nil
}

func (r *Runner) stopSessionWithApproval(ctx context.Context, sessionID string) error {
	var out map[string]any
	if err := r.doStepUp(ctx, http.MethodPost, "/api/v1/sessions/"+url.PathEscape(sessionID)+"/stop", map[string]any{}, &out); err != nil {
		return err
	}
	return nil
}

func (r *Runner) submitSessionAction(ctx context.Context, sessionID string, body map[string]any) (string, error) {
	var resp struct {
		Action   sessionActionRecord `json:"action"`
		ActionID string              `json:"action_id"`
		JobID    string              `json:"job_id"`
	}
	if err := r.doStepUp(ctx, http.MethodPost, "/api/v1/sessions/"+url.PathEscape(sessionID)+"/actions", body, &resp); err != nil {
		return "", err
	}
	id := strings.TrimSpace(resp.Action.ID)
	if id == "" {
		id = strings.TrimSpace(resp.ActionID)
	}
	if id == "" {
		return "", fmt.Errorf("session action response missing action id")
	}
	return id, nil
}

// runSessionScriptFlow creates an approval-gated shell session, executes a
// benign command (and optionally uploads/executes a helper script), verifies
// action completion and always stops/cleans the session.
func (r *Runner) runSessionScriptFlow(ctx context.Context, eng EngagementEvidence, script bool) Check {
	name := "session_runtime"
	if script {
		name = "script_execution"
	}
	c := Check{Name: name}
	if r == nil || r.Client == nil {
		c.Status = CheckFail
		c.Detail = "api client is not configured"
		return c
	}
	if strings.TrimSpace(eng.EngagementID) == "" {
		var err error
		eng, err = r.resolveEngagement(ctx, eng)
		if err != nil {
			c.Status = CheckFail
			c.Detail = err.Error()
			return c
		}
	}
	sess, err := r.createSessionWithApproval(ctx, eng.EngagementID)
	if err != nil {
		c.Status = CheckSkip
		c.Detail = "runtime_unavailable: session create failed: " + r.Client.sanitizeError(err.Error())
		if r.RequireLive {
			c.Status = CheckFail
		}
		return c
	}
	stopped := false
	defer func() {
		if !stopped && sess.ID != "" {
			_ = r.stopSessionWithApproval(context.Background(), sess.ID)
		}
	}()
	status, err := r.pollSessionStatus(ctx, eng.EngagementID, sess.ID)
	if err != nil {
		c.Status = CheckFail
		c.Detail = err.Error()
		return c
	}
	if status.Status != "running" {
		c.Status = CheckSkip
		c.Detail = fmt.Sprintf("runtime_unavailable: session status=%s provider=%s", status.Status, status.Provider)
		if r.RequireLive {
			c.Status = CheckFail
		}
		_ = r.stopSessionWithApproval(ctx, sess.ID)
		return c
	}
	actionIDs := []string{}
	if script {
		uploadBody := map[string]any{
			"action":  "file_upload",
			"path":    "rtaccept-helper.sh",
			"content": "#!/bin/sh\nid\n",
		}
		uploadID, err := r.submitSessionAction(ctx, sess.ID, uploadBody)
		if err != nil {
			c.Status = CheckFail
			c.Detail = "script upload action failed: " + r.Client.sanitizeError(err.Error())
			return c
		}
		actionIDs = append(actionIDs, uploadID)
		uploadAct, err := r.pollSessionAction(ctx, sess.ID, uploadID)
		if err != nil || uploadAct.Status != "done" {
			c.Status = CheckFail
			c.Detail = fmt.Sprintf("script upload action status=%s err=%s", uploadAct.Status, uploadAct.Error)
			return c
		}
		execBody := map[string]any{"action": "exec", "command": []string{"sh", "rtaccept-helper.sh"}}
		execID, err := r.submitSessionAction(ctx, sess.ID, execBody)
		if err != nil {
			c.Status = CheckFail
			c.Detail = "script exec action failed: " + r.Client.sanitizeError(err.Error())
			return c
		}
		actionIDs = append(actionIDs, execID)
		execAct, err := r.pollSessionAction(ctx, sess.ID, execID)
		if err != nil || execAct.Status != "done" {
			c.Status = CheckFail
			c.Detail = fmt.Sprintf("script exec action status=%s err=%s", execAct.Status, execAct.Error)
			return c
		}
		if strings.TrimSpace(execAct.OutputArtifactID) == "" {
			c.Status = CheckFail
			c.Detail = "script exec action completed without output artifact"
			return c
		}
	} else {
		execBody := map[string]any{"action": "exec", "command": []string{"id"}}
		execID, err := r.submitSessionAction(ctx, sess.ID, execBody)
		if err != nil {
			c.Status = CheckFail
			c.Detail = "session exec action failed: " + r.Client.sanitizeError(err.Error())
			return c
		}
		actionIDs = append(actionIDs, execID)
		execAct, err := r.pollSessionAction(ctx, sess.ID, execID)
		if err != nil || execAct.Status != "done" {
			c.Status = CheckFail
			c.Detail = fmt.Sprintf("session exec action status=%s err=%s", execAct.Status, execAct.Error)
			return c
		}
	}
	// Cleanup: stop and observe cleaned/stopped. A clean teardown is required.
	if err := r.stopSessionWithApproval(ctx, sess.ID); err != nil {
		c.Status = CheckFail
		c.Detail = "session stop failed: " + r.Client.sanitizeError(err.Error())
		return c
	}
	stopped = true
	deadline := time.Now().Add(r.pollTimeout())
	finalStatus := ""
	for {
		var list struct {
			Data []sessionRecord `json:"data"`
		}
		if err := r.Client.Do(ctx, http.MethodGet, "/api/v1/sessions?engagement_id="+url.QueryEscape(eng.EngagementID), nil, &list); err != nil {
			c.Status = CheckFail
			c.Detail = "session cleanup list failed: " + r.Client.sanitizeError(err.Error())
			return c
		}
		for _, s := range list.Data {
			if s.ID == sess.ID {
				finalStatus = s.Status
				if s.Status == "cleaned" || s.Status == "stopped" {
					c.Status = CheckPass
					c.Detail = fmt.Sprintf("session provider=%s container=%t actions=%d status=%s; no host execution", status.Provider, status.ContainerID != "", len(actionIDs), finalStatus)
					return c
				}
			}
		}
		if finalStatus == "" {
			// Session row removed after cleanup is also clean.
			c.Status = CheckPass
			c.Detail = fmt.Sprintf("session provider=%s actions=%d removed after cleanup", status.Provider, len(actionIDs))
			return c
		}
		if time.Now().After(deadline) {
			c.Status = CheckFail
			c.Detail = "session cleanup poll timed out; last status=" + finalStatus
			return c
		}
		if err := sleepCtx(ctx, r.pollInterval()); err != nil {
			c.Status = CheckFail
			c.Detail = err.Error()
			return c
		}
	}
}

// CheckSessionRuntime verifies approval-gated session creation, benign command
// execution and cleanup against the lab stack.
func (r *Runner) CheckSessionRuntime(ctx context.Context, eng EngagementEvidence) Check {
	return r.runSessionScriptFlow(ctx, eng, false)
}

// CheckScriptExecution verifies a helper script uploaded to the sandbox
// session, executed through approval, with output artifact and cleanup.
func (r *Runner) CheckScriptExecution(ctx context.Context, eng EngagementEvidence) Check {
	return r.runSessionScriptFlow(ctx, eng, true)
}

func approveLabActionsEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("PWNIX_OWASP_APPROVE_LAB_ACTIONS"))) {
	case "1", "true", "yes":
		return true
	}
	return false
}

type pendingLabApproval struct {
	ID           string `json:"id"`
	RunID        string `json:"run_id"`
	EngagementID string `json:"engagement_id"`
	ApprovalKind string `json:"approval_kind"`
	Status       string `json:"status"`
}

// approvePendingLabApprovals explicitly decides pending tool-invocation
// approvals for the acceptance-created lab run through the normal approval
// API (never direct DB writes, never outside the run's engagement). This is
// opt-in via PWNIX_OWASP_APPROVE_LAB_ACTIONS=1 and every decision is recorded
// in the hash-chained approval audit timeline.
func (r *Runner) approvePendingLabApprovals(ctx context.Context, runID, engagementID string) (int, error) {
	if r == nil || r.Client == nil {
		return 0, fmt.Errorf("rtaccept: api client is not configured")
	}
	runID = strings.TrimSpace(runID)
	engagementID = strings.TrimSpace(engagementID)
	if runID == "" || engagementID == "" {
		return 0, nil
	}
	var resp struct {
		Data []pendingLabApproval `json:"data"`
	}
	path := "/api/v1/approvals?status=pending&engagement_id=" + url.QueryEscape(engagementID)
	if err := r.Client.Do(ctx, http.MethodGet, path, nil, &resp); err != nil {
		return 0, fmt.Errorf("rtaccept: list pending approvals failed: %s", r.Client.sanitizeError(err.Error()))
	}
	approved := 0
	for _, a := range resp.Data {
		if strings.TrimSpace(a.RunID) != runID ||
			strings.TrimSpace(a.EngagementID) != engagementID ||
			strings.TrimSpace(a.ApprovalKind) != string(domain.ApprovalKindToolInvocation) ||
			strings.TrimSpace(a.Status) != string(domain.ApprovalPending) {
			continue
		}
		if approved >= 50 {
			return approved, fmt.Errorf("rtaccept: too many pending lab approvals for run %s", runID)
		}
		if err := r.Client.Do(ctx, http.MethodPost, "/api/v1/approvals/"+url.PathEscape(a.ID)+"/approve",
			map[string]any{"reason": "rtaccept local OWASP lab acceptance approval"}, nil); err != nil {
			return approved, fmt.Errorf("rtaccept: approve lab tool action failed: %s", r.Client.sanitizeError(err.Error()))
		}
		approved++
	}
	return approved, nil
}

// waitRunCompleted waits for the acceptance run to finish and requires a
// successful completed status so a failed planner/worker run cannot be hidden
// behind deterministic report/PoC checks.
func (r *Runner) waitRunCompleted(ctx context.Context, runID string) error {
	status, err := r.waitRunTerminal(ctx, runID)
	if err != nil {
		return err
	}
	if status != "completed" {
		return fmt.Errorf("rtaccept: run %s terminal status=%s", runID, status)
	}
	return nil
}

// waitRunTerminal waits for a run to reach a terminal state before report/PoC
// freshness checks so the report input hash cannot change mid-render. When
// PWNIX_OWASP_APPROVE_LAB_ACTIONS=1, pending tool-invocation approvals for
// this lab run are explicitly approved through the approval API and the run is
// allowed to resume; every decision remains audited by the server.
func (r *Runner) waitRunTerminal(ctx context.Context, runID string) (string, error) {
	if r == nil || r.Client == nil {
		return "", fmt.Errorf("rtaccept: api client is not configured")
	}
	runID = strings.TrimSpace(runID)
	if runID == "" {
		return "", fmt.Errorf("rtaccept: run_id is required")
	}
	deadline := time.Now().Add(r.pollTimeout())
	pausedWithoutApproval := 0
	for {
		var run struct {
			Status       string `json:"status"`
			EngagementID string `json:"engagement_id"`
		}
		if err := r.Client.Do(ctx, http.MethodGet, "/api/v1/runs/"+url.PathEscape(runID), nil, &run); err != nil {
			return "", fmt.Errorf("rtaccept: get run failed: %s", r.Client.sanitizeError(err.Error()))
		}
		status := strings.ToLower(strings.TrimSpace(run.Status))
		if status != "paused" {
			pausedWithoutApproval = 0
		}
		switch status {
		case "completed", "failed", "stopped":
			return status, nil
		case "paused":
			if approveLabActionsEnabled() {
				approved, aerr := r.approvePendingLabApprovals(ctx, runID, run.EngagementID)
				if aerr != nil {
					return status, aerr
				}
				if approved > 0 {
					pausedWithoutApproval = 0
					if err := sleepCtx(ctx, r.pollInterval()); err != nil {
						return "", err
					}
					continue
				}
			}
			pausedWithoutApproval++
			if pausedWithoutApproval >= 3 {
				return status, fmt.Errorf("rtaccept: run %s paused without pending lab approvals (budget or non-approval pause)", runID)
			}
		}
		if time.Now().After(deadline) {
			return status, fmt.Errorf("rtaccept: run %s still active (status=%s) after wait", runID, status)
		}
		if err := sleepCtx(ctx, r.pollInterval()); err != nil {
			return "", err
		}
	}
}
