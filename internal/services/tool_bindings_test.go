package services

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
)

func TestBindCreateForToolValidationAndNoSideEffects(t *testing.T) {
	f := newSvcFixture(t)
	input := CreateInput{
		EngagementID: "eng-lab", RunID: "run-bind-create", NodeID: "node-bind",
		Profile: "sliver", SegmentID: "seg-eng-lab",
	}
	binding, err := f.manager.BindCreateForTool(f.ctx, input)
	require.NoError(t, err)
	require.Equal(t, "sliver", binding.Profile.Name)
	require.Len(t, binding.Hash, 64)
	require.True(t, json.Valid(binding.CanonicalJSON))

	sessions, err := f.st.ListSessionsByEngagement(f.ctx, "eng-lab")
	require.NoError(t, err)
	require.Empty(t, sessions, "bind must not create a session")
	approvals, err := f.st.ListApprovalsByRun(f.ctx, input.RunID)
	require.NoError(t, err)
	require.Empty(t, approvals, "bind must not request or consume an approval")
	cleanups, err := f.st.ListCleanupActionsByRun(f.ctx, input.RunID)
	require.NoError(t, err)
	require.Empty(t, cleanups, "bind must not create a cleanup action")
	sessionsCap, err := f.st.GetCapCounter(f.ctx, "eng-lab", input.RunID, domain.CapMetricSessions)
	require.NoError(t, err)
	require.Zero(t, sessionsCap, "bind must not reserve sessions cap")

	// Manager.Create must compute the same step-up approval hash.
	_, err = f.manager.Create(f.ctx, input)
	var step *StepUpRequiredError
	require.ErrorAs(t, err, &step)
	require.Equal(t, binding.Hash, step.ApprovalHash)
	_, err = f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	input.ApprovalID, input.ApprovalHash = step.ApprovalID, binding.Hash
	sess, err := f.manager.Create(f.ctx, input)
	require.NoError(t, err)
	require.NotNil(t, sess)
	require.Equal(t, "seg-eng-lab", sess.SegmentID)

	badInputs := []CreateInput{
		{EngagementID: "eng-lab", Profile: "missing-profile", SegmentID: "seg-eng-lab"},
		{EngagementID: "", Profile: "sliver", SegmentID: "seg-eng-lab"},
		{EngagementID: "eng-lab", Profile: "sliver"},
		{EngagementID: "eng-lab", Profile: "sliver", SegmentID: "seg-eng-prod"},
		{EngagementID: "missing-eng", Profile: "sliver", SegmentID: "seg-eng-lab"},
	}
	for _, bad := range badInputs {
		_, err := f.manager.BindCreateForTool(f.ctx, bad)
		require.Error(t, err, "%+v", bad)
	}
	sessions, err = f.st.ListSessionsByEngagement(f.ctx, "eng-lab")
	require.NoError(t, err)
	require.Len(t, sessions, 1, "failed binds must not create sessions")
}

func TestBindActionForToolValidationAndProfileAllowedActions(t *testing.T) {
	f := newSvcFixture(t)
	sess := f.createWithApproval(t, CreateInput{
		EngagementID: "eng-lab", RunID: "run-bind-action", NodeID: "node-bind",
		Profile: "sliver", SegmentID: "seg-eng-lab",
	})
	require.NoError(t, f.manager.Start(f.ctx, sess.ID))
	approvalsBefore, err := f.st.ListApprovalsByRun(f.ctx, "run-bind-action")
	require.NoError(t, err)
	require.Len(t, approvalsBefore, 1, "seed creation approval only")

	binding, err := f.manager.BindActionForTool(f.ctx, sess.ID, "exec", `{"cmd":["version"]}`, "")
	require.NoError(t, err)
	require.Equal(t, sess.ID, binding.SessionID)
	require.Equal(t, "exec", binding.Action)
	require.Len(t, binding.Hash, 64)
	require.True(t, json.Valid(binding.CanonicalJSON))
	require.Contains(t, binding.SanitizedInputJSON, `"cmd":["version"]`)
	approvalsAfter, err := f.st.ListApprovalsByRun(f.ctx, "run-bind-action")
	require.NoError(t, err)
	require.Len(t, approvalsAfter, len(approvalsBefore), "bind must not request/consume approvals")
	actions, err := f.st.ListSessionActionsBySession(f.ctx, sess.ID)
	require.NoError(t, err)
	require.Empty(t, actions, "bind must not create action rows")
	actionsCap, err := f.st.GetCapCounter(f.ctx, "eng-lab", "run-bind-action", domain.CapMetricActions)
	require.NoError(t, err)
	require.Zero(t, actionsCap, "bind must not reserve actions cap")

	// Invalid actions/schemas/unknown fields are rejected before side effects.
	for _, tc := range []struct {
		action string
		input  string
	}{
		{"route", `{}`},
		{"exec", `{}`},
		{"exec", `{"cmd":[]}`},
		{"exec", `{"cmd":["version"],"unknown":1}`},
		{"list_sessions", `{"unexpected":1}`},
	} {
		_, err := f.manager.BindActionForTool(f.ctx, sess.ID, tc.action, tc.input, "")
		require.Error(t, err, "%s %s", tc.action, tc.input)
	}

	// Direct Manager.Action also enforces profile.AllowedActions (not only
	// HandleOp/BindActionForTool). Mutate the test registry to create an
	// inconsistent profile where exec has a schema but is not allowlisted.
	reg := f.manager.Registry
	profile, ok := reg.Get("sliver")
	require.True(t, ok)
	var filtered []string
	for _, a := range profile.AllowedActions {
		if a != "exec" {
			filtered = append(filtered, a)
		}
	}
	profile.AllowedActions = filtered
	reg.profiles["sliver"] = profile

	_, err = f.manager.BindActionForTool(f.ctx, sess.ID, "exec", `{"cmd":["version"]}`, "")
	var denied *DeniedError
	require.ErrorAs(t, err, &denied)
	require.Contains(t, err.Error(), "allowlisted")
	err = f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-not-allowed", Action: "exec", InputJSON: `{"cmd":["version"]}`})
	require.ErrorAs(t, err, &denied)
	require.Contains(t, err.Error(), "allowlisted")
	approvalsAfter, err = f.st.ListApprovalsByRun(f.ctx, "run-bind-action")
	require.NoError(t, err)
	require.Len(t, approvalsAfter, len(approvalsBefore), "denied action must not create approvals")
}

func TestBindActionForToolFileUploadArtifactRefAndDirectAction(t *testing.T) {
	f := newSvcFixture(t)
	artStore := &artifacts.Store{
		Records: f.st, Dir: filepath.Join(t.TempDir(), "artifacts"),
		Now: func() time.Time { return f.now },
	}
	f.manager.Artifacts = artStore
	for _, r := range []domain.Run{
		{ID: "run-upload-lab", EngagementID: "eng-lab", Goal: "upload", Origin: domain.OriginAPI, Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: f.now, StartedAt: f.now},
		{ID: "run-upload-prod", EngagementID: "eng-prod", Goal: "upload", Origin: domain.OriginAPI, Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: f.now, StartedAt: f.now},
	} {
		require.NoError(t, f.st.CreateRun(f.ctx, r))
	}
	sess := f.createWithApproval(t, CreateInput{
		EngagementID: "eng-lab", RunID: "run-upload-lab", NodeID: "node-upload",
		Profile: "sliver", SegmentID: "seg-eng-lab",
	})
	require.NoError(t, f.manager.Start(f.ctx, sess.ID))

	const sentinel = "DirectUploadSentinelValue!"
	art, err := artStore.Put(f.ctx, "run-upload-lab", "upload", domain.ArtifactUntrusted, "text/plain", []byte(sentinel+" upload"))
	require.NoError(t, err)
	input := fmt.Sprintf(`{"path":"notes/upload.txt","artifact_id":%q,"artifact_sha256":%q}`, art.ID, art.SHA256)
	binding, err := f.manager.BindActionForTool(f.ctx, sess.ID, "file_upload", input, "")
	require.NoError(t, err)
	require.NotContains(t, binding.SanitizedInputJSON, sentinel)
	require.Contains(t, binding.SanitizedInputJSON, "[REDACTED sha256=")
	actions, err := f.st.ListSessionActionsBySession(f.ctx, sess.ID)
	require.NoError(t, err)
	require.Empty(t, actions)

	err = f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-artifact-upload", Action: "file_upload", InputJSON: input})
	var step *StepUpRequiredError
	require.ErrorAs(t, err, &step)
	require.Equal(t, binding.Hash, step.ApprovalHash)
	rawApproval, err := f.st.GetApproval(f.ctx, step.ApprovalID)
	require.NoError(t, err)
	require.NotContains(t, rawApproval.ProposedActionJSON, sentinel)

	// Unowned, foreign and hash-tampered artifacts fail closed before approval.
	unowned, err := artStore.Put(f.ctx, "", "unowned", domain.ArtifactUntrusted, "text/plain", []byte("unowned"))
	require.NoError(t, err)
	foreign, err := artStore.Put(f.ctx, "run-upload-prod", "foreign", domain.ArtifactUntrusted, "text/plain", []byte("foreign"))
	require.NoError(t, err)
	var denied *DeniedError
	for _, badInput := range []string{
		fmt.Sprintf(`{"path":"notes/x.txt","artifact_id":%q}`, unowned.ID),
		fmt.Sprintf(`{"path":"notes/x.txt","artifact_id":%q}`, foreign.ID),
		fmt.Sprintf(`{"path":"notes/x.txt","artifact_id":%q,"artifact_sha256":%q}`, art.ID, strings.Repeat("0", 64)),
		fmt.Sprintf(`{"path":"notes/x.txt","artifact_id":%q,"content":"raw"}`, art.ID),
		fmt.Sprintf(`{"path":"notes/x.txt","artifact_id":%q,"unknown":1}`, art.ID),
	} {
		_, err := f.manager.BindActionForTool(f.ctx, sess.ID, "file_upload", badInput, "")
		require.Error(t, err, badInput)
		err = f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-bad-upload", Action: "file_upload", InputJSON: badInput})
		require.Error(t, err, badInput)
	}
	_, err = f.manager.BindActionForTool(f.ctx, sess.ID, "file_upload", fmt.Sprintf(`{"path":"notes/x.txt","artifact_id":%q}`, unowned.ID), "")
	require.ErrorAs(t, err, &denied)
	_, err = f.manager.BindActionForTool(f.ctx, sess.ID, "file_upload", fmt.Sprintf(`{"path":"notes/x.txt","artifact_id":%q}`, foreign.ID), "")
	require.ErrorAs(t, err, &denied)
	require.Contains(t, err.Error(), "another engagement")

	// Approve and execute direct Manager.Action with artifact ref; content is
	// resolved in memory and sanitized approval/action rows retain no raw bytes.
	_, err = f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	require.NoError(t, f.manager.Action(f.ctx, ActionRequest{
		SessionID: sess.ID, ActionID: "act-artifact-upload", Action: "file_upload",
		InputJSON: input, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash,
	}))
	uploaded := false
	for path, data := range f.rt.files {
		if strings.Contains(path, "notes/upload.txt") {
			uploaded = true
			require.Contains(t, string(data), sentinel)
		}
	}
	require.True(t, uploaded, "uploaded file content must reach runtime")
	actions, err = f.st.ListSessionActionsBySession(f.ctx, sess.ID)
	require.NoError(t, err)
	require.Len(t, actions, 1)
	require.NotContains(t, actions[0].InputJSON, sentinel)
	require.Contains(t, actions[0].InputJSON, "[REDACTED sha256=")
}
