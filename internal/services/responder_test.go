package services

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/runtime"
	"pwnix/internal/store"
)

type fakeL2Provider struct {
	mu            sync.Mutex
	id            string
	calls         []string
	envs          []domain.Environment
	removed       []string
	removeCtxErrs []error
	err           error
	remErr        error
}

func (f *fakeL2Provider) EnsureL2Network(_ context.Context, engagementID, segmentID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, engagementID+":"+segmentID)
	f.envs = append(f.envs, domain.EnvironmentLab)
	if f.err != nil {
		return "", f.err
	}
	if f.id == "" {
		return "rt-l2-net", nil
	}
	return f.id, nil
}

func (f *fakeL2Provider) EnsureL2Segment(_ context.Context, engagementID, segmentID string, env domain.Environment) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, engagementID+":"+segmentID)
	f.envs = append(f.envs, env)
	if f.err != nil {
		return "", f.err
	}
	if f.id == "" {
		return "rt-l2-net", nil
	}
	return f.id, nil
}

func (f *fakeL2Provider) RemoveL2Segment(ctx context.Context, engagementID, segmentID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removed = append(f.removed, engagementID+":"+segmentID)
	f.removeCtxErrs = append(f.removeCtxErrs, ctx.Err())
	return f.remErr
}

func TestResponderProfileLabOnlyCapabilitiesL2AndHashExtraction(t *testing.T) {
	profile, ok := BuiltinRegistry().Get("responder")
	require.True(t, ok)
	require.Equal(t, domain.ServiceKindService, profile.Kind)
	require.Equal(t, "pwnix-lab-tools:local", profile.ImageRef)
	require.True(t, profile.LabOnly)
	require.True(t, profile.RequiresLabDefault)
	require.ElementsMatch(t, []string{"NET_RAW", "NET_ADMIN"}, profile.RequiresCapabilities)
	require.Equal(t, "l2_poisoning", profile.StepUpClass)
	require.ElementsMatch(t, []string{"start", "stop", "status"}, profile.AllowedActions)
	require.NoError(t, ValidateProfile(profile))

	f := newSvcFixture(t)
	// Production hard-denied even with explicit campaign rule + approval.
	prodPol, err := f.st.GetEngagementPolicy(f.ctx, "eng-prod")
	require.NoError(t, err)
	prodPol.CampaignRulesJSON = `[{"id":"prod-resp","tool":"responder","action_class":"l2_poisoning","environment":"production","decision":"auto_allow"}]`
	require.NoError(t, f.st.UpsertEngagementPolicy(f.ctx, *prodPol))
	_, err = f.manager.Create(f.ctx, CreateInput{EngagementID: "eng-prod", RunID: "run-p", Profile: "responder", SegmentID: "seg-eng-prod"})
	require.ErrorIs(t, err, ErrLabOnlyDenied)
	rows, _ := f.st.ListSessionsByEngagement(f.ctx, "eng-prod")
	require.Empty(t, rows)

	// Lab Create requires l2_poisoning approval and creates no row before it.
	_, err = f.manager.Create(f.ctx, CreateInput{EngagementID: "eng-lab", RunID: "run-r", NodeID: "n", Profile: "responder", SegmentID: "seg-eng-lab"})
	var step *StepUpRequiredError
	require.ErrorAs(t, err, &step)
	require.Equal(t, "l2_poisoning", step.Class)
	require.Empty(t, func() []domain.Session { s, _ := f.st.ListSessionsByEngagement(f.ctx, "eng-lab"); return s }())
	_, err = f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	sess, err := f.manager.Create(f.ctx, CreateInput{
		EngagementID: "eng-lab", RunID: "run-r", NodeID: "n", Profile: "responder",
		SegmentID: "seg-eng-lab", ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash,
	})
	require.NoError(t, err)
	require.Equal(t, domain.SessionKindService, sess.Kind)
	// Replay rejected.
	_, err = f.manager.Create(f.ctx, CreateInput{
		EngagementID: "eng-lab", RunID: "run-r", NodeID: "n", Profile: "responder",
		SegmentID: "seg-eng-lab", ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash,
	})
	require.Error(t, err)

	// Missing L2 provider fails closed before any runtime side effect.
	noL2 := newSvcFixture(t)
	noL2.manager.L2Provider = nil
	sNoL2 := noL2.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-nol2", NodeID: "n", Profile: "responder", SegmentID: "seg-eng-lab"})
	err = noL2.manager.Start(noL2.ctx, sNoL2.ID)
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "l2")
	require.Empty(t, noL2.rt.created)

	// Start propagates NET_RAW/NET_ADMIN to runtime.WorkloadSpec and attaches
	// the isolated L2 network created via EnsureL2Segment (lab env only).
	require.NoError(t, f.manager.Start(f.ctx, sess.ID))
	l2 := f.manager.L2Provider.(*fakeL2Provider)
	require.Equal(t, []string{"eng-lab:seg-eng-lab"}, l2.calls)
	require.Equal(t, []domain.Environment{domain.EnvironmentLab}, l2.envs)
	var spec runtime.WorkloadSpec
	for _, s := range f.rt.created {
		if s.SessionID == sess.ID {
			spec = s
		}
	}
	require.Equal(t, "l2-net-eng-lab", spec.Networks[0].SegmentID)
	require.ElementsMatch(t, []string{"NET_RAW", "NET_ADMIN"}, spec.Capabilities)
	require.ElementsMatch(t, []string{"NET_RAW", "NET_ADMIN"}, spec.AllowedCapabilities)
	require.Equal(t, domain.EnvironmentLab, spec.Environment)
	require.Equal(t, "pwnix-lab-tools:local", spec.ImageRef)
	require.NotContains(t, strings.Join(spec.Cmd, " "), "0.0.0.0")

	// Start action extracts NTLMv2 + NTLMv1 hashes to vault and redacts them
	// from output, events and action rows.
	ntlmv2Line := "ALICE::CORP:1122334455667788:0123456789abcdef0123456789abcdef:fedcba9876543210fedcba9876543210fedcba9876543210"
	ntlmv1Line := "BOB:::1122334455667788:11223344556677881122334455667788:00112233445566778899aabbccddeeff"
	f.rt.execQueue = []runtime.ExecResult{
		{ExitCode: 3, Stdout: []byte(`{"status":"stopped"}`)},
		{ExitCode: 0, Stdout: []byte("starting responder\n" + ntlmv2Line + "\n" + ntlmv1Line + "\n")},
	}
	err = f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-resp-start", Action: "start", InputJSON: `{"interface":"eth0","analyze":true}`})
	require.ErrorAs(t, err, &step)
	require.Equal(t, "l2_poisoning", step.Class)
	_, err = f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	require.NoError(t, f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-resp-start", Action: "start", InputJSON: `{"interface":"eth0","analyze":true}`, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash}))
	// Replay rejected.
	err = f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-resp-replay", Action: "start", InputJSON: `{"interface":"eth0","analyze":true}`, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash})
	require.Error(t, err)

	creds, err := f.st.ListCredentialsByEngagement(f.ctx, "eng-lab")
	require.NoError(t, err)
	foundV2, foundV1 := false, false
	for _, c := range creds {
		if c.Kind != domain.CredentialNTLMHash {
			continue
		}
		var meta map[string]any
		require.NoError(t, json.Unmarshal([]byte(c.MetadataJSON), &meta))
		if meta["source"] != "responder" {
			continue
		}
		switch meta["format"] {
		case "netntlmv2":
			foundV2 = true
			require.Equal(t, "ALICE", c.Principal)
			require.Equal(t, "CORP", c.Domain)
		case "netntlm":
			foundV1 = true
			require.Equal(t, "BOB", c.Principal)
		}
	}
	require.True(t, foundV2)
	require.True(t, foundV1)

	// Stored secret plaintext never appears in non-vault DB rows/events/actions.
	events, err := f.st.ListEventsFiltered(f.ctx, store.EventFilter{Kind: "session_action"})
	require.NoError(t, err)
	require.NotEmpty(t, events)
	actions, err := f.st.ListSessionActionsBySession(f.ctx, sess.ID)
	require.NoError(t, err)
	require.NotEmpty(t, actions)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, ntlmv2Line)
		require.NotContains(t, ev.PayloadJSON, ntlmv1Line)
	}
	for _, a := range actions {
		require.NotContains(t, a.InputJSON, ntlmv2Line)
		require.NotContains(t, a.Error, ntlmv2Line)
	}
	// No raw secret in DB file bytes in non-vault tables is verified by
	// scanning events; vault stores sealed ciphertext only.
	for _, c := range creds {
		require.NotContains(t, c.MetadataJSON, ntlmv2Line)
		require.NotEmpty(t, c.SecretEncrypted)
	}

	// Stop removes L2 network and records cleanup attestation; idempotent.
	require.NoError(t, f.manager.Stop(f.ctx, sess.ID, "test_stop"))
	require.Equal(t, []string{"eng-lab:seg-eng-lab"}, l2.removed)
	require.NoError(t, f.manager.Stop(f.ctx, sess.ID, "test_stop"))
	require.Len(t, l2.removed, 1)
	att, err := f.st.ListEventsFiltered(f.ctx, store.EventFilter{Kind: "cleanup_attestation"})
	require.NoError(t, err)
	require.NotEmpty(t, att)
	require.Contains(t, att[len(att)-1].PayloadJSON, `"residual_network_removed":true`)
	require.Contains(t, att[len(att)-1].PayloadJSON, `"listeners_stopped":true`)

	// Missing/revoked capability allowlist fails closed before row creation.
	pol, err := f.st.GetEngagementPolicy(f.ctx, "eng-lab")
	require.NoError(t, err)
	pol.AllowedCapabilitiesJSON = `["NET_RAW"]`
	require.NoError(t, f.st.UpsertEngagementPolicy(f.ctx, *pol))
	_, err = f.manager.Create(f.ctx, CreateInput{EngagementID: "eng-lab", RunID: "run-r2", Profile: "responder", SegmentID: "seg-eng-lab"})
	var denied *DeniedError
	require.ErrorAs(t, err, &denied)
	require.Contains(t, strings.ToLower(err.Error()), "capability")

}

func TestResponderStartIdempotentAndDoesNotRebind(t *testing.T) {
	f := newSvcFixture(t)
	sess := f.createWithApproval(t, CreateInput{
		EngagementID: "eng-lab", RunID: "run-resp-idem", NodeID: "n", Profile: "responder", SegmentID: "seg-eng-lab",
	})
	require.NoError(t, f.manager.Start(f.ctx, sess.ID))
	f.rt.stdout = []byte(`{"status":"running","interface":"eth0","analyze":false,"write_logs":true}` + "\n")
	approveStart := func(actionID string, input string) error {
		err := f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: actionID, Action: "start", InputJSON: input})
		var step *StepUpRequiredError
		if errors.As(err, &step) {
			_, derr := f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
			require.NoError(t, derr)
			return f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: actionID, Action: "start", InputJSON: input, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash})
		}
		return err
	}
	before := len(f.rt.execs)
	require.NoError(t, approveStart("act-resp-idem-1", `{"interface":"eth0"}`))
	require.Len(t, f.rt.execs, before+1, "start action must only query wrapper --status when container already runs it")
	last := strings.Join(f.rt.execs[len(f.rt.execs)-1], " ")
	require.Contains(t, last, "rt-responder --status")
	require.NotContains(t, last, "-I eth0", "start action must not spawn a second responder bind")
	// Second start is a pure metadata idempotent success (no extra exec).
	require.NoError(t, approveStart("act-resp-idem-2", `{"interface":"eth0"}`))
	require.Len(t, f.rt.execs, before+1)
	// Conflicting interface/mode fails closed instead of rebinding.
	err := approveStart("act-resp-idem-conflict", `{"interface":"eth1"}`)
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "already running")
}

func TestResponderStatusParseBranchesAndFailClosedStart(t *testing.T) {
	for _, tc := range []struct {
		name     string
		exitCode int
		raw      string
		want     string
		wantErr  bool
	}{
		{"running", 0, `{"status":"running","interface":"eth1","analyze":true,"write_logs":false}` + "\n", "running", false},
		{"stopped", 3, `{"status":"stopped"}` + "\n", "stopped", false},
		{"exit0 malformed", 0, "{bad", "", true},
		{"exit0 empty", 0, "", "", true},
		{"exit0 wrong status", 0, `{"status":"stopped"}`, "", true},
		{"exit3 malformed", 3, "{bad", "", true},
		{"exit3 wrong status", 3, `{"status":"running"}`, "", true},
		{"unknown exit", 1, `{"status":"running"}`, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, err := parseResponderStatus(tc.exitCode, tc.raw)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, st.Status)
		})
	}

	approveStart := func(t *testing.T, f *svcFixture, sessionID, actionID, input string) error {
		t.Helper()
		err := f.manager.Action(f.ctx, ActionRequest{SessionID: sessionID, ActionID: actionID, Action: "start", InputJSON: input})
		var step *StepUpRequiredError
		if errors.As(err, &step) {
			_, derr := f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
			require.NoError(t, derr)
			return f.manager.Action(f.ctx, ActionRequest{SessionID: sessionID, ActionID: actionID, Action: "start", InputJSON: input, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash})
		}
		return err
	}

	// Wrapper reports stopped (exit 3): start proceeds with the fixed bind argv.
	f := newSvcFixture(t)
	sess := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-resp-stopped", NodeID: "n", Profile: "responder", SegmentID: "seg-eng-lab"})
	require.NoError(t, f.manager.Start(f.ctx, sess.ID))
	f.rt.execQueue = []runtime.ExecResult{
		{ExitCode: 3, Stdout: []byte(`{"status":"stopped"}`)},
		{ExitCode: 0, Stdout: []byte("started\n")},
	}
	before := len(f.rt.execs)
	require.NoError(t, approveStart(t, f, sess.ID, "act-resp-stopped", `{"interface":"eth0"}`))
	require.Len(t, f.rt.execs, before+2)
	require.Contains(t, strings.Join(f.rt.execs[before], " "), "rt-responder --status")
	require.Contains(t, strings.Join(f.rt.execs[before+1], " "), "rt-responder -I eth0 -w")

	// Malformed/unknown status output fails closed without a second bind.
	f2 := newSvcFixture(t)
	sess2 := f2.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-resp-malformed", NodeID: "n", Profile: "responder", SegmentID: "seg-eng-lab"})
	require.NoError(t, f2.manager.Start(f2.ctx, sess2.ID))
	f2.rt.execQueue = []runtime.ExecResult{{ExitCode: 0, Stdout: []byte("{bad")}}
	before = len(f2.rt.execs)
	err := approveStart(t, f2, sess2.ID, "act-resp-malformed", `{"interface":"eth0"}`)
	require.Error(t, err)
	require.Contains(t, err.Error(), "invalid running status")
	require.Len(t, f2.rt.execs, before+1)
	require.NotContains(t, strings.Join(f2.rt.execs[before], " "), "-I eth0")
}
