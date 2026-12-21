package services

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/attack"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

func TestSliverProfileContract(t *testing.T) {
	reg := BuiltinRegistry()
	p, ok := reg.Get("sliver")
	require.True(t, ok)
	require.Equal(t, "sliver", p.Name)
	require.Equal(t, domain.ServiceKindC2, p.Kind)
	require.Equal(t, domain.SessionProviderDind, p.Provider)
	require.Equal(t, "pwnix-lab-sliver:local", p.ImageRef)
	require.Equal(t, 60, p.TTLMinutes)
	require.False(t, p.LabOnly)
	require.True(t, p.RequiresLabDefault)
	require.Equal(t, "c2_listener", p.StepUpClass)
	require.Equal(t, "lab-isolated", p.LabProfile)
	require.Empty(t, p.PortsJSON, "sliver must not publish host/public ports")
	require.Contains(t, p.LicenseNote, "GPL-3.0")
	require.Contains(t, p.RotationJSON, "token")
	require.ElementsMatch(t, []string{
		"start", "health", "rotate", "stop", "exec", "file_upload", "file_download",
		"listener", "list_sessions", "version",
	}, p.AllowedActions)
	// No secret-looking env or command values; credentials are sealed at
	// runtime into the vault and injected via SecretBindings only.
	for k, v := range p.Env {
		require.NotContains(t, strings.ToLower(k), "secret")
		require.NotContains(t, strings.ToLower(k), "token")
		require.NotContains(t, strings.ToLower(k), "password")
		require.NotContains(t, strings.ToLower(v), "secret")
	}
	var listenerSpec domain.ServiceActionSpec
	for _, a := range p.Actions {
		require.NotEmpty(t, a.InputSchema, a.Name)
		if a.Name == "listener" {
			listenerSpec = a
		}
	}
	require.Equal(t, "high", listenerSpec.Risk)
	require.True(t, listenerSpec.RequiresApproval)
	require.Equal(t, "c2_listener", listenerSpec.ApprovalClass)
	var schema map[string]any
	require.NoError(t, json.Unmarshal(listenerSpec.InputSchema, &schema))
	require.Equal(t, false, schema["additionalProperties"])
	props := schema["properties"].(map[string]any)
	for _, forbidden := range []string{"lhost", "host", "bind", "bind_address", "public", "0.0.0.0"} {
		require.NotContains(t, props, forbidden, "listener schema must not accept %s", forbidden)
	}
	require.ElementsMatch(t, []any{"mtls", "http", "https", "dns"}, props["protocol"].(map[string]any)["enum"])
	require.Equal(t, float64(1024), props["port"].(map[string]any)["minimum"])
	require.Equal(t, float64(65535), props["port"].(map[string]any)["maximum"])
	// Strict schema rejects unknown/host fields.
	_, err := ValidateActionInput(listenerSpec.InputSchema, `{"op":"start","protocol":"http","port":8080,"lhost":"0.0.0.0"}`)
	require.Error(t, err)
	// The action set remains fixed; arbitrary commands are rejected by the
	// sliver exec allowlist.
	for _, cmd := range [][]string{
		{"/usr/local/bin/sliver-server", "operator", "--lhost", "0.0.0.0", "--lport", "4444"},
		{"/usr/local/bin/sliver-server", "operator", "--lhost", "127.0.0.1"},
		{"/bin/sh", "-c", "id"},
		{"sliver-server", "generate", "--mtls"},
	} {
		require.Error(t, validateSliverExecCommand(cmd), "%v", cmd)
	}
	for _, cmd := range [][]string{
		{"list", "sessions"}, {"list", "listeners"}, {"version"}, {"help"},
		{"/usr/local/bin/sliver-server", "version"},
		{"/usr/local/bin/sliver-server", "operator", "--list-sessions"},
	} {
		require.NoError(t, validateSliverExecCommand(cmd), "%v", cmd)
	}
}

func TestSliverListenerApprovalRedactionAndTeardown(t *testing.T) {
	f := newSvcFixture(t)
	f.manager.Attack = attack.NewRecorder(f.st, func() time.Time { return f.now })
	// Seed a scope rule so scope enforcement data exists for the engagement.
	require.NoError(t, f.st.AddScopeRule(f.ctx, domain.ScopeRule{
		ID: "sliver-scope", EngagementID: "eng-lab", Type: domain.ScopeCIDR,
		Value: "10.10.0.0/24", CreatedAt: f.now,
	}))
	sess := f.createWithApproval(t, CreateInput{
		EngagementID: "eng-lab", RunID: "run-sliver", NodeID: "node-sliver",
		Profile: "sliver", SegmentID: "seg-eng-lab",
	})
	require.NoError(t, f.manager.Start(f.ctx, sess.ID))
	started, err := f.st.GetSession(f.ctx, sess.ID)
	require.NoError(t, err)
	require.Equal(t, domain.SessionStatusRunning, started.Status)
	require.NotEmpty(t, started.ContainerID)
	// No host/public port publication fields on the session/spec.
	require.NotContains(t, strings.ToLower(started.MetadataJSON), `"ports":["0.0.0.0`)
	require.NotContains(t, strings.ToLower(started.MetadataJSON), "host_port")

	// Listener start requires step-up approval and creates no side effect.
	listenerInput := `{"op":"start","protocol":"mtls","port":4444,"segment_id":"seg-eng-lab"}`
	req := ActionRequest{SessionID: sess.ID, ActionID: "act-listener", Action: "listener", InputJSON: listenerInput}
	err = f.manager.Action(f.ctx, req)
	var step *StepUpRequiredError
	require.ErrorAs(t, err, &step)
	require.Equal(t, "c2_listener", step.Class)
	require.NotEmpty(t, step.ApprovalID)
	require.Len(t, step.ApprovalHash, 64)
	require.Equal(t, []string{"c2_listener"}, step.RequiredClasses)
	execsBefore := len(f.rt.execs)
	require.Zero(t, execsBefore)

	// Approve through the U1 shared approval service; tampered hash rejected
	// without consuming; retry consumes once and binds the segment alias.
	_, err = f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "approved")
	require.NoError(t, err)
	tampered := req
	tampered.ApprovalID = step.ApprovalID
	tampered.ApprovalHash = strings.Repeat("a", 64)
	err = f.manager.Action(f.ctx, tampered)
	require.ErrorIs(t, err, approval.ErrApprovalHashMismatch)
	still, err := f.st.GetApproval(f.ctx, step.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalApproved, still.Status)
	require.True(t, still.ConsumedAt.IsZero())

	req.ApprovalID = step.ApprovalID
	req.ApprovalHash = step.ApprovalHash
	require.NoError(t, f.manager.Action(f.ctx, req))
	require.Len(t, f.rt.execs, 1)
	joined := strings.Join(f.rt.execs[0], " ")
	require.Contains(t, joined, "segment:seg-eng-lab")
	for _, forbidden := range []string{"0.0.0.0", "127.0.0.1", "::"} {
		require.NotContains(t, joined, forbidden)
	}
	sessNow, err := f.st.GetSession(f.ctx, sess.ID)
	require.NoError(t, err)
	require.Contains(t, sessNow.MetadataJSON, `"listener"`)
	require.Contains(t, sessNow.MetadataJSON, `4444`)
	require.NotContains(t, sessNow.MetadataJSON, "0.0.0.0")
	consumed, err := f.st.GetApproval(f.ctx, step.ApprovalID)
	require.NoError(t, err)
	require.False(t, consumed.ConsumedAt.IsZero())
	require.Equal(t, "session_action:act-listener", consumed.ConsumedRef)
	// Replay rejected.
	replay := req
	replay.ActionID = "act-listener-replay"
	err = f.manager.Action(f.ctx, replay)
	require.ErrorIs(t, err, approval.ErrApprovalConsumed)

	// ATT&CK steps recorded for listener start.
	steps, err := f.st.ListAttackStepsByRun(f.ctx, "run-sliver")
	require.NoError(t, err)
	require.Len(t, steps, 2)
	techs := []string{steps[0].TechniqueID, steps[1].TechniqueID}
	require.ElementsMatch(t, []string{"T1071", "T1571"}, techs)

	// Host/public bind attempts and out-of-scope segments fail closed.
	for i, bad := range []string{
		`{"op":"start","protocol":"http","port":8080,"segment_id":"seg-eng-lab","lhost":"0.0.0.0"}`,
		`{"op":"start","protocol":"http","port":8080,"segment_id":"seg-other"}`,
		`{"op":"start","protocol":"http","port":80,"segment_id":"seg-eng-lab"}`,
	} {
		err = f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-bad-" + string(rune('a'+i)), Action: "listener", InputJSON: bad})
		require.Error(t, err, bad)
	}
	err = f.manager.Action(f.ctx, ActionRequest{
		SessionID: sess.ID, ActionID: "act-bad-exec", Action: "exec",
		InputJSON: `{"cmd":["/usr/local/bin/sliver-server","operator","--lhost","0.0.0.0","--lport","4444"]}`,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "allowlist")

	// Exec with a credential_ref that the schema does not declare is rejected
	// before approval/side effects (Task1 hardened schema declaration guard).
	cred, err := f.vaultSvc.AddCredential(f.ctx, vault.AddCredentialInput{
		EngagementID: "eng-lab", Kind: domain.CredentialPassword, Principal: "svc-user",
		Secret: []byte("SliverSecretValue999!"), MetadataJSON: `{"source":"test"}`,
	})
	require.NoError(t, err)
	execInput := `{"cmd":["/usr/local/bin/sliver-server","version"]}`
	execsBefore = len(f.rt.execs)
	err = f.manager.HandleOp(f.ctx, OpRequest{
		Op: "service_action", SessionID: sess.ID, ActionID: "act-version-undeclared",
		Action: "exec", InputJSON: execInput, CredentialRef: cred.ID,
	})
	var denied *DeniedError
	require.ErrorAs(t, err, &denied)
	require.Contains(t, err.Error(), "not declared")
	require.Len(t, f.rt.execs, execsBefore, "denied credential_ref must not execute")
	uses, err := f.st.ListSecretUses(f.ctx, cred.ID)
	require.NoError(t, err)
	require.Empty(t, uses, "denied credential_ref must not record secret use")

	// Once a credential secret is resolved into the redactor, secret-injected
	// sliver exec output is redacted from events/session_actions; a schema-
	// declared credentialed action records secret use without plaintext.
	resolved, err := f.vaultSvc.Resolve(f.ctx, cred.ID, "eng-lab")
	require.NoError(t, err)
	require.Equal(t, "SliverSecretValue999!", string(resolved))
	f.rt.stdout = []byte("sliver-1.6.0 token=SliverSecretValue999! ok\n")
	err = f.manager.HandleOp(f.ctx, OpRequest{
		Op: "service_action", SessionID: sess.ID, ActionID: "act-version",
		Action: "exec", InputJSON: execInput,
	})
	var execStep *StepUpRequiredError
	require.ErrorAs(t, err, &execStep)
	_, err = f.approvals.Decide(f.ctx, execStep.ApprovalID, domain.ApprovalApproved, "approved")
	require.NoError(t, err)
	require.NoError(t, f.manager.HandleOp(f.ctx, OpRequest{
		Op: "service_action", SessionID: sess.ID, ActionID: "act-version",
		Action: "exec", InputJSON: execInput,
		ApprovalID: execStep.ApprovalID, ApprovalHash: execStep.ApprovalHash,
	}))
	events, err := f.st.ListEventsFiltered(f.ctx, store.EventFilter{Kind: "session_action"})
	require.NoError(t, err)
	require.NotEmpty(t, events)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, "SliverSecretValue999!")
	}
	uploadInput := `{"path":"notes/sliver.txt","content":"value SliverSecretValue999! end"}`
	err = f.manager.HandleOp(f.ctx, OpRequest{
		Op: "service_action", SessionID: sess.ID, ActionID: "act-upload-secret",
		Action: "file_upload", InputJSON: uploadInput, CredentialRef: cred.ID,
	})
	var uploadStep *StepUpRequiredError
	require.ErrorAs(t, err, &uploadStep)
	_, err = f.approvals.Decide(f.ctx, uploadStep.ApprovalID, domain.ApprovalApproved, "approved")
	require.NoError(t, err)
	require.NoError(t, f.manager.HandleOp(f.ctx, OpRequest{
		Op: "service_action", SessionID: sess.ID, ActionID: "act-upload-secret",
		Action: "file_upload", InputJSON: uploadInput, CredentialRef: cred.ID,
		ApprovalID: uploadStep.ApprovalID, ApprovalHash: uploadStep.ApprovalHash,
	}))
	actions, err := f.st.ListSessionActionsBySession(f.ctx, sess.ID)
	require.NoError(t, err)
	for _, act := range actions {
		require.NotContains(t, act.InputJSON, "SliverSecretValue999!")
		require.NotContains(t, act.Error, "SliverSecretValue999!")
	}
	events, err = f.st.ListEventsFiltered(f.ctx, store.EventFilter{Kind: "session_action"})
	require.NoError(t, err)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, "SliverSecretValue999!")
	}
	for path, data := range f.rt.files {
		if strings.HasSuffix(path, "notes/sliver.txt") {
			require.NotContains(t, string(data), "SliverSecretValue999!")
			require.Contains(t, string(data), "[REDACTED]")
		}
	}
	uses, err = f.st.ListSecretUses(f.ctx, cred.ID)
	require.NoError(t, err)
	require.Len(t, uses, 1)
	require.Equal(t, "service_action:sliver:file_upload", uses[0].Purpose)

	// Teardown removes listener metadata, stops/cleans runtime, marks cleanup
	// done with attestation and is idempotent.
	require.NoError(t, f.manager.HandleOp(f.ctx, OpRequest{Op: "stop", SessionID: sess.ID}))
	require.Contains(t, f.rt.stopped, started.ContainerID)
	require.Contains(t, f.rt.cleaned, started.ContainerID)
	stopped, err := f.st.GetSession(f.ctx, sess.ID)
	require.NoError(t, err)
	require.Equal(t, domain.SessionStatusCleaned, stopped.Status)
	require.NotContains(t, stopped.MetadataJSON, "listener")
	cleanups, err := f.st.ListCleanupActionsByRun(f.ctx, "run-sliver")
	require.NoError(t, err)
	require.Len(t, cleanups, 1)
	require.Equal(t, domain.CleanupStatusDone, cleanups[0].Status)
	require.Contains(t, cleanups[0].AttestationJSON, `"verified":true`)
	attestations, err := f.st.ListEventsFiltered(f.ctx, store.EventFilter{Kind: "cleanup_attestation"})
	require.NoError(t, err)
	require.NotEmpty(t, attestations)
	require.NoError(t, f.manager.HandleOp(f.ctx, OpRequest{Op: "stop", SessionID: sess.ID}))

	// Expired action approval rejected.
	f2 := newSvcFixture(t)
	sess2 := f2.createWithApproval(t, CreateInput{
		EngagementID: "eng-lab", RunID: "run-sliver-exp", Profile: "sliver", SegmentID: "seg-eng-lab",
	})
	require.NoError(t, f2.manager.Start(f2.ctx, sess2.ID))
	expReq := ActionRequest{SessionID: sess2.ID, ActionID: "act-exp", Action: "listener",
		InputJSON: `{"op":"start","protocol":"http","port":8080,"segment_id":"seg-eng-lab"}`}
	err = f2.manager.Action(f2.ctx, expReq)
	require.ErrorAs(t, err, &step)
	_, err = f2.approvals.Decide(f2.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	f2.now = f2.now.Add(16 * time.Minute)
	f2.manager.Now = func() time.Time { return f2.now }
	f2.approvals.Now = func() time.Time { return f2.now }
	f2.adapter.Now = func() time.Time { return f2.now }
	expReq.ApprovalID = step.ApprovalID
	expReq.ApprovalHash = step.ApprovalHash
	err = f2.manager.Action(f2.ctx, expReq)
	require.ErrorIs(t, err, approval.ErrApprovalExpired)

	// actions cap is enforced before listener side effects.
	f3 := newSvcFixture(t)
	pol, err := f3.st.GetEngagementPolicy(f3.ctx, "eng-lab")
	require.NoError(t, err)
	pol.CapsJSON = `{"max_actions":1}`
	require.NoError(t, f3.st.UpsertEngagementPolicy(f3.ctx, *pol))
	sess3 := f3.createWithApproval(t, CreateInput{
		EngagementID: "eng-lab", RunID: "run-sliver-cap", Profile: "sliver", SegmentID: "seg-eng-lab",
	})
	require.NoError(t, f3.manager.Start(f3.ctx, sess3.ID))
	capReq := ActionRequest{SessionID: sess3.ID, ActionID: "act-cap-1", Action: "listener",
		InputJSON: `{"op":"start","protocol":"http","port":8081,"segment_id":"seg-eng-lab"}`}
	err = f3.manager.Action(f3.ctx, capReq)
	require.ErrorAs(t, err, &step)
	_, err = f3.approvals.Decide(f3.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	capReq.ApprovalID, capReq.ApprovalHash = step.ApprovalID, step.ApprovalHash
	require.NoError(t, f3.manager.Action(f3.ctx, capReq))
	capReq2 := ActionRequest{SessionID: sess3.ID, ActionID: "act-cap-2", Action: "version", InputJSON: `{}`}
	err = f3.manager.Action(f3.ctx, capReq2)
	require.ErrorAs(t, err, &step)
	_, err = f3.approvals.Decide(f3.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	capReq2.ApprovalID, capReq2.ApprovalHash = step.ApprovalID, step.ApprovalHash
	err = f3.manager.Action(f3.ctx, capReq2)
	require.ErrorIs(t, err, policy.ErrCapExceeded)
	capEvents, err := f3.st.ListEventsFiltered(f3.ctx, store.EventFilter{Kind: "cap_reached"})
	require.NoError(t, err)
	require.NotEmpty(t, capEvents)
	require.Contains(t, capEvents[0].PayloadJSON, `"metric":"actions"`)
}
