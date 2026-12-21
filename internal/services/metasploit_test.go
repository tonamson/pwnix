package services

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/phase3"
	"pwnix/internal/policy"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

func TestMetasploitProfileAndActionAllowlist(t *testing.T) {
	profile, ok := BuiltinRegistry().Get("metasploit")
	require.True(t, ok)
	require.Equal(t, domain.ServiceKindC2, profile.Kind)
	require.Equal(t, "pwnix-lab-tools:local", profile.ImageRef)
	require.False(t, profile.LabOnly)
	require.True(t, profile.RequiresLabDefault)
	require.Equal(t, "c2_listener", profile.StepUpClass)
	require.NoError(t, ValidateProfile(profile))
	specByName := map[string]domain.ServiceActionSpec{}
	for _, a := range profile.Actions {
		specByName[a.Name] = a
	}
	require.False(t, specByName["module_search"].RequiresApproval)
	require.False(t, specByName["module_info"].RequiresApproval)
	require.Equal(t, "credential_access", specByName["module_check"].ApprovalClass)
	require.Equal(t, "destructive", specByName["exploit_run"].ApprovalClass)
	require.True(t, specByName["exploit_run"].RequiresApproval)

	// Shared curated allowlists (phase3 catalog) reject unknown modules,
	// options and payloads before any approval/side effect.
	require.Contains(t, MetasploitExploitModules(), "exploit/multi/http/log4shell_header_injection")
	require.Error(t, validateServiceModule("exploit/multi/handler"))
	require.Error(t, validateServiceModule("auxiliary/scanner/http/http_version;id"))
	for _, payload := range []string{"cmd/unix/reverse_bash", "windows/meterpreter/reverse_tcp", "--payload"} {
		require.Error(t, phase3.ValidateMSFExploitPayload(payload), payload)
	}
	for _, payload := range phase3.MSFExploitPayloadIDs() {
		require.NoError(t, phase3.ValidateMSFExploitPayload(payload))
	}
}

func TestMetasploitServiceActionsApprovalScopeAndSecrets(t *testing.T) {
	f := newSvcFixture(t)
	// Add target scope CIDR allow plus an exclude that wins.
	require.NoError(t, f.st.AddScopeRule(f.ctx, domain.ScopeRule{
		ID: "scope-lab", EngagementID: "eng-lab", Type: domain.ScopeCIDR,
		Value: "10.20.0.0/24", Ports: "80,445", CreatedAt: f.now,
	}))
	require.NoError(t, f.st.AddScopeRule(f.ctx, domain.ScopeRule{
		ID: "scope-exclude", EngagementID: "eng-lab", Type: domain.ScopeExclude,
		Value: "10.20.0.99", CreatedAt: f.now,
	}))
	require.NoError(t, f.st.CreateSegment(f.ctx, domain.Segment{
		ID: "seg-msf", EngagementID: "eng-lab", Name: "rt-lab-msf", Zone: domain.ZoneInternal,
		CIDR: "10.20.0.0/24", Profile: domain.SegmentProfileL3, AttributesJSON: "{}", CreatedAt: f.now, UpdatedAt: f.now,
	}))

	sess := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-msf", NodeID: "n-msf", Profile: "metasploit", SegmentID: "seg-msf"})
	require.Equal(t, "pwnix-lab-tools:local", sess.ImageRef)
	require.NoError(t, f.manager.Start(f.ctx, sess.ID))

	// RPC service token is sealed in vault; metadata carries token_ref only.
	sessRow, err := f.st.GetSession(f.ctx, sess.ID)
	require.NoError(t, err)
	require.Contains(t, sessRow.MetadataJSON, `"token_ref"`)
	require.NotContains(t, sessRow.MetadataJSON, "pwnix-token-plaintext")
	creds, err := f.st.ListCredentialsByEngagement(f.ctx, "eng-lab")
	require.NoError(t, err)
	require.NotEmpty(t, creds)

	// Read-only module_search/module_info need no approval.
	require.NoError(t, f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-search", Action: "module_search", InputJSON: `{"query":"http"}`}))
	require.NoError(t, f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-info", Action: "module_info", InputJSON: `{"module":"auxiliary/scanner/http/http_version"}`}))
	require.NoError(t, f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-info2", Action: "module_info", InputJSON: `{"module":"exploit/multi/http/log4shell_header_injection"}`}))

	// Unknown module / option / payload / console command rejected before approval.
	for _, tc := range []struct {
		action string
		input  string
	}{
		{"module_info", `{"module":"exploit/multi/handler"}`},
		{"module_search", `{"query":"http;rm -rf /"}`},
		{"module_check", `{"module":"auxiliary/scanner/http/http_version","target":"10.20.0.5","options":{"PAYLOAD":"x"}}`},
		{"exploit_run", `{"module":"exploit/multi/http/log4shell_header_injection","target":"10.20.0.5","payload":"cmd/unix/reverse_bash"}`},
		{"exploit_run", `{"module":"exploit/multi/http/log4shell_header_injection","target":"10.20.0.5","options":{"EXITFUNC":"thread"}}`},
		{"exploit_run", `{"module":"exploit/multi/http/log4shell_header_injection","target":"10.20.0.5","console":"sessions -i 1"}`},
		{"exploit_run", `{"module":"exploit/multi/http/log4shell_header_injection","target":"10.20.0.99"}`},
		{"exploit_run", `{"module":"exploit/multi/http/log4shell_header_injection","target":"192.0.2.10"}`},
	} {
		before, _ := f.st.ListApprovals(f.ctx, "", "eng-lab")
		err := f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-bad-" + tc.action, Action: tc.action, InputJSON: tc.input})
		require.Error(t, err, "%+v", tc)
		after, _ := f.st.ListApprovals(f.ctx, "", "eng-lab")
		require.Len(t, after, len(before), "invalid input must fail before approval request: %+v", tc)
	}

	// exploit_run requests destructive step-up, consumes once, replay rejected.
	input := `{"module":"exploit/multi/http/log4shell_header_injection","target":"10.20.0.5","options":{"RPORT":80,"SSL":false},"payload":"linux/x64/shell/reverse_tcp","run_as_job":true}`
	err = f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-exploit", Action: "exploit_run", InputJSON: input})
	var step *StepUpRequiredError
	require.ErrorAs(t, err, &step)
	require.Equal(t, "destructive", step.Class)
	require.NotEmpty(t, step.ApprovalID)
	_, err = f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "approved")
	require.NoError(t, err)
	require.NoError(t, f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-exploit", Action: "exploit_run", InputJSON: input, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash}))
	// Replay same approval rejected.
	err = f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-exploit-replay", Action: "exploit_run", InputJSON: input, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash})
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "consumed")
	// Scope check happened and target argv only contains in-scope host.
	require.NotEmpty(t, f.rt.execs)
	joined := strings.Join(f.rt.execs[len(f.rt.execs)-1], " ")
	require.Contains(t, joined, "10.20.0.5")
	require.NotContains(t, joined, "0.0.0.0")

	// Hash-only credential material fails closed where a password is required.
	hashCred, err := f.vaultSvc.AddCredential(f.ctx, vault.AddCredentialInput{
		EngagementID: "eng-lab", Kind: domain.CredentialNTLMHash, Principal: "labuser1",
		Secret:       []byte("aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"),
		MetadataJSON: `{"source":"test"}`,
	})
	require.NoError(t, err)
	hashInput := `{"module":"exploit/multi/http/log4shell_header_injection","target":"10.20.0.5","credential_ref":"` + hashCred.ID + `"}`
	err = f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-hash", Action: "exploit_run", InputJSON: hashInput})
	require.ErrorAs(t, err, &step)
	_, err = f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "approved")
	require.NoError(t, err)
	err = f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-hash", Action: "exploit_run", InputJSON: hashInput, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash})
	require.Error(t, err)
	require.Contains(t, err.Error(), "hash-only")

	// No credential plaintext in events or session action rows.
	evs, err := f.st.ListEventsFiltered(f.ctx, store.EventFilter{Kind: "session_action"})
	require.NoError(t, err)
	actions, err := f.st.ListSessionActionsBySession(f.ctx, sess.ID)
	require.NoError(t, err)
	require.NotEmpty(t, actions)
	for _, ev := range evs {
		require.NotContains(t, ev.PayloadJSON, "pwnix-token-plaintext")
		require.NotContains(t, ev.PayloadJSON, hashCred.ID+"aad3")
	}
	for _, a := range actions {
		require.NotContains(t, a.InputJSON, "pwnix-token-plaintext")
		require.NotContains(t, a.Error, "pwnix-token-plaintext")
	}

	// actions cap exceeded emits cap_reached and denies before side effect.
	pol, err := f.st.GetEngagementPolicy(f.ctx, "eng-lab")
	require.NoError(t, err)
	usage, err := f.st.GetCapCounter(f.ctx, "eng-lab", "run-msf", domain.CapMetricActions)
	require.NoError(t, err)
	pol.CapsJSON = `{"max_actions":` + itoa(int(usage)) + `}`
	require.NoError(t, f.st.UpsertEngagementPolicy(f.ctx, *pol))
	err = f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-cap", Action: "module_search", InputJSON: `{"query":"http"}`})
	require.ErrorIs(t, err, policy.ErrCapExceeded)
	capEvents, err := f.st.ListEventsFiltered(f.ctx, store.EventFilter{Kind: "cap_reached"})
	require.NoError(t, err)
	require.NotEmpty(t, capEvents)
	require.Contains(t, capEvents[0].PayloadJSON, `"metric":"actions"`)

	// Stop kills jobs/sessions/container with cleanup attestation and is idempotent.
	require.NoError(t, f.manager.Stop(f.ctx, sess.ID, "test_stop"))
	require.NoError(t, f.manager.Stop(f.ctx, sess.ID, "test_stop"))
	require.NotEmpty(t, f.rt.stopped)
	require.NotEmpty(t, f.rt.cleaned)
	attEvents, err := f.st.ListEventsFiltered(f.ctx, store.EventFilter{Kind: "cleanup_attestation"})
	require.NoError(t, err)
	require.NotEmpty(t, attEvents)
	require.Contains(t, attEvents[len(attEvents)-1].PayloadJSON, `"service_profile":"metasploit"`)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}

func TestMetasploitURLTargetScopePortsAndWrapperPayload(t *testing.T) {
	f := newSvcFixture(t)
	require.NoError(t, f.st.AddScopeRule(f.ctx, domain.ScopeRule{
		ID: "scope-http80", EngagementID: "eng-lab", Type: domain.ScopeCIDR,
		Value: "10.20.0.0/24", Ports: "80", CreatedAt: f.now,
	}))
	require.NoError(t, f.st.CreateSegment(f.ctx, domain.Segment{
		ID: "seg-msf-url", EngagementID: "eng-lab", Name: "rt-lab-msf-url", Zone: domain.ZoneInternal,
		CIDR: "10.20.0.0/24", Profile: domain.SegmentProfileL3, AttributesJSON: "{}", CreatedAt: f.now, UpdatedAt: f.now,
	}))
	sess := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-msf-url", NodeID: "n-msf", Profile: "metasploit", SegmentID: "seg-msf-url"})
	require.NoError(t, f.manager.Start(f.ctx, sess.ID))

	// https URL defaults to 443 which is outside the port-80-only scope rule;
	// it must fail before any approval request.
	before, _ := f.st.ListApprovals(f.ctx, "", "eng-lab")
	httpsInput := `{"module":"exploit/multi/http/log4shell_header_injection","target":"https://10.20.0.5/","payload":"linux/x64/shell/reverse_tcp"}`
	err := f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-https", Action: "exploit_run", InputJSON: httpsInput})
	require.Error(t, err)
	require.NotErrorIs(t, err, &StepUpRequiredError{})
	after, _ := f.st.ListApprovals(f.ctx, "", "eng-lab")
	require.Len(t, after, len(before), "out-of-scope URL port must fail before approval request")

	// Scheme/port/RPORT/SSL conflicts fail closed before approval.
	for _, input := range []string{
		`{"module":"exploit/multi/http/log4shell_header_injection","target":"https://10.20.0.5/","options":{"RPORT":80},"payload":"linux/x64/shell/reverse_tcp"}`,
		`{"module":"exploit/multi/http/log4shell_header_injection","target":"https://10.20.0.5/","options":{"SSL":false},"payload":"linux/x64/shell/reverse_tcp"}`,
		`{"module":"exploit/multi/http/log4shell_header_injection","target":"http://10.20.0.5/","options":{"SSL":true},"payload":"linux/x64/shell/reverse_tcp"}`,
		`{"module":"exploit/multi/http/log4shell_header_injection","target":"http://10.20.0.5:445/","payload":"linux/x64/shell/reverse_tcp"}`,
	} {
		err := f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-conflict", Action: "exploit_run", InputJSON: input})
		require.Error(t, err, input)
		after2, _ := f.st.ListApprovals(f.ctx, "", "eng-lab")
		require.Len(t, after2, len(before), input)
	}

	// Allowed http URL default port 80 proceeds to policy approval.
	okInput := `{"module":"exploit/multi/http/log4shell_header_injection","target":"http://10.20.0.5/","payload":"linux/x64/shell/reverse_tcp"}`
	var step *StepUpRequiredError
	err = f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-http-ok", Action: "exploit_run", InputJSON: okInput})
	require.ErrorAs(t, err, &step)
	require.Equal(t, "destructive", step.Class)

	// Approved exploit run forwards payload and allowlisted options to wrapper.
	exploitInput := `{"module":"exploit/multi/http/log4shell_header_injection","target":"http://10.20.0.5:80/","options":{"RPORT":80,"LHOST":"10.20.0.4","LPORT":4444},"payload":"linux/x64/shell/reverse_tcp"}`
	err = f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-wrap", Action: "exploit_run", InputJSON: exploitInput})
	require.ErrorAs(t, err, &step)
	_, err = f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	require.NoError(t, f.manager.Action(f.ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-wrap", Action: "exploit_run", InputJSON: exploitInput, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash}))
	require.NotEmpty(t, f.rt.execs)
	argv := strings.Join(f.rt.execs[len(f.rt.execs)-1], " ")
	for _, want := range []string{
		"/usr/local/bin/pwnix-msf", "--module-id exploit/multi/http/log4shell_header_injection",
		"--target http://10.20.0.5:80/", "--payload linux/x64/shell/reverse_tcp",
		"--option LHOST=10.20.0.4", "--option LPORT=4444", "--option RPORT=80",
	} {
		require.Contains(t, argv, want)
	}
}
