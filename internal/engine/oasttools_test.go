package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/agents"
	"rtresearch/internal/domain"
	"rtresearch/internal/oast"
	"rtresearch/internal/oasttools"
	"rtresearch/internal/policy"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
	"rtresearch/internal/toolexec"
)

func newOASTFakeServer(t *testing.T, token string) *httptest.Server {
	t.Helper()
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if token != "" && r.Header.Get("Authorization") != token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/register":
			_, _ = w.Write([]byte(`{"message":"registration successful","capabilities":{}}`))
		case "/poll":
			_, _ = w.Write([]byte(`{"data":[],"extra":[],"aes_key":"","tlddata":[]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func seedOASTIntelAllowlist(t *testing.T, st *store.Store, hosts ...string) {
	t.Helper()
	raw, err := json.Marshal(hosts)
	require.NoError(t, err)
	require.NoError(t, st.UpsertIntelSettings(context.Background(), domain.IntelSettings{
		EnabledSourcesJSON:    "[]",
		ResearchAllowlistJSON: string(raw),
		UpdatedAt:             time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC),
	}))
}

func newOASTEngineService(t *testing.T, h *harness) (*oast.Service, *secrets.Sealer) {
	t.Helper()
	sealer, err := secrets.New(bytes.Repeat([]byte{0x22}, 32))
	require.NoError(t, err)
	svc := oast.NewService(h.st, sealer)
	return svc, sealer
}

func TestInteractshPollRegistryMetadataAndValidation(t *testing.T) {
	spec, ok := LookupInternalTool(oasttools.ToolName)
	require.True(t, ok)
	require.Equal(t, oasttools.ToolName, spec.Name)
	require.NotEmpty(t, spec.Description)
	require.Equal(t, []string{"analyst", "exploit", "verifier"}, spec.Roles)
	require.Equal(t, []string{"T1190"}, spec.AttackTechniqueIDs)
	require.NotEmpty(t, spec.License)
	require.NotEmpty(t, spec.LicenseNote)
	require.NotEmpty(t, spec.Schema)
	require.NotNil(t, spec.Validate)
	require.NotNil(t, spec.Sanitize)
	require.NotNil(t, spec.PolicyMeta)
	require.NotNil(t, spec.Execute)

	meta, err := spec.PolicyMeta(json.RawMessage(`{}`))
	require.NoError(t, err)
	require.Equal(t, oasttools.ToolName, meta.Name)
	require.Equal(t, policy.PackWebPhase2, meta.Pack)
	require.Equal(t, policy.ClassWebResearch, meta.Class)
	require.Equal(t, "high", meta.Risk)
	require.True(t, meta.RequiresApproval)
	require.Equal(t, "local", meta.NetworkMode)
	require.Equal(t, "web_scan", meta.ApprovalClass)
	require.Equal(t, "_default", meta.ActionKey)
	require.Equal(t, map[string]string{"_default": "web_scan"}, meta.ActionClasses)

	for _, role := range []string{"analyst", "exploit", "verifier"} {
		found := false
		for _, listed := range ListInternalTools(role) {
			if listed.Name == oasttools.ToolName {
				found = true
			}
		}
		require.True(t, found, role)
		found = false
		for _, ts := range toolSpecsForRole(role) {
			if ts.Name == oasttools.ToolName {
				found = true
			}
		}
		require.True(t, found, role)
	}
	for _, role := range []string{"recon", "planner", "reporter", "supervisor", "curator", agents.RoleLabReplay, agents.RoleREAAnalyst} {
		for _, listed := range ListInternalTools(role) {
			require.NotEqual(t, oasttools.ToolName, listed.Name, role)
		}
		for _, ts := range toolSpecsForRole(role) {
			require.NotEqual(t, oasttools.ToolName, ts.Name, role)
		}
	}

	canonical, err := spec.Validate(json.RawMessage(`{"action":"register"}`))
	require.NoError(t, err)
	require.JSONEq(t, `{"action":"register"}`, string(canonical))
	canonical, err = spec.Validate(json.RawMessage(`{"action":"poll","correlation_id":"abc_123-XYZ"}`))
	require.NoError(t, err)
	require.JSONEq(t, `{"action":"poll","correlation_id":"abc_123-XYZ"}`, string(canonical))
	_, err = spec.Validate(json.RawMessage(`{"action":"poll"}`))
	require.Error(t, err)
	_, err = spec.Validate(json.RawMessage(`{"action":"register","correlation_id":"x"}`))
	require.Error(t, err)
	_, err = spec.Validate(json.RawMessage(`{"action":"register","extra":1}`))
	require.Error(t, err)
	sanitized, err := spec.Sanitize(canonical, domain.Engagement{}, nil, nil)
	require.NoError(t, err)
	require.Equal(t, string(canonical), string(sanitized))
}

func TestInteractshPollRoleAllowlistAndNoSandbox(t *testing.T) {
	h := newHarness(t)
	seedIntelPolicy(t, h, func(p *domain.EngagementPolicy) {
		p.AllowedPacksTools = []string{policy.PackWebPhase2}
	})
	svc, _ := newOASTEngineService(t, h)
	h.eng.OAST = svc
	calls := guardNoSandbox(h)

	for _, role := range []string{agents.RoleAnalyst, agents.RoleExploit, agents.RoleVerifier} {
		t.Run("allowed/"+role, func(t *testing.T) {
			run, node := newInternalRunNode(h, role)
			outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(oasttools.ToolName, `{"action":"register"}`), "nonce", "")
			require.NoError(t, err)
			require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status, outcome.Error)
			require.NotEmpty(t, outcome.ApprovalID)
		})
	}
	for _, role := range []string{agents.RolePlanner, agents.RoleRecon, agents.RoleReporter, agents.RoleSupervisor, agents.RoleCurator} {
		t.Run("denied/"+role, func(t *testing.T) {
			run, node := newInternalRunNode(h, role)
			outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(oasttools.ToolName, `{"action":"register"}`), "nonce", "")
			require.NoError(t, err)
			require.Equal(t, agents.ToolStatusDenied, outcome.Status)
			require.Contains(t, outcome.Error, "not allowed for role")
		})
	}
	require.Equal(t, 0, *calls)
	require.Empty(t, h.tools.snapshot(), "interactsh_poll must never touch the sandbox")
}

func TestInteractshPollApprovalHashExecutionAuditAndUntrusted(t *testing.T) {
	h := newHarness(t)
	seedIntelPolicy(t, h, func(p *domain.EngagementPolicy) {
		p.AllowedPacksTools = []string{policy.PackWebPhase2}
		p.AutoWebResearch = true // high risk still requires approval
	})
	token := "engine-oast-token-secret-xyz"
	fake := newOASTFakeServer(t, token)
	seedOASTIntelAllowlist(t, h.st, "127.0.0.1")
	svc, _ := newOASTEngineService(t, h)
	_, err := svc.UpdateConfig(h.ctx, oast.UpdateInput{
		Enabled: true, ServerURL: fake.URL, AllowPrivate: true, Token: token,
	})
	require.NoError(t, err)
	h.eng.OAST = svc
	calls := guardNoSandbox(h)

	run, node := newInternalRunNode(h, agents.RoleAnalyst)
	registerCall := internalToolCall(oasttools.ToolName, `{"action":"register"}`)
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, registerCall, "nonce-r", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status, outcome.Error)
	require.NotEmpty(t, outcome.ApprovalID)
	require.NotContains(t, outcome.SanitizedArguments, token)
	require.Equal(t, `{"action":"register"}`, outcome.SanitizedArguments)

	approval, err := h.st.GetApproval(h.ctx, outcome.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalPending, approval.Status)
	require.Equal(t, "high", approval.Risk)
	require.NotContains(t, approval.ProposedActionJSON, token)
	require.Contains(t, approval.ProposedActionJSON, oasttools.ToolName)
	require.Contains(t, approval.ProposedActionJSON, `"action":"register"`)

	// Approval hash binds tool+args+policy, never the OAST token.
	spec, ok := LookupInternalTool(oasttools.ToolName)
	require.True(t, ok)
	regArgs, err := spec.Validate(json.RawMessage(`{"action":"register"}`))
	require.NoError(t, err)
	regMeta, err := spec.PolicyMeta(regArgs)
	require.NoError(t, err)
	regHash, err := computeInternalApprovalHash(spec, testEngagementID, oasttools.ToolName, regArgs, regMeta)
	require.NoError(t, err)
	require.Equal(t, regHash, approval.InvocationHash)
	require.NotContains(t, regHash, token)
	pollArgs, err := spec.Validate(json.RawMessage(`{"action":"poll","correlation_id":"abc123"}`))
	require.NoError(t, err)
	pollHash, err := computeInternalApprovalHash(spec, testEngagementID, oasttools.ToolName, pollArgs, regMeta)
	require.NoError(t, err)
	require.NotEqual(t, regHash, pollHash)
	pollArgs2, err := spec.Validate(json.RawMessage(`{"action":"poll","correlation_id":"abc124"}`))
	require.NoError(t, err)
	pollHash2, err := computeInternalApprovalHash(spec, testEngagementID, oasttools.ToolName, pollArgs2, regMeta)
	require.NoError(t, err)
	require.NotEqual(t, pollHash, pollHash2)

	require.NoError(t, h.st.DecideApproval(h.ctx, approval.ID, domain.ApprovalApproved, "ok", *h.now))
	outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, registerCall, approval.ID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
	require.NotContains(t, outcome.Output, token)
	var regOut map[string]any
	require.NoError(t, json.Unmarshal([]byte(outcome.Output), &regOut))
	require.Equal(t, "oast_registered", regOut["status"])
	require.Equal(t, "register", regOut["action"])
	cid, _ := regOut["correlation_id"].(string)
	require.Regexp(t, `^[A-Za-z0-9_-]{1,64}$`, cid)
	require.Empty(t, outcome.ArtifactIDs)
	require.Equal(t, 0, *calls, "internal OAST tool must never call toolexec sandbox")

	// Poll requires approval too, executes in control plane, returns untrusted
	// output with citations and is wrapped untrusted by the engine message.
	pollCall := internalToolCall(oasttools.ToolName, `{"action":"poll","correlation_id":"`+cid+`"}`)
	outcome, err = h.eng.executeToolCall(h.ctx, run, node, pollCall, "nonce-p", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status, outcome.Error)
	require.NotEmpty(t, outcome.ApprovalID)
	pollApproval, err := h.st.GetApproval(h.ctx, outcome.ApprovalID)
	require.NoError(t, err)
	require.NotContains(t, pollApproval.ProposedActionJSON, token)
	require.Contains(t, pollApproval.ProposedActionJSON, cid)
	require.NoError(t, h.st.DecideApproval(h.ctx, pollApproval.ID, domain.ApprovalApproved, "ok", *h.now))
	outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, pollCall, pollApproval.ID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
	require.NotContains(t, outcome.Output, token)
	var pollOut map[string]any
	require.NoError(t, json.Unmarshal([]byte(outcome.Output), &pollOut))
	require.Equal(t, "oast_polled", pollOut["status"])
	require.Equal(t, true, pollOut["untrusted"])
	require.Equal(t, float64(0), pollOut["count"])
	require.NotEmpty(t, pollOut["citations"])
	require.Equal(t, 0, *calls)

	msg := toolResultMessageFromOutcome(pollCall, outcome, "nonce-x")
	require.Len(t, msg.Content, 1)
	require.Contains(t, msg.Content[0].Output, "<<<UNTRUSTED:nonce-x:tool_result>>>")
	require.Contains(t, msg.Content[0].Output, `"status":"oast_polled"`)
	require.NotContains(t, msg.Content[0].Output, token)

	// Audit events exist, invocations/approvals/events never contain token.
	events, err := h.st.ListEvents(h.ctx, nil, 0, 1000)
	require.NoError(t, err)
	var registered, polled bool
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, token)
		if ev.Kind == "oast_registered" {
			registered = true
		}
		if ev.Kind == "oast_polled" {
			polled = true
		}
	}
	require.True(t, registered, "missing oast_registered audit event")
	require.True(t, polled, "missing oast_polled audit event")
	invs, err := h.st.ListToolInvocationsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.NotEmpty(t, invs)
	for _, inv := range invs {
		require.NotContains(t, inv.ArgsJSON, token)
		require.NotContains(t, inv.NormalizedArgvJSON, token)
		require.Equal(t, "[]", inv.NormalizedArgvJSON)
		require.Contains(t, inv.ScopeCheckJSON, "internal tool handled in control plane")
	}
	approvals, err := h.st.ListApprovalsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.NotEmpty(t, approvals)
	for _, ap := range approvals {
		require.NotContains(t, ap.ProposedActionJSON, token)
		require.NotContains(t, ap.Description, token)
	}
	rawSetting, err := h.st.GetSetting(h.ctx, oast.ConfigKey)
	require.NoError(t, err)
	require.NotContains(t, rawSetting, token)
}

func TestInteractshPollStructuredStatusesAndInvalidArgs(t *testing.T) {
	ctx := context.Background()
	runApproved := func(t *testing.T, h *harness, role, args string) agents.ToolCallOutcome {
		t.Helper()
		run, node := newInternalRunNode(h, role)
		call := internalToolCall(oasttools.ToolName, args)
		outcome, err := h.eng.executeToolCall(ctx, run, node, call, "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status, outcome.Error)
		require.NotEmpty(t, outcome.ApprovalID)
		require.NoError(t, h.st.DecideApproval(ctx, outcome.ApprovalID, domain.ApprovalApproved, "ok", *h.now))
		outcome, err = h.eng.executeApprovedToolCall(ctx, run, node, call, outcome.ApprovalID)
		require.NoError(t, err)
		return outcome
	}
	parseStatus := func(t *testing.T, out string) map[string]any {
		t.Helper()
		var parsed map[string]any
		require.NoError(t, json.Unmarshal([]byte(out), &parsed), out)
		return parsed
	}

	t.Run("disabled returns oast_disabled without sandbox", func(t *testing.T) {
		h := newHarness(t)
		seedIntelPolicy(t, h, func(p *domain.EngagementPolicy) {
			p.AllowedPacksTools = []string{policy.PackWebPhase2}
		})
		svc, _ := newOASTEngineService(t, h)
		h.eng.OAST = svc
		sandboxCalls := guardNoSandbox(h)
		outcome := runApproved(t, h, agents.RoleAnalyst, `{"action":"register"}`)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		require.Equal(t, "oast_disabled", parseStatus(t, outcome.Output)["status"])
		require.Equal(t, 0, *sandboxCalls)
	})

	t.Run("pack allowlist denial wins and invalid args fail without approval", func(t *testing.T) {
		h := newHarness(t)
		seedIntelPolicy(t, h, func(p *domain.EngagementPolicy) {
			p.AllowedPacksTools = []string{"web-mvp"}
		})
		h.eng.OAST, _ = newOASTEngineService(t, h)
		sandboxCalls := guardNoSandbox(h)
		run, node := newInternalRunNode(h, agents.RoleAnalyst)
		outcome, err := h.eng.executeToolCall(ctx, run, node, internalToolCall(oasttools.ToolName, `{"action":"register"}`), "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDenied, outcome.Status)
		require.Contains(t, outcome.Error, "not in allowed packs/tools")
		approvals, err := h.st.ListApprovalsByRun(ctx, run.ID)
		require.NoError(t, err)
		require.Empty(t, approvals)

		p, err := h.eng.loadPolicy(ctx, testEngagementID)
		require.NoError(t, err)
		p.AllowedPacksTools = []string{policy.PackWebPhase2}
		p.UpdatedAt = *h.now
		require.NoError(t, h.st.UpsertEngagementPolicy(ctx, p))
		for _, args := range []string{
			`{"action":"poll"}`,
			`{"action":"register","correlation_id":"abc"}`,
			`{"action":"poll","correlation_id":"bad/id"}`,
			`{"action":"nope"}`,
			`{"action":"register","extra":1}`,
			`not-json`,
		} {
			outcome, err := h.eng.executeToolCall(ctx, run, node, internalToolCall(oasttools.ToolName, args), "nonce", "")
			require.NoError(t, err)
			require.Equal(t, agents.ToolStatusFailed, outcome.Status, args)
			require.Contains(t, outcome.Error, "invalid arguments")
		}
		require.Equal(t, 0, *sandboxCalls)
	})

	t.Run("allowlist denied and unavailable return structured statuses", func(t *testing.T) {
		h := newHarness(t)
		seedIntelPolicy(t, h, func(p *domain.EngagementPolicy) {
			p.AllowedPacksTools = []string{policy.PackWebPhase2}
		})
		fake := newOASTFakeServer(t, "tok-status-123")
		seedOASTIntelAllowlist(t, h.st, "127.0.0.1")
		svc, _ := newOASTEngineService(t, h)
		_, err := svc.UpdateConfig(ctx, oast.UpdateInput{
			Enabled: true, ServerURL: fake.URL, AllowPrivate: true, Token: "tok-status-123",
		})
		require.NoError(t, err)
		h.eng.OAST = svc
		sandboxCalls := guardNoSandbox(h)

		// Allowlist revoked after config save.
		seedOASTIntelAllowlist(t, h.st, "other.example.test")
		outcome := runApproved(t, h, agents.RoleExploit, `{"action":"register"}`)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		require.Equal(t, "oast_allowlist_denied", parseStatus(t, outcome.Output)["status"])
		require.NotContains(t, outcome.Output, "tok-status-123")

		// Restore allowlist, stop fake server -> unavailable.
		seedOASTIntelAllowlist(t, h.st, "127.0.0.1")
		fake.Close()
		outcome = runApproved(t, h, agents.RoleVerifier, `{"action":"register"}`)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		require.Equal(t, "oast_unavailable", parseStatus(t, outcome.Output)["status"])
		require.NotContains(t, outcome.Output, "tok-status-123")
		require.Equal(t, 0, *sandboxCalls)
	})
}

// guardNoSandbox installs a tool runner that counts calls and errors so any
// attempt to dispatch interactsh_poll to the sandbox pipeline fails the test.
func guardNoSandbox(h *harness) *int {
	calls := 0
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		calls++
		return toolexec.ExecuteResult{}, errors.New("sandbox must not be called")
	}
	return &calls
}
