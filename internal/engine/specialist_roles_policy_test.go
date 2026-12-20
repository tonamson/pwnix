package engine

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/agents"
	"rtresearch/internal/domain"
	"rtresearch/internal/gateway"
	"rtresearch/internal/providers"
	"rtresearch/internal/store"
)

type fakeWorkerRoleContextProvider struct {
	ctx WorkerRoleContext
}

func (f fakeWorkerRoleContextProvider) RoleCapabilityContext(context.Context, *domain.Run, *domain.Node) WorkerRoleContext {
	return f.ctx
}

func TestSpecialistRolePolicyHelpers(t *testing.T) {
	labErr := AgentRoleAllowedForNode(agents.RoleLabReplay, false, false)
	require.Error(t, labErr)
	require.Contains(t, labErr.Error(), "lab_context_required")
	var policyErr *RolePolicyError
	require.True(t, errors.As(labErr, &policyErr))
	require.Equal(t, RolePolicyCodeLabContextRequired, policyErr.Code)
	require.Equal(t, agents.RoleLabReplay, policyErr.Role)

	reaErr := AgentRoleAllowedForNode(agents.RoleREAAnalyst, false, false)
	require.Error(t, reaErr)
	require.Contains(t, reaErr.Error(), "rea_provider_unavailable")
	require.True(t, errors.As(reaErr, &policyErr))
	require.Equal(t, RolePolicyCodeREAProviderUnavailable, policyErr.Code)

	// Context gates are per-role and independent.
	require.ErrorContains(t, AgentRoleAllowedForNode(agents.RoleLabReplay, false, true), "lab_context_required")
	require.NoError(t, AgentRoleAllowedForNode(agents.RoleLabReplay, true, false))
	require.ErrorContains(t, AgentRoleAllowedForNode(agents.RoleREAAnalyst, true, false), "rea_provider_unavailable")
	require.NoError(t, AgentRoleAllowedForNode(agents.RoleREAAnalyst, false, true))
	require.NoError(t, AgentRoleAllowedForNode(agents.RoleREAAnalyst, true, true))

	// Existing roles are unaffected by specialist capability gates.
	for _, role := range []string{
		agents.RoleSupervisor, agents.RolePlanner, agents.RoleRecon, agents.RoleAnalyst,
		agents.RoleExploit, agents.RoleVerifier, agents.RoleReporter, agents.RoleCurator,
		agents.RoleDistiller, agents.RoleAssistant,
	} {
		require.NoError(t, AgentRoleAllowedForNode(role, false, false), role)
	}
	require.ErrorContains(t, AgentRoleAllowedForNode("unknown", false, false), "invalid_worker_role")

	require.ErrorContains(t, validateNodeRole(agents.RoleLabReplay, false, false), "lab_context_required")
	require.NoError(t, validateNodeRole(agents.RoleLabReplay, true, false))
	require.ErrorContains(t, workerRoleAllowed(agents.RoleREAAnalyst, false, false), "rea_provider_unavailable")
	require.NoError(t, workerRoleAllowed(agents.RoleREAAnalyst, false, true))
	require.ErrorContains(t, validateNodeRole("unknown", true, true), "invalid_worker_role")
}

func TestSpecialistRoleLiveTargetRejected(t *testing.T) {
	require.False(t, AgentRoleAllowsLiveTarget(agents.RoleLabReplay))
	require.False(t, AgentRoleAllowsLiveTarget(agents.RoleREAAnalyst))
	require.True(t, AgentRoleAllowsLiveTarget(agents.RoleRecon))
	require.True(t, AgentRoleAllowsLiveTarget(agents.RoleExploit))

	for _, role := range []string{agents.RoleLabReplay, agents.RoleREAAnalyst} {
		err := ValidateSpecialistRoleTarget(role, "example.com", true)
		require.Error(t, err, role)
		require.Contains(t, err.Error(), "live_target_not_allowed")
		require.NoError(t, ValidateSpecialistRoleTarget(role, "example.com", false), role)
		require.NoError(t, ValidateSpecialistRoleTarget(role, "", true), role)
	}
	require.NoError(t, ValidateSpecialistRoleTarget(agents.RoleRecon, "example.com", true))

	h := newHarness(t)
	h.seedAll(0)
	h.eng.WorkerRoleContexts = fakeWorkerRoleContextProvider{ctx: WorkerRoleContext{HasLabContext: true, HasREAProvider: true}}

	live, err := h.eng.toolCallTargetsLiveScope(h.ctx, testEngagementID, `{"target":"example.com"}`)
	require.NoError(t, err)
	require.True(t, live)
	live, err = h.eng.toolCallTargetsLiveScope(h.ctx, testEngagementID, `{"url":"http://example.com/login"}`)
	require.NoError(t, err)
	require.True(t, live)
	live, err = h.eng.toolCallTargetsLiveScope(h.ctx, testEngagementID, `{"target":"172.33.10.20"}`)
	require.NoError(t, err)
	require.False(t, live)
	live, err = h.eng.toolCallTargetsLiveScope(h.ctx, testEngagementID, `{"service_id":"svc-lab"}`)
	require.NoError(t, err)
	require.False(t, live)

	// An allowlisted lab tool call whose argument targets live engagement scope
	// is rejected before any executor runs.
	for _, role := range []string{agents.RoleLabReplay, agents.RoleREAAnalyst} {
		run, node := newInternalRunNode(h, role)
		toolName := "lab_service_status"
		if role == agents.RoleREAAnalyst {
			toolName = "rea_query_evidence"
		}
		err := h.eng.validateSpecialistToolCall(h.ctx, run, node, providers.ToolCall{
			ID: "call-live", Name: toolName, Arguments: `{"target":"example.com"}`,
		})
		require.Error(t, err, role)
		require.Contains(t, err.Error(), "live_target_not_allowed")
		require.NoError(t, h.eng.validateSpecialistToolCall(h.ctx, run, node, providers.ToolCall{
			ID: "call-lab", Name: toolName, Arguments: `{"service_id":"svc-lab"}`,
		}), role)
	}

	// End-to-end tool calls to live network tools are denied before the sandbox.
	for _, role := range []string{agents.RoleLabReplay, agents.RoleREAAnalyst} {
		run, node := newInternalRunNode(h, role)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, providers.ToolCall{
			ID: "call-fetch", Name: "http_fetch", Arguments: `{"url":"http://example.com"}`,
		}, "nonce", "")
		require.NoError(t, err, role)
		require.Equal(t, agents.ToolStatusDenied, outcome.Status, role)
		require.Contains(t, outcome.Error, "live_target_not_allowed")
	}
	require.Empty(t, h.tools.snapshot(), "specialist live target calls must never reach the sandbox")
}

func TestSpecialistRoleNodeExecutionFailsClosedWithoutContext(t *testing.T) {
	for _, tc := range []struct {
		role string
		code string
	}{
		{agents.RoleLabReplay, "lab_context_required"},
		{agents.RoleREAAnalyst, "rea_provider_unavailable"},
	} {
		h := newHarness(t)
		h.seedAll(0)
		run, node := newInternalRunNode(h, tc.role)
		err := h.eng.executeWorkerNode(h.ctx, run, node)
		require.Error(t, err, tc.role)
		require.Contains(t, err.Error(), tc.code, tc.role)
		require.Empty(t, h.gw.snapshot(), "missing specialist context must fail before any model call")
		stored, getErr := h.st.GetNode(h.ctx, node.ID)
		require.NoError(t, getErr)
		require.Equal(t, domain.NodeFailed, stored.Status)
	}
}

func TestREAProviderUnavailableAndLabContextAllowedPaths(t *testing.T) {
	report := `{"status":"done","summary":"specialist node complete","observations":[],"hypotheses":[],"findings":[],"artifacts":[],"proposed_next":[]}`
	for _, tc := range []struct {
		role string
		gate WorkerRoleContext
	}{
		{agents.RoleLabReplay, WorkerRoleContext{HasLabContext: true}},
		{agents.RoleREAAnalyst, WorkerRoleContext{HasREAProvider: true}},
	} {
		h := newHarness(t)
		h.seedAll(0)
		h.eng.WorkerRoleContexts = fakeWorkerRoleContextProvider{ctx: tc.gate}
		h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
			require.Equal(t, tc.role, req.AgentRole)
			require.Contains(t, req.Req.System, strings.ToUpper(tc.role)+" ROLE SKILL")
			for _, spec := range req.Req.Tools {
				for _, liveName := range []string{"http_fetch", "poc_runner", "web_fetch", "kb_search", "interactsh_poll"} {
					require.NotEqual(t, liveName, spec.Name, "specialist role must not receive live tool %s", liveName)
				}
			}
			return gateway.CallResult{Text: report}, nil
		}
		run, node := newInternalRunNode(h, tc.role)
		require.NoError(t, h.eng.executeWorkerNode(h.ctx, run, node), tc.role)
		stored, err := h.st.GetNode(h.ctx, node.ID)
		require.NoError(t, err)
		require.Equal(t, domain.NodeDone, stored.Status)
		require.Len(t, h.gw.snapshot(), 1)
		require.Empty(t, h.tools.snapshot())
	}
}

func TestSpecialistRoleToolPolicyAllowlistsAndMissingContext(t *testing.T) {
	h := newHarness(t)
	eng := h.eng

	for _, tool := range []string{
		"lab_service_start", "lab_service_stop", "lab_service_status",
		"lab_service_action", "lab_service_reconcile",
	} {
		require.True(t, eng.ToolAllowed(agents.RoleLabReplay, tool), tool)
	}
	for _, tool := range []string{
		"rea_analyze_artifact", "rea_query_evidence", "app_capability_status",
		"coverage_import", "evidence_import",
	} {
		require.True(t, eng.ToolAllowed(agents.RoleREAAnalyst, tool), tool)
	}
	for _, role := range []string{agents.RoleLabReplay, agents.RoleREAAnalyst} {
		for _, denied := range []string{
			"http_fetch", "poc_runner", "nmap_scan", "web_fetch", "web_search",
			"kb_search", "interactsh_poll", "adb_action", "frida_action",
		} {
			require.False(t, eng.ToolAllowed(role, denied), "%s must deny %s", role, denied)
		}
	}
	require.False(t, eng.ToolAllowed(agents.RoleLabReplay, "rea_analyze_artifact"))
	require.False(t, eng.ToolAllowed(agents.RoleREAAnalyst, "lab_service_start"))

	// Existing roles keep their tool policy.
	require.True(t, eng.ToolAllowed(agents.RoleRecon, "http_fetch"))
	require.True(t, eng.ToolAllowed(agents.RoleRecon, "kb_search"))
	require.True(t, eng.ToolAllowed(agents.RoleVerifier, "poc_runner"))
	require.False(t, eng.ToolAllowed(agents.RoleRecon, "poc_runner"))
	require.True(t, eng.ToolAllowed(agents.RoleSupervisor, agents.ToolRunPlaybook))
	require.False(t, eng.ToolAllowed(agents.RoleSupervisor, "http_fetch"))
	require.False(t, eng.ToolAllowed("", ""))

	// Tool calls for specialist roles fail closed without capability context.
	h.seedAll(0)
	for _, tc := range []struct {
		role, tool, code string
	}{
		{agents.RoleLabReplay, "lab_service_status", "lab_context_required"},
		{agents.RoleREAAnalyst, "rea_query_evidence", "rea_provider_unavailable"},
	} {
		run, node := newInternalRunNode(h, tc.role)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, providers.ToolCall{
			ID: "call-" + tc.role, Name: tc.tool, Arguments: `{"service_id":"svc-lab"}`,
		}, "nonce", "")
		require.NoError(t, err, tc.role)
		require.Equal(t, agents.ToolStatusDenied, outcome.Status, tc.role)
		require.Contains(t, outcome.Error, tc.code)
	}
	require.Empty(t, h.tools.snapshot())
}

func TestSpecialistRoleModelRouting(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir()+"/specialist-router.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer := newTestSealer(t)
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)

	mk := func(id, model string) domain.ProviderProfile {
		return domain.ProviderProfile{
			ID: id, Name: "Profile " + id, Protocol: domain.ProtocolOpenAIChat,
			BaseURL: "http://provider.local/v1", APIKeyEncrypted: sealBytes(t, sealer, "sk-secret"),
			AuthStyle: domain.AuthBearer, DefaultModel: model, Status: "active",
			CreatedAt: now, UpdatedAt: now,
		}
	}
	for _, p := range []domain.ProviderProfile{
		mk("p-default", "default-model"),
		mk("p-lab", "lab-model"),
		mk("p-rea", "rea-model"),
	} {
		require.NoError(t, st.CreateProviderProfile(ctx, p))
	}
	router := &StoreRouter{Store: st, Sealer: sealer}
	run := domain.Run{ID: "run-specialist", ModelRoutingJSON: `{
		"lab_replay":{"provider_profile_id":"p-lab","model":"lab-specialist-model"},
		"rea_analyst":{"provider_profile_id":"p-rea","model":"rea-specialist-model"},
		"default":{"provider_profile_id":"p-default"}
	}`}

	res, err := router.Route(ctx, run, agents.RoleLabReplay)
	require.NoError(t, err)
	require.Equal(t, "p-lab", res.Profile.ID)
	require.Equal(t, "lab-specialist-model", res.Model)

	res, err = router.Route(ctx, run, agents.RoleREAAnalyst)
	require.NoError(t, err)
	require.Equal(t, "p-rea", res.Profile.ID)
	require.Equal(t, "rea-specialist-model", res.Model)

	// Unmatched roles keep using the default route.
	res, err = router.Route(ctx, run, agents.RoleRecon)
	require.NoError(t, err)
	require.Equal(t, "p-default", res.Profile.ID)
	require.Equal(t, "default-model", res.Model)

	// No routing entries falls back to the first active profile as before.
	res, err = router.Route(ctx, domain.Run{ID: "run-fallback", ModelRoutingJSON: "{}"}, agents.RoleREAAnalyst)
	require.NoError(t, err)
	require.Equal(t, "p-default", res.Profile.ID)
}
