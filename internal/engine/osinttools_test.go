package engine

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/osinttools"
	"pwnix/internal/policy"
	"pwnix/internal/toolexec"
)

type fakeEngineOSINT struct {
	mu   sync.Mutex
	reqs []intel.OSINTRequest
	res  intel.OSINTResult
	err  error
}

func (f *fakeEngineOSINT) OSINTLookup(_ context.Context, req intel.OSINTRequest) (intel.OSINTResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, req)
	if f.err != nil {
		return intel.OSINTResult{}, f.err
	}
	return f.res, nil
}

func (f *fakeEngineOSINT) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.reqs)
}

func seedOSINTPolicy(t *testing.T, h *harness, mutate func(*domain.EngagementPolicy)) {
	t.Helper()
	seedIntelPolicy(t, h, func(p *domain.EngagementPolicy) {
		p.AllowedPacksTools = []string{policy.PackCVEResearch, policy.PackReconExt}
		p.PassiveSourcesEnabled = []string{
			"osint:crtsh", "osint:urlscan", "osint:shodan", "osint:censys", "osint:securitytrails",
		}
		if mutate != nil {
			mutate(p)
		}
	})
}

func TestOSINTLookupTool(t *testing.T) {
	spec, ok := LookupInternalTool(osinttools.ToolName)
	require.True(t, ok, "osint_lookup must be registered in the shared internal tool registry")
	require.Equal(t, osinttools.ToolName, spec.Name)
	require.ElementsMatch(t, []string{"recon", "analyst"}, spec.Roles)
	require.Equal(t, GateModeGated, spec.GateMode)
	require.True(t, spec.PlannerSelectable)
	require.NotEmpty(t, spec.Schema)
	require.NotEmpty(t, spec.Description)

	// Role filtering: recon/analyst see it, other roles do not.
	hasTool := func(role string) bool {
		for _, s := range ListInternalTools(role) {
			if s.Name == osinttools.ToolName {
				return true
			}
		}
		return false
	}
	require.True(t, hasTool("recon"))
	require.True(t, hasTool("analyst"))
	require.False(t, hasTool("verifier"))
	require.False(t, hasTool("exploit"))
	require.False(t, hasTool("reporter"))

	// Idempotent init: repeated calls register no duplicates.
	for i := 0; i < 3; i++ {
		require.NoError(t, EnsureInternalToolsRegistered())
	}
	count := 0
	for _, s := range ListInternalTools("") {
		if s.Name == osinttools.ToolName {
			count++
		}
	}
	require.Equal(t, 1, count)

	t.Run("executes through registry with audit events", func(t *testing.T) {
		h := newHarness(t)
		seedOSINTPolicy(t, h, nil)
		fake := &fakeEngineOSINT{res: intel.OSINTResult{
			Provider: "crtsh", Domain: "example.com",
			Records: []intel.OSINTRecord{{Host: "api.example.com", Source: "crtsh"}},
			Total:   1,
			Citation: intel.Citation{
				Source: "osint:crtsh", URL: "https://crt.sh", LicenseNote: "CT",
			},
			QueriedAt: *h.now,
		}}
		h.eng.OSINT = &osinttools.Service{Intel: fake, Store: h.st, Now: func() time.Time { return *h.now }}
		h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
			return toolexec.ExecuteResult{}, errors.New("sandbox must not be called for internal tools")
		}
		run, node := newInternalRunNode(h, agents.RoleRecon)
		call := internalToolCall(osinttools.ToolName, `{"provider":"crtsh","domain":"example.com"}`)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		require.Contains(t, outcome.Output, `"cached":false`)
		require.Contains(t, outcome.Output, "api.example.com")
		require.Equal(t, 1, fake.calls())
		require.Equal(t, intel.OSINTRequest{Provider: "crtsh", Domain: "example.com", Limit: 25}, fake.reqs[0])
		require.Empty(t, h.tools.snapshot(), "sandbox must never run for osint_lookup")

		invocations, err := h.st.ListToolInvocationsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Len(t, invocations, 1)
		require.JSONEq(t, `{"domain":"example.com","limit":25,"provider":"crtsh"}`, invocations[0].ArgsJSON)

		events, err := h.st.ListEvents(h.ctx, nil, 0, 200)
		require.NoError(t, err)
		var requested, completed int
		for _, ev := range events {
			switch ev.Kind {
			case "osint_lookup_requested":
				requested++
				require.Equal(t, node.ID, ev.NodeID)
				require.NotNil(t, ev.RunID)
				require.Equal(t, run.ID, *ev.RunID)
				require.Contains(t, ev.PayloadJSON, `"domain":"example.com"`)
				require.Contains(t, ev.PayloadJSON, `"provider":"crtsh"`)
				require.Contains(t, ev.PayloadJSON, `"status":"requested"`)
			case "osint_lookup_completed":
				completed++
				require.Equal(t, node.ID, ev.NodeID)
				require.Contains(t, ev.PayloadJSON, `"status":"completed"`)
				require.Contains(t, ev.PayloadJSON, `"cached":false`)
				require.Contains(t, ev.PayloadJSON, `"stale":false`)
			}
		}
		require.Equal(t, 1, requested)
		require.Equal(t, 1, completed)
	})

	t.Run("role allowlist rejects wrong role before execution", func(t *testing.T) {
		h := newHarness(t)
		seedOSINTPolicy(t, h, nil)
		fake := &fakeEngineOSINT{}
		h.eng.OSINT = &osinttools.Service{Intel: fake, Store: h.st}
		run, node := newInternalRunNode(h, agents.RoleVerifier)
		call := internalToolCall(osinttools.ToolName, `{"provider":"crtsh","domain":"example.com"}`)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDenied, outcome.Status)
		require.Contains(t, outcome.Error, "not allowed for role")
		require.Equal(t, 0, fake.calls())
	})

	t.Run("scope denial fails closed before provider call", func(t *testing.T) {
		h := newHarness(t)
		seedOSINTPolicy(t, h, nil)
		fake := &fakeEngineOSINT{}
		h.eng.OSINT = &osinttools.Service{Intel: fake, Store: h.st}
		run, node := newInternalRunNode(h, agents.RoleAnalyst)
		call := internalToolCall(osinttools.ToolName, `{"provider":"crtsh","domain":"out-of-scope.org"}`)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusFailed, outcome.Status)
		require.Contains(t, outcome.Error, "scope denied")
		require.Equal(t, 0, fake.calls())
	})

	t.Run("unconfigured service fails closed", func(t *testing.T) {
		h := newHarness(t)
		seedOSINTPolicy(t, h, nil)
		h.eng.OSINT = nil
		run, node := newInternalRunNode(h, agents.RoleRecon)
		call := internalToolCall(osinttools.ToolName, `{"provider":"crtsh","domain":"example.com"}`)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusFailed, outcome.Status)
		require.Contains(t, outcome.Error, "osint service is not configured")
	})
}

func TestOSINTLookupPolicy(t *testing.T) {
	eng := domain.Engagement{ID: "eng-1", Status: domain.EngagementActive}
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	pol := func(mode domain.ApprovalMode, passive, allowed []string) domain.EngagementPolicy {
		return domain.EngagementPolicy{
			EngagementID: "eng-1", ApprovalMode: mode,
			PassiveSourcesEnabled: passive, AllowedPacksTools: allowed,
		}
	}
	metaFor := func(provider string) policy.ToolMeta {
		meta, err := osinttools.PolicyMeta(json.RawMessage(`{"provider":"` + provider + `","domain":"example.com"}`))
		require.NoError(t, err)
		return meta
	}
	v2For := func(meta policy.ToolMeta, p domain.EngagementPolicy) policy.DecisionV2 {
		return policy.EvaluateToolV2(policy.ToolV2Context{
			Tool: meta.Name, Pack: meta.Pack, ActionClass: meta.ApprovalClass,
			ApprovalClass: meta.ApprovalClass, Risk: meta.Risk, NetworkMode: meta.NetworkMode,
			RequiresApproval: meta.RequiresApproval, PassiveSource: meta.PassiveSource,
			Engagement: eng, Policy: p, TargetHost: "example.com", Caps: domain.DefaultCaps(), Now: now,
		})
	}

	// Low providers (crtsh/urlscan): allowed only with the exact token.
	for _, provider := range []string{"crtsh", "urlscan"} {
		meta := metaFor(provider)
		token := "osint:" + provider
		require.Equal(t, policy.DecisionAllow, policy.Evaluate(eng, pol(domain.ApprovalModeRiskBased, []string{token}, nil), meta, now).Kind, provider)
		require.Equal(t, policy.DecisionDeny, policy.Evaluate(eng, pol(domain.ApprovalModeRiskBased, nil, nil), meta, now).Kind, provider)
		require.Equal(t, policy.DecisionDeny, policy.Evaluate(eng, pol(domain.ApprovalModeRiskBased, []string{"osint:shodan"}, nil), meta, now).Kind, provider)
		require.Equal(t, policy.DecisionRequireApproval, policy.Evaluate(eng, pol(domain.ApprovalModeStrict, []string{token}, nil), meta, now).Kind, provider)
		require.Equal(t, policy.DecisionDeny, policy.Evaluate(eng, pol(domain.ApprovalModeStrict, nil, nil), meta, now).Kind, provider)
		require.Equal(t, policy.DecisionAutoAllow, v2For(meta, pol(domain.ApprovalModeRiskBased, []string{token}, nil)).Decision, provider)
		require.Equal(t, policy.DecisionDeny, v2For(meta, pol(domain.ApprovalModeRiskBased, nil, nil)).Decision, provider)
		require.Equal(t, policy.DecisionStepUp, v2For(meta, pol(domain.ApprovalModeStrict, []string{token}, nil)).Decision, provider)
		require.Equal(t, policy.DecisionDeny, v2For(meta, pol(domain.ApprovalModeStrict, nil, nil)).Decision, provider)
		// Pack allowlist denial wins even with the token enabled.
		denied := policy.Evaluate(eng, pol(domain.ApprovalModeRiskBased, []string{token}, []string{"cve-kb"}), meta, now)
		require.Equal(t, policy.DecisionDeny, denied.Kind)
		require.Contains(t, denied.Reason, "allowed packs/tools")
		require.Equal(t, policy.DecisionDeny, v2For(meta, pol(domain.ApprovalModeRiskBased, []string{token}, []string{"cve-kb"})).Decision)
	}

	// Medium providers (shodan/censys/securitytrails): approval required even
	// in lab, token still required.
	for _, provider := range []string{"shodan", "censys", "securitytrails"} {
		meta := metaFor(provider)
		token := "osint:" + provider
		require.Equal(t, policy.DecisionRequireApproval, policy.Evaluate(eng, pol(domain.ApprovalModeRiskBased, []string{token}, nil), meta, now).Kind, provider)
		require.Equal(t, policy.DecisionDeny, policy.Evaluate(eng, pol(domain.ApprovalModeRiskBased, nil, nil), meta, now).Kind, provider)
		require.Equal(t, policy.DecisionRequireApproval, policy.Evaluate(eng, pol(domain.ApprovalModeStrict, []string{token}, nil), meta, now).Kind, provider)
		require.Equal(t, policy.DecisionDeny, policy.Evaluate(eng, pol(domain.ApprovalModeStrict, nil, nil), meta, now).Kind, provider)
		require.Equal(t, policy.DecisionStepUp, v2For(meta, pol(domain.ApprovalModeRiskBased, []string{token}, nil)).Decision, provider)
		require.Equal(t, policy.DecisionDeny, v2For(meta, pol(domain.ApprovalModeRiskBased, nil, nil)).Decision, provider)
	}

	if _, ok := LookupInternalTool(osinttools.ToolName); !ok {
		t.Fatal("osint_lookup registry entry missing")
	}
}

func TestOSINTLookupApproval(t *testing.T) {
	t.Run("medium provider requires approval and executes once after decision", func(t *testing.T) {
		h := newHarness(t)
		seedOSINTPolicy(t, h, nil)
		fake := &fakeEngineOSINT{res: intel.OSINTResult{
			Provider: "shodan", Domain: "example.com",
			Records: []intel.OSINTRecord{{Host: "api.example.com", IP: "203.0.113.10", Port: 443, Source: "shodan"}},
			Total:   1, QueriedAt: *h.now,
		}}
		h.eng.OSINT = &osinttools.Service{Intel: fake, Store: h.st, Now: func() time.Time { return *h.now }}
		run, node := newInternalRunNode(h, agents.RoleRecon)
		call := internalToolCall(osinttools.ToolName, `{"provider":"shodan","domain":"example.com"}`)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status, outcome.Error)
		require.NotEmpty(t, outcome.ApprovalID)
		require.Equal(t, 0, fake.calls(), "provider must not be called before approval")
		apr, err := h.st.GetApproval(h.ctx, outcome.ApprovalID)
		require.NoError(t, err)
		require.Equal(t, domain.ApprovalPending, apr.Status)
		require.Len(t, apr.InvocationHash, 64)
		inv, err := h.st.GetToolInvocation(h.ctx, apr.ToolInvocationID)
		require.NoError(t, err)
		require.Equal(t, domain.InvocationNeedsApproval, inv.Status)

		require.NoError(t, h.st.DecideApproval(h.ctx, apr.ID, domain.ApprovalApproved, "", *h.now))
		outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, call, apr.ID)
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		require.Equal(t, 1, fake.calls())
		require.Contains(t, outcome.Output, "shodan")

		// Approval is single-use: replay is rejected without calling provider.
		outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, call, apr.ID)
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDenied, outcome.Status)
		require.Contains(t, outcome.Error, "already used")
		require.Equal(t, 1, fake.calls())
	})

	t.Run("changing provider or domain invalidates approval", func(t *testing.T) {
		h := newHarness(t)
		seedOSINTPolicy(t, h, nil)
		fake := &fakeEngineOSINT{res: intel.OSINTResult{Provider: "censys", Domain: "example.com", QueriedAt: *h.now}}
		h.eng.OSINT = &osinttools.Service{Intel: fake, Store: h.st, Now: func() time.Time { return *h.now }}
		run, node := newInternalRunNode(h, agents.RoleRecon)
		call := internalToolCall(osinttools.ToolName, `{"provider":"censys","domain":"example.com"}`)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status)
		apr, err := h.st.GetApproval(h.ctx, outcome.ApprovalID)
		require.NoError(t, err)
		require.NoError(t, h.st.DecideApproval(h.ctx, apr.ID, domain.ApprovalApproved, "", *h.now))
		// Reuse the approval with changed args (different domain).
		changed := internalToolCall(osinttools.ToolName, `{"provider":"censys","domain":"api.example.com"}`)
		outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, changed, apr.ID)
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDenied, outcome.Status)
		require.Contains(t, outcome.Error, "does not match")
		require.Equal(t, 0, fake.calls())
	})

	t.Run("strict mode requires approval for low provider when token present", func(t *testing.T) {
		h := newHarness(t)
		seedOSINTPolicy(t, h, func(p *domain.EngagementPolicy) {
			p.ApprovalMode = domain.ApprovalModeStrict
		})
		fake := &fakeEngineOSINT{res: intel.OSINTResult{Provider: "crtsh", Domain: "example.com", QueriedAt: *h.now}}
		h.eng.OSINT = &osinttools.Service{Intel: fake, Store: h.st, Now: func() time.Time { return *h.now }}
		run, node := newInternalRunNode(h, agents.RoleRecon)
		call := internalToolCall(osinttools.ToolName, `{"provider":"crtsh","domain":"example.com"}`)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status, outcome.Error)
		require.Equal(t, 0, fake.calls())
	})

	t.Run("missing passive token denied before approval", func(t *testing.T) {
		h := newHarness(t)
		seedOSINTPolicy(t, h, func(p *domain.EngagementPolicy) {
			p.PassiveSourcesEnabled = []string{"osint:shodan"}
		})
		fake := &fakeEngineOSINT{}
		h.eng.OSINT = &osinttools.Service{Intel: fake, Store: h.st}
		run, node := newInternalRunNode(h, agents.RoleRecon)
		call := internalToolCall(osinttools.ToolName, `{"provider":"crtsh","domain":"example.com"}`)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDenied, outcome.Status)
		require.Contains(t, outcome.Error, "passive source")
		require.Equal(t, 0, fake.calls())
	})
}
