package engine

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/datatools"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/toolexec"
)

const datatoolsFixtureCommit = "40ec65b3d4b2d48f7879791ef5066b4e481f42cb"

const datatoolsFixtureIndex = `{"version":1,"source":"PayloadsAllTheThings","source_commit":"` + datatoolsFixtureCommit + `","license":"MIT","entries":[` +
	`{"category":"xss","title":"Polyglot XSS","path":"payloads/xss/02-polyglot.md","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","bytes":128,"headings":["Polyglot XSS","Common Payloads"],"snippets":["<script>alert(1)</script>","<img src=x onerror=alert(1)>"],"source_commit":"` + datatoolsFixtureCommit + `","license":"MIT"},` +
	`{"category":"sqli","title":"SQL Injection","path":"payloads/sqli/README.md","sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","bytes":96,"headings":["SQL Injection"],"snippets":["' OR '1'='1"],"source_commit":"` + datatoolsFixtureCommit + `","license":"MIT"}` +
	`]}`

type datatoolsFixtureReader struct {
	mu    sync.Mutex
	calls []string
	err   error
}

func (r *datatoolsFixtureReader) ReadDataFile(_ context.Context, datasetID string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, datasetID)
	if r.err != nil {
		return nil, r.err
	}
	if datasetID != datatools.PayloadIndexDatasetID {
		return nil, errors.New("unexpected dataset " + datasetID)
	}
	return []byte(datatoolsFixtureIndex), nil
}

func (r *datatoolsFixtureReader) callSnapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.calls...)
}

func newDatatoolsServiceForTest() (*datatools.Service, *datatoolsFixtureReader) {
	reader := &datatoolsFixtureReader{}
	return datatools.NewService(reader), reader
}

func TestPayloadLookupRegistryMetadataAndRoles(t *testing.T) {
	spec, ok := LookupInternalTool(datatools.ToolName)
	require.True(t, ok, "payload_lookup must be registered in the shared internal-tool registry")
	require.Equal(t, datatools.ToolName, spec.Name)
	require.NotEmpty(t, spec.Description)
	require.Equal(t, []string{"recon", "analyst", "exploit", "verifier"}, spec.Roles)
	require.NotEmpty(t, spec.Schema)
	require.NotNil(t, spec.Validate)
	require.NotNil(t, spec.Sanitize)
	require.NotNil(t, spec.PolicyMeta)
	require.NotNil(t, spec.Execute)

	meta, err := spec.PolicyMeta(json.RawMessage(`{}`))
	require.NoError(t, err)
	require.Equal(t, datatools.ToolName, meta.Name)
	require.Equal(t, policy.PackCuratedData, meta.Pack)
	require.Equal(t, policy.ClassKB, meta.Class)
	require.Equal(t, "low", meta.Risk)
	require.Equal(t, "local", meta.NetworkMode)
	require.Equal(t, "kb", meta.ApprovalClass)
	require.Equal(t, "_default", meta.ActionKey)
	require.Equal(t, map[string]string{"_default": "kb"}, meta.ActionClasses)
	require.False(t, meta.RequiresApproval)
	require.Empty(t, meta.LabProfile)

	// Roles: allowed for recon/analyst/exploit/verifier, absent for planner/reporter/etc.
	for _, role := range []string{"recon", "analyst", "exploit", "verifier"} {
		found := false
		for _, listed := range ListInternalTools(role) {
			if listed.Name == datatools.ToolName {
				found = true
			}
		}
		require.True(t, found, "role %s must list payload_lookup", role)
		providerFound := false
		for _, ts := range InternalToolSpecsForRole(role) {
			if ts.Name == datatools.ToolName {
				providerFound = true
				require.NotEmpty(t, ts.InputSchema)
			}
		}
		require.True(t, providerFound, "provider specs for role %s must include payload_lookup", role)
	}
	for _, role := range []string{"planner", "reporter", "supervisor", "curator", agents.RoleLabReplay, agents.RoleREAAnalyst} {
		for _, listed := range ListInternalTools(role) {
			require.NotEqual(t, datatools.ToolName, listed.Name, "role %s must not list payload_lookup", role)
		}
		for _, ts := range InternalToolSpecsForRole(role) {
			require.NotEqual(t, datatools.ToolName, ts.Name, "provider specs for role %s must not include payload_lookup", role)
		}
		for _, ts := range toolSpecsForRole(role) {
			require.NotEqual(t, datatools.ToolName, ts.Name, "tool specs for role %s must not include payload_lookup", role)
		}
	}
	for _, role := range []string{"recon", "analyst", "exploit", "verifier"} {
		found := false
		for _, ts := range toolSpecsForRole(role) {
			if ts.Name == datatools.ToolName {
				found = true
			}
		}
		require.True(t, found, "tool specs for role %s must include payload_lookup", role)
	}

	canonical, err := spec.Validate(json.RawMessage(`{"query":"polyglot"}`))
	require.NoError(t, err)
	require.JSONEq(t, `{"query":"polyglot","limit":5}`, string(canonical))
	_, err = spec.Validate(json.RawMessage(`{"query":"xss","extra":true}`))
	require.Error(t, err)
	sanitized, err := spec.Sanitize(canonical, domain.Engagement{}, nil, nil)
	require.NoError(t, err)
	require.Equal(t, string(canonical), string(sanitized))

	secretCanonical, err := spec.Validate(json.RawMessage(`{"query":"Authorization: Bearer sk-abcdef1234567890"}`))
	require.NoError(t, err)
	sanitized, err = spec.Sanitize(secretCanonical, domain.Engagement{}, nil, nil)
	require.NoError(t, err)
	require.NotContains(t, string(sanitized), "sk-abcdef1234567890")
	require.Contains(t, string(sanitized), "[REDACTED]")

	hash, err := spec.ApprovalHash(testEngagementID, canonical, meta)
	require.NoError(t, err)
	require.NotEmpty(t, hash)
	hash2, err := spec.ApprovalHash(testEngagementID, canonical, meta)
	require.NoError(t, err)
	require.Equal(t, hash, hash2)

	svc, _ := newDatatoolsServiceForTest()
	eng := New(Config{Store: nil, PayloadLookup: svc})
	require.Same(t, svc, eng.PayloadLookup)
}

func TestRoleEnumRippleKeepsPayloadLookupDeniedToSpecialists(t *testing.T) {
	// V5 crypto internal tools reuse the existing worker role vocabulary
	// (exploit/verifier/recon/lab_replay/rea_analyst); the additive role ripple
	// must not widen existing curated-data tool visibility.
	for _, role := range []string{"recon", agents.RoleExploit, agents.RoleVerifier, agents.RoleLabReplay, agents.RoleREAAnalyst} {
		require.True(t, agents.ValidWorkerRole(role), role)
	}
	for _, role := range []string{agents.RoleLabReplay, agents.RoleREAAnalyst} {
		require.False(t, toolCatalogRoleAllows(role, datatools.ToolName), "%s must stay denied payload_lookup", role)
	}
}

func toolCatalogRoleAllows(role, tool string) bool {
	for _, ts := range toolSpecsForRole(role) {
		if ts.Name == tool {
			return true
		}
	}
	return false
}

func TestPayloadLookupRiskBasedAutoExecutesWithoutSandbox(t *testing.T) {
	h := newHarness(t)
	seedIntelPolicy(t, h, func(p *domain.EngagementPolicy) {
		p.AllowedPacksTools = []string{policy.PackCuratedData}
	})
	svc, reader := newDatatoolsServiceForTest()
	h.eng.PayloadLookup = svc
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{}, errors.New("sandbox must not be called for payload_lookup")
	}
	run, node := newInternalRunNode(h, agents.RoleRecon)
	call := internalToolCall(datatools.ToolName, `{"query":"polyglot","limit":3}`)
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
	require.Contains(t, outcome.Output, `"trust":"untrusted"`)
	require.Contains(t, outcome.Output, `"license":"MIT"`)
	require.Contains(t, outcome.Output, `"source_commit":"`+datatoolsFixtureCommit+`"`)
	require.Contains(t, outcome.Output, "Polyglot XSS")
	require.Empty(t, h.tools.snapshot(), "payload_lookup must never touch the sandbox")
	require.Equal(t, []string{datatools.PayloadIndexDatasetID}, reader.callSnapshot())

	approvals, err := h.st.ListApprovalsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Empty(t, approvals, "risk_based low-risk kb/local payload_lookup is auto-allowed")
	invocations, err := h.st.ListToolInvocationsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, invocations, 1)
	require.Equal(t, domain.InvocationDone, invocations[0].Status)
	require.Equal(t, datatools.ToolName, invocations[0].ToolName)
	require.JSONEq(t, `{"query":"polyglot","limit":3}`, invocations[0].ArgsJSON)

	events := h.events(run.ID)
	var toolCall, toolResult bool
	for _, ev := range events {
		if ev.Kind == "tool_call" && strings.Contains(ev.PayloadJSON, datatools.ToolName) {
			toolCall = true
		}
		if ev.Kind == "tool_result" && strings.Contains(ev.PayloadJSON, datatools.ToolName) {
			toolResult = true
			require.Contains(t, ev.PayloadJSON, invocations[0].ID)
			require.Contains(t, ev.PayloadJSON, "done")
		}
	}
	require.True(t, toolCall, "tool_call audit event missing")
	require.True(t, toolResult, "tool_result audit event missing")
	require.NotContains(t, outcome.Output, "sk-")

	// Engine wraps tool results as untrusted for model messages.
	msg := toolResultMessageFromOutcome(call, outcome, "nonce-1")
	require.Len(t, msg.Content, 1)
	require.Contains(t, msg.Content[0].Output, "<<<UNTRUSTED:nonce-1:tool_result>>>")
	require.Contains(t, msg.Content[0].Output, `"trust":"untrusted"`)
}

func TestPayloadLookupRoleDeniedAndNilServiceFailClosed(t *testing.T) {
	for _, role := range []string{agents.RolePlanner, agents.RoleReporter} {
		h := newHarness(t)
		seedIntelPolicy(t, h, func(p *domain.EngagementPolicy) {
			p.AllowedPacksTools = []string{policy.PackCuratedData}
		})
		svc, reader := newDatatoolsServiceForTest()
		h.eng.PayloadLookup = svc
		h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
			return toolexec.ExecuteResult{}, errors.New("sandbox must not be called")
		}
		run, node := newInternalRunNode(h, role)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(datatools.ToolName, `{"query":"polyglot"}`), "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDenied, outcome.Status, role)
		require.Contains(t, outcome.Error, "not allowed for role")
		require.Empty(t, reader.callSnapshot())
		require.Empty(t, h.tools.snapshot())
	}

	t.Run("nil payload lookup service fails closed without sandbox", func(t *testing.T) {
		h := newHarness(t)
		seedIntelPolicy(t, h, func(p *domain.EngagementPolicy) {
			p.AllowedPacksTools = []string{policy.PackCuratedData}
		})
		h.eng.PayloadLookup = nil
		h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
			return toolexec.ExecuteResult{}, errors.New("sandbox must not be called")
		}
		run, node := newInternalRunNode(h, agents.RoleRecon)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(datatools.ToolName, `{"query":"polyglot"}`), "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusFailed, outcome.Status)
		require.Contains(t, outcome.Error, "payload lookup service is not configured")
		require.Empty(t, h.tools.snapshot())
	})
}

func TestPayloadLookupStrictApprovalPackAllowlistAndValidation(t *testing.T) {
	t.Run("strict mode requires approval then executes once", func(t *testing.T) {
		h := newHarness(t)
		seedIntelPolicy(t, h, func(p *domain.EngagementPolicy) {
			p.ApprovalMode = domain.ApprovalModeStrict
			p.AllowedPacksTools = []string{policy.PackCuratedData}
		})
		svc, reader := newDatatoolsServiceForTest()
		h.eng.PayloadLookup = svc
		h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
			return toolexec.ExecuteResult{}, errors.New("sandbox must not be called")
		}
		run, node := newInternalRunNode(h, agents.RoleAnalyst)
		call := internalToolCall(datatools.ToolName, `{"query":"polyglot"}`)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status, outcome.Error)
		require.NotEmpty(t, outcome.ApprovalID)
		require.Empty(t, reader.callSnapshot(), "service must not execute before approval")
		approval, err := h.st.GetApproval(h.ctx, outcome.ApprovalID)
		require.NoError(t, err)
		require.Equal(t, domain.ApprovalPending, approval.Status)
		require.Equal(t, "low", approval.Risk)
		require.Contains(t, approval.ProposedActionJSON, datatools.ToolName)
		require.Contains(t, approval.ProposedActionJSON, "polyglot")

		require.NoError(t, h.st.DecideApproval(h.ctx, approval.ID, domain.ApprovalApproved, "ok", *h.now))
		outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, call, approval.ID)
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		require.Equal(t, []string{datatools.PayloadIndexDatasetID}, reader.callSnapshot())
		require.Empty(t, h.tools.snapshot())

		// Single-use approval is still enforced.
		outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, call, approval.ID)
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDenied, outcome.Status)
		require.Contains(t, outcome.Error, "already used")
	})

	t.Run("pack allowlist denial wins", func(t *testing.T) {
		h := newHarness(t)
		seedIntelPolicy(t, h, func(p *domain.EngagementPolicy) {
			p.AllowedPacksTools = []string{policy.PackWebPhase2}
		})
		svc, reader := newDatatoolsServiceForTest()
		h.eng.PayloadLookup = svc
		h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
			return toolexec.ExecuteResult{}, errors.New("sandbox must not be called")
		}
		run, node := newInternalRunNode(h, agents.RoleRecon)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(datatools.ToolName, `{"query":"polyglot"}`), "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDenied, outcome.Status)
		require.Contains(t, outcome.Error, "not in allowed packs/tools")
		require.Empty(t, reader.callSnapshot())
		require.Empty(t, h.tools.snapshot())
	})

	t.Run("invalid args fail without approval or sandbox", func(t *testing.T) {
		h := newHarness(t)
		seedIntelPolicy(t, h, func(p *domain.EngagementPolicy) {
			p.AllowedPacksTools = []string{policy.PackCuratedData}
		})
		svc, reader := newDatatoolsServiceForTest()
		h.eng.PayloadLookup = svc
		h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
			return toolexec.ExecuteResult{}, errors.New("sandbox must not be called")
		}
		run, node := newInternalRunNode(h, agents.RoleRecon)
		for _, args := range []string{
			`{"query":"polyglot","extra":1}`,
			`{"query":""}`,
			`{"query":"xss","limit":11}`,
			`{"query":"xss","category":"other"}`,
		} {
			outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(datatools.ToolName, args), "nonce", "")
			require.NoError(t, err)
			require.Equal(t, agents.ToolStatusFailed, outcome.Status, args)
			require.Contains(t, outcome.Error, "invalid arguments")
		}
		require.Empty(t, reader.callSnapshot())
		require.Empty(t, h.tools.snapshot())
		approvals, err := h.st.ListApprovalsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Empty(t, approvals)
	})

	t.Run("secrets in query are redacted before persistence", func(t *testing.T) {
		h := newHarness(t)
		seedIntelPolicy(t, h, func(p *domain.EngagementPolicy) {
			p.AllowedPacksTools = []string{policy.PackCuratedData}
		})
		svc, reader := newDatatoolsServiceForTest()
		h.eng.PayloadLookup = svc
		run, node := newInternalRunNode(h, agents.RoleRecon)
		secret := "sk-abcdef1234567890"
		call := internalToolCall(datatools.ToolName, `{"query":"Authorization: Bearer `+secret+`"}`)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		require.Equal(t, []string{datatools.PayloadIndexDatasetID}, reader.callSnapshot())
		require.NotContains(t, outcome.Output, secret)
		invocations, err := h.st.ListToolInvocationsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Len(t, invocations, 1)
		require.NotContains(t, invocations[0].ArgsJSON, secret)
		require.Contains(t, invocations[0].ArgsJSON, "[REDACTED]")
		events := h.events(run.ID)
		for _, ev := range events {
			require.NotContains(t, ev.PayloadJSON, secret)
		}
	})
}
