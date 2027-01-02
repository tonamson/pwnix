package engine

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/providers"
	"pwnix/internal/toolexec"
)

func seedToolCallTopology(t *testing.T, h *harness) {
	t.Helper()
	h.seedEngagement()
	seedToolTopology(t, h)
}

func seedToolTopology(t *testing.T, h *harness) {
	t.Helper()
	now := *h.now
	for _, seg := range []domain.Segment{
		{ID: "seg-a", EngagementID: testEngagementID, Name: "segment-a", Zone: domain.ZoneInternal, CIDR: "10.10.0.0/24", Profile: domain.SegmentProfileL3, CreatedAt: now, UpdatedAt: now},
		{ID: "seg-b", EngagementID: testEngagementID, Name: "segment-b", Zone: domain.ZoneInternal, CIDR: "10.20.0.0/24", Profile: domain.SegmentProfileL3, CreatedAt: now, UpdatedAt: now},
	} {
		require.NoError(t, h.st.CreateSegment(h.ctx, seg))
	}
	for _, asset := range []domain.Asset{
		{ID: "asset-a1", EngagementID: testEngagementID, Kind: domain.AssetHost, Name: "host-a1", IP: "10.10.0.5", Hostname: "a1.corp.example", SegmentID: "seg-a", CreatedAt: now, UpdatedAt: now},
		{ID: "asset-a2", EngagementID: testEngagementID, Kind: domain.AssetHost, Name: "host-a2", IP: "10.10.0.6", Hostname: "a2.corp.example", SegmentID: "seg-a", CreatedAt: now, UpdatedAt: now},
		{ID: "asset-b1", EngagementID: testEngagementID, Kind: domain.AssetHost, Name: "host-b1", IP: "10.20.0.5", Hostname: "b1.corp.example", SegmentID: "seg-b", CreatedAt: now, UpdatedAt: now},
		{ID: "asset-noseg", EngagementID: testEngagementID, Kind: domain.AssetHost, Name: "host-noseg", IP: "10.30.0.5", Hostname: "noseg.corp.example", CreatedAt: now, UpdatedAt: now},
	} {
		require.NoError(t, h.st.CreateAsset(h.ctx, asset))
	}
}

func TestToolCallTargetAndSegmentIgnoresSpoofedSegmentID(t *testing.T) {
	h := newHarness(t)
	seedToolCallTopology(t, h)

	target, segment, err := h.eng.toolCallTargetAndSegment(h.ctx, testEngagementID,
		`{"target":"10.10.0.5","segment_id":"seg-b"}`)
	require.NoError(t, err)
	require.Equal(t, "10.10.0.5", target)
	require.Equal(t, "seg-a", segment, "SegmentID must come from the verified asset, not model args")

	// A single unverified host target fails closed instead of yielding an empty
	// trusted segment (which would bypass segment-scoped campaign rules).
	_, segment, err = h.eng.toolCallTargetAndSegment(h.ctx, testEngagementID,
		`{"target":"10.99.0.5","segment_id":"seg-a"}`)
	require.Error(t, err)
	require.Contains(t, err.Error(), "not verified")
	require.Empty(t, segment)
}

func TestToolCallTargetAndSegmentMultiTargetRequiresVerifiedSameSegment(t *testing.T) {
	h := newHarness(t)
	seedToolCallTopology(t, h)

	target, segment, err := h.eng.toolCallTargetAndSegment(h.ctx, testEngagementID,
		`{"targets":["10.10.0.5","10.10.0.6"]}`)
	require.NoError(t, err)
	require.Equal(t, "10.10.0.5", target)
	require.Equal(t, "seg-a", segment)

	_, _, err = h.eng.toolCallTargetAndSegment(h.ctx, testEngagementID,
		`{"targets":["10.10.0.5","10.20.0.5"]}`)
	require.Error(t, err)
	require.Contains(t, err.Error(), "multiple segments")

	_, _, err = h.eng.toolCallTargetAndSegment(h.ctx, testEngagementID,
		`{"targets":["10.10.0.5","10.99.0.5"]}`)
	require.Error(t, err)
	require.Contains(t, err.Error(), "not verified")

	_, _, err = h.eng.toolCallTargetAndSegment(h.ctx, testEngagementID,
		`{"targets":["10.10.0.5","10.30.0.5"]}`)
	require.Error(t, err)
	require.Contains(t, err.Error(), "not verified")

	// Duplicate targets collapse to the single-target path.
	_, segment, err = h.eng.toolCallTargetAndSegment(h.ctx, testEngagementID,
		`{"targets":["10.10.0.5","10.10.0.5"]}`)
	require.NoError(t, err)
	require.Equal(t, "seg-a", segment)
}

func TestToolCallTargetAndSegmentNormalizesURLTargets(t *testing.T) {
	h := newHarness(t)
	seedToolCallTopology(t, h)

	target, segment, err := h.eng.toolCallTargetAndSegment(h.ctx, testEngagementID,
		`{"targets":["http://10.10.0.5:3000/"]}`)
	require.NoError(t, err)
	require.Equal(t, "10.10.0.5", target)
	require.Equal(t, "seg-a", segment)

	target, segment, err = h.eng.toolCallTargetAndSegment(h.ctx, testEngagementID,
		`{"target":"https://a1.corp.example:8443/path"}`)
	require.NoError(t, err)
	require.Equal(t, "a1.corp.example", target)
	require.Equal(t, "seg-a", segment)

	_, _, err = h.eng.toolCallTargetAndSegment(h.ctx, testEngagementID,
		`{"targets":["http://10.99.0.5:3000/"]}`)
	require.Error(t, err)
	require.Contains(t, err.Error(), "not verified")
}

func TestToolCallTargetAndSegmentDomainIsLogicalFallback(t *testing.T) {
	h := newHarness(t)
	seedToolCallTopology(t, h)

	// AD domain + dc: only dc is a host target; the domain must not be
	// verified as a second host asset.
	target, segment, err := h.eng.toolCallTargetAndSegment(h.ctx, testEngagementID,
		`{"action":"userenum","domain":"corp.example","dc":"10.10.0.5","wordlist_id":"users-small"}`)
	require.NoError(t, err)
	require.Equal(t, "10.10.0.5", target)
	require.Equal(t, "seg-a", segment)

	target, segment, err = h.eng.toolCallTargetAndSegment(h.ctx, testEngagementID,
		`{"domain":"corp.example","dc":"10.10.0.5","credential_ref":"cred-1"}`)
	require.NoError(t, err)
	require.Equal(t, "10.10.0.5", target)
	require.Equal(t, "seg-a", segment)

	// Domain-only stays a logical target with no verified segment; scope/L3
	// handles the logical name.
	target, segment, err = h.eng.toolCallTargetAndSegment(h.ctx, testEngagementID,
		`{"domain":"corp.example","credential_ref":"cred-1"}`)
	require.NoError(t, err)
	require.Equal(t, "corp.example", target)
	require.Empty(t, segment)

	// A host field wins over the domain fallback.
	target, segment, err = h.eng.toolCallTargetAndSegment(h.ctx, testEngagementID,
		`{"domain":"corp.example","hostname":"a1.corp.example"}`)
	require.NoError(t, err)
	require.Equal(t, "a1.corp.example", target)
	require.Equal(t, "seg-a", segment)
}

func TestToolCallUnverifiedHostTargetCannotReachPolicyAutoAllow(t *testing.T) {
	h := newHarness(t)
	seedToolCallTopology(t, h)
	h.seedPolicy(0)
	h.seedScopeAndRates()

	pol, err := h.st.GetEngagementPolicy(h.ctx, testEngagementID)
	require.NoError(t, err)
	// A segment-scoped deny rule only matches the verified segment. An empty
	// segment would fall through to risk-based auto-allow, which is why an
	// unverified host target must fail before policy evaluation.
	pol.CampaignRulesJSON = `[{"id":"deny-seg-a","constraints":{"segments":["seg-a"]},"decision":"deny"}]`
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, *pol))
	eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	decision := policy.EvaluateV2(policy.ActionContext{
		Tool: "http_fetch", Risk: "low", Engagement: *eng, Policy: *pol,
		TargetHost: "10.99.0.5", Now: *h.now,
	})
	require.Equal(t, policy.DecisionAutoAllow, decision.Decision)

	run, node := newInternalRunNode(h, agents.RoleRecon)
	// The refusal is surfaced as a denied tool outcome (not a hard error) so
	// the worker LLM can retarget instead of the node dying; the security
	// invariant is unchanged — the call never reaches the tool runner.
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, providers.ToolCall{
		ID: "call-unverified", Name: "http_fetch", Arguments: `{"target":"10.99.0.5"}`,
	}, "nonce", "")
	require.NoError(t, err, "out-of-scope target must not bubble a hard error")
	require.Equal(t, agents.ToolStatusDenied, outcome.Status)
	require.Equal(t, "target_not_in_scope", outcome.ErrorCode)
	require.Contains(t, outcome.Error, "not verified")
	require.Empty(t, h.tools.snapshot(), "unverified host target must not reach the tool runner")
}

func TestSpecialistRoleLiveTargetToolCallRejectedBeforeSandbox(t *testing.T) {
	h := newHarness(t)
	seedToolCallTopology(t, h)
	h.seedPolicy(0)
	h.seedScopeAndRates()
	h.eng.WorkerRoleContexts = fakeWorkerRoleContextProvider{ctx: WorkerRoleContext{HasLabContext: true, HasREAProvider: true}}

	for _, role := range []string{agents.RoleLabReplay, agents.RoleREAAnalyst} {
		run, node := newInternalRunNode(h, role)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, providers.ToolCall{
			ID: "call-specialist-live", Name: "http_fetch", Arguments: `{"url":"https://a1.corp.example"}`,
		}, "nonce", "")
		require.NoError(t, err, role)
		require.Equal(t, agents.ToolStatusDenied, outcome.Status, role)
		require.Contains(t, outcome.Error, "live_target_not_allowed")
		require.Contains(t, strings.ToLower(outcome.Error), "live target")
	}
	require.Empty(t, h.tools.snapshot(), "specialist role live target must not reach sandbox")
}

func TestApprovedToolCallTopologyErrorDoesNotConsumeApproval(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	seedToolTopology(t, h)
	h.eng.Approvals = &approval.Service{Store: h.st, Now: func() time.Time { return *h.now }}

	call := providers.ToolCall{
		ID: "call-topo", Name: "http_fetch", Arguments: `{"target":"10.99.0.5"}`,
	}
	toolCalls := 0
	h.tools.fn = func(_ context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		if req.ApprovalID == "" {
			return toolexec.ExecuteResult{}, &toolexec.ApprovalRequiredError{
				ApprovalID: "appr-topo",
				Approval: domain.Approval{
					RunID: req.RunID, NodeID: req.NodeID, ToolInvocationID: "inv-topo",
					Risk: "medium", ProposedActionJSON: `{"tool":"http_fetch","args":{"target":"10.99.0.5"}}`,
				},
			}
		}
		toolCalls++
		return toolexec.ExecuteResult{
			Invocation: domain.ToolInvocation{
				ID: "inv-topo", RunID: req.RunID, NodeID: req.NodeID,
				ToolName: req.ToolName, Status: domain.InvocationDone,
			},
			Output: "ok",
		}, nil
	}

	now := *h.now
	lateAsset := domain.Asset{
		ID: "asset-late", EngagementID: testEngagementID, Kind: domain.AssetHost,
		Name: "host-late", IP: "10.99.0.5", SegmentID: "seg-a", CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, h.st.CreateAsset(h.ctx, lateAsset))

	run, node := newInternalRunNode(h, agents.RoleRecon)
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status)
	apr, err := h.st.GetApproval(h.ctx, outcome.ApprovalID)
	require.NoError(t, err)
	require.NoError(t, h.st.DecideApproval(h.ctx, apr.ID, domain.ApprovalApproved, "ok", *h.now))
	require.NoError(t, h.st.DeleteAsset(h.ctx, lateAsset.ID))

	// Topology resolution fails before approval consumption; the refusal
	// surfaces as a denied outcome (the worker loop decides what to do with
	// it) and the approval stays approved and unconsumed for a retry once
	// topology is corrected.
	denied, err := h.eng.executeApprovedToolCall(h.ctx, run, node, call, apr.ID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, denied.Status)
	require.Equal(t, "target_not_in_scope", denied.ErrorCode)
	require.Contains(t, denied.Error, "not verified")
	require.Zero(t, toolCalls)
	stored, err := h.st.GetApproval(h.ctx, apr.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalApproved, stored.Status)
	require.True(t, stored.ConsumedAt.IsZero(), "topology error must not consume the approval")

	lateAsset.CreatedAt, lateAsset.UpdatedAt = *h.now, *h.now
	require.NoError(t, h.st.CreateAsset(h.ctx, lateAsset))

	outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, call, apr.ID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
	require.Equal(t, 1, toolCalls)
	stored, err = h.st.GetApproval(h.ctx, apr.ID)
	require.NoError(t, err)
	require.False(t, stored.ConsumedAt.IsZero())
	require.Equal(t, "invocation:inv-topo", stored.ConsumedRef)
}

func TestToolCallTargetAndSegmentLogicalDomainAsset(t *testing.T) {
	h := newHarness(t)
	seedToolCallTopology(t, h)
	now := *h.now
	require.NoError(t, h.st.CreateAsset(h.ctx, domain.Asset{
		ID: "asset-domain-a", EngagementID: testEngagementID, Kind: domain.AssetDomain,
		Name: "corp.example", Hostname: "corp.example", IP: "10.10.0.5",
		SegmentID: "seg-a", CreatedAt: now, UpdatedAt: now,
	}))

	target, segment, err := h.eng.toolCallTargetAndSegment(h.ctx, testEngagementID, `{"domain":"CORP.EXAMPLE"}`)
	require.NoError(t, err)
	require.Equal(t, "CORP.EXAMPLE", target)
	require.Equal(t, "seg-a", segment)

	// An unmatched logical domain keeps the documented fallback: policy still
	// evaluates the logical target, but no unverified segment is inferred.
	target, segment, err = h.eng.toolCallTargetAndSegment(h.ctx, testEngagementID, `{"domain":"other.example"}`)
	require.NoError(t, err)
	require.Equal(t, "other.example", target)
	require.Empty(t, segment)

	// A second verified asset claiming the same logical domain in a different
	// segment is ambiguous and must fail closed.
	require.NoError(t, h.st.CreateAsset(h.ctx, domain.Asset{
		ID: "asset-domain-b", EngagementID: testEngagementID, Kind: domain.AssetDomain,
		Name: "corp.example", Hostname: "corp.example", IP: "10.20.0.5",
		SegmentID: "seg-b", CreatedAt: now, UpdatedAt: now,
	}))
	_, _, err = h.eng.toolCallTargetAndSegment(h.ctx, testEngagementID, `{"domain":"corp.example"}`)
	require.Error(t, err)
	require.Contains(t, err.Error(), "conflicting engagement segments")
}
