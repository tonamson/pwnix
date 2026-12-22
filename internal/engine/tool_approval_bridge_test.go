package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/policy"
	"pwnix/internal/providers"
)

type bridgeTestTool struct {
	name       string
	kind       domain.ApprovalKind
	meta       policy.ToolMeta
	payload    func(req InternalToolGateRequest, canonical json.RawMessage) json.RawMessage
	consumer   string
	execCalls  atomic.Int64
	consumeErr error
	extra      string
}

func registerBridgeTestTool(t *testing.T, h *harness, bt *bridgeTestTool) InternalToolSpec {
	t.Helper()
	meta := bt.meta
	meta.Name = bt.name
	if meta.Pack == "" {
		meta.Pack = policy.PackCVEResearch
	}
	if meta.Class == "" {
		meta.Class = policy.ClassInternal
	}
	if meta.Risk == "" {
		meta.Risk = "low"
	}
	if meta.NetworkMode == "" {
		meta.NetworkMode = "local"
	}
	if meta.ApprovalClass == "" {
		meta.ApprovalClass = "recon"
	}
	bt.meta = meta
	binding := &ApprovalBinding{Kind: string(bt.kind), Consumer: bt.consumer}
	if bt.payload != nil {
		binding.BuildPayload = func(_ context.Context, req InternalToolGateRequest, canonical json.RawMessage) (json.RawMessage, error) {
			return bt.payload(req, canonical), nil
		}
	}
	spec := InternalToolSpec{
		Name:              bt.name,
		Description:       "approval bridge test tool " + bt.name,
		Roles:             []string{agents.RoleRecon},
		AllowedRoles:      []string{agents.RoleRecon},
		Schema:            json.RawMessage(internalToolTestSchema),
		GateMode:          GateModeGated,
		ApprovalKind:      bt.kind,
		ApprovalBinding:   binding,
		TargetExtractor:   NoTargetExtractor(),
		NetworkMode:       meta.NetworkMode,
		CapMetric:         domain.CapMetricActions,
		PlannerSelectable: true,
		RequiresApproval:  true,
		PolicyMeta:        func(json.RawMessage) (policy.ToolMeta, error) { return meta, nil },
		Validate:          validateInternalTestArgs,
		Sanitize:          sanitizeInternalTestArgs,
		Execute: func(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
			if req.ApprovalGrant == nil {
				return InternalToolResult{}, errors.New("missing server-held ApprovalGrant")
			}
			fromCtx, ok := ApprovalGrantFromContext(ctx)
			if !ok {
				return InternalToolResult{}, errors.New("missing ApprovalGrant in context")
			}
			if fromCtx != *req.ApprovalGrant {
				return InternalToolResult{}, errors.New("approval grant mismatch between ctx and request")
			}
			grant := *req.ApprovalGrant
			if grant.ApprovalID != req.ApprovalID {
				return InternalToolResult{}, errors.New("approval grant id mismatch")
			}
			bt.execCalls.Add(1)
			consumer := bt.consumer
			if consumer == "" {
				if bt.kind == domain.ApprovalKindToolInvocation {
					consumer = ApprovalConsumerEngine
				} else {
					consumer = ApprovalConsumerService
				}
			}
			if consumer == ApprovalConsumerService {
				svc := &approval.Service{Store: h.st, Now: func() time.Time { return *h.now }}
				if _, err := svc.Consume(ctx, grant.ApprovalID, grant.ApprovalHash, "service", "test:"+bt.name); err != nil {
					if bt.consumeErr != nil {
						bt.consumeErr = err
					}
					return InternalToolResult{}, err
				}
			}
			return InternalToolResult{
				Output:      fmt.Sprintf(`{"ok":true,"kind":"%s","extra":"%s"}`, bt.kind, bt.extra),
				EvidenceIDs: []string{"ev-bridge-1"},
			}, nil
		},
	}
	require.NoError(t, RegisterInternalTool(spec))
	return spec
}

func bridgeTestPayload(bt *bridgeTestTool) func(InternalToolGateRequest, json.RawMessage) json.RawMessage {
	return func(req InternalToolGateRequest, canonical json.RawMessage) json.RawMessage {
		var args struct {
			Note string `json:"note"`
		}
		_ = json.Unmarshal(canonical, &args)
		b, _ := json.Marshal(map[string]any{
			"kind":          string(bt.kind),
			"engagement_id": req.Engagement.ID,
			"run_id":        req.RunID,
			"node_id":       req.NodeID,
			"tool":          bt.name,
			"note":          args.Note,
			"binding_extra": bt.extra,
		})
		return b
	}
}

func TestApprovalBridgeKindsRequestApproveResumeConsumeReplay(t *testing.T) {
	kinds := []domain.ApprovalKind{
		domain.ApprovalKindToolInvocation,
		domain.ApprovalKindServiceAction,
		domain.ApprovalKindResearchAction,
		domain.ApprovalKindPocReplay,
	}
	for _, kind := range kinds {
		t.Run(string(kind), func(t *testing.T) {
			h := newHarness(t)
			seedIntelPolicy(t, h, nil)
			h.eng.Approvals = &approval.Service{Store: h.st, Now: func() time.Time { return *h.now }}
			bt := &bridgeTestTool{
				name:  fmt.Sprintf("bridge_%s_%d", strings.ReplaceAll(string(kind), "_", ""), internalToolTestSeq.Add(1)),
				kind:  kind,
				meta:  policy.ToolMeta{RequiresApproval: true},
				extra: "v1",
			}
			bt.payload = bridgeTestPayload(bt)
			registerBridgeTestTool(t, h, bt)

			run, node := newInternalRunNode(h, agents.RoleRecon)
			call := internalToolCall(bt.name, `{"note":"approval bridge"}`)
			outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
			require.NoError(t, err)
			require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status, outcome.Error)
			require.NotEmpty(t, outcome.ApprovalID)
			require.True(t, outcome.ApprovalRequired)
			require.Equal(t, string(kind), outcome.ApprovalKind)
			require.Equal(t, "untrusted", outcome.Trust)
			require.Equal(t, int64(0), bt.execCalls.Load())

			approved, err := h.st.GetApproval(h.ctx, outcome.ApprovalID)
			require.NoError(t, err)
			require.Equal(t, domain.ApprovalPending, approved.Status)
			require.Equal(t, kind, approved.ApprovalKind)
			require.Equal(t, run.ID, approved.RunID)
			require.Equal(t, node.ID, approved.NodeID)
			require.NotEmpty(t, approved.ToolInvocationID)
			require.Len(t, approved.InvocationHash, 64)

			canonical, err := validateInternalTestArgs(json.RawMessage(call.Arguments))
			require.NoError(t, err)
			payload := bridgeTestPayload(bt)(InternalToolGateRequest{
				Engagement: domain.Engagement{ID: testEngagementID}, RunID: run.ID, NodeID: node.ID,
			}, canonical)
			expectedHash, err := ComputeApprovalPayloadHash(kind, payload)
			require.NoError(t, err)
			require.Equal(t, expectedHash, approved.InvocationHash)
			var proposed, want map[string]any
			require.NoError(t, json.Unmarshal([]byte(approved.ProposedActionJSON), &proposed))
			require.NoError(t, json.Unmarshal(payload, &want))
			require.Equal(t, want, proposed, "proposed action must be the canonical approval binding payload")

			inv, err := h.st.GetToolInvocation(h.ctx, approved.ToolInvocationID)
			require.NoError(t, err)
			require.Equal(t, domain.InvocationNeedsApproval, inv.Status)
			require.Equal(t, approved.ID, inv.ApprovalID)
			require.Equal(t, bt.name, inv.ToolName)

			// Approve but do not execute yet; approval remains unconsumed.
			_, err = h.eng.Approvals.Decide(h.ctx, approved.ID, domain.ApprovalApproved, "ok")
			require.NoError(t, err)
			stored, err := h.st.GetApproval(h.ctx, approved.ID)
			require.NoError(t, err)
			require.True(t, stored.ConsumedAt.IsZero())

			// Resume: engine validates state/kind/hash/run/node/expiry and passes
			// the server-held grant. Service-consumed kinds are consumed exactly
			// once inside the underlying service, not by the engine.
			outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, call, approved.ID)
			require.NoError(t, err)
			require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
			require.Equal(t, int64(1), bt.execCalls.Load())
			require.Contains(t, outcome.Output, fmt.Sprintf(`"kind":"%s"`, kind))
			require.Equal(t, []string{"ev-bridge-1"}, outcome.EvidenceRefs)
			require.Empty(t, outcome.ArtifactRefs)
			require.Nil(t, bt.consumeErr)

			stored, err = h.st.GetApproval(h.ctx, approved.ID)
			require.NoError(t, err)
			require.False(t, stored.ConsumedAt.IsZero())
			if kind == domain.ApprovalKindToolInvocation {
				require.Equal(t, "invocation:"+inv.ID, stored.ConsumedRef)
			} else {
				require.Equal(t, "test:"+bt.name, stored.ConsumedRef)
			}

			// Replay through engine and through the shared approval service is
			// rejected and cannot re-execute the tool.
			replay, err := h.eng.executeApprovedToolCall(h.ctx, run, node, call, approved.ID)
			require.NoError(t, err)
			require.Equal(t, agents.ToolStatusDenied, replay.Status)
			require.Contains(t, replay.Error, "already used")
			require.Equal(t, int64(1), bt.execCalls.Load())
			_, err = h.eng.Approvals.Consume(h.ctx, stored.ID, stored.InvocationHash, "test", "replay")
			require.ErrorIs(t, err, approval.ErrApprovalConsumed)
			require.NoError(t, h.st.VerifyEventChain(h.ctx))
		})
	}
}

func TestApprovalBridgeValidatorRejectsTamperExpiredWrongRunNodeKindWithoutBurn(t *testing.T) {
	setup := func(t *testing.T) (*harness, *bridgeTestTool, *domain.Run, *domain.Node, providers.ToolCall) {
		t.Helper()
		h := newHarness(t)
		seedIntelPolicy(t, h, nil)
		h.eng.Approvals = &approval.Service{Store: h.st, Now: func() time.Time { return *h.now }}
		bt := &bridgeTestTool{
			name:  fmt.Sprintf("bridge_validate_%d", internalToolTestSeq.Add(1)),
			kind:  domain.ApprovalKindServiceAction,
			meta:  policy.ToolMeta{RequiresApproval: true},
			extra: "v1",
		}
		bt.payload = bridgeTestPayload(bt)
		registerBridgeTestTool(t, h, bt)
		run, node := newInternalRunNode(h, agents.RoleRecon)
		call := internalToolCall(bt.name, `{"note":"validate"}`)
		return h, bt, run, node, call
	}
	requestApprove := func(t *testing.T, h *harness, run *domain.Run, node *domain.Node, call providers.ToolCall) string {
		t.Helper()
		out, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusNeedsApproval, out.Status, out.Error)
		_, err = h.eng.Approvals.Decide(h.ctx, out.ApprovalID, domain.ApprovalApproved, "ok")
		require.NoError(t, err)
		return out.ApprovalID
	}
	assertNotBurned := func(t *testing.T, h *harness, approvalID string) {
		t.Helper()
		apr, err := h.st.GetApproval(h.ctx, approvalID)
		require.NoError(t, err)
		require.Equal(t, domain.ApprovalApproved, apr.Status)
		require.True(t, apr.ConsumedAt.IsZero(), "invalid resume must not burn the approval")
		require.Empty(t, apr.ConsumedRef)
	}

	t.Run("tampered args do not burn approval", func(t *testing.T) {
		h, bt, run, node, call := setup(t)
		approvalID := requestApprove(t, h, run, node, call)
		tampered := internalToolCall(bt.name, `{"note":"tampered"}`)
		outcome, err := h.eng.executeApprovedToolCall(h.ctx, run, node, tampered, approvalID)
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDenied, outcome.Status)
		require.Contains(t, outcome.Error, "does not match")
		require.Equal(t, "approval_invalid", outcome.ErrorCode)
		require.Equal(t, int64(0), bt.execCalls.Load())
		assertNotBurned(t, h, approvalID)
	})

	t.Run("tampered bound payload does not burn approval", func(t *testing.T) {
		h, bt, run, node, call := setup(t)
		approvalID := requestApprove(t, h, run, node, call)
		bt.extra = "v2"
		outcome, err := h.eng.executeApprovedToolCall(h.ctx, run, node, call, approvalID)
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDenied, outcome.Status)
		require.Contains(t, outcome.Error, "does not match")
		require.Equal(t, int64(0), bt.execCalls.Load())
		assertNotBurned(t, h, approvalID)
	})

	t.Run("wrong run does not burn approval", func(t *testing.T) {
		h, bt, run, node, call := setup(t)
		approvalID := requestApprove(t, h, run, node, call)
		run2, node2 := newInternalRunNode(h, agents.RoleRecon)
		require.NotEqual(t, run.ID, run2.ID)
		outcome, err := h.eng.executeApprovedToolCall(h.ctx, run2, node2, call, approvalID)
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDenied, outcome.Status)
		require.Contains(t, outcome.Error, "belongs to run")
		require.Equal(t, int64(0), bt.execCalls.Load())
		assertNotBurned(t, h, approvalID)
	})

	t.Run("wrong node does not burn approval", func(t *testing.T) {
		h, bt, run, node, call := setup(t)
		approvalID := requestApprove(t, h, run, node, call)
		other := &domain.Node{
			ID: "node-other-" + uuid.NewString(), RunID: run.ID, Type: domain.NodeAgent,
			AgentRole: agents.RoleRecon, Status: domain.NodeRunning, Title: "other",
			InputJSON: "{}", OutputJSON: "{}", CreatedAt: *h.now, UpdatedAt: *h.now,
		}
		require.NoError(t, h.st.CreateNode(h.ctx, *other))
		outcome, err := h.eng.executeApprovedToolCall(h.ctx, run, other, call, approvalID)
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDenied, outcome.Status)
		require.Contains(t, outcome.Error, "belongs to node")
		require.Equal(t, int64(0), bt.execCalls.Load())
		assertNotBurned(t, h, approvalID)
	})

	t.Run("wrong approval kind does not burn approval", func(t *testing.T) {
		h, bt, run, node, call := setup(t)
		approvalID := requestApprove(t, h, run, node, call)
		// Replace the approval row with an otherwise valid row of the wrong
		// kind (same hash/run/node/invocation linkage) to exercise kind binding.
		existing, err := h.st.GetApproval(h.ctx, approvalID)
		require.NoError(t, err)
		// Use a fresh invocation/approval because there is no update API.
		canonical, err := validateInternalTestArgs(json.RawMessage(call.Arguments))
		require.NoError(t, err)
		payload := bridgeTestPayload(bt)(InternalToolGateRequest{
			Engagement: domain.Engagement{ID: testEngagementID}, RunID: run.ID, NodeID: node.ID,
		}, canonical)
		hash, err := ComputeApprovalPayloadHash(bt.kind, payload)
		require.NoError(t, err)
		inv := domain.ToolInvocation{
			ID: uuid.NewString(), RunID: run.ID, NodeID: node.ID, ToolName: bt.name,
			ArgsJSON: string(canonical), NormalizedArgvJSON: "[]",
			Status: domain.InvocationNeedsApproval, Risk: "low",
			ScopeCheckJSON: "{}", ApprovalID: "apr-wrong-kind", RateLimitSnapshotJSON: "{}",
			CreatedAt: *h.now, UpdatedAt: *h.now,
		}
		require.NoError(t, h.st.CreateToolInvocation(h.ctx, inv))
		require.NoError(t, h.st.CreateApproval(h.ctx, domain.Approval{
			ID: "apr-wrong-kind", EngagementID: testEngagementID, RunID: run.ID, NodeID: node.ID,
			ApprovalKind: domain.ApprovalKindToolInvocation, ToolInvocationID: inv.ID,
			Description: "wrong kind", Risk: "low", ProposedActionJSON: string(payload),
			InvocationHash: hash, Status: domain.ApprovalApproved,
			RequestedAt: *h.now, ExpiresAt: h.now.Add(15 * time.Minute), DecidedAt: *h.now,
		}))
		outcome, err := h.eng.executeApprovedToolCall(h.ctx, run, node, call, "apr-wrong-kind")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDenied, outcome.Status)
		require.Contains(t, outcome.Error, "does not match")
		require.Equal(t, int64(0), bt.execCalls.Load())
		wrong, err := h.st.GetApproval(h.ctx, "apr-wrong-kind")
		require.NoError(t, err)
		require.True(t, wrong.ConsumedAt.IsZero())
		assertNotBurned(t, h, existing.ID)
	})

	t.Run("expired approval denied without execution", func(t *testing.T) {
		h, bt, run, node, call := setup(t)
		approvalID := requestApprove(t, h, run, node, call)
		*h.now = h.now.Add(16 * time.Minute)
		outcome, err := h.eng.executeApprovedToolCall(h.ctx, run, node, call, approvalID)
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDenied, outcome.Status)
		require.Contains(t, outcome.Error, "expired")
		require.Equal(t, "approval_expired", outcome.ErrorCode)
		require.Equal(t, int64(0), bt.execCalls.Load())
		apr, err := h.st.GetApproval(h.ctx, approvalID)
		require.NoError(t, err)
		require.True(t, apr.ConsumedAt.IsZero())
	})

	t.Run("pending approval denied without execution", func(t *testing.T) {
		h, bt, run, node, call := setup(t)
		out, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusNeedsApproval, out.Status)
		outcome, err := h.eng.executeApprovedToolCall(h.ctx, run, node, call, out.ApprovalID)
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDenied, outcome.Status)
		require.Contains(t, outcome.Error, "pending")
		require.Equal(t, int64(0), bt.execCalls.Load())
		apr, err := h.st.GetApproval(h.ctx, out.ApprovalID)
		require.NoError(t, err)
		require.True(t, apr.ConsumedAt.IsZero())
	})
}

func TestApprovalBridgeWorkerPauseResumeServiceActionGrant(t *testing.T) {
	h := newHarness(t)
	seedIntelPolicy(t, h, nil)
	h.eng.Approvals = &approval.Service{Store: h.st, Now: func() time.Time { return *h.now }}
	bt := &bridgeTestTool{
		name:     fmt.Sprintf("bridge_worker_%d", internalToolTestSeq.Add(1)),
		kind:     domain.ApprovalKindServiceAction,
		meta:     policy.ToolMeta{RequiresApproval: true},
		extra:    "worker",
		consumer: ApprovalConsumerService,
	}
	bt.payload = bridgeTestPayload(bt)
	registerBridgeTestTool(t, h, bt)

	plan := planJSON(t, []agents.PlanNode{{
		Title: "Recon step", AgentRole: agents.RoleRecon, Instructions: "call bridge tool", SuccessCriteria: "done",
	}})
	reconTurns := 0
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RolePlanner:
			return gateway.CallResult{Text: plan}, nil
		case agents.RoleRecon:
			reconTurns++
			if reconTurns == 1 {
				return gateway.CallResult{ToolCalls: []providers.ToolCall{{
					ID: "call-bridge-worker", Name: bt.name, Arguments: `{"note":"worker bridge"}`,
				}}}, nil
			}
			return gateway.CallResult{Text: reportJSON(t, "bridge done", []string{"bridge executed"}, nil, nil)}, nil
		case agents.RoleReporter:
			return gateway.CallResult{Text: "# Report"}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}
	run, err := h.eng.StartRun(h.ctx, testEngagementID, "bridge worker", "", "")
	require.NoError(t, err)
	require.NoError(t, h.eng.HandleJob(h.ctx, *h.claimJob("test-worker")))
	h.requireRunStatus(run.ID, domain.RunPaused)
	node := h.nodeByRole(run.ID, agents.RoleRecon)
	require.Equal(t, domain.NodeWaitingApproval, node.Status)
	stateApprovals, err := h.st.ListApprovalsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, stateApprovals, 1)
	require.Equal(t, domain.ApprovalKindServiceAction, stateApprovals[0].ApprovalKind)
	require.Equal(t, int64(0), bt.execCalls.Load())

	_, err = h.eng.Approvals.Decide(h.ctx, stateApprovals[0].ID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	_, err = h.enqueueResumeAndCheck(run.ID)
	require.NoError(t, err)
	require.NoError(t, h.eng.HandleJob(h.ctx, *h.claimJob("test-worker")))
	h.requireRunStatus(run.ID, domain.RunCompleted)
	require.Equal(t, int64(1), bt.execCalls.Load())
	require.Nil(t, bt.consumeErr)
	approvals, err := h.st.ListApprovals(h.ctx, "", testEngagementID)
	require.NoError(t, err)
	require.Len(t, approvals, 1, "bridge must not create a second approval")
	require.False(t, approvals[0].ConsumedAt.IsZero())
	require.Equal(t, "test:"+bt.name, approvals[0].ConsumedRef)
	evs := h.events(run.ID)
	require.Equal(t, 1, eventCount(evs, "approval_requested"))
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}
