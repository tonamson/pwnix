package approval_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/approval"
	"rtresearch/internal/approvalhash"
	"rtresearch/internal/domain"
	"rtresearch/internal/policy"
	"rtresearch/internal/store"
	"rtresearch/internal/toolcatalog"
)

var approvalTestNow = time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)

type approvalEnv struct {
	st    *store.Store
	engID string
	now   time.Time
	svc   *approval.Service
}

func newApprovalEnv(t *testing.T) *approvalEnv {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "approval.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	env := &approvalEnv{st: st, engID: uuid.NewString(), now: approvalTestNow}
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: env.engID, Name: "approval-test", Status: domain.EngagementActive,
		ValidFrom: env.now.Add(-time.Hour), ValidTo: env.now.Add(24 * time.Hour),
		CreatedAt: env.now, UpdatedAt: env.now,
	}))
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: env.engID, ApprovalMode: domain.ApprovalModeRiskBased,
		CapsJSON: `{}`, UpdatedAt: env.now,
	}))
	env.svc = &approval.Service{Store: st, Now: func() time.Time { return env.now }}
	return env
}

func seedApprovalEngagement(t *testing.T, st *store.Store, now time.Time) string {
	t.Helper()
	id := uuid.NewString()
	require.NoError(t, st.CreateEngagement(context.Background(), domain.Engagement{
		ID: id, Name: "approval-other", Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	return id
}

func TestApprovalRequestApproveConsumeSingleUse(t *testing.T) {
	ctx := context.Background()

	t.Run("request defaults and approval kind expiry", func(t *testing.T) {
		env := newApprovalEnv(t)
		a, err := env.svc.Request(ctx, approval.RequestInput{
			EngagementID: env.engID, RunID: "run-1", NodeID: "node-1", ToolInvocationID: "inv-1",
			Description: "run recon", Risk: "high", ProposedActionJSON: `{"tool":"nmap_scan"}`,
			InvocationHash: "hash-1",
		})
		require.NoError(t, err)
		_, parseErr := uuid.Parse(a.ID)
		require.NoError(t, parseErr)
		require.Equal(t, domain.ApprovalPending, a.Status)
		require.Equal(t, domain.ApprovalKindToolInvocation, a.ApprovalKind)
		require.Equal(t, env.engID, a.EngagementID)
		require.Equal(t, "run-1", a.RunID)
		require.Equal(t, "node-1", a.NodeID)
		require.Equal(t, "inv-1", a.ToolInvocationID)
		require.True(t, a.RequestedAt.Equal(env.now))
		require.True(t, a.ExpiresAt.Equal(env.now.Add(15*time.Minute)))
		require.Equal(t, "[]", a.PlanNodeIDsJSON)
		require.Equal(t, "{}", a.BlastRadiusJSON)
		require.Equal(t, "{}", a.CleanupPlanJSON)
		require.True(t, a.ConsumedAt.IsZero())
		require.Empty(t, a.ConsumedRef)
		require.True(t, a.DecidedAt.IsZero())

		// All shared kinds are accepted with the documented default expiry.
		allKinds := []domain.ApprovalKind{
			domain.ApprovalKindToolInvocation, domain.ApprovalKindSessionAction,
			domain.ApprovalKindBatch, domain.ApprovalKindPhase,
			domain.ApprovalKindCloudAction, domain.ApprovalKindServiceAction,
			domain.ApprovalKindPocReplay, domain.ApprovalKindResearchAction,
			domain.ApprovalKindReportExport,
		}
		for _, kind := range allKinds {
			require.True(t, kind.Valid(), string(kind))
			req := approval.RequestInput{
				EngagementID: env.engID, ApprovalKind: kind, InvocationHash: "hash-" + string(kind),
			}
			if kind == domain.ApprovalKindBatch || kind == domain.ApprovalKindPhase {
				req.PlanNodeIDsJSON = `["node-1"]`
				req.BlastRadiusJSON = `{"hosts":1}`
				req.CleanupPlanJSON = `{"remove":true}`
			}
			created, err := env.svc.Request(ctx, req)
			require.NoError(t, err, string(kind))
			require.Equal(t, kind, created.ApprovalKind)
			require.Equal(t, domain.ApprovalPending, created.Status)
			wantTTL := 15 * time.Minute
			if kind == domain.ApprovalKindBatch || kind == domain.ApprovalKindPhase {
				wantTTL = 60 * time.Minute
				require.Equal(t, `["node-1"]`, created.PlanNodeIDsJSON)
				require.Equal(t, `{"hosts":1}`, created.BlastRadiusJSON)
				require.Equal(t, `{"remove":true}`, created.CleanupPlanJSON)
			}
			require.True(t, created.ExpiresAt.Equal(created.RequestedAt.Add(wantTTL)), string(kind))
		}

		// Provided request timestamp is preserved; omitted expiry defaults from now.
		reqAt := env.now.Add(-5 * time.Minute)
		created, err := env.svc.Request(ctx, approval.RequestInput{
			EngagementID: env.engID, RequestedAt: reqAt, InvocationHash: "hash-provided",
		})
		require.NoError(t, err)
		require.True(t, created.RequestedAt.Equal(reqAt))
		require.True(t, created.ExpiresAt.Equal(env.now.Add(15*time.Minute)))
		explicitExpiry := env.now.Add(3 * time.Hour)
		created, err = env.svc.Request(ctx, approval.RequestInput{
			EngagementID: env.engID, ExpiresAt: explicitExpiry, InvocationHash: "hash-expiry",
		})
		require.NoError(t, err)
		require.True(t, created.ExpiresAt.Equal(explicitExpiry))

		// Invalid kind is rejected.
		_, err = env.svc.Request(ctx, approval.RequestInput{EngagementID: env.engID, ApprovalKind: "bogus"})
		require.Error(t, err)
	})

	t.Run("single use consume", func(t *testing.T) {
		env := newApprovalEnv(t)
		a, err := env.svc.Request(ctx, approval.RequestInput{
			EngagementID: env.engID, RunID: "run-1", NodeID: "node-1",
			Description: "dump", Risk: "high", ProposedActionJSON: `{"tool":"secretsdump"}`,
			InvocationHash: "hash-single",
		})
		require.NoError(t, err)

		// Pending approval cannot be consumed.
		_, err = env.svc.Consume(ctx, a.ID, "hash-single", "operator", "invocation:inv-1")
		require.ErrorIs(t, err, approval.ErrApprovalInvalid)
		require.ErrorIs(t, err, store.ErrApprovalInvalid)

		approved, err := env.svc.Decide(ctx, a.ID, domain.ApprovalApproved, "  looks good  ")
		require.NoError(t, err)
		require.Equal(t, domain.ApprovalApproved, approved.Status)
		require.Equal(t, "looks good", approved.Reason)
		require.True(t, approved.DecidedAt.Equal(env.now))

		// Wrong hash does not consume the approval.
		_, err = env.svc.Consume(ctx, a.ID, "wrong-hash", "operator", "invocation:inv-1")
		require.ErrorIs(t, err, approval.ErrApprovalHashMismatch)
		require.ErrorIs(t, err, store.ErrApprovalHashMismatch)
		still, err := env.st.GetApproval(ctx, a.ID)
		require.NoError(t, err)
		require.True(t, still.ConsumedAt.IsZero())
		require.Empty(t, still.ConsumedRef)

		// Matching hash consumes once and records consumed_at/consumed_ref.
		consumed, err := env.svc.Consume(ctx, a.ID, "hash-single", "operator", "invocation:inv-1")
		require.NoError(t, err)
		require.True(t, consumed.ConsumedAt.Equal(env.now))
		require.Equal(t, "invocation:inv-1", consumed.ConsumedRef)
		stored, err := env.st.GetApproval(ctx, a.ID)
		require.NoError(t, err)
		require.True(t, stored.ConsumedAt.Equal(env.now))
		require.Equal(t, "invocation:inv-1", stored.ConsumedRef)
		require.Equal(t, domain.ApprovalApproved, stored.Status)

		// Replay fails and does not overwrite the recorded ref.
		_, err = env.svc.Consume(ctx, a.ID, "hash-single", "operator", "invocation:other")
		require.ErrorIs(t, err, approval.ErrApprovalConsumed)
		stored, err = env.st.GetApproval(ctx, a.ID)
		require.NoError(t, err)
		require.Equal(t, "invocation:inv-1", stored.ConsumedRef)

		// Denied and pending approvals map to ErrApprovalInvalid.
		deniedReq, err := env.svc.Request(ctx, approval.RequestInput{EngagementID: env.engID, InvocationHash: "hash-denied"})
		require.NoError(t, err)
		denied, err := env.svc.Decide(ctx, deniedReq.ID, domain.ApprovalDenied, "no")
		require.NoError(t, err)
		require.Equal(t, domain.ApprovalDenied, denied.Status)
		_, err = env.svc.Consume(ctx, deniedReq.ID, "hash-denied", "operator", "invocation:inv-2")
		require.ErrorIs(t, err, approval.ErrApprovalInvalid)

		pending, err := env.svc.Request(ctx, approval.RequestInput{EngagementID: env.engID, InvocationHash: "hash-pending"})
		require.NoError(t, err)
		_, err = env.svc.Consume(ctx, pending.ID, "hash-pending", "operator", "invocation:inv-3")
		require.ErrorIs(t, err, approval.ErrApprovalInvalid)
		_, err = env.svc.Consume(ctx, "missing-id", "hash", "operator", "ref")
		require.ErrorIs(t, err, approval.ErrApprovalInvalid)

		// Decision validation and conflicts.
		_, err = env.svc.Decide(ctx, a.ID, domain.ApprovalApproved, "again")
		require.ErrorIs(t, err, store.ErrConflict)
		_, err = env.svc.Decide(ctx, "missing-id", domain.ApprovalApproved, "")
		require.ErrorIs(t, err, store.ErrNotFound)
		_, err = env.svc.Decide(ctx, pending.ID, domain.ApprovalPending, "")
		require.ErrorIs(t, err, store.ErrConflict)
	})

	t.Run("expiry", func(t *testing.T) {
		env := newApprovalEnv(t)
		pending, err := env.svc.Request(ctx, approval.RequestInput{
			EngagementID: env.engID, InvocationHash: "hash-expiring",
			ExpiresAt: env.now.Add(time.Minute),
		})
		require.NoError(t, err)
		env.now = env.now.Add(2 * time.Minute)
		_, err = env.svc.Decide(ctx, pending.ID, domain.ApprovalApproved, "")
		require.ErrorIs(t, err, approval.ErrApprovalExpired)
		stored, err := env.st.GetApproval(ctx, pending.ID)
		require.NoError(t, err)
		require.Equal(t, domain.ApprovalExpired, stored.Status)
		_, err = env.svc.Consume(ctx, pending.ID, "hash-expiring", "operator", "ref")
		require.ErrorIs(t, err, approval.ErrApprovalExpired)

		// Approved row that expires later returns ErrApprovalExpired on consume.
		env.now = approvalTestNow
		a, err := env.svc.Request(ctx, approval.RequestInput{
			EngagementID: env.engID, InvocationHash: "hash-late",
			ExpiresAt: env.now.Add(time.Minute),
		})
		require.NoError(t, err)
		_, err = env.svc.Decide(ctx, a.ID, domain.ApprovalApproved, "ok")
		require.NoError(t, err)
		env.now = env.now.Add(2 * time.Minute)
		_, err = env.svc.Consume(ctx, a.ID, "hash-late", "operator", "ref")
		require.ErrorIs(t, err, approval.ErrApprovalExpired)
		stored, err = env.st.GetApproval(ctx, a.ID)
		require.NoError(t, err)
		require.True(t, stored.ConsumedAt.IsZero())
		require.Empty(t, stored.ConsumedRef)

		// A zero expires_at never expires.
		env.now = approvalTestNow
		noExpiry := domain.Approval{
			ID: "apr-no-expiry", EngagementID: env.engID,
			ApprovalKind: domain.ApprovalKindToolInvocation, InvocationHash: "hash-none",
			Status: domain.ApprovalPending, RequestedAt: env.now,
		}
		require.NoError(t, env.st.RequestApproval(ctx, noExpiry))
		_, err = env.svc.Decide(ctx, noExpiry.ID, domain.ApprovalApproved, "")
		require.NoError(t, err)
		env.now = env.now.Add(100 * time.Hour)
		got, err := env.svc.Consume(ctx, noExpiry.ID, "hash-none", "operator", "ref-none")
		require.NoError(t, err)
		require.Equal(t, "ref-none", got.ConsumedRef)
	})

	t.Run("list filters", func(t *testing.T) {
		env := newApprovalEnv(t)
		otherEng := seedApprovalEngagement(t, env.st, env.now)
		p1, err := env.svc.Request(ctx, approval.RequestInput{EngagementID: env.engID, InvocationHash: "p1"})
		require.NoError(t, err)
		p2, err := env.svc.Request(ctx, approval.RequestInput{EngagementID: env.engID, InvocationHash: "p2"})
		require.NoError(t, err)
		_, err = env.svc.Decide(ctx, p2.ID, domain.ApprovalApproved, "ok")
		require.NoError(t, err)
		p3, err := env.svc.Request(ctx, approval.RequestInput{EngagementID: otherEng, InvocationHash: "p3"})
		require.NoError(t, err)

		pendingEng1, err := env.svc.List(ctx, domain.ApprovalPending, env.engID)
		require.NoError(t, err)
		require.Len(t, pendingEng1, 1)
		require.Equal(t, p1.ID, pendingEng1[0].ID)
		approvedEng1, err := env.svc.List(ctx, domain.ApprovalApproved, env.engID)
		require.NoError(t, err)
		require.Len(t, approvedEng1, 1)
		require.Equal(t, p2.ID, approvedEng1[0].ID)
		allEng1, err := env.svc.List(ctx, "", env.engID)
		require.NoError(t, err)
		require.Len(t, allEng1, 2)
		pendingOther, err := env.svc.List(ctx, domain.ApprovalPending, otherEng)
		require.NoError(t, err)
		require.Len(t, pendingOther, 1)
		require.Equal(t, p3.ID, pendingOther[0].ID)
		allPending, err := env.svc.List(ctx, domain.ApprovalPending, "")
		require.NoError(t, err)
		require.Len(t, allPending, 2)
		_, err = env.svc.List(ctx, "bogus", env.engID)
		require.Error(t, err)
	})

	t.Run("concurrent consume exactly one succeeds", func(t *testing.T) {
		env := newApprovalEnv(t)
		a, err := env.svc.Request(ctx, approval.RequestInput{
			EngagementID: env.engID, InvocationHash: "hash-concurrent",
		})
		require.NoError(t, err)
		_, err = env.svc.Decide(ctx, a.ID, domain.ApprovalApproved, "ok")
		require.NoError(t, err)

		const workers = 8
		type result struct {
			ref string
			got *domain.Approval
			err error
		}
		results := make(chan result, workers)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			ref := fmt.Sprintf("ref-%d", i)
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				got, err := env.svc.Consume(ctx, a.ID, "hash-concurrent", "operator", ref)
				results <- result{ref: ref, got: got, err: err}
			}()
		}
		close(start)
		wg.Wait()
		close(results)

		successes := 0
		successRef := ""
		for res := range results {
			if res.err == nil {
				successes++
				successRef = res.ref
				require.NotNil(t, res.got)
				require.Equal(t, res.ref, res.got.ConsumedRef)
				continue
			}
			require.ErrorIs(t, res.err, approval.ErrApprovalConsumed, res.ref)
			require.ErrorIs(t, res.err, store.ErrApprovalConsumed, res.ref)
		}
		require.Equal(t, 1, successes)
		stored, err := env.st.GetApproval(ctx, a.ID)
		require.NoError(t, err)
		require.Equal(t, successRef, stored.ConsumedRef)
		require.True(t, stored.ConsumedAt.Equal(env.now))
	})

	t.Run("missing store fails closed", func(t *testing.T) {
		var svc *approval.Service
		_, err := svc.Request(ctx, approval.RequestInput{EngagementID: "eng", InvocationHash: "h"})
		require.Error(t, err)
		_, err = (&approval.Service{}).Decide(ctx, "id", domain.ApprovalApproved, "")
		require.Error(t, err)
		_, err = (&approval.Service{}).Consume(ctx, "id", "hash", "operator", "ref")
		require.Error(t, err)
		_, err = (&approval.Service{}).List(ctx, domain.ApprovalPending, "")
		require.Error(t, err)
		require.False(t, errors.Is(err, approval.ErrApprovalInvalid))
	})
}

func TestExecutorApprovalHashConsumesViaCanonicalApprovalHelper(t *testing.T) {
	ctx := context.Background()
	env := newApprovalEnv(t)

	// This binding is the same shape M6/M7 executors pass to
	// approvalhash.Compute when storing an invocation approval hash.
	binding := approvalhash.Binding{
		EngagementID:  env.engID,
		ToolName:      "nmap_scan",
		ValidatedArgs: json.RawMessage(`{"action":"scan","targets":["10.0.0.5"]}`),
		EffectivePolicy: toolcatalog.EffectivePolicy{
			ApprovalClass: "recon", ActionKey: "scan", Risk: "high", Class: "apt",
			LabProfile: "lab-isolated", LabOnly: true, NetworkMode: "gateway",
			RequiresApproval: true,
		},
		ImageRef:        "rt-tools-apt:local",
		ImageDigest:     "sha256:abc",
		NetworkMode:     "gateway",
		L3PolicyJSON:    json.RawMessage(`{"version":1}`),
		CredentialScope: "cred-1",
		AccountScope:    "acct-1",
		ActionRefs:      []string{"scan"},
		ServiceRefs:     []string{"svc-1"},
		Extra:           map[string]string{"scope_rules": "[]"},
	}
	storedHash, err := approvalhash.Compute(binding)
	require.NoError(t, err)
	fields, err := approvalhash.CanonicalFields(binding)
	require.NoError(t, err)
	canonicalHash, err := policy.CanonicalApprovalHash(fields.Kind, fields)
	require.NoError(t, err)
	require.Equal(t, storedHash, canonicalHash)

	created, err := env.svc.Request(ctx, approval.RequestInput{
		EngagementID: env.engID, InvocationHash: storedHash,
		Description: "executor stored approval hash",
	})
	require.NoError(t, err)
	_, err = env.svc.Decide(ctx, created.ID, domain.ApprovalApproved, "approved")
	require.NoError(t, err)
	consumed, err := env.svc.Consume(ctx, created.ID, canonicalHash, "engine", "invocation:ti-1")
	require.NoError(t, err)
	require.Equal(t, storedHash, consumed.InvocationHash)
	require.Equal(t, "invocation:ti-1", consumed.ConsumedRef)
	_, err = env.svc.Consume(ctx, created.ID, canonicalHash, "engine", "invocation:ti-2")
	require.ErrorIs(t, err, approval.ErrApprovalConsumed)
}
