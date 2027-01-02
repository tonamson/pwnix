package engine

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
)

// TestPerRoleTokenCapPausesRun exercises the per_role_budget_tokens guard on
// checkRunCapsBoundary: once a role's summed usage_records.total_tokens for a
// run reaches the cap, the boundary pauses the run with
// reason=role_cap_reached:<role> and emits a role_cap_reached event payload
// that names the role and current value.
func TestPerRoleTokenCapPausesRun(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	h.seedScopeAndRates()
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, domain.EngagementPolicy{
		EngagementID:        testEngagementID,
		ApprovalMode:        domain.ApprovalModeRiskBased,
		PerRoleBudgetTokens: 10_000,
		UpdatedAt:           *h.now,
	}))
	h.eng.Caps = &policy.CapTracker{Store: h.st, Now: func() time.Time { return *h.now }}

	run := domain.Run{
		ID:           "run-role-cap",
		EngagementID: testEngagementID,
		Goal:         "per-role cap",
		Origin:       domain.OriginAPI,
		Status:       domain.RunRunning,
		CreatedAt:    *h.now,
		StartedAt:    *h.now,
	}
	require.NoError(t, h.st.CreateRun(h.ctx, run))

	// Recon: 10_001 tokens (trips cap). Planner: 500 (well below, must not pause).
	_, err := h.st.InsertUsage(h.ctx, domain.UsageRecord{
		RunID: run.ID, AgentRole: agents.RoleRecon, Model: "fake-model",
		TotalTokens: 6_000, CreatedAt: *h.now,
	})
	require.NoError(t, err)
	_, err = h.st.InsertUsage(h.ctx, domain.UsageRecord{
		RunID: run.ID, AgentRole: agents.RoleRecon, Model: "fake-model",
		TotalTokens: 4_001, CreatedAt: *h.now,
	})
	require.NoError(t, err)
	_, err = h.st.InsertUsage(h.ctx, domain.UsageRecord{
		RunID: run.ID, AgentRole: agents.RolePlanner, Model: "fake-model",
		TotalTokens: 500, CreatedAt: *h.now,
	})
	require.NoError(t, err)

	err = h.eng.checkRunCapsBoundary(h.ctx, &run, "node-x")
	require.ErrorIs(t, err, errPaused)

	got, gerr := h.st.GetRun(h.ctx, run.ID)
	require.NoError(t, gerr)
	require.Equal(t, domain.RunPaused, got.Status)

	evs := h.events(run.ID)
	require.Equal(t, 1, eventCount(evs, "role_cap_reached"))
	payload := findEventPayload(t, evs, "role_cap_reached")
	require.Equal(t, agents.RoleRecon, payload["role"])
	require.Equal(t, float64(10_000), payload["limit"])
	require.Equal(t, float64(10_001), payload["value"])
	require.Equal(t, run.ID, payload["run_id"])
	require.Equal(t, "node-x", payload["node_id"])

	pausePayload := findEventPayload(t, evs, "run_paused")
	require.Equal(t, "role_cap_reached:"+agents.RoleRecon, pausePayload["reason"])
}

// TestPerRoleTokenCapDisabledWhenZero confirms the guard is off when the
// policy column is zero (backwards compatible for engagements that predate
// the migration).
func TestPerRoleTokenCapDisabledWhenZero(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	h.seedScopeAndRates()
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, domain.EngagementPolicy{
		EngagementID:        testEngagementID,
		ApprovalMode:        domain.ApprovalModeRiskBased,
		PerRoleBudgetTokens: 0,
		UpdatedAt:           *h.now,
	}))
	h.eng.Caps = &policy.CapTracker{Store: h.st, Now: func() time.Time { return *h.now }}

	run := domain.Run{
		ID:           "run-role-cap-off",
		EngagementID: testEngagementID,
		Status:       domain.RunRunning,
		CreatedAt:    *h.now,
		StartedAt:    *h.now,
	}
	require.NoError(t, h.st.CreateRun(h.ctx, run))
	_, err := h.st.InsertUsage(h.ctx, domain.UsageRecord{
		RunID: run.ID, AgentRole: agents.RoleRecon, Model: "fake-model",
		TotalTokens: 1_000_000_000, CreatedAt: *h.now,
	})
	require.NoError(t, err)

	require.NoError(t, h.eng.checkRunCapsBoundary(h.ctx, &run, "node-y"))
	got, gerr := h.st.GetRun(h.ctx, run.ID)
	require.NoError(t, gerr)
	require.Equal(t, domain.RunRunning, got.Status)
}
