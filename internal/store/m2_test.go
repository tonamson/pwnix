package store

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestM2MigrationSchemaIndexesAndSeed(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "rt.db")
	st, err := Open(ctx, path)
	require.NoError(t, err)

	for _, table := range []string{
		"engagements", "scope_rules", "engagement_policies", "approvals",
		"tool_invocations", "artifacts", "rate_limit_settings", "rate_limit_rules",
	} {
		var name string
		err := st.DB().QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name)
		require.NoError(t, err, "table %s", table)
	}
	for _, index := range []string{
		"idx_scope_rules_engagement_id", "idx_approvals_status", "idx_approvals_run_id",
		"idx_tool_invocations_run_id", "idx_artifacts_run_id",
	} {
		var name string
		err := st.DB().QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='index' AND name=?`, index).Scan(&name)
		require.NoError(t, err, "index %s", index)
	}

	var fk int
	require.NoError(t, st.DB().QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk))
	require.Equal(t, 1, fk)

	settings, err := st.GetRateLimitSettings(ctx)
	require.NoError(t, err)
	require.Equal(t, 5, settings.DefaultRequestsPerMinute)
	require.Equal(t, 2, settings.DefaultBurst)
	require.Equal(t, 1, settings.DefaultMaxConcurrent)
	require.Equal(t, 5, settings.DefaultDNSQueriesPerMinute)
	require.Equal(t, 0, settings.DefaultMaxRequestsPerRunPerDomain)
	require.Equal(t, "system", settings.UpdatedBy)
	require.True(t, settings.UpdatedAt.Equal(time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)))

	var count int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM rate_limit_settings`).Scan(&count))
	require.Equal(t, 1, count)

	require.NoError(t, st.Close())

	// Re-open must be idempotent and keep the seeded singleton row intact.
	st2, err := Open(ctx, path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st2.Close()) })
	settings2, err := st2.GetRateLimitSettings(ctx)
	require.NoError(t, err)
	require.Equal(t, 5, settings2.DefaultRequestsPerMinute)
	var count2 int
	require.NoError(t, st2.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM rate_limit_settings`).Scan(&count2))
	require.Equal(t, 1, count2)
}

func TestEngagementCRUD(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	created := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	updated := created.Add(time.Hour)
	validFrom := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	validTo := time.Date(2027, 1, 31, 23, 59, 59, 0, time.UTC)
	e := domain.Engagement{
		ID: "eng-1", Name: "Acme external recon", Client: "Acme Corp",
		ContractRef: "CTR-2026-001", AuthorizedBy: "Jane Doe", Notes: "signed scope",
		ValidFrom: validFrom, ValidTo: validTo, Status: domain.EngagementActive,
		CreatedAt: created, UpdatedAt: created,
	}
	require.NoError(t, st.CreateEngagement(ctx, e))
	require.ErrorIs(t, st.CreateEngagement(ctx, e), ErrConflict)
	// Store reads normalize the V2 profile/environment defaults.
	e = e.Normalize()
	e.TraceCaptureMode = domain.TraceCaptureFull // capture defaults to full (always-on)

	got, err := st.GetEngagement(ctx, "eng-1")
	require.NoError(t, err)
	require.Equal(t, e, *got)

	_, err = st.GetEngagement(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	// Update must preserve created_at and persist all mutable fields.
	e.Name = "Acme external recon v2"
	e.Client = "Acme Corporation"
	e.ContractRef = "CTR-2026-002"
	e.AuthorizedBy = "John Roe"
	e.Notes = "amended"
	e.ValidFrom = validFrom.Add(24 * time.Hour)
	e.ValidTo = validTo.Add(24 * time.Hour)
	e.Status = domain.EngagementDraft
	e.UpdatedAt = updated
	require.NoError(t, st.UpdateEngagement(ctx, e))

	got, err = st.GetEngagement(ctx, "eng-1")
	require.NoError(t, err)
	require.Equal(t, e, *got)
	require.True(t, got.CreatedAt.Equal(created))

	e2 := domain.Engagement{
		ID: "eng-2", Name: "Beta", Status: domain.EngagementArchived,
		CreatedAt: created.Add(2 * time.Hour), UpdatedAt: created.Add(2 * time.Hour),
	}
	require.NoError(t, st.CreateEngagement(ctx, e2))
	e2 = e2.Normalize()
	e2.TraceCaptureMode = domain.TraceCaptureFull // capture defaults to full (always-on)

	list, err := st.ListEngagements(ctx)
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, "eng-1", list[0].ID)
	require.Equal(t, "eng-2", list[1].ID)
	require.True(t, list[0].ValidFrom.Equal(e.ValidFrom))
	require.True(t, list[1].ValidFrom.IsZero())

	got2, err := st.GetEngagement(ctx, "eng-2")
	require.NoError(t, err)
	require.Equal(t, e2, *got2)

	require.NoError(t, st.DeleteEngagement(ctx, "eng-1"))
	_, err = st.GetEngagement(ctx, "eng-1")
	require.ErrorIs(t, err, ErrNotFound)
	require.ErrorIs(t, st.DeleteEngagement(ctx, "eng-1"), ErrNotFound)
	require.ErrorIs(t, st.UpdateEngagement(ctx, e), ErrNotFound)
}

func TestEngagementTimestampsUTCFormat(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	ict := time.FixedZone("ICT", 7*60*60)
	created := time.Date(2026, 12, 17, 8, 30, 0, 123456789, ict)
	e := domain.Engagement{ID: "eng-utc", Name: "UTC", Status: domain.EngagementDraft, CreatedAt: created, UpdatedAt: created}
	require.NoError(t, st.CreateEngagement(ctx, e))

	var rawCreated, rawValidFrom string
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT created_at, valid_from FROM engagements WHERE id=?`, "eng-utc").Scan(&rawCreated, &rawValidFrom))
	require.Equal(t, "2026-12-17T01:30:00.123456789Z", rawCreated)
	require.Equal(t, "0001-01-01T00:00:00.000000000Z", rawValidFrom)

	got, err := st.GetEngagement(ctx, "eng-utc")
	require.NoError(t, err)
	require.True(t, got.CreatedAt.Equal(created))
	require.Equal(t, time.UTC, got.CreatedAt.Location())
	require.True(t, got.ValidFrom.IsZero())
}

func TestEngagementAuthorized(t *testing.T) {
	from := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC)
	base := domain.Engagement{Status: domain.EngagementActive, ValidFrom: from, ValidTo: to}

	tests := []struct {
		name string
		eng  domain.Engagement
		now  time.Time
		want bool
	}{
		{"active inside", base, from.Add(10 * 24 * time.Hour), true},
		{"active at start boundary", base, from, true},
		{"active at end boundary", base, to, true},
		{"before window", base, from.Add(-time.Second), false},
		{"after window", base, to.Add(time.Second), false},
		{"draft inside", domain.Engagement{Status: domain.EngagementDraft, ValidFrom: from, ValidTo: to}, from.Add(time.Hour), false},
		{"archived inside", domain.Engagement{Status: domain.EngagementArchived, ValidFrom: from, ValidTo: to}, from.Add(time.Hour), false},
		{"active zero from unbounded start", domain.Engagement{Status: domain.EngagementActive, ValidTo: to}, from.Add(-365 * 24 * time.Hour), true},
		{"active zero to unbounded end", domain.Engagement{Status: domain.EngagementActive, ValidFrom: from}, to.Add(365 * 24 * time.Hour), true},
		{"active zero both", domain.Engagement{Status: domain.EngagementActive}, to.Add(365 * 24 * time.Hour), true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, tc.eng.Authorized(tc.now))
		})
	}
}

func TestScopeRuleTypeValid(t *testing.T) {
	for _, typ := range []domain.ScopeRuleType{
		domain.ScopeDomain, domain.ScopeWildcard, domain.ScopeURL, domain.ScopeIP,
		domain.ScopeCIDR, domain.ScopePort, domain.ScopeExclude,
	} {
		require.True(t, typ.Valid(), "%q should be valid", typ)
	}
	for _, typ := range []domain.ScopeRuleType{"", "host", "DOMAIN", "unknown"} {
		require.False(t, typ.Valid(), "%q should be invalid", typ)
	}
}

func TestScopeRulesCRUD(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{ID: "eng-scope", Name: "Scope", Status: domain.EngagementDraft, CreatedAt: now, UpdatedAt: now}))

	r1 := domain.ScopeRule{ID: "rule-1", EngagementID: "eng-scope", Type: domain.ScopeDomain, Value: "example.com", Ports: "80,443", Note: "primary", CreatedAt: now}
	r2 := domain.ScopeRule{ID: "rule-2", EngagementID: "eng-scope", Type: domain.ScopeCIDR, Value: "10.0.0.0/24", Note: "lab", CreatedAt: now.Add(time.Minute)}
	require.NoError(t, st.AddScopeRule(ctx, r1))
	require.NoError(t, st.AddScopeRule(ctx, r2))
	require.ErrorIs(t, st.AddScopeRule(ctx, r1), ErrConflict)

	// Foreign key enforcement: scope rule for unknown engagement must fail.
	err := st.AddScopeRule(ctx, domain.ScopeRule{ID: "rule-orphan", EngagementID: "eng-missing", Type: domain.ScopeIP, Value: "127.0.0.1", CreatedAt: now})
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrNotFound)

	list, err := st.ListScopeRules(ctx, "eng-scope")
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, r1, list[0])
	require.Equal(t, r2, list[1])

	require.NoError(t, st.DeleteScopeRule(ctx, "rule-1"))
	require.ErrorIs(t, st.DeleteScopeRule(ctx, "rule-1"), ErrNotFound)
	list, err = st.ListScopeRules(ctx, "eng-scope")
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, "rule-2", list[0].ID)

	empty, err := st.ListScopeRules(ctx, "other-engagement")
	require.NoError(t, err)
	require.NotNil(t, empty)
	require.Empty(t, empty)
}

func TestEngagementCascadeDelete(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{ID: "eng-c1", Name: "Cascade", Status: domain.EngagementActive, CreatedAt: now, UpdatedAt: now}))
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{ID: "sr-c1", EngagementID: "eng-c1", Type: domain.ScopeDomain, Value: "example.com", CreatedAt: now}))
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: "eng-c1", ApprovalMode: domain.ApprovalModeRiskBased,
		PassiveSourcesEnabled: []string{"crt.sh"}, AllowedPacksTools: []string{"web-mvp"},
		AutoWebResearch: true, UpdatedAt: now,
	}))

	require.NoError(t, st.DeleteEngagement(ctx, "eng-c1"))

	rules, err := st.ListScopeRules(ctx, "eng-c1")
	require.NoError(t, err)
	require.Empty(t, rules)
	_, err = st.GetEngagementPolicy(ctx, "eng-c1")
	require.ErrorIs(t, err, ErrNotFound)
}

func TestEngagementPolicyUpsertGet(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{ID: "eng-pol", Name: "Policy", Status: domain.EngagementActive, CreatedAt: now, UpdatedAt: now}))

	_, err := st.GetEngagementPolicy(ctx, "eng-pol")
	require.ErrorIs(t, err, ErrNotFound)

	p := domain.EngagementPolicy{
		EngagementID: "eng-pol", ApprovalMode: domain.ApprovalModeRiskBased,
		PassiveSourcesEnabled: []string{"crt.sh", "otx"}, AllowedPacksTools: []string{"web-mvp", "cve-research"},
		MaxRatePerMin: 30, AutoWebResearch: true, CVEWatchEnabled: true,
		DefaultBudgetTokens: 123456, UpdatedAt: now,
	}
	require.NoError(t, st.UpsertEngagementPolicy(ctx, p))

	got, err := st.GetEngagementPolicy(ctx, "eng-pol")
	require.NoError(t, err)
	require.Equal(t, p, *got)

	// JSON lists are stored as JSON strings and booleans as integer 0/1.
	var passiveJSON, allowedJSON string
	var auto, cve, maxRate int
	require.NoError(t, st.DB().QueryRowContext(ctx,
		`SELECT passive_sources_enabled, allowed_packs_tools, auto_web_research, cve_watch_enabled, max_rate_per_min FROM engagement_policies WHERE engagement_id=?`, "eng-pol").
		Scan(&passiveJSON, &allowedJSON, &auto, &cve, &maxRate))
	r := require.New(t)
	r.Equal(`["crt.sh","otx"]`, passiveJSON)
	r.Equal(`["web-mvp","cve-research"]`, allowedJSON)
	r.Equal(1, auto)
	r.Equal(1, cve)
	r.Equal(30, maxRate)

	updated := now.Add(time.Hour)
	p.ApprovalMode = domain.ApprovalModeStrict
	p.PassiveSourcesEnabled = []string{}
	p.AllowedPacksTools = nil
	p.MaxRatePerMin = 5
	p.AutoWebResearch = false
	p.CVEWatchEnabled = false
	p.DefaultBudgetTokens = 0
	p.UpdatedAt = updated
	require.NoError(t, st.UpsertEngagementPolicy(ctx, p))

	got, err = st.GetEngagementPolicy(ctx, "eng-pol")
	require.NoError(t, err)
	require.Equal(t, p.ApprovalMode, got.ApprovalMode)
	require.Equal(t, []string{}, got.PassiveSourcesEnabled)
	require.Nil(t, got.AllowedPacksTools)
	require.Equal(t, 5, got.MaxRatePerMin)
	require.False(t, got.AutoWebResearch)
	require.False(t, got.CVEWatchEnabled)
	require.Equal(t, 0, got.DefaultBudgetTokens)
	require.True(t, got.UpdatedAt.Equal(updated))
	var count int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM engagement_policies`).Scan(&count))
	require.Equal(t, 1, count)

	require.Error(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{EngagementID: "eng-missing", UpdatedAt: now}))
	_, err = st.GetEngagementPolicy(ctx, "eng-missing")
	require.ErrorIs(t, err, ErrNotFound)
}

func TestApprovalsCRUDAndDecision(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	reqAt := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	expAt := reqAt.Add(15 * time.Minute)
	a1 := domain.Approval{
		ID: "apr-1", RunID: "run-1", NodeID: "node-a", ToolInvocationID: "ti-1",
		Description: "Run http_fetch against https://example.com", Risk: "medium",
		ProposedActionJSON: `{"method":"GET","url":"https://example.com"}`, InvocationHash: "hash-1",
		Status: domain.ApprovalPending, RequestedAt: reqAt, ExpiresAt: expAt,
	}
	require.NoError(t, st.CreateApproval(ctx, a1))
	require.ErrorIs(t, st.CreateApproval(ctx, a1), ErrConflict)

	got, err := st.GetApproval(ctx, "apr-1")
	require.NoError(t, err)
	expectedA1 := a1
	expectedA1.ApprovalKind = domain.ApprovalKindToolInvocation
	require.Equal(t, expectedA1, *got)
	require.True(t, got.DecidedAt.IsZero())

	// Raw UTC timestamp format in the DB.
	var rawReq string
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT requested_at FROM approvals WHERE id=?`, "apr-1").Scan(&rawReq))
	require.Equal(t, "2026-12-17T12:00:00.000000000Z", rawReq)

	a2 := domain.Approval{ID: "apr-2", RunID: "run-1", NodeID: "node-b", ToolInvocationID: "ti-2", Description: "deny me", Risk: "high", ProposedActionJSON: `{}`, InvocationHash: "hash-2", Status: domain.ApprovalPending, RequestedAt: reqAt.Add(time.Minute), ExpiresAt: expAt.Add(time.Minute)}
	a3 := domain.Approval{ID: "apr-3", RunID: "run-2", NodeID: "node-c", ToolInvocationID: "ti-3", Description: "other run", Risk: "low", ProposedActionJSON: `{}`, InvocationHash: "hash-3", Status: domain.ApprovalPending, RequestedAt: reqAt.Add(2 * time.Minute), ExpiresAt: expAt.Add(2 * time.Minute)}
	require.NoError(t, st.CreateApproval(ctx, a2))
	require.NoError(t, st.CreateApproval(ctx, a3))

	pending, err := st.ListApprovalsByStatus(ctx, domain.ApprovalPending)
	require.NoError(t, err)
	require.Len(t, pending, 3)
	require.Equal(t, []string{"apr-1", "apr-2", "apr-3"}, []string{pending[0].ID, pending[1].ID, pending[2].ID})

	byRun, err := st.ListApprovalsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, byRun, 2)
	require.Equal(t, []string{"apr-1", "apr-2"}, []string{byRun[0].ID, byRun[1].ID})

	empty, err := st.ListApprovalsByStatus(ctx, domain.ApprovalExpired)
	require.NoError(t, err)
	require.NotNil(t, empty)
	require.Empty(t, empty)

	decidedAt := reqAt.Add(5 * time.Minute)
	require.NoError(t, st.DecideApproval(ctx, "apr-1", domain.ApprovalApproved, "approved by operator", decidedAt))
	got, err = st.GetApproval(ctx, "apr-1")
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalApproved, got.Status)
	require.Equal(t, "approved by operator", got.Reason)
	require.True(t, got.DecidedAt.Equal(decidedAt))

	// Second decision on an already-decided approval is a conflict.
	require.ErrorIs(t, st.DecideApproval(ctx, "apr-1", domain.ApprovalApproved, "again", decidedAt), ErrConflict)
	require.ErrorIs(t, st.DecideApproval(ctx, "apr-1", domain.ApprovalDenied, "change mind", decidedAt), ErrConflict)
	require.ErrorIs(t, st.DecideApproval(ctx, "missing", domain.ApprovalApproved, "x", decidedAt), ErrNotFound)
	require.ErrorIs(t, st.DecideApproval(ctx, "apr-2", domain.ApprovalPending, "x", decidedAt), ErrConflict)
	require.ErrorIs(t, st.DecideApproval(ctx, "apr-2", domain.ApprovalExpired, "x", decidedAt), ErrConflict)

	require.NoError(t, st.DecideApproval(ctx, "apr-2", domain.ApprovalDenied, "out of scope", decidedAt.Add(time.Minute)))
	got, err = st.GetApproval(ctx, "apr-2")
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalDenied, got.Status)
	require.Equal(t, "out of scope", got.Reason)
	require.True(t, got.DecidedAt.Equal(decidedAt.Add(time.Minute)))

	approved, err := st.ListApprovalsByStatus(ctx, domain.ApprovalApproved)
	require.NoError(t, err)
	require.Len(t, approved, 1)
	require.Equal(t, "apr-1", approved[0].ID)

	denied, err := st.ListApprovalsByStatus(ctx, domain.ApprovalDenied)
	require.NoError(t, err)
	require.Len(t, denied, 1)
	require.Equal(t, "apr-2", denied[0].ID)

	_, err = st.GetApproval(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)
}

func TestExpireApprovals(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	requestedAt := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	now := time.Date(2026, 12, 17, 12, 10, 0, 0, time.UTC)
	newApproval := func(id string, status domain.ApprovalStatus, expiresAt time.Time) domain.Approval {
		return domain.Approval{
			ID: id, RunID: "run-1", Description: id, Risk: "medium",
			ProposedActionJSON: "{}", Status: status,
			RequestedAt: requestedAt, ExpiresAt: expiresAt,
		}
	}

	past := newApproval("apr-past", domain.ApprovalPending, now.Add(-time.Minute))
	// A non-UTC location must still compare correctly after UTC normalization.
	boundary := newApproval("apr-boundary", domain.ApprovalPending, now.In(time.FixedZone("ICT", 7*60*60)))
	future := newApproval("apr-future", domain.ApprovalPending, now.Add(time.Minute))
	noExpiry := newApproval("apr-zero", domain.ApprovalPending, time.Time{})
	approved := newApproval("apr-approved", domain.ApprovalApproved, now.Add(-time.Hour))
	for _, a := range []domain.Approval{past, boundary, future, noExpiry, approved} {
		require.NoError(t, st.CreateApproval(ctx, a))
	}
	// Legacy rows with a literal empty expires_at must never expire.
	_, err := st.DB().ExecContext(ctx,
		`INSERT INTO approvals (id, status, requested_at, expires_at, decided_at) VALUES (?,?,?,?,?)`,
		"apr-empty", string(domain.ApprovalPending), formatTime(requestedAt), "", "")
	require.NoError(t, err)

	require.NoError(t, st.ExpireApprovals(ctx, now))

	want := map[string]domain.ApprovalStatus{
		"apr-past":     domain.ApprovalExpired,
		"apr-boundary": domain.ApprovalExpired,
		"apr-future":   domain.ApprovalPending,
		"apr-zero":     domain.ApprovalPending,
		"apr-approved": domain.ApprovalApproved,
		"apr-empty":    domain.ApprovalPending,
	}
	for id, status := range want {
		got, err := st.GetApproval(ctx, id)
		require.NoError(t, err)
		require.Equal(t, status, got.Status, id)
	}

	swept, err := st.GetApproval(ctx, "apr-past")
	require.NoError(t, err)
	require.True(t, swept.DecidedAt.Equal(now))
	var rawStatus, rawDecided string
	require.NoError(t, st.DB().QueryRowContext(ctx,
		`SELECT status, decided_at FROM approvals WHERE id=?`, "apr-boundary").Scan(&rawStatus, &rawDecided))
	require.Equal(t, "expired", rawStatus)
	require.Equal(t, "2026-12-17T12:10:00.000000000Z", rawDecided)

	// A second sweep with a later clock must not overwrite earlier decisions.
	require.NoError(t, st.ExpireApprovals(ctx, now.Add(time.Hour)))
	again, err := st.GetApproval(ctx, "apr-past")
	require.NoError(t, err)
	require.True(t, again.DecidedAt.Equal(now))
}

func TestToolInvocationsCRUD(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	t0 := time.Date(2026, 12, 17, 13, 0, 0, 0, time.UTC)
	inv := domain.ToolInvocation{
		ID: "ti-1", RunID: "run-1", NodeID: "node-1", ToolName: "http_fetch",
		ArgsJSON: `{"method":"GET","url":"https://example.com"}`, NormalizedArgvJSON: `["/usr/local/bin/rt-fetch","-X","GET","-url","https://example.com"]`,
		Status: domain.InvocationNeedsApproval, Risk: "medium", ApprovalID: "apr-1",
		ScopeCheckJSON: `{"allowed":true,"matched_rule_id":"rule-1"}`, RateLimitSnapshotJSON: `{"rpm":5,"burst":2}`,
		CreatedAt: t0, UpdatedAt: t0,
	}
	require.NoError(t, st.CreateToolInvocation(ctx, inv))
	require.ErrorIs(t, st.CreateToolInvocation(ctx, inv), ErrConflict)

	got, err := st.GetToolInvocation(ctx, "ti-1")
	require.NoError(t, err)
	require.Equal(t, inv, *got)

	inv2 := domain.ToolInvocation{ID: "ti-2", RunID: "run-1", NodeID: "node-1", ToolName: "case_add", ArgsJSON: `{}`, NormalizedArgvJSON: `[]`, Status: domain.InvocationQueued, ScopeCheckJSON: `{}`, RateLimitSnapshotJSON: `{}`, CreatedAt: t0.Add(time.Minute), UpdatedAt: t0.Add(time.Minute)}
	inv3 := domain.ToolInvocation{ID: "ti-3", RunID: "run-2", NodeID: "node-2", ToolName: "case_add", ArgsJSON: `{}`, NormalizedArgvJSON: `[]`, Status: domain.InvocationQueued, ScopeCheckJSON: `{}`, RateLimitSnapshotJSON: `{}`, CreatedAt: t0, UpdatedAt: t0}
	require.NoError(t, st.CreateToolInvocation(ctx, inv2))
	require.NoError(t, st.CreateToolInvocation(ctx, inv3))

	list, err := st.ListToolInvocationsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, []string{"ti-1", "ti-2"}, []string{list[0].ID, list[1].ID})

	empty, err := st.ListToolInvocationsByRun(ctx, "run-missing")
	require.NoError(t, err)
	require.NotNil(t, empty)
	require.Empty(t, empty)

	doneAt := t0.Add(30 * time.Second)
	inv.Status = domain.InvocationDone
	inv.ContainerID = "ctr-123"
	inv.ExitCode = 7
	inv.StdoutArtifactID = "art-out"
	inv.StderrArtifactID = "art-err"
	inv.DurationMS = 1234
	inv.UpdatedAt = doneAt
	require.NoError(t, st.UpdateToolInvocation(ctx, inv))

	got, err = st.GetToolInvocation(ctx, "ti-1")
	require.NoError(t, err)
	require.Equal(t, inv, *got)
	require.True(t, got.CreatedAt.Equal(t0))

	inv.ID = "ti-missing"
	require.ErrorIs(t, st.UpdateToolInvocation(ctx, inv), ErrNotFound)
	_, err = st.GetToolInvocation(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)
}

func TestToolInvocationClaimAtomic(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	t0 := time.Date(2026, 12, 17, 13, 30, 0, 0, time.UTC)
	inv := domain.ToolInvocation{
		ID: "ti-claim", RunID: "run-1", NodeID: "node-1", ToolName: "http_fetch",
		ArgsJSON: `{}`, NormalizedArgvJSON: `[]`, Status: domain.InvocationNeedsApproval,
		ScopeCheckJSON: `{}`, RateLimitSnapshotJSON: `{}`, CreatedAt: t0, UpdatedAt: t0,
	}
	require.NoError(t, st.CreateToolInvocation(ctx, inv))

	// Wrong from-status must not modify the row.
	claimed, err := st.ClaimToolInvocation(ctx, "ti-claim", domain.InvocationApproved, domain.InvocationApproved, t0.Add(time.Second))
	require.NoError(t, err)
	require.False(t, claimed)
	got, err := st.GetToolInvocation(ctx, "ti-claim")
	require.NoError(t, err)
	require.Equal(t, domain.InvocationNeedsApproval, got.Status)
	require.True(t, got.UpdatedAt.Equal(t0))

	// Correct transition succeeds exactly once.
	claimedAt := t0.Add(time.Minute)
	claimed, err = st.ClaimToolInvocation(ctx, "ti-claim", domain.InvocationNeedsApproval, domain.InvocationApproved, claimedAt)
	require.NoError(t, err)
	require.True(t, claimed)
	got, err = st.GetToolInvocation(ctx, "ti-claim")
	require.NoError(t, err)
	require.Equal(t, domain.InvocationApproved, got.Status)
	require.True(t, got.UpdatedAt.Equal(claimedAt))

	claimed, err = st.ClaimToolInvocation(ctx, "ti-claim", domain.InvocationNeedsApproval, domain.InvocationApproved, claimedAt.Add(time.Minute))
	require.NoError(t, err)
	require.False(t, claimed)

	// Missing invocation reports false without error.
	claimed, err = st.ClaimToolInvocation(ctx, "ti-missing", domain.InvocationNeedsApproval, domain.InvocationApproved, claimedAt)
	require.NoError(t, err)
	require.False(t, claimed)

	// Concurrent claims from the same status have exactly one winner.
	inv2 := inv
	inv2.ID = "ti-claim-race"
	require.NoError(t, st.CreateToolInvocation(ctx, inv2))

	type claimResult struct {
		claimed bool
		err     error
	}
	start := make(chan struct{})
	results := make(chan claimResult, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			ok, err := st.ClaimToolInvocation(ctx, "ti-claim-race", domain.InvocationNeedsApproval, domain.InvocationApproved, claimedAt)
			results <- claimResult{claimed: ok, err: err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	winners := 0
	for res := range results {
		require.NoError(t, res.err)
		if res.claimed {
			winners++
		}
	}
	require.Equal(t, 1, winners)
	got, err = st.GetToolInvocation(ctx, "ti-claim-race")
	require.NoError(t, err)
	require.Equal(t, domain.InvocationApproved, got.Status)
}

func TestArtifactsCRUD(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	t0 := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)
	art := domain.Artifact{
		ID: "art-1", RunID: "run-1", Path: "artifacts/sha256/abc", MediaType: "text/plain",
		Size: int64(1)<<40 + 42, SHA256: "abcdef0123456789", Provenance: "http_fetch stdout",
		Trust: "untrusted", CreatedAt: t0,
	}
	require.NoError(t, st.CreateArtifact(ctx, art))
	require.ErrorIs(t, st.CreateArtifact(ctx, art), ErrConflict)

	got, err := st.GetArtifact(ctx, "art-1")
	require.NoError(t, err)
	require.Equal(t, art, *got)

	art2 := domain.Artifact{ID: "art-2", RunID: "run-1", Path: "artifacts/sha256/def", MediaType: "application/json", Size: 10, SHA256: "def", Provenance: "poc", Trust: "generated", CreatedAt: t0.Add(time.Minute)}
	art3 := domain.Artifact{ID: "art-3", RunID: "run-2", Path: "artifacts/sha256/ghi", MediaType: "text/plain", Size: 1, SHA256: "ghi", Provenance: "other", Trust: "trusted", CreatedAt: t0}
	require.NoError(t, st.CreateArtifact(ctx, art2))
	require.NoError(t, st.CreateArtifact(ctx, art3))

	list, err := st.ListArtifactsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, []string{"art-1", "art-2"}, []string{list[0].ID, list[1].ID})
	require.Equal(t, int64(1)<<40+42, list[0].Size)

	empty, err := st.ListArtifactsByRun(ctx, "run-missing")
	require.NoError(t, err)
	require.NotNil(t, empty)
	require.Empty(t, empty)

	_, err = st.GetArtifact(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	var trust string
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT trust FROM artifacts WHERE id=?`, "art-1").Scan(&trust))
	require.Equal(t, "untrusted", trust)
}

func TestRateLimitSettingsUpsert(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	got, err := st.GetRateLimitSettings(ctx)
	require.NoError(t, err)
	require.Equal(t, 5, got.DefaultRequestsPerMinute)

	updated := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
	in := domain.RateLimitSettings{
		DefaultRequestsPerMinute: 10, DefaultBurst: 4, DefaultMaxConcurrent: 2,
		DefaultDNSQueriesPerMinute: 20, DefaultMaxRequestsPerRunPerDomain: 100,
		UpdatedAt: updated, UpdatedBy: "operator-1",
	}
	require.NoError(t, st.UpsertRateLimitSettings(ctx, in))

	got, err = st.GetRateLimitSettings(ctx)
	require.NoError(t, err)
	require.Equal(t, in, *got)

	var count int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM rate_limit_settings`).Scan(&count))
	require.Equal(t, 1, count)
	require.Equal(t, time.UTC, got.UpdatedAt.Location())
	require.True(t, got.UpdatedAt.Equal(updated))
}

func TestRateLimitRulesCRUD(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 17, 16, 0, 0, 0, time.UTC)

	r1 := domain.RateLimitRule{ID: "rl-1", Pattern: "*.example.com", RequestsPerMinute: 10, Burst: 3, MaxConcurrent: 1, DNSQueriesPerMinute: 20, MaxRequestsPerRunPerDomain: 50, Enabled: true, Note: "wildcard", UpdatedAt: now}
	r2 := domain.RateLimitRule{ID: "rl-2", Pattern: "api.example.com", RequestsPerMinute: 30, Burst: 5, MaxConcurrent: 2, DNSQueriesPerMinute: 30, MaxRequestsPerRunPerDomain: 0, Enabled: false, Note: "exact", UpdatedAt: now.Add(time.Minute)}
	r3 := domain.RateLimitRule{ID: "rl-3", Pattern: "example.com", RequestsPerMinute: 15, Burst: 4, MaxConcurrent: 1, DNSQueriesPerMinute: 10, MaxRequestsPerRunPerDomain: 10, Enabled: true, Note: "suffix", UpdatedAt: now.Add(2 * time.Minute)}
	for _, r := range []domain.RateLimitRule{r1, r2, r3} {
		require.NoError(t, st.CreateRateLimitRule(ctx, r))
	}
	require.ErrorIs(t, st.CreateRateLimitRule(ctx, r1), ErrConflict)
	require.ErrorIs(t, st.CreateRateLimitRule(ctx, domain.RateLimitRule{ID: "rl-dup", Pattern: "example.com", UpdatedAt: now}), ErrConflict)

	list, err := st.ListRateLimitRules(ctx)
	require.NoError(t, err)
	require.Len(t, list, 3)
	require.Equal(t, []string{"*.example.com", "api.example.com", "example.com"}, []string{list[0].Pattern, list[1].Pattern, list[2].Pattern})
	byID := map[string]domain.RateLimitRule{}
	for _, r := range list {
		byID[r.ID] = r
	}
	require.Equal(t, r1, byID["rl-1"])
	require.Equal(t, r2, byID["rl-2"])
	require.Equal(t, r3, byID["rl-3"])

	var enabled int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT enabled FROM rate_limit_rules WHERE id=?`, "rl-2").Scan(&enabled))
	require.Equal(t, 0, enabled)

	upd := r1
	upd.RequestsPerMinute = 60
	upd.Burst = 10
	upd.MaxConcurrent = 2
	upd.DNSQueriesPerMinute = 60
	upd.MaxRequestsPerRunPerDomain = 500
	upd.Enabled = false
	upd.Note = "updated"
	upd.UpdatedAt = now.Add(time.Hour)
	require.NoError(t, st.UpdateRateLimitRule(ctx, upd))

	list, err = st.ListRateLimitRules(ctx)
	require.NoError(t, err)
	byID = map[string]domain.RateLimitRule{}
	for _, r := range list {
		byID[r.ID] = r
	}
	require.Equal(t, upd, byID["rl-1"])

	missing := upd
	missing.ID = "rl-missing"
	require.ErrorIs(t, st.UpdateRateLimitRule(ctx, missing), ErrNotFound)
	conflict := r2
	conflict.Pattern = "*.example.com" // rl-1 already owns this pattern.
	require.ErrorIs(t, st.UpdateRateLimitRule(ctx, conflict), ErrConflict)

	require.NoError(t, st.DeleteRateLimitRule(ctx, "rl-2"))
	require.ErrorIs(t, st.DeleteRateLimitRule(ctx, "rl-2"), ErrNotFound)
	list, err = st.ListRateLimitRules(ctx)
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, []string{"*.example.com", "example.com"}, []string{list[0].Pattern, list[1].Pattern})
}
