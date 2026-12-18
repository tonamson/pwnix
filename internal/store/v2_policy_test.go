package store

import (
	"context"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
)

const v2DefaultStepUpClassesJSON = `["c2_listener","credential_dump","persistence","destructive","cloud_write","l2_poisoning","pivot_tunnel"]`

func TestV2PolicyStoreDefaultsRoundTrip(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	now := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)

	p := domain.EngagementPolicy{
		EngagementID:            engID,
		ApprovalMode:            domain.ApprovalModeRiskBased,
		CampaignRulesJSON:       `[{"id":"r1","action_class":"recon","risk_min":"low","risk_max":"high","decision":"auto_allow"}]`,
		CapsJSON:                `{"max_hosts":5,"max_actions":20}`,
		StepUpClassesJSON:       `["recon","credential_dump"]`,
		AllowedCapabilitiesJSON: `["NET_RAW"]`,
		UpdatedAt:               now,
	}
	require.NoError(t, st.UpsertEngagementPolicy(ctx, p))
	got, err := st.GetEngagementPolicy(ctx, engID)
	require.NoError(t, err)
	require.Equal(t, p, *got)

	var campaign, caps, stepUp, capabilities string
	require.NoError(t, st.DB().QueryRowContext(ctx, `
		SELECT campaign_rules_json, caps_json, step_up_classes_json, allowed_capabilities_json
		FROM engagement_policies WHERE engagement_id=?`, engID).
		Scan(&campaign, &caps, &stepUp, &capabilities))
	require.Equal(t, p.CampaignRulesJSON, campaign)
	require.Equal(t, p.CapsJSON, caps)
	require.Equal(t, p.StepUpClassesJSON, stepUp)
	require.Equal(t, p.AllowedCapabilitiesJSON, capabilities)

	// A legacy/raw policy row inserted without V2 columns gets the migration defaults.
	legacyEng := seedV2Engagement(t, st)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO engagement_policies (engagement_id, updated_at) VALUES (?, ?)`, legacyEng, formatTime(now))
	require.NoError(t, err)
	legacyPolicy, err := st.GetEngagementPolicy(ctx, legacyEng)
	require.NoError(t, err)
	require.Equal(t, "[]", legacyPolicy.CampaignRulesJSON)
	require.Equal(t, "{}", legacyPolicy.CapsJSON)
	require.Equal(t, v2DefaultStepUpClassesJSON, legacyPolicy.StepUpClassesJSON)
	require.Equal(t, "[]", legacyPolicy.AllowedCapabilitiesJSON)
}

func TestApprovalStoreRequestDecideConsumeSentinels(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	now := time.Date(2026, 12, 19, 9, 30, 0, 0, time.UTC)

	req := func(id, hash string, expires time.Time) domain.Approval {
		return domain.Approval{
			ID: id, EngagementID: engID, RunID: "run-1", NodeID: "node-1",
			ToolInvocationID: "ti-1", Description: "action " + id, Risk: "high",
			ProposedActionJSON: `{"tool":"secretsdump"}`, InvocationHash: hash,
			Status: domain.ApprovalPending, RequestedAt: now, ExpiresAt: expires,
		}
	}

	a := req("apr-a", "hash-a", now.Add(15*time.Minute))
	require.NoError(t, st.RequestApproval(ctx, a))
	got, err := st.GetApproval(ctx, "apr-a")
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalKindToolInvocation, got.ApprovalKind)
	require.Equal(t, domain.ApprovalPending, got.Status)
	require.Equal(t, "[]", got.PlanNodeIDsJSON)
	require.Equal(t, "{}", got.BlastRadiusJSON)
	require.Equal(t, "{}", got.CleanupPlanJSON)
	require.Equal(t, `{"tool":"secretsdump"}`, got.ProposedActionJSON)
	require.Equal(t, engID, got.EngagementID)
	require.True(t, got.ConsumedAt.IsZero())
	require.Empty(t, got.ConsumedRef)

	// Missing and pending approvals map to ErrApprovalInvalid.
	_, err = st.ConsumeApproval(ctx, "missing", "hash-a", "operator", "ref", now)
	require.ErrorIs(t, err, ErrApprovalInvalid)
	_, err = st.ConsumeApproval(ctx, "apr-a", "hash-a", "operator", "ref", now)
	require.ErrorIs(t, err, ErrApprovalInvalid)

	require.NoError(t, st.DecideApproval(ctx, "apr-a", domain.ApprovalApproved, "ok", now))
	// Wrong/empty hashes do not consume.
	_, err = st.ConsumeApproval(ctx, "apr-a", "wrong", "operator", "ref", now.Add(time.Minute))
	require.ErrorIs(t, err, ErrApprovalHashMismatch)
	_, err = st.ConsumeApproval(ctx, "apr-a", "", "operator", "ref", now.Add(time.Minute))
	require.ErrorIs(t, err, ErrApprovalHashMismatch)
	still, err := st.GetApproval(ctx, "apr-a")
	require.NoError(t, err)
	require.True(t, still.ConsumedAt.IsZero())
	require.Empty(t, still.ConsumedRef)

	consumed, err := st.ConsumeApproval(ctx, "apr-a", "hash-a", "operator", "invocation:ti-1", now.Add(time.Minute))
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalApproved, consumed.Status)
	require.True(t, consumed.ConsumedAt.Equal(now.Add(time.Minute)))
	require.Equal(t, "invocation:ti-1", consumed.ConsumedRef)
	stored, err := st.GetApproval(ctx, "apr-a")
	require.NoError(t, err)
	require.True(t, stored.ConsumedAt.Equal(now.Add(time.Minute)))
	require.Equal(t, "invocation:ti-1", stored.ConsumedRef)

	// Replay returns ErrApprovalConsumed and does not overwrite consumed_ref.
	_, err = st.ConsumeApproval(ctx, "apr-a", "hash-a", "operator", "invocation:other", now.Add(2*time.Minute))
	require.ErrorIs(t, err, ErrApprovalConsumed)
	stored, err = st.GetApproval(ctx, "apr-a")
	require.NoError(t, err)
	require.Equal(t, "invocation:ti-1", stored.ConsumedRef)

	// Denied and pending approvals return ErrApprovalInvalid.
	denied := req("apr-denied", "hash-denied", now.Add(15*time.Minute))
	require.NoError(t, st.RequestApproval(ctx, denied))
	require.NoError(t, st.DecideApproval(ctx, "apr-denied", domain.ApprovalDenied, "no", now))
	_, err = st.ConsumeApproval(ctx, "apr-denied", "hash-denied", "operator", "ref", now)
	require.ErrorIs(t, err, ErrApprovalInvalid)

	pending := req("apr-pending", "hash-pending", now.Add(15*time.Minute))
	require.NoError(t, st.RequestApproval(ctx, pending))
	_, err = st.ConsumeApproval(ctx, "apr-pending", "hash-pending", "operator", "ref", now)
	require.ErrorIs(t, err, ErrApprovalInvalid)

	// Approved row past expires_at and status=expired both return ErrApprovalExpired.
	expiredByTime := req("apr-expired-time", "hash-et", now.Add(-time.Minute))
	expiredByTime.Status = domain.ApprovalApproved
	require.NoError(t, st.RequestApproval(ctx, expiredByTime))
	_, err = st.ConsumeApproval(ctx, "apr-expired-time", "hash-et", "operator", "ref", now)
	require.ErrorIs(t, err, ErrApprovalExpired)

	expiredStatus := req("apr-expired-status", "hash-es", now.Add(15*time.Minute))
	expiredStatus.Status = domain.ApprovalExpired
	require.NoError(t, st.RequestApproval(ctx, expiredStatus))
	_, err = st.ConsumeApproval(ctx, "apr-expired-status", "hash-es", "operator", "ref", now)
	require.ErrorIs(t, err, ErrApprovalExpired)

	// Empty/zero expires_at never expires (even far in the future).
	noExpiry := req("apr-zero-expiry", "hash-zero", time.Time{})
	noExpiry.Status = domain.ApprovalApproved
	require.NoError(t, st.RequestApproval(ctx, noExpiry))
	gotZero, err := st.ConsumeApproval(ctx, "apr-zero-expiry", "hash-zero", "operator", "ref-zero", now.Add(1000*time.Hour))
	require.NoError(t, err)
	require.Equal(t, "ref-zero", gotZero.ConsumedRef)

	// RequestApproval validates kind/status and defaults; CreateApproval rejects invalid kinds.
	badKind := req("apr-bad-kind", "hash", now)
	badKind.ApprovalKind = "bogus"
	require.ErrorIs(t, st.RequestApproval(ctx, badKind), ErrApprovalInvalid)
	badStatus := req("apr-bad-status", "hash", now)
	badStatus.Status = "bogus"
	require.ErrorIs(t, st.RequestApproval(ctx, badStatus), ErrApprovalInvalid)
	require.ErrorIs(t, st.CreateApproval(ctx, badKind), ErrApprovalInvalid)

	// Legacy CreateApproval normalizes an empty kind to tool_invocation.
	legacy := req("apr-legacy-kind", "hash-legacy", now.Add(15*time.Minute))
	legacy.ApprovalKind = ""
	require.NoError(t, st.CreateApproval(ctx, legacy))
	gotLegacy, err := st.GetApproval(ctx, "apr-legacy-kind")
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalKindToolInvocation, gotLegacy.ApprovalKind)

	// Malformed non-empty expires_at fails closed on consume (never treated
	// as never-expiring). Empty and zero-time layouts remain no-expiry.
	_, err = st.DB().ExecContext(ctx, `INSERT INTO approvals (id, run_id, status, requested_at, expires_at, invocation_hash) VALUES (?,?,?,?,?,?)`,
		"apr-malformed-expiry", "", "approved", formatTime(now), "not-a-timestamp", "hash-malformed")
	require.NoError(t, err)
	_, err = st.ConsumeApproval(ctx, "apr-malformed-expiry", "hash-malformed", "operator", "ref", now)
	require.ErrorIs(t, err, ErrApprovalExpired)
	afterMalformed, err := st.GetApproval(ctx, "apr-malformed-expiry")
	require.NoError(t, err)
	require.True(t, afterMalformed.ConsumedAt.IsZero())
	require.Empty(t, afterMalformed.ConsumedRef)

	_, err = st.DB().ExecContext(ctx, `INSERT INTO approvals (id, run_id, status, requested_at, expires_at, invocation_hash) VALUES (?,?,?,?,?,?)`,
		"apr-empty-expiry", "", "approved", formatTime(now), "", "hash-empty")
	require.NoError(t, err)
	consumedEmpty, err := st.ConsumeApproval(ctx, "apr-empty-expiry", "hash-empty", "operator", "ref-empty", now)
	require.NoError(t, err)
	require.Equal(t, "ref-empty", consumedEmpty.ConsumedRef)
}

func TestApprovalStoreListByEngagementAndLegacyRunJoin(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engA := seedV2Engagement(t, st)
	engB := seedV2Engagement(t, st)
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)

	approval := func(id, eng, hash string) domain.Approval {
		return domain.Approval{
			ID: id, EngagementID: eng, ApprovalKind: domain.ApprovalKindToolInvocation,
			InvocationHash: hash, Status: domain.ApprovalPending,
			RequestedAt: now, ExpiresAt: now.Add(15 * time.Minute),
		}
	}
	require.NoError(t, st.RequestApproval(ctx, approval("apr-a-pending", engA, "h1")))
	require.NoError(t, st.RequestApproval(ctx, approval("apr-a-approved", engA, "h2")))
	require.NoError(t, st.DecideApproval(ctx, "apr-a-approved", domain.ApprovalApproved, "ok", now))
	require.NoError(t, st.RequestApproval(ctx, approval("apr-b-pending", engB, "h3")))

	// Legacy approval without engagement_id links through its run.
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: "run-legacy", EngagementID: engB, Goal: "legacy", Origin: "api",
		Status: domain.RunQueued, CreatedAt: now,
	}))
	legacy := approval("apr-legacy", "", "h4")
	legacy.RunID = "run-legacy"
	legacy.ApprovalKind = ""
	require.NoError(t, st.CreateApproval(ctx, legacy))
	gotLegacy, err := st.GetApproval(ctx, "apr-legacy")
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalKindToolInvocation, gotLegacy.ApprovalKind)
	require.Empty(t, gotLegacy.EngagementID)

	pendingA, err := st.ListApprovals(ctx, domain.ApprovalPending, engA)
	require.NoError(t, err)
	require.Len(t, pendingA, 1)
	require.Equal(t, "apr-a-pending", pendingA[0].ID)
	approvedA, err := st.ListApprovals(ctx, domain.ApprovalApproved, engA)
	require.NoError(t, err)
	require.Len(t, approvedA, 1)
	require.Equal(t, "apr-a-approved", approvedA[0].ID)
	allA, err := st.ListApprovals(ctx, "", engA)
	require.NoError(t, err)
	require.Len(t, allA, 2)
	pendingB, err := st.ListApprovals(ctx, domain.ApprovalPending, engB)
	require.NoError(t, err)
	require.Len(t, pendingB, 2)
	ids := []string{pendingB[0].ID, pendingB[1].ID}
	require.ElementsMatch(t, []string{"apr-b-pending", "apr-legacy"}, ids)
	allPending, err := st.ListApprovals(ctx, domain.ApprovalPending, "")
	require.NoError(t, err)
	require.Len(t, allPending, 3)
	empty, err := st.ListApprovals(ctx, domain.ApprovalDenied, engA)
	require.NoError(t, err)
	require.NotNil(t, empty)
	require.Empty(t, empty)
	_, err = st.ListApprovals(ctx, "bogus", "")
	require.Error(t, err)
}

func TestV2PolicyMigrationFreshUpAndDefaults(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	policyCols := tableColumns(t, db, "engagement_policies")
	for _, col := range []string{
		"campaign_rules_json", "caps_json", "step_up_classes_json", "allowed_capabilities_json",
	} {
		require.True(t, policyCols[col], "engagement_policies missing %s", col)
	}
	approvalCols := tableColumns(t, db, "approvals")
	for _, col := range []string{
		"engagement_id", "approval_kind", "session_id", "session_action_id",
		"plan_node_ids_json", "blast_radius_json", "cleanup_plan_json",
		"consumed_at", "consumed_ref",
	} {
		require.True(t, approvalCols[col], "approvals missing %s", col)
	}
	require.True(t, tableExists(t, db, "cap_counters"))
	counterCols := tableColumns(t, db, "cap_counters")
	for _, col := range []string{"engagement_id", "run_id", "metric", "value", "updated_at"} {
		require.True(t, counterCols[col], "cap_counters missing %s", col)
	}

	ts := formatTime(time.Date(2026, 12, 19, 11, 0, 0, 0, time.UTC))
	_, err := db.ExecContext(ctx, `INSERT INTO engagements (id, name, status, created_at, updated_at) VALUES ('eng-v2-policy', 'Policy', 'active', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO engagement_policies (engagement_id, updated_at) VALUES ('eng-v2-policy', ?)`, ts)
	require.NoError(t, err)

	var campaign, caps, stepUp, capabilities string
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT campaign_rules_json, caps_json, step_up_classes_json, allowed_capabilities_json
		FROM engagement_policies WHERE engagement_id='eng-v2-policy'`).
		Scan(&campaign, &caps, &stepUp, &capabilities))
	require.Equal(t, "[]", campaign)
	require.Equal(t, "{}", caps)
	require.Equal(t, v2DefaultStepUpClassesJSON, stepUp)
	require.Equal(t, "[]", capabilities)

	_, err = db.ExecContext(ctx, `INSERT INTO approvals (id, requested_at, expires_at) VALUES ('apr-defaults', ?, ?)`, ts, ts)
	require.NoError(t, err)
	var engID, kind, sessionID, sessionActionID, planNodes, blast, cleanup, consumedAt, consumedRef string
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT engagement_id, approval_kind, session_id, session_action_id,
		       plan_node_ids_json, blast_radius_json, cleanup_plan_json,
		       consumed_at, consumed_ref
		FROM approvals WHERE id='apr-defaults'`).
		Scan(&engID, &kind, &sessionID, &sessionActionID, &planNodes, &blast, &cleanup, &consumedAt, &consumedRef))
	require.Equal(t, []string{"", "tool_invocation", "", "", "[]", "{}", "{}", "", ""},
		[]string{engID, kind, sessionID, sessionActionID, planNodes, blast, cleanup, consumedAt, consumedRef})
	_, err = db.ExecContext(ctx, `INSERT INTO approvals (id, requested_at, expires_at, approval_kind) VALUES ('apr-bad-kind', ?, ?, 'bogus')`, ts, ts)
	require.Error(t, err, "approval_kind CHECK must reject unknown kinds")

	// cap_counters enum CHECK, value CHECK, PK and FK cascade.
	_, err = db.ExecContext(ctx, `INSERT INTO cap_counters (engagement_id, run_id, metric, value, updated_at) VALUES ('eng-v2-policy', 'run-1', 'actions', 0, ?)`, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO cap_counters (engagement_id, run_id, metric, value, updated_at) VALUES ('eng-v2-policy', 'run-1', 'actions', 1, ?)`, ts)
	require.Error(t, err, "duplicate PK must fail")
	_, err = db.ExecContext(ctx, `INSERT INTO cap_counters (engagement_id, run_id, metric, value, updated_at) VALUES ('eng-v2-policy', 'run-1', 'bogus', 1, ?)`, ts)
	require.Error(t, err, "unknown metric must fail CHECK")
	_, err = db.ExecContext(ctx, `INSERT INTO cap_counters (engagement_id, run_id, metric, value, updated_at) VALUES ('eng-v2-policy', 'run-1', 'hosts', -1, ?)`, ts)
	require.Error(t, err, "negative counter must fail CHECK")
	_, err = db.ExecContext(ctx, `INSERT INTO cap_counters (engagement_id, run_id, metric, value, updated_at) VALUES ('missing-eng', 'run-1', 'actions', 0, ?)`, ts)
	require.Error(t, err, "orphan counter must fail FK")
	_, err = db.ExecContext(ctx, `DELETE FROM engagements WHERE id='eng-v2-policy'`)
	require.NoError(t, err)
	var count int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM cap_counters`).Scan(&count))
	require.Equal(t, 0, count)
}

func TestV2PolicyMigrationUpgradeFromExisting(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 12))

	ts := formatTime(time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC))
	_, err := db.ExecContext(ctx, `INSERT INTO engagements (id, name, client, status, created_at, updated_at) VALUES ('eng-existing', 'Existing', 'Acme', 'active', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `
		INSERT INTO engagement_policies (engagement_id, approval_mode, passive_sources_enabled,
		  allowed_packs_tools, max_rate_per_min, auto_web_research, cve_watch_enabled,
		  default_budget_tokens, updated_at, l3_gateway_enabled, cloud_enabled)
		VALUES ('eng-existing', 'strict', '["crt.sh"]', '["http_fetch"]', 21, 1, 0, 777, ?, 1, 1)`, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO runs (id, engagement_id, goal, origin, status, created_at) VALUES ('run-old', 'eng-existing', 'legacy', 'api', 'queued', ?)`, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `
		INSERT INTO approvals (id, run_id, description, risk, proposed_action_json, invocation_hash,
		  status, requested_at, expires_at)
		VALUES ('apr-existing', 'run-old', 'legacy approval', 'high', '{"tool":"x"}', 'hash-old',
		  'pending', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `
		INSERT INTO approvals (id, run_id, description, risk, proposed_action_json, invocation_hash,
		  status, requested_at, expires_at)
		VALUES ('apr-orphan', 'run-missing', 'orphan approval', 'low', '{}', 'hash-orphan',
		  'pending', ?, ?)`, ts, ts)
	require.NoError(t, err)

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	// Existing rows preserved, new columns get documented defaults.
	var mode, passive, allowed string
	var maxRate, auto, cve, budget, l3, cloud int
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT approval_mode, passive_sources_enabled, allowed_packs_tools, max_rate_per_min,
		       auto_web_research, cve_watch_enabled, default_budget_tokens, l3_gateway_enabled, cloud_enabled
		FROM engagement_policies WHERE engagement_id='eng-existing'`).
		Scan(&mode, &passive, &allowed, &maxRate, &auto, &cve, &budget, &l3, &cloud))
	require.Equal(t, "strict", mode)
	require.Equal(t, `["crt.sh"]`, passive)
	require.Equal(t, `["http_fetch"]`, allowed)
	require.Equal(t, []int{21, 1, 0, 777, 1, 1}, []int{maxRate, auto, cve, budget, l3, cloud})

	var campaign, caps, stepUp, capabilities string
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT campaign_rules_json, caps_json, step_up_classes_json, allowed_capabilities_json
		FROM engagement_policies WHERE engagement_id='eng-existing'`).
		Scan(&campaign, &caps, &stepUp, &capabilities))
	require.Equal(t, []string{"[]", "{}", v2DefaultStepUpClassesJSON, "[]"},
		[]string{campaign, caps, stepUp, capabilities})

	var desc, risk, hash, status string
	var approvalKind, engagementID, sessionID, planNodes, consumedAt string
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT description, risk, invocation_hash, status, approval_kind, engagement_id, session_id, plan_node_ids_json, consumed_at
		FROM approvals WHERE id='apr-existing'`).
		Scan(&desc, &risk, &hash, &status, &approvalKind, &engagementID, &sessionID, &planNodes, &consumedAt))
	require.Equal(t, "legacy approval", desc)
	require.Equal(t, "high", risk)
	require.Equal(t, "hash-old", hash)
	require.Equal(t, "pending", status)
	require.Equal(t, "tool_invocation", approvalKind)
	require.Equal(t, "eng-existing", engagementID)
	require.Equal(t, "", sessionID)
	require.Equal(t, "[]", planNodes)
	require.Equal(t, "", consumedAt)
	// An approval whose linked run no longer exists stays unlinked.
	require.NoError(t, db.QueryRowContext(ctx, `SELECT engagement_id, approval_kind FROM approvals WHERE id='apr-orphan'`).Scan(&engagementID, &approvalKind))
	require.Equal(t, []string{"", "tool_invocation"}, []string{engagementID, approvalKind})

	// cap_counters is usable post-upgrade.
	_, err = db.ExecContext(ctx, `INSERT INTO cap_counters (engagement_id, run_id, metric, value, updated_at) VALUES ('eng-existing', '', 'hosts', 3, ?)`, ts)
	require.NoError(t, err)
}

func TestV2PolicyMigrationDownAndReup(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	ts := formatTime(time.Date(2026, 12, 19, 13, 0, 0, 0, time.UTC))
	_, err := db.ExecContext(ctx, `INSERT INTO engagements (id, name, status, created_at, updated_at) VALUES ('eng-down', 'Down', 'active', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO runs (id, engagement_id, goal, origin, status, created_at) VALUES ('run-down', 'eng-down', 'down', 'api', 'queued', ?)`, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `
		INSERT INTO engagement_policies (engagement_id, approval_mode, max_rate_per_min, updated_at,
		  campaign_rules_json, caps_json, step_up_classes_json, allowed_capabilities_json)
		VALUES ('eng-down', 'strict', 11, ?, '[{"id":"r1","decision":"deny"}]', '{"max_hosts":3}', '["recon"]', '["NET_RAW"]')`, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `
		INSERT INTO approvals (id, run_id, description, risk, invocation_hash, status, requested_at, expires_at,
		  engagement_id, approval_kind, session_id, session_action_id, plan_node_ids_json,
		  blast_radius_json, cleanup_plan_json, consumed_at, consumed_ref)
		VALUES ('apr-down', 'run-down', 'down approval', 'high', 'hash-down', 'approved', ?, ?,
		  'eng-down', 'session_action', 'sess-1', 'act-1', '["n1"]', '{"hosts":1}', '{"remove":true}', ?, 'ref-down')`,
		ts, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO cap_counters (engagement_id, run_id, metric, value, updated_at) VALUES ('eng-down', 'run-down', 'actions', 4, ?)`, ts)
	require.NoError(t, err)

	require.NoError(t, goose.DownToContext(ctx, db, "migrations", 12))

	require.False(t, tableExists(t, db, "cap_counters"))
	policyCols := tableColumns(t, db, "engagement_policies")
	for _, col := range []string{"campaign_rules_json", "caps_json", "step_up_classes_json", "allowed_capabilities_json"} {
		require.False(t, policyCols[col], "engagement_policies should drop %s", col)
	}
	approvalCols := tableColumns(t, db, "approvals")
	for _, col := range []string{
		"engagement_id", "approval_kind", "session_id", "session_action_id",
		"plan_node_ids_json", "blast_radius_json", "cleanup_plan_json",
		"consumed_at", "consumed_ref",
	} {
		require.False(t, approvalCols[col], "approvals should drop %s", col)
	}
	// Legacy columns and rows survive the rollback.
	var mode, desc, hash string
	var maxRate int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT approval_mode, max_rate_per_min FROM engagement_policies WHERE engagement_id='eng-down'`).Scan(&mode, &maxRate))
	require.Equal(t, []any{"strict", 11}, []any{mode, maxRate})
	require.NoError(t, db.QueryRowContext(ctx, `SELECT description, invocation_hash FROM approvals WHERE id='apr-down'`).Scan(&desc, &hash))
	require.Equal(t, []string{"down approval", "hash-down"}, []string{desc, hash})

	// Re-up restores schema/defaults and preserves existing engagement/policy/approval rows.
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	require.True(t, tableExists(t, db, "cap_counters"))
	policyCols = tableColumns(t, db, "engagement_policies")
	for _, col := range []string{"campaign_rules_json", "caps_json", "step_up_classes_json", "allowed_capabilities_json"} {
		require.True(t, policyCols[col], "engagement_policies should restore %s", col)
	}
	approvalCols = tableColumns(t, db, "approvals")
	for _, col := range []string{
		"engagement_id", "approval_kind", "session_id", "session_action_id",
		"plan_node_ids_json", "blast_radius_json", "cleanup_plan_json",
		"consumed_at", "consumed_ref",
	} {
		require.True(t, approvalCols[col], "approvals should restore %s", col)
	}
	var campaign, caps, stepUp, capabilities string
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT campaign_rules_json, caps_json, step_up_classes_json, allowed_capabilities_json
		FROM engagement_policies WHERE engagement_id='eng-down'`).
		Scan(&campaign, &caps, &stepUp, &capabilities))
	require.Equal(t, []string{"[]", "{}", v2DefaultStepUpClassesJSON, "[]"},
		[]string{campaign, caps, stepUp, capabilities})
	var approvalKind, engagementID, planNodes, consumedAt, consumedRef string
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT approval_kind, engagement_id, plan_node_ids_json, consumed_at, consumed_ref
		FROM approvals WHERE id='apr-down'`).
		Scan(&approvalKind, &engagementID, &planNodes, &consumedAt, &consumedRef))
	require.Equal(t, []string{"tool_invocation", "eng-down", "[]", "", ""},
		[]string{approvalKind, engagementID, planNodes, consumedAt, consumedRef})
	var counterCount int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM cap_counters`).Scan(&counterCount))
	require.Equal(t, 0, counterCount)
	_, err = db.ExecContext(ctx, `INSERT INTO cap_counters (engagement_id, run_id, metric, value, updated_at) VALUES ('eng-down', 'run-down', 'actions', 1, ?)`, ts)
	require.NoError(t, err)
}
