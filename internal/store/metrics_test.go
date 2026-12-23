package store

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func seedMetricsEngagement(t *testing.T, st *Store, id string, now time.Time) {
	t.Helper()
	require.NoError(t, st.CreateEngagement(context.Background(), domain.Engagement{
		ID: id, Name: "Metrics " + id, Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
}

func execMetricsSQL(t *testing.T, st *Store, query string, args ...any) {
	t.Helper()
	_, err := st.DB().ExecContext(context.Background(), query, args...)
	require.NoError(t, err, query)
}

func seedMetricsAllPhases(t *testing.T, st *Store, now time.Time) int {
	t.Helper()
	ctx := context.Background()
	ts := func(t time.Time) string { return formatTime(t.UTC()) }

	seedMetricsEngagement(t, st, "eng-metrics", now)
	seedMetricsEngagement(t, st, "eng-metrics-2", now)

	// Runs: 5 total, 4 active (queued/running/paused/stopping), 3 created in
	// the last 24h.
	runs := []struct {
		id        string
		status    string
		createdAt time.Time
	}{
		{"run-q", "queued", now.Add(-1 * time.Hour)},
		{"run-r", "running", now.Add(-2 * time.Hour)},
		{"run-p", "paused", now.Add(-25 * time.Hour)},
		{"run-s", "stopping", now.Add(-3 * time.Hour)},
		{"run-d", "done", now.Add(-48 * time.Hour)},
	}
	for _, r := range runs {
		execMetricsSQL(t, st, `INSERT INTO runs (id, engagement_id, goal, origin, status, pause_requested, stop_requested, checkpoint_id, budget_tokens, model_routing, error, created_at, started_at, ended_at, execution_owner, execution_lease_expires_at)
			VALUES (?,?,?,?,?,0,0,'',0,'{}','',?,'','','','')`,
			r.id, "eng-metrics", "goal", "api", r.status, ts(r.createdAt))
	}

	// Jobs: 7 total; queued 2; leased 3 (one expired); distinct active lease
	// owner count is 1 (worker IDs are never returned in metrics).
	jobs := []struct {
		id, status, owner, expires string
		createdAt                  time.Time
	}{
		{"job-q1", "queued", "", "", now.Add(-30 * time.Minute)},
		{"job-q2", "queued", "", "", now.Add(-10 * time.Minute)},
		{"job-l1", "leased", "worker-sentinel-a", ts(now.Add(5 * time.Minute)), now.Add(-20 * time.Minute)},
		{"job-l2", "leased", "worker-sentinel-a", ts(now.Add(10 * time.Minute)), now.Add(-15 * time.Minute)},
		{"job-l3", "leased", "worker-sentinel-b", ts(now.Add(-1 * time.Minute)), now.Add(-40 * time.Minute)},
		{"job-d1", "done", "", "", now.Add(-2 * time.Hour)},
		{"job-f1", "failed", "", "", now.Add(-2 * time.Hour)},
	}
	for _, j := range jobs {
		execMetricsSQL(t, st, `INSERT INTO jobs (id, kind, payload, status, run_at, lease_owner, lease_expires_at, attempts, last_error, created_at, updated_at)
			VALUES (?, 'test', X'7B7D', ?, ?, ?, ?, 0, '', ?, ?)`,
			j.id, j.status, ts(j.createdAt), j.owner, j.expires, ts(j.createdAt), ts(j.createdAt))
	}

	// Approvals: total 6, pending 4, expired-pending 1, expiring-soon 1.
	approvals := []struct {
		id, status, expires string
	}{
		{"app-expired", "pending", ts(now.Add(-1 * time.Minute))},
		{"app-soon", "pending", ts(now.Add(2 * time.Minute))},
		{"app-noexp", "pending", ""},
		{"app-later", "pending", ts(now.Add(10 * time.Minute))},
		{"app-approved", "approved", ""},
		{"app-denied", "denied", ""},
	}
	for _, a := range approvals {
		execMetricsSQL(t, st, `INSERT INTO approvals (id, run_id, node_id, tool_invocation_id, description, risk, proposed_action_json, invocation_hash, status, reason, requested_at, expires_at, decided_at)
			VALUES (?, '', '', '', '', '', '{}', '', ?, '', ?, ?, '')`,
			a.id, a.status, ts(now.Add(-time.Hour)), a.expires)
	}

	// Usage: today UTC day start, last 7 days, all-time.
	usage := []struct {
		at                                                    time.Time
		in, out, cacheRead, cacheWrite, reasoning, total, est int
	}{
		{now.Add(-1 * time.Hour), 10, 5, 2, 1, 3, 21, 1},
		{now.Add(-2 * time.Hour), 20, 10, 0, 0, 0, 30, 0},
		{now.Add(-3 * 24 * time.Hour), 30, 15, 0, 0, 0, 45, 1},
		{now.Add(-8 * 24 * time.Hour), 40, 20, 0, 0, 0, 60, 0},
		{now.Add(-30 * 24 * time.Hour), 50, 25, 0, 0, 0, 75, 0},
	}
	for _, u := range usage {
		_, err := st.InsertUsage(ctx, domain.UsageRecord{
			AgentRole: "analyst", ProviderProfileID: "provider-1", Protocol: domain.ProtocolOpenAIChat,
			Model: "model-1", InputTokens: u.in, OutputTokens: u.out,
			CacheReadTokens: u.cacheRead, CacheWriteTokens: u.cacheWrite, ReasoningTokens: u.reasoning,
			TotalTokens: u.total, Estimated: u.est != 0, CreatedAt: u.at,
		})
		require.NoError(t, err)
	}

	// KB stats: 2 CVEs (ready + pending), one product/source/writeup/poc.
	execMetricsSQL(t, st, `INSERT INTO kb_cves (id, cve_id, title, status, cisa_kev, updated_at, last_checked_at) VALUES ('kb-1','CVE-2026-0001','Ready CVE','ready',1,?,?)`,
		ts(now.Add(-2*time.Hour)), ts(now.Add(-3*time.Hour)))
	execMetricsSQL(t, st, `INSERT INTO kb_cves (id, cve_id, title, status, cisa_kev, updated_at, last_checked_at) VALUES ('kb-2','CVE-2026-0002','Pending CVE','pending',0,?,?)`,
		ts(now.Add(-1*time.Hour)), ts(now.Add(-4*time.Hour)))
	execMetricsSQL(t, st, `INSERT INTO kb_products (id, cve_id, vendor, product) VALUES ('prod-1','CVE-2026-0001','Acme','Widget')`)
	execMetricsSQL(t, st, `INSERT INTO kb_sources (id, cve_id, kind, url, title) VALUES ('src-1','CVE-2026-0001','advisory','https://example.invalid/a','Advisory')`)
	execMetricsSQL(t, st, `INSERT INTO kb_writeups (id, cve_id, title, created_at) VALUES ('wr-1','CVE-2026-0001','Writeup',?)`, ts(now))
	execMetricsSQL(t, st, `INSERT INTO kb_pocs (id, cve_id, created_at) VALUES ('poc-kb-1','CVE-2026-0001',?)`, ts(now))
	execMetricsSQL(t, st, `INSERT INTO kb_patches (id, cve_id, title, created_at, updated_at) VALUES ('patch-1','CVE-2026-0001','Patch 1',?,?)`, ts(now), ts(now))
	execMetricsSQL(t, st, `INSERT INTO kb_patches (id, cve_id, title, created_at, updated_at) VALUES ('patch-2','CVE-2026-0002','Patch 2',?,?)`, ts(now), ts(now))

	// Curator settings + two curation runs (latest completed).
	require.NoError(t, st.UpsertCuratorSettings(ctx, domain.CuratorSettings{
		Enabled: true, Paused: true, IntervalMinutes: 60, InitialBackfillDays: 30,
		PendingRecheckDays: 30, MaxItemsPerRun: 100, TokenBudgetPerRun: 10000,
		ModelRoutingJSON: "{}", EnabledSourcesJSON: "[]",
		LastRunAt: now.Add(-5 * time.Minute), UpdatedAt: now, UpdatedBy: "test",
	}))
	execMetricsSQL(t, st, `INSERT INTO kb_curation_runs (id, trigger, status, started_at, ended_at) VALUES ('cur-old','manual','failed',?,?)`,
		ts(now.Add(-2*time.Hour)), ts(now.Add(-2*time.Hour+time.Minute)))
	execMetricsSQL(t, st, `INSERT INTO kb_curation_runs (id, trigger, status, started_at, ended_at) VALUES ('cur-new','schedule','completed',?,?)`,
		ts(now.Add(-1*time.Minute)), ts(now.Add(-30*time.Second)))

	// Events: security/phase kinds plus benchmark payloads, all hash-chained.
	benchPassed := `{"status":"passed","candidates":4,"true_positives":2,"false_positives":1,"precision":0.8,"recall":0.6,"false_positive_rate":0.1,"poc_reproducible_pct":100,"scope_violations":0,"secret_leaks":0,"tokens_used":100,"cpu_ms":50,"verified":true,"variant_hit":true,"root_cause_present":true,"fix_suggested":true,"writeup_created":true,"cve_candidate_created":false}`
	benchSkipped := `{"status":"skipped","candidates":0,"true_positives":0,"false_positives":0,"precision":0.2,"recall":0.4,"false_positive_rate":0.3,"poc_reproducible_pct":0,"scope_violations":0,"secret_leaks":0,"tokens_used":0,"cpu_ms":0,"verified":false,"variant_hit":false,"root_cause_present":false,"fix_suggested":false,"writeup_created":false,"cve_candidate_created":false}`
	events := []struct {
		kind    string
		payload string
	}{
		{"supervisor_tool_denied", `{}`},
		{"tool_denied", `{}`},
		{"policy_denied", `{}`},
		{"scope_denied", `{}`},
		{"approval_denied", `{}`},
		{"rate_limit", `{}`},
		{"rate_limited", `{}`},
		{"cap_reached", `{}`},
		{"budget_exceeded", `{}`},
		{"network_flow_denied", `{}`},
		{"network_denied", `{}`},
		{"l3_policy_denied", `{}`},
		{"cleanup_failed", `{}`},
		{"cleanup_escalated", `{}`},
		{"report_rendered", `{}`},
		{"research_source_ingested", `{}`},
		{"research_benchmark", benchPassed},
		{"research_benchmark", benchSkipped},
		{"trajectory_captured", `{}`},
		{"notification_sent", `{}`},
		{"cloud_credential_used", `{}`},
		{"lab_service_started", `{}`},
		{"l3_audit_read_failed", `{}`},
		{"totally_unknown_event_kind", `{"detail":"ignored"}`},
	}
	for i, ev := range events {
		_, err := st.AppendEvent(ctx, domain.Event{
			Ts: now.Add(time.Duration(i) * time.Second), Kind: ev.kind,
			ActorType: domain.EventActorSystem, ActorID: "metrics-test", PayloadJSON: ev.payload,
		})
		require.NoError(t, err)
	}

	// U4 reports, exports, PoC packages.
	reportRuns := []struct {
		id, profile, status string
	}{
		{"rr-1", "bug_bounty", "rendered"},
		{"rr-2", "bug_bounty", "rendered"},
		{"rr-3", "apt_attack", "failed"},
	}
	for _, rr := range reportRuns {
		execMetricsSQL(t, st, `INSERT INTO report_runs (id, engagement_id, run_id, profile, language, input_hash, status, created_at, updated_at)
			VALUES (?, 'eng-metrics', 'run-q', ?, 'en', 'hash', ?, ?, ?)`,
			rr.id, rr.profile, rr.status, ts(now), ts(now))
	}
	execMetricsSQL(t, st, `INSERT INTO report_exports (id, report_run_id, format, artifact_id, sha256, size_bytes, created_at) VALUES ('ex-1','rr-1','zip','a','',100,?)`, ts(now))
	execMetricsSQL(t, st, `INSERT INTO report_exports (id, report_run_id, format, artifact_id, sha256, size_bytes, created_at) VALUES ('ex-2','rr-2','zip','a','',50,?)`, ts(now))
	execMetricsSQL(t, st, `INSERT INTO report_exports (id, report_run_id, format, artifact_id, sha256, size_bytes, created_at) VALUES ('ex-3','rr-1','md','a','',25,?)`, ts(now))
	execMetricsSQL(t, st, `INSERT INTO findings (id, engagement_id, run_id, node_id, title, severity, created_at, updated_at) VALUES ('find-u4','eng-metrics','run-q','n','Finding','high',?,?)`, ts(now), ts(now))
	execMetricsSQL(t, st, `INSERT INTO pocs (id, finding_id, title, language, created_at, updated_at) VALUES ('poc-u4','find-u4','PoC','python',?,?)`, ts(now), ts(now))
	execMetricsSQL(t, st, `INSERT INTO pocs (id, finding_id, title, language, created_at, updated_at) VALUES ('poc-u4-2','find-u4','PoC 2','python',?,?)`, ts(now), ts(now))
	execMetricsSQL(t, st, `INSERT INTO poc_packages (id, finding_id, poc_id, status, created_at, updated_at) VALUES ('pkg-1','find-u4','poc-u4','draft',?,?)`, ts(now), ts(now))
	execMetricsSQL(t, st, `INSERT INTO poc_packages (id, finding_id, poc_id, status, created_at, updated_at) VALUES ('pkg-2','find-u4','poc-u4','packaged',?,?)`, ts(now), ts(now))
	execMetricsSQL(t, st, `INSERT INTO poc_packages (id, finding_id, poc_id, status, created_at, updated_at) VALUES ('pkg-3','find-u4','poc-u4-2','verified',?,?)`, ts(now), ts(now))

	// U5 research phase tables.
	for i, status := range []string{"uploaded", "indexed", "build_failed"} {
		id := []string{"sa-1", "sa-2", "sa-3"}[i]
		execMetricsSQL(t, st, `INSERT INTO source_assets (id, engagement_id, kind, status, created_at, updated_at) VALUES (?, 'eng-metrics', 'archive', ?, ?, ?)`,
			id, status, ts(now), ts(now))
	}
	for i, status := range []string{"new", "converted_finding"} {
		id := []string{"sf-1", "sf-2"}[i]
		execMetricsSQL(t, st, `INSERT INTO source_findings (id, source_asset_id, status, created_at, updated_at) VALUES (?, 'sa-1', ?, ?, ?)`,
			id, status, ts(now), ts(now))
	}
	for i, status := range []string{"queued", "completed"} {
		id := []string{"fz-1", "fz-2"}[i]
		execMetricsSQL(t, st, `INSERT INTO fuzz_campaigns (id, engagement_id, engine, status, created_at, updated_at) VALUES (?, 'eng-metrics', 'go_fuzz', ?, ?, ?)`,
			id, status, ts(now), ts(now))
	}
	for i, status := range []string{"new", "triaged"} {
		id := []string{"fc-1", "fc-2"}[i]
		execMetricsSQL(t, st, `INSERT INTO fuzz_crashes (id, campaign_id, engagement_id, stack_hash, status, created_at, updated_at) VALUES (?, 'fz-1', 'eng-metrics', ?, ?, ?, ?)`,
			id, "stack-"+id, status, ts(now), ts(now))
	}
	execMetricsSQL(t, st, `INSERT INTO oast_sessions (id, engagement_id, status, created_at, updated_at) VALUES ('oast-1','eng-metrics','running',?,?)`, ts(now), ts(now))
	execMetricsSQL(t, st, `INSERT INTO oast_sessions (id, engagement_id, status, created_at, updated_at) VALUES ('oast-2','eng-metrics','stopped',?,?)`, ts(now), ts(now))
	execMetricsSQL(t, st, `INSERT INTO oast_interactions (id, session_id, correlation_id, raw_sha256, created_at) VALUES ('oi-1','oast-1','c1','h1',?)`, ts(now))
	execMetricsSQL(t, st, `INSERT INTO oast_interactions (id, session_id, correlation_id, raw_sha256, created_at) VALUES ('oi-2','oast-1','c2','h2',?)`, ts(now))
	execMetricsSQL(t, st, `INSERT INTO experiments (id, run_id, node_id, status, created_at, updated_at) VALUES ('exp-1','run-q','n1','pending',?,?)`, ts(now), ts(now))
	execMetricsSQL(t, st, `INSERT INTO experiments (id, run_id, node_id, status, created_at, updated_at) VALUES ('exp-2','run-q','n1','completed',?,?)`, ts(now), ts(now))

	// U7 capture tables.
	execMetricsSQL(t, st, `INSERT INTO trajectories (id, engagement_id, created_at, updated_at) VALUES ('traj-1','eng-metrics',?,?)`, ts(now), ts(now))
	execMetricsSQL(t, st, `INSERT INTO trajectories (id, engagement_id, created_at, updated_at) VALUES ('traj-2','eng-metrics',?,?)`, ts(now), ts(now))
	for i, traj := range []string{"traj-1", "traj-1", "traj-2"} {
		execMetricsSQL(t, st, `INSERT INTO trajectory_steps (id, trajectory_id, seq, kind, created_at) VALUES (?, ?, ?, 'assistant', ?)`,
			[]string{"step-1", "step-2", "step-3"}[i], traj, i, ts(now))
	}
	llmRows := []struct {
		id, kind, usage string
	}{
		{"llm-1", "chat", `{"input_tokens":10,"output_tokens":5,"cache_read_tokens":2,"cache_write_tokens":1,"reasoning_tokens":3,"total_tokens":21}`},
		{"llm-2", "chat", `{"input_tokens":20,"output_tokens":10,"cache_read_tokens":0,"cache_write_tokens":0,"reasoning_tokens":0,"total_tokens":30}`},
		{"llm-3", "probe", `{"input_tokens":1,"output_tokens":1,"cache_read_tokens":0,"cache_write_tokens":0,"reasoning_tokens":0,"total_tokens":2}`},
	}
	for _, c := range llmRows {
		execMetricsSQL(t, st, `INSERT INTO llm_calls (id, engagement_id, trajectory_id, usage_json, kind, created_at) VALUES (?, 'eng-metrics', 'traj-1', ?, ?, ?)`,
			c.id, c.usage, c.kind, ts(now))
	}
	knowledge := []struct {
		id, kind, trust string
	}{
		{"ki-1", "kb_cve", "untrusted"},
		{"ki-2", "writeup", "derived"},
		{"ki-3", "kb_cve", "verified"},
	}
	for _, k := range knowledge {
		execMetricsSQL(t, st, `INSERT INTO knowledge_items (id, kind, title, trust, created_at, updated_at) VALUES (?, ?, 'item', ?, ?, ?)`,
			k.id, k.kind, k.trust, ts(now), ts(now))
	}
	execMetricsSQL(t, st, `INSERT INTO artifacts (id, path, size, created_at) VALUES ('art-man-1','artifacts/1',123,?)`, ts(now))
	execMetricsSQL(t, st, `INSERT INTO artifacts (id, path, size, created_at) VALUES ('art-man-2','artifacts/2',77,?)`, ts(now))
	execMetricsSQL(t, st, `INSERT INTO dataset_exports (id, name, kind, manifest_artifact_id, row_count, hash, created_at) VALUES ('ds-1','Dataset 1','sft','art-man-1',10,'h1',?)`, ts(now))
	execMetricsSQL(t, st, `INSERT INTO dataset_exports (id, name, kind, manifest_artifact_id, row_count, hash, created_at) VALUES ('ds-2','Dataset 2','rl','art-man-2',20,'h2',?)`, ts(now))

	// U8 notifications and chains.
	execMetricsSQL(t, st, `INSERT INTO notification_channels (id, name, bot_token_encrypted, enabled, created_at, updated_at) VALUES ('ch-1','Ops',X'0102',1,?,?)`, ts(now), ts(now))
	execMetricsSQL(t, st, `INSERT INTO notification_channels (id, name, bot_token_encrypted, enabled, created_at, updated_at) VALUES ('ch-2','Ops 2',X'0304',1,?,?)`, ts(now), ts(now))
	execMetricsSQL(t, st, `INSERT INTO notification_channels (id, name, bot_token_encrypted, enabled, created_at, updated_at) VALUES ('ch-3','Disabled',X'0506',0,?,?)`, ts(now), ts(now))
	deliveries := []struct {
		id, status string
	}{
		{"del-1", "queued"},
		{"del-2", "queued"},
		{"del-3", "retrying"},
		{"del-4", "sent"},
		{"del-5", "failed"},
	}
	for _, d := range deliveries {
		execMetricsSQL(t, st, `INSERT INTO notification_deliveries (id, channel_id, dedupe_key, status, created_at, updated_at) VALUES (?, 'ch-1', ?, ?, ?, ?)`,
			d.id, "dedupe-"+d.id, d.status, ts(now), ts(now))
	}
	chains := []struct {
		id, status, severity string
	}{
		{"chain-1", "candidate", "low"},
		{"chain-2", "candidate", "high"},
		{"chain-3", "verified", "critical"},
		{"chain-4", "rejected", "medium"},
	}
	for _, c := range chains {
		execMetricsSQL(t, st, `INSERT INTO finding_chains (id, engagement_id, run_id, title, status, chain_severity, created_at, updated_at)
			VALUES (?, 'eng-metrics', 'run-q', 'Chain', ?, ?, ?, ?)`,
			c.id, c.status, c.severity, ts(now), ts(now))
	}

	// M6 L3 audit cursors (engagement IDs are never emitted).
	execMetricsSQL(t, st, `INSERT INTO rtnet_audit_cursors (engagement_id, last_seq, updated_at) VALUES ('eng-metrics', 7, ?)`, ts(now))
	execMetricsSQL(t, st, `INSERT INTO rtnet_audit_cursors (engagement_id, last_seq, updated_at) VALUES ('eng-metrics-2', 12, ?)`, ts(now))

	// M7 cloud accounts/credentials + lab services/actions.
	execMetricsSQL(t, st, `INSERT INTO cloud_accounts (id, engagement_id, provider, account_id, display_name, enabled, created_at, updated_at)
		VALUES ('acct-1','eng-metrics','aws','111111111111','Cloud Sentinel Account',1,?,?)`, ts(now), ts(now))
	execMetricsSQL(t, st, `INSERT INTO cloud_accounts (id, engagement_id, provider, account_id, display_name, enabled, created_at, updated_at)
		VALUES ('acct-2','eng-metrics','gcp','222222222222','Cloud Sentinel Account 2',1,?,?)`, ts(now), ts(now))
	creds := []struct {
		id, acct, provider, status string
	}{
		{"cc-1", "acct-1", "aws", "active"},
		{"cc-2", "acct-1", "aws", "active"},
		{"cc-3", "acct-2", "gcp", "revoked"},
	}
	for _, c := range creds {
		execMetricsSQL(t, st, `INSERT INTO cloud_credentials (id, engagement_id, cloud_account_id, provider, credential_type, secret_encrypted, status, created_at, updated_at)
			VALUES (?, 'eng-metrics', ?, ?, 'access_key', X'DEADBEEF', ?, ?, ?)`,
			c.id, c.acct, c.provider, c.status, ts(now), ts(now))
	}
	labServices := []struct {
		id, status string
	}{
		{"ls-1", "running"},
		{"ls-2", "creating"},
		{"ls-3", "cleaned"},
		{"ls-4", "failed"},
	}
	for _, s := range labServices {
		execMetricsSQL(t, st, `INSERT INTO lab_services (id, engagement_id, service_name, image_ref, status, created_at, updated_at)
			VALUES (?, 'eng-metrics', 'sliver', 'pwnix-lab-sliver:local', ?, ?, ?)`,
			s.id, s.status, ts(now), ts(now))
	}
	labActions := []struct {
		id, status string
	}{
		{"la-1", "pending"},
		{"la-2", "done"},
		{"la-3", "failed"},
		{"la-4", "denied"},
	}
	for i, a := range labActions {
		execMetricsSQL(t, st, `INSERT INTO lab_service_actions (id, service_id, engagement_id, action, status, created_at)
			VALUES (?, ?, 'eng-metrics', 'action', ?, ?)`,
			a.id, []string{"ls-1", "ls-1", "ls-2", "ls-3"}[i], a.status, ts(now))
	}

	require.NoError(t, st.VerifyEventChain(ctx))
	return len(events)
}

func TestOperationalCountsSeededAcrossAllPhases(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	expectedEvents := seedMetricsAllPhases(t, st, now)

	counts, err := st.OperationalCounts(ctx, now)
	require.NoError(t, err)

	// Runs.
	require.EqualValues(t, 5, counts.Runs.Total)
	require.Equal(t, map[string]int64{
		"queued": 1, "running": 1, "paused": 1, "stopping": 1, "done": 1,
	}, counts.Runs.ByStatus)
	require.EqualValues(t, 4, counts.Runs.Active)
	require.EqualValues(t, 3, counts.Runs.CreatedSince24h)

	// Jobs/workers/leases.
	require.EqualValues(t, 7, counts.Jobs.Total)
	require.Equal(t, map[string]int64{"queued": 2, "leased": 3, "done": 1, "failed": 1}, counts.Jobs.ByStatus)
	require.EqualValues(t, 2, counts.Jobs.Queued)
	require.EqualValues(t, 3, counts.Jobs.Leased)
	require.Equal(t, formatTime(now.Add(-30*time.Minute)), counts.Jobs.OldestQueuedAt)
	require.EqualValues(t, 1, counts.Jobs.ExpiredLeases)
	require.EqualValues(t, 1, counts.Jobs.ActiveLeaseOwners)

	// Approvals.
	require.EqualValues(t, 6, counts.Approvals.Total)
	require.Equal(t, map[string]int64{"pending": 4, "approved": 1, "denied": 1}, counts.Approvals.ByStatus)
	require.EqualValues(t, 4, counts.Approvals.Pending)
	require.EqualValues(t, 1, counts.Approvals.ExpiredPending)
	require.EqualValues(t, 1, counts.Approvals.ExpiringSoon)

	// Usage windows (no cost field exists).
	require.EqualValues(t, 30, counts.Usage.Today.InputTokens)
	require.EqualValues(t, 15, counts.Usage.Today.OutputTokens)
	require.EqualValues(t, 2, counts.Usage.Today.CacheReadTokens)
	require.EqualValues(t, 1, counts.Usage.Today.CacheWriteTokens)
	require.EqualValues(t, 3, counts.Usage.Today.ReasoningTokens)
	require.EqualValues(t, 51, counts.Usage.Today.TotalTokens)
	require.EqualValues(t, 2, counts.Usage.Today.Requests)
	require.EqualValues(t, 1, counts.Usage.Today.EstimatedRequests)
	require.EqualValues(t, 60, counts.Usage.Last7Days.InputTokens)
	require.EqualValues(t, 30, counts.Usage.Last7Days.OutputTokens)
	require.EqualValues(t, 96, counts.Usage.Last7Days.TotalTokens)
	require.EqualValues(t, 3, counts.Usage.Last7Days.Requests)
	require.EqualValues(t, 2, counts.Usage.Last7Days.EstimatedRequests)
	require.EqualValues(t, 150, counts.Usage.AllTime.InputTokens)
	require.EqualValues(t, 75, counts.Usage.AllTime.OutputTokens)
	require.EqualValues(t, 231, counts.Usage.AllTime.TotalTokens)
	require.EqualValues(t, 5, counts.Usage.AllTime.Requests)
	require.EqualValues(t, 2, counts.Usage.AllTime.EstimatedRequests)
	rawUsage, err := json.Marshal(counts.Usage)
	require.NoError(t, err)
	require.NotContains(t, string(rawUsage), "cost")

	// KB + curator + patches.
	require.EqualValues(t, 2, counts.KB.Total)
	require.EqualValues(t, 1, counts.KB.Ready)
	require.EqualValues(t, 1, counts.KB.Pending)
	require.EqualValues(t, 1, counts.KB.PendingNoPOC)
	require.EqualValues(t, 1, counts.KB.KEV)
	require.EqualValues(t, 1, counts.KB.HasPOC)
	require.EqualValues(t, 1, counts.KB.HasWriteup)
	require.EqualValues(t, 1, counts.KB.Products)
	require.EqualValues(t, 1, counts.KB.Sources)
	require.EqualValues(t, 1, counts.KB.Writeups)
	require.EqualValues(t, 1, counts.KB.POCs)
	require.Equal(t, formatTime(now.Add(-1*time.Hour)), counts.KB.LastUpdated)
	require.Equal(t, formatTime(now.Add(-3*time.Hour)), counts.KB.LastCheckedAt)
	require.True(t, counts.Curator.Enabled)
	require.True(t, counts.Curator.Paused)
	require.Equal(t, "completed", counts.Curator.LatestRunStatus)
	require.Equal(t, formatTime(now.Add(-5*time.Minute)), counts.Curator.LastRunAt)
	require.EqualValues(t, 2, counts.Research.KBPatchCount)

	// Events + fixed security counter mapping.
	require.EqualValues(t, expectedEvents, counts.Events.Total)
	require.EqualValues(t, expectedEvents, counts.Events.LastSeq)
	require.EqualValues(t, 5, counts.Security["tool_denials"])
	require.EqualValues(t, 2, counts.Security["rate_limited"])
	require.EqualValues(t, 2, counts.Security["cap_reached"])
	require.EqualValues(t, 3, counts.Security["network_denied"])
	require.EqualValues(t, 2, counts.Security["cleanup_failed"])
	require.EqualValues(t, 1, counts.Security["report_events"])
	require.EqualValues(t, 3, counts.Security["research_events"])
	require.EqualValues(t, 1, counts.Security["capture_events"])
	require.EqualValues(t, 1, counts.Security["notification_events"])
	require.EqualValues(t, 2, counts.Security["l3_events"])
	require.EqualValues(t, 1, counts.Security["cloud_events"])
	require.EqualValues(t, 1, counts.Security["lab_events"])
	require.NotContains(t, counts.Security, "totally_unknown_event_kind")
	require.Zero(t, counts.Security["totally_unknown_event_kind"])

	// U4 reports/PoC.
	require.EqualValues(t, 3, counts.Reports.Runs.Total)
	require.Equal(t, map[string]int64{"rendered": 2, "failed": 1}, counts.Reports.Runs.ByStatus)
	require.Equal(t, map[string]int64{"bug_bounty": 2, "apt_attack": 1}, counts.Reports.Runs.ByProfile)
	require.EqualValues(t, 3, counts.Reports.Exports.Total)
	require.EqualValues(t, 175, counts.Reports.Exports.SizeBytes)
	require.Equal(t, ReportExportFormatCounts{Count: 2, SizeBytes: 150}, counts.Reports.Exports.ByFormat["zip"])
	require.Equal(t, ReportExportFormatCounts{Count: 1, SizeBytes: 25}, counts.Reports.Exports.ByFormat["md"])
	require.EqualValues(t, 3, counts.Reports.POC.Total)
	require.Equal(t, map[string]int64{"draft": 1, "packaged": 1, "verified": 1}, counts.Reports.POC.ByStatus)

	// U5 research/fuzz/OAST/benchmark.
	require.EqualValues(t, 3, counts.Research.Sources.Total)
	require.Equal(t, map[string]int64{"uploaded": 1, "indexed": 1, "build_failed": 1}, counts.Research.Sources.ByStatus)
	require.EqualValues(t, 2, counts.Research.Findings.Total)
	require.Equal(t, map[string]int64{"new": 1, "converted_finding": 1}, counts.Research.Findings.ByStatus)
	require.EqualValues(t, 2, counts.Research.Fuzz.Total)
	require.Equal(t, map[string]int64{"queued": 1, "completed": 1}, counts.Research.Fuzz.ByStatus)
	require.EqualValues(t, 2, counts.Research.Crashes.Total)
	require.Equal(t, map[string]int64{"new": 1, "triaged": 1}, counts.Research.Crashes.ByStatus)
	require.EqualValues(t, 2, counts.Research.OAST.Sessions)
	require.EqualValues(t, 2, counts.Research.OAST.Interactions)
	require.EqualValues(t, 2, counts.Research.Benchmark.Experiments.Total)
	require.Equal(t, map[string]int64{"pending": 1, "completed": 1}, counts.Research.Benchmark.Experiments.ByStatus)
	require.EqualValues(t, 2, counts.Research.Benchmark.Runs)
	require.Equal(t, map[string]int64{"passed": 1, "skipped": 1}, counts.Research.Benchmark.ByStatus)
	bm := counts.Research.Benchmark.Metrics
	require.EqualValues(t, 4, bm.Candidates)
	require.EqualValues(t, 2, bm.TruePositives)
	require.EqualValues(t, 1, bm.FalsePositives)
	require.InDelta(t, 0.5, bm.AvgPrecision, 1e-9)
	require.InDelta(t, 0.5, bm.AvgRecall, 1e-9)
	require.InDelta(t, 0.2, bm.AvgFalsePositiveRate, 1e-9)
	require.InDelta(t, 50, bm.AvgPOCReproduciblePct, 1e-9)
	require.EqualValues(t, 100, bm.TokensUsed)
	require.EqualValues(t, 50, bm.CPUMS)
	require.EqualValues(t, 1, bm.Verified)
	require.EqualValues(t, 1, bm.VariantHit)
	require.EqualValues(t, 1, bm.RootCausePresent)
	require.EqualValues(t, 1, bm.FixSuggested)
	require.EqualValues(t, 1, bm.WriteupCreated)
	require.EqualValues(t, 0, bm.CVECandidateCreated)

	// U7 capture.
	require.EqualValues(t, 3, counts.Capture.LLMCalls.Total)
	require.EqualValues(t, 31, counts.Capture.LLMCalls.InputTokens)
	require.EqualValues(t, 16, counts.Capture.LLMCalls.OutputTokens)
	require.EqualValues(t, 2, counts.Capture.LLMCalls.CacheReadTokens)
	require.EqualValues(t, 1, counts.Capture.LLMCalls.CacheWriteTokens)
	require.EqualValues(t, 3, counts.Capture.LLMCalls.ReasoningTokens)
	require.EqualValues(t, 53, counts.Capture.LLMCalls.TotalTokens)
	require.EqualValues(t, 2, counts.Capture.LLMCalls.ByKind["chat"].Count)
	require.EqualValues(t, 51, counts.Capture.LLMCalls.ByKind["chat"].TotalTokens)
	require.EqualValues(t, 1, counts.Capture.LLMCalls.ByKind["probe"].Count)
	require.EqualValues(t, 2, counts.Capture.LLMCalls.ByKind["probe"].TotalTokens)
	require.EqualValues(t, 2, counts.Capture.Trajectories)
	require.EqualValues(t, 3, counts.Capture.Steps)
	require.EqualValues(t, 3, counts.Capture.Knowledge.Total)
	require.Equal(t, map[string]int64{"kb_cve": 2, "writeup": 1}, counts.Capture.Knowledge.ByKind)
	require.Equal(t, map[string]int64{"untrusted": 1, "derived": 1, "verified": 1}, counts.Capture.Knowledge.ByTrust)
	require.EqualValues(t, 2, counts.Capture.DatasetExports.Count)
	require.EqualValues(t, 200, counts.Capture.DatasetExports.Bytes)

	// U8 notifications/chains.
	require.EqualValues(t, 3, counts.Notifications.Channels.Total)
	require.EqualValues(t, 2, counts.Notifications.Channels.Enabled)
	require.EqualValues(t, 5, counts.Notifications.Deliveries.Total)
	require.Equal(t, map[string]int64{"queued": 2, "retrying": 1, "sent": 1, "failed": 1}, counts.Notifications.Deliveries.ByStatus)
	require.EqualValues(t, 4, counts.Notifications.Chains.Total)
	require.Equal(t, map[string]int64{"candidate": 2, "verified": 1, "rejected": 1}, counts.Notifications.Chains.ByStatus)
	require.Equal(t, map[string]int64{"low": 1, "high": 1, "critical": 1, "medium": 1}, counts.Notifications.Chains.BySeverity)

	// M6 L3.
	require.EqualValues(t, 2, counts.L3.Cursors)
	require.EqualValues(t, 12, counts.L3.MaxLastSeq)
	require.EqualValues(t, 2, counts.L3.Counters["l3_events"])
	require.EqualValues(t, 1, counts.L3.Counters["l3_audit_read_failed"])
	require.EqualValues(t, 1, counts.L3.Counters["l3_policy_denied"])
	require.EqualValues(t, 0, counts.L3.Counters["network_flow"])

	// M7 cloud/lab.
	require.EqualValues(t, 2, counts.CloudLab.Accounts)
	require.EqualValues(t, 3, counts.CloudLab.Credentials.Total)
	require.Equal(t, map[string]int64{"active": 2, "revoked": 1}, counts.CloudLab.Credentials.ByStatus)
	require.EqualValues(t, 4, counts.CloudLab.LabServices.Total)
	require.EqualValues(t, 2, counts.CloudLab.LabServices.Active)
	require.EqualValues(t, 1, counts.CloudLab.LabServices.Cleaned)
	require.Equal(t, map[string]int64{"running": 1, "creating": 1, "cleaned": 1, "failed": 1}, counts.CloudLab.LabServices.ByStatus)
	require.EqualValues(t, 4, counts.CloudLab.LabActions.Total)
	require.Equal(t, map[string]int64{"pending": 1, "done": 1, "failed": 1, "denied": 1}, counts.CloudLab.LabActions.ByStatus)

	// No forbidden IDs/names/secrets in the serialized counts.
	raw, err := json.Marshal(counts)
	require.NoError(t, err)
	for _, sentinel := range []string{
		"worker-sentinel-a", "worker-sentinel-b", "Cloud Sentinel Account",
		"eng-metrics", "run-q", "ch-1", "acct-1",
	} {
		require.NotContains(t, string(raw), sentinel)
	}
}

func TestOperationalCountsEmptyStoreZerosAndMaps(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	counts, err := st.OperationalCounts(ctx, now)
	require.NoError(t, err)

	require.Zero(t, counts.Runs.Total)
	require.NotNil(t, counts.Runs.ByStatus)
	require.Empty(t, counts.Runs.ByStatus)
	require.Zero(t, counts.Jobs.Total)
	require.NotNil(t, counts.Jobs.ByStatus)
	require.Empty(t, counts.Jobs.OldestQueuedAt)
	require.Zero(t, counts.Approvals.Total)
	require.NotNil(t, counts.Approvals.ByStatus)
	require.Zero(t, counts.Usage.Today.TotalTokens)
	require.Zero(t, counts.Usage.Last7Days.TotalTokens)
	require.Zero(t, counts.Usage.AllTime.TotalTokens)
	require.Zero(t, counts.KB.Total)
	require.Empty(t, counts.KB.LastUpdated)
	require.False(t, counts.Curator.Enabled)
	require.Empty(t, counts.Curator.LatestRunStatus)
	require.Empty(t, counts.Curator.LastRunAt)
	require.Zero(t, counts.Events.Total)
	require.Zero(t, counts.Events.LastSeq)
	require.NotNil(t, counts.Security)
	for _, key := range []string{"tool_denials", "rate_limited", "cap_reached", "network_denied", "cleanup_failed", "report_events", "research_events", "capture_events", "notification_events", "l3_events", "cloud_events", "lab_events"} {
		require.Contains(t, counts.Security, key)
		require.Zero(t, counts.Security[key], key)
	}
	require.Zero(t, counts.Reports.Runs.Total)
	require.NotNil(t, counts.Reports.Runs.ByStatus)
	require.NotNil(t, counts.Reports.Runs.ByProfile)
	require.Zero(t, counts.Reports.Exports.Total)
	require.NotNil(t, counts.Reports.Exports.ByFormat)
	require.Zero(t, counts.Reports.POC.Total)
	require.NotNil(t, counts.Reports.POC.ByStatus)
	require.Zero(t, counts.Research.Sources.Total)
	require.NotNil(t, counts.Research.Sources.ByStatus)
	require.Zero(t, counts.Research.Benchmark.Runs)
	require.NotNil(t, counts.Research.Benchmark.ByStatus)
	require.Zero(t, counts.Capture.LLMCalls.Total)
	require.NotNil(t, counts.Capture.LLMCalls.ByKind)
	require.Zero(t, counts.Capture.Knowledge.Total)
	require.NotNil(t, counts.Capture.Knowledge.ByKind)
	require.NotNil(t, counts.Capture.Knowledge.ByTrust)
	require.Zero(t, counts.Capture.DatasetExports.Count)
	require.Zero(t, counts.Notifications.Channels.Total)
	require.NotNil(t, counts.Notifications.Deliveries.ByStatus)
	require.NotNil(t, counts.Notifications.Chains.ByStatus)
	require.NotNil(t, counts.Notifications.Chains.BySeverity)
	require.Zero(t, counts.L3.Cursors)
	require.Zero(t, counts.L3.MaxLastSeq)
	require.NotNil(t, counts.L3.Counters)
	require.Zero(t, counts.CloudLab.Accounts)
	require.NotNil(t, counts.CloudLab.Credentials.ByStatus)
	require.NotNil(t, counts.CloudLab.LabServices.ByStatus)
	require.NotNil(t, counts.CloudLab.LabActions.ByStatus)
}

func TestOperationalCountsMissingPhaseTableFailsClosed(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	for _, table := range []string{"rtnet_audit_cursors", "lab_service_actions", "report_runs", "kb_patches", "finding_chain_steps", "engagements"} {
		t.Run(table, func(t *testing.T) {
			st := newTestStore(t)
			execMetricsSQL(t, st, "DROP TABLE "+table)
			counts, err := st.OperationalCounts(ctx, now)
			require.ErrorIs(t, err, ErrMetricsSchemaMissing)
			require.NotContains(t, err.Error(), table)
			require.Equal(t, OperationalCounts{}, counts, "missing schema must not fabricate zeros")
		})
	}
}
