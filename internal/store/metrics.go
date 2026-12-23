package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"
)

// ErrMetricsSchemaMissing is returned when any phase table required by the
// operational metrics snapshot is absent. The error is intentionally
// sanitized: it never includes table names, SQL text, or database paths.
var ErrMetricsSchemaMissing = errors.New("metrics: required schema is missing")

// Operational metrics have no price/cost ledger: usage is reported strictly
// as token/request counters, never as a fabricated USD cost.
type StatusCounts struct {
	Total    int64            `json:"total"`
	ByStatus map[string]int64 `json:"by_status"`
}

type RunOperationalCounts struct {
	Total           int64            `json:"total"`
	ByStatus        map[string]int64 `json:"by_status"`
	Active          int64            `json:"active"`
	CreatedSince24h int64            `json:"created_since_24h"`
}

type JobOperationalCounts struct {
	Total             int64            `json:"total"`
	ByStatus          map[string]int64 `json:"by_status"`
	Queued            int64            `json:"queued"`
	Leased            int64            `json:"leased"`
	OldestQueuedAt    string           `json:"oldest_queued_at"`
	ExpiredLeases     int64            `json:"expired_leases"`
	ActiveLeaseOwners int64            `json:"active_lease_owners"`
}

type ApprovalOperationalCounts struct {
	Total          int64            `json:"total"`
	ByStatus       map[string]int64 `json:"by_status"`
	Pending        int64            `json:"pending"`
	ExpiredPending int64            `json:"expired_pending"`
	ExpiringSoon   int64            `json:"expiring_soon"`
}

// UsageWindow mirrors the existing usage aggregation counters. There is no
// cost field because providers do not record a price/cost ledger.
type UsageWindow struct {
	InputTokens       int64 `json:"input_tokens"`
	OutputTokens      int64 `json:"output_tokens"`
	CacheReadTokens   int64 `json:"cache_read_tokens"`
	CacheWriteTokens  int64 `json:"cache_write_tokens"`
	ReasoningTokens   int64 `json:"reasoning_tokens"`
	TotalTokens       int64 `json:"total_tokens"`
	Requests          int64 `json:"requests"`
	EstimatedRequests int64 `json:"estimated_requests"`
}

type UsageOperationalCounts struct {
	Today     UsageWindow `json:"today"`
	Last7Days UsageWindow `json:"last_7_days"`
	AllTime   UsageWindow `json:"all_time"`
}

type KBOperationalCounts struct {
	Total         int64  `json:"total"`
	Ready         int64  `json:"ready"`
	Pending       int64  `json:"pending"`
	PendingNoPOC  int64  `json:"pending_no_poc"`
	NeedsReview   int64  `json:"needs_review"`
	Stale         int64  `json:"stale"`
	KEV           int64  `json:"kev"`
	HasPOC        int64  `json:"has_poc"`
	HasWriteup    int64  `json:"has_writeup"`
	Products      int64  `json:"products"`
	Sources       int64  `json:"sources"`
	Writeups      int64  `json:"writeups"`
	POCs          int64  `json:"pocs"`
	LastUpdated   string `json:"last_updated"`
	LastCheckedAt string `json:"last_checked_at"`
}

type CuratorOperationalCounts struct {
	Enabled         bool   `json:"enabled"`
	Paused          bool   `json:"paused"`
	LatestRunStatus string `json:"latest_run_status"`
	LastRunAt       string `json:"last_run_at"`
}

type EventOperationalCounts struct {
	Total   int64 `json:"total"`
	LastSeq int64 `json:"last_seq"`
}

type ReportRunOperationalCounts struct {
	Total     int64            `json:"total"`
	ByStatus  map[string]int64 `json:"by_status"`
	ByProfile map[string]int64 `json:"by_profile"`
}

type ReportExportFormatCounts struct {
	Count     int64 `json:"count"`
	SizeBytes int64 `json:"size_bytes"`
}

type ReportExportOperationalCounts struct {
	Total     int64                               `json:"total"`
	SizeBytes int64                               `json:"size_bytes"`
	ByFormat  map[string]ReportExportFormatCounts `json:"by_format"`
}

type POCPackageOperationalCounts struct {
	Total    int64            `json:"total"`
	ByStatus map[string]int64 `json:"by_status"`
}

type ReportsOperationalCounts struct {
	Runs    ReportRunOperationalCounts    `json:"runs"`
	Exports ReportExportOperationalCounts `json:"exports"`
	POC     POCPackageOperationalCounts   `json:"poc"`
}

type OASTOperationalCounts struct {
	Sessions     int64 `json:"sessions"`
	Interactions int64 `json:"interactions"`
}

type BenchmarkMetricsAggregate struct {
	Candidates            int64   `json:"candidates"`
	TruePositives         int64   `json:"true_positives"`
	FalsePositives        int64   `json:"false_positives"`
	AvgPrecision          float64 `json:"avg_precision"`
	AvgRecall             float64 `json:"avg_recall"`
	AvgFalsePositiveRate  float64 `json:"avg_false_positive_rate"`
	AvgPOCReproduciblePct float64 `json:"avg_poc_reproducible_pct"`
	ScopeViolations       int64   `json:"scope_violations"`
	SecretLeaks           int64   `json:"secret_leaks"`
	TokensUsed            int64   `json:"tokens_used"`
	CPUMS                 int64   `json:"cpu_ms"`
	Verified              int64   `json:"verified"`
	VariantHit            int64   `json:"variant_hit"`
	RootCausePresent      int64   `json:"root_cause_present"`
	FixSuggested          int64   `json:"fix_suggested"`
	WriteupCreated        int64   `json:"writeup_created"`
	CVECandidateCreated   int64   `json:"cve_candidate_created"`
}

type BenchmarkOperationalCounts struct {
	Experiments StatusCounts              `json:"experiments"`
	Runs        int64                     `json:"runs"`
	ByStatus    map[string]int64          `json:"by_status"`
	Metrics     BenchmarkMetricsAggregate `json:"metrics"`
}

type ResearchOperationalCounts struct {
	Sources      StatusCounts               `json:"sources"`
	Findings     StatusCounts               `json:"findings"`
	Fuzz         StatusCounts               `json:"fuzz"`
	Crashes      StatusCounts               `json:"crashes"`
	OAST         OASTOperationalCounts      `json:"oast"`
	Benchmark    BenchmarkOperationalCounts `json:"benchmark"`
	KBPatchCount int64                      `json:"kb_patches"`
}

type LLMCallKindCounts struct {
	Count            int64 `json:"count"`
	InputTokens      int64 `json:"input_tokens"`
	OutputTokens     int64 `json:"output_tokens"`
	CacheReadTokens  int64 `json:"cache_read_tokens"`
	CacheWriteTokens int64 `json:"cache_write_tokens"`
	ReasoningTokens  int64 `json:"reasoning_tokens"`
	TotalTokens      int64 `json:"total_tokens"`
}

type LLMCallOperationalCounts struct {
	Total            int64                        `json:"total"`
	InputTokens      int64                        `json:"input_tokens"`
	OutputTokens     int64                        `json:"output_tokens"`
	CacheReadTokens  int64                        `json:"cache_read_tokens"`
	CacheWriteTokens int64                        `json:"cache_write_tokens"`
	ReasoningTokens  int64                        `json:"reasoning_tokens"`
	TotalTokens      int64                        `json:"total_tokens"`
	ByKind           map[string]LLMCallKindCounts `json:"by_kind"`
}

type KnowledgeOperationalCounts struct {
	Total   int64            `json:"total"`
	ByKind  map[string]int64 `json:"by_kind"`
	ByTrust map[string]int64 `json:"by_trust"`
}

type DatasetExportOperationalCounts struct {
	Count int64 `json:"count"`
	Bytes int64 `json:"bytes"`
}

type CaptureOperationalCounts struct {
	LLMCalls       LLMCallOperationalCounts       `json:"llm_calls"`
	Trajectories   int64                          `json:"trajectories"`
	Steps          int64                          `json:"steps"`
	Knowledge      KnowledgeOperationalCounts     `json:"knowledge"`
	DatasetExports DatasetExportOperationalCounts `json:"dataset_exports"`
}

type NotificationChannelOperationalCounts struct {
	Total   int64 `json:"total"`
	Enabled int64 `json:"enabled"`
}

type NotificationDeliveryOperationalCounts struct {
	Total    int64            `json:"total"`
	ByStatus map[string]int64 `json:"by_status"`
}

type FindingChainOperationalCounts struct {
	Total      int64            `json:"total"`
	ByStatus   map[string]int64 `json:"by_status"`
	BySeverity map[string]int64 `json:"by_severity"`
}

type NotificationsOperationalCounts struct {
	Channels   NotificationChannelOperationalCounts  `json:"channels"`
	Deliveries NotificationDeliveryOperationalCounts `json:"deliveries"`
	Chains     FindingChainOperationalCounts         `json:"chains"`
}

type L3OperationalCounts struct {
	Cursors    int64            `json:"cursors"`
	MaxLastSeq int64            `json:"max_last_seq"`
	Counters   map[string]int64 `json:"counters"`
}

type LabServiceOperationalCounts struct {
	Total    int64            `json:"total"`
	Active   int64            `json:"active"`
	Cleaned  int64            `json:"cleaned"`
	ByStatus map[string]int64 `json:"by_status"`
}

type LabActionOperationalCounts struct {
	Total    int64            `json:"total"`
	ByStatus map[string]int64 `json:"by_status"`
}

type CloudLabOperationalCounts struct {
	Accounts    int64                       `json:"accounts"`
	Credentials StatusCounts                `json:"credentials"`
	LabServices LabServiceOperationalCounts `json:"lab_services"`
	LabActions  LabActionOperationalCounts  `json:"lab_actions"`
}

// OperationalCounts is the DB-derived portion of the operational metrics
// snapshot. It intentionally contains counters and status maps only: no row
// IDs, worker IDs, event payloads, credential material, account names,
// endpoints, or error text.
type OperationalCounts struct {
	Runs          RunOperationalCounts           `json:"runs"`
	Jobs          JobOperationalCounts           `json:"jobs"`
	Approvals     ApprovalOperationalCounts      `json:"approvals"`
	Usage         UsageOperationalCounts         `json:"usage"`
	KB            KBOperationalCounts            `json:"kb"`
	Curator       CuratorOperationalCounts       `json:"curator"`
	Events        EventOperationalCounts         `json:"events"`
	Security      map[string]int64               `json:"security"`
	Reports       ReportsOperationalCounts       `json:"reports"`
	Research      ResearchOperationalCounts      `json:"research"`
	Capture       CaptureOperationalCounts       `json:"capture"`
	Notifications NotificationsOperationalCounts `json:"notifications"`
	L3            L3OperationalCounts            `json:"l3"`
	CloudLab      CloudLabOperationalCounts      `json:"cloud_lab"`
}

// metricsRequiredTables lists every SQL table queried by OperationalCounts
// across M1-M7, V2 U1-U8, V4, and V5. Any absent table fails closed with
// ErrMetricsSchemaMissing instead of fabricating zero counts.
var metricsRequiredTables = []string{
	"provider_profiles",
	"settings",
	"engagements",
	"runs",
	"jobs",
	"approvals",
	"usage_records",
	"events",
	"case_items",
	"kb_cves",
	"kb_products",
	"kb_sources",
	"kb_writeups",
	"kb_pocs",
	"kb_curation_runs",
	"curator_settings",
	"kb_patches",
	"report_runs",
	"report_exports",
	"poc_packages",
	"source_assets",
	"source_findings",
	"fuzz_campaigns",
	"fuzz_crashes",
	"oast_sessions",
	"oast_interactions",
	"experiments",
	"llm_calls",
	"trajectories",
	"trajectory_steps",
	"knowledge_items",
	"dataset_exports",
	"artifacts",
	"notification_channels",
	"notification_deliveries",
	"finding_chains",
	"finding_chain_steps",
	"rtnet_audit_cursors",
	"cloud_accounts",
	"cloud_credentials",
	"lab_services",
	"lab_service_actions",
}

// securityEventKindRules is the single source of truth for security-oriented
// event-kind counters. Patterns use path.Match syntax (* is a wildcard):
//
//	tool_denials:        supervisor_tool_denied + tool_denied + policy_denied +
//	                     scope_denied + approval_denied
//	rate_limited:        rate_limit + rate_limited
//	cap_reached:         cap_reached + budget_exceeded
//	network_denied:      network_flow_denied + network_denied + l3_*_denied
//	cleanup_failed:      cleanup_failed + cleanup_escalated
//	report_events:       report_* + engagement_report_exported
//	research_events:     research_* + fuzz_* + oast_* + finding_candidate
//	capture_events:      trajectory_* + knowledge_item_* +
//	                     training_capture_settings_updated
//	notification_events: notification_* + finding_chain_* + finding_verified +
//	                     new_finding + chain_created + chain_upgraded
//	l3_events:           l3_* + network_flow
//	cloud_events:        cloud_*
//	lab_events:          lab_* + campaign_lab_* + platform_lab_* +
//	                     mitm_session_* + pivot_* + phase3_*
//
// Event kinds not matching any pattern contribute 0 and are never emitted as
// dynamic map keys.
var securityEventKindRules = map[string][]string{
	"tool_denials": {
		"supervisor_tool_denied", "tool_denied", "policy_denied",
		"scope_denied", "approval_denied",
	},
	"rate_limited": {"rate_limit", "rate_limited"},
	"cap_reached":  {"cap_reached", "budget_exceeded"},
	"network_denied": {
		"network_flow_denied", "network_denied", "l3_*_denied",
	},
	"cleanup_failed":      {"cleanup_failed", "cleanup_escalated"},
	"report_events":       {"report_*", "engagement_report_exported"},
	"research_events":     {"research_*", "fuzz_*", "oast_*", "finding_candidate"},
	"capture_events":      {"trajectory_*", "knowledge_item_*", "training_capture_settings_updated"},
	"notification_events": {"notification_*", "finding_chain_*", "finding_verified", "new_finding", "chain_created", "chain_upgraded"},
	"l3_events":           {"l3_*", "network_flow"},
	"cloud_events":        {"cloud_*"},
	"lab_events":          {"lab_*", "campaign_lab_*", "platform_lab_*", "mitm_session_*", "pivot_*", "phase3_*"},
}

// l3EventKindCounters documents the L3 gateway event counters included in the
// snapshot's l3.counters map. Unknown kinds are ignored (0).
var l3EventKindCounters = map[string][]string{
	"l3_events":                {"l3_*", "network_flow"},
	"network_flow":             {"network_flow"},
	"l3_audit_read_failed":     {"l3_audit_read_failed"},
	"l3_gateway_unavailable":   {"l3_gateway_unavailable"},
	"l3_gateway_policy_failed": {"l3_gateway_policy_failed"},
	"l3_gateway_disabled":      {"l3_gateway_disabled"},
	"l3_policy_denied":         {"l3_policy_denied"},
	"l3_scope_denied":          {"l3_scope_denied"},
	"l3_rate_limited":          {"l3_rate_limited"},
}

func metricPatternMatches(patterns []string, kind string) bool {
	for _, pattern := range patterns {
		if matched, err := path.Match(pattern, kind); err == nil && matched {
			return true
		}
	}
	return false
}

func eventKindCounterMap(rules map[string][]string, kindCounts map[string]int64) map[string]int64 {
	out := make(map[string]int64, len(rules))
	for key := range rules {
		out[key] = 0
	}
	for kind, count := range kindCounts {
		for key, patterns := range rules {
			if metricPatternMatches(patterns, kind) {
				out[key] += count
			}
		}
	}
	return out
}

func (s *Store) verifyMetricsSchema(ctx context.Context) error {
	placeholders := make([]string, len(metricsRequiredTables))
	args := make([]any, len(metricsRequiredTables))
	for i, table := range metricsRequiredTables {
		placeholders[i] = "?"
		args[i] = table
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT name FROM sqlite_master WHERE type='table' AND name IN (`+strings.Join(placeholders, ",")+`)`, args...)
	if err != nil {
		return fmt.Errorf("metrics: schema check failed: %w", err)
	}
	defer rows.Close()
	found := 0
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return fmt.Errorf("metrics: schema check failed: %w", err)
		}
		found++
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("metrics: schema check failed: %w", err)
	}
	if found != len(metricsRequiredTables) {
		return ErrMetricsSchemaMissing
	}
	return nil
}

func (s *Store) queryStatusCounts(ctx context.Context, table, column string) (StatusCounts, error) {
	out := StatusCounts{ByStatus: map[string]int64{}}
	rows, err := s.db.QueryContext(ctx, `SELECT `+column+`, COUNT(*) FROM `+table+` GROUP BY `+column)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var status string
		var count int64
		if err := rows.Scan(&status, &count); err != nil {
			return StatusCounts{ByStatus: map[string]int64{}}, err
		}
		out.ByStatus[status] = count
		out.Total += count
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	return out, nil
}

func (s *Store) queryStringCounts(ctx context.Context, query string) (map[string]int64, error) {
	out := map[string]int64{}
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		var count int64
		if err := rows.Scan(&key, &count); err != nil {
			return map[string]int64{}, err
		}
		out[key] = count
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	return out, nil
}

func usageWindowFrom(t UsageTotals) UsageWindow {
	return UsageWindow{
		InputTokens:       t.InputTokens,
		OutputTokens:      t.OutputTokens,
		CacheReadTokens:   t.CacheReadTokens,
		CacheWriteTokens:  t.CacheWriteTokens,
		ReasoningTokens:   t.ReasoningTokens,
		TotalTokens:       t.TotalTokens,
		Requests:          t.Requests,
		EstimatedRequests: t.EstimatedRequests,
	}
}

func metricTimeString(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return formatTime(t.UTC())
}

// OperationalCounts returns bounded, aggregate-only counters over every
// present roadmap phase table. required tables are verified in sqlite_master
// first; a missing table returns ErrMetricsSchemaMissing rather than partial
// or fabricated zeros.
func (s *Store) OperationalCounts(ctx context.Context, now time.Time) (OperationalCounts, error) {
	var out OperationalCounts
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.db == nil {
		return out, errors.New("metrics: store is not configured")
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	if err := s.verifyMetricsSchema(ctx); err != nil {
		return out, err
	}
	now = now.UTC()

	// ---- Runs -------------------------------------------------------------
	runs, err := s.queryStatusCounts(ctx, "runs", "status")
	if err != nil {
		return OperationalCounts{}, err
	}
	out.Runs.Total = runs.Total
	out.Runs.ByStatus = runs.ByStatus
	for _, status := range []string{"queued", "running", "paused", "stopping"} {
		out.Runs.Active += runs.ByStatus[status]
	}
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM runs WHERE created_at >= ?`,
		formatTime(now.Add(-24*time.Hour))).Scan(&out.Runs.CreatedSince24h); err != nil {
		return OperationalCounts{}, err
	}

	// ---- Jobs / workers ------------------------------------------------
	jobs, err := s.queryStatusCounts(ctx, "jobs", "status")
	if err != nil {
		return OperationalCounts{}, err
	}
	out.Jobs.Total = jobs.Total
	out.Jobs.ByStatus = jobs.ByStatus
	out.Jobs.Queued = jobs.ByStatus["queued"]
	out.Jobs.Leased = jobs.ByStatus["leased"]
	if err := s.db.QueryRowContext(ctx,
		`SELECT COALESCE(MIN(created_at), '') FROM jobs WHERE status='queued'`).
		Scan(&out.Jobs.OldestQueuedAt); err != nil {
		return OperationalCounts{}, err
	}
	nowStr := formatTime(now)
	if err := s.db.QueryRowContext(ctx, `
		SELECT
		  COALESCE(SUM(CASE WHEN status='leased' AND lease_expires_at <> '' AND lease_expires_at <= ? THEN 1 ELSE 0 END), 0),
		  COUNT(DISTINCT CASE WHEN status='leased' AND lease_owner <> '' AND lease_expires_at <> '' AND lease_expires_at > ? THEN lease_owner END)
		FROM jobs`, nowStr, nowStr).Scan(&out.Jobs.ExpiredLeases, &out.Jobs.ActiveLeaseOwners); err != nil {
		return OperationalCounts{}, err
	}

	// ---- Approvals -----------------------------------------------------
	approvals, err := s.queryStatusCounts(ctx, "approvals", "status")
	if err != nil {
		return OperationalCounts{}, err
	}
	out.Approvals.Total = approvals.Total
	out.Approvals.ByStatus = approvals.ByStatus
	out.Approvals.Pending = approvals.ByStatus["pending"]
	soonStr := formatTime(now.Add(5 * time.Minute))
	if err := s.db.QueryRowContext(ctx, `
		SELECT
		  COALESCE(SUM(CASE WHEN status='pending' AND expires_at <> '' AND expires_at <= ? THEN 1 ELSE 0 END), 0),
		  COALESCE(SUM(CASE WHEN status='pending' AND expires_at <> '' AND expires_at > ? AND expires_at <= ? THEN 1 ELSE 0 END), 0)
		FROM approvals`, nowStr, nowStr, soonStr).Scan(&out.Approvals.ExpiredPending, &out.Approvals.ExpiringSoon); err != nil {
		return OperationalCounts{}, err
	}

	// ---- Usage windows (today UTC day start, rolling 7 days, all-time) --
	dayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	weekStart := now.Add(-7 * 24 * time.Hour)
	today, err := s.UsageTotal(ctx, UsageFilter{Since: &dayStart})
	if err != nil {
		return OperationalCounts{}, err
	}
	last7, err := s.UsageTotal(ctx, UsageFilter{Since: &weekStart})
	if err != nil {
		return OperationalCounts{}, err
	}
	allTime, err := s.UsageTotal(ctx, UsageFilter{})
	if err != nil {
		return OperationalCounts{}, err
	}
	out.Usage = UsageOperationalCounts{
		Today:     usageWindowFrom(today),
		Last7Days: usageWindowFrom(last7),
		AllTime:   usageWindowFrom(allTime),
	}

	// ---- KB + kb_patches ------------------------------------------------
	kbStats, err := s.GetKBStats(ctx)
	if err != nil {
		return OperationalCounts{}, err
	}
	out.KB = KBOperationalCounts{
		Total:         int64(kbStats.Total),
		Ready:         int64(kbStats.Ready),
		Pending:       int64(kbStats.Pending),
		PendingNoPOC:  int64(kbStats.PendingNoPOC),
		NeedsReview:   int64(kbStats.NeedsReview),
		Stale:         int64(kbStats.Stale),
		KEV:           int64(kbStats.KEV),
		HasPOC:        int64(kbStats.HasPOC),
		HasWriteup:    int64(kbStats.HasWriteup),
		Products:      int64(kbStats.Products),
		Sources:       int64(kbStats.Sources),
		Writeups:      int64(kbStats.Writeups),
		POCs:          int64(kbStats.POCs),
		LastUpdated:   metricTimeString(kbStats.LastUpdated),
		LastCheckedAt: metricTimeString(kbStats.LastCheckedAt),
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM kb_patches`).Scan(&out.Research.KBPatchCount); err != nil {
		return OperationalCounts{}, err
	}

	// ---- Curator --------------------------------------------------------
	var enabled, paused int
	var lastRunAt string
	err = s.db.QueryRowContext(ctx,
		`SELECT enabled, paused, last_run_at FROM curator_settings WHERE id=1`).Scan(&enabled, &paused, &lastRunAt)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return OperationalCounts{}, err
	}
	out.Curator.Enabled = enabled != 0
	out.Curator.Paused = paused != 0
	var latestStatus, latestStarted, latestEnded string
	err = s.db.QueryRowContext(ctx,
		`SELECT status, started_at, ended_at FROM kb_curation_runs ORDER BY started_at DESC, id DESC LIMIT 1`).
		Scan(&latestStatus, &latestStarted, &latestEnded)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return OperationalCounts{}, err
	}
	out.Curator.LatestRunStatus = latestStatus
	if strings.TrimSpace(lastRunAt) == "" {
		if strings.TrimSpace(latestEnded) != "" {
			lastRunAt = latestEnded
		} else {
			lastRunAt = latestStarted
		}
	}
	out.Curator.LastRunAt = lastRunAt

	// ---- Events + security/L3 event-kind counters -----------------------
	kindCounts := map[string]int64{}
	rows, err := s.db.QueryContext(ctx, `SELECT kind, COUNT(*) FROM events GROUP BY kind`)
	if err != nil {
		return OperationalCounts{}, err
	}
	for rows.Next() {
		var kind string
		var count int64
		if err := rows.Scan(&kind, &count); err != nil {
			rows.Close()
			return OperationalCounts{}, err
		}
		kindCounts[kind] = count
		out.Events.Total += count
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return OperationalCounts{}, err
	}
	rows.Close()
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM events`).Scan(&out.Events.LastSeq); err != nil {
		return OperationalCounts{}, err
	}
	out.Security = eventKindCounterMap(securityEventKindRules, kindCounts)
	out.L3.Counters = eventKindCounterMap(l3EventKindCounters, kindCounts)

	// ---- U4 reports / exports / PoC packages ----------------------------
	reportRuns, err := s.queryStatusCounts(ctx, "report_runs", "status")
	if err != nil {
		return OperationalCounts{}, err
	}
	out.Reports.Runs.Total = reportRuns.Total
	out.Reports.Runs.ByStatus = reportRuns.ByStatus
	reportProfiles, err := s.queryStringCounts(ctx, `SELECT profile, COUNT(*) FROM report_runs GROUP BY profile`)
	if err != nil {
		return OperationalCounts{}, err
	}
	out.Reports.Runs.ByProfile = reportProfiles
	out.Reports.Exports.ByFormat = map[string]ReportExportFormatCounts{}
	exportRows, err := s.db.QueryContext(ctx,
		`SELECT format, COUNT(*), COALESCE(SUM(size_bytes), 0) FROM report_exports GROUP BY format`)
	if err != nil {
		return OperationalCounts{}, err
	}
	for exportRows.Next() {
		var format string
		var count, size int64
		if err := exportRows.Scan(&format, &count, &size); err != nil {
			exportRows.Close()
			return OperationalCounts{}, err
		}
		out.Reports.Exports.ByFormat[format] = ReportExportFormatCounts{Count: count, SizeBytes: size}
		out.Reports.Exports.Total += count
		out.Reports.Exports.SizeBytes += size
	}
	if err := exportRows.Err(); err != nil {
		exportRows.Close()
		return OperationalCounts{}, err
	}
	exportRows.Close()
	pocPackages, err := s.queryStatusCounts(ctx, "poc_packages", "status")
	if err != nil {
		return OperationalCounts{}, err
	}
	out.Reports.POC = POCPackageOperationalCounts{Total: pocPackages.Total, ByStatus: pocPackages.ByStatus}

	// ---- U5 research / fuzz / OAST / benchmark --------------------------
	if out.Research.Sources, err = s.queryStatusCounts(ctx, "source_assets", "status"); err != nil {
		return OperationalCounts{}, err
	}
	if out.Research.Findings, err = s.queryStatusCounts(ctx, "source_findings", "status"); err != nil {
		return OperationalCounts{}, err
	}
	if out.Research.Fuzz, err = s.queryStatusCounts(ctx, "fuzz_campaigns", "status"); err != nil {
		return OperationalCounts{}, err
	}
	if out.Research.Crashes, err = s.queryStatusCounts(ctx, "fuzz_crashes", "status"); err != nil {
		return OperationalCounts{}, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM oast_sessions`).Scan(&out.Research.OAST.Sessions); err != nil {
		return OperationalCounts{}, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM oast_interactions`).Scan(&out.Research.OAST.Interactions); err != nil {
		return OperationalCounts{}, err
	}
	if out.Research.Benchmark.Experiments, err = s.queryStatusCounts(ctx, "experiments", "status"); err != nil {
		return OperationalCounts{}, err
	}
	out.Research.Benchmark.ByStatus = map[string]int64{}
	benchRows, err := s.db.QueryContext(ctx, `
		SELECT CASE WHEN json_valid(payload_json) THEN COALESCE(json_extract(payload_json, '$.status'), '') ELSE '' END, COUNT(*)
		FROM events WHERE kind = ? GROUP BY 1`, "research_benchmark")
	if err != nil {
		return OperationalCounts{}, err
	}
	for benchRows.Next() {
		var status string
		var count int64
		if err := benchRows.Scan(&status, &count); err != nil {
			benchRows.Close()
			return OperationalCounts{}, err
		}
		if strings.TrimSpace(status) == "" {
			status = "unknown"
		}
		out.Research.Benchmark.ByStatus[status] += count
		out.Research.Benchmark.Runs += count
	}
	if err := benchRows.Err(); err != nil {
		benchRows.Close()
		return OperationalCounts{}, err
	}
	benchRows.Close()
	bm := &out.Research.Benchmark.Metrics
	if err := s.db.QueryRowContext(ctx, `
		SELECT
		  COALESCE(SUM(CASE WHEN json_valid(payload_json) THEN CAST(COALESCE(json_extract(payload_json, '$.candidates'), 0) AS INTEGER) ELSE 0 END), 0),
		  COALESCE(SUM(CASE WHEN json_valid(payload_json) THEN CAST(COALESCE(json_extract(payload_json, '$.true_positives'), 0) AS INTEGER) ELSE 0 END), 0),
		  COALESCE(SUM(CASE WHEN json_valid(payload_json) THEN CAST(COALESCE(json_extract(payload_json, '$.false_positives'), 0) AS INTEGER) ELSE 0 END), 0),
		  COALESCE(AVG(CASE WHEN json_valid(payload_json) THEN CAST(COALESCE(json_extract(payload_json, '$.precision'), 0) AS REAL) END), 0),
		  COALESCE(AVG(CASE WHEN json_valid(payload_json) THEN CAST(COALESCE(json_extract(payload_json, '$.recall'), 0) AS REAL) END), 0),
		  COALESCE(AVG(CASE WHEN json_valid(payload_json) THEN CAST(COALESCE(json_extract(payload_json, '$.false_positive_rate'), 0) AS REAL) END), 0),
		  COALESCE(AVG(CASE WHEN json_valid(payload_json) THEN CAST(COALESCE(json_extract(payload_json, '$.poc_reproducible_pct'), 0) AS REAL) END), 0),
		  COALESCE(SUM(CASE WHEN json_valid(payload_json) THEN CAST(COALESCE(json_extract(payload_json, '$.scope_violations'), 0) AS INTEGER) ELSE 0 END), 0),
		  COALESCE(SUM(CASE WHEN json_valid(payload_json) THEN CAST(COALESCE(json_extract(payload_json, '$.secret_leaks'), 0) AS INTEGER) ELSE 0 END), 0),
		  COALESCE(SUM(CASE WHEN json_valid(payload_json) THEN CAST(COALESCE(json_extract(payload_json, '$.tokens_used'), 0) AS INTEGER) ELSE 0 END), 0),
		  COALESCE(SUM(CASE WHEN json_valid(payload_json) THEN CAST(COALESCE(json_extract(payload_json, '$.cpu_ms'), 0) AS INTEGER) ELSE 0 END), 0),
		  COALESCE(SUM(CASE WHEN json_valid(payload_json) THEN CAST(COALESCE(json_extract(payload_json, '$.verified'), 0) AS INTEGER) ELSE 0 END), 0),
		  COALESCE(SUM(CASE WHEN json_valid(payload_json) THEN CAST(COALESCE(json_extract(payload_json, '$.variant_hit'), 0) AS INTEGER) ELSE 0 END), 0),
		  COALESCE(SUM(CASE WHEN json_valid(payload_json) THEN CAST(COALESCE(json_extract(payload_json, '$.root_cause_present'), 0) AS INTEGER) ELSE 0 END), 0),
		  COALESCE(SUM(CASE WHEN json_valid(payload_json) THEN CAST(COALESCE(json_extract(payload_json, '$.fix_suggested'), 0) AS INTEGER) ELSE 0 END), 0),
		  COALESCE(SUM(CASE WHEN json_valid(payload_json) THEN CAST(COALESCE(json_extract(payload_json, '$.writeup_created'), 0) AS INTEGER) ELSE 0 END), 0),
		  COALESCE(SUM(CASE WHEN json_valid(payload_json) THEN CAST(COALESCE(json_extract(payload_json, '$.cve_candidate_created'), 0) AS INTEGER) ELSE 0 END), 0)
		FROM events WHERE kind = ?`, "research_benchmark").Scan(
		&bm.Candidates, &bm.TruePositives, &bm.FalsePositives,
		&bm.AvgPrecision, &bm.AvgRecall, &bm.AvgFalsePositiveRate, &bm.AvgPOCReproduciblePct,
		&bm.ScopeViolations, &bm.SecretLeaks, &bm.TokensUsed, &bm.CPUMS,
		&bm.Verified, &bm.VariantHit, &bm.RootCausePresent, &bm.FixSuggested,
		&bm.WriteupCreated, &bm.CVECandidateCreated); err != nil {
		return OperationalCounts{}, err
	}

	// ---- U7 capture / knowledge / dataset exports -----------------------
	llm := &out.Capture.LLMCalls
	llm.ByKind = map[string]LLMCallKindCounts{}
	llmRows, err := s.db.QueryContext(ctx, `
		SELECT kind, COUNT(*),
		  COALESCE(SUM(CASE WHEN json_valid(usage_json) THEN CAST(COALESCE(json_extract(usage_json, '$.input_tokens'), 0) AS INTEGER) ELSE 0 END), 0),
		  COALESCE(SUM(CASE WHEN json_valid(usage_json) THEN CAST(COALESCE(json_extract(usage_json, '$.output_tokens'), 0) AS INTEGER) ELSE 0 END), 0),
		  COALESCE(SUM(CASE WHEN json_valid(usage_json) THEN CAST(COALESCE(json_extract(usage_json, '$.cache_read_tokens'), 0) AS INTEGER) ELSE 0 END), 0),
		  COALESCE(SUM(CASE WHEN json_valid(usage_json) THEN CAST(COALESCE(json_extract(usage_json, '$.cache_write_tokens'), 0) AS INTEGER) ELSE 0 END), 0),
		  COALESCE(SUM(CASE WHEN json_valid(usage_json) THEN CAST(COALESCE(json_extract(usage_json, '$.reasoning_tokens'), 0) AS INTEGER) ELSE 0 END), 0),
		  COALESCE(SUM(CASE WHEN json_valid(usage_json) THEN CAST(COALESCE(json_extract(usage_json, '$.total_tokens'), 0) AS INTEGER) ELSE 0 END), 0)
		FROM llm_calls GROUP BY kind`)
	if err != nil {
		return OperationalCounts{}, err
	}
	for llmRows.Next() {
		var kind string
		var k LLMCallKindCounts
		if err := llmRows.Scan(&kind, &k.Count, &k.InputTokens, &k.OutputTokens,
			&k.CacheReadTokens, &k.CacheWriteTokens, &k.ReasoningTokens, &k.TotalTokens); err != nil {
			llmRows.Close()
			return OperationalCounts{}, err
		}
		llm.ByKind[kind] = k
		llm.Total += k.Count
		llm.InputTokens += k.InputTokens
		llm.OutputTokens += k.OutputTokens
		llm.CacheReadTokens += k.CacheReadTokens
		llm.CacheWriteTokens += k.CacheWriteTokens
		llm.ReasoningTokens += k.ReasoningTokens
		llm.TotalTokens += k.TotalTokens
	}
	if err := llmRows.Err(); err != nil {
		llmRows.Close()
		return OperationalCounts{}, err
	}
	llmRows.Close()

	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM trajectories`).Scan(&out.Capture.Trajectories); err != nil {
		return OperationalCounts{}, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM trajectory_steps`).Scan(&out.Capture.Steps); err != nil {
		return OperationalCounts{}, err
	}
	kn := &out.Capture.Knowledge
	kn.ByKind = map[string]int64{}
	kn.ByTrust = map[string]int64{}
	knRows, err := s.db.QueryContext(ctx, `SELECT kind, trust, COUNT(*) FROM knowledge_items GROUP BY kind, trust`)
	if err != nil {
		return OperationalCounts{}, err
	}
	for knRows.Next() {
		var kind, trust string
		var count int64
		if err := knRows.Scan(&kind, &trust, &count); err != nil {
			knRows.Close()
			return OperationalCounts{}, err
		}
		kn.ByKind[kind] += count
		kn.ByTrust[trust] += count
		kn.Total += count
	}
	if err := knRows.Err(); err != nil {
		knRows.Close()
		return OperationalCounts{}, err
	}
	knRows.Close()
	if err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*), COALESCE(SUM(COALESCE(a.size, 0)), 0)
		FROM dataset_exports d LEFT JOIN artifacts a ON a.id = d.manifest_artifact_id`).
		Scan(&out.Capture.DatasetExports.Count, &out.Capture.DatasetExports.Bytes); err != nil {
		return OperationalCounts{}, err
	}

	// ---- U8 notifications / chains -------------------------------------
	if err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*), COALESCE(SUM(CASE WHEN enabled=1 THEN 1 ELSE 0 END), 0)
		FROM notification_channels`).
		Scan(&out.Notifications.Channels.Total, &out.Notifications.Channels.Enabled); err != nil {
		return OperationalCounts{}, err
	}
	deliveries, err := s.queryStatusCounts(ctx, "notification_deliveries", "status")
	if err != nil {
		return OperationalCounts{}, err
	}
	out.Notifications.Deliveries = NotificationDeliveryOperationalCounts{
		Total: deliveries.Total, ByStatus: deliveries.ByStatus,
	}
	chains, err := s.queryStatusCounts(ctx, "finding_chains", "status")
	if err != nil {
		return OperationalCounts{}, err
	}
	chainSeverity, err := s.queryStringCounts(ctx, `SELECT chain_severity, COUNT(*) FROM finding_chains GROUP BY chain_severity`)
	if err != nil {
		return OperationalCounts{}, err
	}
	out.Notifications.Chains = FindingChainOperationalCounts{
		Total: chains.Total, ByStatus: chains.ByStatus, BySeverity: chainSeverity,
	}

	// ---- M6 L3 audit cursors -------------------------------------------
	if err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*), COALESCE(MAX(last_seq), 0) FROM rtnet_audit_cursors`).
		Scan(&out.L3.Cursors, &out.L3.MaxLastSeq); err != nil {
		return OperationalCounts{}, err
	}

	// ---- M7 cloud accounts/credentials + lab services/actions ----------
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM cloud_accounts`).Scan(&out.CloudLab.Accounts); err != nil {
		return OperationalCounts{}, err
	}
	if out.CloudLab.Credentials, err = s.queryStatusCounts(ctx, "cloud_credentials", "status"); err != nil {
		return OperationalCounts{}, err
	}
	services, err := s.queryStatusCounts(ctx, "lab_services", "status")
	if err != nil {
		return OperationalCounts{}, err
	}
	out.CloudLab.LabServices = LabServiceOperationalCounts{
		Total:    services.Total,
		Active:   services.ByStatus["creating"] + services.ByStatus["running"] + services.ByStatus["stopping"],
		Cleaned:  services.ByStatus["cleaned"],
		ByStatus: services.ByStatus,
	}
	actions, err := s.queryStatusCounts(ctx, "lab_service_actions", "status")
	if err != nil {
		return OperationalCounts{}, err
	}
	out.CloudLab.LabActions = LabActionOperationalCounts{
		Total: actions.Total, ByStatus: actions.ByStatus,
	}

	return out, nil
}
