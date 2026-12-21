package store

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func openL3MigrationDB(t *testing.T) *sql.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "migrate.db")
	db, err := sql.Open("sqlite", fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)", path))
	require.NoError(t, err)
	// Pin migration tests to one connection so PRAGMA foreign_keys /
	// legacy_alter_table in NO TRANSACTION migrations stay effective.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	t.Cleanup(func() { _ = db.Close() })
	goose.SetBaseFS(migrationsFS)
	require.NoError(t, goose.SetDialect("sqlite3"))
	return db
}

func tableColumns(t *testing.T, db *sql.DB, table string) map[string]bool {
	t.Helper()
	rows, err := db.Query(`PRAGMA table_info(` + table + `)`)
	require.NoError(t, err)
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var cid int
		var name, typ string
		var notNull, pk int
		var dflt sql.NullString
		require.NoError(t, rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk))
		out[name] = true
	}
	require.NoError(t, rows.Err())
	return out
}

func tableExists(t *testing.T, db *sql.DB, table string) bool {
	t.Helper()
	var count int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&count))
	return count > 0
}

func TestL3MigrationFreshUpSchemaAndDefaults(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	rateCols := tableColumns(t, db, "rate_limit_settings")
	for _, col := range []string{
		"default_l3_packets_per_second", "default_l3_packet_burst",
		"default_l3_connections_per_minute", "default_l3_connection_burst",
		"default_l3_max_concurrent", "default_l3_dns_queries_per_minute",
		"default_l3_dns_burst",
	} {
		require.True(t, rateCols[col], "rate_limit_settings missing %s", col)
	}

	policyCols := tableColumns(t, db, "engagement_policies")
	for _, col := range []string{
		"l3_gateway_enabled", "l3_max_packets_per_second", "l3_max_packet_burst",
		"l3_max_connections_per_minute", "l3_max_connection_burst",
		"l3_max_concurrent", "l3_dns_queries_per_minute", "l3_dns_burst",
	} {
		require.True(t, policyCols[col], "engagement_policies missing %s", col)
	}

	require.True(t, tableExists(t, db, "rtnet_audit_cursors"))
	cursorCols := tableColumns(t, db, "rtnet_audit_cursors")
	for _, col := range []string{"engagement_id", "last_seq", "updated_at"} {
		require.True(t, cursorCols[col], "rtnet_audit_cursors missing %s", col)
	}

	var (
		oldRPM, oldBurst, oldMax, oldDNS, oldPerDomain                     int
		l3PPS, l3PacketBurst, l3Conns, l3ConnBurst, l3Conc, l3DNS, l3Burst int
	)
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT default_requests_per_minute, default_burst, default_max_concurrent,
		       default_dns_queries_per_minute, default_max_requests_per_run_per_domain,
		       default_l3_packets_per_second, default_l3_packet_burst,
		       default_l3_connections_per_minute, default_l3_connection_burst,
		       default_l3_max_concurrent, default_l3_dns_queries_per_minute, default_l3_dns_burst
		FROM rate_limit_settings WHERE id=1`).
		Scan(&oldRPM, &oldBurst, &oldMax, &oldDNS, &oldPerDomain,
			&l3PPS, &l3PacketBurst, &l3Conns, &l3ConnBurst, &l3Conc, &l3DNS, &l3Burst))
	require.Equal(t, []int{5, 2, 1, 5, 0}, []int{oldRPM, oldBurst, oldMax, oldDNS, oldPerDomain})
	require.Equal(t, []int{100, 200, 60, 10, 2, 60, 10},
		[]int{l3PPS, l3PacketBurst, l3Conns, l3ConnBurst, l3Conc, l3DNS, l3Burst})

	// Cursor row defaults to last_seq=0 and cascades with engagement deletion.
	now := formatTime(time.Date(2026, 12, 18, 1, 2, 3, 0, time.UTC))
	_, err := db.ExecContext(ctx, `INSERT INTO engagements (id, name, created_at, updated_at) VALUES ('eng-cursor', 'Cursor', ?, ?)`, now, now)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO rtnet_audit_cursors (engagement_id, updated_at) VALUES ('eng-cursor', ?)`, now)
	require.NoError(t, err)
	var lastSeq int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT last_seq FROM rtnet_audit_cursors WHERE engagement_id='eng-cursor'`).Scan(&lastSeq))
	require.Equal(t, 0, lastSeq)
	_, err = db.ExecContext(ctx, `DELETE FROM engagements WHERE id='eng-cursor'`)
	require.NoError(t, err)
	var cursorCount int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM rtnet_audit_cursors`).Scan(&cursorCount))
	require.Equal(t, 0, cursorCount)
}

func TestL3MigrationUpgradePreservesExistingDataAndDefaults(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 6))

	ts := formatTime(time.Date(2026, 12, 17, 5, 0, 0, 0, time.UTC))
	_, err := db.ExecContext(ctx, `
		UPDATE rate_limit_settings
		SET default_requests_per_minute=17, default_burst=9, default_max_concurrent=4,
		    default_dns_queries_per_minute=13, default_max_requests_per_run_per_domain=42,
		    updated_at=?, updated_by='ops'
		WHERE id=1`, ts)
	require.NoError(t, err)

	_, err = db.ExecContext(ctx, `INSERT INTO engagements (id, name, client, status, created_at, updated_at) VALUES ('eng-up', 'Upgrade', 'Acme', 'active', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `
		INSERT INTO engagement_policies (engagement_id, approval_mode, passive_sources_enabled,
		  allowed_packs_tools, max_rate_per_min, auto_web_research, cve_watch_enabled,
		  default_budget_tokens, updated_at)
		VALUES ('eng-up', 'strict', '["crt.sh"]', '["http_fetch"]', 12, 1, 1, 9000, ?)`, ts)
	require.NoError(t, err)

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	var rpm, burst, maxConc, dns, perDomain int
	var updatedBy string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT default_requests_per_minute, default_burst, default_max_concurrent, default_dns_queries_per_minute, default_max_requests_per_run_per_domain, updated_by FROM rate_limit_settings WHERE id=1`).
		Scan(&rpm, &burst, &maxConc, &dns, &perDomain, &updatedBy))
	require.Equal(t, []int{17, 9, 4, 13, 42}, []int{rpm, burst, maxConc, dns, perDomain})
	require.Equal(t, "ops", updatedBy)

	var l3PPS, l3Burst, l3Conns, l3ConnBurst, l3Conc, l3DNS, l3DNSBurst int
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT default_l3_packets_per_second, default_l3_packet_burst,
		       default_l3_connections_per_minute, default_l3_connection_burst,
		       default_l3_max_concurrent, default_l3_dns_queries_per_minute, default_l3_dns_burst
		FROM rate_limit_settings WHERE id=1`).
		Scan(&l3PPS, &l3Burst, &l3Conns, &l3ConnBurst, &l3Conc, &l3DNS, &l3DNSBurst))
	require.Equal(t, []int{100, 200, 60, 10, 2, 60, 10},
		[]int{l3PPS, l3Burst, l3Conns, l3ConnBurst, l3Conc, l3DNS, l3DNSBurst})

	var mode, passive, allowed string
	var maxRate, auto, cve, budget int
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT approval_mode, passive_sources_enabled, allowed_packs_tools, max_rate_per_min,
		       auto_web_research, cve_watch_enabled, default_budget_tokens
		FROM engagement_policies WHERE engagement_id='eng-up'`).
		Scan(&mode, &passive, &allowed, &maxRate, &auto, &cve, &budget))
	require.Equal(t, "strict", mode)
	require.Equal(t, `["crt.sh"]`, passive)
	require.Equal(t, `["http_fetch"]`, allowed)
	require.Equal(t, []int{12, 1, 1, 9000}, []int{maxRate, auto, cve, budget})

	var gateway, maxPPS, maxBurst, maxConns, connBurst, maxConcurrent, dnsQPM, dnsBurst int
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT l3_gateway_enabled, l3_max_packets_per_second, l3_max_packet_burst,
		       l3_max_connections_per_minute, l3_max_connection_burst, l3_max_concurrent,
		       l3_dns_queries_per_minute, l3_dns_burst
		FROM engagement_policies WHERE engagement_id='eng-up'`).
		Scan(&gateway, &maxPPS, &maxBurst, &maxConns, &connBurst, &maxConcurrent, &dnsQPM, &dnsBurst))
	require.Equal(t, []int{0, 0, 0, 0, 0, 0, 0, 0},
		[]int{gateway, maxPPS, maxBurst, maxConns, connBurst, maxConcurrent, dnsQPM, dnsBurst})

	require.True(t, tableExists(t, db, "rtnet_audit_cursors"))
}

func TestL3MigrationDownThenUpRoundTrip(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	ts := formatTime(time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC))
	_, err := db.ExecContext(ctx, `
		UPDATE rate_limit_settings
		SET default_requests_per_minute=22, default_burst=11, default_max_concurrent=3,
		    default_dns_queries_per_minute=9, default_max_requests_per_run_per_domain=7,
		    default_l3_packets_per_second=120, default_l3_packet_burst=240,
		    default_l3_connections_per_minute=70, default_l3_connection_burst=15,
		    default_l3_max_concurrent=3, default_l3_dns_queries_per_minute=80,
		    default_l3_dns_burst=12, updated_at=?, updated_by='ops'
		WHERE id=1`, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO engagements (id, name, status, created_at, updated_at) VALUES ('eng-down', 'Down', 'active', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `
		INSERT INTO engagement_policies (engagement_id, approval_mode, passive_sources_enabled,
		  allowed_packs_tools, max_rate_per_min, auto_web_research, cve_watch_enabled,
		  default_budget_tokens, updated_at, l3_gateway_enabled,
		  l3_max_packets_per_second, l3_max_packet_burst, l3_max_connections_per_minute,
		  l3_max_connection_burst, l3_max_concurrent, l3_dns_queries_per_minute, l3_dns_burst)
		VALUES ('eng-down', 'strict', '[]', '[]', 15, 1, 0, 500, ?, 1, 50, 100, 30, 5, 1, 30, 5)`, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO rtnet_audit_cursors (engagement_id, last_seq, updated_at) VALUES ('eng-down', 9, ?)`, ts)
	require.NoError(t, err)

	require.NoError(t, goose.DownToContext(ctx, db, "migrations", 6))

	require.False(t, tableColumns(t, db, "rate_limit_settings")["default_l3_packets_per_second"])
	require.False(t, tableColumns(t, db, "engagement_policies")["l3_gateway_enabled"])
	require.False(t, tableExists(t, db, "rtnet_audit_cursors"))

	var rpm int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT default_requests_per_minute FROM rate_limit_settings WHERE id=1`).Scan(&rpm))
	require.Equal(t, 22, rpm)
	var maxRate int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT max_rate_per_min FROM engagement_policies WHERE engagement_id='eng-down'`).Scan(&maxRate))
	require.Equal(t, 15, maxRate)

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	rateCols := tableColumns(t, db, "rate_limit_settings")
	require.True(t, rateCols["default_l3_packets_per_second"])
	policyCols := tableColumns(t, db, "engagement_policies")
	require.True(t, policyCols["l3_gateway_enabled"])
	require.True(t, tableExists(t, db, "rtnet_audit_cursors"))

	require.NoError(t, db.QueryRowContext(ctx, `SELECT default_requests_per_minute FROM rate_limit_settings WHERE id=1`).Scan(&rpm))
	require.Equal(t, 22, rpm)
	var l3PPS, gateway, maxPPS int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT default_l3_packets_per_second FROM rate_limit_settings WHERE id=1`).Scan(&l3PPS))
	require.Equal(t, 100, l3PPS)
	require.NoError(t, db.QueryRowContext(ctx, `SELECT max_rate_per_min, l3_gateway_enabled, l3_max_packets_per_second FROM engagement_policies WHERE engagement_id='eng-down'`).
		Scan(&maxRate, &gateway, &maxPPS))
	require.Equal(t, []int{15, 0, 0}, []int{maxRate, gateway, maxPPS})
	var cursorCount int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM rtnet_audit_cursors`).Scan(&cursorCount))
	require.Equal(t, 0, cursorCount)
}

func TestL3RateLimitSettingsRoundTripAndMissingRowDefaults(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	got, err := st.GetRateLimitSettings(ctx)
	require.NoError(t, err)
	require.Equal(t, 100, got.DefaultL3PacketsPerSecond)
	require.Equal(t, 200, got.DefaultL3PacketBurst)
	require.Equal(t, 60, got.DefaultL3ConnectionsPerMinute)
	require.Equal(t, 10, got.DefaultL3ConnectionBurst)
	require.Equal(t, 2, got.DefaultL3MaxConcurrent)
	require.Equal(t, 60, got.DefaultL3DNSQueriesPerMinute)
	require.Equal(t, 10, got.DefaultL3DNSBurst)

	updated := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
	in := domain.RateLimitSettings{
		DefaultRequestsPerMinute:          10,
		DefaultBurst:                      4,
		DefaultMaxConcurrent:              2,
		DefaultDNSQueriesPerMinute:        20,
		DefaultMaxRequestsPerRunPerDomain: 100,
		DefaultL3PacketsPerSecond:         250,
		DefaultL3PacketBurst:              500,
		DefaultL3ConnectionsPerMinute:     120,
		DefaultL3ConnectionBurst:          20,
		DefaultL3MaxConcurrent:            4,
		DefaultL3DNSQueriesPerMinute:      90,
		DefaultL3DNSBurst:                 15,
		UpdatedAt:                         updated,
		UpdatedBy:                         "operator-1",
	}
	require.NoError(t, st.UpsertRateLimitSettings(ctx, in))
	got, err = st.GetRateLimitSettings(ctx)
	require.NoError(t, err)
	require.Equal(t, in, *got)

	// Missing singleton row normalizes to documented defaults including L3 caps.
	_, err = st.DB().ExecContext(ctx, `DELETE FROM rate_limit_settings`)
	require.NoError(t, err)
	def, err := st.GetRateLimitSettings(ctx)
	require.NoError(t, err)
	require.Equal(t, 5, def.DefaultRequestsPerMinute)
	require.Equal(t, 2, def.DefaultBurst)
	require.Equal(t, 1, def.DefaultMaxConcurrent)
	require.Equal(t, 5, def.DefaultDNSQueriesPerMinute)
	require.Equal(t, 0, def.DefaultMaxRequestsPerRunPerDomain)
	require.Equal(t, 100, def.DefaultL3PacketsPerSecond)
	require.Equal(t, 200, def.DefaultL3PacketBurst)
	require.Equal(t, 60, def.DefaultL3ConnectionsPerMinute)
	require.Equal(t, 10, def.DefaultL3ConnectionBurst)
	require.Equal(t, 2, def.DefaultL3MaxConcurrent)
	require.Equal(t, 60, def.DefaultL3DNSQueriesPerMinute)
	require.Equal(t, 10, def.DefaultL3DNSBurst)
}

func TestL3EngagementPolicyRoundTrip(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-l3", Name: "L3 policy", Status: domain.EngagementActive,
		CreatedAt: now, UpdatedAt: now,
	}))

	p := domain.EngagementPolicy{
		EngagementID:              "eng-l3",
		ApprovalMode:              domain.ApprovalModeStrict,
		PassiveSourcesEnabled:     []string{"crt.sh"},
		AllowedPacksTools:         []string{"web-mvp"},
		MaxRatePerMin:             30,
		AutoWebResearch:           true,
		CVEWatchEnabled:           true,
		DefaultBudgetTokens:       12345,
		L3GatewayEnabled:          true,
		L3MaxPacketsPerSecond:     50,
		L3MaxPacketBurst:          100,
		L3MaxConnectionsPerMinute: 30,
		L3MaxConnectionBurst:      5,
		L3MaxConcurrent:           1,
		L3DNSQueriesPerMinute:     30,
		L3DNSBurst:                5,
		UpdatedAt:                 now,
	}
	require.NoError(t, st.UpsertEngagementPolicy(ctx, p))
	got, err := st.GetEngagementPolicy(ctx, "eng-l3")
	require.NoError(t, err)
	require.Equal(t, p, *got)

	// Zero overrides represent inherit and false disables the gateway.
	p.L3GatewayEnabled = false
	p.L3MaxPacketsPerSecond = 0
	p.L3MaxPacketBurst = 0
	p.L3MaxConnectionsPerMinute = 0
	p.L3MaxConnectionBurst = 0
	p.L3MaxConcurrent = 0
	p.L3DNSQueriesPerMinute = 0
	p.L3DNSBurst = 0
	p.UpdatedAt = now.Add(time.Hour)
	require.NoError(t, st.UpsertEngagementPolicy(ctx, p))
	got, err = st.GetEngagementPolicy(ctx, "eng-l3")
	require.NoError(t, err)
	require.Equal(t, p, *got)
}
