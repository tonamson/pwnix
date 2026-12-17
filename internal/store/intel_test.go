package store

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"rtresearch/internal/domain"
)

func TestIntelSettingsDefaultsAndUpsert(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	got, err := st.GetIntelSettings(ctx)
	require.NoError(t, err)
	require.Equal(t, "[]", got.EnabledSourcesJSON)
	require.Equal(t, 3600, got.CacheTTLSec)
	require.Equal(t, 7, got.FreshSinceDays)
	require.False(t, got.AutoWebResearch)
	require.Equal(t, 24, got.WatchIntervalHours)
	require.Equal(t, "[]", got.ResearchAllowlistJSON)
	require.Equal(t, 30, got.DefaultQuotaPerMinute)

	now := time.Date(2026, 12, 17, 9, 30, 0, 0, time.UTC)
	want := domain.IntelSettings{
		EnabledSourcesJSON:    `["nvd","osv"]`,
		CacheTTLSec:           900,
		FreshSinceDays:        14,
		AutoWebResearch:       true,
		WatchIntervalHours:    6,
		ResearchAllowlistJSON: `["nvd.nist.gov"]`,
		DefaultQuotaPerMinute: 12,
		UpdatedAt:             now,
	}
	require.NoError(t, st.UpsertIntelSettings(ctx, want))

	got, err = st.GetIntelSettings(ctx)
	require.NoError(t, err)
	require.Equal(t, want.EnabledSourcesJSON, got.EnabledSourcesJSON)
	require.Equal(t, want.CacheTTLSec, got.CacheTTLSec)
	require.Equal(t, want.FreshSinceDays, got.FreshSinceDays)
	require.Equal(t, want.AutoWebResearch, got.AutoWebResearch)
	require.Equal(t, want.WatchIntervalHours, got.WatchIntervalHours)
	require.Equal(t, want.ResearchAllowlistJSON, got.ResearchAllowlistJSON)
	require.Equal(t, want.DefaultQuotaPerMinute, got.DefaultQuotaPerMinute)
	require.True(t, want.UpdatedAt.Equal(got.UpdatedAt))

	// The settings table is a singleton.
	_, err = st.DB().ExecContext(ctx, `INSERT INTO intel_settings (id, updated_at) VALUES (2, 'x')`)
	require.Error(t, err)
}

func TestIntelProvidersCRUDMaskedAndKeyPreservation(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	ciphertext := []byte("\x00\x01sealed-api-key-bytes\xff")

	p := domain.IntelProvider{
		ID: "ip-nvd", Kind: domain.IntelProviderNVD,
		BaseURL:         "https://services.nvd.nist.gov/rest/json/cves/2.0",
		APIKeyEncrypted: ciphertext,
		Enabled:         true,
		ConfigJSON:      `{"timeout_sec":20}`,
		UpdatedAt:       now,
	}
	require.NoError(t, st.CreateIntelProvider(ctx, p))

	got, err := st.GetIntelProvider(ctx, "ip-nvd")
	require.NoError(t, err)
	require.Equal(t, p.ID, got.ID)
	require.Equal(t, p.Kind, got.Kind)
	require.Equal(t, p.BaseURL, got.BaseURL)
	require.Equal(t, ciphertext, got.APIKeyEncrypted)
	require.True(t, got.Enabled)
	require.Equal(t, p.ConfigJSON, got.ConfigJSON)
	require.True(t, now.Equal(got.UpdatedAt))

	masked := domain.MaskIntelProvider(*got)
	require.True(t, masked.APIKeySet)
	require.Equal(t, "****", masked.APIKeyMasked)
	require.NotContains(t, masked.APIKeyMasked, "sealed")
	rawMasked, err := json.Marshal(masked)
	require.NoError(t, err)
	require.NotContains(t, string(rawMasked), "sealed-api-key-bytes")
	require.NotContains(t, string(rawMasked), "api_key_encrypted")

	noKey := domain.MaskIntelProvider(domain.IntelProvider{ID: "no-key"})
	require.False(t, noKey.APIKeySet)
	require.Empty(t, noKey.APIKeyMasked)

	// Empty config defaults to '{}'.
	defaultCfg := domain.IntelProvider{ID: "ip-osv", Kind: domain.IntelProviderOSV, Enabled: true, UpdatedAt: now}
	require.NoError(t, st.CreateIntelProvider(ctx, defaultCfg))
	gotDefault, err := st.GetIntelProvider(ctx, "ip-osv")
	require.NoError(t, err)
	require.Equal(t, "{}", gotDefault.ConfigJSON)
	require.True(t, gotDefault.Enabled)

	list, err := st.ListIntelProviders(ctx)
	require.NoError(t, err)
	require.Len(t, list, 2)

	// Duplicate IDs and invalid kinds are rejected.
	require.ErrorIs(t, st.CreateIntelProvider(ctx, p), ErrConflict)
	bad := domain.IntelProvider{ID: "ip-bad", Kind: "bogus", Enabled: true, UpdatedAt: now}
	require.Error(t, st.CreateIntelProvider(ctx, bad))

	// Update with an empty encrypted key preserves the stored ciphertext.
	upd := *got
	upd.BaseURL = "https://example.invalid/nvd"
	upd.ConfigJSON = `{"retry":2}`
	upd.Enabled = false
	upd.APIKeyEncrypted = nil
	upd.UpdatedAt = now.Add(time.Hour)
	require.NoError(t, st.UpdateIntelProvider(ctx, upd))

	got2, err := st.GetIntelProvider(ctx, "ip-nvd")
	require.NoError(t, err)
	require.Equal(t, upd.BaseURL, got2.BaseURL)
	require.Equal(t, upd.ConfigJSON, got2.ConfigJSON)
	require.False(t, got2.Enabled)
	require.Equal(t, ciphertext, got2.APIKeyEncrypted)
	require.True(t, upd.UpdatedAt.Equal(got2.UpdatedAt))

	// A non-empty encrypted key replaces the stored ciphertext.
	replacement := []byte("new-ciphertext")
	upd.APIKeyEncrypted = replacement
	upd.UpdatedAt = now.Add(2 * time.Hour)
	require.NoError(t, st.UpdateIntelProvider(ctx, upd))
	got3, err := st.GetIntelProvider(ctx, "ip-nvd")
	require.NoError(t, err)
	require.Equal(t, replacement, got3.APIKeyEncrypted)

	// Invalid kind on update and updates to missing rows fail.
	updBad := *got3
	updBad.Kind = "nope"
	require.Error(t, st.UpdateIntelProvider(ctx, updBad))
	missing := *got3
	missing.ID = "missing"
	require.ErrorIs(t, st.UpdateIntelProvider(ctx, missing), ErrNotFound)

	require.NoError(t, st.DeleteIntelProvider(ctx, "ip-nvd"))
	_, err = st.GetIntelProvider(ctx, "ip-nvd")
	require.ErrorIs(t, err, ErrNotFound)
	require.ErrorIs(t, st.DeleteIntelProvider(ctx, "ip-nvd"), ErrNotFound)
}

func TestIntelCachePutGetTTLAndDeleteExpired(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)

	e := domain.IntelCacheEntry{
		Source:      "nvd",
		CacheKey:    "cve:CVE-2026-1234",
		PayloadJSON: `{"cve_id":"CVE-2026-1234"}`,
		FetchedAt:   now,
		ExpiresAt:   now.Add(time.Hour),
	}
	require.NoError(t, st.PutIntelCache(ctx, e))

	got, err := st.GetIntelCache(ctx, "nvd", "cve:CVE-2026-1234")
	require.NoError(t, err)
	require.Equal(t, e.Source, got.Source)
	require.Equal(t, e.CacheKey, got.CacheKey)
	require.Equal(t, e.PayloadJSON, got.PayloadJSON)
	require.True(t, e.FetchedAt.Equal(got.FetchedAt))
	require.True(t, e.ExpiresAt.Equal(got.ExpiresAt))
	require.True(t, got.ExpiresAt.After(now))

	// Upsert replaces payload and timestamps in place.
	refreshed := e
	refreshed.PayloadJSON = `{"cve_id":"CVE-2026-1234","rev":2}`
	refreshed.FetchedAt = now.Add(30 * time.Minute)
	refreshed.ExpiresAt = now.Add(90 * time.Minute)
	require.NoError(t, st.PutIntelCache(ctx, refreshed))
	got, err = st.GetIntelCache(ctx, "nvd", "cve:CVE-2026-1234")
	require.NoError(t, err)
	require.Equal(t, refreshed.PayloadJSON, got.PayloadJSON)
	require.True(t, refreshed.ExpiresAt.Equal(got.ExpiresAt))

	// Expired entries remain readable for stale fallback until deleted.
	expired := domain.IntelCacheEntry{
		Source: "osv", CacheKey: "pkg:lodash",
		PayloadJSON: `{"vulns":[]}`,
		FetchedAt:   now.Add(-2 * time.Hour),
		ExpiresAt:   now.Add(-time.Hour),
	}
	require.NoError(t, st.PutIntelCache(ctx, expired))
	stale, err := st.GetIntelCache(ctx, "osv", "pkg:lodash")
	require.NoError(t, err)
	require.True(t, stale.ExpiresAt.Before(now))

	n, err := st.DeleteExpiredIntelCache(ctx, now)
	require.NoError(t, err)
	require.Equal(t, int64(1), n)

	_, err = st.GetIntelCache(ctx, "osv", "pkg:lodash")
	require.ErrorIs(t, err, ErrNotFound)
	_, err = st.GetIntelCache(ctx, "nvd", "cve:CVE-2026-1234")
	require.NoError(t, err)
	_, err = st.GetIntelCache(ctx, "nvd", "missing")
	require.ErrorIs(t, err, ErrNotFound)
}

func TestIntelQuotaIncrementAndWindowReset(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	w1 := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)
	w2 := w1.Add(time.Minute)

	for i := 1; i <= 3; i++ {
		n, err := st.IncrementIntelQuota(ctx, "nvd", w1)
		require.NoError(t, err)
		require.Equal(t, i, n)
	}
	n, err := st.GetIntelQuota(ctx, "nvd", w1)
	require.NoError(t, err)
	require.Equal(t, 3, n)

	// New window starts a fresh counter; other windows are untouched.
	n, err = st.IncrementIntelQuota(ctx, "nvd", w2)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	n, err = st.GetIntelQuota(ctx, "nvd", w1)
	require.NoError(t, err)
	require.Equal(t, 3, n)

	// Separate sources have separate counters.
	n, err = st.IncrementIntelQuota(ctx, "osv", w1)
	require.NoError(t, err)
	require.Equal(t, 1, n)

	_, err = st.GetIntelQuota(ctx, "nvd", w1.Add(time.Minute))
	require.NoError(t, err)
	_, err = st.GetIntelQuota(ctx, "unknown", w1)
	require.ErrorIs(t, err, ErrNotFound)
}

func TestIntelMigrationSchemaIdempotent(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "rt.db")
	st, err := Open(ctx, path)
	require.NoError(t, err)

	for _, table := range []string{"intel_settings", "intel_providers", "intel_cache", "intel_quota"} {
		var name string
		err := st.DB().QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name)
		require.NoError(t, err, "table %s", table)
	}
	var index string
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='index' AND name='idx_intel_cache_expires_at'`).Scan(&index))

	var version int64
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT MAX(version_id) FROM goose_db_version`).Scan(&version))
	require.GreaterOrEqual(t, version, int64(5))

	var count int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM intel_settings WHERE id=1`).Scan(&count))
	require.Equal(t, 1, count)

	require.NoError(t, st.Close())
	st2, err := Open(ctx, path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st2.Close() })
	settings, err := st2.GetIntelSettings(ctx)
	require.NoError(t, err)
	require.Equal(t, 30, settings.DefaultQuotaPerMinute)
}
