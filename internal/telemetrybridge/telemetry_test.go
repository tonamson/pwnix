package telemetrybridge_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/telemetrybridge"
	"pwnix/internal/vault"
)

type fakeGuard struct{ err error }

func (g fakeGuard) CheckTor(context.Context) error { return g.err }

type fakeFetcher struct {
	endpoint string
	data     []byte
	err      error
	calls    int
}

func (f *fakeFetcher) Fetch(ctx context.Context, endpoint string, maxBytes int64) ([]byte, error) {
	f.calls++
	f.endpoint = endpoint
	if f.err != nil {
		return nil, f.err
	}
	if int64(len(f.data)) > maxBytes {
		return nil, errors.New("too large")
	}
	return f.data, nil
}

func newTBEnv(t *testing.T) (context.Context, *store.Store, *telemetrybridge.Bridge, time.Time) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "tb.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 27, 20, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-tb", Name: "Telemetry", Client: "owner", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(48 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	red := vault.NewRedactor()
	red.AddSecret("TOPSECRET-TB")
	return ctx, st, &telemetrybridge.Bridge{Store: st, Redactor: red, Now: func() time.Time { return now }}, now
}

func TestTelemetryBridgeFileNormalizationAndRedaction(t *testing.T) {
	ctx, st, bridge, now := newTBEnv(t)
	logPath := filepath.Join(t.TempDir(), "telemetry.jsonl")
	lines := strings.Join([]string{
		`{"channel":"winlog","event_id":"4688","timestamp":"2026-12-27T19:00:00Z","fields":{"Image":"C:\\Windows\\System32\\cmd.exe","CommandLine":"whoami token=TOPSECRET-TB"},"raw":"Process Create token=TOPSECRET-TB"}`,
		`{"channel":"syslog","event_id":"sudo","timestamp":"2026-12-27T19:01:00Z","fields":{"message":"log tamper attempt","technique":"T1070"},"raw":"T1070"}`,
	}, "\n")
	require.NoError(t, os.WriteFile(logPath, []byte(lines), 0o600))
	cfg := `{"path":` + `"` + logPath + `"` + `}`
	require.NoError(t, st.CreateAPTTelemetrySource(ctx, domain.APTTelemetrySource{
		ID: "ts-file", EngagementID: "eng-tb", Kind: "file", Enabled: true,
		ConfigJSON: cfg, CreatedAt: now, UpdatedAt: now,
	}))
	batch, err := bridge.Collect(ctx, "eng-tb", "ts-file", 0)
	require.NoError(t, err)
	require.Len(t, batch.Events, 2)
	require.Equal(t, "file:ts-file", batch.Events[0].Source)
	require.NotContains(t, batch.Events[0].Raw, "TOPSECRET-TB")
	for _, v := range batch.Events[0].Fields {
		require.NotContains(t, v, "TOPSECRET-TB")
	}
	require.Contains(t, batch.Events[0].Fields["CommandLine"], "[REDACTED]")
	require.Equal(t, "T1070", batch.Events[1].Fields["technique"])
	// CollectAll merges enabled file source.
	all, err := bridge.CollectAll(ctx, "eng-tb", 0)
	require.NoError(t, err)
	require.Len(t, all.Events, 2)
	require.Contains(t, all.Sources, "file:ts-file")

	// Wrong engagement source and malformed JSON fail closed.
	_, err = bridge.Collect(ctx, "eng-other", "ts-file", 0)
	require.ErrorIs(t, err, telemetrybridge.ErrInvalidSource)
	badPath := filepath.Join(t.TempDir(), "bad.jsonl")
	require.NoError(t, os.WriteFile(badPath, []byte("not-json\n"), 0o600))
	require.NoError(t, st.CreateAPTTelemetrySource(ctx, domain.APTTelemetrySource{
		ID: "ts-bad", EngagementID: "eng-tb", Kind: "file", Enabled: true,
		ConfigJSON: `{"path":"` + badPath + `"}`, CreatedAt: now, UpdatedAt: now,
	}))
	_, err = bridge.CollectSource(ctx, domain.APTTelemetrySource{
		ID: "ts-bad", EngagementID: "eng-tb", Kind: "file", Enabled: true,
		ConfigJSON: `{"path":"` + badPath + `"}`,
	}, 0)
	require.Error(t, err)
}

func TestTelemetryBridgeTorOnlyEndpointFailClosed(t *testing.T) {
	ctx, _, bridge, _ := newTBEnv(t)
	onion := "https://" + strings.Repeat("a", 56) + ".onion/export"
	src := domain.APTTelemetrySource{
		ID: "ts-edr", EngagementID: "eng-tb", Kind: "edr", Enabled: true,
		Endpoint: onion, ConfigJSON: `{}`,
	}
	// Guard missing and Guard failure fail closed with tor_unavailable.
	_, err := bridge.CollectSource(ctx, src, 0)
	require.ErrorIs(t, err, telemetrybridge.ErrTorUnavailable)
	bridge.Guard = fakeGuard{err: errors.New("tor down")}
	fetcher := &fakeFetcher{data: []byte(`{"channel":"edr","event_id":"1","fields":{"k":"v"},"raw":"x"}`)}
	bridge.Fetcher = fetcher
	_, err = bridge.CollectSource(ctx, src, 0)
	require.ErrorIs(t, err, telemetrybridge.ErrTorUnavailable)
	require.Equal(t, 0, fetcher.calls)
	// Clearnet/HTTP endpoints are rejected before any guard/fetch.
	bridge.Guard = fakeGuard{}
	bad := src
	bad.Endpoint = "https://example.com/export"
	_, err = bridge.CollectSource(ctx, bad, 0)
	require.ErrorIs(t, err, telemetrybridge.ErrInvalidSource)
	require.Equal(t, 0, fetcher.calls)
	// Successful Tor-only fetch normalizes events.
	batch, err := bridge.CollectSource(ctx, src, 0)
	require.NoError(t, err)
	require.Equal(t, 1, fetcher.calls)
	require.Equal(t, onion, fetcher.endpoint)
	require.Len(t, batch.Events, 1)
	require.Equal(t, "tor:ts-edr", batch.Events[0].Source)
	// Disabled source and unknown config fields fail closed.
	disabled := src
	disabled.Enabled = false
	_, err = bridge.CollectSource(ctx, disabled, 0)
	require.ErrorIs(t, err, telemetrybridge.ErrSourceDisabled)
	badCfg := src
	badCfg.ConfigJSON = `{"unknown_field":true}`
	_, err = bridge.CollectSource(ctx, badCfg, 0)
	require.ErrorIs(t, err, telemetrybridge.ErrInvalidSource)
	_, err = bridge.CollectAll(ctx, "eng-tb", 0)
	require.ErrorIs(t, err, telemetrybridge.ErrNoSources)
}
