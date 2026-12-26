package tor_test

import (
	"bytes"
	"context"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/tor"
)

func torEnv(t *testing.T) (*store.Store, *secrets.Sealer) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "tor.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC()
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-tor", Name: "M11", Client: "Partner", ContractRef: "C-M11", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
		Profile: domain.EngagementProfileAPTInternal, Environment: domain.EnvironmentLab,
		CreatedAt: now, UpdatedAt: now,
	}))
	sealer, err := secrets.New(bytes.Repeat([]byte{7}, 32))
	require.NoError(t, err)
	return st, sealer
}

func TestProfileEnsureIdempotent(t *testing.T) {
	st, sealer := torEnv(t)
	ctx := context.Background()
	svc := &tor.ProfileService{Store: st, Sealer: sealer}
	p1, err := svc.Ensure(ctx, "eng-tor")
	require.NoError(t, err)
	require.True(t, p1.Enabled)
	require.Equal(t, 1, p1.CircuitGeneration)
	require.NotEmpty(t, p1.SocksPasswordEncrypted)

	p2, err := svc.Ensure(ctx, "eng-tor")
	require.NoError(t, err)
	require.Equal(t, p1.SocksUsername, p2.SocksUsername)
	require.Equal(t, p1.SocksPasswordEncrypted, p2.SocksPasswordEncrypted)
	require.Equal(t, 1, p2.CircuitGeneration)

	p3, err := svc.Enable(ctx, "eng-tor")
	require.NoError(t, err)
	require.True(t, p3.Enabled)
	require.Equal(t, 1, p3.CircuitGeneration)

	creds, err := svc.Resolve(ctx, "eng-tor")
	require.NoError(t, err)
	require.Equal(t, p1.SocksUsername, creds.Username)
	require.NotEmpty(t, creds.Password)

	rot, err := svc.Rotate(ctx, "eng-tor", nil)
	require.NoError(t, err)
	require.Equal(t, 2, rot.CircuitGeneration)
	require.NotEqual(t, p1.SocksPasswordEncrypted, rot.SocksPasswordEncrypted)

	_, err = svc.Resolve(ctx, "missing")
	require.ErrorIs(t, err, tor.ErrTorProfileRequired)
	// Disabled rows fail closed after Ensure does not overwrite them.
	p := p1
	p.Enabled = false
	require.NoError(t, st.UpsertTorProfile(ctx, p))
	_, err = svc.Resolve(ctx, "eng-tor")
	require.ErrorIs(t, err, tor.ErrTorProfileRequired)
	en, err := svc.Enable(ctx, "eng-tor")
	require.NoError(t, err)
	require.True(t, en.Enabled)
}

func TestControlPasswordLifecycle(t *testing.T) {
	st, sealer := torEnv(t)
	ctx := context.Background()
	svc := &tor.SettingsService{Store: st, Sealer: sealer}
	enabled, err := svc.ControlEnabled(ctx)
	require.NoError(t, err)
	require.True(t, enabled)

	plain, err := svc.GenerateControlPassword(ctx)
	require.NoError(t, err)
	require.Len(t, plain, 64)
	has, err := svc.HasControlPassword(ctx)
	require.NoError(t, err)
	require.True(t, has)
	got, err := svc.ControlPassword(ctx)
	require.NoError(t, err)
	require.Equal(t, plain, got)

	// No plaintext in DB row bytes.
	row, err := st.GetTorSettings(ctx)
	require.NoError(t, err)
	require.NotEqual(t, []byte(plain), row.ControlPasswordEncrypted)

	row.ControlEnabled = false
	row.ControlPasswordEncrypted = nil
	require.NoError(t, st.UpsertTorSettings(ctx, row))
	require.NoError(t, svc.ClearControlPassword(ctx))
	_, err = svc.ControlPassword(ctx)
	require.ErrorIs(t, err, tor.ErrTorControlUnavailable)
	_, err = svc.GenerateControlPassword(ctx)
	require.ErrorIs(t, err, tor.ErrTorControlUnavailable)
}

func TestTorRoundTripperGuards(t *testing.T) {
	rt := tor.NewTorRoundTripper(&tor.Dialer{}, nil, time.Second)
	req, _ := http.NewRequest(http.MethodGet, "https://abc.onion.example/", nil)
	_, err := rt.RoundTrip(req)
	require.Error(t, err, "clearnet rejected by default")

	onion := "https://" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion/"
	req2, _ := http.NewRequest(http.MethodGet, onion, nil)
	_, err = rt.RoundTrip(req2)
	require.ErrorIs(t, err, tor.ErrTorProfileRequired)
	rt.Creds = func(context.Context) (tor.Credentials, error) {
		return tor.Credentials{Username: "u", Password: "p"}, nil
	}
	_, err = rt.RoundTrip(req2)
	require.ErrorIs(t, err, tor.ErrTorUnavailable, "onion must dial via Tor SOCKS, not direct")
	req3, _ := http.NewRequest(http.MethodGet, "http://abc.onion/", nil)
	_, err = rt.RoundTrip(req3)
	require.ErrorIs(t, err, tor.ErrUnsupportedHost)
}
