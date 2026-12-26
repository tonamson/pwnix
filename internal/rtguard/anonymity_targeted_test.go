package rtguard

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGuardPushAnonymityTargetedConcurrent(t *testing.T) {
	srv := New(Config{AdminToken: "tok"})
	ts := httptest.NewServer(srv.AdminHandler())
	defer ts.Close()
	client := NewAdminClient(ts.URL, "tok", ts.Client())

	profile := AnonymityProfile{Required: true, Enabled: true, SocksAddr: "172.28.0.2:9050", DNSAddr: "172.28.0.2:5353", SocksUsername: "u1", SocksPassword: "secret-pw"}
	profile2 := profile
	profile2.SocksUsername = "u2"

	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for i := 0; i < 5; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			errs <- client.PushAnonymity(context.Background(), "eng-1", profile, true)
		}()
		go func() {
			defer wg.Done()
			errs <- client.PushAnonymity(context.Background(), "eng-2", profile2, false)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	// Idempotent repeated profile for eng-1 preserved, other engagement intact.
	srv.mu.RLock()
	a1, ok1 := srv.anonymity["eng-1"]
	a2, ok2 := srv.anonymity["eng-2"]
	srv.mu.RUnlock()
	require.True(t, ok1 && ok2)
	require.True(t, a1.require)
	require.Equal(t, "u1", a1.profile.SocksUsername)
	require.Equal(t, "u2", a2.profile.SocksUsername)
	require.False(t, a2.require)

	// Invalid public proxy rejected without echoing the password.
	bad := profile
	bad.SocksAddr = "1.2.3.4:9050"
	bad.SocksPassword = "do-not-leak"
	err := client.PushAnonymity(context.Background(), "eng-1", bad, true)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "do-not-leak")

	// Raw endpoint requires bearer auth.
	req := httptest.NewRequest("POST", "/admin/anonymity", nil)
	rec := httptest.NewRecorder()
	srv.AdminHandler().ServeHTTP(rec, req)
	require.Equal(t, 401, rec.Code)

	// Snapshot JSON keeps the new fields.
	snap, _ := json.Marshal(PolicySnapshot{AnonymityRequired: []string{"eng-1"}})
	require.Contains(t, string(snap), "anonymity_required")
}
