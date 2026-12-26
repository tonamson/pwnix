package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func identityTestConfig(t *testing.T, baseURL, action string) config {
	t.Helper()
	credPath := filepath.Join(t.TempDir(), "cred.json")
	require.NoError(t, os.WriteFile(credPath, []byte(`{"client_id":"cid","client_secret":"csecret","access_token":"AT"}`), 0o600))
	return config{
		Action: action, TargetMode: "assigned_sandbox", MaxItems: 5,
		BaseURL: baseURL, Tenant: "tenant-1", Provider: "entra",
		CredentialFile: credPath, SecretOut: filepath.Join(t.TempDir(), "secret-out", "token"),
		RateRPM: 60, RateBurst: 5, MaxRetries: 3,
	}
}

func TestIdentityTokenNeverPersisted(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/oauth2/v2.0/devicecode", r.URL.Path)
		_, _ = w.Write([]byte(`{"access_token":"SENTINEL-IDENTITY-TOKEN-123"}`))
	}))
	defer srv.Close()
	cfg := identityTestConfig(t, srv.URL, "token_devicecode")
	res, err := run(context.Background(), cfg, srv.Client())
	require.NoError(t, err)
	require.True(t, res.CredentialWritten)
	raw, err := os.ReadFile(cfg.SecretOut)
	require.NoError(t, err)
	require.Equal(t, "SENTINEL-IDENTITY-TOKEN-123", string(raw))
	encoded, err := json.Marshal(res)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "SENTINEL-IDENTITY-TOKEN")
}

func TestIdentityRateCapBackoff(t *testing.T) {
	var attempts int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&attempts, 1)
		if n <= 2 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`{"value":[{"id":"u1"},{"id":"u2"}]}`))
	}))
	defer srv.Close()
	var sleeps []time.Duration
	oldSleep := sleepFn
	sleepFn = func(d time.Duration) { sleeps = append(sleeps, d) }
	defer func() { sleepFn = oldSleep }()

	cfg := identityTestConfig(t, srv.URL, "graph_users")
	cfg.MaxRetries = 3
	res, err := run(context.Background(), cfg, srv.Client())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, 200)
	require.Equal(t, 2, res.Count)
	require.EqualValues(t, 3, atomic.LoadInt32(&attempts))
	require.Len(t, sleeps, 2)
	require.Equal(t, time.Second, sleeps[0])
}

func TestIdentityCleanupAttestation(t *testing.T) {
	var deletes int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1.0/applications":
			_, _ = w.Write([]byte(`{"id":"app-42"}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/v1.0/applications/app-42":
			atomic.AddInt32(&deletes, 1)
			w.WriteHeader(http.StatusNotFound) // idempotent cleanup tolerates 404
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()
	cfg := identityTestConfig(t, srv.URL, "oauth_app_register")
	res, err := run(context.Background(), cfg, srv.Client())
	require.NoError(t, err)
	require.Equal(t, int32(1), atomic.LoadInt32(&deletes))
	require.Contains(t, res.CleanupAttestation, "cleanup:deleted:app-42")
	require.False(t, res.CredentialWritten)
}

func TestIdentityMutationFailureCleanupAttestation(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	oldSleep := sleepFn
	sleepFn = func(time.Duration) {}
	defer func() { sleepFn = oldSleep }()
	cfg := identityTestConfig(t, srv.URL, "consent_grant")
	cfg.MaxRetries = 0
	res, err := run(context.Background(), cfg, srv.Client())
	require.Error(t, err)
	require.Equal(t, "cleanup:none_created", res.CleanupAttestation)
}

func TestIdentityConfigValidation(t *testing.T) {
	env := func(key string) string {
		switch key {
		case "PWNIX_IDENTITY_BASE_URL":
			return "https://login.assigned.example"
		case "PWNIX_IDENTITY_TENANT":
			return "tenant-1"
		case "PWNIX_IDENTITY_PROVIDER":
			return "entra"
		}
		return ""
	}
	_, err := loadConfig([]string{"--action", "token_devicecode", "--target-mode", "assigned_sandbox"}, env)
	require.NoError(t, err)
	_, err = loadConfig([]string{"--action", "bogus", "--target-mode", "assigned_sandbox"}, env)
	require.Error(t, err)
	_, err = loadConfig([]string{"--action", "token_devicecode", "--target-mode", "lab"}, env)
	require.Error(t, err)
	badEnv := func(key string) string {
		if key == "PWNIX_IDENTITY_BASE_URL" {
			return "http://login.assigned.example"
		}
		return env(key)
	}
	_, err = loadConfig([]string{"--action", "token_devicecode", "--target-mode", "assigned_sandbox"}, badEnv)
	require.Error(t, err)
	missingEnv := func(key string) string { return "" }
	_, err = loadConfig([]string{"--action", "token_devicecode", "--target-mode", "assigned_sandbox"}, missingEnv)
	require.Error(t, err)
	badSecret := func(key string) string {
		if key == "PWNIX_IDENTITY_SECRET_OUT" {
			return "/tmp/token"
		}
		return env(key)
	}
	_, err = loadConfig([]string{"--action", "token_devicecode", "--target-mode", "assigned_sandbox"}, badSecret)
	require.Error(t, err)
	require.True(t, strings.HasPrefix(env("PWNIX_IDENTITY_BASE_URL"), "https://"))
}
