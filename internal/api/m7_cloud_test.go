package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/cloudbroker"
	"rtresearch/internal/domain"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
)

type m7CloudEnv struct {
	TS     *httptest.Server
	Store  *store.Store
	Token  string
	Broker *cloudbroker.Broker
	Sealer *secrets.Sealer
	Dir    string
}

func newM7CloudEnv(t *testing.T) *m7CloudEnv {
	t.Helper()
	return newM7CloudEnvWithMiddleware(t, nil)
}

func newM7CloudEnvWithMiddleware(t *testing.T, middleware func(http.Handler) http.Handler) *m7CloudEnv {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{5}, 32))
	require.NoError(t, err)
	token, err := LoadOrCreateToken(filepath.Join(dir, "auth.token"))
	require.NoError(t, err)
	broker := cloudbroker.NewBroker(st, sealer)
	handler := New(Deps{Store: st, Sealer: sealer, Auth: NewAuth(token), CloudBroker: broker}).Handler()
	if middleware != nil {
		handler = middleware(handler)
	}
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)
	return &m7CloudEnv{TS: ts, Store: st, Token: token, Broker: broker, Sealer: sealer, Dir: dir}
}

func (e *m7CloudEnv) createEngagement(t *testing.T, name string) string {
	t.Helper()
	return createTestEngagement(t, e.TS, e.Token, map[string]any{"name": name})
}

func (e *m7CloudEnv) createAccount(t *testing.T, engagementID string, body map[string]any) map[string]any {
	t.Helper()
	resp, data := doJSON(t, http.MethodPost, e.TS.URL+"/api/v1/engagements/"+engagementID+"/cloud/accounts", e.Token, body)
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	return decodeObject(t, data)
}

func listEventsByKind(t *testing.T, st *store.Store, kind string) []domain.Event {
	t.Helper()
	events, err := st.ListEventsFiltered(context.Background(), store.EventFilter{Kind: kind})
	require.NoError(t, err)
	return events
}

func assertDBBytesExclude(t *testing.T, dir, secret string) {
	t.Helper()
	checked := 0
	for _, name := range []string{"rt.db", "rt.db-wal", "rt.db-shm"} {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		require.NoError(t, err)
		checked++
		require.NotContains(t, string(raw), secret, "%s must not contain plaintext secret bytes", name)
	}
	require.Positive(t, checked, "expected at least the main database file to exist")
}

var awsTestSecret = map[string]any{
	"access_key_id":     "AKIAIOSFODNN7EXAMPLE",
	"secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
}

func TestM7CloudRoutesRequireAuth(t *testing.T) {
	env := newM7CloudEnv(t)
	cases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/settings/cloud"},
		{http.MethodPut, "/api/v1/settings/cloud"},
		{http.MethodGet, "/api/v1/engagements/some-id/cloud/accounts"},
		{http.MethodPost, "/api/v1/engagements/some-id/cloud/accounts"},
		{http.MethodDelete, "/api/v1/engagements/some-id/cloud/accounts/some-account"},
		{http.MethodGet, "/api/v1/engagements/some-id/cloud/credentials"},
		{http.MethodPost, "/api/v1/engagements/some-id/cloud/credentials"},
		{http.MethodPost, "/api/v1/engagements/some-id/cloud/credentials/some-cred/revoke"},
	}
	for _, tc := range cases {
		resp, data := doJSON(t, tc.method, env.TS.URL+tc.path, "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
		require.Equal(t, "unauthorized", errorCode(t, data))
	}
}

func TestM7CloudRoutesFailClosedWithoutBroker(t *testing.T) {
	ts, _, token, _ := newM2Env(t)
	engagementID := createTestEngagement(t, ts, token, map[string]any{"name": "No broker"})
	cases := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/settings/cloud", nil},
		{http.MethodPut, "/api/v1/settings/cloud", map[string]any{}},
		{http.MethodGet, "/api/v1/engagements/" + engagementID + "/cloud/accounts", nil},
		{http.MethodPost, "/api/v1/engagements/" + engagementID + "/cloud/accounts", map[string]any{}},
		{http.MethodDelete, "/api/v1/engagements/" + engagementID + "/cloud/accounts/some-account", nil},
		{http.MethodGet, "/api/v1/engagements/" + engagementID + "/cloud/credentials", nil},
		{http.MethodPost, "/api/v1/engagements/" + engagementID + "/cloud/credentials", map[string]any{}},
		{http.MethodPost, "/api/v1/engagements/" + engagementID + "/cloud/credentials/some-cred/revoke", nil},
	}
	for _, tc := range cases {
		resp, data := doJSON(t, tc.method, ts.URL+tc.path, token, tc.body)
		require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
		require.Equal(t, "unavailable", errorCode(t, data))
		require.Contains(t, decodeObject(t, data)["error"].(map[string]any)["message"], "cloud broker")
	}
}

func TestM7CloudSettingsDefaultsValidationAndAudit(t *testing.T) {
	env := newM7CloudEnv(t)
	base := env.TS.URL + "/api/v1/settings/cloud"

	// Defaults come from the seeded singleton row.
	resp, data := doJSON(t, http.MethodGet, base, env.Token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	defaults := decodeObject(t, data)
	require.Equal(t, map[string]any{}, defaults["endpoint_allowlist"])
	require.Equal(t, false, defaults["lab_cloud_enabled"])
	require.Equal(t, false, defaults["allow_insecure_lab_endpoints"])
	require.Equal(t, float64(300), defaults["credential_ttl_seconds"])
	require.Equal(t, map[string]any{
		"requests_per_minute": float64(60), "burst": float64(10), "max_concurrent": float64(2),
	}, defaults["rate_limit"])

	valid := map[string]any{
		"endpoint_allowlist": map[string]any{
			"aws":   []string{"sts.amazonaws.com", "https://s3.us-east-1.amazonaws.com"},
			"azure": []string{"management.azure.com"},
		},
		"lab_cloud_enabled":            false,
		"allow_insecure_lab_endpoints": false,
		"credential_ttl_seconds":       120,
		"rate_limit": map[string]any{
			"requests_per_minute": 120, "burst": 20, "max_concurrent": 4,
		},
	}
	resp, data = doJSON(t, http.MethodPut, base, env.Token, valid)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	saved := decodeObject(t, data)
	require.Equal(t, float64(120), saved["credential_ttl_seconds"])
	require.Equal(t, map[string]any{
		"requests_per_minute": float64(120), "burst": float64(20), "max_concurrent": float64(4),
	}, saved["rate_limit"])
	require.Equal(t, map[string]any{
		"aws":   []any{"sts.amazonaws.com", "https://s3.us-east-1.amazonaws.com"},
		"azure": []any{"management.azure.com"},
	}, saved["endpoint_allowlist"])

	resp, data = doJSON(t, http.MethodGet, base, env.Token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, saved["endpoint_allowlist"], decodeObject(t, data)["endpoint_allowlist"])

	mutate := func(change func(map[string]any)) map[string]any {
		body := map[string]any{}
		raw, err := json.Marshal(valid)
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(raw, &body))
		change(body)
		return body
	}
	invalidCases := []struct {
		name string
		body map[string]any
	}{
		{"http endpoint without lab opt-in", mutate(func(b map[string]any) {
			b["endpoint_allowlist"] = map[string]any{"aws": []string{"http://sts.amazonaws.com"}}
		})},
		{"insecure flag without lab cloud", mutate(func(b map[string]any) { b["allow_insecure_lab_endpoints"] = true })},
		{"non-https url scheme", mutate(func(b map[string]any) {
			b["endpoint_allowlist"] = map[string]any{"aws": []string{"ftp://sts.amazonaws.com"}}
		})},
		{"url with userinfo", mutate(func(b map[string]any) {
			b["endpoint_allowlist"] = map[string]any{"aws": []string{"https://user:pass@sts.amazonaws.com"}}
		})},
		{"url with path", mutate(func(b map[string]any) {
			b["endpoint_allowlist"] = map[string]any{"aws": []string{"https://sts.amazonaws.com/admin"}}
		})},
		{"unknown allowlist provider", mutate(func(b map[string]any) {
			b["endpoint_allowlist"] = map[string]any{"oracle": []string{"example.com"}}
		})},
		{"allowlist not an object", mutate(func(b map[string]any) { b["endpoint_allowlist"] = []string{"aws"} })},
		{"ttl too small", mutate(func(b map[string]any) { b["credential_ttl_seconds"] = 29 })},
		{"ttl too large", mutate(func(b map[string]any) { b["credential_ttl_seconds"] = 3601 })},
		{"rate rpm low", mutate(func(b map[string]any) {
			b["rate_limit"] = map[string]any{"requests_per_minute": 0, "burst": 10, "max_concurrent": 2}
		})},
		{"rate rpm high", mutate(func(b map[string]any) {
			b["rate_limit"] = map[string]any{"requests_per_minute": 601, "burst": 10, "max_concurrent": 2}
		})},
		{"rate burst high", mutate(func(b map[string]any) {
			b["rate_limit"] = map[string]any{"requests_per_minute": 60, "burst": 101, "max_concurrent": 2}
		})},
		{"rate concurrent high", mutate(func(b map[string]any) {
			b["rate_limit"] = map[string]any{"requests_per_minute": 60, "burst": 10, "max_concurrent": 17}
		})},
		{"missing rate limit", mutate(func(b map[string]any) { delete(b, "rate_limit") })},
	}
	for _, tc := range invalidCases {
		resp, data := doJSON(t, http.MethodPut, base, env.Token, tc.body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, tc.name+": "+string(data))
		require.Equal(t, "bad_request", errorCode(t, data), tc.name)
	}

	// Unknown top-level fields are rejected (strict decoding).
	unknown := mutate(func(b map[string]any) { b["secret"] = "nope" })
	resp, data = doJSON(t, http.MethodPut, base, env.Token, unknown)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// Lab-cloud insecure opt-in accepts an explicitly allowlisted http host.
	lab := mutate(func(b map[string]any) {
		b["endpoint_allowlist"] = map[string]any{"aws": []string{"http://lab-cloud:4566"}}
		b["lab_cloud_enabled"] = true
		b["allow_insecure_lab_endpoints"] = true
	})
	resp, data = doJSON(t, http.MethodPut, base, env.Token, lab)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	events := listEventsByKind(t, env.Store, cloudAuditSettingsUpdated)
	require.Len(t, events, 2) // two successful updates; failed ones never audit
	for _, event := range events {
		require.NotContains(t, event.PayloadJSON, "wJalrXUtnFEMI")
		require.NotContains(t, event.PayloadJSON, "secret")
	}
	require.Contains(t, events[1].PayloadJSON, `"lab_cloud_enabled":true`)
	require.Contains(t, events[1].PayloadJSON, `"allow_insecure_lab_endpoints":true`)
}

func TestM7CloudSettingsPersistsExplicitEmptyAllowlist(t *testing.T) {
	env := newM7CloudEnv(t)
	base := env.TS.URL + "/api/v1/settings/cloud"
	body := map[string]any{
		"endpoint_allowlist":           map[string]any{"aws": []string{}},
		"lab_cloud_enabled":            false,
		"allow_insecure_lab_endpoints": false,
		"credential_ttl_seconds":       300,
		"rate_limit": map[string]any{
			"requests_per_minute": 60, "burst": 10, "max_concurrent": 2,
		},
	}
	resp, data := doJSON(t, http.MethodPut, base, env.Token, body)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, map[string]any{"aws": []any{}}, decodeObject(t, data)["endpoint_allowlist"])

	resp, data = doJSON(t, http.MethodGet, base, env.Token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, map[string]any{"aws": []any{}}, decodeObject(t, data)["endpoint_allowlist"])
}

func TestM7CloudSettingsPersistenceFailureIsGeneric500(t *testing.T) {
	env := newM7CloudEnv(t)
	base := env.TS.URL + "/api/v1/settings/cloud"
	require.NoError(t, env.Store.Close())
	body := map[string]any{
		"endpoint_allowlist":           map[string]any{},
		"lab_cloud_enabled":            false,
		"allow_insecure_lab_endpoints": false,
		"credential_ttl_seconds":       300,
		"rate_limit": map[string]any{
			"requests_per_minute": 60, "burst": 10, "max_concurrent": 2,
		},
	}
	resp, data := doJSON(t, http.MethodPut, base, env.Token, body)
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode, string(data))
	require.Equal(t, "internal_error", errorCode(t, data))
	require.Contains(t, string(data), "internal server error")
	for _, leak := range []string{"database is closed", "sql", "cloud_settings", "endpoint_allowlist_json"} {
		require.NotContains(t, string(data), leak)
	}
}

func TestM7CloudAccountsCRUDValidationAndAudit(t *testing.T) {
	env := newM7CloudEnv(t)
	engagementID := env.createEngagement(t, "Cloud accounts")
	otherEngagementID := env.createEngagement(t, "Other engagement")
	base := env.TS.URL + "/api/v1/engagements/" + engagementID + "/cloud/accounts"

	// Unknown engagement is a 404 before any broker work.
	resp, data := doJSON(t, http.MethodGet, env.TS.URL+"/api/v1/engagements/missing/cloud/accounts", env.Token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	invalid := []map[string]any{
		{"provider": "oracle", "account_id": "123"},
		{"provider": "aws", "account_id": ""},
		{"provider": "aws", "account_id": " 123456789012 "},
		{"provider": "aws", "account_id": "123456789012", "regions": []string{"us-east-1", "us-east-1"}},
		// Broker display_name validation errors must map to 400, not 500.
		{"provider": "aws", "account_id": "123456789012", "display_name": strings.Repeat("a", 257)},
		{"provider": "aws", "account_id": "123456789012", "display_name": "bad\u0001name"},
	}
	for _, body := range invalid {
		resp, data := doJSON(t, http.MethodPost, base, env.Token, body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	}

	created := env.createAccount(t, engagementID, map[string]any{
		"provider":     "aws",
		"account_id":   "123456789012",
		"display_name": "Prod read-only",
		"regions":      []string{"us-east-1", "eu-west-1"},
	})
	require.NotEmpty(t, created["id"])
	require.Equal(t, "aws", created["provider"])
	require.Equal(t, true, created["enabled"])

	// Duplicate provider/account ID is a conflict.
	resp, data = doJSON(t, http.MethodPost, base, env.Token, map[string]any{
		"provider": "aws", "account_id": "123456789012",
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "conflict", errorCode(t, data))

	resp, data = doJSON(t, http.MethodGet, base, env.Token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var list struct {
		Data []domain.CloudAccount `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &list))
	require.Len(t, list.Data, 1)
	require.Equal(t, []string{"us-east-1", "eu-west-1"}, list.Data[0].Regions)

	accountID := created["id"].(string)
	// Account of another engagement cannot be deleted through this engagement.
	resp, data = doJSON(t, http.MethodDelete, env.TS.URL+"/api/v1/engagements/"+otherEngagementID+"/cloud/accounts/"+accountID, env.Token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodDelete, base+"/missing", env.Token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	resp, _ = doJSON(t, http.MethodDelete, base+"/"+accountID, env.Token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode)

	resp, data = doJSON(t, http.MethodGet, base, env.Token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var empty struct {
		Data []domain.CloudAccount `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &empty))
	require.Empty(t, empty.Data)

	require.Len(t, listEventsByKind(t, env.Store, cloudAuditAccountAdded), 1)
	require.Len(t, listEventsByKind(t, env.Store, cloudAuditAccountDeleted), 1)
}

func TestM7CloudCredentialsMaskedWriteOnlyAndAudit(t *testing.T) {
	env := newM7CloudEnv(t)
	engagementID := env.createEngagement(t, "Cloud credentials")
	otherEngagementID := env.createEngagement(t, "Other credentials")
	account := env.createAccount(t, engagementID, map[string]any{
		"provider": "aws", "account_id": "123456789012", "regions": []string{"us-east-1"},
	})
	accountID := account["id"].(string)
	base := env.TS.URL + "/api/v1/engagements/" + engagementID + "/cloud/credentials"

	// Invalid secret shapes are rejected without echoing values.
	badSecrets := []map[string]any{
		{"cloud_account_id": accountID, "credential_type": "access_key", "secret": map[string]any{"access_key_id": "AKIAIOSFODNN7EXAMPLE"}},
		{"cloud_account_id": accountID, "credential_type": "access_key", "secret": map[string]any{"access_key_id": awsTestSecret["access_key_id"], "secret_access_key": awsTestSecret["secret_access_key"], "unknown": "x"}},
		{"cloud_account_id": accountID, "credential_type": "client_secret", "secret": awsTestSecret},
		{"cloud_account_id": accountID, "credential_type": "access_key", "secret": awsTestSecret, "metadata": map[string]any{"password": "hunter2"}},
	}
	for _, body := range badSecrets {
		resp, data := doJSON(t, http.MethodPost, base, env.Token, body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
		require.NotContains(t, string(data), "wJalrXUtnFEMI")
		require.NotContains(t, string(data), "AKIAIOSFODNN7EXAMPLE")
	}

	// Credential for an account of another engagement is a conflict.
	resp, data := doJSON(t, http.MethodPost, env.TS.URL+"/api/v1/engagements/"+otherEngagementID+"/cloud/credentials", env.Token, map[string]any{
		"cloud_account_id": accountID, "credential_type": "access_key", "secret": awsTestSecret,
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))

	resp, data = doJSON(t, http.MethodPost, base, env.Token, map[string]any{
		"cloud_account_id": accountID,
		"label":            "prod read-only",
		"credential_type":  "access_key",
		"secret":           awsTestSecret,
		"metadata":         map[string]any{"owner": "red-team"},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	created := decodeObject(t, data)
	credentialID := created["id"].(string)
	require.NotEmpty(t, credentialID)
	require.Equal(t, true, created["secret_set"])
	require.Equal(t, "****", created["secret_masked"])
	require.NotContains(t, string(data), "wJalrXUtnFEMI")
	require.NotContains(t, string(data), "AKIAIOSFODNN7EXAMPLE")
	require.NotContains(t, string(data), "secret_encrypted")
	require.NotContains(t, string(data), "secret_access_key")

	// Masked list never decrypts or echoes ciphertext/plaintext.
	resp, data = doJSON(t, http.MethodGet, base, env.Token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var masked []cloudbroker.MaskedCredential
	var envelope struct {
		Data []cloudbroker.MaskedCredential `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &envelope))
	masked = envelope.Data
	require.Len(t, masked, 1)
	require.Equal(t, "****", masked[0].SecretMasked)
	require.True(t, masked[0].SecretSet)
	require.NotContains(t, string(data), "wJalrXUtnFEMI")
	require.NotContains(t, string(data), "AKIAIOSFODNN7EXAMPLE")

	// Database bytes and the sealed column never contain plaintext.
	assertDBBytesExclude(t, env.Dir, "wJalrXUtnFEMI")
	assertDBBytesExclude(t, env.Dir, "AKIAIOSFODNN7EXAMPLE")
	stored, err := env.Store.GetCloudCredential(context.Background(), credentialID)
	require.NoError(t, err)
	require.NotEmpty(t, stored.SecretEncrypted)
	require.NotContains(t, string(stored.SecretEncrypted), "wJalrXUtnFEMI")
	opened, err := env.Sealer.Open(stored.SecretEncrypted)
	require.NoError(t, err)
	require.Contains(t, string(opened), "wJalrXUtnFEMI")

	// Audit carries identifiers only, never the secret.
	added := listEventsByKind(t, env.Store, cloudAuditCredentialAdded)
	require.Len(t, added, 1)
	require.Contains(t, added[0].PayloadJSON, credentialID)
	require.NotContains(t, added[0].PayloadJSON, "wJalrXUtnFEMI")
	require.NotContains(t, added[0].PayloadJSON, "AKIAIOSFODNN7EXAMPLE")

	// Revoke is scoped to the engagement and idempotent.
	resp, data = doJSON(t, http.MethodPost, env.TS.URL+"/api/v1/engagements/"+otherEngagementID+"/cloud/credentials/"+credentialID+"/revoke", env.Token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, base+"/missing/revoke", env.Token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, base+"/"+credentialID+"/revoke", env.Token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "revoked", decodeObject(t, data)["status"])
	revoked, err := env.Store.GetCloudCredential(context.Background(), credentialID)
	require.NoError(t, err)
	require.Equal(t, domain.CloudCredentialStatusRevoked, revoked.Status)
	revokedAt := revoked.RevokedAt
	revokedEvents := listEventsByKind(t, env.Store, cloudAuditCredentialRevoked)
	require.Len(t, revokedEvents, 1)
	require.NotContains(t, revokedEvents[0].PayloadJSON, "wJalrXUtnFEMI")

	// Repeating revoke through the API succeeds idempotently and preserves
	// revoked_at; the repeated operator request is still audited without secrets.
	resp, data = doJSON(t, http.MethodPost, base+"/"+credentialID+"/revoke", env.Token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "revoked", decodeObject(t, data)["status"])
	revokedAgain, err := env.Store.GetCloudCredential(context.Background(), credentialID)
	require.NoError(t, err)
	require.Equal(t, domain.CloudCredentialStatusRevoked, revokedAgain.Status)
	require.True(t, revokedAt.Equal(revokedAgain.RevokedAt))
	revokedEvents = listEventsByKind(t, env.Store, cloudAuditCredentialRevoked)
	require.Len(t, revokedEvents, 2)
	for _, event := range revokedEvents {
		require.NotContains(t, event.PayloadJSON, "wJalrXUtnFEMI")
	}
}

func TestM7CloudErrorMappingEncryptionFailureIs500(t *testing.T) {
	rec := httptest.NewRecorder()
	writeCloudAPIErr(rec, errors.New("encrypt cloud credential failed"))
	require.Equal(t, http.StatusInternalServerError, rec.Code)
	data := rec.Body.Bytes()
	require.Equal(t, "internal_error", errorCode(t, data))
	require.Contains(t, string(data), "internal server error")
	require.NotContains(t, string(data), "encrypt")
	require.NotContains(t, string(data), "cloud credential")
}

func TestM7CloudCredentialRequestBodyAbsentFromRequestLogs(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	env := newM7CloudEnvWithMiddleware(t, RequestLoggingMiddleware(logger))
	engagementID := env.createEngagement(t, "Log redaction")
	account := env.createAccount(t, engagementID, map[string]any{
		"provider": "aws", "account_id": "123456789012",
	})

	resp, data := doJSON(t, http.MethodPost, env.TS.URL+"/api/v1/engagements/"+engagementID+"/cloud/credentials", env.Token, map[string]any{
		"cloud_account_id": account["id"], "label": "logged", "credential_type": "access_key", "secret": awsTestSecret,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))

	out := logs.String()
	require.Contains(t, out, `"method":"POST"`)
	require.Contains(t, out, `"path":"/api/v1/engagements/`+engagementID+`/cloud/credentials"`)
	require.Contains(t, out, `"status":201`)
	for _, forbidden := range []string{
		"wJalrXUtnFEMI", "AKIAIOSFODNN7EXAMPLE", "secret_access_key", "access_key_id", `"body"`,
	} {
		require.NotContains(t, out, forbidden, "request logs must never contain %q", forbidden)
	}
}

func TestM7CloudPolicyPassthrough(t *testing.T) {
	env := newM7CloudEnv(t)
	engagementID := env.createEngagement(t, "Policy passthrough")
	base := env.TS.URL + "/api/v1/engagements/" + engagementID + "/policy"

	body := map[string]any{
		"approval_mode":           "risk_based",
		"passive_sources_enabled": []string{},
		"allowed_packs_tools":     []string{},
		"max_rate_per_min":        0,
		"default_budget_tokens":   0,
		"cloud_enabled":           true,
		"phase3_enabled":          true,
		"lab_profiles":            []string{"lab-cloud", "lab-isolated"},
	}
	resp, data := doJSON(t, http.MethodPut, base, env.Token, body)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, true, decodeObject(t, data)["cloud_enabled"])
	require.Equal(t, true, decodeObject(t, data)["phase3_enabled"])

	resp, data = doJSON(t, http.MethodGet, base, env.Token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	policy := decodeObject(t, data)
	require.Equal(t, true, policy["cloud_enabled"])
	require.Equal(t, true, policy["phase3_enabled"])
	require.Equal(t, []any{"lab-cloud", "lab-isolated"}, policy["lab_profiles"])

	body["lab_profiles"] = []string{"lab-unknown"}
	resp, data = doJSON(t, http.MethodPut, base, env.Token, body)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Contains(t, string(data), "lab-unknown")
}

func TestRequestLoggingMiddlewarePreservesStreamingAndSkipsQuery(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	handler := RequestLoggingMiddleware(logger)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		require.True(t, ok, "middleware must preserve http.Flusher for SSE")
		_, err := w.Write([]byte("ok"))
		require.NoError(t, err)
		flusher.Flush()
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/stream?token=SUPERSECRET", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	out := logs.String()
	require.Contains(t, out, `"path":"/api/v1/stream"`)
	require.NotContains(t, out, "SUPERSECRET")
	require.NotContains(t, out, "token=")
	require.True(t, strings.Contains(out, `"status":200`))
}
