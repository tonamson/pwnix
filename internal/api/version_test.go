package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/buildinfo"
	"pwnix/internal/ops"
)

func TestVersionEndpointReturnsOnlyBuildInfo(t *testing.T) {
	oldVersion, oldCommit, oldDate := buildinfo.Version, buildinfo.Commit, buildinfo.Date
	t.Cleanup(func() {
		buildinfo.Version, buildinfo.Commit, buildinfo.Date = oldVersion, oldCommit, oldDate
	})
	buildinfo.Version = "v9.8.7-test"
	buildinfo.Commit = "abc123def456"
	buildinfo.Date = "2026-12-24T00:00:00Z"

	s := newTestServerWithReady(ops.ReadyReport{OK: true})
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/version", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))

	var body map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Len(t, body, 3, "version response must contain only version/commit/date: %s", rec.Body.String())
	require.Equal(t, "v9.8.7-test", body["version"])
	require.Equal(t, "abc123def456", body["commit"])
	require.Equal(t, "2026-12-24T00:00:00Z", body["date"])
	require.NotContains(t, rec.Body.String(), "token")
	require.NotContains(t, rec.Body.String(), "secret")
}

func TestVersionEndpointIsPublicAndHasDefaultBuildInfo(t *testing.T) {
	oldVersion, oldCommit, oldDate := buildinfo.Version, buildinfo.Commit, buildinfo.Date
	t.Cleanup(func() {
		buildinfo.Version, buildinfo.Commit, buildinfo.Date = oldVersion, oldCommit, oldDate
	})
	buildinfo.Version, buildinfo.Commit, buildinfo.Date = "dev", "unknown", "unknown"

	s := newTestServerWithReady(ops.ReadyReport{OK: true})
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/version", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	require.JSONEq(t, `{"version":"dev","commit":"unknown","date":"unknown"}`, rec.Body.String())
}
