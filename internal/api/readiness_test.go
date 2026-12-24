package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/ops"
)

func newTestServerWithReady(report ops.ReadyReport) *Server {
	return New(Deps{
		Auth: NewAuth("readiness-test-token-0123456789abcdef"),
		Ready: func(context.Context) (ops.ReadyReport, error) {
			return report, nil
		},
	})
}

func TestReadyzSanitizesFailure(t *testing.T) {
	s := newTestServerWithReady(ops.ReadyReport{OK: false, Reason: "db_unavailable"})
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("code=%d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "/data") || strings.Contains(rec.Body.String(), "secret") {
		t.Fatalf("readiness leaked internals: %s", rec.Body.String())
	}
	require.JSONEq(t, `{"status":"unavailable","reason":"db_unavailable"}`, rec.Body.String())
	require.Equal(t, "application/json", rec.Header().Get("Content-Type"))
}

func TestReadyzOKAndSanitizedReasons(t *testing.T) {
	for _, reason := range []string{
		"db_unavailable", "schema_mismatch", "data_dir_unwritable", "key_unreadable",
	} {
		t.Run(reason, func(t *testing.T) {
			s := newTestServerWithReady(ops.ReadyReport{OK: false, Reason: reason, SchemaVersion: 30})
			rec := httptest.NewRecorder()
			s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/readyz?token=secret-path", nil))
			require.Equal(t, http.StatusServiceUnavailable, rec.Code)
			var body map[string]any
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
			require.Len(t, body, 2)
			require.Equal(t, "unavailable", body["status"])
			require.Equal(t, reason, body["reason"])
			require.NotContains(t, rec.Body.String(), "/data")
			require.NotContains(t, rec.Body.String(), "secret")
			require.NotContains(t, rec.Body.String(), "goose")
		})
	}

	ok := newTestServerWithReady(ops.ReadyReport{OK: true, SchemaVersion: 30})
	rec := httptest.NewRecorder()
	ok.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/readyz", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	require.JSONEq(t, `{"status":"ok"}`, rec.Body.String())
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
}

func TestReadyzSanitizesUnknownReasonAndErrors(t *testing.T) {
	for _, report := range []ops.ReadyReport{
		{OK: false, Reason: "/data/rt.db: secret"},
		{OK: false, Reason: ""},
	} {
		s := newTestServerWithReady(report)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/readyz", nil))
		require.Equal(t, http.StatusServiceUnavailable, rec.Code)
		require.NotContains(t, rec.Body.String(), "/data")
		require.NotContains(t, rec.Body.String(), "secret")
		require.JSONEq(t, `{"status":"unavailable","reason":"db_unavailable"}`, rec.Body.String())
	}

	s := New(Deps{
		Auth: NewAuth("readiness-test-token-0123456789abcdef"),
		Ready: func(context.Context) (ops.ReadyReport, error) {
			return ops.ReadyReport{}, context.Canceled
		},
	})
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/readyz", nil))
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	require.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	require.NotContains(t, rec.Body.String(), "context canceled")
}

func TestReadyzIsPublicAndHealthRemainsLiveness(t *testing.T) {
	s := newTestServerWithReady(ops.ReadyReport{OK: true})
	h := s.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/health", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	require.JSONEq(t, `{"status":"ok"}`, rec.Body.String())

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/readyz", nil))
	require.Equal(t, http.StatusOK, rec.Code)

	// Wrong method remains safe and does not leak internals.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/readyz", nil))
	require.Contains(t, []int{http.StatusMethodNotAllowed, http.StatusNotFound}, rec.Code)
}
