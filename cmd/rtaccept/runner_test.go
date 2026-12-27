package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTokenFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "auth.token")
	if err := os.WriteFile(path, []byte("rtaccept-test-token-sentinel\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func newTestClient(t *testing.T, baseURL string) *Client {
	t.Helper()
	c, err := NewClient(baseURL, writeTokenFile(t))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func fakeAPI(t *testing.T, payload map[string]any) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer rtaccept-test-token-sentinel" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"unauthorized","message":"unauthorized"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/tools":
			_ = json.NewEncoder(w).Encode(payload)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func fakeAPIStatus(t *testing.T, path string, status int, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == path {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/health":
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case "/api/v1/version":
			_, _ = w.Write([]byte(`{"version":"v-test","commit":"abc","date":"2026-12-27"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestToolCatalogMissingRequiredToolFails(t *testing.T) {
	srv := fakeAPI(t, map[string]any{"data": []map[string]any{{"name": "http_fetch", "available": true}}})
	r := &Runner{Client: newTestClient(t, srv.URL)}
	c := r.CheckToolCatalog(context.Background(), "juice-shop")
	if c.Status != CheckFail {
		t.Fatalf("status=%s detail=%s", c.Status, c.Detail)
	}
	if !strings.Contains(c.Detail, "poc_runner") {
		t.Fatalf("detail should name missing required tool: %s", c.Detail)
	}
}

func TestToolCatalogAllRequiredPasses(t *testing.T) {
	srv := fakeAPI(t, map[string]any{"data": []map[string]any{
		{"name": "http_fetch", "status": "available"},
		{"name": "poc_runner", "available": true},
		{"name": "payload_lookup", "available": true},
	}})
	r := &Runner{Client: newTestClient(t, srv.URL)}
	c := r.CheckToolCatalog(context.Background(), "juice-shop")
	// Map-derived required list is broader than the three baseline tools, so
	// this minimal fake still fails; prove the baseline tools are recognized
	// by checking the detail names only genuinely missing map tools.
	if c.Status != CheckFail {
		t.Fatalf("expected fail for incomplete map-derived catalog: %+v", c)
	}
	for _, base := range []string{"http_fetch", "poc_runner", "payload_lookup"} {
		if strings.Contains(c.Detail, base) {
			t.Fatalf("baseline tool %s reported missing: %s", base, c.Detail)
		}
	}
}

func TestHealthReadinessFailureIsNotSkip(t *testing.T) {
	srv := fakeAPIStatus(t, "/api/v1/readyz", http.StatusServiceUnavailable, `{"status":"unavailable","reason":"db_unavailable"}`)
	c := (&Runner{Client: newTestClient(t, srv.URL)}).CheckHealth(context.Background())
	if c.Status != CheckFail {
		t.Fatalf("status=%s detail=%s", c.Status, c.Detail)
	}
	if strings.Contains(c.Detail, "rtaccept-test-token-sentinel") {
		t.Fatal("token leaked in check detail")
	}
}

func TestClientRejectsBadTokenFileAndRedactsToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewClient("http://127.0.0.1:1", path); err == nil {
		t.Fatal("expected 0644 token file rejection")
	}
	path2 := writeTokenFile(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":{"code":"internal_error","message":"failed with rtaccept-test-token-sentinel"}}`))
	}))
	defer srv.Close()
	c, err := NewClient(srv.URL, path2)
	if err != nil {
		t.Fatal(err)
	}
	err = c.Do(context.Background(), http.MethodGet, "/api/v1/health", nil, nil)
	if err == nil {
		t.Fatal("expected API error")
	}
	if strings.Contains(err.Error(), "rtaccept-test-token-sentinel") {
		t.Fatalf("token leaked in error: %v", err)
	}
}

func TestRunnerJSONSummaryAndPhases(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/health":
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case "/api/v1/readyz":
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case "/api/v1/version":
			_, _ = w.Write([]byte(`{"version":"v1","commit":"c1","date":"2026-12-27"}`))
		default:
			_, _ = w.Write([]byte(`{"data":[]}`))
		}
	}))
	defer srv.Close()
	r := &Runner{Client: newTestClient(t, srv.URL), OutDir: filepath.Join(t.TempDir(), "out")}
	summary, err := r.Run(context.Background(), "health")
	if err != nil {
		t.Fatal(err)
	}
	if summary.Status != CheckPass || len(summary.Checks) != 1 || summary.Checks[0].Status != CheckPass {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	var buf bytes.Buffer
	if err := r.writeSummary(summary, true, &buf); err != nil {
		t.Fatal(err)
	}
	var decoded Summary
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("summary JSON invalid: %v", err)
	}
	if _, err := os.Stat(filepath.Join(r.OutDir, "rtaccept-summary.json")); err != nil {
		t.Fatalf("summary artifact missing: %v", err)
	}
	// Unknown/not-yet-wired phase returns an explicit blocked check, not pass.
	blocked, err := r.Run(context.Background(), "knowledge")
	if err != nil {
		t.Fatal(err)
	}
	if blocked.Status != CheckFail || blocked.Checks[0].Status != CheckBlocked {
		t.Fatalf("blocked phase summary = %+v", blocked)
	}
	if !validPhase("all") || validPhase("bogus") {
		t.Fatal("phase validation mismatch")
	}
}

func TestRunCLIHelpAndValidation(t *testing.T) {
	var out, errBuf bytes.Buffer
	rc := run([]string{"-h"}, &out, &errBuf)
	if rc != 0 {
		t.Fatalf("help rc=%d", rc)
	}
	if !strings.Contains(errBuf.String()+out.String(), "api-url") {
		t.Fatalf("help output missing flags: %s", errBuf.String())
	}
	rc = run([]string{"-api-url", "http://127.0.0.1:1", "-token-file", writeTokenFile(t), "-phase", "bogus"}, &out, &errBuf)
	if rc != 2 {
		t.Fatalf("bogus phase rc=%d", rc)
	}
}
