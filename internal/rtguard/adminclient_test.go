package rtguard_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/ratelimit"
	"rtresearch/internal/rtguard"
)

type adminClientRequest struct {
	Method      string
	Path        string
	RawQuery    string
	Auth        string
	ContentType string
	Body        []byte
}

func newAdminClientRecorder(t *testing.T, respond func(w http.ResponseWriter, r *http.Request, rec adminClientRequest)) (*httptest.Server, func() []adminClientRequest) {
	t.Helper()
	var mu sync.Mutex
	var requests []adminClientRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		rec := adminClientRequest{
			Method:      r.Method,
			Path:        r.URL.Path,
			RawQuery:    r.URL.RawQuery,
			Auth:        r.Header.Get("Authorization"),
			ContentType: r.Header.Get("Content-Type"),
			Body:        body,
		}
		mu.Lock()
		requests = append(requests, rec)
		mu.Unlock()
		respond(w, r, rec)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []adminClientRequest {
		mu.Lock()
		defer mu.Unlock()
		out := make([]adminClientRequest, len(requests))
		copy(out, requests)
		return out
	}
}

func TestAdminClientHealth(t *testing.T) {
	ctx := context.Background()
	srv, requests := newAdminClientRecorder(t, func(w http.ResponseWriter, r *http.Request, _ adminClientRequest) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})

	client := &rtguard.AdminClient{BaseURL: srv.URL + "/", Token: "admin-token", HTTP: &http.Client{Timeout: 2 * time.Second}}
	require.NoError(t, client.Health(ctx))

	reqs := requests()
	require.Len(t, reqs, 1)
	require.Equal(t, http.MethodGet, reqs[0].Method)
	require.Equal(t, "/admin/health", reqs[0].Path)
	require.Equal(t, "Bearer admin-token", reqs[0].Auth)
	require.Empty(t, reqs[0].Body)

	// A non-200 response is an error and surfaces the status and error message.
	srvErr, _ := newAdminClientRecorder(t, func(w http.ResponseWriter, r *http.Request, _ adminClientRequest) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
	})
	clientErr := &rtguard.AdminClient{BaseURL: srvErr.URL, Token: "bad"}
	err := clientErr.Health(ctx)
	require.Error(t, err)
	require.Contains(t, err.Error(), "401")
	require.Contains(t, err.Error(), "unauthorized")

	// Missing base URL is rejected before any request.
	require.Error(t, (&rtguard.AdminClient{Token: "t"}).Health(ctx))
}

func TestAdminClientPushPolicy(t *testing.T) {
	ctx := context.Background()
	srv, requests := newAdminClientRecorder(t, func(w http.ResponseWriter, r *http.Request, _ adminClientRequest) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":42}`))
	})

	snapshot := rtguard.PolicySnapshot{
		Version: 42,
		Engagements: map[string]rtguard.EngagementGuard{
			"eng-1": {
				ScopeRules:  []rtguard.ScopeRule{{Type: "domain", Value: "example.com", Ports: "443"}},
				ProxySecret: "proxy-secret",
				RateSettings: ratelimit.Settings{
					DefaultRequestsPerMinute:          5,
					DefaultBurst:                      2,
					DefaultMaxConcurrent:              1,
					DefaultDNSQueriesPerMinute:        5,
					DefaultMaxRequestsPerRunPerDomain: 3,
				},
				RateRules: []ratelimit.Rule{{
					Pattern: "example.com", RequestsPerMinute: 30, Burst: 5,
					MaxConcurrent: 2, DNSQueriesPerMinute: 10,
					MaxRequestsPerRunPerDomain: 7, Enabled: true,
				}},
			},
		},
		Research: map[string]rtguard.EngagementGuard{
			"eng-1": {
				ScopeRules:  []rtguard.ScopeRule{{Type: "domain", Value: "osv.dev"}},
				ProxySecret: "research-secret",
			},
		},
		Cloud: map[string]rtguard.EngagementGuard{
			"eng-1": {
				ScopeRules:  []rtguard.ScopeRule{{Type: "domain", Value: "sts.amazonaws.com", Ports: "443"}},
				ProxySecret: "cloud-secret",
				RateSettings: ratelimit.Settings{
					DefaultRequestsPerMinute: 60,
					DefaultBurst:             10,
					DefaultMaxConcurrent:     2,
				},
			},
		},
		CloudOSINT: map[string]rtguard.EngagementGuard{
			"eng-1": {
				ScopeRules:  []rtguard.ScopeRule{{Type: "domain", Value: "s3.amazonaws.com"}},
				ProxySecret: "cloud-osint-secret",
				RateSettings: ratelimit.Settings{
					DefaultRequestsPerMinute: 60,
					DefaultBurst:             10,
					DefaultMaxConcurrent:     2,
				},
			},
		},
	}

	client := &rtguard.AdminClient{BaseURL: srv.URL, Token: "admin-token"}
	version, err := client.PushPolicy(ctx, snapshot)
	require.NoError(t, err)
	require.Equal(t, int64(42), version)

	reqs := requests()
	require.Len(t, reqs, 1)
	require.Equal(t, http.MethodPost, reqs[0].Method)
	require.Equal(t, "/admin/policy", reqs[0].Path)
	require.Equal(t, "Bearer admin-token", reqs[0].Auth)
	require.True(t, strings.HasPrefix(reqs[0].ContentType, "application/json"))

	var decoded rtguard.PolicySnapshot
	require.NoError(t, json.Unmarshal(reqs[0].Body, &decoded))
	require.Equal(t, snapshot.Version, decoded.Version)
	require.Equal(t, snapshot.Engagements, decoded.Engagements)
	require.Equal(t, snapshot.Research, decoded.Research)
	require.Equal(t, snapshot.Cloud, decoded.Cloud)
	require.Equal(t, snapshot.CloudOSINT, decoded.CloudOSINT)
	var rawBody map[string]any
	require.NoError(t, json.Unmarshal(reqs[0].Body, &rawBody))
	require.Contains(t, rawBody, "cloud")
	require.Contains(t, rawBody, "cloud_osint")

	// Server-side validation errors surface status and error text.
	srvBad, _ := newAdminClientRecorder(t, func(w http.ResponseWriter, r *http.Request, _ adminClientRequest) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid policy snapshot: proxy secret is required"}`))
	})
	_, err = (&rtguard.AdminClient{BaseURL: srvBad.URL, Token: "t"}).PushPolicy(ctx, snapshot)
	require.Error(t, err)
	require.Contains(t, err.Error(), "400")
	require.Contains(t, err.Error(), "proxy secret is required")

	// Malformed success response is an error.
	srvMalformed, _ := newAdminClientRecorder(t, func(w http.ResponseWriter, r *http.Request, _ adminClientRequest) {
		_, _ = w.Write([]byte(`not-json`))
	})
	_, err = (&rtguard.AdminClient{BaseURL: srvMalformed.URL, Token: "t"}).PushPolicy(ctx, snapshot)
	require.Error(t, err)
	require.Contains(t, err.Error(), "decode")

	// Non-200 with empty body still reports the status code.
	srvEmpty, _ := newAdminClientRecorder(t, func(w http.ResponseWriter, r *http.Request, _ adminClientRequest) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	_, err = (&rtguard.AdminClient{BaseURL: srvEmpty.URL, Token: "t"}).PushPolicy(ctx, snapshot)
	require.Error(t, err)
	require.Contains(t, err.Error(), "500")
}

func TestAdminClientAuditSince(t *testing.T) {
	ctx := context.Background()
	entries := []rtguard.AuditEntry{{
		Seq: 6, TsUTC: "2026-12-17T10:00:00.000000000Z", EngagementID: "eng-1",
		Host: "example.com", Method: "GET", Action: "allow", Reason: "forwarded",
		Rule: "domain", Port: 443, Status: 200, WaitMS: 12,
	}}
	srv, requests := newAdminClientRecorder(t, func(w http.ResponseWriter, r *http.Request, _ adminClientRequest) {
		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(map[string]any{
			"entries": entries, "next_seq": int64(6),
		}))
	})

	client := &rtguard.AdminClient{BaseURL: srv.URL, Token: "admin-token"}
	got, nextSeq, err := client.AuditSince(ctx, 5)
	require.NoError(t, err)
	require.Equal(t, int64(6), nextSeq)
	require.Equal(t, entries, got)

	reqs := requests()
	require.Len(t, reqs, 1)
	require.Equal(t, http.MethodGet, reqs[0].Method)
	require.Equal(t, "/admin/audit", reqs[0].Path)
	require.Equal(t, "since=5", reqs[0].RawQuery)
	require.Equal(t, "Bearer admin-token", reqs[0].Auth)

	// Empty entries decode to a non-nil empty slice.
	srvEmpty, _ := newAdminClientRecorder(t, func(w http.ResponseWriter, r *http.Request, _ adminClientRequest) {
		_, _ = w.Write([]byte(`{"entries":null,"next_seq":5}`))
	})
	empty, next, err := (&rtguard.AdminClient{BaseURL: srvEmpty.URL, Token: "t"}).AuditSince(ctx, 5)
	require.NoError(t, err)
	require.NotNil(t, empty)
	require.Empty(t, empty)
	require.Equal(t, int64(5), next)

	// Negative since is rejected before making a request.
	srvCount, requestsCount := newAdminClientRecorder(t, func(w http.ResponseWriter, r *http.Request, _ adminClientRequest) {
		_, _ = w.Write([]byte(`{"entries":[],"next_seq":0}`))
	})
	_, _, err = (&rtguard.AdminClient{BaseURL: srvCount.URL, Token: "t"}).AuditSince(ctx, -1)
	require.Error(t, err)
	require.Empty(t, requestsCount())

	// Non-200 and malformed bodies are errors.
	srvBad, _ := newAdminClientRecorder(t, func(w http.ResponseWriter, r *http.Request, _ adminClientRequest) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid since"}`))
	})
	_, _, err = (&rtguard.AdminClient{BaseURL: srvBad.URL, Token: "t"}).AuditSince(ctx, 0)
	require.Error(t, err)
	require.Contains(t, err.Error(), "invalid since")

	srvMalformed, _ := newAdminClientRecorder(t, func(w http.ResponseWriter, r *http.Request, _ adminClientRequest) {
		_, _ = w.Write([]byte(`{`))
	})
	_, _, err = (&rtguard.AdminClient{BaseURL: srvMalformed.URL, Token: "t"}).AuditSince(ctx, 0)
	require.Error(t, err)
	require.Contains(t, err.Error(), "decode")
}
