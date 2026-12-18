package rtnet_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/rtnet"
)

type adminClientHit struct {
	Method string
	Path   string
	Query  string
	Auth   string
	Body   []byte
}

func newRTNetAdminClientTestServer(t *testing.T, respond func(w http.ResponseWriter, r *http.Request, hit adminClientHit)) (*rtnet.AdminClient, *adminClientHit) {
	t.Helper()
	hit := &adminClientHit{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		h := adminClientHit{
			Method: r.Method,
			Path:   r.URL.Path,
			Query:  r.URL.RawQuery,
			Auth:   r.Header.Get("Authorization"),
			Body:   body,
		}
		*hit = h
		respond(w, r, h)
	}))
	t.Cleanup(srv.Close)
	return rtnet.NewAdminClient(srv.URL+"/", "net-secret", srv.Client()), hit
}

func TestAdminClientHealth(t *testing.T) {
	client, hit := newRTNetAdminClientTestServer(t, func(w http.ResponseWriter, r *http.Request, _ adminClientHit) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"ok","version":3}`)
	})
	require.NoError(t, client.Health(context.Background()))
	require.Equal(t, http.MethodGet, hit.Method)
	require.Equal(t, "/admin/health", hit.Path)
	require.Equal(t, "Bearer net-secret", hit.Auth)

	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"unauthorized", http.StatusUnauthorized, `{"error":"unauthorized"}`, "401"},
		{"conflict", http.StatusConflict, `{"error":"policy version conflict"}`, "conflict"},
		{"server error", http.StatusInternalServerError, `{"error":"policy apply failed"}`, "500"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newRTNetAdminClientTestServer(t, func(w http.ResponseWriter, r *http.Request, _ adminClientHit) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			})
			err := c.Health(context.Background())
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.want)
		})
	}

	empty := rtnet.NewAdminClient("", "tok", nil)
	require.Error(t, empty.Health(context.Background()))
}

func TestAdminClientPushPolicy(t *testing.T) {
	snapshot := rtnet.PolicySnapshot{
		Version: 42,
		Engagements: map[string]rtnet.EngagementNetPolicy{
			"eng-1": {
				SegmentName: "rt-l3-eng-1",
				SegmentID:   "eng-1",
				SegmentCIDR: "172.30.1.0/24",
				Allow: []rtnet.AllowRule{
					{IP: "203.0.113.5", Port: "443", Protocol: "tcp"},
				},
				DNSAllow: []string{"app.example.test"},
				Rate: rtnet.RatePolicy{
					PacketsPerSecond: 100, PacketBurst: 200,
					ConnectionsPerMinute: 60, ConnectionBurst: 10,
					MaxConcurrent: 2, DNSQueriesPerMinute: 60, DNSBurst: 10,
				},
			},
		},
	}
	t.Run("success returns server version and body", func(t *testing.T) {
		client, hit := newRTNetAdminClientTestServer(t, func(w http.ResponseWriter, r *http.Request, _ adminClientHit) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"version":42}`)
		})
		version, err := client.PushPolicy(context.Background(), snapshot)
		require.NoError(t, err)
		require.Equal(t, int64(42), version)
		require.Equal(t, http.MethodPost, hit.Method)
		require.Equal(t, "/admin/policy", hit.Path)
		require.Equal(t, "Bearer net-secret", hit.Auth)
		var decoded rtnet.PolicySnapshot
		require.NoError(t, json.Unmarshal(hit.Body, &decoded))
		require.Equal(t, snapshot.Version, decoded.Version)
		require.Equal(t, snapshot.Engagements["eng-1"].SegmentCIDR, decoded.Engagements["eng-1"].SegmentCIDR)
		require.Equal(t, snapshot.Engagements["eng-1"].Allow, decoded.Engagements["eng-1"].Allow)
	})

	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"unauthorized", http.StatusUnauthorized, `{"error":"unauthorized"}`, "401"},
		{"conflict", http.StatusConflict, `{"error":"policy version conflict"}`, "conflict"},
		{"server error", http.StatusInternalServerError, `{"error":"policy apply failed"}`, "500"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newRTNetAdminClientTestServer(t, func(w http.ResponseWriter, r *http.Request, _ adminClientHit) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			})
			_, err := c.PushPolicy(context.Background(), snapshot)
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.want)
		})
	}

	t.Run("malformed or negative version", func(t *testing.T) {
		for _, body := range []string{`{bad`, `{"version":-1}`, `{}`} {
			c, _ := newRTNetAdminClientTestServer(t, func(w http.ResponseWriter, r *http.Request, _ adminClientHit) {
				_, _ = io.WriteString(w, body)
			})
			_, err := c.PushPolicy(context.Background(), snapshot)
			require.Error(t, err)
		}
	})
}

func TestAdminClientAuditSince(t *testing.T) {
	t.Run("success query and decode", func(t *testing.T) {
		client, hit := newRTNetAdminClientTestServer(t, func(w http.ResponseWriter, r *http.Request, _ adminClientHit) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"entries":[{"seq":4,"engagement_id":"eng-1","action":"allow","reason":"allow_rule","dst_ip":"203.0.113.5","dst_port":"443","protocol":"tcp","packets":2,"bytes":120}],"next_seq":5}`)
		})
		entries, next, err := client.AuditSince(context.Background(), 3)
		require.NoError(t, err)
		require.Equal(t, int64(5), next)
		require.Len(t, entries, 1)
		require.Equal(t, int64(4), entries[0].Seq)
		require.Equal(t, "eng-1", entries[0].EngagementID)
		require.Equal(t, int64(2), entries[0].Packets)
		require.Equal(t, http.MethodGet, hit.Method)
		require.Equal(t, "/admin/audit", hit.Path)
		require.Equal(t, "since=3", hit.Query)
		require.Equal(t, "Bearer net-secret", hit.Auth)
	})

	t.Run("negative since rejected before request", func(t *testing.T) {
		called := false
		client, _ := newRTNetAdminClientTestServer(t, func(w http.ResponseWriter, r *http.Request, _ adminClientHit) {
			called = true
		})
		_, _, err := client.AuditSince(context.Background(), -1)
		require.Error(t, err)
		require.False(t, called)
	})

	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"unauthorized", http.StatusUnauthorized, `{"error":"unauthorized"}`, "401"},
		{"server error", http.StatusInternalServerError, `{"error":"counter read failed"}`, "500"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newRTNetAdminClientTestServer(t, func(w http.ResponseWriter, r *http.Request, _ adminClientHit) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			})
			_, _, err := c.AuditSince(context.Background(), 0)
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.want)
		})
	}

	t.Run("malformed response", func(t *testing.T) {
		c, _ := newRTNetAdminClientTestServer(t, func(w http.ResponseWriter, r *http.Request, _ adminClientHit) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"entries":`)
		})
		_, _, err := c.AuditSince(context.Background(), 0)
		require.Error(t, err)
	})
}

func TestAdminClientRoundTripWithAdminHandler(t *testing.T) {
	var current rtnet.PolicySnapshot
	var applied rtnet.PolicySnapshot
	appliedRegion := func() rtnet.PolicySnapshot { return applied }
	handler := rtnet.NewAdminHandler("net-secret", func() rtnet.PolicySnapshot { return current }, func(s rtnet.PolicySnapshot) error {
		applied = s
		current = s
		return nil
	}, rtnet.AdminOptions{})
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	client := rtnet.NewAdminClient(srv.URL, "net-secret", srv.Client())
	require.NoError(t, client.Health(context.Background()))

	snapshot := rtnet.PolicySnapshot{
		Version: 7,
		Engagements: map[string]rtnet.EngagementNetPolicy{
			"eng-1": {
				SegmentName: "rt-l3-eng-1",
				SegmentID:   "eng-1",
				SegmentCIDR: "172.30.1.0/24",
				Allow:       []rtnet.AllowRule{{IP: "203.0.113.5", Port: "443", Protocol: "tcp"}},
				Rate: rtnet.RatePolicy{
					PacketsPerSecond: 100, PacketBurst: 200,
					ConnectionsPerMinute: 60, ConnectionBurst: 10,
					MaxConcurrent: 2, DNSQueriesPerMinute: 60, DNSBurst: 10,
				},
			},
		},
	}
	version, err := client.PushPolicy(context.Background(), snapshot)
	require.NoError(t, err)
	require.Equal(t, int64(7), version)
	require.Equal(t, int64(7), appliedRegion().Version)
	require.Equal(t, "172.30.1.0/24", applied.Engagements["eng-1"].SegmentCIDR)

	entries, next, err := client.AuditSince(context.Background(), 0)
	require.NoError(t, err)
	require.Empty(t, entries)
	require.Equal(t, int64(0), next)
}

func TestAdminClientHealthRequiresAdminPathAndDefaultsHTTPClient(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		if r.URL.Path == "/health" {
			_, _ = io.WriteString(w, `{"status":"ok"}`)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":"not found"}`)
	}))
	t.Cleanup(srv.Close)

	// nil *http.Client must fall back to the bounded default client and Health
	// must call /admin/health (never the unauthenticated /health alias).
	client := rtnet.NewAdminClient(srv.URL, "net-secret", nil)
	require.Nil(t, client.HTTP)
	err := client.Health(context.Background())
	require.Error(t, err)
	require.Contains(t, err.Error(), "404")
	require.Equal(t, []string{"/admin/health"}, paths)

	// The default client is not installed globally on http.DefaultClient.
	require.Zero(t, http.DefaultClient.Timeout)
}

func TestAdminClientAccepts2xxPolicyAndAuditAndRejects401(t *testing.T) {
	t.Run("created policy response is 2xx", func(t *testing.T) {
		client, hit := newRTNetAdminClientTestServer(t, func(w http.ResponseWriter, r *http.Request, _ adminClientHit) {
			require.Equal(t, http.MethodPost, r.Method)
			require.Equal(t, "/admin/policy", r.URL.Path)
			require.Equal(t, "Bearer net-secret", r.Header.Get("Authorization"))
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"version":9}`)
		})
		version, err := client.PushPolicy(context.Background(), rtnet.PolicySnapshot{Version: 9})
		require.NoError(t, err)
		require.Equal(t, int64(9), version)
		require.Equal(t, http.MethodPost, hit.Method)
	})

	t.Run("unauthorized audit surfaces 401", func(t *testing.T) {
		client, _ := newRTNetAdminClientTestServer(t, func(w http.ResponseWriter, r *http.Request, _ adminClientHit) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"unauthorized"}`)
		})
		_, _, err := client.AuditSince(context.Background(), 0)
		require.Error(t, err)
		require.Contains(t, err.Error(), "401")
	})
}
