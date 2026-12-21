package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/rtnet"
	"pwnix/internal/store"
)

type fakeRTNet struct {
	mu         sync.Mutex
	snapshots  []rtnet.PolicySnapshot
	version    int64
	failPush   bool
	failAudit  bool
	entries    []rtnet.AuditEntry
	nextSeq    int64
	auditCalls []int64
}

func (f *fakeRTNet) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/policy", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.failPush {
			http.Error(w, `{"error":"push failed"}`, http.StatusInternalServerError)
			return
		}
		var snap rtnet.PolicySnapshot
		if err := json.NewDecoder(r.Body).Decode(&snap); err != nil {
			http.Error(w, `{"error":"bad json"}`, http.StatusBadRequest)
			return
		}
		f.snapshots = append(f.snapshots, snap)
		f.version++
		_, _ = fmt.Fprintf(w, `{"version":%d}`, f.version)
	})
	mux.HandleFunc("/admin/audit", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
		f.auditCalls = append(f.auditCalls, since)
		if f.failAudit {
			http.Error(w, `{"error":"audit failed"}`, http.StatusInternalServerError)
			return
		}
		entries := []rtnet.AuditEntry{}
		next := since
		for _, e := range f.entries {
			if e.Seq > since {
				entries = append(entries, e)
				if e.Seq > next {
					next = e.Seq
				}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"entries": entries, "next_seq": next})
	})
	mux.HandleFunc("/admin/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	return mux
}

func newGatewayFixture(t *testing.T) (*store.Store, *fakeRTNet, *Controller, *httptest.Server) {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "gw.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	fake := &fakeRTNet{}
	srv := httptest.NewServer(fake.handler())
	t.Cleanup(srv.Close)
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	c := &Controller{Store: st, Admin: rtnet.NewAdminClient(srv.URL, "tok", srv.Client()), Now: func() time.Time { return now }}
	return st, fake, c, srv
}

func samplePolicy(eng, seg, name, cidr string) SegmentPolicy {
	return SegmentPolicy{
		EngagementID: eng, SegmentID: seg, SegmentName: name, SegmentCIDR: cidr,
		Allow: []rtnet.AllowRule{{CIDR: "10.99.0.0/24", Port: "443", Protocol: "tcp"}},
	}
}

func TestGatewayControllerMultiSegmentConcurrencyAndPersistence(t *testing.T) {
	st, fake, c, srv := newGatewayFixture(t)
	ctx := context.Background()
	_, err := c.PushSegment(ctx, samplePolicy("eng-a", "seg-a1", "rt-a-one", "10.10.0.0/24"))
	require.NoError(t, err)
	_, err = c.PushSegment(ctx, samplePolicy("eng-a", "seg-a2", "rt-a-two", "10.20.0.0/24"))
	require.NoError(t, err)
	_, err = c.PushSegment(ctx, samplePolicy("eng-b", "seg-b1", "rt-b-one", "10.30.0.0/24"))
	require.NoError(t, err)
	require.Len(t, fake.snapshots, 3)
	last := fake.snapshots[len(fake.snapshots)-1]
	require.Contains(t, last.Engagements["eng-a"].Segments, "seg-a1")
	require.Contains(t, last.Engagements["eng-a"].Segments, "seg-a2")
	require.Contains(t, last.Engagements["eng-b"].Segments, "seg-b1")
	require.NoError(t, rtnet.ValidateSnapshot(last))

	// Concurrent pushes for independent engagements/segments serialize and
	// preserve every stored policy without clobbering.
	var wg sync.WaitGroup
	specs := []SegmentPolicy{
		samplePolicy("eng-a", "seg-a3", "rt-a-three", "10.40.0.0/24"),
		samplePolicy("eng-b", "seg-b2", "rt-b-two", "10.50.0.0/24"),
		samplePolicy("eng-c", "seg-c1", "rt-c-one", "10.60.0.0/24"),
	}
	errs := make([]error, len(specs))
	for i, sp := range specs {
		wg.Add(1)
		go func(i int, sp SegmentPolicy) {
			defer wg.Done()
			_, errs[i] = c.PushSegment(ctx, sp)
		}(i, sp)
	}
	wg.Wait()
	for _, e := range errs {
		require.NoError(t, e)
	}
	rows, err := st.ListRTNetSegmentPolicies(ctx)
	require.NoError(t, err)
	require.Len(t, rows, 6)
	final := fake.snapshots[len(fake.snapshots)-1]
	for _, want := range [][2]string{{"eng-a", "seg-a3"}, {"eng-b", "seg-b2"}, {"eng-c", "seg-c1"}} {
		require.Contains(t, final.Engagements[want[0]].Segments, want[1])
	}
	require.Contains(t, final.Engagements["eng-a"].Segments, "seg-a1")

	// Restart: new Controller instance reloads persisted policies.
	c2 := &Controller{Store: st, Admin: rtnet.NewAdminClient(srv.URL, "tok", srv.Client()), Now: func() time.Time { return time.Date(2026, 12, 21, 13, 0, 0, 0, time.UTC) }}
	v, err := c2.PushSegment(ctx, samplePolicy("eng-d", "seg-d1", "rt-d-one", "10.70.0.0/24"))
	require.NoError(t, err)
	require.Greater(t, v, int64(0))
	reloaded := fake.snapshots[len(fake.snapshots)-1]
	require.Contains(t, reloaded.Engagements["eng-a"].Segments, "seg-a1")
	require.Contains(t, reloaded.Engagements["eng-c"].Segments, "seg-c1")
	require.Contains(t, reloaded.Engagements["eng-d"].Segments, "seg-d1")
}

func TestGatewayControllerPushFailureRollsBackAndRemoveClears(t *testing.T) {
	st, fake, c, _ := newGatewayFixture(t)
	ctx := context.Background()
	_, err := c.PushSegment(ctx, samplePolicy("eng-a", "seg-a1", "rt-a-one", "10.10.0.0/24"))
	require.NoError(t, err)
	rowsBefore, err := st.ListRTNetSegmentPolicies(ctx)
	require.NoError(t, err)
	require.Len(t, rowsBefore, 1)

	fake.mu.Lock()
	fake.failPush = true
	fake.mu.Unlock()
	_, err = c.PushSegment(ctx, samplePolicy("eng-a", "seg-a2", "rt-a-two", "10.20.0.0/24"))
	require.Error(t, err)
	rows, err := st.ListRTNetSegmentPolicies(ctx)
	require.NoError(t, err)
	require.Len(t, rows, 1, "failed push must not persist a row/version")
	require.Equal(t, "seg-a1", rows[0].SegmentID)
	fake.mu.Lock()
	fake.failPush = false
	fake.mu.Unlock()

	_, err = c.PushSegment(ctx, samplePolicy("eng-a", "seg-a2", "rt-a-two", "10.20.0.0/24"))
	require.NoError(t, err)
	_, err = c.RemoveSegment(ctx, "eng-a", "seg-a1")
	require.NoError(t, err)
	rows, err = st.ListRTNetSegmentPolicies(ctx)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Equal(t, "seg-a2", rows[0].SegmentID)
	last := fake.snapshots[len(fake.snapshots)-1]
	require.NotContains(t, last.Engagements["eng-a"].Segments, "seg-a1")

	// Removing the final policy pushes a cleared no-allow snapshot and deletes
	// the row so no stale allow rules remain live.
	_, err = c.RemoveSegment(ctx, "eng-a", "seg-a2")
	require.NoError(t, err)
	rows, err = st.ListRTNetSegmentPolicies(ctx)
	require.NoError(t, err)
	require.Empty(t, rows)
	last = fake.snapshots[len(fake.snapshots)-1]
	cleared := last.Engagements["eng-a"].Segments["seg-a2"]
	require.Empty(t, cleared.Allow)
	require.Empty(t, last.Engagements["eng-a"].Allow)
}

func TestGatewayControllerDrainAuditCursorAndFailure(t *testing.T) {
	st, fake, c, _ := newGatewayFixture(t)
	ctx := context.Background()
	ts := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-a", Name: "Gateway A", Status: domain.EngagementActive,
		ValidFrom: ts.Add(-time.Hour), ValidTo: ts.Add(time.Hour), CreatedAt: ts, UpdatedAt: ts,
	}))
	fake.mu.Lock()
	fake.entries = []rtnet.AuditEntry{
		{Seq: 1, EngagementID: "eng-a", DstIP: "10.0.0.5", DstPort: "443", Protocol: "tcp", Action: "allow", Reason: "ok"},
		{Seq: 2, EngagementID: "eng-a", DstIP: "10.0.0.6", Action: "deny", Reason: "scope token=supersecret"},
	}
	fake.nextSeq = 2
	fake.mu.Unlock()
	n, err := c.DrainAudit(ctx, "eng-a")
	require.NoError(t, err)
	require.Equal(t, 2, n)
	cursor, err := st.GetRTNetAuditCursor(ctx, "eng-a")
	require.NoError(t, err)
	require.Equal(t, int64(2), cursor)
	events, err := st.ListEventsFiltered(ctx, store.EventFilter{Kind: "network_flow"})
	require.NoError(t, err)
	require.Len(t, events, 2)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, "supersecret")
	}
	// Re-drain with same cursor/entries is a no-op (no duplicates).
	n, err = c.DrainAudit(ctx, "eng-a")
	require.NoError(t, err)
	require.Zero(t, n)
	events, _ = st.ListEventsFiltered(ctx, store.EventFilter{Kind: "network_flow"})
	require.Len(t, events, 2)

	// New entry advances cursor and resumes from persisted cursor after restart.
	fake.mu.Lock()
	fake.entries = append(fake.entries, rtnet.AuditEntry{Seq: 3, EngagementID: "eng-a", Action: "allow", Reason: "new"})
	fake.nextSeq = 3
	fake.mu.Unlock()
	c2 := &Controller{Store: st, Admin: c.Admin, Now: c.Now}
	n, err = c2.DrainAudit(ctx, "eng-a")
	require.NoError(t, err)
	require.Equal(t, 1, n)
	cursor, _ = st.GetRTNetAuditCursor(ctx, "eng-a")
	require.Equal(t, int64(3), cursor)
	require.NoError(t, st.VerifyEventChain(ctx))

	// Audit read failure appends l3_audit_read_failed event and fails closed.
	fake.mu.Lock()
	fake.failAudit = true
	fake.mu.Unlock()
	_, err = c2.DrainAudit(ctx, "eng-a")
	require.Error(t, err)
	failed, err := st.ListEventsFiltered(ctx, store.EventFilter{Kind: "l3_audit_read_failed"})
	require.NoError(t, err)
	require.NotEmpty(t, failed)
}
