package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/rtnet"
	"pwnix/internal/store"
	"pwnix/internal/vault"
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

type gatewayAdminFake struct {
	mu        sync.Mutex
	snapshots []rtnet.PolicySnapshot
	version   int64
	failNext  bool
	failAudit bool
	audit     []rtnet.AuditEntry
	nextSeq   int64
	since     []int64
}

func (f *gatewayAdminFake) handler(t *testing.T) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/admin/policy":
			if f.failNext {
				f.failNext = false
				http.Error(w, "push failed", http.StatusInternalServerError)
				return
			}
			var snap rtnet.PolicySnapshot
			if err := json.NewDecoder(r.Body).Decode(&snap); err != nil {
				http.Error(w, "bad snapshot", http.StatusBadRequest)
				return
			}
			if err := rtnet.ValidateSnapshot(snap); err != nil {
				http.Error(w, "invalid snapshot: "+err.Error(), http.StatusBadRequest)
				return
			}
			if snap.Version <= f.version {
				http.Error(w, "version conflict", http.StatusConflict)
				return
			}
			f.version = snap.Version
			f.snapshots = append(f.snapshots, snap)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]int64{"version": f.version})
		case r.Method == http.MethodGet && r.URL.Path == "/admin/audit":
			var since int64
			_, _ = strings.CutPrefix(r.URL.Query().Get("since"), "")
			_ = json.Unmarshal([]byte(r.URL.Query().Get("since")), &since)
			f.since = append(f.since, since)
			if f.failAudit {
				http.Error(w, "audit failed", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"entries": f.audit, "next_seq": f.nextSeq})
		default:
			http.NotFound(w, r)
		}
	})
}

func newGatewayWS2Fixture(t *testing.T) (*store.Store, *gatewayAdminFake, *httptest.Server, *Controller) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "gw.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	for _, id := range []string{"eng-a", "eng-b"} {
		require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
			ID: id, Name: id, Status: domain.EngagementActive,
			ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now,
		}))
	}
	fake := &gatewayAdminFake{}
	srv := httptest.NewServer(fake.handler(t))
	t.Cleanup(srv.Close)
	c := &Controller{
		Store: st, Admin: rtnet.NewAdminClient(srv.URL, "tok", srv.Client()),
		Redactor: vault.NewRedactor(), Now: func() time.Time { return now },
	}
	return st, fake, srv, c
}

func segPol(engagementID, segmentID, name, cidr string, allow []rtnet.AllowRule) SegmentPolicy {
	return SegmentPolicy{
		EngagementID: engagementID, SegmentID: segmentID, SegmentName: name, SegmentCIDR: cidr,
		Allow: allow, Exclude: []string{}, DNSAllow: []string{},
	}
}

func TestGatewayControllerMultiSegmentPersistenceAndRestart(t *testing.T) {
	ctx := context.Background()
	st, fake, _, c := newGatewayWS2Fixture(t)
	allow1 := []rtnet.AllowRule{{CIDR: "10.10.0.0/24", Port: "445", Protocol: "tcp"}}
	allow2 := []rtnet.AllowRule{{CIDR: "10.20.0.0/24", Port: "443", Protocol: "tcp"}}

	v1, err := c.PushSegment(ctx, segPol("eng-a", "seg-1", "rt-lab-a1", "10.10.0.0/24", allow1))
	require.NoError(t, err)
	require.Equal(t, int64(1), v1)
	v2, err := c.PushSegment(ctx, segPol("eng-a", "seg-2", "rt-lab-a2", "10.20.0.0/24", allow2))
	require.NoError(t, err)
	require.Equal(t, int64(2), v2)
	v3, err := c.PushSegment(ctx, segPol("eng-b", "seg-1", "rt-lab-b1", "10.30.0.0/24", nil))
	require.NoError(t, err)
	require.Equal(t, int64(3), v3)

	// Every push includes the complete merged snapshot with all engagements
	// and segments preserved (no clobbering).
	require.Len(t, fake.snapshots, 3)
	last := fake.snapshots[len(fake.snapshots)-1]
	require.Equal(t, int64(3), last.Version)
	require.Len(t, last.Engagements, 2)
	a := last.Engagements["eng-a"]
	require.Len(t, a.Segments, 2)
	require.Equal(t, []rtnet.AllowRule{allow1[0]}, a.Segments["seg-1"].Allow)
	require.Equal(t, []rtnet.AllowRule{allow2[0]}, a.Segments["seg-2"].Allow)
	b := last.Engagements["eng-b"]
	require.Len(t, b.Segments, 1)
	require.Equal(t, "rt-lab-b1", b.Segments["seg-1"].SegmentName)

	// Concurrent pushes for independent engagement/segments serialize and
	// preserve every policy.
	var wg sync.WaitGroup
	errs := make([]error, 4)
	policies := []SegmentPolicy{
		segPol("eng-a", "seg-1", "rt-lab-a1", "10.10.0.0/24", allow1),
		segPol("eng-a", "seg-2", "rt-lab-a2", "10.20.0.0/24", allow2),
		segPol("eng-b", "seg-1", "rt-lab-b1", "10.30.0.0/24", nil),
		segPol("eng-b", "seg-2", "rt-lab-b2", "10.31.0.0/24", []rtnet.AllowRule{{CIDR: "10.31.0.0/24", Port: "8080", Protocol: "udp"}}),
	}
	for i, p := range policies {
		wg.Add(1)
		go func(i int, p SegmentPolicy) {
			defer wg.Done()
			_, errs[i] = c.PushSegment(ctx, p)
		}(i, p)
	}
	wg.Wait()
	for i, err := range errs {
		require.NoError(t, err, i)
	}
	all, err := st.ListRTNetSegmentPolicies(ctx)
	require.NoError(t, err)
	require.Len(t, all, 4)
	final := fake.snapshots[len(fake.snapshots)-1]
	require.Len(t, final.Engagements["eng-a"].Segments, 2)
	require.Len(t, final.Engagements["eng-b"].Segments, 2)

	// Push failure leaves stored policies/version intact and last-good snapshot
	// authoritative.
	beforeRows, err := st.ListRTNetSegmentPolicies(ctx)
	require.NoError(t, err)
	beforeSnaps := len(fake.snapshots)
	fake.failNext = true
	_, err = c.PushSegment(ctx, segPol("eng-a", "seg-1", "rt-lab-a1", "10.10.0.0/24", nil))
	require.Error(t, err)
	afterRows, err := st.ListRTNetSegmentPolicies(ctx)
	require.NoError(t, err)
	require.Equal(t, len(beforeRows), len(afterRows))
	require.Len(t, fake.snapshots, beforeSnaps)
	row, err := st.GetRTNetSegmentPolicy(ctx, "eng-a", "seg-1")
	require.NoError(t, err)
	require.Equal(t, []rtnet.AllowRule{allow1[0]}, func() []rtnet.AllowRule {
		var stored SegmentPolicy
		require.NoError(t, json.Unmarshal([]byte(row.PolicyJSON), &stored))
		return stored.Allow
	}())

	// Restart/reload from DB preserves policies and version continuity.
	c2 := &Controller{Store: st, Admin: c.Admin, Redactor: vault.NewRedactor(), Now: c.Now}
	vNext, err := c2.PushSegment(ctx, segPol("eng-b", "seg-2", "rt-lab-b2", "10.31.0.0/24", nil))
	require.NoError(t, err)
	require.Greater(t, vNext, int64(4))
	require.Len(t, fake.snapshots[len(fake.snapshots)-1].Engagements, 2)

	// RemoveSegment removes only the requested segment and pushes a merged
	// snapshot; removing the final segment clears allow rules without stale
	// live allow entries.
	_, err = c2.RemoveSegment(ctx, "eng-a", "seg-2")
	require.NoError(t, err)
	snap := fake.snapshots[len(fake.snapshots)-1]
	_, hasA2 := snap.Engagements["eng-a"].Segments["seg-2"]
	require.False(t, hasA2)
	require.Contains(t, snap.Engagements["eng-a"].Segments, "seg-1")
	require.Contains(t, snap.Engagements["eng-b"].Segments, "seg-1")

	_, err = c2.RemoveSegment(ctx, "eng-b", "seg-1")
	require.NoError(t, err)
	_, err = c2.RemoveSegment(ctx, "eng-b", "seg-2")
	require.NoError(t, err)
	// Now only eng-a:seg-1 remains; remove it -> cleared allow snapshot.
	_, err = c2.RemoveSegment(ctx, "eng-a", "seg-1")
	require.NoError(t, err)
	finalClear := fake.snapshots[len(fake.snapshots)-1]
	require.Empty(t, finalClear.Engagements["eng-a"].Segments["seg-1"].Allow)
	all, err = st.ListRTNetSegmentPolicies(ctx)
	require.NoError(t, err)
	require.Empty(t, all)
	_, err = c2.RemoveSegment(ctx, "eng-a", "seg-1")
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestGatewayControllerValidationAndErrors(t *testing.T) {
	ctx := context.Background()
	_, fake, _, c := newGatewayWS2Fixture(t)
	for _, tc := range []struct {
		name string
		p    SegmentPolicy
	}{
		{"invalid engagement id", segPol("eng/a", "seg-1", "n", "10.10.0.0/24", nil)},
		{"invalid segment id", segPol("eng-a", "seg 1", "n", "10.10.0.0/24", nil)},
		{"missing name", segPol("eng-a", "seg-1", "", "10.10.0.0/24", nil)},
		{"missing cidr", segPol("eng-a", "seg-1", "n", "", nil)},
		{"protocol any rejected", segPol("eng-a", "seg-1", "n", "10.10.0.0/24", []rtnet.AllowRule{{CIDR: "10.10.0.0/24", Port: "80", Protocol: "any"}})},
		{"missing port rejected", segPol("eng-a", "seg-1", "n", "10.10.0.0/24", []rtnet.AllowRule{{CIDR: "10.10.0.0/24", Port: "", Protocol: "tcp"}})},
		{"invalid cidr", segPol("eng-a", "seg-1", "n", "not-a-cidr", nil)},
		{"unspecified cidr", segPol("eng-a", "seg-1", "n", "0.0.0.0/0", nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := c.PushSegment(ctx, tc.p)
			require.Error(t, err, tc.name)
			require.Empty(t, fake.snapshots, tc.name)
		})
	}
	// Seed a valid segment so the overlap case above is meaningful for later
	// overlap checks.
	_, err := c.PushSegment(ctx, segPol("eng-a", "seg-1", "n1", "10.10.0.0/24", nil))
	require.NoError(t, err)
	_, err = c.PushSegment(ctx, segPol("eng-a", "seg-2", "n2", "10.10.0.128/25", nil))
	require.Error(t, err)

	// Missing dependencies fail closed.
	_, err = (&Controller{}).PushSegment(ctx, segPol("eng-a", "seg-1", "n1", "10.10.0.0/24", nil))
	require.Error(t, err)
	_, err = (&Controller{Store: c.Store}).PushSegment(ctx, segPol("eng-a", "seg-1", "n1", "10.10.0.0/24", nil))
	require.Error(t, err)
	_, err = c.RemoveSegment(ctx, "eng/a", "seg-1")
	require.Error(t, err)
}

func TestGatewayControllerAuditCursorAndFailure(t *testing.T) {
	ctx := context.Background()
	st, fake, _, c := newGatewayWS2Fixture(t)
	base := time.Date(2026, 12, 21, 12, 30, 0, 0, time.UTC)
	fake.audit = []rtnet.AuditEntry{
		{Seq: 1, EngagementID: "eng-a", Segment: "seg-1", DstIP: "10.10.0.5", DstPort: "445", Protocol: "tcp", Action: "allow", Reason: "allowed rule=allow-1"},
		{Seq: 2, EngagementID: "eng-a", Segment: "seg-1", DstIP: "10.10.0.6", DstPort: "80", Protocol: "tcp", Action: "deny", Reason: "denied password=superSecret123"},
		{Seq: 3, EngagementID: "eng-b", Segment: "seg-b", DstIP: "10.20.0.5", Action: "allow", Reason: "other engagement"},
	}
	fake.nextSeq = 3
	c.Now = func() time.Time { return base }
	n, err := c.DrainAudit(ctx, "eng-a")
	require.NoError(t, err)
	require.Equal(t, 2, n)
	require.Equal(t, []int64{0}, fake.since)
	cursor, err := st.GetRTNetAuditCursor(ctx, "eng-a")
	require.NoError(t, err)
	require.Equal(t, int64(3), cursor)
	evs, err := st.ListEventsFiltered(ctx, store.EventFilter{Kind: "network_flow"})
	require.NoError(t, err)
	require.Len(t, evs, 2)
	for _, ev := range evs {
		require.NotContains(t, ev.PayloadJSON, "superSecret123")
	}
	require.Contains(t, evs[1].PayloadJSON, "[REDACTED]")

	// Restart resumes from persisted cursor; no duplicate events when seqs
	// unchanged.
	c2 := &Controller{Store: st, Admin: c.Admin, Redactor: vault.NewRedactor(), Now: c.Now}
	fake.audit = nil
	fake.nextSeq = 3
	n, err = c2.DrainAudit(ctx, "eng-a")
	require.NoError(t, err)
	require.Zero(t, n)
	require.Equal(t, []int64{0, 3}, fake.since)
	evs, _ = st.ListEventsFiltered(ctx, store.EventFilter{Kind: "network_flow"})
	require.Len(t, evs, 2)

	// Audit read failure emits l3_audit_read_failed and leaves the cursor at
	// its last-good value.
	fake.failAudit = true
	_, err = c2.DrainAudit(ctx, "eng-a")
	require.Error(t, err)
	cursor, _ = st.GetRTNetAuditCursor(ctx, "eng-a")
	require.Equal(t, int64(3), cursor)
	failed, err := st.ListEventsFiltered(ctx, store.EventFilter{Kind: "l3_audit_read_failed"})
	require.NoError(t, err)
	require.Len(t, failed, 1)
	require.Contains(t, failed[0].PayloadJSON, `"engagement_id":"eng-a"`)

	// Invalid engagement id fails closed before admin call.
	_, err = c2.DrainAudit(ctx, "bad/id")
	require.Error(t, err)
}

func TestGatewaySnapshotVersionContinuityAfterFinalRemoveAndRestart(t *testing.T) {
	ctx := context.Background()
	st, _, _, c := newGatewayWS2Fixture(t)
	v1, err := c.PushSegment(ctx, segPol("eng-a", "seg-1", "rt-lab-a1", "10.10.0.0/24",
		[]rtnet.AllowRule{{CIDR: "10.10.0.0/24", Port: "445", Protocol: "tcp"}}))
	require.NoError(t, err)
	require.Equal(t, int64(1), v1)
	v2, err := c.RemoveSegment(ctx, "eng-a", "seg-1")
	require.NoError(t, err)
	require.Greater(t, v2, v1)
	rows, err := st.ListRTNetSegmentPolicies(ctx)
	require.NoError(t, err)
	require.Empty(t, rows, "final segment row removed")
	// Restart with a fresh Controller and zero stored segment rows; the next
	// push must continue above the previous global snapshot version (no 409).
	c2 := &Controller{Store: st, Admin: c.Admin, Redactor: vault.NewRedactor(), Now: c.Now}
	v3, err := c2.PushSegment(ctx, segPol("eng-b", "seg-1", "rt-lab-b1", "10.30.0.0/24", nil))
	require.NoError(t, err)
	require.Greater(t, v3, v2)
	// Store persists the high-water mark across restart.
	globalVersion, err := st.GetRTNetSnapshotVersion(ctx)
	require.NoError(t, err)
	require.Equal(t, v3, globalVersion)
}

func TestGatewayDrainAuditConcurrentSerializedNoDuplicates(t *testing.T) {
	ctx := context.Background()
	st, fake, _, c := newGatewayWS2Fixture(t)
	const n = 12
	entries := make([]rtnet.AuditEntry, 0, n)
	for i := 1; i <= n; i++ {
		entries = append(entries, rtnet.AuditEntry{
			Seq: int64(i), EngagementID: "eng-a", Segment: "seg-1",
			DstIP: "10.10.0.5", DstPort: "445", Protocol: "tcp", Action: "allow",
			Reason: "concurrent-drain",
		})
	}
	fake.mu.Lock()
	fake.audit = entries
	fake.nextSeq = n
	fake.mu.Unlock()
	// Two Controller instances share the same store/admin to exercise both
	// per-controller locking and store CAS retry under concurrent drains.
	c2 := &Controller{Store: st, Admin: c.Admin, Redactor: vault.NewRedactor(), Now: c.Now}
	controllers := []*Controller{c, c2}
	errs := make(chan error, n)
	counts := make(chan int, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			count, err := controllers[i%2].DrainAudit(ctx, "eng-a")
			errs <- err
			counts <- count
		}(i)
	}
	wg.Wait()
	close(errs)
	close(counts)
	for err := range errs {
		require.NoError(t, err)
	}
	total := 0
	for count := range counts {
		total += count
	}
	require.Equal(t, n, total, "each audit entry must be appended exactly once")
	evs, err := st.ListEventsFiltered(ctx, store.EventFilter{Kind: "network_flow"})
	require.NoError(t, err)
	require.Len(t, evs, n)
	seen := map[string]bool{}
	for _, ev := range evs {
		require.False(t, seen[ev.PayloadJSON], "duplicate network_flow event: %s", ev.PayloadJSON)
		seen[ev.PayloadJSON] = true
	}
	cursor, err := st.GetRTNetAuditCursor(ctx, "eng-a")
	require.NoError(t, err)
	require.Equal(t, int64(n), cursor)
	require.NoError(t, st.VerifyEventChain(ctx))
}
