package osinttools

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/store"
)

type fakeOSINTService struct {
	mu   sync.Mutex
	reqs []intel.OSINTRequest
	res  intel.OSINTResult
	err  error
}

func (f *fakeOSINTService) OSINTLookup(_ context.Context, req intel.OSINTRequest) (intel.OSINTResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, req)
	if f.err != nil {
		return intel.OSINTResult{}, f.err
	}
	return f.res, nil
}

func (f *fakeOSINTService) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.reqs)
}

func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "osint.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func eventsOfKind(t *testing.T, st *store.Store, kind string) []domain.Event {
	t.Helper()
	events, err := st.ListEvents(context.Background(), nil, 0, 500)
	require.NoError(t, err)
	var out []domain.Event
	for _, ev := range events {
		if ev.Kind == kind {
			out = append(out, ev)
		}
	}
	return out
}

func TestExecuteSuccessAuditAndOutput(t *testing.T) {
	st := newTestStore(t)
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	fake := &fakeOSINTService{res: intel.OSINTResult{
		Provider: "crtsh", Domain: "example.com",
		Records: []intel.OSINTRecord{{Host: "api.example.com", Source: "crtsh"}},
		Total:   1, Cached: true, Stale: true,
		Citation:  intel.Citation{Source: "osint:crtsh", URL: "https://crt.sh", LicenseNote: "CT"},
		QueriedAt: now,
	}}
	svc := &Service{Intel: fake, Store: st, Now: func() time.Time { return now }}
	res, err := svc.Execute(context.Background(), Request{
		EngagementID: "eng-1", RunID: "run-1", NodeID: "node-1",
		Args: json.RawMessage(`{"provider":"crtsh","domain":"Example.COM"}`),
	})
	require.NoError(t, err)
	require.Equal(t, 1, fake.calls())
	require.Equal(t, intel.OSINTRequest{Provider: "crtsh", Domain: "example.com", Limit: 25}, fake.reqs[0])
	var out intel.OSINTResult
	require.NoError(t, json.Unmarshal([]byte(res.Output), &out))
	require.True(t, out.Cached)
	require.True(t, out.Stale)
	require.Len(t, out.Records, 1)
	require.Equal(t, "api.example.com", out.Records[0].Host)

	requested := eventsOfKind(t, st, auditKindRequested)
	require.Len(t, requested, 1)
	completed := eventsOfKind(t, st, auditKindCompleted)
	require.Len(t, completed, 1)
	require.Empty(t, eventsOfKind(t, st, auditKindFailed))

	// Requested event payload fields + run/node/actor binding.
	ev := requested[0]
	require.Equal(t, domain.EventActorTool, ev.ActorType)
	require.Equal(t, ToolName, ev.ActorID)
	require.Equal(t, "node-1", ev.NodeID)
	require.NotNil(t, ev.RunID)
	require.Equal(t, "run-1", *ev.RunID)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
	require.Equal(t, map[string]any{
		"provider": "crtsh", "domain": "example.com", "status": "requested", "cached": false, "stale": false,
	}, payload)

	ev = completed[0]
	require.Equal(t, "node-1", ev.NodeID)
	require.NotNil(t, ev.RunID)
	require.Equal(t, "run-1", *ev.RunID)
	require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
	require.Equal(t, map[string]any{
		"provider": "crtsh", "domain": "example.com", "status": "completed", "cached": true, "stale": true,
	}, payload)
}

func TestExecuteFailureAuditsFailedEvent(t *testing.T) {
	st := newTestStore(t)
	fake := &fakeOSINTService{err: errors.New("osint: provider returned HTTP 500")}
	svc := &Service{Intel: fake, Store: st}
	_, err := svc.Execute(context.Background(), Request{
		EngagementID: "eng-1", RunID: "run-1", NodeID: "node-1",
		Args: json.RawMessage(`{"provider":"shodan","domain":"example.com"}`),
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "HTTP 500")
	require.Len(t, eventsOfKind(t, st, auditKindRequested), 1)
	failed := eventsOfKind(t, st, auditKindFailed)
	require.Len(t, failed, 1)
	require.Empty(t, eventsOfKind(t, st, auditKindCompleted))
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(failed[0].PayloadJSON), &payload))
	require.Equal(t, map[string]any{
		"provider": "shodan", "domain": "example.com", "status": "failed", "cached": false, "stale": false,
	}, payload)
}

func TestExecuteFailsClosed(t *testing.T) {
	t.Run("invalid args append no events and never call provider", func(t *testing.T) {
		st := newTestStore(t)
		fake := &fakeOSINTService{}
		svc := &Service{Intel: fake, Store: st}
		_, err := svc.Execute(context.Background(), Request{
			EngagementID: "eng-1", Args: json.RawMessage(`{"provider":"nvd","domain":"example.com"}`),
		})
		require.Error(t, err)
		require.Equal(t, 0, fake.calls())
		require.Empty(t, eventsOfKind(t, st, auditKindRequested))
	})
	t.Run("nil store fails closed", func(t *testing.T) {
		svc := &Service{Intel: &fakeOSINTService{}}
		_, err := svc.Execute(context.Background(), Request{Args: json.RawMessage(`{"provider":"crtsh","domain":"example.com"}`)})
		require.Error(t, err)
		require.Contains(t, err.Error(), "store is not configured")
	})
	t.Run("nil intel fails closed", func(t *testing.T) {
		st := newTestStore(t)
		svc := &Service{Store: st}
		_, err := svc.Execute(context.Background(), Request{Args: json.RawMessage(`{"provider":"crtsh","domain":"example.com"}`)})
		require.Error(t, err)
		require.Contains(t, err.Error(), "osint service is not configured")
	})
	t.Run("audit append failure fails closed before lookup", func(t *testing.T) {
		st := newTestStore(t)
		_, err := st.DB().Exec(`DROP TABLE events`)
		require.NoError(t, err)
		fake := &fakeOSINTService{}
		svc := &Service{Intel: fake, Store: st}
		_, err = svc.Execute(context.Background(), Request{
			EngagementID: "eng-1", Args: json.RawMessage(`{"provider":"crtsh","domain":"example.com"}`),
		})
		require.Error(t, err)
		require.Contains(t, err.Error(), "audit event")
		require.Equal(t, 0, fake.calls(), "lookup must not run when the requested audit event cannot be appended")
	})
}

func TestExecuteRedactionAndOutputCap(t *testing.T) {
	st := newTestStore(t)
	const secret = "sk-live-osint-sentinel-123456"
	fake := &fakeOSINTService{res: intel.OSINTResult{
		Provider: "crtsh", Domain: "example.com",
		Records: []intel.OSINTRecord{{Host: "api.example.com", Product: "token=" + secret}},
		Total:   1,
	}}
	svc := &Service{Intel: fake, Store: st}
	res, err := svc.Execute(context.Background(), Request{Args: json.RawMessage(`{"provider":"crtsh","domain":"example.com"}`)})
	require.NoError(t, err)
	require.NotContains(t, res.Output, secret)
	require.True(t, json.Valid([]byte(res.Output)))

	// Oversized result is bounded to maxOutputBytes and marked truncated.
	big := intel.OSINTResult{Provider: "crtsh", Domain: "example.com"}
	for i := 0; i < 100; i++ {
		big.Records = append(big.Records, intel.OSINTRecord{
			Host:    "h" + strings.Repeat("a", 20) + ".example.com",
			URL:     "https://example.com/" + strings.Repeat("p", 1800),
			Product: strings.Repeat("q", 200),
		})
	}
	fake2 := &fakeOSINTService{res: big}
	svc2 := &Service{Intel: fake2, Store: st}
	res, err = svc2.Execute(context.Background(), Request{Args: json.RawMessage(`{"provider":"crtsh","domain":"example.com"}`)})
	require.NoError(t, err)
	require.LessOrEqual(t, len(res.Output), maxOutputBytes)
	var parsed intel.OSINTResult
	require.NoError(t, json.Unmarshal([]byte(res.Output), &parsed))
	require.True(t, parsed.Truncated)
}
