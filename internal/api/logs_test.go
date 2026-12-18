package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"rtresearch/internal/domain"
	"rtresearch/internal/store"
)

type logEventsBody struct {
	Data   []domain.Event `json:"data"`
	Verify struct {
		Ok    bool   `json:"ok"`
		Error string `json:"error"`
	} `json:"verify"`
}

func decodeLogEvents(t *testing.T, data []byte) logEventsBody {
	t.Helper()
	var body logEventsBody
	require.NoError(t, json.Unmarshal(data, &body), string(data))
	return body
}

func TestLogEventsRequiresAuth(t *testing.T) {
	ts, _, _ := newM3Env(t, nil)
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/events", "", nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))
	require.Equal(t, "unauthorized", errorCode(t, data))
}

func TestListLogEventsEmptyAndFilters(t *testing.T) {
	ts, st, token := newM3Env(t, nil)

	// Empty log: data must be an empty array and verification succeeds.
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/events", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	empty := decodeObject(t, data)
	require.ElementsMatch(t, []string{"data", "verify"}, mapKeys(empty))
	emptyEvents, ok := empty["data"].([]any)
	require.True(t, ok, "data must be an array, got %T", empty["data"])
	require.Empty(t, emptyEvents)
	require.Equal(t, true, empty["verify"].(map[string]any)["ok"])
	require.NotContains(t, empty["verify"].(map[string]any), "error")

	runA := "run-a"
	runB := "run-b"
	e1 := appendRunEvent(t, st, &runA, "run.created", `{"step":1}`)
	e2 := appendRunEvent(t, st, &runB, "run.created", `{"step":2}`)
	e3 := appendRunEvent(t, st, &runA, "node.status", `{"step":3}`)
	e4 := appendRunEvent(t, st, &runA, "tool.call", `{"step":4}`)
	e5 := appendRunEvent(t, st, &runB, "tool.result", `{"step":5}`)

	// Unfiltered returns all events in ascending sequence order.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/events", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	all := decodeLogEvents(t, data)
	require.True(t, all.Verify.Ok)
	require.Len(t, all.Data, 5)
	require.Equal(t, []int64{e1.Seq, e2.Seq, e3.Seq, e4.Seq, e5.Seq}, []int64{
		all.Data[0].Seq, all.Data[1].Seq, all.Data[2].Seq, all.Data[3].Seq, all.Data[4].Seq,
	})
	require.Equal(t, "run.created", all.Data[0].Kind)
	require.Equal(t, `{"step":1}`, all.Data[0].PayloadJSON)
	require.NotEmpty(t, all.Data[0].Hash)
	require.NotEmpty(t, all.Data[1].PrevHash)

	// run_id filter returns only that run's events.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/events?run_id=run-a", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	filtered := decodeLogEvents(t, data)
	require.Len(t, filtered.Data, 3)
	for _, ev := range filtered.Data {
		require.NotNil(t, ev.RunID)
		require.Equal(t, "run-a", *ev.RunID)
	}
	require.Equal(t, []string{"run.created", "node.status", "tool.call"}, []string{
		filtered.Data[0].Kind, filtered.Data[1].Kind, filtered.Data[2].Kind,
	})

	// Unknown run_id returns an empty array, not an error or null.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/events?run_id=missing", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	missing := decodeObject(t, data)
	require.Empty(t, missing["data"].([]any))

	// Empty run_id behaves like no filter.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/events?run_id=", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Len(t, decodeLogEvents(t, data).Data, 5)

	// after_seq filters to seq > after_seq.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/events?after_seq="+itoa(e2.Seq), token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	after := decodeLogEvents(t, data)
	require.Len(t, after.Data, 3)
	require.Equal(t, e3.Seq, after.Data[0].Seq)

	// after_seq=0 is valid and returns from the beginning.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/events?after_seq=0", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Len(t, decodeLogEvents(t, data).Data, 5)

	// limit caps the number of returned events.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/events?limit=2", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	limited := decodeLogEvents(t, data)
	require.Len(t, limited.Data, 2)
	require.Equal(t, e1.Seq, limited.Data[0].Seq)
	require.Equal(t, e2.Seq, limited.Data[1].Seq)

	// run_id, after_seq and limit combine.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/events?run_id=run-a&after_seq="+itoa(e1.Seq)+"&limit=1", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	combo := decodeLogEvents(t, data)
	require.Len(t, combo.Data, 1)
	require.Equal(t, e3.Seq, combo.Data[0].Seq)

	// limit=500 (the maximum) is accepted.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/events?limit=500", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Len(t, decodeLogEvents(t, data).Data, 5)
}

func TestListLogEventsInvalidQuery(t *testing.T) {
	ts, _, token := newM3Env(t, nil)
	cases := []string{
		"after_seq=-1",
		"after_seq=abc",
		"after_seq=1.5",
		"after_seq=9223372036854775808",
		"limit=0",
		"limit=-5",
		"limit=abc",
		"limit=501",
		"limit=1000",
		"limit=9223372036854775808",
	}
	for _, query := range cases {
		resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/events?"+query, token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, query+": "+string(data))
		require.Equal(t, "bad_request", errorCode(t, data), query)
	}
}

func TestListLogEventsDetectsTamperedChain(t *testing.T) {
	ts, st, token := newM3Env(t, nil)
	e1 := appendRunEvent(t, st, nil, "run.created", `{"step":1}`)
	appendRunEvent(t, st, nil, "run.status", `{"step":2}`)

	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/events", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	okBody := decodeLogEvents(t, data)
	require.True(t, okBody.Verify.Ok)
	require.Empty(t, okBody.Verify.Error)

	// Tamper with a stored hash directly; the endpoint still returns events but
	// reports verify.ok=false with a sanitized error message.
	_, err := st.DB().ExecContext(context.Background(), `UPDATE events SET hash = 'tampered' WHERE seq = ?`, e1.Seq)
	require.NoError(t, err)

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/events", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	tampered := decodeLogEvents(t, data)
	require.False(t, tampered.Verify.Ok)
	require.NotEmpty(t, tampered.Verify.Error)
	require.NotContains(t, tampered.Verify.Error, "hash mismatch")
	require.Len(t, tampered.Data, 2)
}

func TestListLogEventsDetectsGap(t *testing.T) {
	ts, st, token := newM3Env(t, nil)
	e1 := appendRunEvent(t, st, nil, "run.created", `{"step":1}`)
	appendRunEvent(t, st, nil, "run.status", `{"step":2}`)

	// Removing the first row creates a sequence gap that verification catches.
	_, err := st.DB().ExecContext(context.Background(), `DELETE FROM events WHERE seq = ?`, e1.Seq)
	require.NoError(t, err)

	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/events", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	body := decodeLogEvents(t, data)
	require.False(t, body.Verify.Ok)
	require.NotEmpty(t, body.Verify.Error)
	require.Len(t, body.Data, 1)
}

func itoa(v int64) string {
	return strconv.FormatInt(v, 10)
}

func appendEventWith(t *testing.T, st interface {
	AppendEvent(context.Context, domain.Event) (domain.Event, error)
}, ev domain.Event) domain.Event {
	t.Helper()
	if ev.PayloadJSON == "" {
		ev.PayloadJSON = "{}"
	}
	appended, err := st.AppendEvent(context.Background(), ev)
	require.NoError(t, err)
	return appended
}

type auditSeed struct {
	base   time.Time
	events []domain.Event
}

func seedAuditEvents(t *testing.T, st interface {
	AppendEvent(context.Context, domain.Event) (domain.Event, error)
}) auditSeed {
	t.Helper()
	base := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	runA, runB := "run-a", "run-b"
	seeds := []domain.Event{
		{RunID: &runA, Ts: base, Kind: "run.created", ActorType: domain.EventActorSystem, PayloadJSON: `{"step":1}`},
		{RunID: &runA, Ts: base.Add(time.Hour), Kind: "tool.call", ActorType: domain.EventActorTool, ActorID: "tool-1", PayloadJSON: `{"step":2}`},
		{RunID: &runB, Ts: base.Add(2 * time.Hour), Kind: "tool.call", ActorType: domain.EventActorTool, ActorID: "tool-2", PayloadJSON: `{"step":3}`},
		{Ts: base.Add(3 * time.Hour), Kind: "approval", ActorType: domain.EventActorOperator, ActorID: "op-1", PayloadJSON: `{"step":4}`},
		{Ts: base.Add(4 * time.Hour), Kind: "operator.note", ActorType: domain.EventActorOperator, ActorID: "op-1", PayloadJSON: `{"step":5}`},
	}
	out := auditSeed{base: base}
	for _, ev := range seeds {
		out.events = append(out.events, appendEventWith(t, st, ev))
	}
	return out
}

func parseAuditJSONL(t *testing.T, body []byte) []domain.Event {
	t.Helper()
	if len(body) == 0 {
		return []domain.Event{}
	}
	require.True(t, bytes.HasSuffix(body, []byte("\n")), "JSONL body must end with a newline")
	lines := strings.Split(strings.TrimSuffix(string(body), "\n"), "\n")
	out := make([]domain.Event, 0, len(lines))
	for _, line := range lines {
		require.NotEmpty(t, strings.TrimSpace(line))
		var ev domain.Event
		require.NoError(t, json.Unmarshal([]byte(line), &ev), line)
		out = append(out, ev)
	}
	return out
}

func TestAuditExportRequiresAuthAndValidatesQuery(t *testing.T) {
	ts, _, token := newM3Env(t, nil)

	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/audit/export", "", nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))
	require.Equal(t, "unauthorized", errorCode(t, data))

	base := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	since := url.QueryEscape(base.Add(2 * time.Hour).Format(time.RFC3339))
	until := url.QueryEscape(base.Format(time.RFC3339))
	cases := []string{
		"since=not-a-date",
		"until=not-a-date",
		"since=" + since + "&until=" + until,
		"after_seq=-1",
		"after_seq=abc",
		"limit=0",
		"limit=-1",
		"limit=10001",
		"limit=abc",
	}
	for _, query := range cases {
		resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/audit/export?"+query, token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, query+": "+string(data))
		require.Equal(t, "bad_request", errorCode(t, data), query)
	}
}

func TestAuditExportJSONLHeadersAndAuditEvent(t *testing.T) {
	base := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	fixedNow := base.Add(10 * time.Hour)
	ts, st, token := newM3EnvWithClock(t, nil, func() time.Time { return fixedNow })
	seed := seedAuditEvents(t, st)
	const fakeSecret = "sk-fake-provider-token-123"
	t.Setenv("RT_TEST_PROVIDER_TOKEN", fakeSecret)

	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/audit/export", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "application/x-ndjson", resp.Header.Get("Content-Type"))
	require.Equal(t, `attachment; filename="audit-events.jsonl"`, resp.Header.Get("Content-Disposition"))
	require.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"))
	require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	require.Equal(t, "true", resp.Header.Get("X-Audit-Verify-Ok"))
	require.Equal(t, "false", resp.Header.Get("X-Audit-Truncated"))
	require.Equal(t, "5", resp.Header.Get("X-Audit-Exported"))

	events := parseAuditJSONL(t, data)
	require.Len(t, events, 5)
	require.Equal(t, []int64{
		seed.events[0].Seq, seed.events[1].Seq, seed.events[2].Seq, seed.events[3].Seq, seed.events[4].Seq,
	}, []int64{events[0].Seq, events[1].Seq, events[2].Seq, events[3].Seq, events[4].Seq})
	for i, ev := range events {
		require.NotEmpty(t, ev.Hash)
		if i == 0 {
			require.Empty(t, ev.PrevHash)
		} else {
			require.Equal(t, events[i-1].Hash, ev.PrevHash)
		}
		require.Equal(t, seed.events[i].Hash, ev.Hash)
		require.Equal(t, seed.events[i].PayloadJSON, ev.PayloadJSON)
	}
	require.NotContains(t, string(data), fakeSecret)
	require.NotContains(t, string(data), "audit_log_exported")

	// The export itself is audited after the query, with sanitized payload
	// only (no event payloads or secrets), and the chain remains valid.
	auditEvents, err := st.ListEventsFiltered(context.Background(), store.EventFilter{Kind: "audit_log_exported"})
	require.NoError(t, err)
	require.Len(t, auditEvents, 1)
	auditEv := auditEvents[0]
	require.Equal(t, domain.EventActorOperator, auditEv.ActorType)
	require.Nil(t, auditEv.RunID)
	require.True(t, auditEv.Ts.Equal(fixedNow))
	require.NotContains(t, auditEv.PayloadJSON, fakeSecret)
	require.NotContains(t, auditEv.PayloadJSON, "step")
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(auditEv.PayloadJSON), &payload))
	require.Equal(t, float64(5), payload["count"])
	require.Equal(t, false, payload["truncated"])
	require.Equal(t, true, payload["verify_ok"])
	filters, ok := payload["filters"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, float64(10000), filters["limit"])
	require.Equal(t, float64(0), filters["after_seq"])
	require.NotContains(t, filters, "run_id")
	require.NoError(t, st.VerifyEventChain(context.Background()))
}

func TestAuditExportFilters(t *testing.T) {
	base := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	fixedNow := base.Add(10 * time.Hour)
	since := base.Add(time.Hour)
	until := base.Add(2 * time.Hour)
	rfc := func(ts time.Time) string { return url.QueryEscape(ts.Format(time.RFC3339)) }

	cases := []struct {
		name  string
		query string
		want  func(seed auditSeed) []int64
	}{
		{"run_id", "run_id=run-a", func(s auditSeed) []int64 {
			return []int64{s.events[0].Seq, s.events[1].Seq}
		}},
		{"kind", "kind=tool.call", func(s auditSeed) []int64 {
			return []int64{s.events[1].Seq, s.events[2].Seq}
		}},
		{"actor_type", "actor_type=operator", func(s auditSeed) []int64 {
			return []int64{s.events[3].Seq, s.events[4].Seq}
		}},
		{"actor_id", "actor_id=tool-2", func(s auditSeed) []int64 {
			return []int64{s.events[2].Seq}
		}},
		{"since", "since=" + rfc(since), func(s auditSeed) []int64 {
			return []int64{s.events[1].Seq, s.events[2].Seq, s.events[3].Seq, s.events[4].Seq}
		}},
		{"until", "until=" + rfc(until), func(s auditSeed) []int64 {
			return []int64{s.events[0].Seq, s.events[1].Seq, s.events[2].Seq}
		}},
		{"since_until", "since=" + rfc(since) + "&until=" + rfc(until), func(s auditSeed) []int64 {
			return []int64{s.events[1].Seq, s.events[2].Seq}
		}},
		{"exact_boundary", "since=" + rfc(until) + "&until=" + rfc(until), func(s auditSeed) []int64 {
			return []int64{s.events[2].Seq}
		}},
		{"after_seq_limit", "run_id=run-a&after_seq=1&limit=1", func(s auditSeed) []int64 {
			return []int64{s.events[1].Seq}
		}},
		{"combined", "actor_type=tool&actor_id=tool-1&kind=tool.call&since=" + rfc(since) + "&until=" + rfc(until), func(s auditSeed) []int64 {
			return []int64{s.events[1].Seq}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts, st, token := newM3EnvWithClock(t, nil, func() time.Time { return fixedNow })
			seed := seedAuditEvents(t, st)
			resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/audit/export?"+tc.query, token, nil)
			require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
			require.Equal(t, "true", resp.Header.Get("X-Audit-Verify-Ok"))
			events := parseAuditJSONL(t, data)
			want := tc.want(seed)
			got := make([]int64, 0, len(events))
			for _, ev := range events {
				got = append(got, ev.Seq)
			}
			require.Equal(t, want, got)
			require.Equal(t, strconv.Itoa(len(want)), resp.Header.Get("X-Audit-Exported"))
		})
	}
}

func TestAuditExportLimitTruncation(t *testing.T) {
	base := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	fixedNow := base.Add(10 * time.Hour)
	ts, st, token := newM3EnvWithClock(t, nil, func() time.Time { return fixedNow })
	seed := seedAuditEvents(t, st)

	// run-a has two matching events; invalid after_seq=1 yields 1.
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/audit/export?run_id=run-a&after_seq="+itoa(seed.events[0].Seq)+"&limit=1", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	events := parseAuditJSONL(t, data)
	require.Len(t, events, 1)
	require.Equal(t, seed.events[1].Seq, events[0].Seq)
	require.Equal(t, "false", resp.Header.Get("X-Audit-Truncated"))

	// limit equal to matching count is not truncated.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/audit/export?run_id=run-a&limit=2", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	events = parseAuditJSONL(t, data)
	require.Len(t, events, 2)
	require.Equal(t, "false", resp.Header.Get("X-Audit-Truncated"))

	// limit smaller than matching count is truncated.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/audit/export?run_id=run-a&limit=1", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	events = parseAuditJSONL(t, data)
	require.Len(t, events, 1)
	require.Equal(t, seed.events[0].Seq, events[0].Seq)
	require.Equal(t, "true", resp.Header.Get("X-Audit-Truncated"))
	require.Equal(t, "1", resp.Header.Get("X-Audit-Exported"))

	auditEvents, err := st.ListEventsFiltered(context.Background(), store.EventFilter{Kind: "audit_log_exported"})
	require.NoError(t, err)
	require.Len(t, auditEvents, 3)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(auditEvents[2].PayloadJSON), &payload))
	require.Equal(t, float64(1), payload["count"])
	require.Equal(t, true, payload["truncated"])
	filters := payload["filters"].(map[string]any)
	require.Equal(t, "run-a", filters["run_id"])
	require.Equal(t, float64(1), filters["limit"])
	require.NoError(t, st.VerifyEventChain(context.Background()))
}

func TestAuditExportTamperedChain(t *testing.T) {
	base := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	ts, st, token := newM3EnvWithClock(t, nil, func() time.Time { return base.Add(time.Hour) })
	e1 := appendRunEvent(t, st, nil, "run.created", `{"step":1}`)
	appendRunEvent(t, st, nil, "run.status", `{"step":2}`)
	_, err := st.DB().ExecContext(context.Background(), `UPDATE events SET hash = 'tampered' WHERE seq = ?`, e1.Seq)
	require.NoError(t, err)

	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/audit/export", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "false", resp.Header.Get("X-Audit-Verify-Ok"))
	events := parseAuditJSONL(t, data)
	require.Len(t, events, 2)
	require.Equal(t, "tampered", events[0].Hash)

	auditEvents, err := st.ListEventsFiltered(context.Background(), store.EventFilter{Kind: "audit_log_exported"})
	require.NoError(t, err)
	require.Len(t, auditEvents, 1)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(auditEvents[0].PayloadJSON), &payload))
	require.Equal(t, false, payload["verify_ok"])
}

func TestListLogEventsNewFilters(t *testing.T) {
	base := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	ts, st, token := newM3EnvWithClock(t, nil, func() time.Time { return base.Add(10 * time.Hour) })
	seed := seedAuditEvents(t, st)
	rfc := func(ts time.Time) string { return url.QueryEscape(ts.Format(time.RFC3339)) }

	get := func(query string) logEventsBody {
		resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/events?"+query, token, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, query+": "+string(data))
		return decodeLogEvents(t, data)
	}

	body := get("kind=tool.call")
	require.True(t, body.Verify.Ok)
	require.Len(t, body.Data, 2)
	require.Equal(t, []int64{seed.events[1].Seq, seed.events[2].Seq}, []int64{body.Data[0].Seq, body.Data[1].Seq})

	body = get("actor_type=tool")
	require.Len(t, body.Data, 2)

	body = get("actor_id=op-1")
	require.Len(t, body.Data, 2)
	require.Equal(t, seed.events[3].Seq, body.Data[0].Seq)

	since := seed.base.Add(time.Hour)
	until := seed.base.Add(2 * time.Hour)
	body = get("since=" + rfc(since) + "&until=" + rfc(until))
	require.Len(t, body.Data, 2)
	require.Equal(t, seed.events[1].Seq, body.Data[0].Seq)
	require.Equal(t, seed.events[2].Seq, body.Data[1].Seq)

	body = get("run_id=run-a&kind=tool.call&after_seq=" + itoa(seed.events[0].Seq) + "&limit=1")
	require.Len(t, body.Data, 1)
	require.Equal(t, seed.events[1].Seq, body.Data[0].Seq)

	invalid := []string{
		"since=bad",
		"until=bad",
		"since=" + rfc(until) + "&until=" + rfc(since),
	}
	for _, query := range invalid {
		resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/events?"+query, token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, query+": "+string(data))
		require.Equal(t, "bad_request", errorCode(t, data), query)
	}
}
