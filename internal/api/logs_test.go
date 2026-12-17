package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
	"rtresearch/internal/domain"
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
