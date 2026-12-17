package api

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
)

type sseFrame struct {
	ID   string
	Data string
}

type sseFrameResult struct {
	frame sseFrame
	err   error
}

func readSSEFrame(br *bufio.Reader) (sseFrame, error) {
	var f sseFrame
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return f, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if f.ID != "" || f.Data != "" {
				return f, nil
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		idx := strings.Index(line, ":")
		if idx <= 0 {
			continue
		}
		field := line[:idx]
		value := strings.TrimPrefix(line[idx+1:], " ")
		switch field {
		case "id":
			f.ID = value
		case "data":
			f.Data = value
		}
	}
}

func startSSEReader(body io.Reader) <-chan sseFrameResult {
	ch := make(chan sseFrameResult, 8)
	go func() {
		defer close(ch)
		br := bufio.NewReader(body)
		for {
			frame, err := readSSEFrame(br)
			if err != nil {
				ch <- sseFrameResult{err: err}
				return
			}
			ch <- sseFrameResult{frame: frame}
		}
	}()
	return ch
}

func nextSSEFrame(t *testing.T, ch <-chan sseFrameResult, timeout time.Duration) sseFrame {
	t.Helper()
	select {
	case res, ok := <-ch:
		if !ok {
			t.Fatal("SSE stream closed before a frame arrived")
		}
		require.NoError(t, res.err)
		return res.frame
	case <-time.After(timeout):
		t.Fatal("timed out waiting for SSE frame")
	}
	return sseFrame{}
}

func openSSE(t *testing.T, ts *httptest.Server, path, token string, headers map[string]string) (*http.Response, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+path, nil)
	require.NoError(t, err)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	return resp, cancel
}

func closeSSEResponse(resp *http.Response, cancel context.CancelFunc) {
	cancel()
	_ = resp.Body.Close()
}

func appendRunEvent(t *testing.T, st interface {
	AppendEvent(context.Context, domain.Event) (domain.Event, error)
}, runID *string, kind, payload string) domain.Event {
	t.Helper()
	ev, err := st.AppendEvent(context.Background(), domain.Event{
		RunID:       runID,
		Ts:          time.Now().UTC(),
		Kind:        kind,
		ActorType:   domain.EventActorSystem,
		PayloadJSON: payload,
	})
	require.NoError(t, err)
	return ev
}

func TestRunEventsSSE(t *testing.T) {
	ts, st, token := newM3Env(t, nil)
	eng := seedActiveEngagement(t, st)
	run := seedRunRecord(t, st, eng.ID, nil)
	otherRun := seedRunRecord(t, st, eng.ID, nil)

	// Interleave another run's event to verify the run filter.
	e1 := appendRunEvent(t, st, &run.ID, "run_created", `{"step":1}`)
	other := appendRunEvent(t, st, &otherRun.ID, "run_created", `{"other":true}`)
	e2 := appendRunEvent(t, st, &run.ID, "node_started", `{"step":2,"node_id":"n1"}`)

	resp, cancel := openSSE(t, ts, "/api/v1/runs/"+run.ID+"/events?after_seq="+strconv.FormatInt(e1.Seq, 10), token, nil)
	defer closeSSEResponse(resp, cancel)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "text/event-stream", resp.Header.Get("Content-Type"))
	require.Equal(t, "no-cache", resp.Header.Get("Cache-Control"))
	require.Equal(t, "keep-alive", resp.Header.Get("Connection"))
	require.Equal(t, "no", resp.Header.Get("X-Accel-Buffering"))

	ch := startSSEReader(resp.Body)
	frame := nextSSEFrame(t, ch, 3*time.Second)
	require.Equal(t, strconv.FormatInt(e2.Seq, 10), frame.ID)
	var ev domain.Event
	require.NoError(t, json.Unmarshal([]byte(frame.Data), &ev))
	require.Equal(t, e2.Seq, ev.Seq)
	require.Equal(t, "node_started", ev.Kind)
	require.NotNil(t, ev.RunID)
	require.Equal(t, run.ID, *ev.RunID)
	require.Equal(t, `{"step":2,"node_id":"n1"}`, ev.PayloadJSON)
	require.NotEqual(t, other.Seq, ev.Seq)

	// Events appended while connected stream on the next poll tick.
	e3 := appendRunEvent(t, st, &run.ID, "node_done", `{"step":2}`)
	frame = nextSSEFrame(t, ch, 3*time.Second)
	require.Equal(t, strconv.FormatInt(e3.Seq, 10), frame.ID)
	require.NoError(t, json.Unmarshal([]byte(frame.Data), &ev))
	require.Equal(t, "node_done", ev.Kind)

	closeSSEResponse(resp, cancel)
}

func TestRunEventsSSECursorAndErrors(t *testing.T) {
	ts, st, token := newM3Env(t, nil)
	eng := seedActiveEngagement(t, st)
	run := seedRunRecord(t, st, eng.ID, nil)

	e1 := appendRunEvent(t, st, &run.ID, "run_created", `{"n":1}`)
	e2 := appendRunEvent(t, st, &run.ID, "run_started", `{"n":2}`)

	// Last-Event-ID header takes precedence over after_seq=0.
	resp, cancel := openSSE(t, ts, "/api/v1/runs/"+run.ID+"/events?after_seq=0", token, map[string]string{
		"Last-Event-ID": strconv.FormatInt(e1.Seq, 10),
	})
	defer closeSSEResponse(resp, cancel)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	ch := startSSEReader(resp.Body)
	frame := nextSSEFrame(t, ch, 3*time.Second)
	require.Equal(t, strconv.FormatInt(e2.Seq, 10), frame.ID)
	closeSSEResponse(resp, cancel)

	// Invalid cursors are rejected before streaming starts.
	for _, path := range []string{
		"/api/v1/runs/" + run.ID + "/events?after_seq=abc",
		"/api/v1/runs/" + run.ID + "/events?after_seq=-1",
	} {
		resp, data := doJSON(t, http.MethodGet, ts.URL+path, token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, path+": "+string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
	}
	resp2, data2 := doJSONWithHeaders(t, http.MethodGet, ts.URL+"/api/v1/runs/"+run.ID+"/events", token, map[string]string{"Last-Event-ID": "nope"})
	require.Equal(t, http.StatusBadRequest, resp2.StatusCode, string(data2))
	require.Equal(t, "bad_request", errorCode(t, data2))

	// Unknown run -> 404 JSON before streaming.
	resp3, data3 := doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/missing/events", token, nil)
	require.Equal(t, http.StatusNotFound, resp3.StatusCode, string(data3))
	require.Equal(t, "not_found", errorCode(t, data3))
}

func doJSONWithHeaders(t *testing.T, method, url, token string, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	require.NoError(t, err)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp, data
}

func TestSupervisorThreadEventsSSE(t *testing.T) {
	ts, st, token := newM3Env(t, nil)
	eng := seedActiveEngagement(t, st)
	thread := createThreadViaAPI(t, ts, token, eng.ID, "Thread events")
	threadID := thread["id"].(string)
	otherThreadID := createThreadViaAPI(t, ts, token, eng.ID, "Other thread")["id"].(string)

	// Unrelated events before, between and after the matching event.
	appendRunEvent(t, st, nil, "supervisor_reply", `{"thread_id":"`+otherThreadID+`","message_id":"m-other-1"}`)
	appendRunEvent(t, st, nil, "supervisor_tool_denied", `{"tool":"x","reason":"denied"}`)
	match := appendRunEvent(t, st, nil, "supervisor_reply", `{"thread_id":"`+threadID+`","message_id":"m-2","text":"reply"}`)
	appendRunEvent(t, st, nil, "supervisor_reply", `{"thread_id":"`+otherThreadID+`","message_id":"m-other-2"}`)
	appendRunEvent(t, st, nil, "run_created", `{"run_id":"r1"}`)

	resp, cancel := openSSE(t, ts, "/api/v1/supervisor/threads/"+threadID+"/events?after_seq=0", token, nil)
	defer closeSSEResponse(resp, cancel)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "text/event-stream", resp.Header.Get("Content-Type"))
	ch := startSSEReader(resp.Body)
	frame := nextSSEFrame(t, ch, 3*time.Second)
	require.Equal(t, strconv.FormatInt(match.Seq, 10), frame.ID)
	var ev domain.Event
	require.NoError(t, json.Unmarshal([]byte(frame.Data), &ev))
	require.Equal(t, match.Seq, ev.Seq)
	require.Equal(t, "supervisor_reply", ev.Kind)
	require.Nil(t, ev.RunID)
	require.Contains(t, ev.PayloadJSON, threadID)

	// A live matching event streams after connect.
	live := appendRunEvent(t, st, nil, "supervisor_reply", `{"thread_id":"`+threadID+`","message_id":"m-live","text":"later"}`)
	frame = nextSSEFrame(t, ch, 3*time.Second)
	require.Equal(t, strconv.FormatInt(live.Seq, 10), frame.ID)
	closeSSEResponse(resp, cancel)

	// Reconnect using Last-Event-ID skips already-seen events.
	after := appendRunEvent(t, st, nil, "supervisor_reply", `{"thread_id":"`+threadID+`","message_id":"m-after","text":"after"}`)
	resp, cancel = openSSE(t, ts, "/api/v1/supervisor/threads/"+threadID+"/events", token, map[string]string{
		"Last-Event-ID": strconv.FormatInt(live.Seq, 10),
	})
	defer closeSSEResponse(resp, cancel)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	ch = startSSEReader(resp.Body)
	frame = nextSSEFrame(t, ch, 3*time.Second)
	require.Equal(t, strconv.FormatInt(after.Seq, 10), frame.ID)
	closeSSEResponse(resp, cancel)

	// Unknown thread -> 404 JSON.
	resp2, data2 := doJSON(t, http.MethodGet, ts.URL+"/api/v1/supervisor/threads/missing/events", token, nil)
	require.Equal(t, http.StatusNotFound, resp2.StatusCode, string(data2))
	require.Equal(t, "not_found", errorCode(t, data2))
}

func TestStreamEventsExitsPromptlyOnContextCancel(t *testing.T) {
	t.Run("idle poll wait exits and stops polling", func(t *testing.T) {
		var polls atomic.Int64
		polled := make(chan struct{}, 1)
		source := func(_ context.Context, _ int64, _ int) ([]domain.Event, error) {
			polls.Add(1)
			select {
			case polled <- struct{}{}:
			default:
			}
			return nil, nil
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/runs/run-1/events", nil).WithContext(ctx)
		rec := httptest.NewRecorder()
		srv := &Server{deps: Deps{Now: time.Now}}
		done := make(chan struct{})
		go func() {
			srv.streamEvents(rec, req, nil, source, 0)
			close(done)
		}()

		select {
		case <-polled:
		case <-time.After(2 * time.Second):
			t.Fatal("streamEvents never polled the event source")
		}
		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("streamEvents did not exit promptly after request context cancellation")
		}
		pollCount := polls.Load()
		time.Sleep(3 * ssePollInterval)
		require.Equal(t, pollCount, polls.Load(), "event source must not be polled after cancellation")
		require.Equal(t, "text/event-stream", rec.Header().Get("Content-Type"))
		require.True(t, rec.Flushed)
	})

	t.Run("draining loop exits between batches", func(t *testing.T) {
		var polls atomic.Int64
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		source := func(_ context.Context, _ int64, _ int) ([]domain.Event, error) {
			n := polls.Add(1)
			if n == 5 {
				cancel()
			}
			return []domain.Event{{Seq: n, Kind: "node_started"}}, nil
		}
		req := httptest.NewRequest(http.MethodGet, "/api/v1/runs/run-1/events", nil).WithContext(ctx)
		rec := httptest.NewRecorder()
		srv := &Server{deps: Deps{Now: time.Now}}
		done := make(chan struct{})
		go func() {
			srv.streamEvents(rec, req, nil, source, 0)
			close(done)
		}()

		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("streamEvents kept draining batches after request context cancellation")
		}
		require.EqualValues(t, 5, polls.Load())
		time.Sleep(3 * ssePollInterval)
		require.EqualValues(t, 5, polls.Load(), "event source must not be polled after cancellation")
	})
}
