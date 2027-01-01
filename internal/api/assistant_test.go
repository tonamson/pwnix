package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

func createAssistantThreadAPI(t *testing.T, ts *httptest.Server, token, title string, assistantContext map[string]string) map[string]any {
	t.Helper()
	body := map[string]any{}
	if title != "" {
		body["title"] = title
	}
	if assistantContext != nil {
		body["context"] = assistantContext
	}
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/assistant/threads", token, body)
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	return decodeObject(t, data)
}

func postAssistantMessageAPI(t *testing.T, ts *httptest.Server, token, threadID, text string, assistantContext map[string]string) (*http.Response, []byte) {
	t.Helper()
	body := map[string]any{"text": text}
	if assistantContext != nil {
		body["context"] = assistantContext
	}
	return doJSON(t, http.MethodPost, ts.URL+"/api/v1/assistant/threads/"+threadID+"/messages", token, body)
}

func latestEvent(t *testing.T, st *store.Store, kind string) domain.Event {
	t.Helper()
	events, err := st.ListEvents(context.Background(), nil, 0, 500)
	require.NoError(t, err)
	for i := len(events) - 1; i >= 0; i-- {
		if events[i].Kind == kind {
			return events[i]
		}
	}
	t.Fatalf("event kind %q not found", kind)
	return domain.Event{}
}

func seedAssistantAction(t *testing.T, st *store.Store, threadID, payload, targetKey string, createdAt time.Time, expiresAt time.Time) domain.AssistantAction {
	t.Helper()
	summaryJSON, err := domain.MarshalAssistantActionSummary(domain.AssistantActionSummary{
		Complete: true,
		Target:   domain.AssistantActionTarget{Kind: domain.AssistantActionTargetEngagement, Label: "Acme Q1"},
		Fields: []domain.AssistantActionField{
			{Key: "name", Value: "Acme Q1"},
			{Key: "profile", Value: "web"},
		},
		Consequences: []string{"createsDraft"},
	})
	require.NoError(t, err)
	action := domain.AssistantAction{
		ID:               uuid.NewString(),
		ThreadID:         threadID,
		RequestMessageID: uuid.NewString(),
		ContextJSON:      "{}",
		ActionType:       domain.AssistantActionEngagementCreate,
		TargetKey:        targetKey,
		Status:           domain.AssistantActionPending,
		PayloadJSON:      payload,
		SummaryJSON:      string(summaryJSON),
		ResultJSON:       "{}",
		CreatedAt:        createdAt,
		ExpiresAt:        expiresAt,
	}
	created, _, err := st.CreateAssistantAction(context.Background(), action)
	require.NoError(t, err)
	return *created
}

func TestAssistantRoutesRequireAuth(t *testing.T) {
	ts, _, _ := newM3Env(t, nil)
	threadID := uuid.NewString()
	cases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/assistant/threads"},
		{http.MethodPost, "/api/v1/assistant/threads"},
		{http.MethodGet, "/api/v1/assistant/threads/" + threadID},
		{http.MethodGet, "/api/v1/assistant/threads/" + threadID + "/messages"},
		{http.MethodPost, "/api/v1/assistant/threads/" + threadID + "/messages"},
		{http.MethodDelete, "/api/v1/assistant/threads/" + threadID + "/messages/" + uuid.NewString()},
		{http.MethodGet, "/api/v1/assistant/threads/" + threadID + "/events"},
		{http.MethodGet, "/api/v1/assistant/threads/" + threadID + "/actions"},
	}
	for _, tc := range cases {
		resp, data := doJSON(t, tc.method, ts.URL+tc.path, "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
		require.Equal(t, "unauthorized", errorCode(t, data))
	}
}

func TestAssistantThreadCreateListGet(t *testing.T) {
	fake := &fakeRunController{}
	ts, st, token := newM3Env(t, fake)

	// Empty body is accepted as {} and creates an untitled thread.
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/assistant/threads", token, nil)
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	empty := decodeObject(t, data)
	require.Equal(t, "", empty["title"])
	require.Equal(t, map[string]any{}, empty["context_json"])

	// Title and context are normalized; the CVE id is upper-cased.
	ctxValues := map[string]string{"locale": "vi", "page_path": "/cve-library", "cve_id": "cve-2024-1234"}
	thread := createAssistantThreadAPI(t, ts, token, "  Why did run 8 fail?  ", ctxValues)
	require.Equal(t, "Why did run 8 fail?", thread["title"])
	require.Equal(t, map[string]any{
		"cve_id":    "CVE-2024-1234",
		"locale":    "vi",
		"page_path": "/cve-library",
	}, thread["context_json"])
	threadID := thread["id"].(string)

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/assistant/threads/"+threadID, token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	got := decodeObject(t, data)
	require.Equal(t, threadID, got["id"])
	require.Equal(t, "Why did run 8 fail?", got["title"])

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/assistant/threads/missing", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))

	// Controlled timestamps prove newest-first ordering and pagination.
	base := time.Now().UTC().Add(time.Hour)
	require.NoError(t, st.UpdateAssistantThreadTitle(context.Background(), empty["id"].(string), "oldest", base.Add(-3*time.Minute)))
	require.NoError(t, st.UpdateAssistantThreadTitle(context.Background(), threadID, "middle", base.Add(-2*time.Minute)))
	third := createAssistantThreadAPI(t, ts, token, "newest", nil)
	require.NoError(t, st.UpdateAssistantThreadTitle(context.Background(), third["id"].(string), "newest", base.Add(-1*time.Minute)))

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/assistant/threads?limit=2", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var page struct {
		Data       []map[string]any `json:"data"`
		NextBefore *string          `json:"next_before"`
	}
	require.NoError(t, json.Unmarshal(data, &page))
	require.Len(t, page.Data, 2)
	require.Equal(t, "newest", page.Data[0]["title"])
	require.Equal(t, "middle", page.Data[1]["title"])
	require.NotNil(t, page.NextBefore)

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/assistant/threads?limit=2&before="+*page.NextBefore, token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &page))
	require.Len(t, page.Data, 1)
	require.Equal(t, "oldest", page.Data[0]["title"])
	require.Nil(t, page.NextBefore)

	// Strict validation.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/assistant/threads", token, map[string]any{"bogus": true})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "bad_request", errorCode(t, data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/assistant/threads", token, map[string]any{"title": strings.Repeat("x", 201)})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/assistant/threads", token, map[string]any{
		"context": map[string]string{"unknown_key": "value"},
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/assistant/threads", token, map[string]any{
		"context": map[string]string{"locale": "fr"},
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/assistant/threads", token, map[string]any{
		"title": strings.Repeat("x", 1<<20),
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/assistant/threads?before=not-a-cursor", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/assistant/threads?limit=nope", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// limit above max is clamped, not rejected.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/assistant/threads?limit=999", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
}

func TestAssistantMessages(t *testing.T) {
	fake := &fakeRunController{jobID: "job-123"}
	ts, st, token := newM3Env(t, fake)

	thread := createAssistantThreadAPI(t, ts, token, "", nil)
	threadID := thread["id"].(string)

	resp, data := postAssistantMessageAPI(t, ts, token, threadID, "  Tạo chiến dịch cho Acme  ", map[string]string{
		"locale": "vi", "page_path": "/engagements", "engagement_id": "eng-1",
	})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	var posted struct {
		Message map[string]any `json:"message"`
		JobID   string         `json:"job_id"`
	}
	require.NoError(t, json.Unmarshal(data, &posted))
	require.Equal(t, "job-123", posted.JobID)
	require.Equal(t, domain.AssistantRoleOperator, posted.Message["role"])
	require.Equal(t, threadID, posted.Message["thread_id"])
	require.Equal(t, map[string]any{"text": "Tạo chiến dịch cho Acme"}, posted.Message["content_json"])
	require.Equal(t, map[string]any{
		"engagement_id": "eng-1",
		"locale":        "vi",
		"page_path":     "/engagements",
	}, posted.Message["context_json"])

	calls := fake.assistantCallsSnapshot()
	require.Len(t, calls, 1)
	require.Equal(t, threadID, calls[0].ThreadID)
	require.Equal(t, posted.Message["id"], calls[0].MessageID)

	// The first operator message sets an untitled thread's title, flattened to
	// a single line and bounded to 80 runes.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/assistant/threads/"+threadID, token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "Tạo chiến dịch cho Acme", decodeObject(t, data)["title"])

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/assistant/threads/"+threadID+"/messages", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var page struct {
		Data       []map[string]any `json:"data"`
		NextBefore *string          `json:"next_before"`
	}
	require.NoError(t, json.Unmarshal(data, &page))
	require.Len(t, page.Data, 1)
	require.Equal(t, posted.Message["id"], page.Data[0]["id"])
	require.Nil(t, page.NextBefore)

	// An existing title is never overwritten by later messages.
	resp, data = postAssistantMessageAPI(t, ts, token, threadID, "second", nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/assistant/threads/"+threadID, token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "Tạo chiến dịch cho Acme", decodeObject(t, data)["title"])

	// Message validation.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/assistant/threads/"+threadID+"/messages", token, map[string]any{"text": "x", "bogus": 1})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/assistant/threads/"+threadID+"/messages", token, map[string]any{"text": "   "})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/assistant/threads/"+threadID+"/messages", token, map[string]any{"text": strings.Repeat("x", domain.AssistantMaxTextRunes+1)})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/assistant/threads/"+threadID+"/messages", token, map[string]any{
		"text": "x", "context": map[string]string{"unknown": "y"},
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/assistant/threads/"+threadID+"/messages", token, map[string]any{"text": "x", "context": "not-an-object"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// Exactly 8000 runes is accepted.
	resp, data = postAssistantMessageAPI(t, ts, token, threadID, strings.Repeat("é", domain.AssistantMaxTextRunes), nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))

	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/assistant/threads/missing/messages", token, map[string]any{"text": "hello"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/assistant/threads/"+threadID+"/messages?before=bad", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// Pagination uses the older-page cursor.
	seeded, _, err := st.ListAssistantMessages(context.Background(), threadID, 200, nil)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(seeded), 3)
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/assistant/threads/"+threadID+"/messages?limit=1", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &page))
	require.Len(t, page.Data, 1)
	require.NotNil(t, page.NextBefore)
}

func TestAssistantMessageRequiresEngineBeforePersisting(t *testing.T) {
	ts, st, token := newM3Env(t, nil)
	thread := createAssistantThreadAPI(t, ts, token, "", nil)
	threadID := thread["id"].(string)

	resp, data := postAssistantMessageAPI(t, ts, token, threadID, "hello", nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	require.Equal(t, "unavailable", errorCode(t, data))
	count, err := st.CountAssistantMessages(context.Background(), threadID)
	require.NoError(t, err)
	require.Zero(t, count)
}

func TestAssistantMessageEnqueueFailureKeepsDurableMessage(t *testing.T) {
	fake := &fakeRunController{assistantErr: errors.New("queue is closed")}
	ts, st, token := newM3Env(t, fake)
	thread := createAssistantThreadAPI(t, ts, token, "", nil)
	threadID := thread["id"].(string)

	resp, data := postAssistantMessageAPI(t, ts, token, threadID, "hello", nil)
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode, string(data))
	require.Equal(t, "internal_error", errorCode(t, data))
	require.NotContains(t, string(data), "queue is closed")
	count, err := st.CountAssistantMessages(context.Background(), threadID)
	require.NoError(t, err)
	require.Equal(t, 1, count)
}

func TestAssistantMessageAuditOmitsText(t *testing.T) {
	fake := &fakeRunController{}
	ts, st, token := newM3Env(t, fake)
	thread := createAssistantThreadAPI(t, ts, token, "", nil)
	threadID := thread["id"].(string)

	const secretText = "operator secret text-should-not-appear"
	resp, data := postAssistantMessageAPI(t, ts, token, threadID, secretText, map[string]string{
		"locale": "en", "page_path": "/runs", "run_id": "run-1",
	})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))

	ev := latestEvent(t, st, "assistant_message")
	require.Equal(t, domain.EventActorOperator, ev.ActorType)
	require.NotContains(t, ev.PayloadJSON, secretText)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
	require.ElementsMatch(t, []string{"thread_id", "message_id", "role", "context_keys", "text_length"}, mapKeys(payload))
	require.Equal(t, threadID, payload["thread_id"])
	require.Equal(t, domain.AssistantRoleOperator, payload["role"])
	require.Equal(t, []any{"locale", "page_path", "run_id"}, payload["context_keys"])
	require.Equal(t, float64(len([]rune(secretText))), payload["text_length"])
}

func TestAssistantThreadSSE(t *testing.T) {
	fake := &fakeRunController{}
	ts, st, token := newM3Env(t, fake)
	thread := createAssistantThreadAPI(t, ts, token, "", nil)
	threadID := thread["id"].(string)
	resp, data := postAssistantMessageAPI(t, ts, token, threadID, "hello", nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	messageEvent := latestEvent(t, st, "assistant_message")

	// An unrelated thread event must be skipped by the SSE filter.
	otherThread := createAssistantThreadAPI(t, ts, token, "other", nil)
	_, err := st.AppendEvent(context.Background(), domain.Event{
		Ts:          time.Now().UTC(),
		Kind:        "assistant_message",
		ActorType:   domain.EventActorOperator,
		PayloadJSON: fmt.Sprintf(`{"thread_id":%q,"message_id":"other","role":"operator","text_length":1}`, otherThread["id"]),
	})
	require.NoError(t, err)
	replyEvent, err := st.AppendEvent(context.Background(), domain.Event{
		Ts:          time.Now().UTC(),
		Kind:        "assistant_reply",
		ActorType:   domain.EventActorAssistant,
		ActorID:     threadID,
		PayloadJSON: fmt.Sprintf(`{"thread_id":%q,"message_id":"m","reply_message_id":"r1","role":"assistant","text_length":2,"tool_calls_count":0,"citation_count":0}`, threadID),
	})
	require.NoError(t, err)

	req, err := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/assistant/threads/"+threadID+"/events?after_seq="+fmt.Sprint(messageEvent.Seq), nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	stream, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	firstStream := stream
	t.Cleanup(func() { _ = firstStream.Body.Close() })
	ch := startSSEReader(firstStream.Body)
	frame := nextSSEFrame(t, ch, 2*time.Second)
	var ev domain.Event
	require.NoError(t, json.Unmarshal([]byte(frame.Data), &ev))
	require.Equal(t, "assistant_reply", ev.Kind)
	require.Equal(t, replyEvent.Seq, ev.Seq)
	require.Equal(t, threadID, ev.ActorID)
	_ = firstStream.Body.Close()

	// Last-Event-ID resumes after the reply without replaying it.
	secondReply, err := st.AppendEvent(context.Background(), domain.Event{
		Ts:          time.Now().UTC(),
		Kind:        "assistant_reply",
		ActorType:   domain.EventActorAssistant,
		ActorID:     threadID,
		PayloadJSON: fmt.Sprintf(`{"thread_id":%q,"message_id":"m2","reply_message_id":"r2","role":"assistant","text_length":3,"tool_calls_count":0,"citation_count":0}`, threadID),
	})
	require.NoError(t, err)
	req, err = http.NewRequest(http.MethodGet, ts.URL+"/api/v1/assistant/threads/"+threadID+"/events", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Last-Event-ID", fmt.Sprint(replyEvent.Seq))
	stream, err = http.DefaultClient.Do(req)
	require.NoError(t, err)
	secondStream := stream
	t.Cleanup(func() { _ = secondStream.Body.Close() })
	ch = startSSEReader(secondStream.Body)
	frame = nextSSEFrame(t, ch, 2*time.Second)
	require.NoError(t, json.Unmarshal([]byte(frame.Data), &ev))
	require.Equal(t, secondReply.Seq, ev.Seq)
	_ = secondStream.Body.Close()

	// Invalid resume cursor and unknown thread fail before streaming.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/assistant/threads/"+threadID+"/events?after_seq=bad", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/assistant/threads/missing/events", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
}

func TestAssistantActionListThreadScoped(t *testing.T) {
	fake := &fakeRunController{}
	ts, st, token := newM3Env(t, fake)
	thread := createAssistantThreadAPI(t, ts, token, "", nil)
	threadID := thread["id"].(string)
	other := createAssistantThreadAPI(t, ts, token, "other", nil)
	otherID := other["id"].(string)

	now := time.Now().UTC()
	first := seedAssistantAction(t, st, threadID, `{"name":"Acme Q1"}`, "engagement:new:acme", now.Add(-2*time.Minute), time.Time{})
	require.Equal(t, domain.AssistantActionPending, first.Status)
	claimed, err := st.ClaimAssistantAction(context.Background(), first.ID, first.PayloadHash, now)
	require.NoError(t, err)
	require.Equal(t, domain.AssistantActionExecuting, claimed.Status)
	require.NoError(t, st.FinishAssistantAction(context.Background(), first.ID, domain.AssistantActionSucceeded, `{"engagement_id":"eng-1"}`, "", "", now))

	second := seedAssistantAction(t, st, threadID, `{"name":"Acme Q2"}`, "engagement:new:acme2", now.Add(-time.Minute), time.Time{})
	otherAction := seedAssistantAction(t, st, otherID, `{"name":"Other"}`, "engagement:new:other", now, time.Time{})

	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/assistant/threads/"+threadID+"/actions", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var page struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &page))
	require.Len(t, page.Data, 2)
	require.Equal(t, second.ID, page.Data[0]["id"])
	require.Equal(t, first.ID, page.Data[1]["id"])
	for _, item := range page.Data {
		require.Equal(t, threadID, item["thread_id"])
		require.NotEqual(t, otherAction.ID, item["id"])
		require.NotContains(t, item, "payload_json")
		summary, ok := item["summary_json"].(map[string]any)
		require.True(t, ok)
		require.Equal(t, true, summary["complete"])
		result, ok := item["result_json"].(map[string]any)
		require.True(t, ok)
		require.NotNil(t, result)
	}
	require.Equal(t, map[string]any{"engagement_id": "eng-1"}, page.Data[1]["result_json"])

	// Status filter and duplicate status tokens.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/assistant/threads/"+threadID+"/actions?status=pending,pending", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &page))
	require.Len(t, page.Data, 1)
	require.Equal(t, second.ID, page.Data[0]["id"])

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/assistant/threads/"+threadID+"/actions?status=bogus", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/assistant/threads/"+threadID+"/actions?limit=0", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/assistant/threads/missing/actions", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	// Expired pending actions are transitioned before listing.
	expired := seedAssistantAction(t, st, threadID, `{"name":"Expired"}`, "engagement:new:expired", now.Add(-20*time.Minute), now.Add(-10*time.Minute))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/assistant/threads/"+threadID+"/actions?status=expired", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &page))
	require.Len(t, page.Data, 1)
	require.Equal(t, expired.ID, page.Data[0]["id"])
	require.Equal(t, domain.AssistantActionExpired, page.Data[0]["status"])
}

func TestEngagementRecordHelpersParity(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	fixed := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	srv := New(Deps{Store: st, Auth: NewAuth("test-token"), Now: func() time.Time { return fixed }})

	req := engagementRequest{
		Name:             "  Acme Q1  ",
		Profile:          domain.EngagementProfileWeb,
		Environment:      domain.EnvironmentLab,
		TraceCaptureMode: domain.TraceCaptureMetadata,
	}
	created, err := srv.createEngagementRecord(ctx, req)
	require.NoError(t, err)
	require.Equal(t, "Acme Q1", created.Name)
	require.Equal(t, domain.EngagementDraft, created.Status)
	require.Equal(t, fixed, created.CreatedAt)
	audit := latestEvent(t, st, engagementTraceCaptureAuditChanged)
	require.Contains(t, audit.PayloadJSON, `"new_mode":"metadata"`)

	updated, err := srv.updateEngagementRecord(ctx, created.ID, engagementRequest{
		Name:             "Acme Q1 renamed",
		Profile:          domain.EngagementProfileWeb,
		Environment:      domain.EnvironmentProduction,
		TraceCaptureMode: domain.TraceCaptureOff,
	})
	require.NoError(t, err)
	require.Equal(t, "Acme Q1 renamed", updated.Name)
	require.Equal(t, domain.EnvironmentProduction, updated.Environment)
	require.Equal(t, domain.TraceCaptureOff, updated.TraceCaptureMode)

	activated, err := srv.activateEngagementRecord(ctx, created.ID)
	require.NoError(t, err)
	require.Equal(t, domain.EngagementActive, activated.Status)
	archived, err := srv.archiveEngagementRecord(ctx, created.ID)
	require.NoError(t, err)
	require.Equal(t, domain.EngagementArchived, archived.Status)

	rule, err := srv.addScopeRuleRecord(ctx, created.ID, scopeRuleRequest{Type: domain.ScopeDomain, Value: " app.example.test "})
	require.NoError(t, err)
	require.Equal(t, "app.example.test", rule.Value)
	require.NoError(t, srv.deleteScopeRuleRecord(ctx, created.ID, rule.ID))
	var apiErr *httpStatusError
	err = srv.deleteScopeRuleRecord(ctx, created.ID, "missing")
	require.Error(t, err)
	require.True(t, errors.As(err, &apiErr))
	require.Equal(t, http.StatusNotFound, apiErr.status)

	campaignRules := `[{"id":"deny-recon","action_class":"recon","decision":"deny"}]`
	policy, err := srv.applyPolicyUpdate(ctx, created.ID, policyRequest{
		ApprovalMode:      domain.ApprovalModeRiskBased,
		CampaignRulesJSON: &campaignRules,
	})
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalModeRiskBased, policy.ApprovalMode)
	require.Equal(t, campaignRules, policy.CampaignRulesJSON)
	require.Equal(t, defaultCapsJSON, policy.CapsJSON)
	require.Equal(t, defaultStepUpClassesJSON, policy.StepUpClassesJSON)

	_, err = srv.applyPolicyUpdate(ctx, created.ID, policyRequest{
		ApprovalMode: "bogus",
	})
	require.Error(t, err)
	require.True(t, errors.As(err, &apiErr))
	require.Equal(t, http.StatusBadRequest, apiErr.status)
	require.Equal(t, "approval_mode must be risk_based or strict", apiErr.message)

	_, err = srv.updateEngagementRecord(ctx, "missing", req)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = srv.applyPolicyUpdate(ctx, "missing", policyRequest{ApprovalMode: domain.ApprovalModeRiskBased})
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = srv.activateEngagementRecord(ctx, "missing")
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestAssistantImageMessage(t *testing.T) {
	fake := &fakeRunController{jobID: "job-image"}
	ts, st, token := newM3Env(t, fake)
	threadID := createAssistantThreadAPI(t, ts, token, "", nil)["id"].(string)
	url := ts.URL + "/api/v1/assistant/threads/" + threadID + "/messages"
	const png = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
	for _, bad := range [][]string{{"https://example.com/image.png"}, {"data:image/svg+xml;base64,AA=="}, {"data:image/png;base64,AAAA"}, {png, png, png, png}} {
		resp, _ := doJSON(t, http.MethodPost, url, token, map[string]any{"text": "Photo", "images": bad})
		require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	}
	resp, data := doJSON(t, http.MethodPost, url, token, map[string]any{"text": "Photo", "images": []string{png}})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	messages, _, err := st.ListAssistantMessages(context.Background(), threadID, 10, nil)
	require.NoError(t, err)
	require.Len(t, messages, 1)
	var body domain.AssistantOperatorContent
	require.NoError(t, json.Unmarshal([]byte(messages[0].ContentJSON), &body))
	require.Equal(t, []string{png}, body.Images)
	require.Equal(t, "Photo", body.Text)
	require.NotContains(t, fmt.Sprint(latestEvent(t, st, "assistant_message")), "iVBOR")
}

func TestDeleteAssistantMessageAPI(t *testing.T) {
	fake := &fakeRunController{}
	ts, st, token := newM3Env(t, fake)
	thread := createAssistantThreadAPI(t, ts, token, "", nil)
	threadID := thread["id"].(string)

	const secretText = "operator secret to delete"
	resp, data := postAssistantMessageAPI(t, ts, token, threadID, secretText, nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	msg := decodeObject(t, data)["message"].(map[string]any)
	messageID := msg["id"].(string)

	msgPath := "/api/v1/assistant/threads/" + threadID + "/messages/" + messageID

	// A message id used under the wrong thread is not found and must not delete.
	other := createAssistantThreadAPI(t, ts, token, "", nil)
	otherID := other["id"].(string)
	resp, data = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/assistant/threads/"+otherID+"/messages/"+messageID, token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	// A missing message id is not found.
	resp, data = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/assistant/threads/"+threadID+"/messages/"+uuid.NewString(), token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	// Delete succeeds with 204 and the message is gone.
	resp, data = doJSON(t, http.MethodDelete, ts.URL+msgPath, token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, string(data))
	count, err := st.CountAssistantMessages(context.Background(), threadID)
	require.NoError(t, err)
	require.Zero(t, count)

	// The audit event records ids only, never the message text.
	ev := latestEvent(t, st, "assistant_message_deleted")
	require.Equal(t, domain.EventActorOperator, ev.ActorType)
	require.Contains(t, ev.PayloadJSON, messageID)
	require.NotContains(t, ev.PayloadJSON, secretText)

	// Deleting again is not found.
	resp, data = doJSON(t, http.MethodDelete, ts.URL+msgPath, token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
}

func TestEngagementAssistantThreadEmptyIsNoContent(t *testing.T) {
	ts, st, token := newM3Env(t, &fakeRunController{})
	eng := seedActiveEngagement(t, st)

	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+eng.ID+"/assistant-thread", token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, string(data))

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/missing/assistant-thread", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
}
