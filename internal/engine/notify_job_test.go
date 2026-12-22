package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/notify"
	"pwnix/internal/queue"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

type notifyTelegramRequest struct {
	Path   string
	ChatID int64
	Text   string
}

type fakeNotifyTelegram struct {
	mu       sync.Mutex
	requests []notifyTelegramRequest
	respond  func(index int, req notifyTelegramRequest) (status int, body string)
}

func (f *fakeNotifyTelegram) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ChatID                int64  `json:"chat_id"`
		Text                  string `json:"text"`
		DisableWebPagePreview bool   `json:"disable_web_page_preview"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	idx := len(f.requests)
	req := notifyTelegramRequest{Path: r.URL.Path, ChatID: body.ChatID, Text: body.Text}
	f.requests = append(f.requests, req)
	respond := f.respond
	f.mu.Unlock()
	status, respBody := http.StatusOK, fmt.Sprintf(`{"ok":true,"result":{"message_id":%d}}`, idx+1)
	if respond != nil {
		status, respBody = respond(idx, req)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(respBody))
}

func (f *fakeNotifyTelegram) snapshot() []notifyTelegramRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]notifyTelegramRequest, len(f.requests))
	copy(out, f.requests)
	return out
}

func seedNotifyEngagement(t *testing.T, st *store.Store, id, name string, now time.Time) {
	t.Helper()
	require.NoError(t, st.CreateEngagement(context.Background(), domain.Engagement{
		ID: id, Name: name, Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
}

func createNotifyFinding(t *testing.T, st *store.Store, engagementID, title string, severity domain.Severity, now time.Time) domain.Finding {
	t.Helper()
	svc := &verify.Service{Store: st, Now: func() time.Time { return now }, MinLabReplays: 1}
	f, err := svc.CreateFinding(context.Background(), domain.Finding{
		EngagementID: engagementID, RunID: "run-notify", NodeID: "node-notify",
		Title: title, Severity: severity, Status: domain.FindingStatusCandidate,
		Summary: "summary", Impact: "impact", Remediation: "fix",
	})
	require.NoError(t, err)
	return f
}

func newNotifyTestService(t *testing.T, st *store.Store, sealer *secrets.Sealer, baseURL string, now func() time.Time, client *http.Client) *notify.Service {
	t.Helper()
	red := vault.NewRedactor()
	red.AddSecret("exact-notify-secret")
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	return &notify.Service{
		Store: st, Sealer: sealer, Redactor: red, Now: now,
		HTTP: client, TelegramBaseURL: baseURL,
	}
}

func notifyJobEvents(t *testing.T, st *store.Store, kind string) []domain.Event {
	t.Helper()
	evs, err := st.ListEventsByKindAndActor(context.Background(), kind, "notifier")
	require.NoError(t, err)
	return evs
}

func notifyFindingPayload(f domain.Finding, eventKind string) NotifyFindingPayload {
	return NotifyFindingPayload{
		FindingID: f.ID, EventKind: eventKind, EngagementID: f.EngagementID,
		RunID: f.RunID, Severity: string(f.Severity),
		DedupeKey: "finding:" + f.ID + ":" + eventKind,
	}
}

func TestNotifyFindingJobSeverityFilterAndDedupe(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "notify.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	sealer := newTestSealer(t)
	fake := &fakeNotifyTelegram{}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	svc := newNotifyTestService(t, st, sealer, srv.URL, func() time.Time { return now }, srv.Client())
	eng := New(Config{
		Store: st, Now: func() time.Time { return now }, Notifier: svc,
		Sleep: func(ctx context.Context, d time.Duration) error { return ctx.Err() },
	})
	seedNotifyEngagement(t, st, "eng-1", "Engagement One", now)
	seedNotifyEngagement(t, st, "eng-2", "Engagement Two", now)

	const token = "123:ABCxyz"
	ch, err := svc.CreateChannel(ctx, notify.ChannelInput{
		Name: "Ops Telegram", BotToken: token, ChatIDs: []int64{111, 222},
		Enabled: true, MinSeverity: domain.SeverityMedium,
		NotifyOn:         []string{domain.NotificationEventNewFinding},
		EngagementFilter: []string{"eng-1"},
	})
	require.NoError(t, err)

	// Low severity is below min_severity=medium: no sends, no deliveries.
	low := createNotifyFinding(t, st, "eng-1", "Low finding", domain.SeverityLow, now)
	require.NoError(t, eng.ExecuteNotifyFinding(ctx, notifyFindingPayload(low, domain.NotificationEventNewFinding)))
	require.Empty(t, fake.snapshot())
	deliveries, err := st.ListNotificationDeliveries(ctx, ch.ID, 100)
	require.NoError(t, err)
	require.Empty(t, deliveries)
	require.Empty(t, notifyJobEvents(t, st, "notification_sent"))

	// High severity matches both chats: one sent message/delivery per chat.
	high := createNotifyFinding(t, st, "eng-1", "High finding title", domain.SeverityHigh, now)
	highPayload := notifyFindingPayload(high, domain.NotificationEventNewFinding)
	require.NoError(t, eng.ExecuteNotifyFinding(ctx, highPayload))
	reqs := fake.snapshot()
	require.Len(t, reqs, 2)
	require.ElementsMatch(t, []int64{111, 222}, []int64{reqs[0].ChatID, reqs[1].ChatID})
	for _, req := range reqs {
		require.Equal(t, "/bot"+token+"/sendMessage", req.Path)
		require.Contains(t, req.Text, "High finding title")
		require.Contains(t, req.Text, "Severity: high")
		require.Contains(t, req.Text, "Engagement: Engagement One")
		require.Contains(t, req.Text, high.ID)
		require.NotContains(t, req.Text, token)
	}
	deliveries, err = st.ListNotificationDeliveries(ctx, ch.ID, 100)
	require.NoError(t, err)
	require.Len(t, deliveries, 2)
	for _, d := range deliveries {
		require.Equal(t, domain.NotificationDeliveryStatusSent, d.Status)
		require.Equal(t, 1, d.Attempts)
		require.NotEmpty(t, d.SentAt)
		require.Len(t, d.MessageSHA256, 64)
		require.Equal(t, high.ID, d.FindingID)
		require.Equal(t, high.RunID, d.RunID)
		require.Empty(t, d.LastError)
		require.NotContains(t, d.DedupeKey, token)
	}
	require.Len(t, notifyJobEvents(t, st, "notification_sent"), 2)

	// Re-running the same payload/dedupe key sends nothing new.
	require.NoError(t, eng.ExecuteNotifyFinding(ctx, highPayload))
	require.Len(t, fake.snapshot(), 2)
	deliveries, err = st.ListNotificationDeliveries(ctx, ch.ID, 100)
	require.NoError(t, err)
	require.Len(t, deliveries, 2)

	// notify_on mismatch (channel only subscribes to new_finding) skips.
	verifiedPayload := notifyFindingPayload(high, domain.NotificationEventFindingVerified)
	verifiedPayload.DedupeKey = "finding:" + high.ID + ":finding_verified"
	require.NoError(t, eng.ExecuteNotifyFinding(ctx, verifiedPayload))
	require.Len(t, fake.snapshot(), 2)

	// Engagement filter mismatch (channel filtered to eng-1) skips eng-2.
	other := createNotifyFinding(t, st, "eng-2", "Other engagement critical", domain.SeverityCritical, now)
	require.NoError(t, eng.ExecuteNotifyFinding(ctx, notifyFindingPayload(other, domain.NotificationEventNewFinding)))
	require.Len(t, fake.snapshot(), 2)
	deliveries, err = st.ListNotificationDeliveries(ctx, "", 100)
	require.NoError(t, err)
	require.Len(t, deliveries, 2)
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestNotifyFindingJobRetryThenFailedRedactsToken(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "notify-retry.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 22, 13, 0, 0, 0, time.UTC)
	sealer := newTestSealer(t)
	const token = "123:ABCxyz"
	fake := &fakeNotifyTelegram{
		respond: func(index int, req notifyTelegramRequest) (int, string) {
			return http.StatusInternalServerError,
				`{"ok":false,"error_code":500,"description":"upstream exploded for bot123:ABCxyz and 123:ABCxyz"}`
		},
	}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	svc := newNotifyTestService(t, st, sealer, srv.URL, func() time.Time { return now }, srv.Client())

	seedNotifyEngagement(t, st, "eng-retry", "Retry Engagement", now)
	failCh, err := svc.CreateChannel(ctx, notify.ChannelInput{
		Name: "Failing Channel", BotToken: token, ChatIDs: []int64{111, 222},
		Enabled: true, MinSeverity: domain.SeverityLow,
		NotifyOn: []string{domain.NotificationEventNewFinding},
	})
	require.NoError(t, err)
	disabledCh, err := svc.CreateChannel(ctx, notify.ChannelInput{
		Name: "Disabled Channel", BotToken: token, ChatIDs: []int64{555},
		Enabled: false, MinSeverity: domain.SeverityLow,
		NotifyOn: []string{domain.NotificationEventNewFinding},
	})
	require.NoError(t, err)
	f := createNotifyFinding(t, st, "eng-retry", "Retry finding", domain.SeverityHigh, now)
	payload := notifyFindingPayload(f, domain.NotificationEventNewFinding)

	var sleeps []time.Duration
	var retryingStatus string
	var retryingAttempts int
	eng := New(Config{
		Store: st, Now: func() time.Time { return now }, Notifier: svc,
		Sleep: func(ctx context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			if len(sleeps) == 1 {
				ds, lerr := st.ListNotificationDeliveries(ctx, failCh.ID, 100)
				if lerr == nil {
					for _, d := range ds {
						if d.ChatID == "111" {
							retryingStatus = d.Status
							retryingAttempts = d.Attempts
						}
					}
				}
			}
			now = now.Add(d)
			return ctx.Err()
		},
	})
	require.NoError(t, eng.ExecuteNotifyFinding(ctx, payload))

	// 3 attempts per chat, 2 chats; disabled channel chat is never contacted.
	reqs := fake.snapshot()
	require.Len(t, reqs, 6)
	for _, req := range reqs {
		require.NotEqual(t, int64(555), req.ChatID)
	}
	require.Equal(t, []time.Duration{
		500 * time.Millisecond, time.Second,
		500 * time.Millisecond, time.Second,
	}, sleeps)
	require.Equal(t, domain.NotificationDeliveryStatusRetrying, retryingStatus)
	require.Equal(t, 1, retryingAttempts)

	deliveries, err := st.ListNotificationDeliveries(ctx, failCh.ID, 100)
	require.NoError(t, err)
	require.Len(t, deliveries, 2)
	for _, d := range deliveries {
		require.Equal(t, domain.NotificationDeliveryStatusFailed, d.Status)
		require.Equal(t, 3, d.Attempts)
		require.NotEmpty(t, d.LastError)
		require.NotContains(t, d.LastError, token)
		require.NotContains(t, d.LastError, "ABCxyz")
		require.Contains(t, d.LastError, "[REDACTED]")
		require.True(t, d.SentAt.IsZero())
		require.Len(t, d.MessageSHA256, 64)
	}
	disabledDeliveries, err := st.ListNotificationDeliveries(ctx, disabledCh.ID, 100)
	require.NoError(t, err)
	require.Empty(t, disabledDeliveries)
	require.Len(t, notifyJobEvents(t, st, "notification_failed"), 2)
	require.Empty(t, notifyJobEvents(t, st, "notification_sent"))
	allEvents, err := st.ListEvents(ctx, nil, 0, 1000)
	require.NoError(t, err)
	for _, ev := range allEvents {
		require.NotContains(t, ev.PayloadJSON, token)
		require.NotContains(t, ev.PayloadJSON, "ABCxyz")
	}
	require.NoError(t, st.VerifyEventChain(ctx))

	// Isolate the retry-after/400 assertions from the first channels.
	require.NoError(t, st.DeleteNotificationChannel(ctx, failCh.ID))
	require.NoError(t, st.DeleteNotificationChannel(ctx, disabledCh.ID))

	// 429 retry_after=1 is honored with injected sleep/clock; 400 is permanent
	// and not retried.
	now2 := time.Date(2026, 12, 22, 14, 0, 0, 0, time.UTC)
	fake2 := &fakeNotifyTelegram{}
	srv2 := httptest.NewServer(fake2)
	t.Cleanup(srv2.Close)
	svc2 := newNotifyTestService(t, st, sealer, srv2.URL, func() time.Time { return now2 }, srv2.Client())
	retryCh, err := svc2.CreateChannel(ctx, notify.ChannelInput{
		Name: "Retry After Channel", BotToken: token, ChatIDs: []int64{333},
		Enabled: true, MinSeverity: domain.SeverityLow,
		NotifyOn: []string{domain.NotificationEventNewFinding},
	})
	require.NoError(t, err)
	permCh, err := svc2.CreateChannel(ctx, notify.ChannelInput{
		Name: "Permanent Error Channel", BotToken: token, ChatIDs: []int64{444},
		Enabled: true, MinSeverity: domain.SeverityLow,
		NotifyOn: []string{domain.NotificationEventNewFinding},
	})
	require.NoError(t, err)
	attempts333 := 0
	fake2.respond = func(index int, req notifyTelegramRequest) (int, string) {
		if req.ChatID == 444 {
			return http.StatusBadRequest, `{"ok":false,"error_code":400,"description":"bad request"}`
		}
		attempts333++
		if attempts333 == 1 {
			return http.StatusTooManyRequests,
				`{"ok":false,"error_code":429,"description":"Too Many Requests","parameters":{"retry_after":1}}`
		}
		return http.StatusOK, `{"ok":true,"result":{"message_id":77}}`
	}
	var sleeps2 []time.Duration
	eng2 := New(Config{
		Store: st, Now: func() time.Time { return now2 }, Notifier: svc2,
		Sleep: func(ctx context.Context, d time.Duration) error {
			sleeps2 = append(sleeps2, d)
			now2 = now2.Add(d)
			return ctx.Err()
		},
	})
	f2 := createNotifyFinding(t, st, "eng-retry", "Retry after finding", domain.SeverityHigh, now2)
	payload2 := notifyFindingPayload(f2, domain.NotificationEventNewFinding)
	payload2.DedupeKey = "finding:" + f2.ID + ":new_finding:retry-after"
	require.NoError(t, eng2.ExecuteNotifyFinding(ctx, payload2))
	require.Equal(t, []time.Duration{time.Second}, sleeps2)
	require.Len(t, fake2.snapshot(), 3)
	sentDeliveries, err := st.ListNotificationDeliveriesByDedupe(ctx, retryCh.ID, payload2.DedupeKey+":333")
	require.NoError(t, err)
	require.Len(t, sentDeliveries, 1)
	require.Equal(t, domain.NotificationDeliveryStatusSent, sentDeliveries[0].Status)
	require.Equal(t, 2, sentDeliveries[0].Attempts)
	require.Equal(t, now2, sentDeliveries[0].SentAt)
	permDeliveries, err := st.ListNotificationDeliveriesByDedupe(ctx, permCh.ID, payload2.DedupeKey+":444")
	require.NoError(t, err)
	require.Len(t, permDeliveries, 1)
	require.Equal(t, domain.NotificationDeliveryStatusFailed, permDeliveries[0].Status)
	require.Equal(t, 1, permDeliveries[0].Attempts)
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestNotifyFindingJobPayloadValidationAndDispatch(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "notify-validation.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 22, 15, 0, 0, 0, time.UTC)
	eng := New(Config{Store: st, Now: func() time.Time { return now }})
	valid := NotifyFindingPayload{
		FindingID: "f-1", EventKind: domain.NotificationEventNewFinding,
		EngagementID: "eng-1", RunID: "run-1", Severity: "high",
		DedupeKey: "finding:f-1:new_finding",
	}
	invalid := []NotifyFindingPayload{
		{EventKind: "", FindingID: "f-1", EngagementID: "eng-1", Severity: "high", DedupeKey: "k"},
		{EventKind: "bogus", FindingID: "f-1", EngagementID: "eng-1", Severity: "high", DedupeKey: "k"},
		{EventKind: domain.NotificationEventNewFinding, EngagementID: "eng-1", Severity: "high", DedupeKey: "k"},
		{EventKind: domain.NotificationEventNewFinding, FindingID: "f-1", ChainID: "c-1", EngagementID: "eng-1", Severity: "high", DedupeKey: "k"},
		{EventKind: domain.NotificationEventChainCreated, EngagementID: "eng-1", Severity: "high", DedupeKey: "k"},
		{EventKind: domain.NotificationEventChainCreated, ChainID: "c-1", FindingID: "f-1", EngagementID: "eng-1", Severity: "high", DedupeKey: "k"},
		{EventKind: domain.NotificationEventNewFinding, FindingID: "f-1", EngagementID: "", Severity: "high", DedupeKey: "k"},
		{EventKind: domain.NotificationEventNewFinding, FindingID: "f-1", EngagementID: "eng-1", Severity: "urgent", DedupeKey: "k"},
		{EventKind: domain.NotificationEventNewFinding, FindingID: "f-1", EngagementID: "eng-1", Severity: "high", DedupeKey: ""},
		{EventKind: domain.NotificationEventNewFinding, FindingID: " f-1", EngagementID: "eng-1", Severity: "high", DedupeKey: "k"},
		{EventKind: domain.NotificationEventNewFinding, FindingID: "f-1", EngagementID: "eng-1", Severity: "high", DedupeKey: "k\n"},
	}
	for i, bad := range invalid {
		_, enqErr := eng.EnqueueNotification(ctx, bad)
		require.Error(t, enqErr, "invalid payload %d should fail enqueue", i)
		require.Error(t, eng.ExecuteNotifyFinding(ctx, bad), "invalid payload %d should fail execute", i)
	}
	// Valid payload with no notifier configured is a best-effort no-op.
	require.NoError(t, eng.ExecuteNotifyFinding(ctx, valid))

	// Strict job payload decode rejects unknown fields, trailing data and
	// malformed JSON.
	validJSON, err := json.Marshal(valid)
	require.NoError(t, err)
	require.NoError(t, eng.HandleJob(ctx, queue.Job{Kind: JobKindNotifyFinding, Payload: validJSON}))
	require.Equal(t, "notify_finding", JobKindNotifyFinding)
	for _, raw := range []string{
		`{"finding_id":"f-1","event_kind":"new_finding","engagement_id":"eng-1","severity":"high","dedupe_key":"k","unknown":true}`,
		string(validJSON) + ` trailing`,
		`not-json`,
		`null`,
	} {
		err := eng.HandleJob(ctx, queue.Job{Kind: JobKindNotifyFinding, Payload: []byte(raw)})
		require.Error(t, err, "payload %q should be rejected", raw)
	}
	// Unknown job kinds still fail closed.
	require.Error(t, eng.HandleJob(ctx, queue.Job{Kind: "bogus_kind", Payload: []byte(`{}`)}))
}

func TestNotifyFindingJobEnqueueQueueAndBestEffort(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "notify-queue.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 22, 16, 0, 0, 0, time.UTC)
	sealer := newTestSealer(t)
	fake := &fakeNotifyTelegram{}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	svc := newNotifyTestService(t, st, sealer, srv.URL, func() time.Time { return now }, srv.Client())
	q := queue.NewSQLite(st.DB(), queue.WithClock(func() time.Time { return now }))
	eng := New(Config{
		Store: st, Queue: q, Now: func() time.Time { return now }, Notifier: svc,
		Sleep: func(ctx context.Context, d time.Duration) error { return ctx.Err() },
	})
	seedNotifyEngagement(t, st, "eng-queue", "Queue Engagement", now)
	const token = "123:ABCxyz"
	_, err = svc.CreateChannel(ctx, notify.ChannelInput{
		Name: "Queue Channel", BotToken: token, ChatIDs: []int64{777},
		Enabled: true, MinSeverity: domain.SeverityLow,
		NotifyOn: []string{domain.NotificationEventNewFinding},
	})
	require.NoError(t, err)
	f := createNotifyFinding(t, st, "eng-queue", "Queued finding", domain.SeverityHigh, now)
	payload := notifyFindingPayload(f, domain.NotificationEventNewFinding)

	jobID, err := eng.EnqueueNotification(ctx, payload)
	require.NoError(t, err)
	require.NotEmpty(t, jobID)
	job, err := q.Claim(ctx, "worker-1", 30*time.Second)
	require.NoError(t, err)
	require.NotNil(t, job)
	require.Equal(t, JobKindNotifyFinding, job.Kind)
	require.Equal(t, jobID, job.ID)
	var decoded NotifyFindingPayload
	require.NoError(t, json.Unmarshal(job.Payload, &decoded))
	require.Equal(t, payload, decoded)
	require.NoError(t, eng.HandleJob(ctx, *job))
	require.NoError(t, q.Complete(ctx, job.ID, "worker-1"))
	require.Len(t, fake.snapshot(), 1)
	require.Equal(t, int64(777), fake.snapshot()[0].ChatID)
	require.Equal(t, "/bot"+token+"/sendMessage", fake.snapshot()[0].Path)

	// Enqueue failures are best-effort: no caller error, redacted
	// notification_failed event is recorded, and the token is never present.
	badEng := New(Config{
		Store: st, Queue: &failingQueue{err: errors.New("queue unavailable for bot123:ABCxyz")},
		Now: func() time.Time { return now }, Notifier: svc,
	})
	badPayload := payload
	badPayload.DedupeKey = "finding:" + f.ID + ":new_finding:best-effort"
	id, err := badEng.EnqueueNotificationBestEffort(ctx, badPayload)
	require.NoError(t, err)
	require.Empty(t, id)
	failed := notifyJobEvents(t, st, "notification_failed")
	require.Len(t, failed, 1)
	require.Contains(t, failed[0].PayloadJSON, "queue unavailable")
	require.NotContains(t, failed[0].PayloadJSON, token)
	require.NotContains(t, failed[0].PayloadJSON, "ABCxyz")
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestNotifyFindingJobChainMessageAndEngagementMismatch(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "notify-chain.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 22, 17, 0, 0, 0, time.UTC)
	sealer := newTestSealer(t)
	fake := &fakeNotifyTelegram{}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	svc := newNotifyTestService(t, st, sealer, srv.URL, func() time.Time { return now }, srv.Client())
	eng := New(Config{
		Store: st, Now: func() time.Time { return now }, Notifier: svc,
		Sleep: func(ctx context.Context, d time.Duration) error { return ctx.Err() },
	})
	seedNotifyEngagement(t, st, "eng-chain", "Chain Engagement", now)
	seedNotifyEngagement(t, st, "eng-other", "Other Engagement", now)
	const token = "123:ABCxyz"
	ch, err := svc.CreateChannel(ctx, notify.ChannelInput{
		Name: "Chain Channel", BotToken: token, ChatIDs: []int64{888},
		Enabled: true, MinSeverity: domain.SeverityLow,
		NotifyOn: []string{domain.NotificationEventChainCreated},
	})
	require.NoError(t, err)
	m1 := createNotifyFinding(t, st, "eng-chain", "Entry finding", domain.SeverityLow, now)
	m2 := createNotifyFinding(t, st, "eng-chain", "Impact finding", domain.SeverityMedium, now)
	require.NoError(t, st.CreateFindingChain(ctx, domain.FindingChain{
		ID: "chain-1", EngagementID: "eng-chain", RunID: "run-notify",
		Title: "Gadget chain title", Status: domain.FindingChainStatusCandidate,
		ChainSeverity: domain.SeverityMedium, ProposedSeverity: domain.SeverityCritical,
		Summary: "chain summary", PrerequisitesJSON: "[]", StepsJSON: "[]", VerificationRecordJSON: "{}",
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.AddFindingChainStep(ctx, domain.FindingChainStep{
		ID: "step-1", ChainID: "chain-1", Seq: 1, FindingID: m1.ID,
		StepRole: "entry", Description: "first step", EvidenceRefJSON: "[]",
	}))
	require.NoError(t, st.AddFindingChainStep(ctx, domain.FindingChainStep{
		ID: "step-2", ChainID: "chain-1", Seq: 2, FindingID: m2.ID,
		StepRole: "impact", Description: "second step", EvidenceRefJSON: "[]",
	}))
	payload := NotifyFindingPayload{
		ChainID: "chain-1", EventKind: domain.NotificationEventChainCreated,
		EngagementID: "eng-chain", RunID: "run-notify", Severity: string(domain.SeverityMedium),
		DedupeKey: "chain:chain-1:chain_created:medium",
	}
	require.NoError(t, eng.ExecuteNotifyFinding(ctx, payload))
	reqs := fake.snapshot()
	require.Len(t, reqs, 1)
	require.Equal(t, "/bot"+token+"/sendMessage", reqs[0].Path)
	require.Contains(t, reqs[0].Text, "Gadget chain title")
	require.Contains(t, reqs[0].Text, "Chain Severity: medium")
	require.Contains(t, reqs[0].Text, "Entry finding")
	require.Contains(t, reqs[0].Text, "Impact finding")
	require.NotContains(t, reqs[0].Text, token)
	deliveries, err := st.ListNotificationDeliveries(ctx, ch.ID, 100)
	require.NoError(t, err)
	require.Len(t, deliveries, 1)
	require.Equal(t, domain.NotificationDeliveryStatusSent, deliveries[0].Status)
	require.Equal(t, "chain-1", deliveries[0].ChainID)
	require.Equal(t, "eng-chain", payload.EngagementID)

	// Payload engagement mismatch must not send or leak chain facts.
	mismatch := payload
	mismatch.EngagementID = "eng-other"
	mismatch.DedupeKey = "chain:chain-1:chain_created:medium:mismatch"
	require.NoError(t, eng.ExecuteNotifyFinding(ctx, mismatch))
	require.Len(t, fake.snapshot(), 1)
	deliveries, err = st.ListNotificationDeliveries(ctx, "", 100)
	require.NoError(t, err)
	require.Len(t, deliveries, 1)
	failed := notifyJobEvents(t, st, "notification_failed")
	require.Len(t, failed, 1)
	require.Contains(t, failed[0].PayloadJSON, "engagement")
	require.NotContains(t, failed[0].PayloadJSON, token)
	require.NoError(t, st.VerifyEventChain(ctx))
}
