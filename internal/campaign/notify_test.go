package campaign

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/notify"
	"rtresearch/internal/store"
	"rtresearch/internal/vault"
)

type notifyFakeSender struct {
	mu    sync.Mutex
	calls int
	texts []string
	err   error
	fn    func(ctx context.Context, call int, text string) error
}

func (f *notifyFakeSender) Send(ctx context.Context, text string) error {
	f.mu.Lock()
	f.calls++
	call := f.calls
	f.texts = append(f.texts, text)
	fn := f.fn
	err := f.err
	f.mu.Unlock()
	if ctx != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
	}
	if fn != nil {
		return fn(ctx, call, text)
	}
	return err
}

func (f *notifyFakeSender) Calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *notifyFakeSender) Texts() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.texts...)
}

func (f *notifyFakeSender) SetErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func newNotifyTestEnv(t *testing.T) (*store.Store, *vault.Redactor) {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	return st, vault.NewRedactor()
}

func seedNotifyEngagement(t *testing.T, st *store.Store) domain.Engagement {
	t.Helper()
	now := time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)
	eng := domain.Engagement{
		ID: "eng-1", Name: "ACME Campaign", Status: domain.EngagementDraft,
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateEngagement(context.Background(), eng))
	return eng
}

func notifyTestTrigger(engID string) domain.CampaignTrigger {
	return domain.CampaignTrigger{
		ID: "tr-1", EngagementID: engID, Phase: domain.TriggerPhaseLab,
		Kind: domain.TriggerVictimTrigger, LabID: "lab-1",
		DedupeKey:           "lab:lab-1:admin-visit",
		PayloadRedactedJSON: `{"milestone":"admin_visited_xss","detail":"Sup3rSecret!"}`,
	}
}

func assertNotifyNoSecretInDB(t *testing.T, st *store.Store, secret string) {
	t.Helper()
	require.NotEmpty(t, secret)

	rows, err := st.DB().Query(`SELECT id, engagement_id, COALESCE(run_id,''), COALESCE(node_id,''), COALESCE(lab_id,''), dedupe_key, payload_redacted_json, COALESCE(notify_error,'') FROM campaign_triggers`)
	require.NoError(t, err)
	for rows.Next() {
		var id, engID, runID, nodeID, labID, dedupe, payload, notifyErr string
		require.NoError(t, rows.Scan(&id, &engID, &runID, &nodeID, &labID, &dedupe, &payload, &notifyErr))
		row := strings.Join([]string{id, engID, runID, nodeID, labID, dedupe, payload, notifyErr}, "|")
		require.NotContains(t, row, secret)
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())

	eventRows, err := st.DB().Query(`SELECT kind, actor_id, COALESCE(node_id,''), payload_json FROM events`)
	require.NoError(t, err)
	for eventRows.Next() {
		var kind, actorID, nodeID, payload string
		require.NoError(t, eventRows.Scan(&kind, &actorID, &nodeID, &payload))
		require.NotContains(t, strings.Join([]string{kind, actorID, nodeID, payload}, "|"), secret)
	}
	require.NoError(t, eventRows.Err())
	require.NoError(t, eventRows.Close())

	var seq int
	var name, file string
	require.NoError(t, st.DB().QueryRow(`PRAGMA database_list`).Scan(&seq, &name, &file))
	require.NotEmpty(t, file)
	if data, err := os.ReadFile(file); err == nil {
		require.NotContains(t, string(data), secret)
	}
	if data, err := os.ReadFile(file + "-wal"); err == nil {
		require.NotContains(t, string(data), secret)
	}
}

func TestTriggerNotificationRedactsSecretsAndDedupes(t *testing.T) {
	st, red := newNotifyTestEnv(t)
	ctx := context.Background()
	eng := seedNotifyEngagement(t, st)
	red.AddSecret("Sup3rSecret!")

	trig := domain.CampaignTrigger{
		ID: "tr-1", EngagementID: eng.ID, Phase: domain.TriggerPhaseLab,
		Kind: domain.TriggerVictimTrigger, LabID: "lab-1",
		DedupeKey:           "lab:lab-1:admin-visit",
		PayloadRedactedJSON: `{"milestone":"admin_visited_xss","detail":"Sup3rSecret!"}`,
	}
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	sender := &notifyFakeSender{}
	svc := &NotifyService{Store: st, Redactor: red, Sender: sender, Now: func() time.Time { return now }}
	id, err := svc.Enqueue(ctx, trig)
	require.NoError(t, err)
	require.NotEmpty(t, id)

	got, err := st.ListCampaignTriggersByEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "tr-1", got[0].ID)
	require.NotContains(t, got[0].PayloadRedactedJSON, "Sup3rSecret!")
	require.Contains(t, got[0].PayloadRedactedJSON, "[REDACTED]")
	require.NotEmpty(t, got[0].NotifiedAt)
	require.True(t, now.Equal(got[0].NotifiedAt))
	require.Empty(t, got[0].NotifyError)

	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(got[0].PayloadRedactedJSON), &payload))
	require.Equal(t, "admin_visited_xss", payload["milestone"])
	require.Equal(t, "[REDACTED]", payload["detail"])
	require.Equal(t, eng.ID, payload["engagement_id"])
	require.Equal(t, "lab", payload["phase"])
	require.Equal(t, "victim_trigger", payload["kind"])
	require.Equal(t, "lab:lab-1:admin-visit", payload["dedupe_key"])
	require.Equal(t, now.Format(time.RFC3339), payload["timestamp"])

	require.Equal(t, 1, sender.Calls())
	texts := sender.Texts()
	require.Len(t, texts, 1)
	require.Contains(t, texts[0], "campaign: ACME Campaign (eng-1)")
	require.Contains(t, texts[0], "phase: lab")
	require.Contains(t, texts[0], "kind: victim_trigger")
	require.Contains(t, texts[0], "target: unspecified")
	require.Contains(t, texts[0], "lab: lab-1")
	require.Contains(t, texts[0], "run: none")
	require.Contains(t, texts[0], "node: none")
	require.Contains(t, texts[0], "milestone: admin_visited_xss")
	require.Contains(t, texts[0], "timestamp: "+now.Format(time.RFC3339))
	require.Contains(t, texts[0], "link: /api/v1/campaigns/eng-1/triggers")
	require.NotContains(t, texts[0], "Sup3rSecret!")
	require.NotContains(t, texts[0], "detail")

	// Duplicate Enqueue is idempotent by (engagement_id, dedupe_key): same ID,
	// no second send, and the original redacted payload is preserved.
	_, err = svc.Enqueue(ctx, trig)
	require.NoError(t, err)
	got, err = st.ListCampaignTriggersByEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "tr-1", got[0].ID)
	require.Equal(t, 1, sender.Calls())

	dup := trig
	dup.ID = "tr-other"
	dup.PayloadRedactedJSON = `{"milestone":"other","detail":"Sup3rSecret!"}`
	id2, err := svc.Enqueue(ctx, dup)
	require.NoError(t, err)
	require.Equal(t, "tr-1", id2)
	got, err = st.ListCampaignTriggersByEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "tr-1", got[0].ID)
	require.Contains(t, got[0].PayloadRedactedJSON, "admin_visited_xss")
	require.NotContains(t, got[0].PayloadRedactedJSON, "other")
	require.Equal(t, 1, sender.Calls())

	// Notifier interface is implemented through the same deduping enqueue.
	var notifier Notifier = svc
	third := trig
	third.ID = "tr-2"
	third.DedupeKey = "lab:lab-1:admin-visit-2"
	third.PayloadRedactedJSON = `{"milestone":"second"}`
	require.NoError(t, notifier.NotifyTrigger(ctx, third))
	require.Equal(t, 2, sender.Calls())
	require.NoError(t, st.VerifyEventChain(ctx))

	events, err := st.ListEvents(ctx, nil, 0, 100)
	require.NoError(t, err)
	require.NotEmpty(t, events)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, "Sup3rSecret!")
		require.True(t, json.Valid([]byte(ev.PayloadJSON)), "event payload must stay valid JSON")
	}
	assertNotifyNoSecretInDB(t, st, "Sup3rSecret!")
}

func TestNotifyServiceRedactsNestedPayloadMetadataAndErrors(t *testing.T) {
	st, red := newNotifyTestEnv(t)
	ctx := context.Background()
	eng := seedNotifyEngagement(t, st)
	red.AddSecret("Sup3rSecret!")
	red.AddSecret("nested-key-secret-value")

	now := time.Date(2026, 12, 20, 11, 0, 0, 0, time.UTC)
	sender := &notifyFakeSender{
		err: errors.New("telegram token=Sup3rSecret! authorization Bearer abc123 failed"),
	}
	svc := &NotifyService{
		Store: st, Redactor: red, Sender: sender, MaxAttempts: 2,
		Now: func() time.Time { return now },
	}
	trig := domain.CampaignTrigger{
		ID: "tr-nested", EngagementID: eng.ID, Phase: domain.TriggerPhaseLab,
		Kind: domain.TriggerLabInteraction, LabID: "lab-1", RunID: "run-1", NodeID: "node-1",
		DedupeKey: "lab:lab-1:nested",
		PayloadRedactedJSON: `{
			"milestone":"admin_visited_xss",
			"meta":{"Sup3rSecret!":"nested-key-secret-value","inner":["ok","Sup3rSecret!"],"error":"Sup3rSecret!"},
			"detail":{"raw":"Sup3rSecret!","token":"Sup3rSecret!"},
			"timestamp":"2026-12-20T11:00:00Z"
		}`,
	}
	id, err := svc.Enqueue(ctx, trig)
	require.NoError(t, err)
	require.NotEmpty(t, id)

	got, err := st.GetCampaignTrigger(ctx, id)
	require.NoError(t, err)
	require.True(t, json.Valid([]byte(got.PayloadRedactedJSON)), "payload must remain valid JSON after redaction")
	require.NotContains(t, got.PayloadRedactedJSON, "Sup3rSecret!")
	require.NotContains(t, got.PayloadRedactedJSON, "nested-key-secret-value")
	require.Contains(t, got.PayloadRedactedJSON, "[REDACTED]")
	require.True(t, got.NotifiedAt.IsZero())
	require.Contains(t, got.NotifyError, "attempt 1/2:")
	require.NotContains(t, got.NotifyError, "Sup3rSecret!")
	require.NotContains(t, got.NotifyError, "abc123")

	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(got.PayloadRedactedJSON), &payload))
	meta, ok := payload["meta"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "[REDACTED]", meta["[REDACTED]"])
	inner, ok := meta["inner"].([]any)
	require.True(t, ok)
	require.Contains(t, inner, "[REDACTED]")
	require.Equal(t, "2026-12-20T11:00:00Z", payload["timestamp"])

	texts := sender.Texts()
	require.Len(t, texts, 1)
	require.NotContains(t, texts[0], "Sup3rSecret!")
	require.NotContains(t, texts[0], "nested-key-secret-value")
	require.NotContains(t, texts[0], "meta")
	require.Contains(t, texts[0], "milestone: admin_visited_xss")

	events, err := st.ListEvents(ctx, nil, 0, 100)
	require.NoError(t, err)
	require.NotEmpty(t, events)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, "Sup3rSecret!")
		require.NotContains(t, ev.PayloadJSON, "nested-key-secret-value")
		require.NotContains(t, ev.PayloadJSON, "abc123")
		require.True(t, json.Valid([]byte(ev.PayloadJSON)))
	}
	require.NoError(t, st.VerifyEventChain(ctx))
	assertNotifyNoSecretInDB(t, st, "Sup3rSecret!")
	assertNotifyNoSecretInDB(t, st, "nested-key-secret-value")

	// Invalid payloads fail closed, are not persisted, and never echo the
	// secret through the returned error.
	for _, tc := range []struct {
		name    string
		payload string
	}{
		{"truncated json", `{"x":"Sup3rSecret!"`},
		{"array root", `["Sup3rSecret!"]`},
		{"string root", `"Sup3rSecret!"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := trig
			bad.ID = ""
			bad.DedupeKey = "lab:lab-1:bad-" + strings.ReplaceAll(tc.name, " ", "-")
			bad.PayloadRedactedJSON = tc.payload
			_, err := svc.Enqueue(ctx, bad)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "Sup3rSecret!")
		})
	}
	list, err := st.ListCampaignTriggersByEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, list, 1)
}

func TestRenderTriggerMessageAllPhasesKindsAndSafeLinks(t *testing.T) {
	created := time.Date(2026, 12, 20, 12, 30, 0, 0, time.UTC)
	payload := `{
		"milestone":"admin_visited_xss",
		"target":"172.33.10.20:8080",
		"evidence_link":"/api/v1/artifacts/art-1",
		"detail":"EXPLOIT_SENTINEL",
		"request":"POST /admin HTTP/1.1\r\nCookie: session=RAW_SESSION",
		"token":"token=Sup3rSecret!"
	}`
	for _, phase := range []domain.TriggerPhase{domain.TriggerPhaseLab, domain.TriggerPhaseLive} {
		for _, kind := range []domain.TriggerKind{domain.TriggerVictimTrigger, domain.TriggerChainMilestone, domain.TriggerLabInteraction} {
			t.Run(string(phase)+"/"+string(kind), func(t *testing.T) {
				trig := domain.CampaignTrigger{
					ID: "tr-1", EngagementID: "eng-1", Phase: phase, Kind: kind,
					RunID: "run-1", NodeID: "node-1", LabID: "lab-1",
					DedupeKey: "dedupe-1", PayloadRedactedJSON: payload, CreatedAt: created,
				}
				msg := RenderTriggerMessage(trig, "ACME Campaign")
				require.Contains(t, msg, "campaign: ACME Campaign (eng-1)")
				require.Contains(t, msg, "phase: "+string(phase))
				require.Contains(t, msg, "kind: "+string(kind))
				require.Contains(t, msg, "target: 172.33.10.20:8080")
				require.Contains(t, msg, "lab: lab-1")
				require.Contains(t, msg, "run: run-1")
				require.Contains(t, msg, "node: node-1")
				require.Contains(t, msg, "milestone: admin_visited_xss")
				require.Contains(t, msg, "timestamp: "+created.Format(time.RFC3339))
				require.Contains(t, msg, "link: /api/v1/artifacts/art-1")
				require.Contains(t, msg, "trigger: tr-1")
				require.NotContains(t, msg, "EXPLOIT_SENTINEL")
				require.NotContains(t, msg, "RAW_SESSION")
				require.NotContains(t, msg, "Sup3rSecret!")
				require.Equal(t, msg, RenderTriggerMessage(trig, "ACME Campaign"), "renderer must be deterministic")
			})
		}
	}

	t.Run("fallbacks and unsafe link rejected", func(t *testing.T) {
		trig := domain.CampaignTrigger{
			ID: "tr-2", EngagementID: "eng-2", Phase: domain.TriggerPhaseLive,
			Kind: domain.TriggerChainMilestone,
			PayloadRedactedJSON: `{
				"milestone":"",
				"target":{"host":"app.example.test"},
				"evidence_artifact_id":"art-9",
				"evidence_link":"javascript:alert(1)",
				"timestamp":"2026-12-20T13:00:00Z"
			}`,
		}
		msg := RenderTriggerMessage(trig, "")
		require.Contains(t, msg, "campaign: eng-2")
		require.Contains(t, msg, "target: app.example.test")
		require.Contains(t, msg, "milestone: chain_milestone")
		require.Contains(t, msg, "timestamp: 2026-12-20T13:00:00Z")
		require.Contains(t, msg, "link: /api/v1/artifacts/art-9")
		require.NotContains(t, msg, "javascript:")
	})

	t.Run("default link and invalid payload fallback", func(t *testing.T) {
		trig := domain.CampaignTrigger{
			ID: "tr-3", EngagementID: "eng-3", Phase: domain.TriggerPhaseLive,
			Kind: domain.TriggerVictimTrigger, CreatedAt: created,
			PayloadRedactedJSON: `{not-json`,
		}
		msg := RenderTriggerMessage(trig, "Campaign Name")
		require.Contains(t, msg, "campaign: Campaign Name (eng-3)")
		require.Contains(t, msg, "phase: live")
		require.Contains(t, msg, "milestone: victim_trigger")
		require.Contains(t, msg, "timestamp: "+created.Format(time.RFC3339))
		require.Contains(t, msg, "link: /api/v1/campaigns/eng-3/triggers")
	})

	t.Run("json string quoting and redaction patterns", func(t *testing.T) {
		trig := domain.CampaignTrigger{
			ID: "tr-4", EngagementID: "eng-4", Phase: domain.TriggerPhaseLab,
			Kind: domain.TriggerLabInteraction, CreatedAt: created,
			PayloadRedactedJSON: `{"milestone":"token=Sup3rSecret!","target":"https://target.example/?token=Sup3rSecret!"}`,
		}
		msg := RenderTriggerMessage(trig, "Eng")
		require.NotContains(t, msg, "Sup3rSecret!")
		require.Contains(t, msg, "[REDACTED]")
	})
}

func TestNotifyServiceBoundedRetriesAndDispatchPending(t *testing.T) {
	st, red := newNotifyTestEnv(t)
	ctx := context.Background()
	eng := seedNotifyEngagement(t, st)
	red.AddSecret("Sup3rSecret!")
	now := time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)

	sender := &notifyFakeSender{err: errors.New("telegram token=Sup3rSecret! request failed")}
	svc := &NotifyService{
		Store: st, Redactor: red, Sender: sender, MaxAttempts: 2,
		Now: func() time.Time { return now },
	}

	// Enqueue persists even though the initial delivery attempt fails; the
	// failure is recorded for bounded retry, not lost.
	trig := notifyTestTrigger(eng.ID)
	id, err := svc.Enqueue(ctx, trig)
	require.NoError(t, err)
	require.NotEmpty(t, id)
	require.Equal(t, 1, sender.Calls())

	got, err := st.GetCampaignTrigger(ctx, id)
	require.NoError(t, err)
	require.True(t, got.NotifiedAt.IsZero())
	require.Contains(t, got.NotifyError, "attempt 1/2:")
	require.NotContains(t, got.NotifyError, "Sup3rSecret!") // secret never leaks into notify_error
	require.NotEmpty(t, got.PayloadRedactedJSON)
	require.NotContains(t, got.PayloadRedactedJSON, "Sup3rSecret!")

	n, err := svc.DispatchPending(ctx, 10)
	require.Error(t, err)
	require.Zero(t, n)
	require.NotContains(t, err.Error(), "Sup3rSecret!")
	require.Equal(t, 2, sender.Calls())

	got, err = st.GetCampaignTrigger(ctx, id)
	require.NoError(t, err)
	require.True(t, got.NotifiedAt.IsZero(), "failed dispatch must not mark notified")
	require.Contains(t, got.NotifyError, "attempt 2/2:")
	require.NotContains(t, got.NotifyError, "Sup3rSecret!")

	// Attempts are bounded: further DispatchPending calls make no new sends.
	n, err = svc.DispatchPending(ctx, 10)
	require.NoError(t, err)
	require.Zero(t, n)
	require.Equal(t, 2, sender.Calls())
	got, err = st.GetCampaignTrigger(ctx, id)
	require.NoError(t, err)
	require.True(t, got.NotifiedAt.IsZero())
	require.Contains(t, got.NotifyError, "attempt 2/2:")

	failedEvents, err := st.ListEventsByKindAndActor(ctx, EventCampaignTriggerNotifyFailed, eng.ID)
	require.NoError(t, err)
	require.Len(t, failedEvents, 2)
	for i, ev := range failedEvents {
		require.Contains(t, ev.PayloadJSON, fmt.Sprintf(`"attempt":%d`, i+1))
		require.NotContains(t, ev.PayloadJSON, "Sup3rSecret!")
		require.True(t, json.Valid([]byte(ev.PayloadJSON)))
	}
	notifiedEvents, err := st.ListEventsByKindAndActor(ctx, EventCampaignTriggerNotified, eng.ID)
	require.NoError(t, err)
	require.Empty(t, notifiedEvents)
	require.NoError(t, st.VerifyEventChain(ctx))
	assertNotifyNoSecretInDB(t, st, "Sup3rSecret!")
}

func TestDispatchPendingRetrySuccessAndFailureIsolation(t *testing.T) {
	st, red := newNotifyTestEnv(t)
	ctx := context.Background()
	eng := seedNotifyEngagement(t, st)
	red.AddSecret("Sup3rSecret!")
	now := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)

	// First dispatch fails, second succeeds.
	sender := &notifyFakeSender{fn: func(ctx context.Context, call int, text string) error {
		if call == 1 {
			return errors.New("telegram token=Sup3rSecret! temporary failure")
		}
		return nil
	}}
	svc := &NotifyService{
		Store: st, Redactor: red, Sender: sender, MaxAttempts: 3,
		Now: func() time.Time { return now },
	}
	trig := notifyTestTrigger(eng.ID)
	id, err := svc.Enqueue(ctx, trig)
	require.NoError(t, err)
	n, err := svc.DispatchPending(ctx, 10)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.Equal(t, 2, sender.Calls())

	got, err := st.GetCampaignTrigger(ctx, id)
	require.NoError(t, err)
	require.False(t, got.NotifiedAt.IsZero())
	require.True(t, now.Equal(got.NotifiedAt))
	require.Empty(t, got.NotifyError)
	notifiedEvents, err := st.ListEventsByKindAndActor(ctx, EventCampaignTriggerNotified, eng.ID)
	require.NoError(t, err)
	require.Len(t, notifiedEvents, 1)
	require.NotContains(t, notifiedEvents[0].PayloadJSON, "Sup3rSecret!")
	require.True(t, json.Valid([]byte(notifiedEvents[0].PayloadJSON)))

	// A failed trigger and a successful trigger mixed in one DispatchPending
	// batch: the failure stays unnotified while the success is recorded.
	mixed := &notifyFakeSender{fn: func(ctx context.Context, call int, text string) error {
		if strings.Contains(text, "milestone: fail") {
			return errors.New("telegram token=Sup3rSecret! rejected")
		}
		return nil
	}}
	svc2 := &NotifyService{
		Store: st, Redactor: red, Sender: mixed, MaxAttempts: 2,
		Now: func() time.Time { return now },
	}
	failTrig := trig
	failTrig.ID = "tr-fail"
	failTrig.DedupeKey = "lab:fail"
	failTrig.PayloadRedactedJSON = `{"milestone":"fail"}`
	failID, err := svc2.Enqueue(ctx, failTrig)
	require.NoError(t, err)
	// failTrig's initial attempt fails; now make the retry also fail. The
	// normal trigger succeeds both on enqueue and dispatch.
	okTrig := trig
	okTrig.ID = "tr-ok"
	okTrig.DedupeKey = "lab:ok"
	okTrig.PayloadRedactedJSON = `{"milestone":"ok"}`
	okID, err := svc2.Enqueue(ctx, okTrig)
	require.NoError(t, err)

	// Reset failure counter: create a second pending failure that has only the
	// enqueue attempt so DispatchPending attempts it once more.
	n, err = svc2.DispatchPending(ctx, 10)
	require.Error(t, err)
	// okID was already notified in Enqueue, so only the failed trigger is
	// retried and no success occurs in this batch.
	require.Zero(t, n)
	gotFail, err := st.GetCampaignTrigger(ctx, failID)
	require.NoError(t, err)
	require.True(t, gotFail.NotifiedAt.IsZero())
	require.Contains(t, gotFail.NotifyError, "attempt 2/2:")
	require.NotContains(t, gotFail.NotifyError, "Sup3rSecret!")
	gotOK, err := st.GetCampaignTrigger(ctx, okID)
	require.NoError(t, err)
	require.False(t, gotOK.NotifiedAt.IsZero())
	require.Empty(t, gotOK.NotifyError)
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestDispatchPendingHonorsLimitAndIsBounded(t *testing.T) {
	st, red := newNotifyTestEnv(t)
	ctx := context.Background()
	eng := seedNotifyEngagement(t, st)
	red.AddSecret("Sup3rSecret!")
	now := time.Date(2026, 12, 20, 16, 0, 0, 0, time.UTC)

	sender := &notifyFakeSender{err: errors.New("telegram token=Sup3rSecret! down")}
	svc := &NotifyService{
		Store: st, Redactor: red, Sender: sender, MaxAttempts: 3,
		Now: func() time.Time { return now },
	}
	ids := []string{"tr-a", "tr-b", "tr-c"}
	for i, id := range ids {
		trig := notifyTestTrigger(eng.ID)
		trig.ID = id
		trig.DedupeKey = fmt.Sprintf("lab:limit:%d", i)
		trig.PayloadRedactedJSON = fmt.Sprintf(`{"milestone":"m%d"}`, i)
		_, err := svc.Enqueue(ctx, trig)
		require.NoError(t, err)
	}
	require.Equal(t, 3, sender.Calls())

	n, err := svc.DispatchPending(ctx, 2)
	require.Error(t, err)
	require.Zero(t, n)
	require.NotContains(t, err.Error(), "Sup3rSecret!")
	require.Equal(t, 5, sender.Calls())

	for i, id := range ids {
		got, err := st.GetCampaignTrigger(ctx, id)
		require.NoError(t, err)
		require.True(t, got.NotifiedAt.IsZero())
		if i < 2 {
			require.Contains(t, got.NotifyError, "attempt 2/3:")
		} else {
			require.Contains(t, got.NotifyError, "attempt 1/3:")
		}
		require.NotContains(t, got.NotifyError, "Sup3rSecret!")
	}

	// The remaining rows continue from their persisted attempt counts.
	n, err = svc.DispatchPending(ctx, 10)
	require.Error(t, err)
	require.Zero(t, n)
	require.Equal(t, 8, sender.Calls()) // a,b third attempt + c second attempt
	n, err = svc.DispatchPending(ctx, 10)
	require.Error(t, err)
	require.Zero(t, n)
	require.Equal(t, 9, sender.Calls()) // c third attempt
	n, err = svc.DispatchPending(ctx, 10)
	require.NoError(t, err)
	require.Zero(t, n)
	require.Equal(t, 9, sender.Calls())
}

func TestNotifyServiceConcurrentEnqueueDedupesSafely(t *testing.T) {
	st, red := newNotifyTestEnv(t)
	ctx := context.Background()
	eng := seedNotifyEngagement(t, st)
	red.AddSecret("Sup3rSecret!")
	now := time.Date(2026, 12, 20, 17, 0, 0, 0, time.UTC)
	sender := &notifyFakeSender{}
	svc := &NotifyService{
		Store: st, Redactor: red, Sender: sender, MaxAttempts: 3,
		Now: func() time.Time { return now },
	}

	trig := notifyTestTrigger(eng.ID)
	const workers = 8
	ids := make([]string, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ids[i], errs[i] = svc.Enqueue(ctx, trig)
		}(i)
	}
	wg.Wait()
	for i := 0; i < workers; i++ {
		require.NoError(t, errs[i])
		require.Equal(t, ids[0], ids[i])
		require.NotEmpty(t, ids[i])
	}
	require.Equal(t, 1, sender.Calls())
	list, err := st.ListCampaignTriggersByEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.False(t, list[0].NotifiedAt.IsZero())
	require.NotContains(t, list[0].PayloadRedactedJSON, "Sup3rSecret!")
	notifiedEvents, err := st.ListEventsByKindAndActor(ctx, EventCampaignTriggerNotified, eng.ID)
	require.NoError(t, err)
	require.Len(t, notifiedEvents, 1)
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestNotifyServiceValidationErrorsAreSafe(t *testing.T) {
	st, red := newNotifyTestEnv(t)
	ctx := context.Background()
	eng := seedNotifyEngagement(t, st)
	red.AddSecret("Sup3rSecret!")
	now := time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC)

	var nilSvc *NotifyService
	_, err := nilSvc.Enqueue(ctx, notifyTestTrigger(eng.ID))
	require.Error(t, err)
	n, err := nilSvc.DispatchPending(ctx, 10)
	require.Error(t, err)
	require.Zero(t, n)
	_, err = (&NotifyService{}).Enqueue(ctx, notifyTestTrigger(eng.ID))
	require.Error(t, err)
	n, err = (&NotifyService{}).DispatchPending(ctx, 10)
	require.Error(t, err)
	require.Zero(t, n)

	sender := &notifyFakeSender{}
	svc := &NotifyService{Store: st, Redactor: red, Sender: sender, Now: func() time.Time { return now }}

	// Invalid enums are rejected with the secret redacted from the error.
	badPhase := notifyTestTrigger(eng.ID)
	badPhase.DedupeKey = "bad:phase"
	badPhase.Phase = domain.TriggerPhase("Sup3rSecret!")
	_, err = svc.Enqueue(ctx, badPhase)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "Sup3rSecret!")

	badKind := notifyTestTrigger(eng.ID)
	badKind.DedupeKey = "bad:kind"
	badKind.Kind = domain.TriggerKind("Sup3rSecret!")
	_, err = svc.Enqueue(ctx, badKind)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "Sup3rSecret!")

	// Missing engagement (FK failure) must not leak payload secrets.
	missingEng := notifyTestTrigger("eng-missing")
	missingEng.PayloadRedactedJSON = `{"milestone":"m","detail":"Sup3rSecret!"}`
	_, err = svc.Enqueue(ctx, missingEng)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "Sup3rSecret!")

	// No trigger rows were written by the failed validations.
	list, err := st.ListCampaignTriggersByEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.Empty(t, list)

	// A missing sender is recorded as a failed attempt rather than panicking
	// or falsely marking the trigger notified.
	noSender := &NotifyService{
		Store: st, Redactor: red, Sender: nil, MaxAttempts: 1,
		Now: func() time.Time { return now },
	}
	trig := notifyTestTrigger(eng.ID)
	id, err := noSender.Enqueue(ctx, trig)
	require.NoError(t, err)
	require.NotEmpty(t, id)
	got, err := st.GetCampaignTrigger(ctx, id)
	require.NoError(t, err)
	require.True(t, got.NotifiedAt.IsZero())
	require.Contains(t, got.NotifyError, "attempt 1/1:")
	require.Contains(t, got.NotifyError, "sender not configured")
	require.NotContains(t, got.NotifyError, "Sup3rSecret!")
	n, err = noSender.DispatchPending(ctx, 10)
	require.NoError(t, err)
	require.Zero(t, n)
}

func TestNotifyServiceWithMinimalTelegramAdapterEndToEnd(t *testing.T) {
	st, red := newNotifyTestEnv(t)
	ctx := context.Background()
	eng := seedNotifyEngagement(t, st)
	const secret = "Sup3rSecret!"
	const token = "123456:SENTINEL_TOKEN_abc"
	red.AddSecret(secret)

	type capturedRequest struct {
		path    string
		method  string
		chatID  string
		text    string
		bodyErr error
	}
	var mu sync.Mutex
	var captured []capturedRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ChatID string `json:"chat_id"`
			Text   string `json:"text"`
		}
		err := json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		captured = append(captured, capturedRequest{
			path: r.URL.Path, method: r.Method, chatID: body.ChatID, text: body.Text, bodyErr: err,
		})
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
	defer srv.Close()

	sender := notify.NewTelegramSender(token, "-1001234567890", srv.Client())
	sender.BaseURL = srv.URL
	now := time.Date(2026, 12, 20, 19, 0, 0, 0, time.UTC)
	svc := &NotifyService{
		Store: st, Redactor: red, Sender: sender, MaxAttempts: 2,
		Now: func() time.Time { return now },
	}
	trig := domain.CampaignTrigger{
		ID: "tr-e2e", EngagementID: eng.ID, Phase: domain.TriggerPhaseLive,
		Kind: domain.TriggerChainMilestone, RunID: "run-1", NodeID: "node-1",
		DedupeKey: "live:run-1:node-1:interaction-1",
		PayloadRedactedJSON: `{
			"milestone":"admin_visited_xss",
			"target":"app.example.test",
			"evidence_link":"/api/v1/artifacts/art-1",
			"detail":"Sup3rSecret!",
			"token":"bot123456:SENTINEL_TOKEN_abc"
		}`,
	}
	id, err := svc.Enqueue(ctx, trig)
	require.NoError(t, err)
	require.Equal(t, "tr-e2e", id)

	mu.Lock()
	require.Len(t, captured, 1)
	req := captured[0]
	mu.Unlock()
	require.NoError(t, req.bodyErr)
	require.Equal(t, http.MethodPost, req.method)
	require.Equal(t, "/bot"+token+"/sendMessage", req.path)
	require.Equal(t, "-1001234567890", req.chatID)
	require.Contains(t, req.text, "campaign: ACME Campaign (eng-1)")
	require.Contains(t, req.text, "phase: live")
	require.Contains(t, req.text, "kind: chain_milestone")
	require.Contains(t, req.text, "target: app.example.test")
	require.Contains(t, req.text, "run: run-1")
	require.Contains(t, req.text, "milestone: admin_visited_xss")
	require.Contains(t, req.text, "link: /api/v1/artifacts/art-1")
	require.NotContains(t, req.text, secret)
	require.NotContains(t, req.text, token)
	require.NotContains(t, req.text, "detail")

	got, err := st.GetCampaignTrigger(ctx, id)
	require.NoError(t, err)
	require.False(t, got.NotifiedAt.IsZero())
	require.Empty(t, got.NotifyError)
	require.NotContains(t, got.PayloadRedactedJSON, secret)
	require.NotContains(t, got.PayloadRedactedJSON, token)

	// The real adapter's connection error must not leak the bot token into the
	// trigger row, audit events, DB, or DispatchPending's error.
	sender.BaseURL = "http://127.0.0.1:1"
	failTrig := trig
	failTrig.ID = "tr-e2e-fail"
	failTrig.DedupeKey = "live:run-1:node-1:interaction-2"
	failTrig.PayloadRedactedJSON = `{"milestone":"admin_visited_xss","detail":"Sup3rSecret!"}`
	failID, err := svc.Enqueue(ctx, failTrig)
	require.NoError(t, err)
	gotFail, err := st.GetCampaignTrigger(ctx, failID)
	require.NoError(t, err)
	require.True(t, gotFail.NotifiedAt.IsZero())
	require.Contains(t, gotFail.NotifyError, "attempt 1/2:")
	require.NotContains(t, gotFail.NotifyError, token)
	require.NotContains(t, gotFail.NotifyError, secret)

	n, err := svc.DispatchPending(ctx, 10)
	require.Error(t, err)
	require.Zero(t, n)
	require.NotContains(t, err.Error(), token)
	require.NotContains(t, err.Error(), secret)
	gotFail, err = st.GetCampaignTrigger(ctx, failID)
	require.NoError(t, err)
	require.True(t, gotFail.NotifiedAt.IsZero())
	require.Contains(t, gotFail.NotifyError, "attempt 2/2:")
	require.NotContains(t, gotFail.NotifyError, token)
	require.NotContains(t, gotFail.NotifyError, secret)

	require.NoError(t, st.VerifyEventChain(ctx))
	assertNotifyNoSecretInDB(t, st, secret)
	assertNotifyNoSecretInDB(t, st, token)
}
