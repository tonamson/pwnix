package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/notify"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

type notifyChainTestEnv struct {
	t         *testing.T
	ctx       context.Context
	ts        *httptest.Server
	st        *store.Store
	token     string
	dbPath    string
	dir       string
	now       *time.Time
	nowFn     func() time.Time
	sealer    *secrets.Sealer
	redactor  *vault.Redactor
	vault     *vault.Service
	verify    *verify.Service
	approvals *approval.Service
	notify    *notify.Service
	chains    *verify.ChainService
}

func newNotifyChainTestEnv(t *testing.T) *notifyChainTestEnv {
	t.Helper()
	ctx := context.Background()
	fixed := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	now := &fixed
	nowFn := func() time.Time { return *now }
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "rt.db")
	st, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{17}, 32))
	require.NoError(t, err)
	redactor := vault.NewRedactor()
	vaultSvc := &vault.Service{Store: st, Sealer: sealer, Redactor: redactor, Now: nowFn}
	verifySvc := &verify.Service{Store: st, Now: nowFn, MinLabReplays: 1}
	approvalSvc := &approval.Service{Store: st, Now: nowFn}
	notifySvc := &notify.Service{
		Store: st, Sealer: sealer, Redactor: redactor, Now: nowFn,
		TelegramBaseURL: notify.DefaultTelegramBaseURL,
	}
	chainSvc := &verify.ChainService{
		Store: st, Now: nowFn, Approvals: approvalSvc, Findings: verifySvc, Redactor: redactor,
	}
	token := "notify-chain-api-test-token-0123456789"
	srv := New(Deps{
		Store:     st,
		Sealer:    sealer,
		Auth:      NewAuth(token),
		Now:       nowFn,
		Vault:     vaultSvc,
		Verify:    verifySvc,
		Approvals: approvalSvc,
		Notify:    notifySvc,
		Chains:    chainSvc,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &notifyChainTestEnv{
		t: t, ctx: ctx, ts: ts, st: st, token: token, dbPath: dbPath, dir: dir,
		now: now, nowFn: nowFn, sealer: sealer, redactor: redactor, vault: vaultSvc,
		verify: verifySvc, approvals: approvalSvc, notify: notifySvc, chains: chainSvc,
	}
}

func (env *notifyChainTestEnv) do(method, path string, body any) (*http.Response, []byte) {
	env.t.Helper()
	return doJSON(env.t, method, env.ts.URL+path, env.token, body)
}

func seedNotifyChainEngagement(t *testing.T, st *store.Store, now time.Time, name string) string {
	t.Helper()
	id := uuid.NewString()
	require.NoError(t, st.CreateEngagement(context.Background(), domain.Engagement{
		ID: id, Name: name, Status: domain.EngagementActive,
		Profile: domain.EngagementProfileWeb, Environment: domain.EnvironmentLab,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	return id
}

func seedNotifyChainRun(t *testing.T, st *store.Store, now time.Time, engagementID, goal string) domain.Run {
	t.Helper()
	run := domain.Run{
		ID: uuid.NewString(), EngagementID: engagementID, Goal: goal,
		Origin: domain.OriginAPI, Status: domain.RunQueued,
		ModelRoutingJSON: "{}", CreatedAt: now,
	}
	require.NoError(t, st.CreateRun(context.Background(), run))
	return run
}

func seedNotifyChainFinding(t *testing.T, env *notifyChainTestEnv, engagementID, runID, title string, severity domain.Severity, policy string, verified bool) domain.Finding {
	t.Helper()
	f, err := env.verify.CreateFinding(env.ctx, domain.Finding{
		EngagementID: engagementID, RunID: runID, NodeID: "node-1",
		Title: title, Severity: severity, Status: domain.FindingStatusCandidate,
		Summary: "summary", Impact: "impact", Remediation: "fix",
		VerificationPolicy: policy,
	})
	require.NoError(t, err)
	if verified {
		require.NoError(t, env.st.UpdateFindingStatus(env.ctx, f.ID, domain.FindingStatusVerified))
		updated, getErr := env.st.GetFinding(env.ctx, f.ID)
		require.NoError(t, getErr)
		f = *updated
	}
	return f
}

func TestNotificationSettingsCRUDAuthMaskingAndAudit(t *testing.T) {
	env := newNotifyChainTestEnv(t)

	authCases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/settings/notifications"},
		{http.MethodPost, "/api/v1/settings/notifications"},
		{http.MethodPut, "/api/v1/settings/notifications/ch-1"},
		{http.MethodDelete, "/api/v1/settings/notifications/ch-1"},
		{http.MethodPost, "/api/v1/settings/notifications/ch-1/test"},
		{http.MethodGet, "/api/v1/settings/notifications/ch-1/deliveries"},
	}
	for _, tc := range authCases {
		resp, data := doJSON(t, tc.method, env.ts.URL+tc.path, "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
		require.Equal(t, "unauthorized", errorCode(t, data))
	}

	const token = "123:ABCxyz_SECRET"
	resp, data := env.do(http.MethodPost, "/api/v1/settings/notifications", map[string]any{
		"name":              "Ops bot",
		"kind":              "telegram",
		"bot_token":         token,
		"chat_ids":          []any{111, "222"},
		"enabled":           true,
		"min_severity":      "medium",
		"notify_on":         []string{"new_finding", "chain_upgraded"},
		"engagement_filter": []string{"eng-1"},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	require.NotContains(t, string(data), token)
	require.NotContains(t, string(data), "ABCxyz")
	require.NotContains(t, string(data), "bot_token_encrypted")
	created := decodeObject(t, data)
	channelID := created["id"].(string)
	require.NotEmpty(t, channelID)
	require.Equal(t, "Ops bot", created["name"])
	require.Equal(t, "telegram", created["kind"])
	require.Equal(t, true, created["token_set"])
	require.Equal(t, "****", created["token_masked"])
	require.Equal(t, `["111","222"]`, created["chat_ids_json"])
	require.Equal(t, true, created["enabled"])
	require.Equal(t, "medium", created["min_severity"])
	require.Equal(t, `["new_finding","chain_upgraded"]`, created["notify_on_json"])
	require.Equal(t, `["eng-1"]`, created["engagement_filter_json"])
	require.NotContains(t, created, "bot_token")

	requireNoPlaintextInDB(t, env.dbPath, token)
	rawChannel, err := env.st.GetNotificationChannel(env.ctx, channelID)
	require.NoError(t, err)
	plain, err := env.sealer.Open(rawChannel.BotTokenEncrypted)
	require.NoError(t, err)
	require.Equal(t, token, string(plain))

	createEvents := eventsOfKind(t, env.st, "notification_channel_created")
	require.Len(t, createEvents, 1)
	require.NotContains(t, createEvents[0].PayloadJSON, token)
	require.NotContains(t, createEvents[0].PayloadJSON, "ABCxyz")
	var createPayload map[string]any
	require.NoError(t, json.Unmarshal([]byte(createEvents[0].PayloadJSON), &createPayload))
	require.Equal(t, channelID, createPayload["channel_id"])
	require.Equal(t, true, createPayload["token_set"])
	require.NoError(t, env.st.VerifyEventChain(env.ctx))

	resp, data = env.do(http.MethodGet, "/api/v1/settings/notifications", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), token)
	require.NotContains(t, string(data), "bot_token_encrypted")
	var list struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &list))
	require.Len(t, list.Data, 1)
	require.Equal(t, channelID, list.Data[0]["id"])
	require.Equal(t, "****", list.Data[0]["token_masked"])

	// PUT with an empty bot_token keeps the existing sealed token.
	resp, data = env.do(http.MethodPut, "/api/v1/settings/notifications/"+channelID, map[string]any{
		"name": "Renamed", "enabled": false, "min_severity": "high", "bot_token": "",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	updated := decodeObject(t, data)
	require.Equal(t, "Renamed", updated["name"])
	require.Equal(t, false, updated["enabled"])
	require.Equal(t, "high", updated["min_severity"])
	require.Equal(t, true, updated["token_set"])
	require.Equal(t, "****", updated["token_masked"])
	require.NotContains(t, string(data), token)
	rawChannel, err = env.st.GetNotificationChannel(env.ctx, channelID)
	require.NoError(t, err)
	plain, err = env.sealer.Open(rawChannel.BotTokenEncrypted)
	require.NoError(t, err)
	require.Equal(t, token, string(plain), "empty bot_token on update must keep the existing token")
	requireNoPlaintextInDB(t, env.dbPath, token)
	updateEvents := eventsOfKind(t, env.st, "notification_channel_updated")
	require.Len(t, updateEvents, 1)
	require.NotContains(t, updateEvents[0].PayloadJSON, token)

	// Rotate the token and chat IDs.
	const newToken = "456:NEWtoken_9"
	resp, data = env.do(http.MethodPut, "/api/v1/settings/notifications/"+channelID, map[string]any{
		"bot_token": newToken, "chat_ids": []string{"333"},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), newToken)
	require.NotContains(t, string(data), "NEWtoken")
	rawChannel, err = env.st.GetNotificationChannel(env.ctx, channelID)
	require.NoError(t, err)
	plain, err = env.sealer.Open(rawChannel.BotTokenEncrypted)
	require.NoError(t, err)
	require.Equal(t, newToken, string(plain))
	require.Equal(t, `["333"]`, rawChannel.ChatIDsJSON)
	requireNoPlaintextInDB(t, env.dbPath, token, newToken)

	// A token pasted into the name is redacted in both the response and audit.
	resp, data = env.do(http.MethodPut, "/api/v1/settings/notifications/"+channelID, map[string]any{
		"name": "Ops " + newToken,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), newToken)
	require.NotContains(t, string(data), "NEWtoken")
	redacted := decodeObject(t, data)
	require.Contains(t, redacted["name"], "[REDACTED]")
	updateEvents = eventsOfKind(t, env.st, "notification_channel_updated")
	require.Len(t, updateEvents, 3)
	require.NotContains(t, updateEvents[2].PayloadJSON, newToken)
	require.NoError(t, env.st.VerifyEventChain(env.ctx))

	// Validation failures return 400 and never echo secrets.
	base := func() map[string]any {
		return map[string]any{
			"name": "Validation", "kind": "telegram", "bot_token": token,
			"chat_ids": []any{111}, "enabled": true, "min_severity": "low",
		}
	}
	validationCases := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"missing token", func(b map[string]any) { delete(b, "bot_token") }},
		{"invalid token format", func(b map[string]any) { b["bot_token"] = "not-a-token" }},
		{"empty chat ids", func(b map[string]any) { b["chat_ids"] = []any{} }},
		{"nonnumeric chat id", func(b map[string]any) { b["chat_ids"] = []any{"abc"} }},
		{"duplicate chat id", func(b map[string]any) { b["chat_ids"] = []any{111, 111} }},
		{"invalid severity", func(b map[string]any) { b["min_severity"] = "urgent" }},
		{"invalid notify_on", func(b map[string]any) { b["notify_on"] = []string{"bogus"} }},
		{"invalid kind", func(b map[string]any) { b["kind"] = "email" }},
		{"wrong enabled type", func(b map[string]any) { b["enabled"] = "yes" }},
		{"unknown field", func(b map[string]any) { b["bogus"] = true }},
	}
	for _, tc := range validationCases {
		body := base()
		tc.mutate(body)
		resp, data = env.do(http.MethodPost, "/api/v1/settings/notifications", body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, tc.name+": "+string(data))
		require.NotContains(t, string(data), token)
		require.NotContains(t, string(data), "not-a-token")
	}
	resp, data = env.do(http.MethodPut, "/api/v1/settings/notifications/"+channelID, map[string]any{"bogus": true})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// Explicit JSON null is rejected for every non-nullable update/create field.
	for _, field := range []string{"name", "kind", "bot_token", "enabled", "min_severity", "chat_ids", "notify_on", "engagement_filter"} {
		resp, data = env.do(http.MethodPut, "/api/v1/settings/notifications/"+channelID, map[string]any{field: nil})
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "update null "+field+": "+string(data))
		body := base()
		body[field] = nil
		resp, data = env.do(http.MethodPost, "/api/v1/settings/notifications", body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "create null "+field+": "+string(data))
	}
	rawChannel, err = env.st.GetNotificationChannel(env.ctx, channelID)
	require.NoError(t, err)
	plain, err = env.sealer.Open(rawChannel.BotTokenEncrypted)
	require.NoError(t, err)
	require.Equal(t, newToken, string(plain), "rejected null updates must not change the stored token")

	// Missing resources return 404.
	resp, data = env.do(http.MethodPut, "/api/v1/settings/notifications/missing", map[string]any{"name": "X"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodGet, "/api/v1/settings/notifications/missing/deliveries", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/settings/notifications/missing/test", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	// Delete returns 204 and is audited without the token.
	resp, data = env.do(http.MethodDelete, "/api/v1/settings/notifications/"+channelID, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, string(data))
	require.Empty(t, data)
	resp, data = env.do(http.MethodGet, "/api/v1/settings/notifications", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &list))
	require.Empty(t, list.Data)
	deleteEvents := eventsOfKind(t, env.st, "notification_channel_deleted")
	require.Len(t, deleteEvents, 1)
	require.NotContains(t, deleteEvents[0].PayloadJSON, token)
	require.NotContains(t, deleteEvents[0].PayloadJSON, newToken)
	resp, data = env.do(http.MethodDelete, "/api/v1/settings/notifications/"+channelID, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.NoError(t, env.st.VerifyEventChain(env.ctx))
}

func TestNotificationSettingsTestEndpointAndDeliveriesRedaction(t *testing.T) {
	env := newNotifyChainTestEnv(t)
	const token = "789:TelegramSecret_XYZ"

	var mu sync.Mutex
	var paths []string
	var chatIDs []int64
	telegram := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ChatID int64  `json:"chat_id"`
			Text   string `json:"text"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		mu.Lock()
		paths = append(paths, r.URL.Path)
		chatIDs = append(chatIDs, body.ChatID)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if body.ChatID == 222 {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": false, "error_code": 401,
				"description": "Unauthorized bot" + token + " token=" + token,
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true, "result": map[string]any{"message_id": 7},
		})
	}))
	defer telegram.Close()
	env.notify.TelegramBaseURL = telegram.URL
	env.notify.HTTP = telegram.Client()

	resp, data := env.do(http.MethodPost, "/api/v1/settings/notifications", map[string]any{
		"name": "Test Channel", "kind": "telegram", "bot_token": token,
		"chat_ids": []any{111, 222}, "enabled": true, "min_severity": "low",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	channelID := decodeObject(t, data)["id"].(string)

	resp, data = env.do(http.MethodPost, "/api/v1/settings/notifications/"+channelID+"/test", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), token)
	require.NotContains(t, string(data), "TelegramSecret")
	var testResp struct {
		Results []struct {
			ChatID int64  `json:"chat_id"`
			OK     bool   `json:"ok"`
			Error  string `json:"error"`
		} `json:"results"`
	}
	require.NoError(t, json.Unmarshal(data, &testResp))
	require.Len(t, testResp.Results, 2)
	require.Equal(t, int64(111), testResp.Results[0].ChatID)
	require.True(t, testResp.Results[0].OK)
	require.Empty(t, testResp.Results[0].Error)
	require.Equal(t, int64(222), testResp.Results[1].ChatID)
	require.False(t, testResp.Results[1].OK)
	require.NotEmpty(t, testResp.Results[1].Error)
	require.Contains(t, testResp.Results[1].Error, "[REDACTED]")
	require.NotContains(t, testResp.Results[1].Error, token)
	require.NotContains(t, testResp.Results[1].Error, "TelegramSecret")
	mu.Lock()
	require.Equal(t, []string{"/bot" + token + "/sendMessage", "/bot" + token + "/sendMessage"}, paths)
	require.Equal(t, []int64{111, 222}, chatIDs)
	mu.Unlock()

	testEvents := eventsOfKind(t, env.st, "notification_channel_tested")
	require.Len(t, testEvents, 1)
	require.NotContains(t, testEvents[0].PayloadJSON, token)
	require.NotContains(t, testEvents[0].PayloadJSON, "TelegramSecret")
	var testPayload map[string]any
	require.NoError(t, json.Unmarshal([]byte(testEvents[0].PayloadJSON), &testPayload))
	require.Equal(t, channelID, testPayload["channel_id"])
	require.Equal(t, float64(1), testPayload["ok_count"])
	require.Equal(t, float64(1), testPayload["failed_count"])

	// Deliveries are scoped to the channel, bounded, newest-first and redacted.
	now := *env.now
	for i := 0; i < 3; i++ {
		require.NoError(t, env.st.CreateNotificationDelivery(env.ctx, domain.NotificationDelivery{
			ID: uuid.NewString(), ChannelID: channelID,
			DedupeKey: fmt.Sprintf("finding:f1:new_finding:%d", i),
			EventKind: "new_finding", FindingID: "f1", ChatID: "111",
			Status: domain.NotificationDeliveryStatusFailed, Attempts: 2,
			LastError: "upstream token=" + token + " bot" + token,
			CreatedAt: now.Add(time.Duration(i) * time.Second),
			UpdatedAt: now.Add(time.Duration(i) * time.Second),
		}))
	}
	other, err := env.notify.CreateChannel(env.ctx, notify.ChannelInput{
		Name: "Other", BotToken: "321:OtherToken_1", ChatIDs: []int64{444}, Enabled: true,
	})
	require.NoError(t, err)
	require.NoError(t, env.st.CreateNotificationDelivery(env.ctx, domain.NotificationDelivery{
		ID: uuid.NewString(), ChannelID: other.ID, DedupeKey: "other-key",
		EventKind: "new_finding", FindingID: "f2", ChatID: "444",
		Status: domain.NotificationDeliveryStatusSent, Attempts: 1,
		CreatedAt: now, UpdatedAt: now,
	}))

	resp, data = env.do(http.MethodGet, "/api/v1/settings/notifications/"+channelID+"/deliveries?limit=2", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), token)
	require.NotContains(t, string(data), "TelegramSecret")
	require.NotContains(t, string(data), "OtherToken")
	var deliveries struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &deliveries))
	require.Len(t, deliveries.Data, 2)
	for _, d := range deliveries.Data {
		require.Equal(t, channelID, d["channel_id"])
		require.NotEqual(t, other.ID, d["channel_id"])
		lastError, _ := d["last_error"].(string)
		require.Contains(t, lastError, "[REDACTED]")
		require.NotContains(t, lastError, token)
	}
	require.Equal(t, "finding:f1:new_finding:2", deliveries.Data[0]["dedupe_key"])
	for _, rawLimit := range []string{"0", "201", "abc"} {
		resp, data = env.do(http.MethodGet, "/api/v1/settings/notifications/"+channelID+"/deliveries?limit="+rawLimit, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, rawLimit+": "+string(data))
	}
	resp, data = env.do(http.MethodGet, "/api/v1/settings/notifications/"+channelID+"/deliveries", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &deliveries))
	require.Len(t, deliveries.Data, 3)

	// Invalid channel id is a 400; corrupt ciphertext fails as a 502 and
	// invalid stored chat IDs fail as a 400 without any outbound call.
	longID := strings.Repeat("a", 129)
	resp, data = env.do(http.MethodPost, "/api/v1/settings/notifications/"+longID+"/test", nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	corrupt, err := env.notify.CreateChannel(env.ctx, notify.ChannelInput{
		Name: "Corrupt", BotToken: "555:CorruptToken_1", ChatIDs: []int64{555}, Enabled: true,
	})
	require.NoError(t, err)
	_, err = env.st.DB().ExecContext(env.ctx, `UPDATE notification_channels SET bot_token_encrypted=? WHERE id=?`, []byte("not-valid-ciphertext"), corrupt.ID)
	require.NoError(t, err)
	resp, data = env.do(http.MethodPost, "/api/v1/settings/notifications/"+corrupt.ID+"/test", nil)
	require.Equal(t, http.StatusBadGateway, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "not-valid-ciphertext")

	badChats, err := env.notify.CreateChannel(env.ctx, notify.ChannelInput{
		Name: "Bad chats", BotToken: "556:BadChatsToken_1", ChatIDs: []int64{556}, Enabled: true,
	})
	require.NoError(t, err)
	_, err = env.st.DB().ExecContext(env.ctx, `UPDATE notification_channels SET chat_ids_json=? WHERE id=?`, `["not-a-chat"]`, badChats.ID)
	require.NoError(t, err)
	resp, data = env.do(http.MethodPost, "/api/v1/settings/notifications/"+badChats.ID+"/test", nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "not-a-chat")
	require.NoError(t, env.st.VerifyEventChain(env.ctx))
}

func TestNotificationsAndChainsFailClosedWhenUnconfigured(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{19}, 32))
	require.NoError(t, err)
	const token = "minimal-deps-token-0123456789abcdef"
	srv := New(Deps{Store: st, Sealer: sealer, Auth: NewAuth(token), Now: time.Now})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/notifications", token, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	require.Equal(t, "unavailable", errorCode(t, data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/settings/notifications", token, map[string]any{"name": "x"})
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/notifications/ch-1", token, map[string]any{"name": "x"})
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/settings/notifications/ch-1", token, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/settings/notifications/ch-1/test", token, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/notifications/ch-1/deliveries", token, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	require.Equal(t, "unavailable", errorCode(t, data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/run-1/chains", token, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	require.Equal(t, "unavailable", errorCode(t, data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/findings/f-1/chains", token, map[string]any{"title": "x"})
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/chains/ch-1/verify", token, map[string]any{})
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/chains/ch-1/reject", token, map[string]any{"reason": "x"})
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
}
