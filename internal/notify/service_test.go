package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

func notifyTestSealer(t *testing.T) *secrets.Sealer {
	t.Helper()
	sealer, err := secrets.New(bytes.Repeat([]byte{0x42}, 32))
	require.NoError(t, err)
	return sealer
}

func openNotifyTestStore(t *testing.T) (*store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "notify.db")
	st, err := store.Open(context.Background(), path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	return st, dir
}

func notifyTestBoolPtr(v bool) *bool { return &v }

// notifyDirContains reports whether any file under dir contains needle bytes.
// SQLite WAL/SHM sidecar files are scanned too so a plaintext leak in the WAL
// cannot hide from the test.
func notifyDirContains(t *testing.T, dir string, needle []byte) bool {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		require.NoError(t, err)
		if bytes.Contains(data, needle) {
			return true
		}
	}
	return false
}

func TestChannelTokenEncryptedAndMasked(t *testing.T) {
	ctx := context.Background()
	st, dbDir := openNotifyTestStore(t)
	sealer := notifyTestSealer(t)
	now := time.Date(2026, 12, 22, 15, 0, 0, 0, time.UTC)
	svc := &Service{
		Store:    st,
		Sealer:   sealer,
		Redactor: vault.NewRedactor(),
		Now:      func() time.Time { return now },
	}
	const token = "123:ABCxyz"

	created, err := svc.CreateChannel(ctx, ChannelInput{
		Name:             "Ops Telegram",
		Kind:             domain.NotificationChannelKindTelegram,
		BotToken:         token,
		ChatIDs:          []int64{111, 222},
		Enabled:          true,
		MinSeverity:      domain.SeverityMedium,
		NotifyOn:         []string{domain.NotificationEventNewFinding, domain.NotificationEventChainUpgraded},
		EngagementFilter: []string{"eng-1"},
	})
	require.NoError(t, err)
	require.NotEmpty(t, created.ID)
	require.NotEmpty(t, created.BotTokenEncrypted)
	require.NotEqual(t, []byte(token), created.BotTokenEncrypted)
	require.Equal(t, now, created.CreatedAt)
	require.Equal(t, now, created.UpdatedAt)
	require.False(t, bytes.Contains(created.BotTokenEncrypted, []byte(token)))
	require.Equal(t, `["111","222"]`, created.ChatIDsJSON)
	require.Equal(t, `["new_finding","chain_upgraded"]`, created.NotifyOnJSON)
	require.Equal(t, `["eng-1"]`, created.EngagementFilterJSON)
	require.True(t, created.Enabled)
	require.Equal(t, domain.SeverityMedium, created.MinSeverity)

	// Stored ciphertext decrypts to the original token, and the raw DB files
	// never contain the plaintext token.
	raw, err := st.GetNotificationChannel(ctx, created.ID)
	require.NoError(t, err)
	plain, err := sealer.Open(raw.BotTokenEncrypted)
	require.NoError(t, err)
	require.Equal(t, token, string(plain))
	require.False(t, notifyDirContains(t, dbDir, []byte(token)))
	require.False(t, notifyDirContains(t, dbDir, []byte("ABCxyz")))
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM notification_channels`).Scan(new(int)))

	// Masked list/get never expose ciphertext or plaintext token.
	masked, err := svc.ListMasked(ctx)
	require.NoError(t, err)
	require.Len(t, masked, 1)
	require.Equal(t, created.ID, masked[0].ID)
	require.True(t, masked[0].TokenSet)
	require.Equal(t, "****", masked[0].TokenMasked)
	require.Equal(t, created.ChatIDsJSON, masked[0].ChatIDsJSON)
	require.Equal(t, created.MinSeverity, masked[0].MinSeverity)
	require.Equal(t, created.NotifyOnJSON, masked[0].NotifyOnJSON)
	require.Equal(t, created.EngagementFilterJSON, masked[0].EngagementFilterJSON)
	maskedJSON, err := json.Marshal(masked)
	require.NoError(t, err)
	require.NotContains(t, string(maskedJSON), token)
	require.NotContains(t, string(maskedJSON), "ABCxyz")
	require.NotContains(t, string(maskedJSON), "bot_token_encrypted")
	require.NotContains(t, string(maskedJSON), "BotTokenEncrypted")

	gotMasked, err := svc.GetChannel(ctx, created.ID)
	require.NoError(t, err)
	require.Equal(t, masked[0], *gotMasked)
	_, err = svc.GetChannel(ctx, "missing-channel")
	require.ErrorIs(t, err, store.ErrNotFound)

	// Update with an empty token preserves the existing encrypted value while
	// mutating other fields.
	storedBefore, err := st.GetNotificationChannel(ctx, created.ID)
	require.NoError(t, err)
	now = now.Add(time.Minute)
	updated, err := svc.UpdateChannel(ctx, created.ID, ChannelUpdate{
		Name:        "Ops Telegram Renamed",
		ChatIDs:     []int64{333},
		Enabled:     notifyTestBoolPtr(false),
		MinSeverity: domain.SeverityHigh,
	})
	require.NoError(t, err)
	require.Equal(t, storedBefore.BotTokenEncrypted, updated.BotTokenEncrypted)
	require.Equal(t, "Ops Telegram Renamed", updated.Name)
	require.Equal(t, `["333"]`, updated.ChatIDsJSON)
	require.False(t, updated.Enabled)
	require.Equal(t, domain.SeverityHigh, updated.MinSeverity)
	require.Equal(t, `["new_finding","chain_upgraded"]`, updated.NotifyOnJSON)
	require.Equal(t, `["eng-1"]`, updated.EngagementFilterJSON)
	require.Equal(t, created.CreatedAt, updated.CreatedAt)
	require.Equal(t, now, updated.UpdatedAt)
	plain, err = sealer.Open(updated.BotTokenEncrypted)
	require.NoError(t, err)
	require.Equal(t, token, string(plain))
	require.False(t, notifyDirContains(t, dbDir, []byte(token)))
	maskedAfterUpdate, err := svc.ListMasked(ctx)
	require.NoError(t, err)
	require.Len(t, maskedAfterUpdate, 1)
	require.True(t, maskedAfterUpdate[0].TokenSet)
	require.Equal(t, "****", maskedAfterUpdate[0].TokenMasked)
	require.False(t, maskedAfterUpdate[0].Enabled)

	// Update with a new token re-seals and replaces the stored ciphertext; old
	// ciphertext snapshots remain decryptable in memory, while the stored row
	// now decrypts to the new token and neither plaintext appears in DB bytes.
	const newToken = "456:DEF_uvw-9"
	now = now.Add(time.Minute)
	replaced, err := svc.UpdateChannel(ctx, created.ID, ChannelUpdate{BotToken: newToken})
	require.NoError(t, err)
	require.NotEqual(t, storedBefore.BotTokenEncrypted, replaced.BotTokenEncrypted)
	require.NotEqual(t, updated.BotTokenEncrypted, replaced.BotTokenEncrypted)
	_, err = sealer.Open(storedBefore.BotTokenEncrypted)
	require.NoError(t, err) // old ciphertext snapshot still valid in memory, but stored value differs
	_, err = sealer.Open(updated.BotTokenEncrypted)
	require.NoError(t, err)
	plainNew, err := sealer.Open(replaced.BotTokenEncrypted)
	require.NoError(t, err)
	require.Equal(t, newToken, string(plainNew))
	require.False(t, notifyDirContains(t, dbDir, []byte(token)))
	require.False(t, notifyDirContains(t, dbDir, []byte(newToken)))
	require.False(t, notifyDirContains(t, dbDir, []byte("DEF_uvw-9")))

	// Invalid replacement token fails closed without modifying ciphertext and
	// without echoing the token.
	_, err = svc.UpdateChannel(ctx, created.ID, ChannelUpdate{BotToken: "999:SENTINEL_TOKEN_zzz/bad"})
	require.Error(t, err)
	require.NotContains(t, err.Error(), "SENTINEL_TOKEN")
	storedAfterBadUpdate, err := st.GetNotificationChannel(ctx, created.ID)
	require.NoError(t, err)
	require.Equal(t, replaced.BotTokenEncrypted, storedAfterBadUpdate.BotTokenEncrypted)

	// Update missing channel maps to ErrNotFound.
	_, err = svc.UpdateChannel(ctx, "missing-channel", ChannelUpdate{Name: "Nope"})
	require.ErrorIs(t, err, store.ErrNotFound)
	require.NotContains(t, err.Error(), token)
	require.NotContains(t, err.Error(), newToken)

	// Strict validation failures never echo the token and do not write rows.
	secretSentinel := "999:SENTINEL_TOKEN_zzz"
	invalidInputs := []struct {
		name   string
		mutate func(in *ChannelInput)
	}{
		{"empty token", func(in *ChannelInput) { in.BotToken = "" }},
		{"token missing colon", func(in *ChannelInput) { in.BotToken = "123ABCxyz" }},
		{"token missing digits", func(in *ChannelInput) { in.BotToken = ":ABCxyz" }},
		{"token slash", func(in *ChannelInput) { in.BotToken = secretSentinel + "/x" }},
		{"token whitespace", func(in *ChannelInput) { in.BotToken = secretSentinel + " x" }},
		{"token newline", func(in *ChannelInput) { in.BotToken = secretSentinel + "\nx" }},
		{"token non-ascii", func(in *ChannelInput) { in.BotToken = "123:ABCé" }},
		{"token too long", func(in *ChannelInput) { in.BotToken = "123:" + strings.Repeat("a", 300) }},
		{"empty name", func(in *ChannelInput) { in.Name = "  " }},
		{"bad kind", func(in *ChannelInput) { in.Kind = "slack" }},
		{"no chat ids", func(in *ChannelInput) { in.ChatIDs = nil }},
		{"empty chat ids", func(in *ChannelInput) { in.ChatIDs = []int64{} }},
		{"zero chat id", func(in *ChannelInput) { in.ChatIDs = []int64{0} }},
		{"too many chat ids", func(in *ChannelInput) {
			ids := make([]int64, 0, MaxChannelChatIDs+1)
			for i := int64(1); i <= MaxChannelChatIDs+1; i++ {
				ids = append(ids, i)
			}
			in.ChatIDs = ids
		}},
		{"bad severity", func(in *ChannelInput) { in.MinSeverity = "urgent" }},
		{"empty notify_on", func(in *ChannelInput) { in.NotifyOn = []string{} }},
		{"bad notify_on", func(in *ChannelInput) { in.NotifyOn = []string{"new_finding", "bogus"} }},
		{"duplicate notify_on", func(in *ChannelInput) {
			in.NotifyOn = []string{"new_finding", "new_finding"}
		}},
		{"bad engagement filter", func(in *ChannelInput) { in.EngagementFilter = []string{" bad "} }},
		{"empty engagement filter entry", func(in *ChannelInput) { in.EngagementFilter = []string{""} }},
	}
	for _, tc := range invalidInputs {
		t.Run("invalid "+tc.name, func(t *testing.T) {
			in := ChannelInput{
				Name:        "Invalid",
				Kind:        domain.NotificationChannelKindTelegram,
				BotToken:    secretSentinel,
				ChatIDs:     []int64{111},
				Enabled:     true,
				MinSeverity: domain.SeverityLow,
			}
			tc.mutate(&in)
			ch, err := svc.CreateChannel(ctx, in)
			require.Error(t, err)
			require.Nil(t, ch)
			require.NotContains(t, err.Error(), secretSentinel)
			require.NotContains(t, err.Error(), "SENTINEL_TOKEN")
			require.NotContains(t, err.Error(), "ABCxyz")
			require.False(t, notifyDirContains(t, dbDir, []byte(secretSentinel)))
		})
	}

	// ValidateChannel validates stored JSON shapes and strict enum values.
	makeChannel := func() domain.NotificationChannel {
		return domain.NotificationChannel{
			ID: "ch-validate", Name: "Validate", Kind: domain.NotificationChannelKindTelegram,
			BotTokenEncrypted: []byte{1, 2, 3}, ChatIDsJSON: `["111"]`, Enabled: true,
			MinSeverity: domain.SeverityLow, NotifyOnJSON: domain.DefaultNotifyOnJSON,
			EngagementFilterJSON: `[]`,
		}
	}
	valid := makeChannel()
	require.NoError(t, svc.ValidateChannel(valid))
	require.NoError(t, ValidateChannel(valid))
	badChannels := map[string]func(*domain.NotificationChannel){
		"bad chat json":       func(ch *domain.NotificationChannel) { ch.ChatIDsJSON = `{"chat":1}` },
		"bad chat nonnumeric": func(ch *domain.NotificationChannel) { ch.ChatIDsJSON = `["abc"]` },
		"float chat id":       func(ch *domain.NotificationChannel) { ch.ChatIDsJSON = `[1.5]` },
		"zero chat id":        func(ch *domain.NotificationChannel) { ch.ChatIDsJSON = `["0"]` },
		"duplicate chat id":   func(ch *domain.NotificationChannel) { ch.ChatIDsJSON = `["111","111"]` },
		"bad severity":        func(ch *domain.NotificationChannel) { ch.MinSeverity = "urgent" },
		"bad notify_on json":  func(ch *domain.NotificationChannel) { ch.NotifyOnJSON = `["new_finding","bogus"]` },
		"empty notify_on":     func(ch *domain.NotificationChannel) { ch.NotifyOnJSON = `[]` },
		"bad filter json":     func(ch *domain.NotificationChannel) { ch.EngagementFilterJSON = `{}` },
		"bad filter entry":    func(ch *domain.NotificationChannel) { ch.EngagementFilterJSON = `[""]` },
		"empty token blob":    func(ch *domain.NotificationChannel) { ch.BotTokenEncrypted = nil },
	}
	for name, mutate := range badChannels {
		ch := makeChannel()
		mutate(&ch)
		err := svc.ValidateChannel(ch)
		require.Error(t, err, name)
		require.NotContains(t, err.Error(), "SENTINEL", name)
	}
	require.NoError(t, ValidateChannel(makeChannel()))

	// Delete removes the channel and maps missing deletes to ErrNotFound.
	require.NoError(t, svc.DeleteChannel(ctx, created.ID))
	_, err = svc.GetChannel(ctx, created.ID)
	require.ErrorIs(t, err, store.ErrNotFound)
	require.ErrorIs(t, svc.DeleteChannel(ctx, created.ID), store.ErrNotFound)
	list, err := svc.ListMasked(ctx)
	require.NoError(t, err)
	require.NotNil(t, list)
	require.Empty(t, list)
}

func TestRedactTokenAndChatIDsStrict(t *testing.T) {
	const token = "123:ABCxyz"
	redacted := RedactToken("failed /bot123:ABCxyz/sendMessage literal 123:ABCxyz other bot999:ZZZ", token)
	require.NotContains(t, redacted, token)
	require.NotContains(t, redacted, "ABCxyz")
	require.NotContains(t, redacted, "ZZZ")
	require.Contains(t, redacted, "[REDACTED]")
	require.Equal(t, redacted, RedactToken(redacted, token))
	svc := &Service{}
	require.Equal(t, redacted, svc.RedactToken("failed /bot123:ABCxyz/sendMessage literal 123:ABCxyz other bot999:ZZZ", token))

	// All-digit bare token suffixes are token-shaped too and must be redacted
	// even when the literal token argument is different or empty.
	allDigits := RedactToken("failed with all digits 123:456 and api 9:8", token)
	require.NotContains(t, allDigits, "123:456")
	require.NotContains(t, allDigits, "9:8")
	require.Contains(t, allDigits, "[REDACTED]")
	require.NotContains(t, RedactToken("bare 123:456", ""), "123:456")

	// Strict chat ID JSON parsing accepts numbers and numeric strings, rejects
	// malformed and non-integral entries, and bounds the list.
	ids, err := ParseChatIDsJSON(`["111", -100222, 333]`)
	require.NoError(t, err)
	require.Equal(t, []int64{111, -100222, 333}, ids)
	canonical, err := MarshalChatIDsJSON(ids)
	require.NoError(t, err)
	require.Equal(t, `["111","-100222","333"]`, canonical)
	parsed, err := ParseChatIDsJSON(canonical)
	require.NoError(t, err)
	require.Equal(t, ids, parsed)
	for _, raw := range []string{
		`[]`, `null`, `{}`, `"111"`, `[true]`, `[null]`, `[1.5]`, `[1e3]`,
		`[0]`, `["0"]`, `["+111"]`, `[" 111"]`, `["111x"]`, `[9223372036854775808]`,
		`["111"] trailing`, `["111"`, `[""]`,
	} {
		_, err := ParseChatIDsJSON(raw)
		require.Error(t, err, raw)
	}
	// Duplicates sanitize deterministically; empty and invalid lists fail.
	sanitized, err := SanitizeChatIDs([]int64{111, 111, -100222})
	require.NoError(t, err)
	require.Equal(t, []int64{111, -100222}, sanitized)
	_, err = SanitizeChatIDs(nil)
	require.Error(t, err)
	_, err = SanitizeChatIDs([]int64{0})
	require.Error(t, err)
	tooMany := make([]int64, 0, MaxChannelChatIDs+1)
	for i := int64(1); i <= MaxChannelChatIDs+1; i++ {
		tooMany = append(tooMany, i)
	}
	_, err = SanitizeChatIDs(tooMany)
	require.Error(t, err)
	cleanJSON, err := SanitizeChatIDsJSON(`[" 111 "]`)
	require.Error(t, err)
	require.Empty(t, cleanJSON)
}

func TestSendTestPerChatSanitizedAndMasked(t *testing.T) {
	ctx := context.Background()
	st, dbDir := openNotifyTestStore(t)
	sealer := notifyTestSealer(t)
	svc := &Service{
		Store:    st,
		Sealer:   sealer,
		Redactor: vault.NewRedactor(),
		Now:      func() time.Time { return time.Date(2026, 12, 22, 16, 0, 0, 0, time.UTC) },
	}
	const token = "123:ABCxyz"
	ch, err := svc.CreateChannel(ctx, ChannelInput{
		Name: "Test Channel", BotToken: token, ChatIDs: []int64{111, 222}, Enabled: true,
	})
	require.NoError(t, err)

	var requests int32
	seenPaths := []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		seenPaths = append(seenPaths, r.URL.Path)
		var body struct {
			ChatID int64  `json:"chat_id"`
			Text   string `json:"text"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		require.Contains(t, body.Text, "Test Channel")
		if body.ChatID == 222 {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": false, "error_code": 401,
				"description": "Unauthorized for bot" + token + " token=" + token,
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true, "result": map[string]any{"message_id": 7},
		})
	}))
	defer srv.Close()
	svc.TelegramBaseURL = srv.URL
	svc.HTTP = srv.Client()

	results, err := svc.SendTest(ctx, ch.ID)
	require.NoError(t, err)
	require.Len(t, results, 2)
	require.Equal(t, int32(2), atomic.LoadInt32(&requests))
	require.Equal(t, []string{"/bot123:ABCxyz/sendMessage", "/bot123:ABCxyz/sendMessage"}, seenPaths)
	require.Equal(t, int64(111), results[0].ChatID)
	require.True(t, results[0].OK)
	require.Empty(t, results[0].Error)
	require.Equal(t, int64(222), results[1].ChatID)
	require.False(t, results[1].OK)
	require.NotEmpty(t, results[1].Error)
	require.NotContains(t, results[1].Error, token)
	require.NotContains(t, results[1].Error, "ABCxyz")
	require.NotContains(t, results[1].Error, "token=123")
	require.Contains(t, results[1].Error, "[REDACTED]")
	require.NotContains(t, results[1].Error, ch.BotTokenEncrypted)
	require.False(t, notifyDirContains(t, dbDir, []byte(token)))

	// Missing channel is a lookup error, sanitized.
	results, err = svc.SendTest(ctx, "missing-channel")
	require.ErrorIs(t, err, store.ErrNotFound)
	require.Nil(t, results)
	require.NotContains(t, err.Error(), token)

	// Corrupt ciphertext fails closed before any HTTP call.
	badCh := domain.NotificationChannel{
		ID: "ch-bad", Name: "Corrupt", Kind: domain.NotificationChannelKindTelegram,
		BotTokenEncrypted: []byte("not-valid-ciphertext"), ChatIDsJSON: `["111"]`, Enabled: true,
	}
	require.NoError(t, st.CreateNotificationChannel(ctx, badCh))
	hitsBefore := atomic.LoadInt32(&requests)
	results, err = svc.SendTest(ctx, "ch-bad")
	require.Error(t, err)
	require.Nil(t, results)
	require.Equal(t, hitsBefore, atomic.LoadInt32(&requests))
	require.NotContains(t, err.Error(), token)
	require.NotContains(t, err.Error(), "not-valid-ciphertext")

	// Invalid stored chat IDs fail closed before any HTTP call.
	validBlob, err := sealer.Seal([]byte(token))
	require.NoError(t, err)
	badChats := domain.NotificationChannel{
		ID: "ch-bad-chats", Name: "Bad chats", Kind: domain.NotificationChannelKindTelegram,
		BotTokenEncrypted: validBlob, ChatIDsJSON: `["not-a-chat"]`, Enabled: true,
	}
	require.NoError(t, st.CreateNotificationChannel(ctx, badChats))
	results, err = svc.SendTest(ctx, "ch-bad-chats")
	require.Error(t, err)
	require.Nil(t, results)
	require.Equal(t, hitsBefore, atomic.LoadInt32(&requests))
	require.NotContains(t, err.Error(), token)
}

func TestUpdateChannelConcurrentNameAndTokenRotation(t *testing.T) {
	ctx := context.Background()
	st, _ := openNotifyTestStore(t)
	sealer := notifyTestSealer(t)
	now := time.Date(2026, 12, 22, 17, 0, 0, 0, time.UTC)
	svc := &Service{
		Store:    st,
		Sealer:   sealer,
		Redactor: vault.NewRedactor(),
		Now:      func() time.Time { return now },
	}
	const tokenA = "123:ABCxyz"
	const tokenB = "456:DEF_uvw-9"
	ch, err := svc.CreateChannel(ctx, ChannelInput{
		Name: "Before", BotToken: tokenA, ChatIDs: []int64{111}, Enabled: true,
		MinSeverity: domain.SeverityLow,
	})
	require.NoError(t, err)

	// Hold SQLite's writer lock on a separate connection. Both concurrent
	// service updates must park before the writer lock; with the old
	// read-modify-write implementation they would both read the stale token A
	// and snapshot row before writing, so one would clobber the other's field.
	blocker, err := st.DB().Conn(ctx)
	require.NoError(t, err)
	_, err = blocker.ExecContext(ctx, `BEGIN IMMEDIATE`)
	require.NoError(t, err)
	released := false
	release := func() {
		if released {
			return
		}
		released = true
		_, _ = blocker.ExecContext(context.Background(), `ROLLBACK`)
		_ = blocker.Close()
	}
	defer release()

	start := make(chan struct{})
	var wg sync.WaitGroup
	var nameErr, tokenErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		_, nameErr = svc.UpdateChannel(ctx, ch.ID, ChannelUpdate{
			Name: "Renamed", MinSeverity: domain.SeverityHigh,
		})
	}()
	go func() {
		defer wg.Done()
		<-start
		_, tokenErr = svc.UpdateChannel(ctx, ch.ID, ChannelUpdate{
			BotToken: tokenB, ChatIDs: []int64{444},
		})
	}()
	close(start)

	deadline := time.Now().Add(2 * time.Second)
	for st.DB().Stats().InUse < 3 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	inUse := st.DB().Stats().InUse
	require.GreaterOrEqual(t, inUse, 3, "both concurrent updates should be waiting on the writer lock")
	// Let any pre-write reads finish while the writer lock is still held so a
	// stale-snapshot implementation deterministically loses one update.
	time.Sleep(25 * time.Millisecond)
	release()
	wg.Wait()

	require.NoError(t, nameErr)
	require.NoError(t, tokenErr)
	got, err := st.GetNotificationChannel(ctx, ch.ID)
	require.NoError(t, err)
	require.Equal(t, "Renamed", got.Name, "name update must not be lost")
	require.Equal(t, domain.SeverityHigh, got.MinSeverity)
	require.Equal(t, `["444"]`, got.ChatIDsJSON)
	plain, err := sealer.Open(got.BotTokenEncrypted)
	require.NoError(t, err)
	require.Equal(t, tokenB, string(plain), "token rotation must not be overwritten by a stale name update")
}

func TestChannelInputAndUpdateRedactFormatting(t *testing.T) {
	const token = "123:ABCxyz"
	in := ChannelInput{Name: "Ops", BotToken: token, ChatIDs: []int64{111}}
	for _, formatted := range []string{in.String(), in.GoString()} {
		require.NotContains(t, formatted, token)
		require.NotContains(t, formatted, "ABCxyz")
		require.Contains(t, formatted, "[REDACTED]")
	}
	upd := ChannelUpdate{Name: "Ops", BotToken: token}
	for _, formatted := range []string{upd.String(), upd.GoString()} {
		require.NotContains(t, formatted, token)
		require.NotContains(t, formatted, "ABCxyz")
		require.Contains(t, formatted, "[REDACTED]")
	}
}
