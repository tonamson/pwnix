package notify

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/vault"
)

func TestTelegramSendRetryAndRedaction(t *testing.T) {
	const token = "123:ABCxyz"
	ctx := context.Background()

	type requestCapture struct {
		method      string
		path        string
		requestURI  string
		rawQuery    string
		contentType string
		chatID      int64
		text        string
		preview     bool
		rawBody     map[string]any
	}

	redirectHits := int32(0)
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&redirectHits, 1)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"message_id": 99}})
	}))
	defer redirectTarget.Close()

	var (
		requests []requestCapture
		mode     = "ok"
		hitCount int32
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hitCount, 1)
		var raw map[string]any
		dec := json.NewDecoder(r.Body)
		require.NoError(t, dec.Decode(&raw))
		var body struct {
			ChatID  int64  `json:"chat_id"`
			Text    string `json:"text"`
			Preview bool   `json:"disable_web_page_preview"`
		}
		rawJSON, err := json.Marshal(raw)
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(rawJSON, &body))
		requests = append(requests, requestCapture{
			method:      r.Method,
			path:        r.URL.Path,
			requestURI:  r.RequestURI,
			rawQuery:    r.URL.RawQuery,
			contentType: r.Header.Get("Content-Type"),
			chatID:      body.ChatID,
			text:        body.Text,
			preview:     body.Preview,
			rawBody:     raw,
		})
		w.Header().Set("Content-Type", "application/json")
		switch mode {
		case "ok":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "result": map[string]any{"message_id": 7},
			})
		case "429":
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": false, "error_code": 429,
				"description": "Too Many Requests bot" + token + " literal " + token,
				"parameters":  map[string]any{"retry_after": 2},
			})
		case "500":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("upstream exploded for /bot" + token + "/sendMessage token=" + token))
		case "400":
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": false, "error_code": 400, "description": "Bad Request chat not found bot" + token,
			})
		case "401":
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": false, "error_code": 401, "description": "Unauthorized token=" + token,
			})
		case "403":
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": false, "error_code": 403, "description": "Forbidden bot" + token + " blocked",
			})
		case "okfalse403":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": false, "error_code": 403, "description": "Forbidden in 200 bot" + token,
			})
		case "ok-missing-id":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		case "ok-zero-id":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "result": map[string]any{"message_id": 0},
			})
		case "ok-negative-id":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "result": map[string]any{"message_id": -3},
			})
		case "malformed":
			_, _ = w.Write([]byte("not-json /bot" + token + "/sendMessage"))
		case "malformed-429":
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("not-json /bot" + token))
		case "redirect":
			http.Redirect(w, r, redirectTarget.URL+"/bot"+token+"/sendMessage", http.StatusTemporaryRedirect)
		case "slow":
			select {
			case <-r.Context().Done():
			case <-time.After(250 * time.Millisecond):
			}
		}
	}))
	defer srv.Close()

	svc := &Service{
		Redactor:        vault.NewRedactor(),
		TelegramBaseURL: srv.URL,
		HTTP:            srv.Client(),
	}

	// 200 success: path preserves literal colon in token, JSON body has
	// chat_id/text/disable_web_page_preview.
	msgID, retryAfter, err := svc.SendTelegram(ctx, token, 4242, "hello world")
	require.NoError(t, err)
	require.Equal(t, int64(7), msgID)
	require.Zero(t, retryAfter)
	require.Len(t, requests, 1)
	req := requests[0]
	require.Equal(t, http.MethodPost, req.method)
	require.Equal(t, "/bot123:ABCxyz/sendMessage", req.path)
	require.Equal(t, "/bot123:ABCxyz/sendMessage", req.requestURI)
	require.Empty(t, req.rawQuery)
	require.Contains(t, req.contentType, "application/json")
	require.Equal(t, int64(4242), req.chatID)
	require.Equal(t, "hello world", req.text)
	require.True(t, req.preview)
	require.Equal(t, true, req.rawBody["disable_web_page_preview"])

	// 429: retryable with retry_after duration, token redacted from error.
	mode = "429"
	msgID, retryAfter, err = svc.SendTelegram(ctx, token, 4242, "hello")
	require.Error(t, err)
	require.Zero(t, msgID)
	require.Equal(t, 2*time.Second, retryAfter)
	require.True(t, errors.Is(err, ErrTelegramRetryable))
	require.False(t, errors.Is(err, ErrTelegramPermanent))
	require.NotContains(t, err.Error(), token)
	require.NotContains(t, err.Error(), "ABCxyz")
	require.Contains(t, err.Error(), "429")
	require.Contains(t, err.Error(), "[REDACTED]")

	// 5xx: retryable; body containing token is redacted.
	mode = "500"
	msgID, retryAfter, err = svc.SendTelegram(ctx, token, 4242, "hello")
	require.Error(t, err)
	require.Zero(t, msgID)
	require.Zero(t, retryAfter)
	require.True(t, errors.Is(err, ErrTelegramRetryable))
	require.False(t, errors.Is(err, ErrTelegramPermanent))
	require.NotContains(t, err.Error(), token)
	require.NotContains(t, err.Error(), "ABCxyz")
	require.Contains(t, err.Error(), "500")

	// 400/401/403: permanent, not retryable, token redacted.
	for _, m := range []string{"400", "401", "403", "okfalse403"} {
		mode = m
		msgID, retryAfter, err = svc.SendTelegram(ctx, token, 4242, "hello")
		require.Error(t, err, m)
		require.Zero(t, msgID, m)
		require.Zero(t, retryAfter, m)
		require.True(t, errors.Is(err, ErrTelegramPermanent), m)
		require.False(t, errors.Is(err, ErrTelegramRetryable), m)
		require.NotContains(t, err.Error(), token, m)
		require.NotContains(t, err.Error(), "ABCxyz", m)
	}

	// Redirect is not followed and token never leaks in the rejection error.
	mode = "redirect"
	before := atomic.LoadInt32(&hitCount)
	msgID, retryAfter, err = svc.SendTelegram(ctx, token, 4242, "hello")
	require.Error(t, err)
	require.Zero(t, msgID)
	require.Zero(t, retryAfter)
	require.Equal(t, before+1, atomic.LoadInt32(&hitCount))
	require.Zero(t, atomic.LoadInt32(&redirectHits))
	require.True(t, errors.Is(err, ErrTelegramPermanent) || errors.Is(err, ErrTelegramRedirect))
	require.NotContains(t, err.Error(), token)
	require.NotContains(t, err.Error(), "ABCxyz")

	// Malformed success body is permanent and sanitized.
	mode = "malformed"
	_, _, err = svc.SendTelegram(ctx, token, 4242, "hello")
	require.Error(t, err)
	require.True(t, errors.Is(err, ErrTelegramPermanent))
	require.NotContains(t, err.Error(), token)

	// A success response without a positive message_id fails closed.
	for _, m := range []string{"ok-missing-id", "ok-zero-id", "ok-negative-id"} {
		mode = m
		msgID, retryAfter, err = svc.SendTelegram(ctx, token, 4242, "hello")
		require.Error(t, err, m)
		require.Zero(t, msgID, m)
		require.Zero(t, retryAfter, m)
		require.True(t, errors.Is(err, ErrTelegramPermanent), m)
		require.False(t, errors.Is(err, ErrTelegramRetryable), m)
		require.NotContains(t, err.Error(), token, m)
	}

	// 429 with malformed body still classifies retryable and sanitizes.
	mode = "malformed-429"
	_, retryAfter, err = svc.SendTelegram(ctx, token, 4242, "hello")
	require.Error(t, err)
	require.Zero(t, retryAfter)
	require.True(t, errors.Is(err, ErrTelegramRetryable))
	require.NotContains(t, err.Error(), token)

	// Negative chat IDs are valid; request body carries numeric chat_id.
	mode = "ok"
	msgID, _, err = svc.SendTelegram(ctx, token, -1001234567890, "group")
	require.NoError(t, err)
	require.Equal(t, int64(7), msgID)
	require.Equal(t, int64(-1001234567890), requests[len(requests)-1].chatID)

	// Invalid token formats fail before any HTTP call and never echo values.
	badTokens := []string{
		"", "123", ":ABC", "abc:ABC", "123:", "123:ABC/xyz", "123:ABC xyz",
		"123:ABC\nxyz", "123:ABCé", "9" + strings.Repeat("9", 300) + ":ABC",
		"123:ABC.xyz", "123:ABC+xyz",
	}
	for _, bad := range badTokens {
		before := atomic.LoadInt32(&hitCount)
		_, _, err := svc.SendTelegram(ctx, bad, 4242, "hello")
		require.Error(t, err, bad)
		require.Equal(t, before, atomic.LoadInt32(&hitCount), bad)
		if bad != "" {
			require.NotContains(t, err.Error(), bad, bad)
		}
	}

	// Invalid chat ID / empty or oversized text fail before HTTP. Outbound
	// size checks cover the 4096-byte cap and UTF-16 code units (for example
	// 2049 two-byte runes exceed 4096 bytes).
	for _, tc := range []struct {
		name   string
		chatID int64
		text   string
	}{
		{"zero chat id", 0, "hello"},
		{"empty text", 4242, "  "},
		{"oversized ascii text", 4242, strings.Repeat("a", 4097)},
		{"multibyte text over byte limit", 4242, strings.Repeat("é", 2049)},
		{"emoji over byte and utf16 limits", 4242, strings.Repeat("🚀", 1025)},
	} {
		mode = "ok"
		before := atomic.LoadInt32(&hitCount)
		_, _, err := svc.SendTelegram(ctx, token, tc.chatID, tc.text)
		require.Error(t, err, tc.name)
		require.Equal(t, before, atomic.LoadInt32(&hitCount), tc.name)
		require.NotContains(t, err.Error(), token, tc.name)
	}

	// Exact 4096-byte/character boundary messages are accepted.
	mode = "ok"
	byteBoundary := strings.Repeat("é", 2048) // 4096 UTF-8 bytes, 2048 UTF-16 units
	msgID, _, err = svc.SendTelegram(ctx, token, 4242, byteBoundary)
	require.NoError(t, err)
	require.Equal(t, int64(7), msgID)
	require.Equal(t, byteBoundary, requests[len(requests)-1].text)
	asciiBoundary := strings.Repeat("a", 4096)
	msgID, _, err = svc.SendTelegram(ctx, token, 4242, asciiBoundary)
	require.NoError(t, err)
	require.Equal(t, int64(7), msgID)
	require.Equal(t, asciiBoundary, requests[len(requests)-1].text)

	// Invalid base URLs are rejected without leaking the token; production
	// base must be HTTPS api.telegram.org unless loopback test injection.
	badBases := []string{
		"http://api.telegram.org",
		"https://example.com",
		"https://api.telegram.org.evil.example",
		"http://example.com",
		"https://api.telegram.org/path",
		"http://user:pass@127.0.0.1:1",
		"http://127.0.0.1:1?query=1",
		"http://127.0.0.1:1#frag",
		"ftp://127.0.0.1",
	}
	for _, base := range badBases {
		s := &Service{TelegramBaseURL: base, HTTP: srv.Client()}
		_, _, err := s.SendTelegram(ctx, token, 4242, "hello")
		require.Error(t, err, base)
		require.NotContains(t, err.Error(), token, base)
	}
	// Default base URL helper resolves to production HTTPS api.telegram.org.
	u, err := validateTelegramBaseURL("")
	require.NoError(t, err)
	require.Equal(t, "https", u.Scheme)
	require.Equal(t, "api.telegram.org", u.Host)
	u, err = validateTelegramBaseURL("https://api.telegram.org/")
	require.NoError(t, err)
	require.Equal(t, "api.telegram.org", u.Host)

	// Context timeout is bounded and sanitized.
	mode = "slow"
	slowCtx, cancel := context.WithTimeout(ctx, 25*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _, err = svc.SendTelegram(slowCtx, token, 4242, "hello")
	require.Error(t, err)
	require.Less(t, time.Since(start), 2*time.Second)
	require.NotContains(t, err.Error(), token)

	// Transport errors can include the request URL (and token); errors returned
	// by SendTelegram must still redact the token.
	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadSrv.URL
	deadSrv.Close()
	deadSvc := &Service{TelegramBaseURL: deadURL, HTTP: deadSrv.Client()}
	_, _, err = deadSvc.SendTelegram(ctx, token, 4242, "hello")
	require.Error(t, err)
	require.NotContains(t, err.Error(), token)
	require.NotContains(t, err.Error(), "ABCxyz")
}

func TestTelegramUTF16CodeUnits(t *testing.T) {
	require.Equal(t, 0, telegramUTF16CodeUnits(""))
	require.Equal(t, 1, telegramUTF16CodeUnits("a"))
	require.Equal(t, 1, telegramUTF16CodeUnits("界"))
	require.Equal(t, 2, telegramUTF16CodeUnits("🚀"))
	require.Equal(t, 4096, telegramUTF16CodeUnits(strings.Repeat("🚀", 2048)))
	require.Equal(t, 2048, telegramUTF16CodeUnits(strings.Repeat("é", 2048)))
}

func TestTelegramBaseURLValidation(t *testing.T) {
	for _, raw := range []string{
		"", "https://api.telegram.org", "https://api.telegram.org/",
		"http://127.0.0.1:1234", "http://localhost:1234", "https://127.0.0.1:1234",
	} {
		u, err := validateTelegramBaseURL(raw)
		require.NoError(t, err, raw)
		require.NotEmpty(t, u.Scheme)
		require.NotEmpty(t, u.Host)
		require.Empty(t, u.Path)
	}
	for _, raw := range []string{
		"http://api.telegram.org", "https://evil.example", "https://api.telegram.org:8443",
		"https://api.telegram.org/path", "https://api.telegram.org?x=1",
		"https://user@api.telegram.org", "http://127.0.0.1:1 trailing",
		"https://[::1", "https://bad host",
	} {
		_, err := validateTelegramBaseURL(raw)
		require.Error(t, err, raw)
	}
	// A valid url.URL parser sanity check that colon stays unescaped in path.
	built := url.URL{Scheme: "https", Host: "api.telegram.org", Path: "/bot123:ABCxyz/sendMessage"}
	require.Equal(t, "https://api.telegram.org/bot123:ABCxyz/sendMessage", built.String())
}
