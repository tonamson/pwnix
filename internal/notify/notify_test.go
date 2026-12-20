package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestTelegramSenderConfigAndSafeErrors(t *testing.T) {
	var gotPath, gotMethod, gotContentType string
	var gotChatID, gotText string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotMethod = r.Method
		gotContentType = r.Header.Get("Content-Type")
		var body struct {
			ChatID string `json:"chat_id"`
			Text   string `json:"text"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		gotChatID = body.ChatID
		gotText = body.Text
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
	defer srv.Close()

	s := NewTelegramSender("TESTTOKEN", "chat-1", srv.Client())
	require.Equal(t, DefaultTelegramBaseURL, s.BaseURL)
	s.BaseURL = srv.URL
	require.NoError(t, s.Send(context.Background(), "victim triggered in lab"))
	require.Equal(t, "/botTESTTOKEN/sendMessage", gotPath)
	require.Equal(t, http.MethodPost, gotMethod)
	require.Equal(t, "chat-1", gotChatID)
	require.Equal(t, "victim triggered in lab", gotText)
	require.Contains(t, gotContentType, "application/json")

	// Token is never exposed through formatting/error strings.
	require.NotContains(t, fmt.Sprintf("%v", s), "TESTTOKEN")
	require.NotContains(t, fmt.Sprintf("%+v", s), "TESTTOKEN")
	require.NotContains(t, s.String(), "TESTTOKEN")

	s.BaseURL = "http://127.0.0.1:1"
	err := s.Send(context.Background(), "x")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "TESTTOKEN")
}

func TestTelegramSenderAPIAndHTTPErrorsAreRedacted(t *testing.T) {
	const token = "123456:SENTINEL_TOKEN_abc"

	t.Run("api ok false echoes token", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":          false,
				"error_code":  400,
				"description": "Bad Request: chat not found bot" + token + " /bot" + token,
			})
		}))
		defer srv.Close()
		s := NewTelegramSender(token, "chat-1", srv.Client())
		s.BaseURL = srv.URL
		err := s.Send(context.Background(), "hello")
		require.Error(t, err)
		require.NotContains(t, err.Error(), token)
		require.NotContains(t, err.Error(), "SENTINEL_TOKEN_abc")
		require.Contains(t, err.Error(), "400")
		require.Contains(t, err.Error(), "400") // status/code kept for troubleshooting
	})

	t.Run("api ok false with 200", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": false, "error_code": 403, "description": "Forbidden: bot was blocked by the user",
			})
		}))
		defer srv.Close()
		s := NewTelegramSender(token, "chat-1", srv.Client())
		s.BaseURL = srv.URL
		err := s.Send(context.Background(), "hello")
		require.Error(t, err)
		require.NotContains(t, err.Error(), token)
		require.Contains(t, err.Error(), "Forbidden")
	})

	t.Run("http 500 with token in body", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("upstream error for /bot" + token + "/sendMessage"))
		}))
		defer srv.Close()
		s := NewTelegramSender(token, "chat-1", srv.Client())
		s.BaseURL = srv.URL
		err := s.Send(context.Background(), "hello")
		require.Error(t, err)
		require.NotContains(t, err.Error(), token)
		require.Contains(t, err.Error(), "500")
	})

	t.Run("invalid json with token", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("not json " + token))
		}))
		defer srv.Close()
		s := NewTelegramSender(token, "chat-1", srv.Client())
		s.BaseURL = srv.URL
		err := s.Send(context.Background(), "hello")
		require.Error(t, err)
		require.NotContains(t, err.Error(), token)
	})

	t.Run("redirect is not followed", func(t *testing.T) {
		var targetHits int32
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&targetHits, 1)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		}))
		defer target.Close()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/bot"+token+"/sendMessage", http.StatusTemporaryRedirect)
		}))
		defer srv.Close()
		s := NewTelegramSender(token, "chat-1", srv.Client())
		s.BaseURL = srv.URL
		err := s.Send(context.Background(), "hello")
		require.Error(t, err)
		require.Zero(t, atomic.LoadInt32(&targetHits))
		require.NotContains(t, err.Error(), token)
	})

	t.Run("request timeout is bounded and redacted", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(100 * time.Millisecond):
			}
		}))
		defer srv.Close()
		s := NewTelegramSender(token, "chat-1", srv.Client())
		s.BaseURL = srv.URL
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
		defer cancel()
		err := s.Send(ctx, "hello")
		require.Error(t, err)
		require.NotContains(t, err.Error(), token)
	})
}

func TestTelegramSenderValidationAndBounds(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
	defer srv.Close()

	s := NewTelegramSender("TESTTOKEN", "chat-1", srv.Client())
	s.BaseURL = srv.URL
	require.Error(t, s.Send(context.Background(), ""))
	require.Error(t, s.Send(context.Background(), strings.Repeat("a", MaxTelegramMessageBytes+1)))
	require.Zero(t, atomic.LoadInt32(&hits))

	missingToken := NewTelegramSender("", "chat-1", srv.Client())
	missingToken.BaseURL = srv.URL
	require.Error(t, missingToken.Send(context.Background(), "hello"))
	missingChat := NewTelegramSender("TESTTOKEN", "", srv.Client())
	missingChat.BaseURL = srv.URL
	require.Error(t, missingChat.Send(context.Background(), "hello"))
	invalidToken := NewTelegramSender("bad/token", "chat-1", srv.Client())
	invalidToken.BaseURL = srv.URL
	err := invalidToken.Send(context.Background(), "hello")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "bad/token")
	invalidChat := NewTelegramSender("TESTTOKEN", "bad chat", srv.Client())
	invalidChat.BaseURL = srv.URL
	require.Error(t, invalidChat.Send(context.Background(), "hello"))
	require.Zero(t, atomic.LoadInt32(&hits))
}

func TestTelegramSenderEnvConfig(t *testing.T) {
	t.Setenv(EnvTelegramBotToken, "")
	t.Setenv(EnvTelegramChatID, "")

	cfg, err := LoadTelegramConfigFromEnv()
	require.NoError(t, err)
	require.False(t, cfg.Enabled())
	require.Empty(t, cfg.BotToken)
	require.Empty(t, cfg.ChatID)
	sender, err := NewTelegramSenderFromEnv(nil)
	require.NoError(t, err)
	require.Nil(t, sender)

	const token = "123456:SENTINEL_TOKEN_abc"
	const chatID = "-1001234567890"

	t.Setenv(EnvTelegramBotToken, token)
	_, err = LoadTelegramConfigFromEnv()
	require.Error(t, err)
	require.Contains(t, err.Error(), EnvTelegramChatID)
	require.NotContains(t, err.Error(), token)
	sender, err = NewTelegramSenderFromEnv(nil)
	require.Error(t, err)
	require.Nil(t, sender)

	t.Setenv(EnvTelegramBotToken, "")
	t.Setenv(EnvTelegramChatID, chatID)
	_, err = LoadTelegramConfigFromEnv()
	require.Error(t, err)
	require.Contains(t, err.Error(), EnvTelegramBotToken)
	require.NotContains(t, err.Error(), chatID)

	for _, tc := range []struct {
		name   string
		token  string
		chatID string
		key    string
	}{
		{"token slash", "bad/token", chatID, EnvTelegramBotToken},
		{"token whitespace", "123:bad token", chatID, EnvTelegramBotToken},
		{"token newline", "123:abc\ndef", chatID, EnvTelegramBotToken},
		{"token too long", "1:" + strings.Repeat("a", 300), chatID, EnvTelegramBotToken},
		{"chat whitespace", token, "chat id", EnvTelegramChatID},
		{"chat slash", token, "-100/123", EnvTelegramChatID},
		{"chat too long", token, strings.Repeat("9", 200), EnvTelegramChatID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(EnvTelegramBotToken, tc.token)
			t.Setenv(EnvTelegramChatID, tc.chatID)
			_, err := LoadTelegramConfigFromEnv()
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.key)
			require.NotContains(t, err.Error(), tc.token)
			require.NotContains(t, err.Error(), tc.chatID)
		})
	}

	t.Setenv(EnvTelegramBotToken, token)
	t.Setenv(EnvTelegramChatID, chatID)
	cfg, err = LoadTelegramConfigFromEnv()
	require.NoError(t, err)
	require.True(t, cfg.Enabled())
	require.Equal(t, token, cfg.BotToken)
	require.Equal(t, chatID, cfg.ChatID)
	require.NotContains(t, cfg.String(), token)
	require.NotContains(t, cfg.String(), chatID)
	require.NotContains(t, fmt.Sprintf("%+v", cfg), token)

	sender, err = NewTelegramSenderFromEnv(nil)
	require.NoError(t, err)
	require.NotNil(t, sender)
	require.Equal(t, DefaultTelegramBaseURL, sender.BaseURL)
	require.NotContains(t, fmt.Sprintf("%+v", sender), token)
	require.NotContains(t, fmt.Sprintf("%+v", sender), chatID)
}

func TestTelegramSenderContextCancellation(t *testing.T) {
	s := NewTelegramSender("TESTTOKEN", "chat-1", nil)
	s.BaseURL = "http://127.0.0.1:1"
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := s.Send(ctx, "hello")
	require.Error(t, err)
	require.True(t, errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "context canceled"))
	require.NotContains(t, err.Error(), "TESTTOKEN")
}
