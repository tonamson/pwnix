package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// MaxTelegramMessageBytes caps the outbound sendMessage text (Telegram's
	// documented limit is 4096 UTF-16 code units; this byte cap is stricter).
	MaxTelegramMessageBytes = 4096

	telegramDefaultTimeout   = 10 * time.Second
	telegramDialTimeout      = 10 * time.Second
	telegramMaxResponseBytes = 64 * 1024
	telegramMaxErrorBytes    = 400
	telegramUserAgent        = "rt-research-notify/1.0"
)

var (
	// ErrEmptyTelegramMessage is returned when Send receives empty text.
	ErrEmptyTelegramMessage = errors.New("notify: empty telegram message")
	// ErrTelegramMessageTooLarge is returned when text exceeds the byte cap.
	ErrTelegramMessageTooLarge = errors.New("notify: telegram message exceeds size limit")
)

var (
	telegramBotPathToken = regexp.MustCompile(`bot[0-9A-Za-z_.:-]*[0-9]:[A-Za-z0-9_-]+`)
	telegramBareToken    = regexp.MustCompile(`\b[0-9]{3,}:[A-Za-z0-9_-]{8,}\b`)
)

var defaultTelegramHTTPClient = func() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = (&net.Dialer{
		Timeout:   telegramDialTimeout,
		KeepAlive: 30 * time.Second,
	}).DialContext
	transport.TLSHandshakeTimeout = 10 * time.Second
	transport.ResponseHeaderTimeout = 10 * time.Second
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	return &http.Client{
		Timeout:   telegramDefaultTimeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}()

// TelegramSender is the minimal Telegram Bot API sendMessage client. The bot
// token and chat ID are unexported, redacted from all errors, and hidden by
// String/GoString so accidental formatting/logging cannot leak them. BaseURL
// and HTTPClient are injectable for httptest-based tests.
type TelegramSender struct {
	// BaseURL overrides the Telegram Bot API origin (defaults to
	// DefaultTelegramBaseURL). Production wiring leaves it empty/default;
	// tests point it at an httptest server.
	BaseURL string
	// HTTPClient overrides the HTTP client (nil uses a bounded default that
	// rejects redirects and requires TLS 1.2+).
	HTTPClient *http.Client

	botToken string
	chatID   string
}

// NewTelegramSender builds the minimal sender with injected values. It does
// not log or validate eagerly; Send validates and fails closed on missing or
// unsafe values without echoing them.
func NewTelegramSender(token, chatID string, client *http.Client) *TelegramSender {
	return &TelegramSender{
		BaseURL:    DefaultTelegramBaseURL,
		HTTPClient: client,
		botToken:   token,
		chatID:     chatID,
	}
}

// String redacts credentials for safe logging/formatting.
func (s *TelegramSender) String() string {
	if s == nil {
		return "notify.TelegramSender(nil)"
	}
	return fmt.Sprintf("notify.TelegramSender{BaseURL:%q, configured:%t}",
		s.effectiveBaseURL(), s.configured())
}

// GoString redacts credentials for Go-syntax formatting.
func (s *TelegramSender) GoString() string { return s.String() }

func (s *TelegramSender) configured() bool {
	return s != nil && s.botToken != "" && s.chatID != ""
}

func (s *TelegramSender) effectiveBaseURL() string {
	if s != nil && strings.TrimSpace(s.BaseURL) != "" {
		return strings.TrimSpace(s.BaseURL)
	}
	return DefaultTelegramBaseURL
}

// Send posts a plain-text message to the configured Telegram chat. The HTTP
// request is bounded (10s default timeout, no redirects, 4096-byte message cap,
// 64 KiB response cap) and every error is sanitized so the bot token/chat ID
// never appear in returned errors or URLs.
func (s *TelegramSender) Send(ctx context.Context, text string) error {
	if s == nil {
		return errors.New("notify: nil telegram sender")
	}
	if err := validateTelegramToken(s.botToken); err != nil {
		return errors.New("notify: invalid telegram bot token")
	}
	if err := validateTelegramChatID(s.chatID); err != nil {
		return errors.New("notify: invalid telegram chat id")
	}
	if strings.TrimSpace(text) == "" {
		return ErrEmptyTelegramMessage
	}
	if len(text) > MaxTelegramMessageBytes {
		return ErrTelegramMessageTooLarge
	}
	if !utf8.ValidString(text) {
		return errors.New("notify: telegram message is not valid UTF-8")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	base := s.effectiveBaseURL()
	baseURL, err := url.Parse(base)
	if err != nil || baseURL.Scheme == "" || baseURL.Host == "" ||
		(baseURL.Scheme != "https" && baseURL.Scheme != "http") ||
		baseURL.User != nil || baseURL.RawQuery != "" || baseURL.Fragment != "" {
		return errors.New("notify: invalid telegram base URL")
	}

	payload := struct {
		ChatID string `json:"chat_id"`
		Text   string `json:"text"`
	}{ChatID: s.chatID, Text: text}
	body, err := json.Marshal(payload)
	if err != nil {
		return errors.New("notify: encode telegram request failed")
	}
	endpoint := strings.TrimRight(base, "/") + "/bot" + s.botToken + "/sendMessage"

	reqCtx, cancel := context.WithTimeout(ctx, telegramDefaultTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New(s.redact("notify: build telegram request failed: " + err.Error()))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", telegramUserAgent)

	client := s.HTTPClient
	if client == nil {
		client = defaultTelegramHTTPClient
	}
	// Never mutate the injected client and never follow redirects (redirects
	// could leak the bot token to another host).
	cloned := *client
	cloned.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	resp, err := cloned.Do(req)
	if err != nil {
		return errors.New(s.redact("notify: telegram request failed: " + err.Error()))
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, telegramMaxResponseBytes+1))
	if err != nil {
		return errors.New(s.redact("notify: read telegram response failed: " + err.Error()))
	}
	if len(data) > telegramMaxResponseBytes {
		return errors.New("notify: telegram response too large")
	}

	var apiResp struct {
		OK          bool   `json:"ok"`
		ErrorCode   int    `json:"error_code"`
		Description string `json:"description"`
	}
	parseErr := json.Unmarshal(data, &apiResp)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		detail := ""
		if parseErr == nil && strings.TrimSpace(apiResp.Description) != "" {
			detail = apiResp.Description
		} else {
			detail = string(data)
		}
		msg := fmt.Sprintf("notify: telegram http %d", resp.StatusCode)
		if s := strings.TrimSpace(telegramSnippet(detail, telegramMaxErrorBytes)); s != "" {
			msg += ": " + s
		}
		return errors.New(redactTelegramToken(msg, s.botToken))
	}
	if parseErr != nil {
		msg := "notify: telegram response is not valid JSON"
		if s := strings.TrimSpace(telegramSnippet(string(data), 120)); s != "" {
			msg += ": " + s
		}
		return errors.New(redactTelegramToken(msg, s.botToken))
	}
	if !apiResp.OK {
		msg := "notify: telegram api error"
		if apiResp.ErrorCode != 0 {
			msg += fmt.Sprintf(" %d", apiResp.ErrorCode)
		}
		detail := strings.TrimSpace(apiResp.Description)
		if detail == "" {
			detail = "request rejected"
		}
		msg += ": " + telegramSnippet(detail, telegramMaxErrorBytes)
		return errors.New(redactTelegramToken(msg, s.botToken))
	}
	return nil
}

// redact replaces the literal token (plus URL-escaped variants and common
// Telegram token shapes) and sanitizes the result before it is returned/logged.
func (s *TelegramSender) redact(msg string) string {
	token := ""
	if s != nil {
		token = s.botToken
	}
	return redactTelegramToken(msg, token)
}

func redactTelegramToken(msg, token string) string {
	if msg == "" {
		return msg
	}
	if token != "" {
		msg = strings.ReplaceAll(msg, token, "[REDACTED]")
		if escaped := url.PathEscape(token); escaped != "" && escaped != token {
			msg = strings.ReplaceAll(msg, escaped, "[REDACTED]")
		}
		if queryEscaped := url.QueryEscape(token); queryEscaped != "" && queryEscaped != token {
			msg = strings.ReplaceAll(msg, queryEscaped, "[REDACTED]")
		}
	}
	msg = telegramBotPathToken.ReplaceAllString(msg, "bot[REDACTED]")
	msg = telegramBareToken.ReplaceAllString(msg, "[REDACTED]")
	return telegramSnippet(msg, 1024)
}

func telegramSnippet(s string, max int) string {
	if s == "" {
		return s
	}
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= max {
		return s
	}
	b := []byte(s)[:max]
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return string(b)
}
