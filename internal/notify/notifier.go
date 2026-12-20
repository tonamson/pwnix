package notify

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
)

// Minimal pre-U8 Telegram notification adapter (V3 Task 6).
//
// At V3 execution U8's notification service/tables (internal/notify/service.go,
// notification_channels, notification_deliveries) were not present in the
// codebase, so this package provides only the small Telegram sender needed by
// campaign trigger notifications. It deliberately adds no database tables and
// no second Telegram client: when U8 lands, its service should reuse/extend
// this sender (single implementation) and replace the ephemeral env config
// with its encrypted channel storage. Bot tokens and chat IDs are treated as
// secrets: they are never logged, formatted or echoed into errors.
const (
	// EnvTelegramBotToken configures the optional minimal Telegram adapter.
	// When both env variables are unset the adapter is disabled.
	EnvTelegramBotToken = "PWNIX_V3_TELEGRAM_BOT_TOKEN"
	// EnvTelegramChatID configures the single allowlisted target chat.
	EnvTelegramChatID = "PWNIX_V3_TELEGRAM_CHAT_ID"

	// DefaultTelegramBaseURL is the Telegram Bot API origin used in production.
	// Tests may override TelegramSender.BaseURL with an httptest server.
	DefaultTelegramBaseURL = "https://api.telegram.org"

	maxTelegramTokenLen  = 256
	maxTelegramChatIDLen = 128
)

// TelegramConfig is the minimal Telegram sender configuration read from the
// environment or supplied by an operator. String/GoString redact credentials.
type TelegramConfig struct {
	BotToken string
	ChatID   string
}

// Enabled reports whether both required values are present. A zero config
// means notifications are disabled (no notifier/sender constructed).
func (c TelegramConfig) Enabled() bool {
	return c.BotToken != "" && c.ChatID != ""
}

// Validate rejects partial or unsafe configuration without echoing values.
func (c TelegramConfig) Validate() error {
	tokenEmpty := strings.TrimSpace(c.BotToken) == ""
	chatEmpty := strings.TrimSpace(c.ChatID) == ""
	if tokenEmpty && chatEmpty {
		return nil
	}
	if tokenEmpty {
		return fmt.Errorf("%s is required when %s is set", EnvTelegramBotToken, EnvTelegramChatID)
	}
	if chatEmpty {
		return fmt.Errorf("%s is required when %s is set", EnvTelegramChatID, EnvTelegramBotToken)
	}
	if err := validateTelegramToken(c.BotToken); err != nil {
		return fmt.Errorf("%s is invalid: %w", EnvTelegramBotToken, err)
	}
	if err := validateTelegramChatID(c.ChatID); err != nil {
		return fmt.Errorf("%s is invalid: %w", EnvTelegramChatID, err)
	}
	return nil
}

// String returns a redacted description safe for logs.
func (c TelegramConfig) String() string {
	return fmt.Sprintf("notify.TelegramConfig{Enabled:%t, BotToken:%s, ChatID:%s}",
		c.Enabled(), redactedValue(c.BotToken), redactedValue(c.ChatID))
}

// GoString returns a redacted Go-syntax description safe for logs.
func (c TelegramConfig) GoString() string { return c.String() }

func redactedValue(v string) string {
	if v == "" {
		return `""`
	}
	return `"[REDACTED]"`
}

// LoadTelegramConfigFromEnv reads PWNIX_V3_TELEGRAM_BOT_TOKEN and
// PWNIX_V3_TELEGRAM_CHAT_ID. Both unset means disabled (zero config, nil error);
// partial or invalid configuration fails closed with an error that names the
// env variable but never includes its value.
func LoadTelegramConfigFromEnv() (TelegramConfig, error) {
	cfg := TelegramConfig{
		BotToken: strings.TrimSpace(os.Getenv(EnvTelegramBotToken)),
		ChatID:   strings.TrimSpace(os.Getenv(EnvTelegramChatID)),
	}
	if strings.TrimSpace(cfg.BotToken) == "" && strings.TrimSpace(cfg.ChatID) == "" {
		return TelegramConfig{}, nil
	}
	if err := cfg.Validate(); err != nil {
		return TelegramConfig{}, err
	}
	return cfg, nil
}

// NewTelegramSenderFromEnv constructs the minimal Telegram sender from env.
// It returns (nil, nil) when notifications are not configured so callers wire
// a nil notifier (disabled) rather than failing startup.
func NewTelegramSenderFromEnv(client *http.Client) (*TelegramSender, error) {
	cfg, err := LoadTelegramConfigFromEnv()
	if err != nil {
		return nil, err
	}
	if !cfg.Enabled() {
		return nil, nil
	}
	return NewTelegramSender(cfg.BotToken, cfg.ChatID, client), nil
}

// validateTelegramToken allows the characters used by Telegram bot tokens
// (digits, colon, base64url-ish suffix) while rejecting whitespace, control
// characters and URL path separators so the token cannot break the endpoint
// URL or inject into logs. Error messages never include the value.
func validateTelegramToken(token string) error {
	if token == "" {
		return errors.New("value is required")
	}
	if len(token) > maxTelegramTokenLen {
		return fmt.Errorf("value exceeds %d bytes", maxTelegramTokenLen)
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9':
		case c == '.', c == '_', c == ':', c == '-':
		default:
			return errors.New("value contains invalid characters")
		}
	}
	return nil
}

// validateTelegramChatID permits numeric chat IDs (including negative group
// IDs) and @channel usernames, bounded in length. Error messages never include
// the value.
func validateTelegramChatID(chatID string) error {
	if chatID == "" {
		return errors.New("value is required")
	}
	if len(chatID) > maxTelegramChatIDLen {
		return fmt.Errorf("value exceeds %d bytes", maxTelegramChatIDLen)
	}
	for i := 0; i < len(chatID); i++ {
		c := chatID[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9':
		case c == '_', c == '-', c == '@':
		default:
			return errors.New("value contains invalid characters")
		}
	}
	if strings.Trim(chatID, "-_@") == "" {
		return errors.New("value is malformed")
	}
	return nil
}
