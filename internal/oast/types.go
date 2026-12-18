package oast

import (
	"errors"
	"time"
)

const (
	// ConfigKey is the settings table key holding the JSON-encoded OAST config.
	ConfigKey = "oast.config"

	// MaxBodyBytes caps every self-hosted interactsh HTTP response body (1 MiB).
	MaxBodyBytes = 1 << 20
	// RequestTimeout is the hard per-request timeout for OAST HTTP calls.
	RequestTimeout = 15 * time.Second
	// MaxInteractions bounds the number of interactions returned by one Poll.
	MaxInteractions = 100
	// maxDecryptAttempts bounds RSA-OAEP decryptions per Poll so a malicious
	// server cannot force unbounded private-key operations with entries that
	// never decrypt.
	maxDecryptAttempts = 4 * MaxInteractions
	// MaxSessions bounds in-memory OAST registration sessions.
	MaxSessions = 128
	// SessionTTL bounds how long a registered correlation session is retained.
	SessionTTL = 12 * time.Hour
)

var (
	// ErrDisabled is returned when OAST is disabled in settings.
	ErrDisabled = errors.New("oast: disabled")
	// ErrUnavailable is returned when configuration/network/service is unavailable.
	ErrUnavailable = errors.New("oast: unavailable")
	// ErrAllowlistDenied is returned when the server host is not in the research allowlist.
	ErrAllowlistDenied = errors.New("oast: server host is not in the research allowlist")
	// ErrValidation is returned for invalid OAST API settings input.
	ErrValidation = errors.New("oast: validation failed")
)

// Config is the persisted JSON stored in the generic settings table under
// ConfigKey. TokenEncrypted is base64(AES-256-GCM token sealed by secrets.Sealer)
// and is never returned by the settings API.
type Config struct {
	Enabled        bool   `json:"enabled"`
	ServerURL      string `json:"server_url"`
	TokenEncrypted string `json:"token_encrypted"`
	AllowPrivate   bool   `json:"allow_private"`
}

// Settings is the safe API view of the OAST configuration. The token is
// write-only and only its presence is reported.
type Settings struct {
	Enabled      bool   `json:"enabled"`
	ServerURL    string `json:"server_url"`
	AllowPrivate bool   `json:"allow_private"`
	TokenSet     bool   `json:"token_set"`
}

// UpdateInput is the validated settings update payload. An empty Token
// preserves the currently stored encrypted token.
type UpdateInput struct {
	Enabled      bool
	ServerURL    string
	AllowPrivate bool
	Token        string
}

// Interaction is one normalized, bounded, redacted OAST callback. It is
// untrusted external input and must be surfaced to agents as untrusted data
// with citations.
type Interaction struct {
	Untrusted     bool   `json:"untrusted"`
	Protocol      string `json:"protocol,omitempty"`
	UniqueID      string `json:"unique_id,omitempty"`
	FullID        string `json:"full_id,omitempty"`
	QType         string `json:"q_type,omitempty"`
	RawRequest    string `json:"raw_request,omitempty"`
	RawResponse   string `json:"raw_response,omitempty"`
	SMTPFrom      string `json:"smtp_from,omitempty"`
	RemoteAddress string `json:"remote_address,omitempty"`
	Timestamp     string `json:"timestamp,omitempty"`
}

// Citation identifies the untrusted OAST source for an interaction result.
type Citation struct {
	Source        string `json:"source"`
	CorrelationID string `json:"correlation_id"`
	ServerHost    string `json:"server_host,omitempty"`
}

// Registration is the non-secret result of a successful Register: the
// correlation handle plus the details needed to build interactsh callback URLs
// (<correlation><nonce>.<server-host>). It never contains the OAST token or the
// poll secret key.
type Registration struct {
	CorrelationID string `json:"correlation_id"`
	ServerHost    string `json:"server_host"`
	Nonce         string `json:"nonce"`
	CallbackHost  string `json:"callback_host"`
}
