package implant

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"
)

const (
	maxConfigJSONBytes  = 64 << 10
	maxEndpointCount    = 8
	minHeartbeatSeconds = 5
	maxHeartbeatSeconds = 3600
	minMaxMessageBytes  = 1024
	maxMaxMessageBytes  = 1 << 20
)

type Sealer interface {
	Seal([]byte) ([]byte, error)
	Open([]byte) ([]byte, error)
}

// Config is the non-secret agent configuration. It never contains enrollment
// tokens, session keys or other secrets; those are exchanged at runtime or
// sealed separately.
type Config struct {
	ImplantID                string          `json:"implant_id"`
	Platform                 string          `json:"platform"`
	Architecture             string          `json:"architecture"`
	Endpoints                []string        `json:"endpoints"`
	JournalPath              string          `json:"journal_path,omitempty"`
	TorOnly                  bool            `json:"tor_only"`
	HeartbeatIntervalSeconds int             `json:"heartbeat_interval_seconds"`
	MaxMessageBytes          int             `json:"max_message_bytes"`
	Reconnect                ReconnectPolicy `json:"reconnect"`
}

var implantIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

func validImplantID(id string) bool { return implantIDPattern.MatchString(id) }

func validPlatformArch(platform, arch string) bool {
	switch platform {
	case "linux", "windows", "darwin":
	default:
		return false
	}
	switch arch {
	case "amd64", "arm64":
		return true
	}
	return false
}

func validateOnionEndpoint(raw string) error {
	if raw == "" || raw != strings.TrimSpace(raw) || len(raw) > 512 {
		return errors.New("endpoint must be a non-empty bounded URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("endpoint parse: %w", err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return errors.New("endpoint scheme must be https or http")
	}
	if u.User != nil {
		return errors.New("endpoint must not contain userinfo")
	}
	host := strings.ToLower(u.Hostname())
	if !strings.HasSuffix(host, ".onion") || len(host) < len(".onion")+1 {
		return errors.New("endpoint host must be an .onion service (no clearnet/direct egress)")
	}
	if strings.ContainsAny(raw, " \t\r\n") {
		return errors.New("endpoint contains whitespace")
	}
	return nil
}

func (c Config) Validate() error {
	if !validImplantID(c.ImplantID) {
		return errors.New("implant: implant_id is invalid")
	}
	if !validPlatformArch(c.Platform, c.Architecture) {
		return errors.New("implant: platform/architecture is not supported")
	}
	if !c.TorOnly {
		return errors.New("implant: tor_only must be true (direct Internet egress is forbidden)")
	}
	if len(c.Endpoints) > maxEndpointCount {
		return errors.New("implant: too many fallback endpoints")
	}
	if len(c.Endpoints) == 0 && strings.TrimSpace(c.JournalPath) == "" {
		return errors.New("implant: configured C2 endpoint or journal is required")
	}
	seen := map[string]bool{}
	for _, ep := range c.Endpoints {
		if err := validateOnionEndpoint(ep); err != nil {
			return fmt.Errorf("implant: %w", err)
		}
		if seen[ep] {
			return errors.New("implant: duplicate endpoint")
		}
		seen[ep] = true
	}
	if strings.TrimSpace(c.JournalPath) != "" && (len(c.JournalPath) > 512 || strings.ContainsAny(c.JournalPath, "\x00\r\n")) {
		return errors.New("implant: journal_path is invalid")
	}
	if c.HeartbeatIntervalSeconds < minHeartbeatSeconds || c.HeartbeatIntervalSeconds > maxHeartbeatSeconds {
		return fmt.Errorf("implant: heartbeat_interval_seconds must be in [%d,%d]", minHeartbeatSeconds, maxHeartbeatSeconds)
	}
	if c.MaxMessageBytes < minMaxMessageBytes || c.MaxMessageBytes > maxMaxMessageBytes {
		return fmt.Errorf("implant: max_message_bytes must be in [%d,%d]", minMaxMessageBytes, maxMaxMessageBytes)
	}
	if err := c.Reconnect.Validate(); err != nil {
		return err
	}
	return nil
}

func DecodeConfigJSON(raw []byte) (Config, error) {
	var zero Config
	if len(raw) == 0 || len(raw) > maxConfigJSONBytes {
		return zero, errors.New("implant: config JSON is empty or exceeds bound")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return zero, fmt.Errorf("implant: config decode: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return zero, errors.New("implant: config contains trailing JSON")
	}
	if err := cfg.Validate(); err != nil {
		return zero, err
	}
	return cfg, nil
}

// SealConfig validates and seals the non-secret config with the injected
// sealer (e.g. internal/secrets.Sealer) for artifact/vault storage.
func SealConfig(sealer Sealer, cfg Config) ([]byte, error) {
	if sealer == nil {
		return nil, errors.New("implant: sealer is required")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	return sealer.Seal(raw)
}

// OpenConfig unseals and strictly validates a sealed config.
func OpenConfig(sealer Sealer, sealed []byte) (Config, error) {
	var zero Config
	if sealer == nil {
		return zero, errors.New("implant: sealer is required")
	}
	raw, err := sealer.Open(sealed)
	if err != nil {
		return zero, errors.New("implant: unseal config failed")
	}
	return DecodeConfigJSON(raw)
}
