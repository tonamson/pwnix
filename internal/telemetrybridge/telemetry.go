// Package telemetrybridge normalizes operator-configured target logs/SIEM/EDR
// exports (file/local or Tor-only endpoint) into the M9 detection telemetry
// format. Unavailable sources fail closed; no host command execution or direct
// Internet egress is ever performed.
package telemetrybridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"pwnix/internal/detection"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

var (
	ErrInvalidSource  = errors.New("telemetrybridge: invalid telemetry source")
	ErrSourceDisabled = errors.New("telemetrybridge: source is disabled")
	ErrTorUnavailable = errors.New("telemetrybridge: tor egress is unavailable")
	ErrSourceRead     = errors.New("telemetrybridge: source read failed")
	ErrNoSources      = errors.New("telemetrybridge: no enabled telemetry sources")
)

const (
	MaxConfigBytes        = 32 << 10
	DefaultMaxBytes int64 = 8 << 20
	MaxBytesLimit   int64 = 32 << 20
)

// TorGuard enforces Tor-only egress for Internet-facing telemetry endpoints.
type TorGuard interface {
	CheckTor(ctx context.Context) error
}

// EndpointFetcher retrieves bounded bytes from an operator-configured
// Tor-only endpoint.
type EndpointFetcher interface {
	Fetch(ctx context.Context, endpoint string, maxBytes int64) ([]byte, error)
}

// FileReader reads a bounded local export file.
type FileReader interface {
	ReadFile(path string, maxBytes int64) ([]byte, error)
}

type OSFileReader struct{}

func (OSFileReader) ReadFile(path string, maxBytes int64) ([]byte, error) {
	if path == "" || maxBytes <= 0 || maxBytes > MaxBytesLimit {
		return nil, ErrInvalidSource
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: open", ErrSourceRead)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read", ErrSourceRead)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: file exceeds max bytes", ErrSourceRead)
	}
	return data, nil
}

type sourceConfig struct {
	Path     string `json:"path,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
	MaxBytes int64  `json:"max_bytes,omitempty"`
}

func decodeSourceConfig(raw string) (sourceConfig, error) {
	var cfg sourceConfig
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" {
		return cfg, nil
	}
	if len(raw) > MaxConfigBytes {
		return cfg, fmt.Errorf("%w: config exceeds bound", ErrInvalidSource)
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(trimmed)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("%w: config decode", ErrInvalidSource)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return cfg, fmt.Errorf("%w: config trailing content", ErrInvalidSource)
	}
	cfg.Path = strings.TrimSpace(cfg.Path)
	cfg.Endpoint = strings.TrimSpace(cfg.Endpoint)
	if cfg.MaxBytes < 0 || cfg.MaxBytes > MaxBytesLimit {
		return cfg, fmt.Errorf("%w: max_bytes out of bounds", ErrInvalidSource)
	}
	if cfg.Path != "" && (len(cfg.Path) > 512 || strings.ContainsAny(cfg.Path, "\x00\r\n")) {
		return cfg, fmt.Errorf("%w: path is invalid", ErrInvalidSource)
	}
	return cfg, nil
}

func validTorEndpoint(raw string) bool {
	if raw == "" || raw != strings.TrimSpace(raw) || len(raw) > 512 || strings.ContainsAny(raw, " \t\r\n") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Host == "" {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	return len(host) == 56+len(".onion") && strings.HasSuffix(host, ".onion")
}

type Bridge struct {
	Store    *store.Store
	Redactor *vault.Redactor
	Guard    TorGuard
	Fetcher  EndpointFetcher
	Files    FileReader
	Now      func() time.Time
}

func (b *Bridge) now() time.Time {
	if b != nil && b.Now != nil {
		return b.Now().UTC()
	}
	return time.Now().UTC()
}

func normalizeMaxBytes(requested int64) int64 {
	if requested <= 0 {
		return DefaultMaxBytes
	}
	if requested > MaxBytesLimit {
		return MaxBytesLimit
	}
	return requested
}

func sourceKind(kind string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "file", "local":
		return "file", true
	case "siem", "edr", "tor":
		return "tor", true
	default:
		return "", false
	}
}

// Collect loads and normalizes one telemetry source by ID from the store.
func (b *Bridge) Collect(ctx context.Context, engagementID, sourceID string, maxBytes int64) (detection.Batch, error) {
	if b == nil || b.Store == nil {
		return detection.Batch{}, errors.New("telemetrybridge: store is not configured")
	}
	src, err := b.Store.GetAPTTelemetrySource(ctx, strings.TrimSpace(sourceID))
	if err != nil {
		return detection.Batch{}, err
	}
	if src.EngagementID != strings.TrimSpace(engagementID) {
		return detection.Batch{}, fmt.Errorf("%w: engagement mismatch", ErrInvalidSource)
	}
	return b.CollectSource(ctx, *src, maxBytes)
}

// CollectSource normalizes a supplied telemetry source record.
func (b *Bridge) CollectSource(ctx context.Context, src domain.APTTelemetrySource, maxBytes int64) (detection.Batch, error) {
	if b == nil {
		return detection.Batch{}, errors.New("telemetrybridge: bridge is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(src.EngagementID) == "" || strings.TrimSpace(src.ID) == "" {
		return detection.Batch{}, fmt.Errorf("%w: engagement_id and source id are required", ErrInvalidSource)
	}
	if !src.Enabled {
		return detection.Batch{}, ErrSourceDisabled
	}
	kind, ok := sourceKind(src.Kind)
	if !ok {
		return detection.Batch{}, fmt.Errorf("%w: unsupported kind %q", ErrInvalidSource, src.Kind)
	}
	cfg, err := decodeSourceConfig(src.ConfigJSON)
	if err != nil {
		return detection.Batch{}, err
	}
	limit := normalizeMaxBytes(maxBytes)
	if cfg.MaxBytes > 0 && cfg.MaxBytes < limit {
		limit = cfg.MaxBytes
	}
	var data []byte
	sourceLabel := kind + ":" + src.ID
	switch kind {
	case "file":
		if cfg.Endpoint != "" || strings.TrimSpace(src.Endpoint) != "" {
			return detection.Batch{}, fmt.Errorf("%w: file source must not configure endpoint", ErrInvalidSource)
		}
		path := cfg.Path
		if path == "" {
			return detection.Batch{}, fmt.Errorf("%w: file source requires path", ErrInvalidSource)
		}
		reader := b.Files
		if reader == nil {
			reader = OSFileReader{}
		}
		data, err = reader.ReadFile(path, limit)
		if err != nil {
			return detection.Batch{}, err
		}
	case "tor":
		endpoint := cfg.Endpoint
		if endpoint == "" {
			endpoint = strings.TrimSpace(src.Endpoint)
		}
		if !validTorEndpoint(endpoint) {
			return detection.Batch{}, fmt.Errorf("%w: tor source requires an https .onion endpoint", ErrInvalidSource)
		}
		if cfg.Path != "" {
			return detection.Batch{}, fmt.Errorf("%w: tor source must not configure path", ErrInvalidSource)
		}
		if b.Guard == nil {
			return detection.Batch{}, ErrTorUnavailable
		}
		if err := b.Guard.CheckTor(ctx); err != nil {
			return detection.Batch{}, fmt.Errorf("%w: %v", ErrTorUnavailable, err)
		}
		if b.Fetcher == nil {
			return detection.Batch{}, fmt.Errorf("%w: endpoint fetcher is not configured", ErrSourceRead)
		}
		data, err = b.Fetcher.Fetch(ctx, endpoint, limit)
		if err != nil {
			return detection.Batch{}, fmt.Errorf("%w: fetch", ErrSourceRead)
		}
		if int64(len(data)) > limit {
			return detection.Batch{}, fmt.Errorf("%w: endpoint data exceeds max bytes", ErrSourceRead)
		}
	}
	if len(data) == 0 {
		return detection.Batch{}, fmt.Errorf("%w: telemetry source returned empty data", ErrSourceRead)
	}
	batch, err := detection.ParseTelemetryJSONL(sourceLabel, data, limit)
	if err != nil {
		return detection.Batch{}, err
	}
	if b.Redactor != nil {
		for i := range batch.Events {
			batch.Events[i].Raw = b.Redactor.RedactString(batch.Events[i].Raw)
			if batch.Events[i].Fields != nil {
				redacted := make(map[string]string, len(batch.Events[i].Fields))
				for k, v := range batch.Events[i].Fields {
					redacted[k] = b.Redactor.RedactString(v)
				}
				batch.Events[i].Fields = redacted
			}
		}
	}
	return batch, nil
}

// CollectAll collects every enabled telemetry source for the engagement and
// merges normalized batches deterministically. Any enabled source failure
// fails closed.
func (b *Bridge) CollectAll(ctx context.Context, engagementID string, maxBytes int64) (detection.Batch, error) {
	if b == nil || b.Store == nil {
		return detection.Batch{}, errors.New("telemetrybridge: store is not configured")
	}
	sources, err := b.Store.ListAPTTelemetrySourcesByEngagement(ctx, strings.TrimSpace(engagementID))
	if err != nil {
		return detection.Batch{}, err
	}
	out := detection.Batch{Sources: []string{}}
	enabled := 0
	for _, src := range sources {
		if !src.Enabled {
			continue
		}
		enabled++
		batch, err := b.CollectSource(ctx, src, maxBytes)
		if err != nil {
			return detection.Batch{}, err
		}
		out.Events = append(out.Events, batch.Events...)
		out.Bytes += batch.Bytes
		out.Sources = append(out.Sources, batch.Sources...)
		if batch.Truncated {
			out.Truncated = true
		}
	}
	if enabled == 0 {
		return detection.Batch{}, ErrNoSources
	}
	return out, nil
}
