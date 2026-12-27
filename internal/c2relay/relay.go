package c2relay

import (
	"context"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/implant"
	"pwnix/internal/tor"
)

const (
	ListenerOnionService  = "onion_service"
	ListenerAssignedRelay = "assigned_relay"
	minMaxMessageBytes    = 1024
	maxMaxMessageBytes    = 1 << 20
)

// Config describes the Tor-only C2 listener. Onion Service is preferred; the
// assigned relay endpoint alternative must still be an .onion URL.
type Config struct {
	EngagementID          string
	ListenerMode          string
	OnionAddress          string
	AssignedRelayEndpoint string
	AllowedFallbacks      []TransportKind
	AssignedSMBHosts      []string
	MaxMessageBytes       int
	MaxSessions           int
	QueueDepth            int
	MaxQueueChunks        int
	MaxChunkBytes         int64
	Enrollment            *implant.EnrollmentServer
}

func (c Config) Validate() error {
	if strings.TrimSpace(c.EngagementID) == "" || len(c.EngagementID) > 128 {
		return fmt.Errorf("%w: engagement_id is required", ErrInvalidConfig)
	}
	switch c.ListenerMode {
	case "", ListenerOnionService:
		if !validOnionAddress(c.OnionAddress) {
			return fmt.Errorf("%w: onion_service requires a valid v3 .onion address", ErrInvalidConfig)
		}
	case ListenerAssignedRelay:
		if !validOnionURL(c.AssignedRelayEndpoint) {
			return fmt.Errorf("%w: assigned_relay requires an .onion relay endpoint", ErrInvalidConfig)
		}
	default:
		return fmt.Errorf("%w: unknown listener mode %q", ErrInvalidConfig, c.ListenerMode)
	}
	if c.MaxMessageBytes < minMaxMessageBytes || c.MaxMessageBytes > maxMaxMessageBytes {
		return fmt.Errorf("%w: max_message_bytes out of range", ErrInvalidConfig)
	}
	for _, kind := range c.AllowedFallbacks {
		switch kind {
		case TransportHTTPSOverTor, TransportDNSOverTor, TransportSMB:
		default:
			return fmt.Errorf("%w: unknown fallback transport %q", ErrInvalidConfig, kind)
		}
	}
	return nil
}

// Relay owns the listener config, Tor gate and session registry. All network
// interaction goes through EgressGate; no direct dialer or resolver exists.
type Relay struct {
	cfg        Config
	gate       EgressGate
	sessions   *SessionRegistry
	dispatcher *Dispatcher
}

func NewRelay(cfg Config, gate EgressGate, now func() time.Time) (*Relay, error) {
	if cfg.ListenerMode == "" {
		cfg.ListenerMode = ListenerOnionService
	}
	if cfg.MaxMessageBytes == 0 {
		cfg.MaxMessageBytes = 1 << 20
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if gate == nil {
		return nil, fmt.Errorf("%w: tor egress gate is required", ErrInvalidConfig)
	}
	// Validate SMB assigned hosts eagerly even without a fallback router.
	if _, err := NewFallbackRouter(cfg.AssignedSMBHosts, gate); err != nil {
		return nil, err
	}
	sessions := NewSessionRegistry(SessionLimits{
		MaxSessions: cfg.MaxSessions, MaxQueue: cfg.QueueDepth,
		MaxChunks: cfg.MaxQueueChunks, MaxBytes: cfg.MaxChunkBytes,
	}, now)
	return &Relay{
		cfg: cfg, gate: gate, sessions: sessions,
		dispatcher: NewDispatcher(sessions),
	}, nil
}

func (r *Relay) Config() Config {
	if r == nil {
		return Config{}
	}
	return r.cfg
}

func (r *Relay) Sessions() *SessionRegistry {
	if r == nil {
		return nil
	}
	return r.sessions
}

func (r *Relay) Dispatcher() *Dispatcher {
	if r == nil {
		return nil
	}
	return r.dispatcher
}

// RequireTor fails closed with tor.ErrTorUnavailable when Tor is not ready.
func (r *Relay) RequireTor(ctx context.Context) error {
	if r == nil {
		return tor.ErrTorUnavailable
	}
	return requireTorGate(ctx, r.gate)
}

func (r *Relay) listenerEndpoint() string {
	if r.cfg.ListenerMode == ListenerAssignedRelay {
		return r.cfg.AssignedRelayEndpoint
	}
	return "http://" + strings.ToLower(r.cfg.OnionAddress)
}

// Enroll authenticates an implant enrollment request through the Tor gate,
// registers the new session, and returns the bounded response.
func (r *Relay) Enroll(ctx context.Context, req implant.EnrollmentRequest) (implant.EnrollmentResponse, error) {
	var zero implant.EnrollmentResponse
	if r == nil {
		return zero, tor.ErrTorUnavailable
	}
	if err := r.RequireTor(ctx); err != nil {
		return zero, err
	}
	if r.cfg.Enrollment == nil {
		return zero, ErrUnauthorized
	}
	resp, key, err := r.cfg.Enrollment.Enroll(ctx, req)
	if err != nil {
		return zero, fmt.Errorf("%w: %v", ErrUnauthorized, err)
	}
	meta := SessionMeta{
		ID: resp.SessionID, ImplantID: req.ImplantID, Platform: req.Platform,
		Architecture: req.Architecture, Transport: "tor", RemoteLabel: "onion",
		State: SessionConnected,
	}
	if err := r.sessions.Register(meta, key); err != nil {
		for i := range key {
			key[i] = 0
		}
		return zero, err
	}
	return resp, nil
}
