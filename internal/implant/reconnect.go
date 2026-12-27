package implant

import (
	"context"
	"errors"
	"math"
	"time"
)

const (
	minReconnectDelayMS  = 100
	maxReconnectDelayMS  = 300000
	maxReconnectAttempts = 32
)

// ReconnectPolicy configures exponential backoff with jitter and bounded
// attempts. It is a value type so it can be validated as part of Config.
type ReconnectPolicy struct {
	InitialDelayMS int     `json:"initial_delay_ms"`
	MaxDelayMS     int     `json:"max_delay_ms"`
	Multiplier     float64 `json:"multiplier"`
	JitterFraction float64 `json:"jitter_fraction"`
	MaxAttempts    int     `json:"max_attempts"`
}

func (p ReconnectPolicy) Validate() error {
	if p.InitialDelayMS < minReconnectDelayMS || p.InitialDelayMS > maxReconnectDelayMS {
		return errors.New("implant: reconnect initial_delay_ms out of range")
	}
	if p.MaxDelayMS < p.InitialDelayMS || p.MaxDelayMS > maxReconnectDelayMS {
		return errors.New("implant: reconnect max_delay_ms out of range")
	}
	if p.Multiplier < 1 || p.Multiplier > 10 || math.IsNaN(p.Multiplier) || math.IsInf(p.Multiplier, 0) {
		return errors.New("implant: reconnect multiplier out of range")
	}
	if p.JitterFraction < 0 || p.JitterFraction > 0.5 || math.IsNaN(p.JitterFraction) {
		return errors.New("implant: reconnect jitter_fraction out of range")
	}
	if p.MaxAttempts < 1 || p.MaxAttempts > maxReconnectAttempts {
		return errors.New("implant: reconnect max_attempts out of range")
	}
	return nil
}

// Delay returns the bounded delay for a 0-based attempt. rng must be in [0,1)
// and is clamped; deterministic tests pass a fixed value.
func (p ReconnectPolicy) Delay(attempt int, rng float64) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	if p.Multiplier < 1 {
		p.Multiplier = 1
	}
	if p.MaxDelayMS <= 0 {
		return 0
	}
	base := float64(p.InitialDelayMS) * math.Pow(p.Multiplier, float64(attempt))
	if base > float64(p.MaxDelayMS) || math.IsInf(base, 0) || math.IsNaN(base) {
		base = float64(p.MaxDelayMS)
	}
	if rng < 0 || math.IsNaN(rng) {
		rng = 0
	}
	if rng > 1 {
		rng = 1
	}
	jitter := 1 - p.JitterFraction + 2*p.JitterFraction*rng
	delay := base * jitter
	if delay > float64(p.MaxDelayMS) {
		delay = float64(p.MaxDelayMS)
	}
	if delay < 0 {
		delay = 0
	}
	return time.Duration(delay) * time.Millisecond
}

// EndpointRotator cycles the configured fallback endpoint list without ever
// falling back to a clearnet endpoint.
type EndpointRotator struct {
	endpoints []string
	index     int
}

func NewEndpointRotator(endpoints []string) (*EndpointRotator, error) {
	if len(endpoints) == 0 || len(endpoints) > maxEndpointCount {
		return nil, errors.New("implant: endpoint list is empty or exceeds bound")
	}
	seen := map[string]bool{}
	cp := make([]string, 0, len(endpoints))
	for _, ep := range endpoints {
		if err := validateOnionEndpoint(ep); err != nil {
			return nil, err
		}
		if seen[ep] {
			return nil, errors.New("implant: duplicate endpoint")
		}
		seen[ep] = true
		cp = append(cp, ep)
	}
	return &EndpointRotator{endpoints: cp}, nil
}

func (r *EndpointRotator) Current() string {
	if r == nil || len(r.endpoints) == 0 {
		return ""
	}
	return r.endpoints[r.index%len(r.endpoints)]
}

func (r *EndpointRotator) Next() string {
	if r == nil || len(r.endpoints) == 0 {
		return ""
	}
	r.index = (r.index + 1) % len(r.endpoints)
	return r.endpoints[r.index]
}

// ReconnectLoop retries dial with exponential backoff + jitter and endpoint
// rotation. It stops on success, cancellation, or MaxAttempts.
func ReconnectLoop(ctx context.Context, cfg Config, rotator *EndpointRotator, rng func() float64, sleep func(context.Context, time.Duration) error, dial func(context.Context, string) error) error {
	if dial == nil || rotator == nil {
		return errors.New("implant: reconnect dialer and endpoint rotator are required")
	}
	if rng == nil {
		rng = func() float64 { return 0.5 }
	}
	if sleep == nil {
		sleep = func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		}
	}
	var lastErr error
	for attempt := 0; attempt < cfg.Reconnect.MaxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		endpoint := rotator.Current()
		if err := dial(ctx, endpoint); err == nil {
			return nil
		} else {
			lastErr = err
		}
		rotator.Next()
		if attempt+1 >= cfg.Reconnect.MaxAttempts {
			break
		}
		if err := sleep(ctx, cfg.Reconnect.Delay(attempt, rng())); err != nil {
			return err
		}
	}
	if lastErr == nil {
		lastErr = errors.New("implant: reconnect attempts exhausted")
	}
	return lastErr
}
