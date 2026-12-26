package tor

import (
	"context"
	"errors"
	"math/rand"
	"time"
)

type RetryPolicy struct {
	MaxAttempts, MaxRotations int
	BaseDelay, MaxDelay       time.Duration
	Jitter                    func(time.Duration) time.Duration
	Rotate                    func(context.Context) error
}

func (p RetryPolicy) Validate() error {
	if p.MaxAttempts < 1 || p.MaxAttempts > 8 {
		return errors.New("tor: max attempts must be 1..8")
	}
	if p.MaxRotations < 0 || p.MaxRotations > 4 {
		return errors.New("tor: max rotations must be 0..4")
	}
	if p.BaseDelay <= 0 || p.MaxDelay < p.BaseDelay {
		return errors.New("tor: invalid retry delays")
	}
	return nil
}

type TorState struct {
	BootstrapPercent    int
	ExitFingerprintHash string
}

type AttemptRecord struct {
	Attempt             int
	BootstrapPercent    int
	ExitFingerprintHash string
	Reason              string
}

// RetryTor performs bounded Tor-only retries/rotations; never falls back to
// direct egress and preserves ErrTorExitBlocked as terminal reason.
func RetryTor(ctx context.Context, p RetryPolicy, check func(context.Context) (TorState, error), op func(context.Context, TorState) error) ([]AttemptRecord, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if p.Jitter == nil {
		p.Jitter = func(d time.Duration) time.Duration { return time.Duration(rand.Int63n(int64(d) + 1)) }
	}
	var records []AttemptRecord
	rotations := 0
	delay := p.BaseDelay
	for attempt := 1; attempt <= p.MaxAttempts; attempt++ {
		state, cerr := check(ctx)
		rec := AttemptRecord{Attempt: attempt, BootstrapPercent: state.BootstrapPercent, ExitFingerprintHash: state.ExitFingerprintHash}
		if cerr != nil {
			rec.Reason = "check_failed"
			records = append(records, rec)
			sleep := p.Jitter(delay)
			select {
			case <-ctx.Done():
				return records, ctx.Err()
			case <-time.After(sleep):
			}
			delay *= 2
			if delay > p.MaxDelay {
				delay = p.MaxDelay
			}
			continue
		}
		err := op(ctx, state)
		if err == nil {
			records = append(records, rec)
			return records, nil
		}
		rec.Reason = err.Error()
		records = append(records, rec)
		if errors.Is(err, ErrTorExitBlocked) {
			if rotations >= p.MaxRotations || p.Rotate == nil {
				return records, ErrTorExitBlocked
			}
			rotations++
			if rerr := p.Rotate(ctx); rerr != nil {
				return records, ErrTorUnavailable
			}
			continue
		}
		if !errors.Is(err, ErrTorUnavailable) && !errors.Is(err, ErrTorBootstrap) {
			return records, err
		}
		sleep := p.Jitter(delay)
		select {
		case <-ctx.Done():
			return records, ctx.Err()
		case <-time.After(sleep):
		}
		delay *= 2
		if delay > p.MaxDelay {
			delay = p.MaxDelay
		}
	}
	return records, ErrTorUnavailable
}
