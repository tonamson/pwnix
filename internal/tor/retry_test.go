package tor

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRetryExitBlockedRotations(t *testing.T) {
	rotations := 0
	attempts := 0
	policy := RetryPolicy{MaxAttempts: 5, MaxRotations: 2, BaseDelay: time.Millisecond, MaxDelay: 2 * time.Millisecond}
	policy.Rotate = func(context.Context) error { rotations++; return nil }
	_, err := RetryTor(context.Background(), policy,
		func(context.Context) (TorState, error) { return TorState{BootstrapPercent: 100}, nil },
		func(context.Context, TorState) error { attempts++; return ErrTorExitBlocked },
	)
	require.ErrorIs(t, err, ErrTorExitBlocked)
	require.Equal(t, 2, rotations)
	require.Equal(t, 3, attempts)
}

func TestRetryTorRecoveryAndExhaustion(t *testing.T) {
	attempts := 0
	policy := RetryPolicy{MaxAttempts: 4, MaxRotations: 0, BaseDelay: time.Millisecond, MaxDelay: 2 * time.Millisecond}
	records, err := RetryTor(context.Background(), policy,
		func(context.Context) (TorState, error) { return TorState{}, nil },
		func(context.Context, TorState) error {
			attempts++
			if attempts < 3 {
				return ErrTorUnavailable
			}
			return nil
		},
	)
	require.NoError(t, err)
	require.Len(t, records, 3)
	require.Equal(t, 3, attempts)

	policy.MaxAttempts = 2
	_, err = RetryTor(context.Background(), policy,
		func(context.Context) (TorState, error) { return TorState{}, nil },
		func(context.Context, TorState) error { return ErrTorUnavailable },
	)
	require.ErrorIs(t, err, ErrTorUnavailable)
	require.Error(t, RetryPolicy{MaxAttempts: 0}.Validate())
	_ = errors.Is
}
