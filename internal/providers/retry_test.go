package providers

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRetryHelpers(t *testing.T) {
	require.True(t, IsRetryableStatus(http.StatusTooManyRequests))
	require.True(t, IsRetryableStatus(http.StatusBadGateway))
	require.False(t, IsRetryableStatus(http.StatusBadRequest))

	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	require.Equal(t, 5*time.Second, ParseRetryAfter("5", now))
	require.Equal(t, 2*time.Second, ParseRetryAfter(now.Add(2*time.Second).Format(http.TimeFormat), now))
	require.Equal(t, time.Duration(0), ParseRetryAfter("garbage", now))
	require.Equal(t, 3*time.Second, Backoff(0, 3*time.Second))
	require.Equal(t, time.Second, Backoff(1, 0))
}
