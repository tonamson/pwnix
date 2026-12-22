package research

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

func TestToolAvailabilityCacheTTL(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	calls := map[string]int{}
	var probeErr error
	avail := &ToolAvailability{
		CacheTTL: 30 * time.Second,
		Now:      func() time.Time { return now },
		Probe: func(ctx context.Context, image string) error {
			calls[image]++
			return probeErr
		},
	}
	imageGo := "golang@sha256:" + strings.Repeat("a", 64)
	imageC := "gcc@sha256:" + strings.Repeat("b", 64)
	require.NoError(t, avail.Require(ctx, imageGo))
	require.Equal(t, 1, calls[imageGo])
	require.Equal(t, 0, calls[imageC])

	// A cached success is reused for the whole TTL.
	now = now.Add(29 * time.Second)
	require.NoError(t, avail.Require(ctx, imageGo))
	require.Equal(t, 1, calls[imageGo])

	// Other images have independent cache entries.
	require.NoError(t, avail.Require(ctx, imageC))
	require.Equal(t, 1, calls[imageC])
	require.Equal(t, 1, calls[imageGo])

	// Once the TTL passes the probe runs again; the fresh image remains cached.
	now = now.Add(2 * time.Second)
	require.NoError(t, avail.Require(ctx, imageGo))
	require.Equal(t, 2, calls[imageGo])
	require.NoError(t, avail.Require(ctx, imageC))
	require.Equal(t, 1, calls[imageC])

	// Zero/negative CacheTTL defaults to 30s.
	defaultTTL := &ToolAvailability{
		Now: func() time.Time { return now },
		Probe: func(ctx context.Context, image string) error {
			calls[image]++
			return nil
		},
	}
	defaultImage := "clang@sha256:" + strings.Repeat("c", 64)
	require.NoError(t, defaultTTL.Require(ctx, defaultImage))
	require.Equal(t, 1, calls[defaultImage])
	now = now.Add(29 * time.Second)
	require.NoError(t, defaultTTL.Require(ctx, defaultImage))
	require.Equal(t, 1, calls[defaultImage])
	now = now.Add(2 * time.Second)
	require.NoError(t, defaultTTL.Require(ctx, defaultImage))
	require.Equal(t, 2, calls[defaultImage])

	// Probe failures are cached for the TTL, wrap ErrToolUnavailable, name the
	// image, and never echo probe error text (which might contain secrets).
	failImage := "semgrep@sha256:" + strings.Repeat("d", 64)
	probeErr = errors.New("docker error: password=PROBESECRET123 token=ghp_abcdefghijklmnop")
	now = now.Add(time.Hour)
	err := avail.Require(ctx, failImage)
	require.ErrorIs(t, err, ErrToolUnavailable)
	require.Contains(t, err.Error(), failImage)
	require.NotContains(t, err.Error(), "PROBESECRET123")
	require.NotContains(t, err.Error(), "ghp_")
	require.Equal(t, 1, calls[failImage])
	now = now.Add(10 * time.Second)
	err = avail.Require(ctx, failImage)
	require.ErrorIs(t, err, ErrToolUnavailable)
	require.Equal(t, 1, calls[failImage], "failed probe result must be cached within TTL")

	// After TTL a recovered probe clears the cached failure.
	now = now.Add(25 * time.Second)
	probeErr = nil
	require.NoError(t, avail.Require(ctx, failImage))
	require.Equal(t, 2, calls[failImage])

	// Missing probe fails closed rather than assuming availability.
	unconfigured := &ToolAvailability{}
	require.ErrorIs(t, unconfigured.Require(ctx, imageGo), ErrToolUnavailable)

	// Invalid/unpinned references fail before any probe call (same strict
	// pinned tag/digest validation as config/DindSandboxRunner).
	probeCalls := 0
	strict := &ToolAvailability{Probe: func(ctx context.Context, image string) error {
		probeCalls++
		return nil
	}}
	for _, bad := range []string{
		"",
		"   ",
		"golang",
		"golang:latest",
		"golang@sha256:abc",
		"golang@sha256:" + strings.Repeat("A", 64),
		"golang:-bad@sha256:" + strings.Repeat("a", 64),
		"golang:@sha256:" + strings.Repeat("a", 64),
		"golang@foo@sha256:" + strings.Repeat("a", 64),
		"http://registry/golang:1.26",
		"golang@sha256:" + strings.Repeat("a", 63),
		"-golang:1.26",
	} {
		require.ErrorIs(t, strict.Require(ctx, bad), ErrToolUnavailable, bad)
	}
	require.Zero(t, probeCalls, "invalid image refs must not invoke Probe")

	// Valid tag, digest and tag+digest refs still reach Probe exactly once.
	for _, good := range []string{
		"golang:1.26",
		"golang@sha256:" + strings.Repeat("a", 64),
		"golang:1.26@sha256:" + strings.Repeat("b", 64),
	} {
		require.NoError(t, strict.Require(ctx, good), good)
	}
	require.Equal(t, 3, probeCalls)
}

func availTestOpenStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "availability.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestAppendToolUnavailableEvent(t *testing.T) {
	ctx := context.Background()
	st := availTestOpenStore(t)
	require.NoError(t, AppendToolUnavailableEvent(ctx, st, "eng-avail", "run-avail", "go_build", "image_unavailable"))

	evs, err := st.ListEventsByKindAndActor(ctx, "research_tool_unavailable", "eng-avail")
	require.NoError(t, err)
	require.Len(t, evs, 1)
	require.NotNil(t, evs[0].RunID)
	require.Equal(t, "run-avail", *evs[0].RunID)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(evs[0].PayloadJSON), &payload))
	require.Equal(t, "eng-avail", payload["engagement_id"])
	require.Equal(t, "run-avail", payload["run_id"])
	require.Equal(t, "go_build", payload["tool"])
	require.Equal(t, "image_unavailable", payload["reason"])

	// Secret-shaped reason text is redacted and never stored raw.
	require.NoError(t, AppendToolUnavailableEvent(ctx, st, "eng-avail", "run-avail-2", "go_build", "probe failed password=EVENTSECRET123"))
	evs, err = st.ListEventsByKindAndActor(ctx, "research_tool_unavailable", "eng-avail")
	require.NoError(t, err)
	require.Len(t, evs, 2)
	require.NotContains(t, evs[1].PayloadJSON, "EVENTSECRET123")
	require.Contains(t, evs[1].PayloadJSON, "probe failed")

	require.Error(t, AppendToolUnavailableEvent(ctx, nil, "eng-avail", "run-avail", "go_build", "image_unavailable"))
}

// Keep the domain import anchored to the event actor contract used by the
// research package.
func TestAppendToolUnavailableEventActorIsSystem(t *testing.T) {
	ctx := context.Background()
	st := availTestOpenStore(t)
	require.NoError(t, AppendToolUnavailableEvent(ctx, st, "eng-actor", "", "c_compile", "image_env_unset"))
	evs, err := st.ListEventsByKindAndActor(ctx, "research_tool_unavailable", "eng-actor")
	require.NoError(t, err)
	require.Len(t, evs, 1)
	require.Equal(t, domain.EventActorSystem, evs[0].ActorType)
	require.Nil(t, evs[0].RunID)
}
