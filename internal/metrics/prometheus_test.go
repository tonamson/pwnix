package metrics_test

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/metrics"
	"pwnix/internal/store"
)

var promLine = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*(\{[a-zA-Z_][a-zA-Z0-9_]*="(\\.|[^"\\])*"(,[a-zA-Z_][a-zA-Z0-9_]*="(\\.|[^"\\])*")*\})? -?[0-9]+(\.[0-9]+)?([eE][-+]?[0-9]+)?$`)

func testSnapshot() metrics.Snapshot {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	return metrics.Snapshot{
		GeneratedAt: now.Add(-5 * time.Second),
		Runs:        store.RunOperationalCounts{Total: 10, Active: 2, ByStatus: map[string]int64{"running": 2, "done": 8}},
		Jobs:        store.JobOperationalCounts{Total: 5, Queued: 1, Leased: 1, OldestQueuedAt: now.Add(-30 * time.Second).Format(time.RFC3339Nano), ByStatus: map[string]int64{"queued": 1}},
		Approvals:   store.ApprovalOperationalCounts{Pending: 1},
		Events:      metrics.EventsMetrics{Total: 100, LastSeq: 100, ChainOK: true},
		Security:    map[string]int64{"rate_limit_denied": 3, "weird\"key\nwith-ctl": 1},
		Storage:     metrics.StorageMetrics{DBBytes: 4096, WALBytes: 0, DiskSupported: true, DiskFreeBytes: 1 << 30, DiskTotalBytes: 2 << 30},
		Capture:     metrics.CaptureMetrics{Trajectories: 7, Steps: 42},
	}
}

func TestPrometheusExpositionHasNoSecretsAndValidNames(t *testing.T) {
	snap := testSnapshot()
	info := metrics.BuildInfo{Version: "v2.0.0", Commit: "abc123", GoVersion: "go1.24", StartedAt: snap.GeneratedAt.Add(-time.Hour)}
	body := metrics.RenderPrometheus(snap, info, snap.GeneratedAt.Add(5*time.Second))

	require.NotContains(t, body, "SENTINEL-SECRET")
	for i, line := range strings.Split(body, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		require.Truef(t, promLine.MatchString(line), "line %d is not valid exposition: %q", i, line)
	}
	// Control characters/quotes in a label value must be escaped/stripped.
	require.NotContains(t, body, "weird\"key")
	require.NotContains(t, body, "with-ctl\n")
	require.Contains(t, body, `rt_build_info{commit="abc123",go_version="go1.24",version="v2.0.0"} 1`)
	require.Contains(t, body, "rt_event_chain_ok 1")
}
