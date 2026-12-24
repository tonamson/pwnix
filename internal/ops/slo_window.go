package ops

import (
	"time"

	"pwnix/internal/metrics"
)

// SLOWindowFromSnapshot builds a single-sample SLO window from a point-in-time
// operational snapshot. Objectives whose metric is not provided here (because
// it needs historical sampling the snapshot cannot supply) evaluate to
// insufficient_data — never a false pass.
func SLOWindowFromSnapshot(snap metrics.Snapshot, now time.Time) SLOWindow {
	s := map[string][]float64{}
	add := func(name string, v float64) { s[name] = append(s[name], v) }

	if snap.Storage.DiskSupported {
		add("disk_free_bytes", float64(snap.Storage.DiskFreeBytes))
	}
	add("event_chain_ok", boolToF(snap.Events.ChainOK))
	add("jobs_queued", float64(snap.Jobs.Queued))
	add("jobs_expired_leases", float64(snap.Jobs.ExpiredLeases))
	add("approvals_pending", float64(snap.Approvals.Pending))
	add("approvals_expired_pending", float64(snap.Approvals.ExpiredPending))
	add("runs_active", float64(snap.Runs.Active))
	if age, ok := queuedAgeSeconds(snap.Jobs.OldestQueuedAt, now); ok {
		add("jobs_oldest_queued_age_seconds", age)
	}
	if snap.Runs.Total > 0 {
		failed := snap.Runs.ByStatus["failed"] + snap.Runs.ByStatus["error"]
		add("run_failure_ratio", float64(failed)/float64(snap.Runs.Total))
	}

	return SLOWindow{Samples: s, Duration: 0}
}

func boolToF(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func queuedAgeSeconds(ts string, now time.Time) (float64, bool) {
	if ts == "" {
		return 0, false
	}
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		if t, err = time.Parse(time.RFC3339, ts); err != nil {
			return 0, false
		}
	}
	age := now.Sub(t).Seconds()
	if age < 0 {
		age = 0
	}
	return age, true
}
