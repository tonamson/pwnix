package metrics

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"pwnix/internal/store"
)

// BuildInfo carries static process identity for the rt_build_info metric. The
// values are label-sanitized before exposition; they must never contain
// secrets, absolute paths, or account identifiers.
type BuildInfo struct {
	Version   string
	Commit    string
	GoVersion string
	StartedAt time.Time
}

// RenderPrometheus formats an operational Snapshot as a Prometheus text
// exposition (version 0.0.4). It emits only aggregate counters, fixed status
// maps and filesystem byte totals already present in the snapshot — never
// absolute paths, worker/row IDs, provider or account names, tokens or raw
// errors. Every metric name matches [a-zA-Z_:][a-zA-Z0-9_:]* and every label
// value is escaped.
func RenderPrometheus(snap Snapshot, info BuildInfo, now time.Time) string {
	var b strings.Builder
	w := &promWriter{b: &b}

	w.help("rt_build_info", "Build identity (constant 1).")
	w.typ("rt_build_info", "gauge")
	w.line("rt_build_info", map[string]string{
		"version":    sanitizeLabel(info.Version),
		"commit":     sanitizeLabel(info.Commit),
		"go_version": sanitizeLabel(info.GoVersion),
	}, 1)

	if !info.StartedAt.IsZero() {
		w.metric("rt_process_uptime_seconds", "Process uptime in seconds.", "gauge",
			now.Sub(info.StartedAt).Seconds())
	}
	w.metric("rt_snapshot_age_seconds", "Age of this snapshot in seconds.", "gauge",
		now.Sub(snap.GeneratedAt).Seconds())

	// Storage.
	s := snap.Storage
	w.metric("rt_db_bytes", "SQLite database size in bytes.", "gauge", float64(s.DBBytes))
	w.metric("rt_wal_bytes", "SQLite WAL size in bytes.", "gauge", float64(s.WALBytes))
	w.metric("rt_shm_bytes", "SQLite shared-memory file size in bytes.", "gauge", float64(s.SHMBytes))
	w.metric("rt_data_dir_bytes", "Total data directory size in bytes.", "gauge", float64(s.DataDirBytes))
	w.metric("rt_artifacts_bytes", "Artifact store size in bytes.", "gauge", float64(s.ArtifactsBytes))
	w.metric("rt_artifacts_files", "Artifact store file count.", "gauge", float64(s.ArtifactsFiles))
	w.metric("rt_backups_bytes", "Backup store size in bytes.", "gauge", float64(s.BackupsBytes))
	w.metric("rt_backups_files", "Backup store file count.", "gauge", float64(s.BackupsFiles))
	w.metric("rt_dataset_blobs_bytes", "Dataset blob store size in bytes.", "gauge", float64(s.DatasetBlobsBytes))
	w.metric("rt_dataset_blobs_files", "Dataset blob store file count.", "gauge", float64(s.DatasetBlobsFiles))
	w.metric("rt_logs_bytes", "Log directory size in bytes.", "gauge", float64(s.LogsBytes))
	w.metric("rt_log_files", "Active+rotated log file count.", "gauge", float64(s.LogFiles))
	if s.DiskSupported {
		w.metric("rt_disk_free_bytes", "Free disk space in bytes.", "gauge", float64(s.DiskFreeBytes))
		w.metric("rt_disk_total_bytes", "Total disk space in bytes.", "gauge", float64(s.DiskTotalBytes))
	}

	// Runs / jobs / workers.
	w.metric("rt_runs_total", "Total runs.", "gauge", float64(snap.Runs.Total))
	w.metric("rt_runs_active", "Active runs.", "gauge", float64(snap.Runs.Active))
	w.metric("rt_runs_created_24h", "Runs created in the last 24h.", "gauge", float64(snap.Runs.CreatedSince24h))
	w.labeledMap("rt_runs_by_status", "Runs by status.", "status", snap.Runs.ByStatus)
	w.metric("rt_jobs_total", "Total jobs.", "gauge", float64(snap.Jobs.Total))
	w.metric("rt_jobs_queued", "Queued jobs.", "gauge", float64(snap.Jobs.Queued))
	w.metric("rt_jobs_leased", "Leased jobs.", "gauge", float64(snap.Jobs.Leased))
	w.metric("rt_jobs_expired_leases", "Jobs with expired leases.", "gauge", float64(snap.Jobs.ExpiredLeases))
	w.metric("rt_jobs_active_lease_owners", "Distinct active lease owners.", "gauge", float64(snap.Jobs.ActiveLeaseOwners))
	if age, ok := ageSeconds(snap.Jobs.OldestQueuedAt, now); ok {
		w.metric("rt_jobs_oldest_queued_age_seconds", "Age of the oldest queued job in seconds.", "gauge", age)
	}
	w.labeledMap("rt_jobs_by_status", "Jobs by status.", "status", snap.Jobs.ByStatus)
	w.metric("rt_workers_active_lease_owners", "Workers holding active leases.", "gauge", float64(snap.Workers.ActiveLeaseOwners))
	w.metric("rt_workers_expired_leases", "Expired worker leases.", "gauge", float64(snap.Workers.ExpiredLeases))

	// Approvals.
	w.metric("rt_approvals_pending", "Pending approvals.", "gauge", float64(snap.Approvals.Pending))
	w.metric("rt_approvals_expired_pending", "Expired pending approvals.", "gauge", float64(snap.Approvals.ExpiredPending))
	w.metric("rt_approvals_expiring_soon", "Approvals expiring soon.", "gauge", float64(snap.Approvals.ExpiringSoon))

	// Events / chain.
	w.metric("rt_events_total", "Total events.", "gauge", float64(snap.Events.Total))
	w.metric("rt_events_last_seq", "Last event sequence.", "gauge", float64(snap.Events.LastSeq))
	w.metric("rt_event_chain_ok", "Event hash chain verified (1) or not (0).", "gauge", boolToFloat(snap.Events.ChainOK))

	// Capture.
	w.metric("rt_trajectories_total", "Captured trajectories.", "gauge", float64(snap.Capture.Trajectories))
	w.metric("rt_trajectory_steps_total", "Captured trajectory steps.", "gauge", float64(snap.Capture.Steps))
	w.metric("rt_dataset_blob_files", "Dataset blob files (capture view).", "gauge", float64(snap.Capture.DatasetBlobs.Files))

	// Security counters (map of safe metric kinds -> counts).
	w.labeledMap("rt_security_events", "Security counters by kind.", "kind", snap.Security)

	return b.String()
}

// MetricNames returns the set of metric names this exposition can emit,
// derived by rendering a representative snapshot. Alert-rule validation uses it
// to reject references to metrics that do not exist.
func MetricNames() map[string]bool {
	rep := Snapshot{
		Storage: StorageMetrics{DiskSupported: true},
		Jobs:    store.JobOperationalCounts{OldestQueuedAt: time.Unix(0, 0).UTC().Format(time.RFC3339Nano)},
	}
	body := RenderPrometheus(rep, BuildInfo{}, time.Unix(100, 0).UTC())
	names := map[string]bool{}
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "# TYPE ") {
			fields := strings.Fields(line)
			if len(fields) >= 3 {
				names[fields[2]] = true
			}
		}
	}
	return names
}

type promWriter struct {
	b    *strings.Builder
	seen map[string]bool
}

func (w *promWriter) help(name, text string) {
	fmt.Fprintf(w.b, "# HELP %s %s\n", name, text)
}
func (w *promWriter) typ(name, t string) {
	fmt.Fprintf(w.b, "# TYPE %s %s\n", name, t)
}

// metric emits HELP/TYPE once and a single unlabeled sample.
func (w *promWriter) metric(name, help, typ string, value float64) {
	w.help(name, help)
	w.typ(name, typ)
	w.line(name, nil, value)
}

func (w *promWriter) line(name string, labels map[string]string, value float64) {
	w.b.WriteString(name)
	if len(labels) > 0 {
		keys := make([]string, 0, len(labels))
		for k := range labels {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		w.b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				w.b.WriteByte(',')
			}
			fmt.Fprintf(w.b, `%s="%s"`, k, labels[k])
		}
		w.b.WriteByte('}')
	}
	fmt.Fprintf(w.b, " %s\n", formatFloat(value))
}

func (w *promWriter) labeledMap(name, help, label string, m map[string]int64) {
	w.help(name, help)
	w.typ(name, "gauge")
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		w.line(name, map[string]string{label: sanitizeLabel(k)}, float64(m[k]))
	}
}

func boolToFloat(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func ageSeconds(ts string, now time.Time) (float64, bool) {
	ts = strings.TrimSpace(ts)
	if ts == "" {
		return 0, false
	}
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		t, err = time.Parse(time.RFC3339, ts)
		if err != nil {
			return 0, false
		}
	}
	age := now.Sub(t).Seconds()
	if age < 0 {
		age = 0
	}
	return age, true
}

func formatFloat(v float64) string {
	if v == float64(int64(v)) {
		return fmt.Sprintf("%d", int64(v))
	}
	return fmt.Sprintf("%g", v)
}

// sanitizeLabel makes a value safe inside a Prometheus label: it escapes
// backslashes, quotes and newlines, drops other control characters, and bounds
// the length. It never emits raw secrets because the snapshot never contains
// them; this is defense in depth for label values.
func sanitizeLabel(v string) string {
	v = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, v)
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, `"`, `\"`)
	if len(v) > 200 {
		v = v[:200]
	}
	return v
}
