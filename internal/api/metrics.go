package api

import (
	"net/http"
	"runtime"
	"time"

	"pwnix/internal/buildinfo"
	"pwnix/internal/metrics"
)

// getOperationalMetrics serves the authenticated, read-only operational
// health snapshot. Any non-empty raw query string is rejected strictly with a
// sanitized 400; internal failures return a generic 500 without echoing
// database errors, paths, or secrets.
func (s *Server) getOperationalMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL != nil && r.URL.RawQuery != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown query parameter"})
		return
	}
	if s.deps.Metrics == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "metrics service is not configured")
		return
	}
	snap, err := s.deps.Metrics.Snapshot(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

// getPrometheusMetrics serves the operational snapshot as a Prometheus text
// exposition. Same authentication and no-store caching as the JSON route; the
// exposition carries only aggregate counters and byte totals, never secrets,
// paths or IDs.
func (s *Server) getPrometheusMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL != nil && r.URL.RawQuery != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown query parameter"})
		return
	}
	if s.deps.Metrics == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "metrics service is not configured")
		return
	}
	snap, err := s.deps.Metrics.Snapshot(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	bi := buildinfo.Current()
	info := metrics.BuildInfo{Version: bi.Version, Commit: bi.Commit, GoVersion: runtime.Version()}
	body := metrics.RenderPrometheus(snap, info, time.Now().UTC())
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body))
}
