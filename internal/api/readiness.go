package api

import (
	"context"
	"net/http"

	"pwnix/internal/ops"
)

// ReadyProvider supplies a sanitized readiness report. It is injectable for
// tests and for alternate readiness wiring.
type ReadyProvider func(context.Context) (ops.ReadyReport, error)

// handleReadyz serves the public readiness probe. Success returns only
// {"status":"ok"}; failures return 503 with a stable sanitized reason code.
// Paths, DSNs, table names, worker IDs and raw errors are never returned.
func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	report := ops.ReadyReport{OK: false, Reason: ops.ReasonDBUnavailable}
	switch {
	case s.deps.Ready != nil:
		rep, err := s.deps.Ready(r.Context())
		if err != nil {
			report = ops.ReadyReport{OK: false, Reason: ops.ReasonDBUnavailable}
		} else {
			report = rep
		}
	case s.deps.Readiness != nil:
		rep, err := ops.CheckReadiness(r.Context(), *s.deps.Readiness)
		if err != nil {
			report = ops.ReadyReport{OK: false, Reason: ops.ReasonDBUnavailable}
		} else {
			report = rep
		}
	}
	if report.OK {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}
	writeJSON(w, http.StatusServiceUnavailable, map[string]string{
		"status": "unavailable",
		"reason": sanitizedReadyReason(report.Reason),
	})
}

func sanitizedReadyReason(reason string) string {
	switch reason {
	case ops.ReasonDBUnavailable, ops.ReasonSchemaMismatch, ops.ReasonDataDirUnwritable, ops.ReasonKeyUnreadable:
		return reason
	default:
		return ops.ReasonDBUnavailable
	}
}
