package api

import (
	"net/http"

	"pwnix/internal/toolcatalog"
)

// getCommandGuard returns the read-only snapshot of the destructive-command
// policy the engine enforces. Operator visibility only — no mutation.
func (s *Server) getCommandGuard(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, toolcatalog.DescribeCommandGuard())
}
