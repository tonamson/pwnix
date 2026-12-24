package api

import (
	"net/http"

	"pwnix/internal/buildinfo"
)

// handleVersion returns only build metadata (version, commit, date). It never
// includes secrets, configuration, paths or dependency state.
func (s *Server) handleVersion(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, buildinfo.Current())
}
