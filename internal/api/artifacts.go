package api

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

// maxArtifactContentBytes caps the bytes served by the artifact content
// endpoint (1 MiB).
const maxArtifactContentBytes int64 = 1 << 20

var artifactFilenameSanitizer = regexp.MustCompile(`[^A-Za-z0-9._-]`)

type artifactResponse struct {
	ID         string    `json:"id"`
	RunID      string    `json:"run_id"`
	Path       string    `json:"path"`
	MediaType  string    `json:"media_type"`
	Size       int64     `json:"size"`
	SHA256     string    `json:"sha256"`
	Provenance string    `json:"provenance"`
	Trust      string    `json:"trust"`
	CreatedAt  time.Time `json:"created_at"`
}

func artifactResponseFrom(a domain.Artifact) artifactResponse {
	return artifactResponse{
		ID: a.ID, RunID: a.RunID, Path: a.Path, MediaType: a.MediaType,
		Size: a.Size, SHA256: a.SHA256, Provenance: a.Provenance,
		Trust: a.Trust, CreatedAt: a.CreatedAt,
	}
}

func (s *Server) getArtifact(w http.ResponseWriter, r *http.Request) {
	a, err := s.deps.Store.GetArtifact(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeStoreErr(w, err, "artifact not found")
		return
	}
	writeJSON(w, http.StatusOK, artifactResponseFrom(*a))
}

// getArtifactContent serves artifact bytes as plain text with an attachment
// disposition, nosniff, and a sandbox CSP so untrusted content can never be
// interpreted as HTML by the browser.
func (s *Server) getArtifactContent(w http.ResponseWriter, r *http.Request) {
	if s.deps.Artifacts == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "artifact store is not configured")
		return
	}
	id := chi.URLParam(r, "id")
	data, rec, err := s.deps.Artifacts.Read(r.Context(), id, maxArtifactContentBytes)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "artifact not found")
			return
		}
		// Path-confinement and filesystem errors may include stored record
		// paths; never echo them to clients.
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	name := ""
	if rec != nil {
		name = artifactFilenameSanitizer.ReplaceAllString(rec.ID, "_")
	}
	if name == "" || name == "." || name == ".." {
		name = artifactFilenameSanitizer.ReplaceAllString(id, "_")
	}
	if name == "" || name == "." || name == ".." {
		name = "unknown"
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="artifact-%s.txt"`, name))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "sandbox")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}
