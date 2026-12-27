package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/store"
)

// maxArtifactContentBytes caps the bytes served by the artifact content
// endpoint (1 MiB).
const maxArtifactContentBytes int64 = 1 << 20

var artifactFilenameSanitizer = regexp.MustCompile(`[^A-Za-z0-9._-]`)

type artifactResponse struct {
	ID           string    `json:"id"`
	RunID        string    `json:"run_id"`
	Path         string    `json:"path"`
	MediaType    string    `json:"media_type"`
	Size         int64     `json:"size"`
	SHA256       string    `json:"sha256"`
	Provenance   string    `json:"provenance"`
	Trust        string    `json:"trust"`
	CreatedAt    time.Time `json:"created_at"`
	SecretClass  string    `json:"secret_class"`
	EngagementID string    `json:"engagement_id"`
}

func artifactResponseFrom(a domain.Artifact) artifactResponse {
	return artifactResponse{
		ID: a.ID, RunID: a.RunID, Path: a.Path, MediaType: a.MediaType,
		Size: a.Size, SHA256: a.SHA256, Provenance: a.Provenance,
		Trust: a.Trust, CreatedAt: a.CreatedAt,
		SecretClass: string(evidence.ClassifyArtifact(a)),
	}
}

const maxArtifactAccessBodyBytes = 2 << 10

func (s *Server) artifactEngagementID(ctx context.Context, a domain.Artifact) string {
	if strings.TrimSpace(a.RunID) == "" || s == nil || s.deps.Store == nil {
		return ""
	}
	run, err := s.deps.Store.GetRun(ctx, a.RunID)
	if err != nil || run == nil {
		return ""
	}
	return run.EngagementID
}

func (s *Server) artifactResponseFor(ctx context.Context, a domain.Artifact) artifactResponse {
	resp := artifactResponseFrom(a)
	resp.EngagementID = s.artifactEngagementID(ctx, a)
	return resp
}

func (s *Server) appendArtifactAccessEvent(ctx context.Context, a domain.Artifact, action, surface string) error {
	if s == nil || s.deps.Store == nil {
		return errors.New("artifact access audit store is unavailable")
	}
	engagementID := s.artifactEngagementID(ctx, a)
	payload, err := json.Marshal(map[string]any{
		"artifact_id":   a.ID,
		"sha256":        a.SHA256,
		"run_id":        a.RunID,
		"engagement_id": engagementID,
		"secret_class":  string(evidence.ClassifyArtifact(a)),
		"action":        action,
		"surface":       surface,
		"unclassified":  engagementID == "",
	})
	if err != nil {
		return err
	}
	var runID *string
	if strings.TrimSpace(a.RunID) != "" {
		id := a.RunID
		runID = &id
	}
	_, err = s.deps.Store.AppendEvent(ctx, domain.Event{
		RunID:       runID,
		Ts:          s.deps.Now().UTC(),
		Kind:        "artifact_accessed",
		ActorType:   domain.EventActorOperator,
		PayloadJSON: string(payload),
	})
	return err
}

type artifactAccessRequest struct {
	Action  string `json:"action"`
	Surface string `json:"surface"`
}

func (s *Server) getArtifact(w http.ResponseWriter, r *http.Request) {
	a, err := s.deps.Store.GetArtifact(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeStoreErr(w, err, "artifact not found")
		return
	}
	writeJSON(w, http.StatusOK, s.artifactResponseFor(r.Context(), *a))
}

// postArtifactAccess records an explicit copy access audit for a target
// evidence artifact. It never returns artifact bytes.
func (s *Server) postArtifactAccess(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "artifact store is not configured")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxArtifactAccessBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var req artifactAccessRequest
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid access request")
		return
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "bad_request", "request body must contain a single JSON object")
		return
	}
	action := strings.TrimSpace(req.Action)
	surface := strings.TrimSpace(req.Surface)
	if !evidence.ValidAccessAction(action) || !evidence.ValidAccessSurface(surface) {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid action or surface")
		return
	}
	if action != "copy" {
		writeError(w, http.StatusBadRequest, "bad_request", "action must be copy")
		return
	}
	a, err := s.deps.Store.GetArtifact(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "artifact not found")
		} else {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "artifact access audit is unavailable")
		}
		return
	}
	if evidence.ClassifyArtifact(*a) != evidence.SecretClassTargetEvidence {
		writeError(w, http.StatusForbidden, "forbidden", "artifact access is restricted to target evidence")
		return
	}
	if err := s.appendArtifactAccessEvent(r.Context(), *a, action, surface); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "artifact access audit is unavailable")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// getArtifactContent serves artifact bytes as plain text with an attachment
// disposition, nosniff, and a sandbox CSP so untrusted content can never be
// interpreted as HTML by the browser.
func (s *Server) getArtifactContent(w http.ResponseWriter, r *http.Request) {
	if s.deps.Artifacts == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "artifact store is not configured")
		return
	}
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "artifact store is not configured")
		return
	}
	purpose := strings.TrimSpace(r.URL.Query().Get("purpose"))
	if purpose == "" {
		purpose = "download"
	}
	if purpose != "reveal" && purpose != "download" {
		writeError(w, http.StatusBadRequest, "bad_request", "purpose must be reveal or download")
		return
	}
	id := chi.URLParam(r, "id")
	a, err := s.deps.Store.GetArtifact(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "artifact not found")
		} else {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "artifact access audit is unavailable")
		}
		return
	}
	class := evidence.ClassifyArtifact(*a)
	if class == evidence.SecretClassOperator || class == evidence.SecretClassLabSeed {
		writeError(w, http.StatusForbidden, "forbidden", "artifact content is restricted")
		return
	}
	// Audit before serving bytes; an audit failure returns 503 with no bytes.
	if err := s.appendArtifactAccessEvent(r.Context(), *a, purpose, "evidence"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "artifact access audit is unavailable")
		return
	}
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
