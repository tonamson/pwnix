package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"

	"rtresearch/internal/curator"
	"rtresearch/internal/domain"
	"rtresearch/internal/kb"
)

const (
	kbPackAuditRefreshRequested = "kb_pack_refresh_requested"
	kbPackAPIUploadSource       = "api_upload"
)

// KBRefreshEnqueuer enqueues one kb_pack_refresh job on the shared queue.
// *engine.Engine implements it; API tests inject fakes.
type KBRefreshEnqueuer interface {
	EnqueueKBPackRefresh(ctx context.Context) (string, error)
}

func kbPackHTTPError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, curator.ErrPackTooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", err.Error())
	case errors.Is(err, curator.ErrInvalidPack), errors.Is(err, curator.ErrNoPackDir):
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

func readKBPackBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, curator.KBMaxPackBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "request body exceeds 2 MiB")
			return nil, false
		}
		writeError(w, http.StatusBadRequest, "bad_request", "request body could not be read")
		return nil, false
	}
	return body, true
}

// ingestKBPack strictly decodes {source, pack} and ingests one pack document.
func (s *Server) ingestKBPack(w http.ResponseWriter, r *http.Request) {
	if s.deps.KBPacks == nil || s.deps.KBPacks.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "kb pack store is not configured")
		return
	}
	body, ok := readKBPackBody(w, r)
	if !ok {
		return
	}
	var req struct {
		Source string          `json:"source,omitempty"`
		Pack   json.RawMessage `json:"pack"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid request body: "+err.Error())
		return
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "bad_request", "request body must contain a single JSON object")
		return
	}
	if len(bytes.TrimSpace(req.Pack)) == 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "pack is required")
		return
	}
	source := strings.TrimSpace(req.Source)
	if source == "" {
		source = kbPackAPIUploadSource
	}
	result, err := s.deps.KBPacks.IngestPack(r.Context(), source, req.Pack)
	if err != nil {
		kbPackHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// refreshKBPacks enqueues a background refresh of the configured pack
// directory. The request cannot choose or override a path.
func (s *Server) refreshKBPacks(w http.ResponseWriter, r *http.Request) {
	if s.deps.KBPacks == nil || strings.TrimSpace(s.deps.KBPacks.Dir) == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "kb packs directory is not configured")
		return
	}
	dir := strings.TrimSpace(s.deps.KBPacks.Dir)
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		writeError(w, http.StatusBadRequest, "bad_request", "kb packs directory is not available")
		return
	}
	if s.deps.KBRefresh == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "kb pack refresh engine is not configured")
		return
	}
	jobID, err := s.deps.KBRefresh.EnqueueKBPackRefresh(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "kb pack refresh could not be queued")
		return
	}
	s.recordCuratorAuditEvent(r, kbPackAuditRefreshRequested, map[string]any{
		"job_id": jobID,
	}, s.deps.Now().UTC())
	writeJSON(w, http.StatusAccepted, map[string]any{
		"job_id": jobID,
		"status": "queued",
	})
}

func kbPackSearchParams(w http.ResponseWriter, r *http.Request) (string, int, bool) {
	q := r.URL.Query()
	query := strings.TrimSpace(q.Get("q"))
	if len([]rune(query)) > kb.MaxPackQueryRunes {
		writeError(w, http.StatusBadRequest, "bad_request", "q is too long (max 256 characters)")
		return "", 0, false
	}
	limit, err := parseCuratorPositiveIntParam(q.Get("limit"), "limit", 1, kb.MaxPackResultLimit)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return "", 0, false
	}
	if limit == 0 {
		limit = kb.DefaultPackResultLimit
	}
	return query, limit, true
}

func writeKBServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, kb.ErrInvalidArgument):
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
	case errors.Is(err, kb.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "kb entry not found")
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

func (s *Server) searchKBTTPs(w http.ResponseWriter, r *http.Request) {
	if s.deps.KB == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "kb service is not configured")
		return
	}
	query, limit, ok := kbPackSearchParams(w, r)
	if !ok {
		return
	}
	result, err := s.deps.KB.SearchTTPs(r.Context(), query, limit)
	if err != nil {
		writeKBServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) searchKBDetectionRules(w http.ResponseWriter, r *http.Request) {
	if s.deps.KB == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "kb service is not configured")
		return
	}
	query, limit, ok := kbPackSearchParams(w, r)
	if !ok {
		return
	}
	result, err := s.deps.KB.SearchDetectionRules(r.Context(), query, limit)
	if err != nil {
		writeKBServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) searchKBPlaybooks(w http.ResponseWriter, r *http.Request) {
	if s.deps.KB == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "kb service is not configured")
		return
	}
	query, limit, ok := kbPackSearchParams(w, r)
	if !ok {
		return
	}
	rawProfile := strings.TrimSpace(r.URL.Query().Get("profile"))
	if rawProfile != "" && !domain.PlaybookProfile(rawProfile).Valid() {
		writeError(w, http.StatusBadRequest, "bad_request", "profile must be web, apt, cloud, or research")
		return
	}
	result, err := s.deps.KB.SearchPlaybooksByProfile(r.Context(), query, rawProfile, limit)
	if err != nil {
		writeKBServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}
