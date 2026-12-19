package api

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"rtresearch/internal/distill"
	"rtresearch/internal/domain"
	"rtresearch/internal/kb"
	"rtresearch/internal/store"
)

const (
	kbAuditEntryDeleted = "kb_entry_deleted"
	kbAuditFTSRebuilt   = "kb_fts_rebuilt"
)

var kbCVEIDRe = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

type kbStatsResponse struct {
	Total         int        `json:"total"`
	Ready         int        `json:"ready"`
	Pending       int        `json:"pending"`
	NeedsReview   int        `json:"needs_review"`
	Stale         int        `json:"stale"`
	KEV           int        `json:"kev"`
	HasPOC        int        `json:"has_poc"`
	HasWriteup    int        `json:"has_writeup"`
	Products      int        `json:"products"`
	Sources       int        `json:"sources"`
	Writeups      int        `json:"writeups"`
	POCs          int        `json:"pocs"`
	LastUpdated   *time.Time `json:"last_updated,omitempty"`
	LastCheckedAt *time.Time `json:"last_checked_at,omitempty"`
}

func timePtrOrNil(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

func kbStatsResponseFrom(stats store.KBStats) kbStatsResponse {
	return kbStatsResponse{
		Total:         stats.Total,
		Ready:         stats.Ready,
		Pending:       stats.Pending,
		NeedsReview:   stats.NeedsReview,
		Stale:         stats.Stale,
		KEV:           stats.KEV,
		HasPOC:        stats.HasPOC,
		HasWriteup:    stats.HasWriteup,
		Products:      stats.Products,
		Sources:       stats.Sources,
		Writeups:      stats.Writeups,
		POCs:          stats.POCs,
		LastUpdated:   timePtrOrNil(stats.LastUpdated),
		LastCheckedAt: timePtrOrNil(stats.LastCheckedAt),
	}
}

func parseKBBoolParam(raw, name string) (bool, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return false, nil
	}
	switch v {
	case "true", "1":
		return true, nil
	case "false", "0":
		return false, nil
	default:
		return false, fmt.Errorf("%s must be true or false", name)
	}
}

func parseKBFloatParam(raw, name string, min, max float64) (float64, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return 0, nil
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, fmt.Errorf("%s must be a number", name)
	}
	if f < min || f > max {
		return 0, fmt.Errorf("%s must be between %g and %g", name, min, max)
	}
	return f, nil
}

func parseKBTimeParam(raw, name string) (*time.Time, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return nil, nil
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, v); err == nil {
			u := t.UTC()
			return &u, nil
		}
	}
	return nil, fmt.Errorf("%s must be an RFC3339 timestamp or YYYY-MM-DD date", name)
}

func normalizeKBCVEID(pathID string) (string, error) {
	id := strings.ToUpper(strings.TrimSpace(pathID))
	if !kbCVEIDRe.MatchString(id) {
		return "", errors.New("invalid cve_id")
	}
	return id, nil
}

func (s *Server) searchKB(w http.ResponseWriter, r *http.Request) {
	if s.deps.KB == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "kb service is not configured")
		return
	}
	q := r.URL.Query()
	query := strings.TrimSpace(q.Get("query"))
	if query == "" {
		query = strings.TrimSpace(q.Get("q"))
	}
	limit, err := parseCuratorPositiveIntParam(q.Get("limit"), "limit", 1, kb.MaxSearchLimit)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	offset, err := parseCuratorPositiveIntParam(q.Get("offset"), "offset", 0, 1_000_000)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	sinceDays, err := parseCuratorPositiveIntParam(q.Get("since_days"), "since_days", 0, 3650)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	cvssMin, err := parseKBFloatParam(q.Get("cvss_min"), "cvss_min", 0, 10)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	epssMin, err := parseKBFloatParam(q.Get("epss_min"), "epss_min", 0, 1)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	kev, err := parseKBBoolParam(q.Get("kev"), "kev")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	hasPOC, err := parseKBBoolParam(q.Get("has_poc"), "has_poc")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	hasWriteup, err := parseKBBoolParam(q.Get("has_writeup"), "has_writeup")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	since, err := parseKBTimeParam(q.Get("since"), "since")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	until, err := parseKBTimeParam(q.Get("until"), "until")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	var status domain.KBStatus
	if raw := strings.ToLower(strings.TrimSpace(q.Get("status"))); raw != "" {
		status = domain.KBStatus(raw)
		if !status.Valid() {
			writeError(w, http.StatusBadRequest, "bad_request", "status is not a valid kb status")
			return
		}
	}
	sortMode := strings.ToLower(strings.TrimSpace(q.Get("sort")))
	if sortMode != "" {
		switch sortMode {
		case "relevance", "recent", "cvss":
		default:
			writeError(w, http.StatusBadRequest, "bad_request", "sort must be relevance, recent, or cvss")
			return
		}
	}
	if cveID := strings.TrimSpace(q.Get("cve_id")); cveID != "" && len(cveID) > 64 {
		writeError(w, http.StatusBadRequest, "bad_request", "cve_id is too long")
		return
	}
	searchQ := kb.SearchQuery{
		Query:      query,
		CVEID:      strings.TrimSpace(q.Get("cve_id")),
		Vendor:     strings.TrimSpace(q.Get("vendor")),
		Product:    strings.TrimSpace(q.Get("product")),
		CPE:        strings.TrimSpace(q.Get("cpe")),
		CVSSMin:    cvssMin,
		EPSSMin:    epssMin,
		KEV:        kev,
		KEVOnly:    kev,
		HasPOC:     hasPOC,
		HasWriteup: hasWriteup,
		VulnClass:  strings.TrimSpace(q.Get("vuln_class")),
		Severity:   strings.TrimSpace(q.Get("severity")),
		Since:      since,
		SinceDays:  sinceDays,
		Until:      until,
		Status:     status,
		Sort:       sortMode,
		Limit:      limit,
		Offset:     offset,
	}
	res, err := s.deps.KB.Search(r.Context(), searchQ)
	if err != nil {
		if errors.Is(err, kb.ErrInvalidArgument) {
			writeError(w, http.StatusBadRequest, "bad_request", sanitizeIntelText(err.Error()))
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) getKBCVE(w http.ResponseWriter, r *http.Request) {
	if s.deps.KB == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "kb service is not configured")
		return
	}
	cveID, err := normalizeKBCVEID(chi.URLParam(r, "cve_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	entry, err := s.deps.KB.Get(r.Context(), cveID)
	if err != nil {
		switch {
		case errors.Is(err, kb.ErrInvalidArgument):
			writeError(w, http.StatusBadRequest, "bad_request", "invalid cve_id")
		case errors.Is(err, kb.ErrNotFound) || errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "not_found", "kb entry not found")
		default:
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		}
		return
	}
	writeJSON(w, http.StatusOK, entry)
}

func validatePOCID(raw string) (string, error) {
	id := strings.TrimSpace(raw)
	if id == "" {
		return "", errors.New("poc_id is required")
	}
	if len(id) > 128 {
		return "", errors.New("poc_id is too long")
	}
	for _, r := range id {
		if r < 0x21 || r > 0x7e {
			return "", errors.New("poc_id contains unsupported characters")
		}
	}
	return id, nil
}

func (s *Server) getKBPOC(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	if s.deps.KB == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "kb service is not configured")
		return
	}
	pocID, err := validatePOCID(chi.URLParam(r, "poc_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	res, err := s.deps.KB.POCGet(r.Context(), pocID)
	if err != nil {
		switch {
		case errors.Is(err, kb.ErrArtifactMissing):
			writeError(w, http.StatusNotFound, "not_found", "poc content not found")
		case errors.Is(err, kb.ErrPOCNotFound) || errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "not_found", "poc not found")
		case errors.Is(err, kb.ErrInvalidArgument):
			writeError(w, http.StatusBadRequest, "bad_request", "invalid poc_id")
		default:
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		}
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) deleteKBCVE(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	cveID, err := normalizeKBCVEID(chi.URLParam(r, "cve_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	// Existence check so missing entries return 404 before snapshotting.
	if _, err := s.deps.Store.GetKBCVE(ctx, cveID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "kb entry not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	artifactIDs, err := s.deps.Store.KBArtifactIDs(ctx, cveID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	snapshot := make([]domain.Artifact, 0, len(artifactIDs))
	for _, id := range artifactIDs {
		rec, gerr := s.deps.Store.GetArtifact(ctx, id)
		if errors.Is(gerr, store.ErrNotFound) {
			continue
		}
		if gerr != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		snapshot = append(snapshot, *rec)
	}
	// Remove the derived distiller document, ideas and lake rows before the KB
	// entry so no corpus document outlives its source. A nil distiller keeps
	// the legacy KB-only delete path used before D1 was wired.
	if s.deps.Distiller != nil {
		if derr := s.deps.Distiller.DeleteDoc(ctx, cveID); derr != nil && !errors.Is(derr, distill.ErrDistillCVENotFound) {
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
	}
	if err := s.deps.Store.DeleteKBEntry(ctx, cveID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "kb entry not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	metadataRemoved := 0
	filesRemoved := 0
	fileCleanupErrors := 0
	for _, rec := range snapshot {
		_, gerr := s.deps.Store.GetArtifact(ctx, rec.ID)
		if gerr == nil {
			// Metadata still exists: the artifact is shared with another KB
			// entry or external owner, so its file must be retained.
			continue
		}
		if !errors.Is(gerr, store.ErrNotFound) {
			fileCleanupErrors++
			continue
		}
		metadataRemoved++
		remaining, cerr := s.deps.Store.CountArtifactsBySHA(ctx, rec.SHA256)
		if cerr != nil {
			fileCleanupErrors++
			continue
		}
		if remaining > 0 {
			continue
		}
		if s.deps.Artifacts != nil {
			if ferr := s.deps.Artifacts.RemoveArtifactFile(rec); ferr == nil {
				filesRemoved++
			} else {
				fileCleanupErrors++
			}
		} else if strings.TrimSpace(rec.Path) != "" {
			fileCleanupErrors++
		}
	}
	now := s.deps.Now().UTC()
	s.recordCuratorAuditEvent(r, kbAuditEntryDeleted, map[string]any{
		"cve_id":              cveID,
		"artifact_count":      len(snapshot),
		"metadata_removed":    metadataRemoved,
		"files_removed":       filesRemoved,
		"file_cleanup_errors": fileCleanupErrors,
		"shared_retained":     len(snapshot) - metadataRemoved,
	}, now)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) rebuildKBFTS(w http.ResponseWriter, r *http.Request) {
	if err := s.deps.Store.RebuildKBFTS(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	entries := 0
	if stats, err := s.deps.Store.GetKBStats(r.Context()); err == nil {
		entries = stats.Total
	}
	now := s.deps.Now().UTC()
	s.recordCuratorAuditEvent(r, kbAuditFTSRebuilt, map[string]any{
		"ok": true, "entries": entries,
	}, now)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "entries": entries})
}

func (s *Server) kbStats(w http.ResponseWriter, r *http.Request) {
	stats, err := s.deps.Store.GetKBStats(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, kbStatsResponseFrom(stats))
}
