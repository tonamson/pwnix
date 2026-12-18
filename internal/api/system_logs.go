package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"rtresearch/internal/domain"
)

const (
	defaultSystemLogsLimit  = 100
	maxSystemLogsLimit      = 500
	maxSystemLogTailBytes   = 256 * 1024
	maxSystemLogExportBytes = 16 * 1024 * 1024
	maxSystemLogLineBytes   = 32 * 1024
	maxSystemLogRawBytes    = 4 * 1024
)

var (
	errInvalidSystemLogFile = errors.New("invalid log file name")
	errSystemLogTooLarge    = errors.New("system log exceeds export size limit")
	// systemLogFilePattern confines readable/exportable log files to the
	// service logs written by rtd/rtw and their numeric rotation backups.
	systemLogFilePattern = regexp.MustCompile(`^(rtd|rtw)\.jsonl(\.[1-9][0-9]*)?$`)
)

type systemLogsResponse struct {
	Files     []string          `json:"files"`
	File      string            `json:"file"`
	Entries   []json.RawMessage `json:"entries"`
	Truncated bool              `json:"truncated"`
}

func validSystemLogFileName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	if strings.ContainsAny(name, `/\`) || strings.ContainsRune(name, 0) {
		return false
	}
	return systemLogFilePattern.MatchString(name)
}

func pathWithinDir(dir, target string) bool {
	rel, err := filepath.Rel(dir, target)
	if err != nil || rel == "." || rel == ".." || filepath.IsAbs(rel) ||
		strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return true
}

// resolveSystemLogPath confines a validated log file name to logDir. It
// rejects allowlist mismatches, path separators, symlinks, non-regular files
// and any resolved path that escapes the resolved log directory.
func resolveSystemLogPath(logDir, name string) (string, error) {
	if !validSystemLogFileName(name) {
		return "", errInvalidSystemLogFile
	}
	absDir, err := filepath.Abs(logDir)
	if err != nil {
		return "", err
	}
	candidate := filepath.Join(absDir, name)
	if filepath.Dir(candidate) != absDir {
		return "", errInvalidSystemLogFile
	}
	linfo, err := os.Lstat(candidate)
	if err != nil {
		return "", err
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return "", errInvalidSystemLogFile
	}
	resolvedDir, err := filepath.EvalSymlinks(absDir)
	if err != nil {
		return "", err
	}
	resolvedPath, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", err
	}
	if !pathWithinDir(resolvedDir, resolvedPath) {
		return "", errInvalidSystemLogFile
	}
	return resolvedPath, nil
}

// systemLogFiles returns the sorted list of allowlisted regular log files in
// LogDir. A missing LogDir or unconfigured LogDir yields an empty list.
func (s *Server) systemLogFiles() ([]string, error) {
	dir := strings.TrimSpace(s.deps.LogDir)
	if dir == "" {
		return []string{}, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []string{}, nil
		}
		return nil, err
	}
	files := []string{}
	for _, de := range entries {
		name := de.Name()
		if !validSystemLogFileName(name) {
			continue
		}
		if de.Type()&os.ModeSymlink != 0 {
			continue
		}
		info, err := de.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		files = append(files, name)
	}
	sort.Strings(files)
	return files, nil
}

func pickSystemLogFile(files []string) string {
	for _, want := range []string{"rtd.jsonl", "rtw.jsonl"} {
		for _, file := range files {
			if file == want {
				return file
			}
		}
	}
	if len(files) > 0 {
		return files[0]
	}
	return ""
}

func parseSystemLogsLimit(raw string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return defaultSystemLogsLimit, nil
	}
	parsed, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || parsed < 1 || parsed > maxSystemLogsLimit {
		return 0, fmt.Errorf("limit must be an integer between 1 and %d", maxSystemLogsLimit)
	}
	return int(parsed), nil
}

func parseSystemLogsLevel(raw string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(raw))
	if value == "" {
		return "", nil
	}
	switch value {
	case "debug", "info", "warn", "error":
		return value, nil
	default:
		return "", errors.New("level must be one of debug, info, warn, error")
	}
}

func sanitizeSystemLogRaw(line string) string {
	var b strings.Builder
	b.Grow(len(line))
	for _, r := range line {
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if len(out) > maxSystemLogRawBytes {
		cut := maxSystemLogRawBytes - 3
		for cut > 0 && !utf8.RuneStart(out[cut]) {
			cut--
		}
		out = out[:cut] + "..."
	}
	return out
}

func makeRawSystemLogEntry(line []byte) json.RawMessage {
	b, err := json.Marshal(map[string]string{"raw": sanitizeSystemLogRaw(string(line))})
	if err != nil {
		return json.RawMessage(`{"raw":""}`)
	}
	return json.RawMessage(b)
}

// parseSystemLogLine parses one JSON log object and extracts its level. Lines
// that are not JSON objects (or exceed the per-line cap) are wrapped as
// {"raw": "..."} with control characters stripped.
func parseSystemLogLine(line []byte) (json.RawMessage, string, bool) {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 || len(trimmed) > maxSystemLogLineBytes || trimmed[0] != '{' {
		return makeRawSystemLogEntry(line), "", false
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
		return makeRawSystemLogEntry(line), "", false
	}
	var level string
	if raw, ok := obj["level"]; ok {
		_ = json.Unmarshal(raw, &level)
	}
	return append(json.RawMessage(nil), trimmed...), level, true
}

// readSystemLogTail reads at most the last maxSystemLogTailBytes of path and
// returns up to limit matching entries in file order. Truncated is true when
// the tail byte cap dropped earlier content or more matching lines existed
// than the returned limit.
func readSystemLogTail(path string, limit int, level string) ([]json.RawMessage, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	size := info.Size()
	offset := int64(0)
	byteTruncated := false
	if size > maxSystemLogTailBytes {
		offset = size - maxSystemLogTailBytes
		byteTruncated = true
	}
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return nil, false, err
		}
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxSystemLogTailBytes))
	if err != nil {
		return nil, false, err
	}
	if offset > 0 {
		idx := bytes.IndexByte(raw, '\n')
		if idx < 0 {
			raw = nil
		} else {
			raw = raw[idx+1:]
		}
	}

	entries := make([]json.RawMessage, 0)
	for _, line := range bytes.Split(raw, []byte{'\n'}) {
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		entry, entryLevel, valid := parseSystemLogLine(line)
		if level != "" && (!valid || !strings.EqualFold(entryLevel, level)) {
			continue
		}
		entries = append(entries, entry)
	}
	truncated := byteTruncated
	if len(entries) > limit {
		entries = entries[len(entries)-limit:]
		truncated = true
	}
	return entries, truncated, nil
}

func readSystemLogFileBounded(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > max {
		return nil, errSystemLogTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, errSystemLogTooLarge
	}
	return data, nil
}

// listSystemLogs serves GET /api/v1/logs/system, returning available system
// log files and a bounded tail of the selected file (default rtd.jsonl, then
// rtw.jsonl, else the first listed file). Optional params: file, limit
// (default 100, max 500), level (exact match debug|info|warn|error).
func (s *Server) listSystemLogs(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	limit, err := parseSystemLogsLimit(query.Get("limit"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	level, err := parseSystemLogsLevel(query.Get("level"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	fileParam := strings.TrimSpace(query.Get("file"))
	if fileParam != "" && !validSystemLogFileName(fileParam) {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid log file name")
		return
	}

	if strings.TrimSpace(s.deps.LogDir) == "" {
		writeJSON(w, http.StatusOK, systemLogsResponse{
			Files: []string{}, File: "", Entries: []json.RawMessage{}, Truncated: false,
		})
		return
	}

	files, err := s.systemLogFiles()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "system logs unavailable")
		return
	}
	selected := fileParam
	if selected == "" {
		selected = pickSystemLogFile(files)
	}
	resp := systemLogsResponse{
		Files:     files,
		File:      selected,
		Entries:   []json.RawMessage{},
		Truncated: false,
	}
	if selected == "" {
		writeJSON(w, http.StatusOK, resp)
		return
	}

	path, err := resolveSystemLogPath(s.deps.LogDir, selected)
	if err != nil {
		switch {
		case errors.Is(err, errInvalidSystemLogFile):
			writeError(w, http.StatusBadRequest, "bad_request", "invalid log file name")
		case errors.Is(err, os.ErrNotExist):
			writeError(w, http.StatusNotFound, "not_found", "log file not found")
		default:
			writeError(w, http.StatusInternalServerError, "internal_error", "system logs unavailable")
		}
		return
	}
	entries, truncated, err := readSystemLogTail(path, limit, level)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeError(w, http.StatusNotFound, "not_found", "log file not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "system logs unavailable")
		return
	}
	resp.Entries = entries
	resp.Truncated = truncated
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) recordSystemLogExport(r *http.Request, file string, sizeBytes int) {
	if s.deps.Store == nil {
		return
	}
	payload, err := json.Marshal(map[string]any{
		"file":       file,
		"size_bytes": sizeBytes,
	})
	if err != nil {
		return
	}
	nowFn := s.deps.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	ctx, cancel := exportAuditContext(r.Context())
	defer cancel()
	_, _ = s.deps.Store.AppendEvent(ctx, domain.Event{
		Ts:          nowFn().UTC(),
		Kind:        "system_logs_exported",
		ActorType:   domain.EventActorOperator,
		PayloadJSON: string(payload),
	})
}

// exportSystemLogs serves GET /api/v1/logs/system/export?file=<name>,
// returning the raw validated JSONL log file as an attachment. Files are
// bounded to 16 MiB and must pass the rotation filename allowlist.
func (s *Server) exportSystemLogs(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.URL.Query().Get("file"))
	if name == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "file is required")
		return
	}
	if !validSystemLogFileName(name) {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid log file name")
		return
	}
	logDir := strings.TrimSpace(s.deps.LogDir)
	if logDir == "" {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "system logs unavailable")
		return
	}
	if info, err := os.Stat(logDir); err != nil || !info.IsDir() {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "system logs unavailable")
		return
	}

	path, err := resolveSystemLogPath(logDir, name)
	if err != nil {
		switch {
		case errors.Is(err, errInvalidSystemLogFile):
			writeError(w, http.StatusBadRequest, "bad_request", "invalid log file name")
		case errors.Is(err, os.ErrNotExist):
			writeError(w, http.StatusNotFound, "not_found", "log file not found")
		default:
			writeError(w, http.StatusInternalServerError, "internal_error", "system logs unavailable")
		}
		return
	}
	data, err := readSystemLogFileBounded(path, maxSystemLogExportBytes)
	if err != nil {
		switch {
		case errors.Is(err, errSystemLogTooLarge):
			writeError(w, http.StatusRequestEntityTooLarge, "too_large", "log file exceeds export size limit")
		case errors.Is(err, os.ErrNotExist):
			writeError(w, http.StatusNotFound, "not_found", "log file not found")
		default:
			writeError(w, http.StatusInternalServerError, "internal_error", "system logs unavailable")
		}
		return
	}

	s.recordSystemLogExport(r, name, len(data))

	h := w.Header()
	h.Set("Content-Type", "application/x-ndjson")
	h.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}
