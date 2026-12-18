package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/stretchr/testify/require"
	"rtresearch/internal/artifacts"
	"rtresearch/internal/domain"
	"rtresearch/internal/logging"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
)

func newSystemLogsEnv(t *testing.T, logDir string, now func() time.Time) (*httptest.Server, *store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{8}, 32))
	require.NoError(t, err)
	token, err := LoadOrCreateToken(filepath.Join(dir, "auth.token"))
	require.NoError(t, err)
	art := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts")}
	srv := New(Deps{Store: st, Sealer: sealer, Auth: NewAuth(token), Artifacts: art, LogDir: logDir, Now: now})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, st, token
}

type systemLogsBody struct {
	Files     []string         `json:"files"`
	File      string           `json:"file"`
	Entries   []map[string]any `json:"entries"`
	Truncated bool             `json:"truncated"`
}

func decodeSystemLogs(t *testing.T, data []byte) systemLogsBody {
	t.Helper()
	var body systemLogsBody
	require.NoError(t, json.Unmarshal(data, &body), string(data))
	return body
}

func writeTestLogFile(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
}

func TestSystemLogsRequireAuth(t *testing.T) {
	logDir := t.TempDir()
	ts, _, _ := newSystemLogsEnv(t, logDir, nil)
	for _, path := range []string{
		"/api/v1/logs/system",
		"/api/v1/logs/system/export?file=rtd.jsonl",
	} {
		resp, data := doJSON(t, http.MethodGet, ts.URL+path, "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, path+": "+string(data))
		require.Equal(t, "unauthorized", errorCode(t, data), path)
	}
}

func TestSystemLogsUnconfiguredAndEmptyDir(t *testing.T) {
	// Default M3 env has no LogDir configured: list is a controlled empty
	// response and export reports unavailable.
	ts, _, token := newM3Env(t, nil)
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	obj := decodeObject(t, data)
	files, ok := obj["files"].([]any)
	require.True(t, ok, "files must be an array")
	require.Empty(t, files)
	entries, ok := obj["entries"].([]any)
	require.True(t, ok, "entries must be an array")
	require.Empty(t, entries)
	require.Equal(t, "", obj["file"])
	require.Equal(t, false, obj["truncated"])

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system/export?file=rtd.jsonl", token, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	require.Equal(t, "unavailable", errorCode(t, data))

	// Missing log directory behaves like empty for list, unavailable for export.
	missing := filepath.Join(t.TempDir(), "missing")
	ts2, _, token2 := newSystemLogsEnv(t, missing, nil)
	resp, data = doJSON(t, http.MethodGet, ts2.URL+"/api/v1/logs/system", token2, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	empty := decodeSystemLogs(t, data)
	require.Empty(t, empty.Files)
	require.Empty(t, empty.Entries)
	require.Equal(t, "", empty.File)
	resp, data = doJSON(t, http.MethodGet, ts2.URL+"/api/v1/logs/system/export?file=rtd.jsonl", token2, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))

	// Existing empty directory: list empty, export missing file 404.
	emptyDir := t.TempDir()
	ts3, _, token3 := newSystemLogsEnv(t, emptyDir, nil)
	resp, data = doJSON(t, http.MethodGet, ts3.URL+"/api/v1/logs/system", token3, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	empty = decodeSystemLogs(t, data)
	require.Empty(t, empty.Files)
	require.Empty(t, empty.File)
	require.Empty(t, empty.Entries)
	require.False(t, empty.Truncated)
	resp, data = doJSON(t, http.MethodGet, ts3.URL+"/api/v1/logs/system/export?file=rtd.jsonl", token3, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))
}

func TestSystemLogsListTailLevelAndFileSelection(t *testing.T) {
	logDir := t.TempDir()
	rtdLines := strings.Join([]string{
		`{"ts":"2026-12-17T10:00:00Z","level":"DEBUG","msg":"dbg"}`,
		`{"ts":"2026-12-17T10:00:01Z","level":"INFO","msg":"inf1","run_id":"r1"}`,
		"not json\x00\x1b[31mraw\x07",
		`{"ts":"2026-12-17T10:00:03Z","level":"WARN","msg":"wrn"}`,
		`{"ts":"2026-12-17T10:00:04Z","level":"ERROR","msg":"err","provider":"safe"}`,
		`{"ts":"2026-12-17T10:00:05Z","level":"INFO","msg":"inf2"}`,
	}, "\n") + "\n"
	writeTestLogFile(t, filepath.Join(logDir, "rtd.jsonl"), rtdLines)
	writeTestLogFile(t, filepath.Join(logDir, "rtd.jsonl.1"), `{"ts":"2026-12-17T09:00:00Z","level":"INFO","msg":"rotated"}`+"\n")
	writeTestLogFile(t, filepath.Join(logDir, "rtw.jsonl"), `{"ts":"2026-12-17T10:00:00Z","level":"INFO","msg":"worker"}`+"\n")
	writeTestLogFile(t, filepath.Join(logDir, "secret.txt"), "SHOULD_NOT_APPEAR")
	writeTestLogFile(t, filepath.Join(logDir, "other.jsonl"), "SHOULD_NOT_APPEAR")
	require.NoError(t, os.MkdirAll(filepath.Join(logDir, "rtd.jsonl.7"), 0o700))

	ts, _, token := newSystemLogsEnv(t, logDir, nil)

	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	body := decodeSystemLogs(t, data)
	require.Equal(t, []string{"rtd.jsonl", "rtd.jsonl.1", "rtw.jsonl"}, body.Files)
	require.Equal(t, "rtd.jsonl", body.File)
	require.False(t, body.Truncated)
	require.Len(t, body.Entries, 6)
	require.Equal(t, "DEBUG", body.Entries[0]["level"])
	require.Equal(t, "inf1", body.Entries[1]["msg"])
	require.Equal(t, "r1", body.Entries[1]["run_id"])
	raw, ok := body.Entries[2]["raw"].(string)
	require.True(t, ok, "invalid line must be wrapped with raw field")
	require.Contains(t, raw, "not json")
	require.Contains(t, raw, "31mraw")
	for _, r := range raw {
		require.False(t, unicode.IsControl(r), "raw line control characters must be stripped")
	}
	require.Equal(t, "WARN", body.Entries[3]["level"])
	require.Equal(t, "err", body.Entries[4]["msg"])
	require.Equal(t, "safe", body.Entries[4]["provider"])
	require.Equal(t, "inf2", body.Entries[5]["msg"])
	require.NotContains(t, string(data), "SHOULD_NOT_APPEAR")

	// Explicit file selection, including rotation backups.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system?file=rtw.jsonl", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	body = decodeSystemLogs(t, data)
	require.Equal(t, "rtw.jsonl", body.File)
	require.Len(t, body.Entries, 1)
	require.Equal(t, "worker", body.Entries[0]["msg"])

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system?file=rtd.jsonl.1", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	body = decodeSystemLogs(t, data)
	require.Equal(t, "rtd.jsonl.1", body.File)
	require.Len(t, body.Entries, 1)
	require.Equal(t, "rotated", body.Entries[0]["msg"])

	// Limit returns the most recent lines and marks truncation.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system?limit=2", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	body = decodeSystemLogs(t, data)
	require.Len(t, body.Entries, 2)
	require.Equal(t, "err", body.Entries[0]["msg"])
	require.Equal(t, "inf2", body.Entries[1]["msg"])
	require.True(t, body.Truncated)

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system?limit=6", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	body = decodeSystemLogs(t, data)
	require.Len(t, body.Entries, 6)
	require.False(t, body.Truncated)

	// Level filter is an exact (case-insensitive) level match.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system?level=warn", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	body = decodeSystemLogs(t, data)
	require.Len(t, body.Entries, 1)
	require.Equal(t, "wrn", body.Entries[0]["msg"])
	require.False(t, body.Truncated)

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system?level=INFO", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	body = decodeSystemLogs(t, data)
	require.Len(t, body.Entries, 2)
	require.Equal(t, "inf1", body.Entries[0]["msg"])
	require.Equal(t, "inf2", body.Entries[1]["msg"])

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system?level=info&limit=1", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	body = decodeSystemLogs(t, data)
	require.Len(t, body.Entries, 1)
	require.Equal(t, "inf2", body.Entries[0]["msg"])
	require.True(t, body.Truncated)

	// Invalid query parameters.
	for _, query := range []string{"limit=0", "limit=-1", "limit=501", "limit=abc", "level=trace"} {
		resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system?"+query, token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, query+": "+string(data))
		require.Equal(t, "bad_request", errorCode(t, data), query)
	}

	// Missing allowlisted file is 404.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system?file=rtd.jsonl.9", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))

	// Path traversal / invalid names / symlinks are rejected.
	badNames := []string{
		"../rtd.jsonl",
		"..%2F..%2Fetc%2Fpasswd",
		"/etc/passwd",
		"rtd.jsonl%00x",
		"rtd.jsonl%2F..%2Fsecret.txt",
		"other.jsonl",
		"secret.txt",
		"rtd.jsonl.0",
		"rtd.jsonl.1.2",
		"rtd.jsonl.7",
		"..",
	}
	for _, name := range badNames {
		resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system?file="+name, token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, name+": "+string(data))
		require.Equal(t, "bad_request", errorCode(t, data), name)
	}

	outside := filepath.Join(t.TempDir(), "outside.log")
	writeTestLogFile(t, outside, `{"msg":"outside"}`+"\n")
	require.NoError(t, os.Symlink(outside, filepath.Join(logDir, "rtw.jsonl.5")))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	body = decodeSystemLogs(t, data)
	require.NotContains(t, body.Files, "rtw.jsonl.5")
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system?file=rtw.jsonl.5", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "bad_request", errorCode(t, data))
}

func TestSystemLogsTailByteCapAndOversizedLines(t *testing.T) {
	logDir := t.TempDir()
	var b strings.Builder
	for i := 0; i < 1000; i++ {
		line, err := json.Marshal(map[string]any{
			"ts":    "2026-12-17T10:00:00Z",
			"level": "INFO",
			"msg":   "line-" + strconv.Itoa(i) + "-" + strings.Repeat("A", 400),
		})
		require.NoError(t, err)
		b.Write(line)
		b.WriteByte('\n')
	}
	require.Greater(t, b.Len(), maxSystemLogTailBytes)
	writeTestLogFile(t, filepath.Join(logDir, "rtd.jsonl"), b.String())

	ts, _, token := newSystemLogsEnv(t, logDir, nil)
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system?limit=10", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	body := decodeSystemLogs(t, data)
	require.Len(t, body.Entries, 10)
	require.True(t, body.Truncated)
	for i, entry := range body.Entries {
		msg, ok := entry["msg"].(string)
		require.True(t, ok, "tail must only return complete JSON lines, got %v", entry)
		wantPrefix := "line-" + strconv.Itoa(990+i) + "-"
		require.True(t, strings.HasPrefix(msg, wantPrefix), "entry %d msg prefix: %s", i, msg)
	}

	// A single line larger than the per-line cap is returned as bounded raw.
	oversized := strings.Repeat("x", maxSystemLogLineBytes+1000) + "\x00\x1b"
	writeTestLogFile(t, filepath.Join(logDir, "rtw.jsonl"), `{"level":"INFO","msg":"ok"}`+"\n"+oversized+"\n")
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system?file=rtw.jsonl", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	body = decodeSystemLogs(t, data)
	require.Len(t, body.Entries, 2)
	require.Equal(t, "ok", body.Entries[0]["msg"])
	raw, ok := body.Entries[1]["raw"].(string)
	require.True(t, ok)
	require.LessOrEqual(t, len(raw), maxSystemLogRawBytes)
	require.True(t, strings.HasSuffix(raw, "..."))
	for _, r := range raw {
		require.False(t, unicode.IsControl(r))
	}
}

func TestSystemLogsExportHeadersRawAndAudit(t *testing.T) {
	base := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	fixedNow := base.Add(10 * time.Hour)
	logDir := t.TempDir()
	raw := `{"ts":"2026-12-17T10:00:00Z","level":"INFO","msg":"first"}` + "\n" +
		`{"ts":"2026-12-17T10:00:01Z","level":"WARN","msg":"second"}` + "\n"
	writeTestLogFile(t, filepath.Join(logDir, "rtd.jsonl.1"), raw)
	const fakeSecret = "sk-fake-system-secret-456"
	t.Setenv("RT_TEST_PROVIDER_TOKEN", fakeSecret)

	ts, st, token := newSystemLogsEnv(t, logDir, func() time.Time { return fixedNow })
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system/export?file=rtd.jsonl.1", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "application/x-ndjson", resp.Header.Get("Content-Type"))
	require.Equal(t, `attachment; filename="rtd.jsonl.1"`, resp.Header.Get("Content-Disposition"))
	require.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"))
	require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	require.Equal(t, strconv.Itoa(len(raw)), resp.Header.Get("Content-Length"))
	require.Equal(t, raw, string(data))
	require.NotContains(t, string(data), fakeSecret)

	auditEvents, err := st.ListEventsFiltered(context.Background(), store.EventFilter{Kind: "system_logs_exported"})
	require.NoError(t, err)
	require.Len(t, auditEvents, 1)
	ev := auditEvents[0]
	require.Equal(t, domain.EventActorOperator, ev.ActorType)
	require.True(t, ev.Ts.Equal(fixedNow))
	require.NotContains(t, ev.PayloadJSON, fakeSecret)
	require.NotContains(t, ev.PayloadJSON, "first")
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
	require.Equal(t, "rtd.jsonl.1", payload["file"])
	require.Equal(t, float64(len(raw)), payload["size_bytes"])
	require.NoError(t, st.VerifyEventChain(context.Background()))
}

func TestSystemLogsExportErrors(t *testing.T) {
	logDir := t.TempDir()
	writeTestLogFile(t, filepath.Join(logDir, "rtd.jsonl"), `{"level":"INFO","msg":"ok"}`+"\n")
	writeTestLogFile(t, filepath.Join(logDir, "other.jsonl"), "no")
	ts, st, token := newSystemLogsEnv(t, logDir, func() time.Time {
		return time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	})

	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system/export", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "bad_request", errorCode(t, data))

	for _, name := range []string{
		"../rtd.jsonl",
		"..%2F..%2Fetc%2Fpasswd",
		"/etc/passwd",
		"rtd.jsonl%00x",
		"other.jsonl",
		"rtd.jsonl.0",
		"rtd.jsonl.1.2",
	} {
		resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system/export?file="+name, token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, name+": "+string(data))
		require.Equal(t, "bad_request", errorCode(t, data), name)
	}

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system/export?file=rtd.jsonl.9", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))

	outside := filepath.Join(t.TempDir(), "outside.log")
	writeTestLogFile(t, outside, "outside")
	require.NoError(t, os.Symlink(outside, filepath.Join(logDir, "rtw.jsonl")))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system/export?file=rtw.jsonl", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "bad_request", errorCode(t, data))

	// Size cap: sparse file just over 16 MiB is rejected with 413.
	bigPath := filepath.Join(logDir, "rtd.jsonl.1")
	f, err := os.Create(bigPath)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(maxSystemLogExportBytes+1))
	require.NoError(t, f.Close())
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system/export?file=rtd.jsonl.1", token, nil)
	require.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode, string(data))
	require.Equal(t, "too_large", errorCode(t, data))

	// No export audit events for failed attempts.
	auditEvents, err := st.ListEventsFiltered(context.Background(), store.EventFilter{Kind: "system_logs_exported"})
	require.NoError(t, err)
	require.Empty(t, auditEvents)

	// Unconfigured LogDir returns controlled 503.
	tsEmpty, _, tokenEmpty := newSystemLogsEnv(t, "", nil)
	resp, data = doJSON(t, http.MethodGet, tsEmpty.URL+"/api/v1/logs/system/export?file=rtd.jsonl", tokenEmpty, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	require.Equal(t, "unavailable", errorCode(t, data))
}

func TestSystemLogsRotatedWriterIntegration(t *testing.T) {
	logDir := t.TempDir()
	logger, writer, err := logging.NewFileLoggerTo("info", io.Discard, logDir, "rtd.jsonl", 120, 3)
	require.NoError(t, err)
	for i := 0; i < 8; i++ {
		logger.Info("event", "i", i, "note", strings.Repeat("x", 20))
	}
	require.NoError(t, writer.Close())

	ts, _, token := newSystemLogsEnv(t, logDir, nil)
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	body := decodeSystemLogs(t, data)
	require.Contains(t, body.Files, "rtd.jsonl")
	require.Contains(t, body.Files, "rtd.jsonl.1")
	require.Equal(t, "rtd.jsonl", body.File)
	require.NotEmpty(t, body.Entries)
	for _, entry := range body.Entries {
		require.Equal(t, "event", entry["msg"])
		require.Equal(t, "INFO", entry["level"])
	}

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/logs/system/export?file=rtd.jsonl.1", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	require.NotEmpty(t, lines)
	for _, line := range lines {
		var obj map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &obj))
		require.Equal(t, "event", obj["msg"])
	}
}

func TestSystemLogsQueryEscapingHelper(t *testing.T) {
	// Sanity check that encoded traversal attempts decode into the strings the
	// handler rejects (guards the test table above against URL parsing drift).
	u, err := url.Parse("http://example.test/api/v1/logs/system?file=" + url.QueryEscape("../rtd.jsonl"))
	require.NoError(t, err)
	require.Equal(t, "../rtd.jsonl", u.Query().Get("file"))
}
