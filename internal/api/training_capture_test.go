package api

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestTrainingCaptureSettingsValidationAndDefaultOnCreate(t *testing.T) {
	ts, st, token, _ := newM2Env(t)
	url := ts.URL + "/api/v1/settings/training-capture"

	resp, data := doJSON(t, http.MethodGet, url, token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	got := decodeObject(t, data)
	// Unset settings default to full: capture is always-on.
	require.Equal(t, "full", got["default_trace_capture_mode"])
	require.Equal(t, "full", got["assistant_trace_capture_mode"])

	resp, _ = doJSON(t, http.MethodGet, url, "", nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	for _, body := range []map[string]any{
		{},
		{"default_trace_capture_mode": "everything"},
		{"assistant_trace_capture_mode": ""},
		{"default_trace_capture_mode": "full", "assistant_trace_capture_mode": "bogus"},
	} {
		resp, data = doJSON(t, http.MethodPut, url, token, body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "body %v: %s", body, string(data))
	}
	// Rejected bodies persist nothing.
	mode, err := st.TraceCaptureModeSetting(context.Background(), domain.DefaultTraceCaptureModeSetting)
	require.NoError(t, err)
	require.Equal(t, domain.TraceCaptureFull, mode)

	// Operators can still lower the always-on defaults; only real changes audit.
	resp, data = doJSON(t, http.MethodPut, url, token, map[string]any{"default_trace_capture_mode": "metadata"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	got = decodeObject(t, data)
	require.Equal(t, "metadata", got["default_trace_capture_mode"])
	require.Equal(t, "full", got["assistant_trace_capture_mode"])
	resp, data = doJSON(t, http.MethodPut, url, token, map[string]any{"assistant_trace_capture_mode": "off"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "metadata", decodeObject(t, data)["default_trace_capture_mode"])
	require.Len(t, eventsByKind(allEvents(t, st), "training_capture_settings_updated"), 2)

	// Omitted mode on create takes the global default; explicit wins.
	engID := createTestEngagement(t, ts, token, map[string]any{"name": "Default trace"})
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+engID, token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "metadata", decodeObject(t, data)["trace_capture_mode"])
	require.Len(t, eventsByKind(allEvents(t, st), engagementTraceCaptureAuditChanged), 1)

	engID = createTestEngagement(t, ts, token, map[string]any{"name": "Explicit trace", "trace_capture_mode": "off"})
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+engID, token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "off", decodeObject(t, data)["trace_capture_mode"])
}
