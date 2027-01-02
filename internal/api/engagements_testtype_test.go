package api

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestEngagementTestType covers the simple-campaign create fields: a whitebox
// engagement round-trips its source_ref, blackbox is the default, and an
// unknown test_type is rejected.
func TestEngagementTestType(t *testing.T) {
	ts, _, token, _ := newM2Env(t)

	// Whitebox with a handed-over source reference.
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements", token, map[string]any{
		"name":        "White",
		"test_type":   "whitebox",
		"source_ref":  "https://github.com/acme/app",
		"environment": "lab",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	created := decodeObject(t, data)
	require.Equal(t, "whitebox", created["test_type"])
	require.Equal(t, "https://github.com/acme/app", created["source_ref"])

	// Default is blackbox when test_type is omitted.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements", token, map[string]any{"name": "Black", "environment": "lab"})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	created = decodeObject(t, data)
	require.Equal(t, "blackbox", created["test_type"])
	require.Equal(t, "", created["source_ref"])

	// Unknown test_type is rejected.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements", token, map[string]any{
		"name":      "Bad",
		"test_type": "greybox",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
}
