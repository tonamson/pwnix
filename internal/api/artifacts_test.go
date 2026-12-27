package api

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"pwnix/internal/domain"
)

func TestArtifactRoutesRequireAuth(t *testing.T) {
	ts, _, _, _ := newM2Env(t)
	for _, path := range []string{"/api/v1/artifacts/some-id", "/api/v1/artifacts/some-id/content"} {
		resp, data := doJSON(t, http.MethodGet, ts.URL+path, "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, path+": "+string(data))
		require.Equal(t, "unauthorized", errorCode(t, data))
	}
}

func TestArtifactMetadataAndPlainTextContent(t *testing.T) {
	ts, _, token, art := newM2Env(t)
	raw := []byte(`<html><script>alert("xss")</script></html>`)
	rec, err := art.Put(context.Background(), "run-42", "unit-test", domain.ArtifactUntrusted, "text/html", raw)
	require.NoError(t, err)

	// Metadata JSON.
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/artifacts/"+rec.ID, token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	meta := decodeObject(t, data)
	require.ElementsMatch(t, []string{
		"id", "run_id", "path", "media_type", "size", "sha256",
		"provenance", "trust", "created_at", "secret_class", "engagement_id",
	}, mapKeys(meta))
	require.Equal(t, rec.ID, meta["id"])
	require.Equal(t, "run-42", meta["run_id"])
	require.Equal(t, "text/html", meta["media_type"])
	require.Equal(t, float64(len(raw)), meta["size"])
	require.Equal(t, rec.SHA256, meta["sha256"])
	require.Equal(t, "unit-test", meta["provenance"])
	require.Equal(t, "untrusted", meta["trust"])
	_, err = time.Parse(time.RFC3339, meta["created_at"].(string))
	require.NoError(t, err)
	require.NotContains(t, string(data), "alert(")

	// Missing metadata -> 404.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/artifacts/missing", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))

	// Content is always served as safe plain text with hardening headers.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/artifacts/"+rec.ID+"/content", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "text/plain; charset=utf-8", resp.Header.Get("Content-Type"))
	require.Equal(t, `attachment; filename="artifact-`+rec.ID+`.txt"`, resp.Header.Get("Content-Disposition"))
	require.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"))
	require.Equal(t, "sandbox", resp.Header.Get("Content-Security-Policy"))
	require.Equal(t, raw, data)

	// Missing content -> 404.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/artifacts/missing/content", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))
}

func TestArtifactContentNilStoreAndTruncation(t *testing.T) {
	// Nil artifact store -> 503 on content endpoint.
	ts, _, token := newTestEnv(t, nil)
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/artifacts/some-id/content", token, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	require.Equal(t, "unavailable", errorCode(t, data))

	// Content is capped at 1 MiB.
	ts2, _, token2, art := newM2Env(t)
	big := make([]byte, (1<<20)+128)
	for i := range big {
		big[i] = 'a'
	}
	rec, err := art.Put(context.Background(), "", "cap-test", domain.ArtifactUntrusted, "text/plain", big)
	require.NoError(t, err)
	resp, data = doJSON(t, http.MethodGet, ts2.URL+"/api/v1/artifacts/"+rec.ID+"/content", token2, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Len(t, data, 1<<20)
	require.Equal(t, "text/plain; charset=utf-8", resp.Header.Get("Content-Type"))
	require.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"))
}

func TestArtifactContentSanitizesFilename(t *testing.T) {
	ts, st, token, art := newM2Env(t)
	require.NoError(t, os.MkdirAll(art.Dir, 0o700))
	filePath := filepath.Join(art.Dir, "custom-data")
	require.NoError(t, os.WriteFile(filePath, []byte("hello"), 0o600))
	evilID := `evil" X-Injected: yes`
	require.NoError(t, st.CreateArtifact(context.Background(), domain.Artifact{
		ID:         evilID,
		RunID:      "run-1",
		Path:       filePath,
		MediaType:  "text/html",
		Size:       5,
		SHA256:     "deadbeef",
		Provenance: "test",
		Trust:      domain.ArtifactUntrusted,
		CreatedAt:  time.Now().UTC(),
	}))

	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/artifacts/"+url.PathEscape(evilID)+"/content", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	disposition := resp.Header.Get("Content-Disposition")
	require.Equal(t, `attachment; filename="artifact-evil__X-Injected__yes.txt"`, disposition)
	require.False(t, strings.ContainsAny(disposition, "\r\n"))
	require.Equal(t, []byte("hello"), data)
}
