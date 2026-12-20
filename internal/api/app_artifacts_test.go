package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAppArtifactUploadAuthAndOwnership(t *testing.T) {
	env := newV4TestEnv(t)
	engA := env.seedEngagement("app-owner-a")
	engB := env.seedEngagement("app-owner-b")

	// Operator auth is required for both upload and metadata read.
	resp, data := env.uploadAppArtifact("", engA, "mobile_android", "owner authorized", "app.apk", []byte("PK\x03\x04data"), nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))
	require.Equal(t, "unauthorized", errorCode(t, data))
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/app-artifacts/missing", "", nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))

	// Unknown engagement and missing authorization note fail closed.
	resp, data = env.uploadAppArtifact(env.token, "missing-eng", "mobile_android", "owner authorized", "app.apk", []byte("PK\x03\x04data"), nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = env.uploadAppArtifact(env.token, engA, "mobile_android", "", "app.apk", []byte("PK\x03\x04data"), nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "app_artifact_invalid", errorCode(t, data))

	// Safe filename sanitization, hash, status and provenance.
	content := []byte("PK\x03\x04fixture-apk-content")
	resp, data = env.uploadAppArtifact(env.token, engA, "mobile_android", "owner authorized", "../../evil.apk", content, map[string]string{"package_id": "com.example.uploaded"})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	obj := mustJSONBody(t, data)
	appID := obj["id"].(string)
	require.Equal(t, "evil.apk", obj["filename"])
	require.Equal(t, "validated", obj["status"])
	require.Equal(t, "untrusted", obj["trust"])
	require.Equal(t, "mobile_android", obj["target_kind"])
	require.Equal(t, "apk", obj["kind"])
	require.Equal(t, "com.example.uploaded", obj["package_id"])
	sum := sha256.Sum256(content)
	require.Equal(t, hex.EncodeToString(sum[:]), obj["sha256"])
	require.EqualValues(t, len(content), obj["size_bytes"])
	require.NotEmpty(t, obj["artifact_id"])
	prov, ok := obj["provenance"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, obj["sha256"], prov["sha256"])
	require.True(t, env.auditHas("app_artifact_uploaded", appID))

	resp, data = env.do(http.MethodGet, "/api/v1/app-artifacts/"+appID, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	meta := mustJSONBody(t, data)
	require.Equal(t, appID, meta["id"])
	require.Equal(t, "com.example.uploaded", meta["package_id"])
	require.NotContains(t, string(data), string(content))
	resp, _ = env.do(http.MethodGet, "/api/v1/app-artifacts/missing-id", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)

	// Cross-engagement artifact binding is rejected and does not leak ownership.
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+engB+"/app-targets", map[string]any{
		"target_kind": "mobile_android", "name": "cross-engagement-target",
		"platform": "android", "artifact_id": appID, "authorization_note": "authorized",
	})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	require.Equal(t, "scope_denied", errorCode(t, data))
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+engB+"/app-authorizations", map[string]any{
		"artifact_id": appID, "platform": "android", "package_id": "com.example.app",
		"authorization_note": "authorized",
	})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/missing-engagement/app-targets", map[string]any{
		"target_kind": "mobile_android", "name": "unknown-engagement",
		"authorization_note": "authorized",
	})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	targets, err := env.st.ListPlatformTargets(env.ctx, engB)
	require.NoError(t, err)
	require.Empty(t, targets)

	// Strict devtools reject unknown JSON fields.
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+engA+"/app-targets", map[string]any{
		"target_kind": "mobile_android", "name": "strict", "authorization_note": "authorized",
		"unexpected_field": true,
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
}

func TestAppArtifactUploadTooLarge(t *testing.T) {
	env := newV4TestEnv(t)
	eng := env.seedEngagement("upload-limits")
	env.artSvc.MaxBytes = 32

	// File larger than the configured service cap => 413 app_artifact_too_large.
	big := append([]byte("PK\x03\x04"), bytes.Repeat([]byte("A"), 64)...)
	resp, data := env.uploadAppArtifact(env.token, eng, "mobile_android", "owner authorized", "big.apk", big, nil)
	require.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode, string(data))
	require.Equal(t, "app_artifact_too_large", errorCode(t, data))
	require.NotContains(t, string(data), strings.Repeat("A", 16))

	// Unsupported artifact type for the requested target kind => 415.
	resp, data = env.uploadAppArtifact(env.token, eng, "mobile_android", "owner authorized", "notes.txt", []byte("not an apk"), nil)
	require.Equal(t, http.StatusUnsupportedMediaType, resp.StatusCode, string(data))
	require.Equal(t, "app_artifact_unsupported", errorCode(t, data))

	// Unsupported target kind => 415 canonical app_artifact_unsupported.
	resp, data = env.uploadAppArtifact(env.token, eng, "toaster", "owner authorized", "app.apk", []byte("PK\x03\x04data"), nil)
	require.Equal(t, http.StatusUnsupportedMediaType, resp.StatusCode, string(data))
	require.Equal(t, "app_artifact_unsupported", errorCode(t, data))

	// Non-multipart requests are rejected without parsing bytes.
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/app-artifacts", env.token, map[string]any{"engagement_id": eng})
	require.Equal(t, http.StatusUnsupportedMediaType, resp.StatusCode, string(data))
	require.Equal(t, "app_artifact_unsupported", errorCode(t, data))

	// Unexpected multipart fields are rejected.
	resp, data = env.uploadAppArtifact(env.token, eng, "mobile_android", "owner authorized", "ok.apk", []byte("PK\x03\x04ok"), map[string]string{"unexpected": "x"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
}
