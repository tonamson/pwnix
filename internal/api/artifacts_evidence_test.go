package api

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"pwnix/internal/domain"
)

func TestArtifactAccessAudit(t *testing.T) {
	ts, st, token, art := newM2Env(t)
	rec, err := art.Put(context.Background(), "", "poc:sqli:proof", domain.ArtifactUntrusted, "text/plain", []byte("RT-TARGET-FLAG-FIXTURE"))
	require.NoError(t, err)

	// 401 without bearer token.
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/artifacts/"+rec.ID+"/access", "", map[string]any{"action": "copy", "surface": "evidence"})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))

	// 400 invalid bodies/actions/surfaces.
	for _, body := range []any{
		map[string]any{"action": "bogus", "surface": "evidence"},
		map[string]any{"action": "copy", "surface": "bogus"},
		map[string]any{"action": "copy"},
		map[string]any{"action": "copy", "surface": "evidence", "extra": true},
		map[string]any{"action": "reveal", "surface": "evidence"},
	} {
		resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/artifacts/"+rec.ID+"/access", token, body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	}
	// 404 missing artifact.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/artifacts/missing/access", token, map[string]any{"action": "copy", "surface": "evidence"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	// Copy audit succeeds with 204, returns no value, appends one event with ids/hash/surface and no value.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/artifacts/"+rec.ID+"/access", token, map[string]any{"action": "copy", "surface": "evidence"})
	require.Equal(t, http.StatusNoContent, resp.StatusCode, string(data))
	require.Empty(t, data)
	events, err := st.ListEvents(context.Background(), nil, 0, 100)
	require.NoError(t, err)
	count := 0
	for _, ev := range events {
		if ev.Kind != "artifact_accessed" {
			continue
		}
		count++
		require.Contains(t, ev.PayloadJSON, `"artifact_id":"`+rec.ID+`"`)
		require.Contains(t, ev.PayloadJSON, `"sha256":"`+rec.SHA256+`"`)
		require.Contains(t, ev.PayloadJSON, `"action":"copy"`)
		require.Contains(t, ev.PayloadJSON, `"surface":"evidence"`)
		require.Contains(t, ev.PayloadJSON, `"secret_class":"target_evidence"`)
		require.NotContains(t, ev.PayloadJSON, "RT-TARGET-FLAG-FIXTURE")
	}
	require.Equal(t, 1, count)

	// GET content purpose=reveal audits before serving bytes.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/artifacts/"+rec.ID+"/content?purpose=reveal", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "RT-TARGET-FLAG-FIXTURE", string(data))
	// GET content purpose=download audits the download action.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/artifacts/"+rec.ID+"/content?purpose=download", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "RT-TARGET-FLAG-FIXTURE", string(data))
	// Invalid purpose -> 400 and no bytes.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/artifacts/"+rec.ID+"/content?purpose=exfil", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "RT-TARGET-FLAG-FIXTURE")

	events, err = st.ListEvents(context.Background(), nil, 0, 200)
	require.NoError(t, err)
	actions := map[string]bool{}
	for _, ev := range events {
		if ev.Kind == "artifact_accessed" {
			require.NotContains(t, ev.PayloadJSON, "RT-TARGET-FLAG-FIXTURE")
			for _, action := range []string{`"action":"copy"`, `"action":"reveal"`, `"action":"download"`} {
				if len(ev.PayloadJSON) > 0 && containsSubstring(ev.PayloadJSON, action) {
					actions[action] = true
				}
			}
		}
	}
	require.True(t, actions[`"action":"copy"`])
	require.True(t, actions[`"action":"reveal"`])
	require.True(t, actions[`"action":"download"`])
	// Hash chain remains valid after artifact access events.
	require.NoError(t, st.VerifyEventChain(context.Background()))
}

func TestArtifactContentOperatorDenied(t *testing.T) {
	ts, st, token, art := newM2Env(t)
	ctx := context.Background()
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{ID: "eng-access", Name: "Evidence test", Client: "lab", ContractRef: "lab", AuthorizedBy: "operator", ValidFrom: fixedTestNow().Add(-time.Hour), ValidTo: fixedTestNow().Add(time.Hour), Status: domain.EngagementActive, CreatedAt: fixedTestNow(), UpdatedAt: fixedTestNow()}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{ID: "run-access", EngagementID: "eng-access", Goal: "evidence", Origin: domain.OriginAPI, Status: domain.RunCompleted, CreatedAt: fixedTestNow()}))

	target, err := art.Put(ctx, "run-access", "poc:sqli:proof", domain.ArtifactUntrusted, "text/plain", []byte("RT-TARGET-PRIVATE-KEY-FIXTURE"))
	require.NoError(t, err)
	// Metadata exposes additive class/engagement fields; target proof readable.
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/artifacts/"+target.ID, token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	meta := decodeObject(t, data)
	require.Equal(t, "target_evidence", meta["secret_class"])
	require.Equal(t, "eng-access", meta["engagement_id"])
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/artifacts/"+target.ID+"/content?purpose=reveal", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "RT-TARGET-PRIVATE-KEY-FIXTURE", string(data))

	// Explicit operator and lab-seed artifacts are denied on content and copy,
	// and do not leak their value in any response.
	operator, err := art.Put(ctx, "", "provider:openai", domain.ArtifactUntrusted, "text/plain", []byte("RT-OPERATOR-SECRET-FIXTURE"))
	require.NoError(t, err)
	labSeed, err := art.Put(ctx, "", "lab_seed:admin", domain.ArtifactUntrusted, "text/plain", []byte("RT-LAB-SEED-FIXTURE"))
	require.NoError(t, err)
	for _, tc := range []struct {
		id  string
		cls string
		val string
	}{
		{operator.ID, "operator", "RT-OPERATOR-SECRET-FIXTURE"},
		{labSeed.ID, "lab_seed", "RT-LAB-SEED-FIXTURE"},
	} {
		resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/artifacts/"+tc.id, token, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		require.Equal(t, tc.cls, decodeObject(t, data)["secret_class"])
		require.NotContains(t, string(data), tc.val)
		for _, purpose := range []string{"reveal", "download", ""} {
			path := ts.URL + "/api/v1/artifacts/" + tc.id + "/content"
			if purpose != "" {
				path += "?purpose=" + url.QueryEscape(purpose)
			}
			resp, data = doJSON(t, http.MethodGet, path, token, nil)
			require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
			require.NotContains(t, string(data), tc.val)
		}
		resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/artifacts/"+tc.id+"/access", token, map[string]any{"action": "copy", "surface": "evidence"})
		require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
		require.NotContains(t, string(data), tc.val)
	}

	// Existing run-less target artifacts still serve.
	runless, err := art.Put(ctx, "", "tool:custom", domain.ArtifactUntrusted, "text/plain", []byte("runless-target-proof"))
	require.NoError(t, err)
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/artifacts/"+runless.ID+"/content?purpose=reveal", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "runless-target-proof", string(data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/artifacts/"+runless.ID, token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "", decodeObject(t, data)["engagement_id"])
}

func TestArtifactAccessAuditUnavailable(t *testing.T) {
	ts, st, token, art := newM2Env(t)
	rec, err := art.Put(context.Background(), "", "poc:sqli:proof", domain.ArtifactUntrusted, "text/plain", []byte("proof"))
	require.NoError(t, err)
	require.NoError(t, st.Close())
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/artifacts/"+rec.ID+"/access", token, map[string]any{"action": "copy", "surface": "evidence"})
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "proof")
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/artifacts/"+rec.ID+"/content?purpose=reveal", token, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "proof")
}

func containsSubstring(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func fixedTestNow() time.Time {
	return time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
}
