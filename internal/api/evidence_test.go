package api

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

const v4TestTargetPEM = "-----BEGIN PRIVATE KEY-----\nTARGET_PRIVATE_KEY_SENTINEL_c0ffee_1234\n-----END PRIVATE KEY-----"

func TestEvidenceRawRequiresPermission(t *testing.T) {
	env := newV4TestEnv(t)
	eng := env.seedEngagement("evidence-perm")
	ev := env.seedEvidence(eng, v4TestTargetPEM, domain.EvidenceKindPrivateKey)

	// Scoped operator token without evidence_raw:read is forbidden, with no
	// plaintext leaked in the error envelope.
	resp, data := env.doToken(env.noRawToken, http.MethodGet, "/api/v1/evidence/"+ev.ID+"/raw", nil)
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	require.Equal(t, "target_evidence_unauthorized", errorCode(t, data))
	require.NotContains(t, string(data), "TARGET_PRIVATE_KEY_SENTINEL")
	require.NotContains(t, string(data), "BEGIN PRIVATE KEY")
	require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))

	// Unauthenticated raw access is rejected by middleware.
	resp, data = env.doToken("", http.MethodGet, "/api/v1/evidence/"+ev.ID+"/raw", nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))

	// Unknown evidence ID with an authorized operator is 404.
	resp, data = env.do(http.MethodGet, "/api/v1/evidence/ev_missing/raw", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "target_evidence_missing", errorCode(t, data))
	require.NotContains(t, string(data), "BEGIN PRIVATE KEY")

	// The denied attempt must not add a raw_read access log row.
	logs, err := env.st.ListEvidenceAccessLog(env.ctx, ev.ID)
	require.NoError(t, err)
	for _, row := range logs {
		require.NotEqual(t, domain.EvidenceAccessRawRead, row.Action)
	}

	// Zero-permission scoped tokens are default-deny on metadata reads too.
	resp, data = env.doToken(env.noRawToken, http.MethodGet, "/api/v1/evidence/"+ev.ID, nil)
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "TARGET_PRIVATE_KEY_SENTINEL")

	// Primary operator metadata read remains masked.
	resp, data = env.do(http.MethodGet, "/api/v1/evidence/"+ev.ID, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	obj := mustJSONBody(t, data)
	require.Equal(t, ev.ID, obj["id"])
	require.True(t, obj["raw_available"].(bool))
	require.NotContains(t, string(data), "TARGET_PRIVATE_KEY_SENTINEL")
	require.NotContains(t, string(data), "BEGIN PRIVATE KEY")
}

func TestEvidenceRawAuditAndNoStore(t *testing.T) {
	env := newV4TestEnv(t)
	eng := env.seedEngagement("evidence-raw")
	ev := env.seedEvidence(eng, v4TestTargetPEM, domain.EvidenceKindPrivateKey)

	// Masked metadata and campaign list never expose plaintext.
	resp, data := env.do(http.MethodGet, "/api/v1/evidence/"+ev.ID, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	meta := mustJSONBody(t, data)
	require.Equal(t, "captured", meta["custody"])
	require.Equal(t, "private_key", meta["kind"])
	require.True(t, meta["raw_available"].(bool))
	require.NotEmpty(t, meta["masked_preview"])
	require.NotContains(t, string(data), "TARGET_PRIVATE_KEY_SENTINEL")
	require.NotContains(t, string(data), "BEGIN PRIVATE KEY")

	resp, data = env.do(http.MethodGet, "/api/v1/campaigns/"+eng+"/evidence", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	list := mustJSONBody(t, data)
	rows := list["data"].([]any)
	require.Len(t, rows, 1)
	require.Equal(t, ev.ID, rows[0].(map[string]any)["id"])
	require.NotContains(t, string(data), "TARGET_PRIVATE_KEY_SENTINEL")
	require.NotContains(t, string(data), "BEGIN PRIVATE KEY")

	// Raw authorized read returns original bytes with Cache-Control: no-store.
	resp, body := env.do(http.MethodGet, "/api/v1/evidence/"+ev.ID+"/raw", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
	require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	require.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"))
	require.Contains(t, string(body), "BEGIN PRIVATE KEY")
	require.Equal(t, v4TestTargetPEM, string(body))
	require.True(t, env.auditHas("target_evidence_read", ev.ID))
	for _, evt := range env.auditEvents("target_evidence_read") {
		require.NotContains(t, evt.PayloadJSON, "TARGET_PRIVATE_KEY_SENTINEL")
		require.NotContains(t, evt.PayloadJSON, "BEGIN PRIVATE KEY")
	}
	accessLogs, err := env.st.ListEvidenceAccessLog(env.ctx, ev.ID)
	require.NoError(t, err)
	rawAudits := 0
	for _, row := range accessLogs {
		if row.Action == domain.EvidenceAccessRawRead {
			rawAudits++
			require.Equal(t, "operator", row.Actor)
		}
	}
	require.Equal(t, 1, rawAudits)

	// Client-supplied verifier_id is rejected by strict decode and cannot
	// forge the audit actor or advance custody.
	resp, data = env.do(http.MethodPost, "/api/v1/evidence/"+ev.ID+"/verify", map[string]any{"verifier_id": "forged-verifier"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "TARGET_PRIVATE_KEY_SENTINEL")
	stored, err := env.st.GetTargetEvidence(env.ctx, ev.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CustodyCaptured, stored.Custody)

	// Verifier check validates ciphertext/plaintext and advances custody using
	// the authenticated operator principal actor.
	resp, data = env.do(http.MethodPost, "/api/v1/evidence/"+ev.ID+"/verify", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	verified := mustJSONBody(t, data)
	require.Equal(t, true, verified["verified"])
	require.Equal(t, "verified", verified["custody"])
	require.NotContains(t, string(data), "TARGET_PRIVATE_KEY_SENTINEL")
	require.True(t, env.auditHas("target_evidence_verified", ev.ID))
	stored, err = env.st.GetTargetEvidence(env.ctx, ev.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CustodyVerified, stored.Custody)
	accessLogs, err = env.st.ListEvidenceAccessLog(env.ctx, ev.ID)
	require.NoError(t, err)
	verifyAudits := 0
	for _, row := range accessLogs {
		require.NotEqual(t, "forged-verifier", row.Actor)
		if row.Action == domain.EvidenceAccessVerify {
			verifyAudits++
			require.Equal(t, "operator", row.Actor)
		}
	}
	require.Equal(t, 1, verifyAudits)

	// Idempotent verify response remains verified; rejected decision does not
	// mutate custody.
	resp, data = env.do(http.MethodPost, "/api/v1/evidence/"+ev.ID+"/verify", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, true, mustJSONBody(t, data)["verified"])
	resp, data = env.do(http.MethodPost, "/api/v1/evidence/"+ev.ID+"/verify", map[string]any{"decision": "rejected"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	rejected := mustJSONBody(t, data)
	require.Equal(t, false, rejected["verified"])
	require.Equal(t, "verified", rejected["custody"])
	require.Equal(t, http.StatusNotFound, func() int {
		r, _ := env.do(http.MethodPost, "/api/v1/evidence/ev_missing/verify", nil)
		return r.StatusCode
	}())

	// Raw read body still available after verify and content length matches.
	req, err := http.NewRequest(http.MethodGet, env.ts.URL+"/api/v1/evidence/"+ev.ID+"/raw", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+env.token)
	rawResp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer rawResp.Body.Close()
	rawBody, err := io.ReadAll(rawResp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, rawResp.StatusCode)
	require.Equal(t, v4TestTargetPEM, string(rawBody))
	require.True(t, strings.Contains(string(rawBody), "BEGIN PRIVATE KEY"))
}
