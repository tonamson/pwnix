package api

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
	"pwnix/internal/store"
)

func storeEventFilterAll() store.EventFilter { return store.EventFilter{Limit: 1000} }

func TestV4RoutesRequireAuth401(t *testing.T) {
	env := newV4TestEnv(t)
	cases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/settings/rea"},
		{http.MethodPut, "/api/v1/settings/rea"},
		{http.MethodPost, "/api/v1/settings/rea/rea-1/probe"},
		{http.MethodGet, "/api/v1/settings/capabilities"},
		{http.MethodPost, "/api/v1/settings/capabilities/rea_provider/probe"},
		{http.MethodGet, "/api/v1/settings/tool-profiles"},
		{http.MethodPost, "/api/v1/settings/tool-profiles/adb_action/verify"},
		{http.MethodPost, "/api/v1/app-artifacts"},
		{http.MethodGet, "/api/v1/app-artifacts/app-1"},
		{http.MethodGet, "/api/v1/campaigns/eng-1/app-targets"},
		{http.MethodPost, "/api/v1/campaigns/eng-1/app-targets"},
		{http.MethodPost, "/api/v1/campaigns/eng-1/devices"},
		{http.MethodPost, "/api/v1/campaigns/eng-1/app-authorizations"},
		{http.MethodGet, "/api/v1/campaigns/eng-1/rea-analyses"},
		{http.MethodPost, "/api/v1/campaigns/eng-1/rea-analyses"},
		{http.MethodGet, "/api/v1/rea-analyses/rea-1"},
		{http.MethodGet, "/api/v1/campaigns/eng-1/labs"},
		{http.MethodPost, "/api/v1/campaigns/eng-1/labs"},
		{http.MethodPost, "/api/v1/campaigns/eng-1/labs/lab-1/start"},
		{http.MethodPost, "/api/v1/campaigns/eng-1/labs/lab-1/stop"},
		{http.MethodPost, "/api/v1/campaigns/eng-1/labs/lab-1/replay"},
		{http.MethodGet, "/api/v1/campaigns/eng-1/mitm-sessions"},
		{http.MethodPost, "/api/v1/campaigns/eng-1/mitm-sessions"},
		{http.MethodPost, "/api/v1/mitm-sessions/mitm-1/stop"},
		{http.MethodGet, "/api/v1/iap/fixtures"},
		{http.MethodGet, "/api/v1/iap/fixtures/fix-1/ledger"},
		{http.MethodPost, "/api/v1/iap/fixtures/fix-1/reset"},
		{http.MethodGet, "/api/v1/campaigns/eng-1/evidence"},
		{http.MethodGet, "/api/v1/evidence/ev-1"},
		{http.MethodGet, "/api/v1/evidence/ev-1/raw"},
		{http.MethodPost, "/api/v1/evidence/ev-1/verify"},
		{http.MethodGet, "/api/v1/campaigns/eng-1/impact-proofs"},
	}
	for _, tc := range cases {
		resp, data := doJSON(t, tc.method, env.ts.URL+tc.path, "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
		require.Equal(t, "unauthorized", errorCode(t, data))
	}
}

func TestV4UnknownIDsAndStrictDecode(t *testing.T) {
	env := newV4TestEnv(t)
	eng := env.seedEngagement("strict-decode")

	// Unknown IDs are 404 across all V4 routes.
	unknown := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/app-artifacts/missing", nil},
		{http.MethodGet, "/api/v1/campaigns/missing/app-targets", nil},
		{http.MethodGet, "/api/v1/campaigns/missing/rea-analyses", nil},
		{http.MethodPost, "/api/v1/campaigns/" + eng + "/rea-analyses", map[string]any{"artifact_id": "missing"}},
		{http.MethodGet, "/api/v1/rea-analyses/missing", nil},
		{http.MethodGet, "/api/v1/campaigns/missing/labs", nil},
		{http.MethodPost, "/api/v1/campaigns/missing/labs", map[string]any{"kind": "mobile"}},
		{http.MethodPost, "/api/v1/campaigns/" + eng + "/labs/missing/start", nil},
		{http.MethodGet, "/api/v1/campaigns/missing/mitm-sessions", nil},
		{http.MethodPost, "/api/v1/mitm-sessions/missing/stop", nil},
		{http.MethodGet, "/api/v1/iap/fixtures/missing/ledger", nil},
		{http.MethodPost, "/api/v1/iap/fixtures/missing/reset", map[string]any{"approval_id": "x"}},
		{http.MethodGet, "/api/v1/evidence/missing", nil},
		{http.MethodGet, "/api/v1/evidence/missing/raw", nil},
		{http.MethodPost, "/api/v1/evidence/missing/verify", nil},
		{http.MethodGet, "/api/v1/campaigns/missing/evidence", nil},
		{http.MethodGet, "/api/v1/campaigns/missing/impact-proofs", nil},
		{http.MethodPost, "/api/v1/settings/rea/missing/probe", nil},
		{http.MethodPost, "/api/v1/settings/tool-profiles/missing/verify", nil},
		{http.MethodPost, "/api/v1/settings/capabilities/unknown_capability/probe", nil},
	}
	for _, tc := range unknown {
		resp, data := env.do(tc.method, tc.path, tc.body)
		require.Equal(t, http.StatusNotFound, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
	}

	// Unknown JSON fields are rejected with 400 on strict JSON endpoints.
	strict := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPut, "/api/v1/settings/rea", map[string]any{"unknown": true}},
		{http.MethodPost, "/api/v1/campaigns/" + eng + "/app-targets", map[string]any{"unknown": true}},
		{http.MethodPost, "/api/v1/campaigns/" + eng + "/devices", map[string]any{"unknown": true}},
		{http.MethodPost, "/api/v1/campaigns/" + eng + "/app-authorizations", map[string]any{"unknown": true}},
		{http.MethodPost, "/api/v1/campaigns/" + eng + "/rea-analyses", map[string]any{"unknown": true}},
		{http.MethodPost, "/api/v1/campaigns/" + eng + "/labs", map[string]any{"unknown": true}},
		{http.MethodPost, "/api/v1/campaigns/" + eng + "/mitm-sessions", map[string]any{"unknown": true}},
	}
	for _, tc := range strict {
		resp, data := env.do(tc.method, tc.path, tc.body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
	}
}

func TestV4RoutesNoSecrets(t *testing.T) {
	env := newV4TestEnv(t)
	eng := env.seedEngagement("no-secrets")

	// Seed resources with the operator sentinel in free-text fields; every V4
	// non-raw response must redact it.
	app := env.seedAppArtifact(eng)
	env.seedProvider("rea-1", "rea", domain.REAProviderVerified, false)
	provider, err := env.st.GetREAProvider(env.ctx, "rea-1")
	require.NoError(t, err)
	provider.LicenseJSON = `{"note":"` + v4TestOperatorSecret + `"}`
	require.NoError(t, env.st.UpsertREAProvider(env.ctx, *provider))
	env.seedCapability(platform.CapREAProvider, platform.CapabilityUnavailable, "reason "+v4TestOperatorSecret)

	// Capture sentinel note via API upload and direct resource rows.
	resp, data := env.uploadAppArtifact(env.token, eng, "mobile_android", "owner "+v4TestOperatorSecret, "app.apk",
		append([]byte("PK\x03\x04"), []byte("no-secrets-apk")...), nil)
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	require.NotContains(t, string(data), v4TestOperatorSecret)
	appID := mustJSONBody(t, data)["id"].(string)

	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/devices", map[string]any{
		"platform": "android", "authorization_note": "device " + v4TestOperatorSecret,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	require.NotContains(t, string(data), v4TestOperatorSecret)
	deviceID := mustJSONBody(t, data)["id"].(string)

	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/app-targets", map[string]any{
		"target_kind": "mobile_android", "name": "target " + v4TestOperatorSecret,
		"platform": "android", "package_id": "com.example.app", "artifact_id": appID,
		"device_id": deviceID, "authorization_note": "target " + v4TestOperatorSecret,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	require.NotContains(t, string(data), v4TestOperatorSecret)

	ev := env.seedEvidence(eng, v4TestTargetPEM, domain.EvidenceKindPrivateKey)
	now := env.now
	analysis := domain.REAAnalysis{
		ID: "rea_seed", EngagementID: eng, ArtifactID: appID, ProviderID: "rea-1",
		TargetKind: domain.AppTargetMobileAndroid, Status: domain.REAAnalysisQueued,
		RequestJSON: `{"note":"` + v4TestOperatorSecret + `"}`, CoverageJSON: `{"note":"` + v4TestOperatorSecret + `"}`,
		EvidenceIDs: []string{}, Limitations: []string{"limit " + v4TestOperatorSecret},
		ErrorDetail: v4TestOperatorSecret, CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, env.st.CreateREAAnalysis(env.ctx, analysis))

	seedIAPAPIFixture(t, env, eng, "fix-1")

	require.NoError(t, env.st.CreateImpactProof(env.ctx, domain.ImpactProof{
		ID: "proof-1", EngagementID: eng, Goal: domain.GoalPaymentOrEntitlementAbuse,
		Kind: "ledger_delta", TargetRef: "target " + v4TestOperatorSecret,
		BeforeJSON: `{"note":"` + v4TestOperatorSecret + `"}`, AfterJSON: `{"note":"ok"}`,
		ProofSHA256: "sha256:" + strings.Repeat("d", 64), EvidenceIDs: []string{ev.ID},
		ExploitActor: "exploit-1", VerifiedBy: "verifier-1", Status: domain.ImpactProofDraft,
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, env.st.CreateMITMSession(env.ctx, domain.MITMSession{
		ID: "mitm_seed", EngagementID: eng, Status: domain.MITMSessionStarting,
		Profile: "lab " + v4TestOperatorSecret, ErrorCode: v4TestOperatorSecret,
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, env.st.UpsertToolProfile(env.ctx, domain.ToolProfile{
		Name: "adb_action", TargetKind: domain.AppTargetMobileAndroid, Kind: "manifest " + v4TestOperatorSecret,
		ImageRef: "pwnix-android-tools:local", Status: domain.ToolProfileDeclared,
		RequirementsJSON: `{"note":"` + v4TestOperatorSecret + `"}`, CapabilitiesJSON: `[]`,
		CreatedAt: now, UpdatedAt: now,
	}))

	// Seed one lab row too.
	lab, err := func() (domain.CampaignLab, error) {
		resp, body := env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/labs", map[string]any{
			"kind": "mobile", "profile": "lab-android-emulator",
		})
		require.Equal(t, http.StatusCreated, resp.StatusCode, string(body))
		id := mustJSONBody(t, body)["lab_id"].(string)
		got, gerr := env.st.GetCampaignLab(env.ctx, id)
		if gerr != nil {
			return domain.CampaignLab{}, gerr
		}
		return *got, nil
	}()
	require.NoError(t, err)
	require.NotEmpty(t, lab.ID)

	paths := []string{
		"/api/v1/settings/rea",
		"/api/v1/settings/capabilities",
		"/api/v1/settings/tool-profiles",
		"/api/v1/app-artifacts/" + appID,
		"/api/v1/campaigns/" + eng + "/app-targets",
		"/api/v1/campaigns/" + eng + "/rea-analyses",
		"/api/v1/campaigns/" + eng + "/labs",
		"/api/v1/campaigns/" + eng + "/mitm-sessions",
		"/api/v1/campaigns/" + eng + "/evidence",
		"/api/v1/campaigns/" + eng + "/impact-proofs",
		"/api/v1/evidence/" + ev.ID,
		"/api/v1/rea-analyses/rea_seed",
		"/api/v1/iap/fixtures?engagement_id=" + eng,
		"/api/v1/iap/fixtures/fix-1/ledger?account_id=acct-1",
	}
	for _, path := range paths {
		resp, body := env.do(http.MethodGet, path, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, path+": "+string(body))
		require.NotContains(t, string(body), v4TestOperatorSecret, "response leaked operator secret: "+path)
	}

	// Audit events carry IDs/codes/counts only, never the operator sentinel.
	events, err := env.st.ListEventsFiltered(env.ctx, storeEventFilterAll())
	require.NoError(t, err)
	require.NotEmpty(t, events)
	for _, evt := range events {
		require.NotContains(t, evt.PayloadJSON, v4TestOperatorSecret, "audit event leaked sentinel: %s", evt.Kind)
	}

	_ = app
}
