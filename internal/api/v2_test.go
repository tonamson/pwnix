package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/approval"
	"rtresearch/internal/artifacts"
	"rtresearch/internal/domain"
	"rtresearch/internal/playbooks"
	"rtresearch/internal/policy"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
	"rtresearch/internal/vault"
	"rtresearch/internal/verify"
)

type v2TestEnv struct {
	t      *testing.T
	ctx    context.Context
	ts     *httptest.Server
	st     *store.Store
	token  string
	art    *artifacts.Store
	fake   *fakeRunController
	now    *time.Time
	dbPath string
	dir    string
	vault  *vault.Service
	sealer *secrets.Sealer
	nowFn  func() time.Time
}

func newV2TestEnv(t *testing.T) *v2TestEnv {
	t.Helper()
	ctx := context.Background()
	fixed := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	now := &fixed
	nowFn := func() time.Time { return *now }
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "rt.db")
	st, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{9}, 32))
	require.NoError(t, err)
	token := "v2-api-test-token-0123456789abcdef"
	art := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: nowFn}
	redactor := vault.NewRedactor()
	vaultSvc := &vault.Service{Store: st, Sealer: sealer, Redactor: redactor, Now: nowFn}
	fake := &fakeRunController{}
	playbookSvc := playbooks.NewService(st, nowFn)
	_, err = playbookSvc.SyncCatalog(ctx)
	require.NoError(t, err)
	srv := New(Deps{
		Store:     st,
		Sealer:    sealer,
		Auth:      NewAuth(token),
		Artifacts: art,
		Engine:    fake,
		Now:       nowFn,
		Vault:     vaultSvc,
		Verify:    &verify.Service{Store: st, Now: nowFn, MinLabReplays: 1},
		Approvals: &approval.Service{Store: st, Now: nowFn},
		Caps:      &policy.CapTracker{Store: st, Now: nowFn},
		Playbooks: playbookSvc,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &v2TestEnv{
		t: t, ctx: ctx, ts: ts, st: st, token: token, art: art,
		fake: fake, now: now, dbPath: dbPath, dir: dir, vault: vaultSvc,
		sealer: sealer, nowFn: nowFn,
	}
}

func seedV2APIEngagement(t *testing.T, st *store.Store, now time.Time, profile domain.EngagementProfile, env domain.Environment) string {
	t.Helper()
	id := uuid.NewString()
	require.NoError(t, st.CreateEngagement(context.Background(), domain.Engagement{
		ID: id, Name: "v2-api-" + id, Status: domain.EngagementActive,
		Profile: profile, Environment: env,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	return id
}

func (env *v2TestEnv) do(method, path string, body any) (*http.Response, []byte) {
	env.t.Helper()
	return doJSON(env.t, method, env.ts.URL+path, env.token, body)
}

func requireNoPlaintextInDB(t *testing.T, dbPath string, secrets ...string) {
	t.Helper()
	for _, path := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		data, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		require.NoError(t, err)
		for _, secret := range secrets {
			require.NotContains(t, string(data), secret, "plaintext secret found in %s", path)
		}
	}
}

func eventsOfKind(t *testing.T, st *store.Store, kind string) []domain.Event {
	t.Helper()
	evs, err := st.ListEvents(context.Background(), nil, 0, 1000)
	require.NoError(t, err)
	var out []domain.Event
	for _, ev := range evs {
		if ev.Kind == kind {
			out = append(out, ev)
		}
	}
	return out
}

func flatError(t *testing.T, data []byte) map[string]any {
	t.Helper()
	return decodeObject(t, data)
}

func TestV2APIValidationMaskingAuthAndLoot(t *testing.T) {
	env := newV2TestEnv(t)

	// 401 without bearer on every new route.
	authCases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/engagements/eng-1/topology"},
		{http.MethodGet, "/api/v1/engagements/eng-1/assets"},
		{http.MethodPost, "/api/v1/engagements/eng-1/assets"},
		{http.MethodGet, "/api/v1/engagements/eng-1/segments"},
		{http.MethodPost, "/api/v1/engagements/eng-1/segments"},
		{http.MethodGet, "/api/v1/engagements/eng-1/credentials"},
		{http.MethodPost, "/api/v1/engagements/eng-1/credentials"},
		{http.MethodPost, "/api/v1/credentials/cred-1/revoke"},
		{http.MethodGet, "/api/v1/loot?engagement_id=eng-1"},
		{http.MethodPost, "/api/v1/loot"},
		{http.MethodPut, "/api/v1/loot/loot-1"},
		{http.MethodGet, "/api/v1/engagements/eng-1/policy/campaign"},
		{http.MethodPut, "/api/v1/engagements/eng-1/policy/campaign"},
		{http.MethodPost, "/api/v1/approvals"},
		{http.MethodGet, "/api/v1/approvals"},
		{http.MethodGet, "/api/v1/sessions?engagement_id=eng-1"},
		{http.MethodPost, "/api/v1/sessions"},
		{http.MethodPost, "/api/v1/sessions/sess-1/stop"},
		{http.MethodPost, "/api/v1/sessions/sess-1/actions"},
		{http.MethodGet, "/api/v1/sessions/sess-1/actions"},
		{http.MethodGet, "/api/v1/sessions/sess-1/logs"},
		{http.MethodGet, "/api/v1/runs/run-1/findings"},
		{http.MethodPost, "/api/v1/findings"},
		{http.MethodGet, "/api/v1/findings/f-1/evidence"},
		{http.MethodPost, "/api/v1/findings/f-1/evidence"},
	}
	for _, tc := range authCases {
		resp, data := doJSON(t, tc.method, env.ts.URL+tc.path, "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
	}

	// Engagement profile/environment validation and defaults.
	resp, data := env.do(http.MethodPost, "/api/v1/engagements", map[string]any{
		"name": "bad profile", "profile": "bogus",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/engagements", map[string]any{
		"name": "bad env", "environment": "staging",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/engagements", map[string]any{
		"name": "V2 engagement", "profile": "apt_internal", "environment": "lab",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	createdEng := decodeObject(t, data)
	require.Equal(t, "apt_internal", createdEng["profile"])
	require.Equal(t, "lab", createdEng["environment"])
	resp, data = env.do(http.MethodPost, "/api/v1/engagements", map[string]any{"name": "Defaults"})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	defaultEng := decodeObject(t, data)
	require.Equal(t, "web", defaultEng["profile"])
	require.Equal(t, "production", defaultEng["environment"])

	// Topology CRUD + hosts cap + cap_reached event.
	engID := seedV2APIEngagement(t, env.st, *env.now, domain.EngagementProfileAPTInternal, domain.EnvironmentLab)
	resp, data = env.do(http.MethodPut, "/api/v1/engagements/"+engID+"/policy/campaign", map[string]any{
		"caps": map[string]any{"max_hosts": 1, "max_accounts": 1},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	resp, data = env.do(http.MethodPost, "/api/v1/engagements/"+engID+"/segments", map[string]any{
		"name": "internal", "zone": "internal", "cidr": "10.10.0.0/24", "profile": "l3",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	seg := decodeObject(t, data)
	segID := seg["id"].(string)
	resp, data = env.do(http.MethodGet, "/api/v1/engagements/"+engID+"/segments", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var segList struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &segList))
	require.Len(t, segList.Data, 1)

	assetBody := map[string]any{
		"kind": "host", "name": "dc01", "ip": "10.10.0.5", "segment_id": segID,
		"attributes_json": map[string]any{"os": "windows"},
	}
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/"+engID+"/assets", assetBody)
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	asset := decodeObject(t, data)
	require.Equal(t, "host", asset["kind"])
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/"+engID+"/assets", assetBody)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	capBody := flatError(t, data)
	require.Equal(t, "cap_reached", capBody["error"])
	require.Equal(t, "hosts", capBody["metric"])
	require.Equal(t, float64(1), capBody["limit"])
	hostEvents := eventsOfKind(t, env.st, "cap_reached")
	require.NotEmpty(t, hostEvents)
	require.Contains(t, hostEvents[len(hostEvents)-1].PayloadJSON, `"metric":"hosts"`)
	require.Contains(t, hostEvents[len(hostEvents)-1].PayloadJSON, `"run_id":""`)
	// Non-host asset kind is not host-capped.
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/"+engID+"/assets", map[string]any{
		"kind": "domain", "name": "corp.example", "segment_id": segID,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/"+engID+"/assets", map[string]any{
		"kind": "host", "name": "bad-seg", "segment_id": "missing-seg",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodGet, "/api/v1/engagements/"+engID+"/topology", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	topo := decodeObject(t, data)
	require.Len(t, topo["segments"].([]any), 1)
	require.Len(t, topo["assets"].([]any), 2)
	require.Contains(t, topo, "services_by_asset")

	// Credentials: masked create/list/revoke, no plaintext in DB/response/events, accounts cap.
	const credSecret = "CredPlaintext!123"
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/"+engID+"/credentials", map[string]any{
		"kind": "password", "principal": "Administrator", "domain": "LAB", "target": "dc01",
		"secret": credSecret, "metadata_json": map[string]any{"note": credSecret}, "confidence": 0.9,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	require.NotContains(t, string(data), credSecret)
	cred := decodeObject(t, data)
	credID := cred["id"].(string)
	require.Equal(t, "****", cred["secret_masked"])
	require.Equal(t, true, cred["has_secret"])
	require.NotContains(t, cred["metadata_json"], credSecret)
	resp, data = env.do(http.MethodGet, "/api/v1/engagements/"+engID+"/credentials", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), credSecret)
	var credList struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &credList))
	require.Len(t, credList.Data, 1)
	require.Equal(t, "****", credList.Data[0]["secret_masked"])
	require.Equal(t, true, credList.Data[0]["has_secret"])
	requireNoPlaintextInDB(t, env.dbPath, credSecret)
	for _, ev := range eventsOfKind(t, env.st, "credential_added") {
		require.NotContains(t, ev.PayloadJSON, credSecret)
	}
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/"+engID+"/credentials", map[string]any{
		"kind": "password", "principal": "second", "secret": "AnotherSecret!123",
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "cap_reached", flatError(t, data)["error"])
	require.Equal(t, "accounts", flatError(t, data)["metric"])
	resp, data = env.do(http.MethodPost, "/api/v1/credentials/"+credID+"/revoke", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "revoked", decodeObject(t, data)["status"])
	storedCred, err := env.st.GetCredential(env.ctx, credID)
	require.NoError(t, err)
	require.Equal(t, domain.CredentialStatusRevoked, storedCred.Status)
	// Never echo plaintext from revoke/events.
	require.NotContains(t, string(data), credSecret)
	for _, ev := range eventsOfKind(t, env.st, "credential_revoked") {
		require.NotContains(t, ev.PayloadJSON, credSecret)
	}

	// Loot: masked create/list/update, no plaintext in DB/response/events, cross-engagement 404.
	const lootSecret = "LootPlaintext!456"
	resp, data = env.do(http.MethodPost, "/api/v1/loot", map[string]any{
		"engagement_id": engID, "kind": "file", "title": "SAM dump " + lootSecret,
		"metadata_json": map[string]any{"path": "/tmp/SAM", "dump": lootSecret},
		"secret":        lootSecret, "secret_kind": "ntlm_hash",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	require.NotContains(t, string(data), lootSecret)
	loot := decodeObject(t, data)
	lootID := loot["id"].(string)
	require.Equal(t, "****", loot["secret_masked"])
	require.Equal(t, true, loot["has_secret"])
	require.NotContains(t, loot["title"], lootSecret)
	require.NotContains(t, loot["metadata_json"], lootSecret)
	_, hasSecretField := loot["secret"]
	require.False(t, hasSecretField, "loot response must omit raw secret")
	resp, data = env.do(http.MethodGet, "/api/v1/loot?engagement_id="+engID, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), lootSecret)
	var lootList struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &lootList))
	require.Len(t, lootList.Data, 1)
	require.Equal(t, "****", lootList.Data[0]["secret_masked"])
	require.Equal(t, true, lootList.Data[0]["has_secret"])
	requireNoPlaintextInDB(t, env.dbPath, lootSecret)
	for _, ev := range eventsOfKind(t, env.st, lootAuditAdded) {
		require.NotContains(t, ev.PayloadJSON, lootSecret)
	}
	const lootSecret2 = "LootRotated!789"
	resp, data = env.do(http.MethodPut, "/api/v1/loot/"+lootID, map[string]any{
		"title": "updated title", "metadata_json": map[string]any{"note": lootSecret2},
		"secret": lootSecret2, "secret_kind": "ntlm_hash",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), lootSecret2)
	require.NotContains(t, string(data), lootSecret)
	require.Equal(t, "****", decodeObject(t, data)["secret_masked"])
	requireNoPlaintextInDB(t, env.dbPath, lootSecret, lootSecret2)
	for _, ev := range eventsOfKind(t, env.st, lootAuditUpdated) {
		require.NotContains(t, ev.PayloadJSON, lootSecret2)
	}
	otherEng := seedV2APIEngagement(t, env.st, *env.now, domain.EngagementProfileWeb, domain.EnvironmentProduction)
	resp, data = env.do(http.MethodPut, "/api/v1/loot/"+lootID+"?engagement_id="+otherEng, map[string]any{"title": "hijack"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPut, "/api/v1/loot/"+lootID, map[string]any{"engagement_id": otherEng, "title": "hijack"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	stillLoot, err := env.st.GetLootItem(env.ctx, lootID)
	require.NoError(t, err)
	require.Equal(t, "updated title", stillLoot.Title)
	// Loot validation: missing engagement, secret without secret_kind.
	resp, _ = env.do(http.MethodPost, "/api/v1/loot", map[string]any{"kind": "file", "title": "x"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, _ = env.do(http.MethodPost, "/api/v1/loot", map[string]any{
		"engagement_id": engID, "kind": "file", "title": "x", "secret": "s",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)

	// Campaign policy validation, persistence, unknown capability 400 and event.
	resp, data = env.do(http.MethodGet, "/api/v1/engagements/"+engID+"/policy/campaign", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPut, "/api/v1/engagements/"+engID+"/policy/campaign", map[string]any{
		"campaign_rules": "not-json",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPut, "/api/v1/engagements/"+engID+"/policy/campaign", map[string]any{
		"allowed_capabilities": []string{"SYS_ADMIN"},
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPut, "/api/v1/engagements/"+engID+"/policy/campaign", map[string]any{
		"step_up_classes": []string{"not_a_class"},
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPut, "/api/v1/engagements/"+engID+"/policy/campaign", map[string]any{
		"caps": map[string]any{"max_hosts": -1},
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	validRules := []map[string]any{{
		"id": "rule-1", "action_class": "session_action", "risk_min": "low", "risk_max": "medium", "decision": "auto_allow",
	}}
	rulesRaw, _ := json.Marshal(validRules)
	resp, data = env.do(http.MethodPut, "/api/v1/engagements/"+engID+"/policy/campaign", map[string]any{
		"campaign_rules":       json.RawMessage(rulesRaw),
		"caps":                 map[string]any{"max_hosts": 1, "max_accounts": 1, "max_sessions": 5, "max_vms": 2},
		"step_up_classes":      []string{"c2_listener", "destructive"},
		"allowed_capabilities": []string{"NET_RAW", "NET_ADMIN"},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	updated := decodeObject(t, data)
	require.Equal(t, float64(1), updated["caps"].(map[string]any)["max_hosts"])
	require.ElementsMatch(t, []any{"NET_RAW", "NET_ADMIN"}, updated["allowed_capabilities"].([]any))
	require.NotEmpty(t, eventsOfKind(t, env.st, "policy_rule_changed"))
	resp, data = env.do(http.MethodGet, "/api/v1/engagements/"+engID+"/policy/campaign", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	gotPolicy := decodeObject(t, data)
	require.Len(t, gotPolicy["campaign_rules"].([]any), 1)
	// Unknown engagement is 404.
	resp, _ = env.do(http.MethodGet, "/api/v1/engagements/missing/policy/campaign", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)

	// Findings create/list/evidence with verification_policy.
	run := domain.Run{
		ID: uuid.NewString(), EngagementID: engID, Goal: "findings test",
		Origin: domain.OriginAPI, Status: domain.RunQueued, ModelRoutingJSON: "{}",
		CreatedAt: *env.now,
	}
	require.NoError(t, env.st.CreateRun(env.ctx, run))
	resp, data = env.do(http.MethodPost, "/api/v1/findings", map[string]any{
		"engagement_id": engID, "run_id": run.ID, "node_id": "node-1",
		"title": "Exposed admin interface", "severity": "high", "vuln_class": "misconfig",
		"summary": "admin exposed", "impact": "high", "remediation": "restrict",
		"confidence": 0.85, "verification_policy": "research_repro",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	finding := decodeObject(t, data)
	findingID := finding["id"].(string)
	require.Equal(t, "research_repro", finding["verification_policy"])
	require.Equal(t, "candidate", finding["status"])
	resp, data = env.do(http.MethodGet, "/api/v1/runs/"+run.ID+"/findings", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var findingList struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &findingList))
	require.Len(t, findingList.Data, 1)
	require.Equal(t, "research_repro", findingList.Data[0]["verification_policy"])
	resp, data = env.do(http.MethodPost, "/api/v1/findings/"+findingID+"/evidence", map[string]any{
		"kind": "log", "title": "response log", "citation": "run:" + run.ID,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	require.Equal(t, findingID, decodeObject(t, data)["finding_id"])
	resp, data = env.do(http.MethodGet, "/api/v1/findings/"+findingID+"/evidence", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var evidenceList struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &evidenceList))
	require.Len(t, evidenceList.Data, 1)
	resp, _ = env.do(http.MethodPost, "/api/v1/findings", map[string]any{
		"engagement_id": engID, "title": "bad", "severity": "bogus",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, _ = env.do(http.MethodPost, "/api/v1/findings/"+findingID+"/evidence", map[string]any{"kind": "bogus"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, _ = env.do(http.MethodGet, "/api/v1/findings/missing/evidence", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	resp, _ = env.do(http.MethodGet, "/api/v1/runs/missing/findings", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	require.NoError(t, env.st.VerifyEventChain(env.ctx))
}

func TestV2APICloudResourceCapAndMissingServices(t *testing.T) {
	env := newV2TestEnv(t)
	engID := seedV2APIEngagement(t, env.st, *env.now, domain.EngagementProfileCloud, domain.EnvironmentLab)
	resp, data := env.do(http.MethodPut, "/api/v1/engagements/"+engID+"/policy/campaign", map[string]any{
		"caps": map[string]any{"max_cloud_resources": 1},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	cloudAsset := map[string]any{"kind": "cloud_resource", "name": "s3-bucket-1"}
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/"+engID+"/assets", cloudAsset)
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	cloudAsset["name"] = "s3-bucket-2"
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/"+engID+"/assets", cloudAsset)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	body := flatError(t, data)
	require.Equal(t, "cap_reached", body["error"])
	require.Equal(t, "cloud_resources", body["metric"])
	var sawCloudCap bool
	for _, ev := range eventsOfKind(t, env.st, "cap_reached") {
		if contains := strings.Contains(ev.PayloadJSON, `"metric":"cloud_resources"`); contains {
			sawCloudCap = true
		}
	}
	require.True(t, sawCloudCap)

	// Missing optional services fail closed with 503 where required.
	minimal := New(Deps{Store: env.st, Sealer: env.sealer, Auth: NewAuth(env.token), Now: env.nowFn})
	ts := httptest.NewServer(minimal.Handler())
	t.Cleanup(ts.Close)
	do := func(method, path string, body any) int {
		resp, _ := doJSON(t, method, ts.URL+path, env.token, body)
		return resp.StatusCode
	}
	require.Equal(t, http.StatusServiceUnavailable, do(http.MethodGet, "/api/v1/engagements/"+engID+"/credentials", nil))
	require.Equal(t, http.StatusServiceUnavailable, do(http.MethodGet, "/api/v1/loot?engagement_id="+engID, nil))
	require.Equal(t, http.StatusServiceUnavailable, do(http.MethodPost, "/api/v1/findings", map[string]any{
		"engagement_id": engID, "title": "x", "severity": "high",
	}))
	require.Equal(t, http.StatusServiceUnavailable, do(http.MethodPost, "/api/v1/approvals", map[string]any{
		"approval_kind": "session_action", "engagement_id": engID,
	}))
	require.Equal(t, http.StatusServiceUnavailable, do(http.MethodPost, "/api/v1/sessions", map[string]any{
		"engagement_id": engID, "kind": "shell", "image_ref": "alpine:3.22",
	}))
	require.Equal(t, http.StatusServiceUnavailable, do(http.MethodPost, "/api/v1/engagements/"+engID+"/assets", map[string]any{
		"kind": "host", "name": "no-caps-host",
	}))
}
