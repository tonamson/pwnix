package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

// seedTwoHosts creates two host assets so the impact graph has two mergeable
// host nodes, and returns the engagement id.
func (e *mapTestEnv) seedTwoHosts(engID string) {
	e.t.Helper()
	e.seedEngagement(engID)
	for _, a := range []struct{ id, name, host string }{
		{"asset-m1", "host-m1", "m1.example.com"},
		{"asset-m2", "host-m2", "m2.example.com"},
	} {
		require.NoError(e.t, e.st.CreateAsset(e.ctx, domain.Asset{
			ID: a.id, EngagementID: engID, Kind: domain.AssetHost, Name: a.name, Hostname: a.host,
			Status: domain.AssetStatusObserved, CreatedAt: e.now, UpdatedAt: e.now,
		}))
	}
}

func (e *mapTestEnv) post(path string, body any, token string) (*http.Response, []byte) {
	e.t.Helper()
	return doJSON(e.t, http.MethodPost, e.ts.URL+path, token, body)
}

func (e *mapTestEnv) del(path, token string) (*http.Response, []byte) {
	e.t.Helper()
	return doJSON(e.t, http.MethodDelete, e.ts.URL+path, token, nil)
}

func TestMapOverrideEndpoints(t *testing.T) {
	env := newMapTestEnv(t, true)
	engID := "eng-override"
	env.seedTwoHosts(engID)
	base := "/api/v1/engagements/" + engID + "/map"

	// Baseline map: two host nodes present.
	_, out := env.getMap(engID)
	n1, ok := findMapNodeByLabel(out.Data.Nodes, "host-m1")
	require.True(t, ok)
	n2, ok := findMapNodeByLabel(out.Data.Nodes, "host-m2")
	require.True(t, ok)
	baseNodeCount := len(out.Data.Nodes)
	require.GreaterOrEqual(t, baseNodeCount, 2)

	// --- AUTHZ: all three routes reject missing/wrong auth (401/403). ---
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{http.MethodPost, base + "/merge", mapMergeRequest{NodeA: n1.ID, NodeB: n2.ID}},
		{http.MethodPost, base + "/split", mapSplitRequest{NodeID: n1.ID}},
		{http.MethodDelete, base + "/override/whatever", nil},
	} {
		resp, _ := doJSON(t, tc.method, env.ts.URL+tc.path, "", tc.body)
		require.Contains(t, []int{http.StatusUnauthorized, http.StatusForbidden}, resp.StatusCode, "%s %s", tc.method, tc.path)
	}

	evBefore := env.countMapOverrideEvents()

	// --- POST merge persists + subsequent map reflects the regrouping. ---
	resp, body := env.post(base+"/merge", mapMergeRequest{NodeA: n1.ID, NodeB: n2.ID}, env.token)
	require.Equal(t, http.StatusCreated, resp.StatusCode, "body: %s", string(body))
	var merge mapOverrideResponse
	require.NoError(t, json.Unmarshal(body, &merge))
	require.NotEmpty(t, merge.ID)
	require.Equal(t, domain.NodeIdentityOverrideMerge, merge.Kind)

	_, out = env.getMap(engID)
	require.Equal(t, baseNodeCount-1, len(out.Data.Nodes), "merge collapses the two host nodes into one")
	// The map response exposes the active override so the UI can list + undo it.
	var listed *mapOverrideItem
	for i := range out.Data.Overrides {
		if out.Data.Overrides[i].ID == merge.ID {
			listed = &out.Data.Overrides[i]
		}
	}
	require.NotNil(t, listed, "created merge override present in map response overrides")
	require.Equal(t, domain.NodeIdentityOverrideMerge, listed.Kind)
	require.Equal(t, n1.ID, listed.NodeA)
	require.Equal(t, n2.ID, listed.NodeB)

	// --- POST split persists. ---
	resp, body = env.post(base+"/split", mapSplitRequest{NodeID: n1.ID}, env.token)
	require.Equal(t, http.StatusCreated, resp.StatusCode, "body: %s", string(body))
	var split mapOverrideResponse
	require.NoError(t, json.Unmarshal(body, &split))
	require.Equal(t, domain.NodeIdentityOverrideSplit, split.Kind)
	require.Empty(t, split.NodeB)

	// --- Bad / absent node id -> 400 (and nothing persisted). ---
	resp, _ = env.post(base+"/merge", mapMergeRequest{NodeA: "node:does-not-exist", NodeB: n2.ID}, env.token)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, _ = env.post(base+"/split", mapSplitRequest{NodeID: "node:does-not-exist"}, env.token)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	// merge requires a different node_b (domain Validate) -> 400.
	resp, _ = env.post(base+"/merge", mapMergeRequest{NodeA: n1.ID, NodeB: n1.ID}, env.token)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)

	// a map_override event is emitted (at least for the two successful creates).
	require.GreaterOrEqual(t, env.countMapOverrideEvents(), evBefore+2)

	// --- DELETE undoes, and enforces engagement ownership. ---
	// An override belonging to another engagement cannot be deleted through this one.
	otherID := "eng-override-other"
	env.seedEngagement(otherID)
	otherOv, err := env.st.CreateNodeIdentityOverride(env.ctx, domain.NodeIdentityOverride{
		ID: "ov-foreign", EngagementID: otherID, Kind: domain.NodeIdentityOverrideSplit, NodeA: "x",
	})
	require.NoError(t, err)
	resp, _ = env.del(base+"/override/"+otherOv.ID, env.token)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, "cross-engagement delete must not succeed")
	// The foreign override is untouched.
	foreign, err := env.st.ListNodeIdentityOverridesByEngagement(env.ctx, otherID)
	require.NoError(t, err)
	require.Len(t, foreign, 1)

	// Unknown id -> 404.
	resp, _ = env.del(base+"/override/nope", env.token)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)

	// Deleting our own merge override undoes the regrouping.
	resp, _ = env.del(base+"/override/"+merge.ID, env.token)
	require.Contains(t, []int{http.StatusOK, http.StatusNoContent}, resp.StatusCode)
	_, out = env.getMap(engID)
	require.Equal(t, baseNodeCount, len(out.Data.Nodes), "undo restores the two host nodes")
}

func TestMapMergeRejectsCrossKind(t *testing.T) {
	env := newMapTestEnv(t, true)
	engID := "eng-crosskind"
	env.seedTwoHosts(engID)
	require.NoError(t, env.st.CreateFinding(env.ctx, domain.Finding{
		ID: "finding-ck", EngagementID: engID, Title: "ck", Severity: domain.SeverityHigh,
		VulnClass: "rce", Status: domain.FindingStatusVerified,
		CWEIDsJSON: "[]", CVEIDsJSON: "[]", AttackTechniqueIDsJSON: "[]",
		AffectedAssetIDsJSON: `["asset-m1"]`, Summary: "s", Impact: "i", Remediation: "r",
		VerificationPolicy:     domain.VerificationPolicyStandard,
		VerificationRecordJSON: "{}", MetadataJSON: "{}",
		CreatedAt: env.now, UpdatedAt: env.now,
	}))
	_, out := env.getMap(engID)
	host, ok := findMapNode(out.Data.Nodes, "host")
	require.True(t, ok)
	finding, ok := findMapNode(out.Data.Nodes, "finding")
	require.True(t, ok)

	// Both orders, so it does not matter which node would survive.
	for _, req := range []mapMergeRequest{{NodeA: host.ID, NodeB: finding.ID}, {NodeA: finding.ID, NodeB: host.ID}} {
		resp, body := env.post("/api/v1/engagements/"+engID+"/map/merge", req, env.token)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "body: %s", string(body))
	}
	_, out = env.getMap(engID)
	require.Empty(t, out.Data.Overrides)
	require.Zero(t, env.countMapOverrideEvents())
}

func (e *mapTestEnv) countMapOverrideEvents() int {
	e.t.Helper()
	events, err := e.st.ListEvents(e.ctx, nil, 0, 10000)
	require.NoError(e.t, err)
	n := 0
	for _, ev := range events {
		if ev.Kind == mapOverrideAudit {
			n++
		}
	}
	return n
}
