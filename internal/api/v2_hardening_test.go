package api

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/store"
	"rtresearch/internal/vault"
)

func artifactRowCount(t *testing.T, st *store.Store) int {
	t.Helper()
	var n int
	require.NoError(t, st.DB().QueryRowContext(context.Background(), `SELECT COUNT(*) FROM artifacts`).Scan(&n))
	return n
}

func artifactFileCount(t *testing.T, dir string) int {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return 0
	}
	require.NoError(t, err)
	return len(entries)
}

func seedTestRun(t *testing.T, env *v2TestEnv, engagementID, goal string) domain.Run {
	t.Helper()
	run := domain.Run{
		ID: uuid.NewString(), EngagementID: engagementID, Goal: goal,
		Origin: domain.OriginAPI, Status: domain.RunQueued, ModelRoutingJSON: "{}",
		CreatedAt: *env.now,
	}
	require.NoError(t, env.st.CreateRun(env.ctx, run))
	return run
}

func seedTestNode(t *testing.T, env *v2TestEnv, runID string) domain.Node {
	t.Helper()
	node := domain.Node{
		ID: uuid.NewString(), RunID: runID, Type: domain.NodeAgent,
		Status: domain.NodePending, Title: "test-node", InputJSON: "{}", OutputJSON: "{}",
		CreatedAt: *env.now, UpdatedAt: *env.now,
	}
	require.NoError(t, env.st.CreateNode(env.ctx, node))
	return node
}

func seedTestAsset(t *testing.T, env *v2TestEnv, engagementID, name string) domain.Asset {
	t.Helper()
	asset := domain.Asset{
		ID: uuid.NewString(), EngagementID: engagementID, Kind: domain.AssetHost,
		Name: name, PortsServicesJSON: "[]", TechJSON: "[]", AttributesJSON: "{}",
		CreatedAt: *env.now, UpdatedAt: *env.now,
	}
	require.NoError(t, env.st.CreateAsset(env.ctx, asset))
	return asset
}

func seedRunningSession(t *testing.T, env *v2TestEnv, id, engagementID string) domain.Session {
	t.Helper()
	sess := domain.Session{
		ID: id, EngagementID: engagementID,
		Provider: domain.SessionProviderDind, Kind: domain.SessionKindShell,
		Status: domain.SessionStatusCreating, ImageRef: "alpine:3.22",
		MetadataJSON: "{}", CleanupSpecJSON: "{}",
		CreatedAt: *env.now, UpdatedAt: *env.now,
	}
	require.NoError(t, env.st.CreateSession(env.ctx, sess))
	require.NoError(t, env.st.UpdateSessionStatus(env.ctx, id, domain.SessionStatusRunning, "cid-"+id, ""))
	fresh, err := env.st.GetSession(env.ctx, id)
	require.NoError(t, err)
	return *fresh
}

func TestApprovalsAPISessionRotateStepUpAndInlineUpload(t *testing.T) {
	env := newV2TestEnv(t)
	prodEng := seedV2APIEngagement(t, env.st, *env.now, domain.EngagementProfileAPTInternal, domain.EnvironmentProduction)
	seedRunningSession(t, env, "sess-rotate", prodEng)

	// Rotate is high risk and must require step-up approval with no side effect.
	resp, data := env.do(http.MethodPost, "/api/v1/sessions/sess-rotate/actions", map[string]any{"action": "rotate"})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	rotateStep := flatError(t, data)
	require.Equal(t, "step_up_required", rotateStep["error"])
	rotateApprovalID := rotateStep["approval_id"].(string)
	rotateApprovalHash := rotateStep["approval_hash"].(string)
	require.NotEmpty(t, rotateApprovalID)
	require.NotEmpty(t, rotateApprovalHash)
	require.Empty(t, env.fake.sessionCallsSnapshot())
	var acts struct {
		Data []map[string]any `json:"data"`
	}
	resp, data = env.do(http.MethodGet, "/api/v1/sessions/sess-rotate/actions", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &acts))
	require.Empty(t, acts.Data)

	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+rotateApprovalID+"/approve", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/sess-rotate/actions", map[string]any{
		"action": "rotate", "approval_id": rotateApprovalID, "approval_hash": rotateApprovalHash,
	})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	rotateAction := decodeObject(t, data)
	rotateActionID := rotateAction["action_id"].(string)
	require.NotEmpty(t, rotateAction["job_id"])
	calls := env.fake.sessionCallsSnapshot()
	require.Len(t, calls, 1)
	require.Equal(t, "rotate", calls[0].Op.Op)
	require.Equal(t, rotateActionID, calls[0].Op.ActionID)
	resp, data = env.do(http.MethodGet, "/api/v1/sessions/sess-rotate/actions", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &acts))
	require.Len(t, acts.Data, 1)
	require.Equal(t, "pending", acts.Data[0]["status"])

	// Replay is rejected without a new action or job.
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/sess-rotate/actions", map[string]any{
		"action": "rotate", "approval_id": rotateApprovalID, "approval_hash": rotateApprovalHash,
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Len(t, env.fake.sessionCallsSnapshot(), 1)

	// >60KiB inline content: 409 step-up must not stage an artifact row/file.
	bigContent := strings.Repeat("A", 61*1024)
	uploadBody := map[string]any{
		"action": "file_upload", "path": "uploads/big.txt", "content": bigContent,
	}
	require.Equal(t, 0, artifactRowCount(t, env.st))
	require.Equal(t, 0, artifactFileCount(t, env.art.Dir))
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/sess-rotate/actions", uploadBody)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	uploadStep := flatError(t, data)
	require.Equal(t, "step_up_required", uploadStep["error"])
	uploadApprovalID := uploadStep["approval_id"].(string)
	uploadApprovalHash := uploadStep["approval_hash"].(string)
	require.Empty(t, env.fake.sessionCallsSnapshot()[1:])
	require.Len(t, env.fake.sessionCallsSnapshot(), 1)
	require.Equal(t, 0, artifactRowCount(t, env.st), "409 must not create artifact rows")
	require.Equal(t, 0, artifactFileCount(t, env.art.Dir), "409 must not create artifact files")
	resp, data = env.do(http.MethodGet, "/api/v1/sessions/sess-rotate/actions", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &acts))
	require.Len(t, acts.Data, 1)

	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+uploadApprovalID+"/approve", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	// Tampered content with a valid approval fails before staging anything.
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/sess-rotate/actions", map[string]any{
		"action": "file_upload", "path": "uploads/big.txt", "content": bigContent + "X",
		"approval_id": uploadApprovalID, "approval_hash": uploadApprovalHash,
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "approval_hash_mismatch", errorCode(t, data))
	require.Equal(t, 0, artifactRowCount(t, env.st), "hash mismatch must not create artifact rows")
	require.Equal(t, 0, artifactFileCount(t, env.art.Dir), "hash mismatch must not create artifact files")
	require.Len(t, env.fake.sessionCallsSnapshot(), 1)

	// The approved retry stages exactly one artifact after consume and creates
	// the action with the staged artifact ID.
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/sess-rotate/actions", map[string]any{
		"action": "file_upload", "path": "uploads/big.txt", "content": bigContent,
		"approval_id": uploadApprovalID, "approval_hash": uploadApprovalHash,
	})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	uploadAction := decodeObject(t, data)
	uploadActionID := uploadAction["action_id"].(string)
	actionObj := uploadAction["action"].(map[string]any)
	require.Equal(t, uploadApprovalID, actionObj["approval_id"])
	var input map[string]any
	require.NoError(t, json.Unmarshal([]byte(actionObj["input_json"].(string)), &input))
	require.Equal(t, "uploads/big.txt", input["path"])
	artifactID, _ := input["artifact_id"].(string)
	require.NotEmpty(t, artifactID)
	require.Equal(t, 1, artifactRowCount(t, env.st))
	require.Equal(t, 1, artifactFileCount(t, env.art.Dir))
	storedData, _, err := env.art.Read(env.ctx, artifactID, 1<<20)
	require.NoError(t, err)
	require.Equal(t, bigContent, string(storedData))
	calls = env.fake.sessionCallsSnapshot()
	require.Len(t, calls, 2)
	require.Equal(t, "file_upload", calls[1].Op.Op)
	require.Equal(t, uploadActionID, calls[1].Op.ActionID)

	// Policy deny 403 with >60KiB inline content also stages nothing.
	denyEng := seedV2APIEngagement(t, env.st, *env.now, domain.EngagementProfileAPTInternal, domain.EnvironmentLab)
	seedRunningSession(t, env, "sess-deny-upload", denyEng)
	resp, data = env.do(http.MethodPut, "/api/v1/engagements/"+denyEng+"/policy/campaign", map[string]any{
		"campaign_rules": []map[string]any{{
			"id": "deny-session-actions", "action_class": "session_action", "decision": "deny",
		}},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	denyContent := strings.Repeat("D", 61*1024)
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/sess-deny-upload/actions", map[string]any{
		"action": "file_upload", "path": "denied.txt", "content": denyContent,
	})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	require.Equal(t, "policy_denied", errorCode(t, data))
	require.Equal(t, 1, artifactRowCount(t, env.st), "403 must not create artifact rows")
	require.Equal(t, 1, artifactFileCount(t, env.art.Dir), "403 must not create artifact files")
	require.Len(t, env.fake.sessionCallsSnapshot(), 2)
	resp, data = env.do(http.MethodGet, "/api/v1/sessions/sess-deny-upload/actions", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &acts))
	require.Empty(t, acts.Data)

	// Start action on a non-creating session is rejected and never left pending.
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/sess-rotate/actions", map[string]any{"action": "start"})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodGet, "/api/v1/sessions/sess-rotate/actions", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &acts))
	require.Len(t, acts.Data, 2)
	require.Len(t, env.fake.sessionCallsSnapshot(), 2)
}

func TestApprovalsAPISessionCreateRefHashTamper(t *testing.T) {
	env := newV2TestEnv(t)
	prodEng := seedV2APIEngagement(t, env.st, *env.now, domain.EngagementProfileAPTInternal, domain.EnvironmentProduction)
	otherEng := seedV2APIEngagement(t, env.st, *env.now, domain.EngagementProfileAPTInternal, domain.EnvironmentProduction)

	run1 := seedTestRun(t, env, prodEng, "run-one")
	run2 := seedTestRun(t, env, prodEng, "run-two")
	runOther := seedTestRun(t, env, otherEng, "run-other")
	node1 := seedTestNode(t, env, run1.ID)
	node2 := seedTestNode(t, env, run1.ID)
	nodeOther := seedTestNode(t, env, runOther.ID)

	base := func(runID, nodeID string) map[string]any {
		return map[string]any{
			"engagement_id": prodEng,
			"kind":          "shell",
			"image_ref":     "alpine:3.22",
			"provider":      "dind",
			"run_id":        runID,
			"node_id":       nodeID,
			"metadata":      map[string]any{"env": map[string]any{"A": "B"}},
		}
	}
	resp, data := env.do(http.MethodPost, "/api/v1/sessions", base(run1.ID, node1.ID))
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	step := flatError(t, data)
	require.Equal(t, "step_up_required", step["error"])
	approvalID := step["approval_id"].(string)
	approvalHash := step["approval_hash"].(string)
	require.Empty(t, env.fake.sessionCallsSnapshot())

	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+approvalID+"/approve", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	changedRun := base(run2.ID, node1.ID)
	changedRun["approval_id"] = approvalID
	changedRun["approval_hash"] = approvalHash
	resp, data = env.do(http.MethodPost, "/api/v1/sessions", changedRun)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "approval_hash_mismatch", errorCode(t, data))

	changedNode := base(run1.ID, node2.ID)
	changedNode["approval_id"] = approvalID
	changedNode["approval_hash"] = approvalHash
	resp, data = env.do(http.MethodPost, "/api/v1/sessions", changedNode)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "approval_hash_mismatch", errorCode(t, data))
	require.Empty(t, env.fake.sessionCallsSnapshot())

	original := base(run1.ID, node1.ID)
	original["approval_id"] = approvalID
	original["approval_hash"] = approvalHash
	resp, data = env.do(http.MethodPost, "/api/v1/sessions", original)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	created := decodeObject(t, data)
	sessionObj := created["session"].(map[string]any)
	require.Equal(t, run1.ID, sessionObj["run_id"])
	require.Equal(t, node1.ID, sessionObj["node_id"])
	calls := env.fake.sessionCallsSnapshot()
	require.Len(t, calls, 1)
	require.Equal(t, "start", calls[0].Op.Op)

	// Cross-engagement/unknown run and node refs are rejected before approval.
	for _, body := range []map[string]any{
		{"engagement_id": prodEng, "kind": "shell", "image_ref": "alpine:3.22", "provider": "dind", "run_id": runOther.ID},
		{"engagement_id": prodEng, "kind": "shell", "image_ref": "alpine:3.22", "provider": "dind", "node_id": nodeOther.ID},
		{"engagement_id": prodEng, "kind": "shell", "image_ref": "alpine:3.22", "provider": "dind", "run_id": "missing-run"},
		{"engagement_id": prodEng, "kind": "shell", "image_ref": "alpine:3.22", "provider": "dind", "node_id": "missing-node"},
	} {
		resp, data = env.do(http.MethodPost, "/api/v1/sessions", body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
	}
	require.Len(t, env.fake.sessionCallsSnapshot(), 1)
	resp, data = env.do(http.MethodGet, "/api/v1/sessions?engagement_id="+prodEng, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var sessionsList struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &sessionsList))
	require.Len(t, sessionsList.Data, 1)
}

func TestApprovalsAPISharedResolvedSecretRedaction(t *testing.T) {
	env := newV2TestEnv(t)
	engID := seedV2APIEngagement(t, env.st, *env.now, domain.EngagementProfileAPTInternal, domain.EnvironmentLab)
	const known = "KnownResolvedSecret!777"
	cred, err := env.vault.AddCredential(env.ctx, vault.AddCredentialInput{
		EngagementID: engID, Kind: domain.CredentialPassword,
		Principal: "admin", Domain: "LAB", Target: "host",
		Secret: []byte(known),
	})
	require.NoError(t, err)
	resolved, err := env.vault.Resolve(env.ctx, cred.ID, engID)
	require.NoError(t, err)
	require.Equal(t, known, string(resolved))

	resp, data := env.do(http.MethodPost, "/api/v1/approvals", map[string]any{
		"approval_kind": "session_action",
		"engagement_id": engID,
		"description":   "approve action using " + known,
		"proposed_action_json": map[string]any{
			"cmd":    []string{"echo", known},
			"nested": map[string]any{"note": known},
		},
		"plan_node_ids_json": []string{known},
		"blast_radius_json":  map[string]any{"host": known},
		"cleanup_plan_json":  map[string]any{"cmd": "rm -f " + known},
		"risk":               "high",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	require.NotContains(t, string(data), known)
	obj := decodeObject(t, data)
	for _, field := range []string{"description", "proposed_action_json", "plan_node_ids_json", "blast_radius_json", "cleanup_plan_json"} {
		value, ok := obj[field].(string)
		require.True(t, ok, "field %s should be a string", field)
		require.NotContains(t, value, known, "field %s leaked resolved secret", field)
	}
	for _, field := range []string{"proposed_action_json", "plan_node_ids_json", "blast_radius_json", "cleanup_plan_json"} {
		var parsed any
		require.NoError(t, json.Unmarshal([]byte(obj[field].(string)), &parsed), "field %s must remain valid JSON", field)
	}
	stored, err := env.st.GetApproval(env.ctx, obj["approval_id"].(string))
	require.NoError(t, err)
	require.NotContains(t, stored.Description, known)
	require.NotContains(t, stored.ProposedActionJSON, known)
	require.NotContains(t, stored.PlanNodeIDsJSON, known)
	require.NotContains(t, stored.BlastRadiusJSON, known)
	require.NotContains(t, stored.CleanupPlanJSON, known)
}

func TestV2APICrossEngagementRefsValidation(t *testing.T) {
	env := newV2TestEnv(t)
	engA := seedV2APIEngagement(t, env.st, *env.now, domain.EngagementProfileAPTInternal, domain.EnvironmentLab)
	engB := seedV2APIEngagement(t, env.st, *env.now, domain.EngagementProfileAPTInternal, domain.EnvironmentLab)
	runA := seedTestRun(t, env, engA, "run-a")
	runB := seedTestRun(t, env, engB, "run-b")
	assetA := seedTestAsset(t, env, engA, "host-a")
	assetB := seedTestAsset(t, env, engB, "host-b")
	artA, err := env.art.Put(env.ctx, runA.ID, "prov-a", domain.ArtifactUntrusted, "text/plain", []byte("artifact-a"))
	require.NoError(t, err)
	artB, err := env.art.Put(env.ctx, runB.ID, "prov-b", domain.ArtifactUntrusted, "text/plain", []byte("artifact-b"))
	require.NoError(t, err)
	artUnattributed, err := env.art.Put(env.ctx, "", "prov-u", domain.ArtifactUntrusted, "text/plain", []byte("artifact-u"))
	require.NoError(t, err)

	for _, body := range []map[string]any{
		{"engagement_id": engA, "kind": "file", "title": "bad asset", "asset_id": assetB.ID},
		{"engagement_id": engA, "kind": "file", "title": "bad artifact", "artifact_id": artB.ID},
		{"engagement_id": engA, "kind": "file", "title": "unattributed artifact", "artifact_id": artUnattributed.ID},
		{"engagement_id": engA, "kind": "file", "title": "unknown asset", "asset_id": "missing-asset"},
		{"engagement_id": engA, "kind": "file", "title": "unknown artifact", "artifact_id": "missing-artifact"},
	} {
		resp, data := env.do(http.MethodPost, "/api/v1/loot", body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
	}
	resp, data := env.do(http.MethodGet, "/api/v1/loot?engagement_id="+engA, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var lootList struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &lootList))
	require.Empty(t, lootList.Data)

	resp, data = env.do(http.MethodPost, "/api/v1/loot", map[string]any{
		"engagement_id": engA, "kind": "file", "title": "valid refs",
		"asset_id": assetA.ID, "artifact_id": artA.ID,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	loot := decodeObject(t, data)
	require.Equal(t, assetA.ID, loot["asset_id"])
	require.Equal(t, artA.ID, loot["artifact_id"])

	for _, body := range []map[string]any{
		{"engagement_id": engA, "run_id": runB.ID, "title": "cross finding", "severity": "high"},
		{"engagement_id": engA, "run_id": "missing-run", "title": "unknown finding", "severity": "high"},
	} {
		resp, data = env.do(http.MethodPost, "/api/v1/findings", body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
	}
	resp, data = env.do(http.MethodPost, "/api/v1/findings", map[string]any{
		"engagement_id": engA, "run_id": runA.ID, "title": "valid finding", "severity": "high",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	findingID := decodeObject(t, data)["id"].(string)
	for _, body := range []map[string]any{
		{"engagement_id": engA, "run_id": runB.ID, "kind": "log", "title": "cross evidence"},
		{"engagement_id": engA, "run_id": "missing-run", "kind": "log", "title": "unknown evidence"},
	} {
		resp, data = env.do(http.MethodPost, "/api/v1/findings/"+findingID+"/evidence", body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
	}
	resp, data = env.do(http.MethodPost, "/api/v1/findings/"+findingID+"/evidence", map[string]any{
		"kind": "log", "title": "defaulted run evidence", "citation": "run:" + runA.ID,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	evidence := decodeObject(t, data)
	require.Equal(t, findingID, evidence["finding_id"])
	require.Equal(t, runA.ID, evidence["run_id"])
}
