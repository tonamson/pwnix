package cloud

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/store"
)

type fakeProviderState struct {
	mu           sync.Mutex
	resources    map[string]ProviderResource
	deleteCalls  map[string]int
	failDeletes  int
	failList     int
	listResponse []ProviderResource
}

func newFakeProviderServer(t *testing.T, state *fakeProviderState) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/resources", func(w http.ResponseWriter, r *http.Request) {
		state.mu.Lock()
		defer state.mu.Unlock()
		if r.Method != http.MethodGet {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		if state.failList > 0 {
			state.failList--
			http.Error(w, "transient list failure", http.StatusInternalServerError)
			return
		}
		list := make([]ProviderResource, 0, len(state.resources))
		for _, res := range state.resources {
			list = append(list, res)
		}
		if state.listResponse != nil {
			list = state.listResponse
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"resources": list})
	})
	mux.HandleFunc("/resources/", func(w http.ResponseWriter, r *http.Request) {
		state.mu.Lock()
		defer state.mu.Unlock()
		id := strings.TrimPrefix(r.URL.Path, "/resources/")
		switch r.Method {
		case http.MethodDelete:
			if state.failDeletes > 0 {
				state.failDeletes--
				http.Error(w, "transient delete failure", http.StatusInternalServerError)
				return
			}
			state.deleteCalls[id]++
			if _, ok := state.resources[id]; !ok {
				http.NotFound(w, r)
				return
			}
			delete(state.resources, id)
			w.WriteHeader(http.StatusNoContent)
		case http.MethodGet:
			if _, ok := state.resources[id]; !ok {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			http.Error(w, "method", http.StatusMethodNotAllowed)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func setupCleanupFixture(t *testing.T, readOnly bool) (*cloudFixture, *fakeProviderState, *httptest.Server, *CleanupExecutor) {
	t.Helper()
	state := &fakeProviderState{resources: map[string]ProviderResource{}, deleteCalls: map[string]int{}}
	srv := newFakeProviderServer(t, state)
	allow := `{"aws":["` + srv.URL + `"]}`
	f := newCloudFixture(t, readOnly, "", srv.URL, allow)
	exec := &CleanupExecutor{
		Store: f.st, Broker: f.broker, Provider: &HTTPProviderClient{Client: srv.Client()},
		Now: func() time.Time { return testNow },
	}
	return f, state, srv, exec
}

func cleanupActionJSON(f *cloudFixture, actionID, runID string) domain.CleanupAction {
	raw, _ := json.Marshal(map[string]any{
		"provider": "aws", "account": testAccountID, "region": testRegion,
		"credential_ref": f.cred.ID, "cloud_account_id": testAccountID,
	})
	return domain.CleanupAction{
		ID: actionID, EngagementID: testEngagement, RunID: runID,
		Kind: domain.CleanupKindCloudResource, TargetRef: "cloud:aws:" + testAccountID,
		CommandJSON: string(raw), Status: domain.CleanupStatusPending,
		CreatedAt: testNow, UpdatedAt: testNow,
	}
}

func TestCloudCleanupDeletesOnlyTaggedOrTrackedAndAttests(t *testing.T) {
	ctx := context.Background()
	f, state, _, exec := setupCleanupFixture(t, false)
	state.resources["i-tagged"] = ProviderResource{
		ID: "i-tagged", Type: "instance", Name: "web", Region: testRegion,
		Tags: map[string]string{"rt-engagement": testEngagement},
	}
	taggedRow, err := f.st.UpsertCloudResource(ctx, domain.CloudResource{
		ID: "cr-tagged", EngagementID: testEngagement, RunID: "run-c", Provider: "aws",
		Account: testAccountID, Region: testRegion, ResourceID: "i-tagged",
		Kind: "instance", Name: "web", TagsJSON: `{"rt-engagement":"` + testEngagement + `"}`,
		Status: domain.CloudResourceStatusCreated, FirstSeen: testNow, LastSeen: testNow,
		CreatedAt: testNow, UpdatedAt: testNow,
	})
	require.NoError(t, err)
	require.NotNil(t, taggedRow)

	action := cleanupActionJSON(f, "cleanup-1", "run-c")
	artifactID, attJSON, err := exec.Execute(ctx, action)
	require.NoError(t, err)
	require.NotEmpty(t, artifactID)
	var att map[string]any
	require.NoError(t, json.Unmarshal([]byte(attJSON), &att))
	require.Equal(t, "aws", att["provider"])
	require.Equal(t, testAccountID, att["account"])
	require.Equal(t, float64(1), att["checked"])
	require.Equal(t, float64(1), att["deleted"])
	require.Equal(t, float64(0), att["failed"])
	require.Contains(t, att, "verified_at")
	require.NotContains(t, attJSON, testAccessKey)
	require.NotContains(t, attJSON, testSecretKey)
	require.Equal(t, 1, state.deleteCalls["i-tagged"])
	_, stillThere := state.resources["i-tagged"]
	require.False(t, stillThere)
	updated, err := f.st.GetCloudResource(ctx, "cr-tagged")
	require.NoError(t, err)
	require.Equal(t, domain.CloudResourceStatusDeleted, updated.Status)
	_, err = f.st.GetArtifact(ctx, artifactID)
	require.NoError(t, err)
	var uses int
	require.NoError(t, f.st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM secret_uses WHERE credential_id=? AND purpose='cloud_tool:cleanup'`, f.cred.ID).Scan(&uses))
	require.Equal(t, 1, uses)

	// Idempotent second run: nothing left, succeeds with zero counts.
	artifactID2, attJSON2, err := exec.Execute(ctx, action)
	require.NoError(t, err)
	require.NotEmpty(t, artifactID2)
	require.Contains(t, attJSON2, `"checked":0`)
	require.Contains(t, attJSON2, `"deleted":0`)

	// Tracked created untagged resource is eligible; untracked/untagged or
	// other-engagement resources fail closed without deletion.
	state.resources["i-tracked"] = ProviderResource{ID: "i-tracked", Type: "bucket", Region: testRegion}
	_, err = f.st.UpsertCloudResource(ctx, domain.CloudResource{
		ID: "cr-tracked", EngagementID: testEngagement, RunID: "run-c", Provider: "aws",
		Account: testAccountID, Region: testRegion, ResourceID: "i-tracked",
		Kind: "bucket", Status: domain.CloudResourceStatusCreated,
		FirstSeen: testNow, LastSeen: testNow, CreatedAt: testNow, UpdatedAt: testNow,
	})
	require.NoError(t, err)
	state.resources["i-untracked"] = ProviderResource{ID: "i-untracked", Type: "bucket", Region: testRegion}
	_, _, err = exec.Execute(ctx, action)
	require.Error(t, err)
	require.Contains(t, err.Error(), "untagged/untracked")
	require.Zero(t, state.deleteCalls["i-untracked"])
	require.Zero(t, state.deleteCalls["i-tracked"], "pre-validation must fail before deleting other eligible resources")
	delete(state.resources, "i-untracked")
	_, _, err = exec.Execute(ctx, action)
	require.NoError(t, err)
	require.Equal(t, 1, state.deleteCalls["i-tracked"])
	delete(state.resources, "i-tracked")

	// Resource tagged for another engagement fails closed.
	state.resources["i-other"] = ProviderResource{
		ID: "i-other", Type: "instance", Region: testRegion,
		Tags: map[string]string{"rt-engagement": "eng-other"},
	}
	_, _, err = exec.Execute(ctx, action)
	require.Error(t, err)
	require.Contains(t, err.Error(), "other engagement")
	require.Zero(t, state.deleteCalls["i-other"])
}

func TestCloudCleanupRetryEscalationAndReadOnlyScopeDenied(t *testing.T) {
	ctx := context.Background()
	f, state, _, exec := setupCleanupFixture(t, false)
	state.resources["i-retry"] = ProviderResource{
		ID: "i-retry", Type: "instance", Region: testRegion,
		Tags: map[string]string{"rt-engagement": testEngagement},
	}
	action := cleanupActionJSON(f, "cleanup-retry", "run-r")
	state.failDeletes = 1
	orch := &engine.CleanupOrchestrator{
		Store:     f.st,
		Executors: map[domain.CleanupKind]engine.CleanupExecutor{domain.CleanupKindCloudResource: exec},
		Now:       func() time.Time { return testNow },
	}
	require.NoError(t, f.st.CreateCleanupAction(ctx, action))
	run := domain.Run{
		ID: "run-r", EngagementID: testEngagement, Goal: "cleanup retry", Origin: domain.OriginAPI,
		Status: domain.RunQueued, ModelRoutingJSON: "{}", CreatedAt: testNow,
	}
	require.NoError(t, f.st.CreateRun(ctx, run))
	action.RunID = "run-r"
	// Re-seed action with correct run id (overwrite via direct update not
	// needed: createRun id matches action.RunID already).
	report, err := orch.RunForRun(ctx, "run-r")
	require.NoError(t, err)
	require.Contains(t, report.AttestationJSON, `"all_done":true`)
	got, err := f.st.GetCleanupAction(ctx, "cleanup-retry")
	require.NoError(t, err)
	require.Equal(t, domain.CleanupStatusDone, got.Status)
	require.Equal(t, 1, state.deleteCalls["i-retry"])

	// Always-failing provider -> failed action + cleanup_failed escalation event.
	f2, state2, _, exec2 := setupCleanupFixture(t, false)
	state2.resources["i-fail"] = ProviderResource{
		ID: "i-fail", Type: "instance", Region: testRegion,
		Tags: map[string]string{"rt-engagement": testEngagement},
	}
	state2.failDeletes = 10
	action2 := cleanupActionJSON(f2, "cleanup-fail", "run-f")
	require.NoError(t, f2.st.CreateCleanupAction(ctx, action2))
	require.NoError(t, f2.st.CreateRun(ctx, domain.Run{
		ID: "run-f", EngagementID: testEngagement, Goal: "cleanup fail", Origin: domain.OriginAPI,
		Status: domain.RunQueued, ModelRoutingJSON: "{}", CreatedAt: testNow,
	}))
	orch2 := &engine.CleanupOrchestrator{
		Store:     f2.st,
		Executors: map[domain.CleanupKind]engine.CleanupExecutor{domain.CleanupKindCloudResource: exec2},
		Now:       func() time.Time { return testNow },
	}
	_, err = orch2.RunForRun(ctx, "run-f")
	require.ErrorIs(t, err, engine.ErrCleanupFailed)
	failed, err := f2.st.GetCleanupAction(ctx, "cleanup-fail")
	require.NoError(t, err)
	require.Equal(t, domain.CleanupStatusFailed, failed.Status)
	events, err := f2.st.ListEventsFiltered(ctx, store.EventFilter{RunID: "run-f", Kind: "cleanup_failed", Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 1)

	// Read-only scope fails closed before provider calls.
	f3, state3, _, exec3 := setupCleanupFixture(t, true)
	state3.resources["i-ro"] = ProviderResource{ID: "i-ro", Tags: map[string]string{"rt-engagement": testEngagement}}
	_, _, err = exec3.Execute(ctx, cleanupActionJSON(f3, "cleanup-ro", "run-ro"))
	require.Error(t, err)
	require.Zero(t, state3.deleteCalls["i-ro"])
}

func TestCloudCleanupFailsClosedWithoutProviderAndRejectsNonLoopback(t *testing.T) {
	ctx := context.Background()
	f, state, _, exec := setupCleanupFixture(t, false)
	state.resources["i-provider"] = ProviderResource{
		ID: "i-provider", Type: "instance", Region: testRegion,
		Tags: map[string]string{"rt-engagement": testEngagement},
	}
	action := cleanupActionJSON(f, "cleanup-no-provider", "run-np")
	exec.Provider = nil
	_, _, err := exec.Execute(ctx, action)
	require.Error(t, err)
	require.Contains(t, err.Error(), "provider backend is not configured")
	require.Zero(t, state.deleteCalls["i-provider"])
	_, err = exec.ListTaggedOrphan(ctx, action)
	require.Error(t, err)
	require.Contains(t, err.Error(), "provider backend is not configured")

	client := &HTTPProviderClient{}
	q := ProviderQuery{EngagementID: testEngagement, Provider: "aws", Account: testAccountID, Endpoint: "https://s3.amazonaws.com"}
	_, err = client.ListByTag(ctx, q, "rt-engagement", testEngagement)
	require.Error(t, err)
	require.Contains(t, err.Error(), "unsupported for non-loopback")
	require.ErrorContains(t, client.Delete(ctx, q, ProviderResource{ID: "bucket-1"}), "unsupported for non-loopback")
	_, err = client.Exists(ctx, q, ProviderResource{ID: "bucket-1"})
	require.ErrorContains(t, err, "unsupported for non-loopback")
}

func TestCloudCleanupListTaggedOrphanMetadataOnlyNoCredentialUse(t *testing.T) {
	ctx := context.Background()
	for _, readOnly := range []bool{false, true} {
		f, state, _, exec := setupCleanupFixture(t, readOnly)
		state.resources["i-orphan"] = ProviderResource{
			ID: "i-orphan", Type: "bucket", Name: "orphan", Region: testRegion,
			Tags: map[string]string{"rt-engagement": testEngagement},
		}
		action := cleanupActionJSON(f, "cleanup-orphan", "run-orphan")
		rows, err := exec.ListTaggedOrphan(ctx, action)
		require.NoError(t, err, "readOnly=%v", readOnly)
		require.Len(t, rows, 1)
		require.Equal(t, domain.CloudResourceStatusOrphaned, rows[0].Status)
		require.Equal(t, "i-orphan", rows[0].ResourceID)
		var uses int
		require.NoError(t, f.st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM secret_uses WHERE credential_id=?`, f.cred.ID).Scan(&uses))
		require.Zero(t, uses, "ListTaggedOrphan must not decrypt/record secret_uses")
		events, err := f.st.ListEventsFiltered(ctx, store.EventFilter{Kind: "cloud_credential_used", Limit: 10})
		require.NoError(t, err)
		require.Empty(t, events)
	}
}

func TestCloudCleanupMarkDeletedExactMatchNewRowLinkAndRedaction(t *testing.T) {
	ctx := context.Background()
	f, state, _, exec := setupCleanupFixture(t, false)
	// Unrelated tracked resource sharing the same Name must not be touched.
	other, err := f.st.UpsertCloudResource(ctx, domain.CloudResource{
		ID: "cr-other-same-name", EngagementID: testEngagement, RunID: "run-other",
		Provider: "aws", Account: testAccountID, Region: testRegion,
		ResourceID: "i-unrelated", Name: "same-name", Status: domain.CloudResourceStatusCreated,
		TagsJSON:  `{"rt-engagement":"` + testEngagement + `","owner":"keep"}`,
		FirstSeen: testNow, LastSeen: testNow, CreatedAt: testNow, UpdatedAt: testNow,
	})
	require.NoError(t, err)
	state.resources["i-new"] = ProviderResource{
		ID: "i-new", ARN: "arn:aws:ec2:us-east-1:123456789012:instance/i-new",
		Type: "instance", Name: "same-name", Region: testRegion,
		Tags: map[string]string{
			"rt-engagement": testEngagement,
			"note":          "password=hunter2-secret-value",
			"token":         "AKIAIOSFODNN7EXAMPLE",
		},
	}
	action := cleanupActionJSON(f, "cleanup-exact", "run-exact")
	_, attJSON, err := exec.Execute(ctx, action)
	require.NoError(t, err)
	require.Contains(t, attJSON, `"deleted":1`)

	unrelated, err := f.st.GetCloudResource(ctx, other.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CloudResourceStatusCreated, unrelated.Status)
	require.Empty(t, unrelated.CleanupActionID)

	rows, err := f.st.ListCloudResourcesByEngagement(ctx, testEngagement)
	require.NoError(t, err)
	var deleted *domain.CloudResource
	for i := range rows {
		if rows[i].ResourceID == "i-new" {
			deleted = &rows[i]
			break
		}
	}
	require.NotNil(t, deleted)
	require.Equal(t, domain.CloudResourceStatusDeleted, deleted.Status)
	require.Equal(t, action.ID, deleted.CleanupActionID, "new deleted row must link CleanupActionID")
	require.Contains(t, deleted.TagsJSON, "rt-engagement")
	require.NotContains(t, deleted.TagsJSON, "hunter2-secret-value")
	require.NotContains(t, deleted.TagsJSON, "AKIAIOSFODNN7EXAMPLE")
	require.NotContains(t, deleted.TagsJSON, testAccessKey)
	require.NotContains(t, deleted.TagsJSON, testSecretKey)
	// Existing unrelated tag set is untouched (not overwritten by new row).
	require.Contains(t, unrelated.TagsJSON, `"owner":"keep"`)

	// Resource fields with secret-like values are redacted on new deleted rows.
	state.resources["i-secret-name"] = ProviderResource{
		ID: "i-secret-name", Type: "instance",
		Name: "token=AKIAIOSFODNN7EXAMPLE", Region: testRegion,
		Tags: map[string]string{"rt-engagement": testEngagement},
	}
	action2 := cleanupActionJSON(f, "cleanup-secret-name", "run-secret-name")
	_, _, err = exec.Execute(ctx, action2)
	require.NoError(t, err)
	rows, err = f.st.ListCloudResourcesByEngagement(ctx, testEngagement)
	require.NoError(t, err)
	found := false
	for _, row := range rows {
		if row.ResourceID == "i-secret-name" || row.Name != "" {
			if row.ResourceID == "i-secret-name" || row.ARN == "i-secret-name" {
				found = true
				require.NotContains(t, row.Name, "AKIAIOSFODNN7EXAMPLE")
			}
		}
	}
	require.True(t, found)
}
