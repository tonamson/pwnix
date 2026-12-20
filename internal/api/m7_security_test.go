package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/cloudbroker"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/labrunner"
	"pwnix/internal/labservice"
	"pwnix/internal/queue"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/toolcatalog"
)

type m7SecEnv struct {
	TS     *httptest.Server
	Store  *store.Store
	Token  string
	Broker *cloudbroker.Broker
	Sealer *secrets.Sealer
	Art    *artifacts.Store
	Dir    string
	Logs   *bytes.Buffer
}

func newM7SecEnv(t *testing.T, commander LabCommander, logs *bytes.Buffer) *m7SecEnv {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x5a}, 32))
	require.NoError(t, err)
	token, err := LoadOrCreateToken(filepath.Join(dir, "auth.token"))
	require.NoError(t, err)
	broker := cloudbroker.NewBroker(st, sealer)
	art := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts")}
	handler := New(Deps{
		Store: st, Sealer: sealer, Auth: NewAuth(token), Artifacts: art,
		CloudBroker: broker, LabCommander: commander,
		Now: func() time.Time { return time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC) },
	}).Handler()
	if logs != nil {
		logger := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
		handler = RequestLoggingMiddleware(logger)(handler)
	}
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)
	return &m7SecEnv{TS: ts, Store: st, Token: token, Broker: broker, Sealer: sealer, Art: art, Dir: dir, Logs: logs}
}

func m7SecCreateAccount(t *testing.T, env *m7SecEnv, engagementID string) string {
	t.Helper()
	resp, data := doJSON(t, http.MethodPost,
		env.TS.URL+"/api/v1/engagements/"+engagementID+"/cloud/accounts", env.Token,
		map[string]any{"provider": "aws", "account_id": "123456789012", "regions": []string{"us-east-1"}})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	return decodeObject(t, data)["id"].(string)
}

func m7SecScanSecrets(t *testing.T, st *store.Store, artDir string, logBytes []byte, secretsList ...string) {
	t.Helper()
	check := func(label, value string) {
		for _, secret := range secretsList {
			if secret == "" {
				continue
			}
			require.NotContains(t, value, secret, "%s leaked a secret", label)
		}
	}
	// Raw SQLite DB + WAL/SHM bytes.
	rows, err := st.DB().QueryContext(context.Background(), `PRAGMA database_list`)
	require.NoError(t, err)
	var dbPath string
	for rows.Next() {
		var seq int
		var name, file string
		require.NoError(t, rows.Scan(&seq, &name, &file))
		if name == "main" {
			dbPath = file
		}
	}
	require.NoError(t, rows.Err())
	rows.Close()
	require.NotEmpty(t, dbPath)
	for _, suffix := range []string{"", "-wal", "-shm"} {
		raw, err := os.ReadFile(dbPath + suffix)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		require.NoError(t, err)
		check("db "+filepath.Base(dbPath+suffix), string(raw))
	}
	// Events and approval JSON.
	events, err := st.ListEventsFiltered(context.Background(), store.EventFilter{Limit: 1000})
	require.NoError(t, err)
	for _, ev := range events {
		check("event "+ev.Kind, ev.PayloadJSON)
		check("event actor", ev.ActorID)
	}
	approvals, err := st.ListApprovals(context.Background(), "", "")
	require.NoError(t, err)
	for _, a := range approvals {
		check("approval proposal", a.ProposedActionJSON)
		check("approval description", a.Description)
	}
	// Artifacts on disk.
	if entries, err := os.ReadDir(artDir); err == nil {
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			raw, readErr := os.ReadFile(filepath.Join(artDir, entry.Name()))
			require.NoError(t, readErr)
			check("artifact "+entry.Name(), string(raw))
		}
	}
	// API request logs.
	check("api logs", string(logBytes))
}

func TestSecurityM7APIAuthStatusMatrixAndSecretFreeResponses(t *testing.T) {
	commander := &fakeLabCommander{jobID: "job-sec-1"}
	env := newM7SecEnv(t, commander, nil)

	// 401: every M7 route requires auth.
	authRoutes := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/settings/cloud", nil},
		{http.MethodPut, "/api/v1/settings/cloud", map[string]any{}},
		{http.MethodGet, "/api/v1/engagements/eng/cloud/accounts", nil},
		{http.MethodPost, "/api/v1/engagements/eng/cloud/accounts", map[string]any{}},
		{http.MethodDelete, "/api/v1/engagements/eng/cloud/accounts/acct", nil},
		{http.MethodGet, "/api/v1/engagements/eng/cloud/credentials", nil},
		{http.MethodPost, "/api/v1/engagements/eng/cloud/credentials", map[string]any{}},
		{http.MethodPost, "/api/v1/engagements/eng/cloud/credentials/cred/revoke", nil},
		{http.MethodGet, "/api/v1/settings/lab", nil},
		{http.MethodPut, "/api/v1/settings/lab", map[string]any{}},
		{http.MethodGet, "/api/v1/engagements/eng/lab/services", nil},
		{http.MethodPost, "/api/v1/engagements/eng/lab/services/svc/stop", nil},
		{http.MethodGet, "/api/v1/engagements/eng/lab/services/svc/actions", nil},
	}
	for _, tc := range authRoutes {
		resp, data := doJSON(t, tc.method, env.TS.URL+tc.path, "", tc.body)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
		require.Equal(t, "unauthorized", errorCode(t, data))
	}

	engID := createTestEngagement(t, env.TS, env.Token, map[string]any{"name": "M7 API security"})
	otherEngID := createTestEngagement(t, env.TS, env.Token, map[string]any{"name": "Other M7 API security"})
	accountID := m7SecCreateAccount(t, env, engID)
	credBase := env.TS.URL + "/api/v1/engagements/" + engID + "/cloud/credentials"
	resp, data := doJSON(t, http.MethodPost, credBase, env.Token, map[string]any{
		"cloud_account_id": accountID, "label": "sec", "credential_type": "access_key", "secret": awsTestSecret,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	credID := decodeObject(t, data)["id"].(string)
	require.NotContains(t, string(data), "wJalrXUtnFEMI")
	require.NotContains(t, string(data), "AKIAIOSFODNN7EXAMPLE")
	require.Contains(t, string(data), `"secret_masked":"****"`)

	seedLabService(t, env.Store, domain.LabService{
		ID: "svc-running", EngagementID: engID, RunID: "run-1", NodeID: "node-1",
		ServiceName: "sliver", ImageRef: "pwnix-lab-sliver:local",
		Status: domain.LabServiceStatusRunning, Health: domain.LabServiceHealthHealthy,
		CleanupState: domain.LabServiceCleanupStateNone,
	})
	seedLabService(t, env.Store, domain.LabService{
		ID: "svc-stopped", EngagementID: engID, RunID: "run-1", NodeID: "node-1",
		ServiceName: "sliver", ImageRef: "pwnix-lab-sliver:local",
		Status: domain.LabServiceStatusStopped, Health: domain.LabServiceHealthUnknown,
		CleanupState: domain.LabServiceCleanupStateDone,
	})
	seedLabService(t, env.Store, domain.LabService{
		ID: "svc-other", EngagementID: otherEngID, RunID: "run-2", NodeID: "node-1",
		ServiceName: "sliver", ImageRef: "pwnix-lab-sliver:local",
		Status: domain.LabServiceStatusRunning, Health: domain.LabServiceHealthHealthy,
		CleanupState: domain.LabServiceCleanupStateNone,
	})

	// 400 validation matrix; responses never echo supplied secrets.
	badBodyCases := []struct {
		name   string
		method string
		path   string
		body   any
	}{
		{"cloud settings missing rate", http.MethodPut, "/api/v1/settings/cloud", map[string]any{
			"endpoint_allowlist": map[string]any{}, "credential_ttl_seconds": 300,
		}},
		{"cloud settings insecure http without opt-in", http.MethodPut, "/api/v1/settings/cloud", map[string]any{
			"endpoint_allowlist":     map[string]any{"aws": []string{"http://sts.amazonaws.com"}},
			"credential_ttl_seconds": 300,
			"rate_limit":             map[string]any{"requests_per_minute": 60, "burst": 10, "max_concurrent": 2},
		}},
		{"invalid account provider", http.MethodPost, "/api/v1/engagements/" + engID + "/cloud/accounts", map[string]any{
			"provider": "oracle", "account_id": "123",
		}},
		{"invalid credential secret", http.MethodPost, credBase, map[string]any{
			"cloud_account_id": accountID, "credential_type": "access_key",
			"secret": map[string]any{"access_key_id": awsTestSecret["access_key_id"]},
		}},
		{"invalid lab settings missing confirm", http.MethodPut, "/api/v1/settings/lab", map[string]any{
			"allowed_lab_profiles": []string{"lab-isolated"}, "enabled_services": []string{"sliver"},
		}},
		{"invalid lab pagination", http.MethodGet, "/api/v1/engagements/" + engID + "/lab/services?limit=0", nil},
		{"invalid lab pagination text", http.MethodGet, "/api/v1/engagements/" + engID + "/lab/services?offset=abc", nil},
		{"invalid service id", http.MethodPost, env.TS.URL + "/api/v1/engagements/" + engID + "/lab/services/%20/stop", nil},
	}
	for _, tc := range badBodyCases {
		path := tc.path
		if !strings.HasPrefix(path, "http") {
			path = env.TS.URL + path
		}
		resp, data := doJSON(t, tc.method, path, env.Token, tc.body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, tc.name+": "+string(data))
		require.Equal(t, "bad_request", errorCode(t, data), tc.name)
		for _, forbidden := range []string{"wJalrXUtnFEMI", "AKIAIOSFODNN7EXAMPLE"} {
			require.NotContains(t, string(data), forbidden, tc.name)
		}
	}

	// 404 ownership/existence matrix.
	notFoundCases := []struct {
		name   string
		method string
		path   string
	}{
		{"missing engagement accounts", http.MethodGet, "/api/v1/engagements/missing/cloud/accounts"},
		{"missing engagement credentials", http.MethodGet, "/api/v1/engagements/missing/cloud/credentials"},
		{"missing engagement lab services", http.MethodGet, "/api/v1/engagements/missing/lab/services"},
		{"missing engagement stop", http.MethodPost, "/api/v1/engagements/missing/lab/services/svc-running/stop"},
		{"delete missing account", http.MethodDelete, "/api/v1/engagements/" + engID + "/cloud/accounts/missing-account"},
		{"revoke missing credential", http.MethodPost, env.TS.URL + "/api/v1/engagements/" + engID + "/cloud/credentials/missing-cred/revoke"},
		{"cross engagement stop", http.MethodPost, "/api/v1/engagements/" + engID + "/lab/services/svc-other/stop"},
		{"missing service stop", http.MethodPost, "/api/v1/engagements/" + engID + "/lab/services/missing-service/stop"},
		{"cross engagement actions", http.MethodGet, "/api/v1/engagements/" + engID + "/lab/services/svc-other/actions"},
		{"missing service actions", http.MethodGet, "/api/v1/engagements/" + engID + "/lab/services/missing-service/actions"},
	}
	for _, tc := range notFoundCases {
		path := tc.path
		if !strings.HasPrefix(path, "http") {
			path = env.TS.URL + path
		}
		resp, data := doJSON(t, tc.method, path, env.Token, nil)
		require.Equal(t, http.StatusNotFound, resp.StatusCode, tc.name+": "+string(data))
	}

	// 409 conflict matrix.
	dupResp, dupData := doJSON(t, http.MethodPost, env.TS.URL+"/api/v1/engagements/"+engID+"/cloud/accounts", env.Token,
		map[string]any{"provider": "aws", "account_id": "123456789012", "regions": []string{"us-east-1"}})
	require.Equal(t, http.StatusConflict, dupResp.StatusCode, string(dupData))
	crossResp, crossData := doJSON(t, http.MethodPost, env.TS.URL+"/api/v1/engagements/"+otherEngID+"/cloud/credentials", env.Token,
		map[string]any{"cloud_account_id": accountID, "credential_type": "access_key", "secret": awsTestSecret})
	require.Equal(t, http.StatusConflict, crossResp.StatusCode, string(crossData))
	require.NotContains(t, string(crossData), "wJalrXUtnFEMI")
	termResp, termData := doJSON(t, http.MethodPost, env.TS.URL+"/api/v1/engagements/"+engID+"/lab/services/svc-stopped/stop", env.Token, nil)
	require.Equal(t, http.StatusConflict, termResp.StatusCode, string(termData))
	require.Equal(t, "conflict", errorCode(t, termData))

	// Listing responses mask credentials and never echo secrets/tokens.
	resp, data = doJSON(t, http.MethodGet, credBase, env.Token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), `"secret_masked":"****"`)
	require.NotContains(t, string(data), "wJalrXUtnFEMI")
	require.NotContains(t, string(data), "AKIAIOSFODNN7EXAMPLE")
	require.NotContains(t, string(data), env.Token)
	require.NotContains(t, string(data), "secret_encrypted")

	// Audit events carry IDs only and verify the hash chain.
	added := listEventsByKind(t, env.Store, cloudAuditCredentialAdded)
	require.Len(t, added, 1)
	require.Contains(t, added[0].PayloadJSON, credID)
	m7SecScanSecrets(t, env.Store, env.Art.Dir, nil, "wJalrXUtnFEMI", "AKIAIOSFODNN7EXAMPLE", env.Token)
	require.NoError(t, env.Store.VerifyEventChain(context.Background()))
}

func TestSecurityM7CredentialPOSTLogRedactionAndSecretScanAcrossStores(t *testing.T) {
	var logs bytes.Buffer
	commander := &fakeLabCommander{jobID: "job-log-sec"}
	env := newM7SecEnv(t, commander, &logs)
	engID := createTestEngagement(t, env.TS, env.Token, map[string]any{"name": "M7 log security"})
	accountID := m7SecCreateAccount(t, env, engID)

	const querySecret = "QUERYSECRET-QUERY-TOKEN"
	const bodyPassword = "hunter2-lab-body-secret"
	resp, data := doJSON(t, http.MethodPost,
		env.TS.URL+"/api/v1/engagements/"+engID+"/cloud/credentials?token="+querySecret, env.Token,
		map[string]any{"cloud_account_id": accountID, "label": "logged", "credential_type": "access_key", "secret": awsTestSecret})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	credID := decodeObject(t, data)["id"].(string)

	resp, data = doJSON(t, http.MethodGet, env.TS.URL+"/api/v1/engagements/"+engID+"/cloud/credentials", env.Token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "wJalrXUtnFEMI")

	resp, data = doJSON(t, http.MethodPut, env.TS.URL+"/api/v1/settings/lab?token="+querySecret, env.Token, map[string]any{
		"allowed_lab_profiles": []string{}, "enabled_services": []string{}, "confirm": false, "secret": bodyPassword,
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.NotContains(t, string(data), bodyPassword)

	seedLabService(t, env.Store, domain.LabService{
		ID: "svc-log", EngagementID: engID, RunID: "run-log", NodeID: "node-1",
		ServiceName: "sliver", ImageRef: "pwnix-lab-sliver:local",
		Status: domain.LabServiceStatusRunning, Health: domain.LabServiceHealthHealthy,
		CleanupState: domain.LabServiceCleanupStateNone,
	})
	resp, data = doJSON(t, http.MethodPost, env.TS.URL+"/api/v1/engagements/"+engID+"/lab/services/svc-log/stop?token="+querySecret, env.Token,
		map[string]any{"password": bodyPassword})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	require.NotContains(t, string(data), bodyPassword)
	require.NotContains(t, string(data), querySecret)
	require.NotContains(t, string(data), env.Token)

	// Request logs contain only method/path/status/duration; no bodies, query,
	// headers, token, or credential values.
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	require.NotEmpty(t, lines)
	for _, line := range lines {
		var entry map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &entry))
		for _, allowed := range []string{"time", "level", "msg", "method", "path", "status", "duration_ms"} {
			require.Contains(t, entry, allowed, "%s missing in log line %s", allowed, line)
		}
		for _, forbidden := range []string{"body", "query", "header", "headers", "cookie", "authorization"} {
			require.NotContains(t, entry, forbidden, "request log must not include %s", forbidden)
		}
	}
	out := logs.String()
	require.Contains(t, out, "/cloud/credentials")
	require.Contains(t, out, "/lab/services/svc-log/stop")
	for _, forbidden := range []string{
		"wJalrXUtnFEMI", "AKIAIOSFODNN7EXAMPLE", "secret_access_key", "access_key_id",
		querySecret, "token=", bodyPassword, "password", env.Token, "Authorization", `"body"`,
	} {
		require.NotContains(t, out, forbidden, "request logs must not contain %q", forbidden)
	}

	// Seed an untrusted artifact + pending approval and scan every store.
	art, err := env.Art.Put(context.Background(), "run-log", "api:security-scan", domain.ArtifactUntrusted, "application/json", []byte(`{"ok":true}`))
	require.NoError(t, err)
	require.NotEmpty(t, art.ID)
	approval := seedTestApproval(t, env.Store, func(a *domain.Approval) {
		a.RunID = "run-log"
		a.ProposedActionJSON = `{"tool":"prowler_scan","approval_class":"cloud_read","cloud_account_id":"` + accountID + `","credential_ref":"` + credID + `","credential_masked":"****"}`
	})
	require.NotEmpty(t, approval.ID)

	added := listEventsByKind(t, env.Store, cloudAuditCredentialAdded)
	require.Len(t, added, 1)
	require.NotContains(t, added[0].PayloadJSON, "wJalrXUtnFEMI")
	m7SecScanSecrets(t, env.Store, env.Art.Dir, logs.Bytes(),
		"wJalrXUtnFEMI", "AKIAIOSFODNN7EXAMPLE", querySecret, bodyPassword, env.Token)
	require.NoError(t, env.Store.VerifyEventChain(context.Background()))
}

// --- Minimal hardened fake runner for the API stop-job integration ---------

type m7APIFakeRunner struct {
	mu         sync.Mutex
	networks   map[string]bool
	volumes    map[string]bool
	containers map[string]bool
	seq        int
}

func newM7APIFakeRunner() *m7APIFakeRunner {
	return &m7APIFakeRunner{
		networks: map[string]bool{}, volumes: map[string]bool{}, containers: map[string]bool{},
	}
}

func (f *m7APIFakeRunner) Name() string { return "api-fake-runner" }
func (f *m7APIFakeRunner) SupportsCapabilities(caps []string) error {
	return labrunner.ValidateCapabilities(caps)
}
func (f *m7APIFakeRunner) Available(context.Context) (labrunner.Availability, error) {
	return labrunner.Availability{Available: true}, nil
}
func (f *m7APIFakeRunner) EnsureImage(context.Context, string) (labrunner.ImageStatus, error) {
	return labrunner.ImageStatus{Available: true}, nil
}
func (f *m7APIFakeRunner) NetworkEnsure(_ context.Context, spec labrunner.NetworkSpec) (labrunner.NetworkInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.networks[spec.Name] = true
	return labrunner.NetworkInfo{ID: "net-" + spec.Name, Name: spec.Name, Profile: spec.Profile, Internal: true}, nil
}
func (f *m7APIFakeRunner) NetworkRemove(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.networks, name)
	return nil
}
func (f *m7APIFakeRunner) VolumeEnsure(_ context.Context, spec labrunner.VolumeSpec) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.volumes[spec.Name] = true
	return spec.Name, nil
}
func (f *m7APIFakeRunner) VolumeRemove(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.volumes, name)
	return nil
}
func (f *m7APIFakeRunner) CreateContainer(_ context.Context, spec labrunner.ContainerSpec) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seq++
	id := "api-ctr-1"
	f.containers[id] = true
	return id, nil
}
func (f *m7APIFakeRunner) StartContainer(context.Context, string) error { return nil }
func (f *m7APIFakeRunner) StopContainer(context.Context, string, time.Duration) error {
	return nil
}
func (f *m7APIFakeRunner) RemoveContainer(_ context.Context, id string, _ bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.containers, id)
	return nil
}
func (f *m7APIFakeRunner) InspectContainer(_ context.Context, id string) (labrunner.ContainerInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.containers[id] {
		return labrunner.ContainerInfo{}, labrunner.ErrContainerNotFound
	}
	return labrunner.ContainerInfo{ID: id, Running: true, Healthy: true, Health: "healthy"}, nil
}
func (f *m7APIFakeRunner) ContainerLogs(context.Context, string, int) ([]byte, error) {
	return []byte("ok\n"), nil
}
func (f *m7APIFakeRunner) ListOrphans(context.Context, string) (labrunner.OrphanSet, error) {
	return labrunner.OrphanSet{}, nil
}
func (f *m7APIFakeRunner) RunEphemeral(context.Context, labrunner.EphemeralSpec) (labrunner.ExecResult, error) {
	return labrunner.ExecResult{ExitCode: 0}, nil
}
func (f *m7APIFakeRunner) counts() (int, int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.containers), len(f.networks), len(f.volumes)
}

func TestSecurityM7APIStopEnqueuesJobHandledByRtwRemovingResources(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x6c}, 32))
	require.NoError(t, err)
	token, err := LoadOrCreateToken(filepath.Join(dir, "auth.token"))
	require.NoError(t, err)
	broker := cloudbroker.NewBroker(st, sealer)
	art := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts")}
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	runner := newM7APIFakeRunner()
	mgr := &labservice.Manager{Store: st, Runner: runner, Now: func() time.Time { return now }}
	q := queue.NewSQLite(st.DB())
	eng := engine.New(engine.Config{Store: st, Queue: q, LabServices: mgr, WorkerID: "rtw-api-sec"})
	handler := New(Deps{
		Store: st, Sealer: sealer, Auth: NewAuth(token), Artifacts: art,
		CloudBroker: broker, LabCommander: eng, Now: func() time.Time { return now },
	}).Handler()
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)

	engID := createTestEngagement(t, ts, token, map[string]any{"name": "API stop cleanup"})
	require.NoError(t, st.UpsertLabSettings(ctx, domain.LabSettings{
		AllowedLabProfiles: []string{"lab-isolated"}, EnabledServices: []string{"sliver"}, UpdatedAt: now,
	}))
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: engID, ApprovalMode: domain.ApprovalModeRiskBased,
		Phase3Enabled: true, LabProfiles: []string{"lab-isolated"}, UpdatedAt: now,
	}))
	svc, err := mgr.StartService(ctx, labservice.StartInput{
		EngagementID: engID, RunID: "run-stop-job", NodeID: "node-1",
		ServiceName: "sliver", ApprovalID: "appr-api-stop-job", ActorID: "operator",
	})
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusRunning, svc.Status)
	c, n, v := runner.counts()
	require.Equal(t, 1, c)
	require.Equal(t, 1, n)
	require.Equal(t, 1, v)

	// API stop transitions to stopping and enqueues the lab_service_stop job.
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+engID+"/lab/services/"+svc.ID+"/stop", token, nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	body := decodeObject(t, data)
	require.Equal(t, "stopping", body["status"])
	jobID, _ := body["job_id"].(string)
	require.NotEmpty(t, jobID)
	stopping, err := st.GetLabService(ctx, svc.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusStopping, stopping.Status)
	require.Equal(t, domain.LabServiceCleanupStateRequested, stopping.CleanupState)

	// rtw claims and handles the queued job -> container+network+volume removed.
	job, err := q.Claim(ctx, "rtw-api-sec", 30*time.Second)
	require.NoError(t, err)
	require.NotNil(t, job)
	require.Equal(t, jobID, job.ID)
	require.Equal(t, engine.JobKindLabServiceStop, job.Kind)
	require.NoError(t, eng.HandleJob(ctx, *job))
	require.NoError(t, q.Complete(ctx, job.ID, "rtw-api-sec"))

	cleaned, err := st.GetLabService(ctx, svc.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusCleaned, cleaned.Status)
	require.Equal(t, domain.LabServiceCleanupStateDone, cleaned.CleanupState)
	c, n, v = runner.counts()
	require.Zero(t, c, "container must be removed by rtw stop handler")
	require.Zero(t, n, "network must be removed by rtw stop handler")
	require.Zero(t, v, "volume must be removed by rtw stop handler")
	require.NotEmpty(t, listEventsByKind(t, st, "lab_service_stopped"))
	require.NotEmpty(t, listEventsByKind(t, st, "lab_service_cleanup"))
	require.NotEmpty(t, listEventsByKind(t, st, labAuditServiceStoppedByOperator))
	require.NoError(t, st.VerifyEventChain(ctx))
}

func flattenJSONKeys(value any, prefix string, out map[string]bool) {
	switch v := value.(type) {
	case map[string]any:
		for k, child := range v {
			key := k
			if prefix != "" {
				key = prefix + "." + k
			}
			out[key] = true
			flattenJSONKeys(child, key, out)
		}
	}
}

var m7PlaceholderRe = regexp.MustCompile(`\{[A-Za-z0-9_]+\}`)

func flattenJSONStringPlaceholders(value any, prefix string, out map[string]map[string]bool) {
	switch v := value.(type) {
	case map[string]any:
		for k, child := range v {
			key := k
			if prefix != "" {
				key = prefix + "." + k
			}
			flattenJSONStringPlaceholders(child, key, out)
		}
	case string:
		set := map[string]bool{}
		for _, m := range m7PlaceholderRe.FindAllString(v, -1) {
			set[m] = true
		}
		out[prefix] = set
	}
}

func readRepoFile(t *testing.T, parts ...string) string {
	t.Helper()
	all := append([]string{"..", ".."}, parts...)
	data, err := os.ReadFile(filepath.Join(all...))
	require.NoError(t, err, "read %v", parts)
	return string(data)
}

func TestSecurityM7LicenseMetadataManifestsDescriptorsAndWebENVIParity(t *testing.T) {
	// Manifest license metadata exact names/upstream notes.
	manifestWant := map[string]struct {
		license string
		note    string
	}{
		"prowler_scan":    {"Apache-2.0", "prowler-cloud/prowler"},
		"scoutsuite_scan": {"GPL-2.0-only", "nccgroup/ScoutSuite"},
		"pacu_action":     {"BSD-3-Clause", "RhinoSecurityLabs/pacu"},
		"stratus_run":     {"Apache-2.0", "DataDog/stratus-red-team"},
		"cloud_enum_scan": {"MIT", "initstring/cloud_enum"},
		"metasploit_run":  {"BSD-3-Clause", "rapid7/metasploit-framework"},
		"atomic_run":      {"MIT", "redcanaryco/atomic-red-team"},
	}
	for name, want := range manifestWant {
		m, ok := toolcatalog.Get(name)
		require.True(t, ok, "missing manifest %s", name)
		require.Equal(t, want.license, m.License, name)
		require.Contains(t, m.LicenseNote, want.note, name)
	}

	// Descriptor catalog API exposes exact license + upstream license notes for
	// every service (including documented skipped descriptors).
	env := newM7SecEnv(t, &fakeLabCommander{jobID: "job-license"}, nil)
	resp, data := doJSON(t, http.MethodGet, env.TS.URL+"/api/v1/settings/lab", env.Token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	body := decodeObject(t, data)
	descriptors, ok := body["descriptors"].([]any)
	require.True(t, ok)
	descByName := map[string]map[string]any{}
	for _, raw := range descriptors {
		d, ok := raw.(map[string]any)
		require.True(t, ok)
		descByName[d["name"].(string)] = d
	}
	descriptorWant := map[string]struct {
		license string
		note    string
	}{
		"sliver":    {"GPL-3.0", "BishopFox/sliver"},
		"caldera":   {"Apache-2.0", "apache/caldera"},
		"mythic":    {"BSD-3-Clause", "its-a-feature/Mythic"},
		"empire":    {"BSD-3-Clause", "BC-SECURITY/Empire"},
		"responder": {"GPL-3.0-only", "lgandx/Responder"},
		"chisel":    {"MIT", "jpillora/chisel"},
		"ligolo-ng": {"GPL-3.0", "nicocha30/ligolo-ng"},
	}
	for name, want := range descriptorWant {
		d, ok := descByName[name]
		require.True(t, ok, "missing descriptor %s", name)
		require.Equal(t, want.license, d["license"], name)
		require.Contains(t, d["license_note"], want.note, name)
		require.NotEmpty(t, d["license"], name)
	}
	// Skipped tools expose exact verified license names and notes.
	skipped, ok := body["skipped_tools"].([]any)
	require.True(t, ok)
	skippedByName := map[string]map[string]any{}
	for _, raw := range skipped {
		tool, ok := raw.(map[string]any)
		require.True(t, ok)
		skippedByName[tool["name"].(string)] = tool
	}
	skippedWant := map[string]struct {
		license string
		note    string
	}{
		"hashcat_crack":   {"MIT", "hashcat/hashcat"},
		"rubeus_action":   {"BSD-3-Clause", "GhostPack/Rubeus"},
		"mimikatz_action": {"CC-BY-4.0", "gentilkiwi/mimikatz"},
	}
	for name, want := range skippedWant {
		tool, ok := skippedByName[name]
		require.True(t, ok, "missing skipped tool %s", name)
		require.Equal(t, want.license, tool["license"], name)
		require.Contains(t, tool["license_note"], want.note, name)
		require.NotEmpty(t, tool["reason"], name)
	}

	// Docs/runbooks contract: both guides must exist and document every
	// manifest/descriptor/skipped tool with its verified license on the same
	// line/table row, plus the exact skip reasons and live env gates. No
	// conditional skip: absent or drifted docs fail this test.
	docChecks := []struct {
		file               string
		toolLicenses       map[string]string
		licenses           []string
		skippedTools       []string
		skippedReasonHints []string
		requiredText       []string
	}{
		{
			file: "cloud-pack.md",
			toolLicenses: map[string]string{
				"prowler_scan":    "Apache-2.0",
				"scoutsuite_scan": "GPL-2.0-only",
				"pacu_action":     "BSD-3-Clause",
				"stratus_run":     "Apache-2.0",
				"cloud_enum_scan": "MIT",
			},
			licenses: []string{"Apache-2.0", "GPL-2.0", "BSD-3-Clause", "MIT"},
			requiredText: []string{
				"PWNIX_TOOLS_BUILD_LIVE",
				"PWNIX_M7_LAB_SMOKE",
				"PWNIX_LAB_CLOUD_LIVE",
				"PWNIX_KEEP_LAB_CLOUD",
				"attach_lab_cloud_to_dind",
				"CloudToolCapabilitySkips",
			},
		},
		{
			file: "phase3-lab.md",
			toolLicenses: map[string]string{
				"metasploit_run":       "BSD-3-Clause",
				"atomic_run":           "MIT",
				"sliver":               "GPL-3.0",
				"caldera":              "Apache-2.0",
				"mythic":               "BSD-3-Clause",
				"empire":               "BSD-3-Clause",
				"responder":            "GPL-3.0-only",
				"chisel":               "MIT",
				"ligolo-ng":            "GPL-3.0",
				"hashcat_crack":        "MIT",
				"rubeus_action":        "BSD-3-Clause",
				"mimikatz_action":      "CC-BY-4.0",
				"pwnix-lab-wine:local": "LGPL-2.1-or-later",
			},
			licenses: []string{"BSD-3-Clause", "MIT", "GPL-3.0", "GPL-3.0-only", "CC-BY-4.0", "LGPL-2.1-or-later", "Apache-2.0"},
			skippedTools: []string{
				"hashcat_crack", "rubeus_action", "mimikatz_action", "responder",
				"caldera", "mythic", "empire", "pwnix-lab-wine:local",
			},
			skippedReasonHints: []string{
				"no pinned CPU-only hashcat build verified",
				"no prebuilt Rubeus.exe binary",
				"Mimikatz 2.2.0",
				"Responder.py exits unless run as root",
				"excludes required git submodules",
				"multi-container Postgres/RabbitMQ/Hasura stack",
				"PowerShell/Mono/JDK/runtime installer closure",
			},
			requiredText: []string{
				"PWNIX_TOOLS_BUILD_LIVE",
				"PWNIX_M7_LAB_SMOKE",
				"PWNIX_LAB_CLOUD_LIVE",
				"PWNIX_LAB_RECONCILE_SECONDS",
				"PWNIX_LAB_WINE_IMAGE",
				"PWNIX_LAB_QEMU_IMAGE",
				"attach_lab_cloud_to_dind",
				"NET_RAW",
				"NET_ADMIN",
				"notconfigured",
				"pivot_tunnel_requested",
				"record_only_baseline",
				"U3",
			},
		},
	}
	for _, check := range docChecks {
		raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "guides", check.file))
		require.NoError(t, err, "docs/guides/%s must exist", check.file)
		text := string(raw)
		lines := strings.Split(text, "\n")
		lineHasBoth := func(a, b string) bool {
			for _, line := range lines {
				if strings.Contains(line, a) && strings.Contains(line, b) {
					return true
				}
			}
			return false
		}
		for name, license := range check.toolLicenses {
			require.Contains(t, text, name, "docs/guides/%s must document %s", check.file, name)
			require.True(t, lineHasBoth(name, license),
				"docs/guides/%s must document %s with verified license %s on the same line/table row", check.file, name, license)
		}
		for _, skipped := range check.skippedTools {
			require.Contains(t, text, skipped, "docs/guides/%s must list skipped tool %s", check.file, skipped)
		}
		for _, hint := range check.skippedReasonHints {
			require.Contains(t, text, hint, "docs/guides/%s must record exact skip reason containing %q", check.file, hint)
		}
		for _, needle := range check.licenses {
			require.Contains(t, text, needle, "docs/guides/%s must include verified license %s", check.file, needle)
		}
		for _, needle := range check.requiredText {
			require.Contains(t, text, needle, "docs/guides/%s must document %s", check.file, needle)
		}
	}

	// Web EN/VI parity, typed API paths/types, and no raw HTML in M7 clients.
	en := readRepoFile(t, "web", "messages", "en.json")
	vi := readRepoFile(t, "web", "messages", "vi.json")
	var enObj, viObj map[string]any
	require.NoError(t, json.Unmarshal([]byte(en), &enObj))
	require.NoError(t, json.Unmarshal([]byte(vi), &viObj))
	enKeys := map[string]bool{}
	viKeys := map[string]bool{}
	flattenJSONKeys(enObj, "", enKeys)
	flattenJSONKeys(viObj, "", viKeys)
	require.Equal(t, enKeys, viKeys, "EN/VI message keys must match exactly")
	enPlaceholders := map[string]map[string]bool{}
	viPlaceholders := map[string]map[string]bool{}
	flattenJSONStringPlaceholders(enObj, "", enPlaceholders)
	flattenJSONStringPlaceholders(viObj, "", viPlaceholders)
	require.Equal(t, enPlaceholders, viPlaceholders, "EN/VI placeholders must match")

	apiPaths := readRepoFile(t, "web", "lib", "apiPaths.mjs")
	apiPathsDts := readRepoFile(t, "web", "lib", "apiPaths.d.mts")
	typesTS := readRepoFile(t, "web", "lib", "types.ts")
	apiTS := readRepoFile(t, "web", "lib", "api.ts")
	for _, fn := range []string{
		"cloudSettings", "cloudAccounts", "cloudAccount", "cloudCredentials", "cloudCredentialRevoke",
		"labSettings", "labServices", "labServiceStop", "labServiceActions",
	} {
		require.Contains(t, apiPaths, fn+":", "apiPaths.mjs missing %s", fn)
		require.Contains(t, apiPathsDts, fn+":", "apiPaths.d.mts missing %s", fn)
	}
	for _, typ := range []string{
		"CloudSettings", "CloudAccount", "CloudCredential", "LabSettings", "LabService", "LabServiceActions",
	} {
		require.Contains(t, typesTS, typ, "types.ts missing %s", typ)
	}
	for _, fn := range []string{
		"getCloudSettings", "createCloudCredential", "getLabSettings", "listLabServices", "stopLabService", "getLabServiceActions",
	} {
		require.Contains(t, apiTS, fn, "api.ts missing %s", fn)
	}
	// Navigation/settings pages exist and clients avoid raw HTML/unsafe sinks.
	for _, rel := range [][]string{
		{"web", "app", "[locale]", "settings", "cloud", "page.tsx"},
		{"web", "app", "[locale]", "settings", "lab", "page.tsx"},
	} {
		require.NotEmpty(t, readRepoFile(t, rel...))
	}
	for _, clientFile := range []string{"CloudLabClient.tsx", "LabClient.tsx"} {
		client := readRepoFile(t, "web", "components", clientFile)
		for _, forbidden := range []string{"dangerouslySetInnerHTML", "innerHTML", "outerHTML", "localStorage", "console.log", "eval("} {
			require.NotContains(t, client, forbidden, "%s must not use %s", clientFile, forbidden)
		}
	}
	sidebar := readRepoFile(t, "web", "components", "Sidebar.tsx")
	require.Contains(t, sidebar, "/settings/cloud")
	require.Contains(t, sidebar, "/settings/lab")
	layouts := readRepoFile(t, "web", "app", "[locale]", "settings", "layout.tsx")
	require.Contains(t, layouts, "/settings/cloud")
	require.Contains(t, layouts, "/settings/lab")
}
