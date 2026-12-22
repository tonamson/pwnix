package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/api"
	"pwnix/internal/config"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/notify"
	"pwnix/internal/queue"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

func buildTestAPIDeps(t *testing.T, cfg config.Config, st *store.Store, sealer *secrets.Sealer, token string) api.Deps {
	t.Helper()
	deps, err := buildAPIDeps(cfg, st, sealer, token, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)
	return deps
}

func TestBuildAPIDepsWiresArtifactStore(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg := config.Config{DataDir: dir}
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	sealer, err := secrets.New(bytes.Repeat([]byte{9}, 32))
	require.NoError(t, err)

	const token = "wiring-test-token"
	deps := buildTestAPIDeps(t, cfg, st, sealer, token)
	require.NotNil(t, deps.Artifacts)
	require.NotNil(t, deps.Engine)
	require.Same(t, st, deps.Artifacts.Records)
	require.Equal(t, filepath.Join(dir, "artifacts"), deps.Artifacts.Dir)
	require.NotNil(t, deps.KB)
	require.Same(t, st, deps.KB.Store)
	require.Equal(t, filepath.Join(dir, "logs"), deps.LogDir)
	require.NotNil(t, deps.CloudBroker)
	require.Same(t, st, deps.CloudBroker.Store)
	require.Same(t, sealer, deps.CloudBroker.Sealer)
	require.NotNil(t, deps.CloudBroker.Vault)
	require.Same(t, st, deps.CloudBroker.Vault.Store)
	require.False(t, deps.CloudBroker.AllowInsecureLabEndpoints)
	require.NotNil(t, deps.LabCommander)
	require.NotNil(t, deps.Campaign)
	require.NotNil(t, deps.Coverage)
	require.NotNil(t, deps.CampaignLab)
	require.NotNil(t, deps.CampaignLabEnqueuer)
	require.Same(t, st, deps.Campaign.Store)
	require.Same(t, st, deps.Coverage.Store)
	require.Nil(t, deps.CampaignNotify)

	rec, err := deps.Artifacts.Put(ctx, "run-wire", "wiring-test", domain.ArtifactUntrusted, "text/plain", []byte("wired artifact"))
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(rec.Path, filepath.Join(dir, "artifacts")+string(filepath.Separator)))
	require.DirExists(t, filepath.Join(dir, "artifacts"))

	ts := httptest.NewServer(api.New(deps).Handler())
	t.Cleanup(ts.Close)
	req, err := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/artifacts/"+rec.ID+"/content", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
	require.Equal(t, "text/plain; charset=utf-8", resp.Header.Get("Content-Type"))
	require.Equal(t, "wired artifact", string(body))

	// Sanity: the artifact directory is inside the configured data dir.
	info, err := os.Stat(filepath.Join(dir, "artifacts"))
	require.NoError(t, err)
	require.True(t, info.IsDir())
}

func TestBuildAPIDepsWiresConfiguredLogDir(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	customLogDir := filepath.Join(dir, "custom-logs")
	cfg := config.Config{DataDir: dir, LogDir: customLogDir}
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	sealer, err := secrets.New(bytes.Repeat([]byte{9}, 32))
	require.NoError(t, err)

	deps := buildTestAPIDeps(t, cfg, st, sealer, "logdir-token")
	require.Equal(t, customLogDir, deps.LogDir)
	require.False(t, deps.CloudBroker.AllowInsecureLabEndpoints)

	insecureCfg := config.Config{DataDir: dir, AllowInsecureLabEndpoints: true}
	insecureDeps := buildTestAPIDeps(t, insecureCfg, st, sealer, "logdir-token")
	require.True(t, insecureDeps.CloudBroker.AllowInsecureLabEndpoints)
}

func TestBuildAPIDepsWiresEngineRunControl(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg := config.Config{DataDir: dir}
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	sealer, err := secrets.New(bytes.Repeat([]byte{9}, 32))
	require.NoError(t, err)
	const token = "wiring-engine-token"

	now := time.Now().UTC()
	engagement := domain.Engagement{
		ID: "eng-wired", Name: "Wired engagement", Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateEngagement(ctx, engagement))

	deps := buildTestAPIDeps(t, cfg, st, sealer, token)
	require.NotNil(t, deps.Engine)
	ts := httptest.NewServer(api.New(deps).Handler())
	t.Cleanup(ts.Close)

	body := strings.NewReader(`{"goal":"wired run"}`)
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/engagements/"+engagement.ID+"/runs", body)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))

	var created map[string]any
	require.NoError(t, json.Unmarshal(data, &created))
	runID, _ := created["id"].(string)
	require.NotEmpty(t, runID)
	require.Equal(t, "queued", created["status"])
	require.Equal(t, engagement.ID, created["engagement_id"])
	stored, err := st.GetRun(ctx, runID)
	require.NoError(t, err)
	require.Equal(t, domain.RunQueued, stored.Status)

	// The real SQLite queue behind the wired engine received the run job.
	q := queue.NewSQLite(st.DB())
	job, err := q.Claim(ctx, "wiring-test", time.Minute)
	require.NoError(t, err)
	require.NotNil(t, job)
	require.Equal(t, "run", job.Kind)
	var payload map[string]string
	require.NoError(t, json.Unmarshal(job.Payload, &payload))
	require.Equal(t, runID, payload["run_id"])
	require.Equal(t, engagement.ID, payload["engagement_id"])
}

func TestHTTPServerShutdownCancelsActiveSSEStream(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg := config.Config{DataDir: dir}
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	sealer, err := secrets.New(bytes.Repeat([]byte{9}, 32))
	require.NoError(t, err)
	const token = "shutdown-sse-token"
	deps := buildTestAPIDeps(t, cfg, st, sealer, token)

	now := time.Now().UTC()
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-sse", Name: "SSE shutdown engagement", Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: "run-sse", EngagementID: "eng-sse", Goal: "stream until shutdown",
		Origin: domain.OriginAPI, Status: domain.RunQueued, ModelRoutingJSON: "{}", CreatedAt: now,
	}))

	baseCtx, cancelBase := context.WithCancel(context.Background())
	srv := newHTTPServer("127.0.0.1:0", api.New(deps).Handler(), baseCtx, cancelBase)
	ln, err := net.Listen("tcp", srv.Addr)
	require.NoError(t, err)
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()
	t.Cleanup(cancelBase)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+ln.Addr().String()+"/api/v1/runs/run-sse/events", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "text/event-stream", resp.Header.Get("Content-Type"))

	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelShutdown()
	start := time.Now()
	require.NoError(t, srv.Shutdown(shutdownCtx), "shutdown should return promptly with an active SSE client")
	require.Less(t, time.Since(start), time.Second, "Shutdown must cancel the SSE stream context instead of waiting for the deadline")
	select {
	case err := <-serveErr:
		require.ErrorIs(t, err, http.ErrServerClosed)
	case <-time.After(time.Second):
		t.Fatal("Serve did not return after Shutdown")
	}
}

func TestBuildAPIDepsWiresNotifyAndChains(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg := config.Config{DataDir: dir}
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	sealer, err := secrets.New(bytes.Repeat([]byte{9}, 32))
	require.NoError(t, err)
	deps := buildTestAPIDeps(t, cfg, st, sealer, "notify-chain-wiring-token")

	require.NotNil(t, deps.Notify)
	require.Same(t, st, deps.Notify.Store)
	require.Same(t, sealer, deps.Notify.Sealer)
	require.NotNil(t, deps.Notify.Redactor)
	require.Equal(t, notify.DefaultTelegramBaseURL, deps.Notify.TelegramBaseURL)
	require.NotNil(t, deps.Notify.HTTP)
	require.NotNil(t, deps.Chains)
	require.Same(t, st, deps.Chains.Store)
	require.Same(t, deps.Approvals, deps.Chains.Approvals)
	require.Same(t, deps.Verify, deps.Chains.Findings)
	require.NotNil(t, deps.Chains.Redactor)
	require.NotNil(t, deps.Chains.OnChainEvent)
	require.NotNil(t, deps.Verify.OnFindingEvent)
	eng, ok := deps.Engine.(*engine.Engine)
	require.True(t, ok, "rtd engine must be wired as the run controller")
	require.Same(t, deps.Notify, eng.Notifier)
	require.Same(t, deps.Chains, eng.Chains)
	require.Same(t, deps.Chains, eng.ChainService)

	// Chain events enqueue notify_finding jobs on the shared SQLite queue.
	deps.Chains.OnChainEvent(ctx, domain.FindingChain{
		ID: "chain-wire-1", EngagementID: "eng-wire-1", RunID: "run-wire-1",
		ChainSeverity: domain.SeverityHigh,
	}, domain.NotificationEventChainCreated)
	q := queue.NewSQLite(st.DB())
	job, err := q.Claim(ctx, "wiring-test", time.Minute)
	require.NoError(t, err)
	require.NotNil(t, job)
	require.Equal(t, engine.JobKindNotifyFinding, job.Kind)
	var payload map[string]string
	require.NoError(t, json.Unmarshal(job.Payload, &payload))
	require.Equal(t, "chain-wire-1", payload["chain_id"])
	require.Equal(t, domain.NotificationEventChainCreated, payload["event_kind"])
	require.Equal(t, "high", payload["severity"])
	require.Equal(t, "chain:chain-wire-1:chain_created:high", payload["dedupe_key"])
	require.NoError(t, q.Complete(ctx, job.ID, "wiring-test"))

	// Finding hooks enqueue notify_finding jobs with finding dedupe keys.
	deps.Verify.OnFindingEvent(ctx, domain.Finding{
		ID: "finding-wire-1", EngagementID: "eng-wire-1", RunID: "run-wire-1",
		Severity: domain.SeverityMedium,
	}, domain.NotificationEventNewFinding)
	job, err = q.Claim(ctx, "wiring-test", time.Minute)
	require.NoError(t, err)
	require.NotNil(t, job)
	require.Equal(t, engine.JobKindNotifyFinding, job.Kind)
	payload = nil
	require.NoError(t, json.Unmarshal(job.Payload, &payload))
	require.Equal(t, "finding-wire-1", payload["finding_id"])
	require.Equal(t, domain.NotificationEventNewFinding, payload["event_kind"])
	require.Equal(t, "medium", payload["severity"])
	require.Equal(t, "finding:finding-wire-1:new_finding", payload["dedupe_key"])
	require.NoError(t, q.Complete(ctx, job.ID, "wiring-test"))
}

func TestBuildAPIDepsWiresLabCommanderToSameEngineQueue(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	sealer, err := secrets.New(bytes.Repeat([]byte{9}, 32))
	require.NoError(t, err)
	deps := buildTestAPIDeps(t, config.Config{DataDir: dir}, st, sealer, "lab-wiring-token")

	require.NotNil(t, deps.LabCommander)
	eng, ok := deps.LabCommander.(*engine.Engine)
	require.True(t, ok, "LabCommander must be wired to the rtd engine")
	require.Same(t, deps.Engine, eng)

	now := time.Now().UTC()
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-lab-wire", Name: "Lab wiring", Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now,
	}))
	jobID, err := deps.LabCommander.EnqueueLabServiceStop(ctx, "eng-lab-wire", "svc-wire", "operator")
	require.NoError(t, err)
	require.NotEmpty(t, jobID)
	againID, err := deps.LabCommander.EnqueueLabServiceStop(ctx, "eng-lab-wire", "svc-wire", "operator")
	require.NoError(t, err)
	require.Equal(t, jobID, againID, "same active stop job is deduplicated on the shared queue")

	newQ := queue.NewSQLite(st.DB())
	job, err := newQ.Claim(ctx, "rtw-wiring-test", time.Minute)
	require.NoError(t, err)
	require.NotNil(t, job)
	require.Equal(t, jobID, job.ID)
	require.Equal(t, engine.JobKindLabServiceStop, job.Kind)
	var payload map[string]string
	require.NoError(t, json.Unmarshal(job.Payload, &payload))
	require.Equal(t, "eng-lab-wire", payload["engagement_id"])
	require.Equal(t, "svc-wire", payload["service_id"])
	require.Equal(t, "operator", payload["actor_id"])
}

func TestBuildAPIDepsWiresAndSyncsPlaybooks(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg := config.Config{DataDir: dir}
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	sealer, err := secrets.New(bytes.Repeat([]byte{9}, 32))
	require.NoError(t, err)

	deps := buildTestAPIDeps(t, cfg, st, sealer, "playbook-wiring-token")
	require.NotNil(t, deps.Playbooks)
	books, err := deps.Playbooks.List(ctx, "", nil)
	require.NoError(t, err)
	require.Len(t, books, 5)
}

func TestBuildAPIDepsFailsWhenPlaybookCatalogCannotSync(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg := config.Config{DataDir: dir}
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	require.NoError(t, st.Close())
	sealer, err := secrets.New(bytes.Repeat([]byte{9}, 32))
	require.NoError(t, err)

	_, err = buildAPIDeps(cfg, st, sealer, "playbook-failure-token",
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.ErrorContains(t, err, "sync playbook catalog")
}

func TestBuildAPIDepsWiresU4ReportAndPOCServicesDeterministic(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg := config.Config{DataDir: dir, ReportTimeout: 30 * time.Second, POCReplayTimeout: 120 * time.Second}
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	sealer, err := secrets.New(bytes.Repeat([]byte{9}, 32))
	require.NoError(t, err)
	deps := buildTestAPIDeps(t, cfg, st, sealer, "u4-wiring-token")
	require.NotNil(t, deps.Reports)
	require.Nil(t, deps.Reports.Narrator, "rtd must never wire an LLM narrator for reports")
	require.NotNil(t, deps.POC)
	require.Nil(t, deps.POC.Executor, "rtd must never execute PoC replays")
	require.NotNil(t, deps.POC.Scope)
	require.Equal(t, time.Duration(30*time.Second), deps.Reports.MaxTimeout)
	require.Equal(t, time.Duration(120*time.Second), deps.POC.DefaultTimeout)
}

func TestBuildAPIDepsVaultCloudAccountRoutesAfterMigration(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg := config.Config{DataDir: dir}
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	sealer, err := secrets.New(bytes.Repeat([]byte{9}, 32))
	require.NoError(t, err)
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-rtd-cloud", Name: "RTD cloud", Status: domain.EngagementActive,
		CreatedAt: now, UpdatedAt: now,
	}))
	const token = "rtd-cloud-wiring-token"
	deps := buildTestAPIDeps(t, cfg, st, sealer, token)
	migrated, err := st.IsCloudLegacyMigrated(ctx)
	require.NoError(t, err)
	require.True(t, migrated)
	ts := httptest.NewServer(api.New(deps).Handler())
	t.Cleanup(ts.Close)
	base := ts.URL + "/api/v1/engagements/eng-rtd-cloud/cloud/accounts"
	do := func(method, path string, body any) (int, []byte) {
		t.Helper()
		var reader io.Reader
		if body != nil {
			raw, merr := json.Marshal(body)
			require.NoError(t, merr)
			reader = bytes.NewReader(raw)
		}
		req, rerr := http.NewRequest(method, path, reader)
		require.NoError(t, rerr)
		req.Header.Set("Authorization", "Bearer "+token)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, derr := http.DefaultClient.Do(req)
		require.NoError(t, derr)
		defer resp.Body.Close()
		data, rerr := io.ReadAll(resp.Body)
		require.NoError(t, rerr)
		return resp.StatusCode, data
	}
	status, data := do(http.MethodPost, base, map[string]any{
		"provider": "aws", "account_id": "123456789012", "regions": []string{"us-east-1"},
	})
	require.Equal(t, http.StatusCreated, status, string(data))
	var created map[string]any
	require.NoError(t, json.Unmarshal(data, &created))
	accountID, _ := created["id"].(string)
	require.NotEmpty(t, accountID)
	status, data = do(http.MethodGet, base, nil)
	require.Equal(t, http.StatusOK, status, string(data))
	status, data = do(http.MethodDelete, base+"/"+accountID, nil)
	require.Equal(t, http.StatusNoContent, status, string(data))
}
