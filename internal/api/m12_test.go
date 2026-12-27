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

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/exfil"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/telemetrybridge"
	"pwnix/internal/vault"
)

type fakeM12CampaignJobs struct {
	payloads []engine.AutoCampaignJobPayload
}

func (f *fakeM12CampaignJobs) EnqueueAutoCampaign(_ context.Context, p engine.AutoCampaignJobPayload) (string, error) {
	f.payloads = append(f.payloads, p)
	return "job-camp-1", nil
}

type fakeM12VulnJobs struct {
	payloads []engine.VulnResearchJobPayload
}

func (f *fakeM12VulnJobs) EnqueueVulnResearch(_ context.Context, p engine.VulnResearchJobPayload) (string, error) {
	f.payloads = append(f.payloads, p)
	return "job-vuln-1", nil
}

type fakeM12ExploitJobs struct {
	payloads []engine.ExploitGenJobPayload
}

func (f *fakeM12ExploitJobs) EnqueueExploitGen(_ context.Context, p engine.ExploitGenJobPayload) (string, error) {
	f.payloads = append(f.payloads, p)
	return "job-exp-1", nil
}

type m12APIEnv struct {
	t      *testing.T
	ctx    context.Context
	ts     *httptest.Server
	st     *store.Store
	token  string
	now    time.Time
	sealer *secrets.Sealer
	arts   *artifacts.Store
	camp   *fakeM12CampaignJobs
	vuln   *fakeM12VulnJobs
	expl   *fakeM12ExploitJobs
	bridge *telemetrybridge.Bridge
}

func newM12APIEnv(t *testing.T, configure func(*Deps, *m12APIEnv)) *m12APIEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "m12api.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{9}, 32))
	require.NoError(t, err)
	token, err := LoadOrCreateToken(filepath.Join(dir, "auth.token"))
	require.NoError(t, err)
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts")}
	now := time.Date(2026, 12, 27, 22, 0, 0, 0, time.UTC)
	env := &m12APIEnv{t: t, ctx: ctx, st: st, token: token, now: now, sealer: sealer, arts: arts,
		camp: &fakeM12CampaignJobs{}, vuln: &fakeM12VulnJobs{}, expl: &fakeM12ExploitJobs{}}
	deps := Deps{Store: st, Sealer: sealer, Auth: NewAuth(token), Artifacts: arts, Now: func() time.Time { return now },
		M12CampaignJobs: env.camp, M12VulnResearchJobs: env.vuln, M12ExploitGenJobs: env.expl}
	if configure != nil {
		configure(&deps, env)
	}
	ts := httptest.NewServer(New(deps).Handler())
	t.Cleanup(ts.Close)
	env.ts = ts
	return env
}

func (e *m12APIEnv) do(method, path string, tok string, body any) (*http.Response, []byte) {
	e.t.Helper()
	var rdr *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		require.NoError(e.t, err)
		rdr = bytes.NewReader(raw)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req, err := http.NewRequest(method, e.ts.URL+path, rdr)
	require.NoError(e.t, err)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(e.t, err)
	defer resp.Body.Close()
	buf := new(bytes.Buffer)
	_, err = buf.ReadFrom(resp.Body)
	require.NoError(e.t, err)
	return resp, buf.Bytes()
}

func (e *m12APIEnv) seed() {
	e.t.Helper()
	now := e.now
	require.NoError(e.t, e.st.CreateEngagement(e.ctx, domain.Engagement{
		ID: "eng-m12", Name: "M12 API", Client: "owner", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(e.t, e.st.CreateRun(e.ctx, domain.Run{
		ID: "run-m12", EngagementID: "eng-m12", Goal: "apt", Origin: domain.OriginAPI,
		Status: domain.RunRunning, CreatedAt: now,
	}))
	require.NoError(e.t, e.st.CreateAPTCampaign(e.ctx, domain.APTCampaign{
		ID: "camp-m12", EngagementID: "eng-m12", Goal: "campaign goal",
		ProfileJSON: `{}`, Status: "running", BudgetJSON: `{}`, CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(e.t, e.st.CreateAPTCampaignStep(e.ctx, domain.APTCampaignStep{
		ID: "step-m12", CampaignID: "camp-m12", StepIndex: 0, Kind: "stealth", Status: "completed",
		OutputHash: "out", ApprovalID: "auto_profile", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(e.t, e.st.CreateAPTImplant(e.ctx, domain.APTImplant{
		ID: "imp-m12", EngagementID: "eng-m12", TargetID: "target-1", Platform: "linux", Architecture: "amd64",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(e.t, e.st.CreateAPTImplantSession(e.ctx, domain.APTImplantSession{
		ID: "sess-m12", ImplantID: "imp-m12", EngagementID: "eng-m12",
		SessionKeyHash: "SESSION-SECRET-HASH", Status: "open", SequenceHigh: 4, CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(e.t, e.st.CreateAPTPersistenceRecord(e.ctx, domain.APTPersistenceRecord{
		ID: "pers-m12", EngagementID: "eng-m12", ImplantID: "imp-m12", TargetID: "target-1",
		Technique: "T1543", ArtifactID: "art-p", Status: "installed", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(e.t, e.st.CreateAPTExfilJob(e.ctx, domain.APTExfilJob{
		ID: "job-exfil", EngagementID: "eng-m12", RunID: "run-m12", TargetID: "target-1",
		DestinationID: "dest-1", Status: "completed", TotalBytes: 32, ChunkCount: 1,
		ManifestSHA256: strings.Repeat("a", 64), CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(e.t, e.st.CreateAPTExfilChunk(e.ctx, domain.APTExfilChunk{
		ID: "chunk-1", JobID: "job-exfil", ChunkIndex: 0, SizeBytes: 32,
		SHA256: strings.Repeat("b", 64), CiphertextSHA256: strings.Repeat("c", 64),
		ArtifactID: "raw-artifact-id", Status: "sent", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(e.t, e.st.CreateAPTStealthAction(e.ctx, domain.APTStealthAction{
		ID: "stealth-m12", EngagementID: "eng-m12", ImplantID: "imp-m12", Class: "stealth_evasion",
		Action: "amsi_patch", Status: "reverted", ApprovalID: "auto_profile", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(e.t, e.st.CreateAPTVulnRun(e.ctx, domain.APTVulnRun{
		ID: "vrun-m12", EngagementID: "eng-m12", TargetID: "target-1", Status: "completed", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(e.t, e.st.CreateAPTExploitCandidate(e.ctx, domain.APTExploitCandidate{
		ID: "cand-m12", EngagementID: "eng-m12", VulnRunID: "vrun-m12", FindingID: "crash-1",
		Status: "candidate", Confidence: 0.9, ArtifactID: "art-c", CreatedAt: now, UpdatedAt: now,
	}))
}

func TestM12APIAuthStrictBoundsAndLists(t *testing.T) {
	env := newM12APIEnv(t, nil)
	env.seed()

	// All M12 routes require auth.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/engagements/eng-m12/m12/campaigns"},
		{http.MethodPost, "/api/v1/engagements/eng-m12/m12/campaigns"},
		{http.MethodGet, "/api/v1/engagements/eng-m12/m12/implants"},
		{http.MethodGet, "/api/v1/engagements/eng-m12/m12/implant-sessions"},
		{http.MethodGet, "/api/v1/engagements/eng-m12/m12/persistence"},
		{http.MethodGet, "/api/v1/engagements/eng-m12/m12/exfil-jobs"},
		{http.MethodGet, "/api/v1/engagements/eng-m12/m12/stealth-actions"},
		{http.MethodGet, "/api/v1/engagements/eng-m12/m12/vuln-runs"},
		{http.MethodGet, "/api/v1/engagements/eng-m12/m12/telemetry-sources"},
		{http.MethodGet, "/api/v1/m12/campaigns/camp-m12"},
		{http.MethodPost, "/api/v1/m12/campaigns/camp-m12/stop"},
		{http.MethodPost, "/api/v1/m12/exfil-jobs/job-exfil/decrypt"},
	} {
		resp, data := env.do(tc.method, tc.path, "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.method+" "+tc.path)
		require.Equal(t, "unauthorized", errorCode(t, data))
	}

	// Strict JSON and profile validation fail closed.
	resp, data := env.do(http.MethodPost, "/api/v1/engagements/eng-m12/m12/campaigns", env.token,
		map[string]any{"run_id": "run-m12", "profile": map[string]any{"goal": "x"}, "bogus": 1})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/eng-m12/m12/campaigns", env.token,
		map[string]any{"run_id": "run-m12", "profile": map[string]any{"goal": "x"}})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	profile := map[string]any{
		"goal": "complete objective", "allowed_action_classes": []string{"stealth_evasion"},
		"target_ids":      []string{"target-1"},
		"budgets":         map[string]any{"max_duration_seconds": 600, "max_actions": 5, "max_tokens": 100, "max_bytes": 1024, "max_hosts": 1},
		"retention_hours": 24, "kill_switch": true,
	}
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/eng-m12/m12/campaigns", env.token,
		map[string]any{"campaign_id": "camp-new", "run_id": "run-m12", "profile": profile})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	require.Len(t, env.camp.payloads, 1)
	require.Equal(t, "start", env.camp.payloads[0].Operation)
	require.Equal(t, "operator", env.camp.payloads[0].ConfirmedBy)
	require.Equal(t, "eng-m12", env.camp.payloads[0].EngagementID)

	// Campaign status/steps + control endpoints.
	resp, data = env.do(http.MethodGet, "/api/v1/m12/campaigns/camp-m12", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), "camp-m12")
	require.Contains(t, string(data), "step-m12")
	for _, op := range []string{"pause", "resume", "stop", "kill"} {
		resp, data = env.do(http.MethodPost, "/api/v1/m12/campaigns/camp-m12/"+op, env.token, nil)
		require.Equal(t, http.StatusAccepted, resp.StatusCode, op+": "+string(data))
	}
	last := env.camp.payloads[len(env.camp.payloads)-1]
	require.Equal(t, "stop", last.Operation)
	resp, data = env.do(http.MethodPost, "/api/v1/m12/campaigns/camp-m12/stop", env.token, map[string]any{"bogus": 1})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/m12/campaigns/missing/stop", env.token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	// Lists return metadata and never raw session key hashes or raw artifact links.
	for _, path := range []string{
		"/api/v1/engagements/eng-m12/m12/campaigns",
		"/api/v1/engagements/eng-m12/m12/implants",
		"/api/v1/engagements/eng-m12/m12/implant-sessions",
		"/api/v1/engagements/eng-m12/m12/persistence",
		"/api/v1/engagements/eng-m12/m12/exfil-jobs",
		"/api/v1/engagements/eng-m12/m12/stealth-actions",
		"/api/v1/engagements/eng-m12/m12/vuln-runs",
	} {
		resp, data = env.do(http.MethodGet, path, env.token, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, path+": "+string(data))
		require.NotContains(t, string(data), "SESSION-SECRET-HASH", path)
	}
	resp, data = env.do(http.MethodGet, "/api/v1/m12/exfil-jobs/job-exfil/chunks", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), "raw_data_link_gated")
	require.NotContains(t, string(data), "raw-artifact-id")
	resp, data = env.do(http.MethodGet, "/api/v1/m12/vuln-runs/vrun-m12/candidates", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), "cand-m12")
	// Decrypt requires configured service and explicit confirmation.
	resp, data = env.do(http.MethodPost, "/api/v1/m12/exfil-jobs/job-exfil/decrypt", env.token, map[string]any{"confirm": true})
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	// Strict telemetry create validation.
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/eng-m12/m12/telemetry-sources", env.token,
		map[string]any{"id": "ts-1", "kind": "file", "config_json": `{"path":"/tmp/x"}`, "bogus": 1})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
}

func TestM12APITelemetryCollectVulnResearchExploitJobsAndDecrypt(t *testing.T) {
	var logPath string
	env := newM12APIEnv(t, func(deps *Deps, env *m12APIEnv) {
		logPath = filepath.Join(t.TempDir(), "telemetry.jsonl")
		require.NoError(env.t, os.WriteFile(logPath, []byte(`{"channel":"winlog","event_id":"1","fields":{"k":"v"},"raw":"x"}`+"\n"), 0o600))
		red := vault.NewRedactor()
		deps.M12Exfil, _ = exfil.NewJobService(env.st, env.arts, env.sealer, func() time.Time { return env.now })
		env.bridge = &telemetrybridge.Bridge{Store: env.st, Redactor: red, Now: func() time.Time { return env.now }}
		deps.TelemetryBridge = env.bridge
	})
	env.seed()
	// Create + collect file telemetry source.
	resp, data := env.do(http.MethodPost, "/api/v1/engagements/eng-m12/m12/telemetry-sources", env.token,
		map[string]any{"id": "ts-file", "kind": "file", "config_json": `{"path":"` + logPath + `"}`})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/eng-m12/m12/telemetry-sources/ts-file/collect", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), "m9_detection_telemetry_jsonl")
	require.Contains(t, string(data), `"events":1`)
	// Disable/collect fails closed.
	resp, data = env.do(http.MethodPut, "/api/v1/engagements/eng-m12/m12/telemetry-sources/ts-file/enabled", env.token, map[string]any{"enabled": false})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/eng-m12/m12/telemetry-sources/ts-file/collect", env.token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// Vulnerability research enqueue validates strict request bounds.
	vrReq := map[string]any{
		"target_id": "target-1", "goal": "find bug", "engine": "libfuzzer", "language": "c",
		"entrypoint":   "parse_input",
		"source_files": []map[string]any{{"path": "a.c", "language": "c", "content": "int parse_input(void){return 0;}"}},
	}
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/eng-m12/m12/vulnresearch", env.token, vrReq)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	require.Len(t, env.vuln.payloads, 1)
	require.NotEmpty(t, env.vuln.payloads[0].Request)
	vrReq["bogus"] = true
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/eng-m12/m12/vulnresearch", env.token, vrReq)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// Exploit generation enqueue requires owned vuln run.
	expReq := map[string]any{
		"vuln_run_id": "vrun-m12", "target_id": "target-1", "fault_class": "heap-buffer-overflow",
		"platform": "linux", "arch": "amd64", "max_attempts": 3,
	}
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/eng-m12/m12/exploit-candidates", env.token, expReq)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	require.Len(t, env.expl.payloads, 1)
	expReq["vuln_run_id"] = "missing-run"
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/eng-m12/m12/exploit-candidates", env.token, expReq)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	// Decrypt requires confirmation and returns conflict for non-completed job.
	resp, data = env.do(http.MethodPost, "/api/v1/m12/exfil-jobs/job-exfil/decrypt", env.token, map[string]any{"confirm": false})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/m12/exfil-jobs/job-exfil/decrypt", env.token, map[string]any{"confirm": true, "bogus": 1})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/m12/exfil-jobs/missing/decrypt", env.token, map[string]any{"confirm": true})
	require.NotEqual(t, http.StatusOK, resp.StatusCode, string(data))
}
