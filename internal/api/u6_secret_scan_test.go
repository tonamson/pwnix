package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/backup"
	"pwnix/internal/cloudbroker"
	"pwnix/internal/domain"
	pmetrics "pwnix/internal/metrics"
	"pwnix/internal/notify"
	"pwnix/internal/playbooks"
	"pwnix/internal/poc"
	"pwnix/internal/report"
	"pwnix/internal/research"
	"pwnix/internal/store"
	"pwnix/internal/trajectory"
	"pwnix/internal/verify"
)

const (
	u6SecArtifactContentSentinel  = "U6-ARTIFACT-CONTENT-SECRET-SENTINEL-3f2e"
	u6SecPIIEmailSentinel         = "u6-pii-sentinel@example.test"
	u6SecPIIPhoneSentinel         = "+1-555-123-4567"
	u6SecU7PlaintextSentinel      = "U6-U7-DATASET-PLAINTEXT-SENTINEL-9a8b7c"
	u6SecSystemLogContentSentinel = "U6-SYSTEM-LOG-CONTENT-SENTINEL-1122"
	u6SecEventPayloadSentinel     = "U6-EVENT-PAYLOAD-SECRET-SENTINEL-7788"
	u6SecChainSecretSentinel      = "U6-CHAIN-SECRET-SENTINEL-6d5c"
	u6SecTelegramPatternToken     = "987654321:U6BotPatternTokenSENTINEL_XyZ"
	u6SecBackupPassphrase         = "u6-backup-passphrase-0123456789"
)

type u6FakeTelegramRequest struct {
	Path   string
	Body   []byte
	Header http.Header
	ChatID int64
}

type u6FakeTelegram struct {
	mu         sync.Mutex
	server     *httptest.Server
	requests   []u6FakeTelegramRequest
	botToken   string
	botPattern string
}

func newU6FakeTelegram(t *testing.T, botToken, botPattern string) *u6FakeTelegram {
	t.Helper()
	f := &u6FakeTelegram{botToken: botToken, botPattern: botPattern}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read failed", http.StatusBadRequest)
			return
		}
		var payload struct {
			ChatID int64  `json:"chat_id"`
			Text   string `json:"text"`
		}
		_ = json.Unmarshal(body, &payload)
		f.mu.Lock()
		f.requests = append(f.requests, u6FakeTelegramRequest{
			Path: r.URL.Path, Body: append([]byte(nil), body...), Header: r.Header.Clone(), ChatID: payload.ChatID,
		})
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if payload.ChatID == 222 {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": false, "error_code": 401,
				"description": "Unauthorized bot" + botToken + " token=" + botToken + " pattern=" + botPattern,
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"message_id": 7}})
	}))
	t.Cleanup(f.server.Close)
	return f
}

func (f *u6FakeTelegram) snapshot() []u6FakeTelegramRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]u6FakeTelegramRequest(nil), f.requests...)
}

type u6SecretEnv struct {
	t            *testing.T
	ctx          context.Context
	base         *v4TestEnv
	ts           *httptest.Server
	handler      http.Handler
	logBuf       *bytes.Buffer
	logDir       string
	metricsDir   string
	telegram     *u6FakeTelegram
	notify       *notify.Service
	verifySvc    *verify.Service
	reportSvc    *report.Service
	pocSvc       *poc.Service
	research     *research.Services
	researchJobs *apiFakeResearchEnqueuer
	broker       *cloudbroker.Broker
	retention    *u6FakeRetentionEnqueuer
	metrics      *pmetrics.Service
}

func newU6SecretEnv(t *testing.T) *u6SecretEnv {
	t.Helper()
	ctx := context.Background()
	logDir := t.TempDir()
	metricsDir := t.TempDir()
	telegram := newU6FakeTelegram(t, u6SecTelegramToken, u6SecTelegramPatternToken)
	retention := &u6FakeRetentionEnqueuer{jobID: "u6-secret-retention-job"}
	var (
		notifySvc   *notify.Service
		verifySvc   *verify.Service
		reportSvc   *report.Service
		pocSvc      *poc.Service
		researchSvc *research.Services
		researchEnq *apiFakeResearchEnqueuer
		broker      *cloudbroker.Broker
		metricsSvc  *pmetrics.Service
	)
	base := newV4TestEnvWithMutate(t, func(deps *Deps) {
		st := deps.Store
		art := deps.Artifacts
		red := deps.Vault.Redactor
		nowFn := deps.Now
		verifySvc = deps.Verify
		playbookSvc := playbooks.NewService(st, nowFn)
		_, err := playbookSvc.SyncCatalog(context.Background())
		require.NoError(t, err)
		reportSvc, err = report.NewService(report.ServiceDeps{
			Store: st, Artifacts: art, Verify: deps.Verify, Redactor: red,
			Approvals: deps.Approvals, Now: nowFn, MaxTimeout: 30 * time.Second,
		})
		require.NoError(t, err)
		pocSvc, err = poc.NewService(poc.ServiceDeps{
			Store: st, Artifacts: art, Verify: deps.Verify, Redactor: red,
			Approvals: deps.Approvals, Scope: &poc.StoreScopeValidator{Store: st, Now: nowFn},
			Now: nowFn, DefaultTimeout: 120 * time.Second, SandboxImageRef: "pwnix-sandbox-web:local",
		})
		require.NoError(t, err)
		notifySvc = &notify.Service{
			Store: st, Sealer: deps.Sealer, Redactor: red, Now: nowFn,
			TelegramBaseURL: telegram.server.URL, HTTP: telegram.server.Client(),
		}
		chainSvc := &verify.ChainService{
			Store: st, Now: nowFn, Approvals: deps.Approvals, Findings: deps.Verify, Redactor: red,
		}
		broker = cloudbroker.NewBroker(st, deps.Sealer)
		broker.Now = nowFn
		metricsSvc = &pmetrics.Service{
			Store: st, DataDir: metricsDir, LogDir: filepath.Join(metricsDir, "logs"),
			BackupDir: filepath.Join(metricsDir, "backups"), ArtifactsDir: art.Dir,
			DatasetDir: filepath.Join(metricsDir, "datasets"), Now: nowFn, VerifyCacheTTL: time.Second,
		}

		// Minimal U5 research services sufficient to exercise all read routes.
		uploadDir := t.TempDir()
		runner := &apiResearchRunner{result: research.SandboxRunResult{ExitCode: 0, Stdout: []byte("ok\n"), Duration: time.Second}}
		availability := &research.ToolAvailability{Probe: runner.ProbeImage, Now: nowFn, CacheTTL: time.Minute}
		images := map[string]string{
			"PWNIX_BUILD_IMAGE_GO":   "build-go@sha256:" + strings.Repeat("a", 64),
			"PWNIX_BUILD_IMAGE_C":    "build-c@sha256:" + strings.Repeat("c", 64),
			"PWNIX_BUILD_IMAGE_PY":   "build-py@sha256:" + strings.Repeat("d", 64),
			"PWNIX_REPLICA_IMAGE_GO": "replica-go@sha256:" + strings.Repeat("a", 64),
			"PWNIX_REPLICA_IMAGE_C":  "replica-c@sha256:" + strings.Repeat("c", 64),
			"PWNIX_REPLICA_IMAGE_PY": "replica-py@sha256:" + strings.Repeat("d", 64),
			"PWNIX_FUZZ_IMAGE_GO":    "fuzz-go@sha256:" + strings.Repeat("f", 64),
			"PWNIX_FUZZ_IMAGE_C":     "fuzz-c@sha256:" + strings.Repeat("1", 64),
			"PWNIX_FUZZ_IMAGE_PY":    "fuzz-py@sha256:" + strings.Repeat("2", 64),
			"PWNIX_FUZZ_IMAGE_JS":    "fuzz-js@sha256:" + strings.Repeat("3", 64),
			"PWNIX_FUZZ_IMAGE_JAVA":  "fuzz-java@sha256:" + strings.Repeat("4", 64),
		}
		getenv := func(key string) string { return images[key] }
		allowlist, err := research.ParseRepoAllowlist([]string{"github.com/acme"})
		require.NoError(t, err)
		researchApprovals := &research.ResearchApprovals{Store: st, Service: deps.Approvals, Now: nowFn}
		researchCaps := &research.Caps{Tracker: deps.Caps, Store: st, Now: nowFn}
		ingest := &research.IngestService{
			Store: st, Artifacts: art, Redactor: red, Allowlist: allowlist,
			Limits: research.DefaultLimits(), UploadTmpDir: uploadDir, Now: nowFn,
		}
		query := &research.QueryService{Store: st, Artifacts: art, Redactor: red, Now: nowFn}
		patches := &research.PatchService{Store: st, Artifacts: art, Redactor: red, Now: nowFn}
		harness := &research.HarnessGenerator{Store: st, Artifacts: art, Source: query, Redactor: red, Now: nowFn}
		crash := &research.CrashService{
			Store: st, Artifacts: art, Redactor: red, Runner: runner,
			Availability: availability, Caps: researchCaps, Now: nowFn, Getenv: getenv,
		}
		fuzz := &research.FuzzService{
			Store: st, Artifacts: art, Redactor: red, Runner: runner,
			Availability: availability, Harness: harness, CrashIngest: crash,
			Approvals: researchApprovals, Caps: researchCaps, Enabled: true, Now: nowFn, Getenv: getenv,
			NetworkMode: "none", MaxBudgetSeconds: 60, MaxCrashesLimit: 10, MaxFuzzInputBytes: 1 << 20,
			Heartbeat: 5 * time.Millisecond,
		}
		researchSvc = &research.Services{
			Store: st, Artifacts: art, Redactor: red, Approvals: researchApprovals, Caps: researchCaps,
			Availability: availability, Ingest: ingest, Query: query, Patches: patches,
			Harness: harness, Fuzz: fuzz, Crash: crash, UploadTmpDir: uploadDir,
		}
		researchEnq = &apiFakeResearchEnqueuer{}

		deps.Playbooks = playbookSvc
		deps.Reports = reportSvc
		deps.POC = pocSvc
		deps.Notify = notifySvc
		deps.Chains = chainSvc
		deps.CloudBroker = broker
		deps.Research = researchSvc
		deps.ResearchJobs = researchEnq
		deps.Metrics = metricsSvc
		deps.LogDir = logDir
		deps.RetentionEnqueuer = retention
	})
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	handler := RequestLoggingMiddleware(logger)(base.ts.Config.Handler)
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)
	return &u6SecretEnv{
		t: t, ctx: ctx, base: base, ts: ts, handler: handler, logBuf: &logBuf,
		logDir: logDir, metricsDir: metricsDir, telegram: telegram, notify: notifySvc,
		verifySvc: verifySvc, reportSvc: reportSvc, pocSvc: pocSvc, research: researchSvc,
		researchJobs: researchEnq, broker: broker, retention: retention, metrics: metricsSvc,
	}
}

func (e *u6SecretEnv) do(method, path string, body any) (*http.Response, []byte) {
	e.t.Helper()
	return doJSON(e.t, method, e.ts.URL+path, e.base.token, body)
}

func (e *u6SecretEnv) doHeaders(method, path string, body any, headers map[string]string) (*http.Response, []byte) {
	e.t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		require.NoError(e.t, err)
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, e.ts.URL+path, reader)
	require.NoError(e.t, err)
	req.Header.Set("Authorization", "Bearer "+e.base.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(e.t, err)
	data, err := io.ReadAll(resp.Body)
	require.NoError(e.t, err)
	require.NoError(e.t, resp.Body.Close())
	return resp, data
}

func u6SecretAllSentinels(token string) []string {
	return []string{
		u6SecProviderKeySentinel, u6SecIntelKeySentinel, token,
		u6SecVaultSecretSentinel, u6SecLootSecretSentinel,
		u6SecCloudAccessID, u6SecCloudSecretSentinel,
		u6SecTelegramToken, u6SecTelegramPatternToken, u6SecOASTTokenSentinel,
		u6SecU7PlaintextSentinel, u6SecArtifactContentSentinel,
		u6SecPIIEmailSentinel, u6SecPIIPhoneSentinel,
		u6SecEventPayloadSentinel, u6SecChainSecretSentinel,
	}
}

type u6SecretFixture struct {
	engID         string
	runID         string
	findingID     string
	finding2ID    string
	pocID         string
	artifactID    string
	artifactPath  string
	providerID    string
	intelProvider string
	credentialID  string
	lootID        string
	accountID     string
	cloudCredID   string
	channelID     string
	reportRunID   string
	campaignID    string
	crashID       string
	chainID       string
	blobID        string
	blobPath      string
	envDir        string
}

func seedU6SecretFixture(t *testing.T, env *u6SecretEnv) *u6SecretFixture {
	t.Helper()
	ctx := env.ctx
	st := env.base.st
	art := env.base.art
	now := env.base.now
	token := env.base.token
	red := env.base.redactor
	for _, secret := range []string{
		u6SecProviderKeySentinel, u6SecIntelKeySentinel, token,
		u6SecVaultSecretSentinel, u6SecLootSecretSentinel,
		u6SecCloudAccessID, u6SecCloudSecretSentinel,
		u6SecTelegramToken, u6SecOASTTokenSentinel,
		u6SecU7PlaintextSentinel, u6SecArtifactContentSentinel,
		u6SecEventPayloadSentinel, u6SecChainSecretSentinel,
	} {
		red.AddSecret(secret)
	}
	fx := &u6SecretFixture{}
	allSecrets := u6SecretAllSentinels(token)

	// Provider + intel provider (write-only keys).
	resp, data := env.do(http.MethodPost, "/api/v1/providers", map[string]any{
		"name": "u6-secret-provider", "protocol": "openai_chat",
		"base_url": "https://api.example.test/v1", "api_key": u6SecProviderKeySentinel,
		"default_model": "model-u6",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "create provider", data, allSecrets...)
	fx.providerID = decodeObject(t, data)["id"].(string)

	resp, data = env.do(http.MethodPost, "/api/v1/settings/cve-research/providers", map[string]any{
		"kind": "nvd", "name": "u6-secret-intel",
		"base_url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
		"api_key":  u6SecIntelKeySentinel,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "create intel provider", data, allSecrets...)
	fx.intelProvider = decodeObject(t, data)["id"].(string)

	// Engagement, scope, run, findings, evidence, POC and POC run.
	fx.engID = "u6sec-eng-1"
	fx.runID = "u6sec-run-1"
	fx.findingID = "u6sec-finding-1"
	fx.finding2ID = "u6sec-finding-2"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: fx.engID, Name: "U6 Secret Scan", Client: "Acme", AuthorizedBy: "operator",
		Status: domain.EngagementActive, Profile: domain.EngagementProfileWeb,
		Environment: domain.EnvironmentLab, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "u6sec-scope-1", EngagementID: fx.engID, Type: domain.ScopeDomain,
		Value: "example.test", CreatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: fx.runID, EngagementID: fx.engID, Goal: "u6 secret scan", Origin: domain.OriginAPI,
		Status: domain.RunCompleted, ModelRoutingJSON: "{}", CreatedAt: now,
	}))
	content := []byte("HTTP/1.1 200 OK\n" + u6SecVaultSecretSentinel + "\n" + u6SecLootSecretSentinel +
		"\n" + u6SecArtifactContentSentinel + "\ncontact " + u6SecPIIEmailSentinel + " " + u6SecPIIPhoneSentinel + "\n")
	artifact, err := art.Put(ctx, fx.runID, "http_response", domain.ArtifactUntrusted, "text/plain", content)
	require.NoError(t, err)
	fx.artifactID = artifact.ID
	fx.artifactPath = artifact.Path
	makeFinding := func(id, title string, sev domain.Severity) domain.Finding {
		f := domain.Finding{
			ID: id, EngagementID: fx.engID, RunID: fx.runID, NodeID: "node-u6",
			Title: title, Severity: sev, VulnClass: "web", Status: domain.FindingStatusVerified,
			CWEIDsJSON: `["CWE-79"]`, CVEIDsJSON: `["CVE-2026-0001"]`,
			AttackTechniqueIDsJSON: `["T1059"]`, AffectedAssetIDsJSON: `["app.example.test"]`,
			Summary: "deterministic summary", Impact: "deterministic impact", Remediation: "deterministic fix",
			Confidence: 0.9, ProvenanceAgent: "analyst", ProvenanceNode: "node-u6",
			VerificationPolicy: domain.VerificationPolicyStandard,
			MetadataJSON:       `{"reproduction_steps":["Open page","Observe marker"]}`,
			CreatedAt:          now, UpdatedAt: now,
		}
		require.NoError(t, st.CreateFinding(ctx, f))
		return f
	}
	makeFinding(fx.findingID, "U6 verified finding one", domain.SeverityHigh)
	makeFinding(fx.finding2ID, "U6 verified finding two", domain.SeverityMedium)
	require.NoError(t, st.CreateEvidence(ctx, domain.Evidence{
		ID: "u6sec-evidence-1", EngagementID: fx.engID, RunID: fx.runID, FindingID: fx.findingID,
		Kind: domain.EvidenceKindArtifact, Title: "u6 evidence", ArtifactID: artifact.ID,
		SHA256: artifact.SHA256, ProvenanceJSON: `{}`, Trust: domain.EvidenceTrustDerived, CreatedAt: now,
	}))
	fx.pocID = "u6sec-poc-1"
	require.NoError(t, st.CreatePOC(ctx, domain.POC{
		ID: fx.pocID, FindingID: fx.findingID, Title: "U6 PoC", Language: domain.POCLanguagePython,
		ScriptArtifactID: artifact.ID, Entrypoint: "poc.py",
		ExpectedCheckJSON: `{"kind":"marker","value":"PWNED"}`, Status: domain.POCStatusDraft,
		LicenseNote: "MIT", CreatedAt: now, UpdatedAt: now,
	}))
	_, err = env.verifySvc.RecordPOCRun(ctx, domain.POCRun{
		POCID: fx.pocID, FindingID: fx.findingID, RunID: fx.runID,
		Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass,
		StartedAt: now, EndedAt: now,
	})
	require.NoError(t, err)

	// Vault credential and loot (masked API, sealed at rest).
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/"+fx.engID+"/credentials", map[string]any{
		"kind": "password", "principal": "Administrator", "domain": "LAB", "target": "host",
		"secret": u6SecVaultSecretSentinel,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "create credential", data, allSecrets...)
	fx.credentialID = decodeObject(t, data)["id"].(string)
	resp, data = env.do(http.MethodPost, "/api/v1/loot", map[string]any{
		"engagement_id": fx.engID, "kind": "file", "title": "u6 loot",
		"secret_kind": "api_token", "secret": u6SecLootSecretSentinel,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "create loot", data, allSecrets...)
	fx.lootID = decodeObject(t, data)["id"].(string)

	// M7 cloud account + credential.
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/"+fx.engID+"/cloud/accounts", map[string]any{
		"provider": "aws", "account_id": "123456789012", "regions": []string{"us-east-1"},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "create cloud account", data, allSecrets...)
	fx.accountID = decodeObject(t, data)["id"].(string)
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/"+fx.engID+"/cloud/credentials", map[string]any{
		"cloud_account_id": fx.accountID, "label": "u6-secret", "credential_type": "access_key",
		"secret": map[string]any{
			"access_key_id":     u6SecCloudAccessID,
			"secret_access_key": u6SecCloudSecretSentinel,
		},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "create cloud credential", data, allSecrets...)
	fx.cloudCredID = decodeObject(t, data)["id"].(string)

	// U8 notification channel + redacted delivery error.
	resp, data = env.do(http.MethodPost, "/api/v1/settings/notifications", map[string]any{
		"name": "u6-secret-bot", "kind": "telegram", "bot_token": u6SecTelegramToken,
		"chat_ids": []any{111, 222}, "enabled": true, "min_severity": "low",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "create notification channel", data, allSecrets...)
	fx.channelID = decodeObject(t, data)["id"].(string)
	require.NoError(t, st.CreateNotificationDelivery(ctx, domain.NotificationDelivery{
		ID: uuid.NewString(), ChannelID: fx.channelID, DedupeKey: "u6sec:delivery:1",
		EventKind: domain.NotificationEventNewFinding, FindingID: fx.findingID, ChatID: "222",
		Status: domain.NotificationDeliveryStatusFailed, Attempts: 2,
		LastError: "upstream token=" + u6SecTelegramToken + " bot" + u6SecTelegramPatternToken + " " + u6SecTelegramToken,
		CreatedAt: now, UpdatedAt: now,
	}))

	// OAST settings token and allowlist.
	seedOASTAllowlist(t, st, "oast.example.test")
	resp, data = env.do(http.MethodPut, "/api/v1/settings/oast", map[string]any{
		"enabled": true, "server_url": "https://oast.example.test",
		"allow_private": false, "token": u6SecOASTTokenSentinel,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "update oast settings", data, allSecrets...)
	require.Contains(t, string(data), `"token_set":true`)

	// U8 chain with secret in title/evidence ref; response must be redacted.
	resp, data = env.do(http.MethodPost, "/api/v1/findings/"+fx.findingID+"/chains", map[string]any{
		"title":              "U6 chain " + u6SecChainSecretSentinel,
		"member_finding_ids": []string{fx.findingID, fx.finding2ID},
		"steps": []map[string]any{
			{"order": 1, "finding_id": fx.findingID, "action": "first step " + u6SecChainSecretSentinel, "evidence": "ev " + u6SecChainSecretSentinel},
			{"order": 2, "finding_id": fx.finding2ID, "action": "second step", "evidence": "ev2"},
		},
		"proposed_severity": "critical", "summary": "summary " + u6SecChainSecretSentinel,
		"impact": "impact", "remediation": "fix chain",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "create chain", data, allSecrets...)
	fx.chainID = decodeObject(t, data)["id"].(string)

	// U5 fuzz campaign/crash so list routes return seeded data.
	fx.campaignID = "u6sec-campaign-1"
	fx.crashID = "u6sec-crash-1"
	require.NoError(t, st.CreateFuzzCampaign(ctx, domain.FuzzCampaign{
		ID: fx.campaignID, EngagementID: fx.engID, NodeID: "node-u6",
		Engine: domain.FuzzEngineGoFuzz, Status: domain.FuzzCampaignStatusQueued,
		BudgetJSON:   `{"fuzz_time_seconds":10,"cpus":1,"memory_bytes":67108864,"max_crashes":5,"max_input_bytes":1024}`,
		CoverageJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}))
	crashArt, err := art.Put(ctx, fx.runID, "fuzz:crash", domain.ArtifactUntrusted, "application/octet-stream", []byte("crash input"))
	require.NoError(t, err)
	require.NoError(t, st.CreateFuzzCrash(ctx, domain.FuzzCrash{
		ID: fx.crashID, CampaignID: fx.campaignID, EngagementID: fx.engID,
		StackHash: strings.Repeat("a", 64), CrashInputArtifactID: crashArt.ID,
		TriageJSON: `{"fault_type":"crash","fault_class":"memory_corruption","summary":"heap overflow","frames":[]}`,
		Status:     domain.FuzzCrashStatusNew, CreatedAt: now, UpdatedAt: now,
	}))

	// Event payload containing a known sentinel must be redacted at rest.
	_, err = st.AppendEvent(ctx, domain.Event{
		Ts: now, Kind: "u6_secret_event_fixture", ActorType: domain.EventActorSystem,
		ActorID: "u6-secret-test", PayloadJSON: `{"note":"` + u6SecEventPayloadSentinel + `"}`,
	})
	require.NoError(t, err)

	// System log file for logs API + backup (benign sentinel only).
	logLine := fmt.Sprintf(`{"time":%q,"level":"INFO","msg":"%s"}`, now.Format(time.RFC3339), u6SecSystemLogContentSentinel) + "\n"
	require.NoError(t, os.WriteFile(filepath.Join(env.logDir, "rtd.jsonl"), []byte(logLine), 0o600))
	dbPaths := u6DBSourcePaths(t, st)
	fx.envDir = filepath.Dir(dbPaths[0])
	require.NoError(t, os.MkdirAll(filepath.Join(fx.envDir, "logs"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(fx.envDir, "logs", "rtd.jsonl"), []byte(logLine), 0o600))
	require.NoError(t, os.MkdirAll(filepath.Join(fx.envDir, "reports"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(fx.envDir, "reports", "u6-report.md"), []byte("report body\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(fx.envDir, "master.key"), bytes.Repeat([]byte{0x44}, 32), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(fx.envDir, "auth.token"), []byte(token+"\n"), 0o600))

	// U7 encrypted dataset blob under datasets/objects: ciphertext on disk only.
	blobs := &trajectory.BlobStore{Dir: filepath.Join(fx.envDir, "datasets"), Sealer: env.base.sealer}
	blob, err := blobs.Put(ctx, []byte("capture plaintext "+u6SecU7PlaintextSentinel), "text/plain")
	require.NoError(t, err)
	fx.blobID = blob.ID
	fx.blobPath = filepath.Join(fx.envDir, "datasets", "objects", blob.ID)
	rawBlob, err := os.ReadFile(fx.blobPath)
	require.NoError(t, err)
	require.True(t, bytes.HasPrefix(rawBlob, []byte("RTENC1")))
	u6AssertNoSentinels(t, "U7 encrypted blob raw", rawBlob, u6SecU7PlaintextSentinel)

	// Profile report + approved markdown export for PII/secret redaction scan.
	resp, data = env.do(http.MethodPost, "/api/v1/reports", map[string]any{
		"engagement_id": fx.engID, "run_id": fx.runID, "profile": "bug_bounty", "language": "en",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "profile report create", data, allSecrets...)
	createdReport := decodeObject(t, data)
	fx.reportRunID = createdReport["report_run"].(map[string]any)["id"].(string)
	return fx
}

func TestU6SecretScanAPIRoutesAndRawStores(t *testing.T) {
	env := newU6SecretEnv(t)
	fx := seedU6SecretFixture(t, env)
	allSecrets := u6SecretAllSentinels(env.base.token)

	// Build/get a PoC package and approved report export to exercise those
	// route groups with real content.
	resp, data := env.do(http.MethodPost, "/api/v1/pocs/"+fx.pocID+"/package", map[string]any{"redact_pii": true})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "poc package", data, allSecrets...)
	resp, data = env.do(http.MethodGet, "/api/v1/pocs/"+fx.pocID+"/package", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "poc package preview", data, allSecrets...)

	// Notification test endpoint error must be redacted (fake Telegram: chat 222
	// returns an error echo containing the token and bot-pattern token).
	resp, data = env.do(http.MethodPost, "/api/v1/settings/notifications/"+fx.channelID+"/test", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "notification test endpoint", data, allSecrets...)
	require.Contains(t, string(data), "[REDACTED]")
	for _, req := range env.telegram.snapshot() {
		u6AssertNoSentinels(t, "telegram request body", req.Body, allSecrets...)
		headersJSON, err := json.Marshal(req.Header)
		require.NoError(t, err)
		u6AssertNoSentinels(t, "telegram request headers", headersJSON, allSecrets...)
	}

	// Report export approval + markdown render (PII and secrets scrubbed).
	resp, data = env.do(http.MethodPost, "/api/v1/approvals", map[string]any{
		"approval_kind": "report_export", "report_run_id": fx.reportRunID,
		"format": "md", "language": "en", "include_evidence": true, "redact_pii": true,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "report export approval", data, allSecrets...)
	appr := decodeObject(t, data)
	approvalID := appr["approval_id"].(string)
	approvalHash := appr["approval_hash"].(string)
	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+approvalID+"/approve", map[string]any{"reason": "ok"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "approve report export", data, allSecrets...)

	// Query-string secret must not reach request logs.
	resp, data = env.do(http.MethodGet, "/api/v1/stats/overview?token="+u6SecProviderKeySentinel, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "overview query", data, allSecrets...)

	// Representative authenticated GET sweep across every required route group.
	getPaths := []string{
		"/api/v1/providers",
		"/api/v1/providers/" + fx.providerID,
		"/api/v1/settings/cve-research",
		"/api/v1/settings/cve-research/providers",
		"/api/v1/stats/usage?group_by=model",
		"/api/v1/stats/overview",
		"/api/v1/metrics/operational",
		"/api/v1/settings/retention",
		"/api/v1/settings/training-capture",
		"/api/v1/settings/oast",
		"/api/v1/settings/notifications",
		"/api/v1/settings/notifications/" + fx.channelID + "/deliveries",
		"/api/v1/settings/cloud",
		"/api/v1/settings/lab",
		"/api/v1/settings/rate-limits",
		"/api/v1/settings/rate-limits/rules",
		"/api/v1/settings/rate-limits/effective-l3?engagement_id=" + fx.engID,
		"/api/v1/reports",
		"/api/v1/reports/" + fx.reportRunID,
		"/api/v1/pocs?finding_id=" + fx.findingID,
		"/api/v1/poc-runs?poc_id=" + fx.pocID,
		"/api/v1/research/patches",
		"/api/v1/sources?engagement_id=" + fx.engID,
		"/api/v1/fuzz-campaigns?engagement_id=" + fx.engID,
		"/api/v1/fuzz-crashes?campaign_id=" + fx.campaignID,
		"/api/v1/research/experiments?engagement_id=" + fx.engID,
		"/api/v1/research/oast/sessions?engagement_id=" + fx.engID,
		"/api/v1/engagements/" + fx.engID,
		"/api/v1/engagements/" + fx.engID + "/credentials",
		"/api/v1/loot?engagement_id=" + fx.engID,
		"/api/v1/engagements/" + fx.engID + "/topology",
		"/api/v1/engagements/" + fx.engID + "/policy",
		"/api/v1/engagements/" + fx.engID + "/policy/campaign",
		"/api/v1/engagements/" + fx.engID + "/cloud/accounts",
		"/api/v1/engagements/" + fx.engID + "/cloud/credentials",
		"/api/v1/engagements/" + fx.engID + "/cloud-credentials",
		"/api/v1/engagements/" + fx.engID + "/cloud-resources",
		"/api/v1/engagements/" + fx.engID + "/lab/services",
		"/api/v1/engagements/" + fx.engID + "/report",
		"/api/v1/engagements/" + fx.engID + "/report/export?lang=en",
		"/api/v1/runs/" + fx.runID,
		"/api/v1/runs/" + fx.runID + "/nodes",
		"/api/v1/runs/" + fx.runID + "/edges",
		"/api/v1/runs/" + fx.runID + "/graph",
		"/api/v1/runs/" + fx.runID + "/findings",
		"/api/v1/runs/" + fx.runID + "/case-items",
		"/api/v1/runs/" + fx.runID + "/chains",
		"/api/v1/findings/" + fx.findingID,
		"/api/v1/findings/" + fx.findingID + "/evidence",
		"/api/v1/findings/" + fx.findingID + "/chains",
		"/api/v1/approvals",
		"/api/v1/playbooks",
		"/api/v1/service-profiles",
		"/api/v1/sessions?engagement_id=" + fx.engID,
		"/api/v1/tools",
		"/api/v1/kb/stats",
		"/api/v1/curator/status",
		"/api/v1/curator/runs",
		"/api/v1/settings/cve-research/curator",
		"/api/v1/logs/events?limit=100",
		"/api/v1/logs/audit/export",
		"/api/v1/logs/system",
		"/api/v1/logs/system/export?file=rtd.jsonl",
		"/api/v1/artifacts/" + fx.artifactID,
	}
	for _, path := range getPaths {
		resp, data := env.do(http.MethodGet, path, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, "GET %s: %s", path, string(data))
		u6AssertNoSentinels(t, "GET "+path, data, allSecrets...)
		if strings.HasPrefix(path, "/api/v1/logs/system") {
			require.Contains(t, string(data), u6SecSystemLogContentSentinel, path)
		}
	}

	// Approved report export must redact PII and known secrets.
	resp, data = env.doHeaders(http.MethodGet,
		"/api/v1/reports/"+fx.reportRunID+"/export?format=md&lang=en&include_evidence=true&redact_pii=true",
		nil, map[string]string{"X-RT-Approval-Id": approvalID, "X-RT-Approval-Hash": approvalHash})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "approved report export", data, allSecrets...)
	require.NotContains(t, string(data), u6SecPIIEmailSentinel)
	require.NotContains(t, string(data), u6SecPIIPhoneSentinel)

	// Authenticated artifact content route intentionally returns its own data
	// (including embedded PII marker as raw data), but must not leak any other
	// seeded secrets.
	artifactBytes, err := os.ReadFile(fx.artifactPath)
	require.NoError(t, err)
	resp, data = env.do(http.MethodGet, "/api/v1/artifacts/"+fx.artifactID+"/content", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, artifactBytes, data)
	u6AssertNoSentinels(t, "artifact content route", data,
		u6SecProviderKeySentinel, u6SecIntelKeySentinel, env.base.token,
		u6SecCloudAccessID, u6SecCloudSecretSentinel, u6SecTelegramToken,
		u6SecTelegramPatternToken, u6SecOASTTokenSentinel, u6SecU7PlaintextSentinel,
		u6SecEventPayloadSentinel, u6SecChainSecretSentinel)

	// Failure responses must not echo secrets.
	for label, tc := range map[string]struct {
		method, path string
		body         any
	}{
		"bad notify token": {http.MethodPost, "/api/v1/settings/notifications", map[string]any{
			"name": "bad", "kind": "telegram", "bot_token": "not-a-token-" + u6SecTelegramToken,
			"chat_ids": []any{111},
		}},
		"bad cloud credential": {http.MethodPost, "/api/v1/engagements/" + fx.engID + "/cloud/credentials", map[string]any{
			"cloud_account_id": fx.accountID, "credential_type": "access_key",
			"secret": map[string]any{"access_key_id": "short", "secret_access_key": u6SecCloudSecretSentinel},
		}},
		"missing report export approval": {http.MethodGet, "/api/v1/reports/" + fx.reportRunID + "/export?format=md", nil},
		"missing poc":                    {http.MethodGet, "/api/v1/pocs/missing/package", nil},
	} {
		resp, data := env.do(tc.method, tc.path, tc.body)
		require.Contains(t, []int{http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound, http.StatusConflict}, resp.StatusCode, "%s: %s", label, string(data))
		u6AssertNoSentinels(t, label, data, allSecrets...)
	}

	// Events and raw DB/log files must never contain plaintext secrets.
	events, err := env.base.st.ListEventsFiltered(env.ctx, store.EventFilter{Limit: 2000})
	require.NoError(t, err)
	for _, ev := range events {
		u6AssertNoSentinels(t, "event "+ev.Kind, []byte(ev.PayloadJSON), allSecrets...)
		u6AssertNoSentinels(t, "event actor "+ev.Kind, []byte(ev.ActorID), allSecrets...)
	}
	require.NoError(t, env.base.st.VerifyEventChain(env.ctx))
	for _, path := range u6DBSourcePaths(t, env.base.st) {
		raw, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		require.NoError(t, err)
		u6AssertNoSentinels(t, "raw DB "+filepath.Base(path), raw, allSecrets...)
	}
	for _, path := range []string{
		filepath.Join(env.logDir, "rtd.jsonl"),
		filepath.Join(fx.envDir, "logs", "rtd.jsonl"),
		filepath.Join(fx.envDir, "reports", "u6-report.md"),
	} {
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		u6AssertNoSentinels(t, "raw log/report "+path, raw, allSecrets...)
	}
	// Request logging middleware must not log headers/bodies/query secrets.
	u6AssertNoSentinels(t, "request logs", env.logBuf.Bytes(), allSecrets...)
	require.Contains(t, env.logBuf.String(), `"path":"/api/v1/engagements/`+fx.engID+`/cloud/credentials"`)

	// U7 blob raw file and SSE/stream responses must not leak.
	rawBlob, err := os.ReadFile(fx.blobPath)
	require.NoError(t, err)
	u6AssertNoSentinels(t, "U7 blob raw", rawBlob, allSecrets...)
}

func TestU6SecretScanBackupArchiveAndU7Blob(t *testing.T) {
	env := newU6SecretEnv(t)
	fx := seedU6SecretFixture(t, env)
	allSecrets := u6SecretAllSentinels(env.base.token)
	allSecrets = append(allSecrets, u6SecBackupPassphrase)

	archivePath := filepath.Join(t.TempDir(), "u6-secret-scan.rtbak")
	passphrase := []byte(u6SecBackupPassphrase)
	manifest, err := backup.Create(env.ctx, backup.Options{
		DataDir: fx.envDir, OutPath: archivePath, Passphrase: passphrase,
		KDFIterations: backup.MinKDFIterations, IncludeLogs: true, Now: env.base.nowFn,
	})
	require.NoError(t, err)
	require.Equal(t, backup.ManifestSchemaVersion, manifest.SchemaVersion)

	// Manifest paths/entries are present and carry no secret values.
	manifestJSON, err := json.Marshal(manifest)
	require.NoError(t, err)
	u6AssertNoSentinels(t, "backup manifest JSON", manifestJSON, allSecrets...)
	entryPaths := map[string]bool{}
	for _, entry := range manifest.Entries {
		entryPaths[entry.Path] = true
		u6AssertNoSentinels(t, "backup manifest path", []byte(entry.Path), allSecrets...)
	}
	for _, want := range []string{
		"rt.db", "master.key", "auth.token", "logs/rtd.jsonl",
		"datasets/objects/" + fx.blobID,
	} {
		require.True(t, entryPaths[want], "backup manifest missing entry %s; got %v", want, entryPaths)
	}
	require.Condition(t, func() bool {
		for p := range entryPaths {
			if strings.HasPrefix(p, "artifacts/") {
				return true
			}
		}
		return false
	}, "backup manifest missing artifacts entry")

	rawArchive, err := os.ReadFile(archivePath)
	require.NoError(t, err)
	require.True(t, bytes.HasPrefix(rawArchive, []byte("RTBAKV1")))
	u6AssertNoSentinels(t, "raw backup archive", rawArchive, allSecrets...)
	require.NotContains(t, string(rawArchive), env.base.token)
	require.False(t, bytes.Contains(rawArchive, bytes.Repeat([]byte{0x44}, 32)), "master key bytes leaked into raw archive")

	inspected, err := backup.Inspect(env.ctx, archivePath, passphrase)
	require.NoError(t, err)
	require.Equal(t, manifest.TotalBytes, inspected.TotalBytes)
	require.NoError(t, backup.Verify(env.ctx, archivePath, passphrase, backup.VerifyOptions{}))
	// Encrypted blob prefix / dataset file remains ciphertext in the backup
	// source tree; no plaintext sentinel in raw blob or DB/log files.
	rawBlob, err := os.ReadFile(fx.blobPath)
	require.NoError(t, err)
	require.True(t, bytes.HasPrefix(rawBlob, []byte("RTENC1")))
	u6AssertNoSentinels(t, "U7 blob raw file", rawBlob, allSecrets...)
	for _, path := range u6DBSourcePaths(t, env.base.st) {
		raw, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		require.NoError(t, err)
		u6AssertNoSentinels(t, "raw DB "+filepath.Base(path), raw, allSecrets...)
	}
	for _, path := range []string{env.logDir + "/rtd.jsonl", fx.envDir + "/logs/rtd.jsonl"} {
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		u6AssertNoSentinels(t, "raw log "+path, raw, allSecrets...)
	}
}

func TestU6SecretScanTelegramTokenHandling(t *testing.T) {
	env := newU6SecretEnv(t)
	fixture := seedU6SecretFixture(t, env)
	allSecrets := u6SecretAllSentinels(env.base.token)

	resp, data := env.do(http.MethodPost, "/api/v1/settings/notifications/"+fixture.channelID+"/test", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "telegram test API", data, allSecrets...)
	require.Contains(t, string(data), "[REDACTED]")
	require.Contains(t, string(data), `"ok":true`)
	require.Contains(t, string(data), `"ok":false`)

	// Fake Telegram server saw only the protocol path token; request body and
	// headers never carry the bot token or pattern token.
	reqs := env.telegram.snapshot()
	require.Len(t, reqs, 2)
	for _, req := range reqs {
		require.Equal(t, "/bot"+u6SecTelegramToken+"/sendMessage", req.Path)
		u6AssertNoSentinels(t, "telegram request body", req.Body, allSecrets...)
		hdrs, err := json.Marshal(req.Header)
		require.NoError(t, err)
		u6AssertNoSentinels(t, "telegram request headers", hdrs, allSecrets...)
		require.Contains(t, string(req.Body), `"chat_id"`)
	}

	// Rendered message and redaction helper strip token and bot<digits>:<token>.
	msg, err := env.notify.RenderMessage(env.ctx, notify.NotifyEvent{
		EventKind: domain.NotificationEventNewFinding,
		Finding: &domain.Finding{
			ID: "f-telegram", Title: "leak " + u6SecTelegramToken + " bot" + u6SecTelegramPatternToken,
			Severity: domain.SeverityHigh, Summary: "summary " + u6SecTelegramToken,
		},
	})
	require.NoError(t, err)
	u6AssertNoSentinels(t, "rendered Telegram message", []byte(msg), allSecrets...)
	require.Contains(t, msg, "[REDACTED]")
	redacted := notify.RedactToken("error bot"+u6SecTelegramToken+" literal "+u6SecTelegramPatternToken, u6SecTelegramToken)
	u6AssertNoSentinels(t, "notify.RedactToken", []byte(redacted), allSecrets...)
	require.Contains(t, redacted, "[REDACTED]")

	// Delivery rows seeded with token material are redacted at write and read.
	resp, data = env.do(http.MethodGet, "/api/v1/settings/notifications/"+fixture.channelID+"/deliveries", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "deliveries API", data, allSecrets...)
	require.Contains(t, string(data), "[REDACTED]")

	// Audit events, channel list, raw DB and request logs contain no token.
	events, err := env.base.st.ListEventsFiltered(env.ctx, store.EventFilter{Limit: 2000})
	require.NoError(t, err)
	for _, ev := range events {
		u6AssertNoSentinels(t, "event "+ev.Kind, []byte(ev.PayloadJSON), allSecrets...)
	}
	resp, data = env.do(http.MethodGet, "/api/v1/settings/notifications", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "channel list", data, allSecrets...)
	for _, path := range u6DBSourcePaths(t, env.base.st) {
		raw, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		require.NoError(t, err)
		u6AssertNoSentinels(t, "raw DB "+filepath.Base(path), raw, allSecrets...)
	}
	u6AssertNoSentinels(t, "request logs", env.logBuf.Bytes(), allSecrets...)
}
