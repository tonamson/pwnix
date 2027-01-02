package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/cloudbroker"
	"pwnix/internal/domain"
	pmetrics "pwnix/internal/metrics"
	"pwnix/internal/notify"
	"pwnix/internal/policy"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

const (
	u6SecProviderKeySentinel = "sk-u6-provider-key-sentinel-9f2a7c1e"
	u6SecIntelKeySentinel    = "u6-intel-key-sentinel-5b8d2a"
	u6SecVaultSecretSentinel = "U6VaultCredentialSecret!sentinel-4c1e"
	u6SecLootSecretSentinel  = "U6LootSecret!sentinel-7a9b"
	u6SecCloudAccessID       = "AKIAU6SECRETSCAN0001"
	u6SecCloudSecretSentinel = "u6-cloud-secret-sentinel/ABCDEFGHIJKLMNOP"
	u6SecTelegramToken       = "123456789:U6TelegramTokenSENTINEL_ABCdef"
	u6SecOASTTokenSentinel   = "u6-oast-token-sentinel-3d7f1a"
	u6SecWrongBearerSentinel = "U6-WRONG-BEARER-TOKEN-SENTINEL"
	u6SecWrongCookieSentinel = "U6-WRONG-COOKIE-TOKEN-SENTINEL"
	u6SecErrorEchoSentinel   = "U6-ERROR-ECHO-SECRET-SENTINEL"
	u6SecTraversalSecret     = "U6-ARTIFACT-TRAVERSAL-OUTSIDE-SECRET"
)

type u6FakeRetentionEnqueuer struct {
	jobID  string
	dryRun bool
}

func (f *u6FakeRetentionEnqueuer) EnqueueRetention(_ context.Context, dryRun bool) (string, error) {
	f.dryRun = dryRun
	if f.jobID == "" {
		f.jobID = "u6-retention-job-1"
	}
	return f.jobID, nil
}

type u6SecurityEnv struct {
	t       *testing.T
	ctx     context.Context
	dir     string
	now     time.Time
	nowFn   func() time.Time
	st      *store.Store
	sealer  *secrets.Sealer
	auth    *Auth
	token   string
	art     *artifacts.Store
	red     *vault.Redactor
	srv     *Server
	ts      *httptest.Server
	metrics *pmetrics.Service
}

func newU6SecurityEnv(t *testing.T) *u6SecurityEnv {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x6a}, 32))
	require.NoError(t, err)
	token := "u6-security-matrix-auth-token-0123456789abcdef"
	auth := NewAuth(token)
	redactor := vault.NewRedactor()
	art := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: nowFn}
	vaultSvc := &vault.Service{Store: st, Sealer: sealer, Redactor: redactor, Now: nowFn}
	verifySvc := &verify.Service{Store: st, Now: nowFn, MinLabReplays: 1}
	approvalSvc := &approval.Service{Store: st, Now: nowFn}
	capTracker := &policy.CapTracker{Store: st, Now: nowFn}
	notifySvc := &notify.Service{Store: st, Sealer: sealer, Redactor: redactor, Now: nowFn, TelegramBaseURL: notify.DefaultTelegramBaseURL}
	chainSvc := &verify.ChainService{Store: st, Now: nowFn, Approvals: approvalSvc, Findings: verifySvc, Redactor: redactor}
	broker := cloudbroker.NewBroker(st, sealer)
	broker.Now = nowFn
	metricsSvc := &pmetrics.Service{
		Store: st, DataDir: dir, LogDir: filepath.Join(dir, "logs"),
		BackupDir: filepath.Join(dir, "backups"), ArtifactsDir: art.Dir,
		DatasetDir: filepath.Join(dir, "datasets"), Now: nowFn, VerifyCacheTTL: time.Second,
	}
	srv := New(Deps{
		Store: st, Sealer: sealer, Auth: auth, Artifacts: art, Now: nowFn,
		Vault: vaultSvc, Verify: verifySvc, Approvals: approvalSvc, Caps: capTracker,
		Notify: notifySvc, Chains: chainSvc, CloudBroker: broker, Metrics: metricsSvc,
		RetentionEnqueuer: &u6FakeRetentionEnqueuer{},
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &u6SecurityEnv{
		t: t, ctx: ctx, dir: dir, now: now, nowFn: nowFn, st: st, sealer: sealer,
		auth: auth, token: token, art: art, red: redactor, srv: srv, ts: ts, metrics: metricsSvc,
	}
}

func (e *u6SecurityEnv) do(method, path string, body any) (*http.Response, []byte) {
	e.t.Helper()
	return doJSON(e.t, method, e.ts.URL+path, e.token, body)
}

func u6DBSourcePaths(t *testing.T, st *store.Store) []string {
	t.Helper()
	rows, err := st.DB().QueryContext(context.Background(), `PRAGMA database_list`)
	require.NoError(t, err)
	defer rows.Close()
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
	require.NotEmpty(t, dbPath)
	return []string{dbPath, dbPath + "-wal", dbPath + "-shm", dbPath + "-journal"}
}

func u6AssertNoSentinels(t *testing.T, label string, data []byte, sentinels ...string) {
	t.Helper()
	text := string(data)
	for _, sentinel := range sentinels {
		if sentinel == "" {
			continue
		}
		require.NotContains(t, text, sentinel, "%s leaked sentinel %q", label, sentinel)
	}
}

func u6AssertSanitized401(t *testing.T, method, path string, data []byte, forbidden ...string) {
	t.Helper()
	var body map[string]any
	require.NoError(t, json.Unmarshal(data, &body), "%s %s: %s", method, path, string(data))
	require.Len(t, body, 1, "%s %s envelope keys", method, path)
	errObj, ok := body["error"].(map[string]any)
	require.True(t, ok, "%s %s error envelope", method, path)
	require.Equal(t, "unauthorized", errObj["code"], "%s %s", method, path)
	require.NotEmpty(t, errObj["message"], "%s %s", method, path)
	require.Len(t, errObj, 2, "%s %s error fields", method, path)
	u6AssertNoSentinels(t, method+" "+path, data, forbidden...)
	for _, bad := range []string{"sqlite", "SQL", "goroutine", "panic", "chi:", "internal_error"} {
		require.NotContains(t, string(data), bad, "%s %s leaked internals", method, path)
	}
}

// The explicit route matrix below is intentionally independent of the router.
// Any newly registered non-public route must be added here or this test fails.
const u6SecurityRouteMatrix = `
POST /api/v1/auth/logout
GET /api/v1/providers
POST /api/v1/providers
GET /api/v1/providers/{id}
PUT /api/v1/providers/{id}
DELETE /api/v1/providers/{id}
POST /api/v1/providers/{id}/test
POST /api/v1/providers/{id}/probe
POST /api/v1/providers/{id}/probe-cyber
GET /api/v1/stats/usage
GET /api/v1/stats/overview
GET /api/v1/metrics/operational
GET /api/v1/metrics/prometheus
GET /api/v1/engagements
POST /api/v1/engagements
GET /api/v1/engagements/{id}
PUT /api/v1/engagements/{id}
DELETE /api/v1/engagements/{id}
POST /api/v1/engagements/{id}/activate
POST /api/v1/engagements/{id}/archive
POST /api/v1/engagements/{id}/verify-lab-targets
GET /api/v1/engagements/{id}/scope-rules
POST /api/v1/engagements/{id}/scope-rules
DELETE /api/v1/engagements/{id}/scope-rules/{ruleID}
POST /api/v1/engagements/{id}/playbook-runs
GET /api/v1/engagements/{id}/attack-steps
GET /api/v1/engagements/{id}/policy
PUT /api/v1/engagements/{id}/policy
GET /api/v1/engagements/{id}/policy/campaign
PUT /api/v1/engagements/{id}/policy/campaign
GET /api/v1/engagements/{id}/topology
GET /api/v1/engagements/{id}/assets
POST /api/v1/engagements/{id}/assets
GET /api/v1/engagements/{id}/segments
POST /api/v1/engagements/{id}/segments
GET /api/v1/engagements/{id}/credentials
POST /api/v1/engagements/{id}/credentials
GET /api/v1/engagements/{id}/cloud/accounts
POST /api/v1/engagements/{id}/cloud/accounts
DELETE /api/v1/engagements/{id}/cloud/accounts/{accountID}
GET /api/v1/engagements/{id}/cloud/credentials
POST /api/v1/engagements/{id}/cloud/credentials
POST /api/v1/engagements/{id}/cloud/credentials/{credID}/revoke
GET /api/v1/engagements/{id}/cloud-resources
GET /api/v1/engagements/{id}/cloud-credentials
GET /api/v1/engagements/{id}/lab/services
POST /api/v1/engagements/{id}/lab/services/{serviceID}/stop
GET /api/v1/engagements/{id}/lab/services/{serviceID}/actions
POST /api/v1/engagements/{id}/threads
GET /api/v1/engagements/{id}/threads
POST /api/v1/engagements/{id}/runs
POST /api/v1/engagements/{id}/cve-watch/run
GET /api/v1/engagements/{id}/report
GET /api/v1/engagements/{id}/report/export
GET /api/v1/engagements/{id}/report/findings
GET /api/v1/engagements/{id}/crypto-proofs
POST /api/v1/engagements/{id}/crypto-proofs
GET /api/v1/engagements/{id}/evidence
GET /api/v1/engagements/{id}/crypto-config
PUT /api/v1/engagements/{id}/crypto-config
GET /api/v1/engagements/{id}/crypto-destinations
POST /api/v1/engagements/{id}/crypto-destinations
DELETE /api/v1/engagements/{id}/crypto-destinations
DELETE /api/v1/engagements/{id}/crypto-destinations/{destID}
GET /api/v1/engagements/{id}/impact-goals
GET /api/v1/engagements/{id}/map
POST /api/v1/engagements/{id}/map/merge
POST /api/v1/engagements/{id}/map/split
DELETE /api/v1/engagements/{id}/map/override/{overrideID}
GET /api/v1/engagements/{id}/findings
GET /api/v1/engagements/{id}/assistant-thread
POST /api/v1/engagements/{id}/impact-campaigns
POST /api/v1/supervisor/threads
GET /api/v1/supervisor/threads/{id}/messages
POST /api/v1/supervisor/threads/{id}/messages
PUT /api/v1/supervisor/threads/{id}/messages/{messageId}/feedback
DELETE /api/v1/supervisor/threads/{id}/messages/{messageId}/feedback
GET /api/v1/supervisor/threads/{id}/events
GET /api/v1/supervisor/threads/{id}/stream
GET /api/v1/assistant/threads
POST /api/v1/assistant/threads
GET /api/v1/assistant/threads/{id}
DELETE /api/v1/assistant/threads/{id}
GET /api/v1/assistant/threads/{id}/messages
POST /api/v1/assistant/threads/{id}/messages
DELETE /api/v1/assistant/threads/{id}/messages/{messageId}
PUT /api/v1/assistant/threads/{id}/messages/{messageId}/feedback
DELETE /api/v1/assistant/threads/{id}/messages/{messageId}/feedback
GET /api/v1/assistant/threads/{id}/events
GET /api/v1/assistant/threads/{id}/stream
GET /api/v1/assistant/threads/{id}/actions
POST /api/v1/assistant/actions/{id}/confirm
POST /api/v1/assistant/actions/{id}/reject
GET /api/v1/runs
GET /api/v1/runs/{id}
POST /api/v1/runs/{id}/pause
POST /api/v1/runs/{id}/resume
POST /api/v1/runs/{id}/stop
GET /api/v1/runs/{id}/nodes
GET /api/v1/runs/{id}/workers
GET /api/v1/runs/{id}/edges
GET /api/v1/runs/{id}/graph
GET /api/v1/runs/{id}/graph-snapshots
GET /api/v1/runs/{id}/case-items
GET /api/v1/runs/{id}/case-items/{itemID}
PATCH /api/v1/runs/{id}/case-items/{itemID}
GET /api/v1/runs/{id}/report
GET /api/v1/runs/{id}/report/model
POST /api/v1/runs/{id}/report/rebuild
GET /api/v1/runs/{id}/report/export
GET /api/v1/runs/{id}/events
GET /api/v1/runs/{id}/findings
GET /api/v1/runs/{id}/chains
GET /api/v1/runs/{id}/playbook-runs
GET /api/v1/runs/{id}/attack-steps
GET /api/v1/runs/{id}/persistence
GET /api/v1/runs/{id}/cleanup-actions
GET /api/v1/runs/{id}/cleanup
GET /api/v1/playbooks
GET /api/v1/playbooks/{id}
PUT /api/v1/playbooks/{id}/enabled
POST /api/v1/reports
GET /api/v1/reports
GET /api/v1/reports/{id}
GET /api/v1/reports/{id}/export
GET /api/v1/poc-runs
GET /api/v1/pocs
POST /api/v1/pocs/{id}/package
GET /api/v1/pocs/{id}/package
POST /api/v1/pocs/{id}/replays
POST /api/v1/findings/{id}/retest
GET /api/v1/settings/rate-limits
PUT /api/v1/settings/rate-limits
GET /api/v1/settings/rate-limits/effective-l3
GET /api/v1/settings/rate-limits/rules
POST /api/v1/settings/rate-limits/rules
PUT /api/v1/settings/rate-limits/rules/{id}
DELETE /api/v1/settings/rate-limits/rules/{id}
GET /api/v1/settings/retention
PUT /api/v1/settings/retention
GET /api/v1/settings/command-guard
POST /api/v1/settings/command-guard
PUT /api/v1/settings/command-guard/{id}
DELETE /api/v1/settings/command-guard/{id}
GET /api/v1/settings/llm-prompt
PUT /api/v1/settings/llm-prompt
DELETE /api/v1/settings/llm-prompt
POST /api/v1/retention/run
GET /api/v1/settings/cloud
PUT /api/v1/settings/cloud
GET /api/v1/settings/lab
PUT /api/v1/settings/lab
GET /api/v1/settings/cve-research
PUT /api/v1/settings/cve-research
GET /api/v1/settings/cve-research/curator
PUT /api/v1/settings/cve-research/curator
GET /api/v1/settings/cve-research/providers
POST /api/v1/settings/cve-research/providers
PUT /api/v1/settings/cve-research/providers/{id}
DELETE /api/v1/settings/cve-research/providers/{id}
POST /api/v1/settings/cve-research/providers/{id}/test
GET /api/v1/settings/training-capture
PUT /api/v1/settings/training-capture
GET /api/v1/settings/oast
PUT /api/v1/settings/oast
GET /api/v1/settings/notifications
POST /api/v1/settings/notifications
PUT /api/v1/settings/notifications/{id}
DELETE /api/v1/settings/notifications/{id}
POST /api/v1/settings/notifications/{id}/test
GET /api/v1/settings/notifications/{id}/deliveries
GET /api/v1/settings/cve-knowledge-distiller
PUT /api/v1/settings/cve-knowledge-distiller
GET /api/v1/settings/cve-auto-verify
PUT /api/v1/settings/cve-auto-verify
GET /api/v1/settings/rea
PUT /api/v1/settings/rea
POST /api/v1/settings/rea/{provider_id}/probe
GET /api/v1/settings/capabilities
POST /api/v1/settings/capabilities/{name}/probe
GET /api/v1/settings/tool-profiles
POST /api/v1/settings/tool-profiles/{name}/verify
POST /api/v1/app-artifacts
GET /api/v1/app-artifacts/{id}
GET /api/v1/rea-analyses/{id}
GET /api/v1/evidence/{id}
GET /api/v1/evidence/{id}/raw
POST /api/v1/evidence/{id}/verify
GET /api/v1/crypto-proofs/{proofID}
GET /api/v1/crypto-proofs/{proofID}/findings
GET /api/v1/crypto-proofs/{proofID}/plans
GET /api/v1/crypto-proofs/{proofID}/transfers
GET /api/v1/crypto-proofs/{proofID}/status
POST /api/v1/crypto-proofs/{proofID}/preview
POST /api/v1/crypto-proofs/{proofID}/preview/sign
POST /api/v1/crypto-proofs/{proofID}/approvals
POST /api/v1/crypto-proofs/{proofID}/approve
POST /api/v1/crypto-proofs/{proofID}/execute
POST /api/v1/crypto-proofs/{proofID}/verify
POST /api/v1/crypto-proofs/{proofID}/waiver
GET /api/v1/crypto/capabilities
GET /api/v1/settings/crypto
PUT /api/v1/settings/crypto
POST /api/v1/mitm-sessions/{id}/stop
GET /api/v1/iap/fixtures
GET /api/v1/iap/fixtures/{id}/ledger
POST /api/v1/iap/fixtures/{id}/reset
GET /api/v1/agents/skills
GET /api/v1/campaigns
POST /api/v1/campaigns
GET /api/v1/campaigns/{id}
GET /api/v1/campaigns/{id}/briefs
POST /api/v1/campaigns/{id}/briefs/{version}/confirm
GET /api/v1/campaigns/{id}/plans
POST /api/v1/campaigns/{id}/plans/{plan_id}/confirm
POST /api/v1/campaigns/{id}/scope-proposals/{proposal_id}/confirm
POST /api/v1/campaigns/{id}/report-waiver
GET /api/v1/campaigns/{id}/coverage
GET /api/v1/campaigns/{id}/iterations
GET /api/v1/campaigns/{id}/triggers
GET /api/v1/campaigns/{id}/events
GET /api/v1/campaigns/{id}/app-targets
POST /api/v1/campaigns/{id}/app-targets
POST /api/v1/campaigns/{id}/devices
POST /api/v1/campaigns/{id}/app-authorizations
GET /api/v1/campaigns/{id}/rea-analyses
POST /api/v1/campaigns/{id}/rea-analyses
GET /api/v1/campaigns/{id}/labs
POST /api/v1/campaigns/{id}/labs
POST /api/v1/campaigns/{id}/labs/source
POST /api/v1/campaigns/{id}/labs/{lab_id}/promote
POST /api/v1/campaigns/{id}/rescan
POST /api/v1/campaigns/{id}/labs/{lab_id}/start
POST /api/v1/campaigns/{id}/labs/{lab_id}/stop
POST /api/v1/campaigns/{id}/labs/{lab_id}/replay
GET /api/v1/campaigns/{id}/mitm-sessions
POST /api/v1/campaigns/{id}/mitm-sessions
GET /api/v1/campaigns/{id}/evidence
GET /api/v1/campaigns/{id}/impact-proofs
POST /api/v1/cve-auto-verify/research
POST /api/v1/cve-auto-verify/batch
POST /api/v1/cve-auto-verify/pause
POST /api/v1/cve-auto-verify/resume
GET /api/v1/cve-auto-verify/status
GET /api/v1/cve-auto-verify/runs
GET /api/v1/cve-auto-verify/runs/{id}
GET /api/v1/cve-auto-verify/cves/{cve_id}
POST /api/v1/cve-distill/compile
POST /api/v1/cve-distill/batch
POST /api/v1/cve-distill/pause
POST /api/v1/cve-distill/resume
GET /api/v1/cve-distill/status
GET /api/v1/cve-distill/runs
GET /api/v1/cve-distill/runs/{id}
GET /api/v1/cve-distill/docs
GET /api/v1/cve-distill/docs/{cve_id}
DELETE /api/v1/cve-distill/docs/{cve_id}
POST /api/v1/cve-distill/docs/{cve_id}/promote
GET /api/v1/cve-distill/ideas
GET /api/v1/cve-distill/ideas/{id}
GET /api/v1/curator/status
GET /api/v1/curator/runs
GET /api/v1/curator/runs/{id}
POST /api/v1/curator/run
POST /api/v1/curator/pause
POST /api/v1/curator/resume
POST /api/v1/curator/stop
GET /api/v1/kb/search
GET /api/v1/kb/stats
POST /api/v1/kb/rebuild-fts
GET /api/v1/kb/ttps
GET /api/v1/kb/detection-rules
GET /api/v1/kb/playbooks
POST /api/v1/kb/packs/ingest
POST /api/v1/kb/packs/refresh
GET /api/v1/kb/pocs/{poc_id}
GET /api/v1/kb/{cve_id}
DELETE /api/v1/kb/{cve_id}
GET /api/v1/approvals
POST /api/v1/approvals
POST /api/v1/approvals/clear
POST /api/v1/approvals/{id}/approve
POST /api/v1/approvals/{id}/deny
GET /api/v1/impact-campaigns/{id}
GET /api/v1/impact-campaigns/{id}/iterations
GET /api/v1/impact-campaigns/{id}/scorecard
POST /api/v1/impact-campaigns/{id}/stop
POST /api/v1/credentials/{id}/revoke
GET /api/v1/loot
POST /api/v1/loot
PUT /api/v1/loot/{id}
GET /api/v1/service-profiles
GET /api/v1/sessions
POST /api/v1/sessions
POST /api/v1/sessions/{id}/stop
POST /api/v1/sessions/{id}/rotate
POST /api/v1/sessions/{id}/actions
GET /api/v1/sessions/{id}/actions
GET /api/v1/sessions/{id}/logs
POST /api/v1/findings
GET /api/v1/findings/{id}
GET /api/v1/findings/{id}/evidence
POST /api/v1/findings/{id}/evidence
GET /api/v1/findings/{id}/chains
POST /api/v1/findings/{id}/chains
POST /api/v1/chains/{id}/verify
POST /api/v1/chains/{id}/reject
POST /api/v1/sources
GET /api/v1/sources
GET /api/v1/sources/{id}
POST /api/v1/sources/{id}/index
POST /api/v1/sources/{id}/build
GET /api/v1/sources/{id}/files
GET /api/v1/sources/{id}/files/{fileID}/content
GET /api/v1/sources/{id}/symbols
GET /api/v1/sources/{id}/edges
GET /api/v1/sources/{id}/routes
GET /api/v1/sources/{id}/sinks
GET /api/v1/sources/{id}/deps
GET /api/v1/sources/{id}/search
POST /api/v1/sources/{id}/static-scan
GET /api/v1/sources/{id}/findings
POST /api/v1/sources/{id}/patch-variants
POST /api/v1/sources/{id}/diff
POST /api/v1/research/patches
GET /api/v1/research/patches
POST /api/v1/research/patches/refresh
POST /api/v1/fuzz-harnesses
POST /api/v1/fuzz-campaigns
GET /api/v1/fuzz-campaigns
GET /api/v1/fuzz-campaigns/{id}
POST /api/v1/fuzz-campaigns/{id}/stop
GET /api/v1/fuzz-crashes
GET /api/v1/fuzz-crashes/{id}
POST /api/v1/fuzz-crashes/{id}/minimize
POST /api/v1/fuzz-crashes/{id}/convert
POST /api/v1/research/experiments
GET /api/v1/research/experiments
POST /api/v1/research/replicas
GET /api/v1/research/replicas/{id}
POST /api/v1/research/replicas/{id}/stop
POST /api/v1/research/oast/sessions
GET /api/v1/research/oast/sessions
POST /api/v1/research/oast/sessions/{id}/poll
POST /api/v1/research/oast/sessions/{id}/stop
GET /api/v1/research/oast/sessions/{id}/interactions
POST /api/v1/research/findings/{id}/verify
GET /api/v1/research/findings/{id}/cve-candidate
POST /api/v1/research/findings/{id}/cve-candidate
GET /api/v1/tools
GET /api/v1/engagements/{id}/platform-targets
POST /api/v1/engagements/{id}/platform-targets
GET /api/v1/engagements/{id}/partner
PUT /api/v1/engagements/{id}/partner
GET /api/v1/engagements/{id}/partner/targets
POST /api/v1/engagements/{id}/partner/targets
DELETE /api/v1/engagements/{id}/partner/targets/{targetID}
POST /api/v1/engagements/{id}/partner/anonymity/rotate
GET /api/v1/engagements/{id}/partner/operations
GET /api/v1/partner/operations/{id}
POST /api/v1/partner/notifications/{id}/ack
GET /api/v1/engagements/{id}/partner/collections
GET /api/v1/partner/operations/{id}/collections
GET /api/v1/partner/operations/{id}/flags
POST /api/v1/partner/operations/{id}/flag-manifest
POST /api/v1/partner/operations/{id}/asset-approval
GET /api/v1/partner/operations/{id}/asset-transfers
POST /api/v1/partner/collections/{id}/custody
POST /api/v1/partner/retention/purge
POST /api/v1/engagements/{id}/partner/source/capture
GET /api/v1/engagements/{id}/partner/source
GET /api/v1/engagements/{id}/partner/source/findings
POST /api/v1/engagements/{id}/partner/source/{transferID}/resume
POST /api/v1/engagements/{id}/partner/source/{transferID}/handoff
POST /api/v1/engagements/{id}/partner/reports/dev
GET /api/v1/engagements/{id}/partner/reports
GET /api/v1/partner/operations/{id}/anonymity
POST /api/v1/partner/operations/{id}/anonymity/partner-confirmation
GET /api/v1/partner/operations/{id}/scorecard
POST /api/v1/partner/operations/{id}/scorecard
GET /api/v1/partner/operations/{id}/impact
GET /api/v1/settings/anonymity
PUT /api/v1/settings/anonymity
POST /api/v1/settings/anonymity/test
POST /api/v1/engagements/{id}/platform-targets/{targetID}/status
GET /api/v1/engagements/{id}/mobile/devices
POST /api/v1/engagements/{id}/mobile/devices
POST /api/v1/engagements/{id}/mobile/devices/{deviceID}/revoke
GET /api/v1/engagements/{id}/mobile/apps
POST /api/v1/engagements/{id}/mobile/apps
POST /api/v1/engagements/{id}/mobile/apps/{appID}/revoke
POST /api/v1/engagements/{id}/k8s/bootstrap
GET /api/v1/engagements/{id}/m12/campaigns
POST /api/v1/engagements/{id}/m12/campaigns
GET /api/v1/engagements/{id}/m12/implants
GET /api/v1/engagements/{id}/m12/implant-sessions
GET /api/v1/engagements/{id}/m12/persistence
GET /api/v1/engagements/{id}/m12/exfil-jobs
GET /api/v1/engagements/{id}/m12/stealth-actions
GET /api/v1/engagements/{id}/m12/vuln-runs
POST /api/v1/engagements/{id}/m12/vulnresearch
POST /api/v1/engagements/{id}/m12/exploit-candidates
GET /api/v1/engagements/{id}/m12/telemetry-sources
POST /api/v1/engagements/{id}/m12/telemetry-sources
PUT /api/v1/engagements/{id}/m12/telemetry-sources/{sourceID}/enabled
POST /api/v1/engagements/{id}/m12/telemetry-sources/{sourceID}/collect
GET /api/v1/m12/campaigns/{id}
POST /api/v1/m12/campaigns/{id}/pause
POST /api/v1/m12/campaigns/{id}/resume
POST /api/v1/m12/campaigns/{id}/stop
POST /api/v1/m12/campaigns/{id}/kill
GET /api/v1/m12/vuln-runs/{id}/candidates
GET /api/v1/m12/exfil-jobs/{id}/chunks
POST /api/v1/m12/exfil-jobs/{id}/decrypt
GET /api/v1/platform/capabilities
GET /api/v1/attack-coverage/techniques
GET /api/v1/attack-coverage/platform
GET /api/v1/attack-coverage/platform/navigator
GET /api/v1/attack-coverage/reports
GET /api/v1/attack-coverage/reports/{id}
GET /api/v1/attack-coverage/reports/{id}/navigator
POST /api/v1/attack-coverage/validate
GET /api/v1/collection/artifacts
GET /api/v1/exfil/staged
GET /api/v1/logs/events
GET /api/v1/logs/audit/export
GET /api/v1/logs/system
GET /api/v1/logs/system/export
GET /api/v1/artifacts/{id}
GET /api/v1/artifacts/{id}/content
POST /api/v1/artifacts/{id}/access
`

var u6SecurityPublicRoutes = map[string]bool{
	"GET /api/v1/health":          true,
	"GET /api/v1/readyz":          true,
	"GET /api/v1/version":         true,
	"POST /api/v1/auth/bootstrap": true,
	"POST /api/v1/auth/login":     true,
}

func u6NormalizeRoutePath(path string) string {
	if len(path) > 1 {
		path = strings.TrimSuffix(path, "/")
	}
	return path
}

func u6SecurityConcretePath(pattern string) string {
	parts := strings.Split(pattern, "/")
	for i, part := range parts {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			parts[i] = "u6sec"
		}
	}
	return strings.Join(parts, "/")
}

func parseU6SecurityRouteMatrix(t *testing.T, raw string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Fields(line)
		require.Len(t, parts, 2, "malformed matrix line %q", line)
		method := strings.ToUpper(parts[0])
		pattern := u6NormalizeRoutePath(parts[1])
		key := method + " " + pattern
		require.NotContains(t, out, key, "duplicate matrix route %s", key)
		out[key] = u6SecurityConcretePath(pattern)
	}
	require.NotEmpty(t, out)
	return out
}

func u6ValidateRouteMatrix(actual map[string]struct{}, declared map[string]string, public map[string]bool) error {
	for key := range actual {
		if public[key] {
			continue
		}
		if _, ok := declared[key]; !ok {
			return &u6MatrixError{message: "registered route missing from U6 security matrix: " + key}
		}
	}
	for key := range declared {
		if _, ok := actual[key]; !ok {
			return &u6MatrixError{message: "U6 security matrix lists route not registered in router: " + key}
		}
	}
	for key := range public {
		if _, ok := actual[key]; !ok {
			return &u6MatrixError{message: "public route allowlist lists route not registered in router: " + key}
		}
	}
	return nil
}

type u6MatrixError struct{ message string }

func (e *u6MatrixError) Error() string { return e.message }

func TestU6SecurityMatrixFailsClosedOnUnlistedRoute(t *testing.T) {
	declared := map[string]string{"GET /api/v1/known": "/api/v1/known"}
	public := map[string]bool{"GET /api/v1/health": true}
	actual := map[string]struct{}{
		"GET /api/v1/known":  {},
		"GET /api/v1/health": {},
		"GET /api/v1/new":    {},
	}
	err := u6ValidateRouteMatrix(actual, declared, public)
	require.Error(t, err)
	require.Contains(t, err.Error(), "GET /api/v1/new")
	err = u6ValidateRouteMatrix(map[string]struct{}{"GET /api/v1/known": {}, "GET /api/v1/health": {}}, map[string]string{
		"GET /api/v1/known":  "/api/v1/known",
		"POST /api/v1/stale": "/api/v1/stale",
	}, public)
	require.Error(t, err)
	require.Contains(t, err.Error(), "POST /api/v1/stale")
}

func TestU6SecurityAuthzMatrixAllRoutes(t *testing.T) {
	env := newU6SecurityEnv(t)
	handler := env.srv.Handler()

	actual := map[string]struct{}{}
	err := chi.Walk(env.srv.router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		actual[strings.ToUpper(method)+" "+u6NormalizeRoutePath(route)] = struct{}{}
		return nil
	})
	require.NoError(t, err)
	require.NotEmpty(t, actual)
	declared := parseU6SecurityRouteMatrix(t, u6SecurityRouteMatrix)
	require.NoError(t, u6ValidateRouteMatrix(actual, declared, u6SecurityPublicRoutes))
	t.Logf("U6 security route matrix covers %d registered non-public routes (plus %d public)", len(declared), len(u6SecurityPublicRoutes))

	// Spot-check the required U6/U1/U2/U3/U4/U5/U7/U8/M6/M7/legacy sensitive groups.
	for _, key := range []string{
		"GET /api/v1/metrics/operational",
		"GET /api/v1/settings/retention", "PUT /api/v1/settings/retention", "POST /api/v1/retention/run",
		"GET /api/v1/settings/llm-prompt", "PUT /api/v1/settings/llm-prompt", "DELETE /api/v1/settings/llm-prompt",
		"GET /api/v1/engagements/{id}/credentials", "POST /api/v1/engagements/{id}/credentials", "POST /api/v1/credentials/{id}/revoke",
		"GET /api/v1/loot", "POST /api/v1/loot", "PUT /api/v1/loot/{id}",
		"GET /api/v1/engagements/{id}/topology", "GET /api/v1/engagements/{id}/policy",
		"GET /api/v1/playbooks", "GET /api/v1/sessions", "POST /api/v1/sessions/{id}/rotate",
		"GET /api/v1/engagements/{id}/cloud/accounts", "POST /api/v1/engagements/{id}/cloud/credentials",
		"GET /api/v1/settings/lab", "GET /api/v1/engagements/{id}/lab/services",
		"GET /api/v1/reports", "GET /api/v1/reports/{id}/export", "POST /api/v1/pocs/{id}/package", "POST /api/v1/pocs/{id}/replays",
		"GET /api/v1/research/patches", "GET /api/v1/fuzz-campaigns", "GET /api/v1/research/oast/sessions",
		"GET /api/v1/settings/oast", "PUT /api/v1/settings/oast",
		"GET /api/v1/settings/training-capture", "PUT /api/v1/settings/training-capture",
		"GET /api/v1/settings/notifications", "POST /api/v1/settings/notifications/{id}/test",
		"GET /api/v1/settings/notifications/{id}/deliveries", "GET /api/v1/runs/{id}/chains", "GET /api/v1/findings/{id}/chains",
		"GET /api/v1/settings/rate-limits", "GET /api/v1/settings/rate-limits/effective-l3",
		"GET /api/v1/settings/cloud", "POST /api/v1/engagements/{id}/lab/services/{serviceID}/stop",
		"GET /api/v1/stats/overview", "GET /api/v1/logs/system", "GET /api/v1/logs/system/export",
		"GET /api/v1/approvals", "GET /api/v1/artifacts/{id}", "GET /api/v1/artifacts/{id}/content", "POST /api/v1/artifacts/{id}/access", "GET /api/v1/curator/status",
		"GET /api/v1/runs/{id}/workers",
	} {
		require.Contains(t, declared, key, "required route missing from security matrix: %s", key)
	}

	forbidden := []string{
		env.token, u6SecWrongBearerSentinel, u6SecWrongCookieSentinel,
		u6SecProviderKeySentinel, u6SecIntelKeySentinel, u6SecVaultSecretSentinel,
		u6SecLootSecretSentinel, u6SecCloudSecretSentinel, u6SecOASTTokenSentinel,
		u6SecTelegramToken, env.dir, "/tmp/", "u6.db",
	}
	for key, concrete := range declared {
		parts := strings.SplitN(key, " ", 2)
		method, path := parts[0], concrete
		variants := []struct {
			name    string
			headers map[string]string
			cookie  *http.Cookie
		}{
			{name: "missing"},
			{name: "empty_bearer", headers: map[string]string{"Authorization": "Bearer "}},
			{name: "wrong_bearer", headers: map[string]string{"Authorization": "Bearer " + u6SecWrongBearerSentinel}},
			{name: "wrong_cookie", cookie: &http.Cookie{Name: authCookieName, Value: u6SecWrongCookieSentinel}},
		}
		for _, variant := range variants {
			req := httptest.NewRequest(method, "http://u6.local"+path, nil)
			for k, v := range variant.headers {
				req.Header.Set(k, v)
			}
			if variant.cookie != nil {
				req.AddCookie(variant.cookie)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			require.Equal(t, http.StatusUnauthorized, rec.Code, "%s %s %s: %s", key, variant.name, path, rec.Body.String())
			require.Equal(t, "application/json", rec.Header().Get("Content-Type"), "%s %s", key, variant.name)
			u6AssertSanitized401(t, key+" ["+variant.name+"]", path, rec.Body.Bytes(), forbidden...)
		}

		// A valid token with an unregistered method must yield 405/404 with no
		// internals or secrets.
		req := httptest.NewRequest(http.MethodTrace, "http://u6.local"+path, nil)
		req.Header.Set("Authorization", "Bearer "+env.token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		require.Contains(t, []int{http.StatusMethodNotAllowed, http.StatusNotFound}, rec.Code, "wrong method %s: %s", key, rec.Body.String())
		u6AssertNoSentinels(t, "wrong method "+key, rec.Body.Bytes(), forbidden...)
		for _, bad := range []string{"sqlite", "goroutine", "panic", "chi:"} {
			require.NotContains(t, strings.ToLower(rec.Body.String()), strings.ToLower(bad), "wrong method %s leaked internals", key)
		}
	}

	// Unknown routes are 404/405 and never echo internals or secrets.
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
		for _, path := range []string{"/api/v1/__u6_unknown_route__", "/api/v1/engagements/u6sec/does-not-exist"} {
			req := httptest.NewRequest(method, "http://u6.local"+path, nil)
			req.Header.Set("Authorization", "Bearer "+env.token)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			require.Contains(t, []int{http.StatusNotFound, http.StatusMethodNotAllowed}, rec.Code, "%s %s: %s", method, path, rec.Body.String())
			u6AssertNoSentinels(t, "unknown route", rec.Body.Bytes(), forbidden...)
			for _, bad := range []string{"sqlite", "goroutine", "panic", "chi:"} {
				require.NotContains(t, strings.ToLower(rec.Body.String()), bad, "unknown route leaked internals")
			}
		}
	}

	// Anonymous health/readiness/version/metrics must not leak tokens/secrets.
	resp, data := doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/health", "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.JSONEq(t, `{"status":"ok"}`, string(data))
	u6AssertNoSentinels(t, "anonymous health", data, forbidden...)
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/readyz", "", nil)
	require.Contains(t, []int{http.StatusOK, http.StatusServiceUnavailable}, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "anonymous readyz", data, forbidden...)
	for _, bad := range []string{"sqlite", "SELECT", "goose_db_version", "rt.db"} {
		require.NotContains(t, string(data), bad, "anonymous readyz leaked internals")
	}
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/version", "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var versionBody map[string]any
	require.NoError(t, json.Unmarshal(data, &versionBody))
	require.Len(t, versionBody, 3)
	u6AssertNoSentinels(t, "anonymous version", data, forbidden...)
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/metrics/operational", "", nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))
	require.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	u6AssertSanitized401(t, "anonymous metrics", "/api/v1/metrics/operational", data, forbidden...)
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/metrics/operational?token="+u6SecWrongBearerSentinel, "wrong", nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))
	u6AssertSanitized401(t, "wrong metrics", "/api/v1/metrics/operational", data, forbidden...)

	// Public auth/bootstrap cross-origin denial must not expose the token.
	req, err := http.NewRequest(http.MethodPost, env.ts.URL+"/api/v1/auth/bootstrap", nil)
	require.NoError(t, err)
	req.Header.Set("Origin", "https://evil.example")
	bootResp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	bootData, err := io.ReadAll(bootResp.Body)
	require.NoError(t, err)
	_ = bootResp.Body.Close()
	require.Equal(t, http.StatusForbidden, bootResp.StatusCode, string(bootData))
	u6AssertNoSentinels(t, "cross-origin bootstrap", bootData, forbidden...)
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/auth/login", "", map[string]string{"token": u6SecWrongBearerSentinel})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "login failure", data, forbidden...)
}

func TestU6SecurityMaskedResourceRoutesNeverReturnPlaintext(t *testing.T) {
	env := newU6SecurityEnv(t)
	secretsList := []string{
		u6SecProviderKeySentinel, u6SecIntelKeySentinel, u6SecVaultSecretSentinel,
		u6SecLootSecretSentinel, u6SecCloudAccessID, u6SecCloudSecretSentinel,
		u6SecOASTTokenSentinel, u6SecTelegramToken, env.token, env.dir,
	}

	// Provider API key is write-only/masked.
	resp, data := env.do(http.MethodPost, "/api/v1/providers", map[string]any{
		"name": "u6-sec-provider", "protocol": "openai_chat",
		"base_url": "https://api.example.test/v1", "api_key": u6SecProviderKeySentinel,
		"default_model": "model-1",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "create provider", data, secretsList...)
	providerID := decodeObject(t, data)["id"].(string)
	for _, path := range []string{"/api/v1/providers", "/api/v1/providers/" + providerID} {
		resp, data = env.do(http.MethodGet, path, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		u6AssertNoSentinels(t, "provider read "+path, data, secretsList...)
		require.Contains(t, string(data), "****")
	}

	// Intel provider API key is write-only/masked.
	resp, data = env.do(http.MethodPost, "/api/v1/settings/cve-research/providers", map[string]any{
		"kind": "nvd", "name": "u6-sec-intel",
		"base_url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
		"api_key":  u6SecIntelKeySentinel,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "create intel provider", data, secretsList...)
	resp, data = env.do(http.MethodGet, "/api/v1/settings/cve-research/providers", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "intel provider list", data, secretsList...)
	require.Contains(t, string(data), `"api_key_masked":"****"`)

	// Engagement + vault credential/loot masking.
	engID := createTestEngagement(t, env.ts, env.token, map[string]any{"name": "U6 masked resources"})
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/"+engID+"/credentials", map[string]any{
		"kind": "password", "principal": "Administrator", "domain": "LAB", "target": "host",
		"secret": u6SecVaultSecretSentinel,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "create credential", data, secretsList...)
	require.Contains(t, string(data), `"secret_masked":"****"`)
	resp, data = env.do(http.MethodGet, "/api/v1/engagements/"+engID+"/credentials", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "credential list", data, secretsList...)
	require.Contains(t, string(data), `"secret_masked":"****"`)

	resp, data = env.do(http.MethodPost, "/api/v1/loot", map[string]any{
		"engagement_id": engID, "kind": "file", "title": "u6 sec loot",
		"secret_kind": "api_token", "secret": u6SecLootSecretSentinel,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "create loot", data, secretsList...)
	resp, data = env.do(http.MethodGet, "/api/v1/loot?engagement_id="+engID, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "loot list", data, secretsList...)
	require.Contains(t, string(data), `"secret_masked":"****"`)

	// M7 cloud account + credential masking on both list aliases.
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/"+engID+"/cloud/accounts", map[string]any{
		"provider": "aws", "account_id": "123456789012", "regions": []string{"us-east-1"},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "create cloud account", data, secretsList...)
	accountID := decodeObject(t, data)["id"].(string)
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/"+engID+"/cloud/credentials", map[string]any{
		"cloud_account_id": accountID, "label": "u6-sec", "credential_type": "access_key",
		"secret": map[string]any{
			"access_key_id":     u6SecCloudAccessID,
			"secret_access_key": u6SecCloudSecretSentinel,
		},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "create cloud credential", data, secretsList...)
	require.Contains(t, string(data), `"secret_masked":"****"`)
	for _, path := range []string{
		"/api/v1/engagements/" + engID + "/cloud/credentials",
		"/api/v1/engagements/" + engID + "/cloud-credentials",
	} {
		resp, data = env.do(http.MethodGet, path, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		u6AssertNoSentinels(t, "cloud credential list "+path, data, secretsList...)
		if path == "/api/v1/engagements/"+engID+"/cloud/credentials" {
			require.Contains(t, string(data), `"secret_masked":"****"`)
		}
	}

	// U8 Telegram channel token is write-only/masked.
	resp, data = env.do(http.MethodPost, "/api/v1/settings/notifications", map[string]any{
		"name": "u6-sec-bot", "kind": "telegram", "bot_token": u6SecTelegramToken,
		"chat_ids": []any{111}, "enabled": true, "min_severity": "low",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "create notification channel", data, secretsList...)
	channelID := decodeObject(t, data)["id"].(string)
	resp, data = env.do(http.MethodGet, "/api/v1/settings/notifications", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "notification channel list", data, secretsList...)
	require.Contains(t, string(data), `"token_masked":"****"`)
	resp, data = env.do(http.MethodGet, "/api/v1/settings/notifications/"+channelID+"/deliveries", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "notification deliveries", data, secretsList...)

	// M6 OAST settings token is write-only/masked and sealed at rest.
	seedOASTAllowlist(t, env.st, "oast.example.test")
	resp, data = env.do(http.MethodPut, "/api/v1/settings/oast", map[string]any{
		"enabled": true, "server_url": "https://oast.example.test",
		"allow_private": false, "token": u6SecOASTTokenSentinel,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "update oast settings", data, secretsList...)
	resp, data = env.do(http.MethodGet, "/api/v1/settings/oast", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	u6AssertNoSentinels(t, "get oast settings", data, secretsList...)
	require.Contains(t, string(data), `"token_set":true`)

	// Raw database bytes must not contain any sealed/plain secret.
	for _, path := range u6DBSourcePaths(t, env.st) {
		raw, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		require.NoError(t, err)
		u6AssertNoSentinels(t, "db raw "+path, raw, secretsList...)
	}
	// Events/audit payloads must not contain secrets either.
	events, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Limit: 1000})
	require.NoError(t, err)
	for _, ev := range events {
		u6AssertNoSentinels(t, "event payload "+ev.Kind, []byte(ev.PayloadJSON), secretsList...)
	}
}

func TestU6SecurityBoundsAndMalformedBodiesNewEndpoints(t *testing.T) {
	env := newU6SecurityEnv(t)
	engID := createTestEngagement(t, env.ts, env.token, map[string]any{"name": "U6 bounds"})
	oversized := strings.Repeat("A", (1<<20)+2048)

	rawRequest := func(method, path, body string) (*http.Response, []byte) {
		t.Helper()
		req, err := http.NewRequest(method, env.ts.URL+path, strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+env.token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp, data
	}
	assertBad := func(label string, resp *http.Response, data []byte) {
		t.Helper()
		require.Contains(t, []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge}, resp.StatusCode, "%s: %s", label, string(data))
		for _, sentinel := range []string{env.token, u6SecErrorEchoSentinel, env.dir} {
			require.NotContains(t, string(data), sentinel, "%s leaked %q", label, sentinel)
		}
		for _, bad := range []string{"sqlite", "goroutine", "panic"} {
			require.NotContains(t, strings.ToLower(string(data)), bad, "%s leaked internals", label)
		}
	}

	// Metrics strict query rejection (no echo of query value).
	resp, data := env.do(http.MethodGet, "/api/v1/metrics/operational?foo="+u6SecErrorEchoSentinel, nil)
	assertBad("metrics unknown query", resp, data)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	require.NotContains(t, string(data), u6SecErrorEchoSentinel)

	// Retention settings/run malformed JSON, unknown fields, ranges, oversized body.
	validRetention := `{"artifacts_orphan_days":30,"backup_keep_count":7,"backup_max_age_days":30,"logs_max_age_days":30,"kb_pending_days":0,"report_days":0,"schedule_enabled":true}`
	for label, body := range map[string]string{
		"retention invalid json":    `{"artifacts_orphan_days":`,
		"retention unknown field":   strings.Replace(validRetention, `"schedule_enabled":true`, `"schedule_enabled":true,"unknown":"`+u6SecErrorEchoSentinel+`"`, 1),
		"retention range negative":  strings.Replace(validRetention, `"artifacts_orphan_days":30`, `"artifacts_orphan_days":-1`, 1),
		"retention range too large": strings.Replace(validRetention, `"artifacts_orphan_days":30`, `"artifacts_orphan_days":3651`, 1),
		"retention null":            `null`,
		"retention oversized":       `{"artifacts_orphan_days":30,"backup_keep_count":7,"backup_max_age_days":30,"logs_max_age_days":30,"kb_pending_days":0,"report_days":0,"schedule_enabled":true,"pad":"` + oversized + `"}`,
	} {
		resp, data := rawRequest(http.MethodPut, "/api/v1/settings/retention", body)
		assertBad(label, resp, data)
	}
	for label, body := range map[string]string{
		"retention run invalid json":  `{`,
		"retention run unknown field": `{"dry_run":true,"unknown":"` + u6SecErrorEchoSentinel + `"}`,
		"retention run wrong type":    `{"dry_run":"yes"}`,
		"retention run oversized":     `{"dry_run":true,"pad":"` + oversized + `"}`,
	} {
		resp, data := rawRequest(http.MethodPost, "/api/v1/retention/run", body)
		assertBad(label, resp, data)
	}

	// Training-capture settings bounds/unknown/null/oversized.
	for label, body := range map[string]string{
		"capture invalid json":  `{`,
		"capture unknown field": `{"default_trace_capture_mode":"full","unknown":"` + u6SecErrorEchoSentinel + `"}`,
		"capture invalid mode":  `{"default_trace_capture_mode":"everything"}`,
		"capture wrong type":    `{"default_trace_capture_mode":123}`,
		"capture oversized":     `{"default_trace_capture_mode":"` + oversized + `"}`,
	} {
		resp, data := rawRequest(http.MethodPut, "/api/v1/settings/training-capture", body)
		assertBad(label, resp, data)
	}

	// U8 notification channel strict validation (token/unknown/null/oversized)
	// never echoes supplied secrets.
	notifyBody := func(extra string) string {
		return `{"name":"u6-bounds","kind":"telegram","bot_token":"` + u6SecTelegramToken + `","chat_ids":[111],"enabled":true,"min_severity":"low"` + extra + `}`
	}
	for label, body := range map[string]string{
		"notify invalid json":    `{`,
		"notify unknown field":   notifyBody(`,"unknown":"` + u6SecErrorEchoSentinel + `"`),
		"notify null token":      `{"name":"u6-bounds","kind":"telegram","bot_token":null,"chat_ids":[111]}`,
		"notify invalid token":   `{"name":"u6-bounds","kind":"telegram","bot_token":"not-a-token-` + u6SecTelegramToken + `","chat_ids":[111]}`,
		"notify invalid chat id": `{"name":"u6-bounds","kind":"telegram","bot_token":"` + u6SecTelegramToken + `","chat_ids":["abc"]}`,
		"notify oversized":       notifyBody(`,"pad":"` + oversized + `"`),
	} {
		resp, data := rawRequest(http.MethodPost, "/api/v1/settings/notifications", body)
		assertBad(label, resp, data)
		require.NotContains(t, string(data), u6SecTelegramToken, label)
	}
	for label, body := range map[string]string{
		"notify update invalid json":  `{`,
		"notify update unknown field": `{"name":"x","unknown":"` + u6SecErrorEchoSentinel + `"}`,
		"notify update null field":    `{"name":null}`,
		"notify update wrong type":    `{"enabled":"yes"}`,
		"notify update oversized":     `{"name":"` + oversized + `"}`,
	} {
		resp, data := rawRequest(http.MethodPut, "/api/v1/settings/notifications/u6-missing", body)
		assertBad(label, resp, data)
		require.NotContains(t, string(data), u6SecErrorEchoSentinel, label)
	}
	for _, query := range []string{"0", "201", "abc"} {
		resp, data := env.do(http.MethodGet, "/api/v1/settings/notifications/u6-missing/deliveries?limit="+query, nil)
		if resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusNotFound {
			require.Failf(t, "delivery limit bounds", "limit=%s status=%d body=%s", query, resp.StatusCode, string(data))
		}
		u6AssertNoSentinels(t, "delivery limit", data, env.token, env.dir, u6SecErrorEchoSentinel)
	}

	// M7 cloud/lab settings unknown fields and bounds.
	for label, body := range map[string]string{
		"cloud invalid json":  `{`,
		"cloud unknown field": `{"endpoint_allowlist":{},"credential_ttl_seconds":300,"rate_limit":{"requests_per_minute":60,"burst":10,"max_concurrent":2},"unknown":"` + u6SecErrorEchoSentinel + `"}`,
		"cloud ttl too small": `{"endpoint_allowlist":{},"credential_ttl_seconds":29,"rate_limit":{"requests_per_minute":60,"burst":10,"max_concurrent":2}}`,
		"cloud ttl too large": `{"endpoint_allowlist":{},"credential_ttl_seconds":3601,"rate_limit":{"requests_per_minute":60,"burst":10,"max_concurrent":2}}`,
		"cloud bad allowlist": `{"endpoint_allowlist":{"aws":["http://sts.amazonaws.com"]},"credential_ttl_seconds":300,"rate_limit":{"requests_per_minute":60,"burst":10,"max_concurrent":2}}`,
		"cloud oversized":     `{"endpoint_allowlist":{"aws":["` + oversized + `"]},"credential_ttl_seconds":300,"rate_limit":{"requests_per_minute":60,"burst":10,"max_concurrent":2}}`,
	} {
		resp, data := rawRequest(http.MethodPut, "/api/v1/settings/cloud", body)
		assertBad(label, resp, data)
	}
	for label, body := range map[string]string{
		"lab invalid json":    `{`,
		"lab unknown field":   `{"allowed_lab_profiles":[],"enabled_services":[],"confirm":true,"unknown":"` + u6SecErrorEchoSentinel + `"}`,
		"lab unknown profile": `{"allowed_lab_profiles":["lab-bogus"],"enabled_services":[],"confirm":true}`,
		"lab no confirm":      `{"allowed_lab_profiles":["lab-isolated"],"enabled_services":["sliver"],"confirm":false}`,
		"lab oversized":       `{"allowed_lab_profiles":["` + oversized + `"],"enabled_services":[],"confirm":true}`,
	} {
		resp, data := rawRequest(http.MethodPut, "/api/v1/settings/lab", body)
		assertBad(label, resp, data)
	}
	// Cloud account/credential validation errors never echo secrets.
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/"+engID+"/cloud/accounts", map[string]any{
		"provider": "oracle", "account_id": "123", "unknown": u6SecErrorEchoSentinel,
	})
	assertBad("cloud account unknown field", resp, data)
	// OAST settings unknown field / invalid URL.
	seedOASTAllowlist(t, env.st, "oast.example.test")
	for label, body := range map[string]string{
		"oast invalid json":  `{`,
		"oast unknown field": `{"enabled":false,"unknown":"` + u6SecErrorEchoSentinel + `"}`,
		"oast bad host":      `{"enabled":true,"server_url":"https://evil.example","token":"` + u6SecErrorEchoSentinel + `"}`,
		"oast oversized":     `{"enabled":false,"token":"` + oversized + `"}`,
	} {
		resp, data := rawRequest(http.MethodPut, "/api/v1/settings/oast", body)
		assertBad(label, resp, data)
		require.NotContains(t, string(data), u6SecErrorEchoSentinel, label)
	}
}

func TestU6SecurityArtifactContentTraversalSanitized(t *testing.T) {
	env := newU6SecurityEnv(t)
	outside := filepath.Join(t.TempDir(), "u6-outside-secret-file.txt")
	require.NoError(t, os.WriteFile(outside, []byte(u6SecTraversalSecret), 0o600))
	require.NoError(t, os.MkdirAll(env.art.Dir, 0o700))
	link := filepath.Join(env.art.Dir, "u6-escape-link")
	require.NoError(t, os.Symlink(outside, link))
	for _, tc := range []struct {
		id   string
		path string
	}{
		{"u6-art-outside", outside},
		{"u6-art-traversal", filepath.Join("..", "u6-outside-secret-file.txt")},
		{"u6-art-symlink", link},
	} {
		sum := sha256.Sum256([]byte("u6-art:" + tc.id))
		require.NoError(t, env.st.CreateArtifact(env.ctx, domain.Artifact{
			ID: tc.id, RunID: "run-u6", Path: tc.path, MediaType: "text/plain",
			Size: int64(len(u6SecTraversalSecret)), SHA256: hex.EncodeToString(sum[:]),
			Provenance: "u6-path", Trust: domain.ArtifactUntrusted, CreatedAt: env.now,
		}))
		resp, data := env.do(http.MethodGet, "/api/v1/artifacts/"+url.PathEscape(tc.id)+"/content", nil)
		require.Equal(t, http.StatusInternalServerError, resp.StatusCode, "%s: %s", tc.id, string(data))
		require.Equal(t, "internal_error", errorCode(t, data))
		u6AssertNoSentinels(t, "artifact traversal "+tc.id, data, u6SecTraversalSecret, outside, env.dir)
		require.NotContains(t, string(data), "artifacts:")
	}
	// Static server must not serve /data or log directories over HTTP.
	resp, data := env.do(http.MethodGet, "/data/rt.db", nil)
	require.Contains(t, []int{http.StatusNotFound, http.StatusUnauthorized}, resp.StatusCode)
	u6AssertNoSentinels(t, "static data path", data, env.token, env.dir)
}
