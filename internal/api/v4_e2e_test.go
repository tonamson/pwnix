package api

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/campaign"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/platform"
)

const v4TelegramSentinel = "TELEGRAM_OPERATOR_SENTINEL_4a8c2e1f"

type v4LeakCaptureSender struct {
	mu    sync.Mutex
	texts []string
}

func (s *v4LeakCaptureSender) Send(_ context.Context, text string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.texts = append(s.texts, text)
	return nil
}

func (s *v4LeakCaptureSender) Texts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.texts...)
}

func v4RepoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	require.True(t, ok)
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	_, err := os.Stat(filepath.Join(root, "go.mod"))
	require.NoError(t, err)
	return root
}

func v4AssertDirFilesAbsent(t *testing.T, root string, needles ...string) {
	t.Helper()
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if d.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, needle := range needles {
			require.NotContains(t, string(data), needle, "operator secret leaked into file %s", path)
		}
		return nil
	})
	if os.IsNotExist(err) {
		return
	}
	require.NoError(t, err)
}

func v4CaptureUnboundEvidence(t *testing.T, env *v4TestEnv, engagementID, captureSource string, kind domain.EvidenceKind, raw []byte) domain.TargetEvidence {
	t.Helper()
	store := &evidence.Store{
		Records: env.st, Sealer: env.sealer, Dir: env.evStore.Dir,
		OperatorSecrets: env.redactor, Base: env.redactor, Exempt: env.evStore.Exempt, Now: env.nowFn,
	}
	ev, err := store.Capture(env.ctx, evidence.Capture{
		EngagementID: engagementID, CaptureSource: captureSource,
		ScopeRef: "scope-test", ApprovalID: "approval-test",
		Class: domain.SecretClassTargetEvidence, Kind: kind, Encoding: "utf-8", Raw: raw,
	})
	require.NoError(t, err)
	return ev
}

func v4SeedImpactProofWithStatus(t *testing.T, env *v4TestEnv, id, engagementID string, goal domain.ImpactGoalV4, kind string, evidenceIDs []string, status domain.ImpactProofStatus) domain.ImpactProof {
	t.Helper()
	proof := domain.ImpactProof{
		ID: id, EngagementID: engagementID, Goal: goal, Kind: kind,
		TargetRef: "/api/server-state", BeforeJSON: `{"state":"before"}`,
		AfterJSON: `{"state":"after"}`, ProofSHA256: "sha256:" + strings.Repeat("d", 64),
		EvidenceIDs: evidenceIDs, ExploitActor: "exploit-v4-e2e",
		Status: domain.ImpactProofDraft, CreatedAt: env.now, UpdatedAt: env.now,
	}
	require.NoError(t, env.st.CreateImpactProof(env.ctx, proof))
	if status != domain.ImpactProofDraft {
		require.NoError(t, env.st.UpdateImpactProofStatus(env.ctx, id, status, "verifier-v4-e2e"))
		proof.Status = status
		proof.VerifiedBy = "verifier-v4-e2e"
	}
	return proof
}

// TestV4NoFakeEvidence proves screenshots, client captures and client-claim
// proof kinds never satisfy a V4 platform impact goal or impact-proof row,
// even when the evidence row custody was verified.
func TestV4NoFakeEvidence(t *testing.T) {
	env := newV4TestEnv(t)
	eng := env.seedEngagement("no-fake-evidence")
	cov := campaign.NewCoverageService(env.st, env.redactor)

	// Legacy finding screenshot evidence plus a verified proof row is rejected.
	require.NoError(t, env.st.CreateEvidence(env.ctx, domain.Evidence{
		ID: "ev-screenshot-legacy", EngagementID: eng, Kind: domain.EvidenceKindScreenshot,
		Title: "screenshot only", Trust: domain.EvidenceTrustVerified,
		Citation: "client screenshot", CreatedAt: env.now,
	}))
	v4SeedImpactProofWithStatus(t, env, "proof-legacy-screenshot", eng,
		domain.GoalCurrencyOrItemMinting, "server_ledger",
		[]string{"ev-screenshot-legacy"}, domain.ImpactProofVerified)
	err := cov.RequireProof(env.ctx, eng, string(domain.GoalCurrencyOrItemMinting))
	require.Error(t, err)
	require.Equal(t, platform.CodeEvidenceProofRequired, platform.Code(err))

	// A captured target-evidence row whose capture source is a screenshot is
	// still not proof, even after custody verification and a verifier row.
	raw := []byte(`{"balance":999999,"screenshot":"forged-client-view"}`)
	ev := v4CaptureUnboundEvidence(t, env, eng, "android_screenshot", domain.EvidenceKindLedgerState, raw)
	require.Equal(t, domain.CustodyCaptured, ev.Custody)

	resp, body := env.do(http.MethodGet, "/api/v1/evidence/"+ev.ID, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
	require.NotContains(t, string(body), "forged-client-view")
	require.NotContains(t, string(body), "999999")

	resp, body = env.do(http.MethodPost, "/api/v1/evidence/"+ev.ID+"/verify", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
	require.NotContains(t, string(body), "forged-client-view")
	verifiedEv, err := env.st.GetTargetEvidence(env.ctx, ev.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CustodyVerified, verifiedEv.Custody)

	v4SeedImpactProofWithStatus(t, env, "proof-screenshot-source", eng,
		domain.GoalCurrencyOrItemMinting, "server_ledger",
		[]string{ev.ID}, domain.ImpactProofVerified)
	err = cov.RequireProof(env.ctx, eng, string(domain.GoalCurrencyOrItemMinting))
	require.Error(t, err)
	require.Equal(t, platform.CodeEvidenceProofRequired, platform.Code(err))

	// A proof row whose kind claims a screenshot is rejected fail-closed at
	// domain/store validation.
	badProof := domain.ImpactProof{
		ID: "proof-kind-screenshot", EngagementID: eng,
		Goal: domain.GoalCurrencyOrItemMinting, Kind: "client_screenshot",
		TargetRef: "/api/ledger", BeforeJSON: `{"balance":0}`,
		AfterJSON: `{"balance":100}`, ProofSHA256: "sha256:" + strings.Repeat("e", 64),
		EvidenceIDs: []string{ev.ID}, ExploitActor: "exploit-v4-e2e",
		Status: domain.ImpactProofDraft, CreatedAt: env.now, UpdatedAt: env.now,
	}
	err = env.st.CreateImpactProof(env.ctx, badProof)
	require.Error(t, err)
	require.Equal(t, platform.CodeEvidenceProofRequired, platform.Code(err))

	// No goal becomes proven; API impact proof list stays clean.
	err = cov.RequireProof(env.ctx, eng, string(domain.GoalCurrencyOrItemMinting))
	require.Equal(t, platform.CodeEvidenceProofRequired, platform.Code(err))
	resp, body = env.do(http.MethodGet, "/api/v1/campaigns/"+eng+"/impact-proofs", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
	require.NotContains(t, string(body), "forged-client-view")
}

// TestV4NoOperatorSecretLeak sweeps operator sentinels across input flows,
// DB/WAL, artifacts/evidence files, audit events, API responses, Telegram
// summaries, report non-evidence text and UI source. Target evidence remains
// readable from its dedicated encrypted surface; operator secrets never appear.
func TestV4NoOperatorSecretLeak(t *testing.T) {
	env := newV4TestEnv(t)
	env.redactor.AddSecret(v4TelegramSentinel)
	sentinels := []string{v4TestOperatorSecret, v4TelegramSentinel}
	eng := env.seedEngagement("operator-secret-leak")
	ctx := env.ctx

	// Upload with operator sentinel in authorization note is redacted before
	// persistence and response.
	resp, data := env.uploadAppArtifact(env.token, eng, "mobile_android",
		"owner authorized "+v4TestOperatorSecret+" "+v4TelegramSentinel, "leak.apk",
		append([]byte("PK\x03\x04"), []byte("operator-leak-apk")...), nil)
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	for _, s := range sentinels {
		require.NotContains(t, string(data), s)
	}
	appID := mustJSONBody(t, data)["id"].(string)

	// Device and target metadata with sentinels are redacted.
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/devices", map[string]any{
		"platform": "android", "profile": "lab-android-emulator",
		"authorization_note": "device " + v4TestOperatorSecret,
		"metadata":           map[string]any{"note": v4TelegramSentinel},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	for _, s := range sentinels {
		require.NotContains(t, string(data), s)
	}
	deviceID := mustJSONBody(t, data)["id"].(string)
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/app-targets", map[string]any{
		"target_kind": "mobile_android", "name": "target " + v4TestOperatorSecret,
		"platform": "android", "artifact_id": appID, "device_id": deviceID,
		"endpoint": "127.0.0.1", "authorization_note": "target " + v4TelegramSentinel,
		"metadata": map[string]any{"label": v4TestOperatorSecret},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	for _, s := range sentinels {
		require.NotContains(t, string(data), s)
	}

	// Lab spec expect text is redacted before persistence.
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/labs", map[string]any{
		"kind": "mobile", "profile": "lab-android-emulator",
		"steps": []map[string]any{{
			"role": "exploit", "tool": "adb_action",
			"expect": "expect " + v4TestOperatorSecret + " " + v4TelegramSentinel,
		}},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	for _, s := range sentinels {
		require.NotContains(t, string(data), s)
	}

	// Operator-class and exact-operator-secret evidence capture is rejected.
	before, err := env.st.ListTargetEvidence(ctx, eng)
	require.NoError(t, err)
	_, err = env.evStore.Capture(ctx, evidence.Capture{
		EngagementID: eng, CaptureSource: "rea_static", ScopeRef: "scope-x", ApprovalID: "apr-x",
		Class: domain.SecretClassOperator, Kind: domain.EvidenceKindSessionToken,
		Raw: []byte(v4TestOperatorSecret),
	})
	require.Error(t, err)
	require.Equal(t, platform.CodeOperatorSecretDetected, platform.Code(err))
	_, err = env.evStore.Capture(ctx, evidence.Capture{
		EngagementID: eng, CaptureSource: "rea_static", ScopeRef: "scope-x", ApprovalID: "apr-x",
		Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindPrivateKey,
		Raw: []byte("-----BEGIN PRIVATE KEY-----\n" + v4TelegramSentinel + "\n-----END PRIVATE KEY-----"),
	})
	require.Error(t, err)
	require.Equal(t, platform.CodeOperatorSecretDetected, platform.Code(err))
	after, err := env.st.ListTargetEvidence(ctx, eng)
	require.NoError(t, err)
	require.Len(t, after, len(before))

	// Legitimate target evidence is retained raw in the encrypted store and
	// report appendix; operator sentinels are redacted around it.
	ev := env.seedEvidence(eng, v4TestTargetPEM, domain.EvidenceKindPrivateKey)
	appendixSrc := &evidence.AppendixSource{Reader: env.evStore, Exempt: env.evStore.Exempt, Base: env.redactor}
	appendix, err := appendixSrc.Build(ctx, eng, []string{ev.ID})
	require.NoError(t, err)
	require.Contains(t, appendix, v4TestTargetPEM)
	for _, s := range sentinels {
		require.NotContains(t, appendix, s)
	}
	reportText := "non-evidence report summary " + v4TestOperatorSecret + " " + v4TelegramSentinel + "\n" + appendix
	redactedReport := env.evStore.Exempt.RedactExcept(eng, reportText)
	require.Contains(t, redactedReport, v4TestTargetPEM)
	for _, s := range sentinels {
		require.NotContains(t, redactedReport, s)
	}
	require.Contains(t, redactedReport, "[REDACTED]")
	require.NotContains(t, env.evStore.Exempt.RedactExcept(eng, "summary "+v4TelegramSentinel), v4TelegramSentinel)

	// Telegram summary path redacts payload, dedupe key and delivered text.
	sender := &v4LeakCaptureSender{}
	notifySvc := &campaign.NotifyService{Store: env.st, Redactor: env.redactor, Sender: sender, Now: env.nowFn}
	triggerID, err := notifySvc.Enqueue(ctx, domain.CampaignTrigger{
		EngagementID: eng, Phase: domain.TriggerPhaseLab,
		Kind: domain.TriggerPlatformLabReplayPassed, LabID: "lab-leak",
		DedupeKey: "platform:lab-leak:replay:" + v4TelegramSentinel,
		PayloadRedactedJSON: `{"milestone":"platform_lab_replay_passed","evidence_id":"` + ev.ID +
			`","detail":"` + v4TestOperatorSecret + ` ` + v4TelegramSentinel + `"}`,
	})
	require.NoError(t, err)
	require.NotEmpty(t, triggerID)
	require.Len(t, sender.Texts(), 1)
	for _, s := range sentinels {
		require.NotContains(t, sender.Texts()[0], s)
	}
	storedTrigger, err := env.st.GetCampaignTrigger(ctx, triggerID)
	require.NoError(t, err)
	for _, s := range sentinels {
		require.NotContains(t, storedTrigger.PayloadRedactedJSON, s)
		require.NotContains(t, storedTrigger.DedupeKey, s)
	}

	// API non-raw responses and events never expose either sentinel.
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
		"/api/v1/iap/fixtures?engagement_id=" + eng,
	}
	for _, path := range paths {
		resp, body := env.do(http.MethodGet, path, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, path+": "+string(body))
		for _, s := range sentinels {
			require.NotContains(t, string(body), s, "API response leaked operator sentinel: "+path)
		}
	}
	// Raw evidence is target proof only; operator sentinels remain absent.
	resp, body := env.do(http.MethodGet, "/api/v1/evidence/"+ev.ID+"/raw", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
	require.Equal(t, v4TestTargetPEM, string(body))
	for _, s := range sentinels {
		require.NotContains(t, string(body), s)
	}
	resp, body = env.doToken(env.noRawToken, http.MethodGet, "/api/v1/evidence/"+ev.ID+"/raw", nil)
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(body))
	for _, s := range sentinels {
		require.NotContains(t, string(body), s)
	}

	events, err := env.st.ListEventsFiltered(ctx, storeEventFilterAll())
	require.NoError(t, err)
	require.NotEmpty(t, events)
	for _, evt := range events {
		for _, s := range sentinels {
			require.NotContains(t, evt.PayloadJSON, s, "audit event %s leaked operator sentinel", evt.Kind)
		}
	}

	// Database/WAL, artifacts and encrypted evidence files are clean.
	v4AssertDirFilesAbsent(t, env.dir, sentinels...)

	// UI source must never embed secrets or persist raw evidence locally; the
	// viewer only obtains raw bytes through getEvidenceRaw on explicit action.
	root := v4RepoRoot(t)
	uiFiles := []string{
		"web/components/EvidenceViewer.tsx",
		"web/components/PlatformSettingsClient.tsx",
		"web/components/PlatformLabPanel.tsx",
		"web/components/AppArtifactPanel.tsx",
		"web/components/IAPLedgerPanel.tsx",
		"web/components/MITMPanel.tsx",
		"web/messages/en.json",
		"web/messages/vi.json",
	}
	for _, rel := range uiFiles {
		data, err := os.ReadFile(filepath.Join(root, rel))
		require.NoError(t, err, rel)
		for _, s := range sentinels {
			require.NotContains(t, string(data), s, "UI source %s contains operator sentinel", rel)
		}
	}
	viewer, err := os.ReadFile(filepath.Join(root, "web/components/EvidenceViewer.tsx"))
	require.NoError(t, err)
	require.Contains(t, string(viewer), "getEvidenceRaw")
	require.Contains(t, string(viewer), "revealed")
	require.NotContains(t, string(viewer), "localStorage")
	require.NotContains(t, string(viewer), "sessionStorage")

	// The evidence list API payload that feeds the UI is masked and clean too.
	resp, body = env.do(http.MethodGet, "/api/v1/campaigns/"+eng+"/evidence", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
	require.Contains(t, string(body), `"masked_preview"`)
	require.NotContains(t, string(body), v4TestTargetPEM)
	for _, s := range sentinels {
		require.NotContains(t, string(body), s)
	}
}
