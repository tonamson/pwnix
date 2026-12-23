package notify_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/notify"
	"pwnix/internal/policy"
	"pwnix/internal/queue"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

type e2eTelegramRequest struct {
	Path   string
	ChatID int64
	Text   string
}

type e2eTelegramServer struct {
	mu     sync.Mutex
	reqs   []e2eTelegramRequest
	nextID int64
}

func (s *e2eTelegramServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ChatID                int64  `json:"chat_id"`
		Text                  string `json:"text"`
		DisableWebPagePreview bool   `json:"disable_web_page_preview"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	s.nextID++
	id := s.nextID
	s.reqs = append(s.reqs, e2eTelegramRequest{Path: r.URL.Path, ChatID: body.ChatID, Text: body.Text})
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = fmt.Fprintf(w, `{"ok":true,"result":{"message_id":%d}}`, id)
}

func (s *e2eTelegramServer) snapshot() []e2eTelegramRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]e2eTelegramRequest, len(s.reqs))
	copy(out, s.reqs)
	return out
}

func e2eJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	return string(raw)
}

func e2eDirContains(t *testing.T, dir string, needle []byte) bool {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		require.NoError(t, err)
		if bytes.Contains(data, needle) {
			return true
		}
	}
	return false
}

func e2eDrainNotifyJobs(t *testing.T, ctx context.Context, q *queue.SQLiteQueue, eng *engine.Engine) []queue.Job {
	t.Helper()
	var jobs []queue.Job
	for {
		job, err := q.Claim(ctx, "e2e-worker", 30*time.Second)
		require.NoError(t, err)
		if job == nil {
			return jobs
		}
		require.Equal(t, engine.JobKindNotifyFinding, job.Kind)
		require.NoError(t, eng.HandleJob(ctx, *job))
		require.NoError(t, q.Complete(ctx, job.ID, "e2e-worker"))
		jobs = append(jobs, *job)
	}
}

func e2eNotifyPayload(t *testing.T, job queue.Job) engine.NotifyFindingPayload {
	t.Helper()
	var payload engine.NotifyFindingPayload
	require.NoError(t, json.Unmarshal(job.Payload, &payload))
	return payload
}

func e2eDeliveries(t *testing.T, ctx context.Context, st *store.Store) []domain.NotificationDelivery {
	t.Helper()
	deliveries, err := st.ListNotificationDeliveries(ctx, "", 1000)
	require.NoError(t, err)
	return deliveries
}

func e2eFinding(t *testing.T, svc *verify.Service, engagementID, runID, title string, severity domain.Severity, assets []string, mutate func(*domain.Finding)) domain.Finding {
	t.Helper()
	if assets == nil {
		assets = []string{}
	}
	f := domain.Finding{
		EngagementID:           engagementID,
		RunID:                  runID,
		NodeID:                 "node-e2e",
		Title:                  title,
		Severity:               severity,
		Status:                 domain.FindingStatusCandidate,
		AffectedAssetIDsJSON:   e2eJSON(t, assets),
		CWEIDsJSON:             "[]",
		CVEIDsJSON:             "[]",
		AttackTechniqueIDsJSON: "[]",
		Summary:                "summary",
		Impact:                 "impact",
		Remediation:            "fix",
		VerificationPolicy:     domain.VerificationPolicyStandard,
	}
	if mutate != nil {
		mutate(&f)
	}
	created, err := svc.CreateFinding(context.Background(), f)
	require.NoError(t, err)
	return created
}

func e2ePOC(t *testing.T, ctx context.Context, svc *verify.Service, findingID, label string) domain.POC {
	t.Helper()
	poc, err := svc.SubmitPOC(ctx, domain.POC{
		FindingID:         findingID,
		Title:             "PoC " + label,
		Language:          domain.POCLanguagePython,
		ScriptArtifactID:  "script-" + label,
		Entrypoint:        "poc.py",
		ExpectedCheckJSON: `{"kind":"marker","value":"E2E"}`,
	})
	require.NoError(t, err)
	return poc
}

func e2eRecordPass(t *testing.T, ctx context.Context, svc *verify.Service, poc domain.POC) domain.POCRun {
	t.Helper()
	run, err := svc.RecordPOCRun(ctx, domain.POCRun{
		POCID:     poc.ID,
		FindingID: poc.FindingID,
		Mode:      domain.POCRunModeLabReplica,
		Result:    domain.POCRunResultPass,
	})
	require.NoError(t, err)
	return run
}

func e2ePass(t *testing.T, ctx context.Context, svc *verify.Service, findingID, label string) domain.POCRun {
	t.Helper()
	poc := e2ePOC(t, ctx, svc, findingID, label)
	return e2eRecordPass(t, ctx, svc, poc)
}

func e2eProposal(members []domain.Finding, title, proposed string) agents.ChainProposal {
	ids := make([]string, 0, len(members))
	titles := make([]string, 0, len(members))
	steps := make([]agents.ChainStep, 0, len(members))
	for i, member := range members {
		ids = append(ids, member.ID)
		titles = append(titles, member.Title)
		steps = append(steps, agents.ChainStep{
			Order:        i + 1,
			FindingID:    member.ID,
			FindingTitle: member.Title,
			Action:       "execute chain step " + member.Title,
			Evidence:     "evidence from " + member.ID,
		})
	}
	return agents.ChainProposal{
		Title:               title,
		MemberFindingIDs:    ids,
		MemberFindingTitles: titles,
		Steps:               steps,
		Prerequisites:       []string{"reachable entry point"},
		ProposedSeverity:    proposed,
		Summary:             "candidate chain from e2e findings",
		Impact:              "chain impact",
		Remediation:         "apply both remediations",
	}
}

func e2eRequestApproval(t *testing.T, ctx context.Context, appr *approval.Service, chains *verify.ChainService, chain domain.FindingChain, memberIDs []string, kind domain.ApprovalKind, input verify.ChainVerificationInput) (domain.Approval, string) {
	t.Helper()
	input.ApprovalID = ""
	input.ApprovalHash = ""
	binding := verify.NewChainApprovalBinding(&chain, memberIDs, kind, input, chains.Redactor)
	raw, err := binding.CanonicalJSON()
	require.NoError(t, err)
	hash, err := binding.Hash()
	require.NoError(t, err)
	requested, err := appr.Request(ctx, approval.RequestInput{
		EngagementID:       chain.EngagementID,
		ApprovalKind:       kind,
		RunID:              chain.RunID,
		Description:        "verify finding chain: " + chain.Title,
		Risk:               "high",
		ProposedActionJSON: raw,
		InvocationHash:     hash,
	})
	require.NoError(t, err)
	approved, err := appr.Decide(ctx, requested.ID, domain.ApprovalApproved, "approved e2e")
	require.NoError(t, err)
	return *approved, hash
}

func e2eEventPayload(t *testing.T, ev domain.Event) map[string]any {
	t.Helper()
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
	return payload
}

func TestNotificationChainE2E(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbDir := filepath.Join(dir, "db")
	require.NoError(t, os.MkdirAll(dbDir, 0o700))
	st, err := store.Open(ctx, filepath.Join(dbDir, "e2e.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	// Capture default slog output and assert no token/secret is ever logged.
	var logBuf bytes.Buffer
	oldLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, nil)))
	t.Cleanup(func() { slog.SetDefault(oldLogger) })

	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	sealer, err := secrets.New(bytes.Repeat([]byte{0x73}, 32))
	require.NoError(t, err)
	redactor := vault.NewRedactor()
	const exactSecret = "exact-notify-secret"
	redactor.AddSecret(exactSecret)

	fake := &e2eTelegramServer{}
	tg := httptest.NewServer(fake)
	t.Cleanup(tg.Close)

	const (
		botToken = "123456:E2E_TOKEN_abc-9"
		engID    = "eng-e2e"
		otherEng = "eng-other"
		runID    = "run-e2e"
		otherRun = "run-other"
	)
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "E2E Engagement", Client: "Acme", ContractRef: "C-1", AuthorizedBy: "Operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: otherEng, Name: "Other Engagement", Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: runID, EngagementID: engID, Goal: "notify chain e2e", Origin: domain.OriginAPI,
		Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: now, StartedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: otherRun, EngagementID: otherEng, Goal: "foreign run", Origin: domain.OriginAPI,
		Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: now, StartedAt: now,
	}))

	q := queue.NewSQLite(st.DB(), queue.WithClock(clock))
	verifier := &verify.Service{Store: st, Now: clock, MinLabReplays: 1}
	approvals := &approval.Service{Store: st, Now: clock}
	caps := &policy.CapTracker{Store: st, Now: clock}
	notifier := &notify.Service{
		Store: st, Sealer: sealer, Redactor: redactor, Now: clock,
		HTTP: &http.Client{Timeout: 10 * time.Second}, TelegramBaseURL: tg.URL,
		PublicBaseURL: "https://pwnix.example",
	}

	channel, err := notifier.CreateChannel(ctx, notify.ChannelInput{
		Name: "E2E Telegram", Kind: domain.NotificationChannelKindTelegram,
		BotToken: botToken, ChatIDs: []int64{111, 222}, Enabled: true,
		MinSeverity: domain.SeverityMedium,
	})
	require.NoError(t, err)

	var eng *engine.Engine
	chains := &verify.ChainService{
		Store: st, Now: clock, Approvals: approvals, Findings: verifier, Redactor: redactor,
		OnChainEvent: func(cbCtx context.Context, chain domain.FindingChain, eventKind string) {
			if eng == nil {
				return
			}
			switch eventKind {
			case domain.NotificationEventChainCreated, domain.NotificationEventChainUpgraded:
			default:
				return
			}
			_, _ = eng.EnqueueNotificationBestEffort(cbCtx, engine.NotifyFindingPayload{
				ChainID: chain.ID, EventKind: eventKind, EngagementID: chain.EngagementID,
				RunID: chain.RunID, Severity: string(chain.ChainSeverity),
				DedupeKey: "chain:" + chain.ID + ":" + eventKind + ":" + string(chain.ChainSeverity),
			})
		},
	}
	verifier.OnFindingEvent = func(cbCtx context.Context, finding domain.Finding, eventKind string) {
		if eng == nil {
			return
		}
		switch eventKind {
		case domain.NotificationEventNewFinding, domain.NotificationEventFindingVerified:
		default:
			return
		}
		_, _ = eng.EnqueueNotificationBestEffort(cbCtx, engine.NotifyFindingPayload{
			FindingID: finding.ID, EventKind: eventKind, EngagementID: finding.EngagementID,
			RunID: finding.RunID, Severity: string(finding.Severity),
			DedupeKey: "finding:" + finding.ID + ":" + eventKind,
		})
	}
	eng = engine.New(engine.Config{
		Store: st, Queue: q, Now: clock, WorkerID: "e2e-worker",
		Redactor: redactor, Verify: verifier, Approvals: approvals, Caps: caps,
		Notifier: notifier, Chains: chains, ChainService: chains,
		Sleep: func(ctx context.Context, _ time.Duration) error { return ctx.Err() },
	})
	require.NoError(t, eng.RegisterExperimentKind(engine.ExperimentKindChainAnalysis, &engine.ChainAnalysisHandler{
		Store: st, Chains: chains, Now: clock, Caps: caps,
	}))

	// --- Finding notifications: low filtered by min_severity=medium, medium/high sent.
	lowFinding := e2eFinding(t, verifier, engID, runID, "Low entry finding", domain.SeverityLow, []string{"asset-shared"}, nil)
	mediumFinding := e2eFinding(t, verifier, engID, runID, "Medium impact finding", domain.SeverityMedium, []string{"asset-shared"}, nil)
	highFinding := e2eFinding(t, verifier, engID, runID, "High finding "+exactSecret, domain.SeverityHigh, []string{"asset-high"}, func(f *domain.Finding) {
		f.Title = "High finding " + exactSecret + " " + strings.TrimSpace(strings.Repeat("titlepad ", 24))
		f.VulnClass = strings.Repeat("vector ", 200)
		f.Summary = "contact operator@example.test " + strings.Repeat("summary ", 600) + " " + exactSecret
		f.Impact = strings.Repeat("impact ", 600)
		f.Remediation = strings.Repeat("remedy ", 600)
	})

	// Enqueue a duplicate of the high finding new_finding job to prove
	// delivery-level dedupe through the real queue + store.
	dupJobID, err := eng.EnqueueNotification(ctx, engine.NotifyFindingPayload{
		FindingID: highFinding.ID, EventKind: domain.NotificationEventNewFinding,
		EngagementID: engID, RunID: runID, Severity: string(domain.SeverityHigh),
		DedupeKey: "finding:" + highFinding.ID + ":" + domain.NotificationEventNewFinding,
	})
	require.NoError(t, err)
	require.NotEmpty(t, dupJobID)
	jobs := e2eDrainNotifyJobs(t, ctx, q, eng)
	require.Len(t, jobs, 4)
	highNewJobs := 0
	for _, job := range jobs {
		payload := e2eNotifyPayload(t, job)
		require.Equal(t, engID, payload.EngagementID)
		if payload.FindingID == highFinding.ID && payload.EventKind == domain.NotificationEventNewFinding {
			highNewJobs++
			require.Equal(t, "finding:"+highFinding.ID+":new_finding", payload.DedupeKey)
			require.Equal(t, "high", payload.Severity)
		}
	}
	require.Equal(t, 2, highNewJobs, "duplicate high new_finding job must be enqueued")

	reqs := fake.snapshot()
	require.Len(t, reqs, 4)
	for _, req := range reqs {
		require.Equal(t, "/bot"+botToken+"/sendMessage", req.Path)
		require.LessOrEqual(t, len(req.Text), notify.MaxTelegramMessageBytes)
		require.True(t, utf8.ValidString(req.Text))
		require.NotContains(t, req.Text, botToken)
		require.NotContains(t, req.Text, exactSecret)
		require.NotContains(t, req.Text, "operator@example.test")
		require.Contains(t, req.Text, "Event: new_finding")
	}
	deliveries := e2eDeliveries(t, ctx, st)
	require.Len(t, deliveries, 4)
	sentFindingIDs := map[string]int{}
	for _, d := range deliveries {
		require.Equal(t, channel.ID, d.ChannelID)
		require.Equal(t, domain.NotificationDeliveryStatusSent, d.Status)
		require.Equal(t, 1, d.Attempts)
		require.Empty(t, d.LastError)
		require.Len(t, d.MessageSHA256, 64)
		sentFindingIDs[d.FindingID]++
	}
	require.Zero(t, sentFindingIDs[lowFinding.ID], "low finding is below min_severity=medium")
	require.Equal(t, 2, sentFindingIDs[mediumFinding.ID])
	require.Equal(t, 2, sentFindingIDs[highFinding.ID])

	highSent := false
	cappedSent := false
	for _, req := range reqs {
		if strings.Contains(req.Text, "High finding") {
			highSent = true
			require.Contains(t, req.Text, "[REDACTED]")
			require.NotContains(t, req.Text, exactSecret)
			require.NotContains(t, req.Text, "operator@example.test")
			if len(req.Text) == notify.MaxTelegramMessageBytes {
				cappedSent = true
			}
		}
	}
	require.True(t, highSent, "high finding message must be sent")
	require.True(t, cappedSent, "long high finding message must be capped at 4096 bytes")

	// --- Verify flow: low (filtered) and medium (finding_verified sent).
	lowPass := e2ePass(t, ctx, verifier, lowFinding.ID, "low")
	jobs = e2eDrainNotifyJobs(t, ctx, q, eng)
	require.Len(t, jobs, 1)
	require.Equal(t, "low", e2eNotifyPayload(t, jobs[0]).Severity)
	require.Equal(t, domain.NotificationEventFindingVerified, e2eNotifyPayload(t, jobs[0]).EventKind)
	require.Len(t, fake.snapshot(), 4, "low finding_verified is below min_severity=medium")
	lowStored, err := st.GetFinding(ctx, lowFinding.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusVerified, lowStored.Status)

	mediumPass := e2ePass(t, ctx, verifier, mediumFinding.ID, "medium")
	jobs = e2eDrainNotifyJobs(t, ctx, q, eng)
	require.Len(t, jobs, 1)
	require.Equal(t, domain.NotificationEventFindingVerified, e2eNotifyPayload(t, jobs[0]).EventKind)
	require.Len(t, fake.snapshot(), 6)
	require.Len(t, e2eDeliveries(t, ctx, st), 6)
	foundVerifiedMessage := false
	for _, req := range fake.snapshot()[4:] {
		require.Contains(t, req.Text, "Event: finding_verified")
		require.Contains(t, req.Text, "Medium impact finding")
		require.Contains(t, req.Text, "Severity: medium")
		require.Contains(t, req.Text, "https://pwnix.example/findings/"+mediumFinding.ID)
		foundVerifiedMessage = true
	}
	require.True(t, foundVerifiedMessage)

	// --- Propose low+medium chain: candidate only, advisory proposed severity.
	proposal := e2eProposal([]domain.Finding{lowFinding, mediumFinding}, "Gadget chain low+medium", string(domain.SeverityCritical))
	chain, err := chains.ProposeChain(ctx, runID, engID, "node-chain-propose", proposal, []string{lowFinding.ID, mediumFinding.ID})
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, chain.Status)
	require.Equal(t, domain.SeverityMedium, chain.ChainSeverity)
	require.Equal(t, domain.SeverityCritical, chain.ProposedSeverity)
	steps, err := st.ListFindingChainSteps(ctx, chain.ID)
	require.NoError(t, err)
	require.Len(t, steps, 2)
	jobs = e2eDrainNotifyJobs(t, ctx, q, eng)
	require.Len(t, jobs, 1)
	require.Equal(t, domain.NotificationEventChainCreated, e2eNotifyPayload(t, jobs[0]).EventKind)
	require.Equal(t, "chain:"+chain.ID+":chain_created:medium", e2eNotifyPayload(t, jobs[0]).DedupeKey)
	require.Len(t, fake.snapshot(), 8)
	createdChainMsg := false
	for _, req := range fake.snapshot()[6:] {
		if strings.Contains(req.Text, "Event: chain_created") {
			createdChainMsg = true
			require.Contains(t, req.Text, "Gadget chain low+medium")
			require.Contains(t, req.Text, "Chain Severity: medium")
			require.Contains(t, req.Text, "Chain Status: candidate")
			require.Contains(t, req.Text, "Proposed Severity (advisory): critical")
			require.Contains(t, req.Text, "https://pwnix.example/chains/"+chain.ID)
		}
	}
	require.True(t, createdChainMsg)

	// --- Verification policy/scope fail-closed before the approved good replay.
	memberIDs := []string{lowFinding.ID, mediumFinding.ID}
	goodPasses := []verify.ChainReplayPass{
		{POCRunID: lowPass.ID, ArtifactID: "replay-art-low", FindingID: lowFinding.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
		{POCRunID: mediumPass.ID, ArtifactID: "replay-art-medium", FindingID: mediumFinding.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
	}
	goodInput := verify.ChainVerificationInput{
		FindingIDs:              memberIDs,
		ReplayPasses:            goodPasses,
		Mode:                    domain.POCRunModeLabReplica,
		EvidenceIDs:             []string{"ev-e2e-1", "ev-e2e-2"},
		ReproductionArtifactIDs: []string{"repro-bundle-e2e"},
		DemonstratedImpact:      "end-to-end chain demonstrated admin takeover",
		DemonstratedSeverity:    string(domain.SeverityCritical),
		VerifiedBy:              "verifier",
	}
	approved, approvalHash := e2eRequestApproval(t, ctx, approvals, chains, *chain, memberIDs, domain.ApprovalKindPocReplay, goodInput)

	// Missing shared approval fails closed.
	_, err = chains.VerifyChain(ctx, chain.ID, goodInput)
	require.Error(t, err)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	require.ErrorIs(t, err, verify.ErrChainApprovalRequired)
	require.NotContains(t, err.Error(), botToken)

	// in_scope_target passes never verify and never consume the approval.
	scopeInput := goodInput
	scopeInput.ReplayPasses = []verify.ChainReplayPass{
		{POCRunID: "target-1", ArtifactID: "art-target-1", FindingID: lowFinding.ID, Passed: true, Mode: domain.POCRunModeInScopeTarget},
		{POCRunID: "target-2", ArtifactID: "art-target-2", FindingID: mediumFinding.ID, Passed: true, Mode: domain.POCRunModeInScopeTarget},
	}
	_, err = chains.VerifyChain(ctx, chain.ID, scopeInput)
	require.Error(t, err)
	require.ErrorIs(t, err, verify.ErrChainReplayInsufficient)
	require.NotContains(t, err.Error(), botToken)

	// Failed lab_replica pass fails closed.
	failedInput := goodInput
	failedInput.ReplayPasses = []verify.ChainReplayPass{
		{POCRunID: "fail-1", ArtifactID: "art-fail-1", FindingID: lowFinding.ID, Passed: false, Mode: domain.POCRunModeLabReplica},
		goodPasses[1],
	}
	_, err = chains.VerifyChain(ctx, chain.ID, failedInput)
	require.Error(t, err)
	require.ErrorIs(t, err, verify.ErrChainReplayFailed)
	require.NotContains(t, err.Error(), botToken)

	// Approval hash tamper fails closed without consuming.
	tampered := goodInput
	tampered.ApprovalID = approved.ID
	tampered.ApprovalHash = "tampered-approval-hash"
	_, err = chains.VerifyChain(ctx, chain.ID, tampered)
	require.Error(t, err)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	require.ErrorIs(t, err, approval.ErrApprovalHashMismatch)
	require.NotContains(t, err.Error(), botToken)

	stillCandidate, err := st.GetFindingChain(ctx, chain.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, stillCandidate.Status)
	stillApproved, err := st.GetApproval(ctx, approved.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalApproved, stillApproved.Status)
	require.True(t, stillApproved.ConsumedAt.IsZero())

	// Good matching lab_replica replay + demonstrated critical + approved shared approval.
	goodInput.ApprovalID = approved.ID
	goodInput.ApprovalHash = approvalHash
	verifiedChain, err := chains.VerifyChain(ctx, chain.ID, goodInput)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusVerified, verifiedChain.Status)
	require.Equal(t, domain.SeverityCritical, verifiedChain.ChainSeverity)
	require.Equal(t, "repro-bundle-e2e", verifiedChain.VerificationArtifactID)
	require.Equal(t, approved.ID, verifiedChain.ApprovalID)
	require.Contains(t, verifiedChain.VerificationRecordJSON, `"consumed_ref":"chain:`+chain.ID+`"`)
	require.Contains(t, verifiedChain.VerificationRecordJSON, `"approval_hash":"`+approvalHash+`"`)
	consumed, err := st.GetApproval(ctx, approved.ID)
	require.NoError(t, err)
	require.False(t, consumed.ConsumedAt.IsZero())
	require.Equal(t, "chain:"+chain.ID, consumed.ConsumedRef)

	jobs = e2eDrainNotifyJobs(t, ctx, q, eng)
	require.Len(t, jobs, 1)
	upgradePayload := e2eNotifyPayload(t, jobs[0])
	require.Equal(t, domain.NotificationEventChainUpgraded, upgradePayload.EventKind)
	require.Equal(t, "chain:"+chain.ID+":chain_upgraded:critical", upgradePayload.DedupeKey)
	require.Equal(t, "critical", upgradePayload.Severity)
	require.Len(t, fake.snapshot(), 10)
	upgradedMsg := false
	for _, req := range fake.snapshot()[8:] {
		if strings.Contains(req.Text, "Event: chain_upgraded") {
			upgradedMsg = true
			require.Contains(t, req.Text, "Gadget chain low+medium")
			require.Contains(t, req.Text, "Chain Severity: critical")
			require.Contains(t, req.Text, "Chain Status: verified")
			require.Contains(t, req.Text, "https://pwnix.example/chains/"+chain.ID)
		}
	}
	require.True(t, upgradedMsg)

	// Consumed shared approval cannot be replayed; verified chain cannot be re-verified.
	_, err = approvals.Consume(ctx, approved.ID, approvalHash, "verifier", "chain:"+chain.ID)
	require.Error(t, err)
	require.ErrorIs(t, err, approval.ErrApprovalConsumed)
	require.NotContains(t, err.Error(), botToken)
	_, err = chains.VerifyChain(ctx, chain.ID, goodInput)
	require.Error(t, err)
	require.ErrorIs(t, err, verify.ErrChainAlreadyVerified)
	require.NotContains(t, err.Error(), botToken)

	// --- Research-origin policy: research_repro requires >=2 matching lab_replica
	// passes per member and a research_action shared approval.
	const researchRunID = "run-research"
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: researchRunID, EngagementID: engID, Goal: "research policy chain e2e", Origin: domain.OriginAPI,
		Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: now, StartedAt: now,
	}))
	researchFinding := e2eFinding(t, verifier, engID, researchRunID, "Research origin finding", domain.SeverityLow, []string{"asset-research"}, func(f *domain.Finding) {
		f.VerificationPolicy = domain.VerificationPolicyResearchRepro
	})
	researchPOC := e2ePOC(t, ctx, verifier, researchFinding.ID, "research")
	researchPass1 := e2eRecordPass(t, ctx, verifier, researchPOC)
	stillResearch, err := st.GetFinding(ctx, researchFinding.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, stillResearch.Status, "one research pass must not verify")
	researchPass2 := e2eRecordPass(t, ctx, verifier, researchPOC)
	researchStored, err := st.GetFinding(ctx, researchFinding.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, researchStored.Status, "raw research passes never auto-verify")
	require.NoError(t, verifier.MarkVerifiedFromResearch(ctx, researchFinding.ID,
		[]string{researchPass1.ID, researchPass2.ID}, "two matching lab replays"))
	researchStored, err = st.GetFinding(ctx, researchFinding.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusVerified, researchStored.Status)

	partnerFinding := e2eFinding(t, verifier, engID, researchRunID, "Research partner finding", domain.SeverityLow, []string{"asset-partner"}, nil)
	partnerPOC := e2ePOC(t, ctx, verifier, partnerFinding.ID, "partner")
	partnerPass1 := e2eRecordPass(t, ctx, verifier, partnerPOC)
	partnerPass2 := e2eRecordPass(t, ctx, verifier, partnerPOC)
	researchProposal := e2eProposal([]domain.Finding{researchFinding, partnerFinding}, "Research chain", string(domain.SeverityLow))
	researchChain, err := chains.ProposeChain(ctx, researchRunID, engID, "node-research-propose", researchProposal, []string{researchFinding.ID, partnerFinding.ID})
	require.NoError(t, err)
	e2eDrainNotifyJobs(t, ctx, q, eng)
	require.Len(t, fake.snapshot(), 10, "low-severity research notifications are below min_severity=medium")
	require.Len(t, e2eDeliveries(t, ctx, st), 10)

	researchMemberIDs := []string{researchFinding.ID, partnerFinding.ID}
	researchGoodInput := verify.ChainVerificationInput{
		FindingIDs: researchMemberIDs,
		ReplayPasses: []verify.ChainReplayPass{
			{POCRunID: researchPass1.ID, ArtifactID: "replay-research-1", FindingID: researchFinding.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
			{POCRunID: researchPass2.ID, ArtifactID: "replay-research-2", FindingID: researchFinding.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
			{POCRunID: partnerPass1.ID, ArtifactID: "replay-partner-1", FindingID: partnerFinding.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
			{POCRunID: partnerPass2.ID, ArtifactID: "replay-partner-2", FindingID: partnerFinding.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
		},
		Mode:                    domain.POCRunModeLabReplica,
		ReproductionArtifactIDs: []string{"repro-bundle-research"},
		DemonstratedImpact:      "research chain impact demonstrated in lab replica",
		DemonstratedSeverity:    string(domain.SeverityLow),
		VerifiedBy:              "verifier",
	}
	researchInsufficient := researchGoodInput
	researchInsufficient.ReplayPasses = []verify.ChainReplayPass{
		{POCRunID: researchPass1.ID, ArtifactID: "replay-research-1", FindingID: researchFinding.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
		{POCRunID: partnerPass1.ID, ArtifactID: "replay-partner-1", FindingID: partnerFinding.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
	}
	_, err = chains.VerifyChain(ctx, researchChain.ID, researchInsufficient)
	require.Error(t, err)
	require.ErrorIs(t, err, verify.ErrChainReplayInsufficient)
	require.NotContains(t, err.Error(), botToken)
	researchApproval, researchApprovalHash := e2eRequestApproval(t, ctx, approvals, chains, *researchChain, researchMemberIDs, domain.ApprovalKindResearchAction, researchGoodInput)
	researchGoodInput.ApprovalID = researchApproval.ID
	researchGoodInput.ApprovalHash = researchApprovalHash
	verifiedResearchChain, err := chains.VerifyChain(ctx, researchChain.ID, researchGoodInput)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusVerified, verifiedResearchChain.Status)
	require.Equal(t, domain.SeverityLow, verifiedResearchChain.ChainSeverity)
	require.Equal(t, "repro-bundle-research", verifiedResearchChain.VerificationArtifactID)
	e2eDrainNotifyJobs(t, ctx, q, eng)
	require.Len(t, fake.snapshot(), 10, "non-escalating verified chain must not emit chain_upgraded")

	// --- Graph-aware chain_analysis experiment node on the same engagement/run.
	graphA := e2eFinding(t, verifier, engID, runID, "Graph low entry", domain.SeverityLow, []string{"asset-graph"}, nil)
	graphB := e2eFinding(t, verifier, engID, runID, "Graph low pivot", domain.SeverityLow, []string{"asset-graph"}, nil)
	require.NoError(t, st.CreateFinding(ctx, domain.Finding{
		ID: "foreign-finding", EngagementID: otherEng, RunID: otherRun, NodeID: "node-other",
		Title: "FOREIGN CROSS ENGAGEMENT SECRET", Severity: domain.SeverityCritical,
		Status: domain.FindingStatusVerified, AffectedAssetIDsJSON: e2eJSON(t, []string{"asset-graph"}),
		CWEIDsJSON: "[]", CVEIDsJSON: "[]", AttackTechniqueIDsJSON: "[]",
		Summary: "foreign summary", Impact: "foreign impact", Remediation: "foreign fix",
		VerificationPolicy: domain.VerificationPolicyStandard, CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateEvidence(ctx, domain.Evidence{
		ID: "foreign-evidence", EngagementID: otherEng, RunID: otherRun, FindingID: "foreign-finding",
		Kind: domain.EvidenceKindArtifact, Title: "foreign evidence", ArtifactID: "foreign-artifact",
		Trust: domain.EvidenceTrustDerived, ProvenanceJSON: "{}", CreatedAt: now,
	}))
	e2eDrainNotifyJobs(t, ctx, q, eng)
	require.Len(t, fake.snapshot(), 10)
	require.Len(t, e2eDeliveries(t, ctx, st), 10)

	analysisInput := fmt.Sprintf(`{"kind":%q,"run_id":%q,"engagement_id":%q}`, engine.ExperimentKindChainAnalysis, runID, engID)
	node := &domain.Node{
		ID: "node-chain-analysis-e2e", RunID: runID, Type: domain.NodeExperiment,
		Status: domain.NodeRunning, Title: "chain analysis", InputJSON: analysisInput, OutputJSON: "{}",
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateNode(ctx, *node))
	runPtr := &domain.Run{
		ID: runID, EngagementID: engID, Goal: "notify chain e2e", Origin: domain.OriginAPI,
		Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: now, StartedAt: now,
	}
	require.NoError(t, eng.ExperimentKinds.Dispatch(ctx, engine.ExperimentKindChainAnalysis, runPtr, node, analysisInput))

	runChains, err := st.ListFindingChainsByRun(ctx, runID)
	require.NoError(t, err)
	require.Len(t, runChains, 2, "graph analysis must persist one candidate and dedupe the existing low+medium chain")
	var graphChain *domain.FindingChain
	for i := range runChains {
		if runChains[i].ID != chain.ID {
			graphChain = &runChains[i]
		}
	}
	require.NotNil(t, graphChain)
	require.Equal(t, domain.FindingChainStatusCandidate, graphChain.Status)
	require.Equal(t, domain.SeverityLow, graphChain.ChainSeverity)
	require.Empty(t, graphChain.VerificationArtifactID)
	require.Empty(t, graphChain.ApprovalID)
	require.Equal(t, "{}", graphChain.VerificationRecordJSON)
	graphSteps, err := st.ListFindingChainSteps(ctx, graphChain.ID)
	require.NoError(t, err)
	require.Len(t, graphSteps, 2)
	graphMembers := map[string]bool{}
	for _, step := range graphSteps {
		graphMembers[step.FindingID] = true
	}
	require.Equal(t, map[string]bool{graphA.ID: true, graphB.ID: true}, graphMembers)

	analysisEvents := []domain.Event{}
	runIDFilter := runID
	allEvents, err := st.ListEvents(ctx, &runIDFilter, 0, 2000)
	require.NoError(t, err)
	for _, ev := range allEvents {
		require.NotContains(t, ev.PayloadJSON, "FOREIGN CROSS ENGAGEMENT SECRET")
		require.NotContains(t, ev.PayloadJSON, "foreign-finding")
		require.NotContains(t, ev.PayloadJSON, "foreign-evidence")
		require.NotContains(t, ev.PayloadJSON, botToken)
		if ev.Kind == engine.EventChainAnalysisCompleted {
			analysisEvents = append(analysisEvents, ev)
		}
	}
	require.Len(t, analysisEvents, 1)
	analysisPayload := e2eEventPayload(t, analysisEvents[0])
	require.Equal(t, float64(2), analysisPayload["candidates"])
	require.Equal(t, float64(1), analysisPayload["proposed"])
	require.Equal(t, float64(1), analysisPayload["duplicate"])
	require.Equal(t, float64(0), analysisPayload["skipped"])
	e2eDrainNotifyJobs(t, ctx, q, eng)
	require.Len(t, fake.snapshot(), 10, "low-severity graph chain_created notification is filtered")
	require.Len(t, e2eDeliveries(t, ctx, st), 10)

	// Rerun dedupes every existing member set; no new chain rows or notifications.
	require.NoError(t, eng.ExperimentKinds.Dispatch(ctx, engine.ExperimentKindChainAnalysis, runPtr, node, analysisInput))
	runChainsAfter, err := st.ListFindingChainsByRun(ctx, runID)
	require.NoError(t, err)
	require.Len(t, runChainsAfter, 2)
	allEvents, err = st.ListEvents(ctx, &runIDFilter, 0, 2000)
	require.NoError(t, err)
	analysisEvents = analysisEvents[:0]
	for _, ev := range allEvents {
		if ev.Kind == engine.EventChainAnalysisCompleted {
			analysisEvents = append(analysisEvents, ev)
		}
	}
	require.Len(t, analysisEvents, 2)
	rerunPayload := e2eEventPayload(t, analysisEvents[1])
	require.Equal(t, float64(2), rerunPayload["candidates"])
	require.Equal(t, float64(0), rerunPayload["proposed"])
	require.Equal(t, float64(2), rerunPayload["duplicate"])
	require.Equal(t, float64(0), rerunPayload["skipped"])
	require.Empty(t, e2eDrainNotifyJobs(t, ctx, q, eng))

	// Graph chain/steps must not leak cross-engagement data.
	for _, runChain := range runChainsAfter {
		require.Equal(t, engID, runChain.EngagementID)
		require.NotContains(t, runChain.Title, "FOREIGN")
		require.NotContains(t, runChain.Summary, "foreign")
		require.NotContains(t, runChain.Impact, "foreign")
		steps, serr := st.ListFindingChainSteps(ctx, runChain.ID)
		require.NoError(t, serr)
		for _, step := range steps {
			require.NotEqual(t, "foreign-finding", step.FindingID)
			require.NotContains(t, step.EvidenceRefJSON, "foreign-evidence")
		}
	}

	// --- Final delivery/message/token/log assertions.
	reqs = fake.snapshot()
	require.Len(t, reqs, 10)
	perChat := map[int64]int{}
	for _, req := range reqs {
		perChat[req.ChatID]++
		require.Equal(t, "/bot"+botToken+"/sendMessage", req.Path)
		require.LessOrEqual(t, len(req.Text), notify.MaxTelegramMessageBytes)
		require.True(t, utf8.ValidString(req.Text))
		require.NotContains(t, req.Text, botToken)
		require.NotContains(t, req.Text, exactSecret)
		require.NotContains(t, req.Text, "operator@example.test")
	}
	require.Equal(t, map[int64]int{111: 5, 222: 5}, perChat)

	deliveries = e2eDeliveries(t, ctx, st)
	require.Len(t, deliveries, 10)
	dedupeKeys := map[string]bool{}
	eventCounts := map[string]int{}
	for _, d := range deliveries {
		require.Equal(t, domain.NotificationDeliveryStatusSent, d.Status)
		require.Equal(t, 1, d.Attempts)
		require.Empty(t, d.LastError)
		require.NotEmpty(t, d.SentAt)
		require.Len(t, d.MessageSHA256, 64)
		require.False(t, dedupeKeys[d.DedupeKey], "duplicate delivery dedupe key %q", d.DedupeKey)
		dedupeKeys[d.DedupeKey] = true
		eventCounts[d.EventKind]++
		require.NotContains(t, d.DedupeKey, botToken)
	}
	require.Equal(t, map[string]int{
		domain.NotificationEventNewFinding:      4,
		domain.NotificationEventFindingVerified: 2,
		domain.NotificationEventChainCreated:    2,
		domain.NotificationEventChainUpgraded:   2,
	}, eventCounts)

	rawChannels, err := st.ListNotificationChannels(ctx)
	require.NoError(t, err)
	require.Len(t, rawChannels, 1)
	require.False(t, bytes.Contains(rawChannels[0].BotTokenEncrypted, []byte(botToken)))
	plain, err := sealer.Open(rawChannels[0].BotTokenEncrypted)
	require.NoError(t, err)
	require.Equal(t, botToken, string(plain))

	allEvents, err = st.ListEvents(ctx, nil, 0, 5000)
	require.NoError(t, err)
	for _, ev := range allEvents {
		require.NotContains(t, ev.PayloadJSON, botToken)
	}
	require.NoError(t, st.VerifyEventChain(ctx))
	require.NotContains(t, logBuf.String(), botToken)
	require.NotContains(t, logBuf.String(), exactSecret)
	_, _ = st.DB().ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)")
	require.False(t, e2eDirContains(t, dbDir, []byte(botToken)), "plaintext bot token leaked into SQLite files")
	require.False(t, e2eDirContains(t, dbDir, []byte("E2E_TOKEN_abc-9")), "bot token suffix leaked into SQLite files")

	// Error redaction probe: invalid chat id error must never echo the token.
	_, _, err = notifier.SendTelegram(ctx, botToken, 0, "probe")
	require.Error(t, err)
	require.NotContains(t, err.Error(), botToken)
	require.NotContains(t, notify.RedactToken("bot"+botToken+" failed", botToken), botToken)
}
