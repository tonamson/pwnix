package research

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/poc"
	"pwnix/internal/policy"
	"pwnix/internal/report"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

type researchVerifyPOCExecutor struct {
	mu    sync.Mutex
	calls []poc.SandboxRequest
	res   poc.SandboxResult
	err   error
}

func (f *researchVerifyPOCExecutor) RunPOC(ctx context.Context, req poc.SandboxRequest) (poc.SandboxResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, req)
	f.mu.Unlock()
	return f.res, f.err
}

func (f *researchVerifyPOCExecutor) snapshot() []poc.SandboxRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]poc.SandboxRequest, len(f.calls))
	copy(out, f.calls)
	return out
}

type fakeResearchScopeValidator struct{ err error }

func (f fakeResearchScopeValidator) Validate(context.Context, string, string) error { return f.err }

type fakeKBLookup struct {
	cves    map[string]*domain.CVEEntry
	patches map[string]*domain.PatchRecord
	hits    []domain.PatchSearchHit
	calls   int
}

func (f *fakeKBLookup) FindPatchByCVE(_ context.Context, cveID string) (*domain.PatchRecord, error) {
	f.calls++
	if p, ok := f.patches[strings.ToUpper(strings.TrimSpace(cveID))]; ok {
		return p, nil
	}
	return nil, nil
}

func (f *fakeKBLookup) LookupCVE(_ context.Context, cveID string) (*domain.CVEEntry, error) {
	f.calls++
	if c, ok := f.cves[strings.ToUpper(strings.TrimSpace(cveID))]; ok {
		return c, nil
	}
	return nil, nil
}

func (f *fakeKBLookup) SearchPatchesFTS(context.Context, string, int) ([]domain.PatchSearchHit, error) {
	return append([]domain.PatchSearchHit(nil), f.hits...), nil
}

type researchVerifyEnv struct {
	t         *testing.T
	ctx       context.Context
	now       time.Time
	st        *store.Store
	arts      *artifacts.Store
	red       *vault.Redactor
	verifySvc *verify.Service
	apprSvc   *approval.Service
	caps      *Caps
	pocSvc    *poc.Service
	reportSvc *report.Service
	verifier  *ResearchVerifier
	exec      *researchVerifyPOCExecutor
	kb        *fakeKBLookup
	engID     string
	runID     string
	scopeErr  error
}

func newResearchVerifyEnv(t *testing.T) *researchVerifyEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "research-verify.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 22, 15, 0, 0, 0, time.UTC)
	engID := "eng-u5-verify"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "Research verify", Client: "lab", AuthorizedBy: "operator",
		Status: domain.EngagementActive, Profile: domain.EngagementProfileResearch,
		Environment: domain.EnvironmentLab, TestType: domain.TestWhitebox,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: engID, ApprovalMode: domain.ApprovalModeRiskBased,
		CapsJSON: `{"max_actions":50,"max_hosts":10}`, UpdatedAt: now,
	}))
	runID := "run-u5-verify"
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: runID, EngagementID: engID, Goal: "verify research finding",
		Origin: domain.OriginAPI, Status: domain.RunCompleted,
		CreatedAt: now,
	}))
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: func() time.Time { return now }}
	red := vault.NewRedactor()
	apprSvc := &approval.Service{Store: st, Now: func() time.Time { return now }}
	verifySvc := &verify.Service{Store: st, Now: func() time.Time { return now }, MinLabReplays: 1}
	exec := &researchVerifyPOCExecutor{res: poc.SandboxResult{
		ExitCode: 0, Stdout: []byte("PWNED"), Stderr: []byte(""),
		ResponseStatus: 200, ContainerCleaned: true, CleanStateVerified: true, SnapshotReset: true,
	}}
	pocSvc, err := poc.NewService(poc.ServiceDeps{
		Store: st, Artifacts: arts, Verify: verifySvc, Redactor: red, Approvals: apprSvc,
		Executor: exec, Scope: fakeResearchScopeValidator{}, Now: func() time.Time { return now },
		DefaultTimeout: 120 * time.Second, SandboxImageRef: "pwnix-sandbox-web:local",
	})
	require.NoError(t, err)
	reportSvc, err := report.NewService(report.ServiceDeps{
		Store: st, Artifacts: arts, Verify: verifySvc, Redactor: red, Approvals: apprSvc,
		Now: func() time.Time { return now },
	})
	require.NoError(t, err)
	caps := &Caps{Tracker: &policy.CapTracker{Store: st, Now: func() time.Time { return now }}, Store: st, Now: func() time.Time { return now }}
	kb := &fakeKBLookup{cves: map[string]*domain.CVEEntry{}, patches: map[string]*domain.PatchRecord{}}
	verifier := &ResearchVerifier{
		Store: st, Verify: verifySvc, Artifacts: arts, POC: pocSvc, Reports: reportSvc,
		Redactor: red, KB: kb,
		Approvals: &ResearchApprovals{Store: st, Service: apprSvc, Now: func() time.Time { return now }},
		Caps:      caps,
		Now:       func() time.Time { return now },
	}
	return &researchVerifyEnv{
		t: t, ctx: ctx, now: now, st: st, arts: arts, red: red, verifySvc: verifySvc,
		apprSvc: apprSvc, caps: caps, pocSvc: pocSvc, reportSvc: reportSvc, verifier: verifier,
		exec: exec, kb: kb, engID: engID, runID: runID,
	}
}

type researchFindingFixture struct {
	finding    domain.Finding
	poc        domain.POC
	packageRow domain.POCPackage
}

func (e *researchVerifyEnv) createFinding(title string, metadata string, lang domain.POCLanguage, script string, check string) researchFindingFixture {
	e.t.Helper()
	f, err := e.verifySvc.CreateFinding(e.ctx, domain.Finding{
		EngagementID: e.engID, RunID: e.runID, NodeID: "node-research",
		Title: title, Severity: domain.SeverityHigh, VulnClass: "memory_corruption",
		Status:  domain.FindingStatusCandidate,
		Summary: "Grounded summary", Impact: "Grounded impact",
		Remediation: "Advisory remediation: bounds-check the copy",
		Confidence:  0.8, VerificationPolicy: domain.VerificationPolicyResearchRepro,
		MetadataJSON: metadata,
	})
	require.NoError(e.t, err)
	_, err = e.verifySvc.AddEvidence(e.ctx, domain.Evidence{
		FindingID: f.ID, EngagementID: e.engID, RunID: e.runID,
		Kind: domain.EvidenceKindArtifact, Title: "Source evidence: src/copy.c:12",
		Citation: "src/copy.c:12", Trust: domain.EvidenceTrustDerived,
	})
	require.NoError(e.t, err)
	scriptArt, err := e.arts.Put(e.ctx, e.runID, "poc_script:"+f.ID, domain.ArtifactUntrusted, "text/plain", []byte(script))
	require.NoError(e.t, err)
	entrypoint := "poc.py"
	if lang == domain.POCLanguageBash {
		entrypoint = "poc.sh"
	} else if lang == domain.POCLanguageHTTP {
		entrypoint = "poc.http"
	}
	p := domain.POC{
		ID: uuid.NewString(), FindingID: f.ID, Title: "PoC " + title, Language: lang,
		ScriptArtifactID: scriptArt.ID, Entrypoint: entrypoint,
		ExpectedCheckJSON: check, Status: domain.POCStatusDraft, LicenseNote: "MIT",
		CreatedAt: e.now, UpdatedAt: e.now,
	}
	require.NoError(e.t, e.st.CreatePOC(e.ctx, p))
	// research_repro candidate findings may be packaged for approved lab
	// replica replay; the package remains hash-pinned to the POC check.
	_, row, _, err := e.pocSvc.BuildStorePackage(e.ctx, poc.BuildInput{
		EngagementID: e.engID, RunID: e.runID, FindingID: f.ID, POCID: p.ID, RedactPII: true,
	})
	require.NoError(e.t, err)
	gotFinding, err := e.st.GetFinding(e.ctx, f.ID)
	require.NoError(e.t, err)
	gotPOC, err := e.st.GetPOC(e.ctx, p.ID)
	require.NoError(e.t, err)
	return researchFindingFixture{finding: *gotFinding, poc: *gotPOC, packageRow: row}
}

func (e *researchVerifyEnv) recordLabPass(fix researchFindingFixture, runID string) domain.POCRun {
	e.t.Helper()
	// Seed lab replay rows directly at the store layer so the finding remains
	// candidate until ResearchVerifier exercises the explicit MarkVerified gate
	// (RecordPOCRun's U1 two-pass threshold is covered by verify tests).
	run := domain.POCRun{
		ID: uuid.NewString(), POCID: fix.poc.ID, FindingID: fix.finding.ID, RunID: runID,
		Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass,
		StartedAt: e.now, EndedAt: e.now,
	}
	require.NoError(e.t, e.st.CreatePOCRun(e.ctx, run))
	stored, err := e.st.GetPOCRun(e.ctx, run.ID)
	require.NoError(e.t, err)
	return *stored
}

func (e *researchVerifyEnv) addCleanup(runID string, status domain.CleanupStatus, attestation string) domain.CleanupAction {
	e.t.Helper()
	if attestation == "" {
		attestation = "{}"
	}
	action := domain.CleanupAction{
		ID: uuid.NewString(), EngagementID: e.engID, RunID: runID,
		Kind: domain.CleanupKindSession, TargetRef: "sess-" + runID,
		CommandJSON: "{}", Status: status, AttestationJSON: attestation,
		CreatedAt: e.now, UpdatedAt: e.now,
	}
	require.NoError(e.t, e.st.CreateCleanupAction(e.ctx, action))
	return action
}

func (e *researchVerifyEnv) failureEvents(findingID string) []domain.Event {
	e.t.Helper()
	evs, err := e.st.ListEventsFiltered(e.ctx, store.EventFilter{Kind: "research_verification_failed", Limit: 200})
	require.NoError(e.t, err)
	out := []domain.Event{}
	for _, ev := range evs {
		var payload map[string]any
		if json.Unmarshal([]byte(ev.PayloadJSON), &payload) == nil && payload["finding_id"] == findingID {
			out = append(out, ev)
		}
	}
	return out
}

func (e *researchVerifyEnv) verifiedEvents(findingID string) []domain.Event {
	e.t.Helper()
	evs, err := e.st.ListEventsFiltered(e.ctx, store.EventFilter{Kind: "finding_verified", Limit: 200})
	require.NoError(e.t, err)
	out := []domain.Event{}
	for _, ev := range evs {
		var payload map[string]any
		if json.Unmarshal([]byte(ev.PayloadJSON), &payload) == nil && payload["finding_id"] == findingID {
			out = append(out, ev)
		}
	}
	return out
}

func TestResearchVerificationGateZeroOneTwoReplaysCleanupAndMinimized(t *testing.T) {
	const check = `{"kind":"marker","value":"PWNED"}`
	rootMeta := `{"root_cause":"unbounded strcpy into fixed buffer at src/copy.c:12","reasoning":"source sink reaches attacker input","reproduction_steps":["build fixture","run packaged PoC"]}`

	t.Run("0 and 1 lab replays reject and 2 matching clean replays verify", func(t *testing.T) {
		env := newResearchVerifyEnv(t)
		fix := env.createFinding("Heap overflow", rootMeta, domain.POCLanguagePython, "print('PWNED')\n", check)
		env.addCleanup(env.runID, domain.CleanupStatusDone, `{"cleanup_verified":true}`)

		// 0 replays -> rejected, candidate stays candidate, no verified event.
		rec, err := env.verifier.VerifyResearchFinding(env.ctx, VerifyRequest{
			EngagementID: env.engID, RunID: env.runID, FindingID: fix.finding.ID,
		})
		require.Error(t, err)
		require.NotNil(t, rec)
		require.Equal(t, researchVerifyStatusRejected, rec.Status)
		require.Contains(t, rec.Reasons, "insufficient_lab_replays")
		got, err := env.st.GetFinding(env.ctx, fix.finding.ID)
		require.NoError(t, err)
		require.Equal(t, domain.FindingStatusCandidate, got.Status)
		require.NotEmpty(t, env.failureEvents(fix.finding.ID))
		require.Empty(t, env.verifiedEvents(fix.finding.ID))
		require.Empty(t, env.exec.snapshot())

		// 1 replay -> still rejected (no auto-verify on first pass).
		r1 := env.recordLabPass(fix, "replay-1")
		rec, err = env.verifier.VerifyResearchFinding(env.ctx, VerifyRequest{
			EngagementID: env.engID, RunID: env.runID, FindingID: fix.finding.ID,
		})
		require.Error(t, err)
		require.Equal(t, researchVerifyStatusRejected, rec.Status)
		require.Contains(t, rec.Reasons, "insufficient_lab_replays")
		require.Empty(t, env.verifiedEvents(fix.finding.ID))
		gotPOC, err := env.st.GetPOC(env.ctx, fix.poc.ID)
		require.NoError(t, err)
		require.Equal(t, domain.POCStatusDraft, gotPOC.Status)

		// 2 matching lab_replica passes -> verified.
		env.recordLabPass(fix, "replay-2")
		rec, err = env.verifier.VerifyResearchFinding(env.ctx, VerifyRequest{
			EngagementID: env.engID, RunID: env.runID, FindingID: fix.finding.ID,
		})
		require.NoError(t, err)
		require.Equal(t, researchVerifyStatusVerified, rec.Status)
		require.Equal(t, "research_repro", rec.Policy)
		require.Len(t, rec.LabReplayRunIDs, 2)
		require.Contains(t, rec.LabReplayRunIDs, r1.ID)
		require.NotEmpty(t, rec.CleanupAttestationIDs)
		require.Equal(t, verify.VerificationHash(fix.poc.ID, fix.poc.ScriptArtifactID, check), rec.VerificationHash)
		got, err = env.st.GetFinding(env.ctx, fix.finding.ID)
		require.NoError(t, err)
		require.Equal(t, domain.FindingStatusVerified, got.Status)
		require.Contains(t, got.VerificationRecordJSON, `"verification_policy":"research_repro"`)
		gotPOC, err = env.st.GetPOC(env.ctx, fix.poc.ID)
		require.NoError(t, err)
		require.Equal(t, domain.POCStatusVerified, gotPOC.Status)
		require.Equal(t, rec.VerificationHash, gotPOC.VerificationHash)
		require.Len(t, env.verifiedEvents(fix.finding.ID), 1)
		require.NotContains(t, env.failureEvents(fix.finding.ID)[0].PayloadJSON, "unbounded strcpy")
		require.NoError(t, env.st.VerifyEventChain(env.ctx))
	})

	t.Run("in_scope_target only reject", func(t *testing.T) {
		env := newResearchVerifyEnv(t)
		fix := env.createFinding("Target only", rootMeta, domain.POCLanguagePython, "print('PWNED')\n", check)
		for i := 0; i < 2; i++ {
			run := domain.POCRun{
				ID: uuid.NewString(), POCID: fix.poc.ID, FindingID: fix.finding.ID, RunID: "target-" + string(rune('1'+i)),
				Mode: domain.POCRunModeInScopeTarget, Result: domain.POCRunResultPass,
				StartedAt: env.now, EndedAt: env.now,
			}
			require.NoError(t, env.st.CreatePOCRun(env.ctx, run))
		}
		rec, err := env.verifier.VerifyResearchFinding(env.ctx, VerifyRequest{FindingID: fix.finding.ID})
		require.Error(t, err)
		require.Contains(t, rec.Reasons, "insufficient_lab_replays")
		got, err := env.st.GetFinding(env.ctx, fix.finding.ID)
		require.NoError(t, err)
		require.Equal(t, domain.FindingStatusCandidate, got.Status)
	})

	t.Run("unminimized fuzz origin missing minimized testcase rejects", func(t *testing.T) {
		env := newResearchVerifyEnv(t)
		fuzzMeta := `{"root_cause":"heap buffer overflow in parser","crash_id":"crash-1","campaign_id":"camp-1"}`
		fix := env.createFinding("Fuzz crash", fuzzMeta, domain.POCLanguagePython, "print('PWNED')\n", check)
		env.recordLabPass(fix, "replay-f1")
		env.recordLabPass(fix, "replay-f2")
		rec, err := env.verifier.VerifyResearchFinding(env.ctx, VerifyRequest{FindingID: fix.finding.ID, RequireMinimized: true})
		require.Error(t, err)
		require.Contains(t, rec.Reasons, "minimized_testcase_missing")
		got, err := env.st.GetFinding(env.ctx, fix.finding.ID)
		require.NoError(t, err)
		require.Equal(t, domain.FindingStatusCandidate, got.Status)

		// Add a minimized testcase artifact + matching metadata -> verifies.
		minArt, err := env.arts.Put(env.ctx, env.runID, "fuzz:camp-1:minimized", domain.ArtifactUntrusted, "application/octet-stream", []byte("CRASHMIN"))
		require.NoError(t, err)
		meta := map[string]any{
			"root_cause": "heap buffer overflow in parser", "crash_id": "crash-1", "campaign_id": "camp-1",
			"minimized_input_artifact_id": minArt.ID,
		}
		rawMeta, err := json.Marshal(meta)
		require.NoError(t, err)
		require.NoError(t, env.st.UpdateFindingMetadata(env.ctx, fix.finding.ID, string(rawMeta), env.now))
		rec, err = env.verifier.VerifyResearchFinding(env.ctx, VerifyRequest{FindingID: fix.finding.ID, RequireMinimized: true})
		require.NoError(t, err)
		require.Equal(t, researchVerifyStatusVerified, rec.Status)
		require.Equal(t, minArt.ID, rec.MinimizedArtifactID)
		require.Equal(t, minArt.SHA256, rec.MinimizedSHA256)
	})

	t.Run("minimized testcase hash mismatch and failed cleanup and scope violation reject", func(t *testing.T) {
		env := newResearchVerifyEnv(t)
		fix := env.createFinding("Hash mismatch", rootMeta, domain.POCLanguagePython, "print('PWNED')\n", check)
		env.recordLabPass(fix, "replay-h1")
		env.recordLabPass(fix, "replay-h2")
		minArt, err := env.arts.Put(env.ctx, env.runID, "fuzz:camp:minimized", domain.ArtifactUntrusted, "application/octet-stream", []byte("GOOD"))
		require.NoError(t, err)
		// Tamper the stored artifact sha record so file bytes no longer match.
		_, err = env.st.DB().ExecContext(env.ctx, `UPDATE artifacts SET sha256=? WHERE id=?`, strings.Repeat("a", 64), minArt.ID)
		require.NoError(t, err)
		meta := map[string]any{
			"root_cause": "heap buffer overflow in parser", "crash_id": "crash-1",
			"minimized_input_artifact_id": minArt.ID,
		}
		rawMeta, _ := json.Marshal(meta)
		require.NoError(t, env.st.UpdateFindingMetadata(env.ctx, fix.finding.ID, string(rawMeta), env.now))
		rec, err := env.verifier.VerifyResearchFinding(env.ctx, VerifyRequest{FindingID: fix.finding.ID, RequireMinimized: true})
		require.Error(t, err)
		require.Contains(t, rec.Reasons, "minimized_testcase_hash_mismatch")

		// Failed cleanup action rejects.
		envCleanup := newResearchVerifyEnv(t)
		fix2 := envCleanup.createFinding("Cleanup failed", rootMeta, domain.POCLanguagePython, "print('PWNED')\n", check)
		envCleanup.recordLabPass(fix2, "replay-c1")
		envCleanup.recordLabPass(fix2, "replay-c2")
		envCleanup.addCleanup(envCleanup.runID, domain.CleanupStatusFailed, "{}")
		rec, err = envCleanup.verifier.VerifyResearchFinding(envCleanup.ctx, VerifyRequest{FindingID: fix2.finding.ID})
		require.Error(t, err)
		require.Contains(t, rec.Reasons, "cleanup_failed")
		got, err := envCleanup.st.GetFinding(envCleanup.ctx, fix2.finding.ID)
		require.NoError(t, err)
		require.Equal(t, domain.FindingStatusCandidate, got.Status)

		// Pending cleanup action rejects.
		envPending := newResearchVerifyEnv(t)
		fix3 := envPending.createFinding("Cleanup pending", rootMeta, domain.POCLanguagePython, "print('PWNED')\n", check)
		envPending.recordLabPass(fix3, "replay-p1")
		envPending.recordLabPass(fix3, "replay-p2")
		envPending.addCleanup(envPending.runID, domain.CleanupStatusPending, "{}")
		rec, err = envPending.verifier.VerifyResearchFinding(envPending.ctx, VerifyRequest{FindingID: fix3.finding.ID})
		require.Error(t, err)
		require.Contains(t, rec.Reasons, "cleanup_pending")

		// Scope violation event attributable to run rejects.
		envScope := newResearchVerifyEnv(t)
		fix4 := envScope.createFinding("Scope violation", rootMeta, domain.POCLanguagePython, "print('PWNED')\n", check)
		envScope.recordLabPass(fix4, "replay-s1")
		envScope.recordLabPass(fix4, "replay-s2")
		runID := envScope.runID
		_, err = envScope.st.AppendEvent(envScope.ctx, domain.Event{
			RunID: &runID, Ts: envScope.now, Kind: "scope_denied", ActorType: domain.EventActorSystem,
			ActorID: "guard", PayloadJSON: `{"reason":"scope_denied"}`,
		})
		require.NoError(t, err)
		rec, err = envScope.verifier.VerifyResearchFinding(envScope.ctx, VerifyRequest{FindingID: fix4.finding.ID})
		require.Error(t, err)
		require.Contains(t, rec.Reasons, "scope_violation")
	})

	t.Run("unverified prose only root cause rejected", func(t *testing.T) {
		env := newResearchVerifyEnv(t)
		// Create finding with root cause metadata but no linked evidence.
		f, err := env.verifySvc.CreateFinding(env.ctx, domain.Finding{
			EngagementID: env.engID, RunID: env.runID, Title: "Prose only",
			Severity: domain.SeverityHigh, Summary: "s", Impact: "i", Remediation: "fix",
			VerificationPolicy: domain.VerificationPolicyResearchRepro,
			MetadataJSON:       `{"root_cause":"prose only claim"}`,
		})
		require.NoError(t, err)
		src, _ := env.arts.Put(env.ctx, env.runID, "poc-script", domain.ArtifactUntrusted, "text/plain", []byte("print('PWNED')\n"))
		p := domain.POC{ID: uuid.NewString(), FindingID: f.ID, Title: "PoC", Language: domain.POCLanguagePython, ScriptArtifactID: src.ID, Entrypoint: "poc.py", ExpectedCheckJSON: check, Status: domain.POCStatusDraft, CreatedAt: env.now, UpdatedAt: env.now}
		require.NoError(t, env.st.CreatePOC(env.ctx, p))
		_, _, _, err = env.pocSvc.BuildStorePackage(env.ctx, poc.BuildInput{EngagementID: env.engID, RunID: env.runID, FindingID: f.ID, POCID: p.ID, RedactPII: true})
		require.NoError(t, err)
		for i := 0; i < 2; i++ {
			run := domain.POCRun{ID: uuid.NewString(), POCID: p.ID, FindingID: f.ID, RunID: "r-" + string(rune('1'+i)), Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass, StartedAt: env.now, EndedAt: env.now}
			require.NoError(t, env.st.CreatePOCRun(env.ctx, run))
		}
		rec, err := env.verifier.VerifyResearchFinding(env.ctx, VerifyRequest{FindingID: f.ID})
		require.Error(t, err)
		require.Contains(t, rec.Reasons, "root_cause_not_grounded")
	})
}

func TestResearchVerificationGateLiveTargetApprovalConsumeAndReplayRejected(t *testing.T) {
	env := newResearchVerifyEnv(t)
	fix := env.createFinding("Live target only", `{"root_cause":"HTTP sink reaches command execution"}`, domain.POCLanguageHTTP, "url = \"https://app.lab.test/x\"\n", `{"kind":"marker","value":"PWNED"}`)
	env.addCleanup(env.runID, domain.CleanupStatusDone, `{"cleanup_verified":true}`)

	// First call without approval creates one pending live_verification
	// approval (no replay/cap side effect).
	rec, err := env.verifier.VerifyResearchFinding(env.ctx, VerifyRequest{
		EngagementID: env.engID, RunID: env.runID, FindingID: fix.finding.ID,
		Mode: "live_target", TargetRef: "https://app.lab.test/x",
	})
	require.Nil(t, rec)
	var step *StepUpRequiredError
	require.True(t, errors.As(err, &step), err)
	require.NotEmpty(t, step.ApprovalID)
	require.NotEmpty(t, step.ApprovalHash)
	require.Equal(t, []string{"live_verification"}, step.RequiredClasses)
	require.Empty(t, env.exec.snapshot())
	got, err := env.st.GetFinding(env.ctx, fix.finding.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, got.Status)
	require.Zero(t, env.capValue(env.runID, domain.CapMetricActions))

	// Approve live_verification approval and pre-approve the U4 poc_replay
	// approval for the same target/POC/package.
	_, err = env.apprSvc.Decide(env.ctx, step.ApprovalID, domain.ApprovalApproved, "approved live")
	require.NoError(t, err)
	replayApr, err := env.pocSvc.RequestReplayApproval(env.ctx, poc.ReplayApprovalRequest{
		EngagementID: env.engID, RunID: env.runID, FindingID: fix.finding.ID,
		POCID: fix.poc.ID, PackageID: fix.packageRow.ID, Mode: domain.POCRunModeInScopeTarget,
		Interpreter: "curl", TargetRef: "https://app.lab.test/x",
	})
	require.NoError(t, err)
	_, err = env.apprSvc.Decide(env.ctx, replayApr.ID, domain.ApprovalApproved, "approved replay")
	require.NoError(t, err)

	// Retry consumes live approval, runs the approval-gated U4 in_scope_target
	// replay, and rejects because a live pass is additional evidence only and
	// never replaces the two matching lab_replica passes.
	rec, err = env.verifier.VerifyResearchFinding(env.ctx, VerifyRequest{
		EngagementID: env.engID, RunID: env.runID, FindingID: fix.finding.ID,
		Mode: "live_target", TargetRef: "https://app.lab.test/x",
		ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash,
	})
	require.Error(t, err)
	require.NotNil(t, rec)
	require.Equal(t, researchVerifyStatusRejected, rec.Status)
	require.Contains(t, rec.Reasons, "insufficient_lab_replays")
	calls := env.exec.snapshot()
	require.Len(t, calls, 1)
	require.Equal(t, "in_scope_target", calls[0].NetworkMode)
	require.Equal(t, "https://app.lab.test/x", calls[0].TargetRef)
	got, err = env.st.GetFinding(env.ctx, fix.finding.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, got.Status)
	consumed, err := env.st.GetApproval(env.ctx, step.ApprovalID)
	require.NoError(t, err)
	require.False(t, consumed.ConsumedAt.IsZero())
	require.NotEmpty(t, consumed.ConsumedRef)
	require.NotEmpty(t, rec.CleanupAttestationIDs)
	replayConsumed, err := env.st.GetApproval(env.ctx, replayApr.ID)
	require.NoError(t, err)
	require.False(t, replayConsumed.ConsumedAt.IsZero())

	// Reusing the consumed live approval is rejected without another replay.
	_, err = env.verifier.VerifyResearchFinding(env.ctx, VerifyRequest{
		EngagementID: env.engID, RunID: env.runID, FindingID: fix.finding.ID,
		Mode: "live_target", TargetRef: "https://app.lab.test/x",
		ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash,
	})
	require.Error(t, err)
	require.Len(t, env.exec.snapshot(), 1)
}

func (e *researchVerifyEnv) capValue(runID, metric string) int {
	e.t.Helper()
	v, err := e.st.GetCapCounter(e.ctx, e.engID, runID, metric)
	require.NoError(e.t, err)
	return v
}

func TestCVECandidateReportGroundedKEVCVSSFixWriteupAndNoFabrication(t *testing.T) {
	const check = `{"kind":"marker","value":"PWNED"}`
	env := newResearchVerifyEnv(t)
	// Seed the store KB CVE so the U4 report grounding ledger recognizes the
	// CVE IDs as KB-grounded.
	kbEntry, err := env.st.UpsertKBCVE(env.ctx, domain.KBCVE{
		CVEID: "CVE-2026-1234", Title: "Example copy overflow", Severity: "high",
		CVSSScore: 8.8, CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		CISAKEV: true, Summary: "Heap overflow", Description: "Heap overflow in copy",
		ReferencesJSON: `["https://vendor.example/advisory/2026-1234"]`,
		Status:         domain.KBStatusReady, ContentHash: strings.Repeat("b", 64),
		PublishedAt: env.now.Add(-24 * time.Hour), UpdatedAt: env.now, LastCheckedAt: env.now, CreatedAt: env.now,
	})
	require.NoError(t, err)
	env.kb.cves["CVE-2026-1234"] = kbEntry
	env.kb.patches["CVE-2026-1234"] = &domain.PatchRecord{
		ID: "patch-1", CVEID: "CVE-2026-1234", Source: "upstream", Title: "Bounds check fix",
		RepoURL: "https://git.example/fix", License: "MIT", Trust: domain.PatchTrustVerified,
		PatchRef: "abc123", DiffSHA256: strings.Repeat("c", 64), DiffArtifactID: "art-diff",
		CreatedAt: env.now, UpdatedAt: env.now,
	}
	meta := `{
		"root_cause":"unbounded strcpy into fixed buffer at src/copy.c:12",
		"reasoning":"source sink reaches attacker input",
		"reproduction_steps":["build fixture","run packaged PoC"],
		"affected_products":[{"product":"acme-copy","version":"1.2.3","source_asset_id":"src-1","commit":"abc123"}],
		"fix_suggestion":{"root_cause":"unbounded strcpy","fix_summary":"replace strcpy with bounded copy","test_guidance":"replay PoC after patch","files":[{"path":"src/copy.c","recommendation":"use sizeof(dst)"}]}
	}`
	fix := env.createFinding("Heap overflow CVE candidate", meta, domain.POCLanguagePython, "print('PWNED')\n", check)
	// Set CVE/CWE/affected asset IDs via metadata update + DB because the
	// fixture already created the finding.
	metaMap := parseResearchMetadata(fix.finding)
	metaMap["cve_ids"] = []string{"CVE-2026-1234"}
	metaMap["cwe_ids"] = []string{"CWE-120"}
	rawMeta, _ := json.Marshal(metaMap)
	require.NoError(t, env.st.UpdateFindingMetadata(env.ctx, fix.finding.ID, string(rawMeta), env.now))
	_, err = env.st.DB().ExecContext(env.ctx, `UPDATE findings SET cve_ids_json=?, cwe_ids_json=? WHERE id=?`,
		`["CVE-2026-1234"]`, `["CWE-120"]`, fix.finding.ID)
	require.NoError(t, err)
	env.recordLabPass(fix, "cve-replay-1")
	env.recordLabPass(fix, "cve-replay-2")
	env.addCleanup(env.runID, domain.CleanupStatusDone, `{"cleanup_verified":true}`)
	rec, err := env.verifier.VerifyResearchFinding(env.ctx, VerifyRequest{FindingID: fix.finding.ID})
	require.NoError(t, err)
	require.Equal(t, researchVerifyStatusVerified, rec.Status)

	reportOut, err := env.verifier.BuildCVECandidateReport(env.ctx, env.engID, fix.finding.ID)
	require.NoError(t, err)
	require.Equal(t, "u5-cve-candidate-v1", reportOut.SchemaVersion)
	require.Equal(t, "candidate_not_submitted", reportOut.Status)
	require.Equal(t, "Heap overflow CVE candidate", reportOut.Title)
	require.Equal(t, []string{"CWE-120"}, reportOut.CWEIDs)
	require.Equal(t, "high", reportOut.Severity)
	require.Equal(t, "known_exploited", reportOut.KEVStatus)
	require.NotNil(t, reportOut.CVSS)
	require.Equal(t, 8.8, reportOut.CVSS.Score)
	require.Contains(t, reportOut.CVSS.Vector, "CVSS:3.1/")
	require.Equal(t, "kb:CVE-2026-1234", reportOut.CVSS.Source)
	require.Len(t, reportOut.Affected, 1)
	require.Equal(t, "acme-copy", reportOut.Affected[0].Product)
	require.Equal(t, "1.2.3", reportOut.Affected[0].Version)
	require.Contains(t, reportOut.RootCause, "unbounded strcpy")
	require.Equal(t, fix.packageRow.PackageArtifactID, reportOut.POC.PackageArtifactID)
	require.Equal(t, fix.poc.ScriptArtifactID, reportOut.POC.ScriptArtifactID)
	require.NotEmpty(t, reportOut.POC.PackageSHA256)
	require.Equal(t, rec.VerificationHash, reportOut.POC.VerificationHash)
	require.Len(t, reportOut.POC.ReplayRunIDs, 2)
	require.NotEmpty(t, reportOut.WriteupReportID)
	require.Contains(t, strings.ToLower(reportOut.FixSuggestion.FixSummary), "advisory")
	require.Contains(t, reportOut.FixSuggestion.FixSummary, "replace strcpy with bounded copy")
	require.Len(t, reportOut.FixSuggestion.Files, 1)
	require.Equal(t, "src/copy.c", reportOut.FixSuggestion.Files[0].Path)
	require.NotEmpty(t, reportOut.ReproductionSteps)
	refSources := []string{}
	for _, ref := range reportOut.References {
		refSources = append(refSources, ref.Source)
	}
	require.Contains(t, refSources, "kb_cve:CVE-2026-1234")
	require.Contains(t, refSources, "kb_patch:upstream")
	require.Greater(t, env.kb.calls, 0)

	// Candidate report artifact + derived evidence + no-submission event.
	var candidateEvidence []domain.Evidence
	evs, err := env.st.ListEvidenceByFinding(env.ctx, fix.finding.ID)
	require.NoError(t, err)
	for _, ev := range evs {
		if strings.Contains(ev.Title, "CVE candidate report") {
			candidateEvidence = append(candidateEvidence, ev)
		}
	}
	require.Len(t, candidateEvidence, 1)
	require.Equal(t, domain.EvidenceTrustDerived, candidateEvidence[0].Trust)
	require.NotEmpty(t, candidateEvidence[0].ArtifactID)
	firstArtifactBytes, _, err := env.arts.Read(env.ctx, candidateEvidence[0].ArtifactID, 2<<20)
	require.NoError(t, err)
	require.NotContains(t, string(firstArtifactBytes), "writeup_report_id")

	// Determinism: the persisted candidate payload is identical across calls
	// and omits the volatile writeup report ID; the writeup is persisted
	// separately and returned in WriteupReportID.
	reportOutAgain, err := env.verifier.BuildCVECandidateReport(env.ctx, env.engID, fix.finding.ID)
	require.NoError(t, err)
	require.NotEmpty(t, reportOutAgain.WriteupReportID)
	firstDeterministic := *reportOut
	firstDeterministic.WriteupReportID = ""
	secondDeterministic := *reportOutAgain
	secondDeterministic.WriteupReportID = ""
	firstJSON, err := json.Marshal(firstDeterministic)
	require.NoError(t, err)
	secondJSON, err := json.Marshal(secondDeterministic)
	require.NoError(t, err)
	require.JSONEq(t, string(firstJSON), string(secondJSON))
	evs, err = env.st.ListEvidenceByFinding(env.ctx, fix.finding.ID)
	require.NoError(t, err)
	var candidateArtifactIDs []string
	for _, ev := range evs {
		if strings.Contains(ev.Title, "CVE candidate report") {
			candidateArtifactIDs = append(candidateArtifactIDs, ev.ArtifactID)
		}
	}
	require.Len(t, candidateArtifactIDs, 2)
	for _, artID := range candidateArtifactIDs[1:] {
		secondBytes, _, rerr := env.arts.Read(env.ctx, artID, 2<<20)
		require.NoError(t, rerr)
		require.Equal(t, firstArtifactBytes, secondBytes, "deterministic candidate artifact payload must be byte-identical")
		require.NotContains(t, string(secondBytes), "writeup_report_id")
	}
	reportEvs, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Kind: "research_cve_candidate", Limit: 20})
	require.NoError(t, err)
	require.Len(t, reportEvs, 2)
	for _, ev := range reportEvs {
		require.Contains(t, ev.PayloadJSON, `"status":"candidate_not_submitted"`)
		require.Contains(t, ev.PayloadJSON, `"no_external_submission":true`)
	}

	// Technical writeup report includes verified finding, PoC and fix.
	reportRes, _, err := env.reportSvc.GetProfileReport(env.ctx, reportOut.WriteupReportID)
	require.NoError(t, err)
	md := strings.ToLower(reportRes.Preview.Markdown)
	require.Contains(t, md, fix.finding.ID)
	require.Contains(t, md, "unbounded strcpy into fixed buffer")
	require.Contains(t, md, "root cause")
	require.Contains(t, md, "poc walkthrough")
	require.Contains(t, md, "fix & remediation")
	require.Contains(t, reportRes.Preview.Markdown, "replace strcpy with bounded copy")

	// No fabricated CVSS when no trusted KB CVE row exists; KEV unknown. Finding
	// metadata CVSS (even with a plausible vector/source) is never trusted.
	env2 := newResearchVerifyEnv(t)
	meta2 := `{"root_cause":"overflow without CVE","cvss":{"score":9.8,"vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","source":"model_finding_metadata"}}`
	fix2 := env2.createFinding("No CVE", meta2, domain.POCLanguagePython, "print('PWNED')\n", check)
	env2.recordLabPass(fix2, "nocve-1")
	env2.recordLabPass(fix2, "nocve-2")
	_, err = env2.verifier.VerifyResearchFinding(env2.ctx, VerifyRequest{FindingID: fix2.finding.ID})
	require.NoError(t, err)
	out2, err := env2.verifier.BuildCVECandidateReport(env2.ctx, env2.engID, fix2.finding.ID)
	require.NoError(t, err)
	require.Equal(t, "unknown", out2.KEVStatus)
	require.Nil(t, out2.CVSS, "CVSS must never be fabricated without grounded source")
	require.Equal(t, "candidate_not_submitted", out2.Status)

	// Candidate report rejects an unverified finding.
	env3 := newResearchVerifyEnv(t)
	fix3 := env3.createFinding("Candidate only", meta2, domain.POCLanguagePython, "print('PWNED')\n", check)
	_, err = env3.verifier.BuildCVECandidateReport(env3.ctx, env3.engID, fix3.finding.ID)
	require.Error(t, err)
}

func TestResearchVerificationGateSelectsQualifyingPoCAmongMultiple(t *testing.T) {
	const check = `{"kind":"marker","value":"PWNED"}`
	env := newResearchVerifyEnv(t)
	fix := env.createFinding("Multi POC", `{"root_cause":"unbounded copy overflow"}`, domain.POCLanguagePython, "print('PWNED')\n", check)
	env.recordLabPass(fix, "replay-m1")
	env.recordLabPass(fix, "replay-m2")
	env.addCleanup(env.runID, domain.CleanupStatusDone, `{"cleanup_verified":true}`)

	// Add a second package-valid PoC with zero lab passes and an earlier
	// created_at so it appears before the qualifying PoC in the listing.
	scriptArt, err := env.arts.Put(env.ctx, env.runID, "poc_script:second", domain.ArtifactUntrusted, "text/plain", []byte("print('PWNED')\n"))
	require.NoError(t, err)
	second := domain.POC{
		ID: uuid.NewString(), FindingID: fix.finding.ID, Title: "Zero-pass PoC",
		Language: domain.POCLanguagePython, ScriptArtifactID: scriptArt.ID, Entrypoint: "poc.py",
		ExpectedCheckJSON: check, Status: domain.POCStatusDraft, LicenseNote: "MIT",
		CreatedAt: env.now.Add(-time.Hour), UpdatedAt: env.now.Add(-time.Hour),
	}
	require.NoError(t, env.st.CreatePOC(env.ctx, second))
	_, _, _, err = env.pocSvc.BuildStorePackage(env.ctx, poc.BuildInput{
		EngagementID: env.engID, RunID: env.runID, FindingID: fix.finding.ID, POCID: second.ID, RedactPII: true,
	})
	require.NoError(t, err)

	rec, err := env.verifier.VerifyResearchFinding(env.ctx, VerifyRequest{FindingID: fix.finding.ID})
	require.NoError(t, err)
	require.Equal(t, researchVerifyStatusVerified, rec.Status)
	require.Equal(t, fix.poc.ID, rec.POCID, "must select the package-valid PoC with qualifying lab replays")
	require.Len(t, rec.LabReplayRunIDs, 2)
	gotSecond, err := env.st.GetPOC(env.ctx, second.ID)
	require.NoError(t, err)
	require.Equal(t, domain.POCStatusDraft, gotSecond.Status)
}

func TestCVECandidateReportMinimizedArtifactFailClosed(t *testing.T) {
	const check = `{"kind":"marker","value":"PWNED"}`
	script := "print('PWNED')\n"

	// Missing minimized artifact referenced by metadata must reject.
	env := newResearchVerifyEnv(t)
	fix := env.createFinding("Missing minimized artifact", `{"root_cause":"bounded overflow"}`, domain.POCLanguagePython, script, check)
	env.recordLabPass(fix, "min-missing-1")
	env.recordLabPass(fix, "min-missing-2")
	env.addCleanup(env.runID, domain.CleanupStatusDone, `{"cleanup_verified":true}`)
	_, err := env.verifier.VerifyResearchFinding(env.ctx, VerifyRequest{FindingID: fix.finding.ID})
	require.NoError(t, err)
	metaMap := parseResearchMetadata(fix.finding)
	metaMap["minimized_input_artifact_id"] = "missing-min-artifact"
	rawMeta, err := json.Marshal(metaMap)
	require.NoError(t, err)
	require.NoError(t, env.st.UpdateFindingMetadata(env.ctx, fix.finding.ID, string(rawMeta), env.now))
	_, err = env.verifier.BuildCVECandidateReport(env.ctx, env.engID, fix.finding.ID)
	require.Error(t, err)
	require.Contains(t, err.Error(), "minimized testcase artifact")

	// Unreadable minimized artifact file must reject, not emit stale IDs/hash.
	env2 := newResearchVerifyEnv(t)
	fix2 := env2.createFinding("Unreadable minimized artifact", `{"root_cause":"bounded overflow"}`, domain.POCLanguagePython, script, check)
	env2.recordLabPass(fix2, "min-unread-1")
	env2.recordLabPass(fix2, "min-unread-2")
	env2.addCleanup(env2.runID, domain.CleanupStatusDone, `{"cleanup_verified":true}`)
	_, err = env2.verifier.VerifyResearchFinding(env2.ctx, VerifyRequest{FindingID: fix2.finding.ID})
	require.NoError(t, err)
	minArt, err := env2.arts.Put(env2.ctx, env2.runID, "fuzz:minimized", domain.ArtifactUntrusted, "application/octet-stream", []byte("MINIMIZED"))
	require.NoError(t, err)
	metaMap2 := parseResearchMetadata(fix2.finding)
	metaMap2["minimized_input_artifact_id"] = minArt.ID
	rawMeta2, err := json.Marshal(metaMap2)
	require.NoError(t, err)
	require.NoError(t, env2.st.UpdateFindingMetadata(env2.ctx, fix2.finding.ID, string(rawMeta2), env2.now))
	storedArt, err := env2.st.GetArtifact(env2.ctx, minArt.ID)
	require.NoError(t, err)
	require.NoError(t, os.Remove(storedArt.Path))
	_, err = env2.verifier.BuildCVECandidateReport(env2.ctx, env2.engID, fix2.finding.ID)
	require.Error(t, err)
	require.Contains(t, err.Error(), "minimized testcase artifact unreadable")
}
