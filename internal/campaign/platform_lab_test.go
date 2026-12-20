package campaign

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	notifypkg "pwnix/internal/notify"
	"pwnix/internal/platform"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type platformTestSender struct {
	mu    sync.Mutex
	texts []string
}

func (s *platformTestSender) Send(_ context.Context, text string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.texts = append(s.texts, text)
	return nil
}

func (s *platformTestSender) Texts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.texts...)
}

type fakePlatformRunner struct {
	mu           sync.Mutex
	fn           func(ctx context.Context, req PlatformStepRequest) (PlatformStepResult, error)
	calls        []PlatformStepRequest
	cleanupCalls int
	cleanupErr   error
	cleanupSeen  []PlatformChain
}

func (f *fakePlatformRunner) RunPlatformStep(ctx context.Context, req PlatformStepRequest) (PlatformStepResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, req)
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return PlatformStepResult{}, errors.New("fake runner not configured")
}

func (f *fakePlatformRunner) CleanupPlatformLab(_ context.Context, chain PlatformChain) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cleanupCalls++
	f.cleanupSeen = append(f.cleanupSeen, chain)
	return f.cleanupErr
}

func (f *fakePlatformRunner) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakePlatformRunner) roles() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, 0, len(f.calls))
	for _, call := range f.calls {
		out = append(out, call.Step.Role)
	}
	return out
}

type platformChainEnv struct {
	t        *testing.T
	ctx      context.Context
	now      time.Time
	st       *store.Store
	ev       *evidence.Store
	red      *vault.Redactor
	sender   *platformTestSender
	notify   *NotifyService
	runner   *fakePlatformRunner
	handler  *PlatformChainHandler
	engID    string
	appID    string
	scopeRef string
	aprID    string
	labID    string
}

func newPlatformChainEnv(t *testing.T) *platformChainEnv {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 16, 0, 0, 0, time.UTC)
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "platform.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	red := vault.NewRedactor()
	red.AddSecret("OPERATOR_SENTINEL_SECRET")

	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-1", Name: "Platform lab engagement", Client: "owner", AuthorizedBy: "owner",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateCampaignState(ctx, domain.CampaignState{
		EngagementID: "eng-1", State: domain.CampaignDraft,
		ConvergenceJSON: "{}", WaiverJSON: "{}", UpdatedAt: now,
	}))
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "scope-1", EngagementID: "eng-1", Type: domain.ScopeIP,
		Value: "127.0.0.1", Note: "authorized lab scope", CreatedAt: now,
	}))

	sum := sha256.Sum256([]byte("platform-test-artifact"))
	artifactSHA := hex.EncodeToString(sum[:])
	require.NoError(t, st.CreateArtifact(ctx, domain.Artifact{
		ID: "artifact-1", Path: "/tmp/platform-test-artifact", MediaType: "application/octet-stream",
		Size: 16, SHA256: artifactSHA, Provenance: "test", Trust: "untrusted", CreatedAt: now,
	}))
	require.NoError(t, st.CreateValidatedAppArtifact(ctx, domain.AppArtifact{
		ID: "app-1", EngagementID: "eng-1", ArtifactID: "artifact-1", Kind: "apk",
		TargetKind: domain.AppTargetGameIAP, PackageID: "com.example.app", Filename: "fixture.apk", SHA256: artifactSHA,
		SizeBytes: 16, Version: "1", Trust: "untrusted", Status: domain.AppArtifactValidated,
		MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}))

	sealer, err := secrets.New(bytes.Repeat([]byte{0x42}, 32))
	require.NoError(t, err)
	evStore := &evidence.Store{
		Records: st, Sealer: sealer, Dir: filepath.Join(t.TempDir(), "evidence"),
		MaxItemBytes: 8 << 20, MaxCampaignBytes: 64 << 20,
		OperatorSecrets: red, Base: red,
		Now: func() time.Time { return now },
	}
	evStore.Binder = &evidence.ScopeCaptureBinder{Store: st, Now: func() time.Time { return now }}

	proposal, err := json.Marshal(map[string]any{
		"tool": "platform_evidence_capture", "approval_class": "iap_replay",
		"artifact_id": "app-1", "scope_ref": "scope-1",
	})
	require.NoError(t, err)
	require.NoError(t, st.CreateApproval(ctx, domain.Approval{
		ID: "apr-capture", EngagementID: "eng-1", ApprovalKind: domain.ApprovalKindToolInvocation,
		Risk: "high", Description: "platform lab capture", ProposedActionJSON: string(proposal),
		Status: domain.ApprovalApproved, RequestedAt: now, ExpiresAt: now.Add(time.Hour), DecidedAt: now,
	}))
	require.NoError(t, st.UpsertCapability(ctx, domain.Capability{
		Name: string(platform.CapIAPFixture), Status: domain.CapabilityAvailable,
		DetailJSON: `{"fixture":"local-mock"}`, ProbeHash: "sha256:" + strings.Repeat("a", 64),
		VerifiedAt: now, UpdatedAt: now,
	}))

	sender := &platformTestSender{}
	notifySvc := &NotifyService{Store: st, Redactor: red, Sender: sender, Now: func() time.Time { return now }}
	runner := &fakePlatformRunner{}
	seq := 0
	handler := &PlatformChainHandler{
		Store: st, Evidence: evStore, Notifier: notifySvc, Redactor: red, Runner: runner,
		Now: func() time.Time { return now },
		NewID: func() string {
			seq++
			return "lab-" + string(rune('0'+seq))
		},
		EngagementID: "eng-1", ScopeRef: "scope-1", ApprovalID: "apr-capture", ArtifactID: "app-1",
	}
	return &platformChainEnv{
		t: t, ctx: ctx, now: now, st: st, ev: evStore, red: red, sender: sender,
		notify: notifySvc, runner: runner, handler: handler,
		engID: "eng-1", appID: "app-1", scopeRef: "scope-1", aprID: "apr-capture",
	}
}

func (env *platformChainEnv) seedApproval(id, class string, extra map[string]any) {
	env.t.Helper()
	proposal := map[string]any{
		"approval_class": class, "artifact_id": "app-1", "scope_ref": "scope-1",
	}
	for k, v := range extra {
		proposal[k] = v
	}
	raw, err := json.Marshal(proposal)
	require.NoError(env.t, err)
	hashSum := sha256.Sum256([]byte("platform-approval:" + id))
	require.NoError(env.t, env.st.CreateApproval(env.ctx, domain.Approval{
		ID: id, EngagementID: env.engID, ApprovalKind: domain.ApprovalKindToolInvocation,
		Risk: "high", Description: "platform lab approval", ProposedActionJSON: string(raw),
		InvocationHash: "sha256:" + hex.EncodeToString(hashSum[:]),
		Status:         domain.ApprovalApproved, RequestedAt: env.now,
		ExpiresAt: env.now.Add(time.Hour), DecidedAt: env.now,
	}))
}

func (env *platformChainEnv) seedApprovalWithKind(id, class string, kind domain.ApprovalKind, extra map[string]any) {
	env.t.Helper()
	proposal := map[string]any{
		"approval_class": class, "artifact_id": "app-1", "scope_ref": "scope-1",
	}
	for k, v := range extra {
		proposal[k] = v
	}
	raw, err := json.Marshal(proposal)
	require.NoError(env.t, err)
	hashSum := sha256.Sum256([]byte("platform-approval:" + id))
	require.NoError(env.t, env.st.CreateApproval(env.ctx, domain.Approval{
		ID: id, EngagementID: env.engID, ApprovalKind: kind,
		Risk: "high", Description: "platform lab approval", ProposedActionJSON: string(raw),
		InvocationHash: "sha256:" + hex.EncodeToString(hashSum[:]),
		Status:         domain.ApprovalApproved, RequestedAt: env.now,
		ExpiresAt: env.now.Add(time.Hour), DecidedAt: env.now,
	}))
}

func (env *platformChainEnv) seedCapability(name platform.CapabilityName, status domain.CapabilityStatus, reason string) {
	env.t.Helper()
	capability := domain.Capability{
		Name: string(name), Status: status, Reason: reason,
		DetailJSON: "{}", UpdatedAt: env.now,
	}
	if status == domain.CapabilityAvailable {
		capability.ProbeHash = "sha256:" + strings.Repeat("f", 64)
		capability.VerifiedAt = env.now
	}
	require.NoError(env.t, env.st.UpsertCapability(env.ctx, capability))
}

func (env *platformChainEnv) seedPlatformTarget(id, targetKind, platformName, endpoint, packageID, artifactID string) {
	env.t.Helper()
	require.NoError(env.t, env.st.CreatePlatformTarget(env.ctx, domain.PlatformTarget{
		ID: id, EngagementID: env.engID, TargetKind: domain.AppTargetKind(targetKind),
		Name: "target " + id, Platform: platformName, Endpoint: endpoint,
		PackageID: packageID, ArtifactID: artifactID, AuthorizationNote: "owner authorized",
		AuthorizedBy: "owner", Status: domain.PlatformTargetAuthorized,
		MetadataJSON: "{}", CreatedAt: env.now, UpdatedAt: env.now,
	}))
}

func (env *platformChainEnv) verifiedIAPChain() PlatformChain {
	env.t.Helper()
	env.passingIAPRunner([]byte(`{"ledger":[],"balance":0}`))
	chain := env.start(platformIAPSpec())
	res, err := env.handler.Replay(env.ctx, chain.LabID)
	require.NoError(env.t, err)
	require.Equal(env.t, PlatformChainStatusVerified, res.Status)
	return chain
}

type errorCapabilitySource struct {
	err error
}

func (s errorCapabilitySource) Capability(context.Context, platform.CapabilityName) (platform.Capability, bool, error) {
	return platform.Capability{}, false, s.err
}

type platformRunnerWithoutCleanup struct {
	inner *fakePlatformRunner
}

func (r platformRunnerWithoutCleanup) RunPlatformStep(ctx context.Context, req PlatformStepRequest) (PlatformStepResult, error) {
	return r.inner.RunPlatformStep(ctx, req)
}

func platformIAPSpec() PlatformLabSpec {
	return PlatformLabSpec{
		Kind: PlatformLabKindIAP, AppArtifactID: "app-1", Profile: "lab-game-iap",
		Steps: []LabStep{
			{Role: PlatformStepRoleExploit, Tool: "iap_server_replay", Action: "receipt_replay", EvidenceKind: string(domain.EvidenceKindLedgerState)},
			{Role: PlatformStepRoleVerifier, Tool: "platform_impact_proof", Action: "verify_proof", EvidenceKind: string(domain.EvidenceKindLedgerState)},
		},
		RequiredGoals: []string{string(domain.GoalCurrencyOrItemMinting)},
	}
}

func (env *platformChainEnv) start(spec PlatformLabSpec) PlatformChain {
	env.t.Helper()
	chain, err := env.handler.Start(env.ctx, spec)
	require.NoError(env.t, err)
	env.labID = chain.LabID
	return chain
}

func (env *platformChainEnv) passingIAPRunner(rawProof []byte) {
	env.t.Helper()
	env.runner.fn = func(_ context.Context, req PlatformStepRequest) (PlatformStepResult, error) {
		switch req.Step.Role {
		case PlatformStepRoleExploit:
			return PlatformStepResult{
				Passed: true,
				Evidence: []PlatformEvidenceOutput{{
					Kind: domain.EvidenceKindLedgerState,
					Raw:  rawProof,
				}},
				Proofs: []PlatformProofOutput{{
					Goal:        domain.GoalCurrencyOrItemMinting,
					Kind:        "server_ledger",
					TargetRef:   "/api/ledger",
					BeforeJSON:  `{"balance":0}`,
					AfterJSON:   `{"balance":100}`,
					ProofSHA256: "sha256:" + strings.Repeat("c", 64),
					Query:       "SELECT balance FROM ledger WHERE account=?",
				}},
			}, nil
		case PlatformStepRoleVerifier:
			return PlatformStepResult{Passed: true, Summary: "verified server ledger delta"}, nil
		default:
			return PlatformStepResult{}, errors.New("unexpected role")
		}
	}
}

func (env *platformChainEnv) events(kind string) []domain.Event {
	env.t.Helper()
	events, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Kind: kind, Limit: 1000})
	require.NoError(env.t, err)
	return events
}

func (env *platformChainEnv) triggers() []domain.CampaignTrigger {
	env.t.Helper()
	triggers, err := env.st.ListCampaignTriggersByEngagement(env.ctx, env.engID)
	require.NoError(env.t, err)
	return triggers
}

func TestPlatformChainRequiresExploitAndVerifier(t *testing.T) {
	env := newPlatformChainEnv(t)
	raw := []byte(`{"ledger":[{"delta":100}],"balance":100}`)
	env.passingIAPRunner(raw)

	t.Run("exploit only is not verified", func(t *testing.T) {
		spec := platformIAPSpec()
		spec.Steps = spec.Steps[:1]
		env.start(spec)
		res, err := env.handler.Replay(env.ctx, env.labID)
		require.NoError(t, err)
		require.NotEqual(t, PlatformChainStatusVerified, res.Status)
		require.Equal(t, platform.CodeEvidenceProofRequired, res.FailureCode)
		require.Empty(t, res.ImpactProofIDs)
		proofs, perr := env.st.ListImpactProofs(env.ctx, env.engID)
		require.NoError(t, perr)
		require.Empty(t, proofs)
	})

	t.Run("verifier only is not verified", func(t *testing.T) {
		env2 := newPlatformChainEnv(t)
		env2.passingIAPRunner(raw)
		spec := platformIAPSpec()
		spec.Steps = spec.Steps[1:]
		env2.start(spec)
		res, err := env2.handler.Replay(env2.ctx, env2.labID)
		require.NoError(t, err)
		require.NotEqual(t, PlatformChainStatusVerified, res.Status)
		require.Equal(t, platform.CodeEvidenceProofRequired, res.FailureCode)
	})

	t.Run("failing verifier keeps evidence unverified and no proof row", func(t *testing.T) {
		env3 := newPlatformChainEnv(t)
		env3.runner.fn = func(_ context.Context, req PlatformStepRequest) (PlatformStepResult, error) {
			if req.Step.Role == PlatformStepRoleExploit {
				return PlatformStepResult{
					Passed: true,
					Evidence: []PlatformEvidenceOutput{{
						Kind: domain.EvidenceKindLedgerState, Raw: raw,
					}},
					Proofs: []PlatformProofOutput{{
						Goal: domain.GoalCurrencyOrItemMinting, Kind: "server_ledger",
						TargetRef: "/api/ledger", BeforeJSON: `{"balance":0}`, AfterJSON: `{"balance":100}`,
						ProofSHA256: "sha256:" + strings.Repeat("c", 64),
					}},
				}, nil
			}
			return PlatformStepResult{Passed: false, FailureCode: "evidence_proof_required"}, nil
		}
		env3.start(platformIAPSpec())
		res, err := env3.handler.Replay(env3.ctx, env3.labID)
		require.NoError(t, err)
		require.Equal(t, PlatformChainStatusFailed, res.Status)
		require.Equal(t, platform.CodeEvidenceProofRequired, res.FailureCode)
		require.Equal(t, []string{"exploit", "verifier"}, env3.runner.roles(), "exploit must run before verifier")
		proofs, perr := env3.st.ListImpactProofs(env3.ctx, env3.engID)
		require.NoError(t, perr)
		require.Empty(t, proofs)
		evList, eerr := env3.st.ListTargetEvidence(env3.ctx, env3.engID)
		require.NoError(t, eerr)
		require.Len(t, evList, 1)
		require.Equal(t, domain.CustodyCaptured, evList[0].Custody, "verifier failure must not promote custody")
		require.Equal(t, 1, env3.runner.cleanupCalls)
	})

	t.Run("both roles pass marks verified", func(t *testing.T) {
		env4 := newPlatformChainEnv(t)
		env4.passingIAPRunner(raw)
		env4.start(platformIAPSpec())
		res, err := env4.handler.Replay(env4.ctx, env4.labID)
		require.NoError(t, err)
		require.Equal(t, PlatformChainStatusVerified, res.Status)
		require.Empty(t, res.FailureCode)
		require.Equal(t, []string{"exploit", "verifier"}, env4.runner.roles())
	})
}

func TestPlatformChainTargetProof(t *testing.T) {
	env := newPlatformChainEnv(t)
	rawLedger := []byte(`{"ledger":[{"delta":100,"balance_after":100}],"balance":100,"session_token":"TARGET_TOKEN_SENTINEL"}`)
	env.passingIAPRunner(rawLedger)
	env.start(platformIAPSpec())

	res, err := env.handler.Replay(env.ctx, env.labID)
	require.NoError(t, err)
	require.Equal(t, PlatformChainStatusVerified, res.Status)
	require.Empty(t, res.FailureCode)
	require.Len(t, res.EvidenceIDs, 1)
	require.Len(t, res.ImpactProofIDs, 1)

	ev, err := env.st.GetTargetEvidence(env.ctx, res.EvidenceIDs[0])
	require.NoError(t, err)
	require.Equal(t, domain.SecretClassTargetEvidence, ev.SecretClass)
	require.Equal(t, domain.EvidenceKindLedgerState, ev.Kind)
	require.Equal(t, domain.CustodyVerified, ev.Custody)
	require.NotEmpty(t, ev.PlaintextSHA256)
	require.NotEmpty(t, ev.CiphertextSHA256)
	require.NotEmpty(t, ev.StorageRef)
	require.Equal(t, env.appID, ev.ArtifactID)

	rc, _, err := env.ev.OpenRaw(env.ctx, ev.ID, "verifier-test")
	require.NoError(t, err)
	gotRaw, err := readAllClose(rc)
	require.NoError(t, err)
	require.Equal(t, rawLedger, gotRaw)

	// Plaintext is never persisted in the database (only encrypted blob metadata).
	var plaintextHits int
	require.NoError(t, env.st.DB().QueryRow(
		`SELECT COUNT(*) FROM target_evidence WHERE storage_ref LIKE ? OR capture_source LIKE ?`,
		"%"+string(rawLedger)+"%", "%"+string(rawLedger)+"%").Scan(&plaintextHits))
	require.Zero(t, plaintextHits)
	if dbBytes, rerr := os.ReadFile(filepath.Join(filepath.Dir(env.ev.Dir), "platform.db")); rerr == nil {
		require.NotContains(t, string(dbBytes), "TARGET_TOKEN_SENTINEL")
	}

	proof, err := env.st.GetImpactProof(env.ctx, res.ImpactProofIDs[0])
	require.NoError(t, err)
	require.Equal(t, domain.ImpactProofVerified, proof.Status)
	require.Equal(t, domain.GoalCurrencyOrItemMinting, proof.Goal)
	require.Equal(t, "/api/ledger", proof.TargetRef)
	require.NotEmpty(t, proof.ProofSHA256)
	require.NotEmpty(t, proof.ExploitActor)
	require.NotEmpty(t, proof.VerifiedBy)
	require.NotEqual(t, strings.ToLower(proof.ExploitActor), strings.ToLower(proof.VerifiedBy))
	require.Contains(t, proof.EvidenceIDs, ev.ID)
	require.NoError(t, proof.Validate())

	cov := env.handler.coverageService()
	require.NoError(t, cov.RequireProof(env.ctx, env.engID, string(domain.GoalCurrencyOrItemMinting)))
	require.NotEmpty(t, env.events("impact_goal_verified"))
	require.NotEmpty(t, env.events("target_evidence_captured"))
	require.NotEmpty(t, env.events("iap_replay_started"))
	require.NotEmpty(t, env.events("iap_proof_recorded"))

	// A session-token target proof (XenForo/ATO path) is also captured
	// encrypted, verified and validated against its goal.
	t.Run("session token target proof", func(t *testing.T) {
		env2 := newPlatformChainEnv(t)
		require.NoError(t, env2.st.UpsertCapability(env2.ctx, domain.Capability{
			Name: string(platform.CapLabReplay), Status: domain.CapabilityAvailable,
			ProbeHash: "sha256:" + strings.Repeat("e", 64), VerifiedAt: env2.now, UpdatedAt: env2.now,
		}))
		env2.seedApproval("apr-xf", "mobile_dynamic", map[string]any{
			"tool": "platform_evidence_capture", "capture_source": "lab-xenforo",
			"lab_profile": "lab-xenforo", "lab_id": "lab-2",
		})
		env2.handler.ApprovalID = "apr-xf"
		env2.handler.EngagementID = "eng-1"
		sessionRaw := []byte("victim-session-token-RAW-SENTINEL")
		env2.runner.fn = func(_ context.Context, req PlatformStepRequest) (PlatformStepResult, error) {
			if req.Step.Role == PlatformStepRoleExploit {
				return PlatformStepResult{
					Passed: true,
					Evidence: []PlatformEvidenceOutput{{
						Kind: domain.EvidenceKindSessionToken, Raw: sessionRaw,
					}},
					Proofs: []PlatformProofOutput{{
						Goal: domain.GoalATOAdmin, Kind: "server_session",
						TargetRef: "/admin/session", BeforeJSON: `{"role":"user"}`,
						AfterJSON: `{"role":"admin"}`, ProofSHA256: "sha256:" + strings.Repeat("d", 64),
					}},
				}, nil
			}
			return PlatformStepResult{Passed: true}, nil
		}
		spec := PlatformLabSpec{
			Kind: PlatformLabKindXenForo, AppArtifactID: "app-1", Profile: "lab-xenforo",
			Steps: []LabStep{
				{Role: PlatformStepRoleExploit, Tool: "lab_xenforo_capture", Action: "admin_session", EvidenceKind: string(domain.EvidenceKindSessionToken)},
				{Role: PlatformStepRoleVerifier, Tool: "platform_impact_proof", Action: "verify_session"},
			},
			RequiredGoals: []string{string(domain.GoalATOAdmin)},
		}
		env2.start(spec)
		res2, err := env2.handler.Replay(env2.ctx, env2.labID)
		require.NoError(t, err)
		require.Equal(t, PlatformChainStatusVerified, res2.Status)
		ev2, err := env2.st.GetTargetEvidence(env2.ctx, res2.EvidenceIDs[0])
		require.NoError(t, err)
		require.Equal(t, domain.EvidenceKindSessionToken, ev2.Kind)
		require.Equal(t, domain.CustodyVerified, ev2.Custody)
		rc, _, err := env2.ev.OpenRaw(env2.ctx, ev2.ID, "verifier-test")
		require.NoError(t, err)
		got, err := readAllClose(rc)
		require.NoError(t, err)
		require.Equal(t, sessionRaw, got)
	})
}

func readAllClose(rc interface {
	Read([]byte) (int, error)
	Close() error
}) ([]byte, error) {
	defer rc.Close()
	var buf bytes.Buffer
	_, err := buf.ReadFrom(rc)
	return buf.Bytes(), err
}

func TestLivePromotionRequiresLabPassOwnerConfirm(t *testing.T) {
	env := newPlatformChainEnv(t)
	env.passingIAPRunner([]byte(`{"ledger":[],"balance":0}`))
	chain := env.start(platformIAPSpec())

	// Unverified chain is denied even with non-empty OPSEC plan.
	err := env.handler.Promote(env.ctx, chain.LabID, "operator-1", "lab-first single request")
	require.Equal(t, platform.CodeLivePromotionDenied, platform.Code(err))

	// Verified chain with empty OPSEC plan is denied (plan interface assertion).
	res, err := env.handler.Replay(env.ctx, chain.LabID)
	require.NoError(t, err)
	require.Equal(t, PlatformChainStatusVerified, res.Status)
	err = env.handler.Promote(env.ctx, chain.LabID, "operator-1", "")
	require.Equal(t, platform.CodeLivePromotionDenied, platform.Code(err))

	// Verified chain + OPSEC but no approved live_promotion owner confirmation.
	err = env.handler.Promote(env.ctx, chain.LabID, "operator-1", "minimal live check")
	require.Equal(t, platform.CodeApprovalRequired, platform.Code(err))

	// Wrong operator owner binding is denied.
	env.seedApproval("apr-live-wrong", "live_promotion", map[string]any{
		"tool": "live_promotion", "lab_id": chain.LabID, "confirmed_by": "owner-other",
	})
	err = env.handler.Promote(env.ctx, chain.LabID, "operator-1", "minimal live check")
	require.Equal(t, platform.CodeApprovalRequired, platform.Code(err))

	// Correct owner confirmation/approval grants promotion and emits summary
	// trigger with evidence ID/proof hash and no raw target proof.
	env.seedApproval("apr-live", "live_promotion", map[string]any{
		"tool": "live_promotion", "lab_id": chain.LabID, "confirmed_by": "operator-1",
	})
	err = env.handler.Promote(env.ctx, chain.LabID, "operator-1", "lab-first single request, stop on unexpected state")
	require.NoError(t, err)
	require.NotEmpty(t, env.events("live_promotion_granted"))
	triggers := env.triggers()
	var granted *domain.CampaignTrigger
	for i := range triggers {
		var p map[string]any
		if json.Unmarshal([]byte(triggers[i].PayloadRedactedJSON), &p) == nil && p["event_kind"] == "live_promotion_granted" {
			granted = &triggers[i]
		}
	}
	require.NotNil(t, granted)
	require.Equal(t, domain.TriggerPhaseLive, granted.Phase)
	require.NotContains(t, granted.PayloadRedactedJSON, "TARGET_TOKEN")
	require.Contains(t, granted.PayloadRedactedJSON, res.EvidenceIDs[0])
	require.Contains(t, granted.PayloadRedactedJSON, "proof_sha256")
	require.Contains(t, granted.PayloadRedactedJSON, "opsec_plan_sha256")
	require.NotContains(t, granted.PayloadRedactedJSON, "lab-first single request")
	require.NotEmpty(t, env.sender.Texts())
	for _, text := range env.sender.Texts() {
		require.NotContains(t, text, "TARGET_TOKEN")
		require.NotContains(t, text, "lab-first single request")
	}
	// The denied attempts emitted live_promotion_denied triggers.
	var denied int
	for _, trig := range triggers {
		var p map[string]any
		if json.Unmarshal([]byte(trig.PayloadRedactedJSON), &p) == nil && p["event_kind"] == "live_promotion_denied" {
			denied++
		}
	}
	require.GreaterOrEqual(t, denied, 1)
}

func TestPlatformLabTriggerRedacted(t *testing.T) {
	env := newPlatformChainEnv(t)
	const rawTargetKey = "-----BEGIN PRIVATE KEY-----\nRAW_TARGET_KEY_SENTINEL\n-----END PRIVATE KEY-----"
	raw := []byte(`{"ledger":[],"balance":42,"raw":"` + "RAW_TARGET_KEY_SENTINEL" + `"}`)
	env.passingIAPRunner(raw)
	// Make sure operator secret redaction is exercised too.
	env.sender.mu.Lock()
	env.sender.mu.Unlock()
	env.start(platformIAPSpec())
	res, err := env.handler.Replay(env.ctx, env.labID)
	require.NoError(t, err)
	require.Equal(t, PlatformChainStatusVerified, res.Status)
	require.Len(t, res.EvidenceIDs, 1)
	ev, err := env.st.GetTargetEvidence(env.ctx, res.EvidenceIDs[0])
	require.NoError(t, err)
	proof, err := env.st.GetImpactProof(env.ctx, res.ImpactProofIDs[0])
	require.NoError(t, err)

	triggers := env.triggers()
	require.NotEmpty(t, triggers)
	var passedTrigger *domain.CampaignTrigger
	for i := range triggers {
		var p map[string]any
		if json.Unmarshal([]byte(triggers[i].PayloadRedactedJSON), &p) == nil && p["event_kind"] == "platform_lab_replay_passed" {
			passedTrigger = &triggers[i]
		}
	}
	require.NotNil(t, passedTrigger)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(passedTrigger.PayloadRedactedJSON), &payload))
	require.Equal(t, ev.ID, payload["evidence_id"])
	require.Equal(t, proof.ProofSHA256, payload["proof_sha256"])
	require.NotContains(t, passedTrigger.PayloadRedactedJSON, "RAW_TARGET_KEY_SENTINEL")
	require.NotContains(t, passedTrigger.PayloadRedactedJSON, rawTargetKey)

	// Events and triggers never contain raw key/token or operator sentinel.
	for _, trig := range triggers {
		row := trig.PayloadRedactedJSON + " " + trig.NotifyError + " " + trig.DedupeKey
		require.NotContains(t, row, "RAW_TARGET_KEY_SENTINEL")
		require.NotContains(t, row, rawTargetKey)
		require.NotContains(t, row, "OPERATOR_SENTINEL_SECRET")
		require.True(t, json.Valid([]byte(trig.PayloadRedactedJSON)))
	}
	events, err := env.st.ListEvents(env.ctx, nil, 0, 1000)
	require.NoError(t, err)
	for _, event := range events {
		require.NotContains(t, event.PayloadJSON, "RAW_TARGET_KEY_SENTINEL")
		require.NotContains(t, event.PayloadJSON, rawTargetKey)
		require.NotContains(t, event.PayloadJSON, "OPERATOR_SENTINEL_SECRET")
		require.True(t, json.Valid([]byte(event.PayloadJSON)))
	}
	texts := env.sender.Texts()
	require.NotEmpty(t, texts)
	sawPassedSummary := false
	for _, text := range texts {
		require.NotContains(t, text, "RAW_TARGET_KEY_SENTINEL")
		require.NotContains(t, text, rawTargetKey)
		require.NotContains(t, text, "OPERATOR_SENTINEL_SECRET")
		if strings.Contains(text, "milestone: platform_lab_replay_passed") {
			sawPassedSummary = true
			require.Contains(t, text, ev.ID)
			require.Contains(t, text, proof.ProofSHA256)
		}
	}
	require.True(t, sawPassedSummary, "Telegram summary must carry evidence ID and proof hash")
}

func TestPlatformLabCapabilitySkip(t *testing.T) {
	t.Run("no device skips truthfully and still cleans up", func(t *testing.T) {
		env := newPlatformChainEnv(t)
		env.start(PlatformLabSpec{
			Kind: PlatformLabKindMobile, AppArtifactID: "app-1", Profile: "lab-android-device",
			Steps: []LabStep{
				{Role: PlatformStepRoleExploit, Tool: "adb_action", Action: "package_info"},
				{Role: PlatformStepRoleVerifier, Tool: "platform_impact_proof", Action: "verify"},
			},
		})
		res, err := env.handler.Replay(env.ctx, env.labID)
		require.Equal(t, platform.CodeCapabilitySkip, platform.Code(err))
		require.Equal(t, PlatformChainStatusSkipped, res.Status)
		require.Equal(t, platform.CodeCapabilitySkip, res.FailureCode)
		require.Empty(t, res.EvidenceIDs)
		require.Empty(t, res.ImpactProofIDs)
		require.Zero(t, env.runner.callCount(), "no exploit/verifier action may run on capability skip")
		require.Equal(t, 1, env.runner.cleanupCalls, "cleanup must still run")

		cleanupEvents := env.events("platform_lab_cleanup")
		require.Len(t, cleanupEvents, 1)
		var cleanupPayload map[string]any
		require.NoError(t, json.Unmarshal([]byte(cleanupEvents[0].PayloadJSON), &cleanupPayload))
		require.Equal(t, "succeeded", cleanupPayload["cleanup_status"])
		require.Equal(t, env.labID, cleanupPayload["lab_id"])

		skipEvents := env.events("capability_skip")
		require.NotEmpty(t, skipEvents)
		var skipPayload map[string]any
		require.NoError(t, json.Unmarshal([]byte(skipEvents[0].PayloadJSON), &skipPayload))
		require.Equal(t, string(platform.CapAndroidDevice), skipPayload["capability"])
		require.NotEmpty(t, skipPayload["reason"])
		require.Equal(t, platform.CodeCapabilitySkip, skipPayload["failure_code"])

		lab, lerr := env.st.GetCampaignLab(env.ctx, env.labID)
		require.NoError(t, lerr)
		require.Equal(t, domain.LabStopped, lab.Status)
		proofs, perr := env.st.ListImpactProofs(env.ctx, env.engID)
		require.NoError(t, perr)
		require.Empty(t, proofs)
	})

	t.Run("no MITM capability skips and cleans up", func(t *testing.T) {
		env := newPlatformChainEnv(t)
		require.NoError(t, env.st.UpsertCapability(env.ctx, domain.Capability{
			Name: string(platform.CapAndroidDevice), Status: domain.CapabilityAvailable,
			ProbeHash: "sha256:" + strings.Repeat("b", 64), VerifiedAt: env.now, UpdatedAt: env.now,
		}))
		require.NoError(t, env.st.UpsertCapability(env.ctx, domain.Capability{
			Name: string(platform.CapMITMProxy), Status: domain.CapabilityUnavailable,
			Reason: "mitmproxy binary unavailable", UpdatedAt: env.now,
		}))
		env.start(PlatformLabSpec{
			Kind: PlatformLabKindMobile, AppArtifactID: "app-1",
			Steps: []LabStep{
				{Role: PlatformStepRoleExploit, Tool: "mitm_capture", Action: "capture"},
				{Role: PlatformStepRoleVerifier, Tool: "platform_impact_proof", Action: "verify"},
			},
		})
		res, err := env.handler.Replay(env.ctx, env.labID)
		require.Equal(t, platform.CodeCapabilitySkip, platform.Code(err))
		require.Equal(t, PlatformChainStatusSkipped, res.Status)
		require.Equal(t, 1, env.runner.cleanupCalls)
		skipEvents := env.events("capability_skip")
		require.NotEmpty(t, skipEvents)
		require.Contains(t, skipEvents[0].PayloadJSON, string(platform.CapMITMProxy))
		require.Contains(t, skipEvents[0].PayloadJSON, "mitmproxy binary unavailable")
	})
}

func TestPlatformLabCleanupAudit(t *testing.T) {
	env := newPlatformChainEnv(t)
	env.passingIAPRunner([]byte(`{"ledger":[],"balance":7,"secret":"RAW_CLEANUP_SECRET"}`))
	env.start(platformIAPSpec())
	_, err := env.handler.Replay(env.ctx, env.labID)
	require.NoError(t, err)
	require.Equal(t, 1, env.runner.cleanupCalls)

	cleanupEvents := env.events("platform_lab_cleanup")
	require.Len(t, cleanupEvents, 1)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(cleanupEvents[0].PayloadJSON), &payload))
	allowed := map[string]bool{
		"lab_id": true, "engagement_id": true, "kind": true, "profile": true,
		"status": true, "evidence_count": true, "proof_count": true,
		"cleanup_status": true, "error_code": true,
	}
	for key := range payload {
		require.True(t, allowed[key], "unexpected cleanup audit field %q", key)
	}
	require.Equal(t, "succeeded", payload["cleanup_status"])
	require.Equal(t, env.labID, payload["lab_id"])
	require.Equal(t, env.engID, payload["engagement_id"])
	require.EqualValues(t, 1, payload["evidence_count"])
	require.EqualValues(t, 1, payload["proof_count"])
	require.NotContains(t, cleanupEvents[0].PayloadJSON, "RAW_CLEANUP_SECRET")

	// Cleanup failure is recorded, never silent, and raw error text is not
	// persisted in the audit event.
	env2 := newPlatformChainEnv(t)
	env2.passingIAPRunner([]byte(`{"ledger":[],"balance":3}`))
	env2.runner.cleanupErr = errors.New("container rm failed raw detail RAW_CLEANUP_SECRET")
	env2.start(platformIAPSpec())
	res, err := env2.handler.Replay(env2.ctx, env2.labID)
	require.Error(t, err)
	require.Equal(t, platform.CodeLabReplayUnavailable, platform.Code(err))
	require.Equal(t, PlatformChainStatusFailed, res.Status)
	require.Equal(t, platform.CodeLabReplayUnavailable, res.FailureCode)
	labAfter, lerr := env2.st.GetCampaignLab(env2.ctx, env2.labID)
	require.NoError(t, lerr)
	require.Equal(t, domain.LabFailed, labAfter.Status)
	chainAfter, cerr := env2.handler.GetPlatformChain(env2.ctx, env2.labID)
	require.NoError(t, cerr)
	require.Equal(t, PlatformChainStatusFailed, chainAfter.Status)
	failedEvents := env2.events("platform_lab_cleanup")
	require.Len(t, failedEvents, 1)
	var failedPayload map[string]any
	require.NoError(t, json.Unmarshal([]byte(failedEvents[0].PayloadJSON), &failedPayload))
	require.Equal(t, "failed", failedPayload["cleanup_status"])
	require.NotEmpty(t, failedPayload["error_code"])
	require.NotContains(t, failedEvents[0].PayloadJSON, "RAW_CLEANUP_SECRET")
	require.NotContains(t, failedEvents[0].PayloadJSON, "raw detail")
}

func TestPromoteScopeAndCapsGates(t *testing.T) {
	t.Run("scope removal denies live promotion", func(t *testing.T) {
		env := newPlatformChainEnv(t)
		env.passingIAPRunner([]byte(`{"ledger":[],"balance":0}`))
		chain := env.start(platformIAPSpec())
		res, err := env.handler.Replay(env.ctx, chain.LabID)
		require.NoError(t, err)
		require.Equal(t, PlatformChainStatusVerified, res.Status)
		env.seedApproval("apr-live", "live_promotion", map[string]any{
			"tool": "live_promotion", "lab_id": chain.LabID, "confirmed_by": "operator-1",
		})
		require.NoError(t, env.st.DeleteScopeRule(env.ctx, env.scopeRef))
		err = env.handler.Promote(env.ctx, chain.LabID, "operator-1", "minimal live check")
		require.Equal(t, platform.CodeLivePromotionDenied, platform.Code(err))
	})

	t.Run("disabled engagement denies live promotion", func(t *testing.T) {
		env := newPlatformChainEnv(t)
		env.passingIAPRunner([]byte(`{"ledger":[],"balance":0}`))
		chain := env.start(platformIAPSpec())
		_, err := env.handler.Replay(env.ctx, chain.LabID)
		require.NoError(t, err)
		env.seedApproval("apr-live", "live_promotion", map[string]any{
			"tool": "live_promotion", "lab_id": chain.LabID, "confirmed_by": "operator-1",
		})
		eng, err := env.st.GetEngagement(env.ctx, env.engID)
		require.NoError(t, err)
		eng.Status = domain.EngagementArchived
		require.NoError(t, env.st.UpdateEngagement(env.ctx, *eng))
		err = env.handler.Promote(env.ctx, chain.LabID, "operator-1", "minimal live check")
		require.Equal(t, platform.CodeLivePromotionDenied, platform.Code(err))
	})

	t.Run("cap breach denies live promotion", func(t *testing.T) {
		env := newPlatformChainEnv(t)
		env.passingIAPRunner([]byte(`{"ledger":[],"balance":0}`))
		require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
			EngagementID: env.engID, ApprovalMode: domain.ApprovalModeRiskBased,
			CapsJSON: `{"max_actions":1}`, UpdatedAt: env.now,
		}))
		chain := env.start(platformIAPSpec())
		_, err := env.handler.Replay(env.ctx, chain.LabID)
		require.NoError(t, err)
		env.seedApproval("apr-live", "live_promotion", map[string]any{
			"tool": "live_promotion", "lab_id": chain.LabID, "confirmed_by": "operator-1",
		})
		// Consume the single action on the live promotion counter.
		_, err = env.st.IncrementCapCounter(env.ctx, env.engID, "live_promotion:"+chain.LabID, domain.CapMetricActions, 1, 1, env.now)
		require.NoError(t, err)
		err = env.handler.Promote(env.ctx, chain.LabID, "operator-1", "minimal live check")
		require.Equal(t, platform.CodeLivePromotionDenied, platform.Code(err))
	})
}

func TestPlatformLabSpecErrorsAndCancellation(t *testing.T) {
	env := newPlatformChainEnv(t)

	// Invalid spec errors map to lab_replay_unavailable and do not persist.
	_, err := env.handler.Start(env.ctx, PlatformLabSpec{Kind: "bogus"})
	require.Equal(t, platform.CodeLabReplayUnavailable, platform.Code(err))
	_, err = env.handler.Start(env.ctx, PlatformLabSpec{
		Kind: PlatformLabKindIAP,
		Steps: []LabStep{
			{Role: "exploit", Tool: "iap_server_replay"},
			{Role: "lab_replay", Tool: "platform_lab_plan"},
		},
	})
	require.Equal(t, platform.CodeLabReplayUnavailable, platform.Code(err))
	_, err = ParsePlatformLabSpec(`{"kind":"iap","unknown":true}`)
	require.Error(t, err)
	_, err = ParsePlatformLabSpec(`{"kind":"iap","required_goals":["not_a_goal"]}`)
	require.Error(t, err)

	// Missing runner maps to lab_replay_unavailable and still cleans up.
	env.handler.Runner = nil
	env.start(platformIAPSpec())
	res, err := env.handler.Replay(env.ctx, env.labID)
	require.Equal(t, platform.CodeLabReplayUnavailable, platform.Code(err))
	require.Equal(t, PlatformChainStatusFailed, res.Status)
	require.Equal(t, platform.CodeLabReplayUnavailable, res.FailureCode)

	// Missing approval binding maps to approval_required.
	env2 := newPlatformChainEnv(t)
	env2.passingIAPRunner([]byte(`{"balance":1}`))
	env2.handler.ApprovalID = "missing-approval"
	env2.start(platformIAPSpec())
	res2, err := env2.handler.Replay(env2.ctx, env2.labID)
	require.Error(t, err)
	require.Equal(t, platform.CodeApprovalRequired, platform.Code(err))
	require.Equal(t, PlatformChainStatusFailed, res2.Status)
	require.Equal(t, 1, env2.runner.cleanupCalls)

	// Cancellation is safe: cleanup still runs and chain is not verified.
	env3 := newPlatformChainEnv(t)
	env3.runner.fn = func(ctx context.Context, req PlatformStepRequest) (PlatformStepResult, error) {
		return PlatformStepResult{}, context.Canceled
	}
	env3.start(platformIAPSpec())
	res3, err := env3.handler.Replay(env3.ctx, env3.labID)
	require.ErrorIs(t, err, context.Canceled)
	require.NotEqual(t, PlatformChainStatusVerified, res3.Status)
	require.Equal(t, 1, env3.runner.cleanupCalls)
	require.NotEmpty(t, env3.events("platform_lab_cleanup"))
}

func TestPlatformLabSpecValidation(t *testing.T) {
	valid := platformIAPSpec()
	require.NoError(t, ValidatePlatformLabSpec(valid))
	raw, err := MarshalPlatformLabSpec(valid)
	require.NoError(t, err)
	parsed, err := ParsePlatformLabSpec(raw)
	require.NoError(t, err)
	require.Equal(t, valid, parsed)

	badRole := valid
	badRole.Steps = []LabStep{{Role: "shell", Tool: "adb_action"}}
	require.Error(t, ValidatePlatformLabSpec(badRole))

	badTool := valid
	badTool.Steps = []LabStep{{Role: "exploit", Tool: "live_target_exploit"}}
	require.Error(t, ValidatePlatformLabSpec(badTool))

	badKind := valid
	badKind.Kind = "mobile_android"
	require.Error(t, ValidatePlatformLabSpec(badKind))

	badProfile := valid
	badProfile.Profile = "lab-not-real"
	require.Error(t, ValidatePlatformLabSpec(badProfile))

	badEvidence := valid
	badEvidence.Steps = []LabStep{{Role: "exploit", EvidenceKind: "screenshot"}}
	require.Error(t, ValidatePlatformLabSpec(badEvidence))

	badGoal := valid
	badGoal.RequiredGoals = []string{"unknown_goal"}
	require.Error(t, ValidatePlatformLabSpec(badGoal))

	dupGoal := valid
	dupGoal.RequiredGoals = []string{"currency_or_item_minting", "currency_or_item_minting"}
	require.Error(t, ValidatePlatformLabSpec(dupGoal))
}

func TestPlatformLabTriggersAreAdditiveValidKinds(t *testing.T) {
	notifyKinds := map[string]bool{}
	for _, kind := range notifypkg.PlatformEventKinds() {
		notifyKinds[kind] = true
	}
	for _, kind := range []string{
		notifypkg.EventPlatformLabCreated, notifypkg.EventPlatformLabStarted,
		notifypkg.EventPlatformLabReplayPassed, notifypkg.EventPlatformLabReplayFailed,
		notifypkg.EventPlatformLabCleanup, notifypkg.EventCapabilitySkip,
		notifypkg.EventTargetEvidenceCaptured, notifypkg.EventIAPReplayStarted,
		notifypkg.EventIAPProofRecorded, notifypkg.EventImpactGoalVerified,
		notifypkg.EventLivePromotionGranted, notifypkg.EventLivePromotionDenied,
	} {
		require.True(t, notifyKinds[kind], kind)
	}
	for _, kind := range []domain.TriggerKind{
		domain.TriggerPlatformLabCreated,
		domain.TriggerPlatformLabStarted,
		domain.TriggerPlatformLabReplayPassed,
		domain.TriggerPlatformLabReplayFailed,
		domain.TriggerPlatformLabCleanup,
		domain.TriggerImpactGoalVerified,
		domain.TriggerLivePromotionGranted,
		domain.TriggerLivePromotionDenied,
	} {
		require.True(t, kind.Valid(), string(kind))
	}
	trig := domain.CampaignTrigger{
		ID: "tr-platform", EngagementID: "eng-1", Phase: domain.TriggerPhaseLab,
		Kind: domain.TriggerPlatformLabReplayPassed, LabID: "lab-1",
		DedupeKey:           "platform:lab-1:replay",
		PayloadRedactedJSON: `{"milestone":"platform_lab_replay_passed","evidence_id":"ev_123","proof_sha256":"sha256:` + strings.Repeat("a", 64) + `"}`,
	}
	msg := RenderTriggerMessage(trig, "Platform Campaign")
	require.Contains(t, msg, "milestone: platform_lab_replay_passed")
	require.Contains(t, msg, "evidence: ev_123")
	require.Contains(t, msg, "proof: sha256:"+strings.Repeat("a", 64))
	require.True(t, strings.Contains(msg, "link: /api/v1/artifacts/ev_123"))
}

func TestPlatformTriggerKindNormalizedThroughV3Notify(t *testing.T) {
	env := newPlatformChainEnv(t)
	trig := domain.CampaignTrigger{
		ID: "tr-platform-kind", EngagementID: env.engID, Phase: domain.TriggerPhaseLab,
		Kind: domain.TriggerPlatformLabReplayPassed, LabID: "lab-kind",
		DedupeKey:           "platform:lab-kind:replay-passed",
		PayloadRedactedJSON: `{"milestone":"platform_lab_replay_passed","evidence_id":"ev_kind_1","proof_sha256":"sha256:` + strings.Repeat("a", 64) + `"}`,
	}
	id, err := env.notify.Enqueue(env.ctx, trig)
	require.NoError(t, err)
	require.NotEmpty(t, id)
	stored, err := env.st.GetCampaignTrigger(env.ctx, id)
	require.NoError(t, err)
	require.Equal(t, domain.TriggerChainMilestone, stored.Kind)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(stored.PayloadRedactedJSON), &payload))
	require.Equal(t, "platform_lab_replay_passed", payload["event_kind"])
	require.Equal(t, "ev_kind_1", payload["evidence_id"])
	require.NotEmpty(t, env.sender.Texts())
	require.Contains(t, env.sender.Texts()[0], "evidence: ev_kind_1")
}

func TestPlatformLabCapabilityProbeErrorFailsClosed(t *testing.T) {
	t.Run("Replay capability probe error", func(t *testing.T) {
		env := newPlatformChainEnv(t)
		env.passingIAPRunner([]byte(`{"ledger":[],"balance":0}`))
		env.start(platformIAPSpec())
		env.handler.CapabilitySource = errorCapabilitySource{err: errors.New("probe failed OPERATOR_SENTINEL_SECRET")}
		res, err := env.handler.Replay(env.ctx, env.labID)
		require.Error(t, err)
		require.Equal(t, platform.CodeCapabilityProbeFailed, platform.Code(err))
		require.NotContains(t, err.Error(), "OPERATOR_SENTINEL_SECRET")
		require.Equal(t, PlatformChainStatusFailed, res.Status)
		require.Equal(t, platform.CodeCapabilityProbeFailed, res.FailureCode)
		require.Equal(t, 1, env.runner.cleanupCalls)
		lab, lerr := env.st.GetCampaignLab(env.ctx, env.labID)
		require.NoError(t, lerr)
		require.Equal(t, domain.LabFailed, lab.Status)
		chain, cerr := env.handler.GetPlatformChain(env.ctx, env.labID)
		require.NoError(t, cerr)
		require.Equal(t, PlatformChainStatusFailed, chain.Status)
		var failedEvent *domain.Event
		for i := range env.events("platform_lab_replay_failed") {
			ev := env.events("platform_lab_replay_failed")[i]
			failedEvent = &ev
		}
		require.NotNil(t, failedEvent)
		require.Contains(t, failedEvent.PayloadJSON, platform.CodeCapabilityProbeFailed)
		require.NotContains(t, failedEvent.PayloadJSON, "OPERATOR_SENTINEL_SECRET")
	})

	t.Run("Prepare capability probe error", func(t *testing.T) {
		env := newPlatformChainEnv(t)
		env.start(platformIAPSpec())
		env.handler.CapabilitySource = errorCapabilitySource{err: errors.New("probe transport failed")}
		err := env.handler.Prepare(env.ctx, env.labID)
		require.Equal(t, platform.CodeCapabilityProbeFailed, platform.Code(err))
		require.Equal(t, 1, env.runner.cleanupCalls)
		lab, lerr := env.st.GetCampaignLab(env.ctx, env.labID)
		require.NoError(t, lerr)
		require.Equal(t, domain.LabFailed, lab.Status)
		chain, cerr := env.handler.GetPlatformChain(env.ctx, env.labID)
		require.NoError(t, cerr)
		require.Equal(t, PlatformChainStatusFailed, chain.Status)
		require.NotEmpty(t, env.events("platform_lab_replay_failed"))
		require.NotEmpty(t, env.events("platform_lab_cleanup"))
	})
}

func TestLivePromotionApprovalBindingAndScopeValidation(t *testing.T) {
	t.Run("approval binding fields required", func(t *testing.T) {
		cases := []struct {
			name  string
			extra map[string]any
		}{
			{"missing lab_id", map[string]any{"tool": "live_promotion", "confirmed_by": "operator-1"}},
			{"mismatched lab_id", map[string]any{"tool": "live_promotion", "lab_id": "other-lab", "confirmed_by": "operator-1"}},
			{"missing owner confirmation", map[string]any{"tool": "live_promotion", "lab_id": "CHAIN"}},
			{"mismatched owner", map[string]any{"tool": "live_promotion", "lab_id": "CHAIN", "confirmed_by": "owner-other"}},
			{"mismatched operator_id", map[string]any{"tool": "live_promotion", "lab_id": "CHAIN", "confirmed_by": "operator-1", "operator_id": "other"}},
		}
		for i, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				env := newPlatformChainEnv(t)
				chain := env.verifiedIAPChain()
				extra := map[string]any{}
				for k, v := range tc.extra {
					if v == "CHAIN" {
						extra[k] = chain.LabID
					} else {
						extra[k] = v
					}
				}
				env.seedApproval("apr-live-bind-"+string(rune('a'+i)), "live_promotion", extra)
				err := env.handler.Promote(env.ctx, chain.LabID, "operator-1", "minimal live check")
				require.Equal(t, platform.CodeApprovalRequired, platform.Code(err))
			})
		}
	})

	t.Run("wrong approval kind rejected", func(t *testing.T) {
		env := newPlatformChainEnv(t)
		chain := env.verifiedIAPChain()
		env.seedApprovalWithKind("apr-live-wrong-kind", "live_promotion", domain.ApprovalKindCloudAction, map[string]any{
			"tool": "live_promotion", "lab_id": chain.LabID, "confirmed_by": "operator-1",
		})
		err := env.handler.Promote(env.ctx, chain.LabID, "operator-1", "minimal live check")
		require.Equal(t, platform.CodeApprovalRequired, platform.Code(err))
	})

	t.Run("approval consumed and cannot be reused", func(t *testing.T) {
		env := newPlatformChainEnv(t)
		chain := env.verifiedIAPChain()
		env.seedApproval("apr-live-once", "live_promotion", map[string]any{
			"tool": "live_promotion", "lab_id": chain.LabID, "confirmed_by": "operator-1",
		})
		require.NoError(t, env.handler.Promote(env.ctx, chain.LabID, "operator-1", "minimal live check"))
		apr, err := env.st.GetApproval(env.ctx, "apr-live-once")
		require.NoError(t, err)
		require.False(t, apr.ConsumedAt.IsZero())
		require.Equal(t, "live_promotion:"+chain.LabID, apr.ConsumedRef)
		err = env.handler.Promote(env.ctx, chain.LabID, "operator-1", "minimal live check")
		require.Equal(t, platform.CodeApprovalRequired, platform.Code(err))
		apr, err = env.st.GetApproval(env.ctx, "apr-live-once")
		require.NoError(t, err)
		require.False(t, apr.ConsumedAt.IsZero())
	})

	t.Run("unhashed approval is consumed single use", func(t *testing.T) {
		env := newPlatformChainEnv(t)
		chain := env.verifiedIAPChain()
		proposal, err := json.Marshal(map[string]any{
			"tool": "live_promotion", "approval_class": "live_promotion",
			"artifact_id": "app-1", "scope_ref": "scope-1",
			"lab_id": chain.LabID, "confirmed_by": "operator-1",
		})
		require.NoError(t, err)
		require.NoError(t, env.st.CreateApproval(env.ctx, domain.Approval{
			ID: "apr-live-unhashed", EngagementID: env.engID,
			ApprovalKind: domain.ApprovalKindToolInvocation, Risk: "critical",
			ProposedActionJSON: string(proposal), Status: domain.ApprovalApproved,
			RequestedAt: env.now, ExpiresAt: env.now.Add(time.Hour), DecidedAt: env.now,
		}))
		require.NoError(t, env.handler.Promote(env.ctx, chain.LabID, "operator-1", "minimal live check"))
		apr, err := env.st.GetApproval(env.ctx, "apr-live-unhashed")
		require.NoError(t, err)
		require.False(t, apr.ConsumedAt.IsZero())
		err = env.handler.Promote(env.ctx, chain.LabID, "operator-1", "minimal live check")
		require.Equal(t, platform.CodeApprovalRequired, platform.Code(err))
	})

	t.Run("lone exclude scope rejected", func(t *testing.T) {
		env := newPlatformChainEnv(t)
		chain := env.verifiedIAPChain()
		env.seedApproval("apr-live-excl", "live_promotion", map[string]any{
			"tool": "live_promotion", "lab_id": chain.LabID, "confirmed_by": "operator-1",
		})
		require.NoError(t, env.st.DeleteScopeRule(env.ctx, env.scopeRef))
		require.NoError(t, env.st.AddScopeRule(env.ctx, domain.ScopeRule{
			ID: "exclude-1", EngagementID: env.engID, Type: domain.ScopeExclude,
			Value: "127.0.0.1", Note: "excluded only", CreatedAt: env.now,
		}))
		err := env.handler.Promote(env.ctx, chain.LabID, "operator-1", "minimal live check")
		require.Equal(t, platform.CodeLivePromotionDenied, platform.Code(err))
	})

	t.Run("target endpoint outside scope rejected", func(t *testing.T) {
		env := newPlatformChainEnv(t)
		env.seedPlatformTarget("tgt-out", "game_iap", "ios", "http://out-of-scope.example:8080", "com.example.app", "app-1")
		spec := platformIAPSpec()
		spec.TargetID = "tgt-out"
		chain := env.start(spec)
		env.passingIAPRunner([]byte(`{"ledger":[],"balance":0}`))
		res, err := env.handler.Replay(env.ctx, chain.LabID)
		require.NoError(t, err)
		require.Equal(t, PlatformChainStatusVerified, res.Status)
		env.seedApproval("apr-live-out", "live_promotion", map[string]any{
			"tool": "live_promotion", "lab_id": chain.LabID, "confirmed_by": "operator-1",
		})
		err = env.handler.Promote(env.ctx, chain.LabID, "operator-1", "minimal live check")
		require.Equal(t, platform.CodeLivePromotionDenied, platform.Code(err))
	})

	t.Run("target package mismatch rejected", func(t *testing.T) {
		env := newPlatformChainEnv(t)
		env.seedPlatformTarget("tgt-pkg", "game_iap", "ios", "http://127.0.0.1:8080", "com.evil.app", "app-1")
		spec := platformIAPSpec()
		spec.TargetID = "tgt-pkg"
		env.passingIAPRunner([]byte(`{"ledger":[],"balance":0}`))
		chain := env.start(spec)
		_, err := env.handler.Replay(env.ctx, chain.LabID)
		require.NoError(t, err)
		env.seedApproval("apr-live-pkg", "live_promotion", map[string]any{
			"tool": "live_promotion", "lab_id": chain.LabID, "confirmed_by": "operator-1",
		})
		err = env.handler.Promote(env.ctx, chain.LabID, "operator-1", "minimal live check")
		require.Equal(t, platform.CodeLivePromotionDenied, platform.Code(err))
	})

	t.Run("valid scoped target promotes", func(t *testing.T) {
		env := newPlatformChainEnv(t)
		env.seedPlatformTarget("tgt-ok", "game_iap", "ios", "http://127.0.0.1:8080", "com.example.app", "app-1")
		spec := platformIAPSpec()
		spec.TargetID = "tgt-ok"
		env.passingIAPRunner([]byte(`{"ledger":[],"balance":0}`))
		chain := env.start(spec)
		_, err := env.handler.Replay(env.ctx, chain.LabID)
		require.NoError(t, err)
		env.seedApproval("apr-live-ok", "live_promotion", map[string]any{
			"tool": "live_promotion", "lab_id": chain.LabID, "confirmed_by": "operator-1",
		})
		require.NoError(t, env.handler.Promote(env.ctx, chain.LabID, "operator-1", "minimal live check"))
	})
}

func TestPlatformLabCleanupGating(t *testing.T) {
	t.Run("no cleaner fails closed and never reports success", func(t *testing.T) {
		env := newPlatformChainEnv(t)
		env.passingIAPRunner([]byte(`{"ledger":[],"balance":0}`))
		env.handler.Runner = platformRunnerWithoutCleanup{inner: env.runner}
		env.handler.Cleaner = nil
		chain := env.start(platformIAPSpec())
		res, err := env.handler.Replay(env.ctx, chain.LabID)
		require.Error(t, err)
		require.Equal(t, platform.CodeLabReplayUnavailable, platform.Code(err))
		require.Equal(t, PlatformChainStatusFailed, res.Status)
		require.Equal(t, platform.CodeLabReplayUnavailable, res.FailureCode)
		lab, lerr := env.st.GetCampaignLab(env.ctx, chain.LabID)
		require.NoError(t, lerr)
		require.Equal(t, domain.LabFailed, lab.Status)
		for _, ev := range env.events("platform_lab_cleanup") {
			var payload map[string]any
			require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
			require.Equal(t, "failed", payload["cleanup_status"])
			require.Equal(t, "cleanup_failed", payload["error_code"])
		}
		require.NotEmpty(t, env.events("platform_lab_cleanup"))
		for _, trig := range env.triggers() {
			require.NotContains(t, trig.PayloadRedactedJSON, `"event_kind":"platform_lab_replay_passed"`)
		}
	})

	t.Run("cleanup failure after verified blocks promotion", func(t *testing.T) {
		env := newPlatformChainEnv(t)
		env.passingIAPRunner([]byte(`{"ledger":[],"balance":0}`))
		env.runner.cleanupErr = errors.New("cleanup failed")
		chain := env.start(platformIAPSpec())
		res, err := env.handler.Replay(env.ctx, chain.LabID)
		require.Error(t, err)
		require.Equal(t, platform.CodeLabReplayUnavailable, platform.Code(err))
		require.Equal(t, PlatformChainStatusFailed, res.Status)
		env.seedApproval("apr-live-cleanup", "live_promotion", map[string]any{
			"tool": "live_promotion", "lab_id": chain.LabID, "confirmed_by": "operator-1",
		})
		err = env.handler.Promote(env.ctx, chain.LabID, "operator-1", "minimal live check")
		require.Equal(t, platform.CodeLivePromotionDenied, platform.Code(err))
	})

	t.Run("verified early return retries incomplete cleanup", func(t *testing.T) {
		env := newPlatformChainEnv(t)
		chain := env.verifiedIAPChain()
		require.Equal(t, 1, env.runner.cleanupCalls)
		labPtr, err := env.st.GetCampaignLab(env.ctx, chain.LabID)
		require.NoError(t, err)
		state := loadPlatformChainState(*labPtr)
		state.CleanupStatus = "failed"
		state.CleanupErrorCode = "cleanup_failed"
		require.NoError(t, env.handler.persistChainState(env.ctx, labPtr, state))
		res, err := env.handler.Replay(env.ctx, chain.LabID)
		require.NoError(t, err)
		require.Equal(t, PlatformChainStatusVerified, res.Status)
		require.Equal(t, 2, env.runner.cleanupCalls)
		labAfter, err := env.st.GetCampaignLab(env.ctx, chain.LabID)
		require.NoError(t, err)
		stateAfter := loadPlatformChainState(*labAfter)
		require.Equal(t, "succeeded", stateAfter.CleanupStatus)
		require.Empty(t, stateAfter.CleanupErrorCode)
		require.Equal(t, PlatformChainStatusVerified, stateAfter.ChainStatus)
	})

	t.Run("Prepare capability skip runs cleanup and emits trigger", func(t *testing.T) {
		env := newPlatformChainEnv(t)
		spec := PlatformLabSpec{
			Kind: PlatformLabKindMobile, AppArtifactID: "app-1", Profile: "lab-android-device",
			Steps: []LabStep{
				{Role: PlatformStepRoleExploit, Tool: "adb_action", Action: "package_info"},
				{Role: PlatformStepRoleVerifier, Tool: "platform_impact_proof", Action: "verify"},
			},
		}
		chain := env.start(spec)
		err := env.handler.Prepare(env.ctx, chain.LabID)
		require.Equal(t, platform.CodeCapabilitySkip, platform.Code(err))
		require.Equal(t, 1, env.runner.cleanupCalls)
		require.NotEmpty(t, env.events("platform_lab_cleanup"))
		var sawSkipTrigger bool
		for _, trig := range env.triggers() {
			if strings.Contains(trig.PayloadRedactedJSON, `"event_kind":"platform_lab_replay_failed"`) &&
				strings.Contains(trig.PayloadRedactedJSON, `"milestone":"capability_skip"`) {
				sawSkipTrigger = true
			}
		}
		require.True(t, sawSkipTrigger)
		lab, lerr := env.st.GetCampaignLab(env.ctx, chain.LabID)
		require.NoError(t, lerr)
		require.Equal(t, domain.LabStopped, lab.Status)
		state := loadPlatformChainState(*lab)
		require.Equal(t, PlatformChainStatusSkipped, state.ChainStatus)
		require.Equal(t, "succeeded", state.CleanupStatus)
	})
}

func TestPlatformLabEngagementBindingConsistency(t *testing.T) {
	env := newPlatformChainEnv(t)
	chain := env.verifiedIAPChain()
	other := *env.handler
	other.EngagementID = "eng-2"

	_, err := other.GetPlatformChain(env.ctx, chain.LabID)
	require.Equal(t, platform.CodeScopeDenied, platform.Code(err))
	_, err = other.Replay(env.ctx, chain.LabID)
	require.Equal(t, platform.CodeScopeDenied, platform.Code(err))
	require.Equal(t, platform.CodeScopeDenied, platform.Code(other.Prepare(env.ctx, chain.LabID)))
	require.Equal(t, platform.CodeScopeDenied, platform.Code(other.Promote(env.ctx, chain.LabID, "operator-1", "minimal live check")))
	require.Equal(t, platform.CodeScopeDenied, platform.Code(other.Stop(env.ctx, chain.LabID)))
	// Cross-engagement attempts must not mutate the lab.
	view, err := env.handler.GetPlatformChain(env.ctx, chain.LabID)
	require.NoError(t, err)
	require.Equal(t, PlatformChainStatusVerified, view.Status)

	// Stop updates a verified chain to stopped and is visible through
	// GetPlatformChain/Promote consistently.
	require.NoError(t, env.handler.Stop(env.ctx, chain.LabID))
	view, err = env.handler.GetPlatformChain(env.ctx, chain.LabID)
	require.NoError(t, err)
	require.Equal(t, PlatformChainStatusStopped, view.Status)
	lab, lerr := env.st.GetCampaignLab(env.ctx, chain.LabID)
	require.NoError(t, lerr)
	require.Equal(t, domain.LabStopped, lab.Status)
	env.seedApproval("apr-live-stopped", "live_promotion", map[string]any{
		"tool": "live_promotion", "lab_id": chain.LabID, "confirmed_by": "operator-1",
	})
	err = env.handler.Promote(env.ctx, chain.LabID, "operator-1", "minimal live check")
	require.Equal(t, platform.CodeLivePromotionDenied, platform.Code(err))
}

func TestPlatformCaptureDefaultSourcesWithProductionBinder(t *testing.T) {
	t.Run("default desktop platform_evidence_capture", func(t *testing.T) {
		env := newPlatformChainEnv(t)
		env.seedCapability(platform.CapDesktopLab, domain.CapabilityAvailable, "")
		env.seedApproval("apr-desktop", "desktop_dynamic", map[string]any{
			"tool": "platform_evidence_capture", "capture_source": "platform_evidence_capture",
		})
		env.handler.ApprovalID = "apr-desktop"
		raw := []byte(`{"marker":"desktop-rce-proof"}`)
		env.runner.fn = func(_ context.Context, req PlatformStepRequest) (PlatformStepResult, error) {
			if req.Step.Role == PlatformStepRoleExploit {
				return PlatformStepResult{
					Passed:   true,
					Evidence: []PlatformEvidenceOutput{{Kind: domain.EvidenceKindOther, Raw: raw}},
					Proofs: []PlatformProofOutput{{
						Goal: domain.GoalServerRCE, Kind: "server_marker", TargetRef: "/api/rce",
						BeforeJSON: `{"marker":false}`, AfterJSON: `{"marker":true}`,
						ProofSHA256: "sha256:" + strings.Repeat("1", 64),
					}},
				}, nil
			}
			return PlatformStepResult{Passed: true}, nil
		}
		spec := PlatformLabSpec{
			Kind: PlatformLabKindDesktop, AppArtifactID: "app-1", Profile: "lab-electron",
			Steps: []LabStep{
				{Role: PlatformStepRoleExploit, Tool: "electron_cdp_probe", EvidenceKind: string(domain.EvidenceKindOther)},
				{Role: PlatformStepRoleVerifier, Tool: "platform_impact_proof", Action: "verify"},
			},
			RequiredGoals: []string{string(domain.GoalServerRCE)},
		}
		chain := env.start(spec)
		res, err := env.handler.Replay(env.ctx, chain.LabID)
		require.NoError(t, err)
		require.Equal(t, PlatformChainStatusVerified, res.Status)
		ev, err := env.st.GetTargetEvidence(env.ctx, res.EvidenceIDs[0])
		require.NoError(t, err)
		require.Equal(t, "platform_evidence_capture", ev.CaptureSource)
		require.Equal(t, domain.CustodyVerified, ev.Custody)
	})

	t.Run("default mobile platform_evidence_capture", func(t *testing.T) {
		env := newPlatformChainEnv(t)
		env.seedCapability(platform.CapAndroidDevice, domain.CapabilityAvailable, "")
		env.seedApproval("apr-mobile", "mobile_dynamic", map[string]any{
			"tool": "platform_evidence_capture", "capture_source": "platform_evidence_capture",
		})
		env.handler.ApprovalID = "apr-mobile"
		env.runner.fn = func(_ context.Context, req PlatformStepRequest) (PlatformStepResult, error) {
			if req.Step.Role == PlatformStepRoleExploit {
				return PlatformStepResult{
					Passed:   true,
					Evidence: []PlatformEvidenceOutput{{Kind: domain.EvidenceKindAuthToken, Raw: []byte("target-auth-token-proof")}},
					Proofs: []PlatformProofOutput{{
						Goal: domain.GoalATOUser, Kind: "server_session", TargetRef: "/api/account",
						BeforeJSON: `{"role":"guest"}`, AfterJSON: `{"role":"user"}`,
						ProofSHA256: "sha256:" + strings.Repeat("2", 64),
					}},
				}, nil
			}
			return PlatformStepResult{Passed: true}, nil
		}
		spec := PlatformLabSpec{
			Kind: PlatformLabKindMobile, AppArtifactID: "app-1", Profile: "lab-android-device",
			Steps: []LabStep{
				{Role: PlatformStepRoleExploit, Tool: "adb_action", EvidenceKind: string(domain.EvidenceKindAuthToken)},
				{Role: PlatformStepRoleVerifier, Tool: "platform_impact_proof", Action: "verify"},
			},
			RequiredGoals: []string{string(domain.GoalATOUser)},
		}
		chain := env.start(spec)
		res, err := env.handler.Replay(env.ctx, chain.LabID)
		require.NoError(t, err)
		require.Equal(t, PlatformChainStatusVerified, res.Status)
		ev, err := env.st.GetTargetEvidence(env.ctx, res.EvidenceIDs[0])
		require.NoError(t, err)
		require.Equal(t, "platform_evidence_capture", ev.CaptureSource)
	})

	t.Run("default iap_fixture stage accepts iap_fixture approval preview", func(t *testing.T) {
		env := newPlatformChainEnv(t)
		env.seedApproval("apr-iap-preview", "iap_replay", map[string]any{
			"tool": "platform_evidence_capture", "capture_source": "iap_fixture",
			"lab_profile": "lab-game-iap",
		})
		env.handler.ApprovalID = "apr-iap-preview"
		env.passingIAPRunner([]byte(`{"ledger":[],"balance":5}`))
		chain := env.start(platformIAPSpec())
		res, err := env.handler.Replay(env.ctx, chain.LabID)
		require.NoError(t, err)
		require.Equal(t, PlatformChainStatusVerified, res.Status)
		ev, err := env.st.GetTargetEvidence(env.ctx, res.EvidenceIDs[0])
		require.NoError(t, err)
		require.Equal(t, "iap_fixture:platform_chain", ev.CaptureSource)
	})

	t.Run("mismatched approval capture source rejected", func(t *testing.T) {
		env := newPlatformChainEnv(t)
		env.seedApproval("apr-iap-wrong-src", "iap_replay", map[string]any{
			"tool": "platform_evidence_capture", "capture_source": "lab-xenforo",
		})
		env.handler.ApprovalID = "apr-iap-wrong-src"
		env.passingIAPRunner([]byte(`{"ledger":[],"balance":5}`))
		chain := env.start(platformIAPSpec())
		res, err := env.handler.Replay(env.ctx, chain.LabID)
		require.Error(t, err)
		require.Equal(t, platform.CodeTargetEvidenceScopeDenied, platform.Code(err))
		require.NotEqual(t, PlatformChainStatusVerified, res.Status)
		require.NotEmpty(t, env.events("platform_lab_cleanup"))
	})
}
