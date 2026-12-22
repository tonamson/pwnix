package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/campaign"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/platform"
	"pwnix/internal/policy"
	"pwnix/internal/queue"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type platformJobRunner struct {
	mu           sync.Mutex
	calls        int
	cleanupCalls int
}

func (r *platformJobRunner) RunPlatformStep(_ context.Context, req campaign.PlatformStepRequest) (campaign.PlatformStepResult, error) {
	r.mu.Lock()
	r.calls++
	r.mu.Unlock()
	if req.Step.Role == campaign.PlatformStepRoleExploit {
		return campaign.PlatformStepResult{
			Passed: true,
			Evidence: []campaign.PlatformEvidenceOutput{{
				Kind:          domain.EvidenceKindLedgerState,
				Raw:           []byte(`{"ledger":[{"delta":100}],"balance":100}`),
				ScopeRef:      "scope-1",
				ApprovalID:    "apr-capture",
				ArtifactID:    "app-1",
				CaptureSource: "iap_fixture:platform_chain",
			}},
			Proofs: []campaign.PlatformProofOutput{{
				Goal: domain.GoalCurrencyOrItemMinting, Kind: "server_ledger",
				TargetRef: "/api/ledger", BeforeJSON: `{"balance":0}`,
				AfterJSON: `{"balance":100}`, ProofSHA256: "sha256:" + strings.Repeat("c", 64),
			}},
		}, nil
	}
	return campaign.PlatformStepResult{Passed: true}, nil
}

func (r *platformJobRunner) CleanupPlatformLab(context.Context, campaign.PlatformChain) error {
	r.mu.Lock()
	r.cleanupCalls++
	r.mu.Unlock()
	return nil
}

type fakePlatformToolBackend struct {
	mu    sync.Mutex
	calls []PlatformEvidenceCaptureRequest
	id    string
	err   error
}

func (f *fakePlatformToolBackend) CapturePlatformEvidence(_ context.Context, req PlatformEvidenceCaptureRequest) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, req)
	if f.err != nil {
		return "", f.err
	}
	if f.id == "" {
		return "ev_backend_1", nil
	}
	return f.id, nil
}

type platformJobEnv struct {
	t       *testing.T
	ctx     context.Context
	now     time.Time
	st      *store.Store
	ev      *evidence.Store
	red     *vault.Redactor
	sender  *labFakeSender
	notify  *campaign.NotifyService
	runner  *platformJobRunner
	handler *campaign.PlatformChainHandler
	eng     *Engine
	engID   string
	appID   string
	scope   string
	aprID   string
	labID   string
}

func newPlatformJobEnv(t *testing.T) *platformJobEnv {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 17, 0, 0, 0, time.UTC)
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "jobs.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	red := vault.NewRedactor()
	red.AddSecret("OPERATOR_SENTINEL_SECRET")
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-1", Name: "Platform job engagement", Client: "owner", AuthorizedBy: "owner",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateCampaignState(ctx, domain.CampaignState{
		EngagementID: "eng-1", State: domain.CampaignDraft,
		ConvergenceJSON: "{}", WaiverJSON: "{}", UpdatedAt: now,
	}))
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "scope-1", EngagementID: "eng-1", Type: domain.ScopeIP,
		Value: "127.0.0.1", Note: "job scope", CreatedAt: now,
	}))
	sha := sha256.Sum256([]byte("platform-job-artifact"))
	hexSHA := hex.EncodeToString(sha[:])
	require.NoError(t, st.CreateArtifact(ctx, domain.Artifact{
		ID: "artifact-1", Path: "/tmp/platform-job-artifact", MediaType: "application/octet-stream",
		Size: 16, SHA256: hexSHA, Provenance: "test", Trust: "untrusted", CreatedAt: now,
	}))
	require.NoError(t, st.CreateValidatedAppArtifact(ctx, domain.AppArtifact{
		ID: "app-1", EngagementID: "eng-1", ArtifactID: "artifact-1", Kind: "apk",
		TargetKind: domain.AppTargetGameIAP, Filename: "fixture.apk", SHA256: hexSHA,
		SizeBytes: 16, Version: "1", Trust: "untrusted", Status: domain.AppArtifactValidated,
		MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}))
	sealer, err := secrets.New(bytes.Repeat([]byte{0x43}, 32))
	require.NoError(t, err)
	ev := &evidence.Store{
		Records: st, Sealer: sealer, Dir: filepath.Join(t.TempDir(), "evidence"),
		MaxItemBytes: 8 << 20, MaxCampaignBytes: 64 << 20,
		OperatorSecrets: red, Base: red, Now: func() time.Time { return now },
	}
	ev.Binder = &evidence.ScopeCaptureBinder{Store: st, Now: func() time.Time { return now }}
	proposal, err := json.Marshal(map[string]any{
		"tool": "platform_evidence_capture", "approval_class": "iap_replay",
		"artifact_id": "app-1", "scope_ref": "scope-1",
	})
	require.NoError(t, err)
	require.NoError(t, st.CreateApproval(ctx, domain.Approval{
		ID: "apr-capture", EngagementID: "eng-1", ApprovalKind: domain.ApprovalKindToolInvocation,
		Risk: "high", Description: "platform capture approval", ProposedActionJSON: string(proposal),
		Status: domain.ApprovalApproved, RequestedAt: now, ExpiresAt: now.Add(time.Hour), DecidedAt: now,
	}))
	require.NoError(t, st.UpsertCapability(ctx, domain.Capability{
		Name: string(platform.CapIAPFixture), Status: domain.CapabilityAvailable,
		DetailJSON: "{}", ProbeHash: "sha256:" + strings.Repeat("a", 64),
		VerifiedAt: now, UpdatedAt: now,
	}))

	sender := &labFakeSender{}
	notifySvc := &campaign.NotifyService{Store: st, Redactor: red, Sender: sender, Now: func() time.Time { return now }}
	runner := &platformJobRunner{}
	q := queue.NewSQLite(st.DB(), queue.WithClock(func() time.Time { return now }))
	eng := New(Config{
		Store: st, Queue: q, Now: func() time.Time { return now }, WorkerID: "test-worker",
		Redactor: red, EvidenceStore: ev, CampaignNotifier: notifySvc,
		PlatformRunner: runner, PlatformCleaner: runner,
	})
	seq := 0
	handler := &campaign.PlatformChainHandler{
		Store: st, Evidence: ev, Notifier: notifySvc, Redactor: red, Runner: runner, Cleaner: runner,
		Now: func() time.Time { return now },
		NewID: func() string {
			seq++
			return "plat-lab-" + string(rune('0'+seq))
		},
		EngagementID: "eng-1", ScopeRef: "scope-1", ApprovalID: "apr-capture", ArtifactID: "app-1",
	}
	return &platformJobEnv{
		t: t, ctx: ctx, now: now, st: st, ev: ev, red: red, sender: sender, notify: notifySvc,
		runner: runner, handler: handler, eng: eng, engID: "eng-1", appID: "app-1",
		scope: "scope-1", aprID: "apr-capture",
	}
}

func platformJobSpec() campaign.PlatformLabSpec {
	return campaign.PlatformLabSpec{
		Kind: campaign.PlatformLabKindIAP, AppArtifactID: "app-1", Profile: "lab-game-iap",
		Steps: []campaign.LabStep{
			{Role: campaign.PlatformStepRoleExploit, Tool: "iap_server_replay", Action: "receipt_replay", EvidenceKind: "ledger_state"},
			{Role: campaign.PlatformStepRoleVerifier, Tool: "platform_impact_proof", Action: "verify_proof"},
		},
		RequiredGoals: []string{string(domain.GoalCurrencyOrItemMinting)},
	}
}

func (env *platformJobEnv) startChain() campaign.PlatformChain {
	env.t.Helper()
	chain, err := env.handler.Start(env.ctx, platformJobSpec())
	require.NoError(env.t, err)
	env.labID = chain.LabID
	return chain
}

func (env *platformJobEnv) seedToolApproval(t *testing.T, id, tool, class, scopeRef, artifactID string) {
	t.Helper()
	proposal := map[string]any{
		"tool": tool, "approval_class": class, "scope_ref": scopeRef,
	}
	if artifactID != "" {
		proposal["artifact_id"] = artifactID
	}
	raw, err := json.Marshal(proposal)
	require.NoError(t, err)
	require.NoError(t, env.st.CreateApproval(env.ctx, domain.Approval{
		ID: id, EngagementID: env.engID, ApprovalKind: domain.ApprovalKindToolInvocation,
		Risk: "high", Description: "tool approval", ProposedActionJSON: string(raw),
		Status: domain.ApprovalApproved, RequestedAt: env.now,
		ExpiresAt: env.now.Add(time.Hour), DecidedAt: env.now,
	}))
}

func TestPlatformLabReplayPayloadStrictAndDispatch(t *testing.T) {
	env := newPlatformJobEnv(t)
	chain := env.startChain()
	lab, err := env.st.GetCampaignLab(env.ctx, chain.LabID)
	require.NoError(t, err)
	specJSON, err := campaign.MarshalPlatformLabSpec(platformJobSpec())
	require.NoError(t, err)

	payload := LabReplayPayload{
		EngagementID: env.engID, LabID: lab.ID, Action: "replay",
		LabKind: campaign.PlatformLabKindIAP, PlatformSpecJSON: specJSON,
	}
	require.Equal(t, payload, CampaignLabReplayPayload(payload))

	// Strict payload validation rejects unknown fields and mismatches.
	rawPayload, err := json.Marshal(payload)
	require.NoError(t, err)
	strict, err := decodeLabReplayJobPayload(rawPayload)
	require.NoError(t, err)
	require.Equal(t, payload, strict)
	_, err = decodeLabReplayJobPayload([]byte(`{"engagement_id":"eng-1","lab_id":"` + lab.ID + `","action":"replay","unknown":true}`))
	require.Error(t, err)
	_, err = decodeLabReplayJobPayload([]byte(`{"engagement_id":"eng-1","lab_id":"` + lab.ID + `","action":"replay","lab_kind":"bogus"}`))
	require.Equal(t, platform.CodeLabReplayUnavailable, platform.Code(err))
	badSpec := strings.Replace(specJSON, `"kind":"iap"`, `"kind":"xenforo"`, 1)
	_, err = decodeLabReplayJobPayload([]byte(`{"engagement_id":"eng-1","lab_id":"` + lab.ID + `","action":"replay","lab_kind":"iap","platform_spec_json":` + platformMustJSONString(t, badSpec) + `}`))
	require.Equal(t, platform.CodeLabReplayUnavailable, platform.Code(err))

	// Enqueue accepts the V4 payload additively and carries lab_kind/spec.
	jobID, err := env.eng.EnqueueCampaignLab(env.ctx, payload)
	require.NoError(t, err)
	require.NotEmpty(t, jobID)
	again, err := env.eng.EnqueueCampaignLab(env.ctx, payload)
	require.NoError(t, err)
	require.Equal(t, jobID, again)
	job, err := env.eng.Queue.Claim(env.ctx, "worker-1", time.Minute)
	require.NoError(t, err)
	require.NotNil(t, job)
	require.Equal(t, JobKindCampaignLabReplay, job.Kind)
	require.Contains(t, string(job.Payload), `"lab_kind":"iap"`)
	require.Contains(t, string(job.Payload), `"platform_spec_json":`)

	// Mismatched lab kind / spec against the stored lab fails closed.
	_, err = env.eng.EnqueueCampaignLab(env.ctx, LabReplayPayload{
		EngagementID: env.engID, LabID: lab.ID, Action: "replay", LabKind: campaign.PlatformLabKindXenForo,
	})
	require.Equal(t, platform.CodeLabReplayUnavailable, platform.Code(err))
	mismatchSpec := strings.Replace(specJSON, `"profile":"lab-game-iap"`, `"profile":"lab-xenforo"`, 1)
	_, err = env.eng.EnqueueCampaignLab(env.ctx, LabReplayPayload{
		EngagementID: env.engID, LabID: lab.ID, Action: "replay", LabKind: campaign.PlatformLabKindIAP, PlatformSpecJSON: mismatchSpec,
	})
	require.Equal(t, platform.CodeLabReplayUnavailable, platform.Code(err))

	// Dispatch through the existing campaign_lab_replay job handler.
	p, err := decodeLabReplayJobPayload(job.Payload)
	require.NoError(t, err)
	require.NoError(t, env.eng.ExecuteLabReplay(env.ctx, p))
	reloaded, err := env.st.GetCampaignLab(env.ctx, lab.ID)
	require.NoError(t, err)
	chainView, err := env.handler.GetPlatformChain(env.ctx, lab.ID)
	require.NoError(t, err)
	require.Equal(t, campaign.PlatformChainStatusVerified, chainView.Status)
	require.Equal(t, domain.LabVerified, reloaded.Status)
	require.Equal(t, 2, env.runner.calls)
	require.Equal(t, 1, env.runner.cleanupCalls)
	proofs, err := env.st.ListImpactProofs(env.ctx, env.engID)
	require.NoError(t, err)
	require.Len(t, proofs, 1)
	require.Equal(t, domain.ImpactProofVerified, proofs[0].Status)

	// Trigger summary propagated via V3 notifier without raw proof.
	triggers, err := env.st.ListCampaignTriggersByEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	require.NotEmpty(t, triggers)
	var sawPassed bool
	for _, trig := range triggers {
		if strings.Contains(trig.PayloadRedactedJSON, `"event_kind":"platform_lab_replay_passed"`) {
			sawPassed = true
			require.Contains(t, trig.PayloadRedactedJSON, "evidence_id")
			require.Contains(t, trig.PayloadRedactedJSON, "proof_sha256")
			require.NotContains(t, trig.PayloadRedactedJSON, "ledger")
		}
	}
	require.True(t, sawPassed)
	for _, text := range env.sender.Texts() {
		require.NotContains(t, text, `"ledger"`)
		require.NotContains(t, text, "OPERATOR_SENTINEL_SECRET")
	}

	// Start/stop actions reuse the same platform handler dispatch.
	require.NoError(t, env.eng.ExecuteLabReplay(env.ctx, LabReplayPayload{
		EngagementID: env.engID, LabID: lab.ID, Action: "start",
		LabKind: campaign.PlatformLabKindIAP, PlatformSpecJSON: specJSON,
	}))
	require.NoError(t, env.eng.ExecuteLabReplay(env.ctx, LabReplayPayload{
		EngagementID: env.engID, LabID: lab.ID, Action: "stop",
		LabKind: campaign.PlatformLabKindIAP, PlatformSpecJSON: specJSON,
	}))
}

func platformMustJSONString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	require.NoError(t, err)
	return string(b)
}

func TestPlatformToolsRegisteredAndRoleGated(t *testing.T) {
	eng := &Engine{}
	for _, name := range []string{PlatformToolEvidenceCapture, PlatformToolImpactProof, PlatformToolLabPlan} {
		spec, ok := LookupInternalTool(name)
		require.True(t, ok, name)
		require.NotEmpty(t, spec.Description)
		require.NotEmpty(t, spec.Schema)
		require.NotNil(t, spec.Execute)
	}
	require.True(t, eng.ToolAllowed(agents.RoleExploit, PlatformToolEvidenceCapture))
	require.True(t, eng.ToolAllowed(agents.RoleVerifier, PlatformToolEvidenceCapture))
	require.False(t, eng.ToolAllowed(agents.RoleLabReplay, PlatformToolEvidenceCapture))
	require.False(t, eng.ToolAllowed(agents.RoleAnalyst, PlatformToolEvidenceCapture))
	require.False(t, eng.ToolAllowed(agents.RoleREAAnalyst, PlatformToolEvidenceCapture))

	require.True(t, eng.ToolAllowed(agents.RoleVerifier, PlatformToolImpactProof))
	require.False(t, eng.ToolAllowed(agents.RoleExploit, PlatformToolImpactProof))
	require.False(t, eng.ToolAllowed(agents.RoleLabReplay, PlatformToolImpactProof))
	require.False(t, eng.ToolAllowed(agents.RoleREAAnalyst, PlatformToolImpactProof))

	require.True(t, eng.ToolAllowed(agents.RoleLabReplay, PlatformToolLabPlan))
	require.False(t, eng.ToolAllowed(agents.RoleExploit, PlatformToolLabPlan))
	require.False(t, eng.ToolAllowed(agents.RoleVerifier, PlatformToolLabPlan))
	require.False(t, eng.ToolAllowed(agents.RoleREAAnalyst, PlatformToolLabPlan))

	// Role tool specs include registered platform tools.
	exploitSpecs := map[string]bool{}
	for _, spec := range toolSpecsForRole(agents.RoleExploit) {
		exploitSpecs[spec.Name] = true
	}
	require.True(t, exploitSpecs[PlatformToolEvidenceCapture])
	require.False(t, exploitSpecs[PlatformToolImpactProof])
	require.False(t, exploitSpecs[PlatformToolLabPlan])

	// Policy metadata requires explicit approval with the right V4 class.
	capSpec, _ := LookupInternalTool(PlatformToolEvidenceCapture)
	meta, err := internalToolPolicyMeta(capSpec, json.RawMessage(`{"capture_source":"iap_fixture","kind":"ledger_state","scope_ref":"scope-1","artifact_id":"app-1"}`))
	require.NoError(t, err)
	require.True(t, meta.RequiresApproval)
	require.Equal(t, "iap_replay", meta.ApprovalClass)
	require.Equal(t, policy.ClassInternal, meta.Class)
	require.Equal(t, "lab_isolated", meta.NetworkMode)
	meta, err = internalToolPolicyMeta(capSpec, json.RawMessage(`{"capture_source":"mitm_capture","kind":"session_token","scope_ref":"scope-1","artifact_id":"app-1"}`))
	require.NoError(t, err)
	require.Equal(t, "mitm_capture", meta.ApprovalClass)

	planSpec, _ := LookupInternalTool(PlatformToolLabPlan)
	meta, err = internalToolPolicyMeta(planSpec, json.RawMessage(`{"lab_kind":"desktop","scope_ref":"scope-1"}`))
	require.NoError(t, err)
	require.True(t, meta.RequiresApproval)
	require.Equal(t, "desktop_dynamic", meta.ApprovalClass)

	proofSpec, _ := LookupInternalTool(PlatformToolImpactProof)
	meta, err = internalToolPolicyMeta(proofSpec, json.RawMessage(`{"impact_proof_id":"prf-1","scope_ref":"scope-1","lab_kind":"iap"}`))
	require.NoError(t, err)
	require.True(t, meta.RequiresApproval)
	require.Equal(t, "iap_replay", meta.ApprovalClass)

	// Engine-generated approval previews carry the bound class/scope/artifact
	// so operator-approved platform tools pass the execution gate.
	capCanonical, err := capSpec.Validate(json.RawMessage(`{"capture_source":"iap_fixture","kind":"ledger_state","scope_ref":"scope-1","artifact_id":"app-1"}`))
	require.NoError(t, err)
	preview, err := internalToolProposedActionJSON(context.Background(), capSpec, PlatformToolEvidenceCapture, capCanonical, meta)
	require.NoError(t, err)
	var previewObj map[string]any
	require.NoError(t, json.Unmarshal(preview, &previewObj))
	require.Equal(t, "iap_replay", previewObj["approval_class"])
	require.Equal(t, "scope-1", previewObj["scope_ref"])
	require.Equal(t, "app-1", previewObj["artifact_id"])
	require.Equal(t, PlatformToolEvidenceCapture, previewObj["tool"])

	// Schemas/validators deny live/unknown fields and injectable roles.
	validate := func(name, raw string) error {
		spec, ok := LookupInternalTool(name)
		require.True(t, ok)
		_, err := spec.Validate(json.RawMessage(raw))
		return err
	}
	require.Error(t, validate(PlatformToolEvidenceCapture, `{"capture_source":"iap_fixture","kind":"ledger_state","scope_ref":"scope-1","artifact_id":"app-1","target":"live.example"}`))
	require.Error(t, validate(PlatformToolEvidenceCapture, `{"capture_source":"live_target","kind":"ledger_state","scope_ref":"scope-1","artifact_id":"app-1"}`))
	require.Error(t, validate(PlatformToolEvidenceCapture, `{"capture_source":"mitm_capture","kind":"screenshot","scope_ref":"scope-1","artifact_id":"app-1"}`))
	require.Error(t, validate(PlatformToolImpactProof, `{"impact_proof_id":"prf-1","scope_ref":"scope-1","url":"https://live.example"}`))
	require.Error(t, validate(PlatformToolLabPlan, `{"lab_kind":"iap","scope_ref":"scope-1","steps":[{"role":"lab_replay"}]}`))
	require.Error(t, validate(PlatformToolLabPlan, `{"lab_kind":"iap","scope_ref":"scope-1","host":"live.example"}`))
}

func TestPlatformToolApprovalAndScopeGates(t *testing.T) {
	env := newPlatformJobEnv(t)
	spec, ok := LookupInternalTool(PlatformToolEvidenceCapture)
	require.True(t, ok)
	validArgs := `{"capture_source":"iap_fixture","kind":"ledger_state","scope_ref":"scope-1","artifact_id":"app-1"}`

	// Missing approval is denied.
	_, err := env.eng.executeRegisteredInternalTool(env.ctx, spec, InternalToolRequest{
		EngagementID: env.engID, Role: agents.RoleExploit, ToolName: PlatformToolEvidenceCapture,
		CanonicalArgs: validArgs,
	})
	require.Equal(t, platform.CodeApprovalRequired, platform.Code(err))

	// Wrong role is denied even with a valid approval.
	_, err = env.eng.executeRegisteredInternalTool(env.ctx, spec, InternalToolRequest{
		EngagementID: env.engID, Role: agents.RoleLabReplay, ToolName: PlatformToolEvidenceCapture,
		CanonicalArgs: validArgs, ApprovalID: env.aprID,
	})
	require.Equal(t, platform.CodeScopeDenied, platform.Code(err))

	// Out-of-scope scope_ref is denied.
	_, err = env.eng.executeRegisteredInternalTool(env.ctx, spec, InternalToolRequest{
		EngagementID: env.engID, Role: agents.RoleExploit, ToolName: PlatformToolEvidenceCapture,
		CanonicalArgs: strings.Replace(validArgs, `"scope-1"`, `"scope-other"`, 1), ApprovalID: env.aprID,
	})
	require.Equal(t, platform.CodeScopeDenied, platform.Code(err))

	// Pending or foreign approvals fail closed.
	require.NoError(t, env.st.CreateApproval(env.ctx, domain.Approval{
		ID: "apr-pending", EngagementID: env.engID, ApprovalKind: domain.ApprovalKindToolInvocation,
		Risk: "high", ProposedActionJSON: `{"tool":"platform_evidence_capture","approval_class":"iap_replay","scope_ref":"scope-1","artifact_id":"app-1"}`,
		Status: domain.ApprovalPending, RequestedAt: env.now, ExpiresAt: env.now.Add(time.Hour),
	}))
	_, err = env.eng.executeRegisteredInternalTool(env.ctx, spec, InternalToolRequest{
		EngagementID: env.engID, Role: agents.RoleExploit, ToolName: PlatformToolEvidenceCapture,
		CanonicalArgs: validArgs, ApprovalID: "apr-pending",
	})
	require.Equal(t, platform.CodeApprovalRequired, platform.Code(err))

	// Valid approval + scope passes gates, then fails closed without backend.
	_, err = env.eng.executeRegisteredInternalTool(env.ctx, spec, InternalToolRequest{
		EngagementID: env.engID, Role: agents.RoleExploit, ToolName: PlatformToolEvidenceCapture,
		CanonicalArgs: validArgs, ApprovalID: env.aprID,
	})
	require.Equal(t, platform.CodeLabReplayUnavailable, platform.Code(err))

	// Backend result is returned masked (no raw evidence), and receives the
	// approval-bound request.
	backend := &fakePlatformToolBackend{id: "ev_backend_1"}
	env.eng.PlatformToolBackend = backend
	res, err := env.eng.executeRegisteredInternalTool(env.ctx, spec, InternalToolRequest{
		EngagementID: env.engID, Role: agents.RoleExploit, ToolName: PlatformToolEvidenceCapture,
		CanonicalArgs: validArgs, ApprovalID: env.aprID,
	})
	require.NoError(t, err)
	require.Len(t, backend.calls, 1)
	require.Equal(t, env.aprID, backend.calls[0].ApprovalID)
	require.Contains(t, res.Output, `"evidence_id":"ev_backend_1"`)
	require.Contains(t, res.Output, `"masked":true`)
	require.NotContains(t, res.Output, "RAW")

	// platform_impact_proof is verifier-only, approval/scope gated, and
	// records a verified proof row from verified target evidence.
	proofSpec, _ := LookupInternalTool(PlatformToolImpactProof)
	proofArgs := `{"impact_proof_id":"prf-tool-1","goal":"currency_or_item_minting","scope_ref":"scope-1","lab_kind":"iap"}`
	_, err = env.eng.executeRegisteredInternalTool(env.ctx, proofSpec, InternalToolRequest{
		EngagementID: env.engID, Role: agents.RoleExploit, ToolName: PlatformToolImpactProof,
		CanonicalArgs: proofArgs,
	})
	require.Equal(t, platform.CodeScopeDenied, platform.Code(err))
	env.seedToolApproval(t, "apr-proof", PlatformToolImpactProof, "iap_replay", "scope-1", "")
	_, err = env.eng.executeRegisteredInternalTool(env.ctx, proofSpec, InternalToolRequest{
		EngagementID: env.engID, Role: agents.RoleVerifier, ToolName: PlatformToolImpactProof,
		CanonicalArgs: proofArgs,
	})
	require.Equal(t, platform.CodeApprovalRequired, platform.Code(err))

	ev, err := env.st.CreateTargetEvidence(env.ctx, domain.TargetEvidence{
		EngagementID: env.engID, SecretClass: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindLedgerState, Encoding: "raw",
		PlaintextSHA256:  "sha256:" + strings.Repeat("a", 64),
		CiphertextSHA256: "sha256:" + strings.Repeat("b", 64),
		SizeBytes:        10, StorageRef: "blobs/ev.bin", KeyVersion: "kv-1",
		CaptureSource: "iap_fixture:ledger_after", CreatedAt: env.now, UpdatedAt: env.now,
	})
	require.NoError(t, err)
	require.NoError(t, env.st.UpdateEvidenceCustody(env.ctx, ev.ID, domain.CustodyVerified))
	require.NoError(t, env.st.CreateImpactProof(env.ctx, domain.ImpactProof{
		ID: "prf-tool-1", EngagementID: env.engID, Goal: domain.GoalCurrencyOrItemMinting,
		Kind: "server_ledger", TargetRef: "/api/ledger", BeforeJSON: `{"balance":0}`,
		AfterJSON: `{"balance":100}`, ProofSHA256: "sha256:" + strings.Repeat("c", 64),
		EvidenceIDs: []string{ev.ID}, ExploitActor: "exploit", Status: domain.ImpactProofDraft,
		CreatedAt: env.now, UpdatedAt: env.now,
	}))
	res, err = env.eng.executeRegisteredInternalTool(env.ctx, proofSpec, InternalToolRequest{
		EngagementID: env.engID, Role: agents.RoleVerifier, ToolName: PlatformToolImpactProof,
		CanonicalArgs: proofArgs, ApprovalID: "apr-proof",
	})
	require.NoError(t, err)
	require.Contains(t, res.Output, `"status":"verified"`)
	require.Contains(t, res.Output, `"verified_by":"verifier"`)
	require.NotContains(t, res.Output, `"before_json"`)
	proof, err := env.st.GetImpactProof(env.ctx, "prf-tool-1")
	require.NoError(t, err)
	require.Equal(t, domain.ImpactProofVerified, proof.Status)
	require.Equal(t, "verifier", proof.VerifiedBy)

	// Missing/invalid proof evidence fails without recording verification.
	require.NoError(t, env.st.CreateImpactProof(env.ctx, domain.ImpactProof{
		ID: "prf-tool-bad", EngagementID: env.engID, Goal: domain.GoalCurrencyOrItemMinting,
		Kind: "server_ledger", TargetRef: "/api/ledger", BeforeJSON: `{"balance":0}`,
		AfterJSON: `{"balance":100}`, ProofSHA256: "sha256:" + strings.Repeat("d", 64),
		EvidenceIDs: []string{"ev-missing"}, ExploitActor: "exploit", Status: domain.ImpactProofDraft,
		CreatedAt: env.now, UpdatedAt: env.now,
	}))
	_, err = env.eng.executeRegisteredInternalTool(env.ctx, proofSpec, InternalToolRequest{
		EngagementID: env.engID, Role: agents.RoleVerifier, ToolName: PlatformToolImpactProof,
		CanonicalArgs: `{"impact_proof_id":"prf-tool-bad","goal":"currency_or_item_minting","scope_ref":"scope-1","lab_kind":"iap"}`,
		ApprovalID:    "apr-proof",
	})
	require.Equal(t, platform.CodeEvidenceProofRequired, platform.Code(err))

	// platform_lab_plan is lab_replay-only, proposal-only, scope + approval gated.
	planSpec, _ := LookupInternalTool(PlatformToolLabPlan)
	planArgs := `{"lab_kind":"iap","profile":"lab-game-iap","scope_ref":"scope-1","steps":[{"role":"exploit","tool":"iap_server_replay"},{"role":"verifier","tool":"platform_impact_proof"}],"required_goals":["currency_or_item_minting"]}`
	_, err = env.eng.executeRegisteredInternalTool(env.ctx, planSpec, InternalToolRequest{
		EngagementID: env.engID, Role: agents.RoleExploit, ToolName: PlatformToolLabPlan,
		CanonicalArgs: planArgs,
	})
	require.Equal(t, platform.CodeScopeDenied, platform.Code(err))
	env.seedToolApproval(t, "apr-plan", PlatformToolLabPlan, "iap_replay", "scope-1", "")
	_, err = env.eng.executeRegisteredInternalTool(env.ctx, planSpec, InternalToolRequest{
		EngagementID: env.engID, Role: agents.RoleLabReplay, ToolName: PlatformToolLabPlan,
		CanonicalArgs: planArgs,
	})
	require.Equal(t, platform.CodeApprovalRequired, platform.Code(err))
	_, err = env.eng.executeRegisteredInternalTool(env.ctx, planSpec, InternalToolRequest{
		EngagementID: env.engID, Role: agents.RoleLabReplay, ToolName: PlatformToolLabPlan,
		CanonicalArgs: strings.Replace(planArgs, `"scope-1"`, `"scope-other"`, 1), ApprovalID: "apr-plan",
	})
	require.Equal(t, platform.CodeScopeDenied, platform.Code(err))
	beforeLabs, err := env.st.ListCampaignLabsByEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	res, err = env.eng.executeRegisteredInternalTool(env.ctx, planSpec, InternalToolRequest{
		EngagementID: env.engID, Role: agents.RoleLabReplay, ToolName: PlatformToolLabPlan,
		CanonicalArgs: planArgs, ApprovalID: "apr-plan",
	})
	require.NoError(t, err)
	require.Contains(t, res.Output, `"proposal_only":true`)
	require.Contains(t, res.Output, `"executed":false`)
	require.Contains(t, res.Output, `"step_count":2`)
	afterLabs, err := env.st.ListCampaignLabsByEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	require.Len(t, afterLabs, len(beforeLabs), "platform_lab_plan must not create or execute a lab")
}

func TestPlatformToolRejectsForeignEngagementAndSecrets(t *testing.T) {
	env := newPlatformJobEnv(t)
	// Foreign approval belongs to another engagement.
	require.NoError(t, env.st.CreateEngagement(env.ctx, domain.Engagement{
		ID: "eng-2", Name: "Other", Status: domain.EngagementActive,
		ValidFrom: env.now.Add(-time.Hour), ValidTo: env.now.Add(time.Hour),
		CreatedAt: env.now, UpdatedAt: env.now,
	}))
	require.NoError(t, env.st.CreateApproval(env.ctx, domain.Approval{
		ID: "apr-foreign", EngagementID: "eng-2", ApprovalKind: domain.ApprovalKindToolInvocation,
		Risk: "high", ProposedActionJSON: `{"tool":"platform_evidence_capture","approval_class":"iap_replay","scope_ref":"scope-1","artifact_id":"app-1"}`,
		Status: domain.ApprovalApproved, RequestedAt: env.now, ExpiresAt: env.now.Add(time.Hour), DecidedAt: env.now,
	}))
	spec, _ := LookupInternalTool(PlatformToolEvidenceCapture)
	_, err := env.eng.executeRegisteredInternalTool(env.ctx, spec, InternalToolRequest{
		EngagementID: env.engID, Role: agents.RoleExploit, ToolName: PlatformToolEvidenceCapture,
		CanonicalArgs: `{"capture_source":"iap_fixture","kind":"ledger_state","scope_ref":"scope-1","artifact_id":"app-1"}`,
		ApprovalID:    "apr-foreign",
	})
	require.Equal(t, platform.CodeApprovalRequired, platform.Code(err))

	// Backend errors are propagated without secret leakage.
	env.eng.PlatformToolBackend = &fakePlatformToolBackend{err: errors.New("backend failure OPERATOR_SENTINEL_SECRET")}
	_, err = env.eng.executeRegisteredInternalTool(env.ctx, spec, InternalToolRequest{
		EngagementID: env.engID, Role: agents.RoleExploit, ToolName: PlatformToolEvidenceCapture,
		CanonicalArgs: `{"capture_source":"iap_fixture","kind":"ledger_state","scope_ref":"scope-1","artifact_id":"app-1"}`,
		ApprovalID:    env.aprID,
	})
	require.Error(t, err)
	require.NotContains(t, err.Error(), "OPERATOR_SENTINEL_SECRET")
}

func TestPlatformCaptureApprovalPreviewMatchesProductionBinder(t *testing.T) {
	env := newPlatformJobEnv(t)
	spec, ok := LookupInternalTool(PlatformToolEvidenceCapture)
	require.True(t, ok)
	createFromPreview := func(id, canonical string) string {
		t.Helper()
		validated, err := spec.Validate(json.RawMessage(canonical))
		require.NoError(t, err)
		meta, err := internalToolPolicyMeta(spec, validated)
		require.NoError(t, err)
		preview, err := internalToolProposedActionJSON(context.Background(), spec, PlatformToolEvidenceCapture, validated, meta)
		require.NoError(t, err)
		hashSum := sha256.Sum256([]byte("preview-approval:" + id))
		var proposal map[string]any
		require.NoError(t, json.Unmarshal(preview, &proposal))
		require.Equal(t, meta.ApprovalClass, proposal["approval_class"])
		require.NoError(t, env.st.CreateApproval(env.ctx, domain.Approval{
			ID: id, EngagementID: env.engID, ApprovalKind: domain.ApprovalKindToolInvocation,
			Risk: "high", Description: "preview-bound capture",
			ProposedActionJSON: string(preview),
			InvocationHash:     "sha256:" + hex.EncodeToString(hashSum[:]),
			Status:             domain.ApprovalApproved,
			RequestedAt:        env.now, ExpiresAt: env.now.Add(time.Hour), DecidedAt: env.now,
		}))
		return id
	}
	binder := evidence.NewScopeCaptureBinder(env.st)
	binder.Now = func() time.Time { return env.now }

	// IAP tool preview uses the iap_fixture family and must authorize the
	// deterministic chain capture source iap_fixture:platform_chain.
	iapApproval := createFromPreview("apr-preview-iap",
		`{"capture_source":"iap_fixture","kind":"ledger_state","scope_ref":"scope-1","artifact_id":"app-1"}`)
	require.NoError(t, binder.ValidateCaptureBinding(env.ctx, evidence.Capture{
		EngagementID: env.engID, ArtifactID: env.appID, ScopeRef: env.scope,
		CaptureSource: "iap_fixture:platform_chain", ApprovalID: iapApproval,
		Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindLedgerState,
		Raw: []byte(`{"ledger":[]}`),
	}))

	// Platform evidence capture preview binds lab_kind to the dynamic approval
	// class accepted by the production binder for the default source.
	desktopApproval := createFromPreview("apr-preview-desktop",
		`{"capture_source":"platform_evidence_capture","kind":"other","scope_ref":"scope-1","artifact_id":"app-1","lab_kind":"desktop"}`)
	require.NoError(t, binder.ValidateCaptureBinding(env.ctx, evidence.Capture{
		EngagementID: env.engID, ArtifactID: env.appID, ScopeRef: env.scope,
		CaptureSource: "platform_evidence_capture", ApprovalID: desktopApproval,
		Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindOther,
		Raw: []byte(`{"marker":true}`),
	}))

	// A mobile_dynamic platform_evidence_capture preview also validates.
	reaApproval := createFromPreview("apr-preview-mobile",
		`{"capture_source":"platform_evidence_capture","kind":"other","scope_ref":"scope-1","artifact_id":"app-1","lab_kind":"mobile"}`)
	err := binder.ValidateCaptureBinding(env.ctx, evidence.Capture{
		EngagementID: env.engID, ArtifactID: env.appID, ScopeRef: env.scope,
		CaptureSource: "platform_evidence_capture", ApprovalID: reaApproval,
		Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindOther,
		Raw: []byte(`{"marker":true}`),
	})
	require.NoError(t, err)
}

func TestPlatformEvidenceCaptureToolDesktopClassBinding(t *testing.T) {
	env := newPlatformJobEnv(t)
	env.seedToolApproval(t, "apr-desktop-tool", PlatformToolEvidenceCapture, "desktop_dynamic", "scope-1", "app-1")
	backend := &fakePlatformToolBackend{id: "ev_desktop_1"}
	env.eng.PlatformToolBackend = backend
	spec, ok := LookupInternalTool(PlatformToolEvidenceCapture)
	require.True(t, ok)
	args := `{"capture_source":"platform_evidence_capture","kind":"other","scope_ref":"scope-1","artifact_id":"app-1","lab_kind":"desktop"}`
	res, err := env.eng.executeRegisteredInternalTool(env.ctx, spec, InternalToolRequest{
		EngagementID: env.engID, Role: agents.RoleExploit, ToolName: PlatformToolEvidenceCapture,
		CanonicalArgs: args, ApprovalID: "apr-desktop-tool",
	})
	require.NoError(t, err)
	require.Contains(t, res.Output, "ev_desktop_1")
	require.Len(t, backend.calls, 1)
	require.Equal(t, "desktop", backend.calls[0].LabKind)
	require.Equal(t, "platform_evidence_capture", backend.calls[0].CaptureSource)

	// The same desktop approval cannot authorize a mobile class binding.
	mobileArgs := strings.Replace(args, `"lab_kind":"desktop"`, `"lab_kind":"mobile"`, 1)
	_, err = env.eng.executeRegisteredInternalTool(env.ctx, spec, InternalToolRequest{
		EngagementID: env.engID, Role: agents.RoleExploit, ToolName: PlatformToolEvidenceCapture,
		CanonicalArgs: mobileArgs, ApprovalID: "apr-desktop-tool",
	})
	require.Equal(t, platform.CodeApprovalRequired, platform.Code(err))
}
