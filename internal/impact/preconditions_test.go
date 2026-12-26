package impact_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/assignedtarget"
	"pwnix/internal/attack"
	"pwnix/internal/domain"
	"pwnix/internal/impact"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

type impactEnv struct {
	t         *testing.T
	ctx       context.Context
	st        *store.Store
	approvals *approval.Service
	caps      *policy.CapTracker
	recorder  *attack.Recorder
	targets   *assignedtarget.Resolver
	svc       *impact.Service
	session   *fakeSession
	engID     string
	runID     string
	now       time.Time
	target    string
}

type impactOpts struct {
	targetKind domain.AssignedTargetKind
	rules      string
	collection bool
	skipTarget bool
}

const goodImpactRules = `[{"id":"impact-step","action_class":"impact","decision":"step_up"},{"id":"impact-dest","action_class":"impact_destructive","decision":"step_up"}]`

func newImpactEnv(t *testing.T, opts impactOpts) *impactEnv {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "impact.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "impact-target-banner")
	}))
	t.Cleanup(srv.Close)
	u := strings.TrimPrefix(srv.URL, "http://")
	host, portStr, err := net.SplitHostPort(u)
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)

	engID, runID := "eng-impact", "run-impact"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "M9 impact", Client: "lab", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: runID, EngagementID: engID, Goal: "impact", Origin: domain.OriginAPI,
		Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: now,
	}))
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "scope-1", EngagementID: engID, Type: domain.ScopeIP, Value: host,
		Ports: strconv.Itoa(port), CreatedAt: now,
	}))
	probe := domain.AssignedTargetEndpoint{
		Ref: "ep-1", Host: host, Port: port, Protocol: "http",
		FingerprintKind: domain.FingerprintHTTPBannerSHA256, ExpectedFingerprint: strings.Repeat("0", 64),
	}
	observed, err := (&assignedtarget.Resolver{}).ObserveFingerprint(ctx, probe)
	require.NoError(t, err)
	probe.ExpectedFingerprint = observed.SHA256
	kind := opts.targetKind
	if kind == "" {
		kind = domain.AssignedTargetSandbox
	}
	raw, err := json.Marshal([]domain.AssignedTarget{{
		ID: "tgt-1", Kind: kind, AuthorizationRef: "auth-1",
		Endpoints: []domain.AssignedTargetEndpoint{probe},
	}})
	require.NoError(t, err)
	rules := opts.rules
	if rules == "" {
		rules = goodImpactRules
	}
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: engID, ApprovalMode: domain.ApprovalModeRiskBased,
		AssignedTargetsJSON: string(raw), CampaignRulesJSON: rules, UpdatedAt: now,
	}))
	if opts.collection {
		runIDCopy := runID
		_, err := st.AppendEvent(ctx, domain.Event{
			RunID: &runIDCopy, Ts: now, Kind: "collection_completed",
			ActorType: domain.EventActorTool, ActorID: "session_collect", PayloadJSON: `{}`,
		})
		require.NoError(t, err)
	}
	approvals := &approval.Service{Store: st, Now: func() time.Time { return now }}
	caps := &policy.CapTracker{Store: st, Now: func() time.Time { return now }}
	recorder := attack.NewRecorder(st, func() time.Time { return now })
	targets := &assignedtarget.Resolver{Store: st, Now: func() time.Time { return now }}
	sess := newFakeSession(map[string][]byte{"/tmp/rt-impact/canary.bin": []byte("original-canary-content")})
	svc := &impact.Service{
		Store: st, Sessions: sess, Targets: targets, Approvals: approvals,
		Attack: recorder, Caps: caps, Now: func() time.Time { return now },
	}
	return &impactEnv{
		t: t, ctx: ctx, st: st, approvals: approvals, caps: caps, recorder: recorder,
		targets: targets, svc: svc, session: sess, engID: engID, runID: runID, now: now, target: "tgt-1",
	}
}

func baseImpactRequest(env *impactEnv) impact.Request {
	return impact.Request{
		EngagementID: env.engID, RunID: env.runID, NodeID: "node-1",
		TargetID: "tgt-1", EndpointRef: "ep-1", SessionID: "sess-1",
		Action: "canary_create", TargetPath: "/tmp/rt-impact/canary.bin",
	}
}

func approveImpactNonDestructive(t *testing.T, env *impactEnv, req *impact.Request) {
	t.Helper()
	_, err := env.svc.Execute(env.ctx, *req)
	var step *impact.StepUpRequiredError
	require.ErrorAs(t, err, &step)
	require.NotEmpty(t, step.ApprovalID)
	_, err = env.approvals.Decide(env.ctx, step.ApprovalID, domain.ApprovalApproved, "approved")
	require.NoError(t, err)
	req.ApprovalID = step.ApprovalID
	req.ApprovalHash = step.ApprovalHash
}

func approveImpactDestructive(t *testing.T, env *impactEnv, req *impact.Request) {
	t.Helper()
	_, err := env.svc.Execute(env.ctx, *req)
	var step *impact.StepUpRequiredError
	require.ErrorAs(t, err, &step)
	require.NotEmpty(t, step.ApprovalID)
	require.NotEmpty(t, step.ConfirmationApprovalID)
	_, err = env.approvals.Decide(env.ctx, step.ConfirmationApprovalID, domain.ApprovalApproved, "owner confirmed")
	require.NoError(t, err)
	_, err = env.approvals.Decide(env.ctx, step.ApprovalID, domain.ApprovalApproved, "approved")
	require.NoError(t, err)
	req.ApprovalID = step.ApprovalID
	req.ApprovalHash = step.ApprovalHash
	req.ConfirmationApprovalID = step.ConfirmationApprovalID
	req.ConfirmationHash = step.ConfirmationHash
}

func TestImpactPreconditions(t *testing.T) {
	require.True(t, impact.Preconditions{
		CollectionComplete: true, ArtifactsVerified: true, DecryptionVerified: true,
		NoPendingApprovals: true, TargetFindingsVerified: true, NoPendingReplays: true,
	}.AllTrue())
	require.False(t, impact.Preconditions{DecryptionVerified: true}.AllTrue())

	env := newImpactEnv(t, impactOpts{})
	req := baseImpactRequest(env)
	pre, err := impact.CheckPreconditions(env.ctx, env.st, req)
	require.NoError(t, err)
	require.False(t, pre.CollectionComplete)
	require.True(t, pre.DecryptionVerified)

	// Missing collection_completed blocks before any session execution.
	_, err = env.svc.Execute(env.ctx, req)
	require.ErrorIs(t, err, impact.ErrImpactPreconditions)
	require.Equal(t, 0, env.session.callCount())
	events, err := env.st.ListEvents(env.ctx, &env.runID, 0, 100)
	require.NoError(t, err)
	found := false
	for _, ev := range events {
		if ev.Kind == "impact_preconditions_checked" {
			found = true
			var payload map[string]any
			require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
			require.Equal(t, false, payload["collection_complete"])
		}
	}
	require.True(t, found)

	// With collection complete, pending approval still blocks preconditions.
	env2 := newImpactEnv(t, impactOpts{collection: true})
	req2 := baseImpactRequest(env2)
	_, err = env2.approvals.Request(env2.ctx, approval.RequestInput{
		EngagementID: env2.engID, ApprovalKind: domain.ApprovalKindToolInvocation,
		RunID: env2.runID, Description: "pending", Risk: "high",
		ProposedActionJSON: "{}", InvocationHash: "h",
	})
	require.NoError(t, err)
	pre2, err := impact.CheckPreconditions(env2.ctx, env2.st, req2)
	require.NoError(t, err)
	require.True(t, pre2.CollectionComplete)
	require.False(t, pre2.NoPendingApprovals)

	// Unverified finding fails TargetFindingsVerified.
	finding := domain.Finding{
		ID: "find-1", EngagementID: env2.engID, RunID: env2.runID,
		Title: "unverified finding", Severity: domain.SeverityMedium,
		Status: domain.FindingStatusCandidate, VulnClass: "web",
	}
	require.NoError(t, env2.st.CreateFinding(env2.ctx, finding))
	pre3, err := impact.CheckPreconditions(env2.ctx, env2.st, req2)
	require.NoError(t, err)
	require.False(t, pre3.TargetFindingsVerified)

	// Corrupt artifact file fails ArtifactsVerified.
	env3 := newImpactEnv(t, impactOpts{collection: true})
	artPath := filepath.Join(t.TempDir(), "bad-artifact")
	require.NoError(t, os.WriteFile(artPath, []byte("tampered"), 0o600))
	sum := sha256.Sum256([]byte("original"))
	require.NoError(t, env3.st.CreateArtifact(env3.ctx, domain.Artifact{
		ID: "art-bad", RunID: env3.runID, Path: artPath, MediaType: "text/plain",
		Size: 8, SHA256: hex.EncodeToString(sum[:]), Provenance: "test",
		Trust: domain.ArtifactUntrusted, CreatedAt: env3.now,
	}))
	pre4, err := impact.CheckPreconditions(env3.ctx, env3.st, baseImpactRequest(env3))
	require.NoError(t, err)
	require.False(t, pre4.ArtifactsVerified)
}

func TestImpactDefaultsAndDestructiveAssignedTarget(t *testing.T) {
	ctx := context.Background()
	env := newImpactEnv(t, impactOpts{collection: true})

	// Non-destructive default requires an approval; no backup/action before it.
	req := baseImpactRequest(env)
	approveImpactNonDestructive(t, env, &req)
	require.Equal(t, 0, env.session.callCount())
	res, err := env.svc.Execute(ctx, req)
	require.NoError(t, err)
	require.Equal(t, "canary_create", res.Action)
	require.Equal(t, "success", res.Status)
	require.True(t, res.Restored)
	require.True(t, res.Verified)
	require.NotEmpty(t, res.BackupSHA256)
	require.NotEmpty(t, res.CleanupActionID)
	require.NotEmpty(t, res.AttackStepID)
	require.Empty(t, res.ConfirmationRef)
	cleanup, err := env.st.GetCleanupAction(ctx, res.CleanupActionID)
	require.NoError(t, err)
	require.Equal(t, domain.CleanupStatusDone, cleanup.Status)
	require.Contains(t, cleanup.AttestationJSON, `"restored":true`)
	require.Contains(t, cleanup.AttestationJSON, `"verified":true`)
	// Replay rejected and no new session calls.
	callsBefore := env.session.callCount()
	_, err = env.svc.Execute(ctx, req)
	require.Error(t, err)
	require.Equal(t, callsBefore, env.session.callCount())

	// Destructive action with destructive=false is denied.
	destReq := baseImpactRequest(env)
	destReq.Action = "canary_delete_restore"
	destReq.Destructive = false
	_, err = env.svc.Execute(ctx, destReq)
	require.ErrorIs(t, err, impact.ErrImpactDestructiveDenied)

	// Non-destructive action cannot be promoted to destructive.
	promoted := baseImpactRequest(env)
	promoted.Destructive = true
	_, err = env.svc.Execute(ctx, promoted)
	require.ErrorIs(t, err, impact.ErrImpactDestructiveDenied)

	// Destructive mode denied for a server-kind target even with approvals.
	serverEnv := newImpactEnv(t, impactOpts{collection: true, targetKind: domain.AssignedTargetServer})
	serverReq := baseImpactRequest(serverEnv)
	serverReq.Action = "canary_delete_restore"
	serverReq.Destructive = true
	_, err = serverEnv.svc.Execute(serverEnv.ctx, serverReq)
	require.ErrorIs(t, err, impact.ErrImpactDestructiveDenied)
	require.Equal(t, 0, serverEnv.session.callCount())
}

type failSecondConsumer struct {
	inner *approval.Service
	mu    sync.Mutex
	n     int
}

func (f *failSecondConsumer) Consume(ctx context.Context, id, approvalHash, actorKind, ref string) (*domain.Approval, error) {
	f.mu.Lock()
	f.n++
	n := f.n
	f.mu.Unlock()
	if n == 2 {
		return nil, approval.ErrApprovalConsumed
	}
	return f.inner.Consume(ctx, id, approvalHash, actorKind, ref)
}

func TestImpactTwoKey(t *testing.T) {
	ctx := context.Background()
	env := newImpactEnv(t, impactOpts{collection: true})
	req := baseImpactRequest(env)
	req.Action = "canary_encrypt_restore"
	req.Destructive = true

	// Missing owner confirmation creates pending impact_confirmation + tool approval.
	_, err := env.svc.Execute(ctx, req)
	var step *impact.StepUpRequiredError
	require.ErrorAs(t, err, &step)
	require.NotEmpty(t, step.ApprovalID)
	require.NotEmpty(t, step.ConfirmationApprovalID)
	require.Equal(t, 2, len(step.Approvals))
	require.Equal(t, 0, env.session.callCount())

	_, err = env.approvals.Decide(ctx, step.ConfirmationApprovalID, domain.ApprovalApproved, "confirm")
	require.NoError(t, err)
	_, err = env.approvals.Decide(ctx, step.ApprovalID, domain.ApprovalApproved, "approve")
	require.NoError(t, err)

	// One key alone (confirmation only, no tool key) fails closed with a
	// pending second-key request and no side effect.
	oneKeyEnv := newImpactEnv(t, impactOpts{collection: true})
	oneKeyReq := baseImpactRequest(oneKeyEnv)
	oneKeyReq.Action = "canary_encrypt_restore"
	oneKeyReq.Destructive = true
	_, err = oneKeyEnv.svc.Execute(ctx, oneKeyReq)
	var oneStep *impact.StepUpRequiredError
	require.ErrorAs(t, err, &oneStep)
	_, err = oneKeyEnv.approvals.Decide(ctx, oneStep.ConfirmationApprovalID, domain.ApprovalApproved, "confirm")
	require.NoError(t, err)
	_, err = oneKeyEnv.approvals.Decide(ctx, oneStep.ApprovalID, domain.ApprovalDenied, "tool key not approved")
	require.NoError(t, err)
	oneKeyReq.ConfirmationApprovalID = oneStep.ConfirmationApprovalID
	oneKeyReq.ConfirmationHash = oneStep.ConfirmationHash
	_, err = oneKeyEnv.svc.Execute(ctx, oneKeyReq)
	var secondStep *impact.StepUpRequiredError
	require.ErrorAs(t, err, &secondStep)
	require.NotEmpty(t, secondStep.ApprovalID)
	require.Equal(t, 0, oneKeyEnv.session.callCount())

	// Both keys on the assigned sandbox execute and record confirmation ref.
	req.ConfirmationApprovalID = step.ConfirmationApprovalID
	req.ConfirmationHash = step.ConfirmationHash
	req.ApprovalID = step.ApprovalID
	req.ApprovalHash = step.ApprovalHash
	res, err := env.svc.Execute(ctx, req)
	require.NoError(t, err)
	require.Equal(t, "success", res.Status)
	require.NotEmpty(t, res.ConfirmationRef)
	require.True(t, res.Restored && res.Verified)
	require.Contains(t, res.AttestationJSON, `"restored":true`)

	// Partial two-key consumption records impact_two_key_partial and does no side effect.
	partialEnv := newImpactEnv(t, impactOpts{collection: true})
	preq := baseImpactRequest(partialEnv)
	preq.Action = "canary_encrypt_restore"
	preq.Destructive = true
	_, err = partialEnv.svc.Execute(ctx, preq)
	require.ErrorAs(t, err, &step)
	_, err = partialEnv.approvals.Decide(ctx, step.ConfirmationApprovalID, domain.ApprovalApproved, "confirm")
	require.NoError(t, err)
	_, err = partialEnv.approvals.Decide(ctx, step.ApprovalID, domain.ApprovalApproved, "approve")
	require.NoError(t, err)
	partialEnv.svc.ApprovalConsumer = &failSecondConsumer{inner: partialEnv.approvals}
	preq.ConfirmationApprovalID = step.ConfirmationApprovalID
	preq.ConfirmationHash = step.ConfirmationHash
	preq.ApprovalID = step.ApprovalID
	preq.ApprovalHash = step.ApprovalHash
	_, err = partialEnv.svc.Execute(ctx, preq)
	require.ErrorIs(t, err, impact.ErrImpactApprovalPartial)
	require.Equal(t, 0, partialEnv.session.callCount())
	events, err := partialEnv.st.ListEvents(ctx, &partialEnv.runID, 0, 100)
	require.NoError(t, err)
	partialSeen := false
	for _, ev := range events {
		if ev.Kind == "impact_two_key_partial" {
			partialSeen = true
			require.Contains(t, ev.PayloadJSON, "failed_closed")
		}
	}
	require.True(t, partialSeen)

	// Missing campaign rule for destructive mode denies before approval.
	noRuleEnv := newImpactEnv(t, impactOpts{
		collection: true,
		rules:      `[{"id":"impact-step","action_class":"impact","decision":"step_up"}]`,
	})
	nreq := baseImpactRequest(noRuleEnv)
	nreq.Action = "canary_delete_restore"
	nreq.Destructive = true
	_, err = noRuleEnv.svc.Execute(ctx, nreq)
	require.ErrorIs(t, err, impact.ErrImpactPolicyRule)
	require.Equal(t, 0, noRuleEnv.session.callCount())
}

func TestImpactRestoreAttestation(t *testing.T) {
	ctx := context.Background()
	env := newImpactEnv(t, impactOpts{collection: true})
	req := baseImpactRequest(env)
	approveImpactNonDestructive(t, env, &req)

	// Restore fails twice → cleanup_failed, restored=false, escalation event.
	env.session.failRestoreAlways = true
	res, err := env.svc.Execute(ctx, req)
	require.ErrorIs(t, err, impact.ErrImpactCleanupFailed)
	require.Equal(t, "cleanup_failed", res.Status)
	require.False(t, res.Restored)
	require.False(t, res.Verified)
	require.NotEmpty(t, res.AttestationJSON)
	require.Contains(t, res.AttestationJSON, `"restored":false`)
	require.Contains(t, res.AttestationJSON, `"verified":false`)
	cleanup, err := env.st.GetCleanupAction(ctx, res.CleanupActionID)
	require.NoError(t, err)
	require.Equal(t, domain.CleanupStatusFailed, cleanup.Status)
	events, err := env.st.ListEvents(ctx, &env.runID, 0, 100)
	require.NoError(t, err)
	escalated := false
	for _, ev := range events {
		if ev.Kind == "cleanup_failed" {
			escalated = true
			require.Contains(t, ev.PayloadJSON, "escalation")
		}
	}
	require.True(t, escalated)

	// Restore fails once then succeeds on retry → cleanup done, restored true.
	retryEnv := newImpactEnv(t, impactOpts{collection: true})
	retryReq := baseImpactRequest(retryEnv)
	approveImpactNonDestructive(t, retryEnv, &retryReq)
	retryEnv.session.failRestoreCopy = true
	res2, err := retryEnv.svc.Execute(ctx, retryReq)
	require.NoError(t, err)
	require.Equal(t, "success", res2.Status)
	require.True(t, res2.Restored)
	require.True(t, res2.Verified)
	require.Contains(t, res2.AttestationJSON, `"cleanup_attempts":2`)
}
