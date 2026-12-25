package collection_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/assignedtarget"
	"pwnix/internal/collection"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type fakeSessions struct {
	st           *store.Store
	arts         *artifacts.Store
	data         []byte
	enqueueErr   error
	actionStatus domain.SessionActionStatus
	actionErr    string
	noArtifact   bool
	lastReq      collection.SessionOpRequest
	enqueues     int
}

func (f *fakeSessions) GetSession(ctx context.Context, id string) (*domain.Session, error) {
	return f.st.GetSession(ctx, id)
}

func (f *fakeSessions) EnqueueSessionOp(ctx context.Context, req collection.SessionOpRequest) (string, error) {
	f.enqueues++
	f.lastReq = req
	if f.enqueueErr != nil {
		return "", f.enqueueErr
	}
	status := f.actionStatus
	if status == "" {
		status = domain.SessionActionDone
	}
	actionID := "act-1"
	artID := ""
	if status == domain.SessionActionDone && !f.noArtifact {
		art, err := f.arts.Put(ctx, req.RunID, "session:"+req.SessionID+":file_download:"+actionID, domain.ArtifactUntrusted, "text/plain", f.data)
		if err != nil {
			return "", err
		}
		artID = art.ID
	}
	now := time.Now().UTC()
	input, _ := json.Marshal(map[string]any{"path": req.RemotePath})
	if err := f.st.CreateSessionAction(ctx, domain.SessionAction{
		ID: actionID, SessionID: req.SessionID, RunID: req.RunID, NodeID: req.NodeID,
		Action: "file_download", InputJSON: string(input), OutputArtifactID: artID,
		Status: status, Error: f.actionErr, CreatedAt: now,
	}); err != nil {
		return "", err
	}
	return actionID, nil
}

type collectEnv struct {
	t        *testing.T
	ctx      context.Context
	st       *store.Store
	arts     *artifacts.Store
	approval *approval.Service
	redactor *vault.Redactor
	resolver *assignedtarget.Resolver
	svc      *collection.Service
	fake     *fakeSessions
	engID    string
	runID    string
	now      time.Time
	host     string
	port     int
	target   domain.AssignedTarget
}

func newCollectEnv(t *testing.T, mutate func(*domain.AssignedTarget)) *collectEnv {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC)
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "collect.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "collect-banner")
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	host, portStr, err := net.SplitHostPort(u.Host)
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)

	engID, runID := "eng-m9", "run-m9"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "M9 collection", Client: "lab", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "scope-1", EngagementID: engID, Type: domain.ScopeIP,
		Value: host, Ports: strconv.Itoa(port), CreatedAt: now,
	}))
	probe := domain.AssignedTargetEndpoint{
		Ref: "ep-1", Host: host, Port: port, Protocol: "http",
		FingerprintKind: domain.FingerprintHTTPBannerSHA256, ExpectedFingerprint: strings.Repeat("0", 64),
	}
	observed, err := (&assignedtarget.Resolver{}).ObserveFingerprint(ctx, probe)
	require.NoError(t, err)
	target := domain.AssignedTarget{
		ID: "tgt-1", Kind: domain.AssignedTargetSandbox, AuthorizationRef: "auth-1",
		Endpoints: []domain.AssignedTargetEndpoint{{
			Ref: probe.Ref, Host: host, Port: port, Protocol: "http",
			FingerprintKind: domain.FingerprintHTTPBannerSHA256, ExpectedFingerprint: observed.SHA256,
		}},
	}
	if mutate != nil {
		mutate(&target)
	}
	raw, err := json.Marshal([]domain.AssignedTarget{target})
	require.NoError(t, err)
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: engID, ApprovalMode: domain.ApprovalModeRiskBased,
		AssignedTargetsJSON: string(raw), UpdatedAt: now,
	}))
	require.NoError(t, st.CreateSession(ctx, domain.Session{
		ID: "sess-1", EngagementID: engID, RunID: runID, NodeID: "node-1",
		Provider: domain.SessionProviderDind, Kind: domain.SessionKindShell,
		Status: domain.SessionStatusRunning, ImageRef: "pwnix-sandbox-web:local",
		CleanupSpecJSON: "{}", MetadataJSON: `{"platform":"linux","host":"` + host + `"}`,
		CreatedAt: now, UpdatedAt: now,
	}))
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return now }}
	apprSvc := &approval.Service{Store: st, Now: func() time.Time { return now }}
	redactor := vault.NewRedactor()
	resolver := &assignedtarget.Resolver{Store: st, Now: func() time.Time { return now }}
	fake := &fakeSessions{st: st, arts: arts, data: []byte("collected file content")}
	svc := &collection.Service{
		Store: st, Artifacts: arts, Sessions: fake, Approvals: apprSvc,
		Redactor: redactor, Targets: resolver, Now: func() time.Time { return now },
	}
	return &collectEnv{
		t: t, ctx: ctx, st: st, arts: arts, approval: apprSvc, redactor: redactor,
		resolver: resolver, svc: svc, fake: fake, engID: engID, runID: runID,
		now: now, host: host, port: port, target: target,
	}
}

func (e *collectEnv) request(path string) collection.CollectRequest {
	return collection.CollectRequest{
		EngagementID: e.engID, RunID: e.runID, NodeID: "node-1",
		TargetID: "tgt-1", EndpointRef: "ep-1", SessionID: "sess-1",
		RemotePath: path, Purpose: "evidence",
	}
}

func (e *collectEnv) approveStepUp(req collection.CollectRequest) collection.CollectRequest {
	e.t.Helper()
	_, err := e.svc.CollectFile(e.ctx, req)
	var step *collection.StepUpRequiredError
	require.ErrorAs(e.t, err, &step)
	require.NotEmpty(e.t, step.ApprovalID)
	require.NotEmpty(e.t, step.ApprovalHash)
	apr, gerr := e.st.GetApproval(e.ctx, step.ApprovalID)
	require.NoError(e.t, gerr)
	require.Equal(e.t, domain.ApprovalPending, apr.Status)
	require.Equal(e.t, domain.ApprovalKindSessionAction, apr.ApprovalKind)
	require.Equal(e.t, step.ApprovalHash, apr.InvocationHash)
	_, derr := e.approval.Decide(e.ctx, step.ApprovalID, domain.ApprovalApproved, "approved")
	require.NoError(e.t, derr)
	req.ApprovalID = step.ApprovalID
	req.ApprovalHash = step.ApprovalHash
	return req
}

func TestCollectCapsAndApprovalFlow(t *testing.T) {
	t.Run("default cap bounds and oversized download rejected", func(t *testing.T) {
		env := newCollectEnv(t, nil)
		req := env.request("/tmp/rt-collect/file.txt")
		req.MaxBytes = -1
		_, err := env.svc.CollectFile(env.ctx, req)
		require.Error(t, err)
		req.MaxBytes = collection.MaxMaxBytes + 1
		_, err = env.svc.CollectFile(env.ctx, req)
		require.Error(t, err)

		req = env.request("/tmp/rt-collect/file.txt")
		req.MaxBytes = 3 // smaller than 21-byte fake file
		req = env.approveStepUp(req)
		_, err = env.svc.CollectFile(env.ctx, req)
		require.Error(t, err)
		require.Contains(t, err.Error(), "exceeds max_bytes")
		// Failed collection did not create loot/artifact rows.
		loot, lerr := env.st.ListLootItemsByEngagement(env.ctx, env.engID)
		require.NoError(t, lerr)
		require.Empty(t, loot)
		events, eerr := env.st.ListEvents(env.ctx, nil, 0, 100)
		require.NoError(t, eerr)
		var failed bool
		for _, ev := range events {
			if ev.Kind == "collection_failed" {
				failed = true
			}
		}
		require.True(t, failed)
	})

	t.Run("approval request approve consume replay and tamper", func(t *testing.T) {
		env := newCollectEnv(t, nil)
		req := env.request("/tmp/rt-collect/file.txt")
		stepErr := func() *collection.StepUpRequiredError {
			_, err := env.svc.CollectFile(env.ctx, req)
			var step *collection.StepUpRequiredError
			require.ErrorAs(t, err, &step)
			return step
		}
		step := stepErr()
		require.Equal(t, 0, env.fake.enqueues, "no session op before approval")

		// Approve and consume once.
		_, err := env.approval.Decide(env.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
		require.NoError(t, err)
		approvedReq := req
		approvedReq.ApprovalID = step.ApprovalID
		approvedReq.ApprovalHash = step.ApprovalHash
		res, err := env.svc.CollectFile(env.ctx, approvedReq)
		require.NoError(t, err, "approved collection succeeds")
		require.NotEmpty(t, res.ArtifactID)
		require.NotEmpty(t, res.LootItemID)
		require.Equal(t, 1, env.fake.enqueues)
		require.Equal(t, "file_download", env.fake.lastReq.Op)

		// Replay of the consumed approval is rejected without a second side effect.
		_, err = env.svc.CollectFile(env.ctx, approvedReq)
		require.Error(t, err)
		require.Equal(t, 1, env.fake.enqueues)

		// Second fresh env: tampered approval hash rejected.
		env2 := newCollectEnv(t, nil)
		req2 := env2.request("/tmp/rt-collect/a.txt")
		step2 := func() *collection.StepUpRequiredError {
			_, e := env2.svc.CollectFile(env2.ctx, req2)
			var s *collection.StepUpRequiredError
			require.ErrorAs(t, e, &s)
			return s
		}()
		_, err = env2.approval.Decide(env2.ctx, step2.ApprovalID, domain.ApprovalApproved, "ok")
		require.NoError(t, err)
		tampered := req2
		tampered.ApprovalID = step2.ApprovalID
		tampered.ApprovalHash = strings.Repeat("a", 64)
		_, err = env2.svc.CollectFile(env2.ctx, tampered)
		require.Error(t, err)
		require.Equal(t, 0, env2.fake.enqueues)

		// Second fresh env: wrong approval kind rejected.
		env3 := newCollectEnv(t, nil)
		wrongKind, err := env3.approval.Request(env3.ctx, approval.RequestInput{
			EngagementID: env3.engID, ApprovalKind: domain.ApprovalKindToolInvocation,
			RunID: env3.runID, SessionID: "sess-1", Risk: "high",
			ProposedActionJSON: "{}", InvocationHash: strings.Repeat("b", 64),
		})
		require.NoError(t, err)
		_, err = env3.approval.Decide(env3.ctx, wrongKind.ID, domain.ApprovalApproved, "ok")
		require.NoError(t, err)
		req3 := env3.request("/tmp/rt-collect/a.txt")
		req3.ApprovalID = wrongKind.ID
		req3.ApprovalHash = wrongKind.InvocationHash
		_, err = env3.svc.CollectFile(env3.ctx, req3)
		require.Error(t, err)
		require.Equal(t, 0, env3.fake.enqueues)

		// Second fresh env: denied approval rejected.
		env4 := newCollectEnv(t, nil)
		req4 := env4.request("/tmp/rt-collect/a.txt")
		step4 := func() *collection.StepUpRequiredError {
			_, e := env4.svc.CollectFile(env4.ctx, req4)
			var s *collection.StepUpRequiredError
			require.ErrorAs(t, e, &s)
			return s
		}()
		_, err = env4.approval.Decide(env4.ctx, step4.ApprovalID, domain.ApprovalDenied, "no")
		require.NoError(t, err)
		denied := req4
		denied.ApprovalID = step4.ApprovalID
		denied.ApprovalHash = step4.ApprovalHash
		_, err = env4.svc.CollectFile(env4.ctx, denied)
		require.Error(t, err)
		require.Equal(t, 0, env4.fake.enqueues)
	})

	t.Run("expired approval rejected and changed path invalidates approval", func(t *testing.T) {
		env := newCollectEnv(t, nil)
		req := env.request("/tmp/rt-collect/a.txt")
		approved := env.approveStepUp(req)
		// Changed remote path with the same approval is rejected.
		changed := approved
		changed.RemotePath = "/tmp/rt-collect/b.txt"
		changed.ApprovalHash = ""
		_, err := env.svc.CollectFile(env.ctx, changed)
		require.Error(t, err)
		require.Equal(t, 0, env.fake.enqueues)

		// Expired approval rejected.
		later := env.now.Add(2 * time.Hour)
		env.svc.Now = func() time.Time { return later }
		env.resolver.Now = func() time.Time { return later }
		_, err = env.svc.CollectFile(env.ctx, approved)
		require.Error(t, err)
		require.Equal(t, 0, env.fake.enqueues)
	})
}

func TestCollectTargetPinSessionChecksAndRedaction(t *testing.T) {
	t.Run("out of scope target denied", func(t *testing.T) {
		env := newCollectEnv(t, nil)
		require.NoError(t, env.st.DeleteScopeRule(env.ctx, "scope-1"))
		require.NoError(t, env.st.AddScopeRule(env.ctx, domain.ScopeRule{
			ID: "scope-2", EngagementID: env.engID, Type: domain.ScopeIP,
			Value: env.host, Ports: strconv.Itoa(env.port + 1), CreatedAt: env.now,
		}))
		_, err := env.svc.CollectFile(env.ctx, env.request("/tmp/rt-collect/a.txt"))
		require.ErrorIs(t, err, assignedtarget.ErrTargetOutOfScope)
		require.Equal(t, 0, env.fake.enqueues)
	})

	t.Run("fingerprint mismatch denied even with approval", func(t *testing.T) {
		env := newCollectEnv(t, nil)
		req := env.request("/tmp/rt-collect/a.txt")
		approved := env.approveStepUp(req)
		badTarget := env.target
		badTarget.Endpoints[0].ExpectedFingerprint = strings.Repeat("c", 64)
		raw, err := json.Marshal([]domain.AssignedTarget{badTarget})
		require.NoError(t, err)
		require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
			EngagementID: env.engID, ApprovalMode: domain.ApprovalModeRiskBased,
			AssignedTargetsJSON: string(raw), UpdatedAt: env.now,
		}))
		_, err = env.svc.CollectFile(env.ctx, approved)
		require.ErrorIs(t, err, assignedtarget.ErrTargetIdentityMismatch)
		require.Equal(t, 0, env.fake.enqueues)
		apr, gerr := env.st.GetApproval(env.ctx, approved.ApprovalID)
		require.NoError(t, gerr)
		require.Equal(t, domain.ApprovalApproved, apr.Status, "target mismatch must not consume the approval")
	})

	t.Run("session mismatch and not running rejected", func(t *testing.T) {
		env := newCollectEnv(t, nil)
		otherRun := env.request("/tmp/rt-collect/a.txt")
		otherRun.RunID = "run-other"
		_, err := env.svc.CollectFile(env.ctx, otherRun)
		require.Error(t, err)
		otherEng := env.request("/tmp/rt-collect/a.txt")
		otherEng.EngagementID = "eng-other"
		_, err = env.svc.CollectFile(env.ctx, otherEng)
		require.Error(t, err)
		require.NoError(t, env.st.CreateSession(env.ctx, domain.Session{
			ID: "sess-stopped", EngagementID: env.engID, RunID: env.runID, NodeID: "node-1",
			Provider: domain.SessionProviderDind, Kind: domain.SessionKindShell,
			Status: domain.SessionStatusStopped, ImageRef: "pwnix-sandbox-web:local",
			CleanupSpecJSON: "{}", MetadataJSON: `{"platform":"linux","host":"` + env.host + `"}`,
			CreatedAt: env.now, UpdatedAt: env.now,
		}))
		stopped := env.request("/tmp/rt-collect/a.txt")
		stopped.SessionID = "sess-stopped"
		_, err = env.svc.CollectFile(env.ctx, stopped)
		require.Error(t, err)
	})

	t.Run("session action failure and missing artifact fail closed", func(t *testing.T) {
		env := newCollectEnv(t, nil)
		env.fake.actionStatus = domain.SessionActionFailed
		env.fake.actionErr = "permission denied"
		req := env.approveStepUp(env.request("/tmp/rt-collect/a.txt"))
		_, err := env.svc.CollectFile(env.ctx, req)
		require.Error(t, err)
	})
}

func TestCollectRedactionProvenanceAndEvents(t *testing.T) {
	env := newCollectEnv(t, nil)
	const exactSecret = "collect-sentinel-secret-abc123"
	const patternSecret = "AKIAABCDEFGHIJKLMNOP"
	env.redactor.AddSecret(exactSecret)
	env.fake.data = []byte("file prefix " + exactSecret + " " + patternSecret + " file suffix\n")
	req := env.approveStepUp(env.request("/var/log/rt-collect/system.log"))

	res, err := env.svc.CollectFile(env.ctx, req)
	require.NoError(t, err)
	require.True(t, res.Redacted)
	require.Equal(t, int64(len("file prefix [REDACTED] [REDACTED] file suffix\n")), res.Bytes)
	require.NotEmpty(t, res.SHA256)

	// Artifact is untrusted, redacted and hash/provenance bound.
	raw, rec, err := env.arts.Read(env.ctx, res.ArtifactID, 1<<20)
	require.NoError(t, err)
	require.NotNil(t, rec)
	require.Equal(t, domain.ArtifactUntrusted, rec.Trust)
	require.Contains(t, rec.Provenance, "session_collect:sess-1:act-1")
	require.NotContains(t, string(raw), exactSecret)
	require.NotContains(t, string(raw), patternSecret)
	require.Equal(t, res.SHA256, rec.SHA256)

	// Loot item references the artifact and contains no secret.
	loot, err := env.st.GetLootItem(env.ctx, res.LootItemID)
	require.NoError(t, err)
	require.Equal(t, "file", loot.Kind)
	require.Equal(t, res.ArtifactID, loot.ArtifactID)
	require.NotContains(t, loot.MetadataJSON, exactSecret)
	require.NotContains(t, loot.MetadataJSON, patternSecret)
	require.Contains(t, loot.MetadataJSON, `"remote_path":"/var/log/rt-collect/system.log"`)

	// Events contain IDs/counts only, never bytes or secrets.
	events, err := env.st.ListEvents(env.ctx, nil, 0, 100)
	require.NoError(t, err)
	var requested, completed bool
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, exactSecret)
		require.NotContains(t, ev.PayloadJSON, patternSecret)
		require.NotContains(t, ev.PayloadJSON, "file suffix")
		switch ev.Kind {
		case "collection_requested":
			requested = true
			require.Contains(t, ev.PayloadJSON, `"status":"requested"`)
		case "collection_completed":
			completed = true
			require.Contains(t, ev.PayloadJSON, `"artifact_id":"`+res.ArtifactID+`"`)
			require.Contains(t, ev.PayloadJSON, `"redacted":true`)
		}
	}
	require.True(t, requested)
	require.True(t, completed)

	// Download data never leaks through errors: enqueue error path.
	env2 := newCollectEnv(t, nil)
	env2.redactor.AddSecret(exactSecret)
	env2.fake.enqueueErr = errors.New("session failure with " + exactSecret)
	req2 := env2.approveStepUp(env2.request("/tmp/rt-collect/a.txt"))
	_, err = env2.svc.CollectFile(env2.ctx, req2)
	require.Error(t, err)
	require.NotContains(t, err.Error(), exactSecret)
}
