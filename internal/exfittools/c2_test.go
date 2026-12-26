package exfittools_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/assignedtarget"
	"pwnix/internal/attack"
	"pwnix/internal/domain"
	"pwnix/internal/exfil"
	"pwnix/internal/exfittools"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

type fakeC2Sessions struct {
	mu          sync.Mutex
	st          *store.Store
	uploads     []exfittools.C2UploadRequest
	deletes     []exfittools.C2DeleteRequest
	deleteErr   error
	uploadErr   error
	uploadEmpty bool
}

func (f *fakeC2Sessions) GetSession(ctx context.Context, id string) (*domain.Session, error) {
	return f.st.GetSession(ctx, id)
}
func (f *fakeC2Sessions) UploadArtifact(_ context.Context, req exfittools.C2UploadRequest) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.uploads = append(f.uploads, req)
	if f.uploadErr != nil {
		return "", f.uploadErr
	}
	if f.uploadEmpty {
		return "", nil
	}
	return "act-upload-1", nil
}
func (f *fakeC2Sessions) DeleteRemoteFile(_ context.Context, req exfittools.C2DeleteRequest) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deletes = append(f.deletes, req)
	if f.deleteErr != nil {
		return "", f.deleteErr
	}
	return "act-del-1", nil
}

func newC2Env(t *testing.T) (*exfittools.C2Service, *fakeC2Sessions, *store.Store, *approval.Service, string, string, time.Time) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "c2.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	// TCP banner listener for protocol_banner fingerprint.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("220 c2-banner\r\n"))
			_ = c.Close()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	port := ln.Addr().(*net.TCPAddr).Port
	ep := domain.AssignedTargetEndpoint{
		Ref: "ep-c2", Host: "127.0.0.1", Port: port, Protocol: "tcp",
		FingerprintKind: domain.FingerprintProtocolBannerSHA256, ExpectedFingerprint: strings.Repeat("0", 64),
	}
	obs, err := (&assignedtarget.Resolver{}).ObserveFingerprint(ctx, ep)
	require.NoError(t, err)
	ep.ExpectedFingerprint = obs.SHA256

	engID, runID := "eng-c2", "run-c2"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "M9 C2 exfil", Client: "lab", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: runID, EngagementID: engID, Goal: "c2", Origin: domain.OriginAPI,
		Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: now,
	}))
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "scope-1", EngagementID: engID, Type: domain.ScopeIP, Value: "127.0.0.1",
		Ports: strconv.Itoa(port), CreatedAt: now,
	}))
	raw, _ := json.Marshal([]domain.AssignedTarget{{
		ID: "tgt-1", Kind: domain.AssignedTargetSandbox, AuthorizationRef: "auth-1",
		Endpoints: []domain.AssignedTargetEndpoint{ep},
		Services:  []domain.AssignedTargetService{{ID: "svc-c2", Kind: "c2", EndpointRef: "ep-c2"}},
	}})
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: engID, ApprovalMode: domain.ApprovalModeRiskBased,
		AssignedTargetsJSON: string(raw), UpdatedAt: now,
	}))
	require.NoError(t, st.CreateSession(ctx, domain.Session{
		ID: "sess-1", EngagementID: engID, RunID: runID, NodeID: "node-1",
		Provider: domain.SessionProviderDind, Kind: domain.SessionKindShell,
		Status: domain.SessionStatusRunning, ImageRef: "pwnix-sandbox-web:local",
		CleanupSpecJSON: "{}", MetadataJSON: `{"platform":"linux"}`, CreatedAt: now, UpdatedAt: now,
	}))
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return now }}
	approvals := &approval.Service{Store: st, Now: func() time.Time { return now }}
	caps := &policy.CapTracker{Store: st, Now: func() time.Time { return now }}
	rec := attack.NewRecorder(st, func() time.Time { return now })
	sessions := &fakeC2Sessions{st: st}
	svc := &exfittools.C2Service{
		Store: st, Artifacts: arts, Approvals: approvals,
		Targets: &assignedtarget.Resolver{Store: st, Now: func() time.Time { return now }},
		Attack:  rec, Caps: caps, Sessions: sessions, Now: func() time.Time { return now },
	}
	return svc, sessions, st, approvals, engID, runID, now
}

func stageC2Canary(t *testing.T, svc *exfittools.C2Service, engID, runID string) exfil.Staged {
	t.Helper()
	// Reuse the C2Service artifacts store via a fresh staging call.
	arts := svc.Artifacts
	staged, err := exfil.Stage(context.Background(), svc.Store, arts, exfil.StageRequest{
		EngagementID: engID, RunID: runID, Channels: []exfil.Channel{exfil.ChannelC2}, MaxBytes: 2048,
	})
	require.NoError(t, err)
	return staged
}

func TestExfilC2(t *testing.T) {
	svc, sessions, st, approvals, engID, runID, now := newC2Env(t)
	staged := stageC2Canary(t, svc, engID, runID)
	_ = now
	req := exfittools.C2Request{
		EngagementID: engID, RunID: runID, NodeID: "node-1",
		TargetID: "tgt-1", ServiceRef: "svc-c2", StagedArtifactID: staged.ArtifactID,
		SessionID: "sess-1", RemotePath: exfittools.C2RemotePath, MaxBytes: 4096,
	}
	_, err := svc.Execute(context.Background(), req)
	var step *exfittools.C2StepUpRequiredError
	require.ErrorAs(t, err, &step)
	require.Empty(t, sessions.uploads)

	_, err = approvals.Decide(context.Background(), step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	req.ApprovalID = step.ApprovalID
	req.ApprovalHash = step.ApprovalHash
	res, err := svc.Execute(context.Background(), req)
	require.NoError(t, err)
	require.Equal(t, "sent_confirmed", res.Status)
	require.Equal(t, staged.Bytes, res.BytesSent)
	require.Equal(t, staged.Marker, res.Marker)
	require.Len(t, sessions.uploads, 1)
	require.Len(t, sessions.deletes, 1)
	require.Equal(t, exfittools.C2RemotePath, sessions.uploads[0].RemotePath)
	require.Equal(t, staged.Marker, sessions.uploads[0].Marker)
	require.Contains(t, res.AttestationJSON, `"cleanup_verified":true`)
	cleanup, err := st.GetCleanupAction(context.Background(), res.CleanupActionID)
	require.NoError(t, err)
	require.Equal(t, domain.CleanupStatusDone, cleanup.Status)
	steps, err := st.ListAttackStepsByRun(context.Background(), runID)
	require.NoError(t, err)
	require.Len(t, steps, 1)
	require.Equal(t, "T1041", steps[0].TechniqueID)
	events, err := st.ListEvents(context.Background(), &runID, 0, 100)
	require.NoError(t, err)
	found := false
	for _, ev := range events {
		if ev.Kind == "exfil_sent" {
			found = true
			require.Contains(t, ev.PayloadJSON, `"channel":"c2"`)
		}
	}
	require.True(t, found)

	// Replay of consumed approval fails and does not upload again.
	before := len(sessions.uploads)
	_, err = svc.Execute(context.Background(), req)
	require.Error(t, err)
	require.Equal(t, before, len(sessions.uploads))

	// Non-staged artifact rejected before approval/upload.
	badArt, _ := svc.Artifacts.Put(context.Background(), runID, "stage_data:tar.gz", domain.ArtifactGenerated, "application/octet-stream", []byte("x"))
	badReq := req
	badReq.ApprovalID, badReq.ApprovalHash = "", ""
	badReq.StagedArtifactID = badArt.ID
	_, err = svc.Execute(context.Background(), badReq)
	require.ErrorIs(t, err, exfil.ErrStagedArtifactInvalid)

	// Unknown/out-of-scope target/service rejected.
	badSvc := req
	badSvc.ApprovalID, badSvc.ApprovalHash = "", ""
	badSvc.ServiceRef = "svc-other"
	_, err = svc.Execute(context.Background(), badSvc)
	require.Error(t, err)

	// Wrong remote path rejected at validation.
	_, err = exfittools.ValidateC2Args(json.RawMessage(`{"target_id":"t","service_ref":"s","staged_artifact_id":"a","session_id":"sess","remote_path":"/etc/passwd"}`))
	require.Error(t, err)

	// Cleanup delete failure fails closed and records cleanup_failed escalation.
	failSvc, failSessions, failSt, failApprovals, eng2, run2, _ := newC2Env(t)
	failSessions.deleteErr = errors.New("delete failed")
	failStaged := stageC2Canary(t, failSvc, eng2, run2)
	failReq := exfittools.C2Request{
		EngagementID: eng2, RunID: run2, TargetID: "tgt-1", ServiceRef: "svc-c2",
		StagedArtifactID: failStaged.ArtifactID, SessionID: "sess-1",
		RemotePath: exfittools.C2RemotePath, MaxBytes: 4096,
	}
	_, err = failSvc.Execute(context.Background(), failReq)
	require.ErrorAs(t, err, &step)
	_, err = failApprovals.Decide(context.Background(), step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	failReq.ApprovalID, failReq.ApprovalHash = step.ApprovalID, step.ApprovalHash
	failRes, err := failSvc.Execute(context.Background(), failReq)
	require.Error(t, err)
	require.Equal(t, "cleanup_failed", failRes.Status)
	require.Contains(t, failRes.AttestationJSON, `"cleanup_verified":false`)
	_ = failSt
}
