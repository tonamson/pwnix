package collectiontools_test

import (
	"context"
	"encoding/json"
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
	"pwnix/internal/collectiontools"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type toolFakeSessions struct {
	st   *store.Store
	arts *artifacts.Store
	data []byte
}

func (f *toolFakeSessions) GetSession(ctx context.Context, id string) (*domain.Session, error) {
	return f.st.GetSession(ctx, id)
}

func (f *toolFakeSessions) EnqueueSessionOp(ctx context.Context, req collection.SessionOpRequest) (string, error) {
	art, err := f.arts.Put(ctx, req.RunID, "session:"+req.SessionID+":file_download:act-tool", domain.ArtifactUntrusted, "text/plain", f.data)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	input, _ := json.Marshal(map[string]any{"path": req.RemotePath})
	if err := f.st.CreateSessionAction(ctx, domain.SessionAction{
		ID: "act-tool", SessionID: req.SessionID, RunID: req.RunID, NodeID: req.NodeID,
		Action: "file_download", InputJSON: string(input), OutputArtifactID: art.ID,
		Status: domain.SessionActionDone, CreatedAt: now,
	}); err != nil {
		return "", err
	}
	return "act-tool", nil
}

func TestSessionCollectTool(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 15, 0, 0, 0, time.UTC)
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "tool.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "tool-banner")
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	host, portStr, err := net.SplitHostPort(u.Host)
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)
	engID, runID := "eng-tool", "run-tool"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "M9 collection tool", Client: "lab", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "scope-1", EngagementID: engID, Type: domain.ScopeIP, Value: host, Ports: strconv.Itoa(port), CreatedAt: now,
	}))
	probe := domain.AssignedTargetEndpoint{
		Ref: "ep-1", Host: host, Port: port, Protocol: "http",
		FingerprintKind: domain.FingerprintHTTPBannerSHA256, ExpectedFingerprint: strings.Repeat("0", 64),
	}
	observed, err := (&assignedtarget.Resolver{}).ObserveFingerprint(ctx, probe)
	require.NoError(t, err)
	raw, err := json.Marshal([]domain.AssignedTarget{{
		ID: "tgt-1", Kind: domain.AssignedTargetSandbox, AuthorizationRef: "auth-1",
		Endpoints: []domain.AssignedTargetEndpoint{{
			Ref: "ep-1", Host: host, Port: port, Protocol: "http",
			FingerprintKind: domain.FingerprintHTTPBannerSHA256, ExpectedFingerprint: observed.SHA256,
		}},
	}})
	require.NoError(t, err)
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: engID, ApprovalMode: domain.ApprovalModeRiskBased, AssignedTargetsJSON: string(raw), UpdatedAt: now,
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
	fake := &toolFakeSessions{st: st, arts: arts, data: []byte("tool collected file")}
	svc := &collection.Service{
		Store: st, Artifacts: arts, Sessions: fake, Approvals: apprSvc, Redactor: vault.NewRedactor(),
		Targets: &assignedtarget.Resolver{Store: st, Now: func() time.Time { return now }},
		Now:     func() time.Time { return now },
	}
	exec := &collectiontools.Executor{Service: svc}

	args := `{"target_id":"tgt-1","endpoint_ref":"ep-1","session_id":"sess-1","remote_path":"/tmp/rt-collect/file.txt","purpose":"evidence"}`

	// Missing service.
	_, err = (&collectiontools.Executor{}).Execute(ctx, collectiontools.Request{EngagementID: engID, RunID: runID, NodeID: "node-1", Args: json.RawMessage(args)})
	require.Error(t, err)
	// Invalid args.
	_, err = exec.Execute(ctx, collectiontools.Request{EngagementID: engID, RunID: runID, NodeID: "node-1", Args: json.RawMessage(`{"target_id":"tgt-1"}`)})
	require.Error(t, err)

	// Step-up required: pending approval created.
	_, err = exec.Execute(ctx, collectiontools.Request{EngagementID: engID, RunID: runID, NodeID: "node-1", Args: json.RawMessage(args)})
	var step *collection.StepUpRequiredError
	require.ErrorAs(t, err, &step)
	require.NotEmpty(t, step.ApprovalID)
	require.NotEmpty(t, step.ApprovalHash)
	_, err = apprSvc.Decide(ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)

	approvedArgs := `{"target_id":"tgt-1","endpoint_ref":"ep-1","session_id":"sess-1","remote_path":"/tmp/rt-collect/file.txt","purpose":"evidence","approval_id":"` + step.ApprovalID + `","approval_hash":"` + step.ApprovalHash + `"}`
	res, err := exec.Execute(ctx, collectiontools.Request{EngagementID: engID, RunID: runID, NodeID: "node-1", Args: json.RawMessage(approvedArgs)})
	require.NoError(t, err)
	require.Len(t, res.ArtifactIDs, 1)
	require.NotEmpty(t, res.LootItemID)
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(res.Output), &out))
	require.Equal(t, res.ArtifactIDs[0], out["artifact_id"])
	require.Equal(t, res.LootItemID, out["loot_item_id"])
	require.NotEmpty(t, out["sha256"])
	require.Equal(t, false, out["redacted"])
	require.Equal(t, false, out["truncated"])
	data, _, err := arts.Read(ctx, res.ArtifactIDs[0], 1<<20)
	require.NoError(t, err)
	require.Equal(t, "tool collected file", string(data))
}
