package engine

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/report"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

func newTestReportService(t *testing.T, h *harness, narrator report.NarrativeFunc) (*report.Service, *artifacts.Store) {
	t.Helper()
	art := &artifacts.Store{Records: h.st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return *h.now }}
	ver := &verify.Service{Store: h.st, Now: func() time.Time { return *h.now }, MinLabReplays: 1}
	appr := &approval.Service{Store: h.st, Now: func() time.Time { return *h.now }}
	red := vault.NewRedactor()
	svc, err := report.NewService(report.ServiceDeps{Store: h.st, Artifacts: art, Verify: ver, Redactor: red, Approvals: appr, Now: func() time.Time { return *h.now }, Narrator: narrator, MaxTimeout: 30 * time.Second})
	require.NoError(t, err)
	return svc, art
}

func TestReportRenderNodeAndPOCReplayJob(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	svc, _ := newTestReportService(t, h, nil)
	h.eng.Reports = svc
	h.eng.NodeHandlers = map[domain.NodeType]NodeHandler{
		domain.NodeReportRender: &ReportRenderHandler{Reports: svc, Store: h.st, Now: func() time.Time { return *h.now }},
	}
	run := domain.Run{ID: "run-report-node", EngagementID: testEngagementID, Goal: "report node", Origin: domain.OriginAPI, Status: domain.RunRunning, CreatedAt: *h.now}
	require.NoError(t, h.st.CreateRun(h.ctx, run))
	node := domain.Node{ID: "node-report-1", RunID: run.ID, Type: domain.NodeReportRender, Status: domain.NodeReady, Title: "Render", InputJSON: `{"engagement_id":"` + testEngagementID + `","run_id":"` + run.ID + `","profile":"apt_attack","language":"en"}`, CreatedAt: *h.now, UpdatedAt: *h.now}
	require.NoError(t, h.st.CreateNode(h.ctx, node))
	require.NoError(t, h.eng.executeNode(h.ctx, &run, &node))
	stored, err := h.st.GetNode(h.ctx, node.ID)
	require.NoError(t, err)
	require.Equal(t, domain.NodeDone, stored.Status)
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(stored.OutputJSON), &out))
	require.NotEmpty(t, out["report_run_id"])
	require.Equal(t, "apt_attack", out["profile"])
	require.Equal(t, "en", out["language"])
	require.Equal(t, "deterministic_only", out["narrative_status"])
	require.Contains(t, out, "verified_findings")
	// Unknown profile fails node.
	badNode := domain.Node{ID: "node-report-bad", RunID: run.ID, Type: domain.NodeReportRender, Status: domain.NodeReady, Title: "Bad", InputJSON: `{"profile":"pdf"}`, CreatedAt: *h.now, UpdatedAt: *h.now}
	require.NoError(t, h.st.CreateNode(h.ctx, badNode))
	require.Error(t, h.eng.executeNode(h.ctx, &run, &badNode))
	badStored, err := h.st.GetNode(h.ctx, badNode.ID)
	require.NoError(t, err)
	require.Equal(t, domain.NodeFailed, badStored.Status)
	// Handler without Reports fails closed.
	_, err = (&ReportRenderHandler{Store: h.st}).HandleWithOutput(h.ctx, run, node)
	require.Error(t, err)
	_ = context.Background
	_ = strings.TrimSpace
}
