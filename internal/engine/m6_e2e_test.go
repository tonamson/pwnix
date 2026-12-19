package engine

// M6 Task 11 engine end-to-end test. It drives the real engine worker with a
// fake LLM gateway and a real toolexec.Executor backed by a fake sandbox /
// rtnet admin / rtnet audit, so the gateway approval cycle (proposed action →
// operator approval → L3 snapshot push → sandboxed run → audit drain) is
// exercised end to end without Docker.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/agents"
	"rtresearch/internal/artifacts"
	"rtresearch/internal/domain"
	"rtresearch/internal/gateway"
	"rtresearch/internal/providers"
	"rtresearch/internal/rtnet"
	"rtresearch/internal/sandbox"
	"rtresearch/internal/store"
	"rtresearch/internal/toolexec"
)

type m6FakeSandbox struct {
	mu              sync.Mutex
	l3              sandbox.L3NetworkInfo
	runResult       sandbox.ToolRunResult
	runSpecs        []sandbox.ToolRunSpec
	ensureNetTokens []string
	ensureL3Calls   []string
	imageRefs       []string
}

func (f *m6FakeSandbox) ImageID(_ context.Context, imageRef string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.imageRefs = append(f.imageRefs, imageRef)
	return "sha256:" + strings.Repeat("a", 64), nil
}

func (f *m6FakeSandbox) EnsureEngagementNetwork(_ context.Context, engagementID, _ string) (sandbox.NetworkInfo, error) {
	return sandbox.NetworkInfo{Name: "rt-egress-" + engagementID, ProxyURL: "http://proxy-" + engagementID + ":8080"}, nil
}

func (f *m6FakeSandbox) EnsureResearchNetwork(_ context.Context, engagementID, _ string) (sandbox.NetworkInfo, error) {
	return sandbox.NetworkInfo{Name: "rt-research-" + engagementID, ProxyURL: "http://research-" + engagementID + ":8080"}, nil
}

func (f *m6FakeSandbox) EnsureOfflineNetwork(_ context.Context, engagementID string) (sandbox.NetworkInfo, error) {
	return sandbox.NetworkInfo{Name: "rt-offline-" + engagementID}, nil
}

func (f *m6FakeSandbox) EnsureNet(_ context.Context, adminToken string) (sandbox.GuardEndpoint, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ensureNetTokens = append(f.ensureNetTokens, adminToken)
	return sandbox.GuardEndpoint{AdminURL: "http://rtnet:18081", ContainerID: "rtnet-cid"}, nil
}

func (f *m6FakeSandbox) EnsureL3Network(_ context.Context, _ *store.Store, engagementID, segmentID string) (sandbox.L3NetworkInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	record := engagementID
	if segmentID != "" {
		record += "/" + segmentID
	}
	f.ensureL3Calls = append(f.ensureL3Calls, record)
	return f.l3, nil
}

func (f *m6FakeSandbox) EnsureEngagementL3Network(_ context.Context, engagementID string) (sandbox.L3NetworkInfo, error) {
	return f.EnsureL3Network(context.Background(), nil, engagementID, "")
}

func (f *m6FakeSandbox) ListL3Networks(context.Context) ([]sandbox.L3NetworkInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return []sandbox.L3NetworkInfo{f.l3}, nil
}

func (f *m6FakeSandbox) RunTool(_ context.Context, spec sandbox.ToolRunSpec) (sandbox.ToolRunResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runSpecs = append(f.runSpecs, spec)
	res := f.runResult
	if res.ContainerID == "" {
		res.ContainerID = "cid-m6-e2e"
	}
	if res.Stdout == nil {
		res.Stdout = []byte("Nmap done: 1 IP address (1 host up) scanned")
	}
	return res, nil
}

func (f *m6FakeSandbox) snapshot() ([]sandbox.ToolRunSpec, []string, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	specs := append([]sandbox.ToolRunSpec(nil), f.runSpecs...)
	tokens := append([]string(nil), f.ensureNetTokens...)
	l3 := append([]string(nil), f.ensureL3Calls...)
	return specs, tokens, l3
}

type m6FakeNetGuard struct {
	mu        sync.Mutex
	snapshots []rtnet.PolicySnapshot
	err       error
}

func (f *m6FakeNetGuard) PushPolicy(_ context.Context, snapshot rtnet.PolicySnapshot) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return 0, f.err
	}
	f.snapshots = append(f.snapshots, snapshot)
	return snapshot.Version, nil
}

func (f *m6FakeNetGuard) snapshotList() []rtnet.PolicySnapshot {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]rtnet.PolicySnapshot(nil), f.snapshots...)
}

type m6FakeNetAudit struct {
	mu      sync.Mutex
	entries []rtnet.AuditEntry
	nextSeq int64
	err     error
	calls   []int64
}

func (f *m6FakeNetAudit) AuditSince(_ context.Context, since int64) ([]rtnet.AuditEntry, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, since)
	if f.err != nil {
		return nil, 0, f.err
	}
	var out []rtnet.AuditEntry
	for _, entry := range f.entries {
		if entry.Seq > since {
			out = append(out, entry)
		}
	}
	return out, f.nextSeq, nil
}

type m6FakeResolver struct {
	ips map[string][]net.IPAddr
}

func (f *m6FakeResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	ips, ok := f.ips[host]
	if !ok {
		return nil, fmt.Errorf("no such host %q", host)
	}
	return ips, nil
}

func m6RateSettings() domain.RateLimitSettings {
	return domain.RateLimitSettings{
		DefaultRequestsPerMinute: 5, DefaultBurst: 2, DefaultMaxConcurrent: 1,
		DefaultDNSQueriesPerMinute: 5, DefaultMaxRequestsPerRunPerDomain: 5,
		DefaultL3PacketsPerSecond: 100, DefaultL3PacketBurst: 200,
		DefaultL3ConnectionsPerMinute: 60, DefaultL3ConnectionBurst: 10,
		DefaultL3MaxConcurrent: 2, DefaultL3DNSQueriesPerMinute: 60, DefaultL3DNSBurst: 10,
	}
}

func m6SeedGatewayEngagement(t *testing.T, h *harness) {
	t.Helper()
	h.seedEngagement()
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, domain.EngagementPolicy{
		EngagementID:          testEngagementID,
		ApprovalMode:          domain.ApprovalModeRiskBased,
		PassiveSourcesEnabled: []string{"passive"},
		AllowedPacksTools:     []string{"apt-internal", "web-mvp"},
		MaxRatePerMin:         60,
		AutoWebResearch:       true,
		DefaultBudgetTokens:   100000,
		L3GatewayEnabled:      true,
		UpdatedAt:             *h.now,
	}))
	require.NoError(t, h.st.AddScopeRule(h.ctx, domain.ScopeRule{
		ID: "m6-scope-ip", EngagementID: testEngagementID, Type: domain.ScopeIP,
		Value: "172.31.240.10", Ports: "3000", Note: "lab target", CreatedAt: *h.now,
	}))
	// Worker target verification resolves host targets against engagement
	// topology; the scoped lab target must be a verified asset.
	require.NoError(t, h.st.CreateAsset(h.ctx, domain.Asset{
		ID: "m6-asset-target", EngagementID: testEngagementID, Kind: domain.AssetHost,
		Name: "lab-target", IP: "172.31.240.10", SegmentID: "seg-lab",
		CreatedAt: *h.now, UpdatedAt: *h.now,
	}))
	rates := m6RateSettings()
	rates.UpdatedAt = *h.now
	rates.UpdatedBy = "test"
	require.NoError(t, h.st.UpsertRateLimitSettings(h.ctx, rates))
}

func m6NewGatewayExecutor(t *testing.T, h *harness) (*toolexec.Executor, *m6FakeSandbox, *m6FakeNetGuard, *m6FakeNetAudit) {
	t.Helper()
	art := &artifacts.Store{
		Records: h.st,
		Dir:     filepath.Join(t.TempDir(), "artifacts"),
		Now:     func() time.Time { return *h.now },
	}
	sb := &m6FakeSandbox{l3: sandbox.L3NetworkInfo{
		EngagementID: testEngagementID,
		Name:         "rt-l3-eng-1",
		SegmentName:  "rt-l3-eng-1",
		SegmentID:    testEngagementID,
		SegmentCIDR:  "172.30.1.0/24",
		GatewayIP:    "172.30.1.2",
		DNSIP:        "172.30.1.2",
	}}
	guard := &m6FakeNetGuard{}
	audit := &m6FakeNetAudit{
		entries: []rtnet.AuditEntry{{
			Seq: 11, TsUTC: "2026-12-17T12:00:00Z", EngagementID: testEngagementID,
			Segment: "rt-l3-eng-1", SrcIP: "172.30.1.10", DstIP: "172.31.240.10",
			DstPort: "3000", Protocol: "tcp", Action: "allow", Reason: "allow_rule",
			Rule: "rt_a_deadbeef", Packets: 3, Bytes: 300,
		}},
		nextSeq: 11,
	}
	ex := &toolexec.Executor{
		Store:      h.st,
		Artifacts:  art,
		Sandbox:    sb,
		NetGuard:   guard,
		NetAudit:   audit,
		AuditStore: h.st,
		Resolver: &m6FakeResolver{ips: map[string][]net.IPAddr{
			"example.com": {{IP: net.ParseIP("172.31.240.10")}},
		}},
		Now:             func() time.Time { return *h.now },
		ProxySecret:     func(engagementID string) string { return "proxy-secret-" + engagementID },
		RTNetAdminToken: "rtnet-admin-token",
	}
	return ex, sb, guard, audit
}

func TestM6EngineGatewayApprovalEndToEnd(t *testing.T) {
	h := newHarness(t)
	m6SeedGatewayEngagement(t, h)
	ex, sb, guard, audit := m6NewGatewayExecutor(t, h)
	h.eng.Tools = ex

	plan := planJSON(t, []agents.PlanNode{{
		Title:           "Port scan the lab target",
		AgentRole:       agents.RoleRecon,
		Instructions:    "Scan 172.31.240.10:3000 with nmap",
		ToolIntent:      []string{"nmap_scan"},
		ExpectedOutput:  "open ports",
		SuccessCriteria: "scan completed",
	}})
	report := reportJSON(t, "scan complete", []string{"port 3000 open"}, nil, nil)
	reconCalls := 0
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RolePlanner:
			return gateway.CallResult{Text: plan}, nil
		case agents.RoleRecon:
			reconCalls++
			if reconCalls == 1 {
				return gateway.CallResult{ToolCalls: []providers.ToolCall{{
					ID: "m6-call-1", Name: "nmap_scan",
					Arguments: `{"targets":["172.31.240.10"],"ports":"3000"}`,
				}}}, nil
			}
			return gateway.CallResult{Text: report}, nil
		case agents.RoleReporter:
			return gateway.CallResult{Text: "# Report\n\nM6 gateway scan complete."}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "scan the lab target", "", "")
	require.NoError(t, err)
	job := h.claimJob("test-worker")
	require.NoError(t, h.eng.HandleJob(h.ctx, *job))
	h.requireRunStatus(run.ID, domain.RunPaused)

	approvals, err := h.st.ListApprovalsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, approvals, 1)
	approval := approvals[0]
	require.Equal(t, "high", approval.Risk)
	var proposed map[string]any
	require.NoError(t, json.Unmarshal([]byte(approval.ProposedActionJSON), &proposed))
	require.Equal(t, "nmap_scan", proposed["tool"])
	require.Equal(t, "gateway", proposed["network_mode"])
	require.Equal(t, "high", proposed["risk"])
	require.Equal(t, "recon", proposed["approval_class"])
	require.Equal(t, "rt-tools-apt:local", proposed["image"])
	require.Equal(t, "sha256:"+strings.Repeat("a", 64), proposed["image_id"])
	argv, ok := proposed["normalized_argv"].([]any)
	require.True(t, ok)
	require.Equal(t, []any{
		"/usr/bin/nmap", "-n", "-Pn", "-sT", "--reason", "-T3",
		"--max-retries", "2", "--host-timeout", "30s", "-oX", "-",
		"-p", "3000", "--", "172.31.240.10",
	}, argv)
	var caps map[string]any
	require.NoError(t, json.Unmarshal(mustMarshal(t, proposed["effective_l3_caps"]), &caps))
	require.Equal(t, float64(100), caps["packets_per_second"])
	require.Equal(t, float64(200), caps["packet_burst"])
	require.Equal(t, float64(60), caps["connections_per_minute"])
	require.Equal(t, float64(10), caps["connection_burst"])
	require.Equal(t, float64(2), caps["max_concurrent"])
	require.Equal(t, float64(60), caps["dns_queries_per_minute"])
	require.Equal(t, float64(10), caps["dns_burst"])
	l3, ok := proposed["l3_policy"].(map[string]any)
	require.True(t, ok)
	allow, ok := l3["allow"].([]any)
	require.True(t, ok)
	allowJSON := string(mustMarshal(t, allow))
	require.Contains(t, allowJSON, `"ip":"172.31.240.10"`)
	require.Contains(t, allowJSON, `"port":"3000"`)
	require.Contains(t, allowJSON, `"protocol":"tcp"`)

	// No container ran before approval.
	specs, tokens, l3Calls := sb.snapshot()
	require.Empty(t, specs)
	require.Equal(t, []string{"rtnet-admin-token"}, tokens)
	require.Equal(t, []string{testEngagementID}, l3Calls)
	require.Empty(t, guard.snapshotList())

	require.NoError(t, h.st.DecideApproval(h.ctx, approval.ID, domain.ApprovalApproved, "lab target approved", *h.now))
	_, err = h.enqueueResumeAndCheck(run.ID)
	require.NoError(t, err)
	resumeJob := h.claimJob("test-worker")
	require.Equal(t, JobKindResume, resumeJob.Kind)
	require.NoError(t, h.eng.HandleJob(h.ctx, *resumeJob))
	h.requireRunStatus(run.ID, domain.RunCompleted)

	specs, _, _ = sb.snapshot()
	require.Len(t, specs, 1)
	require.True(t, specs[0].Gateway)
	require.Equal(t, "rt-l3-eng-1", specs[0].NetworkName)
	require.Nil(t, specs[0].Env)
	require.Equal(t, "rt-tools-apt:local", specs[0].Image)
	for _, want := range []string{"-sT", "172.31.240.10", "3000"} {
		require.Contains(t, specs[0].Cmd, want)
	}
	require.NotContains(t, strings.Join(specs[0].Cmd, " "), "rtnet-admin-token")

	snaps := guard.snapshotList()
	require.Len(t, snaps, 1)
	pol, ok := snaps[0].Engagements[testEngagementID]
	require.True(t, ok)
	require.Equal(t, "rt-l3-eng-1", pol.SegmentName)
	require.Equal(t, "172.30.1.0/24", pol.SegmentCIDR)
	require.Contains(t, string(mustMarshal(t, pol.Allow)), `"ip":"172.31.240.10"`)
	require.Equal(t, 100, pol.Rate.PacketsPerSecond)
	require.Equal(t, 2, pol.Rate.MaxConcurrent)
	require.Equal(t, []int64{0}, audit.calls)

	events := h.events(run.ID)
	var flowEvents []domain.Event
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, "rtnet-admin-token")
		if ev.Kind == "network_flow_allowed" {
			flowEvents = append(flowEvents, ev)
		}
	}
	require.Len(t, flowEvents, 1)
	require.Contains(t, flowEvents[0].PayloadJSON, `"audit_seq":11`)
	require.Contains(t, flowEvents[0].PayloadJSON, `"dst_port":"3000"`)
	require.NoError(t, h.st.VerifyEventChain(h.ctx))

	// Cursor persisted so a restart does not re-drain the same audit entries.
	cursor, err := h.st.GetRTNetAuditCursor(h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Equal(t, int64(11), cursor)
}

func TestM6EngineRoleAllowlistRejectsControlPlaneRoles(t *testing.T) {
	for _, tool := range []string{"nmap_scan", "naabu_scan"} {
		for _, role := range []string{"planner", "reporter", "supervisor"} {
			for _, spec := range toolSpecsForRole(role) {
				require.NotEqual(t, tool, spec.Name, "%s must not be offered to %s", tool, role)
			}
		}
		offered := false
		for _, spec := range toolSpecsForRole("recon") {
			if spec.Name == tool {
				offered = true
			}
		}
		require.True(t, offered, "%s must be offered to recon", tool)
	}
}

func TestM6EngineGatewayDeniesBeforeContainerWhenL3Disabled(t *testing.T) {
	h := newHarness(t)
	m6SeedGatewayEngagement(t, h)
	ex, sb, _, _ := m6NewGatewayExecutor(t, h)
	h.eng.Tools = ex
	pol, err := h.st.GetEngagementPolicy(h.ctx, testEngagementID)
	require.NoError(t, err)
	pol.L3GatewayEnabled = false
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, *pol))

	run, node := m6SeedRunNode(t, h, agents.RoleRecon)
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, providers.ToolCall{
		ID: "call-disabled", Name: "nmap_scan", Arguments: `{"targets":["172.31.240.10"],"ports":"3000"}`,
	}, "", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, outcome.Status)
	require.Contains(t, outcome.Error, "L3 gateway is disabled")
	specs, _, _ := sb.snapshot()
	require.Empty(t, specs, "no container may run when the L3 gateway is disabled")
}

// m6SeedRunNode creates a minimal run/node pair for direct worker calls.
func m6SeedRunNode(t *testing.T, h *harness, role string) (*domain.Run, *domain.Node) {
	t.Helper()
	run := &domain.Run{
		ID: "run-m6-direct", EngagementID: testEngagementID, Goal: "m6 direct",
		Status: domain.RunRunning, CreatedAt: *h.now,
	}
	require.NoError(t, h.st.CreateRun(h.ctx, *run))
	node := &domain.Node{
		ID: "node-m6-direct", RunID: run.ID, Type: domain.NodeAgent, AgentRole: role,
		Title: "m6 direct", Status: domain.NodeRunning, CreatedAt: *h.now, UpdatedAt: *h.now,
	}
	require.NoError(t, h.st.CreateNode(h.ctx, *node))
	return run, node
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	return raw
}
