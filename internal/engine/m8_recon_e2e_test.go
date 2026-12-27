package engine

// M8 Task 9 engine integration tests. They drive the real engine worker with a
// fake LLM gateway, the real toolexec.Executor, fake sandbox/rtguard and a real
// rtnet AdminClient/AdminHandler (segment policy push + AuditSince drain) so
// the M8 recon pack, OSINT provider tool, gateway segments and approval cycle
// are exercised end to end without Docker or any real Internet egress.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/intel"
	"pwnix/internal/osinttools"
	"pwnix/internal/providers"
	"pwnix/internal/rtguard"
	"pwnix/internal/rtnet"
	"pwnix/internal/sandbox"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/toolexec"
	"pwnix/internal/tor"
)

func m8Fixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "toolexec", "testdata", "recon", name))
	require.NoError(t, err)
	return data
}

// m8SeedEngagement seeds the M8 recon engagement policy, explicit port-53
// scope rules, assets and a sole L3 segment (segA) on the engine harness.
func m8SeedEngagement(t *testing.T, h *harness, mutate func(*domain.EngagementPolicy)) {
	t.Helper()
	h.seedEngagement()
	now := *h.now
	pol := domain.EngagementPolicy{
		EngagementID: testEngagementID,
		ApprovalMode: domain.ApprovalModeRiskBased,
		PassiveSourcesEnabled: []string{
			"subfinder", "gau", "dnsx",
			"osint:crtsh", "osint:urlscan", "osint:shodan",
		},
		AllowedPacksTools:   []string{"web-mvp", "recon-ext"},
		MaxRatePerMin:       120,
		DefaultBudgetTokens: 100000,
		L3GatewayEnabled:    true,
		UpdatedAt:           now,
	}
	if mutate != nil {
		mutate(&pol)
	}
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, pol))
	for _, rule := range []domain.ScopeRule{
		{ID: "m8-scope-domain", EngagementID: testEngagementID, Type: domain.ScopeDomain, Value: "example.com", CreatedAt: now},
		{ID: "m8-scope-domain-53", EngagementID: testEngagementID, Type: domain.ScopeDomain, Value: "example.com", Ports: "53", CreatedAt: now},
		{ID: "m8-scope-ns-53", EngagementID: testEngagementID, Type: domain.ScopeIP, Value: "198.51.100.53", Ports: "53", CreatedAt: now},
	} {
		require.NoError(t, h.st.AddScopeRule(h.ctx, rule))
	}
	require.NoError(t, h.st.CreateSegment(h.ctx, domain.Segment{
		ID: "segA", EngagementID: testEngagementID, Name: "web",
		Zone: domain.ZoneInternal, CIDR: "10.10.0.0/24", Profile: domain.SegmentProfileL3,
		CreatedAt: now, UpdatedAt: now,
	}))
	for _, asset := range []domain.Asset{
		{ID: "m8-asset-app", EngagementID: testEngagementID, Kind: domain.AssetHost, Name: "app.example.com", Hostname: "app.example.com", IP: "203.0.113.10", SegmentID: "segA", CreatedAt: now, UpdatedAt: now},
		{ID: "m8-asset-www", EngagementID: testEngagementID, Kind: domain.AssetHost, Name: "www.example.com", Hostname: "www.example.com", IP: "203.0.113.11", SegmentID: "segA", CreatedAt: now, UpdatedAt: now},
	} {
		require.NoError(t, h.st.CreateAsset(h.ctx, asset))
	}
	rates := m6RateSettings()
	rates.UpdatedAt = now
	rates.UpdatedBy = "test"
	require.NoError(t, h.st.UpsertRateLimitSettings(h.ctx, rates))
}

type m8AdminState struct {
	mu      sync.Mutex
	current rtnet.PolicySnapshot
	pushes  int
}

func (s *m8AdminState) snapshot() rtnet.PolicySnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current
}

func (s *m8AdminState) pushCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pushes
}

type m8FakeGuard struct {
	mu        sync.Mutex
	snaps     []rtguard.PolicySnapshot
	anonymity map[string]rtguard.AnonymityProfile
	anonReq   map[string]bool
}

func (f *m8FakeGuard) PushPolicy(_ context.Context, snap rtguard.PolicySnapshot) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.snaps = append(f.snaps, snap)
	return snap.Version, nil
}

func (f *m8FakeGuard) PushAnonymity(_ context.Context, engagementID string, profile rtguard.AnonymityProfile, require bool) error {
	if err := profile.Validate(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.anonymity == nil {
		f.anonymity = map[string]rtguard.AnonymityProfile{}
	}
	if f.anonReq == nil {
		f.anonReq = map[string]bool{}
	}
	f.anonymity[engagementID] = profile
	f.anonReq[engagementID] = require
	return nil
}

func (f *m8FakeGuard) anonymityFor(engagementID string) (rtguard.AnonymityProfile, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.anonymity[engagementID]
	return p, f.anonReq[engagementID]
}

func (f *m8FakeGuard) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.snaps)
}

type m8TorProvider struct{}

func (m8TorProvider) EnsureTor(context.Context, string) (sandbox.TorEndpoint, error) {
	return sandbox.TorEndpoint{
		SOCKSAddr: "172.28.0.2:9050",
		DNSAddr:   "172.28.0.2:5353",
	}, nil
}

type m8L3Provisioner struct {
	mu    sync.Mutex
	calls []string
}

func (p *m8L3Provisioner) EnsureL3Network(ctx context.Context, st *store.Store, engagementID, segmentID string) (sandbox.L3NetworkInfo, error) {
	seg, err := st.GetSegment(ctx, segmentID)
	if err != nil {
		return sandbox.L3NetworkInfo{}, fmt.Errorf("load segment %q: %w", segmentID, err)
	}
	if seg.EngagementID != engagementID {
		return sandbox.L3NetworkInfo{}, fmt.Errorf("segment %q belongs to engagement %q, not %q", segmentID, seg.EngagementID, engagementID)
	}
	p.mu.Lock()
	p.calls = append(p.calls, engagementID+"/"+segmentID)
	p.mu.Unlock()
	return sandbox.L3NetworkInfo{
		EngagementID: engagementID,
		Name:         "rt-l3-" + engagementID + "-" + segmentID,
		SegmentName:  seg.Name,
		SegmentID:    seg.ID,
		SegmentCIDR:  seg.CIDR,
		GatewayIP:    "10.10.0.1",
		DNSIP:        "10.10.0.2",
	}, nil
}

func (p *m8L3Provisioner) callList() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.calls...)
}

type m8ReconSandbox struct {
	*m6FakeSandbox
	outputs map[string][]byte
	onRun   func(spec sandbox.ToolRunSpec)
}

func (s *m8ReconSandbox) RunTool(_ context.Context, spec sandbox.ToolRunSpec) (sandbox.ToolRunResult, error) {
	s.mu.Lock()
	s.runSpecs = append(s.runSpecs, spec)
	s.mu.Unlock()
	if s.onRun != nil {
		s.onRun(spec)
	}
	base := "unknown"
	if len(spec.Cmd) > 0 {
		base = filepath.Base(spec.Cmd[0])
	}
	out := s.outputs[base]
	if out == nil {
		out = []byte("{}")
	}
	res := sandbox.ToolRunResult{
		ContainerID: "cid-m8-" + base, ExitCode: 0, Stdout: out,
	}
	if base == "ffuf" {
		res.CollectedFiles = []sandbox.CollectedFile{{
			Path: "/work/out/ffuf.json", Data: out,
		}}
	}
	return res, nil
}

func (s *m8ReconSandbox) snapshotSpecs() []sandbox.ToolRunSpec {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]sandbox.ToolRunSpec(nil), s.runSpecs...)
}

type m8MapDataStager map[string][]byte

func (s m8MapDataStager) StageDataset(_ context.Context, id string) ([]byte, error) {
	data, ok := s[id]
	if !ok {
		return nil, fmt.Errorf("unknown dataset %q", id)
	}
	return append([]byte(nil), data...), nil
}

type m8Env struct {
	h       *harness
	ex      *toolexec.Executor
	sb      *m8ReconSandbox
	prov    *m8L3Provisioner
	admin   *m8AdminState
	guard   *m8FakeGuard
	ring    *rtnet.AuditRing
	art     *artifacts.Store
	cleanup func()
}

func m8NewEnv(t *testing.T, h *harness, outputs map[string][]byte) *m8Env {
	t.Helper()
	art := &artifacts.Store{
		Records: h.st,
		Dir:     filepath.Join(t.TempDir(), "artifacts"),
		Now:     func() time.Time { return *h.now },
	}
	sb := &m8ReconSandbox{
		m6FakeSandbox: &m6FakeSandbox{l3: sandbox.L3NetworkInfo{
			EngagementID: testEngagementID, Name: "rt-l3-eng-1-segA",
			SegmentName: "web", SegmentID: "segA", SegmentCIDR: "10.10.0.0/24",
			GatewayIP: "10.10.0.1", DNSIP: "10.10.0.2",
		}},
		outputs: outputs,
	}
	prov := &m8L3Provisioner{}
	admin := &m8AdminState{current: rtnet.PolicySnapshot{
		Version: 1,
		Engagements: map[string]rtnet.EngagementNetPolicy{
			"eng-other": {
				SegmentName: "rt-l3-engother", SegmentID: "seg-other", SegmentCIDR: "10.20.0.0/24",
				Allow: []rtnet.AllowRule{{IP: "10.20.0.5", Port: "443", Protocol: "tcp"}},
				Rate: rtnet.RatePolicy{
					PacketsPerSecond: 100, PacketBurst: 200,
					ConnectionsPerMinute: 60, ConnectionBurst: 10, MaxConcurrent: 2,
				},
			},
		},
	}}
	ring := rtnet.NewAuditRing(256)
	handler := rtnet.NewAdminHandler("m8-segment-admin-token",
		func() rtnet.PolicySnapshot { return admin.snapshot() },
		func(next rtnet.PolicySnapshot) error {
			admin.mu.Lock()
			defer admin.mu.Unlock()
			admin.pushes++
			admin.current = next
			return nil
		},
		rtnet.AdminOptions{Now: func() time.Time { return *h.now }, Audit: ring},
	)
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	client := rtnet.NewAdminClient(srv.URL, "m8-segment-admin-token", srv.Client())
	resolver := &m6FakeResolver{ips: map[string][]net.IPAddr{
		"a.example.com": {{IP: net.ParseIP("203.0.113.10")}},
		"b.example.com": {{IP: net.ParseIP("203.0.113.11")}},
	}}
	l3 := &toolexec.L3Gateway{
		Store: h.st, Provisioner: prov, Client: client, Resolver: resolver,
		Now: func() time.Time { return *h.now }, Events: h.st,
	}
	guard := &m8FakeGuard{}
	sealer, err := secrets.New(bytes.Repeat([]byte{0x42}, 32))
	require.NoError(t, err)
	profiles := &tor.ProfileService{Store: h.st, Sealer: sealer, Now: func() time.Time { return *h.now }}
	_, err = profiles.Ensure(h.ctx, testEngagementID)
	require.NoError(t, err)
	ex := &toolexec.Executor{
		Store:           h.st,
		Artifacts:       art,
		Sandbox:         sb,
		Guard:           guard,
		Profiles:        profiles,
		TorProvider:     m8TorProvider{},
		NetGuard:        client,
		NetAudit:        client,
		AuditStore:      h.st,
		L3:              l3,
		Resolver:        resolver,
		Now:             func() time.Time { return *h.now },
		ProxySecret:     func(engagementID string) string { return "proxy-secret-" + engagementID },
		RTNetAdminToken: "m8-rtnet-admin-token",
		DataStager:      m8MapDataStager{"dir-small": []byte("admin\nsecret\n")},
	}
	return &m8Env{h: h, ex: ex, sb: sb, prov: prov, admin: admin, guard: guard, ring: ring, art: art}
}

func m8ReconOutputs(t *testing.T) map[string][]byte {
	t.Helper()
	return map[string][]byte{
		"subfinder": m8Fixture(t, "subfinder.jsonl"),
		"dnsx":      m8Fixture(t, "dnsx.jsonl"),
		"httpx":     m8Fixture(t, "httpx.jsonl"),
		"katana":    m8Fixture(t, "katana.jsonl"),
		"gau":       m8Fixture(t, "gau.jsonl"),
		"ffuf":      m8Fixture(t, "ffuf.json"),
		"nuclei":    m8Fixture(t, "nuclei.jsonl"),
		"sqlmap":    m8Fixture(t, "sqlmap.txt"),
		"dig":       m8Fixture(t, "dig-axfr.txt"),
		"tshark":    m8Fixture(t, "tshark.json"),
	}
}

func m8FlattenMessages(req gateway.CallRequest) string {
	var b strings.Builder
	b.WriteString(req.Req.System)
	for _, m := range req.Req.Messages {
		for _, part := range m.Content {
			b.WriteString("\n")
			b.WriteString(part.Text)
			b.WriteString(part.Output)
		}
	}
	return b.String()
}

func m8RunApproved(t *testing.T, h *harness, role, tool, args string) (agents.ToolCallOutcome, *domain.Run, *domain.Node) {
	t.Helper()
	run, node := newInternalRunNode(h, role)
	call := providers.ToolCall{ID: "call-" + tool, Name: tool, Arguments: args}
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
	require.NoError(t, err)
	if outcome.Status == agents.ToolStatusNeedsApproval {
		require.NotEmpty(t, outcome.ApprovalID)
		apr, gerr := h.st.GetApproval(h.ctx, outcome.ApprovalID)
		require.NoError(t, gerr)
		require.Equal(t, domain.ApprovalPending, apr.Status)
		require.NoError(t, h.st.DecideApproval(h.ctx, apr.ID, domain.ApprovalApproved, "approved in test", *h.now))
		outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, call, apr.ID)
		require.NoError(t, err)
	}
	return outcome, run, node
}

func TestM8ReconEngineE2EPlannerInventoryAndApprovalResume(t *testing.T) {
	h := newHarness(t)
	m8SeedEngagement(t, h, nil)
	env := m8NewEnv(t, h, m8ReconOutputs(t))
	h.eng.Tools = env.ex

	plan := planJSON(t, []agents.PlanNode{
		{
			Title: "Passive subdomain recon", AgentRole: agents.RoleRecon,
			Instructions: "Enumerate subdomains of example.com", ToolIntent: []string{"subfinder"},
			ExpectedOutput: "subdomains", SuccessCriteria: "subdomain list collected",
		},
		{
			Title: "Active HTTP probe", AgentRole: agents.RoleRecon,
			Instructions: "Probe app.example.com over HTTP", ToolIntent: []string{"httpx"},
			ExpectedOutput: "http results", SuccessCriteria: "HTTP probe complete",
			DependsOnNodeIDs: []string{"Passive subdomain recon"},
		},
	})
	reconCalls := 0
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RolePlanner:
			return gateway.CallResult{Text: plan}, nil
		case agents.RoleRecon:
			reconCalls++
			switch reconCalls {
			case 1:
				return gateway.CallResult{ToolCalls: []providers.ToolCall{{
					ID: "m8-call-subfinder", Name: "subfinder", Arguments: `{"domain":"example.com"}`,
				}}}, nil
			case 2:
				return gateway.CallResult{Text: reportJSON(t, "subdomain recon done", []string{"api.example.com discovered"}, nil, nil)}, nil
			case 3:
				return gateway.CallResult{ToolCalls: []providers.ToolCall{{
					ID: "m8-call-httpx", Name: "httpx", Arguments: `{"targets":["app.example.com"]}`,
				}}}, nil
			default:
				return gateway.CallResult{Text: reportJSON(t, "http probe done", []string{"200 app.example.com"}, nil, nil)}, nil
			}
		case agents.RoleReporter:
			return gateway.CallResult{Text: "# Report\n\nM8 recon e2e complete."}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "recon example.com", "", "")
	require.NoError(t, err)
	job := h.claimJob("test-worker")
	require.NoError(t, h.eng.HandleJob(h.ctx, *job))
	h.requireRunStatus(run.ID, domain.RunPaused)

	// The planner prompt is generated from the live callable inventory.
	calls := h.gw.snapshot()
	require.NotEmpty(t, calls)
	require.Equal(t, agents.RolePlanner, calls[0].AgentRole)
	prompt := m8FlattenMessages(calls[0])
	require.Contains(t, prompt, "Available tools")
	for _, want := range []string{
		"subfinder", "dnsx", "httpx", "katana", "gau",
		"pcap_analyze", "ffuf", "nuclei", "sqlmap", "dns_axfr",
		"osint_lookup", "payload_lookup", "source_search",
		"Gadget/exploit chain", "Supervisor context",
	} {
		require.Contains(t, prompt, want, "planner prompt missing %q", want)
	}
	require.NotContains(t, prompt, "cve_bin_scan", "planner prompt must not advertise the skipped cve_bin_scan tool")

	// The run paused waiting for the httpx approval; only subfinder ran and it
	// used the research network (no target proxy).
	specs := env.sb.snapshotSpecs()
	require.Len(t, specs, 1)
	require.Equal(t, "pwnix-eng-1", specs[0].NetworkName)
	require.NotEmpty(t, specs[0].ProxyURL)
	require.Empty(t, env.admin.snapshot().Engagements[testEngagementID].SegmentID)

	approvals, err := h.st.ListApprovalsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, approvals, 1)
	approval := approvals[0]
	require.Equal(t, "medium", approval.Risk)
	require.NotContains(t, approval.ProposedActionJSON, "proxy-secret")
	require.Contains(t, approval.ProposedActionJSON, `"tool":"httpx"`)

	require.NoError(t, h.st.DecideApproval(h.ctx, approval.ID, domain.ApprovalApproved, "approved test probe", *h.now))
	_, err = h.enqueueResumeAndCheck(run.ID)
	require.NoError(t, err)
	resumeJob := h.claimJob("test-worker")
	require.Equal(t, JobKindResume, resumeJob.Kind)
	require.NoError(t, h.eng.HandleJob(h.ctx, *resumeJob))
	h.requireRunStatus(run.ID, domain.RunCompleted)

	specs = env.sb.snapshotSpecs()
	require.Len(t, specs, 2)
	require.Equal(t, "rt-egress-eng-1", specs[1].NetworkName)
	require.Equal(t, "http://proxy-eng-1:8080", specs[1].ProxyURL)

	for _, ev := range h.events(run.ID) {
		require.NotContains(t, ev.PayloadJSON, "proxy-secret", "event %s leaked the proxy secret", ev.Kind)
		require.NotContains(t, ev.PayloadJSON, "m8-segment-admin-token")
		require.NotContains(t, ev.PayloadJSON, "m8-rtnet-admin-token")
	}
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestM8ReconEngineE2EAllReconToolsThroughWorker(t *testing.T) {
	t.Run("subfinder research proxy", func(t *testing.T) {
		h := newHarness(t)
		m8SeedEngagement(t, h, nil)
		env := m8NewEnv(t, h, m8ReconOutputs(t))
		h.eng.Tools = env.ex
		outcome, _, _ := m8RunApproved(t, h, agents.RoleRecon, "subfinder", `{"domain":"example.com"}`)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		require.Contains(t, outcome.Output, `"parser":"subfinder-jsonl"`)
		require.Contains(t, outcome.Output, "api.example.com")
		require.Len(t, env.sb.snapshotSpecs(), 1)
		require.Equal(t, "pwnix-eng-1", env.sb.snapshotSpecs()[0].NetworkName)
		require.Equal(t, "http://research-eng-1:8080", env.sb.snapshotSpecs()[0].ProxyURL)
		require.Equal(t, []string{"127.0.0.1"}, env.sb.snapshotSpecs()[0].DNS)
		anon, required := env.guard.anonymityFor(testEngagementID)
		require.True(t, required, "production research tool must pin require_anonymity")
		require.True(t, anon.Enabled)
		require.Equal(t, "172.28.0.2:9050", anon.SocksAddr)
	})

	t.Run("dnsx gateway multi-domain with audit drain", func(t *testing.T) {
		h := newHarness(t)
		m8SeedEngagement(t, h, nil)
		env := m8NewEnv(t, h, m8ReconOutputs(t))
		h.eng.Tools = env.ex
		env.sb.onRun = func(spec sandbox.ToolRunSpec) {
			if spec.Gateway {
				env.ring.Append(rtnet.AuditEntry{
					EngagementID: testEngagementID, Segment: "web",
					DstIP: "203.0.113.10", DstPort: "53", Protocol: "udp",
					Action: "allow", Reason: "allow_rule", Rule: "203.0.113.10|udp|53", Packets: 2, Bytes: 120,
				})
			}
		}
		outcome, run, _ := m8RunApproved(t, h, agents.RoleRecon, "dnsx", `{"domains":["a.example.com","b.example.com"],"record_types":["A"]}`)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		require.Contains(t, outcome.Output, `"parser":"dnsx-jsonl"`)

		specs := env.sb.snapshotSpecs()
		require.Len(t, specs, 1)
		require.True(t, specs[0].Gateway)
		require.Equal(t, "rt-l3-eng-1-segA", specs[0].NetworkName)
		require.Empty(t, specs[0].ProxyURL)

		require.Equal(t, 1, env.admin.pushCount())
		snap := env.admin.snapshot()
		eng := snap.Engagements[testEngagementID]
		require.Equal(t, "segA", eng.SegmentID)
		require.Contains(t, eng.DNSAllow, "a.example.com")
		require.Contains(t, eng.DNSAllow, "b.example.com")
		require.Len(t, eng.Allow, 4)
		require.Equal(t, "seg-other", snap.Engagements["eng-other"].SegmentID)

		events := h.events(run.ID)
		var flowAllowed bool
		for _, ev := range events {
			if ev.Kind == "network_flow_allowed" {
				flowAllowed = true
				require.Contains(t, ev.PayloadJSON, `"dst_port":"53"`)
			}
			require.NotContains(t, ev.PayloadJSON, "m8-segment-admin-token")
		}
		require.True(t, flowAllowed, "AuditSince drain must persist the gateway flow event")
	})

	t.Run("dns_axfr gateway nameserver port 53", func(t *testing.T) {
		h := newHarness(t)
		m8SeedEngagement(t, h, nil)
		env := m8NewEnv(t, h, m8ReconOutputs(t))
		h.eng.Tools = env.ex
		outcome, _, _ := m8RunApproved(t, h, agents.RoleRecon, "dns_axfr", `{"domain":"example.com","nameserver":"198.51.100.53"}`)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		require.Contains(t, outcome.Output, `"zone_transfer":true`)
		require.Contains(t, outcome.Output, `"nameserver":"198.51.100.53"`)
		snap := env.admin.snapshot()
		eng := snap.Engagements[testEngagementID]
		require.Equal(t, []rtnet.AllowRule{{IP: "198.51.100.53", Port: "53", Protocol: "tcp"}}, eng.Allow)
		require.Empty(t, eng.DNSAllow)
	})

	t.Run("httpx proxy approval", func(t *testing.T) {
		h := newHarness(t)
		m8SeedEngagement(t, h, nil)
		env := m8NewEnv(t, h, m8ReconOutputs(t))
		h.eng.Tools = env.ex
		outcome, _, _ := m8RunApproved(t, h, agents.RoleRecon, "httpx", `{"targets":["app.example.com"]}`)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		require.Contains(t, outcome.Output, `"parser":"httpx-jsonl"`)
		specs := env.sb.snapshotSpecs()
		require.Len(t, specs, 1)
		require.Equal(t, "rt-egress-eng-1", specs[0].NetworkName)
		require.Equal(t, "http://proxy-eng-1:8080", specs[0].ProxyURL)
	})

	t.Run("katana output scope filtering", func(t *testing.T) {
		h := newHarness(t)
		m8SeedEngagement(t, h, nil)
		env := m8NewEnv(t, h, m8ReconOutputs(t))
		h.eng.Tools = env.ex
		outcome, _, _ := m8RunApproved(t, h, agents.RoleRecon, "katana", `{"urls":["https://app.example.com/"]}`)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		require.Contains(t, outcome.Output, `"parser":"katana-jsonl"`)
		require.Contains(t, outcome.Output, `"filtered_out":2`)
		require.NotContains(t, outcome.Output, "out.example.net")
		require.NotContains(t, outcome.Output, "127.0.0.1")
	})

	t.Run("gau research output scope filtering", func(t *testing.T) {
		h := newHarness(t)
		m8SeedEngagement(t, h, nil)
		env := m8NewEnv(t, h, m8ReconOutputs(t))
		h.eng.Tools = env.ex
		outcome, _, _ := m8RunApproved(t, h, agents.RoleRecon, "gau", `{"domain":"example.com"}`)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		require.Contains(t, outcome.Output, `"parser":"gau-jsonl"`)
		require.Contains(t, outcome.Output, `"filtered_out":1`)
		require.NotContains(t, outcome.Output, "out.example.net")
	})

	t.Run("ffuf approval data staging and collected file parser", func(t *testing.T) {
		h := newHarness(t)
		m8SeedEngagement(t, h, nil)
		env := m8NewEnv(t, h, m8ReconOutputs(t))
		h.eng.Tools = env.ex
		outcome, _, _ := m8RunApproved(t, h, agents.RoleExploit, "ffuf", `{"url_template":"https://app.example.com/FUZZ","wordlist_id":"dir-small"}`)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		require.Contains(t, outcome.Output, `"parser":"ffuf-json"`)
		require.Contains(t, outcome.Output, "https://app.example.com/admin")
		specs := env.sb.snapshotSpecs()
		require.Len(t, specs, 1)
		require.Equal(t, []byte("admin\nsecret\n"), specs[0].ReadOnlyFiles["/work/data/dir-small"])
		require.Contains(t, specs[0].CollectFiles, "/work/out/ffuf.json")
		require.Contains(t, specs[0].Cmd, "/usr/local/bin/ffuf")
	})

	t.Run("nuclei approval staged targets and curated flags", func(t *testing.T) {
		h := newHarness(t)
		m8SeedEngagement(t, h, nil)
		env := m8NewEnv(t, h, m8ReconOutputs(t))
		h.eng.Tools = env.ex
		outcome, _, _ := m8RunApproved(t, h, agents.RoleExploit, "nuclei", `{"targets":["app.example.com"],"template_group_ids":["takeover"]}`)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		require.Contains(t, outcome.Output, `"parser":"nuclei-jsonl"`)
		require.Contains(t, outcome.Output, "aftership-takeover")
		specs := env.sb.snapshotSpecs()
		require.Len(t, specs, 1)
		require.Equal(t, "app.example.com\n", string(specs[0].ReadOnlyFiles["/work/input/targets.txt"]))
		joined := strings.Join(specs[0].Cmd, " ")
		for _, want := range []string{"-no-interactsh", "-duc", "-ni", "/opt/rt-nuclei-templates/takeover"} {
			require.Contains(t, joined, want)
		}
	})

	t.Run("sqlmap approval redacted placeholder and GPL image", func(t *testing.T) {
		h := newHarness(t)
		m8SeedEngagement(t, h, nil)
		env := m8NewEnv(t, h, m8ReconOutputs(t))
		h.eng.Tools = env.ex
		args := `{"url":"https://app.example.com/item?id=1"}`
		outcome, run, _ := m8RunApproved(t, h, agents.RoleExploit, "sqlmap", args)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		require.Contains(t, outcome.Output, `"parser":"sqlmap-text"`)
		specs := env.sb.snapshotSpecs()
		require.Len(t, specs, 1)
		require.Equal(t, "pwnix-tools-web-gpl:local", specs[0].Image)
		require.Contains(t, strings.Join(specs[0].Cmd, " "), "--proxy=http://proxy-eng-1:8080")
		invocations, err := h.st.ListToolInvocationsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Len(t, invocations, 1)
		require.Contains(t, invocations[0].NormalizedArgvJSON, "--proxy=<redacted>")
		require.NotContains(t, invocations[0].NormalizedArgvJSON, "proxy-secret")
	})

	t.Run("pcap_analyze offline artifact analysis", func(t *testing.T) {
		h := newHarness(t)
		m8SeedEngagement(t, h, nil)
		env := m8NewEnv(t, h, m8ReconOutputs(t))
		h.eng.Tools = env.ex
		art, err := env.art.Put(h.ctx, "run-pcap", "recon-test:pcap", domain.ArtifactUntrusted, "application/vnd.tcpdump.pcap", m8Fixture(t, "sample.pcap"))
		require.NoError(t, err)
		args := fmt.Sprintf(`{"input_artifact_id":%q}`, art.ID)
		outcome, _, _ := m8RunApproved(t, h, agents.RoleRecon, "pcap_analyze", args)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		require.Contains(t, outcome.Output, `"packet_count":4`)
		specs := env.sb.snapshotSpecs()
		require.Len(t, specs, 1)
		require.True(t, specs[0].Offline)
		require.Empty(t, specs[0].ProxyURL)
		require.Equal(t, "rt-offline-eng-1", specs[0].NetworkName)
	})

	t.Run("osint_lookup approval audit and cached/stale flags", func(t *testing.T) {
		h := newHarness(t)
		m8SeedEngagement(t, h, nil)
		env := m8NewEnv(t, h, m8ReconOutputs(t))
		h.eng.Tools = env.ex
		fake := &fakeEngineOSINT{res: intel.OSINTResult{
			Provider: "crtsh", Domain: "example.com",
			Records: []intel.OSINTRecord{{Host: "api.example.com", Source: "crtsh"}},
			Total:   1,
			Cached:  true, Stale: true,
			Citation:  intel.Citation{Source: "osint:crtsh", URL: "https://crt.sh", LicenseNote: "CT"},
			QueriedAt: *h.now,
		}}
		h.eng.OSINT = &osinttools.Service{Intel: fake, Store: h.st, Now: func() time.Time { return *h.now }}
		outcome, run, _ := m8RunApproved(t, h, agents.RoleAnalyst, "osint_lookup", `{"provider":"crtsh","domain":"example.com"}`)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		require.Contains(t, outcome.Output, `"cached":true`)
		require.Contains(t, outcome.Output, "api.example.com")
		require.Empty(t, env.sb.snapshotSpecs(), "internal osint_lookup must never touch the sandbox")

		var requested, completed bool
		for _, ev := range h.events(run.ID) {
			switch ev.Kind {
			case "osint_lookup_requested":
				requested = true
				require.Contains(t, ev.PayloadJSON, `"provider":"crtsh"`)
				require.Contains(t, ev.PayloadJSON, `"domain":"example.com"`)
			case "osint_lookup_completed":
				completed = true
				require.Contains(t, ev.PayloadJSON, `"cached":true`)
				require.Contains(t, ev.PayloadJSON, `"stale":true`)
			}
		}
		require.True(t, requested)
		require.True(t, completed)
	})
}

func TestM8ReconEngineRoleAllowlistRejectsWrongRoles(t *testing.T) {
	// Control-plane roles are never offered M8 manifests.
	for _, role := range []string{agents.RolePlanner, agents.RoleReporter, agents.RoleSupervisor} {
		for _, spec := range toolSpecsForRole(role) {
			for _, tool := range []string{"subfinder", "dnsx", "httpx", "katana", "gau", "ffuf", "nuclei", "sqlmap", "dns_axfr", "pcap_analyze"} {
				require.NotEqual(t, tool, spec.Name, "%s must not be offered to %s", tool, role)
			}
		}
	}
	// Passive tools go to recon/analyst; intrusive tools go to exploit/verifier.
	offered := func(role, tool string) bool {
		for _, spec := range toolSpecsForRole(role) {
			if spec.Name == tool {
				return true
			}
		}
		return false
	}
	for _, tool := range []string{"subfinder", "dnsx", "httpx", "katana", "gau"} {
		require.True(t, offered(agents.RoleRecon, tool), "recon must see %s", tool)
		require.True(t, offered(agents.RoleAnalyst, tool), "analyst must see %s", tool)
		require.False(t, offered(agents.RoleExploit, tool), "exploit must not see %s", tool)
	}
	for _, tool := range []string{"ffuf", "nuclei", "sqlmap"} {
		require.True(t, offered(agents.RoleExploit, tool), "exploit must see %s", tool)
		require.True(t, offered(agents.RoleVerifier, tool), "verifier must see %s", tool)
		require.False(t, offered(agents.RoleAnalyst, tool), "analyst must not see %s", tool)
	}
	// Dispatch-time enforcement denies control-plane and wrong worker roles
	// before any approval, policy or sandbox work.
	roles := []struct {
		role string
		tool string
		args string
	}{
		{agents.RolePlanner, "subfinder", `{"domain":"example.com"}`},
		{agents.RoleReporter, "httpx", `{"targets":["app.example.com"]}`},
		{agents.RoleSupervisor, "nuclei", `{"targets":["app.example.com"],"template_group_ids":["takeover"]}`},
		{agents.RoleAnalyst, "sqlmap", `{"url":"https://app.example.com/item?id=1"}`},
		{agents.RoleRecon, "ffuf", `{"url_template":"https://app.example.com/FUZZ","wordlist_id":"dir-small"}`},
		{agents.RoleExploit, "subfinder", `{"domain":"example.com"}`},
	}
	for _, tc := range roles {
		t.Run(tc.role+"-"+tc.tool, func(t *testing.T) {
			h := newHarness(t)
			m8SeedEngagement(t, h, nil)
			env := m8NewEnv(t, h, m8ReconOutputs(t))
			h.eng.Tools = env.ex
			run, node := newInternalRunNode(h, tc.role)
			call := providers.ToolCall{ID: "call-role", Name: tc.tool, Arguments: tc.args}
			outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
			require.NoError(t, err)
			require.Equal(t, agents.ToolStatusDenied, outcome.Status)
			require.Contains(t, outcome.Error, "not allowed for role")
			require.Empty(t, env.sb.snapshotSpecs(), "no container may run for a denied role")
			approvals, aerr := h.st.ListApprovalsByRun(h.ctx, run.ID)
			require.NoError(t, aerr)
			require.Empty(t, approvals, "no approval may be created for a denied role")
		})
	}
}

func TestM8ReconGatewaySegmentsMultiEngagementE2E(t *testing.T) {
	h := newHarness(t)
	m8SeedEngagement(t, h, nil)
	now := *h.now
	// Second segment on eng-1 and a second engagement with its own segA.
	require.NoError(t, h.st.CreateSegment(h.ctx, domain.Segment{
		ID: "segB", EngagementID: testEngagementID, Name: "sub",
		Zone: domain.ZoneInternal, CIDR: "10.11.0.0/24", Profile: domain.SegmentProfileL3,
		CreatedAt: now, UpdatedAt: now,
	}))
	const secondEng = "eng-2"
	require.NoError(t, h.st.CreateEngagement(h.ctx, domain.Engagement{
		ID: secondEng, Name: "Second Engagement", Client: "Acme", ContractRef: "C-2",
		AuthorizedBy: "Operator", Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, domain.EngagementPolicy{
		EngagementID: secondEng, ApprovalMode: domain.ApprovalModeRiskBased,
		PassiveSourcesEnabled: []string{"dnsx"}, AllowedPacksTools: []string{"web-mvp", "recon-ext"},
		L3GatewayEnabled: true, DefaultBudgetTokens: 100000, UpdatedAt: now,
	}))
	require.NoError(t, h.st.AddScopeRule(h.ctx, domain.ScopeRule{
		ID: "m8-eng2-domain-53", EngagementID: secondEng, Type: domain.ScopeDomain,
		Value: "example.com", Ports: "53", CreatedAt: now,
	}))
	// segments.id is a global primary key, so the second engagement's segA
	// uses a distinct key with the same segment name.
	const secondSeg = "eng2-segA"
	require.NoError(t, h.st.CreateSegment(h.ctx, domain.Segment{
		ID: secondSeg, EngagementID: secondEng, Name: "web2",
		Zone: domain.ZoneInternal, CIDR: "10.30.0.0/24", Profile: domain.SegmentProfileL3,
		CreatedAt: now, UpdatedAt: now,
	}))

	env := m8NewEnv(t, h, m8ReconOutputs(t))
	eng1, err := h.st.GetEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	pol1, err := h.st.GetEngagementPolicy(h.ctx, testEngagementID)
	require.NoError(t, err)
	rules1, err := h.st.ListScopeRules(h.ctx, testEngagementID)
	require.NoError(t, err)
	eng2, err := h.st.GetEngagement(h.ctx, secondEng)
	require.NoError(t, err)
	pol2, err := h.st.GetEngagementPolicy(h.ctx, secondEng)
	require.NoError(t, err)
	rules2, err := h.st.ListScopeRules(h.ctx, secondEng)
	require.NoError(t, err)
	mkReq := func(eng domain.Engagement, pol domain.EngagementPolicy, rules []domain.ScopeRule, runID, segment, tool, args string) toolexec.ExecuteRequest {
		return toolexec.ExecuteRequest{
			Engagement: eng, Policy: pol, ScopeRules: rules,
			RunID: runID, NodeID: "node-" + runID, SegmentID: segment,
			ToolName: tool, Args: json.RawMessage(args),
		}
	}

	// 1. dns_axfr nameserver push on eng-1/segA (approval-gated).
	axfrArgs := `{"domain":"example.com","nameserver":"198.51.100.53"}`
	axfrReq := mkReq(*eng1, *pol1, rules1, "run-axfr", "segA", "dns_axfr", axfrArgs)
	_, err = env.ex.Execute(h.ctx, axfrReq)
	require.Error(t, err)
	var apprErr *toolexec.ApprovalRequiredError
	require.ErrorAs(t, err, &apprErr)
	require.Empty(t, env.sb.snapshotSpecs(), "no container before dns_axfr approval")
	require.Equal(t, 0, env.admin.pushCount(), "no rtnet push before approval")
	require.NoError(t, h.st.DecideApproval(h.ctx, apprErr.ApprovalID, domain.ApprovalApproved, "approved axfr", now))
	axfrReq.ApprovalID = apprErr.ApprovalID
	res, err := env.ex.Execute(h.ctx, axfrReq)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	require.Equal(t, 1, env.admin.pushCount())
	snap := env.admin.snapshot()
	engPolicy := snap.Engagements[testEngagementID]
	require.Equal(t, "segA", engPolicy.SegmentID)
	require.Equal(t, []rtnet.AllowRule{{IP: "198.51.100.53", Port: "53", Protocol: "tcp"}}, engPolicy.Segments["segA"].Allow)

	// 2. dnsx multi-domain push for eng-1/segB preserves segA and eng-other.
	dnsxReq := mkReq(*eng1, *pol1, rules1, "run-dnsx-b", "segB", "dnsx", `{"domains":["a.example.com","b.example.com"],"record_types":["A"]}`)
	res, err = env.ex.Execute(h.ctx, dnsxReq)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	require.Equal(t, 2, env.admin.pushCount())
	snap = env.admin.snapshot()
	engPolicy = snap.Engagements[testEngagementID]
	// The legacy top-level fields keep mirroring the first/default segment;
	// each pushed segment is preserved in the per-segment map.
	require.Equal(t, "segA", engPolicy.SegmentID)
	require.Contains(t, engPolicy.Segments, "segA")
	require.Equal(t, []rtnet.AllowRule{{IP: "198.51.100.53", Port: "53", Protocol: "tcp"}}, engPolicy.Segments["segA"].Allow)
	require.Contains(t, engPolicy.Segments, "segB")
	require.Len(t, engPolicy.Segments["segB"].Allow, 4)
	require.Equal(t, "seg-other", snap.Engagements["eng-other"].SegmentID)

	// 3. eng-2/segA dnsx push stays isolated in its own engagement key.
	dnsxReq2 := mkReq(*eng2, *pol2, rules2, "run-dnsx-2", secondSeg, "dnsx", `{"domains":["a.example.com"],"record_types":["A"]}`)
	res, err = env.ex.Execute(h.ctx, dnsxReq2)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	require.Equal(t, 3, env.admin.pushCount())
	snap = env.admin.snapshot()
	require.Equal(t, secondSeg, snap.Engagements[secondEng].SegmentID)
	require.Len(t, snap.Engagements[secondEng].Segments[secondSeg].Allow, 2)
	require.Equal(t, "segA", snap.Engagements[testEngagementID].SegmentID, "eng-1 legacy policy must be preserved")
	require.Contains(t, snap.Engagements[testEngagementID].Segments, "segA")

	// 4. Missing/ambiguous segment fails closed gateway_segment_required.
	ambiguous := mkReq(*eng1, *pol1, rules1, "run-ambig", "", "dnsx", `{"domains":["a.example.com"]}`)
	_, err = env.ex.Execute(h.ctx, ambiguous)
	require.Error(t, err)
	require.Contains(t, err.Error(), "gateway_segment_required")
	require.Equal(t, 3, env.admin.pushCount())

	// 5. Multi-target against a single-target-only controller fails closed
	// multi_target_gateway_unsupported without pushing or running.
	origL3 := env.ex.L3
	env.ex.L3 = singleTargetGateway{inner: origL3.(*toolexec.L3Gateway)}
	_, err = env.ex.Execute(h.ctx, dnsxReq)
	require.Error(t, err)
	require.Contains(t, err.Error(), "multi_target_gateway_unsupported")
	require.Equal(t, 3, env.admin.pushCount())
	env.ex.L3 = origL3

	// Provisioner saw the correct engagement/segment pairs.
	require.Contains(t, env.prov.callList(), testEngagementID+"/segA")
	require.Contains(t, env.prov.callList(), testEngagementID+"/segB")
	require.Contains(t, env.prov.callList(), secondEng+"/"+secondSeg)
}

type singleTargetGateway struct {
	inner *toolexec.L3Gateway
}

func (s singleTargetGateway) PrepareGateway(ctx context.Context, engagementID, segmentID, targetHost string, argPorts []int, protocols []string) (toolexec.PreparedGateway, error) {
	return s.inner.PrepareGateway(ctx, engagementID, segmentID, targetHost, argPorts, protocols)
}

func (s singleTargetGateway) PushGateway(ctx context.Context, engagementID, segmentID string, prepared toolexec.PreparedGateway) (int64, error) {
	return s.inner.PushGateway(ctx, engagementID, segmentID, prepared)
}

func (s singleTargetGateway) ReleaseGateway(ctx context.Context, engagementID, segmentID string) error {
	return s.inner.ReleaseGateway(ctx, engagementID, segmentID)
}
