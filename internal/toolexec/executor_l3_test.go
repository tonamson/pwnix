package toolexec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/approvalhash"
	"rtresearch/internal/artifacts"
	"rtresearch/internal/dind"
	"rtresearch/internal/domain"
	"rtresearch/internal/rtnet"
	"rtresearch/internal/sandbox"
	"rtresearch/internal/store"
	"rtresearch/internal/toolcatalog"
)

const gatewayTestToolName = "gateway_test_probe"

func init() {
	_ = toolcatalog.RegisterArgBuilder(gatewayTestToolName, func(m toolcatalog.Manifest, args map[string]any, _ toolcatalog.ArgBuildContext) ([]string, error) {
		argv := append([]string(nil), m.ArgvPrefix...)
		if target, ok := args["target"].(string); ok && target != "" {
			argv = append(argv, target)
		}
		if ports, ok := args["ports"].(string); ok && ports != "" {
			argv = append(argv, "-p", ports)
		}
		if targets, ok := args["targets"].([]any); ok {
			for _, raw := range targets {
				if s, ok := raw.(string); ok {
					argv = append(argv, s)
				}
			}
		}
		return argv, nil
	})
}

func gatewayTestManifest(withPorts bool) toolcatalog.Manifest {
	props := map[string]any{
		"target": map[string]any{"type": "string", "minLength": 1},
	}
	required := []string{"target"}
	if withPorts {
		props["ports"] = map[string]any{"type": "string", "minLength": 1}
		required = append(required, "ports")
	}
	props["targets"] = map[string]any{
		"type":  "array",
		"items": map[string]any{"type": "string", "minLength": 1},
	}
	schema, err := json.Marshal(map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties":           props,
		"required":             required,
	})
	if err != nil {
		panic(err)
	}
	return toolcatalog.Manifest{
		Name:             gatewayTestToolName,
		Description:      "gateway test probe",
		Pack:             "web-mvp",
		Class:            "active",
		Image:            "rt-tools-web2:local",
		Binary:           "/usr/bin/gwprobe",
		ArgvPrefix:       []string{"/usr/bin/gwprobe"},
		InputSchema:      schema,
		Risk:             "high",
		NetworkMode:      "gateway",
		GatewayProtocols: []string{"tcp"},
		OutputParser:     "gw-text",
		AllowedRoles:     []string{"recon", "analyst", "exploit"},
		TimeoutMaxS:      30,
		MaxOutputBytes:   4096,
		RequiresApproval: true,
		ApprovalClass:    "scan",
		Version:          "1",
	}
}

// sandboxWithoutEnsureNet implements SandboxRunner but deliberately lacks
// EnsureNet so gateway provisioning must fail closed before container creation.
type sandboxWithoutEnsureNet struct {
	inner *fakeSandbox
}

func (s *sandboxWithoutEnsureNet) ImageID(ctx context.Context, imageRef string) (string, error) {
	return s.inner.ImageID(ctx, imageRef)
}

func (s *sandboxWithoutEnsureNet) EnsureEngagementNetwork(ctx context.Context, engagementID, proxySecret string) (sandbox.NetworkInfo, error) {
	return s.inner.EnsureEngagementNetwork(ctx, engagementID, proxySecret)
}

func (s *sandboxWithoutEnsureNet) EnsureResearchNetwork(ctx context.Context, engagementID, proxySecret string) (sandbox.NetworkInfo, error) {
	return s.inner.EnsureResearchNetwork(ctx, engagementID, proxySecret)
}

func (s *sandboxWithoutEnsureNet) EnsureOfflineNetwork(ctx context.Context, engagementID string) (sandbox.NetworkInfo, error) {
	return s.inner.EnsureOfflineNetwork(ctx, engagementID)
}

func (s *sandboxWithoutEnsureNet) EnsureL3Network(ctx context.Context, st *store.Store, engagementID, segmentID string) (sandbox.L3NetworkInfo, error) {
	return s.inner.EnsureL3Network(ctx, st, engagementID, segmentID)
}

func (s *sandboxWithoutEnsureNet) EnsureEngagementL3Network(ctx context.Context, engagementID string) (sandbox.L3NetworkInfo, error) {
	return s.inner.EnsureEngagementL3Network(ctx, engagementID)
}

func (s *sandboxWithoutEnsureNet) ListL3Networks(ctx context.Context) ([]sandbox.L3NetworkInfo, error) {
	return s.inner.ListL3Networks(ctx)
}

func (s *sandboxWithoutEnsureNet) RunTool(ctx context.Context, spec sandbox.ToolRunSpec) (sandbox.ToolRunResult, error) {
	return s.inner.RunTool(ctx, spec)
}

func withGatewayManifest(t *testing.T, manifest toolcatalog.Manifest) {
	t.Helper()
	old := lookupManifest
	lookupManifest = func(name string) (toolcatalog.Manifest, bool) {
		if name == manifest.Name {
			return manifest, true
		}
		return old(name)
	}
	t.Cleanup(func() { lookupManifest = old })
}

type fakeNetGuard struct {
	mu        sync.Mutex
	snapshots []rtnet.PolicySnapshot
	err       error
	hook      func(rtnet.PolicySnapshot)
}

func (f *fakeNetGuard) PushPolicy(_ context.Context, snapshot rtnet.PolicySnapshot) (int64, error) {
	f.mu.Lock()
	if f.hook != nil {
		f.hook(snapshot)
	}
	if f.err != nil {
		err := f.err
		f.mu.Unlock()
		return 0, err
	}
	copied := rtnet.PolicySnapshot{
		Version:     snapshot.Version,
		Engagements: make(map[string]rtnet.EngagementNetPolicy, len(snapshot.Engagements)),
	}
	for id, p := range snapshot.Engagements {
		p.Allow = append([]rtnet.AllowRule(nil), p.Allow...)
		p.Exclude = append([]string(nil), p.Exclude...)
		p.DNSAllow = append([]string(nil), p.DNSAllow...)
		copied.Engagements[id] = p
	}
	f.snapshots = append(f.snapshots, copied)
	f.mu.Unlock()
	return snapshot.Version, nil
}

func (f *fakeNetGuard) setError(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *fakeNetGuard) getSnapshots() []rtnet.PolicySnapshot {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]rtnet.PolicySnapshot, len(f.snapshots))
	copy(out, f.snapshots)
	return out
}

type fakeNetAudit struct {
	mu         sync.Mutex
	entries    []rtnet.AuditEntry
	nextSeq    int64
	err        error
	returnAll  bool
	sinceCalls []int64
}

func (f *fakeNetAudit) AuditSince(_ context.Context, since int64) ([]rtnet.AuditEntry, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sinceCalls = append(f.sinceCalls, since)
	if f.err != nil {
		return nil, 0, f.err
	}
	var out []rtnet.AuditEntry
	maxSeq := since
	for _, e := range f.entries {
		if f.returnAll || e.Seq > since {
			out = append(out, e)
			if e.Seq > maxSeq {
				maxSeq = e.Seq
			}
		}
	}
	next := f.nextSeq
	if next < maxSeq {
		next = maxSeq
	}
	return out, next, nil
}

func (f *fakeNetAudit) setError(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *fakeNetAudit) setEntries(entries ...rtnet.AuditEntry) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.entries = append([]rtnet.AuditEntry(nil), entries...)
}

func (f *fakeNetAudit) setReturnAll(returnAll bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.returnAll = returnAll
}

func (f *fakeNetAudit) getSinceCalls() []int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]int64(nil), f.sinceCalls...)
}

type fakeHostResolver struct {
	mu    sync.Mutex
	ips   map[string][]net.IPAddr
	errs  map[string]error
	calls []string
}

func (f *fakeHostResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, host)
	if err, ok := f.errs[host]; ok {
		return nil, err
	}
	ips, ok := f.ips[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	out := make([]net.IPAddr, len(ips))
	copy(out, ips)
	return out, nil
}

func (f *fakeHostResolver) set(host string, addrs ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ips == nil {
		f.ips = map[string][]net.IPAddr{}
	}
	var ips []net.IPAddr
	for _, raw := range addrs {
		ip := net.ParseIP(raw)
		if ip != nil {
			ips = append(ips, net.IPAddr{IP: ip})
		}
	}
	f.ips[host] = ips
}

func (f *fakeHostResolver) setErr(host string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.errs == nil {
		f.errs = map[string]error{}
	}
	f.errs[host] = err
}

type failingAuditStore struct {
	*store.Store
	appendErr  error
	appendSeen int
	mu         sync.Mutex
}

func (f *failingAuditStore) AppendEventsAndAdvanceRTNetCursor(ctx context.Context, engagementID string, events []domain.Event, nextSeq int64) error {
	f.mu.Lock()
	f.appendSeen++
	err := f.appendErr
	f.mu.Unlock()
	if err != nil {
		return err
	}
	return f.Store.AppendEventsAndAdvanceRTNetCursor(ctx, engagementID, events, nextSeq)
}

func defaultL3RateSettings() domain.RateLimitSettings {
	return domain.RateLimitSettings{
		DefaultRequestsPerMinute:          5,
		DefaultBurst:                      2,
		DefaultMaxConcurrent:              1,
		DefaultDNSQueriesPerMinute:        5,
		DefaultL3PacketsPerSecond:         100,
		DefaultL3PacketBurst:              200,
		DefaultL3ConnectionsPerMinute:     60,
		DefaultL3ConnectionBurst:          10,
		DefaultL3MaxConcurrent:            2,
		DefaultL3DNSQueriesPerMinute:      60,
		DefaultL3DNSBurst:                 10,
		DefaultMaxRequestsPerRunPerDomain: 5,
	}
}

func setupGatewayHarness(t *testing.T) (*harness, *fakeNetGuard, *fakeNetAudit, *fakeHostResolver) {
	t.Helper()
	h := newHarness(t)
	h.policy.L3GatewayEnabled = true
	h.rateSettings = defaultL3RateSettings()
	h.scopeRules = []domain.ScopeRule{{
		ID: "rule-ip-1", EngagementID: testEngagementID,
		Type: domain.ScopeIP, Value: "10.20.30.40", Ports: "8080",
		CreatedAt: h.clock.Now(),
	}}
	// Persist policy/scope/rate settings so full snapshots can rebuild state.
	h.policy.UpdatedAt = h.clock.Now()
	require.NoError(t, h.records.UpsertEngagementPolicy(h.ctx, h.policy))
	for _, r := range h.scopeRules {
		require.NoError(t, h.records.AddScopeRule(h.ctx, r))
	}
	rs := h.rateSettings
	rs.UpdatedAt = h.clock.Now()
	require.NoError(t, h.records.UpsertRateLimitSettings(h.ctx, rs))

	guard := &fakeNetGuard{}
	audit := &fakeNetAudit{}
	resolver := &fakeHostResolver{ips: map[string][]net.IPAddr{}, errs: map[string]error{}}
	h.ex.NetGuard = guard
	h.ex.NetAudit = audit
	h.ex.AuditStore = h.records
	h.ex.Resolver = resolver
	h.ex.RTNetAdminToken = "net-admin-token"
	h.sb.l3Info = sandbox.L3NetworkInfo{
		EngagementID: testEngagementID,
		Name:         "rt-l3-eng-1",
		SegmentName:  "rt-l3-eng-1",
		SegmentID:    testEngagementID,
		SegmentCIDR:  "172.30.1.0/24",
		GatewayIP:    "172.30.1.2",
		DNSIP:        "172.30.1.2",
	}
	h.sb.l3ByEng = map[string]sandbox.L3NetworkInfo{testEngagementID: h.sb.l3Info}
	return h, guard, audit, resolver
}

func gatewayRequest(h *harness, approvalID string, args string) ExecuteRequest {
	return ExecuteRequest{
		Engagement:   h.engagement,
		Policy:       h.policy,
		ScopeRules:   append([]domain.ScopeRule(nil), h.scopeRules...),
		RateRules:    append([]domain.RateLimitRule(nil), h.rateRules...),
		RateSettings: h.rateSettings,
		RunID:        testRunID,
		NodeID:       testNodeID,
		ToolName:     gatewayTestToolName,
		Args:         json.RawMessage(args),
		ApprovalID:   approvalID,
	}
}

func TestGatewayDeniesWhenL3Disabled(t *testing.T) {
	withGatewayManifest(t, gatewayTestManifest(true))
	h, guard, _, _ := setupGatewayHarness(t)
	h.policy.L3GatewayEnabled = false
	req := gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`)
	_, err := h.ex.Execute(h.ctx, req)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrDenied)
	require.Empty(t, h.sb.getRunSpecs())
	require.Empty(t, h.sb.getEnsureNetCalls())
	require.Empty(t, guard.getSnapshots())
	events, err := h.records.ListEventsByKindAndActor(h.ctx, "gateway_denied", testEngagementID)
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.Contains(t, events[0].PayloadJSON, `"reason":"l3_gateway_disabled"`)
	invs, err := h.records.ListToolInvocationsByRun(h.ctx, testRunID)
	require.NoError(t, err)
	require.Empty(t, invs)
}

func TestGatewayMissingGatewayProtocolsDenied(t *testing.T) {
	m := gatewayTestManifest(true)
	m.GatewayProtocols = nil
	withGatewayManifest(t, m)
	h, guard, _, _ := setupGatewayHarness(t)
	_, err := h.ex.Execute(h.ctx, gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`))
	require.Error(t, err)
	require.ErrorIs(t, err, ErrDenied)
	require.Empty(t, h.sb.getRunSpecs())
	require.Empty(t, guard.getSnapshots())
}

func TestGatewayUnavailableDeniedBeforeContainerWithEvent(t *testing.T) {
	withGatewayManifest(t, gatewayTestManifest(true))
	cases := []struct {
		name   string
		mutate func(*harness)
	}{
		{"nil net guard", func(h *harness) { h.ex.NetGuard = nil }},
		{"nil net audit", func(h *harness) { h.ex.NetAudit = nil }},
		{"nil audit store", func(h *harness) { h.ex.AuditStore = nil }},
		{"ensure net error", func(h *harness) { h.sb.ensureNetErr = errors.New("rtnet unavailable") }},
		{"runner lacks ensure net", func(h *harness) { h.ex.Sandbox = &sandboxWithoutEnsureNet{inner: h.sb} }},
		{"ensure l3 error", func(h *harness) { h.sb.ensureL3Err = errors.New("l3 unavailable") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, guard, _, _ := setupGatewayHarness(t)
			tc.mutate(h)
			_, err := h.ex.Execute(h.ctx, gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`))
			require.Error(t, err)
			require.ErrorIs(t, err, ErrDenied)
			require.Empty(t, h.sb.getRunSpecs())
			require.Empty(t, guard.getSnapshots())
			events, err := h.records.ListEventsByKindAndActor(h.ctx, "l3_gateway_unavailable", testEngagementID)
			require.NoError(t, err)
			require.NotEmpty(t, events)
			require.Contains(t, events[len(events)-1].PayloadJSON, gatewayTestToolName)
		})
	}
}

func TestGatewayDomainResolutionAndAllowRules(t *testing.T) {
	withGatewayManifest(t, gatewayTestManifest(true))
	h, guard, audit, resolver := setupGatewayHarness(t)
	h.scopeRules = []domain.ScopeRule{{
		ID: "rule-domain-1", EngagementID: testEngagementID,
		Type: domain.ScopeDomain, Value: "app.example.test", Ports: "8080,8443",
		CreatedAt: h.clock.Now(),
	}}
	require.NoError(t, h.records.AddScopeRule(h.ctx, h.scopeRules[0]))
	resolver.set("app.example.test", "10.1.2.3", "203.0.113.9")
	req := gatewayRequest(h, "", `{"target":"app.example.test","ports":"8080"}`)
	are := h.requireApproval(req)
	h.approve(are.ApprovalID)

	var proposed map[string]any
	require.NoError(t, json.Unmarshal([]byte(are.Approval.ProposedActionJSON), &proposed))
	require.Equal(t, "gateway", proposed["network_mode"])
	require.Equal(t, "high", proposed["risk"])
	require.Equal(t, "scan", proposed["approval_class"])
	require.Equal(t, "rt-tools-web2:local", proposed["image"])
	require.Equal(t, "sha256:runtime-image", proposed["image_id"])
	require.Equal(t, []any{"10.1.2.3", "203.0.113.9"}, proposed["resolved_ips"])
	require.Equal(t, []any{"rule-domain-1"}, proposed["matched_scope_rule_ids"])
	require.NotEmpty(t, proposed["normalized_argv"])
	l3Raw, ok := proposed["l3_policy"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "rt-l3-eng-1", l3Raw["segment_name"])
	require.Equal(t, "172.30.1.0/24", l3Raw["segment_cidr"])
	allow := l3Raw["allow"].([]any)
	require.Len(t, allow, 2)
	caps := proposed["effective_l3_caps"].(map[string]any)
	require.Equal(t, float64(100), caps["packets_per_second"])
	require.Equal(t, float64(60), caps["dns_queries_per_minute"])

	// No guard push/run before approval.
	require.Empty(t, guard.getSnapshots())
	require.Empty(t, h.sb.getRunSpecs())

	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-gw", ExitCode: 0, Stdout: []byte("ok\n")})
	audit.setEntries(rtnet.AuditEntry{
		Seq: 1, EngagementID: testEngagementID, Segment: "rt-l3-eng-1",
		SrcIP: "172.30.1.3", DstIP: "10.1.2.3", DstPort: "8080", Protocol: "tcp",
		Action: "allow", Reason: "allow_rule", Rule: "10.1.2.3|tcp|8080", Packets: 4, Bytes: 320,
	}, rtnet.AuditEntry{
		Seq: 2, EngagementID: "other-eng", Action: "deny", Reason: "default_drop",
	})
	reqApproved := gatewayRequest(h, are.ApprovalID, `{"target":"app.example.test","ports":"8080"}`)
	res, err := h.ex.Execute(h.ctx, reqApproved)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)

	// Lazy provisioning happened on the gateway path, before the tool container.
	require.NotEmpty(t, h.sb.getEnsureNetCalls())
	require.NotEmpty(t, h.sb.getEnsureL3Calls())
	for _, tok := range h.sb.getEnsureNetCalls() {
		require.Equal(t, "net-admin-token", tok)
	}

	snapshots := guard.getSnapshots()
	require.Len(t, snapshots, 1)
	snap := snapshots[0]
	require.Greater(t, snap.Version, int64(0))
	eng, ok := snap.Engagements[testEngagementID]
	require.True(t, ok)
	require.Equal(t, "rt-l3-eng-1", eng.SegmentName)
	require.Equal(t, testEngagementID, eng.SegmentID)
	require.Equal(t, "172.30.1.0/24", eng.SegmentCIDR)
	require.Equal(t, []rtnet.AllowRule{
		{IP: "10.1.2.3", Port: "8080", Protocol: "tcp"},
		{IP: "203.0.113.9", Port: "8080", Protocol: "tcp"},
	}, eng.Allow)
	require.Equal(t, []string{"app.example.test"}, eng.DNSAllow)
	require.Equal(t, rtnet.RatePolicy{
		PacketsPerSecond: 100, PacketBurst: 200,
		ConnectionsPerMinute: 60, ConnectionBurst: 10,
		MaxConcurrent: 2, DNSQueriesPerMinute: 60, DNSBurst: 10,
	}, eng.Rate)

	specs := h.sb.getRunSpecs()
	require.Len(t, specs, 1)
	require.True(t, specs[0].Gateway)
	require.Empty(t, specs[0].ProxyURL)
	require.False(t, specs[0].Offline)
	require.Equal(t, "rt-l3-eng-1", specs[0].NetworkName)
	require.Nil(t, specs[0].Env)

	// Audit entries were drained into events for this engagement only.
	allowed, err := h.records.ListEventsByKindAndActor(h.ctx, "network_flow_allowed", testEngagementID)
	require.NoError(t, err)
	require.Len(t, allowed, 1)
	require.Contains(t, allowed[0].PayloadJSON, `"dst_ip":"10.1.2.3"`)
	require.Equal(t, "cid-gw", res.Invocation.ContainerID)
	cursor, err := h.records.GetRTNetAuditCursor(h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Equal(t, int64(2), cursor)
}

func TestGatewayRejectsDangerousOrUnresolvableResolution(t *testing.T) {
	withGatewayManifest(t, gatewayTestManifest(true))
	for _, tc := range []struct {
		name string
		ips  []string
		err  error
	}{
		{"unresolvable error", nil, errors.New("nxdomain")},
		{"zero answers", nil, nil},
		{"loopback", []string{"127.0.0.1"}, nil},
		{"link local", []string{"169.254.169.254"}, nil},
		{"ipv6 link local", []string{"fe80::1"}, nil},
		{"metadata ipv6", []string{"fd00:ec2::254"}, nil},
		{"unspecified", []string{"0.0.0.0"}, nil},
		{"multicast", []string{"224.0.0.1"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, guard, _, resolver := setupGatewayHarness(t)
			h.scopeRules = []domain.ScopeRule{{
				ID: "rule-domain-danger", EngagementID: testEngagementID,
				Type: domain.ScopeDomain, Value: "danger.example.test", Ports: "8080",
				CreatedAt: h.clock.Now(),
			}}
			require.NoError(t, h.records.AddScopeRule(h.ctx, h.scopeRules[0]))
			if tc.err != nil {
				resolver.setErr("danger.example.test", tc.err)
			} else {
				resolver.set("danger.example.test", tc.ips...)
				// Override empty answers case: set empty slice explicitly.
				if tc.ips == nil {
					resolver.ips["danger.example.test"] = nil
				}
			}
			_, err := h.ex.Execute(h.ctx, gatewayRequest(h, "", `{"target":"danger.example.test","ports":"8080"}`))
			require.Error(t, err)
			require.ErrorIs(t, err, ErrDenied)
			require.Empty(t, h.sb.getRunSpecs())
			require.Empty(t, guard.getSnapshots())
		})
	}
}

func TestGatewayScopeAndPortValidationFailClosed(t *testing.T) {
	withGatewayManifest(t, gatewayTestManifest(true))
	cases := []struct {
		name  string
		scope []domain.ScopeRule
		args  string
	}{
		{
			name: "scope missing ports",
			scope: []domain.ScopeRule{{
				ID: "rule-no-ports", EngagementID: testEngagementID,
				Type: domain.ScopeDomain, Value: "app.example.test",
			}},
			args: `{"target":"app.example.test","ports":"8080"}`,
		},
		{
			name: "no matching scope rule",
			scope: []domain.ScopeRule{{
				ID: "rule-other", EngagementID: testEngagementID,
				Type: domain.ScopeIP, Value: "10.99.99.99", Ports: "8080",
			}},
			args: `{"target":"10.20.30.40","ports":"8080"}`,
		},
		{
			name: "manifest ports outside scope",
			scope: []domain.ScopeRule{{
				ID: "rule-ports", EngagementID: testEngagementID,
				Type: domain.ScopeIP, Value: "10.20.30.40", Ports: "8080",
			}},
			args: `{"target":"10.20.30.40","ports":"8080,9090"}`,
		},
		{
			name: "excluded target",
			scope: []domain.ScopeRule{
				{ID: "rule-ports", EngagementID: testEngagementID, Type: domain.ScopeIP, Value: "10.20.30.40", Ports: "8080"},
				{ID: "ex-1", EngagementID: testEngagementID, Type: domain.ScopeExclude, Value: "10.20.30.40"},
			},
			args: `{"target":"10.20.30.40","ports":"8080"}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, guard, _, resolver := setupGatewayHarness(t)
			h.scopeRules = tc.scope
			resolver.set("app.example.test", "203.0.113.9")
			_, err := h.ex.Execute(h.ctx, gatewayRequest(h, "", tc.args))
			require.Error(t, err)
			require.ErrorIs(t, err, ErrDenied)
			require.Empty(t, h.sb.getRunSpecs())
			require.Empty(t, guard.getSnapshots())
		})
	}

	t.Run("scope ports supply explicit ports when manifest has no ports arg", func(t *testing.T) {
		withGatewayManifest(t, gatewayTestManifest(false))
		h, guard, _, _ := setupGatewayHarness(t)
		h.scopeRules = []domain.ScopeRule{{
			ID: "rule-ip-ports", EngagementID: testEngagementID,
			Type: domain.ScopeIP, Value: "10.20.30.40", Ports: "80,443",
			CreatedAt: h.clock.Now(),
		}}
		require.NoError(t, h.records.AddScopeRule(h.ctx, h.scopeRules[0]))
		are := h.requireApproval(gatewayRequest(h, "", `{"target":"10.20.30.40"}`))
		h.approve(are.ApprovalID)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-gw", ExitCode: 0, Stdout: []byte("ok\n")})
		_, err := h.ex.Execute(h.ctx, gatewayRequest(h, are.ApprovalID, `{"target":"10.20.30.40"}`))
		require.NoError(t, err)
		snaps := guard.getSnapshots()
		require.Len(t, snaps, 1)
		require.Equal(t, []rtnet.AllowRule{
			{IP: "10.20.30.40", Port: "80", Protocol: "tcp"},
			{IP: "10.20.30.40", Port: "443", Protocol: "tcp"},
		}, snaps[0].Engagements[testEngagementID].Allow)
	})

	t.Run("unresolvable domain denied before container", func(t *testing.T) {
		h, guard, _, resolver := setupGatewayHarness(t)
		h.scopeRules = []domain.ScopeRule{{
			ID: "rule-domain", EngagementID: testEngagementID,
			Type: domain.ScopeDomain, Value: "missing.example.test", Ports: "8080",
			CreatedAt: h.clock.Now(),
		}}
		require.NoError(t, h.records.AddScopeRule(h.ctx, h.scopeRules[0]))
		resolver.setErr("missing.example.test", errors.New("nxdomain"))
		_, err := h.ex.Execute(h.ctx, gatewayRequest(h, "", `{"target":"missing.example.test","ports":"8080"}`))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, guard.getSnapshots())
	})
}

func TestGatewayEffectiveCapsAndLoweringClamps(t *testing.T) {
	withGatewayManifest(t, gatewayTestManifest(true))
	h, guard, _, _ := setupGatewayHarness(t)
	h.policy.L3MaxPacketsPerSecond = 50
	h.policy.L3MaxPacketBurst = 100
	h.policy.L3MaxConnectionsPerMinute = 30
	h.policy.L3MaxConnectionBurst = 5
	h.policy.L3MaxConcurrent = 1
	h.policy.L3DNSQueriesPerMinute = 20
	h.policy.L3DNSBurst = 5
	req := gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`)
	are := h.requireApproval(req)
	var proposed map[string]any
	require.NoError(t, json.Unmarshal([]byte(are.Approval.ProposedActionJSON), &proposed))
	caps := proposed["effective_l3_caps"].(map[string]any)
	require.Equal(t, float64(50), caps["packets_per_second"])
	require.Equal(t, float64(1), caps["max_concurrent"])
	require.Equal(t, float64(20), caps["dns_queries_per_minute"])

	h.approve(are.ApprovalID)
	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-gw", ExitCode: 0, Stdout: []byte("ok\n")})
	// Lower the global defaults; the effective caps clamp down to 40/80.
	h.rateSettings.DefaultL3PacketsPerSecond = 40
	h.rateSettings.DefaultL3PacketBurst = 80
	_, err := h.ex.Execute(h.ctx, gatewayRequest(h, are.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`))
	require.ErrorIs(t, err, ErrApprovalInvalid)
	require.Empty(t, h.sb.getRunSpecs())
	require.Empty(t, guard.getSnapshots())

	// A fresh approval observes the clamped caps.
	are2 := h.requireApproval(gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`))
	var proposed2 map[string]any
	require.NoError(t, json.Unmarshal([]byte(are2.Approval.ProposedActionJSON), &proposed2))
	caps2 := proposed2["effective_l3_caps"].(map[string]any)
	require.Equal(t, float64(40), caps2["packets_per_second"])
	require.Equal(t, float64(80), caps2["packet_burst"])

	h.approve(are2.ApprovalID)
	_, err = h.ex.Execute(h.ctx, gatewayRequest(h, are2.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`))
	require.NoError(t, err)
	snaps := guard.getSnapshots()
	require.Len(t, snaps, 1)
	require.Equal(t, 40, snaps[0].Engagements[testEngagementID].Rate.PacketsPerSecond)
	require.Equal(t, 80, snaps[0].Engagements[testEngagementID].Rate.PacketBurst)
}

func TestGatewayApprovalHashInvalidation(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*harness, *ExecuteRequest)
	}{
		{
			name: "engagement l3 cap change",
			mutate: func(h *harness, req *ExecuteRequest) {
				h.policy.L3MaxPacketsPerSecond = 25
				req.Policy.L3MaxPacketsPerSecond = 25
			},
		},
		{
			name: "global l3 cap lowering",
			mutate: func(h *harness, req *ExecuteRequest) {
				h.rateSettings.DefaultL3PacketsPerSecond = 30
				req.RateSettings.DefaultL3PacketsPerSecond = 30
			},
		},
		{
			name: "scope rule change",
			mutate: func(h *harness, req *ExecuteRequest) {
				extra := domain.ScopeRule{ID: "rule-extra", EngagementID: testEngagementID, Type: domain.ScopeDomain, Value: "extra.example.test", Ports: "8080"}
				h.scopeRules = append(h.scopeRules, extra)
				req.ScopeRules = append(req.ScopeRules, extra)
			},
		},
		{
			name: "gateway toggle disabled",
			mutate: func(h *harness, req *ExecuteRequest) {
				req.Policy.L3GatewayEnabled = false
			},
		},
		{
			name: "image digest change",
			mutate: func(h *harness, req *ExecuteRequest) {
				h.sb.imageID = "sha256:other-image"
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withGatewayManifest(t, gatewayTestManifest(true))
			h, guard, _, _ := setupGatewayHarness(t)
			req := gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`)
			are := h.requireApproval(req)
			h.approve(are.ApprovalID)
			changed := gatewayRequest(h, are.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`)
			tc.mutate(h, &changed)
			_, err := h.ex.Execute(h.ctx, changed)
			require.Error(t, err)
			require.ErrorIs(t, err, ErrApprovalInvalid)
			require.Empty(t, h.sb.getRunSpecs())
			require.Empty(t, guard.getSnapshots())
		})
	}
}

func TestGatewayPushErrorFailsInvocationBeforeContainer(t *testing.T) {
	withGatewayManifest(t, gatewayTestManifest(true))
	h, guard, _, _ := setupGatewayHarness(t)
	req := gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`)
	are := h.requireApproval(req)
	h.approve(are.ApprovalID)
	guard.setError(errors.New("rtnet rejected snapshot"))
	res, err := h.ex.Execute(h.ctx, gatewayRequest(h, are.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`))
	require.Error(t, err)
	require.Contains(t, err.Error(), "rtnet rejected snapshot")
	require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
	require.Empty(t, h.sb.getRunSpecs())
	// Approval was consumed by the failed invocation.
	_, retryErr := h.ex.Execute(h.ctx, gatewayRequest(h, are.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`))
	require.ErrorIs(t, retryErr, ErrApprovalInvalid)
}

func addSecondEngagement(t *testing.T, h *harness, id, scopeValue, cidr string) {
	t.Helper()
	now := h.clock.Now()
	eng := domain.Engagement{
		ID: id, Name: "Second " + id, Client: "c", Status: domain.EngagementActive,
		ValidFrom: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		ValidTo:   time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, h.records.CreateEngagement(h.ctx, eng))
	pol := domain.EngagementPolicy{
		EngagementID: id, ApprovalMode: domain.ApprovalModeRiskBased, L3GatewayEnabled: true, UpdatedAt: now,
	}
	require.NoError(t, h.records.UpsertEngagementPolicy(h.ctx, pol))
	require.NoError(t, h.records.AddScopeRule(h.ctx, domain.ScopeRule{
		ID: "rule-" + id, EngagementID: id, Type: domain.ScopeIP, Value: scopeValue, Ports: "9090", CreatedAt: now,
	}))
	prefix := strings.TrimSuffix(cidr, ".0/24")
	info := sandbox.L3NetworkInfo{
		EngagementID: id, Name: "rt-l3-" + id, SegmentName: "rt-l3-" + id,
		SegmentID: id, SegmentCIDR: cidr, GatewayIP: prefix + ".2", DNSIP: prefix + ".2",
	}
	h.sb.mu.Lock()
	if h.sb.l3ByEng == nil {
		h.sb.l3ByEng = map[string]sandbox.L3NetworkInfo{}
	}
	h.sb.l3ByEng[id] = info
	h.sb.mu.Unlock()
}

func TestGatewayFullSnapshotPreservesOtherEngagements(t *testing.T) {
	t.Run("sequential", func(t *testing.T) {
		withGatewayManifest(t, gatewayTestManifest(true))
		h, guard, _, _ := setupGatewayHarness(t)
		// Execute engagement A.
		are := h.requireApproval(gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`))
		h.approve(are.ApprovalID)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-a", ExitCode: 0, Stdout: []byte("ok\n")})
		_, err := h.ex.Execute(h.ctx, gatewayRequest(h, are.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`))
		require.NoError(t, err)

		// Execute engagement B in the same Executor.
		addSecondEngagement(t, h, "eng-2", "10.20.30.41", "172.30.2.0/24")
		eng2, err := h.records.GetEngagement(h.ctx, "eng-2")
		require.NoError(t, err)
		pol2, err := h.records.GetEngagementPolicy(h.ctx, "eng-2")
		require.NoError(t, err)
		scope2, err := h.records.ListScopeRules(h.ctx, "eng-2")
		require.NoError(t, err)
		h.sb.l3Info = h.sb.l3ByEng["eng-2"]
		req2 := ExecuteRequest{
			Engagement: *eng2, Policy: *pol2, ScopeRules: scope2,
			RateRules: h.rateRules, RateSettings: h.rateSettings,
			RunID: "run-2", NodeID: "node-2", ToolName: gatewayTestToolName,
			Args: json.RawMessage(`{"target":"10.20.30.41","ports":"9090"}`),
		}
		are2 := h.requireApproval(req2)
		h.approve(are2.ApprovalID)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-b", ExitCode: 0, Stdout: []byte("ok\n")})
		req2.ApprovalID = are2.ApprovalID
		_, err = h.ex.Execute(h.ctx, req2)
		require.NoError(t, err)

		snaps := guard.getSnapshots()
		require.Len(t, snaps, 2)
		require.Len(t, snaps[1].Engagements, 2)
		require.Contains(t, snaps[1].Engagements, testEngagementID)
		require.Contains(t, snaps[1].Engagements, "eng-2")
		require.Equal(t, "172.30.1.0/24", snaps[1].Engagements[testEngagementID].SegmentCIDR)
		require.Equal(t, "172.30.2.0/24", snaps[1].Engagements["eng-2"].SegmentCIDR)
		require.NotEmpty(t, snaps[1].Engagements[testEngagementID].Allow)
		require.NotEmpty(t, snaps[1].Engagements["eng-2"].Allow)
		require.Greater(t, snaps[1].Version, snaps[0].Version)
	})

	t.Run("concurrent A/B both preserved", func(t *testing.T) {
		withGatewayManifest(t, gatewayTestManifest(true))
		h, guard, _, _ := setupGatewayHarness(t)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-x", ExitCode: 0, Stdout: []byte("ok\n")})
		// Prime A then B so both have stored compiled policies (persistence is
		// post-push now; pre-approval persistence is intentionally absent).
		areA0 := h.requireApproval(gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`))
		h.approve(areA0.ApprovalID)
		_, err := h.ex.Execute(h.ctx, gatewayRequest(h, areA0.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`))
		require.NoError(t, err)
		addSecondEngagement(t, h, "eng-2", "10.20.30.41", "172.30.2.0/24")
		eng2, err := h.records.GetEngagement(h.ctx, "eng-2")
		require.NoError(t, err)
		pol2, err := h.records.GetEngagementPolicy(h.ctx, "eng-2")
		require.NoError(t, err)
		scope2, err := h.records.ListScopeRules(h.ctx, "eng-2")
		require.NoError(t, err)
		reqB0 := ExecuteRequest{
			Engagement: *eng2, Policy: *pol2, ScopeRules: scope2,
			RateRules: h.rateRules, RateSettings: h.rateSettings,
			RunID: "run-2a", NodeID: "node-2",
			ToolName: gatewayTestToolName, Args: json.RawMessage(`{"target":"10.20.30.41","ports":"9090"}`),
		}
		areB0 := h.requireApproval(reqB0)
		h.approve(areB0.ApprovalID)
		reqB0.ApprovalID = areB0.ApprovalID
		_, err = h.ex.Execute(h.ctx, reqB0)
		require.NoError(t, err)

		// Both engagements have stored policies; concurrent execution must
		// preserve both.
		reqA := gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`)
		reqA.RunID = "run-concurrent-a"
		reqB := ExecuteRequest{
			Engagement: *eng2, Policy: *pol2, ScopeRules: scope2,
			RateRules: h.rateRules, RateSettings: h.rateSettings,
			RunID: "run-concurrent-b", NodeID: "node-2",
			ToolName: gatewayTestToolName, Args: json.RawMessage(`{"target":"10.20.30.41","ports":"9090"}`),
		}
		areA := h.requireApproval(reqA)
		areB := h.requireApproval(reqB)
		h.approve(areA.ApprovalID)
		h.approve(areB.ApprovalID)
		reqA.ApprovalID = areA.ApprovalID
		reqB.ApprovalID = areB.ApprovalID
		var wg sync.WaitGroup
		errs := make(chan error, 2)
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, err := h.ex.Execute(h.ctx, reqA)
			errs <- err
		}()
		go func() {
			defer wg.Done()
			_, err := h.ex.Execute(h.ctx, reqB)
			errs <- err
		}()
		wg.Wait()
		close(errs)
		for err := range errs {
			require.NoError(t, err)
		}
		snaps := guard.getSnapshots()
		require.GreaterOrEqual(t, len(snaps), 4)
		last := snaps[len(snaps)-1]
		require.Contains(t, last.Engagements, testEngagementID)
		require.Contains(t, last.Engagements, "eng-2")
	})

	t.Run("new executor restart rebuilds both from store and dind network list", func(t *testing.T) {
		withGatewayManifest(t, gatewayTestManifest(true))
		h, _, _, _ := setupGatewayHarness(t)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-a", ExitCode: 0, Stdout: []byte("ok\n")})
		// Prime A first, then add/execute B so both stored compiled policies exist.
		are := h.requireApproval(gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`))
		h.approve(are.ApprovalID)
		_, err := h.ex.Execute(h.ctx, gatewayRequest(h, are.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`))
		require.NoError(t, err)
		addSecondEngagement(t, h, "eng-2", "10.20.30.41", "172.30.2.0/24")
		h.sb.mu.Lock()
		h.sb.listL3 = []sandbox.L3NetworkInfo{h.sb.l3ByEng[testEngagementID], h.sb.l3ByEng["eng-2"]}
		h.sb.mu.Unlock()
		eng2, err := h.records.GetEngagement(h.ctx, "eng-2")
		require.NoError(t, err)
		pol2, err := h.records.GetEngagementPolicy(h.ctx, "eng-2")
		require.NoError(t, err)
		scope2, err := h.records.ListScopeRules(h.ctx, "eng-2")
		require.NoError(t, err)
		reqB0 := ExecuteRequest{
			Engagement: *eng2, Policy: *pol2, ScopeRules: scope2,
			RateRules: h.rateRules, RateSettings: h.rateSettings,
			RunID: "run-3-prime", NodeID: "node-3",
			ToolName: gatewayTestToolName, Args: json.RawMessage(`{"target":"10.20.30.41","ports":"9090"}`),
		}
		areB0 := h.requireApproval(reqB0)
		h.approve(areB0.ApprovalID)
		reqB0.ApprovalID = areB0.ApprovalID
		_, err = h.ex.Execute(h.ctx, reqB0)
		require.NoError(t, err)

		reqB := ExecuteRequest{
			Engagement: *eng2, Policy: *pol2, ScopeRules: scope2,
			RateRules: h.rateRules, RateSettings: h.rateSettings,
			RunID: "run-3", NodeID: "node-3",
			ToolName: gatewayTestToolName, Args: json.RawMessage(`{"target":"10.20.30.41","ports":"9090"}`),
		}
		// New Executor sharing store/artifacts/sandbox and a fresh guard.
		guard2 := &fakeNetGuard{}
		ex2 := &Executor{
			Store: h.records, Artifacts: h.art, Sandbox: h.sb, Guard: h.guard,
			ProxySecret: h.ex.ProxySecret, Now: h.clock.Now,
			NetGuard: guard2, NetAudit: &fakeNetAudit{}, AuditStore: h.records,
			Resolver:        &fakeHostResolver{ips: map[string][]net.IPAddr{}, errs: map[string]error{}},
			RTNetAdminToken: "net-admin-token",
		}
		// Use B in the new executor; A is rebuilt from its stored compiled policy.
		areB := h.requireApproval(reqB)
		h.approve(areB.ApprovalID)
		reqB.ApprovalID = areB.ApprovalID
		_, err = ex2.Execute(h.ctx, reqB)
		require.NoError(t, err)
		snaps := guard2.getSnapshots()
		require.Len(t, snaps, 1)
		require.Contains(t, snaps[0].Engagements, testEngagementID)
		require.Contains(t, snaps[0].Engagements, "eng-2")
		require.Equal(t, "172.30.1.0/24", snaps[0].Engagements[testEngagementID].SegmentCIDR)
		require.Equal(t, "172.30.2.0/24", snaps[0].Engagements["eng-2"].SegmentCIDR)
		require.Equal(t, []rtnet.AllowRule{
			{IP: "10.20.30.40", Port: "8080", Protocol: "tcp"},
		}, snaps[0].Engagements[testEngagementID].Allow)
	})
}

func (h *harness) requireApprovalWith(ex *Executor, req ExecuteRequest) *ApprovalRequiredError {
	h.t.Helper()
	_, err := ex.Execute(h.ctx, req)
	require.Error(h.t, err)
	var are *ApprovalRequiredError
	require.ErrorAs(h.t, err, &are)
	return are
}

func TestGatewayAuditDrainRestartAndConcurrency(t *testing.T) {
	withGatewayManifest(t, gatewayTestManifest(true))
	h, _, audit, _ := setupGatewayHarness(t)
	audit.setEntries(
		rtnet.AuditEntry{Seq: 1, EngagementID: testEngagementID, Action: "allow", Reason: "allow_rule", DstIP: "10.20.30.40", DstPort: "8080", Protocol: "tcp", Rule: "10.20.30.40|tcp|8080", Packets: 1, Bytes: 60},
		rtnet.AuditEntry{Seq: 2, EngagementID: "eng-other", Action: "deny", Reason: "default_drop"},
		rtnet.AuditEntry{Seq: 3, EngagementID: testEngagementID, Action: "deny", Reason: "default_drop", DstIP: "10.20.30.99", DstPort: "22", Protocol: "tcp"},
	)
	audit.nextSeq = 3
	are := h.requireApproval(gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`))
	h.approve(are.ApprovalID)
	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-gw", ExitCode: 0, Stdout: []byte("done\n")})
	_, err := h.ex.Execute(h.ctx, gatewayRequest(h, are.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`))
	require.NoError(t, err)
	require.Equal(t, []int64{0}, audit.getSinceCalls())
	cursor, err := h.records.GetRTNetAuditCursor(h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Equal(t, int64(3), cursor)

	allowed, err := h.records.ListEventsByKindAndActor(h.ctx, "network_flow_allowed", testEngagementID)
	require.NoError(t, err)
	require.Len(t, allowed, 1)
	require.NotContains(t, allowed[0].PayloadJSON, "payload")
	denied, err := h.records.ListEventsByKindAndActor(h.ctx, "network_flow_denied", testEngagementID)
	require.NoError(t, err)
	require.Len(t, denied, 1)
	require.Contains(t, denied[0].PayloadJSON, "default_drop")
	require.NoError(t, h.records.VerifyEventChain(h.ctx))

	// Restart with a new Executor: persisted cursor resumes at 3; new entry 4
	// is appended exactly once.
	audit.setEntries(
		rtnet.AuditEntry{Seq: 1, EngagementID: testEngagementID, Action: "allow", Reason: "allow_rule"},
		rtnet.AuditEntry{Seq: 3, EngagementID: testEngagementID, Action: "deny", Reason: "default_drop"},
		rtnet.AuditEntry{Seq: 4, EngagementID: testEngagementID, Action: "allow", Reason: "allow_rule", DstIP: "10.20.30.40"},
	)
	audit.nextSeq = 4
	ex2 := &Executor{
		Store: h.records, Artifacts: h.art, Sandbox: h.sb, Guard: h.guard,
		ProxySecret: h.ex.ProxySecret, Now: h.clock.Now,
		NetGuard: h.ex.NetGuard, NetAudit: audit, AuditStore: h.records, Resolver: h.ex.Resolver,
		RTNetAdminToken: "net-admin-token",
	}
	reqRestart := gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`)
	reqRestart.RunID = "run-restart"
	are2 := h.requireApprovalWith(ex2, reqRestart)
	h.approve(are2.ApprovalID)
	reqRestart.ApprovalID = are2.ApprovalID
	_, err = ex2.Execute(h.ctx, reqRestart)
	require.NoError(t, err)
	calls := audit.getSinceCalls()
	require.Equal(t, []int64{0, 3}, calls)
	allowed, err = h.records.ListEventsByKindAndActor(h.ctx, "network_flow_allowed", testEngagementID)
	require.NoError(t, err)
	require.Len(t, allowed, 2)
	cursor, err = h.records.GetRTNetAuditCursor(h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Equal(t, int64(4), cursor)
	require.NoError(t, h.records.VerifyEventChain(h.ctx))
}

func TestGatewayAuditFailureMarksInvocationFailedAndKeepsArtifacts(t *testing.T) {
	withGatewayManifest(t, gatewayTestManifest(true))
	t.Run("audit read error", func(t *testing.T) {
		h, _, audit, _ := setupGatewayHarness(t)
		// Ensure an entry exists and read fails.
		audit.setError(errors.New("audit ring unavailable"))
		are := h.requireApproval(gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`))
		h.approve(are.ApprovalID)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-gw", ExitCode: 0, Stdout: []byte("artifact-body\n"), Stderr: []byte("warn\n")})
		res, err := h.ex.Execute(h.ctx, gatewayRequest(h, are.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`))
		require.Error(t, err)
		require.Contains(t, err.Error(), "audit")
		require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
		require.NotEmpty(t, res.Invocation.StdoutArtifactID)
		require.Len(t, res.Artifacts, 2)
		stored, err := h.records.GetToolInvocation(h.ctx, res.Invocation.ID)
		require.NoError(t, err)
		require.Equal(t, domain.InvocationFailed, stored.Status)
		events, err := h.records.ListEventsByKindAndActor(h.ctx, "l3_audit_read_failed", testEngagementID)
		require.NoError(t, err)
		require.NotEmpty(t, events)
		cursor, err := h.records.GetRTNetAuditCursor(h.ctx, testEngagementID)
		require.NoError(t, err)
		require.Equal(t, int64(0), cursor)
		// Retry rejected: approval consumed.
		_, retryErr := h.ex.Execute(h.ctx, gatewayRequest(h, are.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`))
		require.ErrorIs(t, retryErr, ErrApprovalInvalid)
		require.Len(t, h.sb.getRunSpecs(), 1)
	})

	t.Run("cursor advance error", func(t *testing.T) {
		h, _, audit, _ := setupGatewayHarness(t)
		audit.setEntries(rtnet.AuditEntry{Seq: 5, EngagementID: testEngagementID, Action: "allow", Reason: "allow_rule"})
		audit.nextSeq = 5
		failing := &failingAuditStore{Store: h.records, appendErr: errors.New("cursor commit failed")}
		h.ex.AuditStore = failing
		are := h.requireApproval(gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`))
		h.approve(are.ApprovalID)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-gw", ExitCode: 0, Stdout: []byte("artifact-body\n")})
		res, err := h.ex.Execute(h.ctx, gatewayRequest(h, are.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`))
		require.Error(t, err)
		require.Contains(t, err.Error(), "cursor commit failed")
		require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
		require.NotEmpty(t, res.Invocation.StdoutArtifactID)
		require.NotEmpty(t, res.Artifacts)
		stored, err := h.records.GetToolInvocation(h.ctx, res.Invocation.ID)
		require.NoError(t, err)
		require.Equal(t, domain.InvocationFailed, stored.Status)
		events, err := h.records.ListEventsByKindAndActor(h.ctx, "l3_audit_read_failed", testEngagementID)
		require.NoError(t, err)
		require.NotEmpty(t, events)
		cursor, err := h.records.GetRTNetAuditCursor(h.ctx, testEngagementID)
		require.NoError(t, err)
		require.Equal(t, int64(0), cursor)
		require.Equal(t, 1, failing.appendSeen)
	})
}

func TestGatewayAuditDrainConcurrentSameEngagement(t *testing.T) {
	withGatewayManifest(t, gatewayTestManifest(true))
	h, _, audit, _ := setupGatewayHarness(t)
	// Prepare two approved requests concurrently drained with entries 1..4.
	reqAPrep := gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`)
	reqAPrep.RunID = "run-audit-a"
	areA := h.requireApproval(reqAPrep)
	h.approve(areA.ApprovalID)
	audit.setEntries(
		rtnet.AuditEntry{Seq: 1, EngagementID: testEngagementID, Action: "allow", Reason: "allow_rule"},
		rtnet.AuditEntry{Seq: 2, EngagementID: testEngagementID, Action: "allow", Reason: "allow_rule"},
		rtnet.AuditEntry{Seq: 3, EngagementID: testEngagementID, Action: "deny", Reason: "default_drop"},
		rtnet.AuditEntry{Seq: 4, EngagementID: testEngagementID, Action: "allow", Reason: "allow_rule"},
	)
	audit.nextSeq = 4
	// Two concurrent executions each with their own RunResult; fake audit
	// returns entries based on the persisted cursor.
	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-gw", ExitCode: 0, Stdout: []byte("ok\n")})
	reqBPrep := gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`)
	reqBPrep.RunID = "run-audit-b"
	areB := h.requireApprovalWith(h.ex, reqBPrep)
	h.approve(areB.ApprovalID)
	reqA := gatewayRequest(h, areA.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`)
	reqA.RunID = "run-audit-a"
	reqB := gatewayRequest(h, areB.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`)
	reqB.RunID = "run-audit-b"
	start := make(chan struct{})
	errs := make(chan error, 2)
	for _, req := range []ExecuteRequest{reqA, reqB} {
		r := req
		go func() {
			<-start
			_, err := h.ex.Execute(h.ctx, r)
			errs <- err
		}()
	}
	close(start)
	for i := 0; i < 2; i++ {
		require.NoError(t, <-errs)
	}
	// Exactly four events emitted (no duplicates/loss).
	allowed, err := h.records.ListEventsByKindAndActor(h.ctx, "network_flow_allowed", testEngagementID)
	require.NoError(t, err)
	denied, err := h.records.ListEventsByKindAndActor(h.ctx, "network_flow_denied", testEngagementID)
	require.NoError(t, err)
	require.Len(t, allowed, 3)
	require.Len(t, denied, 1)
	cursor, err := h.records.GetRTNetAuditCursor(h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Equal(t, int64(4), cursor)
	// First call started at 0; second saw cursor 4 or 0 depending ordering:
	// whichever drains first advances cursor before the second calls AuditSince.
	calls := audit.getSinceCalls()
	require.Len(t, calls, 2)
	require.ElementsMatch(t, []int64{0, 4}, calls)
}

func TestGatewayRunToolSpecOmitsControlPlaneEnvAndProxy(t *testing.T) {
	// The sandbox package owns buildToolEnv (covered by
	// TestBuildToolEnvStripsRTNetAndGuardKeys); a toolexec gateway spec never
	// populates Env and clears proxy URLs.
	withGatewayManifest(t, gatewayTestManifest(true))
	h, _, _, _ := setupGatewayHarness(t)
	are := h.requireApproval(gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`))
	h.approve(are.ApprovalID)
	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-gw", ExitCode: 0, Stdout: []byte("ok\n")})
	_, err := h.ex.Execute(h.ctx, gatewayRequest(h, are.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`))
	require.NoError(t, err)
	specs := h.sb.getRunSpecs()
	require.Len(t, specs, 1)
	require.Nil(t, specs[0].Env)
	require.Empty(t, specs[0].ProxyURL)
	require.True(t, specs[0].Gateway)
}

func TestGatewayApprovalHashBindingMatchesApprovalHashHelper(t *testing.T) {
	withGatewayManifest(t, gatewayTestManifest(true))
	h, _, _, _ := setupGatewayHarness(t)
	req := gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`)
	are := h.requireApproval(req)
	require.Len(t, are.Approval.InvocationHash, 64)

	manifest := gatewayTestManifest(true)
	canonicalArgs, argsObj, err := canonicalizeArgs(req.Args)
	require.NoError(t, err)
	effective, err := toolcatalog.ActionPolicyForManifest(manifest, argsObj)
	require.NoError(t, err)
	scopeJSON, err := canonicalScopeRulesJSON(req.ScopeRules)
	require.NoError(t, err)
	var proposed map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(are.Approval.ProposedActionJSON), &proposed))
	l3Bytes := proposed["l3_policy"]
	require.NotEmpty(t, l3Bytes)

	want, err := approvalhash.Compute(approvalhash.Binding{
		EngagementID:    testEngagementID,
		ToolName:        gatewayTestToolName,
		ValidatedArgs:   json.RawMessage(canonicalArgs),
		EffectivePolicy: effective,
		ImageRef:        manifest.Image,
		ImageDigest:     "sha256:runtime-image",
		NetworkMode:     effective.NetworkMode,
		L3PolicyJSON:    l3Bytes,
		Extra:           map[string]string{"scope_rules": scopeJSON},
	})
	require.NoError(t, err)
	require.Equal(t, want, are.Approval.InvocationHash,
		"approval hash must match canonical approvalhash.Compute binding")
	got, err := computeInvocationHash(testEngagementID, manifest, canonicalArgs, argsObj, effective, scopeJSON, "sha256:runtime-image", l3Bytes)
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestGatewayExclusionsFailClosedForCIDRTargetsAndPortScopes(t *testing.T) {
	withGatewayManifest(t, gatewayTestManifest(true))
	cases := []struct {
		name         string
		includePorts string
		excludeValue string
		excludePorts string
		reqPorts     string
		wantDeny     bool
		wantAllow    []rtnet.AllowRule
		wantExclude  []string
	}{
		{
			name:         "ip exclude inside cidr matching port",
			includePorts: "80", excludeValue: "10.20.30.5", excludePorts: "80", reqPorts: "80", wantDeny: true,
		},
		{
			name:         "url exclude inside cidr matching port",
			includePorts: "80", excludeValue: "http://10.20.30.5:80", reqPorts: "80", wantDeny: true,
		},
		{
			name:         "unscoped ip exclude inside cidr",
			includePorts: "80", excludeValue: "10.20.30.5", reqPorts: "80", wantDeny: true,
		},
		{
			name:         "cidr exclude overlaps cidr target",
			includePorts: "80", excludeValue: "10.20.30.0/25", reqPorts: "80", wantDeny: true,
		},
		{
			name:         "ip exclude inside cidr nonmatching port",
			includePorts: "80", excludeValue: "10.20.30.5", excludePorts: "8080", reqPorts: "80",
			wantAllow: []rtnet.AllowRule{{CIDR: "10.20.30.0/24", Port: "80", Protocol: "tcp"}},
		},
		{
			name:         "url exclude inside cidr nonmatching port",
			includePorts: "80", excludeValue: "http://10.20.30.5:8080", reqPorts: "80",
			wantAllow: []rtnet.AllowRule{{CIDR: "10.20.30.0/24", Port: "80", Protocol: "tcp"}},
		},
		{
			name:         "port-scoped exclude matches one of multiple ports",
			includePorts: "80,8080", excludeValue: "10.20.30.5", excludePorts: "8080", reqPorts: "80,8080", wantDeny: true,
		},
		{
			name:         "disjoint unscoped cidr exclude preserved",
			includePorts: "80", excludeValue: "10.20.31.0/24", reqPorts: "80",
			wantAllow:   []rtnet.AllowRule{{CIDR: "10.20.30.0/24", Port: "80", Protocol: "tcp"}},
			wantExclude: []string{"10.20.31.0/24"},
		},
		{
			name:         "domain exclude against cidr fails closed",
			includePorts: "80", excludeValue: "admin.example.test", reqPorts: "80", wantDeny: true,
		},
		{
			name:         "url hostname exclude against cidr fails closed",
			includePorts: "80", excludeValue: "http://admin.example.test:80", reqPorts: "80", wantDeny: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, guard, _, _ := setupGatewayHarness(t)
			h.scopeRules = []domain.ScopeRule{
				{
					ID: "rule-cidr", EngagementID: testEngagementID,
					Type: domain.ScopeCIDR, Value: "10.20.30.0/24", Ports: tc.includePorts,
					CreatedAt: h.clock.Now(),
				},
				{
					ID: "exclude-1", EngagementID: testEngagementID,
					Type: domain.ScopeExclude, Value: tc.excludeValue, Ports: tc.excludePorts,
					CreatedAt: h.clock.Now(),
				},
			}
			args := fmt.Sprintf(`{"target":"10.20.30.0/24","ports":%q}`, tc.reqPorts)
			req := gatewayRequest(h, "", args)
			if tc.wantDeny {
				_, err := h.ex.Execute(h.ctx, req)
				require.Error(t, err)
				require.ErrorIs(t, err, ErrDenied)
				require.ErrorIs(t, err, ErrScopeDenied)
				require.Empty(t, h.sb.getRunSpecs())
				require.Empty(t, guard.getSnapshots())
				return
			}
			are := h.requireApproval(req)
			h.approve(are.ApprovalID)
			h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-gw", ExitCode: 0, Stdout: []byte("ok\n")})
			_, err := h.ex.Execute(h.ctx, gatewayRequest(h, are.ApprovalID, args))
			require.NoError(t, err)
			snaps := guard.getSnapshots()
			require.Len(t, snaps, 1)
			eng := snaps[0].Engagements[testEngagementID]
			require.Equal(t, tc.wantAllow, eng.Allow)
			require.Equal(t, tc.wantExclude, eng.Exclude)
		})
	}
}

func TestGatewayStoredRebuildPreservesProtocolsPerEngagement(t *testing.T) {
	withGatewayManifest(t, gatewayTestManifest(true))
	h, guard, _, _ := setupGatewayHarness(t)

	// Engagement A uses a tcp-only manifest.
	reqA := gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`)
	areA := h.requireApproval(reqA)
	h.approve(areA.ApprovalID)
	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-a", ExitCode: 0, Stdout: []byte("ok\n")})
	_, err := h.ex.Execute(h.ctx, gatewayRequest(h, areA.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`))
	require.NoError(t, err)
	snaps := guard.getSnapshots()
	require.Len(t, snaps, 1)
	wantA := []rtnet.AllowRule{{IP: "10.20.30.40", Port: "8080", Protocol: "tcp"}}
	require.Equal(t, wantA, snaps[0].Engagements[testEngagementID].Allow)

	// Engagement B uses a udp+tcp manifest.
	addSecondEngagement(t, h, "eng-2", "10.20.30.41", "172.30.2.0/24")
	manifestWithUDP := gatewayTestManifest(true)
	manifestWithUDP.GatewayProtocols = []string{"udp", "tcp"}
	withGatewayManifest(t, manifestWithUDP)
	eng2, err := h.records.GetEngagement(h.ctx, "eng-2")
	require.NoError(t, err)
	pol2, err := h.records.GetEngagementPolicy(h.ctx, "eng-2")
	require.NoError(t, err)
	scope2, err := h.records.ListScopeRules(h.ctx, "eng-2")
	require.NoError(t, err)
	reqB := ExecuteRequest{
		Engagement: *eng2, Policy: *pol2, ScopeRules: scope2,
		RateRules: h.rateRules, RateSettings: h.rateSettings,
		RunID: "run-b-proto", NodeID: "node-b",
		ToolName: gatewayTestToolName, Args: json.RawMessage(`{"target":"10.20.30.41","ports":"9090"}`),
	}
	areB := h.requireApproval(reqB)
	h.approve(areB.ApprovalID)
	reqB.ApprovalID = areB.ApprovalID
	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-b", ExitCode: 0, Stdout: []byte("ok\n")})
	_, err = h.ex.Execute(h.ctx, reqB)
	require.NoError(t, err)

	snaps = guard.getSnapshots()
	require.Len(t, snaps, 2)
	engA := snaps[1].Engagements[testEngagementID]
	engB := snaps[1].Engagements["eng-2"]
	require.Equal(t, wantA, engA.Allow, "A must remain exactly tcp-only after B push")
	for _, rule := range engA.Allow {
		require.Equal(t, "tcp", rule.Protocol)
	}
	require.Equal(t, rtnet.RatePolicy{
		PacketsPerSecond: 100, PacketBurst: 200,
		ConnectionsPerMinute: 60, ConnectionBurst: 10,
		MaxConcurrent: 2, DNSQueriesPerMinute: 60, DNSBurst: 10,
	}, engA.Rate)
	require.Equal(t, []rtnet.AllowRule{
		{IP: "10.20.30.41", Port: "9090", Protocol: "tcp"},
		{IP: "10.20.30.41", Port: "9090", Protocol: "udp"},
	}, engB.Allow)

	// Restart: a new Executor rebuilding A from persisted compiled policy must
	// preserve A's exact tcp-only rules when B pushes again.
	guard2 := &fakeNetGuard{}
	ex2 := &Executor{
		Store: h.records, Artifacts: h.art, Sandbox: h.sb, Guard: h.guard,
		ProxySecret: h.ex.ProxySecret, Now: h.clock.Now,
		NetGuard: guard2, NetAudit: &fakeNetAudit{}, AuditStore: h.records,
		Resolver: h.ex.Resolver, RTNetAdminToken: "net-admin-token",
	}
	reqB2 := reqB
	reqB2.RunID = "run-b-proto-restart"
	reqB2.ApprovalID = ""
	areB2 := h.requireApprovalWith(ex2, reqB2)
	h.approve(areB2.ApprovalID)
	reqB2.ApprovalID = areB2.ApprovalID
	_, err = ex2.Execute(h.ctx, reqB2)
	require.NoError(t, err)
	restartSnaps := guard2.getSnapshots()
	require.Len(t, restartSnaps, 1)
	require.Equal(t, engA, restartSnaps[0].Engagements[testEngagementID],
		"A's stored compiled policy must rebuild exactly after restart")
	require.Equal(t, engB, restartSnaps[0].Engagements["eng-2"])
}

func TestGatewayStoredPolicyMissingOrCorruptFailsClosed(t *testing.T) {
	t.Run("missing stored compiled policy", func(t *testing.T) {
		withGatewayManifest(t, gatewayTestManifest(true))
		h, guard, _, _ := setupGatewayHarness(t)
		addSecondEngagement(t, h, "eng-2", "10.20.30.41", "172.30.2.0/24")
		reqA := gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`)
		areA := h.requireApproval(reqA)
		h.approve(areA.ApprovalID)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-a", ExitCode: 0, Stdout: []byte("ok\n")})
		res, err := h.ex.Execute(h.ctx, gatewayRequest(h, areA.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`))
		require.Error(t, err)
		require.Contains(t, err.Error(), "eng-2")
		require.Contains(t, err.Error(), "compiled L3 policy")
		require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, guard.getSnapshots())
	})

	t.Run("corrupt stored compiled policy", func(t *testing.T) {
		withGatewayManifest(t, gatewayTestManifest(true))
		h, guard, _, _ := setupGatewayHarness(t)
		addSecondEngagement(t, h, "eng-2", "10.20.30.41", "172.30.2.0/24")
		require.NoError(t, h.records.PutSetting(h.ctx, storedGatewayPolicyKey("eng-2"), "{not-json", h.clock.Now()))
		reqA := gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`)
		areA := h.requireApproval(reqA)
		h.approve(areA.ApprovalID)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-a", ExitCode: 0, Stdout: []byte("ok\n")})
		res, err := h.ex.Execute(h.ctx, gatewayRequest(h, areA.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`))
		require.Error(t, err)
		require.Contains(t, err.Error(), "eng-2")
		require.Contains(t, err.Error(), "decode stored compiled L3 policy")
		require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, guard.getSnapshots())
	})

	t.Run("missing stored policy row does not fall back to in-memory cache", func(t *testing.T) {
		withGatewayManifest(t, gatewayTestManifest(true))
		h, guard, _, _ := setupGatewayHarness(t)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-a", ExitCode: 0, Stdout: []byte("ok\n")})
		// Prime A first so its post-push stored compiled policy exists.
		areA0 := h.requireApproval(gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`))
		h.approve(areA0.ApprovalID)
		_, err := h.ex.Execute(h.ctx, gatewayRequest(h, areA0.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`))
		require.NoError(t, err)
		addSecondEngagement(t, h, "eng-2", "10.20.30.41", "172.30.2.0/24")
		eng2, err := h.records.GetEngagement(h.ctx, "eng-2")
		require.NoError(t, err)
		pol2, err := h.records.GetEngagementPolicy(h.ctx, "eng-2")
		require.NoError(t, err)
		scope2, err := h.records.ListScopeRules(h.ctx, "eng-2")
		require.NoError(t, err)
		reqB := ExecuteRequest{
			Engagement: *eng2, Policy: *pol2, ScopeRules: scope2,
			RateRules: h.rateRules, RateSettings: h.rateSettings,
			RunID: "run-b-cache", NodeID: "node-b",
			ToolName: gatewayTestToolName, Args: json.RawMessage(`{"target":"10.20.30.41","ports":"9090"}`),
		}
		areB := h.requireApproval(reqB)
		h.approve(areB.ApprovalID)
		reqB.ApprovalID = areB.ApprovalID
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-b", ExitCode: 0, Stdout: []byte("ok\n")})
		_, err = h.ex.Execute(h.ctx, reqB)
		require.NoError(t, err)
		require.Len(t, guard.getSnapshots(), 2)

		// Remove B's stored policy row and compiled policy record; older code
		// would have fallen back to the in-memory l3Policies cache.
		_, err = h.records.DB().ExecContext(h.ctx, `DELETE FROM engagement_policies WHERE engagement_id=?`, "eng-2")
		require.NoError(t, err)
		require.NoError(t, h.records.DeleteSetting(h.ctx, storedGatewayPolicyKey("eng-2")))

		reqA2 := gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`)
		reqA2.RunID = "run-a-cache-2"
		areA := h.requireApproval(reqA2)
		h.approve(areA.ApprovalID)
		reqA2.ApprovalID = areA.ApprovalID
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-a", ExitCode: 0, Stdout: []byte("ok\n")})
		res, err := h.ex.Execute(h.ctx, reqA2)
		require.Error(t, err)
		require.Contains(t, err.Error(), "eng-2")
		require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
		require.Len(t, guard.getSnapshots(), 2, "failed push must not publish a new snapshot")
		require.Len(t, h.sb.getRunSpecs(), 2, "only A/B's earlier containers may have run")
	})
}

func TestGatewayAuditDrainSkipsStaleOrDuplicateSeq(t *testing.T) {
	withGatewayManifest(t, gatewayTestManifest(true))
	h, _, audit, _ := setupGatewayHarness(t)
	audit.setEntries(
		rtnet.AuditEntry{Seq: 1, EngagementID: testEngagementID, Action: "allow", Reason: "allow_rule"},
		rtnet.AuditEntry{Seq: 2, EngagementID: testEngagementID, Action: "allow", Reason: "allow_rule"},
	)
	audit.nextSeq = 2
	req1 := gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`)
	req1.RunID = "run-stale-1"
	are1 := h.requireApproval(req1)
	h.approve(are1.ApprovalID)
	req1.ApprovalID = are1.ApprovalID
	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-gw", ExitCode: 0, Stdout: []byte("ok\n")})
	_, err := h.ex.Execute(h.ctx, req1)
	require.NoError(t, err)
	cursor, err := h.records.GetRTNetAuditCursor(h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Equal(t, int64(2), cursor)

	// Misbehaving server returns already-drained entries plus new ones.
	audit.setEntries(
		rtnet.AuditEntry{Seq: 1, EngagementID: testEngagementID, Action: "allow", Reason: "allow_rule"},
		rtnet.AuditEntry{Seq: 2, EngagementID: testEngagementID, Action: "allow", Reason: "allow_rule"},
		rtnet.AuditEntry{Seq: 3, EngagementID: testEngagementID, Action: "deny", Reason: "default_drop"},
		rtnet.AuditEntry{Seq: 4, EngagementID: testEngagementID, Action: "allow", Reason: "allow_rule"},
	)
	audit.nextSeq = 4
	audit.setReturnAll(true)
	req2 := gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`)
	req2.RunID = "run-stale-2"
	are2 := h.requireApproval(req2)
	h.approve(are2.ApprovalID)
	req2.ApprovalID = are2.ApprovalID
	_, err = h.ex.Execute(h.ctx, req2)
	require.NoError(t, err)
	require.Equal(t, []int64{0, 2}, audit.getSinceCalls())
	allowed, err := h.records.ListEventsByKindAndActor(h.ctx, "network_flow_allowed", testEngagementID)
	require.NoError(t, err)
	require.Len(t, allowed, 3, "seq 1/2 must not be re-emitted; seq 4 appended once")
	denied, err := h.records.ListEventsByKindAndActor(h.ctx, "network_flow_denied", testEngagementID)
	require.NoError(t, err)
	require.Len(t, denied, 1)
	cursor, err = h.records.GetRTNetAuditCursor(h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Equal(t, int64(4), cursor)
	require.NoError(t, h.records.VerifyEventChain(h.ctx))
}

func TestGatewayOptionalDCTargetValidatedResolvedAndFailsClosed(t *testing.T) {
	manifest := gatewayTestManifest(true)
	var schema map[string]any
	require.NoError(t, json.Unmarshal(manifest.InputSchema, &schema))
	schema["properties"].(map[string]any)["dc"] = map[string]any{"type": "string", "minLength": 1}
	rawSchema, err := json.Marshal(schema)
	require.NoError(t, err)
	manifest.InputSchema = rawSchema
	withGatewayManifest(t, manifest)

	t.Run("out of scope dc denied", func(t *testing.T) {
		h, guard, _, resolver := setupGatewayHarness(t)
		resolver.set("app.example.test", "203.0.113.9")
		h.scopeRules = []domain.ScopeRule{{
			ID: "r-app", EngagementID: testEngagementID,
			Type: domain.ScopeDomain, Value: "app.example.test", Ports: "8080",
		}}
		_, err := h.ex.Execute(h.ctx, gatewayRequest(h, "", `{"target":"app.example.test","dc":"10.9.9.9","ports":"8080"}`))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.ErrorIs(t, err, ErrScopeDenied)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, guard.getSnapshots())
	})

	t.Run("dc resolved and pinned in allow rules", func(t *testing.T) {
		h, guard, _, resolver := setupGatewayHarness(t)
		resolver.set("app.example.test", "203.0.113.9")
		resolver.set("dc.example.test", "10.20.30.50")
		h.scopeRules = []domain.ScopeRule{
			{ID: "r-app", EngagementID: testEngagementID, Type: domain.ScopeDomain, Value: "app.example.test", Ports: "8080"},
			{ID: "r-dc", EngagementID: testEngagementID, Type: domain.ScopeDomain, Value: "dc.example.test", Ports: "8080"},
		}
		args := `{"target":"app.example.test","dc":"dc.example.test","ports":"8080"}`
		are := h.requireApproval(gatewayRequest(h, "", args))
		h.approve(are.ApprovalID)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-gw", ExitCode: 0, Stdout: []byte("ok\n")})
		_, err := h.ex.Execute(h.ctx, gatewayRequest(h, are.ApprovalID, args))
		require.NoError(t, err)
		snaps := guard.getSnapshots()
		require.Len(t, snaps, 1)
		eng := snaps[0].Engagements[testEngagementID]
		require.Equal(t, []rtnet.AllowRule{
			{IP: "10.20.30.50", Port: "8080", Protocol: "tcp"},
			{IP: "203.0.113.9", Port: "8080", Protocol: "tcp"},
		}, eng.Allow)
		require.Equal(t, []string{"app.example.test", "dc.example.test"}, eng.DNSAllow)
	})

	t.Run("optional dc absent", func(t *testing.T) {
		h, guard, _, resolver := setupGatewayHarness(t)
		resolver.set("app.example.test", "203.0.113.9")
		h.scopeRules = []domain.ScopeRule{{
			ID: "r-app", EngagementID: testEngagementID,
			Type: domain.ScopeDomain, Value: "app.example.test", Ports: "8080",
		}}
		args := `{"target":"app.example.test","ports":"8080"}`
		are := h.requireApproval(gatewayRequest(h, "", args))
		h.approve(are.ApprovalID)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-gw", ExitCode: 0, Stdout: []byte("ok\n")})
		_, err := h.ex.Execute(h.ctx, gatewayRequest(h, are.ApprovalID, args))
		require.NoError(t, err)
		require.Len(t, guard.getSnapshots(), 1)
	})
}

func TestGatewayArtifactStoreFailureStillDrainsAudit(t *testing.T) {
	withGatewayManifest(t, gatewayTestManifest(true))

	t.Run("artifact failure drains audit and fails invocation", func(t *testing.T) {
		h, guard, audit, _ := setupGatewayHarness(t)
		h.ex.Artifacts = &artifacts.Store{Records: h.records, Dir: ""}
		audit.setEntries(rtnet.AuditEntry{
			Seq: 1, EngagementID: testEngagementID, Segment: "rt-l3-eng-1",
			SrcIP: "172.30.1.3", DstIP: "10.20.30.40", DstPort: "8080", Protocol: "tcp",
			Action: "allow", Reason: "allow_rule", Rule: "10.20.30.40|tcp|8080", Packets: 1, Bytes: 60,
		})
		audit.nextSeq = 1
		are := h.requireApproval(gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`))
		h.approve(are.ApprovalID)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-gw", ExitCode: 0, Stdout: []byte("artifact-body\n")})
		res, err := h.ex.Execute(h.ctx, gatewayRequest(h, are.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`))
		require.Error(t, err)
		require.Contains(t, err.Error(), "artifact")
		require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
		require.Equal(t, []int64{0}, audit.getSinceCalls())
		allowed, listErr := h.records.ListEventsByKindAndActor(h.ctx, "network_flow_allowed", testEngagementID)
		require.NoError(t, listErr)
		require.Len(t, allowed, 1)
		cursor, cursorErr := h.records.GetRTNetAuditCursor(h.ctx, testEngagementID)
		require.NoError(t, cursorErr)
		require.Equal(t, int64(1), cursor)
		require.Len(t, guard.getSnapshots(), 1)
		stored, getErr := h.records.GetToolInvocation(h.ctx, res.Invocation.ID)
		require.NoError(t, getErr)
		require.Equal(t, domain.InvocationFailed, stored.Status)
	})

	t.Run("artifact and audit errors joined with failure event", func(t *testing.T) {
		h, guard, audit, _ := setupGatewayHarness(t)
		h.ex.Artifacts = &artifacts.Store{Records: h.records, Dir: ""}
		audit.setError(errors.New("audit ring unavailable"))
		are := h.requireApproval(gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`))
		h.approve(are.ApprovalID)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-gw", ExitCode: 0, Stdout: []byte("artifact-body\n")})
		res, err := h.ex.Execute(h.ctx, gatewayRequest(h, are.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`))
		require.Error(t, err)
		require.Contains(t, err.Error(), "artifact")
		require.Contains(t, err.Error(), "audit")
		require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
		require.Equal(t, []int64{0}, audit.getSinceCalls())
		events, listErr := h.records.ListEventsByKindAndActor(h.ctx, "l3_audit_read_failed", testEngagementID)
		require.NoError(t, listErr)
		require.NotEmpty(t, events)
		cursor, cursorErr := h.records.GetRTNetAuditCursor(h.ctx, testEngagementID)
		require.NoError(t, cursorErr)
		require.Equal(t, int64(0), cursor)
		require.Len(t, guard.getSnapshots(), 1)
	})
}

func TestGatewayStoredPolicyFingerprintBindsScopeAndL3Policy(t *testing.T) {
	t.Run("scope change after persist fails closed on other engagement push", func(t *testing.T) {
		withGatewayManifest(t, gatewayTestManifest(true))
		h, guard, _, _ := setupGatewayHarness(t)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-a", ExitCode: 0, Stdout: []byte("ok\n")})
		areA := h.requireApproval(gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`))
		h.approve(areA.ApprovalID)
		_, err := h.ex.Execute(h.ctx, gatewayRequest(h, areA.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`))
		require.NoError(t, err)
		require.Len(t, guard.getSnapshots(), 1)

		// Narrow A's scope after its compiled policy was persisted: add a
		// port-scoped exclusion and change the include rule's ports.
		require.NoError(t, h.records.AddScopeRule(h.ctx, domain.ScopeRule{
			ID: "exclude-late", EngagementID: testEngagementID,
			Type: domain.ScopeExclude, Value: "10.20.30.40", Ports: "8080",
		}))
		require.NoError(t, h.records.DeleteScopeRule(h.ctx, "rule-ip-1"))
		require.NoError(t, h.records.AddScopeRule(h.ctx, domain.ScopeRule{
			ID: "rule-ip-1", EngagementID: testEngagementID,
			Type: domain.ScopeIP, Value: "10.20.30.40", Ports: "8080,8443",
		}))

		addSecondEngagement(t, h, "eng-2", "10.20.30.41", "172.30.2.0/24")
		eng2, err := h.records.GetEngagement(h.ctx, "eng-2")
		require.NoError(t, err)
		pol2, err := h.records.GetEngagementPolicy(h.ctx, "eng-2")
		require.NoError(t, err)
		scope2, err := h.records.ListScopeRules(h.ctx, "eng-2")
		require.NoError(t, err)
		reqB := ExecuteRequest{
			Engagement: *eng2, Policy: *pol2, ScopeRules: scope2,
			RateRules: h.rateRules, RateSettings: h.rateSettings,
			RunID: "run-stale-scope", NodeID: "node-2",
			ToolName: gatewayTestToolName, Args: json.RawMessage(`{"target":"10.20.30.41","ports":"9090"}`),
		}
		areB := h.requireApproval(reqB)
		h.approve(areB.ApprovalID)
		reqB.ApprovalID = areB.ApprovalID
		res, err := h.ex.Execute(h.ctx, reqB)
		require.Error(t, err)
		require.Contains(t, err.Error(), testEngagementID)
		require.Contains(t, err.Error(), "fingerprint")
		require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
		require.Len(t, guard.getSnapshots(), 1, "stale A must not be republished")
		require.Len(t, h.sb.getRunSpecs(), 1)
		events, err := h.records.ListEventsByKindAndActor(h.ctx, "l3_gateway_policy_failed", "eng-2")
		require.NoError(t, err)
		require.NotEmpty(t, events)
		require.Contains(t, events[len(events)-1].PayloadJSON, "fingerprint")
	})

	t.Run("engagement L3 policy change after persist fails closed", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(*domain.EngagementPolicy)
			want   string
		}{
			{
				name: "lowered cap override",
				mutate: func(p *domain.EngagementPolicy) {
					p.L3MaxPacketsPerSecond = 50
				},
				want: "fingerprint",
			},
			{
				name: "gateway disabled",
				mutate: func(p *domain.EngagementPolicy) {
					p.L3GatewayEnabled = false
				},
				want: "disabled",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				withGatewayManifest(t, gatewayTestManifest(true))
				h, guard, _, _ := setupGatewayHarness(t)
				h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-a", ExitCode: 0, Stdout: []byte("ok\n")})
				areA := h.requireApproval(gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`))
				h.approve(areA.ApprovalID)
				_, err := h.ex.Execute(h.ctx, gatewayRequest(h, areA.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`))
				require.NoError(t, err)

				polA, err := h.records.GetEngagementPolicy(h.ctx, testEngagementID)
				require.NoError(t, err)
				tc.mutate(polA)
				polA.UpdatedAt = h.clock.Now()
				require.NoError(t, h.records.UpsertEngagementPolicy(h.ctx, *polA))

				addSecondEngagement(t, h, "eng-2", "10.20.30.41", "172.30.2.0/24")
				eng2, err := h.records.GetEngagement(h.ctx, "eng-2")
				require.NoError(t, err)
				pol2, err := h.records.GetEngagementPolicy(h.ctx, "eng-2")
				require.NoError(t, err)
				scope2, err := h.records.ListScopeRules(h.ctx, "eng-2")
				require.NoError(t, err)
				reqB := ExecuteRequest{
					Engagement: *eng2, Policy: *pol2, ScopeRules: scope2,
					RateRules: h.rateRules, RateSettings: h.rateSettings,
					RunID: "run-stale-policy", NodeID: "node-2",
					ToolName: gatewayTestToolName, Args: json.RawMessage(`{"target":"10.20.30.41","ports":"9090"}`),
				}
				areB := h.requireApproval(reqB)
				h.approve(areB.ApprovalID)
				reqB.ApprovalID = areB.ApprovalID
				res, err := h.ex.Execute(h.ctx, reqB)
				require.Error(t, err)
				require.Contains(t, err.Error(), testEngagementID)
				require.Contains(t, err.Error(), tc.want)
				require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
				require.Len(t, guard.getSnapshots(), 1, "stale A must not be republished")
				require.Len(t, h.sb.getRunSpecs(), 1)
			})
		}
	})

	t.Run("missing or corrupt fingerprint fails closed", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(map[string]any)
			want   string
		}{
			{
				name: "missing fingerprint",
				mutate: func(raw map[string]any) {
					delete(raw, "fingerprint")
				},
				want: "missing scope/L3 policy fingerprint",
			},
			{
				name: "corrupt fingerprint",
				mutate: func(raw map[string]any) {
					raw["fingerprint"] = "0000000000000000000000000000000000000000000000000000000000000000"
				},
				want: "does not match current scope/L3 policy fingerprint",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				withGatewayManifest(t, gatewayTestManifest(true))
				h, guard, _, _ := setupGatewayHarness(t)
				h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-a", ExitCode: 0, Stdout: []byte("ok\n")})
				areA := h.requireApproval(gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`))
				h.approve(areA.ApprovalID)
				_, err := h.ex.Execute(h.ctx, gatewayRequest(h, areA.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`))
				require.NoError(t, err)

				storedRaw, err := h.records.GetSetting(h.ctx, storedGatewayPolicyKey(testEngagementID))
				require.NoError(t, err)
				var decoded map[string]any
				require.NoError(t, json.Unmarshal([]byte(storedRaw), &decoded))
				tc.mutate(decoded)
				encoded, err := json.Marshal(decoded)
				require.NoError(t, err)
				require.NoError(t, h.records.PutSetting(h.ctx, storedGatewayPolicyKey(testEngagementID), string(encoded), h.clock.Now()))

				addSecondEngagement(t, h, "eng-2", "10.20.30.41", "172.30.2.0/24")
				eng2, err := h.records.GetEngagement(h.ctx, "eng-2")
				require.NoError(t, err)
				pol2, err := h.records.GetEngagementPolicy(h.ctx, "eng-2")
				require.NoError(t, err)
				scope2, err := h.records.ListScopeRules(h.ctx, "eng-2")
				require.NoError(t, err)
				reqB := ExecuteRequest{
					Engagement: *eng2, Policy: *pol2, ScopeRules: scope2,
					RateRules: h.rateRules, RateSettings: h.rateSettings,
					RunID: "run-bad-fingerprint", NodeID: "node-2",
					ToolName: gatewayTestToolName, Args: json.RawMessage(`{"target":"10.20.30.41","ports":"9090"}`),
				}
				areB := h.requireApproval(reqB)
				h.approve(areB.ApprovalID)
				reqB.ApprovalID = areB.ApprovalID
				res, err := h.ex.Execute(h.ctx, reqB)
				require.Error(t, err)
				require.Contains(t, err.Error(), testEngagementID)
				require.Contains(t, err.Error(), tc.want)
				require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
				require.Len(t, guard.getSnapshots(), 1)
			})
		}
	})

	t.Run("unchanged scope rebuilds and global cap lowering clamps downward", func(t *testing.T) {
		withGatewayManifest(t, gatewayTestManifest(true))
		h, guard, _, _ := setupGatewayHarness(t)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-a", ExitCode: 0, Stdout: []byte("ok\n")})
		areA := h.requireApproval(gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`))
		h.approve(areA.ApprovalID)
		_, err := h.ex.Execute(h.ctx, gatewayRequest(h, areA.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`))
		require.NoError(t, err)

		// Global rate settings are intentionally outside the stored policy
		// fingerprint and are applied only as a downward clamp on rebuild.
		h.rateSettings.DefaultL3PacketsPerSecond = 40
		h.rateSettings.DefaultL3PacketBurst = 80
		h.rateSettings.UpdatedAt = h.clock.Now()
		require.NoError(t, h.records.UpsertRateLimitSettings(h.ctx, h.rateSettings))

		addSecondEngagement(t, h, "eng-2", "10.20.30.41", "172.30.2.0/24")
		eng2, err := h.records.GetEngagement(h.ctx, "eng-2")
		require.NoError(t, err)
		pol2, err := h.records.GetEngagementPolicy(h.ctx, "eng-2")
		require.NoError(t, err)
		scope2, err := h.records.ListScopeRules(h.ctx, "eng-2")
		require.NoError(t, err)
		reqB := ExecuteRequest{
			Engagement: *eng2, Policy: *pol2, ScopeRules: scope2,
			RateRules: h.rateRules, RateSettings: h.rateSettings,
			RunID: "run-clamp-b", NodeID: "node-2",
			ToolName: gatewayTestToolName, Args: json.RawMessage(`{"target":"10.20.30.41","ports":"9090"}`),
		}
		areB := h.requireApproval(reqB)
		h.approve(areB.ApprovalID)
		reqB.ApprovalID = areB.ApprovalID
		_, err = h.ex.Execute(h.ctx, reqB)
		require.NoError(t, err)
		snaps := guard.getSnapshots()
		require.Len(t, snaps, 2)
		engA := snaps[1].Engagements[testEngagementID]
		require.Equal(t, []rtnet.AllowRule{{IP: "10.20.30.40", Port: "8080", Protocol: "tcp"}}, engA.Allow)
		require.Equal(t, 40, engA.Rate.PacketsPerSecond)
		require.Equal(t, 80, engA.Rate.PacketBurst)
		require.Equal(t, 60, engA.Rate.ConnectionsPerMinute)
	})
}

func TestGatewayStoredPolicyPersistedOnlyAfterApprovalAndPush(t *testing.T) {
	t.Run("pending approval does not persist", func(t *testing.T) {
		withGatewayManifest(t, gatewayTestManifest(true))
		h, guard, _, _ := setupGatewayHarness(t)
		h.requireApproval(gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`))
		_, err := h.records.GetSetting(h.ctx, storedGatewayPolicyKey(testEngagementID))
		require.ErrorIs(t, err, store.ErrNotFound)
		require.Empty(t, guard.getSnapshots())
	})

	t.Run("denied approval does not persist", func(t *testing.T) {
		withGatewayManifest(t, gatewayTestManifest(true))
		h, guard, _, _ := setupGatewayHarness(t)
		are := h.requireApproval(gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`))
		require.NoError(t, h.records.DecideApproval(h.ctx, are.ApprovalID, domain.ApprovalDenied, "no", h.clock.Now()))
		_, err := h.ex.Execute(h.ctx, gatewayRequest(h, are.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`))
		require.ErrorIs(t, err, ErrApprovalInvalid)
		_, getErr := h.records.GetSetting(h.ctx, storedGatewayPolicyKey(testEngagementID))
		require.ErrorIs(t, getErr, store.ErrNotFound)
		require.Empty(t, guard.getSnapshots())
		require.Empty(t, h.sb.getRunSpecs())
	})

	t.Run("expired approval does not persist", func(t *testing.T) {
		withGatewayManifest(t, gatewayTestManifest(true))
		h, guard, _, _ := setupGatewayHarness(t)
		are := h.requireApproval(gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`))
		h.approve(are.ApprovalID)
		h.clock.Advance(ApprovalTTL + time.Second)
		_, err := h.ex.Execute(h.ctx, gatewayRequest(h, are.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`))
		require.ErrorIs(t, err, ErrApprovalInvalid)
		_, getErr := h.records.GetSetting(h.ctx, storedGatewayPolicyKey(testEngagementID))
		require.ErrorIs(t, getErr, store.ErrNotFound)
		require.Empty(t, guard.getSnapshots())
		require.Empty(t, h.sb.getRunSpecs())
	})

	t.Run("failed push leaves no newly stored policy", func(t *testing.T) {
		withGatewayManifest(t, gatewayTestManifest(true))
		h, guard, _, _ := setupGatewayHarness(t)
		are := h.requireApproval(gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`))
		h.approve(are.ApprovalID)
		guard.setError(errors.New("rtnet push rejected"))
		res, err := h.ex.Execute(h.ctx, gatewayRequest(h, are.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`))
		require.Error(t, err)
		require.Contains(t, err.Error(), "rtnet push rejected")
		require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
		_, getErr := h.records.GetSetting(h.ctx, storedGatewayPolicyKey(testEngagementID))
		require.ErrorIs(t, getErr, store.ErrNotFound)
		require.Empty(t, guard.getSnapshots())
		require.Empty(t, h.sb.getRunSpecs())
	})

	t.Run("failed push preserves previous valid stored policy", func(t *testing.T) {
		withGatewayManifest(t, gatewayTestManifest(true))
		h, guard, _, _ := setupGatewayHarness(t)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-a", ExitCode: 0, Stdout: []byte("ok\n")})
		are := h.requireApproval(gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`))
		h.approve(are.ApprovalID)
		_, err := h.ex.Execute(h.ctx, gatewayRequest(h, are.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`))
		require.NoError(t, err)
		rawOld, err := h.records.GetSetting(h.ctx, storedGatewayPolicyKey(testEngagementID))
		require.NoError(t, err)
		require.NotEmpty(t, rawOld)

		reqFail := gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`)
		reqFail.RunID = "run-push-fail"
		areFail := h.requireApproval(reqFail)
		h.approve(areFail.ApprovalID)
		reqFail.ApprovalID = areFail.ApprovalID
		guard.setError(errors.New("rtnet down"))
		_, err = h.ex.Execute(h.ctx, reqFail)
		require.Error(t, err)
		require.Contains(t, err.Error(), "rtnet down")
		rawAfter, err := h.records.GetSetting(h.ctx, storedGatewayPolicyKey(testEngagementID))
		require.NoError(t, err)
		require.Equal(t, rawOld, rawAfter)
		require.Len(t, guard.getSnapshots(), 1)

		// The preserved record still rebuilds successfully once rtnet recovers.
		guard.setError(nil)
		addSecondEngagement(t, h, "eng-2", "10.20.30.41", "172.30.2.0/24")
		eng2, err := h.records.GetEngagement(h.ctx, "eng-2")
		require.NoError(t, err)
		pol2, err := h.records.GetEngagementPolicy(h.ctx, "eng-2")
		require.NoError(t, err)
		scope2, err := h.records.ListScopeRules(h.ctx, "eng-2")
		require.NoError(t, err)
		reqB := ExecuteRequest{
			Engagement: *eng2, Policy: *pol2, ScopeRules: scope2,
			RateRules: h.rateRules, RateSettings: h.rateSettings,
			RunID: "run-after-fail", NodeID: "node-2",
			ToolName: gatewayTestToolName, Args: json.RawMessage(`{"target":"10.20.30.41","ports":"9090"}`),
		}
		areB := h.requireApproval(reqB)
		h.approve(areB.ApprovalID)
		reqB.ApprovalID = areB.ApprovalID
		_, err = h.ex.Execute(h.ctx, reqB)
		require.NoError(t, err)
		require.Len(t, guard.getSnapshots(), 2)
	})

	t.Run("successful push persists fingerprint and rebuilds exact", func(t *testing.T) {
		withGatewayManifest(t, gatewayTestManifest(true))
		h, guard, _, _ := setupGatewayHarness(t)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-a", ExitCode: 0, Stdout: []byte("ok\n")})
		are := h.requireApproval(gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`))
		h.approve(are.ApprovalID)
		_, err := h.ex.Execute(h.ctx, gatewayRequest(h, are.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`))
		require.NoError(t, err)
		require.Len(t, guard.getSnapshots(), 1)
		raw, err := h.records.GetSetting(h.ctx, storedGatewayPolicyKey(testEngagementID))
		require.NoError(t, err)
		var stored storedGatewayPolicy
		require.NoError(t, json.Unmarshal([]byte(raw), &stored))
		require.Len(t, stored.Fingerprint, 64)
		require.Equal(t, []string{"tcp"}, stored.Protocols)
		require.NotEmpty(t, stored.Policy.Allow)

		// Later rebuild of this persisted engagement reproduces it exactly.
		addSecondEngagement(t, h, "eng-2", "10.20.30.41", "172.30.2.0/24")
		eng2, err := h.records.GetEngagement(h.ctx, "eng-2")
		require.NoError(t, err)
		pol2, err := h.records.GetEngagementPolicy(h.ctx, "eng-2")
		require.NoError(t, err)
		scope2, err := h.records.ListScopeRules(h.ctx, "eng-2")
		require.NoError(t, err)
		reqB := ExecuteRequest{
			Engagement: *eng2, Policy: *pol2, ScopeRules: scope2,
			RateRules: h.rateRules, RateSettings: h.rateSettings,
			RunID: "run-success-rebuild", NodeID: "node-2",
			ToolName: gatewayTestToolName, Args: json.RawMessage(`{"target":"10.20.30.41","ports":"9090"}`),
		}
		areB := h.requireApproval(reqB)
		h.approve(areB.ApprovalID)
		reqB.ApprovalID = areB.ApprovalID
		_, err = h.ex.Execute(h.ctx, reqB)
		require.NoError(t, err)
		snaps := guard.getSnapshots()
		require.Len(t, snaps, 2)
		require.Equal(t, stored.Policy.Allow, snaps[1].Engagements[testEngagementID].Allow)
	})
}

func TestGatewayPostPushPersistFailureInvalidatesStoredPolicy(t *testing.T) {
	withGatewayManifest(t, gatewayTestManifest(true))
	h, guard, _, _ := setupGatewayHarness(t)
	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-a", ExitCode: 0, Stdout: []byte("ok\n")})
	are := h.requireApproval(gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`))
	h.approve(are.ApprovalID)
	_, err := h.ex.Execute(h.ctx, gatewayRequest(h, are.ApprovalID, `{"target":"10.20.30.40","ports":"8080"}`))
	require.NoError(t, err)
	require.Len(t, guard.getSnapshots(), 1)

	key := storedGatewayPolicyKey(testEngagementID)
	_, err = h.records.DB().ExecContext(h.ctx, `CREATE TRIGGER fail_l3_policy_insert BEFORE INSERT ON settings WHEN NEW.key = '`+key+`' BEGIN SELECT RAISE(ABORT, 'injected persist failure'); END`)
	require.NoError(t, err)
	_, err = h.records.DB().ExecContext(h.ctx, `CREATE TRIGGER fail_l3_policy_update BEFORE UPDATE ON settings WHEN NEW.key = '`+key+`' BEGIN SELECT RAISE(ABORT, 'injected persist failure'); END`)
	require.NoError(t, err)

	req2 := gatewayRequest(h, "", `{"target":"10.20.30.40","ports":"8080"}`)
	req2.RunID = "run-persist-fail"
	are2 := h.requireApproval(req2)
	h.approve(are2.ApprovalID)
	req2.ApprovalID = are2.ApprovalID
	res, err := h.ex.Execute(h.ctx, req2)
	require.Error(t, err)
	require.Contains(t, err.Error(), "persist L3 gateway policy after push")
	require.Contains(t, err.Error(), "injected persist failure")
	require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
	// The post-push rtnet snapshot was applied and the previous stored policy
	// was invalidated rather than left stale.
	require.Len(t, guard.getSnapshots(), 2)
	_, getErr := h.records.GetSetting(h.ctx, key)
	require.ErrorIs(t, getErr, store.ErrNotFound)
	events, err := h.records.ListEventsByKindAndActor(h.ctx, "l3_gateway_policy_failed", testEngagementID)
	require.NoError(t, err)
	require.NotEmpty(t, events)
	require.Contains(t, events[len(events)-1].PayloadJSON, "persist L3 gateway policy after push")

	// A later push rebuilding A from store must fail closed instead of
	// resurrecting the stale pre-failure stored policy.
	addSecondEngagement(t, h, "eng-2", "10.20.30.41", "172.30.2.0/24")
	eng2, err := h.records.GetEngagement(h.ctx, "eng-2")
	require.NoError(t, err)
	pol2, err := h.records.GetEngagementPolicy(h.ctx, "eng-2")
	require.NoError(t, err)
	scope2, err := h.records.ListScopeRules(h.ctx, "eng-2")
	require.NoError(t, err)
	reqB := ExecuteRequest{
		Engagement: *eng2, Policy: *pol2, ScopeRules: scope2,
		RateRules: h.rateRules, RateSettings: h.rateSettings,
		RunID: "run-after-persist-fail", NodeID: "node-2",
		ToolName: gatewayTestToolName, Args: json.RawMessage(`{"target":"10.20.30.41","ports":"9090"}`),
	}
	areB := h.requireApproval(reqB)
	h.approve(areB.ApprovalID)
	reqB.ApprovalID = areB.ApprovalID
	resB, errB := h.ex.Execute(h.ctx, reqB)
	require.Error(t, errB)
	require.Contains(t, errB.Error(), testEngagementID)
	require.Contains(t, errB.Error(), "stored compiled L3 policy")
	require.Equal(t, domain.InvocationFailed, resB.Invocation.Status)
	require.Len(t, guard.getSnapshots(), 2, "failed rebuild must not publish a snapshot")
	require.Len(t, h.sb.getRunSpecs(), 1, "only A's earlier container may have run")
}

// TestL3GatewayLabSmoke is the guarded real-dind smoke for the L3 gateway.
// It is skipped unless RT_M6_LAB_SMOKE=1. When enabled it builds/starts rtnet
// inside dind, creates an internal L3 segment, places a target listener ONLY
// on the egress network (never the L3 segment, no L2 bypass), and verifies:
// allowed flow reaches the target port, disallowed flow is dropped, rate caps
// drop excess, and audit entries are observed. If dind cannot support endpoint
// gateway/nftables routing the test fails with a clear capability message (no
// proxy/host-network fallback).
func TestL3GatewayLabSmoke(t *testing.T) {
	if os.Getenv("RT_M6_LAB_SMOKE") != "1" {
		t.Skip("SKIP: RT_M6_LAB_SMOKE=1 not set; real-dind L3 gateway lab smoke requires dind + rtnet image build + nftables")
	}
	host := strings.TrimSpace(os.Getenv("RT_DIND_HOST"))
	if host == "" {
		host = "tcp://dind:2375"
	}
	client, err := dind.New(host, nil)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	require.NoError(t, client.Ping(ctx), "L3 gateway lab smoke requires reachable dind at %s (attach gotool-dind to dind-net)", host)

	// Locate /opt/rt-assets/rtnet or build it inside this Docker test container.
	assetsDir := strings.TrimSpace(os.Getenv("RT_ASSETS_DIR"))
	if assetsDir == "" {
		assetsDir = "/opt/rt-assets"
	}
	assetPath := filepath.Join(assetsDir, "rtnet")
	if _, statErr := os.Stat(assetPath); statErr != nil {
		builtDir := t.TempDir()
		builtPath := filepath.Join(builtDir, "rtnet")
		build := exec.CommandContext(ctx, "go", "build", "-trimpath", "-o", builtPath, "./cmd/rtnet")
		build.Dir = filepath.Join("..", "..")
		build.Env = append(os.Environ(), "CGO_ENABLED=0")
		out, buildErr := build.CombinedOutput()
		if buildErr != nil {
			t.Fatalf("L3 gateway lab smoke: rtnet asset %q missing and go build failed: %v: %s", assetPath, buildErr, strings.TrimSpace(string(out)))
		}
		assetsDir = builtDir
	}

	manager := sandbox.NewManager(client, assetsDir)
	const token = "m6-lab-smoke-admin-token"
	// Provision rtnet/egress and the internal L3 network using the real rtnet
	// admin endpoint bound on the dind host IP (reachable from gotool-dind).
	endpoint, err := manager.EnsureNet(ctx, token)
	if err != nil {
		t.Fatalf("L3 gateway capability unavailable: EnsureNet failed (rtnet image build/start/health): %v", err)
	}
	createdL3NetworkName := ""
	t.Cleanup(func() {
		cctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if id := manager.RtNetContainerID; id != "" {
			_ = client.ContainerRemove(cctx, id, true)
		}
		if createdL3NetworkName != "" {
			_ = client.NetworkRemove(cctx, createdL3NetworkName)
		}
	})
	netClient := rtnet.NewAdminClient(endpoint.AdminURL, token, nil)
	require.NoError(t, netClient.Health(ctx))
	const engagementID = "lab-smoke"
	info, err := manager.EnsureEngagementL3Network(ctx, engagementID)
	if err != nil {
		t.Fatalf("L3 gateway capability unavailable: EnsureL3Network failed: %v", err)
	}
	createdL3NetworkName = info.Name

	// Target container is attached ONLY to the egress network (rt-egress).
	const targetImage = "alpine:3.22"
	const targetIP = "172.29.0.10"
	targetID, err := labAttachTargetToEgress(ctx, client, "rt-egress", targetIP, targetImage)
	if err != nil {
		t.Fatalf("L3 gateway lab smoke: attach target to egress failed: %v", err)
	}
	t.Cleanup(func() {
		cctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = client.ContainerRemove(cctx, targetID, true)
	})
	time.Sleep(750 * time.Millisecond)

	rate := rtnet.RatePolicy{
		PacketsPerSecond: 100, PacketBurst: 200,
		ConnectionsPerMinute: 60, ConnectionBurst: 10,
		MaxConcurrent: 2, DNSQueriesPerMinute: 60, DNSBurst: 10,
	}
	basePolicy := func(version int64, allowPort string, r rtnet.RatePolicy) rtnet.PolicySnapshot {
		return rtnet.PolicySnapshot{
			Version: version,
			Engagements: map[string]rtnet.EngagementNetPolicy{
				engagementID: {
					SegmentName: info.SegmentName,
					SegmentID:   info.SegmentID,
					SegmentCIDR: info.SegmentCIDR,
					Allow: []rtnet.AllowRule{
						{IP: targetIP, Port: allowPort, Protocol: "tcp"},
					},
					Rate: r,
				},
			},
		}
	}
	pushVersion := time.Now().UnixNano()
	if _, err := netClient.PushPolicy(ctx, basePolicy(pushVersion, "3000", rate)); err != nil {
		t.Fatalf("L3 gateway capability unavailable: nftables policy push failed: %v", err)
	}

	runProbe := func(script string) sandbox.ToolRunResult {
		t.Helper()
		res, runErr := manager.RunTool(ctx, sandbox.ToolRunSpec{
			EngagementID:   engagementID,
			RunID:          "lab-smoke-run",
			Image:          targetImage,
			NetworkName:    info.Name,
			Cmd:            []string{"/bin/sh", "-c", script},
			Timeout:        20 * time.Second,
			MaxOutputBytes: 4096,
			Gateway:        true,
		})
		if runErr != nil {
			t.Fatalf("L3 gateway capability unavailable: gateway tool container failed (endpoint gateway/DNS/nftables routing): %v", runErr)
		}
		return res
	}
	allowedScript := fmt.Sprintf("wget -q -T 5 -O - http://%s:3000/", targetIP)
	allowed := runProbe(allowedScript)
	if allowed.ExitCode != 0 || !strings.Contains(string(allowed.Stdout), "ok") {
		t.Fatalf("L3 gateway capability unavailable: allowed flow to %s:3000 failed via rtnet (exit=%d stdout=%q stderr=%q); endpoint gateway routing/nftables not supported by this dind",
			targetIP, allowed.ExitCode, string(allowed.Stdout), string(allowed.Stderr))
	}
	denied := runProbe(fmt.Sprintf("wget -q -T 2 -O - http://%s:3001/", targetIP))
	if denied.ExitCode == 0 {
		t.Fatalf("L3 gateway lab smoke: disallowed flow to %s:3001 unexpectedly succeeded (default drop not enforced; check target is not on the L3 segment)", targetIP)
	}

	// Rate cap: restrict new connections to 1/minute with burst 1, then make
	// several probes; at least one must be dropped by nftables.
	pushVersion2 := time.Now().UnixNano()
	if pushVersion2 <= pushVersion {
		pushVersion2 = pushVersion + 1
	}
	rateLimited := rtnet.RatePolicy{
		PacketsPerSecond: 100, PacketBurst: 200,
		ConnectionsPerMinute: 1, ConnectionBurst: 1,
		MaxConcurrent: 1, DNSQueriesPerMinute: 60, DNSBurst: 10,
	}
	if _, err := netClient.PushPolicy(ctx, basePolicy(pushVersion2, "3000", rateLimited)); err != nil {
		t.Fatalf("L3 gateway lab smoke: push rate-limited policy failed: %v", err)
	}
	rateScript := fmt.Sprintf(`ok=0; fail=0; i=1; while [ $i -le 4 ]; do if wget -q -T 2 -O /dev/null http://%s:3000/; then ok=$((ok+1)); else fail=$((fail+1)); fi; i=$((i+1)); done; echo "ok=$ok fail=$fail"`, targetIP)
	rateRes := runProbe(rateScript)
	if !strings.Contains(string(rateRes.Stdout), "fail=") || strings.Contains(string(rateRes.Stdout), "ok=4 fail=0") {
		t.Fatalf("L3 gateway lab smoke: connection rate cap did not drop excess flows: stdout=%q stderr=%q", string(rateRes.Stdout), string(rateRes.Stderr))
	}

	entries, next, err := netClient.AuditSince(ctx, 0)
	if err != nil {
		t.Fatalf("L3 gateway lab smoke: audit read failed: %v", err)
	}
	if len(entries) == 0 {
		t.Fatalf("L3 gateway lab smoke: no audit entries observed (next_seq=%d); nft counters/audit unavailable", next)
	}
	sawEngagement := false
	for _, entry := range entries {
		if entry.EngagementID == engagementID {
			sawEngagement = true
			break
		}
	}
	if !sawEngagement {
		t.Fatalf("L3 gateway lab smoke: audit entries did not include engagement %q: %+v", engagementID, entries)
	}
}

// labAttachTargetToEgress mirrors the documented sandbox test helper
// attachTargetToEgress from internal/sandbox/netguard_test.go: target is
// attached ONLY to the egress network (never the L3 segment).
func labAttachTargetToEgress(ctx context.Context, client *dind.Client, egressNetwork, targetIP, image string) (string, error) {
	present, err := client.ImageInspect(ctx, image)
	if err != nil {
		return "", err
	}
	if !present {
		if err := client.PullImage(ctx, image); err != nil {
			return "", err
		}
	}
	name := fmt.Sprintf("rt-lab-target-%d", time.Now().UnixNano())
	id, err := client.ContainerCreate(ctx, name, dind.ContainerSpec{
		Image:           image,
		NetworkMode:     egressNetwork,
		NetworkStaticIP: targetIP,
		ExposedPorts:    map[string]struct{}{"3000/tcp": {}},
		Cmd:             []string{"/bin/sh", "-c", "mkdir -p /tmp/www && printf 'ok' > /tmp/www/index.html && exec busybox httpd -f -p 3000 -h /tmp/www"},
	})
	if err != nil {
		return "", err
	}
	if err := client.ContainerStart(ctx, id); err != nil {
		_ = client.ContainerRemove(ctx, id, true)
		return "", err
	}
	return id, nil
}
