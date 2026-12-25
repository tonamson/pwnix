package toolexec

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/rtnet"
	"pwnix/internal/sandbox"
	"pwnix/internal/scope"
	"pwnix/internal/toolcatalog"
)

func setupReconGatewayHarness(t *testing.T) (*harness, *gatewayTestAdmin, *fakeHostResolver) {
	t.Helper()
	h, admin, _ := setupL3GatewayHarness(t)
	now := h.clock.Now()
	reconRules := []domain.ScopeRule{
		{ID: "rule-domain-53", EngagementID: testEngagementID, Type: domain.ScopeDomain, Value: "example.com", Ports: "53", CreatedAt: now},
		{ID: "rule-ns-53", EngagementID: testEngagementID, Type: domain.ScopeIP, Value: "198.51.100.53", Ports: "53", CreatedAt: now},
	}
	h.scopeRules = reconRules
	for _, rule := range reconRules {
		require.NoError(t, h.records.AddScopeRule(h.ctx, rule))
	}
	h.policy.PassiveSourcesEnabled = []string{"dnsx", "subfinder", "gau"}
	h.policy.UpdatedAt = now
	require.NoError(t, h.records.UpsertEngagementPolicy(h.ctx, h.policy))
	resolver := &fakeHostResolver{ips: map[string][]net.IPAddr{}, errs: map[string]error{}}
	resolver.set("a.example.com", "203.0.113.10")
	resolver.set("b.example.com", "203.0.113.11")
	h.ex.L3.(*L3Gateway).Resolver = resolver
	return h, admin, resolver
}

func reconGatewayRequest(h *harness, tool, segmentID, args string) ExecuteRequest {
	return ExecuteRequest{
		Engagement:   h.engagement,
		Policy:       h.policy,
		ScopeRules:   append([]domain.ScopeRule(nil), h.scopeRules...),
		RateRules:    append([]domain.RateLimitRule(nil), h.rateRules...),
		RateSettings: h.rateSettings,
		RunID:        testRunID,
		NodeID:       testNodeID,
		ToolName:     tool,
		Args:         json.RawMessage(args),
		SegmentID:    segmentID,
	}
}

func TestReconGatewayDNSXMultiDomainPushesOnce(t *testing.T) {
	h, admin, _ := setupReconGatewayHarness(t)
	var pushes int
	admin.apply = func(rtnet.PolicySnapshot) error {
		pushes++
		return nil
	}
	h.sb.setRunResult(sandbox.ToolRunResult{
		ContainerID: "cid-dnsx", ExitCode: 0,
		Stdout: []byte(`{"host":"a.example.com","a":["203.0.113.10"]}` + "\n"),
	})
	req := reconGatewayRequest(h, "dnsx", "seg-1", `{"domains":["b.example.com","a.example.com"],"record_types":["A"]}`)
	res, err := h.ex.Execute(h.ctx, req)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	require.Contains(t, res.Output, `"parser":"dnsx-jsonl"`)
	require.Contains(t, res.Output, "a.example.com")

	// Exactly one combined segment policy push for both targets.
	require.Equal(t, 1, pushes)
	snap := admin.get()
	eng, ok := snap.Engagements[testEngagementID]
	require.True(t, ok)
	require.Equal(t, "seg-1", eng.SegmentID)
	require.Equal(t, []rtnet.AllowRule{
		{IP: "203.0.113.10", Port: "53", Protocol: "tcp"},
		{IP: "203.0.113.10", Port: "53", Protocol: "udp"},
		{IP: "203.0.113.11", Port: "53", Protocol: "tcp"},
		{IP: "203.0.113.11", Port: "53", Protocol: "udp"},
	}, eng.Allow)
	require.Equal(t, []string{"a.example.com", "b.example.com"}, eng.DNSAllow)
	// Unrelated engagement in the shared snapshot is preserved.
	other, ok := snap.Engagements["eng-other"]
	require.True(t, ok)
	require.Equal(t, "seg-other", other.SegmentID)
	require.Equal(t, []rtnet.AllowRule{{IP: "10.20.0.5", Port: "443", Protocol: "tcp"}}, other.Allow)

	// Policy snapshot event binds sorted target hosts.
	events, err := h.records.ListEventsByKindAndActor(h.ctx, "policy_snapshot_pushed", testEngagementID)
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.Contains(t, events[0].PayloadJSON, `"target_hosts":["a.example.com","b.example.com"]`)
	require.Contains(t, events[0].PayloadJSON, `"ports":[53]`)
	require.Contains(t, events[0].PayloadJSON, `"protocols":["tcp","udp"]`)

	specs := h.sb.getRunSpecs()
	require.Len(t, specs, 1)
	require.True(t, specs[0].Gateway)
	require.Equal(t, "rt-l3-seg-1", specs[0].NetworkName)
}

func TestReconGatewayDNSXFailClosed(t *testing.T) {
	t.Run("missing explicit port 53 rule denied", func(t *testing.T) {
		h, _, _ := setupReconGatewayHarness(t)
		require.NoError(t, h.records.DeleteScopeRule(h.ctx, "rule-domain-53"))
		h.scopeRules = []domain.ScopeRule{{
			ID: "rule-domain-80", EngagementID: testEngagementID,
			Type: domain.ScopeDomain, Value: "example.com", Ports: "80", CreatedAt: h.clock.Now(),
		}}
		require.NoError(t, h.records.AddScopeRule(h.ctx, h.scopeRules[0]))
		req := reconGatewayRequest(h, "dnsx", "seg-1", `{"domains":["a.example.com"]}`)
		_, err := h.ex.Execute(h.ctx, req)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.Contains(t, err.Error(), "gateway policy denied")
		require.Empty(t, h.sb.getRunSpecs())
	})
	t.Run("out of scope domain denied", func(t *testing.T) {
		h, _, _ := setupReconGatewayHarness(t)
		req := reconGatewayRequest(h, "dnsx", "seg-1", `{"domains":["a.example.com","evil.org"]}`)
		_, err := h.ex.Execute(h.ctx, req)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.Empty(t, h.sb.getRunSpecs())
	})
	t.Run("unresolvable domain denied", func(t *testing.T) {
		h, _, resolver := setupReconGatewayHarness(t)
		resolver.errs["b.example.com"] = context.DeadlineExceeded
		req := reconGatewayRequest(h, "dnsx", "seg-1", `{"domains":["b.example.com"]}`)
		_, err := h.ex.Execute(h.ctx, req)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
	})
	t.Run("ambiguous segment fails closed gateway_segment_required", func(t *testing.T) {
		h, _, _ := setupReconGatewayHarness(t)
		require.NoError(t, h.records.CreateSegment(h.ctx, domain.Segment{
			ID: "seg-2", EngagementID: testEngagementID, Name: "second",
			Zone: domain.ZoneInternal, CIDR: "10.11.0.0/24", Profile: domain.SegmentProfileL3,
			CreatedAt: h.clock.Now(), UpdatedAt: h.clock.Now(),
		}))
		req := reconGatewayRequest(h, "dnsx", "", `{"domains":["a.example.com"]}`)
		_, err := h.ex.Execute(h.ctx, req)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.Contains(t, err.Error(), "gateway_segment_required")
		require.Empty(t, h.sb.getRunSpecs())
	})
	t.Run("single unambiguous segment resolved when SegmentID empty", func(t *testing.T) {
		h, _, _ := setupReconGatewayHarness(t)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-dnsx", ExitCode: 0, Stdout: []byte(`{"host":"a.example.com","a":["203.0.113.10"]}`)})
		req := reconGatewayRequest(h, "dnsx", "", `{"domains":["a.example.com"]}`)
		res, err := h.ex.Execute(h.ctx, req)
		require.NoError(t, err)
		require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	})
	t.Run("l3 gateway disabled denied before container", func(t *testing.T) {
		h, _, _ := setupReconGatewayHarness(t)
		h.policy.L3GatewayEnabled = false
		req := reconGatewayRequest(h, "dnsx", "seg-1", `{"domains":["a.example.com"]}`)
		_, err := h.ex.Execute(h.ctx, req)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.Contains(t, err.Error(), "L3 gateway is disabled")
		require.Empty(t, h.sb.getRunSpecs())
	})
	t.Run("passive token missing denied", func(t *testing.T) {
		h, _, _ := setupReconGatewayHarness(t)
		h.policy.PassiveSourcesEnabled = []string{"subfinder"}
		req := reconGatewayRequest(h, "dnsx", "seg-1", `{"domains":["a.example.com"]}`)
		_, err := h.ex.Execute(h.ctx, req)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.Contains(t, err.Error(), "passive source")
		require.Empty(t, h.sb.getRunSpecs())
	})
}

type fakeSingleTargetController struct{}

func (fakeSingleTargetController) PrepareGateway(ctx context.Context, engagementID, segmentID, targetHost string, argPorts []int, protocols []string) (PreparedGateway, error) {
	return PreparedGateway{}, nil
}
func (fakeSingleTargetController) PushGateway(ctx context.Context, engagementID, segmentID string, prepared PreparedGateway) (int64, error) {
	return 0, nil
}
func (fakeSingleTargetController) ReleaseGateway(ctx context.Context, engagementID, segmentID string) error {
	return nil
}

func TestReconGatewayMultiTargetUnsupportedFailClosed(t *testing.T) {
	h, _, _ := setupReconGatewayHarness(t)
	matcher, err := scope.Compile(h.scopeRules)
	require.NoError(t, err)
	m, ok := toolcatalog.Get("dnsx")
	require.True(t, ok)
	argsObj := map[string]any{"domains": []any{"a.example.com", "b.example.com"}}
	req := ExecuteRequest{
		Engagement: h.engagement, Policy: h.policy, ScopeRules: h.scopeRules,
		SegmentID: "seg-1",
	}
	_, _, _, _, err = reconGatewayPlan(m, matcher, argsObj, req, fakeSingleTargetController{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "multi_target_gateway_unsupported")

	// Single target works with the single-target controller.
	argsObj = map[string]any{"domains": []any{"a.example.com"}}
	targets, ports, protocols, seg, err := reconGatewayPlan(m, matcher, argsObj, req, fakeSingleTargetController{})
	require.NoError(t, err)
	require.Equal(t, []string{"a.example.com"}, targets)
	require.Equal(t, []int{53}, ports)
	require.Equal(t, []string{"tcp", "udp"}, protocols)
	require.Equal(t, "seg-1", seg)
}

func TestReconGatewayDNSAXFRNameserverPort53(t *testing.T) {
	h, _, _ := setupReconGatewayHarness(t)
	matcher, err := scope.Compile(h.scopeRules)
	require.NoError(t, err)
	axfr := toolcatalog.Manifest{
		Name: "dns_axfr", NetworkMode: "gateway", GatewayProtocols: []string{"tcp"},
	}
	argsObj := map[string]any{"domain": "example.com", "nameserver": "198.51.100.53", "ports": "53"}
	req := ExecuteRequest{
		Engagement: h.engagement, Policy: h.policy, ScopeRules: h.scopeRules,
		SegmentID: "seg-1",
	}
	ctrl := h.ex.L3.(*L3Gateway)
	targets, ports, protocols, seg, err := reconGatewayPlan(axfr, matcher, argsObj, req, ctrl)
	require.NoError(t, err)
	require.Equal(t, []string{"198.51.100.53"}, targets)
	require.Equal(t, []int{53}, ports)
	require.Equal(t, []string{"tcp"}, protocols)
	require.Equal(t, "seg-1", seg)

	prepared, err := ctrl.PrepareGatewayTargets(h.ctx, testEngagementID, seg, targets, ports, protocols)
	require.NoError(t, err)
	require.Equal(t, []string{"198.51.100.53"}, prepared.TargetHosts)
	require.Equal(t, []rtnet.AllowRule{{IP: "198.51.100.53", Port: "53", Protocol: "tcp"}}, prepared.Policy.Allow)
	require.Empty(t, prepared.Policy.DNSAllow)

	// Domain must be covered by an explicit port-53 include rule.
	noDomainPort := toolcatalog.Manifest{Name: "dns_axfr", NetworkMode: "gateway", GatewayProtocols: []string{"tcp"}}
	matcherNoPorts, err := scope.Compile([]domain.ScopeRule{
		{ID: "rule-domain-any", EngagementID: testEngagementID, Type: domain.ScopeDomain, Value: "example.com"},
		{ID: "rule-ns-53", EngagementID: testEngagementID, Type: domain.ScopeIP, Value: "198.51.100.53", Ports: "53"},
	})
	require.NoError(t, err)
	req2 := req
	req2.ScopeRules = []domain.ScopeRule{
		{ID: "rule-domain-any", EngagementID: testEngagementID, Type: domain.ScopeDomain, Value: "example.com"},
		{ID: "rule-ns-53", EngagementID: testEngagementID, Type: domain.ScopeIP, Value: "198.51.100.53", Ports: "53"},
	}
	_, _, _, _, err = reconGatewayPlan(noDomainPort, matcherNoPorts, argsObj, req2, ctrl)
	require.Error(t, err)
	require.Contains(t, err.Error(), "explicit include scope rule with port 53")

	// Out-of-scope / non-IP nameserver rejected.
	_, _, _, _, err = reconGatewayPlan(noDomainPort, matcher, map[string]any{
		"domain": "example.com", "nameserver": "203.0.113.99", "ports": "53",
	}, req, ctrl)
	require.Error(t, err)
	_, _, _, _, err = reconGatewayPlan(noDomainPort, matcher, map[string]any{
		"domain": "example.com", "nameserver": "ns.example.com", "ports": "53",
	}, req, ctrl)
	require.Error(t, err)

	// Missing segment fails closed.
	reqNoSeg := req
	reqNoSeg.SegmentID = ""
	_, _, _, _, err = reconGatewayPlan(noDomainPort, matcher, argsObj, reqNoSeg, ctrl)
	require.Error(t, err)
	require.Contains(t, err.Error(), "gateway_segment_required")
}

func TestReconGatewayApprovalHashBindsTargetsSegmentAndPolicy(t *testing.T) {
	h, _, _ := setupReconGatewayHarness(t)
	require.NoError(t, h.records.CreateSegment(h.ctx, domain.Segment{
		ID: "seg-2", EngagementID: testEngagementID, Name: "second",
		Zone: domain.ZoneInternal, CIDR: "10.11.0.0/24", Profile: domain.SegmentProfileL3,
		CreatedAt: h.clock.Now(), UpdatedAt: h.clock.Now(),
	}))
	ctrl := h.ex.L3.(*L3Gateway)

	multi, err := ctrl.PrepareGatewayTargets(h.ctx, testEngagementID, "seg-1",
		[]string{"b.example.com", "a.example.com"}, []int{53}, []string{"tcp", "udp"})
	require.NoError(t, err)
	require.Equal(t, []string{"a.example.com", "b.example.com"}, multi.TargetHosts,
		"prepared target hosts must be sorted deterministically")
	planMulti, err := gatewayPlanFromPrepared(multi)
	require.NoError(t, err)
	require.Equal(t, []string{"a.example.com", "b.example.com"}, planMulti.Targets)
	l3Multi := string(planMulti.L3PolicyJSON)
	require.Contains(t, l3Multi, `"targets":["a.example.com","b.example.com"]`)
	require.Contains(t, l3Multi, `"ports":[53]`)
	require.Contains(t, l3Multi, `"protocols":["tcp","udp"]`)
	require.Contains(t, l3Multi, `"segment_id":"seg-1"`)
	require.Contains(t, l3Multi, `"effective_caps"`)

	// Same target set on another segment produces a different L3 summary and
	// therefore a different invocation hash. Point the fake provisioner at a
	// segment-2 network info.
	h.sb.l3ByEng = map[string]sandbox.L3NetworkInfo{}
	h.sb.l3Info = sandbox.L3NetworkInfo{EngagementID: testEngagementID, Name: "rt-l3-seg-2"}
	single, err := ctrl.PrepareGatewayTargets(h.ctx, testEngagementID, "seg-2",
		[]string{"a.example.com"}, []int{53}, []string{"tcp"})
	require.NoError(t, err)
	planSingle, err := gatewayPlanFromPrepared(single)
	require.NoError(t, err)
	l3Single := string(planSingle.L3PolicyJSON)
	require.NotEqual(t, l3Multi, l3Single)

	m, ok := toolcatalog.Get("dnsx")
	require.True(t, ok)
	canonicalArgs := `{"domains":["a.example.com","b.example.com"],"record_types":["A"]}`
	argsObj := map[string]any{"domains": []any{"a.example.com", "b.example.com"}, "record_types": []any{"A"}}
	effective, err := toolcatalog.ActionPolicyForManifest(m, argsObj)
	require.NoError(t, err)
	scopeJSON, err := canonicalScopeRulesJSON(h.scopeRules)
	require.NoError(t, err)
	hashA, err := computeInvocationHash(testEngagementID, m, canonicalArgs, argsObj, effective, scopeJSON, "sha256:image", planMulti.L3PolicyJSON)
	require.NoError(t, err)
	// Different segment/L3 summary with identical args changes the hash.
	hashB, err := computeInvocationHash(testEngagementID, m, canonicalArgs, argsObj, effective, scopeJSON, "sha256:image", planSingle.L3PolicyJSON)
	require.NoError(t, err)
	require.NotEqual(t, hashA, hashB)
	require.True(t, strings.HasPrefix(hashA, ""))
	_ = hashB
}
