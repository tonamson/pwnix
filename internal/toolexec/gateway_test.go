package toolexec

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http/httptest"
	"rtresearch/internal/toolcatalog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/l3policy"
	"rtresearch/internal/rtnet"
	"rtresearch/internal/sandbox"
	"rtresearch/internal/store"
)

type gatewayTestAdmin struct {
	mu      sync.Mutex
	current rtnet.PolicySnapshot
	apply   func(rtnet.PolicySnapshot) error
}

func (g *gatewayTestAdmin) get() rtnet.PolicySnapshot {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.current
}

func (g *gatewayTestAdmin) set(snapshot rtnet.PolicySnapshot) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.current = snapshot
}

func newGatewayTestAdmin(t *testing.T, initial rtnet.PolicySnapshot) (*httptest.Server, *rtnet.AdminClient, *gatewayTestAdmin) {
	t.Helper()
	admin := &gatewayTestAdmin{current: initial}
	handler := rtnet.NewAdminHandler("segment-admin-token", admin.get, func(next rtnet.PolicySnapshot) error {
		admin.mu.Lock()
		defer admin.mu.Unlock()
		if admin.apply != nil {
			if err := admin.apply(next); err != nil {
				return err
			}
		}
		admin.current = next
		return nil
	}, rtnet.AdminOptions{Now: time.Now})
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server, rtnet.NewAdminClient(server.URL, "segment-admin-token", server.Client()), admin
}

func seedGatewaySegment(t *testing.T, h *harness, segmentID, name, cidr string) {
	t.Helper()
	now := h.clock.Now()
	require.NoError(t, h.records.CreateSegment(h.ctx, domain.Segment{
		ID: segmentID, EngagementID: testEngagementID, Name: name,
		Zone: domain.ZoneInternal, CIDR: cidr, Profile: domain.SegmentProfileL3,
		CreatedAt: now, UpdatedAt: now,
	}))
}

func gatewayL3Info(segmentID, name, cidr string) sandbox.L3NetworkInfo {
	return sandbox.L3NetworkInfo{
		EngagementID: testEngagementID,
		Name:         "rt-l3-" + segmentID,
		SegmentName:  name,
		SegmentID:    segmentID,
		SegmentCIDR:  cidr,
		GatewayIP:    "10.10.0.1",
		DNSIP:        "10.10.0.2",
	}
}

func baseSegmentSnapshot() rtnet.PolicySnapshot {
	return rtnet.PolicySnapshot{
		Version: 1,
		Engagements: map[string]rtnet.EngagementNetPolicy{
			"eng-other": {
				SegmentName: "rt-l3-engother",
				SegmentID:   "seg-other",
				SegmentCIDR: "10.20.0.0/24",
				Allow:       []rtnet.AllowRule{{IP: "10.20.0.5", Port: "443", Protocol: "tcp"}},
				Rate: rtnet.RatePolicy{
					PacketsPerSecond: 100, PacketBurst: 200,
					ConnectionsPerMinute: 60, ConnectionBurst: 10, MaxConcurrent: 2,
				},
			},
		},
	}
}

func setupL3GatewayHarness(t *testing.T) (*harness, *gatewayTestAdmin, *rtnet.AdminClient) {
	t.Helper()
	h, _, _, _ := setupGatewayHarness(t)
	seedGatewaySegment(t, h, "seg-1", "internal", "10.10.0.0/24")
	h.sb.l3Info = gatewayL3Info("seg-1", "internal", "10.10.0.0/24")
	h.sb.l3ByEng = map[string]sandbox.L3NetworkInfo{testEngagementID: h.sb.l3Info}
	server, client, admin := newGatewayTestAdmin(t, baseSegmentSnapshot())
	_ = server
	h.ex.NetGuard = client
	h.ex.NetAudit = client
	h.ex.AuditStore = h.records
	h.ex.RTNetAdminToken = "net-admin-token"
	h.ex.L3 = &L3Gateway{
		Store: h.records, Provisioner: h.sb, Client: client,
		Now: h.clock.Now, Events: h.records,
	}
	return h, admin, client
}

func gatewaySegmentRequest(h *harness, approvalID, segmentID, args string) ExecuteRequest {
	req := gatewayRequest(h, approvalID, args)
	req.SegmentID = segmentID
	req.TargetHost = "10.20.30.40"
	return req
}

func TestGatewayModePushesSnapshotAndFailsClosed(t *testing.T) {
	withGatewayManifest(t, gatewayTestManifest(true))
	h, admin, _ := setupL3GatewayHarness(t)

	req := gatewaySegmentRequest(h, "", "seg-1", `{"target":"10.20.30.40","ports":"8080"}`)
	are := h.requireApproval(req)
	require.NotNil(t, are)
	// Prepare/approval must not mutate the live rtnet snapshot.
	pendingSnap := admin.get()
	require.Equal(t, int64(1), pendingSnap.Version)
	_, present := pendingSnap.Engagements[testEngagementID]
	require.False(t, present)
	require.Equal(t, "seg-other", pendingSnap.Engagements["eng-other"].SegmentID)
	require.Empty(t, h.sb.getRunSpecs())
	events, err := h.records.ListEventsByKindAndActor(h.ctx, "policy_snapshot_pushed", testEngagementID)
	require.NoError(t, err)
	require.Empty(t, events)

	h.approve(are.ApprovalID)
	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-l3-segment", ExitCode: 0, Stdout: []byte("ok\n")})
	audit := &fakeNetAudit{}
	audit.setEntries(rtnet.AuditEntry{
		Seq: 1, EngagementID: testEngagementID, Segment: "internal",
		DstIP: "10.20.30.40", DstPort: "8080", Protocol: "tcp",
		Action: "allow", Reason: "allow_rule", Rule: "10.20.30.40|tcp|8080", Packets: 2, Bytes: 120,
	})
	h.ex.NetAudit = audit
	res, err := h.ex.Execute(h.ctx, gatewaySegmentRequest(h, are.ApprovalID, "seg-1", `{"target":"10.20.30.40","ports":"8080"}`))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)

	snap := admin.get()
	require.Greater(t, snap.Version, int64(1))
	eng, ok := snap.Engagements[testEngagementID]
	require.True(t, ok)
	require.Equal(t, "seg-1", eng.SegmentID)
	require.Equal(t, "internal", eng.SegmentName)
	require.Equal(t, "10.10.0.0/24", eng.SegmentCIDR)
	require.Equal(t, []rtnet.AllowRule{{IP: "10.20.30.40", Port: "8080", Protocol: "tcp"}}, eng.Allow)
	require.Equal(t, eng.Allow, eng.Segments["seg-1"].Allow)
	require.Equal(t, "seg-other", snap.Engagements["eng-other"].SegmentID)
	events, err = h.records.ListEventsByKindAndActor(h.ctx, "policy_snapshot_pushed", testEngagementID)
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.Contains(t, events[0].PayloadJSON, `"segment_id":"seg-1"`)
	require.NotContains(t, events[0].PayloadJSON, "10.20.30.40|tcp")
	specs := h.sb.getRunSpecs()
	require.Len(t, specs, 1)
	require.True(t, specs[0].Gateway)
	require.Empty(t, specs[0].ProxyURL)
	require.Equal(t, h.sb.l3Info.Name, specs[0].NetworkName)
	flows, err := h.records.ListEventsByKindAndActor(h.ctx, "network_flow_allowed", testEngagementID)
	require.NoError(t, err)
	require.Len(t, flows, 1)
	require.Contains(t, flows[0].PayloadJSON, `"dst_port":"8080"`)

	// Missing segment, out-of-scope target/port, invalid protocol, disabled
	// capability, missing sandbox/rtnet, and push failures all deny before a
	// container is created.
	cases := []struct {
		name   string
		mutate func(*harness)
		req    func(*harness) ExecuteRequest
	}{
		{name: "missing segment", req: func(h *harness) ExecuteRequest {
			return gatewaySegmentRequest(h, "", "seg-missing", `{"target":"10.20.30.40","ports":"8080"}`)
		}},
		{name: "target out of scope", req: func(h *harness) ExecuteRequest {
			req := gatewaySegmentRequest(h, "", "seg-1", `{"target":"10.99.99.99","ports":"8080"}`)
			req.TargetHost = "10.99.99.99"
			return req
		}},
		{name: "args target mismatch", req: func(h *harness) ExecuteRequest {
			return gatewaySegmentRequest(h, "", "seg-1", `{"target":"10.99.99.99","ports":"8080"}`)
		}},
		{name: "port out of scope", req: func(h *harness) ExecuteRequest {
			return gatewaySegmentRequest(h, "", "seg-1", `{"target":"10.20.30.40","ports":"8443"}`)
		}},
		{name: "invalid protocol", mutate: func(h *harness) {
			m := gatewayTestManifest(true)
			m.GatewayProtocols = []string{"icmp"}
			withGatewayManifest(t, m)
		}, req: func(h *harness) ExecuteRequest {
			return gatewaySegmentRequest(h, "", "seg-1", `{"target":"10.20.30.40","ports":"8080"}`)
		}},
		{name: "disabled capability", mutate: func(h *harness) {
			h.policy.L3GatewayEnabled = false
			require.NoError(t, h.records.UpsertEngagementPolicy(h.ctx, h.policy))
		}, req: func(h *harness) ExecuteRequest {
			return gatewaySegmentRequest(h, "", "seg-1", `{"target":"10.20.30.40","ports":"8080"}`)
		}},
		{name: "ensure network fails", mutate: func(h *harness) {
			h.sb.ensureL3Err = errors.New("L3 network unavailable")
		}, req: func(h *harness) ExecuteRequest {
			return gatewaySegmentRequest(h, "", "seg-1", `{"target":"10.20.30.40","ports":"8080"}`)
		}},
		{name: "missing segment id", req: func(h *harness) ExecuteRequest {
			return gatewaySegmentRequest(h, "", "", `{"target":"10.20.30.40","ports":"8080"}`)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, admin, _ := setupL3GatewayHarness(t)
			withGatewayManifest(t, gatewayTestManifest(true))
			if tc.mutate != nil {
				tc.mutate(h)
			}
			before := len(h.sb.getRunSpecs())
			beforeVersion := admin.get().Version
			_, err := h.ex.Execute(h.ctx, tc.req(h))
			require.Error(t, err)
			require.ErrorIs(t, err, ErrDenied)
			require.Equal(t, before, len(h.sb.getRunSpecs()))
			require.Equal(t, beforeVersion, admin.get().Version)
		})
	}

	// A failed rtnet push after a valid approval must not run the container and
	// must leave the live snapshot unchanged.
	_, failingClient, failingAdmin := newGatewayTestAdmin(t, baseSegmentSnapshot())
	failingAdmin.mu.Lock()
	failingAdmin.apply = func(rtnet.PolicySnapshot) error { return errors.New("apply failed") }
	failingAdmin.mu.Unlock()
	h, _, _ = setupL3GatewayHarness(t)
	h.ex.L3.(*L3Gateway).Client = failingClient
	h.ex.NetAudit = failingClient
	pushApproval := h.requireApproval(gatewaySegmentRequest(h, "", "seg-1", `{"target":"10.20.30.40","ports":"8080"}`))
	h.approve(pushApproval.ApprovalID)
	beforeVersion := failingAdmin.get().Version
	_, err = h.ex.Execute(h.ctx, gatewaySegmentRequest(h, pushApproval.ApprovalID, "seg-1", `{"target":"10.20.30.40","ports":"8080"}`))
	require.Error(t, err)
	require.Empty(t, h.sb.getRunSpecs())
	require.Equal(t, beforeVersion, failingAdmin.get().Version)

	// An unauthenticated rtnet fails during prepare, before approval.
	badClient := rtnet.NewAdminClient("http://127.0.0.1:1", "bad", nil)
	h, _, _ = setupL3GatewayHarness(t)
	h.ex.L3.(*L3Gateway).Client = badClient
	_, err = h.ex.Execute(h.ctx, gatewaySegmentRequest(h, "", "seg-1", `{"target":"10.20.30.40","ports":"8080"}`))
	require.Error(t, err)
	require.Empty(t, h.sb.getRunSpecs())
}

func TestL3GatewayPrepareGatewayValidatesAndIsolates(t *testing.T) {
	withGatewayManifest(t, gatewayTestManifest(true))
	h, admin, _ := setupL3GatewayHarness(t)
	gateway := h.ex.L3.(*L3Gateway)

	prepared, err := gateway.PrepareGateway(h.ctx, testEngagementID, "seg-1", "10.20.30.40", []int{8080}, []string{"tcp"})
	require.NoError(t, err)
	require.Equal(t, "seg-1", prepared.Info.SegmentID)
	require.Equal(t, "seg-1", prepared.Segment.ID)
	require.NotEmpty(t, prepared.Info.Name)
	require.Equal(t, []rtnet.AllowRule{{IP: "10.20.30.40", Port: "8080", Protocol: "tcp"}}, prepared.Policy.Allow)
	require.Equal(t, []int{8080}, prepared.EffectivePorts)
	require.Equal(t, []string{"tcp"}, prepared.Protocols)
	require.Equal(t, 100, prepared.EffectiveCaps.PacketsPerSecond)
	require.Equal(t, 200, prepared.EffectiveCaps.PacketBurst)
	require.Equal(t, 60, prepared.EffectiveCaps.ConnectionsPerMinute)
	require.Equal(t, 10, prepared.EffectiveCaps.ConnectionBurst)
	require.Equal(t, 2, prepared.EffectiveCaps.MaxConcurrent)
	require.Equal(t, 60, prepared.EffectiveCaps.DNSQueriesPerMinute)
	require.Equal(t, 10, prepared.EffectiveCaps.DNSBurst)
	// Prepare must not push.
	require.Equal(t, int64(1), admin.get().Version)
	_, present := admin.get().Engagements[testEngagementID]
	require.False(t, present)

	version, err := gateway.PushGateway(h.ctx, testEngagementID, "seg-1", prepared)
	require.NoError(t, err)
	require.Equal(t, int64(2), version)
	snap := admin.get()
	require.Equal(t, "seg-1", snap.Engagements[testEngagementID].SegmentID)
	require.Equal(t, []rtnet.AllowRule{{IP: "10.20.30.40", Port: "8080", Protocol: "tcp"}},
		snap.Engagements[testEngagementID].Allow)
	require.Contains(t, snap.Engagements, "eng-other")

	// Empty protocols default to tcp only.
	prepared, err = gateway.PrepareGateway(h.ctx, testEngagementID, "seg-1", "10.20.30.40", []int{8080}, nil)
	require.NoError(t, err)
	require.Equal(t, []string{"tcp"}, prepared.Protocols)
	_, err = gateway.PushGateway(h.ctx, testEngagementID, "seg-1", prepared)
	require.NoError(t, err)
	for _, rule := range admin.get().Engagements[testEngagementID].Allow {
		require.Equal(t, "tcp", rule.Protocol)
	}

	// Invalid inputs fail closed.
	_, err = gateway.PrepareGateway(h.ctx, "", "seg-1", "10.20.30.40", nil, []string{"tcp"})
	require.Error(t, err)
	_, err = gateway.PrepareGateway(h.ctx, testEngagementID, "", "10.20.30.40", nil, []string{"tcp"})
	require.Error(t, err)
	_, err = gateway.PrepareGateway(h.ctx, testEngagementID, "seg-1", "", nil, []string{"tcp"})
	require.Error(t, err)
	_, err = gateway.PrepareGateway(h.ctx, testEngagementID, "seg-1", "10.20.30.40", []int{70000}, []string{"tcp"})
	require.Error(t, err)
	_, err = gateway.PrepareGateway(h.ctx, testEngagementID, "seg-1", "10.20.30.40", nil, []string{"icmp"})
	require.Error(t, err)
	_, err = gateway.PrepareGateway(h.ctx, testEngagementID, "seg-1", "10.99.99.99", nil, []string{"tcp"})
	require.Error(t, err)
	_, err = gateway.PrepareGateway(h.ctx, testEngagementID, "seg-1", "10.20.30.40", []int{8443}, []string{"tcp"})
	require.Error(t, err)

	// A provisioner returning a different engagement/segment/CIDR fails closed.
	gateway.Provisioner = &mapProvisioner{infos: map[string]sandbox.L3NetworkInfo{
		"seg-1": {Name: "rt-l3-wrong", SegmentID: "seg-other", SegmentName: "other", SegmentCIDR: "10.10.0.0/24"},
	}}
	_, err = gateway.PrepareGateway(h.ctx, testEngagementID, "seg-1", "10.20.30.40", []int{8080}, []string{"tcp"})
	require.Error(t, err)
	gateway.Provisioner = &mapProvisioner{infos: map[string]sandbox.L3NetworkInfo{
		"seg-1": {Name: "rt-l3-wrong", SegmentID: "seg-1", SegmentName: "internal", SegmentCIDR: "10.11.0.0/24"},
	}}
	_, err = gateway.PrepareGateway(h.ctx, testEngagementID, "seg-1", "10.20.30.40", []int{8080}, []string{"tcp"})
	require.Error(t, err)

	// Cross-engagement segment rows and disabled capability fail closed.
	now := h.clock.Now()
	require.NoError(t, h.records.CreateEngagement(h.ctx, domain.Engagement{
		ID: "eng-other", Name: "other", Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	seedContractSegmentForGateway(t, h, "eng-other", "seg-foreign", "foreign", "10.30.0.0/24")
	_, err = gateway.PrepareGateway(h.ctx, testEngagementID, "seg-foreign", "10.20.30.40", nil, []string{"tcp"})
	require.Error(t, err)
	h.policy.L3GatewayEnabled = false
	require.NoError(t, h.records.UpsertEngagementPolicy(h.ctx, h.policy))
	_, err = gateway.PrepareGateway(h.ctx, testEngagementID, "seg-1", "10.20.30.40", nil, []string{"tcp"})
	require.Error(t, err)
	beforeVersion := admin.get().Version
	_, err = gateway.PushGateway(h.ctx, testEngagementID, "seg-1", PreparedGateway{Policy: rtnet.SegmentPolicy{
		SegmentID: "seg-1", SegmentName: "internal", SegmentCIDR: "10.10.0.0/24",
		Allow: []rtnet.AllowRule{{IP: "10.20.30.40", Port: "any", Protocol: "tcp"}},
		Rate: rtnet.RatePolicy{
			PacketsPerSecond: 100, PacketBurst: 200,
			ConnectionsPerMinute: 60, ConnectionBurst: 10, MaxConcurrent: 2,
		},
	}})
	require.Error(t, err)
	require.Equal(t, beforeVersion, admin.get().Version)

	// ReleaseGateway is a documented no-op.
	require.NoError(t, gateway.ReleaseGateway(h.ctx, testEngagementID, "seg-1"))
}

func seedContractSegmentForGateway(t *testing.T, h *harness, engagementID, segmentID, name, cidr string) {
	t.Helper()
	now := h.clock.Now()
	require.NoError(t, h.records.CreateSegment(h.ctx, domain.Segment{
		ID: segmentID, EngagementID: engagementID, Name: name,
		Zone: domain.ZoneInternal, CIDR: cidr, Profile: domain.SegmentProfileL3,
		CreatedAt: now, UpdatedAt: now,
	}))
}

type mapProvisioner struct {
	infos map[string]sandbox.L3NetworkInfo
	err   error
}

func (m *mapProvisioner) EnsureL3Network(_ context.Context, _ *store.Store, engagementID, segmentID string) (sandbox.L3NetworkInfo, error) {
	if m.err != nil {
		return sandbox.L3NetworkInfo{}, m.err
	}
	info, ok := m.infos[segmentID]
	if !ok {
		return sandbox.L3NetworkInfo{}, errors.New("segment network not provisioned")
	}
	info.EngagementID = engagementID
	return info, nil
}

func TestL3GatewayApprovalHashBindsSegmentPortsAndCaps(t *testing.T) {
	withGatewayManifest(t, gatewayTestManifest(true))
	h, _, _ := setupL3GatewayHarness(t)
	gateway := h.ex.L3.(*L3Gateway)
	gateway.Provisioner = &mapProvisioner{infos: map[string]sandbox.L3NetworkInfo{
		"seg-1": gatewayL3Info("seg-1", "internal", "10.10.0.0/24"),
		"seg-2": gatewayL3Info("seg-2", "second", "10.11.0.0/24"),
	}}
	seedGatewaySegment(t, h, "seg-2", "second", "10.11.0.0/24")

	are := h.requireApproval(gatewaySegmentRequest(h, "", "seg-1", `{"target":"10.20.30.40","ports":"8080"}`))
	h.approve(are.ApprovalID)

	// Segment change: same approval, different segment policy summary.
	changed := gatewaySegmentRequest(h, are.ApprovalID, "seg-2", `{"target":"10.20.30.40","ports":"8080"}`)
	_, err := h.ex.Execute(h.ctx, changed)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrApprovalInvalid)
	require.Empty(t, h.sb.getRunSpecs())

	// Port change: authorize 8081 explicitly, then reuse the old approval.
	h.scopeRules = append(h.scopeRules, domain.ScopeRule{
		ID: "rule-ip-8081", EngagementID: testEngagementID,
		Type: domain.ScopeIP, Value: "10.20.30.40", Ports: "8081", CreatedAt: h.clock.Now(),
	})
	require.NoError(t, h.records.AddScopeRule(h.ctx, h.scopeRules[len(h.scopeRules)-1]))
	changedPorts := gatewaySegmentRequest(h, are.ApprovalID, "seg-1", `{"target":"10.20.30.40","ports":"8081"}`)
	_, err = h.ex.Execute(h.ctx, changedPorts)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrApprovalInvalid)

	// Cap change: lower global L3 caps, then reuse the old approval.
	h.rateSettings.DefaultL3PacketsPerSecond = 30
	h.rateSettings.DefaultL3PacketBurst = 60
	require.NoError(t, h.records.UpsertRateLimitSettings(h.ctx, h.rateSettings))
	changedCaps := gatewaySegmentRequest(h, are.ApprovalID, "seg-1", `{"target":"10.20.30.40","ports":"8080"}`)
	changedCaps.RateSettings = h.rateSettings
	_, err = h.ex.Execute(h.ctx, changedCaps)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrApprovalInvalid)
	require.Empty(t, h.sb.getRunSpecs())
}

func gatewayDomainDCTestManifest() toolcatalog.Manifest {
	schema, err := json.Marshal(map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"domain": map[string]any{"type": "string", "minLength": 1},
			"dc":     map[string]any{"type": "string", "minLength": 1},
		},
		"required": []string{"domain", "dc"},
	})
	if err != nil {
		panic(err)
	}
	m := gatewayTestManifest(false)
	m.InputSchema = schema
	return m
}

func TestGatewayDomainLogicalTargetUsesDC(t *testing.T) {
	withGatewayManifest(t, gatewayDomainDCTestManifest())
	h, admin, _ := setupL3GatewayHarness(t)

	req := gatewayRequest(h, "", `{"domain":"corp.example.test","dc":"10.20.30.40"}`)
	req.SegmentID = "seg-1"
	req.TargetHost = "10.20.30.40"
	are := h.requireApproval(req)
	require.NotNil(t, are)
	require.Equal(t, int64(1), admin.get().Version)
	h.approve(are.ApprovalID)
	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-domain-dc", ExitCode: 0})
	req.ApprovalID = are.ApprovalID
	res, err := h.ex.Execute(h.ctx, req)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	require.Equal(t, []rtnet.AllowRule{{IP: "10.20.30.40", Port: "8080", Protocol: "tcp"}},
		admin.get().Engagements[testEngagementID].Allow)
}

func TestGatewayMultiTargetUnsupportedFailsClosed(t *testing.T) {
	withGatewayManifest(t, gatewayTestManifest(true))
	h, admin, _ := setupL3GatewayHarness(t)
	req := gatewaySegmentRequest(h, "", "seg-1", `{"target":"10.20.30.40","targets":["10.20.30.40","10.20.30.41"],"ports":"8080"}`)
	_, err := h.ex.Execute(h.ctx, req)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrDenied)
	require.Contains(t, err.Error(), "multi_target_gateway_unsupported")
	require.Equal(t, int64(1), admin.get().Version)
	require.Empty(t, h.sb.getRunSpecs())
}

func TestL3GatewayTopologyResolverAndDomainFailures(t *testing.T) {
	withGatewayManifest(t, gatewayTestManifest(true))
	h, admin, _ := setupL3GatewayHarness(t)
	gateway := h.ex.L3.(*L3Gateway)
	now := h.clock.Now()

	domainScope := domain.ScopeRule{
		ID: "rule-domain-asset", EngagementID: testEngagementID,
		Type: domain.ScopeDomain, Value: "asset.internal.test", Ports: "8080", CreatedAt: now,
	}
	require.NoError(t, h.records.AddScopeRule(h.ctx, domainScope))
	require.NoError(t, h.records.CreateAsset(h.ctx, domain.Asset{
		ID: "asset-1", EngagementID: testEngagementID, Kind: domain.AssetHost,
		Name: "asset.internal.test", Hostname: "asset.internal.test", IP: "203.0.113.10",
		CreatedAt: now, UpdatedAt: now,
	}))

	prepared, err := gateway.PrepareGateway(h.ctx, testEngagementID, "seg-1", "asset.internal.test", nil, []string{"tcp"})
	require.NoError(t, err)
	require.Equal(t, []rtnet.AllowRule{{IP: "203.0.113.10", Port: "8080", Protocol: "tcp"}}, prepared.Policy.Allow)
	require.Equal(t, int64(1), admin.get().Version)

	// Unresolvable domains fail closed; no DNS answer means no policy.
	missingScope := domain.ScopeRule{
		ID: "rule-domain-missing", EngagementID: testEngagementID,
		Type: domain.ScopeDomain, Value: "missing.internal.test", Ports: "8080", CreatedAt: now,
	}
	require.NoError(t, h.records.AddScopeRule(h.ctx, missingScope))
	resolver := &fakeHostResolver{ips: map[string][]net.IPAddr{}, errs: map[string]error{}}
	resolver.setErr("missing.internal.test", errors.New("dns failure"))
	gateway.Resolver = resolver
	_, err = gateway.PrepareGateway(h.ctx, testEngagementID, "seg-1", "missing.internal.test", nil, []string{"tcp"})
	require.Error(t, err)
	require.Equal(t, int64(1), admin.get().Version)

	// Domain scope without an explicit port does not authorize a gateway
	// policy when no manifest ports were supplied.
	noPortScope := domain.ScopeRule{
		ID: "rule-domain-noport", EngagementID: testEngagementID,
		Type: domain.ScopeDomain, Value: "noport.internal.test", CreatedAt: now,
	}
	require.NoError(t, h.records.AddScopeRule(h.ctx, noPortScope))
	require.NoError(t, h.records.CreateAsset(h.ctx, domain.Asset{
		ID: "asset-2", EngagementID: testEngagementID, Kind: domain.AssetHost,
		Name: "noport.internal.test", Hostname: "noport.internal.test", IP: "203.0.113.11",
		CreatedAt: now, UpdatedAt: now,
	}))
	_, err = gateway.PrepareGateway(h.ctx, testEngagementID, "seg-1", "noport.internal.test", nil, []string{"tcp"})
	require.Error(t, err)
	require.Equal(t, int64(1), admin.get().Version)
}

func TestGatewayConcurrentSameSegmentSerialized(t *testing.T) {
	withGatewayManifest(t, gatewayTestManifest(true))
	h, admin, _ := setupL3GatewayHarness(t)
	require.NoError(t, h.records.AddScopeRule(h.ctx, domain.ScopeRule{
		ID: "rule-ip-2", EngagementID: testEngagementID,
		Type: domain.ScopeIP, Value: "10.20.30.41", Ports: "8080", CreatedAt: h.clock.Now(),
	}))

	req1 := gatewaySegmentRequest(h, "", "seg-1", `{"target":"10.20.30.40","ports":"8080"}`)
	req2 := gatewaySegmentRequest(h, "", "seg-1", `{"target":"10.20.30.41","ports":"8080"}`)
	req2.TargetHost = "10.20.30.41"
	are1 := h.requireApproval(req1)
	are2 := h.requireApproval(req2)
	h.approve(are1.ApprovalID)
	h.approve(are2.ApprovalID)

	pushCh := make(chan int64, 4)
	admin.mu.Lock()
	admin.apply = func(rtnet.PolicySnapshot) error {
		pushCh <- 1
		return nil
	}
	admin.mu.Unlock()

	var runs int32
	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	h.sb.runHook = func(sandbox.ToolRunSpec) {
		if atomic.AddInt32(&runs, 1) == 1 {
			close(firstStarted)
			<-releaseFirst
		}
	}

	errCh := make(chan error, 2)
	go func() {
		_, err := h.ex.Execute(h.ctx, gatewaySegmentRequest(h, are1.ApprovalID, "seg-1", `{"target":"10.20.30.40","ports":"8080"}`))
		errCh <- err
	}()
	select {
	case <-firstStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("first gateway run did not start")
	}
	// First push happened before RunTool.
	select {
	case <-pushCh:
	case <-time.After(time.Second):
		t.Fatal("first segment push missing")
	}
	firstPolicy := admin.get().Engagements[testEngagementID].Allow
	require.Equal(t, []rtnet.AllowRule{{IP: "10.20.30.40", Port: "8080", Protocol: "tcp"}}, firstPolicy)

	go func() {
		second := gatewaySegmentRequest(h, are2.ApprovalID, "seg-1", `{"target":"10.20.30.41","ports":"8080"}`)
		second.TargetHost = "10.20.30.41"
		_, err := h.ex.Execute(h.ctx, second)
		errCh <- err
	}()
	select {
	case <-pushCh:
		t.Fatal("second push occurred while first run held the segment lock")
	case <-time.After(150 * time.Millisecond):
	}
	require.Equal(t, int32(1), atomic.LoadInt32(&runs))
	require.Equal(t, firstPolicy, admin.get().Engagements[testEngagementID].Allow)

	close(releaseFirst)
	for i := 0; i < 2; i++ {
		select {
		case err := <-errCh:
			require.NoError(t, err)
		case <-time.After(5 * time.Second):
			t.Fatal("gateway run did not complete")
		}
	}
	select {
	case <-pushCh:
	case <-time.After(time.Second):
		t.Fatal("second segment push missing")
	}
	require.Equal(t, int32(2), atomic.LoadInt32(&runs))
	require.Len(t, h.sb.getRunSpecs(), 2)
	require.Equal(t, []rtnet.AllowRule{{IP: "10.20.30.41", Port: "8080", Protocol: "tcp"}},
		admin.get().Engagements[testEngagementID].Allow)
}

func TestGatewayDeniedApprovalLeavesSnapshotUnchanged(t *testing.T) {
	withGatewayManifest(t, gatewayTestManifest(true))
	h, admin, _ := setupL3GatewayHarness(t)
	req := gatewaySegmentRequest(h, "", "seg-1", `{"target":"10.20.30.40","ports":"8080"}`)
	are := h.requireApproval(req)
	require.Equal(t, int64(1), admin.get().Version)
	require.NoError(t, h.records.DecideApproval(h.ctx, are.ApprovalID, domain.ApprovalDenied, "denied", h.clock.Now()))
	req.ApprovalID = are.ApprovalID
	_, err := h.ex.Execute(h.ctx, req)
	require.Error(t, err)
	require.Equal(t, int64(1), admin.get().Version)
	_, present := admin.get().Engagements[testEngagementID]
	require.False(t, present)
	require.Empty(t, h.sb.getRunSpecs())
	events, err := h.records.ListEventsByKindAndActor(h.ctx, "policy_snapshot_pushed", testEngagementID)
	require.NoError(t, err)
	require.Empty(t, events)
}

func TestGatewayPlanSummaryIncludesCompiledPolicy(t *testing.T) {
	prepared := PreparedGateway{
		Info: sandbox.L3NetworkInfo{
			EngagementID: testEngagementID, Name: "rt-l3-summary",
			SegmentID: "seg-1", SegmentName: "internal", SegmentCIDR: "10.10.0.0/24",
		},
		Policy: rtnet.SegmentPolicy{
			SegmentID: "seg-1", SegmentName: "internal", SegmentCIDR: "10.10.0.0/24",
			Allow:    []rtnet.AllowRule{{IP: "10.20.30.40", Port: "8080", Protocol: "tcp"}},
			Exclude:  []string{"10.20.30.99"},
			DNSAllow: []string{"app.example.test"},
			Rate: rtnet.RatePolicy{
				PacketsPerSecond: 40, PacketBurst: 80,
				ConnectionsPerMinute: 10, ConnectionBurst: 5, MaxConcurrent: 1,
			},
		},
		EffectiveCaps: l3policy.RateCaps{
			PacketsPerSecond: 40, PacketBurst: 80,
			ConnectionsPerMinute: 10, ConnectionBurst: 5, MaxConcurrent: 1,
		},
		ResolvedIPs:    []string{"10.20.30.40"},
		EffectivePorts: []int{8080},
		Protocols:      []string{"tcp"},
		TargetHost:     "10.20.30.40",
	}
	plan, err := gatewayPlanFromPrepared(prepared)
	require.NoError(t, err)
	var summary approvalL3Policy
	require.NoError(t, json.Unmarshal(plan.L3PolicyJSON, &summary))
	require.Equal(t, prepared.Policy.Allow, summary.Allow)
	require.Equal(t, prepared.Policy.Exclude, summary.Exclude)
	require.Equal(t, prepared.Policy.DNSAllow, summary.DNSAllow)
	require.Equal(t, []int{8080}, summary.EffectivePorts)
	require.Equal(t, []string{"10.20.30.40"}, summary.ResolvedIPs)
	require.Equal(t, prepared.EffectiveCaps, summary.EffectiveCaps)
}
