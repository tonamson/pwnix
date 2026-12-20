package sandbox

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

func seedContractEngagement(t *testing.T, st *store.Store, id string) {
	t.Helper()
	now := time.Now().UTC()
	require.NoError(t, st.CreateEngagement(context.Background(), domain.Engagement{
		ID: id, Name: "contract-eng", Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
}

func seedContractSegment(t *testing.T, st *store.Store, engagementID, segmentID, name, cidr string) {
	t.Helper()
	require.NoError(t, st.CreateSegment(context.Background(), domain.Segment{
		ID: segmentID, EngagementID: engagementID, Name: name,
		Zone: domain.ZoneInternal, CIDR: cidr, Profile: domain.SegmentProfileL3,
	}))
}

func newContractStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "contract-v2.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func newManualL3Manager(t *testing.T, fe *fakeEngine) *Manager {
	t.Helper()
	m := newNetGuardTestManager(t, fe)
	m.RtNetContainerID = "rtnet-existing"
	m.RTNetAdminURL = "http://rtnet.test:18081"
	return m
}

func addFakeNetworkWithDriver(t *testing.T, fe *fakeEngine, name, driver, subnet, gateway string, labels map[string]string, internal bool) {
	t.Helper()
	addFakeNetwork(t, fe, name, subnet, gateway, labels, internal)
	fe.mu.Lock()
	defer fe.mu.Unlock()
	netObj := fe.networks[name]
	require.NotNil(t, netObj)
	var body map[string]any
	require.NoError(t, json.Unmarshal(netObj.CreateBody, &body))
	body["Driver"] = driver
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	netObj.CreateBody = raw
}

func fakeNetworkExists(fe *fakeEngine, name string) bool {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	_, ok := fe.networks[name]
	return ok
}

func TestEnsureNetRequiresTokenAndReturnsGuardEndpoint(t *testing.T) {
	ctx := context.Background()
	fe := newFakeEngine(t)
	m := newNetGuardTestManager(t, fe)

	for _, token := range []string{"", "   "} {
		_, err := m.EnsureNet(ctx, token)
		require.Error(t, err)
		require.Contains(t, err.Error(), "token")
	}
	require.Empty(t, fe.requestsFor("container-create"))

	adminSrv := newNetGuardAdminServer(t, "contract-net-token")
	m.RTNetAdminURL = adminSrv.URL
	m.RTNetAdminPort = 28081
	endpoint, err := m.EnsureNet(ctx, "contract-net-token")
	require.NoError(t, err)
	require.IsType(t, GuardEndpoint{}, endpoint)
	require.Equal(t, adminSrv.URL, endpoint.AdminURL)
	require.NotEmpty(t, endpoint.ContainerID)
	require.Equal(t, endpoint.ContainerID, m.RtNetContainerID)
	require.Equal(t, endpoint.ContainerID, m.RTNetContainerID)

	// rtnet image is built from the embedded /opt/pwnix-assets/rtnet binary.
	rtnetBuilds := 0
	for _, build := range fe.buildCalls() {
		if build.Tag == "rtnet:local" {
			rtnetBuilds++
			entries := tarEntriesMap(t, build.Tar)
			require.ElementsMatch(t, []string{"Dockerfile", "pwnixnet"}, tarEntryNames(entries))
			require.Equal(t, []byte("rtnet-binary-content"), entries["pwnixnet"].Data)
		}
	}
	require.Equal(t, 1, rtnetBuilds)

	createReqs := fe.requestsFor("container-create")
	require.Len(t, createReqs, 1)
	body := decodeBodyMap(t, createReqs[0].Body)
	require.Equal(t, "rtnet:local", body["Image"])
	hc := hostConfigOf(t, body)
	require.Equal(t, []any{"NET_ADMIN"}, hc["CapAdd"])
	require.Equal(t, []any{"ALL"}, hc["CapDrop"])
	require.Equal(t, "rt-egress", hc["NetworkMode"])
	portBindings := hc["PortBindings"].(map[string]any)
	entry := portBindings["28081/tcp"].([]any)[0].(map[string]any)
	require.Equal(t, "172.18.0.9", entry["HostIp"])
	require.NotEqual(t, "0.0.0.0", entry["HostIp"])
	require.Equal(t, "28081", entry["HostPort"])
	require.NotContains(t, string(createReqs[0].Body), "rt-l3")
	require.Empty(t, fe.requestsFor("network-connect"))

	env := envMap(t, body["Env"])
	require.Equal(t, "contract-net-token", env["PWNIX_RTNET_ADMIN_TOKEN"])
	require.Equal(t, "0.0.0.0:28081", env["PWNIX_RTNET_ADMIN_ADDR"])

	// Wrong bearer token (401) fails closed and removes the container.
	fe2 := newFakeEngine(t)
	m2 := newNetGuardTestManager(t, fe2)
	m2.RTNetAdminURL = adminSrv.URL
	m2.RTNetAdminPort = 28081
	m2.healthPollInterval = time.Millisecond
	m2.guardReadyTimeout = 25 * time.Millisecond
	_, err = m2.EnsureNet(ctx, "wrong-token")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "wrong-token")
	require.Empty(t, m2.RtNetContainerID)
	require.Empty(t, m2.RTNetContainerID)
	require.NotEmpty(t, fe2.requestsFor("container-remove"))

	// Non-200 health response also fails closed.
	authHeader := make(chan string, 1)
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case authHeader <- r.Header.Get("Authorization"):
		default:
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(failing.Close)
	fe3 := newFakeEngine(t)
	m3 := newNetGuardTestManager(t, fe3)
	m3.RTNetAdminURL = failing.URL
	m3.healthPollInterval = time.Millisecond
	m3.guardReadyTimeout = 25 * time.Millisecond
	_, err = m3.EnsureNet(ctx, "contract-net-token")
	require.Error(t, err)
	require.Empty(t, m3.RtNetContainerID)
	require.NotEmpty(t, fe3.requestsFor("container-remove"))
	select {
	case got := <-authHeader:
		require.Equal(t, "Bearer contract-net-token", got)
	default:
		require.Fail(t, "failing health handler was not called")
	}
}

func TestEnsureL3SegmentValidatesCIDRAndReusesGuardEndpoint(t *testing.T) {
	ctx := context.Background()
	st := newContractStore(t)
	fe := newFakeEngine(t)
	addFakeNetwork(t, fe, "rt-egress", "172.29.0.0/24", "172.29.0.1", nil, false)
	addFakeNetwork(t, fe, "lab-net", "172.31.240.0/24", "172.31.240.1", nil, false)

	adminSrv := newNetGuardAdminServer(t, "l3-net-token")
	m := newNetGuardTestManager(t, fe)
	m.RTNetAdminURL = adminSrv.URL
	m.RTNetAdminPort = 28081
	endpoint, err := m.EnsureNet(ctx, "l3-net-token")
	require.NoError(t, err)

	engID := "eng-l3-contract"
	seedContractEngagement(t, st, engID)
	seedContractSegment(t, st, engID, "seg-1", "internal", "10.10.0.0/24")
	seedContractEngagement(t, st, "eng-other")
	seedContractSegment(t, st, "eng-other", "seg-other", "other", "10.60.0.0/24")

	// Missing store/engagement/segment and cross-engagement segment fail.
	_, err = m.EnsureL3Segment(ctx, nil, engID, "seg-1", "internal", "10.10.0.0/24")
	require.Error(t, err)
	_, err = m.EnsureL3Segment(ctx, st, "eng-missing", "seg-1", "internal", "10.10.0.0/24")
	require.Error(t, err)
	_, err = m.EnsureL3Segment(ctx, st, engID, "seg-missing", "internal", "10.10.0.0/24")
	require.Error(t, err)
	_, err = m.EnsureL3Segment(ctx, st, engID, "seg-other", "other", "10.60.0.0/24")
	require.Error(t, err)
	_, err = m.EnsureL3Segment(ctx, st, engID, "seg-1", "wrong-name", "10.10.0.0/24")
	require.Error(t, err)
	_, err = m.EnsureL3Segment(ctx, st, engID, "seg-1", "internal", "10.70.0.0/24")
	require.Error(t, err)

	// Multicast, loopback, and unspecified CIDRs are rejected.
	for _, bad := range []struct {
		id, name, cidr string
	}{
		{"seg-mcast", "mcast", "224.0.0.0/4"},
		{"seg-loop", "loop", "127.0.0.0/8"},
		{"seg-zero", "zero", "0.0.0.0/0"},
	} {
		seedContractSegment(t, st, engID, bad.id, bad.name, bad.cidr)
		_, err = m.EnsureL3Segment(ctx, st, engID, bad.id, bad.name, bad.cidr)
		require.Error(t, err, bad.name)
		require.NoError(t, st.DeleteSegment(ctx, bad.id))
	}

	// Overlap with another stored segment CIDR is rejected.
	seedContractSegment(t, st, engID, "seg-overlap", "overlap", "10.10.0.128/25")
	_, err = m.EnsureL3Segment(ctx, st, engID, "seg-overlap", "overlap", "10.10.0.128/25")
	require.Error(t, err)
	require.Contains(t, err.Error(), "overlaps")
	require.NoError(t, st.DeleteSegment(ctx, "seg-overlap"))

	// Overlap with a dind network pool is rejected.
	seedContractSegment(t, st, engID, "seg-pool", "pool", "172.31.240.0/24")
	_, err = m.EnsureL3Segment(ctx, st, engID, "seg-pool", "pool", "172.31.240.0/24")
	require.Error(t, err)
	require.Contains(t, err.Error(), "overlaps dind network")
	require.NoError(t, st.DeleteSegment(ctx, "seg-pool"))
	require.Empty(t, fe.requestsFor("network-create"))

	// Valid segment provisioning creates the internal L3 network and returns
	// the existing GuardEndpoint.AdminURL.
	got, err := m.EnsureL3Segment(ctx, st, engID, "seg-1", "internal", "10.10.0.0/24")
	require.NoError(t, err)
	require.Equal(t, L3Segment{
		EngagementID: engID,
		SegmentID:    "seg-1",
		SegmentName:  "internal",
		SegmentCIDR:  "10.10.0.0/24",
		NetworkID:    got.NetworkID,
		AdminURL:     endpoint.AdminURL,
	}, got)
	require.NotEmpty(t, got.NetworkID)
	require.Equal(t, adminSrv.URL, got.AdminURL)

	createReqs := fe.requestsFor("network-create")
	require.Len(t, createReqs, 1)
	require.Equal(t, http.MethodPost, createReqs[0].Method)
	require.Equal(t, "/networks/create", createReqs[0].Path)
	body := decodeBodyMap(t, createReqs[0].Body)
	require.Equal(t, l3SegmentNetworkName(engID, "seg-1"), body["Name"])
	require.Equal(t, "bridge", body["Driver"])
	require.Equal(t, true, body["Internal"])
	require.Equal(t, map[string]any{"com.docker.network.bridge.enable_ip_masquerade": "false"}, body["Options"])
	labels := body["Labels"].(map[string]any)
	require.Equal(t, "l3", labels["rt.profile"])
	require.Equal(t, engID, labels["rt.engagement"])
	require.Equal(t, "seg-1", labels["rt.segment"])
	require.Equal(t, "seg-1", labels["rt.segment_id"])
	require.Equal(t, "internal", labels["rt.segment_name"])
	require.Equal(t, "10.10.0.0/24", labels["rt.segment_cidr"])
	ipam := body["IPAM"].(map[string]any)
	conf := ipam["Config"].([]any)[0].(map[string]any)
	require.Equal(t, "10.10.0.0/24", conf["Subnet"])
	require.Equal(t, "10.10.0.1", conf["Gateway"])

	connectReqs := fe.requestsFor("network-connect")
	require.Len(t, connectReqs, 1)
	connectBody := decodeBodyMap(t, connectReqs[0].Body)
	require.Equal(t, endpoint.ContainerID, connectBody["Container"])
	ep := connectBody["EndpointConfig"].(map[string]any)
	require.Equal(t, []any{"rtnet"}, ep["Aliases"])
	require.Equal(t, "10.10.0.2", ep["IPAMConfig"].(map[string]any)["IPv4Address"])

	// Idempotent second call reuses the network and returns the same result.
	second, err := m.EnsureL3Segment(ctx, st, engID, "seg-1", "internal", "10.10.0.0/24")
	require.NoError(t, err)
	require.Equal(t, got, second)
	require.Len(t, fe.requestsFor("network-create"), 1)

	// Concurrency: concurrent callers for a new segment converge on exactly
	// one network create and one result.
	seedContractEngagement(t, st, "eng-conc")
	seedContractSegment(t, st, "eng-conc", "seg-conc", "conc", "10.50.0.0/24")
	const workers = 8
	var wg sync.WaitGroup
	results := make([]L3Segment, workers)
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = m.EnsureL3Segment(ctx, st, "eng-conc", "seg-conc", "conc", "10.50.0.0/24")
		}(i)
	}
	wg.Wait()
	for i := 0; i < workers; i++ {
		require.NoError(t, errs[i])
		require.Equal(t, results[0], results[i])
	}
	require.NotEmpty(t, results[0].NetworkID)
	require.Equal(t, endpoint.AdminURL, results[0].AdminURL)
	require.Len(t, fe.requestsFor("network-create"), 2)

	// Without EnsureNet (no token and no existing container) the manager fails
	// closed with ErrNoRTNetContainer before any Docker network call.
	feNoNet := newFakeEngine(t)
	mNoNet := newNetGuardTestManager(t, feNoNet)
	_, err = mNoNet.EnsureL3Segment(ctx, st, engID, "seg-1", "internal", "10.10.0.0/24")
	require.Error(t, err)
	require.ErrorIs(t, err, ErrNoRTNetContainer)
	require.Empty(t, feNoNet.requestsFor("network-inspect"))
	require.Empty(t, feNoNet.requestsFor("network-create"))

	// A manager with an already-provisioned container ID reuses the existing
	// GuardEndpoint admin URL without requiring a token.
	mManual := newNetGuardTestManager(t, newFakeEngine(t))
	mManual.RtNetContainerID = "rtnet-existing"
	mManual.RTNetAdminURL = adminSrv.URL
	manual, err := mManual.EnsureL3Segment(ctx, st, engID, "seg-1", "internal", "10.10.0.0/24")
	require.NoError(t, err)
	require.Equal(t, adminSrv.URL, manual.AdminURL)
	require.Equal(t, "rtnet-existing", mManual.RtNetContainerID)
}

func TestEnsureL3SegmentCIDRValidationAndOverlap(t *testing.T) {
	ctx := context.Background()
	st := newContractStore(t)
	const engID = "eng-l3-validate"
	const otherEngID = "eng-l3-other"
	seedContractEngagement(t, st, engID)
	seedContractEngagement(t, st, otherEngID)
	fe := newFakeEngine(t)
	m := newManualL3Manager(t, fe)

	// Invalid CIDR syntax is rejected before any Docker call.
	seedContractSegment(t, st, engID, "seg-invalid", "invalid", "10.10.0.0/24")
	for _, bad := range []string{"not-a-cidr", "10.10.0.0/33", "10.10.0", "10.10.0.0/24/8", "010.10.0.0/24"} {
		_, err := m.EnsureL3Segment(ctx, st, engID, "seg-invalid", "invalid", bad)
		require.Error(t, err, bad)
	}

	// IPv6 and too-small IPv4 prefixes (/31, /32) are rejected.
	for _, tc := range []struct{ id, name, cidr string }{
		{"seg-v31", "v31", "10.31.0.0/31"},
		{"seg-v32", "v32", "10.32.0.0/32"},
		{"seg-v6", "v6", "2001:db8:10::/64"},
	} {
		seedContractSegment(t, st, engID, tc.id, tc.name, tc.cidr)
		_, err := m.EnsureL3Segment(ctx, st, engID, tc.id, tc.name, tc.cidr)
		require.Error(t, err, tc.cidr)
		require.Contains(t, err.Error(), "/30")
	}

	// Cross-engagement stored segment overlap is rejected.
	seedContractSegment(t, st, otherEngID, "seg-foreign", "foreign", "10.60.0.128/25")
	seedContractSegment(t, st, engID, "seg-cross", "cross", "10.60.0.0/24")
	_, err := m.EnsureL3Segment(ctx, st, engID, "seg-cross", "cross", "10.60.0.0/24")
	require.Error(t, err)
	require.Contains(t, err.Error(), "overlaps")
	require.Contains(t, err.Error(), "seg-foreign")
	require.Empty(t, fe.requestsFor("network-create"))

	// Malformed stored segment rows are skipped (they cannot represent a
	// network pool) so unrelated valid provisioning still succeeds. Host-bit
	// input CIDR is canonicalized to the stored network prefix.
	_, err = st.DB().ExecContext(ctx,
		`INSERT INTO segments (id, engagement_id, name, zone, cidr, profile, pivot_via_session_id, attributes_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)`,
		"seg-malformed", engID, "malformed", "internal", "not-a-cidr", "internal", "", "{}", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z")
	require.NoError(t, err)
	seedContractSegment(t, st, engID, "seg-hostbits", "hostbits", "10.40.0.0/24")
	got, err := m.EnsureL3Segment(ctx, st, engID, "seg-hostbits", "hostbits", "10.40.0.7/24")
	require.NoError(t, err)
	require.Equal(t, "10.40.0.0/24", got.SegmentCIDR)
	require.NotEmpty(t, got.NetworkID)
	createReqs := fe.requestsFor("network-create")
	require.Len(t, createReqs, 1)
	body := decodeBodyMap(t, createReqs[0].Body)
	require.Equal(t, l3SegmentNetworkName(engID, "seg-hostbits"), body["Name"])
	ipam := body["IPAM"].(map[string]any)
	conf := ipam["Config"].([]any)[0].(map[string]any)
	require.Equal(t, "10.40.0.0/24", conf["Subnet"])
	require.Equal(t, "10.40.0.1", conf["Gateway"])
}

func TestEnsureL3SegmentRejectsConflictingExistingNetworks(t *testing.T) {
	ctx := context.Background()
	const engID = "eng-l3-conflict"
	const segID = "seg-conflict"
	const segName = "conflict"
	const cidr = "10.10.0.0/24"
	networkName := l3SegmentNetworkName(engID, segID)
	correctLabels := func() map[string]string {
		return map[string]string{
			"rt.profile":      "l3",
			"rt.engagement":   engID,
			"rt.segment":      segID,
			"rt.segment_id":   segID,
			"rt.segment_name": segName,
			"rt.segment_cidr": cidr,
		}
	}
	cases := []struct {
		name     string
		driver   string
		subnet   string
		gateway  string
		labels   map[string]string
		internal bool
		emptyID  bool
		wantErr  string
	}{
		{
			name: "wrong profile label", driver: "bridge", subnet: cidr, gateway: "10.10.0.1", internal: true,
			labels: func() map[string]string {
				labels := correctLabels()
				labels["rt.profile"] = "l2"
				return labels
			}(),
			wantErr: "not the L3 network",
		},
		{
			name: "wrong engagement label", driver: "bridge", subnet: cidr, gateway: "10.10.0.1", internal: true,
			labels: func() map[string]string {
				labels := correctLabels()
				labels["rt.engagement"] = "eng-other"
				return labels
			}(),
			wantErr: "not the L3 network",
		},
		{
			name: "wrong segment label", driver: "bridge", subnet: cidr, gateway: "10.10.0.1", internal: true,
			labels: func() map[string]string {
				labels := correctLabels()
				labels["rt.segment"] = "seg-other"
				return labels
			}(),
			wantErr: "not the L3 network",
		},
		{
			name: "wrong driver", driver: "macvlan", subnet: cidr, gateway: "10.10.0.1",
			labels: correctLabels(), internal: true, wantErr: "driver",
		},
		{
			name: "not internal", driver: "bridge", subnet: cidr, gateway: "10.10.0.1",
			labels: correctLabels(), internal: false, wantErr: "not internal",
		},
		{
			name: "wrong subnet prefix", driver: "bridge", subnet: "10.99.0.0/24", gateway: "10.99.0.1",
			labels: func() map[string]string {
				labels := correctLabels()
				labels["rt.segment_cidr"] = "10.99.0.0/24"
				return labels
			}(),
			internal: true, wantErr: "subnet does not match",
		},
		{
			name: "conflicting subnet label", driver: "bridge", subnet: cidr, gateway: "10.10.0.1",
			labels: func() map[string]string {
				labels := correctLabels()
				labels["rt.segment_cidr"] = "10.99.0.0/24"
				return labels
			}(),
			internal: true, wantErr: "subnet does not match",
		},
		{
			name: "wrong gateway", driver: "bridge", subnet: cidr, gateway: "10.10.0.254",
			labels: correctLabels(), internal: true, wantErr: "gateway",
		},
		{
			name: "missing gateway", driver: "bridge", subnet: cidr, gateway: "",
			labels: correctLabels(), internal: true, wantErr: "gateway",
		},
		{
			name: "empty network id", driver: "bridge", subnet: cidr, gateway: "10.10.0.1",
			labels: correctLabels(), internal: true, emptyID: true, wantErr: "has no id",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := newContractStore(t)
			seedContractEngagement(t, st, engID)
			seedContractSegment(t, st, engID, segID, segName, cidr)
			fe := newFakeEngine(t)
			addFakeNetworkWithDriver(t, fe, networkName, tc.driver, tc.subnet, tc.gateway, tc.labels, tc.internal)
			if tc.emptyID {
				fe.mu.Lock()
				fe.networks[networkName].ID = ""
				fe.mu.Unlock()
			}
			m := newManualL3Manager(t, fe)
			_, err := m.EnsureL3Segment(ctx, st, engID, segID, segName, cidr)
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.wantErr)
			require.Empty(t, fe.requestsFor("network-create"))
			require.Empty(t, fe.requestsFor("network-connect"))
		})
	}
}

func TestEnsureL3SegmentDockerFailures(t *testing.T) {
	ctx := context.Background()
	const engID = "eng-l3-failure"
	const segID = "seg-failure"
	const segName = "failure"
	const cidr = "10.10.0.0/24"
	networkName := l3SegmentNetworkName(engID, segID)
	cases := []struct {
		name       string
		setup      func(fe *fakeEngine)
		wantErrors []string
		check      func(t *testing.T, fe *fakeEngine)
	}{
		{
			name: "inspect failure",
			setup: func(fe *fakeEngine) {
				fe.failNetworkInspect(networkName, http.StatusInternalServerError)
			},
			wantErrors: []string{"inspect L3 segment network"},
		},
		{
			name: "network list failure",
			setup: func(fe *fakeEngine) {
				fe.fail("network-list", http.StatusInternalServerError)
			},
			wantErrors: []string{"list dind networks before L3 segment allocation"},
		},
		{
			name: "network create failure",
			setup: func(fe *fakeEngine) {
				fe.fail("network-create", http.StatusInternalServerError)
			},
			wantErrors: []string{"create L3 segment network"},
		},
		{
			name: "network connect failure removes created network",
			setup: func(fe *fakeEngine) {
				fe.fail("network-connect", http.StatusInternalServerError)
			},
			wantErrors: []string{"connect rtnet to L3 segment network"},
			check: func(t *testing.T, fe *fakeEngine) {
				removeReqs := fe.requestsFor("network-remove")
				require.Len(t, removeReqs, 1)
				require.Equal(t, http.MethodDelete, removeReqs[0].Method)
				require.Equal(t, "/networks/"+networkName, removeReqs[0].Path)
				require.False(t, fakeNetworkExists(fe, networkName))
			},
		},
		{
			name: "connect failure cleanup error is joined",
			setup: func(fe *fakeEngine) {
				fe.fail("network-connect", http.StatusInternalServerError)
				fe.fail("network-remove", http.StatusInternalServerError)
			},
			wantErrors: []string{"connect rtnet to L3 segment network", "remove failed L3 segment network"},
			check: func(t *testing.T, fe *fakeEngine) {
				require.Len(t, fe.requestsFor("network-remove"), 1)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := newContractStore(t)
			seedContractEngagement(t, st, engID)
			seedContractSegment(t, st, engID, segID, segName, cidr)
			fe := newFakeEngine(t)
			tc.setup(fe)
			m := newManualL3Manager(t, fe)
			_, err := m.EnsureL3Segment(ctx, st, engID, segID, segName, cidr)
			require.Error(t, err)
			for _, want := range tc.wantErrors {
				require.Contains(t, err.Error(), want)
			}
			if tc.check != nil {
				tc.check(t, fe)
			}
		})
	}
}

func TestEnsureL3SegmentConcurrentWithFirstEnsureNet(t *testing.T) {
	ctx := context.Background()
	st := newContractStore(t)
	const engID = "eng-l3-race"
	const segID = "seg-race"
	const segName = "race"
	const cidr = "10.90.0.0/24"
	seedContractEngagement(t, st, engID)
	seedContractSegment(t, st, engID, segID, segName, cidr)

	fe := newFakeEngine(t)
	addFakeNetwork(t, fe, "rt-egress", "172.29.0.0/24", "172.29.0.1", nil, false)
	adminSrv := newNetGuardAdminServer(t, "race-token")
	m := newNetGuardTestManager(t, fe)
	m.RTNetAdminURL = adminSrv.URL
	m.RTNetAdminPort = 28081
	m.healthPollInterval = time.Millisecond
	m.guardReadyTimeout = 5 * time.Second

	start := make(chan struct{})
	const workers = 8
	var wg sync.WaitGroup
	var netEndpoint GuardEndpoint
	var netErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		netEndpoint, netErr = m.EnsureNet(ctx, "race-token")
	}()
	results := make([]L3Segment, workers)
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			results[idx], errs[idx] = m.EnsureL3Segment(ctx, st, engID, segID, segName, cidr)
		}(i)
	}
	close(start)
	wg.Wait()
	require.NoError(t, netErr)
	require.NotEmpty(t, netEndpoint.ContainerID)

	final, err := m.EnsureL3Segment(ctx, st, engID, segID, segName, cidr)
	require.NoError(t, err)
	require.NotEmpty(t, final.NetworkID)
	require.Equal(t, netEndpoint.AdminURL, final.AdminURL)
	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			require.ErrorIs(t, errs[i], ErrNoRTNetContainer)
			continue
		}
		require.Equal(t, final, results[i])
	}
	require.Len(t, fe.requestsFor("network-create"), 1)
}
