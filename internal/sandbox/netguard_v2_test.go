package sandbox

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/store"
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

	// rtnet image is built from the embedded /opt/rt-assets/rtnet binary.
	rtnetBuilds := 0
	for _, build := range fe.buildCalls() {
		if build.Tag == "rtnet:local" {
			rtnetBuilds++
			entries := tarEntriesMap(t, build.Tar)
			require.ElementsMatch(t, []string{"Dockerfile", "rtnet"}, tarEntryNames(entries))
			require.Equal(t, []byte("rtnet-binary-content"), entries["rtnet"].Data)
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
	require.Equal(t, "contract-net-token", env["RT_RTNET_ADMIN_TOKEN"])
	require.Equal(t, "0.0.0.0:28081", env["RT_RTNET_ADMIN_ADDR"])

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
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "Bearer contract-net-token", r.Header.Get("Authorization"))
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
	// closed with ErrNoRTNetContainer.
	mNoNet := newNetGuardTestManager(t, newFakeEngine(t))
	_, err = mNoNet.EnsureL3Segment(ctx, st, engID, "seg-1", "internal", "10.10.0.0/24")
	require.Error(t, err)
	require.ErrorIs(t, err, ErrNoRTNetContainer)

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
