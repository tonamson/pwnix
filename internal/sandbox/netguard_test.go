package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/dind"
	"pwnix/internal/rtnet"
)

func newNetGuardTestManager(t *testing.T, fe *fakeEngine) *Manager {
	t.Helper()
	dir := t.TempDir()
	writeAsset(t, dir, "pwnixnet", []byte("rtnet-binary-content"))
	writeAsset(t, dir, "pwnixguard", []byte("guard-binary-content"))
	writeAsset(t, dir, "pwnix-fetch", []byte("fetch-binary-content"))
	writeAsset(t, dir, "pwnix-argv-runner", []byte("argv-runner-binary-content"))
	writeAsset(t, dir, "pwnix-request", []byte("req"))
	writeAsset(t, dir, "pwnix-jwt", []byte("jwt"))
	writeAsset(t, dir, "pwnix-race", []byte("race"))
	m := NewManager(fe.client(t), dir)
	m.GuardBindHostIP = "172.18.0.9"
	return m
}

func newNetGuardAdminServer(t *testing.T, token string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/health" || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","version":0}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestEnsureNetLazyAndNotAtStartup(t *testing.T) {
	fe := newFakeEngine(t)
	m := newNetGuardTestManager(t, fe)

	// EnsureImages/startup must never build, pull or inspect rtnet.
	require.NoError(t, m.EnsureImages(context.Background()))
	for _, build := range fe.buildCalls() {
		require.NotEqual(t, "rtnet:local", build.Tag)
	}
	for _, pull := range fe.pullCalls() {
		require.NotContains(t, pull.FromImage, "rtnet")
	}
	require.False(t, fe.imagePresent("rtnet:local"))
	require.Empty(t, fe.requestsFor("container-create"))

	adminSrv := newNetGuardAdminServer(t, "net-token")
	m.RTNetAdminURL = adminSrv.URL
	m.RTNetAdminPort = 28081

	endpoint, err := m.EnsureNet(context.Background(), "net-token")
	require.NoError(t, err)
	require.Equal(t, adminSrv.URL, endpoint.AdminURL)
	require.NotEmpty(t, endpoint.ContainerID)
	require.Equal(t, endpoint.ContainerID, m.RtNetContainerID)
	require.True(t, fe.imagePresent("rtnet:local"))

	builds := fe.buildCalls()
	var rtnetBuild *fakeBuildCall
	for i := range builds {
		if builds[i].Tag == "rtnet:local" {
			rtnetBuild = &builds[i]
		}
	}
	require.NotNil(t, rtnetBuild)
	require.Equal(t, "application/x-tar", rtnetBuild.ContentType)
	entries := tarEntriesMap(t, rtnetBuild.Tar)
	require.ElementsMatch(t, []string{"Dockerfile", "pwnixnet"}, tarEntryNames(entries))
	require.Equal(t, rtnetDockerfile, string(entries["Dockerfile"].Data))
	require.Equal(t, []byte("rtnet-binary-content"), entries["pwnixnet"].Data)
	require.Equal(t, int64(0o755), entries["pwnixnet"].Mode)
	require.NotContains(t, string(entries["Dockerfile"].Data), "FROM golang")
	require.Contains(t, string(entries["Dockerfile"].Data), "COPY pwnixnet /usr/local/bin/pwnixnet")

	createReqs := fe.requestsFor("container-create")
	require.Len(t, createReqs, 1)
	require.Equal(t, "rtnet", createReqs[0].Query.Get("name"))
	body := decodeBodyMap(t, createReqs[0].Body)
	require.Equal(t, "rtnet:local", body["Image"])
	hc := hostConfigOf(t, body)
	require.Equal(t, []any{"NET_ADMIN"}, hc["CapAdd"])
	require.Equal(t, []any{"ALL"}, hc["CapDrop"])
	require.Equal(t, map[string]any{"net.ipv4.ip_forward": "1"}, hc["Sysctls"])
	require.Equal(t, true, hc["ReadonlyRootfs"])
	require.Equal(t, map[string]any{"/tmp": "rw,noexec,nosuid,size=16m"}, hc["Tmpfs"])
	_, hasMounts := hc["Mounts"]
	require.False(t, hasMounts, "rtnet must not have host mounts")
	_, hasBinds := hc["Binds"]
	require.False(t, hasBinds)
	require.Equal(t, "rt-egress", hc["NetworkMode"])
	require.Equal(t, false, hc["AutoRemove"])
	require.NotContains(t, string(createReqs[0].Body), "docker.sock")

	env := envMap(t, body["Env"])
	require.Equal(t, "net-token", env["PWNIX_RTNET_ADMIN_TOKEN"])
	require.Equal(t, "0.0.0.0:28081", env["PWNIX_RTNET_ADMIN_ADDR"])
	require.Equal(t, "28081", env["PWNIX_RTNET_ADMIN_PORT"])
	require.Equal(t, "0.0.0.0:53", env["PWNIX_RTNET_DNS_ADDR"])

	portBindings := hc["PortBindings"].(map[string]any)
	entriesPort := portBindings["28081/tcp"].([]any)
	require.Len(t, entriesPort, 1)
	require.Equal(t, "172.18.0.9", entriesPort[0].(map[string]any)["HostIp"])
	require.Equal(t, "28081", entriesPort[0].(map[string]any)["HostPort"])

	// A second EnsureNet call reuses the running container without rebuilding
	// or recreating it.
	second, err := m.EnsureNet(context.Background(), "net-token")
	require.NoError(t, err)
	require.Equal(t, endpoint, second)
	require.Len(t, fe.requestsFor("container-create"), 1)
	rtnetBuilds := 0
	for _, build := range fe.buildCalls() {
		if build.Tag == "rtnet:local" {
			rtnetBuilds++
		}
	}
	require.Equal(t, 1, rtnetBuilds)
}

func TestEnsureNetDefaultAdminPortAndHealthRequiresBearer(t *testing.T) {
	fe := newFakeEngine(t)
	m := newNetGuardTestManager(t, fe)
	require.Equal(t, 18081, m.RTNetAdminPort)

	var gotURL, gotToken string
	m.HealthCheck = func(ctx context.Context, adminURL, adminToken string) error {
		gotURL = adminURL
		gotToken = adminToken
		return nil
	}
	endpoint, err := m.EnsureNet(context.Background(), "secret-token")
	require.NoError(t, err)
	require.Equal(t, "http://dind:18081", endpoint.AdminURL)
	require.Equal(t, "http://dind:18081", gotURL)
	require.Equal(t, "secret-token", gotToken)

	createBody := decodeBodyMap(t, fe.requestsFor("container-create")[0].Body)
	env := envMap(t, createBody["Env"])
	require.Equal(t, "0.0.0.0:18081", env["PWNIX_RTNET_ADMIN_ADDR"])
	require.Equal(t, "18081", env["PWNIX_RTNET_ADMIN_PORT"])
	hc := hostConfigOf(t, createBody)
	entry := hc["PortBindings"].(map[string]any)["18081/tcp"].([]any)[0].(map[string]any)
	require.Equal(t, "172.18.0.9", entry["HostIp"])

	// Real health polling rejects wrong bearer token.
	srv := newNetGuardAdminServer(t, "right-token")
	m2 := newNetGuardTestManager(t, newFakeEngine(t))
	m2.GuardBindHostIP = "172.18.0.9"
	m2.RTNetAdminURL = srv.URL
	m2.healthPollInterval = time.Millisecond
	m2.guardReadyTimeout = 30 * time.Millisecond
	_, err = m2.EnsureNet(context.Background(), "wrong-token")
	require.Error(t, err)
	require.Contains(t, err.Error(), "rtnet admin")
}

func TestEnsureNetErrors(t *testing.T) {
	fe := newFakeEngine(t)
	m := newNetGuardTestManager(t, fe)
	_, err := m.EnsureNet(context.Background(), "  ")
	require.Error(t, err)
	require.Contains(t, err.Error(), "token")

	m2 := NewManager(fe.client(t), filepath.Join(t.TempDir(), "missing"))
	m2.GuardBindHostIP = "172.18.0.9"
	m2.HealthCheck = func(context.Context, string, string) error { return nil }
	_, err = m2.EnsureNet(context.Background(), "tok")
	require.Error(t, err)
	require.Contains(t, err.Error(), "rtnet")

	fe3 := newFakeEngine(t)
	m3 := newNetGuardTestManager(t, fe3)
	m3.HealthCheck = func(context.Context, string, string) error {
		return fmt.Errorf("still starting")
	}
	m3.healthPollInterval = time.Millisecond
	m3.guardReadyTimeout = 15 * time.Millisecond
	_, err = m3.EnsureNet(context.Background(), "tok")
	require.Error(t, err)
	require.Contains(t, err.Error(), "still starting")
	require.Empty(t, m3.RtNetContainerID)
	require.NotEmpty(t, fe3.requestsFor("container-remove"))
}

func addFakeNetwork(t *testing.T, fe *fakeEngine, name, subnet, gateway string, labels map[string]string, internal bool) {
	t.Helper()
	fe.mu.Lock()
	defer fe.mu.Unlock()
	fe.nextNetworkID++
	body := map[string]any{
		"Name":     name,
		"Driver":   "bridge",
		"Internal": internal,
		"Labels":   labels,
	}
	if subnet != "" {
		conf := map[string]any{"Subnet": subnet}
		if gateway != "" {
			conf["Gateway"] = gateway
		}
		body["IPAM"] = map[string]any{"Driver": "default", "Config": []any{conf}}
	}
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	fe.networks[name] = &fakeNetwork{
		ID:         fmt.Sprintf("net-%d", fe.nextNetworkID),
		Name:       name,
		CreateBody: raw,
	}
}

func TestEnsureL3NetworkDeterministicLabelsAndStaticGateway(t *testing.T) {
	fe := newFakeEngine(t)
	engagementID := "eng_1"
	expectedName, err := l3NetworkName(engagementID)
	require.NoError(t, err)
	start := l3SubnetStart(engagementID)
	occupied := fmt.Sprintf("172.30.%d.0/24", start)
	nextCandidate := fmt.Sprintf("172.30.%d.0/24", (start+1)%l3SubnetCount)
	addFakeNetwork(t, fe, "rt-egress", "172.29.0.0/24", "172.29.0.1", nil, false)
	addFakeNetwork(t, fe, "lab-net", "172.31.240.0/24", "172.31.240.1", nil, false)
	addFakeNetwork(t, fe, "docker0", "172.17.0.0/16", "172.17.0.1", nil, false)
	addFakeNetwork(t, fe, "rt-l3-other", occupied, "172.30.0.1", map[string]string{"rt.profile": "l3", "rt.engagement": "other"}, true)

	m := newNetGuardTestManager(t, fe)
	m.RtNetContainerID = "rtnet-cid"

	info, err := m.EnsureEngagementL3Network(context.Background(), engagementID)
	require.NoError(t, err)
	require.Equal(t, engagementID, info.EngagementID)
	require.Equal(t, expectedName, info.Name)
	require.Equal(t, info.Name, info.SegmentName)
	require.NotEmpty(t, info.SegmentID)
	require.True(t, strings.HasPrefix(info.SegmentCIDR, "172.30."))
	require.True(t, strings.HasSuffix(info.SegmentCIDR, ".0/24"))
	require.Equal(t, nextCandidate, info.SegmentCIDR, "must deterministic-bump past occupied candidate subnet")
	prefix, err := netip.ParsePrefix(info.SegmentCIDR)
	require.NoError(t, err)
	require.False(t, prefix.Overlaps(netip.MustParsePrefix(occupied)))
	dot2 := prefix.Masked().Addr().Next().Next().String()
	require.Equal(t, dot2, info.GatewayIP)
	require.Equal(t, dot2, info.DNSIP)

	fe.requireBefore(t, "network-list", "network-create")
	createReqs := fe.requestsFor("network-create")
	require.Len(t, createReqs, 1)
	body := decodeBodyMap(t, createReqs[0].Body)
	require.Equal(t, expectedName, body["Name"])
	require.Equal(t, true, body["Internal"])
	require.Equal(t, map[string]any{"com.docker.network.bridge.enable_ip_masquerade": "false"}, body["Options"])
	labels := body["Labels"].(map[string]any)
	require.Equal(t, "l3", labels["rt.profile"])
	require.Equal(t, engagementID, labels["rt.engagement"])
	require.Equal(t, info.SegmentName, labels["rt.segment_name"])
	require.Equal(t, info.SegmentID, labels["rt.segment_id"])
	require.Equal(t, info.SegmentCIDR, labels["rt.segment_cidr"])
	ipam := body["IPAM"].(map[string]any)
	configs := ipam["Config"].([]any)
	require.Equal(t, info.SegmentCIDR, configs[0].(map[string]any)["Subnet"])
	require.Equal(t, prefix.Masked().Addr().Next().String(), configs[0].(map[string]any)["Gateway"])

	connectReqs := fe.requestsFor("network-connect")
	require.Len(t, connectReqs, 1)
	connectBody := decodeBodyMap(t, connectReqs[0].Body)
	require.Equal(t, "rtnet-cid", connectBody["Container"])
	ep := connectBody["EndpointConfig"].(map[string]any)
	require.Equal(t, []any{"rtnet"}, ep["Aliases"])
	require.Equal(t, dot2, ep["IPAMConfig"].(map[string]any)["IPv4Address"])

	// Reuse returns identical info without creating a second network.
	info2, err := m.EnsureEngagementL3Network(context.Background(), engagementID)
	require.NoError(t, err)
	require.Equal(t, info, info2)
	require.Len(t, fe.requestsFor("network-create"), 1)

	// Deterministic across a fresh manager with identical existing networks.
	m2 := newNetGuardTestManager(t, fe)
	m2.RtNetContainerID = "rtnet-cid"
	// The engagement network now exists; check a second engagement gets a
	// deterministic non-overlapping subnet across managers.
	infoB1, err := m.EnsureEngagementL3Network(context.Background(), "eng-b")
	require.NoError(t, err)
	m3 := newNetGuardTestManager(t, fe)
	m3.RtNetContainerID = "rtnet-cid"
	infoB2, err := m3.EnsureEngagementL3Network(context.Background(), "eng-b")
	require.NoError(t, err)
	require.Equal(t, infoB1.SegmentCIDR, infoB2.SegmentCIDR)
	require.Equal(t, infoB1.Name, infoB2.Name)
}

func TestEnsureL3NetworkRejectsOverlapAndExhaustion(t *testing.T) {
	fe := newFakeEngine(t)
	addFakeNetwork(t, fe, "rt-egress", "172.29.0.0/24", "172.29.0.1", nil, false)
	// Occupies the entire allocation range.
	addFakeNetwork(t, fe, "broad", "172.30.0.0/16", "172.30.0.1", nil, false)
	m := newNetGuardTestManager(t, fe)
	m.RtNetContainerID = "rtnet-cid"
	_, err := m.EnsureEngagementL3Network(context.Background(), "eng-exhausted")
	require.Error(t, err)
	require.Contains(t, err.Error(), "exhaust")
	require.Empty(t, fe.requestsFor("network-create"))
}

func TestEnsureL3NetworkErrors(t *testing.T) {
	fe := newFakeEngine(t)
	m := newNetGuardTestManager(t, fe)
	_, err := m.EnsureEngagementL3Network(context.Background(), "  ")
	require.Error(t, err)
	_, err = m.EnsureEngagementL3Network(context.Background(), "eng-1")
	require.Error(t, err)
	require.Contains(t, err.Error(), "rtnet")
	require.Empty(t, fe.requestsFor("network-list"))
}

func TestL3NetworkNameSanitizesAndAvoidsTruncationCollisions(t *testing.T) {
	ids := []string{
		"eng_1",
		"Eng.ID/v2 with punctuation!",
		"eng-1",
		"aaaaaaaaaaaaaaa1",
		"aaaaaaaaaaaaaaa2",
	}
	names := map[string]string{}
	for _, id := range ids {
		name, err := l3NetworkName(id)
		require.NoError(t, err)
		require.GreaterOrEqual(t, len(name), 2)
		require.LessOrEqual(t, len(name), 25)
		require.NotContains(t, name, "_")
		require.NotContains(t, name, ".")
		require.NotContains(t, name, "/")
		require.NotContains(t, name, " ")
		names[id] = name
		require.NoError(t, rtnet.ValidateSnapshot(rtnet.PolicySnapshot{
			Version: 1,
			Engagements: map[string]rtnet.EngagementNetPolicy{
				"eng-valid": {
					SegmentName: name,
					SegmentID:   "seg-valid",
					SegmentCIDR: "172.30.1.0/24",
					Allow: []rtnet.AllowRule{
						{IP: "203.0.113.5", Port: "443", Protocol: "tcp"},
					},
					Rate: rtnet.RatePolicy{
						PacketsPerSecond: 100, PacketBurst: 200,
						ConnectionsPerMinute: 60, ConnectionBurst: 10,
						MaxConcurrent: 2, DNSQueriesPerMinute: 60, DNSBurst: 10,
					},
				},
			},
		}), "generated name %q must pass rtnet segment-name validation", name)
	}
	require.NotEqual(t, names["aaaaaaaaaaaaaaa1"], names["aaaaaaaaaaaaaaa2"],
		"long engagement IDs sharing a truncated prefix must not collide")
	require.NotEqual(t, names["eng_1"], names["eng-1"],
		"underscore and hyphen IDs must not collide after sanitization")
	for i := 0; i < len(ids); i++ {
		for j := i + 1; j < len(ids); j++ {
			require.NotEqual(t, names[ids[i]], names[ids[j]])
		}
	}
	_, err := l3NetworkName("___")
	require.Error(t, err)
}

func TestEnsureL3NetworkFailsClosedWhenCollisionInspectFails(t *testing.T) {
	fe := newFakeEngine(t)
	// IPAM-less list response forces NetworkInspectInfo; inspect failure must
	// fail closed instead of allocating without seeing its subnet.
	addFakeNetwork(t, fe, "opaque-net", "", "", nil, false)
	fe.failNetworkInspect("opaque-net", http.StatusInternalServerError)
	m := newNetGuardTestManager(t, fe)
	m.RtNetContainerID = "rtnet-cid"
	_, err := m.EnsureEngagementL3Network(context.Background(), "eng-inspect-fail")
	require.Error(t, err)
	require.Contains(t, err.Error(), "opaque-net")
	require.Contains(t, err.Error(), "collision scan")
	require.Empty(t, fe.requestsFor("network-create"))
}

func TestEnsureNetReconnectsExistingL3Networks(t *testing.T) {
	fe := newFakeEngine(t)
	adminSrv := newNetGuardAdminServer(t, "net-token")
	addFakeNetwork(t, fe, "rt-l3-existing", "172.30.9.0/24", "172.30.9.1", map[string]string{
		"rt.profile":      "l3",
		"rt.engagement":   "eng-existing",
		"rt.segment_name": "rt-l3-existing",
		"rt.segment_id":   "eng-existing",
		"rt.segment_cidr": "172.30.9.0/24",
	}, true)
	m := newNetGuardTestManager(t, fe)
	m.RTNetAdminURL = adminSrv.URL
	m.RTNetAdminPort = 28081
	endpoint, err := m.EnsureNet(context.Background(), "net-token")
	require.NoError(t, err)
	require.NotEmpty(t, endpoint.ContainerID)

	connects := fe.requestsFor("network-connect")
	require.Len(t, connects, 1)
	require.Contains(t, connects[0].Path, "/networks/rt-l3-existing/connect")
	body := decodeBodyMap(t, connects[0].Body)
	require.Equal(t, endpoint.ContainerID, body["Container"])
	ep := body["EndpointConfig"].(map[string]any)
	require.Equal(t, []any{"rtnet"}, ep["Aliases"])
	require.Equal(t, "172.30.9.2", ep["IPAMConfig"].(map[string]any)["IPv4Address"])
}

func TestListL3Networks(t *testing.T) {
	fe := newFakeEngine(t)
	addFakeNetwork(t, fe, "rt-egress", "172.29.0.0/24", "172.29.0.1", nil, false)
	addFakeNetwork(t, fe, "rt-l3-eng-2", "172.30.2.0/24", "172.30.2.1", map[string]string{
		"rt.profile":      "l3",
		"rt.engagement":   "eng-2",
		"rt.segment_name": "rt-l3-eng-2",
		"rt.segment_id":   "eng-2",
		"rt.segment_cidr": "172.30.2.0/24",
	}, true)
	addFakeNetwork(t, fe, "rt-l3-eng-1", "172.30.1.0/24", "172.30.1.1", map[string]string{
		"rt.profile":      "l3",
		"rt.engagement":   "eng-1",
		"rt.segment_name": "rt-l3-eng-1",
		"rt.segment_id":   "eng-1",
		"rt.segment_cidr": "172.30.1.0/24",
	}, true)
	m := newNetGuardTestManager(t, fe)

	networks, err := m.ListL3Networks(context.Background())
	require.NoError(t, err)
	require.Len(t, networks, 2)
	require.Equal(t, "rt-l3-eng-1", networks[0].Name)
	require.Equal(t, "eng-1", networks[0].EngagementID)
	require.Equal(t, "172.30.1.0/24", networks[0].SegmentCIDR)
	require.Equal(t, "172.30.1.2", networks[0].GatewayIP)
	require.Equal(t, "172.30.1.2", networks[0].DNSIP)
	require.Equal(t, "rt-l3-eng-2", networks[1].Name)
	require.Equal(t, "eng-2", networks[1].EngagementID)
}

func TestRtnetDockerfileMatchesRepoFile(t *testing.T) {
	repoFile, err := os.ReadFile(filepath.Join("..", "..", "docker", "pwnixnet.Dockerfile"))
	require.NoError(t, err)
	require.Equal(t, string(repoFile), rtnetDockerfile,
		"docker/pwnixnet.Dockerfile and the embedded runtime template in internal/sandbox/netguard.go must stay in sync")
	require.Contains(t, rtnetDockerfile, "COPY pwnixnet /usr/local/bin/pwnixnet")
	require.NotContains(t, rtnetDockerfile, "golang:")
}

func TestBuildToolEnvStripsRTNetAndGuardKeys(t *testing.T) {
	env := buildToolEnv(map[string]string{
		"SAFE":                    "ok",
		"PWNIX_GUARD_ADMIN_TOKEN": "guard-secret",
		"PWNIX_RTNET_ADMIN_TOKEN": "rtnet-secret",
		"PWNIX_RTNET_ADMIN_ADDR":  "0.0.0.0:18081",
		"PWNIX_RTNET_DNS_ADDR":    "0.0.0.0:53",
		"NVD_API_KEY":             "nvd-secret",
		"HTTP_PROXY":              "http://proxy.invalid:8080",
	}, "")
	joined := strings.Join(env, "\n")
	for _, leaked := range []string{"guard-secret", "rtnet-secret", "0.0.0.0:18081", "0.0.0.0:53", "nvd-secret", "proxy.invalid"} {
		require.NotContains(t, joined, leaked)
	}
	require.Contains(t, joined, "SAFE=ok")
}

func TestRunToolGatewayHardeningAndDNS(t *testing.T) {
	fe := newFakeEngine(t)
	addFakeNetwork(t, fe, "rt-l3-eng-1", "172.30.4.0/24", "172.30.4.1", map[string]string{
		"rt.profile":      "l3",
		"rt.engagement":   "eng-1",
		"rt.segment_name": "rt-l3-eng-1",
		"rt.segment_id":   "eng-1",
		"rt.segment_cidr": "172.30.4.0/24",
	}, true)
	m := newNetGuardTestManager(t, fe)
	spec := ToolRunSpec{
		EngagementID:  "eng-1",
		RunID:         "run-1",
		ContainerName: "rt-tool-gw",
		Image:         "pwnix-sandbox-web:local",
		NetworkName:   "rt-l3-eng-1",
		Cmd:           []string{"/bin/true"},
		Env: map[string]string{
			"SAFE":                    "ok",
			"PWNIX_GUARD_ADMIN_TOKEN": "guard-secret",
			"PWNIX_RTNET_ADMIN_TOKEN": "rtnet-secret",
			"HTTP_PROXY":              "http://proxy.invalid:8080",
		},
		Timeout: 5 * time.Second,
		Gateway: true,
	}
	result, err := m.RunTool(context.Background(), spec)
	require.NoError(t, err)
	require.Equal(t, "cid-1", result.ContainerID)

	createBody := decodeBodyMap(t, fe.requestsFor("container-create")[0].Body)
	hc := hostConfigOf(t, createBody)
	require.Equal(t, []any{"172.30.4.2"}, hc["Dns"])
	env := envMap(t, createBody["Env"])
	require.Equal(t, map[string]string{"SAFE": "ok"}, env)
	require.Equal(t, []any{"ALL"}, hc["CapDrop"])
	_, hasCapAdd := hc["CapAdd"]
	require.False(t, hasCapAdd, "gateway tool must not add NET_RAW or other capabilities")
	require.Equal(t, true, hc["ReadonlyRootfs"])
	require.Equal(t, "rt-l3-eng-1", hc["NetworkMode"])
	endpoint := createBody["NetworkingConfig"].(map[string]any)["EndpointsConfig"].(map[string]any)["rt-l3-eng-1"].(map[string]any)
	require.Equal(t, "172.30.4.2", endpoint["Gateway"])

	// Validation failures.
	badProxy := spec
	badProxy.ProxyURL = "http://proxy:8080"
	_, err = m.RunTool(context.Background(), badProxy)
	require.Error(t, err)
	badOffline := spec
	badOffline.Offline = true
	_, err = m.RunTool(context.Background(), badOffline)
	require.Error(t, err)
	badNetwork := spec
	badNetwork.NetworkName = "rt-eng-missing"
	_, err = m.RunTool(context.Background(), badNetwork)
	require.Error(t, err)
}

// attachTargetToEgress starts a lab target listener container attached ONLY to
// the egress/target network (never to the per-engagement L3 segment network),
// so tool traffic cannot bypass rtnet over L2 and must traverse rtnet forward
// rules. targetIP is a static address inside the egress subnet; the returned
// container ID must be removed by the caller. This helper is documented here
// for the guarded M6 lab smoke (TestL3GatewayLabSmoke / scripts/m6-lab-smoke.sh).
func attachTargetToEgress(ctx context.Context, client *dind.Client, egressNetwork, targetIP, image string) (string, error) {
	if client == nil {
		return "", fmt.Errorf("attachTargetToEgress: dind client is required")
	}
	if strings.TrimSpace(egressNetwork) == "" || strings.TrimSpace(targetIP) == "" || strings.TrimSpace(image) == "" {
		return "", fmt.Errorf("attachTargetToEgress: network, target IP and image are required")
	}
	if net.ParseIP(targetIP) == nil {
		return "", fmt.Errorf("attachTargetToEgress: invalid target IP %q", targetIP)
	}
	present, err := client.ImageInspect(ctx, image)
	if err != nil {
		return "", err
	}
	if !present {
		if err := client.PullImage(ctx, image); err != nil {
			return "", fmt.Errorf("attachTargetToEgress: pull %q: %w", image, err)
		}
	}
	spec := dind.ContainerSpec{
		Image:           image,
		NetworkMode:     egressNetwork,
		NetworkStaticIP: targetIP,
		ExposedPorts: map[string]struct{}{
			"3000/tcp": {},
		},
	}
	if !strings.Contains(image, "juice-shop") {
		spec.Cmd = []string{"/bin/sh", "-c", "mkdir -p /tmp/www && printf 'ok' > /tmp/www/index.html && exec busybox httpd -f -p 3000 -h /tmp/www"}
	}
	name := fmt.Sprintf("pwnix-lab-target-%d", time.Now().UnixNano())
	id, err := client.ContainerCreate(ctx, name, spec)
	if err != nil {
		return "", fmt.Errorf("attachTargetToEgress: create target container: %w", err)
	}
	if err := client.ContainerStart(ctx, id); err != nil {
		_ = client.ContainerRemove(ctx, id, true)
		return "", fmt.Errorf("attachTargetToEgress: start target container: %w", err)
	}
	return id, nil
}
