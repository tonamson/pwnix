package rtnet_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/rtnet"
)

func segmentRate() rtnet.RatePolicy {
	return rtnet.RatePolicy{
		PacketsPerSecond:     100,
		PacketBurst:          200,
		ConnectionsPerMinute: 60,
		ConnectionBurst:      10,
		MaxConcurrent:        2,
	}
}

func segmentPolicy(id, name, cidr string) rtnet.SegmentPolicy {
	return rtnet.SegmentPolicy{
		SegmentID:   id,
		SegmentName: name,
		SegmentCIDR: cidr,
		Allow:       []rtnet.AllowRule{{IP: "10.0.0.10", Port: "8080", Protocol: "tcp"}},
		Exclude:     []string{"10.0.0.99"},
		DNSAllow:    []string{"app.example.test"},
		Rate:        segmentRate(),
	}
}

func segmentSnapshot() rtnet.PolicySnapshot {
	legacyA := segmentPolicy("seg-a", "rt-l3-enga", "10.10.0.0/24")
	return rtnet.PolicySnapshot{
		Version: 1,
		Engagements: map[string]rtnet.EngagementNetPolicy{
			"eng-a": {
				SegmentID:   legacyA.SegmentID,
				SegmentName: legacyA.SegmentName,
				SegmentCIDR: legacyA.SegmentCIDR,
				Allow:       legacyA.Allow,
				Exclude:     legacyA.Exclude,
				DNSAllow:    legacyA.DNSAllow,
				Rate:        legacyA.Rate,
				Segments:    map[string]rtnet.SegmentPolicy{"seg-a": legacyA},
			},
			"eng-b": {
				SegmentID:   "seg-b",
				SegmentName: "rt-l3-engb",
				SegmentCIDR: "10.20.0.0/24",
				Allow:       []rtnet.AllowRule{{IP: "10.20.0.10", Port: "443", Protocol: "tcp"}},
				Rate:        segmentRate(),
			},
		},
	}
}

func TestGatewaySegmentPushIsolationAndConcurrency(t *testing.T) {
	ctx := context.Background()
	token := "segment-token"

	var mu sync.Mutex
	current := segmentSnapshot()
	handler := rtnet.NewAdminHandler(token, func() rtnet.PolicySnapshot {
		mu.Lock()
		defer mu.Unlock()
		return current
	}, func(next rtnet.PolicySnapshot) error {
		mu.Lock()
		defer mu.Unlock()
		require.NoError(t, rtnet.ValidateSnapshot(next))
		current = next
		return nil
	}, rtnet.AdminOptions{})
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	client := rtnet.NewAdminClient(server.URL, token, server.Client())

	push := func(engagementID string, segment rtnet.SegmentPolicy) int64 {
		version, err := client.PushSegmentPolicy(ctx, engagementID, segment)
		require.NoError(t, err)
		require.Greater(t, version, int64(0))
		return version
	}
	getSnapshot := func() rtnet.PolicySnapshot {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/admin/policy", nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := server.Client().Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		var snap rtnet.PolicySnapshot
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&snap))
		return snap
	}

	// A second segment push for an existing engagement preserves the legacy
	// segment, the other engagement, and the other segments.
	second := segmentPolicy("seg-a2", "rt-l3-enga2", "10.11.0.0/24")
	v2 := push("eng-a", second)
	require.Equal(t, int64(2), v2)
	snap := getSnapshot()
	require.Equal(t, int64(2), snap.Version)
	require.Len(t, snap.Engagements, 2)
	a := snap.Engagements["eng-a"]
	require.Equal(t, "seg-a", a.SegmentID)
	require.Equal(t, "10.10.0.0/24", a.SegmentCIDR)
	require.Len(t, a.Segments, 2)
	require.Equal(t, second, a.Segments["seg-a2"])
	require.Equal(t, current.Engagements["eng-b"], snap.Engagements["eng-b"])

	// Pushing the legacy segment ID mirrors the legacy top-level fields and
	// replaces only that map entry.
	updatedLegacy := segmentPolicy("seg-a", "rt-l3-enga", "10.10.0.0/24")
	updatedLegacy.Allow = []rtnet.AllowRule{{IP: "10.0.0.10", Port: "8443", Protocol: "tcp"}}
	v3 := push("eng-a", updatedLegacy)
	require.Equal(t, int64(3), v3)
	snap = getSnapshot()
	a = snap.Engagements["eng-a"]
	require.Equal(t, updatedLegacy.Allow, a.Allow)
	require.Equal(t, updatedLegacy.Allow, a.Segments["seg-a"].Allow)
	require.Equal(t, second, a.Segments["seg-a2"])

	// The legacy full-snapshot PushPolicy contract is unchanged and accepts
	// snapshots carrying both legacy fields and additive segments.
	full := segmentSnapshot()
	full.Version = 100
	a = full.Engagements["eng-a"]
	a.Segments["seg-a2"] = second
	full.Engagements["eng-a"] = a
	fullVersion, err := client.PushPolicy(ctx, full)
	require.NoError(t, err)
	require.Equal(t, int64(100), fullVersion)
	require.Equal(t, int64(100), getSnapshot().Version)

	// Invalid segment push: legacy Port:"any" and overlapping CIDRs are
	// rejected before apply, leaving the current snapshot unchanged.
	anyRule := segmentPolicy("seg-any", "rt-l3-any", "10.12.0.0/24")
	anyRule.Allow = []rtnet.AllowRule{{IP: "10.0.0.10", Port: "any", Protocol: "tcp"}}
	_, err = client.PushSegmentPolicy(ctx, "eng-a", anyRule)
	require.Error(t, err)
	overlap := segmentPolicy("seg-overlap", "rt-l3-overlap", "10.10.0.1/25")
	_, err = client.PushSegmentPolicy(ctx, "eng-a", overlap)
	require.Error(t, err)
	require.Equal(t, int64(100), getSnapshot().Version)

	// Apply failures retain the previous snapshot and return an error.
	failing := rtnet.NewAdminHandler(token, func() rtnet.PolicySnapshot {
		mu.Lock()
		defer mu.Unlock()
		return current
	}, func(rtnet.PolicySnapshot) error {
		return fmt.Errorf("apply failed")
	}, rtnet.AdminOptions{})
	failingServer := httptest.NewServer(failing)
	t.Cleanup(failingServer.Close)
	failingClient := rtnet.NewAdminClient(failingServer.URL, token, failingServer.Client())
	_, err = failingClient.PushSegmentPolicy(ctx, "eng-a", segmentPolicy("seg-fail", "rt-l3-fail", "10.13.0.0/24"))
	require.Error(t, err)
	require.Equal(t, int64(100), getSnapshot().Version)

	// Concurrent segment pushes for different segments and engagements are
	// serialized; every push succeeds with a unique version and the final
	// snapshot contains all pushed segments.
	const pushes = 12
	versions := make([]int64, pushes)
	errs := make([]error, pushes)
	var wg sync.WaitGroup
	for i := 0; i < pushes; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			engagementID := "eng-a"
			if idx%2 == 1 {
				engagementID = "eng-b"
			}
			segment := segmentPolicy(
				fmt.Sprintf("seg-conc-%02d", idx),
				fmt.Sprintf("rt-l3-conc-%02d", idx),
				fmt.Sprintf("10.30.%d.0/24", idx+1),
			)
			versions[idx], errs[idx] = client.PushSegmentPolicy(ctx, engagementID, segment)
		}(i)
	}
	wg.Wait()
	seenVersions := map[int64]bool{}
	for i := 0; i < pushes; i++ {
		require.NoError(t, errs[i])
		require.Greater(t, versions[i], int64(100))
		require.False(t, seenVersions[versions[i]], "duplicate version %d", versions[i])
		seenVersions[versions[i]] = true
	}
	sortedVersions := append([]int64(nil), versions...)
	sort.Slice(sortedVersions, func(i, j int) bool { return sortedVersions[i] < sortedVersions[j] })
	for i, version := range sortedVersions {
		require.Equal(t, int64(101+i), version)
	}
	final := getSnapshot()
	require.NoError(t, rtnet.ValidateSnapshot(final))
	require.Len(t, final.Engagements["eng-a"].Segments, 1+1+pushes/2)
	require.Len(t, final.Engagements["eng-b"].Segments, pushes/2)
	require.Equal(t, "seg-a", final.Engagements["eng-a"].SegmentID)
	require.Equal(t, "seg-b", final.Engagements["eng-b"].SegmentID)
	_, err = rtnet.GenerateNftables(final)
	require.NoError(t, err)
}

func TestSegmentSnapshotValidationAndDeterministicNftables(t *testing.T) {
	ctx := context.Background()
	_ = ctx
	snap := segmentSnapshot()
	second := segmentPolicy("seg-a2", "rt-l3-enga2", "10.11.0.0/24")
	a := snap.Engagements["eng-a"]
	a.Segments["seg-a2"] = second
	snap.Engagements["eng-a"] = a

	require.NoError(t, rtnet.ValidateSnapshot(snap))
	first, err := rtnet.GenerateNftables(snap)
	require.NoError(t, err)
	again, err := rtnet.GenerateNftables(snap)
	require.NoError(t, err)
	require.Equal(t, first, again)
	require.Contains(t, first, "ip saddr 10.10.0.0/24")
	require.Contains(t, first, "ip saddr 10.11.0.0/24")
	require.Contains(t, first, "ip saddr 10.20.0.0/24")
	require.NotContains(t, first, "iifname \"rt-l3-enga\"")
	catalog, err := rtnet.BuildCounterCatalog(snap)
	require.NoError(t, err)
	segments := map[string]bool{}
	for _, meta := range catalog {
		if meta.Segment != "" {
			segments[meta.Segment] = true
		}
	}
	require.True(t, segments["rt-l3-enga"])
	require.True(t, segments["rt-l3-enga2"])
	require.True(t, segments["rt-l3-engb"])

	// Cross-engagement overlap, duplicate names, map key mismatch, and
	// disallowed prefixes fail closed.
	overlap := segmentSnapshot()
	b := overlap.Engagements["eng-b"]
	b.Segments = map[string]rtnet.SegmentPolicy{"seg-x": segmentPolicy("seg-x", "rt-l3-x", "10.10.0.64/26")}
	overlap.Engagements["eng-b"] = b
	require.Error(t, rtnet.ValidateSnapshot(overlap))

	dupName := segmentSnapshot()
	b = dupName.Engagements["eng-b"]
	b.SegmentName = "rt-l3-enga"
	dupName.Engagements["eng-b"] = b
	require.Error(t, rtnet.ValidateSnapshot(dupName))

	dupNameSameEngagement := segmentSnapshot()
	a = dupNameSameEngagement.Engagements["eng-a"]
	a.Segments["seg-a2"] = segmentPolicy("seg-a2", "rt-l3-enga", "10.11.0.0/24")
	dupNameSameEngagement.Engagements["eng-a"] = a
	require.Error(t, rtnet.ValidateSnapshot(dupNameSameEngagement))

	mismatch := segmentSnapshot()
	a = mismatch.Engagements["eng-a"]
	a.Segments["wrong-key"] = segmentPolicy("seg-a2", "rt-l3-enga2", "10.11.0.0/24")
	mismatch.Engagements["eng-a"] = a
	require.Error(t, rtnet.ValidateSnapshot(mismatch))

	legacyMismatch := segmentSnapshot()
	a = legacyMismatch.Engagements["eng-a"]
	a.Segments["seg-a"] = segmentPolicy("seg-a", "rt-l3-enga", "10.99.0.0/24")
	legacyMismatch.Engagements["eng-a"] = a
	require.Error(t, rtnet.ValidateSnapshot(legacyMismatch))

	for _, cidr := range []string{"224.0.0.0/4", "127.0.0.0/8", "0.0.0.0/0"} {
		bad := segmentSnapshot()
		a = bad.Engagements["eng-a"]
		a.Segments["seg-a2"] = segmentPolicy("seg-a2", "rt-l3-enga2", cidr)
		bad.Engagements["eng-a"] = a
		require.Error(t, rtnet.ValidateSnapshot(bad), cidr)
	}

	// Segment-map-only engagements (no legacy mirror) are valid for additive
	// U2 snapshots.
	mapOnly := rtnet.PolicySnapshot{Version: 1, Engagements: map[string]rtnet.EngagementNetPolicy{
		"eng-map": {Segments: map[string]rtnet.SegmentPolicy{
			"seg-map": segmentPolicy("seg-map", "rt-l3-map", "10.60.0.0/24"),
		}},
	}}
	require.NoError(t, rtnet.ValidateSnapshot(mapOnly))
	mapNft, err := rtnet.GenerateNftables(mapOnly)
	require.NoError(t, err)
	require.Contains(t, mapNft, "ip saddr 10.60.0.0/24")

	// Legacy top-level "any" remains valid for M6 snapshots, while the strict
	// segment-push validator rejects it and accepts explicit ranges.
	legacyAny := segmentSnapshot()
	a = legacyAny.Engagements["eng-a"]
	a.Allow = []rtnet.AllowRule{{IP: "10.0.0.10", Port: "any", Protocol: "tcp"}}
	a.Segments = nil
	legacyAny.Engagements["eng-a"] = a
	require.NoError(t, rtnet.ValidateSnapshot(legacyAny))
	require.Error(t, rtnet.ValidateSegmentPolicy(rtnet.SegmentPolicy{
		SegmentID: "seg-a", SegmentName: "rt-l3-enga", SegmentCIDR: "10.10.0.0/24",
		Allow: []rtnet.AllowRule{{IP: "10.0.0.10", Port: "any", Protocol: "tcp"}},
		Rate:  segmentRate(),
	}))
	require.NoError(t, rtnet.ValidateSegmentPolicy(rtnet.SegmentPolicy{
		SegmentID: "seg-a", SegmentName: "rt-l3-enga", SegmentCIDR: "10.10.0.0/24",
		Allow: []rtnet.AllowRule{{IP: "10.0.0.10", Port: "8000-8100", Protocol: "tcp"}},
		Rate:  segmentRate(),
	}))
	require.Error(t, rtnet.ValidateSegmentPolicy(rtnet.SegmentPolicy{
		SegmentID: "seg-a", SegmentName: "rt-l3-enga", SegmentCIDR: "10.10.0.0/24",
		Allow: []rtnet.AllowRule{{IP: "10.0.0.10", Port: "80", Protocol: "icmp"}},
		Rate:  segmentRate(),
	}))
}

func TestAdminSegmentPolicyRouteAuthAndValidation(t *testing.T) {
	ctx := context.Background()
	const token = "route-token"
	current := segmentSnapshot()
	handler := rtnet.NewAdminHandler(token, func() rtnet.PolicySnapshot { return current }, func(next rtnet.PolicySnapshot) error {
		current = next
		return nil
	}, rtnet.AdminOptions{})
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	do := func(method, path, body, bearer string) *http.Response {
		req, err := http.NewRequestWithContext(ctx, method, server.URL+path, bytes.NewBufferString(body))
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		return resp
	}

	validBody := `{"engagement_id":"eng-a","segment":{"segment_id":"seg-route","segment_name":"rt-l3-route","segment_cidr":"10.70.0.0/24","allow":[{"ip":"10.20.30.40","port":"8080","protocol":"tcp"}],"rate":{"packets_per_second":100,"packet_burst":200,"connections_per_minute":60,"connection_burst":10,"max_concurrent":2}}}`
	cases := []struct {
		name   string
		method string
		path   string
		body   string
		bearer string
		status int
	}{
		{name: "segment missing auth", method: http.MethodPost, path: "/admin/policy/segment", body: validBody, status: http.StatusUnauthorized},
		{name: "segment wrong token", method: http.MethodPost, path: "/admin/policy/segment", body: validBody, bearer: "wrong", status: http.StatusUnauthorized},
		{name: "policy missing auth", method: http.MethodGet, path: "/admin/policy", status: http.StatusUnauthorized},
		{name: "policy wrong token", method: http.MethodGet, path: "/admin/policy", bearer: "wrong", status: http.StatusUnauthorized},
		{name: "segment malformed json", method: http.MethodPost, path: "/admin/policy/segment", body: `{"engagement_id":`, bearer: token, status: http.StatusBadRequest},
		{name: "segment unknown field", method: http.MethodPost, path: "/admin/policy/segment", body: `{"engagement_id":"eng-a","segment":{"segment_id":"seg-x","segment_name":"rt-l3-x","segment_cidr":"10.71.0.0/24","rate":{"packets_per_second":1,"packet_burst":1,"connections_per_minute":1,"connection_burst":1,"max_concurrent":1}},"extra":true}`, bearer: token, status: http.StatusBadRequest},
		{name: "segment get wrong method", method: http.MethodGet, path: "/admin/policy/segment", bearer: token, status: http.StatusMethodNotAllowed},
		{name: "policy put wrong method", method: http.MethodPut, path: "/admin/policy", bearer: token, status: http.StatusMethodNotAllowed},
		{name: "policy get", method: http.MethodGet, path: "/admin/policy", bearer: token, status: http.StatusOK},
		{name: "segment valid", method: http.MethodPost, path: "/admin/policy/segment", body: validBody, bearer: token, status: http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := do(tc.method, tc.path, tc.body, tc.bearer)
			defer resp.Body.Close()
			require.Equal(t, tc.status, resp.StatusCode)
			if tc.name == "policy get" {
				var snapshot rtnet.PolicySnapshot
				require.NoError(t, json.NewDecoder(resp.Body).Decode(&snapshot))
				require.Equal(t, int64(1), snapshot.Version)
			}
			if tc.name == "segment valid" {
				var out map[string]int64
				require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
				require.Equal(t, int64(2), out["version"])
			}
		})
	}
	require.NoError(t, rtnet.ValidateSnapshot(current))
	require.Contains(t, current.Engagements["eng-a"].Segments, "seg-route")
}
