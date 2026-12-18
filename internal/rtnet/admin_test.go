package rtnet_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/rtnet"
)

const testAdminToken = "rtnet-admin-secret"

type fakeStats struct {
	mu      sync.Mutex
	stats   []rtnet.CounterStat
	err     error
	callCnt int
}

func (f *fakeStats) ReadCounters(context.Context) ([]rtnet.CounterStat, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.callCnt++
	if f.err != nil {
		return nil, f.err
	}
	out := make([]rtnet.CounterStat, len(f.stats))
	copy(out, f.stats)
	return out, nil
}

func (f *fakeStats) set(stats ...rtnet.CounterStat) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stats = append([]rtnet.CounterStat(nil), stats...)
}

func adminRequest(t *testing.T, method, url, token string, body []byte) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, url, reader)
	require.NoError(t, err)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, data
}

func pushSnapshotBody(t *testing.T, snapshot rtnet.PolicySnapshot) []byte {
	t.Helper()
	data, err := json.Marshal(snapshot)
	require.NoError(t, err)
	return data
}

func TestAdminPolicyAuthValidationAndAudit(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	snap := baseSnapshot()

	var mu sync.Mutex
	current := rtnet.PolicySnapshot{}
	applied := 0
	applyErr := error(nil)
	apply := func(next rtnet.PolicySnapshot) error {
		mu.Lock()
		defer mu.Unlock()
		if applyErr != nil {
			return applyErr
		}
		applied++
		current = next
		return nil
	}
	currentFn := func() rtnet.PolicySnapshot {
		mu.Lock()
		defer mu.Unlock()
		return current
	}
	stats := &fakeStats{}
	handler := rtnet.NewAdminHandler(testAdminToken, currentFn, apply, rtnet.AdminOptions{
		Stats:      stats,
		Now:        func() time.Time { return now },
		AuditLimit: 100,
	})
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	// Auth failures on every admin route including the /health alias.
	for _, token := range []string{"", "wrong-token"} {
		status, _ := adminRequest(t, http.MethodGet, server.URL+"/admin/health", token, nil)
		require.Equal(t, http.StatusUnauthorized, status)
		status, _ = adminRequest(t, http.MethodGet, server.URL+"/health", token, nil)
		require.Equal(t, http.StatusUnauthorized, status)
		status, _ = adminRequest(t, http.MethodPost, server.URL+"/admin/policy", token, pushSnapshotBody(t, snap))
		require.Equal(t, http.StatusUnauthorized, status)
		status, _ = adminRequest(t, http.MethodGet, server.URL+"/admin/audit", token, nil)
		require.Equal(t, http.StatusUnauthorized, status)
	}
	// /health alias requires bearer auth.
	status, body := adminRequest(t, http.MethodGet, server.URL+"/health", "", nil)
	require.Equal(t, http.StatusUnauthorized, status)
	status, body = adminRequest(t, http.MethodGet, server.URL+"/health", testAdminToken, nil)
	require.Equal(t, http.StatusOK, status)
	require.Contains(t, string(body), `"ok"`)

	// Strict JSON validation.
	badBodies := [][]byte{
		[]byte(`{not json`),
		[]byte(`{"version":1,"engagements":{},"extra_field":true}`),
		append(pushSnapshotBody(t, snap), []byte(`{"version":2}`)...),
		bytes.Repeat([]byte(" "), (1<<20)+1),
		[]byte(`{"version":0,"engagements":{}}`),
	}
	for _, bad := range badBodies {
		status, _ := adminRequest(t, http.MethodPost, server.URL+"/admin/policy", testAdminToken, bad)
		require.Equal(t, http.StatusBadRequest, status)
	}

	// Valid push (version 1).
	status, body = adminRequest(t, http.MethodPost, server.URL+"/admin/policy", testAdminToken, pushSnapshotBody(t, snap))
	require.Equal(t, http.StatusOK, status, string(body))
	var pushResp struct {
		Version int64 `json:"version"`
	}
	require.NoError(t, json.Unmarshal(body, &pushResp))
	require.Equal(t, int64(1), pushResp.Version)
	require.Equal(t, 1, applied)

	status, body = adminRequest(t, http.MethodGet, server.URL+"/admin/health", testAdminToken, nil)
	require.Equal(t, http.StatusOK, status)
	require.Contains(t, string(body), `"status":"ok"`)
	require.Contains(t, string(body), `"version":1`)

	// Stale/duplicate versions conflict.
	status, _ = adminRequest(t, http.MethodPost, server.URL+"/admin/policy", testAdminToken, pushSnapshotBody(t, snap))
	require.Equal(t, http.StatusConflict, status)

	// Apply failure returns 500 and preserves the last good snapshot.
	snap2 := baseSnapshot()
	snap2.Version = 2
	snap2.Engagements["eng-1"] = rtnet.EngagementNetPolicy{
		SegmentName: "rt-l3-eng1", SegmentID: "seg-1", SegmentCIDR: "172.31.240.0/24",
		Allow:   []rtnet.AllowRule{{IP: "172.31.240.10", Port: "3000", Protocol: "tcp"}},
		Exclude: []string{"172.31.240.5"}, DNSAllow: []string{"example.com"},
		Rate: snap.Engagements["eng-1"].Rate,
	}
	mu.Lock()
	applyErr = errors.New("nft rejected script")
	mu.Unlock()
	status, _ = adminRequest(t, http.MethodPost, server.URL+"/admin/policy", testAdminToken, pushSnapshotBody(t, snap2))
	require.Equal(t, http.StatusInternalServerError, status)
	mu.Lock()
	require.Equal(t, snap.Version, current.Version)
	require.Equal(t, 1, applied)
	applyErr = nil
	mu.Unlock()

	// Retry version 2 succeeds after failure.
	status, body = adminRequest(t, http.MethodPost, server.URL+"/admin/policy", testAdminToken, pushSnapshotBody(t, snap2))
	require.Equal(t, http.StatusOK, status, string(body))
	mu.Lock()
	require.Equal(t, int64(2), current.Version)
	mu.Unlock()

	// Lower version conflict.
	snap1 := baseSnapshot()
	status, _ = adminRequest(t, http.MethodPost, server.URL+"/admin/policy", testAdminToken, pushSnapshotBody(t, snap1))
	require.Equal(t, http.StatusConflict, status)

	// Audit query validation and stats failure.
	status, _ = adminRequest(t, http.MethodGet, server.URL+"/admin/audit?since=abc", testAdminToken, nil)
	require.Equal(t, http.StatusBadRequest, status)
	status, _ = adminRequest(t, http.MethodGet, server.URL+"/admin/audit?since=-1", testAdminToken, nil)
	require.Equal(t, http.StatusBadRequest, status)
	stats.mu.Lock()
	stats.err = errors.New("nft failed")
	stats.mu.Unlock()
	status, _ = adminRequest(t, http.MethodGet, server.URL+"/admin/audit?since=0", testAdminToken, nil)
	require.Equal(t, http.StatusInternalServerError, status)
	stats.mu.Lock()
	stats.err = nil
	stats.mu.Unlock()

	// Counter deltas map to rule-level entries with deterministic sequence.
	catalog, err := rtnet.BuildCounterCatalog(snap2)
	require.NoError(t, err)
	var allowCounter, denyCounter, rateCounter string
	for name, meta := range catalog {
		switch {
		case meta.Action == "allow" && allowCounter == "":
			allowCounter = name
		case meta.Action == "deny" && meta.Reason == "excluded" && denyCounter == "":
			denyCounter = name
		case meta.Action == "rate_limited" && rateCounter == "":
			rateCounter = name
		}
	}
	require.NotEmpty(t, allowCounter)
	require.NotEmpty(t, denyCounter)
	require.NotEmpty(t, rateCounter)
	// Deliberately unsorted input to verify deterministic sorting.
	stats.set(
		rtnet.CounterStat{Name: rateCounter, Packets: 3, Bytes: 300},
		rtnet.CounterStat{Name: "rt_default_drop", Packets: 1, Bytes: 60},
		rtnet.CounterStat{Name: denyCounter, Packets: 2, Bytes: 200},
		rtnet.CounterStat{Name: allowCounter, Packets: 5, Bytes: 500},
	)
	status, body = adminRequest(t, http.MethodGet, server.URL+"/admin/audit?since=0", testAdminToken, nil)
	require.Equal(t, http.StatusOK, status, string(body))
	var auditResp struct {
		Entries []rtnet.AuditEntry `json:"entries"`
		NextSeq int64              `json:"next_seq"`
	}
	require.NoError(t, json.Unmarshal(body, &auditResp))
	require.Len(t, auditResp.Entries, 4)
	require.Equal(t, int64(4), auditResp.NextSeq)
	for i, entry := range auditResp.Entries {
		require.Equal(t, int64(i+1), entry.Seq)
		require.Equal(t, "2026-12-17T12:00:00.000000000Z", entry.TsUTC)
		if entry.Rule == "default_drop" {
			require.Empty(t, entry.EngagementID)
			require.Empty(t, entry.Segment)
		} else {
			require.Equal(t, "eng-1", entry.EngagementID)
			require.Equal(t, "rt-l3-eng1", entry.Segment)
		}
	}
	byAction := map[string]rtnet.AuditEntry{}
	for _, entry := range auditResp.Entries {
		byAction[entry.Action+":"+entry.Reason] = entry
	}
	allow := byAction["allow:allow_rule"]
	require.Equal(t, int64(5), allow.Packets)
	require.Equal(t, int64(500), allow.Bytes)
	require.Equal(t, "172.31.240.10", allow.DstIP)
	require.Equal(t, "3000", allow.DstPort)
	require.Equal(t, "tcp", allow.Protocol)
	exclude := byAction["deny:excluded"]
	require.Equal(t, int64(2), exclude.Packets)
	require.Equal(t, "172.31.240.5", exclude.DstIP)
	drop := byAction["deny:default_drop"]
	require.Equal(t, int64(1), drop.Packets)
	rate := byAction["rate_limited:rate_limit"]
	require.Equal(t, int64(3), rate.Packets)
	// No raw user strings in audit entries.
	for _, entry := range auditResp.Entries {
		require.NotContains(t, entry.Rule, "EVIL")
		require.NotContains(t, entry.Reason, "example")
	}

	// Zero delta emits no additional entries.
	status, body = adminRequest(t, http.MethodGet, server.URL+"/admin/audit?since=4", testAdminToken, nil)
	require.Equal(t, http.StatusOK, status)
	require.NoError(t, json.Unmarshal(body, &auditResp))
	require.Empty(t, auditResp.Entries)
	require.Equal(t, int64(4), auditResp.NextSeq)

	// Re-reading since 0 does not duplicate entries.
	status, body = adminRequest(t, http.MethodGet, server.URL+"/admin/audit?since=0", testAdminToken, nil)
	require.Equal(t, http.StatusOK, status)
	require.NoError(t, json.Unmarshal(body, &auditResp))
	require.Len(t, auditResp.Entries, 4)

	// Incremental delta only.
	stats.set(
		rtnet.CounterStat{Name: rateCounter, Packets: 3, Bytes: 300},
		rtnet.CounterStat{Name: "rt_default_drop", Packets: 1, Bytes: 60},
		rtnet.CounterStat{Name: denyCounter, Packets: 2, Bytes: 200},
		rtnet.CounterStat{Name: allowCounter, Packets: 8, Bytes: 800},
	)
	status, body = adminRequest(t, http.MethodGet, server.URL+"/admin/audit?since=4", testAdminToken, nil)
	require.Equal(t, http.StatusOK, status)
	require.NoError(t, json.Unmarshal(body, &auditResp))
	require.Len(t, auditResp.Entries, 1)
	require.Equal(t, int64(5), auditResp.Entries[0].Seq)
	require.Equal(t, int64(3), auditResp.Entries[0].Packets)
	require.Equal(t, int64(300), auditResp.Entries[0].Bytes)
	require.Equal(t, "allow", auditResp.Entries[0].Action)
	require.Equal(t, int64(5), auditResp.NextSeq)

	// Deterministic ordering of names.
	var names []string
	for name := range catalog {
		names = append(names, name)
	}
	sort.Strings(names)
	require.NotEmpty(t, names)
	require.True(t, strings.HasPrefix(allowCounter, "rt_a_"))
}
