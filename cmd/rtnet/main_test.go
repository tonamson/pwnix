package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/rtnet"
)

type runnerCall struct {
	name  string
	args  []string
	stdin []byte
}

type fakeRunner struct {
	mu    sync.Mutex
	calls []runnerCall
	run   func(ctx context.Context, name string, args []string, stdin []byte) ([]byte, []byte, error)
}

func (r *fakeRunner) Run(ctx context.Context, name string, args []string, stdin []byte) ([]byte, []byte, error) {
	r.mu.Lock()
	call := runnerCall{name: name, args: append([]string(nil), args...)}
	if stdin != nil {
		call.stdin = append([]byte(nil), stdin...)
	}
	r.calls = append(r.calls, call)
	fn := r.run
	r.mu.Unlock()
	if fn != nil {
		return fn(ctx, name, args, stdin)
	}
	return nil, nil, nil
}

func (r *fakeRunner) Calls() []runnerCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]runnerCall, len(r.calls))
	for i, call := range r.calls {
		out[i] = runnerCall{name: call.name, args: append([]string(nil), call.args...), stdin: append([]byte(nil), call.stdin...)}
	}
	return out
}

func silentLogger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(io.Discard, nil))
}

func TestLoadConfig(t *testing.T) {
	_, err := loadConfig(func(string) string { return "" })
	require.Error(t, err)

	cfg, err := loadConfig(func(key string) string {
		switch key {
		case envAdminToken:
			return "token-1"
		default:
			return ""
		}
	})
	require.NoError(t, err)
	require.Equal(t, "token-1", cfg.AdminToken)
	require.Equal(t, "0.0.0.0:18081", cfg.AdminAddr)
	require.Equal(t, 18081, cfg.AdminPort)
	require.Equal(t, "0.0.0.0:53", cfg.DNSAddr)
	require.Equal(t, "eth0", cfg.EgressIface)

	cfg, err = loadConfig(func(key string) string {
		switch key {
		case envAdminToken:
			return " token-2 "
		case envAdminAddr:
			return "127.0.0.1:28081"
		case envDNSAddr:
			return "127.0.0.1:5353"
		case envEgressIface:
			return "wg0"
		default:
			return ""
		}
	})
	require.NoError(t, err)
	require.Equal(t, "token-2", cfg.AdminToken)
	require.Equal(t, "127.0.0.1:28081", cfg.AdminAddr)
	require.Equal(t, 28081, cfg.AdminPort)
	require.Equal(t, "127.0.0.1:5353", cfg.DNSAddr)
	require.Equal(t, "wg0", cfg.EgressIface)

	_, err = loadConfig(func(key string) string {
		if key == envAdminToken {
			return "token"
		}
		return "eth0; flush ruleset"
	})
	require.Error(t, err)

	_, err = loadConfig(func(key string) string {
		switch key {
		case envAdminToken:
			return "token"
		case envAdminAddr:
			return "127.0.0.1:notaport"
		default:
			return ""
		}
	})
	require.Error(t, err)
}

func TestNftApplierCommandsUseStdinOnly(t *testing.T) {
	runner := &fakeRunner{}
	applier := newNftApplier(runner)
	script := "table inet rtnet {\n}\n"
	require.NoError(t, applier.Apply(context.Background(), script))

	calls := runner.Calls()
	require.Len(t, calls, 2)
	require.Equal(t, "nft", calls[0].name)
	require.Equal(t, []string{"delete", "table", "inet", "rtnet"}, calls[0].args)
	require.Empty(t, calls[0].stdin)
	require.Equal(t, "nft", calls[1].name)
	require.Equal(t, []string{"-f", "-"}, calls[1].args)
	require.Equal(t, []byte(script), calls[1].stdin)
	for _, call := range calls {
		for _, arg := range call.args {
			require.NotContains(t, arg, "flush ruleset")
			require.NotEqual(t, "sh", arg)
		}
	}

	require.Error(t, applier.Apply(context.Background(), "   \n"))
}

func TestNftApplierDeleteNotFoundIgnoredAndApplyErrors(t *testing.T) {
	runner := &fakeRunner{}
	runner.run = func(_ context.Context, _ string, args []string, _ []byte) ([]byte, []byte, error) {
		if len(args) > 0 && args[0] == "delete" {
			return nil, []byte("Error: Could not process rule: No such file or directory"), errors.New("exit status 1")
		}
		return nil, []byte("Error: syntax error"), errors.New("exit status 1")
	}
	applier := newNftApplier(runner)
	err := applier.Apply(context.Background(), "table inet rtnet {}")
	require.Error(t, err)
	require.Contains(t, err.Error(), "apply nftables")

	runner2 := &fakeRunner{}
	runner2.run = func(_ context.Context, _ string, args []string, _ []byte) ([]byte, []byte, error) {
		if len(args) > 0 && args[0] == "delete" {
			return nil, []byte("No such file or directory"), errors.New("exit status 1")
		}
		return nil, nil, nil
	}
	require.NoError(t, newNftApplier(runner2).Apply(context.Background(), "table inet rtnet {}"))
}

func TestNftApplierFailClosedRecovery(t *testing.T) {
	t.Run("restores base drop table when no last-good exists", func(t *testing.T) {
		runner := &fakeRunner{}
		badScript := "table inet rtnet {\n    # new policy\n}\n"
		runner.run = func(_ context.Context, _ string, args []string, stdin []byte) ([]byte, []byte, error) {
			if len(args) > 0 && args[0] == "-f" && string(stdin) == badScript {
				return nil, []byte("syntax error"), errors.New("exit status 1")
			}
			return nil, nil, nil
		}
		applier := newNftApplierWithOptions(runner, "eth0", 18081)
		err := applier.Apply(context.Background(), badScript)
		require.Error(t, err)
		require.Contains(t, err.Error(), "apply nftables")
		calls := runner.Calls()
		require.Len(t, calls, 4)
		require.Equal(t, []string{"delete", "table", "inet", "rtnet"}, calls[2].args)
		require.Equal(t, []string{"-f", "-"}, calls[3].args)
		recovery := string(calls[3].stdin)
		require.Contains(t, recovery, "policy drop")
		require.Contains(t, recovery, "rt_default_drop")
		require.NotContains(t, recovery, "rt_a_")
		require.NotContains(t, recovery, "# new policy")
	})

	t.Run("restores last-good policy after a good apply", func(t *testing.T) {
		runner := &fakeRunner{}
		goodScript := "table inet rtnet {\n    # good policy\n}\n"
		badScript := "table inet rtnet {\n    # bad policy\n}\n"
		runner.run = func(_ context.Context, _ string, args []string, stdin []byte) ([]byte, []byte, error) {
			if len(args) > 0 && args[0] == "-f" && string(stdin) == badScript {
				return nil, []byte("syntax error"), errors.New("exit status 1")
			}
			return nil, nil, nil
		}
		applier := newNftApplier(runner)
		require.NoError(t, applier.Apply(context.Background(), goodScript))
		err := applier.Apply(context.Background(), badScript)
		require.Error(t, err)
		calls := runner.Calls()
		// good apply: delete+apply; bad apply: delete+apply(fail); recovery: delete+apply(good)
		require.Len(t, calls, 6)
		require.Equal(t, []byte(badScript), calls[3].stdin)
		require.Equal(t, []byte(goodScript), calls[5].stdin)
	})
}

func TestNftApplierReadCountersTimeout(t *testing.T) {
	runner := &fakeRunner{}
	runner.run = func(ctx context.Context, _ string, _ []string, _ []byte) ([]byte, []byte, error) {
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}
	applier := newNftApplier(runner)
	applier.timeout = 25 * time.Millisecond
	start := time.Now()
	_, err := applier.ReadCounters(context.Background())
	require.Error(t, err)
	require.Contains(t, err.Error(), "read nft counters")
	require.Less(t, time.Since(start), 2*time.Second)
}

func TestNftApplierCommandTimeout(t *testing.T) {
	runner := &fakeRunner{}
	runner.run = func(ctx context.Context, _ string, _ []string, _ []byte) ([]byte, []byte, error) {
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}
	applier := newNftApplier(runner)
	applier.timeout = 25 * time.Millisecond
	start := time.Now()
	err := applier.Apply(context.Background(), "table inet rtnet {}")
	require.Error(t, err)
	require.Less(t, time.Since(start), 2*time.Second)
}

const nftFixtureJSON = `{
  "nftables": [
    {"metainfo": {"version": "1.0.9"}},
    {"counter": {"family": "inet", "table": "rtnet", "name": "rt_a_11112222", "handle": 3, "packets": 12, "bytes": 480}},
    {"rule": {"family": "inet", "table": "rtnet", "chain": "forward", "handle": 9, "expr": [
      {"counter": {"name": "rt_r_33334444", "packets": 4, "bytes": 240}},
      {"drop": null}
    ]}}
  ]
}`

func TestNftApplierReadCounters(t *testing.T) {
	runner := &fakeRunner{}
	runner.run = func(_ context.Context, name string, args []string, stdin []byte) ([]byte, []byte, error) {
		require.Equal(t, "nft", name)
		require.Equal(t, []string{"-j", "list", "table", "inet", "rtnet"}, args)
		require.Nil(t, stdin)
		return []byte(nftFixtureJSON), nil, nil
	}
	applier := newNftApplier(runner)
	stats, err := applier.ReadCounters(context.Background())
	require.NoError(t, err)
	require.Equal(t, []rtnet.CounterStat{
		{Name: "rt_a_11112222", Packets: 12, Bytes: 480},
		{Name: "rt_r_33334444", Packets: 4, Bytes: 240},
	}, stats)

	runner.run = func(_ context.Context, _ string, _ []string, _ []byte) ([]byte, []byte, error) {
		return nil, []byte("Error: No such file or directory"), errors.New("exit status 1")
	}
	_, err = applier.ReadCounters(context.Background())
	require.Error(t, err)
	require.Contains(t, err.Error(), "read nft counters")
}

func TestRunRequiresTokenAndInstallsBaseBeforeServing(t *testing.T) {
	runner := &fakeRunner{}
	readyCalled := false
	getenv := func(key string) string {
		switch key {
		case envAdminToken:
			return "token-1"
		case envAdminAddr:
			return "127.0.0.1:0"
		case envDNSAddr:
			return "127.0.0.1:0"
		default:
			return ""
		}
	}

	err := run(context.Background(), silentLogger(), func(string) string { return "" }, runtimeDeps{runner: runner})
	require.Error(t, err)
	require.Empty(t, runner.Calls())

	// Base table apply failure stops startup before any server starts.
	runner.run = func(_ context.Context, _ string, args []string, _ []byte) ([]byte, []byte, error) {
		if len(args) > 0 && args[0] == "-f" {
			return nil, []byte("permission denied"), errors.New("exit status 1")
		}
		return nil, nil, nil
	}
	err = run(context.Background(), silentLogger(), getenv, runtimeDeps{
		runner: runner,
		ready:  func(string, string) { readyCalled = true },
	})
	require.Error(t, err)
	require.False(t, readyCalled)
	calls := runner.Calls()
	require.Len(t, calls, 4)
	require.Equal(t, []string{"delete", "table", "inet", "rtnet"}, calls[0].args)
	require.Equal(t, []string{"-f", "-"}, calls[1].args)
	baseScript := string(calls[1].stdin)
	require.Contains(t, baseScript, "table inet rtnet")
	require.Contains(t, baseScript, "policy drop")
	require.Contains(t, baseScript, "rt_default_drop")
	require.NotContains(t, baseScript, "rt_a_")
	require.NotContains(t, baseScript, "ip saddr")
	require.Contains(t, baseScript, `oifname "eth0" masquerade`)
	// Failed base apply also attempts fail-closed recovery.
	require.Equal(t, []string{"delete", "table", "inet", "rtnet"}, calls[2].args)
	require.Equal(t, []string{"-f", "-"}, calls[3].args)
	require.Equal(t, baseScript, string(calls[3].stdin))
}

func TestRunWiresAdminPolicyAndShutdown(t *testing.T) {
	runner := &fakeRunner{}
	runner.run = func(_ context.Context, _ string, args []string, _ []byte) ([]byte, []byte, error) {
		if len(args) > 0 && args[0] == "-j" {
			return []byte(`{"nftables":[]}`), nil, nil
		}
		return nil, nil, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	readyCh := make(chan string, 1)
	var adminURL string

	getenv := func(key string) string {
		switch key {
		case envAdminToken:
			return "token-1"
		case envAdminAddr:
			return "127.0.0.1:0"
		case envDNSAddr:
			return "127.0.0.1:0"
		default:
			return ""
		}
	}
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, silentLogger(), getenv, runtimeDeps{
			runner:   runner,
			now:      func() time.Time { return time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC) },
			resolver: &cmdFakeResolver{ip: "198.51.100.10"},
			ready: func(url, dnsAddr string) {
				adminURL = url
				readyCh <- url
			},
		})
	}()
	select {
	case <-readyCh:
	case <-time.After(5 * time.Second):
		t.Fatal("rtnet admin server did not become ready")
	}

	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}
	do := func(method, path, token string, body []byte) (int, []byte) {
		var reader io.Reader
		if body != nil {
			reader = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, adminURL+path, reader)
		require.NoError(t, err)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, data
	}

	status, body := do(http.MethodGet, "/admin/health", "token-1", nil)
	require.Equal(t, http.StatusOK, status, string(body))
	require.Contains(t, string(body), `"version":0`)
	status, _ = do(http.MethodGet, "/admin/health", "wrong", nil)
	require.Equal(t, http.StatusUnauthorized, status)
	status, _ = do(http.MethodGet, "/health", "", nil)
	require.Equal(t, http.StatusUnauthorized, status)
	status, body = do(http.MethodGet, "/health", "token-1", nil)
	require.Equal(t, http.StatusOK, status, string(body))

	// Verify the startup base table was installed before serving.
	startupCalls := runner.Calls()
	require.GreaterOrEqual(t, len(startupCalls), 2)
	require.Equal(t, []string{"delete", "table", "inet", "rtnet"}, startupCalls[0].args)
	require.Equal(t, []string{"-f", "-"}, startupCalls[1].args)
	require.Contains(t, string(startupCalls[1].stdin), "policy drop")

	snapshot := rtnet.PolicySnapshot{
		Version: 1,
		Engagements: map[string]rtnet.EngagementNetPolicy{
			"eng-1": {
				SegmentName: "rt-l3-eng1",
				SegmentID:   "seg-1",
				SegmentCIDR: "172.31.240.0/24",
				Allow:       []rtnet.AllowRule{{IP: "172.31.240.10", Port: "3000", Protocol: "tcp"}},
				Exclude:     []string{"172.31.240.5"},
				DNSAllow:    []string{"example.com"},
				Rate: rtnet.RatePolicy{
					PacketsPerSecond: 100, PacketBurst: 200,
					ConnectionsPerMinute: 60, ConnectionBurst: 10, MaxConcurrent: 2,
				},
			},
		},
	}
	payload, err := json.Marshal(snapshot)
	require.NoError(t, err)
	status, body = do(http.MethodPost, "/admin/policy", "token-1", payload)
	require.Equal(t, http.StatusOK, status, string(body))
	require.Contains(t, string(body), `"version":1`)

	status, body = do(http.MethodGet, "/admin/health", "token-1", nil)
	require.Equal(t, http.StatusOK, status)
	require.Contains(t, string(body), `"version":1`)

	// Audit endpoint executes the counter reader through the injectable runner.
	status, body = do(http.MethodGet, "/admin/audit?since=0", "token-1", nil)
	require.Equal(t, http.StatusOK, status, string(body))
	require.Contains(t, string(body), `"entries":[]`)

	policyCalls := runner.Calls()
	require.GreaterOrEqual(t, len(policyCalls), 4)
	require.Equal(t, []string{"-f", "-"}, policyCalls[3].args)
	policyScript := string(policyCalls[3].stdin)
	require.Contains(t, policyScript, "ip saddr 172.31.240.0/24")
	require.NotContains(t, policyScript, `iifname "rt-l3-eng1"`)
	require.Contains(t, policyScript, "limit rate over 100/second")
	require.Contains(t, policyScript, "ct count over 2")
	require.True(t, strings.Contains(string(policyCalls[4].args[0]), "-j"))

	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("rtnet did not shut down")
	}
}

func TestRunFailedPolicyApplyRestoresKernelAndPreservesSnapshot(t *testing.T) {
	runner := &fakeRunner{}
	runner.run = func(_ context.Context, _ string, args []string, stdin []byte) ([]byte, []byte, error) {
		if len(args) > 0 && args[0] == "-j" {
			return []byte(`{"nftables":[]}`), nil, nil
		}
		if len(args) > 0 && args[0] == "-f" && strings.Contains(string(stdin), "dport 4000") {
			return nil, []byte("nft rejected script"), errors.New("exit status 1")
		}
		return nil, nil, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	readyCh := make(chan string, 1)
	var adminURL string
	getenv := func(key string) string {
		switch key {
		case envAdminToken:
			return "token-1"
		case envAdminAddr:
			return "127.0.0.1:0"
		case envDNSAddr:
			return "127.0.0.1:0"
		default:
			return ""
		}
	}
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, silentLogger(), getenv, runtimeDeps{
			runner:   runner,
			now:      func() time.Time { return time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC) },
			resolver: &cmdFakeResolver{ip: "198.51.100.10"},
			ready: func(url, _ string) {
				adminURL = url
				readyCh <- url
			},
		})
	}()
	select {
	case <-readyCh:
	case <-time.After(5 * time.Second):
		t.Fatal("rtnet admin server did not become ready")
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}
	do := func(method, path string, body []byte) (int, []byte) {
		var reader io.Reader
		if body != nil {
			reader = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, adminURL+path, reader)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer token-1")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, data
	}
	lastApplyScript := func() string {
		calls := runner.Calls()
		for i := len(calls) - 1; i >= 0; i-- {
			if len(calls[i].args) > 0 && calls[i].args[0] == "-f" {
				return string(calls[i].stdin)
			}
		}
		return ""
	}
	makeSnapshot := func(version int64, port string) rtnet.PolicySnapshot {
		return rtnet.PolicySnapshot{
			Version: version,
			Engagements: map[string]rtnet.EngagementNetPolicy{
				"eng-1": {
					SegmentName: "rt-l3-eng1", SegmentID: "seg-1", SegmentCIDR: "172.31.240.0/24",
					Allow:    []rtnet.AllowRule{{IP: "172.31.240.10", Port: port, Protocol: "tcp"}},
					Exclude:  []string{"172.31.240.5"},
					DNSAllow: []string{"example.com"},
					Rate: rtnet.RatePolicy{
						PacketsPerSecond: 100, PacketBurst: 200,
						ConnectionsPerMinute: 60, ConnectionBurst: 10, MaxConcurrent: 2,
					},
				},
			},
		}
	}

	// First policy apply fails: recovery must restore the base drop table.
	badPayload, err := json.Marshal(makeSnapshot(2, "4000"))
	require.NoError(t, err)
	status, body := do(http.MethodPost, "/admin/policy", badPayload)
	require.Equal(t, http.StatusInternalServerError, status, string(body))
	require.Contains(t, string(body), "policy apply failed")
	recovered := lastApplyScript()
	require.Contains(t, recovered, "policy drop")
	require.Contains(t, recovered, "rt_default_drop")
	require.NotContains(t, recovered, "dport 4000")
	require.NotContains(t, recovered, "rt_a_")
	status, body = do(http.MethodGet, "/admin/health", nil)
	require.Equal(t, http.StatusOK, status)
	require.Contains(t, string(body), `"version":0`)

	// Successful v1 policy becomes the new last-good kernel script.
	goodPayload, err := json.Marshal(makeSnapshot(1, "3000"))
	require.NoError(t, err)
	status, body = do(http.MethodPost, "/admin/policy", goodPayload)
	require.Equal(t, http.StatusOK, status, string(body))
	status, body = do(http.MethodGet, "/admin/health", nil)
	require.Equal(t, http.StatusOK, status)
	require.Contains(t, string(body), `"version":1`)

	// v3 fails: recovery restores v1 policy script and snapshot stays at v1.
	bad2Payload, err := json.Marshal(makeSnapshot(3, "4000"))
	require.NoError(t, err)
	status, body = do(http.MethodPost, "/admin/policy", bad2Payload)
	require.Equal(t, http.StatusInternalServerError, status, string(body))
	recovered = lastApplyScript()
	require.Contains(t, recovered, "dport 3000")
	require.Contains(t, recovered, "ip saddr 172.31.240.0/24")
	require.Contains(t, recovered, `counter name "rt_a_`)
	require.NotContains(t, recovered, "dport 4000")
	status, body = do(http.MethodGet, "/admin/health", nil)
	require.Equal(t, http.StatusOK, status)
	require.Contains(t, string(body), `"version":1`)

	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("rtnet did not shut down")
	}
}

type cmdFakeResolver struct {
	ip string
}

func (r *cmdFakeResolver) LookupIPAddr(_ context.Context, _ string) ([]net.IPAddr, error) {
	if r.ip == "" {
		return nil, errors.New("no test IP configured")
	}
	return []net.IPAddr{{IP: net.ParseIP(r.ip)}}, nil
}
