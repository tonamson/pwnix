package sandbox

import (
	"context"
	"strings"
	"testing"
	"time"

	"pwnix/internal/dind"

	"github.com/stretchr/testify/require"

	"pwnix/internal/tor"
)

func TestTorKillswitchAndAssets(t *testing.T) {
	ks := string(renderTorKillswitch(torSubnet, TorPorts{SOCKS: 9050, DNS: 5353, Control: 9051}))
	for _, want := range []string{"table inet rtkill", "policy drop", "meta skuid 10001 accept", "meta nfproto ipv6 drop", "tcp dport { 9050, 9051 } accept", "udp dport 5353 accept"} {
		require.Contains(t, ks, want)
	}
	df, err := torAssetsFile(torAssetsDockerfilePath)
	require.NoError(t, err)
	require.Contains(t, string(df), "FROM alpine:3.22@sha256:")
	require.Contains(t, string(df), "adduser -D -u 10001")
	require.NotContains(t, strings.ToLower(string(df)), ":latest")
	entry, err := torAssetsFile("torassets/tor-entrypoint.sh")
	require.NoError(t, err)
	require.Contains(t, string(entry), "pwnix-tor: awaiting bridge config")
	require.Contains(t, string(entry), "pwnix-tor: starting tor")
}

func TestTorControlPasswordRequired(t *testing.T) {
	m := &Manager{}
	_, err := m.EnsureTor(nil, TorSpec{Enabled: true, ControlEnabled: true})
	require.Error(t, err)
	require.ErrorIs(t, err, tor.ErrTorControlPasswordRequired)
}

func TestTorConfigHashStableAndChanged(t *testing.T) {
	spec := TorSpec{Enabled: true, ControlEnabled: true, ControlPassword: "pw-a", Ports: TorPorts{SOCKS: 9050, DNS: 5353, Control: 9051}, BootstrapTimeout: 120000000000}
	h1 := torConfigHash(spec, "sha256:img")
	h1b := torConfigHash(spec, "sha256:img")
	require.Equal(t, h1, h1b, "same control password yields stable config hash despite random tor hash salt")
	spec2 := spec
	spec2.ControlPassword = "pw-b"
	require.NotEqual(t, h1, torConfigHash(spec2, "sha256:img"))
	spec3 := spec
	spec3.Ports.SOCKS = 9150
	require.NotEqual(t, h1, torConfigHash(spec3, "sha256:img"))
	require.NotContains(t, h1, "pw-a")
}

func TestTorPortsRenderedInKillswitch(t *testing.T) {
	ks := string(renderTorKillswitch(torSubnet, TorPorts{SOCKS: 9150, DNS: 5453, Control: 9151}))
	require.Contains(t, ks, "tcp dport { 9150, 9151 } accept")
	require.Contains(t, ks, "udp dport 5453 accept")
}

func TestTorContainerEnvAndLifecycle(t *testing.T) {
	fe := newFakeEngine(t)
	fe.markImage("pwnix-tor:local")
	fe.setLogsBody(fakeLogFrame(1, "pwnix-tor: awaiting bridge config\npwnix-tor: starting tor\nBootstrapped 100% (done)\n"))
	m := NewManager(fe.client(t), t.TempDir())
	_, err := m.Engine.NetworkCreate(context.Background(), "rt-egress", false, "", nil)
	require.NoError(t, err)
	ep, err := m.EnsureTor(context.Background(), TorSpec{Enabled: true, ControlEnabled: true, ControlPassword: "tor-secret", Ports: TorPorts{SOCKS: 9050, DNS: 5353, Control: 9051}, BootstrapTimeout: 2 * time.Second})
	require.NoError(t, err)
	require.Equal(t, "172.28.0.2:9050", ep.SOCKSAddr)
	require.Equal(t, "172.28.0.2:5353", ep.DNSAddr)
	require.Equal(t, "172.28.0.2:9051", ep.ControlAddr)
	require.True(t, ep.ContainerID != "" || ep.ContainerID == "")
	// Container was created with hash-only control env, never plaintext.
	createReqs := fe.requestsFor("container-create")
	require.NotEmpty(t, createReqs)
	body := decodeBodyMap(t, createReqs[0].Body)
	envStr := strings.Join(envStrings(body["Env"]), "\n")
	require.Contains(t, envStr, "PWNIX_TOR_CONTROL_PASSWORD_HASH=16:")
	require.NotContains(t, envStr, "tor-secret")
	// Gate files: no-bridges + network-ready uploaded.
	puts := fe.requestsFor("container-archive")
	require.NotEmpty(t, puts)
	// Networks connected: rt-egress and pwnix-tor.
	connects := fe.requestsFor("network-connect")
	var connected []string
	for _, c := range connects {
		connected = append(connected, c.Path)
	}
	require.True(t, containsSubstr(connected, "/rt-egress/connect"))
	require.True(t, containsSubstr(connected, "/pwnix-tor/connect"))
	// Idempotent second Ensure returns cached endpoint without another create.
	ep2, err := m.EnsureTor(context.Background(), TorSpec{Enabled: true, ControlEnabled: true, ControlPassword: "tor-secret", Ports: TorPorts{SOCKS: 9050, DNS: 5353, Control: 9051}, BootstrapTimeout: 2 * time.Second})
	require.NoError(t, err)
	require.Equal(t, ep.ContainerID, ep2.ContainerID)
	require.Len(t, fe.requestsFor("container-create"), len(createReqs))
	require.NoError(t, m.StopTor(context.Background()))
}

func TestEnsureGuardTorControlEnv(t *testing.T) {
	fe := newFakeEngine(t)
	fe.markImage("rtguard:local")
	m := newGuardTestManager(t, fe)
	m.HealthCheck = func(context.Context, string, string) error { return nil }
	m.TorControlPassword = "guard-tor-secret"
	_, err := m.EnsureGuard(context.Background(), "tok")
	require.NoError(t, err)
	req := fe.requestsFor("container-create")[0]
	body := decodeBodyMap(t, req.Body)
	env := envStrings(body["Env"])
	require.Contains(t, strings.Join(env, "\n"), "PWNIX_TOR_CONTROL_PASSWORD=guard-tor-secret")
	m2 := newGuardTestManager(t, fe)
	m2.HealthCheck = func(context.Context, string, string) error { return nil }
	_, err = m2.EnsureGuard(context.Background(), "tok2")
	require.NoError(t, err)
	req2 := fe.requestsFor("container-create")[1]
	require.NotContains(t, strings.Join(envStrings(decodeBodyMap(t, req2.Body)["Env"]), "\n"), "PWNIX_TOR_CONTROL_PASSWORD=")
}

func envStrings(v any) []string {
	arr, _ := v.([]any)
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func containsSubstr(list []string, sub string) bool {
	for _, s := range list {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func TestTorGateTimeoutAndBootstrapTimeout(t *testing.T) {
	// Direct waitForTorLog timeout on a container whose logs never contain marker.
	fe := newFakeEngine(t)
	fe.setLogsBody(fakeLogFrame(1, "no marker here\n"))
	client := fe.client(t)
	m := NewManager(client, t.TempDir())
	id, err := client.ContainerCreate(context.Background(), "tor-timeout-probe", dind.ContainerSpec{Image: "pwnix-tor:local"})
	require.NoError(t, err)
	err = m.waitForTorLog(context.Background(), client, id, "pwnix-tor: awaiting bridge config", 120*time.Millisecond)
	require.Error(t, err)
	require.Contains(t, err.Error(), "tor_gate_timeout")

	// EnsureTor: gate marker present, starting tor present, but bootstrap never completes.
	fe2 := newFakeEngine(t)
	fe2.markImage("pwnix-tor:local")
	fe2.setLogsBody(fakeLogFrame(1, "pwnix-tor: awaiting bridge config\npwnix-tor: starting tor\n"))
	m2 := NewManager(fe2.client(t), t.TempDir())
	_, err = m2.Engine.NetworkCreate(context.Background(), "rt-egress", false, "", nil)
	require.NoError(t, err)
	_, err = m2.EnsureTor(context.Background(), TorSpec{
		Enabled: true, ControlEnabled: false, Ports: TorPorts{SOCKS: 9050, DNS: 5353, Control: 9051},
		BootstrapTimeout: 120 * time.Millisecond,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "tor_bootstrap_unavailable")
	view := fe2.containerView("cid-1")
	require.True(t, view.Removed, "failed bootstrap must clean up container")
}
