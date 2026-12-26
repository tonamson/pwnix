package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"pwnix/internal/dind"
	"pwnix/internal/tor"
)

type TorPorts struct{ SOCKS, DNS, Control int }

type TorSpec struct {
	Enabled, ControlEnabled bool
	ControlPassword         string
	Bridges                 []byte
	BridgeTransport         string
	BootstrapTimeout        time.Duration
	Ports                   TorPorts
}

type TorEndpoint struct {
	SOCKSAddr, DNSAddr, ControlAddr, ContainerID, NetworkName string
}

const (
	torUID                     = 10001
	torGID                     = 10001
	torNetworkName             = "pwnix-tor"
	torSubnet                  = "172.28.0.0/24"
	torStaticIP                = "172.28.0.2"
	defaultTorImage            = "pwnix-tor:local"
	torContainerName           = "pwnix-tor"
	defaultTorSocksPort        = 9050
	defaultTorDNSPort          = 5353
	defaultTorControlPort      = 9051
	defaultGuardTorSocksAddr   = "172.28.0.2:9050"
	defaultGuardTorDNSAddr     = "172.28.0.2:5353"
	defaultGuardTorControlAddr = "172.28.0.2:9051"
)

func renderTorKillswitch(netCIDR string, ports TorPorts) []byte {
	raw, _ := torAssetsFile("torassets/killswitch.nft")
	out := string(raw)
	out = strings.ReplaceAll(out, "__TOR_UID__", fmt.Sprintf("%d", torUID))
	out = strings.ReplaceAll(out, "__TOR_NET_CIDR__", "172.28.0.0/24")
	out = strings.ReplaceAll(out, "__SOCKS_PORT__", fmt.Sprintf("%d", ports.SOCKS))
	out = strings.ReplaceAll(out, "__CONTROL_PORT__", fmt.Sprintf("%d", ports.Control))
	out = strings.ReplaceAll(out, "__DNS_PORT__", fmt.Sprintf("%d", ports.DNS))
	return []byte(out)
}

func torConfigHash(spec TorSpec, imageDigest string) string {
	parts := []string{
		fmt.Sprintf("enabled=%t", spec.Enabled),
		fmt.Sprintf("control=%t", spec.ControlEnabled),
		fmt.Sprintf("ports=%d/%d/%d", spec.Ports.SOCKS, spec.Ports.DNS, spec.Ports.Control),
		"bridge=" + spec.BridgeTransport,
		"boot=" + spec.BootstrapTimeout.String(),
		"image=" + imageDigest,
	}
	if spec.ControlEnabled {
		parts = append(parts, "control_digest="+tor.ControlPasswordConfigDigest(spec.ControlPassword))
	}
	sort.Strings(parts)
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:])
}

// EnsureTor ensures the pwnix-tor container on the internal pwnix-tor network
// with hash-only control password env; returns ErrTorControlPasswordRequired
// when control is enabled without a password.
func (m *Manager) EnsureTor(ctx context.Context, spec TorSpec) (TorEndpoint, error) {
	if spec.ControlEnabled && strings.TrimSpace(spec.ControlPassword) == "" {
		return TorEndpoint{}, tor.ErrTorControlPasswordRequired
	}
	engine, err := m.requireEngine()
	if err != nil {
		return TorEndpoint{}, err
	}
	if spec.Ports.SOCKS == 0 {
		spec.Ports = TorPorts{SOCKS: defaultTorSocksPort, DNS: defaultTorDNSPort, Control: defaultTorControlPort}
	}
	if spec.BootstrapTimeout <= 0 {
		spec.BootstrapTimeout = 120 * time.Second
	}
	m.torMu.Lock()
	defer m.torMu.Unlock()
	imageDigest := ""
	if id, ierr := engine.ImageID(ctx, defaultTorImage); ierr == nil {
		imageDigest = id
	}
	hash := torConfigHash(spec, imageDigest)
	if m.torEndpointValid && m.torConfigHash == hash {
		return m.torEndpoint, nil
	}
	if _, err := engine.NetworkCreate(ctx, torNetworkName, true, torSubnet, map[string]string{"rt.purpose": "tor"}); err != nil {
		return TorEndpoint{}, fmt.Errorf("tor_navigate: create network: %w", err)
	}
	if err := m.EnsureToolImage(ctx, defaultTorImage); err != nil {
		return TorEndpoint{}, err
	}
	_ = engine.ContainerRemoveWithVolumes(ctx, torContainerName, true, true)
	env := []string{
		fmt.Sprintf("PWNIX_TOR_SOCKS_PORT=%d", spec.Ports.SOCKS),
		fmt.Sprintf("PWNIX_TOR_DNS_PORT=%d", spec.Ports.DNS),
		fmt.Sprintf("PWNIX_TOR_CONTROL_PORT=%d", spec.Ports.Control),
	}
	if spec.ControlEnabled {
		hash, herr := tor.HashControlPassword(spec.ControlPassword)
		if herr != nil {
			return TorEndpoint{}, herr
		}
		env = append(env, "PWNIX_TOR_CONTROL_PASSWORD_HASH="+hash)
	}
	mem, pids := int64(256<<20), int64(128)
	specC := dind.ContainerSpec{
		Image: defaultTorImage, Env: env, NetworkMode: torNetworkName, NetworkStaticIP: torStaticIP,
		CapAdd: []string{"NET_ADMIN"}, CapDrop: []string{"ALL"}, SecurityOpt: []string{"no-new-privileges"},
		ReadOnlyRootfs: true, Tmpfs: map[string]string{"/run/tor": "rw,noexec,nosuid,size=16m", "/tmp": "rw,noexec,nosuid,size=16m"},
		Sysctls: map[string]string{"net.ipv6.conf.all.disable_ipv6": "1"}, Memory: mem, PidsLimit: &pids, NanoCPUs: 500000000,
		Labels: map[string]string{"rt.purpose": "tor"},
	}
	id, err := engine.ContainerCreate(ctx, torContainerName, specC)
	if err != nil {
		return TorEndpoint{}, fmt.Errorf("tor_unavailable: create container: %w", err)
	}
	failTor := func(e error) (TorEndpoint, error) {
		_ = engine.ContainerRemoveWithVolumes(context.Background(), id, true, true)
		return TorEndpoint{}, e
	}
	if err := engine.ContainerStart(ctx, id); err != nil {
		return failTor(fmt.Errorf("tor_unavailable: start container: %w", err))
	}
	if err := m.waitForTorLog(ctx, engine, id, "pwnix-tor: awaiting bridge config", 60*time.Second); err != nil {
		return failTor(err)
	}
	// Upload network config files after gate marker.
	if err := engine.ContainerPutArchive(ctx, id, "/run/tor", mustTarFile("no-bridges", []byte("1"), 0o644, 0, 0)); err != nil {
		return failTor(fmt.Errorf("tor_unavailable: upload gate file: %w", err))
	}
	if len(spec.Bridges) > 0 {
		if err := engine.ContainerPutArchive(ctx, id, "/run/tor", mustTarFile("bridges.conf", spec.Bridges, 0o400, 0, 0)); err != nil {
			return failTor(fmt.Errorf("tor_unavailable: upload bridges: %w", err))
		}
	}
	if err := engine.NetworkConnect(ctx, "rt-egress", id, nil); err != nil {
		return failTor(fmt.Errorf("tor_unavailable: connect egress: %w", err))
	}
	guardRef := m.GuardContainerID
	if strings.TrimSpace(guardRef) == "" {
		guardRef = defaultGuardName
	}
	if err := engine.NetworkConnect(ctx, torNetworkName, guardRef, []string{guardNetworkAlias}); err != nil {
		return failTor(fmt.Errorf("tor_unavailable: connect rtguard: %w", err))
	}
	if err := engine.ContainerPutArchive(ctx, id, "/run/tor", mustTarFile("network-ready", []byte("1"), 0o644, 0, 0)); err != nil {
		return failTor(fmt.Errorf("tor_unavailable: upload network-ready: %w", err))
	}
	if err := m.waitForTorLog(ctx, engine, id, "pwnix-tor: starting tor", 60*time.Second); err != nil {
		return failTor(err)
	}
	if err := m.waitForTorLog(ctx, engine, id, "Bootstrapped 100% (done)", spec.BootstrapTimeout); err != nil {
		return failTor(fmt.Errorf("tor_bootstrap_unavailable: %w", err))
	}
	ep := TorEndpoint{
		SOCKSAddr:   fmt.Sprintf("172.28.0.2:%d", spec.Ports.SOCKS),
		DNSAddr:     fmt.Sprintf("172.28.0.2:%d", spec.Ports.DNS),
		ControlAddr: fmt.Sprintf("172.28.0.2:%d", spec.Ports.Control),
		ContainerID: id, NetworkName: torNetworkName,
	}
	m.torEndpoint = ep
	m.torEndpointValid = true
	m.torConfigHash = hash
	return ep, nil
}

func (m *Manager) TorEndpoint() (TorEndpoint, bool) {
	m.torMu.Lock()
	defer m.torMu.Unlock()
	return m.torEndpoint, m.torEndpointValid
}

func (m *Manager) StopTor(ctx context.Context) error {
	m.torMu.Lock()
	defer m.torMu.Unlock()
	engine, err := m.requireEngine()
	if err != nil {
		return err
	}
	if err := engine.ContainerRemoveWithVolumes(ctx, torContainerName, true, true); err != nil {
		return err
	}
	m.torEndpoint = TorEndpoint{}
	m.torEndpointValid = false
	m.torConfigHash = ""
	return nil
}

func mustTarFile(name string, data []byte, mode int64, uid, gid int) []byte {
	b, err := BuildSingleFileTar(name, data, mode, uid, gid)
	if err != nil {
		panic(err)
	}
	return b
}

var _ = errors.Is
var _ = torUID
var _ = torGID
var _ = defaultGuardTorSocksAddr
var _ = defaultGuardTorDNSAddr
var _ = defaultGuardTorControlAddr
var _ = renderTorKillswitch

// waitForTorLog polls container logs every 250ms until marker appears (redacted),
// failing closed with tor_gate_timeout/tor_bootstrap_unavailable on timeout.
func (m *Manager) waitForTorLog(ctx context.Context, engine *dind.Client, id, marker string, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for {
		stdout, stderr, _, err := engine.ContainerLogsLimited(ctx, id, 1<<20)
		if err != nil {
			return fmt.Errorf("tor_unavailable: read logs: %w", err)
		}
		combined := string(tor.RedactLog(append(append([]byte(nil), stdout...), stderr...)))
		if strings.Contains(combined, marker) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("tor_gate_timeout: marker %q not observed within %s", marker, timeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}
