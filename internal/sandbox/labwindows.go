package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"

	"pwnix/internal/dind"
)

// LabWindowsNetwork describes the isolated internal dind network that hosts
// the U1 QEMU Windows VM runner and short-lived WinRM helper containers.
type LabWindowsNetwork struct {
	Name   string
	Subnet string
	// RunnerIP is the static IP assigned to the QEMU Windows runner container
	// on this isolated network (WinRM is reachable at RunnerIP:5985).
	RunnerIP string
}

func labWindowsNetworkName(engagementID string) string {
	return "rt-labwin-" + engagementID
}

func labWindowsRunnerIP(subnet string) (string, error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(subnet))
	if err != nil || !prefix.Addr().Is4() || prefix.Bits() > 30 {
		return "", fmt.Errorf("sandbox: invalid lab-windows subnet %q", subnet)
	}
	base := prefix.Masked().Addr().As4()
	// Deterministic .10 host address inside the allocated /24 or larger subnet.
	ip := netip.AddrFrom4([4]byte{base[0], base[1], base[2], base[3] | 10})
	if !prefix.Contains(ip) {
		return "", fmt.Errorf("sandbox: lab-windows runner IP %s is outside subnet %s", ip, prefix)
	}
	return ip.String(), nil
}

// EnsureLabWindowsNetwork creates or idempotently reuses the isolated internal
// per-engagement lab-windows dind network (name rt-labwin-<engagementID>).
// The network is internal (no default gateway egress, no host/control/dind-net
// attachment, no published ports), labelled rt.engagement=<eng> and
// rt.profile=lab-windows, and allocated a deterministic non-overlapping subnet
// with collision detection against every existing dind network pool.
func (m *Manager) EnsureLabWindowsNetwork(ctx context.Context, engagementID string) (LabWindowsNetwork, error) {
	if !l3ProvisionEngagementPattern.MatchString(engagementID) || len(engagementID) > 100 {
		return LabWindowsNetwork{}, fmt.Errorf("sandbox: invalid engagement id %q for lab-windows network", engagementID)
	}
	engine, err := m.requireEngine()
	if err != nil {
		return LabWindowsNetwork{}, err
	}
	name := labWindowsNetworkName(engagementID)
	m.l3Mu.Lock()
	defer m.l3Mu.Unlock()

	existing, exists, err := engine.NetworkInspectInfo(ctx, name)
	if err != nil {
		return LabWindowsNetwork{}, fmt.Errorf("inspect lab-windows network %q: %w", name, err)
	}
	if exists {
		if existing.Driver != "bridge" {
			return LabWindowsNetwork{}, fmt.Errorf("sandbox: existing lab-windows network %q has driver %q, want bridge", name, existing.Driver)
		}
		if !existing.Internal {
			return LabWindowsNetwork{}, fmt.Errorf("sandbox: existing lab-windows network %q is not internal", name)
		}
		if existing.Labels["rt.engagement"] != engagementID || existing.Labels["rt.profile"] != "lab-windows" {
			return LabWindowsNetwork{}, fmt.Errorf("sandbox: existing lab-windows network %q has mismatched labels", name)
		}
		subnet := strings.TrimSpace(existing.Labels["rt.segment_cidr"])
		if subnet == "" && len(existing.Subnets) > 0 {
			subnet = existing.Subnets[0]
		}
		if _, perr := parseProvisionSegmentPrefix(subnet); perr != nil {
			return LabWindowsNetwork{}, fmt.Errorf("sandbox: existing lab-windows network %q has invalid subnet %q", name, subnet)
		}
		runnerIP := strings.TrimSpace(existing.Labels["rt.runner_ip"])
		if runnerIP == "" {
			runnerIP, err = labWindowsRunnerIP(subnet)
			if err != nil {
				return LabWindowsNetwork{}, err
			}
		}
		if strings.TrimSpace(existing.ID) == "" {
			return LabWindowsNetwork{}, fmt.Errorf("sandbox: existing lab-windows network %q has no id", name)
		}
		return LabWindowsNetwork{Name: name, Subnet: subnet, RunnerIP: runnerIP}, nil
	}

	allNetworks, err := engine.NetworkList(ctx)
	if err != nil {
		return LabWindowsNetwork{}, fmt.Errorf("list dind networks before lab-windows allocation: %w", err)
	}
	occupied := make([]netip.Prefix, 0, len(allNetworks))
	for _, network := range allNetworks {
		subnets := network.Subnets
		labels := network.Labels
		if len(subnets) == 0 || len(labels) == 0 {
			inspected, found, inspectErr := engine.NetworkInspectInfo(ctx, network.Name)
			if inspectErr != nil {
				return LabWindowsNetwork{}, fmt.Errorf("inspect network %q during lab-windows collision scan: %w", network.Name, inspectErr)
			}
			if found {
				if len(subnets) == 0 {
					subnets = inspected.Subnets
				}
				if len(labels) == 0 {
					labels = inspected.Labels
				}
			}
		}
		candidates := append([]string(nil), subnets...)
		if labelCIDR := strings.TrimSpace(labels["rt.segment_cidr"]); labelCIDR != "" {
			candidates = append(candidates, labelCIDR)
		}
		for _, raw := range candidates {
			if p, perr := netip.ParsePrefix(strings.TrimSpace(raw)); perr == nil {
				occupied = append(occupied, p.Masked())
			}
		}
	}

	sum := sha256.Sum256([]byte("rt-labwin-subnet-v1\x00" + engagementID))
	start := int(binary.BigEndian.Uint16(sum[:2]) % 256)
	var chosen netip.Prefix
	for i := 0; i < 256; i++ {
		idx := (start + i) % 256
		candidate := netip.PrefixFrom(netip.AddrFrom4([4]byte{172, 32, byte(idx), 0}), 24)
		overlap := false
		for _, other := range occupied {
			if candidate.Overlaps(other) {
				overlap = true
				break
			}
		}
		if !overlap {
			chosen = candidate
			break
		}
	}
	if !chosen.IsValid() {
		return LabWindowsNetwork{}, fmt.Errorf("sandbox: no free lab-windows subnet for engagement %q", engagementID)
	}
	subnet := chosen.String()
	runnerIP, err := labWindowsRunnerIP(subnet)
	if err != nil {
		return LabWindowsNetwork{}, err
	}
	gateway := chosen.Addr().Next().String()
	labels := map[string]string{
		"rt.profile":      "lab-windows",
		"rt.engagement":   engagementID,
		"rt.segment_cidr": subnet,
		"rt.runner_ip":    runnerIP,
	}
	networkID, err := engine.NetworkCreateWithOptions(ctx, dind.NetworkCreateOptions{
		Name:     name,
		Driver:   "bridge",
		Internal: true,
		Subnet:   subnet,
		Gateway:  gateway,
		Options: map[string]string{
			"com.docker.network.bridge.enable_ip_masquerade": "false",
		},
		Labels: labels,
	})
	if err != nil {
		return LabWindowsNetwork{}, fmt.Errorf("create lab-windows network %q: %w", name, err)
	}
	if strings.TrimSpace(networkID) == "" {
		return LabWindowsNetwork{}, fmt.Errorf("create lab-windows network %q: missing network id", name)
	}
	_ = networkID
	return LabWindowsNetwork{Name: name, Subnet: subnet, RunnerIP: runnerIP}, nil
}

// RemoveLabWindowsNetwork removes the isolated lab-windows network if present.
// Missing networks are idempotent; mismatched labels fail closed.
func (m *Manager) RemoveLabWindowsNetwork(ctx context.Context, engagementID string) error {
	if !l3ProvisionEngagementPattern.MatchString(engagementID) || len(engagementID) > 100 {
		return fmt.Errorf("sandbox: invalid engagement id %q for lab-windows network removal", engagementID)
	}
	engine, err := m.requireEngine()
	if err != nil {
		return err
	}
	name := labWindowsNetworkName(engagementID)
	m.l3Mu.Lock()
	defer m.l3Mu.Unlock()
	existing, exists, err := engine.NetworkInspectInfo(ctx, name)
	if err != nil {
		return fmt.Errorf("inspect lab-windows network %q: %w", name, err)
	}
	if !exists {
		return nil
	}
	if existing.Labels["rt.engagement"] != engagementID || existing.Labels["rt.profile"] != "lab-windows" {
		return fmt.Errorf("sandbox: network %q is not the lab-windows network for engagement %q", name, engagementID)
	}
	if err := engine.NetworkRemove(ctx, name); err != nil {
		return fmt.Errorf("remove lab-windows network %q: %w", name, err)
	}
	return nil
}

// labWindowsSubnetHash is retained for deterministic test assertions.
func labWindowsSubnetHash(engagementID string) string {
	sum := sha256.Sum256([]byte(engagementID))
	return hex.EncodeToString(sum[:4])
}
