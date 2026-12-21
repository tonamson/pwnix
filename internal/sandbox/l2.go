package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"pwnix/internal/dind"
	"pwnix/internal/domain"
)

var (
	// ErrL2RequiresLabApproval is returned when L2 segment provisioning is
	// requested outside an explicitly lab engagement environment.
	ErrL2RequiresLabApproval = errors.New("sandbox: L2 segment requires lab environment")
)

func l2NetworkName(engagementID, segmentID string) string {
	sum := sha256.Sum256([]byte("l2-segment\x00" + engagementID + "\x00" + segmentID))
	return "rt-l2-" + hex.EncodeToString(sum[:8])
}

// EnsureL2Segment provisions or reuses an isolated L2 segment network. It is
// lab-only (production and unknown environments fail closed with
// ErrL2RequiresLabApproval), validates the segment ID with a safe regex, and
// creates an internal isolated bridge with IP masquerading disabled and no
// Subnet/Gateway (no default gateway specified). Labels identify the
// engagement, segment, and profile. No host paths, ports, secrets, or
// privileged options are passed to Docker.
func (m *Manager) EnsureL2Segment(ctx context.Context, engagementID, segmentID string, env domain.Environment) (string, error) {
	if env != domain.EnvironmentLab {
		return "", fmt.Errorf("%w: environment %q is not lab", ErrL2RequiresLabApproval, env)
	}
	if !l3ProvisionEngagementPattern.MatchString(engagementID) {
		return "", fmt.Errorf("sandbox: invalid engagement id %q for L2 segment", engagementID)
	}
	if !segmentIDPattern.MatchString(segmentID) {
		return "", fmt.Errorf("sandbox: invalid segment id %q for L2 segment", segmentID)
	}
	engine, err := m.requireEngine()
	if err != nil {
		return "", err
	}
	name := l2NetworkName(engagementID, segmentID)

	// Segment network provisioning shares the manager's L3 network mutex so
	// concurrent L2/L3 idempotent reuse cannot race duplicate network create
	// calls for the same deterministic name.
	m.l3Mu.Lock()
	defer m.l3Mu.Unlock()

	existing, exists, err := engine.NetworkInspectInfo(ctx, name)
	if err != nil {
		return "", fmt.Errorf("inspect L2 segment network %q: %w", name, err)
	}
	if exists {
		if existing.Labels["rt.profile"] != "l2" ||
			existing.Labels["rt.engagement"] != engagementID ||
			existing.Labels["rt.segment"] != segmentID {
			return "", fmt.Errorf("sandbox: network %q exists but is not the L2 network for engagement %q segment %q", name, engagementID, segmentID)
		}
		if existing.Driver != "bridge" {
			return "", fmt.Errorf("sandbox: existing L2 segment network %q has driver %q, want bridge", name, existing.Driver)
		}
		if !existing.Internal {
			return "", fmt.Errorf("sandbox: existing L2 segment network %q is not internal", name)
		}
		if strings.TrimSpace(existing.ID) == "" {
			return "", fmt.Errorf("sandbox: existing L2 segment network %q has no id", name)
		}
		return existing.ID, nil
	}

	networkID, err := engine.NetworkCreateWithOptions(ctx, dind.NetworkCreateOptions{
		Name:     name,
		Driver:   "bridge",
		Internal: true,
		// Subnet and Gateway are intentionally omitted: the network has no
		// explicit default gateway and is isolated from host egress.
		Options: map[string]string{
			"com.docker.network.bridge.enable_ip_masquerade": "false",
		},
		Labels: map[string]string{
			"rt.engagement": engagementID,
			"rt.segment":    segmentID,
			"rt.profile":    "l2",
		},
	})
	if err != nil {
		return "", fmt.Errorf("create L2 segment network %q: %w", name, err)
	}
	if strings.TrimSpace(networkID) == "" {
		return "", fmt.Errorf("create L2 segment network %q: missing network id", name)
	}
	return networkID, nil
}

// EnsureL2Network implements the Task 1 L2Provider seam over EnsureL2Segment.
// L2 networks are lab-only; production callers fail closed in EnsureL2Segment.
func (m *Manager) EnsureL2Network(ctx context.Context, engagementID, segmentID string) (string, error) {
	return m.EnsureL2Segment(ctx, engagementID, segmentID, domain.EnvironmentLab)
}

// RemoveL2Network is an alias for RemoveL2Segment.
func (m *Manager) RemoveL2Network(ctx context.Context, engagementID, segmentID string) error {
	return m.RemoveL2Segment(ctx, engagementID, segmentID)
}

// RemoveL2Segment removes the deterministic isolated L2 segment network if it
// exists. Missing networks are treated as already removed (idempotent). It
// never removes networks that do not carry the exact L2 engagement/segment/
// profile labels.
func (m *Manager) RemoveL2Segment(ctx context.Context, engagementID, segmentID string) error {
	if !l3ProvisionEngagementPattern.MatchString(engagementID) {
		return fmt.Errorf("sandbox: invalid engagement id %q for L2 segment removal", engagementID)
	}
	if !segmentIDPattern.MatchString(segmentID) {
		return fmt.Errorf("sandbox: invalid segment id %q for L2 segment removal", segmentID)
	}
	engine, err := m.requireEngine()
	if err != nil {
		return err
	}
	name := l2NetworkName(engagementID, segmentID)
	m.l3Mu.Lock()
	defer m.l3Mu.Unlock()
	existing, exists, err := engine.NetworkInspectInfo(ctx, name)
	if err != nil {
		return fmt.Errorf("inspect L2 segment network %q: %w", name, err)
	}
	if !exists {
		return nil
	}
	if existing.Labels["rt.profile"] != "l2" ||
		existing.Labels["rt.engagement"] != engagementID ||
		existing.Labels["rt.segment"] != segmentID {
		return fmt.Errorf("sandbox: network %q exists but is not the L2 network for engagement %q segment %q", name, engagementID, segmentID)
	}
	if err := engine.NetworkRemove(ctx, name); err != nil {
		return fmt.Errorf("remove L2 segment network %q: %w", name, err)
	}
	return nil
}
