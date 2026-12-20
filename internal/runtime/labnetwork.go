package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"rtresearch/internal/dind"
)

const labNetworkPrefix = "rt-labnet-"

// EnsureLabNetwork creates or verifies a dedicated internal campaign lab
// network inside dind. Existing networks are accepted only when Docker reports
// them internal and their campaign/engagement/lab labels match; otherwise the
// call fails closed. The returned name is safe to use as the primary
// NetworkMode/NetworkAttachment segment for WorkloadSpec.Create, which gives
// the lab container no default route or external egress.
func (r *DindRuntime) EnsureLabNetwork(ctx context.Context, engagementID, labID string) (string, error) {
	if err := r.requireEngine(); err != nil {
		return "", err
	}
	if err := validateRequiredID("engagement id", engagementID); err != nil {
		return "", err
	}
	if err := validateRequiredID("lab id", labID); err != nil {
		return "", err
	}
	name := labInternalNetworkName(engagementID, labID)
	existing, found, err := r.Engine.NetworkInspectInfo(ctx, name)
	if err != nil {
		return "", fmt.Errorf("runtime: inspect lab network: %w", err)
	}
	if found {
		if !existing.Internal {
			return "", fmt.Errorf("runtime: existing lab network %q is not internal", name)
		}
		if existing.Labels["rt.campaign_lab"] != "true" ||
			existing.Labels["rt.engagement"] != engagementID ||
			existing.Labels["rt.lab_id"] != labID {
			return "", fmt.Errorf("runtime: existing lab network %q labels do not match campaign lab", name)
		}
		return name, nil
	}
	_, err = r.Engine.NetworkCreateWithOptions(ctx, dind.NetworkCreateOptions{
		Name:     name,
		Driver:   "bridge",
		Internal: true,
		Labels: map[string]string{
			"rt.campaign_lab": "true",
			"rt.engagement":   engagementID,
			"rt.lab_id":       labID,
			"rt.isolation":    "internal-no-egress",
		},
		Options: map[string]string{
			"com.docker.network.bridge.enable_ip_masquerade": "false",
			"com.docker.network.bridge.gateway_mode_ipv4":    "none",
			"com.docker.network.bridge.gateway_mode_ipv6":    "none",
		},
	})
	if err != nil {
		return "", fmt.Errorf("runtime: create internal lab network: %w", err)
	}
	return name, nil
}

func labInternalNetworkName(engagementID, labID string) string {
	sum := sha256.Sum256([]byte(engagementID + "\x00" + labID))
	return labNetworkPrefix + sanitizeLabNetworkPart(engagementID) + "-" + sanitizeLabNetworkPart(labID) + "-" + hex.EncodeToString(sum[:4])
}

func sanitizeLabNetworkPart(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(raw) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-', r == '_':
			b.WriteRune('-')
		}
		if b.Len() >= 24 {
			break
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "lab"
	}
	return out
}
