package k8starget

import (
	"errors"
	"fmt"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/identitytarget"
)

const (
	// ScenariosLabelKey labels every M10 scenario resource for cleanup.
	ScenariosLabelKey = "rt.engagement"
	// NamespacePrefix bounds scenario namespaces to rt-* names.
	NamespacePrefix = "rt-"
)

var ErrInvalidKubernetesTarget = errors.New("k8starget: invalid assigned kubernetes target")

// ValidateKubernetesTarget enforces the M10 assigned_sandbox Kubernetes
// target contract: HTTPS API endpoint inside the explicit allowlist, pinned
// cluster fingerprint, namespace/label allowlists and explicit authorization.
func ValidateKubernetesTarget(t domain.AssignedPlatformTarget, eng domain.Engagement) error {
	if t.Platform != "kubernetes" {
		return fmt.Errorf("%w: platform must be kubernetes", ErrInvalidKubernetesTarget)
	}
	if t.TargetMode != domain.TargetModeAssignedSandbox {
		return fmt.Errorf("%w: target mode must be assigned_sandbox", ErrInvalidKubernetesTarget)
	}
	if _, err := domain.ParseTargetMode(string(t.TargetMode)); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidKubernetesTarget, err)
	}
	if strings.TrimSpace(t.ClusterFingerprint) == "" {
		return fmt.Errorf("%w: cluster_fingerprint is required", ErrInvalidKubernetesTarget)
	}
	if len(t.NamespaceAllowlist) == 0 {
		return fmt.Errorf("%w: namespace_allowlist is required", ErrInvalidKubernetesTarget)
	}
	for _, ns := range t.NamespaceAllowlist {
		ns = strings.TrimSpace(ns)
		if ns == "" || strings.ContainsAny(ns, "/\\ \t\r\n") || strings.Contains(ns, "..") {
			return fmt.Errorf("%w: invalid namespace %q", ErrInvalidKubernetesTarget, ns)
		}
	}
	for k, v := range t.LabelAllowlist {
		if strings.TrimSpace(k) == "" || strings.HasPrefix(k, ScenariosLabelKey) {
			return fmt.Errorf("%w: invalid label allowlist key %q", ErrInvalidKubernetesTarget, k)
		}
		if strings.TrimSpace(v) == "" || strings.ContainsAny(k+v, "\x00\r\n") {
			return fmt.Errorf("%w: invalid label allowlist value for %q", ErrInvalidKubernetesTarget, k)
		}
	}
	if strings.TrimSpace(t.CredentialRef) == "" {
		return fmt.Errorf("%w: credential_ref is required", ErrInvalidKubernetesTarget)
	}
	if strings.TrimSpace(t.AssignedBy) == "" || strings.TrimSpace(t.AuthorizationNote) == "" {
		return fmt.Errorf("%w: assigned_by and authorization_note are required", ErrInvalidKubernetesTarget)
	}
	if eng.ID == "" || eng.ID != t.EngagementID {
		return fmt.Errorf("%w: engagement mismatch", ErrInvalidKubernetesTarget)
	}
	if eng.Status != domain.EngagementActive {
		return fmt.Errorf("%w: engagement is not active", ErrInvalidKubernetesTarget)
	}
	if err := identitytarget.ValidateEndpoint(t.Endpoint, t.AllowedHosts); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidKubernetesTarget, err)
	}
	return nil
}
