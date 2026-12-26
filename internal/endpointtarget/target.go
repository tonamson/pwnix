package endpointtarget

import (
	"errors"
	"fmt"
	"net"
	"strings"

	"pwnix/internal/domain"
)

var ErrInvalidEndpointTarget = errors.New("endpointtarget: invalid assigned endpoint target")

// ValidateEndpointTarget enforces the M10 assigned_sandbox Linux host endpoint
// contract: host:port or ssh://host:port inside allowed_hosts, pinned SHA-256
// host key fingerprint, credential_ref and explicit authorization.
func ValidateEndpointTarget(t domain.AssignedPlatformTarget, eng domain.Engagement) error {
	if t.Platform != "endpoint" {
		return fmt.Errorf("%w: platform must be endpoint", ErrInvalidEndpointTarget)
	}
	if t.TargetMode != domain.TargetModeAssignedSandbox {
		return fmt.Errorf("%w: target mode must be assigned_sandbox", ErrInvalidEndpointTarget)
	}
	if _, err := domain.ParseTargetMode(string(t.TargetMode)); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidEndpointTarget, err)
	}
	raw := strings.TrimSpace(t.Endpoint)
	raw = strings.TrimPrefix(raw, "ssh://")
	if strings.Contains(raw, "/") || strings.ContainsAny(raw, " \t\r\n?#@") {
		return fmt.Errorf("%w: endpoint must be host:port", ErrInvalidEndpointTarget)
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil || strings.TrimSpace(host) == "" || strings.TrimSpace(port) == "" {
		return fmt.Errorf("%w: endpoint must be host:port", ErrInvalidEndpointTarget)
	}
	if _, err := net.LookupPort("tcp", port); err != nil {
		return fmt.Errorf("%w: invalid port", ErrInvalidEndpointTarget)
	}
	if len(t.AllowedHosts) == 0 {
		return fmt.Errorf("%w: allowed_hosts is required", ErrInvalidEndpointTarget)
	}
	allowed := false
	for _, h := range t.AllowedHosts {
		if strings.EqualFold(strings.TrimSpace(h), host) {
			allowed = true
			break
		}
	}
	if !allowed {
		return fmt.Errorf("%w: host %q is not in allowed_hosts", ErrInvalidEndpointTarget, host)
	}
	if err := validateFingerprint(t.HostKeyFingerprint); err != nil {
		return err
	}
	if strings.TrimSpace(t.CredentialRef) == "" {
		return fmt.Errorf("%w: credential_ref is required", ErrInvalidEndpointTarget)
	}
	if strings.TrimSpace(t.AssignedBy) == "" || strings.TrimSpace(t.AuthorizationNote) == "" {
		return fmt.Errorf("%w: assigned_by and authorization_note are required", ErrInvalidEndpointTarget)
	}
	if eng.ID == "" || eng.ID != t.EngagementID {
		return fmt.Errorf("%w: engagement mismatch", ErrInvalidEndpointTarget)
	}
	if eng.Status != domain.EngagementActive {
		return fmt.Errorf("%w: engagement is not active", ErrInvalidEndpointTarget)
	}
	return nil
}

func validateFingerprint(fp string) error {
	fp = strings.TrimSpace(fp)
	if fp == "" {
		return fmt.Errorf("%w: host_key_fingerprint is required", ErrInvalidEndpointTarget)
	}
	if strings.HasPrefix(fp, "SHA256:") {
		body := strings.TrimPrefix(fp, "SHA256:")
		if len(body) < 32 || len(body) > 64 || strings.ContainsAny(body, " \t\r\n") {
			return fmt.Errorf("%w: invalid SHA256 host key fingerprint", ErrInvalidEndpointTarget)
		}
		return nil
	}
	if strings.HasPrefix(fp, "sha256:") {
		body := strings.TrimPrefix(fp, "sha256:")
		if len(body) != 64 {
			return fmt.Errorf("%w: invalid sha256 host key fingerprint", ErrInvalidEndpointTarget)
		}
		for _, c := range body {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return fmt.Errorf("%w: invalid sha256 host key fingerprint", ErrInvalidEndpointTarget)
			}
		}
		return nil
	}
	return fmt.Errorf("%w: host_key_fingerprint must be SHA256:... or sha256:<64 hex>", ErrInvalidEndpointTarget)
}

// HostKeyKnownHosts builds a pinned OpenSSH known_hosts entry from host:port
// and a SHA-256 host key fingerprint. A mismatch is rejected; the fingerprint
// is pinned, never discovered at runtime.
func HostKeyKnownHosts(endpoint, fingerprint string) ([]byte, error) {
	raw := strings.TrimSpace(endpoint)
	raw = strings.TrimPrefix(raw, "ssh://")
	host, port, err := net.SplitHostPort(raw)
	if err != nil || host == "" || port == "" {
		return nil, fmt.Errorf("%w: endpoint must be host:port", ErrInvalidEndpointTarget)
	}
	// Accept sha256:<64 hex> (canonical pinned hash) or SHA256:<base64>.
	fp := strings.TrimSpace(fingerprint)
	var keyType, keyData string
	switch {
	case strings.HasPrefix(fp, "sha256:"):
		if err := validateFingerprint(fp); err != nil {
			return nil, err
		}
		keyType, keyData = "ssh-ed25519", strings.TrimPrefix(fp, "sha256:")
	case strings.HasPrefix(fp, "SHA256:"):
		body := strings.TrimPrefix(fp, "SHA256:")
		if err := validateFingerprint(fp); err != nil {
			return nil, err
		}
		keyType, keyData = "ssh-ed25519", body
	default:
		return nil, fmt.Errorf("%w: host_key_fingerprint format invalid", ErrInvalidEndpointTarget)
	}
	hostPart := host
	if port != "22" {
		hostPart = "[" + host + "]:" + port
	}
	line := hostPart + " " + keyType + " " + keyData + "\n"
	if len(line) > 1024 {
		return nil, fmt.Errorf("%w: known_hosts entry too large", ErrInvalidEndpointTarget)
	}
	return []byte(line), nil
}

// SplitEndpoint returns host and port from host:port or ssh://host:port.
func SplitEndpoint(endpoint string) (string, string, error) {
	raw := strings.TrimPrefix(strings.TrimSpace(endpoint), "ssh://")
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		return "", "", fmt.Errorf("%w: endpoint must be host:port", ErrInvalidEndpointTarget)
	}
	return host, port, nil
}
