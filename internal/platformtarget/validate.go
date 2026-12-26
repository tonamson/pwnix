package platformtarget

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"pwnix/internal/domain"
)

var (
	ErrInvalidTarget     = errors.New("platformtarget: invalid assigned target")
	ErrNoActiveTarget    = errors.New("platformtarget: no active assigned target")
	ErrInvalidTransition = errors.New("platformtarget: invalid status transition")
)

// Validate checks an assigned platform target against its engagement. Only
// assigned_sandbox targets with explicit authorization are accepted; lab and
// production modes fail closed.
func Validate(t domain.AssignedPlatformTarget, engagement domain.Engagement) error {
	if err := t.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidTarget, err)
	}
	if engagement.ID == "" || engagement.ID != t.EngagementID {
		return fmt.Errorf("%w: engagement mismatch", ErrInvalidTarget)
	}
	if engagement.Status != domain.EngagementActive {
		return fmt.Errorf("%w: engagement is not active", ErrInvalidTarget)
	}
	if strings.TrimSpace(t.CredentialRef) == "" {
		return fmt.Errorf("%w: credential_ref is required", ErrInvalidTarget)
	}
	switch t.Platform {
	case "identity":
		if err := validateHTTPSHost(t.Endpoint, t.AllowedHosts, "identity"); err != nil {
			return err
		}
		if strings.TrimSpace(t.TenantID) == "" {
			return fmt.Errorf("%w: identity target requires tenant_id", ErrInvalidTarget)
		}
	case "kubernetes":
		if err := validateHTTPSHost(t.Endpoint, t.AllowedHosts, "kubernetes"); err != nil {
			return err
		}
		if strings.TrimSpace(t.ClusterFingerprint) == "" {
			return fmt.Errorf("%w: kubernetes target requires cluster_fingerprint", ErrInvalidTarget)
		}
		if len(t.NamespaceAllowlist) == 0 {
			return fmt.Errorf("%w: kubernetes target requires namespace_allowlist", ErrInvalidTarget)
		}
		for _, ns := range t.NamespaceAllowlist {
			if strings.TrimSpace(ns) == "" {
				return fmt.Errorf("%w: kubernetes namespace_allowlist contains empty entry", ErrInvalidTarget)
			}
		}
	case "endpoint":
		host, _, err := ParseHostPort(t.Endpoint)
		if err != nil {
			return fmt.Errorf("%w: endpoint target: %v", ErrInvalidTarget, err)
		}
		if !containsFold(t.AllowedHosts, host) {
			return fmt.Errorf("%w: endpoint host %q is not in allowed_hosts", ErrInvalidTarget, host)
		}
		if len(t.AllowedHosts) == 0 {
			return fmt.Errorf("%w: endpoint target requires allowed_hosts", ErrInvalidTarget)
		}
		if strings.TrimSpace(t.HostKeyFingerprint) == "" {
			return fmt.Errorf("%w: endpoint target requires host_key_fingerprint", ErrInvalidTarget)
		}
	}
	return nil
}

func validateHTTPSHost(raw string, allowedHosts []string, platform string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("%w: %s endpoint must be an https URL", ErrInvalidTarget, platform)
	}
	if u.User != nil {
		return fmt.Errorf("%w: %s endpoint must not contain userinfo", ErrInvalidTarget, platform)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%w: %s endpoint must not contain query or fragment", ErrInvalidTarget, platform)
	}
	if len(allowedHosts) == 0 {
		return fmt.Errorf("%w: %s target requires allowed_hosts", ErrInvalidTarget, platform)
	}
	if !containsFold(allowedHosts, u.Hostname()) {
		return fmt.Errorf("%w: %s host %q is not in allowed_hosts", ErrInvalidTarget, platform, u.Hostname())
	}
	return nil
}

// ParseHostPort parses a strict host:port (no path, query, userinfo or scheme).
func ParseHostPort(raw string) (string, string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw, "/?#@") || strings.Contains(raw, "://") {
		return "", "", errors.New("host:port required")
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		return "", "", errors.New("invalid host:port")
	}
	if strings.TrimSpace(host) == "" || strings.TrimSpace(port) == "" {
		return "", "", errors.New("host and port are required")
	}
	if p, err := net.LookupPort("tcp", port); err != nil || p < 1 || p > 65535 {
		if err != nil {
			return "", "", errors.New("port must be numeric 1..65535")
		}
		if p < 1 || p > 65535 {
			return "", "", errors.New("port must be numeric 1..65535")
		}
	}
	return host, port, nil
}

func containsFold(list []string, want string) bool {
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), strings.TrimSpace(want)) {
			return true
		}
	}
	return false
}
