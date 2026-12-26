package identitytarget

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"pwnix/internal/domain"
)

var ErrInvalidIdentityTarget = errors.New("identitytarget: invalid assigned identity target")

// ValidateIdentityTarget enforces the M10 assigned_sandbox identity rules on an
// operator-assigned identity platform target.
func ValidateIdentityTarget(t domain.AssignedPlatformTarget, eng domain.Engagement) error {
	if t.Platform != "identity" {
		return fmt.Errorf("%w: platform must be identity", ErrInvalidIdentityTarget)
	}
	if t.TargetMode != domain.TargetModeAssignedSandbox {
		return fmt.Errorf("%w: target mode must be assigned_sandbox", ErrInvalidIdentityTarget)
	}
	if _, err := domain.ParseTargetMode(string(t.TargetMode)); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidIdentityTarget, err)
	}
	switch strings.ToLower(strings.TrimSpace(t.ProviderKind)) {
	case "entra", "okta", "google":
	default:
		return fmt.Errorf("%w: provider_kind must be entra|okta|google", ErrInvalidIdentityTarget)
	}
	if strings.TrimSpace(t.TenantID) == "" {
		return fmt.Errorf("%w: tenant_id is required", ErrInvalidIdentityTarget)
	}
	if strings.TrimSpace(t.CredentialRef) == "" {
		return fmt.Errorf("%w: credential_ref is required", ErrInvalidIdentityTarget)
	}
	if strings.TrimSpace(t.AssignedBy) == "" || strings.TrimSpace(t.AuthorizationNote) == "" {
		return fmt.Errorf("%w: assigned_by and authorization_note are required", ErrInvalidIdentityTarget)
	}
	if eng.ID == "" || eng.ID != t.EngagementID {
		return fmt.Errorf("%w: engagement mismatch", ErrInvalidIdentityTarget)
	}
	if eng.Status != domain.EngagementActive {
		return fmt.Errorf("%w: engagement is not active", ErrInvalidIdentityTarget)
	}
	if err := ValidateAllowedHosts(t.AllowedHosts); err != nil {
		return err
	}
	if err := ValidateEndpoint(t.Endpoint, t.AllowedHosts); err != nil {
		return err
	}
	return nil
}

// ResolveBaseURL returns the normalized base URL without a trailing slash.
func ResolveBaseURL(t domain.AssignedPlatformTarget) (string, error) {
	if err := ValidateEndpoint(t.Endpoint, t.AllowedHosts); err != nil {
		return "", err
	}
	u, err := url.Parse(strings.TrimSpace(t.Endpoint))
	if err != nil {
		return "", fmt.Errorf("%w: endpoint: %v", ErrInvalidIdentityTarget, err)
	}
	u.Path = strings.TrimRight(u.Path, "/")
	return u.String(), nil
}

// ValidateAllowedHosts validates host-only allowlist entries. A single leading
// dot denotes an explicit suffix match; wildcards and empty entries are
// rejected.
func ValidateAllowedHosts(allowedHosts []string) error {
	if len(allowedHosts) == 0 {
		return fmt.Errorf("%w: allowed_hosts is required", ErrInvalidIdentityTarget)
	}
	for _, raw := range allowedHosts {
		entry := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if entry == "" || strings.Contains(entry, "*") || strings.ContainsAny(entry, "/:@? #\t\r\n") {
			return fmt.Errorf("%w: invalid allowed host entry %q", ErrInvalidIdentityTarget, raw)
		}
		if strings.HasPrefix(entry, ".") {
			base := strings.TrimPrefix(entry, ".")
			if base == "" || strings.HasPrefix(base, ".") {
				return fmt.Errorf("%w: invalid suffix entry %q", ErrInvalidIdentityTarget, raw)
			}
			continue
		}
		if strings.Contains(entry, "..") {
			return fmt.Errorf("%w: invalid allowed host entry %q", ErrInvalidIdentityTarget, raw)
		}
	}
	return nil
}

// ValidateEndpoint requires an HTTPS URL with no userinfo, query, fragment or
// path traversal, whose host matches the explicit allowlist case-insensitively
// (trailing dot ignored). Path segments are limited to safe characters.
func ValidateEndpoint(rawURL string, allowedHosts []string) error {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return fmt.Errorf("%w: endpoint is required", ErrInvalidIdentityTarget)
	}
	if strings.ContainsAny(rawURL, " \t\r\n") || strings.Contains(rawURL, "..") {
		return fmt.Errorf("%w: endpoint contains unsafe characters or traversal", ErrInvalidIdentityTarget)
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("%w: endpoint: %v", ErrInvalidIdentityTarget, err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("%w: endpoint must use https", ErrInvalidIdentityTarget)
	}
	if u.User != nil {
		return fmt.Errorf("%w: endpoint must not contain userinfo", ErrInvalidIdentityTarget)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%w: endpoint must not contain query or fragment", ErrInvalidIdentityTarget)
	}
	if u.Host == "" {
		return fmt.Errorf("%w: endpoint host is required", ErrInvalidIdentityTarget)
	}
	if port := u.Port(); port != "" {
		if _, err := net.LookupPort("tcp", port); err != nil {
			return fmt.Errorf("%w: endpoint port is invalid", ErrInvalidIdentityTarget)
		}
	}
	if err := ValidateAllowedHosts(allowedHosts); err != nil {
		return err
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" || !hostAllowed(host, allowedHosts) {
		return fmt.Errorf("%w: host %q is not in allowed_hosts", ErrInvalidIdentityTarget, host)
	}
	if u.Path != "" && u.Path != "/" {
		for _, seg := range strings.Split(strings.TrimPrefix(u.Path, "/"), "/") {
			if seg == "" || seg == "." || seg == ".." {
				return fmt.Errorf("%w: endpoint path contains unsafe segment", ErrInvalidIdentityTarget)
			}
		}
	}
	return nil
}

func hostAllowed(host string, allowedHosts []string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, raw := range allowedHosts {
		entry := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if strings.HasPrefix(entry, ".") {
			if strings.HasSuffix(host, entry) && len(host) > len(entry) {
				return true
			}
			continue
		}
		if host == entry {
			return true
		}
	}
	return false
}
