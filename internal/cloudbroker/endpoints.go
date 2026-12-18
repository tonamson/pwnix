package cloudbroker

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"rtresearch/internal/domain"
)

const maxEndpointLen = 2048

// Default official provider endpoints used when the operator settings do not
// override the provider allowlist.
var defaultProviderEndpoints = map[domain.CloudProvider]string{
	domain.CloudProviderAWS:   "https://sts.amazonaws.com",
	domain.CloudProviderAzure: "https://management.azure.com",
	domain.CloudProviderGCP:   "https://cloudresourcemanager.googleapis.com",
}

// Default official provider host allowlists. Entries are hostnames or
// leading-wildcard suffixes (exact or suffix match). AWS covers sts/iam/ec2/s3
// plus regional amazonaws.com hosts; Azure covers management/login/graph; GCP
// covers googleapis and accounts hosts.
var defaultProviderEndpointAllowlist = map[domain.CloudProvider][]string{
	domain.CloudProviderAWS: {
		"amazonaws.com",
		"*.amazonaws.com",
		"amazonaws.com.cn",
		"*.amazonaws.com.cn",
	},
	domain.CloudProviderAzure: {
		"management.azure.com",
		"login.microsoftonline.com",
		"graph.microsoft.com",
	},
	domain.CloudProviderGCP: {
		"googleapis.com",
		"*.googleapis.com",
		"accounts.google.com",
	},
}

var nonPublicIPNets = func() []*net.IPNet {
	cidrs := []string{
		"0.0.0.0/8",       // "this network" / unspecified range
		"100.64.0.0/10",   // carrier-grade NAT
		"192.0.0.0/24",    // IETF protocol assignments
		"192.0.2.0/24",    // TEST-NET-1
		"198.18.0.0/15",   // benchmarking
		"198.51.100.0/24", // TEST-NET-2
		"203.0.113.0/24",  // TEST-NET-3
		"240.0.0.0/4",     // reserved
		"2001:db8::/32",   // documentation IPv6
	}
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, cidr := range cidrs {
		if _, network, err := net.ParseCIDR(cidr); err == nil {
			out = append(out, network)
		}
	}
	return out
}()

type parsedEndpoint struct {
	raw         string
	scheme      string
	hostLower   string
	port        string
	ip          net.IP
	hostUnsafe  bool
	schemeHTTPS bool
}

func parseEndpointURL(raw string) (*parsedEndpoint, error) {
	if raw == "" || len(raw) > maxEndpointLen {
		return nil, ErrEndpointDenied
	}
	if strings.TrimSpace(raw) != raw {
		return nil, ErrEndpointDenied
	}
	for _, r := range raw {
		if r <= 0x20 || r == 0x7f {
			return nil, ErrEndpointDenied
		}
	}
	if strings.ContainsAny(raw, "\\") || strings.Contains(raw, "@") {
		return nil, ErrEndpointDenied
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Opaque != "" {
		return nil, ErrEndpointDenied
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return nil, ErrEndpointDenied
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(raw, "?#") {
		return nil, ErrEndpointDenied
	}
	if u.Path != "" && u.Path != "/" {
		return nil, ErrEndpointDenied
	}
	if escaped := u.EscapedPath(); escaped != "" && escaped != "/" {
		return nil, ErrEndpointDenied
	}
	if strings.Contains(u.Path, "..") {
		return nil, ErrEndpointDenied
	}
	if u.Host == "" || strings.Contains(u.Host, "%") {
		return nil, ErrEndpointDenied
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || len(host) > 253 || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return nil, ErrEndpointDenied
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return nil, ErrEndpointDenied
		}
	}
	var ip net.IP
	if parsed := net.ParseIP(host); parsed != nil {
		ip = parsed
	} else {
		if !validHostname(host) {
			return nil, ErrEndpointDenied
		}
		// Reject non-canonical numeric host aliases (127.1, 0x7f.1,
		// 0177.0.0.1, 2130706433) outright: they look like DNS labels but are
		// interpreted as loopback/private IPv4 literals by many HTTP stacks.
		if numericHostAlias(host) {
			return nil, ErrEndpointDenied
		}
	}
	ep := &parsedEndpoint{
		raw:         raw,
		scheme:      scheme,
		hostLower:   host,
		port:        port,
		ip:          ip,
		hostUnsafe:  endpointHostIsNonPublic(host, ip),
		schemeHTTPS: scheme == "https",
	}
	return ep, nil
}

// numericHostAlias reports whether every dot-separated label is a decimal or
// 0x-hex numeric token (for example 127.1, 0x7f.1, 0177.0.0.1). Such hosts
// are never valid public DNS names and are rejected as endpoint hosts.
func numericHostAlias(host string) bool {
	labels := strings.Split(host, ".")
	if len(labels) == 0 {
		return false
	}
	for _, label := range labels {
		if label == "" {
			return false
		}
		if strings.HasPrefix(label, "0x") || strings.HasPrefix(label, "0X") {
			hex := label[2:]
			if hex == "" {
				return false
			}
			for _, r := range hex {
				if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F') {
					continue
				}
				return false
			}
			continue
		}
		for _, r := range label {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return true
}

func validHostname(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
				continue
			}
			return false
		}
	}
	return true
}

func endpointPort(ep *parsedEndpoint) string {
	if ep.port != "" {
		return ep.port
	}
	if ep.scheme == "https" {
		return "443"
	}
	return "80"
}

func endpointHostIsNonPublic(host string, ip net.IP) bool {
	if ip != nil {
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() ||
			ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
			ip.IsUnspecified() || ip.IsMulticast() {
			return true
		}
		for _, network := range nonPublicIPNets {
			if network.Contains(ip) {
				return true
			}
		}
		return false
	}
	if host == "localhost" || host == "metadata" || host == "metadata.google.internal" ||
		host == "host.docker.internal" {
		return true
	}
	for _, suffix := range []string{".localhost", ".local", ".internal", ".localdomain", ".lan", ".corp", ".home.arpa"} {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	// Single-label hostnames are internal/container-local names, never public
	// provider endpoints.
	if !strings.Contains(host, ".") {
		return true
	}
	return false
}

func parseEndpointAllowlist(settings *domain.CloudSettings) (map[string][]string, error) {
	if settings == nil {
		return map[string][]string{}, nil
	}
	raw := strings.TrimSpace(string(settings.EndpointAllowlistJSON))
	if raw == "" || raw == "null" {
		return map[string][]string{}, nil
	}
	if err := domain.ValidateEndpointAllowlistJSON([]byte(raw)); err != nil {
		return nil, ErrEndpointDenied
	}
	var out map[string][]string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, ErrEndpointDenied
	}
	if out == nil {
		out = map[string][]string{}
	}
	return out, nil
}

func providerEndpointAllowlist(provider domain.CloudProvider, settings *domain.CloudSettings) ([]string, bool, error) {
	configured, err := parseEndpointAllowlist(settings)
	if err != nil {
		return nil, false, err
	}
	if entries, ok := configured[string(provider)]; ok {
		copied := append([]string(nil), entries...)
		return copied, true, nil
	}
	return append([]string(nil), defaultProviderEndpointAllowlist[provider]...), false, nil
}

func hostMatchesSuffix(host, suffix string) bool {
	return host == suffix || strings.HasSuffix(host, "."+suffix)
}

func matchesAllowlistEntry(entry string, ep *parsedEndpoint) bool {
	if entry == "" || ep == nil {
		return false
	}
	lower := strings.ToLower(entry)
	if strings.Contains(lower, "://") {
		entryEP, err := parseEndpointURL(entry)
		if err != nil {
			return false
		}
		if entryEP.scheme != ep.scheme || entryEP.hostLower != ep.hostLower {
			return false
		}
		return endpointPort(entryEP) == endpointPort(ep)
	}
	if strings.ContainsAny(lower, " \t\r\n/?#@\\") {
		return false
	}
	if strings.HasPrefix(lower, "*.") {
		suffix := lower[2:]
		if suffix == "" || strings.Contains(suffix, "*") {
			return false
		}
		return ep.hostLower != suffix && strings.HasSuffix(ep.hostLower, "."+suffix)
	}
	if strings.Contains(lower, "*") {
		return false
	}
	entryHost := lower
	entryPort := ""
	if h, p, err := net.SplitHostPort(lower); err == nil {
		entryHost, entryPort = strings.ToLower(h), p
	} else if strings.HasPrefix(lower, "[") && strings.HasSuffix(lower, "]") {
		entryHost = strings.TrimSuffix(strings.TrimPrefix(lower, "["), "]")
	}
	if entryPort != "" {
		if ep.port != entryPort {
			return false
		}
	}
	if ip := net.ParseIP(entryHost); ip != nil {
		return ep.hostLower == entryHost || (ep.ip != nil && ep.ip.Equal(ip))
	}
	if strings.HasPrefix(entryHost, ".") {
		suffix := strings.TrimPrefix(entryHost, ".")
		return suffix != "" && hostMatchesSuffix(ep.hostLower, suffix)
	}
	if entryHost == "" {
		return false
	}
	return hostMatchesSuffix(ep.hostLower, entryHost)
}

func matchesAnyAllowlistEntry(entries []string, ep *parsedEndpoint) bool {
	for _, entry := range entries {
		if matchesAllowlistEntry(entry, ep) {
			return true
		}
	}
	return false
}

func engagementHasLabCloudProfile(ctx context.Context, b *Broker, engagementID string) bool {
	if b == nil || b.Store == nil || engagementID == "" {
		return false
	}
	policy, err := b.Store.GetEngagementPolicy(ctx, engagementID)
	if err != nil || policy == nil {
		return false
	}
	for _, profile := range policy.LabProfiles {
		if profile == string(domain.LabProfileCloud) {
			return true
		}
	}
	return false
}

func validateEndpointWithSettings(ctx context.Context, b *Broker, engagementID string, provider domain.CloudProvider, endpoint string, settings *domain.CloudSettings) (bool, error) {
	if !provider.Valid() || settings == nil || validateRequiredField("engagement_id", engagementID, maxIDFieldLen) != nil {
		return false, ErrEndpointDenied
	}
	ep, err := parseEndpointURL(endpoint)
	if err != nil {
		return false, ErrEndpointDenied
	}
	entries, explicit, err := providerEndpointAllowlist(provider, settings)
	if err != nil {
		return false, ErrEndpointDenied
	}
	if !matchesAnyAllowlistEntry(entries, ep) {
		return false, ErrEndpointDenied
	}
	insecure := !ep.schemeHTTPS || ep.hostUnsafe
	if !insecure {
		return false, nil
	}
	// Insecure/private/loopback/link-local/metadata endpoints require the full
	// lab-cloud opt-in: deployment flag, cloud_settings lab_cloud_enabled and
	// allow_insecure_lab_endpoints, an explicit settings allowlist entry, and
	// the engagement lab-cloud profile.
	if b == nil || !b.AllowInsecureLabEndpoints ||
		!settings.LabCloudEnabled || !settings.AllowInsecureLabEndpoints {
		return false, ErrEndpointDenied
	}
	if !explicit {
		return false, ErrEndpointDenied
	}
	if !engagementHasLabCloudProfile(ctx, b, engagementID) {
		return false, ErrEndpointDenied
	}
	return true, nil
}

func resolveEndpointForProvider(provider domain.CloudProvider, settings *domain.CloudSettings) (string, error) {
	if !provider.Valid() || settings == nil {
		return "", ErrEndpointDenied
	}
	entries, explicit, err := providerEndpointAllowlist(provider, settings)
	if err != nil {
		return "", ErrEndpointDenied
	}
	if !explicit {
		endpoint, ok := defaultProviderEndpoints[provider]
		if !ok || endpoint == "" {
			return "", ErrEndpointDenied
		}
		return endpoint, nil
	}
	if len(entries) == 0 {
		return "", ErrEndpointDenied
	}
	if defaultEndpoint, ok := defaultProviderEndpoints[provider]; ok && defaultEndpoint != "" {
		if defaultEP, err := parseEndpointURL(defaultEndpoint); err == nil && matchesAnyAllowlistEntry(entries, defaultEP) {
			return defaultEndpoint, nil
		}
	}
	for _, entry := range entries {
		if !strings.Contains(entry, "://") {
			continue
		}
		if _, err := parseEndpointURL(entry); err == nil {
			return entry, nil
		}
	}
	for _, entry := range entries {
		if strings.Contains(entry, "*") || strings.Contains(entry, "://") || strings.HasPrefix(entry, ".") {
			continue
		}
		candidate := "https://" + entry
		if _, err := parseEndpointURL(candidate); err == nil {
			return candidate, nil
		}
	}
	return "", ErrEndpointDenied
}

// ValidateEndpoint validates an endpoint for a provider against cloud settings
// and engagement lab-cloud policy. It performs no network I/O.
func (b *Broker) ValidateEndpoint(ctx context.Context, engagementID string, provider domain.CloudProvider, endpoint string) error {
	if b == nil || b.Store == nil {
		return ErrEndpointDenied
	}
	if err := validateRequiredField("engagement_id", engagementID, maxIDFieldLen); err != nil {
		return ErrEndpointDenied
	}
	if !provider.Valid() {
		return ErrEndpointDenied
	}
	settings, err := b.Store.GetCloudSettings(ctx)
	if err != nil || settings == nil {
		return fmt.Errorf("%w: cloud settings unavailable", ErrEndpointDenied)
	}
	_, err = validateEndpointWithSettings(ctx, b, engagementID, provider, endpoint, settings)
	if err != nil {
		return fmt.Errorf("%w: endpoint is not allowed", ErrEndpointDenied)
	}
	return nil
}

// ResolveEndpoint resolves the single provider endpoint from cloud settings
// allowlist or the documented provider default, validating it. It performs no
// network I/O.
func (b *Broker) ResolveEndpoint(ctx context.Context, engagementID string, provider domain.CloudProvider) (string, error) {
	if b == nil || b.Store == nil {
		return "", ErrEndpointDenied
	}
	if err := validateRequiredField("engagement_id", engagementID, maxIDFieldLen); err != nil {
		return "", ErrEndpointDenied
	}
	if !provider.Valid() {
		return "", ErrEndpointDenied
	}
	settings, err := b.Store.GetCloudSettings(ctx)
	if err != nil || settings == nil {
		return "", fmt.Errorf("%w: cloud settings unavailable", ErrEndpointDenied)
	}
	endpoint, err := resolveEndpointForProvider(provider, settings)
	if err != nil {
		return "", fmt.Errorf("%w: no allowed endpoint for provider", ErrEndpointDenied)
	}
	if _, err := validateEndpointWithSettings(ctx, b, engagementID, provider, endpoint, settings); err != nil {
		return "", fmt.Errorf("%w: endpoint is not allowed", ErrEndpointDenied)
	}
	return endpoint, nil
}
