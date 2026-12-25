package toolexec

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/scope"
	"pwnix/internal/toolcatalog"
)

// isReconGatewayManifest reports whether manifest is one of the M8 gateway
// recon manifests (dnsx multi-domain, dns_axfr nameserver zone transfer).
func isReconGatewayManifest(manifest toolcatalog.Manifest) bool {
	return manifest.Name == "dnsx" || manifest.Name == "dns_axfr"
}

// passiveSourceForManifest returns the exact passive-source token for M8
// passive recon tools (the sandbox tool name), or "" for other tools.
func passiveSourceForManifest(manifest toolcatalog.Manifest) string {
	switch manifest.Name {
	case "subfinder", "gau", "dnsx":
		return manifest.Name
	}
	return ""
}

// reconGatewayPlan validates the M8 recon gateway targets/ports/protocols and
// segment binding. It is generic over dnsx (multi-domain UDP/TCP port 53) and
// dns_axfr (single nameserver IP TCP port 53 with an explicit port-53 domain
// rule). A missing segment fails closed gateway_segment_required; a
// multi-target plan against a controller without multi-target support fails
// closed multi_target_gateway_unsupported. ctrl is used only for that
// capability check.
func reconGatewayPlan(manifest toolcatalog.Manifest, matcher *scope.Matcher, argsObj map[string]any, req ExecuteRequest, ctrl GatewayController) (targets []string, ports []int, protocols []string, segmentID string, err error) {
	segmentID = strings.TrimSpace(req.SegmentID)
	if segmentID == "" {
		return nil, nil, nil, "", errors.New("gateway_segment_required: gateway requires a verified segment")
	}
	if matcher == nil {
		return nil, nil, nil, "", fmt.Errorf("%w: empty scope: fail closed", ErrScopeDenied)
	}
	switch manifest.Name {
	case "dnsx":
		domains, derr := reconArgsStringList(argsObj, "domains")
		if derr != nil {
			return nil, nil, nil, "", derr
		}
		if len(domains) < 1 || len(domains) > 50 {
			return nil, nil, nil, "", fmt.Errorf("dnsx requires between 1 and 50 domains; got %d", len(domains))
		}
		seen := map[string]bool{}
		checked := make([]string, 0, len(domains))
		for _, raw := range domains {
			domain := strings.TrimSpace(raw)
			if domain == "" {
				return nil, nil, nil, "", fmt.Errorf("%w: empty dnsx domain", ErrScopeDenied)
			}
			match := matcher.CheckHostAnyPort(domain)
			if !match.Allowed {
				return nil, nil, nil, "", fmt.Errorf("%w: dnsx domain %q: %s", ErrScopeDenied, domain, match.Reason)
			}
			if seen[domain] {
				continue
			}
			seen[domain] = true
			checked = append(checked, domain)
		}
		sort.Strings(checked)
		targets = checked
		ports = []int{53}
		protocols = []string{"tcp", "udp"}
	case "dns_axfr":
		domain, derr := reconArgsString(argsObj, "domain")
		if derr != nil {
			return nil, nil, nil, "", fmt.Errorf("%w: %v", ErrScopeDenied, derr)
		}
		nameserver, derr := reconArgsString(argsObj, "nameserver")
		if derr != nil {
			return nil, nil, nil, "", fmt.Errorf("%w: %v", ErrScopeDenied, derr)
		}
		addr, perr := netip.ParseAddr(nameserver)
		if perr != nil || !addr.IsValid() || addr.Zone() != "" {
			return nil, nil, nil, "", fmt.Errorf("%w: dns_axfr nameserver must be an IP literal", ErrScopeDenied)
		}
		ns := addr.Unmap().String()
		if err := reconDomainExplicitPortAllowed(matcher, req.ScopeRules, domain, 53); err != nil {
			return nil, nil, nil, "", err
		}
		match := matcher.CheckHost(ns, 53)
		if !match.Allowed {
			return nil, nil, nil, "", fmt.Errorf("%w: dns_axfr nameserver %q port 53: %s", ErrScopeDenied, ns, match.Reason)
		}
		targets = []string{ns}
		ports = []int{53}
		protocols = []string{"tcp"}
	default:
		return nil, nil, nil, "", fmt.Errorf("toolexec: %s is not an M8 recon gateway manifest", manifest.Name)
	}
	if len(targets) > 1 {
		if _, ok := ctrl.(GatewayTargetsController); !ok {
			return nil, nil, nil, "", errors.New("multi_target_gateway_unsupported: gateway controller does not support multi-target plans")
		}
	}
	return targets, ports, protocols, segmentID, nil
}

// reconDomainExplicitPortAllowed requires an explicit include scope rule that
// matches domain with explicit Ports containing port, honors global port rules
// and exclusions (checked through CheckHost), and rejects an empty matcher.
func reconDomainExplicitPortAllowed(matcher *scope.Matcher, scopeRules []domain.ScopeRule, domainName string, port int) error {
	anyPort := matcher.CheckHostAnyPort(domainName)
	if !anyPort.Allowed {
		return fmt.Errorf("%w: dns_axfr domain %q: %s", ErrScopeDenied, domainName, anyPort.Reason)
	}
	target, err := parseGatewayTarget(domainName)
	if err != nil {
		return fmt.Errorf("%w: dns_axfr domain %q: %v", ErrScopeDenied, domainName, err)
	}
	explicit := false
	for _, rule := range scopeRules {
		if rule.Type != domain.ScopeDomain && rule.Type != domain.ScopeWildcard {
			continue
		}
		if strings.TrimSpace(rule.Ports) == "" {
			continue
		}
		rulePorts, perr := parsePortSet(strings.TrimSpace(rule.Ports))
		if perr != nil {
			continue
		}
		hasPort := false
		for _, p := range rulePorts {
			if p == port {
				hasPort = true
				break
			}
		}
		if !hasPort {
			continue
		}
		matched, merr := scopeIncludeMatchesRule(rule, rulePorts, target)
		if merr == nil && matched {
			explicit = true
			break
		}
	}
	if !explicit {
		return fmt.Errorf("%w: dns_axfr domain %q requires an explicit include scope rule with port %d", ErrScopeDenied, domainName, port)
	}
	if portMatch := matcher.CheckHost(domainName, port); !portMatch.Allowed {
		return fmt.Errorf("%w: dns_axfr domain %q port %d: %s", ErrScopeDenied, domainName, port, portMatch.Reason)
	}
	return nil
}

// resolveSoleGatewaySegment resolves the engagement's single unambiguous
// segment when the worker did not supply req.SegmentID. Zero or multiple
// segments fail closed gateway_segment_required.
func (e *Executor) resolveSoleGatewaySegment(ctx context.Context, engagementID string) (string, error) {
	if e.Store == nil {
		return "", errors.New("gateway_segment_required: store is unavailable to resolve a segment")
	}
	segments, err := e.Store.ListSegmentsByEngagement(ctx, engagementID)
	if err != nil {
		return "", fmt.Errorf("gateway_segment_required: load engagement segments: %w", err)
	}
	if len(segments) != 1 {
		return "", fmt.Errorf("gateway_segment_required: engagement has %d segments; segment_id is required", len(segments))
	}
	return segments[0].ID, nil
}
