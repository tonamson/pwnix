package oast

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

type OASTMode string

const (
	OASTDisabled  OASTMode = "disabled"
	OASTOnionOnly OASTMode = "onion_only"
)

var (
	ErrOASTDisabled            = errors.New("oast: disabled by anonymity policy")
	ErrOASTPolicyNotConfigured = errors.New("oast: anonymity policy not configured")
	ErrOASTCleartext           = errors.New("oast: cleartext endpoint rejected")
)

// AnonymousPolicy makes the existing OAST service Tor-only. It is applied once
// at process startup; until it is applied, registration and polling fail closed
// when AnonymousRequired is set.
type AnonymousPolicy struct {
	Mode         OASTMode
	TorResolver  func(ctx context.Context, host string) ([]net.IP, error)
	TorTransport http.RoundTripper
}

func validV3Onion(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if !strings.HasSuffix(host, ".onion") {
		return false
	}
	label := strings.TrimSuffix(host, ".onion")
	if len(label) != 56 {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		if !(c >= 'a' && c <= 'z') && !(c >= '2' && c <= '7') {
			return false
		}
	}
	return true
}

// ValidateOASTEndpoint enforces the single OAST endpoint policy: disabled
// rejects any configured endpoint; onion_only requires an HTTPS v3 onion URL
// with no userinfo/query/fragment and rejects cleartext and clearnet hosts.
func ValidateOASTEndpoint(mode OASTMode, endpoint string) error {
	endpoint = strings.TrimSpace(endpoint)
	switch mode {
	case OASTDisabled:
		if endpoint != "" {
			return fmt.Errorf("%w: endpoint must be empty when OAST is disabled", ErrOASTDisabled)
		}
		return nil
	case OASTOnionOnly:
		if endpoint == "" {
			return fmt.Errorf("%w: onion_only requires a server URL", ErrOASTPolicyNotConfigured)
		}
		if len(endpoint) > maxServerURLLen || strings.ContainsAny(endpoint, " \t\r\n\x00") {
			return errors.New("oast: invalid onion endpoint")
		}
		u, err := url.Parse(endpoint)
		if err != nil || u.Opaque != "" || u.Host == "" || u.Hostname() == "" {
			return errors.New("oast: invalid onion endpoint")
		}
		if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			return errors.New("oast: onion endpoint must not include userinfo, query or fragment")
		}
		if u.Path != "" && u.Path != "/" {
			return errors.New("oast: onion endpoint must not include a path")
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme == "http" {
			return fmt.Errorf("%w: onion endpoint must use https", ErrOASTCleartext)
		}
		if scheme != "https" {
			return errors.New("oast: onion endpoint must use https")
		}
		host := strings.ToLower(u.Hostname())
		if host == "localhost" || strings.HasSuffix(host, ".localhost") || net.ParseIP(host) != nil {
			return errors.New("oast: onion endpoint must be a v3 onion host")
		}
		if !validV3Onion(host) {
			return errors.New("oast: endpoint host must be a 56-character v3 .onion host")
		}
		if port := u.Port(); port != "" {
			p, perr := strconv.Atoi(port)
			if perr != nil || p < 1 || p > 65535 {
				return errors.New("oast: invalid onion endpoint port")
			}
		}
		return nil
	default:
		return fmt.Errorf("oast: unsupported anonymity mode %q", mode)
	}
}

// ConfigureAnonymous installs the Tor-only OAST policy. Reconfiguring clears
// in-memory sessions so registrations never cross policy boundaries.
func (s *Service) ConfigureAnonymous(p AnonymousPolicy) error {
	if s == nil {
		return fmt.Errorf("%w: service is not configured", ErrUnavailable)
	}
	switch p.Mode {
	case OASTDisabled:
	case OASTOnionOnly:
		if p.TorResolver == nil || p.TorTransport == nil {
			return fmt.Errorf("%w: onion_only requires TorResolver and TorTransport", ErrOASTPolicyNotConfigured)
		}
	default:
		return fmt.Errorf("oast: unsupported anonymity mode %q", p.Mode)
	}
	s.anonymousMu.Lock()
	s.anonymousPolicy = p
	s.anonymousSet = true
	s.anonymousMu.Unlock()
	s.mu.Lock()
	s.sessions = map[string]*session{}
	s.mu.Unlock()
	return nil
}

func (s *Service) anonymous() (AnonymousPolicy, bool) {
	if s == nil {
		return AnonymousPolicy{}, false
	}
	s.anonymousMu.RLock()
	defer s.anonymousMu.RUnlock()
	return s.anonymousPolicy, s.anonymousSet
}

func (s *Service) checkAnonymousGate() (AnonymousPolicy, bool, error) {
	policy, set := s.anonymous()
	if s.AnonymousRequired && !set {
		return AnonymousPolicy{}, false, fmt.Errorf("%w: register or poll denied until anonymity policy is applied", ErrOASTPolicyNotConfigured)
	}
	if set && policy.Mode == OASTDisabled {
		return AnonymousPolicy{}, true, ErrOASTDisabled
	}
	return policy, set, nil
}
