package cveauto

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"pwnix/internal/ratelimit"
)

// Source policy constants and evidence limits for automated CVE research
// (V2 D1b).
const (
	SourceCVEOrg = "cveorg"
	SourceNVD    = "nvd"
	SourceGHSA   = "ghsa"
	SourceKEV    = "kev"
	SourceEPSS   = "epss"
	SourceVendor = "vendor"
	// SourceOSV intentionally absent in v1: bare-CVE OSV requires ecosystem/package.

	EvidencePolicyVersion          = "cve_evidence_v1"
	MaxEvidencePerCVE              = 20
	MaxVendorEvidence              = 8
	MaxEvidenceTextBytes           = 16 * 1024
	MaxEvidenceBundleBytes         = 64 * 1024
	MaxEvidenceMetadataBytes       = 24 * 1024
	MaxEvidenceRawBytes      int64 = 2 << 20
	DefaultEvidenceTTL             = 168 * time.Hour

	maxEvidenceURLLen = 2000

	hostLimiterRPM           = 60
	hostLimiterBurst         = 2
	hostLimiterMaxConcurrent = 1
	maxHostLimiterEntries    = 1024
)

var (
	// ErrPrimarySourceUnavailable indicates neither primary authoritative source
	// (cveorg/nvd) produced fresh evidence.
	ErrPrimarySourceUnavailable = errors.New("cveauto: primary authoritative source unavailable")
	// ErrEvidenceInvalid indicates invalid or unsafe evidence input/configuration.
	ErrEvidenceInvalid = errors.New("cveauto: evidence invalid")
)

// SourcePolicy describes one bounded evidence source policy.
type SourcePolicy struct {
	Key              string
	Primary          bool
	Adapter          string
	TTL              time.Duration
	MaxPerCVE        int
	AllowExploitURLs bool
	TextMediaTypes   []string
}

var defaultTextMediaTypes = []string{"application/json"}
var vendorTextMediaTypes = []string{
	"text/html",
	"application/xhtml+xml",
	"text/plain",
	"text/markdown",
	"text/xml",
	"application/xml",
	"application/json",
}

var sourcePolicyRegistry = map[string]SourcePolicy{
	SourceCVEOrg: {
		Key:              SourceCVEOrg,
		Primary:          true,
		Adapter:          "intel.Service.FetchCVEs",
		TTL:              DefaultEvidenceTTL,
		MaxPerCVE:        1,
		AllowExploitURLs: false,
		TextMediaTypes:   append([]string(nil), defaultTextMediaTypes...),
	},
	SourceNVD: {
		Key:              SourceNVD,
		Primary:          true,
		Adapter:          "intel.Service.NVDWindow",
		TTL:              DefaultEvidenceTTL,
		MaxPerCVE:        1,
		AllowExploitURLs: false,
		TextMediaTypes:   append([]string(nil), defaultTextMediaTypes...),
	},
	SourceGHSA: {
		Key:              SourceGHSA,
		Primary:          false,
		Adapter:          "intel.Service.GHSAAdvisories",
		TTL:              DefaultEvidenceTTL,
		MaxPerCVE:        1,
		AllowExploitURLs: false,
		TextMediaTypes:   append([]string(nil), defaultTextMediaTypes...),
	},
	SourceKEV: {
		Key:              SourceKEV,
		Primary:          false,
		Adapter:          "intel.Service.KEVCatalog",
		TTL:              DefaultEvidenceTTL,
		MaxPerCVE:        1,
		AllowExploitURLs: false,
		TextMediaTypes:   append([]string(nil), defaultTextMediaTypes...),
	},
	SourceEPSS: {
		Key:              SourceEPSS,
		Primary:          false,
		Adapter:          "intel.Service.EPSSBatch",
		TTL:              DefaultEvidenceTTL,
		MaxPerCVE:        1,
		AllowExploitURLs: false,
		TextMediaTypes:   append([]string(nil), defaultTextMediaTypes...),
	},
	SourceVendor: {
		Key:              SourceVendor,
		Primary:          false,
		Adapter:          "intel.Client.DoRaw",
		TTL:              DefaultEvidenceTTL,
		MaxPerCVE:        MaxVendorEvidence,
		AllowExploitURLs: false,
		TextMediaTypes:   append([]string(nil), vendorTextMediaTypes...),
	},
}

// SourcePolicyFor returns the immutable policy for key.
func SourcePolicyFor(key string) (SourcePolicy, bool) {
	p, ok := sourcePolicyRegistry[key]
	if !ok {
		return SourcePolicy{}, false
	}
	p.TextMediaTypes = append([]string(nil), p.TextMediaTypes...)
	return p, true
}

// SourcePolicies returns all policies in deterministic key order.
func SourcePolicies() []SourcePolicy {
	keys := make([]string, 0, len(sourcePolicyRegistry))
	for k := range sourcePolicyRegistry {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]SourcePolicy, 0, len(keys))
	for _, k := range keys {
		p, _ := SourcePolicyFor(k)
		out = append(out, p)
	}
	return out
}

var structuredSourceOrder = []string{SourceCVEOrg, SourceNVD, SourceGHSA, SourceKEV, SourceEPSS}

// HostLimiterRegistry owns one independent ratelimit.Limiter per normalized
// allowlisted host. The built-in ratelimit.Limiter shares a default bucket, so
// a single limiter would serialize unrelated hosts; this registry bounds the
// number of host buckets and constructs separate 60 rpm / burst 2 / max
// concurrent 1 limiters per host.
type HostLimiterRegistry struct {
	mu       sync.Mutex
	now      func() time.Time
	limiters map[string]*ratelimit.Limiter
	maxHosts int
}

// NewHostLimiterRegistry creates an empty registry using now for token refill
// and waits (nil defaults to time.Now).
func NewHostLimiterRegistry(now func() time.Time) *HostLimiterRegistry {
	if now == nil {
		now = time.Now
	}
	return &HostLimiterRegistry{
		now:      now,
		limiters: map[string]*ratelimit.Limiter{},
		maxHosts: maxHostLimiterEntries,
	}
}

func (r *HostLimiterRegistry) limiterFor(host string) (*ratelimit.Limiter, error) {
	if r == nil {
		return nil, fmt.Errorf("%w: nil host limiter registry", ErrEvidenceInvalid)
	}
	h := normalizeHostString(host)
	if h == "" || !validFetchHostname(h) {
		return nil, fmt.Errorf("%w: invalid rate-limit host", ErrEvidenceInvalid)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.limiters == nil {
		r.limiters = map[string]*ratelimit.Limiter{}
	}
	if existing := r.limiters[h]; existing != nil {
		return existing, nil
	}
	if r.maxHosts > 0 && len(r.limiters) >= r.maxHosts {
		return nil, fmt.Errorf("%w: per-host limiter registry capacity reached", ErrEvidenceInvalid)
	}
	l := ratelimit.New(ratelimit.Settings{
		DefaultRequestsPerMinute: hostLimiterRPM,
		DefaultBurst:             hostLimiterBurst,
		DefaultMaxConcurrent:     hostLimiterMaxConcurrent,
	}, nil, r.now)
	r.limiters[h] = l
	return l, nil
}

// Acquire admits one vendor request for host on behalf of runID and returns an
// idempotent release function. Each normalized host has its own bucket.
func (r *HostLimiterRegistry) Acquire(ctx context.Context, runID, host string) (func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	l, err := r.limiterFor(host)
	if err != nil {
		return nil, err
	}
	h := normalizeHostString(host)
	release, err := l.Acquire(ctx, h, runID)
	if err != nil {
		return nil, err
	}
	return release, nil
}

func normalizeHostString(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimSuffix(s, ".")
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	return s
}

func validFetchHostname(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	for i := 0; i < len(host); i++ {
		ch := host[i]
		if ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' {
			continue
		}
		if ch == '.' || ch == '-' || ch == '_' {
			continue
		}
		return false
	}
	return true
}

func isLoopbackHost(host string) bool {
	h := normalizeHostString(host)
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

type normalizedFetch struct {
	displayURL    string
	urlHash       string
	fetchURL      string
	host          string
	loopbackHatch bool
}

// NormalizeFetchURL validates a vendor URL for production fetching: HTTPS
// only, effective port 443 (explicit port must be absent or 443), no userinfo,
// no IP literal, lowercase scheme/host, fragment/default port stripped, and
// sensitive query parameters removed from the display URL. The URL hash is
// sha256 of the normalized display URL.
func NormalizeFetchURL(raw string) (displayURL, urlHash string, err error) {
	n, err := normalizeFetchURL(raw, false)
	if err != nil {
		return "", "", err
	}
	return n.displayURL, n.urlHash, nil
}

func normalizeFetchURL(raw string, allowLoopbackTest bool) (normalizedFetch, error) {
	var zero normalizedFetch
	if raw == "" || strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, "\r\n\t\x00") {
		return zero, fmt.Errorf("%w: invalid url", ErrEvidenceInvalid)
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Opaque != "" {
		return zero, fmt.Errorf("%w: invalid url", ErrEvidenceInvalid)
	}
	if u.User != nil {
		return zero, fmt.Errorf("%w: url userinfo not allowed", ErrEvidenceInvalid)
	}
	scheme := strings.ToLower(u.Scheme)
	host := normalizeHostString(u.Hostname())
	if host == "" || !validFetchHostname(host) {
		return zero, fmt.Errorf("%w: invalid host", ErrEvidenceInvalid)
	}
	loopback := isLoopbackHost(host)
	testLoop := allowLoopbackTest && loopback
	if net.ParseIP(host) != nil && !testLoop {
		return zero, fmt.Errorf("%w: ip literal host not allowed", ErrEvidenceInvalid)
	}
	if scheme != "https" && !(scheme == "http" && testLoop) {
		return zero, fmt.Errorf("%w: https required", ErrEvidenceInvalid)
	}
	portStr := u.Port()
	if portStr != "" {
		p, perr := strconv.Atoi(portStr)
		if perr != nil || p < 1 || p > 65535 {
			return zero, fmt.Errorf("%w: invalid port", ErrEvidenceInvalid)
		}
	}
	keepPort := testLoop && portStr != ""
	if scheme == "https" && portStr == "443" {
		keepPort = false
	}
	if !testLoop && scheme == "https" && portStr != "" && portStr != "443" {
		return zero, fmt.Errorf("%w: port %s not allowed (443 required)", ErrEvidenceInvalid, portStr)
	}
	hostPort := host
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		hostPort = "[" + host + "]"
	}
	if keepPort {
		hostPort = net.JoinHostPort(host, portStr)
	}

	displayClone := *u
	displayClone.Scheme = scheme
	displayClone.Host = hostPort
	displayClone.User = nil
	displayClone.Fragment = ""
	displayClone.RawFragment = ""
	q := displayClone.Query()
	for k := range q {
		if sensitiveQueryKey(k) {
			q.Del(k)
		}
	}
	displayClone.RawQuery = q.Encode()
	display := displayClone.String()
	if display == "" || len(display) > maxEvidenceURLLen {
		return zero, fmt.Errorf("%w: url too long", ErrEvidenceInvalid)
	}

	fetchClone := *u
	fetchClone.Scheme = scheme
	fetchClone.Host = hostPort
	fetchClone.User = nil
	fetchClone.Fragment = ""
	fetchClone.RawFragment = ""
	fetchURL := fetchClone.String()
	sum := sha256.Sum256([]byte(display))
	return normalizedFetch{
		displayURL:    display,
		urlHash:       hex.EncodeToString(sum[:]),
		fetchURL:      fetchURL,
		host:          host,
		loopbackHatch: testLoop,
	}, nil
}

func sensitiveQueryKey(key string) bool {
	l := strings.ToLower(strings.TrimSpace(key))
	if l == "" {
		return false
	}
	for _, needle := range []string{
		"token", "secret", "password", "passwd", "pwd", "apikey", "api_key",
		"api-key", "key", "auth", "session", "cookie", "credential", "sig",
		"signature",
	} {
		if strings.Contains(l, needle) {
			return true
		}
	}
	return false
}

func normalizeAllowlist(entries []string) []string {
	out := make([]string, 0, len(entries))
	seen := map[string]bool{}
	for _, raw := range entries {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "*") {
			// Wildcards (including "*") are never accepted in the research allowlist.
			continue
		}
		if strings.Contains(entry, "://") {
			u, err := url.Parse(entry)
			if err != nil || u.Hostname() == "" {
				continue
			}
			entry = u.Hostname()
		}
		if i := strings.IndexAny(entry, "/?#"); i >= 0 {
			entry = entry[:i]
		}
		if host, port, err := net.SplitHostPort(entry); err == nil {
			if _, perr := strconv.Atoi(port); perr == nil {
				entry = host
			}
		}
		entry = normalizeHostString(strings.TrimPrefix(entry, "."))
		if entry == "" || !validFetchHostname(entry) || seen[entry] {
			continue
		}
		seen[entry] = true
		out = append(out, entry)
	}
	return out
}

func normalizeLoopbackReferenceDisplay(raw string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !u.IsAbs() || u.Opaque != "" || u.User != nil {
		return "", false
	}
	if !strings.EqualFold(u.Scheme, "http") {
		return "", false
	}
	host := normalizeHostString(u.Hostname())
	if !isLoopbackHost(host) || !validFetchHostname(host) {
		return "", false
	}
	portStr := u.Port()
	if portStr != "" {
		p, perr := strconv.Atoi(portStr)
		if perr != nil || p < 1 || p > 65535 {
			return "", false
		}
	}
	hostPort := host
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		hostPort = "[" + host + "]"
	}
	if portStr != "" {
		hostPort = net.JoinHostPort(host, portStr)
	}
	clean := *u
	clean.Scheme = "http"
	clean.Host = hostPort
	clean.User = nil
	clean.Fragment = ""
	clean.RawFragment = ""
	q := clean.Query()
	for k := range q {
		if sensitiveQueryKey(k) {
			q.Del(k)
		}
	}
	clean.RawQuery = q.Encode()
	display := clean.String()
	if display == "" || len(display) > maxEvidenceURLLen {
		return "", false
	}
	return display, true
}

func hostInAllowlist(host string, allow []string) bool {
	h := normalizeHostString(host)
	if h == "" {
		return false
	}
	for _, raw := range allow {
		a := normalizeHostString(raw)
		if a == "" || a == "*" || strings.Contains(a, "*") {
			continue
		}
		if h == a {
			return true
		}
		if strings.Contains(a, ".") && net.ParseIP(h) == nil && net.ParseIP(a) == nil && strings.HasSuffix(h, "."+a) {
			return true
		}
	}
	return false
}
