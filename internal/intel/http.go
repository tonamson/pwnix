package intel

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	defaultMaxBytes     int64 = 2 << 20 // 2 MiB
	defaultMaxRedirects       = 3
	defaultTimeout            = 20 * time.Second
	defaultUserAgent          = "pwnix-intel/1.0"
	maxErrorSnippet           = 500
	rawErrorReadLimit         = 1024
)

var (
	// ErrBlocked indicates a request was rejected by the SSRF/allowlist guard.
	ErrBlocked = errors.New("intel: request blocked")
	// ErrBodyTooLarge indicates the response exceeded Client.MaxBytes.
	ErrBodyTooLarge = errors.New("intel: response body too large")
	// ErrTooManyRedirects indicates the redirect chain exceeded Client.MaxRedirects.
	ErrTooManyRedirects = errors.New("intel: too many redirects")
	// ErrInvalidJSON indicates the response was not a single well-formed JSON value.
	ErrInvalidJSON = errors.New("intel: invalid JSON response")
)

// Resolver resolves a hostname to candidate IP addresses. net.DefaultResolver
// satisfies this interface and is used when Client.Resolver is nil.
type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// RequestOptions carries request headers and API key material. APIKey is sent
// only in the configured header (never in the URL or logs) and is redacted
// from any error text. Headers must not contain CR/LF or override Host.
type RequestOptions struct {
	Headers      map[string]string
	APIKey       string
	APIKeyHeader string
	APIKeyPrefix string
}

// Client is the safe HTTP client used for all intel source calls.
//
// Zero values select safe defaults: 20s timeout, 2 MiB body cap, at most 3
// redirects, TLS verification enabled, HTTPS required, and private/loopback/
// link-local/metadata addresses rejected.
//
// AllowHTTP and AllowPrivateHosts are explicit test-only escape hatches. They
// default off so production behavior always requires HTTPS and public IPs.
// AllowPrivateHosts lists hostnames/IPs (exact or subdomain suffix) permitted
// to resolve to private/loopback/link-local addresses; tests using httptest on
// 127.0.0.1 must also set AllowHTTP and include the host in the request
// allowlist.
type Client struct {
	HTTP *http.Client
	// Resolver is used for hostname validation; defaults to net.DefaultResolver.
	Resolver Resolver
	// Now is used when parsing HTTP-date Retry-After values; defaults to time.Now.
	Now          func() time.Time
	MaxBytes     int64
	MaxRedirects int
	UserAgent    string

	// AllowHTTP permits plain http:// URLs. Test-only; keep false in production.
	AllowHTTP bool
	// AllowPrivateHosts permits these hosts to resolve to private/loopback/
	// link-local/metadata IPs. Test-only; keep empty in production.
	AllowPrivateHosts []string
	// AllowedPorts, when non-empty, restricts requests to the listed effective
	// ports (default 443 for https, 80 for http) on the initial request and
	// every redirect hop. Nil/empty preserves existing behavior.
	AllowedPorts []int
}

// HTTPError is returned for non-2xx HTTP responses. Body is a sanitized
// snippet capped at 500 bytes; RetryAfter is parsed from the Retry-After
// header (seconds or HTTP-date form) and is zero when absent/unparseable.
type HTTPError struct {
	StatusCode int
	RetryAfter time.Duration
	Body       string
	URL        string
}

func (e *HTTPError) Error() string {
	msg := fmt.Sprintf("intel: http %d", e.StatusCode)
	if e.URL != "" {
		msg += " from " + e.URL
	}
	if e.RetryAfter > 0 {
		msg += fmt.Sprintf(" (retry after %s)", e.RetryAfter)
	}
	if e.Body != "" {
		msg += ": " + e.Body
	}
	return msg
}

// ParseRetryAfter parses an HTTP Retry-After header value in either delay-
// seconds or HTTP-date form. It returns the delay relative to now and whether
// the header was valid; negative delays are clamped to zero.
func ParseRetryAfter(value string, now time.Time) (time.Duration, bool) {
	v := strings.TrimSpace(value)
	if v == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs <= 0 {
			return 0, true
		}
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(v); err == nil {
		d := t.Sub(now)
		if d < 0 {
			d = 0
		}
		return d, true
	}
	return 0, false
}

// GetJSON performs a guarded GET and strictly decodes the JSON response into
// out. allowHosts is an allowlist of hostnames/IPs (exact or subdomain suffix);
// an empty allowlist denies every request.
func (c *Client) GetJSON(ctx context.Context, rawURL string, allowHosts []string, out any) error {
	return c.DoJSON(ctx, http.MethodGet, rawURL, allowHosts, nil, RequestOptions{}, out)
}

// DoJSON performs a guarded HTTP request with an optional JSON request body,
// headers, and API key, then strictly decodes the JSON response into out.
// Decode errors are passed through the same secret redaction as HTTP/transport
// errors so API keys and tokens never leak through an error string.
func (c *Client) DoJSON(ctx context.Context, method, rawURL string, allowHosts []string, body []byte, opts RequestOptions, out any) error {
	_, err := c.DoJSONWithHeaders(ctx, method, rawURL, allowHosts, body, opts, out)
	return err
}

// DoJSONWithHeaders performs a guarded HTTP request like DoJSON and returns
// the bounded response headers (used for pagination Link headers). Headers are
// never logged. The same allowlist, private-host, redirect, body-cap and
// secret-sanitization guards apply.
func (c *Client) DoJSONWithHeaders(ctx context.Context, method, rawURL string, allowHosts []string, body []byte, opts RequestOptions, out any) (http.Header, error) {
	if c == nil {
		return nil, errors.New("intel: nil client")
	}
	sec := &secretSet{}
	var hdr http.Header
	data, err := c.do(ctx, method, rawURL, allowHosts, body, opts, sec, &hdr)
	if err != nil {
		return nil, err
	}
	if out != nil {
		if err := decodeStrict(data, out); err != nil {
			return nil, sanitizeErr(fmt.Errorf("intel: decode response: %w", err), sec)
		}
	}
	return hdr, nil
}

// DoRaw performs a guarded HTTP request and returns the bounded response body
// without JSON decoding. It is used by adapters that accept JSON or CSV.
func (c *Client) DoRaw(ctx context.Context, method, rawURL string, allowHosts []string, body []byte, opts RequestOptions) ([]byte, error) {
	if c == nil {
		return nil, errors.New("intel: nil client")
	}
	return c.do(ctx, method, rawURL, allowHosts, body, opts, nil, nil)
}

func (c *Client) do(ctx context.Context, method, rawURL string, allowHosts []string, body []byte, opts RequestOptions, sec *secretSet, outHeaders *http.Header) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if method == "" {
		method = http.MethodGet
	}
	method = strings.ToUpper(method)
	if sec == nil {
		sec = &secretSet{}
	}
	ua := c.userAgent()
	if strings.ContainsAny(ua, "\r\n\x00") {
		return nil, errors.New("intel: invalid User-Agent")
	}

	headers, err := buildHeaders(opts, sec)
	if err != nil {
		return nil, err
	}
	if body != nil && headers.Get("Content-Type") == "" {
		headers.Set("Content-Type", "application/json")
	}
	if headers.Get("Accept") == "" {
		headers.Set("Accept", "application/json")
	}

	maxBytes := c.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxBytes
	}
	maxRedirects := c.MaxRedirects
	if maxRedirects <= 0 {
		maxRedirects = defaultMaxRedirects
	}
	timeout := defaultTimeout
	if c.HTTP != nil && c.HTTP.Timeout > 0 {
		timeout = c.HTTP.Timeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	current, err := url.Parse(rawURL)
	if err != nil {
		return nil, sanitizeErr(fmt.Errorf("intel: invalid url: %w", err), sec)
	}

	stripSensitive := false
	redirects := 0
	for {
		ips, err := c.resolveTarget(reqCtx, current, allowHosts)
		if err != nil {
			return nil, sanitizeErr(err, sec)
		}

		var bodyReader io.Reader
		if body != nil {
			bodyReader = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(reqCtx, method, current.String(), bodyReader)
		if err != nil {
			return nil, sanitizeErr(fmt.Errorf("intel: build request: %w", err), sec)
		}
		req.Header.Set("User-Agent", ua)
		for k, vals := range headers {
			if stripSensitive && isSensitiveHeader(k, opts) {
				continue
			}
			if strings.EqualFold(k, "Content-Type") && body == nil {
				continue
			}
			for _, v := range vals {
				req.Header.Add(k, v)
			}
		}

		tr := c.transportFor(ips)
		hc := &http.Client{
			Transport:     tr,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		resp, err := hc.Do(req)
		tr.CloseIdleConnections()
		if err != nil {
			return nil, sanitizeErr(fmt.Errorf("intel: request %s failed: %w", displayURL(current), err), sec)
		}

		if isRedirectStatus(resp.StatusCode) {
			loc := resp.Header.Get("Location")
			if loc == "" {
				snippet := readSnippet(resp.Body, sec)
				_ = resp.Body.Close()
				return nil, &HTTPError{
					StatusCode: resp.StatusCode,
					Body:       snippet,
					URL:        displayURL(current),
				}
			}
			_ = resp.Body.Close()
			if redirects >= maxRedirects {
				return nil, fmt.Errorf("%w: limit %d (at %s)", ErrTooManyRedirects, maxRedirects, displayURL(current))
			}
			next, err := current.Parse(loc)
			if err != nil {
				return nil, sanitizeErr(fmt.Errorf("intel: invalid redirect location: %w", err), sec)
			}
			if !strings.EqualFold(next.Hostname(), current.Hostname()) || effectivePort(next) != effectivePort(current) {
				stripSensitive = true
			}
			if resp.StatusCode == http.StatusSeeOther ||
				((resp.StatusCode == http.StatusMovedPermanently || resp.StatusCode == http.StatusFound) && method == http.MethodPost) {
				method = http.MethodGet
				body = nil
			}
			redirects++
			current = next
			continue
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			snippet := readSnippet(resp.Body, sec)
			_ = resp.Body.Close()
			retryAfter, _ := ParseRetryAfter(resp.Header.Get("Retry-After"), c.now())
			return nil, &HTTPError{
				StatusCode: resp.StatusCode,
				RetryAfter: retryAfter,
				Body:       snippet,
				URL:        displayURL(current),
			}
		}

		if outHeaders != nil {
			*outHeaders = resp.Header.Clone()
		}
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, sanitizeErr(fmt.Errorf("intel: read response from %s: %w", displayURL(current), readErr), sec)
		}
		if int64(len(data)) > maxBytes {
			return nil, fmt.Errorf("%w: limit %d bytes (from %s)", ErrBodyTooLarge, maxBytes, displayURL(current))
		}
		return data, nil
	}
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) userAgent() string {
	if strings.TrimSpace(c.UserAgent) != "" {
		return c.UserAgent
	}
	return defaultUserAgent
}

func (c *Client) resolveTarget(ctx context.Context, u *url.URL, allowHosts []string) ([]net.IP, error) {
	if u == nil {
		return nil, fmt.Errorf("%w: nil url", ErrBlocked)
	}
	if u.Opaque != "" {
		return nil, fmt.Errorf("%w: opaque url not allowed", ErrBlocked)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: userinfo not allowed", ErrBlocked)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(scheme == "http" && c.AllowHTTP) {
		return nil, fmt.Errorf("%w: scheme %q not allowed (https required)", ErrBlocked, u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("%w: missing host", ErrBlocked)
	}
	if !validHostname(host) {
		return nil, fmt.Errorf("%w: invalid host", ErrBlocked)
	}
	if portStr := u.Port(); portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("%w: invalid port", ErrBlocked)
		}
	}
	if len(c.AllowedPorts) > 0 {
		port := effectivePort(u)
		p, err := strconv.Atoi(port)
		if err != nil || !portInList(p, c.AllowedPorts) {
			return nil, fmt.Errorf("%w: port %s not allowed", ErrBlocked, port)
		}
	}
	if !hostAllowed(host, allowHosts) {
		return nil, fmt.Errorf("%w: host %q not in allowlist", ErrBlocked, host)
	}

	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		resolver := c.Resolver
		if resolver == nil {
			resolver = net.DefaultResolver
		}
		addrs, err := resolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("intel: resolve host %q: %w", host, err)
		}
		for _, a := range addrs {
			if a.IP != nil {
				ips = append(ips, a.IP)
			}
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("%w: host %q resolved to no addresses", ErrBlocked, host)
		}
	}

	allowPrivate := hostAllowed(host, c.AllowPrivateHosts)
	usable := make([]net.IP, 0, len(ips))
	seen := make(map[string]bool, len(ips))
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		if isBlockedIP(ip) && !allowPrivate {
			return nil, fmt.Errorf("%w: host %q resolves to private/loopback/link-local address %s", ErrBlocked, host, ip.String())
		}
		key := ip.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		usable = append(usable, ip)
	}
	if len(usable) == 0 {
		return nil, fmt.Errorf("%w: host %q has no usable address", ErrBlocked, host)
	}
	return usable, nil
}

// transportFor builds a one-request transport whose dialer connects only to
// the already-validated IPs, preventing DNS rebinding between validation and
// connection.
func (c *Client) transportFor(ips []net.IP) *http.Transport {
	var tr *http.Transport
	if c.HTTP != nil {
		if base, ok := c.HTTP.Transport.(*http.Transport); ok && base != nil {
			tr = base.Clone()
		} else if c.HTTP.Transport == nil {
			tr = http.DefaultTransport.(*http.Transport).Clone()
		}
	}
	if tr == nil {
		tr = http.DefaultTransport.(*http.Transport).Clone()
	}
	tr.Proxy = nil
	tr.DisableKeepAlives = true
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{}
	} else {
		tr.TLSClientConfig = tr.TLSClientConfig.Clone()
	}
	if tr.TLSClientConfig.MinVersion == 0 {
		tr.TLSClientConfig.MinVersion = tls.VersionTLS12
	}
	tr.TLSClientConfig.InsecureSkipVerify = false
	tr.DialTLS = nil
	tr.DialTLSContext = nil
	tr.DialContext = dialValidatedIPs(ips)
	return tr
}

func dialValidatedIPs(ips []net.IP) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		_, port, err := net.SplitHostPort(addr)
		if err != nil || port == "" {
			return nil, errors.New("intel: invalid dial address")
		}
		d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		var lastErr error
		for _, ip := range ips {
			conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
			if ctx.Err() != nil {
				break
			}
		}
		if lastErr == nil {
			lastErr = errors.New("intel: no validated address")
		}
		return nil, lastErr
	}
}

func isRedirectStatus(code int) bool {
	switch code {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	}
	return false
}

func decodeStrict(data []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidJSON, err)
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("%w: trailing data after JSON value", ErrInvalidJSON)
		}
		return fmt.Errorf("%w: trailing data after JSON value: %v", ErrInvalidJSON, err)
	}
	return nil
}

func validHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		ch := name[i]
		if ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' {
			continue
		}
		switch ch {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		}
		return false
	}
	return true
}

func validHostname(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	if host == "" || len(host) > 253 {
		return false
	}
	for i := 0; i < len(host); i++ {
		ch := host[i]
		if ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' {
			continue
		}
		if ch == '.' || ch == '-' || ch == '_' {
			continue
		}
		return false
	}
	return true
}

func normalizeHost(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimSuffix(s, ".")
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	return s
}

func hostAllowed(host string, allow []string) bool {
	h := normalizeHost(host)
	if h == "" {
		return false
	}
	for _, entry := range allow {
		a := normalizeHost(entry)
		if a == "" || a == "*" {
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

// isBlockedIP reports whether ip is loopback, private, link-local, metadata,
// unspecified, multicast, CGNAT, or otherwise not a public unicast address.
func isBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() || !ip.IsGlobalUnicast() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 0 || ip4[0] >= 224 {
			return true
		}
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
	}
	if ip.Equal(net.ParseIP("fd00:ec2::254")) {
		return true
	}
	if ip4 := ip.To4(); ip4 == nil {
		if ip16 := ip.To16(); ip16 != nil {
			// NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48.
			if ip16[0] == 0x00 && ip16[1] == 0x64 && ip16[2] == 0xff && ip16[3] == 0x9b {
				return true
			}
			// 6to4 2002::/16 embeds an IPv4 address.
			if ip16[0] == 0x20 && ip16[1] == 0x02 {
				return true
			}
			// Teredo 2001:0000::/32 embeds an obfuscated IPv4 address.
			if ip16[0] == 0x20 && ip16[1] == 0x01 && ip16[2] == 0x00 && ip16[3] == 0x00 {
				return true
			}
			// Deprecated IPv4-compatible ::/96 (IPv4-mapped ::ffff:0:0/96 was
			// normalized by To4 above).
			allZero := true
			for _, b := range ip16[:12] {
				if b != 0 {
					allZero = false
					break
				}
			}
			if allZero {
				return true
			}
			// Deprecated site-local fec0::/10.
			if ip16[0] == 0xfe && (ip16[1]&0xc0) == 0xc0 {
				return true
			}
			// Documentation prefix 2001:db8::/32 is non-routable.
			if ip16[0] == 0x20 && ip16[1] == 0x01 && ip16[2] == 0x0d && ip16[3] == 0xb8 {
				return true
			}
		}
	}
	return false
}

func buildHeaders(opts RequestOptions, sec *secretSet) (http.Header, error) {
	h := make(http.Header)
	for k, v := range opts.Headers {
		if !validHeaderName(k) {
			return nil, errors.New("intel: invalid header name")
		}
		if strings.EqualFold(k, "Host") {
			return nil, errors.New("intel: Host header override not allowed")
		}
		if strings.ContainsAny(v, "\r\n\x00") {
			return nil, fmt.Errorf("intel: invalid value for header %q", k)
		}
		h.Set(k, v)
		if isSensitiveName(k) {
			sec.add(v)
			sec.addTokenParts(v)
		}
	}
	if opts.APIKey != "" {
		if opts.APIKeyHeader == "" || !validHeaderName(opts.APIKeyHeader) {
			return nil, errors.New("intel: invalid API key header name")
		}
		if strings.EqualFold(opts.APIKeyHeader, "Host") {
			return nil, errors.New("intel: Host header override not allowed")
		}
		if strings.ContainsAny(opts.APIKey, "\r\n\x00") || strings.ContainsAny(opts.APIKeyPrefix, "\r\n\x00") {
			return nil, errors.New("intel: invalid API key value")
		}
		val := opts.APIKeyPrefix + opts.APIKey
		h.Set(opts.APIKeyHeader, val)
		sec.add(opts.APIKey)
		sec.add(val)
		sec.addTokenParts(val)
	}
	return h, nil
}

func isSensitiveName(name string) bool {
	l := strings.ToLower(strings.TrimSpace(name))
	switch l {
	case "authorization", "proxy-authorization", "cookie", "set-cookie",
		"apikey", "api-key", "x-api-key", "x-auth-token", "private-token",
		"x-github-token", "x-api-token", "token":
		return true
	}
	return strings.Contains(l, "api-key") || strings.Contains(l, "apikey") || strings.Contains(l, "token")
}

func isSensitiveHeader(name string, opts RequestOptions) bool {
	if isSensitiveName(name) {
		return true
	}
	if opts.APIKeyHeader != "" && strings.EqualFold(name, opts.APIKeyHeader) {
		return true
	}
	return false
}

var (
	bearerRe = regexp.MustCompile(`(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]+`)
	kvSecret = regexp.MustCompile(`(?i)\b((?:api[_-]?key|apikey|token|authorization|secret)["']?\s*[:=]\s*["']?)[^\s"',}\]]+`)
	queryKey = regexp.MustCompile(`(?i)([?&](?:api_?key|apikey|token|key)=)[^&\s]+`)
)

type secretSet struct {
	values []string
}

func (s *secretSet) add(v string) {
	if v == "" {
		return
	}
	for _, existing := range s.values {
		if existing == v {
			return
		}
	}
	s.values = append(s.values, v)
}

func (s *secretSet) addTokenParts(v string) {
	for _, part := range strings.Fields(v) {
		if len(part) >= 4 && !strings.EqualFold(part, "bearer") && !strings.EqualFold(part, "token") {
			s.add(part)
		}
	}
}

func (s *secretSet) redact(in string) string {
	if in == "" {
		return in
	}
	out := in
	vals := make([]string, len(s.values))
	copy(vals, s.values)
	sort.Slice(vals, func(i, j int) bool { return len(vals[i]) > len(vals[j]) })
	for _, v := range vals {
		if v != "" {
			out = strings.ReplaceAll(out, v, "[REDACTED]")
		}
	}
	out = bearerRe.ReplaceAllString(out, "${1}[REDACTED]")
	out = kvSecret.ReplaceAllString(out, "${1}[REDACTED]")
	out = queryKey.ReplaceAllString(out, "${1}[REDACTED]")
	return out
}

func sanitizeErr(err error, sec *secretSet) error {
	if err == nil {
		return nil
	}
	msg := sec.redact(err.Error())
	if msg == err.Error() {
		return err
	}
	return &redactedError{msg: msg, cause: err}
}

type redactedError struct {
	msg   string
	cause error
}

func (e *redactedError) Error() string { return e.msg }
func (e *redactedError) Unwrap() error { return e.cause }

func readSnippet(r io.Reader, sec *secretSet) string {
	data, _ := io.ReadAll(io.LimitReader(r, rawErrorReadLimit))
	return truncateUTF8(sec.redact(string(data)), maxErrorSnippet)
}

func truncateUTF8(s string, max int) string {
	if len(s) <= max {
		return s
	}
	b := []byte(s)[:max]
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return string(b)
}

func portInList(port int, allowed []int) bool {
	for _, p := range allowed {
		if p == port {
			return true
		}
	}
	return false
}

func effectivePort(u *url.URL) string {
	if u == nil {
		return ""
	}
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	}
	return ""
}

func displayURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	clean := *u
	clean.User = nil
	clean.RawQuery = ""
	clean.Fragment = ""
	return clean.String()
}
