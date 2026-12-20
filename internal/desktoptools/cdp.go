package desktoptools

import (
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
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"pwnix/internal/platform"
	"pwnix/internal/vault"
)

const (
	// DefaultCDPMaxBytes bounds one CDP target-listing response.
	DefaultCDPMaxBytes int64 = 1 << 20
	MaxCDPMaxBytes     int64 = 8 << 20
	defaultCDPTimeout        = 5 * time.Second

	maxCDPTargets      = 256
	maxCDPIDBytes      = 128
	maxCDPTypeBytes    = 64
	maxCDPTitleBytes   = 256
	maxCDPURLBytes     = 512
	maxCDPLimitations  = 32
	maxCDPResponseBody = MaxCDPMaxBytes
)

var (
	cdpTargetIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	errCDPRedirect     = errors.New("CDP redirect rejected")
	errCDPNonLoopback  = errors.New("CDP connection is not loopback")
	errCDPResolve      = errors.New("CDP hostname resolution failed")
)

// CDPResolver resolves candidate IP addresses for loopback validation before
// any dial. net.DefaultResolver satisfies it; tests inject fakes.
type CDPResolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// CDPDialFunc dials one already-validated loopback IP target. The default uses
// net.Dialer; tests inject a recording/failing dialer.
type CDPDialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// CDPProbeOptions injects the resolver and dialer for tests/callers. Zero
// values use net.DefaultResolver and a bounded net.Dialer.
type CDPProbeOptions struct {
	Resolver CDPResolver
	Dial     CDPDialFunc
}

// Page is one bounded, sanitized CDP target/page record. Query strings,
// fragments, userinfo, WebSocket debugger URLs and control characters are
// never included.
type Page struct {
	ID       string `json:"id,omitempty"`
	Type     string `json:"type,omitempty"`
	Title    string `json:"title,omitempty"`
	URL      string `json:"url,omitempty"`
	Attached bool   `json:"attached,omitempty"`
}

// CDPReport is the bounded result of a loopback-only CDP target probe.
type CDPReport struct {
	Targets     []string `json:"targets"`
	Pages       []Page   `json:"pages"`
	Limitations []string `json:"limitations,omitempty"`
}

type cdpTargetWire struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Title    string `json:"title"`
	URL      string `json:"url"`
	Attached bool   `json:"attached"`
}

// ProbeCDP probes a lab-launched Electron/CEF app over a loopback-only CDP
// HTTP endpoint. Non-loopback endpoints, redirects, credential-bearing URLs and
// oversized/non-JSON responses fail closed with desktop_lab_unavailable. It
// never launches a browser or executes renderer code.
func ProbeCDP(ctx context.Context, endpoint string, targetID string, maxBytes int64) (CDPReport, error) {
	return ProbeCDPWithOptions(ctx, endpoint, targetID, maxBytes, CDPProbeOptions{})
}

// ProbeCDPWithOptions is ProbeCDP with an injectable resolver/dialer for
// deterministic loopback-resolution preflight tests.
func ProbeCDPWithOptions(ctx context.Context, endpoint string, targetID string, maxBytes int64, opts CDPProbeOptions) (CDPReport, error) {
	probeURL, err := validateLoopbackCDPEndpoint(endpoint)
	if err != nil {
		return CDPReport{}, err
	}
	targetID = strings.TrimSpace(targetID)
	if targetID != "" && !cdpTargetIDPattern.MatchString(targetID) {
		return CDPReport{}, platform.NewError(platform.CodeDesktopLabUnavailable, "CDP target ID is invalid")
	}
	if maxBytes <= 0 {
		maxBytes = DefaultCDPMaxBytes
	}
	limitations := make([]string, 0, 4)
	if maxBytes > MaxCDPMaxBytes {
		maxBytes = MaxCDPMaxBytes
		limitations = appendCDPLimitation(limitations, fmt.Sprintf("maxBytes capped at %d", MaxCDPMaxBytes))
	}
	if maxBytes > maxCDPResponseBody {
		maxBytes = maxCDPResponseBody
	}
	if ctx == nil {
		ctx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(ctx, defaultCDPTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, probeURL.String(), nil)
	if err != nil {
		return CDPReport{}, platform.NewError(platform.CodeDesktopLabUnavailable, "CDP probe request could not be built")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "pwnix-desktop-cdp-probe/1")
	client := loopbackCDPClient(opts.Resolver, opts.Dial)
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, errCDPRedirect) {
			return CDPReport{}, platform.NewError(platform.CodeDesktopLabUnavailable, "CDP probe rejected an HTTP redirect")
		}
		if errors.Is(err, errCDPNonLoopback) {
			return CDPReport{}, platform.NewError(platform.CodeDesktopLabUnavailable, "CDP endpoint host resolved outside loopback")
		}
		if errors.Is(err, errCDPResolve) {
			return CDPReport{}, platform.NewError(platform.CodeDesktopLabUnavailable, "CDP endpoint host could not be resolved to a loopback address")
		}
		if reqCtx.Err() != nil {
			return CDPReport{}, platform.NewError(platform.CodeDesktopLabUnavailable, "CDP probe timed out or was canceled")
		}
		return CDPReport{}, platform.NewError(platform.CodeDesktopLabUnavailable, "CDP endpoint is unreachable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return CDPReport{}, platform.Errorf(platform.CodeDesktopLabUnavailable,
			"CDP endpoint returned HTTP status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		if reqCtx.Err() != nil {
			return CDPReport{}, platform.NewError(platform.CodeDesktopLabUnavailable, "CDP probe timed out while reading response")
		}
		return CDPReport{}, platform.NewError(platform.CodeDesktopLabUnavailable, "CDP response could not be read")
	}
	if int64(len(body)) > maxBytes {
		return CDPReport{}, platform.Errorf(platform.CodeDesktopLabUnavailable,
			"CDP response exceeds %d byte limit", maxBytes)
	}
	var targets []cdpTargetWire
	if err := json.Unmarshal(body, &targets); err != nil || targets == nil {
		return CDPReport{}, platform.NewError(platform.CodeDesktopLabUnavailable, "CDP response is not a JSON target array")
	}
	if len(targets) > maxCDPTargets {
		limitations = appendCDPLimitation(limitations,
			fmt.Sprintf("target list truncated to %d of %d targets", maxCDPTargets, len(targets)))
		targets = targets[:maxCDPTargets]
	}

	redactor := vault.NewRedactor()
	report := CDPReport{
		Targets:     make([]string, 0, len(targets)),
		Pages:       make([]Page, 0, len(targets)),
		Limitations: limitations,
	}
	seen := make(map[string]bool, len(targets))
	skippedInvalid := 0
	for _, target := range targets {
		id := strings.TrimSpace(target.ID)
		if !cdpTargetIDPattern.MatchString(id) {
			skippedInvalid++
			continue
		}
		if targetID != "" && id != targetID {
			continue
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		page := Page{
			ID:       id,
			Type:     sanitizeCDPText(target.Type, maxCDPTypeBytes, redactor),
			Title:    sanitizeCDPText(target.Title, maxCDPTitleBytes, redactor),
			URL:      sanitizeCDPPageURL(target.URL, redactor),
			Attached: target.Attached,
		}
		report.Targets = append(report.Targets, id)
		report.Pages = append(report.Pages, page)
	}
	if skippedInvalid > 0 {
		report.Limitations = appendCDPLimitation(report.Limitations,
			fmt.Sprintf("skipped %d CDP targets with invalid IDs", skippedInvalid))
	}
	if targetID != "" && len(report.Targets) == 0 {
		return CDPReport{}, platform.NewError(platform.CodeDesktopLabUnavailable, "CDP target ID was not found")
	}
	report.Limitations = appendCDPLimitation(report.Limitations,
		"loopback-only read-only CDP target listing; no browser launch, Runtime.evaluate, IPC or host execution is performed")
	if report.Targets == nil {
		report.Targets = []string{}
	}
	if report.Pages == nil {
		report.Pages = []Page{}
	}
	return report, nil
}

func validateLoopbackCDPEndpoint(raw string) (*url.URL, error) {
	endpoint := strings.TrimSpace(raw)
	if endpoint == "" || endpoint != raw || strings.ContainsAny(endpoint, "\x00\r\n") {
		return nil, platform.NewError(platform.CodeDesktopLabUnavailable, "CDP endpoint is required")
	}
	lowerRaw := strings.ToLower(endpoint)
	if strings.Contains(lowerRaw, "host.docker.internal") || strings.Contains(lowerRaw, "gateway.docker.internal") {
		return nil, platform.NewError(platform.CodeDesktopLabUnavailable, "CDP endpoint must be loopback-only")
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed == nil {
		return nil, platform.NewError(platform.CodeDesktopLabUnavailable, "CDP endpoint URL is invalid")
	}
	if parsed.User != nil {
		return nil, platform.NewError(platform.CodeDesktopLabUnavailable, "CDP endpoint must not contain credentials")
	}
	scheme := strings.ToLower(parsed.Scheme)
	var probeScheme string
	switch scheme {
	case "http":
		probeScheme = "http"
	case "https":
		probeScheme = "https"
	case "ws":
		probeScheme = "http"
	case "wss":
		probeScheme = "https"
	default:
		return nil, platform.NewError(platform.CodeDesktopLabUnavailable, "CDP endpoint must use a loopback http(s) or ws(s) URL")
	}
	host := strings.ToLower(parsed.Hostname())
	switch host {
	case "127.0.0.1", "localhost", "::1":
	default:
		return nil, platform.NewError(platform.CodeDesktopLabUnavailable, "CDP endpoint host must be loopback-only")
	}
	portText := parsed.Port()
	if portText == "" {
		return nil, platform.NewError(platform.CodeDesktopLabUnavailable, "CDP endpoint must include an explicit loopback port")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != portText {
		return nil, platform.NewError(platform.CodeDesktopLabUnavailable, "CDP endpoint port is invalid")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, platform.NewError(platform.CodeDesktopLabUnavailable, "CDP endpoint must not contain a query or fragment")
	}
	probePath := "/json/list"
	switch parsed.EscapedPath() {
	case "", "/":
		probePath = "/json/list"
	case "/json", "/json/list":
		probePath = parsed.EscapedPath()
	default:
		return nil, platform.NewError(platform.CodeDesktopLabUnavailable, "CDP endpoint path must be empty, /json or /json/list")
	}
	hostPort := net.JoinHostPort(rawHostForDial(host), portText)
	probeURL := &url.URL{
		Scheme: probeScheme,
		Host:   hostPort,
		Path:   probePath,
	}
	return probeURL, nil
}

func rawHostForDial(host string) string {
	if host == "::1" {
		return "::1"
	}
	return host
}

func loopbackCDPClient(resolver CDPResolver, dial CDPDialFunc) *http.Client {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	if dial == nil {
		dialer := &net.Dialer{Timeout: 3 * time.Second, KeepAlive: 5 * time.Second}
		dial = dialer.DialContext
	}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialLoopbackCDP(ctx, network, addr, resolver, dial)
		},
		TLSHandshakeTimeout:   3 * time.Second,
		ResponseHeaderTimeout: defaultCDPTimeout,
		DisableKeepAlives:     true,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
	return &http.Client{
		Transport: transport,
		Timeout:   defaultCDPTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errCDPRedirect
		},
	}
}

// dialLoopbackCDP resolves every candidate address before any connect. A
// poisoned hosts/DNS answer resolving "localhost" to a non-loopback address is
// rejected without dialing; only validated loopback IP literals are dialed.
func dialLoopbackCDP(ctx context.Context, network, addr string, resolver CDPResolver, dial CDPDialFunc) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" || port == "" {
		return nil, errCDPResolve
	}
	candidates := make([]net.IP, 0, 4)
	if literal := net.ParseIP(strings.Trim(host, "[]")); literal != nil {
		candidates = append(candidates, literal)
	} else {
		if resolver == nil {
			return nil, errCDPResolve
		}
		addrs, lookupErr := resolver.LookupIPAddr(ctx, host)
		if lookupErr != nil || len(addrs) == 0 {
			if lookupErr == nil {
				lookupErr = errors.New("no addresses returned")
			}
			return nil, fmt.Errorf("%w: %v", errCDPResolve, lookupErr)
		}
		for _, resolved := range addrs {
			if resolved.IP == nil {
				return nil, errCDPNonLoopback
			}
			candidates = append(candidates, resolved.IP)
		}
	}
	// Validate ALL candidate IPs before dialing the first one.
	for _, ip := range candidates {
		if !isLoopbackIP(ip) {
			return nil, errCDPNonLoopback
		}
	}
	if dial == nil {
		return nil, errCDPResolve
	}
	var lastErr error
	for _, ip := range candidates {
		target := net.JoinHostPort(ip.String(), port)
		conn, dialErr := dial(ctx, network, target)
		if dialErr != nil {
			lastErr = dialErr
			continue
		}
		if tcp, ok := conn.RemoteAddr().(*net.TCPAddr); !ok || tcp == nil || !isLoopbackIP(tcp.IP) {
			_ = conn.Close()
			return nil, errCDPNonLoopback
		}
		return conn, nil
	}
	if lastErr == nil {
		lastErr = errCDPResolve
	}
	return nil, lastErr
}

func isLoopbackIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	return ip.IsLoopback()
}

func sanitizeCDPText(raw string, maxBytes int, redactor *vault.Redactor) string {
	text := strings.ToValidUTF8(raw, "\uFFFD")
	var b strings.Builder
	b.Grow(len(text))
	for _, r := range text {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || unicode.Is(unicode.Cf, r):
			// Drop control and format characters.
		default:
			b.WriteRune(r)
		}
	}
	sanitized := strings.TrimSpace(b.String())
	if redactor != nil {
		sanitized = redactor.RedactString(sanitized)
	}
	if maxBytes > 0 && len(sanitized) > maxBytes {
		sanitized = truncateUTF8Bytes(sanitized, maxBytes)
	}
	return sanitized
}

func sanitizeCDPPageURL(raw string, redactor *vault.Redactor) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	// Drop query/fragment before any parsing so token-bearing query strings can
	// never survive even when the URL is malformed.
	if i := strings.IndexAny(trimmed, "?#"); i >= 0 {
		trimmed = trimmed[:i]
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed == nil || parsed.Scheme == "" || parsed.Host == "" {
		return sanitizeCDPText(trimmed, maxCDPURLBytes, redactor)
	}
	scheme := strings.ToLower(parsed.Scheme)
	host := parsed.Host
	if parsed.User != nil {
		host = strings.TrimPrefix(host, parsed.User.String()+"@")
	}
	clean := scheme + "://" + host + parsed.EscapedPath()
	return sanitizeCDPText(clean, maxCDPURLBytes, redactor)
}

func truncateUTF8Bytes(value string, maxBytes int) string {
	if maxBytes <= 0 || len(value) <= maxBytes {
		return value
	}
	if !utf8.ValidString(value) {
		value = strings.ToValidUTF8(value, "\uFFFD")
		if len(value) <= maxBytes {
			return value
		}
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return value[:cut]
}

func appendCDPLimitation(base []string, value string) []string {
	value = strings.TrimSpace(value)
	if value == "" || len(base) >= maxCDPLimitations {
		return base
	}
	for _, existing := range base {
		if existing == value {
			return base
		}
	}
	return append(base, value)
}
