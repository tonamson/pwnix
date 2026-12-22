package research

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"pwnix/internal/domain"
	"pwnix/internal/ratelimit"
	"pwnix/internal/rtnet"
	"pwnix/internal/scope"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const (
	// DefaultDifferentialMaxRequestBytes bounds request bodies (1 MiB).
	DefaultDifferentialMaxRequestBytes int64 = 1 << 20
	// DefaultDifferentialMaxResponseBytes bounds response bodies (1 MiB).
	DefaultDifferentialMaxResponseBytes int64 = 1 << 20
	// DefaultDifferentialTimeout bounds one differential request.
	DefaultDifferentialTimeout = 30 * time.Second
	maxDifferentialHeaders     = 20
	maxDifferentialHeaderValue = 4 << 10
)

var (
	// ErrDifferentialRequestRejected reports a malformed or failed guarded
	// request without leaking headers, bodies, or credentials.
	ErrDifferentialRequestRejected = errors.New("research: differential request rejected")
	// ErrDifferentialMethodDenied reports a method outside the allowlist.
	ErrDifferentialMethodDenied = errors.New("research: differential method denied")
	// ErrDestructiveNotApproved reports a destructive method without approval.
	ErrDestructiveNotApproved = errors.New("research: destructive method requires approval")
	// ErrDifferentialHeaderRejected reports an invalid/forbidden header.
	ErrDifferentialHeaderRejected = errors.New("research: differential header rejected")
	// ErrDifferentialRequestTooLarge reports an oversized request body.
	ErrDifferentialRequestTooLarge = errors.New("research: differential request too large")
	// ErrRedirectRejected reports a 3xx response (redirects are never followed).
	ErrRedirectRejected = errors.New("research: differential redirect rejected")
	// ErrDifferentialTimeout reports a bounded request timeout.
	ErrDifferentialTimeout = errors.New("research: differential request timeout")
	// ErrDifferentialGatewayUnavailable reports missing gateway policy/executor.
	ErrDifferentialGatewayUnavailable = errors.New("research: differential gateway unavailable")
)

// HTTPRequest is one guarded differential HTTP request. CredentialRef is a
// vault credential reference resolved transiently immediately before send and
// never logged, persisted, or audited.
type HTTPRequest struct {
	Method              string            `json:"method"`
	URL                 string            `json:"url"`
	Headers             map[string]string `json:"headers,omitempty"`
	Body                []byte            `json:"body,omitempty"`
	CredentialRef       string            `json:"credential_ref,omitempty"`
	DestructiveApproved bool              `json:"destructive_approved,omitempty"`
	RunID               string            `json:"run_id,omitempty"`
}

// HTTPResponse is the bounded, filtered, redacted response of a guarded
// differential request.
type HTTPResponse struct {
	Status    int               `json:"status"`
	Headers   map[string]string `json:"headers,omitempty"`
	Body      []byte            `json:"body,omitempty"`
	Truncated bool              `json:"truncated,omitempty"`
}

// DifferentialClient is the guarded outbound differential request contract.
type DifferentialClient interface {
	Do(ctx context.Context, req HTTPRequest) (HTTPResponse, error)
}

// CredentialResolver resolves a credential_ref to a transient auth header
// immediately before a request is sent.
type CredentialResolver interface {
	ResolveAuthHeader(ctx context.Context, engagementID, credentialRef string) (headerName, headerValue string, err error)
}

// ProxyEgressProvider resolves the engagement's guarded egress proxy endpoint.
type ProxyEgressProvider interface {
	EnsureEgress(ctx context.Context, engagementID string) (ProxyEndpoint, error)
}

// ProxyEndpoint is the egress proxy endpoint and L3 segment metadata.
type ProxyEndpoint struct {
	ProxyURL      string
	ProxyUser     string
	ProxyPass     string
	NetworkMode   string
	L3SegmentCIDR string
}

// GuardedDifferentialClient is the concrete guarded differential adapter. It
// enforces scope, method/header/body validation, local rate limits, egress
// proxy/gateway policy push, response bounds/redaction, and audit events.
type GuardedDifferentialClient struct {
	EngagementID     string
	Matcher          *scope.Matcher
	Limiter          *ratelimit.Limiter
	Egress           ProxyEgressProvider
	RTNet            *rtnet.AdminClient
	GatewayDo        func(ctx context.Context, engagementID, proxyURL string, req HTTPRequest) (HTTPResponse, error)
	Credentials      CredentialResolver
	Redactor         *vault.Redactor
	Store            *store.Store
	HTTPClient       *http.Client
	MaxRequestBytes  int64
	MaxResponseBytes int64
	Timeout          time.Duration
	Now              func() time.Time

	version *atomic.Int64
}

var _ DifferentialClient = (*GuardedDifferentialClient)(nil)

// NewGuardedDifferentialClient validates cfg and returns a guarded client with
// documented defaults. It fails closed when required dependencies are missing.
func NewGuardedDifferentialClient(cfg GuardedDifferentialClient) (*GuardedDifferentialClient, error) {
	if cfg.Matcher == nil {
		return nil, errors.New("research: guarded differential matcher is required")
	}
	if cfg.Store == nil {
		return nil, errors.New("research: guarded differential store is required")
	}
	if cfg.Egress == nil {
		return nil, errors.New("research: guarded differential egress provider is required")
	}
	if cfg.Limiter == nil {
		return nil, errors.New("research: guarded differential rate limiter is required")
	}
	if strings.TrimSpace(cfg.EngagementID) == "" {
		return nil, errors.New("research: guarded differential engagement id is required")
	}
	if cfg.MaxRequestBytes <= 0 {
		cfg.MaxRequestBytes = DefaultDifferentialMaxRequestBytes
	}
	if cfg.MaxRequestBytes > DefaultDifferentialMaxRequestBytes {
		cfg.MaxRequestBytes = DefaultDifferentialMaxRequestBytes
	}
	if cfg.MaxResponseBytes <= 0 {
		cfg.MaxResponseBytes = DefaultDifferentialMaxResponseBytes
	}
	if cfg.MaxResponseBytes > DefaultDifferentialMaxResponseBytes {
		cfg.MaxResponseBytes = DefaultDifferentialMaxResponseBytes
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultDifferentialTimeout
	}
	if cfg.Redactor == nil {
		cfg.Redactor = vault.NewRedactor()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	client := cfg
	now := client.Now().UTC()
	version := now.UnixNano()
	if version <= 0 {
		version = 1
	}
	client.version = &atomic.Int64{}
	client.version.Store(version)
	return &client, nil
}

// DifferentialEngagementID exposes the engagement scope of this client so
// DifferentialService can refuse cross-engagement reuse before any call.
func (c *GuardedDifferentialClient) DifferentialEngagementID() string {
	if c == nil {
		return ""
	}
	return strings.TrimSpace(c.EngagementID)
}

func (c *GuardedDifferentialClient) nowUTC() time.Time {
	if c != nil && c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func (c *GuardedDifferentialClient) redactor() *vault.Redactor {
	if c != nil && c.Redactor != nil {
		return c.Redactor
	}
	return vault.NewRedactor()
}

func (c *GuardedDifferentialClient) maxRequestBytes() int64 {
	if c != nil && c.MaxRequestBytes > 0 {
		if c.MaxRequestBytes > DefaultDifferentialMaxRequestBytes {
			return DefaultDifferentialMaxRequestBytes
		}
		return c.MaxRequestBytes
	}
	return DefaultDifferentialMaxRequestBytes
}

func (c *GuardedDifferentialClient) maxResponseBytes() int64 {
	if c != nil && c.MaxResponseBytes > 0 {
		if c.MaxResponseBytes > DefaultDifferentialMaxResponseBytes {
			return DefaultDifferentialMaxResponseBytes
		}
		return c.MaxResponseBytes
	}
	return DefaultDifferentialMaxResponseBytes
}

func (c *GuardedDifferentialClient) timeout() time.Duration {
	if c != nil && c.Timeout > 0 {
		return c.Timeout
	}
	return DefaultDifferentialTimeout
}

func (c *GuardedDifferentialClient) nextPolicyVersion() int64 {
	now := c.nowUTC().UnixNano()
	if c.version == nil {
		v := &atomic.Int64{}
		if now > 0 {
			v.Store(now)
		}
		c.version = v
	}
	for {
		current := c.version.Load()
		next := current + 1
		if next < now {
			next = now
		}
		if next <= 0 {
			next = 1
		}
		if c.version.CompareAndSwap(current, next) {
			return next
		}
	}
}

func sanitizeDifferentialError(redactor *vault.Redactor, sentinel error, err error) error {
	// Never echo raw transport/proxy errors: they may contain proxy userinfo,
	// request URLs, or resolved credentials. Only a stable sanitized reason is
	// returned to callers.
	msg := "request failed"
	if err != nil {
		if redactor != nil {
			sanitized := strings.TrimSpace(redactor.RedactString(err.Error()))
			if sanitized == "" {
				sanitized = "request failed"
			}
			msg = sanitized
		}
	}
	// Strip any URL userinfo that might still be present.
	if i := strings.Index(msg, "://"); i >= 0 {
		if at := strings.Index(msg[i+3:], "@"); at >= 0 {
			msg = msg[:i+3] + msg[i+3+at+1:]
		}
	}
	if len(msg) > 256 {
		msg = msg[:256]
	}
	return fmt.Errorf("%w: %s", sentinel, msg)
}

func isSpecialDifferentialIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() {
		return true
	}
	ip4 := ip.To4()
	if ip4 != nil {
		// CGNAT 100.64.0.0/10, metadata 169.254.169.254 (already link-local),
		// limited broadcast, and 0.0.0.0/8.
		if ip4[0] == 0 || ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 ||
			ip4[0] == 169 && ip4[1] == 254 || ip4[0] == 255 && ip4[1] == 255 && ip4[2] == 255 && ip4[3] == 255 {
			return true
		}
	}
	// AWS IPv6 IMDS fd00:ec2::254 is in unique-local fc00::/7 already covered by IsPrivate.
	return false
}

func isSpecialDifferentialHostname(host string) bool {
	h := strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return true
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") ||
		strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") ||
		h == "metadata" || h == "metadata.google.internal" || h == "instance-data" ||
		h == "metadata.azure.com" {
		return true
	}
	return false
}

func explicitIPScopeRule(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "ip", "cidr", "url":
		return true
	}
	return false
}

func explicitHostScopeRule(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "domain", "wildcard", "url":
		return true
	}
	return false
}

// validateDifferentialTargetScope parses rawURL, requires an explicit allowed
// scope match, and blocks localhost/private/link-local/metadata targets unless
// an explicit scope rule allows them. It is shared by the guarded client and
// DifferentialService so out-of-scope requests fail before any client call.
func validateDifferentialTargetScope(matcher *scope.Matcher, rawURL string) (scope.Target, error) {
	if matcher == nil {
		return scope.Target{}, fmt.Errorf("%w: scope matcher is not configured", ErrScopeDenied)
	}
	target, err := scope.ParseTarget(rawURL)
	if err != nil {
		return scope.Target{}, fmt.Errorf("%w: invalid target URL", ErrScopeDenied)
	}
	res := matcher.CheckURL(rawURL)
	if !res.Allowed || res.Excluded || res.PortDenied {
		return scope.Target{}, fmt.Errorf("%w: target is outside allowed scope", ErrScopeDenied)
	}
	if target.IP != "" {
		ip := net.ParseIP(target.IP)
		if isSpecialDifferentialIP(ip) && !explicitIPScopeRule(res.MatchedRuleKind) {
			return scope.Target{}, fmt.Errorf("%w: special-use IP requires explicit scope rule", ErrScopeDenied)
		}
	} else if isSpecialDifferentialHostname(target.Host) {
		if !explicitHostScopeRule(res.MatchedRuleKind) {
			return scope.Target{}, fmt.Errorf("%w: special-use host requires explicit scope rule", ErrScopeDenied)
		}
	}
	return target, nil
}

func validateDifferentialMethod(method string, destructiveApproved bool) (string, bool, error) {
	m := strings.ToUpper(strings.TrimSpace(method))
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost:
		return m, false, nil
	case http.MethodPut, http.MethodPatch, http.MethodDelete:
		if !destructiveApproved {
			return "", true, ErrDestructiveNotApproved
		}
		return m, true, nil
	case http.MethodTrace, http.MethodConnect:
		return "", false, ErrDifferentialMethodDenied
	default:
		return "", false, ErrDifferentialMethodDenied
	}
}

func isTokenHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		ch := name[i]
		switch {
		case ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z', ch >= '0' && ch <= '9':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", rune(ch)):
		default:
			return false
		}
	}
	return true
}

func isForbiddenDifferentialHeader(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "host", "proxy-authorization", "connection", "transfer-encoding", "content-length", "cookie",
		"keep-alive", "proxy-authenticate", "proxy-connection", "te", "trailer", "upgrade":
		return true
	}
	return false
}

func validateDifferentialHeaderValue(value string) bool {
	if len(value) > maxDifferentialHeaderValue || !utf8.ValidString(value) {
		return false
	}
	for i := 0; i < len(value); i++ {
		ch := value[i]
		if ch == '\r' || ch == '\n' || ch == 0 || (ch < 0x20 && ch != '\t') || ch == 0x7f {
			return false
		}
	}
	return true
}

func validateDifferentialHeaders(headers map[string]string) error {
	if len(headers) > maxDifferentialHeaders {
		return fmt.Errorf("%w: too many headers", ErrDifferentialHeaderRejected)
	}
	for name, value := range headers {
		if !isTokenHeaderName(name) || isForbiddenDifferentialHeader(name) {
			return fmt.Errorf("%w: forbidden or invalid header name", ErrDifferentialHeaderRejected)
		}
		if !validateDifferentialHeaderValue(value) {
			return fmt.Errorf("%w: invalid header value", ErrDifferentialHeaderRejected)
		}
	}
	return nil
}

type differentialRequestAuditPayload struct {
	EngagementID  string `json:"engagement_id"`
	RunID         string `json:"run_id"`
	Method        string `json:"method"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	Status        int    `json:"status"`
	Bytes         int    `json:"bytes"`
	BlockedReason string `json:"blocked_reason"`
}

type differentialRateLimitedPayload struct {
	EngagementID string `json:"engagement_id"`
	RunID        string `json:"run_id"`
	Host         string `json:"host"`
	Port         int    `json:"port"`
	Reason       string `json:"reason"`
}

type differentialGatewayAuditPayload struct {
	EngagementID string `json:"engagement_id"`
	RunID        string `json:"run_id"`
	Allow        int    `json:"allow"`
	Deny         int    `json:"deny"`
	Total        int    `json:"total"`
	Error        string `json:"error,omitempty"`
}

func (c *GuardedDifferentialClient) appendEvent(ctx context.Context, kind string, payload any) error {
	if c == nil || c.Store == nil {
		return errors.New("research: guarded differential store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	actorID := strings.TrimSpace(c.EngagementID)
	if actorID == "" {
		actorID = "research"
	}
	runID := ""
	switch p := payload.(type) {
	case differentialRequestAuditPayload:
		runID = p.RunID
	case differentialRateLimitedPayload:
		runID = p.RunID
	case differentialGatewayAuditPayload:
		runID = p.RunID
	}
	var runPtr *string
	if run := strings.TrimSpace(runID); run != "" {
		runPtr = &run
	}
	_, err = c.Store.AppendEvent(ctx, domain.Event{
		RunID: runPtr, Ts: c.nowUTC(), Kind: kind, ActorType: domain.EventActorSystem,
		ActorID: actorID, PayloadJSON: string(encoded),
	})
	if err != nil {
		return fmt.Errorf("research: append %s event: %w", kind, err)
	}
	return nil
}

func (c *GuardedDifferentialClient) auditDifferentialRequest(ctx context.Context, runID, method, host string, port, status, bytes int, blocked string) error {
	payload := differentialRequestAuditPayload{
		EngagementID:  strings.TrimSpace(c.EngagementID),
		RunID:         strings.TrimSpace(runID),
		Method:        sanitizeResearchEventLabel(method, 16),
		Host:          sanitizeResearchEventLabel(host, 255),
		Port:          port,
		Status:        status,
		Bytes:         bytes,
		BlockedReason: sanitizeResearchEventLabel(blocked, 64),
	}
	return c.appendEvent(ctx, "research_differential_request", payload)
}

func (c *GuardedDifferentialClient) auditRateLimited(ctx context.Context, runID, host string, port int, reason string) error {
	payload := differentialRateLimitedPayload{
		EngagementID: strings.TrimSpace(c.EngagementID),
		RunID:        strings.TrimSpace(runID),
		Host:         sanitizeResearchEventLabel(host, 255),
		Port:         port,
		Reason:       sanitizeResearchEventLabel(reason, 64),
	}
	return c.appendEvent(ctx, "research_rate_limited", payload)
}

func rateLimitReason(err error) string {
	var ptr *ratelimit.LimitError
	if errors.As(err, &ptr) && ptr != nil {
		return ptr.Reason
	}
	var val ratelimit.LimitError
	if errors.As(err, &val) {
		return val.Reason
	}
	return "rate_limited"
}

func (c *GuardedDifferentialClient) resolveAuthHeader(ctx context.Context, req HTTPRequest, redactor *vault.Redactor) (string, string, error) {
	ref := strings.TrimSpace(req.CredentialRef)
	if ref == "" {
		return "", "", nil
	}
	if c.Credentials == nil {
		return "", "", fmt.Errorf("%w: credential resolver is not configured", ErrDifferentialRequestRejected)
	}
	name, value, err := c.Credentials.ResolveAuthHeader(ctx, c.EngagementID, ref)
	if err != nil {
		return "", "", fmt.Errorf("%w: credential resolution failed", ErrDifferentialRequestRejected)
	}
	name = strings.TrimSpace(name)
	if !isTokenHeaderName(name) || isForbiddenDifferentialHeader(name) {
		return "", "", fmt.Errorf("%w: credential header name rejected", ErrDifferentialHeaderRejected)
	}
	if !validateDifferentialHeaderValue(value) {
		return "", "", fmt.Errorf("%w: credential header value rejected", ErrDifferentialHeaderRejected)
	}
	if redactor != nil && value != "" {
		redactor.AddSecret(value)
	}
	return name, value, nil
}

func responseHeadersFiltered(respHeaders http.Header, redactor *vault.Redactor) map[string]string {
	out := map[string]string{}
	for name, values := range respHeaders {
		if isForbiddenDifferentialHeader(name) || strings.EqualFold(name, "set-cookie") {
			continue
		}
		joined := strings.Join(values, ", ")
		if redactor != nil {
			joined = redactor.RedactString(joined)
		}
		if len(joined) > maxDifferentialHeaderValue {
			joined = joined[:maxDifferentialHeaderValue]
		}
		out[name] = joined
	}
	return out
}

func filterHTTPResponseHeaders(headers map[string]string, redactor *vault.Redactor) map[string]string {
	out := map[string]string{}
	for name, value := range headers {
		if isForbiddenDifferentialHeader(name) || strings.EqualFold(name, "set-cookie") {
			continue
		}
		if redactor != nil {
			value = redactor.RedactString(value)
		}
		if len(value) > maxDifferentialHeaderValue {
			value = value[:maxDifferentialHeaderValue]
		}
		out[name] = value
	}
	return out
}

func (c *GuardedDifferentialClient) finalizeResponse(resp HTTPResponse, redactor *vault.Redactor) HTTPResponse {
	if len(resp.Headers) > 0 {
		resp.Headers = filterHTTPResponseHeaders(resp.Headers, redactor)
	} else {
		resp.Headers = map[string]string{}
	}
	maxResp := c.maxResponseBytes()
	if int64(len(resp.Body)) > maxResp {
		resp.Body = append([]byte(nil), resp.Body[:maxResp]...)
		resp.Truncated = true
	}
	if redactor != nil {
		resp.Body = redactor.RedactBytes(resp.Body)
	}
	return resp
}

func isTimeoutErr(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	return false
}

// validateProxyTargetResolution blocks hostnames that resolve to special-use
// addresses unless an explicit IP/CIDR scope rule allows them. Resolution
// failure is left to the guarded proxy/rtnet path so lab-only fake hostnames
// remain usable; any resolved blocked address fails closed before egress.
func (c *GuardedDifferentialClient) validateProxyTargetResolution(ctx context.Context, target scope.Target) error {
	if target.IP != "" {
		return nil
	}
	lowerHost := strings.ToLower(strings.TrimRight(target.Host, "."))
	for _, suffix := range []string{".example", ".test", ".invalid"} {
		if strings.HasSuffix(lowerHost, suffix) {
			return nil
		}
	}
	lookupCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(lookupCtx, target.Host)
	if err != nil || len(addrs) == 0 {
		return nil
	}
	for _, addr := range addrs {
		ip := addr.IP
		if ip == nil {
			continue
		}
		if !isSpecialDifferentialIP(ip) {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			ip = ip4
		}
		candidate := ip.String()
		res := c.Matcher.CheckHost(candidate, target.Port)
		if !res.Allowed || res.Excluded || res.PortDenied || !explicitIPScopeRule(res.MatchedRuleKind) {
			return fmt.Errorf("%w: target resolves to a blocked address", ErrScopeDenied)
		}
	}
	return nil
}

// Do validates and executes one guarded differential request. Scope and input
// validation happen before egress/dial; credentials are resolved transiently
// immediately before send and never stored/audited.
func (c *GuardedDifferentialClient) Do(ctx context.Context, req HTTPRequest) (resp HTTPResponse, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var auditRunID, auditMethod, auditHost string
	var auditPort, auditStatus, auditBytes int
	var blocked string
	auditRunID = strings.TrimSpace(req.RunID)
	auditMethod = strings.ToUpper(strings.TrimSpace(req.Method))
	auditHost = ""
	defer func() {
		if c == nil || c.Store == nil {
			return
		}
		auditCtx := ctx
		if auditCtx.Err() != nil {
			var cancel context.CancelFunc
			auditCtx, cancel = context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			defer cancel()
		}
		if aerr := c.auditDifferentialRequest(auditCtx, auditRunID, auditMethod, auditHost, auditPort, auditStatus, auditBytes, blocked); aerr != nil && err == nil {
			err = aerr
		}
	}()
	if c == nil {
		blocked = "client_unconfigured"
		return HTTPResponse{}, fmt.Errorf("%w: client is nil", ErrDifferentialRequestRejected)
	}
	if c.Matcher == nil {
		blocked = "scope_unconfigured"
		return HTTPResponse{}, fmt.Errorf("%w: scope matcher is not configured", ErrScopeDenied)
	}
	target, scopeErr := scope.ParseTarget(req.URL)
	if scopeErr == nil {
		auditHost = target.Host
		auditPort = target.Port
	}
	target, scopeErr = validateDifferentialTargetScope(c.Matcher, req.URL)
	if scopeErr != nil {
		blocked = "scope_denied"
		return HTTPResponse{}, scopeErr
	}
	auditHost = target.Host
	auditPort = target.Port

	method, destructive, err := validateDifferentialMethod(req.Method, req.DestructiveApproved)
	if err != nil {
		blocked = "method_denied"
		if errors.Is(err, ErrDestructiveNotApproved) {
			blocked = "destructive_not_approved"
		}
		return HTTPResponse{}, err
	}
	auditMethod = method
	_ = destructive

	if err := validateDifferentialHeaders(req.Headers); err != nil {
		blocked = "header_rejected"
		return HTTPResponse{}, err
	}
	if int64(len(req.Body)) > c.maxRequestBytes() {
		blocked = "request_too_large"
		return HTTPResponse{}, ErrDifferentialRequestTooLarge
	}
	if strings.TrimSpace(req.CredentialRef) != "" && c.Credentials == nil {
		blocked = "credential_unavailable"
		return HTTPResponse{}, fmt.Errorf("%w: credential resolver is not configured", ErrDifferentialRequestRejected)
	}

	if err := c.validateProxyTargetResolution(ctx, target); err != nil {
		blocked = "scope_denied"
		return HTTPResponse{}, err
	}
	if c.Limiter == nil {
		blocked = "rate_limiter_unavailable"
		return HTTPResponse{}, fmt.Errorf("%w: rate limiter is not configured", ErrDifferentialRequestRejected)
	}
	release, limErr := c.Limiter.Acquire(ctx, target.Host, strings.TrimSpace(req.RunID))
	if limErr != nil {
		reason := rateLimitReason(limErr)
		blocked = reason
		_ = c.auditRateLimited(ctx, strings.TrimSpace(req.RunID), target.Host, target.Port, reason)
		return HTTPResponse{}, limErr
	}
	defer release()

	if c.Egress == nil {
		blocked = "egress_unavailable"
		return HTTPResponse{}, fmt.Errorf("%w: egress provider is not configured", ErrDifferentialRequestRejected)
	}
	endpoint, egressErr := c.Egress.EnsureEgress(ctx, c.EngagementID)
	if egressErr != nil {
		blocked = "egress_error"
		red := c.redactor().Clone()
		return HTTPResponse{}, sanitizeDifferentialError(red, ErrDifferentialRequestRejected, egressErr)
	}
	mode := strings.ToLower(strings.TrimSpace(endpoint.NetworkMode))
	gatewayMode := mode == "gateway" || mode == "l3" || mode == "rtnet"
	redactor := c.redactor().Clone()
	if gatewayMode {
		resp, err = c.doGateway(ctx, req, method, target, endpoint, redactor)
		if err != nil {
			if resp.Status != 0 {
				auditStatus = resp.Status
				auditBytes = len(resp.Body)
			}
			blocked = gatewayBlockedReason(err)
			return HTTPResponse{}, err
		}
		resp = c.finalizeResponse(resp, redactor)
		auditStatus = resp.Status
		auditBytes = len(resp.Body)
		return resp, nil
	}
	if strings.TrimSpace(endpoint.ProxyURL) == "" {
		blocked = "egress_error"
		return HTTPResponse{}, fmt.Errorf("%w: proxy URL is not configured", ErrDifferentialRequestRejected)
	}
	resp, err = c.doProxyHTTP(ctx, req, method, target, endpoint, redactor)
	if err != nil {
		blocked = blockedReasonForError(err)
		return HTTPResponse{}, err
	}
	auditStatus = resp.Status
	auditBytes = len(resp.Body)
	return resp, nil
}

func gatewayBlockedReason(err error) string {
	switch {
	case errors.Is(err, ErrDifferentialGatewayUnavailable):
		return "gateway_unavailable"
	case errors.Is(err, ErrDifferentialTimeout):
		return "timeout"
	case errors.Is(err, ErrRedirectRejected):
		return "redirect_rejected"
	case errors.Is(err, ErrDifferentialHeaderRejected):
		return "header_rejected"
	case errors.Is(err, ErrDifferentialRequestRejected):
		return "gateway_error"
	default:
		return "gateway_error"
	}
}

func blockedReasonForError(err error) string {
	switch {
	case errors.Is(err, ErrDifferentialTimeout):
		return "timeout"
	case errors.Is(err, ErrRedirectRejected):
		return "redirect_rejected"
	case errors.Is(err, ErrDifferentialHeaderRejected):
		return "header_rejected"
	case errors.Is(err, ErrScopeDenied):
		return "scope_denied"
	default:
		return "request_failed"
	}
}

func (c *GuardedDifferentialClient) doProxyHTTP(ctx context.Context, req HTTPRequest, method string, target scope.Target, endpoint ProxyEndpoint, redactor *vault.Redactor) (HTTPResponse, error) {
	proxyParsed, err := url.Parse(strings.TrimSpace(endpoint.ProxyURL))
	if err != nil || proxyParsed.Scheme == "" || proxyParsed.Host == "" {
		return HTTPResponse{}, fmt.Errorf("%w: invalid proxy endpoint", ErrDifferentialRequestRejected)
	}
	if endpoint.ProxyUser != "" || endpoint.ProxyPass != "" {
		proxyParsed.User = url.UserPassword(endpoint.ProxyUser, endpoint.ProxyPass)
	}
	baseTransport := http.DefaultTransport.(*http.Transport).Clone()
	if c.HTTPClient != nil {
		if tr, ok := c.HTTPClient.Transport.(*http.Transport); ok && tr != nil {
			baseTransport = tr.Clone()
		}
	}
	baseTransport.Proxy = http.ProxyURL(proxyParsed)
	httpClient := &http.Client{
		Transport: baseTransport,
		Timeout:   c.timeout(),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	reqCtx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()

	var bodyReader io.Reader
	if len(req.Body) > 0 {
		bodyReader = bytes.NewReader(req.Body)
	}
	httpReq, err := http.NewRequestWithContext(reqCtx, method, req.URL, bodyReader)
	if err != nil {
		return HTTPResponse{}, fmt.Errorf("%w: invalid request", ErrDifferentialRequestRejected)
	}
	authName, authValue, err := c.resolveAuthHeader(reqCtx, req, redactor)
	if err != nil {
		return HTTPResponse{}, err
	}
	for name, value := range req.Headers {
		httpReq.Header.Set(name, value)
	}
	if authName != "" {
		httpReq.Header.Set(authName, authValue)
	}
	if len(httpReq.Header) > maxDifferentialHeaders {
		return HTTPResponse{}, fmt.Errorf("%w: too many headers", ErrDifferentialHeaderRejected)
	}

	httpResp, err := httpClient.Do(httpReq)
	if err != nil {
		if isTimeoutErr(reqCtx, err) {
			return HTTPResponse{}, fmt.Errorf("%w: request timed out", ErrDifferentialTimeout)
		}
		return HTTPResponse{}, sanitizeDifferentialError(redactor, ErrDifferentialRequestRejected, err)
	}
	defer httpResp.Body.Close()
	if httpResp.StatusCode >= 300 && httpResp.StatusCode < 400 {
		_, _ = io.Copy(io.Discard, io.LimitReader(httpResp.Body, 4096))
		return HTTPResponse{}, ErrRedirectRejected
	}
	maxResp := c.maxResponseBytes()
	body, readErr := io.ReadAll(io.LimitReader(httpResp.Body, maxResp+1))
	if readErr != nil {
		if isTimeoutErr(reqCtx, readErr) {
			return HTTPResponse{}, fmt.Errorf("%w: response timed out", ErrDifferentialTimeout)
		}
		return HTTPResponse{}, sanitizeDifferentialError(redactor, ErrDifferentialRequestRejected, readErr)
	}
	truncated := false
	if int64(len(body)) > maxResp {
		body = body[:maxResp]
		truncated = true
	}
	if len(body) > 0 {
		body = redactor.RedactBytes(body)
	}
	return HTTPResponse{
		Status:    httpResp.StatusCode,
		Headers:   responseHeadersFiltered(httpResp.Header, redactor),
		Body:      body,
		Truncated: truncated,
	}, nil
}

func (c *GuardedDifferentialClient) gatewayTargetIP(ctx context.Context, matcher *scope.Matcher, target scope.Target) (string, error) {
	if target.IP != "" {
		return target.IP, nil
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(lookupCtx, target.Host)
	if err != nil || len(addrs) == 0 {
		return "", fmt.Errorf("%w: target resolution failed", ErrScopeDenied)
	}
	for _, addr := range addrs {
		ip := addr.IP
		if ip == nil {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			ip = ip4
		}
		candidate := ip.String()
		if isSpecialDifferentialIP(ip) {
			res := matcher.CheckHost(candidate, target.Port)
			if !res.Allowed || res.Excluded || res.PortDenied || !explicitIPScopeRule(res.MatchedRuleKind) {
				continue
			}
		}
		return candidate, nil
	}
	return "", fmt.Errorf("%w: target resolves only to blocked addresses", ErrScopeDenied)
}

func cloneSegmentPolicy(in rtnet.SegmentPolicy) rtnet.SegmentPolicy {
	out := in
	out.Allow = append([]rtnet.AllowRule(nil), in.Allow...)
	out.Exclude = append([]string(nil), in.Exclude...)
	out.DNSAllow = append([]string(nil), in.DNSAllow...)
	return out
}

func cloneEngagementNetPolicy(in rtnet.EngagementNetPolicy) rtnet.EngagementNetPolicy {
	out := in
	out.Allow = append([]rtnet.AllowRule(nil), in.Allow...)
	out.Exclude = append([]string(nil), in.Exclude...)
	out.DNSAllow = append([]string(nil), in.DNSAllow...)
	if in.Segments != nil {
		out.Segments = make(map[string]rtnet.SegmentPolicy, len(in.Segments))
		for k, v := range in.Segments {
			out.Segments[k] = cloneSegmentPolicy(v)
		}
	}
	return out
}

func mergeAllowRules(existing, add []rtnet.AllowRule) []rtnet.AllowRule {
	out := append([]rtnet.AllowRule(nil), existing...)
	for _, rule := range add {
		dup := false
		for _, cur := range out {
			if cur == rule {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, rule)
		}
	}
	return out
}

func mergeGatewaySnapshot(current rtnet.PolicySnapshot, engagementID string, ours rtnet.EngagementNetPolicy, version int64) (rtnet.PolicySnapshot, error) {
	out := rtnet.PolicySnapshot{Version: version, Engagements: map[string]rtnet.EngagementNetPolicy{}}
	for id, pol := range current.Engagements {
		out.Engagements[id] = cloneEngagementNetPolicy(pol)
	}
	oursSeg := rtnet.SegmentPolicy{
		SegmentID: ours.SegmentID, SegmentName: ours.SegmentName, SegmentCIDR: ours.SegmentCIDR,
		Allow: append([]rtnet.AllowRule(nil), ours.Allow...), Rate: ours.Rate,
	}
	existing, ok := out.Engagements[engagementID]
	if !ok {
		out.Engagements[engagementID] = ours
		if err := rtnet.ValidateSnapshot(out); err != nil {
			return rtnet.PolicySnapshot{}, err
		}
		return out, nil
	}
	hasLegacy := existing.SegmentID != "" || existing.SegmentName != "" || existing.SegmentCIDR != ""
	if hasLegacy && existing.SegmentID == oursSeg.SegmentID {
		merged := cloneEngagementNetPolicy(existing)
		merged.Allow = mergeAllowRules(merged.Allow, oursSeg.Allow)
		if strings.TrimSpace(merged.SegmentName) == "" {
			merged.SegmentName = oursSeg.SegmentName
		}
		if strings.TrimSpace(merged.SegmentCIDR) == "" {
			merged.SegmentCIDR = oursSeg.SegmentCIDR
		}
		if merged.Rate == (rtnet.RatePolicy{}) {
			merged.Rate = oursSeg.Rate
		}
		if merged.Segments != nil {
			if seg, exists := merged.Segments[merged.SegmentID]; exists {
				seg.Allow = append([]rtnet.AllowRule(nil), merged.Allow...)
				seg.SegmentName = merged.SegmentName
				seg.SegmentCIDR = merged.SegmentCIDR
				seg.Rate = merged.Rate
				merged.Segments[merged.SegmentID] = seg
			}
		}
		out.Engagements[engagementID] = merged
	} else {
		merged := cloneEngagementNetPolicy(existing)
		if merged.Segments == nil {
			merged.Segments = map[string]rtnet.SegmentPolicy{}
		}
		if hasLegacy {
			if _, exists := merged.Segments[existing.SegmentID]; !exists {
				merged.Segments[existing.SegmentID] = rtnet.SegmentPolicy{
					SegmentID: existing.SegmentID, SegmentName: existing.SegmentName,
					SegmentCIDR: existing.SegmentCIDR, Allow: append([]rtnet.AllowRule(nil), existing.Allow...),
					Exclude: append([]string(nil), existing.Exclude...), DNSAllow: append([]string(nil), existing.DNSAllow...),
					Rate: existing.Rate,
				}
			}
		}
		if seg, exists := merged.Segments[oursSeg.SegmentID]; exists {
			seg.Allow = mergeAllowRules(seg.Allow, oursSeg.Allow)
			if strings.TrimSpace(seg.SegmentName) == "" {
				seg.SegmentName = oursSeg.SegmentName
			}
			if strings.TrimSpace(seg.SegmentCIDR) == "" {
				seg.SegmentCIDR = oursSeg.SegmentCIDR
			}
			if seg.Rate == (rtnet.RatePolicy{}) {
				seg.Rate = oursSeg.Rate
			}
			merged.Segments[oursSeg.SegmentID] = seg
		} else {
			merged.Segments[oursSeg.SegmentID] = cloneSegmentPolicy(oursSeg)
		}
		out.Engagements[engagementID] = merged
	}
	if err := rtnet.ValidateSnapshot(out); err != nil {
		return rtnet.PolicySnapshot{}, err
	}
	return out, nil
}

func (c *GuardedDifferentialClient) fetchGatewayPolicy(ctx context.Context) (rtnet.PolicySnapshot, error) {
	if c.RTNet == nil || strings.TrimSpace(c.RTNet.BaseURL) == "" {
		return rtnet.PolicySnapshot{}, errors.New("rtnet admin client is not configured")
	}
	httpClient := c.RTNet.HTTP
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Second}
	}
	endpoint := strings.TrimRight(c.RTNet.BaseURL, "/") + "/admin/policy"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return rtnet.PolicySnapshot{}, err
	}
	req.Header.Set("Authorization", "Bearer "+c.RTNet.Token)
	resp, err := httpClient.Do(req)
	if err != nil {
		return rtnet.PolicySnapshot{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return rtnet.PolicySnapshot{}, fmt.Errorf("rtnet policy read failed with status %d", resp.StatusCode)
	}
	var snapshot rtnet.PolicySnapshot
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&snapshot); err != nil {
		return rtnet.PolicySnapshot{}, fmt.Errorf("decode rtnet policy: %w", err)
	}
	if snapshot.Engagements == nil {
		snapshot.Engagements = map[string]rtnet.EngagementNetPolicy{}
	}
	return snapshot, nil
}

func (c *GuardedDifferentialClient) doGateway(ctx context.Context, req HTTPRequest, method string, target scope.Target, endpoint ProxyEndpoint, redactor *vault.Redactor) (HTTPResponse, error) {
	if c.RTNet == nil || c.GatewayDo == nil {
		return HTTPResponse{}, fmt.Errorf("%w: gateway policy/executor is not configured", ErrDifferentialGatewayUnavailable)
	}
	ip, err := c.gatewayTargetIP(ctx, c.Matcher, target)
	if err != nil {
		return HTTPResponse{}, err
	}
	cidr := strings.TrimSpace(endpoint.L3SegmentCIDR)
	if cidr == "" {
		cidr = "10.0.0.0/24"
	}
	rate := rtnet.RatePolicy{
		PacketsPerSecond: 1000, PacketBurst: 1000,
		ConnectionsPerMinute: 60, ConnectionBurst: 10, MaxConcurrent: 4,
		DNSQueriesPerMinute: 60, DNSBurst: 10,
	}
	ours := rtnet.EngagementNetPolicy{
		SegmentName: "research-diff",
		SegmentID:   "research-diff",
		SegmentCIDR: cidr,
		Allow: []rtnet.AllowRule{{
			IP: ip, Port: strconv.Itoa(target.Port), Protocol: "tcp",
		}},
		Rate: rate,
	}
	current, err := c.fetchGatewayPolicy(ctx)
	if err != nil {
		return HTTPResponse{}, sanitizeDifferentialError(redactor, ErrDifferentialRequestRejected, err)
	}
	version := c.nextPolicyVersion()
	if current.Version >= version {
		version = current.Version + 1
	}
	snapshot, err := mergeGatewaySnapshot(current, c.EngagementID, ours, version)
	if err != nil {
		return HTTPResponse{}, fmt.Errorf("%w: invalid merged gateway policy snapshot", ErrDifferentialRequestRejected)
	}
	if _, err := c.RTNet.PushPolicy(ctx, snapshot); err != nil {
		return HTTPResponse{}, sanitizeDifferentialError(redactor, ErrDifferentialRequestRejected, err)
	}
	authName, authValue, err := c.resolveAuthHeader(ctx, req, redactor)
	if err != nil {
		return HTTPResponse{}, err
	}
	gwReq := req
	gwReq.Method = method
	gwReq.Headers = make(map[string]string, len(req.Headers)+1)
	for k, v := range req.Headers {
		gwReq.Headers[k] = v
	}
	if authName != "" {
		gwReq.Headers[authName] = authValue
	}
	if len(gwReq.Headers) > maxDifferentialHeaders {
		return HTTPResponse{}, fmt.Errorf("%w: too many headers", ErrDifferentialHeaderRejected)
	}
	// Capture the audit cursor before GatewayDo so the post-call audit delta
	// contains only entries produced by this request.
	_, since, err := c.RTNet.AuditSince(ctx, 0)
	if err != nil {
		return HTTPResponse{}, sanitizeDifferentialError(redactor, ErrDifferentialRequestRejected, err)
	}
	gwCtx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	resp, err := c.GatewayDo(gwCtx, c.EngagementID, endpoint.ProxyURL, gwReq)
	if err != nil {
		if isTimeoutErr(gwCtx, err) {
			return HTTPResponse{}, fmt.Errorf("%w: gateway request timed out", ErrDifferentialTimeout)
		}
		return HTTPResponse{}, sanitizeDifferentialError(redactor, ErrDifferentialRequestRejected, err)
	}
	if resp.Status >= 300 && resp.Status < 400 {
		return HTTPResponse{}, ErrRedirectRejected
	}
	if resp.Headers == nil {
		resp.Headers = map[string]string{}
	}
	resp.Body = append([]byte(nil), resp.Body...)
	entries, _, auditErr := c.RTNet.AuditSince(ctx, since)
	if auditErr != nil {
		auditPayload := differentialGatewayAuditPayload{
			EngagementID: strings.TrimSpace(c.EngagementID), RunID: strings.TrimSpace(req.RunID),
			Error: "audit_failed",
		}
		_ = c.appendEvent(ctx, "research_gateway_audit", auditPayload)
		return resp, sanitizeDifferentialError(redactor, ErrDifferentialRequestRejected, auditErr)
	}
	allow, deny := 0, 0
	for _, entry := range entries {
		switch strings.ToLower(strings.TrimSpace(entry.Action)) {
		case "allow":
			allow++
		case "deny":
			deny++
		}
	}
	auditPayload := differentialGatewayAuditPayload{
		EngagementID: strings.TrimSpace(c.EngagementID),
		RunID:        strings.TrimSpace(req.RunID),
		Allow:        allow, Deny: deny, Total: len(entries),
	}
	if err := c.appendEvent(ctx, "research_gateway_audit", auditPayload); err != nil {
		return resp, err
	}
	return resp, nil
}
