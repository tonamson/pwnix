// Package rtguard implements the rtguard egress guard: an authenticated HTTP
// proxy with CONNECT tunneling, scope and private-IP enforcement, rate
// limiting, an admin policy snapshot API, and an in-memory audit ring buffer.
//
// Policy snapshots are pushed by rtw. Missing snapshots, unknown engagements,
// and invalid credentials fail closed: no request reaches an upstream.
package rtguard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/ratelimit"
	"pwnix/internal/scope"
)

const (
	defaultAuditLimit      = 1000
	maxPolicyBodyBytes     = 4 << 20
	quotaRetryAfterSeconds = 60
	auditTimestampLayout   = "2006-01-02T15:04:05.000000000Z"

	actionAllow = "allow"
	actionDeny  = "deny"

	// ResearchPrincipalPrefix separates the research egress guard principal
	// from engagement target scope principals. A target principal can never
	// inherit research allowlist rules, and a research principal can only use
	// the research profile credentials and rate buckets.
	ResearchPrincipalPrefix = "research_"
	// CloudPrincipalPrefix separates the cloud-provider egress guard principal
	// from engagement target and research principals.
	CloudPrincipalPrefix = "cloud_"
	// CloudOSINTPrincipalPrefix separates the public cloud-storage OSINT egress
	// guard principal from provider cloud principals.
	CloudOSINTPrincipalPrefix = "cloud_osint_"
)

var engagementGuardIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// ResearchPrincipal returns the distinct rtguard proxy username for
// research-mode egress for an engagement.
func ResearchPrincipal(engagementID string) string {
	return ResearchPrincipalPrefix + engagementID
}

// CloudPrincipal returns the distinct rtguard proxy username for cloud-provider
// tool egress for an engagement.
func CloudPrincipal(engagementID string) string {
	return CloudPrincipalPrefix + engagementID
}

// CloudOSINTPrincipal returns the distinct rtguard proxy username for public
// cloud-storage OSINT egress for an engagement.
func CloudOSINTPrincipal(engagementID string) string {
	return CloudOSINTPrincipalPrefix + engagementID
}

// Resolver resolves a hostname to candidate IP addresses.
type Resolver interface {
	LookupIP(ctx context.Context, host string) ([]net.IP, error)
}

type defaultResolver struct{}

func (defaultResolver) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, "ip", host)
}

// Config configures a Server. Zero values for Resolver, Now, Dialer, and
// AuditLimit select defaults.
type Config struct {
	AdminToken string
	Resolver   Resolver
	Now        func() time.Time
	Dialer     func(ctx context.Context, network, addr string) (net.Conn, error)
	AuditLimit int
	// Tor is the mandatory Tor-only egress dialer/resolver. Nil fails closed.
	Tor TorDialer
}

// PolicySnapshot is the full policy state pushed to the guard. It replaces the
// previous snapshot atomically.
type PolicySnapshot struct {
	Version     int64                      `json:"version"`
	Engagements map[string]EngagementGuard `json:"engagements"`
	// Research maps engagement IDs to isolated research-egress profiles
	// (research allowlist scope, separate secret, separate rate buckets).
	// Research requests authenticate with username "research_<engagementID>".
	Research map[string]EngagementGuard `json:"research,omitempty"`
	// Cloud maps engagement IDs to isolated provider-cloud egress profiles.
	// Requests authenticate with username "cloud_<engagementID>".
	Cloud map[string]EngagementGuard `json:"cloud,omitempty"`
	// CloudOSINT maps engagement IDs to isolated public cloud-storage OSINT
	// egress profiles. Requests authenticate with username
	// "cloud_osint_<engagementID>".
	CloudOSINT map[string]EngagementGuard `json:"cloud_osint,omitempty"`
	// AnonymityRequired lists engagements that must use Tor-only egress.
	AnonymityRequired []string `json:"anonymity_required,omitempty"`
}

// EngagementGuard holds the egress policy for one engagement.
type EngagementGuard struct {
	ScopeRules   []ScopeRule        `json:"scope_rules"`
	ProxySecret  string             `json:"proxy_secret"`
	RateSettings ratelimit.Settings `json:"rate_settings"`
	RateRules    []ratelimit.Rule   `json:"rate_rules"`
	// Rules is a deprecated alias for ScopeRules, accepted so snapshots that
	// use the older field name continue to validate and load.
	Rules []ScopeRule `json:"rules,omitempty"`
	// M11 Tor-only anonymity profile and requirement marker.
	Anonymity        *AnonymityProfile `json:"anonymity,omitempty"`
	RequireAnonymity bool              `json:"require_anonymity,omitempty"`
}

func effectiveScopeRules(guard EngagementGuard) []ScopeRule {
	if len(guard.ScopeRules) > 0 {
		return guard.ScopeRules
	}
	return guard.Rules
}

func normalizeGuard(guard EngagementGuard) EngagementGuard {
	if len(guard.ScopeRules) == 0 && len(guard.Rules) > 0 {
		guard.ScopeRules = guard.Rules
	}
	return guard
}

// ScopeRule mirrors domain.ScopeRule's scope-relevant fields. Type is one of
// domain, wildcard, url, ip, cidr, port, or exclude.
type ScopeRule struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	Ports string `json:"ports,omitempty"`
}

// Rule is an alias for ScopeRule.
type Rule = ScopeRule

// AuditEntry records one proxy decision in the bounded audit ring.
type AuditEntry struct {
	Seq          int64  `json:"seq"`
	TsUTC        string `json:"ts_utc"`
	EngagementID string `json:"engagement_id"`
	Host         string `json:"host"`
	Method       string `json:"method"`
	Action       string `json:"action"`
	Reason       string `json:"reason"`
	Rule         string `json:"rule"`
	Port         int    `json:"port"`
	Status       int    `json:"status"`
	WaitMS       int64  `json:"wait_ms"`
}

// ScopeRulesFromDomain converts persisted domain scope rules into guard
// snapshot scope rules, preserving types, values, and ports.
func ScopeRulesFromDomain(rules []domain.ScopeRule) []ScopeRule {
	if len(rules) == 0 {
		return nil
	}
	out := make([]ScopeRule, 0, len(rules))
	for _, r := range rules {
		out = append(out, ScopeRule{
			Type:  string(r.Type),
			Value: r.Value,
			Ports: r.Ports,
		})
	}
	return out
}

// Validate checks the snapshot using ValidateSnapshot.
func (snapshot PolicySnapshot) Validate() error {
	return ValidateSnapshot(snapshot)
}

// ValidateSnapshot checks that every engagement has a non-empty proxy secret,
// valid rate settings/rules, and compilable non-empty scope rules, and that
// the version is not negative.
func ValidateSnapshot(snapshot PolicySnapshot) error {
	if snapshot.Version < 0 {
		return errors.New("snapshot version must not be negative")
	}
	for engagementID, guard := range snapshot.Engagements {
		if err := validateSnapshotGuard(engagementID, guard); err != nil {
			return err
		}
	}
	for engagementID, guard := range snapshot.Research {
		if err := validateSnapshotGuard(ResearchPrincipal(engagementID), guard); err != nil {
			return err
		}
	}
	for engagementID, guard := range snapshot.Cloud {
		if err := validateSnapshotGuard(CloudPrincipal(engagementID), guard); err != nil {
			return err
		}
	}
	for engagementID, guard := range snapshot.CloudOSINT {
		if err := validateSnapshotGuard(CloudOSINTPrincipal(engagementID), guard); err != nil {
			return err
		}
	}
	return nil
}

func validateSnapshotGuardKey(principal string, guard EngagementGuard) error {
	id := principal
	for _, prefix := range []string{CloudOSINTPrincipalPrefix, CloudPrincipalPrefix, ResearchPrincipalPrefix} {
		if strings.HasPrefix(principal, prefix) {
			id = strings.TrimPrefix(principal, prefix)
			break
		}
	}
	if id == "" || !engagementGuardIDPattern.MatchString(id) {
		return fmt.Errorf("engagement %q has an invalid engagement id", principal)
	}
	if strings.TrimSpace(guard.ProxySecret) == "" {
		return fmt.Errorf("engagement %q: proxy secret is required", principal)
	}
	if guard.Anonymity != nil {
		if err := guard.Anonymity.Validate(); err != nil {
			return fmt.Errorf("engagement %q: %w", principal, err)
		}
	}
	if strings.TrimSpace(guard.ProxySecret) != guard.ProxySecret {
		return fmt.Errorf("engagement %q: proxy secret must not contain surrounding whitespace", principal)
	}
	rules := effectiveScopeRules(guard)
	if len(rules) == 0 {
		return fmt.Errorf("engagement %q: at least one scope rule is required", principal)
	}
	if err := validateGuardRateSettings(guard.RateSettings); err != nil {
		return fmt.Errorf("engagement %q: %w", principal, err)
	}
	if err := validateGuardRateRules(guard.RateRules); err != nil {
		return fmt.Errorf("engagement %q: %w", principal, err)
	}
	return nil
}

func validateGuardRateSettings(settings ratelimit.Settings) error {
	values := []int{
		settings.DefaultRequestsPerMinute,
		settings.DefaultBurst,
		settings.DefaultMaxConcurrent,
		settings.DefaultDNSQueriesPerMinute,
		settings.DefaultMaxRequestsPerRunPerDomain,
	}
	for _, v := range values {
		if v < 0 {
			return errors.New("rate settings must not be negative")
		}
	}
	return nil
}

func validateGuardRateRules(rules []ratelimit.Rule) error {
	for i, rule := range rules {
		pattern := strings.TrimSpace(rule.Pattern)
		if pattern == "" || pattern != rule.Pattern {
			return fmt.Errorf("rate rule %d has an invalid pattern", i)
		}
		for _, r := range pattern {
			if r <= 0x20 || r == 0x7f {
				return fmt.Errorf("rate rule %d pattern contains control/whitespace", i)
			}
		}
		for _, v := range []int{
			rule.RequestsPerMinute, rule.Burst, rule.MaxConcurrent,
			rule.DNSQueriesPerMinute, rule.MaxRequestsPerRunPerDomain,
		} {
			if v < 0 {
				return fmt.Errorf("rate rule %q has negative limits", pattern)
			}
		}
	}
	return nil
}

func validateSnapshotGuard(principal string, guard EngagementGuard) error {
	if strings.TrimSpace(principal) == "" {
		return errors.New("engagement id must not be empty")
	}
	if err := validateSnapshotGuardKey(principal, guard); err != nil {
		return err
	}
	if strings.TrimSpace(guard.ProxySecret) == "" {
		return fmt.Errorf("engagement %q: proxy secret is required", principal)
	}
	if _, _, err := compileScopeMatchers(effectiveScopeRules(guard), principal); err != nil {
		return fmt.Errorf("engagement %q: %w", principal, err)
	}
	return nil
}

type compiledEngagement struct {
	guard     EngagementGuard
	matcher   *scope.Matcher
	ipMatcher *scope.Matcher
	limiter   *ratelimit.Limiter
}

type runtimeSnapshot struct {
	version           int64
	engagements       map[string]*compiledEngagement
	research          map[string]*compiledEngagement
	cloud             map[string]*compiledEngagement
	cloudOSINT        map[string]*compiledEngagement
	anonymityRequired map[string]bool
}

type auditLog struct {
	mu    sync.Mutex
	buf   []AuditEntry
	start int
	count int
	limit int
	seq   int64
}

func newAuditLog(limit int) *auditLog {
	if limit <= 0 {
		limit = defaultAuditLimit
	}
	return &auditLog{buf: make([]AuditEntry, limit), limit: limit}
}

func (a *auditLog) append(entry AuditEntry) AuditEntry {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.seq++
	entry.Seq = a.seq
	if a.count < a.limit {
		a.buf[(a.start+a.count)%a.limit] = entry
		a.count++
	} else {
		a.buf[a.start] = entry
		a.start = (a.start + 1) % a.limit
	}
	return entry
}

func (a *auditLog) since(since int64) ([]AuditEntry, int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	entries := make([]AuditEntry, 0, a.count)
	next := since
	for i := 0; i < a.count; i++ {
		entry := a.buf[(a.start+i)%a.limit]
		if entry.Seq > since {
			entries = append(entries, entry)
			next = entry.Seq
		}
	}
	return entries, next
}

// Server is the rtguard proxy and admin API implementation. It is safe for
// concurrent use.
type Server struct {
	adminToken string
	resolver   Resolver
	now        func() time.Time
	dialer     func(ctx context.Context, network, addr string) (net.Conn, error)
	tor        TorDialer
	audit      *auditLog

	mu        sync.RWMutex
	snap      *runtimeSnapshot
	anonymity map[string]anonymityEntry
}

type anonymityEntry struct {
	profile AnonymityProfile
	require bool
}

// New builds a Server with defaults applied for nil Config dependencies.
func New(cfg Config) *Server {
	if cfg.Resolver == nil {
		cfg.Resolver = defaultResolver{}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Dialer == nil {
		d := &net.Dialer{}
		cfg.Dialer = d.DialContext
	}
	if cfg.AuditLimit <= 0 {
		cfg.AuditLimit = defaultAuditLimit
	}
	return &Server{
		tor:        cfg.Tor,
		anonymity:  map[string]anonymityEntry{},
		adminToken: cfg.AdminToken,
		resolver:   cfg.Resolver,
		now:        cfg.Now,
		dialer:     cfg.Dialer,
		audit:      newAuditLog(cfg.AuditLimit),
	}
}

func toDomainRules(engagementID string, rules []ScopeRule) []domain.ScopeRule {
	if len(rules) == 0 {
		return nil
	}
	out := make([]domain.ScopeRule, 0, len(rules))
	for _, rule := range rules {
		out = append(out, domain.ScopeRule{
			EngagementID: engagementID,
			Type:         domain.ScopeRuleType(rule.Type),
			Value:        rule.Value,
			Ports:        rule.Ports,
		})
	}
	return out
}

// compileScopeMatchers builds the full scope matcher and a second matcher
// containing only IP/CIDR allows, excludes, and port rules. The second matcher
// is used to decide whether a resolved IP is explicitly allowed or excluded.
func compileScopeMatchers(rules []ScopeRule, engagementID string) (*scope.Matcher, *scope.Matcher, error) {
	domainRules := toDomainRules(engagementID, rules)
	full, err := scope.Compile(domainRules)
	if err != nil {
		return nil, nil, fmt.Errorf("scope rules: %w", err)
	}
	ipRules := make([]domain.ScopeRule, 0, len(domainRules))
	for _, rule := range domainRules {
		switch rule.Type {
		case domain.ScopeIP, domain.ScopeCIDR, domain.ScopePort, domain.ScopeExclude:
			ipRules = append(ipRules, rule)
		case domain.ScopeURL:
			// A URL allow rule whose host is an IP literal (e.g. the lab scope
			// http://172.31.240.10:3000) authorizes that IP on the rule's port.
			// Without the synthesized IP rule the IP-only matcher used by
			// selectValidatedIP has no allow rule to match and the proxy
			// answers 403 "target IP is not allowed" for a target CheckURL
			// already allowed — no request ever reaches the target.
			target, terr := scope.ParseTarget(strings.TrimSpace(rule.Value))
			if terr != nil || net.ParseIP(target.Host) == nil {
				continue
			}
			ipRule := domain.ScopeRule{ID: rule.ID, Type: domain.ScopeIP, Value: target.Host}
			if target.Port > 0 {
				ipRule.Ports = strconv.Itoa(target.Port)
			}
			ipRules = append(ipRules, ipRule)
		}
	}
	ipMatcher, err := scope.Compile(ipRules)
	if err != nil {
		return nil, nil, fmt.Errorf("ip scope rules: %w", err)
	}
	return full, ipMatcher, nil
}

func scopeRuleLabel(res scope.MatchResult) string {
	if res.MatchedRuleID != "" {
		return res.MatchedRuleID
	}
	return res.MatchedRuleKind
}

func normalizeRateSettings(settings ratelimit.Settings) ratelimit.Settings {
	if settings.DefaultRequestsPerMinute <= 0 && settings.DefaultBurst <= 0 && settings.DefaultMaxConcurrent <= 0 {
		settings.DefaultRequestsPerMinute = 5
		settings.DefaultBurst = 2
		settings.DefaultMaxConcurrent = 1
	}
	return settings
}

func (s *Server) appendAudit(entry AuditEntry) {
	if entry.TsUTC == "" {
		entry.TsUTC = s.now().UTC().Format(auditTimestampLayout)
	}
	s.audit.append(entry)
}

func (s *Server) currentSnapshot() *runtimeSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.snap
}

func (s *Server) replaceSnapshot(snapshot PolicySnapshot) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if snapshot.Version < 0 {
		return 0, errors.New("snapshot version must not be negative")
	}

	type prepared struct {
		id        string
		guard     EngagementGuard
		matcher   *scope.Matcher
		ipMatcher *scope.Matcher
	}
	type guardKind int
	const (
		kindEngagement guardKind = iota
		kindResearch
		kindCloud
		kindCloudOSINT
	)
	prepare := func(entries map[string]EngagementGuard, kind guardKind) ([]prepared, error) {
		out := make([]prepared, 0, len(entries))
		for id, rawGuard := range entries {
			guard := normalizeGuard(rawGuard)
			principal := id
			switch kind {
			case kindResearch:
				principal = ResearchPrincipal(id)
			case kindCloud:
				principal = CloudPrincipal(id)
			case kindCloudOSINT:
				principal = CloudOSINTPrincipal(id)
			}
			if err := validateSnapshotGuard(principal, guard); err != nil {
				return nil, err
			}
			matcher, ipMatcher, err := compileScopeMatchers(guard.ScopeRules, principal)
			if err != nil {
				return nil, fmt.Errorf("engagement %q: %w", principal, err)
			}
			out = append(out, prepared{
				id:        id,
				guard:     guard,
				matcher:   matcher,
				ipMatcher: ipMatcher,
			})
		}
		return out, nil
	}
	preparedEngagements, err := prepare(snapshot.Engagements, kindEngagement)
	if err != nil {
		return 0, err
	}
	preparedResearch, err := prepare(snapshot.Research, kindResearch)
	if err != nil {
		return 0, err
	}
	preparedCloud, err := prepare(snapshot.Cloud, kindCloud)
	if err != nil {
		return 0, err
	}
	preparedCloudOSINT, err := prepare(snapshot.CloudOSINT, kindCloudOSINT)
	if err != nil {
		return 0, err
	}

	previous := s.snap
	version := snapshot.Version
	if version == 0 {
		var prevVersion int64
		if previous != nil {
			prevVersion = previous.version
		}
		version = prevVersion + 1
	}

	next := &runtimeSnapshot{
		version:           version,
		engagements:       make(map[string]*compiledEngagement, len(preparedEngagements)),
		research:          make(map[string]*compiledEngagement, len(preparedResearch)),
		cloud:             make(map[string]*compiledEngagement, len(preparedCloud)),
		cloudOSINT:        make(map[string]*compiledEngagement, len(preparedCloudOSINT)),
		anonymityRequired: map[string]bool{},
	}
	for _, id := range snapshot.AnonymityRequired {
		next.anonymityRequired[strings.TrimSpace(id)] = true
	}
	// Build a compiled guard, preserving limiter state per isolated principal
	// across snapshots. Each principal map reuses only its own limiter buckets.
	build := func(prev map[string]*compiledEngagement, p prepared) *compiledEngagement {
		rateSettings := normalizeRateSettings(p.guard.RateSettings)
		var limiter *ratelimit.Limiter
		if old := prev[p.id]; old != nil {
			old.limiter.Update(rateSettings, p.guard.RateRules)
			limiter = old.limiter
		}
		if limiter == nil {
			limiter = ratelimit.New(rateSettings, p.guard.RateRules, s.now)
		}
		return &compiledEngagement{
			guard:     p.guard,
			matcher:   p.matcher,
			ipMatcher: p.ipMatcher,
			limiter:   limiter,
		}
	}
	var prevEngagements, prevResearch, prevCloud, prevCloudOSINT map[string]*compiledEngagement
	if previous != nil {
		prevEngagements = previous.engagements
		prevResearch = previous.research
		prevCloud = previous.cloud
		prevCloudOSINT = previous.cloudOSINT
	}
	for _, p := range preparedEngagements {
		next.engagements[p.id] = build(prevEngagements, p)
	}
	for _, p := range preparedResearch {
		next.research[p.id] = build(prevResearch, p)
	}
	for _, p := range preparedCloud {
		next.cloud[p.id] = build(prevCloud, p)
	}
	for _, p := range preparedCloudOSINT {
		next.cloudOSINT[p.id] = build(prevCloudOSINT, p)
	}
	s.snap = next
	return version, nil
}

// AdminHandler returns the admin API handler:
//
//	GET  /admin/health
//	POST /admin/policy
//	GET  /admin/audit?since=<seq>
//
// Every admin route requires Authorization: Bearer <AdminToken>.
func (s *Server) AdminHandler() http.Handler {
	return http.HandlerFunc(s.handleAdmin)
}

func (s *Server) adminAuthorized(r *http.Request) bool {
	if s.adminToken == "" {
		return false
	}
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	scheme, token, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	return secureEqual(strings.TrimSpace(token), s.adminToken)
}

// SetAnonymity applies a targeted, idempotent per-engagement anonymity profile
// without replacing the policy snapshot or affecting other engagements.
func (s *Server) SetAnonymity(engagementID string, profile AnonymityProfile, require bool) error {
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return errors.New("engagement_id is required")
	}
	if err := profile.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.anonymity == nil {
		s.anonymity = map[string]anonymityEntry{}
	}
	s.anonymity[engagementID] = anonymityEntry{profile: profile, require: require}
	return nil
}

func (s *Server) handleAdminAnonymity(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 64*1024+1))
	if err != nil || len(body) > 64*1024 {
		writeJSONError(w, http.StatusBadRequest, "invalid anonymity request")
		return
	}
	var req struct {
		EngagementID     string           `json:"engagement_id"`
		Profile          AnonymityProfile `json:"profile"`
		RequireAnonymity bool             `json:"require_anonymity"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid anonymity request")
		return
	}
	if err := s.SetAnonymity(req.EngagementID, req.Profile, req.RequireAnonymity); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "engagement_id": req.EngagementID})
}

func (s *Server) handleAdmin(w http.ResponseWriter, r *http.Request) {
	if !s.adminAuthorized(r) {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	switch r.URL.Path {
	case "/admin/health":
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	case "/admin/anonymity":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleAdminAnonymity(w, r)
	case "/admin/policy":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleAdminPolicy(w, r)
	case "/admin/audit":
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleAdminAudit(w, r)
	default:
		writeJSONError(w, http.StatusNotFound, "not found")
	}
}

func rejectDuplicatePolicyJSONKeys(body []byte) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var walk func() error
	walk = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return err
				}
				key, ok := keyTok.(string)
				if !ok {
					return errors.New("object key must be a string")
				}
				if seen[key] {
					return fmt.Errorf("duplicate key %q", key)
				}
				seen[key] = true
				if err := walk(); err != nil {
					return err
				}
			}
			end, err := dec.Token()
			if err != nil {
				return err
			}
			if end != json.Delim('}') {
				return errors.New("unterminated object")
			}
			return nil
		case '[':
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			end, err := dec.Token()
			if err != nil {
				return err
			}
			if end != json.Delim(']') {
				return errors.New("unterminated array")
			}
			return nil
		default:
			return errors.New("unexpected JSON delimiter")
		}
	}
	if err := walk(); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("trailing data")
		}
		return err
	}
	return nil
}

func (s *Server) handleAdminPolicy(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxPolicyBodyBytes+1))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid policy snapshot: read failed")
		return
	}
	if len(body) > maxPolicyBodyBytes {
		writeJSONError(w, http.StatusBadRequest, "invalid policy snapshot: too large")
		return
	}
	if err := rejectDuplicatePolicyJSONKeys(body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid policy snapshot: "+err.Error())
		return
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var snapshot PolicySnapshot
	if err := decoder.Decode(&snapshot); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid policy snapshot: "+err.Error())
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeJSONError(w, http.StatusBadRequest, "invalid policy snapshot: trailing data")
		return
	}
	version, err := s.replaceSnapshot(snapshot)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid policy snapshot: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]int64{"version": version})
}

func (s *Server) handleAdminAudit(w http.ResponseWriter, r *http.Request) {
	since := int64(0)
	if raw := r.URL.Query().Get("since"); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed < 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid since")
			return
		}
		since = parsed
	}
	entries, next := s.audit.since(since)
	writeJSON(w, http.StatusOK, struct {
		Entries []AuditEntry `json:"entries"`
		NextSeq int64        `json:"next_seq"`
	}{Entries: entries, NextSeq: next})
}

// ProxyHandler returns the HTTP proxy / CONNECT handler.
func (s *Server) ProxyHandler() http.Handler {
	return http.HandlerFunc(s.handleProxy)
}

type proxyCredentials struct {
	user    string
	pass    string
	present bool
	err     error
}

func extractProxyCredentials(r *http.Request) proxyCredentials {
	if raw := strings.TrimSpace(r.Header.Get("Proxy-Authorization")); raw != "" {
		scheme, encoded, ok := strings.Cut(raw, " ")
		if !ok || !strings.EqualFold(scheme, "Basic") {
			return proxyCredentials{err: errors.New("unsupported proxy authorization")}
		}
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
		if err != nil {
			return proxyCredentials{err: errors.New("invalid proxy authorization encoding")}
		}
		user, pass, found := strings.Cut(string(decoded), ":")
		if !found || user == "" {
			return proxyCredentials{err: errors.New("invalid proxy credentials")}
		}
		return proxyCredentials{user: user, pass: pass, present: true}
	}
	if r.URL != nil && r.URL.User != nil {
		user := r.URL.User.Username()
		pass, _ := r.URL.User.Password()
		if user == "" {
			return proxyCredentials{err: errors.New("invalid proxy credentials")}
		}
		return proxyCredentials{user: user, pass: pass, present: true}
	}
	return proxyCredentials{}
}

func secureEqual(got, want string) bool {
	gotHash := sha256.Sum256([]byte(got))
	wantHash := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(gotHash[:], wantHash[:]) == 1
}

func parseConnectTarget(r *http.Request) (scope.Target, error) {
	authority := strings.TrimSpace(r.Host)
	if authority == "" && r.URL != nil {
		authority = strings.TrimSpace(r.URL.Host)
	}
	if authority == "" || strings.ContainsAny(authority, "/?#@ \t\r\n") {
		return scope.Target{}, errors.New("invalid CONNECT target")
	}
	target, err := scope.ParseTarget("https://" + authority)
	if err != nil || target.Host == "" {
		return scope.Target{}, errors.New("invalid CONNECT target")
	}
	return target, nil
}

func parseHTTPProxyTarget(r *http.Request) (scope.Target, error) {
	if r.URL == nil || !r.URL.IsAbs() || r.URL.Host == "" {
		return scope.Target{}, errors.New("not a proxy request")
	}
	clean := *r.URL
	clean.User = nil
	target, err := scope.ParseTarget(clean.String())
	if err != nil {
		return scope.Target{}, errors.New("invalid proxy target")
	}
	return target, nil
}

func parseRequestTarget(r *http.Request) (scope.Target, bool, error) {
	if strings.EqualFold(r.Method, http.MethodConnect) {
		target, err := parseConnectTarget(r)
		return target, true, err
	}
	target, err := parseHTTPProxyTarget(r)
	return target, false, err
}

var metadataIPs = []net.IP{
	net.ParseIP("169.254.169.254"),
	net.ParseIP("100.100.100.200"),
	net.ParseIP("fd00:ec2::254"),
}

// isPrivateOrLocalIP reports whether ip is loopback, private, link-local,
// metadata, unspecified, multicast, or otherwise non-public.
func isPrivateOrLocalIP(ip net.IP) bool {
	if ip == nil {
		return true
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
	for _, metadata := range metadataIPs {
		if ip.Equal(metadata) {
			return true
		}
	}
	return false
}

// selectValidatedIP picks the first candidate IP that is usable: it must not
// be excluded by an IP/CIDR exclude rule, port rules must allow the target
// port, and private/loopback/link-local addresses require an explicit IP/CIDR
// allow rule match.
func selectValidatedIP(m *scope.Matcher, ips []net.IP, port int) ipSelection {
	lastReason := "no usable resolved address"
	lastRule := ""
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		ipString := ip.String()
		result := m.CheckHost(ipString, port)
		if result.Excluded {
			lastReason = fmt.Sprintf("resolved IP %s %s", ipString, result.Reason)
			lastRule = scopeRuleLabel(result)
			continue
		}
		if result.PortDenied {
			lastReason = fmt.Sprintf("resolved IP %s: %s", ipString, result.Reason)
			lastRule = ""
			continue
		}
		if isPrivateOrLocalIP(ip) && !result.Allowed {
			lastReason = fmt.Sprintf("resolved IP %s is private/loopback/link-local and not explicitly allowed", ipString)
			lastRule = ""
			continue
		}
		return ipSelection{ip: ip}
	}
	return ipSelection{reason: lastReason, rule: lastRule}
}

type ipSelection struct {
	ip     net.IP
	reason string
	rule   string
}

// selectExplicitIP picks the first resolved IP that is authorized by an
// explicit ip or cidr allow rule at the target port, honoring excludes and
// port rules. It is used when a hostname has no matching host-level allow rule
// but resolves to an explicitly allowed address; an explicit IP/CIDR match
// also satisfies the private/loopback/link-local requirement.
func selectExplicitIP(m *scope.Matcher, ips []net.IP, port int) ipSelection {
	lastReason := "no resolved address allowed by an explicit IP/CIDR rule"
	lastRule := ""
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		ipString := ip.String()
		result := m.CheckHost(ipString, port)
		if result.Allowed {
			return ipSelection{ip: ip, rule: scopeRuleLabel(result)}
		}
		if result.Excluded {
			lastReason = fmt.Sprintf("resolved IP %s %s", ipString, result.Reason)
			lastRule = scopeRuleLabel(result)
			continue
		}
		if result.PortDenied {
			lastReason = fmt.Sprintf("resolved IP %s: %s", ipString, result.Reason)
			lastRule = ""
		}
	}
	return ipSelection{reason: lastReason, rule: lastRule}
}

func limitErrorFrom(err error) (*ratelimit.LimitError, bool) {
	var pointer *ratelimit.LimitError
	if errors.As(err, &pointer) && pointer != nil {
		return pointer, true
	}
	var value ratelimit.LimitError
	if errors.As(err, &value) {
		return &value, true
	}
	return nil, false
}

func elapsedMS(d time.Duration) int64 {
	if d <= 0 {
		return 0
	}
	ms := d.Milliseconds()
	if ms < 0 {
		return 0
	}
	return ms
}

func retryAfterSeconds(limitErr *ratelimit.LimitError) int {
	if limitErr.RetryAfter > 0 {
		seconds := int(math.Ceil(limitErr.RetryAfter.Seconds()))
		if seconds < 1 {
			seconds = 1
		}
		return seconds
	}
	return quotaRetryAfterSeconds
}

func (s *Server) effectiveAnonymity(engagementID string, guard EngagementGuard, snap *runtimeSnapshot) (AnonymityProfile, bool) {
	require := guard.RequireAnonymity || (guard.Anonymity != nil && guard.Anonymity.Required)
	if snap != nil && snap.anonymityRequired[engagementID] {
		require = true
	}
	var profile *AnonymityProfile
	if guard.Anonymity != nil {
		p := *guard.Anonymity
		profile = &p
	}
	s.mu.RLock()
	entry, ok := s.anonymity[engagementID]
	s.mu.RUnlock()
	if ok {
		p := entry.profile
		profile = &p
		if entry.require {
			require = true
		}
	}
	if !require && profile == nil {
		return AnonymityProfile{}, false
	}
	if profile == nil {
		return AnonymityProfile{Required: true}, true
	}
	return *profile, true
}

func ipClassForTor(ip net.IP) string {
	v4 := ip.To4()
	if v4 == nil {
		return "forbidden"
	}
	if v4.Equal(net.IPv4(169, 254, 169, 254)) || v4[0] == 127 || v4.Equal(net.IPv4zero) || v4[0] >= 224 {
		return "forbidden"
	}
	if v4[0] == 10 || (v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31) || (v4[0] == 192 && v4[1] == 168) || (v4[0] == 169 && v4[1] == 254) {
		return "private"
	}
	return "public"
}

func (s *Server) denyTor(w http.ResponseWriter, r *http.Request, creds proxyCredentials, host string, port int, reason string, status int) {
	s.appendAudit(AuditEntry{EngagementID: creds.user, Host: host, Method: r.Method, Action: actionDeny, Reason: reason, Port: port, Status: status})
	writeProxyError(w, status, reason, false)
}

func (s *Server) handleProxy(w http.ResponseWriter, r *http.Request) {
	creds := extractProxyCredentials(r)
	target, isConnect, targetErr := parseRequestTarget(r)
	hostForAudit := target.Host
	portForAudit := target.Port

	if targetErr != nil {
		reason := "invalid proxy target"
		if strings.Contains(strings.ToLower(targetErr.Error()), "not a proxy") {
			reason = "not a proxy request"
		}
		status := http.StatusBadRequest
		s.appendAudit(AuditEntry{
			EngagementID: creds.user,
			Host:         hostForAudit,
			Method:       r.Method,
			Action:       actionDeny,
			Reason:       reason,
			Port:         portForAudit,
			Status:       status,
		})
		writeProxyError(w, status, reason, false)
		return
	}

	if creds.err != nil {
		status := http.StatusProxyAuthRequired
		s.appendAudit(AuditEntry{
			Host:   hostForAudit,
			Method: r.Method,
			Action: actionDeny,
			Reason: "invalid proxy credentials",
			Port:   portForAudit,
			Status: status,
		})
		writeProxyError(w, status, "invalid proxy credentials", true)
		return
	}
	if !creds.present {
		status := http.StatusProxyAuthRequired
		s.appendAudit(AuditEntry{
			Host:   hostForAudit,
			Method: r.Method,
			Action: actionDeny,
			Reason: "proxy authentication required",
			Port:   portForAudit,
			Status: status,
		})
		writeProxyError(w, status, "proxy authentication required", true)
		return
	}

	snapshot := s.currentSnapshot()
	if snapshot == nil {
		status := http.StatusForbidden
		reason := "no policy snapshot"
		s.appendAudit(AuditEntry{
			EngagementID: creds.user,
			Host:         hostForAudit,
			Method:       r.Method,
			Action:       actionDeny,
			Reason:       reason,
			Port:         portForAudit,
			Status:       status,
		})
		writeProxyError(w, status, reason, false)
		return
	}

	var engagement *compiledEngagement
	switch {
	case strings.HasPrefix(creds.user, CloudOSINTPrincipalPrefix):
		engagement = snapshot.cloudOSINT[strings.TrimPrefix(creds.user, CloudOSINTPrincipalPrefix)]
	case strings.HasPrefix(creds.user, CloudPrincipalPrefix):
		engagement = snapshot.cloud[strings.TrimPrefix(creds.user, CloudPrincipalPrefix)]
	case strings.HasPrefix(creds.user, ResearchPrincipalPrefix):
		engagement = snapshot.research[strings.TrimPrefix(creds.user, ResearchPrincipalPrefix)]
	default:
		engagement = snapshot.engagements[creds.user]
	}
	if engagement == nil {
		status := http.StatusProxyAuthRequired
		reason := "unknown engagement"
		s.appendAudit(AuditEntry{
			EngagementID: creds.user,
			Host:         hostForAudit,
			Method:       r.Method,
			Action:       actionDeny,
			Reason:       reason,
			Port:         portForAudit,
			Status:       status,
		})
		writeProxyError(w, status, reason, true)
		return
	}
	if engagement.guard.ProxySecret == "" || !secureEqual(creds.pass, engagement.guard.ProxySecret) {
		status := http.StatusProxyAuthRequired
		s.appendAudit(AuditEntry{
			EngagementID: creds.user,
			Host:         hostForAudit,
			Method:       r.Method,
			Action:       actionDeny,
			Reason:       "invalid proxy credentials",
			Port:         portForAudit,
			Status:       status,
		})
		writeProxyError(w, status, "invalid proxy credentials", true)
		return
	}
	anonProfile, anonymous := s.effectiveAnonymity(creds.user, engagement.guard, snapshot)
	if anonymous {
		if !anonProfile.Enabled {
			s.denyTor(w, r, creds, hostForAudit, portForAudit, "tor_profile_required", http.StatusForbidden)
			return
		}
		if s.tor == nil {
			s.denyTor(w, r, creds, hostForAudit, portForAudit, "tor_unavailable", http.StatusForbidden)
			return
		}
		if target.IP != "" && strings.Contains(target.IP, ":") {
			s.denyTor(w, r, creds, hostForAudit, portForAudit, "ipv6_denied", http.StatusForbidden)
			return
		}
	}

	var match scope.MatchResult
	if isConnect {
		match = engagement.matcher.CheckHost(target.Host, target.Port)
	} else {
		clean := *r.URL
		clean.User = nil
		match = engagement.matcher.CheckURL(clean.String())
	}
	matchedRule := scopeRuleLabel(match)
	viaResolvedIP := false
	if !match.Allowed {
		// A hostname target with no matching host-level allow rule may still
		// be authorized by an explicit ip/cidr allow rule matching one of its
		// resolved addresses. Excludes and port denials always win.
		if target.IP == "" && !match.Excluded && !match.PortDenied && engagement.ipMatcher.HasIPAllowRules() {
			viaResolvedIP = true
		} else {
			status := http.StatusForbidden
			s.appendAudit(AuditEntry{
				EngagementID: creds.user,
				Host:         hostForAudit,
				Method:       r.Method,
				Action:       actionDeny,
				Reason:       match.Reason,
				Rule:         matchedRule,
				Port:         portForAudit,
				Status:       status,
			})
			writeProxyError(w, status, "request blocked by scope", false)
			return
		}
	}

	var chosen net.IP
	var waitMS int64
	if target.IP != "" {
		ip := net.ParseIP(target.IP)
		if ip == nil {
			status := http.StatusBadRequest
			s.appendAudit(AuditEntry{
				EngagementID: creds.user,
				Host:         hostForAudit,
				Method:       r.Method,
				Action:       actionDeny,
				Reason:       "invalid target IP",
				Rule:         matchedRule,
				Port:         portForAudit,
				Status:       status,
			})
			writeProxyError(w, status, "invalid target IP", false)
			return
		}
		if anonymous {
			switch ipClassForTor(ip) {
			case "forbidden":
				s.denyTor(w, r, creds, hostForAudit, portForAudit, "tor_target_forbidden", http.StatusForbidden)
				return
			case "private":
				s.denyTor(w, r, creds, hostForAudit, portForAudit, "tor_private_target_denied", http.StatusForbidden)
				return
			}
		}
		selection := selectValidatedIP(engagement.ipMatcher, []net.IP{ip}, target.Port)
		if selection.ip == nil {
			status := http.StatusForbidden
			s.appendAudit(AuditEntry{
				EngagementID: creds.user,
				Host:         hostForAudit,
				Method:       r.Method,
				Action:       actionDeny,
				Reason:       selection.reason,
				Rule:         selection.rule,
				Port:         portForAudit,
				Status:       status,
			})
			writeProxyError(w, status, "target IP is not allowed", false)
			return
		}
		chosen = selection.ip
	} else {
		dnsStart := s.now()
		if err := engagement.limiter.AcquireDNS(r.Context(), target.Host, creds.user); err != nil {
			waitMS = elapsedMS(s.now().Sub(dnsStart))
			if limitErr, ok := limitErrorFrom(err); ok {
				action := limitErr.Reason
				if action == "" {
					action = ratelimit.ReasonRateLimited
				}
				s.appendAudit(AuditEntry{
					EngagementID: creds.user,
					Host:         hostForAudit,
					Method:       r.Method,
					Action:       action,
					Reason:       limitErr.Error(),
					Rule:         matchedRule,
					Port:         portForAudit,
					Status:       http.StatusTooManyRequests,
					WaitMS:       waitMS,
				})
				writeRateLimit(w, limitErr)
				return
			}
			status := http.StatusServiceUnavailable
			s.appendAudit(AuditEntry{
				EngagementID: creds.user,
				Host:         hostForAudit,
				Method:       r.Method,
				Action:       actionDeny,
				Reason:       "dns rate limiter unavailable",
				Rule:         matchedRule,
				Port:         portForAudit,
				Status:       status,
				WaitMS:       waitMS,
			})
			writeProxyError(w, status, "dns rate limiter unavailable", false)
			return
		}
		waitMS = elapsedMS(s.now().Sub(dnsStart))

		lookupIP := s.resolver.LookupIP
		if anonymous {
			lookupIP = s.tor.ResolveViaTor
		}
		ips, err := lookupIP(r.Context(), target.Host)
		if err != nil || len(ips) == 0 {
			status := http.StatusForbidden
			if anonymous {
				status = http.StatusBadGateway
				s.denyTor(w, r, creds, hostForAudit, portForAudit, "tor_unavailable", status)
				return
			}
			reason := "resolution returned no addresses"
			if err != nil {
				reason = "resolution failed: " + err.Error()
			}
			s.appendAudit(AuditEntry{
				EngagementID: creds.user,
				Host:         hostForAudit,
				Method:       r.Method,
				Action:       actionDeny,
				Reason:       reason,
				Rule:         matchedRule,
				Port:         portForAudit,
				Status:       status,
				WaitMS:       waitMS,
			})
			writeProxyError(w, status, "resolution failed", false)
			return
		}

		if anonymous {
			hasPublic, hasPrivate, hasForbidden := false, false, false
			for _, ip := range ips {
				switch ipClassForTor(ip) {
				case "public":
					hasPublic = true
				case "private":
					hasPrivate = true
				default:
					hasForbidden = true
				}
			}
			switch {
			case hasForbidden:
				s.denyTor(w, r, creds, hostForAudit, portForAudit, "tor_target_forbidden", http.StatusForbidden)
				return
			case hasPublic && hasPrivate:
				s.denyTor(w, r, creds, hostForAudit, portForAudit, "tor_mixed_target_denied", http.StatusForbidden)
				return
			case hasPrivate:
				s.denyTor(w, r, creds, hostForAudit, portForAudit, "tor_private_target_denied", http.StatusForbidden)
				return
			}
		}
		var selection ipSelection
		if viaResolvedIP {
			selection = selectExplicitIP(engagement.ipMatcher, ips, target.Port)
		} else {
			selection = selectValidatedIP(engagement.ipMatcher, ips, target.Port)
		}
		if selection.ip == nil {
			status := http.StatusForbidden
			s.appendAudit(AuditEntry{
				EngagementID: creds.user,
				Host:         hostForAudit,
				Method:       r.Method,
				Action:       actionDeny,
				Reason:       selection.reason,
				Rule:         selection.rule,
				Port:         portForAudit,
				Status:       status,
				WaitMS:       waitMS,
			})
			writeProxyError(w, status, "resolved address is not allowed", false)
			return
		}
		chosen = selection.ip
		if viaResolvedIP {
			matchedRule = selection.rule
		}
	}

	acquireStart := s.now()
	release, err := engagement.limiter.Acquire(r.Context(), target.Host, creds.user)
	waitMS += elapsedMS(s.now().Sub(acquireStart))
	if err != nil {
		if limitErr, ok := limitErrorFrom(err); ok {
			action := limitErr.Reason
			if action == "" {
				action = ratelimit.ReasonRateLimited
			}
			s.appendAudit(AuditEntry{
				EngagementID: creds.user,
				Host:         hostForAudit,
				Method:       r.Method,
				Action:       action,
				Reason:       limitErr.Error(),
				Rule:         matchedRule,
				Port:         portForAudit,
				Status:       http.StatusTooManyRequests,
				WaitMS:       waitMS,
			})
			writeRateLimit(w, limitErr)
			return
		}
		status := http.StatusServiceUnavailable
		s.appendAudit(AuditEntry{
			EngagementID: creds.user,
			Host:         hostForAudit,
			Method:       r.Method,
			Action:       actionDeny,
			Reason:       "rate limiter unavailable",
			Rule:         matchedRule,
			Port:         portForAudit,
			Status:       status,
			WaitMS:       waitMS,
		})
		writeProxyError(w, status, "rate limiter unavailable", false)
		return
	}
	defer release()

	if isConnect {
		s.forwardConnect(w, r, chosen, target, creds.user, matchedRule, waitMS, anonymous, anonProfile)
		return
	}
	s.forwardHTTP(w, r, chosen, target, creds.user, matchedRule, waitMS, anonymous, anonProfile)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func writeProxyError(w http.ResponseWriter, status int, message string, proxyAuth bool) {
	if proxyAuth {
		w.Header().Set("Proxy-Authenticate", `Basic realm="rtguard"`)
	}
	writeJSONError(w, status, message)
}

func writeRateLimit(w http.ResponseWriter, limitErr *ratelimit.LimitError) {
	w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds(limitErr)))
	writeJSONError(w, http.StatusTooManyRequests, limitErr.Error())
}

func headerTokenSet(values []string) map[string]bool {
	set := make(map[string]bool)
	for _, value := range values {
		for _, token := range strings.Split(value, ",") {
			token = strings.TrimSpace(strings.ToLower(token))
			if token != "" {
				set[token] = true
			}
		}
	}
	return set
}

func isHopByHopHeader(name string) bool {
	switch strings.ToLower(name) {
	case "connection", "proxy-connection", "keep-alive", "proxy-authenticate",
		"proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade":
		return true
	}
	return false
}

func sanitizeRequestHeaders(original http.Header) http.Header {
	out := make(http.Header, len(original))
	connectionTokens := headerTokenSet(original.Values("Connection"))
	for name, values := range original {
		lower := strings.ToLower(name)
		if lower == "host" || isHopByHopHeader(name) || connectionTokens[lower] {
			continue
		}
		if lower == "proxy-authorization" || lower == "proxy-connection" || lower == "proxy-authenticate" {
			continue
		}
		out[name] = append([]string(nil), values...)
	}
	return out
}

func copyResponseHeaders(destination, source http.Header) {
	connectionTokens := headerTokenSet(source.Values("Connection"))
	for name, values := range source {
		lower := strings.ToLower(name)
		if isHopByHopHeader(name) || connectionTokens[lower] {
			continue
		}
		for _, value := range values {
			destination.Add(name, value)
		}
	}
}

func (s *Server) forwardHTTP(w http.ResponseWriter, r *http.Request, ip net.IP, target scope.Target, engagementID, rule string, waitMS int64, anonymous bool, anon AnonymityProfile) {
	outReq := r.Clone(r.Context())
	cleanURL := *r.URL
	cleanURL.User = nil
	cleanURL.Scheme = target.Scheme
	outReq.URL = &cleanURL
	outReq.RequestURI = ""
	outReq.TransferEncoding = nil
	outReq.Header = sanitizeRequestHeaders(r.Header)
	if anonymous {
		for _, h := range anonymityHeaders() {
			outReq.Header.Del(h)
		}
		ua, lang := torUAFor(engagementID)
		outReq.Header.Set("User-Agent", ua)
		outReq.Header.Set("Accept-Language", lang)
	}
	if r.Host != "" {
		outReq.Host = r.Host
	} else {
		outReq.Host = cleanURL.Host
	}

	dialAddress := net.JoinHostPort(ip.String(), strconv.Itoa(target.Port))
	dial := s.dialer
	if anonymous {
		dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return s.tor.DialViaTor(ctx, anon.SocksUsername, anon.SocksPassword, network, addr)
		}
	}
	transport := &http.Transport{
		Proxy:              nil,
		DisableCompression: true,
		ForceAttemptHTTP2:  false,
		DialContext: func(ctx context.Context, _ string, _ string) (net.Conn, error) {
			return dial(ctx, "tcp", dialAddress)
		},
	}
	if target.Scheme == "https" {
		transport.TLSClientConfig = &tls.Config{
			ServerName: target.Host,
			MinVersion: tls.VersionTLS12,
		}
	}
	defer transport.CloseIdleConnections()

	response, err := transport.RoundTrip(outReq)
	if err != nil {
		status := http.StatusBadGateway
		s.appendAudit(AuditEntry{
			EngagementID: engagementID,
			Host:         target.Host,
			Method:       r.Method,
			Action:       actionDeny,
			Reason:       "upstream request failed",
			Rule:         rule,
			Port:         target.Port,
			Status:       status,
			WaitMS:       waitMS,
		})
		writeProxyError(w, status, "upstream request failed", false)
		return
	}
	defer response.Body.Close()

	s.appendAudit(AuditEntry{
		EngagementID: engagementID,
		Host:         target.Host,
		Method:       r.Method,
		Action:       actionAllow,
		Reason:       "forwarded",
		Rule:         rule,
		Port:         target.Port,
		Status:       response.StatusCode,
		WaitMS:       waitMS,
	})

	copyResponseHeaders(w.Header(), response.Header)
	w.WriteHeader(response.StatusCode)
	_, _ = io.Copy(w, response.Body)
}

func closeWrite(conn net.Conn) {
	if half, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = half.CloseWrite()
		return
	}
	_ = conn.Close()
}

func (s *Server) forwardConnect(w http.ResponseWriter, r *http.Request, ip net.IP, target scope.Target, engagementID, rule string, waitMS int64, anonymous bool, anon AnonymityProfile) {
	dialAddress := net.JoinHostPort(ip.String(), strconv.Itoa(target.Port))
	dial := s.dialer
	if anonymous {
		dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return s.tor.DialViaTor(ctx, anon.SocksUsername, anon.SocksPassword, network, addr)
		}
	}
	upstream, err := dial(r.Context(), "tcp", dialAddress)
	if err != nil {
		status := http.StatusBadGateway
		s.appendAudit(AuditEntry{
			EngagementID: engagementID,
			Host:         target.Host,
			Method:       r.Method,
			Action:       actionDeny,
			Reason:       "dial failed",
			Rule:         rule,
			Port:         target.Port,
			Status:       status,
			WaitMS:       waitMS,
		})
		writeProxyError(w, status, "upstream dial failed", false)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		_ = upstream.Close()
		status := http.StatusInternalServerError
		s.appendAudit(AuditEntry{
			EngagementID: engagementID,
			Host:         target.Host,
			Method:       r.Method,
			Action:       actionDeny,
			Reason:       "connection hijack unsupported",
			Rule:         rule,
			Port:         target.Port,
			Status:       status,
			WaitMS:       waitMS,
		})
		writeProxyError(w, status, "connection hijack unsupported", false)
		return
	}
	clientConn, brw, err := hijacker.Hijack()
	if err != nil {
		_ = upstream.Close()
		s.appendAudit(AuditEntry{
			EngagementID: engagementID,
			Host:         target.Host,
			Method:       r.Method,
			Action:       actionDeny,
			Reason:       "connection hijack failed",
			Rule:         rule,
			Port:         target.Port,
			Status:       http.StatusInternalServerError,
			WaitMS:       waitMS,
		})
		return
	}

	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		_ = clientConn.Close()
		_ = upstream.Close()
		s.appendAudit(AuditEntry{
			EngagementID: engagementID,
			Host:         target.Host,
			Method:       r.Method,
			Action:       actionDeny,
			Reason:       "client connection write failed",
			Rule:         rule,
			Port:         target.Port,
			Status:       http.StatusBadGateway,
			WaitMS:       waitMS,
		})
		return
	}

	s.appendAudit(AuditEntry{
		EngagementID: engagementID,
		Host:         target.Host,
		Method:       r.Method,
		Action:       actionAllow,
		Reason:       "connect allowed",
		Rule:         rule,
		Port:         target.Port,
		Status:       http.StatusOK,
		WaitMS:       waitMS,
	})

	if brw != nil && brw.Reader.Buffered() > 0 {
		if _, err := io.CopyN(upstream, brw.Reader, int64(brw.Reader.Buffered())); err != nil {
			_ = clientConn.Close()
			_ = upstream.Close()
			return
		}
	}

	copyDone := make(chan struct{})
	go func() {
		defer close(copyDone)
		_, _ = io.Copy(upstream, clientConn)
		closeWrite(upstream)
	}()
	_, _ = io.Copy(clientConn, upstream)
	_ = clientConn.Close()
	_ = upstream.Close()
	<-copyDone
}
