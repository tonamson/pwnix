package intel

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"pwnix/internal/domain"
)

// M8 OSINT passive recon provider defaults and bounds.
const (
	osintDefaultBaseCRTSh          = "https://crt.sh"
	osintDefaultBaseURLScan        = "https://urlscan.io"
	osintDefaultBaseShodan         = "https://api.shodan.io"
	osintDefaultBaseCensys         = "https://search.censys.io"
	osintDefaultBaseSecurityTrails = "https://api.securitytrails.com"

	osintDefaultLimit = 25
	osintMaxLimit     = 100
	osintMaxRecordTxt = 240
)

// OSINTRequest is the input to Service.OSINTLookup.
type OSINTRequest struct {
	Provider string `json:"provider"`
	Domain   string `json:"domain"`
	Limit    int    `json:"limit"`
}

// OSINTRecord is one normalized passive OSINT observation.
type OSINTRecord struct {
	Host      string `json:"host,omitempty"`
	URL       string `json:"url,omitempty"`
	IP        string `json:"ip,omitempty"`
	Port      int    `json:"port,omitempty"`
	Product   string `json:"product,omitempty"`
	FirstSeen string `json:"first_seen,omitempty"`
	LastSeen  string `json:"last_seen,omitempty"`
	Source    string `json:"source,omitempty"`
}

// OSINTResult is the bounded, cached result of one OSINT provider lookup.
type OSINTResult struct {
	Provider  string        `json:"provider"`
	Domain    string        `json:"domain"`
	Records   []OSINTRecord `json:"records"`
	Total     int           `json:"total"`
	Cached    bool          `json:"cached"`
	Stale     bool          `json:"stale"`
	Truncated bool          `json:"truncated"`
	Citation  Citation      `json:"citation"`
	QueriedAt time.Time     `json:"queried_at"`
}

type osintCachePayload struct {
	Records   []OSINTRecord `json:"records"`
	Total     int           `json:"total"`
	Truncated bool          `json:"truncated"`
}

// DefaultOSINTBaseURL returns the default base URL for an OSINT provider kind,
// or "" for non-OSINT kinds.
func DefaultOSINTBaseURL(kind domain.IntelProviderKind) string {
	switch kind {
	case domain.IntelProviderCRTSh:
		return osintDefaultBaseCRTSh
	case domain.IntelProviderURLScan:
		return osintDefaultBaseURLScan
	case domain.IntelProviderShodan:
		return osintDefaultBaseShodan
	case domain.IntelProviderCensys:
		return osintDefaultBaseCensys
	case domain.IntelProviderSecurityTrails:
		return osintDefaultBaseSecurityTrails
	}
	return ""
}

// osintResolveBaseURL is the shared OSINT base-resolution helper: a validated
// provider BaseURL override wins (trimmed, no trailing slash), else the default
// per-kind base URL. Both OSINTLookup and ProbeProvider use this helper.
func osintResolveBaseURL(kind domain.IntelProviderKind, override string) string {
	if v := strings.TrimSpace(override); v != "" {
		return strings.TrimRight(v, "/")
	}
	return DefaultOSINTBaseURL(kind)
}

var osintSecretMarkers = []string{
	"akia", "ghp_", "gho_", "ghu_", "ghs_", "github_pat_", "sk-", "sk_live", "sk_test",
	"xoxb-", "bearer", "password", "passwd", "secret", "token", "api_key", "apikey",
	"api-key", "private-key", "privatekey",
}

// ValidateOSINTDomain validates and normalizes an OSINT lookup domain: lower-
// case DNS hostname (2+ labels, RFC 1123 labels, <=253), no IP literal, URL,
// scheme, path, userinfo, whitespace or control characters, and no secret-like
// marker. It returns the lowercased domain.
func ValidateOSINTDomain(raw string) (string, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return "", errors.New("domain must be a non-empty value without surrounding whitespace")
	}
	if len(raw) > 253 {
		return "", errors.New("domain exceeds 253 characters")
	}
	for _, r := range raw {
		if r > 127 || r == 0 || unicode.IsControl(r) {
			return "", errors.New("domain contains invalid or control characters")
		}
	}
	if strings.Contains(raw, "://") || strings.ContainsAny(raw, "/\\ \t\r\n@?#%") {
		return "", errors.New("domain must be a bare DNS hostname (no scheme, path, userinfo or whitespace)")
	}
	lower := strings.ToLower(raw)
	if strings.HasSuffix(lower, ".") {
		return "", errors.New("domain must not end with a dot")
	}
	if addr, err := netip.ParseAddr(lower); err == nil && addr.IsValid() {
		return "", errors.New("domain must not be an IP literal")
	}
	for _, marker := range osintSecretMarkers {
		if strings.Contains(lower, marker) {
			return "", errors.New("domain contains a secret-like pattern")
		}
	}
	labels := strings.Split(lower, ".")
	if len(labels) < 2 {
		return "", errors.New("domain must contain at least two labels")
	}
	for i, label := range labels {
		if label == "" || len(label) > 63 {
			return "", errors.New("domain label length is invalid")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("domain label must not start or end with a hyphen")
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", errors.New("domain contains an unsupported character")
			}
		}
		if i == len(labels)-1 {
			hasLetter := false
			for _, c := range label {
				if c >= 'a' && c <= 'z' {
					hasLetter = true
					break
				}
			}
			if !hasLetter {
				return "", errors.New("domain top-level label must contain a letter")
			}
		}
	}
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return "", errors.New("localhost domain is not allowed")
	}
	return lower, nil
}

func osintBaseHost(baseURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || u == nil || u.Scheme == "" || u.Hostname() == "" {
		return "", errors.New("osint: provider base URL is invalid")
	}
	if u.User != nil {
		return "", errors.New("osint: provider base URL must not include userinfo")
	}
	return strings.ToLower(u.Hostname()), nil
}

func osintLicenseNote(kind domain.IntelProviderKind) string {
	switch kind {
	case domain.IntelProviderCRTSh:
		return "crt.sh certificate transparency data (public CT logs; respect crt.sh rate limits)"
	case domain.IntelProviderURLScan:
		return "URLScan.io terms; query results are untrusted"
	case domain.IntelProviderShodan:
		return "Shodan API terms"
	case domain.IntelProviderCensys:
		return "Censys API terms"
	case domain.IntelProviderSecurityTrails:
		return "SecurityTrails API terms"
	}
	return ""
}

func (s *Service) osintProvider(ctx context.Context, kind domain.IntelProviderKind) (*domain.IntelProvider, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("intel: service requires a store")
	}
	providers, err := s.Store.ListIntelProviders(ctx)
	if err != nil {
		return nil, errors.New("intel: load intel providers failed")
	}
	for i := range providers {
		if providers[i].Kind != kind {
			continue
		}
		p := providers[i]
		if !p.Enabled {
			return nil, fmt.Errorf("%w: %s", ErrSourceDisabled, kind)
		}
		return &p, nil
	}
	return nil, fmt.Errorf("%w: %s", ErrSourceDisabled, kind)
}

func validateOSINTKeyForKind(kind domain.IntelProviderKind, apiKey string) error {
	apiKey = strings.TrimSpace(apiKey)
	switch kind {
	case domain.IntelProviderShodan, domain.IntelProviderCensys, domain.IntelProviderSecurityTrails:
		if apiKey == "" {
			return fmt.Errorf("osint: provider %s requires an API key", kind)
		}
	}
	if kind == domain.IntelProviderCensys {
		id, secret, ok := strings.Cut(apiKey, ":")
		if !ok || strings.TrimSpace(id) == "" || strings.TrimSpace(secret) == "" {
			return errors.New("osint: censys API key format is invalid (expected api_id:api_secret)")
		}
	}
	return nil
}

func cleanOSINTField(raw string, maxRunes int) string {
	s := strings.ToValidUTF8(raw, "")
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f:
			continue
		default:
			b.WriteRune(r)
		}
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	out = RedactSecrets(out, nil)
	if maxRunes > 0 && utf8.RuneCountInString(out) > maxRunes {
		out = string([]rune(out)[:maxRunes])
	}
	return out
}

func normalizeOSINTIP(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return ""
	}
	addr, err := netip.ParseAddr(v)
	if err != nil || !addr.IsValid() || addr.Zone() != "" {
		return ""
	}
	return addr.Unmap().String()
}

func normalizeOSINTHost(raw string) string {
	h := strings.ToLower(strings.TrimSuffix(cleanOSINTField(raw, 253), "."))
	if h == "" {
		return ""
	}
	check := strings.TrimPrefix(h, "*.")
	if check == "" || len(check) > 253 {
		return ""
	}
	if _, err := netip.ParseAddr(check); err == nil {
		return h
	}
	labels := strings.Split(check, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return ""
			}
		}
	}
	return h
}

func normalizeOSINTURL(raw string) string {
	v := cleanOSINTField(raw, 2048)
	if v == "" {
		return ""
	}
	u, err := url.Parse(v)
	if err != nil || u == nil || u.Hostname() == "" || u.User != nil {
		return ""
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return ""
	}
	return v
}

func sanitizeOSINTRecord(rec OSINTRecord) OSINTRecord {
	return OSINTRecord{
		Host:      normalizeOSINTHost(rec.Host),
		URL:       normalizeOSINTURL(rec.URL),
		IP:        normalizeOSINTIP(rec.IP),
		Port:      rec.Port,
		Product:   cleanOSINTField(rec.Product, 128),
		FirstSeen: cleanOSINTField(rec.FirstSeen, 64),
		LastSeen:  cleanOSINTField(rec.LastSeen, 64),
		Source:    cleanOSINTField(rec.Source, 32),
	}
}

func osintRecordKey(rec OSINTRecord) string {
	return strings.Join([]string{
		rec.Host, rec.URL, rec.IP, strconv.Itoa(rec.Port), rec.Product, rec.FirstSeen, rec.LastSeen, rec.Source,
	}, "\x00")
}

// finalizeOSINTRecords sanitizes, validates, dedupes, deterministically sorts
// and bounds records to limit (default 25, max 100). Total reflects all parsed
// records (or the provider-reported total when larger); truncated is true when
// records were dropped.
func finalizeOSINTRecords(records []OSINTRecord, limit, providerTotal int) osintCachePayload {
	if limit <= 0 {
		limit = osintDefaultLimit
	}
	if limit > osintMaxLimit {
		limit = osintMaxLimit
	}
	seen := map[string]bool{}
	clean := make([]OSINTRecord, 0, len(records))
	for _, raw := range records {
		rec := sanitizeOSINTRecord(raw)
		if rec.Port < 0 || rec.Port > 65535 {
			rec.Port = 0
		}
		if rec.Host == "" && rec.URL == "" && rec.IP == "" {
			continue
		}
		key := osintRecordKey(rec)
		if seen[key] {
			continue
		}
		seen[key] = true
		clean = append(clean, rec)
	}
	sort.Slice(clean, func(i, j int) bool {
		a, b := clean[i], clean[j]
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		if a.URL != b.URL {
			return a.URL < b.URL
		}
		if a.IP != b.IP {
			return a.IP < b.IP
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		if a.Product != b.Product {
			return a.Product < b.Product
		}
		return a.Source < b.Source
	})
	total := len(clean)
	if providerTotal > total {
		total = providerTotal
	}
	truncated := total > limit || len(clean) > limit
	if len(clean) > limit {
		clean = clean[:limit]
	}
	if clean == nil {
		clean = []OSINTRecord{}
	}
	return osintCachePayload{Records: clean, Total: total, Truncated: truncated}
}

func sanitizeOSINTError(err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	var he *HTTPError
	if errors.As(err, &he) {
		return fmt.Errorf("osint: provider returned HTTP %d", he.StatusCode)
	}
	var qe *QuotaError
	if errors.As(err, &qe) {
		return qe
	}
	if errors.Is(err, ErrSourceDisabled) {
		return err
	}
	known := make([]string, 0, len(secrets)*2)
	for _, s := range secrets {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		known = append(known, s, url.QueryEscape(s))
	}
	msg := RedactSecrets(strings.TrimSpace(err.Error()), known)
	msg = strings.Join(strings.Fields(strings.NewReplacer("\r", " ", "\n", " ").Replace(msg)), " ")
	if len(msg) > osintMaxRecordTxt {
		msg = msg[:osintMaxRecordTxt]
	}
	for len(msg) > 0 && !utf8.ValidString(msg) {
		msg = msg[:len(msg)-1]
	}
	if msg == "" {
		msg = "connection failed"
	}
	return errors.New(msg)
}

type crtShEntry struct {
	NameValue  string `json:"name_value"`
	CommonName string `json:"common_name"`
}

type urlScanResponse struct {
	Results []struct {
		Page struct {
			Domain string `json:"domain"`
			URL    string `json:"url"`
		} `json:"page"`
		Task struct {
			URL  string `json:"url"`
			Time string `json:"time"`
		} `json:"task"`
	} `json:"results"`
	Total int `json:"total"`
}

type shodanResponse struct {
	Matches []struct {
		IPStr     string   `json:"ip_str"`
		Hostnames []string `json:"hostnames"`
		Port      int      `json:"port"`
		Product   string   `json:"product"`
		Timestamp string   `json:"timestamp"`
	} `json:"matches"`
	Total int `json:"total"`
}

type censysResponse struct {
	Result struct {
		Hits []struct {
			IP       string `json:"ip"`
			Name     string `json:"name"`
			Services []struct {
				Port        int    `json:"port"`
				ServiceName string `json:"service_name"`
			} `json:"services"`
		} `json:"hits"`
		Total int `json:"total"`
	} `json:"result"`
}

type securityTrailsResponse struct {
	Subdomains []string `json:"subdomains"`
}

func (s *Service) osintDoJSON(ctx context.Context, rawURL, host, kind string, domainName string, limit int, apiKey string) ([]OSINTRecord, int, error) {
	switch kind {
	case string(domain.IntelProviderCRTSh):
		var entries []crtShEntry
		if err := s.doOSINTGet(ctx, rawURL, host, RequestOptions{}, &entries, apiKey); err != nil {
			return nil, 0, err
		}
		var records []OSINTRecord
		for _, entry := range entries {
			names := append(strings.Split(entry.NameValue, "\n"), entry.CommonName)
			for _, name := range names {
				if host := normalizeOSINTHost(name); host != "" {
					records = append(records, OSINTRecord{Host: host, Source: "crtsh"})
				}
			}
		}
		return records, len(records), nil
	case string(domain.IntelProviderURLScan):
		opts := RequestOptions{}
		if apiKey != "" {
			opts = RequestOptions{APIKey: apiKey, APIKeyHeader: "api-key"}
		}
		var resp urlScanResponse
		if err := s.doOSINTGet(ctx, rawURL, host, opts, &resp, apiKey); err != nil {
			return nil, 0, err
		}
		var records []OSINTRecord
		for _, r := range resp.Results {
			rec := OSINTRecord{
				Host:     r.Page.Domain,
				URL:      r.Page.URL,
				LastSeen: r.Task.Time,
				Source:   "urlscan",
			}
			if rec.URL == "" {
				rec.URL = r.Task.URL
			}
			records = append(records, rec)
		}
		return records, resp.Total, nil
	case string(domain.IntelProviderShodan):
		var resp shodanResponse
		if err := s.doOSINTGet(ctx, rawURL, host, RequestOptions{}, &resp, apiKey); err != nil {
			return nil, 0, err
		}
		var records []OSINTRecord
		for _, m := range resp.Matches {
			hosts := m.Hostnames
			if len(hosts) == 0 {
				hosts = []string{domainName}
			}
			for _, h := range hosts {
				records = append(records, OSINTRecord{
					Host: h, IP: m.IPStr, Port: m.Port, Product: m.Product,
					LastSeen: m.Timestamp, Source: "shodan",
				})
			}
		}
		return records, resp.Total, nil
	case string(domain.IntelProviderCensys):
		basic := base64.StdEncoding.EncodeToString([]byte(apiKey))
		opts := RequestOptions{APIKey: basic, APIKeyHeader: "Authorization", APIKeyPrefix: "Basic "}
		var resp censysResponse
		if err := s.doOSINTGet(ctx, rawURL, host, opts, &resp, apiKey, basic); err != nil {
			return nil, 0, err
		}
		var records []OSINTRecord
		for _, hit := range resp.Result.Hits {
			name := hit.Name
			if strings.TrimSpace(name) == "" {
				name = domainName
			}
			if len(hit.Services) == 0 {
				records = append(records, OSINTRecord{Host: name, IP: hit.IP, Source: "censys"})
				continue
			}
			for _, svc := range hit.Services {
				records = append(records, OSINTRecord{
					Host: name, IP: hit.IP, Port: svc.Port, Product: svc.ServiceName, Source: "censys",
				})
			}
		}
		return records, resp.Result.Total, nil
	case string(domain.IntelProviderSecurityTrails):
		opts := RequestOptions{APIKey: apiKey, APIKeyHeader: "APIKEY"}
		var resp securityTrailsResponse
		if err := s.doOSINTGet(ctx, rawURL, host, opts, &resp, apiKey); err != nil {
			return nil, 0, err
		}
		var records []OSINTRecord
		for _, sub := range resp.Subdomains {
			sub = strings.TrimPrefix(strings.TrimSpace(sub), ".")
			if sub == "" {
				continue
			}
			records = append(records, OSINTRecord{Host: sub + "." + domainName, Source: "securitytrails"})
		}
		return records, len(records), nil
	}
	return nil, 0, fmt.Errorf("osint: unsupported provider %q", kind)
}

func (s *Service) doOSINTGet(ctx context.Context, rawURL, host string, opts RequestOptions, out any, redactSecrets ...string) error {
	if s.Client == nil {
		return errors.New("osint: HTTP client is not configured")
	}
	if err := s.Client.DoJSON(ctx, http.MethodGet, rawURL, []string{host}, nil, opts, out); err != nil {
		return sanitizeOSINTError(err, redactSecrets...)
	}
	return nil
}

// fetchOSINT performs the provider-specific guarded HTTP request and returns
// the bounded payload. It is called inside the quota/cache loader.
func (s *Service) fetchOSINT(ctx context.Context, kind domain.IntelProviderKind, baseURL, host, domainName string, limit int, apiKey string) (osintCachePayload, error) {
	var rawURL string
	switch kind {
	case domain.IntelProviderCRTSh:
		rawURL = baseURL + "/?q=%25." + url.PathEscape(domainName) + "&output=json"
	case domain.IntelProviderURLScan:
		rawURL = baseURL + "/api/v1/search/?q=" + url.QueryEscape("domain:"+domainName) + "&size=" + strconv.Itoa(limit)
	case domain.IntelProviderShodan:
		rawURL = baseURL + "/shodan/host/search?query=" + url.QueryEscape("hostname:"+domainName) + "&key=" + url.QueryEscape(apiKey)
	case domain.IntelProviderCensys:
		rawURL = baseURL + "/api/v2/hosts/search?q=" + url.QueryEscape(domainName) + "&per_page=" + strconv.Itoa(limit)
	case domain.IntelProviderSecurityTrails:
		rawURL = baseURL + "/v1/domain/" + url.PathEscape(domainName) + "/subdomains?children_only=false"
	default:
		return osintCachePayload{}, fmt.Errorf("osint: unsupported provider %q", kind)
	}
	records, providerTotal, err := s.osintDoJSON(ctx, rawURL, host, string(kind), domainName, limit, apiKey)
	if err != nil {
		return osintCachePayload{}, err
	}
	return finalizeOSINTRecords(records, limit, providerTotal), nil
}

// OSINTLookup queries one configured OSINT provider for domain using the
// existing encrypted intel provider rows, cache, quota and error-redaction
// infrastructure (no migration). It reports Cached/Stale from the cache helper.
func (s *Service) OSINTLookup(ctx context.Context, req OSINTRequest) (OSINTResult, error) {
	var zero OSINTResult
	if s == nil || s.Store == nil {
		return zero, errors.New("intel: service requires a store")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	kind := domain.IntelProviderKind(strings.ToLower(strings.TrimSpace(req.Provider)))
	if !kind.IsOSINT() {
		return zero, fmt.Errorf("intel: unsupported OSINT provider")
	}
	domainName, err := ValidateOSINTDomain(req.Domain)
	if err != nil {
		return zero, fmt.Errorf("osint: invalid domain: %w", err)
	}
	limit := req.Limit
	if limit <= 0 {
		limit = osintDefaultLimit
	}
	if limit > osintMaxLimit {
		limit = osintMaxLimit
	}
	prov, err := s.osintProvider(ctx, kind)
	if err != nil {
		return zero, err
	}
	if s.Client == nil {
		return zero, errors.New("osint: HTTP client is not configured")
	}
	ps := &preparedSource{source: "osint:" + string(kind), kind: kind, provider: prov}
	apiKey, keyErr := ps.apiKey(s.Sealer)
	if keyErr != nil {
		return zero, sanitizeOSINTError(keyErr, apiKey)
	}
	if err := validateOSINTKeyForKind(kind, apiKey); err != nil {
		return zero, err
	}
	baseURL := osintResolveBaseURL(kind, prov.BaseURL)
	host, err := osintBaseHost(baseURL)
	if err != nil {
		return zero, err
	}
	// Cache key binds canonical provider/kind/domain/limit/baseURL and never
	// contains key material (hashKey JSON-marshals and hashes it).
	cacheKey := hashKey("osint", map[string]any{
		"provider": string(kind),
		"domain":   domainName,
		"limit":    limit,
		"base_url": baseURL,
	})
	ttl := s.resolveTTL(ctx)
	loader := func(loadCtx context.Context) (osintCachePayload, error) {
		return callSourceValue(s, loadCtx, ps, apiKey, func(callCtx context.Context) (osintCachePayload, error) {
			return s.fetchOSINT(callCtx, kind, baseURL, host, domainName, limit, apiKey)
		})
	}
	payload, stale, cached, err := cachedJSONWithFlags[osintCachePayload](s, ctx, ps.source, cacheKey, ttl, loader)
	if err != nil {
		if errors.Is(err, ErrSourceDisabled) {
			return zero, err
		}
		var qe *QuotaError
		if errors.As(err, &qe) {
			return zero, qe
		}
		return zero, sanitizeOSINTError(err, apiKey)
	}
	now := s.now().UTC()
	citation := Citation{
		Source:      "osint:" + string(kind),
		URL:         baseURL,
		RefID:       domainName,
		LicenseNote: osintLicenseNote(kind),
		FetchedAt:   now,
	}
	records := payload.Records
	if records == nil {
		records = []OSINTRecord{}
	}
	return OSINTResult{
		Provider:  string(kind),
		Domain:    domainName,
		Records:   records,
		Total:     payload.Total,
		Cached:    cached,
		Stale:     stale,
		Truncated: payload.Truncated,
		Citation:  citation,
		QueriedAt: now,
	}, nil
}

// probeOSINT performs a minimal read-only connectivity probe for an OSINT
// provider using the same base URL override, safe client, auth and redaction
// as OSINTLookup. Provider errors are sanitized by ProbeProvider.
func probeOSINT(ctx context.Context, client *Client, p domain.IntelProvider, apiKey string) error {
	baseURL := osintResolveBaseURL(p.Kind, p.BaseURL)
	host, err := osintBaseHost(baseURL)
	if err != nil {
		return err
	}
	apiKey = strings.TrimSpace(apiKey)
	if err := validateOSINTKeyForKind(p.Kind, apiKey); err != nil {
		return err
	}
	svc := &Service{Client: client}
	_, err = svc.fetchOSINT(ctx, p.Kind, baseURL, host, "example.com", 1, apiKey)
	return err
}
