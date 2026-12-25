package intel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

const (
	defaultWebSearchMaxResults = 5
	maxWebSearchResults        = 10
	defaultWebSnippetBytes     = 4096
	maxWebTitleBytes           = 300
	maxPublishedAtBytes        = 100
)

// Default search provider base URLs (operators may override via BaseURL).
const (
	DefaultBraveSearchBaseURL  = "https://api.search.brave.com"
	DefaultTavilySearchBaseURL = "https://api.tavily.com"
	DefaultSerperSearchBaseURL = "https://google.serper.dev"
)

var defaultResearchAllowlist = []string{
	"nvd.nist.gov",
	"services.nvd.nist.gov",
	"cve.org",
	"cveawg.mitre.org",
	"cisa.gov",
	"first.org",
	"osv.dev",
	"api.osv.dev",
	"github.com",
	"raw.githubusercontent.com",
	"api.github.com",
	"gitlab.com",
	// Pinned CLI intel tool endpoints: Trivy vulnerability DB OCI registry
	// mirrors and vulnx SecurityContext API.
	"ghcr.io",
	"mirror.gcr.io",
	"gcr.io",
	"api.securitycontext.com",
	// M8 passive recon endpoints (subfinder keyless sources, gau passive URL
	// providers, OTX passive DNS). Public passive recon only; no target traffic.
	"crt.sh",
	"api.hackertarget.com",
	"web.archive.org",
	"index.commoncrawl.org",
	"otx.alienvault.com",
}

// DefaultResearchAllowlist returns a copy of the built-in research fetch
// allowlist (CVE/security advisory sources). Hosts match exactly or by
// subdomain suffix.
func DefaultResearchAllowlist() []string {
	return append([]string(nil), defaultResearchAllowlist...)
}

var (
	htmlTitleRe      = regexp.MustCompile(`(?is)<title\b[^>]*>(.*?)</title\s*>`)
	htmlHeadRe       = regexp.MustCompile(`(?is)<head\b[^>]*>.*?</head\s*>`)
	htmlDangerRe     = regexp.MustCompile(`(?is)<(script|style|noscript)\b[^>]*>.*?</(?:script|style|noscript)\s*>`)
	htmlDangerOpenRe = regexp.MustCompile(`(?is)<(script|style|noscript)\b[^>]*>.*$`)
	htmlCommentRe    = regexp.MustCompile(`(?s)<!--.*?-->`)
	htmlTagRe        = regexp.MustCompile(`(?s)<[^>]*>`)
	htmlHintRe       = regexp.MustCompile(`(?i)<(?:!doctype|html|head|body|title|script|style|noscript|div|p|span|article|main|br|h[1-6]|ul|ol|li|a|meta|link)\b`)
)

// SearchInput is the input to WebResearchService.WebSearch.
type SearchInput struct {
	EngagementID string `json:"engagement_id"`
	Query        string `json:"query"`
	RecencyDays  int    `json:"recency_days,omitempty"`
	MaxResults   int    `json:"max_results,omitempty"`
}

// SearchResultItem is one normalized search result. Titles/snippets are
// sanitized text; the result is untrusted content from the web.
type SearchResultItem struct {
	Title       string `json:"title"`
	URL         string `json:"url"`
	Snippet     string `json:"snippet"`
	PublishedAt string `json:"published_at,omitempty"`
}

// SearchOutput is the output of WebResearchService.WebSearch.
type SearchOutput struct {
	Results        []SearchResultItem `json:"results"`
	SanitizedQuery string             `json:"sanitized_query"`
	RemovedKinds   []string           `json:"removed_kinds"`
	Citations      []Citation         `json:"citations"`
	Stale          bool               `json:"stale"`
}

// FetchInput is the input to WebResearchService.WebFetch.
type FetchInput struct {
	EngagementID string `json:"engagement_id"`
	URL          string `json:"url"`
}

// FetchOutput is the output of WebResearchService.WebFetch.
type FetchOutput struct {
	URL          string    `json:"url"`
	Title        string    `json:"title"`
	Snippet      string    `json:"snippet"`
	FetchedAt    time.Time `json:"fetched_at"`
	SHA256       string    `json:"sha256"`
	ArtifactID   string    `json:"artifact_id"`
	Citation     Citation  `json:"citation"`
	RemovedKinds []string  `json:"removed_kinds"`
}

// WebResearchService orchestrates sanitized web_search calls against the
// configured search provider and guarded web_fetch retrieval of allowlisted
// research hosts. Raw fetched content is stored as an untrusted artifact;
// snippets are sanitized/redacted and citations include fetched_at/sha256.
type WebResearchService struct {
	Intel     *Service
	Store     *store.Store
	Artifacts *artifacts.Store
	Client    *Client
	// HTTP is an optional alias for Client; Client takes precedence when set.
	HTTP          *Client
	Now           func() time.Time
	Redactor      Redactor
	Allowlist     []string
	MaxResults    int
	SnippetBytes  int
	MaxFetchBytes int64
	ExtraSecrets  []string
}

type rawSearchResult struct {
	Title       string
	URL         string
	Snippet     string
	PublishedAt string
}

type braveSearchResponse struct {
	Web struct {
		Results []struct {
			Title       string `json:"title"`
			URL         string `json:"url"`
			Description string `json:"description"`
			Age         string `json:"age"`
		} `json:"results"`
	} `json:"web"`
}

type tavilySearchResponse struct {
	Results []struct {
		Title         string  `json:"title"`
		URL           string  `json:"url"`
		Content       string  `json:"content"`
		Score         float64 `json:"score"`
		PublishedDate string  `json:"published_date"`
	} `json:"results"`
}

type serperSearchResponse struct {
	Organic []struct {
		Title   string `json:"title"`
		Link    string `json:"link"`
		Snippet string `json:"snippet"`
		Date    string `json:"date"`
	} `json:"organic"`
}

type searxSearchResponse struct {
	Results []struct {
		Title         string `json:"title"`
		URL           string `json:"url"`
		Content       string `json:"content"`
		PublishedDate string `json:"publishedDate"`
	} `json:"results"`
}

type webSearchAuditPayload struct {
	EngagementID   string   `json:"engagement_id"`
	Provider       string   `json:"provider"`
	Query          string   `json:"query"`
	Status         string   `json:"status,omitempty"`
	Reason         string   `json:"reason,omitempty"`
	RemovedKinds   []string `json:"removed_kinds"`
	ResultCount    int      `json:"result_count"`
	MaxResults     int      `json:"max_results"`
	RecencyDays    int      `json:"recency_days,omitempty"`
	CitationHashes []string `json:"citation_sha256,omitempty"`
}

type webFetchAuditPayload struct {
	EngagementID   string   `json:"engagement_id"`
	URL            string   `json:"url"`
	Status         string   `json:"status"`
	Reason         string   `json:"reason,omitempty"`
	RemovedKinds   []string `json:"removed_kinds"`
	ArtifactID     string   `json:"artifact_id,omitempty"`
	ContentSHA256  string   `json:"sha256,omitempty"`
	CitationSHA256 string   `json:"citation_sha256,omitempty"`
	ContentBytes   int      `json:"content_bytes,omitempty"`
	SnippetBytes   int      `json:"snippet_bytes,omitempty"`
}

func (s *WebResearchService) storeRef() *store.Store {
	if s == nil {
		return nil
	}
	if s.Store != nil {
		return s.Store
	}
	if s.Intel != nil {
		return s.Intel.Store
	}
	return nil
}

func (s *WebResearchService) intelClient() (*Client, error) {
	if s == nil {
		return nil, errors.New("intel: nil web research service")
	}
	if s.Client != nil {
		return s.Client, nil
	}
	if s.HTTP != nil {
		return s.HTTP, nil
	}
	if s.Intel != nil && s.Intel.Client != nil {
		return s.Intel.Client, nil
	}
	return nil, errors.New("intel: web research requires an HTTP client")
}

func (s *WebResearchService) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	if s != nil && s.Intel != nil && s.Intel.Now != nil {
		return s.Intel.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *WebResearchService) snippetBytes() int {
	if s != nil && s.SnippetBytes > 0 {
		return s.SnippetBytes
	}
	return defaultWebSnippetBytes
}

func (s *WebResearchService) searchLimit(requested int) int {
	limit := requested
	if limit <= 0 {
		if s != nil && s.MaxResults > 0 {
			limit = s.MaxResults
		} else {
			limit = defaultWebSearchMaxResults
		}
	}
	if limit > maxWebSearchResults {
		limit = maxWebSearchResults
	}
	if limit < 1 {
		limit = 1
	}
	return limit
}

func (s *WebResearchService) loadEngagement(ctx context.Context, engagementID string) (*domain.Engagement, []domain.ScopeRule, error) {
	st := s.storeRef()
	if st == nil {
		return nil, nil, errors.New("intel: web research requires a store")
	}
	id := strings.TrimSpace(engagementID)
	if id == "" {
		return nil, nil, errors.New("intel: engagement_id is required")
	}
	eng, err := st.GetEngagement(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, errors.New("intel: engagement not found")
		}
		return nil, nil, errors.New("intel: load engagement failed")
	}
	if !eng.Authorized(s.now()) {
		return nil, nil, errors.New("intel: engagement is not authorized")
	}
	rules, err := st.ListScopeRules(ctx, id)
	if err != nil {
		return nil, nil, errors.New("intel: load scope rules failed")
	}
	return eng, rules, nil
}

// WebSearch sanitizes the query against the engagement/scope identifiers,
// calls the configured search provider (first enabled search:* provider), and
// returns normalized results with citations. The API key is decrypted only for
// the provider request header and is never included in outputs, errors or
// audit payloads.
func (s *WebResearchService) WebSearch(ctx context.Context, input SearchInput) (SearchOutput, error) {
	if s == nil {
		return SearchOutput{}, errors.New("intel: nil web research service")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	st := s.storeRef()
	if st == nil {
		return SearchOutput{}, errors.New("intel: web research requires a store")
	}
	eng, rules, err := s.loadEngagement(ctx, input.EngagementID)
	if err != nil {
		return SearchOutput{}, err
	}
	sanitized, removedKinds, err := SanitizeQuery(input.Query, *eng, rules, s.ExtraSecrets)
	if err != nil {
		reason := "invalid_query"
		if errors.Is(err, ErrEmptyQuery) {
			reason = "empty_query"
		}
		s.auditSearchFailure(ctx, eng.ID, "", "", removedKinds, reason, 0, input.RecencyDays)
		return SearchOutput{}, err
	}
	prov, err := s.selectSearchProvider(ctx)
	if err != nil {
		reason := "provider_unavailable"
		if errors.Is(err, ErrSourceDisabled) {
			reason = "provider_disabled"
		}
		s.auditSearchFailure(ctx, eng.ID, sanitized, "", removedKinds, reason, 0, input.RecencyDays)
		return SearchOutput{}, err
	}
	apiKey, err := s.providerAPIKey(prov)
	if err != nil {
		s.auditSearchFailure(ctx, eng.ID, sanitized, string(prov.Kind), removedKinds, "api_key_unavailable", 0, input.RecencyDays)
		return SearchOutput{}, err
	}
	limit := s.searchLimit(input.MaxResults)
	recencyDays := input.RecencyDays
	if recencyDays < 0 {
		recencyDays = 0
	}
	raw, err := s.executeSearch(ctx, prov, apiKey, sanitized, limit, recencyDays)
	if err != nil {
		s.auditSearchFailure(ctx, eng.ID, sanitized, string(prov.Kind), removedKinds, classifySearchFailure(err), limit, recencyDays)
		return SearchOutput{}, err
	}
	now := s.now()
	results, citations := s.normalizeSearchResults(raw, limit, prov, now, apiKey)
	hashes := make([]string, 0, len(citations))
	for _, c := range citations {
		hashes = append(hashes, c.SHA256)
	}
	payload := webSearchAuditPayload{
		EngagementID:   eng.ID,
		Provider:       string(prov.Kind),
		Query:          sanitized,
		Status:         "ok",
		RemovedKinds:   removedKinds,
		ResultCount:    len(results),
		MaxResults:     limit,
		RecencyDays:    recencyDays,
		CitationHashes: hashes,
	}
	if err := s.appendAudit(ctx, "web_search", payload); err != nil {
		return SearchOutput{}, err
	}
	return SearchOutput{
		Results:        results,
		SanitizedQuery: sanitized,
		RemovedKinds:   removedKinds,
		Citations:      citations,
		Stale:          false,
	}, nil
}

func classifySearchFailure(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, ErrBodyTooLarge):
		return "too_large"
	case errors.Is(err, ErrTooManyRedirects):
		return "too_many_redirects"
	case errors.Is(err, ErrBlocked):
		return "blocked"
	case errors.Is(err, ErrInvalidJSON):
		return "invalid_json"
	}
	var he *HTTPError
	if errors.As(err, &he) {
		return fmt.Sprintf("http_%d", he.StatusCode)
	}
	return "request_failed"
}

func (s *WebResearchService) auditSearchFailure(ctx context.Context, engagementID, sanitizedQuery, provider string, removedKinds []string, reason string, maxResults, recencyDays int) {
	if removedKinds == nil {
		removedKinds = []string{}
	}
	_ = s.appendAudit(ctx, "web_search", webSearchAuditPayload{
		EngagementID: engagementID,
		Provider:     provider,
		Query:        sanitizedQuery,
		Status:       "denied",
		Reason:       reason,
		RemovedKinds: removedKinds,
		ResultCount:  0,
		MaxResults:   maxResults,
		RecencyDays:  recencyDays,
	})
}

func isSearchProviderKind(kind domain.IntelProviderKind) bool {
	switch kind {
	case domain.IntelProviderSearchBrave, domain.IntelProviderSearchTavily,
		domain.IntelProviderSearchSerper, domain.IntelProviderSearchSearx:
		return true
	}
	return false
}

func (s *WebResearchService) selectSearchProvider(ctx context.Context) (*domain.IntelProvider, error) {
	st := s.storeRef()
	if st == nil {
		return nil, errors.New("intel: web research requires a store")
	}
	providers, err := st.ListIntelProviders(ctx)
	if err != nil {
		return nil, errors.New("intel: load intel providers failed")
	}
	var firstDisabled *domain.IntelProvider
	for i := range providers {
		p := providers[i]
		if !isSearchProviderKind(p.Kind) {
			continue
		}
		if p.Enabled {
			cp := p
			return &cp, nil
		}
		if firstDisabled == nil {
			cp := p
			firstDisabled = &cp
		}
	}
	if firstDisabled != nil {
		return nil, fmt.Errorf("%w: search provider %s is disabled", ErrSourceDisabled, firstDisabled.Kind)
	}
	return nil, errors.New("intel: no web search provider configured")
}

func defaultSearchBaseURL(kind domain.IntelProviderKind) string {
	switch kind {
	case domain.IntelProviderSearchBrave:
		return DefaultBraveSearchBaseURL
	case domain.IntelProviderSearchTavily:
		return DefaultTavilySearchBaseURL
	case domain.IntelProviderSearchSerper:
		return DefaultSerperSearchBaseURL
	}
	return ""
}

func (s *WebResearchService) providerAPIKey(prov *domain.IntelProvider) (string, error) {
	if prov == nil {
		return "", errors.New("intel: no web search provider configured")
	}
	if prov.Kind == domain.IntelProviderSearchSearx {
		return "", nil
	}
	if len(prov.APIKeyEncrypted) == 0 {
		return "", fmt.Errorf("intel: search provider %s requires an api key", prov.Kind)
	}
	if s.Intel == nil || s.Intel.Sealer == nil {
		return "", fmt.Errorf("intel: search provider %s api key unavailable: sealer not configured", prov.Kind)
	}
	plain, err := s.Intel.Sealer.Open(prov.APIKeyEncrypted)
	if err != nil {
		return "", fmt.Errorf("intel: search provider %s api key decryption failed", prov.Kind)
	}
	key := strings.TrimSpace(string(plain))
	if key == "" {
		return "", fmt.Errorf("intel: search provider %s requires an api key", prov.Kind)
	}
	return key, nil
}

func parseSearchBase(raw string) (*url.URL, []string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return nil, nil, errors.New("intel: invalid search provider base URL")
	}
	if u.User != nil {
		return nil, nil, errors.New("intel: search provider base URL must not include userinfo")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, nil, errors.New("intel: search provider base URL must not include query or fragment")
	}
	host := normalizeHost(u.Hostname())
	if !validHostname(host) {
		return nil, nil, errors.New("intel: invalid search provider base URL")
	}
	return u, []string{host}, nil
}

func recencyBucket(days int) string {
	switch {
	case days <= 0:
		return ""
	case days <= 1:
		return "day"
	case days <= 7:
		return "week"
	case days <= 31:
		return "month"
	case days <= 365:
		return "year"
	}
	return ""
}

func braveFreshness(days int) string {
	switch recencyBucket(days) {
	case "day":
		return "pd"
	case "week":
		return "pw"
	case "month":
		return "pm"
	case "year":
		return "py"
	}
	return ""
}

func serperTBS(days int) string {
	switch recencyBucket(days) {
	case "day":
		return "qdr:d"
	case "week":
		return "qdr:w"
	case "month":
		return "qdr:m"
	case "year":
		return "qdr:y"
	}
	return ""
}

func (s *WebResearchService) executeSearch(ctx context.Context, prov *domain.IntelProvider, apiKey, query string, limit, recencyDays int) ([]rawSearchResult, error) {
	if prov == nil {
		return nil, errors.New("intel: no web search provider configured")
	}
	baseRaw := strings.TrimSpace(prov.BaseURL)
	if baseRaw == "" {
		baseRaw = defaultSearchBaseURL(prov.Kind)
	}
	if baseRaw == "" {
		return nil, fmt.Errorf("intel: search provider %s requires a base_url", prov.Kind)
	}
	base, allowHosts, err := parseSearchBase(baseRaw)
	if err != nil {
		return nil, err
	}
	client, err := s.intelClient()
	if err != nil {
		return nil, err
	}

	var raw []rawSearchResult
	switch prov.Kind {
	case domain.IntelProviderSearchBrave:
		u := appendPath(base, "res", "v1", "web", "search")
		vals := url.Values{}
		vals.Set("q", query)
		vals.Set("count", strconv.Itoa(limit))
		if freshness := braveFreshness(recencyDays); freshness != "" {
			vals.Set("freshness", freshness)
		}
		rawURL := withQuery(u, vals)
		var resp braveSearchResponse
		if err := client.DoJSON(ctx, http.MethodGet, rawURL, allowHosts, nil, RequestOptions{
			APIKey:       apiKey,
			APIKeyHeader: "X-Subscription-Token",
		}, &resp); err != nil {
			return nil, redactWebError(err, apiKey, s.ExtraSecrets)
		}
		for _, it := range resp.Web.Results {
			raw = append(raw, rawSearchResult{Title: it.Title, URL: it.URL, Snippet: it.Description, PublishedAt: it.Age})
		}

	case domain.IntelProviderSearchTavily:
		body := map[string]any{"query": query, "max_results": limit}
		if recencyDays > 0 {
			body["days"] = recencyDays
		}
		payload, merr := json.Marshal(body)
		if merr != nil {
			return nil, errors.New("intel: build search request failed")
		}
		rawURL := appendPath(base, "search").String()
		var resp tavilySearchResponse
		if err := client.DoJSON(ctx, http.MethodPost, rawURL, allowHosts, payload, RequestOptions{
			APIKey:       apiKey,
			APIKeyHeader: "Authorization",
			APIKeyPrefix: "Bearer ",
		}, &resp); err != nil {
			return nil, redactWebError(err, apiKey, s.ExtraSecrets)
		}
		for _, it := range resp.Results {
			raw = append(raw, rawSearchResult{Title: it.Title, URL: it.URL, Snippet: it.Content, PublishedAt: it.PublishedDate})
		}

	case domain.IntelProviderSearchSerper:
		body := map[string]any{"q": query, "num": limit}
		if tbs := serperTBS(recencyDays); tbs != "" {
			body["tbs"] = tbs
		}
		payload, merr := json.Marshal(body)
		if merr != nil {
			return nil, errors.New("intel: build search request failed")
		}
		rawURL := appendPath(base, "search").String()
		var resp serperSearchResponse
		if err := client.DoJSON(ctx, http.MethodPost, rawURL, allowHosts, payload, RequestOptions{
			APIKey:       apiKey,
			APIKeyHeader: "X-API-KEY",
		}, &resp); err != nil {
			return nil, redactWebError(err, apiKey, s.ExtraSecrets)
		}
		for _, it := range resp.Organic {
			raw = append(raw, rawSearchResult{Title: it.Title, URL: it.Link, Snippet: it.Snippet, PublishedAt: it.Date})
		}

	case domain.IntelProviderSearchSearx:
		u := appendPath(base, "search")
		vals := url.Values{}
		vals.Set("q", query)
		vals.Set("format", "json")
		if bucket := recencyBucket(recencyDays); bucket != "" {
			vals.Set("time_range", bucket)
		}
		rawURL := withQuery(u, vals)
		var resp searxSearchResponse
		if err := client.DoJSON(ctx, http.MethodGet, rawURL, allowHosts, nil, RequestOptions{}, &resp); err != nil {
			return nil, redactWebError(err, apiKey, s.ExtraSecrets)
		}
		for _, it := range resp.Results {
			raw = append(raw, rawSearchResult{Title: it.Title, URL: it.URL, Snippet: it.Content, PublishedAt: it.PublishedDate})
		}

	default:
		return nil, fmt.Errorf("intel: unsupported search provider kind %s", prov.Kind)
	}
	return raw, nil
}

func (s *WebResearchService) normalizeSearchResults(raw []rawSearchResult, limit int, prov *domain.IntelProvider, now time.Time, apiKey string) ([]SearchResultItem, []Citation) {
	results := make([]SearchResultItem, 0, limit)
	citations := make([]Citation, 0, limit)
	snippetCap := s.snippetBytes()
	var known []string
	var urlSecrets []string
	urlSecrets = append(urlSecrets, s.ExtraSecrets...)
	if apiKey != "" {
		known = []string{apiKey}
		urlSecrets = append(urlSecrets, apiKey)
	}
	for _, r := range raw {
		if len(results) >= limit {
			break
		}
		rawURL := strings.TrimSpace(r.URL)
		if rawURL == "" || strings.ContainsAny(rawURL, "\r\n\t ") {
			continue
		}
		u, err := url.Parse(rawURL)
		if err != nil || u.Hostname() == "" || u.User != nil {
			continue
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			continue
		}
		cleanURL := RedactSecrets(u.String(), urlSecrets)
		title := s.sanitizeInlineKnown(r.Title, maxWebTitleBytes, known)
		snippet := s.sanitizeInlineKnown(r.Snippet, snippetCap, known)
		published := s.sanitizeInlineKnown(r.PublishedAt, maxPublishedAtBytes, known)
		sum := sha256.Sum256([]byte(cleanURL))
		citations = append(citations, Citation{
			Source:    string(prov.Kind),
			URL:       cleanURL,
			FetchedAt: now,
			SHA256:    hex.EncodeToString(sum[:]),
		})
		results = append(results, SearchResultItem{
			Title:       title,
			URL:         cleanURL,
			Snippet:     snippet,
			PublishedAt: published,
		})
	}
	return results, citations
}

func redactWebError(err error, apiKey string, known []string) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	secrets := append([]string{}, known...)
	if apiKey != "" {
		secrets = append(secrets, apiKey, "Bearer "+apiKey, "X-SUBSCRIPTION-TOKEN: "+apiKey, "X-API-KEY: "+apiKey)
	}
	// Never return upstream response bodies (which may be raw/untrusted HTML):
	// collapse HTTP status errors to a sanitized status/URL error.
	var he *HTTPError
	if errors.As(err, &he) {
		safeURL := RedactSecrets(he.URL, secrets)
		return &HTTPError{
			StatusCode: he.StatusCode,
			RetryAfter: he.RetryAfter,
			URL:        safeURL,
		}
	}
	msg := RedactSecrets(err.Error(), secrets)
	if msg == err.Error() {
		return err
	}
	return &redactedError{msg: msg, cause: err}
}

func (s *WebResearchService) sanitizeInlineKnown(text string, maxBytes int, known []string) string {
	out, _ := s.sanitizeExtractedTextKnown(text, maxBytes, known)
	return out
}

func (s *WebResearchService) sanitizeExtractedText(text string, maxBytes int) (string, []string) {
	return s.sanitizeExtractedTextKnown(text, maxBytes, nil)
}

func (s *WebResearchService) sanitizeExtractedTextKnown(text string, maxBytes int, known []string) (string, []string) {
	if text == "" {
		return "", []string{}
	}
	secrets := make([]string, 0, len(s.ExtraSecrets)+len(known))
	secrets = append(secrets, s.ExtraSecrets...)
	secrets = append(secrets, known...)
	out, kinds := redactSecretsWithKinds(text, secrets)
	if s != nil && s.Redactor != nil {
		out = s.Redactor.RedactString(out)
	}
	out = collapseText(out)
	if maxBytes > 0 && len(out) > maxBytes {
		out = truncateUTF8(out, maxBytes)
	}
	return out, kinds
}

// WebFetch retrieves an allowlisted research URL through the guarded intel
// HTTP client (SSRF guard, redirect re-check, size cap), extracts title and
// readable text, stores raw content as an untrusted artifact, and returns a
// sanitized snippet with a citation. Blocked/invalid URLs return an error
// wrapping ErrBlocked with a reason; raw untrusted HTML is never included in
// errors or audit payloads.
func (s *WebResearchService) WebFetch(ctx context.Context, input FetchInput) (FetchOutput, error) {
	if s == nil {
		return FetchOutput{}, errors.New("intel: nil web research service")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	st := s.storeRef()
	if st == nil {
		return FetchOutput{}, errors.New("intel: web research requires a store")
	}
	eng, _, err := s.loadEngagement(ctx, input.EngagementID)
	if err != nil {
		return FetchOutput{}, err
	}
	if s.Artifacts == nil {
		return FetchOutput{}, errors.New("intel: web_fetch requires an artifacts store")
	}
	client, err := s.intelClient()
	if err != nil {
		return FetchOutput{}, err
	}
	allowHosts, err := s.researchAllowlist(ctx)
	if err != nil {
		return FetchOutput{}, err
	}

	rawInputURL := strings.TrimSpace(input.URL)
	deny := func(reason string, err error) (FetchOutput, error) {
		s.auditFetchDenied(ctx, eng.ID, rawInputURL, reason)
		return FetchOutput{}, s.sanitizeWebFetchError(err)
	}
	if rawInputURL == "" {
		return deny("empty_url", fmt.Errorf("%w: missing url", ErrBlocked))
	}
	u, perr := url.Parse(rawInputURL)
	if perr != nil || u.Scheme == "" || u.Host == "" || u.Opaque != "" {
		return deny("invalid_url", fmt.Errorf("%w: invalid url", ErrBlocked))
	}
	if u.User != nil {
		return deny("userinfo", fmt.Errorf("%w: url userinfo not allowed", ErrBlocked))
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(scheme == "http" && client.AllowHTTP) {
		return deny("scheme", fmt.Errorf("%w: url scheme %q not allowed (https required)", ErrBlocked, u.Scheme))
	}
	host := normalizeHost(u.Hostname())
	if host == "" || !validHostname(host) {
		return deny("invalid_host", fmt.Errorf("%w: invalid host", ErrBlocked))
	}
	if portStr := u.Port(); portStr != "" {
		p, perr := strconv.Atoi(portStr)
		if perr != nil || p < 1 || p > 65535 {
			return deny("invalid_port", fmt.Errorf("%w: invalid port", ErrBlocked))
		}
	}
	if !hostAllowed(host, allowHosts) {
		return deny("allowlist", fmt.Errorf("%w: host %q not in research allowlist", ErrBlocked, host))
	}

	u.Fragment = ""
	u.User = nil
	fetchURL := u.String()

	fetchClient := *client
	if s.MaxFetchBytes > 0 && (fetchClient.MaxBytes <= 0 || s.MaxFetchBytes < fetchClient.MaxBytes) {
		fetchClient.MaxBytes = s.MaxFetchBytes
	}
	raw, ferr := fetchClient.DoRaw(ctx, http.MethodGet, fetchURL, allowHosts, nil, RequestOptions{
		Headers: map[string]string{
			"Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5",
		},
	})
	if ferr != nil {
		s.auditFetchDenied(ctx, eng.ID, rawInputURL, fetchDenialReason(ferr))
		return FetchOutput{}, s.sanitizeWebFetchError(ferr)
	}

	now := s.now()
	sum := sha256.Sum256(raw)
	sha := hex.EncodeToString(sum[:])
	mediaType := detectWebMediaType(raw)
	titleRaw, textRaw := extractTitleAndText(raw)
	title, titleKinds := s.sanitizeExtractedText(titleRaw, maxWebTitleBytes)
	snippet, snippetKinds := s.sanitizeExtractedText(textRaw, s.snippetBytes())
	removedKinds := sortedKindList(mergeKinds(titleKinds, snippetKinds))

	art, aerr := s.Artifacts.Put(ctx, "", "web_fetch:"+host, domain.ArtifactUntrusted, mediaType, raw)
	if aerr != nil {
		s.auditFetchDenied(ctx, eng.ID, rawInputURL, "artifact_store_failed")
		return FetchOutput{}, errors.New("intel: store web_fetch artifact failed")
	}
	citation := Citation{
		Source:    "web_fetch",
		URL:       fetchURL,
		FetchedAt: now,
		SHA256:    sha,
	}
	payload := webFetchAuditPayload{
		EngagementID:   eng.ID,
		URL:            s.sanitizeURLForAudit(fetchURL),
		Status:         "ok",
		RemovedKinds:   removedKinds,
		ArtifactID:     art.ID,
		ContentSHA256:  sha,
		CitationSHA256: citation.SHA256,
		ContentBytes:   len(raw),
		SnippetBytes:   len(snippet),
	}
	if err := s.appendAudit(ctx, "web_fetch", payload); err != nil {
		return FetchOutput{}, err
	}
	return FetchOutput{
		URL:          fetchURL,
		Title:        title,
		Snippet:      snippet,
		FetchedAt:    now,
		SHA256:       sha,
		ArtifactID:   art.ID,
		Citation:     citation,
		RemovedKinds: removedKinds,
	}, nil
}

func mergeKinds(lists ...[]string) map[string]bool {
	set := map[string]bool{}
	for _, list := range lists {
		for _, k := range list {
			if k != "" {
				set[k] = true
			}
		}
	}
	return set
}

func (s *WebResearchService) researchAllowlist(ctx context.Context) ([]string, error) {
	if s != nil && len(s.Allowlist) > 0 {
		return normalizeAllowlistEntries(s.Allowlist), nil
	}
	st := s.storeRef()
	return LoadResearchAllowlist(ctx, st)
}

// LoadResearchAllowlist resolves the research host allowlist from
// IntelSettings.ResearchAllowlistJSON (falling back to built-in research
// defaults when unset/empty). It is shared by web_fetch and the research
// egress profile used by sandboxed CLI intel tools.
func LoadResearchAllowlist(ctx context.Context, st *store.Store) ([]string, error) {
	if st != nil {
		settings, err := st.GetIntelSettings(ctx)
		if err == nil {
			raw := strings.TrimSpace(settings.ResearchAllowlistJSON)
			if raw != "" && raw != "[]" && raw != "null" {
				var list []string
				if jerr := json.Unmarshal([]byte(raw), &list); jerr != nil {
					return nil, errors.New("intel: invalid research allowlist setting")
				}
				if len(list) > 0 {
					return normalizeAllowlistEntries(list), nil
				}
			}
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, errors.New("intel: load intel settings failed")
		}
	}
	return normalizeAllowlistEntries(defaultResearchAllowlist), nil
}

func normalizeAllowlistEntries(entries []string) []string {
	out := make([]string, 0, len(entries))
	seen := map[string]bool{}
	for _, raw := range entries {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "://") {
			if u, err := url.Parse(entry); err == nil && u.Hostname() != "" {
				entry = u.Hostname()
			}
		}
		entry = strings.TrimPrefix(entry, "*.")
		if i := strings.IndexAny(entry, "/?#"); i >= 0 {
			entry = entry[:i]
		}
		if host, port, err := net.SplitHostPort(entry); err == nil {
			if _, perr := strconv.Atoi(port); perr == nil {
				entry = host
			}
		}
		entry = strings.TrimPrefix(strings.TrimPrefix(entry, "["), "]")
		entry = strings.TrimPrefix(normalizeHost(entry), ".")
		if entry == "" || entry == "*" || seen[entry] {
			continue
		}
		seen[entry] = true
		out = append(out, entry)
	}
	return out
}

func fetchDenialReason(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrBodyTooLarge):
		return "too_large"
	case errors.Is(err, ErrTooManyRedirects):
		return "too_many_redirects"
	case errors.Is(err, ErrBlocked):
		return "blocked"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	}
	var he *HTTPError
	if errors.As(err, &he) {
		return fmt.Sprintf("http_%d", he.StatusCode)
	}
	return "request_failed"
}

func (s *WebResearchService) sanitizeWebFetchError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	if errors.Is(err, ErrBlocked) || errors.Is(err, ErrBodyTooLarge) || errors.Is(err, ErrTooManyRedirects) {
		var known []string
		if s != nil {
			known = s.ExtraSecrets
		}
		msg := RedactSecrets(err.Error(), known)
		if msg == err.Error() {
			return err
		}
		return &redactedError{msg: msg, cause: err}
	}
	var he *HTTPError
	if errors.As(err, &he) {
		return fmt.Errorf("intel: web_fetch upstream returned http %d", he.StatusCode)
	}
	return errors.New("intel: web_fetch request failed")
}

func looksLikeHTML(s string) bool {
	return htmlHintRe.MatchString(s)
}

func detectWebMediaType(raw []byte) string {
	if looksLikeHTML(string(raw)) {
		return "text/html; charset=utf-8"
	}
	return "text/plain; charset=utf-8"
}

func collapseText(s string) string {
	s = strings.ReplaceAll(s, "\u00a0", " ")
	return strings.Join(strings.Fields(s), " ")
}

func extractTitleAndText(raw []byte) (string, string) {
	s := string(raw)
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "")
	}
	if looksLikeHTML(s) {
		title := ""
		if m := htmlTitleRe.FindStringSubmatch(s); len(m) > 1 {
			t := htmlTagRe.ReplaceAllString(m[1], " ")
			title = collapseText(html.UnescapeString(t))
		}
		body := htmlHeadRe.ReplaceAllString(s, " ")
		body = htmlDangerRe.ReplaceAllString(body, " ")
		body = htmlDangerOpenRe.ReplaceAllString(body, " ")
		body = htmlCommentRe.ReplaceAllString(body, " ")
		body = htmlTagRe.ReplaceAllString(body, " ")
		body = html.UnescapeString(body)
		return title, collapseText(body)
	}
	return "", collapseText(html.UnescapeString(s))
}

func (s *WebResearchService) auditFetchDenied(ctx context.Context, engagementID, rawURL, reason string) {
	_ = s.appendAudit(ctx, "web_fetch", webFetchAuditPayload{
		EngagementID: engagementID,
		URL:          s.sanitizeURLForAudit(rawURL),
		Status:       "denied",
		Reason:       reason,
		RemovedKinds: []string{},
	})
}

func (s *WebResearchService) sanitizeURLForAudit(raw string) string {
	var known []string
	if s != nil {
		known = s.ExtraSecrets
	}
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return RedactSecrets(raw, known)
	}
	clean := *u
	clean.User = nil
	clean.Fragment = ""
	q := clean.Query()
	for k := range q {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "token") || strings.Contains(lk, "key") ||
			strings.Contains(lk, "secret") || strings.Contains(lk, "password") ||
			strings.Contains(lk, "auth") || strings.Contains(lk, "session") ||
			strings.Contains(lk, "sig") || strings.Contains(lk, "cookie") {
			q.Set(k, "[REDACTED]")
		}
	}
	clean.RawQuery = q.Encode()
	return RedactSecrets(clean.String(), known)
}

func (s *WebResearchService) appendAudit(ctx context.Context, kind string, payload any) error {
	st := s.storeRef()
	if st == nil {
		return errors.New("intel: web research requires a store")
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return errors.New("intel: encode audit event failed")
	}
	_, err = st.AppendEvent(ctx, domain.Event{
		Ts:          s.now(),
		Kind:        kind,
		ActorType:   domain.EventActorTool,
		ActorID:     "web_research",
		PayloadJSON: string(data),
	})
	if err != nil {
		return fmt.Errorf("intel: append %s audit event failed", kind)
	}
	return nil
}
