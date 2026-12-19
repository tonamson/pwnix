package intel

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var ghsaIDRe = regexp.MustCompile(`(?i)^GHSA(-[A-Za-z0-9]{4}){3}$`)

// SearchAdvisories is an alias for SearchGHSA.
func (s *Sources) SearchAdvisories(ctx context.Context, q GHSAQuery, token string) ([]CVERecord, error) {
	return s.SearchGHSA(ctx, q, token)
}

// SearchGHSA searches GitHub Advisory Database advisories and returns
// normalized CVE records. token is optional and sent only in the
// Authorization: Bearer header. Only one page is returned; callers that need
// cursor pagination must use SearchGHSACursor.
func (s *Sources) SearchGHSA(ctx context.Context, q GHSAQuery, token string) ([]CVERecord, error) {
	recs, _, err := s.SearchGHSACursor(ctx, q, token)
	return recs, err
}

// SearchGHSACursor searches one page of GitHub Advisory Database advisories
// using cursor pagination. It returns normalized CVE records plus the opaque
// cursor for the next page (empty when the result set is exhausted). GitHub's
// /advisories endpoint ignores the page query parameter and paginates via the
// Link response header, so no page parameter is ever sent. token is optional
// and sent only in the Authorization: Bearer header.
func (s *Sources) SearchGHSACursor(ctx context.Context, q GHSAQuery, token string) ([]CVERecord, string, error) {
	client, err := s.client()
	if err != nil {
		return nil, "", err
	}
	base, allowHosts, err := parseSourceBase(pickURL(s.GitHubBaseURL, DefaultGitHubBaseURL))
	if err != nil {
		return nil, "", err
	}
	after, err := normalizeGHSACursor(q.After)
	if err != nil {
		return nil, "", err
	}
	values := url.Values{}
	if v := strings.TrimSpace(q.Ecosystem); v != "" {
		values.Set("ecosystem", v)
	}
	if v := strings.TrimSpace(q.Affects); v != "" {
		values.Set("affects", v)
	}
	if v := strings.TrimSpace(q.Severity); v != "" {
		values.Set("severity", strings.ToLower(v))
	}
	if v := strings.TrimSpace(q.CVEID); v != "" {
		values.Set("cve_id", strings.ToUpper(v))
	}
	if v := strings.TrimSpace(q.Type); v != "" {
		values.Set("type", strings.ToLower(v))
	}
	if q.PerPage != 0 {
		if q.PerPage < 1 || q.PerPage > 100 {
			return nil, "", fmt.Errorf("intel: github advisories per_page must be 1..100")
		}
		values.Set("per_page", strconv.Itoa(q.PerPage))
	}
	// q.Page is intentionally ignored: /advisories uses Link/after pagination.
	if after != "" {
		values.Set("after", after)
	}
	if v := ghsaUpdatedParam(q.UpdatedSince); v != "" {
		values.Set("updated", v)
	}
	endpoint := withQuery(appendPath(base, "/advisories"), values)
	opts := githubRequestOptions(token)
	var payload []ghsaAdvisory
	headers, err := client.DoJSONWithHeaders(ctx, http.MethodGet, endpoint, allowHosts, nil, opts, &payload)
	if err != nil {
		return nil, "", err
	}
	out := make([]CVERecord, 0, len(payload))
	for _, adv := range payload {
		out = append(out, normalizeGHSA(adv))
	}
	next, err := ghsaLinkNextCursor(headers.Values("Link"))
	if err != nil {
		return nil, "", err
	}
	return out, next, nil
}

// maxGHSACursorLen bounds the opaque pagination cursor accepted from callers
// or persisted from upstream Link headers.
const maxGHSACursorLen = 512

// normalizeGHSACursor trims and validates an opaque GitHub advisory cursor.
// Empty is valid (no cursor). Overly long values and control characters are
// rejected so a malformed upstream Link header cannot be persisted or sent.
func normalizeGHSACursor(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", nil
	}
	if len(v) > maxGHSACursorLen {
		return "", fmt.Errorf("intel: github advisories cursor too long")
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("intel: github advisories cursor contains control characters")
		}
	}
	return v, nil
}

// ghsaLinkNextCursor extracts the after= cursor from a rel="next" Link header.
// It accepts multiple link values, quoted or unquoted rel parameters, and
// absolute or relative URLs. Missing or structurally malformed links yield an
// empty cursor; a next cursor that violates the length/character bound is an
// error so pagination cannot silently skip unseen pages.
func ghsaLinkNextCursor(headers []string) (string, error) {
	for _, header := range headers {
		for _, ref := range parseLinkHeader(header) {
			if !linkRelMatches(ref.rel, "next") {
				continue
			}
			u, err := url.Parse(strings.TrimSpace(ref.url))
			if err != nil {
				continue
			}
			after := u.Query().Get("after")
			if after == "" {
				continue
			}
			next, err := normalizeGHSACursor(after)
			if err != nil {
				return "", err
			}
			return next, nil
		}
	}
	return "", nil
}

type linkRef struct {
	url string
	rel string
}

// parseLinkHeader parses RFC 8288 Link header values, tolerating commas inside
// quoted parameters and multiple links per header value.
func parseLinkHeader(header string) []linkRef {
	var out []linkRef
	rest := header
	for {
		start := strings.IndexByte(rest, '<')
		if start < 0 {
			return out
		}
		end := strings.IndexByte(rest[start+1:], '>')
		if end < 0 {
			return out
		}
		end += start + 1
		refURL := strings.TrimSpace(rest[start+1 : end])
		params, remaining := splitLinkParams(rest[end+1:])
		if refURL != "" {
			out = append(out, linkRef{url: refURL, rel: linkRel(params)})
		}
		rest = remaining
	}
}

func splitLinkParams(s string) (string, string) {
	quoted := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			quoted = !quoted
		case ',':
			if !quoted {
				return s[:i], s[i+1:]
			}
		}
	}
	return s, ""
}

func linkRel(params string) string {
	for _, param := range strings.Split(params, ";") {
		key, value, ok := strings.Cut(param, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "rel") {
			continue
		}
		return strings.Trim(strings.TrimSpace(value), `"`)
	}
	return ""
}

func linkRelMatches(rel, want string) bool {
	for _, field := range strings.Fields(rel) {
		if strings.EqualFold(field, want) {
			return true
		}
	}
	return false
}

// GetGHSA fetches a single GitHub advisory by GHSA ID.
func (s *Sources) GetGHSA(ctx context.Context, id string, token string) (Advisory, error) {
	client, err := s.client()
	if err != nil {
		return Advisory{}, err
	}
	id = strings.TrimSpace(id)
	if !ghsaIDRe.MatchString(id) {
		return Advisory{}, fmt.Errorf("intel: invalid GHSA id %q", id)
	}
	base, allowHosts, err := parseSourceBase(pickURL(s.GitHubBaseURL, DefaultGitHubBaseURL))
	if err != nil {
		return Advisory{}, err
	}
	endpoint := appendPath(base, "/advisories/", id).String()
	var payload ghsaAdvisory
	if err := client.DoJSON(ctx, http.MethodGet, endpoint, allowHosts, nil, githubRequestOptions(token), &payload); err != nil {
		return Advisory{}, err
	}
	return normalizeGHSAAdvisory(payload), nil
}

// GetAdvisory is an alias for GetGHSA.
func (s *Sources) GetAdvisory(ctx context.Context, id string, token string) (Advisory, error) {
	return s.GetGHSA(ctx, id, token)
}

func githubRequestOptions(token string) RequestOptions {
	opts := RequestOptions{
		Headers: map[string]string{
			"Accept":               "application/vnd.github+json",
			"X-GitHub-Api-Version": "2022-11-28",
		},
	}
	if strings.TrimSpace(token) != "" {
		opts.APIKey = strings.TrimSpace(token)
		opts.APIKeyHeader = "Authorization"
		opts.APIKeyPrefix = "Bearer "
	}
	return opts
}

type ghsaAdvisory struct {
	GHSAID      string `json:"ghsa_id"`
	CVEID       string `json:"cve_id"`
	URL         string `json:"url"`
	HTMLURL     string `json:"html_url"`
	Summary     string `json:"summary"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
	CVSS        struct {
		VectorString string  `json:"vector_string"`
		Score        float64 `json:"score"`
	} `json:"cvss"`
	CVSSSeverities struct {
		CVSSV3 *struct {
			VectorString *string  `json:"vector_string"`
			Score        *float64 `json:"score"`
		} `json:"cvss_v3"`
		CVSSV4 *struct {
			VectorString *string  `json:"vector_string"`
			Score        *float64 `json:"score"`
		} `json:"cvss_v4"`
	} `json:"cvss_severities"`
	CWEs []struct {
		CWEID string `json:"cwe_id"`
		Name  string `json:"name"`
	} `json:"cwes"`
	Identifiers []struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	} `json:"identifiers"`
	// GitHub's global advisories API returns references as plain URL strings
	// (schema: array of string), not objects.
	References      []string `json:"references"`
	PublishedAt     string   `json:"published_at"`
	UpdatedAt       string   `json:"updated_at"`
	WithdrawnAt     *string  `json:"withdrawn_at"`
	Vulnerabilities []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		VulnerableVersionRange string `json:"vulnerable_version_range"`
		// GitHub returns the first patched version as a string identifier
		// or null (schema: string or null), not an object.
		FirstPatchedVersion *string `json:"first_patched_version"`
	} `json:"vulnerabilities"`
}

func normalizeGHSA(adv ghsaAdvisory) CVERecord {
	rec := CVERecord{
		ID:          strings.TrimSpace(adv.GHSAID),
		Published:   parseTimeAny(adv.PublishedAt),
		Updated:     parseTimeAny(adv.UpdatedAt),
		Source:      sourceGitHub,
		LicenseNote: licenseGitHub,
	}
	cveID := strings.ToUpper(strings.TrimSpace(adv.CVEID))
	if cveIDRe.MatchString(cveID) {
		rec.CVEID = cveID
	}
	if rec.CVEID == "" {
		for _, ident := range adv.Identifiers {
			if strings.EqualFold(ident.Type, "CVE") {
				cand := strings.ToUpper(strings.TrimSpace(ident.Value))
				if cveIDRe.MatchString(cand) {
					rec.CVEID = cand
					break
				}
			}
		}
	}
	for _, ident := range adv.Identifiers {
		if strings.EqualFold(ident.Type, "GHSA") && ident.Value != "" && !strings.EqualFold(ident.Value, rec.ID) {
			rec.Aliases = append(rec.Aliases, ident.Value)
		}
	}
	rec.Aliases = dedupeStrings(rec.Aliases)
	if strings.TrimSpace(adv.Summary) != "" {
		rec.Description = strings.TrimSpace(adv.Summary)
	} else {
		rec.Description = strings.TrimSpace(adv.Description)
	}
	rec.CVSSScore = adv.CVSS.Score
	rec.CVSSVector = strings.TrimSpace(adv.CVSS.VectorString)
	// Newer GitHub responses expose scores under cvss_severities; prefer the
	// legacy cvss fields when present and fall back to cvss_v3 then cvss_v4.
	if rec.CVSSVector == "" && rec.CVSSScore == 0 {
		if s := adv.CVSSSeverities.CVSSV3; s != nil {
			if s.Score != nil {
				rec.CVSSScore = *s.Score
			}
			if s.VectorString != nil {
				rec.CVSSVector = strings.TrimSpace(*s.VectorString)
			}
		}
		if rec.CVSSVector == "" && rec.CVSSScore == 0 {
			if s := adv.CVSSSeverities.CVSSV4; s != nil {
				if s.Score != nil {
					rec.CVSSScore = *s.Score
				}
				if s.VectorString != nil {
					rec.CVSSVector = strings.TrimSpace(*s.VectorString)
				}
			}
		}
	}
	rec.CVSSVersion = versionFromVector(rec.CVSSVector)
	rec.Severity = normalizeSeverity(adv.Severity)
	if rec.Severity == "" && rec.CVSSScore > 0 {
		rec.Severity = severityFromScore(rec.CVSSScore)
	}

	for _, v := range adv.Vulnerabilities {
		var versions []string
		if rng := strings.TrimSpace(v.VulnerableVersionRange); rng != "" {
			versions = append(versions, rng)
		}
		rec.AffectedProducts = appendAffected(rec.AffectedProducts, AffectedProduct{
			Package:   strings.TrimSpace(v.Package.Name),
			Ecosystem: strings.TrimSpace(v.Package.Ecosystem),
			Versions:  versions,
		})
	}

	var refs []string
	for _, ref := range adv.References {
		if u := strings.TrimSpace(ref); u != "" {
			refs = append(refs, u)
		}
	}
	rec.References = dedupeStrings(refs)
	rec.ExploitRefs = classifyExploitRefs(rec.References, nil)
	return rec
}

func normalizeGHSAAdvisory(adv ghsaAdvisory) Advisory {
	rec := normalizeGHSA(adv)
	out := Advisory{
		ID:               rec.ID,
		Source:           rec.Source,
		CVEID:            rec.CVEID,
		AffectedProducts: rec.AffectedProducts,
		Summary:          strings.TrimSpace(adv.Summary),
		Details:          strings.TrimSpace(adv.Description),
		Severity:         rec.Severity,
		CVSSScore:        rec.CVSSScore,
		CVSSVector:       rec.CVSSVector,
		References:       rec.References,
		ExploitRefs:      rec.ExploitRefs,
		Aliases:          rec.Aliases,
		Published:        rec.Published,
		Updated:          rec.Updated,
		LicenseNote:      rec.LicenseNote,
	}
	if len(rec.AffectedProducts) > 0 {
		out.Package = rec.AffectedProducts[0].Package
		out.Ecosystem = rec.AffectedProducts[0].Ecosystem
		var versions []string
		for _, p := range rec.AffectedProducts {
			versions = append(versions, p.Versions...)
		}
		out.AffectedVersions = dedupeStrings(versions)
	}
	if out.Summary == "" {
		out.Summary = rec.Description
	}
	return out
}
