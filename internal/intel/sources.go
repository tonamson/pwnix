package intel

import (
	"errors"
	"net/url"
	"strings"
	"time"
)

// Default source endpoints.
const (
	DefaultNVDBaseURL     = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	DefaultCVEListBaseURL = "https://cveawg.mitre.org"
	DefaultOSVBaseURL     = "https://api.osv.dev"
	DefaultGitHubBaseURL  = "https://api.github.com"
	DefaultKEVURL         = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	DefaultEPSSBaseURL    = "https://api.first.org/data/v1/epss"
	// DefaultExploitDBBaseURL is the Exploit-DB CSV metadata dataset mirror.
	// This CSV is multi-MB, so SearchExploitDB uses a source-specific 32 MiB
	// response cap (ExploitDBMaxBytes) instead of the client's 2 MiB default;
	// all other sources keep the strict 2 MiB default. Operators can still
	// override this URL with a smaller allowlisted mirror.
	DefaultExploitDBBaseURL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
)

const (
	licenseNVD        = "NVD CVE data is public domain (NIST NVD); attribution recommended"
	licenseCVEList    = "CVE List V5 records are provided by the CVE Program/MITRE; see cve.org terms"
	licenseOSV        = "OSV.dev data; each record derives from its upstream advisory database license"
	licenseGitHub     = "GitHub Advisory Database is licensed CC BY 4.0"
	licenseKEV        = "CISA Known Exploited Vulnerabilities catalog is U.S. government public domain"
	licenseEPSS       = "FIRST EPSS API data is publicly available with attribution to FIRST"
	licenseExploitDB  = "Exploit-DB metadata is distributed under GPLv2 by Offensive Security/exploit-database"
	sourceNVD         = "nvd"
	sourceCVEList     = "cvelistv5"
	sourceOSV         = "osv"
	sourceGitHub      = "github_advisory"
	sourceKEV         = "kev"
	sourceEPSS        = "epss"
	sourceExploitDB   = "exploitdb"
	nvdTimestampFmt   = "2006-01-02T15:04:05.000+00:00"
	maxEPSSBatchIDs   = 100
	defaultPerPageMax = 100
)

// Sources holds the configured source endpoints for the adapters. A nil or
// empty Base URL uses the documented official endpoint. Each adapter passes
// only the configured endpoint's host to the HTTP client allowlist.
type Sources struct {
	Client           *Client
	NVDBaseURL       string
	CVEListBaseURL   string
	OSVBaseURL       string
	GitHubBaseURL    string
	KEVURL           string
	EPSSBaseURL      string
	ExploitDBBaseURL string
}

// NewSources returns a Sources using default endpoints and the given client.
func NewSources(c *Client) *Sources {
	return &Sources{Client: c}
}

func (s *Sources) client() (*Client, error) {
	if s == nil || s.Client == nil {
		return nil, errors.New("intel: source adapter requires a non-nil Client")
	}
	return s.Client, nil
}

func pickURL(override, def string) string {
	if strings.TrimSpace(override) != "" {
		return strings.TrimSpace(override)
	}
	return def
}

func parseSourceBase(raw string) (*url.URL, []string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return nil, nil, errors.New("intel: invalid source base URL")
	}
	if u.User != nil {
		return nil, nil, errors.New("intel: source base URL must not include userinfo")
	}
	return u, []string{u.Hostname()}, nil
}

// appendPath clones base and appends already-safe path segments.
func appendPath(base *url.URL, segments ...string) *url.URL {
	u := *base
	parts := []string{strings.TrimRight(u.Path, "/")}
	for _, seg := range segments {
		seg = strings.Trim(seg, "/")
		if seg != "" {
			parts = append(parts, seg)
		}
	}
	u.Path = strings.Join(parts, "/")
	if u.Path != "" && !strings.HasPrefix(u.Path, "/") {
		u.Path = "/" + u.Path
	}
	u.RawPath = ""
	return &u
}

// withQuery clones u and merges values into its query string.
func withQuery(u *url.URL, values url.Values) string {
	clean := *u
	q := clean.Query()
	for k, vals := range values {
		q.Del(k)
		for _, v := range vals {
			q.Add(k, v)
		}
	}
	clean.RawQuery = q.Encode()
	return clean.String()
}

func parseTimeAny(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.000Z07:00",
		"2006-01-02T15:04:05.000",
		"2006-01-02T15:04:05",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func severityFromScore(score float64) string {
	switch {
	case score >= 9.0:
		return "CRITICAL"
	case score >= 7.0:
		return "HIGH"
	case score >= 4.0:
		return "MEDIUM"
	case score > 0:
		return "LOW"
	}
	return ""
}

func normalizeSeverity(s string) string {
	v := strings.ToUpper(strings.TrimSpace(s))
	switch v {
	case "MODERATE":
		// GitHub Advisory uses "moderate"; normalize to the shared scale.
		return "MEDIUM"
	}
	return v
}

func isExploitURL(raw string) bool {
	l := strings.ToLower(strings.TrimSpace(raw))
	if l == "" {
		return false
	}
	switch {
	case strings.Contains(l, "exploit-db.com"),
		strings.Contains(l, "packetstormsecurity"),
		strings.Contains(l, "metasploit"),
		strings.Contains(l, "proof-of-concept"),
		strings.Contains(l, "/poc"),
		strings.Contains(l, "/exploit"),
		strings.Contains(l, "exploit/"),
		strings.Contains(l, "poc-"):
		return true
	}
	return false
}

func classifyExploitRefs(urls []string, tagMatched []string) []string {
	out := []string{}
	seen := map[string]bool{}
	add := func(u string) {
		u = strings.TrimSpace(u)
		if u == "" || seen[u] {
			return
		}
		seen[u] = true
		out = append(out, u)
	}
	for _, u := range tagMatched {
		add(u)
	}
	for _, u := range urls {
		if isExploitURL(u) {
			add(u)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func dedupeStrings(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, v := range in {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}
