// Package intel implements the safe CVE/web research HTTP client and the
// source adapters used by the rt-research intel service.
//
// All outbound requests go through Client, which enforces HTTPS, a host
// allowlist, resolved-IP SSRF checks (including DNS-rebinding protection),
// redirect re-validation, response body caps, strict JSON decoding, and error
// sanitization. Source adapters normalize upstream payloads into the typed
// models in this file.
package intel

import "time"

// CVERecord is the normalized CVE record shared by the CVE source adapters.
// Fields absent from a given source are left at their zero value.
type CVERecord struct {
	CVEID            string            `json:"cve_id"`
	ID               string            `json:"id,omitempty"`
	Description      string            `json:"description,omitempty"`
	CVSSScore        float64           `json:"cvss_score,omitempty"`
	CVSSVector       string            `json:"cvss_vector,omitempty"`
	CVSSVersion      string            `json:"cvss_version,omitempty"`
	Severity         string            `json:"severity,omitempty"`
	Published        time.Time         `json:"published,omitempty"`
	Updated          time.Time         `json:"updated,omitempty"`
	CPEs             []string          `json:"cpes,omitempty"`
	AffectedProducts []AffectedProduct `json:"affected_products,omitempty"`
	References       []string          `json:"references,omitempty"`
	ExploitRefs      []string          `json:"exploit_refs,omitempty"`
	Aliases          []string          `json:"aliases,omitempty"`
	Source           string            `json:"source,omitempty"`
	LicenseNote      string            `json:"license_note,omitempty"`
}

// AffectedProduct describes a vendor/product/package affected by a CVE.
type AffectedProduct struct {
	Vendor    string   `json:"vendor,omitempty"`
	Product   string   `json:"product,omitempty"`
	Package   string   `json:"package,omitempty"`
	Ecosystem string   `json:"ecosystem,omitempty"`
	Versions  []string `json:"versions,omitempty"`
	CPEs      []string `json:"cpes,omitempty"`
}

// EPSSEntry is a FIRST EPSS score for one CVE.
type EPSSEntry struct {
	CVEID      string  `json:"cve_id"`
	EPSS       float64 `json:"epss"`
	Percentile float64 `json:"percentile"`
	Date       string  `json:"date,omitempty"`
}

// KEVEntry is a CISA Known Exploited Vulnerabilities catalog entry.
type KEVEntry struct {
	CVEID       string `json:"cve_id"`
	Vendor      string `json:"vendor"`
	Product     string `json:"product"`
	DateAdded   string `json:"date_added"`
	Ransom      bool   `json:"ransom"`
	Notes       string `json:"notes,omitempty"`
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	DueDate     string `json:"due_date,omitempty"`
}

// Advisory is the normalized vendor/ecosystem advisory model.
type Advisory struct {
	ID               string            `json:"id"`
	Source           string            `json:"source"`
	CVEID            string            `json:"cve_id,omitempty"`
	Package          string            `json:"package,omitempty"`
	Ecosystem        string            `json:"ecosystem,omitempty"`
	AffectedVersions []string          `json:"affected_versions,omitempty"`
	AffectedProducts []AffectedProduct `json:"affected_products,omitempty"`
	Summary          string            `json:"summary,omitempty"`
	Details          string            `json:"details,omitempty"`
	Severity         string            `json:"severity,omitempty"`
	CVSSScore        float64           `json:"cvss_score,omitempty"`
	CVSSVector       string            `json:"cvss_vector,omitempty"`
	References       []string          `json:"references,omitempty"`
	ExploitRefs      []string          `json:"exploit_refs,omitempty"`
	Aliases          []string          `json:"aliases,omitempty"`
	Published        time.Time         `json:"published,omitempty"`
	Updated          time.Time         `json:"updated,omitempty"`
	LicenseNote      string            `json:"license_note,omitempty"`
}

// ExploitRef is a normalized Exploit-DB / public exploit reference.
type ExploitRef struct {
	ID            string   `json:"id,omitempty"`
	CVEID         string   `json:"cve_id,omitempty"`
	Title         string   `json:"title,omitempty"`
	URL           string   `json:"url,omitempty"`
	Source        string   `json:"source"`
	LicenseNote   string   `json:"license_note,omitempty"`
	DatePublished string   `json:"date_published,omitempty"`
	Author        string   `json:"author,omitempty"`
	Type          string   `json:"type,omitempty"`
	Platform      string   `json:"platform,omitempty"`
	Verified      bool     `json:"verified,omitempty"`
	Tags          []string `json:"tags,omitempty"`
}

// NVDQuery is the parameter set for NVD API 2.0 CVE searches.
type NVDQuery struct {
	CVEID              string
	Keyword            string
	CPEName            string
	VirtualMatchString string
	PubStartDate       time.Time
	PubEndDate         time.Time
	LastModStartDate   time.Time
	LastModEndDate     time.Time
	ResultsPerPage     int
	StartIndex         int
	// ExactTimeBounds disables hourly cache-key rounding for time-window
	// queries so incremental watermarks always match the exact covered window.
	ExactTimeBounds bool
}

// ghsaUpdatedParam formats a discovery window start using the GitHub
// advisories "updated" date-range search syntax. GitHub rejects or returns
// zero results for bare RFC3339 timestamps, so the window is expressed as a
// UTC date lower bound (">=YYYY-MM-DD"); callers still filter exact times
// client-side.
func ghsaUpdatedParam(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return ">=" + t.UTC().Format("2006-01-02")
}

// GHSAQuery is the parameter set for GitHub Advisory Database searches.
type GHSAQuery struct {
	Ecosystem string
	Affects   string
	Severity  string
	CVEID     string
	Type      string
	PerPage   int
	// Page is retained for compatibility with older callers/tests. GitHub's
	// /advisories endpoint ignores it; callers must use After for pagination.
	Page int
	// After is the opaque GitHub advisories cursor from a previous page's Link
	// header. It is sent URL-encoded as the "after" query parameter.
	After string
	// UpdatedSince, when non-zero, is sent as the GitHub advisories "updated"
	// query parameter using the documented date-range search syntax
	// (">=YYYY-MM-DD") so discovery can request a time window. A bare RFC3339
	// timestamp is rejected or matched as an exact date by GitHub and yields 0.
	UpdatedSince time.Time
}

// ExploitDBQuery filters exploit references returned by SearchExploitDB.
type ExploitDBQuery struct {
	Query string
	CVEID string
	Limit int
}

// RateLimit describes a source quota window (requests per window).
type RateLimit struct {
	Requests int
	Window   time.Duration
}

// NVDQuota returns NVD API 2.0's documented rate limit: 5 requests per 30
// seconds without an API key, 50 requests per 30 seconds with one.
func NVDQuota(hasAPIKey bool) RateLimit {
	if hasAPIKey {
		return RateLimit{Requests: 50, Window: 30 * time.Second}
	}
	return RateLimit{Requests: 5, Window: 30 * time.Second}
}
