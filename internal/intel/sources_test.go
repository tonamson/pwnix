package intel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func newAdapterSources() *Sources {
	return &Sources{Client: localTestClient()}
}

func TestNVDAdapter(t *testing.T) {
	const apiKey = "nvd-secret-key-abc123"
	var gotQuery http.Header
	var gotQueryValues map[string]string
	var hits int
	fixture := `{
	  "resultsPerPage": 2,
	  "startIndex": 1,
	  "totalResults": 2,
	  "vulnerabilities": [
	    {
	      "cve": {
	        "id": "CVE-2024-0001",
	        "published": "2024-01-02T10:00:00.000",
	        "lastModified": "2024-01-03T11:00:00.000",
	        "descriptions": [
	          {"lang": "es", "value": "descripcion"},
	          {"lang": "en", "value": "English description of issue"}
	        ],
	        "metrics": {
	          "cvssMetricV31": [
	            {"source": "nvd@nist.gov", "type": "Secondary", "cvssData": {"version": "3.1", "baseScore": 5.0, "baseSeverity": "MEDIUM", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"}},
	            {"source": "nvd@nist.gov", "type": "Primary", "cvssData": {"version": "3.1", "baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}
	          ]
	        },
	        "configurations": [
	          {"nodes": [{"operator": "OR", "cpeMatch": [
	            {"vulnerable": true, "criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*", "versionStartIncluding": "2.4.49", "versionEndExcluding": "2.4.50"}
	          ]}]}
	        ],
	        "references": [
	          {"url": "https://example.com/advisory", "tags": ["Vendor Advisory"]},
	          {"url": "https://example.com/exploit/poc", "tags": ["Exploit", "Third Party Advisory"]}
	        ]
	      }
	    },
	    {
	      "cve": {
	        "id": "CVE-2024-0002",
	        "published": "2024-01-05T10:00:00.000",
	        "lastModified": "2024-01-06T11:00:00.000",
	        "descriptions": [{"lang": "en", "value": "Old v2 issue"}],
	        "metrics": {
	          "cvssMetricV2": [
	            {"source": "nvd@nist.gov", "type": "Primary", "baseSeverity": "HIGH", "cvssData": {"version": "2.0", "baseScore": 7.5, "vectorString": "AV:N/AC:L/Au:N/C:P/I:P/A:P"}}
	          ]
	        },
	        "configurations": [],
	        "references": []
	      }
	    }
	  ]
	}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path != "/rest/json/cves/2.0" {
			t.Errorf("unexpected NVD path %q", r.URL.Path)
		}
		gotQuery = r.Header.Clone()
		gotQueryValues = map[string]string{}
		for _, k := range []string{"keywordSearch", "virtualMatchString", "pubStartDate", "pubEndDate", "lastModStartDate", "lastModEndDate", "resultsPerPage", "startIndex", "cveId"} {
			gotQueryValues[k] = r.URL.Query().Get(k)
		}
		if strings.Contains(r.URL.RawQuery, apiKey) {
			t.Errorf("NVD api key leaked into URL query")
		}
		_, _ = w.Write([]byte(fixture))
	}))
	defer srv.Close()

	s := newAdapterSources()
	s.NVDBaseURL = srv.URL + "/rest/json/cves/2.0"
	pubStart := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	pubEnd := time.Date(2024, 1, 7, 0, 0, 0, 0, time.UTC)
	modStart := time.Date(2024, 1, 2, 0, 0, 0, 0, time.UTC)
	modEnd := time.Date(2024, 1, 8, 0, 0, 0, 0, time.UTC)
	recs, total, err := s.SearchNVD(context.Background(), NVDQuery{
		Keyword:            "apache",
		VirtualMatchString: "cpe:2.3:a:apache:http_server",
		PubStartDate:       pubStart,
		PubEndDate:         pubEnd,
		LastModStartDate:   modStart,
		LastModEndDate:     modEnd,
		ResultsPerPage:     2,
		StartIndex:         1,
	}, apiKey)
	require.NoError(t, err)
	require.Equal(t, 1, hits)
	require.Equal(t, 2, total)
	require.Len(t, recs, 2)
	require.Equal(t, apiKey, gotQuery.Get("apiKey"))
	require.Equal(t, "apache", gotQueryValues["keywordSearch"])
	require.Equal(t, "cpe:2.3:a:apache:http_server", gotQueryValues["virtualMatchString"])
	require.Equal(t, "2024-01-01T00:00:00.000+00:00", gotQueryValues["pubStartDate"])
	require.Equal(t, "2024-01-07T00:00:00.000+00:00", gotQueryValues["pubEndDate"])
	require.Equal(t, "2024-01-02T00:00:00.000+00:00", gotQueryValues["lastModStartDate"])
	require.Equal(t, "2024-01-08T00:00:00.000+00:00", gotQueryValues["lastModEndDate"])
	require.Equal(t, "2", gotQueryValues["resultsPerPage"])
	require.Equal(t, "1", gotQueryValues["startIndex"])

	rec := recs[0]
	require.Equal(t, "CVE-2024-0001", rec.CVEID)
	require.Equal(t, "English description of issue", rec.Description)
	require.Equal(t, 9.8, rec.CVSSScore)
	require.Equal(t, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", rec.CVSSVector)
	require.Equal(t, "3.1", rec.CVSSVersion)
	require.Equal(t, "CRITICAL", rec.Severity)
	require.Equal(t, time.Date(2024, 1, 2, 10, 0, 0, 0, time.UTC), rec.Published)
	require.Equal(t, time.Date(2024, 1, 3, 11, 0, 0, 0, time.UTC), rec.Updated)
	require.Contains(t, rec.CPEs, "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")
	require.Len(t, rec.AffectedProducts, 1)
	require.Equal(t, "apache", rec.AffectedProducts[0].Vendor)
	require.Equal(t, "http_server", rec.AffectedProducts[0].Product)
	require.Contains(t, rec.AffectedProducts[0].Versions, "2.4.49")
	require.Contains(t, rec.AffectedProducts[0].Versions, ">=2.4.49 <2.4.50")
	require.Equal(t, []string{"https://example.com/advisory", "https://example.com/exploit/poc"}, rec.References)
	require.Contains(t, rec.ExploitRefs, "https://example.com/exploit/poc")
	require.Equal(t, "nvd", rec.Source)
	require.NotEmpty(t, rec.LicenseNote)

	rec2 := recs[1]
	require.Equal(t, "CVE-2024-0002", rec2.CVEID)
	require.Equal(t, 7.5, rec2.CVSSScore)
	require.Equal(t, "2.0", rec2.CVSSVersion)
	require.Equal(t, "HIGH", rec2.Severity)
	require.Equal(t, "AV:N/AC:L/Au:N/C:P/I:P/A:P", rec2.CVSSVector)
}

func TestNVDAPIKeyNeverLeaksInError(t *testing.T) {
	const apiKey = "nvd-super-secret-key-xyz"
	var sawHeader bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawHeader = r.Header.Get("apiKey") == apiKey
		if strings.Contains(r.URL.RawQuery, apiKey) {
			t.Errorf("NVD api key leaked into URL query")
		}
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = fmt.Fprintf(w, "upstream error for apiKey=%s", apiKey)
	}))
	defer srv.Close()
	s := newAdapterSources()
	s.NVDBaseURL = srv.URL + "/rest/json/cves/2.0"
	_, _, err := s.SearchNVD(context.Background(), NVDQuery{Keyword: "x"}, apiKey)
	require.Error(t, err)
	require.True(t, sawHeader)
	require.NotContains(t, err.Error(), apiKey)
	require.Contains(t, err.Error(), "[REDACTED]")
	var httpErr *HTTPError
	require.ErrorAs(t, err, &httpErr)
	require.NotContains(t, httpErr.Body, apiKey)
}

func TestNVDBatchAndQuota(t *testing.T) {
	const apiKey = "batch-key"
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if got := r.Header.Get("apiKey"); got != apiKey {
			t.Errorf("NVD batch api key header = %q", got)
		}
		id := r.URL.Query().Get("cveId")
		_, _ = fmt.Fprintf(w, `{"totalResults":1,"vulnerabilities":[{"cve":{"id":%q,"descriptions":[{"lang":"en","value":"desc %s"}]}}]}`, id, id)
	}))
	defer srv.Close()
	s := newAdapterSources()
	s.NVDBaseURL = srv.URL + "/rest/json/cves/2.0"
	recs, err := s.GetNVDBatch(context.Background(), []string{"CVE-2024-0001", "cve-2024-0001", "CVE-2024-0002"}, apiKey)
	require.NoError(t, err)
	require.Equal(t, 2, calls)
	require.Len(t, recs, 2)
	require.Equal(t, "CVE-2024-0001", recs[0].CVEID)
	require.Equal(t, "CVE-2024-0002", recs[1].CVEID)
	require.Equal(t, "desc CVE-2024-0001", recs[0].Description)

	_, err = s.GetNVDBatch(context.Background(), []string{"not-a-cve"}, apiKey)
	require.Error(t, err)
	require.Equal(t, 2, calls)

	require.Equal(t, RateLimit{Requests: 5, Window: 30 * time.Second}, NVDQuota(false))
	require.Equal(t, RateLimit{Requests: 50, Window: 30 * time.Second}, NVDQuota(true))
}

func TestCVEListAdapter(t *testing.T) {
	fixture := `{
	  "dataType": "CVE_RECORD",
	  "dataVersion": "5.1",
	  "cveMetadata": {
	    "cveId": "CVE-2024-1234",
	    "state": "PUBLISHED",
	    "datePublished": "2024-02-01T08:00:00Z",
	    "dateUpdated": "2024-02-02T09:00:00Z"
	  },
	  "containers": {
	    "cna": {
	      "title": "Acme Widget RCE",
	      "descriptions": [{"lang": "en", "value": "Widget remote code execution"}],
	      "affected": [{
	        "vendor": "acme",
	        "product": "widget",
	        "versions": [{"version": "1.0", "status": "affected", "lessThan": "2.0"}],
	        "cpes": ["cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"]
	      }],
	      "references": [
	        {"url": "https://acme.example/advisory/1"},
	        {"url": "https://github.com/x/y/blob/main/poc.py"}
	      ],
	      "metrics": [{
	        "format": "CVSS",
	        "cvssV3_1": {
	          "version": "3.1",
	          "vectorString": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
	          "baseScore": 8.8,
	          "baseSeverity": "HIGH"
	        }
	      }]
	    }
	  }
	}`
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path == "/api/cve/CVE-2024-1234" {
			_, _ = w.Write([]byte(fixture))
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/api/cve/")
		_, _ = fmt.Fprintf(w, `{"cveMetadata":{"cveId":%q,"datePublished":"2024-02-01T00:00:00Z"},"containers":{"cna":{"descriptions":[{"lang":"en","value":"desc %s"}]}}}`, id, id)
	}))
	defer srv.Close()
	s := newAdapterSources()
	s.CVEListBaseURL = srv.URL

	rec, err := s.GetCVE(context.Background(), "CVE-2024-1234")
	require.NoError(t, err)
	require.Equal(t, "CVE-2024-1234", rec.CVEID)
	require.Equal(t, "Widget remote code execution", rec.Description)
	require.Equal(t, 8.8, rec.CVSSScore)
	require.Equal(t, "3.1", rec.CVSSVersion)
	require.Equal(t, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", rec.CVSSVector)
	require.Equal(t, "HIGH", rec.Severity)
	require.Equal(t, time.Date(2024, 2, 1, 8, 0, 0, 0, time.UTC), rec.Published)
	require.Equal(t, time.Date(2024, 2, 2, 9, 0, 0, 0, time.UTC), rec.Updated)
	require.Contains(t, rec.CPEs, "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*")
	require.Len(t, rec.AffectedProducts, 1)
	require.Equal(t, "acme", rec.AffectedProducts[0].Vendor)
	require.Equal(t, "widget", rec.AffectedProducts[0].Product)
	require.Contains(t, rec.AffectedProducts[0].Versions, "1.0")
	require.Contains(t, rec.AffectedProducts[0].Versions, "<2.0")
	require.Equal(t, []string{"https://acme.example/advisory/1", "https://github.com/x/y/blob/main/poc.py"}, rec.References)
	require.Contains(t, rec.ExploitRefs, "https://github.com/x/y/blob/main/poc.py")
	require.Equal(t, "cvelistv5", rec.Source)
	require.NotEmpty(t, rec.LicenseNote)

	hits = 0
	_, err = s.GetCVE(context.Background(), "CVE-BAD")
	require.Error(t, err)
	require.Equal(t, 0, hits)

	hits = 0
	recs, err := s.GetCVEs(context.Background(), []string{"CVE-2024-0001", "CVE-2024-0001", "CVE-2024-0002"})
	require.NoError(t, err)
	require.Equal(t, 2, hits)
	require.Len(t, recs, 2)
	require.Equal(t, "CVE-2024-0001", recs[0].CVEID)
	require.Equal(t, "CVE-2024-0002", recs[1].CVEID)
	require.Equal(t, "desc CVE-2024-0002", recs[1].Description)
}

func TestOSVAdapter(t *testing.T) {
	queryFixture := `{
	  "vulns": [{
	    "id": "GHSA-aaaa-bbbb-cccc",
	    "aliases": ["CVE-2024-1111"],
	    "summary": "lodash prototype pollution",
	    "details": "longer details",
	    "published": "2024-03-01T00:00:00Z",
	    "modified": "2024-03-02T00:00:00Z",
	    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
	    "affected": [{
	      "package": {"ecosystem": "npm", "name": "lodash"},
	      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}],
	      "versions": ["1.0.0"]
	    }],
	    "references": [
	      {"type": "ADVISORY", "url": "https://github.com/advisories/GHSA-aaaa-bbbb-cccc"},
	      {"type": "EXPLOIT", "url": "https://example.com/exploit/1"}
	    ]
	  }]
	}`
	vulnFixture := `{
	  "id": "OSV-2024-1",
	  "aliases": ["CVE-2024-9999"],
	  "summary": "v2 issue",
	  "published": "2024-03-03T00:00:00Z",
	  "modified": "2024-03-04T00:00:00Z",
	  "severity": [{"type": "CVSS_V2", "score": "AV:N/AC:L/Au:N/C:P/I:P/A:P"}],
	  "database_specific": {"severity": "HIGH"}
	}`
	var queryBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/query":
			if got := r.Header.Get("Content-Type"); got != "application/json" {
				t.Errorf("OSV Content-Type = %q", got)
			}
			if err := json.NewDecoder(r.Body).Decode(&queryBody); err != nil {
				t.Errorf("decode OSV query body: %v", err)
			}
			_, _ = w.Write([]byte(queryFixture))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/vulns/OSV-2024-1":
			_, _ = w.Write([]byte(vulnFixture))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	s := newAdapterSources()
	s.OSVBaseURL = srv.URL

	recs, err := s.QueryOSV(context.Background(), "npm", "lodash", "4.17.20")
	require.NoError(t, err)
	require.Len(t, recs, 1)
	pkg, ok := queryBody["package"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "npm", pkg["ecosystem"])
	require.Equal(t, "lodash", pkg["name"])
	require.Equal(t, "4.17.20", queryBody["version"])

	rec := recs[0]
	require.Equal(t, "CVE-2024-1111", rec.CVEID)
	require.Equal(t, "GHSA-aaaa-bbbb-cccc", rec.ID)
	require.Equal(t, "lodash prototype pollution", rec.Description)
	require.Equal(t, 9.8, rec.CVSSScore)
	require.Equal(t, "3.1", rec.CVSSVersion)
	require.Equal(t, "CRITICAL", rec.Severity)
	require.Contains(t, rec.Aliases, "CVE-2024-1111")
	require.Equal(t, time.Date(2024, 3, 1, 0, 0, 0, 0, time.UTC), rec.Published)
	require.Len(t, rec.AffectedProducts, 1)
	require.Equal(t, "lodash", rec.AffectedProducts[0].Package)
	require.Equal(t, "npm", rec.AffectedProducts[0].Ecosystem)
	require.Contains(t, rec.AffectedProducts[0].Versions, "1.0.0")
	require.Contains(t, rec.AffectedProducts[0].Versions, "<4.17.21")
	require.Equal(t, []string{"https://github.com/advisories/GHSA-aaaa-bbbb-cccc", "https://example.com/exploit/1"}, rec.References)
	require.Contains(t, rec.ExploitRefs, "https://example.com/exploit/1")
	require.Equal(t, "osv", rec.Source)
	require.NotEmpty(t, rec.LicenseNote)

	// Alias QueryPackage works the same way.
	aliasRecs, err := s.QueryPackage(context.Background(), "npm", "lodash", "")
	require.NoError(t, err)
	require.Len(t, aliasRecs, 1)

	rec2, err := s.GetOSVVuln(context.Background(), "OSV-2024-1")
	require.NoError(t, err)
	require.Equal(t, "CVE-2024-9999", rec2.CVEID)
	require.Equal(t, "OSV-2024-1", rec2.ID)
	require.Equal(t, 7.5, rec2.CVSSScore)
	require.Equal(t, "2.0", rec2.CVSSVersion)
	require.Equal(t, "HIGH", rec2.Severity)

	aliasRec, err := s.GetVuln(context.Background(), "OSV-2024-1")
	require.NoError(t, err)
	require.Equal(t, "OSV-2024-1", aliasRec.ID)

	_, err = s.GetOSVVuln(context.Background(), "bad/id")
	require.Error(t, err)
	_, err = s.QueryOSV(context.Background(), "", "lonely", "")
	require.Error(t, err)
}

func TestGitHubAdvisoryAdapter(t *testing.T) {
	const token = "ghp_secret_token_123"
	fixture := `[{
	  "ghsa_id": "GHSA-1234-5678-abcd",
	  "cve_id": "CVE-2024-2222",
	  "summary": "lodash command injection",
	  "description": "Detailed description",
	  "severity": "high",
	  "cvss": {"vector_string": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "score": 8.8},
	  "identifiers": [
	    {"type": "GHSA", "value": "GHSA-1234-5678-abcd"},
	    {"type": "CVE", "value": "CVE-2024-2222"}
	  ],
	  "references": [
	    "https://github.com/advisories/GHSA-1234-5678-abcd",
	    "https://example.com/poc"
	  ],
	  "published_at": "2024-04-01T00:00:00Z",
	  "updated_at": "2024-04-02T00:00:00Z",
	  "vulnerabilities": [{
	    "package": {"ecosystem": "npm", "name": "lodash"},
	    "vulnerable_version_range": "< 4.17.21",
	    "first_patched_version": "4.17.21"
	  }]
	}]`
	var gotHeader http.Header
	var gotQuery map[string]string
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		gotHeader = r.Header.Clone()
		if strings.Contains(r.URL.RawQuery, token) {
			t.Errorf("GitHub token leaked into URL query")
		}
		gotQuery = map[string]string{}
		for _, k := range []string{"ecosystem", "affects", "severity", "cve_id", "per_page", "page", "after"} {
			gotQuery[k] = r.URL.Query().Get(k)
		}
		if r.URL.Path == "/advisories/GHSA-1234-5678-abcd" {
			trimmed := strings.TrimSuffix(strings.TrimPrefix(fixture, "["), "]")
			_, _ = w.Write([]byte(trimmed))
			return
		}
		if r.URL.Path != "/advisories" {
			t.Errorf("unexpected GitHub path %q", r.URL.Path)
		}
		_, _ = w.Write([]byte(fixture))
	}))
	defer srv.Close()
	s := newAdapterSources()
	s.GitHubBaseURL = srv.URL

	recs, err := s.SearchGHSA(context.Background(), GHSAQuery{
		Ecosystem: "npm",
		Affects:   "lodash",
		Severity:  "high",
		CVEID:     "CVE-2024-2222",
		PerPage:   10,
		Page:      2,
	}, token)
	require.NoError(t, err)
	require.Len(t, recs, 1)
	require.Equal(t, "Bearer "+token, gotHeader.Get("Authorization"))
	require.Equal(t, "application/vnd.github+json", gotHeader.Get("Accept"))
	require.Equal(t, "2022-11-28", gotHeader.Get("X-GitHub-Api-Version"))
	require.Equal(t, "npm", gotQuery["ecosystem"])
	require.Equal(t, "lodash", gotQuery["affects"])
	require.Equal(t, "high", gotQuery["severity"])
	require.Equal(t, "CVE-2024-2222", gotQuery["cve_id"])
	require.Equal(t, "10", gotQuery["per_page"])
	require.Empty(t, gotQuery["page"], "GitHub advisories cursor pagination must not send page")
	require.Empty(t, gotQuery["after"])

	rec := recs[0]
	require.Equal(t, "CVE-2024-2222", rec.CVEID)
	require.Equal(t, "GHSA-1234-5678-abcd", rec.ID)
	require.Equal(t, "lodash command injection", rec.Description)
	require.Equal(t, 8.8, rec.CVSSScore)
	require.Equal(t, "3.1", rec.CVSSVersion)
	require.Equal(t, "HIGH", rec.Severity)
	require.Equal(t, time.Date(2024, 4, 1, 0, 0, 0, 0, time.UTC), rec.Published)
	require.Len(t, rec.AffectedProducts, 1)
	require.Equal(t, "lodash", rec.AffectedProducts[0].Package)
	require.Equal(t, "npm", rec.AffectedProducts[0].Ecosystem)
	require.Contains(t, rec.AffectedProducts[0].Versions, "< 4.17.21")
	require.Contains(t, rec.ExploitRefs, "https://example.com/poc")
	require.Contains(t, rec.References, "https://github.com/advisories/GHSA-1234-5678-abcd")
	require.Equal(t, "github_advisory", rec.Source)
	require.NotEmpty(t, rec.LicenseNote)

	// No token means no Authorization header.
	gotHeader = nil
	recs, err = s.SearchGHSA(context.Background(), GHSAQuery{}, "")
	require.NoError(t, err)
	require.Len(t, recs, 1)
	require.Empty(t, gotHeader.Get("Authorization"))

	// Single advisory endpoint.
	adv, err := s.GetGHSA(context.Background(), "GHSA-1234-5678-abcd", token)
	require.NoError(t, err)
	require.Equal(t, "GHSA-1234-5678-abcd", adv.ID)
	require.Equal(t, "github_advisory", adv.Source)
	require.Equal(t, "CVE-2024-2222", adv.CVEID)
	require.Equal(t, "lodash", adv.Package)
	require.Equal(t, "npm", adv.Ecosystem)
	require.Contains(t, adv.AffectedVersions, "< 4.17.21")
	require.Equal(t, "lodash command injection", adv.Summary)
	require.Equal(t, "Detailed description", adv.Details)
	require.Equal(t, "HIGH", adv.Severity)
	require.Equal(t, 8.8, adv.CVSSScore)
	require.Contains(t, adv.References, "https://example.com/poc")
	require.NotEmpty(t, adv.LicenseNote)

	hits = 0
	_, err = s.GetGHSA(context.Background(), "bad-id", token)
	require.Error(t, err)
	require.Equal(t, 0, hits)

	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = fmt.Fprintf(w, "token rejected: %s", r.Header.Get("Authorization"))
	}))
	defer errSrv.Close()
	s.GitHubBaseURL = errSrv.URL
	_, err = s.SearchGHSA(context.Background(), GHSAQuery{}, token)
	require.Error(t, err)
	require.NotContains(t, err.Error(), token)
	require.Contains(t, err.Error(), "[REDACTED]")
}

func TestGitHubAdvisoryCursorPagination(t *testing.T) {
	page1 := `[{
	  "ghsa_id": "GHSA-aaaa-bbbb-0001",
	  "cve_id": "CVE-2026-0001",
	  "summary": "first page",
	  "published_at": "2026-04-01T00:00:00Z",
	  "updated_at": "2026-04-02T00:00:00Z"
	}]`
	page2 := `[{
	  "ghsa_id": "GHSA-aaaa-bbbb-0002",
	  "cve_id": "CVE-2026-0002",
	  "summary": "second page",
	  "published_at": "2026-04-03T00:00:00Z",
	  "updated_at": "2026-04-04T00:00:00Z"
	}]`
	var afterParams []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/advisories" {
			t.Errorf("unexpected GitHub path %q", r.URL.Path)
		}
		q := r.URL.Query()
		if q.Get("page") != "" {
			t.Errorf("page parameter must not be sent, got %q", q.Get("page"))
		}
		after := q.Get("after")
		afterParams = append(afterParams, after)
		if after == "" {
			w.Header().Set("Link", `</advisories?per_page=1&after=next-cursor>; rel="next", </advisories?per_page=1&after=last-cursor>; rel="last"`)
			_, _ = w.Write([]byte(page1))
			return
		}
		_, _ = w.Write([]byte(page2))
	}))
	defer srv.Close()
	s := newAdapterSources()
	s.GitHubBaseURL = srv.URL

	recs, next, err := s.SearchGHSACursor(context.Background(), GHSAQuery{PerPage: 1}, "")
	require.NoError(t, err)
	require.Len(t, recs, 1)
	require.Equal(t, "CVE-2026-0001", recs[0].CVEID)
	require.Equal(t, "next-cursor", next)

	recs, next, err = s.SearchGHSACursor(context.Background(), GHSAQuery{PerPage: 1, After: next}, "")
	require.NoError(t, err)
	require.Len(t, recs, 1)
	require.Equal(t, "CVE-2026-0002", recs[0].CVEID)
	require.Empty(t, next, "missing Link header must end pagination")
	require.Equal(t, []string{"", "next-cursor"}, afterParams)

	// Missing/malformed Link values yield an empty next cursor.
	cases := map[string]string{
		"missing":   "",
		"malformed": `garbage; rel="next"`,
		"prev-only": `</advisories?after=old>; rel="prev"`,
		"no-after":  `</advisories?per_page=1>; rel="next"`,
	}
	for name, link := range cases {
		t.Run("link-"+name, func(t *testing.T) {
			linkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if link != "" {
					w.Header().Set("Link", link)
				}
				_, _ = w.Write([]byte(page1))
			}))
			defer linkSrv.Close()
			s := newAdapterSources()
			s.GitHubBaseURL = linkSrv.URL
			_, next, err := s.SearchGHSACursor(context.Background(), GHSAQuery{PerPage: 1}, "")
			require.NoError(t, err)
			require.Empty(t, next)
		})
	}

	// Oversized cursors are rejected before a request is made.
	_, _, err = s.SearchGHSACursor(context.Background(), GHSAQuery{After: strings.Repeat("a", maxGHSACursorLen+1)}, "")
	require.Error(t, err)

	// The allowlist still applies to the cursor request path.
	blocked := newAdapterSources()
	blocked.GitHubBaseURL = serverURLForHost(t, srv, "localhost")
	_, _, err = blocked.SearchGHSACursor(context.Background(), GHSAQuery{PerPage: 1}, "")
	require.ErrorIs(t, err, ErrBlocked)
}

func TestGitHubAdvisoryLinkCursorVariants(t *testing.T) {
	page := `[{
	  "ghsa_id": "GHSA-aaaa-bbbb-0001",
	  "cve_id": "CVE-2026-0001",
	  "summary": "first page",
	  "published_at": "2026-04-01T00:00:00Z",
	  "updated_at": "2026-04-02T00:00:00Z"
	}]`
	cases := []struct {
		name         string
		links        func(base string) []string
		want         string
		wantRawAfter string
		wantErr      string
	}{
		{
			name: "absolute-url",
			links: func(base string) []string {
				return []string{fmt.Sprintf(`<%s/advisories?per_page=1&after=abs-cursor>; rel="next"`, base)}
			},
			want: "abs-cursor",
		},
		{
			name: "percent-encoded",
			links: func(base string) []string {
				return []string{fmt.Sprintf(`<%s/advisories?after=abc%%2Bdef%%3D>; rel="next"`, base)}
			},
			want:         "abc+def=",
			wantRawAfter: "after=abc%2Bdef%3D",
		},
		{
			name: "unquoted-rel",
			links: func(base string) []string {
				return []string{fmt.Sprintf(`<%s/advisories?after=plain-cursor>; rel=next`, base)}
			},
			want: "plain-cursor",
		},
		{
			name: "multiple-header-values",
			links: func(base string) []string {
				return []string{
					fmt.Sprintf(`<%s/advisories?after=prev-cursor>; rel="prev"`, base),
					fmt.Sprintf(`<%s/advisories?after=multi-cursor>; rel="next"`, base),
				}
			},
			want: "multi-cursor",
		},
		{
			name: "oversized-next",
			links: func(base string) []string {
				return []string{fmt.Sprintf(`<%s/advisories?after=%s>; rel="next"`, base, strings.Repeat("x", maxGHSACursorLen+1))}
			},
			wantErr: "cursor too long",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var srv *httptest.Server
			var gotAfter, gotRaw []string
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				after := r.URL.Query().Get("after")
				gotAfter = append(gotAfter, after)
				gotRaw = append(gotRaw, r.URL.RawQuery)
				if after == "" {
					for _, link := range tc.links(srv.URL) {
						w.Header().Add("Link", link)
					}
					_, _ = w.Write([]byte(page))
					return
				}
				_, _ = w.Write([]byte(`[]`))
			}))
			defer srv.Close()
			s := newAdapterSources()
			s.GitHubBaseURL = srv.URL
			_, next, err := s.SearchGHSACursor(context.Background(), GHSAQuery{PerPage: 1}, "")
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, next)
			_, next, err = s.SearchGHSACursor(context.Background(), GHSAQuery{PerPage: 1, After: next}, "")
			require.NoError(t, err)
			require.Empty(t, next)
			require.Equal(t, []string{"", tc.want}, gotAfter)
			if tc.wantRawAfter != "" {
				require.Contains(t, gotRaw[1], tc.wantRawAfter)
			}
		})
	}
}

func TestKEVAdapter(t *testing.T) {
	fixture := `{
	  "title": "CISA Known Exploited Vulnerabilities Catalog",
	  "catalogVersion": "2024.05.01",
	  "count": 2,
	  "vulnerabilities": [
	    {
	      "cveID": "CVE-2024-5001",
	      "vendorProject": "Acme",
	      "product": "Widget",
	      "vulnerabilityName": "Acme Widget RCE",
	      "dateAdded": "2024-05-01",
	      "shortDescription": "Remote code execution",
	      "dueDate": "2024-05-22",
	      "knownRansomwareCampaignUse": "Known",
	      "notes": "Observed in the wild",
	      "cwes": ["CWE-78"]
	    },
	    {
	      "cveID": "CVE-2024-5002",
	      "vendorProject": "Beta",
	      "product": "Server",
	      "vulnerabilityName": "Beta Server bug",
	      "dateAdded": "2024-05-02",
	      "knownRansomwareCampaignUse": "Unknown",
	      "notes": ""
	    }
	  ]
	}`
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_, _ = w.Write([]byte(fixture))
	}))
	defer srv.Close()
	s := newAdapterSources()
	s.KEVURL = srv.URL + "/known_exploited_vulnerabilities.json"

	entries, err := s.FetchKEV(context.Background())
	require.NoError(t, err)
	require.Equal(t, "/known_exploited_vulnerabilities.json", gotPath)
	require.Len(t, entries, 2)
	require.Equal(t, KEVEntry{
		CVEID:       "CVE-2024-5001",
		Vendor:      "Acme",
		Product:     "Widget",
		DateAdded:   "2024-05-01",
		Ransom:      true,
		Notes:       "Observed in the wild",
		Name:        "Acme Widget RCE",
		Description: "Remote code execution",
		DueDate:     "2024-05-22",
	}, entries[0])
	require.Equal(t, "CVE-2024-5002", entries[1].CVEID)
	require.False(t, entries[1].Ransom)
	require.Equal(t, "Beta", entries[1].Vendor)
	require.Equal(t, "Server", entries[1].Product)
	require.Equal(t, "2024-05-02", entries[1].DateAdded)
}

func TestEPSSAdapter(t *testing.T) {
	fixture := `{
	  "status": "OK",
	  "status-code": 200,
	  "version": "1.0",
	  "total": 2,
	  "offset": 0,
	  "limit": 2,
	  "data": [
	    {"cve": "CVE-2024-0001", "epss": "0.12345", "percentile": "0.91234", "date": "2024-06-01"},
	    {"cve": "CVE-2024-0002", "epss": "0.5", "percentile": "0.99", "date": "2024-06-01"}
	  ]
	}`
	var gotCVE string
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path != "/data/v1/epss" {
			t.Errorf("unexpected EPSS path %q", r.URL.Path)
		}
		gotCVE = r.URL.Query().Get("cve")
		_, _ = w.Write([]byte(fixture))
	}))
	defer srv.Close()
	s := newAdapterSources()
	s.EPSSBaseURL = srv.URL + "/data/v1/epss"

	entries, err := s.FetchEPSSBatch(context.Background(), []string{"cve-2024-0001", "CVE-2024-0002", "CVE-2024-0001"})
	require.NoError(t, err)
	require.Equal(t, 1, hits)
	require.Equal(t, "CVE-2024-0001,CVE-2024-0002", gotCVE)
	require.Len(t, entries, 2)
	require.Equal(t, EPSSEntry{CVEID: "CVE-2024-0001", EPSS: 0.12345, Percentile: 0.91234, Date: "2024-06-01"}, entries[0])
	require.Equal(t, EPSSEntry{CVEID: "CVE-2024-0002", EPSS: 0.5, Percentile: 0.99, Date: "2024-06-01"}, entries[1])

	empty, err := s.GetEPSSBatch(context.Background(), nil)
	require.NoError(t, err)
	require.Empty(t, empty)
	require.Equal(t, 1, hits)

	tooMany := make([]string, 0, 101)
	for i := 0; i < 101; i++ {
		tooMany = append(tooMany, fmt.Sprintf("CVE-2024-%04d", i))
	}
	_, err = s.FetchEPSSBatch(context.Background(), tooMany)
	require.Error(t, err)
	require.Contains(t, err.Error(), "100")
	require.Equal(t, 1, hits)

	_, err = s.FetchEPSSBatch(context.Background(), []string{"not-a-cve"})
	require.Error(t, err)
	require.Equal(t, 1, hits)
}

func TestExploitDBAdapter(t *testing.T) {
	jsonFixture := `[
	  {
	    "id": 50001,
	    "description": "Apache HTTP Server 2.4.49 path traversal",
	    "codes": "CVE-2024-3333;CVE-2024-3334",
	    "date_published": "2024-07-01",
	    "author": "researcher",
	    "type": "remote",
	    "platform": "linux",
	    "verified": 1,
	    "tags": ["apache", "rce"]
	  },
	  {
	    "id": 50002,
	    "description": "MySQL UDF escalation",
	    "codes": "CVE-2024-4444",
	    "date_published": "2024-07-02",
	    "author": "other",
	    "type": "local",
	    "platform": "linux",
	    "verified": "0",
	    "tags": "mysql,sql"
	  },
	  {
	    "id": 50004,
	    "description": "Overlap CVE test",
	    "codes": "CVE-2024-12345",
	    "date_published": "2024-07-03",
	    "author": "tester",
	    "type": "local",
	    "platform": "linux",
	    "verified": 0,
	    "tags": ["overlap"]
	  }
	]`
	csvFixture := "id,file,description,date_published,author,type,platform,date_added,date_updated,verified,codes,tags\n" +
		"50003,123.py,\"MySQL 5.7 UDF, privilege escalation\",2024-08-01,alice,local,linux,2024-08-02,2024-08-02,1,CVE-2024-5555,\"mysql,udf\"\n"
	var lastQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/exploits.json":
			lastQuery = r.URL.RawQuery
			_, _ = w.Write([]byte(jsonFixture))
		case "/wrapped.json":
			_, _ = w.Write([]byte(`{"results":` + jsonFixture + `}`))
		case "/files.csv":
			_, _ = w.Write([]byte(csvFixture))
		case "/html":
			_, _ = w.Write([]byte(`<html><body>not a dataset</body></html>`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	s := newAdapterSources()
	s.ExploitDBBaseURL = srv.URL + "/exploits.json"

	refs, err := s.SearchExploitDB(context.Background(), ExploitDBQuery{Query: "apache"})
	require.NoError(t, err)
	require.Contains(t, lastQuery, "q=apache")
	require.Len(t, refs, 1)
	ref := refs[0]
	require.Equal(t, "50001", ref.ID)
	require.Equal(t, "CVE-2024-3333", ref.CVEID)
	require.Equal(t, "Apache HTTP Server 2.4.49 path traversal", ref.Title)
	require.Equal(t, "https://www.exploit-db.com/exploits/50001", ref.URL)
	require.Equal(t, "exploitdb", ref.Source)
	require.NotEmpty(t, ref.LicenseNote)
	require.Equal(t, "2024-07-01", ref.DatePublished)
	require.Equal(t, "researcher", ref.Author)
	require.Equal(t, "remote", ref.Type)
	require.Equal(t, "linux", ref.Platform)
	require.True(t, ref.Verified)
	require.Equal(t, []string{"apache", "rce"}, ref.Tags)

	// Matches any CVE in the codes list.
	refs, err = s.SearchExploitDB(context.Background(), ExploitDBQuery{CVEID: "CVE-2024-3334"})
	require.NoError(t, err)
	require.Len(t, refs, 1)
	require.Equal(t, "50001", refs[0].ID)
	require.Contains(t, lastQuery, "cve=CVE-2024-3334")

	// CVE matching is exact token matching, not substring matching.
	refs, err = s.SearchExploitDB(context.Background(), ExploitDBQuery{CVEID: "CVE-2024-1234"})
	require.NoError(t, err)
	require.Empty(t, refs)
	refs, err = s.SearchExploitDB(context.Background(), ExploitDBQuery{CVEID: "CVE-2024-12345"})
	require.NoError(t, err)
	require.Len(t, refs, 1)
	require.Equal(t, "50004", refs[0].ID)
	require.Equal(t, "CVE-2024-12345", refs[0].CVEID)

	refs, err = s.SearchExploitDB(context.Background(), ExploitDBQuery{Limit: 1})
	require.NoError(t, err)
	require.Len(t, refs, 1)

	refs, err = s.SearchExploitDB(context.Background(), ExploitDBQuery{Query: "no-such-thing"})
	require.NoError(t, err)
	require.Empty(t, refs)

	s.ExploitDBBaseURL = srv.URL + "/wrapped.json"
	refs, err = s.SearchExploitDB(context.Background(), ExploitDBQuery{Query: "mysql"})
	require.NoError(t, err)
	require.Len(t, refs, 1)
	require.Equal(t, "50002", refs[0].ID)
	require.Equal(t, "CVE-2024-4444", refs[0].CVEID)
	require.False(t, refs[0].Verified)

	s.ExploitDBBaseURL = srv.URL + "/files.csv"
	refs, err = s.SearchExploitDB(context.Background(), ExploitDBQuery{Query: "mysql"})
	require.NoError(t, err)
	require.Len(t, refs, 1)
	csvRef := refs[0]
	require.Equal(t, "50003", csvRef.ID)
	require.Equal(t, "CVE-2024-5555", csvRef.CVEID)
	require.Equal(t, "MySQL 5.7 UDF, privilege escalation", csvRef.Title)
	require.Equal(t, "https://www.exploit-db.com/exploits/50003", csvRef.URL)
	require.Equal(t, "2024-08-01", csvRef.DatePublished)
	require.Equal(t, "alice", csvRef.Author)
	require.True(t, csvRef.Verified)
	require.Equal(t, []string{"mysql", "udf"}, csvRef.Tags)

	refs, err = s.SearchExploitDB(context.Background(), ExploitDBQuery{CVEID: "CVE-2024-5555"})
	require.NoError(t, err)
	require.Len(t, refs, 1)

	s.ExploitDBBaseURL = srv.URL + "/html"
	_, err = s.SearchExploitDB(context.Background(), ExploitDBQuery{Query: "apache"})
	require.Error(t, err)
}

func TestSourcesRequireClientAndValidBase(t *testing.T) {
	var s *Sources
	_, _, err := s.SearchNVD(context.Background(), NVDQuery{}, "")
	require.Error(t, err)
	s = &Sources{}
	_, err = s.FetchKEV(context.Background())
	require.Error(t, err)
	s = &Sources{Client: localTestClient(), NVDBaseURL: "://bad"}
	_, _, err = s.SearchNVD(context.Background(), NVDQuery{}, "")
	require.Error(t, err)
}

func TestNVDCVSS40Priority(t *testing.T) {
	fixture := `{
	  "totalResults": 1,
	  "vulnerabilities": [{
	    "cve": {
	      "id": "CVE-2024-4000",
	      "descriptions": [{"lang": "en", "value": "v4 issue"}],
	      "metrics": {
	        "cvssMetricV40": [
	          {"source": "nvd@nist.gov", "type": "Secondary", "cvssData": {"version": "4.0", "baseScore": 5.1, "baseSeverity": "MEDIUM", "vectorString": "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N"}},
	          {"source": "nvd@nist.gov", "type": "Primary", "cvssData": {"version": "4.0", "baseScore": 9.3, "baseSeverity": "CRITICAL", "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}}
	        ],
	        "cvssMetricV31": [
	          {"source": "nvd@nist.gov", "type": "Primary", "cvssData": {"version": "3.1", "baseScore": 8.1, "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"}}
	        ]
	      }
	    }
	  }]
	}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(fixture))
	}))
	defer srv.Close()
	s := newAdapterSources()
	s.NVDBaseURL = srv.URL + "/rest/json/cves/2.0"

	recs, total, err := s.SearchNVD(context.Background(), NVDQuery{CVEID: "CVE-2024-4000"}, "")
	require.NoError(t, err)
	require.Equal(t, 1, total)
	require.Len(t, recs, 1)
	rec := recs[0]
	require.Equal(t, "CVE-2024-4000", rec.CVEID)
	require.Equal(t, 9.3, rec.CVSSScore)
	require.Equal(t, "4.0", rec.CVSSVersion)
	require.Equal(t, "CRITICAL", rec.Severity)
	require.Equal(t, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", rec.CVSSVector)
}

func TestGitHubAdvisoryAdapterRealShapeFallback(t *testing.T) {
	// Mirrors the live GitHub global advisories API shape: references are
	// URL strings, first_patched_version is a string or null, legacy cvss can
	// have null fields, and cvss_severities carries the score/vector.
	fixture := `[{
	  "ghsa_id": "GHSA-rrrr-ssss-tttt",
	  "cve_id": "CVE-2026-136173",
	  "summary": "real-shape advisory",
	  "description": "details",
	  "severity": "medium",
	  "cvss": {"vector_string": null, "score": null},
	  "cvss_severities": {
	    "cvss_v3": {"vector_string": null, "score": 0.0},
	    "cvss_v4": {"vector_string": "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", "score": 2.3}
	  },
	  "references": [
	    "https://github.com/advisories/GHSA-rrrr-ssss-tttt",
	    "https://nvd.nist.gov/vuln/detail/CVE-2026-136173"
	  ],
	  "published_at": "2026-12-18T00:00:00Z",
	  "updated_at": "2026-12-18T23:21:14Z",
	  "vulnerabilities": [{
	    "package": {"ecosystem": "maven", "name": "com.vaadin:vaadin"},
	    "vulnerable_version_range": ">= 24.2.0, <= 24.2.13",
	    "first_patched_version": null
	  }]
	}]`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(fixture))
	}))
	defer srv.Close()
	s := newAdapterSources()
	s.GitHubBaseURL = srv.URL
	recs, err := s.SearchGHSA(context.Background(), GHSAQuery{PerPage: 1}, "")
	require.NoError(t, err)
	require.Len(t, recs, 1)
	rec := recs[0]
	require.Equal(t, "CVE-2026-136173", rec.CVEID)
	require.Equal(t, "GHSA-rrrr-ssss-tttt", rec.ID)
	require.Equal(t, 2.3, rec.CVSSScore)
	require.Equal(t, "4.0", rec.CVSSVersion)
	require.Equal(t, "MEDIUM", rec.Severity)
	require.Contains(t, rec.References, "https://github.com/advisories/GHSA-rrrr-ssss-tttt")
	require.Equal(t, "com.vaadin:vaadin", rec.AffectedProducts[0].Package)
	require.Equal(t, "maven", rec.AffectedProducts[0].Ecosystem)
}

func TestGHSAModerateSeverityNormalized(t *testing.T) {
	require.Equal(t, "MEDIUM", normalizeSeverity("moderate"))
	require.Equal(t, "MEDIUM", normalizeSeverity("MODERATE"))
	require.Equal(t, "MEDIUM", normalizeSeverity("medium"))
	require.Equal(t, "HIGH", normalizeSeverity("high"))
	require.Equal(t, "CRITICAL", normalizeSeverity("critical"))

	fixture := `[{
	  "ghsa_id": "GHSA-mmmm-nnnn-oooo",
	  "cve_id": "CVE-2024-6666",
	  "summary": "moderate issue",
	  "severity": "moderate",
	  "vulnerabilities": []
	}]`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(fixture))
	}))
	defer srv.Close()
	s := newAdapterSources()
	s.GitHubBaseURL = srv.URL
	recs, err := s.SearchGHSA(context.Background(), GHSAQuery{Severity: "moderate"}, "")
	require.NoError(t, err)
	require.Len(t, recs, 1)
	require.Equal(t, "MEDIUM", recs[0].Severity)
	require.Equal(t, "CVE-2024-6666", recs[0].CVEID)
}

func TestOSVMultiIntervalRanges(t *testing.T) {
	fixture := `{
	  "id": "OSV-MULTI-1",
	  "aliases": ["CVE-2024-7777"],
	  "summary": "multi interval issue",
	  "affected": [{
	    "package": {"ecosystem": "PyPI", "name": "demo"},
	    "ranges": [{
	      "type": "ECOSYSTEM",
	      "events": [
	        {"introduced": "1.0.0"},
	        {"fixed": "1.2.0"},
	        {"introduced": "2.0.0"},
	        {"fixed": "2.5.0"},
	        {"introduced": "3.0.0"},
	        {"last_affected": "3.1.0"}
	      ]
	    }]
	  }]
	}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/vulns/OSV-MULTI-1" {
			t.Errorf("unexpected OSV path %q", r.URL.Path)
		}
		_, _ = w.Write([]byte(fixture))
	}))
	defer srv.Close()
	s := newAdapterSources()
	s.OSVBaseURL = srv.URL

	rec, err := s.GetOSVVuln(context.Background(), "OSV-MULTI-1")
	require.NoError(t, err)
	require.Equal(t, "CVE-2024-7777", rec.CVEID)
	require.Len(t, rec.AffectedProducts, 1)
	require.Equal(t, []string{
		">=1.0.0 <1.2.0",
		">=2.0.0 <2.5.0",
		">=3.0.0 <=3.1.0",
	}, rec.AffectedProducts[0].Versions)
	for _, v := range rec.AffectedProducts[0].Versions {
		require.NotContains(t, v, ">=2.0.0 <1.2.0")
	}
}

func TestEPSSErrorStatusAndDecodeRedaction(t *testing.T) {
	mode := "status"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode {
		case "status":
			_, _ = w.Write([]byte(`{"status":"ERROR","status-code":500,"data":[]}`))
		case "badnum":
			_, _ = w.Write([]byte(`{"status":"OK","data":[{"cve":"CVE-2024-0001","epss":"secret-epss-value-999","percentile":"0.5"}]}`))
		}
	}))
	defer srv.Close()
	s := newAdapterSources()
	s.EPSSBaseURL = srv.URL + "/data/v1/epss"

	_, err := s.FetchEPSSBatch(context.Background(), []string{"CVE-2024-0001"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "non-OK")
	require.Contains(t, err.Error(), "ERROR")

	mode = "badnum"
	_, err = s.FetchEPSSBatch(context.Background(), []string{"CVE-2024-0001"})
	require.Error(t, err)
	require.ErrorIs(t, err, ErrInvalidJSON)
	require.Contains(t, err.Error(), "invalid EPSS number")
	require.NotContains(t, err.Error(), "secret-epss-value-999")
}

func TestExploitDBDefaultCapAllowsLargeDataset(t *testing.T) {
	padding := strings.Repeat("a", (2<<20)+4096)
	body := `[{"id":60001,"description":"Large dataset entry","codes":"CVE-2024-8888","padding":"` + padding + `"}]`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	s := &Sources{
		Client:           &Client{AllowHTTP: true, AllowPrivateHosts: []string{"127.0.0.1"}},
		ExploitDBBaseURL: srv.URL + "/big.json",
	}
	require.Zero(t, s.Client.MaxBytes, "test must start from the 2 MiB default cap")
	require.Equal(t, int64(2<<20), int64(defaultMaxBytes))
	require.Greater(t, int64(len(body)), int64(defaultMaxBytes))
	require.GreaterOrEqual(t, ExploitDBMaxBytes, int64(len(body)))

	refs, err := s.SearchExploitDB(context.Background(), ExploitDBQuery{CVEID: "CVE-2024-8888"})
	require.NoError(t, err)
	require.Len(t, refs, 1)
	require.Equal(t, "60001", refs[0].ID)
	require.Equal(t, "CVE-2024-8888", refs[0].CVEID)
	require.Zero(t, s.Client.MaxBytes, "Exploit-DB adapter must clone the client, not mutate its cap")
}
