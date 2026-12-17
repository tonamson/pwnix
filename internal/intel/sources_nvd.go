package intel

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var cveIDRe = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

// SearchNVD queries the NVD API 2.0 CVE endpoint and returns normalized records
// plus the reported total result count. apiKey is optional and sent only in
// the apiKey header.
func (s *Sources) SearchNVD(ctx context.Context, q NVDQuery, apiKey string) ([]CVERecord, int, error) {
	client, err := s.client()
	if err != nil {
		return nil, 0, err
	}
	base, allowHosts, err := parseSourceBase(pickURL(s.NVDBaseURL, DefaultNVDBaseURL))
	if err != nil {
		return nil, 0, err
	}
	values := url.Values{}
	if v := strings.TrimSpace(q.CVEID); v != "" {
		values.Set("cveId", v)
	}
	if v := strings.TrimSpace(q.Keyword); v != "" {
		values.Set("keywordSearch", v)
	}
	if v := strings.TrimSpace(q.CPEName); v != "" {
		values.Set("cpeName", v)
	}
	if v := strings.TrimSpace(q.VirtualMatchString); v != "" {
		values.Set("virtualMatchString", v)
	}
	if !q.PubStartDate.IsZero() {
		values.Set("pubStartDate", formatNVDTime(q.PubStartDate))
	}
	if !q.PubEndDate.IsZero() {
		values.Set("pubEndDate", formatNVDTime(q.PubEndDate))
	}
	if !q.LastModStartDate.IsZero() {
		values.Set("lastModStartDate", formatNVDTime(q.LastModStartDate))
	}
	if !q.LastModEndDate.IsZero() {
		values.Set("lastModEndDate", formatNVDTime(q.LastModEndDate))
	}
	if q.ResultsPerPage > 0 {
		if q.ResultsPerPage > 2000 {
			return nil, 0, fmt.Errorf("intel: nvd resultsPerPage %d exceeds 2000", q.ResultsPerPage)
		}
		values.Set("resultsPerPage", strconv.Itoa(q.ResultsPerPage))
	}
	if q.StartIndex > 0 {
		values.Set("startIndex", strconv.Itoa(q.StartIndex))
	}

	endpoint := withQuery(base, values)
	var payload nvdResponse
	opts := RequestOptions{}
	if apiKey != "" {
		opts = RequestOptions{APIKey: apiKey, APIKeyHeader: "apiKey"}
	}
	if err := client.DoJSON(ctx, http.MethodGet, endpoint, allowHosts, nil, opts, &payload); err != nil {
		return nil, 0, err
	}

	records := make([]CVERecord, 0, len(payload.Vulnerabilities))
	for _, item := range payload.Vulnerabilities {
		if rec := normalizeNVD(item.CVE); rec.CVEID != "" {
			records = append(records, rec)
		}
	}
	total := payload.TotalResults
	if total == 0 && len(records) > 0 {
		total = len(records)
	}
	return records, total, nil
}

// GetNVDBatch fetches each unique CVE ID sequentially from NVD (NVD does not
// support multi-ID queries) and returns records deduplicated by CVE ID.
func (s *Sources) GetNVDBatch(ctx context.Context, cveIDs []string, apiKey string) ([]CVERecord, error) {
	if _, err := s.client(); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(cveIDs))
	seen := make(map[string]bool, len(cveIDs))
	for _, raw := range cveIDs {
		id := strings.ToUpper(strings.TrimSpace(raw))
		if id == "" || seen[id] {
			continue
		}
		if !cveIDRe.MatchString(id) {
			return nil, fmt.Errorf("intel: invalid CVE id %q", raw)
		}
		seen[id] = true
		ids = append(ids, id)
	}
	out := make([]CVERecord, 0, len(ids))
	emitted := make(map[string]bool, len(ids))
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		recs, _, err := s.SearchNVD(ctx, NVDQuery{CVEID: id}, apiKey)
		if err != nil {
			return nil, err
		}
		for _, rec := range recs {
			if rec.CVEID != id || emitted[rec.CVEID] {
				continue
			}
			emitted[rec.CVEID] = true
			out = append(out, rec)
		}
	}
	return out, nil
}

func formatNVDTime(t time.Time) string {
	return t.UTC().Format(nvdTimestampFmt)
}

type nvdResponse struct {
	ResultsPerPage  int `json:"resultsPerPage"`
	StartIndex      int `json:"startIndex"`
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE nvdCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdCVE struct {
	ID           string `json:"id"`
	Published    string `json:"published"`
	LastModified string `json:"lastModified"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics struct {
		CVSSMetricV40 []nvdMetric `json:"cvssMetricV40"`
		CVSSMetricV31 []nvdMetric `json:"cvssMetricV31"`
		CVSSMetricV30 []nvdMetric `json:"cvssMetricV30"`
		CVSSMetricV2  []nvdMetric `json:"cvssMetricV2"`
	} `json:"metrics"`
	Configurations []struct {
		Nodes []struct {
			CPEMatch []struct {
				Vulnerable            bool   `json:"vulnerable"`
				Criteria              string `json:"criteria"`
				VersionStartIncluding string `json:"versionStartIncluding"`
				VersionStartExcluding string `json:"versionStartExcluding"`
				VersionEndIncluding   string `json:"versionEndIncluding"`
				VersionEndExcluding   string `json:"versionEndExcluding"`
			} `json:"cpeMatch"`
		} `json:"nodes"`
	} `json:"configurations"`
	References []struct {
		URL  string   `json:"url"`
		Tags []string `json:"tags"`
	} `json:"references"`
}

type nvdMetric struct {
	Source       string `json:"source"`
	Type         string `json:"type"`
	BaseSeverity string `json:"baseSeverity"`
	CVSSData     struct {
		Version      string  `json:"version"`
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
		VectorString string  `json:"vectorString"`
	} `json:"cvssData"`
}

func pickNVDMetric(list []nvdMetric) (nvdMetric, bool) {
	if len(list) == 0 {
		return nvdMetric{}, false
	}
	for _, m := range list {
		if strings.EqualFold(m.Type, "Primary") {
			return m, true
		}
	}
	return list[0], true
}

func normalizeNVD(c nvdCVE) CVERecord {
	rec := CVERecord{
		CVEID:       strings.ToUpper(strings.TrimSpace(c.ID)),
		ID:          strings.ToUpper(strings.TrimSpace(c.ID)),
		Published:   parseTimeAny(c.Published),
		Updated:     parseTimeAny(c.LastModified),
		Source:      sourceNVD,
		LicenseNote: licenseNVD,
	}
	for _, d := range c.Descriptions {
		if strings.EqualFold(d.Lang, "en") && strings.TrimSpace(d.Value) != "" {
			rec.Description = strings.TrimSpace(d.Value)
			break
		}
	}
	if rec.Description == "" {
		for _, d := range c.Descriptions {
			if strings.TrimSpace(d.Value) != "" {
				rec.Description = strings.TrimSpace(d.Value)
				break
			}
		}
	}

	if m, ok := pickNVDMetric(c.Metrics.CVSSMetricV40); ok {
		rec.CVSSVersion = m.CVSSData.Version
		if rec.CVSSVersion == "" {
			rec.CVSSVersion = "4.0"
		}
		rec.CVSSScore = m.CVSSData.BaseScore
		rec.CVSSVector = m.CVSSData.VectorString
		rec.Severity = normalizeSeverity(firstNonEmpty(m.CVSSData.BaseSeverity, m.BaseSeverity))
	} else if m, ok := pickNVDMetric(c.Metrics.CVSSMetricV31); ok {
		rec.CVSSVersion = m.CVSSData.Version
		if rec.CVSSVersion == "" {
			rec.CVSSVersion = "3.1"
		}
		rec.CVSSScore = m.CVSSData.BaseScore
		rec.CVSSVector = m.CVSSData.VectorString
		rec.Severity = normalizeSeverity(firstNonEmpty(m.CVSSData.BaseSeverity, m.BaseSeverity))
	} else if m, ok := pickNVDMetric(c.Metrics.CVSSMetricV30); ok {
		rec.CVSSVersion = m.CVSSData.Version
		if rec.CVSSVersion == "" {
			rec.CVSSVersion = "3.0"
		}
		rec.CVSSScore = m.CVSSData.BaseScore
		rec.CVSSVector = m.CVSSData.VectorString
		rec.Severity = normalizeSeverity(firstNonEmpty(m.CVSSData.BaseSeverity, m.BaseSeverity))
	} else if m, ok := pickNVDMetric(c.Metrics.CVSSMetricV2); ok {
		rec.CVSSVersion = m.CVSSData.Version
		if rec.CVSSVersion == "" {
			rec.CVSSVersion = "2.0"
		}
		rec.CVSSScore = m.CVSSData.BaseScore
		rec.CVSSVector = m.CVSSData.VectorString
		rec.Severity = normalizeSeverity(firstNonEmpty(m.BaseSeverity, m.CVSSData.BaseSeverity))
	}
	if rec.Severity == "" && rec.CVSSScore > 0 {
		rec.Severity = severityFromScore(rec.CVSSScore)
	}

	for _, cfg := range c.Configurations {
		for _, node := range cfg.Nodes {
			for _, match := range node.CPEMatch {
				if !match.Vulnerable || strings.TrimSpace(match.Criteria) == "" {
					continue
				}
				cpe := strings.TrimSpace(match.Criteria)
				rec.CPEs = append(rec.CPEs, cpe)
				vendor, product, version := parseCPE(cpe)
				var versions []string
				if version != "" && version != "*" && version != "-" {
					versions = append(versions, version)
				}
				var rangeParts []string
				if match.VersionStartIncluding != "" {
					rangeParts = append(rangeParts, ">="+match.VersionStartIncluding)
				}
				if match.VersionStartExcluding != "" {
					rangeParts = append(rangeParts, ">"+match.VersionStartExcluding)
				}
				if match.VersionEndIncluding != "" {
					rangeParts = append(rangeParts, "<="+match.VersionEndIncluding)
				}
				if match.VersionEndExcluding != "" {
					rangeParts = append(rangeParts, "<"+match.VersionEndExcluding)
				}
				if len(rangeParts) > 0 {
					versions = append(versions, strings.Join(rangeParts, " "))
				}
				rec.AffectedProducts = appendAffected(rec.AffectedProducts, AffectedProduct{
					Vendor:   vendor,
					Product:  product,
					Versions: versions,
					CPEs:     []string{cpe},
				})
			}
		}
	}
	rec.CPEs = dedupeStrings(rec.CPEs)

	var allRefs []string
	var exploitTagged []string
	for _, ref := range c.References {
		u := strings.TrimSpace(ref.URL)
		if u == "" {
			continue
		}
		allRefs = append(allRefs, u)
		for _, tag := range ref.Tags {
			if strings.Contains(strings.ToLower(tag), "exploit") || strings.Contains(strings.ToLower(tag), "poc") {
				exploitTagged = append(exploitTagged, u)
				break
			}
		}
	}
	rec.References = dedupeStrings(allRefs)
	rec.ExploitRefs = classifyExploitRefs(rec.References, exploitTagged)
	return rec
}

func parseCPE(cpe string) (vendor, product, version string) {
	parts := strings.Split(cpe, ":")
	if len(parts) < 6 {
		return "", "", ""
	}
	return parts[3], parts[4], parts[5]
}

func appendAffected(list []AffectedProduct, item AffectedProduct) []AffectedProduct {
	if item.Vendor == "" && item.Product == "" && item.Package == "" && item.Ecosystem == "" && len(item.CPEs) == 0 {
		return list
	}
	for i := range list {
		if list[i].Vendor == item.Vendor && list[i].Product == item.Product &&
			list[i].Package == item.Package && list[i].Ecosystem == item.Ecosystem {
			list[i].Versions = dedupeStrings(append(list[i].Versions, item.Versions...))
			list[i].CPEs = dedupeStrings(append(list[i].CPEs, item.CPEs...))
			return list
		}
	}
	item.Versions = dedupeStrings(item.Versions)
	item.CPEs = dedupeStrings(item.CPEs)
	return append(list, item)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
