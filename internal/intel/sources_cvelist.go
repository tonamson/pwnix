package intel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// GetCVE fetches a single CVE Record from the CVE List V5 API (CVE.org /
// cveawg.mitre.org).
func (s *Sources) GetCVE(ctx context.Context, cveID string) (CVERecord, error) {
	client, err := s.client()
	if err != nil {
		return CVERecord{}, err
	}
	id := strings.ToUpper(strings.TrimSpace(cveID))
	if !cveIDRe.MatchString(id) {
		return CVERecord{}, fmt.Errorf("intel: invalid CVE id %q", cveID)
	}
	base, allowHosts, err := parseSourceBase(pickURL(s.CVEListBaseURL, DefaultCVEListBaseURL))
	if err != nil {
		return CVERecord{}, err
	}
	endpoint := appendPath(base, "/api/cve/", id).String()
	var payload cveListRecord
	if err := client.DoJSON(ctx, http.MethodGet, endpoint, allowHosts, nil, RequestOptions{}, &payload); err != nil {
		return CVERecord{}, err
	}
	rec := normalizeCVEList(payload)
	if rec.CVEID == "" {
		rec.CVEID = id
	}
	return rec, nil
}

// GetCVEs fetches multiple CVE List V5 records sequentially, deduplicating IDs.
func (s *Sources) GetCVEs(ctx context.Context, cveIDs []string) ([]CVERecord, error) {
	if _, err := s.client(); err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(cveIDs))
	out := make([]CVERecord, 0, len(cveIDs))
	for _, raw := range cveIDs {
		id := strings.ToUpper(strings.TrimSpace(raw))
		if id == "" || seen[id] {
			continue
		}
		if !cveIDRe.MatchString(id) {
			return nil, fmt.Errorf("intel: invalid CVE id %q", raw)
		}
		seen[id] = true
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		rec, err := s.GetCVE(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, nil
}

type cveListRecord struct {
	CVEMetadata struct {
		CVEID         string `json:"cveId"`
		State         string `json:"state"`
		DatePublished string `json:"datePublished"`
		DateUpdated   string `json:"dateUpdated"`
	} `json:"cveMetadata"`
	Containers struct {
		CNA cveListContainer   `json:"cna"`
		ADP []cveListContainer `json:"adp"`
	} `json:"containers"`
}

type cveListContainer struct {
	Title        string `json:"title"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Affected []struct {
		Vendor        string   `json:"vendor"`
		Product       string   `json:"product"`
		PackageName   string   `json:"packageName"`
		CollectionURL string   `json:"collectionURL"`
		CPEs          []string `json:"cpes"`
		Versions      []struct {
			Version         string `json:"version"`
			Status          string `json:"status"`
			LessThan        string `json:"lessThan"`
			LessThanOrEqual string `json:"lessThanOrEqual"`
		} `json:"versions"`
	} `json:"affected"`
	References []struct {
		URL  string `json:"url"`
		Name string `json:"name"`
	} `json:"references"`
	Metrics []map[string]json.RawMessage `json:"metrics"`
}

type cveCVSSData struct {
	Version      string  `json:"version"`
	VectorString string  `json:"vectorString"`
	BaseScore    float64 `json:"baseScore"`
	BaseSeverity string  `json:"baseSeverity"`
}

func normalizeCVEList(payload cveListRecord) CVERecord {
	rec := CVERecord{
		CVEID:       strings.ToUpper(strings.TrimSpace(payload.CVEMetadata.CVEID)),
		ID:          strings.ToUpper(strings.TrimSpace(payload.CVEMetadata.CVEID)),
		Published:   parseTimeAny(payload.CVEMetadata.DatePublished),
		Updated:     parseTimeAny(payload.CVEMetadata.DateUpdated),
		Source:      sourceCVEList,
		LicenseNote: licenseCVEList,
	}

	containers := make([]cveListContainer, 0, 1+len(payload.Containers.ADP))
	containers = append(containers, payload.Containers.CNA)
	containers = append(containers, payload.Containers.ADP...)

	// Description: prefer English from CNA, then English from ADP, then any.
	for _, c := range containers {
		for _, d := range c.Descriptions {
			if strings.EqualFold(d.Lang, "en") && strings.TrimSpace(d.Value) != "" {
				rec.Description = strings.TrimSpace(d.Value)
				break
			}
		}
		if rec.Description != "" {
			break
		}
	}
	if rec.Description == "" {
		for _, c := range containers {
			if strings.TrimSpace(c.Title) != "" {
				rec.Description = strings.TrimSpace(c.Title)
				break
			}
		}
	}
	if rec.Description == "" {
		for _, c := range containers {
			for _, d := range c.Descriptions {
				if strings.TrimSpace(d.Value) != "" {
					rec.Description = strings.TrimSpace(d.Value)
					break
				}
			}
			if rec.Description != "" {
				break
			}
		}
	}

	// Metrics: prefer CVSS 3.1, then 3.0, then 4.0, then 2.0.
	if data, ok := pickCVSSData(containers); ok {
		rec.CVSSScore = data.BaseScore
		rec.CVSSVector = data.VectorString
		rec.CVSSVersion = data.Version
		rec.Severity = normalizeSeverity(data.BaseSeverity)
		if rec.CVSSVersion == "" {
			rec.CVSSVersion = versionFromVector(data.VectorString)
		}
		if rec.Severity == "" && rec.CVSSScore > 0 {
			rec.Severity = severityFromScore(rec.CVSSScore)
		}
	}

	var refs []string
	for _, c := range containers {
		for _, aff := range c.Affected {
			product := firstNonEmpty(aff.Product, aff.PackageName)
			var versions []string
			for _, v := range aff.Versions {
				ver := strings.TrimSpace(v.Version)
				if ver != "" && !strings.EqualFold(ver, "n/a") && !strings.EqualFold(ver, "unspecified") {
					versions = append(versions, ver)
				}
				if strings.TrimSpace(v.LessThan) != "" {
					versions = append(versions, "<"+strings.TrimSpace(v.LessThan))
				}
				if strings.TrimSpace(v.LessThanOrEqual) != "" {
					versions = append(versions, "<="+strings.TrimSpace(v.LessThanOrEqual))
				}
			}
			if aff.CollectionURL != "" {
				versions = append(versions, "collection:"+strings.TrimSpace(aff.CollectionURL))
			}
			rec.AffectedProducts = appendAffected(rec.AffectedProducts, AffectedProduct{
				Vendor:   strings.TrimSpace(aff.Vendor),
				Product:  product,
				Versions: versions,
				CPEs:     aff.CPEs,
			})
			rec.CPEs = append(rec.CPEs, aff.CPEs...)
		}
		for _, ref := range c.References {
			if u := strings.TrimSpace(ref.URL); u != "" {
				refs = append(refs, u)
			}
		}
	}
	rec.CPEs = dedupeStrings(rec.CPEs)
	rec.References = dedupeStrings(refs)
	rec.ExploitRefs = classifyExploitRefs(rec.References, nil)
	return rec
}

func pickCVSSData(containers []cveListContainer) (cveCVSSData, bool) {
	priority := []string{"cvssV3_1", "cvssV3_0", "cvssV31", "cvssV30", "cvssV4_0", "cvssV40", "cvssV2_0", "cvssV20"}
	for _, key := range priority {
		for _, c := range containers {
			for _, metric := range c.Metrics {
				raw, ok := metric[key]
				if !ok {
					continue
				}
				var data cveCVSSData
				if err := json.Unmarshal(raw, &data); err != nil {
					continue
				}
				if data.BaseScore > 0 || data.VectorString != "" {
					if data.Version == "" {
						data.Version = strings.TrimPrefix(key, "cvssV")
						data.Version = strings.ReplaceAll(data.Version, "_", ".")
					}
					return data, true
				}
			}
		}
	}
	return cveCVSSData{}, false
}

func versionFromVector(vector string) string {
	if strings.HasPrefix(vector, "CVSS:") {
		rest := strings.TrimPrefix(vector, "CVSS:")
		if idx := strings.Index(rest, "/"); idx > 0 {
			return rest[:idx]
		}
	}
	return ""
}
