package intel

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strings"
)

var osvIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{1,127}$`)

// QueryOSV queries OSV.dev for vulnerabilities affecting an ecosystem package
// at an optional version.
func (s *Sources) QueryOSV(ctx context.Context, ecosystem, packageName, version string) ([]CVERecord, error) {
	client, err := s.client()
	if err != nil {
		return nil, err
	}
	ecosystem = strings.TrimSpace(ecosystem)
	packageName = strings.TrimSpace(packageName)
	if ecosystem == "" || packageName == "" {
		return nil, fmt.Errorf("intel: osv query requires ecosystem and package name")
	}
	base, allowHosts, err := parseSourceBase(pickURL(s.OSVBaseURL, DefaultOSVBaseURL))
	if err != nil {
		return nil, err
	}
	endpoint := appendPath(base, "/v1/query").String()
	reqBody := struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Version string `json:"version,omitempty"`
	}{}
	reqBody.Package.Ecosystem = ecosystem
	reqBody.Package.Name = packageName
	reqBody.Version = strings.TrimSpace(version)
	body, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("intel: encode osv query: %w", err)
	}
	var payload struct {
		Vulns []osvVulnerability `json:"vulns"`
	}
	if err := client.DoJSON(ctx, http.MethodPost, endpoint, allowHosts, body, RequestOptions{}, &payload); err != nil {
		return nil, err
	}
	out := make([]CVERecord, 0, len(payload.Vulns))
	for _, v := range payload.Vulns {
		out = append(out, normalizeOSV(v))
	}
	return out, nil
}

// QueryPackage is an alias for QueryOSV matching the source terminology.
func (s *Sources) QueryPackage(ctx context.Context, ecosystem, packageName, version string) ([]CVERecord, error) {
	return s.QueryOSV(ctx, ecosystem, packageName, version)
}

// GetOSVVuln fetches a single OSV vulnerability record by ID.
func (s *Sources) GetOSVVuln(ctx context.Context, id string) (CVERecord, error) {
	client, err := s.client()
	if err != nil {
		return CVERecord{}, err
	}
	id = strings.TrimSpace(id)
	if !osvIDRe.MatchString(id) {
		return CVERecord{}, fmt.Errorf("intel: invalid OSV id %q", id)
	}
	base, allowHosts, err := parseSourceBase(pickURL(s.OSVBaseURL, DefaultOSVBaseURL))
	if err != nil {
		return CVERecord{}, err
	}
	endpoint := appendPath(base, "/v1/vulns/", id).String()
	var payload osvVulnerability
	if err := client.DoJSON(ctx, http.MethodGet, endpoint, allowHosts, nil, RequestOptions{}, &payload); err != nil {
		return CVERecord{}, err
	}
	return normalizeOSV(payload), nil
}

// GetVuln is an alias for GetOSVVuln.
func (s *Sources) GetVuln(ctx context.Context, id string) (CVERecord, error) {
	return s.GetOSVVuln(ctx, id)
}

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvVulnerability struct {
	SchemaVersion string         `json:"schema_version"`
	ID            string         `json:"id"`
	Modified      string         `json:"modified"`
	Published     string         `json:"published"`
	Withdrawn     string         `json:"withdrawn"`
	Aliases       []string       `json:"aliases"`
	Related       []string       `json:"related"`
	Summary       string         `json:"summary"`
	Details       string         `json:"details"`
	Severity      []osvSeverity  `json:"severity"`
	Affected      []osvAffected  `json:"affected"`
	References    []osvReference `json:"references"`
	DatabaseSpec  map[string]any `json:"database_specific"`
}

type osvAffected struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
		Purl      string `json:"purl"`
	} `json:"package"`
	Severity []osvSeverity `json:"severity"`
	Ranges   []struct {
		Type   string              `json:"type"`
		Events []map[string]string `json:"events"`
	} `json:"ranges"`
	Versions []string `json:"versions"`
	Database struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
}

type osvReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

func normalizeOSV(v osvVulnerability) CVERecord {
	rec := CVERecord{
		ID:          v.ID,
		Published:   parseTimeAny(v.Published),
		Updated:     parseTimeAny(v.Modified),
		Aliases:     dedupeStrings(v.Aliases),
		Source:      sourceOSV,
		LicenseNote: licenseOSV,
	}
	for _, alias := range v.Aliases {
		up := strings.ToUpper(strings.TrimSpace(alias))
		if cveIDRe.MatchString(up) {
			rec.CVEID = up
			break
		}
	}
	if cveIDRe.MatchString(strings.ToUpper(strings.TrimSpace(v.ID))) {
		rec.CVEID = strings.ToUpper(strings.TrimSpace(v.ID))
	}
	if strings.TrimSpace(v.Summary) != "" {
		rec.Description = strings.TrimSpace(v.Summary)
	} else {
		rec.Description = strings.TrimSpace(v.Details)
	}

	severityType, severityScore := pickOSVSeverity(v.Severity)
	rec.CVSSVector = severityScore
	rec.CVSSVersion = versionFromVector(severityScore)
	if strings.HasPrefix(strings.ToUpper(severityType), "CVSS_V3") {
		rec.CVSSScore = computeCVSS3Score(severityScore)
		if rec.CVSSVersion == "" {
			rec.CVSSVersion = "3.1"
		}
	} else if strings.HasPrefix(strings.ToUpper(severityType), "CVSS_V2") {
		rec.CVSSScore = computeCVSS2Score(severityScore)
		if rec.CVSSVersion == "" {
			rec.CVSSVersion = "2.0"
		}
	} else if strings.HasPrefix(strings.ToUpper(severityType), "CVSS_V4") {
		if rec.CVSSVersion == "" {
			rec.CVSSVersion = "4.0"
		}
	}
	rec.Severity = normalizeSeverity(osvDatabaseSeverity(v.DatabaseSpec))
	if rec.Severity == "" {
		for _, aff := range v.Affected {
			if s := normalizeSeverity(aff.Database.Severity); s != "" {
				rec.Severity = s
				break
			}
		}
	}
	if rec.Severity == "" && rec.CVSSScore > 0 {
		rec.Severity = severityFromScore(rec.CVSSScore)
	}

	for _, aff := range v.Affected {
		versions := append([]string{}, aff.Versions...)
		for _, rng := range aff.Ranges {
			var parts []string
			flush := func() {
				if len(parts) > 0 {
					versions = append(versions, strings.Join(parts, " "))
					parts = nil
				}
			}
			for _, ev := range rng.Events {
				// Each OSV event object normally holds one key, but process in
				// a fixed order so combined event maps stay deterministic.
				if introduced := strings.TrimSpace(ev["introduced"]); introduced != "" {
					// A new "introduced" starts a fresh interval; flush any
					// previous interval that had no explicit end event.
					flush()
					if introduced != "0" {
						parts = append(parts, ">="+introduced)
					}
				}
				if fixed := strings.TrimSpace(ev["fixed"]); fixed != "" {
					parts = append(parts, "<"+fixed)
					flush()
				}
				if last := strings.TrimSpace(ev["last_affected"]); last != "" {
					parts = append(parts, "<="+last)
					flush()
				}
				if limit := strings.TrimSpace(ev["limit"]); limit != "" {
					parts = append(parts, "<"+limit)
					flush()
				}
			}
			flush()
		}
		rec.AffectedProducts = appendAffected(rec.AffectedProducts, AffectedProduct{
			Package:   strings.TrimSpace(aff.Package.Name),
			Ecosystem: strings.TrimSpace(aff.Package.Ecosystem),
			Versions:  dedupeStrings(versions),
		})
	}

	var refs []string
	var exploitTagged []string
	for _, ref := range v.References {
		u := strings.TrimSpace(ref.URL)
		if u == "" {
			continue
		}
		refs = append(refs, u)
		t := strings.ToUpper(ref.Type)
		if strings.Contains(t, "EXPLOIT") {
			exploitTagged = append(exploitTagged, u)
		}
	}
	rec.References = dedupeStrings(refs)
	rec.ExploitRefs = classifyExploitRefs(rec.References, exploitTagged)
	return rec
}

func pickOSVSeverity(list []osvSeverity) (string, string) {
	if len(list) == 0 {
		return "", ""
	}
	// Prefer CVSS v3, then v4, then v2.
	best := -1
	bestRank := 99
	for i, sev := range list {
		rank := 99
		t := strings.ToUpper(sev.Type)
		switch {
		case strings.HasPrefix(t, "CVSS_V3"):
			rank = 0
		case strings.HasPrefix(t, "CVSS_V4"):
			rank = 1
		case strings.HasPrefix(t, "CVSS_V2"):
			rank = 2
		}
		if rank < bestRank {
			bestRank = rank
			best = i
		}
	}
	if best < 0 {
		return list[0].Type, list[0].Score
	}
	return list[best].Type, list[best].Score
}

func osvDatabaseSeverity(db map[string]any) string {
	if db == nil {
		return ""
	}
	if s, ok := db["severity"].(string); ok {
		return s
	}
	return ""
}

func cvssMetrics(vector string) map[string]string {
	m := map[string]string{}
	for _, part := range strings.Split(vector, "/") {
		kv := strings.SplitN(part, ":", 2)
		if len(kv) != 2 {
			continue
		}
		m[strings.ToUpper(strings.TrimSpace(kv[0]))] = strings.ToUpper(strings.TrimSpace(kv[1]))
	}
	return m
}

// computeCVSS3Score computes the CVSS v3.0/v3.1 base score from a vector
// string. It returns 0 when required metrics are missing or invalid.
func computeCVSS3Score(vector string) float64 {
	m := cvssMetrics(vector)
	av, okAV := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
	ac, okAC := map[string]float64{"L": 0.77, "H": 0.44}[m["AC"]]
	scopeChanged := m["S"] == "C"
	prMap := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if scopeChanged {
		prMap = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	pr, okPR := prMap[m["PR"]]
	ui, okUI := map[string]float64{"N": 0.85, "R": 0.62}[m["UI"]]
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0.0}
	c, okC := cia[m["C"]]
	i, okI := cia[m["I"]]
	a, okA := cia[m["A"]]
	if !okAV || !okAC || !okPR || !okUI || !okC || !okI || !okA || m["S"] == "" {
		return 0
	}
	iss := 1 - (1-c)*(1-i)*(1-a)
	var impact float64
	if scopeChanged {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	if impact <= 0 {
		return 0
	}
	exploitability := 8.22 * av * ac * pr * ui
	var score float64
	if scopeChanged {
		score = math.Min(1.08*(impact+exploitability), 10)
	} else {
		score = math.Min(impact+exploitability, 10)
	}
	rounded := math.Ceil((score-1e-10)*10) / 10
	if rounded > 10 {
		rounded = 10
	}
	return rounded
}

// computeCVSS2Score computes the CVSS v2 base score from a vector string.
func computeCVSS2Score(vector string) float64 {
	m := cvssMetrics(vector)
	av, okAV := map[string]float64{"L": 0.395, "A": 0.646, "N": 1.0}[m["AV"]]
	ac, okAC := map[string]float64{"H": 0.35, "M": 0.61, "L": 0.71}[m["AC"]]
	au, okAU := map[string]float64{"M": 0.45, "S": 0.56, "N": 0.704}[m["AU"]]
	cia := map[string]float64{"N": 0.0, "P": 0.275, "C": 0.66}
	c, okC := cia[m["C"]]
	i, okI := cia[m["I"]]
	a, okA := cia[m["A"]]
	if !okAV || !okAC || !okAU || !okC || !okI || !okA {
		return 0
	}
	impact := 10.41 * (1 - (1-c)*(1-i)*(1-a))
	f := 1.176
	if impact == 0 {
		f = 0
	}
	exploitability := 20 * av * ac * au
	score := ((0.6 * impact) + (0.4 * exploitability) - 1.5) * f
	if score <= 0 {
		return 0
	}
	if score > 10 {
		score = 10
	}
	return math.Round(score*10) / 10
}
