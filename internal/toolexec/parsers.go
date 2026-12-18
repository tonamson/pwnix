package toolexec

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"rtresearch/internal/intel"
)

const (
	// parsedOutputDefaultMaxBytes bounds the normalized JSON returned from a
	// CLI intel tool parser. The full raw stdout is always preserved as an
	// untrusted artifact by the executor.
	parsedOutputDefaultMaxBytes = 64 * 1024
	maxParsedOSVPackages        = 100
	maxParsedOSVVulns           = 300
	maxParsedTrivyResults       = 100
	maxParsedTrivyVulns         = 300
	maxParsedVulnxCVEs          = 100
	maxParsedVulnxItems         = 100
	maxParsedAdvisoryRows       = 50
	maxParsedURLs               = 10
	maxParsedPOCURLs            = 5
)

// outputParserForTool maps sandbox tool names to their parser identifiers.
// Registered pack tools use their manifest output_parser value; legacy
// http_fetch/poc_runner custom formatting is handled separately.
func outputParserForTool(toolName string) string {
	switch toolName {
	case "osv_scanner":
		return "osv-json"
	case "trivy_scan":
		return "trivy-json"
	case "vulnx_query", "vulnx_scan":
		return "vulnx-json"
	}
	if manifest, ok := lookupManifest(toolName); ok {
		name := strings.TrimSpace(manifest.OutputParser)
		switch name {
		case "", "fetch-json", "poc-text":
			return ""
		default:
			return name
		}
	}
	return ""
}

// parseBuiltinToolOutput parses a CLI intel tool's JSON stdout with the
// built-in parsers. Bounding and redaction are applied by parseToolOutput.
func parseBuiltinToolOutput(parserName string, stdout []byte) (string, bool) {
	trimmed := bytes.TrimSpace(stdout)
	if len(trimmed) == 0 {
		return "", false
	}
	var (
		out any
		err error
	)
	switch parserName {
	case "osv-json":
		out, err = parseOSVOutput(trimmed)
	case "trivy-json":
		out, err = parseTrivyOutput(trimmed)
	case "vulnx-json":
		out, err = parseVulnxOutput(trimmed)
	default:
		return "", false
	}
	if err != nil {
		return "", false
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		return "", false
	}
	return string(encoded), true
}

func boundedPartialJSON(parserName, encoded string, maxBytes int) string {
	const emptyWrapper = `{"parser":%q,"truncated":true,"partial":""}`
	empty := fmt.Sprintf(emptyWrapper, parserName)
	if len(empty) > maxBytes {
		// Even the full wrapper cannot fit; always return a valid JSON object.
		const minimal = `{"truncated":true}`
		if len(minimal) <= maxBytes {
			return minimal
		}
		return "{}"
	}
	best := empty
	lo, hi := 0, len(encoded)
	for lo <= hi {
		mid := (lo + hi) / 2
		prefix := truncateUTF8Bytes(encoded, mid)
		b, err := json.Marshal(map[string]any{
			"parser":    parserName,
			"truncated": true,
			"partial":   prefix,
		})
		if err == nil && len(b) <= maxBytes {
			best = string(b)
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return best
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	for maxBytes > 0 && !utf8.RuneStart(s[maxBytes]) {
		maxBytes--
	}
	return s[:maxBytes]
}

// cleanParsedText redacts secret-like values and control characters, then
// truncates to maxRunes on a rune boundary.
func cleanParsedText(s string, maxRunes int) string {
	s = strings.ToValidUTF8(s, "")
	s = intel.RedactSecrets(s, nil)
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return ' '
		case r < 0x20 || r == 0x7f:
			return -1
		default:
			return r
		}
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if maxRunes > 0 && utf8.RuneCountInString(s) > maxRunes {
		runes := []rune(s)
		s = string(runes[:maxRunes-1]) + "…"
	}
	return s
}

func cleanStringList(in []string, maxItems, maxRunes int) []string {
	if len(in) == 0 || maxItems <= 0 {
		return nil
	}
	out := make([]string, 0, minInt(len(in), maxItems))
	seen := make(map[string]bool, len(in))
	for _, raw := range in {
		item := cleanParsedText(raw, maxRunes)
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
		if len(out) >= maxItems {
			break
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// ---------------------------------------------------------------------------
// osv-scanner JSON
// ---------------------------------------------------------------------------

type parsedSeverity struct {
	Type  string `json:"type,omitempty"`
	Score string `json:"score,omitempty"`
}

type parsedOSVVulnerability struct {
	ID        string           `json:"id"`
	Aliases   []string         `json:"aliases,omitempty"`
	Summary   string           `json:"summary,omitempty"`
	Severity  []parsedSeverity `json:"severity,omitempty"`
	Published string           `json:"published,omitempty"`
	Modified  string           `json:"modified,omitempty"`
}

type parsedOSVPackage struct {
	Name            string                   `json:"name"`
	Version         string                   `json:"version,omitempty"`
	Ecosystem       string                   `json:"ecosystem,omitempty"`
	PURL            string                   `json:"purl,omitempty"`
	Vulnerabilities []parsedOSVVulnerability `json:"vulnerabilities"`
}

type parsedOSVResult struct {
	Path     string             `json:"path,omitempty"`
	Type     string             `json:"type,omitempty"`
	Packages []parsedOSVPackage `json:"packages"`
}

type parsedOSVOutput struct {
	Parser               string            `json:"parser"`
	Results              []parsedOSVResult `json:"results"`
	TotalPackages        int               `json:"total_packages"`
	TotalVulnerabilities int               `json:"total_vulnerabilities"`
	Truncated            bool              `json:"truncated"`
}

func parseOSVOutput(raw []byte) (parsedOSVOutput, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return parsedOSVOutput{}, err
	}
	resultsRaw, ok := top["results"]
	if !ok {
		return parsedOSVOutput{}, fmt.Errorf("missing results")
	}
	if trimmed := bytes.TrimSpace(resultsRaw); len(trimmed) == 0 || trimmed[0] != '[' {
		return parsedOSVOutput{}, fmt.Errorf("results must be an array")
	}
	var in struct {
		Results []struct {
			Source struct {
				Path string `json:"path"`
				Type string `json:"type"`
			} `json:"source"`
			Packages []struct {
				Package struct {
					Name      string `json:"name"`
					Version   string `json:"version"`
					Ecosystem string `json:"ecosystem"`
					PURL      string `json:"purl"`
				} `json:"package"`
				Vulnerabilities []struct {
					ID        string           `json:"id"`
					Aliases   []string         `json:"aliases"`
					Summary   string           `json:"summary"`
					Published string           `json:"published"`
					Modified  string           `json:"modified"`
					Severity  []parsedSeverity `json:"severity"`
				} `json:"vulnerabilities"`
			} `json:"packages"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return parsedOSVOutput{}, err
	}
	out := parsedOSVOutput{Parser: "osv-json", Results: []parsedOSVResult{}}
	for _, res := range in.Results {
		if len(out.Results) >= maxParsedOSVPackages {
			out.Truncated = true
			break
		}
		pr := parsedOSVResult{
			Path:     cleanParsedText(res.Source.Path, 512),
			Type:     cleanParsedText(res.Source.Type, 64),
			Packages: []parsedOSVPackage{},
		}
		for _, pkg := range res.Packages {
			out.TotalPackages++
			if len(pr.Packages) >= maxParsedOSVPackages {
				out.Truncated = true
				continue
			}
			pp := parsedOSVPackage{
				Name:            cleanParsedText(pkg.Package.Name, 256),
				Version:         cleanParsedText(pkg.Package.Version, 128),
				Ecosystem:       cleanParsedText(pkg.Package.Ecosystem, 128),
				PURL:            cleanParsedText(pkg.Package.PURL, 512),
				Vulnerabilities: []parsedOSVVulnerability{},
			}
			for _, v := range pkg.Vulnerabilities {
				out.TotalVulnerabilities++
				if len(pp.Vulnerabilities) >= maxParsedOSVVulns {
					out.Truncated = true
					continue
				}
				pv := parsedOSVVulnerability{
					ID:        cleanParsedText(v.ID, 128),
					Aliases:   cleanStringList(v.Aliases, maxParsedURLs, 128),
					Summary:   cleanParsedText(v.Summary, 1000),
					Published: cleanParsedText(v.Published, 64),
					Modified:  cleanParsedText(v.Modified, 64),
				}
				for _, sev := range v.Severity {
					typ := cleanParsedText(sev.Type, 64)
					score := cleanParsedText(sev.Score, 256)
					if typ == "" && score == "" {
						continue
					}
					pv.Severity = append(pv.Severity, parsedSeverity{Type: typ, Score: score})
					if len(pv.Severity) >= 5 {
						break
					}
				}
				pp.Vulnerabilities = append(pp.Vulnerabilities, pv)
			}
			pr.Packages = append(pr.Packages, pp)
		}
		out.Results = append(out.Results, pr)
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// trivy JSON
// ---------------------------------------------------------------------------

type parsedTrivyVulnerability struct {
	VulnerabilityID  string   `json:"vulnerability_id"`
	PkgName          string   `json:"pkg_name,omitempty"`
	InstalledVersion string   `json:"installed_version,omitempty"`
	FixedVersion     string   `json:"fixed_version,omitempty"`
	Status           string   `json:"status,omitempty"`
	Severity         string   `json:"severity,omitempty"`
	Title            string   `json:"title,omitempty"`
	PrimaryURL       string   `json:"primary_url,omitempty"`
	CVSSScore        float64  `json:"cvss_score,omitempty"`
	CVSSVector       string   `json:"cvss_vector,omitempty"`
	CweIDs           []string `json:"cwe_ids,omitempty"`
	References       []string `json:"references,omitempty"`
}

type parsedTrivyResult struct {
	Target          string                     `json:"target"`
	Class           string                     `json:"class,omitempty"`
	Type            string                     `json:"type,omitempty"`
	Vulnerabilities []parsedTrivyVulnerability `json:"vulnerabilities"`
}

type parsedTrivyOutput struct {
	Parser               string              `json:"parser"`
	SchemaVersion        int                 `json:"schema_version,omitempty"`
	TrivyVersion         string              `json:"trivy_version,omitempty"`
	ArtifactName         string              `json:"artifact_name,omitempty"`
	ArtifactType         string              `json:"artifact_type,omitempty"`
	CreatedAt            string              `json:"created_at,omitempty"`
	Results              []parsedTrivyResult `json:"results"`
	TotalVulnerabilities int                 `json:"total_vulnerabilities"`
	Truncated            bool                `json:"truncated"`
}

func parseTrivyOutput(raw []byte) (parsedTrivyOutput, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return parsedTrivyOutput{}, err
	}
	resultsRaw, ok := top["Results"]
	if !ok {
		return parsedTrivyOutput{}, fmt.Errorf("missing Results")
	}
	if trimmed := bytes.TrimSpace(resultsRaw); len(trimmed) == 0 || trimmed[0] != '[' {
		return parsedTrivyOutput{}, fmt.Errorf("Results must be an array")
	}
	var in struct {
		SchemaVersion int `json:"SchemaVersion"`
		Trivy         struct {
			Version string `json:"Version"`
		} `json:"Trivy"`
		CreatedAt    string `json:"CreatedAt"`
		ArtifactName string `json:"ArtifactName"`
		ArtifactType string `json:"ArtifactType"`
		Results      []struct {
			Target          string `json:"Target"`
			Class           string `json:"Class"`
			Type            string `json:"Type"`
			Vulnerabilities []struct {
				VulnerabilityID  string                     `json:"VulnerabilityID"`
				PkgName          string                     `json:"PkgName"`
				InstalledVersion string                     `json:"InstalledVersion"`
				FixedVersion     string                     `json:"FixedVersion"`
				Status           string                     `json:"Status"`
				Severity         string                     `json:"Severity"`
				Title            string                     `json:"Title"`
				PrimaryURL       string                     `json:"PrimaryURL"`
				CweIDs           []string                   `json:"CweIDs"`
				References       []string                   `json:"References"`
				CVSS             map[string]json.RawMessage `json:"CVSS"`
			} `json:"Vulnerabilities"`
		} `json:"Results"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return parsedTrivyOutput{}, err
	}
	out := parsedTrivyOutput{
		Parser:        "trivy-json",
		SchemaVersion: in.SchemaVersion,
		TrivyVersion:  cleanParsedText(in.Trivy.Version, 64),
		ArtifactName:  cleanParsedText(in.ArtifactName, 512),
		ArtifactType:  cleanParsedText(in.ArtifactType, 64),
		CreatedAt:     cleanParsedText(in.CreatedAt, 64),
		Results:       []parsedTrivyResult{},
	}
	for _, res := range in.Results {
		if len(out.Results) >= maxParsedTrivyResults {
			out.Truncated = true
			break
		}
		pr := parsedTrivyResult{
			Target:          cleanParsedText(res.Target, 512),
			Class:           cleanParsedText(res.Class, 128),
			Type:            cleanParsedText(res.Type, 128),
			Vulnerabilities: []parsedTrivyVulnerability{},
		}
		for _, v := range res.Vulnerabilities {
			out.TotalVulnerabilities++
			if len(pr.Vulnerabilities) >= maxParsedTrivyVulns {
				out.Truncated = true
				continue
			}
			pv := parsedTrivyVulnerability{
				VulnerabilityID:  cleanParsedText(v.VulnerabilityID, 128),
				PkgName:          cleanParsedText(v.PkgName, 256),
				InstalledVersion: cleanParsedText(v.InstalledVersion, 128),
				FixedVersion:     cleanParsedText(v.FixedVersion, 128),
				Status:           cleanParsedText(v.Status, 64),
				Severity:         cleanParsedText(v.Severity, 32),
				Title:            cleanParsedText(v.Title, 500),
				PrimaryURL:       cleanParsedText(v.PrimaryURL, 512),
				CweIDs:           cleanStringList(v.CweIDs, maxParsedURLs, 64),
				References:       cleanStringList(v.References, maxParsedURLs, 512),
			}
			pv.CVSSScore, pv.CVSSVector = bestTrivyCVSS(v.CVSS)
			pr.Vulnerabilities = append(pr.Vulnerabilities, pv)
		}
		out.Results = append(out.Results, pr)
	}
	return out, nil
}

func bestTrivyCVSS(metrics map[string]json.RawMessage) (float64, string) {
	var bestScore float64
	var bestVector string
	for _, raw := range metrics {
		var m struct {
			V2Vector string  `json:"V2Vector"`
			V2Score  float64 `json:"V2Score"`
			V3Vector string  `json:"V3Vector"`
			V3Score  float64 `json:"V3Score"`
		}
		if err := json.Unmarshal(raw, &m); err != nil {
			continue
		}
		if m.V3Score > bestScore {
			bestScore = m.V3Score
			bestVector = m.V3Vector
		}
		if m.V2Score > bestScore {
			bestScore = m.V2Score
			bestVector = m.V2Vector
		}
	}
	return bestScore, cleanParsedText(bestVector, 256)
}

// ---------------------------------------------------------------------------
// vulnx JSON (search / id / scan)
// ---------------------------------------------------------------------------

type parsedVulnxCVE struct {
	CVEID          string   `json:"cve_id"`
	ID             string   `json:"id,omitempty"`
	Name           string   `json:"name,omitempty"`
	Description    string   `json:"description,omitempty"`
	Severity       string   `json:"severity,omitempty"`
	CVSSScore      float64  `json:"cvss_score,omitempty"`
	EPSSScore      float64  `json:"epss_score,omitempty"`
	EPSSPercentile float64  `json:"epss_percentile,omitempty"`
	IsKEV          bool     `json:"is_kev,omitempty"`
	IsPOC          bool     `json:"is_poc,omitempty"`
	IsRemote       bool     `json:"is_remote,omitempty"`
	IsAuth         bool     `json:"is_auth,omitempty"`
	IsTemplate     bool     `json:"is_template,omitempty"`
	VulnStatus     string   `json:"vuln_status,omitempty"`
	Published      string   `json:"published,omitempty"`
	Updated        string   `json:"updated,omitempty"`
	Vendor         string   `json:"vendor,omitempty"`
	Product        string   `json:"product,omitempty"`
	CWE            []string `json:"cwe,omitempty"`
	POCCount       int      `json:"poc_count,omitempty"`
	POCURLs        []string `json:"poc_urls,omitempty"`
	CitationURLs   []string `json:"citation_urls,omitempty"`
}

type parsedVulnxAdvisoryRow struct {
	AdvisoryID     string   `json:"advisory_id,omitempty"`
	CVE            string   `json:"cve,omitempty"`
	Name           string   `json:"name,omitempty"`
	Severity       string   `json:"severity,omitempty"`
	CVSSScore      float64  `json:"cvss_score,omitempty"`
	FixedIn        []string `json:"fixed_in,omitempty"`
	Ranges         []string `json:"ranges,omitempty"`
	KnownExploited bool     `json:"known_exploited,omitempty"`
	PublicExploit  bool     `json:"public_exploit,omitempty"`
}

type parsedVulnxScanItem struct {
	Input          string                   `json:"input,omitempty"`
	Package        string                   `json:"package,omitempty"`
	Version        string                   `json:"version,omitempty"`
	Status         string                   `json:"status,omitempty"`
	Seen           string                   `json:"seen,omitempty"`
	WorstSeverity  string                   `json:"worst_severity,omitempty"`
	Advisories     int                      `json:"advisories,omitempty"`
	FixedVersion   string                   `json:"fixed_version,omitempty"`
	KnownExploited []string                 `json:"known_exploited,omitempty"`
	AdvisoryRows   []parsedVulnxAdvisoryRow `json:"advisory_rows,omitempty"`
}

type parsedVulnxScanSummary struct {
	Packages       int            `json:"packages"`
	Affected       int            `json:"affected"`
	Clean          int            `json:"clean"`
	Undetermined   int            `json:"undetermined"`
	Unseen         int            `json:"unseen"`
	KnownExploited int            `json:"known_exploited"`
	PublicExploit  int            `json:"public_exploit"`
	Malicious      int            `json:"malicious"`
	BySeverity     map[string]int `json:"by_severity,omitempty"`
}

type parsedVulnxScan struct {
	Summary parsedVulnxScanSummary `json:"summary"`
	Items   []parsedVulnxScanItem  `json:"items"`
}

type parsedVulnxOutput struct {
	Parser    string           `json:"parser"`
	Kind      string           `json:"kind"`
	Total     int              `json:"total"`
	CVEs      []parsedVulnxCVE `json:"cves,omitempty"`
	Scan      *parsedVulnxScan `json:"scan,omitempty"`
	Truncated bool             `json:"truncated"`
}

type vulnxSearchItem struct {
	CVEID          string   `json:"cve_id"`
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Description    string   `json:"description"`
	Severity       string   `json:"severity"`
	CVSSScore      float64  `json:"cvss_score"`
	EPSSScore      float64  `json:"epss_score"`
	EPSSPercentile float64  `json:"epss_percentile"`
	IsKEV          bool     `json:"is_kev"`
	IsPOC          bool     `json:"is_poc"`
	IsRemote       bool     `json:"is_remote"`
	IsAuth         bool     `json:"is_auth"`
	IsTemplate     bool     `json:"is_template"`
	VulnStatus     string   `json:"vuln_status"`
	CVECreatedAt   string   `json:"cve_created_at"`
	CVEUpdatedAt   string   `json:"cve_updated_at"`
	Vendor         string   `json:"vendor"`
	Product        string   `json:"product"`
	CWE            []string `json:"cwe"`
	POCCount       int      `json:"poc_count"`
	POCs           []struct {
		URL string `json:"url"`
	} `json:"pocs"`
	Citations []struct {
		URL string `json:"url"`
	} `json:"citations"`
}

func normalizeVulnxCVE(raw vulnxSearchItem) parsedVulnxCVE {
	cveID := cleanParsedText(raw.CVEID, 64)
	if cveID == "" {
		cveID = cleanParsedText(raw.ID, 64)
	}
	id := cleanParsedText(raw.ID, 64)
	var pocURLs, citationURLs []string
	for _, p := range raw.POCs {
		pocURLs = append(pocURLs, p.URL)
	}
	for _, c := range raw.Citations {
		citationURLs = append(citationURLs, c.URL)
	}
	return parsedVulnxCVE{
		CVEID:          cveID,
		ID:             id,
		Name:           cleanParsedText(raw.Name, 500),
		Description:    cleanParsedText(raw.Description, 1000),
		Severity:       cleanParsedText(raw.Severity, 32),
		CVSSScore:      raw.CVSSScore,
		EPSSScore:      raw.EPSSScore,
		EPSSPercentile: raw.EPSSPercentile,
		IsKEV:          raw.IsKEV,
		IsPOC:          raw.IsPOC,
		IsRemote:       raw.IsRemote,
		IsAuth:         raw.IsAuth,
		IsTemplate:     raw.IsTemplate,
		VulnStatus:     cleanParsedText(raw.VulnStatus, 64),
		Published:      cleanParsedText(raw.CVECreatedAt, 64),
		Updated:        cleanParsedText(raw.CVEUpdatedAt, 64),
		Vendor:         cleanParsedText(raw.Vendor, 256),
		Product:        cleanParsedText(raw.Product, 256),
		CWE:            cleanStringList(raw.CWE, maxParsedURLs, 64),
		POCCount:       raw.POCCount,
		POCURLs:        cleanStringList(pocURLs, maxParsedPOCURLs, 512),
		CitationURLs:   cleanStringList(citationURLs, maxParsedURLs, 512),
	}
}

func parseVulnxOutput(raw []byte) (parsedVulnxOutput, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return parsedVulnxOutput{}, err
	}
	if resultsRaw, ok := top["results"]; ok {
		if trimmed := bytes.TrimSpace(resultsRaw); len(trimmed) == 0 || trimmed[0] != '[' {
			return parsedVulnxOutput{}, fmt.Errorf("results must be an array")
		}
		var env struct {
			Count   int               `json:"count"`
			Total   int               `json:"total"`
			Results []json.RawMessage `json:"results"`
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			return parsedVulnxOutput{}, err
		}
		if len(env.Results) == 0 && string(bytes.TrimSpace(resultsRaw)) != "[]" {
			return parsedVulnxOutput{}, fmt.Errorf("invalid results array")
		}
		total := env.Total
		if total == 0 {
			total = env.Count
		}
		out := parsedVulnxOutput{
			Parser: "vulnx-json",
			Kind:   "search",
			Total:  total,
			CVEs:   []parsedVulnxCVE{},
		}
		for _, itemRaw := range env.Results {
			if len(out.CVEs) >= maxParsedVulnxCVEs {
				out.Truncated = true
				break
			}
			var item vulnxSearchItem
			if err := json.Unmarshal(itemRaw, &item); err != nil {
				return parsedVulnxOutput{}, err
			}
			out.CVEs = append(out.CVEs, normalizeVulnxCVE(item))
		}
		if out.Total == 0 {
			out.Total = len(out.CVEs)
		}
		return out, nil
	}
	if itemsRaw, ok := top["items"]; ok {
		if trimmed := bytes.TrimSpace(itemsRaw); len(trimmed) == 0 || trimmed[0] != '[' {
			return parsedVulnxOutput{}, fmt.Errorf("items must be an array")
		}
		var in struct {
			Total   int `json:"total"`
			Summary struct {
				Packages       int            `json:"packages"`
				Affected       int            `json:"affected"`
				Clean          int            `json:"clean"`
				Undetermined   int            `json:"undetermined"`
				Unseen         int            `json:"unseen"`
				KnownExploited int            `json:"known_exploited"`
				PublicExploit  int            `json:"public_exploit"`
				Malicious      int            `json:"malicious"`
				BySeverity     map[string]int `json:"by_severity"`
			} `json:"summary"`
			Items []struct {
				Input          string            `json:"input"`
				Package        string            `json:"package"`
				Version        string            `json:"version"`
				Status         string            `json:"status"`
				Seen           string            `json:"seen"`
				WorstSeverity  string            `json:"worst_severity"`
				Advisories     int               `json:"advisories"`
				FixedVersion   string            `json:"fixed_version"`
				KnownExploited []json.RawMessage `json:"known_exploited"`
				AdvisoryRows   []struct {
					AdvisoryID   string   `json:"advisory_id"`
					CVE          string   `json:"cve"`
					Name         string   `json:"name"`
					Severity     string   `json:"severity"`
					CVSSScore    float64  `json:"cvss_score"`
					Ranges       []string `json:"ranges"`
					FixedIn      []string `json:"fixed_in"`
					Exploitation *struct {
						KnownExploited bool `json:"known_exploited"`
						PublicExploit  bool `json:"public_exploit"`
					} `json:"exploitation"`
				} `json:"advisory_rows"`
			} `json:"items"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return parsedVulnxOutput{}, err
		}
		_ = itemsRaw
		out := parsedVulnxOutput{
			Parser: "vulnx-json",
			Kind:   "scan",
			Total:  in.Total,
			Scan: &parsedVulnxScan{
				Summary: parsedVulnxScanSummary{
					Packages:       in.Summary.Packages,
					Affected:       in.Summary.Affected,
					Clean:          in.Summary.Clean,
					Undetermined:   in.Summary.Undetermined,
					Unseen:         in.Summary.Unseen,
					KnownExploited: in.Summary.KnownExploited,
					PublicExploit:  in.Summary.PublicExploit,
					Malicious:      in.Summary.Malicious,
					BySeverity:     in.Summary.BySeverity,
				},
				Items: []parsedVulnxScanItem{},
			},
		}
		for _, item := range in.Items {
			if len(out.Scan.Items) >= maxParsedVulnxItems {
				out.Truncated = true
				break
			}
			pi := parsedVulnxScanItem{
				Input:         cleanParsedText(item.Input, 512),
				Package:       cleanParsedText(item.Package, 256),
				Version:       cleanParsedText(item.Version, 128),
				Status:        cleanParsedText(item.Status, 64),
				Seen:          cleanParsedText(item.Seen, 64),
				WorstSeverity: cleanParsedText(item.WorstSeverity, 32),
				Advisories:    item.Advisories,
				FixedVersion:  cleanParsedText(item.FixedVersion, 128),
			}
			for _, ke := range item.KnownExploited {
				var s string
				if json.Unmarshal(ke, &s) == nil {
					pi.KnownExploited = append(pi.KnownExploited, cleanParsedText(s, 128))
				}
			}
			pi.KnownExploited = cleanStringList(pi.KnownExploited, maxParsedURLs, 128)
			for _, row := range item.AdvisoryRows {
				if len(pi.AdvisoryRows) >= maxParsedAdvisoryRows {
					out.Truncated = true
					break
				}
				pr := parsedVulnxAdvisoryRow{
					AdvisoryID: cleanParsedText(row.AdvisoryID, 128),
					CVE:        cleanParsedText(row.CVE, 64),
					Name:       cleanParsedText(row.Name, 500),
					Severity:   cleanParsedText(row.Severity, 32),
					CVSSScore:  row.CVSSScore,
					FixedIn:    cleanStringList(row.FixedIn, maxParsedURLs, 128),
					Ranges:     cleanStringList(row.Ranges, maxParsedURLs, 256),
				}
				if row.Exploitation != nil {
					pr.KnownExploited = row.Exploitation.KnownExploited
					pr.PublicExploit = row.Exploitation.PublicExploit
				}
				pi.AdvisoryRows = append(pi.AdvisoryRows, pr)
			}
			out.Scan.Items = append(out.Scan.Items, pi)
		}
		if out.Total == 0 {
			out.Total = len(out.Scan.Items)
		}
		return out, nil
	}
	if _, ok := top["cve_id"]; ok {
		var item vulnxSearchItem
		if err := json.Unmarshal(raw, &item); err != nil {
			return parsedVulnxOutput{}, err
		}
		out := parsedVulnxOutput{
			Parser: "vulnx-json",
			Kind:   "cve",
			Total:  1,
			CVEs:   []parsedVulnxCVE{normalizeVulnxCVE(item)},
		}
		return out, nil
	}
	return parsedVulnxOutput{}, fmt.Errorf("unrecognized vulnx output")
}
