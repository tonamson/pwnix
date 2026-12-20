package cveauto

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/ratelimit"
)

const (
	licenseCVEOrg = "CVE List V5 records are provided by the CVE Program/MITRE; see cve.org terms"
	licenseNVD    = "NVD CVE data is public domain (NIST NVD); attribution recommended"
	licenseGHSA   = "GitHub Advisory Database is licensed CC BY 4.0"
	licenseKEV    = "CISA Known Exploited Vulnerabilities catalog is U.S. government public domain"
	licenseEPSS   = "FIRST EPSS API data is publicly available with attribution to FIRST"
)

type structuredRender struct {
	sourceKey   string
	canonical   []byte
	rawSHA      string
	title       string
	url         string
	urlHash     string
	mediaType   string
	license     string
	references  []string
	exploitRefs map[string]bool
	recordCount int
}

func structuredMeta(sourceKey, cveID string) (title, rawURL, mediaType, license string) {
	switch sourceKey {
	case SourceCVEOrg:
		return "CVE List V5 record " + cveID,
			"https://cveawg.mitre.org/api/cve/" + cveID,
			"application/json", licenseCVEOrg
	case SourceNVD:
		return "NVD record " + cveID,
			"https://nvd.nist.gov/vuln/detail/" + cveID,
			"application/json", licenseNVD
	case SourceGHSA:
		return "GitHub Advisory Database records " + cveID,
			"https://github.com/advisories?query=" + cveID,
			"application/json", licenseGHSA
	case SourceKEV:
		return "CISA KEV catalog entry " + cveID,
			"https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
			"application/json", licenseKEV
	case SourceEPSS:
		return "FIRST EPSS score " + cveID,
			"https://api.first.org/data/v1/epss?cve=" + cveID,
			"application/json", licenseEPSS
	}
	return sourceKey, "", "application/json", ""
}

func newStructuredRender(sourceKey, cveID string, canonical []byte, refs []string, exploitSet map[string]bool, license string, count int) structuredRender {
	title, rawURL, media, defLicense := structuredMeta(sourceKey, cveID)
	if strings.TrimSpace(license) == "" {
		license = defLicense
	}
	norm, err := normalizeFetchURL(rawURL, false)
	if err != nil {
		// All built-in source metadata URLs are static valid HTTPS URLs.
		norm = normalizedFetch{displayURL: rawURL, urlHash: sha256HexBytes([]byte(rawURL)), host: ""}
	}
	return structuredRender{
		sourceKey:   sourceKey,
		canonical:   canonical,
		rawSHA:      sha256HexBytes(canonical),
		title:       title,
		url:         norm.displayURL,
		urlHash:     norm.urlHash,
		mediaType:   media,
		license:     license,
		references:  append([]string(nil), refs...),
		exploitRefs: exploitSet,
		recordCount: count,
	}
}

func (f *Fetcher) fetchCVEOrg(ctx context.Context, cveID string) ([]intel.CVERecord, bool, error) {
	return f.Intel.FetchCVEs(ctx, []string{cveID})
}

func (f *Fetcher) fetchNVD(ctx context.Context, cveID string) (intel.NVDWindowResult, error) {
	return f.Intel.NVDWindow(ctx, intel.NVDQuery{CVEID: cveID})
}

func (f *Fetcher) fetchGHSA(ctx context.Context, cveID string) ([]intel.CVERecord, bool, error) {
	return f.Intel.GHSAAdvisories(ctx, intel.GHSAQuery{CVEID: cveID, PerPage: 100})
}

func (f *Fetcher) fetchKEV(ctx context.Context) ([]intel.KEVEntry, bool, error) {
	return f.Intel.KEVCatalog(ctx)
}

func (f *Fetcher) fetchEPSS(ctx context.Context, ids []string) ([]intel.EPSSEntry, bool, error) {
	return f.Intel.EPSSBatch(ctx, ids)
}

func renderCVEOrg(cveID string, records []intel.CVERecord, stale bool) (structuredRender, []domain.AutoWarning) {
	filtered := filterCVERecords(cveID, records)
	if len(filtered) == 0 {
		return structuredRender{sourceKey: SourceCVEOrg, mediaType: "application/json"}, nil
	}
	canon, refs, exploits, license := canonicalizeCVERecords(filtered)
	r := newStructuredRender(SourceCVEOrg, cveID, canon, refs, exploits, license, len(filtered))
	return r, structuredStaleWarnings(SourceCVEOrg, stale)
}

func renderNVD(cveID string, res intel.NVDWindowResult, f *Fetcher) (structuredRender, []domain.AutoWarning) {
	filtered := filterCVERecords(cveID, res.Records)
	warnings := structuredStaleWarnings(SourceNVD, res.Stale)
	if res.Truncated || len(res.Warnings) > 0 {
		warnings = append(warnings, newWarning(f, domain.AutoWarningPaginationTruncated, SourceNVD, "nvd pagination truncated"))
	}
	if len(filtered) == 0 {
		return structuredRender{sourceKey: SourceNVD, mediaType: "application/json"}, warnings
	}
	canon, refs, exploits, license := canonicalizeCVERecords(filtered)
	r := newStructuredRender(SourceNVD, cveID, canon, refs, exploits, license, len(filtered))
	return r, warnings
}

func renderGHSA(cveID string, records []intel.CVERecord, stale bool, f *Fetcher) (structuredRender, []domain.AutoWarning) {
	filtered := filterCVERecords(cveID, records)
	warnings := structuredStaleWarnings(SourceGHSA, stale)
	if len(records) >= 100 {
		warnings = append(warnings, newWarning(f, domain.AutoWarningPaginationTruncated, SourceGHSA, "github advisory single page limit reached"))
	}
	if len(filtered) == 0 {
		return structuredRender{sourceKey: SourceGHSA, mediaType: "application/json"}, warnings
	}
	canon, refs, exploits, license := canonicalizeCVERecords(filtered)
	r := newStructuredRender(SourceGHSA, cveID, canon, refs, exploits, license, len(filtered))
	return r, warnings
}

func renderKEV(cveID string, entries []intel.KEVEntry, stale bool) (structuredRender, []domain.AutoWarning) {
	filtered := make([]intel.KEVEntry, 0, 1)
	for _, e := range entries {
		if strings.EqualFold(strings.TrimSpace(e.CVEID), cveID) {
			filtered = append(filtered, e)
		}
	}
	warnings := structuredStaleWarnings(SourceKEV, stale)
	if len(filtered) == 0 {
		return structuredRender{sourceKey: SourceKEV, mediaType: "application/json"}, warnings
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		if filtered[i].CVEID != filtered[j].CVEID {
			return filtered[i].CVEID < filtered[j].CVEID
		}
		return filtered[i].DateAdded < filtered[j].DateAdded
	})
	raw, err := json.Marshal(filtered)
	if err != nil {
		return structuredRender{sourceKey: SourceKEV, mediaType: "application/json"}, warnings
	}
	r := newStructuredRender(SourceKEV, cveID, raw, nil, nil, licenseKEV, len(filtered))
	r.rawSHA = sha256HexBytes(raw)
	return r, warnings
}

func renderEPSS(cveID string, entries []intel.EPSSEntry, stale bool) (structuredRender, []domain.AutoWarning) {
	filtered := make([]intel.EPSSEntry, 0, 1)
	for _, e := range entries {
		if strings.EqualFold(strings.TrimSpace(e.CVEID), cveID) {
			filtered = append(filtered, e)
		}
	}
	warnings := structuredStaleWarnings(SourceEPSS, stale)
	if len(filtered) == 0 {
		return structuredRender{sourceKey: SourceEPSS, mediaType: "application/json"}, warnings
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		return filtered[i].CVEID < filtered[j].CVEID
	})
	raw, err := json.Marshal(filtered)
	if err != nil {
		return structuredRender{sourceKey: SourceEPSS, mediaType: "application/json"}, warnings
	}
	r := newStructuredRender(SourceEPSS, cveID, raw, nil, nil, licenseEPSS, len(filtered))
	r.rawSHA = sha256HexBytes(raw)
	return r, warnings
}

func structuredStaleWarnings(sourceKey string, stale bool) []domain.AutoWarning {
	if !stale {
		return nil
	}
	return []domain.AutoWarning{{
		Code:      domain.AutoWarningStaleCacheFallback,
		SourceKey: sourceKey,
		Detail:    "upstream intel cache returned stale record",
	}}
}

func filterCVERecords(cveID string, records []intel.CVERecord) []intel.CVERecord {
	target := strings.ToUpper(strings.TrimSpace(cveID))
	out := make([]intel.CVERecord, 0, len(records))
	for _, r := range records {
		if strings.EqualFold(strings.TrimSpace(r.CVEID), target) || strings.EqualFold(strings.TrimSpace(r.ID), target) {
			out = append(out, r)
			continue
		}
		for _, alias := range r.Aliases {
			if strings.EqualFold(strings.TrimSpace(alias), target) {
				out = append(out, r)
				break
			}
		}
	}
	return out
}

func canonicalizeCVERecords(records []intel.CVERecord) (canonical []byte, references []string, exploitSet map[string]bool, license string) {
	exploitSet = map[string]bool{}
	refSeen := map[string]bool{}
	jsonRecords := make([]string, 0, len(records))
	for _, orig := range records {
		r := orig
		if license == "" && strings.TrimSpace(r.LicenseNote) != "" {
			license = strings.TrimSpace(r.LicenseNote)
		}
		r.CPEs = sortedUnique(r.CPEs)
		r.References = sortedUnique(r.References)
		r.ExploitRefs = sortedUnique(r.ExploitRefs)
		r.Aliases = sortedUnique(r.Aliases)
		if !r.Published.IsZero() {
			r.Published = r.Published.UTC()
		}
		if !r.Updated.IsZero() {
			r.Updated = r.Updated.UTC()
		}
		if len(r.AffectedProducts) > 0 {
			products := make([]intel.AffectedProduct, len(r.AffectedProducts))
			for i, p := range r.AffectedProducts {
				p.Versions = sortedUnique(p.Versions)
				p.CPEs = sortedUnique(p.CPEs)
				products[i] = p
			}
			sort.SliceStable(products, func(i, j int) bool {
				return affectedProductKey(products[i]) < affectedProductKey(products[j])
			})
			r.AffectedProducts = products
		}
		for _, ref := range orig.References {
			ref = strings.TrimSpace(ref)
			if ref != "" && !refSeen[ref] {
				refSeen[ref] = true
				references = append(references, ref)
			}
		}
		for _, ref := range orig.ExploitRefs {
			ref = strings.TrimSpace(ref)
			if ref == "" {
				continue
			}
			exploitSet[ref] = true
			if !refSeen[ref] {
				refSeen[ref] = true
				references = append(references, ref)
			}
		}
		encoded, err := json.Marshal(r)
		if err != nil {
			continue
		}
		jsonRecords = append(jsonRecords, string(encoded))
	}
	sort.Strings(jsonRecords)
	sort.Strings(references)
	canonical = []byte("[" + strings.Join(jsonRecords, ",") + "]")
	return canonical, references, exploitSet, license
}

func affectedProductKey(p intel.AffectedProduct) string {
	encoded, _ := json.Marshal(p)
	return string(encoded)
}

func sortedUnique(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func sha256HexBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func truncateUTF8Bytes(s string, max int) (string, bool) {
	if max <= 0 || len(s) <= max {
		return s, false
	}
	b := []byte(s)[:max]
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return string(b), true
}

func cleanEvidenceControls(s string) string {
	if s == "" {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			continue
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func newWarning(f *Fetcher, code domain.AutoWarningCode, sourceKey, detail string) domain.AutoWarning {
	w := domain.AutoWarning{Code: code, SourceKey: sourceKey}
	if detail != "" {
		if f != nil && f.Redactor != nil {
			detail = f.Redactor.RedactString(detail)
		} else {
			detail = ""
		}
		detail = cleanEvidenceControls(strings.ReplaceAll(detail, "\n", " "))
		detail = strings.Join(strings.Fields(detail), " ")
		detail, _ = truncateUTF8Bytes(detail, 512)
		w.Detail = detail
	}
	return w
}

func (f *Fetcher) classifyError(sourceKey string, err error) domain.AutoWarning {
	if err == nil {
		return newWarning(f, domain.AutoWarningSourceUnavailable, sourceKey, "")
	}
	var limitErr *ratelimit.LimitError
	if errors.As(err, &limitErr) {
		return newWarning(f, domain.AutoWarningRateLimited, sourceKey, limitErr.Error())
	}
	var quotaErr *intel.QuotaError
	if errors.As(err, &quotaErr) {
		return newWarning(f, domain.AutoWarningRateLimited, sourceKey, "source quota exceeded")
	}
	if errors.Is(err, intel.ErrSourceDisabled) {
		return newWarning(f, domain.AutoWarningSourceDisabled, sourceKey, "source disabled")
	}
	var httpErr *intel.HTTPError
	if errors.As(err, &httpErr) {
		if httpErr.StatusCode == http.StatusTooManyRequests {
			return newWarning(f, domain.AutoWarningRateLimited, sourceKey, fmt.Sprintf("http %d", httpErr.StatusCode))
		}
		return newWarning(f, domain.AutoWarningHTTPStatus, sourceKey, fmt.Sprintf("http %d", httpErr.StatusCode))
	}
	switch {
	case errors.Is(err, intel.ErrBlocked):
		return newWarning(f, domain.AutoWarningBlocked, sourceKey, err.Error())
	case errors.Is(err, intel.ErrBodyTooLarge):
		return newWarning(f, domain.AutoWarningTooLarge, sourceKey, "response body too large")
	case errors.Is(err, intel.ErrTooManyRedirects):
		return newWarning(f, domain.AutoWarningTooManyRedirects, sourceKey, "too many redirects")
	case errors.Is(err, context.DeadlineExceeded) || isTimeoutError(err):
		return newWarning(f, domain.AutoWarningTimeout, sourceKey, "request timeout")
	case errors.Is(err, context.Canceled):
		return newWarning(f, domain.AutoWarningSourceUnavailable, sourceKey, "request canceled")
	default:
		return newWarning(f, domain.AutoWarningSourceUnavailable, sourceKey, err.Error())
	}
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "timeout") || strings.Contains(low, "deadline exceeded")
}

func looksLikeExploitRef(raw string) bool {
	l := strings.ToLower(strings.TrimSpace(raw))
	if l == "" {
		return false
	}
	for _, needle := range []string{
		"exploit-db.com", "packetstormsecurity", "metasploit", "proof-of-concept",
		"/poc", "/pocs/", "poc-", "-poc", "/exploit", "exploit/",
	} {
		if strings.Contains(l, needle) {
			return true
		}
	}
	if u, err := url.Parse(raw); err == nil {
		h := strings.ToLower(u.Hostname())
		if h == "raw.githubusercontent.com" || h == "gist.github.com" {
			return true
		}
		p := strings.ToLower(u.Path)
		if strings.Contains(p, "/releases/download/") || strings.Contains(p, "/raw/") {
			return true
		}
	}
	return false
}

var archiveBinaryExtensions = map[string]bool{
	".zip": true, ".tar": true, ".gz": true, ".tgz": true, ".bz2": true,
	".xz": true, ".7z": true, ".rar": true, ".zst": true, ".pdf": true,
	".exe": true, ".dll": true, ".so": true, ".dylib": true, ".bin": true,
	".iso": true, ".img": true, ".deb": true, ".rpm": true, ".apk": true,
	".jar": true, ".war": true, ".class": true, ".msi": true, ".dmg": true,
	".doc": true, ".docx": true, ".xls": true, ".xlsx": true, ".ppt": true,
	".pptx": true, ".rtf": true, ".wasm": true, ".o": true, ".a": true,
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true,
}

func hasArchiveOrBinaryExtension(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	p := strings.ToLower(u.Path)
	dot := strings.LastIndex(p, ".")
	if dot < 0 {
		return false
	}
	return archiveBinaryExtensions[p[dot:]]
}

func hasUnsupportedMagic(raw []byte) bool {
	if len(raw) == 0 {
		return true
	}
	prefixes := [][]byte{
		{'P', 'K', 0x03, 0x04}, {'P', 'K', 0x05, 0x06}, {'P', 'K', 0x07, 0x08},
		{0x1f, 0x8b}, {'B', 'Z', 'h'}, {0xfd, '7', 'z', 'X', 'Z', 0x00},
		{0x28, 0xb5, 0x2f, 0xfd}, {'7', 'z', 0xbc, 0xaf, 0x27, 0x1c},
		{'R', 'a', 'r', '!'}, {'%', 'P', 'D', 'F', '-'},
		{0x7f, 'E', 'L', 'F'}, {0xfe, 0xed, 0xfa, 0xce}, {0xfe, 0xed, 0xfa, 0xcf},
		{0xce, 0xfa, 0xed, 0xfe}, {0xcf, 0xfa, 0xed, 0xfe}, {0xca, 0xfe, 0xba, 0xbe},
		{0x00, 'a', 's', 'm'}, {'S', 'Q', 'L', 'i', 't', 'e', ' '},
		{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'},
		{0xff, 0xd8, 0xff}, {'G', 'I', 'F', '8'}, {'B', 'M'},
		{0x00, 0x00, 0x01, 0x00}, {'I', 'I', '*', 0x00}, {'M', 'M', 0x00, '*'}, {'M', 'Z'},
	}
	for _, p := range prefixes {
		if bytes.HasPrefix(raw, p) {
			// "MZ" can start ordinary text; require a NUL/binary signal too.
			if len(p) == 2 && p[0] == 'M' && p[1] == 'Z' {
				if !bytes.Contains(raw[:minInt(len(raw), 256)], []byte{0}) {
					continue
				}
			}
			return true
		}
	}
	check := raw
	if len(check) > 1024 {
		check = check[:1024]
	}
	if bytes.IndexByte(check, 0) >= 0 {
		return true
	}
	return false
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func allowedVendorMediaType(media string) bool {
	base := strings.ToLower(strings.TrimSpace(media))
	if i := strings.Index(base, ";"); i >= 0 {
		base = strings.TrimSpace(base[:i])
	}
	if base == "" {
		return false
	}
	if strings.HasPrefix(base, "text/") {
		return true
	}
	for _, allowed := range vendorTextMediaTypes {
		if base == allowed {
			return true
		}
	}
	return false
}

var htmlHintRe = regexp.MustCompile(`(?i)<(?:!doctype|html|head|body|title|script|style|noscript|div|p|span|article|main|br|h[1-6]|ul|ol|li|a|meta|link)\b`)

func detectVendorMediaType(raw []byte) (string, bool) {
	if len(raw) == 0 {
		return "", false
	}
	if hasUnsupportedMagic(raw) {
		return "", false
	}
	if !utf8.Valid(raw) {
		return "", false
	}
	ct := http.DetectContentType(raw)
	base := strings.ToLower(strings.TrimSpace(strings.SplitN(ct, ";", 2)[0]))
	if base == "application/octet-stream" || base == "application/pdf" || base == "application/zip" ||
		base == "application/x-gzip" || strings.HasPrefix(base, "image/") || strings.HasPrefix(base, "audio/") ||
		strings.HasPrefix(base, "video/") {
		return "", false
	}
	if htmlHintRe.Match(raw) && (base == "text/plain" || base == "text/html") {
		return "text/html; charset=utf-8", true
	}
	if strings.HasPrefix(base, "text/") {
		return base + "; charset=utf-8", true
	}
	if allowedVendorMediaType(base) {
		return base, true
	}
	return "", false
}

func analyzeVendorResponse(raw []byte) (mediaType, title, text string, ok bool) {
	media, ok := detectVendorMediaType(raw)
	if !ok {
		return "", "", "", false
	}
	title, text = intel.ExtractReadableText(raw)
	return media, title, text, true
}

var hostLimiterInitMu sync.Mutex

func (f *Fetcher) hostLimiters() *HostLimiterRegistry {
	hostLimiterInitMu.Lock()
	defer hostLimiterInitMu.Unlock()
	if f.HostLimiters == nil {
		f.HostLimiters = NewHostLimiterRegistry(f.Now)
	}
	return f.HostLimiters
}

// vendorClient returns a shallow client copy with the vendor fetch guard
// settings applied. Production fetches always enforce effective port 443 on
// every hop via AllowedPorts; only the explicit loopback test hatch clears it.
func (f *Fetcher) vendorClient(n normalizedFetch) *intel.Client {
	if f == nil || f.Client == nil {
		return nil
	}
	vc := *f.Client
	if n.loopbackHatch {
		vc.AllowedPorts = nil
	} else {
		vc.AllowedPorts = []int{443}
	}
	vc.MaxBytes = f.maxRawBytes()
	vc.MaxRedirects = 3
	if vc.HTTP != nil {
		hc := *vc.HTTP
		if hc.Timeout <= 0 || hc.Timeout > 20*time.Second {
			hc.Timeout = 20 * time.Second
		}
		vc.HTTP = &hc
	}
	return &vc
}

func (f *Fetcher) fetchVendorRaw(ctx context.Context, cveID string, n normalizedFetch, allowlist []string) ([]byte, error) {
	vc := f.vendorClient(n)
	if vc == nil {
		return nil, errors.New("cveauto: vendor http client not configured")
	}
	reg := f.hostLimiters()
	release, err := reg.Acquire(ctx, cveID, n.host)
	if err != nil {
		return nil, err
	}
	defer release()
	raw, err := vc.DoRaw(ctx, http.MethodGet, n.fetchURL, allowlist, nil, intel.RequestOptions{
		Headers: map[string]string{
			"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,text/plain;q=0.8,*/*;q=0.1",
		},
	})
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > f.maxRawBytes() {
		return nil, fmt.Errorf("%w: response exceeds raw cap", intel.ErrBodyTooLarge)
	}
	return raw, nil
}
