package intel

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Match confidence levels. A MatchTech result is always a candidate, never an
// auto-verified finding; callers must confirm version evidence separately.
const (
	ConfidenceHigh   = "high"
	ConfidenceMedium = "medium"
	ConfidenceLow    = "low"
	CandidateStatus  = "candidate"
)

// TechSpec describes an observed technology (from recon output or a watch
// target).
type TechSpec struct {
	Name    string `json:"name"`
	Vendor  string `json:"vendor,omitempty"`
	Version string `json:"version,omitempty"`
}

// parsedVersion is a comparable numeric version with an optional pre-release
// suffix.
type parsedVersion struct {
	nums []int
	pre  string
	raw  string
}

var (
	leadingVersionPrefix = regexp.MustCompile(`(?i)^(?:version\s+)`)
	numSegmentsRe        = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)*$`)
	hyphenRangeRe        = regexp.MustCompile(`^[vV]?([0-9]+(?:\.[0-9]+)*)\s*-\s*[vV]?([0-9]+(?:\.[0-9]+)*)$`)
	wildcardConstraintRe = regexp.MustCompile(`(?i)^[vV]?([0-9]+(?:\.[0-9]+)*)\.(\*|x)$`)
	comparatorRe         = regexp.MustCompile(`(>=|<=|==|=|>|<)\s*([vV]?[0-9][0-9A-Za-z._+-]*)`)
)

// parseVersion parses a semver-ish version string: "1.2.3", "v1.2", "1.2.3-beta1".
// Numeric segments are compared numerically (1.10 > 1.9), missing trailing
// segments compare as zero, and a pre-release sorts before its release.
func parseVersion(raw string) (parsedVersion, error) {
	orig := strings.TrimSpace(raw)
	s := strings.ToLower(orig)
	s = strings.TrimSpace(leadingVersionPrefix.ReplaceAllString(s, ""))
	if strings.HasPrefix(s, "v") && len(s) > 1 && s[1] >= '0' && s[1] <= '9' {
		s = s[1:]
	}
	if s == "" {
		return parsedVersion{}, fmt.Errorf("empty version")
	}
	// Drop build metadata.
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	pre := ""
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pre = strings.TrimSpace(s[idx+1:])
		s = s[:idx]
	}
	if s == "" || !numSegmentsRe.MatchString(s) {
		return parsedVersion{}, fmt.Errorf("invalid version %q", orig)
	}
	parts := strings.Split(s, ".")
	nums := make([]int, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return parsedVersion{}, fmt.Errorf("invalid version %q", orig)
		}
		nums = append(nums, n)
	}
	return parsedVersion{nums: nums, pre: pre, raw: orig}, nil
}

func compareParsedVersions(a, b parsedVersion) int {
	n := len(a.nums)
	if len(b.nums) > n {
		n = len(b.nums)
	}
	for i := 0; i < n; i++ {
		av, bv := 0, 0
		if i < len(a.nums) {
			av = a.nums[i]
		}
		if i < len(b.nums) {
			bv = b.nums[i]
		}
		if av < bv {
			return -1
		}
		if av > bv {
			return 1
		}
	}
	switch {
	case a.pre == "" && b.pre == "":
		return 0
	case a.pre == "":
		return 1
	case b.pre == "":
		return -1
	}
	return comparePrerelease(a.pre, b.pre)
}

func splitPrereleaseTokens(s string) []string {
	var tokens []string
	var cur strings.Builder
	curDigit := false
	hasCur := false
	flush := func() {
		if cur.Len() > 0 {
			tokens = append(tokens, cur.String())
			cur.Reset()
		}
		hasCur = false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') {
			digit := ch >= '0' && ch <= '9'
			if hasCur && digit != curDigit {
				flush()
			}
			if !hasCur {
				curDigit = digit
				hasCur = true
			}
			cur.WriteByte(ch)
			continue
		}
		flush()
	}
	flush()
	return tokens
}

func compareDigitStrings(a, b string) int {
	trim := func(s string) string {
		s = strings.TrimLeft(s, "0")
		if s == "" {
			return "0"
		}
		return s
	}
	a, b = trim(a), trim(b)
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

// comparePrerelease compares pre-release identifiers semver-style: numeric
// runs compare numerically (beta2 < beta10) and numeric identifiers sort
// before alphanumeric ones.
func comparePrerelease(a, b string) int {
	if a == b {
		return 0
	}
	ta, tb := splitPrereleaseTokens(a), splitPrereleaseTokens(b)
	for i := 0; i < len(ta) && i < len(tb); i++ {
		ad := ta[i][0] >= '0' && ta[i][0] <= '9'
		bd := tb[i][0] >= '0' && tb[i][0] <= '9'
		switch {
		case ad && bd:
			if c := compareDigitStrings(ta[i], tb[i]); c != 0 {
				return c
			}
		case ad && !bd:
			return -1
		case !ad && bd:
			return 1
		default:
			if ta[i] < tb[i] {
				return -1
			}
			if ta[i] > tb[i] {
				return 1
			}
		}
	}
	if len(ta) < len(tb) {
		return -1
	}
	if len(ta) > len(tb) {
		return 1
	}
	return 0
}

func versionHasPrefix(v parsedVersion, prefix parsedVersion) bool {
	for i := range prefix.nums {
		got := 0
		if i < len(v.nums) {
			got = v.nums[i]
		}
		if got != prefix.nums[i] {
			return false
		}
	}
	return true
}

// versionComparator is one operator+version bound.
type versionComparator struct {
	op string
	v  parsedVersion
}

// versionConstraint is a parsed affected-version expression: a set of ANDed
// comparators, a wildcard prefix, or "any".
type versionConstraint struct {
	any      bool
	wildcard bool
	prefix   parsedVersion
	cmps     []versionComparator
	raw      string
}

func (c versionConstraint) matches(v parsedVersion) bool {
	if c.any {
		return true
	}
	if c.wildcard {
		return versionHasPrefix(v, c.prefix)
	}
	for _, cmp := range c.cmps {
		d := compareParsedVersions(v, cmp.v)
		switch cmp.op {
		case "=", "==":
			if d != 0 {
				return false
			}
		case ">":
			if d <= 0 {
				return false
			}
		case ">=":
			if d < 0 {
				return false
			}
		case "<":
			if d >= 0 {
				return false
			}
		case "<=":
			if d > 0 {
				return false
			}
		default:
			return false
		}
	}
	return len(c.cmps) > 0
}

func (c versionConstraint) String() string { return c.raw }

// parseConstraint parses affected-version expressions used by NVD, OSV and
// GHSA records: ">=1.0 <1.5", ">= 1.0, < 1.5", "1.0-1.5", "1.2.*", "*",
// or a bare exact version "2.4.49".
func parseConstraint(raw string) (versionConstraint, error) {
	orig := strings.TrimSpace(raw)
	if orig == "" {
		return versionConstraint{}, fmt.Errorf("empty version range")
	}
	low := strings.ToLower(orig)
	if low == "*" || low == "x" || low == "any" || low == "-" {
		return versionConstraint{any: true, raw: orig}, nil
	}
	if m := hyphenRangeRe.FindStringSubmatch(orig); m != nil {
		lo, err := parseVersion(m[1])
		if err != nil {
			return versionConstraint{}, err
		}
		hi, err := parseVersion(m[2])
		if err != nil {
			return versionConstraint{}, err
		}
		return versionConstraint{
			cmps: []versionComparator{{op: ">=", v: lo}, {op: "<=", v: hi}},
			raw:  orig,
		}, nil
	}
	if strings.Contains(orig, "*") || strings.HasSuffix(low, ".x") {
		m := wildcardConstraintRe.FindStringSubmatch(orig)
		if m == nil {
			return versionConstraint{}, fmt.Errorf("invalid wildcard version range %q", orig)
		}
		prefix, err := parseVersion(m[1])
		if err != nil {
			return versionConstraint{}, fmt.Errorf("invalid wildcard version range %q", orig)
		}
		return versionConstraint{wildcard: true, prefix: prefix, raw: orig}, nil
	}

	// Comparator expressions: strip whitespace/commas between operator and
	// version, then ensure every non-separator character was consumed.
	matches := comparatorRe.FindAllStringSubmatchIndex(orig, -1)
	var cmps []versionComparator
	covered := make([]bool, len(orig))
	for _, loc := range matches {
		op := orig[loc[2]:loc[3]]
		verRaw := orig[loc[4]:loc[5]]
		v, err := parseVersion(verRaw)
		if err != nil {
			return versionConstraint{}, fmt.Errorf("invalid version %q in range %q", verRaw, orig)
		}
		cmps = append(cmps, versionComparator{op: op, v: v})
		for i := loc[0]; i < loc[1]; i++ {
			covered[i] = true
		}
	}
	leftover := strings.Builder{}
	for i := 0; i < len(orig); i++ {
		if covered[i] {
			continue
		}
		ch := orig[i]
		if ch == ' ' || ch == '\t' || ch == ',' {
			continue
		}
		leftover.WriteByte(ch)
	}
	if len(cmps) > 0 {
		if leftover.Len() > 0 {
			return versionConstraint{}, fmt.Errorf("malformed version range %q", orig)
		}
		return versionConstraint{cmps: cmps, raw: orig}, nil
	}
	// Bare exact version.
	v, err := parseVersion(orig)
	if err != nil {
		return versionConstraint{}, fmt.Errorf("invalid version range %q", orig)
	}
	return versionConstraint{cmps: []versionComparator{{op: "=", v: v}}, raw: orig}, nil
}

// cpeParts is a parsed CPE 2.3 formatted string (or legacy cpe:/ URI).
type cpeParts struct {
	part    string
	vendor  string
	product string
	version string
	fields  int
}

func unescapeCPE(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			b.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}

// parseCPE23 parses "cpe:2.3:a:vendor:product:version:..." and the legacy
// "cpe:/a:vendor:product:version" form. Malformed strings return fields < 4 so
// callers treat them as non-matching rather than erroring.
// splitCPEEscaped splits on unescaped ':' characters, preserving backslash
// escapes (e.g. "1\\:2") in the component for unescapeCPE.
func splitCPEEscaped(s string) []string {
	var parts []string
	var cur strings.Builder
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			cur.WriteByte('\\')
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if ch == ':' {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	if escaped {
		cur.WriteByte('\\')
	}
	parts = append(parts, cur.String())
	return parts
}

func parseCPE23(raw string) cpeParts {
	s := strings.TrimSpace(raw)
	if s == "" {
		return cpeParts{}
	}
	var parts []string
	if strings.HasPrefix(strings.ToLower(s), "cpe:2.3:") {
		parts = splitCPEEscaped(s)
	} else if strings.HasPrefix(strings.ToLower(s), "cpe:/") {
		rest := s[len("cpe:/"):]
		parts = append([]string{"cpe", "2.2"}, splitCPEEscaped(rest)...)
	} else {
		return cpeParts{}
	}
	if len(parts) < 6 {
		return cpeParts{fields: len(parts)}
	}
	return cpeParts{
		part:    unescapeCPE(parts[2]),
		vendor:  unescapeCPE(parts[3]),
		product: unescapeCPE(parts[4]),
		version: unescapeCPE(parts[5]),
		fields:  len(parts),
	}
}

var nameAliases = map[string]string{
	"httpd":                      "apache http server",
	"apache httpd":               "apache http server",
	"apache2":                    "apache http server",
	"nodejs":                     "node js",
	"node.js":                    "node js",
	"apache software foundation": "apache",
}

var nonAlnumRe = regexp.MustCompile(`[^a-z0-9]+`)

// normalizeName lowercases and folds separators ("http_server", "HTTP-Server")
// into single spaces so product names compare consistently.
func normalizeName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = nonAlnumRe.ReplaceAllString(s, " ")
	s = strings.Join(strings.Fields(s), " ")
	if alias, ok := nameAliases[s]; ok {
		return alias
	}
	return s
}

func nameMatches(tech TechSpec, vendor, product string) bool {
	techName := normalizeName(tech.Name)
	if techName == "" {
		return false
	}
	productNorm := normalizeName(product)
	if productNorm == "" {
		return false
	}
	vendorNorm := normalizeName(vendor)
	techVendor := normalizeName(tech.Vendor)

	if techName == productNorm {
		return true
	}
	if vendorNorm != "" && techName == vendorNorm+" "+productNorm {
		return true
	}
	if techVendor != "" {
		if techName == techVendor+" "+productNorm {
			return true
		}
		// Product token without vendor prefix may be listed under the same
		// vendor, e.g. tech "http server" vendor "apache" vs CPE product.
		if techName == productNorm {
			return true
		}
	}
	// Allow an extra vendor token in the observed name (e.g. "apache http
	// server" against vendor="apache" product="http server" handled above).
	if vendorNorm == "" && strings.HasSuffix(techName, " "+productNorm) {
		prefix := strings.TrimSuffix(techName, " "+productNorm)
		// Only accept a one-token vendor prefix to avoid loose matches.
		if !strings.Contains(prefix, " ") && len(prefix) >= 2 {
			return true
		}
	}
	return false
}

func descriptionMatchesTech(tech TechSpec, description string) bool {
	name := normalizeName(tech.Name)
	if len(name) < 3 {
		return false
	}
	desc := " " + normalizeName(description) + " "
	if strings.Contains(desc, " "+name+" ") {
		return true
	}
	// Require all technology name tokens to appear for multi-word names.
	tokens := strings.Fields(name)
	if len(tokens) < 2 {
		return false
	}
	for _, tok := range tokens {
		if len(tok) < 3 || !strings.Contains(desc, " "+tok+" ") {
			return false
		}
	}
	return true
}

type versionEvaluation struct {
	matched    bool
	malformed  bool
	rawMatched string
	rawBad     string
}

func evaluateVersionStrings(techVersion parsedVersion, versions []string) versionEvaluation {
	var ev versionEvaluation
	for _, raw := range versions {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		// CVE List records may append collection metadata; skip those.
		if strings.HasPrefix(strings.ToLower(raw), "collection:") {
			continue
		}
		c, err := parseConstraint(raw)
		if err != nil {
			ev.malformed = true
			if ev.rawBad == "" {
				ev.rawBad = raw
			}
			continue
		}
		if c.matches(techVersion) {
			ev.matched = true
			if ev.rawMatched == "" {
				ev.rawMatched = raw
			}
		}
	}
	return ev
}

// MatchTech matches an observed technology against a CVE record's affected
// products, CPEs, and version ranges. The result is a candidate with an
// explicit confidence: high (product + version range match), medium (product
// match without an observed version), or low (ambiguous/malformed range,
// version data missing, or description-only name mention).
func MatchTech(tech TechSpec, cve CVERecord) (bool, string, string) {
	if strings.TrimSpace(tech.Name) == "" && strings.TrimSpace(tech.Vendor) == "" {
		return false, "", "technology name is required"
	}
	if strings.TrimSpace(tech.Name) == "" {
		// Vendor alone is not specific enough for a product match.
		return false, "", "technology name is required"
	}

	var techVersion parsedVersion
	hasTechVersion := strings.TrimSpace(tech.Version) != ""
	versionParseErr := error(nil)
	if hasTechVersion {
		var err error
		techVersion, err = parseVersion(tech.Version)
		if err != nil {
			versionParseErr = err
		}
	}

	productMatched := false
	var matchedVendor, matchedProduct string
	var versions []string
	var cpeVersions []string
	var malformedCPEs []string

	recordProduct := func(vendor, product string) bool {
		if !nameMatches(tech, vendor, product) {
			return false
		}
		if !productMatched {
			matchedVendor = vendor
			matchedProduct = product
		}
		productMatched = true
		return true
	}

	for _, ap := range cve.AffectedProducts {
		product := firstNonEmpty(ap.Product, ap.Package)
		if recordProduct(ap.Vendor, product) {
			versions = append(versions, ap.Versions...)
		}
		for _, cpe := range ap.CPEs {
			cp := parseCPE23(cpe)
			if cp.fields < 6 {
				if cp.fields > 0 {
					malformedCPEs = append(malformedCPEs, cpe)
				}
				continue
			}
			if recordProduct(cp.vendor, cp.product) {
				if cp.version != "" && cp.version != "*" && cp.version != "-" {
					cpeVersions = append(cpeVersions, cp.version)
				}
			}
		}
	}
	for _, cpe := range cve.CPEs {
		cp := parseCPE23(cpe)
		if cp.fields < 6 {
			if cp.fields > 0 {
				malformedCPEs = append(malformedCPEs, cpe)
			}
			continue
		}
		if recordProduct(cp.vendor, cp.product) {
			if cp.version != "" && cp.version != "*" && cp.version != "-" {
				cpeVersions = append(cpeVersions, cp.version)
			}
		}
	}

	if !productMatched {
		if descriptionMatchesTech(tech, cve.Description) {
			return true, ConfidenceLow, fmt.Sprintf("technology %q mentioned in description (no CPE/product match; unconfirmed)", tech.Name)
		}
		return false, "", fmt.Sprintf("no product or CPE match for %q", tech.Name)
	}

	label := matchedProduct
	if matchedVendor != "" {
		label = matchedVendor + "/" + matchedProduct
	}

	if !hasTechVersion {
		return true, ConfidenceMedium, fmt.Sprintf("product match: %s (no version provided)", label)
	}
	if versionParseErr != nil {
		return true, ConfidenceLow, fmt.Sprintf("product matches %s but observed version %q could not be parsed (ambiguous)", label, tech.Version)
	}

	ev := evaluateVersionStrings(techVersion, versions)
	if ev.matched {
		return true, ConfidenceHigh, fmt.Sprintf("version %s matches affected range %q for %s", tech.RawVersion(), ev.rawMatched, label)
	}

	// Evaluate concrete CPE versions as exact matches.
	malformed := ev.malformed
	badRaw := ev.rawBad
	for _, cv := range cpeVersions {
		pv, err := parseVersion(cv)
		if err != nil {
			malformed = true
			if badRaw == "" {
				badRaw = cv
			}
			continue
		}
		if compareParsedVersions(techVersion, pv) == 0 {
			return true, ConfidenceHigh, fmt.Sprintf("version %s matches CPE version %s for %s", tech.Version, cv, label)
		}
	}

	if malformed {
		reason := fmt.Sprintf("ambiguous/malformed affected version range for %s", label)
		if badRaw != "" {
			reason += fmt.Sprintf(" (%q)", badRaw)
		}
		return true, ConfidenceLow, reason
	}

	concrete := len(versions) > 0 || len(cpeVersions) > 0
	if !concrete {
		if len(malformedCPEs) > 0 {
			return true, ConfidenceLow, fmt.Sprintf("product matches %s but CPE data is malformed (ambiguous)", label)
		}
		return true, ConfidenceLow, fmt.Sprintf("product matches %s but no affected version range is available to confirm version %s", label, tech.Version)
	}
	return false, "", fmt.Sprintf("version %s is outside affected ranges for %s", tech.Version, label)
}

// RawVersion returns the original version string (helper used in reasons).
func (t TechSpec) RawVersion() string { return strings.TrimSpace(t.Version) }
