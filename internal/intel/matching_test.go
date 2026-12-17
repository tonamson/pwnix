package intel

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseVersionAndCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.2.3", "1.2.3", 0},
		{"v1.2", "1.2.0", 0},
		{"1.10", "1.9", 1},
		{"1.9", "1.10", -1},
		{"2.0.0-beta1", "2.0.0", -1},
		{"2.0.0", "2.0.0-rc1", 1},
		{"1.2.3", "1.2.4", -1},
		{"version 1.2.3", "1.2.3", 0},
		{"2.0.0-beta2", "2.0.0-beta10", -1},
		{"2.0.0-beta10", "2.0.0-beta2", 1},
		{"1.0.0-alpha", "1.0.0-alpha.1", -1},
		{"1.0.0-rc.2", "1.0.0-rc.10", -1},
	}
	for _, tc := range cases {
		va, err := parseVersion(tc.a)
		require.NoError(t, err, tc.a)
		vb, err := parseVersion(tc.b)
		require.NoError(t, err, tc.b)
		require.Equal(t, tc.want, compareParsedVersions(va, vb), "%s vs %s", tc.a, tc.b)
	}
	_, err := parseVersion("not-a-version")
	require.Error(t, err)
	_, err = parseVersion("")
	require.Error(t, err)
}

func TestParseConstraintForms(t *testing.T) {
	tech := func(s string) parsedVersion {
		v, err := parseVersion(s)
		require.NoError(t, err)
		return v
	}
	check := func(expr, version string, want bool) {
		t.Helper()
		c, err := parseConstraint(expr)
		require.NoError(t, err, expr)
		require.Equal(t, want, c.matches(tech(version)), "%s matches %s", expr, version)
	}
	check(">=1.0 <1.5", "1.2", true)
	check(">=1.0 <1.5", "1.5", false)
	check(">= 1.0, < 1.5", "1.0", true)
	check(">= 1.0, < 1.5", "0.9", false)
	check("1.0-1.5", "1.2", true)
	check("1.0-1.5", "1.6", false)
	check("1.2.*", "1.2.9", true)
	check("1.2.*", "1.3.0", false)
	check("1.2.x", "1.2", true)
	check("*", "9.9", true)
	check("2.4.49", "2.4.49", true)
	check("2.4.49", "2.4.50", false)
	check("1.2.3-beta1", "1.2.3-beta1", true)
	check("1.2.3-beta1", "1.2.3", false)
	check("<=1.0", "1.0", true)
	check(">1.0", "1.0", false)
	check("<2.0", "2.0", false)
	check("==1.2.3", "v1.2.3", true)

	for _, bad := range []string{"", "not-a-range", ">=1.0 garbage", "1.*.2", ">=abc"} {
		_, err := parseConstraint(bad)
		require.Error(t, err, "expected malformed constraint %q", bad)
	}
}

func TestParseCPE23(t *testing.T) {
	c := parseCPE23("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")
	require.Equal(t, 13, c.fields)
	require.Equal(t, "a", c.part)
	require.Equal(t, "apache", c.vendor)
	require.Equal(t, "http_server", c.product)
	require.Equal(t, "2.4.49", c.version)

	wild := parseCPE23("cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*")
	require.Equal(t, "*", wild.version)
	require.Equal(t, "nginx", wild.product)

	legacy := parseCPE23("cpe:/a:vendor:product:1.2.3")
	require.Equal(t, "vendor", legacy.vendor)
	require.Equal(t, "product", legacy.product)
	require.Equal(t, "1.2.3", legacy.version)

	require.Less(t, parseCPE23("garbage").fields, 6)

	escaped := parseCPE23(`cpe:2.3:a:vendor:prod:1\:2:update:*:*:*:*:*:*`)
	require.Equal(t, 13, escaped.fields)
	require.Equal(t, "vendor", escaped.vendor)
	require.Equal(t, "prod", escaped.product)
	require.Equal(t, "1:2", escaped.version)
}

func TestMergeCVERecordPrefersHigherCVSSAndSeverity(t *testing.T) {
	base := CVERecord{
		CVEID: "CVE-2026-7777", CVSSScore: 5.3, CVSSVector: "CVSS:3.1/base", CVSSVersion: "3.1",
		Severity: "MEDIUM",
	}
	extra := CVERecord{
		CVEID: "CVE-2026-7777", CVSSScore: 9.8, CVSSVector: "CVSS:3.1/extra", CVSSVersion: "3.1",
		Severity: "CRITICAL",
	}
	merged := mergeCVERecord(base, extra)
	require.Equal(t, 9.8, merged.CVSSScore)
	require.Equal(t, "CVSS:3.1/extra", merged.CVSSVector)
	require.Equal(t, "CRITICAL", merged.Severity)

	// Lower-scored extra does not downgrade the base.
	merged = mergeCVERecord(extra, base)
	require.Equal(t, 9.8, merged.CVSSScore)
	require.Equal(t, "CRITICAL", merged.Severity)
	require.Equal(t, "CVSS:3.1/extra", merged.CVSSVector)
}

func TestMatchTechProductAndVersionRanges(t *testing.T) {
	cve := CVERecord{
		CVEID:       "CVE-2024-1000",
		Description: "Apache HTTP Server issue",
		CPEs:        []string{"cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"},
		AffectedProducts: []AffectedProduct{{
			Vendor:   "apache",
			Product:  "http_server",
			Versions: []string{">=2.4.49 <2.4.50"},
			CPEs:     []string{"cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"},
		}},
	}
	match, conf, reason := MatchTech(TechSpec{Name: "Apache HTTP Server", Vendor: "Apache", Version: "2.4.49"}, cve)
	require.True(t, match)
	require.Equal(t, ConfidenceHigh, conf)
	require.Contains(t, reason, "2.4.49")

	match, _, _ = MatchTech(TechSpec{Name: "http_server", Version: "2.4.50"}, cve)
	require.False(t, match, "version outside range must not match")
	match, _, _ = MatchTech(TechSpec{Name: "http_server", Version: "2.4.48"}, cve)
	require.False(t, match)

	// httpd alias maps to Apache HTTP Server; version absent -> medium.
	match, conf, reason = MatchTech(TechSpec{Name: "httpd", Vendor: "apache"}, cve)
	require.True(t, match)
	require.Equal(t, ConfidenceMedium, conf)
	require.Contains(t, reason, "no version provided")

	// Case-insensitive name/vendor.
	match, conf, _ = MatchTech(TechSpec{Name: "APACHE HTTP SERVER", Version: "2.4.49"}, cve)
	require.True(t, match)
	require.Equal(t, ConfidenceHigh, conf)

	// Unrelated technology does not match.
	match, _, _ = MatchTech(TechSpec{Name: "nginx", Version: "1.18.0"}, cve)
	require.False(t, match)
}

func TestMatchTechHyphenAndWildcardRanges(t *testing.T) {
	hyphen := CVERecord{
		CVEID: "CVE-2024-2000",
		AffectedProducts: []AffectedProduct{{
			Vendor:   "vendor",
			Product:  "product",
			Versions: []string{"1.0-1.5"},
		}},
	}
	match, conf, _ := MatchTech(TechSpec{Name: "product", Version: "1.2"}, hyphen)
	require.True(t, match)
	require.Equal(t, ConfidenceHigh, conf)
	match, _, _ = MatchTech(TechSpec{Name: "product", Version: "1.6"}, hyphen)
	require.False(t, match)

	wild := CVERecord{
		CVEID: "CVE-2024-2001",
		AffectedProducts: []AffectedProduct{{
			Vendor:   "vendor",
			Product:  "product",
			Versions: []string{"1.2.*"},
		}},
	}
	match, conf, _ = MatchTech(TechSpec{Name: "product", Version: "1.2.9"}, wild)
	require.True(t, match)
	require.Equal(t, ConfidenceHigh, conf)
	match, _, _ = MatchTech(TechSpec{Name: "product", Version: "1.3.0"}, wild)
	require.False(t, match)

	any := CVERecord{
		CVEID: "CVE-2024-2002",
		AffectedProducts: []AffectedProduct{{
			Vendor:   "vendor",
			Product:  "product",
			Versions: []string{"*"},
		}},
	}
	match, conf, _ = MatchTech(TechSpec{Name: "product", Version: "42.1"}, any)
	require.True(t, match)
	require.Equal(t, ConfidenceHigh, conf)
}

func TestMatchTechCPEVersionOnly(t *testing.T) {
	cpeOnly := CVERecord{
		CVEID: "CVE-2024-3000",
		CPEs:  []string{"cpe:2.3:a:acme:widget:3.1.4:*:*:*:*:*:*:*"},
	}
	match, conf, reason := MatchTech(TechSpec{Name: "widget", Version: "3.1.4"}, cpeOnly)
	require.True(t, match)
	require.Equal(t, ConfidenceHigh, conf)
	require.Contains(t, reason, "CPE version")

	match, _, _ = MatchTech(TechSpec{Name: "widget", Version: "3.1.5"}, cpeOnly)
	require.False(t, match)

	wildCPE := CVERecord{
		CVEID: "CVE-2024-3001",
		CPEs:  []string{"cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"},
	}
	// Product match but no version data to confirm -> low confidence candidate.
	match, conf, reason = MatchTech(TechSpec{Name: "widget", Version: "3.1.5"}, wildCPE)
	require.True(t, match)
	require.Equal(t, ConfidenceLow, conf)
	require.Contains(t, reason, "no affected version range")

	// No observed version -> medium confidence candidate.
	match, conf, _ = MatchTech(TechSpec{Name: "widget"}, wildCPE)
	require.True(t, match)
	require.Equal(t, ConfidenceMedium, conf)
}

func TestMatchTechAmbiguousMalformedAndDescriptionOnly(t *testing.T) {
	malformedRange := CVERecord{
		CVEID: "CVE-2024-4000",
		AffectedProducts: []AffectedProduct{{
			Vendor:   "acme",
			Product:  "widget",
			Versions: []string{"not-a-valid-range"},
		}},
	}
	match, conf, reason := MatchTech(TechSpec{Name: "widget", Version: "1.2.3"}, malformedRange)
	require.True(t, match, "malformed range stays a low-confidence candidate, not an error")
	require.Equal(t, ConfidenceLow, conf)
	require.Contains(t, reason, "malformed")

	// Malformed observed version -> low confidence candidate, not an error.
	validRange := CVERecord{
		CVEID: "CVE-2024-4001",
		AffectedProducts: []AffectedProduct{{
			Vendor:   "acme",
			Product:  "widget",
			Versions: []string{">=1.0 <2.0"},
		}},
	}
	match, conf, reason = MatchTech(TechSpec{Name: "widget", Version: "not-a-version"}, validRange)
	require.True(t, match)
	require.Equal(t, ConfidenceLow, conf)
	require.Contains(t, reason, "could not be parsed")

	// No affected version data at all with a version supplied -> low confidence.
	noRange := CVERecord{
		CVEID: "CVE-2024-4002",
		AffectedProducts: []AffectedProduct{{
			Vendor:  "acme",
			Product: "widget",
		}},
	}
	match, conf, _ = MatchTech(TechSpec{Name: "widget", Version: "1.2.3"}, noRange)
	require.True(t, match)
	require.Equal(t, ConfidenceLow, conf)

	// Description-only match -> low confidence candidate.
	descOnly := CVERecord{
		CVEID:       "CVE-2024-4003",
		Description: "A vulnerability in widget affects versions before 2.0.",
	}
	match, conf, reason = MatchTech(TechSpec{Name: "widget", Version: "1.0"}, descOnly)
	require.True(t, match)
	require.Equal(t, ConfidenceLow, conf)
	require.Contains(t, reason, "description")

	noMatch := CVERecord{CVEID: "CVE-2024-4004", Description: "Unrelated kernel bug"}
	match, _, _ = MatchTech(TechSpec{Name: "widget"}, noMatch)
	require.False(t, match)

	// Missing technology name is never a match.
	match, _, _ = MatchTech(TechSpec{Vendor: "acme"}, validRange)
	require.False(t, match)
}
