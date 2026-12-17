package curator

import (
	"math"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/agents"
)

func validExtraction() agents.CuratorExtraction {
	return agents.CuratorExtraction{
		Summary:   "Unauthenticated remote code execution in Acme Example Server.",
		VulnClass: "RCE",
		AffectedProducts: []agents.CuratorAffectedProduct{
			{Vendor: "Acme", Product: "Example Server", Versions: []string{"1.0.0", "1.0.1"}},
		},
		Prerequisites:     []string{"Network access to the HTTP service"},
		ExploitationSteps: []string{"Send a crafted request", "Observe command execution"},
		POCSummary:        "Public proof-of-concept sends a crafted HTTP request.",
		Detection:         "Inspect logs for anomalous requests.",
		Remediation:       "Upgrade to version 1.0.2.",
		Tags:              []string{"rce", "unauthenticated"},
		References:        []string{"https://example.test/advisory"},
		Confidence:        0.8,
	}
}

func TestValidateExtractionValidNormalizes(t *testing.T) {
	ext := agents.CuratorExtraction{
		Summary:   "  \x00\x07Summary with control chars\x1b\nsecond line\t \x7f ",
		VulnClass: "  RCE  ",
		AffectedProducts: []agents.CuratorAffectedProduct{
			{
				Vendor:   "  Acme  ",
				Product:  " Example Server ",
				Versions: []string{" 1.0.0 ", "", "  ", "1.0.1"},
			},
			{
				Vendor:   "Acme",
				Product:  "Other",
				Versions: nil,
			},
		},
		Prerequisites:     []string{" access ", ""},
		ExploitationSteps: nil,
		POCSummary:        "  poc  ",
		Detection:         "\t detect \n",
		Remediation:       " patch ",
		Tags:              []string{" rce ", "  ", "unauth"},
		References:        []string{" https://example.test/a "},
		Confidence:        1,
	}
	got, warnings, err := ValidateExtraction(ext)
	require.NoError(t, err)
	assert.Empty(t, warnings)

	assert.Equal(t, "Summary with control chars\nsecond line", got.Summary)
	assert.Contains(t, got.Summary, "second line")
	assert.Equal(t, "RCE", got.VulnClass)
	require.Len(t, got.AffectedProducts, 2)
	assert.Equal(t, "Acme", got.AffectedProducts[0].Vendor)
	assert.Equal(t, "Example Server", got.AffectedProducts[0].Product)
	assert.Equal(t, []string{"1.0.0", "1.0.1"}, got.AffectedProducts[0].Versions)
	assert.NotNil(t, got.AffectedProducts[1].Versions)
	assert.Empty(t, got.AffectedProducts[1].Versions)

	assert.Equal(t, []string{"access"}, got.Prerequisites)
	assert.NotNil(t, got.ExploitationSteps)
	assert.Empty(t, got.ExploitationSteps)
	assert.Equal(t, "poc", got.POCSummary)
	assert.Equal(t, "detect", got.Detection)
	assert.Equal(t, "patch", got.Remediation)
	assert.Equal(t, []string{"rce", "unauth"}, got.Tags)
	assert.Equal(t, []string{"https://example.test/a"}, got.References)
	assert.Equal(t, 1.0, got.Confidence)

	// Idempotent: a second pass produces no warnings and the same value.
	got2, warnings2, err := ValidateExtraction(got)
	require.NoError(t, err)
	assert.Empty(t, warnings2)
	assert.Equal(t, got, got2)
}

func TestValidateExtractionRejectsInvalid(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*agents.CuratorExtraction)
		wantSub string
	}{
		{name: "empty summary", mutate: func(e *agents.CuratorExtraction) { e.Summary = "" }, wantSub: "summary is required"},
		{name: "whitespace summary", mutate: func(e *agents.CuratorExtraction) { e.Summary = " \t\n " }, wantSub: "summary is required"},
		{name: "control-only summary", mutate: func(e *agents.CuratorExtraction) { e.Summary = "\x00\x07" }, wantSub: "summary is required"},
		{name: "no affected products", mutate: func(e *agents.CuratorExtraction) { e.AffectedProducts = nil }, wantSub: "affected_products must contain at least one product"},
		{name: "empty affected products", mutate: func(e *agents.CuratorExtraction) { e.AffectedProducts = []agents.CuratorAffectedProduct{} }, wantSub: "affected_products must contain"},
		{
			name:    "empty vendor",
			mutate:  func(e *agents.CuratorExtraction) { e.AffectedProducts[0].Vendor = "  " },
			wantSub: "affected_products[0]: vendor is required",
		},
		{
			name:    "empty product",
			mutate:  func(e *agents.CuratorExtraction) { e.AffectedProducts[0].Product = "\x00" },
			wantSub: "affected_products[0]: product is required",
		},
		{
			name: "second product empty vendor",
			mutate: func(e *agents.CuratorExtraction) {
				e.AffectedProducts = append(e.AffectedProducts, agents.CuratorAffectedProduct{Vendor: "", Product: "x"})
			},
			wantSub: "affected_products[1]: vendor is required",
		},
		{name: "negative confidence", mutate: func(e *agents.CuratorExtraction) { e.Confidence = -0.1 }, wantSub: "confidence"},
		{name: "confidence above one", mutate: func(e *agents.CuratorExtraction) { e.Confidence = 1.1 }, wantSub: "confidence"},
		{name: "NaN confidence", mutate: func(e *agents.CuratorExtraction) { e.Confidence = math.NaN() }, wantSub: "confidence"},
		{name: "positive infinity confidence", mutate: func(e *agents.CuratorExtraction) { e.Confidence = math.Inf(1) }, wantSub: "confidence"},
		{name: "negative infinity confidence", mutate: func(e *agents.CuratorExtraction) { e.Confidence = math.Inf(-1) }, wantSub: "confidence"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ext := validExtraction()
			tc.mutate(&ext)
			got, warnings, err := ValidateExtraction(ext)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantSub)
			assert.Empty(t, got.Summary)
			assert.Nil(t, got.AffectedProducts)
			assert.Empty(t, warnings)
		})
	}
}

func TestValidateExtractionCapsStringsAndLists(t *testing.T) {
	ext := validExtraction()
	ext.Summary = strings.Repeat("s", 2500)
	ext.VulnClass = strings.Repeat("v", 150)
	ext.POCSummary = strings.Repeat("p", 4500)
	ext.Detection = strings.Repeat("d", 2500)
	ext.Remediation = strings.Repeat("r", 2500)

	products := make([]agents.CuratorAffectedProduct, 0, 25)
	for i := 0; i < 25; i++ {
		versions := make([]string, 0, 25)
		for j := 0; j < 25; j++ {
			versions = append(versions, strings.Repeat("x", 150))
		}
		products = append(products, agents.CuratorAffectedProduct{
			Vendor:   strings.Repeat("a", 250),
			Product:  strings.Repeat("b", 250),
			Versions: versions,
		})
	}
	ext.AffectedProducts = products

	ext.Prerequisites = make([]string, 25)
	ext.ExploitationSteps = make([]string, 25)
	ext.Tags = make([]string, 25)
	ext.References = make([]string, 25)
	for i := 0; i < 25; i++ {
		ext.Prerequisites[i] = strings.Repeat("q", 700)
		ext.ExploitationSteps[i] = strings.Repeat("e", 700)
		ext.Tags[i] = strings.Repeat("t", 700)
		ext.References[i] = "https://example.test/" + strings.Repeat("u", 1200)
	}

	got, warnings, err := ValidateExtraction(ext)
	require.NoError(t, err)
	require.NotEmpty(t, warnings)

	assert.Equal(t, 2000, utf8.RuneCountInString(got.Summary))
	assert.Equal(t, 100, utf8.RuneCountInString(got.VulnClass))
	assert.Equal(t, 4000, utf8.RuneCountInString(got.POCSummary))
	assert.Equal(t, 2000, utf8.RuneCountInString(got.Detection))
	assert.Equal(t, 2000, utf8.RuneCountInString(got.Remediation))

	require.Len(t, got.AffectedProducts, 20)
	for _, p := range got.AffectedProducts {
		assert.Equal(t, 200, utf8.RuneCountInString(p.Vendor))
		assert.Equal(t, 200, utf8.RuneCountInString(p.Product))
		require.Len(t, p.Versions, 20)
		for _, v := range p.Versions {
			assert.Equal(t, 100, utf8.RuneCountInString(v))
		}
	}

	for name, list := range map[string][]string{
		"prerequisites":      got.Prerequisites,
		"exploitation_steps": got.ExploitationSteps,
		"tags":               got.Tags,
	} {
		require.Len(t, list, 20, name)
		for _, item := range list {
			assert.Equal(t, 500, utf8.RuneCountInString(item), name)
		}
	}
	require.Len(t, got.References, 20)
	for _, ref := range got.References {
		assert.Equal(t, 1000, utf8.RuneCountInString(ref))
	}

	joined := strings.Join(warnings, "\n")
	assert.Contains(t, joined, "summary truncated")
	assert.Contains(t, joined, "vuln_class truncated")
	assert.Contains(t, joined, "poc_summary truncated")
	assert.Contains(t, joined, "detection truncated")
	assert.Contains(t, joined, "remediation truncated")
	assert.Contains(t, joined, "affected_products truncated")
	assert.Contains(t, joined, "affected_products[0].vendor truncated")
	assert.Contains(t, joined, "affected_products[0].product truncated")
	assert.Contains(t, joined, "affected_products[0].versions[0] truncated")
	assert.Contains(t, joined, "affected_products[0].versions truncated")
	assert.Contains(t, joined, "prerequisites truncated")
	assert.Contains(t, joined, "prerequisites[0] truncated")
	assert.Contains(t, joined, "exploitation_steps truncated")
	assert.Contains(t, joined, "tags truncated")
	assert.Contains(t, joined, "references truncated")
	assert.Contains(t, joined, "references[0] truncated")

	// Second pass is stable and emits no new warnings.
	got2, warnings2, err := ValidateExtraction(got)
	require.NoError(t, err)
	assert.Empty(t, warnings2)
	assert.Equal(t, got, got2)
}

func TestValidateExtractionRuneSafeTruncation(t *testing.T) {
	ext := validExtraction()
	ext.Summary = strings.Repeat("é", 2100)
	got, warnings, err := ValidateExtraction(ext)
	require.NoError(t, err)
	assert.Equal(t, 2000, utf8.RuneCountInString(got.Summary))
	assert.True(t, utf8.ValidString(got.Summary))
	assert.NotEmpty(t, warnings)
}

func TestValidateExtractionBoundaryConfidence(t *testing.T) {
	for _, c := range []float64{0, 0.5, 1} {
		ext := validExtraction()
		ext.Confidence = c
		got, _, err := ValidateExtraction(ext)
		require.NoError(t, err)
		assert.Equal(t, c, got.Confidence)
	}
}

func TestValidateExtractionNormalizesEmptyBeforeListCap(t *testing.T) {
	ext := validExtraction()
	ext.Tags = make([]string, 0, 40)
	for i := 0; i < 30; i++ {
		ext.Tags = append(ext.Tags, "", "  ", "\x00")
		ext.Tags = append(ext.Tags, "tag")
	}
	got, warnings, err := ValidateExtraction(ext)
	require.NoError(t, err)
	require.Len(t, got.Tags, 20)
	for _, tag := range got.Tags {
		assert.Equal(t, "tag", tag)
	}
	joined := strings.Join(warnings, "\n")
	assert.Contains(t, joined, "tags truncated from 30 to 20 items")

	got2, warnings2, err := ValidateExtraction(got)
	require.NoError(t, err)
	assert.Empty(t, warnings2)
	assert.Equal(t, got, got2)
}

func TestValidateExtractionIdempotentAtTruncationBoundary(t *testing.T) {
	ext := validExtraction()
	// The 2000th rune is a space followed by more content; truncation must
	// trim that trailing whitespace so the result is stable on a second pass.
	ext.Summary = strings.Repeat("a", maxSummaryRunesForTest-1) + " " + strings.Repeat("b", 100)
	ext.Prerequisites = []string{strings.Repeat("p", 499) + " " + strings.Repeat("q", 100)}
	got, warnings, err := ValidateExtraction(ext)
	require.NoError(t, err)
	require.NotEmpty(t, warnings)
	assert.Equal(t, 1999, utf8.RuneCountInString(got.Summary))
	assert.Equal(t, 499, utf8.RuneCountInString(got.Prerequisites[0]))
	assert.Equal(t, 1999, utf8.RuneCountInString(strings.TrimSpace(got.Summary)))
	assert.False(t, strings.HasSuffix(got.Summary, " "))

	got2, warnings2, err := ValidateExtraction(got)
	require.NoError(t, err)
	assert.Empty(t, warnings2)
	assert.Equal(t, got, got2)
}

const maxSummaryRunesForTest = 2000

func TestValidateExtractionDropsInvalidReferences(t *testing.T) {
	ext := validExtraction()
	ext.References = []string{
		"https://example.test/ok",
		"javascript:alert(1)",
		"data:text/html,<script>alert(1)</script>",
		"ftp://example.test/file",
		"//example.test/protocol-relative",
		"not a url",
		"HTTP://EXAMPLE.TEST/upper",
		"",
	}
	got, warnings, err := ValidateExtraction(ext)
	require.NoError(t, err)
	assert.Equal(t, []string{"https://example.test/ok", "HTTP://EXAMPLE.TEST/upper"}, got.References)
	joined := strings.Join(warnings, "\n")
	assert.Contains(t, joined, "references[1] dropped")
	assert.Contains(t, joined, "references[2] dropped")
	assert.NotContains(t, joined, "javascript")
	assert.NotContains(t, joined, "alert(1)")

	got2, warnings2, err := ValidateExtraction(got)
	require.NoError(t, err)
	assert.Empty(t, warnings2)
	assert.Equal(t, got, got2)
}

func TestValidateExtractionStripsUnicodeFormatChars(t *testing.T) {
	ext := validExtraction()
	ext.Summary = "hello\u202e\u200b\u2066world\ufeff\n\tnext\r\u0085"
	ext.Tags = []string{"tag\u00ad\u202c"}
	got, _, err := ValidateExtraction(ext)
	require.NoError(t, err)
	assert.Equal(t, "helloworld\n\tnext", got.Summary)
	assert.Equal(t, []string{"tag"}, got.Tags)
}

func TestValidateExtractionMalformedUTF8(t *testing.T) {
	ext := validExtraction()
	ext.Summary = "bad \xff utf8"
	ext.Tags = []string{"tag\xfe"}
	got, _, err := ValidateExtraction(ext)
	require.NoError(t, err)
	assert.True(t, utf8.ValidString(got.Summary))
	assert.True(t, utf8.ValidString(got.Tags[0]))
	assert.Contains(t, got.Summary, "\uFFFD")
}
