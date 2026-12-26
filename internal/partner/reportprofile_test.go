package partner

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/anon"
	"pwnix/internal/domain"
	"pwnix/internal/report"
)

func TestPartnerReportProfile(t *testing.T) {
	require.True(t, domain.ReportProfilePartnerRedteam.Valid())
	en := report.ProfileHeadings(domain.ReportProfilePartnerRedteam, "en")
	vi := report.ProfileHeadings(domain.ReportProfilePartnerRedteam, "vi")
	require.NotEmpty(t, en)
	require.Equal(t, len(en), len(vi))

	exempt := &FlagExemption{
		Registry:     anon.NewExemptionRegistry(),
		BaseRedactor: func(s string) string { return strings.ReplaceAll(s, "bridge-secret", "[REDACTED]") },
	}
	require.NoError(t, exempt.Registry.Add("f1", "flag{KEEP}"))
	out := exempt.RedactExcept("flag{KEEP} bridge-secret")
	require.Contains(t, out, "flag{KEEP}")
	require.NotContains(t, out, "bridge-secret")

	doc := &report.Document{
		Version: report.DocumentVersion, Profile: domain.ReportProfilePartnerRedteam,
		EngagementID: "eng-1", Partner: &report.PartnerSection{
			Anonymity:  report.AnonymitySummary{Status: "passed", ExitFingerprintHash: "abc", Leaks: 0},
			Operations: []report.PartnerOperationSummary{{ID: "op-1", Kind: "impact", Plane: "tor", Status: "completed"}},
			Flags:      []report.PartnerFlagSummary{{Label: "f", RawValue: "flag{KEEP}", RawEncoding: "utf8"}},
			Impact:     report.ImpactSummary{Actions: 1, Restored: true, AttestationHash: "att"},
		},
	}
	rr, err := report.RenderProfile(doc, "en")
	require.NoError(t, err)
	require.Contains(t, rr.Markdown, "flag{KEEP}")
	require.Contains(t, rr.Markdown, "op-1")
	require.Equal(t, en, rr.HeadingOrder)
}
