package report

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

type fakePartnerSource struct{ section PartnerSection }

func (f fakePartnerSource) PartnerSection(context.Context, string, string) (PartnerSection, error) {
	return f.section, nil
}

type fakeExemptor struct{ raw map[string]string }

func (f fakeExemptor) RedactExcept(s string) string {
	for _, v := range f.raw {
		s = strings.ReplaceAll(s, v, "__EXEMPT__")
	}
	s = strings.ReplaceAll(s, "bridge-secret", "[REDACTED]")
	for _, v := range f.raw {
		s = strings.ReplaceAll(s, "__EXEMPT__", v)
	}
	return s
}

func TestPartnerReportProfileBuildPopulatesSection(t *testing.T) {
	f := seedProfileFixture(t)
	section := PartnerSection{
		Anonymity:  AnonymitySummary{Status: "passed", ExitFingerprintHash: "fingerprint"},
		Operations: []PartnerOperationSummary{{ID: "op-1", Kind: "impact", Plane: "tor", Status: "completed"}},
		Flags:      []PartnerFlagSummary{{Label: "wallet", Format: "bitcoin_wallet", SHA256: strings.Repeat("a", 64), RawValue: "AAECAwQ=", RawEncoding: "base64"}},
		Source:     PartnerSourceSummary{Files: 2, Bytes: 10, ManifestSHA256: "manifest"},
	}
	exempt := fakeExemptor{raw: map[string]string{"f": "flag{DOC-RAW}"}}
	doc, ledger, err := BuildDocument(f.ctx, f.deps, BuildDocumentOptions{
		EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfilePartnerRedteam,
		PartnerSource: fakePartnerSource{section: section}, Exempt: exempt,
	})
	require.NoError(t, err)
	require.NotNil(t, doc.Partner)
	require.Equal(t, "passed", doc.Partner.Anonymity.Status)
	require.Len(t, doc.Partner.Operations, 1)
	require.Len(t, doc.Partner.Flags, 1)
	errs := ValidateDocument(doc, ledger, f.red)
	require.Empty(t, errs)
	rr, err := RenderProfile(doc, "en")
	require.NoError(t, err)
	require.Len(t, rr.HeadingOrder, len(ProfileHeadings(domain.ReportProfilePartnerRedteam, "en")))
	require.Contains(t, rr.Markdown, "AAECAwQ=")
	_, _, err = BuildDocument(f.ctx, f.deps, BuildDocumentOptions{
		EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfilePartnerRedteam,
		PartnerSource: fakePartnerSource{section: section},
	})
	require.ErrorIs(t, err, ErrFlagExemptorRequired)
}
