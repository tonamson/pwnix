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

type panicExemptor struct{}

func (panicExemptor) RedactExcept(string) string {
	panic("partner exemption must not be used for non-partner report profiles")
}

func TestNonPartnerProfileExportIgnoresPartnerExemption(t *testing.T) {
	f := seedProfileFixture(t)
	for _, profile := range []domain.ReportProfile{
		domain.ReportProfileBugBounty, domain.ReportProfileClientRedteam, domain.ReportProfileTechnicalWriteup, domain.ReportProfileAPTAttack,
	} {
		_, _, err := ExportProfileZIP(f.ctx, f.deps, ProfileExportOptions{
			EngagementID: f.engID, RunID: f.runID, Profile: profile, Language: "en",
			IncludeEvidence: true, RedactPII: true, Exempt: panicExemptor{},
		})
		require.NoError(t, err, profile)
	}
}

func TestNonPartnerProfileIgnoresPartnerExemption(t *testing.T) {
	f := seedProfileFixture(t)
	section := PartnerSection{
		Anonymity: AnonymitySummary{Status: "passed", ExitFingerprintHash: "fingerprint"},
		Source:    PartnerSourceSummary{Files: 1, Bytes: 5, ManifestSHA256: "manifest"},
	}
	exempt := fakeExemptor{raw: map[string]string{"f": "flag{DOC-RAW}"}}
	doc, ledger, err := BuildDocument(f.ctx, f.deps, BuildDocumentOptions{
		EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty,
		PartnerSource: fakePartnerSource{section: section}, Exempt: exempt,
	})
	require.NoError(t, err)
	require.Nil(t, doc.Partner)
	require.Nil(t, doc.exempt)
	require.Empty(t, ValidateDocument(doc, ledger, f.red))
	_, err = RenderProfile(doc, "en")
	require.NoError(t, err)
}

func TestTechnicalReportExemptionRealService(t *testing.T) {
	f := seedProfileFixture(t)
	section := PartnerSection{
		Anonymity:  AnonymitySummary{Status: "passed", ExitFingerprintHash: "fp"},
		Operations: []PartnerOperationSummary{{ID: "op-1", Kind: "impact", Plane: "tor", Status: "completed"}},
		Flags: []PartnerFlagSummary{{
			Label: "wallet", Format: "bitcoin_wallet", SHA256: strings.Repeat("a", 64),
			RawValue: "flag{TECH-RAW}", RawEncoding: "utf8",
		}},
		Source: PartnerSourceSummary{Files: 1, Bytes: 9, ManifestSHA256: "manifest"},
	}
	section.Flags[0].Label = "wallet bridge-secret"
	exempt := fakeExemptor{raw: map[string]string{"f": "flag{TECH-RAW}"}}
	svc, appr := newReportService(t, f, nil)
	svc.Exempt = exempt
	svc.PartnerSource = fakePartnerSource{section: section}
	res, err := svc.RenderProfileReport(f.ctx, RenderRequest{
		EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfilePartnerRedteam, Language: "en", Persist: true,
	})
	require.NoError(t, err)
	require.Contains(t, res.Rendered.Markdown, "flag{TECH-RAW}")
	require.Contains(t, res.Rendered.Markdown, "flowchart LR")
	require.Equal(t, "passed", res.Document.Partner.Anonymity.Status)
	// Real persisted artifact keeps raw flag value.
	data, _, err := f.arts.Read(f.ctx, res.ReportRun.ArtifactID, 8<<20)
	require.NoError(t, err)
	require.Contains(t, string(data), "flag{TECH-RAW}")
	require.NotContains(t, string(data), "bridge-secret")

	// End-to-end ExportReport through the real U4 service with approvals:
	// raw PII/flag values survive while non-flag bridge sentinel is redacted.
	for _, format := range []string{"md", "zip", "json"} {
		exAppr, err := svc.RequestExportApproval(f.ctx, ExportApprovalRequest{
			ReportRunID: res.ReportRun.ID, Format: format, Language: "en", IncludeEvidence: true,
		})
		require.NoError(t, err)
		_, err = appr.Decide(f.ctx, exAppr.ID, domain.ApprovalApproved, "ok")
		require.NoError(t, err)
		exported, err := svc.ExportReport(f.ctx, ExportRequest{
			ReportRunID: res.ReportRun.ID, Format: format, Language: "en", IncludeEvidence: true,
			ApprovalID: exAppr.ID, ApprovalHash: exAppr.InvocationHash,
		})
		require.NoError(t, err, format)
		require.NotEmpty(t, exported.Data)
		require.NotContains(t, string(exported.Data), "bridge-secret", format)
		if format == "md" {
			require.Contains(t, string(exported.Data), "flag{TECH-RAW}")
		}
	}

	// ExportProfileZIP with Exempt preserves raw flag and validates.
	zipBytes, manifest, err := ExportProfileZIP(f.ctx, f.deps, ProfileExportOptions{
		EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfilePartnerRedteam,
		Language: "en", Exempt: exempt,
	})
	require.NoError(t, err)
	require.NotEmpty(t, zipBytes)
	require.NotEmpty(t, manifest.Files)
	// Fail closed for partner_redteam when Exempt is nil.
	_, _, err = ExportProfileZIP(f.ctx, f.deps, ProfileExportOptions{
		EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfilePartnerRedteam, Language: "en",
	})
	require.ErrorIs(t, err, ErrFlagExemptorRequired)

	// Failing HTTP transport is never called by rendering (no fetch).
	svc2, _ := newReportService(t, f, nil)
	svc2.Exempt = exempt
	svc2.PartnerSource = fakePartnerSource{section: section}
	_, err = svc2.RenderProfileReport(f.ctx, RenderRequest{
		EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfilePartnerRedteam, Language: "vi",
	})
	require.NoError(t, err)
}

func TestReportFreshnessMatchesWhenPartnerSourceConfigured(t *testing.T) {
	f := seedProfileFixture(t)
	svc, appr := newReportService(t, f, nil)
	svc.PartnerSource = fakePartnerSource{section: PartnerSection{
		Anonymity: AnonymitySummary{Status: "passed"},
		Source:    PartnerSourceSummary{Languages: []string{"go"}},
	}}
	res, err := svc.RenderProfileReport(f.ctx, RenderRequest{
		EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty, Language: "en", Persist: true,
	})
	require.NoError(t, err)
	fresh, err := svc.CheckFresh(f.ctx, res.ReportRun.ID)
	require.NoError(t, err)
	require.True(t, fresh, "freshness check must use the same PartnerSource as rendering")
	// GET path must also report fresh.
	_, fresh, err = svc.GetProfileReport(f.ctx, res.ReportRun.ID)
	require.NoError(t, err)
	require.True(t, fresh)
	// ZIP export manifest input_hash matches the persisted report run.
	exAppr, err := svc.RequestExportApproval(f.ctx, ExportApprovalRequest{
		ReportRunID: res.ReportRun.ID, Format: "zip", Language: "en", IncludeEvidence: true,
	})
	require.NoError(t, err)
	_, err = appr.Decide(f.ctx, exAppr.ID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	exported, err := svc.ExportReport(f.ctx, ExportRequest{
		ReportRunID: res.ReportRun.ID, Format: "zip", Language: "en", IncludeEvidence: true,
		ApprovalID: exAppr.ID, ApprovalHash: exAppr.InvocationHash,
	})
	require.NoError(t, err)
	require.Equal(t, res.ReportRun.InputHash, exported.Manifest.InputHash)
}
