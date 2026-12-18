package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
)

func cloneModel(t *testing.T, m *Model) *Model {
	t.Helper()
	b, err := json.Marshal(m)
	require.NoError(t, err)
	var out Model
	require.NoError(t, json.Unmarshal(b, &out))
	return &out
}

func TestValidateModelAcceptsGroundedReport(t *testing.T) {
	f := newFixture(t)
	m := f.build()
	require.Empty(t, ValidateModel(m, *f.ledger()))
	require.NotEmpty(t, ValidateModel(cloneModel(t, m), Ledger{}))
}

func TestValidateModelRejectsFabricatedReferences(t *testing.T) {
	f := newFixture(t)
	base := f.build()
	l := *f.ledger()
	seq := int64(999999)

	tests := []struct {
		name   string
		mutate func(m *Model)
	}{
		{"fabricated case item evidence", func(m *Model) {
			m.VerifiedFindings[0].Evidence = append(m.VerifiedFindings[0].Evidence, EvidenceRef{Kind: "case_item", ID: "fake-case"})
		}},
		{"fabricated artifact evidence", func(m *Model) {
			m.VerifiedFindings[0].Evidence = append(m.VerifiedFindings[0].Evidence, EvidenceRef{Kind: "artifact", ID: "fake-artifact", ArtifactID: "fake-artifact"})
		}},
		{"fabricated invocation evidence", func(m *Model) {
			m.VerifiedFindings[0].Evidence = append(m.VerifiedFindings[0].Evidence, EvidenceRef{Kind: "invocation", ID: "fake-invocation", InvocationID: "fake-invocation"})
		}},
		{"fabricated event seq evidence", func(m *Model) {
			s := seq
			m.VerifiedFindings[0].Evidence = append(m.VerifiedFindings[0].Evidence, EvidenceRef{Kind: "event", ID: "999999", EventSeq: &s})
		}},
		{"fabricated appendix artifact", func(m *Model) {
			m.Appendix.Artifacts = append(m.Appendix.Artifacts, ArtifactRef{ID: "fake-artifact", Kind: "artifact", Trust: "untrusted"})
		}},
		{"fabricated poc", func(m *Model) {
			m.Appendix.PoCs = append(m.Appendix.PoCs, POCRef{ID: "poc-fake", ArtifactID: "fake-artifact", ReplayRequirement: ReplayRequirement})
		}},
		{"fabricated exploit invocation", func(m *Model) {
			m.Exploits = append(m.Exploits, ActionRecord{
				EventSeq: 1, Timestamp: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC),
				Kind: "tool_invocation", ToolName: "http_fetch", InvocationID: "fake-invocation", Status: "done", Summary: "ran tool",
			})
		}},
		{"fabricated persistence event", func(m *Model) {
			s := seq
			m.PersistenceTimeline = append(m.PersistenceTimeline, ActionRecord{
				EventSeq: s, Timestamp: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC),
				Kind: "persistence", Summary: "fabricated",
			})
			m.PersistenceNotPerformed = false
		}},
		{"unverified finding copied into verified", func(m *Model) {
			m.VerifiedFindings = append(m.VerifiedFindings, m.UnverifiedFindings[0])
		}},
		{"unverified finding moved into verified with forged status", func(m *Model) {
			u := m.UnverifiedFindings[0]
			u.VerificationStatus = "verified"
			m.VerifiedFindings = append(m.VerifiedFindings, u)
			m.UnverifiedFindings = nil
		}},
		{"rejected finding moved into verified", func(m *Model) {
			r := m.RejectedFindings[0]
			r.VerificationStatus = "verified"
			m.VerifiedFindings = append(m.VerifiedFindings, r)
			m.RejectedFindings = nil
		}},
		{"unverified finding in impact remediation", func(m *Model) {
			m.ImpactRemediation = append(m.ImpactRemediation, m.UnverifiedFindings[0])
		}},
		{"fabricated citation url", func(m *Model) {
			m.Appendix.References = append(m.Appendix.References, Citation{
				ID: "kb:CVE-2021-41773:src-evil", Kind: "kb_source",
				Title: "evil", URL: "https://evil.example/favicon.ico", CVEID: "CVE-2021-41773", Trust: "untrusted",
			})
		}},
		{"fabricated cve citation", func(m *Model) {
			m.Appendix.References = append(m.Appendix.References, Citation{
				ID: "cve:CVE-2099-0001", Kind: "cve", Title: "fake", CVEID: "CVE-2099-0001", Trust: "untrusted",
			})
		}},
		{"javascript citation url", func(m *Model) {
			m.Appendix.References = append(m.Appendix.References, Citation{
				ID: "kb:CVE-2021-41773:src-nvd", Kind: "kb_source", Title: "bad", URL: "javascript:alert(1)",
			})
		}},
		{"fabricated recon citation", func(m *Model) {
			m.Recon[0].CitationIDs = append(m.Recon[0].CitationIDs, "kb:CVE-2021-41773:missing")
		}},
		{"wrong version", func(m *Model) { m.Version = 99 }},
		{"missing generated_at", func(m *Model) { m.GeneratedAt = time.Time{} }},
		{"control char in title", func(m *Model) { m.VerifiedFindings[0].Title = "bad\x00title" }},
		{"bidi format char in summary", func(m *Model) { m.VerifiedFindings[0].Summary = "bad\u202esummary" }},
		{"oversized title", func(m *Model) { m.VerifiedFindings[0].Title = strings.Repeat("x", MaxTitleRunes+1) }},
		{"oversized summary", func(m *Model) { m.VerifiedFindings[0].Summary = strings.Repeat("x", MaxSummaryRunes+1) }},
		{"persistence inconsistent empty", func(m *Model) {
			m.PersistenceNotPerformed = false
			m.PersistenceTimeline = nil
		}},
		{"persistence inconsistent populated", func(m *Model) {
			m.PersistenceNotPerformed = true
			m.PersistenceTimeline = []ActionRecord{{EventSeq: 1, Kind: "persistence"}}
		}},
		{"too many recon items", func(m *Model) {
			for i := len(m.Recon); i <= MaxReconItems; i++ {
				m.Recon = append(m.Recon, ReconItem{Asset: "x"})
			}
		}},
		{"unknown evidence kind", func(m *Model) {
			m.VerifiedFindings[0].Evidence = append(m.VerifiedFindings[0].Evidence, EvidenceRef{Kind: "made_up", ID: "x"})
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := cloneModel(t, base)
			tc.mutate(m)
			errs := ValidateModel(m, l)
			require.NotEmpty(t, errs, "expected validation errors for %s", tc.name)
		})
	}

	// Recon verified CVE candidate test fixup (avoid tricky closure goto).
	t.Run("verified cve candidate recon", func(t *testing.T) {
		m := cloneModel(t, base)
		found := false
		for i := range m.Recon {
			if m.Recon[i].CVEID != "" {
				m.Recon[i].Verified = true
				found = true
				break
			}
		}
		require.True(t, found)
		require.NotEmpty(t, ValidateModel(m, l))
	})
}

func TestValidateModelRunMismatchWithLedger(t *testing.T) {
	f := newFixture(t)
	m := f.build()
	l := f.ledger()
	l.RunID = "other-run"
	require.NotEmpty(t, ValidateModel(m, *l))
}

func TestValidateMarkdownAcceptsRenderedAndRejectsTampering(t *testing.T) {
	f := newFixture(t)
	m := f.build()
	md, err := RenderMarkdown(m, "en")
	require.NoError(t, err)
	require.Empty(t, ValidateMarkdown(md, m, "en"))
	require.NotEmpty(t, ValidateMarkdown(md, m, "fr"))

	tests := []struct {
		name   string
		mutate func(s string) string
	}{
		{"missing heading", func(s string) string {
			return strings.Replace(s, "## Appendix\n", "", 1)
		}},
		{"reordered headings", func(s string) string {
			idxFindings := strings.Index(s, "## Findings\n")
			idxExploit := strings.Index(s, "## Exploitation Results\n")
			require.Greater(t, idxExploit, idxFindings)
			// swap heading lines only
			s = strings.Replace(s, "## Findings\n", "## TEMP\n", 1)
			s = strings.Replace(s, "## Exploitation Results\n", "## Findings\n", 1)
			s = strings.Replace(s, "## TEMP\n", "## Exploitation Results\n", 1)
			return s
		}},
		{"extra top-level heading", func(s string) string {
			return strings.Replace(s, "## Findings\n", "## Findings\n\n## Injected\n", 1)
		}},
		{"missing not performed phrase", func(s string) string {
			return strings.ReplaceAll(s, "not performed", "none")
		}},
		{"unverified finding in main findings", func(s string) string {
			return strings.Replace(s, "## Findings\n", "## Findings\n\n- Case Item ID: `"+fxUnverifiedID+"`\n", 1)
		}},
		{"rejected finding in main findings", func(s string) string {
			return strings.Replace(s, "## Findings\n", "## Findings\n\n- Case Item ID: `"+fxRejectedID+"`\n", 1)
		}},
		{"unverified missing from appendix", func(s string) string {
			return strings.ReplaceAll(s, fxUnverifiedID, "removed-id")
		}},
		{"javascript link", func(s string) string {
			return s + "\n[x](javascript:alert(1))\n"
		}},
		{"raw html script", func(s string) string {
			return s + "\n<script>alert(1)</script>\n"
		}},
		{"raw html img", func(s string) string {
			return s + "\n<img src=x onerror=alert(1)>\n"
		}},
		{"control character", func(s string) string {
			return s + "\nbad\x00line\n"
		}},
		{"unknown artifact id label", func(s string) string {
			return s + "\n- Artifact ID: `fake-artifact`\n"
		}},
		{"unknown case item id label", func(s string) string {
			return s + "\n- Case Item ID: `fake-case`\n"
		}},
		{"unknown uuid", func(s string) string {
			return s + "\nsee 99999999-0000-0000-0000-000000000000\n"
		}},
		{"fabricated citation url in markdown", func(s string) string {
			return strings.ReplaceAll(s, "https://nvd.nist.gov/vuln/detail/CVE-2021-41773", "https://evil.example/favicon.ico")
		}},
		{"fabricated event seq in markdown", func(s string) string {
			return strings.Replace(s, "event_seq: 2", "event_seq: 999999", 1)
		}},
		{"missing mermaid block", func(s string) string {
			return strings.Replace(s, "```mermaid", "```text", 1)
		}},
		{"oversized markdown", func(s string) string {
			return s + strings.Repeat("a", MaxMarkdownBytes+1)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			bad := tc.mutate(md)
			require.NotEmpty(t, ValidateMarkdown(bad, m, "en"), "expected rejection for %s", tc.name)
		})
	}
	// Missing heading with empty markdown.
	require.NotEmpty(t, ValidateMarkdown("", m, "en"))
}

func TestValidateMarkdownPersistencePopulatedSection(t *testing.T) {
	f := newFixture(t)
	f.appendEvent("evasion.log_cleared", domain.EventActorTool, "exploit", "node-verify", map[string]any{
		"summary": "cleared auth logs", "attack_technique": "T1070.002", "cleanup": "restored log",
	})
	m := f.build()
	require.False(t, m.PersistenceNotPerformed)
	md, err := RenderMarkdown(m, "en")
	require.NoError(t, err)
	require.Empty(t, ValidateMarkdown(md, m, "en"))
	// For a populated timeline the not-performed phrase is not required.
	secs := splitSections(t, md, "en")
	require.NotContains(t, secs["Persistence & Evasion Timeline"], "not performed")
	require.Contains(t, secs["Persistence & Evasion Timeline"], "T1070.002")
}
