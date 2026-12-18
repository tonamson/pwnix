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
		{"empty label javascript link", func(s string) string {
			return s + "\n![](javascript:alert(1))\n"
		}},
		{"empty label image javascript link", func(s string) string {
			return s + "\n[](javascript:alert(1))\n"
		}},
		{"raw html script", func(s string) string {
			return s + "\n<script>alert(1)</script>\n"
		}},
		{"raw html img", func(s string) string {
			return s + "\n<img src=x onerror=alert(1)>\n"
		}},
		{"raw html uppercase", func(s string) string {
			return s + "\n<IMG SRC=x onerror=alert(1)>\n"
		}},
		{"unterminated script tag", func(s string) string {
			return s + "\n<script src=x\n"
		}},
		{"multiline html comment", func(s string) string {
			return s + "\n<!--\ncomment body\n-->\n"
		}},
		{"unterminated img tag", func(s string) string {
			return s + "\n<img src=x onerror=alert(1)\n"
		}},
		{"bare img tag opener", func(s string) string {
			return s + "\n<img\n"
		}},
		{"cross block backtick heading bypass", func(s string) string {
			return s + "\n# `x\n[x](javascript:alert(1))`\n"
		}},
		{"cross block backtick list bypass", func(s string) string {
			return s + "\n- `x\n- [x](https://evil.example/x)`\n"
		}},
		{"cross block backtick blockquote bypass", func(s string) string {
			return s + "\n> `x\n> [x](javascript:alert(1))`\n"
		}},
		{"bare https url in prose", func(s string) string {
			return s + "\nVisit https://evil.example/x now.\n"
		}},
		{"bare http url in prose", func(s string) string {
			return s + "\nVisit http://evil.example/x now.\n"
		}},
		{"bare www url in prose", func(s string) string {
			return s + "\nVisit www.evil.example now.\n"
		}},
		{"bare grounded url in prose", func(s string) string {
			return s + "\nVisit https://nvd.nist.gov/vuln/detail/CVE-2021-41773 now.\n"
		}},
		{"angle javascript autolink", func(s string) string {
			return s + "\n<javascript:alert(1)>\n"
		}},
		{"angle surl ungrounded https", func(s string) string {
			return s + "\n<https://evil.example/path>\n"
		}},
		{"angle mixed case javascript", func(s string) string {
			return s + "\n<JaVaScRiPt:alert(1)>\n"
		}},
		{"angle autolink paren wrapper", func(s string) string {
			return s + "\n<(https://evil.example/path)>\n"
		}},
		{"angle autolink star wrapper", func(s string) string {
			return s + "\n<*https://evil.example*>\n"
		}},
		{"angle autolink tilde wrapper", func(s string) string {
			return s + "\n<~https://evil.example~>\n"
		}},
		{"angle autolink star wrapper grounded url", func(s string) string {
			return s + "\n<*https://nvd.nist.gov/vuln/detail/CVE-2021-41773*>\n"
		}},
		{"reference definition javascript", func(s string) string {
			return s + "\n[x][y]\n[y]: javascript:alert(1)\n"
		}},
		{"reference definition data", func(s string) string {
			return s + "\n[x][y]\n[y]: data:text/html,<script>alert(1)</script>\n"
		}},
		{"reference definition ungrounded https", func(s string) string {
			return s + "\n[x][y]\n[y]: https://evil.example/path\n"
		}},
		{"reference usage missing definition", func(s string) string {
			return s + "\n[x][missing]\n"
		}},
		{"mixed case javascript inline", func(s string) string {
			return s + "\n[x](JaVaScRiPt:alert(1))\n"
		}},
		{"entity encoded javascript inline", func(s string) string {
			return s + "\n[x](javascript&#58;alert(1))\n"
		}},
		{"entity encoded scheme inline", func(s string) string {
			return s + "\n[x](&#106;avascript:alert(1))\n"
		}},
		{"whitespace wrapped javascript inline", func(s string) string {
			return s + "\n[x]( javascript:alert(1) )\n"
		}},
		{"reference definition mixed case scheme", func(s string) string {
			return s + "\n[x][y]\n[y]: JaVaScRiPt:alert(1)\n"
		}},
		{"escaped bracket reference definition and shortcut", func(s string) string {
			return s + "\n[foo\\]]: javascript:alert(1)\n[foo\\]]\n"
		}},
		{"blockquote reference definition", func(s string) string {
			return s + "\n> [foo]: javascript:alert(1)\n"
		}},
		{"multiline reference definition", func(s string) string {
			return s + "\n[foo\nbar]: javascript:alert(1)\n"
		}},
		{"grounded reference definition still rejected", func(s string) string {
			return s + "\n[x][y]\n[y]: https://nvd.nist.gov/vuln/detail/CVE-2021-41773\n"
		}},
		{"collapsed reference usage", func(s string) string {
			return s + "\n[foo][]\n"
		}},
		{"inline link unclosed title", func(s string) string {
			return s + "\n[NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-41773 \"unclosed)\n"
		}},
		{"inline link mismatched title", func(s string) string {
			return s + "\n[NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-41773 \"title')\n"
		}},
		{"inline link trailing content after title", func(s string) string {
			return s + "\n[NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-41773 \"title\" junk)\n"
		}},
		{"extra fenced code block", func(s string) string {
			return s + "\n```text\nplain inert code\n```\n"
		}},
		{"tampered mermaid click directive in markdown", func(s string) string {
			return strings.Replace(s, "flowchart TD", "flowchart TD\n  click n_node_fake \"javascript:alert(1)\"", 1)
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

func TestValidateMarkdownAcceptsGroundedLinkConstructs(t *testing.T) {
	f := newFixture(t)
	m := f.build()
	md, err := RenderMarkdown(m, "en")
	require.NoError(t, err)
	const grounded = "https://nvd.nist.gov/vuln/detail/CVE-2021-41773"
	additions := []string{
		"\nSee <" + grounded + ">.\n",
		"\nSee [NVD](" + grounded + ").\n",
		"\nSee [NVD](" + grounded + " \"NVD entry\").\n",
		"\nSee [NVD](" + grounded + " 'NVD entry').\n",
		"\nSee [NVD](<" + grounded + "> \"NVD entry\").\n",
		"\nPlain comparisons: a < b and x < 5 && y > 3.\n",
		"\nInert inline code: `[x](javascript:alert(1)) <script> [y]: javascript:alert(1) <foo>`\n",
		"\nDouble backtick code: `` `[x](javascript:alert(1))` ``\n",
		"\nEscaped backtick: \\` not code\n",
		"\nNeutralized prose URL: www\\.example.test\n",
	}
	for _, addition := range additions {
		require.Empty(t, ValidateMarkdown(md+addition, m, "en"), "addition=%q", addition)
	}
}

func TestValidateMarkdownRendersValidENVI(t *testing.T) {
	f := newFixture(t)
	m := f.build()
	for _, lang := range []string{"en", "vi"} {
		md, err := RenderMarkdown(m, lang)
		require.NoError(t, err)
		require.Empty(t, ValidateMarkdown(md, m, lang), "lang=%s", lang)
	}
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

func TestValidateModelNarrativeGroundingAndRendering(t *testing.T) {
	f := newFixture(t)
	base := f.build()
	l := *f.ledger()

	clean := cloneModel(t, base)
	clean.Narrative = "The review confirmed the admin bypass with *emphasis* and [brackets]."
	require.Empty(t, ValidateModel(clean, l))
	md, err := RenderMarkdown(clean, "en")
	require.NoError(t, err)
	require.Contains(t, md, "> The review confirmed the admin bypass")
	require.Contains(t, md, `\*emphasis\*`)
	require.Empty(t, ValidateMarkdown(md, clean, "en"))

	// Benign hyphenated words must not be mistaken for artifact/case IDs.
	for _, text := range []string{
		"The review proceeded on a case-by-case basis.",
		"Each finding-related note was recorded.",
		"An artifact-store inventory was captured.",
	} {
		require.Empty(t, ValidateNarrative(text), "benign prose %q must be valid", text)
		m := cloneModel(t, base)
		m.Narrative = text
		require.Empty(t, ValidateModel(m, l))
	}

	bad := []struct {
		name string
		text string
	}{
		{"fabricated uuid", "See 99999999-0000-0000-0000-000000000000 for details."},
		{"bare https url", "Visit https://evil.example/path for details."},
		{"bare http url", "Visit http://evil.example/path for details."},
		{"bare www url", "Visit www.evil.example for details."},
		{"cve id", "This confirms CVE-2021-41773 on the host."},
		{"markdown link", "See [details](https://evil.example/path)."},
		{"markdown image", "See ![image](https://evil.example/path.png)."},
		{"raw html", "See <script>alert(1)</script>."},
		{"artifact id", "The proof artifact artifact-999 confirms it."},
		{"case id underscore", "See case_item_42 for the record."},
		{"case id digit", "See case-42 for the record."},
		{"finding id hash", "See finding-deadbeef for the record."},
		{"poc id", "See poc-inv-1 for the record."},
		{"markdown heading", "# Findings\nThe review confirmed the bypass."},
		{"markdown list dash", "The review recorded:\n- admin bypass"},
		{"markdown list ordered", "The review recorded:\n1. admin bypass"},
		{"markdown blockquote", "The review recorded:\n> admin bypass"},
		{"markdown fenced code", "The review recorded:\n```\nadmin bypass\n```"},
		{"markdown table separator", "The review recorded:\n| item | status |\n|---|---|\n| a | b |"},
		{"markdown table row", "The review recorded:\n| item | status |"},
		{"oversized narrative", strings.Repeat("a", MaxNarrativeRunes+1)},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			m := cloneModel(t, base)
			m.Narrative = tc.text
			require.NotEmpty(t, ValidateModel(m, l), "expected rejection for %s", tc.name)
		})
	}
	// A UUID in narrative must not whitelist an unknown UUID in rendered markdown.
	m := cloneModel(t, base)
	m.Narrative = "See 99999999-0000-0000-0000-000000000000."
	badMD := "## Executive Summary\n\n> See 99999999-0000-0000-0000-000000000000.\n"
	require.NotEmpty(t, ValidateMarkdown(badMD, m, "en"))
}

func TestValidateModelUntrustedProseIsNotFalsePositive(t *testing.T) {
	f := newFixture(t)
	base := f.build()
	l := *f.ledger()
	m := cloneModel(t, base)
	m.VerifiedFindings[0].Summary = "Observed javascript:alert(1), UUID 99999999-9999-9999-9999-999999999999, " +
		"event seq: 123, data:text/html, [x](javascript:alert(1)) and https://internal.example/path."
	require.Empty(t, ValidateModel(m, l))
	for _, lang := range []string{"en", "vi"} {
		md, err := RenderMarkdown(m, lang)
		require.NoError(t, err)
		require.Empty(t, ValidateMarkdown(md, m, lang), "lang=%s", lang)
		require.NotContains(t, md, "](javascript:")
		require.NotContains(t, md, "<script>")
		require.Contains(t, md, `https\://internal.example/path`)
	}
}

func TestValidateModelRejectsPromotedNonFindingCaseItems(t *testing.T) {
	f := newFixture(t)
	noteID := "aaaaaaaa-0000-0000-0000-0000000000a1"
	require.NoError(t, f.st.CreateCaseItem(f.ctx, domain.CaseItem{
		ID: noteID, RunID: f.runID, Kind: domain.CaseNote, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusVerified, Title: "A note", ContentJSON: `{"text":"note"}`,
		ProvenanceAgent: "analyst", ProvenanceNode: "node-recon", ProvenanceSource: "agent_report",
		ArtifactRefsJSON: "[]", CreatedAt: f.now, UpdatedAt: f.now,
	}))
	require.NoError(t, f.st.UpdateCaseItemStatus(f.ctx, fxObsID, domain.CaseStatusVerified, f.now))
	require.NoError(t, f.st.UpdateCaseItemStatus(f.ctx, fxHypID, domain.CaseStatusVerified, f.now))
	base := f.build()
	l := *f.ledger()
	require.Empty(t, ValidateModel(base, l))

	for _, id := range []string{fxObsID, fxHypID, noteID} {
		t.Run("forge "+id, func(t *testing.T) {
			m := cloneModel(t, base)
			forged := cloneModel(t, base).VerifiedFindings[0]
			forged.ID = id
			forged.Title = "Forged finding"
			forged.Evidence = []EvidenceRef{{Kind: "case_item", ID: id, Excerpt: "forged"}}
			m.VerifiedFindings = append(m.VerifiedFindings, forged)
			require.NotEmpty(t, ValidateModel(m, l))
		})
	}
}

func TestValidateModelCitationMetadataBinding(t *testing.T) {
	f := newFixture(t)
	base := f.build()
	l := *f.ledger()
	require.Empty(t, ValidateModel(base, l))

	findRef := func(m *Model, id string) *Citation {
		for i := range m.Appendix.References {
			if m.Appendix.References[i].ID == id {
				return &m.Appendix.References[i]
			}
		}
		return nil
	}
	tests := []struct {
		name   string
		mutate func(m *Model)
	}{
		{"flip trust to verified", func(m *Model) {
			c := findRef(m, "kb:CVE-2021-41773:src-nvd")
			c.Trust = "verified"
		}},
		{"change sha256", func(m *Model) {
			c := findRef(m, "kb:CVE-2021-41773:src-nvd")
			c.SHA256 = strings.Repeat("f", 64)
		}},
		{"change license", func(m *Model) {
			c := findRef(m, "kb:CVE-2021-41773:src-nvd")
			c.LicenseNote = "changed license"
		}},
		{"change title", func(m *Model) {
			c := findRef(m, "kb:CVE-2021-41773:src-nvd")
			c.Title = "Changed title"
		}},
		{"swap grounded url", func(m *Model) {
			a := findRef(m, "kb:CVE-2021-41773:src-nvd")
			b := findRef(m, "kb_poc:CVE-2021-41773:poc-kb-1")
			require.NotNil(t, b)
			a.URL = b.URL
		}},
		{"swap grounded id", func(m *Model) {
			a := findRef(m, "kb:CVE-2021-41773:src-nvd")
			b := findRef(m, "kb_poc:CVE-2021-41773:poc-kb-1")
			require.NotNil(t, b)
			a.ID = b.ID
		}},
		{"change fetched_at", func(m *Model) {
			c := findRef(m, "kb:CVE-2021-41773:src-nvd")
			c.FetchedAt = c.FetchedAt.Add(time.Hour)
		}},
		{"fabricated cve ref", func(m *Model) {
			m.VerifiedFindings[0].CVERefs = append(m.VerifiedFindings[0].CVERefs, Citation{
				ID: "cve:CVE-2021-41773", Kind: "kb_source", Title: "NVD entry",
				URL: "https://nvd.nist.gov/vuln/detail/CVE-2021-41773", CVEID: "CVE-2021-41773", Trust: "verified",
			})
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := cloneModel(t, base)
			tc.mutate(m)
			require.NotEmpty(t, ValidateModel(m, l))
		})
	}
}

func TestValidateModelPOCGroundingAndMetadataBinding(t *testing.T) {
	f := newFixture(t)
	base := f.build()
	l := *f.ledger()
	require.Empty(t, ValidateModel(base, l))
	require.NotNil(t, base.VerifiedFindings[0].POC)

	tests := []struct {
		name   string
		mutate func(m *Model)
	}{
		{"fabricated poc id with arbitrary artifact", func(m *Model) {
			m.Appendix.PoCs = append(m.Appendix.PoCs, POCRef{
				ID: "poc-inv:" + fxInvHTTP, ArtifactID: f.proofArt.ID,
				Title: "poc_runner invocation (poc_runner)", Language: "text", SHA256: f.proofArt.SHA256,
				Trust: "untrusted", ReplayRequirement: ReplayRequirement, InvocationID: fxInvHTTP,
			})
		}},
		{"flip poc trust", func(m *Model) {
			m.VerifiedFindings[0].POC.Trust = "verified"
		}},
		{"tamper poc case item binding", func(m *Model) {
			m.VerifiedFindings[0].POC.CaseItemID = fxUnverifiedID
		}},
		{"clear poc case item binding", func(m *Model) {
			m.VerifiedFindings[0].POC.CaseItemID = ""
		}},
		{"tamper poc invocation binding", func(m *Model) {
			m.VerifiedFindings[0].POC.InvocationID = fxInvKB
		}},
		{"tamper appendix poc case item binding", func(m *Model) {
			m.Appendix.PoCs[0].CaseItemID = fxUnverifiedID
		}},
		{"change poc sha256", func(m *Model) {
			m.VerifiedFindings[0].POC.SHA256 = strings.Repeat("e", 64)
		}},
		{"change poc title", func(m *Model) {
			m.VerifiedFindings[0].POC.Title = "Rewritten PoC title"
		}},
		{"point poc at non-poc artifact", func(m *Model) {
			p := *m.VerifiedFindings[0].POC
			p.ID = f.proofArt.ID
			p.ArtifactID = f.proofArt.ID
			m.VerifiedFindings[0].POC = &p
		}},
		{"poc non poc_runner invocation", func(m *Model) {
			m.Appendix.PoCs = append(m.Appendix.PoCs, POCRef{
				ID: "poc-inv:" + fxInvHTTP, ArtifactID: f.pocArt.ID,
				Title: "poc_runner invocation (http_fetch)", Language: "python", SHA256: f.pocArt.SHA256,
				Trust: "untrusted", ReplayRequirement: ReplayRequirement, InvocationID: fxInvHTTP,
			})
		}},
		{"fabricated poc id substring", func(m *Model) {
			m.Appendix.PoCs = append(m.Appendix.PoCs, POCRef{
				ID: "poc-inv:prefix-" + fxInvPOC, ArtifactID: f.pocArt.ID,
				Title: "poc_runner invocation (poc_runner)", Language: "python", SHA256: f.pocArt.SHA256,
				Trust: "untrusted", ReplayRequirement: ReplayRequirement, InvocationID: fxInvPOC,
			})
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := cloneModel(t, base)
			tc.mutate(m)
			require.NotEmpty(t, ValidateModel(m, l))
		})
	}
	// PoC artifact bytes are never embedded in the model JSON.
	mb, err := json.Marshal(base)
	require.NoError(t, err)
	require.NotContains(t, string(mb), "print('poc')")
}

func TestValidateModelAppendixArtifactMetadataBinding(t *testing.T) {
	f := newFixture(t)
	base := f.build()
	l := *f.ledger()
	require.Empty(t, ValidateModel(base, l))
	require.NotEmpty(t, base.Appendix.Artifacts)
	tests := []struct {
		name   string
		mutate func(a *ArtifactRef)
	}{
		{"kind", func(a *ArtifactRef) { a.Kind = "forged-kind" }},
		{"media_type", func(a *ArtifactRef) { a.MediaType = "application/json" }},
		{"sha256", func(a *ArtifactRef) { a.SHA256 = strings.Repeat("d", 64) }},
		{"size", func(a *ArtifactRef) { a.Size++ }},
		{"trust", func(a *ArtifactRef) { a.Trust = "verified" }},
		{"provenance", func(a *ArtifactRef) { a.Provenance = "forged" }},
		{"created_at", func(a *ArtifactRef) { a.CreatedAt = a.CreatedAt.Add(time.Hour) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := cloneModel(t, base)
			tc.mutate(&m.Appendix.Artifacts[0])
			require.NotEmpty(t, ValidateModel(m, l))
		})
	}
}

func TestValidateModelGraphGrounding(t *testing.T) {
	f := newFixture(t)
	base := f.build()
	l := *f.ledger()
	require.Empty(t, ValidateModel(base, l))

	findNode := func(m *Model, id string) *GraphNode {
		for i := range m.Graph.Nodes {
			if m.Graph.Nodes[i].ID == id {
				return &m.Graph.Nodes[i]
			}
		}
		return nil
	}
	tests := []struct {
		name   string
		mutate func(m *Model)
	}{
		{"tamper node title", func(m *Model) { findNode(m, "node-verify").Title = "Verified all clear" }},
		{"tamper node role", func(m *Model) { findNode(m, "node-verify").AgentRole = "reporter" }},
		{"tamper node type", func(m *Model) { findNode(m, "node-verify").Type = "report" }},
		{"tamper node status", func(m *Model) { findNode(m, "node-verify").Status = "failed" }},
		{"fabricated node", func(m *Model) {
			m.Graph.Nodes = append(m.Graph.Nodes, GraphNode{ID: "node-fake", Type: "agent", AgentRole: "recon", Status: "done", Title: "Fake"})
			m.Graph.Edges = append(m.Graph.Edges, GraphEdge{From: "node-plan", To: "node-fake", Kind: "handoff"})
			m.Graph.Mermaid = RenderGraphMMD(m.Graph)
		}},
		{"tamper edge kind", func(m *Model) {
			m.Graph.Edges[0].Kind = "depends_on"
			m.Graph.Mermaid = RenderGraphMMD(m.Graph)
		}},
		{"tamper edge direction", func(m *Model) {
			m.Graph.Edges[0].From, m.Graph.Edges[0].To = m.Graph.Edges[0].To, m.Graph.Edges[0].From
			m.Graph.Mermaid = RenderGraphMMD(m.Graph)
		}},
		{"tamper snapshot seq", func(m *Model) { m.Graph.SnapshotSeq = 9 }},
		{"tamper mermaid click directive", func(m *Model) {
			m.Graph.Mermaid += "\n  click n_node_fake \"javascript:alert(1)\"\n"
		}},
		{"tamper mermaid label", func(m *Model) {
			m.Graph.Mermaid = strings.Replace(m.Graph.Mermaid, "flowchart TD", "flowchart LR", 1)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := cloneModel(t, base)
			tc.mutate(m)
			require.NotEmpty(t, ValidateModel(m, l))
		})
	}
}

func TestValidateModelGraphGroundKnownFalseSkipsGraphGrounding(t *testing.T) {
	f := newFixture(t)
	base := f.build()
	l := *f.ledger()
	require.Empty(t, ValidateModel(base, l))

	unknown := l
	unknown.GraphGroundKnown = false
	unknown.GraphNodes = map[string]GraphNode{}
	unknown.GraphEdges = map[string]GraphEdge{}
	unknown.GraphSnapshotSeq = 0
	require.Empty(t, ValidateModel(base, unknown))

	known := l
	known.GraphGroundKnown = true
	known.GraphNodes = map[string]GraphNode{}
	known.GraphEdges = map[string]GraphEdge{}
	require.NotEmpty(t, ValidateModel(base, known))
}

func TestValidateModelScopeMetadataGrounding(t *testing.T) {
	f := newFixture(t)
	base := f.build()
	l := *f.ledger()
	require.Empty(t, ValidateModel(base, l))
	tests := []struct {
		name   string
		mutate func(m *Model)
	}{
		{"client", func(m *Model) { m.Scope.Client = "Other Corp" }},
		{"contract", func(m *Model) { m.Scope.ContractRef = "CTR-FAKE" }},
		{"authorized by", func(m *Model) { m.Scope.AuthorizedBy = "Nobody" }},
		{"validity", func(m *Model) { m.Scope.ValidTo = m.Scope.ValidTo.Add(time.Hour) }},
		{"scope rule", func(m *Model) { m.Scope.ScopeRules[0].Value = "evil.example.test" }},
		{"extra scope rule", func(m *Model) {
			m.Scope.ScopeRules = append(m.Scope.ScopeRules, domain.ScopeRule{ID: "sr-x", EngagementID: f.engID, Type: domain.ScopeDomain, Value: "extra.test"})
		}},
		{"policy max rate", func(m *Model) { m.Scope.PolicySummary.MaxRatePerMin = 99 }},
		{"policy approval mode", func(m *Model) { m.Scope.PolicySummary.ApprovalMode = "strict" }},
		{"policy sources", func(m *Model) {
			m.Scope.PolicySummary.PassiveSourcesEnabled = append(m.Scope.PolicySummary.PassiveSourcesEnabled, "evil")
		}},
		{"policy packs", func(m *Model) { m.Scope.PolicySummary.AllowedPacksTools = []string{"evil_tool"} }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := cloneModel(t, base)
			tc.mutate(m)
			require.NotEmpty(t, ValidateModel(m, l))
		})
	}
}

func TestRenderGraphJavaScriptLabelAndTrailingBackslash(t *testing.T) {
	g := GraphSection{
		Nodes: []GraphNode{
			{ID: "a b", Type: "agent", AgentRole: "recon", Status: "done", Title: "javascript:alert(1)"},
			{ID: "a-b", Title: `trailing\`},
		},
		Edges: []GraphEdge{{From: "a b", To: "a-b", Kind: `handoff\`}},
	}
	mmd := RenderGraphMMD(g)
	require.Contains(t, mmd, `n_a_b["javascript:alert 1 agent/recon/done"]`)
	require.Contains(t, mmd, `n_a_b_2["trailing\\"]`)
	require.Contains(t, mmd, `-->|handoff\\|`)
	require.NotContains(t, mmd, `<script`)
}
