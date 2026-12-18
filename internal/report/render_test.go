package report

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func splitSections(t *testing.T, md, lang string) map[string]string {
	t.Helper()
	headings := SectionHeadings(lang)
	lines := strings.Split(md, "\n")
	out := map[string]string{}
	cur := ""
	for _, line := range lines {
		if strings.HasPrefix(line, "## ") {
			cur = strings.TrimPrefix(line, "## ")
			out[cur] = ""
			continue
		}
		if cur != "" {
			out[cur] += line + "\n"
		}
	}
	for _, h := range headings {
		require.Contains(t, out, h)
	}
	return out
}

func headingOrder(md string) []string {
	out := []string{}
	for _, line := range strings.Split(md, "\n") {
		if strings.HasPrefix(line, "## ") {
			out = append(out, strings.TrimPrefix(line, "## "))
		}
	}
	return out
}

func TestSectionHeadingsMandatoryOrder(t *testing.T) {
	en := SectionHeadings("en")
	require.Equal(t, []string{
		"Executive Summary",
		"Scope & Authorization",
		"Recon & Attack Surface",
		"Findings",
		"Exploitation Results",
		"Persistence & Evasion Timeline",
		"Impact, Remediation & Detection",
		"Attack Graph Snapshot",
		"Appendix",
	}, en)
	vi := SectionHeadings("vi")
	require.Len(t, vi, 9)
	require.Equal(t, []string{
		"Tóm tắt điều hành",
		"Phạm vi & Ủy quyền",
		"Trinh sát & Bề mặt tấn công",
		"Phát hiện",
		"Kết quả khai thác",
		"Dòng thời gian Duy trì & Ẩn tránh",
		"Tác động, Khắc phục & Phát hiện",
		"Ảnh chụp Đồ thị Tấn công",
		"Phụ lục",
	}, vi)
	require.Nil(t, SectionHeadings("fr"))
}

func TestRenderMarkdownENAndVIGatingEscapingAndValidation(t *testing.T) {
	f := newFixture(t)
	m := f.build()
	for _, lang := range []string{"en", "vi"} {
		md, err := RenderMarkdown(m, lang)
		require.NoError(t, err)
		require.Equal(t, SectionHeadings(lang), headingOrder(md))
		require.Contains(t, md, "not performed")
		require.Contains(t, md, "```mermaid")
		require.Contains(t, md, "flowchart TD")

		secs := splitSections(t, md, lang)
		// Verified finding only in main Findings (and impact section).
		findingsSec := secs[SectionHeadings(lang)[3]]
		require.Contains(t, findingsSec, fxVerifiedID)
		require.Contains(t, findingsSec, "Admin panel")
		require.NotContains(t, md[:strings.Index(md, "## "+SectionHeadings(lang)[8])], fxUnverifiedID)
		require.NotContains(t, md[:strings.Index(md, "## "+SectionHeadings(lang)[8])], fxRejectedID)
		appendixSec := secs[SectionHeadings(lang)[8]]
		require.Contains(t, appendixSec, fxUnverifiedID)
		require.Contains(t, appendixSec, fxRejectedID)
		if lang == "en" {
			require.Contains(t, appendixSec, "Unverified Findings")
			require.Contains(t, appendixSec, "Rejected Findings")
		} else {
			require.Contains(t, appendixSec, "Phát hiện chưa xác minh")
			require.Contains(t, appendixSec, "Phát hiện bị từ chối")
		}
		// Persistence section says not performed.
		require.Contains(t, secs[SectionHeadings(lang)[5]], "not performed")
		// Graph section has fenced mermaid.
		graphSec := secs[SectionHeadings(lang)[7]]
		require.Contains(t, graphSec, "```mermaid")
		require.Contains(t, graphSec, "flowchart TD")
		// No raw HTML / unescaped untrusted markup.
		require.NotContains(t, md, "<script>")
		require.NotContains(t, md, "<b>")
		require.Contains(t, md, "&lt;script&gt;")
		require.Contains(t, md, "&lt;b&gt;")
		// Markdown table pipe escaped.
		require.Contains(t, md, `\|`)
		// No secret.
		require.NotContains(t, md, fxFakeSecret)

		// Validator accepts both languages.
		require.Empty(t, ValidateMarkdown(md, m, lang), "lang=%s md=%s", lang, md)
		// Deterministic rendering.
		md2, err := RenderMarkdown(m, lang)
		require.NoError(t, err)
		require.Equal(t, md, md2)
	}

	// Invalid language / nil model errors.
	_, err := RenderMarkdown(m, "fr")
	require.Error(t, err)
	_, err = RenderMarkdown(nil, "en")
	require.Error(t, err)
}

func TestRenderMarkdownNoPersistenceLocalizedVINote(t *testing.T) {
	f := newFixture(t)
	m := f.build()
	require.True(t, m.PersistenceNotPerformed)
	vi, err := RenderMarkdown(m, "vi")
	require.NoError(t, err)
	secs := splitSections(t, vi, "vi")
	sec := secs[SectionHeadings("vi")[5]]
	require.Contains(t, sec, "not performed")
	require.Contains(t, sec, "Không có hành động duy trì")
	require.Empty(t, ValidateMarkdown(vi, m, "vi"))
}

func TestRenderMarkdownCapsLargeContent(t *testing.T) {
	f := newFixture(t)
	m := f.build()
	// Replace with many verified findings/unverified to check output bounded.
	base := m.VerifiedFindings[0]
	m.VerifiedFindings = nil
	for i := 0; i < MaxFindingsPerBucket; i++ {
		cp := base
		cp.ID = "aaaaaaaa-0000-0000-0000-0000000000" + twoDigits(i)
		cp.Title = strings.Repeat("t", MaxTitleRunes)
		cp.Summary = strings.Repeat("s", MaxSummaryRunes)
		cp.Impact = strings.Repeat("i", MaxImpactRunes)
		cp.Remediation = strings.Repeat("r", MaxImpactRunes)
		m.VerifiedFindings = append(m.VerifiedFindings, cp)
	}
	m.ImpactRemediation = append([]Finding(nil), m.VerifiedFindings...)
	md, err := RenderMarkdown(m, "en")
	require.NoError(t, err)
	require.LessOrEqual(t, len(md), MaxMarkdownBytes)
	// Validator may flag IDs not in fixture ledger; check markdown structure/size only.
	require.Len(t, headingOrder(md), 9)
}

func TestRenderGraphMMDAndJSON(t *testing.T) {
	g := GraphSection{
		SnapshotSeq: 3,
		Nodes: []GraphNode{
			{ID: "report", Type: "report", AgentRole: "reporter", Status: "done", Title: `Report "quoted" <script>`},
			{ID: "plan", Type: "plan", AgentRole: "planner", Status: "done", Title: "Plan\nline"},
			{ID: "agent 1", Type: "agent", AgentRole: "verifier", Status: "done", Title: "Verify | check [x] `y`"},
		},
		Edges: []GraphEdge{
			{From: "plan", To: "agent 1", Kind: "handoff"},
			{From: "agent 1", To: "report", Kind: "evidence"},
			{From: "plan", To: "missing", Kind: "depends_on"},
		},
	}
	mmd := RenderGraphMMD(g)
	require.Contains(t, mmd, "flowchart TD")
	require.Contains(t, mmd, `n_plan["Plan line plan/planner/done"]`)
	require.Contains(t, mmd, "n_agent_1[")
	require.NotContains(t, mmd, "<script>")
	require.NotContains(t, mmd, "missing")
	require.Contains(t, mmd, "|handoff|")
	// Deterministic regardless of input order.
	g2 := g
	g2.Nodes = []GraphNode{g.Nodes[2], g.Nodes[0], g.Nodes[1]}
	require.Equal(t, mmd, RenderGraphMMD(g2))

	js, err := RenderGraphJSON(g)
	require.NoError(t, err)
	require.Contains(t, string(js), `"snapshot_seq": 3`)
	require.Contains(t, string(js), `"mermaid"`)
	require.NotContains(t, string(js), "missing")
	js2, err := RenderGraphJSON(g2)
	require.NoError(t, err)
	require.Equal(t, js, js2)
	// Empty graph still produces a valid flowchart and JSON.
	empty := RenderGraphMMD(GraphSection{})
	require.Contains(t, empty, "flowchart TD")
	_, err = RenderGraphJSON(GraphSection{})
	require.NoError(t, err)
}
