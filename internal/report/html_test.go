package report

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestStandaloneHTMLXSSSafe(t *testing.T) {
	f := seedProfileFixture(t)
	doc, ledger, err := BuildDocument(f.ctx, f.deps, BuildDocumentOptions{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileClientRedteam})
	require.NoError(t, err)
	// Add untrusted text through stored finding directly to ensure renderer never trusts it.
	doc.Findings[0].Title = `<script>alert(1)</script><img src=x onerror=alert(2)>`
	doc.Findings[0].Summary = `</style><script>alert(3)</script> " onmouseover="alert(4)`
	rr, err := RenderProfile(doc, "en")
	require.NoError(t, err)
	out, err := RenderHTML(doc, rr)
	require.NoError(t, err)
	html := string(out)
	require.Contains(t, html, `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">`)
	require.Contains(t, html, "@media print")
	require.NotContains(t, strings.ToLower(html), "<script")
	require.NotContains(t, strings.ToLower(html), "onerror=")
	require.NotContains(t, strings.ToLower(html), "onmouseover=")
	require.NotContains(t, html, "</style><script")
	require.NotContains(t, html, "http://fonts")
	require.NotContains(t, html, "<link")
	require.NotContains(t, html, "<img")
	// Grounded citation link allowed with rel and escaped text.
	rr2 := RenderedReport{Profile: domain.ReportProfileBugBounty, Language: "en", Blocks: []Block{
		{Kind: BlockHeading, Level: 2, Text: "Title"},
		{Kind: BlockLink, Href: "https://example.test/advisory", LinkText: "Advisory <b>x</b>"},
	}}
	out2, err := RenderHTML(doc, rr2)
	require.NoError(t, err)
	require.Contains(t, string(out2), `rel="noopener noreferrer nofollow"`)
	require.Contains(t, string(out2), `href="https://example.test/advisory"`)
	require.NotContains(t, string(out2), "<b>")
	// Forged javascript:/data: links and unknown block kind fail closed.
	rr.Blocks = append(rr.Blocks, Block{Kind: BlockLink, Href: "javascript:alert(1)", LinkText: "x"})
	_, err = RenderHTML(doc, rr)
	require.Error(t, err)
	rr.Blocks[len(rr.Blocks)-1] = Block{Kind: BlockLink, Href: "data:text/html,<script>", LinkText: "x"}
	_, err = RenderHTML(doc, rr)
	require.Error(t, err)
	rr.Blocks[len(rr.Blocks)-1] = Block{Kind: "unknown", Text: "x"}
	_, err = RenderHTML(doc, rr)
	require.Error(t, err)
	_ = ledger
}
