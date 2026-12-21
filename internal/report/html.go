package report

import (
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"strings"
)

const maxStandaloneHTMLBytes = 8 << 20

const standaloneHTMLTemplate = `<!DOCTYPE html>
<html lang="{{.Language}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<title>{{.Title}}</title>
<style>
body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;margin:0;background:#fff;color:#111;line-height:1.5}
main{max-width:960px;margin:0 auto;padding:32px 24px}
h2{border-bottom:2px solid #222;padding-bottom:6px;margin-top:36px}
h3{margin-top:24px}
pre{background:#f4f4f4;border:1px solid #ddd;padding:12px;overflow:auto;white-space:pre-wrap}
table{border-collapse:collapse;width:100%;margin:12px 0}
th,td{border:1px solid #ccc;padding:6px 8px;text-align:left;vertical-align:top}
p{white-space:pre-wrap}
a{color:#0b57d0}
@media print{body{background:#fff;color:#000}main{max-width:none;padding:0}a{color:#000;text-decoration:underline}h2{page-break-after:avoid}}
</style>
</head>
<body><main>
<h1>{{.Title}}</h1>
{{range .Blocks}}{{if eq .Kind "heading"}}<h{{.Level}}>{{.Text}}</h{{.Level}}>
{{else if eq .Kind "paragraph"}}<p>{{.Text}}</p>
{{else if eq .Kind "list"}}<ol>{{range .Items}}<li>{{.}}</li>{{end}}</ol>
{{else if eq .Kind "code"}}<pre><code>{{.Text}}</code></pre>
{{else if eq .Kind "table"}}<table>{{range .Rows}}<tr>{{range .}}<td>{{.}}</td>{{end}}</tr>{{end}}</table>
{{else if eq .Kind "link"}}<p><a href="{{.Href}}" rel="noopener noreferrer nofollow">{{.LinkText}}</a></p>
{{else}}{{fail .Kind}}{{end}}{{end}}
</main></body>
</html>
`

type htmlBlockView struct {
	Kind     string
	Level    int
	Text     string
	Items    []string
	Rows     [][]string
	Href     string
	LinkText string
}

// RenderHTML renders the structured blocks of a RenderedReport to a
// standalone, printable, XSS-safe HTML document. It never accepts raw
// Markdown/HTML input, rejects unknown block kinds/unsafe links and enforces a
// strict CSP with inline styles only.
func RenderHTML(doc *Document, rr RenderedReport) ([]byte, error) {
	if doc == nil {
		return nil, errors.New("report: document is nil")
	}
	views := make([]htmlBlockView, 0, len(rr.Blocks))
	for _, b := range rr.Blocks {
		v := htmlBlockView{Kind: string(b.Kind), Level: b.Level, Text: b.Text, Items: append([]string{}, b.Items...), Href: b.Href, LinkText: b.LinkText}
		switch b.Kind {
		case BlockHeading:
			if v.Level < 2 {
				v.Level = 2
			}
			if v.Level > 4 {
				v.Level = 4
			}
		case BlockParagraph, BlockCode:
		case BlockList:
		case BlockTable:
			v.Rows = make([][]string, len(b.Rows))
			for i := range b.Rows {
				v.Rows[i] = append([]string{}, b.Rows[i]...)
			}
		case BlockLink:
			u, ok := safeHTTPURL(b.Href)
			if !ok {
				return nil, errors.New("report: unsafe standalone HTML link")
			}
			v.Href = u
			if v.LinkText == "" {
				v.LinkText = u
			}
		default:
			return nil, fmt.Errorf("report: unknown block kind %q", b.Kind)
		}
		views = append(views, v)
	}
	tmpl, err := template.New("standalone_html").Funcs(template.FuncMap{
		"fail": func(kind string) (string, error) {
			return "", fmt.Errorf("report: unsupported block kind %q", kind)
		},
	}).Parse(standaloneHTMLTemplate)
	if err != nil {
		return nil, errors.New("report: standalone html template parse failed")
	}
	data := struct {
		Title    string
		Language string
		Blocks   []htmlBlockView
	}{
		Title:    string(doc.Profile) + " report",
		Language: normalizeProfileLang(rr.Language),
		Blocks:   views,
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return nil, errors.New("report: standalone html render failed")
	}
	if buf.Len() > maxStandaloneHTMLBytes {
		return nil, errors.New("report: standalone html exceeds size cap")
	}
	out := buf.Bytes()
	if err := validateStandaloneHTMLSafety(out); err != nil {
		return nil, err
	}
	return out, nil
}

// validateStandaloneHTMLSafety enforces the standalone HTML safety floor after
// rendering and after any post-render sanitization: no scripts, no raw
// placeholder/unsafe tags and no javascript: URIs.
func validateStandaloneHTMLSafety(out []byte) error {
	lower := strings.ToLower(string(out))
	for _, forbidden := range []string{
		"<script", "javascript:", "data:text/html",
		"<user_email>", "<phone>", "<redacted_secret>",
	} {
		if strings.Contains(lower, forbidden) {
			return errors.New("report: standalone html safety check failed")
		}
	}
	return nil
}
