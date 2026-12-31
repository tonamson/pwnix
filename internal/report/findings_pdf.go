package report

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"html/template"
	"sort"
	"strings"
)

// Pwnix wordmark, light-background variant (orange glyph + dark wordmark).
// Static, trusted asset: inlined into the findings report so the PDF carries
// branding without an external image fetch (the report CSP forbids remote
// img-src). Kept in sync with web/public/brand/pwnix-light.svg.
//
//go:embed assets/pwnix-light.svg
var pwnixLogoLightSVG string

const maxFindingsHTMLBytes = 8 << 20

// findingsReportHTMLTemplate is a standalone, printable, XSS-safe document that
// lists ONLY discovered findings (severity, summary, impact, reproduction, PoC
// reference, evidence). It deliberately omits remediation and detection
// guidance: this is a findings catalogue, not a client remediation report.
//
// Language: the whole document is rendered in one language (VI or EN) chosen by
// RenderFindingsHTML. The structure leaves room for a later EN/VI toggle — a
// second <section data-lang="en"> could be rendered alongside and switched with
// a CSS :checked hack (no JavaScript, which the safety validator forbids) once
// per-run English content exists.
const findingsReportHTMLTemplate = `<!DOCTYPE html>
<html lang="{{.Language}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<title>{{.Title}}</title>
<style>
:root{--brand:#C33311;--ink:#14110f;--muted:#5b534e;--line:#e2dcd6;--bg:#fff}
*{box-sizing:border-box}
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:var(--bg);color:var(--ink);line-height:1.55}
main{max-width:920px;margin:0 auto;padding:32px 28px}
.logo{height:40px;width:auto}
.cover{border-bottom:3px solid var(--brand);padding-bottom:20px;margin-bottom:8px}
.cover h1{font-size:26px;margin:14px 0 4px}
.meta{color:var(--muted);font-size:13px;margin:2px 0}
.counts{display:flex;flex-wrap:wrap;gap:8px;margin:16px 0 0}
.chip{display:inline-block;padding:3px 10px;border-radius:12px;font-size:12px;font-weight:600;border:1px solid var(--line)}
.sev-critical{background:#4a0d05;color:#fff;border-color:#4a0d05}
.sev-high{background:#C33311;color:#fff;border-color:#C33311}
.sev-medium{background:#f3b43d;color:#2b2008;border-color:#e0a02a}
.sev-low{background:#e8eef2;color:#243b4a;border-color:#cdd9e0}
.sev-info{background:#eceae8;color:#443e39;border-color:#d8d3ce}
h2{border-bottom:2px solid var(--ink);padding-bottom:6px;margin:34px 0 14px;font-size:19px}
table.summary{width:100%;border-collapse:collapse;font-size:13px;margin:4px 0}
table.summary th,table.summary td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}
table.summary thead th{border-bottom:2px solid var(--ink);font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.03em}
table.summary td.tnum{color:var(--muted);font-variant-numeric:tabular-nums}
table.summary td.ep{font-family:ui-monospace,Menlo,monospace;font-size:12px;word-break:break-all}
table.summary a{color:var(--ink);text-decoration:none}
.finding{margin:26px 0;padding-top:4px}
.finding h3{font-size:17px;margin:0 0 6px;display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}
.finding h3 .fid{color:var(--muted);font-weight:500;font-size:13px}
.kv{margin:4px 0;font-size:14px}
.kv b{color:var(--muted);font-weight:600;margin-right:6px}
.summary{white-space:pre-wrap;margin:8px 0}
ol.steps{margin:6px 0 6px 0;padding-left:22px}
ol.steps li{margin:3px 0;white-space:pre-wrap}
.poc,.ev{background:#faf8f6;border:1px solid var(--line);border-left:3px solid var(--brand);padding:8px 12px;margin:8px 0;font-size:13px}
.ev code{white-space:pre-wrap;word-break:break-word}
.none{color:var(--muted);font-style:italic}
footer{margin-top:40px;border-top:1px solid var(--line);padding-top:12px;color:var(--muted);font-size:12px}
@media print{
 body{background:#fff;color:#000}
 main{max-width:none;padding:0}
 .finding{page-break-inside:avoid}
 h2{page-break-after:avoid}
 a{color:#000}
}
</style>
</head>
<body><main>
<header class="cover">
{{.Logo}}
<h1>{{.Title}}</h1>
{{if .RunID}}<p class="meta">{{.L.Run}}: {{.RunID}}</p>{{end}}
{{if .EngagementID}}<p class="meta">{{.L.Engagement}}: {{.EngagementID}}</p>{{end}}
<p class="meta">{{.L.Generated}}: {{.GeneratedAt}}</p>
<p class="meta">{{.L.Total}}: {{.Total}}</p>
<div class="counts">
{{range .Counts}}<span class="chip {{.Class}}">{{.Label}}: {{.N}}</span>{{end}}
</div>
</header>

<h2>{{.L.TOC}}</h2>
{{if .Findings}}<table class="summary">
<thead><tr><th>#</th><th>{{.L.Finding}}</th><th>{{.L.Severity}}</th><th>{{.L.Endpoint}}</th><th>{{.L.Status}}</th><th>{{.L.PoC}}</th></tr></thead>
<tbody>
{{range .Findings}}<tr><td class="tnum">{{.Index}}</td><td><a href="#{{.Anchor}}">{{.Title | safe}}</a></td><td><span class="chip {{.SevClass}}">{{.SeverityLabel}}</span></td><td class="ep">{{if .Endpoint}}{{.Endpoint | safe}}{{else}}—{{end}}</td><td>{{.StatusLabel}}</td><td>{{if .POC}}✓{{else}}—{{end}}</td></tr>
{{end}}</tbody></table>{{else}}<p class="none">{{.L.NoFindings}}</p>{{end}}

<h2>{{.L.Details}}</h2>
{{range .Findings}}
<section class="finding" id="{{.Anchor}}">
<h3><span class="fid">{{.Index}}.</span>{{.Title | safe}}<span class="chip {{.SevClass}}">{{.SeverityLabel}}</span></h3>
{{if .Category}}<p class="kv"><b>{{$.L.Category}}</b>{{.Category | safe}}</p>{{end}}
{{if .AffectedAssets}}<p class="kv"><b>{{$.L.Asset}}</b>{{range $i,$a := .AffectedAssets}}{{if $i}}, {{end}}{{$a | safe}}{{end}}</p>{{end}}
<p class="kv"><b>{{$.L.Status}}</b>{{.StatusLabel}}{{if .Confidence}} · {{$.L.Confidence}}: {{.Confidence | safe}}{{end}}</p>
{{if .Summary}}<p class="summary">{{.Summary | safe}}</p>{{end}}
{{if .Impact}}<p class="kv"><b>{{$.L.Impact}}</b></p><p class="summary">{{.Impact | safe}}</p>{{end}}
{{if .Steps}}<p class="kv"><b>{{$.L.Steps}}</b></p><ol class="steps">{{range .Steps}}<li>{{. | safe}}</li>{{end}}</ol>{{end}}
{{if .POC}}<div class="poc"><b>{{$.L.PoC}}:</b> {{.POC.Title | safe}}{{if .POC.Language}} ({{.POC.Language | safe}}){{end}}{{if .POC.Entrypoint}} — {{.POC.Entrypoint | safe}}{{end}}{{if .POC.Replay}}<br><span class="none">{{.POC.Replay}}</span>{{end}}</div>{{end}}
{{if .Evidence}}<p class="kv"><b>{{$.L.Evidence}}</b></p>{{range .Evidence}}<div class="ev">[{{.Kind | safe}}] {{.ID | safe}}{{if .Excerpt}}<br><code>{{.Excerpt | safe}}</code>{{end}}</div>{{end}}{{end}}
</section>
{{end}}

<footer>{{.L.Footer}}</footer>
</main></body>
</html>
`

type findingsLabels struct {
	Run, Engagement, Generated, Total, TOC, Details, NoFindings string
	Category, Asset, Status, Confidence, Steps, PoC, Evidence   string
	Impact, Finding, Endpoint, Severity                         string
	Footer                                                      string
}

type findingsCount struct {
	Label string
	Class string
	N     int
}

type findingsPOCView struct {
	Title      string
	Language   string
	Entrypoint string
	Replay     string
}

type findingsFindingView struct {
	Index          int
	Anchor         string
	Title          string
	SeverityLabel  string
	SevClass       string
	sevRank        int
	Category       string
	AffectedAssets []string
	StatusLabel    string
	Confidence     string
	Summary        string
	Impact         string
	Endpoint       string
	Steps          []string
	POC            *findingsPOCView
	Evidence       []findingsEvidenceView
}

type findingsEvidenceView struct {
	Kind    string
	ID      string
	Excerpt string
}

// RenderFindingsHTML renders a standalone, printable, XSS-safe findings
// catalogue (logo + table of contents + per-finding writeup with severity,
// reproduction steps, PoC reference and evidence). It lists only discovered
// findings (verified and unverified; rejected findings are excluded) and
// includes impact but never remediation/detection. lang is "vi" (default) or "en".
//
// Findings are rendered high→low by severity, preserving the input order
// (already deduplicated and ranked upstream) within a severity tier.
func RenderFindingsHTML(doc *Document, lang string) ([]byte, error) {
	if doc == nil {
		return nil, errors.New("report: document is nil")
	}
	lang = normalizeProfileLang(lang)
	l := findingsLabelsFor(lang)

	views := make([]findingsFindingView, 0, len(doc.Findings))
	counts := map[string]int{}
	for _, f := range doc.Findings {
		if strings.EqualFold(strings.TrimSpace(f.VerificationStatus), "rejected") {
			continue
		}
		sevKey := strings.ToLower(strings.TrimSpace(f.Severity))
		sevLabel, sevClass := severityDisplay(sevKey, lang)
		counts[sevClass]++
		v := findingsFindingView{
			Title:          strings.TrimSpace(f.Title),
			SeverityLabel:  sevLabel,
			SevClass:       sevClass,
			sevRank:        reportSeverityRank(f.Severity),
			Category:       strings.TrimSpace(f.Category),
			AffectedAssets: trimmedNonEmpty(f.AffectedAssets),
			StatusLabel:    statusDisplay(f.VerificationStatus, lang),
			Confidence:     strings.TrimSpace(f.Confidence),
			Summary:        strings.TrimSpace(f.Summary),
			Impact:         strings.TrimSpace(f.Impact),
			Steps:          trimmedNonEmpty(f.ReproductionSteps),
		}
		if len(v.AffectedAssets) > 0 {
			v.Endpoint = v.AffectedAssets[0]
		}
		if v.Title == "" {
			v.Title = pickLang(lang, "Untitled finding", "Phát hiện không tiêu đề")
		}
		if f.POC != nil {
			v.POC = &findingsPOCView{
				Title:      strings.TrimSpace(f.POC.Title),
				Language:   strings.TrimSpace(f.POC.Language),
				Entrypoint: strings.TrimSpace(f.POC.Entrypoint),
			}
			if v.POC.Title == "" {
				v.POC.Title = pickLang(lang, "PoC artifact", "Hiện vật PoC")
			}
			if strings.TrimSpace(f.POC.ReplayRequirement) != "" {
				v.POC.Replay = pickLang(lang,
					"PoC content is not executed during report rendering; replay only via poc_runner with approval.",
					"Nội dung PoC không được thực thi khi tạo báo cáo; chỉ chạy lại qua poc_runner kèm phê duyệt.")
			}
		}
		for _, e := range f.Evidence {
			ev := findingsEvidenceView{
				Kind:    strings.TrimSpace(e.Kind),
				ID:      strings.TrimSpace(e.ID),
				Excerpt: strings.TrimSpace(e.Excerpt),
			}
			if ev.Kind == "" && ev.ID == "" && ev.Excerpt == "" {
				continue
			}
			v.Evidence = append(v.Evidence, ev)
		}
		views = append(views, v)
	}

	// Stable sort high→low severity; input order preserved within a tier.
	sort.SliceStable(views, func(i, j int) bool { return views[i].sevRank > views[j].sevRank })
	for i := range views {
		views[i].Index = i + 1
		views[i].Anchor = fmt.Sprintf("finding-%d", i+1)
	}

	data := struct {
		Title        string
		Language     string
		Logo         template.HTML
		RunID        string
		EngagementID string
		GeneratedAt  string
		Total        int
		Counts       []findingsCount
		Findings     []findingsFindingView
		L            findingsLabels
	}{
		Title:        pickLang(lang, "Pwnix — Security Findings", "Pwnix — Báo cáo lỗ hổng"),
		Language:     lang,
		Logo:         template.HTML(pwnixLogoLightSVG), //nolint:gosec // static trusted asset, no user input
		RunID:        strings.TrimSpace(doc.RunID),
		EngagementID: strings.TrimSpace(doc.EngagementID),
		GeneratedAt:  formatTS(doc.GeneratedAt),
		Total:        len(views),
		Counts:       orderedCounts(counts, lang),
		Findings:     views,
		L:            l,
	}

	tmpl, err := template.New("findings_html").Funcs(template.FuncMap{"safe": safeFindingHTML}).Parse(findingsReportHTMLTemplate)
	if err != nil {
		return nil, errors.New("report: findings html template parse failed")
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return nil, errors.New("report: findings html render failed")
	}
	if buf.Len() > maxFindingsHTMLBytes {
		return nil, errors.New("report: findings html exceeds size cap")
	}
	out := buf.Bytes()
	// The embedded <svg> logo contains no <script>/javascript:; reuse the same
	// safety floor as the generic standalone renderer.
	if err := validateStandaloneHTMLSafety(out); err != nil {
		return nil, err
	}
	return out, nil
}

// safeFindingHTML neutralizes untrusted finding prose (raw HTML tags, dangerous
// URI schemes, event-handler assignments) into entity-escaped text, then marks
// it pre-escaped so html/template emits it verbatim. Browsers decode the
// entities on display, so an XSS payload (e.g. <script>, javascript:) is shown
// accurately as proof while the stored bytes stay inert and pass the standalone
// HTML safety floor.
func safeFindingHTML(s string) template.HTML {
	return template.HTML(neutralizeUntrustedText(s)) //nolint:gosec // neutralized above
}

func trimmedNonEmpty(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func severityDisplay(sevKey, lang string) (label, class string) {
	switch sevKey {
	case "critical":
		return pickLang(lang, "Critical", "Nghiêm trọng"), "sev-critical"
	case "high":
		return pickLang(lang, "High", "Cao"), "sev-high"
	case "medium":
		return pickLang(lang, "Medium", "Trung bình"), "sev-medium"
	case "low":
		return pickLang(lang, "Low", "Thấp"), "sev-low"
	case "info", "informational":
		return pickLang(lang, "Info", "Thông tin"), "sev-info"
	}
	return pickLang(lang, "Unknown", "Không rõ"), "sev-info"
}

func statusDisplay(status, lang string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "verified":
		return pickLang(lang, "Verified", "Đã xác minh")
	case "unverified":
		return pickLang(lang, "Unverified", "Chưa xác minh")
	}
	s := strings.TrimSpace(status)
	if s == "" {
		return pickLang(lang, "Unverified", "Chưa xác minh")
	}
	return s
}

// orderedCounts returns severity counts high→low, omitting empty tiers.
func orderedCounts(counts map[string]int, lang string) []findingsCount {
	order := []struct{ key, labKeyEN, labKeyVI string }{
		{"sev-critical", "Critical", "Nghiêm trọng"},
		{"sev-high", "High", "Cao"},
		{"sev-medium", "Medium", "Trung bình"},
		{"sev-low", "Low", "Thấp"},
		{"sev-info", "Info", "Thông tin"},
	}
	out := make([]findingsCount, 0, len(order))
	for _, o := range order {
		if n := counts[o.key]; n > 0 {
			out = append(out, findingsCount{Label: pickLang(lang, o.labKeyEN, o.labKeyVI), Class: o.key, N: n})
		}
	}
	return out
}

func findingsLabelsFor(lang string) findingsLabels {
	if lang == "vi" {
		return findingsLabels{
			Run: "Run", Engagement: "Mã engagement", Generated: "Tạo lúc", Total: "Tổng số lỗ hổng",
			TOC: "Mục lục lỗ hổng", Details: "Chi tiết lỗ hổng", NoFindings: "Chưa phát hiện lỗ hổng nào.",
			Category: "Phân loại", Asset: "Tài sản bị ảnh hưởng", Status: "Trạng thái", Confidence: "Độ tin cậy",
			Steps: "Các bước tái hiện", PoC: "PoC", Evidence: "Bằng chứng",
			Impact: "Tác động", Finding: "Lỗ hổng", Endpoint: "Điểm cuối", Severity: "Mức độ",
			Footer: "Pwnix — Chỉ liệt kê lỗ hổng đã phát hiện. Không bao gồm hướng khắc phục. Chỉ dùng cho lab/đích được ủy quyền.",
		}
	}
	return findingsLabels{
		Run: "Run", Engagement: "Engagement", Generated: "Generated", Total: "Total findings",
		TOC: "Findings index", Details: "Finding details", NoFindings: "No findings discovered.",
		Category: "Category", Asset: "Affected asset", Status: "Status", Confidence: "Confidence",
		Steps: "Reproduction steps", PoC: "PoC", Evidence: "Evidence",
		Impact: "Impact", Finding: "Finding", Endpoint: "Endpoint", Severity: "Severity",
		Footer: "Pwnix — Discovered findings only. Remediation intentionally omitted. Authorized lab/targets only.",
	}
}
