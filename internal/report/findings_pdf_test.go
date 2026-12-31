package report

import (
	"strings"
	"testing"
	"time"
)

func sampleFindingsDoc() *Document {
	return &Document{
		RunID:        "run-123",
		EngagementID: "eng-abc",
		GeneratedAt:  time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC),
		Findings: []DocumentFinding{
			{
				ID: "f1", Title: "SQL Injection in login", Severity: "critical",
				Category: "A03", AffectedAssets: []string{"http://127.0.0.1:3000/rest/user/login"},
				Summary: "Boolean-based SQLi bypasses auth.", VerificationStatus: "verified", Confidence: "high",
				ReproductionSteps: []string{"POST email=' OR 1=1--", "Observe admin session token"},
				POC:               &POCRef{Title: "sqli.py", Language: "python", Entrypoint: "sqli.py", ReplayRequirement: "approval"},
				Evidence:          []EvidenceRef{{Kind: "http", ID: "ev1", Excerpt: "HTTP/1.1 200 OK\nauthentication=..."}},
				Remediation:       "Use parameterized queries", // must NOT appear
				Impact:            "Full account takeover",     // must NOT appear
			},
			{
				ID: "f2", Title: "Reflected XSS in search", Severity: "medium",
				Category: "A03", Summary: "Unsanitized q param.", VerificationStatus: "unverified",
			},
			{
				ID: "f3", Title: "Rejected noise", Severity: "high", VerificationStatus: "rejected",
			},
		},
	}
}

func TestRenderFindingsHTML_VI(t *testing.T) {
	out, err := RenderFindingsHTML(sampleFindingsDoc(), "vi")
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(out)
	// Branding + structure + summary table + impact (impact is now included).
	for _, want := range []string{"<svg", "Mục lục lỗ hổng", "Pwnix", "finding-1", "SQL Injection in login",
		"table class=\"summary\"", "Tác động", "Full account takeover"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q", want)
		}
	}
	// Remediation/detection stay out — this is a findings catalogue, not a client report.
	if strings.Contains(s, "parameterized queries") {
		t.Error("remediation leaked")
	}
	// Rejected finding excluded; critical ranks before medium.
	if strings.Contains(s, "Rejected noise") {
		t.Error("rejected finding was rendered")
	}
	if i, j := strings.Index(s, "SQL Injection"), strings.Index(s, "Reflected XSS"); i < 0 || j < 0 || i > j {
		t.Error("severity ordering wrong: critical should precede medium")
	}
	// VI severity label.
	if !strings.Contains(s, "Nghiêm trọng") {
		t.Error("missing VI critical label")
	}
}

func TestRenderFindingsHTML_EN_and_Escaping(t *testing.T) {
	doc := sampleFindingsDoc()
	doc.Findings[0].Title = `<img src=x onerror=alert(1)>`
	out, err := RenderFindingsHTML(doc, "en")
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(out)
	if strings.Contains(s, "<img src=x onerror") {
		t.Error("title not HTML-escaped")
	}
	if !strings.Contains(s, "Findings index") {
		t.Error("missing EN TOC heading")
	}

	// Regression: real XSS findings (javascript:, data:, <script>) in summary and
	// evidence excerpts must render as inert proof, not trip the standalone HTML
	// safety floor. The live findings endpoint 500'd on Juice Shop XSS findings
	// before the fields were neutralized.
	doc.Findings[0].Summary = "Reflected XSS via javascript:alert(1) and <script>steal()</script>"
	doc.Findings[0].Evidence = []EvidenceRef{{
		Kind: "http", ID: "e1",
		Excerpt: `?q=<script>alert(document.cookie)</script> data:text/html payload`,
	}}
	out2, err := RenderFindingsHTML(doc, "en")
	if err != nil {
		t.Fatalf("render with payloads: %v", err)
	}
	low := strings.ToLower(string(out2))
	for _, raw := range []string{"javascript:", "<script", "data:text/html"} {
		if strings.Contains(low, raw) {
			t.Errorf("raw dangerous substring %q survived into output", raw)
		}
	}
}

func TestRenderFindingsHTML_Empty(t *testing.T) {
	out, err := RenderFindingsHTML(&Document{GeneratedAt: time.Now()}, "vi")
	if err != nil {
		t.Fatalf("render empty: %v", err)
	}
	if !strings.Contains(string(out), "Chưa phát hiện lỗ hổng nào") {
		t.Error("empty-state message missing")
	}
}

func TestFormatCapturedContent(t *testing.T) {
	wrapped := []byte(`{"status":200,"content_type":"application/json; charset=utf-8","headers":{"X":["y"]},"body":"{\"ok\":true}","truncated":false}`)
	got := formatCapturedContent(wrapped)
	if !strings.Contains(got, "HTTP 200") || !strings.Contains(got, `"ok": true`) || strings.Contains(got, "headers") {
		t.Fatalf("wrapped (pretty): got %q", got)
	}
	// Oversized/truncated wrapped capture: still yields status + partial body, no headers dump.
	trunc := []byte(`{"status":200,"content_type":"application/json","headers":{"A":["b"]},"body":"{\"data\":[{\"id\":1`)
	if got := formatCapturedContent(trunc); !strings.Contains(got, "HTTP 200") || strings.Contains(got, "headers") || !strings.Contains(got, `"data"`) {
		t.Fatalf("truncated: got %q", got)
	}
	raw := []byte(`{"status":"success","data":[1,2]}`) // no numeric HTTP status: raw body
	if got := formatCapturedContent(raw); !strings.Contains(got, "\"status\": \"success\"") || !strings.Contains(got, "\n") {
		t.Fatalf("raw passthrough pretty: got %q", got)
	}
}

func TestEndpointFromProvenance(t *testing.T) {
	cases := map[string]string{
		"http_fetch:http://172.31.240.10:3000/api/Feedbacks":        "/api/Feedbacks",
		"tool:http_request":                                         "",
		"http_fetch:http://h:3000/rest/products/search?q=apple":     "/rest/products/search?q=apple",
		"https://example.com/x":                                     "/x",
	}
	for in, want := range cases {
		if got := endpointFromProvenance(in); got != want {
			t.Errorf("endpointFromProvenance(%q)=%q want %q", in, got, want)
		}
	}
}

func TestEndpointPathRe(t *testing.T) {
	cases := map[string]string{
		"SQL injection trên /rest/user/login cho phép": "/rest/user/login",
		"lộ stack trace trên 401/403":                  "", // no leading-letter path
		"/rest/user/whoami trả 200":                    "/rest/user/whoami",
	}
	for in, want := range cases {
		if got := endpointPathRe.FindString(in); got != want {
			t.Errorf("endpointPathRe(%q)=%q want %q", in, got, want)
		}
	}
}
