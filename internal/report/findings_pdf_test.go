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
	// Branding + structure.
	for _, want := range []string{"<svg", "Mục lục lỗ hổng", "Pwnix", "finding-1", "SQL Injection in login"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q", want)
		}
	}
	// Findings-only: remediation/impact never leak.
	for _, forbidden := range []string{"parameterized queries", "Full account takeover"} {
		if strings.Contains(s, forbidden) {
			t.Errorf("remediation/impact leaked: %q", forbidden)
		}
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
