package main

import "testing"

func TestKeywordsStripStopAndShort(t *testing.T) {
	got := keywords("Login the Admin via SQL Injection")
	want := map[string]bool{"login": true, "admin": true, "sql": true, "injection": true}
	if len(got) != len(want) {
		t.Fatalf("keywords = %v, want %d unique", got, len(want))
	}
	for _, w := range got {
		if !want[w] {
			t.Errorf("unexpected keyword %q", w)
		}
	}
}

func TestSeverityAndPointsLadder(t *testing.T) {
	for d, sev := range map[int]string{1: "medium", 2: "medium", 3: "high", 4: "high", 5: "critical", 6: "critical"} {
		if got := severityFor(d); got != sev {
			t.Errorf("severityFor(%d) = %q, want %q", d, got, sev)
		}
	}
	for d, pts := range map[int]int{1: 2, 2: 3, 3: 5, 4: 7, 5: 10, 6: 15} {
		if got := pointsFor(d); got != pts {
			t.Errorf("pointsFor(%d) = %d, want %d", d, got, pts)
		}
	}
}

func TestCategoryOWASPCoversLiveJuiceShopV205(t *testing.T) {
	for _, cat := range []string{
		"Sensitive Data Exposure", "Injection", "Broken Access Control",
		"Improper Input Validation", "Broken Authentication", "XSS",
		"Vulnerable Components", "Miscellaneous", "Security Misconfiguration",
		"Cryptographic Issues", "Observability Failures", "Broken Anti Automation",
		"Security through Obscurity", "Insecure Deserialization",
		"Unvalidated Redirects", "XXE",
	} {
		if _, ok := categoryOWASP[cat]; !ok {
			t.Errorf("category %q not mapped to OWASP 2021", cat)
		}
	}
}
