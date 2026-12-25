package domain

import "testing"

func TestOSINTProviderKinds(t *testing.T) {
	kinds := map[IntelProviderKind]string{
		IntelProviderCRTSh:          "crtsh",
		IntelProviderURLScan:        "urlscan",
		IntelProviderShodan:         "shodan",
		IntelProviderCensys:         "censys",
		IntelProviderSecurityTrails: "securitytrails",
	}
	for kind, want := range kinds {
		if string(kind) != want {
			t.Fatalf("kind constant %q != %q", kind, want)
		}
		if !kind.Valid() {
			t.Fatalf("expected OSINT kind %q Valid()", kind)
		}
		if !kind.IsOSINT() {
			t.Fatalf("expected OSINT kind %q IsOSINT()", kind)
		}
	}
	for _, kind := range []IntelProviderKind{
		IntelProviderNVD, IntelProviderOSV, IntelProviderGitHub, IntelProviderKEV,
		IntelProviderEPSS, IntelProviderExploitDB, IntelProviderSearchBrave,
		IntelProviderSearchTavily, IntelProviderSearchSerper, IntelProviderSearchSearx,
	} {
		if !kind.Valid() {
			t.Fatalf("existing kind %q must remain valid", kind)
		}
		if kind.IsOSINT() {
			t.Fatalf("existing kind %q must not be IsOSINT", kind)
		}
	}
	for _, kind := range []IntelProviderKind{"", "not-a-kind", "osint:crtsh", "crtsh "} {
		if kind.Valid() {
			t.Fatalf("unknown kind %q must be invalid", kind)
		}
		if kind.IsOSINT() {
			t.Fatalf("unknown kind %q must not be IsOSINT", kind)
		}
	}
}
