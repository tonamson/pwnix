package attackpaths

import (
	"reflect"
	"testing"

	"pwnix/internal/domain"
)

func sampleTopology() domain.Topology {
	return domain.Topology{
		Segments: []domain.Segment{
			{ID: "seg-dmz", EngagementID: "eng-1", Name: "dmz", Zone: domain.ZoneDMZ, CIDR: "203.0.113.0/28", Profile: domain.SegmentProfileL3},
			{ID: "seg-int", EngagementID: "eng-1", Name: "internal", Zone: domain.ZoneInternal, CIDR: "10.10.0.0/24", Profile: domain.SegmentProfileL3},
			{ID: "seg-empty", EngagementID: "eng-1", Name: "server-vlan", Zone: domain.ZoneInternal, CIDR: "10.20.0.0/24", Profile: domain.SegmentProfileL3},
		},
		Assets: []domain.Asset{
			{ID: "web01", EngagementID: "eng-1", Kind: domain.AssetHost, Name: "web01", IP: "203.0.113.10", SegmentID: "seg-dmz"},
			{ID: "dc01", EngagementID: "eng-1", Kind: domain.AssetHost, Name: "dc01", IP: "10.10.0.5", SegmentID: "seg-int"},
			{ID: "db01", EngagementID: "eng-1", Kind: domain.AssetHost, Name: "db01", IP: "10.10.0.30", SegmentID: "seg-int"},
		},
		ServicesByAsset: map[string][]domain.Service{
			"web01": {
				{ID: "s1", AssetID: "web01", Port: 443, Protocol: "tcp", Tech: "nginx"},
				{ID: "s2", AssetID: "web01", Port: 8080, Protocol: "tcp", Tech: "Apache Tomcat 9"},
			},
			"dc01": {
				{ID: "s3", AssetID: "dc01", Port: 88, Protocol: "tcp"},
				{ID: "s4", AssetID: "dc01", Port: 389, Protocol: "tcp"},
				{ID: "s5", AssetID: "dc01", Port: 445, Protocol: "tcp"},
			},
			"db01": {
				{ID: "s6", AssetID: "db01", Port: 5432, Protocol: "tcp", Tech: "PostgreSQL 14"},
			},
		},
		Edges: []domain.AssetEdge{
			{ID: "e1", EngagementID: "eng-1", FromAssetID: "web01", ToAssetID: "dc01", Kind: "route"},
		},
	}
}

func categories(r Report) map[string]int {
	out := map[string]int{}
	for _, s := range r.Suggestions {
		out[s.Category]++
	}
	return out
}

func hasSuggestion(r Report, pred func(Suggestion) bool) bool {
	for _, s := range r.Suggestions {
		if pred(s) {
			return true
		}
	}
	return false
}

func TestAnalyzeCoversAllCategories(t *testing.T) {
	r := Analyze(sampleTopology(), Options{Limit: 100})

	if r.AssetCount != 3 || r.SegmentCount != 3 || r.EdgeCount != 1 {
		t.Fatalf("counts: %+v", r)
	}
	if r.ServiceCount != 6 {
		t.Fatalf("service count = %d, want 6", r.ServiceCount)
	}

	cats := categories(r)
	for _, want := range []string{
		CategoryServiceExploit, CategoryCredentialAccess,
		CategoryPivot, CategoryLateralMovement, CategorySegmentExpansion,
	} {
		if cats[want] == 0 {
			t.Errorf("expected at least one %q suggestion; got categories %+v", want, cats)
		}
	}

	// Domain controller detection (88 + 389/445) → credential access, high.
	if !hasSuggestion(r, func(s Suggestion) bool {
		return s.Category == CategoryCredentialAccess && s.AssetID == "dc01" && s.Priority == PriorityHigh
	}) {
		t.Error("expected a high-priority credential_access suggestion for dc01 (domain controller)")
	}
	// DC suggestion cites Kerberoasting / DCSync techniques.
	if !hasSuggestion(r, func(s Suggestion) bool {
		if s.AssetID != "dc01" || s.Category != CategoryCredentialAccess {
			return false
		}
		return containsStr(s.TechniqueIDs, "T1558.003") && containsStr(s.TechniqueIDs, "T1003.006")
	}) {
		t.Error("DC suggestion should cite T1558.003 and T1003.006")
	}

	// SMB on dc01 is a high-priority exploit/lateral service.
	if !hasSuggestion(r, func(s Suggestion) bool {
		return s.Category == CategoryServiceExploit && s.Port == 445 && s.Priority == PriorityHigh
	}) {
		t.Error("expected a high-priority SMB (445) service_exploit suggestion")
	}

	// Pivot web01(dmz) → dc01(internal), high because it reaches a more internal zone.
	if !hasSuggestion(r, func(s Suggestion) bool {
		return s.Category == CategoryPivot && s.AssetID == "web01" && s.Priority == PriorityHigh && s.Toward == "internal"
	}) {
		t.Error("expected a high-priority pivot from web01 toward the internal zone")
	}

	// Tomcat fingerprint raises a known-CVE hint.
	if !hasSuggestion(r, func(s Suggestion) bool {
		return s.AssetID == "web01" && s.Service == "Apache Tomcat" && containsStr(s.TechniqueIDs, "T1190")
	}) {
		t.Error("expected a Tomcat known-CVE exploitation hint on web01")
	}

	// Empty internal segment is flagged for expansion.
	if !hasSuggestion(r, func(s Suggestion) bool {
		return s.Category == CategorySegmentExpansion && s.Segment == "server-vlan"
	}) {
		t.Error("expected a segment_expansion suggestion for the empty server-vlan segment")
	}

	// Every suggestion carries a technique and a next step.
	for i, s := range r.Suggestions {
		if len(s.TechniqueIDs) == 0 {
			t.Errorf("suggestion %d (%s) has no technique IDs", i, s.Title)
		}
		if s.NextStep == "" || s.Title == "" {
			t.Errorf("suggestion %d is missing title/next step: %+v", i, s)
		}
	}
}

func TestAnalyzeDeterministic(t *testing.T) {
	a := Analyze(sampleTopology(), Options{Limit: 100})
	b := Analyze(sampleTopology(), Options{Limit: 100})
	if !reflect.DeepEqual(a, b) {
		t.Fatal("Analyze is not deterministic for identical input")
	}
}

func TestAnalyzeSortsHighPriorityFirst(t *testing.T) {
	r := Analyze(sampleTopology(), Options{Limit: 100})
	seenLower := false
	for _, s := range r.Suggestions {
		if priorityRank(s.Priority) > 0 {
			seenLower = true
		} else if seenLower {
			t.Fatalf("high-priority suggestion %q appears after a lower-priority one", s.Title)
		}
	}
}

func TestAnalyzeLimitTruncates(t *testing.T) {
	full := Analyze(sampleTopology(), Options{Limit: 100})
	r := Analyze(sampleTopology(), Options{Limit: 2})
	if len(r.Suggestions) != 2 {
		t.Fatalf("len = %d, want 2", len(r.Suggestions))
	}
	if !r.Truncated {
		t.Error("expected Truncated=true when results exceed the limit")
	}
	if r.Total != full.Total {
		t.Errorf("Total=%d should equal the untruncated count %d", r.Total, full.Total)
	}
	// The first two of the truncated set match the first two of the full set.
	if !reflect.DeepEqual(r.Suggestions, full.Suggestions[:2]) {
		t.Error("truncation must keep the top-ranked suggestions")
	}
}

func TestAnalyzeFocusAsset(t *testing.T) {
	r := Analyze(sampleTopology(), Options{FocusAssetID: "dc01", Limit: 100})
	if len(r.Suggestions) == 0 {
		t.Fatal("expected suggestions for the focused asset")
	}
	for _, s := range r.Suggestions {
		// Only dc01-centric suggestions, a lateral move within dc01's segment,
		// or a pivot whose destination is dc01, are in scope.
		switch s.Category {
		case CategoryLateralMovement, CategoryPivot:
			// Allowed: these reach the focused asset.
		default:
			if s.AssetID != "" && s.AssetID != "dc01" {
				t.Errorf("focus=dc01 leaked a suggestion for %q: %+v", s.AssetID, s)
			}
		}
	}
	// No segment-expansion noise when focusing a single asset.
	if categories(r)[CategorySegmentExpansion] != 0 {
		t.Error("segment expansion should be suppressed when focusing one asset")
	}
}

func TestAnalyzeEmptyTopology(t *testing.T) {
	r := Analyze(domain.Topology{}, Options{})
	if len(r.Suggestions) != 0 {
		t.Fatalf("empty topology should yield no suggestions, got %d", len(r.Suggestions))
	}
	if r.Suggestions == nil {
		t.Error("Suggestions should be a non-nil empty slice")
	}
}

func containsStr(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}
