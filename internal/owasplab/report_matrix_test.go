package owasplab

import (
	"reflect"
	"testing"
)

func TestReportProfileMatrix(t *testing.T) {
	profiles := ReportProfiles()
	if len(profiles) != 4 {
		t.Fatalf("profiles=%d", len(profiles))
	}
	for _, p := range profiles {
		if p.ID == "" || len(p.HeadingsEN) < 4 || len(p.HeadingsVI) != len(p.HeadingsEN) {
			t.Fatalf("incomplete profile %+v", p)
		}
		if got, ok := ReportProfileByID(stringsUpper(p.ID)); !ok || len(got.HeadingsEN) != len(p.HeadingsEN) {
			t.Fatalf("lookup failed for %s", p.ID)
		}
		en, ok := ReportSectionsFindings(p.ID, "")
		if !ok || !reflect.DeepEqual(en, p.HeadingsEN) {
			t.Fatalf("en headings mismatch for %s: %v", p.ID, en)
		}
		vi, ok := ReportSectionsFindings(p.ID, "vi")
		if !ok || !reflect.DeepEqual(vi, p.HeadingsVI) {
			t.Fatalf("vi headings mismatch for %s: %v", p.ID, vi)
		}
	}
	if _, ok := ReportProfileByID("unknown"); ok {
		t.Fatal("unknown profile accepted")
	}
}

func stringsUpper(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'a' && b[i] <= 'z' {
			b[i] -= 'a' - 'A'
		}
	}
	return string(b)
}
