package owasplab

import (
	"reflect"
	"testing"
)

func TestAcceptanceMatrixCoversRequiredWorkflows(t *testing.T) {
	m := AcceptanceMatrixPlan()
	for _, id := range []string{"lab", "tools", "harness", "agent", "negatives", "poc", "report", "runtime", "chain_map", "capture", "knowledge", "datasets", "atec", "cleanup"} {
		if !m.Has(id) {
			t.Errorf("missing workflow %q", id)
		}
	}
	if len(m.RequiredIDs()) != 14 {
		t.Fatalf("required workflow count = %d, want 14", len(m.RequiredIDs()))
	}
	seen := map[string]bool{}
	for _, w := range m.Workflows {
		if w.ID == "" || w.Title == "" || w.Description == "" {
			t.Errorf("incomplete workflow: %+v", w)
		}
		if seen[w.ID] {
			t.Errorf("duplicate workflow %q", w.ID)
		}
		seen[w.ID] = true
	}
	if ids := CategoryIDs(); !reflect.DeepEqual(ids, []string{"A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10"}) {
		t.Fatalf("category ids = %v", ids)
	}
	for _, app := range []string{"juice-shop", "lab", "webgoat", "lab-webgoat", "wrongsecrets", "lab-wrongsecrets"} {
		tools, err := RequiredToolsForApp(app)
		if err != nil {
			t.Fatalf("RequiredToolsForApp(%s): %v", app, err)
		}
		if len(tools) == 0 {
			t.Fatalf("RequiredToolsForApp(%s) empty", app)
		}
		for _, want := range []string{"http_fetch", "poc_runner", "payload_lookup"} {
			found := false
			for _, got := range tools {
				if got == want {
					found = true
				}
			}
			if !found {
				t.Errorf("RequiredToolsForApp(%s) missing %s", app, want)
			}
		}
	}
	if _, err := RequiredToolsForApp("no-such-app"); err == nil {
		t.Fatal("expected unknown app error")
	}
	digests := AppExpectedDigests()
	if len(digests) != 3 {
		t.Fatalf("digests = %v", digests)
	}
	for app, img := range digests {
		if img == "" || !imageDigestPat.MatchString(img) {
			t.Errorf("%s digest not pinned: %q", app, img)
		}
	}
}
