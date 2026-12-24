package buildinfo

import "testing"

func TestCurrentDefaultsAndOverrides(t *testing.T) {
	oldVersion, oldCommit, oldDate := Version, Commit, Date
	t.Cleanup(func() {
		Version, Commit, Date = oldVersion, oldCommit, oldDate
	})
	Version, Commit, Date = "", "", ""
	got := Current()
	if got.Version != "dev" || got.Commit != "unknown" || got.Date != "unknown" {
		t.Fatalf("unexpected defaults: %+v", got)
	}
	Version, Commit, Date = "v1", "abc", "2026-12-24"
	got = Current()
	if got.Version != "v1" || got.Commit != "abc" || got.Date != "2026-12-24" {
		t.Fatalf("unexpected override: %+v", got)
	}
}
