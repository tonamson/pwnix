package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultDataDirPrefersPwnixAndFallsBackToLegacy(t *testing.T) {
	home := t.TempDir()
	if got := DefaultDataDir(home); got != filepath.Join(home, ".pwnix") {
		t.Fatalf("fresh install: got %s", got)
	}
	if err := os.Mkdir(filepath.Join(home, ".rt-research"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := DefaultDataDir(home); got != filepath.Join(home, ".rt-research") {
		t.Fatalf("legacy only: got %s", got)
	}
	if err := os.Mkdir(filepath.Join(home, ".pwnix"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := DefaultDataDir(home); got != filepath.Join(home, ".pwnix") {
		t.Fatalf("both exist: got %s", got)
	}
}
