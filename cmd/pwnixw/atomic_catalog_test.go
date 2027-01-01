package main

import (
	"path/filepath"
	"testing"

	"pwnix/internal/config"
)

// TestAtomicCatalogAbsent pins the B1 fix: a missing atomic catalog directory
// is detected as "absent" (so worker boot degrades gracefully instead of
// exiting), while an existing directory is not (a present-but-invalid catalog
// stays a fatal misconfiguration handled by the caller).
func TestAtomicCatalogAbsent(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	if !atomicCatalogAbsent(config.Config{AtomicCatalogDir: missing}) {
		t.Fatalf("expected absent=true for missing dir %q", missing)
	}

	present := t.TempDir()
	if atomicCatalogAbsent(config.Config{AtomicCatalogDir: present}) {
		t.Fatalf("expected absent=false for existing dir %q", present)
	}
}
