package envx_test

import (
	"os"
	"testing"

	"pwnix/internal/envx"
)

func TestGetenvLegacyRTFallback(t *testing.T) {
	// Only the legacy RT_ name is set: the PWNIX_ lookup must resolve to it so
	// existing operator .env files keep working after the rename.
	os.Unsetenv("PWNIX_ENVX_EXAMPLE")
	t.Setenv("RT_ENVX_EXAMPLE", "legacy-value")

	if got := envx.Getenv("PWNIX_ENVX_EXAMPLE"); got != "legacy-value" {
		t.Fatalf("Getenv fallback = %q, want %q", got, "legacy-value")
	}
	if got, ok := envx.LookupEnv("PWNIX_ENVX_EXAMPLE"); !ok || got != "legacy-value" {
		t.Fatalf("LookupEnv fallback = (%q,%v), want (%q,true)", got, ok, "legacy-value")
	}
}

func TestGetenvPrefersNewName(t *testing.T) {
	t.Setenv("RT_ENVX_EXAMPLE", "legacy-value")
	t.Setenv("PWNIX_ENVX_EXAMPLE", "new-value")

	if got := envx.Getenv("PWNIX_ENVX_EXAMPLE"); got != "new-value" {
		t.Fatalf("Getenv = %q, want %q (new name wins)", got, "new-value")
	}
}

func TestGetenvNonPrefixedVerbatim(t *testing.T) {
	os.Unsetenv("ENVX_PLAIN")
	if got, ok := envx.LookupEnv("ENVX_PLAIN"); ok || got != "" {
		t.Fatalf("LookupEnv unset non-PWNIX = (%q,%v), want (\"\",false)", got, ok)
	}
	t.Setenv("ENVX_PLAIN", "plain")
	if got := envx.Getenv("ENVX_PLAIN"); got != "plain" {
		t.Fatalf("Getenv non-PWNIX = %q, want %q", got, "plain")
	}
}
