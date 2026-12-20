// Package envx reads process environment variables with legacy fallback.
//
// Pwnix renamed its RT_* configuration variables to PWNIX_*. To keep existing
// operator .env files working, a lookup for a PWNIX_ name transparently falls
// back to the equivalent legacy RT_ name (same suffix) when the PWNIX_ name is
// unset. Non-PWNIX names are read verbatim, so these helpers are a safe drop-in
// for os.Getenv / os.LookupEnv anywhere in the codebase.
package envx

import (
	"os"
	"strings"
)

const (
	prefix       = "PWNIX_"
	legacyPrefix = "RT_"
)

// legacyName returns the legacy RT_ variable name for a PWNIX_ name, or ""
// when name is not PWNIX_-prefixed.
func legacyName(name string) string {
	if strings.HasPrefix(name, prefix) {
		return legacyPrefix + strings.TrimPrefix(name, prefix)
	}
	return ""
}

// LookupEnv returns the value of name. When name is a PWNIX_ variable that is
// unset, it falls back to the equivalent legacy RT_ variable. The boolean
// reports whether a value was found under either name.
func LookupEnv(name string) (string, bool) {
	if v, ok := os.LookupEnv(name); ok {
		return v, true
	}
	if legacy := legacyName(name); legacy != "" {
		return os.LookupEnv(legacy)
	}
	return "", false
}

// Getenv returns the value of name, falling back to the equivalent legacy RT_
// variable when name is an unset PWNIX_ variable.
func Getenv(name string) string {
	v, _ := LookupEnv(name)
	return v
}
