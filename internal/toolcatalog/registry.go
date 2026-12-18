package toolcatalog

import (
	"fmt"
	"strings"
	"sync"
)

// ArgBuilder builds the fixed argv for one tool manifest from an already
// schema-validated argument map. Builders must return separate argv elements
// and may only emit allowlisted credential/proxy placeholders.
type ArgBuilder func(Manifest, map[string]any) ([]string, error)

var (
	argBuildersMu sync.RWMutex
	argBuilders   = map[string]ArgBuilder{}
)

// RegisterArgBuilder registers a named argument builder (keyed by manifest
// name). Duplicate, empty, or nil registrations are rejected. Pack
// implementations register in init() from args_apt.go/args_web2.go.
func RegisterArgBuilder(name string, fn ArgBuilder) error {
	if strings.TrimSpace(name) == "" || name != strings.TrimSpace(name) {
		return fmt.Errorf("toolcatalog: arg builder name is required")
	}
	if fn == nil {
		return fmt.Errorf("toolcatalog: arg builder %q is nil", name)
	}
	argBuildersMu.Lock()
	defer argBuildersMu.Unlock()
	if _, exists := argBuilders[name]; exists {
		return fmt.Errorf("toolcatalog: duplicate arg builder %q", name)
	}
	argBuilders[name] = fn
	return nil
}

func lookupArgBuilder(name string) (ArgBuilder, bool) {
	argBuildersMu.RLock()
	defer argBuildersMu.RUnlock()
	fn, ok := argBuilders[name]
	return fn, ok
}

// BuildArgs returns the complete argv for manifest and validated args. It
// consults the builder registry first, then the existing built-in builders,
// and validates credential placeholders in the resulting argv.
func BuildArgs(manifest Manifest, args map[string]any) ([]string, error) {
	var (
		argv []string
		err  error
	)
	if fn, ok := lookupArgBuilder(manifest.Name); ok {
		argv, err = fn(manifest, args)
	} else {
		argv, err = builtinArgBuilder(manifest, args)
	}
	if err != nil {
		return nil, err
	}
	if err := ValidateCredentialPlaceholders(argv); err != nil {
		return nil, fmt.Errorf("invalid credential placeholder in argv: %w", err)
	}
	if manifest.UsesCredentials && !argvUsesCredentialPlaceholder(argv) {
		return nil, fmt.Errorf("manifest %q uses_credentials but builder argv contains no credential placeholder", manifest.Name)
	}
	return argv, nil
}
