package toolcatalog

import (
	"fmt"
	"strings"
	"sync"

	"pwnix/internal/policy"
)

// ArgBuildContext carries non-secret, already-validated resolution context
// for argument builders (for example the cloud provider/account/region/endpoint
// resolved from PreviewScope). Secrets never appear here.
type ArgBuildContext struct {
	CloudProvider          string
	CloudProviderAccountID string
	CloudAccountID         string
	Region                 string
	Endpoint               string
	CredentialRef          string
	// DestinationPath is the validated fixed path/name from the staged
	// channel plan (M9 exfil_send). Never agent-supplied.
	DestinationPath string
}

// ArgBuilder builds the fixed argv for one tool manifest from an already
// schema-validated argument map and non-secret build context. Builders must
// return separate argv elements and may only emit allowlisted credential/proxy
// placeholders for non-cloud credential tools; cloud tools use injected
// credential files and emit no credential placeholder.
type ArgBuilder func(Manifest, map[string]any, ArgBuildContext) ([]string, error)

var (
	argBuildersMu sync.RWMutex
	argBuilders   = map[string]ArgBuilder{}
)

// RegisterArgBuilder registers a named argument builder (keyed by manifest
// name). Duplicate, empty, or nil registrations are rejected. Pack
// implementations register in init() from args_*.go.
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

// BuildArgs returns the complete argv for manifest and validated args. An
// optional ArgBuildContext supplies non-secret resolution context (required by
// cloud builders). It consults the builder registry first, then the existing
// built-in builders, and validates credential placeholders in the resulting
// argv. Cloud manifests use post-start credential file injection and must not
// place credential placeholders in argv.
func BuildArgs(manifest Manifest, args map[string]any, ctx ...ArgBuildContext) ([]string, error) {
	var (
		argv []string
		err  error
	)
	if fn, ok := lookupArgBuilder(manifest.Name); ok {
		var buildCtx ArgBuildContext
		if len(ctx) > 0 {
			buildCtx = ctx[0]
		}
		argv, err = fn(manifest, args, buildCtx)
	} else {
		argv, err = builtinArgBuilder(manifest, args)
	}
	if err != nil {
		return nil, err
	}
	if err := ValidateCredentialPlaceholders(argv); err != nil {
		return nil, fmt.Errorf("invalid credential placeholder in argv: %w", err)
	}
	cloudFileCreds := manifest.Pack == policy.PackCloud && manifest.UsesCredentials
	if cloudFileCreds && argvUsesCredentialPlaceholder(argv) {
		return nil, fmt.Errorf("manifest %q uses injected credential files and must not place credential placeholders in argv", manifest.Name)
	}
	// U2 helper-based tools (for example Certipy auth) consume staged
	// credential files under /work/.rt instead of argv placeholders.
	stagedFileCreds := manifest.UsesCredentials && argvUsesStagedCredentialFile(argv)
	allowCredentialless := manifestAllowsCredentiallessArgs(manifest, args)
	if manifest.CredentialsOptional {
		ref, _ := args["credential_ref"].(string)
		allowCredentialless = strings.TrimSpace(ref) == ""
	}
	if manifest.UsesCredentials && !cloudFileCreds && !stagedFileCreds && !argvUsesCredentialPlaceholder(argv) && !allowCredentialless {
		return nil, fmt.Errorf("manifest %q uses_credentials but builder argv contains no credential placeholder", manifest.Name)
	}
	return argv, nil
}

func manifestAllowsCredentiallessArgs(manifest Manifest, args map[string]any) bool {
	if !manifestAllowsOptionalCredential(manifest) {
		return false
	}
	action, _ := args["action"].(string)
	return action == "GetNPUsers"
}

func argvUsesStagedCredentialFile(argv []string) bool {
	for _, arg := range argv {
		if arg == "/work/.rt/cred.json" || arg == "/work/.rt/cert.pfx" || arg == "/run/rt-cred/cred" || arg == "/work/creds/kubeconfig" || arg == "/work/creds/id_ed25519" {
			return true
		}
	}
	return false
}
