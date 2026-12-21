package toolcatalog

import (
	"fmt"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"pwnix/internal/cloudtools"
	"pwnix/internal/intel"
)

const (
	cloudToolProwler    = "prowler_scan"
	cloudToolScoutsuite = "scoutsuite_scan"
	cloudToolPacu       = "pacu_action"
	cloudToolStratus    = "stratus_run"
	cloudToolCloudEnum  = "cloud_enum_scan"

	cloudProwlerBinary    = "/usr/local/bin/pwnix-prowler"
	cloudScoutsuiteBinary = "/usr/local/bin/pwnix-cloud-scoutsuite"
	cloudPacuBinary       = "/usr/local/bin/pwnix-pacu"
	cloudStratusBinary    = "/usr/local/bin/pwnix-stratus"
	cloudEnumBinary       = "/usr/local/bin/pwnix-cloud-enum"

	cloudKeywordPattern = `^[a-z0-9][a-z0-9-]{1,62}$`
	cloudIDPattern      = `^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`
)

var (
	cloudIDRe             = regexp.MustCompile(cloudIDPattern)
	cloudKeywordRe        = regexp.MustCompile(cloudKeywordPattern)
	cloudProviderAllowed  = map[string]bool{"aws": true, "azure": true, "gcp": true}
	cloudSafeEndpointPath = regexp.MustCompile(`^/[A-Za-z0-9._/-]*$`)
)

func init() {
	mustRegisterCloudArgBuilder(cloudToolProwler, buildProwlerArgs)
	mustRegisterCloudArgBuilder(cloudToolScoutsuite, buildScoutsuiteArgs)
	mustRegisterCloudArgBuilder(cloudToolPacu, buildPacuArgs)
	mustRegisterCloudArgBuilder(cloudToolStratus, buildStratusArgs)
	mustRegisterCloudArgBuilder(cloudToolCloudEnum, buildCloudEnumArgs)
}

func mustRegisterCloudArgBuilder(name string, fn ArgBuilder) {
	if err := RegisterArgBuilder(name, fn); err != nil {
		panic(fmt.Sprintf("toolcatalog: register cloud arg builder %s: %v", name, err))
	}
}

type cloudBuildValues struct {
	provider          string
	providerAccountID string
	accountID         string
	region            string
	endpoint          string
	credentialRef     string
}

func requireCloudToolIdentity(m Manifest, wantName, wantBinary string) error {
	if m.Name != wantName {
		return fmt.Errorf("cloud builder %s cannot build manifest %q", wantName, m.Name)
	}
	if m.Binary != wantBinary {
		return fmt.Errorf("cloud manifest %s binary must be %s; got %q", wantName, wantBinary, m.Binary)
	}
	if len(m.ArgvPrefix) != 1 || m.ArgvPrefix[0] != wantBinary {
		return fmt.Errorf("cloud manifest %s argv_prefix must be [%s]", wantName, wantBinary)
	}
	return nil
}

func validateCloudObjectFields(obj map[string]any, allowed ...string) error {
	set := make(map[string]bool, len(allowed))
	for _, field := range allowed {
		set[field] = true
	}
	for field := range obj {
		if !set[field] {
			return fmt.Errorf("unknown cloud argument field %q", field)
		}
	}
	return nil
}

func validateCloudNonSecret(field, value string) error {
	if value == "" || value != strings.TrimSpace(value) {
		return fmt.Errorf("%s is required and must not have surrounding whitespace", field)
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return fmt.Errorf("%s must not contain control characters", field)
		}
	}
	if strings.Contains(value, "{{") || strings.Contains(value, "}}") {
		return fmt.Errorf("%s must not contain credential placeholders", field)
	}
	if strings.ContainsAny(value, "`$;|&<>\"'\\") {
		return fmt.Errorf("%s contains unsupported shell metacharacters", field)
	}
	if redacted := intel.RedactSecrets(value, nil); redacted != value {
		return fmt.Errorf("%s must not contain raw secret material", field)
	}
	return nil
}

func validateCloudIDField(field, value string) (string, error) {
	if !cloudIDRe.MatchString(value) {
		return "", fmt.Errorf("%s must match %s", field, cloudIDPattern)
	}
	if err := validateCloudNonSecret(field, value); err != nil {
		return "", err
	}
	return value, nil
}

func requireCloudStringField(obj map[string]any, field string) (string, error) {
	raw, ok := obj[field]
	if !ok {
		return "", fmt.Errorf("%s is required", field)
	}
	value, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("%s must be a string", field)
	}
	return value, nil
}

func validateCloudEndpoint(raw string) (string, error) {
	if raw == "" || len(raw) > 512 {
		return "", fmt.Errorf("endpoint is required and must be at most 512 characters")
	}
	if raw != strings.TrimSpace(raw) {
		return "", fmt.Errorf("endpoint must not have surrounding whitespace")
	}
	for _, r := range raw {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		case r == ':' || r == '/' || r == '.' || r == '-' || r == '_' || r == '~':
		default:
			return "", fmt.Errorf("endpoint contains unsupported character %q", r)
		}
	}
	if err := validateCloudNonSecret("endpoint", raw); err != nil {
		return "", err
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("endpoint is invalid: %v", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", fmt.Errorf("endpoint scheme must be http or https; got %q", u.Scheme)
	}
	if u.Opaque != "" || u.Host == "" || u.Hostname() == "" {
		return "", fmt.Errorf("endpoint must include a host")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("endpoint must not include credentials, query, or fragment")
	}
	if u.Path != "" && u.Path != "/" {
		if !cloudSafeEndpointPath.MatchString(u.Path) || strings.Contains(u.Path, "..") || path.Clean(u.Path) != u.Path {
			return "", fmt.Errorf("endpoint path is invalid")
		}
	}
	return raw, nil
}

func validateCloudTimeout(obj map[string]any, manifest Manifest) error {
	raw, ok := obj["timeout_s"]
	if !ok {
		return nil
	}
	timeout, err := JSONIntValue(raw)
	if err != nil {
		return fmt.Errorf("timeout_s %w", err)
	}
	if timeout < 1 || timeout > manifest.TimeoutMaxS {
		return fmt.Errorf("timeout_s must be between 1 and %d; got %d", manifest.TimeoutMaxS, timeout)
	}
	return nil
}

func validateCloudRegionArg(obj map[string]any, resolvedRegion string) error {
	raw, ok := obj["region"]
	if !ok {
		return nil
	}
	region, ok := raw.(string)
	if !ok {
		return fmt.Errorf("region must be a string")
	}
	if !cloudtools.ValidRegion(region) {
		return fmt.Errorf("region %q is not allowlisted", region)
	}
	if region != resolvedRegion {
		return fmt.Errorf("region argument does not match resolved scope region")
	}
	return nil
}

func resolveCloudContext(m Manifest, obj map[string]any, ctx ArgBuildContext) (cloudBuildValues, error) {
	accountID, err := requireCloudStringField(obj, "cloud_account_id")
	if err != nil {
		return cloudBuildValues{}, err
	}
	if accountID, err = validateCloudIDField("cloud_account_id", accountID); err != nil {
		return cloudBuildValues{}, err
	}
	credentialRef, err := requireCloudStringField(obj, "credential_ref")
	if err != nil {
		return cloudBuildValues{}, err
	}
	if credentialRef, err = validateCloudIDField("credential_ref", credentialRef); err != nil {
		return cloudBuildValues{}, err
	}

	provider := ctx.CloudProvider
	if !cloudProviderAllowed[provider] {
		return cloudBuildValues{}, fmt.Errorf("resolved provider must be aws, azure, or gcp; got %q", provider)
	}
	if ctx.CloudProviderAccountID == "" {
		return cloudBuildValues{}, fmt.Errorf("resolved provider account ID is required")
	}
	providerAccountID, err := validateCloudIDField("provider account ID", ctx.CloudProviderAccountID)
	if err != nil {
		return cloudBuildValues{}, err
	}
	if ctx.CloudAccountID == "" {
		return cloudBuildValues{}, fmt.Errorf("resolved cloud account ID is required")
	}
	resolvedAccountID, err := validateCloudIDField("resolved cloud account ID", ctx.CloudAccountID)
	if err != nil {
		return cloudBuildValues{}, err
	}
	if resolvedAccountID != accountID {
		return cloudBuildValues{}, fmt.Errorf("cloud_account_id does not match resolved cloud account")
	}
	if ctx.CredentialRef == "" {
		return cloudBuildValues{}, fmt.Errorf("resolved credential_ref is required")
	}
	resolvedCredentialRef, err := validateCloudIDField("resolved credential_ref", ctx.CredentialRef)
	if err != nil {
		return cloudBuildValues{}, err
	}
	if resolvedCredentialRef != credentialRef {
		return cloudBuildValues{}, fmt.Errorf("credential_ref does not match resolved credential scope")
	}
	if ctx.Region == "" || !cloudtools.ValidRegion(ctx.Region) {
		return cloudBuildValues{}, fmt.Errorf("resolved region %q is not allowlisted", ctx.Region)
	}
	if err := validateCloudRegionArg(obj, ctx.Region); err != nil {
		return cloudBuildValues{}, err
	}
	endpoint, err := validateCloudEndpoint(ctx.Endpoint)
	if err != nil {
		return cloudBuildValues{}, err
	}
	if err := validateCloudTimeout(obj, m); err != nil {
		return cloudBuildValues{}, err
	}
	return cloudBuildValues{
		provider:          provider,
		providerAccountID: providerAccountID,
		accountID:         resolvedAccountID,
		region:            ctx.Region,
		endpoint:          endpoint,
		credentialRef:     resolvedCredentialRef,
	}, nil
}

func cloudContextArgv(binary string, values cloudBuildValues) []string {
	return []string{
		binary,
		"--provider", values.provider,
		"--account-id", values.providerAccountID,
		"--account-ref", values.accountID,
		"--region", values.region,
		"--endpoint", values.endpoint,
		"--profile", "pwnix-cloud",
		"--output=json",
	}
}

func cloudStringSliceField(obj map[string]any, field string) ([]string, bool, error) {
	raw, ok := obj[field]
	if !ok {
		return nil, false, nil
	}
	switch items := raw.(type) {
	case []string:
		return append([]string(nil), items...), true, nil
	case []any:
		out := make([]string, 0, len(items))
		for i, item := range items {
			s, ok := item.(string)
			if !ok {
				return nil, true, fmt.Errorf("%s[%d] must be a string", field, i)
			}
			out = append(out, s)
		}
		return out, true, nil
	default:
		return nil, true, fmt.Errorf("%s must be an array of strings", field)
	}
}

func buildProwlerArgs(m Manifest, obj map[string]any, ctx ArgBuildContext) ([]string, error) {
	if err := requireCloudToolIdentity(m, cloudToolProwler, cloudProwlerBinary); err != nil {
		return nil, err
	}
	if err := validateCloudObjectFields(obj, "cloud_account_id", "credential_ref", "services", "checks", "severity", "region", "timeout_s"); err != nil {
		return nil, err
	}
	values, err := resolveCloudContext(m, obj, ctx)
	if err != nil {
		return nil, err
	}
	services, hasServices, err := cloudStringSliceField(obj, "services")
	if err != nil {
		return nil, err
	}
	checks, hasChecks, err := cloudStringSliceField(obj, "checks")
	if err != nil {
		return nil, err
	}
	if err := cloudtools.ValidateProwlerSelection(services, checks); err != nil {
		return nil, err
	}
	if hasServices && len(services) == 0 {
		return nil, fmt.Errorf("services must not be empty when provided")
	}
	if hasChecks && len(checks) == 0 {
		return nil, fmt.Errorf("checks must not be empty when provided")
	}
	argv := cloudContextArgv(m.Binary, values)
	if hasServices {
		sort.Strings(services)
		argv = append(argv, "--services", strings.Join(services, ","))
	}
	if hasChecks {
		sort.Strings(checks)
		argv = append(argv, "--checks", strings.Join(checks, ","))
	}
	if rawSeverity, ok := obj["severity"]; ok {
		severity, ok := rawSeverity.(string)
		if !ok {
			return nil, fmt.Errorf("severity must be a string")
		}
		if !cloudtools.ValidProwlerSeverity(severity) {
			return nil, fmt.Errorf("severity %q is not allowlisted", severity)
		}
		argv = append(argv, "--severity", severity)
	}
	return argv, nil
}

func buildScoutsuiteArgs(m Manifest, obj map[string]any, ctx ArgBuildContext) ([]string, error) {
	if err := requireCloudToolIdentity(m, cloudToolScoutsuite, cloudScoutsuiteBinary); err != nil {
		return nil, err
	}
	if err := validateCloudObjectFields(obj, "cloud_account_id", "credential_ref", "region", "timeout_s"); err != nil {
		return nil, err
	}
	values, err := resolveCloudContext(m, obj, ctx)
	if err != nil {
		return nil, err
	}
	argv := cloudContextArgv(m.Binary, values)
	argv = append(argv, "--output-dir", "/work/out")
	return argv, nil
}

func buildPacuArgs(m Manifest, obj map[string]any, ctx ArgBuildContext) ([]string, error) {
	if err := requireCloudToolIdentity(m, cloudToolPacu, cloudPacuBinary); err != nil {
		return nil, err
	}
	if err := validateCloudObjectFields(obj, "cloud_account_id", "credential_ref", "action", "region", "timeout_s"); err != nil {
		return nil, err
	}
	values, err := resolveCloudContext(m, obj, ctx)
	if err != nil {
		return nil, err
	}
	action, err := requireCloudStringField(obj, "action")
	if err != nil {
		return nil, err
	}
	spec, ok := cloudtools.LookupPacuAction(action)
	if !ok {
		return nil, fmt.Errorf("action %q is not in the curated Pacu action allowlist", action)
	}
	argv := cloudContextArgv(m.Binary, values)
	argv = append(argv, spec.Argv...)
	return argv, nil
}

func buildStratusArgs(m Manifest, obj map[string]any, ctx ArgBuildContext) ([]string, error) {
	if err := requireCloudToolIdentity(m, cloudToolStratus, cloudStratusBinary); err != nil {
		return nil, err
	}
	if err := validateCloudObjectFields(obj, "cloud_account_id", "credential_ref", "technique_id", "region", "cleanup", "timeout_s"); err != nil {
		return nil, err
	}
	if rawCleanup, ok := obj["cleanup"]; ok {
		cleanup, ok := rawCleanup.(bool)
		if !ok {
			return nil, fmt.Errorf("cleanup must be a boolean")
		}
		if !cleanup {
			return nil, fmt.Errorf("cleanup cannot be disabled; curated stratus techniques always require cleanup")
		}
	}
	values, err := resolveCloudContext(m, obj, ctx)
	if err != nil {
		return nil, err
	}
	techniqueID, err := requireCloudStringField(obj, "technique_id")
	if err != nil {
		return nil, err
	}
	if err := cloudtools.ValidateStratusTechniqueProvider(techniqueID, values.provider); err != nil {
		return nil, err
	}
	tech, ok := cloudtools.LookupStratusTechnique(techniqueID)
	if !ok {
		return nil, fmt.Errorf("technique_id %q is not in the curated Stratus technique allowlist", techniqueID)
	}
	argv := cloudContextArgv(m.Binary, values)
	argv = append(argv, tech.Argv...)
	return argv, nil
}

func buildCloudEnumArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if err := requireCloudToolIdentity(m, cloudToolCloudEnum, cloudEnumBinary); err != nil {
		return nil, err
	}
	if err := validateCloudObjectFields(obj, "keyword", "timeout_s"); err != nil {
		return nil, err
	}
	keyword, err := requireCloudStringField(obj, "keyword")
	if err != nil {
		return nil, err
	}
	if !cloudKeywordRe.MatchString(keyword) {
		return nil, fmt.Errorf("keyword must match %s", cloudKeywordPattern)
	}
	if err := validateCloudNonSecret("keyword", keyword); err != nil {
		return nil, err
	}
	if err := validateCloudTimeout(obj, m); err != nil {
		return nil, err
	}
	return []string{m.Binary, "--keyword", keyword, "--output=json"}, nil
}
