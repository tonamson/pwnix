// Package cloudtools holds the fixed allowlists and deterministic mappings for
// the Cloud pack: curated Prowler services/check bounds, Pacu action -> fixed
// argv mappings with read/write classification, Stratus technique -> provider
// mappings, and the declared public cloud-storage host allowlist for
// cloud_enum OSINT egress.
//
// Policy lives here, not in model-supplied arguments: builders and egress
// guards consume these values and reject anything outside the allowlists.
package cloudtools

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
)

// ResearchCloudStorageHosts is the fixed, declared public cloud-storage host
// allowlist for cloud_enum (class cloud_osint, network_mode research). The
// manifest research_hosts list must match this set exactly.
var researchCloudStorageHosts = []string{
	"s3.amazonaws.com",
	"*.s3.amazonaws.com",
	"blob.core.windows.net",
	"*.blob.core.windows.net",
	"storage.googleapis.com",
	"*.storage.googleapis.com",
	"digitaloceanspaces.com",
	"*.digitaloceanspaces.com",
	"cloudflarestorage.com",
	"*.cloudflarestorage.com",
}

// ResearchCloudStorageHosts returns a copy of the declared cloud-storage host
// allowlist in canonical order.
func ResearchCloudStorageHosts() []string {
	out := make([]string, len(researchCloudStorageHosts))
	copy(out, researchCloudStorageHosts)
	return out
}

var dnsLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// MatchResearchCloudStorageHost reports whether host is covered by the fixed
// cloud_enum allowlist. It accepts a bare DNS hostname (case-insensitive) and
// rejects URLs, ports, paths, trailing dots, wildcards, IP literals,
// whitespace, credentials, or any host whose labels are not valid DNS labels.
// Exact rules match only the exact domain; "*.suffix" rules match one or more
// valid DNS labels below suffix.
func MatchResearchCloudStorageHost(host string) bool {
	if host == "" || host != strings.TrimSpace(host) {
		return false
	}
	if strings.ContainsAny(host, " \t\r\n/\\:@?#%*") {
		return false
	}
	h := strings.ToLower(host)
	if h == "" || len(h) > 253 || strings.HasSuffix(h, ".") || strings.Contains(h, "..") || strings.HasPrefix(h, ".") {
		return false
	}
	if net.ParseIP(h) != nil {
		return false
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || !dnsLabelRe.MatchString(label) {
			return false
		}
	}
	for _, rule := range researchCloudStorageHosts {
		if strings.HasPrefix(rule, "*.") {
			suffix := strings.TrimPrefix(rule, "*.")
			if len(h) > len(suffix)+1 && strings.HasSuffix(h, "."+suffix) {
				return true
			}
			continue
		}
		if h == rule {
			return true
		}
	}
	return false
}

// ValidateResearchCloudStorageHost returns a descriptive error when host is
// not on the declared cloud-storage host allowlist.
func ValidateResearchCloudStorageHost(host string) error {
	if !MatchResearchCloudStorageHost(host) {
		return fmt.Errorf("cloudtools: host %q is not on the cloud storage host allowlist", host)
	}
	return nil
}

// RegionPattern is the allowlisted region regex shared by cloud manifests and
// builders. It covers common AWS/GCP region names (<area>-<direction>-<n> or
// <area>-<direction><n>) and Azure-style region names without accepting
// arbitrary tokens, shell metacharacters, or whitespace.
const RegionPattern = `^(us|eu|ap|sa|ca|me|af|il|cn|gov|au|br|jp|sg|uk|de|fr|in|kr|europe|asia|australia|southamerica|northamerica)-(east|west|north|south|central|northeast|northwest|southeast|southwest)([0-9]|-[0-9])$|^(eastus|eastus2|westus|westus2|westus3|centralus|northcentralus|southcentralus|westcentralus|canadacentral|canadaeast|brazilsouth|northeurope|westeurope|uksouth|ukwest|francecentral|germanywestcentral|switzerlandnorth|norwayeast|swedencentral|uaenorth|qatarcentral|southafricanorth|centralindia|southindia|westindia|japaneast|japanwest|koreacentral|koreasouth|australiaeast|australiasoutheast|southeastasia|eastasia)$`

var regionPatternRe = regexp.MustCompile(RegionPattern)

// ValidRegion reports whether region matches the allowlisted region pattern.
func ValidRegion(region string) bool {
	return region != "" && regionPatternRe.MatchString(region)
}

// ---------------------------------------------------------------------------
// Prowler curated services/checks
// ---------------------------------------------------------------------------

const (
	ProwlerMaxServices  = 30
	ProwlerMaxChecks    = 50
	ProwlerCheckPattern = `^[a-z0-9_-]{1,64}$`
)

var prowlerServices = []string{
	"account",
	"acm",
	"apigateway",
	"cloudformation",
	"cloudfront",
	"cloudtrail",
	"cloudwatch",
	"codebuild",
	"cognito",
	"config",
	"dynamodb",
	"ec2",
	"ecr",
	"ecs",
	"eks",
	"elasticache",
	"elb",
	"guardduty",
	"iam",
	"kms",
	"lambda",
	"logs",
	"organizations",
	"rds",
	"route53",
	"s3",
	"secretsmanager",
	"sns",
	"sqs",
	"ssm",
}

var prowlerServiceSet = func() map[string]bool {
	set := make(map[string]bool, len(prowlerServices))
	for _, service := range prowlerServices {
		set[service] = true
	}
	return set
}()

var prowlerCheckRe = regexp.MustCompile(ProwlerCheckPattern)

var prowlerSeverities = []string{"critical", "high", "medium", "low", "informational"}

// ProwlerServices returns a copy of the curated Prowler service allowlist.
func ProwlerServices() []string {
	out := make([]string, len(prowlerServices))
	copy(out, prowlerServices)
	return out
}

// ValidProwlerService reports whether service is in the curated allowlist.
func ValidProwlerService(service string) bool {
	return prowlerServiceSet[service]
}

// ValidProwlerCheck reports whether check matches the strict check-ID regex
// and cannot be interpreted as a flag (leading hyphen rejected).
func ValidProwlerCheck(check string) bool {
	return check != "" && !strings.HasPrefix(check, "-") && prowlerCheckRe.MatchString(check)
}

// ProwlerSeverities returns a copy of the allowed Prowler severity values.
func ProwlerSeverities() []string {
	out := make([]string, len(prowlerSeverities))
	copy(out, prowlerSeverities)
	return out
}

// ValidProwlerSeverity reports whether severity is allowlisted.
func ValidProwlerSeverity(severity string) bool {
	for _, s := range prowlerSeverities {
		if severity == s {
			return true
		}
	}
	return false
}

// ValidateProwlerSelection enforces curated service bounds and strict check
// IDs; services/checks are optional but when supplied must be unique and within
// the catalog limits.
func ValidateProwlerSelection(services, checks []string) error {
	if len(services) > ProwlerMaxServices {
		return fmt.Errorf("cloudtools: prowler services exceeds %d entries", ProwlerMaxServices)
	}
	seenServices := make(map[string]bool, len(services))
	for _, service := range services {
		if !ValidProwlerService(service) {
			return fmt.Errorf("cloudtools: prowler service %q is not in the curated allowlist", service)
		}
		if seenServices[service] {
			return fmt.Errorf("cloudtools: duplicate prowler service %q", service)
		}
		seenServices[service] = true
	}
	if len(checks) > ProwlerMaxChecks {
		return fmt.Errorf("cloudtools: prowler checks exceeds %d entries", ProwlerMaxChecks)
	}
	seenChecks := make(map[string]bool, len(checks))
	for _, check := range checks {
		if !ValidProwlerCheck(check) {
			return fmt.Errorf("cloudtools: prowler check %q does not match %s", check, ProwlerCheckPattern)
		}
		if seenChecks[check] {
			return fmt.Errorf("cloudtools: duplicate prowler check %q", check)
		}
		seenChecks[check] = true
	}
	return nil
}

// ---------------------------------------------------------------------------
// Pacu curated actions -> fixed argv + read/write classification
// ---------------------------------------------------------------------------

// PacuAction describes one curated Pacu action. Argv is the complete fixed
// tool flag slice appended after the common cloud context flags; model input
// never contributes raw argv.
type PacuAction struct {
	Action   string
	Argv     []string
	Mutating bool
}

func pacuAction(action, module string, mutating bool) PacuAction {
	return PacuAction{
		Action:   action,
		Argv:     []string{"--module", module, "--session", "pwnix-cloud"},
		Mutating: mutating,
	}
}

// pacuActions is ordered with read-only actions first, then mutating actions.
var pacuActions = []PacuAction{
	// Read-only enumeration actions.
	pacuAction("whoami", "whoami", false),
	pacuAction("list_services", "list_services", false),
	pacuAction("enum_iam", "enum_iam", false),
	pacuAction("enum_s3", "enum_s3", false),
	pacuAction("enum_ec2", "enum_ec2", false),
	pacuAction("enum_lambda", "enum_lambda", false),
	pacuAction("enum_cloudtrail", "enum_cloudtrail", false),
	pacuAction("privesc_scan", "privesc_scan", false),
	// Mutating actions (lab-cloud only, cloud_write approval).
	pacuAction("iam_backdoor_users_keys", "iam__backdoor_users_keys", true),
	pacuAction("iam_backdoor_assume_role", "iam__backdoor_assume_role", true),
	pacuAction("lambda_backdoor_new_roles", "lambda__backdoor_new_roles", true),
}

var pacuActionMap = func() map[string]PacuAction {
	m := make(map[string]PacuAction, len(pacuActions))
	for _, action := range pacuActions {
		cp := action
		cp.Argv = append([]string(nil), action.Argv...)
		m[action.Action] = cp
	}
	return m
}()

// PacuActionNames returns the curated action enum in canonical order.
func PacuActionNames() []string {
	out := make([]string, len(pacuActions))
	for i, action := range pacuActions {
		out[i] = action.Action
	}
	return out
}

// LookupPacuAction resolves a curated action to its fixed argv and read/write
// classification. Unknown actions and flag-like strings fail closed.
func LookupPacuAction(action string) (PacuAction, bool) {
	if action == "" || strings.HasPrefix(action, "-") || strings.ContainsAny(action, " \t\r\n;|&$`\"'\\") {
		return PacuAction{}, false
	}
	spec, ok := pacuActionMap[action]
	if !ok {
		return PacuAction{}, false
	}
	spec.Argv = append([]string(nil), spec.Argv...)
	return spec, true
}

// PacuMutatingActions returns the mutating action enum.
func PacuMutatingActions() []string {
	var out []string
	for _, action := range pacuActions {
		if action.Mutating {
			out = append(out, action.Action)
		}
	}
	return out
}

// PacuReadActions returns the read-only action enum.
func PacuReadActions() []string {
	var out []string
	for _, action := range pacuActions {
		if !action.Mutating {
			out = append(out, action.Action)
		}
	}
	return out
}

// IsPacuMutating reports whether action is a curated mutating action.
func IsPacuMutating(action string) bool {
	spec, ok := LookupPacuAction(action)
	return ok && spec.Mutating
}

// ---------------------------------------------------------------------------
// Stratus Red Team curated technique -> provider mapping
// ---------------------------------------------------------------------------

// StratusTechnique describes one curated Stratus Red Team technique. Argv is
// the fixed tool flags appended after the common cloud context flags; it
// always requests detonation followed by cleanup so the wrapper emits cleanup
// status JSON.
type StratusTechnique struct {
	ID       string
	Provider string
	Argv     []string
}

func stratusTechnique(id, provider string) StratusTechnique {
	return StratusTechnique{
		ID:       id,
		Provider: provider,
		Argv:     []string{"--technique", id, "--detonate", "--cleanup"},
	}
}

var stratusTechniques = []StratusTechnique{
	// AWS
	stratusTechnique("aws.credential-access.ec2-steal-instance-credentials", "aws"),
	stratusTechnique("aws.defense-evasion.cloudtrail-delete", "aws"),
	stratusTechnique("aws.defense-evasion.cloudtrail-stop", "aws"),
	stratusTechnique("aws.persistence.iam-create-admin-user", "aws"),
	stratusTechnique("aws.persistence.iam-create-user-login-profile", "aws"),
	stratusTechnique("aws.exfiltration.ec2-security-group-open-port-22-ingress", "aws"),
	// Azure
	stratusTechnique("azure.persistence.create-user-account", "azure"),
	stratusTechnique("azure.persistence.add-user-to-group", "azure"),
	stratusTechnique("azure.defense-evasion.delete-webapp", "azure"),
	// GCP
	stratusTechnique("gcp.persistence.create-admin-service-account", "gcp"),
	stratusTechnique("gcp.persistence.create-service-account-key", "gcp"),
	stratusTechnique("gcp.privilege-escalation.impersonate-service-accounts", "gcp"),
}

var stratusTechniqueMap = func() map[string]StratusTechnique {
	m := make(map[string]StratusTechnique, len(stratusTechniques))
	for _, tech := range stratusTechniques {
		cp := tech
		cp.Argv = append([]string(nil), tech.Argv...)
		m[tech.ID] = cp
	}
	return m
}()

// StratusTechniqueIDs returns the curated technique enum in canonical order.
func StratusTechniqueIDs() []string {
	out := make([]string, len(stratusTechniques))
	for i, tech := range stratusTechniques {
		out[i] = tech.ID
	}
	return out
}

// LookupStratusTechnique resolves a curated technique to its fixed argv and
// provider. Unknown or injection-like technique IDs fail closed.
func LookupStratusTechnique(id string) (StratusTechnique, bool) {
	if id == "" || strings.HasPrefix(id, "-") || strings.ContainsAny(id, " \t\r\n;|&$`\"'\\") {
		return StratusTechnique{}, false
	}
	tech, ok := stratusTechniqueMap[id]
	if !ok {
		return StratusTechnique{}, false
	}
	tech.Argv = append([]string(nil), tech.Argv...)
	return tech, true
}

// StratusProviderForTechnique returns the provider mapped to a curated
// technique.
func StratusProviderForTechnique(id string) (string, bool) {
	tech, ok := LookupStratusTechnique(id)
	if !ok {
		return "", false
	}
	return tech.Provider, true
}

// StratusTechniquesForProvider returns curated techniques for aws, azure, or
// gcp in canonical order.
func StratusTechniquesForProvider(provider string) []string {
	var out []string
	for _, tech := range stratusTechniques {
		if tech.Provider == provider {
			out = append(out, tech.ID)
		}
	}
	sort.Strings(out)
	return out
}

// ValidateStratusTechniqueProvider enforces the curated technique allowlist and
// provider match (e.g. an aws technique cannot run with an azure context).
func ValidateStratusTechniqueProvider(id, provider string) error {
	tech, ok := LookupStratusTechnique(id)
	if !ok {
		return fmt.Errorf("cloudtools: stratus technique %q is not in the curated allowlist", id)
	}
	switch provider {
	case "aws", "azure", "gcp":
	default:
		return fmt.Errorf("cloudtools: unsupported provider %q", provider)
	}
	if tech.Provider != provider {
		return fmt.Errorf("cloudtools: stratus technique %q belongs to provider %q, not %q", id, tech.Provider, provider)
	}
	return nil
}
