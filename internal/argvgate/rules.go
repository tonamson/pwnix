package argvgate

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"pwnix/internal/toolcatalog"
)

// RiskClass is the rule risk classification.
type RiskClass string

const (
	RiskLow      RiskClass = "low"
	RiskMedium   RiskClass = "medium"
	RiskHigh     RiskClass = "high"
	RiskCritical RiskClass = "critical"
)

// Network modes supported by the argv gate. These map onto the existing
// executor network modes: none/offline -> offline network, proxy -> engagement
// egress proxy, gateway -> per-segment L3 gateway.
const (
	NetworkNone    = "none"
	NetworkOffline = "offline"
	NetworkProxy   = "proxy"
	NetworkGateway = "gateway"
)

// SafeRedirect is a rule-approved redirect target.
type SafeRedirect struct {
	Fd     int    `json:"fd"`
	Op     string `json:"op"`
	Target string `json:"target"`
}

// ValidatedCommand is the rule validator result. NetworkMode may narrow the
// rule's declared network mode (never widen it); empty inherits the rule mode.
type ValidatedCommand struct {
	Name        string   `json:"name"`
	Argv        []string `json:"argv"`
	Targets     []string `json:"targets"`
	NetworkMode string   `json:"network_mode,omitempty"`
}

// Rule is one closed allowlist entry for a canonical executable basename.
type Rule struct {
	Name               string
	Paths              []string
	AllowPipelineIn    bool
	AllowPipelineOut   bool
	NetworkMode        string
	RequiresCredential bool
	MaxArgs            int
	Validate           func(argv []string, env []EnvAssignment) (ValidatedCommand, error)
	ExtractTargets     func(argv []string) ([]string, error)
	Risk               string
	ApprovalClass      string
	RequiresApproval   bool
	LabOnly            bool
	LabProfile         string
	OutputParser       string
	RedirectAllowed    func(Redirect) (SafeRedirect, error)
}

// Target is a normalized network target extracted from a validated command.
// Kind is "url" (full HTTP(S) URL, checked with scope.CheckURL) or "host"
// (canonical host:port, checked with scope.CheckHost).
type Target struct {
	Kind   string `json:"kind"`
	Raw    string `json:"raw"`
	Scheme string `json:"scheme,omitempty"`
	Host   string `json:"host"`
	IP     string `json:"ip,omitempty"`
	Port   int    `json:"port"`
}

var safeFilenamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
var inputArtifactIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// ValidateInputArtifactID validates the safe gated_bash input artifact id
// format accepted by the manifest schema and executor staging path.
func ValidateInputArtifactID(id string) error {
	if !inputArtifactIDPattern.MatchString(id) {
		return errors.New("argvgate: input artifact id is not safe")
	}
	return nil
}

// ValidateInputArtifactName validates the safe staged basename under
// /work/input for gated_bash. It rejects path separators, traversal, control
// characters, leading dots, and names longer than 64 characters.
func ValidateInputArtifactName(name string) error {
	if name == "" || strings.ContainsAny(name, "/\\") || strings.Contains(name, "..") || !safeFilenamePattern.MatchString(name) {
		return errors.New("argvgate: input artifact name is not safe")
	}
	return nil
}

// ValidateEnv enforces the closed input environment allowlist: only LC_ALL=C
// and LANG=C, with no duplicates and no other variables or values.
func ValidateEnv(env []EnvAssignment) error {
	seen := make(map[string]bool, len(env))
	for _, e := range env {
		if e.Name != "LC_ALL" && e.Name != "LANG" {
			return errors.New("argvgate: environment variable is not allowed")
		}
		if e.Value != "C" {
			return errors.New("argvgate: environment variable value is not allowed")
		}
		if seen[e.Name] {
			return errors.New("argvgate: duplicate environment assignment")
		}
		seen[e.Name] = true
	}
	return nil
}

// SafeRedirectFor validates a redirect against the shared safe redirect
// policy: stdout only, ">" or ">>", target /dev/null or a single safe filename
// directly under /work/out.
func SafeRedirectFor(r Redirect) (SafeRedirect, error) {
	if r.Fd != 1 {
		return SafeRedirect{}, errors.New("argvgate: only stdout redirects are allowed")
	}
	if r.Op != ">" && r.Op != ">>" {
		return SafeRedirect{}, errors.New("argvgate: redirect operator is not allowed")
	}
	if r.Target == "" || strings.TrimSpace(r.Target) != r.Target {
		return SafeRedirect{}, errors.New("argvgate: redirect target is invalid")
	}
	for _, runeVal := range r.Target {
		if runeVal == 0 || unicode.IsControl(runeVal) || unicode.IsSpace(runeVal) {
			return SafeRedirect{}, errors.New("argvgate: redirect target contains invalid characters")
		}
	}
	if r.Target == "/dev/null" {
		return SafeRedirect{Fd: 1, Op: r.Op, Target: "/dev/null"}, nil
	}
	const outPrefix = "/work/out/"
	if !strings.HasPrefix(r.Target, outPrefix) {
		return SafeRedirect{}, errors.New("argvgate: redirect target is outside /work/out")
	}
	name := strings.TrimPrefix(r.Target, outPrefix)
	if name == "" || strings.ContainsAny(name, "/\\") || strings.Contains(name, "..") || !safeFilenamePattern.MatchString(name) {
		return SafeRedirect{}, errors.New("argvgate: redirect target name is not safe")
	}
	if path.Clean(r.Target) != r.Target {
		return SafeRedirect{}, errors.New("argvgate: redirect target is not clean")
	}
	return SafeRedirect{Fd: 1, Op: r.Op, Target: r.Target}, nil
}

// ValidateWorkInputPath allows reading one regular file directly under
// /work/input or /work/data (staged read-only inputs); writes/other paths are
// rejected.
func ValidateWorkInputPath(raw string) error {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return errors.New("argvgate: input path is required")
	}
	if len(raw) > 512 {
		return errors.New("argvgate: input path exceeds maximum length")
	}
	for _, r := range raw {
		if r == 0 || unicode.IsControl(r) || unicode.IsSpace(r) || r == '\\' {
			return errors.New("argvgate: input path contains invalid characters")
		}
	}
	if path.Clean(raw) != raw || strings.Contains(raw, "..") {
		return errors.New("argvgate: input path must be clean")
	}
	var name string
	switch {
	case strings.HasPrefix(raw, "/work/input/"):
		name = strings.TrimPrefix(raw, "/work/input/")
	case strings.HasPrefix(raw, "/work/data/"):
		name = strings.TrimPrefix(raw, "/work/data/")
	default:
		return errors.New("argvgate: input path must be under /work/input or /work/data")
	}
	if name == "" || strings.Contains(name, "/") || !safeFilenamePattern.MatchString(name) {
		return errors.New("argvgate: input path filename is not safe")
	}
	return nil
}

// ParseTarget validates and normalizes a URL or host:port target. Bare hosts,
// CIDRs, URLs with userinfo, localhost, and dangerous IP literals fail closed.
func ParseTarget(raw string) (Target, error) {
	if raw == "" || strings.TrimSpace(raw) != raw || len(raw) > 2048 {
		return Target{}, errors.New("argvgate: invalid target")
	}
	for _, r := range raw {
		if r == 0 || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.IsSpace(r) {
			return Target{}, errors.New("argvgate: invalid target")
		}
	}
	if strings.Contains(raw, "://") {
		validated, err := toolcatalog.ValidateURLTarget(raw)
		if err != nil {
			return Target{}, errors.New("argvgate: invalid target URL")
		}
		u, err := url.Parse(validated)
		if err != nil || u.Hostname() == "" || u.User != nil {
			return Target{}, errors.New("argvgate: invalid target URL")
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return Target{}, errors.New("argvgate: invalid target URL scheme")
		}
		host := u.Hostname()
		ip := ""
		if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
			addr = addr.Unmap()
			if _, err := toolcatalog.ValidateIP(addr.String()); err != nil {
				return Target{}, errors.New("argvgate: target address is not allowed")
			}
			host = addr.String()
			ip = host
		} else {
			normalized, err := toolcatalog.ValidateHostname(host)
			if err != nil {
				return Target{}, errors.New("argvgate: invalid target host")
			}
			host = normalized
		}
		port := 80
		if scheme == "https" {
			port = 443
		}
		if rawPort := u.Port(); rawPort != "" {
			p, err := strconv.Atoi(rawPort)
			if err != nil || p < 1 || p > 65535 {
				return Target{}, errors.New("argvgate: invalid target port")
			}
			port = p
		}
		return Target{
			Kind:   "url",
			Raw:    validated,
			Scheme: scheme,
			Host:   host,
			IP:     ip,
			Port:   port,
		}, nil
	}
	if strings.ContainsAny(raw, "/@?#\\") {
		return Target{}, errors.New("argvgate: target must be a URL or host:port")
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil || host == "" || portStr == "" {
		return Target{}, errors.New("argvgate: target must be a URL or host:port")
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return Target{}, errors.New("argvgate: invalid target port")
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return Target{}, errors.New("argvgate: invalid target port")
	}
	ip := ""
	canonicalHost := ""
	if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
		if addr.Zone() != "" {
			return Target{}, errors.New("argvgate: target address is not allowed")
		}
		addr = addr.Unmap()
		if _, err := toolcatalog.ValidateIP(addr.String()); err != nil {
			return Target{}, errors.New("argvgate: target address is not allowed")
		}
		canonicalHost = addr.String()
		ip = canonicalHost
	} else {
		normalized, err := toolcatalog.ValidateHostname(host)
		if err != nil {
			return Target{}, errors.New("argvgate: invalid target host")
		}
		canonicalHost = normalized
	}
	return Target{
		Kind: "host",
		Raw:  net.JoinHostPort(canonicalHost, strconv.Itoa(port)),
		Host: canonicalHost,
		IP:   ip,
		Port: port,
	}, nil
}

// ValidateTargetString validates a target string returned by a rule extractor.
func ValidateTargetString(raw string) (Target, error) {
	return ParseTarget(raw)
}

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(password|passwd|passphrase|secret|client_secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|authorization|bearer)\s*[:=]`),
	regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{4,}`),
	regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),
	regexp.MustCompile(`://[^/\s@]+:[^/\s@]*@`),
	regexp.MustCompile(`://[^/\s@]+@`),
	regexp.MustCompile(`(?i)\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b`),
}

// ContainsSecretBearingValue reports whether s looks like it carries a secret
// (credential header, URL userinfo, token/password assignment, cloud key,
// private key block). The caller rejects the command fail-closed without
// echoing s.
func ContainsSecretBearingValue(s string) bool {
	if s == "" {
		return false
	}
	for _, re := range secretPatterns {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

func validateCredentialPlaceholdersArgv(argv []string) error {
	if err := toolcatalog.ValidateCredentialPlaceholders(argv); err != nil {
		return errors.New("argvgate: unknown or malformed credential placeholder")
	}
	return nil
}

func copyStrings(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func copyRule(r Rule) Rule {
	r.Paths = copyStrings(r.Paths)
	return r
}

func formatRuleError(rule string, format string, args ...any) error {
	return fmt.Errorf("argvgate: %s: %s", rule, fmt.Sprintf(format, args...))
}
