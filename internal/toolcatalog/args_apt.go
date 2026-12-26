package toolcatalog

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// APTSkippedManifests records APT/internals tools that are installed in the
// pinned pwnix-tools-apt:local image but cannot be exposed through a Task 9
// manifest without inventing unsupported flags or an unsafe execution mode.
// Each reason is verified against the pinned source/package noted in the
// reason and must stay in sync with the Task 13 docs/tool-packs capability
// table.
var APTSkippedManifests = map[string]string{
	"evil_winrm_exec": "omitted: pinned evil-winrm 4.1 has no non-interactive command flag (-x/--exec is not defined by its OptionParser; v4.1 only provides an interactive Readline PowerShell shell); safe non-interactive execution uses the separate winrm_powershell manifest instead",
}

// ErrGatewayPortsRequired reports that a gateway-mode scan was requested
// without explicit ports (or with top_ports, which cannot be authorized by
// explicit scope port rules). Gateway scans must name the exact ports the
// engagement scope authorizes; fail closed before approval or container start.
var ErrGatewayPortsRequired = errors.New("toolcatalog: gateway scan requires explicit ports")

const (
	aptImageRef = "pwnix-tools-apt:local"

	nmapBinary            = "/usr/bin/nmap"
	nmapMaxPortSpecLen    = 512
	nmapMaxPortSpecExpand = 256
	nmapMaxScripts        = 8
	impacketSecrets       = "/usr/local/bin/impacket-secretsdump"
	impacketGetNP         = "/usr/local/bin/impacket-GetNPUsers"
	impacketGetSPN        = "/usr/local/bin/impacket-GetUserSPNs"
	impacketSMBClient     = "/usr/local/bin/impacket-smbclient"
	impacketWMIExec       = "/usr/local/bin/impacket-wmiexec"
	// lookupsid.py is installed by the pinned Impacket wheel in the apt image;
	// the image does not add a /usr/local/bin/impacket-lookupsid symlink.
	impacketLookupSID     = "/opt/venv/bin/lookupsid.py"
	impacketRPCDump       = "/opt/venv/bin/rpcdump.py"
	impacketSMBList       = "/opt/rt/bin/pwnix-impacket-smbclient-ls.py"
	impacketSPNsPath      = "/work/out/spns.txt"
	impacketUsersFile     = "/work/data/users-small"
	bloodhoundBinary      = "/usr/local/bin/bloodhound-collect"
	certipyBinary         = "/opt/venv/bin/certipy"
	certipyAuthHelper     = "/opt/rt/bin/pwnix-certipy-auth.py"
	kerbruteBinary        = "/usr/local/bin/kerbrute"
	kerbruteWrapperBinary = "/opt/rt/bin/pwnix-kerbrute-run.sh"
	winrmPSBinary         = "/opt/rt/bin/pwnix-winrm-ps.py"
	netexecBinary         = "/opt/venv/bin/nxc"
)

var (
	aptCredentialRefPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	usernamePattern         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@$-]{0,127}$`)
	aptNmapScripts          = map[string]bool{
		"http-title":         true,
		"http-headers":       true,
		"smb-os-discovery":   true,
		"smb-security-mode":  true,
		"smb2-security-mode": true,
		"ldap-rootdse":       true,
		"ssl-cert":           true,
		"krb5-enum-users":    true,
	}
	aptImpacketActions = map[string]bool{
		"secretsdump":  true,
		"GetNPUsers":   true,
		"GetUserSPNs":  true,
		"smbclient_ls": true,
		"wmiexec":      true,
		"lookupsid":    true,
		"rpcdump":      true,
	}
	aptNetExecActions = map[string]map[string]bool{
		"smb": {
			"enum_shares":   true,
			"enum_users":    true,
			"enum_pass_pol": true,
			"auth_check":    true,
		},
		"ldap": {
			"enum_users":     true,
			"enum_groups":    true,
			"enum_computers": true,
			"enum_pass_pol":  true,
			"auth_check":     true,
		},
		"winrm": {
			"auth_check": true,
			"winrm_exec": true,
		},
		"mssql": {"auth_check": true},
		"ssh":   {"auth_check": true},
	}
	aptNetExecActionFlags = map[string]string{
		"enum_shares":    "--shares",
		"enum_users":     "--users",
		"enum_groups":    "--groups",
		"enum_pass_pol":  "--pass-pol",
		"enum_computers": "--computers",
	}
)

var impacketActionPorts = map[string][]int{
	"secretsdump":  {135, 445},
	"GetNPUsers":   {88},
	"GetUserSPNs":  {88, 389, 445},
	"smbclient_ls": {445},
	"wmiexec":      {135, 445},
	"lookupsid":    {135, 445},
	"rpcdump":      {135, 445},
}

func ImpacketRequiredPorts(action string) []int {
	ports := impacketActionPorts[action]
	return append([]int(nil), ports...)
}

var (
	// aptFixedGatewayPorts lists manifest-required destination ports. When a
	// manifest has a fixed port requirement, the gateway compiler must find
	// every required port in the matched scope and restrict effective ports to
	// this set instead of authorizing every scope port.
	aptFixedGatewayPorts = map[string][]int{
		"kerbrute_enum":    {88},
		"winrm_powershell": {5985},
	}
	aptFixedGatewayProtocols = map[string][]string{
		"kerbrute_enum":    {"tcp", "udp"},
		"winrm_powershell": {"tcp"},
	}
)

// APTRequiredGatewayPorts returns the fixed destination ports a manifest
// requires, or nil when ports are supplied by the validated `ports` argument.
func APTRequiredGatewayPorts(name string) []int {
	return append([]int(nil), aptFixedGatewayPorts[name]...)
}

// APTRequiredGatewayProtocols returns the exact protocols a fixed-port
// manifest must use, or nil when the manifest has no fixed requirement.
func APTRequiredGatewayProtocols(name string) []string {
	return append([]string(nil), aptFixedGatewayProtocols[name]...)
}

// ValidateAPTRequiredGatewayProtocols fails closed when a fixed-port manifest
// no longer declares every protocol its pinned wrapper needs.
func ValidateAPTRequiredGatewayProtocols(name string, protocols []string) error {
	required := aptFixedGatewayProtocols[name]
	if len(required) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(protocols))
	for _, protocol := range protocols {
		seen[protocol] = true
	}
	for _, protocol := range required {
		if !seen[protocol] {
			return fmt.Errorf("manifest %s requires gateway protocol %q", name, protocol)
		}
	}
	return nil
}

func init() {
	mustRegisterAPTBuilder("nmap_scan", buildNmapScanArgs)
	mustRegisterAPTBuilder("impacket_action", buildImpacketActionArgs)
	mustRegisterAPTBuilder("bloodhound_collect", buildBloodHoundCollectArgs)
	mustRegisterAPTBuilder("certipy_action", buildCertipyActionArgs)
	mustRegisterAPTBuilder("kerbrute_enum", buildKerbruteEnumArgs)
	mustRegisterAPTBuilder("winrm_powershell", buildWinRMPowerShellArgs)
	mustRegisterAPTBuilder("netexec_action", buildNetExecActionArgs)
}

func mustRegisterAPTBuilder(name string, fn ArgBuilder) {
	if err := RegisterArgBuilder(name, fn); err != nil {
		panic(fmt.Sprintf("toolcatalog: register APT arg builder %s: %v", name, err))
	}
}

func aptRejectUnknownFields(obj map[string]any, allowed ...string) error {
	allow := make(map[string]bool, len(allowed))
	for _, k := range allowed {
		allow[k] = true
	}
	for k := range obj {
		if !allow[k] {
			return fmt.Errorf("unknown field %q", k)
		}
	}
	return nil
}

func aptRequiredString(obj map[string]any, key string) (string, error) {
	raw, ok := obj[key]
	if !ok {
		return "", fmt.Errorf("%s is required", key)
	}
	s, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("%s must be a string", key)
	}
	if s == "" || s != strings.TrimSpace(s) {
		return "", fmt.Errorf("%s must be a non-empty string without surrounding whitespace", key)
	}
	return s, nil
}

func aptOptionalString(obj map[string]any, key string) (string, bool, error) {
	raw, ok := obj[key]
	if !ok {
		return "", false, nil
	}
	s, ok := raw.(string)
	if !ok {
		return "", false, fmt.Errorf("%s must be a string", key)
	}
	if s == "" || s != strings.TrimSpace(s) {
		return "", false, fmt.Errorf("%s must be a non-empty string without surrounding whitespace", key)
	}
	return s, true, nil
}

func aptOptionalBool(obj map[string]any, key string, def bool) (bool, error) {
	raw, ok := obj[key]
	if !ok {
		return def, nil
	}
	v, ok := raw.(bool)
	if !ok {
		return false, fmt.Errorf("%s must be a boolean", key)
	}
	return v, nil
}

func aptOptionalStringArray(obj map[string]any, key string, minItems, maxItems int) ([]string, bool, error) {
	raw, ok := obj[key]
	if !ok {
		return nil, false, nil
	}
	var values []string
	switch typed := raw.(type) {
	case []string:
		values = append(values, typed...)
	case []any:
		values = make([]string, 0, len(typed))
		for i, item := range typed {
			s, ok := item.(string)
			if !ok {
				return nil, false, fmt.Errorf("%s[%d] must be a string", key, i)
			}
			values = append(values, s)
		}
	default:
		return nil, false, fmt.Errorf("%s must be an array of strings", key)
	}
	if len(values) < minItems {
		return nil, false, fmt.Errorf("%s must contain at least %d item(s)", key, minItems)
	}
	if maxItems > 0 && len(values) > maxItems {
		return nil, false, fmt.Errorf("%s must contain at most %d items", key, maxItems)
	}
	return values, true, nil
}

func aptValidateCredentialRef(raw string) (string, error) {
	if raw == "" || raw != strings.TrimSpace(raw) || len(raw) > 128 || !aptCredentialRefPattern.MatchString(raw) {
		return "", fmt.Errorf("credential_ref must be a safe credential reference ID (1..128 characters)")
	}
	return raw, nil
}

func aptValidateHostOrIP(raw string) (string, error) {
	if ip, err := ValidateIP(raw); err == nil {
		return ip, nil
	}
	if host, err := ValidateHostname(raw); err == nil {
		return host, nil
	}
	return "", fmt.Errorf("target must be a valid IP address or DNS hostname")
}

func aptRejectIPv6(raw, field string) error {
	if strings.Contains(raw, ":") {
		return fmt.Errorf("%s must be an IPv4 address or DNS hostname; IPv6 is not supported", field)
	}
	return nil
}

func aptValidateIPv4(raw string) (string, error) {
	ip, err := ValidateIP(raw)
	if err != nil {
		return "", fmt.Errorf("target must be an IPv4 address: %w", err)
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is4() {
		return "", fmt.Errorf("target must be an IPv4 address")
	}
	return addr.String(), nil
}

func aptValidateNetExecName(raw string, maxLen int) (string, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return "", fmt.Errorf("name must be a non-empty value without surrounding whitespace")
	}
	if len(raw) > maxLen {
		return "", fmt.Errorf("name exceeds %d characters", maxLen)
	}
	if strings.HasSuffix(raw, ".") || strings.Contains(raw, "..") {
		return "", fmt.Errorf("name contains an empty label")
	}
	for _, label := range strings.Split(raw, ".") {
		if len(label) == 0 || len(label) > 63 {
			return "", fmt.Errorf("name label length is invalid")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("name label must not start or end with a hyphen")
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return "", fmt.Errorf("name contains unsupported character %q", r)
			}
		}
	}
	return raw, nil
}

func aptValidateNetExecHostOrIP(raw string) (string, error) {
	if ip, err := ValidateIP(raw); err == nil {
		return ip, nil
	}
	return aptValidateNetExecName(raw, 253)
}

func aptRequireBinary(m Manifest, want string) error {
	if m.Binary != want {
		return fmt.Errorf("manifest %s has unexpected binary %q", m.Name, m.Binary)
	}
	return nil
}

// buildNmapScanArgs builds the fixed connect-scan argv. Only allowlisted
// flags are emitted: -sT (never -sS/SYN/raw), no OS fingerprinting, no input
// list/output files, no arbitrary NSE or --script-args. Gateway scans must name
// exact ports so the executor can prove every port is covered by an explicit
// authorized scope rule; top_ports is rejected there because the top-N set is
// decided by nmap, not by the engagement scope.
func buildNmapScanArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if err := aptRequireBinary(m, nmapBinary); err != nil {
		return nil, err
	}
	if err := aptRejectUnknownFields(obj, "targets", "ports", "service_detect", "scripts_ids", "top_ports", "timing", "max_rate"); err != nil {
		return nil, err
	}
	rawTargets, present, err := aptOptionalStringArray(obj, "targets", 1, 16)
	if err != nil {
		return nil, err
	}
	if !present {
		return nil, fmt.Errorf("targets is required")
	}
	targets := make([]string, 0, len(rawTargets))
	for i, raw := range rawTargets {
		target, err := ValidateGatewayTarget(raw)
		if err != nil {
			return nil, fmt.Errorf("targets[%d]: %w", i, err)
		}
		targets = append(targets, target)
	}
	gateway := strings.EqualFold(strings.TrimSpace(m.NetworkMode), "gateway")
	if _, hasTopPorts := obj["top_ports"]; gateway && hasTopPorts {
		return nil, fmt.Errorf("%w: top_ports cannot be constrained by explicit scope ports", ErrGatewayPortsRequired)
	}
	ports, hasPorts, err := aptOptionalString(obj, "ports")
	if err != nil {
		return nil, err
	}
	if gateway && !hasPorts {
		return nil, fmt.Errorf("%w: ports is required", ErrGatewayPortsRequired)
	}
	if hasPorts {
		ports, err = aptValidateNmapPorts(ports)
		if err != nil {
			return nil, fmt.Errorf("ports: %w", err)
		}
		if gateway {
			// The landed Task 9 gateway validator enforces 128 chars/32
			// expanded ports. Reject earlier with the same bound so callers
			// never get a builder-accepted argv that fails before approval.
			if _, err := ValidatePortSpec(ports); err != nil {
				return nil, fmt.Errorf("ports: %w", err)
			}
		}
	}
	serviceDetect, err := aptOptionalBool(obj, "service_detect", false)
	if err != nil {
		return nil, err
	}
	scripts, hasScripts, err := aptOptionalStringArray(obj, "scripts_ids", 0, nmapMaxScripts)
	if err != nil {
		return nil, err
	}
	seenScripts := make(map[string]bool, len(scripts))
	cleanedScripts := make([]string, 0, len(scripts))
	for i, s := range scripts {
		if !aptNmapScripts[s] {
			return nil, fmt.Errorf("scripts_ids[%d]: unsupported NSE script %q", i, s)
		}
		if seenScripts[s] {
			return nil, fmt.Errorf("scripts_ids contains duplicate script %q", s)
		}
		seenScripts[s] = true
		cleanedScripts = append(cleanedScripts, s)
	}
	timing, _, err := aptOptionalInt(obj, "timing", 2, 4, 3)
	if err != nil {
		return nil, err
	}
	maxRate, hasMaxRate, err := aptOptionalInt(obj, "max_rate", 1, 300, 0)
	if err != nil {
		return nil, err
	}
	topPorts, hasTopPorts, err := aptOptionalInt(obj, "top_ports", 1, 1000, 0)
	if err != nil {
		return nil, err
	}
	if hasTopPorts && hasPorts {
		return nil, fmt.Errorf("ports and top_ports are mutually exclusive")
	}

	argv := []string{
		nmapBinary, "-n", "-Pn", "-sT", "--reason",
		"-T" + strconv.Itoa(timing),
		"--max-retries", "2", "--host-timeout", "30s", "-oX", "-",
	}
	if serviceDetect {
		argv = append(argv, "-sV", "--version-light")
	}
	if hasScripts && len(cleanedScripts) > 0 {
		argv = append(argv, "--script", strings.Join(cleanedScripts, ","))
	}
	if hasTopPorts {
		argv = append(argv, "--top-ports", strconv.Itoa(topPorts))
	}
	if hasPorts {
		argv = append(argv, "-p", ports)
	}
	if hasMaxRate {
		// nmap 7.97 supports --max-rate <packets per second>; cap it well
		// below engagement L3 rate enforcement so this is a tool-side
		// politeness limit, never a scope bypass.
		argv = append(argv, "--max-rate", strconv.Itoa(maxRate))
	}
	argv = append(argv, "--")
	argv = append(argv, targets...)
	return argv, nil
}

// aptValidateNmapPorts validates a nmap port list. It permits up to 512
// characters and 256 expanded ports (the nmap schema superset); the gateway
// executor independently applies its stricter explicit-scope port check.
func aptValidateNmapPorts(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("ports must not be empty")
	}
	if len(raw) > nmapMaxPortSpecLen {
		return "", fmt.Errorf("ports exceeds %d characters", nmapMaxPortSpecLen)
	}
	if strings.HasPrefix(raw, "-") {
		return "", fmt.Errorf("ports must not start with a dash")
	}
	for _, r := range raw {
		if !(r >= '0' && r <= '9' || r == ',' || r == '-') {
			return "", fmt.Errorf("ports contains unsupported character %q", r)
		}
	}
	expanded := 0
	for _, item := range strings.Split(raw, ",") {
		if item == "" {
			return "", fmt.Errorf("ports contains an empty item")
		}
		parts := strings.Split(item, "-")
		if len(parts) > 2 {
			return "", fmt.Errorf("port range %q is malformed", item)
		}
		start, err := parsePortNumber(parts[0])
		if err != nil {
			return "", err
		}
		end := start
		if len(parts) == 2 {
			if parts[1] == "" {
				return "", fmt.Errorf("port range %q is malformed", item)
			}
			end, err = parsePortNumber(parts[1])
			if err != nil {
				return "", err
			}
			if start > end {
				return "", fmt.Errorf("port range %q has start greater than end", item)
			}
		}
		expanded += end - start + 1
		if expanded > nmapMaxPortSpecExpand {
			return "", fmt.Errorf("ports expands to more than %d ports", nmapMaxPortSpecExpand)
		}
	}
	return raw, nil
}

func aptValidateImpacketUsername(raw string) (string, error) {
	if len(raw) > 128 || !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._$-]{0,127}$`).MatchString(raw) {
		return "", fmt.Errorf("username must be 1..128 safe account characters")
	}
	return raw, nil
}

func aptValidateImpacketPath(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if len(raw) > 512 || strings.HasPrefix(raw, "/") || strings.Contains(raw, "..") ||
		strings.Contains(raw, "\\") || strings.ContainsRune(raw, 0) {
		return "", fmt.Errorf("path must be a safe relative path without traversal")
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("path must not contain control characters")
		}
	}
	return raw, nil
}

// aptOptionalInt decodes an optional integer argument (json.Number, float64,
// int, or int64) and enforces the inclusive min/max range. Missing keys return
// def. Non-integer, out-of-range, or unsupported values fail closed.
func aptOptionalInt(obj map[string]any, key string, minValue, maxValue, def int) (int, bool, error) {
	raw, ok := obj[key]
	if !ok {
		return def, false, nil
	}
	var value int
	switch typed := raw.(type) {
	case json.Number:
		parsed, err := typed.Int64()
		if err != nil {
			return 0, false, fmt.Errorf("%s must be an integer", key)
		}
		value = int(parsed)
	case float64:
		if math.IsNaN(typed) || math.IsInf(typed, 0) || typed != math.Trunc(typed) {
			return 0, false, fmt.Errorf("%s must be an integer", key)
		}
		value = int(typed)
	case int:
		value = typed
	case int64:
		value = int(typed)
	default:
		return 0, false, fmt.Errorf("%s must be an integer", key)
	}
	if value < minValue || value > maxValue {
		return 0, false, fmt.Errorf("%s must be between %d and %d", key, minValue, maxValue)
	}
	return value, true, nil
}

func impacketCredentialTarget(target, authKind string) ([]string, string) {
	spec := "{{PWNIX_CRED_DOMAIN}}/{{PWNIX_CRED_USER}}@"
	switch authKind {
	case "password":
		return nil, "{{PWNIX_CRED_DOMAIN}}/{{PWNIX_CRED_USER}}:{{PWNIX_CRED_PASSWORD}}@" + target
	case "nthash":
		return []string{"-hashes", ":{{PWNIX_CRED_NTHASH}}"}, spec + target
	case "ccache":
		return []string{"-k", "-no-pass"}, spec + target
	}
	return nil, ""
}

func buildImpacketActionArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if err := aptRequireBinary(m, impacketSecrets); err != nil {
		return nil, err
	}
	if err := aptRejectUnknownFields(obj, "action", "target", "domain", "username", "credential_ref",
		"key_credential_ref", "auth_kind", "wordlist_id", "share", "path", "command", "just_dc", "timeout_s"); err != nil {
		return nil, err
	}
	action, err := aptRequiredString(obj, "action")
	if err != nil {
		return nil, err
	}
	if !aptImpacketActions[action] {
		return nil, fmt.Errorf("action %q is not allowlisted", action)
	}
	targetRaw, err := aptRequiredString(obj, "target")
	if err != nil {
		return nil, err
	}
	target, err := aptValidateHostOrIP(targetRaw)
	if err != nil {
		return nil, fmt.Errorf("target: %w", err)
	}
	domain, hasDomain, err := aptOptionalString(obj, "domain")
	if err != nil {
		return nil, err
	}
	if hasDomain {
		domain, err = ValidateHostname(domain)
		if err != nil {
			return nil, fmt.Errorf("domain: %w", err)
		}
	}
	if _, hasUsername, err := aptOptionalString(obj, "username"); err != nil {
		return nil, err
	} else if hasUsername {
		if _, err := aptValidateImpacketUsername(obj["username"].(string)); err != nil {
			return nil, err
		}
	}
	credentialRef, hasCred, err := aptOptionalString(obj, "credential_ref")
	if err != nil {
		return nil, err
	}
	if hasCred {
		if _, err := aptValidateCredentialRef(credentialRef); err != nil {
			return nil, err
		}
	}
	if keyRef, hasKey, err := aptOptionalString(obj, "key_credential_ref"); err != nil {
		return nil, err
	} else if hasKey {
		if _, err := aptValidateCredentialRef(keyRef); err != nil {
			return nil, err
		}
	}
	authKind := "password"
	authKindPresent := false
	if raw, ok := obj["auth_kind"]; ok {
		s, ok := raw.(string)
		if !ok || (s != "password" && s != "nthash" && s != "ccache") {
			return nil, fmt.Errorf("auth_kind must be password, nthash, or ccache")
		}
		authKind = s
		authKindPresent = true
	}
	if authKindPresent && action == "GetNPUsers" && !hasCred {
		return nil, fmt.Errorf("auth_kind requires credential_ref for GetNPUsers")
	}
	share, hasShare, err := aptOptionalString(obj, "share")
	if err != nil {
		return nil, err
	}
	if hasShare {
		share, err = ValidateSafeName(share)
		if err != nil {
			return nil, fmt.Errorf("share: %w", err)
		}
	}
	pathValue := ""
	if raw, ok := obj["path"]; ok {
		s, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("path must be a string")
		}
		pathValue, err = aptValidateImpacketPath(s)
		if err != nil {
			return nil, err
		}
	}
	command, hasCommand, err := aptOptionalString(obj, "command")
	if err != nil {
		return nil, err
	}
	if hasCommand {
		if strings.ContainsAny(command, "{}") {
			return nil, fmt.Errorf("command must not contain placeholder braces")
		}
		command, err = ValidateCommandString(command)
		if err != nil {
			return nil, fmt.Errorf("command: %w", err)
		}
	}
	justDC, err := aptOptionalBool(obj, "just_dc", false)
	if err != nil {
		return nil, err
	}
	_, justDCPresent := obj["just_dc"]
	if justDCPresent && action != "secretsdump" {
		return nil, fmt.Errorf("just_dc is only allowed for secretsdump")
	}
	if raw, ok := obj["wordlist_id"]; ok {
		if s, ok := raw.(string); !ok || s != "users-small" {
			return nil, fmt.Errorf("wordlist_id must be users-small")
		}
		if action != "GetNPUsers" {
			return nil, fmt.Errorf("wordlist_id is only allowed for GetNPUsers")
		}
	}
	if hasShare && action != "smbclient_ls" {
		return nil, fmt.Errorf("share is only allowed for smbclient_ls")
	}
	if pathValue != "" && action != "smbclient_ls" {
		return nil, fmt.Errorf("path is only allowed for smbclient_ls")
	}
	if hasCommand && action != "wmiexec" {
		return nil, fmt.Errorf("command is only allowed for wmiexec")
	}

	switch action {
	case "secretsdump":
		if !hasCred {
			return nil, fmt.Errorf("credential_ref is required for secretsdump")
		}
		authArgs, spec := impacketCredentialTarget(target, authKind)
		argv := []string{impacketSecrets}
		if justDC {
			argv = append(argv, "-just-dc")
		}
		argv = append(argv, "-dc-ip", target)
		argv = append(argv, authArgs...)
		argv = append(argv, spec)
		return argv, nil
	case "GetNPUsers":
		if !hasDomain {
			return nil, fmt.Errorf("domain is required for GetNPUsers")
		}
		argv := []string{impacketGetNP, "-dc-ip", target}
		if hasCred {
			if authKind != "ccache" {
				return nil, fmt.Errorf("GetNPUsers credential_ref requires auth_kind ccache")
			}
			argv = append(argv, "-k")
		}
		argv = append(argv, "-no-pass", "-format", "json", domain+"/", "-usersfile", impacketUsersFile)
		return argv, nil
	case "GetUserSPNs":
		if !hasCred {
			return nil, fmt.Errorf("credential_ref is required for GetUserSPNs")
		}
		if !hasDomain {
			return nil, fmt.Errorf("domain is required for GetUserSPNs")
		}
		argv := []string{impacketGetSPN, "-dc-ip", target, "-request", "-outputfile", impacketSPNsPath}
		switch authKind {
		case "password":
			argv = append(argv, domain+"/{{PWNIX_CRED_USER}}:{{PWNIX_CRED_PASSWORD}}")
		case "nthash":
			argv = append(argv, "-hashes", ":{{PWNIX_CRED_NTHASH}}", domain+"/{{PWNIX_CRED_USER}}")
		case "ccache":
			argv = append(argv, "-k", "-no-pass", domain+"/{{PWNIX_CRED_USER}}")
		}
		return argv, nil
	case "smbclient_ls":
		if !hasCred {
			return nil, fmt.Errorf("credential_ref is required for smbclient_ls")
		}
		if authKind == "ccache" {
			return nil, fmt.Errorf("smbclient_ls does not support auth_kind ccache")
		}
		if !hasShare {
			share = "IPC$"
		}
		return []string{
			impacketSMBList, "--target", target, "--share", share, "--path", pathValue,
			"--user", "{{PWNIX_CRED_USER}}", "--domain", "{{PWNIX_CRED_DOMAIN}}",
			"--cred-file", "/work/.rt/cred.json",
		}, nil
	case "wmiexec":
		if !hasCred {
			return nil, fmt.Errorf("credential_ref is required for wmiexec")
		}
		if !hasCommand {
			return nil, fmt.Errorf("command is required for wmiexec")
		}
		authArgs, spec := impacketCredentialTarget(target, authKind)
		argv := []string{impacketWMIExec, "-dc-ip", target}
		argv = append(argv, authArgs...)
		argv = append(argv, spec, command)
		return argv, nil
	case "rpcdump":
		if !hasCred {
			return nil, fmt.Errorf("credential_ref is required for rpcdump")
		}
		authArgs, spec := impacketCredentialTarget(target, authKind)
		argv := []string{impacketRPCDump, "-dc-ip", target}
		argv = append(argv, authArgs...)
		argv = append(argv, spec)
		return argv, nil
	case "lookupsid":
		if !hasCred {
			return nil, fmt.Errorf("credential_ref is required for lookupsid")
		}
		authArgs, spec := impacketCredentialTarget(target, authKind)
		argv := []string{impacketLookupSID, "-dc-ip", target}
		argv = append(argv, authArgs...)
		argv = append(argv, spec)
		return argv, nil
	default:
		return nil, fmt.Errorf("action %q is not allowlisted", action)
	}
}

func buildNetExecActionArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if err := aptRequireBinary(m, netexecBinary); err != nil {
		return nil, err
	}
	if err := aptRejectUnknownFields(obj, "protocol", "targets", "action", "credential_ref",
		"auth_kind", "username", "domain", "command", "timeout_s", "threads"); err != nil {
		return nil, err
	}
	protocol, err := aptRequiredString(obj, "protocol")
	if err != nil {
		return nil, err
	}
	actions, ok := aptNetExecActions[protocol]
	if !ok {
		return nil, fmt.Errorf("protocol %q is not allowlisted", protocol)
	}
	action, err := aptRequiredString(obj, "action")
	if err != nil {
		return nil, err
	}
	if !actions[action] {
		return nil, fmt.Errorf("action %q is not supported for protocol %q", action, protocol)
	}
	rawTargets, present, err := aptOptionalStringArray(obj, "targets", 1, 1)
	if err != nil {
		return nil, err
	}
	if !present {
		return nil, fmt.Errorf("targets is required")
	}
	targets := make([]string, 0, len(rawTargets))
	for i, raw := range rawTargets {
		target, err := aptValidateNetExecHostOrIP(raw)
		if err != nil {
			return nil, fmt.Errorf("targets[%d]: %w", i, err)
		}
		targets = append(targets, target)
	}

	credentialRef, hasCred, err := aptOptionalString(obj, "credential_ref")
	if err != nil {
		return nil, err
	}
	if hasCred {
		if _, err := aptValidateCredentialRef(credentialRef); err != nil {
			return nil, err
		}
	}
	authKind := "password"
	if raw, exists := obj["auth_kind"]; exists {
		authKind, ok = raw.(string)
		if !ok || (authKind != "password" && authKind != "nthash") {
			return nil, fmt.Errorf("auth_kind must be password or nthash")
		}
	}
	if authKind == "nthash" && protocol == "ssh" {
		return nil, fmt.Errorf("auth_kind nthash is not supported for ssh")
	}
	requiresCredential := action == "auth_check" || action == "winrm_exec"
	if requiresCredential && !hasCred {
		return nil, fmt.Errorf("credential_ref is required for %s", action)
	}
	username, hasUsername, err := aptOptionalString(obj, "username")
	if err != nil {
		return nil, err
	}
	domain, hasDomain, err := aptOptionalString(obj, "domain")
	if err != nil {
		return nil, err
	}
	if (hasUsername || hasDomain) && !hasCred {
		return nil, fmt.Errorf("username/domain require credential_ref")
	}
	if hasUsername {
		if !usernamePattern.MatchString(username) {
			return nil, fmt.Errorf("username must be a safe account name")
		}
	}
	if hasDomain {
		if _, err := aptValidateNetExecName(domain, 128); err != nil {
			return nil, fmt.Errorf("domain: %w", err)
		}
	}
	command, hasCommand, err := aptOptionalString(obj, "command")
	if err != nil {
		return nil, err
	}
	if action == "winrm_exec" {
		if !hasCommand {
			return nil, fmt.Errorf("command is required for winrm_exec")
		}
		command, err = ValidateCommandString(command)
		if err != nil {
			return nil, err
		}
	} else if hasCommand {
		return nil, fmt.Errorf("command is only allowed for winrm_exec")
	}
	timeout, _, err := aptOptionalInt(obj, "timeout_s", 5, 240, 120)
	if err != nil {
		return nil, err
	}
	threads, _, err := aptOptionalInt(obj, "threads", 1, 8, 4)
	if err != nil {
		return nil, err
	}

	argv := make([]string, 0, 32)
	argv = append(argv, m.ArgvPrefix...)
	if len(argv) < 1 || argv[0] != netexecBinary {
		return nil, fmt.Errorf("invalid netexec argv prefix")
	}
	argv = append(argv, protocol)
	argv = append(argv, targets...)
	argv = append(argv, "--timeout", strconv.Itoa(timeout), "--threads", strconv.Itoa(threads), "--no-progress")
	if hasCred {
		if hasUsername {
			argv = append(argv, "-u", username)
		} else {
			argv = append(argv, "-u", "{{PWNIX_CRED_USER}}")
		}
		if protocol != "ssh" {
			if hasDomain {
				argv = append(argv, "-d", domain)
			} else {
				argv = append(argv, "-d", "{{PWNIX_CRED_DOMAIN}}")
			}
		}
		if authKind == "nthash" {
			argv = append(argv, "-H", "{{PWNIX_CRED_NTHASH}}")
		} else {
			argv = append(argv, "-p", "{{PWNIX_CRED_PASSWORD}}")
		}
	}
	if flag, ok := aptNetExecActionFlags[action]; ok {
		argv = append(argv, flag)
	}
	if action == "winrm_exec" {
		argv = append(argv, "-x", command)
	}
	return argv, nil
}

func buildBloodHoundCollectArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if err := aptRequireBinary(m, bloodhoundBinary); err != nil {
		return nil, err
	}
	if err := aptRejectUnknownFields(obj, "domain", "dc", "credential_ref", "collection", "zip"); err != nil {
		return nil, err
	}
	domainRaw, err := aptRequiredString(obj, "domain")
	if err != nil {
		return nil, err
	}
	domain, err := ValidateHostname(domainRaw)
	if err != nil {
		return nil, fmt.Errorf("domain: %w", err)
	}
	credentialRef, err := aptRequiredString(obj, "credential_ref")
	if err != nil {
		return nil, err
	}
	if _, err := aptValidateCredentialRef(credentialRef); err != nil {
		return nil, err
	}
	collection := "Default"
	if raw, ok := obj["collection"]; ok {
		s, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("collection must be a string")
		}
		switch s {
		case "Default", "All":
			collection = s
		default:
			return nil, fmt.Errorf("collection %q is not a pinned BloodHound.py collection method", s)
		}
	}
	zipOutput, err := aptOptionalBool(obj, "zip", false)
	if err != nil {
		return nil, err
	}
	dc, hasDC, err := aptOptionalString(obj, "dc")
	if err != nil {
		return nil, err
	}
	if hasDC {
		if dc, err = ValidateHostname(dc); err != nil {
			return nil, fmt.Errorf("dc must be a DNS hostname: %w", err)
		}
	}
	argv := []string{
		m.Binary,
		"-d", domain,
		"-c", collection,
		"-u", "{{PWNIX_CRED_USER}}@{{PWNIX_CRED_DOMAIN}}",
		"-p", "{{PWNIX_CRED_PASSWORD}}",
		"-op", "/work/out/bh",
	}
	if hasDC {
		argv = append(argv, "-dc", dc)
	}
	if zipOutput {
		argv = append(argv, "--zip")
	}
	return argv, nil
}

func buildCertipyActionArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if err := aptRequireBinary(m, certipyBinary); err != nil {
		return nil, err
	}
	if err := aptRejectUnknownFields(obj,
		"action", "target", "credential_ref", "auth_kind", "vulnerable_only",
		"cert_password_credential_ref", "timeout_s"); err != nil {
		return nil, err
	}
	action, err := aptRequiredString(obj, "action")
	if err != nil {
		return nil, err
	}
	switch action {
	case "find", "enum_ca", "auth":
	default:
		return nil, fmt.Errorf("action %q is not allowlisted", action)
	}
	targetRaw, err := aptRequiredString(obj, "target")
	if err != nil {
		return nil, err
	}
	target, err := aptValidateIPv4(targetRaw)
	if err != nil {
		return nil, fmt.Errorf("target: %w", err)
	}
	credentialRef, err := aptRequiredString(obj, "credential_ref")
	if err != nil {
		return nil, err
	}
	if _, err := aptValidateCredentialRef(credentialRef); err != nil {
		return nil, err
	}
	authKind := "password"
	if raw, ok := obj["auth_kind"]; ok {
		s, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("auth_kind must be a string")
		}
		switch s {
		case "password", "certificate":
			authKind = s
		default:
			return nil, fmt.Errorf("auth_kind %q is not allowlisted", s)
		}
	}
	if action == "auth" {
		if authKind != "certificate" {
			return nil, fmt.Errorf("action auth requires auth_kind certificate")
		}
	} else if authKind != "password" {
		return nil, fmt.Errorf("auth_kind certificate is only allowed for action auth")
	}
	vulnerableOnly, err := aptOptionalBool(obj, "vulnerable_only", false)
	if err != nil {
		return nil, err
	}
	if vulnerableOnly && action != "find" {
		return nil, fmt.Errorf("vulnerable_only is only allowed for action find")
	}
	certPasswordRef, hasCertPasswordRef, err := aptOptionalString(obj, "cert_password_credential_ref")
	if err != nil {
		return nil, err
	}
	if hasCertPasswordRef {
		if _, err := aptValidateCredentialRef(certPasswordRef); err != nil {
			return nil, err
		}
		if action != "auth" {
			return nil, fmt.Errorf("cert_password_credential_ref is only allowed for action auth")
		}
	}
	if raw, ok := obj["timeout_s"]; ok {
		var value int
		switch typed := raw.(type) {
		case json.Number:
			parsed, err := strconv.Atoi(typed.String())
			if err != nil {
				return nil, fmt.Errorf("timeout_s must be an integer")
			}
			value = parsed
		case int:
			value = typed
		case float64:
			if typed != float64(int(typed)) {
				return nil, fmt.Errorf("timeout_s must be an integer")
			}
			value = int(typed)
		default:
			return nil, fmt.Errorf("timeout_s must be an integer")
		}
		if value < 5 || value > 180 {
			return nil, fmt.Errorf("timeout_s must be between 5 and 180")
		}
	}

	if action == "auth" {
		return []string{
			certipyAuthHelper,
			"--target", target,
			"--pfx", "/work/.rt/cert.pfx",
			"--cred-file", "/work/.rt/cred.json",
			"--json",
		}, nil
	}
	argv := []string{
		m.Binary, "find",
		"-u", "{{PWNIX_CRED_USER}}@{{PWNIX_CRED_DOMAIN}}",
		"-p", "{{PWNIX_CRED_PASSWORD}}",
		"-target", target,
		"-dc-ip", target,
		"-json", "-output", "/work/out/certipy",
	}
	if vulnerableOnly {
		argv = append(argv, "-vulnerable")
	}
	return argv, nil
}

func buildKerbruteEnumArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if err := aptRequireBinary(m, kerbruteWrapperBinary); err != nil {
		return nil, err
	}
	if err := aptRejectUnknownFields(obj, "action", "domain", "dc", "wordlist_id", "users_wordlist_id", "passwords_wordlist_id", "rate", "timeout_s"); err != nil {
		return nil, err
	}
	action, err := aptRequiredString(obj, "action")
	if err != nil {
		return nil, err
	}
	if action != "userenum" && action != "passwordspray" {
		return nil, fmt.Errorf("action %q is not allowlisted; Kerbrute supports userenum and passwordspray", action)
	}
	domainRaw, err := aptRequiredString(obj, "domain")
	if err != nil {
		return nil, err
	}
	domain, err := ValidateHostname(domainRaw)
	if err != nil {
		return nil, fmt.Errorf("domain: %w", err)
	}
	dc, err := aptRequiredString(obj, "dc")
	if err != nil {
		return nil, err
	}
	if err := aptRejectIPv6(dc, "dc"); err != nil {
		return nil, err
	}
	dc, err = aptValidateHostOrIP(dc)
	if err != nil {
		return nil, fmt.Errorf("dc: %w", err)
	}
	rate := 2
	if raw, ok := obj["rate"]; ok {
		rate, err = JSONIntValue(raw)
		if err != nil {
			return nil, fmt.Errorf("rate %w", err)
		}
		if rate < 1 || rate > 50 {
			return nil, fmt.Errorf("rate must be between 1 and 50; got %d", rate)
		}
	}
	if raw, ok := obj["timeout_s"]; ok {
		timeout, err := JSONIntValue(raw)
		if err != nil {
			return nil, fmt.Errorf("timeout_s %w", err)
		}
		if timeout < 10 || timeout > 600 {
			return nil, fmt.Errorf("timeout_s must be between 10 and 600; got %d", timeout)
		}
	}

	wordlistRaw := ""
	hasWordlist := false
	if raw, ok := obj["wordlist_id"]; ok {
		value, ok := raw.(string)
		if !ok || value == "" {
			return nil, fmt.Errorf("wordlist_id must be a non-empty string")
		}
		wordlistRaw, hasWordlist = value, true
	}
	users := "users-small"
	usersExplicit := false
	if raw, ok := obj["users_wordlist_id"]; ok {
		value, ok := raw.(string)
		if !ok || value == "" {
			return nil, fmt.Errorf("users_wordlist_id must be a non-empty string")
		}
		users = value
		usersExplicit = true
	}
	passwords := ""
	if raw, ok := obj["passwords_wordlist_id"]; ok {
		value, ok := raw.(string)
		if !ok || value == "" {
			return nil, fmt.Errorf("passwords_wordlist_id must be a non-empty string")
		}
		passwords = value
	}
	if hasWordlist {
		switch wordlistRaw {
		case "users-small":
			if _, ok := obj["users_wordlist_id"]; !ok {
				users = wordlistRaw
				usersExplicit = true
			}
		case "passwords-small":
			if _, ok := obj["passwords_wordlist_id"]; !ok {
				passwords = wordlistRaw
			}
		default:
			return nil, fmt.Errorf("wordlist_id %q is not allowlisted", wordlistRaw)
		}
	}
	switch action {
	case "userenum":
		if _, ok := obj["passwords_wordlist_id"]; ok {
			return nil, fmt.Errorf("userenum does not accept passwords_wordlist_id")
		}
		if hasWordlist && wordlistRaw == "passwords-small" {
			return nil, fmt.Errorf("userenum does not accept the passwords-small wordlist")
		}
		if users != "users-small" {
			return nil, fmt.Errorf("userenum users wordlist %q is not allowlisted", users)
		}
	case "passwordspray":
		if !usersExplicit {
			return nil, fmt.Errorf("passwordspray requires an explicit users-small wordlist")
		}
		if users != "users-small" {
			return nil, fmt.Errorf("passwordspray users wordlist %q is not allowlisted", users)
		}
		if passwords != "passwords-small" {
			return nil, fmt.Errorf("passwordspray requires the passwords-small wordlist")
		}
	}

	argv := []string{m.Binary, action, "--domain", domain, "--dc", dc}
	argv = append(argv, "--rate", strconv.Itoa(rate), "--users", "/work/data/"+users)
	if action == "passwordspray" {
		argv = append(argv, "--passwords", "/work/data/"+passwords)
	}
	return argv, nil
}

func buildWinRMPowerShellArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if err := aptRequireBinary(m, winrmPSBinary); err != nil {
		return nil, err
	}
	if err := aptRejectUnknownFields(obj, "target", "credential_ref", "script", "timeout_s"); err != nil {
		return nil, err
	}
	targetRaw, err := aptRequiredString(obj, "target")
	if err != nil {
		return nil, err
	}
	if err := aptRejectIPv6(targetRaw, "target"); err != nil {
		return nil, err
	}
	target, err := aptValidateHostOrIP(targetRaw)
	if err != nil {
		return nil, err
	}
	credentialRef, err := aptRequiredString(obj, "credential_ref")
	if err != nil {
		return nil, err
	}
	if _, err := aptValidateCredentialRef(credentialRef); err != nil {
		return nil, err
	}
	rawScript, ok := obj["script"].(string)
	if !ok || rawScript == "" {
		return nil, fmt.Errorf("script must be a non-empty string")
	}
	script := rawScript
	if len(script) > 4096 {
		return nil, fmt.Errorf("script exceeds 4096 bytes")
	}
	if strings.IndexByte(script, 0) >= 0 {
		return nil, fmt.Errorf("script must not contain NUL")
	}
	if strings.TrimSpace(script) == "" {
		return nil, fmt.Errorf("script must not be empty")
	}
	if raw, ok := obj["timeout_s"]; ok {
		timeout, err := JSONIntValue(raw)
		if err != nil {
			return nil, fmt.Errorf("timeout_s %w", err)
		}
		if timeout < 5 || timeout > 120 {
			return nil, fmt.Errorf("timeout_s must be between 5 and 120; got %d", timeout)
		}
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(script))
	return []string{
		m.Binary,
		"--host", target,
		"--user", "{{PWNIX_CRED_USER}}",
		"--password", "{{PWNIX_CRED_PASSWORD}}",
		"--port", "5985",
		"--script-b64", encoded,
	}, nil
}
