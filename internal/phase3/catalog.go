// Package phase3 holds the embedded, pinned allowlists and deterministic
// wrappers input policy for the exposed Phase 3 ephemeral tools (Metasploit,
// Atomic Red Team, hashcat, Rubeus and Mimikatz).
//
// Policy lives here, not in model-supplied arguments: builders and wrappers
// consume these allowlists and reject unknown tools, unknown actions/options,
// extra fields, arbitrary flags and secret-like values. Availability of each
// tool/image is tracked separately by capability skip metadata recorded when a
// pinned image/tool could not be reproducibly verified.
package phase3

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode"
)

// Canonical Phase 3 image names (M6/M7 baseline contract).
const (
	ImageLabTools = "pwnix-lab-tools:local"
	ImageLabWine  = "pwnix-lab-wine:local"
	ImageSliver   = "pwnix-lab-sliver:local"
	ImageCaldera  = "pwnix-lab-caldera:local"
	ImageMythic   = "pwnix-lab-mythic:local"
	ImageEmpire   = "pwnix-lab-empire:local"
	ImagePivot    = "pwnix-lab-pivot:local"
)

// Pinned upstream revisions recorded in Dockerfile ARGs and image labels.
const (
	AtomicPinnedCommit        = "a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6"
	AtomicPinnedTarballSHA256 = "05a3da3ea9ba4225d92983ba8066ef74f391bb4e6f3059e578b9b9f539d9bec7"
	AtomicPinnedDate          = "2026-11-06"

	ResponderPinnedCommit        = "fb29fe25db9135a9487c961783254b56a20f58ac"
	ResponderPinnedVersion       = "3.2.2.0"
	ResponderPinnedTarballSHA256 = "9c3bd347018652d1ab3f4552d798018586a2d406198808b108b2e7c783904a54"
	ResponderLicenseSHA256       = "8ceb4b9ee5adedde47b31e975c1d90c73ad27b6b165a1dcd80c7c545eb65b903"

	AtomicLicenseSHA256 = "65af6027045d23175366eab50e460ab3ee7790e591cb84cc32c78ac63a4c90e1"

	MetasploitPinnedVersion       = "6.5.15"
	MetasploitPinnedTarballSHA256 = "536d3b2b521ccb7316274fa6cdecae3b2d7216f536bb687dea195daa8fd75bed"
	MetasploitLicenseSHA256       = "3188f34049114e64d1f9e40fc352c730507380bcbaf5b57686a8d55fb9e7b572"

	SliverPinnedVersion      = "1.6.0"
	SliverLinuxAmd64SHA256   = "1fcc81e36387421ffe639e1059c6a07f31de434635a431131e7bc984b41d7b6a"
	SliverLinuxArm64SHA256   = "49edeff25ccdb71533af194294e6ce5e4ec167ccf1d688ef9e586555cae0d724"
	SliverLicenseSHA256      = "8b1ba204bb69a0ade2bfcf65ef294a920f6bb361b317dba43c7ef29d96332b9b"
	PivotChiselVersion       = "1.10.1"
	PivotLigoloVersion       = "0.9.3"
	PivotChiselLinuxAmd64SHA = "0525aa3c5d457f2a4075e66221d5125d434bedf15006d3271c213f5cd6ff2230"
	PivotChiselLinuxArm64SHA = "f55beb68fb99b69903df1adcff4197fbfdb82cb0ee596848c0f055dc219da983"
)

// ErrCredentialResolverUnavailable is returned when a credentialed Rubeus
// action is requested without a configured M7 credential resolver. No
// plaintext credential is ever accepted through tool arguments.
var ErrCredentialResolverUnavailable = errors.New("phase3: credential resolver unavailable")

// ErrPlaintextCredentialRejected is returned when arguments contain
// secret-like fields or values. Callers must pass an ID-only credential_ref.
var ErrPlaintextCredentialRejected = errors.New("phase3: plaintext credential material rejected")

var (
	credentialRefPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	idPattern            = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)
	hostLabelPattern     = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	portsPattern         = regexp.MustCompile(`^[0-9]{1,5}(-[0-9]{1,5})?(,[0-9]{1,5}(-[0-9]{1,5})?){0,15}$`)
	secretAssignment     = regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|pass|secret|token|api[_-]?key|private[_-]?key|nthash|ntlm|lm|krbtgt|ticket|ccache|hash)\b\s*[:=]\s*\S+`)
	secretKeyPattern     = regexp.MustCompile(`(?i)(password|passwd|secret|token|api[_-]?key|private[_-]?key|nthash|hash|ticket|ccache)`)
	secretValuePatterns  = []*regexp.Regexp{
		regexp.MustCompile(`(?i)^\s*-----BEGIN [A-Z ]*PRIVATE KEY-----`),
		regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
		regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key)\b\s*[:=]\s*\S+`),
		regexp.MustCompile(`\b[A-Fa-f0-9]{32,}\b`),
		regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`),
	}
)

// LooksLikeSecretValue reports whether s contains secret-like material.
func LooksLikeSecretValue(s string) bool {
	if s == "" {
		return false
	}
	for _, re := range secretValuePatterns {
		if re.MatchString(s) {
			return true
		}
	}
	return secretAssignment.MatchString(s)
}

// RejectSecretArgs rejects arguments containing plaintext credential fields or
// secret-like values. credential_ref is an ID-only field and must match the
// safe reference pattern. Extra/unknown fields are rejected elsewhere by the
// strict JSON schemas and builders.
func RejectSecretArgs(args map[string]any) error {
	for key, value := range args {
		if key == "credential_ref" {
			s, ok := value.(string)
			if !ok || !credentialRefPattern.MatchString(s) {
				return fmt.Errorf("%w: credential_ref must be an ID-only reference", ErrPlaintextCredentialRejected)
			}
			if LooksLikeSecretValue(s) {
				return fmt.Errorf("%w: credential_ref must not contain secret-like material", ErrPlaintextCredentialRejected)
			}
			continue
		}
		if key == "hash_artifact_id" {
			s, ok := value.(string)
			if !ok || !idPattern.MatchString(s) {
				return fmt.Errorf("hash_artifact_id must be an ID-only reference")
			}
			continue
		}
		if secretKeyPattern.MatchString(key) {
			return fmt.Errorf("%w: argument field %q is not allowed", ErrPlaintextCredentialRejected, key)
		}
		if err := rejectSecretValue(key, value); err != nil {
			return err
		}
	}
	return nil
}

func rejectSecretValue(key string, value any) error {
	switch v := value.(type) {
	case nil:
		return nil
	case string:
		if LooksLikeSecretValue(v) {
			return fmt.Errorf("%w: argument %q contains secret-like material", ErrPlaintextCredentialRejected, key)
		}
		return nil
	case bool:
		return nil
	case json.Number:
		return nil
	case float64, float32, int, int64, int32:
		return nil
	case map[string]any:
		for k, item := range v {
			if secretKeyPattern.MatchString(k) {
				return fmt.Errorf("%w: nested argument field %q is not allowed", ErrPlaintextCredentialRejected, k)
			}
			if err := rejectSecretValue(key+"."+k, item); err != nil {
				return err
			}
		}
		return nil
	case []any:
		for i, item := range v {
			if err := rejectSecretValue(fmt.Sprintf("%s[%d]", key, i), item); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("argument %q has unsupported type", key)
	}
}

// ---------------------------------------------------------------------------
// Metasploit curated modules/options
// ---------------------------------------------------------------------------

// MSFOptionType is the strict scalar type of a curated Metasploit module option.
type MSFOptionType string

const (
	MSFOptionString MSFOptionType = "string"
	MSFOptionBool   MSFOptionType = "boolean"
	MSFOptionInt    MSFOptionType = "integer"
)

// MSFOptionSpec bounds one allowlisted Metasploit module option value.
type MSFOptionSpec struct {
	Type    MSFOptionType
	Min     int64
	Max     int64
	Pattern string
	MaxLen  int
}

// MSFModule describes one curated auxiliary/scanner module. No payload,
// listener or post-exploitation options are ever allowlisted.
type MSFModule struct {
	ID             string
	Title          string
	AllowedOptions map[string]MSFOptionSpec
}

var msfModules = []MSFModule{
	newMSFModule("auxiliary/scanner/http/http_version", "HTTP Version Scanner", map[string]MSFOptionSpec{
		"RPORT":   {Type: MSFOptionInt, Min: 1, Max: 65535},
		"SSL":     {Type: MSFOptionBool},
		"THREADS": {Type: MSFOptionInt, Min: 1, Max: 16},
		"TIMEOUT": {Type: MSFOptionInt, Min: 1, Max: 60},
		"VERBOSE": {Type: MSFOptionBool},
	}),
	newMSFModule("auxiliary/scanner/smb/smb_version", "SMB Version Scanner", map[string]MSFOptionSpec{
		"RPORT":   {Type: MSFOptionInt, Min: 1, Max: 65535},
		"THREADS": {Type: MSFOptionInt, Min: 1, Max: 16},
		"TIMEOUT": {Type: MSFOptionInt, Min: 1, Max: 60},
		"VERBOSE": {Type: MSFOptionBool},
	}),
	newMSFModule("auxiliary/scanner/ssh/ssh_version", "SSH Version Scanner", map[string]MSFOptionSpec{
		"RPORT":   {Type: MSFOptionInt, Min: 1, Max: 65535},
		"THREADS": {Type: MSFOptionInt, Min: 1, Max: 16},
		"TIMEOUT": {Type: MSFOptionInt, Min: 1, Max: 60},
		"VERBOSE": {Type: MSFOptionBool},
	}),
	newMSFModule("auxiliary/scanner/ftp/ftp_version", "FTP Version Scanner", map[string]MSFOptionSpec{
		"RPORT":   {Type: MSFOptionInt, Min: 1, Max: 65535},
		"THREADS": {Type: MSFOptionInt, Min: 1, Max: 16},
		"TIMEOUT": {Type: MSFOptionInt, Min: 1, Max: 60},
		"VERBOSE": {Type: MSFOptionBool},
	}),
	newMSFModule("auxiliary/scanner/portscan/tcp", "TCP Port Scanner", map[string]MSFOptionSpec{
		"PORTS":   {Type: MSFOptionString, Pattern: portsPattern.String(), MaxLen: 64},
		"THREADS": {Type: MSFOptionInt, Min: 1, Max: 16},
		"TIMEOUT": {Type: MSFOptionInt, Min: 1, Max: 60},
		"VERBOSE": {Type: MSFOptionBool},
	}),
}

func newMSFModule(id, title string, opts map[string]MSFOptionSpec) MSFModule {
	return MSFModule{ID: id, Title: title, AllowedOptions: opts}
}

var msfModuleMap = func() map[string]MSFModule {
	m := make(map[string]MSFModule, len(msfModules))
	for _, mod := range msfModules {
		m[mod.ID] = mod
	}
	return m
}()

// MSFModuleIDs returns the curated module enum in canonical order.
func MSFModuleIDs() []string {
	out := make([]string, len(msfModules))
	for i, mod := range msfModules {
		out[i] = mod.ID
	}
	return out
}

// LookupMSFModule resolves a curated module by ID.
func LookupMSFModule(id string) (MSFModule, bool) {
	if id == "" || strings.HasPrefix(id, "-") || strings.ContainsAny(id, " \t\r\n;|&$`\"'\\") {
		return MSFModule{}, false
	}
	mod, ok := msfModuleMap[id]
	if !ok {
		return MSFModule{}, false
	}
	cp := mod
	cp.AllowedOptions = make(map[string]MSFOptionSpec, len(mod.AllowedOptions))
	for k, v := range mod.AllowedOptions {
		cp.AllowedOptions[k] = v
	}
	return cp, true
}

// ValidateMSFOptions validates an option map against the module's allowlist and
// returns deterministic sorted "KEY=value" entries. Unknown options, unknown
// keys, wrong scalar types, out-of-range values and secret-like values fail
// closed.
func ValidateMSFOptions(moduleID string, options map[string]any) ([]string, error) {
	mod, ok := LookupMSFModule(moduleID)
	if !ok {
		return nil, fmt.Errorf("metasploit module %q is not in the curated allowlist", moduleID)
	}
	if len(options) > 16 {
		return nil, fmt.Errorf("metasploit options exceed 16 entries")
	}
	keys := make([]string, 0, len(options))
	for k := range options {
		if _, ok := mod.AllowedOptions[k]; !ok {
			return nil, fmt.Errorf("metasploit option %q is not allowlisted for module %q", k, moduleID)
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, key := range keys {
		spec := mod.AllowedOptions[key]
		value := options[key]
		formatted, err := formatMSFOption(key, spec, value)
		if err != nil {
			return nil, err
		}
		if LooksLikeSecretValue(formatted) {
			return nil, fmt.Errorf("%w: metasploit option %q contains secret-like material", ErrPlaintextCredentialRejected, key)
		}
		out = append(out, key+"="+formatted)
	}
	return out, nil
}

func formatMSFOption(key string, spec MSFOptionSpec, raw any) (string, error) {
	switch spec.Type {
	case MSFOptionBool:
		v, ok := raw.(bool)
		if !ok {
			return "", fmt.Errorf("metasploit option %q must be a boolean", key)
		}
		return strconv.FormatBool(v), nil
	case MSFOptionInt:
		n, err := intValue(raw)
		if err != nil {
			return "", fmt.Errorf("metasploit option %q must be an integer", key)
		}
		if n < spec.Min || n > spec.Max {
			return "", fmt.Errorf("metasploit option %q must be between %d and %d", key, spec.Min, spec.Max)
		}
		return strconv.FormatInt(n, 10), nil
	case MSFOptionString:
		s, ok := raw.(string)
		if !ok {
			return "", fmt.Errorf("metasploit option %q must be a string", key)
		}
		if s == "" || len(s) > spec.MaxLen {
			return "", fmt.Errorf("metasploit option %q has invalid length", key)
		}
		for _, r := range s {
			if r > 127 || unicode.IsControl(r) || unicode.IsSpace(r) {
				return "", fmt.Errorf("metasploit option %q contains unsupported characters", key)
			}
		}
		if spec.Pattern != "" {
			re, err := regexp.Compile(spec.Pattern)
			if err != nil {
				return "", fmt.Errorf("metasploit option %q has invalid allowlist pattern", key)
			}
			if !re.MatchString(s) {
				return "", fmt.Errorf("metasploit option %q value is not allowlisted", key)
			}
		}
		return s, nil
	default:
		return "", fmt.Errorf("metasploit option %q has unknown type", key)
	}
}

// MSFExploitModule describes one curated lab-only Metasploit exploit module.
// Exploit modules are restricted to the U3 long-lived service; the ephemeral
// metasploit_run scanner manifest keeps its narrower auxiliary-only allowlist.
type MSFExploitModule struct {
	ID             string
	Title          string
	AllowedOptions map[string]MSFOptionSpec
}

var msfExploitModules = []MSFExploitModule{
	{
		ID:    "exploit/multi/http/log4shell_header_injection",
		Title: "Log4Shell HTTP Header Injection (lab)",
		AllowedOptions: map[string]MSFOptionSpec{
			"RPORT":     {Type: MSFOptionInt, Min: 1, Max: 65535},
			"LHOST":     {Type: MSFOptionString, MaxLen: 255},
			"LPORT":     {Type: MSFOptionInt, Min: 1, Max: 65535},
			"TARGETURI": {Type: MSFOptionString, MaxLen: 256},
			"SSL":       {Type: MSFOptionBool},
			"VERBOSE":   {Type: MSFOptionBool},
		},
	},
	{
		ID:    "exploit/unix/ftp/vsftpd_234_backdoor",
		Title: "VSFTPD 2.3.4 Backdoor (lab)",
		AllowedOptions: map[string]MSFOptionSpec{
			"RPORT":   {Type: MSFOptionInt, Min: 1, Max: 65535},
			"LHOST":   {Type: MSFOptionString, MaxLen: 255},
			"LPORT":   {Type: MSFOptionInt, Min: 1, Max: 65535},
			"SSL":     {Type: MSFOptionBool},
			"VERBOSE": {Type: MSFOptionBool},
		},
	},
	{
		ID:    "exploit/windows/smb/ms17_010_eternalblue",
		Title: "MS17-010 EternalBlue (lab)",
		AllowedOptions: map[string]MSFOptionSpec{
			"RPORT":   {Type: MSFOptionInt, Min: 1, Max: 65535},
			"LHOST":   {Type: MSFOptionString, MaxLen: 255},
			"LPORT":   {Type: MSFOptionInt, Min: 1, Max: 65535},
			"THREADS": {Type: MSFOptionInt, Min: 1, Max: 16},
			"TIMEOUT": {Type: MSFOptionInt, Min: 1, Max: 60},
			"VERBOSE": {Type: MSFOptionBool},
		},
	},
}

var msfExploitModuleMap = func() map[string]MSFExploitModule {
	m := make(map[string]MSFExploitModule, len(msfExploitModules))
	for _, mod := range msfExploitModules {
		m[mod.ID] = mod
	}
	return m
}()

var msfExploitPayloads = []string{
	"windows/x64/meterpreter/reverse_tcp",
	"windows/x64/shell/reverse_tcp",
	"linux/x64/meterpreter/reverse_tcp",
	"linux/x64/shell/reverse_tcp",
}

// MSFExploitModuleIDs returns the curated lab exploit module enum in sorted order.
func MSFExploitModuleIDs() []string {
	out := make([]string, 0, len(msfExploitModules))
	for _, mod := range msfExploitModules {
		out = append(out, mod.ID)
	}
	sort.Strings(out)
	return out
}

// LookupMSFExploitModule resolves a curated lab exploit module.
func LookupMSFExploitModule(id string) (MSFExploitModule, bool) {
	if id == "" || strings.HasPrefix(id, "-") || strings.ContainsAny(id, " \t\r\n;|&$`\"'\\") {
		return MSFExploitModule{}, false
	}
	mod, ok := msfExploitModuleMap[id]
	if !ok {
		return MSFExploitModule{}, false
	}
	cp := mod
	cp.AllowedOptions = make(map[string]MSFOptionSpec, len(mod.AllowedOptions))
	for k, v := range mod.AllowedOptions {
		cp.AllowedOptions[k] = v
	}
	return cp, true
}

// MSFExploitPayloadIDs returns the curated lab payload allowlist.
func MSFExploitPayloadIDs() []string {
	return append([]string(nil), msfExploitPayloads...)
}

// MSFExploitPayloads is an alias for MSFExploitPayloadIDs.
func MSFExploitPayloads() []string { return MSFExploitPayloadIDs() }

// LookupMSFExploitPayload reports whether payload is in the curated allowlist.
func LookupMSFExploitPayload(payload string) bool {
	return ValidateMSFExploitPayload(payload) == nil
}

// ValidateMSFExploitPayload validates a curated lab payload name.
func ValidateMSFExploitPayload(payload string) error {
	for _, allowed := range msfExploitPayloads {
		if payload == allowed {
			return nil
		}
	}
	return fmt.Errorf("metasploit payload %q is not in the curated lab allowlist", payload)
}

// ValidateMSFExploitOptions validates options for a curated lab exploit module
// and returns deterministic sorted KEY=value entries plus the effective target
// port (RPORT, default 80).
func ValidateMSFExploitOptions(moduleID string, options map[string]any) ([]string, int, error) {
	mod, ok := LookupMSFExploitModule(moduleID)
	if !ok {
		return nil, 0, fmt.Errorf("metasploit module %q is not in the curated allowlist", moduleID)
	}
	if len(options) > 16 {
		return nil, 0, fmt.Errorf("metasploit options exceed 16 entries")
	}
	keys := make([]string, 0, len(options))
	for k := range options {
		if _, ok := mod.AllowedOptions[k]; !ok {
			return nil, 0, fmt.Errorf("metasploit option %q is not allowlisted for module %q", k, moduleID)
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	port := 80
	for _, key := range keys {
		formatted, err := formatMSFOption(key, mod.AllowedOptions[key], options[key])
		if err != nil {
			return nil, 0, err
		}
		if LooksLikeSecretValue(formatted) {
			return nil, 0, fmt.Errorf("%w: metasploit option %q contains secret-like material", ErrPlaintextCredentialRejected, key)
		}
		if key == "RPORT" {
			n, _ := intValue(options[key])
			port = int(n)
		}
		if key == "LHOST" {
			host, ok := options[key].(string)
			if !ok || strings.ContainsAny(host, " /?#@") {
				return nil, 0, fmt.Errorf("metasploit option %q must be a plain host or IP", key)
			}
		}
		out = append(out, key+"="+formatted)
	}
	return out, port, nil
}

// ResponderInterfaceNames returns the allowlisted capture interfaces for the
// Responder service profile.
func ResponderInterfaceNames() []string { return []string{"eth0", "eth1"} }

// ParseResponderHashes is an alias for ExtractResponderHashes.
func ParseResponderHashes(output string) []ResponderHash { return ExtractResponderHashes(output) }

// ResponderHash is one NTLM hash extracted from Responder output.
type ResponderHash struct {
	User    string
	Domain  string
	Format  string // netntlmv2 | netntlm
	RawHash string
}

var (
	responderNTLMv2Re = regexp.MustCompile(`([A-Za-z0-9._-]+)::([^:\s]+):([0-9A-Fa-f]{16}):([0-9A-Fa-f]{32}):([0-9A-Fa-f]+(?::[0-9A-Fa-f]+)*)`)
	responderNTLMv1Re = regexp.MustCompile(`([A-Za-z0-9._-]+):::([0-9A-Fa-f]{16}):([0-9A-Fa-f]{32}):([0-9A-Fa-f]+)`)
)

// ExtractResponderHashes extracts bounded NTLMv2/NTLMv1 logon hashes from
// Responder log output. The raw hash lines are returned for transient vault
// storage and must be redacted from all persisted logs/artifacts/events.
func ExtractResponderHashes(output string) []ResponderHash {
	var out []ResponderHash
	for _, m := range responderNTLMv2Re.FindAllStringSubmatch(output, 32) {
		out = append(out, ResponderHash{
			User: m[1], Domain: m[2], Format: "netntlmv2",
			RawHash: fmt.Sprintf("%s::%s:%s:%s:%s", m[1], m[2], m[3], m[4], m[5]),
		})
	}
	for _, m := range responderNTLMv1Re.FindAllStringSubmatch(output, 32) {
		out = append(out, ResponderHash{
			User: m[1], Format: "netntlm",
			RawHash: fmt.Sprintf("%s:::%s:%s:%s", m[1], m[2], m[3], m[4]),
		})
	}
	return out
}

func intValue(v any) (int64, error) {
	switch n := v.(type) {
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i, nil
		}
		return 0, fmt.Errorf("not an integer")
	case float64:
		if float64(int64(n)) != n {
			return 0, fmt.Errorf("not an integer")
		}
		return int64(n), nil
	case int:
		return int64(n), nil
	case int64:
		return n, nil
	case int32:
		return int64(n), nil
	default:
		return 0, fmt.Errorf("not an integer")
	}
}

// ValidateTarget validates a Metasploit target host or URL. It accepts an IP
// address, DNS hostname or http(s) URL with safe characters; private lab
// addresses are allowed, while loopback, link-local, metadata and unspecified
// addresses are rejected. Scope allow/deny rules are enforced separately by
// toolexec.
func ValidateTarget(raw string) (string, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return "", fmt.Errorf("target must be a non-empty value without surrounding whitespace")
	}
	if len(raw) > 255 {
		return "", fmt.Errorf("target exceeds 255 characters")
	}
	for _, r := range raw {
		if r > 127 || unicode.IsControl(r) {
			return "", fmt.Errorf("target contains invalid or control character")
		}
	}
	if strings.ContainsAny(raw, " \t\r\n`$;|&<>\"'\\{}") {
		return "", fmt.Errorf("target contains unsupported shell metacharacters")
	}
	if LooksLikeSecretValue(raw) {
		return "", fmt.Errorf("%w: target contains secret-like material", ErrPlaintextCredentialRejected)
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" || u.User != nil {
			return "", fmt.Errorf("target URL is invalid")
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return "", fmt.Errorf("target URL scheme must be http or https")
		}
		if u.Fragment != "" {
			return "", fmt.Errorf("target URL must not contain a fragment")
		}
		host := u.Hostname()
		if err := validateTargetHost(host); err != nil {
			return "", err
		}
		return raw, nil
	}
	if strings.ContainsAny(raw, "/?#@") {
		return "", fmt.Errorf("target must be a host, IP address or http(s) URL")
	}
	if err := validateTargetHost(raw); err != nil {
		return "", err
	}
	return strings.ToLower(raw), nil
}

func validateTargetHost(host string) error {
	if host == "" || len(host) > 253 || strings.HasSuffix(host, ".") {
		return fmt.Errorf("target host is invalid")
	}
	if strings.Contains(host, ":") || strings.Contains(host, "%") {
		// IPv6 literals are accepted only without zone identifiers; URL hosts
		// may include brackets, which net/url strips from Hostname().
		if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
			return validateAllowedAddr(addr)
		}
		return fmt.Errorf("target host is invalid")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return validateAllowedAddr(addr)
	}
	lower := strings.ToLower(host)
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return fmt.Errorf("localhost target is not allowed")
	}
	labels := strings.Split(host, ".")
	if len(labels) == 0 {
		return fmt.Errorf("target host is invalid")
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || !hostLabelPattern.MatchString(label) {
			return fmt.Errorf("target host is invalid")
		}
	}
	return nil
}

func validateAllowedAddr(addr netip.Addr) error {
	if !addr.IsValid() {
		return fmt.Errorf("target host is invalid")
	}
	addr = addr.Unmap()
	if addr.Zone() != "" {
		return fmt.Errorf("target host must not include an IPv6 zone")
	}
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() || addr.IsUnspecified() {
		return fmt.Errorf("target address is not allowed")
	}
	if addr.Is4() {
		meta := netip.MustParseAddr("169.254.169.254")
		if addr == meta {
			return fmt.Errorf("metadata address is not allowed")
		}
	} else {
		if addr == netip.MustParseAddr("fd00:ec2::254") {
			return fmt.Errorf("metadata address is not allowed")
		}
	}
	return nil
}

// ValidateDomain validates a Kerberos/AD domain name (DNS hostname with dot).
func ValidateDomain(raw string) (string, error) {
	if raw == "" || strings.TrimSpace(raw) != raw || len(raw) > 253 {
		return "", fmt.Errorf("domain is required and must be at most 253 characters")
	}
	for _, r := range raw {
		if r > 127 || unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", fmt.Errorf("domain contains invalid characters")
		}
	}
	if strings.ContainsAny(raw, "/\\:@?#`$;|&<>\"'{}") {
		return "", fmt.Errorf("domain contains unsupported characters")
	}
	if LooksLikeSecretValue(raw) {
		return "", fmt.Errorf("%w: domain contains secret-like material", ErrPlaintextCredentialRejected)
	}
	lower := strings.ToLower(raw)
	labels := strings.Split(lower, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("domain must contain at least two labels")
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || !hostLabelPattern.MatchString(label) {
			return "", fmt.Errorf("domain is invalid")
		}
	}
	tld := labels[len(labels)-1]
	if !strings.ContainsAny(tld, "abcdefghijklmnopqrstuvwxyz") {
		return "", fmt.Errorf("domain is invalid")
	}
	return lower, nil
}

// ValidateDC validates a domain controller host or IP address.
func ValidateDC(raw string) (string, error) {
	if raw == "" || strings.TrimSpace(raw) != raw || len(raw) > 253 {
		return "", fmt.Errorf("dc is required and must be at most 253 characters")
	}
	if strings.ContainsAny(raw, "/\\@?#`$;|&<>\"'{} \t\r\n") {
		return "", fmt.Errorf("dc contains unsupported characters")
	}
	for _, r := range raw {
		if r > 127 || unicode.IsControl(r) {
			return "", fmt.Errorf("dc contains invalid characters")
		}
	}
	if LooksLikeSecretValue(raw) {
		return "", fmt.Errorf("%w: dc contains secret-like material", ErrPlaintextCredentialRejected)
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		if err := validateAllowedAddr(addr); err != nil {
			return "", err
		}
		return addr.String(), nil
	}
	if err := validateTargetHost(raw); err != nil {
		return "", fmt.Errorf("dc: %w", err)
	}
	return strings.ToLower(raw), nil
}

// ---------------------------------------------------------------------------
// Atomic Red Team curated technique subset pinned to a YAML commit
// ---------------------------------------------------------------------------

// AtomicTechnique describes one allowlisted Linux Atomic test pinned to
// AtomicPinnedCommit. The GUID identifies the exact atomic_tests entry and
// executor in the pinned YAML file.
type AtomicTechnique struct {
	ID       string
	Name     string
	GUID     string
	Executor string
}

var atomicTechniques = []AtomicTechnique{
	{ID: "T1016", Name: "System Network Configuration Discovery", GUID: "c141bbdb-7fca-4254-9fd6-f47e79447e17", Executor: "sh"},
	{ID: "T1033", Name: "System Owner/User Discovery", GUID: "2a9b677d-a230-44f4-ad86-782df1ef108c", Executor: "sh"},
	{ID: "T1049", Name: "System Network Connections Discovery", GUID: "9ae28d3f-190f-4fa0-b023-c7bd3e0eabf2", Executor: "sh"},
	{ID: "T1057", Name: "Process Discovery - ps", GUID: "4ff64f0b-aaf2-4866-b39d-38d9791407cc", Executor: "sh"},
	{ID: "T1082", Name: "Hostname Discovery", GUID: "486e88ea-4f56-470f-9b57-3f4d73f39133", Executor: "sh"},
	{ID: "T1083", Name: "Identifying Network Shares - Linux", GUID: "361fe49d-0c19-46ec-a483-ccb92d38e88e", Executor: "sh"},
}

var atomicTechniqueMap = func() map[string]AtomicTechnique {
	m := make(map[string]AtomicTechnique, len(atomicTechniques))
	for _, t := range atomicTechniques {
		m[t.ID] = t
	}
	return m
}()

// AtomicTechniqueIDs returns the curated Atomic technique enum in canonical
// order.
func AtomicTechniqueIDs() []string {
	out := make([]string, len(atomicTechniques))
	for i, t := range atomicTechniques {
		out[i] = t.ID
	}
	return out
}

// LookupAtomicTechnique resolves a curated Atomic technique.
func LookupAtomicTechnique(id string) (AtomicTechnique, bool) {
	if id == "" || strings.HasPrefix(id, "-") || strings.ContainsAny(id, " \t\r\n;|&$`\"'\\") {
		return AtomicTechnique{}, false
	}
	t, ok := atomicTechniqueMap[id]
	return t, ok
}

// AtomicTargetProfiles returns the allowlisted target profile enum.
func AtomicTargetProfiles() []string { return []string{"linux", "windows_wine"} }

// ValidateAtomicTargetProfile validates the Atomic target profile enum.
func ValidateAtomicTargetProfile(profile string) (string, error) {
	switch profile {
	case "linux", "windows_wine":
		return profile, nil
	default:
		return "", fmt.Errorf("target_profile must be linux or windows_wine")
	}
}

// ---------------------------------------------------------------------------
// hashcat curated modes/wordlists (mapping kept for policy tests; the image
// and manifest are omitted until a pinned CPU-only build is verified)
// ---------------------------------------------------------------------------

// HashcatUnavailableReason records why hashcat_crack/rt-hashcat is omitted.
const HashcatUnavailableReason = "hashcat_crack omitted: no pinned CPU-only hashcat build verified on the pinned Alpine 3.22 image (hashcat is absent from Alpine 3.22 repositories and no verified OpenCL CPU runtime/build smoke passed); no manifest, image wrapper or lazy image registration until verified"

// ResponderUnavailableReason records why Responder is omitted from Phase 3
// images/descriptors. Upstream Responder.py refuses to run as non-root and
// opens log handlers under its root-owned install tree at import, which is
// incompatible with hardened lab containers (uid 65532, read-only rootfs, no
// added capabilities).
const ResponderUnavailableReason = "responder omitted: upstream Responder.py exits unless run as root and opens log handlers under root-owned /opt/responder/logs at import; hardened lab containers run as uid 65532 with read-only rootfs and no added capabilities, so no wrapper, payload, license copy, manifest or image registration is provided until a verified non-root-compatible path exists"

// Unavailable image reasons shared by sandbox image skip metadata and
// labservice descriptors so skipped services fail closed with matching text.
const (
	CalderaUnavailableReason = "pwnix-lab-caldera:local skipped: the pinned Apache Caldera 5.0.0 archive excludes required git submodules (plugins/stockpile, sandcat assets) and its unpinned pip dependency/submodule closure was not verified for a hardened single image in the M7 baseline; descriptor remains optional/unavailable and fails closed"
	MythicUnavailableReason  = "pwnix-lab-mythic:local skipped: Mythic v3.4 requires a multi-container Postgres/RabbitMQ/Hasura stack and full installer flow; no single digest-pinned hardened image could be verified in the M7 baseline; optional descriptor remains unavailable and fails closed"
	EmpireUnavailableReason  = "pwnix-lab-empire:local skipped: BC-SECURITY/Empire 7.1.0 build requires an unpinned multi-GB PowerShell/Mono/JDK/runtime installer closure that could not be verified reproducibly in the M7 baseline; optional descriptor remains unavailable and fails closed"
)

// HashcatMode maps a curated mode ID to a hashcat numeric mode.
type HashcatMode struct {
	ID   string
	Mode int
	Name string
}

// HashcatWordlist maps a curated wordlist ID to a fixed image path.
type HashcatWordlist struct {
	ID   string
	Path string
	Name string
}

var hashcatModes = []HashcatMode{
	{ID: "md5", Mode: 0, Name: "MD5"},
	{ID: "sha1", Mode: 100, Name: "SHA1"},
	{ID: "ntlm", Mode: 1000, Name: "NTLM"},
	{ID: "sha256", Mode: 1400, Name: "SHA2-256"},
	{ID: "sha512", Mode: 1700, Name: "SHA2-512"},
	{ID: "netntlmv2", Mode: 5600, Name: "NetNTLMv2"},
	{ID: "krb5tgs", Mode: 13100, Name: "Kerberos 5 TGS-REP etype 23"},
	{ID: "krb5asrep", Mode: 18200, Name: "Kerberos 5 AS-REP etype 23"},
}

var hashcatWordlists = []HashcatWordlist{
	{ID: "common-small", Path: "/opt/rt-hashlists/common-small.txt", Name: "Common small password list"},
	{ID: "rockyou-small", Path: "/opt/rt-hashlists/rockyou-small.txt", Name: "RockYou small subset"},
}

var hashcatModeMap = func() map[string]HashcatMode {
	m := make(map[string]HashcatMode, len(hashcatModes))
	for _, mode := range hashcatModes {
		m[mode.ID] = mode
	}
	return m
}()

var hashcatWordlistMap = func() map[string]HashcatWordlist {
	m := make(map[string]HashcatWordlist, len(hashcatWordlists))
	for _, w := range hashcatWordlists {
		m[w.ID] = w
	}
	return m
}()

// HashcatModeIDs returns the curated hashcat mode enum.
func HashcatModeIDs() []string {
	out := make([]string, len(hashcatModes))
	for i, mode := range hashcatModes {
		out[i] = mode.ID
	}
	return out
}

// LookupHashcatMode resolves a curated hashcat mode.
func LookupHashcatMode(id string) (HashcatMode, bool) {
	if id == "" || strings.HasPrefix(id, "-") || strings.ContainsAny(id, " \t\r\n;|&$`\"'\\") {
		return HashcatMode{}, false
	}
	mode, ok := hashcatModeMap[id]
	return mode, ok
}

// HashcatWordlistIDs returns the curated wordlist enum.
func HashcatWordlistIDs() []string {
	out := make([]string, len(hashcatWordlists))
	for i, w := range hashcatWordlists {
		out[i] = w.ID
	}
	return out
}

// LookupHashcatWordlist resolves a curated hashcat wordlist.
func LookupHashcatWordlist(id string) (HashcatWordlist, bool) {
	if id == "" || strings.HasPrefix(id, "-") || strings.ContainsAny(id, " \t\r\n;|&$`\"'\\") {
		return HashcatWordlist{}, false
	}
	w, ok := hashcatWordlistMap[id]
	return w, ok
}

// ValidateHashcatMask validates a strict hashcat mask (<=32 tokens) allowing
// only hashcat built-in ?l/?u/?d/?s/?h/?H/?a/?b tokens and safe ASCII literal
// characters.
func ValidateHashcatMask(mask string) (string, error) {
	if mask == "" || len(mask) > 32 {
		return "", fmt.Errorf("mask must be 1..32 characters")
	}
	for _, r := range mask {
		if r > 127 || unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", fmt.Errorf("mask contains unsupported characters")
		}
	}
	tokens := 0
	for i := 0; i < len(mask); {
		if mask[i] == '?' {
			if i+1 >= len(mask) {
				return "", fmt.Errorf("mask contains a dangling '?'")
			}
			switch mask[i+1] {
			case 'l', 'u', 'd', 's', 'h', 'H', 'a', 'b':
				tokens++
				i += 2
				continue
			default:
				return "", fmt.Errorf("mask contains an unsupported hashcat token")
			}
		}
		c := mask[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '@' || c == '.' || c == '_' || c == '-':
		default:
			return "", fmt.Errorf("mask contains an unsupported literal character")
		}
		tokens++
		i++
	}
	if tokens == 0 || tokens > 32 {
		return "", fmt.Errorf("mask must contain 1..32 tokens")
	}
	if LooksLikeSecretValue(mask) {
		return "", fmt.Errorf("%w: mask contains secret-like material", ErrPlaintextCredentialRejected)
	}
	return mask, nil
}

// ---------------------------------------------------------------------------
// Rubeus action subset + credential resolution plumbing
// ---------------------------------------------------------------------------

// RubeusAction describes one allowlisted Rubeus action. Every action maps to
// the credential_dump approval class (manifest action_classes contract).
type RubeusAction struct {
	Action              string
	ApprovalClass       string
	RequiresCredentials bool
	Description         string
}

var rubeusActions = []RubeusAction{
	{Action: "asktgt", ApprovalClass: "credential_dump", RequiresCredentials: true, Description: "Request a Kerberos TGT"},
	{Action: "kerberoast", ApprovalClass: "credential_dump", RequiresCredentials: false, Description: "Kerberoast SPN accounts"},
	{Action: "asreproast", ApprovalClass: "credential_dump", RequiresCredentials: false, Description: "AS-REP roast accounts without preauth"},
	{Action: "s4u", ApprovalClass: "credential_dump", RequiresCredentials: true, Description: "S4U constrained delegation abuse"},
	{Action: "ptt", ApprovalClass: "credential_dump", RequiresCredentials: true, Description: "Pass-the-ticket"},
	{Action: "tgtdeleg", ApprovalClass: "credential_dump", RequiresCredentials: false, Description: "TGT delegation abuse"},
	{Action: "dump", ApprovalClass: "credential_dump", RequiresCredentials: false, Description: "Dump Kerberos tickets from logon sessions"},
}

var rubeusActionMap = func() map[string]RubeusAction {
	m := make(map[string]RubeusAction, len(rubeusActions))
	for _, a := range rubeusActions {
		m[a.Action] = a
	}
	return m
}()

// RubeusActions returns the allowlisted Rubeus action enum.
func RubeusActions() []string {
	out := make([]string, len(rubeusActions))
	for i, a := range rubeusActions {
		out[i] = a.Action
	}
	return out
}

// RubeusActionClasses returns the explicit action->approval-class map. Every
// allowlisted action maps to credential_dump.
func RubeusActionClasses() map[string]string {
	out := make(map[string]string, len(rubeusActions))
	for _, a := range rubeusActions {
		out[a.Action] = a.ApprovalClass
	}
	return out
}

// LookupRubeusAction resolves an allowlisted Rubeus action.
func LookupRubeusAction(action string) (RubeusAction, bool) {
	if action == "" || strings.HasPrefix(action, "-") || strings.ContainsAny(action, " \t\r\n;|&$`\"'\\") {
		return RubeusAction{}, false
	}
	a, ok := rubeusActionMap[action]
	return a, ok
}

// RubeusCredential is non-persisted credential material resolved by an
// configured M7 resolver for a credentialed Rubeus action.
type RubeusCredential struct {
	User     string
	Domain   string
	Password string
	NTHash   string
}

// RubeusCredentialResolver resolves an ID-only credential_ref to runtime
// credential material. M7 baseline leaves it nil; failure is fail-closed with
// ErrCredentialResolverUnavailable.
type RubeusCredentialResolver interface {
	ResolveRubeusCredential(ctx context.Context, engagementID, credentialRef string) (RubeusCredential, error)
}

// BuildRubeusArgv builds deterministic fixed wrapper argv for a Rubeus action.
// Credentialed actions emit only allowlisted M6 credential placeholders; raw
// credential values never appear in argv.
func BuildRubeusArgv(action, domainRaw, dcRaw, credentialRef string) ([]string, error) {
	spec, ok := LookupRubeusAction(action)
	if !ok {
		return nil, fmt.Errorf("rubeus action %q is not allowlisted", action)
	}
	domain, err := ValidateDomain(domainRaw)
	if err != nil {
		return nil, err
	}
	dc, err := ValidateDC(dcRaw)
	if err != nil {
		return nil, err
	}
	hasCred := credentialRef != ""
	if hasCred {
		if !credentialRefPattern.MatchString(credentialRef) || LooksLikeSecretValue(credentialRef) {
			return nil, fmt.Errorf("%w: credential_ref must be an ID-only reference", ErrPlaintextCredentialRejected)
		}
	}
	if spec.RequiresCredentials && !hasCred {
		return nil, fmt.Errorf("credential_ref is required for rubeus action %q", action)
	}
	if !spec.RequiresCredentials && hasCred {
		return nil, fmt.Errorf("credential_ref is not allowed for rubeus action %q", action)
	}
	argv := []string{
		"/usr/local/bin/rt-rubeus",
		"--action", spec.Action,
		"--domain", domain,
		"--dc", dc,
	}
	if spec.RequiresCredentials {
		argv = append(argv, "--credential-ref", credentialRef, "--user", "{{PWNIX_CRED_USER}}", "--password", "{{PWNIX_CRED_PASSWORD}}")
	}
	return argv, nil
}

// ResolveRubeusCredential enforces the fail-closed credential contract for
// Rubeus actions. It rejects plaintext credential arguments, accepts
// credential_ref only for credentialed actions, and returns
// ErrCredentialResolverUnavailable when no resolver is wired in M7 baseline.
func ResolveRubeusCredential(ctx context.Context, resolver RubeusCredentialResolver, engagementID, action, credentialRef string, args map[string]any) (RubeusCredential, error) {
	if err := RejectSecretArgs(args); err != nil {
		return RubeusCredential{}, err
	}
	spec, ok := LookupRubeusAction(action)
	if !ok {
		return RubeusCredential{}, fmt.Errorf("rubeus action %q is not allowlisted", action)
	}
	if spec.RequiresCredentials {
		if credentialRef == "" || !credentialRefPattern.MatchString(credentialRef) || LooksLikeSecretValue(credentialRef) {
			return RubeusCredential{}, fmt.Errorf("credential_ref is required for rubeus action %q", action)
		}
		if resolver == nil {
			return RubeusCredential{}, ErrCredentialResolverUnavailable
		}
		mat, err := resolver.ResolveRubeusCredential(ctx, engagementID, credentialRef)
		if err != nil {
			// Never wrap or echo resolver error text which may contain secret
			// material.
			return RubeusCredential{}, ErrCredentialResolverUnavailable
		}
		// BuildRubeusArgv always emits the {{PWNIX_CRED_PASSWORD}} placeholder for
		// credentialed actions, so Nthash-only (empty password) material is
		// rejected rather than silently producing an unusable command.
		if strings.TrimSpace(mat.User) == "" || strings.TrimSpace(mat.Password) == "" {
			return RubeusCredential{}, fmt.Errorf("%w: resolved credential material is incomplete", ErrCredentialResolverUnavailable)
		}
		if strings.ContainsAny(mat.User, "\r\n\x00") || strings.ContainsAny(mat.Password, "\r\n\x00") ||
			strings.ContainsAny(mat.NTHash, "\r\n\x00") {
			return RubeusCredential{}, fmt.Errorf("%w: resolved credential material contains control characters", ErrCredentialResolverUnavailable)
		}
		return mat, nil
	}
	if credentialRef != "" {
		return RubeusCredential{}, fmt.Errorf("credential_ref is not allowed for rubeus action %q", action)
	}
	return RubeusCredential{}, nil
}

// ---------------------------------------------------------------------------
// Mimikatz command subset
// ---------------------------------------------------------------------------

// MimikatzCommand maps an allowlisted action ID to a fixed Mimikatz command.
type MimikatzCommand struct {
	Action      string
	Command     string
	Description string
}

var mimikatzCommands = []MimikatzCommand{
	{Action: "sekurlsa_logonpasswords", Command: "sekurlsa::logonpasswords", Description: "Dump logon session credentials from LSASS"},
	{Action: "lsadump_sam", Command: "lsadump::sam", Description: "Dump local SAM database hashes"},
	{Action: "lsadump_dcsync", Command: "lsadump::dcsync", Description: "DCSync domain credential material"},
	{Action: "dpapi", Command: "dpapi::masterkey", Description: "DPAPI masterkey operations"},
	{Action: "kerberos_tickets", Command: "kerberos::list /export", Description: "List/export Kerberos tickets"},
}

var mimikatzCommandMap = func() map[string]MimikatzCommand {
	m := make(map[string]MimikatzCommand, len(mimikatzCommands))
	for _, c := range mimikatzCommands {
		m[c.Action] = c
	}
	return m
}()

// MimikatzCommandNames returns the allowlisted Mimikatz action enum.
func MimikatzCommandNames() []string {
	out := make([]string, len(mimikatzCommands))
	for i, c := range mimikatzCommands {
		out[i] = c.Action
	}
	return out
}

// LookupMimikatzCommand resolves an allowlisted Mimikatz action.
func LookupMimikatzCommand(action string) (MimikatzCommand, bool) {
	if action == "" || strings.HasPrefix(action, "-") || strings.ContainsAny(action, " \t\r\n;|&$`\"'\\") {
		return MimikatzCommand{}, false
	}
	c, ok := mimikatzCommandMap[action]
	return c, ok
}

// BuildMimikatzArgv returns deterministic fixed wrapper argv for a Mimikatz
// action.
func BuildMimikatzArgv(action string) ([]string, error) {
	if _, ok := LookupMimikatzCommand(action); !ok {
		return nil, fmt.Errorf("mimikatz action %q is not allowlisted", action)
	}
	return []string{"/usr/local/bin/rt-mimikatz", "--action", action}, nil
}

// ---------------------------------------------------------------------------
// Capability skip metadata for manifests/images that could not be verified
// ---------------------------------------------------------------------------

// SkippedManifest records one Phase 3 ephemeral manifest intentionally omitted
// because its image/tool could not be reproducibly pinned and verified.
type SkippedManifest struct {
	Name     string
	ImageRef string
	Reason   string
}

var skippedManifests = []SkippedManifest{
	{
		Name:     "hashcat_crack",
		ImageRef: ImageLabTools,
		Reason:   HashcatUnavailableReason,
	},
	{
		Name:     "rubeus_action",
		ImageRef: ImageLabWine,
		Reason:   "rubeus_action omitted: GhostPack/Rubeus 1.6.4 publishes only source archives (no prebuilt Rubeus.exe binary or upstream checksum), and the requested pwnix-lab-wine:local runtime could not be verified on the arm64 dind baseline; no manifest/wrapper/image registration until verified",
	},
	{
		Name:     "mimikatz_action",
		ImageRef: ImageLabWine,
		Reason:   "mimikatz_action omitted: pwnix-lab-wine:local could not be verified on the arm64 dind baseline (Mimikatz 2.2.0-20220919 trunk ships x64/Win32 PE binaries only; no verified arm64/x86_64 Wine runtime smoke passed); no manifest/wrapper/image registration until verified",
	},
}

// SkippedManifests returns a defensive copy of the omitted Phase 3 manifests
// with exact reasons.
func SkippedManifests() []SkippedManifest {
	out := make([]SkippedManifest, len(skippedManifests))
	copy(out, skippedManifests)
	return out
}

// SkipReasonForManifest returns the exact skip reason for an omitted manifest.
func SkipReasonForManifest(name string) (string, bool) {
	for _, skip := range skippedManifests {
		if skip.Name == name {
			return skip.Reason, true
		}
	}
	return "", false
}

// ---------------------------------------------------------------------------
// Emulation catalog registry
// ---------------------------------------------------------------------------

// EmulationCatalogInfo is the single registry entry recording one pinned
// emulation catalog (Atomic Red Team, Stratus Red Team). The full catalog
// data lives in internal/emulation; this registry prevents duplicate catalog
// definitions and allows callers to discover registered catalogs without
// importing the runtime runner dependencies.
type EmulationCatalogInfo struct {
	Name         string
	Source       string
	Version      string
	License      string
	TechniqueIDs []string
}

var (
	emulationCatalogMu sync.Mutex
	emulationCatalogs  = map[string]EmulationCatalogInfo{}
	emulationIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

// RegisterEmulationCatalog registers one pinned emulation catalog. Empty or
// malformed entries and duplicate names fail closed.
func RegisterEmulationCatalog(info EmulationCatalogInfo) error {
	if info.Name == "" || strings.TrimSpace(info.Name) != info.Name || strings.ContainsAny(info.Name, " \t\r\n/\\") {
		return errors.New("phase3: emulation catalog name is invalid")
	}
	if strings.TrimSpace(info.Source) == "" {
		return fmt.Errorf("phase3: emulation catalog %q source is required", info.Name)
	}
	if strings.TrimSpace(info.Version) == "" {
		return fmt.Errorf("phase3: emulation catalog %q version is required", info.Name)
	}
	if strings.TrimSpace(info.License) == "" {
		return fmt.Errorf("phase3: emulation catalog %q license is required", info.Name)
	}
	if len(info.TechniqueIDs) == 0 || len(info.TechniqueIDs) > 512 {
		return fmt.Errorf("phase3: emulation catalog %q technique list is invalid", info.Name)
	}
	seen := map[string]bool{}
	ids := make([]string, 0, len(info.TechniqueIDs))
	for _, id := range info.TechniqueIDs {
		if !emulationIDPattern.MatchString(id) {
			return fmt.Errorf("phase3: emulation catalog %q contains invalid technique ID %q", info.Name, id)
		}
		if seen[id] {
			return fmt.Errorf("phase3: emulation catalog %q contains duplicate technique ID %q", info.Name, id)
		}
		seen[id] = true
		ids = append(ids, id)
	}
	info.TechniqueIDs = ids
	emulationCatalogMu.Lock()
	defer emulationCatalogMu.Unlock()
	if _, exists := emulationCatalogs[info.Name]; exists {
		return fmt.Errorf("phase3: duplicate emulation catalog %q", info.Name)
	}
	emulationCatalogs[info.Name] = info
	return nil
}

// LookupEmulationCatalog returns the registered catalog metadata.
func LookupEmulationCatalog(name string) (EmulationCatalogInfo, bool) {
	emulationCatalogMu.Lock()
	defer emulationCatalogMu.Unlock()
	info, ok := emulationCatalogs[name]
	if !ok {
		return EmulationCatalogInfo{}, false
	}
	info.TechniqueIDs = append([]string(nil), info.TechniqueIDs...)
	return info, true
}

// EmulationCatalogNames returns registered catalog names sorted.
func EmulationCatalogNames() []string {
	emulationCatalogMu.Lock()
	defer emulationCatalogMu.Unlock()
	out := make([]string, 0, len(emulationCatalogs))
	for name := range emulationCatalogs {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}
