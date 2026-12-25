package domain

// M9 assigned-target contract (no lab target mode). The operator-assigned
// target descriptor is stored additively in engagement policy JSON
// (assigned_targets_json; no migration) and validated strictly here with size
// bounds and protocol/fingerprint compatibility rules.

import (
	"bytes"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/mail"
	"regexp"
	"strings"
)

const (
	// MaxAssignedTargetsJSONBytes bounds the assigned_targets_json policy blob.
	MaxAssignedTargetsJSONBytes = 256 * 1024

	maxAssignedTargetsList = 64
	maxAssignedRefsPerKind = 128
)

// ErrTargetIdentityMismatch is the sentinel for a fingerprint/kind mismatch.
// assignedtarget re-exports this same error value.
var ErrTargetIdentityMismatch = errors.New("domain: target identity mismatch")

// AssignedTargetKind identifies the operator-assigned target class.
type AssignedTargetKind string

const (
	AssignedTargetSandbox  AssignedTargetKind = "sandbox"
	AssignedTargetHoneypot AssignedTargetKind = "honeypot"
	AssignedTargetServer   AssignedTargetKind = "server"
)

func (k AssignedTargetKind) Valid() bool {
	switch k {
	case AssignedTargetSandbox, AssignedTargetHoneypot, AssignedTargetServer:
		return true
	}
	return false
}

// FingerprintKind identifies the unauthenticated identity probe per endpoint.
type FingerprintKind string

const (
	FingerprintTLSCertSHA256        FingerprintKind = "tls_cert_sha256"
	FingerprintSSHHostkeySHA256     FingerprintKind = "ssh_hostkey_sha256"
	FingerprintSSHBannerSHA256      FingerprintKind = "ssh_banner_sha256"
	FingerprintHTTPBannerSHA256     FingerprintKind = "http_banner_sha256"
	FingerprintProtocolBannerSHA256 FingerprintKind = "protocol_banner_sha256"
)

func (k FingerprintKind) Valid() bool {
	switch k {
	case FingerprintTLSCertSHA256, FingerprintSSHHostkeySHA256, FingerprintSSHBannerSHA256,
		FingerprintHTTPBannerSHA256, FingerprintProtocolBannerSHA256:
		return true
	}
	return false
}

// AssignedTargetEndpoint is one operator-assigned endpoint with a pinned
// protocol-specific fingerprint.
type AssignedTargetEndpoint struct {
	Ref                 string          `json:"ref"`
	Host                string          `json:"host"`
	Port                int             `json:"port"`
	Protocol            string          `json:"protocol"`
	FingerprintKind     FingerprintKind `json:"fingerprint_kind"`
	ExpectedFingerprint string          `json:"expected_fingerprint"`
}

// AssignedRecipient is one bare operator-assigned mail/landing recipient.
type AssignedRecipient struct {
	Ref     string `json:"ref"`
	Address string `json:"address"`
}

// AssignedPackage is one operator-assigned package-registry fixture entry.
type AssignedPackage struct {
	Ref     string `json:"ref"`
	Name    string `json:"name"`
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

// AssignedDemoUser is one operator-seeded demo user whose password is only a
// vault credential_ref ID (never a raw secret).
type AssignedDemoUser struct {
	Ref                   string `json:"ref"`
	Username              string `json:"username"`
	PasswordCredentialRef string `json:"password_credential_ref"`
}

// AssignedTargetService is one named operator-assigned service bound to an
// endpoint.
type AssignedTargetService struct {
	ID            string   `json:"id"`
	Kind          string   `json:"kind"`
	EndpointRef   string   `json:"endpoint_ref"`
	LandingPath   string   `json:"landing_path,omitempty"`
	CapturePath   string   `json:"capture_path,omitempty"`
	RecipientRefs []string `json:"recipient_refs,omitempty"`
	PackageRefs   []string `json:"package_refs,omitempty"`
	DemoUserRefs  []string `json:"demo_user_refs,omitempty"`
}

// AssignedTarget is one operator-assigned target descriptor.
type AssignedTarget struct {
	ID               string                   `json:"id"`
	Kind             AssignedTargetKind       `json:"kind"`
	AuthorizationRef string                   `json:"authorization_ref"`
	Endpoints        []AssignedTargetEndpoint `json:"endpoints"`
	CredentialRefs   []string                 `json:"credential_refs,omitempty"`
	Services         []AssignedTargetService  `json:"services,omitempty"`
	Recipients       []AssignedRecipient      `json:"recipients,omitempty"`
	Packages         []AssignedPackage        `json:"packages,omitempty"`
	DemoUsers        []AssignedDemoUser       `json:"demo_users,omitempty"`
}

var (
	assignedIDPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	assignedPackagePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	assignedHex64Pattern   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func validateAssignedID(field, value string) error {
	if value == "" {
		return fmt.Errorf("%s is required", field)
	}
	if value != strings.TrimSpace(value) {
		return fmt.Errorf("%s must not have surrounding whitespace", field)
	}
	if !assignedIDPattern.MatchString(value) {
		return fmt.Errorf("%s has invalid format", field)
	}
	return nil
}

func validateAssignedHost(host string) error {
	if host == "" || host != strings.TrimSpace(host) || len(host) > 253 {
		return errors.New("endpoint host must be a non-empty bounded host name or IP literal")
	}
	if strings.Contains(host, "://") || strings.ContainsAny(host, "/\\@?# \t\r\n") {
		return errors.New("endpoint host must not contain a scheme, path, userinfo or whitespace")
	}
	for _, r := range host {
		if r < 0x20 || r == 0x7f {
			return errors.New("endpoint host must not contain control characters")
		}
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		return nil
	}
	// Hostnames: labels with letters/digits/hyphen; no leading/trailing hyphen.
	if len(host) > 253 || strings.HasPrefix(host, "-") || strings.HasSuffix(host, "-") || strings.Contains(host, "..") {
		return errors.New("endpoint host is not a valid host name or IP literal")
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return errors.New("endpoint host is not a valid host name or IP literal")
		}
		for _, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-') {
				return errors.New("endpoint host is not a valid host name or IP literal")
			}
		}
	}
	return nil
}

func validateAssignedEndpointProtocol(protocol string) error {
	switch protocol {
	case "tcp", "http", "https", "smtp", "smb", "winrm", "ssh", "rdp", "package_registry":
		return nil
	case "udp":
		return errors.New("udp endpoints are rejected: connectionless protocols have no unauthenticated banner probe and no assigned-target service uses UDP")
	default:
		return fmt.Errorf("unsupported endpoint protocol %q", protocol)
	}
}

func validateAssignedFingerprintPair(protocol string, port int, kind FingerprintKind) error {
	if !kind.Valid() {
		return fmt.Errorf("unsupported fingerprint_kind %q", kind)
	}
	switch protocol {
	case "https":
		if kind != FingerprintTLSCertSHA256 && kind != FingerprintHTTPBannerSHA256 {
			return fmt.Errorf("protocol https requires tls_cert_sha256 or http_banner_sha256, got %q", kind)
		}
	case "winrm":
		if port != 5985 && port != 5986 {
			return fmt.Errorf("winrm endpoint port must be 5985 (http) or 5986 (https), got %d", port)
		}
		if port == 5985 && kind != FingerprintHTTPBannerSHA256 {
			return fmt.Errorf("winrm port 5985 requires http_banner_sha256, got %q", kind)
		}
		if port == 5986 && kind != FingerprintTLSCertSHA256 {
			return fmt.Errorf("winrm port 5986 requires tls_cert_sha256, got %q", kind)
		}
	case "http", "package_registry":
		if kind != FingerprintHTTPBannerSHA256 {
			return fmt.Errorf("protocol %s requires http_banner_sha256, got %q", protocol, kind)
		}
	case "ssh":
		if kind != FingerprintSSHHostkeySHA256 && kind != FingerprintSSHBannerSHA256 {
			return fmt.Errorf("protocol ssh requires ssh_hostkey_sha256 or ssh_banner_sha256, got %q", kind)
		}
	case "smtp", "smb", "rdp", "tcp":
		if kind != FingerprintProtocolBannerSHA256 {
			return fmt.Errorf("protocol %s requires protocol_banner_sha256, got %q", protocol, kind)
		}
	default:
		return fmt.Errorf("unsupported endpoint protocol %q", protocol)
	}
	return nil
}

func validateAssignedServiceKind(kind string) error {
	switch kind {
	case "smtp", "http_landing", "http_capture", "ssh", "smb", "winrm", "rdp", "package_registry", "c2":
		return nil
	default:
		return fmt.Errorf("unsupported service kind %q", kind)
	}
}

func validateAssignedServiceProtocol(kind, protocol string) error {
	ok := false
	switch kind {
	case "smtp":
		ok = protocol == "smtp"
	case "http_landing", "http_capture":
		ok = protocol == "http" || protocol == "https"
	case "ssh":
		ok = protocol == "ssh"
	case "smb":
		ok = protocol == "smb"
	case "winrm":
		ok = protocol == "winrm"
	case "rdp":
		ok = protocol == "rdp"
	case "package_registry":
		ok = protocol == "package_registry"
	case "c2":
		ok = protocol == "tcp" || protocol == "https"
	}
	if !ok {
		return fmt.Errorf("service kind %q is incompatible with endpoint protocol %q", kind, protocol)
	}
	return nil
}

func validateAssignedPath(field, path string) error {
	if path == "" {
		return nil
	}
	if len(path) > 256 || !strings.HasPrefix(path, "/") {
		return fmt.Errorf("%s must start with '/' and be at most 256 bytes", field)
	}
	if strings.Contains(path, "..") || strings.Contains(path, "\\") {
		return fmt.Errorf("%s must not contain traversal sequences", field)
	}
	for _, r := range path {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s must not contain control characters", field)
		}
	}
	return nil
}

func validateRefList(field string, refs []string, exist func(string) bool) error {
	if len(refs) > maxAssignedRefsPerKind {
		return fmt.Errorf("%s exceeds %d entries", field, maxAssignedRefsPerKind)
	}
	seen := map[string]bool{}
	for i, raw := range refs {
		if err := validateAssignedID(fmt.Sprintf("%s[%d]", field, i), raw); err != nil {
			return err
		}
		if seen[raw] {
			return fmt.Errorf("%s contains duplicate ref %q", field, raw)
		}
		seen[raw] = true
		if exist != nil && !exist(raw) {
			return fmt.Errorf("%s references unknown ref %q", field, raw)
		}
	}
	return nil
}

// Validate validates one assigned target descriptor.
func (t AssignedTarget) Validate() error {
	if err := validateAssignedID("target.id", t.ID); err != nil {
		return err
	}
	if !t.Kind.Valid() {
		return fmt.Errorf("target.kind %q is not sandbox|honeypot|server", t.Kind)
	}
	if err := validateAssignedID("target.authorization_ref", t.AuthorizationRef); err != nil {
		return err
	}
	if len(t.Endpoints) == 0 {
		return errors.New("target requires at least one endpoint")
	}
	if len(t.Endpoints) > maxAssignedTargetsList {
		return fmt.Errorf("target endpoints exceed %d entries", maxAssignedTargetsList)
	}
	endpoints := map[string]AssignedTargetEndpoint{}
	for i, ep := range t.Endpoints {
		prefix := fmt.Sprintf("endpoints[%d]", i)
		if err := validateAssignedID(prefix+".ref", ep.Ref); err != nil {
			return err
		}
		if _, exists := endpoints[ep.Ref]; exists {
			return fmt.Errorf("duplicate endpoint ref %q", ep.Ref)
		}
		if err := validateAssignedHost(ep.Host); err != nil {
			return fmt.Errorf("%s: %w", prefix, err)
		}
		if ep.Port < 1 || ep.Port > 65535 {
			return fmt.Errorf("%s.port %d is out of range", prefix, ep.Port)
		}
		if err := validateAssignedEndpointProtocol(ep.Protocol); err != nil {
			return fmt.Errorf("%s: %w", prefix, err)
		}
		if err := validateAssignedFingerprintPair(ep.Protocol, ep.Port, ep.FingerprintKind); err != nil {
			return fmt.Errorf("%s: %w", prefix, err)
		}
		if !assignedHex64Pattern.MatchString(ep.ExpectedFingerprint) {
			return fmt.Errorf("%s.expected_fingerprint must be 64 lowercase hex characters", prefix)
		}
		endpoints[ep.Ref] = ep
	}
	if err := validateRefList("credential_refs", t.CredentialRefs, nil); err != nil {
		return err
	}
	credRefs := map[string]bool{}
	for _, ref := range t.CredentialRefs {
		credRefs[ref] = true
	}
	recipients := map[string]AssignedRecipient{}
	recipientAddresses := map[string]bool{}
	if len(t.Recipients) > maxAssignedRefsPerKind {
		return fmt.Errorf("recipients exceed %d entries", maxAssignedRefsPerKind)
	}
	for i, rec := range t.Recipients {
		prefix := fmt.Sprintf("recipients[%d]", i)
		if err := validateAssignedID(prefix+".ref", rec.Ref); err != nil {
			return err
		}
		if _, exists := recipients[rec.Ref]; exists {
			return fmt.Errorf("duplicate recipient ref %q", rec.Ref)
		}
		address := strings.TrimSpace(rec.Address)
		if address == "" || address != rec.Address || len(address) > 254 {
			return fmt.Errorf("%s.address must be a single bare address of at most 254 characters", prefix)
		}
		if strings.ContainsAny(address, "<>()[]\\;\"") {
			return fmt.Errorf("%s.address must be a bare address without display name", prefix)
		}
		parsed, err := mail.ParseAddress(address)
		if err != nil || parsed.Name != "" || parsed.Address != address || !strings.Contains(address, "@") {
			return fmt.Errorf("%s.address must be a single bare address", prefix)
		}
		key := strings.ToLower(address)
		if recipientAddresses[key] {
			return fmt.Errorf("duplicate recipient address %q", rec.Address)
		}
		recipientAddresses[key] = true
		recipients[rec.Ref] = rec
	}
	packages := map[string]AssignedPackage{}
	if len(t.Packages) > maxAssignedRefsPerKind {
		return fmt.Errorf("packages exceed %d entries", maxAssignedRefsPerKind)
	}
	for i, pkg := range t.Packages {
		prefix := fmt.Sprintf("packages[%d]", i)
		if err := validateAssignedID(prefix+".ref", pkg.Ref); err != nil {
			return err
		}
		if _, exists := packages[pkg.Ref]; exists {
			return fmt.Errorf("duplicate package ref %q", pkg.Ref)
		}
		if !assignedPackagePattern.MatchString(pkg.Name) {
			return fmt.Errorf("%s.name %q is not a valid package name", prefix, pkg.Name)
		}
		if pkg.Version == "" || len(pkg.Version) > 64 || strings.TrimSpace(pkg.Version) != pkg.Version ||
			strings.ContainsAny(pkg.Version, " \t\r\n") {
			return fmt.Errorf("%s.version must be a bounded non-empty version string", prefix)
		}
		for _, r := range pkg.Version {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("%s.version must not contain control characters", prefix)
			}
		}
		if !assignedHex64Pattern.MatchString(pkg.SHA256) {
			return fmt.Errorf("%s.sha256 must be 64 lowercase hex characters", prefix)
		}
		packages[pkg.Ref] = pkg
	}
	demoUsers := map[string]AssignedDemoUser{}
	if len(t.DemoUsers) > maxAssignedRefsPerKind {
		return fmt.Errorf("demo_users exceed %d entries", maxAssignedRefsPerKind)
	}
	for i, du := range t.DemoUsers {
		prefix := fmt.Sprintf("demo_users[%d]", i)
		if err := validateAssignedID(prefix+".ref", du.Ref); err != nil {
			return err
		}
		if _, exists := demoUsers[du.Ref]; exists {
			return fmt.Errorf("duplicate demo_user ref %q", du.Ref)
		}
		if du.Username == "" || len(du.Username) > 128 || strings.TrimSpace(du.Username) != du.Username {
			return fmt.Errorf("%s.username must be a bounded non-empty username", prefix)
		}
		if err := validateAssignedID(prefix+".password_credential_ref", du.PasswordCredentialRef); err != nil {
			return err
		}
		if !credRefs[du.PasswordCredentialRef] {
			return fmt.Errorf("%s.password_credential_ref %q must exist in credential_refs", prefix, du.PasswordCredentialRef)
		}
		demoUsers[du.Ref] = du
	}
	serviceIDs := map[string]bool{}
	if len(t.Services) > maxAssignedRefsPerKind {
		return fmt.Errorf("services exceed %d entries", maxAssignedRefsPerKind)
	}
	for i, svc := range t.Services {
		prefix := fmt.Sprintf("services[%d]", i)
		if err := validateAssignedID(prefix+".id", svc.ID); err != nil {
			return err
		}
		if serviceIDs[svc.ID] {
			return fmt.Errorf("duplicate service id %q", svc.ID)
		}
		serviceIDs[svc.ID] = true
		if err := validateAssignedServiceKind(svc.Kind); err != nil {
			return fmt.Errorf("%s: %w", prefix, err)
		}
		ep, ok := endpoints[svc.EndpointRef]
		if !ok {
			return fmt.Errorf("%s.endpoint_ref %q does not resolve", prefix, svc.EndpointRef)
		}
		if err := validateAssignedServiceProtocol(svc.Kind, ep.Protocol); err != nil {
			return fmt.Errorf("%s: %w", prefix, err)
		}
		if svc.Kind != "http_landing" && svc.Kind != "http_capture" &&
			(svc.LandingPath != "" || svc.CapturePath != "") {
			return fmt.Errorf("%s: landing_path/capture_path are only valid on http services", prefix)
		}
		if err := validateAssignedPath(prefix+".landing_path", svc.LandingPath); err != nil {
			return err
		}
		if err := validateAssignedPath(prefix+".capture_path", svc.CapturePath); err != nil {
			return err
		}
		if err := validateRefList(prefix+".recipient_refs", svc.RecipientRefs, func(ref string) bool {
			_, ok := recipients[ref]
			return ok
		}); err != nil {
			return err
		}
		if err := validateRefList(prefix+".package_refs", svc.PackageRefs, func(ref string) bool {
			_, ok := packages[ref]
			return ok
		}); err != nil {
			return err
		}
		if err := validateRefList(prefix+".demo_user_refs", svc.DemoUserRefs, func(ref string) bool {
			_, ok := demoUsers[ref]
			return ok
		}); err != nil {
			return err
		}
	}
	return nil
}

// DecodeAssignedTargetsJSON strictly decodes an assigned_targets_json policy
// value (a JSON array of AssignedTarget). Empty input yields no targets.
func DecodeAssignedTargetsJSON(raw []byte) ([]AssignedTarget, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if len(trimmed) > MaxAssignedTargetsJSONBytes {
		return nil, fmt.Errorf("assigned_targets_json exceeds %d bytes", MaxAssignedTargetsJSONBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var targets []AssignedTarget
	if err := dec.Decode(&targets); err != nil {
		return nil, fmt.Errorf("assigned_targets_json: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("unexpected trailing content")
		}
		return nil, fmt.Errorf("assigned_targets_json: %w", err)
	}
	if targets == nil {
		return nil, errors.New("assigned_targets_json must be a JSON array of targets")
	}
	if len(targets) == 0 {
		return nil, errors.New("assigned_targets_json must contain at least one target")
	}
	if len(targets) > maxAssignedTargetsList {
		return nil, fmt.Errorf("assigned_targets_json exceeds %d targets", maxAssignedTargetsList)
	}
	return targets, nil
}

// ValidateAssignedTargetsJSON validates an assigned_targets_json policy blob.
// Empty (or whitespace-only) input is allowed for engagements that never use
// M9. Decoding is strict (unknown fields rejected) and bounded to 256 KiB.
func ValidateAssignedTargetsJSON(raw []byte) error {
	targets, err := DecodeAssignedTargetsJSON(raw)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for i, t := range targets {
		if err := t.Validate(); err != nil {
			return fmt.Errorf("assigned_targets_json[%d] target %q: %w", i, t.ID, err)
		}
		if seen[t.ID] {
			return fmt.Errorf("assigned_targets_json contains duplicate target id %q", t.ID)
		}
		seen[t.ID] = true
	}
	return nil
}

// Endpoint returns the endpoint with ref.
func (t AssignedTarget) Endpoint(ref string) (AssignedTargetEndpoint, bool) {
	for _, ep := range t.Endpoints {
		if ep.Ref == ref {
			return ep, true
		}
	}
	return AssignedTargetEndpoint{}, false
}

// Service returns the service with id (service_ref).
func (t AssignedTarget) Service(ref string) (AssignedTargetService, bool) {
	for _, svc := range t.Services {
		if svc.ID == ref {
			return svc, true
		}
	}
	return AssignedTargetService{}, false
}

// Recipient returns the recipient with ref.
func (t AssignedTarget) Recipient(ref string) (AssignedRecipient, bool) {
	for _, rec := range t.Recipients {
		if rec.Ref == ref {
			return rec, true
		}
	}
	return AssignedRecipient{}, false
}

// Package returns the package with ref.
func (t AssignedTarget) Package(ref string) (AssignedPackage, bool) {
	for _, pkg := range t.Packages {
		if pkg.Ref == ref {
			return pkg, true
		}
	}
	return AssignedPackage{}, false
}

// DemoUser returns the demo user with ref.
func (t AssignedTarget) DemoUser(ref string) (AssignedDemoUser, bool) {
	for _, du := range t.DemoUsers {
		if du.Ref == ref {
			return du, true
		}
	}
	return AssignedDemoUser{}, false
}

// CompareFingerprint compares an expected pinned fingerprint with an observed
// one in constant time. Both must be 64 lowercase hex characters; any mismatch
// or malformed value returns ErrTargetIdentityMismatch.
func CompareFingerprint(expected, observed string) error {
	if !assignedHex64Pattern.MatchString(expected) || !assignedHex64Pattern.MatchString(observed) {
		return ErrTargetIdentityMismatch
	}
	expectedBytes, err := hex.DecodeString(expected)
	if err != nil {
		return ErrTargetIdentityMismatch
	}
	observedBytes, err := hex.DecodeString(observed)
	if err != nil {
		return ErrTargetIdentityMismatch
	}
	if subtle.ConstantTimeCompare(expectedBytes, observedBytes) != 1 {
		return ErrTargetIdentityMismatch
	}
	return nil
}
