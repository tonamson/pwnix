package domain_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func validHex(seed byte) string {
	b := make([]byte, 32)
	for i := range b {
		b[i] = seed
	}
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 64)
	for i, v := range b {
		out[i*2] = hexdigits[v>>4]
		out[i*2+1] = hexdigits[v&0x0f]
	}
	return string(out)
}

func validAssignedTarget() domain.AssignedTarget {
	return domain.AssignedTarget{
		ID:               "tgt-1",
		Kind:             domain.AssignedTargetSandbox,
		AuthorizationRef: "auth-1",
		Endpoints: []domain.AssignedTargetEndpoint{
			{Ref: "ep-https", Host: "172.31.240.10", Port: 443, Protocol: "https", FingerprintKind: domain.FingerprintTLSCertSHA256, ExpectedFingerprint: validHex(0x11)},
			{Ref: "ep-http", Host: "172.31.240.10", Port: 8080, Protocol: "http", FingerprintKind: domain.FingerprintHTTPBannerSHA256, ExpectedFingerprint: validHex(0x22)},
			{Ref: "ep-ssh", Host: "172.31.240.10", Port: 22, Protocol: "ssh", FingerprintKind: domain.FingerprintSSHHostkeySHA256, ExpectedFingerprint: validHex(0x33)},
			{Ref: "ep-winrm", Host: "172.31.240.10", Port: 5985, Protocol: "winrm", FingerprintKind: domain.FingerprintHTTPBannerSHA256, ExpectedFingerprint: validHex(0x44)},
			{Ref: "ep-winrm-tls", Host: "172.31.240.10", Port: 5986, Protocol: "winrm", FingerprintKind: domain.FingerprintTLSCertSHA256, ExpectedFingerprint: validHex(0x55)},
			{Ref: "ep-smtp", Host: "172.31.240.11", Port: 25, Protocol: "smtp", FingerprintKind: domain.FingerprintProtocolBannerSHA256, ExpectedFingerprint: validHex(0x66)},
			{Ref: "ep-smb", Host: "172.31.240.11", Port: 445, Protocol: "smb", FingerprintKind: domain.FingerprintProtocolBannerSHA256, ExpectedFingerprint: validHex(0x77)},
			{Ref: "ep-rdp", Host: "172.31.240.11", Port: 3389, Protocol: "rdp", FingerprintKind: domain.FingerprintProtocolBannerSHA256, ExpectedFingerprint: validHex(0x88)},
			{Ref: "ep-registry", Host: "172.31.240.12", Port: 4873, Protocol: "package_registry", FingerprintKind: domain.FingerprintHTTPBannerSHA256, ExpectedFingerprint: validHex(0x99)},
			{Ref: "ep-tcp", Host: "172.31.240.12", Port: 9000, Protocol: "tcp", FingerprintKind: domain.FingerprintProtocolBannerSHA256, ExpectedFingerprint: validHex(0xaa)},
		},
		CredentialRefs: []string{"cred-ssh", "cred-demo", "cred-smtp"},
		Services: []domain.AssignedTargetService{
			{ID: "svc-landing", Kind: "http_landing", EndpointRef: "ep-https", LandingPath: "/landing", CapturePath: "/capture", RecipientRefs: []string{"rcpt-1"}, DemoUserRefs: []string{"demo-1"}},
			{ID: "svc-smtp", Kind: "smtp", EndpointRef: "ep-smtp", RecipientRefs: []string{"rcpt-1"}},
			{ID: "svc-ssh", Kind: "ssh", EndpointRef: "ep-ssh"},
			{ID: "svc-smb", Kind: "smb", EndpointRef: "ep-smb"},
			{ID: "svc-winrm", Kind: "winrm", EndpointRef: "ep-winrm"},
			{ID: "svc-rdp", Kind: "rdp", EndpointRef: "ep-rdp"},
			{ID: "svc-registry", Kind: "package_registry", EndpointRef: "ep-registry", PackageRefs: []string{"pkg-1"}},
			{ID: "svc-c2", Kind: "c2", EndpointRef: "ep-tcp"},
		},
		Recipients: []domain.AssignedRecipient{{Ref: "rcpt-1", Address: "demo@example.test"}},
		Packages:   []domain.AssignedPackage{{Ref: "pkg-1", Name: "pwnix-fixture", Version: "1.0.0", SHA256: validHex(0xbb)}},
		DemoUsers:  []domain.AssignedDemoUser{{Ref: "demo-1", Username: "demo", PasswordCredentialRef: "cred-demo"}},
	}
}

func marshalTargets(t *testing.T, targets ...domain.AssignedTarget) []byte {
	t.Helper()
	raw, err := json.Marshal(targets)
	require.NoError(t, err)
	return raw
}

func TestM9AssignedTargetValidationAndAccessors(t *testing.T) {
	target := validAssignedTarget()
	raw := marshalTargets(t, target)

	// Empty input is allowed; round-trip and accessors work.
	require.NoError(t, domain.ValidateAssignedTargetsJSON(nil))
	require.NoError(t, domain.ValidateAssignedTargetsJSON([]byte("   \n")))
	require.NoError(t, domain.ValidateAssignedTargetsJSON(raw))
	decoded, err := domain.DecodeAssignedTargetsJSON(raw)
	require.NoError(t, err)
	require.Len(t, decoded, 1)
	require.NoError(t, decoded[0].Validate())

	ep, ok := target.Endpoint("ep-https")
	require.True(t, ok)
	require.Equal(t, 443, ep.Port)
	_, ok = target.Endpoint("missing")
	require.False(t, ok)
	svc, ok := target.Service("svc-landing")
	require.True(t, ok)
	require.Equal(t, "/landing", svc.LandingPath)
	_, ok = target.Service("missing")
	require.False(t, ok)
	rcpt, ok := target.Recipient("rcpt-1")
	require.True(t, ok)
	require.Equal(t, "demo@example.test", rcpt.Address)
	_, ok = target.Recipient("missing")
	require.False(t, ok)
	pkg, ok := target.Package("pkg-1")
	require.True(t, ok)
	require.Equal(t, "pwnix-fixture", pkg.Name)
	_, ok = target.Package("missing")
	require.False(t, ok)
	du, ok := target.DemoUser("demo-1")
	require.True(t, ok)
	require.Equal(t, "cred-demo", du.PasswordCredentialRef)
	_, ok = target.DemoUser("missing")
	require.False(t, ok)

	// Duplicate target IDs rejected.
	require.Error(t, domain.ValidateAssignedTargetsJSON(marshalTargets(t, target, target)))
	// Unknown fields rejected (strict decode).
	withUnknown := strings.Replace(string(raw), `"kind":"sandbox"`, `"kind":"sandbox","extra":1`, 1)
	require.Error(t, domain.ValidateAssignedTargetsJSON([]byte(withUnknown)))
	// Oversized input rejected.
	big := append([]byte("["), make([]byte, domain.MaxAssignedTargetsJSONBytes+16)...)
	require.Error(t, domain.ValidateAssignedTargetsJSON(big))
	// Trailing data and empty array rejected.
	require.Error(t, domain.ValidateAssignedTargetsJSON(append(raw, []byte("{}")...)))
	require.Error(t, domain.ValidateAssignedTargetsJSON([]byte("[]")))
}

func TestM9AssignedTargetRejectsInvalidProtocolFingerprintPairs(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*domain.AssignedTarget)
	}{
		{"udp endpoint", func(t *domain.AssignedTarget) {
			t.Endpoints[0].Protocol = "udp"
			t.Endpoints[0].FingerprintKind = domain.FingerprintProtocolBannerSHA256
		}},
		{"tls cert on smtp", func(t *domain.AssignedTarget) {
			t.Endpoints[5].FingerprintKind = domain.FingerprintTLSCertSHA256
		}},
		{"tls cert on smb", func(t *domain.AssignedTarget) {
			t.Endpoints[6].FingerprintKind = domain.FingerprintTLSCertSHA256
		}},
		{"tls cert on rdp", func(t *domain.AssignedTarget) {
			t.Endpoints[7].FingerprintKind = domain.FingerprintTLSCertSHA256
		}},
		{"tls cert on tcp", func(t *domain.AssignedTarget) {
			t.Endpoints[9].FingerprintKind = domain.FingerprintTLSCertSHA256
		}},
		{"http banner on ssh", func(t *domain.AssignedTarget) {
			t.Endpoints[2].FingerprintKind = domain.FingerprintHTTPBannerSHA256
		}},
		{"http banner on smtp", func(t *domain.AssignedTarget) {
			t.Endpoints[5].FingerprintKind = domain.FingerprintHTTPBannerSHA256
		}},
		{"http banner on winrm 5986", func(t *domain.AssignedTarget) {
			t.Endpoints[4].FingerprintKind = domain.FingerprintHTTPBannerSHA256
		}},
		{"tls cert on winrm 5985", func(t *domain.AssignedTarget) {
			t.Endpoints[3].FingerprintKind = domain.FingerprintTLSCertSHA256
		}},
		{"winrm wrong port", func(t *domain.AssignedTarget) {
			t.Endpoints[3].Port = 8080
		}},
		{"ssh hostkey on smtp", func(t *domain.AssignedTarget) {
			t.Endpoints[5].FingerprintKind = domain.FingerprintSSHHostkeySHA256
		}},
		{"protocol banner on https", func(t *domain.AssignedTarget) {
			t.Endpoints[0].FingerprintKind = domain.FingerprintProtocolBannerSHA256
		}},
		{"unknown protocol", func(t *domain.AssignedTarget) {
			t.Endpoints[0].Protocol = "gopher"
		}},
		{"upper hex fingerprint", func(t *domain.AssignedTarget) {
			t.Endpoints[0].ExpectedFingerprint = strings.Repeat("AB", 32)
		}},
		{"short fingerprint", func(t *domain.AssignedTarget) {
			t.Endpoints[0].ExpectedFingerprint = "abcd"
		}},
		{"missing authorization ref", func(t *domain.AssignedTarget) {
			t.AuthorizationRef = ""
		}},
		{"invalid kind", func(t *domain.AssignedTarget) {
			t.Kind = "laptop"
		}},
		{"no endpoints", func(t *domain.AssignedTarget) {
			t.Endpoints = nil
		}},
		{"duplicate endpoint ref", func(t *domain.AssignedTarget) {
			t.Endpoints[1].Ref = t.Endpoints[0].Ref
		}},
		{"bad host scheme", func(t *domain.AssignedTarget) {
			t.Endpoints[0].Host = "https://172.31.240.10"
		}},
		{"bad port", func(t *domain.AssignedTarget) {
			t.Endpoints[0].Port = 70000
		}},
		{"duplicate credential ref", func(t *domain.AssignedTarget) {
			t.CredentialRefs = []string{"cred-ssh", "cred-ssh"}
		}},
		{"service unknown endpoint", func(t *domain.AssignedTarget) {
			t.Services[0].EndpointRef = "missing"
		}},
		{"service kind protocol mismatch", func(t *domain.AssignedTarget) {
			t.Services[0].EndpointRef = "ep-ssh"
		}},
		{"path on non-http service", func(t *domain.AssignedTarget) {
			t.Services[1].LandingPath = "/landing"
		}},
		{"path traversal", func(t *domain.AssignedTarget) {
			t.Services[0].LandingPath = "/../etc/passwd"
		}},
		{"path no slash", func(t *domain.AssignedTarget) {
			t.Services[0].LandingPath = "landing"
		}},
		{"recipient display name", func(t *domain.AssignedTarget) {
			t.Recipients[0].Address = "Demo <demo@example.test>"
		}},
		{"recipient invalid", func(t *domain.AssignedTarget) {
			t.Recipients[0].Address = "not-an-address"
		}},
		{"recipient duplicate address", func(t *domain.AssignedTarget) {
			t.Recipients = append(t.Recipients, domain.AssignedRecipient{Ref: "rcpt-2", Address: "demo@example.test"})
		}},
		{"package bad name", func(t *domain.AssignedTarget) {
			t.Packages[0].Name = "Bad Name!"
		}},
		{"package bad sha", func(t *domain.AssignedTarget) {
			t.Packages[0].SHA256 = "xyz"
		}},
		{"demo user missing credential ref", func(t *domain.AssignedTarget) {
			t.DemoUsers[0].PasswordCredentialRef = "cred-missing"
		}},
		{"service unknown recipient ref", func(t *domain.AssignedTarget) {
			t.Services[0].RecipientRefs = []string{"missing"}
		}},
		{"service unknown package ref", func(t *domain.AssignedTarget) {
			t.Services[6].PackageRefs = []string{"missing"}
		}},
		{"service unknown demo user ref", func(t *domain.AssignedTarget) {
			t.Services[0].DemoUserRefs = []string{"missing"}
		}},
		{"duplicate service id", func(t *domain.AssignedTarget) {
			t.Services[1].ID = t.Services[0].ID
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target := validAssignedTarget()
			tc.mut(&target)
			require.Error(t, target.Validate())
			require.Error(t, domain.ValidateAssignedTargetsJSON(marshalTargets(t, target)))
		})
	}
}

func TestM9CompareFingerprintConstantTime(t *testing.T) {
	expected := validHex(0x5a)
	require.NoError(t, domain.CompareFingerprint(expected, expected))
	require.ErrorIs(t, domain.CompareFingerprint(expected, validHex(0x5b)), domain.ErrTargetIdentityMismatch)
	require.ErrorIs(t, domain.CompareFingerprint(expected, "not-hex"), domain.ErrTargetIdentityMismatch)
	require.ErrorIs(t, domain.CompareFingerprint(expected, ""), domain.ErrTargetIdentityMismatch)
	require.ErrorIs(t, domain.CompareFingerprint(strings.ToUpper(expected), expected), domain.ErrTargetIdentityMismatch)
}
