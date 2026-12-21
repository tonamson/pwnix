package toolcatalog

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/policy"
)

func validCryptoManifest() Manifest {
	return Manifest{
		Name:             "crypto_test_tool",
		Description:      "V5 crypto role/class validation test manifest",
		Pack:             policy.PackCrypto,
		Class:            "crypto_discovery",
		Image:            "pwnix-tools-crypto-evm:local",
		Binary:           "/usr/local/bin/cast",
		ArgvPrefix:       []string{"/usr/local/bin/cast", "version"},
		InputSchema:      json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"proof_id":{"type":"string","minLength":1}},"required":["proof_id"]}`),
		Risk:             "low",
		NetworkMode:      "local",
		OutputParser:     "json",
		AllowedRoles:     []string{"recon", "exploit", "verifier"},
		TimeoutMaxS:      30,
		MaxOutputBytes:   4096,
		Version:          "1",
		License:          "MIT",
		LicenseNote:      "Foundry (MIT/Apache-2.0) pinned by digest for internal lab verification",
		ApprovalClass:    policy.ApprovalClassCryptoDiscovery,
		RequiresApproval: false,
	}
}

func TestToolCatalogCryptoPackClassesAndRoleRipple(t *testing.T) {
	// V5 crypto pack classes are accepted by the strict manifest validator.
	m := validCryptoManifest()
	require.NoError(t, Validate(m))
	pol, err := ActionPolicyForManifest(m, map[string]any{"proof_id": "proof-1"})
	require.NoError(t, err)
	require.Equal(t, policy.PackCrypto, m.Pack)
	require.Equal(t, policy.ApprovalClassCryptoDiscovery, pol.ApprovalClass)
	require.Equal(t, "crypto_discovery", pol.Class)

	transfer := validCryptoManifest()
	transfer.Name = "crypto_transfer_test_tool"
	transfer.Class = "crypto_transfer"
	transfer.Risk = "critical"
	transfer.ApprovalClass = policy.ApprovalClassCryptoTransfer
	transfer.RequiresApproval = true
	transfer.AllowedRoles = []string{"exploit"}
	require.NoError(t, Validate(transfer))

	// Crypto pack is a new pack: license, license note and approval class are
	// mandatory, matching the other new-pack manifests.
	for name, tc := range map[string]struct {
		mutate func(*Manifest)
		want   string
	}{
		"license":        {func(x *Manifest) { x.License = "" }, "license is required"},
		"license_note":   {func(x *Manifest) { x.LicenseNote = "" }, "license_note is required"},
		"approval_class": {func(x *Manifest) { x.ApprovalClass = "" }, "approval_class is required"},
	} {
		bad := validCryptoManifest()
		tc.mutate(&bad)
		err := Validate(bad)
		require.Error(t, err, name)
		require.Contains(t, strings.ToLower(err.Error()), tc.want, name)
	}

	badClass := validCryptoManifest()
	badClass.Class = "crypto_magic"
	require.ErrorContains(t, Validate(badClass), "class")

	// Role enum ripple: every role used by the V5 crypto internal tools is a
	// known catalog role, while specialist roles remain sole-role-only on
	// sandbox manifests so they can never be mixed into live worker manifests.
	for _, role := range []string{"recon", "exploit", "verifier", "lab_replay", "rea_analyst"} {
		require.True(t, validRoles[role], "role %q must be a known catalog role", role)
	}
	for _, role := range []string{"lab_replay", "rea_analyst"} {
		sole := validCryptoManifest()
		sole.AllowedRoles = []string{role}
		require.NoError(t, Validate(sole), "sole specialist role %s", role)
		mixed := validCryptoManifest()
		mixed.AllowedRoles = []string{role, "exploit"}
		require.ErrorContains(t, Validate(mixed), "allowed_roles")
	}
}
