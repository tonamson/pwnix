package toolcatalog

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/policy"
)

func TestM8ValidationM8ManifestsAndLegacyExemption(t *testing.T) {
	// All five Task 3 manifests validate.
	for _, name := range []string{"subfinder", "dnsx", "httpx", "katana", "gau"} {
		m, ok := Get(name)
		require.True(t, ok, "missing %s", name)
		require.NoError(t, Validate(m), "manifest %s must validate", name)
	}

	// Legacy core manifests in web-mvp remain valid unchanged.
	for _, name := range []string{"http_fetch", "poc_runner"} {
		m, ok := Get(name)
		require.True(t, ok)
		require.Equal(t, policy.PackWebMVP, m.Pack)
		require.NoError(t, Validate(m), "legacy core manifest %s must remain valid", name)
	}

	// Missing/invalid M8 mandatory fields fail validation.
	base, _ := Get("httpx")
	mutate := func(fn func(*Manifest)) Manifest {
		m := base
		fn(&m)
		return m
	}
	bad := []Manifest{
		mutate(func(m *Manifest) { m.License = "" }),
		mutate(func(m *Manifest) { m.LicenseNote = "" }),
		mutate(func(m *Manifest) { m.ApprovalClass = "" }),
		mutate(func(m *Manifest) { m.ApprovalClass = "unknown_class" }),
		mutate(func(m *Manifest) { m.ActionClasses = nil }),
		mutate(func(m *Manifest) { m.ActionClasses = map[string]string{"_default": "bogus"} }),
		mutate(func(m *Manifest) { m.ActionClasses = map[string]string{"wrong_key": "web_scan"} }),
		mutate(func(m *Manifest) { m.AttackTechniqueIDs = nil }),
		mutate(func(m *Manifest) { m.AttackTechniqueIDs = []string{"bad-id"} }),
		mutate(func(m *Manifest) { m.SandboxLimits = nil }),
		mutate(func(m *Manifest) { m.SandboxLimits = &SandboxLimits{MemoryBytes: 1, NanoCPUs: 0.5, PidsLimit: 128} }),
		mutate(func(m *Manifest) { m.SandboxLimits = &SandboxLimits{MemoryBytes: 1 << 29, NanoCPUs: 5, PidsLimit: 128} }),
		mutate(func(m *Manifest) { m.SandboxLimits = &SandboxLimits{MemoryBytes: 1 << 29, NanoCPUs: 0.5, PidsLimit: 4} }),
	}
	for i, m := range bad {
		require.Error(t, Validate(m), "bad M8 manifest case %d must fail validation", i)
	}

	// Gateway manifests require gateway_protocols.
	dnsx, _ := Get("dnsx")
	dnsx.GatewayProtocols = nil
	require.Error(t, Validate(dnsx))

	// M8 approval classes are accepted by the policy class set.
	for _, class := range []string{"recon", "web_scan", "exploit", "scan"} {
		require.True(t, policy.ValidApprovalClass(class), "approval class %q must be valid", class)
	}
}

func TestM8ActionPolicyResolvesM8Classes(t *testing.T) {
	for name, want := range map[string]string{
		"subfinder": "recon", "dnsx": "recon", "gau": "recon",
		"httpx": "web_scan", "katana": "web_scan",
	} {
		m, ok := Get(name)
		require.True(t, ok)
		resolved, err := ActionPolicyForManifest(m, map[string]any{})
		require.NoError(t, err, name)
		require.Equal(t, want, resolved.ApprovalClass, name)
		require.Equal(t, want, resolved.ActionClass, name)
		require.Equal(t, "_default", resolved.ActionKey, name)
	}
}
