package toolcatalog

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func validAPTStrictManifest(schema string) Manifest {
	return Manifest{
		Name:             "apt_test_tool",
		Description:      "APT strict validation test manifest",
		Pack:             "apt",
		Class:            "active",
		Image:            "pwnix-tools-apt:local",
		Binary:           "/bin/x",
		ArgvPrefix:       []string{"/bin/x"},
		InputSchema:      json.RawMessage(schema),
		Risk:             "high",
		ApprovalClass:    "recon",
		NetworkMode:      "gateway",
		GatewayProtocols: []string{"tcp"},
		License:          "MIT",
		LicenseNote:      "test license note",
		OutputParser:     "x",
		AllowedRoles:     []string{"exploit"},
		TimeoutMaxS:      60,
		MaxOutputBytes:   1024,
		Version:          "1",
		SandboxLimits: &SandboxLimits{
			MemoryBytes: 64 * 1024 * 1024,
			NanoCPUs:    0.5,
			PidsLimit:   256,
		},
	}
}

func TestAPTManifestActionClassesRequiredAndDefaultKey(t *testing.T) {
	m := validAPTStrictManifest(`{"type":"object","additionalProperties":false,"properties":{"action":{"type":"string","enum":["secretsdump","GetNPUsers"]}},"required":["action"]}`)
	require.ErrorContains(t, Validate(m), "action_classes")
	m.ActionClasses = map[string]string{"secretsdump": "credential_dump", "GetNPUsers": "kerberos_abuse"}
	require.NoError(t, Validate(m))
	m.ActionClasses = map[string]string{"secretsdump": "credential_dump", "bogus": "recon"}
	require.ErrorContains(t, Validate(m), "action_classes")
	m.ActionClasses = map[string]string{"secretsdump": "scan", "GetNPUsers": "kerberos_abuse"}
	require.ErrorContains(t, Validate(m), "action_classes")
	m.ActionClasses = map[string]string{"secretsdump": "credential_dump"}
	require.ErrorContains(t, Validate(m), "action_classes")
	m.ActionClasses = map[string]string{"_default": "recon"}
	require.NoError(t, Validate(m))

	actionless := validAPTStrictManifest(`{"type":"object","additionalProperties":false,"properties":{"targets":{"type":"array","minItems":1}}}`)
	require.ErrorContains(t, Validate(actionless), "action_classes")
	actionless.ActionClasses = map[string]string{"_default": "recon"}
	require.NoError(t, Validate(actionless))
	actionless.ActionClasses = map[string]string{"scan": "recon"}
	require.ErrorContains(t, Validate(actionless), "action_classes")
	// Real M6 APT pack name is also covered when action_classes are declared.
	actionless.Pack = "apt-internal"
	actionless.AttackTechniqueIDs = []string{"T1046"}
	actionless.ActionClasses = map[string]string{"scan": "recon"}
	require.ErrorContains(t, Validate(actionless), "action_classes")
}

func TestAPTInternalManifestFixedClassAndApprovalEnforcement(t *testing.T) {
	base := validAPTStrictManifest(`{"type":"object","additionalProperties":false,"properties":{"action":{"type":"string","enum":["scan","exploit"]}},"required":["action"]}`)
	base.Pack = "apt-internal"
	base.Class = "apt"
	base.AttackTechniqueIDs = []string{"T1046"}
	base.ApprovalClass = "recon"
	base.ActionClasses = map[string]string{"scan": "recon", "exploit": "remote_exec"}
	require.NoError(t, Validate(base))

	// apt-internal must use the same fixed APT class set as pack apt.
	badClass := base
	badClass.ActionClasses = map[string]string{"_default": "scan"}
	require.ErrorContains(t, Validate(badClass), "fixed APT action class set")

	missingApproval := base
	missingApproval.ApprovalClass = ""
	require.ErrorContains(t, Validate(missingApproval), "approval_class")

	scanApproval := base
	scanApproval.ApprovalClass = "scan"
	require.ErrorContains(t, Validate(scanApproval), "fixed APT action class set")

	literalApt := base
	literalApt.Pack = "apt"
	literalApt.AttackTechniqueIDs = nil
	literalApt.ApprovalClass = ""
	require.ErrorContains(t, Validate(literalApt), "approval_class")

	// action_policy and variant_policy overrides cannot escape the fixed set.
	override := base
	override.ActionPolicy = map[string]ActionPolicyOverride{"scan": {ApprovalClass: "scan"}}
	require.ErrorContains(t, Validate(override), "fixed APT action class set")

	variant := base
	variant.VariantPolicy = []VariantPolicy{{
		WhenField: "action", WhenValue: "scan",
		ActionPolicyOverride: ActionPolicyOverride{ApprovalClass: "scan"},
	}}
	require.ErrorContains(t, Validate(variant), "fixed APT action class set")

	// apt-internal may omit action_classes for legacy M6 fixture compatibility,
	// but runtime resolution must fail closed instead of falling back to the
	// manifest approval class.
	noMapping := validAPTStrictManifest(`{"type":"object","additionalProperties":false,"properties":{"action":{"type":"string"}},"required":["action"]}`)
	noMapping.Pack = "apt-internal"
	noMapping.Class = "apt"
	noMapping.AttackTechniqueIDs = []string{"T1046"}
	noMapping.ApprovalClass = "recon"
	noMapping.ActionClasses = nil
	require.NoError(t, Validate(noMapping))
	_, err := ActionPolicyForManifest(noMapping, map[string]any{"action": "scan"})
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "action_classes")
}

func TestAPTManifestAdditiveFieldValidation(t *testing.T) {
	base := validAPTStrictManifest(`{"type":"object","additionalProperties":false,"properties":{"action":{"type":"string","enum":["run"]},"target":{"type":"string"},"command":{"type":"string"}},"required":["action","target"]}`)
	base.ActionClasses = map[string]string{"run": "remote_exec"}
	require.NoError(t, Validate(base))
	require.Equal(t, "linux", base.EffectivePlatform())

	cases := []struct {
		name   string
		mutate func(*Manifest)
		want   string
	}{
		{"platform invalid", func(m *Manifest) { m.Platform = "macos" }, "platform"},
		{"platform windows valid", func(m *Manifest) { m.Platform = "windows" }, ""},
		{"capabilities unknown", func(m *Manifest) { m.RequiresCapabilities = []string{"teleport"} }, "requires_capabilities"},
		{"capabilities duplicate", func(m *Manifest) { m.RequiresCapabilities = []string{"l3_gateway", "l3_gateway"} }, "requires_capabilities"},
		{"capabilities empty entry", func(m *Manifest) { m.RequiresCapabilities = []string{" "} }, "requires_capabilities"},
		{"capabilities valid", func(m *Manifest) { m.RequiresCapabilities = []string{"l3_gateway", "winrm"} }, ""},
		{"secret extractors unknown", func(m *Manifest) { m.SecretExtractors = []string{"nope"} }, "secret_extractors"},
		{"secret extractors duplicate", func(m *Manifest) { m.SecretExtractors = []string{"impacket-secrets", "impacket-secrets"} }, "secret_extractors"},
		{"secret extractors valid", func(m *Manifest) { m.SecretExtractors = []string{"impacket-secrets", "kerberos-hashes"} }, ""},
		{"command fields unknown property", func(m *Manifest) { m.CommandFields = []string{"missing"} }, "command_fields"},
		{"command fields non-string", func(m *Manifest) {
			m.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"action":{"type":"string","enum":["run"]},"flag":{"type":"boolean"}},"required":["action"]}`)
			m.CommandFields = []string{"flag"}
		}, "command_fields"},
		{"command fields dangling", func(m *Manifest) { m.CommandFields = []string{""} }, "command_fields"},
		{"command fields duplicate", func(m *Manifest) { m.CommandFields = []string{"command", "command"} }, "command_fields"},
		{"command fields valid", func(m *Manifest) { m.CommandFields = []string{"command"} }, ""},
		{"license required", func(m *Manifest) { m.License = " " }, "license"},
		{"license_note required", func(m *Manifest) { m.LicenseNote = "" }, "license_note"},
		{"allowed role restricted", func(m *Manifest) { m.AllowedRoles = []string{"supervisor"} }, "allowed_roles"},
		{"allowed role valid", func(m *Manifest) { m.AllowedRoles = []string{"recon", "analyst", "exploit", "verifier"} }, ""},
		{"specialist lab_replay rejected for APT manifests", func(m *Manifest) { m.AllowedRoles = []string{"lab_replay"} }, "allowed_roles"},
		{"specialist rea_analyst rejected for APT manifests", func(m *Manifest) { m.AllowedRoles = []string{"rea_analyst"} }, "allowed_roles"},
		{"specialist role combined invalid", func(m *Manifest) { m.AllowedRoles = []string{"lab_replay", "exploit"} }, "allowed_roles"},
		{"critical requires approval flag", func(m *Manifest) {
			m.Risk = "critical"
			m.RequiresApproval = false
		}, "requires_approval"},
		{"critical requires step-up approval class", func(m *Manifest) {
			m.Risk = "critical"
			m.RequiresApproval = true
			m.ApprovalClass = "recon"
			m.ActionClasses = map[string]string{"run": "recon"}
		}, "step-up"},
		{"critical with step-up class valid", func(m *Manifest) {
			m.Risk = "critical"
			m.RequiresApproval = true
			m.ApprovalClass = "credential_dump"
			m.ActionClasses = map[string]string{"run": "credential_dump"}
		}, ""},
		{"gateway protocols required", func(m *Manifest) { m.GatewayProtocols = nil }, "gateway_protocols"},
		{"pids below minimum", func(m *Manifest) {
			m.SandboxLimits = &SandboxLimits{MemoryBytes: 64 * 1024 * 1024, NanoCPUs: 0.5, PidsLimit: 31}
		}, "sandbox_limits"},
		{"pids above maximum", func(m *Manifest) {
			m.SandboxLimits = &SandboxLimits{MemoryBytes: 64 * 1024 * 1024, NanoCPUs: 0.5, PidsLimit: 2049}
		}, "sandbox_limits"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := base
			tc.mutate(&m)
			err := Validate(m)
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			require.Contains(t, strings.ToLower(err.Error()), tc.want)
		})
	}

	// uses_credentials requires credential_ref schema property.
	m := base
	m.UsesCredentials = true
	require.ErrorContains(t, Validate(m), "credential_ref")

	// Registering a secret extractor is explicit and duplicate registration
	// fails closed.
	require.Error(t, RegisterSecretExtractor("impacket-secrets"))
	require.Error(t, RegisterSecretExtractor(""))
	require.NoError(t, RegisterSecretExtractor("test-apt-extractor"))
	secretManifest := base
	secretManifest.SecretExtractors = []string{"test-apt-extractor"}
	require.NoError(t, Validate(secretManifest))
}

func TestAPTManifestsExtendM6Baseline(t *testing.T) {
	canonicalImages := map[string]bool{
		"pwnix-tools-apt:local":     true,
		"pwnix-tools-web2:local":    true,
		"pwnix-tools-browser:local": true,
		"pwnix-oast:local":          true,
		"pwnix-data:local":          true,
	}

	manifests, err := Load()
	require.NoError(t, err)
	require.NotEmpty(t, manifests)
	names := map[string]int{}
	aptImages := map[string]bool{}
	for _, m := range manifests {
		names[m.Name]++
		require.Equal(t, 1, names[m.Name], "duplicate manifest name %q", m.Name)
		require.NoError(t, Validate(m), m.Name)
		if m.Pack == "apt-internal" || m.Pack == "web-phase2" {
			require.True(t, canonicalImages[m.Image], "manifest %s uses non-canonical M6/U2 image %q", m.Name, m.Image)
		}
		if strings.Contains(strings.ToLower(m.Image), "apt") {
			require.Equal(t, "pwnix-tools-apt:local", m.Image, "manifest %s uses a conflicting APT image name", m.Name)
		}
		if m.Pack == "apt-internal" || m.Class == "apt" {
			aptImages[m.Image] = true
		}
	}
	require.Equal(t, map[string]bool{"pwnix-tools-apt:local": true}, aptImages)

	// Six M6 APT manifests are present: Task 5 added netexec_action (pinned
	// 1.5.1 text-output contract) and Task 8 added winrm_powershell; evil_winrm_exec
	// remains skipped because pinned evil-winrm 4.1 exposes no safe
	// non-interactive command interface; U2 must not fabricate a duplicate
	// manifest for it.
	for _, name := range aptPresentManifests {
		m, ok := Get(name)
		require.True(t, ok, "missing M6 APT manifest %s", name)
		require.NoError(t, Validate(m), name)
		require.Equal(t, "apt-internal", m.Pack)
		require.Equal(t, "apt", m.Class)
		require.Equal(t, "pwnix-tools-apt:local", m.Image)
		require.NotEmpty(t, m.ActionClasses, "APT manifest %s must declare action_classes", name)
		require.NotEmpty(t, m.License, name)
		require.NotEmpty(t, m.LicenseNote, name)
		require.Equal(t, "linux", m.EffectivePlatform(), name)
		require.Contains(t, m.RequiresCapabilities, "l3_gateway", name)
		for _, role := range m.AllowedRoles {
			require.Contains(t, []string{"recon", "analyst", "exploit", "verifier"}, role, "%s role %q", name, role)
		}
	}
	_, ok := Get("evil_winrm_exec")
	require.False(t, ok, "skipped M6 manifest evil_winrm_exec must not be duplicated")
	reason, documented := APTSkippedManifests["evil_winrm_exec"]
	require.True(t, documented, "evil_winrm_exec")
	require.NotEmpty(t, reason, "evil_winrm_exec")
}
