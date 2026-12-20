package toolcatalog

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

var testBuilderSeq atomic.Int64

func newPackValidManifest(t *testing.T, pack string) Manifest {
	t.Helper()
	m := validHTTPFetch(t)
	m.Name = "m6_new_pack_tool"
	m.Pack = pack
	m.Class = "apt"
	m.Risk = "high"
	m.RequiresApproval = true
	m.License = "MIT"
	m.LicenseNote = "test license note"
	m.ApprovalClass = "recon"
	if pack == "apt-internal" || pack == "web-phase2" {
		m.AttackTechniqueIDs = []string{"T1046", "T1595.003"}
	}
	return m
}

func schemaWithAction(actions ...string) json.RawMessage {
	quoted := make([]string, len(actions))
	for i, a := range actions {
		quoted[i] = fmt.Sprintf("%q", a)
	}
	return json.RawMessage(fmt.Sprintf(`{
		"type":"object",
		"additionalProperties":false,
		"properties":{
			"action":{"type":"string","enum":[%s]},
			"credential_ref":{"type":"string","minLength":1,"maxLength":128},
			"wordlist_id":{"type":"string","enum":["users-small","passwords-small"]},
			"share":{"type":"string"}
		},
		"required":["action","credential_ref"]
	}`, strings.Join(quoted, ",")))
}

func actionlessSchemaWithCredential() json.RawMessage {
	return json.RawMessage(`{
		"type":"object",
		"additionalProperties":false,
		"properties":{
			"credential_ref":{"type":"string","minLength":1,"maxLength":128},
			"wordlist_id":{"type":"string","enum":["users-small"]}
		},
		"required":["credential_ref"]
	}`)
}

func TestManifestM6NewFieldsValid(t *testing.T) {
	for _, pack := range []string{"apt-internal", "web-phase2", "curated-data"} {
		m := newPackValidManifest(t, pack)
		require.NoError(t, Validate(m), pack)
	}

	// Existing core manifests remain valid without new metadata.
	for _, name := range []string{"http_fetch", "osv_scanner", "poc_runner", "trivy_scan", "vulnx_query", "vulnx_scan"} {
		m, ok := Get(name)
		require.True(t, ok, name)
		require.NoError(t, Validate(m), name)
	}

	m := newPackValidManifest(t, "apt-internal")
	m.Class = "apt"
	m.Risk = "critical"
	m.RequiresApproval = true
	m.ApprovalClass = "credential_dump"
	m.NetworkMode = "gateway"
	m.GatewayProtocols = []string{"tcp", "udp"}
	m.LabProfile = "lab-isolated"
	m.LabLimits = &LabLimits{TTLSeconds: 60, MaxInstancesPerEngagement: 1}
	m.SandboxLimits = &SandboxLimits{MemoryBytes: 64 * 1024 * 1024, NanoCPUs: 0.05, PidsLimit: 32}
	m.InputSchema = schemaWithAction("scan", "exploit")
	m.ActionClasses = map[string]string{"scan": "recon", "exploit": "remote_exec"}
	m.UsesCredentials = true
	m.DataInputs = []string{"wordlist_id"}
	m.AttackTechniqueIDs = []string{"T1558.003"}
	require.NoError(t, Validate(m))

	m.NetworkMode = "proxy"
	m.GatewayProtocols = nil
	m.ActionClasses = map[string]string{"_default": "recon"}
	m.LabProfile = "lab-cloud"
	m.LabLimits = &LabLimits{TTLSeconds: 86400, MaxInstancesPerEngagement: 16}
	m.SandboxLimits = &SandboxLimits{MemoryBytes: 4294967296, NanoCPUs: 2.0, PidsLimit: 2048}
	require.NoError(t, Validate(m))
}

func TestManifestM6SpecialistRoleLabManifestValid(t *testing.T) {
	for _, role := range []string{"lab_replay", "rea_analyst"} {
		m := validHTTPFetch(t)
		m.AllowedRoles = []string{role}
		m.LabProfile = "lab-isolated"
		m.LabOnly = true
		m.NetworkMode = "lab_isolated"
		require.NoError(t, Validate(m), role)

		m.AllowedRoles = []string{role, "exploit"}
		err := Validate(m)
		require.Error(t, err, role)
		require.Contains(t, strings.ToLower(err.Error()), "allowed_roles")
	}
}

func TestManifestM6NewFieldsInvalid(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Manifest)
		want   string
	}{
		{"missing license on new pack", func(m *Manifest) { m.License = "" }, "license"},
		{"whitespace license on new pack", func(m *Manifest) { m.License = "   " }, "license"},
		{"missing license note on new pack", func(m *Manifest) { m.LicenseNote = "" }, "license_note"},
		{"whitespace license note on new pack", func(m *Manifest) { m.LicenseNote = "\t" }, "license_note"},
		{"missing approval class on new pack", func(m *Manifest) { m.ApprovalClass = "" }, "approval_class"},
		{"unknown approval class", func(m *Manifest) { m.ApprovalClass = "root" }, "approval_class"},
		{"unknown risk", func(m *Manifest) { m.Risk = "mystery" }, "risk"},
		{"critical without approval flag", func(m *Manifest) {
			m.Risk = "critical"
			m.RequiresApproval = false
		}, "requires_approval"},
		{"critical without approval class", func(m *Manifest) {
			m.Risk = "critical"
			m.ApprovalClass = ""
		}, "approval_class"},
		{"gateway without protocols", func(m *Manifest) {
			m.NetworkMode = "gateway"
			m.GatewayProtocols = nil
		}, "gateway_protocols"},
		{"gateway invalid protocol", func(m *Manifest) {
			m.NetworkMode = "gateway"
			m.GatewayProtocols = []string{"tcp", "icmp"}
		}, "gateway_protocols"},
		{"gateway duplicate protocol", func(m *Manifest) {
			m.NetworkMode = "gateway"
			m.GatewayProtocols = []string{"tcp", "tcp"}
		}, "gateway_protocols"},
		{"gateway empty protocol entry", func(m *Manifest) {
			m.NetworkMode = "gateway"
			m.GatewayProtocols = []string{""}
		}, "gateway_protocols"},
		{"non-gateway with gateway protocols", func(m *Manifest) {
			m.NetworkMode = "proxy"
			m.GatewayProtocols = []string{"tcp"}
		}, "gateway_protocols"},
		{"invalid lab profile", func(m *Manifest) { m.LabProfile = "lab-home" }, "lab_profile"},
		{"lab limits ttl too low", func(m *Manifest) {
			m.LabLimits = &LabLimits{TTLSeconds: 59, MaxInstancesPerEngagement: 1}
		}, "lab_limits"},
		{"lab limits ttl too high", func(m *Manifest) {
			m.LabLimits = &LabLimits{TTLSeconds: 86401, MaxInstancesPerEngagement: 1}
		}, "lab_limits"},
		{"lab limits instances too low", func(m *Manifest) {
			m.LabLimits = &LabLimits{TTLSeconds: 60, MaxInstancesPerEngagement: 0}
		}, "lab_limits"},
		{"lab limits instances too high", func(m *Manifest) {
			m.LabLimits = &LabLimits{TTLSeconds: 60, MaxInstancesPerEngagement: 17}
		}, "lab_limits"},
		{"sandbox limits memory too low", func(m *Manifest) {
			m.SandboxLimits = &SandboxLimits{MemoryBytes: 67108863, NanoCPUs: 0.5, PidsLimit: 256}
		}, "sandbox_limits"},
		{"sandbox limits memory too high", func(m *Manifest) {
			m.SandboxLimits = &SandboxLimits{MemoryBytes: 4294967297, NanoCPUs: 0.5, PidsLimit: 256}
		}, "sandbox_limits"},
		{"sandbox limits cpu too low", func(m *Manifest) {
			m.SandboxLimits = &SandboxLimits{MemoryBytes: 512 * 1024 * 1024, NanoCPUs: 0.049, PidsLimit: 256}
		}, "sandbox_limits"},
		{"sandbox limits cpu too high", func(m *Manifest) {
			m.SandboxLimits = &SandboxLimits{MemoryBytes: 512 * 1024 * 1024, NanoCPUs: 2.001, PidsLimit: 256}
		}, "sandbox_limits"},
		{"sandbox limits pids too low", func(m *Manifest) {
			m.SandboxLimits = &SandboxLimits{MemoryBytes: 512 * 1024 * 1024, NanoCPUs: 0.5, PidsLimit: 31}
		}, "sandbox_limits"},
		{"sandbox limits pids too high", func(m *Manifest) {
			m.SandboxLimits = &SandboxLimits{MemoryBytes: 512 * 1024 * 1024, NanoCPUs: 0.5, PidsLimit: 2049}
		}, "sandbox_limits"},
		{"sandbox limits partial object", func(m *Manifest) {
			m.SandboxLimits = &SandboxLimits{MemoryBytes: 512 * 1024 * 1024}
		}, "sandbox_limits"},
		{"attack ids missing on apt pack", func(m *Manifest) { m.AttackTechniqueIDs = nil }, "attack_technique_ids"},
		{"attack ids invalid format", func(m *Manifest) { m.AttackTechniqueIDs = []string{"T123"} }, "attack_technique_ids"},
		{"attack ids invalid subtechnique", func(m *Manifest) { m.AttackTechniqueIDs = []string{"T12345.12"} }, "attack_technique_ids"},
		{"attack ids duplicate", func(m *Manifest) { m.AttackTechniqueIDs = []string{"T1046", "T1046"} }, "attack_technique_ids"},
		{"attack ids too many", func(m *Manifest) {
			m.AttackTechniqueIDs = []string{"T1001", "T1002", "T1003", "T1004", "T1005", "T1006", "T1007", "T1008", "T1009"}
		}, "attack_technique_ids"},
		{"uses credentials without credential_ref property", func(m *Manifest) {
			m.UsesCredentials = true
			m.ActionClasses = nil
			m.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"action":{"type":"string","enum":["scan"]}},"required":["action"]}`)
		}, "credential_ref"},
		{"uses credentials with non-string credential_ref", func(m *Manifest) {
			m.UsesCredentials = true
			m.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"credential_ref":{"type":"integer"}}}`)
			m.ActionClasses = nil
		}, "credential_ref"},
		{"uses credentials without required credential_ref", func(m *Manifest) {
			m.UsesCredentials = true
			m.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"credential_ref":{"type":"string"},"share":{"type":"string"}},"required":["share"]}`)
			m.ActionClasses = nil
		}, "credential_ref"},
		{"data inputs duplicate", func(m *Manifest) {
			m.InputSchema = actionlessSchemaWithCredential()
			m.DataInputs = []string{"wordlist_id", "wordlist_id"}
		}, "data_inputs"},
		{"data inputs duplicate enum id", func(m *Manifest) {
			m.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"credential_ref":{"type":"string"},"wordlist_id":{"type":"string","enum":["users-small","users-small"]}},"required":["credential_ref"]}`)
			m.DataInputs = []string{"wordlist_id"}
		}, "data_inputs"},
		{"data inputs explicit empty", func(m *Manifest) {
			m.InputSchema = actionlessSchemaWithCredential()
			m.DataInputs = []string{}
		}, "data_inputs"},
		{"data inputs unknown schema field", func(m *Manifest) {
			m.InputSchema = actionlessSchemaWithCredential()
			m.DataInputs = []string{"missing_field"}
		}, "data_inputs"},
		{"data inputs field without enum", func(m *Manifest) {
			m.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"credential_ref":{"type":"string"},"wordlist_id":{"type":"string"}}}`)
			m.DataInputs = []string{"wordlist_id"}
		}, "data_inputs"},
		{"data inputs field enum unknown dataset", func(m *Manifest) {
			m.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"credential_ref":{"type":"string"},"wordlist_id":{"type":"string","enum":["not-a-dataset"]}}}`)
			m.DataInputs = []string{"wordlist_id"}
		}, "data_inputs"},
		{"action classes unknown action key", func(m *Manifest) {
			m.InputSchema = schemaWithAction("scan")
			m.ActionClasses = map[string]string{"bogus": "recon"}
		}, "action_classes"},
		{"action classes unknown value", func(m *Manifest) {
			m.InputSchema = schemaWithAction("scan")
			m.ActionClasses = map[string]string{"scan": "bogus"}
		}, "action_classes"},
		{"action classes non-default on actionless schema", func(m *Manifest) {
			m.InputSchema = actionlessSchemaWithCredential()
			m.ActionClasses = map[string]string{"scan": "recon"}
		}, "action_classes"},
		{"action classes missing action resolution", func(m *Manifest) {
			// Core pack may omit approval_class, so "exploit" cannot resolve.
			m.Pack = "web-mvp"
			m.Class = "active"
			m.License = ""
			m.LicenseNote = ""
			m.ApprovalClass = ""
			m.AttackTechniqueIDs = nil
			m.InputSchema = schemaWithAction("scan", "exploit")
			m.ActionClasses = map[string]string{"scan": "recon"}
		}, "action_classes"},
		{"action classes with default resolves all", func(m *Manifest) {
			// This mutation is valid; ensure table runner expects error only below.
			m.Pack = "web-mvp"
			m.Class = "active"
			m.License = ""
			m.LicenseNote = ""
			m.ApprovalClass = ""
			m.AttackTechniqueIDs = nil
			m.InputSchema = schemaWithAction("scan", "exploit")
			m.ActionClasses = map[string]string{"scan": "recon", "_default": "recon"}
		}, ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newPackValidManifest(t, "apt-internal")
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
}

func TestInspectInputSchemaRejectsMalformedRequired(t *testing.T) {
	cases := []struct {
		name         string
		schema       string
		wantErr      string
		wantRequired []string
	}{
		{"valid array", `{"type":"object","required":["a","b"]}`, "", []string{"a", "b"}},
		{"valid empty array", `{"type":"object","required":[]}`, "", nil},
		{"object", `{"type":"object","required":{"a":true}}`, "required must be an array of strings", nil},
		{"string", `{"type":"object","required":"a"}`, "required must be an array of strings", nil},
		{"number", `{"type":"object","required":1}`, "required must be an array of strings", nil},
		{"null", `{"type":"object","required":null}`, "required must be an array of strings", nil},
		{"non-string entry", `{"type":"object","required":[1]}`, "required must contain non-empty strings", nil},
		{"mixed entries", `{"type":"object","required":["a",1]}`, "required must contain non-empty strings", nil},
		{"empty entry", `{"type":"object","required":[""]}`, "required must contain non-empty strings", nil},
		{"whitespace entry", `{"type":"object","required":["  "]}`, "required must contain non-empty strings", nil},
		{"nested entry", `{"type":"object","required":[["a"]]}`, "required must contain non-empty strings", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var info inputSchemaInfo
			var err error
			require.NotPanics(t, func() {
				info, err = inspectInputSchema(json.RawMessage(tc.schema))
			})
			if tc.wantErr != "" {
				require.Error(t, err)
				require.Contains(t, err.Error(), tc.wantErr)
				return
			}
			require.NoError(t, err)
			for _, key := range tc.wantRequired {
				require.True(t, info.requiredSet[key], "expected required key %q", key)
			}
		})
	}
}

func TestManifestUsesCredentialsRejectsMalformedRequired(t *testing.T) {
	cases := map[string]string{
		"object":     `{}`,
		"string":     `"credential_ref"`,
		"non-string": `[1]`,
		"mixed":      `["credential_ref",1]`,
		"null":       `null`,
	}
	for name, required := range cases {
		t.Run(name, func(t *testing.T) {
			m := newPackValidManifest(t, "apt-internal")
			m.UsesCredentials = true
			m.ActionClasses = nil
			m.InputSchema = json.RawMessage(fmt.Sprintf(`{
				"type":"object",
				"additionalProperties":false,
				"properties":{"credential_ref":{"type":"string"}},
				"required":%s
			}`, required))
			var err error
			require.NotPanics(t, func() {
				err = Validate(m)
			})
			require.Error(t, err)
		})
	}
}

func TestActionPolicyForManifestResolutionAndEscalation(t *testing.T) {
	m := newPackValidManifest(t, "web-phase2")
	m.Class = "active"
	m.Risk = "medium"
	m.RequiresApproval = false
	m.NetworkMode = "proxy"
	m.InputSchema = schemaWithAction("scan", "exploit")
	m.ActionClasses = map[string]string{"scan": "recon", "exploit": "credential_access"}
	m.ApprovalClass = "scan"

	ep, err := ActionPolicyForManifest(m, map[string]any{"action": "scan"})
	require.NoError(t, err)
	require.Equal(t, "scan", ep.ActionKey)
	require.Equal(t, "recon", ep.ApprovalClass)
	require.Equal(t, "medium", ep.Risk)
	require.Equal(t, "active", ep.Class)
	require.Equal(t, "proxy", ep.NetworkMode)
	require.False(t, ep.LabOnly)
	require.False(t, ep.RequiresApproval)

	ep, err = ActionPolicyForManifest(m, map[string]any{"action": "exploit"})
	require.NoError(t, err)
	require.Equal(t, "exploit", ep.ActionKey)
	require.Equal(t, "credential_access", ep.ApprovalClass)
	require.Equal(t, "high", ep.Risk, "dangerous approval class must escalate risk")
	require.True(t, ep.RequiresApproval)

	// _default fallback, then manifest approval_class fallback.
	m.ActionClasses = map[string]string{"_default": "web_scan"}
	ep, err = ActionPolicyForManifest(m, map[string]any{"action": "exploit"})
	require.NoError(t, err)
	require.Equal(t, "web_scan", ep.ApprovalClass)
	require.Equal(t, "medium", ep.Risk)

	m.ActionClasses = nil
	ep, err = ActionPolicyForManifest(m, map[string]any{"action": "scan"})
	require.NoError(t, err)
	require.Equal(t, "scan", ep.ApprovalClass)

	// Actionless schema uses _default and honors lab profile.
	m.InputSchema = actionlessSchemaWithCredential()
	m.ActionClasses = map[string]string{"_default": "recon"}
	m.LabProfile = "lab-windows"
	m.Risk = "low"
	m.RequiresApproval = false
	ep, err = ActionPolicyForManifest(m, map[string]any{})
	require.NoError(t, err)
	require.Equal(t, "_default", ep.ActionKey)
	require.Equal(t, "recon", ep.ApprovalClass)
	require.Equal(t, "lab-windows", ep.LabProfile)
	require.True(t, ep.LabOnly)
	require.False(t, ep.RequiresApproval)

	// Critical requires explicit approval; full manifest validation rejects a
	// critical manifest that omits requires_approval:true.
	m.Risk = "critical"
	m.RequiresApproval = false
	_, err = ActionPolicyForManifest(m, map[string]any{})
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "requires_approval")
	m.RequiresApproval = true
	m.ApprovalClass = "credential_dump"
	ep, err = ActionPolicyForManifest(m, map[string]any{})
	require.NoError(t, err)
	require.Equal(t, "critical", ep.Risk)
	require.True(t, ep.RequiresApproval)

	m.Risk = "low"
	m.ApprovalClass = "recon"
	m.Class = "apt"
	ep, err = ActionPolicyForManifest(m, map[string]any{})
	require.NoError(t, err)
	require.True(t, ep.RequiresApproval)

	// Old core manifests with no approval metadata still resolve.
	core := validHTTPFetch(t)
	ep, err = ActionPolicyForManifest(core, map[string]any{"url": "https://example.com/"})
	require.NoError(t, err)
	require.Equal(t, "_default", ep.ActionKey)
	require.Equal(t, "", ep.ApprovalClass)
	require.Equal(t, "medium", ep.Risk)
	require.True(t, ep.RequiresApproval)
}

func TestActionPolicyForManifestFailClosed(t *testing.T) {
	base := newPackValidManifest(t, "web-phase2")
	base.Class = "active"
	base.NetworkMode = "proxy"
	base.InputSchema = schemaWithAction("scan")
	base.ActionClasses = map[string]string{"scan": "recon"}

	cases := []struct {
		name   string
		mutate func(*Manifest)
		args   map[string]any
		want   string
	}{
		{"missing action", func(m *Manifest) {}, map[string]any{}, "action"},
		{"non-string action", func(m *Manifest) {}, map[string]any{"action": 42}, "action"},
		{"unknown action", func(m *Manifest) {}, map[string]any{"action": "bogus"}, "action"},
		{"unknown risk", func(m *Manifest) { m.Risk = "bogus" }, map[string]any{"action": "scan"}, "risk"},
		{"unknown class", func(m *Manifest) { m.Class = "bogus" }, map[string]any{"action": "scan"}, "class"},
		{"unknown network mode", func(m *Manifest) { m.NetworkMode = "direct" }, map[string]any{"action": "scan"}, "network"},
		{"unknown lab profile", func(m *Manifest) { m.LabProfile = "lab-nope" }, map[string]any{"action": "scan"}, "lab_profile"},
		{"unknown approval class", func(m *Manifest) { m.ActionClasses = map[string]string{"scan": "nope"} }, map[string]any{"action": "scan"}, "approval_class"},
		{"new pack missing approval class", func(m *Manifest) {
			m.Pack = "apt-internal"
			m.ActionClasses = nil
			m.ApprovalClass = ""
		}, map[string]any{"action": "scan"}, "approval_class"},
		{"gateway missing protocols", func(m *Manifest) {
			m.NetworkMode = "gateway"
			m.GatewayProtocols = nil
		}, map[string]any{"action": "scan"}, "gateway_protocols"},
		{"gateway unknown protocol", func(m *Manifest) {
			m.NetworkMode = "gateway"
			m.GatewayProtocols = []string{"icmp"}
		}, map[string]any{"action": "scan"}, "gateway_protocols"},
		{"non-gateway with protocol", func(m *Manifest) {
			m.GatewayProtocols = []string{"tcp"}
		}, map[string]any{"action": "scan"}, "gateway_protocols"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := base
			tc.mutate(&m)
			_, err := ActionPolicyForManifest(m, tc.args)
			require.Error(t, err)
			require.Contains(t, strings.ToLower(err.Error()), tc.want)
		})
	}

	gw := base
	gw.NetworkMode = "gateway"
	gw.GatewayProtocols = []string{"tcp"}
	ep, err := ActionPolicyForManifest(gw, map[string]any{"action": "scan"})
	require.NoError(t, err)
	require.Equal(t, "gateway", ep.NetworkMode)
}

func TestRegistryArgBuildersDispatchDuplicateAndFallback(t *testing.T) {
	name := fmt.Sprintf("m6_test_builder_%d", testBuilderSeq.Add(1))
	m := validHTTPFetch(t)
	m.Name = name
	m.InputSchema = json.RawMessage(`{"type":"object","properties":{"x":{"type":"string"}},"additionalProperties":false}`)

	require.Error(t, RegisterArgBuilder("", func(Manifest, map[string]any, ArgBuildContext) ([]string, error) { return nil, nil }))
	require.Error(t, RegisterArgBuilder("   ", func(Manifest, map[string]any, ArgBuildContext) ([]string, error) { return nil, nil }))
	require.Error(t, RegisterArgBuilder(name, nil))

	called := false
	fn := func(man Manifest, args map[string]any, _ ArgBuildContext) ([]string, error) {
		called = true
		require.Equal(t, name, man.Name)
		return []string{man.Binary, args["x"].(string)}, nil
	}
	require.NoError(t, RegisterArgBuilder(name, fn))
	require.Error(t, RegisterArgBuilder(name, fn))
	require.Error(t, RegisterArgBuilder(name, fn), "duplicate must be rejected")

	got, err := BuildArgs(m, map[string]any{"x": "value"})
	require.NoError(t, err)
	require.True(t, called)
	require.Equal(t, []string{m.Binary, "value"}, got)

	raw, err := m.BuildArgs(json.RawMessage(`{"x":"via-manifest"}`))
	require.NoError(t, err)
	require.Equal(t, []string{m.Binary, "via-manifest"}, raw)

	// Existing built-ins remain the fallback when no registry entry exists.
	core := validHTTPFetch(t)
	got, err = BuildArgs(core, map[string]any{"url": "https://example.com/"})
	require.NoError(t, err)
	require.Equal(t, []string{"/usr/local/bin/rt-fetch", "-X", "GET", "-url", "https://example.com/", "-max-bytes", "1048576"}, got)

	unknown := core
	unknown.Name = "m6_unknown_builder"
	_, err = BuildArgs(unknown, map[string]any{})
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "no argument builder")

	// Credential placeholders in builder output are allowlisted only.
	credName := fmt.Sprintf("m6_test_builder_cred_%d", testBuilderSeq.Add(1))
	require.NoError(t, RegisterArgBuilder(credName, func(man Manifest, args map[string]any, _ ArgBuildContext) ([]string, error) {
		return []string{man.Binary, "{{PWNIX_CRED_USER}}", "{{PWNIX_CRED_DOMAIN}}", "{{PWNIX_CRED_PASSWORD}}", "{{PWNIX_CRED_NTHASH}}", "{{PWNIX_PROXY_URL}}"}, nil
	}))
	cm := validHTTPFetch(t)
	cm.Name = credName
	_, err = BuildArgs(cm, map[string]any{})
	require.NoError(t, err)

	badName := fmt.Sprintf("m6_test_builder_badcred_%d", testBuilderSeq.Add(1))
	require.NoError(t, RegisterArgBuilder(badName, func(man Manifest, args map[string]any, _ ArgBuildContext) ([]string, error) {
		return []string{man.Binary, "{{PWNIX_CRED_PASSWORD}}", "{{UNKNOWN_TOKEN}}"}, nil
	}))
	bm := validHTTPFetch(t)
	bm.Name = badName
	_, err = BuildArgs(bm, map[string]any{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "placeholder")

	unclosedName := fmt.Sprintf("m6_test_builder_unclosed_%d", testBuilderSeq.Add(1))
	require.NoError(t, RegisterArgBuilder(unclosedName, func(man Manifest, args map[string]any, _ ArgBuildContext) ([]string, error) {
		return []string{man.Binary, "{{PWNIX_CRED_USER"}, nil
	}))
	um := validHTTPFetch(t)
	um.Name = unclosedName
	_, err = BuildArgs(um, map[string]any{})
	require.Error(t, err)
}

func TestBuildArgsUsesCredentialsRequiresCredentialPlaceholder(t *testing.T) {
	noCredName := fmt.Sprintf("m6_test_builder_nocred_%d", testBuilderSeq.Add(1))
	require.NoError(t, RegisterArgBuilder(noCredName, func(man Manifest, args map[string]any, _ ArgBuildContext) ([]string, error) {
		return []string{man.Binary, "scan"}, nil
	}))
	noCred := validHTTPFetch(t)
	noCred.Name = noCredName
	noCred.UsesCredentials = true
	_, err := BuildArgs(noCred, map[string]any{})
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "credential placeholder")

	proxyOnlyName := fmt.Sprintf("m6_test_builder_proxyonly_%d", testBuilderSeq.Add(1))
	require.NoError(t, RegisterArgBuilder(proxyOnlyName, func(man Manifest, args map[string]any, _ ArgBuildContext) ([]string, error) {
		return []string{man.Binary, "{{PWNIX_PROXY_URL}}"}, nil
	}))
	proxyOnly := validHTTPFetch(t)
	proxyOnly.Name = proxyOnlyName
	proxyOnly.UsesCredentials = true
	_, err = BuildArgs(proxyOnly, map[string]any{})
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "credential placeholder")

	credName := fmt.Sprintf("m6_test_builder_usescred_%d", testBuilderSeq.Add(1))
	require.NoError(t, RegisterArgBuilder(credName, func(man Manifest, args map[string]any, _ ArgBuildContext) ([]string, error) {
		return []string{man.Binary, "-u", "{{PWNIX_CRED_USER}}", "-p", "{{PWNIX_CRED_PASSWORD}}"}, nil
	}))
	cred := validHTTPFetch(t)
	cred.Name = credName
	cred.UsesCredentials = true
	argv, err := BuildArgs(cred, map[string]any{})
	require.NoError(t, err)
	require.Contains(t, argv, "{{PWNIX_CRED_USER}}")
	require.Contains(t, argv, "{{PWNIX_CRED_PASSWORD}}")
}

func TestValidatorsInjectionCorpus(t *testing.T) {
	type validatorCase struct {
		name    string
		valid   []string
		invalid []string
		fn      func(string) error
	}
	wrap := func(f func(string) (string, error)) func(string) error {
		return func(s string) error {
			_, err := f(s)
			return err
		}
	}
	cases := []validatorCase{
		{
			name:  "ValidateIP",
			fn:    wrap(ValidateIP),
			valid: []string{"10.0.0.5", "8.8.8.8", "2001:db8::1", "172.16.0.10"},
			invalid: []string{
				"", " 10.0.0.1", "10.0.0.1 ", "999.1.1.1", "not-an-ip",
				"127.0.0.1", "::1", "169.254.169.254", "fd00:ec2::254",
				"fe80::1", "224.0.0.1", "0.0.0.0", "::",
				"-1.2.3.4", "10.0.0.1;id", "10.0.0.1\n", "10.0.0.1\x00",
			},
		},
		{
			name:  "ValidateIPOrCIDR",
			fn:    wrap(ValidateIPOrCIDR),
			valid: []string{"10.0.0.5", "10.0.0.0/24", "172.16.0.0/16", "2001:db8::/32"},
			invalid: []string{
				"", "10.0.0.0/33", "10.0.0.1/24", "127.0.0.0/8", "::1/128",
				"169.254.0.0/16", "169.254.169.0/24", "fd00:ec2::/32", "224.0.0.0/4", "0.0.0.0/0", "fe80::/10",
				"10.0.0.0/24;id", "../10.0.0.0/24", "10.0.0.0/24\n",
			},
		},
		{
			name:  "ValidateHostname",
			fn:    wrap(ValidateHostname),
			valid: []string{"example.com", "dc01.corp.example", "xn--bcher-kva.example"},
			invalid: []string{
				"", "localhost", "-bad.example", "bad-.example", "a..b",
				"a b.example", "user@example.com", "1.2.3.4", "example.com.",
				"example.com\n", "example.com\x00", "../example.com", "a_b.example",
			},
		},
		{
			name:  "ValidateGatewayTarget",
			fn:    wrap(ValidateGatewayTarget),
			valid: []string{"10.0.0.5", "10.0.0.0/24", "dc01.corp.example"},
			invalid: []string{
				"", "127.0.0.1", "169.254.169.254", "fd00:ec2::254",
				"../etc/passwd", "-x", "host name", "host\nname", "host\x00",
			},
		},
		{
			name: "ValidateURLTarget",
			fn:   wrap(ValidateURLTarget),
			valid: []string{
				"http://example.com/",
				"https://example.com:8443/path?q=1",
				"https://10.0.0.5/app",
			},
			invalid: []string{
				"", "ftp://example.com/", "file:///etc/passwd", "//example.com/path",
				"/relative/path", "http://user:pass@example.com/", "https:///path",
				"https://example.com/a\nb", "https://example.com/a\x00b",
				"https://exa mple.com/", "https://example.com/" + strings.Repeat("a", 2049),
				"http://example.com:99999/",
			},
		},
		{
			name:  "ValidatePortSpec",
			fn:    wrap(ValidatePortSpec),
			valid: []string{"80", "65535", "80,443,8000-8010", "1-32"},
			invalid: []string{
				"", "-80", "80-", "0", "65536", "1-65535", "8000-7000", "80,",
				",80", "80,,443", "80\n", "80;id", "80 443", "80-81-82",
				"1-33", strings.Repeat("1,", 40) + "1", "80-99999",
			},
		},
		{
			name:    "ValidateWordlistID",
			fn:      wrap(ValidateWordlistID),
			valid:   []string{"dir-small", "dir-medium", "dns-small", "users-small", "passwords-small"},
			invalid: []string{"", "payloads-index", "../users-small", "/etc/passwd", "unknown", "dir-small\n", "dir-small\x00"},
		},
		{
			name:    "ValidateDatasetID",
			fn:      wrap(ValidateDatasetID),
			valid:   []string{"dir-small", "dir-medium", "dns-small", "users-small", "passwords-small", "payloads-index"},
			invalid: []string{"", "../dir-small", "dir-small/../../x", "/etc/passwd", "unknown", "dir small"},
		},
		{
			name:  "ValidateArtifactID",
			fn:    wrap(ValidateArtifactID),
			valid: []string{"art-1", "A_b.c", "0"},
			invalid: []string{
				"", "-art", "../x", "a/b", "a\\b", "a b", "a;id",
				"a\nb", "a\x00b", strings.Repeat("a", 129),
			},
		},
		{
			name:  "ValidateAction",
			fn:    wrap(ValidateAction),
			valid: []string{"scan", "GetNPUsers", "enum_users", "secretsdump", "graphql-api"},
			invalid: []string{
				"", "-scan", "../scan", "a/b", "a b", "a;id", "a\nb",
				"a\x00b", strings.Repeat("a", 65),
			},
		},
		{
			name:  "ValidateSafeName",
			fn:    wrap(ValidateSafeName),
			valid: []string{"IPC$", "foo_bar-1.2@x", "Administrator"},
			invalid: []string{
				"", "-foo", "foo..bar", "../foo", "a/b", "a\\b", "a b",
				"a;id", "a|id", "a&id", "a`id", "a$(id)", "a\nb", "a\x00b",
				strings.Repeat("a", 129),
			},
		},
		{
			name:  "ValidateCommandString",
			fn:    wrap(ValidateCommandString),
			valid: []string{"whoami /all", "ipconfig", "Get-Process"},
			invalid: []string{
				"", "-flag", "  -flag", "a\x00b", "a\nb", "a\rb", "a\tb",
				"a\x1bb", strings.Repeat("a", 2049),
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, v := range tc.valid {
				require.NoError(t, tc.fn(v), "valid case %q", v)
			}
			for _, v := range tc.invalid {
				require.Error(t, tc.fn(v), "invalid case %q", v)
			}
		})
	}
}

func TestValidatorsGatewayPrivateScopeCheck(t *testing.T) {
	// Private targets are syntactically valid but a scope-aware check requires
	// an explicit matching IP/CIDR scope rule.
	_, err := ValidateGatewayTargetScoped("10.0.0.5", nil)
	require.Error(t, err)

	scope := []domain.ScopeRule{{Type: domain.ScopeIP, Value: "10.0.0.5"}}
	got, err := ValidateGatewayTargetScoped("10.0.0.5", scope)
	require.NoError(t, err)
	require.Equal(t, "10.0.0.5", got)

	_, err = ValidateGatewayTargetScoped("10.0.0.6", scope)
	require.Error(t, err)

	_, err = ValidateGatewayTargetScoped("10.0.0.5", []domain.ScopeRule{{Type: domain.ScopeExclude, Value: "10.0.0.5"}})
	require.Error(t, err)

	_, err = ValidateGatewayTargetScoped("10.0.0.0/24", []domain.ScopeRule{{Type: domain.ScopeCIDR, Value: "10.0.0.0/24"}})
	require.NoError(t, err)
}

func TestDataCatalogSkeleton(t *testing.T) {
	sets := ListDataSets()
	require.Len(t, sets, 6)
	seen := map[string]bool{}
	var total int64
	for _, ds := range sets {
		require.NotEmpty(t, ds.ID)
		require.False(t, seen[ds.ID], "duplicate dataset ID %q", ds.ID)
		seen[ds.ID] = true
		require.NotEmpty(t, ds.Name)
		require.NotEmpty(t, ds.Source)
		require.NotEmpty(t, ds.License)
		require.NotEmpty(t, ds.Path)
		require.NotContains(t, ds.Path, "..")
		require.False(t, strings.HasPrefix(ds.Path, "/"))
		require.True(t, ValidDataCategory(ds.Category), "category %q", ds.Category)
		require.Greater(t, ds.MaxBytes, int64(0))
		require.LessOrEqual(t, ds.MaxBytes, int64(8<<20))
		total += ds.MaxBytes
		// New packs are task-delivered: real pinned checksums must be present.
		require.Regexp(t, `^[0-9a-f]{64}$`, ds.SHA256, "dataset %q must pin a non-empty sha256", ds.ID)
		got, ok := GetDataSet(ds.ID)
		require.True(t, ok)
		require.Equal(t, ds, got)
	}
	require.LessOrEqual(t, total, int64(25<<20))
	for _, id := range []string{"dir-small", "dir-medium", "dns-small", "users-small", "passwords-small", "payloads-index"} {
		require.True(t, seen[id], "missing dataset %q", id)
	}
	_, ok := GetDataSet("not-a-dataset")
	require.False(t, ok)
	_, ok = GetDataSet("../etc/passwd")
	require.False(t, ok)

	// List returns copies.
	sets[0].Name = "tampered"
	fresh := ListDataSets()
	require.NotEqual(t, "tampered", fresh[0].Name)

	cats := DataCategories()
	require.ElementsMatch(t, []string{
		"xss", "sqli", "ssrf", "command-injection", "file-inclusion",
		"directory-traversal", "ssti", "graphql-api",
	}, cats)
	for _, c := range cats {
		require.True(t, ValidDataCategory(c))
	}
	require.False(t, ValidDataCategory("bogus"))
	require.NoError(t, ValidateDataCatalog())
}

func TestCredentialPlaceholderValidation(t *testing.T) {
	require.NoError(t, ValidateCredentialPlaceholders([]string{
		"tool", "{{PWNIX_CRED_USER}}", "{{PWNIX_CRED_DOMAIN}}", "{{PWNIX_CRED_PASSWORD}}",
		"{{PWNIX_CRED_NTHASH}}", "{{PWNIX_PROXY_URL}}",
	}))
	for _, bad := range [][]string{
		{"{{PWNIX_CRED_SECRET}}"},
		{"{{}}"},
		{"{{PWNIX_CRED_PASSWORD"},
		{"PWNIX_CRED_PASSWORD}}"},
		{"{{PWNIX_CRED_PASSWORD}} {{UNKNOWN}}"},
		{"{{rt_cred_password}}"},
	} {
		require.Error(t, ValidateCredentialPlaceholders(bad), "%v", bad)
	}
}
