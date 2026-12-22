package toolcatalog

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGatedBashManifestLoadsAndValidates(t *testing.T) {
	m, ok := Get("gated_bash")
	require.True(t, ok, "gated_bash manifest must be embedded")
	require.NoError(t, Validate(m))

	require.Equal(t, "web-mvp", m.Pack)
	require.Equal(t, "active", m.Class)
	require.Equal(t, "high", m.Risk)
	require.True(t, m.RequiresApproval)
	require.Equal(t, "recon", m.ApprovalClass)
	require.Equal(t, "pwnix-sandbox-web:local", m.Image)
	require.Equal(t, "/usr/local/bin/pwnix-argv-runner", m.Binary)
	require.Equal(t, []string{"/usr/local/bin/pwnix-argv-runner"}, m.ArgvPrefix)
	require.Equal(t, "gateway", m.NetworkMode)
	require.Equal(t, []string{"tcp"}, m.GatewayProtocols)
	require.Equal(t, "text", m.OutputParser)
	require.Equal(t, 120, m.TimeoutMaxS)
	require.Equal(t, 262144, m.MaxOutputBytes)
	require.Equal(t, []string{"recon", "analyst", "exploit", "verifier"}, m.AllowedRoles)
	require.Equal(t, "1", m.Version)
	require.False(t, m.UsesCredentials)
	require.True(t, json.Valid(m.InputSchema))

	var schema map[string]any
	require.NoError(t, json.Unmarshal(m.InputSchema, &schema))
	require.Equal(t, "object", schema["type"])
	require.Equal(t, false, schema["additionalProperties"])
	props, ok := schema["properties"].(map[string]any)
	require.True(t, ok)
	require.Len(t, props, 4)
	cmdProp, ok := props["command"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "string", cmdProp["type"])
	require.Equal(t, float64(1), cmdProp["minLength"])
	require.Equal(t, float64(2048), cmdProp["maxLength"])
	timeoutProp, ok := props["timeout_s"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "integer", timeoutProp["type"])
	require.Equal(t, float64(1), timeoutProp["minimum"])
	require.Equal(t, float64(120), timeoutProp["maximum"])
	artifactIDProp, ok := props["input_artifact_id"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "string", artifactIDProp["type"])
	require.Equal(t, float64(1), artifactIDProp["minLength"])
	require.Equal(t, float64(128), artifactIDProp["maxLength"])
	require.Equal(t, "^[A-Za-z0-9_-]+$", artifactIDProp["pattern"])
	inputNameProp, ok := props["input_name"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "string", inputNameProp["type"])
	require.Equal(t, float64(1), inputNameProp["minLength"])
	require.Equal(t, float64(64), inputNameProp["maxLength"])
	require.Equal(t, "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", inputNameProp["pattern"])
	require.ElementsMatch(t, []any{"command"}, schema["required"])

	// Strict argument validation: extra fields and oversized commands rejected.
	_, err := m.ValidateArgs(json.RawMessage(`{"command":"curl -s https://example.com"}`))
	require.NoError(t, err)
	_, err = m.ValidateArgs(json.RawMessage(`{"command":"openssl x509 -in /work/input/cert.pem -noout","input_artifact_id":"art_123","input_name":"cert.pem"}`))
	require.NoError(t, err)
	_, err = m.ValidateArgs(json.RawMessage(`{"command":"curl -s https://example.com","extra":true}`))
	require.Error(t, err)
	_, err = m.ValidateArgs(json.RawMessage(`{"command":"` + strings.Repeat("a", 2049) + `"}`))
	require.Error(t, err)
	_, err = m.ValidateArgs(json.RawMessage(`{"command":"curl -s https://example.com","timeout_s":121}`))
	require.Error(t, err)
	_, err = m.ValidateArgs(json.RawMessage(`{"command":"curl -s https://example.com","timeout_s":0}`))
	require.Error(t, err)
	_, err = m.ValidateArgs(json.RawMessage(`{"command":"curl -s https://example.com","input_artifact_id":"../escape","input_name":"cert.pem"}`))
	require.Error(t, err)
	_, err = m.ValidateArgs(json.RawMessage(`{"command":"curl -s https://example.com","input_artifact_id":"art_1","input_name":"../cert.pem"}`))
	require.Error(t, err)
	_, err = m.ValidateArgs(json.RawMessage(`{"command":"curl -s https://example.com","input_name":"cert.pem"}`))
	require.NoError(t, err) // schema optional; Gate enforces paired binding
}

func TestGatedBashManifestGenericBuildArgsCannotBypassGate(t *testing.T) {
	m, ok := Get("gated_bash")
	require.True(t, ok)
	raw := json.RawMessage(`{"command":"curl -s https://example.com","timeout_s":10}`)
	argv, err := m.BuildArgs(raw)
	require.Error(t, err)
	require.Empty(t, argv)
	require.Contains(t, err.Error(), "argvgate")
	argv, err = m.BuildArgs(raw, ArgBuildContext{})
	require.Error(t, err)
	require.Empty(t, argv)

	args, err := m.ValidateArgs(raw)
	require.NoError(t, err)
	argv, err = BuildArgs(m, args)
	require.Error(t, err)
	require.Empty(t, argv)
	require.Contains(t, err.Error(), "argvgate")
}

func TestGatedBashManifestRejectsUnsafeFields(t *testing.T) {
	base := func(t *testing.T) Manifest {
		t.Helper()
		m, ok := Get("gated_bash")
		require.True(t, ok)
		return cloneManifest(m)
	}
	cases := []struct {
		name   string
		mutate func(*Manifest)
	}{
		{"wrong image", func(m *Manifest) { m.Image = "alpine:3.22" }},
		{"wrong binary", func(m *Manifest) { m.Binary = "/bin/sh"; m.ArgvPrefix = []string{"/bin/sh"} }},
		{"argv prefix extra", func(m *Manifest) { m.ArgvPrefix = []string{"/usr/local/bin/pwnix-argv-runner", "-c"} }},
		{"argv prefix shell", func(m *Manifest) { m.ArgvPrefix = []string{"/bin/sh"} }},
		{"no approval", func(m *Manifest) { m.RequiresApproval = false }},
		{"risk medium", func(m *Manifest) { m.Risk = "medium" }},
		{"class passive", func(m *Manifest) { m.Class = "passive" }},
		{"network none", func(m *Manifest) { m.NetworkMode = "none"; m.GatewayProtocols = nil }},
		{"gateway missing tcp", func(m *Manifest) { m.GatewayProtocols = []string{"udp"} }},
		{"credentials", func(m *Manifest) { m.UsesCredentials = true }},
		{"data inputs", func(m *Manifest) { m.DataInputs = []string{"input_artifact_id"} }},
		{"raw input path", func(m *Manifest) { m.RawInputPath = "/work/input/x" }},
		{"gateway ports", func(m *Manifest) { m.GatewayPorts = []int{443} }},
		{"action classes", func(m *Manifest) { m.ActionClasses = map[string]string{"_default": "recon"} }},
		{"action policy", func(m *Manifest) {
			m.ActionPolicy = map[string]ActionPolicyOverride{"_default": {Risk: "low"}}
		}},
		{"variant policy", func(m *Manifest) {
			m.VariantPolicy = []VariantPolicy{{WhenField: "timeout_s", WhenValue: 1}}
		}},
		{"lab profile", func(m *Manifest) { m.LabProfile = "lab-isolated"; m.LabOnly = true }},
		{"sandbox limits", func(m *Manifest) { m.SandboxLimits = &SandboxLimits{MemoryBytes: 1 << 30, NanoCPUs: 1, PidsLimit: 128} }},
		{"timeout max too high", func(m *Manifest) { m.TimeoutMaxS = 121 }},
		{"output parser wrong", func(m *Manifest) { m.OutputParser = "fetch-json" }},
		{"max output too high", func(m *Manifest) { m.MaxOutputBytes = 1<<20 + 1 }},
		{"schema extra property", func(m *Manifest) {
			m.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"command":{"type":"string","minLength":1,"maxLength":2048},"timeout_s":{"type":"integer","minimum":1,"maximum":120},"targets":{"type":"array","items":{"type":"string"}}},"required":["command"]}`)
		}},
		{"schema action property", func(m *Manifest) {
			m.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"action":{"type":"string","enum":["x"]},"command":{"type":"string","minLength":1,"maxLength":2048},"timeout_s":{"type":"integer","minimum":1,"maximum":120}},"required":["command"]}`)
		}},
		{"schema command max too high", func(m *Manifest) {
			m.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"command":{"type":"string","minLength":1,"maxLength":4096},"timeout_s":{"type":"integer","minimum":1,"maximum":120}},"required":["command"]}`)
		}},
		{"schema command min zero", func(m *Manifest) {
			m.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"command":{"type":"string","minLength":0,"maxLength":2048},"timeout_s":{"type":"integer","minimum":1,"maximum":120}},"required":["command"]}`)
		}},
		{"schema timeout max mismatch", func(m *Manifest) {
			m.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"command":{"type":"string","minLength":1,"maxLength":2048},"timeout_s":{"type":"integer","minimum":1,"maximum":60}},"required":["command"]}`)
		}},
		{"schema timeout min zero", func(m *Manifest) {
			m.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"command":{"type":"string","minLength":1,"maxLength":2048},"timeout_s":{"type":"integer","minimum":0,"maximum":120}},"required":["command"]}`)
		}},
		{"schema timeout optional max differs", func(m *Manifest) {
			m.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"command":{"type":"string","minLength":1,"maxLength":2048},"timeout_s":{"type":"integer","minimum":1,"maximum":120,"default":30}},"required":["command"]}`)
		}},
		{"schema required timeout", func(m *Manifest) {
			m.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"command":{"type":"string","minLength":1,"maxLength":2048},"timeout_s":{"type":"integer","minimum":1,"maximum":120}},"required":["command","timeout_s"]}`)
		}},
		{"schema extra unknown property", func(m *Manifest) {
			m.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"command":{"type":"string","minLength":1,"maxLength":2048},"timeout_s":{"type":"integer","minimum":1,"maximum":120},"input_artifact_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9_-]+$"},"input_name":{"type":"string","minLength":1,"maxLength":64,"pattern":"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"}},"required":["command"],"$defs":{}}`)
		}},
		{"schema bad input artifact pattern", func(m *Manifest) {
			m.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"command":{"type":"string","minLength":1,"maxLength":2048},"timeout_s":{"type":"integer","minimum":1,"maximum":120},"input_artifact_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^.*$"},"input_name":{"type":"string","minLength":1,"maxLength":64,"pattern":"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"}},"required":["command"]}`)
		}},
		{"schema bad input name max", func(m *Manifest) {
			m.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"command":{"type":"string","minLength":1,"maxLength":2048},"timeout_s":{"type":"integer","minimum":1,"maximum":120},"input_artifact_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9_-]+$"},"input_name":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"}},"required":["command"]}`)
		}},
		{"schema missing input props", func(m *Manifest) {
			m.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"command":{"type":"string","minLength":1,"maxLength":2048},"timeout_s":{"type":"integer","minimum":1,"maximum":120}},"required":["command"]}`)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := base(t)
			tc.mutate(&m)
			require.Error(t, Validate(m))
		})
	}
}

func TestGatedBashManifestDoesNotAffectOtherManifests(t *testing.T) {
	// Existing manifest-pinned tools remain valid and unchanged in contract.
	for _, name := range []string{"http_fetch", "poc_runner", "nmap_scan"} {
		m, ok := Get(name)
		require.True(t, ok, name)
		require.NoError(t, Validate(m), name)
		require.NotEqual(t, "gated_bash", m.Name)
	}
}
