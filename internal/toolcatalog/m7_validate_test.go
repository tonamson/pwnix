package toolcatalog

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func m7CloudSchema() json.RawMessage {
	return json.RawMessage(`{
		"type":"object",
		"additionalProperties":false,
		"properties":{
			"action":{"type":"string","enum":["read","write","scan"]},
			"credential_ref":{"type":"string","minLength":1,"maxLength":128},
			"cloud_account_id":{"type":"string","minLength":1,"maxLength":128},
			"target_profile":{"type":"string","enum":["linux","windows_wine"]},
			"elevated":{"type":"boolean"},
			"region":{"type":"string"}
		},
		"required":["action","credential_ref","cloud_account_id"]
	}`)
}

func m7ValidCloudManifest(t *testing.T) Manifest {
	t.Helper()
	m := validHTTPFetch(t)
	m.Name = "m7_cloud_manifest"
	m.Pack = "cloud"
	m.Class = "cloud"
	m.Risk = "medium"
	m.NetworkMode = "cloud"
	m.RequiresApproval = true
	m.License = "Apache-2.0"
	m.LicenseNote = "test license note"
	m.ApprovalClass = "cloud_read"
	m.UsesCredentials = true
	m.InputSchema = m7CloudSchema()
	m.ActionClasses = map[string]string{"read": "cloud_read", "write": "cloud_write", "scan": "cloud_read"}
	m.SandboxLimits = nil
	return m
}

func TestManifestM7NewFieldsAndEnumsValid(t *testing.T) {
	for _, pack := range []string{"cloud", "phase3"} {
		m := m7ValidCloudManifest(t)
		m.Pack = pack
		require.NoError(t, Validate(m), pack)
	}
	for _, class := range []string{"cloud", "cloud_osint", "phase3", "windows_native"} {
		m := m7ValidCloudManifest(t)
		m.Class = class
		require.NoError(t, Validate(m), class)
	}
	for _, mode := range []string{"cloud", "cloud_lab", "lab_isolated", "lab_windows", "l2_isolated", "offline", "research", "gateway", "proxy"} {
		m := m7ValidCloudManifest(t)
		m.NetworkMode = mode
		if mode == "gateway" {
			m.GatewayProtocols = []string{"tcp"}
		}
		require.NoError(t, Validate(m), mode)
	}

	m := m7ValidCloudManifest(t)
	m.ActionPolicy = map[string]ActionPolicyOverride{
		"write": {ApprovalClass: "cloud_write", Risk: "high", LabProfile: "lab-cloud", LabOnly: true, NetworkMode: "cloud_lab", ImageRef: "pwnix-cloud-tools:local"},
	}
	m.VariantPolicy = []VariantPolicy{{
		WhenField: "target_profile", WhenValue: "windows_wine",
		ActionPolicyOverride: ActionPolicyOverride{ApprovalClass: "credential_access", Risk: "high", LabProfile: "lab-windows", LabOnly: true, NetworkMode: "lab_windows"},
	}}
	m.LabProfile = "lab-cloud"
	m.LabOnly = true
	require.NoError(t, Validate(m))

	// JSON shape of variant_policy is flattened override fields.
	raw, err := json.Marshal(m)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"when_field":"target_profile"`)
	require.Contains(t, string(raw), `"when_value":"windows_wine"`)
	require.Contains(t, string(raw), `"approval_class":"credential_access"`)
	var decoded Manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	require.NoError(t, dec.Decode(&decoded))
	require.Equal(t, m.VariantPolicy, decoded.VariantPolicy)

	// Critical override with approval metadata + requires_approval is valid.
	crit := m7ValidCloudManifest(t)
	crit.ActionPolicy = map[string]ActionPolicyOverride{
		"write": {Risk: "critical", ApprovalClass: "credential_dump"},
	}
	require.NoError(t, Validate(crit))

	// Cloud OSINT manifest with fixed research host allowlist.
	osint := m7ValidCloudManifest(t)
	osint.Name = "m7_cloud_enum"
	osint.Class = "cloud_osint"
	osint.NetworkMode = "research"
	osint.ApprovalClass = "cloud_read"
	osint.UsesCredentials = false
	osint.ActionClasses = nil
	osint.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"keyword":{"type":"string","minLength":1}},"required":["keyword"]}`)
	osint.ResearchHosts = []string{"s3.amazonaws.com", "*.s3.amazonaws.com", "storage.googleapis.com"}
	require.NoError(t, Validate(osint))

	// No M7-only flags on legacy manifests.
	for _, name := range []string{"http_fetch", "osv_scanner", "poc_runner", "trivy_scan", "vulnx_query", "vulnx_scan"} {
		man, ok := Get(name)
		require.True(t, ok, name)
		require.NoError(t, Validate(man), name)
	}
}

func TestManifestM7ValidationRejectsInvalid(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Manifest)
		want   string
	}{
		{"unknown class", func(m *Manifest) { m.Class = "cloudy" }, "class"},
		{"unknown network mode", func(m *Manifest) { m.NetworkMode = "direct" }, "network_mode"},
		{"missing license on cloud pack", func(m *Manifest) { m.License = "" }, "license"},
		{"missing license note on phase3 pack", func(m *Manifest) { m.Pack = "phase3"; m.LicenseNote = " " }, "license_note"},
		{"unknown approval class", func(m *Manifest) { m.ApprovalClass = "root" }, "approval_class"},
		{"lab_only without lab profile", func(m *Manifest) { m.LabOnly = true; m.LabProfile = "" }, "lab_profile"},
		{"action policy unknown action key", func(m *Manifest) {
			m.ActionPolicy = map[string]ActionPolicyOverride{"bogus": {Risk: "high"}}
		}, "action_policy"},
		{"action policy bad approval class", func(m *Manifest) {
			m.ActionPolicy = map[string]ActionPolicyOverride{"write": {ApprovalClass: "root"}}
		}, "action_policy"},
		{"action policy bad risk", func(m *Manifest) {
			m.ActionPolicy = map[string]ActionPolicyOverride{"write": {Risk: "extreme"}}
		}, "action_policy"},
		{"action policy bad lab profile", func(m *Manifest) {
			m.ActionPolicy = map[string]ActionPolicyOverride{"write": {LabProfile: "lab-home"}}
		}, "action_policy"},
		{"action policy bad network mode", func(m *Manifest) {
			m.ActionPolicy = map[string]ActionPolicyOverride{"write": {NetworkMode: "direct"}}
		}, "action_policy"},
		{"action policy bad image ref", func(m *Manifest) {
			m.ActionPolicy = map[string]ActionPolicyOverride{"write": {ImageRef: "bad ref"}}
		}, "action_policy"},
		{"action policy critical without requires approval", func(m *Manifest) {
			m.RequiresApproval = false
			m.ActionPolicy = map[string]ActionPolicyOverride{"write": {Risk: "critical"}}
		}, "requires_approval"},
		{"action policy critical without approval class", func(m *Manifest) {
			m.Pack = "web-mvp"
			m.License = ""
			m.LicenseNote = ""
			m.ApprovalClass = ""
			m.ActionClasses = nil
			m.UsesCredentials = false
			m.RequiresApproval = true
			m.ActionPolicy = map[string]ActionPolicyOverride{"write": {Risk: "critical"}}
		}, "approval_class"},
		{"variant policy unknown field", func(m *Manifest) {
			m.VariantPolicy = []VariantPolicy{{WhenField: "missing_field", WhenValue: "x", ActionPolicyOverride: ActionPolicyOverride{Risk: "high"}}}
		}, "variant_policy"},
		{"variant policy non enum or bool field", func(m *Manifest) {
			m.VariantPolicy = []VariantPolicy{{WhenField: "region", WhenValue: "x", ActionPolicyOverride: ActionPolicyOverride{Risk: "high"}}}
		}, "variant_policy"},
		{"variant policy value not in enum", func(m *Manifest) {
			m.VariantPolicy = []VariantPolicy{{WhenField: "target_profile", WhenValue: "macos", ActionPolicyOverride: ActionPolicyOverride{Risk: "high"}}}
		}, "variant_policy"},
		{"variant policy wrong value type for enum", func(m *Manifest) {
			m.VariantPolicy = []VariantPolicy{{WhenField: "target_profile", WhenValue: true, ActionPolicyOverride: ActionPolicyOverride{Risk: "high"}}}
		}, "variant_policy"},
		{"variant policy wrong value type for bool", func(m *Manifest) {
			m.VariantPolicy = []VariantPolicy{{WhenField: "elevated", WhenValue: "true", ActionPolicyOverride: ActionPolicyOverride{Risk: "high"}}}
		}, "variant_policy"},
		{"variant policy bad override", func(m *Manifest) {
			m.VariantPolicy = []VariantPolicy{{WhenField: "target_profile", WhenValue: "windows_wine", ActionPolicyOverride: ActionPolicyOverride{Risk: "extreme"}}}
		}, "variant_policy"},
		{"uses credentials without credential_ref", func(m *Manifest) {
			m.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"cloud_account_id":{"type":"string"}},"required":["cloud_account_id"]}`)
			m.ActionClasses = nil
		}, "credential_ref"},
		{"cloud credential manifest missing cloud_account_id", func(m *Manifest) {
			m.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"action":{"type":"string","enum":["read","write","scan"]},"credential_ref":{"type":"string"}},"required":["action","credential_ref"]}`)
			m.ActionClasses = nil
		}, "cloud_account_id"},
		{"cloud credential manifest cloud_account_id not required", func(m *Manifest) {
			m.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"action":{"type":"string","enum":["read","write","scan"]},"credential_ref":{"type":"string"},"cloud_account_id":{"type":"string"}},"required":["action","credential_ref"]}`)
			m.ActionClasses = nil
		}, "cloud_account_id"},
		{"cloud credential manifest cloud_account_id not string", func(m *Manifest) {
			m.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"action":{"type":"string","enum":["read","write","scan"]},"credential_ref":{"type":"string"},"cloud_account_id":{"type":"integer"}},"required":["action","credential_ref","cloud_account_id"]}`)
			m.ActionClasses = nil
		}, "cloud_account_id"},
		{"research hosts on non osint class", func(m *Manifest) {
			m.NetworkMode = "research"
			m.ResearchHosts = []string{"s3.amazonaws.com"}
		}, "research_hosts"},
		{"research hosts on non research mode", func(m *Manifest) {
			m.Class = "cloud_osint"
			m.UsesCredentials = false
			m.ActionClasses = nil
			m.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"keyword":{"type":"string"}},"required":["keyword"]}`)
			m.ResearchHosts = []string{"s3.amazonaws.com"}
		}, "research_hosts"},
		{"research hosts unlisted", func(m *Manifest) {
			m.Class = "cloud_osint"
			m.UsesCredentials = false
			m.ActionClasses = nil
			m.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"keyword":{"type":"string"}},"required":["keyword"]}`)
			m.NetworkMode = "research"
			m.ResearchHosts = []string{"evil.example.com"}
		}, "research_hosts"},
		{"research hosts duplicate", func(m *Manifest) {
			m.Class = "cloud_osint"
			m.UsesCredentials = false
			m.ActionClasses = nil
			m.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"keyword":{"type":"string"}},"required":["keyword"]}`)
			m.NetworkMode = "research"
			m.ResearchHosts = []string{"s3.amazonaws.com", "s3.amazonaws.com"}
		}, "research_hosts"},
		{"cloud osint research missing research hosts", func(m *Manifest) {
			m.Class = "cloud_osint"
			m.UsesCredentials = false
			m.ActionClasses = nil
			m.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"keyword":{"type":"string"}},"required":["keyword"]}`)
			m.NetworkMode = "research"
			m.ResearchHosts = nil
		}, "research_hosts"},
		{"sandbox limits low pids", func(m *Manifest) {
			m.SandboxLimits = &SandboxLimits{MemoryBytes: 512 * 1024 * 1024, NanoCPUs: 0.5, PidsLimit: 31}
		}, "sandbox_limits"},
		{"sandbox limits high pids", func(m *Manifest) {
			m.SandboxLimits = &SandboxLimits{MemoryBytes: 512 * 1024 * 1024, NanoCPUs: 0.5, PidsLimit: 2049}
		}, "sandbox_limits"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := m7ValidCloudManifest(t)
			tc.mutate(&m)
			err := Validate(m)
			require.Error(t, err)
			require.Contains(t, strings.ToLower(err.Error()), tc.want)
		})
	}
}

func TestActionPolicyM7Matrix(t *testing.T) {
	pacu := m7ValidCloudManifest(t)
	pacu.Name = "pacu_action"
	pacu.LabProfile = "lab-cloud"
	pacu.LabOnly = true
	pacu.NetworkMode = "cloud_lab"
	pacu.ActionPolicy = map[string]ActionPolicyOverride{
		"write": {ApprovalClass: "cloud_write", Risk: "high"},
	}
	require.NoError(t, Validate(pacu))

	read, err := ActionPolicyForManifest(pacu, map[string]any{"action": "read", "credential_ref": "c", "cloud_account_id": "a"})
	require.NoError(t, err)
	require.Equal(t, "read", read.ActionKey)
	require.Equal(t, "cloud_read", read.ApprovalClass)
	require.Equal(t, "medium", read.Risk)
	require.Equal(t, "lab-cloud", read.LabProfile)
	require.True(t, read.LabOnly)
	require.Equal(t, "cloud_lab", read.NetworkMode)
	require.Equal(t, pacu.Image, read.ImageRef)
	require.True(t, read.RequiresApproval)

	write, err := ActionPolicyForManifest(pacu, map[string]any{"action": "write"})
	require.NoError(t, err)
	require.Equal(t, "write", write.ActionKey)
	require.Equal(t, "cloud_write", write.ApprovalClass)
	require.Equal(t, "high", write.Risk)
	require.Equal(t, "cloud_lab", write.NetworkMode)
	require.True(t, write.RequiresApproval)

	// Stratus: action-less schema with _default action_policy override.
	stratus := m7ValidCloudManifest(t)
	stratus.Name = "stratus_run"
	stratus.LabProfile = "lab-cloud"
	stratus.LabOnly = true
	stratus.NetworkMode = "cloud_lab"
	stratus.ActionClasses = nil
	stratus.InputSchema = json.RawMessage(`{
		"type":"object","additionalProperties":false,
		"properties":{
			"credential_ref":{"type":"string","minLength":1},
			"cloud_account_id":{"type":"string","minLength":1}
		},
		"required":["credential_ref","cloud_account_id"]
	}`)
	stratus.ActionPolicy = map[string]ActionPolicyOverride{
		"_default": {ApprovalClass: "cloud_write", Risk: "high", LabProfile: "lab-cloud", LabOnly: true, NetworkMode: "cloud_lab", ImageRef: "pwnix-cloud-tools:override"},
	}
	require.NoError(t, Validate(stratus))
	sp, err := ActionPolicyForManifest(stratus, map[string]any{"credential_ref": "c", "cloud_account_id": "a"})
	require.NoError(t, err)
	require.Equal(t, "_default", sp.ActionKey)
	require.Equal(t, "cloud_write", sp.ApprovalClass)
	require.Equal(t, "high", sp.Risk)
	require.Equal(t, "lab-cloud", sp.LabProfile)
	require.True(t, sp.LabOnly)
	require.Equal(t, "pwnix-cloud-tools:override", sp.ImageRef)

	// Rubeus: per-action policy overrides on phase3 windows.
	rubeus := m7ValidCloudManifest(t)
	rubeus.Name = "rubeus_action"
	rubeus.Pack = "phase3"
	rubeus.Class = "phase3"
	rubeus.Risk = "medium"
	rubeus.ApprovalClass = "exploit"
	rubeus.NetworkMode = "lab_windows"
	rubeus.UsesCredentials = false
	rubeus.InputSchema = json.RawMessage(`{
		"type":"object","additionalProperties":false,
		"properties":{"action":{"type":"string","enum":["kerberoast","asreproast","dump"]}},
		"required":["action"]
	}`)
	rubeus.ActionClasses = map[string]string{"kerberoast": "credential_access"}
	rubeus.ActionPolicy = map[string]ActionPolicyOverride{
		"dump": {ApprovalClass: "credential_dump", Risk: "high", LabProfile: "lab-windows", LabOnly: true, NetworkMode: "lab_windows"},
	}
	rubeus.VariantPolicy = []VariantPolicy{{
		WhenField: "action", WhenValue: "kerberoast",
		ActionPolicyOverride: ActionPolicyOverride{ApprovalClass: "credential_access", Risk: "high", LabProfile: "lab-windows", LabOnly: true, NetworkMode: "lab_windows"},
	}}
	require.NoError(t, Validate(rubeus))
	for _, tc := range []struct {
		action     string
		class      string
		risk       string
		profile    string
		network    string
		labOnly    bool
		needsAppro bool
	}{
		{"asreproast", "exploit", "medium", "", "lab_windows", false, true},
		{"kerberoast", "credential_access", "high", "lab-windows", "lab_windows", true, true},
		{"dump", "credential_dump", "high", "lab-windows", "lab_windows", true, true},
	} {
		got, err := ActionPolicyForManifest(rubeus, map[string]any{"action": tc.action})
		require.NoError(t, err)
		require.Equal(t, tc.action, got.ActionKey)
		require.Equal(t, tc.class, got.ApprovalClass, tc.action)
		require.Equal(t, tc.risk, got.Risk, tc.action)
		require.Equal(t, tc.profile, got.LabProfile, tc.action)
		require.Equal(t, tc.network, got.NetworkMode, tc.action)
		require.Equal(t, tc.labOnly, got.LabOnly, tc.action)
		require.Equal(t, tc.needsAppro, got.RequiresApproval, tc.action)
	}

	// Mimikatz: critical action requires approval and keeps approval class.
	mimikatz := m7ValidCloudManifest(t)
	mimikatz.Name = "mimikatz_action"
	mimikatz.Pack = "phase3"
	mimikatz.Class = "windows_native"
	mimikatz.Risk = "high"
	mimikatz.ApprovalClass = "credential_dump"
	mimikatz.LabProfile = "lab-windows"
	mimikatz.LabOnly = true
	mimikatz.NetworkMode = "lab_windows"
	mimikatz.UsesCredentials = false
	mimikatz.InputSchema = json.RawMessage(`{
		"type":"object","additionalProperties":false,
		"properties":{"action":{"type":"string","enum":["logonpasswords","lsadump"]}},
		"required":["action"]
	}`)
	mimikatz.ActionClasses = nil
	mimikatz.ActionPolicy = map[string]ActionPolicyOverride{
		"logonpasswords": {Risk: "critical"},
	}
	require.NoError(t, Validate(mimikatz))
	mp, err := ActionPolicyForManifest(mimikatz, map[string]any{"action": "logonpasswords"})
	require.NoError(t, err)
	require.Equal(t, "critical", mp.Risk)
	require.Equal(t, "credential_dump", mp.ApprovalClass)
	require.True(t, mp.RequiresApproval)
	require.Equal(t, "lab-windows", mp.LabProfile)
	require.Equal(t, "lab_windows", mp.NetworkMode)
	require.Equal(t, "windows_native", mp.Class)

	// Atomic: variant_policy switches profile by target_profile enum.
	atomic := m7ValidCloudManifest(t)
	atomic.Name = "atomic_run"
	atomic.Pack = "phase3"
	atomic.Class = "phase3"
	atomic.Risk = "medium"
	atomic.ApprovalClass = "exploit"
	atomic.LabProfile = "lab-isolated"
	atomic.LabOnly = true
	atomic.NetworkMode = "lab_isolated"
	atomic.UsesCredentials = false
	atomic.ActionClasses = nil
	atomic.InputSchema = json.RawMessage(`{
		"type":"object","additionalProperties":false,
		"properties":{
			"action":{"type":"string","enum":["run"]},
			"target_profile":{"type":"string","enum":["linux","windows_wine"]}
		},
		"required":["action","target_profile"]
	}`)
	atomic.VariantPolicy = []VariantPolicy{{
		WhenField: "target_profile", WhenValue: "windows_wine",
		ActionPolicyOverride: ActionPolicyOverride{Risk: "high", LabProfile: "lab-windows", NetworkMode: "lab_windows"},
	}}
	require.NoError(t, Validate(atomic))
	linux, err := ActionPolicyForManifest(atomic, map[string]any{"action": "run", "target_profile": "linux"})
	require.NoError(t, err)
	require.Equal(t, "medium", linux.Risk)
	require.Equal(t, "lab-isolated", linux.LabProfile)
	require.Equal(t, "lab_isolated", linux.NetworkMode)
	require.True(t, linux.LabOnly)
	wine, err := ActionPolicyForManifest(atomic, map[string]any{"action": "run", "target_profile": "windows_wine"})
	require.NoError(t, err)
	require.Equal(t, "high", wine.Risk)
	require.Equal(t, "lab-windows", wine.LabProfile)
	require.Equal(t, "lab_windows", wine.NetworkMode)
	require.Equal(t, "run", wine.ActionKey)

	// Bool variant matching and ordered overrides.
	boolManifest := m7ValidCloudManifest(t)
	boolManifest.ActionClasses = map[string]string{"_default": "cloud_read"}
	boolManifest.VariantPolicy = []VariantPolicy{
		{WhenField: "elevated", WhenValue: true, ActionPolicyOverride: ActionPolicyOverride{ApprovalClass: "cloud_write", Risk: "high"}},
		{WhenField: "elevated", WhenValue: true, ActionPolicyOverride: ActionPolicyOverride{Risk: "critical"}},
	}
	bo, err := ActionPolicyForManifest(boolManifest, map[string]any{"action": "scan", "elevated": true})
	require.NoError(t, err)
	require.Equal(t, "cloud_write", bo.ApprovalClass)
	require.Equal(t, "critical", bo.Risk)
	require.True(t, bo.RequiresApproval)
	bn, err := ActionPolicyForManifest(boolManifest, map[string]any{"action": "scan", "elevated": false})
	require.NoError(t, err)
	require.Equal(t, "cloud_read", bn.ApprovalClass)
	require.Equal(t, "medium", bn.Risk)

	// Action-less _default with action_policy.
	actionless := m7ValidCloudManifest(t)
	actionless.Class = "web_research"
	actionless.Pack = "cloud"
	actionless.UsesCredentials = false
	actionless.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"keyword":{"type":"string"}},"required":["keyword"]}`)
	actionless.ActionClasses = nil
	actionless.ActionPolicy = map[string]ActionPolicyOverride{
		"_default": {ApprovalClass: "cloud_read", Risk: "medium"},
	}
	require.NoError(t, Validate(actionless))
	ap, err := ActionPolicyForManifest(actionless, map[string]any{"keyword": "acme"})
	require.NoError(t, err)
	require.Equal(t, "_default", ap.ActionKey)
	require.Equal(t, "cloud_read", ap.ApprovalClass)
	require.Equal(t, "medium", ap.Risk)
}

func TestActionPolicyM7FailClosed(t *testing.T) {
	base := m7ValidCloudManifest(t)
	base.ActionPolicy = map[string]ActionPolicyOverride{
		"write": {ApprovalClass: "cloud_write", Risk: "high"},
	}
	base.VariantPolicy = []VariantPolicy{{
		WhenField: "target_profile", WhenValue: "windows_wine",
		ActionPolicyOverride: ActionPolicyOverride{Risk: "high", LabProfile: "lab-windows"},
	}}

	cases := []struct {
		name   string
		mutate func(*Manifest)
		args   map[string]any
		want   string
	}{
		{"unknown action", func(m *Manifest) {}, map[string]any{"action": "bogus"}, "action"},
		{"missing action", func(m *Manifest) {}, map[string]any{}, "action"},
		{"action policy unknown key", func(m *Manifest) {
			m.ActionPolicy = map[string]ActionPolicyOverride{"bogus": {Risk: "high"}}
		}, map[string]any{"action": "read"}, "action_policy"},
		{"action policy actionless non default", func(m *Manifest) {
			m.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"credential_ref":{"type":"string"},"cloud_account_id":{"type":"string"}},"required":["credential_ref","cloud_account_id"]}`)
			m.ActionClasses = nil
			m.ActionPolicy = map[string]ActionPolicyOverride{"read": {Risk: "high"}}
		}, map[string]any{"credential_ref": "c", "cloud_account_id": "a"}, "action_policy"},
		{"action policy bad approval class", func(m *Manifest) {
			m.ActionPolicy = map[string]ActionPolicyOverride{"read": {ApprovalClass: "nope"}}
		}, map[string]any{"action": "read"}, "approval_class"},
		{"action policy bad risk", func(m *Manifest) {
			m.ActionPolicy = map[string]ActionPolicyOverride{"read": {Risk: "nope"}}
		}, map[string]any{"action": "read"}, "risk"},
		{"action policy bad lab profile", func(m *Manifest) {
			m.ActionPolicy = map[string]ActionPolicyOverride{"read": {LabProfile: "lab-home"}}
		}, map[string]any{"action": "read"}, "lab_profile"},
		{"action policy bad network mode", func(m *Manifest) {
			m.ActionPolicy = map[string]ActionPolicyOverride{"read": {NetworkMode: "direct"}}
		}, map[string]any{"action": "read"}, "network"},
		{"action policy bad image ref", func(m *Manifest) {
			m.ActionPolicy = map[string]ActionPolicyOverride{"read": {ImageRef: "bad image"}}
		}, map[string]any{"action": "read"}, "image_ref"},
		{"variant unknown field", func(m *Manifest) {
			m.VariantPolicy = []VariantPolicy{{WhenField: "missing", WhenValue: "x", ActionPolicyOverride: ActionPolicyOverride{Risk: "high"}}}
		}, map[string]any{"action": "read"}, "variant_policy"},
		{"variant invalid value", func(m *Manifest) {
			m.VariantPolicy = []VariantPolicy{{WhenField: "target_profile", WhenValue: "nope", ActionPolicyOverride: ActionPolicyOverride{Risk: "high"}}}
		}, map[string]any{"action": "read"}, "variant_policy"},
		{"missing approval class on new pack", func(m *Manifest) {
			m.ApprovalClass = ""
			m.ActionClasses = nil
			m.ActionPolicy = nil
		}, map[string]any{"action": "read"}, "approval_class"},
		{"critical without approval class", func(m *Manifest) {
			m.Pack = "web-mvp"
			m.License = ""
			m.LicenseNote = ""
			m.ApprovalClass = ""
			m.ActionClasses = nil
			m.ActionPolicy = nil
			m.Risk = "critical"
		}, map[string]any{"action": "read"}, "approval_class"},
		{"lab only with empty profile", func(m *Manifest) {
			m.LabOnly = true
			m.LabProfile = ""
			m.ActionClasses = nil
			m.ActionPolicy = nil
		}, map[string]any{"action": "read"}, "lab_profile"},
		{"gateway missing protocols", func(m *Manifest) {
			m.NetworkMode = "gateway"
			m.GatewayProtocols = nil
		}, map[string]any{"action": "read"}, "gateway_protocols"},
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
}

func TestEffectiveSandboxLimits(t *testing.T) {
	m := m7ValidCloudManifest(t)
	got, err := EffectiveSandboxLimits(m)
	require.NoError(t, err)
	require.Equal(t, int64(512*1024*1024), got.MemoryBytes)
	require.Equal(t, 0.5, got.NanoCPUs)
	require.Equal(t, 256, got.PidsLimit)

	// pids 32..2048 valid at schema level; 2048 clamps to 1024.
	m.SandboxLimits = &SandboxLimits{MemoryBytes: 64 * 1024 * 1024, NanoCPUs: 0.05, PidsLimit: 32}
	require.NoError(t, Validate(m))
	got, err = EffectiveSandboxLimits(m)
	require.NoError(t, err)
	require.Equal(t, 32, got.PidsLimit)

	m.SandboxLimits = &SandboxLimits{MemoryBytes: 4 * 1024 * 1024 * 1024, NanoCPUs: 2.0, PidsLimit: 2048}
	require.NoError(t, Validate(m))
	got, err = EffectiveSandboxLimits(m)
	require.NoError(t, err)
	require.Equal(t, 1024, got.PidsLimit)
	require.Equal(t, int64(4*1024*1024*1024), got.MemoryBytes)
	require.Equal(t, 2.0, got.NanoCPUs)

	for _, limits := range []*SandboxLimits{
		{MemoryBytes: 512 * 1024 * 1024, NanoCPUs: 0.5, PidsLimit: 31},
		{MemoryBytes: 512 * 1024 * 1024, NanoCPUs: 0.5, PidsLimit: 2049},
		{MemoryBytes: 63 * 1024 * 1024, NanoCPUs: 0.5, PidsLimit: 256},
		{MemoryBytes: 512 * 1024 * 1024, NanoCPUs: 2.1, PidsLimit: 256},
		{MemoryBytes: 512 * 1024 * 1024},
	} {
		m.SandboxLimits = limits
		_, err := EffectiveSandboxLimits(m)
		require.Error(t, err, "%+v", limits)
	}
}
