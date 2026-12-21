package toolcatalog

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/phase3"
	"pwnix/internal/policy"
)

func TestM7Phase3Phase3ManifestCoverageAndSkips(t *testing.T) {
	names := []string{"metasploit_run", "hashcat_crack", "atomic_run", "rubeus_action", "mimikatz_action"}
	for _, name := range names {
		m, present := Get(name)
		reason, skipped := phase3.SkipReasonForManifest(name)
		if present {
			// U3 extends M7 rubeus_action/mimikatz_action manifests in place;
			// legacy skip metadata remains for M7 descriptor/API compatibility.
			require.NoError(t, Validate(m), name)
			continue
		}
		require.True(t, skipped, "absent manifest %s must be documented in the skip list", name)
		require.True(t, strings.TrimSpace(reason) != "", name)
	}
	// atomic_run is backed by the verified pwnix-lab-tools:local image and must
	// always be present.
	m, ok := Get("atomic_run")
	require.True(t, ok)
	require.NoError(t, Validate(m))
}

func TestM7Phase3AtomicRunManifestExact(t *testing.T) {
	m, ok := Get("atomic_run")
	require.True(t, ok)
	require.NoError(t, Validate(m))

	require.Equal(t, "phase3", m.Pack)
	require.Equal(t, "phase3", m.Class)
	require.Equal(t, "pwnix-lab-tools:local", m.Image)
	require.Equal(t, "/usr/local/bin/pwnix-atomic", m.Binary)
	require.Equal(t, []string{"/usr/local/bin/pwnix-atomic"}, m.ArgvPrefix)
	require.Equal(t, "high", m.Risk)
	require.Equal(t, "exploit", m.ApprovalClass)
	require.Equal(t, "lab-isolated", m.LabProfile)
	require.True(t, m.LabOnly)
	require.Equal(t, "lab_isolated", m.NetworkMode)
	require.Equal(t, []string{"exploit"}, m.AllowedRoles)
	require.True(t, m.RequiresApproval)
	require.Equal(t, "atomic-json", m.OutputParser)
	require.Equal(t, "MIT", m.License)
	require.Contains(t, m.LicenseNote, "redcanaryco/atomic-red-team")
	require.Contains(t, m.LicenseNote, phase3.AtomicPinnedCommit)
	require.NotNil(t, m.SandboxLimits)
	require.Equal(t, int64(536870912), m.SandboxLimits.MemoryBytes)
	require.Equal(t, 0.5, m.SandboxLimits.NanoCPUs)
	require.Equal(t, 256, m.SandboxLimits.PidsLimit)
	require.Equal(t, phase3.AtomicTechniqueIDs(), m.AttackTechniqueIDs)

	// Strict input schema: exact fields and enums, no additional properties.
	var schemaObj map[string]any
	require.NoError(t, json.Unmarshal(m.InputSchema, &schemaObj))
	props := schemaObj["properties"].(map[string]any)
	require.ElementsMatch(t, []string{"technique_id", "target_profile", "timeout_s"}, mapKeysAny(props))
	require.ElementsMatch(t, []any{"linux", "windows_wine"}, props["target_profile"].(map[string]any)["enum"])
	var techEnum []string
	for _, v := range props["technique_id"].(map[string]any)["enum"].([]any) {
		techEnum = append(techEnum, v.(string))
	}
	require.Equal(t, phase3.AtomicTechniqueIDs(), techEnum)
	require.ElementsMatch(t, []any{"technique_id", "target_profile"}, schemaObj["required"])

	// Variant policy: linux -> lab-isolated/pwnix-lab-tools; windows_wine -> lab-windows/pwnix-lab-wine.
	require.Len(t, m.VariantPolicy, 2)
	linux, err := ActionPolicyForManifest(m, map[string]any{"technique_id": "T1016", "target_profile": "linux"})
	require.NoError(t, err)
	require.Equal(t, "exploit", linux.ApprovalClass)
	require.Equal(t, "high", linux.Risk)
	require.Equal(t, "lab-isolated", linux.LabProfile)
	require.Equal(t, "lab_isolated", linux.NetworkMode)
	require.Equal(t, "pwnix-lab-tools:local", linux.ImageRef)
	require.True(t, linux.LabOnly)
	require.True(t, linux.RequiresApproval)

	wine, err := ActionPolicyForManifest(m, map[string]any{"technique_id": "T1016", "target_profile": "windows_wine"})
	require.NoError(t, err)
	require.Equal(t, "exploit", wine.ApprovalClass)
	require.Equal(t, "high", wine.Risk)
	require.Equal(t, "lab-windows", wine.LabProfile)
	require.Equal(t, "lab_windows", wine.NetworkMode)
	require.Equal(t, "pwnix-lab-wine:local", wine.ImageRef)
	require.True(t, wine.LabOnly)
	require.True(t, wine.RequiresApproval)

	// Exact argv for both profiles.
	argv, err := m.BuildArgs(json.RawMessage(`{"technique_id":"T1082","target_profile":"linux","timeout_s":30}`))
	require.NoError(t, err)
	require.Equal(t, []string{"/usr/local/bin/pwnix-atomic", "--technique-id", "T1082", "--target-profile", "linux"}, argv)
	argv, err = m.BuildArgs(json.RawMessage(`{"technique_id":"T1082","target_profile":"windows_wine"}`))
	require.NoError(t, err)
	require.Equal(t, []string{"/usr/local/bin/pwnix-atomic-wine", "--technique-id", "T1082", "--target-profile", "windows_wine"}, argv)

	// Rejections: unknown technique/profile, extra field/flags, secret values, timeout bounds.
	for _, args := range []string{
		`{"technique_id":"T1059.001","target_profile":"linux"}`,
		`{"technique_id":"T1016","target_profile":"macos"}`,
		`{"technique_id":"T1016","target_profile":"linux","flags":["--x"]}`,
		`{"technique_id":"T1016","target_profile":"linux","options":{"x":"y"}}`,
		`{"technique_id":"T1016","target_profile":"linux","timeout_s":0}`,
		`{"technique_id":"T1016","target_profile":"linux","timeout_s":301}`,
		`{"technique_id":"T1016","target_profile":"linux","password":"hunter2"}`,
		`{"technique_id":"T1016;id","target_profile":"linux"}`,
	} {
		_, err := m.BuildArgs(json.RawMessage(args))
		require.Error(t, err, args)
	}
}

func TestM7Phase3OptionalManifestContracts(t *testing.T) {
	contracts := map[string]struct {
		image, binary, license, licenseContains string
		class, risk, approval                   string
		network, labProfile                     string
		roles                                   []string
		labOnly                                 bool
	}{
		"metasploit_run": {
			image: "pwnix-lab-tools:local", binary: "/usr/local/bin/pwnix-msf",
			license: "BSD-3-Clause", licenseContains: "rapid7/metasploit-framework",
			class: "phase3", risk: "high", approval: "exploit",
			network: "lab_isolated", labProfile: "lab-isolated", roles: []string{"exploit"}, labOnly: true,
		},
		"hashcat_crack": {
			image: "pwnix-lab-tools:local", binary: "/usr/local/bin/rt-hashcat",
			license: "MIT", licenseContains: "hashcat/hashcat",
			class: "phase3", risk: "high", approval: "exploit",
			network: "offline", labProfile: "lab-isolated", roles: []string{"exploit"}, labOnly: true,
		},
		"rubeus_action": {
			image: "pwnix-lab-wine:local", binary: "/usr/local/bin/rt-rubeus",
			license: "BSD-3-Clause", licenseContains: "GhostPack/Rubeus",
			class: "windows_native", risk: "high", approval: "credential_dump",
			network: "lab_windows", labProfile: "lab-windows", roles: []string{"recon", "analyst", "exploit", "verifier"}, labOnly: true,
		},
		"mimikatz_action": {
			image: "pwnix-lab-wine:local", binary: "/usr/local/bin/rt-mimikatz",
			license: "CC-BY-4.0", licenseContains: "gentilkiwi/mimikatz",
			class: "windows_native", risk: "critical", approval: "credential_dump",
			network: "lab_windows", labProfile: "lab-windows", roles: []string{"recon", "analyst", "exploit", "verifier"}, labOnly: true,
		},
	}
	for name, want := range contracts {
		m, present := Get(name)
		if !present {
			_, skipped := phase3.SkipReasonForManifest(name)
			require.True(t, skipped, "absent manifest %s must have a documented skip reason", name)
			continue
		}
		require.NoError(t, Validate(m), name)
		require.Equal(t, want.image, m.Image, name)
		require.Equal(t, want.binary, m.Binary, name)
		require.Equal(t, want.license, m.License, name)
		require.Contains(t, m.LicenseNote, want.licenseContains, name)
		require.Equal(t, want.class, m.Class, name)
		require.Equal(t, want.risk, m.Risk, name)
		require.Equal(t, want.approval, m.ApprovalClass, name)
		require.Equal(t, want.network, m.NetworkMode, name)
		require.Equal(t, want.labProfile, m.LabProfile, name)
		require.Equal(t, want.labOnly, m.LabOnly, name)
		require.True(t, m.RequiresApproval, name)
		require.Equal(t, want.roles, m.AllowedRoles, name)
		require.Equal(t, "phase3", m.Pack, name)
	}
}

func TestM7Phase3ArgBuildersFixedArgvAndRejections(t *testing.T) {
	t.Run("metasploit_run", func(t *testing.T) {
		m := Manifest{
			Name: "metasploit_run", Binary: phase3MSFBinary, ArgvPrefix: []string{phase3MSFBinary},
			TimeoutMaxS: 300, NetworkMode: "lab_isolated",
		}
		argv, err := BuildArgs(m, map[string]any{
			"module_id": "auxiliary/scanner/http/http_version",
			"target":    "10.0.0.5",
			"options":   map[string]any{"RPORT": float64(8080), "SSL": true, "VERBOSE": false},
			"timeout_s": float64(60),
		})
		require.NoError(t, err)
		require.Equal(t, []string{
			"/usr/local/bin/pwnix-msf", "--module-id", "auxiliary/scanner/http/http_version",
			"--target", "10.0.0.5",
			"--option", "RPORT=8080", "--option", "SSL=true", "--option", "VERBOSE=false",
		}, argv)

		for _, args := range []map[string]any{
			{"module_id": "exploit/multi/handler", "target": "10.0.0.5"},
			{"module_id": "auxiliary/scanner/http/http_version", "target": "10.0.0.5;id"},
			{"module_id": "auxiliary/scanner/http/http_version", "target": "169.254.169.254"},
			{"module_id": "auxiliary/scanner/http/http_version", "target": "10.0.0.5", "options": map[string]any{"PAYLOAD": "windows/meterpreter/reverse_tcp"}},
			{"module_id": "auxiliary/scanner/http/http_version", "target": "10.0.0.5", "options": map[string]any{"LHOST": "10.0.0.5"}},
			{"module_id": "auxiliary/scanner/http/http_version", "target": "10.0.0.5", "options": map[string]any{"RPORT": float64(70000)}},
			{"module_id": "auxiliary/scanner/http/http_version", "target": "10.0.0.5", "options": map[string]any{"RPORT": "password=hunter2"}},
			{"module_id": "auxiliary/scanner/http/http_version", "target": "10.0.0.5", "extra": "flag"},
			{"module_id": "auxiliary/scanner/http/http_version", "target": "10.0.0.5", "timeout_s": float64(301)},
			{"module_id": "auxiliary/scanner/http/http_version", "target": "10.0.0.5", "password": "hunter2"},
		} {
			_, err := BuildArgs(m, args)
			require.Error(t, err, "%v", args)
		}
	})

	t.Run("hashcat_crack", func(t *testing.T) {
		m := Manifest{
			Name: "hashcat_crack", Binary: phase3HashcatBinary, ArgvPrefix: []string{phase3HashcatBinary},
			TimeoutMaxS: 900, NetworkMode: "offline",
		}
		argv, err := BuildArgs(m, map[string]any{
			"hash_artifact_id": "artifact-1",
			"mode":             "ntlm",
			"wordlist_id":      "common-small",
			"timeout_s":        float64(300),
		})
		require.NoError(t, err)
		require.Equal(t, []string{
			"/usr/local/bin/rt-hashcat", "--mode", "1000",
			"--hash-file", "/work/input/hash.txt",
			"--wordlist", "/opt/rt-hashlists/common-small.txt",
			"--quiet", "--status-json",
		}, argv)

		argv, err = BuildArgs(m, map[string]any{
			"hash_artifact_id": "artifact-1",
			"mode":             "sha256",
			"mask":             "Pass?d?d?d?d",
		})
		require.NoError(t, err)
		require.Equal(t, []string{
			"/usr/local/bin/rt-hashcat", "--mode", "1400",
			"--hash-file", "/work/input/hash.txt",
			"--mask", "Pass?d?d?d?d",
			"--quiet", "--status-json",
		}, argv)

		for _, args := range []map[string]any{
			{"hash_artifact_id": "artifact-1", "mode": "unknown", "wordlist_id": "common-small"},
			{"hash_artifact_id": "artifact-1", "mode": "ntlm", "wordlist_id": "unknown"},
			{"hash_artifact_id": "../artifact", "mode": "ntlm", "wordlist_id": "common-small"},
			{"hash_artifact_id": "artifact-1", "mode": "ntlm"},
			{"hash_artifact_id": "artifact-1", "mode": "ntlm", "wordlist_id": "common-small", "mask": "?d?d"},
			{"hash_artifact_id": "artifact-1", "mode": "ntlm", "mask": "abc$"},
			{"hash_artifact_id": "artifact-1", "mode": "ntlm", "mask": strings.Repeat("a", 33)},
			{"hash_artifact_id": "artifact-1", "mode": "ntlm", "wordlist_id": "common-small", "extra": "x"},
			{"hash_artifact_id": "artifact-1", "mode": "ntlm", "wordlist_id": "common-small", "password": "hunter2"},
		} {
			_, err := BuildArgs(m, args)
			require.Error(t, err, "%v", args)
		}
	})

	t.Run("rubeus_action", func(t *testing.T) {
		m := Manifest{
			Name: "rubeus_action", Binary: phase3RubeusBinary, ArgvPrefix: []string{phase3RubeusBinary},
			TimeoutMaxS: 120, NetworkMode: "lab_windows",
		}
		argv, err := buildRubeusArgs(m, map[string]any{
			"action": "asktgt", "domain": "corp.example", "dc": "dc01.corp.example", "credential_ref": "cred-1",
		}, ArgBuildContext{})
		require.NoError(t, err)
		require.Equal(t, []string{
			"/usr/local/bin/rt-rubeus", "--action", "asktgt",
			"--domain", "corp.example", "--dc", "dc01.corp.example",
			"--credential-ref", "cred-1", "--user", "{{PWNIX_CRED_USER}}", "--password", "{{PWNIX_CRED_PASSWORD}}",
		}, argv)
		argv, err = buildRubeusArgs(m, map[string]any{
			"action": "asreproast", "domain": "corp.example", "dc": "dc01.corp.example",
		}, ArgBuildContext{})
		require.NoError(t, err)
		require.Equal(t, []string{
			"/usr/local/bin/rt-rubeus", "--action", "asreproast",
			"--domain", "corp.example", "--dc", "dc01.corp.example",
		}, argv)
		// WinRM guest transport credential is distinct from target credential_ref:
		// non-credential actions accept it with no Rubeus credential args/placeholders.
		argv, err = buildRubeusArgs(m, map[string]any{
			"action": "kerberoast", "domain": "corp.example", "dc": "dc01.corp.example",
			"winrm_credential_ref": "cred-winrm-1",
		}, ArgBuildContext{})
		require.NoError(t, err)
		require.Equal(t, []string{
			"/usr/local/bin/rt-rubeus", "--action", "kerberoast",
			"--domain", "corp.example", "--dc", "dc01.corp.example",
		}, argv)

		for _, args := range []map[string]any{
			{"action": "asktgt", "domain": "corp.example", "dc": "dc01.corp.example"},
			{"action": "asreproast", "domain": "corp.example", "dc": "dc01.corp.example", "credential_ref": "cred-1"},
			{"action": "kerberoast", "domain": "corp.example", "dc": "dc01.corp.example", "winrm_credential_ref": "../bad"},
			{"action": "kerberoast", "domain": "corp.example", "dc": "dc01.corp.example", "winrm_credential_ref": "password=hunter2"},
			{"action": "asktgs", "domain": "corp.example", "dc": "dc01.corp.example"},
			{"action": "asktgt", "domain": "corp.example", "dc": "dc01.corp.example", "credential_ref": "cred-1", "password": "hunter2"},
			{"action": "asktgt", "domain": "corp;id", "dc": "dc01.corp.example", "credential_ref": "cred-1"},
			{"action": "asktgt", "domain": "corp.example", "dc": "127.0.0.1", "credential_ref": "cred-1"},
			{"action": "asktgt", "domain": "corp.example", "dc": "dc01.corp.example", "credential_ref": "cred-1", "flags": "--x"},
			{"action": "asktgt", "domain": "corp.example", "dc": "dc01.corp.example", "credential_ref": "cred-1", "timeout_s": float64(121)},
		} {
			_, err := buildRubeusArgs(m, args, ArgBuildContext{})
			require.Error(t, err, "%v", args)
		}
	})

	t.Run("mimikatz_action", func(t *testing.T) {
		m := Manifest{
			Name: "mimikatz_action", Binary: phase3MimikatzBinary, ArgvPrefix: []string{phase3MimikatzBinary},
			TimeoutMaxS: 120, NetworkMode: "lab_windows",
		}
		argv, err := buildMimikatzArgs(m, map[string]any{"action": "sekurlsa_logonpasswords", "timeout_s": float64(60)}, ArgBuildContext{})
		require.NoError(t, err)
		require.Equal(t, []string{"/usr/local/bin/rt-mimikatz", "--action", "sekurlsa_logonpasswords"}, argv)
		argv, err = buildMimikatzArgs(m, map[string]any{
			"action": "sekurlsa_logonpasswords", "winrm_credential_ref": "cred-winrm-1",
		}, ArgBuildContext{})
		require.NoError(t, err)
		require.Equal(t, []string{"/usr/local/bin/rt-mimikatz", "--action", "sekurlsa_logonpasswords"}, argv)
		for _, args := range []map[string]any{
			{"action": "privilege_debug"},
			{"action": "lsadump::sam"},
			{"action": "sekurlsa_logonpasswords", "flags": "--x"},
			{"action": "sekurlsa_logonpasswords", "password": "hunter2"},
			{"action": "sekurlsa_logonpasswords", "winrm_credential_ref": "bad ref"},
			{"action": "sekurlsa_logonpasswords", "timeout_s": float64(121)},
		} {
			_, err := buildMimikatzArgs(m, args, ArgBuildContext{})
			require.Error(t, err, "%v", args)
		}
	})
}

func TestM7Phase3NoDefaultEnablement(t *testing.T) {
	m, ok := Get("atomic_run")
	require.True(t, ok)
	effective, err := ActionPolicyForManifest(m, map[string]any{"technique_id": "T1016", "target_profile": "linux"})
	require.NoError(t, err)
	meta := policy.ToolMeta{
		Name: m.Name, Risk: effective.Risk, Pack: m.Pack, RequiresApproval: effective.RequiresApproval,
		Class: policy.ToolClass(effective.Class), NetworkMode: effective.NetworkMode,
		ApprovalClass: effective.ApprovalClass, ActionKey: effective.ActionKey,
		LabProfile: effective.LabProfile, LabOnly: effective.LabOnly,
	}
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	engagement := domain.Engagement{Status: domain.EngagementActive}
	defaultPolicy := domain.EngagementPolicy{ApprovalMode: domain.ApprovalModeRiskBased}
	decision := policy.Evaluate(engagement, defaultPolicy, meta, now)
	require.Equal(t, policy.DecisionDeny, decision.Kind)

	enabled := defaultPolicy
	enabled.Phase3Enabled = true
	enabled.LabProfiles = []string{"lab-isolated"}
	decision = policy.Evaluate(engagement, enabled, meta, now)
	require.Equal(t, policy.DecisionRequireApproval, decision.Kind)
	require.NotEmpty(t, decision.Reason)
}

func mapKeysAny(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestM7Phase3MetasploitManifestExact(t *testing.T) {
	m, ok := Get("metasploit_run")
	require.True(t, ok, "metasploit_run manifest must be present when pwnix-lab-tools:local is verified")
	require.NoError(t, Validate(m))
	require.Equal(t, "phase3", m.Pack)
	require.Equal(t, "phase3", m.Class)
	require.Equal(t, "pwnix-lab-tools:local", m.Image)
	require.Equal(t, "/usr/local/bin/pwnix-msf", m.Binary)
	require.Equal(t, []string{"/usr/local/bin/pwnix-msf"}, m.ArgvPrefix)
	require.Equal(t, "high", m.Risk)
	require.Equal(t, "exploit", m.ApprovalClass)
	require.Equal(t, "lab-isolated", m.LabProfile)
	require.True(t, m.LabOnly)
	require.Equal(t, "lab_isolated", m.NetworkMode)
	require.Equal(t, []string{"exploit"}, m.AllowedRoles)
	require.True(t, m.RequiresApproval)
	require.Equal(t, "metasploit-json", m.OutputParser)
	require.Equal(t, "BSD-3-Clause", m.License)
	require.Contains(t, m.LicenseNote, "rapid7/metasploit-framework")
	require.NotNil(t, m.SandboxLimits)
	require.Equal(t, int64(536870912), m.SandboxLimits.MemoryBytes)
	require.Equal(t, 0.5, m.SandboxLimits.NanoCPUs)
	require.Equal(t, 256, m.SandboxLimits.PidsLimit)

	var schemaObj map[string]any
	require.NoError(t, json.Unmarshal(m.InputSchema, &schemaObj))
	props := schemaObj["properties"].(map[string]any)
	require.ElementsMatch(t, []string{"module_id", "target", "options", "credential_ref", "timeout_s"}, mapKeysAny(props))
	require.ElementsMatch(t, []any{"module_id", "target"}, schemaObj["required"])
	var moduleEnum []string
	for _, v := range props["module_id"].(map[string]any)["enum"].([]any) {
		moduleEnum = append(moduleEnum, v.(string))
	}
	require.Equal(t, phase3.MSFModuleIDs(), moduleEnum)
	optionsProps := props["options"].(map[string]any)["properties"].(map[string]any)
	require.ElementsMatch(t, []string{"PORTS", "RPORT", "SSL", "THREADS", "TIMEOUT", "VERBOSE"}, mapKeysAny(optionsProps))
	require.Equal(t, false, props["options"].(map[string]any)["additionalProperties"])
	for _, forbidden := range []string{"PAYLOAD", "LHOST", "LPORT", "EXITFUNC", "AutoRunScript"} {
		require.NotContains(t, string(m.InputSchema), forbidden)
	}

	effective, err := ActionPolicyForManifest(m, map[string]any{"module_id": "auxiliary/scanner/http/http_version", "target": "10.0.0.5"})
	require.NoError(t, err)
	require.Equal(t, "exploit", effective.ApprovalClass)
	require.Equal(t, "high", effective.Risk)
	require.Equal(t, "lab-isolated", effective.LabProfile)
	require.Equal(t, "lab_isolated", effective.NetworkMode)
	require.Equal(t, "pwnix-lab-tools:local", effective.ImageRef)
	require.True(t, effective.RequiresApproval)

	argv, err := m.BuildArgs(json.RawMessage(`{"module_id":"auxiliary/scanner/http/http_version","target":"10.0.0.5","options":{"RPORT":8080,"SSL":true,"VERBOSE":false},"timeout_s":60}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/local/bin/pwnix-msf", "--module-id", "auxiliary/scanner/http/http_version",
		"--target", "10.0.0.5",
		"--option", "RPORT=8080", "--option", "SSL=true", "--option", "VERBOSE=false",
	}, argv)

	for _, args := range []string{
		`{"module_id":"exploit/multi/handler","target":"10.0.0.5"}`,
		`{"module_id":"auxiliary/scanner/http/http_version","target":"10.0.0.5","options":{"PAYLOAD":"windows/meterpreter/reverse_tcp"}}`,
		`{"module_id":"auxiliary/scanner/http/http_version","target":"10.0.0.5","options":{"LHOST":"10.0.0.5"}}`,
		`{"module_id":"auxiliary/scanner/http/http_version","target":"10.0.0.5","options":{"LPORT":4444}}`,
		`{"module_id":"auxiliary/scanner/http/http_version","target":"10.0.0.5","options":{"RPORT":"password=hunter2"}}`,
		`{"module_id":"auxiliary/scanner/http/http_version","target":"10.0.0.5;id"}`,
		`{"module_id":"auxiliary/scanner/http/http_version","target":"169.254.169.254"}`,
		`{"module_id":"auxiliary/scanner/http/http_version","target":"10.0.0.5","flags":["--x"]}`,
		`{"module_id":"auxiliary/scanner/http/http_version","target":"10.0.0.5","timeout_s":301}`,
		`{"module_id":"auxiliary/scanner/http/http_version","target":"10.0.0.5","password":"hunter2"}`,
	} {
		_, err := m.BuildArgs(json.RawMessage(args))
		require.Error(t, err, args)
	}
}
