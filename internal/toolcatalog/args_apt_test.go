package toolcatalog

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/policy"
)

var aptPresentManifests = []string{
	"nmap_scan",
	"impacket_action",
	"bloodhound_collect",
	"certipy_action",
	"kerbrute_enum",
}

var aptExpectedAttackIDs = map[string][]string{
	"nmap_scan":          {"T1046", "T1595"},
	"impacket_action":    {"T1003.006", "T1558.003", "T1021.002", "T1047"},
	"bloodhound_collect": {"T1087.002", "T1069.002", "T1018", "T1482"},
	"certipy_action":     {"T1649"},
	"kerbrute_enum":      {"T1087.002"},
}

func aptDockerfileChecksum(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "docker", "apt-tools.Dockerfile"))
	require.NoError(t, err)
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func aptManifestArgs(t *testing.T, name string) json.RawMessage {
	t.Helper()
	switch name {
	case "nmap_scan":
		return json.RawMessage(`{"targets":["10.0.0.5"],"ports":"80"}`)
	case "impacket_action":
		return json.RawMessage(`{"action":"secretsdump","target":"10.0.0.5","credential_ref":"cred-1"}`)
	case "bloodhound_collect":
		return json.RawMessage(`{"domain":"corp.example","credential_ref":"cred-1"}`)
	case "certipy_action":
		return json.RawMessage(`{"action":"find","target":"dc01.corp.example","credential_ref":"cred-1"}`)
	case "kerbrute_enum":
		return json.RawMessage(`{"action":"userenum","domain":"corp.example","wordlist_id":"users-small"}`)
	default:
		t.Fatalf("unexpected manifest %s", name)
		return nil
	}
}

func TestAPTManifestsValidAndMetadata(t *testing.T) {
	expectedChecksum := aptDockerfileChecksum(t)
	require.Equal(t, expectedChecksum, "sha256:85500570b0ba8fc30b707e3f54308c7668e79fff40f250f588225dbf6ff8bfdd",
		"apt-tools.Dockerfile changed; update APT manifest checksums and tool image metadata")

	expectedRoles := map[string][]string{
		"nmap_scan":          {"recon", "analyst", "exploit", "verifier"},
		"impacket_action":    {"analyst", "exploit", "verifier"},
		"bloodhound_collect": {"recon", "analyst", "exploit"},
		"certipy_action":     {"recon", "analyst", "exploit"},
		"kerbrute_enum":      {"recon", "analyst", "exploit"},
	}
	expectedApproval := map[string]string{
		"nmap_scan":          "recon",
		"impacket_action":    "credential_access",
		"bloodhound_collect": "ad_graph",
		"certipy_action":     "recon",
		"kerbrute_enum":      "kerberos_abuse",
	}
	expectedProtocols := map[string][]string{
		"nmap_scan":          {"tcp"},
		"impacket_action":    {"tcp"},
		"bloodhound_collect": {"tcp"},
		"certipy_action":     {"tcp"},
		"kerbrute_enum":      {"tcp", "udp"},
	}
	expectedCredentials := map[string]bool{
		"nmap_scan":          false,
		"impacket_action":    true,
		"bloodhound_collect": true,
		"certipy_action":     true,
		"kerbrute_enum":      false,
	}
	expectedLicense := map[string]string{
		"nmap_scan":          "Nmap Public Source License",
		"impacket_action":    "Apache-2.0 (modified)",
		"bloodhound_collect": "MIT",
		"certipy_action":     "MIT",
		"kerbrute_enum":      "Apache-2.0",
	}

	for _, name := range aptPresentManifests {
		t.Run(name, func(t *testing.T) {
			m, ok := Get(name)
			require.True(t, ok)
			require.NoError(t, Validate(m))
			require.Equal(t, "apt-internal", m.Pack)
			require.Equal(t, "apt", m.Class)
			require.Equal(t, aptImageRef, m.Image)
			require.Equal(t, "high", m.Risk)
			require.True(t, m.RequiresApproval)
			require.Equal(t, "gateway", m.NetworkMode)
			require.Equal(t, expectedChecksum, m.Checksum)
			require.Equal(t, expectedProtocols[name], m.GatewayProtocols)
			require.Equal(t, expectedLicense[name], m.License)
			require.NotEmpty(t, m.LicenseNote)
			require.NotContains(t, strings.ToLower(m.LicenseNote), "verify later")
			require.NotContains(t, strings.ToLower(m.LicenseNote), "placeholder")
			require.Equal(t, expectedApproval[name], m.ApprovalClass)
			require.Equal(t, aptExpectedAttackIDs[name], m.AttackTechniqueIDs)
			require.ElementsMatch(t, expectedRoles[name], m.AllowedRoles)
			require.Equal(t, expectedCredentials[name], m.UsesCredentials)
			require.GreaterOrEqual(t, m.TimeoutMaxS, 120)
			require.LessOrEqual(t, m.TimeoutMaxS, 300)
			require.Greater(t, m.MaxOutputBytes, 0)
			require.LessOrEqual(t, m.MaxOutputBytes, 1024*1024)
			require.NotNil(t, m.SandboxLimits)
			limits, err := EffectiveSandboxLimits(m)
			require.NoError(t, err)
			require.GreaterOrEqual(t, limits.PidsLimit, 32)
			require.LessOrEqual(t, limits.PidsLimit, 1024)
			require.GreaterOrEqual(t, limits.MemoryBytes, minSandboxMemoryBytes)
			require.LessOrEqual(t, limits.MemoryBytes, maxSandboxMemoryBytes)
			require.GreaterOrEqual(t, limits.NanoCPUs, minSandboxNanoCPUs)
			require.LessOrEqual(t, limits.NanoCPUs, maxSandboxNanoCPUs)
			require.NotEmpty(t, m.OutputParser)
			require.True(t, json.Valid(m.InputSchema))
			for _, badRole := range []string{"planner", "reporter", "supervisor"} {
				require.NotContains(t, m.AllowedRoles, badRole)
			}
			if !m.UsesCredentials {
				require.NotContains(t, string(m.InputSchema), "credential_ref")
			}
			// Every present APT manifest must resolve a valid effective policy
			// through ActionPolicyForManifest with schema-valid arguments.
			argsRaw := aptManifestArgs(t, name)
			argv, err := m.BuildArgs(argsRaw)
			require.NoError(t, err)
			require.NotEmpty(t, argv)
			require.Equal(t, m.Binary, argv[0])
			var argsObj map[string]any
			require.NoError(t, json.Unmarshal(argsRaw, &argsObj))
			ep, err := ActionPolicyForManifest(m, argsObj)
			require.NoError(t, err)
			require.True(t, ep.RequiresApproval)
			require.Equal(t, "high", ep.Risk)
			require.Equal(t, expectedApproval[name], ep.ApprovalClass)
		})
	}

	// Kerbrute stages its wordlist through the curated data catalog.
	kerbrute, ok := Get("kerbrute_enum")
	require.True(t, ok)
	require.Equal(t, []string{"wordlist_id"}, kerbrute.DataInputs)
	require.Contains(t, string(kerbrute.InputSchema), `"users-small"`)
	ds, ok := GetDataSet("users-small")
	require.True(t, ok)
	require.Greater(t, ds.MaxBytes, int64(0))

	// Impacket maps every action to the documented approval class.
	impacket, ok := Get("impacket_action")
	require.True(t, ok)
	for action, wantClass := range map[string]string{
		"secretsdump":  "credential_access",
		"GetNPUsers":   "credential_access",
		"GetUserSPNs":  "credential_access",
		"smbclient_ls": "auth_check",
		"wmiexec":      "remote_exec",
	} {
		ep, err := ActionPolicyForManifest(impacket, map[string]any{
			"action": action, "target": "10.0.0.5", "credential_ref": "cred-1",
		})
		require.NoError(t, err, action)
		require.Equal(t, wantClass, ep.ApprovalClass, action)
		require.Equal(t, action, ep.ActionKey)
		require.True(t, ep.RequiresApproval)
	}
}

func TestAPTSkippedManifestsDocumented(t *testing.T) {
	for _, skipped := range []string{"netexec_action", "evil_winrm_exec"} {
		_, ok := Get(skipped)
		require.False(t, ok, "unsupported tool %s must not have a manifest", skipped)
		reason, documented := APTSkippedManifests[skipped]
		require.True(t, documented, "skip reason for %s must be documented", skipped)
		require.NotEmpty(t, reason)
	}
	require.Contains(t, strings.ToLower(APTSkippedManifests["netexec_action"]), "--json")
	require.Contains(t, strings.ToLower(APTSkippedManifests["evil_winrm_exec"]), "non-interactive")

	names := map[string]bool{}
	for _, m := range List() {
		names[m.Name] = true
	}
	for _, skipped := range []string{"netexec_action", "evil_winrm_exec"} {
		require.False(t, names[skipped])
	}
	for _, present := range aptPresentManifests {
		require.True(t, names[present], "missing manifest %s", present)
	}
}

func TestAPTManifestUsesCredentialsSchemaValidation(t *testing.T) {
	for _, name := range []string{"impacket_action", "bloodhound_collect", "certipy_action"} {
		m, ok := Get(name)
		require.True(t, ok)
		m.UsesCredentials = true
		m.InputSchema = json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{"action":{"type":"string","enum":["secretsdump","GetNPUsers","GetUserSPNs","smbclient_ls","wmiexec","find"]},"target":{"type":"string"},"domain":{"type":"string"},"wordlist_id":{"type":"string","enum":["users-small"]},"collection":{"type":"string"},"zip":{"type":"boolean"},"vulnerable_only":{"type":"boolean"}},
			"required":["action"]
		}`)
		m.ActionClasses = map[string]string{"_default": "recon"}
		err := Validate(m)
		require.Error(t, err, name)
		require.Contains(t, strings.ToLower(err.Error()), "credential_ref")
	}
}

func TestNmapScanManifestAndBuildArgs(t *testing.T) {
	m, ok := Get("nmap_scan")
	require.True(t, ok)

	argv, err := m.BuildArgs(json.RawMessage(`{"targets":["10.0.0.5","192.168.1.0/24"],"ports":"22,80-81","service_detect":true,"scripts_ids":["http-title","ssl-cert"]}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/bin/nmap", "-n", "-Pn", "-sT", "--reason", "-T3", "--max-retries", "2", "--host-timeout", "30s",
		"-oX", "-", "-sV", "--version-light",
		"--script", "http-title,ssl-cert", "-p", "22,80-81", "--", "10.0.0.5", "192.168.1.0/24",
	}, argv)

	argv, err = m.BuildArgs(json.RawMessage(`{"targets":["10.0.0.5"],"ports":"445"}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/bin/nmap", "-n", "-Pn", "-sT", "--reason", "-T3", "--max-retries", "2", "--host-timeout", "30s",
		"-oX", "-", "-p", "445", "--", "10.0.0.5",
	}, argv)
	require.NotContains(t, argv, "-sV")
	require.NotContains(t, argv, "--script")
	require.NotContains(t, argv, "-sS")
	require.NotContains(t, argv, "-O")
	require.NotContains(t, argv, "--script-args")
	require.NotContains(t, argv, "-iL")
	require.NotContains(t, argv, "-oN")

	argv, err = m.BuildArgs(json.RawMessage(`{"targets":["dc01.corp.example"],"ports":"445,88","scripts_ids":["smb2-security-mode","krb5-enum-users"],"timing":4,"max_rate":100}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/bin/nmap", "-n", "-Pn", "-sT", "--reason", "-T4", "--max-retries", "2", "--host-timeout", "30s",
		"-oX", "-", "--script", "smb2-security-mode,krb5-enum-users", "-p", "445,88", "--max-rate", "100", "--", "dc01.corp.example",
	}, argv)

	expectedScripts := []string{
		"http-title", "http-headers", "smb-os-discovery", "smb-security-mode",
		"smb2-security-mode", "ldap-rootdse", "ssl-cert", "krb5-enum-users",
	}
	var schema struct {
		Properties map[string]struct {
			Items struct {
				Enum []string `json:"enum"`
			} `json:"items"`
		} `json:"properties"`
	}
	require.NoError(t, json.Unmarshal(m.InputSchema, &schema))
	require.Equal(t, expectedScripts, schema.Properties["scripts_ids"].Items.Enum)
	require.Len(t, aptNmapScripts, len(expectedScripts))
	for _, script := range expectedScripts {
		require.True(t, aptNmapScripts[script], "builder must allow %s", script)
	}
	dockerfile, err := os.ReadFile(filepath.Join("..", "..", "docker", "apt-tools.Dockerfile"))
	require.NoError(t, err)
	var allowlist []string
	for _, line := range strings.Split(string(dockerfile), "\n") {
		if !strings.Contains(line, "/opt/rt-nse/allowlist.json") || !strings.Contains(line, "[") {
			continue
		}
		start := strings.Index(line, "[")
		end := strings.LastIndex(line, "]")
		require.NotEqual(t, -1, start)
		require.NotEqual(t, -1, end)
		require.NoError(t, json.Unmarshal([]byte(line[start:end+1]), &allowlist))
	}
	require.Equal(t, expectedScripts, allowlist)

	bad := []string{
		`{}`,
		`{"targets":[],"ports":"80"}`,
		`{"targets":["10.0.0.5"],"ports":"80","unknown":true}`,
		`{"targets":["10.0.0.5"],"ports":"80","sS":true}`,
		`{"targets":["127.0.0.1"],"ports":"80"}`,
		`{"targets":["169.254.169.254"],"ports":"80"}`,
		`{"targets":["10.0.0.1/24"],"ports":"80"}`,
		`{"targets":["-sS"],"ports":"80"}`,
		`{"targets":["-10.0.0.5"],"ports":"80"}`,
		`{"targets":["10.0.0.5;id"],"ports":"80"}`,
		`{"targets":["10.0.0.5\n"],"ports":"80"}`,
		`{"targets":["10.0.0.5"],"ports":"-80"}`,
		`{"targets":["10.0.0.5"],"ports":"80;id"}`,
		`{"targets":["10.0.0.5"],"ports":"80 443"}`,
		`{"targets":["10.0.0.5"],"ports":"../../etc/passwd"}`,
		`{"targets":["10.0.0.5"],"ports":"1-65535"}`,
		`{"targets":["10.0.0.5"],"ports":"80","service_detect":"yes"}`,
		`{"targets":["10.0.0.5"],"ports":"80","scripts_ids":["vulners"]}`,
		`{"targets":["10.0.0.5"],"ports":"80","scripts_ids":["http-title","http-title"]}`,
		`{"targets":["10.0.0.5"],"ports":"80","scripts_ids":["http-title","http-headers","smb-os-discovery","smb-security-mode","smb2-security-mode","ldap-rootdse","ssl-cert","krb5-enum-users","http-title"]}`,
		`{"targets":["10.0.0.5"],"ports":"80","scripts_ids":"http-title"}`,
		`{"targets":["10.0.0.5"],"ports":"80","timing":1}`,
		`{"targets":["10.0.0.5"],"ports":"80","timing":5}`,
		`{"targets":["10.0.0.5"],"ports":"80","max_rate":0}`,
		`{"targets":["10.0.0.5"],"ports":"80","max_rate":301}`,
		`{"targets":["10.0.0.5"],"ports":"80","top_ports":100}`,
		`{"targets":["10.0.0.5"],"top_ports":100}`,
		`{"targets":["10.0.0.5"]}`,
		`{"targets":["10.0.0.5","10.0.0.6","10.0.0.7","10.0.0.8","10.0.0.9","10.0.0.10","10.0.0.11","10.0.0.12","10.0.0.13","10.0.0.14","10.0.0.15","10.0.0.16","10.0.0.17","10.0.0.18","10.0.0.19","10.0.0.20","10.0.0.21"],"ports":"80"}`,
	}
	for _, raw := range bad {
		_, err := m.BuildArgs(json.RawMessage(raw))
		require.Error(t, err, raw)
	}
}

func TestBuildNmapArgsAllowlist(t *testing.T) {
	m, ok := Get("nmap_scan")
	require.True(t, ok)

	argv, err := BuildArgs(m, map[string]any{
		"targets":        []any{"10.10.0.5", "dc01.corp.example", "10.10.0.0/24"},
		"ports":          "88,389,445,3389",
		"service_detect": true,
		"scripts_ids":    []any{"ldap-rootdse", "smb-security-mode"},
		"timing":         3,
		"max_rate":       100,
	})
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/bin/nmap", "-n", "-Pn", "-sT", "--reason", "-T3", "--max-retries", "2", "--host-timeout", "30s", "-oX", "-",
		"-sV", "--version-light", "--script", "ldap-rootdse,smb-security-mode",
		"-p", "88,389,445,3389", "--max-rate", "100", "--",
		"10.10.0.5", "dc01.corp.example", "10.10.0.0/24",
	}, argv)
	for _, forbidden := range []string{"-sS", "-sA", "-sn", "-O", "--osscan-guess", "--script-args", "-iL", "-iR", "-oN", "-oG", "--privileged"} {
		require.NotContains(t, argv, forbidden)
	}

	bad := []map[string]any{
		{"targets": []any{"10.10.0.5"}, "scripts_ids": []any{"evil-script"}},
		{"targets": []any{"10.10.0.5"}, "ports": "-p-; rm -rf /"},
		{"targets": []any{}},
		{"targets": []any{"10.10.0.5"}, "top_ports": 100},
		{"targets": []any{"10.10.0.5"}, "ports": "80", "top_ports": 100},
		{"targets": []any{"-sS"}, "ports": "80"},
		{"targets": []any{"10.10.0.5\x00"}, "ports": "80"},
		{"targets": []any{"10.10.0.5\n"}, "ports": "80"},
		{"targets": []any{"10.10.0.5;id"}, "ports": "80"},
		{"targets": []any{"10.10.0.5"}, "ports": "0"},
		{"targets": []any{"10.10.0.5"}, "ports": "443-80"},
		{"targets": []any{"10.10.0.5"}, "ports": strings.Repeat("1,", 300) + "1"},
		{"targets": []any{"10.10.0.5"}, "ports": "80", "timing": 1},
		{"targets": []any{"10.10.0.5"}, "ports": "80", "timing": 5},
		{"targets": []any{"10.10.0.5"}, "ports": "80", "max_rate": 0},
		{"targets": []any{"10.10.0.5"}, "ports": "80", "max_rate": 301},
		{"targets": []any{"10.10.0.5"}, "ports": "80", "scripts_ids": []any{
			"http-title", "http-headers", "smb-os-discovery", "smb-security-mode",
			"smb2-security-mode", "ldap-rootdse", "ssl-cert", "krb5-enum-users", "http-title",
		}},
		{"targets": []any{"10.10.0.5"}, "ports": "80", "script-args": "x"},
	}
	for _, args := range bad {
		_, err := BuildArgs(m, args)
		require.Error(t, err, "%v", args)
	}

	// Gateway mode needs exact ports; top_ports cannot be scope-authorized.
	_, err = BuildArgs(m, map[string]any{"targets": []any{"10.10.0.5"}, "top_ports": 100})
	require.ErrorIs(t, err, ErrGatewayPortsRequired)
	_, err = BuildArgs(m, map[string]any{"targets": []any{"10.10.0.5"}})
	require.ErrorIs(t, err, ErrGatewayPortsRequired)

	// The gateway validator is 32 expanded ports even though the schema
	// superset allows longer lists; reject at the builder boundary.
	thirtyThree := make([]string, 0, 33)
	for i := 1; i <= 33; i++ {
		thirtyThree = append(thirtyThree, strconv.Itoa(i))
	}
	_, err = BuildArgs(m, map[string]any{"targets": []any{"10.10.0.5"}, "ports": strings.Join(thirtyThree, ",")})
	require.Error(t, err)
	require.ErrorContains(t, err, "32")

	// 32 four-digit ports is 159 chars: within the schema superset and the
	// expanded-port count, but over the gateway 128-character bound.
	widePorts := make([]string, 0, 32)
	for i := 0; i < 32; i++ {
		widePorts = append(widePorts, strconv.Itoa(1000+i))
	}
	wide := strings.Join(widePorts, ",")
	require.Len(t, wide, 159)
	_, err = BuildArgs(m, map[string]any{"targets": []any{"10.10.0.5"}, "ports": wide})
	require.Error(t, err)
	require.ErrorContains(t, err, "128")
}

func TestNmapManifestSupersetMetadata(t *testing.T) {
	m, ok := Get("nmap_scan")
	require.True(t, ok)
	require.NoError(t, Validate(m))
	require.Equal(t, "apt-internal", m.Pack)
	require.Equal(t, "apt", m.Class)
	require.Equal(t, "rt-tools-apt:local", m.Image)
	require.Equal(t, "high", m.Risk)
	require.Equal(t, "recon", m.ApprovalClass)
	require.Equal(t, map[string]string{"_default": "recon"}, m.ActionClasses)
	require.Equal(t, "gateway", m.NetworkMode)
	require.Equal(t, []string{"tcp"}, m.GatewayProtocols)
	require.True(t, m.RequiresApproval)
	require.Equal(t, []string{"recon", "analyst", "exploit", "verifier"}, m.AllowedRoles)
	require.Equal(t, 300, m.TimeoutMaxS)
	require.Equal(t, 1048576, m.MaxOutputBytes)
	require.False(t, m.UsesCredentials)
	require.Equal(t, []string{"l3_gateway"}, m.RequiresCapabilities)
	require.Empty(t, m.SecretExtractors)
	require.Equal(t, "Nmap Public Source License", m.License)
	require.Equal(t, "Internal-only; NPSL; image not redistributed by default; license at /opt/rt/licenses/nmap", m.LicenseNote)
	require.NotNil(t, m.SandboxLimits)
	require.Equal(t, 256, m.SandboxLimits.PidsLimit)

	// The manifest is edited in place: exactly one nmap_scan entry, canonical
	// image, no duplicate/renamed manifest.
	count := 0
	for _, candidate := range List() {
		if candidate.Name == m.Name {
			count++
			require.Equal(t, "rt-tools-apt:local", candidate.Image)
		}
	}
	require.Equal(t, 1, count, "nmap_scan must exist exactly once (M6 file edited in place)")

	// The superset schema accepts the documented ranges.
	schema, err := compileInputSchema(m.InputSchema)
	require.NoError(t, err)
	require.NoError(t, schema.Validate(map[string]any{
		"targets":        []any{"10.0.0.5", "dc01.corp.example", "10.0.0.0/24"},
		"ports":          "88,389,445,3389",
		"service_detect": true,
		"scripts_ids":    []any{"http-title", "http-headers", "smb-os-discovery", "smb-security-mode", "smb2-security-mode", "ldap-rootdse", "ssl-cert", "krb5-enum-users"},
		"top_ports":      1000,
		"timing":         4,
		"max_rate":       300,
	}))
	for _, invalid := range []map[string]any{
		{"targets": []any{"-sS"}},
		{"targets": []any{"10.0.0.5"}, "ports": strings.Repeat("1", 513)},
		{"targets": []any{"10.0.0.5"}, "scripts_ids": []any{"http-title", "http-headers", "smb-os-discovery", "smb-security-mode", "smb2-security-mode", "ldap-rootdse", "ssl-cert", "krb5-enum-users", "http-title"}},
		{"targets": []any{"10.0.0.5"}, "top_ports": 0},
		{"targets": []any{"10.0.0.5"}, "top_ports": 1001},
		{"targets": []any{"10.0.0.5"}, "timing": 1},
		{"targets": []any{"10.0.0.5"}, "timing": 5},
		{"targets": []any{"10.0.0.5"}, "max_rate": 0},
		{"targets": []any{"10.0.0.5"}, "max_rate": 301},
		{"targets": []any{"10.0.0.5"}, "unknown": true},
	} {
		require.Error(t, schema.Validate(invalid), "%v", invalid)
	}

	// The schema has no action property and resolves through _default.
	resolved, err := ActionPolicyForManifest(m, map[string]any{"targets": []any{"10.0.0.5"}, "ports": "445"})
	require.NoError(t, err)
	require.Equal(t, "_default", resolved.ActionKey)
	require.Equal(t, "recon", resolved.ActionClass)
	require.Equal(t, "recon", resolved.ApprovalClass)
	require.True(t, resolved.RequiresApproval)
	require.Equal(t, "gateway", resolved.NetworkMode)
}

func TestImpacketActionManifestAndBuildArgs(t *testing.T) {
	m, ok := Get("impacket_action")
	require.True(t, ok)
	require.NotContains(t, string(m.InputSchema), "wordlist_id")
	require.Empty(t, m.DataInputs)
	secretTarget := "{{RT_CRED_DOMAIN}}/{{RT_CRED_USER}}:{{RT_CRED_PASSWORD}}"

	cases := []struct {
		name string
		args string
		want []string
	}{
		{
			"secretsdump",
			`{"action":"secretsdump","target":"10.0.0.5","credential_ref":"cred-1"}`,
			[]string{"/usr/local/bin/impacket-secretsdump", "-dc-ip", "10.0.0.5", secretTarget + "@10.0.0.5"},
		},
		{
			"secretsdump just_dc",
			`{"action":"secretsdump","target":"10.0.0.5","credential_ref":"cred-1","just_dc":true}`,
			[]string{"/usr/local/bin/impacket-secretsdump", "-dc-ip", "10.0.0.5", "-just-dc", secretTarget + "@10.0.0.5"},
		},
		{
			"GetNPUsers cred",
			`{"action":"GetNPUsers","target":"10.0.0.5","credential_ref":"cred-1"}`,
			[]string{"/usr/local/bin/impacket-GetNPUsers", "-request", "-dc-ip", "10.0.0.5", secretTarget},
		},
		{
			"GetUserSPNs",
			`{"action":"GetUserSPNs","target":"10.0.0.5","credential_ref":"cred-1"}`,
			[]string{"/usr/local/bin/impacket-GetUserSPNs", "-request", "-dc-ip", "10.0.0.5", secretTarget},
		},
		{
			"smbclient_ls",
			`{"action":"smbclient_ls","target":"10.0.0.5","credential_ref":"cred-1","share":"IPC$"}`,
			[]string{"/usr/local/bin/impacket-smbclient", "-inputfile", "/work/input/smbclient-ls.txt", secretTarget + "@10.0.0.5"},
		},
		{
			"smbclient_ls default share",
			`{"action":"smbclient_ls","target":"10.0.0.5","credential_ref":"cred-1"}`,
			[]string{"/usr/local/bin/impacket-smbclient", "-inputfile", "/work/input/smbclient-ls.txt", secretTarget + "@10.0.0.5"},
		},
		{
			"wmiexec",
			`{"action":"wmiexec","target":"10.0.0.5","credential_ref":"cred-1","command":"whoami /all"}`,
			[]string{"/usr/local/bin/impacket-wmiexec", secretTarget + "@10.0.0.5", "whoami /all"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			argv, err := m.BuildArgs(json.RawMessage(tc.args))
			require.NoError(t, err)
			require.Equal(t, tc.want, argv)
			for _, forbidden := range []string{"psexec", "smbexec", "atexec", "dcomexec", "ntlmrelayx", "-hashes", "-sam", "-outputfile", "-inputfile", "/etc/passwd"} {
				if tc.name == "smbclient_ls" || tc.name == "smbclient_ls default share" {
					if forbidden == "-inputfile" {
						continue
					}
				}
				for _, arg := range argv {
					require.False(t, strings.Contains(strings.ToLower(arg), strings.ToLower(forbidden)), "forbidden %q in %v", forbidden, argv)
				}
			}
			require.NoError(t, ValidateCredentialPlaceholders(argv))
		})
	}

	bad := []string{
		`{}`,
		`{"action":"unknown","target":"10.0.0.5","credential_ref":"c"}`,
		`{"action":"secretsdump","target":"dc01.corp.example","credential_ref":"c"}`,
		`{"action":"secretsdump","target":"10.0.0.0/24","credential_ref":"c"}`,
		`{"action":"secretsdump","target":"127.0.0.1","credential_ref":"c"}`,
		`{"action":"secretsdump","target":"169.254.169.254","credential_ref":"c"}`,
		`{"action":"secretsdump","target":"10.0.0.5"}`,
		`{"action":"secretsdump","target":"10.0.0.5","credential_ref":"c","wordlist_id":"users-small"}`,
		`{"action":"secretsdump","target":"10.0.0.5","credential_ref":"c","command":"whoami"}`,
		`{"action":"secretsdump","target":"10.0.0.5","credential_ref":"c","just_dc":false,"share":"IPC$"}`,
		`{"action":"secretsdump","target":"10.0.0.5","credential_ref":"../etc/passwd"}`,
		`{"action":"secretsdump","target":"10.0.0.5;id","credential_ref":"c"}`,
		`{"action":"secretsdump","target":"10.0.0.5\n","credential_ref":"c"}`,
		`{"action":"secretsdump","target":"-10.0.0.5","credential_ref":"c"}`,
		`{"action":"GetNPUsers","target":"10.0.0.5"}`,
		`{"action":"GetNPUsers","target":"10.0.0.5","wordlist_id":"users-small"}`,
		`{"action":"GetNPUsers","target":"10.0.0.5","credential_ref":"c","wordlist_id":"users-small"}`,
		`{"action":"GetNPUsers","target":"10.0.0.5","credential_ref":"c","share":"IPC$"}`,
		`{"action":"GetNPUsers","target":"10.0.0.5","credential_ref":"c","just_dc":false}`,
		`{"action":"GetUserSPNs","target":"10.0.0.5"}`,
		`{"action":"GetUserSPNs","target":"10.0.0.5","credential_ref":"c","wordlist_id":"users-small"}`,
		`{"action":"smbclient_ls","target":"10.0.0.5"}`,
		`{"action":"smbclient_ls","target":"10.0.0.5","credential_ref":"c","share":"../IPC$"}`,
		`{"action":"smbclient_ls","target":"10.0.0.5","credential_ref":"c","share":"bad;share"}`,
		`{"action":"smbclient_ls","target":"10.0.0.5","credential_ref":"c","share":"bad\nshare"}`,
		`{"action":"smbclient_ls","target":"10.0.0.5","credential_ref":"c","command":"whoami"}`,
		`{"action":"wmiexec","target":"10.0.0.5","credential_ref":"c"}`,
		`{"action":"wmiexec","target":"10.0.0.5","credential_ref":"c","command":""}`,
		`{"action":"wmiexec","target":"10.0.0.5","credential_ref":"c","command":"-flag"}`,
		`{"action":"wmiexec","target":"10.0.0.5","credential_ref":"c","command":"  -flag"}`,
		`{"action":"wmiexec","target":"10.0.0.5","credential_ref":"c","command":"whoami\nid"}`,
		`{"action":"wmiexec","target":"10.0.0.5","credential_ref":"c","command":"whoami\x00id"}`,
		`{"action":"wmiexec","target":"10.0.0.5","credential_ref":"c","command":"whoami\x1b[31m"}`,
		`{"action":"wmiexec","target":"10.0.0.5","credential_ref":"c","command":"` + strings.Repeat("a", 2049) + `"}`,
		`{"action":"wmiexec","target":"10.0.0.5","credential_ref":"c","command":"whoami","share":"IPC$"}`,
		`{"action":"secretsdump","target":"10.0.0.5","credential_ref":"c","just_dc":true,"unknown":1}`,
		`{"action":"GetUserSPNs","target":"10.0.0.5","credential_ref":"c","just_dc":true}`,
	}
	for _, raw := range bad {
		_, err := m.BuildArgs(json.RawMessage(raw))
		require.Error(t, err, raw)
	}
}

func TestBloodHoundCollectManifestAndBuildArgs(t *testing.T) {
	m, ok := Get("bloodhound_collect")
	require.True(t, ok)

	argv, err := m.BuildArgs(json.RawMessage(`{"domain":"corp.example","credential_ref":"cred-1"}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/local/bin/bloodhound-collect", "-d", "corp.example",
		"-u", "{{RT_CRED_USER}}", "-p", "{{RT_CRED_PASSWORD}}",
		"-c", "Default", "-op", "/work/out/bh",
	}, argv)

	argv, err = m.BuildArgs(json.RawMessage(`{"domain":"corp.example","dc":"dc01.corp.example","credential_ref":"cred-1","collection":"all","zip":true}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/local/bin/bloodhound-collect", "-d", "corp.example",
		"-u", "{{RT_CRED_USER}}", "-p", "{{RT_CRED_PASSWORD}}",
		"-c", "All", "-op", "/work/out/bh", "-dc", "dc01.corp.example", "--zip",
	}, argv)

	bad := []string{
		`{"domain":"corp.example"}`,
		`{"domain":"corp.example","credential_ref":""}`,
		`{"domain":"corp.example","credential_ref":"../cred"}`,
		`{"domain":"bad domain","credential_ref":"c"}`,
		`{"domain":"localhost","credential_ref":"c"}`,
		`{"domain":"corp.example","credential_ref":"c","dc":"10.0.0.5"}`,
		`{"domain":"corp.example","credential_ref":"c","dc":"dc;id"}`,
		`{"domain":"corp.example","credential_ref":"c","collection":"everything"}`,
		`{"domain":"corp.example","credential_ref":"c","collection":"Default"}`,
		`{"domain":"corp.example","credential_ref":"c","zip":"yes"}`,
		`{"domain":"corp.example","credential_ref":"c","unknown":true}`,
		`{"domain":"corp.example\n","credential_ref":"c"}`,
	}
	for _, raw := range bad {
		_, err := m.BuildArgs(json.RawMessage(raw))
		require.Error(t, err, raw)
	}
}

func TestCertipyActionManifestAndBuildArgs(t *testing.T) {
	m, ok := Get("certipy_action")
	require.True(t, ok)

	argv, err := m.BuildArgs(json.RawMessage(`{"action":"find","target":"dc01.corp.example","credential_ref":"cred-1"}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/opt/venv/bin/certipy", "find",
		"-target", "dc01.corp.example",
		"-u", "{{RT_CRED_USER}}@{{RT_CRED_DOMAIN}}",
		"-p", "{{RT_CRED_PASSWORD}}",
		"-stdout", "-json",
		"-output", "/work/out/certipy",
	}, argv)

	argv, err = m.BuildArgs(json.RawMessage(`{"action":"find","target":"10.0.0.5","credential_ref":"cred-1","vulnerable_only":true}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/opt/venv/bin/certipy", "find",
		"-target", "10.0.0.5",
		"-u", "{{RT_CRED_USER}}@{{RT_CRED_DOMAIN}}",
		"-p", "{{RT_CRED_PASSWORD}}",
		"-stdout", "-json",
		"-output", "/work/out/certipy",
		"-vulnerable",
	}, argv)
	for _, forbidden := range []string{"req", "-pfx", "-ccache", "-key", "KRB5CCNAME", "-ca", "-template"} {
		for _, arg := range argv {
			require.NotEqual(t, forbidden, arg)
		}
	}

	bad := []string{
		`{"action":"req","target":"dc01.corp.example","credential_ref":"c"}`,
		`{"action":"find","target":"dc01.corp.example"}`,
		`{"action":"find","target":"dc01.corp.example","credential_ref":"../cred"}`,
		`{"action":"find","target":"127.0.0.1","credential_ref":"c"}`,
		`{"action":"find","target":"169.254.169.254","credential_ref":"c"}`,
		`{"action":"find","target":"dc01.corp.example;id","credential_ref":"c"}`,
		`{"action":"find","target":"dc01.corp.example","credential_ref":"c","vulnerable_only":"yes"}`,
		`{"action":"find","target":"dc01.corp.example","credential_ref":"c","pfx":true}`,
		`{"action":"find","target":"dc01.corp.example","credential_ref":"c","ccache":"x"}`,
		`{"action":"find","target":"dc01.corp.example\n","credential_ref":"c"}`,
		`{"action":"find","target":"-dc01.corp.example","credential_ref":"c"}`,
	}
	for _, raw := range bad {
		_, err := m.BuildArgs(json.RawMessage(raw))
		require.Error(t, err, raw)
	}
}

func TestKerbruteEnumManifestAndBuildArgs(t *testing.T) {
	m, ok := Get("kerbrute_enum")
	require.True(t, ok)

	argv, err := m.BuildArgs(json.RawMessage(`{"action":"userenum","domain":"corp.example","dc":"10.0.0.5","wordlist_id":"users-small"}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/local/bin/kerbrute", "userenum",
		"--domain", "corp.example",
		"--dc", "10.0.0.5",
		"--threads", "1", "--delay", "1000",
		"/work/data/users-small",
	}, argv)

	argv, err = m.BuildArgs(json.RawMessage(`{"action":"userenum","domain":"corp.example","wordlist_id":"users-small"}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/local/bin/kerbrute", "userenum",
		"--domain", "corp.example",
		"--threads", "1", "--delay", "1000",
		"/work/data/users-small",
	}, argv)
	require.NotContains(t, argv, "--dc")
	require.NotContains(t, argv, "passwordspray")
	require.NotContains(t, argv, "-u")
	require.NotContains(t, argv, "-p")

	bad := []string{
		`{}`,
		`{"action":"passwordspray","domain":"corp.example","wordlist_id":"users-small"}`,
		`{"action":"userenum","domain":"corp.example"}`,
		`{"action":"userenum","domain":"corp.example","wordlist_id":"passwords-small"}`,
		`{"action":"userenum","domain":"corp.example","wordlist_id":"../users-small"}`,
		`{"action":"userenum","domain":"bad domain","wordlist_id":"users-small"}`,
		`{"action":"userenum","domain":"corp.example","dc":"127.0.0.1","wordlist_id":"users-small"}`,
		`{"action":"userenum","domain":"corp.example","dc":"bad dc","wordlist_id":"users-small"}`,
		`{"action":"userenum","domain":"corp.example","wordlist_id":"users-small","dc":"-x"}`,
		`{"action":"userenum","domain":"corp.example\n","wordlist_id":"users-small"}`,
		`{"action":"userenum","domain":"corp.example","wordlist_id":"users-small","unknown":true}`,
	}
	for _, raw := range bad {
		_, err := m.BuildArgs(json.RawMessage(raw))
		require.Error(t, err, raw)
	}
}

func TestAPTUsesCredentialsRequiresUnconditionalCredentialRef(t *testing.T) {
	props := `"properties":{"credential_ref":{"type":"string"},"other":{"type":"string"}},"additionalProperties":false`
	cases := []struct {
		name    string
		schema  string
		wantErr bool
	}{
		{
			name:    "conditional if/then is not unconditional",
			schema:  `{"type":"object",` + props + `,"required":["other"],"if":{"properties":{"other":{"const":"x"}}},"then":{"required":["credential_ref"]}}`,
			wantErr: true,
		},
		{
			name:    "anyOf single branch requiring is insufficient",
			schema:  `{"type":"object",` + props + `,"required":["other"],"anyOf":[{"required":["credential_ref"]},{"required":["other"]}]}`,
			wantErr: true,
		},
		{
			name:    "oneOf single branch requiring is insufficient",
			schema:  `{"type":"object",` + props + `,"required":["other"],"oneOf":[{"required":["credential_ref"]},{"required":["other"]}]}`,
			wantErr: true,
		},
		{
			name:    "anyOf all branches requiring is accepted",
			schema:  `{"type":"object",` + props + `,"required":["other"],"anyOf":[{"required":["credential_ref"]},{"required":["credential_ref","other"]}]}`,
			wantErr: false,
		},
		{
			name:    "allOf branch requiring is accepted",
			schema:  `{"type":"object",` + props + `,"required":["other"],"allOf":[{"required":["credential_ref"]}]}`,
			wantErr: false,
		},
		{
			name:    "top-level required is accepted",
			schema:  `{"type":"object",` + props + `,"required":["credential_ref"]}`,
			wantErr: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newPackValidManifest(t, "apt-internal")
			m.UsesCredentials = true
			m.ActionClasses = nil
			m.InputSchema = json.RawMessage(tc.schema)
			err := Validate(m)
			if tc.wantErr {
				require.Error(t, err)
				require.Contains(t, strings.ToLower(err.Error()), "credential_ref")
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestBloodHoundManifestSchemaRejectsIPDomainAndDC(t *testing.T) {
	m, ok := Get("bloodhound_collect")
	require.True(t, ok)
	require.Equal(t, "/usr/local/bin/bloodhound-collect", m.Binary)
	schema, err := compileInputSchema(m.InputSchema)
	require.NoError(t, err)

	valid := map[string]any{"domain": "corp.example", "credential_ref": "cred-1", "dc": "dc01.corp.example"}
	require.NoError(t, schema.Validate(valid))
	for _, tc := range []map[string]any{
		{"domain": "corp.example", "credential_ref": "cred-1", "dc": "10.0.0.5"},
		{"domain": "corp.example", "credential_ref": "cred-1", "dc": "dc01.123"},
		{"domain": "10.0.0.5", "credential_ref": "cred-1"},
		{"domain": "localhost", "credential_ref": "cred-1"},
	} {
		require.Error(t, schema.Validate(tc), "%v", tc)
	}
}

func TestAPTDockerWrappersSourceInvariants(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join("..", "..", "docker", name))
		require.NoError(t, err)
		return string(data)
	}
	bloodhound := read("bloodhound-collect.py")
	for _, want := range []string{
		`REAL_BINARY = "/opt/venv/bin/bloodhound-python"`,
		`PREFIX = "/work/out/bh"`,
		`OUTPUT_FILE_RE = re.compile`,
		`zipfile.ZipFile`,
		`os.replace`,
		`arg == "--zip"`,
		`subprocess.run([REAL_BINARY] + real_args)`,
	} {
		require.Contains(t, bloodhound, want)
	}
	certipy := read("certipy-wrapper.py")
	for _, want := range []string{
		`REAL_BINARY = "/opt/venv/bin/certipy-real"`,
		`FIXED_OUTPUT = "/work/out/certipy"`,
		`RELATIVE_OUTPUT = "certipy"`,
		`cwd = OUT_DIR`,
		`subprocess.run([REAL_BINARY] + real_args, cwd=cwd)`,
	} {
		require.Contains(t, certipy, want)
	}
	for name, source := range map[string]string{"bloodhound": bloodhound, "certipy": certipy} {
		for _, forbidden := range []string{"shell=True", "os.system", "eval(", "exec("} {
			require.NotContains(t, source, forbidden, "%s wrapper must not use shell interpolation", name)
		}
	}
}

func TestAPTPolicyApprovalAndRolesMatrix(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	engagement := domain.Engagement{
		ID: "eng-apt", Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
	}
	riskPolicy := domain.EngagementPolicy{ApprovalMode: domain.ApprovalModeRiskBased}
	strictPolicy := domain.EngagementPolicy{ApprovalMode: domain.ApprovalModeStrict}

	for _, name := range aptPresentManifests {
		m, ok := Get(name)
		require.True(t, ok)
		argsRaw := aptManifestArgs(t, name)
		var argsObj map[string]any
		require.NoError(t, json.Unmarshal(argsRaw, &argsObj))
		ep, err := ActionPolicyForManifest(m, argsObj)
		require.NoError(t, err)
		meta := policy.ToolMeta{
			Name: m.Name, Risk: ep.Risk, Pack: m.Pack, Class: policy.ToolClass(ep.Class),
			RequiresApproval: ep.RequiresApproval, NetworkMode: ep.NetworkMode,
			ApprovalClass: ep.ApprovalClass, ActionKey: ep.ActionKey,
		}
		for _, pol := range []domain.EngagementPolicy{riskPolicy, strictPolicy} {
			got := policy.Evaluate(engagement, pol, meta, now)
			require.Equal(t, policy.DecisionRequireApproval, got.Kind, "%s %+v", name, pol)
		}
		// Pack allowlist denial always wins.
		denyPolicy := riskPolicy
		denyPolicy.AllowedPacksTools = []string{"web-mvp"}
		got := policy.Evaluate(engagement, denyPolicy, meta, now)
		require.Equal(t, policy.DecisionDeny, got.Kind, name)
		require.Contains(t, got.Reason, "not in allowed")

		// Explicit allowlisting the tool still requires approval for APT/high risk.
		allowPolicy := riskPolicy
		allowPolicy.AllowedPacksTools = []string{"apt-internal"}
		got = policy.Evaluate(engagement, allowPolicy, meta, now)
		require.Equal(t, policy.DecisionRequireApproval, got.Kind, name)

		for _, role := range []string{"planner", "reporter", "supervisor"} {
			require.NotContains(t, m.AllowedRoles, role, "%s must deny role %s", name, role)
		}
	}

	// l3 gateway enablement is enforced at execution time; manifests must all
	// declare explicit gateway mode/protocols so the check is reachable.
	for _, name := range aptPresentManifests {
		m, ok := Get(name)
		require.True(t, ok)
		require.Equal(t, "gateway", m.NetworkMode)
		require.NotEmpty(t, m.GatewayProtocols)
		for _, p := range m.GatewayProtocols {
			require.Contains(t, []string{"tcp", "udp"}, p)
		}
	}
}
