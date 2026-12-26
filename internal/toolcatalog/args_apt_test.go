package toolcatalog

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
)

var aptPresentManifests = []string{
	"nmap_scan",
	"netexec_action",
	"impacket_action",
	"bloodhound_collect",
	"certipy_action",
	"kerbrute_enum",
	"winrm_powershell",
}

var aptExpectedAttackIDs = map[string][]string{
	"nmap_scan":          {"T1046", "T1595"},
	"netexec_action":     {"T1087.002", "T1021.002", "T1135"},
	"impacket_action":    {"T1003.006", "T1558.003", "T1021.002", "T1047"},
	"bloodhound_collect": {"T1087.002", "T1069.002", "T1018", "T1482"},
	"certipy_action":     {"T1649"},
	"kerbrute_enum":      {"T1087.002"},
	"winrm_powershell":   {"T1021.006", "T1059.001"},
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
	case "netexec_action":
		return json.RawMessage(`{"protocol":"smb","targets":["10.0.0.5"],"action":"enum_shares"}`)
	case "impacket_action":
		return json.RawMessage(`{"action":"secretsdump","target":"10.0.0.5","credential_ref":"cred-1"}`)
	case "bloodhound_collect":
		return json.RawMessage(`{"domain":"corp.example","credential_ref":"cred-1"}`)
	case "certipy_action":
		return json.RawMessage(`{"action":"find","target":"10.20.30.40","credential_ref":"cred-1"}`)
	case "kerbrute_enum":
		return json.RawMessage(`{"action":"userenum","domain":"corp.example","dc":"10.0.0.5","wordlist_id":"users-small"}`)
	case "winrm_powershell":
		return json.RawMessage(`{"target":"10.0.0.5","credential_ref":"cred-1","script":"whoami"}`)
	default:
		t.Fatalf("unexpected manifest %s", name)
		return nil
	}
}

func TestAPTManifestsValidAndMetadata(t *testing.T) {
	expectedChecksum := aptDockerfileChecksum(t)
	require.Equal(t, expectedChecksum, "sha256:fd16b63f23e7ad6cd09bb875ae836436c83b15caffebf71f9dd1a859beeae7f7",
		"apt-tools.Dockerfile changed; update APT manifest checksums and tool image metadata")

	expectedRoles := map[string][]string{
		"nmap_scan":          {"recon", "analyst", "exploit", "verifier"},
		"netexec_action":     {"recon", "analyst", "exploit"},
		"impacket_action":    {"analyst", "exploit", "verifier"},
		"bloodhound_collect": {"recon", "analyst", "exploit"},
		"certipy_action":     {"recon", "analyst", "exploit"},
		"kerbrute_enum":      {"recon", "analyst", "exploit"},
		"winrm_powershell":   {"recon", "analyst", "exploit", "verifier"},
	}
	expectedApproval := map[string]string{
		"nmap_scan":          "recon",
		"netexec_action":     "recon",
		"impacket_action":    "credential_dump",
		"bloodhound_collect": "ad_graph",
		"certipy_action":     "adcs_abuse",
		"kerbrute_enum":      "kerberos_abuse",
		"winrm_powershell":   "remote_exec",
	}
	expectedManifestApproval := map[string]string{
		"nmap_scan":          "recon",
		"netexec_action":     "recon",
		"impacket_action":    "recon",
		"bloodhound_collect": "ad_graph",
		"certipy_action":     "adcs_abuse",
		"kerbrute_enum":      "kerberos_abuse",
		"winrm_powershell":   "remote_exec",
	}
	expectedProtocols := map[string][]string{
		"nmap_scan":          {"tcp"},
		"netexec_action":     {"tcp", "udp"},
		"impacket_action":    {"tcp", "udp"},
		"bloodhound_collect": {"tcp", "udp"},
		"certipy_action":     {"tcp", "udp"},
		"kerbrute_enum":      {"tcp", "udp"},
		"winrm_powershell":   {"tcp"},
	}
	expectedCredentials := map[string]bool{
		"nmap_scan":          false,
		"netexec_action":     true,
		"impacket_action":    true,
		"bloodhound_collect": true,
		"certipy_action":     true,
		"kerbrute_enum":      false,
		"winrm_powershell":   true,
	}
	expectedLicense := map[string]string{
		"nmap_scan":          "Nmap Public Source License",
		"netexec_action":     "BSD-2-Clause",
		"impacket_action":    "Apache-2.0 (modified)",
		"bloodhound_collect": "MIT",
		"certipy_action":     "MIT",
		"kerbrute_enum":      "Apache-2.0",
		"winrm_powershell":   "MIT",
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
			require.Equal(t, expectedManifestApproval[name], m.ApprovalClass)
			require.Equal(t, aptExpectedAttackIDs[name], m.AttackTechniqueIDs)
			require.ElementsMatch(t, expectedRoles[name], m.AllowedRoles)
			require.Equal(t, expectedCredentials[name], m.UsesCredentials)
			expectedTimeout := map[string]int{
				"nmap_scan":          300,
				"netexec_action":     240,
				"impacket_action":    300,
				"bloodhound_collect": 300,
				"certipy_action":     180,
				"kerbrute_enum":      600,
				"winrm_powershell":   120,
			}[name]
			expectedOutput := map[string]int{
				"nmap_scan":          1048576,
				"netexec_action":     2097152,
				"impacket_action":    4194304,
				"bloodhound_collect": 2097152,
				"certipy_action":     1048576,
				"kerbrute_enum":      1048576,
				"winrm_powershell":   1048576,
			}[name]
			require.Equal(t, expectedTimeout, m.TimeoutMaxS)
			require.Equal(t, expectedOutput, m.MaxOutputBytes)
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
	require.Equal(t, []string{"users-small", "passwords-small"}, kerbrute.DataInputs)
	require.False(t, kerbrute.UsesCredentials)
	require.Empty(t, kerbrute.SecretExtractors)
	require.Contains(t, string(kerbrute.InputSchema), `"users-small"`)
	ds, ok := GetDataSet("users-small")
	require.True(t, ok)
	require.Greater(t, ds.MaxBytes, int64(0))

	// Impacket maps every action to the documented approval class.
	impacket, ok := Get("impacket_action")
	require.True(t, ok)
	for action, wantClass := range map[string]string{
		"secretsdump":  "credential_dump",
		"GetNPUsers":   "kerberos_abuse",
		"GetUserSPNs":  "credential_dump",
		"smbclient_ls": "recon",
		"wmiexec":      "remote_exec",
		"lookupsid":    "recon",
		"rpcdump":      "recon",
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
	_, ok := Get("netexec_action")
	require.True(t, ok, "netexec_action must now have a manifest")
	_, ok = Get("evil_winrm_exec")
	require.False(t, ok, "unsupported tool evil_winrm_exec must not have a manifest")
	reason, documented := APTSkippedManifests["evil_winrm_exec"]
	require.True(t, documented, "skip reason for evil_winrm_exec must be documented")
	require.Contains(t, strings.ToLower(reason), "non-interactive")
	require.Contains(t, APTSkippedManifests["evil_winrm_exec"], "winrm_powershell")
	_, stillSkipped := APTSkippedManifests["netexec_action"]
	require.False(t, stillSkipped, "netexec_action is no longer skipped")

	winrm, ok := Get("winrm_powershell")
	require.True(t, ok, "winrm_powershell is the supported non-interactive WinRM path")
	require.NoError(t, Validate(winrm))

	names := map[string]bool{}
	for _, m := range List() {
		names[m.Name] = true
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
		m.GatewayPorts = nil
		m.GatewayPortsByArg = nil
		m.GatewayPortProtocols = nil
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
	require.Equal(t, "pwnix-tools-apt:local", m.Image)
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
			require.Equal(t, "pwnix-tools-apt:local", candidate.Image)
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
	require.Contains(t, string(m.InputSchema), "wordlist_id")
	require.Equal(t, []string{"users-small"}, m.DataInputs)
	require.Equal(t, "recon", m.ApprovalClass)
	require.Equal(t, "impacket-secrets", m.OutputParser)
	require.Equal(t, 300, m.TimeoutMaxS)
	require.Equal(t, 4194304, m.MaxOutputBytes)
	require.Equal(t, []string{"impacket-secrets"}, m.SecretExtractors)
	require.Equal(t, []string{"command"}, m.CommandFields)
	require.Equal(t, []string{"tcp", "udp"}, m.GatewayProtocols)
	require.Equal(t, map[string]string{
		"lookupsid": "recon", "rpcdump": "recon", "GetNPUsers": "kerberos_abuse", "GetUserSPNs": "credential_dump",
		"secretsdump": "credential_dump", "smbclient_ls": "recon", "wmiexec": "remote_exec",
	}, m.ActionClasses)
	secretTarget := "{{PWNIX_CRED_DOMAIN}}/{{PWNIX_CRED_USER}}:{{PWNIX_CRED_PASSWORD}}"

	cases := []struct {
		name string
		args string
		want []string
	}{
		{
			"secretsdump password",
			`{"action":"secretsdump","target":"10.0.0.5","credential_ref":"cred-1"}`,
			[]string{"/usr/local/bin/impacket-secretsdump", "-dc-ip", "10.0.0.5", secretTarget + "@10.0.0.5"},
		},
		{
			"secretsdump just_dc",
			`{"action":"secretsdump","target":"dc01.corp.example","credential_ref":"cred-1","just_dc":true}`,
			[]string{"/usr/local/bin/impacket-secretsdump", "-just-dc", "-dc-ip", "dc01.corp.example", secretTarget + "@dc01.corp.example"},
		},
		{
			"secretsdump nthash",
			`{"action":"secretsdump","target":"10.0.0.5","credential_ref":"cred-1","auth_kind":"nthash"}`,
			[]string{"/usr/local/bin/impacket-secretsdump", "-dc-ip", "10.0.0.5", "-hashes", ":{{PWNIX_CRED_NTHASH}}", "{{PWNIX_CRED_DOMAIN}}/{{PWNIX_CRED_USER}}@10.0.0.5"},
		},
		{
			"secretsdump ccache",
			`{"action":"secretsdump","target":"10.0.0.5","credential_ref":"cred-1","auth_kind":"ccache"}`,
			[]string{"/usr/local/bin/impacket-secretsdump", "-dc-ip", "10.0.0.5", "-k", "-no-pass", "{{PWNIX_CRED_DOMAIN}}/{{PWNIX_CRED_USER}}@10.0.0.5"},
		},
		{
			"GetNPUsers wordlist only",
			`{"action":"GetNPUsers","target":"10.0.0.5","domain":"corp.example"}`,
			[]string{"/usr/local/bin/impacket-GetNPUsers", "-dc-ip", "10.0.0.5", "-no-pass", "-format", "json", "corp.example/", "-usersfile", "/work/data/users-small"},
		},
		{
			"GetNPUsers ccache",
			`{"action":"GetNPUsers","target":"10.0.0.5","domain":"corp.example","credential_ref":"cred-1","auth_kind":"ccache"}`,
			[]string{"/usr/local/bin/impacket-GetNPUsers", "-dc-ip", "10.0.0.5", "-k", "-no-pass", "-format", "json", "corp.example/", "-usersfile", "/work/data/users-small"},
		},
		{
			"GetUserSPNs password",
			`{"action":"GetUserSPNs","target":"10.0.0.5","domain":"corp.example","credential_ref":"cred-1"}`,
			[]string{"/usr/local/bin/impacket-GetUserSPNs", "-dc-ip", "10.0.0.5", "-request", "-outputfile", "/work/out/spns.txt", "corp.example/{{PWNIX_CRED_USER}}:{{PWNIX_CRED_PASSWORD}}"},
		},
		{
			"GetUserSPNs nthash",
			`{"action":"GetUserSPNs","target":"10.0.0.5","domain":"corp.example","credential_ref":"cred-1","auth_kind":"nthash"}`,
			[]string{"/usr/local/bin/impacket-GetUserSPNs", "-dc-ip", "10.0.0.5", "-request", "-outputfile", "/work/out/spns.txt", "-hashes", ":{{PWNIX_CRED_NTHASH}}", "corp.example/{{PWNIX_CRED_USER}}"},
		},
		{
			"GetUserSPNs ccache",
			`{"action":"GetUserSPNs","target":"10.0.0.5","domain":"corp.example","credential_ref":"cred-1","auth_kind":"ccache"}`,
			[]string{"/usr/local/bin/impacket-GetUserSPNs", "-dc-ip", "10.0.0.5", "-request", "-outputfile", "/work/out/spns.txt", "-k", "-no-pass", "corp.example/{{PWNIX_CRED_USER}}"},
		},
		{
			"smbclient_ls default share",
			`{"action":"smbclient_ls","target":"10.0.0.5","credential_ref":"cred-1"}`,
			[]string{"/opt/rt/bin/pwnix-impacket-smbclient-ls.py", "--target", "10.0.0.5", "--share", "IPC$", "--path", "", "--user", "{{PWNIX_CRED_USER}}", "--domain", "{{PWNIX_CRED_DOMAIN}}", "--cred-file", "/work/.rt/cred.json"},
		},
		{
			"smbclient_ls path",
			`{"action":"smbclient_ls","target":"10.0.0.5","credential_ref":"cred-1","share":"DATA$","path":"finance/2026"}`,
			[]string{"/opt/rt/bin/pwnix-impacket-smbclient-ls.py", "--target", "10.0.0.5", "--share", "DATA$", "--path", "finance/2026", "--user", "{{PWNIX_CRED_USER}}", "--domain", "{{PWNIX_CRED_DOMAIN}}", "--cred-file", "/work/.rt/cred.json"},
		},
		{
			"wmiexec password",
			`{"action":"wmiexec","target":"10.0.0.5","credential_ref":"cred-1","command":"whoami /all"}`,
			[]string{"/usr/local/bin/impacket-wmiexec", "-dc-ip", "10.0.0.5", secretTarget + "@10.0.0.5", "whoami /all"},
		},
		{
			"wmiexec nthash",
			`{"action":"wmiexec","target":"10.0.0.5","credential_ref":"cred-1","auth_kind":"nthash","command":"whoami"}`,
			[]string{"/usr/local/bin/impacket-wmiexec", "-dc-ip", "10.0.0.5", "-hashes", ":{{PWNIX_CRED_NTHASH}}", "{{PWNIX_CRED_DOMAIN}}/{{PWNIX_CRED_USER}}@10.0.0.5", "whoami"},
		},
		{
			"lookupsid password",
			`{"action":"lookupsid","target":"10.0.0.5","credential_ref":"cred-1"}`,
			[]string{"/opt/venv/bin/lookupsid.py", "-dc-ip", "10.0.0.5", secretTarget + "@10.0.0.5"},
		},
		{
			"lookupsid ccache",
			`{"action":"lookupsid","target":"10.0.0.5","credential_ref":"cred-1","auth_kind":"ccache"}`,
			[]string{"/opt/venv/bin/lookupsid.py", "-dc-ip", "10.0.0.5", "-k", "-no-pass", "{{PWNIX_CRED_DOMAIN}}/{{PWNIX_CRED_USER}}@10.0.0.5"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			argv, err := m.BuildArgs(json.RawMessage(tc.args))
			require.NoError(t, err)
			require.Equal(t, tc.want, argv)
			for _, forbidden := range []string{"psexec", "smbexec", "atexec", "dcomexec", "ntlmrelayx", "-sam", "-ntds", "-exec-methods", "-codec", "-custom"} {
				for _, arg := range argv {
					require.False(t, strings.Contains(strings.ToLower(arg), forbidden), "forbidden %q in %v", forbidden, argv)
				}
			}
			require.NoError(t, ValidateCredentialPlaceholders(argv))
			stored := sanitizeCredentialArgsForTest(argv)
			for _, arg := range stored {
				require.NotContains(t, arg, "PWNIX_CRED_PASSWORD")
				require.NotContains(t, arg, "PWNIX_CRED_NTHASH")
			}
		})
	}

	// GetNPUsers is the one uses_credentials action that is valid without a
	// credential_ref; the builder may omit all credential placeholders.
	argv, err := m.BuildArgs(json.RawMessage(`{"action":"GetNPUsers","target":"10.0.0.5","domain":"corp.example"}`))
	require.NoError(t, err)
	require.NotContains(t, strings.Join(argv, " "), "PWNIX_CRED_")

	// username/key_credential_ref are reserved and cannot alter argv.
	plain, err := m.BuildArgs(json.RawMessage(`{"action":"secretsdump","target":"10.0.0.5","credential_ref":"cred-1"}`))
	require.NoError(t, err)
	reserved, err := m.BuildArgs(json.RawMessage(`{"action":"secretsdump","target":"10.0.0.5","credential_ref":"cred-1","username":"other-user","key_credential_ref":"key-cred"}`))
	require.NoError(t, err)
	require.Equal(t, plain, reserved)
	require.Contains(t, string(m.InputSchema), `"username"`)
	require.Contains(t, string(m.InputSchema), `"description"`)
	require.Contains(t, string(m.InputSchema), `"pattern": "^[^{}\\x00-\\x1f\\x7f]+$"`)
	require.Contains(t, string(m.InputSchema), `"default": "IPC$"`)

	bad := []string{
		`{}`,
		`{"action":"unknown","target":"10.0.0.5","credential_ref":"c"}`,
		`{"action":"psexec","target":"10.0.0.5","credential_ref":"c"}`,
		`{"action":"smbexec","target":"10.0.0.5","credential_ref":"c"}`,
		`{"action":"atexec","target":"10.0.0.5","credential_ref":"c"}`,
		`{"action":"dcomexec","target":"10.0.0.5","credential_ref":"c"}`,
		`{"action":"ntlmrelayx","target":"10.0.0.5"}`,
		`{"action":"secretsdump","target":"10.0.0.5"}`,
		`{"action":"secretsdump","target":"10.0.0.5","credential_ref":"c","wordlist_id":"users-small"}`,
		`{"action":"secretsdump","target":"10.0.0.5","credential_ref":"c","command":"whoami"}`,
		`{"action":"secretsdump","target":"10.0.0.5","credential_ref":"c","path":"etc"}`,
		`{"action":"secretsdump","target":"10.0.0.5","credential_ref":"c","just_dc":false,"share":"IPC$"}`,
		`{"action":"secretsdump","target":"10.0.0.5","credential_ref":"../etc/passwd"}`,
		`{"action":"secretsdump","target":"10.0.0.5;id","credential_ref":"c"}`,
		`{"action":"secretsdump","target":"10.0.0.5\n","credential_ref":"c"}`,
		`{"action":"secretsdump","target":"-10.0.0.5","credential_ref":"c"}`,
		`{"action":"secretsdump","target":"10.0.0.5","credential_ref":"c","flags":"-hashes"}`,
		`{"action":"GetNPUsers","target":"10.0.0.5"}`,
		`{"action":"GetNPUsers","target":"10.0.0.5","domain":"corp.example","credential_ref":"c"}`,
		`{"action":"GetNPUsers","target":"10.0.0.5","domain":"corp.example","credential_ref":"c","auth_kind":"nthash"}`,
		`{"action":"GetNPUsers","target":"10.0.0.5","domain":"corp.example","auth_kind":"ccache"}`,
		`{"action":"GetNPUsers","target":"10.0.0.5","domain":"bad_domain"}`,
		`{"action":"GetNPUsers","target":"10.0.0.5","domain":"corp.example","share":"IPC$"}`,
		`{"action":"GetUserSPNs","target":"10.0.0.5"}`,
		`{"action":"GetUserSPNs","target":"10.0.0.5","credential_ref":"c"}`,
		`{"action":"GetUserSPNs","target":"10.0.0.5","domain":"corp.example"}`,
		`{"action":"GetUserSPNs","target":"10.0.0.5","domain":"corp.example","credential_ref":"c","wordlist_id":"users-small"}`,
		`{"action":"smbclient_ls","target":"10.0.0.5"}`,
		`{"action":"smbclient_ls","target":"10.0.0.5","credential_ref":"c","share":"../IPC$"}`,
		`{"action":"smbclient_ls","target":"10.0.0.5","credential_ref":"c","share":"bad;share"}`,
		`{"action":"smbclient_ls","target":"10.0.0.5","credential_ref":"c","share":"bad\nshare"}`,
		`{"action":"smbclient_ls","target":"10.0.0.5","credential_ref":"c","path":"../etc"}`,
		`{"action":"smbclient_ls","target":"10.0.0.5","credential_ref":"c","path":"/etc/passwd"}`,
		`{"action":"smbclient_ls","target":"10.0.0.5","credential_ref":"c","path":"a\\b"}`,
		`{"action":"smbclient_ls","target":"10.0.0.5","credential_ref":"c","auth_kind":"ccache"}`,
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
		`{"action":"wmiexec","target":"10.0.0.5","credential_ref":"c","command":"powershell -c echo {{PWNIX_CRED_PASSWORD}}"}`,
		`{"action":"wmiexec","target":"10.0.0.5","credential_ref":"c","auth_kind":"nthash","command":"cmd /c echo {{PWNIX_CRED_NTHASH}}"}`,
		`{"action":"wmiexec","target":"10.0.0.5","credential_ref":"c","command":"echo {{anything}}"}`,
		`{"action":"wmiexec","target":"10.0.0.5","credential_ref":"c","command":"echo {x}"}`,
		`{"action":"lookupsid","target":"10.0.0.5"}`,
		`{"action":"lookupsid","target":"10.0.0.5","credential_ref":"c","command":"whoami"}`,
		`{"action":"secretsdump","target":"10.0.0.5","credential_ref":"c","just_dc":true,"unknown":1}`,
		`{"action":"GetUserSPNs","target":"10.0.0.5","domain":"corp.example","credential_ref":"c","just_dc":true}`,
	}
	for _, raw := range bad {
		_, err := m.BuildArgs(json.RawMessage(raw))
		require.Error(t, err, raw)
	}
}

// sanitizeCredentialArgsForTest mirrors toolcatalog's stored-argv redaction
// without exporting the executor helper.
func sanitizeCredentialArgsForTest(argv []string) []string {
	out := make([]string, len(argv))
	for i, arg := range argv {
		s := arg
		for _, token := range []string{"{{PWNIX_CRED_USER}}", "{{PWNIX_CRED_DOMAIN}}", "{{PWNIX_CRED_PASSWORD}}", "{{PWNIX_CRED_NTHASH}}"} {
			s = strings.ReplaceAll(s, token, "{{credential_ref}}")
		}
		out[i] = s
	}
	return out
}

func TestImpacketActionAllowlistRejectsUnknown(t *testing.T) {
	m, ok := Get("impacket_action")
	require.True(t, ok)
	bad := []string{
		`{"action":"psexec","target":"10.0.0.5","credential_ref":"c"}`,
		`{"action":"smbexec","target":"10.0.0.5","credential_ref":"c"}`,
		`{"action":"atexec","target":"10.0.0.5","credential_ref":"c"}`,
		`{"action":"dcomexec","target":"10.0.0.5","credential_ref":"c"}`,
		`{"action":"ntlmrelayx","target":"10.0.0.5","credential_ref":"c"}`,
		`{"action":"shell","target":"10.0.0.5","credential_ref":"c"}`,
		`{"action":"wmiexec","target":"10.0.0.5","credential_ref":"c","command":"whoami\nid"}`,
		`{"action":"wmiexec","target":"10.0.0.5","credential_ref":"c","command":"-hashes"}`,
		`{"action":"smbclient_ls","target":"10.0.0.5","credential_ref":"c","path":"../etc/passwd"}`,
		`{"action":"secretsdump","target":"10.0.0.5","credential_ref":"c","flags":["-hashes"]}`,
		`{"action":"secretsdump","target":"10.0.0.5","credential_ref":"c","outputfile":"/tmp/out"}`,
	}
	for _, raw := range bad {
		_, err := m.BuildArgs(json.RawMessage(raw))
		require.Error(t, err, raw)
	}
	for _, command := range []string{
		"powershell -c echo {{PWNIX_CRED_PASSWORD}}",
		"cmd /c echo {{PWNIX_CRED_NTHASH}}",
		"echo {{anything}}",
	} {
		_, err := buildImpacketActionArgs(m, map[string]any{
			"action": "wmiexec", "target": "10.0.0.5", "credential_ref": "c", "auth_kind": "nthash",
			"command": command,
		}, ArgBuildContext{})
		require.ErrorContains(t, err, "placeholder", command)
		require.NotContains(t, err.Error(), "Sup3rSecret", command)
	}
}

func TestImpacketCredentialOptionalExemptionIsSchemaDerived(t *testing.T) {
	m, ok := Get("impacket_action")
	require.True(t, ok)
	require.True(t, manifestAllowsOptionalCredential(m))
	bad := m
	bad.InputSchema = json.RawMessage(`{
		"type":"object","additionalProperties":false,
		"properties":{
			"action":{"type":"string","enum":["GetNPUsers","secretsdump"]},
			"target":{"type":"string"},
			"credential_ref":{"type":"string"}
		},
		"required":["action","target"]
	}`)
	require.False(t, manifestAllowsOptionalCredential(bad))
	require.ErrorContains(t, Validate(bad), "credential_ref")
	// Adding a GetNPUsers-only exemption without requiring credential_ref for
	// the other action must not weaken the invariant.
	bad.InputSchema = json.RawMessage(`{
		"type":"object","additionalProperties":false,
		"properties":{
			"action":{"type":"string","enum":["GetNPUsers","secretsdump"]},
			"target":{"type":"string"},
			"credential_ref":{"type":"string"},
			"domain":{"type":"string"}
		},
		"required":["action","target"],
		"allOf":[{"if":{"properties":{"action":{"const":"GetNPUsers"}}},"then":{"required":["domain"]}}]
	}`)
	require.False(t, manifestAllowsOptionalCredential(bad))
	require.ErrorContains(t, Validate(bad), "credential_ref")
}

func TestBloodHoundCollectManifestAndBuildArgs(t *testing.T) {
	m, ok := Get("bloodhound_collect")
	require.True(t, ok)

	argv, err := m.BuildArgs(json.RawMessage(`{"domain":"corp.example","credential_ref":"cred-1"}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/local/bin/bloodhound-collect",
		"-d", "corp.example",
		"-c", "Default",
		"-u", "{{PWNIX_CRED_USER}}@{{PWNIX_CRED_DOMAIN}}",
		"-p", "{{PWNIX_CRED_PASSWORD}}",
		"-op", "/work/out/bh",
	}, argv)
	require.NotContains(t, argv, "--zip")
	require.NotContains(t, argv, "--op")

	argv, err = m.BuildArgs(json.RawMessage(`{"domain":"corp.example","dc":"dc01.corp.example","credential_ref":"cred-1","collection":"All","zip":true}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/local/bin/bloodhound-collect",
		"-d", "corp.example",
		"-c", "All",
		"-u", "{{PWNIX_CRED_USER}}@{{PWNIX_CRED_DOMAIN}}",
		"-p", "{{PWNIX_CRED_PASSWORD}}",
		"-op", "/work/out/bh",
		"-dc", "dc01.corp.example",
		"--zip",
	}, argv)
	require.NotContains(t, argv, "-ns")

	bad := []string{
		`{"domain":"corp.example"}`,
		`{"domain":"corp.example","credential_ref":""}`,
		`{"domain":"corp.example","credential_ref":"../cred"}`,
		`{"domain":"bad domain","credential_ref":"c"}`,
		`{"domain":"localhost","credential_ref":"c"}`,
		`{"domain":"corp.example","credential_ref":"c","dc":"dc;id"}`,
		`{"domain":"corp.example","credential_ref":"c","dc":"-dc"}`,
		`{"domain":"corp.example","credential_ref":"c","dc":"10.0.0.5"}`,
		`{"domain":"corp.example","credential_ref":"c","dc":"fd00::5"}`,
		`{"domain":"corp.example","credential_ref":"c","collection":"everything"}`,
		`{"domain":"corp.example","credential_ref":"c","collection":"default"}`,
		`{"domain":"corp.example","credential_ref":"c","collection":"Group"}`,
		`{"domain":"corp.example","credential_ref":"c","zip":"yes"}`,
		`{"domain":"corp.example","credential_ref":"c","unknown":true}`,
		`{"domain":"corp.example","credential_ref":"c","ns":"10.0.0.53"}`,
		`{"domain":"corp.example\n","credential_ref":"c"}`,
	}
	for _, raw := range bad {
		_, err := m.BuildArgs(json.RawMessage(raw))
		require.Error(t, err, raw)
	}
}

func TestBloodHoundManifestRequiresDomainAndScopedDC(t *testing.T) {
	m, ok := Get("bloodhound_collect")
	require.True(t, ok)
	require.NoError(t, Validate(m))
	require.Equal(t, "apt-internal", m.Pack)
	require.Equal(t, "apt", m.Class)
	require.Equal(t, "pwnix-tools-apt:local", m.Image)
	require.Equal(t, "high", m.Risk)
	require.Equal(t, "ad_graph", m.ApprovalClass)
	require.Equal(t, map[string]string{"_default": "ad_graph"}, m.ActionClasses)
	require.Equal(t, "gateway", m.NetworkMode)
	require.True(t, m.RequiresApproval)
	require.True(t, m.UsesCredentials)
	require.Empty(t, m.SecretExtractors)
	require.Equal(t, "MIT", m.License)
	require.Equal(t, "BloodHound.py MIT; internal-only; license at /opt/rt/licenses/bloodhound", m.LicenseNote)
	require.ElementsMatch(t, []int{88, 389, 445}, m.GatewayPorts)
	require.Nil(t, m.GatewayPortsByArg)
	require.Equal(t, map[string][]string{
		"88": {"tcp", "udp"}, "389": {"tcp"}, "445": {"tcp"},
	}, m.GatewayPortProtocols)
	require.ElementsMatch(t, []string{"tcp", "udp"}, m.GatewayProtocols)

	_, err := m.BuildArgs(json.RawMessage(`{"domain":"corp.example","dc":"dc01.corp.example","credential_ref":"c"}`))
	require.NoError(t, err)

	var schema map[string]any
	require.NoError(t, json.Unmarshal(m.InputSchema, &schema))
	props, _ := schema["properties"].(map[string]any)
	require.ElementsMatch(t, []string{"domain", "dc", "credential_ref", "collection", "zip"}, aptMapKeys(props))
	require.ElementsMatch(t, []string{"domain", "credential_ref"}, schema["required"])
	require.Equal(t, false, schema["additionalProperties"])
	require.NotContains(t, props, "ns")
	require.NotContains(t, props, "ports")
}

func aptMapKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestCertipyActionManifestAndBuildArgs(t *testing.T) {
	m, ok := Get("certipy_action")
	require.True(t, ok)
	require.NoError(t, Validate(m))
	require.Equal(t, "adcs_abuse", m.ApprovalClass)
	require.Equal(t, map[string]string{
		"find": "adcs_abuse", "enum_ca": "adcs_abuse", "auth": "adcs_abuse",
	}, m.ActionClasses)
	require.Equal(t, "Certipy MIT; internal-only; license at /opt/rt/licenses/certipy", m.LicenseNote)
	require.Empty(t, m.SecretExtractors)
	require.Nil(t, m.GatewayPorts)
	require.Equal(t, &GatewayPortsByArg{Field: "action", Values: map[string][]int{
		"find": {389, 636}, "enum_ca": {389, 636}, "auth": {389, 636, 88},
	}}, m.GatewayPortsByArg)
	require.Equal(t, map[string][]string{
		"88": {"tcp", "udp"}, "389": {"tcp"}, "636": {"tcp"},
	}, m.GatewayPortProtocols)

	const target = "10.20.30.40"
	base := []string{
		"/opt/venv/bin/certipy", "find",
		"-u", "{{PWNIX_CRED_USER}}@{{PWNIX_CRED_DOMAIN}}",
		"-p", "{{PWNIX_CRED_PASSWORD}}",
		"-target", target,
		"-dc-ip", target,
		"-json", "-output", "/work/out/certipy",
	}
	cases := []struct {
		name string
		raw  string
		want []string
	}{
		{
			"find default",
			`{"action":"find","target":"` + target + `","credential_ref":"cred-1"}`,
			base,
		},
		{
			"find vulnerable",
			`{"action":"find","target":"` + target + `","credential_ref":"cred-1","vulnerable_only":true}`,
			append(append([]string(nil), base...), "-vulnerable"),
		},
		{
			"enum_ca",
			`{"action":"enum_ca","target":"` + target + `","credential_ref":"cred-1"}`,
			base,
		},
		{
			"find timeout max",
			`{"action":"find","target":"` + target + `","credential_ref":"cred-1","timeout_s":180}`,
			base,
		},
		{
			"auth passwordless PFX",
			`{"action":"auth","target":"` + target + `","credential_ref":"cred-cert","auth_kind":"certificate"}`,
			[]string{
				"/opt/rt/bin/pwnix-certipy-auth.py",
				"--target", target,
				"--pfx", "/work/.rt/cert.pfx",
				"--cred-file", "/work/.rt/cred.json",
				"--json",
			},
		},
		{
			"auth with cert password ref",
			`{"action":"auth","target":"` + target + `","credential_ref":"cred-cert","auth_kind":"certificate","cert_password_credential_ref":"cred-cert-pw"}`,
			[]string{
				"/opt/rt/bin/pwnix-certipy-auth.py",
				"--target", target,
				"--pfx", "/work/.rt/cert.pfx",
				"--cred-file", "/work/.rt/cred.json",
				"--json",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			argv, err := m.BuildArgs(json.RawMessage(tc.raw))
			require.NoError(t, err)
			require.Equal(t, tc.want, argv)
			for _, forbidden := range []string{"-stdout", "-ccache", "KRB5CCNAME", "-pfx"} {
				if tc.name == "auth passwordless PFX" || tc.name == "auth with cert password ref" {
					continue
				}
				require.NotContains(t, argv, forbidden)
			}
		})
	}

	bad := []string{
		`{"action":"ca","target":"` + target + `","credential_ref":"c","ca":"CORP-CA"}`,
		`{"action":"req","target":"` + target + `","credential_ref":"c","ca":"CORP-CA","template":"T"}`,
		`{"action":"account","target":"` + target + `","credential_ref":"c","sid":"S-1-5-21-1"}`,
		`{"action":"find","target":"` + target + `"}`,
		`{"action":"find","target":"` + target + `","credential_ref":"../cred"}`,
		`{"action":"find","target":"127.0.0.1","credential_ref":"c"}`,
		`{"action":"find","target":"169.254.169.254","credential_ref":"c"}`,
		`{"action":"find","target":"dc01.corp.example","credential_ref":"c"}`,
		`{"action":"find","target":"fd00::5","credential_ref":"c"}`,
		`{"action":"find","target":"` + target + `","credential_ref":"c","vulnerable_only":"yes"}`,
		`{"action":"find","target":"` + target + `","credential_ref":"c","pfx":true}`,
		`{"action":"find","target":"` + target + `","credential_ref":"c","ccache":"x"}`,
		`{"action":"find","target":"` + target + `","credential_ref":"c","domain":"corp.example"}`,
		`{"action":"find","target":"` + target + `","credential_ref":"c","username":"alice"}`,
		`{"action":"find","target":"` + target + `","credential_ref":"c","ca":"CORP-CA"}`,
		`{"action":"find","target":"` + target + `","credential_ref":"c","template":"T"}`,
		`{"action":"find","target":"` + target + `","credential_ref":"c","dns":"web.corp.example"}`,
		`{"action":"find","target":"` + target + `","credential_ref":"c","ip":"10.0.0.5"}`,
		`{"action":"find","target":"` + target + `","credential_ref":"c","upn":"a@corp.example"}`,
		`{"action":"find","target":"` + target + `","credential_ref":"c","sid":"S-1-5-21-1"}`,
		`{"action":"enum_ca","target":"` + target + `","credential_ref":"c","vulnerable_only":true}`,
		`{"action":"auth","target":"` + target + `","credential_ref":"c"}`,
		`{"action":"auth","target":"` + target + `","credential_ref":"c","auth_kind":"password"}`,
		`{"action":"auth","target":"` + target + `","credential_ref":"c","auth_kind":"certificate","ca":"CORP-CA"}`,
		`{"action":"auth","target":"` + target + `","credential_ref":"c","auth_kind":"certificate","cert_password_credential_ref":"../pw"}`,
		`{"action":"find","target":"` + target + `","credential_ref":"c","auth_kind":"certificate"}`,
		`{"action":"find","target":"` + target + `","credential_ref":"c","timeout_s":1}`,
		`{"action":"find","target":"` + target + `","credential_ref":"c","timeout_s":181}`,
		`{"action":"find","target":"-10.20.30.40","credential_ref":"c"}`,
	}
	for _, raw := range bad {
		_, err := m.BuildArgs(json.RawMessage(raw))
		require.Error(t, err, raw)
	}
}

func TestKerbruteArgvAndWordlistAllowlist(t *testing.T) {
	m, ok := Get("kerbrute_enum")
	require.True(t, ok)

	argv, err := m.BuildArgs(json.RawMessage(`{"action":"userenum","domain":"corp.example","dc":"10.0.0.5","wordlist_id":"users-small"}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/opt/rt/bin/pwnix-kerbrute-run.sh", "userenum",
		"--domain", "corp.example",
		"--dc", "10.0.0.5",
		"--rate", "2",
		"--users", "/work/data/users-small",
	}, argv)

	argv, err = m.BuildArgs(json.RawMessage(`{"action":"userenum","domain":"corp.example","dc":"10.0.0.5","users_wordlist_id":"users-small","rate":1}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/opt/rt/bin/pwnix-kerbrute-run.sh", "userenum",
		"--domain", "corp.example",
		"--dc", "10.0.0.5",
		"--rate", "1",
		"--users", "/work/data/users-small",
	}, argv)
	require.NotContains(t, argv, "passwordspray")
	require.NotContains(t, argv, "--passwords")
	require.NotContains(t, argv, "--threads")
	require.NotContains(t, argv, "--delay")

	argv, err = m.BuildArgs(json.RawMessage(`{"action":"passwordspray","domain":"corp.example","dc":"dc01.corp.example","users_wordlist_id":"users-small","passwords_wordlist_id":"passwords-small","rate":7}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/opt/rt/bin/pwnix-kerbrute-run.sh", "passwordspray",
		"--domain", "corp.example",
		"--dc", "dc01.corp.example",
		"--rate", "7",
		"--users", "/work/data/users-small",
		"--passwords", "/work/data/passwords-small",
	}, argv)

	// Legacy M6 wordlist_id remains a passwordspray password alias while the
	// users list must still be explicit.
	argv, err = m.BuildArgs(json.RawMessage(`{"action":"passwordspray","domain":"corp.example","dc":"10.0.0.5","users_wordlist_id":"users-small","wordlist_id":"passwords-small"}`))
	require.NoError(t, err)
	require.Contains(t, argv, "/work/data/users-small")
	require.Contains(t, argv, "/work/data/passwords-small")

	bad := []string{
		`{}`,
		`{"action":"userenum","domain":"corp.example"}`,
		`{"action":"userenum","domain":"corp.example","wordlist_id":"users-small"}`,
		`{"action":"userenum","domain":"corp.example","dc":"2001:db8::1","wordlist_id":"users-small"}`,
		`{"action":"passwordspray","domain":"corp.example","wordlist_id":"users-small"}`,
		`{"action":"passwordspray","domain":"corp.example"}`,
		`{"action":"passwordspray","domain":"corp.example","users_wordlist_id":"users-small"}`,
		`{"action":"passwordspray","domain":"corp.example","passwords_wordlist_id":"passwords-small"}`,
		`{"action":"passwordspray","domain":"corp.example","wordlist_id":"passwords-small"}`,
		`{"action":"userenum","domain":"corp.example","dc":"10.0.0.5","wordlist_id":"passwords-small"}`,
		`{"action":"userenum","domain":"corp.example","dc":"10.0.0.5","passwords_wordlist_id":"passwords-small"}`,
		`{"action":"userenum","domain":"corp.example","dc":"10.0.0.5","users_wordlist_id":"users-small","wordlist_id":"passwords-small"}`,
		`{"action":"userenum","domain":"corp.example","dc":"10.0.0.5","wordlist_id":"../users-small"}`,
		`{"action":"userenum","domain":"bad domain","dc":"10.0.0.5","wordlist_id":"users-small"}`,
		`{"action":"userenum","domain":"corp.example","dc":"127.0.0.1","wordlist_id":"users-small"}`,
		`{"action":"userenum","domain":"corp.example","dc":"bad dc","wordlist_id":"users-small"}`,
		`{"action":"userenum","domain":"corp.example","wordlist_id":"users-small","dc":"-x"}`,
		`{"action":"userenum","domain":"corp.example\n","dc":"10.0.0.5","wordlist_id":"users-small"}`,
		`{"action":"userenum","domain":"corp.example","dc":"10.0.0.5","wordlist_id":"users-small","unknown":true}`,
		`{"action":"userenum","domain":"corp.example","dc":"10.0.0.5","wordlist_id":"users-small","credential_ref":"cred-1"}`,
		`{"action":"userenum","domain":"corp.example","dc":"10.0.0.5","wordlist_id":"users-small","rate":0}`,
		`{"action":"userenum","domain":"corp.example","dc":"10.0.0.5","wordlist_id":"users-small","rate":51}`,
		`{"action":"userenum","domain":"corp.example","dc":"10.0.0.5","wordlist_id":"users-small","timeout_s":9}`,
		`{"action":"userenum","domain":"corp.example","dc":"10.0.0.5","wordlist_id":"users-small","timeout_s":601}`,
		`{"action":"passwordspray","domain":"corp.example","dc":"10.0.0.5","users_wordlist_id":"passwords-small","passwords_wordlist_id":"passwords-small"}`,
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

func TestBloodHoundManifestRequiresFQDNAndDC(t *testing.T) {
	m, ok := Get("bloodhound_collect")
	require.True(t, ok)
	require.Equal(t, "/usr/local/bin/bloodhound-collect", m.Binary)
	schema, err := compileInputSchema(m.InputSchema)
	require.NoError(t, err)

	valid := map[string]any{"domain": "corp.example", "credential_ref": "cred-1", "dc": "dc01.corp.example"}
	require.NoError(t, schema.Validate(valid))
	valid["collection"] = "All"
	require.NoError(t, schema.Validate(valid))
	for _, dc := range []string{"10.0.0.5", "fd00::5"} {
		valid["dc"] = dc
		require.Error(t, schema.Validate(valid), dc)
	}
	for _, tc := range []map[string]any{
		{"domain": "corp.example", "credential_ref": "cred-1", "dc": "dc01.123"},
		{"domain": "10.0.0.5", "credential_ref": "cred-1"},
		{"domain": "localhost", "credential_ref": "cred-1"},
		{"domain": "corp.example", "credential_ref": "cred-1", "collection": "default"},
		{"domain": "corp.example", "credential_ref": "cred-1", "collection": "Group"},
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
		`arg in ("-op", "--outputprefix")`,
		`output prefix must be /work/out/bh`,
		`subprocess.run([REAL_BINARY] + real_args)`,
	} {
		require.Contains(t, bloodhound, want)
	}
	certipy := read("certipy-wrapper.py")
	for _, want := range []string{
		`REAL_BINARY = "/opt/venv/bin/certipy-real"`,
		`FIXED_OUTPUT = "/work/out/certipy"`,
		`RELATIVE_OUTPUT = "certipy"`,
		`arg == "-output"`,
		`value == FIXED_OUTPUT`,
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

func TestAPTRequiredGatewayPortsAndProtocols(t *testing.T) {
	require.Equal(t, []int{88}, APTRequiredGatewayPorts("kerbrute_enum"))
	require.Equal(t, []string{"tcp", "udp"}, APTRequiredGatewayProtocols("kerbrute_enum"))
	require.Equal(t, []int{5985}, APTRequiredGatewayPorts("winrm_powershell"))
	require.Equal(t, []string{"tcp"}, APTRequiredGatewayProtocols("winrm_powershell"))
	require.Nil(t, APTRequiredGatewayPorts("nmap_scan"))
	require.Nil(t, APTRequiredGatewayProtocols("nmap_scan"))

	for name := range map[string][]string{
		"kerbrute_enum":    {"tcp", "udp"},
		"winrm_powershell": {"tcp"},
	} {
		m, ok := Get(name)
		require.True(t, ok, name)
		require.NoError(t, ValidateAPTRequiredGatewayProtocols(name, m.GatewayProtocols), name)
	}
	require.Error(t, ValidateAPTRequiredGatewayProtocols("kerbrute_enum", []string{"tcp"}))
	require.Error(t, ValidateAPTRequiredGatewayProtocols("winrm_powershell", []string{"udp"}))
	require.NoError(t, ValidateAPTRequiredGatewayProtocols("nmap_scan", []string{"tcp"}))
}

func TestKerbruteAndWinRMWrapperContracts(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join("..", "..", "docker", name))
		require.NoError(t, err)
		return string(data)
	}

	kerbrute := read("pwnix-kerbrute-run.sh")
	for _, want := range []string{
		"--domain", "--dc", "--rate", "--users", "--passwords",
		`set -- "$subcommand" --domain "$domain" --dc "$dc" --threads 1 --delay "$delay_ms" -- "$users"`,
		`/work/data/*`,
	} {
		require.Contains(t, kerbrute, want)
	}
	require.NotContains(t, kerbrute, "--script")

	winrm := read("pwnix-winrm-ps.py")
	for _, want := range []string{
		`parser.add_argument("--host", required=True)`,
		`parser.add_argument("--user", required=True)`,
		`parser.add_argument("--password", required=True)`,
		`parser.add_argument("--port", type=int, default=5985)`,
		`parser.add_argument("--script-b64", required=True, dest="script_b64")`,
		`HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")`,
		"port = validate_port(args.port)",
		"--port 5985 --script-b64",
	} {
		require.Contains(t, winrm, want)
	}
	require.NotContains(t, winrm, "shell=True")
}

func TestGatewayPortMetadataValidation(t *testing.T) {
	base, ok := Get("bloodhound_collect")
	require.True(t, ok)
	require.NoError(t, Validate(base))
	certipy, ok := Get("certipy_action")
	require.True(t, ok)
	require.NoError(t, Validate(certipy))

	mutate := func(fn func(*Manifest)) error {
		m := base
		fn(&m)
		return Validate(m)
	}
	require.Error(t, mutate(func(m *Manifest) { m.GatewayPorts = []int{0, 389, 445} }))
	require.Error(t, mutate(func(m *Manifest) { m.GatewayPorts = []int{88, 88, 445} }))
	require.Error(t, mutate(func(m *Manifest) { m.GatewayPorts = []int{88, 389, 70000} }))
	require.Error(t, mutate(func(m *Manifest) { delete(m.GatewayPortProtocols, "445") }))
	require.Error(t, mutate(func(m *Manifest) { m.GatewayPortProtocols["999"] = []string{"tcp"} }))
	require.Error(t, mutate(func(m *Manifest) { m.GatewayPortProtocols["88"] = []string{"icmp"} }))
	require.Error(t, mutate(func(m *Manifest) { m.GatewayPortProtocols["88"] = nil }))
	require.Error(t, mutate(func(m *Manifest) { m.GatewayProtocols = []string{"tcp"} }))
	require.Error(t, mutate(func(m *Manifest) {
		m.GatewayPortsByArg = &GatewayPortsByArg{Field: "action", Values: map[string][]int{"find": {389}}}
	}))
	require.Error(t, mutate(func(m *Manifest) {
		m.NetworkMode = "direct"
		m.GatewayProtocols = nil
	}))
	require.Error(t, mutate(func(m *Manifest) {
		m.GatewayPorts = nil
	}))

	cmutate := func(fn func(*Manifest)) error {
		m := certipy
		fn(&m)
		return Validate(m)
	}
	require.Error(t, cmutate(func(m *Manifest) { m.GatewayPortsByArg.Values["ca"] = []int{445} }))
	require.Error(t, cmutate(func(m *Manifest) { delete(m.GatewayPortsByArg.Values, "enum_ca") }))
	require.Error(t, cmutate(func(m *Manifest) { m.GatewayPortsByArg.Field = "" }))
	require.Error(t, cmutate(func(m *Manifest) { m.GatewayPortsByArg.Values["find"] = []int{389, 389} }))
	require.Error(t, cmutate(func(m *Manifest) { m.GatewayPorts = []int{88} }))
}

func TestAPTWrappersMatchBuilderArgv(t *testing.T) {
	bh, ok := Get("bloodhound_collect")
	require.True(t, ok)
	argv, err := bh.BuildArgs(json.RawMessage(`{"domain":"corp.example","credential_ref":"c"}`))
	require.NoError(t, err)
	opIndex := -1
	for i, arg := range argv {
		if arg == "-op" {
			opIndex = i
		}
		require.NotEqual(t, "--op", arg)
	}
	require.NotEqual(t, -1, opIndex)
	require.Equal(t, "/work/out/bh", argv[opIndex+1])

	certipy, ok := Get("certipy_action")
	require.True(t, ok)
	argv, err = certipy.BuildArgs(json.RawMessage(`{"action":"find","target":"10.20.30.40","credential_ref":"c"}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/opt/venv/bin/certipy", "find",
		"-u", "{{PWNIX_CRED_USER}}@{{PWNIX_CRED_DOMAIN}}",
		"-p", "{{PWNIX_CRED_PASSWORD}}",
		"-target", "10.20.30.40",
		"-dc-ip", "10.20.30.40",
		"-json", "-output", "/work/out/certipy",
	}, argv)
	require.NotContains(t, argv, "-stdout")

	wrapper, err := os.ReadFile(filepath.Join("..", "..", "docker", "certipy-wrapper.py"))
	require.NoError(t, err)
	require.Contains(t, string(wrapper), `FIXED_OUTPUT = "/work/out/certipy"`)
	require.Contains(t, string(wrapper), `RELATIVE_OUTPUT = "certipy"`)
}

func TestAPTWrappersPythonContractIntegration(t *testing.T) {
	if os.Getenv("PWNIX_APT_WRAPPER_INTEGRATION") != "1" {
		t.Skip("set PWNIX_APT_WRAPPER_INTEGRATION=1 to load pinned wrapper modules with python3")
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not available in this test image")
	}
	bloodhound, ok := Get("bloodhound_collect")
	require.True(t, ok)
	bhArgv, err := bloodhound.BuildArgs(json.RawMessage(`{"domain":"corp.example","credential_ref":"c","collection":"All","zip":true}`))
	require.NoError(t, err)
	bhPath, err := filepath.Abs(filepath.Join("..", "..", "docker", "bloodhound-collect.py"))
	require.NoError(t, err)
	script := `
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("wrapper", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
real, want_zip, collection = module.parse_args(json.loads(sys.argv[2]))
print(json.dumps({"real": real, "zip": want_zip, "collection": collection}))
`
	out, err := exec.Command(python, "-c", script, bhPath, mustJSON(t, bhArgv)).CombinedOutput()
	require.NoError(t, err, string(out))
	var parsed struct {
		Real       []string `json:"real"`
		Zip        bool     `json:"zip"`
		Collection string   `json:"collection"`
	}
	require.NoError(t, json.Unmarshal(out, &parsed))
	require.True(t, parsed.Zip)
	require.Equal(t, "All", parsed.Collection)
	require.Contains(t, parsed.Real, "-op")

	certipy, ok := Get("certipy_action")
	require.True(t, ok)
	certipyArgv, err := certipy.BuildArgs(json.RawMessage(`{"action":"find","target":"10.20.30.40","credential_ref":"c"}`))
	require.NoError(t, err)
	certipyPath, err := filepath.Abs(filepath.Join("..", "..", "docker", "certipy-wrapper.py"))
	require.NoError(t, err)
	script = `
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("wrapper", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
rewritten, changed = module.rewrite_args(json.loads(sys.argv[2]))
print(json.dumps({"argv": rewritten, "changed": changed}))
`
	out, err = exec.Command(python, "-c", script, certipyPath, mustJSON(t, certipyArgv)).CombinedOutput()
	require.NoError(t, err, string(out))
	var copied struct {
		Argv    []string `json:"argv"`
		Changed bool     `json:"changed"`
	}
	require.NoError(t, json.Unmarshal(out, &copied))
	require.True(t, copied.Changed)
	require.Contains(t, copied.Argv, "-output")
	require.Contains(t, copied.Argv, "certipy")
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	require.NoError(t, err)
	return string(data)
}

func TestAPTDockerCertipyFindSmokeContract(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "docker", "apt-tools.Dockerfile"))
	require.NoError(t, err)
	dockerfile := string(data)
	for _, want := range []string{
		`certipy find -h 2>&1 | grep -q -- "-json"`,
		`certipy find -h 2>&1 | grep -q -- "-output"`,
		`certipy find -h 2>&1 | grep -q -- "-target"`,
		`certipy find -h 2>&1 | grep -q -- "-dc-ip"`,
		`certipy find -h 2>&1 | grep -q -- "-vulnerable"`,
		`certipy-find-fixed-flags-ok`,
		`certipy auth -h 2>&1 | grep -q -- "-no-save"`,
		`certipy-auth-fixed-flags-ok`,
	} {
		require.Contains(t, dockerfile, want)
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

func TestNetExecActionAllowlistAndArgv(t *testing.T) {
	m, ok := Get("netexec_action")
	require.True(t, ok)
	require.Equal(t, "/opt/venv/bin/nxc", m.Binary)
	require.True(t, m.UsesCredentials)
	require.True(t, m.CredentialsOptional)
	require.Equal(t, "netexec-json", m.OutputParser)
	require.NotNil(t, m.GatewayPortsByArg)
	require.Equal(t, []string{"tcp", "udp"}, m.GatewayProtocols)

	argv, err := m.BuildArgs([]byte(`{"protocol":"smb","targets":["10.0.0.5"],"action":"enum_shares"}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/opt/venv/bin/nxc", "smb", "10.0.0.5",
		"--timeout", "120", "--threads", "4", "--no-progress", "--shares",
	}, argv)
	require.NotContains(t, strings.Join(argv, " "), "--json")

	argv, err = m.BuildArgs([]byte(`{"protocol":"smb","targets":["10.0.0.5"],"action":"enum_users","credential_ref":"cred-1"}`))
	require.NoError(t, err)
	require.Contains(t, argv, "-u")
	require.Contains(t, argv, "{{PWNIX_CRED_USER}}")
	require.Contains(t, argv, "-d")
	require.Contains(t, argv, "{{PWNIX_CRED_DOMAIN}}")
	require.Contains(t, argv, "-p")
	require.Contains(t, argv, "{{PWNIX_CRED_PASSWORD}}")
	require.Contains(t, argv, "--users")

	argv, err = m.BuildArgs([]byte(`{"protocol":"smb","targets":["10.0.0.5"],"action":"enum_users","credential_ref":"cred-1","auth_kind":"nthash"}`))
	require.NoError(t, err)
	require.Contains(t, argv, "-H")
	require.Contains(t, argv, "{{PWNIX_CRED_NTHASH}}")
	require.NotContains(t, argv, "-p")

	argv, err = m.BuildArgs([]byte(`{"protocol":"winrm","targets":["10.0.0.6"],"action":"winrm_exec","credential_ref":"cred-1","command":"whoami"}`))
	require.NoError(t, err)
	require.Equal(t, "whoami", argv[len(argv)-1])
	require.Equal(t, "-x", argv[len(argv)-2])

	for _, raw := range []string{
		`{"protocol":"smb","targets":["10.0.0.5"],"action":"enum_instances"}`,
		`{"protocol":"smb","targets":["10.0.0.5"],"action":"enum_sessions","credential_ref":"c"}`,
		`{"protocol":"smb","targets":["10.0.0.5"],"action":"enum_groups"}`,
		`{"protocol":"ldap","targets":["10.0.0.5"],"action":"enum_sessions","credential_ref":"c"}`,
		`{"protocol":"smb","targets":["10.0.0.5","10.0.0.6"],"action":"enum_shares"}`,
		`{"protocol":"smb","targets":["10.0.0.5"],"action":"auth_check"}`,
		`{"protocol":"winrm","targets":["10.0.0.6"],"action":"winrm_exec","credential_ref":"c"}`,
		`{"protocol":"winrm","targets":["10.0.0.6"],"action":"winrm_exec","credential_ref":"c","command":"whoami\nnet user"}`,
		`{"protocol":"smb","targets":["-10.0.0.5"],"action":"enum_shares"}`,
		`{"protocol":"smb","targets":["10.0.0.5"],"action":"enum_shares","threads":9}`,
	} {
		_, err := m.BuildArgs([]byte(raw))
		require.Error(t, err, raw)
	}
}

func TestCredentialsOptionalManifestValidation(t *testing.T) {
	schema := json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"action":{"type":"string","enum":["enum","auth"]},"credential_ref":{"type":"string"},"other":{"type":"string"}},"required":["action","other"]}`)
	m := newPackValidManifest(t, "apt-internal")
	m.UsesCredentials = true
	m.CredentialsOptional = true
	m.ActionClasses = map[string]string{"enum": "recon", "auth": "auth_check"}
	m.InputSchema = schema
	require.NoError(t, Validate(m))

	m.CredentialsOptional = false
	require.ErrorContains(t, Validate(m), "credential_ref")

	m.UsesCredentials = false
	m.CredentialsOptional = true
	require.ErrorContains(t, Validate(m), "credentials_optional requires uses_credentials")
}

func TestNetExecMSSQLNTHashSSHSingleLabelAndTargetCap(t *testing.T) {
	m, ok := Get("netexec_action")
	require.True(t, ok)

	argv, err := m.BuildArgs([]byte(`{"protocol":"mssql","targets":["10.0.0.7"],"action":"auth_check","credential_ref":"cred-1","auth_kind":"nthash"}`))
	require.NoError(t, err)
	require.Contains(t, argv, "-H")
	require.Contains(t, argv, "{{PWNIX_CRED_NTHASH}}")
	require.NotContains(t, argv, "-p")

	_, err = m.BuildArgs([]byte(`{"protocol":"ssh","targets":["10.0.0.8"],"action":"auth_check","credential_ref":"cred-1","auth_kind":"nthash"}`))
	require.Error(t, err)

	for _, raw := range []string{
		`{"protocol":"smb","targets":["DC01"],"action":"enum_shares"}`,
		`{"protocol":"smb","targets":["dc01.corp.local"],"action":"enum_shares"}`,
		`{"protocol":"smb","targets":["DC01"],"action":"enum_users","credential_ref":"c","domain":"CORP"}`,
		`{"protocol":"ldap","targets":["DC01"],"action":"auth_check","credential_ref":"c","domain":"CORP"}`,
	} {
		_, err := m.BuildArgs([]byte(raw))
		require.NoError(t, err, raw)
	}
	for _, raw := range []string{
		`{"protocol":"smb","targets":["-DC01"],"action":"enum_shares"}`,
		`{"protocol":"smb","targets":["DC01;rm"],"action":"enum_shares"}`,
		`{"protocol":"smb","targets":["` + strings.Repeat("A", 64) + `"],"action":"enum_shares"}`,
		`{"protocol":"smb","targets":["DC01"],"action":"enum_shares","domain":"` + strings.Repeat("A", 129) + `"}`,
	} {
		_, err := m.BuildArgs([]byte(raw))
		require.Error(t, err, raw)
	}
}

func TestGatewayPortsAndTargetArgsValidation(t *testing.T) {
	baseSchema := json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"action":{"type":"string","enum":["enum"]},"protocol":{"type":"string","enum":["smb","ldap"]},"target":{"type":"string"}},"required":["action","protocol","target"]}`)
	m := newPackValidManifest(t, "apt-internal")
	m.NetworkMode = "gateway"
	m.GatewayProtocols = []string{"tcp"}
	m.ActionClasses = map[string]string{"enum": "recon"}
	m.InputSchema = baseSchema
	m.GatewayPortsByArg = &GatewayPortsByArg{Field: "protocol", Values: map[string][]int{"smb": {445}, "ldap": {389}}}
	m.GatewayTargetArgs = []string{"target"}
	require.NoError(t, Validate(m))

	for name, mutate := range map[string]func(*Manifest){
		"missing value": func(m *Manifest) { m.GatewayPortsByArg.Values = map[string][]int{"smb": {445}} },
		"unknown value": func(m *Manifest) {
			m.GatewayPortsByArg.Values = map[string][]int{"smb": {445}, "ldap": {389}, "rdp": {3389}}
		},
		"invalid port":         func(m *Manifest) { m.GatewayPortsByArg.Values = map[string][]int{"smb": {0}, "ldap": {389}} },
		"duplicate port":       func(m *Manifest) { m.GatewayPortsByArg.Values = map[string][]int{"smb": {445, 445}, "ldap": {389}} },
		"unknown field":        func(m *Manifest) { m.GatewayPortsByArg.Field = "nope" },
		"target key unknown":   func(m *Manifest) { m.GatewayTargetArgs = []string{"nope"} },
		"target key duplicate": func(m *Manifest) { m.GatewayTargetArgs = []string{"target", "target"} },
		"target key not string": func(m *Manifest) {
			m.GatewayTargetArgs = []string{"action"}
		},
		"non gateway target args": func(m *Manifest) { m.NetworkMode = "passthrough" },
	} {
		t.Run(name, func(t *testing.T) {
			cp := m
			cp.GatewayPortsByArg = &GatewayPortsByArg{Field: m.GatewayPortsByArg.Field, Values: map[string][]int{}}
			for k, v := range m.GatewayPortsByArg.Values {
				cp.GatewayPortsByArg.Values[k] = append([]int(nil), v...)
			}
			cp.GatewayTargetArgs = append([]string(nil), m.GatewayTargetArgs...)
			mutate(&cp)
			require.Error(t, Validate(cp))
		})
	}

	// gateway_target_args requires gateway mode even when ports are valid.
	nonGateway := m
	nonGateway.NetworkMode = "proxy"
	nonGateway.GatewayProtocols = nil
	nonGateway.GatewayPortsByArg = nil
	require.ErrorContains(t, Validate(nonGateway), "gateway_target_args")
}
