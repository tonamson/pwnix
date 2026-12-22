package toolcatalog

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func validHTTPFetch(t *testing.T) Manifest {
	t.Helper()
	m, ok := Get("http_fetch")
	require.True(t, ok)
	return cloneManifest(m)
}

func TestLoadEmbeddedManifests(t *testing.T) {
	ms, err := Load()
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(ms), 6)

	// Dynamic catalog assertion: sorted unique names, every manifest valid.
	names := make([]string, 0, len(ms))
	seen := map[string]bool{}
	for _, m := range ms {
		require.False(t, seen[m.Name], "duplicate manifest %q", m.Name)
		seen[m.Name] = true
		names = append(names, m.Name)
		require.NoError(t, Validate(m), m.Name)
	}
	require.Equal(t, append([]string(nil), names...), sortedCopy(names))
	for _, coreName := range []string{"http_fetch", "osv_scanner", "poc_runner", "trivy_scan", "vulnx_query", "vulnx_scan"} {
		require.True(t, seen[coreName], "missing core manifest %s", coreName)
	}

	hf, ok := Get("http_fetch")
	require.True(t, ok)
	require.NotEmpty(t, hf.Description)
	require.Equal(t, "web-mvp", hf.Pack)
	require.Equal(t, "active", hf.Class)
	require.Equal(t, "pwnix-sandbox-web:local", hf.Image)
	require.Equal(t, "/usr/local/bin/rt-fetch", hf.Binary)
	require.Equal(t, []string{"/usr/local/bin/rt-fetch"}, hf.ArgvPrefix)
	require.Equal(t, "fetch-json", hf.OutputParser)
	require.Equal(t, "medium", hf.Risk)
	require.Equal(t, "proxy", hf.NetworkMode)
	require.True(t, hf.RequiresApproval)
	require.Equal(t, 30, hf.TimeoutMaxS)
	require.Equal(t, 262144, hf.MaxOutputBytes)
	require.Equal(t, []string{"recon", "analyst", "exploit", "verifier"}, hf.AllowedRoles)
	require.Equal(t, "1", hf.Version)
	require.Empty(t, hf.Checksum)
	require.True(t, json.Valid(hf.InputSchema))

	poc, ok := Get("poc_runner")
	require.True(t, ok)
	require.NotEmpty(t, poc.Description)
	require.Equal(t, "web-mvp", poc.Pack)
	require.Equal(t, "active", poc.Class)
	require.Equal(t, "pwnix-sandbox-web:local", poc.Image)
	require.Equal(t, "/work/poc", poc.Binary)
	require.Empty(t, poc.ArgvPrefix)
	require.Equal(t, "poc-text", poc.OutputParser)
	require.Equal(t, "high", poc.Risk)
	require.Equal(t, "proxy", poc.NetworkMode)
	require.True(t, poc.RequiresApproval)
	require.Equal(t, 120, poc.TimeoutMaxS)
	require.Equal(t, 262144, poc.MaxOutputBytes)
	require.Equal(t, []string{"exploit", "verifier", "exploit_dev", "poc_verifier"}, poc.AllowedRoles)
	require.Equal(t, "1", poc.Version)
	require.Empty(t, poc.Checksum)
	require.True(t, json.Valid(poc.InputSchema))
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func TestGetListAndCopySemantics(t *testing.T) {
	_, ok := Get("does_not_exist")
	require.False(t, ok)

	m, ok := Get("http_fetch")
	require.True(t, ok)
	require.Equal(t, "http_fetch", m.Name)
	require.NoError(t, Validate(m))

	m.AllowedRoles[0] = "tampered"
	m.ArgvPrefix[0] = "tampered"
	m.InputSchema[0] = 'x'
	again, ok := Get("http_fetch")
	require.True(t, ok)
	require.Equal(t, "recon", again.AllowedRoles[0])
	require.Equal(t, "/usr/local/bin/rt-fetch", again.ArgvPrefix[0])
	require.Equal(t, byte('{'), again.InputSchema[0])

	list := List()
	require.GreaterOrEqual(t, len(list), 6)
	idx := -1
	for i := range list {
		if list[i].Name == "http_fetch" {
			idx = i
			break
		}
	}
	require.NotEqual(t, -1, idx)
	list[idx].Name = "tampered"
	list[idx].AllowedRoles[0] = "tampered"
	list[idx].ArgvPrefix[0] = "tampered"
	list[idx].InputSchema[0] = 'x'
	fresh := List()
	require.GreaterOrEqual(t, len(fresh), 6)
	freshIdx := -1
	for i := range fresh {
		if fresh[i].Name == "http_fetch" {
			freshIdx = i
			break
		}
	}
	require.NotEqual(t, -1, freshIdx)
	require.Equal(t, "http_fetch", fresh[freshIdx].Name)
	require.Equal(t, "recon", fresh[freshIdx].AllowedRoles[0])
	require.Equal(t, "/usr/local/bin/rt-fetch", fresh[freshIdx].ArgvPrefix[0])
	require.Equal(t, byte('{'), fresh[freshIdx].InputSchema[0])
	again2, ok := Get("http_fetch")
	require.True(t, ok)
	require.Equal(t, "http_fetch", again2.Name)
	require.Equal(t, "recon", again2.AllowedRoles[0])
	require.Equal(t, "/usr/local/bin/rt-fetch", again2.ArgvPrefix[0])
	require.Equal(t, byte('{'), again2.InputSchema[0])
}

func TestValidateManifestsRejectsDuplicateNames(t *testing.T) {
	first := validHTTPFetch(t)
	second, ok := Get("osv_scanner")
	require.True(t, ok)
	second = cloneManifest(second)
	require.NoError(t, validateManifests([]Manifest{first, second}))
	err := validateManifests([]Manifest{first, first})
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "duplicate")
}

func TestValidateRejectsInvalidManifests(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Manifest)
		want   string
	}{
		{"empty name", func(m *Manifest) { m.Name = "" }, "name"},
		{"whitespace name", func(m *Manifest) { m.Name = "   " }, "name"},
		{"missing description", func(m *Manifest) { m.Description = "" }, "description"},
		{"missing pack", func(m *Manifest) { m.Pack = "" }, "pack"},
		{"missing class", func(m *Manifest) { m.Class = "" }, "class"},
		{"invalid class", func(m *Manifest) { m.Class = "offensive" }, "class"},
		{"missing image", func(m *Manifest) { m.Image = "" }, "image"},
		{"missing binary", func(m *Manifest) { m.Binary = "" }, "binary"},
		{"missing output parser", func(m *Manifest) { m.OutputParser = "" }, "output_parser"},
		{"missing version", func(m *Manifest) { m.Version = "" }, "version"},
		{"whitespace version", func(m *Manifest) { m.Version = "   " }, "version"},
		{"missing argv prefix", func(m *Manifest) { m.ArgvPrefix = nil }, "argv_prefix"},
		{"empty argv prefix", func(m *Manifest) { m.ArgvPrefix = []string{} }, "argv_prefix"},
		{"argv prefix first mismatch", func(m *Manifest) { m.ArgvPrefix[0] = "/usr/local/bin/other" }, "argv_prefix"},
		{"empty argv element", func(m *Manifest) { m.ArgvPrefix = append(m.ArgvPrefix, "") }, "argv_prefix"},
		{"invalid risk", func(m *Manifest) { m.Risk = "unknown" }, "risk"},
		{"invalid risk case", func(m *Manifest) { m.Risk = "HIGH" }, "risk"},
		{"invalid network mode", func(m *Manifest) { m.NetworkMode = "direct" }, "network_mode"},
		{"missing network mode", func(m *Manifest) { m.NetworkMode = "" }, "network_mode"},
		{"zero timeout", func(m *Manifest) { m.TimeoutMaxS = 0 }, "timeout_max_s"},
		{"negative timeout", func(m *Manifest) { m.TimeoutMaxS = -1 }, "timeout_max_s"},
		{"zero max output bytes", func(m *Manifest) { m.MaxOutputBytes = 0 }, "max_output_bytes"},
		{"negative max output bytes", func(m *Manifest) { m.MaxOutputBytes = -10 }, "max_output_bytes"},
		{"empty allowed roles", func(m *Manifest) { m.AllowedRoles = nil }, "allowed_roles"},
		{"empty allowed role entry", func(m *Manifest) { m.AllowedRoles = []string{""} }, "allowed_roles"},
		{"unknown allowed role", func(m *Manifest) { m.AllowedRoles = []string{"recon", "root"} }, "allowed_roles"},
		{"duplicate allowed role", func(m *Manifest) { m.AllowedRoles = []string{"recon", "recon"} }, "allowed_roles"},
		{"empty input schema", func(m *Manifest) { m.InputSchema = nil }, "input_schema"},
		{"invalid input schema json", func(m *Manifest) { m.InputSchema = json.RawMessage(`{"type":"object"`) }, "input_schema"},
		{"malformed checksum missing prefix", func(m *Manifest) { m.Checksum = strings.Repeat("a", 64) }, "checksum"},
		{"malformed checksum legacy marker", func(m *Manifest) { m.Checksum = "sha256:local-asset" }, "checksum"},
		{"malformed checksum too short", func(m *Manifest) { m.Checksum = "sha256:" + strings.Repeat("a", 63) }, "checksum"},
		{"malformed checksum too long", func(m *Manifest) { m.Checksum = "sha256:" + strings.Repeat("a", 65) }, "checksum"},
		{"malformed checksum uppercase hex", func(m *Manifest) { m.Checksum = "sha256:" + strings.Repeat("A", 64) }, "checksum"},
		{"malformed checksum non hex", func(m *Manifest) { m.Checksum = "sha256:" + strings.Repeat("g", 64) }, "checksum"},
		{"malformed checksum uppercase algorithm", func(m *Manifest) { m.Checksum = "SHA256:" + strings.Repeat("a", 64) }, "checksum"},
		{"malformed checksum whitespace", func(m *Manifest) { m.Checksum = " sha256:" + strings.Repeat("a", 64) }, "checksum"},
		{"input schema not object", func(m *Manifest) { m.InputSchema = json.RawMessage(`{"type":"array"}`) }, "object"},
		{"input schema missing type", func(m *Manifest) { m.InputSchema = json.RawMessage(`{"properties":{},"additionalProperties":false}`) }, "object"},
		{"input schema additionalProperties true", func(m *Manifest) {
			m.InputSchema = json.RawMessage(`{"type":"object","properties":{},"additionalProperties":true}`)
		}, "additionalproperties"},
		{"input schema additionalProperties missing", func(m *Manifest) {
			m.InputSchema = json.RawMessage(`{"type":"object","properties":{}}`)
		}, "additionalproperties"},
		{"input schema additionalProperties not bool", func(m *Manifest) {
			m.InputSchema = json.RawMessage(`{"type":"object","properties":{},"additionalProperties":"false"}`)
		}, "additionalproperties"},
		{"input schema does not compile", func(m *Manifest) {
			m.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"x":{"type":"not-a-type"}}}`)
		}, "input_schema"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := validHTTPFetch(t)
			tc.mutate(&m)
			err := Validate(m)
			require.Error(t, err)
			require.Contains(t, strings.ToLower(err.Error()), tc.want)
		})
	}
}

func TestValidatePocRunnerSpecialCase(t *testing.T) {
	m, ok := Get("poc_runner")
	require.True(t, ok)
	require.NoError(t, Validate(cloneManifest(m)))

	bad := cloneManifest(m)
	bad.ArgvPrefix = []string{"/bin/sh"}
	err := Validate(bad)
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "argv_prefix")

	bad = cloneManifest(m)
	bad.Binary = "/usr/bin/python3"
	err = Validate(bad)
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "binary")
}

func TestValidateAcceptsKnownRoles(t *testing.T) {
	m := validHTTPFetch(t)
	m.AllowedRoles = []string{"supervisor", "planner", "recon", "analyst", "exploit", "verifier", "reporter", "curator"}
	require.NoError(t, Validate(m))
}

func TestToolCatalogAcceptsSpecialistRolesOnlyForAllowedManifests(t *testing.T) {
	for _, role := range []string{"lab_replay", "rea_analyst"} {
		m := validHTTPFetch(t)
		m.AllowedRoles = []string{role}
		require.NoError(t, Validate(m), "sole specialist role %q must validate", role)

		for _, other := range []string{"planner", "recon", "analyst", "exploit", "verifier", "lab_replay", "rea_analyst"} {
			if other == role {
				continue
			}
			m.AllowedRoles = []string{role, other}
			err := Validate(m)
			require.Error(t, err, "specialist role %q combined with %q must fail closed", role, other)
			require.Contains(t, strings.ToLower(err.Error()), "allowed_roles")
		}
	}
}

func TestValidateAcceptsOptionalChecksum(t *testing.T) {
	m := validHTTPFetch(t)
	require.NoError(t, Validate(m), "manifest without checksum must validate")

	m.Checksum = ""
	require.NoError(t, Validate(m), "explicit empty checksum must validate")

	m.Checksum = "sha256:" + strings.Repeat("0123456789abcdef", 4)
	require.NoError(t, Validate(m), "checksum with sha256: and 64 lowercase hex chars must validate")
}

func TestInputSchemaErrorsDoNotMentionArgs(t *testing.T) {
	m := validHTTPFetch(t)
	m.InputSchema = json.RawMessage(`{"type":"object"`)
	err := Validate(m)
	require.Error(t, err)
	require.Contains(t, err.Error(), "input_schema")
	require.NotContains(t, strings.ToLower(err.Error()), "args")
}

func TestBuildArgsHTTPFetch(t *testing.T) {
	m, ok := Get("http_fetch")
	require.True(t, ok)

	t.Run("defaults", func(t *testing.T) {
		got, err := m.BuildArgs(json.RawMessage(`{"url":"https://example.com/"}`))
		require.NoError(t, err)
		require.Equal(t, []string{
			"/usr/local/bin/rt-fetch",
			"-X", "GET",
			"-url", "https://example.com/",
			"-max-bytes", "1048576",
		}, got)
	})

	t.Run("explicit", func(t *testing.T) {
		got, err := m.BuildArgs(json.RawMessage(`{"method":"HEAD","url":"http://example.com:8080/a?b=c&d=e","max_bytes":2048}`))
		require.NoError(t, err)
		require.Equal(t, []string{
			"/usr/local/bin/rt-fetch",
			"-X", "HEAD",
			"-url", "http://example.com:8080/a?b=c&d=e",
			"-max-bytes", "2048",
		}, got)
	})

	t.Run("max bytes bounds", func(t *testing.T) {
		got, err := m.BuildArgs(json.RawMessage(`{"url":"https://example.com","max_bytes":2097152}`))
		require.NoError(t, err)
		require.Equal(t, []string{
			"/usr/local/bin/rt-fetch",
			"-X", "GET",
			"-url", "https://example.com",
			"-max-bytes", "2097152",
		}, got)

		got, err = m.BuildArgs(json.RawMessage(`{"url":"https://example.com","max_bytes":1}`))
		require.NoError(t, err)
		require.Equal(t, []string{
			"/usr/local/bin/rt-fetch",
			"-X", "GET",
			"-url", "https://example.com",
			"-max-bytes", "1",
		}, got)
	})
}

func TestBuildArgsHTTPFetchRejectsInvalid(t *testing.T) {
	m, ok := Get("http_fetch")
	require.True(t, ok)
	cases := []struct {
		name string
		args json.RawMessage
		want string
	}{
		{"nil args", nil, "args"},
		{"empty args", json.RawMessage(``), "args"},
		{"invalid json", json.RawMessage(`{"url":`), "args"},
		{"trailing content", json.RawMessage(`{"url":"https://example.com/"} {}`), "args"},
		{"non-object array", json.RawMessage(`[]`), "object"},
		{"non-object string", json.RawMessage(`"https://example.com/"`), "object"},
		{"missing url", json.RawMessage(`{}`), "url"},
		{"unknown field", json.RawMessage(`{"url":"https://example.com/","extra":true}`), "additional"},
		{"wrong url type", json.RawMessage(`{"url":42}`), "url"},
		{"ftp scheme", json.RawMessage(`{"url":"ftp://example.com/file"}`), "url"},
		{"file scheme", json.RawMessage(`{"url":"file:///etc/passwd"}`), "url"},
		{"scheme relative", json.RawMessage(`{"url":"//example.com/path"}`), "url"},
		{"relative path", json.RawMessage(`{"url":"/relative/path"}`), "url"},
		{"missing host", json.RawMessage(`{"url":"http://"}`), "url"},
		{"empty host with path", json.RawMessage(`{"url":"https:///path"}`), "url"},
		{"url with whitespace", json.RawMessage(`{"url":"https://exa mple.com/"}`), "url"},
		{"bad method post", json.RawMessage(`{"method":"POST","url":"https://example.com/"}`), "method"},
		{"lowercase method", json.RawMessage(`{"method":"get","url":"https://example.com/"}`), "method"},
		{"zero max_bytes", json.RawMessage(`{"url":"https://example.com/","max_bytes":0}`), "max_bytes"},
		{"negative max_bytes", json.RawMessage(`{"url":"https://example.com/","max_bytes":-5}`), "max_bytes"},
		{"too large max_bytes", json.RawMessage(`{"url":"https://example.com/","max_bytes":2097153}`), "max_bytes"},
		{"fractional max_bytes", json.RawMessage(`{"url":"https://example.com/","max_bytes":1.5}`), "max_bytes"},
		{"string max_bytes", json.RawMessage(`{"url":"https://example.com/","max_bytes":"100"}`), "max_bytes"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := m.BuildArgs(tc.args)
			require.Error(t, err)
			require.Nil(t, got)
			if tc.want != "" {
				require.Contains(t, strings.ToLower(err.Error()), tc.want)
			}
		})
	}
}

func TestBuildArgsPocRunner(t *testing.T) {
	m, ok := Get("poc_runner")
	require.True(t, ok)

	t.Run("minimal", func(t *testing.T) {
		got, err := m.BuildArgs(json.RawMessage(`{"script_artifact_id":"art-1","interpreter":"python3"}`))
		require.NoError(t, err)
		require.Equal(t, []string{"python3", "/work/poc"}, got)
	})

	t.Run("explicit args and timeout", func(t *testing.T) {
		got, err := m.BuildArgs(json.RawMessage(`{"script_artifact_id":"art-1","interpreter":"bash","args":["-c","printf hi"],"timeout_s":45}`))
		require.NoError(t, err)
		require.Equal(t, []string{"bash", "/work/poc", "-c", "printf hi"}, got)
	})

	t.Run("empty args", func(t *testing.T) {
		got, err := m.BuildArgs(json.RawMessage(`{"script_artifact_id":"art-1","interpreter":"python3","args":[]}`))
		require.NoError(t, err)
		require.Equal(t, []string{"python3", "/work/poc"}, got)
	})

	t.Run("ten args allowed", func(t *testing.T) {
		got, err := m.BuildArgs(json.RawMessage(`{"script_artifact_id":"art-1","interpreter":"python3","args":["1","2","3","4","5","6","7","8","9","10"]}`))
		require.NoError(t, err)
		require.Equal(t, []string{"python3", "/work/poc", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10"}, got)
	})
}

func TestBuildArgsPocRunnerRejectsInvalid(t *testing.T) {
	m, ok := Get("poc_runner")
	require.True(t, ok)
	cases := []struct {
		name string
		args json.RawMessage
		want string
	}{
		{"nil args", nil, "args"},
		{"missing script artifact id", json.RawMessage(`{"interpreter":"python3"}`), "script_artifact_id"},
		{"empty script artifact id", json.RawMessage(`{"script_artifact_id":"","interpreter":"python3"}`), "script_artifact_id"},
		{"missing interpreter", json.RawMessage(`{"script_artifact_id":"art-1"}`), "interpreter"},
		{"invalid interpreter sh", json.RawMessage(`{"script_artifact_id":"art-1","interpreter":"sh"}`), "interpreter"},
		{"invalid interpreter python", json.RawMessage(`{"script_artifact_id":"art-1","interpreter":"python"}`), "interpreter"},
		{"invalid interpreter with flags", json.RawMessage(`{"script_artifact_id":"art-1","interpreter":"bash -c"}`), "interpreter"},
		{"unknown field", json.RawMessage(`{"script_artifact_id":"art-1","interpreter":"bash","extra":1}`), "additional"},
		{"more than ten args", json.RawMessage(`{"script_artifact_id":"art-1","interpreter":"bash","args":["1","2","3","4","5","6","7","8","9","10","11"]}`), "args"},
		{"args not array", json.RawMessage(`{"script_artifact_id":"art-1","interpreter":"bash","args":"-c"}`), "args"},
		{"args non-string item", json.RawMessage(`{"script_artifact_id":"art-1","interpreter":"bash","args":[1]}`), "args"},
		{"timeout zero", json.RawMessage(`{"script_artifact_id":"art-1","interpreter":"bash","timeout_s":0}`), "timeout_s"},
		{"timeout too large", json.RawMessage(`{"script_artifact_id":"art-1","interpreter":"bash","timeout_s":121}`), "timeout_s"},
		{"timeout negative", json.RawMessage(`{"script_artifact_id":"art-1","interpreter":"bash","timeout_s":-1}`), "timeout_s"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := m.BuildArgs(tc.args)
			require.Error(t, err)
			require.Nil(t, got)
			if tc.want != "" {
				require.Contains(t, strings.ToLower(err.Error()), tc.want)
			}
		})
	}
}

func TestCLIIntelManifestsContract(t *testing.T) {
	dockerfile, err := os.ReadFile(filepath.Join("..", "..", "docker", "intel-tools.Dockerfile"))
	require.NoError(t, err)
	sum := sha256.Sum256(dockerfile)
	wantChecksum := "sha256:" + hex.EncodeToString(sum[:])
	for _, name := range []string{"osv_scanner", "trivy_scan", "vulnx_query", "vulnx_scan"} {
		t.Run(name, func(t *testing.T) {
			m, ok := Get(name)
			require.True(t, ok)
			require.NoError(t, Validate(m))
			require.Equal(t, "cve-research", m.Pack)
			require.Equal(t, "intel", m.Class)
			require.Equal(t, "pwnix-intel-tools:local", m.Image)
			require.Equal(t, "medium", m.Risk)
			require.Equal(t, "research", m.NetworkMode)
			require.True(t, m.RequiresApproval)
			require.NotEmpty(t, m.Checksum)
			require.True(t, checksumPattern.MatchString(m.Checksum))
			require.Equal(t, wantChecksum, m.Checksum, "manifest checksum must match docker/intel-tools.Dockerfile")
			require.Equal(t, m.Binary, m.ArgvPrefix[0])
			require.NotEmpty(t, m.OutputParser)
			require.NotEmpty(t, m.AllowedRoles)
			// Every manifest in the cve-research pack must be an intel class
			// manifest with no shell interpreter in its argv prefix.
			for _, p := range m.ArgvPrefix[1:] {
				require.NotContains(t, []string{"/bin/sh", "sh", "bash", "python3", "-c"}, p)
			}
			var schema map[string]any
			require.NoError(t, json.Unmarshal(m.InputSchema, &schema))
			props := schema["properties"].(map[string]any)
			if name == "vulnx_query" {
				require.Contains(t, props, "query")
				_, hasPath := props["path"]
				require.False(t, hasPath)
			} else {
				require.Contains(t, props, "input_artifact_id")
				_, hasPath := props["path"]
				require.False(t, hasPath, "scan manifests must not accept arbitrary /work paths")
			}
		})
	}
}

func TestBuildArgsOSVScanner(t *testing.T) {
	m, ok := Get("osv_scanner")
	require.True(t, ok)

	got, err := m.BuildArgs(json.RawMessage(`{"input_artifact_id":"art-1"}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/local/bin/osv-scanner", "scan", "source", "--format", "json", "/work/input",
	}, got)

	got, err = m.BuildArgs(json.RawMessage(`{"input_artifact_id":"art-1","kind":"source","recursive":true}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/local/bin/osv-scanner", "scan", "source", "--format", "json", "--recursive", "/work/input",
	}, got)

	got, err = m.BuildArgs(json.RawMessage(`{"input_artifact_id":"art-1","kind":"lockfile"}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/local/bin/osv-scanner", "scan", "source", "--format", "json", "--lockfile", "/work/input",
	}, got)

	invalid := []json.RawMessage{
		json.RawMessage(`{}`),
		json.RawMessage(`{"input_artifact_id":""}`),
		json.RawMessage(`{"input_artifact_id":"../etc/passwd"}`),
		json.RawMessage(`{"input_artifact_id":"/etc/passwd"}`),
		json.RawMessage(`{"input_artifact_id":"art 1"}`),
		json.RawMessage(`{"input_artifact_id":"art-1;touch /tmp/x"}`),
		json.RawMessage(`{"path":"/work/package-lock.json"}`),
		json.RawMessage(`{"input_artifact_id":"art-1","path":"/etc/passwd"}`),
		json.RawMessage(`{"input_artifact_id":"art-1","kind":"lockfile","recursive":true}`),
		json.RawMessage(`{"input_artifact_id":"art-1","kind":"image"}`),
		json.RawMessage(`{"input_artifact_id":"art-1","recursive":"yes"}`),
		json.RawMessage(`{"input_artifact_id":"art-1","extra":"--offline"}`),
	}
	for _, args := range invalid {
		got, err := m.BuildArgs(args)
		require.Error(t, err, string(args))
		require.Nil(t, got)
	}
}

func TestBuildArgsTrivyScan(t *testing.T) {
	m, ok := Get("trivy_scan")
	require.True(t, ok)

	got, err := m.BuildArgs(json.RawMessage(`{"input_artifact_id":"art-1"}`))
	require.NoError(t, err)
	require.Equal(t, append(append([]string(nil), m.ArgvPrefix...), "/work/input"), got)

	got, err = m.BuildArgs(json.RawMessage(`{"input_artifact_id":"art-1","severity":"high","ignore_unfixed":true}`))
	require.NoError(t, err)
	require.Equal(t, append(append([]string(nil), m.ArgvPrefix...), "--severity", "high", "--ignore-unfixed", "/work/input"), got)

	invalid := []json.RawMessage{
		json.RawMessage(`{}`),
		json.RawMessage(`{"path":"/work/app"}`),
		json.RawMessage(`{"input_artifact_id":"art-1","path":"/work/app"}`),
		json.RawMessage(`{"input_artifact_id":"../etc"}`),
		json.RawMessage(`{"input_artifact_id":"art-1","severity":"critical,high"}`),
		json.RawMessage(`{"input_artifact_id":"art-1","severity":"informational"}`),
		json.RawMessage(`{"input_artifact_id":"art-1","ignore_unfixed":"true"}`),
		json.RawMessage(`{"input_artifact_id":"art-1","scanners":"secret"}`),
	}
	for _, args := range invalid {
		got, err := m.BuildArgs(args)
		require.Error(t, err, string(args))
		require.Nil(t, got)
	}
}

func TestBuildArgsVulnxQuery(t *testing.T) {
	m, ok := Get("vulnx_query")
	require.True(t, ok)

	got, err := m.BuildArgs(json.RawMessage(`{"query":"apache 2.4.49"}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/local/bin/vulnx", "--disable-update-check", "--silent", "--json",
		"search", "--limit", "10", "apache 2.4.49",
	}, got)

	got, err = m.BuildArgs(json.RawMessage(`{"query":"is_kev:true","severity":"critical","kev_only":true,"limit":5}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/local/bin/vulnx", "--disable-update-check", "--silent", "--json",
		"search", "--limit", "5", "--severity", "critical", "--kev=true", "is_kev:true",
	}, got)

	invalid := []json.RawMessage{
		json.RawMessage(`{}`),
		json.RawMessage(`{"query":""}`),
		json.RawMessage(`{"query":"   "}`),
		json.RawMessage(`{"query":"--severity critical"}`),
		json.RawMessage(`{"query":"-rf"}`),
		json.RawMessage(`{"query":"apache\nrm -rf"}`),
		json.RawMessage(`{"query":"apache\t2.4.49"}`),
		json.RawMessage(`{"query":"apache\u00072.4.49"}`),
		json.RawMessage(`{"query":"apache\u001b[31m"}`),
		json.RawMessage(`{"query":"apache","severity":"none"}`),
		json.RawMessage(`{"query":"apache","limit":0}`),
		json.RawMessage(`{"query":"apache","limit":26}`),
		json.RawMessage(`{"query":"apache","limit":1.5}`),
		json.RawMessage(`{"query":"apache","arbitrary":"--all"}`),
	}
	for _, args := range invalid {
		got, err := m.BuildArgs(args)
		require.Error(t, err, string(args))
		require.Nil(t, got)
	}
}

func TestBuildArgsVulnxScan(t *testing.T) {
	m, ok := Get("vulnx_scan")
	require.True(t, ok)

	got, err := m.BuildArgs(json.RawMessage(`{"input_artifact_id":"art-1"}`))
	require.NoError(t, err)
	require.Equal(t, append(append([]string(nil), m.ArgvPrefix...), "/work/input"), got)

	invalid := []json.RawMessage{
		json.RawMessage(`{}`),
		json.RawMessage(`{"path":"/work/proj"}`),
		json.RawMessage(`{"input_artifact_id":"../secret"}`),
		json.RawMessage(`{"input_artifact_id":"art-1;id"}`),
		json.RawMessage(`{"input_artifact_id":"art-1","path":"/home/rt"}`),
		json.RawMessage(`{"input_artifact_id":"art-1","image":"debian:12"}`),
		json.RawMessage(`{"input_artifact_id":"art-1","offline":"--resolve"}`),
	}
	for _, args := range invalid {
		got, err := m.BuildArgs(args)
		require.Error(t, err, string(args))
		require.Nil(t, got)
	}
}

func TestBuildArgsRejectsUnknownBuilderAndInvalidManifest(t *testing.T) {
	m := validHTTPFetch(t)
	m.Name = "unknown_tool"
	require.NoError(t, Validate(m))
	got, err := m.BuildArgs(json.RawMessage(`{"url":"https://example.com/"}`))
	require.Error(t, err)
	require.Nil(t, got)
	require.Contains(t, strings.ToLower(err.Error()), "no argument builder")

	invalid := validHTTPFetch(t)
	invalid.InputSchema = json.RawMessage(`{"type":"object","properties":{},"additionalProperties":true}`)
	got, err = invalid.BuildArgs(json.RawMessage(`{}`))
	require.Error(t, err)
	require.Nil(t, got)
}
