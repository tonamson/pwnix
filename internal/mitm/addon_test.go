package mitm

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/scope"
)

type addonParityCase struct {
	Rules []domain.ScopeRule
	URLs  []string
	Hosts []struct {
		Host string
		Port int
	}
}

func TestAddonScopeFilterParity(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable in test environment; addon ScopeFilter parity requires python3")
	}
	addonPath, err := filepath.Abs(filepath.Join("..", "..", "docker", "mitm", "addon.py"))
	require.NoError(t, err)

	cases := []addonParityCase{
		{
			Rules: []domain.ScopeRule{
				{Type: domain.ScopeDomain, Value: "app.example"},
				{Type: domain.ScopeExclude, Value: "blocked.app.example"},
			},
			URLs: []string{
				"https://app.example/a",
				"http://sub.app.example/",
				"https://blocked.app.example/x",
				"https://app.example.evil/",
				"wss://app.example/ws",
			},
			Hosts: []struct {
				Host string
				Port int
			}{{"app.example", 443}, {"sub.app.example", 80}, {"blocked.app.example", 443}, {"out.example", 443}},
		},
		{
			Rules: []domain.ScopeRule{
				{Type: domain.ScopeURL, Value: "https://app.example/public/api"},
			},
			URLs: []string{
				"https://app.example/public/api",
				"https://app.example/public/api/x",
				"https://app.example/public/api/",
				"https://app.example/public/api/../admin",
				"https://app.example/public/%61pi/x",
				"https://app.example/public/api%2f..%2fadmin",
				"https://app.example//public///api/x",
				"http://app.example/public/api",
				"https://app.example/public/apiary",
				"https://app.example:8443/public/api",
				"https://app.example/public/api%zz",
			},
			Hosts: []struct {
				Host string
				Port int
			}{{"app.example", 443}, {"app.example", 80}},
		},
		{
			Rules: []domain.ScopeRule{
				{Type: domain.ScopeURL, Value: "https://app.example/admin"},
				{Type: domain.ScopeDomain, Value: "app.example"},
			},
			URLs: []string{
				"https://app.example/public/x",
				"https://app.example/admin/x",
				"https://app.example/admin/../public",
				"https://other.example/admin",
			},
			Hosts: []struct {
				Host string
				Port int
			}{{"app.example", 443}},
		},
		{
			Rules: []domain.ScopeRule{
				{Type: domain.ScopeURL, Value: "https://app.example/admin"},
				{Type: domain.ScopeDomain, Value: "api.example"},
			},
			URLs: []string{
				"https://app.example/admin",
				"https://app.example/other",
				"https://api.example/anything",
			},
			Hosts: []struct {
				Host string
				Port int
			}{{"app.example", 443}, {"app.example", 80}, {"api.example", 443}, {"sub.api.example", 443}},
		},
		{
			Rules: []domain.ScopeRule{
				{Type: domain.ScopeIP, Value: "127.0.0.1"},
				{Type: domain.ScopeCIDR, Value: "10.0.0.0/8"},
			},
			URLs: []string{
				"http://127.0.0.1:8080/x",
				"https://10.1.2.3/",
				"https://192.168.1.1/",
			},
			Hosts: []struct {
				Host string
				Port int
			}{{"127.0.0.1", 80}, {"10.9.8.7", 443}, {"8.8.8.8", 443}},
		},
		{
			Rules: []domain.ScopeRule{
				{Type: domain.ScopeDomain, Value: "app.example"},
				{Type: domain.ScopePort, Value: "443"},
			},
			URLs: []string{
				"http://app.example/x",
				"https://app.example/x",
			},
			Hosts: []struct {
				Host string
				Port int
			}{{"app.example", 80}, {"app.example", 443}},
		},
		{
			Rules: []domain.ScopeRule{
				{Type: domain.ScopeURL, Value: "http://127.0.0.1:8080/admin"},
			},
			URLs: []string{
				"http://127.0.0.1:8080/admin/x",
				"http://127.0.0.1:8080/public",
				"http://127.0.0.1:8080/admin/../public",
			},
			Hosts: []struct {
				Host string
				Port int
			}{{"127.0.0.1", 8080}},
		},
		{
			Rules: []domain.ScopeRule{
				{Type: domain.ScopeDomain, Value: "app.example"},
				{Type: domain.ScopeExclude, Value: "https://app.example/private"},
			},
			URLs: []string{
				"https://app.example/private/x",
				"https://app.example/public",
				"https://app.example/private/../public",
				"http://app.example/private",
			},
			Hosts: []struct {
				Host string
				Port int
			}{{"app.example", 443}, {"app.example", 80}},
		},
		{
			Rules: []domain.ScopeRule{
				{Type: domain.ScopeWildcard, Value: "*.example.com"},
			},
			URLs: []string{
				"https://a.example.com/",
				"https://example.com/",
				"https://b.a.example.com/",
			},
			Hosts: []struct {
				Host string
				Port int
			}{{"a.example.com", 443}, {"example.com", 443}, {"A.EXAMPLE.COM.", 443}},
		},
	}

	type pyRule struct {
		Type  string `json:"type"`
		Value string `json:"value"`
		Ports string `json:"ports,omitempty"`
	}
	type pyCase struct {
		Rules []pyRule `json:"rules"`
		URLs  []string `json:"urls"`
		Hosts [][2]any `json:"hosts"`
	}
	var pyCases []pyCase
	for _, tc := range cases {
		pc := pyCase{URLs: tc.URLs}
		for _, rule := range tc.Rules {
			pc.Rules = append(pc.Rules, pyRule{Type: string(rule.Type), Value: rule.Value, Ports: rule.Ports})
		}
		for _, h := range tc.Hosts {
			pc.Hosts = append(pc.Hosts, [2]any{h.Host, h.Port})
		}
		pyCases = append(pyCases, pc)
	}
	payload, err := json.Marshal(map[string]any{"addon_path": addonPath, "cases": pyCases})
	require.NoError(t, err)
	script := `
import importlib.util, json, sys
data = json.load(sys.stdin)
spec = importlib.util.spec_from_file_location("pwnix_mitm_addon", data["addon_path"])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
out = []
for case in data["cases"]:
    scope = mod.ScopeFilter(case["rules"])
    urls = [bool(scope.url_allowed(u)) for u in case["urls"]]
    hosts = [bool(scope.host_allowed(h[0], h[1])) for h in case["hosts"]]
    out.append({"urls": urls, "hosts": hosts})
print(json.dumps(out))
`
	cmd := exec.Command(python, "-c", script)
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	cmd.Stdin = bytes.NewReader(payload)
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, "python addon parity script failed: %s", string(output))
	var pyResults []struct {
		URLs  []bool `json:"urls"`
		Hosts []bool `json:"hosts"`
	}
	require.NoError(t, json.Unmarshal(output, &pyResults))
	require.Len(t, pyResults, len(cases))

	for i, tc := range cases {
		matcher, err := scope.Compile(tc.Rules)
		require.NoError(t, err)
		for j, rawURL := range tc.URLs {
			got := (&Proxy{Scope: matcher}).CheckURL(rawURL) == nil
			require.Equalf(t, got, pyResults[i].URLs[j], "case %d URL %q parity", i, rawURL)
		}
		for j, h := range tc.Hosts {
			got := matcher.CheckHost(h.Host, h.Port).Allowed
			require.Equalf(t, got, pyResults[i].Hosts[j], "case %d host %s:%d parity", i, h.Host, h.Port)
		}
	}
}

func TestAddonBehaviorPython(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable in test environment; addon behavior checks require python3")
	}
	addonPath, err := filepath.Abs(filepath.Join("..", "..", "docker", "mitm", "addon.py"))
	require.NoError(t, err)
	temp := t.TempDir()
	ca, err := NewMemoryCAStore().Ensure(t.Context(), "eng-addon")
	require.NoError(t, err)
	certPath := filepath.Join(temp, "ca-cert.pem")
	require.NoError(t, os.WriteFile(certPath, ca.CertificatePEM, 0o600))
	configPath := filepath.Join(temp, "config.json")
	config := map[string]any{
		"engagement_id":         "eng-addon",
		"ca_ref":                ca.Ref,
		"ca_fingerprint_sha256": ca.FingerprintSHA256,
		"ca_cert_path":          certPath,
		"capture_dir":           filepath.Join(temp, "capture"),
		"max_bytes":             2048,
		"max_body_bytes":        999999,
		"max_ws_frames":         999999,
		"max_ws_frame_bytes":    999999,
		"scope_rules": []map[string]any{
			{"type": "domain", "value": "app.example"},
			{"type": "url", "value": "https://app.example/public/api"},
		},
	}
	encodedConfig, err := json.Marshal(config)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(configPath, encodedConfig, 0o600))

	script := `
import importlib.util, json, sys
data = json.load(sys.stdin)
spec = importlib.util.spec_from_file_location("pwnix_mitm_addon", data["addon_path"])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
mod.WORK_OUT = data["work_out"]
addon = mod.PwnixMITMAddon(data["config_path"])
loaded = addon._ensure_loaded()
addon.running()
result = {
    "loaded": loaded,
    "max_bytes": addon.max_bytes,
    "max_body_bytes": addon.max_body_bytes,
    "max_ws_frames": addon.max_ws_frames,
    "max_ws_frame_bytes": addon.max_ws_frame_bytes,
    "ca_ref": addon.ca_ref,
    "ca_fingerprint": addon.ca_fingerprint,
}
class NoRead:
    headers = {"content-length": "999999"}
    @property
    def raw_content(self):
        raise AssertionError("raw_content must not be read when content-length exceeds limit")
text, truncated = addon._bounded_body_text(NoRead())
result["large_body"] = [text, truncated]
text_bin, trunc_bin = addon._bound_ws_payload(b"a" * 4096, False)
result["ws_binary"] = [text_bin, trunc_bin]
import base64
try:
    decoded = base64.b64decode(text_bin, validate=True)
    result["ws_binary_valid_b64"] = True
except Exception:
    result["ws_binary_valid_b64"] = False
escaping = False
try:
    mod._safe_capture_dir(data["work_out"] + "/../escape")
except Exception:
    escaping = True
result["escape_rejected"] = escaping
# Simulate one bounded record and atomic HAR flush (metadata only).
addon.http_records.append({
    "startedDateTime": "2026-12-20T12:00:00Z",
    "time": 0,
    "request": {"method": "GET", "url": "https://app.example/public/api/x", "httpVersion": "HTTP/1.1", "headers": [], "postData": {"mimeType": "", "text": ""}},
    "response": {"status": 200, "httpVersion": "HTTP/1.1", "headers": [], "content": {"size": 0, "mimeType": "", "text": ""}},
    "_webSocketMessages": [],
})
addon._limitation("static_test_limit")
addon.done()
result["capture_dir"] = addon.capture_dir
print(json.dumps(result))
`
	cmd := exec.Command(python, "-c", script)
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	cmd.Stdin = bytes.NewReader(mustJSON(t, map[string]any{
		"addon_path": addonPath, "config_path": configPath, "work_out": temp,
	}))
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, "python addon behavior script failed: %s", string(output))
	var got struct {
		Loaded           bool   `json:"loaded"`
		MaxBytes         int    `json:"max_bytes"`
		MaxBodyBytes     int    `json:"max_body_bytes"`
		MaxWSFrames      int    `json:"max_ws_frames"`
		MaxWSFrameBytes  int    `json:"max_ws_frame_bytes"`
		CARef            string `json:"ca_ref"`
		CAFingerprint    string `json:"ca_fingerprint"`
		LargeBody        []any  `json:"large_body"`
		WSBinary         []any  `json:"ws_binary"`
		WSBinaryValidB64 bool   `json:"ws_binary_valid_b64"`
		EscapeRejected   bool   `json:"escape_rejected"`
		CaptureDir       string `json:"capture_dir"`
	}
	require.NoError(t, json.Unmarshal(output, &got))
	require.True(t, got.Loaded)
	require.Equal(t, 2048, got.MaxBytes)
	require.LessOrEqual(t, got.MaxBodyBytes, 2048)
	require.LessOrEqual(t, got.MaxWSFrames, 2048)
	require.LessOrEqual(t, got.MaxWSFrames, 1024)
	require.LessOrEqual(t, got.MaxWSFrameBytes, 2048)
	require.Equal(t, ca.Ref, got.CARef)
	require.Equal(t, ca.FingerprintSHA256, got.CAFingerprint)
	require.Equal(t, []any{"", true}, got.LargeBody)
	require.Equal(t, true, got.WSBinary[1])
	require.True(t, got.WSBinaryValidB64)
	require.True(t, got.EscapeRejected)
	readyPath := filepath.Join(got.CaptureDir, "ready.json")
	readyData, err := os.ReadFile(readyPath)
	require.NoError(t, err)
	var ready struct {
		Ready         bool   `json:"ready"`
		EngagementID  string `json:"engagement_id"`
		CARef         string `json:"ca_ref"`
		CAFingerprint string `json:"ca_fingerprint_sha256"`
	}
	require.NoError(t, json.Unmarshal(readyData, &ready))
	require.True(t, ready.Ready)
	require.Equal(t, "eng-addon", ready.EngagementID)
	require.Equal(t, ca.Ref, ready.CARef)
	require.Equal(t, ca.FingerprintSHA256, ready.CAFingerprint)

	harPath := filepath.Join(got.CaptureDir, "capture.har")
	harData, err := os.ReadFile(harPath)
	require.NoError(t, err)
	_, err = os.Stat(harPath + ".tmp")
	require.True(t, os.IsNotExist(err), "atomic HAR must not leave temp file")
	parsed, err := ParseHAR(harData, 1<<20)
	require.NoError(t, err)
	require.Equal(t, "eng-addon", parsed.EngagementID)
	require.Equal(t, ca.Ref, parsed.CARef)
	require.Len(t, parsed.HTTP, 1)
	require.Contains(t, strings.Join(parsed.Limitations, " "), "static_test_limit")
}

func TestAddonRunningFailsClosedOnInvalidConfig(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable in test environment; addon fail-closed checks require python3")
	}
	addonPath, err := filepath.Abs(filepath.Join("..", "..", "docker", "mitm", "addon.py"))
	require.NoError(t, err)
	temp := t.TempDir()
	configPath := filepath.Join(temp, "bad-config.json")
	secret := "secret-engagement-sentinel"
	require.NoError(t, os.WriteFile(configPath, []byte(`{"engagement_id":"`+secret+`","ca_ref":""}`), 0o600))
	script := `
import importlib.util, sys
spec = importlib.util.spec_from_file_location("pwnix_mitm_addon", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
addon = mod.PwnixMITMAddon(sys.argv[2])
addon.running()
print("unexpected")
`
	cmd := exec.Command(python, "-c", script, addonPath, configPath)
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	output, err := cmd.CombinedOutput()
	require.Error(t, err, "invalid addon config must terminate the process")
	require.Contains(t, string(output), "readiness failed")
	require.NotContains(t, string(output), secret)
	require.NotContains(t, string(output), "unexpected")
}

func TestGotoolImageProvidesPython3ForAddonTests(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "docker", "gotool.Dockerfile"))
	require.NoError(t, err)
	require.Contains(t, string(data), "python3")
	require.Contains(t, string(data), "apk add --no-cache")
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	require.NoError(t, err)
	return data
}
