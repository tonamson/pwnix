package toolcatalog

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func reconManifest(t *testing.T, name string) Manifest {
	t.Helper()
	m, ok := Get(name)
	require.True(t, ok, "missing recon manifest %s", name)
	return m
}

func buildReconArgs(t *testing.T, name string, args map[string]any) ([]string, error) {
	t.Helper()
	m := reconManifest(t, name)
	raw, err := json.Marshal(args)
	require.NoError(t, err)
	return m.BuildArgs(raw)
}

func TestReconPassiveManifestsPresentAndValidation(t *testing.T) {
	type want struct {
		class, risk, network, approval, parser string
		requiresApproval                       bool
		timeoutMax                             int
		maxOutput                              int
		attack                                 []string
	}
	wants := map[string]want{
		"subfinder": {"passive", "low", "research", "recon", "subfinder-jsonl", false, 120, 262144, []string{"T1590.001"}},
		"dnsx":      {"passive", "low", "gateway", "recon", "dnsx-jsonl", false, 60, 262144, []string{"T1590.002"}},
		"httpx":     {"active", "medium", "proxy", "web_scan", "httpx-jsonl", true, 120, 524288, []string{"T1592", "T1592.002"}},
		"katana":    {"active", "medium", "proxy", "web_scan", "katana-jsonl", true, 180, 524288, []string{"T1595.001", "T1592.002"}},
		"gau":       {"passive", "low", "research", "recon", "gau-jsonl", false, 120, 524288, []string{"T1590.005"}},
	}
	for name, w := range wants {
		t.Run(name, func(t *testing.T) {
			m := reconManifest(t, name)
			require.NoError(t, Validate(m))
			require.Equal(t, "web-mvp", m.Pack)
			require.Equal(t, w.class, m.Class)
			require.Equal(t, w.risk, m.Risk)
			require.Equal(t, w.network, m.NetworkMode)
			require.Equal(t, w.approval, m.ApprovalClass)
			require.Equal(t, w.approval, m.ActionClasses["_default"])
			require.Equal(t, w.parser, m.OutputParser)
			require.Equal(t, "pwnix-tools-web:local", m.Image)
			require.Equal(t, []string{"recon", "analyst"}, m.AllowedRoles)
			require.Equal(t, w.requiresApproval, m.RequiresApproval)
			require.Equal(t, w.timeoutMax, m.TimeoutMaxS)
			require.Equal(t, w.maxOutput, m.MaxOutputBytes)
			require.Equal(t, "MIT", m.License)
			require.NotEmpty(t, m.LicenseNote)
			require.Equal(t, w.attack, m.AttackTechniqueIDs)
			require.NotNil(t, m.SandboxLimits)
			require.NoError(t, validateSandboxLimits(m.SandboxLimits))
			require.Len(t, m.AllowedRoles, 2)
		})
	}
	dnsx := reconManifest(t, "dnsx")
	require.Equal(t, []string{"udp", "tcp"}, dnsx.GatewayProtocols)
}

func TestReconPassiveBuildersExactArgv(t *testing.T) {
	t.Run("subfinder", func(t *testing.T) {
		argv, err := buildReconArgs(t, "subfinder", map[string]any{"domain": "example.com"})
		require.NoError(t, err)
		require.Equal(t, []string{
			"/usr/local/bin/subfinder", "-d", "example.com",
			"-sources", "crtsh,hackertarget",
			"-silent", "-json", "-disable-update-check", "-no-color",
			"-timeout", "30",
		}, argv)

		argv, err = buildReconArgs(t, "subfinder", map[string]any{"domain": "Example.COM", "timeout_s": 45})
		require.NoError(t, err)
		require.Contains(t, argv, "example.com")
		require.Equal(t, "45", argv[len(argv)-1])
	})

	t.Run("dnsx", func(t *testing.T) {
		argv, err := buildReconArgs(t, "dnsx", map[string]any{"domains": []string{"a.example.com", "b.example.com"}})
		require.NoError(t, err)
		require.Equal(t, []string{
			"/usr/local/bin/dnsx", "-silent", "-json", "-disable-update-check", "-no-color",
			"-retry", "1", "-timeout", "10", "-l", "/work/input/targets.txt",
			"-a", "-aaaa", "-cname",
		}, argv)

		argv, err = buildReconArgs(t, "dnsx", map[string]any{
			"domains": []string{"a.example.com"}, "record_types": []string{"NS", "A"}, "timeout_s": 25,
		})
		require.NoError(t, err)
		require.Equal(t, []string{
			"/usr/local/bin/dnsx", "-silent", "-json", "-disable-update-check", "-no-color",
			"-retry", "1", "-timeout", "25", "-l", "/work/input/targets.txt",
			"-a", "-ns",
		}, argv)
	})

	t.Run("httpx", func(t *testing.T) {
		argv, err := buildReconArgs(t, "httpx", map[string]any{"targets": []string{"https://app.example.com/"}})
		require.NoError(t, err)
		require.Equal(t, []string{
			"/usr/local/bin/httpx", "-silent", "-json", "-disable-update-check", "-no-color",
			"-threads", "1", "-rl", "1", "-timeout", "10", "-l", "/work/input/targets.txt",
			"-status-code", "-title", "-tech-detect",
		}, argv)

		argv, err = buildReconArgs(t, "httpx", map[string]any{
			"targets": []string{"app.example.com"}, "status": false, "title": false, "tech_detect": false,
			"tls": true, "follow_redirects": true, "timeout_s": 30,
		})
		require.NoError(t, err)
		require.Equal(t, []string{
			"/usr/local/bin/httpx", "-silent", "-json", "-disable-update-check", "-no-color",
			"-threads", "1", "-rl", "1", "-timeout", "30", "-l", "/work/input/targets.txt",
			"-tls-grab", "-follow-redirects",
		}, argv)
	})

	t.Run("katana", func(t *testing.T) {
		argv, err := buildReconArgs(t, "katana", map[string]any{"urls": []string{"https://app.example.com/"}})
		require.NoError(t, err)
		require.Equal(t, []string{
			"/usr/local/bin/katana", "-silent", "-jsonl", "-disable-update-check", "-no-color",
			"-c", "1", "-rl", "1", "-timeout", "10", "-d", "2", "-mdp", "100",
			"-u", "/work/input/targets.txt",
		}, argv)

		argv, err = buildReconArgs(t, "katana", map[string]any{
			"urls": []string{"https://app.example.com/"}, "depth": 3, "max_urls": 50, "timeout_s": 30,
		})
		require.NoError(t, err)
		require.Equal(t, []string{
			"/usr/local/bin/katana", "-silent", "-jsonl", "-disable-update-check", "-no-color",
			"-c", "1", "-rl", "1", "-timeout", "30", "-d", "3", "-mdp", "50",
			"-u", "/work/input/targets.txt",
		}, argv)
	})

	t.Run("gau", func(t *testing.T) {
		argv, err := buildReconArgs(t, "gau", map[string]any{"domain": "example.com"})
		require.NoError(t, err)
		require.Equal(t, []string{
			"/usr/local/bin/gau", "--json", "--threads", "1", "--timeout", "30",
			"--providers", "wayback,commoncrawl,otx", "example.com",
		}, argv)

		argv, err = buildReconArgs(t, "gau", map[string]any{
			"domain": "example.com", "providers": []string{"otx", "wayback"}, "limit": 100, "timeout_s": 20,
		})
		require.NoError(t, err)
		require.Equal(t, []string{
			"/usr/local/bin/gau", "--json", "--threads", "1", "--timeout", "20",
			"--providers", "wayback,otx", "example.com",
		}, argv)
	})
}

func TestReconPassiveBuildersRejectInjectionAndUnknownFields(t *testing.T) {
	oversizeTargets := make([]string, 51)
	for i := range oversizeTargets {
		oversizeTargets[i] = "h" + strings.Repeat("a", i+1) + ".example.com"
	}
	cases := []struct {
		name string
		tool string
		args map[string]any
	}{
		{"subfinder unknown field", "subfinder", map[string]any{"domain": "example.com", "debug": true}},
		{"subfinder leading dash", "subfinder", map[string]any{"domain": "-example.com"}},
		{"subfinder newline", "subfinder", map[string]any{"domain": "example.com\n--source"}},
		{"subfinder nul", "subfinder", map[string]any{"domain": "example.com\x00"}},
		{"subfinder url", "subfinder", map[string]any{"domain": "https://example.com/"}},
		{"subfinder timeout low", "subfinder", map[string]any{"domain": "example.com", "timeout_s": 0}},
		{"subfinder timeout high", "subfinder", map[string]any{"domain": "example.com", "timeout_s": 121}},
		{"dnsx empty domains", "dnsx", map[string]any{"domains": []string{}}},
		{"dnsx oversize domains", "dnsx", map[string]any{"domains": oversizeTargets}},
		{"dnsx invalid record type", "dnsx", map[string]any{"domains": []string{"a.example.com"}, "record_types": []string{"ANY"}}},
		{"dnsx duplicate domain", "dnsx", map[string]any{"domains": []string{"a.example.com", "a.example.com"}}},
		{"httpx oversize targets", "httpx", map[string]any{"targets": oversizeTargets}},
		{"httpx ftp scheme", "httpx", map[string]any{"targets": []string{"ftp://example.com/"}}},
		{"httpx userinfo", "httpx", map[string]any{"targets": []string{"https://user:pass@example.com/"}}},
		{"httpx unknown field", "httpx", map[string]any{"targets": []string{"example.com"}, "screenshot": true}},
		{"httpx wrong bool type", "httpx", map[string]any{"targets": []string{"example.com"}, "tls": "yes"}},
		{"katana empty urls", "katana", map[string]any{"urls": []string{}}},
		{"katana depth high", "katana", map[string]any{"urls": []string{"https://example.com/"}, "depth": 9}},
		{"katana max_urls high", "katana", map[string]any{"urls": []string{"https://example.com/"}, "max_urls": 201}},
		{"katana oversize urls", "katana", map[string]any{"urls": oversizeTargets[:11]}},
		{"gau invalid provider", "gau", map[string]any{"domain": "example.com", "providers": []string{"urlscan"}}},
		{"gau oversize limit", "gau", map[string]any{"domain": "example.com", "limit": 5001}},
		{"gau unknown field", "gau", map[string]any{"domain": "example.com", "subs": true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := buildReconArgs(t, tc.tool, tc.args)
			require.Error(t, err)
		})
	}

	// Defensive builder-level rejections (bypassing schema validation).
	m := reconManifest(t, "subfinder")
	_, err := buildSubfinderArgs(m, map[string]any{"domain": "example.com", "extra": "x"}, ArgBuildContext{})
	require.Error(t, err)
	_, err = buildSubfinderArgs(m, map[string]any{"domain": "example.com\x00"}, ArgBuildContext{})
	require.Error(t, err)

	// Wrong manifest identity rejected by builders.
	_, err = buildSubfinderArgs(reconManifest(t, "httpx"), map[string]any{"domain": "example.com"}, ArgBuildContext{})
	require.Error(t, err)
}

func TestM8ValidationExtension(t *testing.T) {
	valid := reconManifest(t, "httpx")
	require.NoError(t, Validate(valid))

	base := valid
	// Missing license/license_note/approval_class/attack IDs/sandbox limits fail.
	m := base
	m.License = ""
	require.Error(t, Validate(m))
	m = base
	m.LicenseNote = ""
	require.Error(t, Validate(m))
	m = base
	m.ApprovalClass = ""
	require.Error(t, Validate(m))
	m = base
	m.ActionClasses = nil
	require.Error(t, Validate(m))
	m = base
	m.AttackTechniqueIDs = nil
	require.Error(t, Validate(m))
	m = base
	m.SandboxLimits = nil
	require.Error(t, Validate(m))
	m = base
	m.SandboxLimits = &SandboxLimits{MemoryBytes: 1024, NanoCPUs: 0.5, PidsLimit: 128}
	require.Error(t, Validate(m))
	m = base
	m.ApprovalClass = "not-a-class"
	require.Error(t, Validate(m))
	m = base
	m.ActionClasses = map[string]string{"_default": "not-a-class"}
	require.Error(t, Validate(m))
	m = base
	m.ActionClasses = map[string]string{"other": "web_scan"}
	require.Error(t, Validate(m))

	// Legacy core manifests in web-mvp remain valid unchanged.
	for _, name := range []string{"http_fetch", "poc_runner"} {
		core, ok := Get(name)
		require.True(t, ok)
		require.NoError(t, Validate(core), "legacy core manifest %s must remain valid", name)
	}

	// ActionPolicyForManifest resolves the declared approval class.
	for name, wantClass := range map[string]string{
		"subfinder": "recon", "dnsx": "recon", "gau": "recon",
		"httpx": "web_scan", "katana": "web_scan",
	} {
		m := reconManifest(t, name)
		resolved, err := ActionPolicyForManifest(m, map[string]any{"_default": "x"})
		require.NoError(t, err, name)
		require.Equal(t, wantClass, resolved.ApprovalClass, name)
		require.Equal(t, wantClass, resolved.ActionClass, name)
		require.Equal(t, "_default", resolved.ActionKey, name)
		require.Equal(t, m.NetworkMode, resolved.NetworkMode, name)
	}
}
