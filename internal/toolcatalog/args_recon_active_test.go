package toolcatalog

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func buildActiveArgs(t *testing.T, name string, args map[string]any) ([]string, error) {
	t.Helper()
	m := reconManifest(t, name)
	raw, err := json.Marshal(args)
	require.NoError(t, err)
	return m.BuildArgs(raw)
}

func TestReconActiveManifestsPresentAndValidation(t *testing.T) {
	type want struct {
		pack, class, risk, network, approval, parser, image, binary string
		roles                                                       []string
		requiresApproval                                            bool
		timeoutMax                                                  int
		maxOutput                                                   int
		attack                                                      []string
	}
	wants := map[string]want{
		"ffuf": {"web-mvp", "active", "high", "proxy", "web_scan", "ffuf-json", "pwnix-tools-web:local", "/usr/local/bin/ffuf",
			[]string{"exploit", "verifier"}, true, 180, 262144, []string{"T1595.003"}},
		"nuclei": {"web-mvp", "active", "high", "proxy", "web_scan", "nuclei-jsonl", "pwnix-tools-web:local", "/usr/local/bin/nuclei",
			[]string{"exploit", "verifier"}, true, 300, 524288, []string{"T1190", "T1595.002"}},
		"sqlmap": {"web-mvp", "active", "high", "proxy", "exploit", "sqlmap-text", "pwnix-tools-web-gpl:local", "/usr/local/bin/sqlmap",
			[]string{"exploit", "verifier"}, true, 300, 262144, []string{"T1190"}},
		"dns_axfr": {"recon-ext", "active", "high", "gateway", "scan", "dig-axfr", "pwnix-tools-web:local", "/usr/bin/dig",
			[]string{"recon", "analyst", "exploit"}, true, 30, 262144, []string{"T1590.001", "T1590.002"}},
		"pcap_analyze": {"recon-ext", "passive", "medium", "offline", "scan", "tshark-json", "pwnix-tools-pcap:local", "/usr/bin/tshark",
			[]string{"recon", "analyst", "exploit", "verifier"}, true, 60, 524288, []string{"T1040"}},
	}
	for name, w := range wants {
		t.Run(name, func(t *testing.T) {
			m := reconManifest(t, name)
			require.NoError(t, Validate(m))
			require.Equal(t, w.pack, m.Pack)
			require.Equal(t, w.class, m.Class)
			require.Equal(t, w.risk, m.Risk)
			require.Equal(t, w.network, m.NetworkMode)
			require.Equal(t, w.approval, m.ApprovalClass)
			require.Equal(t, w.approval, m.ActionClasses["_default"])
			require.Equal(t, w.parser, m.OutputParser)
			require.Equal(t, w.image, m.Image)
			require.Equal(t, w.binary, m.Binary)
			require.Equal(t, w.roles, m.AllowedRoles)
			require.Equal(t, w.requiresApproval, m.RequiresApproval)
			require.Equal(t, w.timeoutMax, m.TimeoutMaxS)
			require.Equal(t, w.maxOutput, m.MaxOutputBytes)
			require.Equal(t, w.attack, m.AttackTechniqueIDs)
			require.NotNil(t, m.SandboxLimits)
			require.NoError(t, validateSandboxLimits(m.SandboxLimits))
		})
	}
	require.Equal(t, []string{"tcp"}, reconManifest(t, "dns_axfr").GatewayProtocols)
	require.Equal(t, []string{"wordlist_id"}, reconManifest(t, "ffuf").DataInputs)
	require.Equal(t, "/work/input/capture.pcap", reconManifest(t, "pcap_analyze").RawInputPath)
}

func TestReconActiveBuildersExactArgv(t *testing.T) {
	t.Run("ffuf", func(t *testing.T) {
		argv, err := buildActiveArgs(t, "ffuf", map[string]any{
			"url_template": "https://app.example.com/FUZZ", "wordlist_id": "dir-small",
		})
		require.NoError(t, err)
		require.Equal(t, []string{
			"/usr/local/bin/ffuf", "-s", "-noninteractive", "-of", "json", "-o", "/work/out/ffuf.json",
			"-w", "/work/data/dir-small", "-u", "https://app.example.com/FUZZ", "-X", "GET",
			"-mc", "200,204,301,302,307,401,403", "-rate", "1", "-t", "1", "-p", "1", "-timeout", "10",
		}, argv)

		argv, err = buildActiveArgs(t, "ffuf", map[string]any{
			"url_template": "https://app.example.com/FUZZ", "wordlist_id": "dir-medium",
			"method": "POST", "match_codes": []int{403, 200}, "timeout_s": 30,
		})
		require.NoError(t, err)
		require.Equal(t, []string{
			"/usr/local/bin/ffuf", "-s", "-noninteractive", "-of", "json", "-o", "/work/out/ffuf.json",
			"-w", "/work/data/dir-medium", "-u", "https://app.example.com/FUZZ", "-X", "POST",
			"-mc", "200,403", "-rate", "1", "-t", "1", "-p", "1", "-timeout", "30",
		}, argv)
	})

	t.Run("nuclei", func(t *testing.T) {
		argv, err := buildActiveArgs(t, "nuclei", map[string]any{
			"targets": []string{"https://app.example.com/"}, "template_group_ids": []string{"takeover", "cves"},
		})
		require.NoError(t, err)
		require.Equal(t, []string{
			"/usr/local/bin/nuclei", "-duc", "-silent", "-jsonl", "-nc", "-ni", "-no-interactsh",
			"-c", "1", "-rl", "1", "-timeout", "10", "-l", "/work/input/targets.txt",
			"-t", "/opt/rt-nuclei-templates/cves", "-t", "/opt/rt-nuclei-templates/takeover",
		}, argv)

		argv, err = buildActiveArgs(t, "nuclei", map[string]any{
			"targets": []string{"app.example.com"}, "template_group_ids": []string{"takeover"},
			"severities": []string{"high", "info"}, "timeout_s": 45,
		})
		require.NoError(t, err)
		require.Equal(t, []string{
			"/usr/local/bin/nuclei", "-duc", "-silent", "-jsonl", "-nc", "-ni", "-no-interactsh",
			"-c", "1", "-rl", "1", "-timeout", "45", "-l", "/work/input/targets.txt",
			"-t", "/opt/rt-nuclei-templates/takeover", "-severity", "info,high",
		}, argv)
	})

	t.Run("sqlmap", func(t *testing.T) {
		argv, err := buildActiveArgs(t, "sqlmap", map[string]any{"url": "https://app.example.com/item?id=1"})
		require.NoError(t, err)
		require.Equal(t, []string{
			"/usr/local/bin/sqlmap", "-u", "https://app.example.com/item?id=1",
			"--batch", "--disable-coloring", "--output-dir=/work/out", "--timeout=30",
			"--retries=1", "--threads=1", "--delay=1", "--level=1", "--risk=1",
			"--technique=BEUST", "--proxy={{PWNIX_PROXY_URL}}",
		}, argv)

		argv, err = buildActiveArgs(t, "sqlmap", map[string]any{
			"url": "https://app.example.com/login", "method": "POST", "data": "user=admin&pass=x",
			"level": 2, "timeout_s": 60,
		})
		require.NoError(t, err)
		require.Equal(t, []string{
			"/usr/local/bin/sqlmap", "-u", "https://app.example.com/login",
			"--batch", "--disable-coloring", "--output-dir=/work/out", "--timeout=60",
			"--retries=1", "--threads=1", "--delay=1", "--level=2", "--risk=1",
			"--technique=BEUST", "--proxy={{PWNIX_PROXY_URL}}",
			"--method=POST", "--data=user=admin&pass=x",
		}, argv)
	})

	t.Run("dns_axfr", func(t *testing.T) {
		argv, err := buildActiveArgs(t, "dns_axfr", map[string]any{
			"domain": "example.com", "nameserver": "198.51.100.53",
		})
		require.NoError(t, err)
		require.Equal(t, []string{
			"/usr/bin/dig", "+nocmd", "+noall", "+answer", "+tcp", "+tries=1", "+time=5",
			"-p", "53", "-t", "AXFR", "example.com", "@198.51.100.53",
		}, argv)

		argv, err = buildActiveArgs(t, "dns_axfr", map[string]any{
			"domain": "Example.COM", "nameserver": "2001:db8::1", "ports": "53",
		})
		require.NoError(t, err)
		require.Equal(t, "example.com", argv[len(argv)-2])
		require.Equal(t, "@2001:db8::1", argv[len(argv)-1])
	})

	t.Run("pcap_analyze", func(t *testing.T) {
		argv, err := buildActiveArgs(t, "pcap_analyze", map[string]any{"input_artifact_id": "art-capture-1"})
		require.NoError(t, err)
		require.Equal(t, []string{
			"/usr/bin/tshark", "-n", "-r", "/work/input/capture.pcap", "-c", "200", "-T", "json",
		}, argv)

		argv, err = buildActiveArgs(t, "pcap_analyze", map[string]any{"input_artifact_id": "art-capture-1", "max_packets": 50})
		require.NoError(t, err)
		require.Equal(t, []string{
			"/usr/bin/tshark", "-n", "-r", "/work/input/capture.pcap", "-c", "50", "-T", "json",
		}, argv)
		for _, arg := range argv {
			require.NotEqual(t, "-i", arg, "tshark must never run in live interface mode")
		}
	})
}

func TestSQLMapForbiddenFlagsNeverEmitted(t *testing.T) {
	forbidden := []string{
		"--os-", "--file-", "--dump", "--sql-", "--tamper", "--eval", "--priv-esc",
		"--forms", "--crawl", "--users", "--passwords", "--dbs", "--tables", "--columns",
		"--schema", "--current-", "--is-dba", "--hostname",
	}
	for _, method := range []string{"GET", "POST"} {
		for _, level := range []int{1, 2} {
			for _, timeout := range []int{10, 120} {
				args := map[string]any{
					"url": "https://app.example.com/item?id=1", "method": method,
					"level": level, "timeout_s": timeout,
				}
				if method == "POST" {
					args["data"] = "id=1"
				}
				argv, err := buildActiveArgs(t, "sqlmap", args)
				require.NoError(t, err, "method=%s level=%d timeout=%d", method, level, timeout)
				joined := strings.Join(argv, " ")
				for _, flag := range forbidden {
					require.NotContains(t, joined, flag, "forbidden sqlmap flag %s emitted in %v", flag, argv)
				}
				require.Contains(t, argv, "--proxy={{PWNIX_PROXY_URL}}")
			}
		}
	}
}

func TestReconActiveBuildersRejectInvalidArgs(t *testing.T) {
	cases := []struct {
		name string
		tool string
		args map[string]any
	}{
		{"ffuf missing FUZZ", "ffuf", map[string]any{"url_template": "https://app.example.com/admin", "wordlist_id": "dir-small"}},
		{"ffuf ftp scheme", "ffuf", map[string]any{"url_template": "ftp://app.example.com/FUZZ", "wordlist_id": "dir-small"}},
		{"ffuf userinfo", "ffuf", map[string]any{"url_template": "https://user:pass@app.example.com/FUZZ", "wordlist_id": "dir-small"}},
		{"ffuf bad wordlist", "ffuf", map[string]any{"url_template": "https://app.example.com/FUZZ", "wordlist_id": "users-huge"}},
		{"ffuf duplicate codes", "ffuf", map[string]any{"url_template": "https://app.example.com/FUZZ", "wordlist_id": "dir-small", "match_codes": []int{200, 200}}},
		{"ffuf code range", "ffuf", map[string]any{"url_template": "https://app.example.com/FUZZ", "wordlist_id": "dir-small", "match_codes": []int{99}}},
		{"ffuf newline", "ffuf", map[string]any{"url_template": "https://app.example.com/FUZZ\n-o", "wordlist_id": "dir-small"}},
		{"ffuf unknown field", "ffuf", map[string]any{"url_template": "https://app.example.com/FUZZ", "wordlist_id": "dir-small", "extensions": "php"}},
		{"nuclei bad group", "nuclei", map[string]any{"targets": []string{"app.example.com"}, "template_group_ids": []string{"code"}}},
		{"nuclei dup group", "nuclei", map[string]any{"targets": []string{"app.example.com"}, "template_group_ids": []string{"takeover", "takeover"}}},
		{"nuclei bad severity", "nuclei", map[string]any{"targets": []string{"app.example.com"}, "template_group_ids": []string{"takeover"}, "severities": []string{"unknown"}}},
		{"nuclei leading dash", "nuclei", map[string]any{"targets": []string{"-app.example.com"}, "template_group_ids": []string{"takeover"}}},
		{"nuclei empty groups", "nuclei", map[string]any{"targets": []string{"app.example.com"}, "template_group_ids": []string{}}},
		{"sqlmap ftp", "sqlmap", map[string]any{"url": "ftp://app.example.com/"}},
		{"sqlmap userinfo", "sqlmap", map[string]any{"url": "https://user:pass@app.example.com/"}},
		{"sqlmap newline", "sqlmap", map[string]any{"url": "https://app.example.com/\n"}},
		{"sqlmap POST without data", "sqlmap", map[string]any{"url": "https://app.example.com/", "method": "POST"}},
		{"sqlmap GET with data", "sqlmap", map[string]any{"url": "https://app.example.com/", "data": "id=1"}},
		{"sqlmap level 3", "sqlmap", map[string]any{"url": "https://app.example.com/", "level": 3}},
		{"sqlmap risk 2", "sqlmap", map[string]any{"url": "https://app.example.com/", "risk": 2}},
		{"sqlmap technique other", "sqlmap", map[string]any{"url": "https://app.example.com/", "technique": "B"}},
		{"sqlmap timeout low", "sqlmap", map[string]any{"url": "https://app.example.com/", "timeout_s": 5}},
		{"sqlmap unknown field", "sqlmap", map[string]any{"url": "https://app.example.com/", "dump": true}},
		{"dns_axfr hostname nameserver", "dns_axfr", map[string]any{"domain": "example.com", "nameserver": "ns.example.com"}},
		{"dns_axfr bad domain", "dns_axfr", map[string]any{"domain": "https://example.com", "nameserver": "198.51.100.53"}},
		{"dns_axfr bad port", "dns_axfr", map[string]any{"domain": "example.com", "nameserver": "198.51.100.53", "ports": "5353"}},
		{"dns_axfr unknown field", "dns_axfr", map[string]any{"domain": "example.com", "nameserver": "198.51.100.53", "type": "IXFR"}},
		{"pcap bad artifact", "pcap_analyze", map[string]any{"input_artifact_id": "../etc/passwd"}},
		{"pcap max_packets high", "pcap_analyze", map[string]any{"input_artifact_id": "art-1", "max_packets": 1001}},
		{"pcap unknown field", "pcap_analyze", map[string]any{"input_artifact_id": "art-1", "interface": "eth0"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := buildActiveArgs(t, tc.tool, tc.args)
			require.Error(t, err)
		})
	}

	// Defensive builder-level rejections bypassing schema validation.
	m := reconManifest(t, "nuclei")
	_, err := buildNucleiArgs(m, map[string]any{
		"targets": []any{"app.example.com"}, "template_group_ids": []any{"takeover"}, "extra": true,
	}, ArgBuildContext{})
	require.Error(t, err)
	m2 := reconManifest(t, "sqlmap")
	_, err = buildSQLMapArgs(m2, map[string]any{"url": "https://app.example.com/", "method": "POST", "data": ""}, ArgBuildContext{})
	require.Error(t, err)
}
