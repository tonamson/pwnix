package toolcatalog

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func web2Manifest(t *testing.T, name string) Manifest {
	t.Helper()
	m, ok := Get(name)
	require.True(t, ok, "missing manifest %s", name)
	return m
}

func buildWeb2Args(t *testing.T, name string, args map[string]any) ([]string, error) {
	t.Helper()
	m := web2Manifest(t, name)
	raw, err := json.Marshal(args)
	require.NoError(t, err)
	return m.BuildArgs(raw)
}

func TestWeb2ManifestsPresentAndSkipped(t *testing.T) {
	present := map[string]struct {
		class, risk, network, approval, parser string
		roles, attack                          []string
	}{
		"naabu_scan": {
			class: "active", risk: "high", network: "gateway", approval: "scan", parser: "naabu-jsonl",
			roles: []string{"recon", "analyst", "exploit"}, attack: []string{"T1046"},
		},
		"nikto_scan": {
			class: "active", risk: "high", network: "proxy", approval: "web_scan", parser: "nikto-json",
			roles: []string{"recon", "analyst", "exploit"}, attack: []string{"T1190", "T1595.002"},
		},
		"gitleaks_scan": {
			class: "passive", risk: "medium", network: "offline", approval: "scan", parser: "gitleaks-json",
			roles: []string{"recon", "analyst"}, attack: []string{"T1552.001"},
		},
		"trufflehog_scan": {
			class: "passive", risk: "medium", network: "offline", approval: "scan", parser: "trufflehog-jsonl",
			roles: []string{"recon", "analyst"}, attack: []string{"T1552.001"},
		},
	}
	web2Manifests := 0
	for _, m := range List() {
		if m.Pack == "web-phase2" {
			web2Manifests++
		}
	}
	require.Equal(t, len(present), web2Manifests, "unexpected web-phase2 manifests")

	for name, want := range present {
		m := web2Manifest(t, name)
		require.Equal(t, "web-phase2", m.Pack, name)
		require.Equal(t, "pwnix-tools-web2:local", m.Image, name)
		require.Equal(t, want.class, m.Class, name)
		require.Equal(t, want.risk, m.Risk, name)
		require.Equal(t, want.network, m.NetworkMode, name)
		require.Equal(t, want.approval, m.ApprovalClass, name)
		require.Equal(t, map[string]string{"_default": want.approval}, m.ActionClasses, name)
		require.Equal(t, want.roles, m.AllowedRoles, name)
		require.Equal(t, want.attack, m.AttackTechniqueIDs, name)
		require.Equal(t, want.parser, m.OutputParser, name)
		require.True(t, m.RequiresApproval, name)
		require.NotEmpty(t, m.License, name)
		require.NotEmpty(t, m.LicenseNote, name)
		require.Equal(t, Web2ToolsImageChecksum, m.Checksum, name)
		require.NotNil(t, m.SandboxLimits, name)
		require.Equal(t, int64(536870912), m.SandboxLimits.MemoryBytes, name)
		require.Equal(t, 0.5, m.SandboxLimits.NanoCPUs, name)
		require.Equal(t, 256, m.SandboxLimits.PidsLimit, name)
		require.NoError(t, Validate(m), name)
		if m.NetworkMode == "gateway" {
			require.Equal(t, []string{"tcp"}, m.GatewayProtocols, name)
		} else {
			require.Empty(t, m.GatewayProtocols, name)
		}
		effective, err := ActionPolicyForManifest(m, map[string]any{})
		require.NoError(t, err, name)
		require.Equal(t, want.approval, effective.ApprovalClass, name)
		require.Equal(t, want.risk, effective.Risk, name)
		require.Equal(t, want.network, effective.NetworkMode, name)
		require.True(t, effective.RequiresApproval, name)
	}

	// Documented skips: manifest must be absent and reasons must be explicit.
	skips := Web2SkippedManifests()
	byName := map[string]string{}
	for _, skip := range skips {
		require.NotEmpty(t, skip.Name)
		require.NotEmpty(t, skip.Reason)
		byName[skip.Name] = skip.Reason
		_, present := Get(skip.Name)
		require.False(t, present, "skipped tool %s must not have a manifest", skip.Name)
	}
	for _, name := range []string{
		"feroxbuster_scan", "gowitness_scan", "gobuster_scan", "dalfox_scan",
		"whatweb_scan", "amass_enum", "proxify_capture",
	} {
		reason, ok := byName[name]
		require.True(t, ok, "missing documented skip for %s", name)
		require.NotEmpty(t, reason)
	}
	require.Contains(t, byName["feroxbuster_scan"], "glibc")
	require.Contains(t, byName["gowitness_scan"], "pwnix-tools-browser")
	require.Contains(t, byName["gobuster_scan"], "JSON")
	require.Contains(t, byName["dalfox_scan"], "HTTP_PROXY")
	require.NotContains(t, byName["dalfox_scan"], "no url subcommand",
		"dalfox 3.3.0 has a hidden url compatibility subcommand; the skip reason must stay proxy-only")
	require.Contains(t, byName["whatweb_scan"], "HTTP_PROXY")
	require.Contains(t, byName["amass_enum"], "127.0.0.1:4000")
	require.Contains(t, byName["proxify_capture"], "one-shot")

	// Returned skip list is a copy.
	skips[0].Reason = "tampered"
	require.NotEqual(t, "tampered", Web2SkippedManifests()[0].Reason)
}

func TestWeb2BuildersRegistered(t *testing.T) {
	for _, name := range []string{"naabu_scan", "nikto_scan", "gitleaks_scan", "trufflehog_scan"} {
		_, ok := lookupArgBuilder(name)
		require.True(t, ok, name)
	}
	for _, name := range []string{"feroxbuster_scan", "gobuster_scan", "dalfox_scan", "whatweb_scan", "amass_enum", "proxify_capture"} {
		_, ok := lookupArgBuilder(name)
		require.False(t, ok, "skipped tool %s must not register a builder", name)
	}
}

func TestNaabuBuildArgsStrictAndFixedFlags(t *testing.T) {
	argv, err := buildWeb2Args(t, "naabu_scan", map[string]any{
		"targets": []string{"10.0.0.1", "10.0.0.0/30"},
		"ports":   "80,443,8000-8010",
	})
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/local/bin/naabu",
		"-scan-type", "c",
		"-silent",
		"-json",
		"-disable-update-check",
		"-timeout", "1000",
		"-rate", "10",
		"-c", "1",
		"-p", "80,443,8000-8010",
		"-host", "10.0.0.1,10.0.0.0/30",
	}, argv)

	badCases := []struct {
		name string
		args map[string]any
	}{
		{"missing targets", map[string]any{"ports": "80"}},
		{"missing ports", map[string]any{"targets": []string{"10.0.0.1"}}},
		{"hostname target", map[string]any{"targets": []string{"example.com"}, "ports": "80"}},
		{"metadata ip", map[string]any{"targets": []string{"169.254.169.254"}, "ports": "80"}},
		{"loopback ip", map[string]any{"targets": []string{"127.0.0.1"}, "ports": "80"}},
		{"noncanonical cidr", map[string]any{"targets": []string{"10.0.0.1/30"}, "ports": "80"}},
		{"duplicate targets", map[string]any{"targets": []string{"10.0.0.1", "10.0.0.1"}, "ports": "80"}},
		{"empty targets", map[string]any{"targets": []string{}, "ports": "80"}},
		{"too many targets", map[string]any{"targets": []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.8", "10.0.0.9", "10.0.0.10", "10.0.0.11", "10.0.0.12", "10.0.0.13", "10.0.0.14", "10.0.0.15", "10.0.0.16", "10.0.0.17"}, "ports": "80"}},
		{"shell meta target", map[string]any{"targets": []string{"10.0.0.1;id"}, "ports": "80"}},
		{"newline target", map[string]any{"targets": []string{"10.0.0.1\n10.0.0.2"}, "ports": "80"}},
		{"quote target", map[string]any{"targets": []string{"10.0.0.1' --host x"}, "ports": "80"}},
		{"leading dash target", map[string]any{"targets": []string{"-10.0.0.1"}, "ports": "80"}},
		{"target wrong type", map[string]any{"targets": "10.0.0.1", "ports": "80"}},
		{"ports wrong type", map[string]any{"targets": []string{"10.0.0.1"}, "ports": 80}},
		{"ports leading dash", map[string]any{"targets": []string{"10.0.0.1"}, "ports": "-80"}},
		{"ports zero", map[string]any{"targets": []string{"10.0.0.1"}, "ports": "0"}},
		{"ports range reverse", map[string]any{"targets": []string{"10.0.0.1"}, "ports": "90-80"}},
		{"ports too many expanded", map[string]any{"targets": []string{"10.0.0.1"}, "ports": "1-40"}},
		{"ports oversize", map[string]any{"targets": []string{"10.0.0.1"}, "ports": strings.Repeat("8", 129)}},
		{"ports non digit", map[string]any{"targets": []string{"10.0.0.1"}, "ports": "80,foo"}},
		{"ports newline", map[string]any{"targets": []string{"10.0.0.1"}, "ports": "80\n443"}},
		{"unknown field", map[string]any{"targets": []string{"10.0.0.1"}, "ports": "80", "extra": true}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := buildWeb2Args(t, "naabu_scan", tc.args)
			require.Error(t, err)
		})
	}
}

func TestNiktoBuildArgsStrictAndProxyPlaceholder(t *testing.T) {
	argv, err := buildWeb2Args(t, "nikto_scan", map[string]any{"url": "https://example.com/app?q=1"})
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/local/bin/nikto",
		"-host", "https://example.com/app?q=1",
		"-Format", "json",
		"-output", "/work/out/nikto.json",
		"-nointeractive",
		"-nocheck",
		"-maxtime", "120",
		"-Pause", "1",
		"-useproxy", "{{PWNIX_PROXY_URL}}",
	}, argv)
	require.NoError(t, ValidateCredentialPlaceholders(argv))

	badCases := []struct {
		name string
		args map[string]any
	}{
		{"missing url", map[string]any{}},
		{"empty url", map[string]any{"url": ""}},
		{"ftp scheme", map[string]any{"url": "ftp://example.com/file"}},
		{"file scheme", map[string]any{"url": "file:///etc/passwd"}},
		{"userinfo", map[string]any{"url": "http://user:pass@example.com/"}},
		{"missing host", map[string]any{"url": "http:///path"}},
		{"loopback ip", map[string]any{"url": "http://127.0.0.1:8080/"}},
		{"metadata ip", map[string]any{"url": "http://169.254.169.254/latest/meta-data"}},
		{"control char", map[string]any{"url": "https://example.com/\x00"}},
		{"newline", map[string]any{"url": "https://example.com/\nHost:evil"}},
		{"space", map[string]any{"url": "https://example.com/a b"}},
		{"brace placeholder", map[string]any{"url": "https://example.com/{{PWNIX_PROXY_URL}}"}},
		{"oversize url", map[string]any{"url": "https://example.com/" + strings.Repeat("a", 2048)}},
		{"unknown field", map[string]any{"url": "https://example.com/", "headers": "X: y"}},
		{"url wrong type", map[string]any{"url": 123}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := buildWeb2Args(t, "nikto_scan", tc.args)
			require.Error(t, err)
		})
	}
}

func TestGitleaksAndTrufflehogBuildArgsStrictOffline(t *testing.T) {
	gitleaks, err := buildWeb2Args(t, "gitleaks_scan", map[string]any{"input_artifact_id": "artifact_123-XYZ"})
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/local/bin/gitleaks",
		"dir",
		"/work/input",
		"--no-banner",
		"--redact",
		"--report-format", "json",
		"--report-path", "/work/out/gitleaks.json",
		"--exit-code", "0",
	}, gitleaks)

	trufflehog, err := buildWeb2Args(t, "trufflehog_scan", map[string]any{"input_artifact_id": "artifact_123-XYZ"})
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/local/bin/trufflehog",
		"filesystem",
		"/work/input",
		"--json",
		"--no-verification",
		"--no-update",
		"--concurrency", "1",
	}, trufflehog)

	for _, tool := range []string{"gitleaks_scan", "trufflehog_scan"} {
		m := web2Manifest(t, tool)
		require.Equal(t, "offline", m.NetworkMode, tool)
		require.False(t, m.UsesCredentials, tool)
		badCases := []struct {
			name string
			args map[string]any
		}{
			{"missing artifact", map[string]any{}},
			{"empty artifact", map[string]any{"input_artifact_id": ""}},
			{"traversal", map[string]any{"input_artifact_id": "../escape"}},
			{"dot id", map[string]any{"input_artifact_id": "abc.def"}},
			{"slash", map[string]any{"input_artifact_id": "abc/def"}},
			{"leading dash", map[string]any{"input_artifact_id": "-abc"}},
			{"space", map[string]any{"input_artifact_id": "abc def"}},
			{"newline", map[string]any{"input_artifact_id": "abc\ndef"}},
			{"oversize", map[string]any{"input_artifact_id": strings.Repeat("a", 129)}},
			{"unknown field", map[string]any{"input_artifact_id": "abc", "config": "/tmp/x.toml"}},
			{"wrong type", map[string]any{"input_artifact_id": 42}},
		}
		for _, tc := range badCases {
			t.Run(tool+"/"+tc.name, func(t *testing.T) {
				_, err := buildWeb2Args(t, tool, tc.args)
				require.Error(t, err)
			})
		}
	}
}
