package toolcatalog

import (
	"fmt"
	"strings"
)

const (
	web2ToolNaabu      = "naabu_scan"
	web2ToolNikto      = "nikto_scan"
	web2ToolGitleaks   = "gitleaks_scan"
	web2ToolTrufflehog = "trufflehog_scan"

	web2NaabuBinary      = "/usr/local/bin/naabu"
	web2NiktoBinary      = "/usr/local/bin/nikto"
	web2GitleaksBinary   = "/usr/local/bin/gitleaks"
	web2TrufflehogBinary = "/usr/local/bin/trufflehog"

	// Web2ToolsImageChecksum is the sha256 of docker/web2-tools.Dockerfile
	// (verified against internal/sandbox Web2ToolVersions/pwnix-tools-web2:local).
	Web2ToolsImageChecksum = "sha256:5b29b3ea4b269d0248a2133151fd3f4745dfeb65f18c117c77b24a7b0f0d5856"
)

// Web2SkippedManifest records one Web phase 2 tool that intentionally has no
// manifest/parser because the pinned Task 7 image/version cannot satisfy the
// required contract. The list is consumed by capability tests and Task 13 docs.
type Web2SkippedManifest struct {
	Name   string
	Reason string
}

var web2SkippedManifests = []Web2SkippedManifest{
	{
		Name:   "feroxbuster_scan",
		Reason: "pinned feroxbuster 2.14.0 Linux release binaries (amd64/arm64) are glibc-only and fail on the pinned Alpine 3.22 base (__res_init symbol missing; no musl release asset); omitted from pwnix-tools-web2:local per Task 7; no manifest or parser",
	},
	{
		Name:   "gowitness_scan",
		Reason: "optional pwnix-tools-browser:local image was not built/verified: no digest-pinned Chromium runtime + gowitness combination passed hardened non-root headless smoke (Chromium requires --no-sandbox); image not registered and no manifest or parser",
	},
	{
		Name:   "gobuster_scan",
		Reason: "pinned gobuster 3.8.2 dir mode has no JSON output format flag (verified help: no --format/json option; --format json is rejected as an undefined flag) so the required gobuster-json output contract cannot be implemented without faking flags/parsers; proxy env works but JSON output is unsupported",
	},
	{
		Name:   "dalfox_scan",
		Reason: "pinned dalfox 3.3.0 does not honor HTTP_PROXY/HTTPS_PROXY (verified smoke through a local proxy capture: env proxy ignored and only explicit --proxy flag works, but proxy must be injected env-only), and its reqwest HTTP client is built without proxy-from-environment support; manifest omitted",
	},
	{
		Name:   "whatweb_scan",
		Reason: "pinned WhatWeb 0.6.4 ignores HTTP_PROXY/HTTPS_PROXY env (verified smoke and source: ExtendedHTTP only uses explicit --proxy host:port via $USE_PROXY) so required env-only proxy enforcement cannot be verified; manifest omitted",
	},
	{
		Name:   "amass_enum",
		Reason: "pinned amass 5.1.3 `amass enum` is a client to a separate engine API on 127.0.0.1:4000; engine startup fails in network-isolated sandboxes (BGPtools DNS lookup) and the brief's flags (-json /work/out/amass.jsonl, -max-dns-queries) are not supported by v5.1.3 (no -json flag registered); manifest omitted",
	},
	{
		Name:   "proxify_capture",
		Reason: "pinned proxify 0.0.16 is a long-running local HTTP/SOCKS proxy listener with no one-shot non-interactive replay/capture mode or input-request artifact flag; the input_artifact_id replay/capture contract cannot be implemented; manifest omitted",
	},
}

// Web2SkippedManifests returns a copy of the documented Web phase 2 skipped
// tool manifests and exact reasons.
func Web2SkippedManifests() []Web2SkippedManifest {
	out := make([]Web2SkippedManifest, len(web2SkippedManifests))
	copy(out, web2SkippedManifests)
	return out
}

func init() {
	mustRegisterWeb2ArgBuilder(web2ToolNaabu, buildNaabuArgs)
	mustRegisterWeb2ArgBuilder(web2ToolNikto, buildNiktoArgs)
	mustRegisterWeb2ArgBuilder(web2ToolGitleaks, buildGitleaksArgs)
	mustRegisterWeb2ArgBuilder(web2ToolTrufflehog, buildTrufflehogArgs)
}

func mustRegisterWeb2ArgBuilder(name string, fn ArgBuilder) {
	if err := RegisterArgBuilder(name, fn); err != nil {
		panic(fmt.Sprintf("toolcatalog: register web2 arg builder %s: %v", name, err))
	}
}

func web2RequireToolIdentity(m Manifest, wantName, wantBinary string) error {
	if m.Name != wantName {
		return fmt.Errorf("web2 builder %s cannot build manifest %q", wantName, m.Name)
	}
	if m.Binary != wantBinary {
		return fmt.Errorf("web2 manifest %s binary must be %s; got %q", wantName, wantBinary, m.Binary)
	}
	if len(m.ArgvPrefix) == 0 || m.ArgvPrefix[0] != wantBinary {
		return fmt.Errorf("web2 manifest %s argv_prefix must start with %s", wantName, wantBinary)
	}
	return nil
}

func validateWeb2ObjectFields(obj map[string]any, allowed ...string) error {
	set := make(map[string]bool, len(allowed))
	for _, field := range allowed {
		set[field] = true
	}
	for field := range obj {
		if !set[field] {
			return fmt.Errorf("unknown argument field %q", field)
		}
	}
	return nil
}

func requireWeb2StringField(obj map[string]any, field string) (string, error) {
	raw, ok := obj[field]
	if !ok {
		return "", fmt.Errorf("%s is required", field)
	}
	value, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("%s must be a string", field)
	}
	return value, nil
}

func buildNaabuArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if err := web2RequireToolIdentity(m, web2ToolNaabu, web2NaabuBinary); err != nil {
		return nil, err
	}
	if err := validateWeb2ObjectFields(obj, "targets", "ports"); err != nil {
		return nil, err
	}
	rawTargets, ok := obj["targets"]
	if !ok {
		return nil, fmt.Errorf("targets is required")
	}
	var targets []string
	switch typed := rawTargets.(type) {
	case []any:
		targets = make([]string, 0, len(typed))
		for i, item := range typed {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("targets[%d] must be a string", i)
			}
			targets = append(targets, s)
		}
	case []string:
		targets = append(targets, typed...)
	default:
		return nil, fmt.Errorf("targets must be an array of strings")
	}
	if len(targets) < 1 || len(targets) > 16 {
		return nil, fmt.Errorf("targets must contain between 1 and 16 entries; got %d", len(targets))
	}
	seen := make(map[string]bool, len(targets))
	canonical := make([]string, 0, len(targets))
	for i, target := range targets {
		if strings.ContainsAny(target, ", \t\r\n\x00") {
			return nil, fmt.Errorf("targets[%d] contains unsupported whitespace or control characters", i)
		}
		validated, err := ValidateIPOrCIDR(target)
		if err != nil {
			return nil, fmt.Errorf("targets[%d]: %w", i, err)
		}
		if seen[validated] {
			return nil, fmt.Errorf("targets contains duplicate entry %q", target)
		}
		seen[validated] = true
		canonical = append(canonical, validated)
	}
	rawPorts, err := requireWeb2StringField(obj, "ports")
	if err != nil {
		return nil, err
	}
	ports, err := ValidatePortSpec(rawPorts)
	if err != nil {
		return nil, err
	}
	argv := []string{
		m.Binary,
		"-scan-type", "c",
		"-silent",
		"-json",
		"-disable-update-check",
		"-timeout", "1000",
		"-rate", "10",
		"-c", "1",
		"-p", ports,
		"-host", strings.Join(canonical, ","),
	}
	return argv, nil
}

func buildNiktoArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if err := web2RequireToolIdentity(m, web2ToolNikto, web2NiktoBinary); err != nil {
		return nil, err
	}
	if err := validateWeb2ObjectFields(obj, "url"); err != nil {
		return nil, err
	}
	rawURL, err := requireWeb2StringField(obj, "url")
	if err != nil {
		return nil, err
	}
	if strings.ContainsAny(rawURL, "{}") {
		return nil, fmt.Errorf("url must not contain brace characters")
	}
	urlValue, err := ValidateURLTarget(rawURL)
	if err != nil {
		return nil, err
	}
	return []string{
		m.Binary,
		"-host", urlValue,
		"-Format", "json",
		"-output", "/work/out/nikto.json",
		"-nointeractive",
		"-nocheck",
		"-maxtime", "120",
		"-Pause", "1",
		"-useproxy", "{{PWNIX_PROXY_URL}}",
	}, nil
}

func buildGitleaksArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if err := web2RequireToolIdentity(m, web2ToolGitleaks, web2GitleaksBinary); err != nil {
		return nil, err
	}
	if err := validateWeb2ObjectFields(obj, "input_artifact_id"); err != nil {
		return nil, err
	}
	if _, err := validateArtifactIDField(obj); err != nil {
		return nil, err
	}
	return []string{
		m.Binary,
		"dir",
		"/work/input",
		"--no-banner",
		"--redact",
		"--report-format", "json",
		"--report-path", "/work/out/gitleaks.json",
		"--exit-code", "0",
	}, nil
}

func buildTrufflehogArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if err := web2RequireToolIdentity(m, web2ToolTrufflehog, web2TrufflehogBinary); err != nil {
		return nil, err
	}
	if err := validateWeb2ObjectFields(obj, "input_artifact_id"); err != nil {
		return nil, err
	}
	if _, err := validateArtifactIDField(obj); err != nil {
		return nil, err
	}
	return []string{
		m.Binary,
		"filesystem",
		"/work/input",
		"--json",
		"--no-verification",
		"--no-update",
		"--concurrency", "1",
	}, nil
}
