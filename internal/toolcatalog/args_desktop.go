package toolcatalog

import (
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const (
	desktopToolElectronASARInspect = "electron_asar_inspect"
	desktopToolElectronCDPProbe    = "electron_cdp_probe"
	desktopToolNativeAnalyze       = "desktop_native_analyze"

	desktopASARBinary   = "/usr/local/bin/asar"
	desktopCDPBinary    = "/usr/local/bin/pwnix-desktop-cdp"
	desktopNativeBinary = "/usr/local/bin/rea"

	desktopASARInputPath   = "/work/input/artifact.asar"
	desktopNativeInputPath = "/work/input/artifact.bin"

	desktopCDPDefaultMaxBytes = 1048576
	desktopCDPMinMaxBytes     = 1024
	desktopCDPMaxMaxBytes     = 8388608
)

var desktopTargetIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

func init() {
	for name, builder := range map[string]ArgBuilder{
		desktopToolElectronASARInspect: buildDesktopASARInspectArgs,
		desktopToolElectronCDPProbe:    buildDesktopCDPProbeArgs,
		desktopToolNativeAnalyze:       buildDesktopNativeAnalyzeArgs,
	} {
		if err := RegisterArgBuilder(name, builder); err != nil {
			panic(fmt.Sprintf("toolcatalog: register desktop arg builder %s: %v", name, err))
		}
	}
}

func validateDesktopArgsFields(obj map[string]any, allowed ...string) error {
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

func requireDesktopToolIdentity(m Manifest, name, binary string, fixedPrefix ...string) error {
	if m.Name != name {
		return fmt.Errorf("desktop builder %s cannot build manifest %q", name, m.Name)
	}
	if m.Binary != binary {
		return fmt.Errorf("desktop manifest %s binary must be %s; got %q", name, binary, m.Binary)
	}
	if len(m.ArgvPrefix) == 0 || m.ArgvPrefix[0] != binary {
		return fmt.Errorf("desktop manifest %s argv_prefix must start with %s", name, binary)
	}
	if len(fixedPrefix) > 0 {
		if len(m.ArgvPrefix) < len(fixedPrefix)+1 {
			return fmt.Errorf("desktop manifest %s argv_prefix is missing fixed arguments", name)
		}
		for i, want := range fixedPrefix {
			if m.ArgvPrefix[i+1] != want {
				return fmt.Errorf("desktop manifest %s argv_prefix[%d] must be %q", name, i+1, want)
			}
		}
	}
	return nil
}

func buildDesktopASARInspectArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if err := requireDesktopToolIdentity(m, desktopToolElectronASARInspect, desktopASARBinary, "list"); err != nil {
		return nil, err
	}
	if err := validateDesktopArgsFields(obj, "input_artifact_id"); err != nil {
		return nil, err
	}
	if _, err := validateArtifactIDField(obj); err != nil {
		return nil, err
	}
	return []string{m.Binary, "list", desktopASARInputPath}, nil
}

func buildDesktopNativeAnalyzeArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if err := requireDesktopToolIdentity(m, desktopToolNativeAnalyze, desktopNativeBinary, "inspect-artifact"); err != nil {
		return nil, err
	}
	if err := validateDesktopArgsFields(obj, "input_artifact_id"); err != nil {
		return nil, err
	}
	if _, err := validateArtifactIDField(obj); err != nil {
		return nil, err
	}
	return []string{
		m.Binary,
		"inspect-artifact",
		desktopNativeInputPath,
		"--detail", "complete",
		"--no-retain",
		"--json",
	}, nil
}

func buildDesktopCDPProbeArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if err := requireDesktopToolIdentity(m, desktopToolElectronCDPProbe, desktopCDPBinary); err != nil {
		return nil, err
	}
	if err := validateDesktopArgsFields(obj, "endpoint", "target_id", "max_bytes"); err != nil {
		return nil, err
	}
	rawEndpoint, ok := obj["endpoint"].(string)
	if !ok || !validDesktopLoopbackEndpoint(rawEndpoint) {
		return nil, fmt.Errorf("endpoint must be a loopback http(s) URL with an explicit port")
	}
	argv := []string{m.Binary, "--endpoint", rawEndpoint}
	if rawTarget, exists := obj["target_id"]; exists {
		targetID, ok := rawTarget.(string)
		if !ok || !desktopTargetIDPattern.MatchString(targetID) {
			return nil, fmt.Errorf("target_id is invalid")
		}
		argv = append(argv, "--target", targetID)
	}
	maxBytes := desktopCDPDefaultMaxBytes
	if rawMax, exists := obj["max_bytes"]; exists {
		parsed, err := JSONIntValue(rawMax)
		if err != nil || parsed < desktopCDPMinMaxBytes || parsed > desktopCDPMaxMaxBytes {
			return nil, fmt.Errorf("max_bytes must be between %d and %d", desktopCDPMinMaxBytes, desktopCDPMaxMaxBytes)
		}
		maxBytes = parsed
	}
	argv = append(argv, "--max-bytes", strconv.Itoa(maxBytes))
	return argv, nil
}

func validDesktopLoopbackEndpoint(raw string) bool {
	if raw == "" || raw != strings.TrimSpace(raw) || strings.ContainsAny(raw, "\x00\r\n") {
		return false
	}
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "host.docker.internal") || strings.Contains(lower, "gateway.docker.internal") {
		return false
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed == nil || parsed.User != nil {
		return false
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	switch host {
	case "127.0.0.1", "localhost", "::1":
	default:
		return false
	}
	portText := parsed.Port()
	if portText == "" {
		return false
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != portText {
		return false
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	path := parsed.EscapedPath()
	if path != "" && path != "/" {
		return false
	}
	return true
}
