package toolcatalog

import (
	"fmt"
	"strings"

	"pwnix/internal/endpointtarget"
)

func init() {
	for name, fn := range map[string]ArgBuilder{
		"linux_enum":   buildLinuxEnumArgs,
		"pspy_capture": buildPSPyArgs,
		"lsof_enum":    buildLsofArgs,
		"macos_static": buildMacOSStaticArgs,
	} {
		if err := RegisterArgBuilder(name, fn); err != nil {
			panic(fmt.Sprintf("toolcatalog: register %s arg builder: %v", name, err))
		}
	}
}

func buildLinuxEnumArgs(m Manifest, args map[string]any, _ ArgBuildContext) ([]string, error) {
	action, _ := args["action"].(string)
	action = strings.TrimSpace(action)
	switch action {
	case "system_info", "users", "suid", "capabilities", "cron", "services", "network", "linpeas":
	default:
		return nil, fmt.Errorf("linux_enum: unsupported action %q", action)
	}
	argv, err := endpointtarget.EndpointWrapperArgv(action, 0)
	if err != nil {
		return nil, err
	}
	argv[0] = m.Binary
	return argv, nil
}

func buildPSPyArgs(m Manifest, args map[string]any, _ ArgBuildContext) ([]string, error) {
	duration := 10
	if raw, ok := args["duration_s"]; ok && raw != nil {
		n, err := JSONIntValue(raw)
		if err != nil {
			return nil, fmt.Errorf("pspy_capture: invalid duration_s")
		}
		duration = n
	}
	argv, err := endpointtarget.EndpointWrapperArgv("pspy", duration)
	if err != nil {
		return nil, err
	}
	argv[0] = m.Binary
	return argv, nil
}

func buildLsofArgs(m Manifest, _ map[string]any, _ ArgBuildContext) ([]string, error) {
	argv, err := endpointtarget.EndpointWrapperArgv("lsof", 0)
	if err != nil {
		return nil, err
	}
	argv[0] = m.Binary
	return argv, nil
}

func buildMacOSStaticArgs(m Manifest, args map[string]any, _ ArgBuildContext) ([]string, error) {
	action, _ := args["action"].(string)
	action = strings.TrimSpace(action)
	switch action {
	case "macho_info", "plist", "codesign_metadata", "strings":
	default:
		return nil, fmt.Errorf("macos_static: unsupported action %q", action)
	}
	return []string{m.Binary, "--action", action, "--input", "/work/input/artifact.bin"}, nil
}
