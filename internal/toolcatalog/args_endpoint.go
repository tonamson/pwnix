package toolcatalog

import (
	"fmt"
	"regexp"
	"strings"

	"pwnix/internal/endpointtarget"
)

func init() {
	for name, fn := range map[string]ArgBuilder{
		"linux_enum":         buildLinuxEnumArgs,
		"pspy_capture":       buildPSPyArgs,
		"lsof_enum":          buildLsofArgs,
		"macos_static":       buildMacOSStaticArgs,
		"host_antiforensics": buildHostAntiForensicsArgs,
	} {
		if err := RegisterArgBuilder(name, fn); err != nil {
			panic(fmt.Sprintf("toolcatalog: register %s arg builder: %v", name, err))
		}
	}
}

// endpointArgTokenPattern is the defence-in-depth token gate for values that
// the endpoint wrapper interpolates into one remote command string. Every
// value is already schema-validated; this rejects whitespace, quotes and shell
// metacharacters that the wrapper itself would otherwise word-split.
var endpointArgTokenPattern = regexp.MustCompile(`^[A-Za-z0-9/][A-Za-z0-9._:@/-]{0,199}$`)

// buildHostAntiForensicsArgs builds the fixed wrapper argv for host_antiforensics.
// af.py is piped to `python3 -` over SSH stdin by the wrapper, so no script
// file is uploaded; the only agent-controlled values are one marker, an
// optional host filter and up to two absolute paths, passed as separate argv
// elements (never shell text).
func buildHostAntiForensicsArgs(m Manifest, args map[string]any, _ ArgBuildContext) ([]string, error) {
	action, _ := args["action"].(string)
	marker, _ := args["marker"].(string)
	host, _ := args["host"].(string)
	pathArg, _ := args["path"].(string)
	refPath, _ := args["ref_path"].(string)

	switch action {
	case "inventory", "journal":
		if strings.TrimSpace(marker) == "" {
			return nil, fmt.Errorf("host_antiforensics: %s requires marker", action)
		}
		if host != "" || pathArg != "" || refPath != "" {
			return nil, fmt.Errorf("host_antiforensics: %s accepts only marker", action)
		}
	case "scrub":
		if strings.TrimSpace(marker) == "" {
			return nil, fmt.Errorf("host_antiforensics: scrub requires marker")
		}
		if pathArg != "" || refPath != "" {
			return nil, fmt.Errorf("host_antiforensics: scrub accepts marker and optional host")
		}
	case "timestomp":
		if pathArg == "" || refPath == "" {
			return nil, fmt.Errorf("host_antiforensics: timestomp requires path and ref_path")
		}
		if marker != "" || host != "" {
			return nil, fmt.Errorf("host_antiforensics: timestomp accepts only path and ref_path")
		}
	case "fixdir":
		if pathArg == "" {
			return nil, fmt.Errorf("host_antiforensics: fixdir requires path")
		}
		if marker != "" || host != "" || refPath != "" {
			return nil, fmt.Errorf("host_antiforensics: fixdir accepts only path")
		}
	case "harden":
		if marker != "" || host != "" || pathArg != "" || refPath != "" {
			return nil, fmt.Errorf("host_antiforensics: harden accepts no extra fields")
		}
	default:
		return nil, fmt.Errorf("host_antiforensics: unsupported action %q", action)
	}

	for _, v := range []string{marker, host, pathArg, refPath} {
		if v != "" && !endpointArgTokenPattern.MatchString(v) {
			return nil, fmt.Errorf("host_antiforensics: value %q contains forbidden characters", v)
		}
	}
	for _, p := range []string{pathArg, refPath} {
		if p != "" && !strings.HasPrefix(p, "/") {
			return nil, fmt.Errorf("host_antiforensics: path %q must be absolute", p)
		}
	}

	argv := []string{
		m.Binary, "--action", "af_" + action,
		"--identity", "/work/creds/id_ed25519",
		"--known-hosts", "/work/input/known_hosts",
	}
	if marker != "" {
		argv = append(argv, "--marker", marker)
	}
	if host != "" {
		argv = append(argv, "--host", host)
	}
	if pathArg != "" {
		argv = append(argv, "--path", pathArg)
	}
	if refPath != "" {
		argv = append(argv, "--ref", refPath)
	}
	return argv, nil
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
