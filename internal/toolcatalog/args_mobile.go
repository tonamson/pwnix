package toolcatalog

import (
	"fmt"
	"strconv"

	"pwnix/internal/mobiletools"
)

func init() {
	for name, fn := range map[string]ArgBuilder{
		"apk_static":        buildAndroidStaticArgs("/work/input/app.apk"),
		"ipa_static":        buildAndroidStaticArgs("/work/input/app.ipa"),
		"adb_action":        buildADBActionArgs,
		"frida_action":      buildFridaActionArgs,
		"objection_action":  buildObjectionActionArgs,
		"android_ui_action": buildAndroidUIActionArgs,
	} {
		if err := RegisterArgBuilder(name, fn); err != nil {
			panic(fmt.Sprintf("toolcatalog: register mobile arg builder %s: %v", name, err))
		}
	}
}

func buildAndroidStaticArgs(inputPath string) ArgBuilder {
	return func(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
		action, ok := obj["action"].(string)
		if !ok || action == "" {
			return nil, fmt.Errorf("action must be a non-empty string")
		}
		maxBytes := 4194304
		if raw, present := obj["max_bytes"]; present {
			n, err := JSONIntValue(raw)
			if err != nil {
				return nil, fmt.Errorf("max_bytes %w", err)
			}
			if n < 1024 || n > 4194304 {
				return nil, fmt.Errorf("max_bytes must be between 1024 and 4194304; got %d", n)
			}
			maxBytes = n
		}
		argv := []string{m.Binary, "--action", action, "--input", inputPath, "--max-bytes", strconv.Itoa(maxBytes)}
		return argv, nil
	}
}

func copyMobileArgs(obj map[string]any, keys ...string) map[string]any {
	out := make(map[string]any, len(keys))
	for _, key := range keys {
		if value, ok := obj[key]; ok {
			out[key] = value
		}
	}
	return out
}

func checkMobileBuilderArgv(m Manifest, argv []string, err error) ([]string, error) {
	if err != nil {
		return nil, err
	}
	if len(argv) == 0 || argv[0] != m.Binary {
		return nil, fmt.Errorf("mobile arg builder for %q produced unexpected binary", m.Name)
	}
	return argv, nil
}

func buildADBActionArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	action, ok := obj["action"].(string)
	if !ok || action == "" {
		return nil, fmt.Errorf("action must be a non-empty string")
	}
	argv, err := mobiletools.ResolveAndroidAction(
		mobiletools.Action(action),
		copyMobileArgs(obj, "device_id", "serial", "package_id", "path", "max_lines", "test_artifact_id"),
	)
	return checkMobileBuilderArgv(m, argv, err)
}

func buildFridaActionArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	scriptID, ok := obj["script_id"].(string)
	if !ok || scriptID == "" {
		return nil, fmt.Errorf("script_id must be a non-empty string")
	}
	argv, err := mobiletools.ResolveFridaAction(
		mobiletools.FridaScript(scriptID),
		copyMobileArgs(obj, "device_id", "serial", "package_id", "duration_s"),
	)
	return checkMobileBuilderArgv(m, argv, err)
}

func buildObjectionActionArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	action, ok := obj["action"].(string)
	if !ok || action == "" {
		return nil, fmt.Errorf("action must be a non-empty string")
	}
	argv, err := mobiletools.ResolveObjectionAction(action, copyMobileArgs(obj, "device_id", "serial", "package_id"))
	return checkMobileBuilderArgv(m, argv, err)
}

func buildAndroidUIActionArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	flow, ok := obj["flow"].(string)
	if !ok || flow == "" {
		return nil, fmt.Errorf("flow must be a non-empty string")
	}
	argv, err := mobiletools.ResolveUIFlow(
		mobiletools.UIFlow(flow),
		copyMobileArgs(obj, "device_id", "serial", "package_id", "sku", "deeplink"),
	)
	return checkMobileBuilderArgv(m, argv, err)
}
