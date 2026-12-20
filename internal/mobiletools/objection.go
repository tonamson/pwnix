package mobiletools

import "strings"

// ObjectionBinary is the fixed wrapper baked into the lazy
// pwnix-android-tools:local image. The wrapper accepts only the allowlisted
// action IDs below and emits fixed objection commands; no arbitrary command is
// accepted.
const ObjectionBinary = "/opt/rt-mobile/bin/objection-action"

const (
	objectionLicense     = "GPL-3.0"
	objectionLicenseNote = "objection GPL-3.0 internal-only (never redistributed); in-repo fixed wrapper MIT; fixed allowlisted actions only, no arbitrary command."
)

var objectionActionOrder = []string{
	"env_info",
	"activity_list",
	"ssl_pinning_bypass",
	"root_detection_bypass",
}

var objectionActionSet = map[string]bool{
	"env_info":              true,
	"activity_list":         true,
	"ssl_pinning_bypass":    true,
	"root_detection_bypass": true,
}

// ObjectionActions returns the fixed allowlisted objection actions in stable
// order.
func ObjectionActions() []string {
	out := make([]string, len(objectionActionOrder))
	copy(out, objectionActionOrder)
	return out
}

// ObjectionLicenseInfo returns the objection license identifier and the
// internal-only license note.
func ObjectionLicenseInfo() (string, string) {
	return objectionLicense, objectionLicenseNote
}

// ResolveObjectionAction builds fixed argv for an allowlisted objection
// action. Arbitrary commands, extra flags and shell text are denied.
func ResolveObjectionAction(action string, args map[string]any) ([]string, error) {
	action = strings.TrimSpace(action)
	if !objectionActionSet[action] {
		return nil, denied("objection action %q is not allowlisted", action)
	}
	if args == nil {
		args = map[string]any{}
	}
	if err := rejectUnknownArgs(args, map[string]bool{
		"device_id": true, "serial": true, "package_id": true,
	}); err != nil {
		return nil, err
	}
	if _, present := args["device_id"]; present {
		value, err := requireStringArg(args, "device_id")
		if err != nil {
			return nil, err
		}
		if _, err := validateAndroidDeviceID(value); err != nil {
			return nil, err
		}
	}
	serial, err := requireStringArg(args, "serial")
	if err != nil {
		return nil, err
	}
	if serial, err = validateAndroidSerial(serial); err != nil {
		return nil, err
	}
	pkg, err := packageArg(args)
	if err != nil {
		return nil, err
	}
	return []string{ObjectionBinary, "--action", action, "--serial", serial, "--package", pkg}, nil
}
