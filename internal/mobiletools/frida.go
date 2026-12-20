package mobiletools

import (
	"embed"
	"fmt"
	"strings"
)

// FridaScript identifies a curated, embedded, license-audited Frida script.
// Arbitrary script IDs, paths and script bodies are never resolved.
type FridaScript string

const (
	FridaSSLPinning  FridaScript = "ssl-pinning-bypass"
	FridaRootBypass  FridaScript = "root-detection-bypass"
	FridaJavaEnum    FridaScript = "java-class-enum"
	FridaObjCEnum    FridaScript = "objc-class-enum"
	FridaIL2CPPEnum  FridaScript = "il2cpp-metadata-enum"
	FridaAttestation FridaScript = "attestation-probe"

	// FridaBinary is the fixed pwnix-frida wrapper baked into the lazy
	// pwnix-android-tools:local image. The wrapper connects the validated
	// authorized device endpoint with a bounded timeout before running frida.
	FridaBinary = "/opt/rt-mobile/bin/pwnix-frida"
	// FridaScriptMountDir is the fixed read-only input directory for the
	// embedded script selected by allowlisted ID.
	FridaScriptMountDir = "/work/input/frida"
)

const (
	fridaScriptLicense = "MIT"
	fridaScriptNote    = "License-audited: in-repo Pwnix-authored Frida script (MIT); no third-party script copied; Frida runtime and frida-tools are wxWindows/LGPL-2.1-or-later."
)

//go:embed scripts/*.js
var fridaScriptFS embed.FS

// FridaScriptProfile is the pinned metadata for one curated embedded script.
// SourceSHA256 is a golden constant; changing a script asset requires updating
// both the asset and this pin (the catalog test fails closed otherwise).
type FridaScriptProfile struct {
	ID           FridaScript `json:"id"`
	SourceSHA256 string      `json:"source_sha256"`
	License      string      `json:"license"`
	LicenseNote  string      `json:"license_note"`
	MountPath    string      `json:"mount_path"`
}

var fridaScriptOrder = []FridaScript{
	FridaSSLPinning,
	FridaRootBypass,
	FridaJavaEnum,
	FridaObjCEnum,
	FridaIL2CPPEnum,
	FridaAttestation,
}

var fridaGoldenSHA256 = map[FridaScript]string{
	FridaSSLPinning:  "41410f9332dcc0fcf1d35d6f4ebcbc624942fbd5d1b61edb755a35cbd5df8fa3",
	FridaRootBypass:  "5d3dbc45efeb986548276fc13d846ea23d3801616a59e0e7d51d609cce8c7773",
	FridaJavaEnum:    "2e70d87d6bb68be8350d448f415dd7768cd44f8afdab415210b3f21a14315964",
	FridaObjCEnum:    "e55d681a9b48fd0f7854b6da9d4dfc695c80e4382abd5fb256fe4fa729806973",
	FridaIL2CPPEnum:  "f23debf5c19d11ec0a2f479a473ffc211c364a2f6f8cc7a02374fa44b3bc64a7",
	FridaAttestation: "0785ce16b90ccb40a2271672a219530198a45531f854623e43893f6878830633",
}

func scriptAssetName(id FridaScript) (string, bool) {
	if _, ok := fridaGoldenSHA256[id]; !ok {
		return "", false
	}
	if strings.ContainsAny(string(id), "/\\") {
		return "", false
	}
	return "scripts/" + string(id) + ".js", true
}

// FridaScripts returns the curated script IDs in stable order.
func FridaScripts() []FridaScript {
	out := make([]FridaScript, len(fridaScriptOrder))
	copy(out, fridaScriptOrder)
	return out
}

// ScriptSource returns the embedded source for a curated Frida script ID. It
// reports false for unknown IDs, paths or inline script text.
func ScriptSource(id FridaScript) (string, bool) {
	name, ok := scriptAssetName(id)
	if !ok {
		return "", false
	}
	data, err := fridaScriptFS.ReadFile(name)
	if err != nil {
		return "", false
	}
	return string(data), true
}

// ScriptSHA256 returns the pinned golden lowercase hex SHA-256 for a curated
// script ID.
func ScriptSHA256(id FridaScript) (string, bool) {
	hash, ok := fridaGoldenSHA256[id]
	if !ok {
		return "", false
	}
	return hash, true
}

// ScriptLicenseNote returns the license audit note for a curated script ID.
func ScriptLicenseNote(id FridaScript) (string, bool) {
	if _, ok := fridaGoldenSHA256[id]; !ok {
		return "", false
	}
	return fridaScriptNote, true
}

// FridaScriptLicense returns the in-repo script license identifier.
func FridaScriptLicense() string { return fridaScriptLicense }

// FridaScriptCatalog returns pinned metadata (ID, golden SHA-256, license and
// fixed mount path) for every curated script in stable order.
func FridaScriptCatalog() []FridaScriptProfile {
	out := make([]FridaScriptProfile, 0, len(fridaScriptOrder))
	for _, id := range fridaScriptOrder {
		out = append(out, FridaScriptProfile{
			ID:           id,
			SourceSHA256: fridaGoldenSHA256[id],
			License:      fridaScriptLicense,
			LicenseNote:  fridaScriptNote,
			MountPath:    fmt.Sprintf("%s/%s.js", FridaScriptMountDir, id),
		})
	}
	return out
}

// ResolveFridaAction builds fixed Frida CLI argv for an allowlisted script ID.
// The script path is derived from the curated ID only; arbitrary script text,
// script paths, extra flags and shell metacharacters are denied.
func ResolveFridaAction(script FridaScript, args map[string]any) ([]string, error) {
	if _, ok := scriptAssetName(script); !ok {
		return nil, denied("Frida script %q is not in the curated allowlist", script)
	}
	if args == nil {
		args = map[string]any{}
	}
	if err := rejectUnknownArgs(args, map[string]bool{
		"device_id": true, "serial": true, "package_id": true, "duration_s": true,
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
	duration := 10
	if n, present, err := intArg(args, "duration_s"); err != nil {
		return nil, err
	} else if present {
		if n < 1 || n > 60 {
			return nil, denied("duration_s must be between 1 and 60")
		}
		duration = n
	}
	scriptPath := fmt.Sprintf("%s/%s.js", FridaScriptMountDir, script)
	return []string{
		FridaBinary, "-D", serial, "-f", pkg,
		"-l", scriptPath, "--no-pause", "-q", "-t", fmt.Sprintf("%d", duration),
	}, nil
}
