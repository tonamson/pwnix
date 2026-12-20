package mobiletools

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/platform"
)

func TestFridaScriptCatalog(t *testing.T) {
	want := []FridaScript{
		FridaSSLPinning,
		FridaRootBypass,
		FridaJavaEnum,
		FridaObjCEnum,
		FridaIL2CPPEnum,
		FridaAttestation,
	}
	require.ElementsMatch(t, []FridaScript{
		"ssl-pinning-bypass", "root-detection-bypass", "java-class-enum",
		"objc-class-enum", "il2cpp-metadata-enum", "attestation-probe",
	}, want)
	require.ElementsMatch(t, want, FridaScripts())
	require.Len(t, FridaScripts(), 6)

	seenHashes := map[string]bool{}
	for _, id := range want {
		source, ok := ScriptSource(id)
		require.True(t, ok, id)
		require.NotEmpty(t, source, id)
		require.LessOrEqual(t, len(source), 8*1024, id)
		require.NotContains(t, strings.ToLower(source), "require('child_process')", id)
		require.NotContains(t, strings.ToLower(source), "eval(", id)

		sum := sha256.Sum256([]byte(source))
		hash, ok := ScriptSHA256(id)
		require.True(t, ok, id)
		require.Equal(t, hex.EncodeToString(sum[:]), hash, id)
		require.False(t, seenHashes[hash], "script %s duplicates another source", id)
		seenHashes[hash] = true

		note, ok := ScriptLicenseNote(id)
		require.True(t, ok, id)
		require.Contains(t, note, "MIT", id)
		require.Contains(t, strings.ToLower(note), "frida", id)
		require.Contains(t, note, "LGPL-2.1", id)
		require.Contains(t, strings.ToLower(note), "license-audited", id)
	}

	// Only the curated IDs resolve; arbitrary script IDs, paths and inline JS
	// text are denied, and no raw script upload entry point exists.
	for _, arbitrary := range []FridaScript{
		"", "custom.js", "/tmp/evil.js", "../ssl-pinning-bypass.js",
		"Java.perform(function(){ console.log('arbitrary'); })",
		"ssl_pinning_bypass", "SCRIPT",
	} {
		_, ok := ScriptSource(arbitrary)
		require.False(t, ok, "arbitrary script %q must be denied", arbitrary)
		_, ok = ScriptSHA256(arbitrary)
		require.False(t, ok)
	}

	// Scripts cover Java, ObjC and IL2CPP bridges.
	java, _ := ScriptSource(FridaJavaEnum)
	require.Contains(t, java, "Java.")
	objc, _ := ScriptSource(FridaObjCEnum)
	require.Contains(t, objc, "ObjC.available")
	il2cpp, _ := ScriptSource(FridaIL2CPPEnum)
	require.Contains(t, strings.ToLower(il2cpp), "il2cpp")

	// Fixed Frida argv derives the script path from the allowlisted ID only.
	argv, err := ResolveFridaAction(FridaSSLPinning, map[string]any{
		"serial": "SERIAL", "package_id": "com.example.app", "duration_s": 15,
	})
	require.NoError(t, err)
	require.Equal(t, []string{
		FridaBinary, "-D", "SERIAL", "-f", "com.example.app",
		"-l", "/work/input/frida/ssl-pinning-bypass.js", "--no-pause", "-q", "-t", "15",
	}, argv)
	require.NotContains(t, strings.Join(argv, " "), ";")

	// Arbitrary script content/paths/flags are rejected with frida_script_denied.
	for name, tc := range map[string]struct {
		script FridaScript
		args   map[string]any
	}{
		"unknown script": {script: "custom.js", args: map[string]any{"serial": "SERIAL", "package_id": "com.example.app"}},
		"inline script":  {script: FridaScript("console.log(1)"), args: map[string]any{"serial": "SERIAL", "package_id": "com.example.app"}},
		"script path":    {script: FridaSSLPinning, args: map[string]any{"serial": "SERIAL", "package_id": "com.example.app", "path": "/tmp/evil.js"}},
		"script field":   {script: FridaSSLPinning, args: map[string]any{"serial": "SERIAL", "package_id": "com.example.app", "script": "console.log(1)"}},
		"shell field":    {script: FridaSSLPinning, args: map[string]any{"serial": "SERIAL", "package_id": "com.example.app", "command": "id"}},
		"bad duration":   {script: FridaSSLPinning, args: map[string]any{"serial": "SERIAL", "package_id": "com.example.app", "duration_s": 61}},
		"zero duration":  {script: FridaSSLPinning, args: map[string]any{"serial": "SERIAL", "package_id": "com.example.app", "duration_s": 0}},
		"bad serial":     {script: FridaSSLPinning, args: map[string]any{"serial": "SERIAL;id", "package_id": "com.example.app"}},
		"bad package":    {script: FridaSSLPinning, args: map[string]any{"serial": "SERIAL", "package_id": "com.example;id"}},
	} {
		_, err := ResolveFridaAction(tc.script, tc.args)
		require.Error(t, err, name)
		require.Equal(t, platform.CodeFridaScriptDenied, platform.Code(err), name)
	}
}
