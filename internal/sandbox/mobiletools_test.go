package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"pwnix/internal/mobiletools"
	"pwnix/internal/platform"
	"pwnix/internal/policy"
	"pwnix/internal/toolcatalog"
)

func TestAndroidManifestSchema(t *testing.T) {
	contracts := map[string]struct {
		image      string
		class      string
		risk       string
		network    string
		approval   string
		roles      []string
		actions    []string
		caps       []string
		inputField string
	}{
		"apk_static": {
			image: AndroidToolsImageRef, class: "passive", risk: "medium", network: "offline",
			approval: "rea_static", roles: []string{"recon", "analyst"},
			actions: []string{"manifest", "components", "permissions", "certificates", "decompile", "strings"},
			caps:    []string{"rea_provider"}, inputField: "input_artifact_id",
		},
		"ipa_static": {
			image: AndroidToolsImageRef, class: "passive", risk: "medium", network: "offline",
			approval: "rea_static", roles: []string{"recon", "analyst"},
			actions: []string{"plist", "entitlements", "urlschemes", "frameworks", "provisioning", "strings"},
			caps:    []string{"rea_provider"}, inputField: "input_artifact_id",
		},
		"adb_action": {
			image: AndroidToolsImageRef, class: "intrusive", risk: "high", network: "local",
			approval: "mobile_dynamic", roles: []string{"exploit", "verifier"},
			actions: []string{"package_info", "logcat_tail", "install_test_package", "uninstall_test_package", "uiautomator_dump", "pull_app_file", "screenshot"},
			caps:    []string{"android_device"}, inputField: "device_id",
		},
		"frida_action": {
			image: AndroidToolsImageRef, class: "intrusive", risk: "high", network: "local",
			approval: "mobile_dynamic", roles: []string{"exploit", "verifier"},
			actions: []string{"ssl-pinning-bypass", "root-detection-bypass", "java-class-enum", "objc-class-enum", "il2cpp-metadata-enum", "attestation-probe"},
			caps:    []string{"android_device", "frida_instrument"}, inputField: "device_id",
		},
		"objection_action": {
			image: AndroidToolsImageRef, class: "intrusive", risk: "high", network: "local",
			approval: "mobile_dynamic", roles: []string{"exploit", "verifier"},
			actions: []string{"env_info", "activity_list", "ssl_pinning_bypass", "root_detection_bypass"},
			caps:    []string{"android_device", "frida_instrument"}, inputField: "device_id",
		},
		"android_ui_action": {
			image: MobileLabImageRef, class: "intrusive", risk: "high", network: "local",
			approval: "mobile_dynamic", roles: []string{"exploit", "verifier"},
			actions: []string{"login-smoke", "iap-purchase-smoke", "webview-stored-xss", "deeplink-admin"},
			caps:    []string{"android_device", "ui_automation"}, inputField: "device_id",
		},
	}
	checksumRe := regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

	for name, want := range contracts {
		m, ok := toolcatalog.Get(name)
		require.True(t, ok, "manifest %s must exist", name)
		require.NoError(t, toolcatalog.Validate(m), name)
		require.Equal(t, "mobile", m.Pack, name)
		require.Equal(t, want.class, m.Class, name)
		require.Equal(t, want.image, m.Image, name)
		require.NotContains(t, m.Image, "latest", name)
		require.Equal(t, want.risk, m.Risk, name)
		require.Equal(t, want.network, m.NetworkMode, name)
		require.True(t, m.RequiresApproval, name)
		require.Equal(t, want.approval, m.ApprovalClass, name)
		require.True(t, policy.ValidApprovalClass(m.ApprovalClass), name)
		require.Equal(t, want.roles, m.AllowedRoles, name)
		require.ElementsMatch(t, want.caps, m.RequiresCapabilities, name)
		require.Equal(t, "1", m.Version, name)
		require.Regexp(t, checksumRe, m.Checksum, name)
		imageSpec, ok := LookupToolImage(want.image)
		require.True(t, ok, name)
		require.Equal(t, imageSpec.Checksum, m.Checksum, "%s checksum must match its lazy image Dockerfile checksum", name)
		require.NotEmpty(t, m.License, name)
		require.NotEmpty(t, m.LicenseNote, name)
		require.NotNil(t, m.SandboxLimits, name)
		require.NoError(t, toolcatalog.Validate(m), name)
		require.NotEmpty(t, m.ActionClasses, name)

		// Input schema is strict JSON with additionalProperties:false, declares
		// the expected action/script/flow enum, and requires the binding field.
		var schema map[string]any
		require.NoError(t, json.Unmarshal(m.InputSchema, &schema), name)
		require.Equal(t, false, schema["additionalProperties"], name)
		props, ok := schema["properties"].(map[string]any)
		require.True(t, ok, name)
		require.Contains(t, props, want.inputField, name)
		require.Contains(t, schema["required"], want.inputField, name)
		enumField := "action"
		if name == "frida_action" {
			enumField = "script_id"
		}
		if name == "android_ui_action" {
			enumField = "flow"
		}
		prop := props[enumField].(map[string]any)
		var gotEnum []string
		for _, item := range prop["enum"].([]any) {
			gotEnum = append(gotEnum, item.(string))
		}
		require.ElementsMatch(t, want.actions, gotEnum, name)

		// Every action key resolves to the documented approval class.
		if name == "frida_action" || name == "android_ui_action" {
			require.Equal(t, want.approval, m.ActionClasses["_default"], name)
		} else {
			for _, action := range want.actions {
				require.Equal(t, want.approval, m.ActionClasses[action], "%s %s", name, action)
			}
		}

		// Both mobile images must be registered lazily at package init.
		if _, ok := LookupToolImage(want.image); !ok {
			t.Fatalf("image %s for manifest %s must be registered in the lazy tool image registry", want.image, name)
		}
	}

	// Action policy resolution uses the manifest approval class and never falls
	// back to an auto-allow class.
	adb, ok := toolcatalog.Get("adb_action")
	require.True(t, ok)
	ep, err := toolcatalog.ActionPolicyForManifest(adb, map[string]any{
		"action": "package_info", "device_id": "dev-1", "serial": "SERIAL", "package_id": "com.example.app",
	})
	require.NoError(t, err)
	require.Equal(t, "mobile_dynamic", ep.ApprovalClass)
	require.Equal(t, "mobile_dynamic", ep.ActionClass)
	require.True(t, ep.RequiresApproval)
	require.Equal(t, "high", ep.Risk)

	apk, ok := toolcatalog.Get("apk_static")
	require.True(t, ok)
	ep, err = toolcatalog.ActionPolicyForManifest(apk, map[string]any{
		"input_artifact_id": "artifact-1", "action": "manifest",
	})
	require.NoError(t, err)
	require.Equal(t, "rea_static", ep.ApprovalClass)
	require.True(t, ep.RequiresApproval)
	require.Equal(t, "medium", ep.Risk)

	// Fixed argv builders for all six manifests, including rejection of
	// arbitrary path traversal/script/CLI injection.
	adbArgs, err := adb.BuildArgs(json.RawMessage(`{"action":"pull_app_file","device_id":"dev-1","serial":"SERIAL","package_id":"com.example.app","path":"files/save.json"}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		mobiletools.ADBBinary, "-s", "SERIAL", "exec-out", "run-as", "com.example.app", "cat", "files/save.json",
	}, adbArgs)
	_, err = adb.BuildArgs(json.RawMessage(`{"action":"pull_app_file","device_id":"dev-1","serial":"SERIAL","package_id":"com.example.app","path":"files/../../etc/passwd"}`))
	require.Error(t, err)

	// install_test_package requires a bounded test APK artifact id; package_id
	// is schema-required for every dynamic ADB action and device_id is never
	// dropped by the builder (preflight consumes it).
	installArgs, err := adb.BuildArgs(json.RawMessage(`{"action":"install_test_package","device_id":"dev-1","serial":"SERIAL","package_id":"com.example.app","test_artifact_id":"art-test-apk"}`))
	require.NoError(t, err)
	require.Equal(t, []string{mobiletools.ADBBinary, "-s", "SERIAL", "install", "-r", "/work/input/test.apk"}, installArgs)
	_, err = adb.BuildArgs(json.RawMessage(`{"action":"install_test_package","device_id":"dev-1","serial":"SERIAL","package_id":"com.example.app"}`))
	require.Error(t, err)
	_, err = adb.BuildArgs(json.RawMessage(`{"action":"package_info","device_id":"dev-1","serial":"SERIAL"}`))
	require.Error(t, err, "package_id must be required for adb_action")
	var adbSchema map[string]any
	require.NoError(t, json.Unmarshal(adb.InputSchema, &adbSchema))
	adbProps := adbSchema["properties"].(map[string]any)
	require.Contains(t, adbProps, "test_artifact_id")
	require.Contains(t, adbSchema["required"], "device_id")
	require.Contains(t, adbSchema["required"], "serial")
	require.Contains(t, adbSchema["required"], "package_id")
	require.Contains(t, adbSchema["allOf"], map[string]any{
		"if":   map[string]any{"properties": map[string]any{"action": map[string]any{"const": "install_test_package"}}, "required": []any{"action"}},
		"then": map[string]any{"required": []any{"test_artifact_id"}},
	})

	frida, ok := toolcatalog.Get("frida_action")
	require.True(t, ok)
	fridaArgs, err := frida.BuildArgs(json.RawMessage(`{"device_id":"dev-1","serial":"SERIAL","package_id":"com.example.app","script_id":"ssl-pinning-bypass","duration_s":10}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		mobiletools.FridaBinary, "-D", "SERIAL", "-f", "com.example.app",
		"-l", "/work/input/frida/ssl-pinning-bypass.js", "--no-pause", "-q", "-t", "10",
	}, fridaArgs)
	_, err = frida.BuildArgs(json.RawMessage(`{"device_id":"dev-1","serial":"SERIAL","package_id":"com.example.app","script_id":"custom.js"}`))
	require.Error(t, err)

	objection, ok := toolcatalog.Get("objection_action")
	require.True(t, ok)
	objectionArgs, err := objection.BuildArgs(json.RawMessage(`{"device_id":"dev-1","serial":"SERIAL","package_id":"com.example.app","action":"env_info"}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/opt/rt-mobile/bin/objection-action", "--action", "env_info", "--serial", "SERIAL", "--package", "com.example.app",
	}, objectionArgs)
	_, err = objection.BuildArgs(json.RawMessage(`{"device_id":"dev-1","serial":"SERIAL","package_id":"com.example.app","action":"env_info","command":"id"}`))
	require.Error(t, err)

	ui, ok := toolcatalog.Get("android_ui_action")
	require.True(t, ok)
	uiArgs, err := ui.BuildArgs(json.RawMessage(`{"device_id":"dev-1","serial":"SERIAL","package_id":"com.example.app","flow":"login-smoke"}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/opt/rt-mobile/bin/pwnix-ui-flow", "--flow", "login-smoke", "--serial", "SERIAL", "--package", "com.example.app",
	}, uiArgs)
	_, err = ui.BuildArgs(json.RawMessage(`{"device_id":"dev-1","serial":"SERIAL","package_id":"com.example.app","flow":"login-smoke","js":"alert(1)"}`))
	require.Error(t, err)
	iapArgs, err := ui.BuildArgs(json.RawMessage(`{"device_id":"dev-1","serial":"SERIAL","package_id":"com.example.app","flow":"iap-purchase-smoke","sku":"coins_100"}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/opt/rt-mobile/bin/pwnix-ui-flow", "--flow", "iap-purchase-smoke", "--serial", "SERIAL", "--package", "com.example.app", "--sku", "coins_100",
	}, iapArgs)
	_, err = ui.BuildArgs(json.RawMessage(`{"device_id":"dev-1","serial":"SERIAL","package_id":"com.example.app","flow":"iap-purchase-smoke"}`))
	require.Error(t, err, "iap-purchase-smoke requires sku")

	for _, name := range []string{"apk_static", "ipa_static"} {
		m, ok := toolcatalog.Get(name)
		require.True(t, ok)
		action := "manifest"
		input := "/work/input/app.apk"
		if name == "ipa_static" {
			action = "plist"
			input = "/work/input/app.ipa"
		}
		argv, err := m.BuildArgs(json.RawMessage(`{"input_artifact_id":"artifact-1","action":"` + action + `","max_bytes":65536}`))
		require.NoError(t, err, name)
		require.Equal(t, []string{
			m.Binary, "--action", action, "--input", input, "--max-bytes", "65536",
		}, argv, name)
		_, err = m.BuildArgs(json.RawMessage(`{"input_artifact_id":"artifact-1","action":"` + action + `","path":"/etc/passwd"}`))
		require.Error(t, err, name)
	}
}

func TestAndroidNoPrivilegedDefault(t *testing.T) {
	composePath := filepath.Join("..", "..", "compose.yaml")
	data, err := os.ReadFile(composePath)
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, yaml.Unmarshal(data, &doc))
	services, ok := doc["services"].(map[string]any)
	require.True(t, ok, "compose.yaml must define services")
	rawService, ok := services["mobile-lab"]
	require.True(t, ok, "compose.yaml must define the opt-in mobile-lab service for the lab-v4-android profile")
	mobile, ok := rawService.(map[string]any)
	require.True(t, ok, "mobile-lab service must be a mapping")

	profiles := stringList(mobile["profiles"])
	require.Equal(t, []string{"lab-v4-android"}, profiles)
	require.NotContains(t, mobile, "privileged")
	require.NotEqual(t, true, mobile["privileged"], "mobile-lab must not be privileged")
	require.NotContains(t, mobile, "volumes", "mobile-lab must not mount host paths")
	require.NotContains(t, mobile, "devices", "mobile-lab must not pass through host devices")
	require.NotContains(t, mobile, "ports", "mobile-lab must not publish host ports")
	require.NotEqual(t, "host", mobile["network_mode"], "mobile-lab must not use host networking")
	require.Equal(t, "pwnix-mobile-lab:local", mobile["image"])

	netNames := stringList(mobile["networks"])
	require.Equal(t, []string{"lab-v4-android"}, netNames)
	require.NotContains(t, netNames, "control")
	require.NotContains(t, netNames, "dind-net")
	networks, ok := doc["networks"].(map[string]any)
	require.True(t, ok)
	rawNet, ok := networks["lab-v4-android"].(map[string]any)
	require.True(t, ok, "lab-v4-android must be defined")
	require.Equal(t, true, rawNet["internal"], "Android lab network must be internal-only")

	// Only the pre-existing explicit dind service may be privileged, and it
	// must never join the Android lab profile/network.
	for name, raw := range services {
		svc, ok := raw.(map[string]any)
		require.True(t, ok, name)
		if svc["privileged"] == true {
			require.Equal(t, "dind", name, "only dind may be privileged, not %q", name)
		}
		if name == "dind" {
			require.NotContains(t, stringList(svc["profiles"]), "lab-v4-android")
			require.NotContains(t, stringList(svc["networks"]), "lab-v4-android")
		}
	}

	// Dockerfiles themselves declare no privileged mode, host networking or
	// host Docker socket mount, and default to non-root.
	for _, path := range []string{"docker/android-tools.Dockerfile", "docker/mobile-lab.Dockerfile"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", path))
		require.NoError(t, err)
		lower := strings.ToLower(string(raw))
		require.NotContains(t, lower, "privileged: true", path)
		require.NotContains(t, lower, "--privileged", path)
		require.NotContains(t, lower, "host.docker.internal", path)
		require.NotContains(t, lower, "/var/run/docker.sock", path)
		require.NotContains(t, lower, "--network host", path)
		require.NotContains(t, lower, "network_mode: host", path)
		require.Regexp(t, regexp.MustCompile(`(?m)^USER\s+65532:65532$`), string(raw), path)
	}
}

func TestAndroidToolsImageEmbeddedSyncAndPins(t *testing.T) {
	spec, ok := LookupToolImage(AndroidToolsImageRef)
	require.True(t, ok)
	require.Equal(t, AndroidToolsImageRef, spec.ImageRef)
	require.Equal(t, AndroidToolsBaseImageRef, spec.BaseImageRef)
	require.Equal(t, androidToolsDockerfile, spec.Dockerfile)

	repoDockerfile := readRepoFile(t, "docker", "android-tools.Dockerfile")
	require.Equal(t, repoDockerfile, androidToolsDockerfile,
		"docker/android-tools.Dockerfile and internal/sandbox/mobiletools.go must stay in sync")
	sum := sha256.Sum256([]byte(repoDockerfile))
	require.Equal(t, "sha256:"+hex.EncodeToString(sum[:]), spec.Checksum)
	require.True(t, toolImageChecksumPattern(spec.Checksum))
	require.Empty(t, spec.BuildFiles)
	labels := AndroidToolsProvenanceLabels()
	require.Equal(t, labels, spec.RequiredLabels)
	require.Equal(t, "android-tools", labels["org.pwnix.mobile.image"])
	require.Equal(t, strings.TrimPrefix(AndroidToolsBaseImageRef, "debian@"), labels["org.pwnix.mobile.base_digest"])
	require.Equal(t, "17.31.1", labels["org.pwnix.mobile.frida"])

	df := repoDockerfile
	for key, value := range labels {
		require.Contains(t, df, key+"=\""+value+"\"", "Dockerfile must embed provenance label %s", key)
	}
	require.Contains(t, df, "FROM debian:bookworm-slim@"+strings.TrimPrefix(AndroidToolsBaseImageRef, "debian@"))
	require.Contains(t, df, "ARG PLATFORM_TOOLS_VERSION=37.0.4")
	require.Contains(t, df, "platform-tools_r${PLATFORM_TOOLS_VERSION}-linux.zip")
	require.Contains(t, df, "ARG PLATFORM_TOOLS_SHA256=dc3b78d8707b2163a510bc6a4715315e7735df71282d5112544fceeb96ad9ec8")
	require.Contains(t, df, "ARG AAPT2_VERSION=8.7.3-12006047")
	require.Contains(t, df, "ARG AAPT2_SHA256=028916a040b58f34c9c89984e1bc48f8da6581662014f2b66391860def8b9c36")
	require.Contains(t, df, "ARG APKTOOL_VERSION=3.0.3")
	require.Contains(t, df, "apktool_${APKTOOL_VERSION}.jar")
	require.Contains(t, df, "ARG APKTOOL_SHA256=dbf930b076c6b9be08d57c449cacefc3bdd6b71ebd59b3066fc0e1f5b14f9423")
	require.Contains(t, df, "ARG JADX_VERSION=1.5.7")
	require.Contains(t, df, "jadx-${JADX_VERSION}.zip")
	require.Contains(t, df, "ARG JADX_SHA256=1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3")
	require.Contains(t, df, "ARG FRIDA_VERSION=17.31.1")
	require.Contains(t, df, `"frida==${FRIDA_VERSION}"`)
	require.Contains(t, df, "ARG FRIDA_TOOLS_VERSION=14.13.2")
	require.Contains(t, df, `"frida-tools==${FRIDA_TOOLS_VERSION}"`)
	require.Contains(t, df, "ARG UIAUTOMATOR2_VERSION=3.15.0")
	require.Contains(t, df, `"uiautomator2==${UIAUTOMATOR2_VERSION}"`)
	require.Contains(t, df, "ARG OBJECTION_VERSION=1.12.5")
	require.Contains(t, df, `"objection==${OBJECTION_VERSION}"`)
	require.Contains(t, df, "GPL-3.0")
	require.Contains(t, df, "tshark=4.0.17-0+deb12u3")
	require.Contains(t, df, "USER 65532:65532")
	require.Contains(t, df, "WORKDIR /work")
	require.Contains(t, df, "/opt/android/platform-tools")
	require.Contains(t, df, "/opt/rt-mobile/bin/apk-static")
	require.Contains(t, df, "/opt/rt-mobile/bin/ipa-static")
	require.Contains(t, df, "/opt/rt-mobile/bin/objection-action")
	require.Contains(t, df, "/opt/rt-mobile/bin/adb-connect-endpoint")
	require.Contains(t, df, "/opt/rt-mobile/bin/pwnix-adb")
	require.Contains(t, df, "/opt/rt-mobile/bin/pwnix-frida")
	require.Contains(t, df, `timeout 10 /opt/android/platform-tools/adb connect "$endpoint"`)
	require.Contains(t, df, `exec /opt/android/platform-tools/adb "$@"`)
	require.Contains(t, df, `exec /usr/local/bin/frida "$@"`)
	require.Contains(t, df, `*[!A-Za-z0-9._:-]*`)

	lower := strings.ToLower(df)
	require.NotContains(t, lower, ":latest")
	require.NotContains(t, lower, "node")
	require.NotContains(t, lower, "npm")
	require.NotContains(t, lower, "appium")
	require.NotContains(t, lower, "maestro")
	require.NotContains(t, lower, "var/run/docker.sock")
	require.NotRegexp(t, regexp.MustCompile(`\|\s*(sh|bash)\b`), lower)
}

func TestMobileLabImageEmbeddedSyncAndPins(t *testing.T) {
	spec, ok := LookupToolImage(MobileLabImageRef)
	require.True(t, ok)
	require.Equal(t, MobileLabImageRef, spec.ImageRef)
	require.Equal(t, MobileLabBaseImageRef, spec.BaseImageRef)
	require.Equal(t, mobileLabDockerfile, spec.Dockerfile)

	repoDockerfile := readRepoFile(t, "docker", "mobile-lab.Dockerfile")
	require.Equal(t, repoDockerfile, mobileLabDockerfile,
		"docker/mobile-lab.Dockerfile and internal/sandbox/mobiletools.go must stay in sync")
	sum := sha256.Sum256([]byte(repoDockerfile))
	require.Equal(t, "sha256:"+hex.EncodeToString(sum[:]), spec.Checksum)
	require.True(t, toolImageChecksumPattern(spec.Checksum))
	require.Empty(t, spec.BuildFiles)
	labels := MobileLabProvenanceLabels()
	require.Equal(t, labels, spec.RequiredLabels)
	require.Equal(t, "mobile-lab", labels["org.pwnix.mobile.image"])
	require.Equal(t, strings.TrimPrefix(MobileLabBaseImageRef, "node@"), labels["org.pwnix.mobile.base_digest"])
	require.Equal(t, "24.22.1", labels["org.pwnix.mobile.node"])

	df := repoDockerfile
	for key, value := range labels {
		require.Contains(t, df, key+"=\""+value+"\"", "Dockerfile must embed provenance label %s", key)
	}
	require.Contains(t, df, "FROM node:24.22.1-bookworm-slim@sha256:"+strings.TrimPrefix(MobileLabBaseImageRef, "node@sha256:"))
	require.Contains(t, df, "ARG APPIUM_VERSION=4.1.0")
	require.Contains(t, df, `"appium@${APPIUM_VERSION}"`)
	require.Contains(t, df, "ARG APPIUM_UIAUTOMATOR2_VERSION=10.8.8")
	require.Contains(t, df, `"appium-uiautomator2-driver@${APPIUM_UIAUTOMATOR2_VERSION}"`)
	require.Contains(t, df, "ARG MAESTRO_VERSION=2.14.0")
	require.Contains(t, df, "releases/download/cli-${MAESTRO_VERSION}/maestro.zip")
	require.Contains(t, df, "ARG MAESTRO_SHA256=8ec4d45b57d8fe1cabac5063fba93fe8badd1b0768a01918be2c192b28b96500")
	require.Contains(t, df, "/opt/rt-mobile/bin/pwnix-ui-flow")
	require.Contains(t, df, "adb=1:29.0.6-28")
	require.Contains(t, df, `timeout 10 adb connect "$endpoint"`)
	require.Contains(t, df, `endpoint="${PWNIX_ADB_ENDPOINT:-${PWNIX_MOBILE_DEVICE_ENDPOINT:-}}"`)
	require.Contains(t, df, "login-smoke.yaml")
	require.Contains(t, df, "iap-purchase-smoke.yaml")
	require.Contains(t, df, "webview-stored-xss.yaml")
	require.Contains(t, df, "deeplink-admin.yaml")
	require.Contains(t, df, "USER 65532:65532")
	require.Contains(t, df, "WORKDIR /work")

	lower := strings.ToLower(df)
	require.NotContains(t, lower, ":latest")
	require.NotContains(t, lower, "var/run/docker.sock")
	require.NotRegexp(t, regexp.MustCompile(`\|\s*(sh|bash)\b`), lower)
}

func TestAndroidImagesLazy(t *testing.T) {
	assetsDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(assetsDir, "pwnixguard"), []byte("guard"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(assetsDir, "pwnix-fetch"), []byte("fetch"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(assetsDir, "pwnix-argv-runner"), []byte("runner"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(assetsDir, "pwnix-request"), []byte("req"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(assetsDir, "pwnix-jwt"), []byte("jwt"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(assetsDir, "pwnix-race"), []byte("race"), 0o755))
	fe := newFakeEngine(t)
	m := NewManager(fe.client(t), assetsDir)

	// Worker startup/EnsureImages builds only guard+sandbox and never pulls or
	// builds either mobile image or their base images.
	require.NoError(t, m.EnsureImages(context.Background()))
	require.True(t, fe.imagePresent("rtguard:local"))
	require.True(t, fe.imagePresent("pwnix-sandbox-web:local"))
	require.False(t, fe.imagePresent(AndroidToolsImageRef))
	require.False(t, fe.imagePresent(MobileLabImageRef))
	startupBuilds := len(fe.buildCalls())
	for _, build := range fe.buildCalls() {
		require.NotEqual(t, AndroidToolsImageRef, build.Tag)
		require.NotEqual(t, MobileLabImageRef, build.Tag)
	}
	for _, pull := range fe.pullCalls() {
		require.NotEqual(t, AndroidToolsBaseImageRef, pull.FromImage)
		require.NotEqual(t, MobileLabBaseImageRef, pull.FromImage)
	}

	// First authorized use lazily pulls the pinned base and builds each image;
	// the fresh build must carry the pinned provenance labels or it fails closed.
	fe.setImageLabels(AndroidToolsImageRef, AndroidToolsProvenanceLabels())
	require.NoError(t, m.EnsureAndroidToolsImage(context.Background()))
	require.True(t, fe.imagePresent(AndroidToolsImageRef))
	builds := fe.buildCalls()
	require.Len(t, builds, startupBuilds+1)
	require.Equal(t, AndroidToolsImageRef, builds[len(builds)-1].Tag)
	entries := tarEntriesMap(t, builds[len(builds)-1].Tar)
	require.ElementsMatch(t, []string{"Dockerfile"}, tarEntryNames(entries))
	require.Equal(t, androidToolsDockerfile, string(entries["Dockerfile"].Data))
	var pulledAndroidBase bool
	for _, pull := range fe.pullCalls() {
		if pull.FromImage == AndroidToolsBaseImageRef {
			pulledAndroidBase = true
		}
	}
	require.True(t, pulledAndroidBase, "missing digest-pinned Debian base must be pulled before first Android tools build")

	fe.setImageLabels(MobileLabImageRef, MobileLabProvenanceLabels())
	require.NoError(t, m.EnsureMobileLabImage(context.Background()))
	require.True(t, fe.imagePresent(MobileLabImageRef))
	builds = fe.buildCalls()
	require.Len(t, builds, startupBuilds+2)
	require.Equal(t, MobileLabImageRef, builds[len(builds)-1].Tag)
	entries = tarEntriesMap(t, builds[len(builds)-1].Tar)
	require.ElementsMatch(t, []string{"Dockerfile"}, tarEntryNames(entries))
	require.Equal(t, mobileLabDockerfile, string(entries["Dockerfile"].Data))
	var pulledNodeBase bool
	for _, pull := range fe.pullCalls() {
		if pull.FromImage == MobileLabBaseImageRef {
			pulledNodeBase = true
		}
	}
	require.True(t, pulledNodeBase, "missing digest-pinned Node base must be pulled before first mobile-lab build")

	// Subsequent use is a no-op when the image already exists.
	require.NoError(t, m.EnsureAndroidToolsImage(context.Background()))
	require.NoError(t, m.EnsureMobileLabImage(context.Background()))
	require.Len(t, fe.buildCalls(), startupBuilds+2)
}

func TestAndroidToolsImageProvenanceVerified(t *testing.T) {
	freshID := "sha256:" + strings.Repeat("e", 64)
	validLabels := AndroidToolsProvenanceLabels()
	wrongFrida := AndroidToolsProvenanceLabels()
	wrongFrida["org.pwnix.mobile.frida"] = "16.0.0"
	wrongBase := AndroidToolsProvenanceLabels()
	wrongBase["org.pwnix.mobile.base_digest"] = "sha256:" + strings.Repeat("f", 64)

	// Existing tag with valid provenance labels is accepted without rebuilding.
	fe := newFakeEngine(t)
	fe.markImage("rtguard:local")
	fe.markImage("pwnix-sandbox-web:local")
	fe.setImageID(AndroidToolsImageRef, freshID)
	fe.setImageLabels(AndroidToolsImageRef, validLabels)
	fe.markImage(AndroidToolsImageRef)
	m := NewManager(fe.client(t), t.TempDir())
	require.NoError(t, m.EnsureImages(context.Background()))
	require.NoError(t, m.EnsureAndroidToolsImage(context.Background()))
	for _, build := range fe.buildCalls() {
		require.NotEqual(t, AndroidToolsImageRef, build.Tag)
	}

	// Existing tag missing provenance labels fails closed.
	feMissing := newFakeEngine(t)
	feMissing.markImage("rtguard:local")
	feMissing.markImage("pwnix-sandbox-web:local")
	feMissing.markImage(AndroidToolsImageRef)
	mMissing := NewManager(feMissing.client(t), t.TempDir())
	require.NoError(t, mMissing.EnsureImages(context.Background()))
	err := mMissing.EnsureAndroidToolsImage(context.Background())
	require.Equal(t, "rea_integrity_mismatch", platform.Code(err), err)
	require.Contains(t, err.Error(), "provenance label")

	// Existing tag with stale/wrong version or base digest labels is rejected.
	for name, labels := range map[string]map[string]string{"frida": wrongFrida, "base": wrongBase} {
		feWrong := newFakeEngine(t)
		feWrong.markImage("rtguard:local")
		feWrong.markImage("pwnix-sandbox-web:local")
		feWrong.setImageID(AndroidToolsImageRef, freshID)
		feWrong.setImageLabels(AndroidToolsImageRef, labels)
		feWrong.markImage(AndroidToolsImageRef)
		mWrong := NewManager(feWrong.client(t), t.TempDir())
		require.NoError(t, mWrong.EnsureImages(context.Background()))
		err := mWrong.EnsureAndroidToolsImage(context.Background())
		require.Error(t, err, name)
		require.Equal(t, "rea_integrity_mismatch", platform.Code(err), "%s: %v", name, err)
	}

	// A fresh lazy build with missing or wrong labels fails closed after build.
	for name, labels := range map[string]map[string]string{"missing": nil, "wrong": wrongFrida, "base": wrongBase} {
		feFresh := newFakeEngine(t)
		feFresh.markImage("rtguard:local")
		feFresh.markImage("pwnix-sandbox-web:local")
		feFresh.setImageID(AndroidToolsImageRef, freshID)
		if labels != nil {
			feFresh.setImageLabels(AndroidToolsImageRef, labels)
		}
		mFresh := NewManager(feFresh.client(t), t.TempDir())
		require.NoError(t, mFresh.EnsureImages(context.Background()))
		err := mFresh.EnsureAndroidToolsImage(context.Background())
		require.Error(t, err, name)
		require.Equal(t, "rea_integrity_mismatch", platform.Code(err), "%s: %v", name, err)
		require.True(t, feFresh.imagePresent(AndroidToolsImageRef))
	}
}

func TestMobileLabImageProvenanceVerified(t *testing.T) {
	freshID := "sha256:" + strings.Repeat("9", 64)
	// Valid existing labels are accepted; a fresh build with missing or wrong
	// labels fails closed.
	fe := newFakeEngine(t)
	fe.markImage("rtguard:local")
	fe.markImage("pwnix-sandbox-web:local")
	fe.setImageID(MobileLabImageRef, freshID)
	fe.setImageLabels(MobileLabImageRef, MobileLabProvenanceLabels())
	fe.markImage(MobileLabImageRef)
	m := NewManager(fe.client(t), t.TempDir())
	require.NoError(t, m.EnsureImages(context.Background()))
	require.NoError(t, m.EnsureMobileLabImage(context.Background()))
	for _, build := range fe.buildCalls() {
		require.NotEqual(t, MobileLabImageRef, build.Tag)
	}

	wrong := MobileLabProvenanceLabels()
	wrong["org.pwnix.mobile.node"] = "22.24.0"
	for name, labels := range map[string]map[string]string{"missing": nil, "wrong": wrong} {
		feExisting := newFakeEngine(t)
		feExisting.markImage("rtguard:local")
		feExisting.markImage("pwnix-sandbox-web:local")
		feExisting.setImageID(MobileLabImageRef, freshID)
		if labels != nil {
			feExisting.setImageLabels(MobileLabImageRef, labels)
		}
		feExisting.markImage(MobileLabImageRef)
		mExisting := NewManager(feExisting.client(t), t.TempDir())
		require.NoError(t, mExisting.EnsureImages(context.Background()))
		errExisting := mExisting.EnsureMobileLabImage(context.Background())
		require.Error(t, errExisting, "existing %s", name)
		require.Equal(t, "rea_integrity_mismatch", platform.Code(errExisting), "existing %s: %v", name, errExisting)

		feFresh := newFakeEngine(t)
		feFresh.markImage("rtguard:local")
		feFresh.markImage("pwnix-sandbox-web:local")
		feFresh.setImageID(MobileLabImageRef, freshID)
		if labels != nil {
			feFresh.setImageLabels(MobileLabImageRef, labels)
		}
		mFresh := NewManager(feFresh.client(t), t.TempDir())
		require.NoError(t, mFresh.EnsureImages(context.Background()))
		errFresh := mFresh.EnsureMobileLabImage(context.Background())
		require.Error(t, errFresh, name)
		require.Equal(t, "rea_integrity_mismatch", platform.Code(errFresh), "%s: %v", name, errFresh)
	}
}

func TestAndroidStaticWrapperContracts(t *testing.T) {
	df := androidToolsDockerfile
	// max-bytes must be enforced with truncation/limitation for text actions and
	// stable error for an oversized decompile archive.
	for _, want := range []string{
		`emit_bounded()`, `wc -c < "$tmp"`, `head -c "$max_bytes"`, `static_output_limit_exceeded`,
		`static_output_truncated`, `[ "$max_bytes" -ge 1024 ]`,
		`manifest) emit_bounded /opt/android/aapt2/aapt2 dump badging "$input"`,
		`components) emit_bounded /opt/android/aapt2/aapt2 dump xmltree --file AndroidManifest.xml "$input"`,
		`permissions) emit_bounded /opt/android/aapt2/aapt2 dump permissions "$input"`,
		`certificates) emit_bounded /usr/bin/keytool -printcert -jarfile "$input"`,
		`/opt/jadx/bin/jadx --no-res -d "$tmp" "$input"`,
		`limitation":"decompile archive exceeds max_bytes"`,
		`strings) emit_bounded /usr/bin/strings "$input"`,
		`ipa_plist.py`, `run_plist`, `run_urlschemes`, `run_entitlements`, `run_frameworks`,
		`profile.get("Entitlements", {})`, `CFBundleURLTypes`,
		`entitlements_unavailable`, `plist_not_xml`,
		`plist) emit_bounded run_plist`, `entitlements) emit_bounded run_entitlements`,
		`urlschemes) emit_bounded run_urlschemes`, `frameworks) emit_bounded run_frameworks`,
	} {
		require.Contains(t, df, want)
	}
	// The old collapsed action semantics (entitlements dumping Info.plist) must
	// be gone, and pure plist/entitlements actions must not both be one branch.
	require.NotContains(t, df, "plist|entitlements) unzip -p")
	require.NotContains(t, df, "manifest|components|permissions|certificates) exec")

	lab := mobileLabDockerfile
	for _, want := range []string{
		`id: "sku-${PWNIX_MOBILE_SKU}"`,
		`export TEST_SKU="$sku"`,
		`sku required for iap-purchase-smoke`,
		`sku only allowlisted for iap-purchase-smoke`,
	} {
		require.Contains(t, lab, want)
	}
}
