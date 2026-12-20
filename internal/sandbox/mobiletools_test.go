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
		"/opt/android/platform-tools/adb", "-s", "SERIAL", "exec-out", "run-as", "com.example.app", "cat", "files/save.json",
	}, adbArgs)
	_, err = adb.BuildArgs(json.RawMessage(`{"action":"pull_app_file","device_id":"dev-1","serial":"SERIAL","package_id":"com.example.app","path":"files/../../etc/passwd"}`))
	require.Error(t, err)

	frida, ok := toolcatalog.Get("frida_action")
	require.True(t, ok)
	fridaArgs, err := frida.BuildArgs(json.RawMessage(`{"device_id":"dev-1","serial":"SERIAL","package_id":"com.example.app","script_id":"ssl-pinning-bypass","duration_s":10}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/local/bin/frida", "-D", "SERIAL", "-f", "com.example.app",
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
	text := string(data)

	// Parse compose services at indentation level 2 and assert no mobile/lab-v4-
	// android service enables privileged mode; the only privileged service is
	// the explicit opt-in dind profile which must never join the Android lab.
	lines := strings.Split(text, "\n")
	inServices := false
	services := map[string]string{}
	current := ""
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			if current != "" {
				services[current] += line + "\n"
			}
			continue
		}
		if !strings.HasPrefix(line, " ") {
			inServices = strings.TrimRight(line, " \t") == "services:"
			current = ""
			continue
		}
		if inServices && strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "    ") && strings.HasSuffix(strings.TrimSpace(line), ":") {
			current = strings.TrimSuffix(strings.TrimSpace(line), ":")
			if _, exists := services[current]; !exists {
				services[current] = ""
			}
			continue
		}
		if inServices && current != "" {
			services[current] += line + "\n"
		}
	}
	require.Contains(t, services, "dind", "compose.yaml must retain the explicit dind service")
	for name, block := range services {
		lower := strings.ToLower(block)
		mobileRelated := strings.Contains(lower, "lab-v4-android") ||
			strings.Contains(lower, "mobile-lab") ||
			strings.Contains(lower, "android-tools") ||
			strings.Contains(lower, "mobile_lab")
		if mobileRelated {
			require.NotContains(t, lower, "privileged: true", "mobile compose service %q must not be privileged", name)
			require.NotContains(t, lower, "network_mode: host", "mobile compose service %q must not use host networking", name)
		}
		if strings.Contains(lower, "privileged: true") {
			require.Equal(t, "dind", name, "only the explicit dind profile may be privileged, not %q", name)
			require.NotContains(t, lower, "lab-v4-android", "dind must not join the Android lab profile")
		}
	}
	require.Contains(t, services["dind"], "privileged: true")
	require.NotContains(t, services["dind"], "lab-v4-android")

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

	df := repoDockerfile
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

	df := repoDockerfile
	require.Contains(t, df, "FROM node:24.22.1-bookworm-slim@sha256:"+strings.TrimPrefix(MobileLabBaseImageRef, "node@sha256:"))
	require.Contains(t, df, "ARG APPIUM_VERSION=4.1.0")
	require.Contains(t, df, `"appium@${APPIUM_VERSION}"`)
	require.Contains(t, df, "ARG APPIUM_UIAUTOMATOR2_VERSION=10.8.8")
	require.Contains(t, df, `"appium-uiautomator2-driver@${APPIUM_UIAUTOMATOR2_VERSION}"`)
	require.Contains(t, df, "ARG MAESTRO_VERSION=2.14.0")
	require.Contains(t, df, "releases/download/cli-${MAESTRO_VERSION}/maestro.zip")
	require.Contains(t, df, "ARG MAESTRO_SHA256=8ec4d45b57d8fe1cabac5063fba93fe8badd1b0768a01918be2c192b28b96500")
	require.Contains(t, df, "/opt/rt-mobile/bin/pwnix-ui-flow")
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

	// First authorized use lazily pulls the pinned base and builds each image.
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
