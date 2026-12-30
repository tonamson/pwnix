package sandbox

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/platform"
	"pwnix/internal/reaadapter"
	"pwnix/internal/toolcatalog"
)

func TestDesktopDockerfileSyncAndPins(t *testing.T) {
	repoFile, err := os.ReadFile(filepath.Join("..", "..", "docker", "desktop-tools.Dockerfile"))
	require.NoError(t, err)
	require.Equal(t, string(repoFile), desktopToolsDockerfile,
		"docker/desktop-tools.Dockerfile and internal/sandbox/desktoptools.go must stay in sync")

	require.Equal(t, "pwnix-desktop-tools:local", DesktopToolsImageRef)
	require.Equal(t, "node@sha256:be8204d4bd327363357f532187b752ff62759c31bedf98e9e18fc08c9cbd605c", DesktopToolsBaseImageRef)
	require.Equal(t, reaadapter.PinnedNodeVersion, DesktopToolsNodeVersion)
	require.Equal(t, "4.3.4", DesktopToolsAsarVersion)
	require.Equal(t, "sha512-wMqBW59rlXFknVi29koZopvKlHBEOy2m48kHagjOGV+oQ8rxMjHmPvfdRVb0J+5j6eRHsoU0WotaBNCaepVLIA==", DesktopToolsAsarNPMIntegrity)
	require.Equal(t, "mcr.microsoft.com/playwright:v1.66.1-noble@sha256:6e51ecafc37cbc4a35e851b5610767561f89e7f0de7d2e91032b74a24f854199", DesktopToolsBrowserImageRef)

	df := desktopToolsDockerfile
	require.Contains(t, df, "FROM node:24.22.1-bookworm-slim@"+reaadapter.PinnedBaseImageDigest)
	instructions := dockerfileInstructions(df)
	require.Equal(t, 1, strings.Count(instructions, "FROM "), "exactly one digest-pinned FROM is required")
	require.Contains(t, df, "ARG ASAR_VERSION=4.3.4")
	require.Contains(t, df, "ARG ASAR_NPM_INTEGRITY="+DesktopToolsAsarNPMIntegrity)
	require.Contains(t, df, `npm install -g "$tarball" --ignore-scripts --omit=optional`)
	require.NotContains(t, df, `npm install -g "@electron/asar@${ASAR_VERSION}"`)
	require.Contains(t, df, "--ignore-scripts")
	require.Contains(t, df, "--omit=optional")
	require.Contains(t, df, "asar --version")
	require.Contains(t, df, "process.versions.node")
	require.Contains(t, df, "USER 65532:65532")
	require.Contains(t, df, "pwnix-desktop-cdp")
	require.Contains(t, df, "loopback pre-resolution")
	require.Contains(t, df, "node:dns")
	helperMatch := regexp.MustCompile(`printf '%s' '([A-Za-z0-9+/=]+)' \| base64 -d`).FindStringSubmatch(df)
	require.Len(t, helperMatch, 2, "embedded CDP helper base64 not found")
	helpDecoded, err := base64.StdEncoding.DecodeString(helperMatch[1])
	require.NoError(t, err)
	require.Contains(t, string(helpDecoded), "dns.lookup")
	require.Contains(t, string(helpDecoded), "isLoopbackAddress")
	require.Contains(t, string(helpDecoded), "non-loopback resolution rejected")
	require.Contains(t, df, DesktopToolsBrowserImageRef)

	labels := DesktopToolsProvenanceLabels()
	require.Equal(t, "desktop-tools", labels["org.pwnix.desktop.tool"])
	require.Equal(t, DesktopToolsAsarVersion, labels["org.pwnix.desktop.asar_version"])
	require.Equal(t, DesktopToolsNodeVersion, labels["org.pwnix.desktop.node_version"])
	require.Equal(t, DesktopToolsAsarNPMIntegrity, labels["org.pwnix.desktop.asar_integrity"])
	require.Equal(t, reaadapter.PinnedBaseImageDigest, labels["org.pwnix.desktop.base_digest"])
	require.Equal(t, DesktopToolsBrowserImageRef, labels["org.pwnix.desktop.browser_image"])
	require.Equal(t, desktopToolsProvenanceChecksum(df), labels[desktopToolsDockerfileChecksumLabel])
	require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), labels[desktopToolsDockerfileChecksumLabel])
	for key, value := range labels {
		require.Contains(t, df, key+"=\""+value+"\"", "Dockerfile must embed provenance label %s", key)
	}
	require.Regexp(t, regexp.MustCompile(`(?m)^\s*org\.pwnix\.desktop\.dockerfile_sha256="sha256:[0-9a-f]{64}"`), df)
	normalized := desktopToolsDockerfileChecksumPattern.ReplaceAllString(df, `${1}${2}`)
	require.NotEqual(t, df, normalized)
	require.Equal(t, desktopToolsProvenanceChecksum(df), "sha256:"+hex.EncodeToString(sha256Sum([]byte(normalized))))

	lowerInstructions := strings.ToLower(instructions)
	require.NotContains(t, lowerInstructions, ":latest")
	require.NotContains(t, lowerInstructions, "host.docker.internal")
	require.NotContains(t, lowerInstructions, "var/run/docker.sock")
	require.NotContains(t, lowerInstructions, "volume ")
	require.NotContains(t, lowerInstructions, "--network")
	require.NotContains(t, lowerInstructions, "telegram")
	require.NotContains(t, lowerInstructions, "privileged")
	require.Regexp(t, regexp.MustCompile(`(?m)^USER\s+65532:65532$`), df)

	// The pinned Playwright browser image is reused from docker/web-e2e.Dockerfile
	// rather than embedding an unpinned browser download.
	webE2E, err := os.ReadFile(filepath.Join("..", "..", "docker", "web-e2e.Dockerfile"))
	require.NoError(t, err)
	require.Contains(t, string(webE2E), DesktopToolsBrowserImageRef)

	spec, ok := LookupToolImage(DesktopToolsImageRef)
	require.True(t, ok, "pwnix-desktop-tools:local must be registered in the lazy image registry")
	require.Equal(t, DesktopToolsImageRef, spec.ImageRef)
	require.Equal(t, DesktopToolsBaseImageRef, spec.BaseImageRef)
	require.Equal(t, desktopToolsDockerfile, spec.Dockerfile)
	require.Empty(t, spec.BuildFiles)
	require.Equal(t, "sha256:"+hex.EncodeToString(sha256Sum(repoFile)), spec.Checksum)
	require.Equal(t, desktopToolsChecksum(), spec.Checksum)
	require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), spec.Checksum)
	require.Equal(t, labels, spec.RequiredLabels)
}

func TestDesktopImageLazy(t *testing.T) {
	assetsDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(assetsDir, "pwnixguard"), []byte("guard"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(assetsDir, "pwnix-fetch"), []byte("fetch"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(assetsDir, "pwnix-argv-runner"), []byte("runner"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(assetsDir, "pwnix-request"), []byte("req"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(assetsDir, "pwnix-jwt"), []byte("jwt"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(assetsDir, "pwnix-race"), []byte("race"), 0o755))
	fe := newFakeEngine(t)
	m := NewManager(fe.client(t), assetsDir)

	require.NoError(t, m.EnsureImages(context.Background()))
	require.False(t, fe.imagePresent(DesktopToolsImageRef))
	for _, build := range fe.buildCalls() {
		require.NotEqual(t, DesktopToolsImageRef, build.Tag)
	}
	for _, pull := range fe.pullCalls() {
		require.NotEqual(t, DesktopToolsBaseImageRef, pull.FromImage)
	}
	startupBuilds := len(fe.buildCalls())

	// First authorized use pulls the pinned Node base and builds lazily from
	// the embedded Dockerfile-only context; provenance labels are verified.
	freshID := "sha256:" + strings.Repeat("e", 64)
	fe.setImageID(DesktopToolsImageRef, freshID)
	fe.setImageLabels(DesktopToolsImageRef, DesktopToolsProvenanceLabels())
	require.NoError(t, m.EnsureDesktopToolsImage(context.Background()))
	require.True(t, fe.imagePresent(DesktopToolsImageRef))
	builds := fe.buildCalls()
	require.Len(t, builds, startupBuilds+1)
	desktopBuild := builds[len(builds)-1]
	require.Equal(t, DesktopToolsImageRef, desktopBuild.Tag)
	entries := tarEntriesMap(t, desktopBuild.Tar)
	require.ElementsMatch(t, []string{"Dockerfile"}, tarEntryNames(entries))
	require.Equal(t, desktopToolsDockerfile, string(entries["Dockerfile"].Data))
	require.Equal(t, int64(0o644), entries["Dockerfile"].Mode)

	var pulledBase bool
	for _, pull := range fe.pullCalls() {
		if pull.FromImage == DesktopToolsBaseImageRef {
			pulledBase = true
		}
	}
	require.True(t, pulledBase, "missing digest-pinned Node base must be pulled before first desktop image build")

	require.NoError(t, m.EnsureDesktopToolsImage(context.Background()))
	require.Len(t, fe.buildCalls(), startupBuilds+1)

	// Existing tag missing provenance labels fails closed.
	feMissing := newFakeEngine(t)
	feMissing.markImage("rtguard:local")
	feMissing.markImage("pwnix-sandbox-web:local")
	feMissing.markImage(DesktopToolsImageRef)
	mMissing := NewManager(feMissing.client(t), t.TempDir())
	require.NoError(t, mMissing.EnsureImages(context.Background()))
	err := mMissing.EnsureDesktopToolsImage(context.Background())
	require.Equal(t, platform.CodeREAIntegrityMismatch, platform.Code(err), err)
	require.Contains(t, err.Error(), "provenance label")
}

func TestDesktopManifestSchema(t *testing.T) {
	manifests, err := toolcatalog.Load()
	require.NoError(t, err)
	require.NotEmpty(t, manifests)

	type expectedManifest struct {
		class        string
		image        string
		binary       string
		approval     string
		risk         string
		roles        []string
		capabilities []string
		rawInputPath string
		args         string
		argv         []string
	}
	expectations := map[string]expectedManifest{
		"electron_asar_inspect": {
			class:        "passive",
			image:        DesktopToolsImageRef,
			binary:       "/usr/local/bin/asar",
			approval:     "rea_static",
			risk:         "medium",
			roles:        []string{"recon", "analyst"},
			capabilities: []string{"rea_provider"},
			rawInputPath: "/work/input/artifact.asar",
			args:         `{"input_artifact_id":"artifact-1"}`,
			argv:         []string{"/usr/local/bin/asar", "list", "/work/input/artifact.asar"},
		},
		"electron_cdp_probe": {
			class:        "active",
			image:        DesktopToolsImageRef,
			binary:       "/usr/local/bin/pwnix-desktop-cdp",
			approval:     "desktop_dynamic",
			risk:         "high",
			roles:        []string{"analyst", "exploit"},
			capabilities: []string{"desktop_lab"},
			args:         `{"endpoint":"http://127.0.0.1:9222","target_id":"target-1","max_bytes":1048576}`,
			argv:         []string{"/usr/local/bin/pwnix-desktop-cdp", "--endpoint", "http://127.0.0.1:9222", "--target", "target-1", "--max-bytes", "1048576"},
		},
		"desktop_native_analyze": {
			class:        "passive",
			image:        reaadapter.PinnedImageRef,
			binary:       "/usr/local/bin/rea",
			approval:     "rea_static",
			risk:         "medium",
			roles:        []string{"recon", "analyst"},
			capabilities: []string{"rea_provider"},
			rawInputPath: "/work/input/artifact.bin",
			args:         `{"input_artifact_id":"artifact-1"}`,
			argv:         []string{"/usr/local/bin/rea", "inspect-artifact", "/work/input/artifact.bin", "--detail", "complete", "--no-retain", "--json"},
		},
	}

	for name, want := range expectations {
		t.Run(name, func(t *testing.T) {
			m, ok := toolcatalog.Get(name)
			require.True(t, ok, "missing desktop manifest %s", name)
			require.NoError(t, toolcatalog.Validate(m))
			require.Equal(t, "desktop", m.Pack)
			require.Equal(t, want.class, m.Class)
			require.Equal(t, want.image, m.Image)
			require.Equal(t, want.binary, m.Binary)
			require.Equal(t, []string{want.binary}, m.ArgvPrefix[0:1])
			require.Equal(t, want.approval, m.ApprovalClass)
			require.Equal(t, map[string]string{"_default": want.approval}, m.ActionClasses)
			require.Equal(t, want.risk, m.Risk)
			require.ElementsMatch(t, want.roles, m.AllowedRoles)
			require.ElementsMatch(t, want.capabilities, m.RequiresCapabilities)
			require.Equal(t, want.rawInputPath, m.RawInputPath)
			require.True(t, m.RequiresApproval)
			require.NotEmpty(t, m.License)
			require.NotEmpty(t, m.LicenseNote)
			require.NotContains(t, strings.ToLower(m.Image), ":latest")
			require.NotContains(t, strings.ToLower(m.LicenseNote), ":latest")
			require.NotEmpty(t, m.Version)
			require.Equal(t, "1", m.Version)
			require.NotEmpty(t, m.OutputParser)
			require.NotNil(t, m.SandboxLimits)
			_, err := toolcatalog.EffectiveSandboxLimits(m)
			require.NoError(t, err)
			require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), m.Checksum)
			for _, role := range m.AllowedRoles {
				require.NotContains(t, []string{"supervisor", "planner"}, role)
			}
			for _, capability := range m.RequiresCapabilities {
				require.True(t, platform.KnownCapability(platform.CapabilityName(capability)), "unknown capability %s", capability)
			}

			spec, ok := LookupToolImage(m.Image)
			require.True(t, ok, "manifest image %s must be lazily registered", m.Image)
			require.Equal(t, spec.Checksum, m.Checksum, "manifest checksum must match registered Dockerfile checksum")
			for _, label := range []string{"org.pwnix.rea.dockerfile_sha256", "org.pwnix.desktop.dockerfile_sha256"} {
				if _, exists := spec.RequiredLabels[label]; exists {
					require.NotEmpty(t, spec.RequiredLabels[label])
				}
			}

			argv, err := m.BuildArgs(json.RawMessage(want.args))
			require.NoError(t, err)
			require.Equal(t, want.argv, argv)

			var argObj map[string]any
			require.NoError(t, json.Unmarshal([]byte(want.args), &argObj))
			effective, err := toolcatalog.ActionPolicyForManifest(m, argObj)
			require.NoError(t, err)
			require.Equal(t, want.approval, effective.ApprovalClass)
			require.True(t, effective.RequiresApproval)
			require.Equal(t, want.image, effective.ImageRef)
		})
	}

	// CDP manifest must reject non-loopback endpoints in its fixed arg builder.
	cdp, ok := toolcatalog.Get("electron_cdp_probe")
	require.True(t, ok)
	_, err = cdp.BuildArgs(json.RawMessage(`{"endpoint":"http://10.0.0.5:9223"}`))
	require.Error(t, err)
	require.Contains(t, err.Error(), "endpoint")
	_, err = cdp.BuildArgs(json.RawMessage(`{"endpoint":"http://127.0.0.1:9222","target_id":"bad id!"}`))
	require.Error(t, err)
	_, err = cdp.BuildArgs(json.RawMessage(`{"endpoint":"http://127.0.0.1:9222","unexpected":"value"}`))
	require.Error(t, err)
	_, err = cdp.BuildArgs(json.RawMessage(`{"endpoint":"http://127.0.0.1:9222","max_bytes":99999999}`))
	require.Error(t, err)
}
