package sandbox

import (
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/platform"
	"pwnix/internal/toolcatalog"
)

func TestMITMToolsDockerfileSyncPinsAndLazyImage(t *testing.T) {
	repoDockerfile, err := os.ReadFile(filepath.Join("..", "..", "docker", "mitm", "Dockerfile"))
	require.NoError(t, err)
	repoAddon, err := os.ReadFile(filepath.Join("..", "..", "docker", "mitm", "addon.py"))
	require.NoError(t, err)
	require.Equal(t, string(repoDockerfile), mitmDockerfile,
		"docker/mitm/Dockerfile and internal/sandbox/mitmtools.go must stay in sync")
	require.Equal(t, string(repoAddon), mitmAddonPy,
		"docker/mitm/addon.py and internal/sandbox/mitmtools.go must stay in sync")
	require.Equal(t, "pwnix-mitm:local", MITMToolsImageRef)
	require.Equal(t, "python@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2", MITMToolsBaseImageRef)
	require.Equal(t, "12.3.2", MITMProxyVersion)
	require.Equal(t, "96b1f0e549b3a27b16256c47a2c6ffb9f016912f15ebbe1170c373a0fa967291", MITMWheelSHA256)
	require.Equal(t, "sha256:"+hex.EncodeToString(sha256Sum(repoAddon)), MITMAddonSHA256)

	df := mitmDockerfile
	require.Contains(t, df, "FROM python:3.12-slim-bookworm@"+MITMBaseImageDigest)
	require.Equal(t, 1, strings.Count(dockerfileInstructions(df), "FROM "), "exactly one digest-pinned FROM is required")
	require.Contains(t, df, "ARG MITMPROXY_VERSION=12.3.2")
	require.Contains(t, df, "ARG MITMPROXY_WHEEL_SHA256="+MITMWheelSHA256)
	require.Contains(t, df, "mitmdump --version")
	require.Contains(t, df, "COPY addon.py /opt/pwnix/mitm/addon.py")
	require.Contains(t, df, "chmod 0444 /opt/pwnix/mitm/addon.py")
	require.Contains(t, df, "USER 65532:65532")
	require.Contains(t, df, "not individually hash-pinned")
	require.Contains(t, df, "/work/pwnix-mitm/conf")
	require.Contains(t, df, "/work/pwnix-mitm/ca")
	require.Contains(t, df, "chmod 0750 /work/pwnix-mitm/conf")
	require.Contains(t, df, "chmod 0700 /work/pwnix-mitm/ca")
	require.Contains(t, df, "confdir=/work/pwnix-mitm/conf")
	require.Contains(t, df, "cadir=/work/pwnix-mitm/ca")

	labels := MITMToolsProvenanceLabels()
	require.Equal(t, "mitm", labels["org.pwnix.mitm.tool"])
	require.Equal(t, "mitm", labels["org.pwnix.mitm.image"])
	require.Equal(t, MITMProxyVersion, labels["org.pwnix.mitm.version"])
	require.Equal(t, MITMWheelSHA256, labels["org.pwnix.mitm.wheel_sha256"])
	require.Equal(t, MITMBaseImageDigest, labels["org.pwnix.mitm.base_digest"])
	require.Equal(t, MITMAddonSHA256, labels["org.pwnix.mitm.addon_sha256"])
	require.Equal(t, mitmToolsProvenanceChecksum(df), labels[mitmDockerfileChecksumLabel])
	require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), labels[mitmDockerfileChecksumLabel])
	for key, value := range labels {
		require.Contains(t, df, key+"=\""+value+"\"", "Dockerfile must embed provenance label %s", key)
	}
	require.Regexp(t, regexp.MustCompile(`(?m)^\s*org\.pwnix\.mitm\.dockerfile_sha256="sha256:[0-9a-f]{64}"`), df)
	normalized := mitmDockerfileChecksumPattern.ReplaceAllString(df, `${1}${2}`)
	require.NotEqual(t, df, normalized)
	require.Equal(t, mitmToolsProvenanceChecksum(df), "sha256:"+hex.EncodeToString(sha256Sum([]byte(normalized))))

	lowerInstructions := strings.ToLower(dockerfileInstructions(df))
	require.NotContains(t, lowerInstructions, ":latest")
	require.NotContains(t, lowerInstructions, "host.docker.internal")
	require.NotContains(t, lowerInstructions, "var/run/docker.sock")
	require.NotContains(t, lowerInstructions, "volume ")
	require.NotContains(t, lowerInstructions, "--network")
	require.NotContains(t, lowerInstructions, "telegram")
	require.NotContains(t, lowerInstructions, "privileged")
	require.Regexp(t, regexp.MustCompile(`(?m)^USER\s+65532:65532$`), df)

	spec, ok := LookupToolImage(MITMToolsImageRef)
	require.True(t, ok, "pwnix-mitm:local must be registered in the lazy image registry")
	require.Equal(t, MITMToolsImageRef, spec.ImageRef)
	require.Equal(t, MITMToolsBaseImageRef, spec.BaseImageRef)
	require.Equal(t, mitmDockerfile, spec.Dockerfile)
	require.Equal(t, []byte(mitmAddonPy), spec.BuildFiles["addon.py"])
	require.Len(t, spec.BuildFiles, 1)
	require.Equal(t, "sha256:"+hex.EncodeToString(sha256Sum(repoDockerfile)), spec.Checksum)
	require.Equal(t, mitmToolsChecksum(), spec.Checksum)
	require.Equal(t, labels, spec.RequiredLabels)

	// Manifest checksum matches the lazy image/Dockerfile checksum.
	m, ok := toolcatalog.Get("mitm_capture")
	require.True(t, ok)
	require.NoError(t, toolcatalog.Validate(m))
	require.Equal(t, spec.Checksum, m.Checksum)
	require.Equal(t, MITMToolsImageRef, m.Image)
}

func TestMITMImageLazy(t *testing.T) {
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
	require.False(t, fe.imagePresent(MITMToolsImageRef))
	for _, build := range fe.buildCalls() {
		require.NotEqual(t, MITMToolsImageRef, build.Tag)
	}
	for _, pull := range fe.pullCalls() {
		require.NotEqual(t, MITMToolsBaseImageRef, pull.FromImage)
	}
	startupBuilds := len(fe.buildCalls())

	freshID := "sha256:" + strings.Repeat("f", 64)
	fe.setImageID(MITMToolsImageRef, freshID)
	fe.setImageLabels(MITMToolsImageRef, MITMToolsProvenanceLabels())
	require.NoError(t, m.EnsureMITMToolsImage(context.Background()))
	require.True(t, fe.imagePresent(MITMToolsImageRef))
	builds := fe.buildCalls()
	require.Len(t, builds, startupBuilds+1)
	mitmBuild := builds[len(builds)-1]
	require.Equal(t, MITMToolsImageRef, mitmBuild.Tag)
	entries := tarEntriesMap(t, mitmBuild.Tar)
	require.ElementsMatch(t, []string{"Dockerfile", "addon.py"}, tarEntryNames(entries))
	require.Equal(t, mitmDockerfile, string(entries["Dockerfile"].Data))
	require.Equal(t, int64(0o644), entries["Dockerfile"].Mode)
	require.Equal(t, mitmAddonPy, string(entries["addon.py"].Data))
	require.Equal(t, int64(0o644), entries["addon.py"].Mode)

	var pulledBase bool
	for _, pull := range fe.pullCalls() {
		if pull.FromImage == MITMToolsBaseImageRef {
			pulledBase = true
		}
	}
	require.True(t, pulledBase, "missing digest-pinned Python base must be pulled before first MITM image build")

	require.NoError(t, m.EnsureMITMToolsImage(context.Background()))
	require.Len(t, fe.buildCalls(), startupBuilds+1)

	// Existing tag missing provenance labels fails closed.
	feMissing := newFakeEngine(t)
	feMissing.markImage("rtguard:local")
	feMissing.markImage("pwnix-sandbox-web:local")
	feMissing.markImage(MITMToolsImageRef)
	mMissing := NewManager(feMissing.client(t), t.TempDir())
	require.NoError(t, mMissing.EnsureImages(context.Background()))
	err := mMissing.EnsureMITMToolsImage(context.Background())
	require.Equal(t, platform.CodeREAIntegrityMismatch, platform.Code(err), err)
	require.Contains(t, err.Error(), "provenance label")
}
