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

func TestIAPDockerfileSyncPinsAndLabels(t *testing.T) {
	repoFile, err := os.ReadFile(filepath.Join("..", "..", "docker", "lab-iap", "Dockerfile"))
	require.NoError(t, err)
	require.Equal(t, string(repoFile), iapLabDockerfile,
		"docker/lab-iap/Dockerfile and internal/sandbox/iaptools.go must stay in sync")
	require.Equal(t, "pwnix-lab-iap:local", IAPLabImageRef)
	require.Equal(t, "debian@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c", IAPLabBaseImageRef)
	require.Equal(t, "golang@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe", IAPLabBuildImageRef)

	df := iapLabDockerfile
	require.Contains(t, df, "FROM golang:1.26-alpine@"+strings.TrimPrefix(IAPLabBuildImageRef, "golang@"))
	require.Contains(t, df, "FROM debian:bookworm-slim@"+strings.TrimPrefix(IAPLabBaseImageRef, "debian@"))
	require.Contains(t, df, "USER 65532:65532")
	require.NotContains(t, strings.ToLower(df), ":latest")

	labels := IAPLabProvenanceLabels()
	require.Equal(t, "lab-iap", labels["org.pwnix.iap.tool"])
	require.Equal(t, "1", labels["org.pwnix.iap.version"])
	require.Equal(t, "lab-only", labels["org.pwnix.iap.mode"])
	require.Equal(t, "sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c", labels["org.pwnix.iap.base_digest"])
	require.Equal(t, IAPLabBuildImageRef, labels["org.pwnix.iap.build_image"])
	require.Equal(t, iapLabProvenanceChecksum(df), labels[iapLabDockerfileChecksumLabel])
	require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), labels[iapLabDockerfileChecksumLabel])
	for key, value := range labels {
		require.Contains(t, df, key+"=\""+value+"\"", "Dockerfile must embed provenance label %s", key)
	}
	normalized := iapLabDockerfileChecksumPattern.ReplaceAllString(df, `${1}${2}`)
	require.NotEqual(t, df, normalized)
	require.Equal(t, iapLabProvenanceChecksum(df), "sha256:"+hex.EncodeToString(sha256Sum([]byte(normalized))))

	spec, ok := LookupToolImage(IAPLabImageRef)
	require.True(t, ok, "pwnix-lab-iap:local must be registered in the lazy image registry")
	require.Equal(t, IAPLabImageRef, spec.ImageRef)
	require.Equal(t, IAPLabBaseImageRef, spec.BaseImageRef)
	require.Equal(t, iapLabDockerfile, spec.Dockerfile)
	require.Empty(t, spec.BuildFiles)
	require.Equal(t, "sha256:"+hex.EncodeToString(sha256Sum(repoFile)), spec.Checksum)
	require.Equal(t, iapLabChecksum(), spec.Checksum)
	require.Equal(t, labels, spec.RequiredLabels)

	m, ok := toolcatalog.Get("iap_server_replay")
	require.True(t, ok)
	require.NoError(t, toolcatalog.Validate(m))
	require.Equal(t, IAPLabImageRef, m.Image)
	require.Equal(t, spec.Checksum, m.Checksum, "manifest checksum must match lazy Dockerfile checksum")
}

func TestIAPImageLazy(t *testing.T) {
	assetsDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(assetsDir, "pwnixguard"), []byte("guard"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(assetsDir, "pwnix-fetch"), []byte("fetch"), 0o755))
	fe := newFakeEngine(t)
	m := NewManager(fe.client(t), assetsDir)

	require.NoError(t, m.EnsureImages(context.Background()))
	require.False(t, fe.imagePresent(IAPLabImageRef))
	for _, build := range fe.buildCalls() {
		require.NotEqual(t, IAPLabImageRef, build.Tag)
	}
	for _, pull := range fe.pullCalls() {
		require.NotEqual(t, IAPLabBaseImageRef, pull.FromImage)
	}
	startupBuilds := len(fe.buildCalls())

	freshID := "sha256:" + strings.Repeat("b", 64)
	fe.setImageID(IAPLabImageRef, freshID)
	fe.setImageLabels(IAPLabImageRef, IAPLabProvenanceLabels())
	require.NoError(t, m.EnsureIAPLabImage(context.Background()))
	require.True(t, fe.imagePresent(IAPLabImageRef))
	builds := fe.buildCalls()
	require.Len(t, builds, startupBuilds+1)
	iapBuild := builds[len(builds)-1]
	require.Equal(t, IAPLabImageRef, iapBuild.Tag)
	entries := tarEntriesMap(t, iapBuild.Tar)
	require.ElementsMatch(t, []string{"Dockerfile"}, tarEntryNames(entries))
	require.Equal(t, iapLabDockerfile, string(entries["Dockerfile"].Data))

	var pulledBase bool
	for _, pull := range fe.pullCalls() {
		if pull.FromImage == IAPLabBaseImageRef {
			pulledBase = true
		}
	}
	require.True(t, pulledBase, "missing pinned runtime base must be pulled before lazy IAP image build")
	require.NoError(t, m.EnsureIAPLabImage(context.Background()))
	require.Len(t, fe.buildCalls(), startupBuilds+1)

	feMissing := newFakeEngine(t)
	feMissing.markImage("rtguard:local")
	feMissing.markImage("pwnix-sandbox-web:local")
	feMissing.markImage(IAPLabImageRef)
	mMissing := NewManager(feMissing.client(t), t.TempDir())
	require.NoError(t, mMissing.EnsureImages(context.Background()))
	err := mMissing.EnsureIAPLabImage(context.Background())
	require.Equal(t, platform.CodeREAIntegrityMismatch, platform.Code(err), err)
	require.Contains(t, err.Error(), "provenance label")
}
