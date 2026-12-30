package sandbox

import (
	"context"
	"encoding/hex"
	"os"
	"os/exec"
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
	require.Contains(t, df, "mkdir -p /app /tmp/pwnix-lab-iap /work /work/out")
	require.Contains(t, df, "chown -R 65532:65532 /app /tmp/pwnix-lab-iap /work")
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
	require.NotEmpty(t, spec.BuildFiles)
	for _, required := range []string{
		"go.mod", "go.sum",
		"docker/lab-iap/main.go", "docker/lab-iap/seed.sql",
		"internal/iaplab/fixture.go", "internal/iaplab/ledger.go", "internal/iaplab/replay.go",
		"internal/evidence/store.go", "internal/evidence/binder.go",
		"internal/store/store.go", "internal/store/migrations/00025_v4_mobile_desktop.sql",
		"internal/domain/m7.go", "internal/platform/errors.go",
	} {
		require.Contains(t, spec.BuildFiles, required, "lazy IAP build context missing %s", required)
	}
	// Every required non-test repo file for the fixture dependency closure is
	// embedded byte-for-byte and no stale/extra copies drift.
	expectedFiles := iapExpectedBuildRepoFiles(t)
	require.Len(t, spec.BuildFiles, len(expectedFiles))
	for _, rel := range expectedFiles {
		repoBytes, err := os.ReadFile(filepath.Join("..", "..", rel))
		require.NoError(t, err)
		require.Equal(t, repoBytes, spec.BuildFiles[rel], "embedded IAP build file drifted: %s", rel)
	}
	// Every non---from COPY source in the Dockerfile exists in BuildFiles.
	for _, source := range dockerfileCopySources(t, spec.Dockerfile) {
		found := false
		if _, ok := spec.BuildFiles[source]; ok {
			found = true
		}
		for name := range spec.BuildFiles {
			if strings.HasPrefix(name, strings.TrimSuffix(source, "/")+"/") {
				found = true
				break
			}
		}
		require.True(t, found, "Dockerfile COPY source %q is missing from lazy build context", source)
	}
	require.Equal(t, "sha256:"+hex.EncodeToString(sha256Sum(repoFile)), spec.Checksum)
	require.Equal(t, iapLabChecksum(), spec.Checksum)
	require.Equal(t, labels, spec.RequiredLabels)

	m, ok := toolcatalog.Get("iap_server_replay")
	require.True(t, ok)
	require.NoError(t, toolcatalog.Validate(m))
	require.Equal(t, IAPLabImageRef, m.Image)
	require.Equal(t, spec.Checksum, m.Checksum, "manifest checksum must match lazy Dockerfile checksum")
}

func iapExpectedBuildRepoFiles(t *testing.T) []string {
	t.Helper()
	roots := []string{
		"internal/agents", "internal/approval", "internal/artifacts", "internal/domain",
		"internal/evidence", "internal/gateway", "internal/iaplab", "internal/l3policy",
		"internal/platform", "internal/policy", "internal/providers", "internal/rtnet",
		"internal/scope", "internal/secrets", "internal/store", "internal/vault",
		"internal/verify",
	}
	var out []string
	for _, root := range roots {
		err := filepath.WalkDir(filepath.Join("..", "..", root), func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			rel, err := filepath.Rel(filepath.Join("..", ".."), p)
			if err != nil {
				return err
			}
			out = append(out, filepath.ToSlash(rel))
			return nil
		})
		require.NoError(t, err)
	}
	out = append(out, "go.mod", "go.sum", "docker/lab-iap/main.go", "docker/lab-iap/seed.sql")
	return out
}

func dockerfileCopySources(t *testing.T, dockerfile string) []string {
	t.Helper()
	var out []string
	for _, line := range strings.Split(dockerfile, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(strings.ToUpper(trimmed), "COPY ") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 3 || strings.HasPrefix(fields[1], "--from=") {
			continue
		}
		out = append(out, fields[1:len(fields)-1]...)
	}
	return out
}

func TestIAPLazyBuildContextBuildable(t *testing.T) {
	spec, ok := LookupToolImage(IAPLabImageRef)
	require.True(t, ok)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(spec.Dockerfile), 0o644))
	for name, data := range spec.BuildFiles {
		target := filepath.Join(dir, filepath.FromSlash(name))
		require.True(t, strings.HasPrefix(filepath.Clean(target), filepath.Clean(dir)+string(os.PathSeparator)))
		require.NoError(t, os.MkdirAll(filepath.Dir(target), 0o755))
		require.NoError(t, os.WriteFile(target, data, 0o644))
	}
	// Simulate the dind Dockerfile-only build context by compiling the exact
	// embedded files without any repo-wide checkout.
	outBin := filepath.Join(t.TempDir(), "pwnix-lab-iap")
	cmd := exec.Command("go", "build", "-trimpath", "-o", outBin, "./docker/lab-iap")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOWORK=off")
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, "embedded lazy IAP build context must build standalone: %s", string(output))
	info, err := os.Stat(outBin)
	require.NoError(t, err)
	require.Greater(t, info.Size(), int64(0))
}

func TestIAPImageLazy(t *testing.T) {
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
	expectedNames := []string{"Dockerfile"}
	for name := range iapLabBuildFiles {
		expectedNames = append(expectedNames, name)
	}
	require.ElementsMatch(t, expectedNames, tarEntryNames(entries))
	require.Equal(t, iapLabDockerfile, string(entries["Dockerfile"].Data))
	require.Equal(t, iapLabBuildFiles["docker/lab-iap/main.go"], entries["docker/lab-iap/main.go"].Data)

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
