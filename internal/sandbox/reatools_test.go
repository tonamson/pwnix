package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/platform"
	"pwnix/internal/reaadapter"
)

func TestREAToolsDockerfileSyncAndPins(t *testing.T) {
	repoFile, err := os.ReadFile(filepath.Join("..", "..", "docker", "rea-tools.Dockerfile"))
	require.NoError(t, err)
	require.Equal(t, string(repoFile), reaToolsDockerfile,
		"docker/rea-tools.Dockerfile and internal/sandbox/reatools.go must stay in sync")

	require.Equal(t, "pwnix-tools-rea:local", REAToolsImageRef)
	require.Equal(t, reaadapter.PinnedImageRef, REAToolsImageRef)
	require.Equal(t, "node@sha256:be8204d4bd327363357f532187b752ff62759c31bedf98e9e18fc08c9cbd605c", REAToolsBaseImageRef)
	require.Equal(t, reaadapter.PinnedBaseImageDigest, strings.TrimPrefix(REAToolsBaseImageRef, "node@"))

	df := reaToolsDockerfile
	require.Contains(t, df, "FROM node:24.22.1-bookworm-slim@"+reaadapter.PinnedBaseImageDigest)
	require.Equal(t, 1, strings.Count(dockerfileInstructions(df), "FROM "), "exactly one digest-pinned FROM is required")
	require.Contains(t, df, `npm install -g "rea-agents@${REA_VERSION}" --ignore-scripts --omit=optional`)
	require.Contains(t, df, "ARG REA_VERSION=7.1.0")
	require.Contains(t, df, "ARG REA_NPM_INTEGRITY="+reaadapter.PinnedNPMIntegrity)
	require.Contains(t, df, "--ignore-scripts")
	require.Contains(t, df, "--omit=optional")
	require.Contains(t, df, "rea --version --json")
	require.Contains(t, df, "supported_runtime?.satisfied")
	require.Contains(t, df, "USER 65532:65532")

	instructions := dockerfileInstructions(df)
	lowerInstructions := strings.ToLower(instructions)
	require.NotContains(t, lowerInstructions, ":latest")
	require.NotContains(t, lowerInstructions, "host.docker.internal")
	require.NotContains(t, lowerInstructions, "var/run/docker.sock")
	require.NotContains(t, lowerInstructions, "volume ")
	require.NotContains(t, lowerInstructions, "--network")
	require.NotContains(t, lowerInstructions, "telegram")
	require.NotContains(t, lowerInstructions, "apt-get install")
	for _, commercial := range []string{"hopper", "ida", "jeb", "frida"} {
		require.NotContains(t, lowerInstructions, commercial, "commercial/optional providers must not be installed in the base REA image")
	}
	require.Regexp(t, regexp.MustCompile(`(?m)^USER\s+65532:65532$`), df)

	spec, ok := LookupToolImage(REAToolsImageRef)
	require.True(t, ok, "pwnix-tools-rea:local must be registered in the lazy image registry")
	require.Equal(t, REAToolsImageRef, spec.ImageRef)
	require.Equal(t, REAToolsBaseImageRef, spec.BaseImageRef)
	require.Equal(t, reaToolsDockerfile, spec.Dockerfile)
	require.Empty(t, spec.BuildFiles)
	require.Equal(t, "sha256:"+hex.EncodeToString(sha256Sum(repoFile)), spec.Checksum)
	require.Equal(t, reaToolsChecksum(), spec.Checksum)
	require.Equal(t, reaadapter.PinnedImageDigest, spec.ImageDigest)
	require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), spec.Checksum)

	require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), reaadapter.REAPins.ImageDigest)
	require.NoError(t, reaadapter.ValidatePins(reaadapter.REAPins))
}

func sha256Sum(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}

func TestREAToolsImageDigestSpecValidation(t *testing.T) {
	ref := testToolImageRef("rea-digest")
	err := RegisterToolImage(ToolImageSpec{
		ImageRef: ref, BaseImageRef: "alpine:3.22", Dockerfile: "FROM alpine:3.22\n",
		ImageDigest: "not-a-digest",
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "image digest")
}

func TestREAImageLazy(t *testing.T) {
	// Full startup path with guard/sandbox images absent: EnsureImages builds
	// only guard+sandbox, never pwnix-tools-rea:local or its Node base.
	assetsDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(assetsDir, "pwnixguard"), []byte("guard"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(assetsDir, "pwnix-fetch"), []byte("fetch"), 0o755))
	fe := newFakeEngine(t)
	m := NewManager(fe.client(t), assetsDir)

	require.NoError(t, m.EnsureImages(context.Background()))
	require.True(t, fe.imagePresent("rtguard:local"))
	require.True(t, fe.imagePresent("pwnix-sandbox-web:local"))
	require.False(t, fe.imagePresent(REAToolsImageRef))
	startupTags := map[string]bool{}
	for _, build := range fe.buildCalls() {
		startupTags[build.Tag] = true
		require.NotEqual(t, REAToolsImageRef, build.Tag)
	}
	require.True(t, startupTags["rtguard:local"])
	require.True(t, startupTags["pwnix-sandbox-web:local"])
	for _, pull := range fe.pullCalls() {
		require.NotEqual(t, REAToolsBaseImageRef, pull.FromImage)
	}
	startupBuilds := len(fe.buildCalls())

	// First authorized use pulls the digest-pinned base and builds lazily from
	// the embedded Dockerfile-only context, then verifies the built image ID
	// against the recorded PinnedImageDigest.
	fe.setImageID(REAToolsImageRef, reaadapter.PinnedImageDigest)
	require.NoError(t, m.EnsureREAToolsImage(context.Background()))
	require.True(t, fe.imagePresent(REAToolsImageRef))
	builds := fe.buildCalls()
	require.Len(t, builds, startupBuilds+1)
	reaBuild := builds[len(builds)-1]
	require.Equal(t, REAToolsImageRef, reaBuild.Tag)
	entries := tarEntriesMap(t, reaBuild.Tar)
	require.ElementsMatch(t, []string{"Dockerfile"}, tarEntryNames(entries))
	require.Equal(t, reaToolsDockerfile, string(entries["Dockerfile"].Data))
	require.Equal(t, int64(0o644), entries["Dockerfile"].Mode)
	var pulledBase bool
	for _, pull := range fe.pullCalls() {
		if pull.FromImage == REAToolsBaseImageRef && pull.Tag == "" {
			pulledBase = true
		}
	}
	require.True(t, pulledBase, "missing digest-pinned Node base must be pulled before first REA image build")

	// Subsequent use verifies the existing tag digest and is a no-op.
	require.NoError(t, m.EnsureREAToolsImage(context.Background()))
	require.Len(t, fe.buildCalls(), startupBuilds+1)
}

func TestREAToolsImageDigestVerified(t *testing.T) {
	wrongDigest := "sha256:" + strings.Repeat("a", 64)

	// Existing tag with matching digest is accepted without rebuilding.
	fe := newFakeEngine(t)
	fe.markImage("rtguard:local")
	fe.markImage("pwnix-sandbox-web:local")
	fe.markImageWithID(REAToolsImageRef, reaadapter.PinnedImageDigest)
	m := NewManager(fe.client(t), t.TempDir())
	require.NoError(t, m.EnsureImages(context.Background()))
	require.NoError(t, m.EnsureREAToolsImage(context.Background()))
	for _, build := range fe.buildCalls() {
		require.NotEqual(t, REAToolsImageRef, build.Tag)
	}

	// Existing tag with a mismatched digest fails closed and is not accepted.
	feMismatch := newFakeEngine(t)
	feMismatch.markImage("rtguard:local")
	feMismatch.markImage("pwnix-sandbox-web:local")
	feMismatch.markImageWithID(REAToolsImageRef, wrongDigest)
	mMismatch := NewManager(feMismatch.client(t), t.TempDir())
	require.NoError(t, mMismatch.EnsureImages(context.Background()))
	err := mMismatch.EnsureREAToolsImage(context.Background())
	require.Equal(t, platform.CodeREAIntegrityMismatch, platform.Code(err), err)
	require.Contains(t, err.Error(), reaadapter.PinnedImageDigest)
	require.Contains(t, err.Error(), wrongDigest)
	for _, build := range feMismatch.buildCalls() {
		require.NotEqual(t, REAToolsImageRef, build.Tag)
	}

	// A fresh lazy build whose resulting image ID does not match the pin also
	// fails closed with rea_integrity_mismatch.
	feBuildMismatch := newFakeEngine(t)
	feBuildMismatch.markImage("rtguard:local")
	feBuildMismatch.markImage("pwnix-sandbox-web:local")
	feBuildMismatch.setImageID(REAToolsImageRef, wrongDigest)
	mBuildMismatch := NewManager(feBuildMismatch.client(t), t.TempDir())
	require.NoError(t, mBuildMismatch.EnsureImages(context.Background()))
	err = mBuildMismatch.EnsureREAToolsImage(context.Background())
	require.Equal(t, platform.CodeREAIntegrityMismatch, platform.Code(err), err)
	require.True(t, feBuildMismatch.imagePresent(REAToolsImageRef))
	require.NotEmpty(t, feBuildMismatch.buildCalls())
}

// TestREAImageLive is the opt-in real-dind REA image build and hardened smoke
// check. It skips honestly when the gate is off or dind is unreachable and
// never reports a fake pass.
func TestREAImageLive(t *testing.T) {
	if os.Getenv("PWNIX_V4_LIVE") != "1" {
		t.Skip("PWNIX_V4_LIVE is not set; live REA image build/smoke skipped (use docker compose --profile dind run --rm gotool-dind sh -c 'PWNIX_V4_LIVE=1 go test ./internal/sandbox -run TestREAImageLive -count=1')")
	}
	client := realDindClientForTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	if err := client.Ping(ctx); err != nil {
		t.Skipf("PWNIX_V4_LIVE=1 but dind is unavailable: %v", err)
	}
	m := NewManager(client, "")
	require.NoError(t, m.EnsureREAToolsImage(ctx))
	present, err := client.ImageInspect(ctx, REAToolsImageRef)
	require.NoError(t, err)
	require.True(t, present, "pwnix-tools-rea:local must exist after EnsureREAToolsImage")

	script := `set -eu
exec 2>&1
if [ "$(id -u)" != "65532" ]; then echo bad-uid; exit 8; fi
if touch /usr/local/bin/rt-write-check 2>/dev/null; then echo rootfs-writable; exit 7; fi
if [ ! -d /work/input ] || [ "$(stat -c %u /work/input)" != "65532" ]; then echo bad-input; exit 6; fi
rea --version --json | node -e 'let s="";process.stdin.setEncoding("utf8");process.stdin.on("data",d=>s+=d);process.stdin.on("end",()=>{const r=JSON.parse(s);if(r.version!=="7.1.0"||r.runtime?.id!=="node"||r.runtime?.version!=="24.22.1"||r.supported_runtime?.satisfied!==true){process.exit(2);}});'
echo rea-live-ok
`
	exitCode, output := runHardenedImageSmokeInDind(t, client, REAToolsImageRef, script)
	require.Equal(t, 0, exitCode, output)
	require.Contains(t, output, "rea-live-ok")
}
