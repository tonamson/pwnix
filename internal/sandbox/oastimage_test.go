package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func clearFakeImage(fe *fakeEngine, ref string) {
	fe.mu.Lock()
	delete(fe.images, ref)
	fe.mu.Unlock()
}

func TestOASTImageDockerfileSyncAndPins(t *testing.T) {
	repoFile, err := os.ReadFile(filepath.Join("..", "..", "docker", "oast.Dockerfile"))
	require.NoError(t, err)
	require.Equal(t, string(repoFile), oastDockerfile,
		"docker/oast.Dockerfile and internal/sandbox/oastimage.go must stay in sync")

	df := oastDockerfile
	instructions := dockerfileInstructions(df)

	require.Equal(t, "alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f", oastBaseImageRef)
	require.Regexp(t, regexp.MustCompile(`^alpine@sha256:[0-9a-f]{64}$`), oastBaseImageRef)
	require.Contains(t, df, "FROM alpine:3.22@"+strings.TrimPrefix(oastBaseImageRef, "alpine@"))
	require.Len(t, regexp.MustCompile(`(?m)^FROM\s+`).FindAllString(instructions, -1), 1)

	spec, ok := LookupToolImage(defaultOASTImage)
	require.True(t, ok, "pwnix-oast:local must be registered in the lazy image registry")
	require.Equal(t, defaultOASTImage, spec.ImageRef)
	require.Equal(t, oastBaseImageRef, spec.BaseImageRef)
	require.Equal(t, oastDockerfile, spec.Dockerfile)
	require.Empty(t, spec.BuildFiles)
	sum := sha256.Sum256([]byte(oastDockerfile))
	require.Equal(t, "sha256:"+hex.EncodeToString(sum[:]), spec.Checksum)
	require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), spec.Checksum)

	// Pinned interactsh-server v1.4.1 release assets for linux amd64/arm64.
	for _, want := range []string{
		"ARG INTERACTSH_VERSION=1.4.1",
		"https://github.com/projectdiscovery/interactsh/releases/download/v${INTERACTSH_VERSION}/interactsh-server_${INTERACTSH_VERSION}_linux_${interactsh_arch}.zip",
		"b7dde5f294dc4ca5f3ec3d1b9dec5f3ad3939ea77a68e286909c014369f5115e",
		"e6113565860916c74ec038f48a7c75ed71922e7fb5029621bf9a4de3cdbbc97f",
		"ca-certificates=20261020-r0",
	} {
		require.Contains(t, instructions, want)
	}
	require.Equal(t, 1, strings.Count(instructions, "wget -qO "))
	require.Equal(t, 1, strings.Count(instructions, "sha256sum -c -"))
	lowerInstructions := strings.ToLower(instructions)
	require.NotContains(t, lowerInstructions, "curl")
	require.NotContains(t, lowerInstructions, "wget -qo-")
	require.False(t, regexp.MustCompile(`\|\s*(ba|z|a)?sh\b`).MatchString(lowerInstructions),
		"downloads must never be piped to a shell")
	require.NotContains(t, lowerInstructions, ":latest")

	for _, want := range []string{
		"org.opencontainers.image.title=\"pwnix-oast\"",
		"org.opencontainers.image.version=\"interactsh-server=${INTERACTSH_VERSION}\"",
		"org.opencontainers.image.licenses=\"MIT\"",
		"adduser -D -u 65532 rt",
		"mkdir -p /work /tmp/cache /home/rt",
		"chown -R 65532:65532 /work /tmp/cache /home/rt",
		"chmod 1777 /tmp",
		"WORKDIR /work",
		"ENV HOME=/tmp XDG_CACHE_HOME=/tmp/cache",
		"USER 65532:65532",
		"ENTRYPOINT [\"/usr/local/bin/interactsh-server\"]",
		"CMD [\"-h\"]",
		"interactsh-server -version",
		"interactsh-server -h",
	} {
		require.Contains(t, instructions, want)
	}
	require.NotContains(t, instructions, "interactsh-server -domain",
		"image must not auto-start the server")
	require.Contains(t, df, "not started at worker startup")
}

func TestOASTImageLazyBuildAndFailureIsolation(t *testing.T) {
	fe := newFakeEngine(t)
	fe.markImage("rtguard:local")
	fe.markImage("pwnix-sandbox-web:local")
	fe.markImage(web2ToolsBaseImageRef)
	m := NewManager(fe.client(t), t.TempDir())

	require.NoError(t, m.EnsureImages(context.Background()))
	require.False(t, fe.imagePresent(defaultOASTImage))
	startupBuilds := len(fe.buildCalls())
	for _, build := range fe.buildCalls() {
		require.NotEqual(t, defaultOASTImage, build.Tag)
	}

	require.NoError(t, m.EnsureOASTImage(context.Background()))
	require.True(t, fe.imagePresent(defaultOASTImage))
	builds := fe.buildCalls()
	require.Len(t, builds, startupBuilds+1)
	build := builds[len(builds)-1]
	require.Equal(t, defaultOASTImage, build.Tag)
	entries := tarEntriesMap(t, build.Tar)
	require.ElementsMatch(t, []string{"Dockerfile"}, tarEntryNames(entries))
	require.Equal(t, oastDockerfile, string(entries["Dockerfile"].Data))
	require.Equal(t, int64(0o644), entries["Dockerfile"].Mode)

	// Subsequent use is a no-op.
	require.NoError(t, m.EnsureOASTImage(context.Background()))
	require.Len(t, fe.buildCalls(), startupBuilds+1)

	// Failure isolation: failed OAST build leaves image absent and does not
	// break Web2 lazy build.
	clearFakeImage(fe, defaultOASTImage)
	fe.fail("image-build", http.StatusInternalServerError)
	err := m.EnsureOASTImage(context.Background())
	require.Error(t, err)
	require.Contains(t, err.Error(), "build failed")
	require.False(t, fe.imagePresent(defaultOASTImage))
	clearFakeFailure(fe, "image-build")
	require.NoError(t, m.EnsureWeb2ToolsImage(context.Background()))
	require.True(t, fe.imagePresent(defaultWeb2ToolsImage))
	require.NoError(t, m.EnsureOASTImage(context.Background()))
	require.True(t, fe.imagePresent(defaultOASTImage))
}

func TestOASTImageBuildInDind(t *testing.T) {
	if os.Getenv("PWNIX_DIND_IMAGE_BUILD") != "1" {
		t.Skip("set PWNIX_DIND_IMAGE_BUILD=1 and run from a container attached to dind-net (docker compose run --rm gotool-dind) to build and smoke-test pwnix-oast:local in real dind")
	}
	client := realDindClientForTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	require.NoError(t, client.Ping(ctx))

	m := NewManager(client, "")
	require.NoError(t, m.EnsureOASTImage(ctx))
	present, err := client.ImageInspect(ctx, defaultOASTImage)
	require.NoError(t, err)
	require.True(t, present, "pwnix-oast:local must exist after EnsureOASTImage")

	// Hardened smoke only runs version/help; it must not leave the server
	// running or contact the network.
	script := `set -eu
id -u
exec 2>&1
if [ "$(id -u)" != "65532" ]; then echo bad-uid; exit 8; fi
if touch /usr/local/bin/rt-write-check 2>/dev/null; then echo rootfs-writable; exit 7; fi
if [ ! -d /work ] || [ "$(stat -c %u /work)" != "65532" ]; then echo bad-work; exit 6; fi
if ! touch /tmp/.rt-smoke; then echo tmp-unwritable; exit 5; fi
rm -f /tmp/.rt-smoke
interactsh-server -version
interactsh-server -h >/dev/null
`
	exitCode, output := runHardenedImageSmokeInDind(t, client, defaultOASTImage, script)
	require.Equal(t, 0, exitCode, "hardened OAST smoke failed: %s", output)
	require.True(t, strings.HasPrefix(output, "65532\n"), "smoke must run as uid 65532, got: %s", output)
	require.Contains(t, output, "Current Version: 1.4.1")
}
