package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/dind"
	"pwnix/internal/toolcatalog"
)

func dockerfileInstructions(df string) string {
	var b strings.Builder
	for _, line := range strings.Split(df, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	return b.String()
}

func TestWeb2ToolImageDockerfileSyncAndPins(t *testing.T) {
	repoFile, err := os.ReadFile(filepath.Join("..", "..", "docker", "web2-tools.Dockerfile"))
	require.NoError(t, err)
	require.Equal(t, string(repoFile), web2ToolsDockerfile,
		"docker/web2-tools.Dockerfile and internal/sandbox/web2tools.go must stay in sync")

	df := web2ToolsDockerfile
	instructions := dockerfileInstructions(df)

	require.Equal(t, "alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f", web2ToolsBaseImageRef)
	require.Regexp(t, regexp.MustCompile(`^alpine@sha256:[0-9a-f]{64}$`), web2ToolsBaseImageRef)
	require.Contains(t, df, "FROM alpine:3.22@"+strings.TrimPrefix(web2ToolsBaseImageRef, "alpine@"))
	froms := regexp.MustCompile(`(?m)^FROM\s+`).FindAllString(instructions, -1)
	require.Len(t, froms, 1, "exactly one digest-pinned FROM is allowed")

	spec, ok := LookupToolImage(defaultWeb2ToolsImage)
	require.True(t, ok, "pwnix-tools-web2:local must be registered in the lazy image registry")
	require.Equal(t, defaultWeb2ToolsImage, spec.ImageRef)
	require.Equal(t, web2ToolsBaseImageRef, spec.BaseImageRef)
	require.Equal(t, web2ToolsDockerfile, spec.Dockerfile)
	require.Empty(t, spec.BuildFiles)
	sum := sha256.Sum256([]byte(web2ToolsDockerfile))
	require.Equal(t, "sha256:"+hex.EncodeToString(sum[:]), spec.Checksum)
	require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), spec.Checksum)

	// Every downloaded artifact is pinned by version/commit and verified with
	// the real SHA-256 obtained from upstream release downloads (both arches).
	expectedChecksums := []string{
		"1f03d72ba77b72fd48d603c3e151c2eb83dbf770c5a79fd08e3ed6ac37b767d9", // naabu v2.8.0 linux_amd64_musl.zip
		"60b65b3e74943ea9264eacf562365cfb92780fb258e7ebb5853f22ae2fafcf84", // naabu v2.8.0 linux_arm64_musl.zip
		"26e979d0f681d280fcf5121b7e59396c5c495c161ffddf411e4baec9fae8bcb4", // dalfox v3.3.0 linux-x86_64-musl.tar.gz
		"f63b98296b56f0575df5a4539ce1806f07218100d18d87d8db512648b6c5c6cb", // dalfox v3.3.0 linux-aarch64-musl.tar.gz
		"1b7e2f1c2f61b36b8d3ce9857f0f338ad7dba47c32274465c77e868bcbc5eeeb", // interactsh-client 1.4.1 linux_amd64.zip
		"53cb19b97fa39ffe152903f61ca0359a2a98b413e9d1d78250d604f0f4308579", // interactsh-client 1.4.1 linux_arm64.zip
		"c8a8c6a966eeb011d682a0ef2305a3e3a86b8b3fabe744350c00a766cc0f8021", // gobuster 3.8.2 Linux_x86_64.tar.gz
		"84b175ae5ae770efddb3e675b0e24e56ef0f484a0d751beff0b0629e52c7f4da", // gobuster 3.8.2 Linux_arm64.tar.gz
		"4c12b725e4ce4981ece93a5e1566bd7391be1f349468856a79d31a43012ae201", // amass 5.1.3 linux_amd64.tar.gz
		"02316f4e5703420cd86890c3c61f6d56ed10277d2bfea076d4e5cfd1a6b6099a", // amass 5.1.3 linux_arm64.tar.gz
		"242eb958d95b05ca2cf9e2b874ddbee8f143ac13eac4aba3637b2f5736f9c1be", // proxify 0.0.16 linux_amd64.zip
		"374d71918dc3e9088bbad5e7f5aa5c643b4f87fbb57a43cdb5e3446f2392a14f", // proxify 0.0.16 linux_arm64.zip
		"551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb", // gitleaks 8.30.1 linux_x64.tar.gz
		"e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080", // gitleaks 8.30.1 linux_arm64.tar.gz
		"95768c11ecada399e88df145e9ea00fee3a83f473a63498892b492b168b06ee6", // trufflehog 3.100.2 linux_amd64.tar.gz
		"50c31206b9a4e8db118b673af3085d5b4d326d73e472219232724bf0a2685a63", // trufflehog 3.100.2 linux_arm64.tar.gz
		"f239c8d23b9b1d92d896351236ce0c00f08316897f8581212228adf13c521495", // WhatWeb v0.6.4 commit d279d93042d034f3fd29d5a893d44ccc0595d3f8
		"9b8755009a954c684492193ebd956c31ac3261c96ee90bdc2408213cd9930a84", // nikto 2.6.1 commit d201dac320fc5187eac75e723dd07a716196ec5a
	}
	for _, sha := range expectedChecksums {
		require.Regexp(t, regexp.MustCompile(`^[0-9a-f]{64}$`), sha)
		require.Contains(t, df, sha)
	}

	pinnedURLs := []string{
		"https://github.com/projectdiscovery/naabu/releases/download/v${NAABU_VERSION}/naabu_${NAABU_VERSION}_linux_${naabu_arch}_musl.zip",
		"https://github.com/hahwul/dalfox/releases/download/v${DALFOX_VERSION}/dalfox-v${DALFOX_VERSION}-linux-${dalfox_arch}-musl.tar.gz",
		"https://github.com/projectdiscovery/interactsh/releases/download/v${INTERACTSH_VERSION}/interactsh-client_${INTERACTSH_VERSION}_linux_${interactsh_arch}.zip",
		"https://github.com/OJ/gobuster/releases/download/v${GOBUSTER_VERSION}/gobuster_Linux_${gobuster_arch}.tar.gz",
		"https://github.com/owasp-amass/amass/releases/download/v${AMASS_VERSION}/amass_linux_${amass_arch}.tar.gz",
		"https://github.com/projectdiscovery/proxify/releases/download/v${PROXIFY_VERSION}/proxify_${PROXIFY_VERSION}_linux_${proxify_arch}.zip",
		"https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${gitleaks_arch}.tar.gz",
		"https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_${trufflehog_arch}.tar.gz",
		"https://github.com/urbanadventurer/WhatWeb/archive/d279d93042d034f3fd29d5a893d44ccc0595d3f8.tar.gz",
		"https://github.com/sullo/nikto/archive/d201dac320fc5187eac75e723dd07a716196ec5a.tar.gz",
	}
	for _, u := range pinnedURLs {
		require.Contains(t, df, u)
	}
	require.Equal(t, len(pinnedURLs), strings.Count(instructions, "wget -qO "),
		"every wget download must target a pinned artifact")
	require.Equal(t, len(pinnedURLs), strings.Count(instructions, "sha256sum -c -"),
		"every downloaded artifact must be checksum-verified at build time")

	lowerInstructions := strings.ToLower(instructions)
	require.NotContains(t, lowerInstructions, "curl")
	require.NotContains(t, lowerInstructions, "wget -qo-")
	require.False(t, regexp.MustCompile(`\|\s*(ba|z|a)?sh\b`).MatchString(lowerInstructions),
		"downloads must never be piped to a shell")
	require.NotContains(t, lowerInstructions, "sh -c")
	require.NotContains(t, lowerInstructions, ":latest")
	require.NotContains(t, lowerInstructions, "refs/heads/")
	require.NotContains(t, lowerInstructions, "/main/")
	require.NotContains(t, lowerInstructions, "/master/")

	// Exact package pins for Ruby (WhatWeb) and Perl (nikto) runtimes plus
	// the modules required by the pinned WhatWeb 0.6.4 / nikto 2.6.1 releases.
	for _, pin := range []string{
		"ca-certificates=20261020-r0",
		"ruby=3.4.13-r0",
		"ruby-addressable=2.8.7-r1",
		"ruby-public_suffix=6.0.1-r1",
		"ruby-getoptlong=0.2.1-r0",
		"ruby-resolv-replace=0.1.1-r0",
		"perl=5.40.4-r0",
		"perl-xml-writer=0.900-r2",
		"perl-io-socket-ssl=2.089-r0",
		"perl-net-ssleay=1.94-r2",
		"perl-mozilla-ca=20261020-r1",
	} {
		require.Contains(t, instructions, pin)
	}
	apkStart := strings.Index(instructions, "apk add --no-cache")
	require.GreaterOrEqual(t, apkStart, 0)
	apkRest := instructions[apkStart+len("apk add --no-cache"):]
	apkEnd := strings.Index(apkRest, ";")
	require.Greater(t, apkEnd, 0)
	apkBlock := strings.ReplaceAll(apkRest[:apkEnd], "\\", "")
	apkTokens := strings.Fields(apkBlock)
	require.NotEmpty(t, apkTokens)
	for _, tok := range apkTokens {
		require.Regexp(t, regexp.MustCompile(`^[a-z0-9][a-z0-9._+-]*=[0-9][A-Za-z0-9._+~-]*$`), tok,
			"apk package %q must be pinned to an exact version", tok)
	}

	// Metadata labels with versions and verified licenses/notes.
	for _, want := range []string{
		"org.opencontainers.image.title=\"pwnix-tools-web2\"",
		"naabu=${NAABU_VERSION}",
		"dalfox=${DALFOX_VERSION}",
		"interactsh=${INTERACTSH_VERSION}",
		"gobuster=${GOBUSTER_VERSION}",
		"amass=${AMASS_VERSION}",
		"proxify=${PROXIFY_VERSION}",
		"gitleaks=${GITLEAKS_VERSION}",
		"trufflehog=${TRUFFLEHOG_VERSION}",
		"whatweb=${WHATWEB_VERSION}",
		"nikto=${NIKTO_VERSION}",
		"org.opencontainers.image.licenses=\"MIT,Apache-2.0,AGPL-3.0,GPL-2.0,GPL-3.0-only\"",
		"trufflehog AGPL-3.0 internal-only not redistributed by default",
		"WhatWeb GPL-2.0 internal-only not redistributed",
		"nikto GPL-3.0-only verified from upstream COPYING internal-only not redistributed",
	} {
		require.Contains(t, df, want)
	}
	require.Contains(t, df, "AGPL-3.0; internal-only, not redistributed by default")
	require.Contains(t, df, "GPL-2.0; internal-only, not redistributed")
	require.Contains(t, df, "GPL-3.0-only verified from upstream COPYING; internal-only, not redistributed")

	// Non-root runtime, writable /work (including the /work/out directory used
	// by file-writing tools such as nikto/gitleaks) and /tmp, HOME/XDG under /tmp.
	for _, want := range []string{
		"adduser -D -u 65532 rt",
		"mkdir -p /work/out /tmp/cache /home/rt",
		"chown -R 65532:65532 /work /tmp/cache /home/rt",
		"chmod 1777 /tmp",
		"WORKDIR /work",
		"ENV HOME=/tmp XDG_CACHE_HOME=/tmp/cache",
		"USER 65532:65532",
	} {
		require.Contains(t, instructions, want)
	}
	require.Less(t, strings.Index(instructions, "mkdir -p /work/out"),
		strings.Index(instructions, "chown -R 65532:65532 /work"),
		"/work/out must be created before the recursive ownership fix")

	// Build-time smoke checks: version/help for every included tool, offline
	// flags for gitleaks/trufflehog, and naabu connect mode without libpcap.
	for _, want := range []string{
		"naabu -version",
		"naabu -h",
		"naabu -scan-type c -silent -p 1 -timeout 500 -disable-update-check -host 127.0.0.1",
		"dalfox --version",
		"dalfox --help",
		"interactsh-client -version",
		"interactsh-client -h",
		"gobuster --version",
		"gobuster --help",
		"amass -version",
		"amass -h",
		"proxify -version",
		"proxify -h",
		"gitleaks version",
		"gitleaks dir /tmp/smoke --no-banner --redact --report-format json --report-path /tmp/gitleaks-smoke.json",
		"gitleaks dir --help",
		"trufflehog --version",
		"trufflehog filesystem /tmp/smoke --json --no-verification --no-update --concurrency 1",
		"trufflehog filesystem --help",
		"whatweb --version",
		"whatweb --help",
		"nikto -Version",
		"nikto -Help",
	} {
		require.Contains(t, instructions, want)
	}
	require.NotContains(t, lowerInstructions, "libpcap")
	require.NotContains(t, lowerInstructions, "feroxbuster_2")
	require.NotContains(t, lowerInstructions, "feroxbuster/releases")
	require.NotContains(t, lowerInstructions, "/usr/local/bin/feroxbuster")
	require.False(t, regexp.MustCompile(`(?i)(wget|install)[^\n]*feroxbuster`).MatchString(instructions),
		"skipped feroxbuster must not be downloaded or installed by Dockerfile instructions")
	require.Contains(t, df, "feroxbuster 2.14.0")
	require.Contains(t, df, "pwnix-tools-browser:local / gowitness")
}

func TestWeb2ToolImageChecksumMatchesRepoDockerfile(t *testing.T) {
	// Non-cyclic cross-check: sandbox tests may import toolcatalog (the
	// sandbox package itself already does), but toolcatalog must never import
	// sandbox. The advertised image checksum must equal the real sha256 of the
	// repo Dockerfile, so a Dockerfile edit cannot silently desync manifests.
	repoFile, err := os.ReadFile(filepath.Join("..", "..", "docker", "web2-tools.Dockerfile"))
	require.NoError(t, err)
	sum := sha256.Sum256(repoFile)
	require.Equal(t, "sha256:"+hex.EncodeToString(sum[:]), toolcatalog.Web2ToolsImageChecksum)
	require.Equal(t, web2ToolsChecksum(), toolcatalog.Web2ToolsImageChecksum)
}

func TestWeb2ToolImageLazyBuildAndFailureIsolation(t *testing.T) {
	fe := newFakeEngine(t)
	fe.markImage("rtguard:local")
	fe.markImage("pwnix-sandbox-web:local")
	m := NewManager(fe.client(t), t.TempDir())

	// Startup builds only guard/sandbox; Web2/OAST/browser images stay lazy.
	require.NoError(t, m.EnsureImages(context.Background()))
	require.False(t, fe.imagePresent(defaultWeb2ToolsImage))
	require.False(t, fe.imagePresent(defaultOASTImage))
	require.False(t, fe.imagePresent(defaultBrowserToolsImage))
	for _, build := range fe.buildCalls() {
		require.NotEqual(t, defaultWeb2ToolsImage, build.Tag)
		require.NotEqual(t, defaultOASTImage, build.Tag)
		require.NotEqual(t, defaultBrowserToolsImage, build.Tag)
	}
	startupBuilds := len(fe.buildCalls())

	// First use pulls the digest-pinned base and builds lazily from the
	// embedded Dockerfile context (Dockerfile only, no build files).
	require.NoError(t, m.EnsureWeb2ToolsImage(context.Background()))
	require.True(t, fe.imagePresent(defaultWeb2ToolsImage))
	builds := fe.buildCalls()
	require.Len(t, builds, startupBuilds+1)
	web2Build := builds[len(builds)-1]
	require.Equal(t, defaultWeb2ToolsImage, web2Build.Tag)
	entries := tarEntriesMap(t, web2Build.Tar)
	require.ElementsMatch(t, []string{"Dockerfile"}, tarEntryNames(entries))
	require.Equal(t, web2ToolsDockerfile, string(entries["Dockerfile"].Data))
	require.Equal(t, int64(0o644), entries["Dockerfile"].Mode)
	require.NotEmpty(t, fe.pullCalls())
	var pulledBase bool
	for _, pull := range fe.pullCalls() {
		if pull.FromImage == web2ToolsBaseImageRef && pull.Tag == "" {
			pulledBase = true
		}
	}
	require.True(t, pulledBase, "missing digest-pinned base must be pulled before first build")

	// Subsequent use is a no-op.
	require.NoError(t, m.EnsureWeb2ToolsImage(context.Background()))
	require.Len(t, fe.buildCalls(), startupBuilds+1)

	// A failed build for one image is isolated: it does not mark the image
	// present or break other lazy images.
	fe.fail("image-build", http.StatusInternalServerError)
	err := m.EnsureOASTImage(context.Background())
	require.Error(t, err)
	require.Contains(t, err.Error(), "build failed")
	require.False(t, fe.imagePresent(defaultOASTImage))
	require.True(t, fe.imagePresent(defaultWeb2ToolsImage))
	clearFakeFailure(fe, "image-build")
	require.NoError(t, m.EnsureOASTImage(context.Background()))
	require.True(t, fe.imagePresent(defaultOASTImage))
	require.Len(t, fe.buildCalls(), startupBuilds+2)
}

func TestWeb2ToolImageCapabilitiesAndSkips(t *testing.T) {
	versions := Web2ToolVersions()
	expectedVersions := map[string]string{
		"naabu":             "2.8.0",
		"dalfox":            "3.3.0",
		"interactsh-client": "1.4.1",
		"gobuster":          "3.8.2",
		"amass":             "5.1.3",
		"proxify":           "0.0.16",
		"gitleaks":          "8.30.1",
		"trufflehog":        "3.100.2",
		"whatweb":           "0.6.4",
		"nikto":             "2.6.1",
	}
	require.Equal(t, expectedVersions, versions)
	require.NotContains(t, versions, "feroxbuster")
	require.NotContains(t, versions, "gowitness")

	// Internal copy safety: callers cannot mutate the package inventory.
	versions["naabu"] = "tampered"
	require.Equal(t, "2.8.0", Web2ToolVersions()["naabu"])

	skips := SkippedToolCapabilities()
	require.Len(t, skips, 2)
	byTool := map[string]ToolCapabilitySkip{}
	for _, skip := range skips {
		require.NotEmpty(t, skip.ImageRef)
		require.NotEmpty(t, skip.Tool)
		require.NotEmpty(t, skip.Reason)
		byTool[skip.Tool] = skip
	}
	ferox, ok := byTool["feroxbuster"]
	require.True(t, ok)
	require.Equal(t, defaultWeb2ToolsImage, ferox.ImageRef)
	require.Contains(t, ferox.Reason, "glibc")
	require.Contains(t, ferox.Reason, "__res_init: symbol not found")
	require.Contains(t, ferox.Reason, "no musl release asset")
	require.NotContains(t, versions, ferox.Tool)

	gowitness, ok := byTool["gowitness"]
	require.True(t, ok)
	require.Equal(t, defaultBrowserToolsImage, gowitness.ImageRef)
	require.Contains(t, gowitness.Reason, "Chromium")
	require.Contains(t, gowitness.Reason, "non-root")
	require.Contains(t, gowitness.Reason, "no-sandbox")
	require.NotContains(t, versions, gowitness.Tool)

	// Registered images vs skipped optional browser image.
	for _, ref := range []string{"pwnix-intel-tools:local", defaultWeb2ToolsImage, defaultOASTImage} {
		_, ok := LookupToolImage(ref)
		require.True(t, ok, "expected registered lazy tool image %q", ref)
	}
	_, ok = LookupToolImage(defaultBrowserToolsImage)
	require.False(t, ok, "optional browser image must not be registered when skipped")

	// Browser image artifacts are absent per skip policy.
	_, err := os.Stat(filepath.Join("..", "..", "docker", "browser-tools.Dockerfile"))
	require.True(t, os.IsNotExist(err), "skipped browser Dockerfile must not exist")
	_, err = os.Stat("browsertools.go")
	require.True(t, os.IsNotExist(err), "browsertools.go must only exist if browser image is built")

	// The skipped browser image fails closed and is never built.
	fe := newFakeEngine(t)
	fe.markImage("rtguard:local")
	fe.markImage("pwnix-sandbox-web:local")
	m := NewManager(fe.client(t), t.TempDir())
	require.NoError(t, m.EnsureImages(context.Background()))
	err = m.EnsureToolImage(context.Background(), defaultBrowserToolsImage)
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "no lazy builder")
	require.False(t, fe.imagePresent(defaultBrowserToolsImage))

	// Skip reasons are synced with the Dockerfile documentation comments.
	require.Contains(t, web2ToolsDockerfile, ferox.Tool)
	require.Contains(t, web2ToolsDockerfile, gowitness.ImageRef)
}

// realDindClientForTest returns a client for the real dind engine used by
// gated build tests. It is only called after the PWNIX_DIND_IMAGE_BUILD gate.
func realDindClientForTest(t *testing.T) *dind.Client {
	t.Helper()
	host := strings.TrimSpace(os.Getenv("PWNIX_DIND_HOST"))
	if host == "" {
		host = strings.TrimSpace(os.Getenv("DOCKER_HOST"))
	}
	if host == "" {
		host = "tcp://dind:2375"
	}
	client, err := dind.New(host, nil)
	require.NoError(t, err)
	return client
}

// runHardenedImageSmokeInDind runs script inside imageRef in a real dind
// container configured like sandbox tool containers: non-root 65532, read-only
// rootfs, writable /tmp tmpfs, no network, cap-drop ALL, no-new-privileges.
func runHardenedImageSmokeInDind(t *testing.T, client *dind.Client, imageRef, script string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	pids := int64(128)
	spec := dind.ContainerSpec{
		Image:          imageRef,
		Entrypoint:     []string{"/bin/sh"},
		Cmd:            []string{"-c", script},
		User:           "65532:65532",
		ReadOnlyRootfs: true,
		Tmpfs:          map[string]string{"/tmp": "rw,noexec,nosuid,size=64m"},
		// The real sandbox mounts an anonymous volume at /work; mimic it so
		// image-baked /work/out ownership and writability are exercised.
		Mounts:      []dind.Mount{{Type: "volume", Target: "/work"}},
		Memory:      256 * 1024 * 1024,
		PidsLimit:   &pids,
		CapDrop:     []string{"ALL"},
		SecurityOpt: []string{"no-new-privileges"},
		NetworkMode: "none",
		AutoRemove:  false,
	}
	name := fmt.Sprintf("rt-smoke-%d", time.Now().UnixNano())
	id, err := client.ContainerCreate(ctx, name, spec)
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		_ = client.ContainerRemoveWithVolumes(cleanupCtx, id, true, true)
	})
	require.NoError(t, client.ContainerStart(ctx, id))
	exitCode, err := client.ContainerWait(ctx, id)
	require.NoError(t, err)
	stdout, stderr, err := client.ContainerLogs(ctx, id)
	require.NoError(t, err)
	return exitCode, string(stdout) + string(stderr)
}

func TestWeb2ToolImageBuildInDind(t *testing.T) {
	if os.Getenv("PWNIX_DIND_IMAGE_BUILD") != "1" {
		t.Skip("set PWNIX_DIND_IMAGE_BUILD=1 and run from a container attached to dind-net (docker compose run --rm gotool-dind) to build and smoke-test pwnix-tools-web2:local in real dind")
	}
	client := realDindClientForTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	require.NoError(t, client.Ping(ctx))

	m := NewManager(client, "")
	require.NoError(t, m.EnsureWeb2ToolsImage(ctx))
	present, err := client.ImageInspect(ctx, defaultWeb2ToolsImage)
	require.NoError(t, err)
	require.True(t, present, "pwnix-tools-web2:local must exist after EnsureWeb2ToolsImage")

	script := `set -eu
id -u
exec 2>&1
if [ "$(id -u)" != "65532" ]; then echo bad-uid; exit 8; fi
if touch /usr/local/bin/rt-write-check 2>/dev/null; then echo rootfs-writable; exit 7; fi
if [ ! -d /work ] || [ "$(stat -c %u /work)" != "65532" ]; then echo bad-work; exit 6; fi
if [ ! -d /work/out ] || [ "$(stat -c %u /work/out)" != "65532" ]; then echo bad-work-out; exit 4; fi
if ! touch /work/out/.rt-probe; then echo work-out-unwritable; exit 3; fi
rm -f /work/out/.rt-probe
if ! touch /tmp/.rt-smoke; then echo tmp-unwritable; exit 5; fi
rm -f /tmp/.rt-smoke
naabu -version
naabu -scan-type c -silent -p 1 -timeout 500 -disable-update-check -host 127.0.0.1 >/dev/null 2>&1
dalfox --version
interactsh-client -version
gobuster --version
amass -version
proxify -version
gitleaks version
trufflehog --version
whatweb --version
nikto -Version
mkdir -p /tmp/leak /tmp/www
echo hello > /tmp/leak/a.txt
gitleaks dir /tmp/leak --no-banner --redact --report-format json --report-path /work/out/gitleaks.json --exit-code 0
test -s /work/out/gitleaks.json
echo ok > /tmp/www/index.html
busybox httpd -f -p 18080 -h /tmp/www &
HTTPD_PID=$!
sleep 1
nikto -host http://127.0.0.1:18080/ -Format json -output /work/out/nikto.json -nointeractive -nocheck -maxtime 10 -Pause 0 >/dev/null 2>&1 || true
kill "$HTTPD_PID" 2>/dev/null || true
test -s /work/out/nikto.json
whatweb --color=never --log-json=/work/out/whatweb.json --aggression=1 --max-threads=1 http://127.0.0.1:18080/ >/dev/null 2>&1 || true
ls -ln /work/out
`
	exitCode, output := runHardenedImageSmokeInDind(t, client, defaultWeb2ToolsImage, script)
	require.Equal(t, 0, exitCode, "hardened smoke failed: %s", output)
	require.True(t, strings.HasPrefix(output, "65532\n"), "smoke must run as uid 65532, got: %s", output)
	for _, want := range []string{
		"Current Version: 2.8.0",
		"dalfox 3.3.0",
		"Current Version: 1.4.1",
		"gobuster version 3.8.2",
		"v5.1.3",
		"Current Version: v0.0.16",
		"8.30.1",
		"trufflehog 3.100.2",
		"WhatWeb version 0.6.4",
		"Nikto 2.6.1",
	} {
		require.Contains(t, output, want)
	}
}
