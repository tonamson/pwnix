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
)

func TestReconImagesEmbeddedSyncAndPins(t *testing.T) {
	root := filepath.Join("..", "..")
	type imgCase struct {
		imageRef   string
		dockerfile string
		embedded   string
		repoPath   string
		checksums  []string
		bins       []string
		pkgs       []string
		title      string
		wgetCount  int
		labels     []string
	}
	cases := []imgCase{
		{
			imageRef:   defaultReconWebImage,
			dockerfile: reconWebDockerfile,
			embedded:   "reconWebDockerfile",
			repoPath:   "docker/recon-web.Dockerfile",
			checksums: []string{
				reconSubfinderSHA256AMD64, reconSubfinderSHA256ARM64,
				reconDNSXSHA256AMD64, reconDNSXSHA256ARM64,
				reconHTTPXSHA256AMD64, reconHTTPXSHA256ARM64,
				reconKatanaSHA256AMD64, reconKatanaSHA256ARM64,
				reconGAUSHA256AMD64, reconGAUSHA256ARM64,
				reconFFUFSHA256AMD64, reconFFUFSHA256ARM64,
				reconNucleiSHA256AMD64, reconNucleiSHA256ARM64,
				reconNucleiTemplatesSHA256,
			},
			bins: []string{
				"/usr/local/bin/subfinder", "/usr/local/bin/dnsx", "/usr/local/bin/httpx",
				"/usr/local/bin/katana", "/usr/local/bin/gau", "/usr/local/bin/ffuf",
				"/usr/local/bin/nuclei", "/opt/rt-nuclei-templates",
			},
			pkgs:      []string{"ca-certificates=20261020-r0", "unzip=6.0-r15", "bind-tools=9.20.30-r0"},
			title:     `org.opencontainers.image.title="pwnix-tools-web"`,
			wgetCount: 8,
			labels:    []string{"subfinder=${SUBFINDER_VERSION}", "nuclei-templates=${NUCLEI_TEMPLATES_COMMIT}", "MIT", "MPL-2.0"},
		},
		{
			imageRef:   defaultReconWebGPLImage,
			dockerfile: reconWebGPLDockerfile,
			embedded:   "reconWebGPLDockerfile",
			repoPath:   "docker/recon-web-gpl.Dockerfile",
			checksums:  []string{reconSQLMapSHA256},
			bins:       []string{"/usr/local/bin/sqlmap", "/opt/sqlmap/sqlmap.py", "python3"},
			pkgs:       []string{"ca-certificates=20261020-r0", "python3=3.12.16-r0"},
			title:      `org.opencontainers.image.title="pwnix-tools-web-gpl"`,
			wgetCount:  1,
			labels:     []string{"sqlmap=${SQLMAP_VERSION}", "GPL-2.0", "internal-only"},
		},
		{
			imageRef:   defaultReconPCAPImage,
			dockerfile: reconPCAPDockerfile,
			embedded:   "reconPCAPDockerfile",
			repoPath:   "docker/recon-pcap.Dockerfile",
			checksums:  nil,
			bins:       []string{"tshark"},
			pkgs:       []string{"ca-certificates=20261020-r0", "tshark=4.4.7-r0"},
			title:      `org.opencontainers.image.title="pwnix-tools-pcap"`,
			wgetCount:  0,
			labels:     []string{"tshark=4.4.7-r0", "GPL-2.0-or-later", "internal-only"},
		},
	}

	for _, c := range cases {
		t.Run(c.imageRef, func(t *testing.T) {
			repoFile, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(c.repoPath)))
			require.NoError(t, err)
			require.Equal(t, string(repoFile), c.dockerfile,
				"%s and internal/sandbox/reconweb.go must stay byte-equal", c.repoPath)

			instructions := dockerfileInstructions(c.dockerfile)
			require.Regexp(t, regexp.MustCompile(`^alpine@sha256:[0-9a-f]{64}$`), reconToolsBaseImageRef)
			require.Contains(t, c.dockerfile, "FROM alpine:3.22@"+strings.TrimPrefix(reconToolsBaseImageRef, "alpine@"))
			froms := regexp.MustCompile(`(?m)^FROM\s+`).FindAllString(instructions, -1)
			require.Len(t, froms, 1, "exactly one digest-pinned FROM is allowed")

			spec, ok := LookupToolImage(c.imageRef)
			require.True(t, ok, "%s must be registered in the lazy image registry", c.imageRef)
			require.Equal(t, c.imageRef, spec.ImageRef)
			require.Equal(t, reconToolsBaseImageRef, spec.BaseImageRef)
			require.Equal(t, c.dockerfile, spec.Dockerfile)
			require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), spec.Checksum)
			sum := sha256.Sum256([]byte(c.dockerfile))
			require.Equal(t, "sha256:"+hex.EncodeToString(sum[:]), spec.Checksum)

			for _, sha := range c.checksums {
				require.Regexp(t, regexp.MustCompile(`^[0-9a-f]{64}$`), sha)
				require.Contains(t, instructions, sha)
			}
			for _, bin := range c.bins {
				require.Contains(t, instructions, bin, "expected binary/path %s in %s", bin, c.repoPath)
			}
			for _, pkg := range c.pkgs {
				require.Contains(t, instructions, pkg)
			}
			require.Contains(t, instructions, c.title)
			for _, label := range c.labels {
				require.Contains(t, instructions, label)
			}

			// Every wget download must be checksum-verified at build time.
			require.Equal(t, c.wgetCount, strings.Count(instructions, "wget -qO "),
				"unexpected number of wget downloads in %s", c.repoPath)
			require.Equal(t, c.wgetCount, strings.Count(instructions, "sha256sum -c -"),
				"every downloaded artifact in %s must be checksum-verified", c.repoPath)

			lower := strings.ToLower(instructions)
			require.NotContains(t, lower, "curl")
			require.NotContains(t, lower, "wget -qo-")
			require.False(t, regexp.MustCompile(`\|\s*(ba|z|a)?sh\b`).MatchString(lower),
				"downloads must never be piped to a shell")
			require.NotContains(t, lower, ":latest")
			require.NotContains(t, lower, "refs/heads/")
			require.NotContains(t, lower, "/main/")
			require.NotContains(t, lower, "/master/")

			// apk tokens must be exact-versioned.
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
		})
	}

	// Web image carries the curation script + allowlist as build context files.
	webSpec, ok := LookupToolImage(defaultReconWebImage)
	require.True(t, ok)
	require.Len(t, webSpec.BuildFiles, 2)
	require.NotEmpty(t, webSpec.BuildFiles["recon-web/curate-nuclei-templates.sh"])
	require.NotEmpty(t, webSpec.BuildFiles["recon-web/nuclei-allowlist.json"])
	require.Contains(t, webSpec.Dockerfile, "COPY recon-web/curate-nuclei-templates.sh")
	require.Contains(t, webSpec.Dockerfile, "COPY recon-web/nuclei-allowlist.json")
	require.NotContains(t, reconWebGPLDockerfile, "COPY ")
	require.NotContains(t, reconPCAPDockerfile, "COPY ")

	// Pinned versions map is complete and non-empty.
	versions := ReconToolVersions()
	for _, name := range []string{"subfinder", "dnsx", "httpx", "katana", "gau", "ffuf", "nuclei", "nuclei-templates", "bind-tools", "sqlmap", "tshark"} {
		require.NotEmpty(t, versions[name], "missing version for %s", name)
	}
	require.Empty(t, versions["definitely-not-a-tool"])
}

func TestReconImageRegistryLazyAndStartupIsolation(t *testing.T) {
	// Unknown image lookup fails closed.
	if _, ok := LookupToolImage("pwnix-tools-recon-unknown:local"); ok {
		t.Fatal("unknown recon image must not be registered")
	}
	// The three M8 images are registered lazily, never built at startup.
	managerSrc, err := os.ReadFile(filepath.Join("..", "..", "internal", "sandbox", "manager.go"))
	require.NoError(t, err)
	for _, ref := range []string{defaultReconWebImage, defaultReconWebGPLImage, defaultReconPCAPImage} {
		require.NotContains(t, string(managerSrc), ref,
			"manager.go must not reference %s (lazy registration only; EnsureImages must not build recon images at startup)", ref)
	}
	// Registration lives in reconweb.go init() and exposes explicit Ensure methods.
	reconSrc, err := os.ReadFile(filepath.Join("..", "..", "internal", "sandbox", "reconweb.go"))
	require.NoError(t, err)
	for _, want := range []string{
		"func init()", "RegisterToolImage(reconWebToolImageSpec())",
		"RegisterToolImage(reconWebGPLToolImageSpec())", "RegisterToolImage(reconPCAPToolImageSpec())",
		"func (m *Manager) EnsureReconWebImage", "func (m *Manager) EnsureReconWebGPLImage", "func (m *Manager) EnsureReconPCAPImage",
	} {
		require.Contains(t, string(reconSrc), want)
	}
}

// TestReconImageBuildLive is the guarded real-dind build + hardened smoke for
// the M8 recon images. It skips truthfully unless PWNIX_TOOLS_BUILD_LIVE=1.
func TestReconImageBuildLive(t *testing.T) {
	if os.Getenv("PWNIX_TOOLS_BUILD_LIVE") != "1" {
		t.Skip("reason: PWNIX_TOOLS_BUILD_LIVE not set; live dind build of pwnix-tools-web:local, pwnix-tools-web-gpl:local and pwnix-tools-pcap:local skipped")
	}
	client := realDindClientForTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()
	require.NoError(t, client.Ping(ctx))

	m := NewManager(client, "")
	require.NoError(t, m.EnsureReconWebImage(ctx))
	require.NoError(t, m.EnsureReconWebGPLImage(ctx))
	require.NoError(t, m.EnsureReconPCAPImage(ctx))

	smokes := map[string]string{
		defaultReconWebImage: `set -eu
exec 2>&1
if [ "$(id -u)" != "65532" ]; then echo bad-uid; exit 8; fi
for f in /usr/local/bin/subfinder /usr/local/bin/dnsx /usr/local/bin/httpx /usr/local/bin/katana /usr/local/bin/gau /usr/local/bin/ffuf /usr/local/bin/nuclei /usr/bin/dig; do
  if [ ! -x "$f" ]; then echo "missing-bin:$f"; exit 2; fi
done
subfinder -version
nuclei -version
gau --version
ffuf -V
if [ "$(find /opt/rt-nuclei-templates/takeover -name '*.yaml' | wc -l)" -lt 1 ]; then echo no-takeover-templates; exit 3; fi
if [ "$(find /opt/rt-nuclei-templates -name '*.yaml' | wc -l)" -lt 4 ]; then echo no-templates; exit 4; fi
test -s /opt/rt-nuclei-templates/checksums.sha256
`,
		defaultReconWebGPLImage: `set -eu
exec 2>&1
if [ "$(id -u)" != "65532" ]; then echo bad-uid; exit 8; fi
if [ ! -x /usr/local/bin/sqlmap ]; then echo missing-sqlmap; exit 2; fi
if [ ! -f /opt/sqlmap/sqlmap.py ]; then echo missing-sqlmap-py; exit 3; fi
sqlmap --version
`,
		defaultReconPCAPImage: `set -eu
exec 2>&1
if [ "$(id -u)" != "65532" ]; then echo bad-uid; exit 8; fi
if ! command -v tshark >/dev/null 2>&1; then echo missing-tshark; exit 2; fi
tshark --version | head -1
`,
	}
	for ref, script := range smokes {
		present, err := client.ImageInspect(ctx, ref)
		require.NoError(t, err)
		require.True(t, present, "%s must exist after Ensure", ref)
		exitCode, output := runHardenedImageSmokeInDind(t, client, ref, script)
		require.Equal(t, 0, exitCode, "%s hardened smoke failed: %s", ref, output)
		require.True(t, strings.HasPrefix(output, "65532\n"), "%s smoke must run as uid 65532, got: %s", ref, output)
	}
}
