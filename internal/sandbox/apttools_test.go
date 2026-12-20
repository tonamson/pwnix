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
)

const (
	aptToolsExpectedImageRef  = "pwnix-tools-apt:local"
	aptToolsExpectedBaseImage = "alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"
)

var (
	sha256LowerPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reqPackagePattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*==[^ \\]+ \\$`)
	reqHashPattern     = regexp.MustCompile(`^    --hash=sha256:[0-9a-f]{64}( \\)?$`)
	gemLinePattern     = regexp.MustCompile(`^[0-9a-f]{64}  [A-Za-z0-9._-]+\.gem$`)
	fromLinePattern    = regexp.MustCompile(`(?m)^FROM\s+(\S+)`)
	sha256TokenPattern = regexp.MustCompile(`sha256:([A-Za-z0-9]+)`)
)

func readRepoFile(t *testing.T, parts ...string) string {
	t.Helper()
	path := filepath.Join(append([]string{"..", ".."}, parts...)...)
	data, err := os.ReadFile(path)
	require.NoError(t, err, "read repo file %s", path)
	return string(data)
}

func TestAPTToolImageEmbeddedSyncAndSpec(t *testing.T) {
	spec, ok := LookupToolImage(aptToolsExpectedImageRef)
	require.True(t, ok, "pwnix-tools-apt:local must be registered in the lazy tool image registry")
	require.Equal(t, aptToolsExpectedImageRef, spec.ImageRef)
	require.Equal(t, aptToolsExpectedBaseImage, spec.BaseImageRef)
	require.Equal(t, aptToolsBaseImageRef, spec.BaseImageRef)

	repoDockerfile := readRepoFile(t, "docker", "apt-tools.Dockerfile")
	repoRequirements := readRepoFile(t, "docker", "apt-requirements.txt")
	repoBuildRequirements := readRepoFile(t, "docker", "apt-build-requirements.txt")
	repoGems := readRepoFile(t, "docker", "apt-gems.txt")
	repoBloodHoundCollect := readRepoFile(t, "docker", "bloodhound-collect.py")
	repoCertipyWrapper := readRepoFile(t, "docker", "certipy-wrapper.py")
	repoWinRM := readRepoFile(t, "docker", "pwnix-winrm-ps.py")
	repoSMBCLIENT := readRepoFile(t, "docker", "pwnix-impacket-smbclient-ls.py")
	repoKerbruteRun := readRepoFile(t, "docker", "pwnix-kerbrute-run.sh")
	repoCertipyAuth := readRepoFile(t, "docker", "pwnix-certipy-auth.py")

	require.Equal(t, repoDockerfile, aptToolsDockerfile,
		"docker/apt-tools.Dockerfile and internal/sandbox/apttools.go must stay in sync")
	require.Equal(t, repoDockerfile, spec.Dockerfile)
	require.Equal(t, repoRequirements, aptToolsRequirements)
	require.Equal(t, repoBuildRequirements, aptToolsBuildRequirements)
	require.Equal(t, repoGems, aptToolsGems)
	require.Equal(t, repoBloodHoundCollect, aptToolsBloodHoundCollect)
	require.Equal(t, repoCertipyWrapper, aptToolsCertipyWrapper)
	require.Equal(t, repoWinRM, aptHelperWinRMPS)
	require.Equal(t, repoSMBCLIENT, aptHelperImpacketSMBCLIENTLS)
	require.Equal(t, repoKerbruteRun, aptHelperKerbruteRun)
	require.Equal(t, repoCertipyAuth, aptHelperCertipyAuth)

	require.Equal(t, map[string][]byte{
		"apt-build-requirements.txt":     []byte(repoBuildRequirements),
		"apt-requirements.txt":           []byte(repoRequirements),
		"apt-gems.txt":                   []byte(repoGems),
		"bloodhound-collect.py":          []byte(repoBloodHoundCollect),
		"certipy-wrapper.py":             []byte(repoCertipyWrapper),
		"pwnix-winrm-ps.py":              []byte(repoWinRM),
		"pwnix-impacket-smbclient-ls.py": []byte(repoSMBCLIENT),
		"pwnix-kerbrute-run.sh":          []byte(repoKerbruteRun),
		"pwnix-certipy-auth.py":          []byte(repoCertipyAuth),
	}, spec.BuildFiles)

	// Checksum is the real sha256 of the embedded Dockerfile in the registry
	// format sha256:<64 lowercase hex>.
	sum := sha256.Sum256([]byte(repoDockerfile))
	require.Equal(t, "sha256:"+hex.EncodeToString(sum[:]), spec.Checksum)
	require.True(t, toolImageChecksumPattern(spec.Checksum))

	// Base digest is pinned and every FROM uses the same digest-pinned base.
	froms := fromLinePattern.FindAllStringSubmatch(repoDockerfile, -1)
	require.GreaterOrEqual(t, len(froms), 2, "expected builder + runtime FROM lines")
	for _, m := range froms {
		require.Equal(t, aptToolsExpectedBaseImage, m[1])
	}
	require.Contains(t, repoDockerfile, "FROM "+aptToolsExpectedBaseImage)

	// Runtime hardening and layout.
	for _, want := range []string{
		"WORKDIR /work",
		"USER 65532:65532",
		"ENV HOME=/tmp",
		"XDG_CACHE_HOME=/tmp/cache",
		"XDG_CONFIG_HOME=/tmp/config",
		"apk add --no-cache",
		"nmap=7.97-r0",
		"python3=3.12.16-r0",
		"ruby=3.4.13-r0",
		"--require-hashes",
		"--no-build-isolation",
		"sha256sum -c -",
	} {
		require.Contains(t, repoDockerfile, want)
	}

	// No curl|sh or shell-piped downloads.
	require.NotContains(t, repoDockerfile, "curl")
	for _, line := range strings.Split(repoDockerfile, "\n") {
		lower := strings.ToLower(strings.TrimSpace(line))
		if strings.HasPrefix(lower, "#") {
			continue
		}
		require.NotRegexp(t, `\|\s*(sh|bash)\b`, lower, "unpinned shell-piped download line: %q", line)
	}

	// Labels carry version and final license notices.
	for _, want := range []string{
		`org.opencontainers.image.title="pwnix-tools-apt"`,
		`nmap=7.97-r0`,
		`impacket=0.13.1`,
		`netexec=1.5.1`,
		`certipy-ad=5.1.0`,
		`bloodhound=1.9.0`,
		`kerbrute=1.0.3`,
		`evil-winrm=4.1`,
		`pywinrm=0.5.0`,
		`Nmap Public Source License`,
		`NPSL 0.95`,
		`internal-only, not redistributed by default`,
		`Apache-2.0 (modified)`,
		`upstream Impacket LICENSE`,
		`BSD-2-Clause`,
		`BloodHound core is Apache-2.0`,
		`LGPL-3.0-only`,
		`internal-only, not redistributed`,
	} {
		require.Contains(t, repoDockerfile, want)
	}

	// Expected binary paths (checked for existence in the guarded real-dind
	// smoke test) are all covered by the Dockerfile install/smoke sections.
	require.NotEmpty(t, aptToolsExpectedPaths)
	for _, p := range aptToolsExpectedPaths {
		require.Contains(t, repoDockerfile, filepath.Base(p),
			"expected binary path %s must be installed/checked by the Dockerfile", p)
	}
}

func TestAPTToolImagePinnedHashesAndNoFakeClaims(t *testing.T) {
	// Requirements: every package is == pinned and every download has a real
	// sha256:<64 lowercase hex> hash (pip --require-hashes).
	for name, content := range map[string]string{
		"apt-requirements.txt":       aptToolsRequirements,
		"apt-build-requirements.txt": aptToolsBuildRequirements,
	} {
		lines := strings.Split(strings.TrimSpace(content), "\n")
		require.NotEmpty(t, lines, name)
		pkgs := 0
		hashes := 0
		for _, line := range lines {
			switch {
			case reqPackagePattern.MatchString(line):
				pkgs++
			case reqHashPattern.MatchString(line):
				hashes++
				require.Contains(t, line, "--hash=sha256:")
				h := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(line), "--hash=sha256:"), "\\"))
				require.True(t, sha256LowerPattern.MatchString(h), "invalid hash %q in %s", h, name)
			default:
				t.Fatalf("unexpected requirement line in %s: %q", name, line)
			}
		}
		require.Greater(t, pkgs, 0, name)
		require.GreaterOrEqual(t, hashes, pkgs, "every package in %s must have at least one hash", name)
		require.NotContains(t, content, "git+")
		require.NotContains(t, content, "http://")
		require.NotContains(t, content, "https://")
	}

	for _, pin := range []string{
		"impacket==0.13.1",
		"certipy-ad==5.1.0",
		"bloodhound==1.9.0",
		"pywinrm==0.5.0",
		"requests-ntlm==1.3.0",
	} {
		require.Contains(t, aptToolsRequirements, pin+" \\")
	}
	for _, want := range []string{
		"c267046d281de613fc7c8a528cdd261564d9b99bdb7c2926221eff3263b700c8",
		"5428eb1e494af7954546cd4ff15c9ef1a30a75e05b25a39fd606cef22201e9f1",
		"4c7534a7d0e482bb0928531d621be4b2c74ace437e88c5a357ceb7452d25a510",
		"b29cc2462623dffdf9b88c43e180ccb735b4007228a542220e882c58ae56c668",
	} {
		require.Contains(t, aptToolsRequirements, want)
	}
	require.NotContains(t, aptToolsRequirements, "netexec==",
		"NetExec is not published on PyPI; it is pinned from the verified v1.5.1 source tarball")
	require.Contains(t, aptToolsDockerfile, "v1.5.1.tar.gz")
	require.Contains(t, aptToolsDockerfile, "75de40a2f93b39f502d80487c2cdad08b86167882daccb78c43cf4ebad817fa5")
	for _, want := range []string{
		"poetry-core==2.5.0",
		"poetry-dynamic-versioning==1.10.2",
		"setuptools==84.2.1",
	} {
		require.Contains(t, aptToolsBuildRequirements, want+" \\")
	}

	// Gems: exact gem filenames with sha256 checksums, including evil-winrm 4.1.
	gemLines := strings.Split(strings.TrimSpace(aptToolsGems), "\n")
	require.Len(t, gemLines, 18)
	seenGems := map[string]bool{}
	for _, line := range gemLines {
		require.True(t, gemLinePattern.MatchString(line), "invalid gem checksum line: %q", line)
		fields := strings.Fields(line)
		require.True(t, sha256LowerPattern.MatchString(fields[0]))
		require.False(t, seenGems[fields[1]], "duplicate gem %q", fields[1])
		seenGems[fields[1]] = true
	}
	require.True(t, seenGems["evil-winrm-4.1.gem"])
	require.True(t, seenGems["winrm-2.4.2.gem"])
	require.True(t, seenGems["winrm-fs-1.3.7.gem"])
	require.Contains(t, aptToolsDockerfile, "evil-winrm=4.1")

	// Real verified release/source sha256 values in the Dockerfile.
	for _, want := range []string{
		"75de40a2f93b39f502d80487c2cdad08b86167882daccb78c43cf4ebad817fa5", // NetExec v1.5.1 tarball
		"5855d4cc18172513c6b2c6dde00b89731faa907c7003d4965862f2f2e0fb9ae4", // oscrypto fork commit tarball
		"ccadc301002b52cefe31ea091b0e954fdde79d872e012f7243ae90a5048be36c", // pyNfsClient fork commit tarball
		"af98f27925c670c257dd96a9ddf2724e06cb79b2fd1e0d08c9206316be1645c0", // nmap 7.97 source tarball
		"9f4aaf8294bd1ffd0cebda043e42277d5fa6f353615f89b97069d58260f4a06d", // kerbrute v1.0.3 source tarball
		"710a9d2653c8bd3689e451778dab9daec0de4c4c75f900788ccf23ef254b122a", // kerbrute v1.0.3 linux_amd64 release binary
	} {
		require.Contains(t, aptToolsDockerfile, want)
	}

	// Every sha256:<token> literal in the Dockerfile is a 64-char lowercase hex
	// digest (base image digest or download pin).
	matches := sha256TokenPattern.FindAllStringSubmatch(aptToolsDockerfile, -1)
	require.NotEmpty(t, matches)
	for _, m := range matches {
		require.True(t, sha256LowerPattern.MatchString(m[1]), "invalid sha256 token in Dockerfile: %q", m[0])
	}

	// No unpinned latest tags or floating refs.
	for _, bad := range []string{
		"alpine:latest",
		"python:3",
		"pip install impacket",
		"pip install certipy",
		"gem install evil-winrm\n",
	} {
		require.NotContains(t, aptToolsDockerfile, bad)
	}

	// Tool smoke assertions required by the brief are present.
	for _, want := range []string{
		`nmap --version`,
		`Nmap version 7.97`,
		`python3 -c 'import impacket, nxc, certipy, bloodhound`,
		`nxc --version`,
		`certipy --version`,
		`kerbrute --help`,
		`evil-winrm --version`,
		`impacket-secretsdump -h`,
		`impacket-GetNPUsers -h`,
		`impacket-GetUserSPNs -h`,
		`impacket-smbclient -h`,
		`impacket-wmiexec -h`,
	} {
		require.Contains(t, aptToolsDockerfile, want)
	}

	// No secrets/keys baked into the image definition.
	lower := strings.ToLower(aptToolsDockerfile)
	for _, bad := range []string{"api_key=", "password=", "token=", "secret="} {
		require.NotContains(t, lower, bad)
	}
}

func TestAPTToolImageCapabilityAndSkips(t *testing.T) {
	// All seven APT tools are pinned and buildable/verified on the target
	// architecture, so no tool is currently skipped. If a tool becomes
	// unbuildable it must be removed from the Dockerfile/spec and documented in
	// aptToolsSkippedTools (Task 13 docs + capability test).
	require.Empty(t, aptToolsSkippedTools)
	for _, tool := range []string{
		"nmap", "impacket", "nxc", "certipy", "bloodhound-python", "kerbrute", "evil-winrm", "winrm",
	} {
		require.Contains(t, aptToolsDockerfile, tool)
	}
	// kerbrute supports x86_64 via official binary and aarch64 via pinned
	// source build; neither arch is silently dropped.
	require.Contains(t, aptToolsDockerfile, "kerbrute_linux_amd64")
	require.Contains(t, aptToolsDockerfile, "kerbrute-src.tar.gz")
	require.Contains(t, aptToolsDockerfile, `case "$(uname -m)" in`)
	require.Contains(t, aptToolsDockerfile, "aarch64)")
	require.Contains(t, aptToolsDockerfile, "x86_64)")

	// Curated NSE scripts only; full nmap-scripts package is not installed.
	for _, script := range []string{
		"http-title.nse", "http-headers.nse", "smb-os-discovery.nse",
		"smb-security-mode.nse", "smb2-security-mode.nse", "ldap-rootdse.nse",
		"ssl-cert.nse", "krb5-enum-users.nse",
	} {
		require.Contains(t, aptToolsDockerfile, script)
	}
	require.NotContains(t, aptToolsDockerfile, "nmap-scripts=")

	// U2 helper wrappers, allowlist, and required license copies are installed
	// and checked by the image build smoke.
	for _, want := range []string{
		"/usr/local/bin/bloodhound-collect",
		"/opt/venv/bin/certipy-real",
		"/opt/rt/bin/pwnix-winrm-ps.py",
		"/opt/rt/bin/pwnix-impacket-smbclient-ls.py",
		"/opt/rt/bin/pwnix-kerbrute-run.sh",
		"/opt/rt/bin/pwnix-certipy-auth.py",
		"/opt/rt-nse/allowlist.json",
		"/opt/rt/licenses/nmap",
		"/opt/rt/licenses/netexec",
		"apt-wrappers-syntax-ok",
		"apt-u2-helpers-syntax-ok",
	} {
		require.Contains(t, aptToolsDockerfile, want)
	}
}

func TestAPTToolImageLazyBuildAndStartupUnaffected(t *testing.T) {
	spec, ok := LookupToolImage(aptToolsExpectedImageRef)
	require.True(t, ok)

	fe := newFakeEngine(t)
	fe.markImage("rtguard:local")
	fe.markImage("pwnix-sandbox-web:local")
	fe.markImage(aptToolsBaseImageRef)
	m := NewManager(fe.client(t), filepath.Join(t.TempDir(), "missing-assets"))

	// Worker startup (EnsureImages) never builds or pulls the APT image.
	require.NoError(t, m.EnsureImages(context.Background()))
	require.False(t, fe.imagePresent(aptToolsExpectedImageRef))
	require.Empty(t, fe.buildCalls())
	require.Empty(t, fe.pullCalls())

	// First use lazily builds the registered image from the embedded context.
	require.NoError(t, m.EnsureToolImage(context.Background(), aptToolsExpectedImageRef))
	require.True(t, fe.imagePresent(aptToolsExpectedImageRef))
	builds := fe.buildCalls()
	require.Len(t, builds, 1)
	require.Equal(t, aptToolsExpectedImageRef, builds[0].Tag)
	entries := tarEntriesMap(t, builds[0].Tar)
	require.ElementsMatch(t, []string{
		"Dockerfile", "apt-build-requirements.txt", "apt-requirements.txt", "apt-gems.txt",
		"bloodhound-collect.py", "certipy-wrapper.py",
		"pwnix-winrm-ps.py", "pwnix-impacket-smbclient-ls.py", "pwnix-kerbrute-run.sh", "pwnix-certipy-auth.py",
	}, tarEntryNames(entries))
	require.Equal(t, spec.Dockerfile, string(entries["Dockerfile"].Data))
	require.Equal(t, int64(0o644), entries["Dockerfile"].Mode)
	require.Equal(t, aptToolsRequirements, string(entries["apt-requirements.txt"].Data))
	require.Equal(t, aptToolsBuildRequirements, string(entries["apt-build-requirements.txt"].Data))
	require.Equal(t, aptToolsGems, string(entries["apt-gems.txt"].Data))
	require.Equal(t, aptToolsBloodHoundCollect, string(entries["bloodhound-collect.py"].Data))
	require.Equal(t, aptToolsCertipyWrapper, string(entries["certipy-wrapper.py"].Data))
	require.Equal(t, aptHelperWinRMPS, string(entries["pwnix-winrm-ps.py"].Data))
	require.Equal(t, aptHelperImpacketSMBCLIENTLS, string(entries["pwnix-impacket-smbclient-ls.py"].Data))
	require.Equal(t, aptHelperKerbruteRun, string(entries["pwnix-kerbrute-run.sh"].Data))
	require.Equal(t, aptHelperCertipyAuth, string(entries["pwnix-certipy-auth.py"].Data))

	// Subsequent calls are no-ops.
	require.NoError(t, m.EnsureToolImage(context.Background(), aptToolsExpectedImageRef))
	require.Len(t, fe.buildCalls(), 1)

	// Build failure is returned with a clear error and does not mark the image
	// present.
	fe2 := newFakeEngine(t)
	fe2.markImage("rtguard:local")
	fe2.markImage("pwnix-sandbox-web:local")
	fe2.markImage(aptToolsBaseImageRef)
	fe2.fail("image-build", http.StatusInternalServerError)
	m2 := NewManager(fe2.client(t), t.TempDir())
	require.NoError(t, m2.EnsureImages(context.Background()))
	err := m2.EnsureToolImage(context.Background(), aptToolsExpectedImageRef)
	require.Error(t, err)
	require.Contains(t, err.Error(), "build failed")
	require.False(t, fe2.imagePresent(aptToolsExpectedImageRef))
}

func TestAPTToolImageBasePullAndInspectFailure(t *testing.T) {
	fe := newFakeEngine(t)
	fe.markImage("rtguard:local")
	fe.markImage("pwnix-sandbox-web:local")
	m := NewManager(fe.client(t), t.TempDir())
	require.NoError(t, m.EnsureImages(context.Background()))
	require.NoError(t, m.EnsureToolImage(context.Background(), aptToolsExpectedImageRef))
	require.True(t, fe.imagePresent(aptToolsExpectedImageRef))
	require.Len(t, fe.buildCalls(), 1)
	pulls := fe.pullCalls()
	require.Len(t, pulls, 1)
	require.Equal(t, aptToolsBaseImageRef, pulls[0].FromImage)
	require.Equal(t, "", pulls[0].Tag)

	fe2 := newFakeEngine(t)
	fe2.fail("image-inspect", http.StatusInternalServerError)
	m2 := NewManager(fe2.client(t), t.TempDir())
	err := m2.EnsureToolImage(context.Background(), aptToolsExpectedImageRef)
	require.Error(t, err)
	require.Contains(t, err.Error(), "inspect tool image")
}

// TestBuildToolImageInDind is the guarded real-dind verification for Task 6:
// it lazily builds pwnix-tools-apt:local in dind, then runs version/import/path
// smoke inside a hardened non-root read-only-rootfs container with writable
// tmpfs /tmp and no network. Skipped unless PWNIX_DIND_IMAGE_BUILD=1.
func TestBuildToolImageInDind(t *testing.T) {
	if os.Getenv("PWNIX_DIND_IMAGE_BUILD") != "1" {
		t.Skip("PWNIX_DIND_IMAGE_BUILD=1 not set; skipping real dind APT tool image build smoke")
	}
	host := strings.TrimSpace(os.Getenv("PWNIX_DIND_HOST"))
	if host == "" {
		host = strings.TrimSpace(os.Getenv("DOCKER_HOST"))
	}
	if host == "" {
		host = "tcp://dind:2375"
	}
	client, err := dind.New(host, nil)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	require.NoError(t, client.Ping(ctx))

	m := NewManager(client, t.TempDir())
	require.NoError(t, m.EnsureToolImage(ctx, aptToolsExpectedImageRef))

	paths := strings.Join(aptToolsExpectedPaths, " ")
	smoke := fmt.Sprintf(`set -eux
id -u
test "$(id -u)" = "65532"
for p in %s; do test -x "$p" || test -f "$p"; done
nmap --version 2>&1 | grep -q "Nmap version 7.97"
test "$(ls /usr/share/nmap/scripts/*.nse | wc -l)" -eq 8
for s in http-title http-headers smb-os-discovery smb-security-mode smb2-security-mode ldap-rootdse ssl-cert krb5-enum-users; do test -f "/usr/share/nmap/scripts/$s.nse"; done
test -f /opt/rt-nse/allowlist.json
for f in impacket evil-winrm netexec certipy bloodhound kerbrute nmap pywinrm; do test -s "/opt/rt/licenses/$f"; done
python3 -c 'import impacket, nxc, certipy, bloodhound, winrm, pyNfsClient, oscrypto; from oscrypto.keys import parse_pkcs12; print("apt-python-imports-ok")'
certipy --version 2>&1 | grep -q "Certipy v5.1.0"
nxc --version 2>&1 | grep -q "1.5.1"
kerbrute version >/dev/null
kerbrute --help >/dev/null
evil-winrm --version 2>&1 | grep -q "4.1"
impacket-secretsdump -h >/dev/null
certipy auth -h 2>&1 | grep -q -- "-pfx"
certipy auth -h 2>&1 | grep -q -- "-dc-ip"
/opt/rt/bin/pwnix-winrm-ps.py --help >/dev/null
/opt/rt/bin/pwnix-impacket-smbclient-ls.py --help >/dev/null
/opt/rt/bin/pwnix-kerbrute-run.sh --help >/dev/null
/opt/rt/bin/pwnix-certipy-auth.py --help >/dev/null
sh -n /opt/rt/bin/pwnix-kerbrute-run.sh
python3 -c 'import ast; paths=("/opt/rt/bin/pwnix-winrm-ps.py", "/opt/rt/bin/pwnix-impacket-smbclient-ls.py", "/opt/rt/bin/pwnix-certipy-auth.py"); [ast.parse(open(p, encoding="utf-8").read()) for p in paths]; print("apt-u2-helpers-ok")'
echo hello > /tmp/write-test
test "$(cat /tmp/write-test)" = hello
if touch /etc/rt-readonly-probe 2>/dev/null; then exit 1; fi
echo apt-dind-smoke-ok`, paths)

	pids := int64(256)
	name := fmt.Sprintf("pwnix-tools-apt-smoke-%d", time.Now().UnixNano())
	id, err := client.ContainerCreate(ctx, name, dind.ContainerSpec{
		Image:          aptToolsExpectedImageRef,
		Cmd:            []string{"/bin/sh", "-c", smoke},
		User:           "65532:65532",
		WorkingDir:     "/work",
		ReadOnlyRootfs: true,
		Tmpfs:          map[string]string{"/tmp": "rw,noexec,nosuid,size=64m"},
		Memory:         512 * 1024 * 1024,
		PidsLimit:      &pids,
		NanoCPUs:       500_000_000,
		CapDrop:        []string{"ALL"},
		SecurityOpt:    []string{"no-new-privileges"},
		NetworkMode:    "none",
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		_ = client.ContainerRemove(cleanupCtx, id, true)
	})
	require.NoError(t, client.ContainerStart(ctx, id))
	code, err := client.ContainerWait(ctx, id)
	require.NoError(t, err)
	stdout, stderr, truncated, err := client.ContainerLogsLimited(ctx, id, 256*1024)
	require.NoError(t, err)
	require.False(t, truncated, "dind APT smoke output truncated: stdout=%s stderr=%s", stdout, stderr)
	require.Equal(t, 0, code, "dind APT smoke failed: stdout=%s stderr=%s", stdout, stderr)
	combined := string(stdout) + "\n" + string(stderr)
	require.Contains(t, combined, "65532")
	require.Contains(t, combined, "Nmap version 7.97")
	require.Contains(t, combined, "apt-python-imports-ok")
	require.Contains(t, combined, "apt-u2-helpers-ok")
	require.Contains(t, combined, "Certipy v5.1.0")
	require.Contains(t, combined, "apt-dind-smoke-ok")
}
