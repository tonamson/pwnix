package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/dind"
)

var aptHelperRepoFiles = map[string]string{
	"rt-winrm-ps.py":              "aptHelperWinRMPS",
	"rt-impacket-smbclient-ls.py": "aptHelperImpacketSMBCLIENTLS",
	"rt-kerbrute-run.sh":          "aptHelperKerbruteRun",
	"rt-certipy-auth.py":          "aptHelperCertipyAuth",
}

func TestAPTHelperFilesMatchEmbeddedAndPinnedImage(t *testing.T) {
	spec, ok := LookupToolImage(aptToolsImageRef)
	require.True(t, ok, "canonical rt-tools-apt:local must be registered")

	repoDockerfile := readRepoFile(t, "docker", "apt-tools.Dockerfile")
	require.Equal(t, repoDockerfile, aptToolsDockerfile)
	require.Equal(t, repoDockerfile, spec.Dockerfile)
	require.Equal(t, aptToolsImageRef, spec.ImageRef)
	require.Equal(t, "rt-tools-apt:local", spec.ImageRef)
	require.Equal(t, aptToolsBaseImageRef, spec.BaseImageRef)

	// Every helper repository file must be byte-identical to its embedded
	// constant and to the build-context entry used by the lazy dind build.
	embedded := map[string]string{
		"rt-winrm-ps.py":              aptHelperWinRMPS,
		"rt-impacket-smbclient-ls.py": aptHelperImpacketSMBCLIENTLS,
		"rt-kerbrute-run.sh":          aptHelperKerbruteRun,
		"rt-certipy-auth.py":          aptHelperCertipyAuth,
	}
	for name, constant := range embedded {
		repo := readRepoFile(t, "docker", name)
		require.Equal(t, repo, constant, "%s must equal its embedded constant", name)
		require.Equal(t, []byte(repo), spec.BuildFiles[name], "%s must be a build-context file", name)
		require.NotContains(t, repo, "\r", "%s must use LF line endings", name)
		require.Contains(t, repoDockerfile, "COPY "+name+" /opt/rt/bin/"+name,
			"%s must be copied to /opt/rt/bin", name)
		require.Contains(t, repoDockerfile, "/opt/rt/bin/"+name)
	}
	require.Len(t, spec.BuildFiles, 9, "expected five M6 context files plus four U2 helpers")

	// Base digest pin and all sha256 tokens are lowercase 64-hex values.
	froms := fromLinePattern.FindAllStringSubmatch(repoDockerfile, -1)
	require.GreaterOrEqual(t, len(froms), 2)
	for _, match := range froms {
		require.Equal(t, aptToolsBaseImageRef, match[1])
		require.Regexp(t, `@sha256:[0-9a-f]{64}$`, match[1])
	}
	for _, token := range sha256TokenPattern.FindAllStringSubmatch(repoDockerfile, -1) {
		require.True(t, sha256LowerPattern.MatchString(token[1]), "invalid sha256 token %q", token[0])
	}
	require.NotContains(t, repoDockerfile, "|| true")
	require.NotContains(t, repoDockerfile, "curl")
	require.Equal(t, strings.Count(repoDockerfile, "wget "), strings.Count(repoDockerfile, "sha256sum -c"),
		"every download must have a sha256sum -c verification")
	require.NotContains(t, repoDockerfile, ":latest")
	for _, line := range strings.Split(repoDockerfile, "\n") {
		lower := strings.ToLower(strings.TrimSpace(line))
		if strings.HasPrefix(lower, "#") {
			continue
		}
		require.NotRegexp(t, `\|\s*(sh|bash)\b`, lower, "shell-piped download line: %q", line)
	}
	require.Contains(t, repoDockerfile, "USER 65532:65532")
	require.Contains(t, repoDockerfile, "WORKDIR /work")

	// pywinrm and its required transitive wheel are in the same hash-checked M6
	// requirements block, not a separate requirements file.
	for _, pin := range []string{
		"pywinrm==0.5.0 \\",
		"requests-ntlm==1.3.0 \\",
		"c267046d281de613fc7c8a528cdd261564d9b99bdb7c2926221eff3263b700c8",
		"4c7534a7d0e482bb0928531d621be4b2c74ace437e88c5a357ceb7452d25a510",
	} {
		require.Contains(t, aptToolsRequirements, pin)
	}
	require.NotContains(t, repoDockerfile, "rt-requirements.txt")
	require.NotContains(t, repoDockerfile, "pip install pywinrm")

	// Exact NSE allowlist (order is part of the manifest/Parser contract).
	var ids []string
	require.NoError(t, json.Unmarshal([]byte(aptNSEAllowlistJSON), &ids))
	require.Equal(t, []string{
		"http-title", "http-headers", "smb-os-discovery", "smb-security-mode",
		"smb2-security-mode", "ldap-rootdse", "ssl-cert", "krb5-enum-users",
	}, ids)
	require.Equal(t, ids, aptNSEAllowlistIDs)
	require.Contains(t, repoDockerfile, aptNSEAllowlistJSON)
	for _, id := range ids {
		require.Contains(t, repoDockerfile, id+".nse")
		require.Contains(t, strings.Join(aptToolsExpectedPaths, "\n"), "/usr/share/nmap/scripts/"+id+".nse")
	}

	// Required license copies fail build on missing files and are installed at
	// the exact manifest paths.
	for _, name := range []string{"impacket", "evil-winrm", "netexec", "certipy", "bloodhound", "kerbrute", "nmap"} {
		require.Contains(t, repoDockerfile, "/opt/rt/licenses/"+name)
		require.Contains(t, strings.Join(aptToolsExpectedPaths, "\n"), "/opt/rt/licenses/"+name)
	}

	// Helper contracts remain fixed and secret-safe at the source level.
	require.Contains(t, aptHelperWinRMPS, `--script-b64`)
	require.Contains(t, aptHelperWinRMPS, `transport="ntlm"`)
	require.Contains(t, aptHelperWinRMPS, "MAX_SCRIPT_BYTES = 4096")
	require.Contains(t, aptHelperWinRMPS, "run_ps")
	require.Contains(t, aptHelperWinRMPS, "http://%s:%d/wsman")
	require.NotContains(t, aptHelperWinRMPS, "print(sys.argv)")
	require.Contains(t, aptHelperImpacketSMBCLIENTLS, "SMBConnection")
	require.Contains(t, aptHelperImpacketSMBCLIENTLS, "listPath")
	require.NotContains(t, aptHelperImpacketSMBCLIENTLS, ".getFile(")
	require.NotContains(t, aptHelperImpacketSMBCLIENTLS, ".putFile(")
	require.NotContains(t, aptHelperImpacketSMBCLIENTLS, ".deleteFile(")
	require.Contains(t, aptHelperImpacketSMBCLIENTLS, "/work/.rt/cred.json")
	require.Contains(t, aptHelperKerbruteRun, `--threads 1 --delay "$delay_ms"`)
	require.Contains(t, aptHelperKerbruteRun, `1000 / rate`)
	require.Contains(t, aptHelperKerbruteRun, "/work/data/")
	require.Contains(t, aptHelperKerbruteRun, "passwordspray")
	require.Contains(t, aptHelperKerbruteRun, "timeout")
	require.Contains(t, aptHelperCertipyAuth, `"auth"`)
	require.Contains(t, aptHelperCertipyAuth, `"-pfx"`)
	require.Contains(t, aptHelperCertipyAuth, `"-password"`)
	require.Contains(t, aptHelperCertipyAuth, `"-dc-ip"`)
	require.Contains(t, aptHelperCertipyAuth, `"-stdout"`)
	require.Contains(t, aptHelperCertipyAuth, `"-json"`)
	require.Contains(t, aptHelperCertipyAuth, "shutil.rmtree")

	// No conflicting APT image names are registered or referenced by manifests.
	toolImagesMu.RLock()
	for ref := range toolImages {
		if strings.Contains(strings.ToLower(ref), "apt") {
			require.Equal(t, aptToolsImageRef, ref, "conflicting APT image ref in registry")
		}
	}
	toolImagesMu.RUnlock()
	manifestDir := filepath.Join("..", "..", "internal", "toolcatalog", "manifests")
	manifestEntries, err := os.ReadDir(manifestDir)
	require.NoError(t, err)
	manifestCount := 0
	for _, entry := range manifestEntries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(manifestDir, entry.Name()))
		require.NoError(t, err)
		var manifest struct {
			Name  string `json:"name"`
			Image string `json:"image"`
		}
		require.NoError(t, json.Unmarshal(raw, &manifest), "manifest %s", entry.Name())
		manifestCount++
		if strings.Contains(strings.ToLower(manifest.Image), "apt") {
			require.Equal(t, aptToolsImageRef, manifest.Image, "manifest %s references conflicting APT image", entry.Name())
		}
	}
	require.Greater(t, manifestCount, 0)
}

func TestEnsureToolImageRoutesAPTImage(t *testing.T) {
	spec, ok := LookupToolImage("rt-tools-apt:local")
	require.True(t, ok)
	require.Equal(t, "rt-tools-apt:local", spec.ImageRef)
	require.Contains(t, spec.Dockerfile, "rt-winrm-ps.py")
	require.Contains(t, spec.Dockerfile, "rt-impacket-smbclient-ls.py")
	require.Contains(t, spec.Dockerfile, "rt-kerbrute-run.sh")
	require.Contains(t, spec.Dockerfile, "rt-certipy-auth.py")
	for _, name := range []string{
		"rt-winrm-ps.py", "rt-impacket-smbclient-ls.py", "rt-kerbrute-run.sh", "rt-certipy-auth.py",
	} {
		require.Contains(t, spec.BuildFiles, name)
	}

	fe := newFakeEngine(t)
	fe.markImage(aptToolsBaseImageRef)
	m := NewManager(fe.client(t), t.TempDir())
	require.NoError(t, m.EnsureToolImage(context.Background(), "rt-tools-apt:local"))
	require.True(t, fe.imagePresent("rt-tools-apt:local"))
	builds := fe.buildCalls()
	require.Len(t, builds, 1)
	require.Equal(t, "rt-tools-apt:local", builds[0].Tag)
	entries := tarEntriesMap(t, builds[0].Tar)
	for name := range aptHelperRepoFiles {
		require.Contains(t, entries, name)
		require.Equal(t, []byte(spec.BuildFiles[name]), entries[name].Data)
		require.Equal(t, int64(0o644), entries[name].Mode)
	}

	// Cached image: no second lazy build.
	require.NoError(t, m.EnsureToolImage(context.Background(), "rt-tools-apt:local"))
	require.Len(t, fe.buildCalls(), 1)

	// Unknown image still fails closed with no lazy builder.
	err := m.EnsureToolImage(context.Background(), "rt-tools-apt-other:local")
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "no lazy builder")
}

// TestAPTToolImagesBuildLive is the U2 gated real-dind build and helper smoke.
// It is skipped unless RT_APT_IMAGE_LIVE=1; it never fakes a pin or success.
func TestAPTToolImagesBuildLive(t *testing.T) {
	if os.Getenv("RT_APT_IMAGE_LIVE") != "1" {
		t.Skip("SKIP: RT_APT_IMAGE_LIVE not set; real dind APT image build not requested")
	}
	host := strings.TrimSpace(os.Getenv("RT_DIND_HOST"))
	if host == "" {
		host = strings.TrimSpace(os.Getenv("DOCKER_HOST"))
	}
	if host == "" {
		host = "tcp://dind:2375"
	}
	client, err := dind.New(host, nil)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()
	require.NoError(t, client.Ping(ctx))

	// The live test must exercise this Dockerfile, not an older cached
	// rt-tools-apt:local left in a shared dind data volume. Force the tag to be
	// removed, then let EnsureToolImage rebuild it from the embedded context.
	require.NoError(t, removeDindImage(ctx, host, "rt-tools-apt:local"))
	m := NewManager(client, t.TempDir())
	require.NoError(t, m.EnsureToolImage(ctx, "rt-tools-apt:local"))

	paths := strings.Join(aptToolsExpectedPaths, " ")
	smoke := fmt.Sprintf(`set -eu
id -u
test "$(id -u)" = "65532"
for p in %s; do test -x "$p" || test -f "$p"; done
nmap --version 2>&1 | grep -q "Nmap version 7.97"
test "$(ls /usr/share/nmap/scripts/*.nse | wc -l)" -eq 8
for s in http-title http-headers smb-os-discovery smb-security-mode smb2-security-mode ldap-rootdse ssl-cert krb5-enum-users; do test -f "/usr/share/nmap/scripts/$s.nse"; done
python3 -c 'import json; ids=json.load(open("/opt/rt-nse/allowlist.json")); assert ids == ["http-title","http-headers","smb-os-discovery","smb-security-mode","smb2-security-mode","ldap-rootdse","ssl-cert","krb5-enum-users"], ids'
for f in impacket evil-winrm netexec certipy bloodhound kerbrute nmap pywinrm; do test -s "/opt/rt/licenses/$f"; done
python3 -c 'import impacket, nxc, certipy, bloodhound, winrm, pyNfsClient, oscrypto; from oscrypto.keys import parse_pkcs12; print("apt-python-imports-ok")'
nxc --version 2>&1 | grep -q "1.5.1"
certipy --version 2>&1 | grep -q "Certipy v5.1.0"
kerbrute version >/dev/null
evil-winrm --version 2>&1 | grep -q "4.1"
certipy auth -h 2>&1 | grep -q -- "-pfx"
certipy auth -h 2>&1 | grep -q -- "-password"
certipy auth -h 2>&1 | grep -q -- "-dc-ip"
/opt/rt/bin/rt-winrm-ps.py --help >/dev/null
/opt/rt/bin/rt-impacket-smbclient-ls.py --help >/dev/null
/opt/rt/bin/rt-kerbrute-run.sh --help >/dev/null
/opt/rt/bin/rt-certipy-auth.py --help >/dev/null
sh -n /opt/rt/bin/rt-kerbrute-run.sh
python3 -c 'import ast; paths=("/opt/rt/bin/rt-winrm-ps.py","/opt/rt/bin/rt-impacket-smbclient-ls.py","/opt/rt/bin/rt-certipy-auth.py"); [ast.parse(open(p, encoding="utf-8").read()) for p in paths]; print("apt-u2-helpers-ok")'
if /opt/rt/bin/rt-winrm-ps.py --host 127.0.0.1 --user u --password 'Sup3rSecret!' --script-b64 '!!!' >/tmp/rt-winrm-error.json; then exit 1; fi
grep -q '"error"' /tmp/rt-winrm-error.json
if grep -q 'Sup3rSecret!' /tmp/rt-winrm-error.json; then exit 1; fi
if /opt/rt/bin/rt-impacket-smbclient-ls.py --target 127.0.0.1 --share IPC$ --path "" --user u --domain D --cred-file /work/.rt/cred.json >/tmp/rt-smb-error.json; then exit 1; fi
grep -q '"error"' /tmp/rt-smb-error.json
if /opt/rt/bin/rt-certipy-auth.py --target 127.0.0.1 --pfx /work/.rt/cert.pfx --cred-file /work/.rt/cred.json --json >/tmp/rt-certipy-error.json; then exit 1; fi
grep -q '"error"' /tmp/rt-certipy-error.json
if /opt/rt/bin/rt-kerbrute-run.sh userenum --domain lab.rt --dc 127.0.0.1 --rate 1 --users /etc/passwd >/tmp/rt-kerbrute-error.json 2>&1; then exit 1; fi
printf 'VERSION nmap: '; nmap --version 2>&1 | head -n 1
printf 'VERSION nxc: '; nxc --version 2>&1 | head -n 1
printf 'VERSION certipy: '; certipy --version 2>&1 | head -n 1
printf 'VERSION kerbrute: '; kerbrute version 2>&1 | grep '^Version:' | head -n 1
printf 'VERSION evil-winrm: '; evil-winrm --version 2>&1 | head -n 1
printf 'VERSION pywinrm: '; python3 -c 'import winrm; print(winrm.__version__)'
if certipy auth -h 2>&1 | grep -q -- "-stdout"; then echo "certipy-auth-json-flags: present"; else echo "certipy-auth-json-flags: absent-pinned-5.1.0"; fi
echo apt-live-build-smoke-ok`, paths)

	pids := int64(256)
	name := fmt.Sprintf("rt-tools-apt-live-%d", time.Now().UnixNano())
	id, err := client.ContainerCreate(ctx, name, dind.ContainerSpec{
		Image:          "rt-tools-apt:local",
		Cmd:            []string{"/bin/sh", "-c", smoke},
		User:           "65532:65532",
		WorkingDir:     "/work",
		ReadOnlyRootfs: true,
		Tmpfs:          map[string]string{"/tmp": "rw,noexec,nosuid,size=64m"},
		Memory:         768 * 1024 * 1024,
		PidsLimit:      &pids,
		NanoCPUs:       750_000_000,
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
	stdout, stderr, truncated, err := client.ContainerLogsLimited(ctx, id, 512*1024)
	require.NoError(t, err)
	require.False(t, truncated, "live APT smoke output truncated: stdout=%s stderr=%s", stdout, stderr)
	require.Equal(t, 0, code, "live APT smoke failed: stdout=%s stderr=%s", stdout, stderr)
	combined := string(stdout) + "\n" + string(stderr)
	for _, want := range []string{
		"65532", "Nmap version 7.97", "apt-python-imports-ok",
		"apt-u2-helpers-ok", "Certipy v5.1.0", "apt-live-build-smoke-ok",
	} {
		require.Contains(t, combined, want)
	}
	versionLines := make([]string, 0, 6)
	for _, line := range strings.Split(combined, "\n") {
		if strings.HasPrefix(line, "VERSION ") || strings.HasPrefix(line, "certipy-auth-json-flags:") {
			versionLines = append(versionLines, strings.TrimSpace(line))
		}
	}
	require.NotEmpty(t, versionLines)
	t.Logf("actual pinned APT image versions/flags: %s", strings.Join(versionLines, " | "))
}

// removeDindImage deletes a tag through the Docker Engine API so the gated live
// test always proves the current embedded Dockerfile instead of accepting a
// stale cached image. A missing image is treated as success.
func removeDindImage(ctx context.Context, host, ref string) error {
	base := strings.TrimRight(host, "/")
	switch {
	case strings.HasPrefix(base, "tcp://"):
		base = "http://" + strings.TrimPrefix(base, "tcp://")
	case strings.HasPrefix(base, "http://"), strings.HasPrefix(base, "https://"):
	default:
		base = "http://" + base
	}
	endpoint := base + "/images/" + url.PathEscape(ref) + "?force=1"
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNotFound {
		return nil
	}
	return fmt.Errorf("remove dind image %q: status %d: %s", ref, resp.StatusCode, strings.TrimSpace(string(body)))
}
