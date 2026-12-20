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

	"pwnix/internal/dind"
)

var aptHelperRepoFiles = map[string]string{
	"pwnix-winrm-ps.py":              "aptHelperWinRMPS",
	"pwnix-impacket-smbclient-ls.py": "aptHelperImpacketSMBCLIENTLS",
	"pwnix-kerbrute-run.sh":          "aptHelperKerbruteRun",
	"pwnix-certipy-auth.py":          "aptHelperCertipyAuth",
}

func TestAPTHelperFilesMatchEmbeddedAndPinnedImage(t *testing.T) {
	spec, ok := LookupToolImage(aptToolsImageRef)
	require.True(t, ok, "canonical pwnix-tools-apt:local must be registered")

	repoDockerfile := readRepoFile(t, "docker", "apt-tools.Dockerfile")
	require.Equal(t, repoDockerfile, aptToolsDockerfile)
	require.Equal(t, repoDockerfile, spec.Dockerfile)
	require.Equal(t, aptToolsImageRef, spec.ImageRef)
	require.Equal(t, "pwnix-tools-apt:local", spec.ImageRef)
	require.Equal(t, aptToolsBaseImageRef, spec.BaseImageRef)

	// Every helper repository file must be byte-identical to its embedded
	// constant and to the build-context entry used by the lazy dind build.
	embedded := map[string]string{
		"pwnix-winrm-ps.py":              aptHelperWinRMPS,
		"pwnix-impacket-smbclient-ls.py": aptHelperImpacketSMBCLIENTLS,
		"pwnix-kerbrute-run.sh":          aptHelperKerbruteRun,
		"pwnix-certipy-auth.py":          aptHelperCertipyAuth,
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

	require.Contains(t, repoDockerfile, "certipy auth -h 2>&1 | grep -q -- \"-no-save\"")
	require.Contains(t, repoDockerfile, "certipy auth -h 2>&1 | grep -q -- \"-no-hash\"")
	require.Contains(t, repoDockerfile, "certipy-auth-fixed-flags-ok")
	require.Contains(t, repoDockerfile, "certipy find -h 2>&1 | grep -q -- \"-json\"")
	require.Contains(t, repoDockerfile, "certipy find -h 2>&1 | grep -q -- \"-output\"")
	require.Contains(t, repoDockerfile, "certipy-find-fixed-flags-ok")
	require.NotContains(t, repoDockerfile, "certipy-auth-json-flags")

	// Helper contracts remain fixed and secret-safe at the source level.
	require.Contains(t, aptHelperWinRMPS, `--script-b64`)
	require.Contains(t, aptHelperWinRMPS, `transport="ntlm"`)
	require.Contains(t, aptHelperWinRMPS, "MAX_SCRIPT_BYTES = 4096")
	require.Contains(t, aptHelperWinRMPS, `node.tag.rsplit("}", 1)[-1] == "S"`)
	require.NotContains(t, aptHelperWinRMPS, "root.iter(\"S\")")
	require.Contains(t, aptHelperWinRMPS, "run_ps")
	require.Contains(t, aptHelperWinRMPS, "http://%s:%d/wsman")
	require.NotContains(t, aptHelperWinRMPS, "print(sys.argv)")
	require.NotContains(t, aptHelperWinRMPS, "tempfile.mkdtemp")
	require.Contains(t, aptHelperImpacketSMBCLIENTLS, "SMBConnection")
	require.Contains(t, aptHelperImpacketSMBCLIENTLS, "listPath")
	require.NotContains(t, aptHelperImpacketSMBCLIENTLS, ".getFile(")
	require.NotContains(t, aptHelperImpacketSMBCLIENTLS, ".putFile(")
	require.NotContains(t, aptHelperImpacketSMBCLIENTLS, ".deleteFile(")
	require.Contains(t, aptHelperImpacketSMBCLIENTLS, "/work/.rt/cred.json")
	require.Contains(t, aptHelperKerbruteRun, `--threads 1 --delay "$delay_ms" -- "$users"`)
	require.Contains(t, aptHelperKerbruteRun, `1000 / rate`)
	require.Contains(t, aptHelperKerbruteRun, "/work/data/")
	require.Contains(t, aptHelperKerbruteRun, "passwordspray")
	require.Contains(t, aptHelperKerbruteRun, "timeout")
	require.Contains(t, aptHelperKerbruteRun, "redact_value_clean")
	require.Contains(t, aptHelperKerbruteRun, `redact_stream < "$tmpdir/stdout" | sanitize_stream`)
	require.Contains(t, aptHelperCertipyAuth, `"auth"`)
	require.Contains(t, aptHelperCertipyAuth, `"-pfx"`)
	require.Contains(t, aptHelperCertipyAuth, `"-password"`)
	require.Contains(t, aptHelperCertipyAuth, `"-dc-ip"`)
	require.Contains(t, aptHelperCertipyAuth, `"-no-save"`)
	require.Contains(t, aptHelperCertipyAuth, `"-no-hash"`)
	require.NotContains(t, aptHelperCertipyAuth, `"-stdout"`)
	require.NotContains(t, aptHelperCertipyAuth, `"-json"`)
	require.Contains(t, aptHelperCertipyAuth, "NT_HASH_RE")
	require.Contains(t, aptHelperCertipyAuth, "sanitize_error_lines")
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
	spec, ok := LookupToolImage("pwnix-tools-apt:local")
	require.True(t, ok)
	require.Equal(t, "pwnix-tools-apt:local", spec.ImageRef)
	require.Contains(t, spec.Dockerfile, "pwnix-winrm-ps.py")
	require.Contains(t, spec.Dockerfile, "pwnix-impacket-smbclient-ls.py")
	require.Contains(t, spec.Dockerfile, "pwnix-kerbrute-run.sh")
	require.Contains(t, spec.Dockerfile, "pwnix-certipy-auth.py")
	for _, name := range []string{
		"pwnix-winrm-ps.py", "pwnix-impacket-smbclient-ls.py", "pwnix-kerbrute-run.sh", "pwnix-certipy-auth.py",
	} {
		require.Contains(t, spec.BuildFiles, name)
	}

	fe := newFakeEngine(t)
	fe.markImage(aptToolsBaseImageRef)
	m := NewManager(fe.client(t), t.TempDir())
	require.NoError(t, m.EnsureToolImage(context.Background(), "pwnix-tools-apt:local"))
	require.True(t, fe.imagePresent("pwnix-tools-apt:local"))
	builds := fe.buildCalls()
	require.Len(t, builds, 1)
	require.Equal(t, "pwnix-tools-apt:local", builds[0].Tag)
	entries := tarEntriesMap(t, builds[0].Tar)
	for name := range aptHelperRepoFiles {
		require.Contains(t, entries, name)
		require.Equal(t, []byte(spec.BuildFiles[name]), entries[name].Data)
		require.Equal(t, int64(0o644), entries[name].Mode)
	}

	// Cached image: no second lazy build.
	require.NoError(t, m.EnsureToolImage(context.Background(), "pwnix-tools-apt:local"))
	require.Len(t, fe.buildCalls(), 1)

	// Unknown image still fails closed with no lazy builder.
	err := m.EnsureToolImage(context.Background(), "pwnix-tools-apt-other:local")
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "no lazy builder")
}

// TestAPTToolImagesBuildLive is the U2 gated real-dind build and helper smoke.
// It is skipped unless PWNIX_APT_IMAGE_LIVE=1; it never fakes a pin or success.
// It builds a unique temporary tag from the current embedded context so the
// shared canonical pwnix-tools-apt:local tag is never removed or disturbed.
func TestAPTToolImagesBuildLive(t *testing.T) {
	if os.Getenv("PWNIX_APT_IMAGE_LIVE") != "1" {
		t.Skip("SKIP: PWNIX_APT_IMAGE_LIVE not set; real dind APT image build not requested")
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
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()
	require.NoError(t, client.Ping(ctx))

	spec, ok := LookupToolImage("pwnix-tools-apt:local")
	require.True(t, ok)
	tempRef := fmt.Sprintf("pwnix-tools-apt-live-%d:local", time.Now().UnixNano())
	tempSpec := spec
	tempSpec.ImageRef = tempRef
	m := NewManager(client, t.TempDir())
	require.NoError(t, m.ensureRegisteredToolImage(ctx, client, tempSpec))
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		_ = removeDindImage(cleanupCtx, host, tempRef)
	})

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
certipy auth -h 2>&1 | grep -q -- "-no-save"
certipy auth -h 2>&1 | grep -q -- "-no-hash"
/opt/rt/bin/pwnix-winrm-ps.py --help >/dev/null
/opt/rt/bin/pwnix-impacket-smbclient-ls.py --help >/dev/null
/opt/rt/bin/pwnix-kerbrute-run.sh --help >/dev/null
/opt/rt/bin/pwnix-certipy-auth.py --help >/dev/null
sh -n /opt/rt/bin/pwnix-kerbrute-run.sh
python3 -c 'import ast; paths=("/opt/rt/bin/pwnix-winrm-ps.py","/opt/rt/bin/pwnix-impacket-smbclient-ls.py","/opt/rt/bin/pwnix-certipy-auth.py"); [ast.parse(open(p, encoding="utf-8").read()) for p in paths]; print("apt-u2-helpers-ok")'
if /opt/rt/bin/pwnix-winrm-ps.py --host 127.0.0.1 --user u --password 'Sup3rSecret!' --script-b64 '!!!' >/tmp/rt-winrm-error.json; then exit 1; fi
grep -q '"error"' /tmp/rt-winrm-error.json
if grep -q 'Sup3rSecret!' /tmp/rt-winrm-error.json; then exit 1; fi
if /opt/rt/bin/pwnix-impacket-smbclient-ls.py --target 127.0.0.1 --share IPC$ --path "" --user u --domain D --cred-file /work/.rt/cred.json >/tmp/rt-smb-error.json; then exit 1; fi
grep -q '"error"' /tmp/rt-smb-error.json
if /opt/rt/bin/pwnix-certipy-auth.py --target 127.0.0.1 --pfx /work/.rt/cert.pfx --cred-file /work/.rt/cred.json --json >/tmp/pwnix-certipy-error.json; then exit 1; fi
grep -q '"error"' /tmp/pwnix-certipy-error.json
if /opt/rt/bin/pwnix-kerbrute-run.sh userenum --domain lab.rt --dc 127.0.0.1 --rate 1 --users /etc/passwd >/tmp/rt-kerbrute-error.json 2>&1; then exit 1; fi
python3 - <<'PY'
import runpy
g = runpy.run_path("/opt/rt/bin/pwnix-winrm-ps.py")
xml = '#< CLIXML\n<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04"><S S="Error">first line</S><S S="Error">second line</S></Objs>'
out = g["sanitize_text"](xml)
assert "first line" in out and "second line" in out and "Objs" not in out, out
print("apt-clixml-ok")
PY
mkdir -p /work/data/bin /work/out /work/.rt
cat > /work/data/bin/kerbrute <<'STUB'
#!/bin/sh
seen=0
for arg in "$@"; do
  if [ "$arg" = "--" ]; then seen=1; continue; fi
  if [ "$seen" = "0" ]; then
    case "$arg" in
      --output=*|--user-as-pass) echo "FLAG-LEAK: $arg" >&2; exit 9 ;;
    esac
  fi
done
echo KERBRUTE-BEGIN >> /work/out/kerbrute-argv.txt
for arg in "$@"; do echo "$arg" >> /work/out/kerbrute-argv.txt; done
echo KERBRUTE-END >> /work/out/kerbrute-argv.txt
last=""
for arg in "$@"; do last=$arg; done
echo "stub password=$last"
exit 0
STUB
chmod 0755 /work/data/bin/kerbrute
echo alice > /work/data/users.txt
{ echo '--output=/work/out/pwned'; echo '--user-as-pass'; printf 'Sup3rSecret\tTail\n'; } > /work/data/passwords.txt
PATH=/work/data/bin:$PATH /opt/rt/bin/pwnix-kerbrute-run.sh passwordspray --domain lab.rt --dc 10.10.0.5 --rate 50 --users /work/data/users.txt --passwords /work/data/passwords.txt > /work/out/kerbrute.stdout 2>/work/out/kerbrute.stderr
test ! -e /work/out/pwned
test "$(grep -c '^--$' /work/out/kerbrute-argv.txt)" -eq 3
test "$(grep -c '^--output=/work/out/pwned$' /work/out/kerbrute-argv.txt)" -eq 1
test "$(grep -c '^--user-as-pass$' /work/out/kerbrute-argv.txt)" -eq 1
if grep -q 'Sup3rSecret' /work/out/kerbrute.stdout /work/out/kerbrute.stderr; then exit 1; fi
echo apt-kerbrute-terminator-ok
mkdir -p /work/stub
cat > /work/stub/certipy <<'STUB'
#!/bin/sh
echo CERTIPY-ARGS >> /work/out/certipy-args.txt
for arg in "$@"; do echo "$arg" >> /work/out/certipy-args.txt; done
if [ "${CERTIPY_STUB_MODE:-fail}" = "success" ]; then
  echo "[*] Got TGT"
  exit 0
fi
echo "Got hash for 'user@LAB': aad3b435b51404eeaad3b435b51404ee:0123456789abcdef0123456789abcdef" >&2
echo "[-] Authentication failed for 'user'" >&2
exit 1
STUB
chmod 0755 /work/stub/certipy
echo 'dummy-pfx' > /work/.rt/cert.pfx
echo '{"kind":"certificate","cert_password":"PfxPass!"}' > /work/.rt/cred.json
if PATH=/work/stub:$PATH CERTIPY_STUB_MODE=fail /opt/rt/bin/pwnix-certipy-auth.py --target 10.10.0.5 --pfx /work/.rt/cert.pfx --cred-file /work/.rt/cred.json --json > /work/out/certipy-fail.json; then exit 1; fi
grep -q 'Authentication failed' /work/out/certipy-fail.json
if grep -q '0123456789abcdef' /work/out/certipy-fail.json; then exit 1; fi
if grep -q 'aad3b435b51404ee' /work/out/certipy-fail.json; then exit 1; fi
if grep -q 'PfxPass!' /work/out/certipy-fail.json; then exit 1; fi
grep -q -- '-no-save' /work/out/certipy-args.txt
grep -q -- '-no-hash' /work/out/certipy-args.txt
grep -q -- '-password' /work/out/certipy-args.txt
grep -q -- 'PfxPass!' /work/out/certipy-args.txt
: > /work/out/certipy-args.txt
echo '{"kind":"certificate"}' > /work/.rt/cred.json
PATH=/work/stub:$PATH CERTIPY_STUB_MODE=success /opt/rt/bin/pwnix-certipy-auth.py --target 10.10.0.5 --pfx /work/.rt/cert.pfx --cred-file /work/.rt/cred.json --json > /work/out/certipy-ok.json
grep -q '"status": "success"' /work/out/certipy-ok.json
if grep -q -- '-password' /work/out/certipy-args.txt; then exit 1; fi
grep -q -- '-no-save' /work/out/certipy-args.txt
grep -q -- '-no-hash' /work/out/certipy-args.txt
echo apt-certipy-fixed-flags-ok
printf 'VERSION nmap: '; nmap --version 2>&1 | head -n 1
printf 'VERSION nxc: '; nxc --version 2>&1 | head -n 1
printf 'VERSION certipy: '; certipy --version 2>&1 | head -n 1
printf 'VERSION kerbrute: '; kerbrute version 2>&1 | grep '^Version:' | head -n 1
printf 'VERSION evil-winrm: '; evil-winrm --version 2>&1 | head -n 1
printf 'VERSION pywinrm: '; python3 -c 'import winrm; print(winrm.__version__)'
echo apt-live-build-smoke-ok`, paths)

	pids := int64(256)
	name := fmt.Sprintf("pwnix-tools-apt-live-%d", time.Now().UnixNano())
	id, err := client.ContainerCreate(ctx, name, dind.ContainerSpec{
		Image:          tempRef,
		Cmd:            []string{"/bin/sh", "-c", smoke},
		User:           "65532:65532",
		WorkingDir:     "/work",
		ReadOnlyRootfs: true,
		Tmpfs: map[string]string{
			"/tmp":  "rw,noexec,nosuid,size=64m",
			"/work": "rw,nosuid,exec,size=32m,mode=1777",
		},
		Memory:      768 * 1024 * 1024,
		PidsLimit:   &pids,
		NanoCPUs:    750_000_000,
		CapDrop:     []string{"ALL"},
		SecurityOpt: []string{"no-new-privileges"},
		NetworkMode: "none",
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
		"apt-u2-helpers-ok", "apt-clixml-ok", "apt-kerbrute-terminator-ok",
		"apt-certipy-fixed-flags-ok", "Certipy v5.1.0", "apt-live-build-smoke-ok",
	} {
		require.Contains(t, combined, want)
	}
	require.NotContains(t, combined, "Sup3rSecret")
	require.NotContains(t, combined, "0123456789abcdef0123456789abcdef")
	require.NotContains(t, combined, "aad3b435b51404eeaad3b435b51404ee")
	versionLines := make([]string, 0, 6)
	for _, line := range strings.Split(combined, "\n") {
		if strings.HasPrefix(line, "VERSION ") {
			versionLines = append(versionLines, strings.TrimSpace(line))
		}
	}
	require.NotEmpty(t, versionLines)
	t.Logf("actual pinned APT image versions: %s", strings.Join(versionLines, " | "))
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
