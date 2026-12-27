package sandbox

import (
	"bytes"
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

	"pwnix/internal/toolcatalog"
)

const expectedDataPackBaseImage = "alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"

func TestDataPackImageEmbeddedSyncAndPins(t *testing.T) {
	repoDockerfile, err := os.ReadFile(filepath.Join("..", "..", "docker", "data-pack.Dockerfile"))
	require.NoError(t, err)
	repoScript, err := os.ReadFile(filepath.Join("..", "..", "docker", "payloads-index.py"))
	require.NoError(t, err)
	require.Equal(t, string(repoDockerfile), dataPackDockerfile,
		"docker/data-pack.Dockerfile and internal/sandbox/datapack.go must stay in sync")
	require.Equal(t, string(repoScript), dataPackIndexScript,
		"docker/payloads-index.py and internal/sandbox/datapack.go must stay in sync")

	spec, ok := LookupToolImage(DataPackImageRef)
	require.True(t, ok, "pwnix-data:local must be registered in the lazy tool image registry")
	require.Equal(t, "pwnix-data:local", spec.ImageRef)
	require.Equal(t, expectedDataPackBaseImage, spec.BaseImageRef)
	require.Equal(t, dataPackDockerfile, spec.Dockerfile)
	require.Equal(t, map[string][]byte{"payloads-index.py": []byte(dataPackIndexScript)}, spec.BuildFiles)
	sum := sha256.Sum256([]byte(dataPackDockerfile))
	require.Equal(t, "sha256:"+hex.EncodeToString(sum[:]), spec.Checksum)
	require.True(t, toolImageChecksumPattern(spec.Checksum))

	// Both FROM lines use the digest-pinned base; no floating tags.
	froms := regexp.MustCompile(`(?m)^FROM\s+(\S+)`).FindAllStringSubmatch(dataPackDockerfile, -1)
	require.GreaterOrEqual(t, len(froms), 2)
	for _, m := range froms {
		require.Equal(t, expectedDataPackBaseImage, m[1])
	}
	for _, want := range []string{
		toolcatalog.SecListsCommit,
		toolcatalog.PayloadsAllTheThingsCommit,
		"4dbaf5eaac0a06963cb0ddc66b841d654f97adf2efed526598f0f7a4ab4f1b20",
		"391e1a9b69b7cd84384470f4ab8cc044090261024988449a8f7f10fb75a072ec",
		"sha256sum -c -",
		"/opt/pwnix-data/manifest.json",
		"/opt/pwnix-data/files/payloads/payloads-index.json",
		"USER 65532:65532",
		"python3=3.12.16-r0",
		"sha256sum -c /tmp/out/payloads.sha256",
		"MIT",
		"head -n 20000",
		"head -n 2000",
	} {
		require.Contains(t, dataPackDockerfile, want)
	}
	require.NotContains(t, strings.ToLower(dataPackDockerfile), "curl")
	require.NotContains(t, dataPackDockerfile, "alpine:latest")
	require.False(t, regexp.MustCompile(`\|\s*(sh|bash)\b`).MatchString(strings.ToLower(dataPackDockerfile)))
	require.NotContains(t, strings.ToLower(dataPackDockerfile), "password=")
	require.NotContains(t, strings.ToLower(dataPackDockerfile), "api_key=")
	for _, ds := range toolcatalog.ListDataSets() {
		require.Contains(t, dataPackDockerfile, ds.SHA256, "dataset %s checksum must be pinned in Dockerfile", ds.ID)
	}
}

func TestDataPackImageLazyBuildAndStartupUnaffected(t *testing.T) {
	fe := newFakeEngine(t)
	fe.markImage("rtguard:local")
	fe.markImage("pwnix-sandbox-web:local")
	m := NewManager(fe.client(t), t.TempDir())

	require.NoError(t, m.EnsureImages(context.Background()))
	require.False(t, fe.imagePresent(DataPackImageRef))
	require.Empty(t, fe.buildCalls())

	require.NoError(t, m.EnsureDataPackImage(context.Background()))
	require.True(t, fe.imagePresent(DataPackImageRef))
	builds := fe.buildCalls()
	require.Len(t, builds, 1)
	require.Equal(t, DataPackImageRef, builds[0].Tag)
	entries := tarEntriesMap(t, builds[0].Tar)
	require.ElementsMatch(t, []string{"Dockerfile", "payloads-index.py"}, tarEntryNames(entries))
	require.Equal(t, dataPackDockerfile, string(entries["Dockerfile"].Data))
	require.Equal(t, int64(0o644), entries["Dockerfile"].Mode)
	require.Equal(t, dataPackIndexScript, string(entries["payloads-index.py"].Data))
	require.Equal(t, int64(0o644), entries["payloads-index.py"].Mode)

	// Base digest pin is pulled before build; subsequent calls are no-ops.
	pulls := fe.pullCalls()
	require.Len(t, pulls, 1)
	require.Equal(t, expectedDataPackBaseImage, pulls[0].FromImage)
	require.NoError(t, m.EnsureDataPackImage(context.Background()))
	require.Len(t, fe.buildCalls(), 1)
}

func TestDataPackReadDataFileHardenedHelperAndCache(t *testing.T) {
	fe := newFakeEngine(t)
	fe.markImage(DataPackImageRef)
	m := NewManager(fe.client(t), t.TempDir())
	ds, ok := toolcatalog.GetDataSet("dir-small")
	require.True(t, ok)
	fixture := []byte("fixture-dir-small-content")
	fe.setLogsBody(fixture)

	got, err := m.ReadDataFile(context.Background(), "dir-small")
	require.NoError(t, err)
	require.Equal(t, fixture, got)

	createReqs := fe.requestsFor("container-create")
	require.Len(t, createReqs, 1)
	body := decodeBodyMap(t, createReqs[0].Body)
	require.Equal(t, DataPackImageRef, body["Image"])
	require.Equal(t, []any{"/bin/cat", "/opt/pwnix-data/files/" + ds.Path}, body["Cmd"])
	require.Equal(t, "65532:65532", body["User"])
	_, hasEnv := body["Env"]
	require.False(t, hasEnv, "data helper must not receive env/secrets")
	hc := hostConfigOf(t, body)
	require.Equal(t, "none", hc["NetworkMode"])
	require.Equal(t, true, hc["ReadonlyRootfs"])
	require.Equal(t, []any{"ALL"}, hc["CapDrop"])
	require.Equal(t, []any{"no-new-privileges"}, hc["SecurityOpt"])
	_, hasMounts := hc["Mounts"]
	require.False(t, hasMounts, "data helper must not mount host or work volumes")
	require.Equal(t, float64(dataPackHelperMemoryBytes), hc["Memory"])
	require.Equal(t, float64(dataPackHelperPidsLimit), hc["PidsLimit"])
	require.Equal(t, float64(dataPackHelperNanoCPUs), hc["NanoCpus"])
	rawBody := strings.ToLower(string(createReqs[0].Body))
	for _, forbidden := range []string{"secret", "token", "password", "api_key", "credential"} {
		require.NotContains(t, rawBody, forbidden)
	}

	removeReqs := fe.requestsFor("container-remove")
	require.Len(t, removeReqs, 1)
	id := strings.TrimPrefix(removeReqs[0].Path, "/containers/")
	require.True(t, fe.containerView(id).Started)
	fe.requireRemovedWithVolumes(t, id)

	// Cache hit: no second helper container and returned bytes are defensive copies.
	fe.setLogsBody([]byte("changed-upstream-content"))
	got[0] = 'X'
	second, err := m.ReadDataFile(context.Background(), "dir-small")
	require.NoError(t, err)
	require.Equal(t, fixture, second)
	require.Len(t, fe.requestsFor("container-create"), 1)
	require.Len(t, fe.requestsFor("container-remove"), 1)
	require.Empty(t, fe.requestsFor("image-build"), "present pwnix-data image must not be rebuilt")
}

func TestDataPackReadDataFileRejectsUnknownIDsBeforeEngine(t *testing.T) {
	fe := newFakeEngine(t)
	fe.markImage(DataPackImageRef)
	m := NewManager(fe.client(t), t.TempDir())
	for _, id := range []string{"", " ", "unknown", "../etc/passwd", "dir-small/../x", "payloads-index\x00", "seclists/dir-small.txt"} {
		_, err := m.ReadDataFile(context.Background(), id)
		require.Error(t, err, "dataset ID %q must be rejected", id)
	}
	require.Empty(t, fe.opSnapshot(), "invalid IDs must fail before touching dind")
	require.Nil(t, m.dataCache)

	var nilManager *Manager
	_, err := nilManager.ReadDataFile(context.Background(), "dir-small")
	require.Error(t, err)
}

func TestDataPackReadDataFileOversizeAndErrorsCleanup(t *testing.T) {
	t.Run("oversize enforces max bytes and is not cached", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.markImage(DataPackImageRef)
		m := NewManager(fe.client(t), t.TempDir())
		ds, ok := toolcatalog.GetDataSet("dns-small")
		require.True(t, ok)
		fe.setLogsBody(bytes.Repeat([]byte("a"), int(ds.MaxBytes)+1))
		_, err := m.ReadDataFile(context.Background(), "dns-small")
		require.Error(t, err)
		require.Contains(t, err.Error(), "max_bytes")
		removeReqs := fe.requestsFor("container-remove")
		require.Len(t, removeReqs, 1)
		id := strings.TrimPrefix(removeReqs[0].Path, "/containers/")
		fe.requireRemovedWithVolumes(t, id)
		require.Len(t, m.dataCache, 0, "failed oversize read must not be cached")

		fe.setLogsBody([]byte("small-ok"))
		got, err := m.ReadDataFile(context.Background(), "dns-small")
		require.NoError(t, err)
		require.Equal(t, []byte("small-ok"), got)
		require.Len(t, fe.requestsFor("container-create"), 2)
	})

	t.Run("nonzero exit removes helper", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.markImage(DataPackImageRef)
		fe.setExitCode(2)
		fe.setLogsBody([]byte("ignored"))
		m := NewManager(fe.client(t), t.TempDir())
		_, err := m.ReadDataFile(context.Background(), "dir-small")
		require.Error(t, err)
		require.Contains(t, err.Error(), "exited with code 2")
		removeReqs := fe.requestsFor("container-remove")
		require.Len(t, removeReqs, 1)
		id := strings.TrimPrefix(removeReqs[0].Path, "/containers/")
		fe.requireRemovedWithVolumes(t, id)
	})

	t.Run("start failure removes helper", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.markImage(DataPackImageRef)
		fe.fail("container-start", http.StatusInternalServerError)
		m := NewManager(fe.client(t), t.TempDir())
		_, err := m.ReadDataFile(context.Background(), "dir-small")
		require.Error(t, err)
		require.Contains(t, err.Error(), "start data helper")
		removeReqs := fe.requestsFor("container-remove")
		require.Len(t, removeReqs, 1)
		id := strings.TrimPrefix(removeReqs[0].Path, "/containers/")
		fe.requireRemovedWithVolumes(t, id)
		require.False(t, fe.containerView(id).Started)
	})

	t.Run("build failure returns clear error", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.fail("image-build", http.StatusInternalServerError)
		m := NewManager(fe.client(t), t.TempDir())
		_, err := m.ReadDataFile(context.Background(), "dir-small")
		require.Error(t, err)
		require.Contains(t, err.Error(), "ensure data image")
		require.Contains(t, err.Error(), "build failed")
	})
}

func TestDataPackCacheBoundedBy32MiB(t *testing.T) {
	m := NewManager(nil, "")
	nearLimit := make([]byte, maxDataPackCacheBytes-1)
	m.dataCache = map[string][]byte{"existing": nearLimit}
	m.dataCacheBytes = maxDataPackCacheBytes - 1
	m.cacheDataFile("new", []byte("does-not-fit"))
	require.Equal(t, maxDataPackCacheBytes-1, m.dataCacheBytes)
	require.Len(t, m.dataCache, 1)
	m.cacheDataFile("oversize", make([]byte, maxDataPackCacheBytes+1))
	require.Equal(t, maxDataPackCacheBytes-1, m.dataCacheBytes)
	require.Len(t, m.dataCache, 1)

	fresh := NewManager(nil, "")
	payload := []byte("cache-me")
	fresh.cacheDataFile("dir-small", payload)
	payload[0] = 'X'
	cached, ok := fresh.cachedDataFile("dir-small")
	require.True(t, ok)
	require.Equal(t, []byte("cache-me"), cached)
	cached[0] = 'Y'
	again, ok := fresh.cachedDataFile("dir-small")
	require.True(t, ok)
	require.Equal(t, []byte("cache-me"), again)
	require.LessOrEqual(t, fresh.dataCacheBytes, maxDataPackCacheBytes)
}

func TestDataPackReadOnlyFileStagingCarries0444UIDGID65532(t *testing.T) {
	fe := newFakeEngine(t)
	fe.markImage(DataPackImageRef)
	m := NewManager(fe.client(t), t.TempDir())
	fixture := []byte("users-small-fixture-bytes")
	fe.setLogsBody(fixture)
	data, err := m.ReadDataFile(context.Background(), "users-small")
	require.NoError(t, err)
	require.Equal(t, fixture, data)

	spec := validToolSpec()
	spec.ContainerName = "rt-tool-data-stage"
	spec.ReadOnlyFiles = map[string][]byte{"/work/data/users-small": data}
	res, err := m.RunTool(context.Background(), spec)
	require.NoError(t, err)
	view := fe.containerView(res.ContainerID)
	var staged *packedTarHeader
	for _, call := range view.ArchiveCalls {
		if call.Path != "/work" {
			continue
		}
		entries := readPackedTarEntries(t, call.Tar)
		require.Len(t, entries, 1)
		if entries[0].Name == "data/users-small" {
			staged = &entries[0]
		}
	}
	require.NotNil(t, staged, "staged read-only data archive missing")
	require.Equal(t, "data/users-small", staged.Name)
	require.Equal(t, int64(ReadOnlyFileMode), staged.Mode)
	require.Equal(t, SandboxFileUID, staged.Uid)
	require.Equal(t, SandboxFileGID, staged.Gid)
	require.Equal(t, fixture, staged.Data)
}

func TestBuildDataImageInDind(t *testing.T) {
	if os.Getenv("PWNIX_DIND_IMAGE_BUILD") != "1" {
		t.Skip("PWNIX_DIND_IMAGE_BUILD=1 not set; skipping real dind pwnix-data:local build/staging smoke")
	}
	client := realDindClientForTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	require.NoError(t, client.Ping(ctx))

	m := NewManager(client, "")
	require.NoError(t, m.EnsureDataPackImage(ctx))
	present, err := client.ImageInspect(ctx, DataPackImageRef)
	require.NoError(t, err)
	require.True(t, present, "pwnix-data:local must exist after EnsureDataPackImage")

	script := `set -eu
id -u
exec 2>&1
if [ "$(id -u)" != "65532" ]; then echo bad-uid; exit 8; fi
if touch /opt/pwnix-data/probe 2>/dev/null; then echo rootfs-writable; exit 7; fi
test -s /opt/pwnix-data/manifest.json
test -s /opt/pwnix-data/files/payloads/payloads-index.json
test -s /opt/pwnix-data/licenses/SecLists-LICENSE.txt
test -s /opt/pwnix-data/licenses/PayloadsAllTheThings-LICENSE.txt
test "$(find /opt/pwnix-data/files -type f | wc -l)" -eq 57
(cd /opt/pwnix-data/files && sha256sum -c /opt/pwnix-data/payloads.sha256)
grep -q '"source_commit":"40ec65b3d4b2d48f7879791ef5066b4e481f42cb"' /opt/pwnix-data/files/payloads/payloads-index.json
grep -q '"id":"dir-small"' /opt/pwnix-data/manifest.json
echo pwnix-data-dind-smoke-ok
`
	exitCode, output := runHardenedImageSmokeInDind(t, client, DataPackImageRef, script)
	require.Equal(t, 0, exitCode, "hardened pwnix-data smoke failed: %s", output)
	require.Contains(t, output, "65532")
	require.Contains(t, output, "pwnix-data-dind-smoke-ok")

	for _, id := range []string{"dir-small", "dir-medium", "dns-small", "users-small", "passwords-small", "payloads-index"} {
		ds, ok := toolcatalog.GetDataSet(id)
		require.True(t, ok, id)
		data, err := m.ReadDataFile(ctx, id)
		require.NoError(t, err, "stage dataset %s", id)
		require.NotEmpty(t, data)
		require.LessOrEqual(t, int64(len(data)), ds.MaxBytes)
		sum := sha256.Sum256(data)
		require.Equal(t, ds.SHA256, hex.EncodeToString(sum[:]), "staged dataset %s must match pinned sha256", id)
	}
}
