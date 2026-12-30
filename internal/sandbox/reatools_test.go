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

	// Pinned procps (with an explicit Debian package version) is required by
	// REA Linux process-ownership inspection for analyze-javascript-application
	// and sqlite commands.
	instructions := dockerfileInstructions(df)
	require.Contains(t, instructions, "procps=2:4.0.2-3")
	require.Contains(t, instructions, "apt-get install -y --no-install-recommends procps=2:4.0.2-3")
	require.Equal(t, 1, strings.Count(instructions, "apt-get install"),
		"only the pinned procps package may be installed via apt-get")
	require.Equal(t, 1, strings.Count(instructions, "procps="),
		"procps installation must remain explicitly version-pinned")

	// Reproducible provenance labels are embedded in the Dockerfile and match
	// the sandbox verification contract.
	labels := REAToolsProvenanceLabels()
	require.Equal(t, "rea-tools", labels["org.pwnix.rea.tool"])
	require.Equal(t, reaadapter.PinnedREAVersion, labels["org.pwnix.rea.version"])
	require.Equal(t, reaadapter.PinnedNodeVersion, labels["org.pwnix.rea.node_version"])
	require.Equal(t, reaadapter.PinnedBaseImageDigest, labels["org.pwnix.rea.base_digest"])
	require.Equal(t, reaadapter.PinnedNPMIntegrity, labels["org.pwnix.rea.npm_integrity"])
	require.Equal(t, reaToolsProvenanceChecksum(df), labels[reaToolsDockerfileChecksumLabel])
	require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), labels[reaToolsDockerfileChecksumLabel])
	for key, value := range labels {
		require.Contains(t, df, key+"=\""+value+"\"", "Dockerfile must embed provenance label %s", key)
	}
	require.Regexp(t, regexp.MustCompile(`(?m)^\s*org\.pwnix\.rea\.dockerfile_sha256="sha256:[0-9a-f]{64}"`), df)
	// Normalizing the checksum label value to empty produces the same checksum
	// regardless of the embedded value (no self-reference cycle).
	normalized := reaToolsDockerfileChecksumPattern.ReplaceAllString(df, `${1}${2}`)
	require.NotEqual(t, df, normalized)
	require.Equal(t, reaToolsProvenanceChecksum(df), "sha256:"+hex.EncodeToString(sha256Sum([]byte(normalized))))

	lowerInstructions := strings.ToLower(instructions)
	require.NotContains(t, lowerInstructions, ":latest")
	require.NotContains(t, lowerInstructions, "host.docker.internal")
	require.NotContains(t, lowerInstructions, "var/run/docker.sock")
	require.NotContains(t, lowerInstructions, "volume ")
	require.NotContains(t, lowerInstructions, "--network")
	require.NotContains(t, lowerInstructions, "telegram")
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
	require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), spec.Checksum)
	require.Equal(t, labels, spec.RequiredLabels)

	// PinnedImageDigest is the reference ID of the verified local build, not
	// a cross-build equality gate; runtime provenance uses RequiredLabels.
	require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), reaadapter.REAPins.ImageDigest)
	require.NoError(t, reaadapter.ValidatePins(reaadapter.REAPins))
}

func sha256Sum(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}

func TestREAToolsProvenanceLabelsSpecValidation(t *testing.T) {
	ref := testToolImageRef("rea-labels")
	err := RegisterToolImage(ToolImageSpec{
		ImageRef: ref, BaseImageRef: "alpine:3.22", Dockerfile: "FROM alpine:3.22\n",
		RequiredLabels: map[string]string{"": "value"},
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "label key")

	err = RegisterToolImage(ToolImageSpec{
		ImageRef: ref, BaseImageRef: "alpine:3.22", Dockerfile: "FROM alpine:3.22\n",
		RequiredLabels: map[string]string{"org.pwnix.rea.tool": "bad\nvalue"},
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "label")
}

func TestREAImageLazy(t *testing.T) {
	// Full startup path with guard/sandbox images absent: EnsureImages builds
	// only guard+sandbox, never pwnix-tools-rea:local or its Node base.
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
	// the embedded Dockerfile-only context. A fresh build has its own image ID
	// (different from the recorded reference PinnedImageDigest) and valid
	// provenance labels; provenance labels are verified, not the image ID.
	freshID := "sha256:" + strings.Repeat("b", 64)
	require.NotEqual(t, reaadapter.PinnedImageDigest, freshID)
	fe.setImageID(REAToolsImageRef, freshID)
	fe.setImageLabels(REAToolsImageRef, REAToolsProvenanceLabels())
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

	// Subsequent use verifies the existing tag provenance labels and is a no-op.
	require.NoError(t, m.EnsureREAToolsImage(context.Background()))
	require.Len(t, fe.buildCalls(), startupBuilds+1)
}

func TestREAToolsImageProvenanceVerified(t *testing.T) {
	freshID := "sha256:" + strings.Repeat("c", 64)

	// Existing tag with valid provenance labels is accepted without rebuilding,
	// even when its image ID differs from the reference local build ID.
	fe := newFakeEngine(t)
	fe.markImage("rtguard:local")
	fe.markImage("pwnix-sandbox-web:local")
	fe.setImageID(REAToolsImageRef, freshID)
	fe.setImageLabels(REAToolsImageRef, REAToolsProvenanceLabels())
	fe.markImage(REAToolsImageRef)
	m := NewManager(fe.client(t), t.TempDir())
	require.NoError(t, m.EnsureImages(context.Background()))
	require.NoError(t, m.EnsureREAToolsImage(context.Background()))
	for _, build := range fe.buildCalls() {
		require.NotEqual(t, REAToolsImageRef, build.Tag)
	}

	// Existing tag missing provenance labels is rejected fail-closed.
	feMissing := newFakeEngine(t)
	feMissing.markImage("rtguard:local")
	feMissing.markImage("pwnix-sandbox-web:local")
	feMissing.markImage(REAToolsImageRef)
	mMissing := NewManager(feMissing.client(t), t.TempDir())
	require.NoError(t, mMissing.EnsureImages(context.Background()))
	err := mMissing.EnsureREAToolsImage(context.Background())
	require.Equal(t, platform.CodeREAIntegrityMismatch, platform.Code(err), err)
	require.Contains(t, err.Error(), "provenance label")
	for _, build := range feMissing.buildCalls() {
		require.NotEqual(t, REAToolsImageRef, build.Tag)
	}

	// Existing tag with mismatched version/checksum labels is rejected.
	wrongVersion := REAToolsProvenanceLabels()
	wrongVersion["org.pwnix.rea.version"] = "7.0.0"
	wrongChecksum := REAToolsProvenanceLabels()
	wrongChecksum[reaToolsDockerfileChecksumLabel] = "sha256:" + strings.Repeat("d", 64)
	for name, labels := range map[string]map[string]string{"version": wrongVersion, "checksum": wrongChecksum} {
		t.Run("existing_"+name, func(t *testing.T) {
			feWrong := newFakeEngine(t)
			feWrong.markImage("rtguard:local")
			feWrong.markImage("pwnix-sandbox-web:local")
			feWrong.setImageID(REAToolsImageRef, freshID)
			feWrong.setImageLabels(REAToolsImageRef, labels)
			feWrong.markImage(REAToolsImageRef)
			mWrong := NewManager(feWrong.client(t), t.TempDir())
			require.NoError(t, mWrong.EnsureImages(context.Background()))
			err := mWrong.EnsureREAToolsImage(context.Background())
			require.Equal(t, platform.CodeREAIntegrityMismatch, platform.Code(err), err)
			require.Contains(t, err.Error(), "provenance label")
		})
	}

	// A fresh lazy build with a new image ID but missing/wrong provenance
	// labels fails closed after building.
	for name, labels := range map[string]map[string]string{"missing": nil, "wrong": wrongVersion} {
		t.Run("fresh_"+name, func(t *testing.T) {
			feFresh := newFakeEngine(t)
			feFresh.markImage("rtguard:local")
			feFresh.markImage("pwnix-sandbox-web:local")
			feFresh.setImageID(REAToolsImageRef, freshID)
			if labels != nil {
				feFresh.setImageLabels(REAToolsImageRef, labels)
			}
			mFresh := NewManager(feFresh.client(t), t.TempDir())
			require.NoError(t, mFresh.EnsureImages(context.Background()))
			err := mFresh.EnsureREAToolsImage(context.Background())
			require.Equal(t, platform.CodeREAIntegrityMismatch, platform.Code(err), err)
			require.True(t, feFresh.imagePresent(REAToolsImageRef))
			require.NotEmpty(t, feFresh.buildCalls())
			for _, build := range feFresh.buildCalls() {
				if build.Tag == REAToolsImageRef {
					return
				}
			}
			t.Fatal("expected a fresh REA image build attempt")
		})
	}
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
	meta, err := client.ImageMetadata(ctx, REAToolsImageRef)
	require.NoError(t, err)
	for key, expected := range REAToolsProvenanceLabels() {
		require.Equal(t, expected, meta.Labels[key], "provenance label %s", key)
	}

	script := `set -eu
exec 2>&1
if [ "$(id -u)" != "65532" ]; then echo bad-uid; exit 8; fi
if touch /usr/local/bin/rt-write-check 2>/dev/null; then echo rootfs-writable; exit 7; fi
if [ ! -d /work/input ] || [ "$(stat -c %u /work/input)" != "65532" ]; then echo bad-input; exit 6; fi
command -v ps >/dev/null
ps --version >/dev/null
rea --version --json | node -e 'let s="";process.stdin.setEncoding("utf8");process.stdin.on("data",d=>s+=d);process.stdin.on("end",()=>{const r=JSON.parse(s);if(r.version!=="7.1.0"||r.runtime?.id!=="node"||r.runtime?.version!=="24.22.1"||r.supported_runtime?.satisfied!==true){process.exit(2);}});'
mkdir -p /tmp/jsapp
printf '{"name":"live-smoke","version":"1.0.0","main":"index.js"}\n' > /tmp/jsapp/package.json
printf 'console.log("live smoke");\n' > /tmp/jsapp/index.js
rea analyze-javascript-application /tmp/jsapp --detail complete --no-retain --json > /tmp/jsapp-out.json
node -e 'const fs=require("node:fs");const r=JSON.parse(fs.readFileSync(process.argv[1],"utf8"));if(!r.evidence_id||r.operation!=="analyze_javascript_application"){process.exit(3);}' /tmp/jsapp-out.json
echo rea-live-ok
`
	exitCode, output := runHardenedImageSmokeInDind(t, client, REAToolsImageRef, script)
	require.Equal(t, 0, exitCode, output)
	require.Contains(t, output, "rea-live-ok")
}
