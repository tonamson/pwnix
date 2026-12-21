package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"pwnix/internal/dind"
	"pwnix/internal/phase3"
)

func m7RepoFile(t *testing.T, rel string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(rel)))
	require.NoError(t, err, "read repo file %s", rel)
	return data
}

func m7DockerfileFromLines(t *testing.T, instructions string) []string {
	t.Helper()
	var out []string
	for _, line := range strings.Split(instructions, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToUpper(trimmed), "FROM ") {
			out = append(out, trimmed)
		}
	}
	return out
}

func m7AssertPinnedRequirements(t *testing.T, name, content string) {
	t.Helper()
	require.NotEmpty(t, content, "%s must not be empty", name)
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "--hash=") {
			continue
		}
		if strings.Contains(trimmed, "==") || strings.HasSuffix(trimmed, "\\") {
			continue
		}
		t.Fatalf("%s contains unpinned requirement line %q", name, trimmed)
	}
	require.Contains(t, content, "--hash=sha256:", "%s must pin hashes", name)
}

func TestCloudToolsDockerfileSyncAndPins(t *testing.T) {
	repoDockerfile := string(m7RepoFile(t, "docker/cloud-tools.Dockerfile"))
	require.Equal(t, repoDockerfile, cloudToolsDockerfile,
		"docker/cloud-tools.Dockerfile and internal/sandbox/cloudtools.go must stay in sync")
	instructions := dockerfileInstructions(cloudToolsDockerfile)

	require.Equal(t, "alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f", cloudToolsBaseImageRef)
	require.Regexp(t, regexp.MustCompile(`^alpine:3\.22@sha256:[0-9a-f]{64}$`), cloudToolsBaseImageRef)
	froms := m7DockerfileFromLines(t, instructions)
	require.NotEmpty(t, froms, "Dockerfile must have digest-pinned FROM stages")
	for _, from := range froms {
		fields := strings.Fields(from)
		require.GreaterOrEqual(t, len(fields), 2)
		require.Equal(t, cloudToolsBaseImageRef, fields[1], "every FROM stage must use the pinned base digest")
	}

	spec, ok := LookupToolImage(cloudToolsImage)
	require.True(t, ok, "pwnix-cloud-tools:local must be registered in the lazy image registry")
	require.Equal(t, "pwnix-cloud-tools:local", cloudToolsImage)
	require.Equal(t, cloudToolsImage, spec.ImageRef)
	require.Equal(t, cloudToolsBaseImageRef, spec.BaseImageRef)
	require.Equal(t, cloudToolsDockerfile, spec.Dockerfile)
	sum := sha256.Sum256([]byte(cloudToolsDockerfile))
	require.Equal(t, "sha256:"+hex.EncodeToString(sum[:]), spec.Checksum)
	require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), spec.Checksum)

	expectedBuildFiles := []string{
		"cloud-tools/pwnix-prowler",
		"cloud-tools/pwnix-pacu",
		"cloud-tools/pwnix-stratus",
		"cloud-tools/pwnix-cloud-enum",
		"cloud-tools/pwnix-cloud-wait",
		"cloud-tools/pacu-requirements.txt",
		"cloud-tools/cloud-enum-requirements.txt",
	}
	require.ElementsMatch(t, expectedBuildFiles, mapKeys(spec.BuildFiles), "unexpected/missing embedded build files")
	for _, name := range expectedBuildFiles {
		repoData := m7RepoFile(t, "docker/"+name)
		require.Equal(t, string(repoData), string(spec.BuildFiles[name]), "embedded %s must match repo file", name)
	}

	// Every tool pin is version + verified SHA-256/commit. Prowler dependency
	// closure is locked by uv.lock inside the checksum-verified source tarball.
	for _, want := range []string{
		"ARG UV_VERSION=0.13.7",
		"ARG PROWLER_VERSION=5.55.0",
		"ARG PROWLER_SHA256=c9a6a21e46b395b60e3b605ffd9b18bf211ad214ee01510a70a78ce941330645",
		"2d3ec076a0c4c0e8250bb6418c44080828b544f1a3be0b6e46adf9fb6923de45",
		"287491da03f2a785c70fa75b13e1f849918c2f2b5415fe84876b8214eeb792f9",
		"a0666bd9911fb4b653372b3721c500fdbd097ed1ca83466adb07e7ae7afb82e0",
		"ARG PACU_VERSION=1.7.0",
		"ARG PACU_WHEEL_SHA256=9dd3ca62b93210137db9b26329194ee8e3abe577caa2a1717536d5eb3772a054",
		"00af8974d58dfdca2b81fbcd0f70f20ba1eeacd4682387010590aa0b435888a3",
		"ARG STRATUS_VERSION=2.39.0",
		"ARG STRATUS_LINUX_ARM64_SHA256=44ecf2c4e406c7dbe0e760de1731807cc71acc12a26bfa670bf2596a884faac5",
		"ARG STRATUS_LINUX_X86_64_SHA256=c353f5d5618a9e833945e1ad6b6bb30f499776c3d5264db2bb9867bc18fabb51",
		"c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4",
		"455ab77504bd1c56f58821302e27456f78b039d0e0d3d4562312bca3889351df",
		"ARG CLOUD_ENUM_VERSION=0.9",
		"ARG CLOUD_ENUM_COMMIT=21af4f9b0899bebb8f0b6dd4c0839eec33d2bb19",
		"ARG CLOUD_ENUM_SHA256=24b6706145b306a55cc6a3112bf784ee7034605e66e6078e45a0ee514d03cb77",
		"ce07201090d440496a837a6e5a22a1eb59a83ec7463be8f87a7c19273e395d15",
		"uv sync --locked --no-dev --no-editable",
	} {
		require.Contains(t, instructions, want)
	}

	pacuReq := string(spec.BuildFiles["cloud-tools/pacu-requirements.txt"])
	m7AssertPinnedRequirements(t, "pacu requirements", pacuReq)
	require.Contains(t, pacuReq, "requests==2.32.5")
	require.Contains(t, pacuReq, "2462f94637a34fd532264295e186976db0f5d453d1cdd31473c85a6a161affb6")
	cloudEnumReq := string(spec.BuildFiles["cloud-tools/cloud-enum-requirements.txt"])
	m7AssertPinnedRequirements(t, "cloud_enum requirements", cloudEnumReq)
	require.Contains(t, cloudEnumReq, "dnspython==2.9.2")
	require.Contains(t, cloudEnumReq, "requests-futures==1.1.0")

	// Labels/licenses/source/non-root/entrypoint/fixed wrappers.
	for _, want := range []string{
		`org.opencontainers.image.title="pwnix-cloud-tools"`,
		`org.opencontainers.image.version="prowler=${PROWLER_VERSION},pacu=${PACU_VERSION},stratus-red-team=${STRATUS_VERSION},cloud_enum=${CLOUD_ENUM_VERSION}"`,
		`org.opencontainers.image.licenses="Apache-2.0,BSD-3-Clause,MIT"`,
		`org.pwnix.license-notes=`,
		`org.opencontainers.image.source="https://github.com/prowler-cloud/prowler,https://github.com/RhinoSecurityLabs/pacu,https://github.com/DataDog/stratus-red-team,https://github.com/initstring/cloud_enum"`,
		"adduser -D -u 65532 rt",
		"WORKDIR /work",
		"USER 65532:65532",
		`ENTRYPOINT ["/usr/local/bin/pwnix-cloud-wait"]`,
		"/usr/local/bin/pwnix-cloud-wait",
		"/usr/local/bin/pwnix-prowler",
		"/usr/local/bin/pwnix-pacu",
		"/usr/local/bin/pwnix-stratus",
		"/usr/local/bin/pwnix-cloud-enum",
	} {
		require.Contains(t, instructions, want)
	}

	// Never include GPL ScoutSuite in the cloud-tools image/context.
	require.NotContains(t, strings.ToLower(cloudToolsDockerfile), "scoutsuite")
	require.NotContains(t, strings.ToLower(cloudToolsDockerfile), "nccgroup")
	for name, data := range spec.BuildFiles {
		require.NotContains(t, strings.ToLower(string(data)), "scoutsuite", "build file %s must not reference ScoutSuite", name)
	}

	// No placeholder digests/TODOs, unpinned latest tags, or baked credentials.
	lower := strings.ToLower(cloudToolsDockerfile)
	for _, forbidden := range []string{":latest", "todo", "placeholder", "changeme"} {
		require.NotContains(t, lower, forbidden)
	}
	for _, forbidden := range []string{
		"AWS_ACCESS_KEY_ID=", "AWS_SECRET_ACCESS_KEY=", "AWS_SESSION_TOKEN=",
		"AZURE_CLIENT_SECRET=", "GOOGLE_APPLICATION_CREDENTIALS=",
	} {
		require.NotContains(t, instructions, forbidden, "must not bake credentials")
	}

	// Wrappers use fixed installed paths, no secret flags, and the waiting
	// entrypoint only execs after /run/pwnix-cloud/.ready exists.
	wrappers := map[string]string{
		"cloud-tools/pwnix-prowler":    "/opt/pwnix-cloud/venv-prowler/bin/prowler",
		"cloud-tools/pwnix-pacu":       "/opt/pwnix-cloud/venv-pacu/bin/pacu",
		"cloud-tools/pwnix-stratus":    "/usr/local/bin/stratus",
		"cloud-tools/pwnix-cloud-enum": "/opt/pwnix-cloud/venv-cloud-enum/bin/python",
	}
	for name, execPath := range wrappers {
		wrapper := string(spec.BuildFiles[name])
		require.True(t, strings.HasPrefix(wrapper, "#!/bin/sh\n"), "%s must be a /bin/sh wrapper", name)
		require.Contains(t, wrapper, "exec "+execPath)
		require.NotContains(t, strings.ToLower(wrapper), "secret")
		require.NotContains(t, strings.ToLower(wrapper), "password")
	}
	wait := string(spec.BuildFiles["cloud-tools/pwnix-cloud-wait"])
	require.True(t, strings.HasPrefix(wait, "#!/bin/sh\n"))
	require.Contains(t, wait, "/run/pwnix-cloud/.ready")
	require.Contains(t, wait, `exec "$@"`)
	require.Contains(t, wait, "timeout")
}

func mapKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestM7CloudImageScoutsuiteDockerfileSyncAndPins(t *testing.T) {
	repoDockerfile := string(m7RepoFile(t, "docker/cloud-scoutsuite.Dockerfile"))
	require.Equal(t, repoDockerfile, cloudScoutsuiteDockerfile,
		"docker/cloud-scoutsuite.Dockerfile and internal/sandbox/cloudtools.go must stay in sync")
	instructions := dockerfileInstructions(cloudScoutsuiteDockerfile)

	require.Equal(t, "alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f", cloudScoutsuiteBaseImageRef)
	require.Regexp(t, regexp.MustCompile(`^alpine:3\.22@sha256:[0-9a-f]{64}$`), cloudScoutsuiteBaseImageRef)
	froms := m7DockerfileFromLines(t, instructions)
	require.NotEmpty(t, froms)
	for _, from := range froms {
		fields := strings.Fields(from)
		require.GreaterOrEqual(t, len(fields), 2)
		require.Equal(t, cloudScoutsuiteBaseImageRef, fields[1])
	}

	require.Equal(t, "pwnix-cloud-scoutsuite:local", cloudScoutsuiteImage)
	require.NotEqual(t, cloudToolsImage, cloudScoutsuiteImage)
	spec, ok := LookupToolImage(cloudScoutsuiteImage)
	require.True(t, ok, "pwnix-cloud-scoutsuite:local must be registered in the lazy image registry")
	require.Equal(t, cloudScoutsuiteImage, spec.ImageRef)
	require.Equal(t, cloudScoutsuiteBaseImageRef, spec.BaseImageRef)
	require.Equal(t, cloudScoutsuiteDockerfile, spec.Dockerfile)
	sum := sha256.Sum256([]byte(cloudScoutsuiteDockerfile))
	require.Equal(t, "sha256:"+hex.EncodeToString(sum[:]), spec.Checksum)
	require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), spec.Checksum)

	expectedBuildFiles := []string{
		"cloud-scoutsuite/pwnix-cloud-scoutsuite",
		"cloud-scoutsuite/pwnix-cloud-wait",
		"cloud-scoutsuite/scoutsuite-requirements.txt",
	}
	require.ElementsMatch(t, expectedBuildFiles, mapKeys(spec.BuildFiles))
	for _, name := range expectedBuildFiles {
		require.Equal(t, string(m7RepoFile(t, "docker/"+name)), string(spec.BuildFiles[name]), "embedded %s must match repo file", name)
	}
	wait := string(spec.BuildFiles["cloud-scoutsuite/pwnix-cloud-wait"])
	require.Equal(t, string(m7RepoFile(t, "docker/cloud-tools/pwnix-cloud-wait")), wait,
		"scoutsuite waiting entrypoint must match cloud-tools waiting entrypoint")

	for _, want := range []string{
		"ARG SCOUTSUITE_VERSION=5.14.0",
		"ARG SCOUTSUITE_WHEEL_SHA256=450f06f55dccadcc447f2c926e5452f97af0f7ebd0a0961545ae40bf35a30e8a",
		"ARG SCOUTSUITE_LICENSE_SHA256=ead06c5e9b243275923928f60659a759507ab7ce56abebdefbcf6fcd22dba96c",
		"ScoutSuite-${SCOUTSUITE_VERSION}-py3-none-any.whl",
		`org.opencontainers.image.title="pwnix-cloud-scoutsuite"`,
		`org.opencontainers.image.version="ScoutSuite=${SCOUTSUITE_VERSION}"`,
		`org.opencontainers.image.licenses="GPL-2.0-only"`,
		"internal-only",
		"not redistributed",
		`ENTRYPOINT ["/usr/local/bin/pwnix-cloud-wait"]`,
		"/usr/local/bin/pwnix-cloud-scoutsuite",
		"/usr/local/bin/pwnix-cloud-wait",
		"adduser -D -u 65532 rt",
		"WORKDIR /work",
		"USER 65532:65532",
	} {
		require.Contains(t, instructions, want)
	}
	deps := string(spec.BuildFiles["cloud-scoutsuite/scoutsuite-requirements.txt"])
	m7AssertPinnedRequirements(t, "scoutsuite requirements", deps)
	require.Contains(t, deps, "azure-identity==1.5.0")
	require.Contains(t, deps, "google-cloud-kms==1.3.0")
	require.NotContains(t, deps, "ScoutSuite==")
	wrapper := string(spec.BuildFiles["cloud-scoutsuite/pwnix-cloud-scoutsuite"])
	require.True(t, strings.HasPrefix(wrapper, "#!/bin/sh\n"))
	require.Contains(t, wrapper, "exec /opt/pwnix-cloud/venv-scoutsuite/bin/scout")
	require.NotContains(t, strings.ToLower(wrapper), "secret")

	lower := strings.ToLower(cloudScoutsuiteDockerfile)
	for _, forbidden := range []string{":latest", "todo", "placeholder", "changeme"} {
		require.NotContains(t, lower, forbidden)
	}
	for _, forbidden := range []string{
		"AWS_ACCESS_KEY_ID=", "AWS_SECRET_ACCESS_KEY=", "AZURE_CLIENT_SECRET=", "GOOGLE_APPLICATION_CREDENTIALS=",
	} {
		require.NotContains(t, instructions, forbidden)
	}
}

func TestCloudToolsLazyBuildAndFailureErrors(t *testing.T) {
	fe := newFakeEngine(t)
	fe.markImage("rtguard:local")
	fe.markImage("pwnix-sandbox-web:local")
	m := NewManager(fe.client(t), t.TempDir())

	require.NoError(t, m.EnsureImages(context.Background()))
	require.False(t, fe.imagePresent(cloudToolsImage))
	require.False(t, fe.imagePresent(cloudScoutsuiteImage))
	for _, build := range fe.buildCalls() {
		require.NotEqual(t, cloudToolsImage, build.Tag)
		require.NotEqual(t, cloudScoutsuiteImage, build.Tag)
	}

	// First use builds lazy cloud-tools with Dockerfile + every BuildFile.
	require.NoError(t, m.EnsureCloudToolsImage(context.Background()))
	require.True(t, fe.imagePresent(cloudToolsImage))
	spec, ok := LookupToolImage(cloudToolsImage)
	require.True(t, ok)
	builds := fe.buildCalls()
	require.NotEmpty(t, builds)
	build := builds[len(builds)-1]
	require.Equal(t, cloudToolsImage, build.Tag)
	entries := tarEntriesMap(t, build.Tar)
	expectedNames := append([]string{"Dockerfile"}, mapKeys(spec.BuildFiles)...)
	require.ElementsMatch(t, expectedNames, tarEntryNames(entries))
	require.Equal(t, cloudToolsDockerfile, string(entries["Dockerfile"].Data))
	require.Equal(t, int64(0o644), entries["Dockerfile"].Mode)
	for name, data := range spec.BuildFiles {
		require.Equal(t, string(data), string(entries[name].Data), "build context %s", name)
		require.Equal(t, int64(0o644), entries[name].Mode)
	}
	pulls := fe.pullCalls()
	require.NotEmpty(t, pulls)
	require.Equal(t, cloudToolsBaseImageRef, pulls[len(pulls)-1].FromImage,
		"missing base must be pulled by its digest-pinned ref")

	// Subsequent use is a no-op.
	buildCount := len(fe.buildCalls())
	require.NoError(t, m.EnsureCloudToolsImage(context.Background()))
	require.Len(t, fe.buildCalls(), buildCount)

	// Separate ScoutSuite image builds lazily and independently.
	require.NoError(t, m.EnsureCloudScoutsuiteImage(context.Background()))
	require.True(t, fe.imagePresent(cloudScoutsuiteImage))
	builds = fe.buildCalls()
	scoutBuild := builds[len(builds)-1]
	require.Equal(t, cloudScoutsuiteImage, scoutBuild.Tag)
	scoutSpec, ok := LookupToolImage(cloudScoutsuiteImage)
	require.True(t, ok)
	scoutEntries := tarEntriesMap(t, scoutBuild.Tar)
	require.ElementsMatch(t, append([]string{"Dockerfile"}, mapKeys(scoutSpec.BuildFiles)...), tarEntryNames(scoutEntries))
	require.Equal(t, cloudScoutsuiteDockerfile, string(scoutEntries["Dockerfile"].Data))

	// Unknown/unregistered cloud images fail closed with a clear error.
	err := m.EnsureToolImage(context.Background(), "pwnix-cloud-unknown:local")
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "no lazy builder")

	// Inspect failure is surfaced clearly and never falls back to a build.
	feInspect := newFakeEngine(t)
	feInspect.markImage("rtguard:local")
	feInspect.markImage("pwnix-sandbox-web:local")
	mInspect := NewManager(feInspect.client(t), t.TempDir())
	feInspect.fail("image-inspect", http.StatusInternalServerError)
	err = mInspect.EnsureCloudToolsImage(context.Background())
	require.Error(t, err)
	require.Contains(t, err.Error(), "inspect tool image")
	require.Empty(t, feInspect.buildCalls())
	require.Empty(t, feInspect.pullCalls())

	// Base pull failure is surfaced clearly and does not attempt build.
	fePull := newFakeEngine(t)
	fePull.markImage("rtguard:local")
	fePull.markImage("pwnix-sandbox-web:local")
	mPull := NewManager(fePull.client(t), t.TempDir())
	fePull.fail("image-pull", http.StatusInternalServerError)
	err = mPull.EnsureCloudToolsImage(context.Background())
	require.Error(t, err)
	require.Contains(t, err.Error(), "pull base image")
	require.Contains(t, err.Error(), cloudToolsBaseImageRef)
	require.Empty(t, fePull.buildCalls())
	require.False(t, fePull.imagePresent(cloudToolsImage))

	// Build failure is surfaced clearly; sibling image still builds.
	feBuild := newFakeEngine(t)
	feBuild.markImage("rtguard:local")
	feBuild.markImage("pwnix-sandbox-web:local")
	feBuild.markImage(cloudToolsBaseImageRef)
	mBuild := NewManager(feBuild.client(t), t.TempDir())
	feBuild.fail("image-build", http.StatusInternalServerError)
	err = mBuild.EnsureCloudToolsImage(context.Background())
	require.Error(t, err)
	require.Contains(t, err.Error(), "build failed")
	require.False(t, feBuild.imagePresent(cloudToolsImage))
	clearFakeFailure(feBuild, "image-build")
	require.NoError(t, mBuild.EnsureCloudScoutsuiteImage(context.Background()))
	require.True(t, feBuild.imagePresent(cloudScoutsuiteImage))
	require.False(t, feBuild.imagePresent(cloudToolsImage))
	require.NoError(t, mBuild.EnsureCloudToolsImage(context.Background()))
	require.True(t, feBuild.imagePresent(cloudToolsImage))

	// Post-build missing image fails closed.
	feDrop := newFakeEngine(t)
	feDrop.markImage("rtguard:local")
	feDrop.markImage("pwnix-sandbox-web:local")
	feDrop.markImage(cloudToolsBaseImageRef)
	mDrop := NewManager(feDrop.client(t), t.TempDir())
	feDrop.dropBuiltTag = cloudToolsImage
	err = mDrop.EnsureCloudToolsImage(context.Background())
	require.Error(t, err)
	require.Contains(t, err.Error(), "image missing after build")
	require.False(t, feDrop.imagePresent(cloudToolsImage))
}

func TestCloudToolsCapabilityVersionsAndSkips(t *testing.T) {
	versions := CloudToolVersions()
	require.Equal(t, map[string]string{
		"prowler":          "5.55.0",
		"pacu":             "1.7.0",
		"stratus-red-team": "2.39.0",
		"cloud_enum":       "0.9",
		"scoutsuite":       "5.14.0",
	}, versions)

	licenses := CloudToolLicenses()
	require.Equal(t, map[string]string{
		"prowler":          "Apache-2.0",
		"pacu":             "BSD-3-Clause",
		"stratus-red-team": "Apache-2.0",
		"cloud_enum":       "MIT",
		"scoutsuite":       "GPL-2.0-only",
	}, licenses)

	skips := CloudToolCapabilitySkips()
	for _, skip := range skips {
		require.NotEmpty(t, skip.ImageRef)
		require.NotEmpty(t, skip.Tool)
		require.NotEmpty(t, skip.Reason)
		require.Contains(t, skip.ImageRef, "cloud", "skip entries are for cloud images")
		_, registered := LookupToolImage(skip.ImageRef)
		require.False(t, registered, "skipped image %s must not be registered", skip.ImageRef)
		fe := newFakeEngine(t)
		fe.markImage("rtguard:local")
		fe.markImage("pwnix-sandbox-web:local")
		m := NewManager(fe.client(t), t.TempDir())
		err := m.EnsureToolImage(context.Background(), skip.ImageRef)
		require.Error(t, err)
		require.Contains(t, strings.ToLower(err.Error()), "no lazy builder")
	}
	skippedImages := map[string]bool{}
	for _, skip := range skips {
		skippedImages[skip.ImageRef] = true
	}

	// Registered cloud images must be exactly the verified non-skipped tools.
	for ref, tool := range map[string]string{
		cloudToolsImage:      "prowler,pacu,stratus-red-team,cloud_enum",
		cloudScoutsuiteImage: "scoutsuite",
	} {
		if skippedImages[ref] {
			continue
		}
		spec, ok := LookupToolImage(ref)
		require.True(t, ok, "verified cloud image %s must be registered", ref)
		require.NotEmpty(t, spec.BaseImageRef)
		require.NotEmpty(t, spec.Dockerfile)
		require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), spec.Checksum)
		require.NotEmpty(t, tool)
	}

	// Defensive copy semantics.
	versions["prowler"] = "tampered"
	require.Equal(t, "5.55.0", CloudToolVersions()["prowler"])
	licenses["prowler"] = "tampered"
	require.Equal(t, "Apache-2.0", CloudToolLicenses()["prowler"])
	if len(skips) > 0 {
		skips[0].Reason = "tampered"
		require.NotEqual(t, "tampered", CloudToolCapabilitySkips()[0].Reason)
	}
}

func TestM7LabCloudComposeProfileConfig(t *testing.T) {
	composePath := filepath.Join("..", "..", "compose.yaml")
	data, err := os.ReadFile(composePath)
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, yaml.Unmarshal(data, &doc))

	services, ok := doc["services"].(map[string]any)
	require.True(t, ok, "compose must define services")
	rawCloud, ok := services["lab-cloud"]
	require.True(t, ok, "compose must define optional lab-cloud service")
	cloudSvc, ok := rawCloud.(map[string]any)
	require.True(t, ok)

	profiles := stringList(cloudSvc["profiles"])
	require.Equal(t, []string{"lab-cloud"}, profiles, "lab-cloud must be opt-in profile only")
	_, hasPorts := cloudSvc["ports"]
	require.False(t, hasPorts, "lab-cloud must not publish ports")
	require.NotContains(t, cloudSvc, "network_mode", "lab-cloud must not use host network mode")

	image, _ := cloudSvc["image"].(string)
	require.Regexp(t, regexp.MustCompile(`^alpine:3\.22@sha256:[0-9a-f]{64}$`), image,
		"lab-cloud mock image must be digest-pinned")

	nets := stringList(cloudSvc["networks"])
	require.Equal(t, []string{"lab-cloud-net"}, nets, "lab-cloud must only be attached to isolated lab-cloud-net")
	require.NotContains(t, nets, "control")
	require.NotContains(t, nets, "dind-net")

	topNetworks, ok := doc["networks"].(map[string]any)
	require.True(t, ok)
	rawNet, ok := topNetworks["lab-cloud-net"]
	require.True(t, ok, "top-level lab-cloud-net must exist")
	if netCfg, ok := rawNet.(map[string]any); ok {
		if internal, ok := netCfg["internal"].(bool); ok {
			require.True(t, internal, "lab-cloud-net should be internal/isolated")
		}
	}

	for name, rawSvc := range services {
		if name == "lab-cloud" || name == "lab-cloud-localstack" {
			continue
		}
		svc, ok := rawSvc.(map[string]any)
		if !ok {
			continue
		}
		require.NotContains(t, stringList(svc["networks"]), "lab-cloud-net",
			"default service %s must not attach lab-cloud-net", name)
	}

	// V2 U3 pinned LocalStack service under the lab-cloud profile.
	rawLS, ok := services["lab-cloud-localstack"]
	require.True(t, ok, "compose must define optional lab-cloud-localstack service")
	lsSvc, ok := rawLS.(map[string]any)
	require.True(t, ok)
	require.Equal(t, []string{"lab-cloud"}, stringList(lsSvc["profiles"]))
	_, hasLSPorts := lsSvc["ports"]
	require.False(t, hasLSPorts, "lab-cloud-localstack must not publish ports")
	require.NotContains(t, lsSvc, "network_mode")
	lsImage, _ := lsSvc["image"].(string)
	require.Regexp(t, regexp.MustCompile(`^localstack/localstack:4\.0\.3@sha256:[0-9a-f]{64}$`), lsImage)
	require.Equal(t, []string{"lab-cloud-net"}, stringList(lsSvc["networks"]))
	lsUser, _ := lsSvc["user"].(string)
	require.NotEmpty(t, lsUser, "lab-cloud-localstack must run as a non-root user")
	require.NotContains(t, []string{"root", "0", "0:0"}, lsUser)
	require.Equal(t, []string{"ALL"}, stringList(lsSvc["cap_drop"]), "lab-cloud-localstack must drop all capabilities")
	require.Equal(t, []string{"no-new-privileges:true"}, stringList(lsSvc["security_opt"]), "lab-cloud-localstack must disallow privilege escalation")
	require.NotNil(t, lsSvc["mem_limit"])
	require.NotNil(t, lsSvc["cpus"])
	require.NotNil(t, lsSvc["pids_limit"])

	// Existing default profile services stay intact.
	for _, name := range []string{"dind", "rtw", "rtd", "gotool"} {
		require.Contains(t, services, name, "existing service %s must remain", name)
	}

	// smock script content and executable bit.
	scriptPath := filepath.Join("..", "..", "scripts", "lab-cloud-smoke.sh")
	info, err := os.Stat(scriptPath)
	require.NoError(t, err)
	require.NotZero(t, info.Mode().Perm()&0o111, "scripts/lab-cloud-smoke.sh must be executable")
	scriptBytes, err := os.ReadFile(scriptPath)
	require.NoError(t, err)
	script := string(scriptBytes)
	for _, want := range []string{
		"attach_lab_cloud_to_dind",
		`docker network connect --alias lab-cloud "$DIND_CONTAINER" "$LAB_CLOUD_NETWORK"`,
		`docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}'`,
		"http://",
		"PWNIX_LAB_CLOUD_LIVE",
		"PWNIX_M7_LAB_SMOKE",
		"PWNIX_KEEP_LAB_CLOUD",
		"lab-cloud",
		"--help",
		"trap ",
		"AWS_ACCESS_KEY_ID=test",
		"AWS_SECRET_ACCESS_KEY=test",
		"--profile lab-cloud",
	} {
		require.Contains(t, script, want)
	}
}

func stringList(value any) []string {
	switch v := value.(type) {
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			} else if m, ok := item.(map[string]any); ok {
				for key := range m {
					out = append(out, key)
				}
			}
		}
		return out
	case map[string]any:
		out := make([]string, 0, len(v))
		for key := range v {
			out = append(out, key)
		}
		return out
	case string:
		return []string{v}
	case nil:
		return nil
	default:
		return nil
	}
}

func TestM7LabCloudSmokeScriptSyntaxHelpAndGates(t *testing.T) {
	scriptPath := filepath.Join("..", "..", "scripts", "lab-cloud-smoke.sh")
	shell := "sh"
	if bash, err := exec.LookPath("bash"); err == nil {
		shell = bash
	}

	syntax := exec.Command(shell, "-n", scriptPath)
	output, err := syntax.CombinedOutput()
	require.NoError(t, err, "script syntax check failed: %s", output)

	help := exec.Command(shell, scriptPath, "--help")
	help.Env = append(os.Environ(), "PWNIX_LAB_CLOUD_LIVE=")
	helpOut, err := help.CombinedOutput()
	require.NoError(t, err, "--help failed: %s", helpOut)
	helpText := string(helpOut)
	require.Contains(t, helpText, "Usage:")
	require.Contains(t, helpText, "PWNIX_LAB_CLOUD_LIVE")
	require.Contains(t, helpText, "PWNIX_M7_LAB_SMOKE")
	require.Contains(t, helpText, "PWNIX_KEEP_LAB_CLOUD")
	require.Contains(t, helpText, "attach_lab_cloud_to_dind")

	// Without PWNIX_LAB_CLOUD_LIVE the script must skip with a printed reason,
	// even when docker is unavailable (as inside the gotool container).
	skipEnv := []string{
		"PATH=/usr/bin:/bin",
		"HOME=" + t.TempDir(),
		"PWNIX_LAB_CLOUD_LIVE=",
	}
	skip := exec.Command(shell, scriptPath)
	skip.Env = skipEnv
	skipOut, err := skip.CombinedOutput()
	require.NoError(t, err, "disabled live smoke must skip cleanly: %s", skipOut)
	require.Contains(t, strings.ToLower(string(skipOut)), "skip")
	require.Contains(t, string(skipOut), "PWNIX_LAB_CLOUD_LIVE")

	// Enabled live smoke with missing docker/dind must fail clearly.
	failCmd := exec.Command(shell, scriptPath)
	failCmd.Env = []string{
		"PATH=/usr/bin:/bin",
		"HOME=" + t.TempDir(),
		"PWNIX_LAB_CLOUD_LIVE=1",
		"COMPOSE_PROJECT_NAME=pwnix",
	}
	failOut, err := failCmd.CombinedOutput()
	require.Error(t, err, "live smoke without docker/dind must fail clearly: %s", failOut)
	require.Contains(t, strings.ToLower(string(failOut)), "docker")
}

func TestCloudToolsLiveBuild(t *testing.T) {
	if os.Getenv("PWNIX_TOOLS_BUILD_LIVE") != "1" {
		t.Skip("reason: PWNIX_TOOLS_BUILD_LIVE not set; live dind build of pwnix-cloud-tools:local and pwnix-cloud-scoutsuite:local skipped")
	}
	client := realDindClientForTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()
	require.NoError(t, client.Ping(ctx))

	m := NewManager(client, "")
	require.NoError(t, m.EnsureCloudToolsImage(ctx))
	present, err := client.ImageInspect(ctx, cloudToolsImage)
	require.NoError(t, err)
	require.True(t, present, "pwnix-cloud-tools:local must exist after EnsureCloudToolsImage")

	script := `set -eu
id -u
exec 2>&1
if [ "$(id -u)" != "65532" ]; then echo bad-uid; exit 8; fi
if touch /usr/local/bin/rt-write-check 2>/dev/null; then echo rootfs-writable; exit 7; fi
if [ ! -d /work ] || [ "$(stat -c %u /work)" != "65532" ]; then echo bad-work; exit 6; fi
if ! touch /tmp/.rt-smoke; then echo tmp-unwritable; exit 5; fi
rm -f /tmp/.rt-smoke
if [ -e /run/pwnix-cloud/.ready ]; then echo unexpected-ready; exit 4; fi
if [ ! -x /usr/local/bin/pwnix-cloud-wait ]; then echo no-wait-entrypoint; exit 3; fi
for f in /usr/local/bin/pwnix-prowler /usr/local/bin/pwnix-pacu /usr/local/bin/pwnix-stratus /usr/local/bin/pwnix-cloud-enum; do
  if [ ! -x "$f" ]; then echo "missing-wrapper:$f"; exit 2; fi
done
if [ -d /opt/pwnix-cloud/venv-scoutsuite ] || command -v scout >/dev/null 2>&1; then echo scoutsuite-mixed; exit 9; fi
if [ -e /root/.aws ] || [ -e /home/rt/.aws ]; then echo creds-baked; exit 10; fi
pwnix-prowler --version
pwnix-pacu --version
pwnix-stratus version
pwnix-stratus --help >/dev/null
pwnix-cloud-enum --help >/dev/null
`
	exitCode, output := runHardenedImageSmokeInDind(t, client, cloudToolsImage, script)
	require.Equal(t, 0, exitCode, "hardened cloud-tools smoke failed: %s", output)
	require.True(t, strings.HasPrefix(output, "65532\n"), "smoke must run as uid 65532, got: %s", output)
	for _, want := range []string{
		"Prowler 5.55.0",
		"pacu",
		"1.7.0",
	} {
		require.Contains(t, strings.ToLower(output), strings.ToLower(want))
	}

	t.Run("scoutsuite", func(t *testing.T) {
		if _, skipped := CloudToolSkipForImage(cloudScoutsuiteImage); skipped {
			t.Skip("reason: pwnix-cloud-scoutsuite:local is documented as skipped in CloudToolCapabilitySkips")
		}
		subCtx, subCancel := context.WithTimeout(context.Background(), 20*time.Minute)
		defer subCancel()
		require.NoError(t, m.EnsureCloudScoutsuiteImage(subCtx))
		present, err := client.ImageInspect(subCtx, cloudScoutsuiteImage)
		require.NoError(t, err)
		require.True(t, present, "pwnix-cloud-scoutsuite:local must exist after EnsureCloudScoutsuiteImage")
		scoutScript := `set -eu
id -u
exec 2>&1
if [ "$(id -u)" != "65532" ]; then echo bad-uid; exit 8; fi
if touch /usr/local/bin/rt-write-check 2>/dev/null; then echo rootfs-writable; exit 7; fi
if [ ! -d /work ] || [ "$(stat -c %u /work)" != "65532" ]; then echo bad-work; exit 6; fi
if ! touch /tmp/.rt-smoke; then echo tmp-unwritable; exit 5; fi
rm -f /tmp/.rt-smoke
if [ ! -x /usr/local/bin/pwnix-cloud-wait ]; then echo no-wait-entrypoint; exit 3; fi
if [ ! -x /usr/local/bin/pwnix-cloud-scoutsuite ]; then echo missing-wrapper; exit 2; fi
pwnix-cloud-scoutsuite --help >/dev/null
`
		scoutExit, scoutOut := runHardenedImageSmokeInDind(t, client, cloudScoutsuiteImage, scoutScript)
		require.Equal(t, 0, scoutExit, "hardened ScoutSuite smoke failed: %s", scoutOut)
		require.True(t, strings.HasPrefix(scoutOut, "65532\n"))
	})
}

func TestM7LabCloudSmoke(t *testing.T) {
	if os.Getenv("PWNIX_M7_LAB_SMOKE") != "1" {
		t.Skip("reason: PWNIX_M7_LAB_SMOKE not set; live lab-cloud dind smoke skipped")
	}
	endpoint := strings.TrimSpace(os.Getenv("PWNIX_LAB_CLOUD_ENDPOINT"))
	require.NotEmpty(t, endpoint, "PWNIX_M7_LAB_SMOKE=1 requires PWNIX_LAB_CLOUD_ENDPOINT=http://<mock-ip>:4566")
	require.Regexp(t, regexp.MustCompile(`^http://[0-9.]+:4566/?$`), endpoint)

	client := realDindClientForTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	require.NoError(t, client.Ping(ctx))
	present, err := client.ImageInspect(ctx, cloudToolsBaseImageRef)
	require.NoError(t, err)
	if !present {
		require.NoError(t, client.PullImage(ctx, cloudToolsBaseImageRef))
	}

	pids := int64(64)
	spec := dind.ContainerSpec{
		Image:          cloudToolsBaseImageRef,
		Entrypoint:     []string{"/bin/sh"},
		Cmd:            []string{"-c", fmt.Sprintf("wget -qO- --timeout=5 %q", endpoint)},
		Env:            []string{"AWS_ACCESS_KEY_ID=test", "AWS_SECRET_ACCESS_KEY=test", "AWS_DEFAULT_REGION=us-east-1"},
		User:           "65532:65532",
		ReadOnlyRootfs: true,
		Tmpfs:          map[string]string{"/tmp": "rw,noexec,nosuid,size=16m"},
		Memory:         64 * 1024 * 1024,
		PidsLimit:      &pids,
		CapDrop:        []string{"ALL"},
		SecurityOpt:    []string{"no-new-privileges"},
		NetworkMode:    "host",
		AutoRemove:     false,
	}
	name := fmt.Sprintf("pwnix-lab-cloud-smoke-%d", time.Now().UnixNano())
	id, err := client.ContainerCreate(ctx, name, spec)
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		_ = client.ContainerRemove(cleanupCtx, id, true)
	})
	require.NoError(t, client.ContainerStart(ctx, id))
	exitCode, waitErr := client.ContainerWait(ctx, id)
	require.NoError(t, waitErr)
	stdout, stderr, logsErr := client.ContainerLogs(ctx, id)
	require.NoError(t, logsErr)
	output := string(stdout) + string(stderr)
	require.Equal(t, 0, exitCode, "lab-cloud endpoint smoke failed: %s", output)
	require.Contains(t, output, "pwnix-lab-cloud-mock")
}

func realDindImageLabelsForTest(t *testing.T, imageRef string) map[string]string {
	t.Helper()
	host := strings.TrimSpace(os.Getenv("PWNIX_DIND_HOST"))
	if host == "" {
		host = strings.TrimSpace(os.Getenv("DOCKER_HOST"))
	}
	if host == "" {
		host = "tcp://dind:2375"
	}
	base := host
	if strings.HasPrefix(base, "tcp://") {
		base = "http://" + strings.TrimPrefix(base, "tcp://")
	} else if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		base = "http://" + base
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Get(strings.TrimRight(base, "/") + "/images/" + url.PathEscape(imageRef) + "/json")
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var payload struct {
		Config struct {
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&payload))
	return payload.Config.Labels
}

func TestM7LabImageLiveBuild(t *testing.T) {
	if os.Getenv("PWNIX_TOOLS_BUILD_LIVE") != "1" {
		t.Skip("reason: PWNIX_TOOLS_BUILD_LIVE not set; live dind build and version/license label verification of Phase 3 lab images skipped")
	}
	client := realDindClientForTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Minute)
	defer cancel()
	require.NoError(t, client.Ping(ctx))
	m := NewManager(client, "")

	cases := []struct {
		ref    string
		labels map[string]string
		script string
	}{
		{
			ref: LabToolsImage,
			labels: map[string]string{
				"org.opencontainers.image.title":    "pwnix-lab-tools",
				"org.opencontainers.image.version":  "atomic-red-team=" + phase3.AtomicPinnedCommit + ",metasploit=" + phase3.MetasploitPinnedVersion + ",responder=" + phase3.ResponderPinnedVersion,
				"org.opencontainers.image.licenses": "MIT,BSD-3-Clause,GPL-3.0-only",
				"org.opencontainers.image.source":   "https://github.com/redcanaryco/atomic-red-team,https://github.com/rapid7/metasploit-framework,https://github.com/lgandx/Responder",
			},
			script: `set -eu
id -u
exec 2>&1
if [ "$(id -u)" != "65532" ]; then echo bad-uid; exit 8; fi
if touch /usr/local/bin/rt-write-check 2>/dev/null; then echo rootfs-writable; exit 7; fi
if [ ! -d /work ] || [ "$(stat -c %u /work)" != "65532" ]; then echo bad-work; exit 6; fi
if ! touch /work/.rt-smoke; then echo work-unwritable; exit 5; fi
rm -f /work/.rt-smoke
if ! test -f /usr/share/licenses/pwnix-lab-tools/atomic-LICENSE.txt; then echo no-atomic-license; exit 4; fi
if ! test -r /opt/pwnix-atomic/atomics/T1016/T1016.yaml; then echo no-atomic-catalog; exit 19; fi
if ! test -f /usr/share/licenses/pwnix-lab-tools/metasploit-LICENSE.txt; then echo no-msf-license; exit 3; fi
if [ -e /usr/local/bin/rt-hashcat ]; then echo skipped-hashcat-present; exit 2; fi
if [ ! -x /usr/local/bin/rt-responder ] || [ ! -d /opt/responder ] || [ ! -f /usr/share/licenses/pwnix-lab-tools/responder-LICENSE.txt ]; then echo responder-absent; exit 13; fi
rt-responder --version | grep -q '3.2.2.0'
if rt-responder --interface eth0 2>/dev/null; then echo responder-invoked; exit 14; fi
pwnix-atomic --version
pwnix-msf --version | grep -q '6.5.15'
pwnix-msf --help >/dev/null
pwnix-atomic --technique-id T1082 --target-profile linux | grep -q '"technique_id":"T1082"'
if pwnix-atomic --technique-id T1059.001 --target-profile linux 2>/dev/null; then echo accepted-bad-technique; exit 10; fi
if pwnix-msf --module-id exploit/multi/handler --target 10.0.0.5 2>/dev/null; then echo accepted-bad-module; exit 11; fi
if pwnix-msf --module-id auxiliary/scanner/http/http_version --target 127.0.0.1 2>/dev/null; then echo accepted-loopback; exit 15; fi
if pwnix-msf --module-id auxiliary/scanner/http/http_version --target 169.254.169.254 2>/dev/null; then echo accepted-metadata; exit 16; fi
if pwnix-msf --module-id auxiliary/scanner/http/http_version --target ::1 2>/dev/null; then echo accepted-ipv6-loopback; exit 17; fi
if pwnix-msf --module-id auxiliary/scanner/http/http_version --target http://10.0.0.5:99999/ 2>/dev/null; then echo accepted-bad-port; exit 18; fi
`,
		},
		{
			ref: LabSliverImage,
			labels: map[string]string{
				"org.opencontainers.image.title":    "pwnix-lab-sliver",
				"org.opencontainers.image.version":  "sliver=" + phase3.SliverPinnedVersion,
				"org.opencontainers.image.licenses": "GPL-3.0",
				"org.opencontainers.image.source":   "https://github.com/BishopFox/sliver",
			},
			script: `set -eu
id -u
exec 2>&1
if [ "$(id -u)" != "65532" ]; then echo bad-uid; exit 8; fi
if touch /usr/local/bin/rt-write-check 2>/dev/null; then echo rootfs-writable; exit 7; fi
if [ ! -d /work ] || [ "$(stat -c %u /work)" != "65532" ]; then echo bad-work; exit 6; fi
if ! touch /work/.rt-smoke; then echo work-unwritable; exit 5; fi
rm -f /work/.rt-smoke
if ! test -f /usr/share/licenses/pwnix-lab-sliver/sliver-LICENSE.txt; then echo no-license; exit 4; fi
if [ "$(awk -F: '$1=="rt" {print $6}' /etc/passwd)" != "/tmp" ]; then echo bad-home; exit 9; fi
if [ "${HOME:-}" != "/tmp" ]; then echo bad-env-home; exit 10; fi
sliver-server version | grep -q '1.6.0'
`,
		},
		{
			ref: LabPivotImage,
			labels: map[string]string{
				"org.opencontainers.image.title":    "pwnix-lab-pivot",
				"org.opencontainers.image.version":  "chisel=" + phase3.PivotChiselVersion + ",ligolo-ng=" + phase3.PivotLigoloVersion,
				"org.opencontainers.image.licenses": "MIT,GPL-3.0",
				"org.opencontainers.image.source":   "https://github.com/jpillora/chisel,https://github.com/nicocha30/ligolo-ng",
			},
			script: `set -eu
id -u
exec 2>&1
if [ "$(id -u)" != "65532" ]; then echo bad-uid; exit 8; fi
if touch /usr/local/bin/rt-write-check 2>/dev/null; then echo rootfs-writable; exit 7; fi
if [ ! -d /work ] || [ "$(stat -c %u /work)" != "65532" ]; then echo bad-work; exit 6; fi
if ! touch /work/.rt-smoke; then echo work-unwritable; exit 5; fi
rm -f /work/.rt-smoke
if ! test -f /usr/share/licenses/pwnix-lab-pivot/chisel-LICENSE.txt; then echo no-chisel-license; exit 4; fi
if ! test -f /usr/share/licenses/pwnix-lab-pivot/ligolo-ng-LICENSE.txt; then echo no-ligolo-license; exit 3; fi
cd /tmp
chisel --version | grep -qx '1.10.1'
ligolo-proxy --version 2>&1 | grep -q 'Ligolo-ng 0.9.3'
ligolo-agent --version 2>&1 | grep -q 'Ligolo-ng 0.9.3'
rm -f /tmp/ligolo-ng.yaml
`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.ref, func(t *testing.T) {
			require.NoError(t, m.EnsureToolImage(ctx, tc.ref))
			present, err := client.ImageInspect(ctx, tc.ref)
			require.NoError(t, err)
			require.True(t, present, "%s must exist after EnsureToolImage", tc.ref)
			labels := realDindImageLabelsForTest(t, tc.ref)
			for key, want := range tc.labels {
				require.Equal(t, want, labels[key], "%s label %s", tc.ref, key)
			}
			exitCode, output := runHardenedImageSmokeInDind(t, client, tc.ref, tc.script)
			require.Equal(t, 0, exitCode, "%s hardened smoke failed: %s", tc.ref, output)
			require.True(t, strings.HasPrefix(output, "65532\n"), "%s must run as uid 65532, got: %s", tc.ref, output)
		})
	}

	// Verify the Sliver daemon actually starts under the exact Task 7 hardened
	// lab container contract: uid 65532, read-only rootfs, DefaultTmpfs /tmp and
	// /work, named volume mounted at /work/volumes/<name>, no network/caps.
	t.Run("sliver-daemon-hardened", func(t *testing.T) {
		runHardenedSliverDaemonSmokeInDind(t, client)
	})
}

// runHardenedSliverDaemonSmokeInDind starts `sliver-server daemon` briefly in
// a real dind container configured like Task 7 lab containers (not a version
// short-circuit) and asserts the daemon stays alive without panicking.
func runHardenedSliverDaemonSmokeInDind(t *testing.T, client *dind.Client) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Match labrunner.DefaultTmpfs() and labrunner.SandboxUser exactly (Task 7
	// lab container contract). Importing labrunner here would create a test
	// package import cycle because labrunner imports sandbox. /tmp must be
	// large enough for Sliver's first-run asset extraction (~577MB).
	tmpfs := map[string]string{
		"/tmp":  "rw,noexec,nosuid,nodev,size=768m",
		"/work": "rw,noexec,nosuid,nodev,size=256m",
	}
	pids := int64(256)
	spec := dind.ContainerSpec{
		Image:          LabSliverImage,
		Entrypoint:     []string{"/usr/local/bin/sliver-server"},
		Cmd:            []string{"daemon"},
		User:           "65532:65532",
		WorkingDir:     "/work",
		ReadOnlyRootfs: true,
		Tmpfs:          tmpfs,
		Mounts:         []dind.Mount{{Type: "volume", Target: "/work/volumes/smoke-work"}},
		Memory:         1024 * 1024 * 1024,
		PidsLimit:      &pids,
		CapDrop:        []string{"ALL"},
		SecurityOpt:    []string{"no-new-privileges"},
		NetworkMode:    "none",
		AutoRemove:     false,
	}
	name := fmt.Sprintf("rt-sliver-daemon-smoke-%d", time.Now().UnixNano())
	id, err := client.ContainerCreate(ctx, name, spec)
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		_ = client.ContainerKill(cleanupCtx, id)
		_ = client.ContainerRemoveWithVolumes(cleanupCtx, id, true, true)
	})
	require.NoError(t, client.ContainerStart(ctx, id))

	// Sliver logs to files under its root app dir, not stdout, so verify the
	// daemon stays alive beyond first-run asset extraction (~10s) and never
	// panics/exits.
	var logs string
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		running, runErr := client.ContainerRunning(ctx, id)
		require.NoError(t, runErr)
		stdout, stderr, logErr := client.ContainerLogs(ctx, id)
		require.NoError(t, logErr)
		logs = string(stdout) + string(stderr)
		require.NotContains(t, logs, "panic:", "sliver daemon panicked: %s", logs)
		require.NotContains(t, logs, "Cannot write to sliver root dir")
		if !running {
			t.Fatalf("sliver daemon exited before ready under hardened config: %s", logs)
		}
		time.Sleep(500 * time.Millisecond)
	}
	running, err := client.ContainerRunning(ctx, id)
	require.NoError(t, err)
	require.True(t, running, "sliver daemon must remain running under hardened config: %s", logs)
	require.NoError(t, client.ContainerKill(ctx, id))
}

func TestPwnixLabCloudSmokeDefaultsM7SmokeAndSyntax(t *testing.T) {
	scriptPath := filepath.Join("..", "..", "scripts", "pwnix-lab-cloud.sh")
	scriptBytes, err := os.ReadFile(scriptPath)
	require.NoError(t, err)
	script := string(scriptBytes)
	require.Contains(t, script, `PWNIX_M7_LAB_SMOKE="${PWNIX_M7_LAB_SMOKE:-1}"`)
	require.Contains(t, script, "PWNIX_LAB_CLOUD_LIVE=1")
	require.Contains(t, script, "PWNIX_LAB_CLOUD_LOCALSTACK=1")
	shell := "sh"
	if bash, lookErr := exec.LookPath("bash"); lookErr == nil {
		shell = bash
	}
	out, err := exec.Command(shell, "-n", scriptPath).CombinedOutput()
	require.NoError(t, err, "pwnix-lab-cloud.sh syntax check failed: %s", out)
	helpOut, err := exec.Command(shell, scriptPath, "--help").CombinedOutput()
	require.NoError(t, err, "pwnix-lab-cloud.sh --help failed: %s", helpOut)
	require.Contains(t, string(helpOut), "PWNIX_M7_LAB_SMOKE")
	require.Contains(t, string(helpOut), "real provider resource cleanup APIs are not implemented")
}
