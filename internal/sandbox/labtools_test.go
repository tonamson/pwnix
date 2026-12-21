package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/phase3"
	"pwnix/internal/toolcatalog"
)

func labAssertPinnedFrom(t *testing.T, instructions, baseRef string) {
	t.Helper()
	froms := m7DockerfileFromLines(t, instructions)
	require.NotEmpty(t, froms, "Dockerfile must have digest-pinned FROM stages")
	for _, from := range froms {
		fields := strings.Fields(from)
		require.GreaterOrEqual(t, len(fields), 2)
		require.Equal(t, baseRef, fields[1], "every FROM stage must use the pinned base digest")
	}
	require.Regexp(t, regexp.MustCompile(`^alpine:3\.22@sha256:[0-9a-f]{64}$`), baseRef)
}

func labAssertNoPlaceholdersOrSecrets(t *testing.T, df, instructions string) {
	t.Helper()
	lower := strings.ToLower(df)
	for _, forbidden := range []string{":latest", "todo", "placeholder", "changeme"} {
		require.NotContains(t, lower, forbidden)
	}
	for _, forbidden := range []string{
		"AWS_ACCESS_KEY_ID=", "AWS_SECRET_ACCESS_KEY=", "AZURE_CLIENT_SECRET=",
		"GOOGLE_APPLICATION_CREDENTIALS=", "---BEGIN PRIVATE KEY---", "password=",
	} {
		require.NotContains(t, instructions, forbidden, "must not bake credentials")
	}
}

func TestLabToolsImageSyncAndPins(t *testing.T) {
	repoDockerfile := string(m7RepoFile(t, "docker/lab-tools.Dockerfile"))
	require.Equal(t, repoDockerfile, labToolsDockerfile,
		"docker/lab-tools.Dockerfile and internal/sandbox/labtools.go must stay in sync")
	instructions := dockerfileInstructions(labToolsDockerfile)
	labAssertPinnedFrom(t, instructions, labToolsBaseImageRef)

	spec, ok := LookupToolImage(LabToolsImage)
	require.True(t, ok, "pwnix-lab-tools:local must be registered in the lazy image registry")
	require.Equal(t, "pwnix-lab-tools:local", LabToolsImage)
	require.Equal(t, LabToolsImage, spec.ImageRef)
	require.Equal(t, labToolsBaseImageRef, spec.BaseImageRef)
	require.Equal(t, labToolsDockerfile, spec.Dockerfile)
	sum := sha256.Sum256([]byte(labToolsDockerfile))
	require.Equal(t, "sha256:"+hex.EncodeToString(sum[:]), spec.Checksum)
	require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), spec.Checksum)

	expectedBuildFiles := []string{"lab-tools/pwnix-atomic", "lab-tools/pwnix-atomic.py", "lab-tools/pwnix-msf", "lab-tools/pwnix-msf.py", "lab-tools/rt-responder", "lab-tools/rt-responder.py"}
	require.ElementsMatch(t, expectedBuildFiles, mapKeys(spec.BuildFiles))
	for _, name := range expectedBuildFiles {
		require.Equal(t, string(m7RepoFile(t, "docker/"+name)), string(spec.BuildFiles[name]), "embedded %s must match repo", name)
	}

	for _, want := range []string{
		"ARG ATOMIC_COMMIT=" + phase3.AtomicPinnedCommit,
		"ARG ATOMIC_SHA256=" + phase3.AtomicPinnedTarballSHA256,
		"ARG ATOMIC_LICENSE_SHA256=" + phase3.AtomicLicenseSHA256,
		"ARG MSF_VERSION=" + phase3.MetasploitPinnedVersion,
		"ARG MSF_SHA256=" + phase3.MetasploitPinnedTarballSHA256,
		"ARG MSF_LICENSE_SHA256=" + phase3.MetasploitLicenseSHA256,
		"ARG RESPONDER_COMMIT=" + phase3.ResponderPinnedCommit,
		"ARG RESPONDER_VERSION=" + phase3.ResponderPinnedVersion,
		"ARG RESPONDER_SHA256=" + phase3.ResponderPinnedTarballSHA256,
		"ARG RESPONDER_LICENSE_SHA256=" + phase3.ResponderLicenseSHA256,
		"redcanaryco/atomic-red-team/archive/${ATOMIC_COMMIT}.tar.gz",
		"rapid7/metasploit-framework/archive/refs/tags/${MSF_VERSION}.tar.gz",
		"lgandx/Responder/archive/${RESPONDER_COMMIT}.tar.gz",
		`org.opencontainers.image.title="pwnix-lab-tools"`,
		`org.opencontainers.image.version="atomic-red-team=${ATOMIC_COMMIT},metasploit=${MSF_VERSION},responder=${RESPONDER_VERSION}"`,
		`org.opencontainers.image.licenses="MIT,BSD-3-Clause,GPL-3.0-only"`,
		"internal-only, not redistributed",
		`org.opencontainers.image.source="https://github.com/redcanaryco/atomic-red-team,https://github.com/rapid7/metasploit-framework,https://github.com/lgandx/Responder"`,
		"adduser -D -u 65532",
		"WORKDIR /work",
		"USER 65532:65532",
		"/usr/local/bin/pwnix-atomic",
		"/usr/local/bin/pwnix-msf",
		"/opt/pwnix-lab-tools/rt_atomic.py",
		"/opt/pwnix-lab-tools/rt_msf.py",
		"/usr/local/bin/rt-responder",
		"/opt/pwnix-lab-tools/rt_responder.py",
		"/opt/responder",
		"/opt/metasploit",
		"/opt/msf-bundle",
		"/usr/share/licenses/pwnix-lab-tools",
	} {
		require.Contains(t, instructions, want)
	}
	for _, forbidden := range []string{
		"hashcat=", "rt-hashcat", "/opt/hashcat", "hashcat-",
	} {
		require.NotContains(t, strings.ToLower(instructions), forbidden,
			"unverified artifact %q must be omitted from pwnix-lab-tools:local", forbidden)
	}
	// Responder 3.2.2.0 is pinned into the canonical lab tools image with a
	// bounded non-root wrapper and verified license copy.
	for _, want := range []string{
		"COPY --from=responder-builder /out/responder /opt/responder",
		"responder-LICENSE.txt",
		"rt-responder --version",
	} {
		require.Contains(t, instructions, want)
	}
	require.Contains(t, spec.BuildFiles, "lab-tools/rt-responder")
	require.Contains(t, spec.BuildFiles, "lab-tools/rt-responder.py")
	responderWrapper := string(spec.BuildFiles["lab-tools/rt-responder"])
	require.True(t, strings.HasPrefix(responderWrapper, "#!/bin/sh\n"))
	require.Contains(t, responderWrapper, "exec python3 /opt/pwnix-lab-tools/rt_responder.py")
	require.Contains(t, string(spec.BuildFiles["lab-tools/rt-responder.py"]), phase3.ResponderPinnedCommit)
	labAssertNoPlaceholdersOrSecrets(t, labToolsDockerfile, instructions)

	atomicWrapper := string(spec.BuildFiles["lab-tools/pwnix-atomic"])
	require.True(t, strings.HasPrefix(atomicWrapper, "#!/bin/sh\n"))
	require.Contains(t, atomicWrapper, "exec python3 /opt/pwnix-lab-tools/rt_atomic.py")
	helper := string(spec.BuildFiles["lab-tools/pwnix-atomic.py"])
	require.Contains(t, helper, phase3.AtomicPinnedCommit)
	require.Contains(t, helper, "ALLOWLIST")
	for _, tech := range phase3.AtomicTechniqueIDs() {
		require.Contains(t, helper, tech)
		info, ok := phase3.LookupAtomicTechnique(tech)
		require.True(t, ok)
		require.Contains(t, helper, info.GUID)
	}
	msfWrapper := string(spec.BuildFiles["lab-tools/pwnix-msf"])
	require.True(t, strings.HasPrefix(msfWrapper, "#!/bin/sh\n"))
	require.Contains(t, msfWrapper, "exec python3 /opt/pwnix-lab-tools/rt_msf.py")
	msfHelper := string(spec.BuildFiles["lab-tools/pwnix-msf.py"])
	require.Contains(t, msfHelper, phase3.MetasploitPinnedVersion)
	require.Contains(t, msfHelper, "ALLOWLIST")
	require.Contains(t, msfHelper, "--list-jobs")
	require.Contains(t, msfHelper, "--kill-jobs")
	require.Contains(t, msfHelper, "jobs -J")
	require.Contains(t, msfHelper, "jobs -K")
	require.Contains(t, msfHelper, "import ipaddress")
	require.Contains(t, msfHelper, "target address is not allowed")
	require.Contains(t, msfHelper, "metadata address is not allowed")
	require.Contains(t, msfHelper, "except ValueError")
	for _, mod := range phase3.MSFModuleIDs() {
		require.Contains(t, msfHelper, mod)
	}
	for _, opt := range []string{"RPORT", "SSL", "THREADS", "TIMEOUT", "VERBOSE", "PORTS"} {
		require.Contains(t, msfHelper, opt)
	}
	for _, want := range []string{"PAYLOAD", "LHOST", "LPORT", "TARGETURI", "--payload"} {
		require.Contains(t, msfHelper, want)
	}
	for _, mod := range phase3.MSFExploitModuleIDs() {
		require.Contains(t, msfHelper, mod)
		if m, ok := phase3.LookupMSFExploitModule(mod); ok {
			for opt := range m.AllowedOptions {
				require.Contains(t, msfHelper, `"`+opt+`"`, "MSF wrapper allowlist missing %s for %s", opt, mod)
			}
		}
	}
	for _, mod := range phase3.MSFModuleIDs() {
		if m, ok := phase3.LookupMSFModule(mod); ok {
			for opt := range m.AllowedOptions {
				require.Contains(t, msfHelper, `"`+opt+`"`, "MSF wrapper allowlist missing %s for %s", opt, mod)
			}
		}
	}
	for _, payload := range phase3.MSFExploitPayloadIDs() {
		require.Contains(t, msfHelper, payload)
	}
	for _, forbidden := range []string{"EXITFUNC", "msfconsole -x", "shell=True"} {
		require.NotContains(t, msfHelper, forbidden)
	}
}

func TestLabSliverImageSyncAndPins(t *testing.T) {
	repoDockerfile := string(m7RepoFile(t, "docker/lab-services/sliver.Dockerfile"))
	require.Equal(t, repoDockerfile, labSliverDockerfile,
		"docker/lab-services/sliver.Dockerfile and internal/sandbox/labtools.go must stay in sync")
	instructions := dockerfileInstructions(labSliverDockerfile)
	labAssertPinnedFrom(t, instructions, labSliverBaseImageRef)

	spec, ok := LookupToolImage(LabSliverImage)
	require.True(t, ok, "pwnix-lab-sliver:local must be registered")
	require.Equal(t, "pwnix-lab-sliver:local", LabSliverImage)
	require.Equal(t, LabSliverImage, spec.ImageRef)
	require.Equal(t, labSliverBaseImageRef, spec.BaseImageRef)
	require.Equal(t, labSliverDockerfile, spec.Dockerfile)
	require.Empty(t, spec.BuildFiles)
	sum := sha256.Sum256([]byte(labSliverDockerfile))
	require.Equal(t, "sha256:"+hex.EncodeToString(sum[:]), spec.Checksum)

	for _, want := range []string{
		"ARG SLIVER_VERSION=" + phase3.SliverPinnedVersion,
		"ARG SLIVER_LINUX_AMD64_SHA256=" + phase3.SliverLinuxAmd64SHA256,
		"ARG SLIVER_LINUX_ARM64_SHA256=" + phase3.SliverLinuxArm64SHA256,
		"ARG SLIVER_LICENSE_SHA256=" + phase3.SliverLicenseSHA256,
		"releases/download/v${SLIVER_VERSION}/sliver-server_linux-${sliver_arch}",
		`org.opencontainers.image.title="pwnix-lab-sliver"`,
		`org.opencontainers.image.version="sliver=${SLIVER_VERSION}"`,
		`org.opencontainers.image.licenses="GPL-3.0"`,
		"internal-only, not redistributed",
		"adduser -D -u 65532 -G rt -H -h /tmp",
		"ENV HOME=/tmp",
		"WORKDIR /work",
		"USER 65532:65532",
		`ENTRYPOINT ["/usr/local/bin/sliver-server"]`,
		`CMD ["daemon"]`,
	} {
		require.Contains(t, instructions, want)
	}
	require.NotContains(t, instructions, "ENV HOME=/work")
	labAssertNoPlaceholdersOrSecrets(t, labSliverDockerfile, instructions)
}

func TestLabPivotImageSyncAndPins(t *testing.T) {
	repoDockerfile := string(m7RepoFile(t, "docker/lab-services/pivot.Dockerfile"))
	require.Equal(t, repoDockerfile, labPivotDockerfile,
		"docker/lab-services/pivot.Dockerfile and internal/sandbox/labtools.go must stay in sync")
	instructions := dockerfileInstructions(labPivotDockerfile)
	labAssertPinnedFrom(t, instructions, labPivotBaseImageRef)

	spec, ok := LookupToolImage(LabPivotImage)
	require.True(t, ok, "pwnix-lab-pivot:local must be registered")
	require.Equal(t, "pwnix-lab-pivot:local", LabPivotImage)
	require.Equal(t, LabPivotImage, spec.ImageRef)
	require.Equal(t, labPivotBaseImageRef, spec.BaseImageRef)
	require.Equal(t, labPivotDockerfile, spec.Dockerfile)
	require.Empty(t, spec.BuildFiles)
	sum := sha256.Sum256([]byte(labPivotDockerfile))
	require.Equal(t, "sha256:"+hex.EncodeToString(sum[:]), spec.Checksum)

	for _, want := range []string{
		"ARG CHISEL_VERSION=" + phase3.PivotChiselVersion,
		"ARG LIGOLO_VERSION=" + phase3.PivotLigoloVersion,
		phase3.PivotChiselLinuxAmd64SHA,
		phase3.PivotChiselLinuxArm64SHA,
		"ligolo-ng_proxy",
		"ligolo-ng_agent",
		`org.opencontainers.image.title="pwnix-lab-pivot"`,
		`org.opencontainers.image.version="chisel=${CHISEL_VERSION},ligolo-ng=${LIGOLO_VERSION}"`,
		`org.opencontainers.image.licenses="MIT,GPL-3.0"`,
		"internal-only, not redistributed",
		"no host TUN/privileged baseline",
		"adduser -D -u 65532",
		"WORKDIR /work",
		"USER 65532:65532",
		"/usr/local/bin/chisel",
		"/usr/local/bin/ligolo-proxy",
		"/usr/local/bin/ligolo-agent",
	} {
		require.Contains(t, instructions, want)
	}
	for _, forbidden := range []string{"/dev/net/tun", "--privileged", "privileged: true", "cap_add", `"HostConfig":{"Privileged":true}`} {
		require.NotContains(t, strings.ToLower(instructions), strings.ToLower(forbidden))
	}
	labAssertNoPlaceholdersOrSecrets(t, labPivotDockerfile, instructions)
}

func TestLabToolImagesLazyBuildAndFailureErrors(t *testing.T) {
	specs := map[string]ToolImageSpec{
		LabToolsImage:  labToolsToolImageSpec(),
		LabSliverImage: labSliverToolImageSpec(),
		LabPivotImage:  labPivotToolImageSpec(),
	}
	for imageRef, spec := range specs {
		t.Run(imageRef, func(t *testing.T) {
			fe := newFakeEngine(t)
			fe.markImage("rtguard:local")
			fe.markImage("pwnix-sandbox-web:local")
			m := NewManager(fe.client(t), t.TempDir())

			// EnsureImages never lazily builds lab images.
			require.NoError(t, m.EnsureImages(context.Background()))
			require.False(t, fe.imagePresent(imageRef))
			for _, build := range fe.buildCalls() {
				require.NotEqual(t, imageRef, build.Tag)
			}

			require.NoError(t, m.EnsureToolImage(context.Background(), imageRef))
			require.True(t, fe.imagePresent(imageRef))
			builds := fe.buildCalls()
			require.NotEmpty(t, builds)
			build := builds[len(builds)-1]
			require.Equal(t, imageRef, build.Tag)
			entries := tarEntriesMap(t, build.Tar)
			expectedNames := append([]string{"Dockerfile"}, mapKeys(spec.BuildFiles)...)
			require.ElementsMatch(t, expectedNames, tarEntryNames(entries))
			require.Equal(t, spec.Dockerfile, string(entries["Dockerfile"].Data))
			require.Equal(t, int64(0o644), entries["Dockerfile"].Mode)
			for name, data := range spec.BuildFiles {
				require.Equal(t, string(data), string(entries[name].Data), name)
				require.Equal(t, int64(0o644), entries[name].Mode)
			}
			pulls := fe.pullCalls()
			require.NotEmpty(t, pulls)
			require.Equal(t, spec.BaseImageRef, pulls[len(pulls)-1].FromImage)

			// Subsequent use is a no-op.
			buildCount := len(fe.buildCalls())
			require.NoError(t, m.EnsureToolImage(context.Background(), imageRef))
			require.Len(t, fe.buildCalls(), buildCount)
		})
	}

	// Inspect failure is surfaced and never falls back to build.
	feInspect := newFakeEngine(t)
	feInspect.markImage("rtguard:local")
	feInspect.markImage("pwnix-sandbox-web:local")
	mInspect := NewManager(feInspect.client(t), t.TempDir())
	feInspect.fail("image-inspect", http.StatusInternalServerError)
	err := mInspect.EnsureLabToolsImage(context.Background())
	require.Error(t, err)
	require.Contains(t, err.Error(), "inspect tool image")
	require.Empty(t, feInspect.buildCalls())

	// Base pull failure is surfaced clearly.
	fePull := newFakeEngine(t)
	fePull.markImage("rtguard:local")
	fePull.markImage("pwnix-sandbox-web:local")
	mPull := NewManager(fePull.client(t), t.TempDir())
	fePull.fail("image-pull", http.StatusInternalServerError)
	err = mPull.EnsureLabPivotImage(context.Background())
	require.Error(t, err)
	require.Contains(t, err.Error(), "pull base image")
	require.Contains(t, err.Error(), labPivotBaseImageRef)
	require.Empty(t, fePull.buildCalls())

	// Build failure is surfaced clearly and leaves image absent.
	feBuild := newFakeEngine(t)
	feBuild.markImage("rtguard:local")
	feBuild.markImage("pwnix-sandbox-web:local")
	feBuild.markImage(labSliverBaseImageRef)
	mBuild := NewManager(feBuild.client(t), t.TempDir())
	feBuild.fail("image-build", http.StatusInternalServerError)
	err = mBuild.EnsureLabSliverImage(context.Background())
	require.Error(t, err)
	require.Contains(t, err.Error(), "build failed")
	require.False(t, feBuild.imagePresent(LabSliverImage))

	// Post-build missing image fails closed.
	feDrop := newFakeEngine(t)
	feDrop.markImage("rtguard:local")
	feDrop.markImage("pwnix-sandbox-web:local")
	feDrop.markImage(labToolsBaseImageRef)
	mDrop := NewManager(feDrop.client(t), t.TempDir())
	feDrop.dropBuiltTag = LabToolsImage
	err = mDrop.EnsureLabToolsImage(context.Background())
	require.Error(t, err)
	require.Contains(t, err.Error(), "image missing after build")
}

func TestLabToolCapabilitiesAndSkips(t *testing.T) {
	versions := LabToolVersions()
	require.Equal(t, phase3.AtomicPinnedCommit, versions["atomic-red-team"])
	require.Equal(t, phase3.ResponderPinnedVersion, versions["responder"])
	require.Equal(t, phase3.SliverPinnedVersion, versions["sliver"])
	require.Equal(t, phase3.PivotChiselVersion, versions["chisel"])
	require.Equal(t, phase3.PivotLigoloVersion, versions["ligolo-ng"])

	licenses := LabToolLicenses()
	require.Equal(t, "MIT", licenses["atomic-red-team"])
	require.Equal(t, "GPL-3.0-only", licenses["responder"])
	require.Equal(t, "GPL-3.0", licenses["sliver"])
	require.Equal(t, "MIT", licenses["chisel"])
	require.Equal(t, "GPL-3.0", licenses["ligolo-ng"])
	require.Equal(t, "BSD-3-Clause", licenses["rubeus"])
	require.Equal(t, "CC-BY-4.0", licenses["mimikatz"])
	require.Equal(t, "LGPL-2.1-or-later", licenses["wine"])
	require.Equal(t, "MIT", licenses["hashcat"])

	// Defensive copies.
	versions["sliver"] = "tampered"
	require.Equal(t, phase3.SliverPinnedVersion, LabToolVersions()["sliver"])
	licenses["sliver"] = "tampered"
	require.Equal(t, "GPL-3.0", LabToolLicenses()["sliver"])

	// Omitted images are not registered and fail closed with no lazy builder.
	imageSkips := LabImageCapabilitySkips()
	require.NotEmpty(t, imageSkips)
	byImage := map[string]ToolCapabilitySkip{}
	for _, skip := range imageSkips {
		require.NotEmpty(t, skip.ImageRef)
		require.NotEmpty(t, skip.Tool)
		require.NotEmpty(t, skip.Reason)
		byImage[skip.ImageRef] = skip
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
	for _, ref := range []string{phase3.ImageCaldera, phase3.ImageMythic, phase3.ImageEmpire} {
		require.Contains(t, byImage, ref)
	}
	_, wineSkipped := LabImageSkipFor(phase3.ImageLabWine)
	require.False(t, wineSkipped, "pwnix-lab-wine is now a registered U3 helper image")
	wineSpec, wineOK := LookupToolImage(phase3.ImageLabWine)
	require.True(t, wineOK, "pwnix-lab-wine:local must be registered")
	require.Contains(t, wineSpec.BuildFiles, "windows-tools/rt-winrm-helper")
	imageSkips[0].Reason = "tampered"
	require.NotEqual(t, "tampered", LabImageCapabilitySkips()[0].Reason)

	// Skipped ephemeral manifests are absent from the tool catalog and have
	// exact reasons; verified images are registered.
	toolSkips := LabToolCapabilitySkips()
	require.NotEmpty(t, toolSkips)
	seen := map[string]bool{}
	for _, skip := range toolSkips {
		require.NotEmpty(t, skip.Reason)
		require.NotEmpty(t, skip.Manifest)
		require.False(t, seen[skip.Manifest], "duplicate skip %s", skip.Manifest)
		seen[skip.Manifest] = true
		_, present := toolcatalog.Get(skip.Manifest)
		require.False(t, present, "skipped manifest %s must be absent", skip.Manifest)
	}
	for _, name := range []string{"hashcat_crack"} {
		require.True(t, seen[name], "expected skip entry for %s", name)
	}
	for _, name := range []string{"metasploit_run", "rubeus_action", "mimikatz_action", "sharphound_collect"} {
		require.False(t, seen[name], "verified manifest %s must not be skipped", name)
		_, present := toolcatalog.Get(name)
		require.True(t, present, "verified manifest %s must be present", name)
	}
	require.False(t, seen["metasploit_run"], "verified metasploit_run must not be skipped")
	for _, name := range []string{"atomic_run", "metasploit_run"} {
		_, present := toolcatalog.Get(name)
		require.True(t, present, "verified manifest %s must be present", name)
	}
	for _, ref := range []string{LabToolsImage, LabSliverImage, LabPivotImage, LabWineImage} {
		spec, ok := LookupToolImage(ref)
		require.True(t, ok, "verified image %s must be registered", ref)
		require.NotEmpty(t, spec.BaseImageRef)
		require.NotEmpty(t, spec.Dockerfile)
		require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), spec.Checksum)
	}
}
