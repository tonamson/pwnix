package sandbox

import (
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/phase3"
	"pwnix/internal/toolcatalog"
)

func TestPhaseToolImagesCanonicalManifestRefsAndSkips(t *testing.T) {
	// Registered canonical C2/pivot/lab images carry pinned bases, embedded
	// Dockerfiles and sha256 checksums.
	for _, ref := range []string{LabToolsImage, LabSliverImage, LabPivotImage} {
		spec, ok := LookupToolImage(ref)
		require.True(t, ok, "canonical image %s must be registered lazily", ref)
		require.Equal(t, ref, spec.ImageRef)
		require.Regexp(t, regexp.MustCompile(`^[a-z0-9.-]+:[0-9a-z.-]+@sha256:[0-9a-f]{64}$`), spec.BaseImageRef)
		require.NotEmpty(t, spec.Dockerfile)
		require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), spec.Checksum)
		require.Contains(t, spec.Dockerfile, "USER 65532:65532")
		require.NotContains(t, strings.ToLower(spec.Dockerfile), ":latest")
		for _, forbidden := range []string{"--privileged", "network_mode: host", "cap_add", "/var/run/docker.sock"} {
			require.NotContains(t, strings.ToLower(spec.Dockerfile), forbidden, "%s must not request host privileges", ref)
		}
	}
	// The pinned Atomic catalog is baked at the canonical /opt/pwnix-atomic path
	// in both the repo Dockerfile and the embedded lazy builder.
	spec, ok := LookupToolImage(LabToolsImage)
	require.True(t, ok)
	require.Contains(t, spec.Dockerfile, "COPY --from=builder /out/atomic-red-team /opt/pwnix-atomic")
	require.Contains(t, string(m7RepoFile(t, "docker/lab-tools.Dockerfile")), "COPY --from=builder /out/atomic-red-team /opt/pwnix-atomic")
	require.Equal(t, spec.Dockerfile, string(m7RepoFile(t, "docker/lab-tools.Dockerfile")))
	require.Contains(t, spec.Dockerfile, "chmod -R a+rX /opt/atomic-red-team /opt/pwnix-atomic")
	require.Contains(t, spec.Dockerfile, "test -f /opt/pwnix-atomic/atomics/T1016/T1016.yaml")
	require.Contains(t, spec.Dockerfile, "test -r /opt/pwnix-atomic/atomics/T1016/T1016.yaml")

	// The rtw worker image also bakes the same pinned six-technique Linux
	// Atomic catalog at /opt/pwnix-atomic with readable permissions, and
	// compose passes PWNIX_ATOMIC_DIR to the worker.
	pwnixwDockerfile := string(m7RepoFile(t, "docker/pwnixw.Dockerfile"))
	for _, want := range []string{
		"ARG ATOMIC_COMMIT=" + phase3.AtomicPinnedCommit,
		"ARG ATOMIC_SHA256=" + phase3.AtomicPinnedTarballSHA256,
		"ARG ATOMIC_LICENSE_SHA256=" + phase3.AtomicLicenseSHA256,
		"for t in T1016 T1033 T1049 T1057 T1082 T1083; do",
		"COPY --from=atomic-builder /out/atomic-red-team /opt/pwnix-atomic",
		"chmod -R a+rX /opt/pwnix-atomic",
		"test -f /opt/pwnix-atomic/atomics/T1016/T1016.yaml",
		"test -r /opt/pwnix-atomic/atomics/T1016/T1016.yaml",
	} {
		require.Contains(t, pwnixwDockerfile, want)
	}
	compose := string(m7RepoFile(t, "compose.yaml"))
	require.Contains(t, compose, `PWNIX_ATOMIC_DIR: "${PWNIX_ATOMIC_DIR:-${RT_ATOMIC_DIR:-/opt/pwnix-atomic/atomics}}"`)

	// Canonical pinned cloud images (including separate GPL ScoutSuite image).
	for _, ref := range []string{cloudToolsImage, cloudScoutsuiteImage} {
		spec, ok := LookupToolImage(ref)
		require.True(t, ok, "canonical cloud image %s must be registered lazily", ref)
		require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), spec.Checksum)
		require.Contains(t, spec.Dockerfile, "USER 65532:65532")
	}
	require.NotContains(t, strings.ToLower(cloudToolsDockerfile), "scoutsuite")
	require.Contains(t, strings.ToLower(cloudScoutsuiteDockerfile), "scoutsuite")

	// Manifests must point at the canonical image names only.
	for _, name := range []string{"atomic_run", "metasploit_run"} {
		m, ok := toolcatalog.Get(name)
		require.True(t, ok, name)
		require.Equal(t, LabToolsImage, m.Image, name)
	}
	for _, tc := range []struct{ name, image string }{
		{"prowler_scan", cloudToolsImage},
		{"pacu_action", cloudToolsImage},
		{"stratus_run", cloudToolsImage},
		{"cloud_enum_scan", cloudToolsImage},
		{"scoutsuite_scan", cloudScoutsuiteImage},
	} {
		m, ok := toolcatalog.Get(tc.name)
		require.True(t, ok, tc.name)
		require.Equal(t, tc.image, m.Image, tc.name)
	}

	// Unpinnable/unsafe images are documented skips and fail closed with no
	// lazy builder registration.
	skips := LabImageCapabilitySkips()
	byImage := map[string]ToolCapabilitySkip{}
	for _, skip := range skips {
		byImage[skip.ImageRef] = skip
		require.NotEmpty(t, skip.Reason)
		_, registered := LookupToolImage(skip.ImageRef)
		require.False(t, registered, "skipped image %s must not be registered", skip.ImageRef)
	}
	require.NotContains(t, byImage, phase3.ImageLabWine, "pwnix-lab-wine is now a registered U3 helper image")
	_, wineRegistered := LookupToolImage(phase3.ImageLabWine)
	require.True(t, wineRegistered, "pwnix-lab-wine:local must be registered")
	require.Contains(t, byImage, phase3.ImageCaldera)
	require.Contains(t, byImage, phase3.ImageMythic)
	require.Contains(t, byImage, phase3.ImageEmpire)
	require.Contains(t, byImage[phase3.ImageCaldera].Reason, "plugins/stockpile")
	require.Empty(t, phase3.ResponderUnavailableReason, "Responder is implemented by the real lab wrapper")
	require.Contains(t, phase3.HashcatUnavailableReason, "CPU-only")

	// Shared sandbox limits schema bounds remain 32..2048 and effective pids
	// clamp at the hard execution cap 1024.
	for _, manifest := range []string{"atomic_run", "metasploit_run"} {
		m, ok := toolcatalog.Get(manifest)
		require.True(t, ok, manifest)
		require.NotNil(t, m.SandboxLimits)
		require.GreaterOrEqual(t, m.SandboxLimits.PidsLimit, 32)
		require.LessOrEqual(t, m.SandboxLimits.PidsLimit, 2048)
		require.GreaterOrEqual(t, m.SandboxLimits.MemoryBytes, int64(64<<20))
		require.LessOrEqual(t, m.SandboxLimits.MemoryBytes, int64(4<<30))
	}
}
