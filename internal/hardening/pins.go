// Package hardening contains the U6 image-pin manifest and fail-closed
// verification scanner for Pwnix container builds.
package hardening

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// PinViolation describes one image-pin or pin-manifest rule failure.
type PinViolation struct {
	Path   string `json:"path"`
	Line   int    `json:"line,omitempty"`
	Ref    string `json:"ref,omitempty"`
	Reason string `json:"reason"`
}

// ImagePin is one registry-confirmed external image digest.
type ImagePin struct {
	Name       string
	Tag        string
	Digest     string
	VerifiedAt string
	Source     string
}

// EmbeddedConstant registers one embedded Dockerfile or base-image constant
// that lives in non-test Go source under internal/sandbox or internal/runtime.
type EmbeddedConstant struct {
	Name           string
	File           string
	Kind           string // "dockerfile" or "base"
	RepoDockerfile string // required for synced embedded Dockerfiles
	BaseDigests    []string
	Digest         string // expected digest for kind "base"
}

// CanonicalImage describes one canonical local tool/service image.
type CanonicalImage struct {
	ImageRef       string
	Dockerfile     string
	EmbeddedConst  string
	BuildStatus    string // "verified" or "skipped"
	BuildSource    string
	SkipReason     string
	CapabilityTest string
	VerifiedAt     string
}

// SkipEntry documents a canonical image whose live build/availability is not
// claimed by this task, with an exact reason and capability test.
type SkipEntry struct {
	Name           string
	Reason         string
	CapabilityTest string
}

// PackagePin records one exact verified apk package pin for a Dockerfile.
type PackagePin struct {
	Image   string
	Package string
	Version string
}

// PackageLimitation documents a Dockerfile whose remaining unpinned apk
// package versions are resolved from the digest-pinned base at build time.
type PackageLimitation struct {
	Path   string
	Reason string
}

// PinManifest is the single U6 source of truth for external verified image
// digests, embedded Dockerfile/base constants, canonical local images, and
// documented skips/limitations.
type PinManifest struct {
	Images             []ImagePin
	Dockerfiles        []string
	Embedded           []EmbeddedConstant
	Canonical          []CanonicalImage
	Skips              []SkipEntry
	PackagePins        []PackagePin
	PackageLimitations []PackageLimitation
}

const (
	digestAlpine322        = "sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"
	digestGolang126        = "sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe"
	digestNode26Alpine     = "sha256:01355dab29982267565decbea1a3aa4a033dc5ab3452ad4df1fe412562b4bbbf"
	digestDockerDind       = "sha256:2e5afaf0dca61bfd7da2939d4d446772b9fdcd2f9da0d18a4613d4a454dfb30c"
	digestDebianBookworm   = "sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c"
	digestNode2422Bookworm = "sha256:be8204d4bd327363357f532187b752ff62759c31bedf98e9e18fc08c9cbd605c"
	digestPython312Slim    = "sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2"
	digestPlaywright       = "sha256:6e51ecafc37cbc4a35e851b5610767561f89e7f0de7d2e91032b74a24f854199"
	digestFoundry          = "sha256:629bebb49d1ba44a52a9fc14229dd58930e3193b4b206ae43ad00089e9ead95b"
	digestSolana           = "sha256:098806e64d44bccdbedbf07c2edabd1c850b92c8a4a0f81eba9c789034813db6"
	digestBitcoin          = "sha256:45002e8f1e4abde81dc92117e91972352b5d2df171126a4a6a827f7eccb10d5b"
	digestLocalstack       = "sha256:17c2f79ca4e1f804eb912291a19713d4134806325ef0d21d4c1053161dfa72d0"
	digestGradle           = "sha256:682c0245826af1e6f5f7b95306cc7039d3d8d8e8de06b1a330e6f9015ee757a0"
	digestJuiceShop        = "sha256:4ad6595d7d2163136f8e54aaf6a38dea37aa1d470f46cd4da1160e659f6ccccd"
	digestWebGoat          = "sha256:95c23e70502d0e0e11a826a73889e2ca93f965171202c17c0c59353ba67be86a"
	digestWrongSecrets     = "sha256:5ab30e8d472d7d12ba06bee7a94ea641248b9070373abca2c552391d8e1aaa94"
	digestOWASPBenchmark   = "sha256:a05b4659d3b489222cc1552c58497171819cc541a22568895c9134cfbf725908"
	digestWebDVWA          = "sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7"
	digestComposeDVWA      = "sha256:563ed76f172b2199824bf02a091c22187f9b3771ad022a887979e0bf34ed9d1d"
	digestMariaDB11        = "sha256:2b25eed044d8a905fc485627cd479a424b44561ae5f5a39b63cc3e89edbb20d8"
	digestBwapp            = "sha256:2f41183ea9f9e8fb36678d7a2a0c8a9db9a59f4569cee02fe6664b419b2600ee"

	task1BuildSkipReason = "build_not_verified_in_task1: Dockerfile base digest and embedded sync are verified by CheckImagePins; no lazy dind build was run in U6 Task 1, so live availability remains unverified until the guarded live build recorded in the Task 10 digest-pinning guide"
)

var (
	verifiedDate = "2026-12-23"

	// DefaultPinManifest is the repository pin manifest. Every digest here was
	// confirmed against the registry with docker buildx imagetools inspect on
	// 2026-12-23 (or reused only after the same confirmation).
	DefaultPinManifest = buildDefaultPinManifest()

	pinnedRefRE      = regexp.MustCompile(`^[^@\s]+@sha256:[0-9a-f]{64}$`)
	digestRE         = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	localRefRE       = regexp.MustCompile(`^(?:pwnix-[a-z0-9-]+|rtguard|rtnet):local$`)
	localRefFindRE   = regexp.MustCompile(`(?:pwnix-[a-z0-9-]+|rtguard|rtnet):local`)
	baseConstNameRE  = regexp.MustCompile(`(?i)^(?:baseImageRef|[A-Za-z0-9_]*BaseImageRef|[A-Za-z0-9_]*BaseImageDigest|[A-Za-z0-9_]*BuildImageRef)$`)
	dockerfileFromRE = regexp.MustCompile(`(?mi)^[ \t]*FROM[ \t]+\S+`)
	// Generic Go image-reference discovery patterns (no repository allowlist):
	goPinnedRefRE   = regexp.MustCompile(`[A-Za-z0-9][A-Za-z0-9._/-]*(?::[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}`)
	goKnownBaseRE   = regexp.MustCompile(`(?i)\b(?:alpine|golang|node|docker|debian|python|ubuntu|redis|postgres|gradle)(?::[a-z0-9._-]+(?:@sha256:[0-9a-f]{64})?|@sha256:[0-9a-f]{64})`)
	goRegistryRE    = regexp.MustCompile(`(?i)\b(?:mcr\.microsoft\.com|ghcr\.io|gcr\.io|docker\.io|public\.ecr\.aws|quay\.io|registry\.k8s\.io|[a-z0-9-]+(?:\.[a-z0-9-]+)+)(?::[0-9]+)?/[a-z0-9._/-]+(?::[a-z0-9._-]+)?(?:@sha256:[0-9a-f]{64})?`)
	goKnownRepoRE   = regexp.MustCompile(`(?i)\b(?:localstack/localstack|solanalabs/solana|bitcoin/bitcoin|webgoat/webgoat|owasp/benchmark|vulnerables/web-dvwa|bkimminich/juice-shop|jeroenwillemsen/wrongsecrets)(?::[a-z0-9._-]+|@sha256:[0-9a-f]{64})`)
	imageTestFuncRE = regexp.MustCompile(`(?m)^func[ \t]+(Test[A-Za-z0-9_]+)[ \t]*\(`)
)

func defaultImagePins() []ImagePin {
	mk := func(name, tag, digest string) ImagePin {
		return ImagePin{
			Name: name, Tag: tag, Digest: digest,
			VerifiedAt: verifiedDate,
			Source:     "docker buildx imagetools inspect " + name + "@" + digest,
		}
	}
	return []ImagePin{
		mk("alpine", "3.22", digestAlpine322),
		mk("golang", "1.26-alpine", digestGolang126),
		mk("node", "26-alpine", digestNode26Alpine),
		mk("docker", "29-dind", digestDockerDind),
		mk("debian", "bookworm-slim", digestDebianBookworm),
		mk("node", "24.22.1-bookworm-slim", digestNode2422Bookworm),
		mk("python", "3.12-slim-bookworm", digestPython312Slim),
		mk("mcr.microsoft.com/playwright", "v1.66.1-noble", digestPlaywright),
		mk("ghcr.io/foundry-rs/foundry", "v1.4.1", digestFoundry),
		mk("solanalabs/solana", "v1.18.26", digestSolana),
		mk("bitcoin/bitcoin", "28.0", digestBitcoin),
		mk("localstack/localstack", "4.0.3", digestLocalstack),
		mk("gradle", "8.9-jdk17", digestGradle),
		mk("bkimminich/juice-shop", "", digestJuiceShop),
		mk("webgoat/webgoat", "", digestWebGoat),
		mk("jeroenwillemsen/wrongsecrets", "", digestWrongSecrets),
		mk("owasp/benchmark", "", digestOWASPBenchmark),
		mk("vulnerables/web-dvwa", "", digestWebDVWA),
		mk("ghcr.io/digininja/dvwa", "latest", digestComposeDVWA),
		mk("mariadb", "11", digestMariaDB11),
		mk("raesene/bwapp", "latest", digestBwapp),
	}
}

func buildDefaultPinManifest() PinManifest {
	m := PinManifest{
		Images: defaultImagePins(),
		Dockerfiles: []string{
			"docker/android-tools.Dockerfile",
			"docker/apt-tools.Dockerfile",
			"docker/cloud-scoutsuite.Dockerfile",
			"docker/cloud-tools.Dockerfile",
			"docker/crypto-btc.Dockerfile",
			"docker/crypto-evm.Dockerfile",
			"docker/crypto-lab-target.Dockerfile",
			"docker/crypto-solana.Dockerfile",
			"docker/data-pack.Dockerfile",
			"docker/desktop-tools.Dockerfile",
			"docker/exfil-tools.Dockerfile",
			"docker/gotool-race.Dockerfile",
			"docker/implant-builder.Dockerfile",
			"docker/payload-builder.Dockerfile",
			"docker/identity-tools.Dockerfile",
			"docker/k8s-tools.Dockerfile",
			"docker/endpoint-tools.Dockerfile",
			"docker/tor.Dockerfile",
			"docker/gotool.Dockerfile",
			"docker/intel-tools.Dockerfile",
			"docker/lab-apt-member.Dockerfile",
			"docker/lab-iap/Dockerfile",
			"docker/lab-owasp-benchmark.Dockerfile",
			"docker/lab-research-fixtures.Dockerfile",
			"docker/lab-samba-ad.Dockerfile",
			"docker/lab-services/pivot.Dockerfile",
			"docker/lab-services/sliver.Dockerfile",
			"docker/lab-tools.Dockerfile",
			"docker/lab-web-dvwa.Dockerfile",
			"docker/lab-webgoat.Dockerfile",
			"docker/lab-wine-runner.Dockerfile",
			"docker/lab-xenforo-apk/Dockerfile",
			"docker/lab-xenforo/Dockerfile",
			"docker/mitm/Dockerfile",
			"docker/mobile-lab.Dockerfile",
			"docker/oast.Dockerfile",
			"docker/pwnixd.Dockerfile",
			"docker/pwnixguard.Dockerfile",
			"docker/pwnixnet.Dockerfile",
			"docker/pwnixw.Dockerfile",
			"docker/qemu-runner.Dockerfile",
			"docker/rea-tools.Dockerfile",
			"docker/recon-pcap.Dockerfile",
			"docker/recon-web-gpl.Dockerfile",
			"docker/recon-web.Dockerfile",
			"docker/web-dev.Dockerfile",
			"docker/web-e2e.Dockerfile",
			"docker/web2-tools.Dockerfile",
		},
	}

	dfConst := func(name, file, repo string, base []string) EmbeddedConstant {
		return EmbeddedConstant{Name: name, File: file, Kind: "dockerfile", RepoDockerfile: repo, BaseDigests: base}
	}
	baseConst := func(name, file, digest string) EmbeddedConstant {
		return EmbeddedConstant{Name: name, File: file, Kind: "base", Digest: digest}
	}
	imageConst := func(name, file, digest string) EmbeddedConstant {
		return EmbeddedConstant{Name: name, File: file, Kind: "image", Digest: digest}
	}
	alpine := digestAlpine322
	golang := digestGolang126
	bookworm := digestDebianBookworm
	node24 := digestNode2422Bookworm
	python := digestPython312Slim
	m.Embedded = []EmbeddedConstant{
		dfConst("guardDockerfile", "internal/sandbox/manager.go", "", []string{alpine}),
		dfConst("sandboxDockerfile", "internal/sandbox/manager.go", "", []string{alpine}),
		baseConst("baseImageRef", "internal/sandbox/manager.go", alpine),

		dfConst("intelToolsDockerfile", "internal/sandbox/inteltools.go", "docker/intel-tools.Dockerfile", []string{alpine}),
		baseConst("intelToolsBaseImageRef", "internal/sandbox/inteltools.go", alpine),

		dfConst("aptToolsDockerfile", "internal/sandbox/apttools.go", "docker/apt-tools.Dockerfile", []string{alpine}),
		baseConst("aptToolsBaseImageRef", "internal/sandbox/apttools.go", alpine),

		dfConst("cloudToolsDockerfile", "internal/sandbox/cloudtools.go", "docker/cloud-tools.Dockerfile", []string{alpine}),
		dfConst("cloudScoutsuiteDockerfile", "internal/sandbox/cloudtools.go", "docker/cloud-scoutsuite.Dockerfile", []string{alpine}),
		baseConst("cloudToolsBaseImageRef", "internal/sandbox/cloudtools.go", alpine),
		baseConst("cloudScoutsuiteBaseImageRef", "internal/sandbox/cloudtools.go", alpine),

		dfConst("mitmDockerfile", "internal/sandbox/mitmtools.go", "docker/mitm/Dockerfile", []string{python}),
		baseConst("MITMToolsBaseImageRef", "internal/sandbox/mitmtools.go", python),
		baseConst("MITMBaseImageDigest", "internal/sandbox/mitmtools.go", python),

		dfConst("labWineDockerfile", "internal/sandbox/labwine.go", "docker/lab-wine-runner.Dockerfile", []string{python}),
		baseConst("labWineBaseImageRef", "internal/sandbox/labwine.go", python),

		dfConst("androidToolsDockerfile", "internal/sandbox/mobiletools.go", "docker/android-tools.Dockerfile", []string{bookworm}),
		dfConst("mobileLabDockerfile", "internal/sandbox/mobiletools.go", "docker/mobile-lab.Dockerfile", []string{node24}),
		baseConst("AndroidToolsBaseImageRef", "internal/sandbox/mobiletools.go", bookworm),
		baseConst("MobileLabBaseImageRef", "internal/sandbox/mobiletools.go", node24),

		dfConst("rtnetDockerfile", "internal/sandbox/netguard.go", "docker/pwnixnet.Dockerfile", []string{alpine}),

		dfConst("dataPackDockerfile", "internal/sandbox/datapack.go", "docker/data-pack.Dockerfile", []string{alpine}),
		baseConst("dataPackBaseImageRef", "internal/sandbox/datapack.go", alpine),

		dfConst("desktopToolsDockerfile", "internal/sandbox/desktoptools.go", "docker/desktop-tools.Dockerfile", []string{node24}),
		baseConst("DesktopToolsBaseImageRef", "internal/sandbox/desktoptools.go", node24),
		imageConst("DesktopToolsBrowserImageRef", "internal/sandbox/desktoptools.go", digestPlaywright),

		dfConst("oastDockerfile", "internal/sandbox/oastimage.go", "docker/oast.Dockerfile", []string{alpine}),
		baseConst("oastBaseImageRef", "internal/sandbox/oastimage.go", alpine),

		dfConst("labToolsDockerfile", "internal/sandbox/labtools.go", "docker/lab-tools.Dockerfile", []string{alpine}),
		dfConst("labSliverDockerfile", "internal/sandbox/labtools.go", "docker/lab-services/sliver.Dockerfile", []string{alpine}),
		dfConst("labPivotDockerfile", "internal/sandbox/labtools.go", "docker/lab-services/pivot.Dockerfile", []string{alpine}),
		baseConst("labToolsBaseImageRef", "internal/sandbox/labtools.go", alpine),
		baseConst("labSliverBaseImageRef", "internal/sandbox/labtools.go", alpine),
		baseConst("labPivotBaseImageRef", "internal/sandbox/labtools.go", alpine),

		dfConst("reaToolsDockerfile", "internal/sandbox/reatools.go", "docker/rea-tools.Dockerfile", []string{node24}),
		baseConst("REAToolsBaseImageRef", "internal/sandbox/reatools.go", node24),

		dfConst("implantBuilderDockerfile", "internal/sandbox/implantbuilder.go", "docker/implant-builder.Dockerfile", []string{alpine, golang}),
		baseConst("ImplantBuilderBaseImageRef", "internal/sandbox/implantbuilder.go", alpine),
		baseConst("ImplantBuilderBuildImageRef", "internal/sandbox/implantbuilder.go", golang),
		dfConst("payloadBuilderDockerfile", "internal/sandbox/payloadbuilder.go", "docker/payload-builder.Dockerfile", []string{alpine, golang}),
		baseConst("PayloadBuilderBaseImageRef", "internal/sandbox/payloadbuilder.go", alpine),
		baseConst("PayloadBuilderBuildImageRef", "internal/sandbox/payloadbuilder.go", golang),
		dfConst("iapLabDockerfile", "internal/sandbox/iaptools.go", "docker/lab-iap/Dockerfile", []string{bookworm, golang}),
		baseConst("IAPLabBaseImageRef", "internal/sandbox/iaptools.go", bookworm),
		baseConst("IAPLabBuildImageRef", "internal/sandbox/iaptools.go", golang),

		dfConst("web2ToolsDockerfile", "internal/sandbox/web2tools.go", "docker/web2-tools.Dockerfile", []string{alpine}),
		baseConst("web2ToolsBaseImageRef", "internal/sandbox/web2tools.go", alpine),

		dfConst("exfilToolsDockerfile", "internal/sandbox/exfiltools.go", "docker/exfil-tools.Dockerfile", []string{alpine}),
		baseConst("exfilToolsBaseImageRef", "internal/sandbox/exfiltools.go", alpine),

		dfConst("identityToolsDockerfile", "internal/sandbox/identitytools.go", "docker/identity-tools.Dockerfile", []string{alpine, golang}),
		baseConst("identityToolsBaseImageRef", "internal/sandbox/identitytools.go", alpine),
		baseConst("identityToolsBuildImageRef", "internal/sandbox/identitytools.go", golang),

		dfConst("k8sToolsDockerfile", "internal/sandbox/k8stools.go", "docker/k8s-tools.Dockerfile", []string{alpine}),
		baseConst("k8sToolsBaseImageRef", "internal/sandbox/k8stools.go", alpine),

		dfConst("endpointToolsDockerfile", "internal/sandbox/endpointtools.go", "docker/endpoint-tools.Dockerfile", []string{alpine}),
		baseConst("endpointToolsBaseImageRef", "internal/sandbox/endpointtools.go", alpine),

		dfConst("reconWebDockerfile", "internal/sandbox/reconweb.go", "docker/recon-web.Dockerfile", []string{alpine}),
		dfConst("reconWebGPLDockerfile", "internal/sandbox/reconweb.go", "docker/recon-web-gpl.Dockerfile", []string{alpine}),
		dfConst("reconPCAPDockerfile", "internal/sandbox/reconweb.go", "docker/recon-pcap.Dockerfile", []string{alpine}),
		baseConst("reconToolsBaseImageRef", "internal/sandbox/reconweb.go", alpine),
	}

	// Documented package pinning limitations for embedded/checksum-locked
	// Dockerfiles whose apk tokens are not exact-versioned.
	m.PackagePins = []PackagePin{
		{Image: "docker/gotool.Dockerfile", Package: "git", Version: "2.56.1-r0"},
		{Image: "docker/gotool.Dockerfile", Package: "ca-certificates", Version: "20261020-r0"},
		{Image: "docker/gotool.Dockerfile", Package: "python3", Version: "3.14.11-r0"},
		{Image: "docker/gotool.Dockerfile", Package: "bash", Version: "5.3.9-r2"},
		{Image: "docker/gotool.Dockerfile", Package: "gcc", Version: "15.2.0-r9"},
		{Image: "docker/gotool.Dockerfile", Package: "musl-dev", Version: "1.2.6-r9"},
		{Image: "docker/gotool-race.Dockerfile", Package: "gcc", Version: "15.2.0-r9"},
		{Image: "docker/gotool-race.Dockerfile", Package: "musl-dev", Version: "1.2.6-r9"},
		{Image: "docker/gotool-race.Dockerfile", Package: "git", Version: "2.56.1-r0"},
		{Image: "docker/gotool-race.Dockerfile", Package: "ca-certificates", Version: "20261020-r0"},
		{Image: "docker/gotool-race.Dockerfile", Package: "python3", Version: "3.14.11-r0"},
		{Image: "docker/pwnixd.Dockerfile", Package: "ca-certificates", Version: "20261020-r0"},
		{Image: "docker/pwnixguard.Dockerfile", Package: "ca-certificates", Version: "20261020-r0"},
		{Image: "docker/pwnixw.Dockerfile", Package: "ca-certificates", Version: "20261020-r0"},
		{Image: "docker/pwnixnet.Dockerfile", Package: "nftables", Version: "1.1.3-r0"},
		{Image: "docker/pwnixnet.Dockerfile", Package: "ca-certificates", Version: "20261020-r0"},
		{Image: "docker/qemu-runner.Dockerfile", Package: "qemu-system-x86_64", Version: "10.0.0-r1"},
		{Image: "docker/qemu-runner.Dockerfile", Package: "qemu-img", Version: "10.0.0-r1"},
		{Image: "docker/lab-apt-member.Dockerfile", Package: "samba-client", Version: "4.21.9-r1"},
		{Image: "docker/lab-apt-member.Dockerfile", Package: "openldap-clients", Version: "2.6.8-r0"},
		{Image: "docker/lab-apt-member.Dockerfile", Package: "krb5", Version: "1.21.3-r0"},
		{Image: "docker/lab-apt-member.Dockerfile", Package: "cifs-utils", Version: "7.3-r1"},
		{Image: "docker/lab-apt-member.Dockerfile", Package: "python3", Version: "3.12.16-r0"},
	}
	// All repo Dockerfile apk packages are exact-pinned; any shell expansion
	// or literal unpinned package requires an honest per-token limitation.
	m.PackageLimitations = nil

	// Canonical local images with Dockerfile/embedded sources. Live dind
	// builds were not executed in Task 1; they carry explicit build-skip
	// entries plus existing capability tests.
	addCanonical := func(imageRef, dockerfile, embedded, capTest, source string, skipReason string) {
		entry := CanonicalImage{
			ImageRef: imageRef, Dockerfile: dockerfile, EmbeddedConst: embedded,
			CapabilityTest: capTest, VerifiedAt: verifiedDate,
			BuildStatus: "skipped", SkipReason: skipReason, BuildSource: source,
		}
		m.Canonical = append(m.Canonical, entry)
		m.Skips = append(m.Skips, SkipEntry{Name: imageRef, Reason: skipReason, CapabilityTest: capTest})
	}
	addCanonical("pwnix-tor:local", "docker/tor.Dockerfile", "", "TestTorKillswitchAndAssets", "embedded torassets/Dockerfile; tor/nftables/su-exec versions resolved at image build from pinned Alpine base; M11 Task 3 image build/smoke not executed in this environment", "M11 Task 3 image build+smoke not executed; registration and kill-switch assets verified")
	addCanonical("pwnix-implant-builder:local", "docker/implant-builder.Dockerfile", "implantBuilderDockerfile", "TestImplantBuilderImageSpecAndSync", "embedded implantBuilderDockerfile; docker/implant-builder.Dockerfile; M12 Task 2 multi-platform builder image build not executed in this environment", "M12 Task 2 builder image build+smoke not executed; registration and embedded Dockerfile sync verified")
	addCanonical("pwnix-payload-builder:local", "docker/payload-builder.Dockerfile", "payloadBuilderDockerfile", "TestPayloadBuilderImageSpecAndSync", "embedded payloadBuilderDockerfile; docker/payload-builder.Dockerfile; M12 Task 12 multi-platform payload builder image build not executed in this environment", "M12 Task 12 payload builder image build+smoke not executed; registration and embedded Dockerfile sync verified")
	addCanonical("pwnix-tools-endpoint:local", "docker/endpoint-tools.Dockerfile", "endpointToolsDockerfile", "TestEndpointToolsImageEmbeddedSyncAndPins", "embedded endpointToolsDockerfile; docker/endpoint-tools.Dockerfile; linpeas/pspy/ssh pins pending; M10 Task 11 image build not executed in this environment", "M10 Task 11 image build+smoke not executed; registration and embedded Dockerfile sync verified")
	addCanonical("pwnix-tools-k8s:local", "docker/k8s-tools.Dockerfile", "k8sToolsDockerfile", "TestK8sToolsImageEmbeddedSyncAndPins", "embedded k8sToolsDockerfile; docker/k8s-tools.Dockerfile; kubectl/trivy pins pending; M10 Task 10 image build not executed in this environment", "M10 Task 10 image build+smoke not executed; registration and embedded Dockerfile sync verified")
	addCanonical("pwnix-tools-identity:local", "docker/identity-tools.Dockerfile", "identityToolsDockerfile", "TestIdentityToolsImageEmbeddedSyncAndPins", "embedded identityToolsDockerfile; docker/identity-tools.Dockerfile; cmd/rt-identity; M10 Task 8 image build not executed in this environment (truthful skipped status)", "M10 Task 8 image build+smoke not executed; registration and embedded Dockerfile sync verified")
	addCanonical("rtguard:local", "", "guardDockerfile", "TestEnsureImagesBuildsMissingImages", "embedded guardDockerfile in internal/sandbox/manager.go", task1BuildSkipReason)
	addCanonical("pwnix-sandbox-web:local", "", "sandboxDockerfile", "TestEnsureImagesBuildsMissingImages", "embedded sandboxDockerfile in internal/sandbox/manager.go", task1BuildSkipReason)
	addCanonical("pwnix-intel-tools:local", "docker/intel-tools.Dockerfile", "intelToolsDockerfile", "TestIntelToolsDockerfileMatchesRepoFile", "embedded intelToolsDockerfile; docker/intel-tools.Dockerfile; docs/guides/cve-research.md", task1BuildSkipReason)
	addCanonical("pwnix-tools-apt:local", "docker/apt-tools.Dockerfile", "aptToolsDockerfile", "TestAPTToolImageEmbeddedSyncAndSpec", "embedded aptToolsDockerfile; docker/apt-tools.Dockerfile; docs/guides/tool-packs.md", task1BuildSkipReason)
	addCanonical("pwnix-tools-web2:local", "docker/web2-tools.Dockerfile", "web2ToolsDockerfile", "TestWeb2ToolImageDockerfileSyncAndPins", "embedded web2ToolsDockerfile; docker/web2-tools.Dockerfile; docs/guides/tool-packs.md", task1BuildSkipReason)
	m.Canonical = append(m.Canonical, CanonicalImage{
		ImageRef: "pwnix-tools-exfil:local", Dockerfile: "docker/exfil-tools.Dockerfile",
		EmbeddedConst: "exfilToolsDockerfile", CapabilityTest: "TestExfilToolsImageEmbeddedSyncAndPins",
		VerifiedAt: "2026-12-26", BuildStatus: "verified",
		BuildSource: "M9 Task 5 host Docker build+smoke verified 2026-12-26 (curl 8.14.1-r4, dig 9.20.30-r0, smbclient 4.21.9-r1, coreutils 9.7-r1, uid 65532, /usr/local/bin/rt-exfil); embedded exfilToolsDockerfile; docker/exfil-tools.Dockerfile",
	})
	addReconVerified := func(imageRef, dockerfile, embedded, source string) {
		m.Canonical = append(m.Canonical, CanonicalImage{
			ImageRef: imageRef, Dockerfile: dockerfile, EmbeddedConst: embedded,
			CapabilityTest: "TestReconImagesEmbeddedSyncAndPins", VerifiedAt: "2026-12-25",
			BuildStatus: "verified", BuildSource: source,
		})
	}
	addReconVerified("pwnix-tools-web:local", "docker/recon-web.Dockerfile", "reconWebDockerfile", "M8 Task 2 host Docker build+smoke verified 2026-12-25 (7 binaries subfinder 2.17.0/dnsx 1.3.1/httpx 1.13.1/katana 1.9.0/gau 2.2.4/ffuf 2.3.0/nuclei 3.11.1, dig 9.20.30, curated 6084 nuclei templates, checksums.sha256); embedded reconWebDockerfile; docker/recon-web.Dockerfile")
	addReconVerified("pwnix-tools-web-gpl:local", "docker/recon-web-gpl.Dockerfile", "reconWebGPLDockerfile", "M8 Task 2 host Docker build+smoke verified 2026-12-25 (sqlmap 1.10 --version, python3 3.12.16); embedded reconWebGPLDockerfile; docker/recon-web-gpl.Dockerfile")
	addReconVerified("pwnix-tools-pcap:local", "docker/recon-pcap.Dockerfile", "reconPCAPDockerfile", "M8 Task 2 host Docker build+smoke verified 2026-12-25 (tshark 4.4.7 from pinned Alpine 3.22 tshark=4.4.7-r0); embedded reconPCAPDockerfile; docker/recon-pcap.Dockerfile")
	addCanonical("pwnix-oast:local", "docker/oast.Dockerfile", "oastDockerfile", "TestOASTImageDockerfileSyncAndPins", "embedded oastDockerfile; docker/oast.Dockerfile; docs/guides/tool-packs.md", task1BuildSkipReason)
	addCanonical("pwnix-data:local", "docker/data-pack.Dockerfile", "dataPackDockerfile", "TestDataPackImageEmbeddedSyncAndPins", "embedded dataPackDockerfile; docker/data-pack.Dockerfile; docs/guides/tool-packs.md", task1BuildSkipReason)
	addCanonical("pwnix-cloud-tools:local", "docker/cloud-tools.Dockerfile", "cloudToolsDockerfile", "TestCloudToolsDockerfileSyncAndPins", "embedded cloudToolsDockerfile; docker/cloud-tools.Dockerfile; docs/guides/cloud-pack.md", task1BuildSkipReason)
	addCanonical("pwnix-cloud-scoutsuite:local", "docker/cloud-scoutsuite.Dockerfile", "cloudScoutsuiteDockerfile", "TestM7CloudImageScoutsuiteDockerfileSyncAndPins", "embedded cloudScoutsuiteDockerfile; docker/cloud-scoutsuite.Dockerfile; docs/guides/cloud-pack.md", task1BuildSkipReason)
	addCanonical("pwnix-lab-tools:local", "docker/lab-tools.Dockerfile", "labToolsDockerfile", "TestLabToolsImageSyncAndPins", "embedded labToolsDockerfile; docker/lab-tools.Dockerfile; docs/guides/phase3-lab.md", task1BuildSkipReason)
	addCanonical("pwnix-lab-wine:local", "docker/lab-wine-runner.Dockerfile", "labWineDockerfile", "TestLabWineImageSyncPinsAndRegistration", "embedded labWineDockerfile; docker/lab-wine-runner.Dockerfile; docs/guides/phase3-lab.md", task1BuildSkipReason)
	addCanonical("pwnix-lab-sliver:local", "docker/lab-services/sliver.Dockerfile", "labSliverDockerfile", "TestLabSliverImageSyncAndPins", "embedded labSliverDockerfile; docker/lab-services/sliver.Dockerfile; docs/guides/phase3-lab.md", task1BuildSkipReason)
	addCanonical("pwnix-lab-pivot:local", "docker/lab-services/pivot.Dockerfile", "labPivotDockerfile", "TestLabPivotImageSyncAndPins", "embedded labPivotDockerfile; docker/lab-services/pivot.Dockerfile; docs/guides/phase3-lab.md", task1BuildSkipReason)
	addCanonical("rtnet:local", "docker/pwnixnet.Dockerfile", "rtnetDockerfile", "TestRtnetDockerfileMatchesRepoFile", "embedded rtnetDockerfile; docker/pwnixnet.Dockerfile; docs/guides/l3-gateway.md", task1BuildSkipReason)
	addCanonical("pwnix-tools-rea:local", "docker/rea-tools.Dockerfile", "reaToolsDockerfile", "TestREAToolsDockerfileSyncAndPins", "embedded reaToolsDockerfile; docker/rea-tools.Dockerfile; docs/guides/platform-lab.md", task1BuildSkipReason)
	addCanonical("pwnix-mitm:local", "docker/mitm/Dockerfile", "mitmDockerfile", "TestMITMToolsDockerfileSyncPinsAndLazyImage", "embedded mitmDockerfile; docker/mitm/Dockerfile; docs/guides/evidence-capture.md", task1BuildSkipReason)
	addCanonical("pwnix-android-tools:local", "docker/android-tools.Dockerfile", "androidToolsDockerfile", "TestAndroidToolsImageEmbeddedSyncAndPins", "embedded androidToolsDockerfile; docker/android-tools.Dockerfile; docs/guides/platform-lab.md", task1BuildSkipReason)
	addCanonical("pwnix-mobile-lab:local", "docker/mobile-lab.Dockerfile", "mobileLabDockerfile", "TestMobileLabImageEmbeddedSyncAndPins", "embedded mobileLabDockerfile; docker/mobile-lab.Dockerfile; docs/guides/platform-lab.md", task1BuildSkipReason)
	addCanonical("pwnix-desktop-tools:local", "docker/desktop-tools.Dockerfile", "desktopToolsDockerfile", "TestDesktopDockerfileSyncAndPins", "embedded desktopToolsDockerfile; docker/desktop-tools.Dockerfile; docs/guides/platform-lab.md", task1BuildSkipReason)
	addCanonical("pwnix-lab-iap:local", "docker/lab-iap/Dockerfile", "iapLabDockerfile", "TestIAPDockerfileSyncPinsAndLabels", "embedded iapLabDockerfile; docker/lab-iap/Dockerfile; docs/guides/iap-lab.md", task1BuildSkipReason)
	addCanonical("pwnix-qemu-runner:local", "docker/qemu-runner.Dockerfile", "", "TestQEMUHelperFailureCleansUpAndDockerfile", "docker/qemu-runner.Dockerfile; internal/runtime/qemu_test.go", task1BuildSkipReason)
	addCanonical("pwnix-crypto-lab-target:local", "docker/crypto-lab-target.Dockerfile", "", "TestLabSpecsNeverMainnetAndImagesPinned", "docker/crypto-lab-target.Dockerfile; internal/cryptoproof/lab/embedded.go", task1BuildSkipReason)
	addCanonical("pwnix-tools-crypto-evm:local", "docker/crypto-evm.Dockerfile", "", "TestImagePinManifest", "docker/crypto-evm.Dockerfile; docs/guides/crypto-impact-proof.md", task1BuildSkipReason)
	addCanonical("pwnix-tools-crypto-solana:local", "docker/crypto-solana.Dockerfile", "", "TestImagePinManifest", "docker/crypto-solana.Dockerfile; docs/guides/crypto-impact-proof.md", task1BuildSkipReason)
	addCanonical("pwnix-tools-crypto-btc:local", "docker/crypto-btc.Dockerfile", "", "TestImagePinManifest", "docker/crypto-btc.Dockerfile; docs/guides/crypto-impact-proof.md", task1BuildSkipReason)
	addCanonical("pwnix-lab-xenforo:local", "docker/lab-xenforo/Dockerfile", "", "TestXenForoComposeIsolation", "docker/lab-xenforo/Dockerfile; compose.yaml", task1BuildSkipReason)
	addCanonical("pwnix-lab-xenforo-apk:local", "docker/lab-xenforo-apk/Dockerfile", "", "TestXenForoComposeIsolation", "docker/lab-xenforo-apk/Dockerfile; compose.yaml", task1BuildSkipReason)
	addCanonical("pwnix-lab-web-owasp-benchmark:local", "docker/lab-owasp-benchmark.Dockerfile", "", "TestU5LabComposeScriptsAndPinnedDockerfileContract", "docker/lab-owasp-benchmark.Dockerfile; compose.yaml", task1BuildSkipReason)
	addCanonical("pwnix-lab-web-dvwa:local", "docker/lab-web-dvwa.Dockerfile", "", "TestU5LabComposeScriptsAndPinnedDockerfileContract", "docker/lab-web-dvwa.Dockerfile; compose.yaml", task1BuildSkipReason)
	addCanonical("pwnix-lab-research-c:local", "docker/lab-research-fixtures.Dockerfile", "", "TestU5LabComposeScriptsAndPinnedDockerfileContract", "docker/lab-research-fixtures.Dockerfile; compose.yaml", task1BuildSkipReason)
	addCanonical("pwnix-lab-research-go:local", "docker/lab-research-fixtures.Dockerfile", "", "TestU5LabComposeScriptsAndPinnedDockerfileContract", "docker/lab-research-fixtures.Dockerfile; compose.yaml", task1BuildSkipReason)
	addCanonical("pwnix-lab-research-py:local", "docker/lab-research-fixtures.Dockerfile", "", "TestU5LabComposeScriptsAndPinnedDockerfileContract", "docker/lab-research-fixtures.Dockerfile; compose.yaml", task1BuildSkipReason)
	addCanonical("pwnix-lab-research-fuzz:local", "docker/lab-research-fixtures.Dockerfile", "", "TestU5LabComposeScriptsAndPinnedDockerfileContract", "docker/lab-research-fixtures.Dockerfile; compose.yaml", task1BuildSkipReason)

	// Canonical images that are genuinely unavailable/skipped (no image
	// built or registered).
	skipOnly := func(imageRef, reason, capTest string) {
		m.Canonical = append(m.Canonical, CanonicalImage{
			ImageRef: imageRef, BuildStatus: "skipped", SkipReason: reason,
			CapabilityTest: capTest, VerifiedAt: verifiedDate,
		})
		m.Skips = append(m.Skips, SkipEntry{Name: imageRef, Reason: reason, CapabilityTest: capTest})
	}
	skipOnly("pwnix-tools-browser:local",
		"optional pwnix-tools-browser:local image is intentionally skipped: no digest-pinned Chromium runtime + gowitness combination passed hardened non-root headless smoke (Chromium requires --no-sandbox); image is not registered and has no manifest or parser",
		"TestWeb2ToolImageCapabilitiesAndSkips")
	skipOnly("pwnix-lab-caldera:local",
		"pwnix-lab-caldera:local skipped: the pinned Apache Caldera 5.0.0 archive excludes required git submodules (plugins/stockpile, sandcat assets) and its unpinned pip dependency/submodule closure was not verified for a hardened single image; optional descriptor remains unavailable and fails closed",
		"TestLabToolCapabilitiesAndSkips")
	skipOnly("pwnix-lab-mythic:local",
		"pwnix-lab-mythic:local skipped: Mythic v3.4 requires a multi-container Postgres/RabbitMQ/Hasura stack and full installer flow; no single digest-pinned hardened image could be verified; optional descriptor remains unavailable and fails closed",
		"TestLabToolCapabilitiesAndSkips")
	skipOnly("pwnix-lab-empire:local",
		"pwnix-lab-empire:local skipped: BC-SECURITY/Empire 7.1.0 build requires an unpinned multi-GB PowerShell/Mono/JDK/runtime installer closure that could not be verified reproducibly; optional descriptor remains unavailable and fails closed",
		"TestLabToolCapabilitiesAndSkips")
	return m
}

// CheckImagePins scans the repository at repoRoot using DefaultPinManifest and
// returns every pin/manifest violation sorted deterministically.
func CheckImagePins(repoRoot string) ([]PinViolation, error) {
	return checkImagePinsWithManifest(repoRoot, DefaultPinManifest)
}

type refOccurrence struct {
	path   string
	line   int
	ref    string
	digest string
}

type embeddedDiscovery struct {
	file    string
	name    string
	kind    string
	line    int
	value   string
	digest  string
	evalErr error
}

type checker struct {
	root     string
	manifest PinManifest

	violations []PinViolation
	seenViol   map[string]bool

	occurrences   map[string]refOccurrence
	usedPins      map[int]bool
	discoveredDFs map[string]bool
	discoveredEmb map[string]embeddedDiscovery
	allLocalRefs  map[string]bool
	externalRefs  []refOccurrence
	testFuncs     map[string]bool
}

func checkImagePinsWithManifest(repoRoot string, manifest PinManifest) ([]PinViolation, error) {
	root, err := filepath.Abs(repoRoot)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("hardening: repo root %s is not a directory", repoRoot)
	}
	c := &checker{
		root: root, manifest: manifest,
		seenViol: map[string]bool{}, occurrences: map[string]refOccurrence{},
		usedPins: map[int]bool{}, discoveredDFs: map[string]bool{},
		discoveredEmb: map[string]embeddedDiscovery{}, allLocalRefs: map[string]bool{},
	}
	if err := c.validateManifestBasics(); err != nil {
		return nil, err
	}
	if err := c.scanDockerfiles(); err != nil {
		return nil, err
	}
	if err := c.scanEmbeddedConstants(); err != nil {
		return nil, err
	}
	if err := c.scanCompose(); err != nil {
		return nil, err
	}
	if err := c.scanScripts(); err != nil {
		return nil, err
	}
	if err := c.scanCatalogManifests(); err != nil {
		return nil, err
	}
	if err := c.discoverLocalRefs(); err != nil {
		return nil, err
	}
	testFuncs, err := collectTestFunctions(root)
	if err != nil {
		return nil, err
	}
	c.testFuncs = testFuncs
	c.finalizeManifestChecks()
	sort.SliceStable(c.violations, func(i, j int) bool {
		a, b := c.violations[i], c.violations[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Ref != b.Ref {
			return a.Ref < b.Ref
		}
		return a.Reason < b.Reason
	})
	if c.violations == nil {
		c.violations = []PinViolation{}
	}
	return c.violations, nil
}

func (c *checker) add(path string, line int, ref, reason string) {
	path = filepath.ToSlash(path)
	key := fmt.Sprintf("%s|%d|%s|%s", path, line, ref, reason)
	if c.seenViol[key] {
		return
	}
	c.seenViol[key] = true
	c.violations = append(c.violations, PinViolation{Path: path, Line: line, Ref: ref, Reason: reason})
}

func (c *checker) rel(abs string) string {
	if rel, err := filepath.Rel(c.root, abs); err == nil && !strings.HasPrefix(rel, "..") {
		return filepath.ToSlash(rel)
	}
	return filepath.ToSlash(abs)
}

func (c *checker) validateManifestBasics() error {
	seenTags := map[string]string{}
	seenPins := map[string]bool{}
	for i, pin := range c.manifest.Images {
		if strings.TrimSpace(pin.Name) == "" {
			c.add("pin-manifest", 0, "", fmt.Sprintf("image pin #%d has empty repository name", i))
			continue
		}
		if !digestRE.MatchString(pin.Digest) {
			c.add("pin-manifest", 0, pin.Name, fmt.Sprintf("image pin %s has invalid digest %q (need sha256:<64 lowercase hex>)", pin.Name, pin.Digest))
		}
		if strings.TrimSpace(pin.VerifiedAt) == "" || strings.TrimSpace(pin.Source) == "" {
			c.add("pin-manifest", 0, pin.Name, fmt.Sprintf("image pin %s lacks verification date/source metadata", pin.Name))
		}
		key := pin.Name + ":" + pin.Tag
		if prev, ok := seenTags[key]; ok {
			if prev != pin.Digest {
				c.add("pin-manifest", 0, key, fmt.Sprintf("manifest pins same repository/tag %s with multiple digests %s and %s", key, prev, pin.Digest))
			} else {
				c.add("pin-manifest", 0, key, fmt.Sprintf("duplicate manifest pin for %s", key))
			}
		} else {
			seenTags[key] = pin.Digest
		}
		if seenPins[key+pin.Digest] {
			c.add("pin-manifest", 0, key, fmt.Sprintf("duplicate manifest pin for %s@%s", key, pin.Digest))
		}
		seenPins[key+pin.Digest] = true
	}
	seenDF := map[string]bool{}
	for _, df := range c.manifest.Dockerfiles {
		if strings.TrimSpace(df) == "" || strings.HasPrefix(df, "/") || strings.Contains(df, "\\") || strings.Contains(df, "..") || filepath.Clean(df) != df {
			c.add("pin-manifest", 0, df, fmt.Sprintf("invalid Dockerfile path %q in pin manifest", df))
			continue
		}
		if seenDF[df] {
			c.add("pin-manifest", 0, df, fmt.Sprintf("duplicate Dockerfile entry %q in pin manifest", df))
		}
		seenDF[df] = true
	}
	seenEmb := map[string]bool{}
	for _, e := range c.manifest.Embedded {
		if strings.TrimSpace(e.File) == "" || strings.TrimSpace(e.Name) == "" || (e.Kind != "dockerfile" && e.Kind != "base" && e.Kind != "image") {
			c.add("pin-manifest", 0, e.Name, fmt.Sprintf("invalid embedded constant manifest entry %+v", e))
			continue
		}
		key := e.Kind + "|" + e.File + "|" + e.Name
		if seenEmb[key] {
			c.add("pin-manifest", 0, e.Name, fmt.Sprintf("duplicate embedded manifest entry %s in %s", e.Name, e.File))
		}
		seenEmb[key] = true
		if (e.Kind == "base" || e.Kind == "image") && e.Digest != "" && !digestRE.MatchString(e.Digest) {
			c.add("pin-manifest", 0, e.Name, fmt.Sprintf("embedded %s constant %s has invalid digest %q", e.Kind, e.Name, e.Digest))
		}
		for _, d := range e.BaseDigests {
			if !digestRE.MatchString(d) {
				c.add("pin-manifest", 0, e.Name, fmt.Sprintf("embedded Dockerfile %s has invalid base digest %q", e.Name, d))
			}
		}
	}
	seenCanonical := map[string]bool{}
	for _, cimg := range c.manifest.Canonical {
		if strings.TrimSpace(cimg.ImageRef) == "" {
			c.add("pin-manifest", 0, "", "canonical image entry has empty image_ref")
			continue
		}
		if seenCanonical[cimg.ImageRef] {
			c.add("pin-manifest", 0, cimg.ImageRef, fmt.Sprintf("duplicate canonical image entry %s", cimg.ImageRef))
		}
		seenCanonical[cimg.ImageRef] = true
		if !localRefRE.MatchString(cimg.ImageRef) {
			c.add("pin-manifest", 0, cimg.ImageRef, fmt.Sprintf("canonical image %s is not a local name:tag reference", cimg.ImageRef))
		}
		if cimg.BuildStatus != "verified" && cimg.BuildStatus != "skipped" {
			c.add("pin-manifest", 0, cimg.ImageRef, fmt.Sprintf("canonical image %s has invalid build status %q", cimg.ImageRef, cimg.BuildStatus))
		}
	}
	seenSkip := map[string]bool{}
	for _, skip := range c.manifest.Skips {
		if strings.TrimSpace(skip.Reason) == "" {
			c.add("pin-manifest", 0, skip.Name, fmt.Sprintf("skip entry %q lacks a concrete reason", skip.Name))
		}
		if strings.TrimSpace(skip.Name) == "" {
			c.add("pin-manifest", 0, "", "skip entry has empty name")
			continue
		}
		if seenSkip[skip.Name] {
			c.add("pin-manifest", 0, skip.Name, fmt.Sprintf("duplicate skip entry %s", skip.Name))
		}
		seenSkip[skip.Name] = true
	}
	seenPkgPin := map[string]bool{}
	for _, pp := range c.manifest.PackagePins {
		if pp.Image == "" || pp.Package == "" || pp.Version == "" {
			c.add("pin-manifest", 0, pp.Image, fmt.Sprintf("incomplete package pin entry %+v", pp))
			continue
		}
		key := pp.Image + "|" + pp.Package
		if seenPkgPin[key] {
			c.add("pin-manifest", 0, pp.Image, fmt.Sprintf("duplicate package pin %s in %s", pp.Package, pp.Image))
		}
		seenPkgPin[key] = true
	}
	for _, lim := range c.manifest.PackageLimitations {
		if strings.TrimSpace(lim.Path) == "" || strings.TrimSpace(lim.Reason) == "" {
			c.add("pin-manifest", 0, lim.Path, "package limitation entry lacks path/reason")
		}
	}
	return nil
}

// parseImageRef splits name[:tag][@sha256:digest]. okDigest is true only when
// the ref carries a syntactically valid @sha256:<64 lowercase hex> digest.
func parseImageRef(raw string) (name, tag, digest string, okDigest bool) {
	ref := strings.TrimSpace(raw)
	if ref == "" {
		return "", "", "", false
	}
	if idx := strings.Index(ref, "@"); idx >= 0 {
		base := ref[:idx]
		d := ref[idx+1:]
		if !digestRE.MatchString(d) {
			return "", "", "", false
		}
		name, tag = splitNameTag(base)
		if name == "" {
			return "", "", "", false
		}
		return name, tag, d, true
	}
	name, tag = splitNameTag(ref)
	return name, tag, "", false
}

func splitNameTag(base string) (name, tag string) {
	lastSlash := strings.LastIndex(base, "/")
	lastColon := strings.LastIndex(base, ":")
	if lastColon > lastSlash {
		return base[:lastColon], base[lastColon+1:]
	}
	return base, ""
}

func (c *checker) findPin(name, tag, digest string) (int, bool) {
	for i, pin := range c.manifest.Images {
		if pin.Name != name || pin.Digest != digest {
			continue
		}
		if tag != "" && pin.Tag != "" && pin.Tag != tag {
			continue
		}
		return i, true
	}
	return 0, false
}

func (c *checker) checkPinnedRef(path string, line int, ref, context string) {
	name, tag, digest, ok := parseImageRef(ref)
	if !ok {
		c.add(path, line, ref, fmt.Sprintf("%s reference %s is not digest-pinned as @sha256:<64 lowercase hex>", context, ref))
		return
	}
	occKey := name
	if tag != "" {
		occKey = name + ":" + tag
	}
	if prev, exists := c.occurrences[occKey]; exists {
		if prev.digest != digest {
			c.add(path, line, ref, fmt.Sprintf("same repository/tag %s uses multiple digests across files (%s at %s:%d vs %s)", occKey, prev.digest, prev.path, prev.line, digest))
		}
	} else {
		c.occurrences[occKey] = refOccurrence{path: path, line: line, ref: ref, digest: digest}
	}
	c.externalRefs = append(c.externalRefs, refOccurrence{path: path, line: line, ref: ref, digest: digest})
	idx, found := c.findPin(name, tag, digest)
	if !found {
		c.add(path, line, ref, fmt.Sprintf("%s reference %s has no matching verified pin in the pin manifest", context, ref))
		return
	}
	c.usedPins[idx] = true
}

func (c *checker) scanDockerfiles() error {
	dockerDir := filepath.Join(c.root, "docker")
	if _, err := os.Stat(dockerDir); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	err := filepath.WalkDir(dockerDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		base := d.Name()
		if base != "Dockerfile" && !strings.HasSuffix(base, ".Dockerfile") {
			return nil
		}
		rel := c.rel(path)
		c.discoveredDFs[rel] = true
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		c.scanDockerfileContent(rel, string(data), 0)
		return nil
	})
	if err != nil {
		return err
	}
	return nil
}

type fromInstruction struct {
	line  int
	ref   string
	alias string
	flags []string
}

func parseFromInstructions(content string) []fromInstruction {
	var out []fromInstruction
	lines := strings.Split(content, "\n")
	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 || !strings.EqualFold(fields[0], "FROM") {
			continue
		}
		rest := fields[1:]
		inst := fromInstruction{line: i + 1}
		idx := 0
		for idx < len(rest) && strings.HasPrefix(rest[idx], "--") {
			inst.flags = append(inst.flags, rest[idx])
			idx++
		}
		if idx >= len(rest) {
			inst.ref = ""
			out = append(out, inst)
			continue
		}
		inst.ref = rest[idx]
		idx++
		if idx+1 < len(rest) && strings.EqualFold(rest[idx], "AS") {
			inst.alias = rest[idx+1]
		}
		out = append(out, inst)
	}
	return out
}

func isStageAliasToken(ref string) bool {
	if ref == "" || ref == "scratch" {
		return false
	}
	return !strings.ContainsAny(ref, "/:@ \t\r\n")
}

func (c *checker) scanDockerfileContent(path, content string, lineOffset int) {
	stages := map[string]bool{}
	for _, inst := range parseFromInstructions(content) {
		line := inst.line + lineOffset
		ref := strings.TrimSpace(inst.ref)
		if ref != "" && strings.EqualFold(ref, "scratch") {
			if inst.alias != "" {
				stages[strings.ToLower(inst.alias)] = true
			}
			continue
		}
		if strings.Contains(ref, "@") {
			if pinnedRefRE.MatchString(ref) {
				c.checkPinnedRef(path, line, ref, "FROM")
			} else {
				c.add(path, line, ref, fmt.Sprintf("unpinned FROM %s (must be FROM <ref>@sha256:<64 lowercase hex> [AS <stage>], FROM scratch, or a prior stage alias)", ref))
			}
		} else if isStageAliasToken(ref) {
			if stages[strings.ToLower(ref)] {
				// Stage reference to a prior stage alias is allowed.
			} else {
				c.add(path, line, ref, fmt.Sprintf("dangling stage alias FROM %s has no prior FROM ... AS %s", ref, ref))
			}
		} else {
			c.add(path, line, ref, fmt.Sprintf("unpinned FROM %s (must be FROM <ref>@sha256:<64 lowercase hex> [AS <stage>], FROM scratch, or a prior stage alias)", ref))
		}
		if inst.alias != "" {
			stages[strings.ToLower(inst.alias)] = true
		}
	}
}

// ExtractEmbeddedString returns the string value of the named const in a Go
// source file. It resolves simple literals and string concatenations of
// literals and package-selector constants (for example
// "node@" + reaadapter.PinnedBaseImageDigest).
func ExtractEmbeddedString(repoRoot, relFile, constName string) (string, error) {
	root, err := filepath.Abs(repoRoot)
	if err != nil {
		return "", err
	}
	index, err := buildConstIndex(root)
	if err != nil {
		return "", err
	}
	full := filepath.Join(root, filepath.FromSlash(relFile))
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, full, nil, parser.SkipObjectResolution)
	if err != nil {
		return "", err
	}
	var found ast.Expr
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if name.Name != constName {
					continue
				}
				if len(vs.Values) == 0 {
					return "", fmt.Errorf("hardening: const %s has no value", constName)
				}
				if i < len(vs.Values) {
					found = vs.Values[i]
				} else {
					found = vs.Values[0]
				}
			}
		}
	}
	if found == nil {
		return "", fmt.Errorf("hardening: const %s not found in %s", constName, relFile)
	}
	val, ok := evalStringExpr(found, index)
	if !ok {
		return "", fmt.Errorf("hardening: const %s in %s is not an evaluable string expression", constName, relFile)
	}
	return val, nil
}

func buildConstIndex(root string) (map[string]string, error) {
	index := map[string]string{}
	ambiguous := map[string]bool{}
	visit := func(path string) error {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.CONST {
				continue
			}
			for _, spec := range gen.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, name := range vs.Names {
					if len(vs.Values) == 0 {
						continue
					}
					expr := vs.Values[0]
					if i < len(vs.Values) {
						expr = vs.Values[i]
					}
					// Only index simple string literals for cross-package
					// selector resolution; recursive eval uses index.
					if lit, ok := expr.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						val, err := strconv.Unquote(lit.Value)
						if err != nil {
							continue
						}
						if prev, exists := index[name.Name]; exists && prev != val {
							ambiguous[name.Name] = true
						}
						index[name.Name] = val
					}
				}
			}
		}
		return nil
	}
	for _, dir := range []string{filepath.Join(root, "internal"), filepath.Join(root, "cmd")} {
		if _, err := os.Stat(dir); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				name := d.Name()
				if name == "testdata" || name == "node_modules" || strings.HasPrefix(name, ".") {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			return visit(path)
		})
		if err != nil {
			return nil, err
		}
	}
	for name := range ambiguous {
		delete(index, name)
	}
	return index, nil
}

func evalStringExpr(expr ast.Expr, index map[string]string) (string, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		val, err := strconv.Unquote(e.Value)
		if err != nil {
			return "", false
		}
		return val, true
	case *ast.ParenExpr:
		return evalStringExpr(e.X, index)
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		left, ok := evalStringExpr(e.X, index)
		if !ok {
			return "", false
		}
		right, ok := evalStringExpr(e.Y, index)
		if !ok {
			return "", false
		}
		return left + right, true
	case *ast.Ident:
		val, ok := index[e.Name]
		return val, ok
	case *ast.SelectorExpr:
		val, ok := index[e.Sel.Name]
		return val, ok
	default:
		return "", false
	}
}

func looksLikeDockerfile(val string) bool {
	for _, line := range strings.Split(val, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		upper := strings.ToUpper(trimmed)
		return strings.HasPrefix(upper, "FROM ") || strings.HasPrefix(upper, "FROM\t")
	}
	return false
}

func imageRefExact(s string) (string, bool) {
	ref := strings.TrimSpace(s)
	if ref == "" || strings.ContainsAny(ref, " \t\r\n\\$(){}'\"%,=") || strings.Contains(ref, "://") || strings.HasPrefix(ref, "-") || strings.HasPrefix(ref, "/") {
		return "", false
	}
	if localRefRE.MatchString(ref) {
		return ref, true
	}
	if strings.HasPrefix(strings.ToLower(ref), "sha256:") {
		return "", false
	}
	if strings.Contains(ref, "@") {
		at := strings.Index(ref, "@")
		if at <= 0 || at == len(ref)-1 {
			return "", false
		}
		digestPart := ref[at+1:]
		if !strings.HasPrefix(digestPart, "sha256:") {
			return "", false
		}
		hexPart := strings.TrimPrefix(digestPart, "sha256:")
		if hexPart == "" || strings.Trim(hexPart, "0123456789abcdefABCDEF") != "" {
			return "", false
		}
		base := ref[:at]
		if strings.HasSuffix(base, ":") || strings.HasSuffix(base, "/") {
			return "", false
		}
		return ref, true
	}
	lastSlash := strings.LastIndex(ref, "/")
	lastColon := strings.LastIndex(ref, ":")
	if lastColon <= lastSlash || lastColon == len(ref)-1 {
		return "", false
	}
	repo := ref[:lastColon]
	tag := ref[lastColon+1:]
	if repo == "" || strings.HasPrefix(repo, ".") || strings.Contains(repo, "..") || strings.HasSuffix(repo, ":") {
		return "", false
	}
	if repo[0] >= '0' && repo[0] <= '9' {
		return "", false
	}
	if tag == "" || strings.ContainsAny(tag, ":@/") {
		return "", false
	}
	knownBase := false
	for _, base := range []string{"alpine", "golang", "node", "docker", "debian", "python", "ubuntu", "redis", "postgres", "gradle", "localstack/localstack", "solanalabs/solana", "bitcoin/bitcoin", "webgoat/webgoat", "owasp/benchmark", "vulnerables/web-dvwa", "bkimminich/juice-shop", "jeroenwillemsen/wrongsecrets"} {
		if strings.EqualFold(repo, base) || strings.HasSuffix(strings.ToLower(repo), "/"+base) {
			knownBase = true
			break
		}
	}
	// Avoid host:port and non-image word:word tokens masquerading as repo:tag.
	if !knownBase && !strings.ContainsAny(repo, "/.") {
		if strings.Trim(tag, "0123456789") == "" || strings.Trim(tag, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") == "" {
			return "", false
		}
		if !strings.ContainsAny(tag, "0123456789") {
			return "", false
		}
	}
	return ref, true
}

func extractImageRefsInString(val string) []string {
	trimmed := strings.TrimSpace(val)
	if ref, ok := imageRefExact(trimmed); ok {
		return []string{ref}
	}
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(strings.TrimRight(s, ".,);\"'"))
		if s == "" {
			return
		}
		if _, ok := imageRefExact(s); !ok && !pinnedRefRE.MatchString(s) && !strings.Contains(s, "@sha256:") && !localRefRE.MatchString(s) {
			return
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, m := range goPinnedRefRE.FindAllString(val, -1) {
		add(m)
	}
	for _, re := range []*regexp.Regexp{goRegistryRE, goKnownBaseRE, goKnownRepoRE} {
		for _, m := range re.FindAllString(val, -1) {
			add(m)
		}
	}
	return out
}

func (c *checker) isDocumentedSkipRef(ref string) bool {
	if strings.TrimSpace(ref) == "" {
		return false
	}
	ref = strings.TrimSpace(ref)
	base := ref
	if idx := strings.Index(base, "@"); idx >= 0 {
		base = base[:idx]
	}
	name, tag, _, ok := parseImageRef(ref)
	for _, skip := range c.manifest.Skips {
		if strings.TrimSpace(skip.Reason) == "" || strings.TrimSpace(skip.Name) == "" {
			continue
		}
		if skip.Name == ref || skip.Name == base {
			return true
		}
		if ok {
			if skip.Name == name || (tag != "" && skip.Name == name+":"+tag) {
				return true
			}
		}
	}
	return false
}

func (c *checker) checkGoImageRef(path string, line int, constName, ref string) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return
	}
	if localRefRE.MatchString(ref) {
		c.allLocalRefs[ref] = true
		if !c.knownLocalOrSkip(ref) {
			c.add(path, line, ref, fmt.Sprintf("canonical local image %s referenced by embedded Go constant %s is absent from the verified/skip pin manifest", ref, constName))
		}
		return
	}
	if c.isDocumentedSkipRef(ref) {
		return
	}
	if !pinnedRefRE.MatchString(ref) {
		c.add(path, line, ref, fmt.Sprintf("embedded Go image reference %s in constant %s is not digest-pinned as <ref>@sha256:<64 lowercase hex>", ref, constName))
		return
	}
	c.checkPinnedRef(path, line, ref, "embedded Go image reference")
}

func (c *checker) findEmbeddedImageEntry(file, name string) (EmbeddedConstant, bool) {
	for _, e := range c.manifest.Embedded {
		if e.Kind == "image" && e.File == file && e.Name == name {
			return e, true
		}
	}
	return EmbeddedConstant{}, false
}

func (c *checker) scanEmbeddedConstants() error {
	index, err := buildConstIndex(c.root)
	if err != nil {
		return err
	}
	for _, dir := range []string{filepath.Join(c.root, "internal", "sandbox"), filepath.Join(c.root, "internal", "runtime")} {
		if _, err := os.Stat(dir); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if strings.HasPrefix(d.Name(), ".") {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			rel := c.rel(path)
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			handledLitPos := map[token.Pos]bool{}
			for _, decl := range file.Decls {
				gen, ok := decl.(*ast.GenDecl)
				if !ok || (gen.Tok != token.CONST && gen.Tok != token.VAR) {
					continue
				}
				for _, spec := range gen.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for i, name := range vs.Names {
						isDockerName := strings.HasSuffix(name.Name, "Dockerfile")
						isBase := baseConstNameRE.MatchString(name.Name)
						line := fset.Position(name.Pos()).Line
						var expr ast.Expr
						if len(vs.Values) > 0 {
							if i < len(vs.Values) {
								expr = vs.Values[i]
							} else {
								expr = vs.Values[0]
							}
						}
						if lit, ok := expr.(*ast.BasicLit); ok {
							handledLitPos[lit.Pos()] = true
						}
						val, ok := "", false
						if expr != nil {
							val, ok = evalStringExpr(expr, index)
						}
						if !ok {
							if isDockerName || isBase {
								c.add(rel, line, name.Name, fmt.Sprintf("embedded constant %s in %s is not an evaluable string", name.Name, rel))
							}
							continue
						}
						if isDockerName || looksLikeDockerfile(val) {
							disc := embeddedDiscovery{file: rel, name: name.Name, kind: "dockerfile", line: line, value: val}
							c.scanDockerfileContent(rel, val, line-1)
							c.discoveredEmb["dockerfile|"+rel+"|"+name.Name] = disc
							continue
						}
						if isBase {
							disc := embeddedDiscovery{file: rel, name: name.Name, kind: "base", line: line, value: val}
							c.checkEmbeddedBase(rel, line, name.Name, val)
							c.discoveredEmb["base|"+rel+"|"+name.Name] = disc
							continue
						}
						refs := extractImageRefsInString(val)
						if len(refs) == 0 {
							continue
						}
						var extRefs []string
						for _, ref := range refs {
							if !localRefRE.MatchString(ref) {
								extRefs = append(extRefs, ref)
							}
							c.checkGoImageRef(rel, line, name.Name, ref)
						}
						if len(extRefs) > 0 {
							entry, found := c.findEmbeddedImageEntry(rel, name.Name)
							if !found {
								c.add(rel, line, name.Name, fmt.Sprintf("embedded image constant %s is not registered in the pin manifest", name.Name))
							} else if entry.Digest != "" {
								for _, ref := range extRefs {
									_, _, digest, ok := parseImageRef(ref)
									if !ok || digest != entry.Digest {
										c.add(rel, line, ref, fmt.Sprintf("embedded image constant %s value %s does not match manifest digest %s", name.Name, ref, entry.Digest))
									}
								}
							}
							disc := embeddedDiscovery{file: rel, name: name.Name, kind: "image", line: line, value: val}
							c.discoveredEmb["image|"+rel+"|"+name.Name] = disc
						}
					}
				}
			}
			ast.Inspect(file, func(node ast.Node) bool {
				lit, ok := node.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING || handledLitPos[lit.Pos()] {
					return true
				}
				val, ok := evalStringExpr(lit, index)
				if !ok || looksLikeDockerfile(val) {
					return true
				}
				line := fset.Position(lit.Pos()).Line
				for _, ref := range extractImageRefsInString(val) {
					c.checkGoImageRef(rel, line, "string literal", ref)
				}
				return true
			})
			return nil
		})
		if err != nil {
			return err
		}
	}
	// Validate embedded registry entries against discovered constants.
	registered := map[string]EmbeddedConstant{}
	for _, e := range c.manifest.Embedded {
		key := e.Kind + "|" + e.File + "|" + e.Name
		registered[key] = e
		disc, ok := c.discoveredEmb[key]
		if !ok {
			c.add(e.File, 0, e.Name, fmt.Sprintf("manifest embedded %s constant %s does not exist in %s", e.Kind, e.Name, e.File))
			continue
		}
		if e.Kind == "dockerfile" {
			if e.RepoDockerfile != "" {
				repoPath := filepath.Join(c.root, filepath.FromSlash(e.RepoDockerfile))
				repoData, err := os.ReadFile(repoPath)
				if err != nil {
					c.add(e.File, disc.line, e.Name, fmt.Sprintf("embedded Dockerfile %s references missing repo Dockerfile %s: %v", e.Name, e.RepoDockerfile, err))
				} else if string(repoData) != disc.value {
					c.add(e.File, disc.line, e.Name, fmt.Sprintf("embedded Dockerfile %s is out of sync with %s", e.Name, e.RepoDockerfile))
				}
			}
			if len(e.BaseDigests) > 0 {
				for _, bd := range e.BaseDigests {
					found := false
					for _, inst := range parseFromInstructions(disc.value) {
						if strings.HasSuffix(inst.ref, "@"+bd) {
							found = true
							break
						}
					}
					if !found {
						c.add(e.File, disc.line, e.Name, fmt.Sprintf("embedded Dockerfile %s does not use declared base digest %s", e.Name, bd))
					}
				}
			}
		}
	}
	for key, disc := range c.discoveredEmb {
		if _, ok := registered[key]; !ok {
			c.add(disc.file, disc.line, disc.name, fmt.Sprintf("embedded %s constant %s is not registered in the pin manifest", disc.kind, disc.name))
		}
	}
	return nil
}

func (c *checker) checkEmbeddedBase(path string, line int, name, val string) {
	val = strings.TrimSpace(val)
	if digestRE.MatchString(val) {
		// Digest-only base constant matching a verified manifest pin.
		var reg *EmbeddedConstant
		for i := range c.manifest.Embedded {
			e := &c.manifest.Embedded[i]
			if e.Kind == "base" && e.File == path && e.Name == name {
				reg = e
				break
			}
		}
		if reg == nil {
			c.add(path, line, name, fmt.Sprintf("embedded base image constant %s is not registered in the pin manifest", name))
			return
		}
		if reg.Digest != "" && reg.Digest != val {
			c.add(path, line, name, fmt.Sprintf("embedded base constant %s digest %s does not match manifest digest %s", name, val, reg.Digest))
		}
		matched := false
		for i, pin := range c.manifest.Images {
			if pin.Digest == val {
				c.usedPins[i] = true
				matched = true
			}
		}
		if !matched {
			c.add(path, line, name, fmt.Sprintf("embedded base digest constant %s=%s does not match any verified manifest pin", name, val))
		}
		return
	}
	if !strings.Contains(val, "@sha256:") {
		c.add(path, line, name, fmt.Sprintf("embedded base image constant %s=%q is not digest-pinned", name, val))
		return
	}
	if !pinnedRefRE.MatchString(val) {
		c.add(path, line, name, fmt.Sprintf("embedded base image constant %s=%q is not digest-pinned as @sha256:<64 lowercase hex>", name, val))
		return
	}
	var reg *EmbeddedConstant
	for i := range c.manifest.Embedded {
		e := &c.manifest.Embedded[i]
		if e.Kind == "base" && e.File == path && e.Name == name {
			reg = e
			break
		}
	}
	if reg == nil {
		c.add(path, line, name, fmt.Sprintf("embedded base image constant %s is not registered in the pin manifest", name))
		return
	}
	_, _, digest, _ := parseImageRef(val)
	if reg.Digest != "" && reg.Digest != digest {
		c.add(path, line, name, fmt.Sprintf("embedded base constant %s digest %s does not match manifest digest %s", name, digest, reg.Digest))
	}
	c.checkPinnedRef(path, line, val, "embedded base image")
}

func (c *checker) scanCompose() error {
	composePath := filepath.Join(c.root, "compose.yaml")
	data, err := os.ReadFile(composePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("hardening: parse compose.yaml: %w", err)
	}
	services := yamlMappingValue(&doc, "services")
	if services == nil || services.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(services.Content); i += 2 {
		svc := services.Content[i+1]
		if svc.Kind != yaml.MappingNode {
			continue
		}
		build := yamlMapValue(svc, "build")
		image := yamlMapValue(svc, "image")
		if build != nil {
			// Services built locally are exempt from the external image rule;
			// their Dockerfile FROM lines are verified separately.
			continue
		}
		if image == nil {
			continue
		}
		ref := strings.TrimSpace(image.Value)
		if ref == "" {
			continue
		}
		if localRefRE.MatchString(ref) {
			// Local build tags (for example lazily built dind images) are not
			// external image pins.
			continue
		}
		if !pinnedRefRE.MatchString(ref) {
			c.add("compose.yaml", image.Line, ref, fmt.Sprintf("compose external image %s must be pinned as <ref>@sha256:<64 lowercase hex>", ref))
			continue
		}
		c.checkPinnedRef("compose.yaml", image.Line, ref, "compose image")
	}
	return nil
}

// yamlMappingValue finds key in the YAML document root mapping.
func yamlMappingValue(node *yaml.Node, key string) *yaml.Node {
	if node == nil {
		return nil
	}
	if node.Kind == yaml.DocumentNode && len(node.Content) > 0 {
		node = node.Content[0]
	}
	if node.Kind != yaml.MappingNode {
		return nil
	}
	return yamlMapValue(node, key)
}

func yamlMapValue(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}

type shellLogicalLine struct {
	line int
	text string
}

func joinShellLines(content string) []shellLogicalLine {
	physical := strings.Split(content, "\n")
	var out []shellLogicalLine
	var buf strings.Builder
	start := 0
	for i, raw := range physical {
		line := strings.TrimRight(raw, "\r")
		trimmedRight := strings.TrimRight(line, " \t")
		trailing := 0
		for j := len(trimmedRight) - 1; j >= 0 && trimmedRight[j] == '\\'; j-- {
			trailing++
		}
		continuation := trailing%2 == 1
		text := line
		if continuation {
			text = strings.TrimSuffix(trimmedRight, "\\")
		}
		if buf.Len() == 0 {
			start = i + 1
		} else {
			buf.WriteByte(' ')
		}
		buf.WriteString(text)
		if !continuation {
			out = append(out, shellLogicalLine{line: start, text: buf.String()})
			buf.Reset()
		}
	}
	if buf.Len() > 0 {
		out = append(out, shellLogicalLine{line: start, text: buf.String()})
	}
	return out
}

func splitShellWords(line string) []string {
	var words []string
	var b strings.Builder
	var quote byte
	inWord := false
	flush := func() {
		if inWord {
			words = append(words, b.String())
			b.Reset()
			inWord = false
		}
	}
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if quote == '\'' {
			if ch == '\'' {
				quote = 0
			} else {
				b.WriteByte(ch)
			}
			continue
		}
		if quote == '"' {
			if ch == '"' {
				quote = 0
				continue
			}
			if ch == '\\' && i+1 < len(line) && (line[i+1] == '"' || line[i+1] == '\\' || line[i+1] == '$' || line[i+1] == '`') {
				b.WriteByte(line[i+1])
				i++
				inWord = true
				continue
			}
			b.WriteByte(ch)
			inWord = true
			continue
		}
		switch ch {
		case ' ', '\t', '\r', '\n':
			flush()
		case '\'':
			quote = '\''
			inWord = true
		case '"':
			quote = '"'
			inWord = true
		case '\\':
			if i+1 < len(line) {
				b.WriteByte(line[i+1])
				i++
				inWord = true
			}
		case '#':
			if !inWord {
				return words
			}
			b.WriteByte(ch)
			inWord = true
		case ';', '|', '&', '(', ')', '<', '>':
			flush()
		default:
			b.WriteByte(ch)
			inWord = true
		}
	}
	flush()
	return words
}

func isShellIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isShellIdentChar(b byte) bool {
	return isShellIdentStart(b) || (b >= '0' && b <= '9')
}

func isShellIdent(s string) bool {
	if s == "" || !isShellIdentStart(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isShellIdentChar(s[i]) {
			return false
		}
	}
	return true
}

func isShellArrayExpansion(tok string) bool {
	if !strings.HasPrefix(tok, "${") || !strings.HasSuffix(tok, "}") {
		return false
	}
	inner := tok[2 : len(tok)-1]
	return strings.Contains(inner, "[@]") || strings.Contains(inner, "[*]")
}

func shellVarSelfReferences(name, val string) bool {
	for _, prefix := range []string{"${" + name + "}", "${" + name + ":", "${" + name + ":-", "$" + name} {
		idx := strings.Index(val, prefix)
		if idx < 0 {
			continue
		}
		end := idx + len(prefix)
		if end >= len(val) || !isShellIdentChar(val[end]) {
			return true
		}
	}
	return false
}

func resolveShellValue(raw string, vars map[string]string, depth int) (string, bool) {
	if depth > 16 {
		return "", false
	}
	s := strings.TrimSpace(raw)
	var out strings.Builder
	for i := 0; i < len(s); {
		ch := s[i]
		if ch == '`' {
			return "", false
		}
		if ch != '$' {
			out.WriteByte(ch)
			i++
			continue
		}
		if i+1 >= len(s) {
			return "", false
		}
		next := s[i+1]
		if next == '(' {
			return "", false
		}
		if next == '{' {
			level := 1
			j := i + 2
			for j < len(s) && level > 0 {
				if s[j] == '{' {
					level++
				} else if s[j] == '}' {
					level--
				}
				if level > 0 {
					j++
				}
			}
			if level != 0 || j >= len(s) {
				return "", false
			}
			inner := s[i+2 : j]
			if strings.Contains(inner, "[@]") || strings.Contains(inner, "[*]") {
				return "", false
			}
			sep := -1
			lvl := 0
			for k := 0; k < len(inner); k++ {
				switch inner[k] {
				case '{':
					lvl++
				case '}':
					lvl--
				case ':':
					if lvl == 0 && k+1 < len(inner) && inner[k+1] == '-' {
						sep = k
					}
				}
				if sep >= 0 {
					break
				}
			}
			varName, def := inner, ""
			hasDef := false
			if sep >= 0 {
				varName = inner[:sep]
				def = inner[sep+2:]
				hasDef = true
			}
			varName = strings.TrimSpace(varName)
			if !isShellIdent(varName) {
				return "", false
			}
			resolved := ""
			ok := false
			if v, exists := vars[varName]; exists {
				if shellVarSelfReferences(varName, v) {
					return "", false
				}
				resolved, ok = resolveShellValue(v, vars, depth+1)
			}
			if (!ok || resolved == "") && hasDef {
				resolved, ok = resolveShellValue(def, vars, depth+1)
			}
			if !ok {
				return "", false
			}
			out.WriteString(resolved)
			i = j + 1
			continue
		}
		if isShellIdentStart(next) {
			j := i + 1
			for j < len(s) && isShellIdentChar(s[j]) {
				j++
			}
			name := s[i+1 : j]
			v, exists := vars[name]
			if !exists {
				return "", false
			}
			if shellVarSelfReferences(name, v) {
				return "", false
			}
			resolved, ok := resolveShellValue(v, vars, depth+1)
			if !ok {
				return "", false
			}
			out.WriteString(resolved)
			i = j
			continue
		}
		return "", false
	}
	return out.String(), true
}

var dockerBoolFlags = map[string]bool{
	"--rm": true, "-d": true, "--detach": true, "-i": true, "--interactive": true,
	"-t": true, "--tty": true, "--init": true, "--privileged": true,
	"--read-only": true, "--publish-all": true, "-P": true, "--no-healthcheck": true,
	"--oom-kill-disable": true, "--sig-proxy": true, "--quiet": true, "-q": true,
	"--disable-content-trust": true, "--help": true, "--tls": true, "--tlsverify": true,
}

var dockerValueFlags = map[string]bool{
	"--add-host": true, "--annotation": true, "--attach": true, "-a": true,
	"--blkio-weight": true, "--blkio-weight-device": true, "--cap-add": true,
	"--cap-drop": true, "--cgroup-parent": true, "--cgroupns": true,
	"--cidfile": true, "--cpu-count": true, "--cpu-percent": true,
	"--cpu-period": true, "--cpu-quota": true, "--cpu-rt-period": true,
	"--cpu-rt-runtime": true, "--cpu-shares": true, "-c": true, "--cpus": true,
	"--cpuset-cpus": true, "--cpuset-mems": true, "--device": true,
	"--device-cgroup-rule": true, "--device-read-bps": true,
	"--device-read-iops": true, "--device-write-bps": true,
	"--device-write-iops": true, "--detach-keys": true, "--dns": true,
	"--dns-option": true, "--dns-search": true, "--domainname": true,
	"--entrypoint": true, "--env": true, "-e": true, "--env-file": true,
	"--expose": true, "--gpus": true, "--group-add": true, "--health-cmd": true,
	"--health-interval": true, "--health-retries": true,
	"--health-start-interval": true, "--health-start-period": true,
	"--health-timeout": true, "--hostname": true, "-h": true, "--ip": true,
	"--ip6": true, "--ipc": true, "--isolation": true, "--kernel-memory": true,
	"--label": true, "-l": true, "--label-file": true, "--link": true,
	"--link-local-ip": true, "--log-driver": true, "--log-opt": true,
	"--mac-address": true, "--memory": true, "-m": true,
	"--memory-reservation": true, "--memory-swap": true,
	"--memory-swappiness": true, "--mount": true, "--name": true,
	"--network": true, "--net": true, "--network-alias": true,
	"--oom-score-adj": true, "--pid": true, "--pids-limit": true,
	"--platform": true, "--publish": true, "-p": true, "--pull": true,
	"--restart": true, "--runtime": true, "--security-opt": true,
	"--shm-size": true, "--stop-signal": true, "--stop-timeout": true,
	"--storage-opt": true, "--sysctl": true, "--tmpfs": true, "--ulimit": true,
	"--user": true, "-u": true, "--userns": true, "--uts": true,
	"--volume": true, "-v": true, "--volume-driver": true, "--volumes-from": true,
	"--workdir": true, "-w": true,
}

var dockerPullBoolFlags = map[string]bool{
	"-a": true, "--all-tags": true, "-q": true, "--quiet": true,
	"--disable-content-trust": true, "--help": true,
}

var dockerPullValueFlags = map[string]bool{
	"--platform": true, "--auth-config": true,
}

func splitDockerFlag(tok string) (name, inline string, hasInline bool) {
	if idx := strings.Index(tok, "="); idx > 0 {
		return tok[:idx], tok[idx+1:], true
	}
	return tok, "", false
}

func isCombinedDockerBool(tok string) bool {
	if len(tok) < 2 || tok[0] != '-' || tok[1] == '-' {
		return false
	}
	for i := 1; i < len(tok); i++ {
		switch tok[i] {
		case 'd', 'i', 't', 'P', 'q':
		default:
			return false
		}
	}
	return true
}

func (c *checker) unknownDockerFlag(rel string, line int, tok, cmd string) {
	c.add(rel, line, tok, fmt.Sprintf("unknown Docker flag %s in docker %s; cannot verify image argument safely (fail closed)", tok, cmd))
}

func (c *checker) scanDockerRunLike(rel string, line int, words []string, start int, vars map[string]string, cmd string) {
	imageFromFlag := false
	seenHelp := false
	for j := start; j < len(words); j++ {
		tok := words[j]
		if tok == "" {
			continue
		}
		if isShellArrayExpansion(tok) {
			continue
		}
		if tok == "--" {
			if imageFromFlag {
				return
			}
			if j+1 < len(words) {
				c.validateScriptImageToken(rel, line, words[j+1], vars, "script image")
			}
			return
		}
		if strings.HasPrefix(tok, "--") {
			name, inline, hasInline := splitDockerFlag(tok)
			if name == "--image" {
				imageFromFlag = true
				if hasInline {
					c.validateScriptImageToken(rel, line, inline, vars, "script image")
				} else if j+1 < len(words) {
					j++
					c.validateScriptImageToken(rel, line, words[j], vars, "script image")
				} else {
					c.add(rel, line, tok, "Docker flag --image requires a value")
				}
				continue
			}
			if name == "--help" {
				seenHelp = true
				continue
			}
			if dockerBoolFlags[name] {
				continue
			}
			if dockerValueFlags[name] {
				if !hasInline {
					if j+1 >= len(words) {
						c.add(rel, line, name, fmt.Sprintf("Docker flag %s in docker %s requires a value", name, cmd))
						return
					}
					j++
				}
				continue
			}
			c.unknownDockerFlag(rel, line, tok, cmd)
			return
		}
		if strings.HasPrefix(tok, "-") && tok != "-" {
			if dockerBoolFlags[tok] {
				continue
			}
			if dockerValueFlags[tok] {
				if j+1 >= len(words) {
					c.add(rel, line, tok, fmt.Sprintf("Docker flag %s in docker %s requires a value", tok, cmd))
					return
				}
				j++
				continue
			}
			if len(tok) > 2 && dockerValueFlags[tok[:2]] {
				continue
			}
			if isCombinedDockerBool(tok) {
				continue
			}
			c.unknownDockerFlag(rel, line, tok, cmd)
			return
		}
		if imageFromFlag {
			return
		}
		c.validateScriptImageToken(rel, line, tok, vars, "script image")
		return
	}
	if !imageFromFlag && !seenHelp {
		c.add(rel, line, "docker "+cmd, fmt.Sprintf("docker %s has no discoverable image argument (fail closed)", cmd))
	}
}

func (c *checker) scanDockerPull(rel string, line int, words []string, start int, vars map[string]string) {
	for j := start; j < len(words); j++ {
		tok := words[j]
		if tok == "" {
			continue
		}
		if tok == "--" {
			if j+1 < len(words) {
				c.validateScriptImageToken(rel, line, words[j+1], vars, "script image")
			}
			return
		}
		if strings.HasPrefix(tok, "-") {
			name, _, hasInline := splitDockerFlag(tok)
			if dockerPullBoolFlags[name] {
				continue
			}
			if dockerPullValueFlags[name] {
				if !hasInline && j+1 < len(words) {
					j++
				}
				continue
			}
			c.unknownDockerFlag(rel, line, tok, "pull")
			return
		}
		c.validateScriptImageToken(rel, line, tok, vars, "script image")
		return
	}
	c.add(rel, line, "docker pull", "docker pull has no discoverable image argument (fail closed)")
}

func (c *checker) validateScriptImageToken(rel string, line int, tok string, vars map[string]string, context string) {
	raw := strings.TrimSpace(tok)
	if raw == "" || isShellArrayExpansion(raw) {
		return
	}
	resolved, ok := resolveShellValue(raw, vars, 0)
	if !ok {
		// Runtime-only environment overrides (for example
		// "$PWNIX_GOTOOL_IMAGE") are not literal refs in the script.
		return
	}
	ref := strings.TrimSpace(resolved)
	if ref == "" || isShellArrayExpansion(ref) {
		return
	}
	if localRefRE.MatchString(ref) {
		c.allLocalRefs[ref] = true
		if !c.knownLocalOrSkip(ref) {
			c.add(rel, line, ref, fmt.Sprintf("canonical local image %s referenced by script is absent from the verified/skip pin manifest", ref))
		}
		return
	}
	if c.isDocumentedSkipRef(ref) {
		return
	}
	if strings.HasPrefix(ref, "-") {
		return
	}
	name, _, _, okDigest := parseImageRef(ref)
	if !okDigest || !pinnedRefRE.MatchString(ref) {
		c.add(rel, line, ref, fmt.Sprintf("%s reference %s is not digest-pinned as <ref>@sha256:<64 lowercase hex>", context, ref))
		return
	}
	if name == "" {
		c.add(rel, line, ref, fmt.Sprintf("%s reference %s has an empty image name", context, ref))
		return
	}
	c.checkPinnedRef(rel, line, ref, context)
}

func (c *checker) scanScripts() error {
	scriptsDir := filepath.Join(c.root, "scripts")
	entries, err := os.ReadDir(scriptsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sh") {
			continue
		}
		rel := "scripts/" + entry.Name()
		data, err := os.ReadFile(filepath.Join(scriptsDir, entry.Name()))
		if err != nil {
			return err
		}
		lines := joinShellLines(string(data))
		vars := map[string]string{}
		ambiguous := map[string]bool{}
		for _, ll := range lines {
			for _, tok := range splitShellWords(ll.text) {
				eq := strings.Index(tok, "=")
				if eq <= 0 || strings.HasPrefix(tok, "--") || strings.HasPrefix(tok, "-") {
					continue
				}
				name := tok[:eq]
				if !isShellIdent(name) {
					continue
				}
				val := tok[eq+1:]
				if prev, exists := vars[name]; exists && prev != val {
					ambiguous[name] = true
				} else {
					vars[name] = val
				}
			}
		}
		for name := range ambiguous {
			delete(vars, name)
		}
		for _, ll := range lines {
			trimmed := strings.TrimSpace(ll.text)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			words := splitShellWords(ll.text)
			hasDocker := false
			for _, w := range words {
				if w == "docker" {
					hasDocker = true
					break
				}
			}
			for wi, tok := range words {
				if strings.HasPrefix(tok, "--image=") {
					c.validateScriptImageToken(rel, ll.line, tok[len("--image="):], vars, "script image")
				}
				if hasDocker && tok == "--image" && wi+1 < len(words) {
					c.validateScriptImageToken(rel, ll.line, words[wi+1], vars, "script image")
				}
			}
			for i := 0; i < len(words); i++ {
				if words[i] != "docker" {
					continue
				}
				j := i + 1
				if j < len(words) && words[j] == "container" {
					j++
				}
				if j >= len(words) {
					continue
				}
				switch words[j] {
				case "run", "create":
					c.scanDockerRunLike(rel, ll.line, words, j+1, vars, words[j])
					i = len(words)
				case "pull":
					c.scanDockerPull(rel, ll.line, words, j+1, vars)
					i = len(words)
				case "image":
					if j+1 < len(words) && words[j+1] == "pull" {
						c.scanDockerPull(rel, ll.line, words, j+2, vars)
						i = len(words)
					}
				}
			}
			for _, loc := range localRefFindRE.FindAllString(ll.text, -1) {
				c.allLocalRefs[loc] = true
				if !c.knownLocalOrSkip(loc) {
					c.add(rel, ll.line, loc, fmt.Sprintf("canonical local image %s referenced by script is absent from the verified/skip pin manifest", loc))
				}
			}
		}
	}
	return nil
}

func (c *checker) knownLocalOrSkip(ref string) bool {
	for _, img := range c.manifest.Canonical {
		if img.ImageRef == ref {
			return true
		}
	}
	for _, skip := range c.manifest.Skips {
		if skip.Name == ref {
			return true
		}
	}
	return false
}

func (c *checker) scanCatalogManifests() error {
	dir := filepath.Join(c.root, "internal", "toolcatalog", "manifests")
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		rel := "internal/toolcatalog/manifests/" + entry.Name()
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return err
		}
		var doc any
		if err := json.Unmarshal(data, &doc); err != nil {
			return fmt.Errorf("hardening: parse %s: %w", rel, err)
		}
		var walk func(v any)
		walk = func(v any) {
			switch t := v.(type) {
			case map[string]any:
				for k, val := range t {
					if k == "image" || k == "image_ref" {
						if s, ok := val.(string); ok {
							ref := strings.TrimSpace(s)
							if localRefRE.MatchString(ref) {
								c.allLocalRefs[ref] = true
								if !c.knownLocalOrSkip(ref) {
									c.add(rel, 0, ref, fmt.Sprintf("catalog manifest references canonical image %s absent from the verified/skip pin manifest", ref))
								}
							} else if ref != "" && (strings.Contains(ref, ":") || strings.Contains(ref, "@")) {
								if pinnedRefRE.MatchString(ref) {
									c.checkPinnedRef(rel, 0, ref, "catalog manifest image")
								} else {
									c.add(rel, 0, ref, fmt.Sprintf("catalog manifest image %s is not digest-pinned", ref))
								}
							}
						}
					}
					walk(val)
				}
			case []any:
				for _, item := range t {
					walk(item)
				}
			}
		}
		walk(doc)
	}
	return nil
}

func (c *checker) discoverLocalRefs() error {
	// Non-test Go sources under internal/ and cmd/.
	for _, base := range []string{"internal", "cmd"} {
		dir := filepath.Join(c.root, base)
		if _, err := os.Stat(dir); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				name := d.Name()
				if name == "testdata" || name == "node_modules" || strings.HasPrefix(name, ".") {
					return filepath.SkipDir
				}
				return nil
			}
			name := d.Name()
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, loc := range localRefFindRE.FindAllString(string(data), -1) {
				c.allLocalRefs[loc] = true
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	// Compose built tags and any local image values, and compose built tags.
	composePath := filepath.Join(c.root, "compose.yaml")
	if data, err := os.ReadFile(composePath); err == nil {
		var doc yaml.Node
		if err := yaml.Unmarshal(data, &doc); err == nil {
			services := yamlMappingValue(&doc, "services")
			if services != nil && services.Kind == yaml.MappingNode {
				for i := 0; i+1 < len(services.Content); i += 2 {
					svc := services.Content[i+1]
					if svc.Kind != yaml.MappingNode {
						continue
					}
					if image := yamlMapValue(svc, "image"); image != nil {
						if localRefRE.MatchString(strings.TrimSpace(image.Value)) {
							c.allLocalRefs[strings.TrimSpace(image.Value)] = true
						}
					}
					if build := yamlMapValue(svc, "build"); build != nil {
						if build.Kind == yaml.MappingNode {
							if tags := yamlMapValue(build, "tags"); tags != nil {
								collectYAMLStrings(tags, func(s string) {
									if localRefRE.MatchString(strings.TrimSpace(s)) {
										c.allLocalRefs[strings.TrimSpace(s)] = true
									}
								})
							}
						}
					}
				}
			}
		}
	}
	// Scripts already contributed, but make sure all local refs on any line
	// (including comments/docs in scripts) are not required; non-comment refs
	// were collected in scanScripts.
	return nil
}

func collectYAMLStrings(node *yaml.Node, fn func(string)) {
	if node == nil {
		return
	}
	if node.Kind == yaml.ScalarNode {
		fn(node.Value)
		return
	}
	for _, child := range node.Content {
		collectYAMLStrings(child, fn)
	}
}

func (c *checker) finalizeManifestChecks() {
	// Dockerfile manifest completeness.
	manifestDFs := map[string]bool{}
	for _, df := range c.manifest.Dockerfiles {
		manifestDFs[df] = true
		if !c.discoveredDFs[df] {
			c.add(df, 0, df, fmt.Sprintf("manifest Dockerfile entry %s does not exist or is not a discovered docker/* Dockerfile", df))
		}
	}
	for df := range c.discoveredDFs {
		if !manifestDFs[df] {
			c.add(df, 0, df, fmt.Sprintf("discovered Dockerfile %s is missing from the pin manifest", df))
		}
	}

	// Every verified pin must actually be used by a discovered image ref.
	for i, pin := range c.manifest.Images {
		if !c.usedPins[i] {
			ref := pin.Name
			if pin.Tag != "" {
				ref += ":" + pin.Tag
			}
			c.add("pin-manifest", 0, ref, fmt.Sprintf("manifest pin %s@%s is not referenced by any Dockerfile, compose image, embedded constant, or script", ref, pin.Digest))
		}
	}

	// Package pin verification.
	pkgCache := map[string]string{}
	readFileCached := func(rel string) string {
		if v, ok := pkgCache[rel]; ok {
			return v
		}
		data, _ := os.ReadFile(filepath.Join(c.root, filepath.FromSlash(rel)))
		pkgCache[rel] = string(data)
		return pkgCache[rel]
	}
	for _, pp := range c.manifest.PackagePins {
		if pp.Image == "" || pp.Package == "" || pp.Version == "" {
			continue
		}
		if !c.discoveredDFs[pp.Image] {
			c.add(pp.Image, 0, pp.Package, fmt.Sprintf("package pin %s=%s references missing Dockerfile %s", pp.Package, pp.Version, pp.Image))
			continue
		}
		content := readFileCached(pp.Image)
		token := pp.Package + "=" + pp.Version
		if !strings.Contains(content, token) {
			c.add(pp.Image, 0, token, fmt.Sprintf("package pin %s not found in %s", token, pp.Image))
		}
	}

	// Unpinned apk packages: literal unpinned packages always fail; only
	// shell-expansion tokens may be documented by an honest per-path
	// PackageLimitations entry whose reason names the actual unpinned token.
	limitations := map[string]PackageLimitation{}
	for _, lim := range c.manifest.PackageLimitations {
		if strings.TrimSpace(lim.Path) == "" || strings.TrimSpace(lim.Reason) == "" {
			continue
		}
		limitations[lim.Path] = lim
		if !c.discoveredDFs[lim.Path] {
			c.add(lim.Path, 0, "", fmt.Sprintf("package limitation entry references missing Dockerfile %s", lim.Path))
		}
	}
	usedLimitations := map[string]bool{}
	for df := range c.discoveredDFs {
		content := readFileCached(df)
		for _, tok := range unpinnedApkPackages(content) {
			if !apkTokenHasExpansion(tok) {
				c.add(df, 0, tok, fmt.Sprintf("Dockerfile has unpinned literal apk package %s; pin it to an exact verified version (literal packages cannot be waived by PackageLimitations)", tok))
				continue
			}
			lim, ok := limitations[df]
			if !ok || !limitationNamesToken(lim.Reason, tok) {
				c.add(df, 0, tok, fmt.Sprintf("Dockerfile has unpinned apk shell expansion %s; pin exact versions or document it honestly in PackageLimitations naming the token", tok))
				continue
			}
			usedLimitations[df] = true
		}
	}
	for path := range limitations {
		if !usedLimitations[path] {
			c.add(path, 0, "", fmt.Sprintf("package limitation entry for %s has no unpinned apk tokens to document", path))
		}
	}

	// Skip entries must refer to a known local image and carry a reason.
	for _, skip := range c.manifest.Skips {
		if strings.TrimSpace(skip.Name) == "" || strings.TrimSpace(skip.Reason) == "" {
			continue
		}
		if localRefRE.MatchString(skip.Name) {
			if !c.allLocalRefs[skip.Name] && !c.knownCanonicalRef(skip.Name) {
				c.add("pin-manifest", 0, skip.Name, fmt.Sprintf("skip entry %s references an image that does not exist in the repository", skip.Name))
			}
		}
	}

	// Canonical image entries.
	skipByName := map[string]SkipEntry{}
	for _, s := range c.manifest.Skips {
		skipByName[s.Name] = s
	}
	for _, cimg := range c.manifest.Canonical {
		if strings.TrimSpace(cimg.ImageRef) == "" {
			continue
		}
		if !c.allLocalRefs[cimg.ImageRef] {
			c.add("pin-manifest", 0, cimg.ImageRef, fmt.Sprintf("manifest canonical image %s is not referenced anywhere in the repository", cimg.ImageRef))
		}
		if cimg.Dockerfile != "" && !c.discoveredDFs[cimg.Dockerfile] {
			c.add("pin-manifest", 0, cimg.ImageRef, fmt.Sprintf("canonical image %s references missing Dockerfile %s", cimg.ImageRef, cimg.Dockerfile))
		}
		if cimg.EmbeddedConst != "" {
			found := false
			for key, disc := range c.discoveredEmb {
				if disc.kind == "dockerfile" && disc.name == cimg.EmbeddedConst && strings.HasPrefix(key, "dockerfile|") {
					found = true
					break
				}
			}
			if !found {
				c.add("pin-manifest", 0, cimg.ImageRef, fmt.Sprintf("canonical image %s references unregistered embedded Dockerfile %s", cimg.ImageRef, cimg.EmbeddedConst))
			}
		}
		switch cimg.BuildStatus {
		case "verified":
			if strings.TrimSpace(cimg.BuildSource) == "" || strings.TrimSpace(cimg.VerifiedAt) == "" {
				c.add("pin-manifest", 0, cimg.ImageRef, fmt.Sprintf("canonical image %s marked build verified without source/date evidence", cimg.ImageRef))
			}
			if cimg.Dockerfile == "" && cimg.EmbeddedConst == "" {
				c.add("pin-manifest", 0, cimg.ImageRef, fmt.Sprintf("canonical image %s marked build verified without a Dockerfile or embedded source", cimg.ImageRef))
			}
		case "skipped":
			if strings.TrimSpace(cimg.SkipReason) == "" {
				c.add("pin-manifest", 0, cimg.ImageRef, fmt.Sprintf("canonical image %s is skipped without a concrete reason", cimg.ImageRef))
			}
			if strings.TrimSpace(cimg.CapabilityTest) == "" {
				c.add("pin-manifest", 0, cimg.ImageRef, fmt.Sprintf("canonical image %s skip lacks a capability test", cimg.ImageRef))
			}
			skip, ok := skipByName[cimg.ImageRef]
			if !ok || strings.TrimSpace(skip.Reason) == "" {
				c.add("pin-manifest", 0, cimg.ImageRef, fmt.Sprintf("canonical image %s skip is absent from the pin manifest skip table", cimg.ImageRef))
			}
		}
		if strings.TrimSpace(cimg.CapabilityTest) != "" && !c.testFuncs[cimg.CapabilityTest] {
			c.add("pin-manifest", 0, cimg.ImageRef, fmt.Sprintf("capability test %s referenced by canonical image %s does not exist in repo tests", cimg.CapabilityTest, cimg.ImageRef))
		}
	}
	for _, skip := range c.manifest.Skips {
		if strings.TrimSpace(skip.CapabilityTest) != "" && !c.testFuncs[skip.CapabilityTest] {
			c.add("pin-manifest", 0, skip.Name, fmt.Sprintf("capability test %s referenced by skip entry %s does not exist in repo tests", skip.CapabilityTest, skip.Name))
		}
	}

}

func collectTestFunctions(root string) (map[string]bool, error) {
	out := map[string]bool{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			name := d.Name()
			switch name {
			case ".git", "web", "docs", ".superpowers", ".commandcode", "vendor", "node_modules", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range imageTestFuncRE.FindAllStringSubmatch(string(data), -1) {
			out[m[1]] = true
		}
		return nil
	})
	return out, err
}

func (c *checker) knownCanonicalRef(ref string) bool {
	for _, img := range c.manifest.Canonical {
		if img.ImageRef == ref {
			return true
		}
	}
	return false
}

var (
	apkAddLineRE    = regexp.MustCompile(`(?i)\bapk\s+add\b([^\n;|&]*)`)
	apkPinPatternRE = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._+-]*)=([A-Za-z0-9][A-Za-z0-9._+~:-]*)$`)
	apkVarNameRE    = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)
)

var apkValueFlags = map[string]bool{
	"--repository": true, "-X": true, "--virtual": true, "-t": true,
	"--arch": true, "--keys-dir": true, "--repositories-file": true,
	"--root": true, "--progress-fd": true, "--wait": true,
}

func apkTokenHasExpansion(tok string) bool {
	return strings.ContainsAny(tok, "$`{}()*?")
}

func unpinnedApkPackages(content string) []string {
	// Drop comment-only lines, then join Dockerfile backslash continuations
	// so multiline apk add lists are scanned as one logical instruction.
	var kept []string
	for _, raw := range strings.Split(content, "\n") {
		if strings.HasPrefix(strings.TrimSpace(raw), "#") {
			continue
		}
		kept = append(kept, raw)
	}
	joined := strings.Join(kept, "\n")
	joined = strings.ReplaceAll(joined, "\\\r\n", " ")
	joined = strings.ReplaceAll(joined, "\\\n", " ")
	var out []string
	seen := map[string]bool{}
	add := func(tok string) {
		if tok != "" && !seen[tok] {
			seen[tok] = true
			out = append(out, tok)
		}
	}
	for _, m := range apkAddLineRE.FindAllStringSubmatch(joined, -1) {
		tokens := strings.Fields(m[1])
		for i := 0; i < len(tokens); i++ {
			tok := strings.Trim(tokens[i], `"'`)
			if tok == "" || tok == "\\" {
				continue
			}
			if strings.HasPrefix(tok, "--") {
				name := tok
				if eq := strings.Index(tok, "="); eq >= 0 {
					name = tok[:eq]
				}
				if apkValueFlags[name] && !strings.Contains(tok, "=") {
					i++
				}
				continue
			}
			if strings.HasPrefix(tok, "-") {
				if apkValueFlags[tok] {
					i++
				}
				continue
			}
			if strings.HasPrefix(tok, "#") {
				break
			}
			if apkTokenHasExpansion(tok) {
				add(tok)
				continue
			}
			if m2 := apkPinPatternRE.FindStringSubmatch(tok); m2 != nil {
				continue
			}
			add(strings.TrimRight(tok, ",;"))
		}
	}
	sort.Strings(out)
	return out
}

func limitationNamesToken(reason, tok string) bool {
	if strings.Contains(reason, tok) {
		return true
	}
	for _, name := range apkVarNameRE.FindAllString(tok, -1) {
		if name != "" && strings.Contains(reason, name) {
			return true
		}
	}
	return false
}

// PinManifestJSON returns the manifest as indented JSON (for tooling/audits).
func PinManifestJSON() ([]byte, error) {
	return json.MarshalIndent(DefaultPinManifest, "", "  ")
}
