package sandbox

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"io"
	"path"
	"strings"
)

// M12 implant builder image references (lazy; built only when an authorized
// M12 campaign requires an implant binary).
const (
	ImplantBuilderImageRef      = "pwnix-implant-builder:local"
	ImplantBuilderBuildImageRef = "golang@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe"
	ImplantBuilderBaseImageRef  = "alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"
)

//go:embed implantbuild/context.tar.gz
var implantBuilderBuildContextGzip []byte

// implantBuilderDockerfile must stay byte-equal to
// docker/implant-builder.Dockerfile (verified by hardening pin checks).
const implantBuilderDockerfile = `# Pinned pwnix-implant-builder:local multi-platform agent builder (M12 Task 2).
# Deterministic offline Go build of the five authorized target platforms; no
# runtime secrets, tokens or network clients are embedded in the binaries.
FROM golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY internal/implant ./internal/implant
COPY docker/implant ./docker/implant
RUN set -eu; mkdir -p /out; \
    for target in linux/amd64 linux/arm64 windows/amd64 darwin/amd64 darwin/arm64; do \
      os=${target%/*}; arch=${target#*/}; \
      CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o "/out/pwnix-implant-${os}-${arch}" ./docker/implant; \
    done; \
    (cd /out && sha256sum pwnix-implant-* > SHA256SUMS)

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS runtime
LABEL org.opencontainers.image.title="pwnix-implant-builder" \
      org.opencontainers.image.description="Deterministic multi-platform M12 implant agent builder output" \
      org.opencontainers.image.version="1" \
      org.pwnix.implant.tool="implant-builder" \
      org.pwnix.implant.version="1" \
      org.pwnix.implant.mode="assigned-target-only" \
      org.pwnix.implant.base_digest="sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f" \
      org.pwnix.implant.build_image="golang@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe"
RUN set -eu; addgroup -g 65532 -S pwnix; adduser -u 65532 -G pwnix -S -D -H -h /tmp pwnix; mkdir -p /out; chown -R 65532:65532 /out
COPY --from=build /out /out
WORKDIR /out
USER 65532:65532
`

func implantBuilderChecksum() string {
	sum := sha256.Sum256([]byte(implantBuilderDockerfile))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func loadImplantBuilderBuildFiles() map[string][]byte {
	gz, err := gzip.NewReader(bytes.NewReader(implantBuilderBuildContextGzip))
	if err != nil {
		panic(fmt.Sprintf("sandbox: open implant builder build context: %v", err))
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	files := map[string][]byte{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			panic(fmt.Sprintf("sandbox: read implant builder build context: %v", err))
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		name := hdr.Name
		if name == "" || name != strings.TrimSpace(name) || strings.HasPrefix(name, "/") ||
			strings.Contains(name, "\\") || strings.Contains(name, "..") || path.Clean(name) != name ||
			strings.HasSuffix(name, "_test.go") {
			panic(fmt.Sprintf("sandbox: invalid implant builder build context path %q", name))
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			panic(fmt.Sprintf("sandbox: read implant builder build file %q: %v", name, err))
		}
		files[name] = data
	}
	if len(files) == 0 {
		panic("sandbox: implant builder build context is empty")
	}
	return files
}

var implantBuilderBuildFiles = loadImplantBuilderBuildFiles()

// ImplantBuilderProvenanceLabels returns required labels embedded in the
// pinned builder Dockerfile.
func ImplantBuilderProvenanceLabels() map[string]string {
	return map[string]string{
		"org.pwnix.implant.tool":        "implant-builder",
		"org.pwnix.implant.version":     "1",
		"org.pwnix.implant.mode":        "assigned-target-only",
		"org.pwnix.implant.base_digest": "sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f",
		"org.pwnix.implant.build_image": ImplantBuilderBuildImageRef,
	}
}

func implantBuilderImageSpec() ToolImageSpec {
	return ToolImageSpec{
		ImageRef:       ImplantBuilderImageRef,
		BaseImageRef:   ImplantBuilderBaseImageRef,
		Dockerfile:     implantBuilderDockerfile,
		BuildFiles:     implantBuilderBuildFiles,
		Checksum:       implantBuilderChecksum(),
		RequiredLabels: ImplantBuilderProvenanceLabels(),
	}
}

func init() {
	if err := RegisterToolImage(implantBuilderImageSpec()); err != nil {
		panic(fmt.Sprintf("sandbox: register implant builder image: %v", err))
	}
}

// EnsureImplantBuilderImage lazily builds/ensures the pinned multi-platform
// builder image through the generic tool image registry.
func (m *Manager) EnsureImplantBuilderImage(ctx context.Context) error {
	return m.EnsureToolImage(ctx, ImplantBuilderImageRef)
}
