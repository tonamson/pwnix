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

// M12 payload/stager builder image references (lazy; built only when an authorized
// M12 campaign requires an implant binary).
const (
	PayloadBuilderImageRef      = "pwnix-payload-builder:local"
	PayloadBuilderBuildImageRef = "golang@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe"
	PayloadBuilderBaseImageRef  = "alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"
)

//go:embed payloadbuild/context.tar.gz
var payloadBuilderBuildContextGzip []byte

// payloadBuilderDockerfile must stay byte-equal to
// docker/implant-builder.Dockerfile (verified by hardening pin checks).
const payloadBuilderDockerfile = `# Pinned pwnix-payload-builder:local deterministic payload/stager builder (M12 Task 12).
# Builds the five authorized target platforms offline; no runtime secrets,
# enrollment tokens or plaintext C2 config are embedded in the binaries.
FROM golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY internal/implant ./internal/implant
COPY internal/payload ./internal/payload
COPY docker/payload ./docker/payload
RUN set -eu; mkdir -p /out; \
    for target in linux/amd64 linux/arm64 windows/amd64 darwin/amd64 darwin/arm64; do \
      os=${target%/*}; arch=${target#*/}; \
      CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -tags payload_builder -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o "/out/pwnix-payload-${os}-${arch}" ./docker/payload; \
    done; \
    (cd /out && sha256sum pwnix-payload-* > SHA256SUMS)

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS runtime
LABEL org.opencontainers.image.title="pwnix-payload-builder" \
      org.opencontainers.image.description="Deterministic payload/stager builder output for assigned targets" \
      org.opencontainers.image.version="1" \
      org.pwnix.payload.tool="payload-builder" \
      org.pwnix.payload.version="1" \
      org.pwnix.payload.mode="assigned-target-only" \
      org.pwnix.payload.base_digest="sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f" \
      org.pwnix.payload.build_image="golang@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe"
RUN set -eu; addgroup -g 65532 -S pwnix; adduser -u 65532 -G pwnix -S -D -H -h /tmp pwnix; mkdir -p /out; chown -R 65532:65532 /out
COPY --from=build /out /out
WORKDIR /out
USER 65532:65532
`

func payloadBuilderChecksum() string {
	sum := sha256.Sum256([]byte(payloadBuilderDockerfile))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func loadPayloadBuilderBuildFiles() map[string][]byte {
	gz, err := gzip.NewReader(bytes.NewReader(payloadBuilderBuildContextGzip))
	if err != nil {
		panic(fmt.Sprintf("sandbox: open payload builder build context: %v", err))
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
			panic(fmt.Sprintf("sandbox: read payload builder build context: %v", err))
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		name := hdr.Name
		if name == "" || name != strings.TrimSpace(name) || strings.HasPrefix(name, "/") ||
			strings.Contains(name, "\\") || strings.Contains(name, "..") || path.Clean(name) != name ||
			strings.HasSuffix(name, "_test.go") {
			panic(fmt.Sprintf("sandbox: invalid payload builder build context path %q", name))
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			panic(fmt.Sprintf("sandbox: read payload builder build file %q: %v", name, err))
		}
		files[name] = data
	}
	if len(files) == 0 {
		panic("sandbox: payload builder build context is empty")
	}
	return files
}

var payloadBuilderBuildFiles = loadPayloadBuilderBuildFiles()

// PayloadBuilderProvenanceLabels returns required labels embedded in the
// pinned builder Dockerfile.
func PayloadBuilderProvenanceLabels() map[string]string {
	return map[string]string{
		"org.pwnix.payload.tool":        "payload-builder",
		"org.pwnix.payload.version":     "1",
		"org.pwnix.payload.mode":        "assigned-target-only",
		"org.pwnix.payload.base_digest": "sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f",
		"org.pwnix.payload.build_image": PayloadBuilderBuildImageRef,
	}
}

func payloadBuilderImageSpec() ToolImageSpec {
	return ToolImageSpec{
		ImageRef:       PayloadBuilderImageRef,
		BaseImageRef:   PayloadBuilderBaseImageRef,
		Dockerfile:     payloadBuilderDockerfile,
		BuildFiles:     payloadBuilderBuildFiles,
		Checksum:       payloadBuilderChecksum(),
		RequiredLabels: PayloadBuilderProvenanceLabels(),
	}
}

func init() {
	if err := RegisterToolImage(payloadBuilderImageSpec()); err != nil {
		panic(fmt.Sprintf("sandbox: register payload builder image: %v", err))
	}
}

// EnsurePayloadBuilderImage lazily builds/ensures the pinned multi-platform
// builder image through the generic tool image registry.
func (m *Manager) EnsurePayloadBuilderImage(ctx context.Context) error {
	return m.EnsureToolImage(ctx, PayloadBuilderImageRef)
}
