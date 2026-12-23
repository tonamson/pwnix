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
	"regexp"
	"strings"
)

// V4 game/IAP lab fixture image references. The image is registered lazily at
// package init and pulled/built only on first authorized use; EnsureImages
// never builds or pulls it.
const (
	IAPLabImageRef      = "pwnix-lab-iap:local"
	IAPLabBaseImageRef  = "debian@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c"
	IAPLabBuildImageRef = "golang@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe"
)

//go:embed iapbuild/context.tar.gz
var iapLabBuildContextGzip []byte

// iapLabDockerfile is the embedded build context for the pinned lab-only IAP
// fixture image. It must stay byte-equal to docker/lab-iap/Dockerfile.
const iapLabDockerfile = `# Pinned pwnix-lab-iap:local fixture image (V4 Task 10). Lab-only mock game
# payment/ledger server with SQLite ledger and deterministic seed data.
# No host mounts, no host Docker socket, no privileged mode, no host network
# and no external network are configured in this image. No real payment
# provider endpoint or credential is bundled or read at runtime.
#
# Pin verification (2026-12-20):
#   - Build image: golang:1.26-alpine
#     OCI index digest:
#     sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe
#   - Runtime image: debian:bookworm-slim
#     sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
FROM golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY internal ./internal
COPY docker/lab-iap ./docker/lab-iap
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o /out/pwnix-lab-iap ./docker/lab-iap

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
LABEL org.opencontainers.image.title="pwnix-lab-iap" \
      org.opencontainers.image.description="Lab-only mock game IAP fixture server with deterministic SQLite ledger (no real provider)" \
      org.opencontainers.image.version="1" \
      org.opencontainers.image.licenses="MIT" \
      org.pwnix.iap.tool="lab-iap" \
      org.pwnix.iap.version="1" \
      org.pwnix.iap.base_digest="sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c" \
      org.pwnix.iap.build_image="golang@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe" \
      org.pwnix.iap.mode="lab-only" \
      org.pwnix.iap.dockerfile_sha256="sha256:3f375759d0b93ac5ba2c4bcb7b72ce86c675a0a48f346743466cd835f5300af1"

RUN set -eu; \
    groupadd --gid 65532 rt; \
    useradd --uid 65532 --gid 65532 --no-create-home --home-dir /tmp --shell /usr/sbin/nologin rt; \
    mkdir -p /app /tmp/pwnix-lab-iap /work /work/out; \
    chown -R 65532:65532 /app /tmp/pwnix-lab-iap /work; \
    chmod 0755 /work /work/out; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*

COPY --from=build /out/pwnix-lab-iap /usr/local/bin/pwnix-lab-iap
COPY docker/lab-iap/seed.sql /app/seed.sql
WORKDIR /app
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/pwnix-lab-iap"]
`

const iapLabDockerfileChecksumLabel = "org.pwnix.iap.dockerfile_sha256"

var iapLabDockerfileChecksumPattern = regexp.MustCompile(`(?m)^(\s*org\.pwnix\.iap\.dockerfile_sha256=")[^"]*(".*)$`)

func iapLabChecksum() string {
	sum := sha256.Sum256([]byte(iapLabDockerfile))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func iapLabProvenanceChecksum(dockerfile string) string {
	normalized := iapLabDockerfileChecksumPattern.ReplaceAllString(dockerfile, `${1}${2}`)
	sum := sha256.Sum256([]byte(normalized))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func loadIAPLabBuildFiles() map[string][]byte {
	gz, err := gzip.NewReader(bytes.NewReader(iapLabBuildContextGzip))
	if err != nil {
		panic(fmt.Sprintf("sandbox: open iap lab build context: %v", err))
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
			panic(fmt.Sprintf("sandbox: read iap lab build context: %v", err))
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		name := hdr.Name
		if name == "" || name != strings.TrimSpace(name) || strings.HasPrefix(name, "/") ||
			strings.Contains(name, "\\") || strings.Contains(name, "..") || path.Clean(name) != name {
			panic(fmt.Sprintf("sandbox: invalid iap lab build context path %q", name))
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			panic(fmt.Sprintf("sandbox: read iap lab build file %q: %v", name, err))
		}
		files[name] = data
	}
	if len(files) == 0 {
		panic("sandbox: iap lab build context is empty")
	}
	return files
}

var iapLabBuildFiles = loadIAPLabBuildFiles()

// IAPLabProvenanceLabels returns the required reproducible provenance labels
// embedded in docker/lab-iap/Dockerfile.
func IAPLabProvenanceLabels() map[string]string {
	return map[string]string{
		"org.pwnix.iap.tool":          "lab-iap",
		"org.pwnix.iap.version":       "1",
		"org.pwnix.iap.base_digest":   "sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c",
		"org.pwnix.iap.build_image":   IAPLabBuildImageRef,
		"org.pwnix.iap.mode":          "lab-only",
		iapLabDockerfileChecksumLabel: iapLabProvenanceChecksum(iapLabDockerfile),
	}
}

func iapLabImageSpec() ToolImageSpec {
	return ToolImageSpec{
		ImageRef:       IAPLabImageRef,
		BaseImageRef:   IAPLabBaseImageRef,
		Dockerfile:     iapLabDockerfile,
		BuildFiles:     iapLabBuildFiles,
		Checksum:       iapLabChecksum(),
		RequiredLabels: IAPLabProvenanceLabels(),
	}
}

func init() {
	if err := RegisterToolImage(iapLabImageSpec()); err != nil {
		panic(fmt.Sprintf("sandbox: register iap lab image: %v", err))
	}
}

// EnsureIAPLabImage lazily builds/ensures pwnix-lab-iap:local through the
// generic tool image registry. Worker startup/EnsureImages never builds it.
func (m *Manager) EnsureIAPLabImage(ctx context.Context) error {
	return m.EnsureToolImage(ctx, IAPLabImageRef)
}
