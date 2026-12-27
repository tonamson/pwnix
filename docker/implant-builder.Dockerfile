# Pinned pwnix-implant-builder:local multi-platform agent builder (M12 Task 2).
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
