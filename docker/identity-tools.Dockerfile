# Pinned internal-only identity provider wrapper image (M10 Task 8).
# Multi-stage build from pinned Go toolchain and pinned Alpine runtime; the
# wrapper is fixed-action only and never accepts free-form URLs.
#
# License: MIT (in-repo rt-identity wrapper and stdlib HTTP client).
FROM golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY cmd/rt-identity ./cmd/rt-identity
COPY internal/identitytarget ./internal/identitytarget
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -o /out/rt-identity ./cmd/rt-identity

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache ca-certificates=20261020-r0 \
    && addgroup -g 65532 -S rt \
    && adduser -u 65532 -G rt -S -D -H rt \
    && mkdir -p /work/input /work/out /work/secret-out /work/.rt \
    && chown -R 65532:65532 /work \
    && chmod 0755 /work /work/input /work/out \
    && chmod 0700 /work/secret-out /work/.rt
COPY --from=build /out/rt-identity /usr/local/bin/rt-identity
RUN chmod 0755 /usr/local/bin/rt-identity
LABEL org.opencontainers.image.title="pwnix-tools-identity" \
      org.opencontainers.image.description="Fixed-argv assigned identity provider wrapper" \
      org.opencontainers.image.version="1" \
      org.opencontainers.image.licenses="MIT"
WORKDIR /work
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/rt-identity"]
