# Pinned pwnix-crypto-lab-target:local fixture image (V5 Task 6). Lab-only
# generated test key/seed/token fixture HTTP server serving /config.json and
# /debug.log for Task 4 scanner discovery and evidence capture. No production
# secrets, no host mounts, no Docker socket and no privileged runtime.
#
# Digest pins resolved with Docker at execution (2026-12-21):
#   golang:1.26-alpine
#     sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe
#   debian:bookworm-slim
#     sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
# Fixture source checksum (sha256 of docker/crypto-lab-target/main.go):
#   sha256:6bfa2709e2f9b92157c79bf327ea0f0b1a078caa6609b708031de35ae9bfcf65
FROM golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS build
WORKDIR /src
COPY docker/crypto-lab-target/main.go ./main.go
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o /out/pwnix-crypto-lab-target ./main.go

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
LABEL org.opencontainers.image.title="pwnix-crypto-lab-target" \
      org.opencontainers.image.description="Lab-only generated test key/seed/token fixture HTTP target (no production secrets)" \
      org.opencontainers.image.version="1" \
      org.opencontainers.image.licenses="MIT" \
      org.pwnix.crypto.lab.mode="lab-only" \
      org.pwnix.crypto.lab.fixture_source_sha256="sha256:6bfa2709e2f9b92157c79bf327ea0f0b1a078caa6609b708031de35ae9bfcf65" \
      org.pwnix.crypto.lab.build_base_digest="sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe" \
      org.pwnix.crypto.lab.runtime_base_digest="sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c"

RUN set -eu; \
    groupadd --gid 65532 rt; \
    useradd --uid 65532 --gid 65532 --no-create-home --home-dir /tmp --shell /usr/sbin/nologin rt; \
    mkdir -p /app; \
    chown -R 65532:65532 /app; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*

COPY --from=build /out/pwnix-crypto-lab-target /usr/local/bin/pwnix-crypto-lab-target
WORKDIR /app
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/pwnix-crypto-lab-target"]
