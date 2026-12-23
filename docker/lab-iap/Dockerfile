# Pinned pwnix-lab-iap:local fixture image (V4 Task 10). Lab-only mock game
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
