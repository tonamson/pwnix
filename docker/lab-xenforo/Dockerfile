# Pwnix V4 owner-built XenForo-style lab fixture (pwnix-lab-xenforo:local).
# LAB ONLY: deliberately vulnerable forum fixture, never a third-party target.
# No host mounts, no host Docker socket, no privileged mode, no host network
# and no outbound network are configured in this image. The server makes no
# third-party egress and listens only on the isolated lab network/loopback
# published port.
#
# Pins (verified 2026-12-20):
#   - Builder: golang:1.26-alpine
#     OCI index digest sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe
#   - Runtime: alpine:3.22
#     OCI index digest sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
FROM golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS build

WORKDIR /src
ENV CGO_ENABLED=0 \
    GOTOOLCHAIN=local

COPY go.mod go.sum ./
RUN go mod download

COPY internal/labfixtures/xenforo.go ./internal/labfixtures/xenforo.go
COPY docker/lab-xenforo/main.go ./docker/lab-xenforo/main.go
COPY docker/lab-xenforo/seed.sql ./docker/lab-xenforo/seed.sql

RUN set -eu; \
    go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o /out/lab-xenforo ./docker/lab-xenforo; \
    test -x /out/lab-xenforo

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f

LABEL org.opencontainers.image.title="pwnix-lab-xenforo" \
      org.opencontainers.image.description="Owner-built V4 XenForo-style lab forum fixture (isolated lab only)" \
      org.opencontainers.image.version="fixture=1,go=1.26" \
      org.opencontainers.image.licenses="MIT" \
      org.pwnix.lab.fixture="lab-xenforo" \
      org.pwnix.lab.isolation="internal-network-only"

RUN set -eu; \
    addgroup -g 65532 -S lab; \
    adduser -u 65532 -S -G lab -H -s /sbin/nologin lab; \
    mkdir -p /app; \
    chown 65532:65532 /app; \
    chmod 0755 /app

COPY --from=build /out/lab-xenforo /usr/local/bin/lab-xenforo
COPY docker/lab-xenforo/seed.sql /app/seed.sql

ENV PWNIX_XENFORO_ADDR=:8080 \
    PWNIX_XENFORO_DB=/tmp/xenforo.db \
    PWNIX_XENFORO_SEED=/app/seed.sql

USER 65532:65532
EXPOSE 8080
HEALTHCHECK --interval=5s --timeout=3s --retries=20 CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/lab-xenforo"]
