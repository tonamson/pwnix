FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS atomic-builder

ARG ATOMIC_COMMIT=a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6
ARG ATOMIC_SHA256=05a3da3ea9ba4225d92983ba8066ef74f391bb4e6f3059e578b9b9f539d9bec7
ARG ATOMIC_LICENSE_SHA256=65af6027045d23175366eab50e460ab3ee7790e591cb84cc32c78ac63a4c90e1

RUN set -eux; \
    apk add --no-cache ca-certificates=20261020-r0 tar=1.35-r3 wget=1.25.0-r1; \
    mkdir -p /out/atomic-red-team/atomics /out/licenses; \
    wget -qO /tmp/atomic.tar.gz "https://github.com/redcanaryco/atomic-red-team/archive/${ATOMIC_COMMIT}.tar.gz"; \
    echo "${ATOMIC_SHA256}  /tmp/atomic.tar.gz" | sha256sum -c -; \
    mkdir -p /tmp/atomic-extract; \
    tar -xzf /tmp/atomic.tar.gz -C /tmp/atomic-extract --strip-components=1; \
    echo "${ATOMIC_LICENSE_SHA256}  /tmp/atomic-extract/LICENSE.txt" | sha256sum -c -; \
    cp /tmp/atomic-extract/LICENSE.txt /out/licenses/atomic-LICENSE.txt; \
    for t in T1016 T1033 T1049 T1057 T1082 T1083; do \
      cp -a "/tmp/atomic-extract/atomics/${t}" /out/atomic-red-team/atomics/; \
    done; \
    rm -rf /tmp/atomic.tar.gz /tmp/atomic-extract 2>/dev/null || true; \
    test -f /out/atomic-red-team/atomics/T1016/T1016.yaml

FROM golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS go-build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG PWNIX_VERSION=dev
ARG PWNIX_COMMIT=unknown
ARG PWNIX_DATE=unknown
RUN --mount=type=cache,target=/root/.cache/go-build \
    LDFLAGS="-buildid= -X pwnix/internal/buildinfo.Version=${PWNIX_VERSION} -X pwnix/internal/buildinfo.Commit=${PWNIX_COMMIT} -X pwnix/internal/buildinfo.Date=${PWNIX_DATE}" && \
    CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="$LDFLAGS" -o /out/pwnixw ./cmd/pwnixw && \
    CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid=" -o /out/pwnixguard ./cmd/pwnixguard && \
    CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid=" -o /out/pwnix-fetch ./cmd/pwnix-fetch && \
    CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid=" -o /out/pwnix-argv-runner ./cmd/pwnix-argv-runner && \
    CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid=" -o /out/pwnix-request ./cmd/pwnix-request && \
    CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid=" -o /out/pwnix-jwt ./cmd/pwnix-jwt && \
    CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid=" -o /out/pwnix-race ./cmd/pwnix-race && \
    CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid=" -o /out/pwnixnet ./cmd/pwnixnet && \
    CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid=" -o /out/rtbackup ./cmd/pwnixbackup

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache ca-certificates=20261020-r0 && adduser -D -u 65532 rt && mkdir -p /data /opt/pwnix-assets /opt/pwnix-atomic /usr/share/licenses/pwnix-atomic && chown 65532:65532 /data
COPY --from=go-build /out/pwnixw /usr/local/bin/pwnixw
COPY --from=go-build /out/rtbackup /usr/local/bin/rtbackup
COPY --from=go-build /out/pwnixguard /opt/pwnix-assets/pwnixguard
COPY --from=go-build /out/pwnix-fetch /opt/pwnix-assets/pwnix-fetch
COPY --from=go-build /out/pwnix-argv-runner /opt/pwnix-assets/pwnix-argv-runner
COPY --from=go-build /out/pwnix-request /opt/pwnix-assets/pwnix-request
COPY --from=go-build /out/pwnix-jwt /opt/pwnix-assets/pwnix-jwt
COPY --from=go-build /out/pwnix-race /opt/pwnix-assets/pwnix-race
COPY --from=go-build /out/pwnixnet /opt/pwnix-assets/pwnixnet
COPY --from=atomic-builder /out/atomic-red-team /opt/pwnix-atomic
COPY --from=atomic-builder /out/licenses/atomic-LICENSE.txt /usr/share/licenses/pwnix-atomic/atomic-LICENSE.txt
RUN set -eux; \
    chmod -R a+rX /opt/pwnix-atomic /usr/share/licenses/pwnix-atomic; \
    test -f /opt/pwnix-atomic/atomics/T1016/T1016.yaml; \
    test -r /opt/pwnix-atomic/atomics/T1016/T1016.yaml
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/pwnixw"]
