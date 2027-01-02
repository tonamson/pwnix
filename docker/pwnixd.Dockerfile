FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS web-build
WORKDIR /web
COPY web/package*.json ./
RUN npm ci
COPY web/ ./
RUN --mount=type=cache,target=/web/.next/cache npm run build

FROM golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS go-build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web-build /web/out ./cmd/pwnixd/webdist
ARG PWNIX_VERSION=dev
ARG PWNIX_COMMIT=unknown
ARG PWNIX_DATE=unknown
RUN --mount=type=cache,target=/root/.cache/go-build \
    LDFLAGS="-buildid= -X pwnix/internal/buildinfo.Version=${PWNIX_VERSION} -X pwnix/internal/buildinfo.Commit=${PWNIX_COMMIT} -X pwnix/internal/buildinfo.Date=${PWNIX_DATE}" && \
    CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="$LDFLAGS" -o /out/pwnixd ./cmd/pwnixd && \
    CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid=" -o /out/rtbackup ./cmd/pwnixbackup && \
    CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid=" -o /out/pwnixops ./cmd/pwnixops && \
    CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid=" -o /out/rtaccept ./cmd/rtaccept && \
    CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid=" -o /out/rtexport ./cmd/pwnixexport

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache ca-certificates=20261020-r0 && adduser -D -u 65532 rt && mkdir -p /data && chown 65532:65532 /data
COPY --from=go-build /out/pwnixd /usr/local/bin/pwnixd
COPY --from=go-build /out/rtbackup /usr/local/bin/rtbackup
COPY --from=go-build /out/pwnixops /usr/local/bin/pwnixops
COPY --from=go-build /out/rtaccept /usr/local/bin/rtaccept
COPY --from=go-build /out/rtexport /usr/local/bin/rtexport
USER 65532:65532
EXPOSE 8787
ENTRYPOINT ["/usr/local/bin/pwnixd"]
