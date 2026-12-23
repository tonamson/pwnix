FROM golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS go-build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid=" -o /out/pwnixguard ./cmd/pwnixguard

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache ca-certificates=20261020-r0 && adduser -D -u 65532 rt && mkdir -p /data && chown 65532:65532 /data
COPY --from=go-build /out/pwnixguard /usr/local/bin/pwnixguard
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/pwnixguard"]
