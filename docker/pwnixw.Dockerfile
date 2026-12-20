FROM golang:1.26-alpine AS go-build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/pwnixw ./cmd/pwnixw && \
    CGO_ENABLED=0 go build -trimpath -o /out/pwnixguard ./cmd/pwnixguard && \
    CGO_ENABLED=0 go build -trimpath -o /out/pwnix-fetch ./cmd/pwnix-fetch && \
    CGO_ENABLED=0 go build -trimpath -o /out/pwnixnet ./cmd/pwnixnet

FROM alpine:3.22
RUN apk add --no-cache ca-certificates && adduser -D -u 65532 rt && mkdir -p /data /opt/rt-assets && chown 65532:65532 /data
COPY --from=go-build /out/pwnixw /usr/local/bin/pwnixw
COPY --from=go-build /out/pwnixguard /opt/rt-assets/pwnixguard
COPY --from=go-build /out/pwnix-fetch /opt/rt-assets/pwnix-fetch
COPY --from=go-build /out/pwnixnet /opt/rt-assets/pwnixnet
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/pwnixw"]
