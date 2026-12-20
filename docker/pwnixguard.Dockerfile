FROM golang:1.26-alpine AS go-build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/pwnixguard ./cmd/pwnixguard

FROM alpine:3.22
RUN apk add --no-cache ca-certificates && adduser -D -u 65532 rt && mkdir -p /data && chown 65532:65532 /data
COPY --from=go-build /out/pwnixguard /usr/local/bin/pwnixguard
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/pwnixguard"]
