FROM golang:1.26-alpine AS go-build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/rtw ./cmd/rtw && \
    CGO_ENABLED=0 go build -trimpath -o /out/rtguard ./cmd/rtguard && \
    CGO_ENABLED=0 go build -trimpath -o /out/rt-fetch ./cmd/rt-fetch && \
    CGO_ENABLED=0 go build -trimpath -o /out/rtnet ./cmd/rtnet

FROM alpine:3.22
RUN apk add --no-cache ca-certificates && adduser -D -u 65532 rt && mkdir -p /data /opt/rt-assets && chown 65532:65532 /data
COPY --from=go-build /out/rtw /usr/local/bin/rtw
COPY --from=go-build /out/rtguard /opt/rt-assets/rtguard
COPY --from=go-build /out/rt-fetch /opt/rt-assets/rt-fetch
COPY --from=go-build /out/rtnet /opt/rt-assets/rtnet
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/rtw"]
