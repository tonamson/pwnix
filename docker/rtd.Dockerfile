FROM node:24-alpine AS web-build
WORKDIR /web
COPY web/package*.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM golang:1.26-alpine AS go-build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web-build /web/out ./cmd/rtd/webdist
RUN CGO_ENABLED=0 go build -trimpath -o /out/rtd ./cmd/rtd

FROM alpine:3.22
RUN apk add --no-cache ca-certificates && adduser -D -u 65532 rt && mkdir -p /data && chown 65532:65532 /data
COPY --from=go-build /out/rtd /usr/local/bin/rtd
USER 65532:65532
EXPOSE 8787
ENTRYPOINT ["/usr/local/bin/rtd"]
