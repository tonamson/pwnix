# rtnet L3 scope gateway image.
#
# Stage 1 builds the static rtnet binary (CGO_ENABLED=0). Stage 2 pins the
# Alpine runtime base by digest. The same digest is verified and used by
# docker/intel-tools.Dockerfile in this repository:
#   alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
# nftables is installed from Alpine's package repository at build time; no
# guessed checksums are used.
#
# rtnet needs CAP_NET_ADMIN (nftables) and the container sysctl
# net.ipv4.ip_forward=1. The sandbox manager runs the container with only
# NET_ADMIN added, a read-only rootfs, no host mounts, and a tmpfs /tmp; the
# image intentionally does not switch to a non-root user because nft requires
# root (or file capabilities that apk does not provide).
FROM golang:1.26-alpine AS go-build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/rtnet ./cmd/rtnet

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache nftables ca-certificates
COPY --from=go-build /out/rtnet /usr/local/bin/rtnet
ENTRYPOINT ["/usr/local/bin/rtnet"]
