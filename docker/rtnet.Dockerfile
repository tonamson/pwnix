# rtnet L3 scope gateway runtime image (built inside dind by sandbox.Manager.EnsureNet).
# The rtnet binary is built by docker/rtw.Dockerfile into /opt/rt-assets/rtnet and
# copied into the dind build context as "rtnet" (mode 0755).
# Base pinned by digest; nftables pinned to the verified Alpine 3.22 package version.
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache nftables=1.1.3-r0 ca-certificates
COPY rtnet /usr/local/bin/rtnet
ENTRYPOINT ["/usr/local/bin/rtnet"]
