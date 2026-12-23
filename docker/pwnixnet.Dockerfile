# pwnixnet L3 scope gateway runtime image (built inside dind by sandbox.Manager.EnsureNet).
# The pwnixnet binary is built by docker/pwnixw.Dockerfile into /opt/pwnix-assets/pwnixnet and
# copied into the dind build context as "pwnixnet" (mode 0755).
# Base pinned by digest; nftables and ca-certificates pinned to verified Alpine 3.22 package versions.
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache nftables=1.1.3-r0 ca-certificates=20261020-r0
COPY pwnixnet /usr/local/bin/pwnixnet
ENTRYPOINT ["/usr/local/bin/pwnixnet"]
