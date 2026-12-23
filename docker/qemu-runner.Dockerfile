# QEMU VM runner image (pwnix-qemu-runner:local) used by runtime.QEMURuntime and
# the compose qemu-windows profile. The runtime runs qemu-system-x86_64
# directly (overriding ENTRYPOINT) and uses qemu-img in short-lived helper
# containers against the shared /data volume. Base pinned by digest (Alpine
# 3.22), matching the other pinned runtime images; qemu packages pinned to
# verified Alpine 3.22 versions.
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache qemu-system-x86_64=10.0.0-r1 qemu-img=10.0.0-r1
RUN addgroup -g 65532 rt && adduser -D -u 65532 -G rt rt && mkdir -p /data && chown rt:rt /data
WORKDIR /data
ENTRYPOINT ["/bin/sh","-c"]
