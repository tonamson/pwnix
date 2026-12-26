# Pinned internal-only Kubernetes wrapper image (M10 Task 10).
# kubectl/trivy/kube-bench binary pins are recorded in the U6 pin manifest
# when verified; in this environment no live image build/smoke was executed
# (truthful skipped canonical status).
#
# License: kubectl Apache-2.0; in-repo wrapper scripts MIT.
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache ca-certificates=20261020-r0 \
    && addgroup -g 65532 -S rt \
    && adduser -u 65532 -G rt -S -D -H rt \
    && mkdir -p /opt/rt-k8s /work/input /work/out /work/creds /work/secret-out /work/.rt \
    && chown -R 65532:65532 /work /opt/rt-k8s \
    && chmod 0755 /work /work/input /work/out \
    && chmod 0700 /work/creds /work/secret-out /work/.rt
COPY k8s-tools/kubectl-wrapper /opt/rt-k8s/kubectl-wrapper
RUN chmod 0755 /opt/rt-k8s/kubectl-wrapper
LABEL org.opencontainers.image.title="pwnix-tools-k8s" \
      org.opencontainers.image.description="Fixed-argv assigned Kubernetes wrapper" \
      org.opencontainers.image.version="1" \
      org.opencontainers.image.licenses="Apache-2.0,MIT"
WORKDIR /work
USER 65532:65532
ENTRYPOINT ["/opt/rt-k8s/kubectl-wrapper"]
