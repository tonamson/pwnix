package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// Self-hosted OAST server image constants. The base image digest is pinned and
// copied into docker/oast.Dockerfile; tests assert exact sync.
const (
	defaultOASTImage = "pwnix-oast:local"
	oastBaseImageRef = "alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"
)

// oastDockerfile is the embedded build context for the self-hosted interactsh
// server image used by operator runbooks/smoke only. It is built lazily via
// EnsureOASTImage and is never started at worker startup.
const oastDockerfile = `# Self-hosted interactsh OAST server image (pwnix-oast:local) built lazily inside
# dind by the sandbox manager for operator runbook/smoke use only. It is not
# started at worker startup and never used as an internal OAST client in a
# sandbox. The base image is digest-pinned and interactsh-server v1.4.1 (MIT)
# is downloaded from the pinned release URL and SHA-256 verified at build time.
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f

ARG INTERACTSH_VERSION=1.4.1

LABEL org.opencontainers.image.title="pwnix-oast" \
      org.opencontainers.image.description="Pinned self-hosted interactsh OAST server (MIT; operator runbook only, not started at worker startup)" \
      org.opencontainers.image.version="interactsh-server=${INTERACTSH_VERSION}" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/projectdiscovery/interactsh"

RUN set -eux; \
    apk add --no-cache ca-certificates=20261020-r0; \
    arch="$(uname -m)"; \
    case "$arch" in \
      x86_64) interactsh_arch="amd64"; interactsh_sha="b7dde5f294dc4ca5f3ec3d1b9dec5f3ad3939ea77a68e286909c014369f5115e"; \
        ;; \
      aarch64) interactsh_arch="arm64"; interactsh_sha="e6113565860916c74ec038f48a7c75ed71922e7fb5029621bf9a4de3cdbbc97f"; \
        ;; \
      *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
    esac; \
    cd /tmp; \
    wget -qO interactsh-server.zip "https://github.com/projectdiscovery/interactsh/releases/download/v${INTERACTSH_VERSION}/interactsh-server_${INTERACTSH_VERSION}_linux_${interactsh_arch}.zip"; \
    echo "${interactsh_sha}  interactsh-server.zip" | sha256sum -c -; \
    mkdir interactsh-server-extract; unzip -q interactsh-server.zip -d interactsh-server-extract; \
    install -m 0755 interactsh-server-extract/interactsh-server /usr/local/bin/interactsh-server; \
    mkdir -p /usr/share/licenses/interactsh; \
    cp interactsh-server-extract/LICENSE.md /usr/share/licenses/interactsh/LICENSE.md; \
    rm -rf /tmp/*; \
    adduser -D -u 65532 rt; \
    mkdir -p /work /tmp/cache /home/rt; \
    chown -R 65532:65532 /work /tmp/cache /home/rt; \
    chmod 1777 /tmp; \
    interactsh-server -version; \
    interactsh-server -h >/dev/null; \
    rm -rf /tmp/.cache /tmp/.config /tmp/.local

WORKDIR /work
ENV HOME=/tmp XDG_CACHE_HOME=/tmp/cache
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/interactsh-server"]
CMD ["-h"]
`

func oastImageChecksum() string {
	sum := sha256.Sum256([]byte(oastDockerfile))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func oastToolImageSpec() ToolImageSpec {
	return ToolImageSpec{
		ImageRef:     defaultOASTImage,
		BaseImageRef: oastBaseImageRef,
		Dockerfile:   oastDockerfile,
		Checksum:     oastImageChecksum(),
	}
}

// EnsureOASTImage lazily builds/ensures pwnix-oast:local via the generic tool
// image registry.
func (m *Manager) EnsureOASTImage(ctx context.Context) error {
	return m.EnsureToolImage(ctx, defaultOASTImage)
}

func init() {
	if err := RegisterToolImage(oastToolImageSpec()); err != nil {
		panic(fmt.Sprintf("sandbox: register OAST image: %v", err))
	}
}
