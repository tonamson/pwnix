package sandbox

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// endpointToolsImageRef is the lazy pinned Linux endpoint wrapper image.
const endpointToolsImageRef = "pwnix-tools-endpoint:local"

const endpointToolsBaseImageRef = "alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"

const endpointToolsDockerfile = `# Pinned internal-only Linux endpoint wrapper image (M10 Task 11).
# linpeas/pspy binary pins are recorded in the U6 pin manifest when verified;
# no live image build/smoke was executed in this environment (truthful skip).
#
# License: Mixed — in-repo wrapper MIT; OpenSSH BSD; linpeas MIT; pspy GPL-3.0;
# lsof BSD-style; findutils GPL-3.0; libcap BSD-3-Clause.
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache ca-certificates=20261020-r0 \
    && addgroup -g 65532 -S rt \
    && adduser -u 65532 -G rt -S -D -H rt \
    && mkdir -p /opt/rt-endpoint /work/input /work/out /work/creds /work/.rt \
    && chown -R 65532:65532 /work /opt/rt-endpoint \
    && chmod 0755 /work /work/input /work/out \
    && chmod 0700 /work/creds /work/.rt
COPY endpoint-tools/run_endpoint.sh /opt/rt-endpoint/run_endpoint.sh
COPY endpoint-tools/af.py /opt/rt-endpoint/af.py
RUN chmod 0755 /opt/rt-endpoint/run_endpoint.sh \
    && chmod 0644 /opt/rt-endpoint/af.py
LABEL org.opencontainers.image.title="pwnix-tools-endpoint" \
      org.opencontainers.image.description="Fixed-argv assigned Linux endpoint wrapper" \
      org.opencontainers.image.version="1" \
      org.opencontainers.image.licenses="MIT,BSD,GPL-3.0,BSD-3-Clause,MIT"
WORKDIR /work
USER 65532:65532
ENTRYPOINT ["/opt/rt-endpoint/run_endpoint.sh"]
`

func endpointToolImageSpec() ToolImageSpec {
	sum := sha256.Sum256([]byte(endpointToolsDockerfile))
	return ToolImageSpec{
		ImageRef:     endpointToolsImageRef,
		BaseImageRef: endpointToolsBaseImageRef,
		Dockerfile:   endpointToolsDockerfile,
		Checksum:     "sha256:" + hex.EncodeToString(sum[:]),
	}
}

func init() {
	if err := RegisterToolImage(endpointToolImageSpec()); err != nil {
		panic(fmt.Sprintf("sandbox: register endpoint tools image: %v", err))
	}
}
