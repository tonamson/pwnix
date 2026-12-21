# V5 Task 9 lazy crypto-tools Solana verification image.
#
# Digest pin resolved with Docker at execution (Task 6, 2026-12-21):
#   solanalabs/solana:v1.18.26@sha256:098806e64d44bccdbedbf07c2edabd1c850b92c8a4a0f81eba9c789034813db6
# Binaries: solana, solana-test-validator, spl-token (1.18.26; Apache-2.0;
# linux/amd64 image).
FROM solanalabs/solana:v1.18.26@sha256:098806e64d44bccdbedbf07c2edabd1c850b92c8a4a0f81eba9c789034813db6
LABEL org.opencontainers.image.title="pwnix-tools-crypto-solana" \
      org.opencontainers.image.description="Lazy Solana verification tools (solana/solana-test-validator/spl-token 1.18.26) pinned by digest" \
      org.opencontainers.image.version="1.18.26" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.pwnix.crypto.tools.chain="solana" \
      org.pwnix.crypto.tools.base_digest="sha256:098806e64d44bccdbedbf07c2edabd1c850b92c8a4a0f81eba9c789034813db6"
USER 65532:65532
WORKDIR /tmp
