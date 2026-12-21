# V5 Task 9 lazy crypto-tools EVM verification image.
#
# Digest pin resolved with Docker at execution (Task 6, 2026-12-21):
#   ghcr.io/foundry-rs/foundry:v1.4.1@sha256:629bebb49d1ba44a52a9fc14229dd58930e3193b4b206ae43ad00089e9ead95b
# Binaries: anvil, cast, forge (Foundry v1.4.1; MIT/Apache-2.0).
#
# Solc, Node 24 + Hardhat/ethers/viem and a separate independent verifier
# image are deliberately not installed: no digest-pinned base/package
# checksums were resolved for them at execution. They are reported truthfully
# as exact capability skips, never as an unpinned tag:
#   capability_unavailable:hardhat_image_unavailable
#   capability_unavailable:verifier_tool_image_unavailable
FROM ghcr.io/foundry-rs/foundry:v1.4.1@sha256:629bebb49d1ba44a52a9fc14229dd58930e3193b4b206ae43ad00089e9ead95b
LABEL org.opencontainers.image.title="pwnix-tools-crypto-evm" \
      org.opencontainers.image.description="Lazy EVM verification tools (Foundry anvil/cast/forge v1.4.1) pinned by digest" \
      org.opencontainers.image.version="v1.4.1" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0" \
      org.pwnix.crypto.tools.chain="evm" \
      org.pwnix.crypto.tools.base_digest="sha256:629bebb49d1ba44a52a9fc14229dd58930e3193b4b206ae43ad00089e9ead95b" \
      org.pwnix.crypto.tools.skipped="capability_unavailable:hardhat_image_unavailable,capability_unavailable:verifier_tool_image_unavailable"
USER 65532:65532
WORKDIR /tmp
