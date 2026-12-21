# V5 Task 9 lazy crypto-tools Bitcoin verification image.
#
# Digest pin resolved with Docker at execution (Task 6, 2026-12-21):
#   bitcoin/bitcoin:28.0@sha256:45002e8f1e4abde81dc92117e91972352b5d2df171126a4a6a827f7eccb10d5b
# Binaries: bitcoind, bitcoin-cli (Bitcoin Core v28.0.0; MIT).
FROM bitcoin/bitcoin:28.0@sha256:45002e8f1e4abde81dc92117e91972352b5d2df171126a4a6a827f7eccb10d5b
LABEL org.opencontainers.image.title="pwnix-tools-crypto-btc" \
      org.opencontainers.image.description="Lazy Bitcoin verification tools (bitcoind/bitcoin-cli 28.0) pinned by digest" \
      org.opencontainers.image.version="28.0" \
      org.opencontainers.image.licenses="MIT" \
      org.pwnix.crypto.tools.chain="bitcoin" \
      org.pwnix.crypto.tools.base_digest="sha256:45002e8f1e4abde81dc92117e91972352b5d2df171126a4a6a827f7eccb10d5b"
USER 65532:65532
WORKDIR /tmp
