# Pinned OWASP WebGoat lab target wrapper (V2 U5 lab-web profile).
# Base digest verified from Docker Hub registry manifest on 2026-12-23:
# webgoat/webgoat@sha256:95c23e70502d0e0e11a826a73889e2ca93f965171202c17c0c59353ba67be86a
# LAB ONLY: deliberately vulnerable; internal lab-web-net, no published ports
# in the lab-web profile, never exposed to untrusted networks.
FROM webgoat/webgoat@sha256:95c23e70502d0e0e11a826a73889e2ca93f965171202c17c0c59353ba67be86a
LABEL org.opencontainers.image.title="pwnix-lab-webgoat" \
      org.opencontainers.image.description="OWASP WebGoat lab-only validation target (pinned upstream image)" \
      org.opencontainers.image.licenses="GPL-2.0-or-later" \
      org.pwnix.lab.profile="lab-web" \
      org.pwnix.lab.isolation="internal-network-only"
EXPOSE 8080
