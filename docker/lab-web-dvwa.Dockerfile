# Pinned Damn Vulnerable Web Application (DVWA) lab target wrapper (V2 U5
# lab-web profile). Base digest verified from Docker Hub registry manifest on
# 2026-12-23:
# vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7
# LAB ONLY: deliberately vulnerable app; internal lab-web-net, no published
# host ports, never exposed to untrusted networks.
FROM vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7
LABEL org.opencontainers.image.title="pwnix-lab-web-dvwa" \
      org.opencontainers.image.description="DVWA lab-only validation target (pinned upstream image)" \
      org.opencontainers.image.licenses="GPL-3.0-or-later" \
      org.pwnix.lab.profile="lab-web" \
      org.pwnix.lab.isolation="internal-network-only"
EXPOSE 80
