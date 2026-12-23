# Pinned OWASP Benchmark (Java) lab target wrapper (V2 U5 lab-web profile).
# Base digest verified from Docker Hub registry manifest on 2026-12-23:
# owasp/benchmark@sha256:a05b4659d3b489222cc1552c58497171819cc541a22568895c9134cfbf725908
# LAB ONLY: deliberately vulnerable benchmark app; internal lab-web-net, no
# published host ports, never exposed to untrusted networks. The upstream image
# contains the prebuilt BenchmarkJava tree and Maven caches; run offline.
FROM owasp/benchmark@sha256:a05b4659d3b489222cc1552c58497171819cc541a22568895c9134cfbf725908
LABEL org.opencontainers.image.title="pwnix-lab-owasp-benchmark" \
      org.opencontainers.image.description="OWASP Benchmark lab-only validation target (pinned upstream image)" \
      org.opencontainers.image.licenses="GPL-2.0-or-later" \
      org.pwnix.lab.profile="lab-web" \
      org.pwnix.lab.isolation="internal-network-only"
WORKDIR /owasp/BenchmarkJava
USER bench
EXPOSE 8443
CMD ["/bin/bash", "-lc", "cd /owasp/BenchmarkJava && exec mvn -o cargo:run -Pdeploy -Drunenv=remote"]
