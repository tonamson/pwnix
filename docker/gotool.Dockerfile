FROM golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe
# python3 runs the MITM addon parity/behavior tests inside the gotool gate;
# they skip honestly only when no python3 interpreter is present. bash is
# pinned to the verified package version in the pinned golang:1.26-alpine base
# (Alpine 3.25.1) for in-container script syntax checks (bash -n scripts/*.sh).
RUN apk add --no-cache git=2.56.1-r0 ca-certificates=20261020-r0 python3=3.14.11-r0 bash=5.3.9-r2
ENV CGO_ENABLED=0
WORKDIR /src
