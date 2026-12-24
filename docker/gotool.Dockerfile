FROM golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe
# python3 runs the MITM addon parity/behavior tests inside the gotool gate;
# they skip honestly only when no python3 interpreter is present. bash is
# pinned to the verified package version in the pinned golang:1.26-alpine base
# (Alpine 3.25.1) for in-container script syntax checks (bash -n scripts/*.sh).
#
# Dev-only toolchain growth: gcc + musl-dev are added solely for the Go race
# detector (`CGO_ENABLED=1 go test -race`, e.g. scripts/race-tests.sh and
# scripts/run-certification.sh). Versions were verified against the pinned
# golang:1.26-alpine base with `apk update && apk policy gcc musl-dev` on
# 2026-12-24. Normal builds keep the CGO-free default below; production rtd/rtw
# images do not inherit this dev toolchain.
RUN apk add --no-cache git=2.56.1-r0 ca-certificates=20261020-r0 python3=3.14.11-r0 bash=5.3.9-r2 gcc=15.2.0-r9 musl-dev=1.2.6-r7
ENV CGO_ENABLED=0
WORKDIR /src
