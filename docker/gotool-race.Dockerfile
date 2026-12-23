FROM golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe
# Race detector requires cgo; gcc + musl-dev provide the C toolchain.
# python3 and git mirror gotool so the same tests can run under -race.
RUN apk add --no-cache gcc=15.2.0-r9 musl-dev=1.2.6-r7 git=2.56.1-r0 ca-certificates=20261020-r0 python3=3.14.11-r0
ENV CGO_ENABLED=1
WORKDIR /src
