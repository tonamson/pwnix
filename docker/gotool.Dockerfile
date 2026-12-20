FROM golang:1.26-alpine
# python3 runs the MITM addon parity/behavior tests inside the gotool gate;
# they skip honestly only when no python3 interpreter is present.
RUN apk add --no-cache git ca-certificates python3
ENV CGO_ENABLED=0
WORKDIR /src
