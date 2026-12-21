FROM golang:1.26-alpine
# Race detector requires cgo; gcc + musl-dev provide the C toolchain.
# python3 and git mirror gotool so the same tests can run under -race.
RUN apk add --no-cache gcc musl-dev git ca-certificates python3
ENV CGO_ENABLED=1
WORKDIR /src
