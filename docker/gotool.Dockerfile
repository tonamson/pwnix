FROM golang:1.26-alpine
RUN apk add --no-cache git ca-certificates
ENV CGO_ENABLED=0
WORKDIR /src
