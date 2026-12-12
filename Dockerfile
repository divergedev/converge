# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/converge-worker ./cmd/converge-worker
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/converge-cli ./cmd/converge-cli

# Distroless nonroot runtime with zero git binaries, zero shells, and zero GPL packages.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

COPY --from=builder /out/converge-worker /usr/local/bin/converge-worker
COPY --from=builder /out/converge-cli /usr/local/bin/converge-cli

USER 65532:65532
ENV HOME=/tmp TMPDIR=/tmp
EXPOSE 8080 8090 8091 9090

ENTRYPOINT ["/usr/local/bin/converge-worker"]
