# Copyright 2026 DivergeDev Authors
# SPDX-License-Identifier: Apache-2.0
# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/converge-builder ./cmd/converge-builder

# Hardened non-root sandbox runtime image with git for throwaway local workspace diffs.
FROM debian:bookworm-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates git && \
    rm -rf /var/lib/apt/lists/* && \
    useradd -u 10001 -m -s /bin/sh builder

COPY --from=builder /out/converge-builder /usr/local/bin/converge-builder

USER 10001:10001
ENV HOME=/tmp TMPDIR=/tmp
WORKDIR /workspace

ENTRYPOINT ["/usr/local/bin/converge-builder"]
