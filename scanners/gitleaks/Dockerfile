# warden-redact and warden-layers are static Go binaries: the image is upstream
# Gitleaks (Alpine) plus Warden's files, with no interpreter.
FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS build
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly
WORKDIR /src
COPY backend/go.mod backend/go.sum ./
COPY backend/cmd/warden-redact ./cmd/warden-redact
COPY backend/cmd/warden-layers ./cmd/warden-layers
COPY backend/internal ./internal
RUN go build -trimpath -ldflags='-s -w' -o /out/warden-redact ./cmd/warden-redact && \
    go build -trimpath -ldflags='-s -w' -o /out/warden-layers ./cmd/warden-layers

FROM ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f
COPY --from=build --chmod=0555 /out/warden-redact /out/warden-layers /usr/local/bin/
COPY --chmod=0555 scanners/gitleaks/warden-gitleaks /usr/local/bin/warden-gitleaks
RUN mkdir -p /opt/warden/noignore
USER 65532:65532
WORKDIR /tmp
ENTRYPOINT []
