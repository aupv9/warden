# The image of the Helm chart's mirror CronJob (mirror.cronjob.image): bash,
# curl, jq and gzip, plus warden-rulepack and the parts of this repository
# scripts/sync-mirror.sh reads. No Docker CLI: in Kubernetes the Trivy DB is fetched by the pinned
# Trivy image itself (the CronJob's trivy-db init container).
#
# Build from the repository root, push to your registry, and set the digest:
#   docker build -f deploy/helm/mirror/Dockerfile -t registry.example.com/warden/mirror:<version> .
#
# warden-rulepack, which builds the Opengrep rules: compiled here, so that it is
# the same version as the scripts and rules copied below. The Go image is the
# one of backend/Dockerfile.
FROM --platform=$BUILDPLATFORM golang:1.27.3-bookworm@sha256:972b4110ba0f47539a975c31e52c64765e1ff19f2d74469ae4a595c6676e80a5 AS build
ARG TARGETOS TARGETARCH
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly
WORKDIR /src
COPY backend/go.mod backend/go.sum ./
COPY backend/cmd/warden-rulepack ./cmd/warden-rulepack
COPY backend/internal/rulepack ./internal/rulepack
COPY backend/internal/domain/severity ./internal/domain/severity
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/ ./cmd/warden-rulepack

# alpine:3.24.2, pushed 2026-09-18. The packages come from Alpine's signed
# repository for that release.
FROM alpine:3.24.2@sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6
RUN apk add --no-cache bash curl jq gzip
COPY --from=build /out/warden-rulepack /usr/local/bin/warden-rulepack
COPY --chmod=0555 scripts/sync-mirror.sh /opt/warden/scripts/sync-mirror.sh
COPY --chmod=0444 scanners/images.lock.json /opt/warden/scanners/images.lock.json
COPY --chmod=0444 scanners/gitleaks/gitleaks.toml /opt/warden/scanners/gitleaks/gitleaks.toml
COPY rules/pack/ /opt/warden/rules/pack/
RUN chmod -R a+rX /opt/warden/rules
USER 65532:65532
ENTRYPOINT ["/opt/warden/scripts/sync-mirror.sh"]
