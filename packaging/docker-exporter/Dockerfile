# Map Goblin Docker exporter image: one small static binary on distroless,
# as a non-root user, meant to run with a read-only root filesystem next to
# Docker (see compose.yaml beside this file). It lists containers and serves
# only the allowlisted fields over HTTPS to holders of its token.
#
# Build from the repository root (the context needs go.mod, go.sum, vendor/,
# cmd/ and internal/):
#
#   docker build -f packaging/docker-exporter/Dockerfile \
#     -t atlas-docker-exporter:local --build-arg VERSION=$(git describe --always) .
#
# The build is offline: modules come from vendor/, never the network.
#
# Both base images are pinned by the SAME digests as the root Dockerfile;
# update them together (see the root Dockerfile for how).

FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
ARG TARGETOS TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
COPY vendor ./vendor
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH GOFLAGS="-trimpath -mod=vendor" GOPROXY=off \
    go build -ldflags "-s -w -X main.version=${VERSION}" -o /out/atlas-docker-exporter ./cmd/atlas-docker-exporter \
 && mkdir -m 0700 /out/data

FROM gcr.io/distroless/static-debian13:nonroot@sha256:aafe993665bf6200db38a02c11a9351e782a84b6a45e7f33b6695638c88e3931
COPY --from=build /out/atlas-docker-exporter /atlas-docker-exporter
LABEL org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.title="Map Goblin Docker exporter" \
      org.opencontainers.image.description="Lists a Docker host's containers for Map Goblin, keeping only an allowlist of fields." \
      org.opencontainers.image.source="https://github.com/UnixDaemon12/map-goblin" \
      org.opencontainers.image.url="https://github.com/UnixDaemon12/map-goblin" \
      org.opencontainers.image.documentation="https://github.com/UnixDaemon12/map-goblin/blob/main/docs/docker-discovery.md#3-map-goblin-docker-exporter" \
      org.opencontainers.image.vendor="UnixDaemon12"
COPY LICENSE /licenses/LICENSE
# The Go notices for the golang.org/x code in the tree (the Go Authors' BSD
# licence and patent grant; the Go standard library's own copies of x/crypto
# and x/net that the binary links carry the same terms).
COPY vendor/golang.org/x/crypto/LICENSE vendor/golang.org/x/crypto/PATENTS /licenses/golang.org/x/crypto/
COPY vendor/golang.org/x/sys/LICENSE vendor/golang.org/x/sys/PATENTS /licenses/golang.org/x/sys/
# /data holds the generated TLS certificate and its key (0600), made on
# first start; the exporter logs the certificate's SHA-256 fingerprint for
# Atlas to pin.
COPY --from=build --chown=65532:65532 --chmod=0700 /out/data /data
# ATLAS_EXPORTER_TOKEN_FILE holds a path, not a token; the token itself is
# a Docker secret. Reviewed for Trivy's DS-0031.
# trivy:ignore:DS-0031
ENV ATLAS_EXPORTER_LISTEN=:8486 \
    ATLAS_EXPORTER_DATA_DIR=/data \
    ATLAS_EXPORTER_DOCKER=unix:///var/run/docker.sock \
    ATLAS_EXPORTER_TOKEN_FILE=/run/secrets/atlas_exporter_token
USER 65532:65532
EXPOSE 8486
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=8s --start-period=10s --retries=3 CMD ["/atlas-docker-exporter", "healthcheck"]
ENTRYPOINT ["/atlas-docker-exporter"]
CMD ["serve"]
