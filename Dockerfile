# Atlas container image: a static binary on distroless, as a non-root user,
# meant to run with a read-only root filesystem (see compose.yaml).
#
#   docker build -t atlas:local --build-arg VERSION=$(git describe --always) .
#   docker buildx build --platform linux/amd64,linux/arm64 .
#
# The Go stage runs on the building machine's own platform and cross-compiles
# for each target, so a multi-platform build needs no emulation: the final
# stage only copies files.
#
# Both base images are pinned by the digest of their multi-platform index; the
# tag beside each digest says what it was. To update, read the tag's index
# digest (docker buildx imagetools inspect TAG: the first Digest line), check
# that it lists linux/amd64 and linux/arm64, replace it here, rebuild,
# rescan, and note the change in the changelog. The Go image's digest is
# the golang:1.27-alpine index with Go 1.27.4, the floor go.mod sets: Go
# 1.27.3 has GO-2026-6859, a crash in the HTTP/1 server. install.sh's
# build in Docker uses this same image.

FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
ARG TARGETOS TARGETARCH
ARG VERSION=dev
WORKDIR /src
# The build is offline: the one third-party module (golang.org/x/crypto,
# with golang.org/x/sys) is vendored in vendor/, whose modules.txt must
# match go.mod, so nothing is downloaded.
COPY go.mod go.sum ./
COPY vendor ./vendor
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH GOFLAGS="-trimpath -mod=vendor" GOPROXY=off \
    go build -ldflags "-s -w -X main.version=${VERSION}" -o /out/atlas ./cmd/atlas \
 && mkdir -m 0700 /out/data /out/keys

FROM gcr.io/distroless/static-debian13:nonroot@sha256:aafe993665bf6200db38a02c11a9351e782a84b6a45e7f33b6695638c88e3931
COPY --from=build /out/atlas /atlas
LABEL org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.title="Map Goblin" \
      org.opencontainers.image.description="Read-only homelab inventory: what runs where, and what breaks if you reboot it." \
      org.opencontainers.image.source="https://github.com/UnixDaemon12/map-goblin" \
      org.opencontainers.image.url="https://github.com/UnixDaemon12/map-goblin" \
      org.opencontainers.image.documentation="https://github.com/UnixDaemon12/map-goblin#readme" \
      org.opencontainers.image.vendor="UnixDaemon12"
COPY LICENSE /licenses/LICENSE
# The binary links vendored golang.org/x/crypto (and x/sys); their BSD-style
# licences and Google's patent grants travel with it.
COPY vendor/golang.org/x/crypto/LICENSE /licenses/golang.org/x/crypto/LICENSE
COPY vendor/golang.org/x/crypto/PATENTS /licenses/golang.org/x/crypto/PATENTS
COPY vendor/golang.org/x/sys/LICENSE /licenses/golang.org/x/sys/LICENSE
COPY vendor/golang.org/x/sys/PATENTS /licenses/golang.org/x/sys/PATENTS
# /data holds Atlas's data. /keys holds, apart from it, the master key that
# will encrypt the settings saved in the web UI, so a backup of /data never
# holds the key. Atlas makes the key on first start when the file does not
# exist; point ATLAS_MASTER_KEY_FILE at a Docker secret to supply your own.
COPY --from=build --chown=65532:65532 --chmod=0700 /out/data /data
COPY --from=build --chown=65532:65532 --chmod=0700 /out/keys /keys
# ATLAS_MASTER_KEY_FILE holds a path, not a key; the key itself is made in
# the /keys volume at first start. Reviewed for Trivy's DS-0031.
# trivy:ignore:DS-0031
ENV ATLAS_LISTEN=:8485 \
    ATLAS_DATA_DIR=/data \
    ATLAS_MASTER_KEY_FILE=/keys/master.key
USER 65532:65532
EXPOSE 8485
VOLUME ["/data", "/keys"]
HEALTHCHECK --interval=30s --timeout=6s --start-period=20s --retries=3 CMD ["/atlas", "healthcheck"]
ENTRYPOINT ["/atlas"]
CMD ["serve"]
