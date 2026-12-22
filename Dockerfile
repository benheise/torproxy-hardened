# No "# syntax=" line: BuildKit's built-in Dockerfile frontend supports
# everything used here, and a syntax directive would fetch an unpinned
# frontend image from Docker Hub at build time.
#
# Tor SOCKS5 proxy: Arti (the Tor Project's Rust Tor implementation) as a
# single process on Chainguard glibc-dynamic. No shell, no package manager,
# non-root. Replaces avpnusr/torprivoxy:latest-debian for SOCKS5-only use.
#
# Build:  docker buildx build -t torproxy:arti .
#         docker buildx build --build-arg WITH_BRIDGES=1 -t torproxy:arti-bridges .
# Pinned, signature-verified bases (what CI does):
#         docker buildx build $(ci/resolve-bases.sh --build-args) -t torproxy:arti .
# Behind a TLS-inspecting proxy, add:  --secret id=ca,src=/path/to/corp-ca.pem
# Version bumps:  scripts/bump-versions.sh [--apply]

# Base images. CI resolves each :latest tag to a digest, verifies Chainguard's
# signature on it, and passes the image@sha256 references in (ci/resolve-bases.sh).
ARG RUST_IMAGE=cgr.dev/chainguard/rust:latest
ARG GO_IMAGE=cgr.dev/chainguard/go:latest
ARG WOLFI_BASE=cgr.dev/chainguard/wolfi-base:latest
ARG RUNTIME_BASE=cgr.dev/chainguard/glibc-dynamic:latest

# 0 (default): Tor client only. 1: add bridge and pluggable-transport support
# (Arti's bridge-client and pt-client features, plus lyrebird for obfs4,
# webtunnel, meek and snowflake). Bridges pull in about 66 Go modules (the AWS
# SDK, the pion WebRTC/DTLS stack); there's no reason to ship them where Tor
# isn't blocked.
ARG WITH_BRIDGES=0

# Arti from crates.io, built with --locked (dependency tree pinned by the
# release's Cargo.lock; crate checksums verified by cargo).
ARG ARTI_VERSION=2.9.0
ARG CARGO_AUDITABLE_VERSION=0.7.7
# lyrebird (maintained successor of obfs4proxy): tag 0.10.2 = commit 0b5d00a0,
# fetched through the Go module proxy and verified against sum.golang.org.
ARG LYREBIRD_VERSION=0.10.2
ARG LYREBIRD_MODULE_VERSION=v0.0.0-20261217175654-0b5d00a0abb2
# Dependencies bumped past lyrebird's own pins, at build time. pion/dtls/v3
# (via snowflake): lyrebird 0.10.1 pins v3.1.13, but GHSA-hhpj-h56m-9f2p
# (critical) and GHSA-cqhp-ggp7-58qj (high) are fixed only in v3.1.14. They
# have no GO- IDs yet, so govulncheck can't see them; Trivy and Grype do.
# golang.org/x/net: lyrebird 0.10.1 resolves v0.62.0, which govulncheck finds
# reachable for GO-2026-7051 (IDNA CPU exhaustion; meek and snowflake), fixed
# in v0.64.0. scripts/bump-versions.sh --apply raises each entry to its
# module's latest release. Drop entries once upstream lyrebird includes them.
ARG LYREBIRD_DEP_BUMPS="github.com/pion/dtls/v3@v3.1.16 golang.org/x/net@v0.65.0"
# Fail the build if govulncheck finds reachable vulnerabilities in the Go
# binaries. Override only deliberately: --build-arg GOVULNCHECK=0
ARG GOVULNCHECK=1
ARG GOVULNCHECK_VERSION=v1.10.0

# ------------------------------------------------------------------------------
# SQLite for Arti's state and directory cache, from Wolfi, linked dynamically.
# The runtime gets the matching sqlite-libs package through the apk delta
# below, so it is in the apk database (scanners see it) and Chainguard patches
# it. Arti's static-sqlite feature would compile a vendored copy into the
# binary instead, invisible to scanners and only as current as the crate.
FROM ${WOLFI_BASE} AS sqlite-dev
SHELL ["/bin/ash", "-o", "pipefail", "-c"]
# The version is whatever Wolfi ships today; the runtime package is resolved
# the same way, from the same repository.
# hadolint ignore=DL3018
RUN --mount=type=secret,id=ca,required=false \
    if [ -s /run/secrets/ca ]; then cat /run/secrets/ca >> /etc/ssl/certs/ca-certificates.crt; fi \
 && apk add --no-cache sqlite-dev \
 && mkdir /out && cp -a /usr/lib/libsqlite3.so /usr/lib/libsqlite3.so.0 /usr/lib/libsqlite3.so.3* /out/

# ------------------------------------------------------------------------------
FROM ${RUST_IMAGE} AS arti
ARG ARTI_VERSION CARGO_AUDITABLE_VERSION WITH_BRIDGES
# Builder stage only; the final image runs as 65532.
# hadolint ignore=DL3002
USER 0
SHELL ["/bin/ash", "-o", "pipefail", "-c"]
ENV CARGO_HOME=/cargo CARGO_HTTP_CAINFO=/etc/ssl/certs/ca-certificates.crt SQLITE3_LIB_DIR=/usr/lib
COPY --from=sqlite-dev /out/ /usr/lib/
# Features: SOCKS5 client, onion-service client and vanguards; with
# WITH_BRIDGES=1 also bridges and pluggable transports. rustls-ring instead of
# native-tls (no OpenSSL). Not compiled in: HTTP CONNECT, the DNS proxy,
# static-sqlite (see above) and compression: compression adds xz and zstd,
# vendored C decompressors fed by directory caches, which are relays.
# Without it Arti uses deflate, which is pure Rust (flate2 with zlib-rs or
# miniz_oxide); the cost is larger directory downloads.
# cargo-auditable embeds the crate list in the binary so syft, trivy and
# grype can inventory and scan Arti's dependencies.
RUN --mount=type=secret,id=ca,required=false \
    --mount=type=cache,target=/cargo/registry \
    --mount=type=cache,target=/target \
    if [ -s /run/secrets/ca ]; then cat /run/secrets/ca >> /etc/ssl/certs/ca-certificates.crt; fi \
 && features=tokio,rustls-ring,harden,onion-service-client,vanguards \
 && if [ "${WITH_BRIDGES}" = 1 ]; then features="$features,bridge-client,pt-client"; fi \
 && echo "arti features: $features" \
 && cargo install --locked --root /tools cargo-auditable --version "${CARGO_AUDITABLE_VERSION}" \
 && PATH="/tools/bin:$PATH" cargo auditable install --locked --root /out --target-dir /target \
      arti --version "${ARTI_VERSION}" --no-default-features --features "$features" \
 && strip --strip-unneeded /out/bin/arti \
 && readelf -d /out/bin/arti | sed -n 's/.*(NEEDED).*\[\(.*\)\]/so:\1/p' | sort -u > /out/.needed-so \
 && cat /out/.needed-so \
 && grep -qx 'so:libsqlite3.so.0' /out/.needed-so

# ------------------------------------------------------------------------------
FROM ${GO_IMAGE} AS govulncheck
ARG GOVULNCHECK_VERSION
RUN --mount=type=secret,id=ca,required=false \
    if [ -s /run/secrets/ca ]; then cat /run/secrets/ca >> /etc/ssl/certs/ca-certificates.crt; fi \
 && GOBIN=/tools go install "golang.org/x/vuln/cmd/govulncheck@${GOVULNCHECK_VERSION}"

# ------------------------------------------------------------------------------
# lyrebird: built only for WITH_BRIDGES=1 (BuildKit skips unreferenced stages).
FROM govulncheck AS lyrebird
ARG LYREBIRD_VERSION LYREBIRD_MODULE_VERSION LYREBIRD_DEP_BUMPS GOVULNCHECK
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
SHELL ["/bin/ash", "-o", "pipefail", "-c"]
# LYREBIRD_DEP_BUMPS is split into words on purpose.
# hadolint ignore=SC2086,DL3003,DL3062
RUN --mount=type=secret,id=ca,required=false \
    if [ -s /run/secrets/ca ]; then cat /run/secrets/ca >> /etc/ssl/certs/ca-certificates.crt; fi \
 && src="$(go mod download -json "gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird@${LYREBIRD_MODULE_VERSION}" \
      | sed -n 's/.*"Dir": "\(.*\)".*/\1/p')" \
 && mkdir -p /src && cp -r "$src" /src/lyrebird && chmod -R u+w /src/lyrebird && cd /src/lyrebird \
 && go get ${LYREBIRD_DEP_BUMPS} && go mod tidy \
 && go vet ./... && go test ./... \
 && go build -ldflags="-s -w -buildid= -X main.lyrebirdVersion=${LYREBIRD_VERSION}" -o /out/lyrebird ./cmd/lyrebird \
 && if [ "${GOVULNCHECK}" = 1 ]; then /tools/govulncheck ./...; else echo "WARNING: govulncheck gate disabled"; fi

# ------------------------------------------------------------------------------
FROM govulncheck AS healthcheck
ARG ARTI_VERSION GOVULNCHECK
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
COPY healthcheck/ /src/healthcheck/
WORKDIR /src/healthcheck
RUN --mount=type=secret,id=ca,required=false \
    if [ -s /run/secrets/ca ]; then cat /run/secrets/ca >> /etc/ssl/certs/ca-certificates.crt; fi \
 && go vet ./... && go test ./... \
 && go build -ldflags="-s -w -buildid= -X main.version=arti-${ARTI_VERSION}" -o /out/healthcheck . \
 && if [ "${GOVULNCHECK}" = 1 ]; then /tools/govulncheck ./...; fi

# ------------------------------------------------------------------------------
# Add any runtime libraries Arti needs to a copy of the base filesystem with
# apk --root, then keep only what changed, so the final image is the base's
# layers plus one delta layer and the apk database stays accurate.
FROM ${RUNTIME_BASE} AS runtime-base
FROM ${WOLFI_BASE} AS rootfs
SHELL ["/bin/ash", "-o", "pipefail", "-c"]
COPY --from=runtime-base / /rootfs/
COPY --from=arti /out/.needed-so /tmp/needed-so
# The so: list is split into words on purpose; so: names cannot be version-pinned.
# hadolint ignore=SC2046,DL3003,DL3018
RUN --mount=type=secret,id=ca,required=false \
    if [ -s /run/secrets/ca ]; then cat /run/secrets/ca >> /etc/ssl/certs/ca-certificates.crt; fi \
 && set -eu \
 && (cd /rootfs && find . -mindepth 1 | sort) > /tmp/before \
 && apk add --root /rootfs --no-cache --no-scripts \
      --keys-dir /etc/apk/keys --repositories-file /etc/apk/repositories \
      $(cat /tmp/needed-so) \
 && (cd /rootfs && find . -mindepth 1 | sort) > /tmp/after \
 && mkdir /delta \
 && comm -13 /tmp/before /tmp/after > /tmp/new \
 && echo ./usr/lib/apk/db/installed >> /tmp/new \
 && echo ./etc/apk/world >> /tmp/new \
 && while IFS= read -r p; do \
      if [ -d "/rootfs/$p" ] && [ ! -L "/rootfs/$p" ]; then mkdir -p "/delta/$p"; \
      else mkdir -p "/delta/$(dirname "$p")" && cp -a "/rootfs/$p" "/delta/$p"; fi; \
    done < /tmp/new \
 && install -d -m 0755 /delta/etc/arti/arti.d \
 && install -d -o 65532 -g 65532 -m 0700 /delta/var/lib/arti \
 && grep -E '^(P|V):' /rootfs/usr/lib/apk/db/installed | paste - -

# ------------------------------------------------------------------------------
FROM ${RUNTIME_BASE} AS final-common
ARG ARTI_VERSION RUNTIME_BASE RUST_IMAGE GO_IMAGE WOLFI_BASE
COPY --link --from=rootfs      /delta/ /
COPY --link --from=arti        /out/bin/arti /usr/bin/arti
COPY --link --from=healthcheck /out/healthcheck /usr/bin/healthcheck
COPY --link arti.toml /etc/arti/arti.toml

LABEL org.opencontainers.image.title="torproxy-arti" \
      org.opencontainers.image.description="Arti (Rust Tor client) SOCKS5 proxy on Chainguard glibc-dynamic (non-root, no shell)" \
      org.opencontainers.image.vendor="torproxy-hardened" \
      org.opencontainers.image.authors="https://github.com/benheise/torproxy-hardened" \
      org.opencontainers.image.url="https://github.com/benheise/torproxy-hardened" \
      org.opencontainers.image.base.name="${RUNTIME_BASE}" \
      dev.torproxy.base.rust="${RUST_IMAGE}" \
      dev.torproxy.base.go="${GO_IMAGE}" \
      dev.torproxy.base.wolfi="${WOLFI_BASE}" \
      dev.torproxy.arti.version="${ARTI_VERSION}"
# The base.* labels record every image the build used (digests, in CI), so a
# published image can be rebuilt from the same inputs and compared. The
# dev.chainguard.* labels and image.created come from the runtime base; CI
# sets image.created to the commit time.

USER 65532:65532
EXPOSE 9050/tcp
# Arti shuts down cleanly on SIGINT; as PID 1 it does not act on SIGTERM.
STOPSIGNAL SIGINT
VOLUME ["/var/lib/arti"]
# The check fetches check.torproject.org through Tor. Every 15 s for up to
# five minutes while starting (until the first success), so a new container
# reports healthy soon after bootstrap, even a slow first one; then every 15
# minutes: often enough to notice a dead proxy, without an idle proxy sending
# a request through Tor every two minutes. Three misses in a row mark it
# unhealthy, so one bad exit or a short outage of the check service doesn't.
# Docker older than 25 ignores --start-interval: there the first verdict
# arrives after 15 minutes.
HEALTHCHECK --interval=15m --timeout=30s --start-period=5m --start-interval=15s --retries=3 \
  CMD ["/usr/bin/healthcheck"]
ENTRYPOINT ["/usr/bin/arti", "proxy", "-c", "/etc/arti/arti.toml", "-c", "/etc/arti/arti.d/"]

# ------------------------------------------------------------------------------
FROM final-common AS final-0
LABEL dev.torproxy.variant="default"

FROM final-common AS final-1
ARG LYREBIRD_VERSION
COPY --link --from=lyrebird /out/lyrebird /usr/bin/lyrebird
LABEL dev.torproxy.variant="bridges" \
      dev.torproxy.lyrebird.version="${LYREBIRD_VERSION}"

# ------------------------------------------------------------------------------
# Selects final-0 or final-1 (stages above, not a registry image).
# hadolint ignore=DL3006
FROM final-${WITH_BRIDGES}
