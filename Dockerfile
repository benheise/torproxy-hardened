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
#
# Each stage lays out what it adds to the final image in /rootfs, with one fixed
# date on every file and folder. A layer whose content did not change is then
# the same layer as in the last release, and a host whose Docker uses the
# containerd image store doesn't download it again.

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
# lyrebird (maintained successor of obfs4proxy): tag 0.10.2 = commit 0b5d00a0,
# fetched through the Go module proxy and verified against sum.golang.org.
ARG LYREBIRD_VERSION=0.10.2
ARG LYREBIRD_MODULE_VERSION=v0.0.0-20261217175654-0b5d00a0abb2
# Dependencies to raise past lyrebird's own pins, at build time: a
# space-separated list of module@version, for a known vulnerability that
# lyrebird has not picked up yet. Empty since lyrebird 0.10.2, whose go.mod has
# the fixed pion/dtls/v3 v3.1.14 and golang.org/x/net v0.64.0.
# scripts/bump-versions.sh --apply raises each entry to its module's latest
# release. Drop entries once upstream lyrebird includes them.
ARG LYREBIRD_DEP_BUMPS=""
# Fail the build if govulncheck finds reachable vulnerabilities in the Go
# binaries. Only the value 0 switches it off: --build-arg GOVULNCHECK=0
ARG GOVULNCHECK=1
ARG GOVULNCHECK_VERSION=v1.11.0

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
    if [ -s /run/secrets/ca ]; then { echo; cat /run/secrets/ca; } >> /etc/ssl/certs/ca-certificates.crt; fi \
 && apk add --no-cache sqlite-dev \
 && mkdir /out && cp -a /usr/lib/libsqlite3.so /usr/lib/libsqlite3.so.0 /usr/lib/libsqlite3.so.3* /out/

# ------------------------------------------------------------------------------
FROM ${RUST_IMAGE} AS arti
ARG ARTI_VERSION WITH_BRIDGES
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
# cargo auditable (part of the Rust image) embeds the crate list in the binary,
# so that syft, trivy and grype can inventory and scan Arti's dependencies. The
# list is read back here: without it they would report nothing at all.
RUN --mount=type=secret,id=ca,required=false \
    --mount=type=cache,target=/cargo/registry \
    --mount=type=cache,target=/target \
    if [ -s /run/secrets/ca ]; then { echo; cat /run/secrets/ca; } >> /etc/ssl/certs/ca-certificates.crt; fi \
 && features=tokio,rustls-ring,harden,onion-service-client,vanguards \
 && if [ "${WITH_BRIDGES}" = 1 ]; then features="$features,bridge-client,pt-client"; fi \
 && echo "arti features: $features" \
 && cargo auditable install --locked --root /out --target-dir /target \
      arti --version "${ARTI_VERSION}" --no-default-features --features "$features" \
 && strip --strip-unneeded /out/bin/arti \
 && rust-audit-info /out/bin/arti > /tmp/crates.json \
 && grep -q '"name":"tor-proto"' /tmp/crates.json \
 && readelf -d /out/bin/arti | sed -n 's/.*(NEEDED).*\[\(.*\)\]/so:\1/p' | sort -u > /out/needed-so \
 && cat /out/needed-so \
 && grep -qx 'so:libsqlite3.so.0' /out/needed-so \
 && install -D -m 0755 /out/bin/arti /rootfs/usr/bin/arti \
 && find /rootfs -exec touch -h -d @0 {} +

# ------------------------------------------------------------------------------
# The settings are the same for every Go build, so that they share one build
# cache. GOTOOLCHAIN: only the Go of the pinned image, never a downloaded one.
FROM ${GO_IMAGE} AS govulncheck
ARG GOVULNCHECK_VERSION
ENV CGO_ENABLED=0 GOFLAGS=-trimpath GOTOOLCHAIN=local
RUN --mount=type=secret,id=ca,required=false \
    if [ -s /run/secrets/ca ]; then { echo; cat /run/secrets/ca; } >> /etc/ssl/certs/ca-certificates.crt; fi \
 && GOBIN=/tools go install "golang.org/x/vuln/cmd/govulncheck@${GOVULNCHECK_VERSION}"

# ------------------------------------------------------------------------------
# lyrebird: built only for WITH_BRIDGES=1 (BuildKit skips unreferenced stages).
FROM govulncheck AS lyrebird
ARG LYREBIRD_VERSION LYREBIRD_MODULE_VERSION LYREBIRD_DEP_BUMPS GOVULNCHECK
SHELL ["/bin/ash", "-o", "pipefail", "-c"]
# LYREBIRD_DEP_BUMPS is split into words on purpose.
# hadolint ignore=SC2086,DL3003,DL3062
RUN --mount=type=secret,id=ca,required=false \
    if [ -s /run/secrets/ca ]; then { echo; cat /run/secrets/ca; } >> /etc/ssl/certs/ca-certificates.crt; fi \
 && src="$(go mod download -json "gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird@${LYREBIRD_MODULE_VERSION}" \
      | sed -n 's/.*"Dir": "\(.*\)".*/\1/p')" \
 && mkdir -p /src && cp -r "$src" /src/lyrebird && chmod -R u+w /src/lyrebird && cd /src/lyrebird \
 && if [ -n "${LYREBIRD_DEP_BUMPS}" ]; then go get ${LYREBIRD_DEP_BUMPS} && go mod tidy; fi \
 && go vet ./... && go test ./... \
 && go build -ldflags="-s -w -buildid= -X main.lyrebirdVersion=${LYREBIRD_VERSION}" -o /rootfs/usr/bin/lyrebird ./cmd/lyrebird \
 && find /rootfs -exec touch -h -d @0 {} + \
 && case "${GOVULNCHECK}" in 0) echo "WARNING: govulncheck gate disabled" ;; *) /tools/govulncheck ./... ;; esac

# ------------------------------------------------------------------------------
FROM govulncheck AS healthcheck
ARG ARTI_VERSION GOVULNCHECK
COPY healthcheck/ /src/healthcheck/
# No WORKDIR: it would date the folder with the commit, and nothing below would
# ever come from the cache.
# hadolint ignore=DL3003
RUN --mount=type=secret,id=ca,required=false \
    if [ -s /run/secrets/ca ]; then { echo; cat /run/secrets/ca; } >> /etc/ssl/certs/ca-certificates.crt; fi \
 && cd /src/healthcheck && go vet ./... && go test ./... \
 && go build -ldflags="-s -w -buildid= -X main.version=arti-${ARTI_VERSION}" -o /rootfs/usr/bin/healthcheck . \
 && find /rootfs -exec touch -h -d @0 {} + \
 && case "${GOVULNCHECK}" in 0) echo "WARNING: govulncheck gate disabled" ;; *) /tools/govulncheck ./... ;; esac

# ------------------------------------------------------------------------------
# Add any runtime libraries Arti needs to a copy of the base filesystem with
# apk --root, then keep only what changed, so the final image is the base's
# layers plus one delta layer and the apk database stays accurate. The
# configuration goes in with a fixed mode, whatever the checkout's umask was:
# Arti refuses a file that others can write to.
FROM ${RUNTIME_BASE} AS runtime-base
FROM ${WOLFI_BASE} AS rootfs
SHELL ["/bin/ash", "-o", "pipefail", "-c"]
COPY --from=runtime-base / /base/
COPY --from=arti /out/needed-so /tmp/needed-so
COPY arti.toml /tmp/arti.toml
# The so: list is split into words on purpose; so: names cannot be version-pinned.
# hadolint ignore=SC2046,DL3003,DL3018
RUN --mount=type=secret,id=ca,required=false \
    if [ -s /run/secrets/ca ]; then { echo; cat /run/secrets/ca; } >> /etc/ssl/certs/ca-certificates.crt; fi \
 && set -eu \
 && (cd /base && find . -mindepth 1 | sort) > /tmp/before \
 && apk add --root /base --no-cache --no-scripts \
      --keys-dir /etc/apk/keys --repositories-file /etc/apk/repositories \
      $(cat /tmp/needed-so) \
 && (cd /base && find . -mindepth 1 | sort) > /tmp/after \
 && mkdir /rootfs \
 && comm -13 /tmp/before /tmp/after > /tmp/new \
 && echo ./usr/lib/apk/db/installed >> /tmp/new \
 && echo ./etc/apk/world >> /tmp/new \
 && while IFS= read -r p; do \
      if [ -d "/base/$p" ] && [ ! -L "/base/$p" ]; then mkdir -p "/rootfs/$p"; \
      else mkdir -p "/rootfs/$(dirname "$p")" && cp -a "/base/$p" "/rootfs/$p"; fi || exit 1; \
    done < /tmp/new \
 && install -d -m 0755 /rootfs/etc/arti/arti.d \
 && install -m 0644 /tmp/arti.toml /rootfs/etc/arti/arti.toml \
 && install -d -o 65532 -g 65532 -m 0700 /rootfs/var/lib/arti \
 && find /rootfs -exec touch -h -d @0 {} + \
 && grep -E '^(P|V):' /base/usr/lib/apk/db/installed | paste - -

# ------------------------------------------------------------------------------
FROM ${RUNTIME_BASE} AS final-common
ARG ARTI_VERSION RUNTIME_BASE RUST_IMAGE GO_IMAGE WOLFI_BASE
COPY --link --from=rootfs      /rootfs/ /
COPY --link --from=arti        /rootfs/ /
COPY --link --from=healthcheck /rootfs/ /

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
# ten minutes while starting (until the first success), so a new container
# reports healthy soon after bootstrap, even a slow first one; then every 15
# minutes: often enough to notice a dead proxy, without an idle proxy sending
# a request through Tor every two minutes. Three misses in a row mark it
# unhealthy, so one bad exit or a short outage of the check service doesn't.
# Docker older than 25 ignores --start-interval: there the first verdict
# arrives after 15 minutes.
HEALTHCHECK --interval=15m --timeout=30s --start-period=10m --start-interval=15s --retries=3 \
  CMD ["/usr/bin/healthcheck"]
ENTRYPOINT ["/usr/bin/arti", "proxy", "-c", "/etc/arti/arti.toml", "-c", "/etc/arti/arti.d/"]

# ------------------------------------------------------------------------------
FROM final-common AS final-0
LABEL dev.torproxy.variant="default"

FROM final-common AS final-1
ARG LYREBIRD_VERSION
COPY --link --from=lyrebird /rootfs/ /
LABEL dev.torproxy.variant="bridges" \
      dev.torproxy.lyrebird.version="${LYREBIRD_VERSION}"

# ------------------------------------------------------------------------------
# Selects final-0 or final-1 (stages above, not a registry image).
# hadolint ignore=DL3006
FROM final-${WITH_BRIDGES}
