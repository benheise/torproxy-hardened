#!/usr/bin/env bash
# Helpers for the reproducibility workflow: read what a published image says
# it was built from, and compare a rebuild with it.
#
#   ci/repro-published.sh inputs IMAGE TAG ARCH
#       Resolves IMAGE:TAG for linux/ARCH, pulls it, and reads the labels the
#       build recorded. Writes to $GITHUB_OUTPUT (and prints): digest,
#       revision, created, and build-args (the four base-image digests).
#       Images published before the base digests were recorded can't be
#       rebuilt exactly; for those it prints a notice and sets no outputs.
#
#   ci/repro-published.sh compare IMAGE DIGEST REBUILD.tar ARCH
#       Compares the rebuild (an OCI archive) with IMAGE@DIGEST. Fails unless
#       /usr/bin/arti and /usr/bin/healthcheck are identical; reports whether
#       the manifest digest is identical too.
#
# Labels are data from a registry: each value must match a strict pattern
# before it is used as a git ref or a build argument.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
cmd=${1:?usage: repro-published.sh inputs|compare ...}
out() { [[ -n "${GITHUB_OUTPUT:-}" ]] && echo "$1" >> "$GITHUB_OUTPUT"; echo "$1"; }
die() { echo "::error::repro-published.sh: $*" >&2; exit 1; }
summary() { echo "$*"; if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then echo "$*" >> "$GITHUB_STEP_SUMMARY"; fi; }

case $cmd in
  inputs)
    image=${2:?IMAGE}; tag=${3:?TAG}; arch=${4:?ARCH}
    [[ "$tag" =~ ^[A-Za-z0-9._-]+$ ]] || die "bad tag '$tag'"
    digest=$(docker buildx imagetools inspect "$image:$tag" --raw \
      | jq -r --arg a "$arch" '.manifests[] | select(.platform.os == "linux" and .platform.architecture == $a) | .digest')
    [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || die "no linux/$arch image under $image:$tag"
    docker pull -q "$image@$digest" >/dev/null
    label() { docker image inspect "$image@$digest" --format "{{index .Config.Labels \"$1\"}}"; }

    variant=$(label dev.torproxy.variant)
    [[ "$variant" == default ]] || die "$image:$tag is the '$variant' variant; this check rebuilds the default one"
    revision=$(label org.opencontainers.image.revision)
    created=$(label org.opencontainers.image.created)
    base_re='^cgr\.dev/chainguard/[a-z0-9-]+@sha256:[0-9a-f]{64}$'
    args=()
    for pair in RUST_IMAGE=dev.torproxy.base.rust GO_IMAGE=dev.torproxy.base.go \
                WOLFI_BASE=dev.torproxy.base.wolfi RUNTIME_BASE=org.opencontainers.image.base.name; do
      value=$(label "${pair#*=}")
      if [[ -z "$value" || "$value" == "<no value>" ]]; then
        summary "::notice::$image@$digest (linux/$arch) does not record its ${pair%%=*} digest; it was published before the build recorded all four bases, so it can't be rebuilt exactly. Nothing compared."
        exit 0
      fi
      [[ "$value" =~ $base_re ]] || die "label ${pair#*=} is not a pinned Chainguard image: '$value'"
      args+=("${pair%%=*}=$value")
    done
    [[ "$revision" =~ ^[0-9a-f]{40}$ ]] || die "bad revision label '$revision'"
    [[ "$created" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z$ ]] || die "bad created label '$created'"

    out "digest=$digest"
    out "revision=$revision"
    out "created=$created"
    if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
      { echo "build-args<<ARGS_EOF"; printf '%s\n' "${args[@]}"; echo "ARGS_EOF"; } >> "$GITHUB_OUTPUT"
    fi
    printf '%s\n' "${args[@]}"
    ;;

  compare)
    image=${2:?IMAGE}; digest=${3:?DIGEST}; archive=${4:?REBUILD.tar}; arch=${5:?ARCH}
    "$here/repro-fingerprint.sh" "$archive" > rebuilt.txt
    container=$(docker create "$image@$digest")
    trap 'docker rm -fv "$container" >/dev/null 2>&1 || true' EXIT
    mkdir -p published
    rc=0
    summary "## Rebuild of \`$image@$digest\` (linux/$arch)"
    summary ""
    summary "| Item | Published | Rebuilt | |"
    summary "|---|---|---|---|"
    for bin in /usr/bin/arti /usr/bin/healthcheck; do
      docker cp "$container:$bin" "published/$(basename "$bin")" >/dev/null
      pub=$(sha256sum "published/$(basename "$bin")" | cut -d' ' -f1)
      new=$(sed -n "s#^$bin ##p" rebuilt.txt)
      if [[ -n "$new" && "$pub" == "$new" ]]; then mark=identical; else mark="**differs**"; rc=1; fi
      summary "| $bin | \`${pub:0:16}\` | \`${new:0:16}\` | $mark |"
    done
    new=$(sed -n 's/^manifest //p' rebuilt.txt)
    if [[ "$new" == "$digest" ]]; then mark=identical; else mark="differs (see the workflow header)"; fi
    summary "| manifest | \`${digest:7:16}\` | \`${new:7:16}\` | $mark |"
    if (( rc )); then die "a published binary does not match its rebuild"; fi
    ;;

  *) die "usage: repro-published.sh inputs|compare ..." ;;
esac
