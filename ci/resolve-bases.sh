#!/usr/bin/env bash
# Resolve the Chainguard base images to digests and verify Chainguard's
# signature on each, so a build uses exactly the images that were checked.
#
#   ci/resolve-bases.sh               NAME=image@sha256:… lines (build-push-action build-args)
#   ci/resolve-bases.sh --build-args  --build-arg NAME=image@sha256:… (for docker buildx build)
#
# The tags come from the ARG defaults in the Dockerfile (RUST_IMAGE, GO_IMAGE,
# WOLFI_BASE, RUNTIME_BASE). Each tag is resolved once, to the multi-platform
# index digest, and the keyless signature on that digest must come from
# Chainguard's release workflow. Without this, a swapped or poisoned upstream
# tag would flow into an image that this repository then signs and attests.
#
# Env: COSIGN (default: cosign), CHAINGUARD_IDENTITY (default below).
# Needs: docker (buildx), cosign 3.x, jq.
set -euo pipefail

mode=${1:-lines}
root=$(cd "$(dirname "$0")/.." && pwd)
cosign=${COSIGN:-cosign}
identity=${CHAINGUARD_IDENTITY:-https://github.com/chainguard-images/images/.github/workflows/release.yaml@refs/heads/main}
issuer=https://token.actions.githubusercontent.com

die() { echo "resolve-bases.sh: $*" >&2; exit 1; }

args=()
for name in RUST_IMAGE GO_IMAGE WOLFI_BASE RUNTIME_BASE; do
  ref=$(sed -n "s/^ARG $name=//p" "$root/Dockerfile")
  [[ -n "$ref" ]] || die "no ARG $name default in the Dockerfile"
  [[ "$ref" == cgr.dev/chainguard/* ]] || die "$name=$ref is not a cgr.dev/chainguard image"
  digest=$(docker buildx imagetools inspect "$ref" --format '{{json .Manifest}}' | jq -r '.digest')
  [[ "$digest" == sha256:* ]] || die "could not resolve $ref"
  pinned="${ref%:*}@$digest"
  if ! out=$("$cosign" verify --certificate-identity "$identity" \
      --certificate-oidc-issuer "$issuer" "$pinned" 2>&1); then
    echo "$out" >&2
    die "signature verification failed for $pinned"
  fi
  echo "resolve-bases.sh: $ref -> $pinned (signature verified: $identity)" >&2
  args+=("$name=$pinned")
done

case $mode in
  lines) printf '%s\n' "${args[@]}" ;;
  --build-args) printf -- '--build-arg %s ' "${args[@]}"; echo ;;
  *) die "usage: resolve-bases.sh [--build-args]" ;;
esac
