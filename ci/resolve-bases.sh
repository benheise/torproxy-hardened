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
# A valid signature alone only proves "some Chainguard image, signed at some
# time", so two more things are checked:
#   - the signature names the repository we asked for (its docker-reference
#     claim), so one Chainguard image can't be served in place of another;
#   - the image is recent: a registry that keeps serving an old, validly
#     signed :latest would otherwise freeze the build on stale packages.
#     Older than BASE_WARN_DAYS (14) warns; older than BASE_MAX_DAYS (60) fails.
#     The oldest of its platform images counts.
#
# Env: COSIGN (default: cosign), CHAINGUARD_IDENTITY (default below),
#      BASE_WARN_DAYS, BASE_MAX_DAYS.
# Needs: docker (buildx), cosign 3.x, jq.
set -euo pipefail

mode=${1:-lines}
root=$(cd "$(dirname "$0")/.." && pwd)
cosign=${COSIGN:-cosign}
identity=${CHAINGUARD_IDENTITY:-https://github.com/chainguard-images/images/.github/workflows/release.yaml@refs/heads/main}
issuer=https://token.actions.githubusercontent.com

warn_days=${BASE_WARN_DAYS:-14}
max_days=${BASE_MAX_DAYS:-60}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

die() { echo "resolve-bases.sh: $*" >&2; exit 1; }

resolve() { # NAME: check that base image and write its line to $tmp/NAME
  local name=$1 ref digest repo pinned out created age
  ref=$(sed -n "s/^ARG $name=//p" "$root/Dockerfile")
  [[ -n "$ref" ]] || die "no ARG $name default in the Dockerfile"
  [[ "$ref" == cgr.dev/chainguard/* ]] || die "$name=$ref is not a cgr.dev/chainguard image"
  digest=$(docker buildx imagetools inspect "$ref" --format '{{json .Manifest}}' | jq -r '.digest')
  [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || die "could not resolve $ref"
  repo=${ref%:*}
  pinned="$repo@$digest"
  # (Each with a folder of its own for Sigstore's keys: cosign processes that refresh the
  # same one at the same time fail now and then, with "failed to persist metadata".)
  if ! out=$(TUF_ROOT="$tmp/tuf-$name" "$cosign" verify --certificate-identity "$identity" \
      --certificate-oidc-issuer "$issuer" "$pinned" 2>"$tmp/$name.err"); then
    cat "$tmp/$name.err" >&2
    die "signature verification failed for $pinned"
  fi
  # At least one verified signature must be for this repository and digest.
  # Chainguard writes the claim as the bare repository, or (newer signatures)
  # as repository@digest; a tag may also appear. Anything else is another
  # repository.
  if ! jq -es --arg repo "$repo" --arg digest "$digest" 'any(.[][];
        (.critical.identity."docker-reference" // "") as $r
        | .critical.image."docker-manifest-digest" == $digest
        and ($r == $repo or $r == "\($repo)@\($digest)"
             or (($r | startswith("\($repo):"))
                 and ($r[($repo | length) + 1:] | test("^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}(@" + $digest + ")?$")))))' <<<"$out" >/dev/null; then
    die "$pinned is signed by Chainguard, but not as $repo (claims: $(jq -c '[.[].critical.identity."docker-reference"] | unique' <<<"$out"))"
  fi
  created=$(docker buildx imagetools inspect "$pinned" --format '{{json .Image}}' \
    | jq -r '[if has("created") then . else .[] end | .created] | min // empty')
  [[ -n "$created" ]] || die "no creation time for $pinned"
  age=$(( ($(date -u +%s) - $(date -u -d "$created" +%s)) / 86400 ))
  if (( age > max_days )); then
    die "$pinned was built $age days ago (limit $max_days): the registry may be serving a stale $ref"
  elif (( age > warn_days )); then
    echo "::warning::$ref is $age days old (built $created)" >&2   # stdout is the build arguments
  fi
  echo "resolve-bases.sh: $ref -> $pinned (signed by Chainguard as $repo; built ${created%%T*}, $age days ago)" >&2
  echo "$name=$pinned" > "$tmp/$name"
}

names=(RUST_IMAGE GO_IMAGE WOLFI_BASE RUNTIME_BASE)
pids=() failed=0
for name in "${names[@]}"; do resolve "$name" & pids+=("$!"); done
for pid in "${pids[@]}"; do wait "$pid" || failed=1; done
(( ! failed )) || exit 1
mapfile -t args < <(cd "$tmp" && cat "${names[@]}")

case $mode in
  lines) printf '%s\n' "${args[@]}" ;;
  --build-args) printf -- '--build-arg %s ' "${args[@]}"; echo ;;
  *) die "usage: resolve-bases.sh [--build-args]" ;;
esac
