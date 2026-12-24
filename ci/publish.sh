#!/usr/bin/env bash
# Publish steps for the build workflow, kept here so they can be run against
# a test registry with the same code.
#
#   ci/publish.sh index            create the index from $SCANS/scan-*/digest,
#                                  tagged sha-<commit>[-bridges] only (a candidate)
#   ci/publish.sh sign DIGEST      sign the index and each platform image;
#                                  attest each platform's SBOM, vuln report and
#                                  OpenVEX statements (ci/vex.sh)
#   ci/publish.sh promote DIGEST   verify everything as a consumer would, then
#                                  move the variant's versioned tags and check
#                                  that every tag resolves to DIGEST:
#                                    default: arti-<version>, <YYYY-MM-DD>
#                                    bridges: bridges-arti-<version>, bridges-<YYYY-MM-DD>
#   ci/publish.sh release DIGEST   verify again, then move the floating tag that
#                                  consumers follow (default: latest, bridges:
#                                  bridges). CI runs this in the protected
#                                  `release` environment, after approval.
#
# No tag moves back. A tag stays where it is if it points at a build of a later
# commit; `release` also leaves it on a later build of the same commit, and
# then exits 3. ALLOW_ROLLBACK=1 switches this off. The order comes from the
# commit that each index records and from this clone's history, so the clone
# must be a full one (fetch-depth: 0).
#
# Env: IMAGE (registry/name, no tag), SHA (commit), SOURCE (repository URL),
#      VARIANT (default | bridges; default: default),
#      SCANS (default: scans), VERIFIED_DIR (default: verified),
#      GITHUB_OUTPUT (set by Actions; outputs are also printed).
# Test only: TEST_SIGNING_KEY and TEST_PUBLIC_KEY sign and verify with a key
# pair, without the transparency log, instead of keyless signing.
set -euo pipefail
shopt -s inherit_errexit

cmd=${1:?usage: publish.sh index | sign DIGEST | promote DIGEST | release DIGEST}
: "${IMAGE:?IMAGE is required}"
scans=${SCANS:-scans}
root=$(cd "$(dirname "$0")/.." && pwd)
variant=${VARIANT:-default}
case $variant in
  default) suffix=""; prefix=""; floating=latest ;;
  bridges) suffix="-bridges"; prefix="bridges-"; floating=bridges ;;
  *) echo "::error::unknown VARIANT $variant" >&2; exit 1 ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

out() { [[ -n "${GITHUB_OUTPUT:-}" ]] && echo "$1" >> "$GITHUB_OUTPUT"; echo "$1"; }
die() { echo "::error::publish.sh: $*" >&2; exit 1; }
digest_of() { docker buildx imagetools inspect "$1" --format '{{json .Manifest}}' | jq -r '.digest'; }
index_json() { # DIGEST: the index, checked, because buildx prints whatever the registry sent
  docker buildx imagetools inspect "$IMAGE@$1" --raw > "$tmp/index.json"
  [[ "sha256:$(sha256sum "$tmp/index.json" | cut -d' ' -f1)" == "$1" ]] \
    || die "the registry answered the request for $IMAGE@$1 with something else"
  cat "$tmp/index.json"
}
verify() { # DIGEST DIR: verify the image as a consumer would; its documents go to DIR
  COSIGN_KEY=${TEST_PUBLIC_KEY:-} COSIGN_IGNORE_TLOG=${TEST_PUBLIC_KEY:+1} \
    "$root/scripts/verify-image.sh" "$IMAGE@$1" "$2"
}
move() { # DIGEST TAG...: point the tags at the image, and check that they do
  local digest=$1 t got args=(); shift
  for t in "$@"; do args+=(--tag "$IMAGE:$t"); done
  docker buildx imagetools create "${args[@]}" "$IMAGE@$digest"
  for t in "$@"; do
    got=$(digest_of "$IMAGE:$t")
    [[ "$got" == "$digest" ]] || die "$IMAGE:$t resolves to $got, not the signed digest $digest"
    echo "publish.sh: $IMAGE:$t -> $digest"
  done
}

# The order of two images. These run in the script's own shell, not in "$(...)"
# or an "if", so that every failure stops it: an order that can't be read is no
# reason to move a tag.
tagged() { # TAG: sets current to the digest it points at, or to nothing if there is no such tag
  if current=$(digest_of "$IMAGE:$1" 2>"$tmp/err"); then return 0; fi
  [[ "$(tail -n 1 "$tmp/err")" == *": not found" ]] || { cat "$tmp/err" >&2; die "could not read where $IMAGE:$1 points"; }
  current=""
}
compare_commits() { # DIGEST-A DIGEST-B: sets order to same, later or earlier: B's commit against A's
  local a b commit no_order="can't put $1 and $2 in order (ALLOW_ROLLBACK=1 moves the tag without this check)"
  a=$(index_json "$1" | jq -r '.annotations["org.opencontainers.image.revision"] // ""')
  b=$(index_json "$2" | jq -r '.annotations["org.opencontainers.image.revision"] // ""')
  for commit in "$a" "$b"; do
    if [[ ! "$commit" =~ ^[0-9a-f]{40}$ ]] || ! git -C "$root" cat-file -e "$commit^{commit}"; then
      die "$no_order: '$commit' is not a commit in this clone"
    fi
  done
  if [[ "$a" == "$b" ]]; then order=same
  elif git -C "$root" merge-base --is-ancestor "$a" "$b"; then order=later
  elif git -C "$root" merge-base --is-ancestor "$b" "$a"; then order=earlier
  else die "$no_order: neither of their commits $a and $b follows from the other"
  fi
}

signing=()
if [[ -n "${TEST_SIGNING_KEY:-}" ]]; then
  signing=(--key "$TEST_SIGNING_KEY" --use-signing-config=false --tlog-upload=false)
  echo "publish.sh: TEST MODE, signing with $TEST_SIGNING_KEY and no transparency log" >&2
fi

case $cmd in
  index)
    : "${SHA:?SHA is required}" "${SOURCE:?SOURCE is required}"
    digests=() platforms=()
    for dir in "$scans"/scan-*; do
      [[ -s "$dir/digest" && -s "$dir/platform" ]] || die "$dir has no platform digest"
      digests+=("$(cat "$dir/digest")") platforms+=("$(cat "$dir/platform")")
    done
    [[ "$(printf '%s\n' "${platforms[@]}" | sort | xargs)" == "amd64 arm64" ]] \
      || die "need one image for amd64 and one for arm64, not: ${platforms[*]}"
    candidate="$IMAGE:sha-${SHA:0:12}$suffix"
    desc="Arti Tor SOCKS5 proxy on Chainguard glibc-dynamic"
    [[ $variant == bridges ]] && desc="$desc, with bridges and lyrebird"
    docker buildx imagetools create \
      --annotation "index:org.opencontainers.image.source=$SOURCE" \
      --annotation "index:org.opencontainers.image.revision=$SHA" \
      --annotation "index:org.opencontainers.image.description=$desc" \
      --tag "$candidate" "${digests[@]/#/$IMAGE@}"
    digest=$(digest_of "$candidate")
    [[ "$digest" == sha256:* ]] || die "could not read the index digest"
    # The index must reference exactly the images that were tested and scanned.
    listed=$(index_json "$digest" | jq -r '.manifests[].digest' | sort)
    [[ "$listed" == "$(printf '%s\n' "${digests[@]}" | sort)" ]] || die "index manifests differ from the scanned digests"
    out "digest=$digest"
    ;;

  sign)
    digest=${2:?usage: publish.sh sign DIGEST}
    cosign sign --yes "${signing[@]}" --recursive "$IMAGE@$digest"
    attest() { # SCAN-DIR
      local platform
      platform=$(cat "$1/digest")
      cosign attest --yes "${signing[@]}" --type spdxjson --predicate "$1/sbom.spdx.json" "$IMAGE@$platform"
      cosign attest --yes "${signing[@]}" --type vuln --predicate "$1/trivy.cosign-vuln.json" "$IMAGE@$platform"
      # VEX: products are this platform's digest and the index digest, so
      # scanners apply it whichever of the two a consumer scans.
      "$root/ci/vex.sh" "$IMAGE" "$platform" "$digest" > "$1/vex.openvex.json"
      cosign attest --yes "${signing[@]}" --type openvex --predicate "$1/vex.openvex.json" "$IMAGE@$platform"
    }
    # The platforms at the same time. What is attached to one image goes one
    # after the other, because each cosign call rewrites that image's list.
    pids=() failed=0
    for dir in "$scans"/scan-*; do attest "$dir" & pids+=("$!"); done
    for pid in "${pids[@]}"; do wait "$pid" || failed=1; done
    (( ! failed )) || die "not every attestation was made"
    ;;

  promote)
    digest=${2:?usage: publish.sh promote DIGEST}
    : "${SHA:?SHA is required}"
    verify "$digest" "${VERIFIED_DIR:-verified}"
    arti=$(sed -n 's/^ARG ARTI_VERSION=//p' "$root/Dockerfile")
    [[ -n "$arti" ]] || die "ARTI_VERSION not found in the Dockerfile"
    tags=()
    for t in "${prefix}arti-$arti" "${prefix}$(date -u +%F)"; do
      tagged "$t"
      if [[ -n "$current" && "${ALLOW_ROLLBACK:-0}" != 1 ]]; then
        compare_commits "$current" "$digest"
        if [[ $order == earlier ]]; then
          echo "::notice::not moving $IMAGE:$t back: it points at a build of a later commit ($current)"
          continue
        fi
      fi
      tags+=("$t")
    done
    # The candidate tag is there already; this checks it with the others.
    move "$digest" "${tags[@]}" "sha-${SHA:0:12}$suffix"
    out "tags=${tags[*]} sha-${SHA:0:12}$suffix"
    ;;

  release)
    digest=${2:?usage: publish.sh release DIGEST}
    verify "$digest" "$tmp/new"
    scanned() { # NAME: the newest signed scan of an image that verify wrote to that folder (epoch)
      jq -rs 'map(.metadata.scanFinishedOn | sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601) | max' "$tmp/$1"/vuln-*.json
    }
    superseded() {
      # Not an error: a newer run released first (two merges close together),
      # or this is an old run being re-run. Exit 3 so the caller can report
      # "superseded" without raising a failure alert.
      echo "::notice::not moving $IMAGE:$floating back to $digest: $1 (ALLOW_ROLLBACK=1 overrides)"
      exit 3
    }
    # Never move a floating tag backwards. Re-running an old run's release job,
    # an old commit's build, or a release approved out of order would otherwise
    # put an older (validly signed) image back under the tag deployments follow.
    tagged "$floating"
    if [[ -n "$current" && "$current" != "$digest" && "${ALLOW_ROLLBACK:-0}" != 1 ]]; then
      compare_commits "$current" "$digest"
      if [[ $order == earlier ]]; then superseded "it points at a build of a later commit ($current)"; fi
      if [[ $order == same ]]; then
        verify "$current" "$tmp/current" >&2 || die "could not verify $current, which $IMAGE:$floating points at, to compare the two scans"
        new_time=$(scanned new)
        current_time=$(scanned current)
        if (( new_time <= current_time )); then
          superseded "it was scanned $(date -u -d "@$new_time" +%FT%TZ), the current $current $(date -u -d "@$current_time" +%FT%TZ)"
        fi
      fi
    fi
    move "$digest" "$floating"
    out "tags=$floating"
    ;;

  *) die "unknown command $cmd" ;;
esac
