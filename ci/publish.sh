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
# `promote` and `release` never move a tag back: it stays where it is if it
# points at a build of a later commit, or at a later build of the same commit
# (`release` then exits 3). ALLOW_ROLLBACK=1 switches this off. The order comes
# from the commit that each index records, from this clone's history, so the
# clone must be a full one (fetch-depth: 0), and from the signed scan times. If
# the image that would stay can't be verified, `release` fails, and `promote`
# leaves that tag alone and warns. Where a tag points is what the registry says:
# a wrong "not found" for the tag, or the answer of an hour ago, looks like a true one.
# (The sha-<commit> tag is at whatever run of that commit published last.)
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
# cosign keeps Sigstore's keys in a folder. Two processes that refresh the same folder
# at the same time fail now and then ("failed to persist metadata"), and the workflow
# releases two variants at once.
export TUF_ROOT=$tmp/tuf

out() { [[ -n "${GITHUB_OUTPUT:-}" ]] && echo "$1" >> "$GITHUB_OUTPUT"; echo "$1"; }
die() { echo "::error::publish.sh: $*" >&2; exit 1; }
# From the index itself: for "--format", buildx also reads the platform images, and
# if one is missing it says "not found", as for a tag that does not exist.
digest_of() { docker buildx imagetools inspect "$1" --raw | sha256sum | sed 's/^\([0-9a-f]*\).*/sha256:\1/'; }
index_json() { # DIGEST: the index, checked, because buildx prints whatever the registry sent
  docker buildx imagetools inspect "$IMAGE@$1" --raw > "$tmp/index.json"
  [[ "sha256:$(sha256sum "$tmp/index.json" | cut -d' ' -f1)" == "$1" ]] \
    || die "the registry answered the request for $IMAGE@$1 with something else"
  cat "$tmp/index.json"
}
declare -A documents=()   # DIGEST -> the folder with its verified documents
verify() { # DIGEST [DIR]: verify the image as a consumer would, once
  local dir=${2:-$tmp/$1}
  [[ -z "${documents[$1]:-}" ]] || return 0
  COSIGN_KEY=${TEST_PUBLIC_KEY:-} COSIGN_IGNORE_TLOG=${TEST_PUBLIC_KEY:+1} \
    "$root/scripts/verify-image.sh" "$IMAGE@$1" "$dir" || return 1
  documents[$1]=$dir
}
declare -A there=()   # TAG -> 1 if it was at the image already
move() { # DIGEST TAG...: point the tags at the image, and check that they do
  local digest=$1 t got args=(); shift
  # Nothing is written to a tag that is there already. If that answer of the registry
  # was an old one, the check below fails, instead of the tag moving back.
  for t in "$@"; do [[ -n "${there[$t]:-}" ]] || args+=(--tag "$IMAGE:$t"); done
  (( ! ${#args[@]} )) || docker buildx imagetools create "${args[@]}" "$IMAGE@$digest"
  for t in "$@"; do
    got=$(digest_of "$IMAGE:$t")
    [[ "$got" == "$digest" ]] || die "$IMAGE:$t resolves to $got, not the signed digest $digest"
    echo "publish.sh: $IMAGE:$t -> $digest"
  done
}

# May a tag move? These run in the script's own shell, not in "$(...)" or an
# "if", so that every failure stops it: an order that can't be read is no reason
# to move a tag.
may_move() { # TAG DIGEST: sets keep to the reason to leave the tag where it is, or to nothing, and level to how bad that is
  local current order arch changed old new
  keep="" level=notice
  if ! current=$(digest_of "$IMAGE:$1" 2>"$tmp/err"); then
    # "Not found" has to be about the tag. If the registry knows the tag, but not the
    # index that it points at, the message ends the same way, after a digest.
    if [[ "$(tail -n 1 "$tmp/err")" == *"$IMAGE:$1: not found" ]]; then return 0; fi   # there is no such tag yet
    cat "$tmp/err" >&2
    [[ "${ALLOW_ROLLBACK:-}" == 1 ]] || die "could not read where $IMAGE:$1 points (ALLOW_ROLLBACK=1 moves the tag without this check)"
    return 0
  fi
  if [[ "$current" == "$2" ]]; then there[$1]=1; return 0; fi
  if [[ "${ALLOW_ROLLBACK:-}" == 1 ]]; then return 0; fi
  compare_commits "$current" "$2"
  if [[ $order == later ]]; then return 0; fi
  # A tag is only left on an image that is ours. If that can't be verified, because its
  # attestations are gone, say, a person has to look at it. For a versioned tag a
  # warning will do: "promote" goes on, so that the release does not wait for it.
  if ! verify "$current" >&2; then
    keep="could not verify $current, which $IMAGE:$1 points at (ALLOW_ROLLBACK=1 moves the tag without this check)" level=warning
    [[ "$cmd" == promote ]] || die "$keep"
    return 0
  fi
  if [[ $order == earlier ]]; then keep="it points at a build of a later commit ($current)"; return 0; fi
  # The same commit: no platform may get an image that was scanned earlier. An
  # image that is in both doesn't count: the scans of either build are its scans.
  index_json "$current" > "$tmp/current.json"
  changed=$(index_json "$2" | jq -r --slurpfile current "$tmp/current.json" \
    '.manifests[] | select(.digest | IN($current[0].manifests[].digest) | not) | .platform.architecture')
  [[ -n "$changed" ]] || keep="it points at the same images ($current)"
  for arch in $changed; do
    old=$(scanned "$current" "$arch"); new=$(scanned "$2" "$arch")
    (( new > old )) || keep="it points at a later build of the same commit ($current: $arch scanned $(date -u -d "@$old" +%FT%TZ), here $(date -u -d "@$new" +%FT%TZ))"
  done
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
# The newest signed scan of an image (epoch): DIGEST ARCH. cosign leaves out, without a
# word, a report that the registry refuses to send. The image then looks older than it
# is. That matters only here, between two builds of the same commit.
scanned() {
  jq -r '.metadata.scanFinishedOn | sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601' "${documents[$1]}/vuln-$2.json"
}

signing=()
if [[ -n "${TEST_SIGNING_KEY:-}" ]]; then
  signing=(--key "$TEST_SIGNING_KEY" --use-signing-config=false --tlog-upload=false)
  echo "publish.sh: TEST MODE, signing with $TEST_SIGNING_KEY and no transparency log" >&2
fi

if [[ "$cmd" == @(promote|release) && "${ALLOW_ROLLBACK:-}" == 1 ]]; then
  echo "::warning::ALLOW_ROLLBACK is 1, so a tag can move back to an older image. Delete the variable when that is done."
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
      export TUF_ROOT=$tmp/tuf-${platform#*:}   # not the other platform's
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
      may_move "$t" "$digest"
      if [[ -z "$keep" ]]; then tags+=("$t"); else echo "::$level::not moving $IMAGE:$t: $keep"; fi
    done
    tags+=("sha-${SHA:0:12}$suffix")   # there already; this checks it with the others
    move "$digest" "${tags[@]}"
    out "tags=${tags[*]}"
    ;;

  release)
    digest=${2:?usage: publish.sh release DIGEST}
    verify "$digest"
    # Re-running an old run's release job, building an old commit again, or a
    # release approved out of order would otherwise put an older (validly
    # signed) image back under the tag that deployments follow. Not an error:
    # exit 3, so that the caller can report "superseded" without raising an alert.
    may_move "$floating" "$digest"
    if [[ -n "$keep" ]]; then
      echo "::notice::not moving $IMAGE:$floating to $digest: $keep (ALLOW_ROLLBACK=1 overrides)"
      exit 3
    fi
    move "$digest" "$floating"
    out "tags=$floating"
    ;;

  *) die "unknown command $cmd" ;;
esac
