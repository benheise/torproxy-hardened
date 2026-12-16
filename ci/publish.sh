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
#                                  bridges). It will not move the tag to an
#                                  image scanned earlier than the one the tag
#                                  points at (ALLOW_ROLLBACK=1 overrides). CI
#                                  runs this in the protected `release`
#                                  environment, after approval.
#
# Env: IMAGE (registry/name, no tag), SHA (commit), SOURCE (repository URL),
#      VARIANT (default | bridges; default: default),
#      SCANS (default: scans), VERIFIED_DIR (default: verified),
#      GITHUB_OUTPUT (set by Actions; outputs are also printed).
# Test only: TEST_SIGNING_KEY and TEST_PUBLIC_KEY sign and verify with a key
# pair, without the transparency log, instead of keyless signing.
set -euo pipefail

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

out() { [[ -n "${GITHUB_OUTPUT:-}" ]] && echo "$1" >> "$GITHUB_OUTPUT"; echo "$1"; }
die() { echo "::error::$*" >&2; exit 1; }
digest_of() { docker buildx imagetools inspect "$1" --format '{{json .Manifest}}' | jq -r '.digest'; }
platform_digests() { # sorted list of the scanned platform digests
  local dir
  for dir in "$scans"/scan-*; do
    [[ -s "$dir/digest" ]] || die "$dir has no platform digest"
    cat "$dir/digest"
  done | sort
}

signing=()
if [[ -n "${TEST_SIGNING_KEY:-}" ]]; then
  signing=(--key "$TEST_SIGNING_KEY" --use-signing-config=false --tlog-upload=false)
  echo "publish.sh: TEST MODE, signing with $TEST_SIGNING_KEY and no transparency log" >&2
fi

case $cmd in
  index)
    : "${SHA:?SHA is required}" "${SOURCE:?SOURCE is required}"
    mapfile -t digests < <(platform_digests)
    [[ ${#digests[@]} -gt 0 ]] || die "no platform scans found in $scans"
    short=${SHA:0:12}
    desc="Arti Tor SOCKS5 proxy on Chainguard glibc-dynamic"
    [[ $variant == bridges ]] && desc="$desc, with bridges and lyrebird"
    docker buildx imagetools create \
      --annotation "index:org.opencontainers.image.source=$SOURCE" \
      --annotation "index:org.opencontainers.image.revision=$SHA" \
      --annotation "index:org.opencontainers.image.description=$desc" \
      --tag "$IMAGE:sha-$short$suffix" "${digests[@]/#/$IMAGE@}"
    digest=$(digest_of "$IMAGE:sha-$short$suffix")
    [[ "$digest" == sha256:* ]] || die "could not read the index digest"
    # The index must reference exactly the images that were tested and scanned.
    listed=$(docker buildx imagetools inspect "$IMAGE@$digest" --raw | jq -r '.manifests[].digest' | sort)
    [[ "$listed" == "$(printf '%s\n' "${digests[@]}")" ]] || die "index manifests differ from the scanned digests"
    out "digest=$digest"
    out "short=$short"
    ;;

  sign)
    digest=${2:?usage: publish.sh sign DIGEST}
    cosign sign --yes "${signing[@]}" --recursive "$IMAGE@$digest"
    for dir in "$scans"/scan-*; do
      platform=$(cat "$dir/digest")
      cosign attest --yes "${signing[@]}" --type spdxjson --predicate "$dir/sbom.spdx.json" "$IMAGE@$platform"
      cosign attest --yes "${signing[@]}" --type vuln --predicate "$dir/trivy.cosign-vuln.json" "$IMAGE@$platform"
      # VEX: products are this platform's digest and the index digest, so
      # scanners apply it whichever of the two a consumer scans.
      "$root/ci/vex.sh" "$IMAGE" "$platform" "$digest" > "$dir/vex.openvex.json"
      cosign attest --yes "${signing[@]}" --type openvex --predicate "$dir/vex.openvex.json" "$IMAGE@$platform"
    done
    ;;

  promote)
    digest=${2:?usage: publish.sh promote DIGEST}
    : "${SHA:?SHA is required}"
    COSIGN_KEY=${TEST_PUBLIC_KEY:-} COSIGN_IGNORE_TLOG=${TEST_PUBLIC_KEY:+1} \
      "$root/scripts/verify-image.sh" "$IMAGE@$digest" "${VERIFIED_DIR:-verified}"
    arti=$(sed -n 's/^ARG ARTI_VERSION=//p' "$root/Dockerfile")
    [[ -n "$arti" ]] || die "ARTI_VERSION not found in the Dockerfile"
    tags=("${prefix}arti-$arti" "${prefix}$(date -u +%F)")
    args=()
    for t in "${tags[@]}"; do args+=(--tag "$IMAGE:$t"); done
    docker buildx imagetools create "${args[@]}" "$IMAGE@$digest"
    for t in "${tags[@]}" "sha-${SHA:0:12}$suffix"; do
      got=$(digest_of "$IMAGE:$t")
      [[ "$got" == "$digest" ]] || die "$IMAGE:$t resolves to $got, not the signed digest $digest"
      echo "publish.sh: $IMAGE:$t -> $digest"
    done
    out "tags=${tags[*]} sha-${SHA:0:12}$suffix"
    ;;

  release)
    digest=${2:?usage: publish.sh release DIGEST}
    tmp=$(mktemp -d)
    scan_time() { # DIGEST NAME -> newest signed scan time (epoch) of a verified image
      COSIGN_KEY=${TEST_PUBLIC_KEY:-} COSIGN_IGNORE_TLOG=${TEST_PUBLIC_KEY:+1} \
        "$root/scripts/verify-image.sh" "$IMAGE@$1" "$tmp/$2" >&2 || return 1
      jq -rs 'map(.metadata.scanFinishedOn | sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601) | max' "$tmp/$2"/vuln-*.json
    }
    new_time=$(scan_time "$digest" new) || die "verification failed for $IMAGE@$digest"
    # Never move a floating tag backwards. Re-running an old run's release
    # job, or a release approved out of order, would otherwise put an older
    # (validly signed) image back under the tag deployments follow.
    current=$(digest_of "$IMAGE:$floating" 2>/dev/null || true)
    if [[ "$current" =~ ^sha256: && "$current" != "$digest" && "${ALLOW_ROLLBACK:-0}" != 1 ]]; then
      if cur_time=$(scan_time "$current" current 2>/dev/null) && (( new_time <= cur_time )); then
        # Not an error: a newer run released first (two merges close
        # together), or this is an old run being re-run. Exit 3 so the
        # caller can report "superseded" without raising a failure alert.
        echo "::notice::not moving $IMAGE:$floating back: $digest was scanned $(date -u -d "@$new_time" +%FT%TZ), the current $current $(date -u -d "@$cur_time" +%FT%TZ) (ALLOW_ROLLBACK=1 overrides)"
        exit 3
      fi
    fi
    docker buildx imagetools create --tag "$IMAGE:$floating" "$IMAGE@$digest"
    got=$(digest_of "$IMAGE:$floating")
    [[ "$got" == "$digest" ]] || die "$IMAGE:$floating resolves to $got, not the signed digest $digest"
    echo "publish.sh: $IMAGE:$floating -> $digest"
    out "tags=$floating"
    ;;

  *) die "unknown command $cmd" ;;
esac
