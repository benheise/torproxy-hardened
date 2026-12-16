#!/usr/bin/env bash
# Push one platform image, built earlier as an OCI archive, to a registry by
# digest only (no tag), and check that it is the image that was scanned.
#
#   ci/push.sh OCI-ARCHIVE REPOSITORY SCAN-DIR
#     OCI-ARCHIVE  image-oci.tar from the build job (buildx --output type=oci)
#     REPOSITORY   registry/name without tag, e.g. ghcr.io/owner/repo
#     SCAN-DIR     ci/scan.sh output for the same build; must contain
#                  diff_ids.json (the scanned image's layer IDs)
#   Prints the pushed manifest digest; writes it to $OUT/digest if OUT is set.
#
# Why a separate step: the job that runs the build tooling and the scanners
# has no registry credentials at all. Only this small job (and the publish
# and release jobs) can write packages, and it never runs on pull requests.
#
# The archive is the build's own exporter output, so the digest pushed is the
# digest BuildKit computed. Before pushing, the archive's layer IDs must equal
# the scanned image's: the SBOM and vulnerability report attested later then
# describe exactly this manifest's filesystem.
#
# The script takes no registry options, so the pull-request rehearsal runs
# exactly the commands that main runs; a plain-HTTP test registry is declared
# in containers-registries.conf instead (see the "Push rehearsal" job).
# Needs: skopeo, jq, tar. Log in first (skopeo login) for a real registry.
set -euo pipefail

archive=${1:?usage: push.sh OCI-ARCHIVE REPOSITORY SCAN-DIR}
repo=${2:?usage: push.sh OCI-ARCHIVE REPOSITORY SCAN-DIR}
scan=${3:?usage: push.sh OCI-ARCHIVE REPOSITORY SCAN-DIR}
die() { echo "::error::push.sh: $*" >&2; exit 1; }
blob() { tar -xOf "$archive" "blobs/sha256/${1#sha256:}"; }

[[ -s "$archive" ]] || die "no archive at $archive"
[[ -s "$scan/diff_ids.json" ]] || die "no $scan/diff_ids.json (was this build scanned?)"

mapfile -t manifests < <(tar -xOf "$archive" index.json | jq -r '.manifests[].digest')
[[ ${#manifests[@]} -eq 1 ]] || die "expected one manifest in $archive, found ${#manifests[@]}"
digest=${manifests[0]}
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || die "bad manifest digest '$digest'"

# The manifest must be what its digest says, and must be a single image.
[[ "sha256:$(blob "$digest" | sha256sum | cut -d' ' -f1)" == "$digest" ]] || die "manifest does not match its digest"
config=$(blob "$digest" | jq -r '.config.digest // empty')
[[ "$config" =~ ^sha256:[0-9a-f]{64}$ ]] || die "$digest is not a single-platform image manifest"

pushed_layers=$(blob "$config" | jq -c '.rootfs.diff_ids')
scanned_layers=$(jq -c . "$scan/diff_ids.json")
if [[ "$pushed_layers" != "$scanned_layers" ]]; then
  die "the archive's layers differ from the scanned image's: $pushed_layers vs $scanned_layers"
fi
echo "push.sh: layers match the scanned image ($(jq length <<<"$pushed_layers") layers)" >&2

skopeo copy --preserve-digests "oci-archive:$archive" "docker://$repo@$digest" >&2

# Read it back: the registry must serve exactly this manifest under the digest.
got=$(skopeo inspect --raw "docker://$repo@$digest" | sha256sum | cut -d' ' -f1)
[[ "sha256:$got" == "$digest" ]] || die "$repo@$digest reads back as sha256:$got"

echo "push.sh: pushed $repo@$digest" >&2
if [[ -n "${OUT:-}" ]]; then mkdir -p "$OUT"; echo "$digest" > "$OUT/digest"; fi
echo "$digest"
