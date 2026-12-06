#!/usr/bin/env bash
# Fingerprint a single-platform OCI image archive for reproducibility checks.
#
#   ci/repro-fingerprint.sh IMAGE.tar     (from buildx --output type=oci,dest=…)
#
# Prints sorted "ITEM SHA256" lines: the manifest, the config, each layer, and
# the sha256 of /usr/bin/arti and /usr/bin/healthcheck as found in the layers.
# Two builds of the same commit are compared line by line.
set -euo pipefail

archive=${1:?usage: repro-fingerprint.sh IMAGE.tar}
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
tar -xf "$archive" -C "$dir"

blob() { echo "$dir/blobs/${1%%:*}/${1#*:}"; }
manifest=$(jq -r '.manifests[0].digest' "$dir/index.json")
media=$(jq -r '.manifests[0].mediaType' "$dir/index.json")
if [[ "$media" == *index* ]]; then   # unwrap a one-entry index
  manifest=$(jq -r '[.manifests[] | select(.platform.architecture != "unknown")][0].digest' "$(blob "$manifest")")
fi
{
  echo "manifest $manifest"
  echo "config $(jq -r '.config.digest' "$(blob "$manifest")")"
  i=0
  for layer in $(jq -r '.layers[].digest' "$(blob "$manifest")"); do
    echo "layer-$(printf '%02d' "$i") $layer"
    i=$((i + 1))
    for f in usr/bin/arti usr/bin/healthcheck; do
      if tar -tzf "$(blob "$layer")" "$f" >/dev/null 2>&1; then
        echo "/$f $(tar -xzOf "$(blob "$layer")" "$f" | sha256sum | cut -d' ' -f1)"
      fi
    done
  done
} | sort
