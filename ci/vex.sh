#!/usr/bin/env bash
# Render vex/statements.json as an OpenVEX document for specific image digests.
#
#   ci/vex.sh IMAGE DIGEST [DIGEST...] > vex.openvex.json
#
# IMAGE is registry/name without a tag (ghcr.io/benheise/torproxy-hardened).
# Each statement's products are the given digests as OCI package URLs
# (pkg:oci/<name>@<digest>?repository_url=<registry/name>), which is how Grype
# and Trivy identify an image scanned by digest, so
#   grype IMAGE@DIGEST --vex FILE      trivy image --vex FILE IMAGE@DIGEST
# both apply it. Pass the platform digest and the index digest. publish.sh
# attests the result on each platform image (cosign --type openvex), and
# scripts/verify-image.sh extracts it.
#
# A statement names exact package versions (subcomponents), so it stops
# applying when that package changes, and each new version gets a fresh review.
set -euo pipefail

image=${1:?usage: vex.sh IMAGE DIGEST [DIGEST...]}; shift
[[ $# -gt 0 ]] || { echo "usage: vex.sh IMAGE DIGEST [DIGEST...]" >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd)
name=${image##*/}

for d in "$@"; do
  [[ "$d" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "vex.sh: not a digest: $d" >&2; exit 2; }
done
products=$(printf "pkg:oci/$name@%s?repository_url=$image\n" "$@" | jq -R . | jq -sc .)

jq --argjson products "$products" \
   --arg id "https://github.com/${image#ghcr.io/}/vex/$1" \
   --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" '
  {
    "@context": "https://openvex.dev/ns/v0.2.0",
    "@id": $id,
    author: .author,
    timestamp: $ts,
    version: 1,
    statements: [.statements[] as $s | {
      vulnerability: $s.vulnerability,
      products: [$products[] | {"@id": ., subcomponents: [$s.subcomponents[] | {"@id": .}]}],
      status: $s.status,
      justification: $s.justification,
      impact_statement: $s.impact_statement
    }]
  }' "$root/vex/statements.json"
