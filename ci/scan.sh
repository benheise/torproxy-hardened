#!/usr/bin/env bash
# Scan an image with Trivy and Grype, and write SBOMs with Syft.
#
#   ci/scan.sh IMAGE OUTDIR
#
# IMAGE must be in the local Docker daemon (docker pull a registry image
# first). The scanners run as pinned container images, so local runs and CI
# use the same versions. Writes to OUTDIR:
#   trivy.json  trivy.sarif  trivy.cosign-vuln.json
#   grype.json  grype.sarif
#   sbom.spdx.json  sbom.cdx.json
#
# SCAN_CACHE (default ~/.cache/torproxy-scan) keeps the vulnerability DBs.
set -euo pipefail

TRIVY_IMAGE=${TRIVY_IMAGE:-ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36}
GRYPE_IMAGE=${GRYPE_IMAGE:-ghcr.io/anchore/grype:v0.124.0@sha256:4a04a5aa499cf7b31034a7a64adc098d642ab35b76535db878503dfacf8e9a77}
SYFT_IMAGE=${SYFT_IMAGE:-ghcr.io/anchore/syft:v1.58.0@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03}

image=${1:?usage: scan.sh IMAGE OUTDIR}
out=${2:?usage: scan.sh IMAGE OUTDIR}
docker image inspect "$image" >/dev/null 2>&1 || { echo "scan.sh: $image is not in the local Docker daemon" >&2; exit 2; }

mkdir -p "$out"
out=$(cd "$out" && pwd)
cache=${SCAN_CACHE:-$HOME/.cache/torproxy-scan}
mkdir -p "$cache/trivy" "$cache/grype"

sock=/var/run/docker.sock
# Scanners run as the calling user (so output files are theirs), with the
# Docker socket's group for image access and a private writable /tmp: some
# scanner images' /tmp is writable only by root (grype then fails to fetch its
# DB and to unpack the image).
args=(--rm --network host
  -u "$(id -u):$(id -g)" --group-add "$(stat -c %g "$sock")"
  -v "$sock:$sock:ro" -v "$out:/out" --tmpfs "/tmp:rw,mode=1777" -e HOME=/tmp)
# Pass a proxy and CA bundle through when the host uses them (no-ops in CI).
for v in HTTPS_PROXY https_proxy NO_PROXY no_proxy; do
  [[ -n "${!v:-}" ]] && args+=(-e "$v")
done
if [[ -n "${SSL_CERT_FILE:-}" && -f "${SSL_CERT_FILE}" ]]; then
  args+=(-v "${SSL_CERT_FILE}:/etc/scan-ca.crt:ro" -e SSL_CERT_FILE=/etc/scan-ca.crt)
fi

echo "== trivy"
docker run "${args[@]}" -v "$cache/trivy:/cache" "$TRIVY_IMAGE" image \
  --quiet --cache-dir /cache --image-src docker --scanners vuln \
  --format json --output /out/trivy.json "$image"
for fmt in sarif cosign-vuln; do
  ext=$([[ $fmt == sarif ]] && echo sarif || echo cosign-vuln.json)
  docker run "${args[@]}" -v "$cache/trivy:/cache" "$TRIVY_IMAGE" convert \
    --quiet --format "$fmt" --output "/out/trivy.$ext" /out/trivy.json
done

echo "== grype"
docker run "${args[@]}" -v "$cache/grype:/cache" -e GRYPE_DB_CACHE_DIR=/cache "$GRYPE_IMAGE" \
  "docker:$image" -o json=/out/grype.json -o sarif=/out/grype.sarif

echo "== syft"
docker run "${args[@]}" "$SYFT_IMAGE" \
  "docker:$image" -o spdx-json=/out/sbom.spdx.json -o cyclonedx-json=/out/sbom.cdx.json

for f in trivy.json trivy.sarif trivy.cosign-vuln.json grype.json grype.sarif sbom.spdx.json sbom.cdx.json; do
  [[ -s "$out/$f" ]] || { echo "scan.sh: missing $out/$f" >&2; exit 1; }
done
printf 'scan.sh: wrote %s (SBOM components: %s)\n' "$out" "$(jq '.packages | length' "$out/sbom.spdx.json")"
