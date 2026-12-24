#!/usr/bin/env bash
# Policy checks on the SBOM written by ci/scan.sh, for things a vulnerability
# scan can't show: code compiled into a binary from a vendored C source is
# invisible to scanners, so the build must not contain it at all.
#
#   ci/check-sbom.sh SCANDIR VARIANT      VARIANT: default | bridges
#
# Fails if:
#   - Arti's crates aren't listed: without the list that cargo-auditable embeds
#     in the binary, neither the SBOM nor the scanners see any of Arti's
#     dependencies, and the vulnerability gate has nothing to find in them
#   - any crate vendors xz or zstd (Arti's compression feature): C
#     decompressors fed by directory caches, which are Tor relays
#   - SQLite isn't the Wolfi sqlite-libs package (Arti's static-sqlite feature
#     compiles a vendored copy into the binary instead)
#   - the default variant contains lyrebird or its dependency tree, or the
#     bridges variant lacks lyrebird
set -euo pipefail

dir=${1:?usage: check-sbom.sh SCANDIR VARIANT}
variant=${2:?usage: check-sbom.sh SCANDIR VARIANT}
sbom=$dir/sbom.spdx.json
[[ -s "$sbom" ]] || { echo "check-sbom.sh: missing $sbom" >&2; exit 2; }

failures=0
pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; failures=$((failures + 1)); }
names=$(jq -r '.packages[].name' "$sbom" | sort -u)
has() { grep -qxE "$1" <<<"$names"; }

if has arti && has tor-proto; then
  pass "Arti's crates are listed"
else
  fail "Arti's crates are not listed (was it built with cargo auditable?)"
fi

vendored=$(grep -xE 'liblzma-sys|lzma-sys|xz2|zstd-sys' <<<"$names" || true)
if [[ -z "$vendored" ]]; then
  pass "no vendored xz/zstd crates"
else
  fail "vendored C compression crates: $(echo "$vendored" | tr '\n' ' ')"
fi

if has 'sqlite-libs'; then
  pass "SQLite is the Wolfi sqlite-libs package ($(jq -r '.packages[] | select(.name == "sqlite-libs") | .versionInfo' "$sbom" | sed -n 1p))"
else
  fail "no sqlite-libs package: SQLite is vendored into the binary or missing"
fi

bridge_re='.*(lyrebird|pion/|snowflake|webtunnel|aws-sdk-go).*'
case $variant in
  default)
    if has "$bridge_re"; then
      fail "default variant contains bridge components: $(grep -xE "$bridge_re" <<<"$names" | sed -n 1,5p | tr '\n' ' ')"
    else
      pass "default variant has no lyrebird or bridge dependencies"
    fi
    ;;
  bridges)
    if has '.*lyrebird.*'; then pass "bridges variant contains lyrebird"; else fail "bridges variant has no lyrebird"; fi
    ;;
  *) echo "check-sbom.sh: unknown variant $variant" >&2; exit 2 ;;
esac

echo "SBOM components: $(jq '.packages | length' "$sbom") ($variant)"
if (( failures )); then echo "check-sbom.sh: $failures check(s) failed"; exit 1; fi
