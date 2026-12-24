#!/usr/bin/env bash
# Verify a published torproxy image before deploying it.
#
#   scripts/verify-image.sh IMAGE[:TAG|@DIGEST] [OUTDIR]
#
# For the multi-platform index and each platform image, checks:
#   - that the index the registry returned is the one its digest names, so the
#     platform images checked below are the ones that were signed
#   - a keyless cosign signature made by this repository's build workflow
#   - SPDX SBOM and vulnerability-report attestations from that workflow
#   - OpenVEX attestation from that workflow, if present (images published
#     before 2026-12-07 have none; a missing or unverifiable VEX is a warning,
#     never trusted)
#   - GitHub build provenance (SLSA v1) on the index: signed by that
#     workflow, for this repository and ref, on a GitHub-hosted runner.
#     Checked with cosign, so it needs neither gh nor a GitHub login.
# With OUTDIR, the verified SBOM, vulnerability report and VEX for each
# platform are written there, and in scans-<arch>.txt the time of every
# verified vulnerability scan, oldest first. Apply the VEX when scanning:
#   grype IMAGE@DIGEST --vex OUTDIR/vex-<arch>.openvex.json
#
#   GITHUB_REPOSITORY  owner/repo that built the image (default: from IMAGE)
#   WORKFLOW_REF       ref the workflow ran on (default: refs/heads/main)
#   COSIGN_KEY         verify with a public key instead (testing only)
#   COSIGN_IGNORE_TLOG set to 1 to skip transparency-log checks (testing only)
#
# Needs: docker (buildx), cosign 3.x, jq.
set -euo pipefail

ref=${1:?usage: verify-image.sh IMAGE[:TAG|@DIGEST] [OUTDIR]}
outdir=${2:-}
die() { echo "verify-image.sh: $*" >&2; exit 1; }
for tool in docker cosign jq; do
  command -v "$tool" >/dev/null || { echo "verify-image.sh: $tool is required" >&2; exit 2; }
done
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

repo_path=${ref%@*}                          # strip @digest
[[ "${repo_path##*/}" == *:* ]] && repo_path=${repo_path%:*}   # strip :tag
gh_repo=${GITHUB_REPOSITORY:-$(cut -d/ -f2- <<<"$repo_path")}
workflow_ref=${WORKFLOW_REF:-refs/heads/main}
identity="https://github.com/${gh_repo}/.github/workflows/build.yml@${workflow_ref}"
issuer="https://token.actions.githubusercontent.com"

if [[ -n "${COSIGN_KEY:-}" ]]; then
  trust=(--key "$COSIGN_KEY")
  echo "trust: public key $COSIGN_KEY"
  if [[ "${COSIGN_IGNORE_TLOG:-}" == 1 ]]; then
    trust+=(--insecure-ignore-tlog=true)
    echo "trust: WARNING transparency log not checked (test mode)"
  fi
else
  trust=(--certificate-identity "$identity" --certificate-oidc-issuer "$issuer")
  echo "trust: $identity"
fi

# buildx prints what the registry sent, also when that is not what the digest
# names. So the digest that gets verified is computed here, from the same bytes
# the platform images are read from (kept in a file: "$(...)" would drop a
# final newline). Otherwise a registry could answer the request for an old,
# signed index with a list of newer images, and the old one would pass with
# their attestations.
docker buildx imagetools inspect "$ref" --raw > "$tmp/index.json" || die "could not resolve $ref"
index=sha256:$(sha256sum "$tmp/index.json" | cut -d' ' -f1)
if [[ "$ref" == *@* && "${ref##*@}" != "$index" ]]; then
  die "the registry answered the request for ${ref##*@} with something else ($index)"
fi
echo "image: $repo_path@$index"

platforms=$(jq -r '.manifests[]?
  | select(.platform.os != "unknown" and .platform.architecture != "unknown")
  | "\(.platform.os)/\(.platform.architecture) \(.digest)"' "$tmp/index.json") || die "$ref is not an image index"
[[ -n "$platforms" ]] || die "$ref is not a multi-platform index"

failures=0
fail() { # DESCRIPTION: also prints why, from the output of the command that failed
  local why
  why=$(sed -n 's/^Error: //p' "$tmp/err" | sed -n 1p)
  echo "  FAIL  $1: ${why:-$(tail -n 1 "$tmp/err")}"
  failures=$((failures + 1))
}
check() { # DESCRIPTION COMMAND...: succeeds if COMMAND does
  local what=$1; shift
  if "$@" >/dev/null 2>"$tmp/err"; then echo "  ok    $what"; else fail "$what"; return 1; fi
}

# Get every attestation of TYPE on DIGEST that verifies, in one cosign call,
# and leave their predicates in $tmp/predicates (one JSON document per line).
attestations() { # TYPE DIGEST
  cosign verify-attestation "${trust[@]}" --type "$1" "$repo_path@$2" > "$tmp/envelopes" \
    && jq -c '.payload | @base64d | fromjson | .predicate' "$tmp/envelopes" > "$tmp/predicates"
}
# The one to use, in $tmp/predicate. An image can carry several of one type: a
# rebuild that reproduces the same digest is scanned and attested again. Take
# the vulnerability report with the latest scan time, and the last of any other
# type. FIELD must be in it, or it is not the document it should be.
attested() { # TYPE DIGEST FIELD
  attestations "$1" "$2" || return 1
  jq -s -c --arg type "$1" 'if $type == "vuln" then max_by(.metadata.scanFinishedOn // "") else last end' \
    "$tmp/predicates" > "$tmp/predicate" || return 1
  jq -e "$3" "$tmp/predicate" >/dev/null || { echo "the document has no $3" >&2; return 1; }
}
provenance() { # every SLSA provenance that verifies names this repository, ref and a hosted runner
  attestations slsaprovenance1 "$index" || return 1
  jq -s -e --arg repo "https://github.com/$gh_repo" --arg ref "$workflow_ref" 'length > 0 and all(.[];
      .buildDefinition.externalParameters.workflow.repository == $repo
      and .buildDefinition.externalParameters.workflow.ref == $ref
      and .buildDefinition.internalParameters.github.runner_environment == "github-hosted")' "$tmp/predicates" >/dev/null \
    || { echo "it names another repository, ref or runner" >&2; return 1; }
}
save() { # NAME FILTER: write the verified document to OUTDIR; FILTER makes the note about it
  [[ -n "$outdir" ]] || return 0
  cp "$tmp/predicate" "$outdir/$1"
  echo "        wrote $1 ($(jq -r "$2" "$tmp/predicate"))"
}

echo "index"
check "cosign signature" cosign verify "${trust[@]}" "$repo_path@$index" || :
if [[ -n "${COSIGN_KEY:-}" ]]; then
  echo "  skip  build provenance (key mode)"
else
  check "GitHub build provenance (repository, ref, hosted runner)" provenance || :
fi

[[ -z "$outdir" ]] || mkdir -p "$outdir"
while read -r platform digest <&3; do
  # Both are used in commands and file names below.
  [[ "$platform $digest" =~ ^[a-z0-9]+/[a-z0-9]+\ sha256:[0-9a-f]{64}$ ]] || die "unexpected entry in the index: $platform $digest"
  arch=${platform#*/}
  echo "$platform $digest"
  # Nothing from an earlier run may pass for this image's.
  [[ -z "$outdir" ]] || rm -f "$outdir/sbom-$arch.spdx.json" "$outdir/vuln-$arch.json" "$outdir/scans-$arch.txt" "$outdir/vex-$arch.openvex.json"
  check "cosign signature" cosign verify "${trust[@]}" "$repo_path@$digest" || :
  if check "SBOM attestation (SPDX)" attested spdxjson "$digest" .spdxVersion; then
    save "sbom-$arch.spdx.json" '"\(.packages | length) packages"'
  fi
  if check "vulnerability attestation" attested vuln "$digest" .scanner; then
    save "vuln-$arch.json" '"scanned \(.metadata.scanFinishedOn // "?")"'
    [[ -z "$outdir" ]] || jq -r '.metadata.scanFinishedOn // empty' "$tmp/predicates" | sort > "$outdir/scans-$arch.txt"
  fi
  if attested openvex "$digest" .statements 2>/dev/null; then
    echo "  ok    VEX attestation (OpenVEX)"
    save "vex-$arch.openvex.json" '"\(.statements | length) statements"'
  else
    echo "  warn  no verifiable VEX attestation (not used)"
  fi
done 3<<<"$platforms"

if (( failures )); then echo "verify-image.sh: $failures check(s) failed"; exit 1; fi
echo "verify-image.sh: all checks passed"
