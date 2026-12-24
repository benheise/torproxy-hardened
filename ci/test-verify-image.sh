#!/usr/bin/env bash
# Test scripts/verify-image.sh against a stand-in for docker and cosign: no
# daemon, network or registry. Each case starts from an image that is signed
# and attested as it should be.
#
#   ci/test-verify-image.sh
set -euo pipefail
cd "$(dirname "$0")/.."
script=$PWD/scripts/verify-image.sh
top=$(mktemp -d)
trap 'rm -rf "$top"' EXIT
img=ghcr.io/benheise/torproxy-hardened
workflow=https://github.com/benheise/torproxy-hardened/.github/workflows/build.yml@refs/heads/main
AMD=sha256:$(printf 'a%.0s' {1..64}) ARM=sha256:$(printf 'b%.0s' {1..64}) OTHER=sha256:$(printf 'c%.0s' {1..64})

mkdir "$top/bin"
# The registry: whatever is asked for, it answers with $T/index.json.
cat > "$top/bin/docker" <<'STUB'
#!/usr/bin/env bash
[[ "$1 $2 $3 $5" == "buildx imagetools inspect --raw" ]] || { echo "stub docker: unexpected: $*" >&2; exit 99; }
[[ ! -e "$T/no-registry" ]] || { echo "ERROR: 503 Service Unavailable" >&2; exit 1; }
cat "$T/index.json"
STUB
# cosign: $T/signed/<digest> is a signature, $T/<digest>/<type> the attestations
# (one predicate per line); both count only for the signer in $T/signer.
cat > "$top/bin/cosign" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$T/calls"
digest=${*: -1}; digest=${digest#*@sha256:} type=""
for ((i = 1; i < $#; i++)); do [[ "${!i}" != --type ]] || { i=$((i + 1)); type=${!i}; }; done
[[ "$*" == *"$(cat "$T/signer") "* ]] || { echo "Error: no matching signatures: none of the expected identities matched" >&2; exit 1; }
case $1 in
  verify) [[ -e "$T/signed/$digest" ]] || { echo "Error: no signatures found" >&2; exit 1; } ;;
  verify-attestation)
    [[ -s "$T/$digest/$type" ]] || { echo "Error: none of the attestations matched the predicate type: $type" >&2; exit 1; }
    jq -c '{payload: ({predicate: .} | tojson | @base64)}' "$T/$digest/$type" ;;
esac
echo "The cosign claims were validated" >&2
STUB
chmod +x "$top/bin/"*

failed=0 name=""
at() { echo "{\"scanner\":{\"uri\":\"trivy\"},\"metadata\":{\"scanFinishedOn\":\"$1\"}}"; }   # a vulnerability report
provenance() { # REPOSITORY REF RUNNER
  jq -nc --arg r "$1" --arg f "$2" --arg e "$3" '{buildDefinition: {externalParameters: {workflow: {repository: $r, ref: $f}},
    internalParameters: {github: {runner_environment: $e}}}}'
}
index() { # AMD64-DIGEST ARM64-DIGEST
  jq -n --arg a "$1" --arg b "$2" '{schemaVersion: 2, manifests: [
    {digest: $a, platform: {os: "linux", architecture: "amd64"}}, {digest: $b, platform: {os: "linux", architecture: "arm64"}},
    {digest: "sha256:0", platform: {os: "unknown", architecture: "unknown"}}]}'
}
attest() { mkdir -p "$T/${1#sha256:}"; cat > "$T/${1#sha256:}/$2"; }   # DIGEST TYPE < PREDICATES
start() { # NAME: a good image
  name=$1 T=$top/$RANDOM$RANDOM
  mkdir -p "$T/signed"; export T
  index "$AMD" "$ARM" > "$T/index.json"
  digest=sha256:$(sha256sum "$T/index.json" | cut -d' ' -f1)
  echo "--certificate-identity $workflow --certificate-oidc-issuer https://token.actions.githubusercontent.com" > "$T/signer"
  local d
  for d in "$digest" "$AMD" "$ARM" "$OTHER"; do : > "$T/signed/${d#sha256:}"; done
  provenance https://github.com/benheise/torproxy-hardened refs/heads/main github-hosted | attest "$digest" slsaprovenance1
  for d in "$AMD" "$ARM" "$OTHER"; do
    echo '{"spdxVersion":"SPDX-2.3","packages":[{},{}]}' | attest "$d" spdxjson
    at 2026-12-20T00:00:00Z | attest "$d" vuln
    echo '{"statements":[{}]}' | attest "$d" openvex
  done
}
run() { # [VAR=VALUE...] [REF]: sets rc and out
  local env=() ref=$img@$digest a
  for a in "$@"; do case $a in *@* | *:latest) ref=$a ;; *) env+=("$a") ;; esac; done
  rc=0
  out=$(env PATH="$top/bin:$PATH" TMPDIR="$T" "${env[@]}" "$script" "$ref" "$T/out" 2>&1 </dev/null) || rc=$?
}
expect() { # RC TEXT...
  local want=$1 text; shift
  for text in "$@"; do
    [[ "$rc" == "$want" && "$out" == *"$text"* ]] && continue
    failed=$((failed + 1)); printf 'FAIL  %s: rc %s (want %s), looked for "%s" in:\n%s\n' "$name" "$rc" "$want" "$text" "$out"; return 0
  done
  echo "ok    $name"
}
claim() { # DESCRIPTION COMMAND...
  local what=$1; shift
  if "$@"; then echo "ok      $what"; else failed=$((failed + 1)); echo "FAIL    $what"; fi
}

start "a good image passes, by tag"; run "$img:latest"; expect 0 "image: $img@$digest" "all checks passed"
claim "and its documents are written, for each platform" test -s "$T/out/sbom-arm64.spdx.json" -a -s "$T/out/vuln-amd64.json" -a -s "$T/out/vex-arm64.openvex.json"
claim "with one cosign call for each check" test "$(sort "$T/calls" | uniq -d | wc -l)" = 0 -a "$(wc -l < "$T/calls")" = 10
claim "and nothing is left behind" test -z "$(find "$T" -maxdepth 1 -name 'tmp.*')"

# The registry answers the request for an old image, signed long ago, with a list of newer ones.
start "an index that is not the one the digest names is refused"
index "$AMD" "$OTHER" > "$T/index.json"; run; expect 1 "answered the request for $digest with something else"
claim "before anything in it is used" test ! -e "$T/calls"
start "also by a trailing newline only"; echo >> "$T/index.json"; run; expect 1 "with something else"
start "the same, by tag: nobody signed that index"; index "$AMD" "$OTHER" > "$T/index.json"; run "$img:latest"; expect 1 "FAIL  cosign signature: no signatures found"

start "an unsigned index is refused"; rm "$T/signed/${digest#sha256:}"; run; expect 1 "FAIL  cosign signature: no signatures found" "1 check(s) failed"
start "an unsigned platform image is refused"; rm "$T/signed/${ARM#sha256:}"; run; expect 1 "1 check(s) failed"
start "a signature of another workflow is refused"; echo "--certificate-identity https://github.com/x/y" > "$T/signer"; run; expect 1 "8 check(s) failed"
start "an image without an SBOM is refused"; rm "$T/${ARM#sha256:}/spdxjson"; run; expect 1 "FAIL  SBOM attestation (SPDX): none of the attestations matched"
start "an SBOM that is something else is refused"; echo '{}' | attest "$ARM" spdxjson; run; expect 1 "FAIL  SBOM attestation (SPDX): the document has no .spdxVersion"
start "an image without a vulnerability report is refused"; rm "$T/${AMD#sha256:}/vuln"; run; expect 1 "FAIL  vulnerability attestation"
start "a vulnerability report that is something else is refused"; echo '{}' | attest "$AMD" vuln; run; expect 1 "the document has no .scanner"
start "an image without provenance is refused"; rm "$T/${digest#sha256:}/slsaprovenance1"; run; expect 1 "FAIL  GitHub build provenance"
i=0
for p in "https://github.com/x/y refs/heads/main github-hosted" "https://github.com/benheise/torproxy-hardened refs/heads/dev github-hosted" \
  "https://github.com/benheise/torproxy-hardened refs/heads/main self-hosted"; do
  i=$((i + 1))
  start "provenance with another repository, ref or runner is refused ($i)"
  # shellcheck disable=SC2086  # word splitting wanted: three arguments
  { provenance https://github.com/benheise/torproxy-hardened refs/heads/main github-hosted; provenance $p; } | attest "$digest" slsaprovenance1
  run; expect 1 "it names another repository, ref or runner"
done

start "a missing VEX is a warning"; rm "$T/${ARM#sha256:}/openvex"; mkdir "$T/out"; echo old > "$T/out/vex-arm64.openvex.json"; run; expect 0 "no verifiable VEX" "all checks passed"
claim "and a file from an earlier run does not stand in for it" test ! -e "$T/out/vex-arm64.openvex.json"

start "of several vulnerability reports, the latest scan counts"
{ at 2026-12-20T00:00:00Z; at 2026-12-22T00:00:00Z; at 2026-12-18T00:00:00Z; } | attest "$ARM" vuln; run; expect 0 "scanned 2026-12-22"
claim "and all scan times are listed, oldest first" test "$(cut -c1-10 "$T/out/scans-arm64.txt" | paste -sd' ')" = "2026-12-18 2026-12-20 2026-12-22"

start "one platform image is not enough"; jq -n '{schemaVersion: 2, config: {}}' > "$T/index.json"; run "$img:latest"; expect 1 "not a multi-platform index"
start "an index with an odd entry is refused"; index "$AMD" "$ARM" | jq '.manifests[1].platform.architecture = "../x"' > "$T/index.json"; run "$img:latest"; expect 1 "unexpected entry in the index"
start "a registry that does not answer is reported"; touch "$T/no-registry"; run; expect 1 "503 Service Unavailable" "could not resolve"

start "another repository and ref can be named"; sed -i 's|benheise/torproxy-hardened|x/y|; s|heads/main|heads/dev|' "$T/signer"
provenance https://github.com/x/y refs/heads/dev github-hosted | attest "$digest" slsaprovenance1
run GITHUB_REPOSITORY=x/y WORKFLOW_REF=refs/heads/dev; expect 0 "all checks passed"
start "key mode uses the key and has no provenance"; echo "--key cosign.pub --insecure-ignore-tlog=true" > "$T/signer"
run COSIGN_KEY=cosign.pub COSIGN_IGNORE_TLOG=1; expect 0 "skip  build provenance" "transparency log not checked" "all checks passed"

if (( failed )); then echo "test-verify-image.sh: $failed failed"; exit 1; fi
echo "test-verify-image.sh: all passed"
