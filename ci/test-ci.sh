#!/usr/bin/env bash
# Test the scripts behind the workflows (the vulnerability gate, publishing, the
# base images, version bumps, alerts) with stand-ins for the registry, GitHub
# and the services they ask. No daemon and no network.
#
#   ci/test-ci.sh [GROUP...]      all groups (see the end), or only these
#
# Needs git and jq.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
top=$(mktemp -d)
trap 'rm -rf "$top"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null   # not whatever this user has set

failed=0 name=""
start() { name=$1 T=$(mktemp -d "$top/XXXXXX"); export T; mkdir "$T/bin"; }   # NAME: a new case in its own folder $T
stub() { printf '#!/usr/bin/env bash\n%s\n' "$2" > "$T/bin/$1"; chmod +x "$T/bin/$1"; }   # COMMAND BODY
run() { rc=0; out=$(PATH="$T/bin:$PATH" "$@" 2>&1 </dev/null) || rc=$?; }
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
  if "$@"; then echo "ok      $what"; else failed=$((failed + 1)); echo "FAIL    $what ($name)"; fi
}
is() { [[ "$1" == "$2" ]] || { echo "        '$1' is not '$2'"; return 1; }; }
# $T/caches: the folder for Sigstore's keys (TUF_ROOT) and the image of each cosign call.
# Two at the same time can't share one, so no folder is for two images, nor the default.
own_caches() { is "$(grep -c '^shared ' "$T/caches") $(sort -u "$T/caches" | cut -d' ' -f1 | uniq -d)" "0 "; }
D() { printf "sha256:%s" "$(printf "$1%.0s" {1..64})"; }   # a digest made of one character

# --- the vulnerability gate
scan() { # FOLDER FINDING...: what ci/scan.sh writes; a finding is TOOL:ID:SEVERITY:PACKAGE:FIX[:ALIAS]
  local dir=$T/$1 finding tool id severity package fix alias t=[] g=[]; shift
  mkdir -p "$dir"
  for finding in "$@"; do
    IFS=: read -r tool id severity package fix alias <<<"$finding"
    set -- --arg id "$id" --arg s "$severity" --arg p "$package" --arg f "$fix" --arg a "$alias"
    case $tool in
      trivy) t=$(jq -c "$@" '. + [{VulnerabilityID: $id, Severity: $s, PkgName: $p, InstalledVersion: "1", FixedVersion: $f}]' <<<"$t") ;;
      grype) g=$(jq -c "$@" '. + [{vulnerability: {id: $id, severity: $s, fix: {versions: [$f], state: (if $f == "" then "not-fixed" else "fixed" end)}},
               relatedVulnerabilities: [$a | select(. != "") | {id: .}], artifact: {name: $p, version: "1"}}]' <<<"$g") ;;
    esac
  done
  jq -n --argjson v "$t" '{SchemaVersion: 2, Results: [{Class: "os-pkgs", Type: "wolfi", Vulnerabilities: $v}]}' > "$dir/trivy.json"
  jq -n --argjson m "$g" '{distro: {name: "wolfi"}, matches: $m}' > "$dir/grype.json"
}
gate() { : >> "$T/allow"; run env "$@" ci/gate.sh "$T/new" "$T/allow"; }   # [VAR=VALUE...]
result() { is "$(cat "$T/new/gate.txt" 2>/dev/null || echo none)" "$1"; }
gates() {
  local day report; day=$(date -u -d tomorrow +%F)
  start "gate: nothing found"; scan new; gate; expect 0 "gate: PASS"; claim "result" result pass
  start "gate: a fixable CRITICAL from Trivy"; scan new trivy:CVE-1:CRITICAL:glibc:2; gate; expect 1 "| trivy | CVE-1 | CRITICAL | glibc | 1 | 2 |"; claim "result" result fail
  start "gate: a fixable High from Grype"; scan new grype:GHSA-1:High:rsa:2; gate; expect 1 "| grype | GHSA-1 | HIGH | rsa | 1 | 2 |"
  start "gate: a fixable Critical from Grype"; scan new grype:GHSA-1:Critical:rsa:2; gate; expect 1 "| grype | GHSA-1 | CRITICAL | rsa | 1 | 2 |"
  start "gate: HIGH without a fix, MEDIUM with one"; scan new trivy:CVE-1:HIGH:glibc: trivy:CVE-2:MEDIUM:glibc:2 grype:GHSA-1:High:rsa: grype:GHSA-2:Medium:rsa:2; gate; expect 0 "gate: PASS"
  start "gate: fixable but not rated"; scan new trivy:CVE-1:UNKNOWN:glibc:2 grype:GO-1::stdlib:2 grype:GO-2:Unknown:stdlib:2; gate; expect 0 "Fixable, not yet rated" "CVE-1" "GO-1" "GO-2"
  claim "counted" is "$(cat "$T/new/unrated.txt")" 3

  # A report that is not complete is no pass, and no reason to compare either.
  start "gate: Trivy's report is cut short"; scan new trivy:CVE-1:CRITICAL:glibc:2; truncate -s -9 "$T/new/trivy.json"; echo pass > "$T/new/gate.txt"; gate; expect 2 "trivy.json is missing or not a complete Trivy report"; claim "no result" result none
  for report in "" '{"SchemaVersion":2,"Results":null}' '{"SchemaVersion":2,"Results":[]}' '{"SchemaVersion":3,"Results":[{}]}'; do
    start "gate: Trivy's report is ${report:-empty}"; scan new; echo "$report" > "$T/new/trivy.json"; gate; expect 2 "trivy.json is missing or not a complete"
  done
  for report in "" '{}' '{"distro":{"name":"wolfi"},"matches":null}' '{"distro":{"name":""},"matches":[]}'; do
    start "gate: Grype's report is ${report:-empty}"; scan new; echo "$report" > "$T/new/grype.json"; gate; expect 2 "grype.json is missing or not a complete"
  done
  start "gate: a finding that can't be read"; scan new; echo '{"SchemaVersion":2,"Results":[{"Vulnerabilities":["CVE-1"]}]}' > "$T/new/trivy.json"; gate; claim "stops" test "$rc" -gt 1; claim "no result" result none
  start "gate: a missing report"; scan new; rm "$T/new/grype.json"; gate; expect 2 "grype.json is missing or not a complete"
  start "gate: the published image's report is cut short"; scan new trivy:CVE-1:HIGH:glibc:2; scan old; truncate -s 0 "$T/old/grype.json"; gate BASELINE="$T/old"; expect 2 "old/grype.json is missing or not a complete"

  start "gate: a waiver"; scan new trivy:CVE-1:HIGH:glibc:2; echo "CVE-1 $day not reachable" > "$T/allow"; gate; expect 0 "allowlisted as CVE-1 until $day"
  start "gate: a waiver for Grype's name of Trivy's finding"; scan new trivy:CVE-1:HIGH:rsa:2 grype:GHSA-1:High:rsa:2:CVE-1; echo "GHSA-1 $day not reachable" > "$T/allow"; gate; expect 0 "allowlisted as GHSA-1"
  start "gate: a waiver on a last line without a newline"; scan new trivy:CVE-1:HIGH:glibc:2; printf '# waivers\nCVE-1 %s not reachable' "$day" > "$T/allow"; gate; expect 0 "allowlisted as CVE-1"
  start "gate: an expired waiver"; scan new trivy:CVE-1:HIGH:glibc:2; echo "CVE-1 2026-01-01 not reachable" > "$T/allow"; gate; expect 1 "Expired allowlist entries (no longer applied): CVE-1"
  start "gate: a waiver without a date"; scan new trivy:CVE-1:HIGH:glibc:2; echo "CVE-1 never not reachable" > "$T/allow"; gate; expect 1 "ignoring malformed allowlist line for CVE-1"
  start "gate: a waiver without a reason"; scan new trivy:CVE-1:HIGH:glibc:2; echo "CVE-1 $day" > "$T/allow"; gate; expect 1 "ignoring malformed allowlist line for CVE-1"

  start "gate: the published image has it too"; scan new trivy:CVE-1:HIGH:glibc:2; scan old trivy:CVE-1:HIGH:glibc:2; gate BASELINE="$T/old"; expect 0 "PASS (no regression"; claim "result" result pass-no-regression
  start "gate: the published image has it under another name"; scan new grype:GHSA-1:High:rsa:2:CVE-1; scan old trivy:CVE-1:HIGH:rsa:2; gate BASELINE="$T/old"; expect 0 "PASS (no regression"
  start "gate: the published image has it in another package"; scan new trivy:CVE-1:HIGH:glibc:2 trivy:CVE-1:HIGH:rsa:2; scan old trivy:CVE-1:HIGH:rsa:2; gate BASELINE="$T/old"; expect 1 "Blocking findings"
  start "gate: a finding that the published image does not have"; scan new trivy:CVE-1:HIGH:glibc:2 trivy:CVE-2:HIGH:glibc:2; scan old trivy:CVE-1:HIGH:glibc:2; gate BASELINE="$T/old"; expect 1 "Blocking findings"
}

# --- publishing
# A registry: $T/tags/TAG holds a digest, and $T/blobs/DIGEST what is sent for it
# (or, when somebody asks for the digest itself, what $T/instead-DIGEST names).
# $T/stale-TAG is an old answer: the first one, when somebody asks for that tag.
# The stand-in for verify-image.sh takes an index as ours if $T/signed has its
# digest, and $T/scanned holds when an image was scanned last. The clone has the
# commits 1, 2 and 3, and 4 on another branch; there is no commit 5.
arti=arti-$(sed -n 's/^ARG ARTI_VERSION=//p' Dockerfile)
make_clone() {
  local git=(git -C "$top/clone" -c user.name=t -c user.email=t@example.invalid) i
  mkdir -p "$top/clone/scripts"; cp -R ci vex Dockerfile "$top/clone/"
  cat > "$top/clone/scripts/verify-image.sh" <<'STUB'
#!/usr/bin/env bash
digest=${1#*@}; echo "verify $digest" >> "$T/calls"; echo "${TUF_ROOT:-shared} $digest" >> "$T/caches"
[[ -e "$T/signed/$digest" ]] || { echo "verify-image.sh: 1 check(s) failed"; exit 1; }
mkdir -p "$2"
jq -r '.manifests[] | "\(.platform.architecture) \(.digest)"' "$T/blobs/$digest" | while read -r arch image; do
  jq -n --arg t "$(cat "$T/scanned/$image")" '{metadata: {scanFinishedOn: $t}}' > "$2/vuln-$arch.json"
done
STUB
  chmod +x "$top/clone/scripts/verify-image.sh"
  "${git[@]}" init -q -b main; "${git[@]}" add .
  for i in 1 2 3; do "${git[@]}" commit -q --allow-empty -m "$i"; commit[i]=$("${git[@]}" rev-parse HEAD); done
  "${git[@]}" checkout -q -b other "${commit[1]}"; "${git[@]}" commit -q --allow-empty -m 4; commit[4]=$("${git[@]}" rev-parse HEAD); "${git[@]}" checkout -q main
  commit[5]=$(D f | cut -c8-47)
}
start_publish() {
  start "publish: $1"
  mkdir -p "$T"/{tags,blobs,signed,scanned}; cp -R "$top/clone" "$T/repo"
  stub docker '
echo "$*" >> "$T/calls"
[[ "$1 $2" == "buildx imagetools" ]] || { echo "stub docker: unexpected: $*" >&2; exit 99; }
[[ ! -e "$T/no-registry" ]] || { echo "ERROR: failed to do request: connection refused" >&2; exit 1; }
case $3 in
  inspect)
    ref=$4; key=${ref##*[:@]}
    if [[ "$ref" == *@* ]]; then digest=$(cat "$T/instead-sha256:$key" 2>/dev/null || echo "sha256:$key"); elif [[ -e "$T/stale-$key" ]]; then digest=$(cat "$T/stale-$key"); rm "$T/stale-$key"; else digest=$(cat "$T/tags/$key" 2>/dev/null) || { echo "ERROR: $ref: not found" >&2; exit 1; }; fi
    [[ -e "$T/blobs/$digest" ]] || { echo "ERROR: httpReadSeeker: failed open: content at https://registry/v2/torproxy/manifests/$digest not found: not found" >&2; exit 1; }
    if [[ "$5" == --raw ]]; then cat "$T/blobs/$digest"
    elif [[ -e "$T/gone" ]]; then echo "ERROR: failed to copy: content of a platform image not found: not found" >&2; exit 1   # it reads them all
    else echo "{\"digest\":\"$digest\"}"; fi ;;
  create)
    shift 3; tags=() notes={} images=()
    while (( $# )); do
      case $1 in
        --tag) tags+=("${2##*:}"); shift ;;
        --annotation) notes=$(jq -c --arg k "${2%%=*}" --arg v "${2#*=}" ". + {(\$k | ltrimstr(\"index:\")): \$v}" <<<"$notes"); shift ;;
        *) images+=("${1#*@}") ;;
      esac; shift
    done
    (( ${#tags[@]} )) || { echo "ERROR: can'"'"'t push with no tags specified, please set --tag or --dry-run" >&2; exit 1; }
    digest=${images[0]}
    if [[ "$notes" != {} ]]; then
      [[ ! -e "$T/other-image" ]] || images[1]=$(cat "$T/other-image")
      printf "%s\n" "${images[@]}" | jq -Rn --argjson a "$notes" "{annotations: \$a, manifests: [inputs | {digest: .}]}" > "$T/index"
      digest=sha256:$(sha256sum "$T/index" | cut -d" " -f1); mv "$T/index" "$T/blobs/$digest"
    fi
    for t in "${tags[@]}"; do [[ -e "$T/stuck-$t" ]] || echo "$digest" > "$T/tags/$t"; done ;;
esac'
  stub cosign 'echo "cosign $*" >> "$T/calls"; echo "${TUF_ROOT:-shared} ${*: -1}" >> "$T/caches"; [[ "$*" != *"$(cat "$T/no-attest" 2>/dev/null || echo nothing)"* ]] || { echo "Error: signing failed" >&2; exit 1; }'
}
digest_for() { printf 'sha256:%s' "$(sha256sum <<<"$1" | cut -d' ' -f1)"; }
image() { # NAME COMMIT DAY [ARM64]: a signed index, its digest in the variable NAME. Its images were scanned on that day; ARM64 is another day, or "=NAME" to have the arm64 image of that index
  local arm64=${4:-$3} of=$1 amd arm digest
  [[ "$arm64" != =* ]] || of=${arm64#=} arm64=$3
  amd=$(digest_for "$1 amd64") arm=$(digest_for "$of arm64")
  echo "2026-12-${3}T05:40:00.123456789Z" > "$T/scanned/$amd"; echo "2026-12-${arm64}T05:45:00Z" > "$T/scanned/$arm"
  jq -n --arg c "${commit[$2]}" --arg a "$amd" --arg b "$arm" '{annotations: {"org.opencontainers.image.revision": $c},
    manifests: [{digest: $a, platform: {architecture: "amd64"}}, {digest: $b, platform: {architecture: "arm64"}}]}' > "$T/index"
  digest=sha256:$(sha256sum "$T/index" | cut -d' ' -f1)
  mv "$T/index" "$T/blobs/$digest"; touch "$T/signed/$digest"
  printf -v "$1" %s "$digest"
}
scanned() { # the scans and pushed images of this run
  local a
  for a in amd64 arm64; do mkdir -p "$T/scans/scan-default-$a"; echo "$a" > "$T/scans/scan-default-$a/platform"; digest_for "$a" > "$T/scans/scan-default-$a/digest"; done
}
publish() { # [VAR=VALUE...] COMMAND [DIGEST]
  local env=(); while [[ "$1" == *=* ]]; do env+=("$1"); shift; done
  run env -u GITHUB_OUTPUT -u ALLOW_ROLLBACK IMAGE=registry/torproxy SHA="${commit[3]}" SOURCE=https://example.invalid SCANS="$T/scans" VERIFIED_DIR="$T/verified" "${env[@]}" "$T/repo/ci/publish.sh" "$@"
}
tag() { is "$(cat "$T/tags/$1" 2>/dev/null || echo none)" "$2"; }
tags() { is "$(ls "$T/tags" | paste -sd' ')" "$*"; }
publishing() {
  local new sha=sha-${commit[3]:0:12} today; today=$(date -u +%F)
  start_publish "the index names both images and the commit"; scanned; publish index; expect 0 "digest=sha256:"
  claim "its content" is "$(jq -c '[.annotations["org.opencontainers.image.revision"], .manifests[].digest]' "$T/blobs/$(cat "$T/tags/$sha")")" "[\"${commit[3]}\",\"$(digest_for amd64)\",\"$(digest_for arm64)\"]"
  claim "its only tag" tags "$sha"
  start_publish "the bridges index has a tag of its own"; scanned; publish VARIANT=bridges index; expect 0 "digest=sha256:"; claim "its only tag" tags "$sha-bridges"
  start_publish "no index without the digest of one image"; scanned; rm "$T/scans/scan-default-arm64/digest"; publish index; expect 1 "scan-default-arm64 has no platform digest"; claim "no tag" tags
  start_publish "no index for one platform"; scanned; rm -r "$T/scans/scan-default-arm64"; publish index; expect 1 "need one image for amd64 and one for arm64, not: amd64"
  start_publish "an index with an image that was not scanned"; scanned; digest_for other > "$T/other-image"; publish index; expect 1 "index manifests differ from the scanned digests"

  start_publish "signs the index and its images, and attests three documents for each"; scanned; publish sign "$(D a)"; expect 0 ""
  claim "exactly these" is "$(grep '^cosign' "$T/calls" | sed "s#$T/scans/scan-default-##" | sort)" "$(
    for a in amd64 arm64; do for d in openvex:vex.openvex spdxjson:sbom.spdx vuln:trivy.cosign-vuln; do echo "cosign attest --yes --type ${d%:*} --predicate $a/${d#*:}.json registry/torproxy@$(digest_for $a)"; done; done | sort
    echo "cosign sign --yes --recursive registry/torproxy@$(D a)")"
  claim "with a cache for each platform" own_caches
  claim "the VEX is about the image and the index" is "$(jq -r '.statements[0].products[]."@id" | capture("@(?<d>[^?]*)").d' "$T/scans/scan-default-arm64/vex.openvex.json" | xargs)" "$(digest_for arm64) $(D a)"
  start_publish "an attestation that fails"; scanned; echo vuln > "$T/no-attest"; publish sign "$(D a)"; expect 1 "not every attestation was made"

  start_publish "promote moves the versioned tags"; image new 3 20; publish promote "$new"; expect 0 "tags=$arti $today $sha"
  claim "these" tags "$today" "$arti" "$sha"; claim "to the image" is "$(sort -u "$T"/tags/*)" "$new"
  claim "and leaves the verified documents" test -s "$T/verified/vuln-arm64.json"
  start_publish "promote for bridges"; image new 3 20; publish VARIANT=bridges promote "$new"; expect 0 "tags=bridges-$arti"; claim "these" tags "bridges-$today" "bridges-$arti" "$sha-bridges"
  start_publish "release moves one tag"; image new 3 20; publish release "$new"; expect 0 "tags=latest"; claim "this" tags latest; claim "with a cache of its own" own_caches
  start_publish "release for bridges"; image new 3 20; publish VARIANT=bridges release "$new"; expect 0 "tags=bridges"; claim "this" tags bridges
}
# When a tag is there already: the same rules for both commands.
moving() { # promote|release
  local cmd=$1 t=latest day="" kept=3 unsure=1 how="::error::publish.sh" old new current
  [[ $cmd == release ]] || t=$arti day=$(date -u +%F) kept=0 unsure=0 how="::warning::not moving registry/torproxy:$arti"
  case_of() { start_publish "$cmd: $1"; }
  now() { tee "$T/tags/$t" ${day:+"$T/tags/$day"} <<<"$1" >/dev/null; }   # the tags of this command point at DIGEST
  at() { is "$(cat "$T/tags/$t" ${day:+"$T/tags/$day"} | sort -u)" "$1"; }
  case_of "a later commit"; image current 1 19; image new 3 20; now "$current"; publish "$cmd" "$new"; expect 0 "$t -> $new"; claim "the tag" at "$new"
  claim "needs only the new image verified" is "$(grep '^verify' "$T/calls")" "verify $new"
  case_of "an earlier commit that was built again"; image current 3 20; image old 1 23; now "$current"; publish "$cmd" "$old"; expect $kept "points at a build of a later commit"; claim "the tag" at "$current"
  publish ALLOW_ROLLBACK=0 "$cmd" "$old"; name+=", ALLOW_ROLLBACK=0"; expect $kept "points at a build of a later commit"; claim "the tag" at "$current"
  publish ALLOW_ROLLBACK=1 "$cmd" "$old"; name+=", then 1"; expect 0 "::warning::ALLOW_ROLLBACK is 1" "$t -> $old"; claim "the tag" at "$old"
  case_of "a later build of the same commit"; image current 3 20; image new 3 21; now "$current"; publish "$cmd" "$new"; expect 0 "$t -> $new"; claim "the tag" at "$new"
  case_of "one with the same arm64 image, scanned again"; image current 3 20; image new 3 21 =current; now "$current"; publish "$cmd" "$new"; expect 0 "$t -> $new"; claim "the tag" at "$new"
  case_of "an earlier build of the same commit"; image current 3 21; image old 3 20; now "$current"; publish "$cmd" "$old"; expect $kept "a later build of the same commit ($current: arm64 scanned 2026-12-21T05:45:00Z, here 2026-12-20T05:45:00Z)"; claim "the tag" at "$current"
  case_of "the same, while the registry has lost a platform image of the current one"; image current 3 21; image old 3 20; touch "$T/gone"; now "$current"; publish "$cmd" "$old"; expect $kept "a later build of the same commit"; claim "the tag" at "$current"
  case_of "one that was scanned at the same time"; image current 3 20; image new 3 20; now "$current"; publish "$cmd" "$new"; expect $kept "a later build"; claim "the tag" at "$current"
  case_of "one that is later for amd64 only"; image current 3 20; image new 3 21 19; now "$current"; publish "$cmd" "$new"; expect $kept "a later build"; claim "the tag" at "$current"
  case_of "one that is later for arm64 only"; image current 3 20; image new 3 19 21; now "$current"; publish "$cmd" "$new"; expect $kept "a later build"; claim "the tag" at "$current"
  case_of "another index of the same images"; image current 3 20; jq -c . "$T/blobs/$current" > "$T/index"; new=sha256:$(sha256sum "$T/index" | cut -d' ' -f1); mv "$T/index" "$T/blobs/$new"; touch "$T/signed/$new"
  now "$current"; publish "$cmd" "$new"; expect $kept "it points at the same images ($current)"; claim "the tag" at "$current"
  case_of "the same image again"; image new 3 20; now "$new"; publish "$cmd" "$new"; expect 0 "$t -> $new"
  claim "writes nothing to the tag" is "$(grep -cF -- "--tag registry/torproxy:$t " "$T/calls")" 0
  case_of "the registry says so, but the tag has moved on"; image current 3 21; image old 3 20; now "$current"; echo "$old" > "$T/stale-$t"; publish "$cmd" "$old"; expect 1 "$t resolves to $current, not the signed digest $old"; claim "the tag" at "$current"

  # If the order can't be told, it is an error. So it is when the image that would stay isn't ours, but for a versioned tag that is a warning.
  case_of "an image that can't be verified"; image current 1 19; image new 3 20; rm "$T/signed/$new"; now "$current"; publish "$cmd" "$new"; expect 1 "check(s) failed"; claim "the tag" at "$current"
  case_of "the current one can't be verified (same commit)"; image current 3 20; image new 3 21; rm "$T/signed/$current"; now "$current"; publish "$cmd" "$new"; expect "$unsure" "$how: could not verify $current, which registry/torproxy:$t points at (ALLOW_ROLLBACK=1 moves the tag"; claim "the tag" at "$current"
  publish ALLOW_ROLLBACK=1 "$cmd" "$new"; name+=", ALLOW_ROLLBACK=1"; expect 0 "$t -> $new"; claim "the tag" at "$new"
  case_of "the current one can't be verified (later commit)"; image current 3 20; image old 1 21; rm "$T/signed/$current"; now "$current"; publish "$cmd" "$old"; expect "$unsure" "could not verify $current"; claim "the tag" at "$current"
  case_of "the current one names no commit of this clone"; image current 5 20; image new 3 21; now "$current"; publish "$cmd" "$new"; expect 1 "'${commit[5]}' is not a commit in this clone"; claim "the tag" at "$current"
  case_of "the current one is from another branch"; image current 4 20; image new 3 21; now "$current"; publish "$cmd" "$new"; expect 1 "neither of their commits ${commit[4]} and ${commit[3]} follows from the other"; claim "the tag" at "$current"
  case_of "the registry does not say where the tag points"; image current 3 20; image new 3 21; now "$current"; touch "$T/no-registry"; publish "$cmd" "$new"; expect 1 "could not read where registry/torproxy:$t points" "connection refused"
  case_of "the registry knows the tag, but not its index"; image current 3 21; image old 3 20; now "$current"; rm "$T/blobs/$current"; publish "$cmd" "$old"; expect 1 "could not read where registry/torproxy:$t points"; claim "the tag" at "$current"
  publish ALLOW_ROLLBACK=1 "$cmd" "$old"; name+=", ALLOW_ROLLBACK=1"; expect 0 "$t -> $old"; claim "the tag" at "$old"
  case_of "the registry answers with another index"; image current 3 21; image new 3 20; image old 1 19; now "$current"; echo "$old" > "$T/instead-$current"; publish "$cmd" "$new"; expect 1 "with something else"; claim "the tag" at "$current"
  case_of "the registry does not move the tag"; image current 1 19; image new 3 20; now "$current"; touch "$T/stuck-$t"; publish "$cmd" "$new"; expect 1 "$t resolves to $current, not the signed digest $new"
  case_of "the registry does not move the last tag"; image current 1 19; image new 3 20; now "$current"; touch "$T/stuck-${day:-$t}"; publish "$cmd" "$new"; expect 1 "${day:-$t} resolves to $current, not the signed digest $new"
}
promoting() { moving promote; }
releasing() { moving release; }

# --- the base images
start_bases() {
  start "bases: $1"
  mkdir "$T/ci"; cp ci/resolve-bases.sh "$T/ci/"; cp Dockerfile "$T/"
  # Built today, but $T/old-<image> holds the age of its arm64 image in days.
  stub docker '
name=${4#cgr.dev/chainguard/}; name=${name%%[:@]*}
case ${*: -1} in
  *Manifest*) echo "{\"digest\":\"sha256:$(printf "%s" "$name" | sha256sum | cut -d" " -f1)\"}" ;;
  *) jq -n --arg a "$(date -u +%FT%TZ)" --arg b "$(date -u -d "$(cat "$T/old-$name" 2>/dev/null || echo 0) days ago" +%FT%TZ)" "{\"linux/amd64\": {created: \$a}, \"linux/arm64\": {created: \$b}}" ;;
esac'
  stub cosign '
echo "${TUF_ROOT:-shared} ${*: -1}" >> "$T/caches"
[[ " $* " == *" --certificate-identity https://github.com/chainguard-images/images/.github/workflows/release.yaml@refs/heads/main --certificate-oidc-issuer https://token.actions.githubusercontent.com "* ]] \
  || { echo "stub cosign: any signer would do: $*" >&2; exit 99; }
ref=${*: -1}; repo=${ref%@*}
[[ ! -e "$T/silent-${repo##*/}" ]] || exit 0
[[ ! -e "$T/unsigned-${repo##*/}" ]] || { echo "Error: no signatures found" >&2; exit 1; }
jq -n --arg r "$(cat "$T/signed-as-${repo##*/}" 2>/dev/null || echo "$repo")" --arg d "$(cat "$T/signed-digest-${repo##*/}" 2>/dev/null || echo "${ref#*@}")" "[{critical: {identity: {\"docker-reference\": \$r}, image: {\"docker-manifest-digest\": \$d}}}]"'
}
bases() { rc=0; out=$(PATH="$T/bin:$PATH" "$T/ci/resolve-bases.sh" 2>"$T/err") || rc=$?; }   # out: only standard output
base_images() {
  start_bases "four build arguments"; bases; expect 0 "RUNTIME_BASE=cgr.dev/chainguard/glibc-dynamic@sha256:"
  claim "with a cache for each cosign" own_caches
  claim "in the order of the Dockerfile" is "$(cut -d= -f1 <<<"$out" | xargs)" "RUST_IMAGE GO_IMAGE WOLFI_BASE RUNTIME_BASE"
  start_bases "one old platform image"; echo 20 > "$T/old-go"; bases; expect 0 "RUST_IMAGE="
  claim "warns" grep -q "::warning::cgr.dev/chainguard/go:latest is 20 days old" "$T/err"
  claim "but not among the build arguments" is "$(wc -l <<<"$out")" 4
  start_bases "one platform image that is too old"; echo 70 > "$T/old-wolfi-base"; bases; expect 1 ""; claim "says so" grep -q "was built 70 days ago (limit 60)" "$T/err"; claim "no build arguments" is "$out" ""
  start_bases "one without a signature"; touch "$T/unsigned-rust"; bases; expect 1 ""; claim "says so" grep -q "signature verification failed for cgr.dev/chainguard/rust@" "$T/err"; claim "no build arguments" is "$out" ""
  start_bases "one about whose signature cosign says nothing"; touch "$T/silent-rust"; bases; expect 1 ""; claim "says so" grep -q "signed by Chainguard, but not as cgr.dev/chainguard/rust" "$T/err"
  start_bases "one signed as another image"; echo cgr.dev/chainguard/nginx > "$T/signed-as-glibc-dynamic"; bases; expect 1 ""; claim "says so" grep -q "signed by Chainguard, but not as cgr.dev/chainguard/glibc-dynamic" "$T/err"
  start_bases "one with a signature for another digest"; D a > "$T/signed-digest-go"; bases; expect 1 ""; claim "says so" grep -q "signed by Chainguard, but not as cgr.dev/chainguard/go" "$T/err"
}

# --- version bumps
start_bump() { # NAME: the pins are Arti 2.9.0 and lyrebird 0.10.2, and nothing newer is out
  start "bump: $1"
  mkdir -p "$T/scripts" "$T/.github"; cp scripts/bump-versions.sh "$T/scripts/"; cp -R ci "$T/"; cp -R .github/workflows "$T/.github/"
  sed -e 's/^ARG ARTI_VERSION=.*/ARG ARTI_VERSION=2.9.0/' -e 's/^ARG LYREBIRD_VERSION=.*/ARG LYREBIRD_VERSION=0.10.2/' Dockerfile > "$T/Dockerfile"
  cp "$T/Dockerfile" "$T/before"
  arti 2.8.0 2.9.0; lyrebird 0.10.2 lyrebird-0.8.1; echo 1.33.1 > "$T/zizmor"
  stub curl '
url=${*: -1}
if [[ -e "$T/instead" ]]; then read -r what answer < "$T/instead"; [[ "$url" != *"$what" ]] || { echo "$answer"; exit; }; fi
case $url in
  https://index.crates.io/ar/ti/arti) cat "$T/arti" ;;
  https://gitlab.torproject.org/*/tags*) cat "$T/tags" ;;
  *"$(cat "$T/no-answer" 2>/dev/null || echo nothing)"*) echo "curl: (22) The requested URL returned error: 502" >&2; exit 22 ;;
  https://proxy.golang.org/*.info) commit=${url##*/}; echo "{\"Version\":\"v0.0.0-20261224000000-${commit%.info}\"}" ;;
  https://proxy.golang.org/*) echo "{\"Version\":\"v1.2.3\"}" ;;
  https://pypi.org/*) jq -Rn "{info: {version: input}}" < "$T/zizmor" ;;
esac'
  stub git '[[ ! -e "$T/no-git" ]] || { echo "fatal: unable to access" >&2; exit 128; }
printf "0\trefs/tags/v9.9.9\n0\trefs/tags/v9.10.0\n0\trefs/tags/v10.0.0-rc.1\n"'
}
arti() { # VERSION[!]...: crates.io, in the order of publication; ! marks a yanked one
  local v; for v in "$@"; do jq -nc --arg v "${v%!}" --argjson y "$([[ $v == *! ]] && echo true || echo false)" '{name: "arti", vers: $v, yanked: $y, rust_version: "1.92"}'; done > "$T/arti"
}
lyrebird() { local t; for t in "$@"; do jq -n --arg t "$t" --arg c "$(commit_of "$t")" '{name: $t, commit: {id: $c}}'; done | jq -s . > "$T/tags"; }   # TAG..., newest first
commit_of() { sha256sum <<<"$1" | cut -c1-40; }
bump() { run env RETRY_DELAY=0 "$T/scripts/bump-versions.sh" --apply; }
pinned() { is "$(sed -n "s/^ARG $1=//p" "$T/Dockerfile")" "$2"; }
bumps() {
  local what url answer
  start_bump "nothing new"; lyrebird 0.10.2; bump; expect 0 "2.9.0 (MSRV 1.92)"; claim "Arti" pinned ARTI_VERSION 2.9.0
  start_bump "new releases"; arti 2.8.0 2.9.0 2.10.0; lyrebird 0.11.0 0.10.2; bump; expect 0 "updated Dockerfile"; claim "Arti" pinned ARTI_VERSION 2.10.0; claim "lyrebird" pinned LYREBIRD_VERSION 0.11.0
  start_bump "a fix for an older series comes last"; arti 2.8.0 2.9.0 2.8.5; lyrebird 0.9.1 0.10.2; bump; expect 0 "updated Dockerfile"; claim "Arti" pinned ARTI_VERSION 2.9.0; claim "lyrebird" pinned LYREBIRD_VERSION 0.10.2
  claim "its commit" pinned LYREBIRD_MODULE_VERSION "v0.0.0-20261224000000-$(commit_of 0.10.2 | cut -c1-12)"
  start_bump "release candidates and yanked releases"; arti 2.9.0 2.10.0 2.11.0! 2.12.0-rc.1; bump; expect 0 "updated Dockerfile"; claim "Arti" pinned ARTI_VERSION 2.10.0
  start_bump "a list without the pinned release"; arti 1.0.0 3.0.0; bump; expect 1 "the list of releases for ARTI_VERSION lacks the pinned 2.9.0"; claim "nothing written" cmp "$T/Dockerfile" "$T/before"
  start_bump "crates.io answers with something else"; echo '<html>' > "$T/arti"; bump; claim "stops" test "$rc" != 0; claim "nothing written" cmp "$T/Dockerfile" "$T/before"
  start_bump "tools that are behind"; bump; expect 0 "9.10.0  <- update available"
  start_bump "listed dependencies are raised, never lowered"; sed -i 's|^ARG LYREBIRD_DEP_BUMPS=.*|ARG LYREBIRD_DEP_BUMPS="golang.org/x/net@v1.2.2 github.com/pion/dtls/v3@v3.1.14"|' "$T/Dockerfile"; bump; expect 0 "updated Dockerfile"
  claim "both" pinned LYREBIRD_DEP_BUMPS '"github.com/pion/dtls/v3@v3.1.14 golang.org/x/net@v1.2.3"'
  while read -r what url answer; do   # an answer that is not what it should be
    start_bump "$url answers $answer"; sed -i 's|^ARG LYREBIRD_DEP_BUMPS=.*|ARG LYREBIRD_DEP_BUMPS="golang.org/x/net@v1.2.2"|' "$T/Dockerfile"; cp "$T/Dockerfile" "$T/before"
    echo "$url $answer" > "$T/instead"; bump; expect 1 "refusing $what='"; claim "nothing written" cmp "$T/Dockerfile" "$T/before"
  done <<'EOT'
arti-msrv /arti {"name":"arti","vers":"2.9.0","yanked":false,"rust_version":"1.92; reboot"}
lyrebird-commit per_page=100 [{"name":"0.10.2","commit":{"id":"main; reboot"}}]
lyrebird-commit per_page=100 [{"name":"0.10.2","commit":{"id":"0123456789ab"}}]
LYREBIRD_MODULE_VERSION .info {"Version":"v0.0.0-20261224000000-0123456789ab"}
golang.org/x/net /x/net/@latest {"Version":"v1.3.0-rc.1"}
EOT
  start_bump "tools that can't be looked up"; touch "$T/no-git"; echo '1.0; rm -rf' > "$T/zizmor"; echo x/vuln/@latest > "$T/no-answer"; arti 2.9.0 2.10.0; bump; expect 0 "updated Dockerfile"; claim "Arti" pinned ARTI_VERSION 2.10.0
  claim "are marked" is "$(grep -c 'lookup failed' <<<"$out")" "$(grep -cE '^(trivy|grype|syft|hadolint|actionlint|buildkit|distribution|zizmor|govulncheck) ' <<<"$out")"
  claim "every pin was found" is "$(grep -cE '^[a-z]+ +\?' <<<"$out")" 0
  start_bump "a pin that is not where it was"; sed -i 's/trivy:/trivy-/' "$T/ci/scan.sh"; bump; expect 0 ""; claim "is marked" grep -qE '^trivy +\? .*lookup failed' <<<"$out"
}

# --- GitHub: issues, pull requests, settings
# gh: "api" answers from $T/<path with _ for />.json, and everything that would
# change something goes to $T/done.
start_github() {
  start "$1"
  export GH_REPO=owner/repo RUN_URL=https://run RUN_ID=1 BASE_SHA=base SERVER=https://github.com
  stub gh '
[[ "$1" == api ]] || { echo "$*" >> "$T/done"; [[ "$1 $2" != "pr create" || ! -e "$T/no-pr" ]]; exit; }
shift; path="" filter=. write=""
while (( $# )); do case $1 in --jq) filter=$2; shift ;; -f) write+=" $2"; shift ;; -X) write+=" $2"; shift ;; --*) ;; *) path=$1 ;; esac; shift; done
if [[ -n "$write" ]]; then echo "$path$write" >> "$T/done"; exit; fi
path=${path%%\?*}; file=$T/${path//\//_}.json
[[ -e "$file" ]] || { echo "gh: Not Found (HTTP 404)" >&2; exit 1; }
jq -r "$filter" "$file"'
  issues; : > "$T/done"
}
issues() { # [NUMBER|TITLE[|AUTHOR[|pull request]]]...
  local i n t a pr; for i in "$@"; do IFS='|' read -r n t a pr <<<"$i"; jq -nc --arg t "$t" --arg a "${a:-github-actions[bot]}" --arg pr "$pr" "{number: $n, title: \$t, user: {login: \$a}} + if \$pr == \"\" then {} else {pull_request: {}} end"; done | jq -s . > "$T/repos_owner_repo_issues.json"
}
did() { grep -qF -e "$1" "$T/done" || { cat "$T/done"; return 1; }; }
nothing() { [[ ! -s "$T/done" ]] || { cat "$T/done"; return 1; }; }
github() {
  local unread
  start_github "alert: a new problem"; run ci/alert.sh open "It broke" "Details"; expect 0 ""; claim "opens an issue" did "repos/owner/repo/issues title=It broke body=Details"
  claim "assigned to the owner" did "assignees[]=owner"; claim "who is mentioned" did "cc @owner"
  start_github "alert: a problem that is known"; issues "7|It broke" "8|It broke again"; run ci/alert.sh open "It broke" "Details"; claim "adds a comment" did "repos/owner/repo/issues/7/comments"
  start_github "alert: once"; issues "7|It broke"; run ci/alert.sh once "It broke" "Details"; expect 0 "issue #7 is already open"; claim "does nothing" nothing
  start_github "alert: close"; issues "7|It broke"; run ci/alert.sh close "It broke" "Fixed"; claim "closes it" did "repos/owner/repo/issues/7 PATCH state=closed"
  start_github "alert: a stranger's issue with that title"; issues "7|It broke|stranger"; run ci/alert.sh close "It broke" "Fixed"; claim "is left alone" nothing
  run ci/alert.sh once "It broke" "Details"; claim "and does not hide the problem" did "repos/owner/repo/issues title=It broke"

  start_github "alert: a pull request with that title, and an issue with a longer one"; issues "7|It broke|github-actions[bot]|pull request" "8|It broke again"; run ci/alert.sh once "It broke" "Details"; claim "are something else" did "repos/owner/repo/issues title=It broke"

  start_github "protections: all on"; issues "7|Repository protections are not switched on"
  echo '[{"type":"pull_request"},{"type":"required_status_checks"}]' > "$T/repos_owner_repo_rules_branches_main.json"
  echo '{"protection_rules":[{"type":"required_reviewers"}]}' > "$T/repos_owner_repo_environments_release.json"
  run ci/check-protections.sh; expect 0 "Ruleset and release reviewer are in place"; claim "closes the issue" did "issues/7 PATCH state=closed"
  : > "$T/done"; name="protections: a rollback was left on"
  run env ALLOW_ROLLBACK=1 ci/check-protections.sh; expect 0 "\`ALLOW_ROLLBACK\` is 1"; claim "comments on the issue" did "issues/7/comments body=As of"; claim "and says so there" did "\`ALLOW_ROLLBACK\` is 1"
  for unread in "release environment:environments_release" "branch rules:rules_branches_main"; do
    : > "$T/done"; mv "$T/repos_owner_repo_${unread#*:}.json" "$T/away"; name="protections: the ${unread%:*} can't be read"
    run ci/check-protections.sh; expect 0 "::warning::Could not read the ${unread%:*}"; claim "leaves the issue open" nothing
    mv "$T/away" "$T/repos_owner_repo_${unread#*:}.json"
  done
  echo '[{"type":"pull_request"}]' > "$T/repos_owner_repo_rules_branches_main.json"; name="protections: no required checks"
  run ci/check-protections.sh; expect 0 "has no ruleset requiring pull requests and status checks"
  echo '{"protection_rules":[]}' > "$T/repos_owner_repo_environments_release.json"; name="protections: no reviewer"
  run ci/check-protections.sh; expect 0 "has no required reviewer"

  start_github "jobs: all passed"; echo '{"jobs":[{"name":"Build amd64","conclusion":"success"},{"name":"Build amd64 (bridges)","conclusion":"failure"},{"name":"Smoke amd64","conclusion":null,"status":"in_progress"}]}' > "$T/repos_owner_repo_actions_runs_1_jobs.json"
  run ci/require-jobs.sh "Build amd64"; expect 0 "ok    Build amd64"
  name="jobs: one failed"; run ci/require-jobs.sh "Build amd64" "Build amd64 (bridges)"; expect 1 "FAIL  Build amd64 (bridges): failure"
  name="jobs: one that failed after another with a longer name"; echo '{"jobs":[{"name":"Build arm64 (bridges)","conclusion":"success"},{"name":"Build arm64","conclusion":"failure"}]}' > "$T/repos_owner_repo_actions_runs_2_jobs.json"
  run env RUN_ID=2 ci/require-jobs.sh "Build arm64"; expect 1 "FAIL  Build arm64: failure"
  name="jobs: one unfinished, one missing"; run ci/require-jobs.sh "Smoke amd64" "Push amd64"; expect 1 "FAIL  Smoke amd64: in_progress" "FAIL  Push amd64: not found"

  start_proposal "nothing to propose" same; propose; expect 0 "No new versions."; claim "does nothing" nothing
  start_proposal "a new bump"; propose; expect 0 ""
  claim "makes a branch" did "repos/owner/repo/git/refs ref=refs/heads/bump/arti-9.9.9-lyrebird-"
  claim "commits to it" did "repos/owner/repo/contents/Dockerfile PUT branch=bump/arti-9.9.9"
  claim "starts the build" did "workflow run build.yml --ref bump/arti-9.9.9"
  claim "opens a pull request" did "pr create --base main --head bump/arti-9.9.9"
  start_proposal "Actions may not open pull requests"; touch "$T/no-pr"; propose; claim "opens an issue" did "issue create --title build: Arti 9.9.9"
  start_proposal "proposed before"; issues "3|$title (pull request needed)"; propose; expect 0 "Proposed before"; claim "does nothing" nothing
  start_proposal "the same title from a stranger"; issues "3|$title|stranger"; propose; claim "opens a pull request" did "pr create"
  start_proposal "a run that was cut off after the branch"; echo '{}' > "$T/repos_owner_repo_git_ref_heads_$branch.json"; propose
  claim "makes no second branch" eval '! grep -q "git/refs" "$T/done"'; claim "commits to it" did "contents/Dockerfile PUT"; claim "opens a pull request" did "pr create"
  start_proposal "a run that was cut off after the commit"; echo '{}' > "$T/repos_owner_repo_git_ref_heads_$branch.json"; jq -n --arg s "$(git hash-object "$T/repo/Dockerfile")" '{sha: $s}' > "$T/repos_owner_repo_contents_Dockerfile.json"; propose
  claim "makes no second commit" eval '! grep -q "contents/Dockerfile" "$T/done"'; claim "opens a pull request" did "pr create"
}
start_proposal() { # NAME [same]: a clone in which bump-versions.sh has raised Arti to 9.9.9
  start_github "proposal: $1"
  mkdir "$T/repo"; cp Dockerfile "$T/repo/"; echo report > "$T/report"; echo '{"sha":"0000"}' > "$T/repos_owner_repo_contents_Dockerfile.json"
  git -C "$T/repo" init -q; git -C "$T/repo" add .
  [[ "${2:-}" == same ]] || sed -i 's/^ARG ARTI_VERSION=.*/ARG ARTI_VERSION=9.9.9/' "$T/repo/Dockerfile"
  local id lyrebird; id=$(sha256sum "$T/repo/Dockerfile" | cut -c1-10) lyrebird=$(sed -n 's/^ARG LYREBIRD_VERSION=//p' Dockerfile)
  title="build: Arti 9.9.9, lyrebird $lyrebird, dependency pins ($id)" branch=bump_arti-9.9.9-lyrebird-$lyrebird-$id
}
propose() { cd "$T/repo"; run "$root/ci/propose-bump.sh" "$T/report"; cd "$root"; }

# --- the documents about the image, and the pins
sbom() { mkdir -p "$T/scan"; printf '%s\n' "$@" | jq -Rn '{packages: [inputs | {name: ., versionInfo: "1"}]}' > "$T/scan/sbom.spdx.json"; run ci/check-sbom.sh "$T/scan" "$variant"; }
documents() {
  local crate change variant=default good=(sqlite-libs arti tor-proto glibc)
  start "SBOM: the default variant"; sbom "${good[@]}"; expect 0 "PASS  SQLite is the Wolfi sqlite-libs package" "PASS  Arti's crates are listed"
  start "SBOM: without Arti's crates"; sbom sqlite-libs glibc; expect 1 "FAIL  Arti's crates are not listed"
  start "SBOM: some of Arti's crates"; sbom sqlite-libs glibc arti; expect 1 "FAIL  Arti's crates are not listed"
  for crate in zstd-sys lzma-sys liblzma-sys xz2; do start "SBOM: a vendored C library"; sbom "${good[@]}" $crate; expect 1 "FAIL  vendored C compression crates: $crate"; done
  start "SBOM: SQLite inside the binary"; sbom arti tor-proto; expect 1 "FAIL  no sqlite-libs package"
  start "SBOM: bridges in the default variant"; sbom "${good[@]}" github.com/pion/dtls/v3; expect 1 "FAIL  default variant contains bridge components"
  variant=bridges
  start "SBOM: the bridges variant"; sbom "${good[@]}" gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird; expect 0 "PASS  bridges variant contains lyrebird"
  start "SBOM: the bridges variant without lyrebird"; sbom "${good[@]}"; expect 1 "FAIL  bridges variant has no lyrebird"

  start "VEX: the statements in this repository"; run ci/vex.sh ghcr.io/owner/repo "$(D a)" "$(D b)"; expect 0 "pkg:oci/repo@$(D b)?repository_url=ghcr.io/owner/repo"
  start "VEX: no statements file"; mkdir -p "$T/ci" "$T/vex"; cp ci/vex.sh "$T/ci/"; : > "$T/vex/statements.json"; run "$T/ci/vex.sh" ghcr.io/owner/repo "$(D a)"; expect 1 "has a statement without"
  for change in '.status = "not affected"' 'del(.justification)' '.justification = "because"' '.subcomponents = []' 'del(.vulnerability.name)'; do
    start "VEX: a statement with $change"; mkdir -p "$T/ci" "$T/vex"; cp ci/vex.sh "$T/ci/"; jq ".statements[0] |= ($change)" vex/statements.json > "$T/vex/statements.json"; run "$T/ci/vex.sh" ghcr.io/owner/repo "$(D a)"; expect 1 "has a statement without"
  done

  name="pins"; claim "repro.yml rebuilds with the BuildKit of build.yml" is "$(sed -n 's/^  BUILDKIT_IMAGE: //p' .github/workflows/repro.yml)" "$(sed -n 's/^  BUILDKIT_IMAGE: //p' .github/workflows/build.yml)"
}

# The groups share nothing but the clone, so they run at the same time.
commit=(); make_clone
groups=("$@") pids=()
(( $# )) || groups=(gates publishing promoting releasing base_images bumps github documents)
for g in "${groups[@]}"; do
  ( "$g"; exit "$(( failed > 0 ))" ) > "$top/$g.out" 2>&1 & pids+=("$!")
done
failed=0
for i in "${!groups[@]}"; do
  wait "${pids[i]}" || { failed=$((failed + 1)); echo "FAIL  group ${groups[i]}" >> "$top/${groups[i]}.out"; }
  cat "$top/${groups[i]}.out"
done
if (( failed )); then echo "test-ci.sh: failed"; exit 1; fi
echo "test-ci.sh: all passed"
