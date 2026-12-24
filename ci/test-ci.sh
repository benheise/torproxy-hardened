#!/usr/bin/env bash
# Test the scripts behind the workflows (the vulnerability gate, publishing, the
# base images, version bumps, alerts) with stand-ins for the registry, GitHub
# and the services they ask. No daemon and no network.
#
#   ci/test-ci.sh
#
# Needs git and jq.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
top=$(mktemp -d)
trap 'rm -rf "$top"' EXIT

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
  start "gate: nothing found"; scan new; gate; expect 0 "gate: PASS"; claim "result" result pass
  start "gate: a fixable CRITICAL from Trivy"; scan new trivy:CVE-1:CRITICAL:glibc:2; gate; expect 1 "| trivy | CVE-1 | CRITICAL | glibc | 1 | 2 |"; claim "result" result fail
  start "gate: a fixable High from Grype"; scan new grype:GHSA-1:High:rsa:2; gate; expect 1 "| grype | GHSA-1 | HIGH | rsa | 1 | 2 |"
  start "gate: HIGH without a fix, MEDIUM with one"; scan new trivy:CVE-1:HIGH:glibc: trivy:CVE-2:MEDIUM:glibc:2; gate; expect 0 "gate: PASS"
  start "gate: fixable but not rated"; scan new trivy:CVE-1:UNKNOWN:glibc:2 grype:GO-1::stdlib:2; gate; expect 0 "Fixable, not yet rated" "CVE-1" "GO-1"
  claim "counted" is "$(cat "$T/new/unrated.txt")" 2

  # A report that is not complete is no pass, and no reason to compare either.
  start "gate: Trivy's report is cut short"; scan new trivy:CVE-1:CRITICAL:glibc:2; truncate -s -9 "$T/new/trivy.json"; echo pass > "$T/new/gate.txt"; gate; expect 2 "trivy.json is missing or not a complete Trivy report"; claim "no result" result none
  start "gate: Grype's report is empty JSON"; scan new; echo '{}' > "$T/new/grype.json"; gate; expect 2 "grype.json is missing or not a complete"
  start "gate: Trivy's report has no results"; scan new; echo '{"SchemaVersion":2,"Results":null}' > "$T/new/trivy.json"; gate; expect 2 "trivy.json is missing or not a complete"
  start "gate: a missing report"; scan new; rm "$T/new/grype.json"; gate; expect 2 "grype.json is missing or not a complete"
  start "gate: the published image's report is cut short"; scan new trivy:CVE-1:HIGH:glibc:2; scan old; truncate -s 0 "$T/old/grype.json"; gate BASELINE="$T/old"; expect 2 "old/grype.json is missing or not a complete"

  local day; day=$(date -u -d tomorrow +%F)
  start "gate: a waiver"; scan new trivy:CVE-1:HIGH:glibc:2; echo "CVE-1 $day not reachable" > "$T/allow"; gate; expect 0 "allowlisted as CVE-1 until $day"
  start "gate: a waiver for Grype's name of Trivy's finding"; scan new trivy:CVE-1:HIGH:rsa:2 grype:GHSA-1:High:rsa:2:CVE-1; echo "GHSA-1 $day not reachable" > "$T/allow"; gate; expect 0 "allowlisted as GHSA-1"
  start "gate: a waiver on a last line without a newline"; scan new trivy:CVE-1:HIGH:glibc:2; printf '# waivers\nCVE-1 %s not reachable' "$day" > "$T/allow"; gate; expect 0 "allowlisted as CVE-1"
  start "gate: an expired waiver"; scan new trivy:CVE-1:HIGH:glibc:2; echo "CVE-1 2026-01-01 not reachable" > "$T/allow"; gate; expect 1 "Expired allowlist entries (no longer applied): CVE-1"
  start "gate: a waiver without a reason"; scan new trivy:CVE-1:HIGH:glibc:2; echo "CVE-1 $day" > "$T/allow"; gate; expect 1 "ignoring malformed allowlist line for CVE-1"

  start "gate: the published image has it too"; scan new trivy:CVE-1:HIGH:glibc:2; scan old trivy:CVE-1:HIGH:glibc:2; gate BASELINE="$T/old"; expect 0 "PASS (no regression"; claim "result" result pass-no-regression
  start "gate: the published image has it under another name"; scan new grype:GHSA-1:High:rsa:2:CVE-1; scan old trivy:CVE-1:HIGH:rsa:2; gate BASELINE="$T/old"; expect 0 "PASS (no regression"
  start "gate: the published image has it in another package"; scan new trivy:CVE-1:HIGH:glibc:2 trivy:CVE-1:HIGH:rsa:2; scan old trivy:CVE-1:HIGH:rsa:2; gate BASELINE="$T/old"; expect 1 "Blocking findings"
  start "gate: a finding that the published image does not have"; scan new trivy:CVE-1:HIGH:glibc:2 trivy:CVE-2:HIGH:glibc:2; scan old trivy:CVE-1:HIGH:glibc:2; gate BASELINE="$T/old"; expect 1 "Blocking findings"
}

# --- publishing
# A clone with three commits, and a registry: $T/tags/TAG holds a digest,
# $T/blobs/DIGEST what the registry answers for it. The stand-in for
# verify-image.sh takes an image as signed if $T/scanned/DIGEST has a scan time.
start_publish() {
  start "publish: $1"
  mkdir -p "$T"/{tags,blobs,scanned,repo/scripts}
  cp -R "$root/ci" "$root/vex" "$root/Dockerfile" "$T/repo/"
  cat > "$T/repo/scripts/verify-image.sh" <<'STUB'
#!/usr/bin/env bash
digest=${1#*@}; echo "verify $digest" >> "$T/calls"
[[ -s "$T/scanned/$digest" ]] || { echo "verify-image.sh: 1 check(s) failed"; exit 1; }
mkdir -p "$2"; jq -n --arg t "$(cat "$T/scanned/$digest")" '{metadata: {scanFinishedOn: $t}}' > "$2/vuln-amd64.json"
STUB
  chmod +x "$T/repo/scripts/verify-image.sh"
  stub docker '
echo "$*" >> "$T/calls"
[[ "$1 $2" == "buildx imagetools" ]] || { echo "stub docker: unexpected: $*" >&2; exit 99; }
[[ ! -e "$T/no-registry" ]] || { echo "ERROR: failed to do request: connection refused" >&2; exit 1; }
case $3 in
  inspect)
    ref=$4; key=${ref##*[:@]}
    if [[ "$ref" == *@* ]]; then digest=sha256:$key; else digest=$(cat "$T/tags/$key" 2>/dev/null) || { echo "ERROR: $ref: not found" >&2; exit 1; }; fi
    if [[ "$5" == --raw ]]; then cat "$T/blobs/$digest"; else echo "{\"digest\":\"$digest\"}"; fi ;;
  create)
    shift 3; tags=() notes={} images=()
    while (( $# )); do
      case $1 in
        --tag) tags+=("${2##*:}"); shift ;;
        --annotation) notes=$(jq -c --arg k "${2%%=*}" --arg v "${2#*=}" ". + {(\$k | ltrimstr(\"index:\")): \$v}" <<<"$notes"); shift ;;
        *) images+=("${1#*@}") ;;
      esac; shift
    done
    digest=${images[0]}
    if [[ "$notes" != {} ]]; then
      printf "%s\n" "${images[@]}" | jq -Rn --argjson a "$notes" "{annotations: \$a, manifests: [inputs | {digest: .}]}" > "$T/index"
      digest=sha256:$(sha256sum "$T/index" | cut -d" " -f1); mv "$T/index" "$T/blobs/$digest"
    fi
    for t in "${tags[@]}"; do echo "$digest" > "$T/tags/$t"; done ;;
esac'
  stub cosign 'echo "cosign $*" >> "$T/calls"; [[ "$*" != *"$(cat "$T/no-attest" 2>/dev/null || echo nothing)"* ]] || { echo "Error: signing failed" >&2; exit 1; }'
  local git=(git -C "$T/repo" -c user.name=t -c user.email=t@example.invalid) i
  "${git[@]}" init -q; "${git[@]}" add .
  for i in 1 2 3; do "${git[@]}" commit -q --allow-empty -m "$i"; commit[i]=$("${git[@]}" rev-parse HEAD); done
}
image() { # NAME COMMIT-NUMBER SCAN-TIME: a published index, its digest in the variable NAME
  jq -n --arg c "${commit[$2]}" --arg n "$1" '{name: $n, annotations: {"org.opencontainers.image.revision": $c}, manifests: []}' > "$T/index"
  local digest; digest=sha256:$(sha256sum "$T/index" | cut -d' ' -f1)
  mv "$T/index" "$T/blobs/$digest"; echo "2026-12-${3}T00:00:00Z" > "$T/scanned/$digest"
  printf -v "$1" %s "$digest"
}
platforms() { # ARCH...: scans and pushed images of this run
  local a
  for a in "$@"; do mkdir -p "$T/scans/scan-default-$a"; echo "$a" > "$T/scans/scan-default-$a/platform"; D "${a: -1}" > "$T/scans/scan-default-$a/digest"; done
}
publish() { # [VAR=VALUE...] COMMAND [DIGEST]
  local env=(); while [[ "$1" == *=* ]]; do env+=("$1"); shift; done
  run env -u GITHUB_OUTPUT -u ALLOW_ROLLBACK IMAGE=registry/torproxy SHA="${commit[3]}" SOURCE=https://example.invalid SCANS="$T/scans" VERIFIED_DIR="$T/verified" "${env[@]}" "$T/repo/ci/publish.sh" "$@"
}
tag() { is "$(cat "$T/tags/$1" 2>/dev/null || echo none)" "$2"; }
publishing() {
  local commit=() old new current   # set by start_publish and image
  start_publish "the index names both images and the commit"; platforms amd64 arm64; publish index; expect 0 "digest=sha256:"
  claim "its content" is "$(jq -c '[.annotations["org.opencontainers.image.revision"], .manifests[].digest]' "$T/blobs/$(cat "$T/tags/sha-${commit[3]:0:12}")")" "[\"${commit[3]}\",\"$(D 4)\",\"$(D 4)\"]"
  start_publish "no index without the digest of one image"; platforms amd64 arm64; rm "$T/scans/scan-default-arm64/digest"; publish index; expect 1 "scan-default-arm64 has no platform digest"
  claim "no tag" is "$(ls "$T/tags")" ""
  start_publish "no index for one platform"; platforms amd64; publish index; expect 1 "need one image for amd64 and one for arm64, not: amd64"

  start_publish "signs the index, attests three documents per image"; platforms amd64 arm64; publish sign "$(D a)"; expect 0 ""
  claim "seven calls" is "$(grep -c '^cosign' "$T/calls")" 7
  start_publish "an attestation that fails"; platforms amd64 arm64; echo vuln > "$T/no-attest"; publish sign "$(D a)"; expect 1 "not every attestation was made"

  start_publish "promote moves the versioned tags"; image new 3 20; publish promote "$new"; expect 0 "tags=arti-"
  claim "by version" tag "arti-$(sed -n 's/^ARG ARTI_VERSION=//p' Dockerfile)" "$new"
  claim "by date" tag "$(date -u +%F)" "$new"
  claim "by commit" tag "sha-${commit[3]:0:12}" "$new"
  start_publish "promote leaves a tag on the build of a later commit"; image current 3 20; image old 1 21; echo "$current" > "$T/tags/$(date -u +%F)"; publish SHA="${commit[1]}" promote "$old"; expect 0 "it points at a build of a later commit"
  claim "that tag" tag "$(date -u +%F)" "$current"
  claim "the commit's own tag" tag "sha-${commit[1]:0:12}" "$old"
  start_publish "promote needs a verified image"; image new 3 20; rm "$T/scanned/$new"; publish promote "$new"; expect 1 "check(s) failed"
  claim "no tag" is "$(ls "$T/tags")" ""

}
releasing() {
  local commit=() old new current
  start_publish "the first release"; image new 3 20; publish release "$new"; expect 0 "tags=latest"; claim "latest" tag latest "$new"
  start_publish "the bridges variant has its own tag"; image new 3 20; publish VARIANT=bridges release "$new"; expect 0 "tags=bridges"; claim "latest" tag latest none
  start_publish "release of a later commit"; image current 1 19; image new 3 20; echo "$current" > "$T/tags/latest"; publish release "$new"; expect 0 "tags=latest"
  claim "latest" tag latest "$new"
  claim "verifies only the new image" is "$(grep -c '^verify' "$T/calls")" 1
  start_publish "release of an earlier commit that was built again"; image current 3 20; image old 1 23; echo "$current" > "$T/tags/latest"; publish release "$old"; expect 3 "points at a build of a later commit"
  claim "latest" tag latest "$current"
  claim "unless ALLOW_ROLLBACK=1" eval 'publish ALLOW_ROLLBACK=1 release "$old"; tag latest "$old"'
  start_publish "release of a later build of the same commit"; image current 3 20; image new 3 21; echo "$current" > "$T/tags/latest"; publish release "$new"; expect 0 "tags=latest"; claim "latest" tag latest "$new"
  start_publish "release of an earlier build of the same commit"; image current 3 21; image old 3 20; echo "$current" > "$T/tags/latest"; publish release "$old"; expect 3 "it was scanned 2026-12-20T00:00:00Z, the current"; claim "latest" tag latest "$current"
  start_publish "release of the same image again"; image new 3 20; echo "$new" > "$T/tags/latest"; publish release "$new"; expect 0 "tags=latest"

  # If the order can't be told, the tag stays.
  start_publish "the current image can't be verified"; image current 3 20; image new 3 21; rm "$T/scanned/$current"; echo "$current" > "$T/tags/latest"; publish release "$new"; expect 1 "could not verify $current"; claim "latest" tag latest "$current"
  start_publish "the current image names no commit of this clone"; image current 3 20; image new 3 21; git -C "$T/repo" -c user.name=t -c user.email=t@example.invalid commit -q --allow-empty -m 4
  commit[4]=$(D f | cut -c8-47); image current 4 20; echo "$current" > "$T/tags/latest"; publish release "$new"; expect 1 "is not a commit in this clone"; claim "latest" tag latest "$current"
  start_publish "the registry does not say where the tag points"; image current 3 20; image new 3 21; echo "$current" > "$T/tags/latest"; touch "$T/no-registry"; publish release "$new"; expect 1 "could not read where registry/torproxy:latest points"
  start_publish "the registry answers with another index"; image current 3 21; image new 3 20; image old 1 19; echo "$current" > "$T/tags/latest"; cp "$T/blobs/$old" "$T/blobs/$current"; publish release "$new"; expect 1 "with something else"; claim "latest" tag latest "$current"
}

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
ref=${*: -1}; repo=${ref%@*}
[[ ! -e "$T/unsigned-${repo##*/}" ]] || { echo "Error: no signatures found" >&2; exit 1; }
jq -n --arg r "$(cat "$T/signed-as-${repo##*/}" 2>/dev/null || echo "$repo")" --arg d "${ref#*@}" "[{critical: {identity: {\"docker-reference\": \$r}, image: {\"docker-manifest-digest\": \$d}}}]"'
}
bases() { rc=0; out=$(PATH="$T/bin:$PATH" "$T/ci/resolve-bases.sh" 2>"$T/err") || rc=$?; }   # out: only standard output
base_images() {
  start_bases "four build arguments"; bases; expect 0 "RUNTIME_BASE=cgr.dev/chainguard/glibc-dynamic@sha256:"
  claim "in the order of the Dockerfile" is "$(cut -d= -f1 <<<"$out" | xargs)" "RUST_IMAGE GO_IMAGE WOLFI_BASE RUNTIME_BASE"
  start_bases "one old platform image"; echo 20 > "$T/old-go"; bases; expect 0 "RUST_IMAGE="
  claim "warns" grep -q "::warning::cgr.dev/chainguard/go:latest is 20 days old" "$T/err"
  claim "but not among the build arguments" is "$(wc -l <<<"$out")" 4
  start_bases "one platform image that is too old"; echo 70 > "$T/old-wolfi-base"; bases; expect 1 ""; claim "says so" grep -q "was built 70 days ago (limit 60)" "$T/err"; claim "no build arguments" is "$out" ""
  start_bases "one without a signature"; touch "$T/unsigned-rust"; bases; expect 1 ""; claim "says so" grep -q "signature verification failed for cgr.dev/chainguard/rust@" "$T/err"; claim "no build arguments" is "$out" ""
  start_bases "one signed as another image"; echo cgr.dev/chainguard/nginx > "$T/signed-as-glibc-dynamic"; bases; expect 1 ""; claim "says so" grep -q "signed by Chainguard, but not as cgr.dev/chainguard/glibc-dynamic" "$T/err"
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
case $url in
  https://index.crates.io/ar/ti/arti) cat "$T/arti" ;;
  https://gitlab.torproject.org/*/tags*) cat "$T/tags" ;;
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
lyrebird() { printf '%s\n' "$@" | jq -Rn '[inputs | {name: ., commit: {id: (. | @base64 | explode | map(. % 16 | "0123456789abcdef"[.:. + 1]) | join("") + "0" * 40)[:40]}}]' > "$T/tags"; }   # TAG..., newest first
bump() { run env RETRY_DELAY=0 "$T/scripts/bump-versions.sh" --apply; }
pinned() { is "$(sed -n "s/^ARG $1=//p" "$T/Dockerfile")" "$2"; }
bumps() {
  start_bump "nothing new"; lyrebird 0.10.2; bump; expect 0 "2.9.0 (MSRV 1.92)"; claim "Arti" pinned ARTI_VERSION 2.9.0
  start_bump "new releases"; arti 2.8.0 2.9.0 2.10.0; lyrebird 0.11.0 0.10.2; bump; expect 0 "updated Dockerfile"; claim "Arti" pinned ARTI_VERSION 2.10.0; claim "lyrebird" pinned LYREBIRD_VERSION 0.11.0
  start_bump "a fix for an older series comes last"; arti 2.8.0 2.9.0 2.8.5; lyrebird 0.9.1 0.10.2; bump; expect 0 "updated Dockerfile"; claim "Arti" pinned ARTI_VERSION 2.9.0; claim "lyrebird" pinned LYREBIRD_VERSION 0.10.2
  start_bump "release candidates and yanked releases"; arti 2.9.0 2.10.0 2.11.0! 2.12.0-rc.1; bump; expect 0 "updated Dockerfile"; claim "Arti" pinned ARTI_VERSION 2.10.0
  start_bump "a list without the pinned release"; arti 1.0.0 3.0.0; bump; expect 1 "the list of releases for ARTI_VERSION lacks the pinned 2.9.0"; claim "nothing written" cmp "$T/Dockerfile" "$T/before"
  start_bump "crates.io answers with something else"; echo '<html>' > "$T/arti"; bump; claim "stops" test "$rc" != 0; claim "nothing written" cmp "$T/Dockerfile" "$T/before"
  start_bump "tools that are behind"; bump; expect 0 "9.10.0  <- update available"
  start_bump "tools that can't be looked up"; touch "$T/no-git"; echo '1.0; rm -rf' > "$T/zizmor"; arti 2.9.0 2.10.0; bump; expect 0 "updated Dockerfile"
  claim "are marked" is "$(grep -c 'lookup failed' <<<"$out")" "$(grep -cE '^(trivy|grype|syft|hadolint|actionlint|buildkit|distribution|zizmor) ' <<<"$out")"
  claim "every pin was found" is "$(grep -cE '^[a-z]+ +\?' <<<"$out")" 0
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
issues() { # [NUMBER|TITLE[|AUTHOR]]...
  local i n t a; for i in "$@"; do IFS='|' read -r n t a <<<"$i"; jq -nc --arg t "$t" --arg a "${a:-github-actions[bot]}" "{number: $n, title: \$t, user: {login: \$a}}"; done | jq -s . > "$T/repos_owner_repo_issues.json"
}
did() { grep -qF -e "$1" "$T/done" || { cat "$T/done"; return 1; }; }
nothing() { [[ ! -s "$T/done" ]] || { cat "$T/done"; return 1; }; }
github() {
  start_github "alert: a new problem"; run ci/alert.sh open "It broke" "Details"; expect 0 ""; claim "opens an issue for the owner" did "repos/owner/repo/issues title=It broke body=Details"
  start_github "alert: a problem that is known"; issues "7|It broke" "8|It broke again"; run ci/alert.sh open "It broke" "Details"; claim "adds a comment" did "repos/owner/repo/issues/7/comments"
  start_github "alert: once"; issues "7|It broke"; run ci/alert.sh once "It broke" "Details"; expect 0 "issue #7 is already open"; claim "does nothing" nothing
  start_github "alert: close"; issues "7|It broke"; run ci/alert.sh close "It broke" "Fixed"; claim "closes it" did "repos/owner/repo/issues/7 PATCH state=closed"
  start_github "alert: a stranger's issue with that title"; issues "7|It broke|stranger"; run ci/alert.sh close "It broke" "Fixed"; claim "is left alone" nothing
  run ci/alert.sh once "It broke" "Details"; claim "and does not hide the problem" did "repos/owner/repo/issues title=It broke"

  start_github "protections: all on"; issues "7|Repository protections are not switched on"
  echo '[{"type":"pull_request"},{"type":"required_status_checks"}]' > "$T/repos_owner_repo_rules_branches_main.json"
  echo '{"protection_rules":[{"type":"required_reviewers"}]}' > "$T/repos_owner_repo_environments_release.json"
  run ci/check-protections.sh; expect 0 "Ruleset and release reviewer are in place"; claim "closes the issue" did "issues/7 PATCH state=closed"
  echo '[{"type":"pull_request"}]' > "$T/repos_owner_repo_rules_branches_main.json"; name="protections: no required checks"
  run ci/check-protections.sh; expect 0 "has no ruleset requiring pull requests and status checks"
  echo '{"protection_rules":[]}' > "$T/repos_owner_repo_environments_release.json"; name="protections: no reviewer"
  run ci/check-protections.sh; expect 0 "has no required reviewer"

  start_github "jobs: all passed"; echo '{"jobs":[{"name":"Build amd64","conclusion":"success"},{"name":"Build amd64 (bridges)","conclusion":"failure"},{"name":"Smoke amd64","conclusion":null,"status":"in_progress"}]}' > "$T/repos_owner_repo_actions_runs_1_jobs.json"
  run ci/require-jobs.sh "Build amd64"; expect 0 "ok    Build amd64"
  name="jobs: one failed"; run ci/require-jobs.sh "Build amd64" "Build amd64 (bridges)"; expect 1 "FAIL  Build amd64 (bridges): failure"
  name="jobs: one unfinished, one missing"; run ci/require-jobs.sh "Smoke amd64" "Push amd64"; expect 1 "FAIL  Smoke amd64: in_progress" "FAIL  Push amd64: not found"

  start_proposal "nothing to propose" same; propose; expect 0 "No new versions."; claim "does nothing" nothing
  start_proposal "a new bump"; propose; expect 0 ""
  claim "makes a branch" did "repos/owner/repo/git/refs ref=refs/heads/bump/arti-9.9.9-lyrebird-"
  claim "commits to it" did "repos/owner/repo/contents/Dockerfile PUT branch=bump/arti-9.9.9"
  claim "starts the build" did "workflow run build.yml --ref bump/arti-9.9.9"
  claim "opens a pull request" did "pr create --base main --head bump/arti-9.9.9"
  start_proposal "Actions may not open pull requests"; touch "$T/no-pr"; propose; claim "opens an issue" did "issue create --title build: Arti 9.9.9"
  start_proposal "proposed before"; issues "3|$title (pull request needed)"; propose; expect 0 "Proposed before"; claim "does nothing" nothing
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
  local variant=default good=(sqlite-libs arti tor-proto glibc)
  start "SBOM: the default variant"; sbom "${good[@]}"; expect 0 "PASS  SQLite is the Wolfi sqlite-libs package" "PASS  Arti's crates are listed"
  start "SBOM: without Arti's crates"; sbom sqlite-libs glibc; expect 1 "FAIL  Arti's crates are not listed"
  start "SBOM: a vendored C library"; sbom "${good[@]}" zstd-sys; expect 1 "FAIL  vendored C compression crates: zstd-sys"
  start "SBOM: SQLite inside the binary"; sbom arti tor-proto; expect 1 "FAIL  no sqlite-libs package"
  start "SBOM: bridges in the default variant"; sbom "${good[@]}" github.com/pion/dtls/v3; expect 1 "FAIL  default variant contains bridge components"
  variant=bridges
  start "SBOM: the bridges variant"; sbom "${good[@]}" gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird; expect 0 "PASS  bridges variant contains lyrebird"
  start "SBOM: the bridges variant without lyrebird"; sbom "${good[@]}"; expect 1 "FAIL  bridges variant has no lyrebird"

  start "VEX: the statements in this repository"; run ci/vex.sh ghcr.io/owner/repo "$(D a)" "$(D b)"; expect 0 "pkg:oci/repo@$(D b)?repository_url=ghcr.io/owner/repo"
  start "VEX: an unknown status"; mkdir -p "$T/ci" "$T/vex"; cp ci/vex.sh "$T/ci/"; jq '.statements[0].status = "not affected"' vex/statements.json > "$T/vex/statements.json"; run "$T/ci/vex.sh" ghcr.io/owner/repo "$(D a)"; expect 1 "has a statement without"
  start "VEX: not affected, without a reason"; mkdir -p "$T/ci" "$T/vex"; cp ci/vex.sh "$T/ci/"; jq 'del(.statements[0].justification)' vex/statements.json > "$T/vex/statements.json"; run "$T/ci/vex.sh" ghcr.io/owner/repo "$(D a)"; expect 1 "has a statement without"

  name="pins"; claim "repro.yml rebuilds with the BuildKit of build.yml" is "$(sed -n 's/^  BUILDKIT_IMAGE: //p' .github/workflows/repro.yml)" "$(sed -n 's/^  BUILDKIT_IMAGE: //p' .github/workflows/build.yml)"
}

# The groups share nothing, so they run at the same time.
groups=(gates publishing releasing base_images bumps github documents) pids=()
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
