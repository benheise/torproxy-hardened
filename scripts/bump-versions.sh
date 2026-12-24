#!/usr/bin/env bash
# Report (and optionally apply) the latest Arti and lyrebird versions and
# lyrebird dependency bumps, and report drift in the build and CI tool pins.
#
#   scripts/bump-versions.sh           show current vs latest
#   scripts/bump-versions.sh --apply   rewrite the Arti, lyrebird and
#                                      LYREBIRD_DEP_BUMPS ARG pins in
#                                      ./Dockerfile (tool pins are report-only)
#
#   DISCOVER=1   also run govulncheck on lyrebird (needs docker) and add a
#                bump for every dependency it reports a reachable, fixed
#                vulnerability in. Without it, only the modules already listed
#                in LYREBIRD_DEP_BUMPS are raised to their latest release.
#
# Everything fetched here comes from external services and ends up in the
# Dockerfile (and, in CI, in a branch name and a commit), so each value must
# match a strict pattern or the script stops. Only a tool pin that can't be
# looked up is no reason to stop: the report marks it "lookup failed".
#
# Arti comes from crates.io and is built with --locked, so its whole
# dependency tree is pinned by the release's Cargo.lock. Lyrebird tags are not
# semver, so the pin is the Go pseudo-version of the tag's commit, which the
# Go toolchain verifies against sum.golang.org at build time.
set -euo pipefail

cd "$(dirname "$0")/.."
dockerfile=Dockerfile
lyre_project='tpo%2Fanti-censorship%2Fpluggable-transports%2Flyrebird'
lyre_module='gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird'

need() { command -v "$1" >/dev/null || { echo "missing: $1" >&2; exit 1; }; }
need curl
need jq
need git

current() { sed -n "s/^ARG $1=//p" "$dockerfile" | tr -d '"'; }
# Registries and GitLab return the occasional 502; retry before giving up.
fetch() { curl -fsS --retry 4 --retry-delay 3 --retry-all-errors --max-time 60 "$@"; }
valid() { # NAME VALUE REGEX: stop on anything unexpected from a remote service
  [[ "$2" =~ ^$3$ ]] || { echo "bump-versions.sh: refusing $1='$2' (expected $3)" >&2; exit 1; }
}
semver='[0-9]+\.[0-9]+\.[0-9]+'
gomod='[a-z0-9][a-z0-9._/-]*'
goproxy_latest() { fetch "https://proxy.golang.org/$1/@latest" | jq -r .Version; }
# The highest stable version, not the one published last: that can be a fix for
# an older series, or a release candidate. The pinned version must be in the
# list, or it is not the list it should be.
highest() { # ARG-NAME ALL-VERSIONS USABLE-VERSIONS (one per line)
  local pinned
  pinned=$(current "$1")
  [[ $'\n'"$2"$'\n' == *$'\n'"$pinned"$'\n'* ]] \
    || { echo "bump-versions.sh: the list of releases for $1 lacks the pinned $pinned; not using it" >&2; exit 1; }
  grep -xE "$semver" <<<"$3" | sort -V | tail -n 1
}

# Arti: the releases on crates.io that have not been yanked.
arti_index=$(fetch https://index.crates.io/ar/ti/arti)
arti_all=$(jq -r .vers <<<"$arti_index")
arti_usable=$(jq -r 'select(.yanked | not) | .vers' <<<"$arti_index")
arti_latest=$(highest ARTI_VERSION "$arti_all" "$arti_usable")
valid ARTI_VERSION "$arti_latest" "$semver"
arti_msrv=$(jq -r --arg v "$arti_latest" 'select(.vers == $v) | .rust_version // "unknown"' <<<"$arti_index")
valid arti-msrv "$arti_msrv" '([0-9.]+|unknown)'

# Lyrebird: the tag, its commit, and the matching Go pseudo-version. Tags were
# called lyrebird-<version> up to 0.8.1.
tag_json=$(fetch "https://gitlab.torproject.org/api/v4/projects/${lyre_project}/repository/tags?per_page=100")
lyre_all=$(jq -r '.[].name | ltrimstr("lyrebird-")' <<<"$tag_json")
lyre_latest=$(highest LYREBIRD_VERSION "$lyre_all" "$lyre_all")
valid LYREBIRD_VERSION "$lyre_latest" "$semver"
lyre_commit=$(jq -r --arg v "$lyre_latest" 'first(.[] | select((.name | ltrimstr("lyrebird-")) == $v)) | .commit.id' <<<"$tag_json")
valid lyrebird-commit "$lyre_commit" '[0-9a-f]{40}'
lyre_pseudo=$(fetch "https://proxy.golang.org/${lyre_module}/@v/${lyre_commit:0:12}.info" | jq -r .Version)
valid LYREBIRD_MODULE_VERSION "$lyre_pseudo" "v0\\.0\\.0-[0-9]{14}-${lyre_commit:0:12}"

# Lyrebird dependency bumps: raise each listed module to its latest release
# (never lower it), and with DISCOVER=1 add the modules govulncheck flags.
declare -A bumps=()
for entry in $(current LYREBIRD_DEP_BUMPS); do
  valid LYREBIRD_DEP_BUMPS "$entry" "$gomod@v$semver"
  bumps[${entry%@*}]=${entry#*@}
done
if [[ "${DISCOVER:-}" == 1 ]]; then
  need docker
  go_image=$(sed -n 's/^ARG GO_IMAGE=//p' "$dockerfile")
  read -ra docker_extra <<<"${DOCKER_RUN_ARGS:-}"   # e.g. a proxy CA mount
  # Reachable (symbol-level) findings in non-stdlib modules that have a fix.
  # govulncheck exits 3 when it finds something; that is not an error here.
  found=$(docker run --rm --entrypoint /bin/sh \
      -e MOD="$lyre_module@$lyre_pseudo" -e BUMPS="$(current LYREBIRD_DEP_BUMPS)" \
      -e GVC="golang.org/x/vuln/cmd/govulncheck@$(current GOVULNCHECK_VERSION)" \
      -e HTTPS_PROXY -e SSL_CERT_FILE "${docker_extra[@]}" "$go_image" -c '
        set -e
        src=$(go mod download -json "$MOD" | sed -n "s/.*\"Dir\": \"\(.*\)\".*/\1/p")
        mkdir -p /src && cp -r "$src" /src/lyrebird && chmod -R u+w /src/lyrebird && cd /src/lyrebird
        if [ -n "$BUMPS" ]; then go get $BUMPS >&2; fi
        go mod tidy >&2
        go run "$GVC" -format json ./... || [ $? -eq 3 ]' \
    | jq -r 'select(.finding != null) | .finding
        | select(.fixed_version != null and (.trace[0].function // "") != "" and .trace[0].module != "stdlib")
        | .trace[0].module' | sort -u)
  for mod in $found; do
    valid govulncheck-module "$mod" "$gomod"
    [[ -n "${bumps[$mod]:-}" ]] || bumps[$mod]=v0.0.0
    echo "govulncheck: reachable, fixed vulnerability in $mod"
  done
fi
new_bumps=()
for mod in $(printf '%s\n' "${!bumps[@]}" | sort); do
  latest=$(goproxy_latest "$mod")
  valid "$mod" "$latest" "v$semver"
  newest=$(printf '%s\n%s\n' "${bumps[$mod]}" "$latest" | sort -V | tail -n 1)
  new_bumps+=("$mod@$newest")
done
dep_bumps_new=${new_bumps[*]}

printf '%-26s %-40s %s\n' ARG current latest
printf '%-26s %-40s %s (MSRV %s)\n' ARTI_VERSION "$(current ARTI_VERSION)" "$arti_latest" "$arti_msrv"
printf '%-26s %-40s %s\n' LYREBIRD_VERSION "$(current LYREBIRD_VERSION)" "$lyre_latest"
printf '%-26s %-40s %s\n' LYREBIRD_MODULE_VERSION "$(current LYREBIRD_MODULE_VERSION)" "$lyre_pseudo"
printf '%-26s %s\n%-26s %s\n' "LYREBIRD_DEP_BUMPS now" "$(current LYREBIRD_DEP_BUMPS)" "LYREBIRD_DEP_BUMPS latest" "$dep_bumps_new"
echo "lyrebird ${lyre_latest} -> commit ${lyre_commit}"

# Tool pins (report only): scanners and linters in ci/scan.sh and the
# workflow, build helpers in the Dockerfile. cosign isn't listed: the
# workflows take the cosign-installer action's default version, and
# Dependabot keeps that action current. Image digests change with the tag,
# so a bump means updating both the tag and the @sha256 digest.
gh_latest() { # owner/repo -> newest vX.Y.Z tag without the v
  local tags=""
  for _ in 1 2 3; do
    if tags=$(git ls-remote --tags "https://github.com/$1" 2>/dev/null); then break; fi
    sleep "${RETRY_DELAY:-3}"
  done
  sed -n 's#.*refs/tags/v\([0-9]*\.[0-9]*\.[0-9]*\)$#\1#p' <<<"$tags" | sort -V | tail -n 1
}
json_latest() { fetch "$1" | jq -r "$2" || true; }   # URL FILTER
# First match only. sed -n 1p (not head -1) reads all of its input, so the
# first sed never gets SIGPIPE, which pipefail would turn into a failure.
pin() { sed -n "$2" "$1" | sed -n 1p; }
workflow=.github/workflows/build.yml
tools=(
  "trivy|$(pin ci/scan.sh 's/.*trivy:\([0-9.]*\)@.*/\1/p')|$(gh_latest aquasecurity/trivy)"
  "grype|$(pin ci/scan.sh 's/.*grype:v\([0-9.]*\)@.*/\1/p')|$(gh_latest anchore/grype)"
  "syft|$(pin ci/scan.sh 's/.*syft:v\([0-9.]*\)@.*/\1/p')|$(gh_latest anchore/syft)"
  "hadolint|$(pin "$workflow" 's/.*hadolint:v\([0-9.]*\)@.*/\1/p')|$(gh_latest hadolint/hadolint)"
  "actionlint|$(pin "$workflow" 's/.*ACTIONLINT_VERSION: v\([0-9.]*\).*/\1/p')|$(gh_latest rhysd/actionlint)"
  "buildkit|$(pin "$workflow" 's/.*BUILDKIT_IMAGE: .*buildkit:v\([0-9.]*\)@.*/\1/p')|$(gh_latest moby/buildkit)"
  "distribution|$(pin "$workflow" 's/.*REGISTRY_IMAGE: .*distribution:\([0-9.]*\)@.*/\1/p')|$(gh_latest distribution/distribution)"
  "zizmor|$(pin "$workflow" 's/.*ZIZMOR_VERSION: \([0-9.]*\).*/\1/p')|$(json_latest https://pypi.org/pypi/zizmor/json .info.version)"
  "govulncheck|$(current GOVULNCHECK_VERSION | tr -d v)|$(json_latest https://proxy.golang.org/golang.org/x/vuln/@latest '.Version | ltrimstr("v")')"
)
echo
printf '%-26s %-40s %s\n' tool pinned latest
for t in "${tools[@]}"; do
  IFS='|' read -r name have want <<<"$t"
  [[ "$have" =~ ^$semver$ ]] || have=""
  [[ "$want" =~ ^$semver$ ]] || want=""
  if [[ -z "$have" || -z "$want" ]]; then mark="  <- lookup failed"
  elif [[ "$have" != "$want" ]]; then mark="  <- update available"
  else mark=""; fi
  printf '%-26s %-40s %s%s\n' "$name" "${have:-?}" "${want:-?}" "$mark"
done

if [[ "${1:-}" == "--apply" ]]; then
  sed -i \
    -e "s/^ARG ARTI_VERSION=.*/ARG ARTI_VERSION=${arti_latest}/" \
    -e "s/^ARG LYREBIRD_VERSION=.*/ARG LYREBIRD_VERSION=${lyre_latest}/" \
    -e "s/^ARG LYREBIRD_MODULE_VERSION=.*/ARG LYREBIRD_MODULE_VERSION=${lyre_pseudo}/" \
    -e "s|^ARG LYREBIRD_DEP_BUMPS=.*|ARG LYREBIRD_DEP_BUMPS=\"${dep_bumps_new}\"|" \
    -e "s/^# lyrebird .*: tag .* = commit .*/# lyrebird (maintained successor of obfs4proxy): tag ${lyre_latest} = commit ${lyre_commit:0:8},/" \
    "$dockerfile"
  echo "updated ${dockerfile}; rebuild, re-test and re-scan before publishing"
fi
