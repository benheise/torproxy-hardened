#!/usr/bin/env bash
# Vulnerability gate over ci/scan.sh output.
#
#   ci/gate.sh OUTDIR [ALLOWLIST]
#   BASELINE=DIR ci/gate.sh OUTDIR     no-regression mode (see below)
#
# Fails (exit 1) on any HIGH or CRITICAL finding from Trivy or Grype that has
# a fix available, unless the ID is in the allowlist (default
# ci/allowlist.txt next to this script) with an expiry date in the future.
# Unfixed findings are reported but do not fail the gate. Findings that have
# a fix but no severity yet (new advisories, most Go vulnerability IDs) are
# listed too: they don't fail the gate, but a rebuild usually clears them, so
# they must be visible. Writes OUTDIR/summary.md for the CI job summary,
# OUTDIR/gate.txt with the result (pass, pass-no-regression or fail) and
# OUTDIR/unrated.txt with the number of fixable, unrated findings.
#
# Any other exit status means that there is no result: a report is missing, cut
# short or not what the scanner writes. That is not a pass, and no reason to
# compare with the published image either.
#
# No-regression mode: BASELINE is a ci/scan.sh output directory for the image
# that is currently published (same platform). When it is set, the gate still
# reports every blocking finding, but fails only on findings the published
# image does not already have. A candidate that is no worse than what users
# run today must be able to ship, or a gate meant to keep images clean ends up
# keeping the older, more vulnerable image live (and freezes base-image and
# Arti updates with it). The published image has a finding if a scanner reports
# the same vulnerability in the same package there.
set -euo pipefail
shopt -s inherit_errexit   # a jq that fails inside "$(...)" stops the script too

out=${1:?usage: gate.sh OUTDIR [ALLOWLIST]}
allowlist=${2:-$(dirname "$0")/allowlist.txt}
baseline=${BASELINE:-}
today=$(date -u +%F)

rm -f "$out/gate.txt"

# A report without findings must be a scan that found none. (-s: for an empty
# file, "jq -e" of jq 1.6 succeeds.)
for dir in "$out" ${baseline:+"$baseline"}; do
  jq -es 'length == 1 and (.[0] | .SchemaVersion == 2 and (.Results | type == "array" and length > 0))' "$dir/trivy.json" >/dev/null \
    || { echo "gate.sh: $dir/trivy.json is missing or not a complete Trivy report" >&2; exit 2; }
  jq -es 'length == 1 and (.[0] | (.matches | type == "array") and (.distro.name // "") != "")' "$dir/grype.json" >/dev/null \
    || { echo "gate.sh: $dir/grype.json is missing or not a complete Grype report" >&2; exit 2; }
done

# Allowlist: "ID YYYY-MM-DD reason...". Expired or malformed lines don't apply.
declare -A allowed=()
expired=()
if [[ -f "$allowlist" ]]; then
  while read -r id expiry reason || [[ -n "$id" ]]; do   # also a last line without a newline
    [[ -z "${id:-}" || "$id" == \#* ]] && continue
    if [[ ! "$expiry" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ || -z "${reason:-}" ]]; then
      echo "gate.sh: ignoring malformed allowlist line for $id (need: ID YYYY-MM-DD reason)" >&2
      continue
    fi
    if [[ "$expiry" < "$today" ]]; then expired+=("$id (expired $expiry)"); continue; fi
    allowed[$id]="$expiry $reason"
  done < "$allowlist"
fi

# One line per fixable HIGH/CRITICAL finding in a scan directory:
#   tool|id|aliases|severity|package|installed|fixed
#
# Trivy reports one ID per finding, so a waiver or baseline entry written with
# Grype's ID for the same vulnerability (a GHSA for Trivy's CVE) would not
# match it. Grype's alias groups from the same scan fill that in.
fixable() { rows "$1" '"HIGH","CRITICAL"' '"High","Critical"'; }
unrated() { rows "$1" '"UNKNOWN",""' '"Unknown",""'; }
rows() { # SCANDIR TRIVY-SEVERITIES GRYPE-SEVERITIES
  jq -r --slurpfile grype "$1/grype.json" '
    ($grype[0].matches | map([.vulnerability.id] + [.relatedVulnerabilities[]?.id])) as $groups
    | .Results[]?.Vulnerabilities[]?
    | select((.Severity // "") as $s | ['"$2"'] | index($s))
    | select((.FixedVersion // "") != "")
    | .VulnerabilityID as $id
    | ([$groups[] | select(index($id)) | .[]] | unique - [$id] | join(",")) as $aliases
    | ["trivy", $id, $aliases, (.Severity // "UNKNOWN"), .PkgName, .InstalledVersion, .FixedVersion] | join("|")' \
    "$1/trivy.json"
  jq -r '.matches[]
    | select((.vulnerability.severity // "") as $s | ['"$3"'] | index($s))
    | select(.vulnerability.fix.state == "fixed")
    | ["grype", .vulnerability.id, ([.relatedVulnerabilities[]?.id] | join(",")),
       (.vulnerability.severity | ascii_upcase), .artifact.name, .artifact.version,
       (.vulnerability.fix.versions | join(","))] | join("|")' \
    "$1/grype.json"
}

# The IDs (and aliases) that the published image already carries, by package.
declare -A carried=()
if [[ -n "$baseline" ]]; then
  found=$(fixable "$baseline")
  while IFS='|' read -r _ id aliases _ pkg _; do
    [[ -z "${id:-}" ]] && continue
    for x in "$id" ${aliases//,/ }; do carried["$x $pkg"]=1; done
  done <<<"$found"
fi

blocking=()   # new findings: these fail the gate
inherited=()  # also blocking under the strict policy, but already published
waived=()
found=$(fixable "$out")
while IFS='|' read -r tool id aliases sev pkg ver fix; do
  [[ -z "${tool:-}" ]] && continue
  hit=""
  for candidate in "$id" ${aliases//,/ }; do
    [[ -n "${allowed[$candidate]:-}" ]] && { hit=$candidate; break; }
  done
  row="| $tool | $id | $sev | $pkg | $ver | $fix |"
  if [[ -n "$hit" ]]; then waived+=("$row allowlisted as $hit until ${allowed[$hit]%% *} |"); continue; fi
  old=""
  for candidate in "$id" ${aliases//,/ }; do
    [[ -n "${carried["$candidate $pkg"]:-}" ]] && { old=1; break; }
  done
  if [[ -n "$old" ]]; then inherited+=("$row"); else blocking+=("$row"); fi
done <<<"$found"

found=$(unrated "$out" | awk -F'|' '{ printf "| %s | %s | %s | %s | %s | %s |\n", $1, $2, $4, $5, $6, $7 }' | sort -u)
unrated_rows=()
[[ -z "$found" ]] || mapfile -t unrated_rows <<<"$found"
echo "${#unrated_rows[@]}" > "$out/unrated.txt"

if (( ${#blocking[@]} )); then result=fail
elif (( ${#inherited[@]} )); then result=pass-no-regression
else result=pass
fi
echo "$result" > "$out/gate.txt"

count() { # tool -> unique IDs per severity
  case $1 in
    trivy) jq -r '[.Results[]?.Vulnerabilities[]?] | unique_by(.VulnerabilityID) | group_by(.Severity)
             | map("\(.[0].Severity)=\(length)") | join(" ")' "$out/trivy.json" ;;
    grype) jq -r '[.matches[]] | unique_by(.vulnerability.id) | group_by(.vulnerability.severity)
             | map("\(.[0].vulnerability.severity | ascii_upcase)=\(length)") | join(" ")' "$out/grype.json" ;;
  esac
}

table() { # title rows...
  local title=$1; shift
  echo; echo "**$title**"; echo
  echo "| Tool | ID | Severity | Package | Installed | Fixed in |"; echo "|---|---|---|---|---|---|"
  printf '%s\n' "$@" | sort -u
}

{
  case $result in
    pass) echo "### Vulnerability gate: PASS" ;;
    pass-no-regression) echo "### Vulnerability gate: PASS (no regression; fixable findings remain)" ;;
    fail) echo "### Vulnerability gate: FAIL" ;;
  esac
  echo
  echo "| Scanner | Unique findings by severity |"
  echo "|---|---|"
  echo "| Trivy | $(count trivy | sed 's/^$/none/') |"
  echo "| Grype | $(count grype | sed 's/^$/none/') |"
  echo
  echo "Policy: fail on HIGH or CRITICAL with a fix available; unfixed findings are reported only."
  if [[ -n "$baseline" ]]; then
    echo "No-regression mode: only findings the published image does not already have fail the gate."
  fi
  if (( ${#blocking[@]} )); then table "Blocking findings" "${blocking[@]}"; fi
  if (( ${#inherited[@]} )); then
    table "Fixable, but already in the published image (not blocking; fix them next)" "${inherited[@]}"
  fi
  if (( ${#unrated_rows[@]} )); then
    table "Fixable, not yet rated (not blocking; a rebuild or dependency bump clears them)" "${unrated_rows[@]}"
  fi
  if (( ${#waived[@]} )); then
    echo; echo "**Allowlisted**"; echo
    echo "| Tool | ID | Severity | Package | Installed | Fixed in | Waiver |"; echo "|---|---|---|---|---|---|---|"
    printf '%s\n' "${waived[@]}" | sort -u
  fi
  if (( ${#expired[@]} )); then
    echo; echo "Expired allowlist entries (no longer applied): ${expired[*]}"
  fi
} > "$out/summary.md"

cat "$out/summary.md"
[[ "$result" != fail ]]
