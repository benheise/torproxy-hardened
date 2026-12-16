#!/usr/bin/env bash
# Succeed only if every named job of this workflow run concluded "success".
#
#   ci/require-jobs.sh "Build amd64" "Build arm64" "Smoke amd64" "Smoke arm64"
#
# The publish job uses this so that each image variant ships on its own
# results. A job-level `needs:` on the build matrix would make one variant's
# failure block the other: a finding in the bridges variant's dependencies
# would then keep the default image (`latest`) from being updated.
#
# Env: GH_TOKEN, GH_REPO (owner/repo), RUN_ID. Needs gh and jq, and the
# `actions: read` permission.
set -euo pipefail

: "${GH_REPO:?GH_REPO is required}" "${RUN_ID:?RUN_ID is required}"
[[ $# -gt 0 ]] || { echo "usage: require-jobs.sh JOB-NAME..." >&2; exit 2; }

# filter=latest: for a re-run, the most recent execution of each job.
jobs=$(gh api --paginate "repos/$GH_REPO/actions/runs/$RUN_ID/jobs?filter=latest&per_page=100" \
  --jq '.jobs[] | [.name, (.conclusion // .status)] | @tsv')

failed=0
for name in "$@"; do
  result=$(awk -F'\t' -v n="$name" '$1 == n { print $2 }' <<<"$jobs" | sed -n 1p)
  if [[ "$result" == success ]]; then
    echo "ok    $name"
  else
    echo "FAIL  $name: ${result:-not found}"
    failed=1
  fi
done
if (( failed )); then
  echo "::error::This variant's build or smoke test did not pass; it is not published."
  exit 1
fi
