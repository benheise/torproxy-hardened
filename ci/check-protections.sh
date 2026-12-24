#!/usr/bin/env bash
# Report whether the repository settings that put a person between a push to
# main and a released image are switched on. They live in GitHub's settings,
# not in the repository, so nothing else notices if they are missing or get
# removed:
#   - a ruleset on main that requires pull requests and green checks
#     (.github/rulesets/main.json)
#   - a required reviewer on the `release` environment
# Opens a tracking issue while either is off, and closes it when both are on.
#
# Env: GH_TOKEN, GH_REPO (owner/repo), RUN_URL. Needs gh, and for ci/alert.sh
# the `issues: write` permission.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
title="Repository protections are not switched on"
missing=()
unknown=0

if rules=$(gh api "repos/$GH_REPO/rules/branches/main" --jq 'map(.type) | join(",")'); then
  if [[ ",$rules," != *,pull_request,* || ",$rules," != *,required_status_checks,* ]]; then
    missing+=("- \`main\` has no ruleset requiring pull requests and status checks. Import \`.github/rulesets/main.json\` (Settings > Rules > Rulesets > New ruleset > Import a ruleset).")
  fi
else
  echo "::warning::Could not read the branch rules."; unknown=1
fi

if reviewers=$(gh api "repos/$GH_REPO/environments/release" \
    --jq '[.protection_rules[]? | select(.type == "required_reviewers")] | length'); then
  if [[ "$reviewers" == 0 ]]; then
    missing+=("- The \`release\` environment has no required reviewer, so \`latest\` and \`bridges\` move without approval. Add one under Settings > Environments > release, and limit deployment branches to \`main\`.")
  fi
else
  echo "::warning::Could not read the release environment."; unknown=1
fi

if (( ${#missing[@]} )); then
  printf '%s\n' "${missing[@]}"
  "$here/alert.sh" open "$title" "As of ${RUN_URL:-this run}, a push to \`main\` is built, signed and released with no human step:

$(printf '%s\n' "${missing[@]}")

Until both are on, run host-side updaters with \`MODE=notify\`."
elif (( ! unknown )); then
  echo "Ruleset and release reviewer are in place."
  "$here/alert.sh" close "$title" "Resolved: the ruleset and the release reviewer are in place (${RUN_URL:-this run})."
fi
