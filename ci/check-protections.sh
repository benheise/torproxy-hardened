#!/usr/bin/env bash
# Report whether the repository settings that put a person between a push to
# main and a released image are switched on. They live in GitHub's settings,
# not in the repository, so nothing else notices if they are missing or get
# removed:
#   - a ruleset on main that requires pull requests and green checks
#     (.github/rulesets/main.json)
#   - a required reviewer on the `release` environment
# The same for the variable ALLOW_ROLLBACK, if it was left at 1 after a rollback
# (see ci/publish.sh). Opens a tracking issue while something is off, and closes
# it when all is well.
#
# Env: GH_TOKEN, GH_REPO (owner/repo), RUN_URL, ALLOW_ROLLBACK. Needs gh, and
# for ci/alert.sh the `issues: write` permission.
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
    missing+=("- The \`release\` environment has no required reviewer, so \`latest\` and \`bridges\` move without approval: a push to \`main\` is released with no human step. Add one under Settings > Environments > release, and limit deployment branches to \`main\`.")
  fi
else
  echo "::warning::Could not read the release environment."; unknown=1
fi

if [[ "${ALLOW_ROLLBACK:-}" == 1 ]]; then
  missing+=("- The repository variable \`ALLOW_ROLLBACK\` is 1, so any run can move a tag back to an older image. Delete it once the rollback is done (Settings > Secrets and variables > Actions > Variables).")
fi

if (( ${#missing[@]} )); then
  printf '%s\n' "${missing[@]}"
  "$here/alert.sh" open "$title" "As of ${RUN_URL:-this run}, something that protects the released images is off:

$(printf '%s\n' "${missing[@]}")

Until that is changed, run host-side updaters with \`MODE=notify\`."
elif (( ! unknown )); then
  echo "Ruleset and release reviewer are in place, and tags can't move back."
  "$here/alert.sh" close "$title" "Resolved: the ruleset and the release reviewer are in place (${RUN_URL:-this run})."
fi
