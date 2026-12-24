#!/usr/bin/env bash
# Propose the version bump that scripts/bump-versions.sh --apply has written to
# the Dockerfile: commit it to a branch, start the build workflow there and
# open a pull request.
#
#   ci/propose-bump.sh REPORT      REPORT: what bump-versions.sh printed
#
# Does nothing if the Dockerfile is unchanged, or if this bump was proposed
# before, open or closed: one that was declined isn't proposed again. The
# branch is named after the resulting Dockerfile, so a different bump gets its
# own. The proposal comes last, so that a run that was cut off is finished by
# the next one.
#
# The commit is made through the API, so GitHub signs it. If Actions may not
# open pull requests, an issue asks for it instead.
#
# Env: GH_TOKEN, GH_REPO (owner/repo), BASE_SHA (the commit checked out),
#      SERVER (https://github.com). Needs gh, and the permissions contents,
#      pull-requests, issues and actions: write.
set -euo pipefail

report=${1:?usage: propose-bump.sh REPORT}
: "${GH_REPO:?GH_REPO is required}" "${BASE_SHA:?BASE_SHA is required}" "${SERVER:?SERVER is required}"

if git diff --quiet -- Dockerfile; then echo "No new versions."; exit 0; fi
git diff -- Dockerfile
arti=$(sed -n 's/^ARG ARTI_VERSION=//p' Dockerfile)
lyrebird=$(sed -n 's/^ARG LYREBIRD_VERSION=//p' Dockerfile)
id=$(sha256sum Dockerfile | cut -c1-10)
branch="bump/arti-$arti-lyrebird-$lyrebird-$id"
title="build: Arti $arti, lyrebird $lyrebird, dependency pins ($id)"

# Pull requests are in the list of issues too.
titles=$(gh api --paginate "repos/$GH_REPO/issues?state=all&per_page=100" \
  --jq '.[] | select(.user.login == "github-actions[bot]") | .title')
if grep -qxF -e "$title" -e "$title (pull request needed)" <<<"$titles"; then
  echo "Proposed before: $title"
  exit 0
fi

if ! gh api "repos/$GH_REPO/git/ref/heads/$branch" >/dev/null 2>&1; then
  gh api "repos/$GH_REPO/git/refs" -f ref="refs/heads/$branch" -f sha="$BASE_SHA" >/dev/null
fi
blob=$(gh api "repos/$GH_REPO/contents/Dockerfile?ref=$branch" --jq .sha)
if [[ "$blob" != "$(git hash-object Dockerfile)" ]]; then
  gh api -X PUT "repos/$GH_REPO/contents/Dockerfile" -f branch="$branch" -f sha="$blob" \
    -f message="$title" -f content="$(base64 -w0 Dockerfile)" >/dev/null
fi
gh workflow run build.yml --ref "$branch"

body="Automated version bump from \`scripts/bump-versions.sh --apply\`.

\`\`\`
$(cat "$report")
\`\`\`

Before merging:
- Read the [Arti changelog](https://gitlab.torproject.org/tpo/core/arti/-/blob/main/CHANGELOG.md) for TROVE entries (security fixes) and breaking changes.
- If lyrebird changed, check whether its \`go.mod\` already includes the \`LYREBIRD_DEP_BUMPS\` versions and drop entries that are no longer needed.
- If \`LYREBIRD_DEP_BUMPS\` changed, the build runs lyrebird's own tests and govulncheck against the new versions; a red build means the bump isn't safe to take as is.
- The build workflow runs on this branch (started by the bump workflow); its checks show on this PR."
if ! gh pr create --base main --head "$branch" --title "$title" --body "$body"; then
  echo "::warning::Could not open a pull request (Actions may not be allowed to create pull requests); opening an issue instead."
  gh issue create --title "$title (pull request needed)" --body "$body

Create the pull request: $SERVER/$GH_REPO/compare/main...$branch?expand=1"
fi
