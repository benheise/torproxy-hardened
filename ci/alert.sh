#!/usr/bin/env bash
# Keep one tracking issue per problem open while it lasts, so a failed main or
# scheduled run is never silent (issues notify the repository's watchers).
#
#   ci/alert.sh open  TITLE BODY   open the issue, or comment on the open one
#   ci/alert.sh once  TITLE BODY   open the issue unless it is already open
#   ci/alert.sh close TITLE BODY   close it with a comment, if it is open
#
# The issue is assigned to OWNER and its text mentions them, because a
# repository's own owner is not necessarily watching it: an unassigned issue
# from a bot can sit there unseen.
#
# Only issues that the workflows opened count (author github-actions[bot]): on a
# public repository anyone can open an issue with the same title.
#
# Env: GH_TOKEN, GH_REPO (owner/repo), OWNER (login to assign and mention;
# default: the repository owner). Needs gh and the `issues: write` permission.
set -euo pipefail

cmd=${1:?usage: alert.sh open|once|close TITLE BODY}
title=${2:?usage: alert.sh open|once|close TITLE BODY}
body=${3:?usage: alert.sh open|once|close TITLE BODY}
owner=${OWNER:-${GH_REPO%%/*}}

# Exact-title match among open issues (the search API matches loosely).
num=$(gh api --paginate "repos/$GH_REPO/issues?state=open&per_page=100" \
  --jq '.[] | select(.pull_request == null and .user.login == "github-actions[bot]") | [.number, .title] | @tsv' \
  | awk -F'\t' -v t="$title" '$2 == t { print $1 }' | sed -n 1p)

case $cmd in
  open|once)
    if [[ $cmd == once && -n "$num" ]]; then echo "issue #$num is already open"; exit 0; fi
    body="$body

cc @$owner"
    if [[ -n "$num" ]]; then
      gh api "repos/$GH_REPO/issues/$num/comments" -f body="$body" --jq '.html_url'
    else
      gh api "repos/$GH_REPO/issues" -f title="$title" -f body="$body" -f "assignees[]=$owner" --jq '.html_url'
    fi
    ;;
  close)
    [[ -n "$num" ]] || exit 0
    gh api "repos/$GH_REPO/issues/$num/comments" -f body="$body" --jq '.html_url'
    gh api -X PATCH "repos/$GH_REPO/issues/$num" -f state=closed -f state_reason=completed --jq '.state'
    ;;
  *) echo "usage: alert.sh open|once|close TITLE BODY" >&2; exit 2 ;;
esac
