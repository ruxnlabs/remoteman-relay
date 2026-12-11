#!/bin/sh
# No commit message, and no pull request's title or text, names an AI tool as an author.
#
#     check-attribution.sh [BASE HEAD]
#
# Reads the messages of the commits in BASE..HEAD, and the pull request's title and text from
# PR_TITLE and PR_BODY when they're set. Fails, and prints each line it found, on:
#
#   - a Co-authored-by line that names Claude or Anthropic
#   - a "Generated with Claude Code" line
#   - the address noreply@anthropic.com
#
# A sentence in your own words about how a change was made is fine. These are the lines a tool
# adds by itself. In Claude Code they're turned off with "attribution": {"commit": "", "pr": ""}
# in its settings.
set -eu

pattern='co-authored-by:.*(claude|anthropic)|generated with \[?claude|noreply@anthropic\.com'
found=0

check() { # NAME, the text on stdin. Fails when it finds a line.
    lines=$(grep -inE "$pattern") || return 0
    printf '%s\n' "$lines" | while IFS= read -r line; do
        printf '%s: %s\n' "$1" "$line"
    done
    return 1
}

if [ $# -eq 2 ]; then
    for commit in $(git rev-list "$1..$2"); do
        git log -1 --format=%B "$commit" | check "commit $(git rev-parse --short "$commit")" || found=1
    done
elif [ $# -ne 0 ]; then
    echo "usage: check-attribution.sh [BASE HEAD]" >&2
    exit 2
fi
[ -z "${PR_TITLE:-}" ] || printf '%s\n' "$PR_TITLE" | check "the pull request's title" || found=1
[ -z "${PR_BODY:-}" ] || printf '%s\n' "$PR_BODY" | check "the pull request's text" || found=1

if [ "$found" -ne 0 ]; then
    echo "Take these lines out: commits and pull requests here don't credit an AI tool as an author." >&2
    exit 1
fi
