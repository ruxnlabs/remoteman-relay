#!/bin/bash
# scripts/check-attribution.sh, on a made-up repo and made-up pull request text.
#
#     bash tests/attribution/run.sh
set -euo pipefail

check=$(cd "$(dirname "$0")/../.." && pwd)/scripts/check-attribution.sh
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cd "$dir"
git init -q -b main .
git config user.name someone
git config user.email someone@example.com

commit() { git commit -q --allow-empty -m "$1"; }
fails=0
expect() { # WANTED STATUS, NAME, then the command
    want=$1 name=$2
    shift 2
    got=0
    "$@" >/dev/null 2>&1 || got=$?
    if [ "$got" -ne "$want" ]; then
        echo "FAIL: $name: status $got, wanted $want"
        fails=1
    fi
}

commit "The first commit"
base=$(git rev-parse HEAD)
commit "A plain change

Co-authored-by: someone else <else@example.com>"
expect 0 "a person as co-author" sh "$check" "$base" HEAD

commit "A change

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
expect 1 "a Claude co-author line" sh "$check" "$base" HEAD
expect 0 "the commits before it" sh "$check" "$base" HEAD~1

base=$(git rev-parse HEAD)
commit "A squashed change

* One part

    co-authored-by: Claude <noreply@anthropic.com>"
expect 1 "an indented line in another case" sh "$check" "$base" HEAD

expect 0 "plain pull request text" env PR_TITLE="Fix the crash" PR_BODY="What changed." sh "$check"
expect 0 "a sentence in the author's words" env PR_BODY="I made this with Claude." sh "$check"
expect 1 "the Generated with line" env PR_BODY="Text.

🤖 Generated with [Claude Code](https://claude.com/claude-code)" sh "$check"
expect 1 "a co-author line in a title" env PR_TITLE="Co-authored-by: Claude <x@anthropic.com>" sh "$check"
expect 2 "one argument" sh "$check" HEAD

[ "$fails" -eq 0 ] && echo "ok"
exit "$fails"
