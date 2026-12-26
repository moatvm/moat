#!/bin/sh
# Checks that every commit in BASE..HEAD, merges included, has a sign-off (CONTRIBUTING.md, "Sign your work").
#
# The name need not be the author's: a commit made by a coding agent is signed off by the person who sends it.
#
# usage: check-signoff.sh BASE [HEAD]
set -eu

base=${1:?usage: check-signoff.sh BASE [HEAD]}
head=${2:-HEAD}

commits=$(git rev-list --reverse "$base..$head")
total=0
missing=0
for commit in $commits; do
	total=$((total + 1))
	# Git decides what a trailer is, so a sign-off somewhere in the text does not count.
	if ! git log -1 --format='%(trailers:key=Signed-off-by,valueonly)' "$commit" |
		grep -Eq '^[^<>]*[^<> ] <[^<> ]+@[^<> ]+>$'; then
		missing=$((missing + 1))
		# %f is the subject with only letters, digits, dots, dashes and underscores. The raw one is the contributor's
		# text, and a CI log takes commands from what is printed.
		git log -1 --format='no sign-off: %h %f' "$commit" >&2
	fi
done

if [ "$missing" -gt 0 ]; then
	cat >&2 <<EOF

$missing of $total commits have no line "Signed-off-by: Your Name <you@example.com>" at the end of the message.
Add it with \`git commit --amend -s\` for the last commit or \`git rebase --signoff main\` for a branch, and push with
--force-with-lease. What it means: CONTRIBUTING.md, "Sign your work".
EOF
	exit 1
fi
echo "All $total commits are signed off."
