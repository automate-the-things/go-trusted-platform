#!/usr/bin/env bash
# release-alpha-next.sh: the -alpha tag a green push to main publishes
# (handbook release-versioning.md §5, owner ruling 2123; #3462).
# .github/workflows/release-on-push.yml runs it on the commit main's CI
# passed, before it pushes the tag.
#
#   release-alpha-next.sh <commit>
#
# Prints the tag to create on <commit>, or nothing (exit 0, the reason on
# stderr) when <commit> needs no tag:
#   - a v* tag already names <commit> (a hand `make release-alpha` tag, or
#     a re-run): it is never tagged twice;
#   - <commit> is an ancestor of the highest tag's commit: a newer main
#     commit is already released, and an older one never takes a higher
#     version.
# Otherwise the version is the highest v<major>.<minor>.<patch>[-<pre>] tag
# (git's version sort, a -<pre> sorting before its release) with PATCH
# bumped and -alpha appended, the rule `make release-alpha` follows:
# v0.2.0-alpha -> v0.2.1-alpha, v0.2.1 -> v0.2.2-alpha. Never a version
# lower than the last tag, never +metadata. No version tag at all fails.
set -euo pipefail

[ $# -eq 1 ] || { echo "usage: $0 <commit>" >&2; exit 2; }
commit=$(git rev-parse --verify --quiet "$1^{commit}") || { echo "release-alpha-next: $1 is not a commit" >&2; exit 1; }

semver='^v([0-9]+)\.([0-9]+)\.([0-9]+)(-[0-9A-Za-z.-]+)?$'

mapfile -t here < <(git tag --list 'v*' --points-at "$commit")
for t in "${here[@]}"; do
	if [[ $t =~ $semver ]]; then
		echo "release-alpha-next: $commit is already tagged $t; nothing to tag" >&2
		exit 0
	fi
done

last=
while IFS= read -r t; do
	if [[ $t =~ $semver ]]; then
		last=$t
		break
	fi
done < <(git -c versionsort.suffix=- tag --list 'v*' --sort=-v:refname)
[ -n "$last" ] || { echo "release-alpha-next: no v<major>.<minor>.<patch> tag to bump" >&2; exit 1; }

last_commit=$(git rev-parse --verify "refs/tags/$last^{commit}")
if git merge-base --is-ancestor "$commit" "$last_commit"; then
	echo "release-alpha-next: $commit is older than $last ($last_commit); nothing to tag" >&2
	exit 0
fi

[[ $last =~ $semver ]]
echo "v${BASH_REMATCH[1]}.${BASH_REMATCH[2]}.$((BASH_REMATCH[3] + 1))-alpha"
