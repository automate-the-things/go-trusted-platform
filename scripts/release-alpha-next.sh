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
#   - <commit> is an ancestor of the highest release tag's commit (a
#     v<major>.<minor>.<patch> without -<pre>): that release covers it.
# A green commit whose CI ends after a later commit's was tagged first is
# still tagged: it takes the next -alpha version (its own pre-release),
# never the version the later commit took, so no green push loses its
# pre-release.
# Otherwise the version is the highest v<major>.<minor>.<patch>[-<pre>] tag
# (git's version sort, a -<pre> sorting before its release) with PATCH
# bumped and -alpha appended, the rule `make release-alpha` follows:
# v0.2.0-alpha -> v0.2.1-alpha, v0.2.1 -> v0.2.2-alpha. Never a version
# lower than the last tag, never +metadata. No version tag at all fails,
# and so does every git lookup that fails: a failed lookup never passes a
# guard.
set -euo pipefail

[ $# -eq 1 ] || { echo "usage: $0 <commit>" >&2; exit 2; }
commit=$(git rev-parse --verify --quiet "$1^{commit}") || { echo "release-alpha-next: $1 is not a commit" >&2; exit 1; }

semver='^v([0-9]+)\.([0-9]+)\.([0-9]+)(-[0-9A-Za-z.-]+)?$'

# A command substitution in an assignment carries git's exit status; a
# process substitution would hide it.
here=$(git tag --list 'v*' --points-at "$commit") || { echo "release-alpha-next: git tag --points-at $commit failed" >&2; exit 1; }
while IFS= read -r t; do
	if [[ $t =~ $semver ]]; then
		echo "release-alpha-next: $commit is already tagged $t; nothing to tag" >&2
		exit 0
	fi
done <<<"$here"

tags=$(git -c versionsort.suffix=- tag --list 'v*' --sort=-v:refname) || { echo "release-alpha-next: git tag --list failed" >&2; exit 1; }
last=
release=
while IFS= read -r t; do
	if [[ $t =~ $semver ]]; then
		[ -n "$last" ] || last=$t
		if [ -z "${BASH_REMATCH[4]}" ]; then
			release=$t
			break
		fi
	fi
done <<<"$tags"
[ -n "$last" ] || { echo "release-alpha-next: no v<major>.<minor>.<patch> tag to bump" >&2; exit 1; }

if [ -n "$release" ]; then
	release_commit=$(git rev-parse --verify "refs/tags/$release^{commit}") || { echo "release-alpha-next: cannot resolve $release" >&2; exit 1; }
	# merge-base --is-ancestor: 0 = an ancestor, 1 = not one, anything
	# else = git failed, which ends the script nonzero.
	rc=0
	git merge-base --is-ancestor "$commit" "$release_commit" || rc=$?
	case $rc in
	0)
		echo "release-alpha-next: $commit is covered by release $release ($release_commit); nothing to tag" >&2
		exit 0
		;;
	1) ;;
	*)
		echo "release-alpha-next: git merge-base failed ($rc)" >&2
		exit "$rc"
		;;
	esac
fi

[[ $last =~ $semver ]]
echo "v${BASH_REMATCH[1]}.${BASH_REMATCH[2]}.$((BASH_REMATCH[3] + 1))-alpha"
