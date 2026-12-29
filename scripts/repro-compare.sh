#!/usr/bin/env bash
# repro-compare.sh: compares the assets two builds of one commit made
# (scripts/release-assets.sh build, docs/plans/3451.md) and fails naming each
# file that is not reproducible.
#
#   repro-compare.sh [options] <dir-a> <dir-b>
#
# Every regular file under <dir-a> and <dir-b> is taken by its path relative
# to its directory. A file in <dir-a> that <dir-b> lacks is "missing", a file
# in <dir-b> that <dir-a> lacks is "extra", and a file in both whose bytes
# differ "differs". Every file of both directories is then scanned for each
# builder string, and a file holding one "leaks" it: a reproducible asset
# holds nothing of the job that built it. A gzip file (the server tarball,
# the SDK package) is known by its magic bytes and scanned both as it is and
# decompressed, since compression hides the strings of the files in it.
#
# The builder strings (each option repeats, one value per build leg):
#   --checkout <path>   the checkout path the build ran in
#   --home <path>       the builder's $HOME
#   --user <name>       the builder's user name
#   --host <name>       the builder's host name
# With none of them, the strings are this job's own: the git top level (or
# the working directory), $HOME, `id -un` and `uname -n`. An empty value and
# "/" are ignored. The scan is a byte match, so a short or common user or
# host name matches by chance: the build legs run under distinctive names.
#
# Output: one line a finding on stdout, by kind in this order and by file,
#   missing <file> | extra <file> | differs <file>
#   leaks <a|b>/<file> <kind> <value>
# and the exit status is 0 when there is none, 1 when there is one and 2 on
# a usage error or when the comparison could not be completed (no temporary
# directory, a directory that cannot be listed in full, a file that cannot be
# compared or scanned), which stderr explains. The other files are still
# compared and scanned.
set -euo pipefail

usage() {
	echo "usage: repro-compare.sh [--checkout P] [--home P] [--user N] [--host N] <dir-a> <dir-b>" >&2
	exit 2
}

FORBID_KIND=()
FORBID_VALUE=()
forbid() {
	[[ -n $2 && $2 != / ]] || return 0
	FORBID_KIND+=("$1")
	FORBID_VALUE+=("$2")
}

given=0
while (($#)); do
	case $1 in
	--checkout | --home | --user | --host)
		(($# >= 2)) || usage
		forbid "${1#--}" "$2"
		given=1
		shift 2
		;;
	--) shift; break ;;
	-*) usage ;;
	*) break ;;
	esac
done
(($# == 2)) || usage
A=$1
B=$2
[[ -d $A ]] || { echo "repro-compare: not a directory: $A" >&2; exit 2; }
[[ -d $B ]] || { echo "repro-compare: not a directory: $B" >&2; exit 2; }

if ((!given)); then
	forbid checkout "$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
	forbid home "${HOME:-}"
	forbid user "$(id -un 2>/dev/null || true)"
	forbid host "$(uname -n 2>/dev/null || true)"
fi

export LC_ALL=C

# files <dir>: the relative paths of its regular files, NUL-terminated, sorted.
# Fails when any part of the directory cannot be listed. $WORK, where sort too
# keeps its temporary files, is left out: TMPDIR may be inside the directory.
files() {
	(cd "$1" && find . -samefile "$WORK" -prune -o -type f -print0) | sort -z -T "$WORK"
}

no_work() {
	echo "repro-compare: cannot create a temporary directory in ${TMPDIR:-/tmp}" >&2
	exit 2
}
WORK=$(mktemp -d) || no_work
trap 'rm -rf "$WORK"' EXIT
WORK=$(cd "$WORK" && pwd -P) || no_work # files looks for it from another directory

# The lists go through files, not process substitutions, whose exit status
# the shell discards: a partial list must never be compared.
files "$A" >"$WORK/list-a" || { echo "repro-compare: cannot list every file of $A" >&2; exit 2; }
files "$B" >"$WORK/list-b" || { echo "repro-compare: cannot list every file of $B" >&2; exit 2; }

declare -A IN_A=() IN_B=()
LIST_A=()
LIST_B=()
while IFS= read -r -d '' f; do
	f=${f#./}
	IN_A[$f]=1
	LIST_A+=("$f")
done <"$WORK/list-a"
while IFS= read -r -d '' f; do
	f=${f#./}
	IN_B[$f]=1
	LIST_B+=("$f")
done <"$WORK/list-b"

found=0
report() {
	printf '%s\n' "$*"
	found=1
}

for f in "${LIST_A[@]}"; do
	if [[ -z ${IN_B[$f]+x} ]]; then
		report missing "$f"
	fi
done
for f in "${LIST_B[@]}"; do
	if [[ -z ${IN_A[$f]+x} ]]; then
		report extra "$f"
	fi
done

# cmp and grep exit 1 for a plain "no" and higher when they could not tell.
broken=0
trouble() {
	echo "repro-compare: $*" >&2
	broken=1
}

for f in "${LIST_A[@]}"; do
	[[ -n ${IN_B[$f]+x} ]] || continue
	rc=0
	cmp -s -- "$A/$f" "$B/$f" || rc=$?
	case $rc in
	0) ;;
	1) report differs "$f" ;;
	*) trouble "cannot compare $f (cmp exit $rc)" ;;
	esac
done

# is_gzip <file>: whether it starts with the gzip magic bytes: 0 when it does,
# 1 when it does not (a shorter file included) and 2 when they cannot be read.
is_gzip() {
	local magic
	magic=$(od -An -tx1 -N2 -- "$1") || return 2
	[[ ${magic//[[:space:]]/} == 1f8b ]]
}

scan() {
	local side=$1 dir=$2 f i p rc leaked
	local -a in
	shift 2
	for f in "$@"; do
		in=("$dir/$f")
		rc=0
		is_gzip "$dir/$f" || rc=$?
		case $rc in
		0)
			if gzip -dc <"$dir/$f" >"$WORK/plain"; then
				in+=("$WORK/plain")
			else
				trouble "cannot decompress $side/$f"
			fi
			;;
		1) ;;
		*) trouble "cannot tell whether $side/$f is a gzip file" ;;
		esac
		for i in "${!FORBID_VALUE[@]}"; do
			# One grep an input, and no -q: a match must not hide a
			# failure to read, nor a failure a match in the other input.
			leaked=0
			for p in "${in[@]}"; do
				rc=0
				grep -aF -- "${FORBID_VALUE[$i]}" "$p" >/dev/null || rc=$?
				case $rc in
				0) leaked=1 ;;
				1) ;;
				*) trouble "cannot scan $side/$f for the ${FORBID_KIND[$i]} (grep exit $rc)" ;;
				esac
			done
			if ((leaked)); then
				report leaks "$side/$f" "${FORBID_KIND[$i]}" "${FORBID_VALUE[$i]}"
			fi
		done
	done
}
scan a "$A" "${LIST_A[@]}"
scan b "$B" "${LIST_B[@]}"

if ((broken)); then
	echo "repro-compare: the comparison of $A and $B is incomplete" >&2
	exit 2
fi
if ((found)); then
	echo "repro-compare: $A and $B are not reproducible" >&2
	exit 1
fi
echo "repro-compare: $A and $B match (${#LIST_A[@]} files)" >&2
