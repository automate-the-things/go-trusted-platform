#!/usr/bin/env bash
# repro-compare_test.sh: the tests of scripts/repro-compare.sh
# (docs/plans/3451.md slice 2). Run from anywhere:
#
#   scripts/repro-compare_test.sh
#
# Each case builds two asset directories in a temporary directory, runs the
# comparison and asserts its exit status and the exact lines it prints. The
# last case builds a Go binary without -trimpath, so it needs go on PATH.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
COMPARE=$HERE/repro-compare.sh
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# The builder strings the cases pass, so none depends on the job's own; the
# cases of the default strings set the job's own instead.
BUILDER=(--checkout /work/leg-a/go-trusted-platform --home /var/lib/home-a
	--user leg-a-builder --host leg-a-host.example)

failures=0
fail() {
	echo "FAIL: $*" >&2
	failures=$((failures + 1))
}

# expect <name> <status> <expected stdout> -- <compare args...>
expect() {
	local name=$1 want_rc=$2 want_out=$3 out rc=0
	shift 4
	out=$("$COMPARE" "$@" 2>"$TMP/stderr") || rc=$?
	if ((rc != want_rc)); then
		fail "$name: exit $rc, want $want_rc; stdout: $out; stderr: $(<"$TMP/stderr")"
		return
	fi
	if [[ $out != "$want_out" ]]; then
		fail "$name: stdout:
$out
want:
$want_out"
		return
	fi
	echo "ok: $name"
}

# assets <dir>: a release directory, the same bytes on every call.
assets() {
	mkdir -p "$1/sub"
	printf 'platformd\0\1\2binary' >"$1/platformd-0.1.0-linux-amd64"
	printf 'platformctl\0\3\4binary' >"$1/platformctl-0.1.0-linux-amd64"
	printf 'abc  platformd-0.1.0-linux-amd64\n' >"$1/platformd-0.1.0-linux-amd64.sha256"
	printf 'nested' >"$1/sub/file with space"
}

fresh() {
	rm -rf "$TMP/a" "$TMP/b"
	assets "$TMP/a"
	assets "$TMP/b"
}

fresh
expect "identical directories pass" 0 "" -- "${BUILDER[@]}" "$TMP/a" "$TMP/b"

fresh
printf 'platformd\0\1\3binary' >"$TMP/b/platformd-0.1.0-linux-amd64"
expect "a changed byte fails naming the file" 1 \
	"differs platformd-0.1.0-linux-amd64" -- "${BUILDER[@]}" "$TMP/a" "$TMP/b"

fresh
rm "$TMP/b/platformctl-0.1.0-linux-amd64"
expect "a missing file fails naming the file" 1 \
	"missing platformctl-0.1.0-linux-amd64" -- "${BUILDER[@]}" "$TMP/a" "$TMP/b"

fresh
printf 'x' >"$TMP/b/sub/gatewayd-0.1.0-linux-arm64"
expect "an extra file fails naming the file" 1 \
	"extra sub/gatewayd-0.1.0-linux-arm64" -- "${BUILDER[@]}" "$TMP/a" "$TMP/b"

fresh
rm "$TMP/b/platformctl-0.1.0-linux-amd64"
printf 'x' >"$TMP/b/extra"
printf 'changed' >"$TMP/b/sub/file with space"
printf 'changed' >"$TMP/b/platformd-0.1.0-linux-amd64.sha256"
expect "every finding is named" 1 "missing platformctl-0.1.0-linux-amd64
extra extra
differs platformd-0.1.0-linux-amd64.sha256
differs sub/file with space" -- "${BUILDER[@]}" "$TMP/a" "$TMP/b"

# leak <kind> <value>: both legs' platformd hold <value> among binary bytes.
leak() {
	fresh
	printf '\177ELF\0\0%s\0\1' "$2" >"$TMP/a/platformd-0.1.0-linux-amd64"
	cp "$TMP/a/platformd-0.1.0-linux-amd64" "$TMP/b/platformd-0.1.0-linux-amd64"
	expect "a binary holding the builder's $1 fails naming the file" 1 \
		"leaks a/platformd-0.1.0-linux-amd64 $1 $2
leaks b/platformd-0.1.0-linux-amd64 $1 $2" -- "${BUILDER[@]}" "$TMP/a" "$TMP/b"
}
leak checkout /work/leg-a/go-trusted-platform
leak home /var/lib/home-a
leak user leg-a-builder
leak host leg-a-host.example

fresh
printf 'built on leg-b-host.example' >"$TMP/b/platformctl-0.1.0-linux-amd64"
cp "$TMP/b/platformctl-0.1.0-linux-amd64" "$TMP/a/platformctl-0.1.0-linux-amd64"
expect "each leg's builder strings are scanned" 1 \
	"leaks a/platformctl-0.1.0-linux-amd64 host leg-b-host.example
leaks b/platformctl-0.1.0-linux-amd64 host leg-b-host.example" -- \
	"${BUILDER[@]}" --host leg-b-host.example "$TMP/a" "$TMP/b"

fresh
expect "a usage error exits 2" 2 "" -- "$TMP/a"
expect "a directory that is absent exits 2" 2 "" -- "${BUILDER[@]}" "$TMP/a" "$TMP/absent"

# stub <name>: a directory for the front of PATH whose command <name> is the
# shell script on stdin.
stub() {
	mkdir -p "$TMP/stub-$1"
	{ echo '#!/bin/sh'; cat; } >"$TMP/stub-$1/$1"
	chmod 0755 "$TMP/stub-$1/$1"
}

# A directory that cannot be listed in full is never compared: a find that
# lists some files and fails, on each side, and a subdirectory neither leg
# can read (root reads every directory, so that one needs another user).
stub find <<EOF
[ "\$(pwd -P)" != "\$FAIL_IN" ] || { printf './platformd-0.1.0-linux-amd64\\0'; exit 1; }
exec "$(command -v find)" "\$@"
EOF
unlistable() { # unlistable <a|b>
	local -x PATH=$TMP/stub-find:$PATH FAIL_IN
	fresh
	FAIL_IN=$(cd "$TMP/$1" && pwd -P)
	expect "a failed listing of directory $1 exits 2" 2 "" -- "${BUILDER[@]}" "$TMP/a" "$TMP/b"
}
unlistable a
unlistable b
if ((EUID != 0)); then
	fresh
	chmod 000 "$TMP/a/sub" "$TMP/b/sub"
	expect "an unreadable subdirectory in both exits 2" 2 "" -- "${BUILDER[@]}" "$TMP/a" "$TMP/b"
	chmod 755 "$TMP/a/sub" "$TMP/b/sub"
fi

# A scan or a comparison that fails is not a clean one: grep and cmp exit 2
# on an error. The findings of the other files are still named.
failing() { # failing <command> <name> <expected stdout>
	local -x PATH=$TMP/stub-$1:$PATH
	expect "$2" 2 "$3" -- "${BUILDER[@]}" "$TMP/a" "$TMP/b"
}
stub grep <<<'exit 2'
stub cmp <<<'exit 2'
fresh
failing grep "a failed scan exits 2" ""
failing cmp "a failed comparison exits 2" ""
printf 'x' >"$TMP/b/extra"
failing grep "a failed scan keeps the findings" "extra extra"

# A binary in a release tarball leaks as a bare one does, though the
# compressed bytes hold none of its strings.
server=go-trusted-platform-server-0.1.0-linux-amd64.tar.gz
pack() { # pack <dir>: the server tarball of $TMP/server, in <dir>
	tar -C "$TMP/server" --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 \
		-cf - bin | gzip -9n >"$1/$server"
}
mkdir -p "$TMP/server/bin"
fresh
printf '\177ELF\0\0clean\0\1' >"$TMP/server/bin/platformd"
pack "$TMP/a"
pack "$TMP/b"
expect "a clean tarball passes" 0 "" -- "${BUILDER[@]}" "$TMP/a" "$TMP/b"
printf '\177ELF\0\0/work/leg-a/go-trusted-platform/cmd/main.go\0\1' >"$TMP/server/bin/platformd"
pack "$TMP/a"
pack "$TMP/b"
if grep -qaF /work/leg-a "$TMP/a/$server"; then
	fail "the compressed tarball holds the path in the clear, so the case proves nothing"
fi
expect "a binary in a tarball holding the checkout fails naming the tarball" 1 \
	"leaks a/$server checkout /work/leg-a/go-trusted-platform
leaks b/$server checkout /work/leg-a/go-trusted-platform" -- "${BUILDER[@]}" "$TMP/a" "$TMP/b"
fresh
printf '\x1f\x8bnot gzip' >"$TMP/a/$server"
cp "$TMP/a/$server" "$TMP/b/$server"
expect "a tarball that does not decompress exits 2" 2 "" -- "${BUILDER[@]}" "$TMP/a" "$TMP/b"

# The gzip signature: a file too short to hold it is no gzip file, and a file
# whose first bytes cannot be read is not taken for one that is not gzip.
fresh
: >"$TMP/a/empty"
printf '\x1f' >"$TMP/a/one-byte"
cp "$TMP/a/empty" "$TMP/a/one-byte" "$TMP/b/"
expect "files shorter than the gzip signature pass" 0 "" -- "${BUILDER[@]}" "$TMP/a" "$TMP/b"
stub od <<<'exit 1'
fresh
pack "$TMP/a"
pack "$TMP/b"
failing od "a failed read of the gzip signature exits 2" ""

# A match in one form of a tarball does not hide that the other could not be
# read: this grep is the real one, but the compressed file is absent to it. Only
# the string that matches is given, as one that does not fails the scan anyway.
stub grep <<EOF
for arg; do
	shift
	case \$arg in */$server) arg=\$arg.absent ;; esac
	set -- "\$@" "\$arg"
done
exec "$(command -v grep)" "\$@"
EOF
PATH=$TMP/stub-grep:$PATH expect "a leak beside a failed scan is named and exits 2" 2 \
	"leaks a/$server checkout /work/leg-a/go-trusted-platform
leaks b/$server checkout /work/leg-a/go-trusted-platform" -- \
	--checkout /work/leg-a/go-trusted-platform "$TMP/a" "$TMP/b"

# The script's own temporary files are no assets, wherever TMPDIR puts them:
# in either directory, by a relative path or through a symbolic link.
inside() { # inside <TMPDIR> <name>
	local -x TMPDIR=$1
	expect "a TMPDIR $2 is not compared" 0 "" -- "${BUILDER[@]}" "$TMP/a" "$TMP/b"
}
fresh
inside "$TMP/a" "that is directory a"
inside "$TMP/b/sub" "inside directory b"
ln -s "$TMP/a/sub" "$TMP/link-to-a"
inside "$TMP/link-to-a" "linked into directory a"
pushd "$TMP" >/dev/null
inside b "relative to the working directory"
popd >/dev/null
printf 'x' >"$TMP/b/sub/extra"
TMPDIR=$TMP/b/sub expect "a file beside the temporary directory is still compared" 1 \
	"extra sub/extra" -- "${BUILDER[@]}" "$TMP/a" "$TMP/b"

fresh
TMPDIR=$TMP/absent expect "no temporary directory exits 2" 2 "" -- "${BUILDER[@]}" "$TMP/a" "$TMP/b"
if [[ $(<"$TMP/stderr") != *"repro-compare: cannot create a temporary directory"* ]]; then
	fail "no temporary directory is not explained: $(<"$TMP/stderr")"
fi

# With no builder option the strings are the job's own: the git top level (the
# working directory outside a checkout), $HOME, `id -un` and `uname -n`.
stub id <<<'[ "$*" = -un ] && echo own-builder'
stub uname <<<'[ "$*" = -n ] && echo own-host.example'
mkdir -p "$TMP/own-checkout/scripts" "$TMP/own-workdir"
git init -q "$TMP/own-checkout"
own() { # own <kind> <value> <working directory>
	local -x HOME=/var/lib/own-home PATH=$TMP/stub-id:$TMP/stub-uname:$PATH
	fresh
	printf '\177ELF\0\0%s\0\1' "$2" >"$TMP/a/platformd-0.1.0-linux-amd64"
	cp "$TMP/a/platformd-0.1.0-linux-amd64" "$TMP/b/platformd-0.1.0-linux-amd64"
	pushd "$3" >/dev/null
	expect "with no option the job's own $1 is found from ${3##*/}" 1 \
		"leaks a/platformd-0.1.0-linux-amd64 $1 $2
leaks b/platformd-0.1.0-linux-amd64 $1 $2" -- "$TMP/a" "$TMP/b"
	popd >/dev/null
}
own checkout "$(cd "$TMP/own-checkout" && pwd -P)" "$TMP/own-checkout/scripts"
own checkout "$(cd "$TMP/own-workdir" && pwd -P)" "$(cd "$TMP/own-workdir" && pwd -P)"
own home /var/lib/own-home "$TMP/own-workdir"
own user own-builder "$TMP/own-workdir"
own host own-host.example "$TMP/own-workdir"

# A real Go binary built without -trimpath holds its checkout path; with
# -trimpath and -buildvcs=false it holds none of it.
mod=$TMP/checkout-leg-a/go-trusted-platform
mkdir -p "$mod" "$TMP/gocache"
printf 'module example.com/repro\n\ngo 1.21\n' >"$mod/go.mod"
printf 'package main\n\nfunc main() { panic("repro") }\n' >"$mod/main.go"
rm -rf "$TMP/a" "$TMP/b"
mkdir -p "$TMP/a" "$TMP/b"
gobuild_out() { # gobuild_out <dest> <go build flags...>
	local dest=$1
	shift
	(cd "$mod" && GOCACHE=$TMP/gocache GOFLAGS='' GOWORK=off CGO_ENABLED=0 \
		go build -ldflags='-w -s' "$@" -o "$dest" .)
}
gobuild_out "$TMP/a/platformctl-0.1.0-linux-amd64"
cp "$TMP/a/platformctl-0.1.0-linux-amd64" "$TMP/b/"
expect "a Go binary built without -trimpath leaks its checkout" 1 \
	"leaks a/platformctl-0.1.0-linux-amd64 checkout $mod
leaks b/platformctl-0.1.0-linux-amd64 checkout $mod" -- --checkout "$mod" "$TMP/a" "$TMP/b"
gobuild_out "$TMP/a/platformctl-0.1.0-linux-amd64" -trimpath -buildvcs=false
cp "$TMP/a/platformctl-0.1.0-linux-amd64" "$TMP/b/"
expect "a Go binary built with -trimpath passes" 0 "" -- --checkout "$mod" "$TMP/a" "$TMP/b"

if ((failures)); then
	echo "repro-compare_test: $failures failed" >&2
	exit 1
fi
echo "repro-compare_test: all passed" >&2
