#!/usr/bin/env bash
# build-webui_test.sh: the tests of the build with the tag webui
# (docs/plans/4059.md). `make test-webui` runs it with that build's tag set:
#
#   scripts/build-webui_test.sh "<tags, webui included>"
#
# It works in a temporary copy of the tree, so a console staged in the checkout
# is neither used nor changed. It asserts that the build fails with no bundle
# and with one that has no index.html, then stages a stub bundle, tests every
# package that has a file under the tag, and builds platformd.
set -euo pipefail

tags=${1:?usage: build-webui_test.sh "<build tags>"}
case " $tags " in
*" webui "*) ;;
*)
	echo "build-webui_test: the tag set does not hold webui: $tags" >&2
	exit 2
	;;
esac

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
TREE=$TMP/tree
DIST=$TREE/pkg/webserver/embed/dist
MARKER=build-webui-test-stub-console

die() {
	echo "FAIL: $*" >&2
	exit 1
}

# The files git knows or would add, as they are in the checkout. A file that is
# deleted and not yet committed is still listed, and is left out.
mkdir "$TREE"
cd "$ROOT"
git -c safe.directory='*' ls-files -z --cached --others --exclude-standard >"$TMP/listed"
while IFS= read -r -d '' file; do
	if [[ -e $file || -L $file ]]; then
		printf '%s\0' "$file"
	fi
done <"$TMP/listed" >"$TMP/files"
tar -cf "$TMP/tree.tar" --null --no-recursion -T "$TMP/files"
tar -xf "$TMP/tree.tar" -C "$TREE"
rm "$TMP/tree.tar"
cd "$TREE"
[[ ! -e $DIST ]] || die "git tracks a file of $DIST"

# refused <case> <pattern the compiler names>
refused() {
	local out
	if out=$(go build -buildvcs=false -tags "$tags" -o "$TMP/platformd" ./cmd/platformd 2>&1); then
		die "$1: the webui build compiled"
	fi
	[[ $out == *"embed_web.go"*"pattern $2: "* ]] || die "$1: the compiler does not name $2: $out"
	echo "ok: $1"
}

refused "no bundle is refused" all:dist
mkdir -p "$DIST"
refused "an empty dist is refused" all:dist
echo asset >"$DIST/app.js"
refused "a bundle without its page is refused" dist/index.html

mkdir -p "$DIST/_next/static/_build"
echo "<html><body>$MARKER</body></html>" >"$DIST/index.html"
echo asset >"$DIST/_next/static/_build/_manifest.js"
echo asset >"$DIST/.hidden"

grep -rlE --include='*.go' '^//go:build .*\bwebui\b' . >"$TMP/tagged" || die "no file is under the tag webui"
mapfile -t packages < <(xargs -d '\n' dirname <"$TMP/tagged" | sort -u)
go test -count=1 -tags "$tags" "${packages[@]}"

go build -buildvcs=false -tags "$tags" -o "$TMP/platformd" ./cmd/platformd
grep -qaF "$MARKER" "$TMP/platformd" || die "platformd does not hold the staged console"
echo "ok: platformd holds the staged console"
echo "build-webui_test: all passed" >&2
