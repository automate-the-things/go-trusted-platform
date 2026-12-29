#!/usr/bin/env bash
# build-webui_test.sh: the tests of the build with the webui tag, the platformd
# that holds the web console (docs/plans/4059.md slice 1). `make test-webui`
# runs it with the build tags of the Makefile:
#
#   TAGS="$(make -s print-build-tags)" scripts/build-webui_test.sh
#
# It works on a copy of the tree in a temporary directory, so it neither needs
# a console in pkg/webserver/embed/dist nor touches one that is staged there:
#
#   1. nothing staged: platformd does not build with the tag, the compiler
#      names dist/index.html, and the headless platformd still resolves;
#   2. a stub console staged: every package whose files the tag selects passes
#      its tests, and the web server compiles.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
TAGS=${TAGS:?the build tags of the Makefile (make -s print-build-tags)}
TMP=$(mktemp -d)
trap 'rm -rf "${TMP:?}"' EXIT
COPY=$TMP/tree
DIST=$COPY/pkg/webserver/embed/dist

# The binaries of two copies are the same to the build cache with -trimpath.
export GOFLAGS="${GOFLAGS:-} -trimpath"

fail() {
	echo "FAIL: $*" >&2
	exit 1
}

# The files Git knows and the new ones it does not ignore, as they are in the
# work tree. A staged console is ignored, so it is never in the copy.
mkdir -p "${COPY:?}"
cd "$ROOT"
git -c "safe.directory=*" ls-files -z --cached --others --exclude-standard >"${TMP:?}/listed"
while IFS= read -r -d '' file; do
	if [[ -e $file || -L $file ]]; then
		printf '%s\0' "$file"
	fi
done <"$TMP/listed" >"${TMP:?}/files"
tar --null --no-recursion -cf - -T "$TMP/files" | tar -xf - -C "$COPY"
cd "$COPY"
[[ ! -e $DIST ]] || fail "the tree tracks files in pkg/webserver/embed/dist"

# Nothing staged. The build stops while it resolves the embedded files, before
# it compiles anything.
if go build -tags "$TAGS webui" -o "${TMP:?}/platformd" ./cmd/platformd >"${TMP:?}/build.log" 2>&1; then
	fail "platformd builds with the webui tag and no console"
fi
if [[ $(<"$TMP/build.log") != *"dist/index.html: no matching files found"* ]]; then
	fail "the build without a console does not name dist/index.html:
$(<"$TMP/build.log")"
fi
echo "ok: no console, no webui build: $(<"$TMP/build.log")"

# files <tags>: one line per package, with the files the tags select.
files() {
	go list -tags "$1" -f '{{.ImportPath}} {{.GoFiles}} {{.CgoFiles}} {{.TestGoFiles}} {{.XTestGoFiles}}' \
		./pkg/... ./cmd/... ./internal/...
}
files "$TAGS" | sort >"${TMP:?}/headless"
echo "ok: the headless build needs no console"

# A stub console, with a name that a pattern without all: leaves out.
mkdir -p "${DIST:?}/_next"
echo '<!doctype html><title>stub console</title>' >"${DIST:?}/index.html"
echo '// stub' >"${DIST:?}/_next/_stub.js"

files "$TAGS webui" | sort >"${TMP:?}/webui"
mapfile -t packages < <(comm -13 "$TMP/headless" "$TMP/webui" | cut -d' ' -f1)
((${#packages[@]} > 0)) || fail "the webui tag selects no file"
echo "packages the webui tag selects: ${packages[*]}"
go test -count=1 -tags "$TAGS webui" "${packages[@]}"
go build -tags "$TAGS webui" ./pkg/webservice/
echo "ok: a stub console, and the webui build compiles and passes its tests"
