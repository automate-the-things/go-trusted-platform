#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Refuse a breaking change of the gRPC API that leaves its number alone.
#
#   usage: BUF=<path to buf> scripts/check-proto-breaking.sh
#          make check-proto-breaking      (passes the pinned buf)
#
# Compares pkg/api/grpc/proto in this working tree with the same directory in
# the base commit, by the `breaking` rules of this tree's buf.yaml. A breaking
# change passes only when WireVersion (pkg/api/wireversion/wireversion.go) is
# higher than in the base by exactly one. A number lower than the base's fails
# with or without a breaking change. A base without that file counts as 0.
#
# Once docs/public-surface/surfaces.yaml says `frozen: true`, a breaking change
# fails whatever WireVersion says: it waits for a new major version of the API,
# which is a new proto package.
#
# PROTO_BREAKING_BASE names the base commit; the default is HEAD^1, the commit
# a pull request, a merge group or a push to main lands on.
#
# It needs no network: the .proto files import only each other and the
# google/protobuf files buf carries. Every way of not knowing the answer (no
# buf, no base, a .proto file that does not compile, a number or a freeze
# switch that cannot be read) fails, whatever WireVersion says.
set -euo pipefail

proto_dir=pkg/api/grpc/proto
version_file=pkg/api/wireversion/wireversion.go
surface_list=docs/public-surface/surfaces.yaml

fail() {
  echo "check-proto-breaking: $*" >&2
  exit 1
}

# wire_version <name of the tree>: the number in the Go file on stdin.
wire_version() {
  local line re='^const WireVersion = (0|[1-9][0-9]{0,8})$' found=()
  while IFS= read -r line || [ -n "$line" ]; do
    if [[ $line =~ $re ]]; then found+=("${BASH_REMATCH[1]}"); fi
  done
  [ "${#found[@]}" -eq 1 ] \
    || fail "cannot read WireVersion from $version_file in $1: want one line 'const WireVersion = <number>', found ${#found[@]}"
  printf '%s\n' "${found[0]}"
}

# freeze_switch: the value of the one `frozen:` line of the list on stdin.
freeze_switch() {
  local line re='^frozen:[[:space:]]*(true|false)[[:space:]]*(#.*)?$' found=()
  while IFS= read -r line || [ -n "$line" ]; do
    if [[ $line =~ $re ]]; then found+=("${BASH_REMATCH[1]}"); fi
  done
  [ "${#found[@]}" -eq 1 ] \
    || fail "cannot read the freeze switch from $surface_list: want one line 'frozen: true' or 'frozen: false', found ${#found[@]}"
  printf '%s\n' "${found[0]}"
}

cd "$(git rev-parse --show-toplevel)"

buf=${BUF:-}
if [ -z "$buf" ] || [ ! -f "$buf" ] || [ ! -x "$buf" ]; then
  fail "buf is missing (BUF='$buf'): run 'make check-proto-breaking', which builds the pinned buf, or 'make install-buf'"
fi

base=${PROTO_BREAKING_BASE:-HEAD^1}
base_sha=$(git rev-parse --verify --quiet --end-of-options "$base^{commit}") \
  || fail "base '$base' is not a commit in this checkout: fetch it (a shallow clone needs depth 2 for HEAD^1) or set PROTO_BREAKING_BASE"

[ -f "$surface_list" ] || fail "$surface_list is missing in this tree: it holds the freeze switch"
frozen=$(freeze_switch <"$surface_list")

# The numbers. Read before buf runs: a lowered number fails either way.
[ -f "$version_file" ] || fail "$version_file is missing in this tree"
new=$(wire_version "this tree" <"$version_file")
listed=$(git ls-tree --name-only "$base_sha" -- "$version_file") || fail "cannot list $version_file in base $base ($base_sha)"
old=0
if [ -n "$listed" ]; then
  text=$(git show "$base_sha:$version_file") || fail "cannot read $version_file in base $base ($base_sha)"
  old=$(wire_version "base $base" <<<"$text")
fi
[ "$new" -ge "$old" ] || fail "WireVersion fell from $old to $new: it never falls"

tmp=$(mktemp -d)
trap 'rm -rf -- "${tmp:?}"' EXIT
export BUF_CACHE_DIR="${tmp:?}/cache"

# The base's .proto files, read by this tree's buf.yaml.
mkdir -p "${tmp:?}/base"
cp "$proto_dir/buf.yaml" "${tmp:?}/base/buf.yaml"
git ls-tree -r -z --name-only "$base_sha" -- "$proto_dir/" >"${tmp:?}/list" \
  || fail "cannot list $proto_dir in base $base ($base_sha)"
count=0
while IFS= read -r -d '' path; do
  case $path in *.proto) ;; *) continue ;; esac
  dest=${path#"$proto_dir/"}
  mkdir -p "$(dirname "${tmp:?}/base/$dest")"
  git show "$base_sha:$path" >"${tmp:?}/base/$dest" || fail "cannot read $path in base $base ($base_sha)"
  count=$((count + 1))
done <"${tmp:?}/list"
[ "$count" -gt 0 ] || fail "base $base ($base_sha) has no .proto file in $proto_dir"

# `buf breaking` exits 100 for a breaking change and for a .proto file that
# does not compile. So each side is compiled first; between two compiled
# images, 100 means a breaking change and nothing else.
"$buf" build "$proto_dir" -o "${tmp:?}/new.binpb" </dev/null || fail "buf could not compile $proto_dir in this tree"
"$buf" build "${tmp:?}/base" -o "${tmp:?}/base.binpb" </dev/null || fail "buf could not compile $proto_dir of base $base ($base_sha)"

rc=0
"$buf" breaking "${tmp:?}/new.binpb" --config "$proto_dir/buf.yaml" \
  --against "${tmp:?}/base.binpb" --against-config "$proto_dir/buf.yaml" \
  </dev/null >"${tmp:?}/found" 2>"${tmp:?}/err" || rc=$?

if [ "$rc" -eq 0 ]; then
  echo "check-proto-breaking: no breaking change since $base (WireVersion $old -> $new)"
  exit 0
fi
if [ "$rc" -ne 100 ] || [ ! -s "${tmp:?}/found" ]; then
  cat "${tmp:?}/found" "${tmp:?}/err" >&2
  fail "buf could not compare the trees (exit $rc)"
fi

cat "${tmp:?}/found"
if [ "$frozen" = true ]; then
  fail "breaking change since $base, and $surface_list says frozen: true: no WireVersion accepts it (it is $old -> $new); undo it, or add it as a new major version in a new proto package"
fi
if [ "$new" -ne $((old + 1)) ]; then
  fail "breaking change since $base with WireVersion $old -> $new: undo it, or set WireVersion to $((old + 1)) in $version_file in the same change"
fi
echo "check-proto-breaking: breaking change since $base, and WireVersion rose from $old to $new"
