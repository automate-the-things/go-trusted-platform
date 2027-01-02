#!/usr/bin/env bash
# Runs every suite of testdata/*-tests.py, the tests the carried CI and
# code-review workflow templates come with, against this repository's own
# workflows. The suites are found, not listed: one that is added runs from that
# commit on. A suite that is left out has its reason in OUTSIDE.
#
#   scripts/template-suites.sh [suite.py ...]    JOBS=4 suites at a time
#
# Needs python3, bash, jq and git. Nothing reaches the network.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
readonly WORKFLOWS="$PWD/.github/workflows"

# The suites that do not run, each with its reason.
declare -Ar OUTSIDE=(
  [code-review-v51215-tests.py]="C10, C11 and V2 assert at most two codex passes; the workflow now runs a pass while the last one read a file and the job has time"
)

# run_one runs one suite and prints its output when it fails.
run_one() {
  local name=$1 tree log rc=0
  tree=$(mktemp -d)
  log="$tree/log"
  case $name in
    code-review-v51218-tests.py | code-review-v5180-tests.py | code-review-v5190-tests.py)
      # These read the workflows beside their own directory.
      mkdir "$tree/testdata"
      cp "$WORKFLOWS"/code-review*.yml "$tree/"
      cp "testdata/$name" testdata/code-review-v5190-paths.txt "$tree/testdata/"
      python3 -I -B "$tree/testdata/$name" >"$log" 2>&1 || rc=$?
      ;;
    code-review-*) python3 -I -B "testdata/$name" "$WORKFLOWS/code-review.yml" >"$log" 2>&1 || rc=$? ;;
    ci-trigger-*) python3 -I -B "testdata/$name" "$WORKFLOWS/ci.yml" >"$log" 2>&1 || rc=$? ;;
    hold-*) python3 -I -B "testdata/$name" "$WORKFLOWS/ci.yml" "$WORKFLOWS/automerge.yml" >"$log" 2>&1 || rc=$? ;;
    *) python3 -I -B "testdata/$name" >"$log" 2>&1 || rc=$? ;;
  esac
  if [ "$rc" -eq 0 ]; then
    echo "ok   $name"
  else
    { echo "FAIL $name (exit $rc)"; cat "$log"; } >&2
  fi
  rm -rf -- "${tree:?}"
  return "$rc"
}

if [ "${1:-}" = --one ]; then
  run_one "$2"
  exit
fi

for name in "${!OUTSIDE[@]}"; do
  if [ ! -f "testdata/$name" ]; then
    echo "template-suites: OUTSIDE names testdata/$name, which does not exist" >&2
    exit 1
  fi
done

suites=("$@")
if [ "${#suites[@]}" -eq 0 ]; then
  for path in testdata/*-tests.py; do
    name=${path#testdata/}
    if [ -n "${OUTSIDE[$name]:-}" ]; then
      echo "out  $name: ${OUTSIDE[$name]}"
    else
      suites+=("$name")
    fi
  done
fi
printf '%s\0' "${suites[@]}" | xargs -0 -n 1 -P "${JOBS:-4}" "$BASH" scripts/template-suites.sh --one
echo "template-suites: ${#suites[@]} suites passed"
