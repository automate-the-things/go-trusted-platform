#!/bin/bash
# it-source.sh: the command compose.yaml's integration service runs (#3154).
#
# The integration image is named by its inputs (`make -s it-image`), not by
# the tree, so the tree it carries at /workspace is whichever commit built it.
# No suite runs that copy: `make integration-test` streams the run's checkout
# on stdin as a tar (the Makefile's IT_SOURCE_TAR) and sets
# GO_TRUSTED_PLATFORM_IT_SOURCE=stdin. This script empties /workspace, unpacks
# the checkout into it and runs that tree's suite runner with its arguments.
# Emptying first matters: a file the run's tree deleted must not survive from
# the image's tree.
#
# It refuses, before any suite runs, when the source is unset or unknown, when
# stdin is a terminal, when the unpack fails and when the unpacked tree has no
# suite runner (an empty or foreign stream).
#
# GO_TRUSTED_PLATFORM_IT_WORKSPACE overrides /workspace (pkg/arch tests only).
set -euo pipefail

die() {
    echo "it-source: $*" >&2
    exit 1
}

workspace=${GO_TRUSTED_PLATFORM_IT_WORKSPACE:-/workspace}
runner=build/docker/devcontainer/run-integration-tests.sh

case ${GO_TRUSTED_PLATFORM_IT_SOURCE:-} in
    stdin)
        [ ! -t 0 ] || die "stdin is a terminal, not the checkout's tar (run make integration-test)"
        [ -d "$workspace" ] || die "no workspace directory $workspace"
        find "$workspace" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} + ||
            die "could not empty $workspace"
        tar -x --no-same-owner -C "$workspace" -f - ||
            die "could not unpack the checkout into $workspace"
        ;;
    '')
        die "GO_TRUSTED_PLATFORM_IT_SOURCE is unset: make integration-test streams the checkout in and sets it to stdin"
        ;;
    *)
        die "unknown GO_TRUSTED_PLATFORM_IT_SOURCE '$GO_TRUSTED_PLATFORM_IT_SOURCE' (stdin is the only source)"
        ;;
esac

[ -f "$workspace/$runner" ] || die "the checkout streamed in has no $runner"
cd "$workspace"
exec bash "$workspace/$runner" "$@"
